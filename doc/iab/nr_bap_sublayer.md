# Duranta IAB-MT BAP Sublayer (`nr_bap`)

**Req-IDs:** `REQ-IAB-BAP-001` through `REQ-IAB-BAP-006`  
**3GPP Baseline:** TS 38.340 v17.x / Rel-18 (BAP), TS 38.331 v18.8.0 (`BAP-Config-r16`, `BH-RLC-ChannelConfig-r16`)  
**Branch:** `feat/iab-mt-rel18` (`src/openairinterface5g`)

---

## 1. Architecture & Target Split

`openair2/LAYER2/nr_bap/` implements the 3GPP TS 38.340 Backhaul Adaptation Protocol (BAP) sublayer for Duranta `IAB-MT` in two CMake targets mirroring `nr_rlc`:

- **`nr_bap_core` (`OBJECT`)**: `nr_bap_pdu.c`, `nr_bap_routing.c`, `nr_bap_mapping.c`, `nr_bap_entity.c`
  - Pure C99/C11 core with zero heavy RAN/RRC/ASN.1 dependencies (links only `log_headers`).
  - **Zero hot-path heap allocation**: no `malloc`/`calloc`/`free` on per-packet TX, RX, routing, classification, transit mapping, or flow-control paths; all tables use fixed compile-time arrays matching OCUDU's bounds.
- **`nr_bap` (`STATIC`)**: `nr_bap_tun.c`
  - Links `pthread`, `nr_bap_core`, `log_headers`, and `UTIL` (`common/utils/tuntap_if.c`).
  - Wired into `NR_L2_UE` in top-level `CMakeLists.txt`.

Logging uses component `BAP` (`COMP_DEF(BAP, )` in `common/utils/LOG/log.h` and `LEGACY_BAP_*` trace IDs in `common/utils/T/T_messages.txt`).

---

## 2. Wire Format Parity (TS 38.340 §6.2)

All multi-byte fields use network byte order (big-endian, MSB-first).

### 2.1 BAP Data PDU (§6.2.2 — Exact 3-Byte Header)

- Bit 7 of octet 0: `D/C = 1`; bits 6..4: `R = 000` (ignored on RX, set to `0` on TX).
- Bits 3..0 of octet 0 + bits 7..2 of octet 1: 10-bit `DESTINATION` BAP Address (`0..1023`).
- Bits 1..0 of octet 1 + octet 2: 10-bit `PATH` ID (`0..1023`).
- `nr_bap_rewrite_data_hdr()` performs O(1) in-place 3-byte rewriting without copying the SDU payload.

### 2.2 BAP Control PDUs (§6.2.1, §6.2.3–§6.2.7)

Octet 0: `[D/C=0 | PDU Type (4b) | R (3b)]`:
- `0` (`0x00` + `N*5B`): Flow control feedback per BH RLC channel (`ch_id` 16b BE + `avail_buf_size_kb` 24b BE).
- `1` (`0x08` + `N*6B`): Flow control feedback per BAP routing ID (`R(4b)|BAP Addr(10b)|Path ID(10b)` + `avail_buf_size_kb` 24b BE; top 4 `R` bits ignored on RX).
- `2` (`0x10`, 1B): Flow control polling.
- `3` (`0x18`, 1B): BH RLF indication.
- `4` (`0x20`, 1B): Rel-17 BH RLF recovery indication.
- `5..15`: Reserved; `nr_bap_decode_ctrl_pdu()` returns `1` so the caller ignores cleanly per TS 38.340 §6.2.1.

---

## 3. Routing, Rewriting, Mapping, Flow Control, & BH RLF

### 3.1 Routing, Rel-17 Rewriting, & 2-Hop Loop-Free Rerouting (§5.2.1.2, §5.2.1.2a)

1. `nr_bap_routing_resolve_rx()` checks the Rel-17 rewrite table first (`ingress -> egress`).
2. If `effective_id.bap_address == local_bap_addr`, delivers locally (`NR_BAP_ROUTE_LOCAL_DELIVERY`).
3. Otherwise looks up `effective_id` in the routing table (`up to 256` entries). If found and its `next_hop` BH link is UP, forwards (`NR_BAP_ROUTE_FORWARD`).
4. If absent or `next_hop` is DOWN, scans entries matching `effective_id.bap_address` whose `next_hop` is UP **and** `next_hop != prior_hop` (preventing 2-hop ping-pong loops since BAP carries no TTL), picks the lowest `path_id`, rewrites `path_id` in-place, and forwards.

### 3.2 UL Traffic & Transit BH-RLC Mapping (§5.2.1.3, §5.2.1.4)

- `nr_bap_parse_ip_packet()` extracts IPv4 DSCP `(b[1] >> 2) & 0x3F` (masking ECN) and IPv4 destination, or IPv6 DSCP, 20-bit Flow Label, and IPv6 destination.
- `nr_bap_traffic_map_lookup_ip()` matches longest IP prefix, breaking ties by `(has_flow_label + has_dscp)` specificity, falling back to `default_ul`.
- `nr_bap_transit_map_lookup()` runs **after** `nr_bap_routing_resolve_rx()` yields the effective `next_hop`, following precedence: `(prior_hop, ingress_ch, next_hop)` -> `(prior_hop, *, next_hop)` -> `(*, ingress_ch, next_hop)` -> `(*, *, next_hop)` -> `default_ul_bh_rlc_ch`.

### 3.3 Flow Control & BH RLF (§5.3, §5.4)

- `nr_bap_entity_t` tracks peer buffer availability per `(peer, ch_id)` and `(peer, routing_id)`, throttling TX (`-EAGAIN`, incrementing `fc_throttled_pdus`) when `avail_buf_size_kb == 0`, and saturating-decrementing `(pdu_len + 1023) / 1024` KB per dispatched Data PDU.
- Receiving `0x10` (FC polling) auto-emits configured FC feedback (`0x00` / `0x01` / both) on `bap_ctrl_pdu_ch` outside `fc_poll_prohibit_ms`.
- `trigger_bh_rlf()` / RX `0x18` transitions peer state to `NR_BAP_BH_RLF_DETECTED`, marks the link DOWN in `nr_bap_routing_table_t` (activating fast rerouting), and propagates `0x18` to `child_peers` when applicable; `trigger_bh_rlf_recovery()` / RX `0x20` restores `NR_BAP_BH_RLF_NORMAL` and propagates `0x20`.

### 3.4 Thread-Safety Lock Discipline

`nr_bap_entity_t` owns `pthread_mutex_t lock`. All table mutations, lookups, FC accounting, and RLF state transitions execute under `lock` using stack/inline storage, and **`lock` is always released before invoking `tx_rlc_cb`, `rx_tun_cb`, or `ctrl_cbs`** to prevent callback re-entrancy deadlocks.

---

## 4. Multi-IP `oaibap0` TUN Interface (`nr_bap_tun`)

- Allocates `oaibap0` via `tuntap_alloc(IFF_TUN, ifname)` (never `IFF_NO_PI` directly, keeping `O_NONBLOCK` intact) and brings the link UP via `tuntap_set_up(ifname, sock_fd)`.
- Uses Linux `AF_NETLINK` (`NETLINK_ROUTE` `RTM_NEWADDR` / `RTM_DELADDR`) in `nr_bap_tun_add_ip_addr()` / `nr_bap_tun_del_ip_addr()` so up to 16 simultaneous `/32` IPv4 and `/64`–`/128` IPv6 IAB TNL addresses (F1-C, F1-U, OAM, SCTP) coexist on `oaibap0` without `SIOCSIFADDR` overwrites or subprocess calls.
- `reader_thread` polls `{tun_fd, stop_efd}` (`eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC)`), enabling immediate non-blocking teardown in `nr_bap_tun_destroy()`.
- Pure packet helpers `nr_bap_tun_classify_and_tx()` and `nr_bap_tun_deliver_rx()` allow full ASan unit testing without `/dev/net/tun` or `CAP_NET_ADMIN`.
