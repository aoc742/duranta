# Duranta IAB-MT NR-DC Dual-Connectivity & Fast BH Failover

**Req-ID:** `REQ-IAB-NRDC-001`  
**3GPP Baseline:** TS 38.331 v18.8.0 (`mrdc-SecondaryCellGroupConfig`, `MCGFailureInformation-r16`, `SCGFailureInformation`, `simultaneousRxTx-IAB-MultipleParents-r17`), TS 38.340, TS 38.401  
**Branch:** `feat/iab-mt-rel18` (`src/openairinterface5g`)

---

## 1. CLI / Config Options

- `--iab-nrdc` (`nrdc_enabled`): Enables decoupled NR-DC dual-CG execution (`1` RRC + `1` NAS instance over `2` PHY/MAC/RU instances: `0 = MCG`, `1 = SCG`).
- `--iab-nrdc-fast-rlf-ms <ms>` (`iab_nrdc_fast_rlf_ms`, default `20`): Fast BH RLF detection window per CG when an alternate UP backhaul path exists in `nr_bap_entity`.
- `--iab-simultaneous-rx-tx` (`iab_simultaneous_rx_tx`, default `1`): Enables/advertises Rel-17 `simultaneousRxTx-IAB-MultipleParents-r17` when dual-RF ZMQ/SDR chains are present; set `0` for single-RF TDD TDM active-slot masking (`nr_mac_set_iab_tdm_mask`).

---

## 2. Decoupled Dual-CG Runtime (`executables/` & `openair2/RRC/NR_UE/`)

- **1 RRC / 1 NAS (`inst = 0`) ↔ 2 MAC / 2 PHY / 2 RU (`0 = MCG`, `1 = SCG`)**:
  - `nr-uesoftmodem.{h,c}` and `nr-ue.c` instantiate two PHY/MAC/RU pipelines while holding `nb_rrc_nas_inst = 1`.
  - Secondary `MAC[1]` / `PHY[1]` / `RU[1]` start in `UE_NRDC_IDLE` (`GO_TO_NRDC_IDLE`), maintaining lockstep IQ `readFrame` synchronization on `zmq.[1]` without cell search or RACH until RRC delivers `NR_MAC_RRC_CONFIG_CG` (`mrdc-SecondaryCellGroupConfig` setup).
  - `L2_interface_ue.c` routes all L2/MAC indications (`mod_id = 0` MCG, `mod_id = 1` SCG) to `TASK_RRC_NRUE` instance `0` tagged with `gnb_index`.
  - `rrc_UE.c` uses `rrc->mac_input_nf[2]` (`nr_rrc_set_mac_queue_cg`, `nr_rrc_send_msg_to_mac_cg`) and restricts `NRRRC_FRAME_PROCESS` `nr_rrc_handle_timers(rrc)` strictly to `gnb_id == 0`.

---

## 3. RRC NR-DC Signalling & SCG SRB3 (`openair2/RRC/`)

- **Capability Encoding:** `nr_rrc_populate_iab_ue_capability()` encodes Rel-16 `mcgRLF-RecoveryViaSCG-r16` and Rel-17 `NR_BandCombination_v1700 -> ca_ParametersNRDC_v1700 -> simultaneousRxTx-IAB-MultipleParents-r17`.
- **SA SCG Reconfiguration:** `nr_rrc_ue_process_rrcReconfiguration()` lifts the standalone `secondaryCellGroup` assert when `cellGroupId > 0` or `rrc->is_iab_mt`.
- **`mrdc-SecondaryCellGroupConfig` & `radioBearerConfig2`:** `nr_rrc_process_reconfiguration_v1530()` decodes `nr-SCG` (`setup`) into `CellGroupConfig` (`cellGroupId = 1`) and `release` to tear down SCG RLC/MAC state back to `UE_NRDC_IDLE`, populates `scg-Response` inside `RRCReconfigurationComplete` (`do_NR_RRCReconfigurationComplete_nrdc`), and bridges SCG SRB3 between PDCP `ue_id = 0` and RLC `ue_id = 1` (`nr_pdcp_set_srb3_rlc_ue_id`, `nr_rlc_set_srb3_pdcp_ue_id`).

---

## 4. Unified `nr_bap`, Dual-IP IPsec, Per-CG `T_delta`, & Fast Failover

- **Lock-Free BAP Dispatch (`nr_iab_mt_ctx_t`):**
  - `_Atomic(uint8_t) peer_cg_ue_id[NR_BAP_MAX_ADDRESS + 1]` maps each next-hop BAP parent address to RLC/MAC `ue_id` (`0` = MCG, `1` = SCG) with zero locks and zero heap allocations in `rrc_iab_bap_tx_rlc_cb()`.
  - `nr_bap_entity_trigger_bh_rlf()` stores `link_up[peer] = false` atomically (`memory_order_release`) before acquiring `ctrl_lock`, enabling sub-microsecond hot-path rerouting.
- **Dual BAP IPs & Non-Destructive IPsec:**
  - `nr_rrc_process_iab_ip_config_cg()` maintains simultaneous `ip_mcg` and `ip_scg` on `oaibap0` (`keep_old = true`), derives dual BAP routing entries (`path_id = 0` vs `1` with DSCP split), and calls `nr_bap_ipsec_add_path()` (`NR_BAP_IPSEC_MAX_ENTRIES = 16u`) so SCG SAs/SPDs never flush MCG SAs.
- **16B SCG Status IPC (`nr_bap_ipc.h`):**
  - `IAB_IPC_MSG_SCG_STATUS = 10` (`iab_ipc_scg_status_t`, `_Static_assert(sizeof == 16)`) informs the co-located IAB-DU / F1AP over the existing BAP IPC UDS socket.
- **Per-CG Timing Isolation (`REQ-IAB-OTA-001`):**
  - `cg_timing[2]` + `_Atomic(uint8_t) active_timing_cg_id` (`0` = MCG default) keeps SCG `T_delta` / TA isolated from MCG SFN0 (`IAB_IPC_MSG_TIMING_SYNC`), switching `active_timing_cg_id` to `1` only on MCG failure.
- **Fast MCG ↔ SCG Failover:**
  - Within `iab_nrdc_fast_rlf_ms` (or L2 failure), the failed parent is marked DOWN in `nr_bap_entity`. When `nr_bap_entity_has_alternate_up_path()` is true, `IAB_IPC_BH_RLF_DETECTED` and `RRCReestablishment` are suppressed: SCG failure emits `SCGFailureInformation` on MCG SRB1; MCG failure emits `MCGFailureInformation-r16` over SCG SRB3 and switches `active_timing_cg_id` to `1`.
