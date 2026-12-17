/*
 * SPDX-License-Identifier: LicenseRef-CSSL-1.0
 */

#include "gtest/gtest.h"

#include <arpa/inet.h>
#include <atomic>
#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <fcntl.h>
#include <mutex>
#include <pthread.h>
#include <sys/socket.h>
#include <unistd.h>
#include <vector>

extern "C" {
#include "common/utils/LOG/log.h"
#include "nr_bap_entity.h"
#include "nr_bap_mapping.h"
#include "nr_bap_pdu.h"
#include "nr_bap_routing.h"
#include "nr_bap_tun.h"
#include "nr_bap_types.h"
}

namespace {

struct GoldenVector {
  const char *name;
  const char *hex;
};

// Canonical TS 38.340 golden vectors matching docs/iab/test_vectors/bap_pdus.json
constexpr GoldenVector kGoldenVectors[] = {
    {"data_zero_addr_zero_path", "800000"},
    {"data_addr_10_path_3_ipv4_ping", "80280345b8001400010000401100000a3501140a35010b"},
    {"data_max_addr_max_path", "8fffffdeadbeef"},
    {"data_reserved_bits_set_rx", "f02803cafe"},
    {"ctrl_fc_per_bh_rlc_ch_single", "000102001000"},
    {"ctrl_fc_per_bh_rlc_ch_multi", "000001000000ffffffffff"},
    {"ctrl_fc_per_routing_id_multi", "080028030002000fffffffffff"},
    {"ctrl_fc_polling", "10"},
    {"ctrl_bh_rlf_indication", "18"},
    {"ctrl_bh_rlf_recovery_indication", "20"},
    {"ctrl_reserved_type_15", "78aabb"},
};

constexpr const char *kMalformedVectors[] = {
    "",
    "80",
    "8000",
    "00",
    "000102",
    "08",
    "080028",
    "10ff",
};

std::vector<uint8_t> hex_to_bytes(const char *hex)
{
  std::vector<uint8_t> out;
  const size_t n = strlen(hex);
  EXPECT_EQ(n % 2u, 0u);
  for (size_t i = 0; i < n; i += 2) {
    unsigned int b = 0;
    EXPECT_EQ(sscanf(hex + i, "%2x", &b), 1);
    out.push_back(static_cast<uint8_t>(b));
  }
  return out;
}

std::string bytes_to_hex(const uint8_t *data, size_t len)
{
  std::string out;
  char buf[4];
  for (size_t i = 0; i < len; ++i) {
    snprintf(buf, sizeof(buf), "%02x", data[i]);
    out += buf;
  }
  return out;
}

std::vector<uint8_t> make_ipv4_pkt(uint32_t src_be, uint32_t dst_be, uint8_t dscp, uint8_t ecn = 0)
{
  std::vector<uint8_t> pkt(20, 0);
  pkt[0] = 0x45;
  pkt[1] = static_cast<uint8_t>(((dscp & 0x3Fu) << 2) | (ecn & 0x03u));
  pkt[2] = 0x00;
  pkt[3] = 0x14;
  pkt[5] = 0x01;
  pkt[8] = 64;
  pkt[9] = 17;
  memcpy(&pkt[12], &src_be, 4);
  memcpy(&pkt[16], &dst_be, 4);
  return pkt;
}

std::vector<uint8_t> make_ipv6_pkt(const uint8_t src[16], const uint8_t dst[16], uint8_t dscp, uint32_t flow_label)
{
  std::vector<uint8_t> pkt(40, 0);
  pkt[0] = static_cast<uint8_t>(0x60u | ((dscp >> 2) & 0x0Fu));
  pkt[1] = static_cast<uint8_t>(((dscp & 0x03u) << 6) | ((flow_label >> 16) & 0x0Fu));
  pkt[2] = static_cast<uint8_t>((flow_label >> 8) & 0xFFu);
  pkt[3] = static_cast<uint8_t>(flow_label & 0xFFu);
  pkt[6] = 17;
  pkt[7] = 64;
  memcpy(&pkt[8], src, 16);
  memcpy(&pkt[24], dst, 16);
  return pkt;
}

struct CapturedTxPdu {
  uint16_t next_hop;
  uint16_t egress_ch;
  std::vector<uint8_t> pdu;
};

struct MockEntityCtx {
  std::mutex mtx;
  std::atomic<size_t> tx_count{0};
  nr_bap_entity_t *ent = nullptr;
  bool test_reentrancy = false;
  std::vector<CapturedTxPdu> tx_pdus;
  std::vector<std::vector<uint8_t>> rx_sdus;
  std::vector<uint16_t> fc_poll_peers;
  std::vector<uint16_t> rlf_ind_peers;
  std::vector<uint16_t> rlf_rec_peers;
  size_t fc_ch_cb_count = 0;
  size_t fc_route_cb_count = 0;
};

int mock_tx_rlc_cb(void *ctx, uint16_t next_hop_bap_addr, uint16_t egress_ch, const uint8_t *pdu, size_t pdu_len)
{
  auto *m = static_cast<MockEntityCtx *>(ctx);
  if (m->test_reentrancy && m->ent != nullptr) {
    nr_bap_stats_t st;
    nr_bap_entity_get_stats(m->ent, &st);
  }
  CapturedTxPdu cap;
  cap.next_hop = next_hop_bap_addr;
  cap.egress_ch = egress_ch;
  cap.pdu.assign(pdu, pdu + pdu_len);
  {
    std::lock_guard<std::mutex> lk(m->mtx);
    m->tx_pdus.push_back(std::move(cap));
  }
  m->tx_count.fetch_add(1, std::memory_order_release);
  return 0;
}

void mock_rx_tun_cb(void *ctx, const uint8_t *sdu, size_t sdu_len)
{
  auto *m = static_cast<MockEntityCtx *>(ctx);
  if (m->test_reentrancy && m->ent != nullptr) {
    nr_bap_stats_t st;
    nr_bap_entity_get_stats(m->ent, &st);
  }
  m->rx_sdus.emplace_back(sdu, sdu + sdu_len);
}

void mock_on_fc_per_ch(void *ctx, uint16_t, const nr_bap_fc_ch_entry_t *, size_t)
{
  auto *m = static_cast<MockEntityCtx *>(ctx);
  m->fc_ch_cb_count++;
}

void mock_on_fc_per_route(void *ctx, uint16_t, const nr_bap_fc_route_entry_t *, size_t)
{
  auto *m = static_cast<MockEntityCtx *>(ctx);
  m->fc_route_cb_count++;
}

void mock_on_fc_polling(void *ctx, uint16_t peer)
{
  auto *m = static_cast<MockEntityCtx *>(ctx);
  m->fc_poll_peers.push_back(peer);
}

void mock_on_bh_rlf_ind(void *ctx, uint16_t peer)
{
  auto *m = static_cast<MockEntityCtx *>(ctx);
  if (m->test_reentrancy && m->ent != nullptr) {
    (void)nr_bap_entity_get_bh_rlf_state(m->ent, peer);
  }
  m->rlf_ind_peers.push_back(peer);
}

void mock_on_bh_rlf_recovery(void *ctx, uint16_t peer)
{
  auto *m = static_cast<MockEntityCtx *>(ctx);
  m->rlf_rec_peers.push_back(peer);
}

const nr_bap_ctrl_event_cbs_t kMockCtrlCbs = {
    mock_on_fc_per_ch,
    mock_on_fc_per_route,
    mock_on_fc_polling,
    mock_on_bh_rlf_ind,
    mock_on_bh_rlf_recovery,
};

nr_bap_entity_config_t make_default_cfg(uint16_t local_addr, nr_bap_node_role_t role)
{
  nr_bap_entity_config_t cfg;
  memset(&cfg, 0, sizeof(cfg));
  cfg.local_bap_address = local_addr;
  cfg.role = role;
  cfg.bap_ctrl_pdu_ch = 0x0100;
  cfg.fc_feedback_type = NR_BAP_FC_BOTH;
  cfg.fc_poll_prohibit_ms = 50;
  cfg.fc_feedback_period_ms = 0;
  return cfg;
}

TEST(nr_bap_pdu, golden_vectors_data_and_ctrl)
{
  // 1. data_zero_addr_zero_path
  {
    uint8_t hdr_buf[3] = {0};
    const nr_bap_data_hdr_t hdr = {.routing_id = {0, 0}};
    ASSERT_EQ(nr_bap_encode_data_hdr(hdr_buf, &hdr), 0);
    EXPECT_EQ(bytes_to_hex(hdr_buf, 3), kGoldenVectors[0].hex);
    nr_bap_data_hdr_t dec = {};
    ASSERT_EQ(nr_bap_decode_data_hdr(hdr_buf, 3, &dec), 0);
    EXPECT_EQ(dec.routing_id.bap_address, 0u);
    EXPECT_EQ(dec.routing_id.path_id, 0u);
  }

  // 2. data_addr_10_path_3_ipv4_ping
  {
    const auto expected = hex_to_bytes(kGoldenVectors[1].hex);
    uint8_t pdu[23] = {0};
    const nr_bap_data_hdr_t hdr = {.routing_id = {10, 3}};
    ASSERT_EQ(nr_bap_encode_data_hdr(pdu, &hdr), 0);
    const auto ipv4 = make_ipv4_pkt(htonl(0x0a350114u), htonl(0x0a35010bu), 46);
    memcpy(pdu + 3, ipv4.data(), ipv4.size());
    EXPECT_EQ(bytes_to_hex(pdu, sizeof(pdu)), kGoldenVectors[1].hex);

    nr_bap_data_hdr_t dec = {};
    ASSERT_EQ(nr_bap_decode_data_hdr(expected.data(), expected.size(), &dec), 0);
    EXPECT_EQ(dec.routing_id.bap_address, 10u);
    EXPECT_EQ(dec.routing_id.path_id, 3u);
  }

  // 3. data_max_addr_max_path
  {
    const auto expected = hex_to_bytes(kGoldenVectors[2].hex);
    uint8_t pdu[7] = {0};
    const nr_bap_data_hdr_t hdr = {.routing_id = {1023, 1023}};
    ASSERT_EQ(nr_bap_encode_data_hdr(pdu, &hdr), 0);
    pdu[3] = 0xde;
    pdu[4] = 0xad;
    pdu[5] = 0xbe;
    pdu[6] = 0xef;
    EXPECT_EQ(bytes_to_hex(pdu, sizeof(pdu)), kGoldenVectors[2].hex);

    nr_bap_data_hdr_t dec = {};
    ASSERT_EQ(nr_bap_decode_data_hdr(expected.data(), expected.size(), &dec), 0);
    EXPECT_EQ(dec.routing_id.bap_address, 1023u);
    EXPECT_EQ(dec.routing_id.path_id, 1023u);
  }

  // 4. data_reserved_bits_set_rx
  {
    const auto wire = hex_to_bytes(kGoldenVectors[3].hex);
    EXPECT_EQ(nr_bap_is_data_pdu(wire.data(), wire.size()), 1);
    nr_bap_data_hdr_t dec = {};
    ASSERT_EQ(nr_bap_decode_data_hdr(wire.data(), wire.size(), &dec), 0);
    EXPECT_EQ(dec.routing_id.bap_address, 10u);
    EXPECT_EQ(dec.routing_id.path_id, 3u);
    ASSERT_EQ(wire.size(), 5u);
    EXPECT_EQ(wire[3], 0xcau);
    EXPECT_EQ(wire[4], 0xfeu);
  }

  // 5. ctrl_fc_per_bh_rlc_ch_single
  {
    nr_bap_ctrl_pdu_t pdu = {};
    pdu.type = NR_BAP_CTRL_FC_PER_BH_RLC_CH;
    pdu.num_entries = 1;
    pdu.ch_entries[0] = {0x0102, 0x001000};
    uint8_t buf[64];
    size_t len = 0;
    ASSERT_EQ(nr_bap_encode_ctrl_pdu(buf, sizeof(buf), &pdu, &len), 0);
    EXPECT_EQ(bytes_to_hex(buf, len), kGoldenVectors[4].hex);

    nr_bap_ctrl_pdu_t dec = {};
    ASSERT_EQ(nr_bap_decode_ctrl_pdu(buf, len, &dec), 0);
    EXPECT_EQ(dec.type, NR_BAP_CTRL_FC_PER_BH_RLC_CH);
    ASSERT_EQ(dec.num_entries, 1u);
    EXPECT_EQ(dec.ch_entries[0].ch_id, 0x0102u);
    EXPECT_EQ(dec.ch_entries[0].avail_buf_size_kb, 4096u);
  }

  // 6. ctrl_fc_per_bh_rlc_ch_multi
  {
    nr_bap_ctrl_pdu_t pdu = {};
    pdu.type = NR_BAP_CTRL_FC_PER_BH_RLC_CH;
    pdu.num_entries = 2;
    pdu.ch_entries[0] = {1, 0};
    pdu.ch_entries[1] = {65535, 16777215};
    uint8_t buf[64];
    size_t len = 0;
    ASSERT_EQ(nr_bap_encode_ctrl_pdu(buf, sizeof(buf), &pdu, &len), 0);
    EXPECT_EQ(bytes_to_hex(buf, len), kGoldenVectors[5].hex);

    nr_bap_ctrl_pdu_t dec = {};
    ASSERT_EQ(nr_bap_decode_ctrl_pdu(buf, len, &dec), 0);
    ASSERT_EQ(dec.num_entries, 2u);
    EXPECT_EQ(dec.ch_entries[0].ch_id, 1u);
    EXPECT_EQ(dec.ch_entries[0].avail_buf_size_kb, 0u);
    EXPECT_EQ(dec.ch_entries[1].ch_id, 65535u);
    EXPECT_EQ(dec.ch_entries[1].avail_buf_size_kb, 16777215u);
  }

  // 7. ctrl_fc_per_routing_id_multi
  {
    nr_bap_ctrl_pdu_t pdu = {};
    pdu.type = NR_BAP_CTRL_FC_PER_ROUTING_ID;
    pdu.num_entries = 2;
    pdu.route_entries[0] = {{10, 3}, 512};
    pdu.route_entries[1] = {{1023, 1023}, 16777215};
    uint8_t buf[64];
    size_t len = 0;
    ASSERT_EQ(nr_bap_encode_ctrl_pdu(buf, sizeof(buf), &pdu, &len), 0);
    EXPECT_EQ(bytes_to_hex(buf, len), kGoldenVectors[6].hex);

    // Also verify RX ignores top 4 R bits of routing ID entry per TS 38.340 §6.2.4
    buf[1] |= 0xF0u;
    nr_bap_ctrl_pdu_t dec = {};
    ASSERT_EQ(nr_bap_decode_ctrl_pdu(buf, len, &dec), 0);
    ASSERT_EQ(dec.num_entries, 2u);
    EXPECT_EQ(dec.route_entries[0].routing_id.bap_address, 10u);
    EXPECT_EQ(dec.route_entries[0].routing_id.path_id, 3u);
    EXPECT_EQ(dec.route_entries[0].avail_buf_size_kb, 512u);
    EXPECT_EQ(dec.route_entries[1].routing_id.bap_address, 1023u);
    EXPECT_EQ(dec.route_entries[1].routing_id.path_id, 1023u);
    EXPECT_EQ(dec.route_entries[1].avail_buf_size_kb, 16777215u);
  }

  // 8-10. Single-byte Control PDUs
  const nr_bap_ctrl_pdu_type_t single_types[] = {
      NR_BAP_CTRL_FC_POLLING,
      NR_BAP_CTRL_BH_RLF_INDICATION,
      NR_BAP_CTRL_BH_RLF_RECOVERY_INDICATION,
  };
  for (size_t idx = 0; idx < 3; ++idx) {
    nr_bap_ctrl_pdu_t pdu = {};
    pdu.type = single_types[idx];
    uint8_t buf[8];
    size_t len = 0;
    ASSERT_EQ(nr_bap_encode_ctrl_pdu(buf, sizeof(buf), &pdu, &len), 0);
    EXPECT_EQ(len, 1u);
    EXPECT_EQ(bytes_to_hex(buf, len), kGoldenVectors[7 + idx].hex);

    nr_bap_ctrl_pdu_t dec = {};
    ASSERT_EQ(nr_bap_decode_ctrl_pdu(buf, len, &dec), 0);
    EXPECT_EQ(dec.type, single_types[idx]);
    EXPECT_EQ(dec.num_entries, 0u);
  }

  // 11. ctrl_reserved_type_15
  {
    const auto wire = hex_to_bytes(kGoldenVectors[10].hex);
    EXPECT_EQ(nr_bap_is_data_pdu(wire.data(), wire.size()), 0);
    nr_bap_ctrl_pdu_t dec = {};
    EXPECT_EQ(nr_bap_decode_ctrl_pdu(wire.data(), wire.size(), &dec), 1);
  }

  // 12. Malformed vectors
  for (const char *hex : kMalformedVectors) {
    const auto wire = hex_to_bytes(hex);
    if (wire.empty()) {
      EXPECT_EQ(nr_bap_is_data_pdu(wire.data(), wire.size()), -1);
      nr_bap_data_hdr_t dh = {};
      EXPECT_LT(nr_bap_decode_data_hdr(wire.data(), wire.size(), &dh), 0);
      nr_bap_ctrl_pdu_t cp = {};
      EXPECT_LT(nr_bap_decode_ctrl_pdu(wire.data(), wire.size(), &cp), 0);
    } else if ((wire[0] & 0x80u) != 0) {
      nr_bap_data_hdr_t dh = {};
      EXPECT_LT(nr_bap_decode_data_hdr(wire.data(), wire.size(), &dh), 0);
    } else {
      nr_bap_ctrl_pdu_t cp = {};
      EXPECT_LT(nr_bap_decode_ctrl_pdu(wire.data(), wire.size(), &cp), 0);
    }
  }
}

TEST(nr_bap_pdu, rewrite_and_bounds_checks)
{
  uint8_t pdu[5] = {0xf0, 0x28, 0x03, 0xca, 0xfe};
  const nr_bap_routing_id_t new_id = {512, 777};
  ASSERT_EQ(nr_bap_rewrite_data_hdr(pdu, sizeof(pdu), &new_id), 0);
  nr_bap_data_hdr_t dec = {};
  ASSERT_EQ(nr_bap_decode_data_hdr(pdu, sizeof(pdu), &dec), 0);
  EXPECT_EQ(dec.routing_id.bap_address, 512u);
  EXPECT_EQ(dec.routing_id.path_id, 777u);
  EXPECT_EQ(pdu[0] & 0x70u, 0u);
  EXPECT_EQ(pdu[3], 0xcau);
  EXPECT_EQ(pdu[4], 0xfeu);

  uint8_t out3[3];
  nr_bap_data_hdr_t bad_hdr = {.routing_id = {1024, 0}};
  EXPECT_LT(nr_bap_encode_data_hdr(out3, &bad_hdr), 0);
  bad_hdr.routing_id = {0, 1024};
  EXPECT_LT(nr_bap_encode_data_hdr(out3, &bad_hdr), 0);

  nr_bap_ctrl_pdu_t bad_ctrl = {};
  bad_ctrl.type = NR_BAP_CTRL_FC_PER_BH_RLC_CH;
  bad_ctrl.num_entries = 1;
  bad_ctrl.ch_entries[0] = {1, 0x1000000u};
  uint8_t cbuf[16];
  size_t clen = 0;
  EXPECT_LT(nr_bap_encode_ctrl_pdu(cbuf, sizeof(cbuf), &bad_ctrl, &clen), 0);
  bad_ctrl.ch_entries[0].avail_buf_size_kb = 100;
  EXPECT_LT(nr_bap_encode_ctrl_pdu(cbuf, 3, &bad_ctrl, &clen), 0);
}

TEST(nr_bap_routing, routing_rewrite_reroute_and_loop_prevention)
{
  nr_bap_routing_table_t tbl;
  nr_bap_routing_init(&tbl, 10);

  const nr_bap_routing_id_t r_p1 = {30, 1};
  const nr_bap_routing_id_t r_p2 = {30, 2};
  const nr_bap_routing_id_t r_p5 = {30, 5};
  ASSERT_EQ(nr_bap_routing_add_or_update(&tbl, &r_p1, 20), 0);
  ASSERT_EQ(nr_bap_routing_add_or_update(&tbl, &r_p2, 21), 0);
  ASSERT_EQ(nr_bap_routing_add_or_update(&tbl, &r_p5, 22), 0);

  // Local delivery
  nr_bap_route_action_t act = {};
  const nr_bap_routing_id_t local_id = {10, 4};
  nr_bap_routing_resolve_rx(&tbl, &local_id, false, 0, &act);
  EXPECT_EQ(act.kind, NR_BAP_ROUTE_LOCAL_DELIVERY);
  EXPECT_FALSE(act.header_rewritten);

  // Exact forward
  nr_bap_routing_resolve_rx(&tbl, &r_p1, true, 5, &act);
  EXPECT_EQ(act.kind, NR_BAP_ROUTE_FORWARD);
  EXPECT_EQ(act.next_hop, 20u);
  EXPECT_EQ(act.effective_routing_id.path_id, 1u);
  EXPECT_FALSE(act.header_rewritten);

  // Mark link 20 DOWN -> reroutes to lowest path_id UP (path 2 -> next_hop 21)
  ASSERT_EQ(nr_bap_routing_set_link_state(&tbl, 20, false), 0);
  nr_bap_routing_resolve_rx(&tbl, &r_p1, true, 5, &act);
  EXPECT_EQ(act.kind, NR_BAP_ROUTE_FORWARD);
  EXPECT_EQ(act.next_hop, 21u);
  EXPECT_EQ(act.effective_routing_id.path_id, 2u);
  EXPECT_TRUE(act.header_rewritten);
  EXPECT_TRUE(act.rerouted);

  // 2-hop loop prevention: if prior_hop == 21, skip next_hop 21 and pick next_hop 22 (path 5)
  nr_bap_routing_resolve_rx(&tbl, &r_p1, true, 21, &act);
  EXPECT_EQ(act.kind, NR_BAP_ROUTE_FORWARD);
  EXPECT_EQ(act.next_hop, 22u);
  EXPECT_EQ(act.effective_routing_id.path_id, 5u);

  // If next_hop 22 is ALSO down and only UP link is prior_hop 21 -> MUST drop (prevent ping-pong!)
  ASSERT_EQ(nr_bap_routing_set_link_state(&tbl, 22, false), 0);
  nr_bap_routing_resolve_rx(&tbl, &r_p1, true, 21, &act);
  EXPECT_EQ(act.kind, NR_BAP_ROUTE_DROP_NO_ROUTE);

  // Rel-17 header rewriting (§5.2.1.2a)
  ASSERT_EQ(nr_bap_routing_set_link_state(&tbl, 20, true), 0);
  const nr_bap_rewrite_entry_t rw = {.ingress = {99, 7}, .egress = {30, 1}, .non_f1_terminating = true, .valid = true};
  ASSERT_EQ(nr_bap_routing_add_or_update_rewrite(&tbl, &rw), 0);
  nr_bap_routing_resolve_rx(&tbl, &rw.ingress, false, 0, &act);
  EXPECT_EQ(act.kind, NR_BAP_ROUTE_FORWARD);
  EXPECT_EQ(act.next_hop, 20u);
  EXPECT_EQ(act.effective_routing_id.bap_address, 30u);
  EXPECT_EQ(act.effective_routing_id.path_id, 1u);
  EXPECT_TRUE(act.header_rewritten);
}

TEST(nr_bap_mapping, ipv4_ipv6_dscp_flow_label_and_transit)
{
  nr_bap_traffic_map_table_t tmap;
  nr_bap_traffic_map_init(&tmap);

  const nr_bap_routing_id_t def_id = {1, 0};
  nr_bap_traffic_map_set_default_ul(&tmap, &def_id, 2, 100);

  // /0 wildcard IPv4 rule (tests zero-shift UB safety)
  nr_bap_traffic_map_entry_t e0 = {};
  e0.dst_ip = nr_bap_ip_addr_from_ipv4_be(0, 0);
  e0.routing_id = {1, 1};
  e0.next_hop = 2;
  e0.egress_ch = 101;
  ASSERT_EQ(nr_bap_traffic_map_add_ip(&tmap, &e0), 0);

  // /24 IPv4 rule for 10.53.1.0/24 without DSCP
  nr_bap_traffic_map_entry_t e24 = {};
  e24.dst_ip = nr_bap_ip_addr_from_ipv4_be(htonl(0x0a350100u), 24);
  e24.routing_id = {1, 2};
  e24.next_hop = 3;
  e24.egress_ch = 102;
  ASSERT_EQ(nr_bap_traffic_map_add_ip(&tmap, &e24), 0);

  // /24 IPv4 rule for 10.53.1.0/24 WITH DSCP 46 (should beat non-DSCP /24)
  nr_bap_traffic_map_entry_t e24_dscp = e24;
  e24_dscp.dscp_list[0] = 46;
  e24_dscp.num_dscp = 1;
  e24_dscp.routing_id = {1, 3};
  e24_dscp.egress_ch = 103;
  ASSERT_EQ(nr_bap_traffic_map_add_ip(&tmap, &e24_dscp), 0);

  // Test IPv4 packet with DSCP 46 and ECN bits 0b11 (must mask ECN out!)
  const auto pkt_v4 = make_ipv4_pkt(htonl(0x0a350114u), htonl(0x0a35010bu), 46, 0x03);
  nr_bap_parsed_ip_info_t info = {};
  nr_bap_parse_ip_packet(pkt_v4.data(), pkt_v4.size(), &info);
  ASSERT_TRUE(info.valid);
  EXPECT_FALSE(info.is_ipv6);
  EXPECT_EQ(info.dscp, 46u);

  nr_bap_map_target_t tgt = {};
  ASSERT_EQ(nr_bap_traffic_map_lookup_ip(&tmap, &info, &tgt), 0);
  EXPECT_EQ(tgt.routing_id.path_id, 3u);
  EXPECT_EQ(tgt.egress_ch, 103u);

  // IPv6 with DSCP 34 + 20-bit Flow Label 0xABCDE
  const uint8_t v6_src[16] = {0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 1};
  const uint8_t v6_dst[16] = {0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0, 9};
  nr_bap_traffic_map_entry_t e6 = {};
  e6.dst_ip = nr_bap_ip_addr_from_ipv6_bytes(v6_dst, 64);
  e6.dscp_list[0] = 34;
  e6.num_dscp = 1;
  e6.has_flow_label = true;
  e6.ipv6_flow_label = 0xABCDEu;
  e6.routing_id = {8, 9};
  e6.next_hop = 4;
  e6.egress_ch = 200;
  ASSERT_EQ(nr_bap_traffic_map_add_ip(&tmap, &e6), 0);

  const auto pkt_v6 = make_ipv6_pkt(v6_src, v6_dst, 34, 0xABCDEu);
  nr_bap_parse_ip_packet(pkt_v6.data(), pkt_v6.size(), &info);
  ASSERT_TRUE(info.valid);
  EXPECT_TRUE(info.is_ipv6);
  EXPECT_EQ(info.dscp, 34u);
  EXPECT_EQ(info.ipv6_flow_label, 0xABCDEu);
  ASSERT_EQ(nr_bap_traffic_map_lookup_ip(&tmap, &info, &tgt), 0);
  EXPECT_EQ(tgt.routing_id.bap_address, 8u);
  EXPECT_EQ(tgt.egress_ch, 200u);

  // Non-UP traffic mapping with ALL fallback
  const nr_bap_map_target_t non_up_all = {{5, 1}, 6, 300};
  ASSERT_EQ(nr_bap_traffic_map_set_non_up(&tmap, NR_BAP_NON_UP_ALL, &non_up_all), 0);
  ASSERT_EQ(nr_bap_traffic_map_lookup_non_up(&tmap, NR_BAP_NON_UP_F1AP_UE, &tgt), 0);
  EXPECT_EQ(tgt.egress_ch, 300u);

  // Transit BH-RLC channel mapping specificity: exact -> wildcard ingress -> wildcard prior -> wildcard both
  nr_bap_transit_map_table_t xmap;
  nr_bap_transit_map_init(&xmap);
  const nr_bap_transit_map_entry_t m_wb = {NR_BAP_INVALID_ADDRESS, false, 0, 21, 504, true};
  const nr_bap_transit_map_entry_t m_wp = {NR_BAP_INVALID_ADDRESS, true, 12, 21, 503, true};
  const nr_bap_transit_map_entry_t m_wi = {10, false, 0, 21, 502, true};
  const nr_bap_transit_map_entry_t m_ex = {10, true, 12, 21, 501, true};
  ASSERT_EQ(nr_bap_transit_map_add_or_update(&xmap, &m_wb), 0);
  uint16_t ech = 0;
  ASSERT_EQ(nr_bap_transit_map_lookup(&xmap, true, 10, true, 12, 21, &ech), 0);
  EXPECT_EQ(ech, 504u);
  ASSERT_EQ(nr_bap_transit_map_add_or_update(&xmap, &m_wp), 0);
  ASSERT_EQ(nr_bap_transit_map_lookup(&xmap, true, 10, true, 12, 21, &ech), 0);
  EXPECT_EQ(ech, 503u);
  ASSERT_EQ(nr_bap_transit_map_add_or_update(&xmap, &m_wi), 0);
  ASSERT_EQ(nr_bap_transit_map_lookup(&xmap, true, 10, true, 12, 21, &ech), 0);
  EXPECT_EQ(ech, 502u);
  ASSERT_EQ(nr_bap_transit_map_add_or_update(&xmap, &m_ex), 0);
  ASSERT_EQ(nr_bap_transit_map_lookup(&xmap, true, 10, true, 12, 21, &ech), 0);
  EXPECT_EQ(ech, 501u);
}

TEST(nr_bap_entity, flow_control_throttling_and_polling_reply)
{
  MockEntityCtx ctx;
  ctx.test_reentrancy = true;
  nr_bap_entity_t ent;
  ctx.ent = &ent;

  const nr_bap_entity_config_t cfg = make_default_cfg(10, NR_BAP_ROLE_IAB_MT);
  const nr_bap_entity_callbacks_t cbs = {mock_tx_rlc_cb, mock_rx_tun_cb, &kMockCtrlCbs, &ctx};
  ASSERT_EQ(nr_bap_entity_init(&ent, &cfg, &cbs), 0);

  const nr_bap_routing_id_t dst = {1, 0};
  ASSERT_EQ(nr_bap_entity_add_route(&ent, &dst, 20), 0);

  nr_bap_traffic_map_entry_t tm = {};
  tm.dst_ip = nr_bap_ip_addr_from_ipv4_be(0, 0);
  tm.routing_id = dst;
  tm.next_hop = 20;
  tm.egress_ch = 7;
  ASSERT_EQ(nr_bap_entity_add_traffic_map_ip(&ent, &tm), 0);

  // Set local buffers so FC polling reply emits both 0x00 and 0x01
  ASSERT_EQ(nr_bap_entity_set_local_bh_rlc_avail_buf_kb(&ent, 7, 128), 0);
  ASSERT_EQ(nr_bap_entity_set_local_route_avail_buf_kb(&ent, &dst, 256), 0);

  // RX FC Feedback per BH RLC channel from peer 20 setting avail_kb = 1 KB
  nr_bap_ctrl_pdu_t fb = {};
  fb.type = NR_BAP_CTRL_FC_PER_BH_RLC_CH;
  fb.num_entries = 1;
  fb.ch_entries[0] = {7, 1};
  uint8_t wire[32];
  size_t wlen = 0;
  ASSERT_EQ(nr_bap_encode_ctrl_pdu(wire, sizeof(wire), &fb, &wlen), 0);
  ASSERT_EQ(nr_bap_entity_handle_rx_pdu(&ent, 20, 0x0100, wire, wlen), 0);
  EXPECT_EQ(ctx.fc_ch_cb_count, 1u);
  EXPECT_FALSE(nr_bap_entity_is_tx_throttled(&ent, 20, 7, &dst));

  // First TX SDU succeeds and consumes 1 KB -> avail_kb drops to 0
  const auto pkt = make_ipv4_pkt(htonl(0x0a350114u), htonl(0x0a35010bu), 0);
  ASSERT_EQ(nr_bap_entity_handle_tx_sdu(&ent, pkt.data(), pkt.size()), 0);
  EXPECT_EQ(ctx.tx_pdus.size(), 1u);
  EXPECT_TRUE(nr_bap_entity_is_tx_throttled(&ent, 20, 7, &dst));

  // Second TX SDU is throttled (-EAGAIN)
  EXPECT_EQ(nr_bap_entity_handle_tx_sdu(&ent, pkt.data(), pkt.size()), -EAGAIN);
  EXPECT_EQ(ctx.tx_pdus.size(), 1u);

  // RX FC Polling (0x10) triggers auto-reply of 2 FC feedback PDUs (0x00 + 0x01)
  nr_bap_entity_on_timer_tick_ms(&ent, 100);
  const uint8_t poll_wire = 0x10u;
  ASSERT_EQ(nr_bap_entity_handle_rx_pdu(&ent, 20, 0x0100, &poll_wire, 1), 0);
  EXPECT_EQ(ctx.fc_poll_peers.size(), 1u);
  ASSERT_EQ(ctx.tx_pdus.size(), 3u);

  // Poll within prohibit window (120ms - 100ms < 50ms) MUST NOT emit reply
  nr_bap_entity_on_timer_tick_ms(&ent, 120);
  ASSERT_EQ(nr_bap_entity_handle_rx_pdu(&ent, 20, 0x0100, &poll_wire, 1), 0);
  EXPECT_EQ(ctx.tx_pdus.size(), 3u);

  // Poll after prohibit window (160ms - 100ms >= 50ms) emits again
  nr_bap_entity_on_timer_tick_ms(&ent, 160);
  ASSERT_EQ(nr_bap_entity_handle_rx_pdu(&ent, 20, 0x0100, &poll_wire, 1), 0);
  EXPECT_EQ(ctx.tx_pdus.size(), 5u);

  nr_bap_stats_t stats = {};
  nr_bap_entity_get_stats(&ent, &stats);
  EXPECT_EQ(stats.fc_throttled_pdus, 1u);
  EXPECT_EQ(stats.tx_ctrl_pdus, 4u);

  nr_bap_entity_destroy(&ent);
}

TEST(nr_bap_entity, transit_reroute_and_bh_rlf_propagation)
{
  MockEntityCtx ctx;
  nr_bap_entity_t ent;
  const nr_bap_entity_config_t cfg = make_default_cfg(10, NR_BAP_ROLE_IAB_DU);
  const nr_bap_entity_callbacks_t cbs = {mock_tx_rlc_cb, mock_rx_tun_cb, &kMockCtrlCbs, &ctx};
  ASSERT_EQ(nr_bap_entity_init(&ent, &cfg, &cbs), 0);

  ASSERT_EQ(nr_bap_entity_add_child_peer(&ent, 50), 0);
  ASSERT_EQ(nr_bap_entity_add_child_peer(&ent, 51), 0);

  const nr_bap_routing_id_t p1 = {1, 1};
  const nr_bap_routing_id_t p2 = {1, 2};
  ASSERT_EQ(nr_bap_entity_add_route(&ent, &p1, 20), 0);
  ASSERT_EQ(nr_bap_entity_add_route(&ent, &p2, 21), 0);

  const nr_bap_transit_map_entry_t m20 = {50, true, 10, 20, 200, true};
  const nr_bap_transit_map_entry_t m21 = {50, true, 10, 21, 201, true};
  ASSERT_EQ(nr_bap_entity_add_transit_map(&ent, &m20), 0);
  ASSERT_EQ(nr_bap_entity_add_transit_map(&ent, &m21), 0);

  // RX BH RLF Indication (0x18) from parent 20 while parent 21 is STILL UP:
  // Link 20 goes down, NO child propagation yet because alt UP link 21 remains!
  const uint8_t rlf_ind = 0x18u;
  ASSERT_EQ(nr_bap_entity_handle_rx_pdu(&ent, 20, 0x0100, &rlf_ind, 1), 0);
  EXPECT_EQ(nr_bap_entity_get_bh_rlf_state(&ent, 20), NR_BAP_BH_RLF_DETECTED);
  EXPECT_EQ(ctx.tx_pdus.size(), 0u);

  // Transit packet addressed to (1, 1) from child 50 ch 10 MUST fast-reroute to next_hop 21, path_id 2, egress_ch 201!
  uint8_t transit_pdu[7] = {0};
  const nr_bap_data_hdr_t thdr = {.routing_id = p1};
  ASSERT_EQ(nr_bap_encode_data_hdr(transit_pdu, &thdr), 0);
  transit_pdu[3] = 0x11;
  transit_pdu[4] = 0x22;
  transit_pdu[5] = 0x33;
  transit_pdu[6] = 0x44;
  ASSERT_EQ(nr_bap_entity_handle_rx_pdu(&ent, 50, 10, transit_pdu, sizeof(transit_pdu)), 0);
  ASSERT_EQ(ctx.tx_pdus.size(), 1u);
  EXPECT_EQ(ctx.tx_pdus[0].next_hop, 21u);
  EXPECT_EQ(ctx.tx_pdus[0].egress_ch, 201u);
  nr_bap_data_hdr_t fwd_hdr = {};
  ASSERT_EQ(nr_bap_decode_data_hdr(ctx.tx_pdus[0].pdu.data(), ctx.tx_pdus[0].pdu.size(), &fwd_hdr), 0);
  EXPECT_EQ(fwd_hdr.routing_id.path_id, 2u);

  // RX BH RLF Indication (0x18) from remaining parent 21 -> now NO UP link remains -> propagates 0x18 to children 50, 51
  ASSERT_EQ(nr_bap_entity_handle_rx_pdu(&ent, 21, 0x0100, &rlf_ind, 1), 0);
  ASSERT_EQ(ctx.tx_pdus.size(), 3u);
  EXPECT_EQ(ctx.tx_pdus[1].pdu[0], 0x18u);
  EXPECT_EQ(ctx.tx_pdus[2].pdu[0], 0x18u);

  // RX BH RLF Recovery (0x20) from parent 21 -> recovers and propagates 0x20 to children 50, 51
  const uint8_t rlf_rec = 0x20u;
  ASSERT_EQ(nr_bap_entity_handle_rx_pdu(&ent, 21, 0x0100, &rlf_rec, 1), 0);
  EXPECT_EQ(nr_bap_entity_get_bh_rlf_state(&ent, 21), NR_BAP_BH_RLF_NORMAL);
  ASSERT_EQ(ctx.tx_pdus.size(), 5u);
  EXPECT_EQ(ctx.tx_pdus[3].pdu[0], 0x20u);
  EXPECT_EQ(ctx.tx_pdus[4].pdu[0], 0x20u);

  // Direct trigger_bh_rlf / trigger_bh_rlf_recovery on peer 20
  ASSERT_EQ(nr_bap_entity_trigger_bh_rlf(&ent, 20), 0);
  EXPECT_EQ(nr_bap_entity_get_bh_rlf_state(&ent, 20), NR_BAP_BH_RLF_DETECTED);
  ASSERT_EQ(ctx.tx_pdus.size(), 7u);
  EXPECT_EQ(ctx.tx_pdus[5].pdu[0], 0x18u);

  ASSERT_EQ(nr_bap_entity_trigger_bh_rlf_recovery(&ent, 20), 0);
  EXPECT_EQ(nr_bap_entity_get_bh_rlf_state(&ent, 20), NR_BAP_BH_RLF_NORMAL);
  ASSERT_EQ(ctx.tx_pdus.size(), 9u);
  EXPECT_EQ(ctx.tx_pdus[7].pdu[0], 0x20u);

  nr_bap_entity_destroy(&ent);
}

struct StressCtx {
  nr_bap_entity_t *ent;
  int thread_id;
};

int noop_tx_cb(void *, uint16_t, uint16_t, const uint8_t *, size_t)
{
  return 0;
}

void noop_rx_cb(void *, const uint8_t *, size_t)
{
}

void *stress_worker(void *arg)
{
  auto *sc = static_cast<StressCtx *>(arg);
  const auto pkt = make_ipv4_pkt(htonl(0x0a350114u), htonl(0x0a35010bu), 0);
  uint8_t rx_pdu[23] = {0};
  const nr_bap_data_hdr_t local_hdr = {.routing_id = {10, 0}};
  nr_bap_encode_data_hdr(rx_pdu, &local_hdr);
  memcpy(rx_pdu + 3, pkt.data(), pkt.size());

  for (int i = 0; i < 500; ++i) {
    nr_bap_entity_handle_tx_sdu(sc->ent, pkt.data(), pkt.size());
    nr_bap_entity_handle_rx_pdu(sc->ent, 20, 7, rx_pdu, sizeof(rx_pdu));
    if (sc->thread_id == 0 && (i % 25) == 0) {
      nr_bap_entity_on_timer_tick_ms(sc->ent, static_cast<uint64_t>(i));
    }
  }
  return nullptr;
}

TEST(nr_bap_entity, concurrent_mutex_stress)
{
  nr_bap_entity_t ent;
  nr_bap_entity_config_t cfg = make_default_cfg(10, NR_BAP_ROLE_IAB_MT);
  cfg.has_default_ul = true;
  cfg.default_ul_routing_id = {1, 0};
  cfg.default_ul_next_hop = 20;
  cfg.default_ul_bh_rlc_ch = 7;
  const nr_bap_entity_callbacks_t cbs = {noop_tx_cb, noop_rx_cb, nullptr, nullptr};
  ASSERT_EQ(nr_bap_entity_init(&ent, &cfg, &cbs), 0);
  ASSERT_EQ(nr_bap_entity_add_route(&ent, &cfg.default_ul_routing_id, 20), 0);

  pthread_t threads[4];
  StressCtx ctxs[4];
  for (int i = 0; i < 4; ++i) {
    ctxs[i] = {&ent, i};
    ASSERT_EQ(pthread_create(&threads[i], nullptr, stress_worker, &ctxs[i]), 0);
  }
  for (int i = 0; i < 4; ++i) {
    pthread_join(threads[i], nullptr);
  }

  nr_bap_stats_t stats = {};
  nr_bap_entity_get_stats(&ent, &stats);
  EXPECT_EQ(stats.tx_data_pdus, 2000u);
  EXPECT_EQ(stats.rx_local_sdus, 2000u);
  nr_bap_entity_destroy(&ent);
}

TEST(nr_bap_tun, classify_deliver_and_eventfd_shutdown_without_cap_net_admin)
{
  MockEntityCtx ctx;
  nr_bap_entity_t ent;
  nr_bap_entity_config_t cfg = make_default_cfg(10, NR_BAP_ROLE_IAB_MT);
  cfg.has_default_ul = true;
  cfg.default_ul_routing_id = {1, 0};
  cfg.default_ul_next_hop = 20;
  cfg.default_ul_bh_rlc_ch = 7;
  const nr_bap_entity_callbacks_t cbs = {mock_tx_rlc_cb, mock_rx_tun_cb, nullptr, &ctx};
  ASSERT_EQ(nr_bap_entity_init(&ent, &cfg, &cbs), 0);
  ASSERT_EQ(nr_bap_entity_add_route(&ent, &cfg.default_ul_routing_id, 20), 0);

  // Pure TX classification without TUN device
  const auto pkt = make_ipv4_pkt(htonl(0x0a350114u), htonl(0x0a35010bu), 46);
  ASSERT_EQ(nr_bap_tun_classify_and_tx(&ent, pkt.data(), pkt.size()), 0);
  ASSERT_EQ(ctx.tx_pdus.size(), 1u);
  EXPECT_EQ(ctx.tx_pdus[0].next_hop, 20u);
  EXPECT_EQ(ctx.tx_pdus[0].egress_ch, 7u);

  const uint8_t bad_pkt[4] = {0x12, 0x34, 0x56, 0x78};
  EXPECT_LT(nr_bap_tun_classify_and_tx(&ent, bad_pkt, sizeof(bad_pkt)), 0);

  // Socketpair end-to-end TUN reader_thread + deliver_rx + immediate eventfd shutdown
  int sv[2] = {-1, -1};
  ASSERT_EQ(socketpair(AF_UNIX, SOCK_DGRAM, 0, sv), 0);
  ASSERT_EQ(fcntl(sv[0], F_SETFL, O_NONBLOCK), 0);

  nr_bap_tun_t tun;
  ASSERT_EQ(nr_bap_tun_attach_fd(&tun, sv[0], "oaibap0", &ent), 0);

  // Inject packet from peer end sv[1] -> reader_thread classifies & sends to BAP TX
  ASSERT_EQ(send(sv[1], pkt.data(), pkt.size(), 0), static_cast<ssize_t>(pkt.size()));
  for (int attempt = 0; attempt < 50 && ctx.tx_count.load(std::memory_order_acquire) < 2u; ++attempt) {
    usleep(5000);
  }
  EXPECT_EQ(ctx.tx_count.load(std::memory_order_acquire), 2u);

  // Deliver RX SDU into TUN fd and read back from sv[1]
  ASSERT_EQ(nr_bap_tun_deliver_rx(&tun, pkt.data(), pkt.size()), 0);
  uint8_t rx_buf[64] = {0};
  const ssize_t rlen = recv(sv[1], rx_buf, sizeof(rx_buf), 0);
  ASSERT_EQ(rlen, static_cast<ssize_t>(pkt.size()));
  EXPECT_EQ(memcmp(rx_buf, pkt.data(), pkt.size()), 0);

  // Destroy closes sv[0] and stops reader_thread immediately via stop_efd
  nr_bap_tun_destroy(&tun);
  close(sv[1]);
  nr_bap_entity_destroy(&ent);
}

TEST(nr_bap_mapping, invalid_prefix_len_rejected)
{
  nr_bap_traffic_map_table_t tmap;
  nr_bap_traffic_map_init(&tmap);

  nr_bap_traffic_map_entry_t bad_v4 = {};
  bad_v4.dst_ip.is_ipv6 = false;
  bad_v4.dst_ip.prefix_len = 33;
  bad_v4.routing_id = {1, 0};
  bad_v4.next_hop = 20;
  bad_v4.egress_ch = 7;
  EXPECT_EQ(nr_bap_traffic_map_add_ip(&tmap, &bad_v4), -EINVAL);

  nr_bap_traffic_map_entry_t bad_v6 = {};
  bad_v6.dst_ip.is_ipv6 = true;
  bad_v6.dst_ip.prefix_len = 129;
  bad_v6.routing_id = {1, 0};
  bad_v6.next_hop = 20;
  bad_v6.egress_ch = 7;
  EXPECT_EQ(nr_bap_traffic_map_add_ip(&tmap, &bad_v6), -EINVAL);
}

TEST(nr_bap_entity, iab_du_dl_child_route_excluded_and_multi_parent_rlf_recovery)
{
  MockEntityCtx ctx;
  nr_bap_entity_t ent;
  const nr_bap_entity_config_t cfg = make_default_cfg(10, NR_BAP_ROLE_IAB_DU);
  const nr_bap_entity_callbacks_t cbs = {mock_tx_rlc_cb, mock_rx_tun_cb, &kMockCtrlCbs, &ctx};
  ASSERT_EQ(nr_bap_entity_init(&ent, &cfg, &cbs), 0);

  ASSERT_EQ(nr_bap_entity_add_child_peer(&ent, 50), 0);
  // DL route pointing to child peer 50 (UP) MUST NOT be treated as an alternate parent path!
  const nr_bap_routing_id_t dl_child = {50, 1};
  ASSERT_EQ(nr_bap_entity_add_route(&ent, &dl_child, 50), 0);
  // Single parent route via 20
  const nr_bap_routing_id_t ul_p1 = {1, 1};
  ASSERT_EQ(nr_bap_entity_add_route(&ent, &ul_p1, 20), 0);

  const uint8_t rlf_ind = 0x18u;
  const uint8_t rlf_rec = 0x20u;

  // Parent 20 fails -> only remaining UP route is DL child 50, so 0x18 MUST propagate to child 50!
  ASSERT_EQ(nr_bap_entity_handle_rx_pdu(&ent, 20, 0x0100, &rlf_ind, 1), 0);
  ASSERT_EQ(ctx.tx_pdus.size(), 1u);
  EXPECT_EQ(ctx.tx_pdus[0].next_hop, 50u);
  EXPECT_EQ(ctx.tx_pdus[0].pdu[0], 0x18u);
  EXPECT_TRUE(ent.propagated_rlf_to_children);

  // Add second parent 21 and recover 20 first to test multi-parent recovery order
  const nr_bap_routing_id_t ul_p2 = {1, 2};
  ASSERT_EQ(nr_bap_entity_add_route(&ent, &ul_p2, 21), 0);
  ASSERT_EQ(nr_bap_entity_handle_rx_pdu(&ent, 20, 0x0100, &rlf_rec, 1), 0);
  ASSERT_EQ(ctx.tx_pdus.size(), 2u);
  EXPECT_EQ(ctx.tx_pdus[1].pdu[0], 0x20u);
  EXPECT_FALSE(ent.propagated_rlf_to_children);

  // Multi-parent: parent 20 fails (21 still UP -> no propagation), then parent 21 fails (0x18 propagated),
  // then parent 20 recovers FIRST -> 0x20 MUST propagate to child 50 and clear propagated_rlf_to_children!
  ASSERT_EQ(nr_bap_entity_handle_rx_pdu(&ent, 20, 0x0100, &rlf_ind, 1), 0);
  EXPECT_EQ(ctx.tx_pdus.size(), 2u);
  ASSERT_EQ(nr_bap_entity_handle_rx_pdu(&ent, 21, 0x0100, &rlf_ind, 1), 0);
  ASSERT_EQ(ctx.tx_pdus.size(), 3u);
  EXPECT_EQ(ctx.tx_pdus[2].pdu[0], 0x18u);
  EXPECT_TRUE(ent.propagated_rlf_to_children);

  ASSERT_EQ(nr_bap_entity_handle_rx_pdu(&ent, 20, 0x0100, &rlf_rec, 1), 0);
  ASSERT_EQ(ctx.tx_pdus.size(), 4u);
  EXPECT_EQ(ctx.tx_pdus[3].next_hop, 50u);
  EXPECT_EQ(ctx.tx_pdus[3].pdu[0], 0x20u);
  EXPECT_FALSE(ent.propagated_rlf_to_children);

  // Subsequent recovery of 21 does NOT duplicate 0x20 to children
  ASSERT_EQ(nr_bap_entity_handle_rx_pdu(&ent, 21, 0x0100, &rlf_rec, 1), 0);
  EXPECT_EQ(ctx.tx_pdus.size(), 4u);

  nr_bap_entity_destroy(&ent);
}

TEST(nr_bap_entity, invalid_prior_hop_ctrl_ignored_cleanly)
{
  MockEntityCtx ctx;
  nr_bap_entity_t ent;
  const nr_bap_entity_config_t cfg = make_default_cfg(10, NR_BAP_ROLE_IAB_DU);
  const nr_bap_entity_callbacks_t cbs = {mock_tx_rlc_cb, mock_rx_tun_cb, &kMockCtrlCbs, &ctx};
  ASSERT_EQ(nr_bap_entity_init(&ent, &cfg, &cbs), 0);
  ASSERT_EQ(nr_bap_entity_add_child_peer(&ent, 50), 0);
  ASSERT_EQ(nr_bap_entity_set_local_bh_rlc_avail_buf_kb(&ent, 7, 128), 0);

  const uint8_t ctrl_bytes[3] = {0x10, 0x18, 0x20};
  for (uint8_t b : ctrl_bytes) {
    ASSERT_EQ(nr_bap_entity_handle_rx_pdu(&ent, NR_BAP_INVALID_ADDRESS, 0x0100, &b, 1), 0);
  }
  EXPECT_EQ(ent.num_peers, 0u);
  EXPECT_EQ(ctx.tx_pdus.size(), 0u);
  EXPECT_EQ(ctx.fc_poll_peers.size(), 0u);
  EXPECT_EQ(ctx.rlf_ind_peers.size(), 0u);
  EXPECT_EQ(ctx.rlf_rec_peers.size(), 0u);

  nr_bap_entity_destroy(&ent);
}

TEST(nr_bap_entity, periodic_fc_child_peers_and_rewritten_vs_rerouted_counters)
{
  MockEntityCtx ctx;
  nr_bap_entity_t ent;
  nr_bap_entity_config_t cfg = make_default_cfg(10, NR_BAP_ROLE_IAB_DU);
  cfg.fc_feedback_type = NR_BAP_FC_PER_BH_RLC_CH;
  cfg.fc_feedback_period_ms = 100;
  const nr_bap_entity_callbacks_t cbs = {mock_tx_rlc_cb, mock_rx_tun_cb, &kMockCtrlCbs, &ctx};
  ASSERT_EQ(nr_bap_entity_init(&ent, &cfg, &cbs), 0);

  ASSERT_EQ(nr_bap_entity_add_child_peer(&ent, 50), 0);
  ASSERT_EQ(nr_bap_entity_set_local_bh_rlc_avail_buf_kb(&ent, 7, 64), 0);

  // Periodic FC feedback emitted to child_peer 50 even before any prior RX poll
  nr_bap_entity_on_timer_tick_ms(&ent, 10);
  ASSERT_EQ(ctx.tx_pdus.size(), 1u);
  EXPECT_EQ(ctx.tx_pdus[0].next_hop, 50u);
  EXPECT_EQ(ctx.tx_pdus[0].pdu[0], 0x00u);

  // Within period (60ms) -> suppressed
  nr_bap_entity_on_timer_tick_ms(&ent, 60);
  EXPECT_EQ(ctx.tx_pdus.size(), 1u);

  // After period (110ms) -> emitted once (no duplicate)
  nr_bap_entity_on_timer_tick_ms(&ent, 110);
  EXPECT_EQ(ctx.tx_pdus.size(), 2u);

  // Separate rewritten_pdus vs rerouted_pdus counters
  const nr_bap_routing_id_t p1 = {1, 1};
  const nr_bap_routing_id_t p2 = {1, 2};
  const nr_bap_routing_id_t rw_in = {99, 1};
  ASSERT_EQ(nr_bap_entity_add_route(&ent, &p1, 20), 0);
  ASSERT_EQ(nr_bap_entity_add_route(&ent, &p2, 21), 0);
  const nr_bap_rewrite_entry_t rw = {.ingress = rw_in, .egress = p2, .non_f1_terminating = true, .valid = true};
  ASSERT_EQ(nr_bap_entity_add_rewrite(&ent, &rw), 0);
  const nr_bap_transit_map_entry_t tm21 = {NR_BAP_INVALID_ADDRESS, false, 0, 21, 201, true};
  ASSERT_EQ(nr_bap_entity_add_transit_map(&ent, &tm21), 0);

  // 1) Pure fast-rerouted PDU (link 20 down -> reroute p1 to p2 via 21): rerouted_pdus=1, rewritten_pdus=0
  ASSERT_EQ(nr_bap_entity_set_link_state(&ent, 20, false), 0);
  uint8_t pdu_reroute[7] = {0};
  const nr_bap_data_hdr_t h1 = {.routing_id = p1};
  ASSERT_EQ(nr_bap_encode_data_hdr(pdu_reroute, &h1), 0);
  ASSERT_EQ(nr_bap_entity_handle_rx_pdu(&ent, 50, 10, pdu_reroute, sizeof(pdu_reroute)), 0);

  // 2) Pure Rel-17 rewritten PDU (rw_in -> p2 via 21): rewritten_pdus=1, rerouted_pdus stays 1
  uint8_t pdu_rewrite[7] = {0};
  const nr_bap_data_hdr_t h_rw = {.routing_id = rw_in};
  ASSERT_EQ(nr_bap_encode_data_hdr(pdu_rewrite, &h_rw), 0);
  ASSERT_EQ(nr_bap_entity_handle_rx_pdu(&ent, 50, 10, pdu_rewrite, sizeof(pdu_rewrite)), 0);

  nr_bap_stats_t stats = {};
  nr_bap_entity_get_stats(&ent, &stats);
  EXPECT_EQ(stats.rerouted_pdus, 1u);
  EXPECT_EQ(stats.rewritten_pdus, 1u);

  nr_bap_entity_destroy(&ent);
}

struct TransitMockCtx {
  MockEntityCtx base;
  struct CapturedDuTransit {
    uint16_t prior_hop;
    uint16_t ingress_ch;
    uint16_t next_hop;
    uint16_t egress_ch;
    std::vector<uint8_t> pdu;
  };
  std::vector<CapturedDuTransit> du_transit;
};

int mock_tx_du_transit_cb(void *ctx,
                          uint16_t prior_hop,
                          uint16_t ingress_ch,
                          uint16_t next_hop,
                          uint16_t egress_ch,
                          const uint8_t *pdu,
                          size_t pdu_len)
{
  auto *t = static_cast<TransitMockCtx *>(ctx);
  TransitMockCtx::CapturedDuTransit cap;
  cap.prior_hop = prior_hop;
  cap.ingress_ch = ingress_ch;
  cap.next_hop = next_hop;
  cap.egress_ch = egress_ch;
  cap.pdu.assign(pdu, pdu + pdu_len);
  t->du_transit.push_back(std::move(cap));
  return 0;
}

TEST(nr_bap_entity, colocated_dl_transit_cb_bypasses_transit_map_and_rewrite)
{
  TransitMockCtx ctx;
  nr_bap_entity_t ent;
  nr_bap_entity_config_t cfg = make_default_cfg(0x002, NR_BAP_ROLE_IAB_MT);
  cfg.has_default_ul = true;
  cfg.default_ul_routing_id = {0x001, 1};
  cfg.default_ul_next_hop = 0x001;
  cfg.default_ul_bh_rlc_ch = 1;

  const nr_bap_entity_callbacks_t cbs = {
      mock_tx_rlc_cb,
      mock_rx_tun_cb,
      &kMockCtrlCbs,
      &ctx,
      mock_tx_du_transit_cb,
      nullptr,
  };
  ASSERT_EQ(nr_bap_entity_init(&ent, &cfg, &cbs), 0);

  // Add a Rel-17 rewrite rule + downstream child route, intentionally WITHOUT any transit_map entry!
  const nr_bap_rewrite_entry_t rw = {.ingress = {0x050, 2}, .egress = {0x050, 3}, .non_f1_terminating = false, .valid = true};
  ASSERT_EQ(nr_bap_entity_add_rewrite(&ent, &rw), 0);
  ASSERT_EQ(nr_bap_entity_add_route(&ent, &rw.egress, 0x050), 0);

  uint8_t dl_pdu[7] = {0};
  const nr_bap_data_hdr_t hdr = {.routing_id = {0x050, 2}};
  ASSERT_EQ(nr_bap_encode_data_hdr(dl_pdu, &hdr), 0);
  dl_pdu[3] = 0xde;
  dl_pdu[4] = 0xad;
  dl_pdu[5] = 0xbe;
  dl_pdu[6] = 0xef;

  // Must NOT fail with -ENOENT (no transit map) and MUST hand original un-rewritten PDU to tx_du_transit_cb!
  ASSERT_EQ(nr_bap_entity_handle_rx_pdu(&ent, 0x001, 1, dl_pdu, sizeof(dl_pdu)), 0);
  ASSERT_EQ(ctx.du_transit.size(), 1u);
  EXPECT_EQ(ctx.base.tx_pdus.size(), 0u);
  EXPECT_EQ(ctx.du_transit[0].prior_hop, 0x001u);
  EXPECT_EQ(ctx.du_transit[0].ingress_ch, 1u);
  EXPECT_EQ(ctx.du_transit[0].next_hop, 0x050u);
  EXPECT_EQ(ctx.du_transit[0].egress_ch, 0u);
  ASSERT_EQ(ctx.du_transit[0].pdu.size(), sizeof(dl_pdu));
  EXPECT_EQ(memcmp(ctx.du_transit[0].pdu.data(), dl_pdu, sizeof(dl_pdu)), 0);

  // Also test nr_bap_entity_send_transit_pdu() with FC credit check
  ASSERT_EQ(nr_bap_entity_set_local_bh_rlc_avail_buf_kb(&ent, 1, 128), 0);
  nr_bap_ctrl_pdu_t fb = {};
  fb.type = NR_BAP_CTRL_FC_PER_BH_RLC_CH;
  fb.num_entries = 1;
  fb.ch_entries[0] = {1, 1};
  uint8_t fbw[32] = {};
  size_t fbl = 0;
  ASSERT_EQ(nr_bap_encode_ctrl_pdu(fbw, sizeof(fbw), &fb, &fbl), 0);
  ASSERT_EQ(nr_bap_entity_handle_rx_pdu(&ent, 0x001, 0, fbw, fbl), 0);

  uint8_t ul_pdu[7] = {0};
  const nr_bap_data_hdr_t uhdr = {.routing_id = {0x001, 1}};
  ASSERT_EQ(nr_bap_encode_data_hdr(ul_pdu, &uhdr), 0);
  ASSERT_EQ(nr_bap_entity_send_transit_pdu(&ent, 0x001, 1, ul_pdu, sizeof(ul_pdu)), 0);
  ASSERT_EQ(ctx.base.tx_pdus.size(), 1u);
  EXPECT_EQ(ctx.base.tx_pdus[0].next_hop, 0x001u);
  EXPECT_EQ(ctx.base.tx_pdus[0].egress_ch, 1u);

  // Second transit PDU throttled (-EAGAIN) once credit drops to 0
  EXPECT_EQ(nr_bap_entity_send_transit_pdu(&ent, 0x001, 1, ul_pdu, sizeof(ul_pdu)), -EAGAIN);

  nr_bap_entity_destroy(&ent);
}

TEST(nr_bap_entity, ul_forwarding_with_transit_cb_respects_no_default_ul_and_alt_parent)
{
  // 1) has_default_ul == false with tx_du_transit_cb != NULL -> UL parent route with transit_map uses tx_rlc_cb
  {
    TransitMockCtx ctx;
    nr_bap_entity_t ent;
    nr_bap_entity_config_t cfg = make_default_cfg(0x002, NR_BAP_ROLE_IAB_MT);
    cfg.has_default_ul = false;
    cfg.default_ul_next_hop = 0;

    const nr_bap_entity_callbacks_t cbs = {
        mock_tx_rlc_cb,
        mock_rx_tun_cb,
        &kMockCtrlCbs,
        &ctx,
        mock_tx_du_transit_cb,
        nullptr,
    };
    ASSERT_EQ(nr_bap_entity_init(&ent, &cfg, &cbs), 0);

    const nr_bap_routing_id_t ul_id = {0x001, 1};
    ASSERT_EQ(nr_bap_entity_add_route(&ent, &ul_id, 0x001), 0);
    const nr_bap_transit_map_entry_t tmap = {NR_BAP_INVALID_ADDRESS, false, 0, 0x001, 7, true};
    ASSERT_EQ(nr_bap_entity_add_transit_map(&ent, &tmap), 0);

    uint8_t ul_pdu[7] = {0};
    const nr_bap_data_hdr_t uhdr = {.routing_id = ul_id};
    ASSERT_EQ(nr_bap_encode_data_hdr(ul_pdu, &uhdr), 0);
    ASSERT_EQ(nr_bap_entity_handle_rx_pdu(&ent, 0x002, 0, ul_pdu, sizeof(ul_pdu)), 0);

    EXPECT_EQ(ctx.du_transit.size(), 0u);
    ASSERT_EQ(ctx.base.tx_pdus.size(), 1u);
    EXPECT_EQ(ctx.base.tx_pdus[0].next_hop, 0x001u);
    EXPECT_EQ(ctx.base.tx_pdus[0].egress_ch, 7u);
    nr_bap_entity_destroy(&ent);
  }

  // 2) has_default_ul == true (default_ul_next_hop = 0x001), alternate UL parent 0x005 in transit_map -> uses tx_rlc_cb
  {
    TransitMockCtx ctx;
    nr_bap_entity_t ent;
    nr_bap_entity_config_t cfg = make_default_cfg(0x002, NR_BAP_ROLE_IAB_MT);
    cfg.has_default_ul = true;
    cfg.default_ul_routing_id = {0x001, 1};
    cfg.default_ul_next_hop = 0x001;
    cfg.default_ul_bh_rlc_ch = 1;

    const nr_bap_entity_callbacks_t cbs = {
        mock_tx_rlc_cb,
        mock_rx_tun_cb,
        &kMockCtrlCbs,
        &ctx,
        mock_tx_du_transit_cb,
        nullptr,
    };
    ASSERT_EQ(nr_bap_entity_init(&ent, &cfg, &cbs), 0);

    const nr_bap_routing_id_t alt_ul_id = {0x001, 2};
    ASSERT_EQ(nr_bap_entity_add_route(&ent, &alt_ul_id, 0x005), 0);
    const nr_bap_transit_map_entry_t alt_tmap = {NR_BAP_INVALID_ADDRESS, false, 0, 0x005, 11, true};
    ASSERT_EQ(nr_bap_entity_add_transit_map(&ent, &alt_tmap), 0);

    uint8_t ul_pdu[7] = {0};
    const nr_bap_data_hdr_t uhdr = {.routing_id = alt_ul_id};
    ASSERT_EQ(nr_bap_encode_data_hdr(ul_pdu, &uhdr), 0);
    ASSERT_EQ(nr_bap_entity_handle_rx_pdu(&ent, 0x050, 3, ul_pdu, sizeof(ul_pdu)), 0);

    EXPECT_EQ(ctx.du_transit.size(), 0u);
    ASSERT_EQ(ctx.base.tx_pdus.size(), 1u);
    EXPECT_EQ(ctx.base.tx_pdus[0].next_hop, 0x005u);
    EXPECT_EQ(ctx.base.tx_pdus[0].egress_ch, 11u);
    nr_bap_entity_destroy(&ent);
  }
}

TEST(nr_bap_entity, fc_periodic_feedback_uses_default_ul_bh_rlc_ch)
{
  MockEntityCtx ctx;
  nr_bap_entity_t ent;
  nr_bap_entity_config_t cfg = make_default_cfg(0x003, NR_BAP_ROLE_IAB_MT);
  cfg.has_default_ul = true;
  cfg.default_ul_routing_id = {0x001, 0};
  cfg.default_ul_next_hop = 0x001;
  cfg.default_ul_bh_rlc_ch = 3;
  cfg.bap_ctrl_pdu_ch = 0; // Verify fallback to default_ul_bh_rlc_ch
  cfg.fc_feedback_type = NR_BAP_FC_PER_BH_RLC_CH;
  cfg.fc_feedback_period_ms = 20;

  const nr_bap_entity_callbacks_t cbs = {mock_tx_rlc_cb, mock_rx_tun_cb, &kMockCtrlCbs, &ctx, nullptr, nullptr};
  ASSERT_EQ(nr_bap_entity_init(&ent, &cfg, &cbs), 0);
  ASSERT_EQ(nr_bap_entity_set_local_bh_rlc_avail_buf_kb(&ent, 3, 512), 0);

  nr_bap_entity_on_timer_tick_ms(&ent, 10);
  EXPECT_EQ(ctx.tx_pdus.size(), 1u);
  EXPECT_EQ(ctx.tx_pdus[0].next_hop, 0x001u);
  EXPECT_EQ(ctx.tx_pdus[0].egress_ch, 3u);

  nr_bap_entity_on_timer_tick_ms(&ent, 20);
  EXPECT_EQ(ctx.tx_pdus.size(), 1u);

  nr_bap_entity_on_timer_tick_ms(&ent, 30);
  EXPECT_EQ(ctx.tx_pdus.size(), 2u);
  EXPECT_EQ(ctx.tx_pdus[1].egress_ch, 3u);

  nr_bap_entity_destroy(&ent);
}

TEST(nr_bap_entity, pre_proc32_single_parent_ctrl_pdu_fallback)
{
  MockEntityCtx ctx;
  nr_bap_entity_t ent;
  nr_bap_entity_config_t cfg = make_default_cfg(0x003, NR_BAP_ROLE_IAB_MT);
  cfg.has_default_ul = true;
  cfg.default_ul_routing_id = {0x001, 0};
  cfg.default_ul_next_hop = 0x001;
  cfg.default_ul_bh_rlc_ch = 1;
  cfg.bap_ctrl_pdu_ch = 1;
  cfg.fc_feedback_type = NR_BAP_FC_PER_BH_RLC_CH;

  const nr_bap_entity_callbacks_t cbs = {mock_tx_rlc_cb, mock_rx_tun_cb, &kMockCtrlCbs, &ctx, nullptr, nullptr};
  ASSERT_EQ(nr_bap_entity_init(&ent, &cfg, &cbs), 0);
  const nr_bap_routing_id_t def_id = {0x001, 0};
  ASSERT_EQ(nr_bap_entity_add_route(&ent, &def_id, 0x001), 0);
  // Adding a colocated-DU downstream child route must NOT suppress pre_proc32_fallback
  const nr_bap_routing_id_t dl_child = {0x004, 0};
  ASSERT_EQ(nr_bap_entity_add_downstream_route(&ent, &dl_child, 0x004), 0);

  nr_bap_traffic_map_entry_t tmap = {};
  tmap.dst_ip = nr_bap_ip_addr_from_ipv4_be(htonl(0x0a350002u), 32);
  tmap.routing_id = def_id;
  tmap.next_hop = 0x001;
  tmap.egress_ch = 1;
  tmap.valid = true;
  ASSERT_EQ(nr_bap_entity_add_traffic_map_ip(&ent, &tmap), 0);

  // FC (avail=0 KB) from serving DU 0x002 before Proc-32 must throttle default UL peer 0x001
  nr_bap_ctrl_pdu_t fc0 = {};
  fc0.type = NR_BAP_CTRL_FC_PER_BH_RLC_CH;
  fc0.num_entries = 1;
  fc0.ch_entries[0] = {1, 0};
  uint8_t fc_wire[16] = {};
  size_t fc_len = 0;
  ASSERT_EQ(nr_bap_encode_ctrl_pdu(fc_wire, sizeof(fc_wire), &fc0, &fc_len), 0);
  ASSERT_EQ(nr_bap_entity_handle_rx_pdu(&ent, 0x002, 1, fc_wire, fc_len), 0);

  const auto pkt = make_ipv4_pkt(htonl(0x0a350302u), htonl(0x0a350002u), 0, 0);
  EXPECT_EQ(nr_bap_entity_handle_tx_sdu(&ent, pkt.data(), pkt.size()), -EAGAIN);

  // FC replenish from 0x002 opens UL TX again
  fc0.ch_entries[0] = {1, 64};
  ASSERT_EQ(nr_bap_encode_ctrl_pdu(fc_wire, sizeof(fc_wire), &fc0, &fc_len), 0);
  ASSERT_EQ(nr_bap_entity_handle_rx_pdu(&ent, 0x002, 1, fc_wire, fc_len), 0);
  EXPECT_EQ(nr_bap_entity_handle_tx_sdu(&ent, pkt.data(), pkt.size()), 0);
  EXPECT_EQ(ctx.tx_pdus.size(), 1u);

  // BH_RLF_INDICATION from 0x002 marks single default UL peer 0x001 down
  const uint8_t rlf_ind = static_cast<uint8_t>(NR_BAP_CTRL_BH_RLF_INDICATION << 3);
  ASSERT_EQ(nr_bap_entity_handle_rx_pdu(&ent, 0x002, 1, &rlf_ind, 1), 0);
  EXPECT_FALSE(nr_bap_entity_has_alternate_up_path(&ent, 0x001));
  ASSERT_EQ(ctx.rlf_ind_peers.size(), 1u);
  EXPECT_EQ(ctx.rlf_ind_peers[0], 0x001u);
  EXPECT_EQ(nr_bap_entity_handle_tx_sdu(&ent, pkt.data(), pkt.size()), -EHOSTUNREACH);

  // BH_RLF_RECOVERY_INDICATION from 0x002 brings default UL peer 0x001 back UP
  const uint8_t rlf_rec = static_cast<uint8_t>(NR_BAP_CTRL_BH_RLF_RECOVERY_INDICATION << 3);
  ASSERT_EQ(nr_bap_entity_handle_rx_pdu(&ent, 0x002, 1, &rlf_rec, 1), 0);
  EXPECT_EQ(nr_bap_entity_handle_tx_sdu(&ent, pkt.data(), pkt.size()), 0);
  EXPECT_EQ(ctx.tx_pdus.size(), 2u);

  nr_bap_entity_destroy(&ent);
}

TEST(nr_bap_entity, bh_rlf_local_reroute_vs_propagation_and_recovery)
{
  MockEntityCtx ctx;
  nr_bap_entity_t ent;
  nr_bap_entity_config_t cfg = make_default_cfg(0x002, NR_BAP_ROLE_IAB_DU);
  cfg.bap_ctrl_pdu_ch = 1;
  const nr_bap_entity_callbacks_t cbs = {mock_tx_rlc_cb, mock_rx_tun_cb, &kMockCtrlCbs, &ctx, nullptr, nullptr};
  ASSERT_EQ(nr_bap_entity_init(&ent, &cfg, &cbs), 0);

  const nr_bap_routing_id_t p1 = {0x001, 0};
  const nr_bap_routing_id_t p2 = {0x001, 1};
  ASSERT_EQ(nr_bap_entity_add_route(&ent, &p1, 0x001), 0);
  ASSERT_EQ(nr_bap_entity_add_route(&ent, &p2, 0x004), 0);
  ASSERT_EQ(nr_bap_entity_add_child_peer(&ent, 0x010), 0);

  EXPECT_TRUE(nr_bap_entity_has_alternate_up_path(&ent, 0x001));

  // Primary parent 0x001 fails while alternate parent 0x004 is UP -> local reroute, no child propagation
  const uint8_t rlf_ind = static_cast<uint8_t>(NR_BAP_CTRL_BH_RLF_INDICATION << 3);
  ASSERT_EQ(nr_bap_entity_handle_rx_pdu(&ent, 0x001, 1, &rlf_ind, 1), 0);
  EXPECT_EQ(ctx.tx_pdus.size(), 0u);

  // Alternate parent 0x004 also fails -> no alternate UP path remains -> propagate to child 0x010
  EXPECT_FALSE(nr_bap_entity_has_alternate_up_path(&ent, 0x004));
  ASSERT_EQ(nr_bap_entity_handle_rx_pdu(&ent, 0x004, 1, &rlf_ind, 1), 0);
  ASSERT_EQ(ctx.tx_pdus.size(), 1u);
  EXPECT_EQ(ctx.tx_pdus[0].next_hop, 0x010u);
  EXPECT_EQ(ctx.tx_pdus[0].pdu[0], rlf_ind);

  // Recovery on 0x004 propagates BH_RLF_RECOVERY_INDICATION downstream
  const uint8_t rlf_rec = static_cast<uint8_t>(NR_BAP_CTRL_BH_RLF_RECOVERY_INDICATION << 3);
  ASSERT_EQ(nr_bap_entity_handle_rx_pdu(&ent, 0x004, 1, &rlf_rec, 1), 0);
  ASSERT_EQ(ctx.tx_pdus.size(), 2u);
  EXPECT_EQ(ctx.tx_pdus[1].next_hop, 0x010u);
  EXPECT_EQ(ctx.tx_pdus[1].pdu[0], rlf_rec);

  nr_bap_entity_destroy(&ent);
}

TEST(nr_bap_tun, eagain_throttling_and_recovery_without_drop)
{
  MockEntityCtx ctx;
  nr_bap_entity_t ent;
  nr_bap_entity_config_t cfg = make_default_cfg(0x003, NR_BAP_ROLE_IAB_MT);
  cfg.has_default_ul = true;
  cfg.default_ul_routing_id = {0x001, 0};
  cfg.default_ul_next_hop = 0x001;
  cfg.default_ul_bh_rlc_ch = 1;
  const nr_bap_entity_callbacks_t cbs = {mock_tx_rlc_cb, mock_rx_tun_cb, &kMockCtrlCbs, &ctx, nullptr, nullptr};
  ASSERT_EQ(nr_bap_entity_init(&ent, &cfg, &cbs), 0);
  const nr_bap_routing_id_t def_id = {0x001, 0};
  ASSERT_EQ(nr_bap_entity_add_route(&ent, &def_id, 0x001), 0);
  // Adding a colocated-DU downstream child route must NOT suppress pre_proc32_fallback
  const nr_bap_routing_id_t dl_child = {0x004, 0};
  ASSERT_EQ(nr_bap_entity_add_downstream_route(&ent, &dl_child, 0x004), 0);

  nr_bap_traffic_map_entry_t tmap = {};
  tmap.dst_ip = nr_bap_ip_addr_from_ipv4_be(htonl(0x0a350002u), 32);
  tmap.routing_id = def_id;
  tmap.next_hop = 0x001;
  tmap.egress_ch = 1;
  tmap.valid = true;
  ASSERT_EQ(nr_bap_entity_add_traffic_map_ip(&ent, &tmap), 0);

  // Throttle peer 0x001 channel 1 with 0 KB available buffer
  nr_bap_ctrl_pdu_t fc0 = {};
  fc0.type = NR_BAP_CTRL_FC_PER_BH_RLC_CH;
  fc0.num_entries = 1;
  fc0.ch_entries[0] = {1, 0};
  uint8_t fc_wire[16] = {};
  size_t fc_len = 0;
  ASSERT_EQ(nr_bap_encode_ctrl_pdu(fc_wire, sizeof(fc_wire), &fc0, &fc_len), 0);
  ASSERT_EQ(nr_bap_entity_handle_rx_pdu(&ent, 0x001, 1, fc_wire, fc_len), 0);

  int sv[2] = {-1, -1};
  ASSERT_EQ(socketpair(AF_UNIX, SOCK_DGRAM, 0, sv), 0);
  fcntl(sv[0], F_SETFL, O_NONBLOCK);
  nr_bap_tun_t tun;
  ASSERT_EQ(nr_bap_tun_attach_fd(&tun, sv[0], "oaibap_test", &ent), 0);

  const auto pkt = make_ipv4_pkt(htonl(0x0a350302u), htonl(0x0a350002u), 0, 0);
  ASSERT_EQ(write(sv[1], pkt.data(), pkt.size()), static_cast<ssize_t>(pkt.size()));

  usleep(40000);
  EXPECT_EQ(ctx.tx_count.load(std::memory_order_acquire), 0u);
  EXPECT_EQ(__atomic_load_n(&tun.tun_drop_errors, __ATOMIC_RELAXED), 0u);

  // Open FC window -> reader thread recovers queued packet cleanly with zero drops
  fc0.ch_entries[0] = {1, 64};
  ASSERT_EQ(nr_bap_encode_ctrl_pdu(fc_wire, sizeof(fc_wire), &fc0, &fc_len), 0);
  ASSERT_EQ(nr_bap_entity_handle_rx_pdu(&ent, 0x001, 1, fc_wire, fc_len), 0);

  for (int i = 0; i < 50 && ctx.tx_count.load(std::memory_order_acquire) == 0u; ++i) {
    usleep(5000);
  }
  EXPECT_EQ(ctx.tx_count.load(std::memory_order_acquire), 1u);
  EXPECT_EQ(__atomic_load_n(&tun.tun_drop_errors, __ATOMIC_RELAXED), 0u);

  nr_bap_tun_destroy(&tun);
  close(sv[1]);
  nr_bap_entity_destroy(&ent);
}

TEST(nr_bap_entity, dl_transit_applies_reroute_header_rewrite)
{
  TransitMockCtx ctx;
  nr_bap_entity_t ent;
  nr_bap_entity_config_t cfg = make_default_cfg(0x002, NR_BAP_ROLE_IAB_MT);
  cfg.has_default_ul = true;
  cfg.default_ul_routing_id = {0x001, 0};
  cfg.default_ul_next_hop = 0x001;
  cfg.default_ul_bh_rlc_ch = 1;

  const nr_bap_entity_callbacks_t cbs = {
      mock_tx_rlc_cb,
      mock_rx_tun_cb,
      &kMockCtrlCbs,
      &ctx,
      mock_tx_du_transit_cb,
      nullptr,
  };
  ASSERT_EQ(nr_bap_entity_init(&ent, &cfg, &cbs), 0);

  // Primary route (0x003, path=0) -> 0x003 is DOWN; alternate route (0x003, path=5) -> 0x004 triggers local reroute
  const nr_bap_routing_id_t p0 = {0x003, 0};
  const nr_bap_routing_id_t p5 = {0x003, 5};
  ASSERT_EQ(nr_bap_entity_add_route(&ent, &p0, 0x003), 0);
  ASSERT_EQ(nr_bap_entity_add_route(&ent, &p5, 0x004), 0);
  ASSERT_EQ(nr_bap_entity_trigger_bh_rlf(&ent, 0x003), 0);

  uint8_t pdu[7] = {0};
  const nr_bap_data_hdr_t hdr = {.routing_id = p0};
  ASSERT_EQ(nr_bap_encode_data_hdr(pdu, &hdr), 0);
  pdu[3] = 0xde;
  pdu[4] = 0xad;
  pdu[5] = 0xbe;
  pdu[6] = 0xef;

  ASSERT_EQ(nr_bap_entity_handle_rx_pdu(&ent, 0x001, 1, pdu, sizeof(pdu)), 0);
  ASSERT_EQ(ctx.du_transit.size(), 1u);
  EXPECT_EQ(ctx.du_transit[0].next_hop, 0x004u);
  nr_bap_data_hdr_t out_hdr = {};
  ASSERT_EQ(nr_bap_decode_data_hdr(ctx.du_transit[0].pdu.data(), ctx.du_transit[0].pdu.size(), &out_hdr), 0);
  EXPECT_EQ(out_hdr.routing_id.bap_address, 0x003u);
  EXPECT_EQ(out_hdr.routing_id.path_id, 5u);

  nr_bap_entity_destroy(&ent);
}

TEST(nr_bap_entity, iab_mt_colocated_du_downstream_route_excluded_from_alt_up_parent)
{
  struct LocalRlfCtx {
    MockEntityCtx base;
    std::vector<std::pair<uint16_t, bool>> local_rlf_events;
  } ctx;
  auto on_local_bh_rlf_cb = [](void *raw_ctx, uint16_t peer, bool has_alt_parent) {
    auto *c = static_cast<LocalRlfCtx *>(raw_ctx);
    c->local_rlf_events.emplace_back(peer, has_alt_parent);
  };

  nr_bap_entity_t ent;
  nr_bap_entity_config_t cfg = make_default_cfg(0x002, NR_BAP_ROLE_IAB_MT);
  cfg.has_default_ul = true;
  cfg.default_ul_routing_id = {0x001, 0};
  cfg.default_ul_next_hop = 0x001;
  cfg.default_ul_bh_rlc_ch = 1;
  cfg.bap_ctrl_pdu_ch = 1;

  const nr_bap_entity_callbacks_t cbs = {
      mock_tx_rlc_cb,
      mock_rx_tun_cb,
      &kMockCtrlCbs,
      &ctx,
      nullptr,
      on_local_bh_rlf_cb,
  };
  ASSERT_EQ(nr_bap_entity_init(&ent, &cfg, &cbs), 0);

  // Primary upstream route toward Donor 0x001 via parent 0x001
  const nr_bap_routing_id_t ul_primary = {0x001, 0};
  ASSERT_EQ(nr_bap_entity_add_route(&ent, &ul_primary, 0x001), 0);

  // Colocated-DU child DL routes (0x003, 0x005): MUST NOT count as alternate upstream parent nor join child_peers!
  const nr_bap_routing_id_t dl_child_3 = {0x003, 0};
  const nr_bap_routing_id_t dl_child_5 = {0x005, 0};
  ASSERT_EQ(nr_bap_entity_add_downstream_route(&ent, &dl_child_3, 0x003), 0);
  ASSERT_EQ(nr_bap_entity_add_route(&ent, &dl_child_5, 0x005), 0);
  size_t num_child = 99u;
  size_t num_downstream = 99u;
  ASSERT_EQ(nr_bap_entity_get_peer_counts(&ent, &num_child, &num_downstream), 0);
  EXPECT_EQ(num_child, 0u);
  EXPECT_EQ(num_downstream, 1u);

  EXPECT_FALSE(nr_bap_entity_has_alternate_up_path(&ent, 0x001));
  ASSERT_EQ(nr_bap_entity_trigger_bh_rlf(&ent, 0x001), 0);
  ASSERT_EQ(ctx.local_rlf_events.size(), 1u);
  EXPECT_EQ(ctx.local_rlf_events[0].first, 0x001u);
  EXPECT_FALSE(ctx.local_rlf_events[0].second);
  EXPECT_EQ(ctx.base.tx_pdus.size(), 0u);

  // Recover 0x001 and add a real alternate upstream route toward Donor 0x001 via parent 0x004
  ASSERT_EQ(nr_bap_entity_trigger_bh_rlf_recovery(&ent, 0x001), 0);
  const nr_bap_routing_id_t ul_alt = {0x001, 1};
  ASSERT_EQ(nr_bap_entity_add_route(&ent, &ul_alt, 0x004), 0);
  EXPECT_TRUE(nr_bap_entity_has_alternate_up_path(&ent, 0x001));

  ASSERT_EQ(nr_bap_entity_trigger_bh_rlf(&ent, 0x001), 0);
  ASSERT_EQ(ctx.local_rlf_events.size(), 2u);
  EXPECT_EQ(ctx.local_rlf_events[1].first, 0x001u);
  EXPECT_TRUE(ctx.local_rlf_events[1].second);

  // Verify removing downstream route cleans downstream_peers
  ASSERT_EQ(nr_bap_entity_remove_route(&ent, &dl_child_3), 0);
  ASSERT_EQ(nr_bap_entity_get_peer_counts(&ent, nullptr, &num_downstream), 0);
  EXPECT_EQ(num_downstream, 0u);

  nr_bap_entity_destroy(&ent);
}

TEST(nr_bap_tun_miab, MultiIpTransitionAndHostRoutes)
{
  nr_bap_tun_t tun = {};
  int sv[2] = {-1, -1};
  ASSERT_EQ(socketpair(AF_UNIX, SOCK_DGRAM | SOCK_NONBLOCK, 0, sv), 0);
  nr_bap_entity_t bap = {};
  nr_bap_entity_config_t bcfg = make_default_cfg(0x002, NR_BAP_ROLE_IAB_MT);
  nr_bap_entity_callbacks_t cbs = {};
  ASSERT_EQ(nr_bap_entity_init(&bap, &bcfg, &cbs), 0);
  ASSERT_EQ(nr_bap_tun_attach_fd(&tun, sv[0], "oaibap0", &bap), 0);
  tun.dry_run_no_netlink = true;
  const int pre_fd = tun.fd;
  ASSERT_GE(pre_fd, 0);

  // Donor-1 initial IP + /32 CU-CP/CU-UP routes
  ASSERT_EQ(nr_bap_tun_add_ip_addr(&tun, "10.53.3.20", 24), 0);
  ASSERT_EQ(nr_bap_tun_replace_host_route(&tun, "10.53.1.10", "10.53.3.1"), 0);
  ASSERT_EQ(nr_bap_tun_replace_host_route(&tun, "10.53.2.11", "10.53.3.1"), 0);
  EXPECT_EQ(tun.num_addrs, 1u);
  EXPECT_EQ(tun.num_routes, 2u);

  // Make-before-break transition to Donor-2 IP 10.53.4.20 while retaining 10.53.3.20 & keeping oaibap0 fd open
  ASSERT_EQ(nr_bap_tun_transition_ip_addr(&tun, "10.53.3.20", 24, "10.53.4.20", 24, true), 0);
  EXPECT_EQ(tun.fd, pre_fd);
  EXPECT_EQ(tun.num_addrs, 2u);

  // Switch /32 routes atomically to Donor-2 gateway 10.53.4.1 and verify prefsrc update
  ASSERT_EQ(nr_bap_tun_replace_host_route(&tun, "10.53.1.10", "10.53.4.1"), 0);
  ASSERT_EQ(nr_bap_tun_replace_host_route(&tun, "10.53.2.11", "10.53.4.1"), 0);
  EXPECT_EQ(tun.num_routes, 2u);
  uint8_t gw2_bytes[4] = {};
  ASSERT_EQ(inet_pton(AF_INET, "10.53.4.1", gw2_bytes), 1);
  EXPECT_EQ(memcmp(tun.routes[0].gw_addr, gw2_bytes, 4), 0);
  EXPECT_EQ(memcmp(tun.routes[1].gw_addr, gw2_bytes, 4), 0);

  ASSERT_EQ(nr_bap_tun_update_host_routes_prefsrc(&tun, "10.53.4.20"), 0);
  uint8_t new_ip_bytes[4] = {};
  ASSERT_EQ(inet_pton(AF_INET, "10.53.4.20", new_ip_bytes), 1);
  EXPECT_TRUE(tun.routes[0].has_prefsrc);
  EXPECT_TRUE(tun.routes[1].has_prefsrc);
  EXPECT_TRUE(tun.routes[0].has_gw);
  EXPECT_TRUE(tun.routes[1].has_gw);
  EXPECT_EQ(memcmp(tun.routes[0].gw_addr, gw2_bytes, 4), 0);
  EXPECT_EQ(memcmp(tun.routes[1].gw_addr, gw2_bytes, 4), 0);
  EXPECT_EQ(memcmp(tun.routes[0].prefsrc_addr, new_ip_bytes, 4), 0);
  EXPECT_EQ(memcmp(tun.routes[1].prefsrc_addr, new_ip_bytes, 4), 0);

  // Post-handoff release of Donor-1 IP 10.53.3.20 preserves 10.53.4.20
  ASSERT_EQ(nr_bap_tun_transition_ip_addr(&tun, "10.53.3.20", 24, "10.53.4.20", 24, false), 0);
  EXPECT_EQ(tun.num_addrs, 1u);
  EXPECT_EQ(memcmp(tun.addrs[0].addr, new_ip_bytes, 4), 0);

  ASSERT_EQ(nr_bap_tun_del_host_route(&tun, "10.53.1.10"), 0);
  EXPECT_EQ(tun.num_routes, 1u);

  nr_bap_tun_destroy(&tun);
  close(sv[1]);
  nr_bap_entity_destroy(&bap);
}

TEST(nr_bap_entity, DualParentDscpSplitAndFastSubMsFailover)
{
  MockEntityCtx ctx;
  nr_bap_entity_t ent;
  nr_bap_entity_config_t cfg = make_default_cfg(0x002u, NR_BAP_ROLE_IAB_MT);
  cfg.has_default_ul = true;
  cfg.default_ul_routing_id = {0x001u, 0u};
  cfg.default_ul_next_hop = 0x001u;
  cfg.default_ul_bh_rlc_ch = 1u;
  cfg.bap_ctrl_pdu_ch = 1u;

  const nr_bap_entity_callbacks_t cbs = {
      mock_tx_rlc_cb,
      mock_rx_tun_cb,
      &kMockCtrlCbs,
      &ctx,
      nullptr,
      nullptr,
  };
  ASSERT_EQ(nr_bap_entity_init(&ent, &cfg, &cbs), 0);

  // Dual paths to Donor 0x001: path 0 via MCG parent 0x001, path 1 via SCG parent 0x004
  const nr_bap_routing_id_t rid_mcg = {0x001u, 0u};
  const nr_bap_routing_id_t rid_scg = {0x001u, 1u};
  ASSERT_EQ(nr_bap_entity_add_route(&ent, &rid_mcg, 0x001u), 0);
  ASSERT_EQ(nr_bap_entity_add_route(&ent, &rid_scg, 0x004u), 0);

  nr_bap_traffic_map_entry_t tmap_mcg = {};
  tmap_mcg.dst_ip.prefix_len = 0u;
  tmap_mcg.num_dscp = 1u;
  tmap_mcg.dscp_list[0] = 46u;
  tmap_mcg.routing_id = rid_mcg;
  tmap_mcg.next_hop = 0x001u;
  tmap_mcg.egress_ch = 1u;
  tmap_mcg.valid = true;
  ASSERT_EQ(nr_bap_entity_add_traffic_map_ip(&ent, &tmap_mcg), 0);

  nr_bap_traffic_map_entry_t tmap_scg = {};
  tmap_scg.dst_ip.prefix_len = 0u;
  tmap_scg.num_dscp = 1u;
  tmap_scg.dscp_list[0] = 0u;
  tmap_scg.routing_id = rid_scg;
  tmap_scg.next_hop = 0x004u;
  tmap_scg.egress_ch = 2u;
  tmap_scg.valid = true;
  ASSERT_EQ(nr_bap_entity_add_traffic_map_ip(&ent, &tmap_scg), 0);

  // Build minimal IPv4 packets with DSCP 46 (EF -> MCG 0x001) and DSCP 0 (BE -> SCG 0x004)
  uint8_t pkt_ef[28] = {0x45, static_cast<uint8_t>(46u << 2), 0x00, 28, 0, 1, 0, 0, 64, 17, 0, 0,
                        10,   53,                              3,    10, 10, 53, 1, 10};
  uint8_t pkt_be[28] = {0x45, 0x00, 0x00, 28, 0, 2, 0, 0, 64, 17, 0, 0, 10, 53, 4, 10, 10, 53, 2, 11};

  ASSERT_EQ(nr_bap_entity_handle_tx_sdu(&ent, pkt_ef, sizeof(pkt_ef)), 0);
  ASSERT_EQ(nr_bap_entity_handle_tx_sdu(&ent, pkt_be, sizeof(pkt_be)), 0);
  ASSERT_EQ(ctx.tx_pdus.size(), 2u);
  EXPECT_EQ(ctx.tx_pdus[0].next_hop, 0x001u);
  EXPECT_EQ(ctx.tx_pdus[1].next_hop, 0x004u);

  // Atomic BH RLF on MCG parent 0x001: immediately reroutes subsequent DSCP-46 SDU to SCG 0x004
  EXPECT_TRUE(nr_bap_entity_has_alternate_up_path(&ent, 0x001u));
  ASSERT_EQ(nr_bap_entity_trigger_bh_rlf(&ent, 0x001u), 0);
  EXPECT_FALSE(nr_bap_atomic_load(&ent.link_up[0x001u], nr_bap_mo_acquire));
  EXPECT_TRUE(nr_bap_atomic_load(&ent.link_up[0x004u], nr_bap_mo_acquire));

  ASSERT_EQ(nr_bap_entity_handle_tx_sdu(&ent, pkt_ef, sizeof(pkt_ef)), 0);
  ASSERT_EQ(ctx.tx_pdus.size(), 3u);
  EXPECT_EQ(ctx.tx_pdus[2].next_hop, 0x004u);

  // Recover MCG 0x001, then fail SCG 0x004: DSCP-0 reroutes immediately to MCG 0x001
  ASSERT_EQ(nr_bap_entity_trigger_bh_rlf_recovery(&ent, 0x001u), 0);
  EXPECT_TRUE(nr_bap_entity_has_alternate_up_path(&ent, 0x004u));
  ASSERT_EQ(nr_bap_entity_trigger_bh_rlf(&ent, 0x004u), 0);
  ASSERT_EQ(nr_bap_entity_handle_tx_sdu(&ent, pkt_be, sizeof(pkt_be)), 0);
  ASSERT_EQ(ctx.tx_pdus.size(), 4u);
  EXPECT_EQ(ctx.tx_pdus[3].next_hop, 0x001u);

  nr_bap_entity_destroy(&ent);
}

/*
 * Stage B2 (REQ-IAB-NRDC-001): Cross-donor MCG (0x001) cut with ONLY (dst=0x00a, path=1)->0x00a
 * SCG route must:
 *  1) return true from nr_bap_entity_has_alternate_up_path(ent, 0x001),
 *  2) reroute UL F1-C (10.53.1.10) & F1-U (10.53.2.11) SDUs to next_hop=0x00a in <1ms,
 *  3) rewrite the 3B BAP header to (dst=0x00a, path=1).
 */
TEST(nr_bap_entity, McgCutCrossDonorScgRouteAndHeaderRewriteFailover)
{
  MockEntityCtx ctx;
  nr_bap_entity_t ent;
  nr_bap_entity_config_t cfg = make_default_cfg(0x002u, NR_BAP_ROLE_IAB_MT);
  cfg.has_default_ul = true;
  cfg.default_ul_routing_id = {0x001u, 0u};
  cfg.default_ul_next_hop = 0x001u;
  cfg.default_ul_bh_rlc_ch = 1u;
  cfg.bap_ctrl_pdu_ch = 1u;

  const nr_bap_entity_callbacks_t cbs = {
      mock_tx_rlc_cb,
      mock_rx_tun_cb,
      &kMockCtrlCbs,
      &ctx,
      nullptr,
      nullptr,
  };
  ASSERT_EQ(nr_bap_entity_init(&ent, &cfg, &cbs), 0);

  const nr_bap_routing_id_t rid_mcg = {0x001u, 0u};
  const nr_bap_routing_id_t rid_scg = {0x00au, 1u};
  ASSERT_EQ(nr_bap_entity_add_route(&ent, &rid_mcg, 0x001u), 0);
  ASSERT_EQ(nr_bap_entity_add_route(&ent, &rid_scg, 0x00au), 0);
  ASSERT_EQ(nr_bap_entity_configure_secondary_ul(&ent, &rid_scg, 0x00au, 1u), 0);

  nr_bap_traffic_map_entry_t tmap_f1c = {};
  ASSERT_EQ(inet_pton(AF_INET, "10.53.1.10", tmap_f1c.dst_ip.bytes), 1);
  tmap_f1c.dst_ip.is_ipv6 = false;
  tmap_f1c.dst_ip.prefix_len = 32u;
  tmap_f1c.routing_id = rid_mcg;
  tmap_f1c.next_hop = 0x001u;
  tmap_f1c.egress_ch = 1u;
  tmap_f1c.valid = true;
  ASSERT_EQ(nr_bap_entity_add_traffic_map_ip(&ent, &tmap_f1c), 0);

  nr_bap_traffic_map_entry_t tmap_f1u = {};
  ASSERT_EQ(inet_pton(AF_INET, "10.53.2.11", tmap_f1u.dst_ip.bytes), 1);
  tmap_f1u.dst_ip.is_ipv6 = false;
  tmap_f1u.dst_ip.prefix_len = 32u;
  tmap_f1u.routing_id = rid_mcg;
  tmap_f1u.next_hop = 0x001u;
  tmap_f1u.egress_ch = 1u;
  tmap_f1u.valid = true;
  ASSERT_EQ(nr_bap_entity_add_traffic_map_ip(&ent, &tmap_f1u), 0);

  uint8_t pkt_f1c[28] = {0x45, 0x00, 0x00, 28, 0, 1, 0, 0, 64, 132, 0, 0, 10, 53, 3, 10, 10, 53, 1, 10};
  uint8_t pkt_f1u[28] = {0x45, 0x00, 0x00, 28, 0, 2, 0, 0, 64, 17, 0, 0, 10, 53, 3, 11, 10, 53, 2, 11};

  // Before cut: MCG path 0x001 carries both F1-C & F1-U
  ASSERT_EQ(nr_bap_entity_handle_tx_sdu(&ent, pkt_f1c, sizeof(pkt_f1c)), 0);
  ASSERT_EQ(ctx.tx_pdus.size(), 1u);
  EXPECT_EQ(ctx.tx_pdus[0].next_hop, 0x001u);

  // MCG 0x001 goes DOWN -> alternate cross-donor SCG path 0x00a MUST be detected
  EXPECT_TRUE(nr_bap_entity_has_alternate_up_path(&ent, 0x001u));
  ASSERT_EQ(nr_bap_entity_trigger_bh_rlf(&ent, 0x001u), 0);
  EXPECT_FALSE(nr_bap_atomic_load(&ent.link_up[0x001u], nr_bap_mo_acquire));
  EXPECT_TRUE(nr_bap_atomic_load(&ent.link_up[0x00au], nr_bap_mo_acquire));
  EXPECT_TRUE(nr_bap_entity_has_alternate_up_path(&ent, 0x001u));

  // UL F1-C (10.53.1.10) & F1-U (10.53.2.11) reroute via next_hop=0x00a with rewritten BAP header (0x00a, path=1)
  ASSERT_EQ(nr_bap_entity_handle_tx_sdu(&ent, pkt_f1c, sizeof(pkt_f1c)), 0);
  ASSERT_EQ(nr_bap_entity_handle_tx_sdu(&ent, pkt_f1u, sizeof(pkt_f1u)), 0);
  ASSERT_EQ(ctx.tx_pdus.size(), 3u);
  for (size_t i = 1; i <= 2; ++i) {
    EXPECT_EQ(ctx.tx_pdus[i].next_hop, 0x00au);
    EXPECT_EQ(ctx.tx_pdus[i].egress_ch, 1u);
    nr_bap_data_hdr_t hdr = {};
    ASSERT_EQ(nr_bap_decode_data_hdr(ctx.tx_pdus[i].pdu.data(), ctx.tx_pdus[i].pdu.size(), &hdr), 0);
    EXPECT_EQ(hdr.routing_id.bap_address, 0x00au);
    EXPECT_EQ(hdr.routing_id.path_id, 1u);
  }
  EXPECT_EQ(ent.stats.rerouted_pdus, 2u);

  nr_bap_entity_destroy(&ent);
}

TEST(nr_bap_entity, DscpOffloadWildcardPrefix0AndNextHopRemoval)
{
  MockEntityCtx ctx;
  nr_bap_entity_t ent;
  nr_bap_entity_config_t cfg = make_default_cfg(0x002u, NR_BAP_ROLE_IAB_MT);
  cfg.has_default_ul = true;
  cfg.default_ul_routing_id = {0x001u, 0u};
  cfg.default_ul_next_hop = 0x001u;
  cfg.default_ul_bh_rlc_ch = 1u;
  cfg.bap_ctrl_pdu_ch = 1u;

  const nr_bap_entity_callbacks_t cbs = {
      mock_tx_rlc_cb,
      mock_rx_tun_cb,
      &kMockCtrlCbs,
      &ctx,
      nullptr,
      nullptr,
  };
  ASSERT_EQ(nr_bap_entity_init(&ent, &cfg, &cbs), 0);

  const nr_bap_routing_id_t rid_mcg = {0x001u, 0u};
  const nr_bap_routing_id_t rid_scg = {0x00au, 1u};
  ASSERT_EQ(nr_bap_entity_add_route(&ent, &rid_mcg, 0x001u), 0);
  ASSERT_EQ(nr_bap_entity_add_route(&ent, &rid_scg, 0x00au), 0);
  ASSERT_EQ(nr_bap_entity_configure_secondary_ul(&ent, &rid_scg, 0x00au, 2u), 0);

  // Wildcard prefix_len=0 DSCP offload rule (EF=46, AF41=34, AF31=26) must match CU-UP 10.53.2.11!
  nr_bap_traffic_map_entry_t dscp_rule = {};
  dscp_rule.valid = true;
  dscp_rule.dst_ip.is_ipv6 = false;
  dscp_rule.dst_ip.prefix_len = 0u;
  dscp_rule.routing_id = rid_scg;
  dscp_rule.next_hop = 0x00au;
  dscp_rule.egress_ch = 2u;
  dscp_rule.num_dscp = 3u;
  dscp_rule.dscp_list[0] = 46u;
  dscp_rule.dscp_list[1] = 34u;
  dscp_rule.dscp_list[2] = 26u;
  ASSERT_EQ(nr_bap_entity_add_traffic_map_ip(&ent, &dscp_rule), 0);

  // Re-adding identical selector updates in-place instead of appending duplicate
  dscp_rule.egress_ch = 3u;
  ASSERT_EQ(nr_bap_entity_add_traffic_map_ip(&ent, &dscp_rule), 0);

  auto make_gtpu_pkt = [](uint8_t dscp) {
    std::vector<uint8_t> pkt(28, 0);
    pkt[0] = 0x45;
    pkt[1] = static_cast<uint8_t>((dscp & 0x3Fu) << 2);
    pkt[3] = 28;
    pkt[8] = 64;
    pkt[9] = 17;
    pkt[12] = 10;
    pkt[13] = 53;
    pkt[14] = 3;
    pkt[15] = 11;
    pkt[16] = 10;
    pkt[17] = 53;
    pkt[18] = 2;
    pkt[19] = 11;
    return pkt;
  };

  for (uint8_t dscp : {46u, 34u, 26u}) {
    auto p = make_gtpu_pkt(dscp);
    ASSERT_EQ(nr_bap_entity_handle_tx_sdu(&ent, p.data(), p.size()), 0);
  }
  auto p0 = make_gtpu_pkt(0u);
  ASSERT_EQ(nr_bap_entity_handle_tx_sdu(&ent, p0.data(), p0.size()), 0);

  ASSERT_EQ(ctx.tx_pdus.size(), 4u);
  for (size_t i = 0; i < 3u; ++i) {
    EXPECT_EQ(ctx.tx_pdus[i].next_hop, 0x00au);
    EXPECT_EQ(ctx.tx_pdus[i].egress_ch, 3u);
    nr_bap_data_hdr_t hdr = {};
    ASSERT_EQ(nr_bap_decode_data_hdr(ctx.tx_pdus[i].pdu.data(), ctx.tx_pdus[i].pdu.size(), &hdr), 0);
    EXPECT_EQ(hdr.routing_id.bap_address, 0x00au);
    EXPECT_EQ(hdr.routing_id.path_id, 1u);
  }
  EXPECT_EQ(ctx.tx_pdus[3].next_hop, 0x001u);
  EXPECT_EQ(ctx.tx_pdus[3].egress_ch, 1u);

  // Removing SCG traffic map by next_hop clears DSCP rule without affecting default MCG UL
  ASSERT_EQ(nr_bap_entity_remove_traffic_map_by_next_hop(&ent, 0x00au), 0);
  auto p46 = make_gtpu_pkt(46u);
  ASSERT_EQ(nr_bap_entity_handle_tx_sdu(&ent, p46.data(), p46.size()), 0);
  ASSERT_EQ(ctx.tx_pdus.size(), 5u);
  EXPECT_EQ(ctx.tx_pdus[4].next_hop, 0x001u);

  nr_bap_entity_destroy(&ent);
}

} // namespace

int main(int argc, char **argv)
{
  logInit();
  g_log->log_component[BAP].level = OAILOG_INFO;
  testing::InitGoogleTest(&argc, argv);
  const int rc = RUN_ALL_TESTS();
  logTerm();
  return rc;
}
