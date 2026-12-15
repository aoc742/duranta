/*
 * SPDX-License-Identifier: LicenseRef-CSSL-1.0
 */

#include "gtest/gtest.h"

#include <arpa/inet.h>
#include <atomic>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <type_traits>
#include <vector>

extern "C" {
#include "common/platform_types.h"
#include "common/ran_context.h"
#include "common/utils/LOG/log.h"
#include "executables/softmodem-common.h"
#include "openair2/LAYER2/NR_MAC_COMMON/nr_mac.h"
#include "openair2/LAYER2/NR_MAC_COMMON/nr_mac_iab_ce.h"
#include "openair2/LAYER2/nr_bap/nr_bap_entity.h"
#include "openair2/LAYER2/nr_rlc/nr_rlc_oai_api.h"
#include "openair2/LAYER2/nr_rlc/nr_rlc_ue_manager.h"

void nr_rlc_ms_tick(void);
}

static softmodem_params_t g_softmodem_params;
extern "C" softmodem_params_t *get_softmodem_params(void)
{
  return &g_softmodem_params;
}

/* Guard flags verifying BH-RLC bypasses PDCP/GTP-U completely */
static std::atomic<int> g_pdcp_called{0};
static std::atomic<int> g_gtpu_called{0};

extern "C" {
bool nr_pdcp_data_ind(const protocol_ctxt_t *const ctxt_pP,
                      const srb_flag_t srb_flagP,
                      const rb_id_t rb_idP,
                      const sdu_size_t sdu_buffer_sizeP,
                      uint8_t *const sdu_buffer_pP)
{
  (void)ctxt_pP;
  (void)srb_flagP;
  (void)rb_idP;
  (void)sdu_buffer_sizeP;
  free(sdu_buffer_pP);
  g_pdcp_called.fetch_add(1);
  return true;
}

int gtpv1uSendDirect(instance_t instanceP,
                     ue_id_t ue_idP,
                     int bearer_idP,
                     uint8_t *buffer_pP,
                     uint32_t buffer_lenP,
                     bool is_ul,
                     bool is_n3)
{
  (void)instanceP;
  (void)ue_idP;
  (void)bearer_idP;
  (void)buffer_pP;
  (void)buffer_lenP;
  (void)is_ul;
  (void)is_n3;
  g_gtpu_called.fetch_add(1);
  return 0;
}
}

namespace {

int bap_ops_handle_rx_pdu(void *bap_ctx, uint16_t prior_hop, uint16_t ingress_ch, const uint8_t *pdu, size_t pdu_len)
{
  return nr_bap_entity_handle_rx_pdu(static_cast<nr_bap_entity_t *>(bap_ctx), prior_hop, ingress_ch, pdu, pdu_len);
}

int bap_ops_trigger_bh_rlf(void *bap_ctx, uint16_t peer_bap_addr)
{
  return nr_bap_entity_trigger_bh_rlf(static_cast<nr_bap_entity_t *>(bap_ctx), peer_bap_addr);
}

int bap_ops_set_local_avail_buf_kb(void *bap_ctx, uint16_t ch_id, uint32_t avail_kb)
{
  return nr_bap_entity_set_local_bh_rlc_avail_buf_kb(static_cast<nr_bap_entity_t *>(bap_ctx), ch_id, avail_kb);
}

struct BapNodeCtx {
  int ue_id = 0;
  std::vector<std::vector<uint8_t>> rx_tun_sdus;
  std::vector<std::vector<uint8_t>> rlf_child_tx;
  uint16_t child_peer = 50;
};

int node_tx_rlc_cb(void *ctx, uint16_t next_hop_bap_addr, uint16_t egress_ch, const uint8_t *pdu, size_t pdu_len)
{
  auto *nc = static_cast<BapNodeCtx *>(ctx);
  if (next_hop_bap_addr == nc->child_peer) {
    nc->rlf_child_tx.emplace_back(pdu, pdu + pdu_len);
    return 0;
  }
  return nr_rlc_bh_data_req(nc->ue_id, egress_ch, pdu, pdu_len);
}

void node_rx_tun_cb(void *ctx, const uint8_t *sdu, size_t sdu_len)
{
  auto *nc = static_cast<BapNodeCtx *>(ctx);
  nc->rx_tun_sdus.emplace_back(sdu, sdu + sdu_len);
}

std::vector<uint8_t> make_ipv4_pkt(uint32_t src_be, uint32_t dst_be, uint8_t dscp)
{
  std::vector<uint8_t> pkt(24, 0);
  pkt[0] = 0x45;
  pkt[1] = static_cast<uint8_t>((dscp & 0x3Fu) << 2);
  pkt[2] = 0x00;
  pkt[3] = 0x18;
  pkt[5] = 0x01;
  pkt[8] = 64;
  pkt[9] = 17;
  memcpy(&pkt[12], &src_be, 4);
  memcpy(&pkt[16], &dst_be, 4);
  pkt[20] = 0xca;
  pkt[21] = 0xfe;
  pkt[22] = 0xba;
  pkt[23] = 0xbe;
  return pkt;
}

TEST(nr_bh_rlc_bap, bidirectional_data_ctrl_ack_and_avail_buf)
{
  g_pdcp_called.store(0);
  g_gtpu_called.store(0);

  const nr_rlc_bh_bap_ops_t ops = {
      bap_ops_handle_rx_pdu,
      bap_ops_trigger_bh_rlf,
      bap_ops_set_local_avail_buf_kb,
  };
  nr_rlc_register_bh_bap_ops(&ops);

  const int tx_ue_id = 101;
  const int rx_ue_id = 102;

  BapNodeCtx tx_ctx;
  tx_ctx.ue_id = tx_ue_id;
  BapNodeCtx rx_ctx;
  rx_ctx.ue_id = rx_ue_id;

  nr_bap_entity_t tx_bap, rx_bap;
  nr_bap_entity_config_t tx_cfg = {};
  tx_cfg.local_bap_address = 10;
  tx_cfg.role = NR_BAP_ROLE_IAB_MT;
  tx_cfg.has_default_ul = true;
  tx_cfg.default_ul_routing_id = {20, 1};
  tx_cfg.default_ul_next_hop = 20;
  tx_cfg.default_ul_bh_rlc_ch = 1;
  tx_cfg.bap_ctrl_pdu_ch = 65535;
  tx_cfg.fc_feedback_type = NR_BAP_FC_PER_BH_RLC_CH;

  nr_bap_entity_config_t rx_cfg = {};
  rx_cfg.local_bap_address = 20;
  rx_cfg.role = NR_BAP_ROLE_DONOR_DU;
  rx_cfg.bap_ctrl_pdu_ch = 65535;
  rx_cfg.fc_feedback_type = NR_BAP_FC_PER_BH_RLC_CH;

  const nr_bap_entity_callbacks_t tx_cbs = {node_tx_rlc_cb, node_rx_tun_cb, nullptr, &tx_ctx};
  const nr_bap_entity_callbacks_t rx_cbs = {node_tx_rlc_cb, node_rx_tun_cb, nullptr, &rx_ctx};
  ASSERT_EQ(nr_bap_entity_init(&tx_bap, &tx_cfg, &tx_cbs), 0);
  ASSERT_EQ(nr_bap_entity_init(&rx_bap, &rx_cfg, &rx_cbs), 0);
  ASSERT_EQ(nr_bap_entity_add_route(&tx_bap, &tx_cfg.default_ul_routing_id, 20), 0);

  // Add two BH-RLC AM channels covering min (320) and max (65855) eLCIDs
  const uint32_t tx_cap_bytes = 64u * 1024u;
  ASSERT_EQ(nr_rlc_add_bh_rlc_channel(tx_ue_id, 1, 320, 20, nullptr, &tx_bap, tx_cap_bytes), 0);
  ASSERT_EQ(nr_rlc_add_bh_rlc_channel(tx_ue_id, 65535, 65855, 20, nullptr, &tx_bap, tx_cap_bytes), 0);
  ASSERT_EQ(nr_rlc_add_bh_rlc_channel(rx_ue_id, 1, 320, 10, nullptr, &rx_bap, tx_cap_bytes), 0);
  ASSERT_EQ(nr_rlc_add_bh_rlc_channel(rx_ue_id, 65535, 65855, 10, nullptr, &rx_bap, tx_cap_bytes), 0);

  EXPECT_EQ(nr_rlc_bh_get_avail_buf_kb(tx_ue_id, 1), 64u);

  // Guard underflow in nr_mac_rlc_multi_data_req_ext when tb_sizeP <= subhdr_bytes
  {
    char tiny[8] = {0};
    tb_size_t sizes[2] = {0};
    EXPECT_EQ(nr_mac_rlc_multi_data_req_ext(0, tx_ue_id, false, 320, 4, tiny, sizes, 2, 4), 0);
    EXPECT_EQ(nr_mac_rlc_multi_data_req_ext(0, tx_ue_id, false, 320, 5, tiny, sizes, 2, 5), 0);
    EXPECT_LT(nr_mac_rlc_multi_data_req_ext(0, tx_ue_id, false, 320, 64, tiny, sizes, 2, 2), 0);
  }

  // 1) BAP Data SDU -> tx_bap -> BH-RLC ch 1 (bh_lcid=320) -> MAC multi_data_req -> RX MAC -> RX BH-RLC -> rx_bap
  const auto ip_pkt = make_ipv4_pkt(htonl(0x0a350114u), htonl(0x0a35010bu), 46);
  ASSERT_EQ(nr_bap_entity_handle_tx_sdu(&tx_bap, ip_pkt.data(), ip_pkt.size()), 0);
  EXPECT_GT(nr_rlc_tx_list_occupancy(tx_ue_id, 320), 0);

  // Verify avail_buf_kb propagated to tx_bap.local_ch_buf
  bool found_buf = false;
  for (size_t i = 0; i < tx_bap.num_local_ch_buf; ++i) {
    if (tx_bap.local_ch_buf[i].valid && tx_bap.local_ch_buf[i].ch_id == 1) {
      found_buf = true;
      EXPECT_EQ(tx_bap.local_ch_buf[i].avail_kb, nr_rlc_bh_get_avail_buf_kb(tx_ue_id, 1));
    }
  }
  EXPECT_TRUE(found_buf);

  char mac_tb[256] = {0};
  tb_size_t pdu_sizes[4] = {0};
  const int npdus = nr_mac_rlc_multi_data_req(0, tx_ue_id, false, 320, sizeof(mac_tb), mac_tb, pdu_sizes, 4);
  ASSERT_EQ(npdus, 1);
  ASSERT_GT(pdu_sizes[0], 0);

  // Pack 2-oct eLCID subheader into the 5 reserved bytes (or 4B + shift) and unpack on RX
  uint8_t rx_subpdu[256] = {0};
  const int hdr_len = nr_mac_pack_elcid2_subheader(rx_subpdu, 320u, static_cast<uint16_t>(pdu_sizes[0]));
  ASSERT_EQ(hdr_len, 4);
  memcpy(rx_subpdu + hdr_len, mac_tb + 5, static_cast<size_t>(pdu_sizes[0]));

  uint32_t dec_lcid = 0;
  uint16_t dec_sdu_len = 0, dec_hdr_len = 0;
  ASSERT_EQ(nr_mac_unpack_elcid2_subheader(
                rx_subpdu, static_cast<size_t>(hdr_len + pdu_sizes[0]), &dec_lcid, &dec_sdu_len, &dec_hdr_len),
            4);
  EXPECT_EQ(dec_lcid, 320u);

  const nr_rlc_data_ind_t ind = {
      .ch = dec_lcid,
      .buf = rx_subpdu + dec_hdr_len,
      .len = dec_sdu_len,
  };
  nr_mac_rlc_data_ind(0, rx_ue_id, false, &ind, 1);

  ASSERT_EQ(rx_ctx.rx_tun_sdus.size(), 1u);
  EXPECT_EQ(rx_ctx.rx_tun_sdus[0], ip_pkt);

  // 2) AM ACK delivery back to TX entity (exercises bh_successful_delivery without exit(1))
  char status_buf[64] = {0};
  const tbs_size_t status_len = nr_mac_rlc_data_req(0, rx_ue_id, false, 320, sizeof(status_buf), status_buf);
  ASSERT_GT(status_len, 0);
  const nr_rlc_data_ind_t ack_ind = {
      .ch = 320,
      .buf = reinterpret_cast<uint8_t *>(status_buf),
      .len = status_len,
  };
  nr_mac_rlc_data_ind(0, tx_ue_id, false, &ack_ind, 1);
  EXPECT_EQ(nr_rlc_tx_list_occupancy(tx_ue_id, 320), 0);
  EXPECT_EQ(nr_rlc_bh_get_avail_buf_kb(tx_ue_id, 1), 64u);

  // 3) BAP Control PDU (FC Feedback) over max BH eLCID 65855 (ch_id=65535)
  nr_bap_ctrl_pdu_t fc = {};
  fc.type = NR_BAP_CTRL_FC_PER_BH_RLC_CH;
  fc.num_entries = 1;
  fc.ch_entries[0] = {1, 512};
  uint8_t ctrl_wire[16] = {0};
  size_t ctrl_len = 0;
  ASSERT_EQ(nr_bap_encode_ctrl_pdu(ctrl_wire, sizeof(ctrl_wire), &fc, &ctrl_len), 0);
  ASSERT_EQ(nr_rlc_bh_data_req(tx_ue_id, 65535, ctrl_wire, ctrl_len), 0);

  char ctrl_tb[128] = {0};
  tb_size_t ctrl_sizes[2] = {0};
  ASSERT_EQ(nr_mac_rlc_multi_data_req(0, tx_ue_id, false, 65855, sizeof(ctrl_tb), ctrl_tb, ctrl_sizes, 2), 1);
  ASSERT_GT(ctrl_sizes[0], 0);
  const nr_rlc_data_ind_t ctrl_ind = {
      .ch = 65855,
      .buf = reinterpret_cast<uint8_t *>(ctrl_tb + 5),
      .len = ctrl_sizes[0],
  };
  nr_mac_rlc_data_ind(0, rx_ue_id, false, &ctrl_ind, 1);
  nr_bap_stats_t rx_stats = {};
  nr_bap_entity_get_stats(&rx_bap, &rx_stats);
  EXPECT_GE(rx_stats.rx_ctrl_pdus, 1u);

  // Verify PDCP & GTP-U were completely bypassed
  EXPECT_EQ(g_pdcp_called.load(), 0);
  EXPECT_EQ(g_gtpu_called.load(), 0);

  // Verify guarded release via nr_rlc_release_entity(ue_id, 65855)
  nr_rlc_release_entity(tx_ue_id, 65855);
  nr_rlc_release_entity(rx_ue_id, 65855);

  nr_rlc_remove_ue(tx_ue_id);
  nr_rlc_remove_ue(rx_ue_id);
  nr_bap_entity_destroy(&tx_bap);
  nr_bap_entity_destroy(&rx_bap);
}

TEST(nr_bh_rlc_bap, max_retx_triggers_bap_bh_rlf_indication)
{
  const nr_rlc_bh_bap_ops_t ops = {
      bap_ops_handle_rx_pdu,
      bap_ops_trigger_bh_rlf,
      bap_ops_set_local_avail_buf_kb,
  };
  nr_rlc_register_bh_bap_ops(&ops);

  const int ue_id = 201;
  BapNodeCtx ctx;
  ctx.ue_id = ue_id;
  ctx.child_peer = 50;

  nr_bap_entity_t bap;
  nr_bap_entity_config_t cfg = {};
  cfg.local_bap_address = 10;
  cfg.role = NR_BAP_ROLE_IAB_DU;
  cfg.bap_ctrl_pdu_ch = 65535;
  const nr_bap_entity_callbacks_t cbs = {node_tx_rlc_cb, node_rx_tun_cb, nullptr, &ctx};
  ASSERT_EQ(nr_bap_entity_init(&bap, &cfg, &cbs), 0);
  ASSERT_EQ(nr_bap_entity_add_child_peer(&bap, 50), 0);

  // Configure maxRetxThreshold = t1 (1 retx triggers max_retx_reached)
  NR_RLC_Config_t rlc_cfg = {};
  typename std::remove_reference<decltype(*rlc_cfg.choice.am)>::type am = {};
  am.ul_AM_RLC.t_PollRetransmit = NR_T_PollRetransmit_ms5;
  am.ul_AM_RLC.pollPDU = NR_PollPDU_p4;
  am.ul_AM_RLC.pollByte = NR_PollByte_kB25;
  am.ul_AM_RLC.maxRetxThreshold = NR_UL_AM_RLC__maxRetxThreshold_t1;
  am.dl_AM_RLC.t_Reassembly = NR_T_Reassembly_ms35;
  am.dl_AM_RLC.t_StatusProhibit = NR_T_StatusProhibit_ms0;
  rlc_cfg.present = NR_RLC_Config_PR_am;
  rlc_cfg.choice.am = &am;

  ASSERT_EQ(nr_rlc_add_bh_rlc_channel(ue_id, 1, 320, 20, &rlc_cfg, &bap, 32768), 0);

  // Push one SDU into TX BH-RLC
  const uint8_t payload[8] = {0x80, 0x01, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55};
  ASSERT_EQ(nr_rlc_bh_data_req(ue_id, 1, payload, sizeof(payload)), 0);

  char pdu_buf[64] = {0};
  const tbs_size_t len = nr_mac_rlc_data_req(0, ue_id, false, 320, sizeof(pdu_buf), pdu_buf);
  ASSERT_GT(len, 0);

  // 1st NACK of SN=0: retx_count goes -1 -> 0 (< maxRetxThreshold t1 == 1), queues 1st retx
  // DC=0, CPT=0, ACK_SN=1 (12-bit: 0x001), E1=1, R=0 (7 bits) => 0x00, 0x01, 0x80
  // NACK_SN=0 (12-bit), E1=0, E2=0, E3=0, R=0 => 0x00, 0x00
  uint8_t nack_sn0[5] = {0x00, 0x01, 0x80, 0x00, 0x00};
  const nr_rlc_data_ind_t nack_ind = {.ch = 320, .buf = nack_sn0, .len = sizeof(nack_sn0)};
  nr_mac_rlc_data_ind(0, ue_id, false, &nack_ind, 1);
  EXPECT_EQ(nr_bap_entity_get_bh_rlf_state(&bap, 20), NR_BAP_BH_RLF_NORMAL);

  // Transmit 1st retx (moves SN=0 from retx_list back to wait_list)
  const tbs_size_t retx_len = nr_mac_rlc_data_req(0, ue_id, false, 320, sizeof(pdu_buf), pdu_buf);
  ASSERT_GT(retx_len, 0);

  // 2nd NACK of SN=0: retx_count goes 0 -> 1 (== maxRetxThreshold t1), fires max_retx_reached
  nr_mac_rlc_data_ind(0, ue_id, false, &nack_ind, 1);

  EXPECT_EQ(nr_bap_entity_get_bh_rlf_state(&bap, 20), NR_BAP_BH_RLF_DETECTED);
  ASSERT_FALSE(ctx.rlf_child_tx.empty());
  EXPECT_EQ(ctx.rlf_child_tx[0].size(), 1u);
  EXPECT_EQ(ctx.rlf_child_tx[0][0], 0x18u);

  nr_rlc_remove_ue(ue_id);
  nr_bap_entity_destroy(&bap);
}

} // namespace

int main(int argc, char **argv)
{
  logInit();
  g_log->log_component[RLC].level = OAILOG_INFO;
  g_log->log_component[BAP].level = OAILOG_INFO;
  EXPECT_EQ(nr_rlc_module_init(NR_RLC_OP_MODE_UE), 0);
  testing::InitGoogleTest(&argc, argv);
  const int rc = RUN_ALL_TESTS();
  logTerm();
  return rc;
}
