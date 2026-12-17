/*
 * SPDX-License-Identifier: LicenseRef-CSSL-1.0
 */

#include <algorithm>
#include <cstring>
#include <type_traits>
#include <vector>
#include "gtest/gtest.h"
extern "C" {
#include "common/platform_types.h"
#include "openair2/LAYER2/NR_MAC_UE/mac_proto.h"
#include "openair2/LAYER2/NR_MAC_COMMON/nr_mac_iab_ce.h"
#include "executables/softmodem-common.h"
#include "openair2/LAYER2/nr_rlc/nr_rlc_oai_api.h"
#include "NR_BH-RLC-ChannelConfig-r16.h"
#include "NR_BH-LogicalChannelIdentity-r16.h"
#include "NR_LogicalChannelConfig.h"
#include "common/utils/ocp_itti/intertask_interface.h"

namespace {
struct MockRlcTxChannel {
  logical_chan_id_t lcid = 0;
  uint32_t bytes = 0;
  uint8_t pattern = 0;
};
struct MockRlcTxRecord {
  logical_chan_id_t lcid = 0;
  tb_size_t len = 0;
};
struct MockRlcRxRecord {
  logical_chan_id_t lcid = 0;
  std::vector<uint8_t> data;
};
struct MockRlcState {
  std::vector<MockRlcTxChannel> tx_channels;
  std::vector<MockRlcTxRecord> tx_records;
  std::vector<MockRlcRxRecord> rx_records;
  void reset()
  {
    tx_channels.clear();
    tx_records.clear();
    rx_records.clear();
  }
  void set_tx_buf(logical_chan_id_t lcid, uint32_t bytes, uint8_t pattern)
  {
    for (auto &c : tx_channels) {
      if (c.lcid == lcid) {
        c.bytes = bytes;
        c.pattern = pattern;
        return;
      }
    }
    tx_channels.push_back({lcid, bytes, pattern});
  }
};
MockRlcState g_mock_rlc;
std::vector<uint8_t> g_captured_ul_pdu;
} // namespace

static softmodem_params_t softmodem_params;
softmodem_params_t *get_softmodem_params(void)
{
  return &softmodem_params;
}
void nr_mac_rrc_ra_ind(const module_id_t mod_id, bool success)
{
  UNUSED(mod_id);
  UNUSED(success);
}
void nr_mac_rrc_msg3_ind(const module_id_t mod_id, const int rnti, bool prepare_payload)
{
  UNUSED(mod_id);
  UNUSED(rnti);
  UNUSED(prepare_payload);
}
void nr_mac_rlc_status_ind(uint16_t ue_id, frame_t frame, int n_ch, const logical_chan_id_t *ch, mac_rlc_status_resp_t *ret)
{
  UNUSED(ue_id);
  UNUSED(frame);
  for (int i = 0; i < n_ch; ++i) {
    ret[i] = {};
    for (const auto &c : g_mock_rlc.tx_channels) {
      if (c.lcid == ch[i]) {
        ret[i].bytes_in_buffer = c.bytes;
        break;
      }
    }
  }
}
void nr_mac_rrc_inactivity_timer_ind(const module_id_t mod_id)
{
  UNUSED(mod_id);
}
tbs_size_t nr_mac_rlc_data_req(const module_id_t module_idP,
                               const uint16_t ue_id,
                               const bool gnb_flagP,
                               const logical_chan_id_t channel_idP,
                               const tb_size_t tb_sizeP,
                               char *buffer_pP)
{
  UNUSED(module_idP);
  UNUSED(ue_id);
  UNUSED(gnb_flagP);
  for (auto &c : g_mock_rlc.tx_channels) {
    if (c.lcid == channel_idP && c.bytes > 0 && tb_sizeP > 0) {
      tb_size_t serve = std::min<tb_size_t>(tb_sizeP, static_cast<tb_size_t>(c.bytes));
      if (buffer_pP) {
        memset(buffer_pP, c.pattern, serve);
      }
      c.bytes -= serve;
      g_mock_rlc.tx_records.push_back({channel_idP, serve});
      return serve;
    }
  }
  return 0;
}
void nr_mac_rlc_data_ind(const module_id_t module_idP,
                         const uint16_t ue_id,
                         const bool gnb_flagP,
                         const nr_rlc_data_ind_t *data,
                         int num_data)
{
  UNUSED(module_idP);
  UNUSED(ue_id);
  UNUSED(gnb_flagP);
  for (int i = 0; i < num_data; ++i) {
    MockRlcRxRecord rec;
    rec.lcid = data[i].ch;
    if (data[i].buf && data[i].len > 0) {
      rec.data.assign(data[i].buf, data[i].buf + data[i].len);
    }
    g_mock_rlc.rx_records.push_back(std::move(rec));
  }
}
void nr_mac_rrc_verification_failed(const module_id_t mod_id)
{
  UNUSED(mod_id);
}
bool nr_rlc_activate_srb0(int ue_id,
                          void *data,
                          void (*send_initial_ul_rrc_message)(int ue_id, const uint8_t *sdu, sdu_size_t sdu_len, void *data))
{
  UNUSED(ue_id);
  UNUSED(data);
  UNUSED(send_initial_ul_rrc_message);
  return true;
}
int nr_rlc_module_init(nr_rlc_op_mode_t mode)
{
  UNUSED(mode);
  return 0;
}
MessageDef *itti_alloc_new_message(task_id_t origin_task_id, instance_t originInstance, MessagesIds message_id)
{
  UNUSED(origin_task_id);
  UNUSED(originInstance);
  UNUSED(message_id);
  return NULL;
}
int itti_send_msg_to_task(task_id_t task_id, instance_t instance, MessageDef *message)
{
  UNUSED(task_id);
  UNUSED(instance);
  UNUSED(message);
  return 0;
}
typedef uint32_t channel_t;
int8_t nr_mac_rrc_data_ind_ue(const module_id_t module_id,
                              const int CC_id,
                              const uint8_t gNB_index,
                              const int hfn,
                              const frame_t frame,
                              const int slot,
                              const rnti_t rnti,
                              const uint32_t cellid,
                              const long arfcn,
                              const channel_t channel,
                              const uint8_t *pduP,
                              const sdu_size_t pdu_len)
{
  UNUSED(module_id);
  UNUSED(CC_id);
  UNUSED(gNB_index);
  UNUSED(hfn);
  UNUSED(frame);
  UNUSED(slot);
  UNUSED(rnti);
  UNUSED(cellid);
  UNUSED(arfcn);
  UNUSED(channel);
  UNUSED(pduP);
  UNUSED(pdu_len);
  return 0;
}
bool check_csi_report_consistency(const NR_CSI_MeasConfig_t *meas)
{
  UNUSED(meas);
  return true;
}
void nr_mac_rrc_meas_ind_ue(module_id_t module_id,
                            uint32_t gNB_index,
                            uint16_t Nid_cell,
                            bool csi_meas,
                            bool is_neighboring_cell,
                            int rsrp_dBm)
{
  UNUSED(module_id);
  UNUSED(gNB_index);
  UNUSED(Nid_cell);
  UNUSED(csi_meas);
  UNUSED(is_neighboring_cell);
  UNUSED(rsrp_dBm);
}
}
#include <cstdio>
#include "common/utils/LOG/log.h"

TEST(test_init_ra, four_step_cbra)
{
  NR_UE_MAC_INST_t mac = {0};
  RA_config_t *ra = &mac.ra;
  NR_RACH_ConfigCommon_t nr_rach_ConfigCommon = {0};
  NR_RACH_ConfigGeneric_t rach_ConfigGeneric = {0};
  NR_RACH_ConfigDedicated_t rach_ConfigDedicated = {0};
  NR_UE_UL_BWP_t current_bwp = {0};
  NR_UE_DL_BWP_t dl_bwp = {0};
  mac.current_UL_BWP = &current_bwp;
  mac.current_DL_BWP = &dl_bwp;
  mac.mib_ssb = 0;
  long scs = 1;
  current_bwp.scs = scs;
  current_bwp.bwp_id = 0;
  dl_bwp.bwp_id = 0;
  current_bwp.channel_bandwidth = 40;
  nr_rach_ConfigCommon.msg1_SubcarrierSpacing = &scs;
  nr_rach_ConfigCommon.rach_ConfigGeneric = rach_ConfigGeneric;
  current_bwp.rach_ConfigCommon = &nr_rach_ConfigCommon;
  ra->rach_ConfigDedicated = &rach_ConfigDedicated;
  mac.p_Max = 23;
  mac.nr_band = 78;
  mac.frame_structure.frame_type = TDD;
  mac.frame_structure.numb_slots_frame = 20;
  mac.frequency_range = FR1;

  init_RA(&mac);

  EXPECT_EQ(mac.ra.ra_type, RA_4_STEP);
  EXPECT_EQ(mac.state, UE_PERFORMING_RA);
  EXPECT_EQ(mac.ra.RA_active, true);
  EXPECT_EQ(mac.ra.cfra, 0);
}

TEST(test_init_ra, four_step_cfra)
{
  NR_UE_MAC_INST_t mac = {0};
  RA_config_t *ra = &mac.ra;
  NR_RACH_ConfigCommon_t nr_rach_ConfigCommon = {0};
  NR_RACH_ConfigGeneric_t rach_ConfigGeneric = {0};
  NR_UE_UL_BWP_t current_bwp = {0};
  NR_UE_DL_BWP_t dl_bwp = {0};
  mac.current_UL_BWP = &current_bwp;
  mac.current_DL_BWP = &dl_bwp;
  mac.mib_ssb = 0;
  long scs = 1;
  current_bwp.scs = scs;
  current_bwp.bwp_id = 0;
  dl_bwp.bwp_id = 0;
  current_bwp.channel_bandwidth = 40;
  nr_rach_ConfigCommon.msg1_SubcarrierSpacing = &scs;
  nr_rach_ConfigCommon.rach_ConfigGeneric = rach_ConfigGeneric;
  current_bwp.rach_ConfigCommon = &nr_rach_ConfigCommon;
  mac.p_Max = 23;
  mac.nr_band = 78;
  mac.frame_structure.frame_type = TDD;
  mac.frame_structure.numb_slots_frame = 20;
  mac.frequency_range = FR1;

  NR_RACH_ConfigDedicated_t rach_ConfigDedicated = {0};
  NR_CFRA_t cfra = {0};
  rach_ConfigDedicated.cfra = &cfra;
  ra->rach_ConfigDedicated = &rach_ConfigDedicated;

  init_RA(&mac);

  EXPECT_EQ(mac.ra.ra_type, RA_4_STEP);
  EXPECT_EQ(mac.state, UE_PERFORMING_RA);
  EXPECT_EQ(mac.ra.RA_active, true);
  EXPECT_EQ(mac.ra.cfra, 1);
}

// contention-free RA on the second of two SSBs, one SSB per RO: the UE has to take the second RO
TEST(test_ra_resource_selection, four_step_cfra_second_ssb)
{
  NR_UE_MAC_INST_t mac = {0};
  RA_config_t *ra = &mac.ra;
  NR_RACH_ConfigCommon_t nr_rach_ConfigCommon = {0};
  NR_UE_UL_BWP_t current_bwp = {0};
  long scs = 0;
  current_bwp.scs = scs;
  nr_rach_ConfigCommon.msg1_SubcarrierSpacing = &scs;
  current_bwp.rach_ConfigCommon = &nr_rach_ConfigCommon;
  mac.current_UL_BWP = &current_bwp;
  mac.frame_structure.frame_type = FDD;
  mac.frame_structure.numb_slots_frame = 10;
  mac.frequency_range = FR1;
  // format 0, subframes 1 and 6: two ROs per frame
  ra->ra_config_index = 19;
  ra->num_fd_occasions = 1;
  mac.ssb_ro_preambles = (ssb_ro_preambles_t){.ssb_per_ro = 1, .preambles_per_ssb = 32};
  mac.ssb_list.nb_tx_ssb = 2;
  mac.ssb_list.nb_ssb_per_index[0] = 0;
  mac.ssb_list.nb_ssb_per_index[1] = 1;
  mac.mib_ssb = 1;

  NR_CFRA_SSB_Resource_t res[2] = {{.ssb = 0, .ra_PreambleIndex = 60}, {.ssb = 1, .ra_PreambleIndex = 61}};
  NR_CFRA_SSB_Resource_t *res_list[2] = {&res[0], &res[1]};
  NR_CFRA_t cfra = {0};
  std::remove_pointer_t<decltype(cfra.resources.choice.ssb)> ssb_res = {};
  ssb_res.ssb_ResourceList.list.array = res_list;
  ssb_res.ssb_ResourceList.list.count = 2;
  cfra.resources.present = NR_CFRA__resources_PR_ssb;
  cfra.resources.choice.ssb = &ssb_res;
  NR_RACH_ConfigDedicated_t rach_ConfigDedicated = {0};
  rach_ConfigDedicated.cfra = &cfra;
  ra->rach_ConfigDedicated = &rach_ConfigDedicated;
  ra->ra_type = RA_4_STEP;

  ra_resource_selection(&mac);

  EXPECT_EQ(ra->ra_PreambleIndex, 61);
  EXPECT_EQ(ra->ra_ssb, 1);
  EXPECT_EQ(ra->sched_ro_info.slot, 6);
  EXPECT_EQ(ra->sched_ro_info.association_period_idx, 0);
}

TEST(nr_ue_mac_ext_bsr, pre_reservation_and_post_trunc_boundary_259_to_292)
{
  NR_UE_MAC_INST_t mac = {};
  mac.scheduling_info.iab_ext_lcg_enabled = true;
  mac.scheduling_info.BSR_reporting_active = NR_BSR_TRIGGER_REGULAR;
  mac.numerology = 1;
  nr_ue_mac_default_configs(&mac);

  uint32_t lcg_bytes[NR_MAX_NUM_LCGID] = {0};
  uint32_t ext_lcg_bytes[NR_MAX_IAB_LCGID] = {0};
  for (int i = 0; i < NR_MAX_IAB_LCGID; ++i) {
    ext_lcg_bytes[i] = 1000u;
  }

  // _pre_ext reservation gap check:
  // buflen < 36 -> 0 (cannot fit 1-entry Ext Long Trunc BSR);
  // buflen in 36..291 -> reserves 36 (guarantees >= 1 entry fits);
  // buflen >= 292 -> reserves full 292 bytes (4B hdr + 32B bitmap + 256B BS).
  uint8_t buf[320] = {0};
  NR_UE_MAC_CE_INFO ce_pre = {};
  nr_ue_get_sdu_mac_ce_pre_ext(&mac, 0, 0, buf, 20u, lcg_bytes, ext_lcg_bytes, &ce_pre, 0, 23);
  EXPECT_EQ(ce_pre.pdu_end - ce_pre.end_for_tailer, 0);

  nr_ue_get_sdu_mac_ce_pre_ext(&mac, 0, 0, buf, 36u, lcg_bytes, ext_lcg_bytes, &ce_pre, 0, 23);
  EXPECT_EQ(ce_pre.pdu_end - ce_pre.end_for_tailer, 36);

  nr_ue_get_sdu_mac_ce_pre_ext(&mac, 0, 0, buf, 259u, lcg_bytes, ext_lcg_bytes, &ce_pre, 0, 23);
  EXPECT_EQ(ce_pre.pdu_end - ce_pre.end_for_tailer, 36);

  nr_ue_get_sdu_mac_ce_pre_ext(&mac, 0, 0, buf, 292u, lcg_bytes, ext_lcg_bytes, &ce_pre, 0, 23);
  EXPECT_EQ(ce_pre.pdu_end - ce_pre.end_for_tailer, 292);

  // _post packing across 258, 259 (F=0, 223 entries -> 258B), 260 (F=1, 224 entries -> 260B),
  // 291 (F=1, 255 entries -> 291B), and 292 (full Ext Long BSR, 256 entries -> 292B).
  struct Case {
    uint32_t pad;
    uint8_t expected_elcid;
    int expected_hdr_len;
    int expected_total_len;
  } cases[] = {
      {36u, UL_SCH_ELCID_EXT_LONG_TRUNC_BSR, 3, 36},
      {258u, UL_SCH_ELCID_EXT_LONG_TRUNC_BSR, 3, 258},
      {259u, UL_SCH_ELCID_EXT_LONG_TRUNC_BSR, 3, 258},
      {260u, UL_SCH_ELCID_EXT_LONG_TRUNC_BSR, 4, 260},
      {291u, UL_SCH_ELCID_EXT_LONG_TRUNC_BSR, 4, 291},
      {292u, UL_SCH_ELCID_EXT_LONG_BSR, 4, 292},
  };

  for (const auto &tc : cases) {
    memset(buf, 0, sizeof(buf));
    NR_UE_MAC_CE_INFO ce = {};
    ce.cur_ptr = buf;
    ce.pdu_end = buf + tc.pad;
    bool bsr_sent = false;
    nr_ue_get_sdu_mac_ce_post(&mac, 0, 0, &ce, lcg_bytes, ext_lcg_bytes, &bsr_sent);
    EXPECT_TRUE(bsr_sent) << "pad=" << tc.pad;
    const int written = static_cast<int>(ce.cur_ptr - buf);
    EXPECT_EQ(written, tc.expected_total_len) << "pad=" << tc.pad;
    EXPECT_LE(written, static_cast<int>(tc.pad)) << "pad=" << tc.pad;

    uint8_t elcid = 0;
    uint16_t vlen = 0, hdr_len = 0;
    ASSERT_EQ(nr_mac_unpack_elcid1_subheader(buf, static_cast<size_t>(written), true, &elcid, &vlen, &hdr_len),
              tc.expected_hdr_len)
        << "pad=" << tc.pad;
    EXPECT_EQ(elcid, tc.expected_elcid) << "pad=" << tc.pad;
    EXPECT_EQ(static_cast<int>(hdr_len + vlen), written) << "pad=" << tc.pad;

    uint8_t dec_bmp[32] = {0};
    uint8_t dec_bs[NR_MAX_IAB_LCGID] = {0};
    ASSERT_EQ(nr_mac_unpack_ext_long_bsr_ce(elcid, buf + hdr_len, vlen, dec_bmp, dec_bs), static_cast<int>(vlen))
        << "pad=" << tc.pad;
  }
}

namespace {
static int8_t mock_scheduled_response(nr_scheduled_response_t *scheduled_response)
{
  if (!scheduled_response || !scheduled_response->ul_config)
    return 0;
  fapi_nr_ul_config_request_t *ul = scheduled_response->ul_config;
  for (int i = 0; i < ul->number_pdus; ++i) {
    if (ul->ul_config_list[i].pdu_type == FAPI_NR_UL_CONFIG_TYPE_PUSCH) {
      const auto &tx = ul->ul_config_list[i].pusch_config_pdu.tx_request_body;
      if (tx.fapiTxPdu && tx.pdu_length > 0) {
        g_captured_ul_pdu.assign(tx.fapiTxPdu, tx.fapiTxPdu + tx.pdu_length);
      }
    }
  }
  return 0;
}

struct TestMacGuard {
  NR_UE_MAC_INST_t mac = {};
  NR_UE_UL_BWP_t ul_bwp = {};
  nr_ue_if_module_t if_mod = {};
  int saved_phy_test = 0;

  TestMacGuard()
  {
    g_mock_rlc.reset();
    g_captured_ul_pdu.clear();
    saved_phy_test = softmodem_params.phy_test;
    softmodem_params.phy_test = 1;

    mac.ue_id = 0;
    mac.state = UE_CONNECTED;
    mac.frame_structure.frame_type = FDD;
    mac.frame_structure.numb_slots_frame = 20;
    mac.frequency_range = FR1;
    mac.nr_band = 78;
    mac.p_Max = 23;
    ul_bwp.scs = 1;
    ul_bwp.channel_bandwidth = 40;
    ul_bwp.BWPSize = 106;
    mac.current_UL_BWP = &ul_bwp;
    if_mod.scheduled_response = mock_scheduled_response;
    mac.if_module = &if_mod;
    ue_init_config_request(&mac, mac.frame_structure.numb_slots_frame);
    nr_timer_setup(&mac.time_alignment_timer, UINT_MAX, 1);
    nr_timer_start(&mac.time_alignment_timer);
    nr_timer_setup(&mac.scheduling_info.retxBSR_Timer, 100, 1);
    nr_timer_setup(&mac.scheduling_info.periodicBSR_Timer, 100, 1);
    nr_timer_setup(&mac.scheduling_info.sr_DelayTimer, 10, 1);
  }

  ~TestMacGuard()
  {
    while (mac.lc_ordered_list.count > 0) {
      long lcid = mac.lc_ordered_list.array[0]->lcid;
      if (lcid >= NR_BH_ELCID_BASE) {
        nr_mac_release_bh_lc(&mac, static_cast<logical_chan_id_t>(lcid));
      } else {
        asn_sequence_del(&mac.lc_ordered_list, 0, 1);
      }
    }
    if (mac.ul_config_request) {
      for (int i = 0; i < mac.frame_structure.numb_slots_frame; ++i) {
        pthread_mutex_destroy(&mac.ul_config_request[i].mutex_ul_config);
      }
      free(mac.ul_config_request);
      mac.ul_config_request = nullptr;
    }
    if (mac.dl_config_request) {
      free(mac.dl_config_request);
      mac.dl_config_request = nullptr;
    }
    softmodem_params.phy_test = saved_phy_test;
    g_mock_rlc.reset();
    g_captured_ul_pdu.clear();
  }

  void push_ul_grant(frame_t frame, slot_t slot, uint32_t tb_size)
  {
    fapi_nr_ul_config_request_pdu_t *pdu = lockGet_ul_config(&mac, frame, slot, FAPI_NR_UL_CONFIG_TYPE_PUSCH);
    ASSERT_NE(pdu, nullptr);
    pdu->pusch_config_pdu.pusch_data.tb_size = tb_size;
    pdu->pusch_config_pdu.pusch_data.new_data_indicator = 1;
    pdu->pusch_config_pdu.pusch_data.harq_process_id = 0;
    pdu->pusch_config_pdu.rb_size = 20;
    pdu->pusch_config_pdu.qam_mod_order = 2;
    release_ul_config(pdu, false);
  }
};
} // namespace

// (a) NR_INVALID_LCGID == 8 collision & lcg_id == 255 for bh_lcid 320 and 65855
TEST(nr_ue_mac_iab_bh, bh_lcid_lcg8_and_lcg255_bsr_and_release)
{
  TestMacGuard g;
  ASSERT_EQ(nr_mac_register_bh_lc(&g.mac, 320, 0, 8, 1, UINT_MAX, UINT_MAX, -1), 0);
  ASSERT_EQ(nr_mac_register_bh_lc(&g.mac, 65855, 63, 255, 2, UINT_MAX, UINT_MAX, -1), 0);
  EXPECT_TRUE(g.mac.scheduling_info.iab_ext_lcg_enabled);

  const int idx320 = nr_mac_find_bh_lc_idx(&g.mac, 320);
  const int idx65855 = nr_mac_find_bh_lc_idx(&g.mac, 65855);
  ASSERT_GE(idx320, 0);
  ASSERT_GE(idx65855, 0);
  EXPECT_EQ(g.mac.scheduling_info.bh_lc_table[idx320].sched_info.LCGID, 8);
  EXPECT_EQ(g.mac.scheduling_info.bh_lc_table[idx65855].sched_info.LCGID, 255);

  // Trigger regular BSR on bh_lcid 320 (lcg_id == 8 == NR_INVALID_LCGID) without a grant
  g_mock_rlc.set_tx_buf(320, 500u, 0x3A);
  nr_uplink_indication_t ul_ind = {};
  ul_ind.frame = 1;
  ul_ind.slot = 0;
  nr_ue_ul_scheduler(&g.mac, &ul_ind);

  EXPECT_EQ(g.mac.scheduling_info.BSR_reporting_active, NR_BSR_TRIGGER_REGULAR);
  EXPECT_EQ(g.mac.scheduling_info.bh_lc_table[idx320].sched_info.LCID_buffer_remain, 500);
  EXPECT_GT(g.mac.scheduling_info.bh_lc_table[idx320].sched_info.Bj, 0);

  // Also verify retxBSR_Timer expiry in update_mac_ul_timers() re-triggers BSR for lcg_id == 8
  g.mac.scheduling_info.BSR_reporting_active = NR_BSR_TRIGGER_NONE;
  nr_timer_setup(&g.mac.scheduling_info.retxBSR_Timer, 1, 1);
  nr_timer_start(&g.mac.scheduling_info.retxBSR_Timer);
  update_mac_ul_timers(&g.mac);
  EXPECT_EQ(g.mac.scheduling_info.BSR_reporting_active, NR_BSR_TRIGGER_REGULAR);

  // Now add data on bh_lcid 65855 (lcg_id == 255) and provide a grant smaller than total data
  // so both SDUs and Extended Long BSR (0xF8) with LCG 8 and LCG 255 are emitted
  g_mock_rlc.set_tx_buf(65855, 600u, 0x5B);
  g.push_ul_grant(1, 1, 400u);
  ul_ind.frame = 1;
  ul_ind.slot = 1;
  g_captured_ul_pdu.clear();
  nr_ue_ul_scheduler(&g.mac, &ul_ind);

  ASSERT_EQ(g_captured_ul_pdu.size(), 400u);

  // Parse subPDUs: expect 2-oct eLCID 320 SDU, then Extended Long BSR (0xF8) covering LCG 8 & 255
  size_t off = 0;
  bool saw_lcid_320 = false;
  bool saw_ext_bsr = false;
  uint8_t dec_bmp[32] = {0};
  uint8_t dec_bs[NR_MAX_IAB_LCGID] = {0};
  while (off < g_captured_ul_pdu.size()) {
    uint8_t lcid6 = g_captured_ul_pdu[off] & 0x3Fu;
    if (lcid6 == UL_SCH_LCID_PADDING) {
      break;
    } else if (lcid6 == UL_SCH_LCID_EXT_2_OCT) {
      uint32_t bh_lcid = 0;
      uint16_t sdu_len = 0, hdr_len = 0;
      ASSERT_GT(nr_mac_unpack_elcid2_subheader(g_captured_ul_pdu.data() + off,
                                                g_captured_ul_pdu.size() - off,
                                                &bh_lcid,
                                                &sdu_len,
                                                &hdr_len),
                0);
      if (bh_lcid == 320u)
        saw_lcid_320 = true;
      off += hdr_len + sdu_len;
    } else if (lcid6 == UL_SCH_LCID_EXT_1_OCT) {
      uint8_t elcid = 0;
      uint16_t vlen = 0, hdr_len = 0;
      ASSERT_GT(nr_mac_unpack_elcid1_subheader(g_captured_ul_pdu.data() + off,
                                                g_captured_ul_pdu.size() - off,
                                                true,
                                                &elcid,
                                                &vlen,
                                                &hdr_len),
                0);
      if (elcid == UL_SCH_ELCID_EXT_LONG_BSR) {
        ASSERT_EQ(nr_mac_unpack_ext_long_bsr_ce(elcid, g_captured_ul_pdu.data() + off + hdr_len, vlen, dec_bmp, dec_bs),
                  static_cast<int>(vlen));
        saw_ext_bsr = true;
      }
      off += hdr_len + vlen;
    } else {
      FAIL() << "Unexpected UL LCID " << static_cast<int>(lcid6) << " at offset " << off;
    }
  }
  EXPECT_TRUE(saw_lcid_320);
  EXPECT_TRUE(saw_ext_bsr);
  EXPECT_NE(dec_bmp[8 / 8] & (1u << (8 % 8)), 0u);
  EXPECT_NE(dec_bmp[255 / 8] & (1u << (255 % 8)), 0u);
  EXPECT_GT(dec_bs[8], 0u);
  EXPECT_GT(dec_bs[255], 0u);

  // Release both BH LCs and verify cleanup
  EXPECT_EQ(nr_mac_release_bh_lc(&g.mac, 320), 0);
  EXPECT_EQ(nr_mac_release_bh_lc(&g.mac, 65855), 0);
  EXPECT_EQ(nr_mac_find_bh_lc_idx(&g.mac, 320), -1);
  EXPECT_EQ(nr_mac_find_bh_lc_idx(&g.mac, 65855), -1);
  EXPECT_EQ(g.mac.lc_ordered_list.count, 0);
}

// (b) Equal-priority multiplexing of >= 2 BH-RLC channels across tb_size=556, larger, and tiny grants
TEST(nr_ue_mac_iab_bh, equal_priority_bh_multiplexing_no_assert)
{
  const uint32_t grants[] = {556u, 593u, 1200u, 20u, 9u, 4u};
  for (uint32_t tb_size : grants) {
    TestMacGuard g;
    ASSERT_EQ(nr_mac_register_bh_lc(&g.mac, 320, 0, 8, 1, UINT_MAX, UINT_MAX, -1), 0);
    ASSERT_EQ(nr_mac_register_bh_lc(&g.mac, 321, 1, 9, 1, UINT_MAX, UINT_MAX, -1), 0);

    const int idx320 = nr_mac_find_bh_lc_idx(&g.mac, 320);
    const int idx321 = nr_mac_find_bh_lc_idx(&g.mac, 321);
    ASSERT_GE(idx320, 0);
    ASSERT_GE(idx321, 0);
    g.mac.scheduling_info.bh_lc_table[idx320].sched_info.Bj = 100000;
    g.mac.scheduling_info.bh_lc_table[idx321].sched_info.Bj = 100000;

    g_mock_rlc.set_tx_buf(320, 1000u, 0x11);
    g_mock_rlc.set_tx_buf(321, 1000u, 0x22);
    g.push_ul_grant(2, 0, tb_size);

    nr_uplink_indication_t ul_ind = {};
    ul_ind.frame = 2;
    ul_ind.slot = 0;
    g_captured_ul_pdu.clear();
    nr_ue_ul_scheduler(&g.mac, &ul_ind);

    ASSERT_EQ(g_captured_ul_pdu.size(), tb_size) << "tb_size=" << tb_size;

    // Verify every subPDU in the generated UL MAC PDU is structurally valid
    size_t off = 0;
    int bh_sdus_320 = 0;
    int bh_sdus_321 = 0;
    while (off < g_captured_ul_pdu.size()) {
      uint8_t lcid6 = g_captured_ul_pdu[off] & 0x3Fu;
      if (lcid6 == UL_SCH_LCID_PADDING) {
        break;
      } else if (lcid6 == UL_SCH_LCID_EXT_2_OCT) {
        uint32_t bh_lcid = 0;
        uint16_t sdu_len = 0, hdr_len = 0;
        ASSERT_GT(nr_mac_unpack_elcid2_subheader(g_captured_ul_pdu.data() + off,
                                                  g_captured_ul_pdu.size() - off,
                                                  &bh_lcid,
                                                  &sdu_len,
                                                  &hdr_len),
                  0)
            << "tb_size=" << tb_size << " off=" << off;
        if (bh_lcid == 320u)
          bh_sdus_320++;
        else if (bh_lcid == 321u)
          bh_sdus_321++;
        off += hdr_len + sdu_len;
      } else if (lcid6 == UL_SCH_LCID_EXT_1_OCT) {
        uint8_t elcid = 0;
        uint16_t vlen = 0, hdr_len = 0;
        ASSERT_GT(nr_mac_unpack_elcid1_subheader(g_captured_ul_pdu.data() + off,
                                                  g_captured_ul_pdu.size() - off,
                                                  true,
                                                  &elcid,
                                                  &vlen,
                                                  &hdr_len),
                  0)
            << "tb_size=" << tb_size << " off=" << off;
        off += hdr_len + vlen;
      } else {
        FAIL() << "Unexpected UL LCID " << static_cast<int>(lcid6) << " tb_size=" << tb_size;
      }
    }
    EXPECT_LE(off, g_captured_ul_pdu.size()) << "tb_size=" << tb_size;
    if (tb_size >= 556u) {
      EXPECT_GE(bh_sdus_320, 1) << "tb_size=" << tb_size;
      EXPECT_GE(bh_sdus_321, 1) << "tb_size=" << tb_size;
    }
  }
}

// (c) nr_write_ce_ulsch_pdu(has_ext_bsr) and DL demux via nr_ue_send_sdu() for 0x21 and 0x22
namespace {
struct DlIabCbCapture {
  bool t_delta_called = false;
  uint16_t t_delta_val = 0;
  bool gs_called = false;
  nr_mac_iab_guard_symbols_ce_t gs_val = {};
};
static void test_timing_delta_cb(module_id_t ue_id, uint16_t t_delta, void *ctx)
{
  UNUSED(ue_id);
  auto *cap = static_cast<DlIabCbCapture *>(ctx);
  cap->t_delta_called = true;
  cap->t_delta_val = t_delta;
}
static void test_guard_symbols_cb(module_id_t ue_id, const nr_mac_iab_guard_symbols_ce_t *gs, void *ctx)
{
  UNUSED(ue_id);
  auto *cap = static_cast<DlIabCbCapture *>(ctx);
  cap->gs_called = true;
  cap->gs_val = *gs;
}
} // namespace

TEST(nr_ue_mac_iab_bh, write_ce_ext_bsr_and_dl_demux_elcid)
{
  // 1. Test nr_write_ce_ulsch_pdu() with has_ext_bsr (F=0 and F=1)
  type_bsr_t bsr_f0 = {};
  bsr_f0.type_bsr = type_bsr_t::b_none;
  bsr_f0.has_ext_bsr = true;
  bsr_f0.ext_bsr_elcid = UL_SCH_ELCID_EXT_LONG_BSR;
  bsr_f0.ext_lcg_bitmap[8 / 8] |= (1u << (8 % 8));
  bsr_f0.ext_lcg_bsr[8] = 42;
  bsr_f0.ext_lcg_bitmap[200 / 8] |= (1u << (200 % 8));
  bsr_f0.ext_lcg_bsr[200] = 99;

  uint8_t ce_buf[320] = {0};
  int n0 = nr_write_ce_ulsch_pdu(ce_buf, nullptr, &bsr_f0, ce_buf + sizeof(ce_buf));
  ASSERT_EQ(n0, 3 + 34);
  uint8_t dec_elcid = 0;
  uint16_t dec_len = 0, dec_hdr = 0;
  ASSERT_EQ(nr_mac_unpack_elcid1_subheader(ce_buf, static_cast<size_t>(n0), true, &dec_elcid, &dec_len, &dec_hdr), 3);
  EXPECT_EQ(dec_elcid, UL_SCH_ELCID_EXT_LONG_BSR);
  EXPECT_EQ(dec_len, 34u);
  uint8_t dec_bmp[32] = {0}, dec_bs[NR_MAX_IAB_LCGID] = {0};
  ASSERT_EQ(nr_mac_unpack_ext_long_bsr_ce(dec_elcid, ce_buf + dec_hdr, dec_len, dec_bmp, dec_bs), 34);
  EXPECT_EQ(dec_bs[8], 42);
  EXPECT_EQ(dec_bs[200], 99);

  type_bsr_t bsr_f1 = {};
  bsr_f1.type_bsr = type_bsr_t::b_none;
  bsr_f1.has_ext_bsr = true;
  bsr_f1.ext_bsr_elcid = UL_SCH_ELCID_EXT_LONG_BSR;
  memset(bsr_f1.ext_lcg_bitmap, 0xFF, sizeof(bsr_f1.ext_lcg_bitmap));
  memset(bsr_f1.ext_lcg_bsr, 0x10, sizeof(bsr_f1.ext_lcg_bsr));
  int n1 = nr_write_ce_ulsch_pdu(ce_buf, nullptr, &bsr_f1, ce_buf + sizeof(ce_buf));
  ASSERT_EQ(n1, 4 + 288);
  ASSERT_EQ(nr_mac_unpack_elcid1_subheader(ce_buf, static_cast<size_t>(n1), true, &dec_elcid, &dec_len, &dec_hdr), 4);
  EXPECT_EQ(dec_elcid, UL_SCH_ELCID_EXT_LONG_BSR);
  EXPECT_EQ(dec_len, 288u);

  // 2. Test DL demux via nr_ue_send_sdu() -> nr_ue_process_mac_pdu() for 0x22 (T_delta & Guard Symbols) + 0x21 (F=0 & F=1)
  TestMacGuard g;
  DlIabCbCapture cap;
  g.mac.iab_timing_delta_cb = test_timing_delta_cb;
  g.mac.iab_provided_guard_symbols_cb = test_guard_symbols_cb;
  g.mac.iab_ce_cb_ctx = &cap;

  std::vector<uint8_t> dl_pdu;
  uint8_t tmp[8] = {0};
  // T_delta = 1199
  ASSERT_EQ(nr_mac_pack_elcid1_fixed_subheader(tmp, DL_SCH_ELCID_TIMING_DELTA), 2);
  ASSERT_EQ(nr_mac_pack_timing_delta_ce(tmp + 2, 1199u), 2);
  dl_pdu.insert(dl_pdu.end(), tmp, tmp + 4);

  // Provided Guard Symbols: cell=5, scs=1, nmb_gs={1,2,3,4,0,1,2,3}
  const uint8_t gs_arr[8] = {1, 2, 3, 4, 0, 1, 2, 3};
  ASSERT_EQ(nr_mac_pack_elcid1_fixed_subheader(tmp, DL_SCH_ELCID_PROVIDED_GUARD_SYMBOLS), 2);
  ASSERT_EQ(nr_mac_pack_guard_symbols_ce(tmp + 2, 5, 1, gs_arr), 4);
  dl_pdu.insert(dl_pdu.end(), tmp, tmp + 6);

  // 2-oct eLCID 320 (F=0, 4B)
  const uint8_t sdu320[4] = {0xDE, 0xAD, 0xBE, 0xEF};
  ASSERT_EQ(nr_mac_pack_elcid2_subheader(tmp, 320u, 4u), 4);
  dl_pdu.insert(dl_pdu.end(), tmp, tmp + 4);
  dl_pdu.insert(dl_pdu.end(), sdu320, sdu320 + 4);

  // 2-oct eLCID 65855 (F=1, 300B)
  std::vector<uint8_t> sdu65855(300u, 0xAAu);
  ASSERT_EQ(nr_mac_pack_elcid2_subheader(tmp, 65855u, 300u), 5);
  dl_pdu.insert(dl_pdu.end(), tmp, tmp + 5);
  dl_pdu.insert(dl_pdu.end(), sdu65855.begin(), sdu65855.end());

  // Padding
  dl_pdu.push_back(DL_SCH_LCID_PADDING);

  fapi_nr_rx_indication_t rx_ind = {};
  rx_ind.number_pdus = 1;
  rx_ind.rx_indication_body[0].pdu_type = FAPI_NR_RX_PDU_TYPE_DLSCH;
  rx_ind.rx_indication_body[0].pdsch_pdu.pdu = dl_pdu.data();
  rx_ind.rx_indication_body[0].pdsch_pdu.pdu_length = static_cast<uint32_t>(dl_pdu.size());
  nr_downlink_indication_t dl_info = {};
  dl_info.frame = 3;
  dl_info.slot = 2;
  dl_info.rx_ind = &rx_ind;

  nr_ue_send_sdu(&g.mac, &dl_info, 0);

  EXPECT_TRUE(g.mac.iab_t_delta_valid);
  EXPECT_EQ(g.mac.iab_t_delta_slots, 1199u);
  EXPECT_TRUE(cap.t_delta_called);
  EXPECT_EQ(cap.t_delta_val, 1199u);

  EXPECT_TRUE(g.mac.iab_provided_guard_symbols_valid);
  EXPECT_EQ(g.mac.iab_provided_guard_symbols.serving_cell_id, 5u);
  EXPECT_EQ(g.mac.iab_provided_guard_symbols.scs, 1u);
  EXPECT_EQ(memcmp(g.mac.iab_provided_guard_symbols.nmb_gs, gs_arr, 8), 0);
  EXPECT_TRUE(cap.gs_called);

  ASSERT_EQ(g_mock_rlc.rx_records.size(), 2u);
  EXPECT_EQ(g_mock_rlc.rx_records[0].lcid, 320u);
  EXPECT_EQ(g_mock_rlc.rx_records[0].data, (std::vector<uint8_t>{0xDE, 0xAD, 0xBE, 0xEF}));
  EXPECT_EQ(g_mock_rlc.rx_records[1].lcid, 65855u);
  EXPECT_EQ(g_mock_rlc.rx_records[1].data, sdu65855);
}

// (d) Reconfiguration of a BH LC to lcg_id >= 8 updates bh_lc_table[idx].lcg_id and iab_ext_lcg_enabled
TEST(nr_ue_mac_iab_bh, reconfig_bh_lc_to_ext_lcg_updates_table_and_flag)
{
  const int saved_phy_test = softmodem_params.phy_test;
  softmodem_params.phy_test = 1;
  NR_UE_MAC_INST_t *mac = get_mac_inst(0);
  if (!mac)
    mac = nr_l2_init_ue(0, 1, 0);
  ASSERT_NE(mac, nullptr);
  ue_init_config_request(mac, 20);
  mac->frame_structure.numb_slots_frame = 20;

  // Register BH LC 320 initially with legacy LCG 2 (iab_ext_lcg_enabled == false)
  mac->scheduling_info.iab_ext_lcg_enabled = false;
  ASSERT_EQ(nr_mac_register_bh_lc(mac, 320, 0, 2, 1, UINT_MAX, UINT_MAX, -1), 0);
  const int bh_idx = nr_mac_find_bh_lc_idx(mac, 320);
  ASSERT_GE(bh_idx, 0);
  EXPECT_EQ(mac->scheduling_info.bh_lc_table[bh_idx].lcg_id, 2u);
  EXPECT_FALSE(mac->scheduling_info.iab_ext_lcg_enabled);

  // Reconfigure via nr_rrc_mac_config_req_cg -> configure_logicalChannelBearer to lcg_id == 8
  long lcg8 = 8;
  NR_LogicalChannelIdentityExt_r17_t ext_lcid_320 = 320;
  NR_RLC_BearerConfig_t bearer = {};
  std::remove_pointer_t<decltype(bearer.ext2)> bearer_ext2 = {};
  bearer_ext2.logicalChannelIdentityExt_r17 = &ext_lcid_320;
  NR_LogicalChannelConfig_t lc_cfg = {};
  std::remove_pointer_t<decltype(lc_cfg.ul_SpecificParameters)> ul_params = {};
  ul_params.priority = 2;
  ul_params.prioritisedBitRate = NR_LogicalChannelConfig__ul_SpecificParameters__prioritisedBitRate_infinity;
  ul_params.bucketSizeDuration = NR_LogicalChannelConfig__ul_SpecificParameters__bucketSizeDuration_ms100;
  ul_params.logicalChannelGroup = &lcg8;
  lc_cfg.ul_SpecificParameters = &ul_params;
  bearer.logicalChannelIdentity = 1;
  bearer.ext2 = &bearer_ext2;
  bearer.mac_LogicalChannelConfig = &lc_cfg;
  NR_RLC_BearerConfig_t *bearer_arr[1] = {&bearer};
  NR_CellGroupConfig_t cg = {};
  std::remove_pointer_t<decltype(cg.rlc_BearerToAddModList)> addmod_list = {};
  addmod_list.list.array = bearer_arr;
  addmod_list.list.count = 1;
  cg.rlc_BearerToAddModList = &addmod_list;

  nr_rrc_mac_config_req_cg(0, 0, 0, 0, &cg, nullptr);

  EXPECT_EQ(mac->scheduling_info.bh_lc_table[bh_idx].lcg_id, 8u);
  EXPECT_EQ(mac->scheduling_info.bh_lc_table[bh_idx].sched_info.LCGID, 8);
  EXPECT_TRUE(mac->scheduling_info.iab_ext_lcg_enabled);

  // Reconfigure further via Rel-17 logicalChannelGroupIAB_Ext_r17 = 200
  long lcg200 = 200;
  std::remove_pointer_t<decltype(ul_params.ext2)> ul_ext2 = {};
  ul_ext2.logicalChannelGroupIAB_Ext_r17 = &lcg200;
  ul_params.ext2 = &ul_ext2;
  nr_rrc_mac_config_req_cg(0, 0, 0, 0, &cg, nullptr);

  EXPECT_EQ(mac->scheduling_info.bh_lc_table[bh_idx].lcg_id, 200u);
  EXPECT_EQ(mac->scheduling_info.bh_lc_table[bh_idx].sched_info.LCGID, 200);
  EXPECT_TRUE(mac->scheduling_info.iab_ext_lcg_enabled);

  EXPECT_EQ(nr_mac_release_bh_lc(mac, 320), 0);
  softmodem_params.phy_test = saved_phy_test;
}

// (e) BH-RLC-ChannelConfig schedulingRequestID = 0 uses PUCCH SR normally,
//     and nr_update_sr triggers RA fallback instead of dropping UL BSR when sr_id == -1
TEST(nr_ue_mac_iab_bh, sr_id_zero_uses_pucch_sr_and_minus_one_triggers_ra_fallback)
{
  // Part 1: Verify BH-RLC-ChannelConfig with schedulingRequestID = 0 populates sr_id = 0 via nr_rrc_mac_config_req_cg
  {
    const int saved_phy_test = softmodem_params.phy_test;
    softmodem_params.phy_test = 1;
    NR_UE_MAC_INST_t *mac = get_mac_inst(0);
    if (!mac)
      mac = nr_l2_init_ue(0, 1, 0);
    ASSERT_NE(mac, nullptr);
    if (!mac->dl_config_request || !mac->ul_config_request)
      ue_init_config_request(mac, 20);
    mac->frame_structure.numb_slots_frame = 20;

    uint8_t ch1_buf[2] = {0x00, 0x01};
    NR_SchedulingRequestId_t sr0 = 0;
    NR_LogicalChannelConfig_t lc_cfg = {};
    std::remove_pointer_t<decltype(lc_cfg.ul_SpecificParameters)> ul_params = {};
    ul_params.priority = 1;
    ul_params.prioritisedBitRate = NR_LogicalChannelConfig__ul_SpecificParameters__prioritisedBitRate_infinity;
    ul_params.bucketSizeDuration = NR_LogicalChannelConfig__ul_SpecificParameters__bucketSizeDuration_ms100;
    long lcg0 = 0;
    ul_params.logicalChannelGroup = &lcg0;
    ul_params.schedulingRequestID = &sr0;
    lc_cfg.ul_SpecificParameters = &ul_params;

    NR_BH_LogicalChannelIdentity_r16_t bh_lcid = {};
    bh_lcid.present = NR_BH_LogicalChannelIdentity_r16_PR_bh_LogicalChannelIdentityExt_r16;
    bh_lcid.choice.bh_LogicalChannelIdentityExt_r16 = 320;

    NR_BH_RLC_ChannelConfig_r16_t bh_ch = {};
    bh_ch.bh_RLC_ChannelID_r16.buf = ch1_buf;
    bh_ch.bh_RLC_ChannelID_r16.size = sizeof(ch1_buf);
    bh_ch.bh_RLC_ChannelID_r16.bits_unused = 0;
    bh_ch.bh_LogicalChannelIdentity_r16 = &bh_lcid;
    bh_ch.mac_LogicalChannelConfig_r16 = &lc_cfg;

    NR_BH_RLC_ChannelConfig_r16_t *bh_arr[1] = {&bh_ch};
    NR_CellGroupConfig_t cg = {};
    std::remove_pointer_t<decltype(cg.ext2)> cg_ext2 = {};
    std::remove_pointer_t<decltype(cg_ext2.bh_RLC_ChannelToAddModList_r16)> bh_list = {};
    bh_list.list.array = bh_arr;
    bh_list.list.count = 1;
    cg_ext2.bh_RLC_ChannelToAddModList_r16 = &bh_list;
    cg.ext2 = &cg_ext2;

    nr_rrc_mac_config_req_cg(0, 0, 0, 0, &cg, nullptr);

    ASSERT_GE(nr_mac_find_bh_lc_idx(mac, 320), 0);
    int found_sr_id = -99;
    for (int i = 0; i < mac->lc_ordered_list.count; ++i) {
      if (mac->lc_ordered_list.array[i]->lcid == 320) {
        found_sr_id = mac->lc_ordered_list.array[i]->sr_id;
        break;
      }
    }
    EXPECT_EQ(found_sr_id, 0);
    EXPECT_EQ(nr_mac_release_bh_lc(mac, 320), 0);
    softmodem_params.phy_test = saved_phy_test;
  }

  // Part 2: Valid sr_id = 0 with PUCCH SR resource triggers PUCCH SR normally (no RA fallback)
  {
    TestMacGuard g;
    softmodem_params.phy_test = 0;
    g.mac.crnti = 0x1234;
    ASSERT_EQ(nr_mac_register_bh_lc(&g.mac, 320, 1, 0, 1, UINT_MAX, UINT_MAX, 0), 0);

    NR_PUCCH_ResourceId_t pucch_res_id = 0;
    std::remove_pointer_t<decltype(NR_SchedulingRequestResourceConfig_t::periodicityAndOffset)> sr_period_off = {};
    sr_period_off.present = NR_SchedulingRequestResourceConfig__periodicityAndOffset_PR_sl10;
    sr_period_off.choice.sl10 = 5;
    NR_SchedulingRequestResourceConfig_t sr_res_cfg = {};
    sr_res_cfg.schedulingRequestResourceId = 1;
    sr_res_cfg.schedulingRequestID = 0;
    sr_res_cfg.resource = &pucch_res_id;
    sr_res_cfg.periodicityAndOffset = &sr_period_off;

    NR_SchedulingRequestResourceConfig_t *sr_res_arr[1] = {&sr_res_cfg};
    NR_PUCCH_Config_t pucch_cfg = {};
    std::remove_pointer_t<decltype(pucch_cfg.schedulingRequestResourceToAddModList)> sr_list = {};
    sr_list.list.array = sr_res_arr;
    sr_list.list.count = 1;
    pucch_cfg.schedulingRequestResourceToAddModList = &sr_list;
    g.ul_bwp.pucch_Config = &pucch_cfg;
    g.mac.scheduling_info.sr_info[0].active_SR_ID = true;

    g_mock_rlc.set_tx_buf(320, 200u, 0x1A);
    nr_uplink_indication_t ul_ind = {};
    ul_ind.frame = 1;
    ul_ind.slot = 0;
    nr_ue_ul_scheduler(&g.mac, &ul_ind);

    EXPECT_EQ(g.mac.scheduling_info.BSR_reporting_active, NR_BSR_TRIGGER_REGULAR);
    EXPECT_TRUE(g.mac.scheduling_info.sr_info[0].pending);
    EXPECT_FALSE(g.mac.sr_fallback_ra_triggered);
    EXPECT_EQ(g.mac.state, UE_CONNECTED);

    g.ul_bwp.pucch_Config = nullptr;
  }

  // Part 3: sr_id == -1 triggers RA fallback via nr_update_sr without dropping pending UL BSR;
  // nr_ra_succeeded() resets sr_fallback_ra_triggered so subsequent slots can retry RA if BSR remains.
  {
    TestMacGuard g;
    softmodem_params.phy_test = 0;
    g.mac.crnti = 0x1234;
    NR_RACH_ConfigCommon_t rach_cfg_common = {};
    g.ul_bwp.rach_ConfigCommon = &rach_cfg_common;
    ASSERT_EQ(nr_mac_register_bh_lc(&g.mac, 320, 1, 0, 1, UINT_MAX, UINT_MAX, -1), 0);

    g_mock_rlc.set_tx_buf(320, 256u, 0x4C);
    nr_uplink_indication_t ul_ind = {};
    ul_ind.frame = 1;
    ul_ind.slot = 0;
    nr_ue_ul_scheduler(&g.mac, &ul_ind);

    EXPECT_EQ(g.mac.scheduling_info.BSR_reporting_active, NR_BSR_TRIGGER_REGULAR);
    EXPECT_EQ(g.mac.scheduling_info.regularBSR_trigger_lcid, 320);
    EXPECT_TRUE(g.mac.sr_fallback_ra_triggered);
    EXPECT_EQ(g.mac.state, UE_PERFORMING_RA);
    EXPECT_TRUE(g.mac.msg3_C_RNTI);

    // Complete RA without an UL grant yet: nr_ra_succeeded() resets sr_fallback_ra_triggered
    // while keeping pending Regular BSR intact, allowing clean RA retry if no UL grant arrives.
    nr_ra_succeeded(&g.mac, 1, 1);
    EXPECT_EQ(g.mac.state, UE_CONNECTED);
    EXPECT_FALSE(g.mac.sr_fallback_ra_triggered);
    EXPECT_EQ(g.mac.scheduling_info.BSR_reporting_active, NR_BSR_TRIGGER_REGULAR);

    ul_ind.frame = 1;
    ul_ind.slot = 1;
    nr_ue_ul_scheduler(&g.mac, &ul_ind);
    EXPECT_EQ(g.mac.state, UE_PERFORMING_RA);
    EXPECT_TRUE(g.mac.sr_fallback_ra_triggered);
    EXPECT_EQ(g.mac.scheduling_info.BSR_reporting_active, NR_BSR_TRIGGER_REGULAR);

    // Complete RA and receive UL grant: BSR/data transmitted, clearing BSR and sr_fallback_ra_triggered
    nr_ra_succeeded(&g.mac, 1, 2);
    EXPECT_FALSE(g.mac.sr_fallback_ra_triggered);
    g.push_ul_grant(1, 2, 400u);
    ul_ind.frame = 1;
    ul_ind.slot = 2;
    g_captured_ul_pdu.clear();
    nr_ue_ul_scheduler(&g.mac, &ul_ind);
    EXPECT_EQ(g_captured_ul_pdu.size(), 400u);
    EXPECT_EQ(g.mac.scheduling_info.BSR_reporting_active, NR_BSR_TRIGGER_NONE);
    EXPECT_FALSE(g.mac.sr_fallback_ra_triggered);

    // Subsequent new data on BH-LC 320 (sr_id == -1) without grant triggers RA fallback again
    g_mock_rlc.set_tx_buf(320, 128u, 0x5D);
    ul_ind.frame = 1;
    ul_ind.slot = 3;
    nr_ue_ul_scheduler(&g.mac, &ul_ind);
    EXPECT_EQ(g.mac.scheduling_info.BSR_reporting_active, NR_BSR_TRIGGER_REGULAR);
    EXPECT_TRUE(g.mac.sr_fallback_ra_triggered);
    EXPECT_EQ(g.mac.state, UE_PERFORMING_RA);
    g.ul_bwp.rach_ConfigCommon = nullptr;
  }

  // Part 4 (M6-1): sr_id = 0 with PUCCH SR resource present, but active_SR_ID == false
  // must NOT set sr->pending = true; must fall back to RA SR instead.
  {
    TestMacGuard g;
    softmodem_params.phy_test = 0;
    g.mac.crnti = 0x1234;
    NR_RACH_ConfigCommon_t rach_cfg_common = {};
    g.ul_bwp.rach_ConfigCommon = &rach_cfg_common;
    ASSERT_EQ(nr_mac_register_bh_lc(&g.mac, 320, 1, 0, 1, UINT_MAX, UINT_MAX, 0), 0);

    NR_PUCCH_ResourceId_t pucch_res_id = 0;
    std::remove_pointer_t<decltype(NR_SchedulingRequestResourceConfig_t::periodicityAndOffset)> sr_period_off = {};
    sr_period_off.present = NR_SchedulingRequestResourceConfig__periodicityAndOffset_PR_sl10;
    sr_period_off.choice.sl10 = 5;
    NR_SchedulingRequestResourceConfig_t sr_res_cfg = {};
    sr_res_cfg.schedulingRequestResourceId = 1;
    sr_res_cfg.schedulingRequestID = 0;
    sr_res_cfg.resource = &pucch_res_id;
    sr_res_cfg.periodicityAndOffset = &sr_period_off;

    NR_SchedulingRequestResourceConfig_t *sr_res_arr[1] = {&sr_res_cfg};
    NR_PUCCH_Config_t pucch_cfg = {};
    std::remove_pointer_t<decltype(pucch_cfg.schedulingRequestResourceToAddModList)> sr_list = {};
    sr_list.list.array = sr_res_arr;
    sr_list.list.count = 1;
    pucch_cfg.schedulingRequestResourceToAddModList = &sr_list;
    g.ul_bwp.pucch_Config = &pucch_cfg;
    g.mac.scheduling_info.sr_info[0].active_SR_ID = false;

    g_mock_rlc.set_tx_buf(320, 200u, 0x2B);
    nr_uplink_indication_t ul_ind = {};
    ul_ind.frame = 1;
    ul_ind.slot = 0;
    nr_ue_ul_scheduler(&g.mac, &ul_ind);

    EXPECT_FALSE(g.mac.scheduling_info.sr_info[0].pending);
    EXPECT_TRUE(g.mac.sr_fallback_ra_triggered);
    EXPECT_EQ(g.mac.state, UE_PERFORMING_RA);
    EXPECT_EQ(g.mac.scheduling_info.BSR_reporting_active, NR_BSR_TRIGGER_REGULAR);

    g.ul_bwp.pucch_Config = nullptr;
    g.ul_bwp.rach_ConfigCommon = nullptr;
  }

  // Part 5 (M6-3): current_UL_BWP == NULL or rach_ConfigCommon == NULL does not crash or
  // invoke schedule_RA_after_SR_failure(); once restored, RA fallback triggers cleanly.
  {
    TestMacGuard g;
    softmodem_params.phy_test = 0;
    g.mac.crnti = 0x1234;
    ASSERT_EQ(nr_mac_register_bh_lc(&g.mac, 320, 1, 0, 1, UINT_MAX, UINT_MAX, -1), 0);

    // 5a: current_UL_BWP == NULL
    g.mac.current_UL_BWP = nullptr;
    g_mock_rlc.set_tx_buf(320, 128u, 0x3C);
    nr_uplink_indication_t ul_ind = {};
    ul_ind.frame = 1;
    ul_ind.slot = 0;
    nr_ue_ul_scheduler(&g.mac, &ul_ind);

    EXPECT_EQ(g.mac.state, UE_CONNECTED);
    EXPECT_FALSE(g.mac.sr_fallback_ra_triggered);
    EXPECT_EQ(g.mac.scheduling_info.BSR_reporting_active, NR_BSR_TRIGGER_REGULAR);

    // 5b: current_UL_BWP != NULL, rach_ConfigCommon == NULL
    g.mac.current_UL_BWP = &g.ul_bwp;
    g.ul_bwp.rach_ConfigCommon = nullptr;
    ul_ind.slot = 1;
    nr_ue_ul_scheduler(&g.mac, &ul_ind);

    EXPECT_EQ(g.mac.state, UE_CONNECTED);
    EXPECT_FALSE(g.mac.sr_fallback_ra_triggered);
    EXPECT_EQ(g.mac.scheduling_info.BSR_reporting_active, NR_BSR_TRIGGER_REGULAR);

    // 5c: rach_ConfigCommon restored -> RA fallback triggers cleanly
    NR_RACH_ConfigCommon_t rach_cfg_common = {};
    g.ul_bwp.rach_ConfigCommon = &rach_cfg_common;
    ul_ind.slot = 2;
    nr_ue_ul_scheduler(&g.mac, &ul_ind);

    EXPECT_TRUE(g.mac.sr_fallback_ra_triggered);
    EXPECT_EQ(g.mac.state, UE_PERFORMING_RA);
    g.ul_bwp.rach_ConfigCommon = nullptr;
  }

  // Part 6 (Phase 6/7 IAB-MT-2 reestablishment fix): When nr_ra_succeeded() runs upon C-RNTI UL grant
  // (e.g., [270.5] scheduling PUSCH at [270.9]) and an earlier UL slot [270.7] runs before [270.9],
  // nr_update_sr() must NOT trigger RA-SR fallback or call clear_ul_config_request() while the
  // pending new-tx UL-SCH grant is scheduled in mac->ul_config_request.
  {
    TestMacGuard g;
    softmodem_params.phy_test = 0;
    g.mac.crnti = 0x4604;
    NR_RACH_ConfigCommon_t rach_cfg_common = {};
    g.ul_bwp.rach_ConfigCommon = &rach_cfg_common;
    ASSERT_EQ(nr_mac_register_bh_lc(&g.mac, 320, 1, 0, 1, UINT_MAX, UINT_MAX, -1), 0);

    // Trigger initial RA-SR fallback and advance to Msg3 contention-resolution state
    g_mock_rlc.set_tx_buf(320, 200u, 0x6E);
    nr_uplink_indication_t ul_ind = {};
    ul_ind.frame = 270;
    ul_ind.slot = 0;
    nr_ue_ul_scheduler(&g.mac, &ul_ind);
    ASSERT_EQ(g.mac.state, UE_PERFORMING_RA);
    ASSERT_TRUE(g.mac.sr_fallback_ra_triggered);
    ASSERT_TRUE(g.mac.msg3_C_RNTI);
    g.mac.ra.ra_state = nrRA_WAIT_CONTENTION_RESOLUTION;

    // C-RNTI PDCCH UL grant at 270.5 resolves RA and schedules future PUSCH at 270.9
    g.push_ul_grant(270, 9, 400u);
    nr_ra_succeeded(&g.mac, 270, 5);
    ASSERT_EQ(g.mac.state, UE_CONNECTED);
    ASSERT_FALSE(g.mac.sr_fallback_ra_triggered);

    // Intermediate UL slot 270.7 runs before 270.9: must preserve 270.9 grant and stay UE_CONNECTED
    ul_ind.frame = 270;
    ul_ind.slot = 7;
    nr_ue_ul_scheduler(&g.mac, &ul_ind);
    EXPECT_EQ(g.mac.state, UE_CONNECTED);
    EXPECT_FALSE(g.mac.sr_fallback_ra_triggered);
    EXPECT_EQ(g.mac.ul_config_request[9].number_pdus, 1);

    // Target UL slot 270.9 transmits the buffered data cleanly
    ul_ind.frame = 270;
    ul_ind.slot = 9;
    g_captured_ul_pdu.clear();
    nr_ue_ul_scheduler(&g.mac, &ul_ind);
    EXPECT_EQ(g_captured_ul_pdu.size(), 400u);
    EXPECT_EQ(g.mac.scheduling_info.BSR_reporting_active, NR_BSR_TRIGGER_NONE);
    EXPECT_EQ(g.mac.state, UE_CONNECTED);
    EXPECT_FALSE(g.mac.sr_fallback_ra_triggered);

    // Conversely, a future HARQ retransmission grant (new_data_indicator == 0) is NOT a new-tx resource
    g.mac.ul_config_request[9].number_pdus = 0;
    g_mock_rlc.set_tx_buf(320, 128u, 0x7F);
    fapi_nr_ul_config_request_pdu_t *retx_pdu = lockGet_ul_config(&g.mac, 271, 9, FAPI_NR_UL_CONFIG_TYPE_PUSCH);
    ASSERT_NE(retx_pdu, nullptr);
    retx_pdu->pusch_config_pdu.pusch_data.tb_size = 400u;
    retx_pdu->pusch_config_pdu.pusch_data.new_data_indicator = 0;
    release_ul_config(retx_pdu, false);

    ul_ind.frame = 271;
    ul_ind.slot = 7;
    nr_ue_ul_scheduler(&g.mac, &ul_ind);
    EXPECT_TRUE(g.mac.sr_fallback_ra_triggered);
    EXPECT_EQ(g.mac.state, UE_PERFORMING_RA);

    g.ul_bwp.rach_ConfigCommon = nullptr;
  }
}

int main(int argc, char **argv)
{
  logInit();
  configmodule_interface_t *uniqCfg = load_configmodule(argc, argv, CONFIG_ENABLECMDLINEONLY);
  g_log->log_component[MAC].level = OAILOG_DEBUG;
  g_log->log_component[NR_MAC].level = OAILOG_DEBUG;
  testing::InitGoogleTest(&argc, argv);
  int ret = RUN_ALL_TESTS();
  end_configmodule(uniqCfg);
  return ret;
}
