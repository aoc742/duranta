/*
 * SPDX-License-Identifier: LicenseRef-CSSL-1.0
 */

#include <algorithm>
#include <cstring>
#include <type_traits>
#include <vector>
#include "gtest/gtest.h"

extern "C" {
#include "common/config/config_userapi.h"
#include "common/platform_types.h"
#include "common/utils/LOG/log.h"
#include "common/utils/ocp_itti/intertask_interface.h"
#include "executables/softmodem-common.h"
#include "nfapi/open-nFAPI/nfapi/public_inc/fapi_nr_ue_interface.h"
#include "openair2/LAYER2/NR_MAC_COMMON/nr_mac.h"
#include "openair2/LAYER2/NR_MAC_COMMON/nr_mac_common.h"
#include "openair2/LAYER2/NR_MAC_COMMON/nr_mac_iab_ce.h"
#include "openair2/LAYER2/NR_MAC_UE/mac_defs.h"
#include "openair2/LAYER2/NR_MAC_UE/mac_proto.h"
#include "openair2/LAYER2/nr_rlc/nr_rlc_oai_api.h"
#include "NR_MIB.h"
#include "NR_ControlResourceSet.h"
#include "NR_SearchSpace.h"
#include "NR_PUCCH-Config.h"
#include "NR_SchedulingRequestResourceConfig.h"
}

namespace {

softmodem_params_t g_softmodem_params;

} // namespace

extern "C" {
softmodem_params_t *get_softmodem_params(void)
{
  return &g_softmodem_params;
}
void nr_mac_rrc_ra_ind(const module_id_t mod_id, bool success)
{
  (void)mod_id;
  (void)success;
}
void nr_mac_rrc_msg3_ind(const module_id_t mod_id, const int rnti, bool prepare_payload)
{
  (void)mod_id;
  (void)rnti;
  (void)prepare_payload;
}
void nr_mac_rlc_status_ind(uint16_t ue_id, frame_t frame, int n_ch, const logical_chan_id_t *ch, mac_rlc_status_resp_t *ret)
{
  (void)ue_id;
  (void)frame;
  (void)ch;
  for (int i = 0; i < n_ch; ++i)
    ret[i] = {};
}
void nr_mac_rrc_inactivity_timer_ind(const module_id_t mod_id)
{
  (void)mod_id;
}
tbs_size_t nr_mac_rlc_data_req(const module_id_t module_idP,
                               const uint16_t ue_id,
                               const bool gnb_flagP,
                               const logical_chan_id_t channel_idP,
                               const tb_size_t tb_sizeP,
                               char *buffer_pP)
{
  (void)module_idP;
  (void)ue_id;
  (void)gnb_flagP;
  (void)channel_idP;
  (void)tb_sizeP;
  (void)buffer_pP;
  return 0;
}
void nr_mac_rlc_data_ind(const module_id_t module_idP,
                         const uint16_t ue_id,
                         const bool gnb_flagP,
                         const nr_rlc_data_ind_t *data,
                         int num_data)
{
  (void)module_idP;
  (void)ue_id;
  (void)gnb_flagP;
  (void)data;
  (void)num_data;
}
void nr_mac_rrc_verification_failed(const module_id_t mod_id)
{
  (void)mod_id;
}
bool nr_rlc_activate_srb0(int ue_id,
                          void *data,
                          void (*send_initial_ul_rrc_message)(int ue_id, const uint8_t *sdu, sdu_size_t sdu_len, void *data))
{
  (void)ue_id;
  (void)data;
  (void)send_initial_ul_rrc_message;
  return true;
}
int nr_rlc_module_init(nr_rlc_op_mode_t mode)
{
  (void)mode;
  return 0;
}
MessageDef *itti_alloc_new_message(task_id_t origin_task_id, instance_t originInstance, MessagesIds message_id)
{
  (void)origin_task_id;
  (void)originInstance;
  (void)message_id;
  return NULL;
}
int itti_send_msg_to_task(task_id_t task_id, instance_t instance, MessageDef *message)
{
  (void)task_id;
  (void)instance;
  (void)message;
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
  (void)module_id;
  (void)CC_id;
  (void)gNB_index;
  (void)hfn;
  (void)frame;
  (void)slot;
  (void)rnti;
  (void)cellid;
  (void)arfcn;
  (void)channel;
  (void)pduP;
  (void)pdu_len;
  return 0;
}
bool check_csi_report_consistency(const NR_CSI_MeasConfig_t *meas)
{
  (void)meas;
  return true;
}
void nr_mac_rrc_meas_ind_ue(module_id_t module_id,
                            uint32_t gNB_index,
                            uint16_t Nid_cell,
                            bool csi_meas,
                            bool is_neighboring_cell,
                            int rsrp_dBm)
{
  (void)module_id;
  (void)gNB_index;
  (void)Nid_cell;
  (void)csi_meas;
  (void)is_neighboring_cell;
  (void)rsrp_dBm;
}
} // extern "C"

namespace {

static uint64_t pack_ai_dci_msb(uint8_t ai_idx, uint8_t payload_bits, uint8_t pos_in_dci, uint8_t width)
{
  uint64_t v = 0;
  for (uint8_t b = 0; b < width; ++b) {
    uint8_t bit = (uint8_t)((ai_idx >> (width - 1u - b)) & 1u);
    int target_bit = (int)payload_bits - 1 - ((int)pos_in_dci + (int)b);
    if (bit && target_bit >= 0 && target_bit < 64) {
      v |= (1ULL << target_bit);
    }
  }
  return v;
}

struct IabMacCbState {
  int dci_calls = 0;
  uint8_t last_ai_idx = 0xff;
  uint16_t last_period = 0;
  uint16_t last_entries = 0;
  nr_ue_iab_tdd_slot_cfg_t eff[NR_UE_IAB_MAX_TDD_SLOTS] = {};

  int t_delta_calls = 0;
  uint16_t last_t_delta = 0;

  int provided_gs_calls = 0;
  nr_mac_iab_guard_symbols_ce_t last_gs = {};
};

void on_dci_2_5_test_cb(module_id_t ue_id,
                        uint8_t ai_idx,
                        uint16_t period_slots,
                        uint16_t num_entries,
                        const void *eff_slots,
                        void *ctx)
{
  (void)ue_id;
  auto *st = static_cast<IabMacCbState *>(ctx);
  st->dci_calls++;
  st->last_ai_idx = ai_idx;
  st->last_period = period_slots;
  st->last_entries = num_entries;
  if (eff_slots && num_entries <= NR_UE_IAB_MAX_TDD_SLOTS) {
    memcpy(st->eff, eff_slots, num_entries * sizeof(nr_ue_iab_tdd_slot_cfg_t));
  }
}

void on_timing_delta_test_cb(module_id_t ue_id, uint16_t t_delta, void *ctx)
{
  (void)ue_id;
  auto *st = static_cast<IabMacCbState *>(ctx);
  st->t_delta_calls++;
  st->last_t_delta = t_delta;
}

void on_provided_gs_test_cb(module_id_t ue_id, const nr_mac_iab_guard_symbols_ce_t *gs, void *ctx)
{
  (void)ue_id;
  auto *st = static_cast<IabMacCbState *>(ctx);
  st->provided_gs_calls++;
  if (gs)
    st->last_gs = *gs;
}

TEST(NrUeDci25Test, ExtractAndProcessDci25AllIndices)
{
  NR_UE_MAC_INST_t *mac = get_mac_inst(0);
  ASSERT_NE(mac, nullptr);
  mac->ue_id = 0;
  mac->crnti = 0x1234;

  nr_ue_iab_tdd_cfg_req_t cfg = {};
  cfg.configured = true;
  cfg.ai_rnti = 0xFFF0;
  cfg.dci_payload_size_iab = 16;
  cfg.ai_field_width_bits = 4;
  cfg.position_in_dci_ai = 2;
  cfg.ai_ss_id = 3;
  cfg.period_slots = 6;
  cfg.num_slots = 6;
  // Slot 0: HARD DL / NA
  cfg.slots[0] = {0, NR_UE_IAB_RES_HARD, NR_UE_IAB_RES_NA, NR_UE_IAB_RES_NA};
  // Slot 1: NA / NA
  cfg.slots[1] = {1, NR_UE_IAB_RES_NA, NR_UE_IAB_RES_NA, NR_UE_IAB_RES_NA};
  // Slot 2..5: SOFT
  for (uint16_t s = 2; s < 6; ++s)
    cfg.slots[s] = {s, NR_UE_IAB_RES_SOFT, NR_UE_IAB_RES_SOFT, NR_UE_IAB_RES_SOFT};

  // Combination ID 5 using TS 38.213 Table 14-1 per-slot bitmask (0b011 = DL+UL IA, 0b001 = DL IA, 0b010 = UL IA, 0b111 = all IA)
  cfg.num_ai_combs = 1;
  cfg.ai_combs[0].availability_comb_id = 5;
  cfg.ai_combs[0].num_res_availability = 6;
  cfg.ai_combs[0].res_availability[0] = 3;
  cfg.ai_combs[0].res_availability[1] = 0;
  cfg.ai_combs[0].res_availability[2] = 1; // DL IA, UL NA, F NA
  cfg.ai_combs[0].res_availability[3] = 2; // DL NA, UL IA, F NA
  cfg.ai_combs[0].res_availability[4] = 7; // all IA
  cfg.ai_combs[0].res_availability[5] = 0; // all NA

  IabMacCbState st;
  nr_rrc_mac_config_req_iab_tdd(0, &cfg);
  nr_rrc_mac_set_iab_callbacks(0, on_timing_delta_test_cb, on_provided_gs_test_cb, on_dci_2_5_test_cb, &st);

  EXPECT_EQ(get_rnti_type(mac, 0xFFF0), TYPE_AI_RNTI_);

  auto run_dci = [&](uint8_t ai_idx) {
    uint64_t raw = pack_ai_dci_msb(ai_idx, 16, 2, 4);
    fapi_nr_dci_indication_pdu_t dci = {};
    dci.rnti = 0xFFF0;
    dci.dci_format = NFAPI_NR_FORMAT_2_5;
    dci.payloadSize = 16;
    memcpy(dci.payloadBits, &raw, sizeof(raw));
    EXPECT_EQ(nr_ue_process_dci_indication_pdu(mac, 10, 0, &dci), NR_DL_DCI_FORMAT_2_5);
  };

  // AI_idx = 0: all Soft -> NA
  run_dci(0);
  ASSERT_EQ(st.dci_calls, 1);
  EXPECT_EQ(st.last_ai_idx, 0u);
  EXPECT_EQ(st.eff[0].dl_type, NR_UE_IAB_RES_HARD);
  EXPECT_EQ(st.eff[1].dl_type, NR_UE_IAB_RES_NA);
  EXPECT_EQ(st.eff[2].dl_type, NR_UE_IAB_RES_NA);
  EXPECT_EQ(st.eff[2].ul_type, NR_UE_IAB_RES_NA);

  // AI_idx = 1: all Soft -> S_IA
  run_dci(1);
  ASSERT_EQ(st.dci_calls, 2);
  EXPECT_EQ(st.last_ai_idx, 1u);
  EXPECT_EQ(st.eff[0].dl_type, NR_UE_IAB_RES_HARD);
  EXPECT_EQ(st.eff[2].dl_type, NR_UE_IAB_RES_S_IA);
  EXPECT_EQ(st.eff[2].ul_type, NR_UE_IAB_RES_S_IA);
  EXPECT_EQ(st.eff[2].flex_type, NR_UE_IAB_RES_S_IA);

  // AI_idx = 2: Soft DL -> S_IA, Soft UL -> NA
  run_dci(2);
  EXPECT_EQ(st.eff[3].dl_type, NR_UE_IAB_RES_S_IA);
  EXPECT_EQ(st.eff[3].ul_type, NR_UE_IAB_RES_NA);

  // AI_idx = 3: Soft UL -> S_IA, Soft DL -> NA
  run_dci(3);
  EXPECT_EQ(st.eff[3].dl_type, NR_UE_IAB_RES_NA);
  EXPECT_EQ(st.eff[3].ul_type, NR_UE_IAB_RES_S_IA);

  // AI_idx = 5: AvailabilityCombination per-slot Table 14-1 lookup
  run_dci(5);
  EXPECT_EQ(st.eff[2].dl_type, NR_UE_IAB_RES_S_IA);
  EXPECT_EQ(st.eff[2].ul_type, NR_UE_IAB_RES_NA);
  EXPECT_EQ(st.eff[3].dl_type, NR_UE_IAB_RES_NA);
  EXPECT_EQ(st.eff[3].ul_type, NR_UE_IAB_RES_S_IA);
  EXPECT_EQ(st.eff[4].dl_type, NR_UE_IAB_RES_S_IA);
  EXPECT_EQ(st.eff[4].flex_type, NR_UE_IAB_RES_S_IA);
  EXPECT_EQ(st.eff[5].dl_type, NR_UE_IAB_RES_NA);

  // Verify safe extraction from a compact 2-byte buffer (16 bits) without OOB reads
  uint8_t short_buf[2] = {0x00u, 0x10u}; // MSB bits [15..12] = 0b0001
  cfg.position_in_dci_ai = 0;
  nr_rrc_mac_config_req_iab_tdd(0, &cfg);
  uint8_t extracted_ai = 0xffu;
  EXPECT_TRUE(nr_extract_dci_2_5(mac, short_buf, 16, &extracted_ai));
  EXPECT_EQ(extracted_ai, 1u);
}

TEST(NrUeDci25Test, CommonSearchSpaceAiRntiDciConfiguration)
{
  NR_UE_MAC_INST_t *mac = get_mac_inst(0);
  ASSERT_NE(mac, nullptr);
  mac->ue_id = 0;
  mac->crnti = 0x1234;
  mac->state = UE_CONNECTED;
  mac->frame_structure.numb_slots_frame = 20;

  NR_MIB_t mib = {};
  mac->mib = &mib;

  NR_ControlResourceSet_t coreset = {};
  coreset.controlResourceSetId = 1;
  coreset.duration = 1;
  uint8_t fdr[6] = {0xFF, 0, 0, 0, 0, 0};
  coreset.frequencyDomainResources.buf = fdr;
  coreset.frequencyDomainResources.size = 6;
  coreset.cce_REG_MappingType.present = NR_ControlResourceSet__cce_REG_MappingType_PR_nonInterleaved;
  mac->coreset0 = &coreset;

  NR_UE_DL_BWP_t dl_bwp = {};
  dl_bwp.bwp_id = 0;
  dl_bwp.scs = 1;
  dl_bwp.BWPSize = 51;
  dl_bwp.BWPStart = 0;
  mac->current_DL_BWP = &dl_bwp;

  NR_UE_UL_BWP_t ul_bwp = {};
  ul_bwp.bwp_id = 0;
  ul_bwp.scs = 1;
  ul_bwp.BWPSize = 51;
  ul_bwp.BWPStart = 0;
  mac->current_UL_BWP = &ul_bwp;

  // Common SearchSpace dedicated to DCI 2_5 without dci_Format0_0_AndFormat1_0!
  NR_SearchSpace_t ai_ss = {};
  NR_ControlResourceSetId_t cset_id = 1;
  std::remove_pointer_t<decltype(NR_SearchSpace_t::monitoringSlotPeriodicityAndOffset)> period_off = {};
  period_off.present = NR_SearchSpace__monitoringSlotPeriodicityAndOffset_PR_sl1;
  uint8_t mon_syms[2] = {0x80, 0x00};
  BIT_STRING_t mon_bs = {mon_syms, 2, 2};
  std::remove_pointer_t<decltype(NR_SearchSpace_t::nrofCandidates)> nrof_cand = {};
  nrof_cand.aggregationLevel1 = NR_SearchSpace__nrofCandidates__aggregationLevel1_n1;
  std::remove_pointer_t<decltype(NR_SearchSpace_t::searchSpaceType)> ss_type = {};
  std::remove_pointer_t<decltype(ss_type.choice.common)> common_ss = {};
  ss_type.present = NR_SearchSpace__searchSpaceType_PR_common;
  ss_type.choice.common = &common_ss; // dci_Format0_0_AndFormat1_0 == NULL intentionally

  ai_ss.searchSpaceId = 3;
  ai_ss.controlResourceSetId = &cset_id;
  ai_ss.monitoringSlotPeriodicityAndOffset = &period_off;
  ai_ss.monitoringSymbolsWithinSlot = &mon_bs;
  ai_ss.nrofCandidates = &nrof_cand;
  ai_ss.searchSpaceType = &ss_type;

  // Fallback CSS0 for C-RNTI so AssertFatal("Atleast one CSS...") is satisfied
  NR_SearchSpace_t ss0 = ai_ss;
  std::remove_pointer_t<decltype(common_ss.dci_Format0_0_AndFormat1_0)> fmt00_10 = {};
  std::remove_pointer_t<decltype(ss_type.choice.common)> common_ss0 = {};
  common_ss0.dci_Format0_0_AndFormat1_0 = &fmt00_10;
  std::remove_pointer_t<decltype(NR_SearchSpace_t::searchSpaceType)> ss0_type = {};
  ss0_type.present = NR_SearchSpace__searchSpaceType_PR_common;
  ss0_type.choice.common = &common_ss0;
  NR_ControlResourceSetId_t cset0_id = 0;
  ss0.searchSpaceId = 0;
  ss0.controlResourceSetId = &cset0_id;
  ss0.searchSpaceType = &ss0_type;
  mac->search_space_zero = &ss0;

  NR_BWP_PDCCH_t *pdcch = &mac->config_BWP_PDCCH[0];
  pdcch->ra_SS_id = -1;
  pdcch->otherSI_SS_id = -1;
  pdcch->paging_SS_id = -1;
  pdcch->list_Coreset.array = (NR_ControlResourceSet_t **)calloc(1, sizeof(NR_ControlResourceSet_t *));
  pdcch->list_Coreset.array[0] = &coreset;
  pdcch->list_Coreset.count = 1;
  pdcch->list_SS.array = (NR_SearchSpace_t **)calloc(1, sizeof(NR_SearchSpace_t *));
  pdcch->list_SS.array[0] = &ai_ss;
  pdcch->list_SS.count = 1;
  pdcch->list_common_SS.array = (NR_SearchSpace_t **)calloc(1, sizeof(NR_SearchSpace_t *));
  pdcch->list_common_SS.array[0] = &ai_ss;
  pdcch->list_common_SS.count = 1;

  nr_ue_iab_tdd_cfg_req_t cfg = {};
  cfg.configured = true;
  cfg.ai_rnti = 0xFFF0;
  cfg.dci_payload_size_iab = 16;
  cfg.ai_field_width_bits = 4;
  cfg.ai_ss_id = 3;
  cfg.ai_coreset_id = 1;
  cfg.ai_nrof_candidates[2] = 1; // AL=4 n1 via SearchSpaceExt-r16
  cfg.period_slots = 10;
  cfg.num_slots = 10;
  nr_rrc_mac_config_req_iab_tdd(0, &cfg);

  // Case A: searchSpaceType != NULL, nrofCandidates != NULL
  fapi_nr_dl_config_request_t dl_config = {};
  ue_dci_configuration(mac, &dl_config, 0, 0);

  bool found_ai = false;
  for (int i = 0; i < dl_config.number_pdus; ++i) {
    if (dl_config.dl_config_list[i].pdu_type == FAPI_NR_DL_CONFIG_TYPE_DCI
        && dl_config.dl_config_list[i].dci_config_pdu.dci_config_rel15.rnti == 0xFFF0) {
      const auto &rel15 = dl_config.dl_config_list[i].dci_config_pdu.dci_config_rel15;
      EXPECT_EQ(rel15.num_dci_options, 1);
      EXPECT_EQ(rel15.dci_format_options[0], NFAPI_NR_FORMAT_2_5);
      EXPECT_EQ(rel15.dci_length_options[0], 16);
      found_ai = true;
    }
  }
  EXPECT_TRUE(found_ai);

  // Case B (live OCUDU shape regression): ai_ss has searchSpaceType == NULL AND nrofCandidates == NULL,
  // located in list_SS (not list_common_SS). Must NOT SIGSEGV or AssertFatal!
  ai_ss.searchSpaceType = nullptr;
  ai_ss.nrofCandidates = nullptr;
  pdcch->list_common_SS.count = 0;
  fapi_nr_dl_config_request_t dl_config2 = {};
  ue_dci_configuration(mac, &dl_config2, 0, 0);

  bool found_ai2 = false;
  for (int i = 0; i < dl_config2.number_pdus; ++i) {
    if (dl_config2.dl_config_list[i].pdu_type == FAPI_NR_DL_CONFIG_TYPE_DCI
        && dl_config2.dl_config_list[i].dci_config_pdu.dci_config_rel15.rnti == 0xFFF0) {
      const auto &rel15 = dl_config2.dl_config_list[i].dci_config_pdu.dci_config_rel15;
      EXPECT_EQ(rel15.num_dci_options, 1);
      EXPECT_EQ(rel15.dci_format_options[0], NFAPI_NR_FORMAT_2_5);
      EXPECT_EQ(rel15.dci_length_options[0], 16);
      EXPECT_GE(rel15.number_of_candidates, 1);
      found_ai2 = true;
    }
  }
  EXPECT_TRUE(found_ai2);

  free(pdcch->list_Coreset.array);
  free(pdcch->list_SS.array);
  free(pdcch->list_common_SS.array);
  pdcch->list_Coreset.array = nullptr;
  pdcch->list_Coreset.count = 0;
  pdcch->list_SS.array = nullptr;
  pdcch->list_SS.count = 0;
  pdcch->list_common_SS.array = nullptr;
  pdcch->list_common_SS.count = 0;
  mac->mib = nullptr;
  mac->coreset0 = nullptr;
  mac->current_DL_BWP = nullptr;
  mac->current_UL_BWP = nullptr;
  mac->search_space_zero = nullptr;
}

TEST(NrUeDci25Test, PreemptiveBsrSrAndGuardSymbolsMacCe)
{
  NR_UE_MAC_INST_t *mac = get_mac_inst(0);
  ASSERT_NE(mac, nullptr);
  mac->ue_id = 0;
  mac->crnti = 0x1234;
  mac->state = UE_CONNECTED;
  mac->frame_structure.frame_type = FDD;
  mac->frame_structure.numb_slots_frame = 20;

  NR_UE_DL_BWP_t dl_bwp = {};
  dl_bwp.scs = 1;
  NR_UE_UL_BWP_t ul_bwp = {};
  ul_bwp.scs = 1;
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
  ul_bwp.pucch_Config = &pucch_cfg;
  mac->current_DL_BWP = &dl_bwp;
  mac->current_UL_BWP = &ul_bwp;

  mac->scheduling_info.sr_info[0].active_SR_ID = true;
  mac->scheduling_info.sr_info[0].pending = false;

  uint32_t lcg_bytes[NR_MAX_NUM_LCGID] = {};
  lcg_bytes[2] = 4096;
  nr_ue_trigger_preemptive_bsr(mac, lcg_bytes, NR_MAX_NUM_LCGID);
  nr_ue_trigger_preemptive_bsr_sr(mac);

  EXPECT_TRUE(mac->scheduling_info.preemptive_bsr_pending);
  EXPECT_TRUE(mac->scheduling_info.sr_info[0].pending);

  // Even when no local RLC bytes are buffered, nr_ue_ul_scheduler / nr_update_sr MUST retain SR for pending Pre-emptive BSR
  nr_uplink_indication_t ul_ind = {};
  ul_ind.frame = 1;
  ul_ind.slot = 0;
  nr_ue_ul_scheduler(mac, &ul_ind);
  EXPECT_TRUE(mac->scheduling_info.sr_info[0].pending);

  uint8_t nmb_gs[8] = {2, 2, 2, 2, 2, 2, 2, 2};
  ASSERT_EQ(nr_ue_trigger_desired_guard_symbols(mac, 0, 1, nmb_gs), 0);

  uint8_t ulsch_buf[64] = {};
  uint32_t lcg[NR_MAX_NUM_LCGID] = {};
  uint32_t ext_lcg[NR_MAX_IAB_LCGID] = {};
  NR_UE_MAC_CE_INFO ce = {};
  nr_ue_get_sdu_mac_ce_pre_ext(mac, 10, 0, ulsch_buf, sizeof(ulsch_buf), lcg, ext_lcg, &ce, 0, 23);
  EXPECT_TRUE(ce.has_desired_guard_symbols);
  EXPECT_LT(ce.end_for_tailer, ce.pdu_end);

  bool bsr_sent = false;
  nr_ue_get_sdu_mac_ce_post(mac, 10, 0, &ce, lcg, ext_lcg, &bsr_sent);
  EXPECT_TRUE(bsr_sent);
  EXPECT_FALSE(mac->scheduling_info.preemptive_bsr_pending);
  EXPECT_FALSE(mac->scheduling_info.desired_guard_symbols_pending);
  EXPECT_GT(ce.cur_ptr - ulsch_buf, 6);

  mac->current_DL_BWP = nullptr;
  mac->current_UL_BWP = nullptr;
}

} // namespace

int main(int argc, char **argv)
{
  logInit();
  configmodule_interface_t *uniqCfg = load_configmodule(argc, argv, CONFIG_ENABLECMDLINEONLY);
  g_log->log_component[NR_MAC].level = OAILOG_INFO;
  nr_l2_init_ue(0, 1, 3);
  testing::InitGoogleTest(&argc, argv);
  int ret = RUN_ALL_TESTS();
  end_configmodule(uniqCfg);
  return ret;
}
