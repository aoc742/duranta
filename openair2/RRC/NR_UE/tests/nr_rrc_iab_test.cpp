/*
 * SPDX-License-Identifier: LicenseRef-CSSL-1.0
 */

#include <gtest/gtest.h>
#include <arpa/inet.h>
#include <atomic>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <poll.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>
#include <vector>

#ifndef _Atomic
#define _Atomic(T) std::atomic<T>
#define NR_RRC_IAB_TEST_DEFINED_ATOMIC 1
#endif

extern "C" {
#include "common/config/config_userapi.h"
#include "common/ran_context.h"
#include "common/utils/LOG/log.h"
#include "common/utils/assertions.h"
#include "common/utils/ocp_itti/intertask_interface.h"
#include "executables/softmodem-common.h"
#include "openair2/LAYER2/NR_MAC_COMMON/nr_mac.h"
#include "openair2/LAYER2/NR_MAC_UE/mac_proto.h"
#include "openair2/LAYER2/nr_bap/nr_bap_entity.h"
#include "openair2/LAYER2/nr_bap/nr_bap_ipc.h"
#include "openair2/LAYER2/nr_bap/nr_bap_ipsec.h"
#include "openair2/LAYER2/nr_bap/nr_bap_tun.h"
#include "openair2/LAYER2/nr_pdcp/nr_pdcp_oai_api.h"
#include "openair2/LAYER2/nr_rlc/nr_rlc_oai_api.h"
#include "openair2/RRC/NR/MESSAGES/asn1_msg.h"
#include "openair2/RRC/NR_UE/L2_interface_ue.h"
#include "openair2/RRC/NR_UE/rrc_defs.h"
#include "openair2/RRC/NR_UE/rrc_proto.h"
#include "openair3/NAS/NR_UE/nr_nas_msg.h"
#include "openair3/SECU/key_nas_deriver.h"
#include "openair3/SECU/secu_defs.h"
#include "openair3/NAS/NR_UE/5GS/5GSM/MSG/PduSessionEstablishmentAccept.h"
#include "openair3/UICC/usim_interface.h"

#include "NR_BAP-Config-r16.h"
#include "NR_BAP-Parameters-r16.h"
#include "NR_BAP-Parameters-v1700.h"
#include "NR_BAP-RoutingID-r16.h"
#include "NR_BH-LogicalChannelIdentity-r16.h"
#include "NR_BH-RLC-ChannelConfig-r16.h"
#include "NR_CellGroupConfig.h"
#include "NR_IAB-IP-Address-r16.h"
#include "NR_IAB-IP-AddressConfiguration-r16.h"
#include "NR_IAB-IP-AddressConfigurationList-r16.h"
#include "NR_IAB-IP-AddressNumReq-r16.h"
#include "NR_IAB-ResourceConfig-r17.h"
#include "NR_IABOtherInformation-r16-IEs.h"
#include "NR_IABOtherInformation-r16.h"
#include "NR_LogicalChannelConfig.h"
#include "NR_BandCombination.h"
#include "NR_BandCombination-v1700.h"
#include "NR_BandParameters.h"
#include "NR_CA-ParametersNRDC-v1700.h"
#include "NR_MCGFailureInformation-r16.h"
#include "NR_MAC-CellGroupConfig.h"
#include "NR_MIB.h"
#include "NR_MRDC-SecondaryCellGroupConfig.h"
#include "NR_PLMN-Identity.h"
#include "NR_PLMN-IdentityInfo.h"
#include "NR_RF-Parameters.h"
#include "NR_RLC-BearerConfig.h"
#include "NR_RLC-Config.h"
#include "NR_ReconfigurationWithSync.h"
#include "NR_RRCReconfiguration-IEs.h"
#include "NR_RRCReconfiguration-v1530-IEs.h"
#include "NR_RRCReconfiguration-v1540-IEs.h"
#include "NR_RRCReconfiguration-v1560-IEs.h"
#include "NR_RRCReconfiguration-v1610-IEs.h"
#include "NR_RRCReconfigurationComplete.h"
#include "NR_RRCReconfigurationComplete-v1530-IEs.h"
#include "NR_RRCReconfigurationComplete-v1560-IEs.h"
#include "NR_RRCSetupComplete-IEs.h"
#include "NR_RRCSetupComplete-v1610-IEs.h"
#include "NR_RRCSetupComplete-v1690-IEs.h"
#include "NR_RRCSetupComplete-v1700-IEs.h"
#include "NR_RRCSetupComplete-v1800-IEs.h"
#include "NR_SCGFailureInformation.h"
#include "NR_SIB1.h"
#include "NR_SRB-ToAddMod.h"
#include "NR_SRB-ToAddModList.h"
#include "NR_SecurityConfig.h"
#include "NR_SetupRelease.h"
#include "NR_TDD-UL-DL-ConfigCommon.h"
#include "NR_UE-NR-Capability-v1610.h"
#include "NR_UE-NR-Capability-v1700.h"
#include "NR_UE-NR-Capability-v1800.h"
#include "NR_UL-DCCH-Message.h"
#include "NR_ServingCellConfig.h"
#include "NR_SpCellConfig.h"
#include "NR_PDCCH-ServingCellConfig.h"
#include "NR_AvailabilityIndicator-r16.h"
#include "NR_AvailabilityCombinationsPerCell-r16.h"
#include "NR_AvailabilityCombination-r16.h"
#include "NR_TDD-UL-DL-ConfigDedicated-IAB-MT-r16.h"
#include "NR_TDD-UL-DL-SlotConfig-IAB-MT-r16.h"
#include "NR_SearchSpaceExt-r16.h"
#include "NR_PDCCH-Config.h"
#include "NR_SearchSpace.h"
#include "NR_BWP-Downlink.h"
#include "NR_BWP-DownlinkDedicated.h"
#include "NR_ControlResourceSet.h"

void nr_rlc_ms_tick(void);
}

#ifdef NR_RRC_IAB_TEST_DEFINED_ATOMIC
#undef _Atomic
#undef NR_RRC_IAB_TEST_DEFINED_ATOMIC
#endif

/* Global runtime symbols required when linking NR_L2_UE / nr_nas without nr-uesoftmodem.c */
RAN_CONTEXT_t RC;
int NB_UE_INST = 1;
static softmodem_params_t g_test_softmodem_params;
static nrUE_params_t g_test_nrue_params;

extern "C" {
softmodem_params_t *get_softmodem_params(void)
{
  return &g_test_softmodem_params;
}

nrUE_params_t *get_nrUE_params(void)
{
  return &g_test_nrue_params;
}

int get_node_type(void)
{
  return -1;
}

void nr_mac_rrc_ra_ind(const module_id_t mod_id, bool success);
}

namespace {

void init_bit_string(BIT_STRING_t *bs, const uint8_t *bytes, size_t size, int bits_unused)
{
  bs->buf = (uint8_t *)calloc_or_fail(size, 1);
  memcpy(bs->buf, bytes, size);
  bs->size = size;
  bs->bits_unused = bits_unused;
}

NR_PLMN_IdentityInfo_t *make_plmn_info_with_mnc(long mnc_d1, bool iab_support_r16, bool miab_support_r18)
{
  NR_PLMN_IdentityInfo_t *plmn_info = (NR_PLMN_IdentityInfo_t *)calloc_or_fail(1, sizeof(NR_PLMN_IdentityInfo_t));
  NR_PLMN_Identity_t *plmn = (NR_PLMN_Identity_t *)calloc_or_fail(1, sizeof(NR_PLMN_Identity_t));
  plmn->mcc = (struct NR_MCC *)calloc_or_fail(1, sizeof(*plmn->mcc));
  for (long d : {0L, 0L, 1L}) {
    NR_MCC_MNC_Digit_t *digit = (NR_MCC_MNC_Digit_t *)calloc_or_fail(1, sizeof(NR_MCC_MNC_Digit_t));
    *digit = d;
    ASN_SEQUENCE_ADD(&plmn->mcc->list, digit);
  }
  for (long d : {0L, mnc_d1}) {
    NR_MCC_MNC_Digit_t *digit = (NR_MCC_MNC_Digit_t *)calloc_or_fail(1, sizeof(NR_MCC_MNC_Digit_t));
    *digit = d;
    ASN_SEQUENCE_ADD(&plmn->mnc.list, digit);
  }
  ASN_SEQUENCE_ADD(&plmn_info->plmn_IdentityList.list, plmn);

  const uint8_t cell_id_bytes[5] = {0x00, 0x00, 0x06, 0x6c, 0x10};
  init_bit_string(&plmn_info->cellIdentity, cell_id_bytes, sizeof(cell_id_bytes), 4);
  plmn_info->cellReservedForOperatorUse = NR_PLMN_IdentityInfo__cellReservedForOperatorUse_notReserved;

  if (iab_support_r16) {
    plmn_info->ext1 = (decltype(plmn_info->ext1))calloc_or_fail(1, sizeof(*plmn_info->ext1));
    plmn_info->ext1->iab_Support_r16 = (long *)calloc_or_fail(1, sizeof(long));
    *plmn_info->ext1->iab_Support_r16 = NR_PLMN_IdentityInfo__ext1__iab_Support_r16_true;
  }
  if (miab_support_r18) {
    plmn_info->ext3 = (decltype(plmn_info->ext3))calloc_or_fail(1, sizeof(*plmn_info->ext3));
    plmn_info->ext3->mobileIAB_Support_r18 = (long *)calloc_or_fail(1, sizeof(long));
    *plmn_info->ext3->mobileIAB_Support_r18 = NR_PLMN_IdentityInfo__ext3__mobileIAB_Support_r18_true;
  }
  return plmn_info;
}

NR_PLMN_IdentityInfo_t *make_plmn_info(bool iab_support_r16, bool miab_support_r18)
{
  return make_plmn_info_with_mnc(1L, iab_support_r16, miab_support_r18);
}

NR_SIB1_t *make_test_sib1_entries(NR_PLMN_IdentityInfo_t *first, NR_PLMN_IdentityInfo_t *second = nullptr)
{
  NR_SIB1_t *sib1 = (NR_SIB1_t *)calloc_or_fail(1, sizeof(NR_SIB1_t));
  ASN_SEQUENCE_ADD(&sib1->cellAccessRelatedInfo.plmn_IdentityInfoList.list, first);
  if (second) {
    ASN_SEQUENCE_ADD(&sib1->cellAccessRelatedInfo.plmn_IdentityInfoList.list, second);
  }

  sib1->servingCellConfigCommon =
      (NR_ServingCellConfigCommonSIB_t *)calloc_or_fail(1, sizeof(*sib1->servingCellConfigCommon));
  sib1->servingCellConfigCommon->downlinkConfigCommon.initialDownlinkBWP.genericParameters.subcarrierSpacing =
      NR_SubcarrierSpacing_kHz30;
  sib1->servingCellConfigCommon->downlinkConfigCommon.pcch_Config.nAndPagingFrameOffset.present =
      NR_PCCH_Config__nAndPagingFrameOffset_PR_oneT;

  sib1->ue_TimersAndConstants = (NR_UE_TimersAndConstants_t *)calloc_or_fail(1, sizeof(*sib1->ue_TimersAndConstants));
  sib1->ue_TimersAndConstants->t300 = NR_UE_TimersAndConstants__t300_ms1000;
  sib1->ue_TimersAndConstants->t301 = NR_UE_TimersAndConstants__t301_ms1000;
  sib1->ue_TimersAndConstants->t310 = NR_UE_TimersAndConstants__t310_ms1000;
  sib1->ue_TimersAndConstants->n310 = NR_UE_TimersAndConstants__n310_n1;
  sib1->ue_TimersAndConstants->t311 = NR_UE_TimersAndConstants__t311_ms1000;
  sib1->ue_TimersAndConstants->n311 = NR_UE_TimersAndConstants__n311_n1;
  sib1->ue_TimersAndConstants->t319 = NR_UE_TimersAndConstants__t319_ms1000;
  return sib1;
}

NR_SIB1_t *make_test_sib1(bool first_iab, bool first_miab, bool add_second_plmn = false, bool second_iab = false, bool second_miab = false)
{
  return make_test_sib1_entries(
      make_plmn_info(first_iab, first_miab), add_second_plmn ? make_plmn_info(second_iab, second_miab) : nullptr);
}

void reset_rrc_si_state(NR_UE_RRC_INST_t *rrc, notifiedFIFO_t *mac_nf)
{
  rrc->nrRrcState = RRC_STATE_IDLE_NR;
  rrc->ra_trigger = RA_NOT_RUNNING;
  rrc->selected_plmn_identity = 1;
  rrc->perNB[0].SInfo.sib1_validity = false;
  asn1cFreeStruc(asn_DEF_NR_SIB1, rrc->perNB[0].SInfo.sib1);

  nr_ue_nas_t *nas = get_ue_nas_info(rrc->ue_id);
  free(nas->sn_id);
  nas->sn_id = nullptr;

  while (notifiedFIFO_elt_t *elt = pollNotifiedFIFO(mac_nf)) {
    auto *msg = (nr_mac_rrc_message_t *)NotifiedFifoData(elt);
    if (msg->payload_type == NR_MAC_RRC_CONFIG_SIB1 && msg->payload.config_sib1.sib1) {
      ASN_STRUCT_FREE(asn_DEF_NR_SIB1, msg->payload.config_sib1.sib1);
    } else if (msg->payload_type == NR_MAC_RRC_CONFIG_CG && msg->payload.config_cg.cellGroupConfig) {
      ASN_STRUCT_FREE(asn_DEF_NR_CellGroupConfig, msg->payload.config_cg.cellGroupConfig);
    }
    delNotifiedFIFO_elt(elt);
  }
}

class DurantaIabM2Test : public ::testing::Test {
 protected:
  static void SetUpTestSuite()
  {
    static char arg0[] = "nr_rrc_iab_test";
    static char *argv[] = {arg0, nullptr};
    uniqCfg = load_configmodule(1, argv, CONFIG_ENABLECMDLINEONLY);
    ASSERT_NE(uniqCfg, nullptr);
    if (!suite_initialized_) {
      logInit();
      memset(&g_test_softmodem_params, 0, sizeof(g_test_softmodem_params));
      itti_init(TASK_MAX, tasks_info);
      nas_init_nrue(1);
      nr_pdcp_layer_init();
      nr_l2_init_ue(0, 1, 3);
      nr_l2_init_ue(1, 1, 3);
      rrc_ = nr_rrc_init_ue(nullptr, 0, 1);
      initNotifiedFIFO(&mac_nf_);
      initNotifiedFIFO(&mac_nf_scg_);
      nr_rrc_set_mac_queue(0, &mac_nf_);
      nr_rrc_set_mac_queue_cg(0, 1, &mac_nf_scg_);
      mac_ = get_mac_inst(0);
      mac_->if_module = nullptr;
      mac_scg_ = get_mac_inst(1);
      mac_scg_->if_module = nullptr;
      mac_scg_->state = UE_NRDC_IDLE;
      suite_initialized_ = true;
    }
  }

  static void TearDownTestSuite()
  {
    if (uniqCfg) {
      end_configmodule(uniqCfg);
      uniqCfg = nullptr;
    }
  }

  void TearDown() override
  {
    nr_rrc_iab_teardown(rrc_);
    rrc_->iab_ctx.ipc_uds_path[0] = '\0';
    reset_rrc_si_state(rrc_, &mac_nf_);
    while (notifiedFIFO_elt_t *elt = pollNotifiedFIFO(&mac_nf_scg_)) {
      auto *msg = (nr_mac_rrc_message_t *)NotifiedFifoData(elt);
      if (msg->payload_type == NR_MAC_RRC_CONFIG_SIB1 && msg->payload.config_sib1.sib1) {
        ASN_STRUCT_FREE(asn_DEF_NR_SIB1, msg->payload.config_sib1.sib1);
      } else if (msg->payload_type == NR_MAC_RRC_CONFIG_CG && msg->payload.config_cg.cellGroupConfig) {
        ASN_STRUCT_FREE(asn_DEF_NR_CellGroupConfig, msg->payload.config_cg.cellGroupConfig);
      }
      delNotifiedFIFO_elt(elt);
    }
    if (mac_scg_) {
      mac_scg_->state = UE_NRDC_IDLE;
      uint64_t zero_mask[3] = {};
      nr_mac_set_iab_tdm_mask(1, false, 0, zero_mask);
    }
    if (mac_) {
      uint64_t zero_mask[3] = {};
      nr_mac_set_iab_tdm_mask(0, false, 0, zero_mask);
    }
    nr_rrc_set_iab_nrdc_config(0, false, 20, true);
    get_nrUE_params()->nrdc_enabled = 0;
    nr_rrc_set_iab_mt_mode(0, false, false, false);
    nas_set_iab_mt_mode(0, false, false, false);
  }

  static NR_UE_RRC_INST_t *rrc_;
  static NR_UE_MAC_INST_t *mac_;
  static NR_UE_MAC_INST_t *mac_scg_;
  static notifiedFIFO_t mac_nf_;
  static notifiedFIFO_t mac_nf_scg_;
  static bool suite_initialized_;
};

NR_UE_RRC_INST_t *DurantaIabM2Test::rrc_ = nullptr;
NR_UE_MAC_INST_t *DurantaIabM2Test::mac_ = nullptr;
NR_UE_MAC_INST_t *DurantaIabM2Test::mac_scg_ = nullptr;
notifiedFIFO_t DurantaIabM2Test::mac_nf_;
notifiedFIFO_t DurantaIabM2Test::mac_nf_scg_;
bool DurantaIabM2Test::suite_initialized_ = false;

/*
 * Scenario 1: TS 38.331 §5.2.2.4.2 / §6.2.2 SIB1 strict IAB/mIAB filtering
 * - Accepts iab-Support-r16 for --iab-mt
 * - Rejects barred SIB1 lacking iab-Support-r16 (frees plmn_id & sib1 cleanly under ASan)
 * - Rejects iab-Support-r16-only SIB1 when --miab-mt requires mobileIAB-Support-r18
 * - Iterates plmn-IdentityInfoList for multi-PLMN selected_plmn_identity
 */
TEST_F(DurantaIabM2Test, Sib1IabAndMiabStrictFiltering)
{
  /* 1a) --iab-mt rejects SIB1 lacking iab-Support-r16 */
  nr_rrc_set_iab_mt_mode(0, true, false, false);
  NR_SIB1_t *barred_sib1 = make_test_sib1(false, false);
  EXPECT_FALSE(nr_rrc_process_sib1_iab(rrc_, &rrc_->perNB[0].SInfo, barred_sib1, false));
  EXPECT_FALSE(rrc_->perNB[0].SInfo.sib1_validity);
  EXPECT_EQ(rrc_->ra_trigger, RA_NOT_RUNNING);
  EXPECT_EQ(get_ue_nas_info(0)->sn_id, nullptr);
  EXPECT_EQ(pollNotifiedFIFO(&mac_nf_), nullptr);

  /* 1b) --iab-mt accepts SIB1 with iab-Support-r16 = true */
  NR_SIB1_t *iab_sib1 = make_test_sib1(true, false);
  EXPECT_TRUE(nr_rrc_process_sib1_iab(rrc_, &rrc_->perNB[0].SInfo, iab_sib1, false));
  EXPECT_TRUE(rrc_->perNB[0].SInfo.sib1_validity);
  EXPECT_EQ(rrc_->ra_trigger, RRC_CONNECTION_SETUP);
  EXPECT_NE(get_ue_nas_info(0)->sn_id, nullptr);
  notifiedFIFO_elt_t *elt = pollNotifiedFIFO(&mac_nf_);
  ASSERT_NE(elt, nullptr);
  auto *mac_msg = (nr_mac_rrc_message_t *)NotifiedFifoData(elt);
  EXPECT_EQ(mac_msg->payload_type, NR_MAC_RRC_CONFIG_SIB1);
  ASN_STRUCT_FREE(asn_DEF_NR_SIB1, mac_msg->payload.config_sib1.sib1);
  delNotifiedFIFO_elt(elt);

  reset_rrc_si_state(rrc_, &mac_nf_);

  /* 1c) --miab-mt rejects SIB1 that only has iab-Support-r16 without mobileIAB-Support-r18 */
  nr_rrc_set_iab_mt_mode(0, true, true, false);
  NR_SIB1_t *iab_only = make_test_sib1(true, false);
  EXPECT_FALSE(nr_rrc_process_sib1_iab(rrc_, &rrc_->perNB[0].SInfo, iab_only, false));
  EXPECT_FALSE(rrc_->perNB[0].SInfo.sib1_validity);
  EXPECT_EQ(rrc_->ra_trigger, RA_NOT_RUNNING);
  EXPECT_EQ(pollNotifiedFIFO(&mac_nf_), nullptr);

  /* 1d) --miab-mt checks selected PLMN #2 across plmn-IdentityInfoList and accepts mobileIAB-Support-r18 */
  rrc_->selected_plmn_identity = 2;
  NR_SIB1_t *multi_plmn_sib1 = make_test_sib1(true, false, true, true, true);
  EXPECT_TRUE(nr_rrc_process_sib1_iab(rrc_, &rrc_->perNB[0].SInfo, multi_plmn_sib1, false));
  EXPECT_TRUE(rrc_->perNB[0].SInfo.sib1_validity);
  elt = pollNotifiedFIFO(&mac_nf_);
  ASSERT_NE(elt, nullptr);
  mac_msg = (nr_mac_rrc_message_t *)NotifiedFifoData(elt);
  ASN_STRUCT_FREE(asn_DEF_NR_SIB1, mac_msg->payload.config_sib1.sib1);
  delNotifiedFIFO_elt(elt);

  reset_rrc_si_state(rrc_, &mac_nf_);

  /* 1e) Standard Access UE (--iab-mt off) accepts SIB1 without iab-Support-r16 */
  nr_rrc_set_iab_mt_mode(0, false, false, false);
  NR_SIB1_t *legacy_sib1 = make_test_sib1(false, false);
  EXPECT_TRUE(nr_rrc_process_sib1_iab(rrc_, &rrc_->perNB[0].SInfo, legacy_sib1, false));
  EXPECT_TRUE(rrc_->perNB[0].SInfo.sib1_validity);
  elt = pollNotifiedFIFO(&mac_nf_);
  ASSERT_NE(elt, nullptr);
  mac_msg = (nr_mac_rrc_message_t *)NotifiedFifoData(elt);
  ASN_STRUCT_FREE(asn_DEF_NR_SIB1, mac_msg->payload.config_sib1.sib1);
  delNotifiedFIFO_elt(elt);
}

/*
 * Scenario 2 & 3: UL RRC encoding (RRCSetupComplete, UECapabilityInformation Rel-18, IABOtherInformation-r16)
 */
TEST_F(DurantaIabM2Test, UlRrcIabSetupCompleteCapAndOtherInfo)
{
  const char nas_bytes[] = {0x7e, 0x00, 0x41, 0x79};
  uint8_t buf[256] = {0};

  /* RRCSetupComplete v1610 iab-NodeIndication-r16 */
  int len = do_RRCSetupComplete_iab(buf, sizeof(buf), 1, 1, true, UINT64_MAX, sizeof(nas_bytes), nas_bytes, true, false);
  ASSERT_GT(len, 0);
  NR_UL_DCCH_Message_t *ul_sc = nullptr;
  ASSERT_EQ(uper_decode_complete(nullptr, &asn_DEF_NR_UL_DCCH_Message, (void **)&ul_sc, buf, (size_t)len).code, RC_OK);
  NR_RRCSetupComplete_v1610_IEs_t *v1610 =
      ul_sc->message.choice.c1->choice.rrcSetupComplete->criticalExtensions.choice.rrcSetupComplete->nonCriticalExtension;
  ASSERT_NE(v1610, nullptr);
  ASSERT_NE(v1610->iab_NodeIndication_r16, nullptr);
  EXPECT_EQ(*v1610->iab_NodeIndication_r16, NR_RRCSetupComplete_v1610_IEs__iab_NodeIndication_r16_true);
  ASN_STRUCT_FREE(asn_DEF_NR_UL_DCCH_Message, ul_sc);

  /* RRCSetupComplete v1800 mobileIAB-NodeIndication-r18 */
  len = do_RRCSetupComplete_iab(buf, sizeof(buf), 2, 1, true, UINT64_MAX, sizeof(nas_bytes), nas_bytes, false, true);
  ASSERT_GT(len, 0);
  ul_sc = nullptr;
  ASSERT_EQ(uper_decode_complete(nullptr, &asn_DEF_NR_UL_DCCH_Message, (void **)&ul_sc, buf, (size_t)len).code, RC_OK);
  NR_RRCSetupComplete_v1800_IEs_t *v1800 =
      ul_sc->message.choice.c1->choice.rrcSetupComplete->criticalExtensions.choice.rrcSetupComplete
          ->nonCriticalExtension->nonCriticalExtension->nonCriticalExtension->nonCriticalExtension;
  ASSERT_NE(v1800, nullptr);
  ASSERT_NE(v1800->mobileIAB_NodeIndication_r18, nullptr);
  EXPECT_EQ(*v1800->mobileIAB_NodeIndication_r18, NR_RRCSetupComplete_v1800_IEs__mobileIAB_NodeIndication_r18_true);
  ASN_STRUCT_FREE(asn_DEF_NR_UL_DCCH_Message, ul_sc);

  /* IABOtherInformation-r16 UPER round-trip */
  len = do_IABOtherInformation_r16(buf, sizeof(buf), 1, 1, 1);
  ASSERT_GT(len, 0);
  NR_UL_DCCH_Message_t *ul_other = nullptr;
  ASSERT_EQ(uper_decode_complete(nullptr, &asn_DEF_NR_UL_DCCH_Message, (void **)&ul_other, buf, (size_t)len).code, RC_OK);
  ASSERT_EQ(ul_other->message.present, NR_UL_DCCH_MessageType_PR_messageClassExtension);
  ASSERT_EQ(ul_other->message.choice.messageClassExtension->choice.c2->present,
            NR_UL_DCCH_MessageType__messageClassExtension__c2_PR_iabOtherInformation_r16);
  NR_IAB_IP_AddressNumReq_r16_t *num_req =
      ul_other->message.choice.messageClassExtension->choice.c2->choice.iabOtherInformation_r16
          ->criticalExtensions.choice.iabOtherInformation_r16->ip_InfoType_r16.choice.iab_IP_Request_r16
          ->iab_IPv4_AddressNumReq_r16;
  ASSERT_NE(num_req, nullptr);
  EXPECT_EQ(*num_req->f1_C_Traffic_NumReq_r16, 1L);
  EXPECT_EQ(*num_req->f1_U_Traffic_NumReq_r16, 1L);
  ASN_STRUCT_FREE(asn_DEF_NR_UL_DCCH_Message, ul_other);

  /* Rel-18 IAB/mIAB UE Capability population + UPER encode/decode */
  asn1cFreeStruc(asn_DEF_NR_UE_NR_Capability, rrc_->UECap.UE_NR_Capability);
  nr_rrc_set_iab_mt_mode(0, true, true, false);
  nr_rrc_populate_iab_ue_capability(rrc_);
  ASSERT_NE(rrc_->UECap.UE_NR_Capability, nullptr);
  uint8_t cap_buf[MAX_UE_NR_CAPABILITY_SIZE] = {0};
  asn_enc_rval_t er = uper_encode_to_buffer(
      &asn_DEF_NR_UE_NR_Capability, nullptr, rrc_->UECap.UE_NR_Capability, cap_buf, sizeof(cap_buf));
  ASSERT_GT(er.encoded, 0);
  NR_UE_NR_Capability_t *cap_dec = nullptr;
  ASSERT_EQ(uper_decode_complete(
                nullptr, &asn_DEF_NR_UE_NR_Capability, (void **)&cap_dec, cap_buf, (size_t)((er.encoded + 7) / 8))
                .code,
            RC_OK);
  EXPECT_EQ(cap_dec->accessStratumRelease, NR_AccessStratumRelease_rel18);
  NR_UE_NR_Capability_v1610_t *c1610 =
      cap_dec->nonCriticalExtension->nonCriticalExtension->nonCriticalExtension->nonCriticalExtension
          ->nonCriticalExtension->nonCriticalExtension;
  ASSERT_NE(c1610->bap_Parameters_r16, nullptr);
  EXPECT_EQ(*c1610->bap_Parameters_r16->flowControlRouting_ID_Based_r16,
            NR_BAP_Parameters_r16__flowControlRouting_ID_Based_r16_supported);
  NR_UE_NR_Capability_v1800_t *c1800 = c1610->nonCriticalExtension->nonCriticalExtension->nonCriticalExtension
                                           ->nonCriticalExtension->nonCriticalExtension->nonCriticalExtension
                                           ->nonCriticalExtension;
  ASSERT_NE(c1800, nullptr);
  ASSERT_NE(c1800->ul_TrafficInfo_r18, nullptr);
  EXPECT_EQ(*c1800->ul_TrafficInfo_r18, NR_UE_NR_Capability_v1800__ul_TrafficInfo_r18_supported);
  ASN_STRUCT_FREE(asn_DEF_NR_UE_NR_Capability, cap_dec);
  asn1cFreeStruc(asn_DEF_NR_UE_NR_Capability, rrc_->UECap.UE_NR_Capability);
}

/*
 * Scenario 4: DL RRCReconfiguration -> BAP, BH-RLC, MAC BH-LC, oaibap0 TUN, and clean release/teardown
 */
TEST_F(DurantaIabM2Test, RrcReconfigurationWiresBapRlcMacAndTeardownCleanly)
{
  nr_rrc_set_iab_mt_mode(0, true, false, false);

  /* Build CellGroupConfig ext2 (bap-Address + bh-RLC-ChannelToAddModList eLCID 320) + ext4 (IAB-ResourceConfig-r17) */
  NR_CellGroupConfig_t *cg = (NR_CellGroupConfig_t *)calloc_or_fail(1, sizeof(NR_CellGroupConfig_t));
  cg->cellGroupId = 0;
  const uint8_t mt_bap_addr[2] = {0x0a, 0x80};    /* 0x02a */
  const uint8_t donor_bap_addr[2] = {0x00, 0x40}; /* 0x001 */
  const uint8_t path_id[2] = {0x00, 0x40};        /* 0x001 */
  const uint8_t ch_id_bytes[2] = {0x00, 0x01};    /* ch_id = 1 */

  cg->ext2 = (decltype(cg->ext2))calloc_or_fail(1, sizeof(*cg->ext2));
  cg->ext2->bap_Address_r16 = (BIT_STRING_t *)calloc_or_fail(1, sizeof(BIT_STRING_t));
  init_bit_string(cg->ext2->bap_Address_r16, mt_bap_addr, sizeof(mt_bap_addr), 6);
  cg->ext2->bh_RLC_ChannelToAddModList_r16 =
      (decltype(cg->ext2->bh_RLC_ChannelToAddModList_r16))calloc_or_fail(
          1, sizeof(*cg->ext2->bh_RLC_ChannelToAddModList_r16));

  NR_BH_RLC_ChannelConfig_r16_t *bh_ch = (NR_BH_RLC_ChannelConfig_r16_t *)calloc_or_fail(1, sizeof(NR_BH_RLC_ChannelConfig_r16_t));
  bh_ch->bh_LogicalChannelIdentity_r16 =
      (NR_BH_LogicalChannelIdentity_r16_t *)calloc_or_fail(1, sizeof(NR_BH_LogicalChannelIdentity_r16_t));
  bh_ch->bh_LogicalChannelIdentity_r16->present = NR_BH_LogicalChannelIdentity_r16_PR_bh_LogicalChannelIdentityExt_r16;
  bh_ch->bh_LogicalChannelIdentity_r16->choice.bh_LogicalChannelIdentityExt_r16 = 320;
  init_bit_string(&bh_ch->bh_RLC_ChannelID_r16, ch_id_bytes, sizeof(ch_id_bytes), 0);
  ASN_SEQUENCE_ADD(&cg->ext2->bh_RLC_ChannelToAddModList_r16->list, bh_ch);

  cg->ext4 = (decltype(cg->ext4))calloc_or_fail(1, sizeof(*cg->ext4));
  cg->ext4->iab_ResourceConfigToAddModList_r17 =
      (decltype(cg->ext4->iab_ResourceConfigToAddModList_r17))calloc_or_fail(
          1, sizeof(*cg->ext4->iab_ResourceConfigToAddModList_r17));
  NR_IAB_ResourceConfig_r17_t *res = (NR_IAB_ResourceConfig_r17_t *)calloc_or_fail(1, sizeof(NR_IAB_ResourceConfig_r17_t));
  res->iab_ResourceConfigID_r17 = 42;
  res->slotList_r17 = (decltype(res->slotList_r17))calloc_or_fail(1, sizeof(*res->slotList_r17));
  long *slot0 = (long *)calloc_or_fail(1, sizeof(long));
  *slot0 = 7;
  ASN_SEQUENCE_ADD(&res->slotList_r17->list, slot0);
  res->periodicitySlotList_r17 = (long *)calloc_or_fail(1, sizeof(long));
  *res->periodicitySlotList_r17 = NR_IAB_ResourceConfig_r17__periodicitySlotList_r17_ms5;
  ASN_SEQUENCE_ADD(&cg->ext4->iab_ResourceConfigToAddModList_r17->list, res);

  void *cg_buf = nullptr;
  ssize_t cg_len = uper_encode_to_new_buffer(&asn_DEF_NR_CellGroupConfig, nullptr, cg, &cg_buf);
  ASN_STRUCT_FREE(asn_DEF_NR_CellGroupConfig, cg);
  ASSERT_GT(cg_len, 0);

  NR_RRCReconfiguration_t *reconf = (NR_RRCReconfiguration_t *)calloc_or_fail(1, sizeof(NR_RRCReconfiguration_t));
  reconf->rrc_TransactionIdentifier = 1;
  reconf->criticalExtensions.present = NR_RRCReconfiguration__criticalExtensions_PR_rrcReconfiguration;
  NR_RRCReconfiguration_IEs_t *ies = (NR_RRCReconfiguration_IEs_t *)calloc_or_fail(1, sizeof(NR_RRCReconfiguration_IEs_t));
  reconf->criticalExtensions.choice.rrcReconfiguration = ies;
  NR_RRCReconfiguration_v1530_IEs_t *v1530 = (NR_RRCReconfiguration_v1530_IEs_t *)calloc_or_fail(1, sizeof(NR_RRCReconfiguration_v1530_IEs_t));
  ies->nonCriticalExtension = v1530;
  v1530->masterCellGroup = (OCTET_STRING_t *)calloc_or_fail(1, sizeof(OCTET_STRING_t));
  ASSERT_EQ(OCTET_STRING_fromBuf(v1530->masterCellGroup, (const char *)cg_buf, (int)cg_len), 0);
  free(cg_buf);

  NR_RRCReconfiguration_v1540_IEs_t *v1540 = (NR_RRCReconfiguration_v1540_IEs_t *)calloc_or_fail(1, sizeof(NR_RRCReconfiguration_v1540_IEs_t));
  v1530->nonCriticalExtension = v1540;
  NR_RRCReconfiguration_v1560_IEs_t *v1560 = (NR_RRCReconfiguration_v1560_IEs_t *)calloc_or_fail(1, sizeof(NR_RRCReconfiguration_v1560_IEs_t));
  v1540->nonCriticalExtension = v1560;
  NR_RRCReconfiguration_v1610_IEs_t *v1610 = (NR_RRCReconfiguration_v1610_IEs_t *)calloc_or_fail(1, sizeof(NR_RRCReconfiguration_v1610_IEs_t));
  v1560->nonCriticalExtension = v1610;

  v1610->bap_Config_r16 = (NR_SetupRelease_BAP_Config_r16_t *)calloc_or_fail(1, sizeof(NR_SetupRelease_BAP_Config_r16_t));
  v1610->bap_Config_r16->present = NR_SetupRelease_BAP_Config_r16_PR_setup;
  NR_BAP_Config_r16_t *bap_cfg = (NR_BAP_Config_r16_t *)calloc_or_fail(1, sizeof(NR_BAP_Config_r16_t));
  v1610->bap_Config_r16->choice.setup = bap_cfg;
  bap_cfg->bap_Address_r16 = (BIT_STRING_t *)calloc_or_fail(1, sizeof(BIT_STRING_t));
  init_bit_string(bap_cfg->bap_Address_r16, mt_bap_addr, sizeof(mt_bap_addr), 6);
  bap_cfg->defaultUL_BAP_RoutingID_r16 = (NR_BAP_RoutingID_r16_t *)calloc_or_fail(1, sizeof(NR_BAP_RoutingID_r16_t));
  init_bit_string(&bap_cfg->defaultUL_BAP_RoutingID_r16->bap_Address_r16, donor_bap_addr, sizeof(donor_bap_addr), 6);
  init_bit_string(&bap_cfg->defaultUL_BAP_RoutingID_r16->bap_PathId_r16, path_id, sizeof(path_id), 6);
  bap_cfg->defaultUL_BH_RLC_Channel_r16 = (NR_BH_RLC_ChannelID_r16_t *)calloc_or_fail(1, sizeof(NR_BH_RLC_ChannelID_r16_t));
  init_bit_string(bap_cfg->defaultUL_BH_RLC_Channel_r16, ch_id_bytes, sizeof(ch_id_bytes), 0);
  bap_cfg->flowControlFeedbackType_r16 = (long *)calloc_or_fail(1, sizeof(long));
  *bap_cfg->flowControlFeedbackType_r16 = NR_BAP_Config_r16__flowControlFeedbackType_r16_perBH_RLC_Channel;

  v1610->iab_IP_AddressConfigurationList_r16 =
      (NR_IAB_IP_AddressConfigurationList_r16_t *)calloc_or_fail(1, sizeof(NR_IAB_IP_AddressConfigurationList_r16_t));
  v1610->iab_IP_AddressConfigurationList_r16->iab_IP_AddressToAddModList_r16 =
      (decltype(v1610->iab_IP_AddressConfigurationList_r16->iab_IP_AddressToAddModList_r16))calloc_or_fail(
          1, sizeof(*v1610->iab_IP_AddressConfigurationList_r16->iab_IP_AddressToAddModList_r16));
  NR_IAB_IP_AddressConfiguration_r16_t *ip_cfg = (NR_IAB_IP_AddressConfiguration_r16_t *)calloc_or_fail(1, sizeof(NR_IAB_IP_AddressConfiguration_r16_t));
  ip_cfg->iab_IP_AddressIndex_r16 = 1;
  ip_cfg->iab_IP_Address_r16 = (NR_IAB_IP_Address_r16_t *)calloc_or_fail(1, sizeof(NR_IAB_IP_Address_r16_t));
  ip_cfg->iab_IP_Address_r16->present = NR_IAB_IP_Address_r16_PR_iPv4_Address_r16;
  const uint8_t ipv4[4] = {10, 53, 3, 2};
  init_bit_string(&ip_cfg->iab_IP_Address_r16->choice.iPv4_Address_r16, ipv4, sizeof(ipv4), 0);
  ip_cfg->iab_IP_Usage_r16 = (NR_IAB_IP_Usage_r16_t *)calloc_or_fail(1, sizeof(NR_IAB_IP_Usage_r16_t));
  *ip_cfg->iab_IP_Usage_r16 = NR_IAB_IP_Usage_r16_f1_C;
  ASN_SEQUENCE_ADD(&v1610->iab_IP_AddressConfigurationList_r16->iab_IP_AddressToAddModList_r16->list, ip_cfg);

  /* Execute RRC reconfiguration handler */
  nr_rrc_iab_process_reconfiguration(rrc_, reconf, 0);
  ASN_STRUCT_FREE(asn_DEF_NR_RRCReconfiguration, reconf);

  /* Drain MAC input FIFO in MAC context (simulating MAC task consuming NR_MAC_RRC_CONFIG_CG) */
  notifiedFIFO_elt_t *elt = pollNotifiedFIFO(&mac_nf_);
  ASSERT_NE(elt, nullptr);
  process_msg_rcc_to_mac((nr_mac_rrc_message_t *)NotifiedFifoData(elt), 0);
  delNotifiedFIFO_elt(elt);

  /* Verify BAP, BH-RLC, MAC BH-LC, IAB-ResourceConfig, and oaibap0 TUN */
  EXPECT_TRUE(rrc_->iab_ctx.bap_initialized);
  nr_bap_entity_config_t bap_cfg_snap = {};
  ASSERT_EQ(nr_bap_entity_get_cfg(&rrc_->iab_ctx.bap_entity, &bap_cfg_snap), 0);
  EXPECT_EQ(bap_cfg_snap.local_bap_address, 0x02a);
  EXPECT_EQ(bap_cfg_snap.default_ul_next_hop, 0x001);
  EXPECT_EQ(bap_cfg_snap.default_ul_bh_rlc_ch, 1);
  EXPECT_GT(nr_rlc_bh_get_avail_buf_kb(0, 1), 0u);
  EXPECT_GE(nr_mac_find_bh_lc_idx(mac_, 320), 0);
  EXPECT_TRUE(rrc_->iab_ctx.iab_resources[0].active);
  EXPECT_EQ(rrc_->iab_ctx.iab_resources[0].resource_cfg_id, 42);
  ASSERT_EQ(rrc_->iab_ctx.iab_resources[0].num_slots, 1u);
  EXPECT_EQ(rrc_->iab_ctx.iab_resources[0].slots[0], 7L);
  EXPECT_TRUE(rrc_->iab_ctx.bap_tun_initialized);
  EXPECT_STREQ(rrc_->iab_ctx.bap_tun.ifname, "oaibap0");
  EXPECT_GE(rrc_->iab_ctx.bap_tun.num_addrs, 1u);

  /* Verify release via second RRCReconfiguration */
  auto *rel_cg = (NR_CellGroupConfig_t *)calloc_or_fail(1, sizeof(NR_CellGroupConfig_t));
  rel_cg->cellGroupId = 0;
  rel_cg->ext2 = (decltype(rel_cg->ext2))calloc_or_fail(1, sizeof(*rel_cg->ext2));
  rel_cg->ext2->bh_RLC_ChannelToReleaseList_r16 =
      (decltype(rel_cg->ext2->bh_RLC_ChannelToReleaseList_r16))calloc_or_fail(
          1, sizeof(*rel_cg->ext2->bh_RLC_ChannelToReleaseList_r16));
  auto *rel_ch = (NR_BH_RLC_ChannelID_r16_t *)calloc_or_fail(1, sizeof(NR_BH_RLC_ChannelID_r16_t));
  init_bit_string(rel_ch, ch_id_bytes, sizeof(ch_id_bytes), 0);
  ASN_SEQUENCE_ADD(&rel_cg->ext2->bh_RLC_ChannelToReleaseList_r16->list, rel_ch);
  rel_cg->ext4 = (decltype(rel_cg->ext4))calloc_or_fail(1, sizeof(*rel_cg->ext4));
  rel_cg->ext4->iab_ResourceConfigToReleaseList_r17 =
      (decltype(rel_cg->ext4->iab_ResourceConfigToReleaseList_r17))calloc_or_fail(
          1, sizeof(*rel_cg->ext4->iab_ResourceConfigToReleaseList_r17));
  auto *rel_res = (NR_IAB_ResourceConfigID_r17_t *)calloc_or_fail(1, sizeof(NR_IAB_ResourceConfigID_r17_t));
  *rel_res = 42;
  ASN_SEQUENCE_ADD(&rel_cg->ext4->iab_ResourceConfigToReleaseList_r17->list, rel_res);

  void *rel_cg_buf = nullptr;
  ssize_t rel_cg_len = uper_encode_to_new_buffer(&asn_DEF_NR_CellGroupConfig, nullptr, rel_cg, &rel_cg_buf);
  ASN_STRUCT_FREE(asn_DEF_NR_CellGroupConfig, rel_cg);
  ASSERT_GT(rel_cg_len, 0);

  auto *rel_reconf = (NR_RRCReconfiguration_t *)calloc_or_fail(1, sizeof(NR_RRCReconfiguration_t));
  rel_reconf->rrc_TransactionIdentifier = 2;
  rel_reconf->criticalExtensions.present = NR_RRCReconfiguration__criticalExtensions_PR_rrcReconfiguration;
  rel_reconf->criticalExtensions.choice.rrcReconfiguration =
      (NR_RRCReconfiguration_IEs_t *)calloc_or_fail(1, sizeof(NR_RRCReconfiguration_IEs_t));
  rel_reconf->criticalExtensions.choice.rrcReconfiguration->nonCriticalExtension =
      (NR_RRCReconfiguration_v1530_IEs_t *)calloc_or_fail(1, sizeof(NR_RRCReconfiguration_v1530_IEs_t));
  rel_reconf->criticalExtensions.choice.rrcReconfiguration->nonCriticalExtension->masterCellGroup =
      (OCTET_STRING_t *)calloc_or_fail(1, sizeof(OCTET_STRING_t));
  ASSERT_EQ(OCTET_STRING_fromBuf(rel_reconf->criticalExtensions.choice.rrcReconfiguration->nonCriticalExtension->masterCellGroup,
                                 (const char *)rel_cg_buf,
                                 (int)rel_cg_len),
            0);
  free(rel_cg_buf);

  nr_rrc_iab_process_reconfiguration(rrc_, rel_reconf, 0);
  ASN_STRUCT_FREE(asn_DEF_NR_RRCReconfiguration, rel_reconf);

  elt = pollNotifiedFIFO(&mac_nf_);
  ASSERT_NE(elt, nullptr);
  process_msg_rcc_to_mac((nr_mac_rrc_message_t *)NotifiedFifoData(elt), 0);
  delNotifiedFIFO_elt(elt);

  EXPECT_EQ(nr_mac_find_bh_lc_idx(mac_, 320), -1);
  EXPECT_EQ(nr_rlc_bh_get_avail_buf_kb(0, 1), 0u);
  EXPECT_FALSE(rrc_->iab_ctx.iab_resources[0].active);

  /* Verify clean teardown */
  nr_rrc_iab_teardown(rrc_);
  EXPECT_FALSE(rrc_->iab_ctx.bap_tun_initialized);
  EXPECT_FALSE(rrc_->iab_ctx.bap_initialized);
}

/*
 * Scenario 5: NAS separation (TS 24.501 / TS 38.300)
 * - --iab-mt completes 5GS Registration without emitting NAS_PDU_SESSION_REQ or creating oaitun_ue1
 * - Standard Access UE still emits NAS_PDU_SESSION_REQ on Registration Accept
 */
TEST_F(DurantaIabM2Test, NasSeparationSuppressesPduSessionForIabMt)
{
  nr_ue_nas_t *nas = get_ue_nas_info(0);
  ASSERT_NE(nas, nullptr);
  ASSERT_NE(nas->uicc, nullptr);

  /* Ensure at least 1 configured PDU session in UICC for testing */
  bool allocated_dnn = false;
  if (nas->uicc->n_pdu_sessions == 0) {
    nas->uicc->n_pdu_sessions = 1;
    nas->uicc->pdu_sessions[0].id = 1;
    nas->uicc->pdu_sessions[0].type = PDU_SESSION_TYPE_IPV4;
    nas->uicc->pdu_sessions[0].nssai.sst = 1;
    nas->uicc->pdu_sessions[0].nssai.sd = 0xffffff;
    nas->uicc->pdu_sessions[0].dnn = strdup("internet");
    allocated_dnn = true;
  }

  /* Security-protected wrapper (7B) + plain 5GMM Registration Accept (3B) + Registration Accept payload */
  const uint8_t reg_accept_pdu[] = {
      0x7e, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, /* security protected header (7B) */
      0x7e, 0x00, 0x42,                         /* 5GMM header: Registration Accept */
      0x01, 0x01,                               /* 5GS Registration Result */
      0x77, 0x00, 0x0B, 0xF2, 0x00, 0xF1, 0x10, 0x02, 0x00, 0x41, 0xB0, 0x20, 0x78, 0x06, /* 5G-GUTI */
      0x15, 0x02, 0x01, 0x01                    /* Allowed N-SSAI: SST=1 */
  };

  auto poll_one = [](task_id_t tid) -> MessageDef * {
    MessageDef *m = nullptr;
    itti_poll_msg(tid, &m);
    return m;
  };

  /* Drain any stale messages */
  while (MessageDef *m = poll_one(TASK_NAS_NRUE)) {
    itti_free(ITTI_MSG_ORIGIN_ID(m), m);
  }
  while (MessageDef *m = poll_one(TASK_RRC_NRUE)) {
    itti_free(ITTI_MSG_ORIGIN_ID(m), m);
  }

  bool created_sec_ctx = false;
  if (!nas->security_container) {
    nas->security_container = stream_security_container_init(0, 0, nas->security.knas_enc, nas->security.knas_int);
    created_sec_ctx = true;
  }

  /* 5a) IAB-MT mode: Registration completes, NO NAS_PDU_SESSION_REQ, NO oaitun_ue1 */
  nas_set_iab_mt_mode(0, true, false, false);
  EXPECT_FALSE(nas_should_request_pdu_session(nas));
  nas_handle_registration_accept_msg(nas, reg_accept_pdu, sizeof(reg_accept_pdu));
  EXPECT_EQ(nas->fiveGMM_state, FGS_REGISTERED);
  EXPECT_EQ(nas->pdu_tun[1].sock, -1);
  EXPECT_EQ(nas->psi_status[1], PDU_SESSION_INACTIVE);

  bool saw_pdu_session_req = false;
  while (MessageDef *m = poll_one(TASK_NAS_NRUE)) {
    if (ITTI_MSG_ID(m) == NAS_PDU_SESSION_REQ) {
      saw_pdu_session_req = true;
    }
    itti_free(ITTI_MSG_ORIGIN_ID(m), m);
  }
  EXPECT_FALSE(saw_pdu_session_req);
  while (MessageDef *m = poll_one(TASK_RRC_NRUE)) {
    if (ITTI_MSG_ID(m) == NAS_UPLINK_DATA_REQ) {
      free(NAS_UPLINK_DATA_REQ(m).nasMsg.nas_data);
    }
    itti_free(ITTI_MSG_ORIGIN_ID(m), m);
  }

  /* 5b) Standard Access UE mode: emits NAS_PDU_SESSION_REQ */
  free(nas->guti);
  nas->guti = nullptr;
  nas_set_iab_mt_mode(0, false, false, false);
  EXPECT_TRUE(nas_should_request_pdu_session(nas));
  nas_handle_registration_accept_msg(nas, reg_accept_pdu, sizeof(reg_accept_pdu));

  saw_pdu_session_req = false;
  while (MessageDef *m = poll_one(TASK_NAS_NRUE)) {
    if (ITTI_MSG_ID(m) == NAS_PDU_SESSION_REQ) {
      saw_pdu_session_req = true;
    }
    itti_free(ITTI_MSG_ORIGIN_ID(m), m);
  }
  EXPECT_TRUE(saw_pdu_session_req);
  while (MessageDef *m = poll_one(TASK_RRC_NRUE)) {
    if (ITTI_MSG_ID(m) == NAS_UPLINK_DATA_REQ) {
      free(NAS_UPLINK_DATA_REQ(m).nasMsg.nas_data);
    }
    itti_free(ITTI_MSG_ORIGIN_ID(m), m);
  }
  free(nas->guti);
  nas->guti = nullptr;
  if (created_sec_ctx) {
    stream_security_container_delete(nas->security_container);
    nas->security_container = nullptr;
  }
  if (allocated_dnn) {
    free(nas->uicc->pdu_sessions[0].dnn);
    nas->uicc->pdu_sessions[0].dnn = nullptr;
    nas->uicc->n_pdu_sessions = 0;
  }
}

/*
 * DEFECT-3 regression: multi-PLMN SIB1 matching against exact selected_plmn_identity
 */
TEST_F(DurantaIabM2Test, Defect3MultiPlmnSib1ExactMatch)
{
  const NR_PLMN_IdentityInfo_t *matched_info = nullptr;
  const NR_PLMN_Identity_t *matched_plmn = nullptr;

  /* Case A: plmn_IdentityInfoList[0]=001/02 (NO iab-Support-r16), plmn_IdentityInfoList[1]=001/01 (WITH iab-Support-r16) */
  NR_SIB1_t *case_a =
      make_test_sib1_entries(make_plmn_info_with_mnc(2L, false, false), make_plmn_info_with_mnc(1L, true, false));
  nr_rrc_set_iab_mt_mode(0, true, false, false);

  rrc_->selected_plmn_identity = 1;
  EXPECT_FALSE(nr_rrc_sib1_supports_iab(rrc_, case_a, &matched_info, &matched_plmn));
  ASSERT_NE(matched_plmn, nullptr);
  EXPECT_EQ(*matched_plmn->mnc.list.array[1], 2L);

  rrc_->selected_plmn_identity = 2;
  EXPECT_TRUE(nr_rrc_sib1_supports_iab(rrc_, case_a, &matched_info, &matched_plmn));
  ASSERT_NE(matched_plmn, nullptr);
  EXPECT_EQ(*matched_plmn->mnc.list.array[1], 1L);

  /* Also verify nr_rrc_process_sib1_iab() rejects selected_plmn_identity=1 and accepts selected_plmn_identity=2 */
  rrc_->selected_plmn_identity = 1;
  EXPECT_FALSE(nr_rrc_process_sib1_iab(rrc_, &rrc_->perNB[0].SInfo, case_a, false));
  EXPECT_FALSE(rrc_->perNB[0].SInfo.sib1_validity);

  NR_SIB1_t *case_a_accept =
      make_test_sib1_entries(make_plmn_info_with_mnc(2L, false, false), make_plmn_info_with_mnc(1L, true, false));
  rrc_->selected_plmn_identity = 2;
  EXPECT_TRUE(nr_rrc_process_sib1_iab(rrc_, &rrc_->perNB[0].SInfo, case_a_accept, false));
  EXPECT_TRUE(rrc_->perNB[0].SInfo.sib1_validity);
  ASSERT_NE(get_ue_nas_info(0)->sn_id, nullptr);
  EXPECT_EQ(get_ue_nas_info(0)->sn_id->mnc, 1);
  reset_rrc_si_state(rrc_, &mac_nf_);

  /* Case B (reversed): plmn[0]=001/01 (WITH iab-Support-r16), plmn[1]=001/02 (NO iab-Support-r16) */
  NR_SIB1_t *case_b =
      make_test_sib1_entries(make_plmn_info_with_mnc(1L, true, false), make_plmn_info_with_mnc(2L, false, false));
  rrc_->selected_plmn_identity = 1;
  EXPECT_TRUE(nr_rrc_sib1_supports_iab(rrc_, case_b, &matched_info, &matched_plmn));
  EXPECT_EQ(*matched_plmn->mnc.list.array[1], 1L);
  rrc_->selected_plmn_identity = 2;
  EXPECT_FALSE(nr_rrc_sib1_supports_iab(rrc_, case_b, &matched_info, &matched_plmn));
  EXPECT_EQ(*matched_plmn->mnc.list.array[1], 2L);
  ASN_STRUCT_FREE(asn_DEF_NR_SIB1, case_b);

  /* Standard Access UE on multi-PLMN SIB1 with selected_plmn_identity=2 also resolves 2nd PLMN entry */
  nr_rrc_set_iab_mt_mode(0, false, false, false);
  NR_SIB1_t *std_multi =
      make_test_sib1_entries(make_plmn_info_with_mnc(2L, false, false), make_plmn_info_with_mnc(1L, false, false));
  rrc_->selected_plmn_identity = 2;
  EXPECT_TRUE(nr_rrc_sib1_supports_iab(rrc_, std_multi, &matched_info, &matched_plmn));
  ASSERT_NE(matched_plmn, nullptr);
  EXPECT_EQ(*matched_plmn->mnc.list.array[1], 1L);
  ASN_STRUCT_FREE(asn_DEF_NR_SIB1, std_multi);
}

/*
 * DEFECT-4 regression:
 * - Valid 10-bit bap_Address_r16 == 0 is preserved across CellGroupConfig.ext2.bap_Address_r16 = 5
 * - Subsequent RRCReconfiguration updates BAP config in place under lock without destroying live bap_entity/routes
 */
TEST_F(DurantaIabM2Test, Defect4BapZeroAddressAndLiveReconfigPreservesRoutes)
{
  nr_rrc_set_iab_mt_mode(0, true, false, false);

  auto encode_cg_with_bap = [](uint16_t bap_addr10) -> OCTET_STRING_t * {
    NR_CellGroupConfig_t *cg = (NR_CellGroupConfig_t *)calloc_or_fail(1, sizeof(NR_CellGroupConfig_t));
    cg->cellGroupId = 0;
    cg->ext2 = (decltype(cg->ext2))calloc_or_fail(1, sizeof(*cg->ext2));
    cg->ext2->bap_Address_r16 = (BIT_STRING_t *)calloc_or_fail(1, sizeof(BIT_STRING_t));
    const uint8_t bytes[2] = {(uint8_t)((bap_addr10 >> 2) & 0xffU), (uint8_t)((bap_addr10 & 0x03U) << 6)};
    init_bit_string(cg->ext2->bap_Address_r16, bytes, sizeof(bytes), 6);
    void *cg_buf = nullptr;
    ssize_t cg_len = uper_encode_to_new_buffer(&asn_DEF_NR_CellGroupConfig, nullptr, cg, &cg_buf);
    ASN_STRUCT_FREE(asn_DEF_NR_CellGroupConfig, cg);
    EXPECT_GT(cg_len, 0);
    auto *os = (OCTET_STRING_t *)calloc_or_fail(1, sizeof(OCTET_STRING_t));
    EXPECT_EQ(OCTET_STRING_fromBuf(os, (const char *)cg_buf, (int)cg_len), 0);
    free(cg_buf);
    return os;
  };

  auto make_bap_reconfig = [&](bool include_bap_addr,
                               uint16_t bap_addr10,
                               uint16_t def_ul_addr10,
                               uint16_t def_ul_path10,
                               uint16_t def_ul_ch,
                               bool include_ip_tun,
                               OCTET_STRING_t *master_cg) -> NR_RRCReconfiguration_t * {
    auto *reconf = (NR_RRCReconfiguration_t *)calloc_or_fail(1, sizeof(NR_RRCReconfiguration_t));
    reconf->rrc_TransactionIdentifier = 1;
    reconf->criticalExtensions.present = NR_RRCReconfiguration__criticalExtensions_PR_rrcReconfiguration;
    auto *ies = (NR_RRCReconfiguration_IEs_t *)calloc_or_fail(1, sizeof(NR_RRCReconfiguration_IEs_t));
    reconf->criticalExtensions.choice.rrcReconfiguration = ies;
    auto *v1530 = (NR_RRCReconfiguration_v1530_IEs_t *)calloc_or_fail(1, sizeof(NR_RRCReconfiguration_v1530_IEs_t));
    ies->nonCriticalExtension = v1530;
    v1530->masterCellGroup = master_cg;
    auto *v1540 = (NR_RRCReconfiguration_v1540_IEs_t *)calloc_or_fail(1, sizeof(NR_RRCReconfiguration_v1540_IEs_t));
    v1530->nonCriticalExtension = v1540;
    auto *v1560 = (NR_RRCReconfiguration_v1560_IEs_t *)calloc_or_fail(1, sizeof(NR_RRCReconfiguration_v1560_IEs_t));
    v1540->nonCriticalExtension = v1560;
    auto *v1610 = (NR_RRCReconfiguration_v1610_IEs_t *)calloc_or_fail(1, sizeof(NR_RRCReconfiguration_v1610_IEs_t));
    v1560->nonCriticalExtension = v1610;

    v1610->bap_Config_r16 = (NR_SetupRelease_BAP_Config_r16_t *)calloc_or_fail(1, sizeof(NR_SetupRelease_BAP_Config_r16_t));
    v1610->bap_Config_r16->present = NR_SetupRelease_BAP_Config_r16_PR_setup;
    auto *bap_cfg = (NR_BAP_Config_r16_t *)calloc_or_fail(1, sizeof(NR_BAP_Config_r16_t));
    v1610->bap_Config_r16->choice.setup = bap_cfg;
    if (include_bap_addr) {
      bap_cfg->bap_Address_r16 = (BIT_STRING_t *)calloc_or_fail(1, sizeof(BIT_STRING_t));
      const uint8_t bap_bytes[2] = {(uint8_t)((bap_addr10 >> 2) & 0xffU), (uint8_t)((bap_addr10 & 0x03U) << 6)};
      init_bit_string(bap_cfg->bap_Address_r16, bap_bytes, sizeof(bap_bytes), 6);
    }
    bap_cfg->defaultUL_BAP_RoutingID_r16 = (NR_BAP_RoutingID_r16_t *)calloc_or_fail(1, sizeof(NR_BAP_RoutingID_r16_t));
    const uint8_t ul_addr_bytes[2] = {(uint8_t)((def_ul_addr10 >> 2) & 0xffU), (uint8_t)((def_ul_addr10 & 0x03U) << 6)};
    const uint8_t ul_path_bytes[2] = {(uint8_t)((def_ul_path10 >> 2) & 0xffU), (uint8_t)((def_ul_path10 & 0x03U) << 6)};
    init_bit_string(&bap_cfg->defaultUL_BAP_RoutingID_r16->bap_Address_r16, ul_addr_bytes, sizeof(ul_addr_bytes), 6);
    init_bit_string(&bap_cfg->defaultUL_BAP_RoutingID_r16->bap_PathId_r16, ul_path_bytes, sizeof(ul_path_bytes), 6);
    bap_cfg->defaultUL_BH_RLC_Channel_r16 = (NR_BH_RLC_ChannelID_r16_t *)calloc_or_fail(1, sizeof(NR_BH_RLC_ChannelID_r16_t));
    const uint8_t ch_bytes[2] = {(uint8_t)(def_ul_ch >> 8), (uint8_t)(def_ul_ch & 0xffU)};
    init_bit_string(bap_cfg->defaultUL_BH_RLC_Channel_r16, ch_bytes, sizeof(ch_bytes), 0);

    if (include_ip_tun) {
      v1610->iab_IP_AddressConfigurationList_r16 =
          (NR_IAB_IP_AddressConfigurationList_r16_t *)calloc_or_fail(1, sizeof(NR_IAB_IP_AddressConfigurationList_r16_t));
      v1610->iab_IP_AddressConfigurationList_r16->iab_IP_AddressToAddModList_r16 =
          (decltype(v1610->iab_IP_AddressConfigurationList_r16->iab_IP_AddressToAddModList_r16))calloc_or_fail(
              1, sizeof(*v1610->iab_IP_AddressConfigurationList_r16->iab_IP_AddressToAddModList_r16));
      auto *ip_cfg = (NR_IAB_IP_AddressConfiguration_r16_t *)calloc_or_fail(1, sizeof(NR_IAB_IP_AddressConfiguration_r16_t));
      ip_cfg->iab_IP_AddressIndex_r16 = 1;
      ip_cfg->iab_IP_Address_r16 = (NR_IAB_IP_Address_r16_t *)calloc_or_fail(1, sizeof(NR_IAB_IP_Address_r16_t));
      ip_cfg->iab_IP_Address_r16->present = NR_IAB_IP_Address_r16_PR_iPv4_Address_r16;
      const uint8_t ipv4[4] = {10, 53, 3, 2};
      init_bit_string(&ip_cfg->iab_IP_Address_r16->choice.iPv4_Address_r16, ipv4, sizeof(ipv4), 0);
      ASN_SEQUENCE_ADD(&v1610->iab_IP_AddressConfigurationList_r16->iab_IP_AddressToAddModList_r16->list, ip_cfg);
    }
    return reconf;
  };

  /* 1st RRCReconfiguration: bap_Address_r16 = 0, live oaibap0 TUN, and CellGroupConfig ext2 bap_Address_r16 = 5 */
  NR_RRCReconfiguration_t *reconf1 = make_bap_reconfig(true, 0, 1, 1, 1, true, encode_cg_with_bap(5));
  nr_rrc_iab_process_reconfiguration(rrc_, reconf1, 0);
  ASN_STRUCT_FREE(asn_DEF_NR_RRCReconfiguration, reconf1);

  notifiedFIFO_elt_t *elt = pollNotifiedFIFO(&mac_nf_);
  if (elt) {
    auto *msg = (nr_mac_rrc_message_t *)NotifiedFifoData(elt);
    ASN_STRUCT_FREE(asn_DEF_NR_CellGroupConfig, msg->payload.config_cg.cellGroupConfig);
    delNotifiedFIFO_elt(elt);
  }

  EXPECT_TRUE(rrc_->iab_ctx.bap_initialized);
  EXPECT_TRUE(rrc_->iab_ctx.bap_address_configured);
  EXPECT_EQ(rrc_->iab_ctx.local_bap_address, 0);
  nr_bap_entity_config_t cfg_live = {};
  ASSERT_EQ(nr_bap_entity_get_cfg(&rrc_->iab_ctx.bap_entity, &cfg_live), 0);
  EXPECT_EQ(cfg_live.local_bap_address, 0);
  EXPECT_TRUE(rrc_->iab_ctx.bap_tun_initialized);

  /* Install custom BAP route that must survive a subsequent live BAP-Config-r16 update */
  const nr_bap_routing_id_t custom_route = {.bap_address = 0x111, .path_id = 3};
  ASSERT_EQ(nr_bap_entity_add_route(&rrc_->iab_ctx.bap_entity, &custom_route, 0x002), 0);
  ASSERT_TRUE(nr_bap_entity_has_route_for_id(&rrc_->iab_ctx.bap_entity, &custom_route));

  /* 2nd RRCReconfiguration while oaibap0 TUN thread is active */
  NR_RRCReconfiguration_t *reconf2 = make_bap_reconfig(false, 0, 3, 2, 2, false, nullptr);
  nr_rrc_iab_process_reconfiguration(rrc_, reconf2, 0);
  ASN_STRUCT_FREE(asn_DEF_NR_RRCReconfiguration, reconf2);

  EXPECT_TRUE(rrc_->iab_ctx.bap_initialized);
  EXPECT_EQ(rrc_->iab_ctx.local_bap_address, 0);
  ASSERT_EQ(nr_bap_entity_get_cfg(&rrc_->iab_ctx.bap_entity, &cfg_live), 0);
  EXPECT_EQ(cfg_live.local_bap_address, 0);
  EXPECT_EQ(cfg_live.default_ul_next_hop, 3);
  EXPECT_EQ(cfg_live.default_ul_routing_id.path_id, 2);
  EXPECT_EQ(cfg_live.default_ul_bh_rlc_ch, 2);
  EXPECT_TRUE(nr_bap_entity_has_route_for_id(&rrc_->iab_ctx.bap_entity, &custom_route));

  nr_rrc_iab_teardown(rrc_);
  EXPECT_FALSE(rrc_->iab_ctx.bap_address_configured);
  EXPECT_FALSE(rrc_->iab_ctx.bap_initialized);
  EXPECT_FALSE(rrc_->iab_ctx.bap_tun_initialized);
}

/*
 * M4-4: BH-RLC-ChannelConfig with schedulingRequestID = 0 populates sr_id = 0 in MAC BH-LC list,
 * and absent schedulingRequestID populates sr_id = -1.
 */
TEST_F(DurantaIabM2Test, BhRlcSchedulingRequestIdPopulatesMacSrId)
{
  nr_rrc_set_iab_mt_mode(0, true, false, false);

  NR_CellGroupConfig_t *cg = (NR_CellGroupConfig_t *)calloc_or_fail(1, sizeof(NR_CellGroupConfig_t));
  cg->cellGroupId = 0;
  const uint8_t mt_bap_addr[2] = {0x0a, 0x80};    /* 0x02a */
  const uint8_t donor_bap_addr[2] = {0x00, 0x40}; /* 0x001 */
  const uint8_t path_id[2] = {0x00, 0x00};        /* 0x000 */
  const uint8_t ch1_bytes[2] = {0x00, 0x01};      /* ch_id = 1 */
  const uint8_t ch2_bytes[2] = {0x00, 0x02};      /* ch_id = 2 */

  cg->ext2 = (decltype(cg->ext2))calloc_or_fail(1, sizeof(*cg->ext2));
  cg->ext2->bap_Address_r16 = (BIT_STRING_t *)calloc_or_fail(1, sizeof(BIT_STRING_t));
  init_bit_string(cg->ext2->bap_Address_r16, mt_bap_addr, sizeof(mt_bap_addr), 6);
  cg->ext2->bh_RLC_ChannelToAddModList_r16 =
      (decltype(cg->ext2->bh_RLC_ChannelToAddModList_r16))calloc_or_fail(
          1, sizeof(*cg->ext2->bh_RLC_ChannelToAddModList_r16));

  auto add_bh_ch = [&](long lcid, const uint8_t ch_bytes[2], bool with_sr_id, long sr_id_val) {
    auto *bh_ch = (NR_BH_RLC_ChannelConfig_r16_t *)calloc_or_fail(1, sizeof(NR_BH_RLC_ChannelConfig_r16_t));
    bh_ch->bh_LogicalChannelIdentity_r16 =
        (NR_BH_LogicalChannelIdentity_r16_t *)calloc_or_fail(1, sizeof(NR_BH_LogicalChannelIdentity_r16_t));
    bh_ch->bh_LogicalChannelIdentity_r16->present = NR_BH_LogicalChannelIdentity_r16_PR_bh_LogicalChannelIdentityExt_r16;
    bh_ch->bh_LogicalChannelIdentity_r16->choice.bh_LogicalChannelIdentityExt_r16 = lcid;
    init_bit_string(&bh_ch->bh_RLC_ChannelID_r16, ch_bytes, 2, 0);

    bh_ch->mac_LogicalChannelConfig_r16 =
        (NR_LogicalChannelConfig_t *)calloc_or_fail(1, sizeof(NR_LogicalChannelConfig_t));
    bh_ch->mac_LogicalChannelConfig_r16->ul_SpecificParameters =
        (decltype(bh_ch->mac_LogicalChannelConfig_r16->ul_SpecificParameters))calloc_or_fail(
            1, sizeof(*bh_ch->mac_LogicalChannelConfig_r16->ul_SpecificParameters));
    auto *ul_sp = bh_ch->mac_LogicalChannelConfig_r16->ul_SpecificParameters;
    ul_sp->priority = 1;
    ul_sp->prioritisedBitRate = NR_LogicalChannelConfig__ul_SpecificParameters__prioritisedBitRate_infinity;
    ul_sp->bucketSizeDuration = NR_LogicalChannelConfig__ul_SpecificParameters__bucketSizeDuration_ms100;
    ul_sp->logicalChannelGroup = (long *)calloc_or_fail(1, sizeof(long));
    *ul_sp->logicalChannelGroup = 0;
    if (with_sr_id) {
      ul_sp->schedulingRequestID = (NR_SchedulingRequestId_t *)calloc_or_fail(1, sizeof(NR_SchedulingRequestId_t));
      *ul_sp->schedulingRequestID = sr_id_val;
    }
    ASN_SEQUENCE_ADD(&cg->ext2->bh_RLC_ChannelToAddModList_r16->list, bh_ch);
  };

  add_bh_ch(320, ch1_bytes, true, 0);
  add_bh_ch(321, ch2_bytes, false, 0);

  void *cg_buf = nullptr;
  ssize_t cg_len = uper_encode_to_new_buffer(&asn_DEF_NR_CellGroupConfig, nullptr, cg, &cg_buf);
  ASN_STRUCT_FREE(asn_DEF_NR_CellGroupConfig, cg);
  ASSERT_GT(cg_len, 0);

  auto *reconf = (NR_RRCReconfiguration_t *)calloc_or_fail(1, sizeof(NR_RRCReconfiguration_t));
  reconf->rrc_TransactionIdentifier = 1;
  reconf->criticalExtensions.present = NR_RRCReconfiguration__criticalExtensions_PR_rrcReconfiguration;
  auto *ies = (NR_RRCReconfiguration_IEs_t *)calloc_or_fail(1, sizeof(NR_RRCReconfiguration_IEs_t));
  reconf->criticalExtensions.choice.rrcReconfiguration = ies;
  auto *v1530 = (NR_RRCReconfiguration_v1530_IEs_t *)calloc_or_fail(1, sizeof(NR_RRCReconfiguration_v1530_IEs_t));
  ies->nonCriticalExtension = v1530;
  v1530->masterCellGroup = (OCTET_STRING_t *)calloc_or_fail(1, sizeof(OCTET_STRING_t));
  ASSERT_EQ(OCTET_STRING_fromBuf(v1530->masterCellGroup, (const char *)cg_buf, (int)cg_len), 0);
  free(cg_buf);

  auto *v1540 = (NR_RRCReconfiguration_v1540_IEs_t *)calloc_or_fail(1, sizeof(NR_RRCReconfiguration_v1540_IEs_t));
  v1530->nonCriticalExtension = v1540;
  auto *v1560 = (NR_RRCReconfiguration_v1560_IEs_t *)calloc_or_fail(1, sizeof(NR_RRCReconfiguration_v1560_IEs_t));
  v1540->nonCriticalExtension = v1560;
  auto *v1610 = (NR_RRCReconfiguration_v1610_IEs_t *)calloc_or_fail(1, sizeof(NR_RRCReconfiguration_v1610_IEs_t));
  v1560->nonCriticalExtension = v1610;

  v1610->bap_Config_r16 = (NR_SetupRelease_BAP_Config_r16_t *)calloc_or_fail(1, sizeof(NR_SetupRelease_BAP_Config_r16_t));
  v1610->bap_Config_r16->present = NR_SetupRelease_BAP_Config_r16_PR_setup;
  auto *bap_cfg = (NR_BAP_Config_r16_t *)calloc_or_fail(1, sizeof(NR_BAP_Config_r16_t));
  v1610->bap_Config_r16->choice.setup = bap_cfg;
  bap_cfg->bap_Address_r16 = (BIT_STRING_t *)calloc_or_fail(1, sizeof(BIT_STRING_t));
  init_bit_string(bap_cfg->bap_Address_r16, mt_bap_addr, sizeof(mt_bap_addr), 6);
  bap_cfg->defaultUL_BAP_RoutingID_r16 = (NR_BAP_RoutingID_r16_t *)calloc_or_fail(1, sizeof(NR_BAP_RoutingID_r16_t));
  init_bit_string(&bap_cfg->defaultUL_BAP_RoutingID_r16->bap_Address_r16, donor_bap_addr, sizeof(donor_bap_addr), 6);
  init_bit_string(&bap_cfg->defaultUL_BAP_RoutingID_r16->bap_PathId_r16, path_id, sizeof(path_id), 6);
  bap_cfg->defaultUL_BH_RLC_Channel_r16 = (NR_BH_RLC_ChannelID_r16_t *)calloc_or_fail(1, sizeof(NR_BH_RLC_ChannelID_r16_t));
  init_bit_string(bap_cfg->defaultUL_BH_RLC_Channel_r16, ch1_bytes, sizeof(ch1_bytes), 0);

  nr_rrc_iab_process_reconfiguration(rrc_, reconf, 0);
  ASN_STRUCT_FREE(asn_DEF_NR_RRCReconfiguration, reconf);

  notifiedFIFO_elt_t *elt = pollNotifiedFIFO(&mac_nf_);
  ASSERT_NE(elt, nullptr);
  process_msg_rcc_to_mac((nr_mac_rrc_message_t *)NotifiedFifoData(elt), 0);
  delNotifiedFIFO_elt(elt);

  EXPECT_GE(nr_mac_find_bh_lc_idx(mac_, 320), 0);
  EXPECT_GE(nr_mac_find_bh_lc_idx(mac_, 321), 0);

  auto find_lc_sr_id = [](const NR_UE_MAC_INST_t *mac, long lcid, int *out_sr_id) -> bool {
    for (int idx = 0; idx < mac->lc_ordered_list.count; idx++) {
      if (mac->lc_ordered_list.array[idx]->lcid == lcid) {
        *out_sr_id = mac->lc_ordered_list.array[idx]->sr_id;
        return true;
      }
    }
    return false;
  };

  int sr_id_320 = -99;
  int sr_id_321 = -99;
  ASSERT_TRUE(find_lc_sr_id(mac_, 320, &sr_id_320));
  ASSERT_TRUE(find_lc_sr_id(mac_, 321, &sr_id_321));
  EXPECT_EQ(sr_id_320, 0);
  EXPECT_EQ(sr_id_321, -1);

  EXPECT_EQ(nr_mac_release_bh_lc(mac_, 320), 0);
  EXPECT_EQ(nr_mac_release_bh_lc(mac_, 321), 0);
  nr_rrc_iab_teardown(rrc_);
}

TEST_F(DurantaIabM2Test, M5ColocatedIpcPublishesMtReadyRoutesTransitAndEmitsBhRlf)
{
  char tmp_dir[] = "/tmp/nr_rrc_ipc_XXXXXX";
  ASSERT_NE(mkdtemp(tmp_dir), nullptr);
  char uds_path[108] = {};
  snprintf(uds_path, sizeof(uds_path), "%s/iab_ctrl.sock", tmp_dir);

  nr_rrc_set_iab_mt_mode(0, true, false, false);
  nr_rrc_set_iab_ipc_uds_path(0, uds_path);
  ASSERT_TRUE(rrc_->iab_ctx.ipc_initialized);
  const std::string shm_name = rrc_->iab_ctx.ipc_srv.shm_name;

  // Connect mock IAB-DU client BEFORE RRCReconfiguration completes
  const int cfd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
  ASSERT_GE(cfd, 0);
  struct sockaddr_un addr = {};
  addr.sun_family = AF_UNIX;
  snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", uds_path);
  ASSERT_EQ(connect(cfd, reinterpret_cast<const struct sockaddr *>(&addr), sizeof(addr)), 0);

  // Build RRCReconfiguration with CellGroupConfig (BH-RLC ch=1, eLCID=320) + BAP-Config + IPv4 10.53.3.2
  NR_CellGroupConfig_t *cg = (NR_CellGroupConfig_t *)calloc_or_fail(1, sizeof(NR_CellGroupConfig_t));
  cg->cellGroupId = 0;
  const uint8_t mt_bap_addr[2] = {0x0a, 0x80};    /* 0x02a */
  const uint8_t donor_bap_addr[2] = {0x00, 0x40}; /* 0x001 */
  const uint8_t path_id[2] = {0x00, 0x40};        /* 0x001 */
  const uint8_t ch_id_bytes[2] = {0x00, 0x01};    /* ch_id = 1 */

  cg->ext2 = (decltype(cg->ext2))calloc_or_fail(1, sizeof(*cg->ext2));
  cg->ext2->bh_RLC_ChannelToAddModList_r16 =
      (decltype(cg->ext2->bh_RLC_ChannelToAddModList_r16))calloc_or_fail(
          1, sizeof(*cg->ext2->bh_RLC_ChannelToAddModList_r16));
  auto *bh_ch = (NR_BH_RLC_ChannelConfig_r16_t *)calloc_or_fail(1, sizeof(NR_BH_RLC_ChannelConfig_r16_t));
  bh_ch->bh_LogicalChannelIdentity_r16 =
      (NR_BH_LogicalChannelIdentity_r16_t *)calloc_or_fail(1, sizeof(NR_BH_LogicalChannelIdentity_r16_t));
  bh_ch->bh_LogicalChannelIdentity_r16->present = NR_BH_LogicalChannelIdentity_r16_PR_bh_LogicalChannelIdentityExt_r16;
  bh_ch->bh_LogicalChannelIdentity_r16->choice.bh_LogicalChannelIdentityExt_r16 = 320;
  init_bit_string(&bh_ch->bh_RLC_ChannelID_r16, ch_id_bytes, sizeof(ch_id_bytes), 0);
  ASN_SEQUENCE_ADD(&cg->ext2->bh_RLC_ChannelToAddModList_r16->list, bh_ch);

  void *cg_buf = nullptr;
  ssize_t cg_len = uper_encode_to_new_buffer(&asn_DEF_NR_CellGroupConfig, nullptr, cg, &cg_buf);
  ASN_STRUCT_FREE(asn_DEF_NR_CellGroupConfig, cg);
  ASSERT_GT(cg_len, 0);

  auto *reconf = (NR_RRCReconfiguration_t *)calloc_or_fail(1, sizeof(NR_RRCReconfiguration_t));
  reconf->rrc_TransactionIdentifier = 1;
  reconf->criticalExtensions.present = NR_RRCReconfiguration__criticalExtensions_PR_rrcReconfiguration;
  auto *ies = (NR_RRCReconfiguration_IEs_t *)calloc_or_fail(1, sizeof(NR_RRCReconfiguration_IEs_t));
  reconf->criticalExtensions.choice.rrcReconfiguration = ies;
  auto *v1530 = (NR_RRCReconfiguration_v1530_IEs_t *)calloc_or_fail(1, sizeof(NR_RRCReconfiguration_v1530_IEs_t));
  ies->nonCriticalExtension = v1530;
  v1530->masterCellGroup = (OCTET_STRING_t *)calloc_or_fail(1, sizeof(OCTET_STRING_t));
  ASSERT_EQ(OCTET_STRING_fromBuf(v1530->masterCellGroup, (const char *)cg_buf, (int)cg_len), 0);
  free(cg_buf);

  auto *v1540 = (NR_RRCReconfiguration_v1540_IEs_t *)calloc_or_fail(1, sizeof(NR_RRCReconfiguration_v1540_IEs_t));
  v1530->nonCriticalExtension = v1540;
  auto *v1560 = (NR_RRCReconfiguration_v1560_IEs_t *)calloc_or_fail(1, sizeof(NR_RRCReconfiguration_v1560_IEs_t));
  v1540->nonCriticalExtension = v1560;
  auto *v1610 = (NR_RRCReconfiguration_v1610_IEs_t *)calloc_or_fail(1, sizeof(NR_RRCReconfiguration_v1610_IEs_t));
  v1560->nonCriticalExtension = v1610;

  v1610->bap_Config_r16 = (NR_SetupRelease_BAP_Config_r16_t *)calloc_or_fail(1, sizeof(NR_SetupRelease_BAP_Config_r16_t));
  v1610->bap_Config_r16->present = NR_SetupRelease_BAP_Config_r16_PR_setup;
  auto *bap_cfg = (NR_BAP_Config_r16_t *)calloc_or_fail(1, sizeof(NR_BAP_Config_r16_t));
  v1610->bap_Config_r16->choice.setup = bap_cfg;
  bap_cfg->bap_Address_r16 = (BIT_STRING_t *)calloc_or_fail(1, sizeof(BIT_STRING_t));
  init_bit_string(bap_cfg->bap_Address_r16, mt_bap_addr, sizeof(mt_bap_addr), 6);
  bap_cfg->defaultUL_BAP_RoutingID_r16 = (NR_BAP_RoutingID_r16_t *)calloc_or_fail(1, sizeof(NR_BAP_RoutingID_r16_t));
  init_bit_string(&bap_cfg->defaultUL_BAP_RoutingID_r16->bap_Address_r16, donor_bap_addr, sizeof(donor_bap_addr), 6);
  init_bit_string(&bap_cfg->defaultUL_BAP_RoutingID_r16->bap_PathId_r16, path_id, sizeof(path_id), 6);
  bap_cfg->defaultUL_BH_RLC_Channel_r16 = (NR_BH_RLC_ChannelID_r16_t *)calloc_or_fail(1, sizeof(NR_BH_RLC_ChannelID_r16_t));
  init_bit_string(bap_cfg->defaultUL_BH_RLC_Channel_r16, ch_id_bytes, sizeof(ch_id_bytes), 0);

  v1610->iab_IP_AddressConfigurationList_r16 =
      (NR_IAB_IP_AddressConfigurationList_r16_t *)calloc_or_fail(1, sizeof(NR_IAB_IP_AddressConfigurationList_r16_t));
  v1610->iab_IP_AddressConfigurationList_r16->iab_IP_AddressToAddModList_r16 =
      (decltype(v1610->iab_IP_AddressConfigurationList_r16->iab_IP_AddressToAddModList_r16))calloc_or_fail(
          1, sizeof(*v1610->iab_IP_AddressConfigurationList_r16->iab_IP_AddressToAddModList_r16));
  auto *ip_cfg = (NR_IAB_IP_AddressConfiguration_r16_t *)calloc_or_fail(1, sizeof(NR_IAB_IP_AddressConfiguration_r16_t));
  ip_cfg->iab_IP_AddressIndex_r16 = 1;
  ip_cfg->iab_IP_Address_r16 = (NR_IAB_IP_Address_r16_t *)calloc_or_fail(1, sizeof(NR_IAB_IP_Address_r16_t));
  ip_cfg->iab_IP_Address_r16->present = NR_IAB_IP_Address_r16_PR_iPv4_Address_r16;
  const uint8_t ipv4[4] = {10, 53, 3, 2};
  init_bit_string(&ip_cfg->iab_IP_Address_r16->choice.iPv4_Address_r16, ipv4, sizeof(ipv4), 0);
  ASN_SEQUENCE_ADD(&v1610->iab_IP_AddressConfigurationList_r16->iab_IP_AddressToAddModList_r16->list, ip_cfg);

  nr_rrc_iab_process_reconfiguration(rrc_, reconf, 0);
  ASN_STRUCT_FREE(asn_DEF_NR_RRCReconfiguration, reconf);

  notifiedFIFO_elt_t *elt = pollNotifiedFIFO(&mac_nf_);
  ASSERT_NE(elt, nullptr);
  process_msg_rcc_to_mac((nr_mac_rrc_message_t *)NotifiedFifoData(elt), 0);
  delNotifiedFIFO_elt(elt);

  EXPECT_TRUE(rrc_->iab_ctx.ipc_mt_ready_published);

  // Receive MT_READY + SCM_RIGHTS [mt_to_du_efd, du_to_mt_efd] on UDS
  auto recv_uds = [&](iab_ipc_hdr_t *out_hdr, std::vector<uint8_t> *out_payload, int out_fds[2], int *out_nfds) -> bool {
    uint8_t buf[sizeof(iab_ipc_hdr_t) + 1024];
    union {
      char buf[CMSG_SPACE(sizeof(int) * 2)];
      struct cmsghdr align;
    } cmsg_buf = {};
    struct iovec iov = {buf, sizeof(buf)};
    struct msghdr msg = {};
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1;
    msg.msg_control = cmsg_buf.buf;
    msg.msg_controllen = sizeof(cmsg_buf.buf);
    struct pollfd pfd = {cfd, POLLIN, 0};
    if (poll(&pfd, 1, 2000) <= 0)
      return false;
    const ssize_t n = recvmsg(cfd, &msg, 0);
    if (n < static_cast<ssize_t>(sizeof(iab_ipc_hdr_t)))
      return false;
    memcpy(out_hdr, buf, sizeof(*out_hdr));
    out_payload->assign(buf + sizeof(iab_ipc_hdr_t), buf + n);
    if (out_nfds) {
      *out_nfds = 0;
      for (struct cmsghdr *cm = CMSG_FIRSTHDR(&msg); cm != nullptr; cm = CMSG_NXTHDR(&msg, cm)) {
        if (cm->cmsg_level == SOL_SOCKET && cm->cmsg_type == SCM_RIGHTS) {
          const size_t cnt = (cm->cmsg_len - CMSG_LEN(0)) / sizeof(int);
          for (size_t i = 0; i < cnt && i < 2; ++i) {
            memcpy(&out_fds[i], CMSG_DATA(cm) + i * sizeof(int), sizeof(int));
            (*out_nfds)++;
          }
        }
      }
    }
    return true;
  };

  iab_ipc_hdr_t hdr = {};
  std::vector<uint8_t> payload;
  int efds[2] = {-1, -1};
  int nfds = 0;
  ASSERT_TRUE(recv_uds(&hdr, &payload, efds, &nfds));
  EXPECT_EQ(hdr.msg_type, IAB_IPC_MSG_MT_READY);
  ASSERT_EQ(payload.size(), sizeof(iab_ipc_mt_ready_t));
  ASSERT_EQ(nfds, 2);

  iab_ipc_mt_ready_t mt_ready = {};
  memcpy(&mt_ready, payload.data(), sizeof(mt_ready));
  EXPECT_EQ(mt_ready.bap_address, 0x02au);
  EXPECT_EQ(mt_ready.donor_bap_address, 0x001u);
  EXPECT_EQ(mt_ready.parent_bap_address, 0x001u);
  EXPECT_EQ(mt_ready.default_ul_bh_rlc_ch, 1u);
  EXPECT_EQ(mt_ready.has_ipv4, 1u);
  EXPECT_EQ(mt_ready.f1c_ipv4_be, htonl(0x0a350302u));
  EXPECT_STREQ(mt_ready.shm_name, shm_name.c_str());

  const int shm_fd = shm_open(mt_ready.shm_name, O_RDWR, 0660);
  ASSERT_GE(shm_fd, 0);
  auto *shm = static_cast<iab_shm_region_t *>(
      mmap(nullptr, sizeof(iab_shm_region_t), PROT_READ | PROT_WRITE, MAP_SHARED, shm_fd, 0));
  ASSERT_NE(shm, MAP_FAILED);

  // DL child-bound BAP PDU -> routed via tx_du_transit_cb into mt_to_du SHM ring
  const nr_bap_routing_id_t child_id = {0x050u, 1u};
  ASSERT_EQ(nr_bap_entity_add_child_peer(&rrc_->iab_ctx.bap_entity, 0x050u), 0);
  ASSERT_EQ(nr_bap_entity_add_route(&rrc_->iab_ctx.bap_entity, &child_id, 0x050u), 0);
  uint8_t dl_pdu[7] = {0};
  const nr_bap_data_hdr_t dhdr = {.routing_id = child_id};
  ASSERT_EQ(nr_bap_encode_data_hdr(dl_pdu, &dhdr), 0);
  dl_pdu[3] = 0xca;
  dl_pdu[4] = 0xfe;
  dl_pdu[5] = 0xba;
  dl_pdu[6] = 0xbe;
  ASSERT_EQ(nr_bap_entity_handle_rx_pdu(&rrc_->iab_ctx.bap_entity, 0x001u, 1u, dl_pdu, sizeof(dl_pdu)), 0);

  struct pollfd mt_pfd = {efds[0], POLLIN, 0};
  ASSERT_GT(poll(&mt_pfd, 1, 2000), 0);
  const uint64_t r = shm->mt_to_du.read_idx.load(std::memory_order_relaxed);
  const uint64_t w = shm->mt_to_du.write_idx.load(std::memory_order_acquire);
  ASSERT_EQ(w - r, 1u);
  const iab_shm_slot_t &dl_slot = shm->mt_to_du.slots[r & (IAB_IPC_SHM_RING_CAP - 1u)];
  EXPECT_EQ(dl_slot.prior_hop_bap, 0x001u);
  EXPECT_EQ(dl_slot.next_hop_bap, 0x050u);
  EXPECT_EQ(dl_slot.pdu_len, sizeof(dl_pdu));
  EXPECT_EQ(memcmp(dl_slot.data, dl_pdu, sizeof(dl_pdu)), 0);
  shm->mt_to_du.read_idx.store(r + 1u, std::memory_order_release);

  // UL pre-routed PDU in du_to_mt SHM ring -> consumed and sent via nr_bap_entity_send_transit_pdu()
  nr_bap_stats_t st_before = {};
  nr_bap_entity_get_stats(&rrc_->iab_ctx.bap_entity, &st_before);
  uint8_t ul_pdu[7] = {0};
  const nr_bap_data_hdr_t uhdr = {.routing_id = {0x001u, 1u}};
  ASSERT_EQ(nr_bap_encode_data_hdr(ul_pdu, &uhdr), 0);
  ul_pdu[3] = 0x11;
  ul_pdu[4] = 0x22;
  ul_pdu[5] = 0x33;
  ul_pdu[6] = 0x44;
  {
    const uint64_t uw = shm->du_to_mt.write_idx.load(std::memory_order_relaxed);
    iab_shm_slot_t &uslot = shm->du_to_mt.slots[uw & (IAB_IPC_SHM_RING_CAP - 1u)];
    uslot.prior_hop_bap = 0x02au;
    uslot.next_hop_bap = 0x001u;
    uslot.ingress_ch = 0u;
    uslot.egress_ch = 1u;
    uslot.pdu_len = sizeof(ul_pdu);
    uslot.flags = IAB_SHM_FLAG_PRE_ROUTED;
    memcpy(uslot.data, ul_pdu, sizeof(ul_pdu));
    shm->du_to_mt.write_idx.store(uw + 1u, std::memory_order_release);
    const uint64_t one = 1;
    ASSERT_EQ(write(efds[1], &one, sizeof(one)), static_cast<ssize_t>(sizeof(one)));
  }
  bool ul_forwarded = false;
  for (int attempt = 0; attempt < 200; ++attempt) {
    nr_bap_stats_t st_after = {};
    nr_bap_entity_get_stats(&rrc_->iab_ctx.bap_entity, &st_after);
    if (st_after.forwarded_pdus > st_before.forwarded_pdus) {
      ul_forwarded = true;
      break;
    }
    usleep(2000);
  }
  EXPECT_TRUE(ul_forwarded);

  // Parent BH RLF -> emits BH_RLF_EVENT over UDS
  ASSERT_EQ(nr_bap_entity_trigger_bh_rlf(&rrc_->iab_ctx.bap_entity, 0x001u), 0);
  ASSERT_TRUE(recv_uds(&hdr, &payload, nullptr, nullptr));
  EXPECT_EQ(hdr.msg_type, IAB_IPC_MSG_BH_RLF_EVENT);
  ASSERT_EQ(payload.size(), sizeof(iab_ipc_bh_rlf_event_t));
  iab_ipc_bh_rlf_event_t rx_rlf = {};
  memcpy(&rx_rlf, payload.data(), sizeof(rx_rlf));
  EXPECT_EQ(rx_rlf.parent_bap_address, 0x001u);
  EXPECT_EQ(rx_rlf.state, IAB_IPC_BH_RLF_DETECTED);

  munmap(shm, sizeof(iab_shm_region_t));
  close(shm_fd);
  close(efds[0]);
  close(efds[1]);
  close(cfd);

  // Teardown unlinks UDS socket and SHM cleanly
  nr_rrc_iab_teardown(rrc_);
  EXPECT_FALSE(rrc_->iab_ctx.ipc_initialized);
  struct stat st = {};
  EXPECT_NE(stat(uds_path, &st), 0);
  EXPECT_EQ(shm_open(shm_name.c_str(), O_RDWR, 0660), -1);
  rmdir(tmp_dir);
}

TEST_F(DurantaIabM2Test, M5BapConfigReleaseStopsIpcBeforeDestroyingBapCleanly)
{
  char tmp_dir[] = "/tmp/nr_rrc_rel_XXXXXX";
  ASSERT_NE(mkdtemp(tmp_dir), nullptr);
  char uds_path[108] = {};
  snprintf(uds_path, sizeof(uds_path), "%s/iab_ctrl.sock", tmp_dir);

  nr_rrc_set_iab_mt_mode(0, true, false, false);
  nr_rrc_set_iab_ipc_uds_path(0, uds_path);
  ASSERT_TRUE(rrc_->iab_ctx.ipc_initialized);
  const std::string shm_name = rrc_->iab_ctx.ipc_srv.shm_name;

  const uint8_t mt_bap_addr[2] = {0x0a, 0x80};
  const uint8_t donor_bap_addr[2] = {0x00, 0x40};
  const uint8_t path_id[2] = {0x00, 0x40};
  const uint8_t ch_id_bytes[2] = {0x00, 0x01};
  const uint8_t ipv4[4] = {10, 53, 3, 2};

  auto *reconf = (NR_RRCReconfiguration_t *)calloc_or_fail(1, sizeof(NR_RRCReconfiguration_t));
  reconf->rrc_TransactionIdentifier = 1;
  reconf->criticalExtensions.present = NR_RRCReconfiguration__criticalExtensions_PR_rrcReconfiguration;
  auto *ies = (NR_RRCReconfiguration_IEs_t *)calloc_or_fail(1, sizeof(NR_RRCReconfiguration_IEs_t));
  reconf->criticalExtensions.choice.rrcReconfiguration = ies;
  auto *v1530 = (NR_RRCReconfiguration_v1530_IEs_t *)calloc_or_fail(1, sizeof(NR_RRCReconfiguration_v1530_IEs_t));
  ies->nonCriticalExtension = v1530;
  auto *v1540 = (NR_RRCReconfiguration_v1540_IEs_t *)calloc_or_fail(1, sizeof(NR_RRCReconfiguration_v1540_IEs_t));
  v1530->nonCriticalExtension = v1540;
  auto *v1560 = (NR_RRCReconfiguration_v1560_IEs_t *)calloc_or_fail(1, sizeof(NR_RRCReconfiguration_v1560_IEs_t));
  v1540->nonCriticalExtension = v1560;
  auto *v1610 = (NR_RRCReconfiguration_v1610_IEs_t *)calloc_or_fail(1, sizeof(NR_RRCReconfiguration_v1610_IEs_t));
  v1560->nonCriticalExtension = v1610;

  v1610->bap_Config_r16 = (NR_SetupRelease_BAP_Config_r16_t *)calloc_or_fail(1, sizeof(NR_SetupRelease_BAP_Config_r16_t));
  v1610->bap_Config_r16->present = NR_SetupRelease_BAP_Config_r16_PR_setup;
  auto *bap_cfg = (NR_BAP_Config_r16_t *)calloc_or_fail(1, sizeof(NR_BAP_Config_r16_t));
  v1610->bap_Config_r16->choice.setup = bap_cfg;
  bap_cfg->bap_Address_r16 = (BIT_STRING_t *)calloc_or_fail(1, sizeof(BIT_STRING_t));
  init_bit_string(bap_cfg->bap_Address_r16, mt_bap_addr, sizeof(mt_bap_addr), 6);
  bap_cfg->defaultUL_BAP_RoutingID_r16 = (NR_BAP_RoutingID_r16_t *)calloc_or_fail(1, sizeof(NR_BAP_RoutingID_r16_t));
  init_bit_string(&bap_cfg->defaultUL_BAP_RoutingID_r16->bap_Address_r16, donor_bap_addr, sizeof(donor_bap_addr), 6);
  init_bit_string(&bap_cfg->defaultUL_BAP_RoutingID_r16->bap_PathId_r16, path_id, sizeof(path_id), 6);
  bap_cfg->defaultUL_BH_RLC_Channel_r16 = (NR_BH_RLC_ChannelID_r16_t *)calloc_or_fail(1, sizeof(NR_BH_RLC_ChannelID_r16_t));
  init_bit_string(bap_cfg->defaultUL_BH_RLC_Channel_r16, ch_id_bytes, sizeof(ch_id_bytes), 0);

  v1610->iab_IP_AddressConfigurationList_r16 =
      (NR_IAB_IP_AddressConfigurationList_r16_t *)calloc_or_fail(1, sizeof(NR_IAB_IP_AddressConfigurationList_r16_t));
  v1610->iab_IP_AddressConfigurationList_r16->iab_IP_AddressToAddModList_r16 =
      (decltype(v1610->iab_IP_AddressConfigurationList_r16->iab_IP_AddressToAddModList_r16))calloc_or_fail(
          1, sizeof(*v1610->iab_IP_AddressConfigurationList_r16->iab_IP_AddressToAddModList_r16));
  auto *ip_cfg = (NR_IAB_IP_AddressConfiguration_r16_t *)calloc_or_fail(1, sizeof(NR_IAB_IP_AddressConfiguration_r16_t));
  ip_cfg->iab_IP_AddressIndex_r16 = 1;
  ip_cfg->iab_IP_Address_r16 = (NR_IAB_IP_Address_r16_t *)calloc_or_fail(1, sizeof(NR_IAB_IP_Address_r16_t));
  ip_cfg->iab_IP_Address_r16->present = NR_IAB_IP_Address_r16_PR_iPv4_Address_r16;
  init_bit_string(&ip_cfg->iab_IP_Address_r16->choice.iPv4_Address_r16, ipv4, sizeof(ipv4), 0);
  ASN_SEQUENCE_ADD(&v1610->iab_IP_AddressConfigurationList_r16->iab_IP_AddressToAddModList_r16->list, ip_cfg);

  nr_rrc_iab_process_reconfiguration(rrc_, reconf, 0);
  ASN_STRUCT_FREE(asn_DEF_NR_RRCReconfiguration, reconf);
  EXPECT_TRUE(rrc_->iab_ctx.bap_initialized);
  EXPECT_TRUE(rrc_->iab_ctx.ipc_mt_ready_published);

  // Release BAP-Config-r16 -> must stop IPC (joining threads, unlinking socket & SHM) BEFORE destroying bap_tun & bap_entity
  auto *rel_reconf = (NR_RRCReconfiguration_t *)calloc_or_fail(1, sizeof(NR_RRCReconfiguration_t));
  rel_reconf->rrc_TransactionIdentifier = 2;
  rel_reconf->criticalExtensions.present = NR_RRCReconfiguration__criticalExtensions_PR_rrcReconfiguration;
  auto *rel_ies = (NR_RRCReconfiguration_IEs_t *)calloc_or_fail(1, sizeof(NR_RRCReconfiguration_IEs_t));
  rel_reconf->criticalExtensions.choice.rrcReconfiguration = rel_ies;
  auto *rv1530 = (NR_RRCReconfiguration_v1530_IEs_t *)calloc_or_fail(1, sizeof(NR_RRCReconfiguration_v1530_IEs_t));
  rel_ies->nonCriticalExtension = rv1530;
  auto *rv1540 = (NR_RRCReconfiguration_v1540_IEs_t *)calloc_or_fail(1, sizeof(NR_RRCReconfiguration_v1540_IEs_t));
  rv1530->nonCriticalExtension = rv1540;
  auto *rv1560 = (NR_RRCReconfiguration_v1560_IEs_t *)calloc_or_fail(1, sizeof(NR_RRCReconfiguration_v1560_IEs_t));
  rv1540->nonCriticalExtension = rv1560;
  auto *rv1610 = (NR_RRCReconfiguration_v1610_IEs_t *)calloc_or_fail(1, sizeof(NR_RRCReconfiguration_v1610_IEs_t));
  rv1560->nonCriticalExtension = rv1610;
  rv1610->bap_Config_r16 = (NR_SetupRelease_BAP_Config_r16_t *)calloc_or_fail(1, sizeof(NR_SetupRelease_BAP_Config_r16_t));
  rv1610->bap_Config_r16->present = NR_SetupRelease_BAP_Config_r16_PR_release;

  nr_rrc_iab_process_reconfiguration(rrc_, rel_reconf, 0);
  ASN_STRUCT_FREE(asn_DEF_NR_RRCReconfiguration, rel_reconf);

  EXPECT_FALSE(rrc_->iab_ctx.ipc_initialized);
  EXPECT_FALSE(rrc_->iab_ctx.ipc_mt_ready_published);
  EXPECT_FALSE(rrc_->iab_ctx.bap_tun_initialized);
  EXPECT_FALSE(rrc_->iab_ctx.bap_initialized);
  struct stat st = {};
  EXPECT_NE(stat(uds_path, &st), 0);
  EXPECT_EQ(shm_open(shm_name.c_str(), O_RDWR, 0660), -1);
  rmdir(tmp_dir);
}

TEST_F(DurantaIabM2Test, M6ParentRouteCfgAndMtUpdateRoundTrip)
{
  char tmp_dir[] = "/tmp/nr_rrc_m6_route_XXXXXX";
  ASSERT_NE(mkdtemp(tmp_dir), nullptr);
  char uds_path[108] = {};
  snprintf(uds_path, sizeof(uds_path), "%s/iab_ctrl.sock", tmp_dir);

  nr_rrc_set_iab_mt_mode(0, true, false, false);
  nr_rrc_set_iab_ipc_uds_path(0, uds_path);
  ASSERT_TRUE(rrc_->iab_ctx.ipc_initialized);

  const uint8_t mt_bap_addr[2] = {0x00, 0xc0};    /* 0x003 */
  const uint8_t donor_bap_addr[2] = {0x00, 0x40}; /* 0x001 */
  const uint8_t path_id[2] = {0x00, 0x00};        /* 0 */
  const uint8_t ch_id_bytes[2] = {0x00, 0x01};    /* 1 */
  const uint8_t ipv4[4] = {10, 53, 3, 3};

  auto *reconf = (NR_RRCReconfiguration_t *)calloc_or_fail(1, sizeof(NR_RRCReconfiguration_t));
  reconf->rrc_TransactionIdentifier = 1;
  reconf->criticalExtensions.present = NR_RRCReconfiguration__criticalExtensions_PR_rrcReconfiguration;
  auto *ies = (NR_RRCReconfiguration_IEs_t *)calloc_or_fail(1, sizeof(NR_RRCReconfiguration_IEs_t));
  reconf->criticalExtensions.choice.rrcReconfiguration = ies;
  auto *v1530 = (NR_RRCReconfiguration_v1530_IEs_t *)calloc_or_fail(1, sizeof(NR_RRCReconfiguration_v1530_IEs_t));
  ies->nonCriticalExtension = v1530;
  auto *v1540 = (NR_RRCReconfiguration_v1540_IEs_t *)calloc_or_fail(1, sizeof(NR_RRCReconfiguration_v1540_IEs_t));
  v1530->nonCriticalExtension = v1540;
  auto *v1560 = (NR_RRCReconfiguration_v1560_IEs_t *)calloc_or_fail(1, sizeof(NR_RRCReconfiguration_v1560_IEs_t));
  v1540->nonCriticalExtension = v1560;
  auto *v1610 = (NR_RRCReconfiguration_v1610_IEs_t *)calloc_or_fail(1, sizeof(NR_RRCReconfiguration_v1610_IEs_t));
  v1560->nonCriticalExtension = v1610;

  v1610->bap_Config_r16 = (NR_SetupRelease_BAP_Config_r16_t *)calloc_or_fail(1, sizeof(NR_SetupRelease_BAP_Config_r16_t));
  v1610->bap_Config_r16->present = NR_SetupRelease_BAP_Config_r16_PR_setup;
  auto *bap_cfg = (NR_BAP_Config_r16_t *)calloc_or_fail(1, sizeof(NR_BAP_Config_r16_t));
  v1610->bap_Config_r16->choice.setup = bap_cfg;
  bap_cfg->bap_Address_r16 = (BIT_STRING_t *)calloc_or_fail(1, sizeof(BIT_STRING_t));
  init_bit_string(bap_cfg->bap_Address_r16, mt_bap_addr, sizeof(mt_bap_addr), 6);
  bap_cfg->defaultUL_BAP_RoutingID_r16 = (NR_BAP_RoutingID_r16_t *)calloc_or_fail(1, sizeof(NR_BAP_RoutingID_r16_t));
  init_bit_string(&bap_cfg->defaultUL_BAP_RoutingID_r16->bap_Address_r16, donor_bap_addr, sizeof(donor_bap_addr), 6);
  init_bit_string(&bap_cfg->defaultUL_BAP_RoutingID_r16->bap_PathId_r16, path_id, sizeof(path_id), 6);
  bap_cfg->defaultUL_BH_RLC_Channel_r16 = (NR_BH_RLC_ChannelID_r16_t *)calloc_or_fail(1, sizeof(NR_BH_RLC_ChannelID_r16_t));
  init_bit_string(bap_cfg->defaultUL_BH_RLC_Channel_r16, ch_id_bytes, sizeof(ch_id_bytes), 0);
  bap_cfg->flowControlFeedbackType_r16 = (long *)calloc_or_fail(1, sizeof(long));
  *bap_cfg->flowControlFeedbackType_r16 = NR_BAP_Config_r16__flowControlFeedbackType_r16_perBH_RLC_Channel;

  v1610->iab_IP_AddressConfigurationList_r16 =
      (NR_IAB_IP_AddressConfigurationList_r16_t *)calloc_or_fail(1, sizeof(NR_IAB_IP_AddressConfigurationList_r16_t));
  v1610->iab_IP_AddressConfigurationList_r16->iab_IP_AddressToAddModList_r16 =
      (decltype(v1610->iab_IP_AddressConfigurationList_r16->iab_IP_AddressToAddModList_r16))calloc_or_fail(
          1, sizeof(*v1610->iab_IP_AddressConfigurationList_r16->iab_IP_AddressToAddModList_r16));
  auto *ip_cfg = (NR_IAB_IP_AddressConfiguration_r16_t *)calloc_or_fail(1, sizeof(NR_IAB_IP_AddressConfiguration_r16_t));
  ip_cfg->iab_IP_AddressIndex_r16 = 1;
  ip_cfg->iab_IP_Address_r16 = (NR_IAB_IP_Address_r16_t *)calloc_or_fail(1, sizeof(NR_IAB_IP_Address_r16_t));
  ip_cfg->iab_IP_Address_r16->present = NR_IAB_IP_Address_r16_PR_iPv4_Address_r16;
  init_bit_string(&ip_cfg->iab_IP_Address_r16->choice.iPv4_Address_r16, ipv4, sizeof(ipv4), 0);
  ASN_SEQUENCE_ADD(&v1610->iab_IP_AddressConfigurationList_r16->iab_IP_AddressToAddModList_r16->list, ip_cfg);

  nr_rrc_iab_process_reconfiguration(rrc_, reconf, 0);
  ASN_STRUCT_FREE(asn_DEF_NR_RRCReconfiguration, reconf);

  ASSERT_TRUE(rrc_->iab_ctx.bap_initialized);
  nr_bap_entity_config_t m6_cfg = {};
  nr_bap_entity_callbacks_t m6_cbs = {};
  ASSERT_EQ(nr_bap_entity_get_cfg(&rrc_->iab_ctx.bap_entity, &m6_cfg), 0);
  ASSERT_EQ(nr_bap_entity_get_callbacks(&rrc_->iab_ctx.bap_entity, &m6_cbs), 0);
  EXPECT_EQ(m6_cfg.bap_ctrl_pdu_ch, 1u);
  EXPECT_EQ(m6_cfg.fc_feedback_period_ms, 20u);
  EXPECT_NE(m6_cbs.ctrl_cbs, nullptr);
  ASSERT_TRUE(rrc_->iab_ctx.ipc_mt_ready_published);

  // 10 ms frame ticks must refresh FC and invoke BAP timer tick cleanly
  nr_rrc_handle_timers(rrc_);
  nr_rrc_handle_timers(rrc_);
  nr_rrc_handle_timers(rrc_);
  EXPECT_EQ(rrc_->iab_ctx.bap_tick_ms, 30u);

  const int cfd = socket(AF_UNIX, SOCK_SEQPACKET, 0);
  ASSERT_GE(cfd, 0);
  struct sockaddr_un addr = {};
  addr.sun_family = AF_UNIX;
  snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", uds_path);
  ASSERT_EQ(connect(cfd, reinterpret_cast<struct sockaddr *>(&addr), sizeof(addr)), 0);

  auto recv_msg = [&](iab_ipc_hdr_t *out_hdr, std::vector<uint8_t> *out_payload, int out_fds[2], int *out_nfds) -> bool {
    struct pollfd pfd = {cfd, POLLIN, 0};
    if (poll(&pfd, 1, 2000) <= 0)
      return false;
    uint8_t buf[2048] = {};
    char cbuf[CMSG_SPACE(sizeof(int) * 2)] = {};
    struct iovec iov = {buf, sizeof(buf)};
    struct msghdr msg = {};
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1;
    msg.msg_control = cbuf;
    msg.msg_controllen = sizeof(cbuf);
    const ssize_t n = recvmsg(cfd, &msg, 0);
    if (n < static_cast<ssize_t>(sizeof(iab_ipc_hdr_t)))
      return false;
    memcpy(out_hdr, buf, sizeof(iab_ipc_hdr_t));
    out_payload->assign(buf + sizeof(iab_ipc_hdr_t), buf + n);
    if (out_nfds)
      *out_nfds = 0;
    for (struct cmsghdr *cm = CMSG_FIRSTHDR(&msg); cm != nullptr; cm = CMSG_NXTHDR(&msg, cm)) {
      if (cm->cmsg_level == SOL_SOCKET && cm->cmsg_type == SCM_RIGHTS) {
        const size_t cnt = (cm->cmsg_len - CMSG_LEN(0)) / sizeof(int);
        if (out_fds && out_nfds) {
          for (size_t i = 0; i < cnt && i < 2; ++i)
            memcpy(&out_fds[i], CMSG_DATA(cm) + i * sizeof(int), sizeof(int));
          *out_nfds = static_cast<int>(cnt);
        }
      }
    }
    return true;
  };

  iab_ipc_hdr_t hdr = {};
  std::vector<uint8_t> payload;
  int efds[2] = {-1, -1};
  int nfds = 0;
  ASSERT_TRUE(recv_msg(&hdr, &payload, efds, &nfds));
  EXPECT_EQ(hdr.msg_type, IAB_IPC_MSG_MT_READY);
  if (nfds >= 1 && efds[0] >= 0)
    close(efds[0]);
  if (nfds >= 2 && efds[1] >= 0)
    close(efds[1]);

  // Send PARENT_ROUTE_CFG (Msg 8) -> updates peer_bap_address, UL route, and pushes MT_UPDATE (Msg 7)
  iab_ipc_parent_route_cfg_t pcfg = {};
  pcfg.parent_bap_address = 0x002;
  pcfg.donor_bap_address = 0x001;
  pcfg.default_ul_path_id = 4;
  pcfg.default_ul_bh_rlc_ch = 2;
  pcfg.replace_routes = 1;
  struct {
    iab_ipc_hdr_t hdr;
    iab_ipc_parent_route_cfg_t cfg;
  } __attribute__((packed)) wire = {};
  wire.hdr.magic = IAB_IPC_MAGIC;
  wire.hdr.version = IAB_IPC_VERSION;
  wire.hdr.msg_type = IAB_IPC_MSG_PARENT_ROUTE_CFG;
  wire.hdr.payload_len = sizeof(pcfg);
  wire.cfg = pcfg;
  ASSERT_EQ(send(cfd, &wire, sizeof(wire), 0), static_cast<ssize_t>(sizeof(wire)));

  int ufds[2] = {-1, -1};
  int nufds = 0;
  ASSERT_TRUE(recv_msg(&hdr, &payload, ufds, &nufds));
  EXPECT_EQ(hdr.msg_type, IAB_IPC_MSG_MT_UPDATE);
  EXPECT_EQ(nufds, 0);
  ASSERT_EQ(payload.size(), sizeof(iab_ipc_mt_ready_t));
  iab_ipc_mt_ready_t upd = {};
  memcpy(&upd, payload.data(), sizeof(upd));
  EXPECT_EQ(upd.parent_bap_address, 0x002u);
  EXPECT_EQ(upd.donor_bap_address, 0x001u);
  EXPECT_EQ(upd.default_ul_path_id, 4u);
  EXPECT_EQ(upd.default_ul_bh_rlc_ch, 2u);
  EXPECT_EQ(rrc_->iab_ctx.peer_bap_address, 0x002u);
  ASSERT_EQ(nr_bap_entity_get_cfg(&rrc_->iab_ctx.bap_entity, &m6_cfg), 0);
  EXPECT_EQ(m6_cfg.default_ul_next_hop, 0x002u);
  EXPECT_EQ(m6_cfg.bap_ctrl_pdu_ch, 2u);

  close(cfd);
  nr_rrc_iab_teardown(rrc_);
  rmdir(tmp_dir);
}

TEST_F(DurantaIabM2Test, M6BapRouteCfgAllowsDlChildTransitAndRemoval)
{
  char tmp_dir[] = "/tmp/nr_rrc_m6_baprt_XXXXXX";
  ASSERT_NE(mkdtemp(tmp_dir), nullptr);
  char uds_path[108] = {};
  snprintf(uds_path, sizeof(uds_path), "%s/br.sock", tmp_dir);

  nr_rrc_set_iab_mt_mode(0, true, false, false);
  nr_rrc_set_iab_ipc_uds_path(0, uds_path);
  ASSERT_TRUE(rrc_->iab_ctx.ipc_initialized);

  const uint8_t mt_bap_addr[2] = {0x00, 0x80};    /* 0x002 */
  const uint8_t donor_bap_addr[2] = {0x00, 0x40}; /* 0x001 */
  const uint8_t path_id[2] = {0x00, 0x00};        /* 0 */
  const uint8_t ch_id_bytes[2] = {0x00, 0x01};    /* 1 */
  const uint8_t ipv4[4] = {10, 53, 3, 2};

  auto *reconf = (NR_RRCReconfiguration_t *)calloc_or_fail(1, sizeof(NR_RRCReconfiguration_t));
  reconf->rrc_TransactionIdentifier = 1;
  reconf->criticalExtensions.present = NR_RRCReconfiguration__criticalExtensions_PR_rrcReconfiguration;
  auto *ies = (NR_RRCReconfiguration_IEs_t *)calloc_or_fail(1, sizeof(NR_RRCReconfiguration_IEs_t));
  reconf->criticalExtensions.choice.rrcReconfiguration = ies;
  auto *v1530 = (NR_RRCReconfiguration_v1530_IEs_t *)calloc_or_fail(1, sizeof(NR_RRCReconfiguration_v1530_IEs_t));
  ies->nonCriticalExtension = v1530;
  auto *v1540 = (NR_RRCReconfiguration_v1540_IEs_t *)calloc_or_fail(1, sizeof(NR_RRCReconfiguration_v1540_IEs_t));
  v1530->nonCriticalExtension = v1540;
  auto *v1560 = (NR_RRCReconfiguration_v1560_IEs_t *)calloc_or_fail(1, sizeof(NR_RRCReconfiguration_v1560_IEs_t));
  v1540->nonCriticalExtension = v1560;
  auto *v1610 = (NR_RRCReconfiguration_v1610_IEs_t *)calloc_or_fail(1, sizeof(NR_RRCReconfiguration_v1610_IEs_t));
  v1560->nonCriticalExtension = v1610;

  v1610->bap_Config_r16 = (NR_SetupRelease_BAP_Config_r16_t *)calloc_or_fail(1, sizeof(NR_SetupRelease_BAP_Config_r16_t));
  v1610->bap_Config_r16->present = NR_SetupRelease_BAP_Config_r16_PR_setup;
  auto *bap_cfg = (NR_BAP_Config_r16_t *)calloc_or_fail(1, sizeof(NR_BAP_Config_r16_t));
  v1610->bap_Config_r16->choice.setup = bap_cfg;
  bap_cfg->bap_Address_r16 = (BIT_STRING_t *)calloc_or_fail(1, sizeof(BIT_STRING_t));
  init_bit_string(bap_cfg->bap_Address_r16, mt_bap_addr, sizeof(mt_bap_addr), 6);
  bap_cfg->defaultUL_BAP_RoutingID_r16 = (NR_BAP_RoutingID_r16_t *)calloc_or_fail(1, sizeof(NR_BAP_RoutingID_r16_t));
  init_bit_string(&bap_cfg->defaultUL_BAP_RoutingID_r16->bap_Address_r16, donor_bap_addr, sizeof(donor_bap_addr), 6);
  init_bit_string(&bap_cfg->defaultUL_BAP_RoutingID_r16->bap_PathId_r16, path_id, sizeof(path_id), 6);
  bap_cfg->defaultUL_BH_RLC_Channel_r16 = (NR_BH_RLC_ChannelID_r16_t *)calloc_or_fail(1, sizeof(NR_BH_RLC_ChannelID_r16_t));
  init_bit_string(bap_cfg->defaultUL_BH_RLC_Channel_r16, ch_id_bytes, sizeof(ch_id_bytes), 0);

  v1610->iab_IP_AddressConfigurationList_r16 =
      (NR_IAB_IP_AddressConfigurationList_r16_t *)calloc_or_fail(1, sizeof(NR_IAB_IP_AddressConfigurationList_r16_t));
  v1610->iab_IP_AddressConfigurationList_r16->iab_IP_AddressToAddModList_r16 =
      (decltype(v1610->iab_IP_AddressConfigurationList_r16->iab_IP_AddressToAddModList_r16))calloc_or_fail(
          1, sizeof(*v1610->iab_IP_AddressConfigurationList_r16->iab_IP_AddressToAddModList_r16));
  auto *ip_cfg = (NR_IAB_IP_AddressConfiguration_r16_t *)calloc_or_fail(1, sizeof(NR_IAB_IP_AddressConfiguration_r16_t));
  ip_cfg->iab_IP_AddressIndex_r16 = 1;
  ip_cfg->iab_IP_Address_r16 = (NR_IAB_IP_Address_r16_t *)calloc_or_fail(1, sizeof(NR_IAB_IP_Address_r16_t));
  ip_cfg->iab_IP_Address_r16->present = NR_IAB_IP_Address_r16_PR_iPv4_Address_r16;
  init_bit_string(&ip_cfg->iab_IP_Address_r16->choice.iPv4_Address_r16, ipv4, sizeof(ipv4), 0);
  ASN_SEQUENCE_ADD(&v1610->iab_IP_AddressConfigurationList_r16->iab_IP_AddressToAddModList_r16->list, ip_cfg);

  nr_rrc_iab_process_reconfiguration(rrc_, reconf, 0);
  ASN_STRUCT_FREE(asn_DEF_NR_RRCReconfiguration, reconf);
  ASSERT_TRUE(rrc_->iab_ctx.ipc_mt_ready_published);

  const int cfd = socket(AF_UNIX, SOCK_SEQPACKET, 0);
  ASSERT_GE(cfd, 0);
  struct sockaddr_un addr = {};
  addr.sun_family = AF_UNIX;
  snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", uds_path);
  ASSERT_EQ(connect(cfd, reinterpret_cast<struct sockaddr *>(&addr), sizeof(addr)), 0);

  uint8_t rxbuf[2048] = {};
  char cbuf[CMSG_SPACE(sizeof(int) * 2)] = {};
  struct iovec iov = {rxbuf, sizeof(rxbuf)};
  struct msghdr msg = {};
  msg.msg_iov = &iov;
  msg.msg_iovlen = 1;
  msg.msg_control = cbuf;
  msg.msg_controllen = sizeof(cbuf);
  struct pollfd pfd = {cfd, POLLIN, 0};
  ASSERT_GT(poll(&pfd, 1, 2000), 0);
  ASSERT_GE(recvmsg(cfd, &msg, 0), static_cast<ssize_t>(sizeof(iab_ipc_hdr_t) + sizeof(iab_ipc_mt_ready_t)));
  iab_ipc_mt_ready_t mt_ready = {};
  memcpy(&mt_ready, rxbuf + sizeof(iab_ipc_hdr_t), sizeof(mt_ready));
  int efds[2] = {-1, -1};
  for (struct cmsghdr *cm = CMSG_FIRSTHDR(&msg); cm != nullptr; cm = CMSG_NXTHDR(&msg, cm)) {
    if (cm->cmsg_level == SOL_SOCKET && cm->cmsg_type == SCM_RIGHTS) {
      memcpy(efds, CMSG_DATA(cm), sizeof(efds));
    }
  }
  const int shm_fd = shm_open(mt_ready.shm_name, O_RDWR, 0660);
  ASSERT_GE(shm_fd, 0);
  auto *shm = static_cast<iab_shm_region_t *>(
      mmap(nullptr, sizeof(iab_shm_region_t), PROT_READ | PROT_WRITE, MAP_SHARED, shm_fd, 0));
  ASSERT_NE(shm, MAP_FAILED);

  // DL PDU for child 0x003 must fail with -EHOSTUNREACH before BAP_ROUTE_CFG
  uint8_t dl_pdu[7] = {0};
  const nr_bap_data_hdr_t dhdr = {.routing_id = {0x003u, 0u}};
  ASSERT_EQ(nr_bap_encode_data_hdr(dl_pdu, &dhdr), 0);
  dl_pdu[3] = 0x12;
  dl_pdu[4] = 0x34;
  dl_pdu[5] = 0x56;
  dl_pdu[6] = 0x78;
  EXPECT_EQ(nr_bap_entity_handle_rx_pdu(&rrc_->iab_ctx.bap_entity, 0x001u, 1u, dl_pdu, sizeof(dl_pdu)), -EHOSTUNREACH);

  // Send BAP_ROUTE_CFG (Msg 9): (0x003, path=0) -> next_hop=0x003
  struct {
    iab_ipc_hdr_t hdr;
    iab_ipc_bap_route_cfg_t cfg;
  } __attribute__((packed)) wire = {};
  wire.hdr.magic = IAB_IPC_MAGIC;
  wire.hdr.version = IAB_IPC_VERSION;
  wire.hdr.msg_type = IAB_IPC_MSG_BAP_ROUTE_CFG;
  wire.hdr.payload_len = sizeof(iab_ipc_bap_route_cfg_t);
  wire.cfg.bap_address = 0x003;
  wire.cfg.bap_path_id = 0;
  wire.cfg.next_hop_bap_address = 0x003;
  wire.cfg.is_remove = 0;
  ASSERT_EQ(send(cfd, &wire, sizeof(wire), 0), static_cast<ssize_t>(sizeof(wire)));

  int rx_rc = -EHOSTUNREACH;
  for (int i = 0; i < 100; ++i) {
    rx_rc = nr_bap_entity_handle_rx_pdu(&rrc_->iab_ctx.bap_entity, 0x001u, 1u, dl_pdu, sizeof(dl_pdu));
    if (rx_rc == 0)
      break;
    usleep(5000);
  }
  ASSERT_EQ(rx_rc, 0);
  const uint64_t r = shm->mt_to_du.read_idx.load(std::memory_order_relaxed);
  const uint64_t w = shm->mt_to_du.write_idx.load(std::memory_order_acquire);
  ASSERT_EQ(w - r, 1u);
  EXPECT_EQ(shm->mt_to_du.slots[r & (IAB_IPC_SHM_RING_CAP - 1u)].next_hop_bap, 0x003u);
  EXPECT_EQ(shm->mt_to_du.slots[r & (IAB_IPC_SHM_RING_CAP - 1u)].pdu_len, sizeof(dl_pdu));
  shm->mt_to_du.read_idx.store(r + 1u, std::memory_order_release);

  // Send BAP_ROUTE_CFG remove (is_remove=1) -> route removed, returns -EHOSTUNREACH again
  wire.cfg.is_remove = 1;
  ASSERT_EQ(send(cfd, &wire, sizeof(wire), 0), static_cast<ssize_t>(sizeof(wire)));
  for (int i = 0; i < 100; ++i) {
    rx_rc = nr_bap_entity_handle_rx_pdu(&rrc_->iab_ctx.bap_entity, 0x001u, 1u, dl_pdu, sizeof(dl_pdu));
    if (rx_rc == -EHOSTUNREACH)
      break;
    usleep(5000);
  }
  EXPECT_EQ(rx_rc, -EHOSTUNREACH);

  munmap(shm, sizeof(iab_shm_region_t));
  close(shm_fd);
  if (efds[0] >= 0)
    close(efds[0]);
  if (efds[1] >= 0)
    close(efds[1]);
  close(cfd);
  nr_rrc_iab_teardown(rrc_);
  rmdir(tmp_dir);
}

TEST_F(DurantaIabM2Test, M6ZeroDrbIabMtReestablishmentAndBhLcResume)
{
  nr_rrc_set_iab_mt_mode(0, true, false, false);
  rrc_->nrRrcState = RRC_STATE_CONNECTED_NR;
  rrc_->as_security_activated = true;
  rrc_->Srb[1] = RB_ESTABLISHED;
  rrc_->Srb[2] = RB_ESTABLISHED;
  for (int i = 0; i < MAX_DRBS_PER_UE; ++i) {
    ASSERT_EQ(rrc_->status_DRBs[i], RB_NOT_PRESENT);
  }

  // Init BAP & register BH LC in MAC (0 DRBs configured)
  nr_bap_entity_config_t cfg = {};
  cfg.role = NR_BAP_ROLE_IAB_MT;
  cfg.local_bap_address = 0x003;
  cfg.has_default_ul = true;
  cfg.default_ul_routing_id = {0x001, 0};
  cfg.default_ul_next_hop = 0x001;
  cfg.default_ul_bh_rlc_ch = 1;
  cfg.bap_ctrl_pdu_ch = 1;
  ASSERT_EQ(nr_bap_entity_init(&rrc_->iab_ctx.bap_entity, &cfg, &rrc_->iab_ctx.bap_cbs), 0);
  rrc_->iab_ctx.bap_initialized = true;
  rrc_->iab_ctx.local_bap_address = 0x003;
  rrc_->iab_ctx.peer_bap_address = 0x001;
  rrc_->iab_ctx.default_ul_bh_rlc_ch = 1;
  ASSERT_EQ(nr_mac_register_bh_lc(mac_, 320, 1, 4, 1, UINT_MAX, UINT_MAX, -1), 0);
  EXPECT_FALSE(is_lcid_suspended(mac_, 320));

  // RLF with 0 DRBs must initiate RRC Re-establishment (stay out of RRC_IDLE, keep bap_initialized)
  handle_rlf_detection(rrc_);
  EXPECT_NE(rrc_->nrRrcState, RRC_STATE_IDLE_NR);
  EXPECT_TRUE(nr_timer_is_active(&rrc_->timers_and_constants.T311));
  EXPECT_TRUE(rrc_->iab_ctx.bap_initialized);

  // Drain NR_MAC_RRC_START_RA message from MAC queue (and directly verify MAC re-establishment behavior)
  while (notifiedFIFO_elt_t *elt = pollNotifiedFIFO(&mac_nf_)) {
    delNotifiedFIFO_elt(elt);
  }
  nr_rrc_mac_start_ra(0, NR_MAC_RA_START_REESTABLISHMENT);
  EXPECT_EQ(nr_mac_find_bh_lc_idx(mac_, 320) >= 0, true);
  EXPECT_TRUE(is_lcid_suspended(mac_, 320));

  // Resume RB id=1 / BH LCs on recovery
  nr_rrc_mac_resume_rb(0, false, 1);
  EXPECT_FALSE(is_lcid_suspended(mac_, 320));

  // T304 expiry with 0 DRBs must also enter re-establishment rather than RRC_IDLE
  nr_timer_stop(&rrc_->timers_and_constants.T311);
  handle_t304_expiry(rrc_);
  EXPECT_NE(rrc_->nrRrcState, RRC_STATE_IDLE_NR);
  EXPECT_TRUE(nr_timer_is_active(&rrc_->timers_and_constants.T311));
  EXPECT_TRUE(rrc_->iab_ctx.bap_initialized);
  while (notifiedFIFO_elt_t *elt = pollNotifiedFIFO(&mac_nf_)) {
    delNotifiedFIFO_elt(elt);
  }

  // Verify neighbor cell meas config clears stale entries & safely handles NULL if_module
  nr_neighbor_cell_info_t nc[2] = {{2, 632628, 1}, {3, 632628, 1}};
  nr_rrc_mac_config_req_meas(0, nc, 2);
  EXPECT_EQ(mac_->phy_config.config_req.meas_config.nr_neighboring_cell[0].active, 1u);
  EXPECT_EQ(mac_->phy_config.config_req.meas_config.nr_neighboring_cell[1].active, 1u);
  nr_rrc_mac_config_req_meas(0, nc, 1);
  EXPECT_EQ(mac_->phy_config.config_req.meas_config.nr_neighboring_cell[0].active, 1u);
  EXPECT_EQ(mac_->phy_config.config_req.meas_config.nr_neighboring_cell[1].active, 0u);

  // Also verify BH-RLC lifecycle APIs (reestablish, peer update, FC refresh) directly
  ASSERT_EQ(nr_rlc_add_bh_rlc_channel(0, 1, 320, 0x001, nullptr, &rrc_->iab_ctx.bap_entity, 65536), 0);
  EXPECT_EQ(nr_rlc_update_bh_rlc_peer(0, 1, 0x002), 0);
  EXPECT_EQ(nr_rlc_reestablish_bh_rlc_channel(0, 1), 0);
  nr_rlc_bh_refresh_fc_feedback(0);
  EXPECT_EQ(nr_rlc_reestablish_bh_rlc_channel(0, 999), -1);
  EXPECT_EQ(nr_rlc_update_bh_rlc_peer(0, 999, 0x002), -1);
  nr_rlc_release_bh_rlc_channel(0, 320);

  nr_mac_release_bh_lc(mac_, 320);
  nr_timer_stop(&rrc_->timers_and_constants.T311);
  rrc_->as_security_activated = false;
  rrc_->Srb[1] = RB_NOT_PRESENT;
  rrc_->Srb[2] = RB_NOT_PRESENT;
  rrc_->ra_trigger = RA_NOT_RUNNING;
  rrc_->nrRrcState = RRC_STATE_IDLE_NR;
}

TEST_F(DurantaIabM2Test, M6ZeroDrbZeroSrb2IabMtReestablishment)
{
  nr_rrc_set_iab_mt_mode(0, true, false, false);
  rrc_->nrRrcState = RRC_STATE_CONNECTED_NR;
  rrc_->as_security_activated = true;
  rrc_->Srb[1] = RB_ESTABLISHED;
  rrc_->Srb[2] = RB_NOT_PRESENT;
  for (int i = 0; i < MAX_DRBS_PER_UE; ++i) {
    ASSERT_EQ(rrc_->status_DRBs[i], RB_NOT_PRESENT);
  }

  // RLF with 0 DRBs AND 0 SRB2 must initiate RRC Re-establishment for IAB-MT
  handle_rlf_detection(rrc_);
  EXPECT_NE(rrc_->nrRrcState, RRC_STATE_IDLE_NR);
  EXPECT_TRUE(nr_timer_is_active(&rrc_->timers_and_constants.T311));
  while (notifiedFIFO_elt_t *elt = pollNotifiedFIFO(&mac_nf_)) {
    delNotifiedFIFO_elt(elt);
  }

  // T304 expiry with 0 DRBs AND 0 SRB2 must also enter RRC Re-establishment for IAB-MT
  nr_timer_stop(&rrc_->timers_and_constants.T311);
  rrc_->ra_trigger = RA_NOT_RUNNING;
  handle_t304_expiry(rrc_);
  EXPECT_NE(rrc_->nrRrcState, RRC_STATE_IDLE_NR);
  EXPECT_TRUE(nr_timer_is_active(&rrc_->timers_and_constants.T311));
  while (notifiedFIFO_elt_t *elt = pollNotifiedFIFO(&mac_nf_)) {
    delNotifiedFIFO_elt(elt);
  }

  nr_timer_stop(&rrc_->timers_and_constants.T311);
  rrc_->as_security_activated = false;
  rrc_->Srb[1] = RB_NOT_PRESENT;
  rrc_->Srb[2] = RB_NOT_PRESENT;
  rrc_->ra_trigger = RA_NOT_RUNNING;
  rrc_->nrRrcState = RRC_STATE_IDLE_NR;
}

TEST_F(DurantaIabM2Test, M6TwoHopReestabAndParentRouteRecoveryEmitBhRlfNormal)
{
  char tmp_dir[] = "/tmp/nr_rrc_m6_reestab_rec_XXXXXX";
  ASSERT_NE(mkdtemp(tmp_dir), nullptr);
  char uds_path[108] = {};
  snprintf(uds_path, sizeof(uds_path), "%s/br.sock", tmp_dir);

  nr_rrc_set_iab_mt_mode(0, true, false, false);
  nr_rrc_set_iab_ipc_uds_path(0, uds_path);
  ASSERT_TRUE(rrc_->iab_ctx.ipc_initialized);

  const uint8_t mt_bap_addr[2] = {0x00, 0xc0};    /* 0x003 */
  const uint8_t donor_bap_addr[2] = {0x00, 0x40}; /* 0x001 */
  const uint8_t path_id[2] = {0x00, 0x00};        /* 0 */
  const uint8_t ch_id_bytes[2] = {0x00, 0x01};    /* 1 */
  const uint8_t ipv4[4] = {10, 53, 3, 3};

  auto *reconf = (NR_RRCReconfiguration_t *)calloc_or_fail(1, sizeof(NR_RRCReconfiguration_t));
  reconf->rrc_TransactionIdentifier = 1;
  reconf->criticalExtensions.present = NR_RRCReconfiguration__criticalExtensions_PR_rrcReconfiguration;
  auto *ies = (NR_RRCReconfiguration_IEs_t *)calloc_or_fail(1, sizeof(NR_RRCReconfiguration_IEs_t));
  reconf->criticalExtensions.choice.rrcReconfiguration = ies;
  auto *v1530 = (NR_RRCReconfiguration_v1530_IEs_t *)calloc_or_fail(1, sizeof(NR_RRCReconfiguration_v1530_IEs_t));
  ies->nonCriticalExtension = v1530;
  auto *v1540 = (NR_RRCReconfiguration_v1540_IEs_t *)calloc_or_fail(1, sizeof(NR_RRCReconfiguration_v1540_IEs_t));
  v1530->nonCriticalExtension = v1540;
  auto *v1560 = (NR_RRCReconfiguration_v1560_IEs_t *)calloc_or_fail(1, sizeof(NR_RRCReconfiguration_v1560_IEs_t));
  v1540->nonCriticalExtension = v1560;
  auto *v1610 = (NR_RRCReconfiguration_v1610_IEs_t *)calloc_or_fail(1, sizeof(NR_RRCReconfiguration_v1610_IEs_t));
  v1560->nonCriticalExtension = v1610;

  v1610->bap_Config_r16 = (NR_SetupRelease_BAP_Config_r16_t *)calloc_or_fail(1, sizeof(NR_SetupRelease_BAP_Config_r16_t));
  v1610->bap_Config_r16->present = NR_SetupRelease_BAP_Config_r16_PR_setup;
  auto *bap_cfg = (NR_BAP_Config_r16_t *)calloc_or_fail(1, sizeof(NR_BAP_Config_r16_t));
  v1610->bap_Config_r16->choice.setup = bap_cfg;
  bap_cfg->bap_Address_r16 = (BIT_STRING_t *)calloc_or_fail(1, sizeof(BIT_STRING_t));
  init_bit_string(bap_cfg->bap_Address_r16, mt_bap_addr, sizeof(mt_bap_addr), 6);
  bap_cfg->defaultUL_BAP_RoutingID_r16 = (NR_BAP_RoutingID_r16_t *)calloc_or_fail(1, sizeof(NR_BAP_RoutingID_r16_t));
  init_bit_string(&bap_cfg->defaultUL_BAP_RoutingID_r16->bap_Address_r16, donor_bap_addr, sizeof(donor_bap_addr), 6);
  init_bit_string(&bap_cfg->defaultUL_BAP_RoutingID_r16->bap_PathId_r16, path_id, sizeof(path_id), 6);
  bap_cfg->defaultUL_BH_RLC_Channel_r16 = (NR_BH_RLC_ChannelID_r16_t *)calloc_or_fail(1, sizeof(NR_BH_RLC_ChannelID_r16_t));
  init_bit_string(bap_cfg->defaultUL_BH_RLC_Channel_r16, ch_id_bytes, sizeof(ch_id_bytes), 0);

  v1610->iab_IP_AddressConfigurationList_r16 =
      (NR_IAB_IP_AddressConfigurationList_r16_t *)calloc_or_fail(1, sizeof(NR_IAB_IP_AddressConfigurationList_r16_t));
  v1610->iab_IP_AddressConfigurationList_r16->iab_IP_AddressToAddModList_r16 =
      (decltype(v1610->iab_IP_AddressConfigurationList_r16->iab_IP_AddressToAddModList_r16))calloc_or_fail(
          1, sizeof(*v1610->iab_IP_AddressConfigurationList_r16->iab_IP_AddressToAddModList_r16));
  auto *ip_cfg = (NR_IAB_IP_AddressConfiguration_r16_t *)calloc_or_fail(1, sizeof(NR_IAB_IP_AddressConfiguration_r16_t));
  ip_cfg->iab_IP_AddressIndex_r16 = 1;
  ip_cfg->iab_IP_Address_r16 = (NR_IAB_IP_Address_r16_t *)calloc_or_fail(1, sizeof(NR_IAB_IP_Address_r16_t));
  ip_cfg->iab_IP_Address_r16->present = NR_IAB_IP_Address_r16_PR_iPv4_Address_r16;
  init_bit_string(&ip_cfg->iab_IP_Address_r16->choice.iPv4_Address_r16, ipv4, sizeof(ipv4), 0);
  ASN_SEQUENCE_ADD(&v1610->iab_IP_AddressConfigurationList_r16->iab_IP_AddressToAddModList_r16->list, ip_cfg);

  nr_rrc_iab_process_reconfiguration(rrc_, reconf, 0);
  ASN_STRUCT_FREE(asn_DEF_NR_RRCReconfiguration, reconf);
  ASSERT_TRUE(rrc_->iab_ctx.ipc_mt_ready_published);

  const int cfd = socket(AF_UNIX, SOCK_SEQPACKET, 0);
  ASSERT_GE(cfd, 0);
  struct sockaddr_un addr = {};
  addr.sun_family = AF_UNIX;
  snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", uds_path);
  ASSERT_EQ(connect(cfd, reinterpret_cast<struct sockaddr *>(&addr), sizeof(addr)), 0);

  auto recv_msg = [&](iab_ipc_hdr_t *out_hdr, std::vector<uint8_t> *out_payload, int out_fds[2], int *out_nfds) -> bool {
    struct pollfd pfd = {cfd, POLLIN, 0};
    if (poll(&pfd, 1, 2000) <= 0)
      return false;
    uint8_t buf[2048] = {};
    char cbuf[CMSG_SPACE(sizeof(int) * 2)] = {};
    struct iovec iov = {buf, sizeof(buf)};
    struct msghdr msg = {};
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1;
    msg.msg_control = cbuf;
    msg.msg_controllen = sizeof(cbuf);
    const ssize_t n = recvmsg(cfd, &msg, 0);
    if (n < static_cast<ssize_t>(sizeof(iab_ipc_hdr_t)))
      return false;
    memcpy(out_hdr, buf, sizeof(iab_ipc_hdr_t));
    out_payload->assign(buf + sizeof(iab_ipc_hdr_t), buf + n);
    if (out_nfds)
      *out_nfds = 0;
    for (struct cmsghdr *cm = CMSG_FIRSTHDR(&msg); cm != nullptr; cm = CMSG_NXTHDR(&msg, cm)) {
      if (cm->cmsg_level == SOL_SOCKET && cm->cmsg_type == SCM_RIGHTS) {
        const size_t cnt = (cm->cmsg_len - CMSG_LEN(0)) / sizeof(int);
        if (out_fds && out_nfds) {
          for (size_t i = 0; i < cnt && i < 2; ++i)
            memcpy(&out_fds[i], CMSG_DATA(cm) + i * sizeof(int), sizeof(int));
          *out_nfds = static_cast<int>(cnt);
        }
      }
    }
    return true;
  };

  iab_ipc_hdr_t hdr = {};
  std::vector<uint8_t> payload;
  int efds[2] = {-1, -1};
  int nfds = 0;
  ASSERT_TRUE(recv_msg(&hdr, &payload, efds, &nfds));
  EXPECT_EQ(hdr.msg_type, IAB_IPC_MSG_MT_READY);
  if (nfds >= 1 && efds[0] >= 0)
    close(efds[0]);
  if (nfds >= 2 && efds[1] >= 0)
    close(efds[1]);

  // Configure 2-hop parent=0x002 (donor=0x001) via PARENT_ROUTE_CFG so 0x002 is the sole active parent
  struct {
    iab_ipc_hdr_t hdr;
    iab_ipc_parent_route_cfg_t cfg;
  } __attribute__((packed)) wire = {};
  wire.hdr.magic = IAB_IPC_MAGIC;
  wire.hdr.version = IAB_IPC_VERSION;
  wire.hdr.msg_type = IAB_IPC_MSG_PARENT_ROUTE_CFG;
  wire.hdr.payload_len = sizeof(wire.cfg);
  wire.cfg.parent_bap_address = 0x002;
  wire.cfg.donor_bap_address = 0x001;
  wire.cfg.default_ul_path_id = 4;
  wire.cfg.default_ul_bh_rlc_ch = 1;
  wire.cfg.replace_routes = 1;
  ASSERT_EQ(send(cfd, &wire, sizeof(wire), 0), static_cast<ssize_t>(sizeof(wire)));

  ASSERT_TRUE(recv_msg(&hdr, &payload, nullptr, nullptr));
  ASSERT_EQ(hdr.msg_type, IAB_IPC_MSG_MT_UPDATE);
  ASSERT_EQ(rrc_->iab_ctx.peer_bap_address, 0x002u);

  // Trigger BH RLF on 2-hop parent 0x002 -> emits BH_RLF_DETECTED for 0x002
  const uint16_t pre_reconfig_peer = rrc_->iab_ctx.peer_bap_address;
  ASSERT_EQ(nr_bap_entity_trigger_bh_rlf(&rrc_->iab_ctx.bap_entity, 0x002), 0);
  ASSERT_TRUE(recv_msg(&hdr, &payload, nullptr, nullptr));
  ASSERT_EQ(hdr.msg_type, IAB_IPC_MSG_BH_RLF_EVENT);
  ASSERT_EQ(payload.size(), sizeof(iab_ipc_bh_rlf_event_t));
  iab_ipc_bh_rlf_event_t evt = {};
  memcpy(&evt, payload.data(), sizeof(evt));
  EXPECT_EQ(evt.parent_bap_address, 0x002u);
  EXPECT_EQ(evt.state, IAB_IPC_BH_RLF_DETECTED);

  // Simulate nr_rrc_process_iab_bap_config overwriting peer_bap_address to donor 0x001 during re-establishment reconfig
  rrc_->iab_ctx.peer_bap_address = 0x001;
  nr_rrc_iab_handle_reestab_reconfig_recovery(rrc_, pre_reconfig_peer);
  EXPECT_EQ(nr_bap_entity_get_bh_rlf_state(&rrc_->iab_ctx.bap_entity, 0x002), NR_BAP_BH_RLF_NORMAL);
  EXPECT_EQ(nr_bap_entity_get_bh_rlf_state(&rrc_->iab_ctx.bap_entity, 0x001), NR_BAP_BH_RLF_NORMAL);

  ASSERT_TRUE(recv_msg(&hdr, &payload, nullptr, nullptr));
  ASSERT_EQ(hdr.msg_type, IAB_IPC_MSG_BH_RLF_EVENT);
  memcpy(&evt, payload.data(), sizeof(evt));
  EXPECT_EQ(evt.parent_bap_address, 0x002u);
  EXPECT_EQ(evt.state, IAB_IPC_BH_RLF_NORMAL);

  ASSERT_TRUE(recv_msg(&hdr, &payload, nullptr, nullptr));
  ASSERT_EQ(hdr.msg_type, IAB_IPC_MSG_BH_RLF_EVENT);
  memcpy(&evt, payload.data(), sizeof(evt));
  EXPECT_EQ(evt.parent_bap_address, 0x001u);
  EXPECT_EQ(evt.state, IAB_IPC_BH_RLF_NORMAL);

  // Also verify PARENT_ROUTE_CFG recovers a non-NORMAL parent BAP address and emits BH_RLF_NORMAL
  ASSERT_EQ(nr_bap_entity_trigger_bh_rlf(&rrc_->iab_ctx.bap_entity, 0x002), 0);
  ASSERT_TRUE(recv_msg(&hdr, &payload, nullptr, nullptr));
  ASSERT_EQ(hdr.msg_type, IAB_IPC_MSG_BH_RLF_EVENT);
  memcpy(&evt, payload.data(), sizeof(evt));
  EXPECT_EQ(evt.state, IAB_IPC_BH_RLF_DETECTED);

  ASSERT_EQ(send(cfd, &wire, sizeof(wire), 0), static_cast<ssize_t>(sizeof(wire)));

  bool saw_normal_002 = false;
  bool saw_mt_update = false;
  for (int i = 0; i < 2; ++i) {
    ASSERT_TRUE(recv_msg(&hdr, &payload, nullptr, nullptr));
    if (hdr.msg_type == IAB_IPC_MSG_BH_RLF_EVENT) {
      ASSERT_EQ(payload.size(), sizeof(iab_ipc_bh_rlf_event_t));
      memcpy(&evt, payload.data(), sizeof(evt));
      if (evt.parent_bap_address == 0x002u && evt.state == IAB_IPC_BH_RLF_NORMAL)
        saw_normal_002 = true;
    } else if (hdr.msg_type == IAB_IPC_MSG_MT_UPDATE) {
      saw_mt_update = true;
    }
  }
  EXPECT_TRUE(saw_normal_002);
  EXPECT_TRUE(saw_mt_update);
  EXPECT_EQ(nr_bap_entity_get_bh_rlf_state(&rrc_->iab_ctx.bap_entity, 0x002), NR_BAP_BH_RLF_NORMAL);

  close(cfd);
  nr_rrc_iab_teardown(rrc_);
  rmdir(tmp_dir);
}

TEST_F(DurantaIabM2Test, MiabBarredSib1Rejection)
{
  nr_rrc_set_iab_mt_mode(0, true, true, false);
  rrc_->selected_plmn_identity = 1;

  // 1) mobileIAB-Support-r18 omitted -> barred
  NR_SIB1_t *omitted = make_test_sib1(true, false);
  EXPECT_FALSE(nr_rrc_process_sib1_iab(rrc_, &rrc_->perNB[0].SInfo, omitted, false));
  EXPECT_FALSE(rrc_->perNB[0].SInfo.sib1_validity);

  // 2) mobileIAB-Support-r18 present, BUT cellReservedForOperatorUse = reserved -> barred
  NR_SIB1_t *op_reserved = make_test_sib1(true, true);
  op_reserved->cellAccessRelatedInfo.plmn_IdentityInfoList.list.array[0]->cellReservedForOperatorUse =
      NR_PLMN_IdentityInfo__cellReservedForOperatorUse_reserved;
  EXPECT_FALSE(nr_rrc_process_sib1_iab(rrc_, &rrc_->perNB[0].SInfo, op_reserved, false));
  EXPECT_FALSE(rrc_->perNB[0].SInfo.sib1_validity);

  // 3) mobileIAB-Support-r18 present, BUT cellReservedForOtherUse != NULL -> barred
  NR_SIB1_t *other_reserved = make_test_sib1(true, true);
  other_reserved->cellAccessRelatedInfo.cellReservedForOtherUse = (long *)calloc_or_fail(1, sizeof(long));
  *other_reserved->cellAccessRelatedInfo.cellReservedForOtherUse = NR_CellAccessRelatedInfo__cellReservedForOtherUse_true;
  EXPECT_FALSE(nr_rrc_process_sib1_iab(rrc_, &rrc_->perNB[0].SInfo, other_reserved, false));
  EXPECT_FALSE(rrc_->perNB[0].SInfo.sib1_validity);

  // 4) Unbarred mIAB cell -> accepted
  NR_SIB1_t *ok = make_test_sib1(true, true);
  EXPECT_TRUE(nr_rrc_process_sib1_iab(rrc_, &rrc_->perNB[0].SInfo, ok, false));
  EXPECT_TRUE(rrc_->perNB[0].SInfo.sib1_validity);
  notifiedFIFO_elt_t *elt = pollNotifiedFIFO(&mac_nf_);
  ASSERT_NE(elt, nullptr);
  auto *mac_msg = (nr_mac_rrc_message_t *)NotifiedFifoData(elt);
  ASN_STRUCT_FREE(asn_DEF_NR_SIB1, mac_msg->payload.config_sib1.sib1);
  delNotifiedFIFO_elt(elt);
}

TEST_F(DurantaIabM2Test, RrcIabTddAndAiRntiAndPreBsrRoundtrip)
{
  char tmp_dir[] = "/tmp/nr_rrc_p7_tdd_XXXXXX";
  ASSERT_NE(mkdtemp(tmp_dir), nullptr);
  char uds_path[108] = {};
  snprintf(uds_path, sizeof(uds_path), "%s/bus.sock", tmp_dir);

  nr_rrc_set_iab_mt_mode(0, true, false, false);
  nr_rrc_set_iab_ipc_uds_path(0, uds_path);
  ASSERT_TRUE(rrc_->iab_ctx.ipc_initialized);

  mac_->scheduling_info.sr_info[0].active_SR_ID = true;
  mac_->scheduling_info.sr_info[0].pending = false;

  const uint8_t mt_bap_addr[2] = {0x00, 0x80};    /* 0x002 */
  const uint8_t donor_bap_addr[2] = {0x00, 0x40}; /* 0x001 */
  const uint8_t path_id[2] = {0x00, 0x00};        /* 0 */
  const uint8_t ch_id_bytes[2] = {0x00, 0x01};    /* 1 */
  const uint8_t ipv4[4] = {10, 53, 3, 20};
  const uint8_t cell_id_bytes[5] = {0x01, 0x02, 0x03, 0x04, 0x00}; /* 36-bit NR CellIdentity */

  auto *cg = (NR_CellGroupConfig_t *)calloc_or_fail(1, sizeof(NR_CellGroupConfig_t));
  cg->cellGroupId = 0;

  cg->spCellConfig = (NR_SpCellConfig_t *)calloc_or_fail(1, sizeof(NR_SpCellConfig_t));
  auto *scd = (NR_ServingCellConfig_t *)calloc_or_fail(1, sizeof(NR_ServingCellConfig_t));
  cg->spCellConfig->spCellConfigDedicated = scd;
  scd->tag_Id = 0;

  // tdd-UL-DL-ConfigurationDedicated-IAB-MT-r16 in ServingCellConfig.ext2
  scd->ext2 = (decltype(scd->ext2))calloc_or_fail(1, sizeof(*scd->ext2));
  auto *tdd_mt =
      (NR_TDD_UL_DL_ConfigDedicated_IAB_MT_r16_t *)calloc_or_fail(1, sizeof(NR_TDD_UL_DL_ConfigDedicated_IAB_MT_r16_t));
  scd->ext2->tdd_UL_DL_ConfigurationDedicated_IAB_MT_r16 = tdd_mt;
  tdd_mt->slotSpecificConfigurationsToAddModList_IAB_MT_r16 =
      (decltype(tdd_mt->slotSpecificConfigurationsToAddModList_IAB_MT_r16))calloc_or_fail(
          1, sizeof(*tdd_mt->slotSpecificConfigurationsToAddModList_IAB_MT_r16));
  auto add_slot_cfg = [&](long idx, NR_TDD_UL_DL_SlotConfig_IAB_MT_r16__symbols_IAB_MT_r16_PR pr) {
    auto *sc = (NR_TDD_UL_DL_SlotConfig_IAB_MT_r16_t *)calloc_or_fail(1, sizeof(NR_TDD_UL_DL_SlotConfig_IAB_MT_r16_t));
    sc->slotIndex_r16 = idx;
    sc->symbols_IAB_MT_r16.present = pr;
    if (pr == NR_TDD_UL_DL_SlotConfig_IAB_MT_r16__symbols_IAB_MT_r16_PR_explicit_IAB_MT_r16) {
      sc->symbols_IAB_MT_r16.choice.explicit_IAB_MT_r16 =
          (decltype(sc->symbols_IAB_MT_r16.choice.explicit_IAB_MT_r16))calloc_or_fail(
              1, sizeof(*sc->symbols_IAB_MT_r16.choice.explicit_IAB_MT_r16));
      sc->symbols_IAB_MT_r16.choice.explicit_IAB_MT_r16->nrofDownlinkSymbols_r16 = (long *)calloc_or_fail(1, sizeof(long));
      *sc->symbols_IAB_MT_r16.choice.explicit_IAB_MT_r16->nrofDownlinkSymbols_r16 = 4;
    }
    ASN_SEQUENCE_ADD(&tdd_mt->slotSpecificConfigurationsToAddModList_IAB_MT_r16->list, sc);
  };
  add_slot_cfg(0, NR_TDD_UL_DL_SlotConfig_IAB_MT_r16__symbols_IAB_MT_r16_PR_allDownlink_r16);
  add_slot_cfg(1, NR_TDD_UL_DL_SlotConfig_IAB_MT_r16__symbols_IAB_MT_r16_PR_allUplink_r16);
  add_slot_cfg(2, NR_TDD_UL_DL_SlotConfig_IAB_MT_r16__symbols_IAB_MT_r16_PR_explicit_IAB_MT_r16);
  add_slot_cfg(3, NR_TDD_UL_DL_SlotConfig_IAB_MT_r16__symbols_IAB_MT_r16_PR_explicit_IAB_MT_r16);

  // pdcch-ServingCellConfig -> ext1 -> availabilityIndicator-r16
  scd->pdcch_ServingCellConfig =
      (NR_SetupRelease_PDCCH_ServingCellConfig_t *)calloc_or_fail(1, sizeof(NR_SetupRelease_PDCCH_ServingCellConfig_t));
  scd->pdcch_ServingCellConfig->present = NR_SetupRelease_PDCCH_ServingCellConfig_PR_setup;
  auto *pdcch_sc = (NR_PDCCH_ServingCellConfig_t *)calloc_or_fail(1, sizeof(NR_PDCCH_ServingCellConfig_t));
  scd->pdcch_ServingCellConfig->choice.setup = pdcch_sc;
  pdcch_sc->ext1 = (decltype(pdcch_sc->ext1))calloc_or_fail(1, sizeof(*pdcch_sc->ext1));
  pdcch_sc->ext1->availabilityIndicator_r16 =
      (NR_SetupRelease_AvailabilityIndicator_r16_t *)calloc_or_fail(
          1, sizeof(NR_SetupRelease_AvailabilityIndicator_r16_t));
  pdcch_sc->ext1->availabilityIndicator_r16->present = NR_SetupRelease_AvailabilityIndicator_r16_PR_setup;
  auto *ai = (NR_AvailabilityIndicator_r16_t *)calloc_or_fail(1, sizeof(NR_AvailabilityIndicator_r16_t));
  pdcch_sc->ext1->availabilityIndicator_r16->choice.setup = ai;
  ai->ai_RNTI_r16 = 0xFFF0;
  ai->dci_PayloadSizeAI_r16 = 16;
  ai->availableCombToAddModList_r16 =
      (decltype(ai->availableCombToAddModList_r16))calloc_or_fail(1, sizeof(*ai->availableCombToAddModList_r16));
  auto *ai_cell =
      (NR_AvailabilityCombinationsPerCell_r16_t *)calloc_or_fail(1, sizeof(NR_AvailabilityCombinationsPerCell_r16_t));
  ai_cell->availabilityCombinationsPerCellIndex_r16 = 0;
  init_bit_string(&ai_cell->iab_DU_CellIdentity_r16, cell_id_bytes, sizeof(cell_id_bytes), 4);
  ai_cell->positionInDCI_AI_r16 = (long *)calloc_or_fail(1, sizeof(long));
  *ai_cell->positionInDCI_AI_r16 = 0;
  auto *comb = (NR_AvailabilityCombination_r16_t *)calloc_or_fail(1, sizeof(NR_AvailabilityCombination_r16_t));
  comb->availabilityCombinationId_r16 = 4;
  for (int s = 0; s < 4; ++s) {
    auto *v = (long *)calloc_or_fail(1, sizeof(long));
    *v = 7; // DL + UL + F IA
    ASN_SEQUENCE_ADD(&comb->resourceAvailability_r16.list, v);
  }
  ASN_SEQUENCE_ADD(&ai_cell->availabilityCombinations_r16.list, comb);
  ASN_SEQUENCE_ADD(&ai->availableCombToAddModList_r16->list, ai_cell);

  // initialDownlinkBWP -> pdcch_Config -> searchSpacesToAddModList + searchSpacesToAddModListExt_r16 (dci-Format2-5-r16)
  scd->initialDownlinkBWP = (NR_BWP_DownlinkDedicated_t *)calloc_or_fail(1, sizeof(NR_BWP_DownlinkDedicated_t));
  scd->initialDownlinkBWP->pdcch_Config =
      (NR_SetupRelease_PDCCH_Config_t *)calloc_or_fail(1, sizeof(NR_SetupRelease_PDCCH_Config_t));
  scd->initialDownlinkBWP->pdcch_Config->present = NR_SetupRelease_PDCCH_Config_PR_setup;
  auto *pdcch_cfg = (NR_PDCCH_Config_t *)calloc_or_fail(1, sizeof(NR_PDCCH_Config_t));
  scd->initialDownlinkBWP->pdcch_Config->choice.setup = pdcch_cfg;
  pdcch_cfg->searchSpacesToAddModList =
      (decltype(pdcch_cfg->searchSpacesToAddModList))calloc_or_fail(1, sizeof(*pdcch_cfg->searchSpacesToAddModList));
  auto *ss = (NR_SearchSpace_t *)calloc_or_fail(1, sizeof(NR_SearchSpace_t));
  ss->searchSpaceId = 3;
  ASN_SEQUENCE_ADD(&pdcch_cfg->searchSpacesToAddModList->list, ss);

  pdcch_cfg->ext1 = (decltype(pdcch_cfg->ext1))calloc_or_fail(1, sizeof(*pdcch_cfg->ext1));
  pdcch_cfg->ext1->searchSpacesToAddModListExt_r16 =
      (decltype(pdcch_cfg->ext1->searchSpacesToAddModListExt_r16))calloc_or_fail(
          1, sizeof(*pdcch_cfg->ext1->searchSpacesToAddModListExt_r16));
  auto *sse = (NR_SearchSpaceExt_r16_t *)calloc_or_fail(1, sizeof(NR_SearchSpaceExt_r16_t));
  sse->searchSpaceType_r16 = (decltype(sse->searchSpaceType_r16))calloc_or_fail(1, sizeof(*sse->searchSpaceType_r16));
  sse->searchSpaceType_r16->common_r16.dci_Format2_5_r16 =
      (decltype(sse->searchSpaceType_r16->common_r16.dci_Format2_5_r16))calloc_or_fail(
          1, sizeof(*sse->searchSpaceType_r16->common_r16.dci_Format2_5_r16));
  ASN_SEQUENCE_ADD(&pdcch_cfg->ext1->searchSpacesToAddModListExt_r16->list, sse);

  // IAB-ResourceConfig-r17 in CellGroupConfig.ext4
  cg->ext4 = (decltype(cg->ext4))calloc_or_fail(1, sizeof(*cg->ext4));
  cg->ext4->iab_ResourceConfigToAddModList_r17 =
      (decltype(cg->ext4->iab_ResourceConfigToAddModList_r17))calloc_or_fail(
          1, sizeof(*cg->ext4->iab_ResourceConfigToAddModList_r17));
  auto *rc17 = (NR_IAB_ResourceConfig_r17_t *)calloc_or_fail(1, sizeof(NR_IAB_ResourceConfig_r17_t));
  rc17->iab_ResourceConfigID_r17 = 0;
  rc17->periodicitySlotList_r17 = (long *)calloc_or_fail(1, sizeof(long));
  *rc17->periodicitySlotList_r17 = NR_IAB_ResourceConfig_r17__periodicitySlotList_r17_ms5; // 10 slots at 30kHz SCS
  rc17->slotListSubcarrierSpacing_r17 = (long *)calloc_or_fail(1, sizeof(long));
  *rc17->slotListSubcarrierSpacing_r17 = NR_SubcarrierSpacing_kHz30;
  rc17->slotList_r17 = (decltype(rc17->slotList_r17))calloc_or_fail(1, sizeof(*rc17->slotList_r17));
  for (long s = 0; s < 4; ++s) {
    auto *sv = (long *)calloc_or_fail(1, sizeof(long));
    *sv = s;
    ASN_SEQUENCE_ADD(&rc17->slotList_r17->list, sv);
  }
  ASN_SEQUENCE_ADD(&cg->ext4->iab_ResourceConfigToAddModList_r17->list, rc17);

  void *cg_buf = nullptr;
  ssize_t cg_len = uper_encode_to_new_buffer(&asn_DEF_NR_CellGroupConfig, nullptr, cg, &cg_buf);
  ASN_STRUCT_FREE(asn_DEF_NR_CellGroupConfig, cg);
  ASSERT_GT(cg_len, 0);

  auto *reconf = (NR_RRCReconfiguration_t *)calloc_or_fail(1, sizeof(NR_RRCReconfiguration_t));
  reconf->rrc_TransactionIdentifier = 1;
  reconf->criticalExtensions.present = NR_RRCReconfiguration__criticalExtensions_PR_rrcReconfiguration;
  auto *ies = (NR_RRCReconfiguration_IEs_t *)calloc_or_fail(1, sizeof(NR_RRCReconfiguration_IEs_t));
  reconf->criticalExtensions.choice.rrcReconfiguration = ies;
  auto *v1530 = (NR_RRCReconfiguration_v1530_IEs_t *)calloc_or_fail(1, sizeof(NR_RRCReconfiguration_v1530_IEs_t));
  ies->nonCriticalExtension = v1530;
  v1530->masterCellGroup = (OCTET_STRING_t *)calloc_or_fail(1, sizeof(OCTET_STRING_t));
  ASSERT_EQ(OCTET_STRING_fromBuf(v1530->masterCellGroup, (const char *)cg_buf, (int)cg_len), 0);
  free(cg_buf);

  auto *v1540 = (NR_RRCReconfiguration_v1540_IEs_t *)calloc_or_fail(1, sizeof(NR_RRCReconfiguration_v1540_IEs_t));
  v1530->nonCriticalExtension = v1540;
  auto *v1560 = (NR_RRCReconfiguration_v1560_IEs_t *)calloc_or_fail(1, sizeof(NR_RRCReconfiguration_v1560_IEs_t));
  v1540->nonCriticalExtension = v1560;
  auto *v1610 = (NR_RRCReconfiguration_v1610_IEs_t *)calloc_or_fail(1, sizeof(NR_RRCReconfiguration_v1610_IEs_t));
  v1560->nonCriticalExtension = v1610;

  v1610->bap_Config_r16 = (NR_SetupRelease_BAP_Config_r16_t *)calloc_or_fail(1, sizeof(NR_SetupRelease_BAP_Config_r16_t));
  v1610->bap_Config_r16->present = NR_SetupRelease_BAP_Config_r16_PR_setup;
  auto *bap_cfg = (NR_BAP_Config_r16_t *)calloc_or_fail(1, sizeof(NR_BAP_Config_r16_t));
  v1610->bap_Config_r16->choice.setup = bap_cfg;
  bap_cfg->bap_Address_r16 = (BIT_STRING_t *)calloc_or_fail(1, sizeof(BIT_STRING_t));
  init_bit_string(bap_cfg->bap_Address_r16, mt_bap_addr, sizeof(mt_bap_addr), 6);
  bap_cfg->defaultUL_BAP_RoutingID_r16 = (NR_BAP_RoutingID_r16_t *)calloc_or_fail(1, sizeof(NR_BAP_RoutingID_r16_t));
  init_bit_string(&bap_cfg->defaultUL_BAP_RoutingID_r16->bap_Address_r16, donor_bap_addr, sizeof(donor_bap_addr), 6);
  init_bit_string(&bap_cfg->defaultUL_BAP_RoutingID_r16->bap_PathId_r16, path_id, sizeof(path_id), 6);
  bap_cfg->defaultUL_BH_RLC_Channel_r16 = (NR_BH_RLC_ChannelID_r16_t *)calloc_or_fail(1, sizeof(NR_BH_RLC_ChannelID_r16_t));
  init_bit_string(bap_cfg->defaultUL_BH_RLC_Channel_r16, ch_id_bytes, sizeof(ch_id_bytes), 0);

  v1610->iab_IP_AddressConfigurationList_r16 =
      (NR_IAB_IP_AddressConfigurationList_r16_t *)calloc_or_fail(1, sizeof(NR_IAB_IP_AddressConfigurationList_r16_t));
  v1610->iab_IP_AddressConfigurationList_r16->iab_IP_AddressToAddModList_r16 =
      (decltype(v1610->iab_IP_AddressConfigurationList_r16->iab_IP_AddressToAddModList_r16))calloc_or_fail(
          1, sizeof(*v1610->iab_IP_AddressConfigurationList_r16->iab_IP_AddressToAddModList_r16));
  auto *ip_cfg = (NR_IAB_IP_AddressConfiguration_r16_t *)calloc_or_fail(1, sizeof(NR_IAB_IP_AddressConfiguration_r16_t));
  ip_cfg->iab_IP_AddressIndex_r16 = 1;
  ip_cfg->iab_IP_Address_r16 = (NR_IAB_IP_Address_r16_t *)calloc_or_fail(1, sizeof(NR_IAB_IP_Address_r16_t));
  ip_cfg->iab_IP_Address_r16->present = NR_IAB_IP_Address_r16_PR_iPv4_Address_r16;
  init_bit_string(&ip_cfg->iab_IP_Address_r16->choice.iPv4_Address_r16, ipv4, sizeof(ipv4), 0);
  ASN_SEQUENCE_ADD(&v1610->iab_IP_AddressConfigurationList_r16->iab_IP_AddressToAddModList_r16->list, ip_cfg);

  nr_rrc_iab_process_reconfiguration(rrc_, reconf, 0);
  ASN_STRUCT_FREE(asn_DEF_NR_RRCReconfiguration, reconf);

  // Verify MAC DCI 2_5 / TDD configuration received all 3 RRC inputs
  EXPECT_TRUE(mac_->iab_dci_2_5_cfg.configured);
  EXPECT_EQ(mac_->iab_dci_2_5_cfg.ai_rnti, 0xFFF0u);
  EXPECT_EQ(mac_->iab_dci_2_5_cfg.dci_payload_size_iab, 16u);
  EXPECT_EQ(mac_->iab_dci_2_5_cfg.ai_ss_id, 3);
  EXPECT_EQ(mac_->iab_dci_2_5_cfg.period_slots, 10u);

  const int cfd = socket(AF_UNIX, SOCK_SEQPACKET, 0);
  ASSERT_GE(cfd, 0);
  struct sockaddr_un addr = {};
  addr.sun_family = AF_UNIX;
  snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", uds_path);
  ASSERT_EQ(connect(cfd, reinterpret_cast<struct sockaddr *>(&addr), sizeof(addr)), 0);

  auto recv_msg = [&](iab_ipc_hdr_t *out_hdr, std::vector<uint8_t> *out_payload) -> bool {
    struct pollfd pfd = {cfd, POLLIN, 0};
    if (poll(&pfd, 1, 2000) <= 0)
      return false;
    uint8_t buf[2048] = {};
    const ssize_t n = recv(cfd, buf, sizeof(buf), 0);
    if (n < static_cast<ssize_t>(sizeof(iab_ipc_hdr_t)))
      return false;
    memcpy(out_hdr, buf, sizeof(*out_hdr));
    out_payload->assign(buf + sizeof(iab_ipc_hdr_t), buf + n);
    return true;
  };

  iab_ipc_hdr_t hdr = {};
  std::vector<uint8_t> payload;
  ASSERT_TRUE(recv_msg(&hdr, &payload));
  EXPECT_EQ(hdr.msg_type, IAB_IPC_MSG_MT_READY);

  // Send DU_READY (Msg 2) just as colocated IAB-DU does after receiving MT_READY -> triggers Msg 4 TDD_HSNA_CFG
  struct {
    iab_ipc_hdr_t hdr;
    iab_ipc_du_ready_t body;
  } __attribute__((packed)) wire2 = {};
  wire2.hdr.magic = IAB_IPC_MAGIC;
  wire2.hdr.version = IAB_IPC_VERSION;
  wire2.hdr.msg_type = IAB_IPC_MSG_DU_READY;
  wire2.hdr.seq = 1;
  wire2.hdr.payload_len = sizeof(wire2.body);
  wire2.body.gnb_du_id = 1;
  wire2.body.du_bap_address = 0x002;
  wire2.body.status = 0;
  ASSERT_EQ(send(cfd, &wire2, sizeof(wire2), 0), static_cast<ssize_t>(sizeof(wire2)));

  ASSERT_TRUE(recv_msg(&hdr, &payload));
  EXPECT_EQ(hdr.msg_type, IAB_IPC_MSG_TDD_HSNA_CFG);

  // DCI 2_5 AI_idx = 1 flips Soft slots to S_IA (3) and emits Msg 4 TDD_HSNA_CFG
  ASSERT_EQ(nr_ue_process_dci_2_5(mac_, 10, 0, 1), 0);
  ASSERT_TRUE(recv_msg(&hdr, &payload));
  EXPECT_EQ(hdr.msg_type, IAB_IPC_MSG_TDD_HSNA_CFG);
  ASSERT_EQ(payload.size(), sizeof(iab_ipc_tdd_hsna_cfg_t));
  iab_ipc_tdd_hsna_cfg_t hsna = {};
  memcpy(&hsna, payload.data(), sizeof(hsna));
  EXPECT_EQ(hsna.dl_type[2], 3u);
  EXPECT_EQ(hsna.ul_type[2], 3u);
  EXPECT_EQ(hsna.dl_type[4], 2u); // Outside IAB-ResourceConfig-r17 slotList_r17 -> NA

  // Identical repeated DCI 2_5 AI_idx = 1 is deduplicated (no spam), while AI_idx = 0 change emits update
  ASSERT_EQ(nr_ue_process_dci_2_5(mac_, 20, 0, 1), 0);
  struct pollfd pfd_dup = {cfd, POLLIN, 0};
  EXPECT_EQ(poll(&pfd_dup, 1, 50), 0);

  ASSERT_EQ(nr_ue_process_dci_2_5(mac_, 30, 0, 0), 0);
  ASSERT_TRUE(recv_msg(&hdr, &payload));
  EXPECT_EQ(hdr.msg_type, IAB_IPC_MSG_TDD_HSNA_CFG);
  ASSERT_EQ(payload.size(), sizeof(iab_ipc_tdd_hsna_cfg_t));
  memcpy(&hsna, payload.data(), sizeof(hsna));
  EXPECT_EQ(hsna.dl_type[2], 2u); // AI_idx = 0 turns Soft -> NA
  EXPECT_EQ(hsna.ul_type[2], 2u);

  // TimingDelta MAC CE callback emits Msg 3 TIMING_SYNC
  ASSERT_NE(mac_->iab_timing_delta_cb, nullptr);
  mac_->iab_timing_delta_cb(0, 2, mac_->iab_ce_cb_ctx);
  ASSERT_TRUE(recv_msg(&hdr, &payload));
  EXPECT_EQ(hdr.msg_type, IAB_IPC_MSG_TIMING_SYNC);
  ASSERT_EQ(payload.size(), sizeof(iab_ipc_timing_sync_t));
  iab_ipc_timing_sync_t sync = {};
  memcpy(&sync, payload.data(), sizeof(sync));
  EXPECT_NE(sync.t_delta_ns, 0);

  // DU -> MT Msg 5 PRE_BSR_TRIGGER triggers Pre-emptive BSR + SR on MAC
  struct {
    iab_ipc_hdr_t hdr;
    iab_ipc_pre_bsr_trigger_t body;
  } __attribute__((packed)) wire5 = {};
  wire5.hdr.magic = IAB_IPC_MAGIC;
  wire5.hdr.version = IAB_IPC_VERSION;
  wire5.hdr.msg_type = IAB_IPC_MSG_PRE_BSR_TRIGGER;
  wire5.hdr.seq = 1;
  wire5.hdr.payload_len = sizeof(wire5.body);
  wire5.body.lcg_id = 2;
  wire5.body.delay_budget_ms = 2;
  wire5.body.pending_bytes = 4096;
  ASSERT_EQ(send(cfd, &wire5, sizeof(wire5), 0), static_cast<ssize_t>(sizeof(wire5)));

  bool pre_bsr_set = false;
  for (int i = 0; i < 40; ++i) {
    if (mac_->scheduling_info.preemptive_bsr_pending && mac_->scheduling_info.sr_info[0].pending) {
      pre_bsr_set = true;
      break;
    }
    usleep(25000);
  }
  EXPECT_TRUE(pre_bsr_set);

  close(cfd);
  nr_rrc_iab_teardown(rrc_);
  rmdir(tmp_dir);
}

TEST_F(DurantaIabM2Test, MiabMultiIpHandoffAndMtUpdate)
{
  char tmp_dir[] = "/tmp/nr_rrc_p7_ip_XXXXXX";
  ASSERT_NE(mkdtemp(tmp_dir), nullptr);
  char uds_path[108] = {};
  snprintf(uds_path, sizeof(uds_path), "%s/bus.sock", tmp_dir);

  nr_rrc_set_iab_mt_mode(0, true, true, false);
  nr_rrc_set_iab_ipc_uds_path(0, uds_path);
  ASSERT_TRUE(rrc_->iab_ctx.ipc_initialized);

  memset(&rrc_->iab_ctx.bap_tun, 0, sizeof(rrc_->iab_ctx.bap_tun));
  rrc_->iab_ctx.bap_tun.fd = -1;
  rrc_->iab_ctx.bap_tun.stop_efd = -1;
  rrc_->iab_ctx.bap_tun.dry_run_no_netlink = true;
  snprintf(rrc_->iab_ctx.bap_tun.ifname, sizeof(rrc_->iab_ctx.bap_tun.ifname), "oaibap0");
  rrc_->iab_ctx.bap_tun_initialized = true;
  ASSERT_EQ(nr_bap_tun_replace_host_route(&rrc_->iab_ctx.bap_tun, "10.53.1.10", "10.53.3.1"), 0);

  auto make_ip_reconf = [&](const uint8_t ip4[4], const uint8_t mt_bap[2], const uint8_t donor_bap[2]) {
    const uint8_t path_id[2] = {0x00, 0x00};
    const uint8_t ch_id_bytes[2] = {0x00, 0x01};
    auto *reconf = (NR_RRCReconfiguration_t *)calloc_or_fail(1, sizeof(NR_RRCReconfiguration_t));
    reconf->rrc_TransactionIdentifier = 1;
    reconf->criticalExtensions.present = NR_RRCReconfiguration__criticalExtensions_PR_rrcReconfiguration;
    auto *ies = (NR_RRCReconfiguration_IEs_t *)calloc_or_fail(1, sizeof(NR_RRCReconfiguration_IEs_t));
    reconf->criticalExtensions.choice.rrcReconfiguration = ies;
    auto *v1530 = (NR_RRCReconfiguration_v1530_IEs_t *)calloc_or_fail(1, sizeof(NR_RRCReconfiguration_v1530_IEs_t));
    ies->nonCriticalExtension = v1530;
    auto *v1540 = (NR_RRCReconfiguration_v1540_IEs_t *)calloc_or_fail(1, sizeof(NR_RRCReconfiguration_v1540_IEs_t));
    v1530->nonCriticalExtension = v1540;
    auto *v1560 = (NR_RRCReconfiguration_v1560_IEs_t *)calloc_or_fail(1, sizeof(NR_RRCReconfiguration_v1560_IEs_t));
    v1540->nonCriticalExtension = v1560;
    auto *v1610 = (NR_RRCReconfiguration_v1610_IEs_t *)calloc_or_fail(1, sizeof(NR_RRCReconfiguration_v1610_IEs_t));
    v1560->nonCriticalExtension = v1610;

    v1610->bap_Config_r16 = (NR_SetupRelease_BAP_Config_r16_t *)calloc_or_fail(1, sizeof(NR_SetupRelease_BAP_Config_r16_t));
    v1610->bap_Config_r16->present = NR_SetupRelease_BAP_Config_r16_PR_setup;
    auto *bap_cfg = (NR_BAP_Config_r16_t *)calloc_or_fail(1, sizeof(NR_BAP_Config_r16_t));
    v1610->bap_Config_r16->choice.setup = bap_cfg;
    bap_cfg->bap_Address_r16 = (BIT_STRING_t *)calloc_or_fail(1, sizeof(BIT_STRING_t));
    init_bit_string(bap_cfg->bap_Address_r16, mt_bap, 2, 6);
    bap_cfg->defaultUL_BAP_RoutingID_r16 = (NR_BAP_RoutingID_r16_t *)calloc_or_fail(1, sizeof(NR_BAP_RoutingID_r16_t));
    init_bit_string(&bap_cfg->defaultUL_BAP_RoutingID_r16->bap_Address_r16, donor_bap, 2, 6);
    init_bit_string(&bap_cfg->defaultUL_BAP_RoutingID_r16->bap_PathId_r16, path_id, 2, 6);
    bap_cfg->defaultUL_BH_RLC_Channel_r16 = (NR_BH_RLC_ChannelID_r16_t *)calloc_or_fail(1, sizeof(NR_BH_RLC_ChannelID_r16_t));
    init_bit_string(bap_cfg->defaultUL_BH_RLC_Channel_r16, ch_id_bytes, 2, 0);

    v1610->iab_IP_AddressConfigurationList_r16 =
        (NR_IAB_IP_AddressConfigurationList_r16_t *)calloc_or_fail(1, sizeof(NR_IAB_IP_AddressConfigurationList_r16_t));
    v1610->iab_IP_AddressConfigurationList_r16->iab_IP_AddressToAddModList_r16 =
        (decltype(v1610->iab_IP_AddressConfigurationList_r16->iab_IP_AddressToAddModList_r16))calloc_or_fail(
            1, sizeof(*v1610->iab_IP_AddressConfigurationList_r16->iab_IP_AddressToAddModList_r16));
    auto *ip_cfg = (NR_IAB_IP_AddressConfiguration_r16_t *)calloc_or_fail(1, sizeof(NR_IAB_IP_AddressConfiguration_r16_t));
    ip_cfg->iab_IP_AddressIndex_r16 = 1;
    ip_cfg->iab_IP_Address_r16 = (NR_IAB_IP_Address_r16_t *)calloc_or_fail(1, sizeof(NR_IAB_IP_Address_r16_t));
    ip_cfg->iab_IP_Address_r16->present = NR_IAB_IP_Address_r16_PR_iPv4_Address_r16;
    init_bit_string(&ip_cfg->iab_IP_Address_r16->choice.iPv4_Address_r16, ip4, 4, 0);
    ASN_SEQUENCE_ADD(&v1610->iab_IP_AddressConfigurationList_r16->iab_IP_AddressToAddModList_r16->list, ip_cfg);
    return reconf;
  };

  const uint8_t mt1[2] = {0x00, 0x80};    /* 0x002 */
  const uint8_t donor1[2] = {0x00, 0x40}; /* 0x001 */
  const uint8_t ip1[4] = {10, 53, 3, 20};
  NR_RRCReconfiguration_t *r1 = make_ip_reconf(ip1, mt1, donor1);
  nr_rrc_iab_process_reconfiguration(rrc_, r1, 0);
  ASN_STRUCT_FREE(asn_DEF_NR_RRCReconfiguration, r1);
  EXPECT_EQ(rrc_->iab_ctx.bap_tun.num_addrs, 1u);

  const int cfd = socket(AF_UNIX, SOCK_SEQPACKET, 0);
  ASSERT_GE(cfd, 0);
  struct sockaddr_un addr = {};
  addr.sun_family = AF_UNIX;
  snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", uds_path);
  ASSERT_EQ(connect(cfd, reinterpret_cast<struct sockaddr *>(&addr), sizeof(addr)), 0);

  uint8_t rx[2048] = {};
  struct pollfd pfd = {cfd, POLLIN, 0};
  ASSERT_GT(poll(&pfd, 1, 2000), 0);
  ASSERT_GT(recv(cfd, rx, sizeof(rx), 0), static_cast<ssize_t>(sizeof(iab_ipc_hdr_t)));

  // Donor-2 handoff reconfiguration assigns 10.53.4.20 without releasing 10.53.3.20
  const uint8_t mt2[2] = {0x01, 0x00};    /* 0x004 */
  const uint8_t donor2[2] = {0x01, 0x40}; /* 0x005 */
  const uint8_t ip2[4] = {10, 53, 4, 20};
  NR_RRCReconfiguration_t *r2 = make_ip_reconf(ip2, mt2, donor2);
  nr_rrc_iab_process_reconfiguration(rrc_, r2, 0);
  ASN_STRUCT_FREE(asn_DEF_NR_RRCReconfiguration, r2);

  // Make-before-break: BOTH 10.53.3.20 and 10.53.4.20 present on oaibap0!
  EXPECT_EQ(rrc_->iab_ctx.bap_tun.num_addrs, 2u);
  uint32_t expected_ip2_be = 0;
  ASSERT_EQ(inet_pton(AF_INET, "10.53.4.20", &expected_ip2_be), 1);
  EXPECT_EQ(rrc_->iab_ctx.f1c_ipv4_be, expected_ip2_be);
  EXPECT_EQ(rrc_->iab_ctx.f1u_ipv4_be, expected_ip2_be);

  // MT_UPDATE (Msg 7) emitted with updated f1c_ipv4_be / f1u_ipv4_be = 10.53.4.20
  ASSERT_GT(poll(&pfd, 1, 2000), 0);
  const ssize_t n2 = recv(cfd, rx, sizeof(rx), 0);
  ASSERT_EQ(n2, static_cast<ssize_t>(sizeof(iab_ipc_hdr_t) + sizeof(iab_ipc_mt_ready_t)));
  iab_ipc_hdr_t hdr2 = {};
  iab_ipc_mt_ready_t upd = {};
  memcpy(&hdr2, rx, sizeof(hdr2));
  memcpy(&upd, rx + sizeof(hdr2), sizeof(upd));
  EXPECT_EQ(hdr2.msg_type, IAB_IPC_MSG_MT_UPDATE);
  EXPECT_EQ(upd.f1c_ipv4_be, expected_ip2_be);
  EXPECT_EQ(upd.f1u_ipv4_be, expected_ip2_be);

  close(cfd);
  nr_rrc_iab_teardown(rrc_);
  rmdir(tmp_dir);
}

TEST_F(DurantaIabM2Test, MiabMigrationF1cOnlyClearsStaleF1uWhileIntraDonorPreservesF1u)
{
  char tmp_dir[] = "/tmp/nr_rrc_p7_f1u_XXXXXX";
  ASSERT_NE(mkdtemp(tmp_dir), nullptr);
  char uds_path[108] = {};
  snprintf(uds_path, sizeof(uds_path), "%s/bus.sock", tmp_dir);

  nr_rrc_set_iab_mt_mode(0, true, true, false);
  nr_rrc_set_iab_ipc_uds_path(0, uds_path);
  ASSERT_TRUE(rrc_->iab_ctx.ipc_initialized);

  memset(&rrc_->iab_ctx.bap_tun, 0, sizeof(rrc_->iab_ctx.bap_tun));
  rrc_->iab_ctx.bap_tun.fd = -1;
  rrc_->iab_ctx.bap_tun.stop_efd = -1;
  rrc_->iab_ctx.bap_tun.dry_run_no_netlink = true;
  snprintf(rrc_->iab_ctx.bap_tun.ifname, sizeof(rrc_->iab_ctx.bap_tun.ifname), "oaibap0");
  rrc_->iab_ctx.bap_tun_initialized = true;
  ASSERT_EQ(nr_bap_tun_replace_host_route(&rrc_->iab_ctx.bap_tun, "10.53.1.10", "10.53.3.1"), 0);

  auto make_reconf = [&](const uint8_t *f1c_ip,
                         const uint8_t *f1u_ip,
                         const uint8_t mt_bap[2],
                         const uint8_t donor_bap[2]) {
    const uint8_t path_id[2] = {0x00, 0x00};
    const uint8_t ch_id_bytes[2] = {0x00, 0x01};
    auto *reconf = (NR_RRCReconfiguration_t *)calloc_or_fail(1, sizeof(NR_RRCReconfiguration_t));
    reconf->rrc_TransactionIdentifier = 1;
    reconf->criticalExtensions.present = NR_RRCReconfiguration__criticalExtensions_PR_rrcReconfiguration;
    auto *ies = (NR_RRCReconfiguration_IEs_t *)calloc_or_fail(1, sizeof(NR_RRCReconfiguration_IEs_t));
    reconf->criticalExtensions.choice.rrcReconfiguration = ies;
    auto *v1530 = (NR_RRCReconfiguration_v1530_IEs_t *)calloc_or_fail(1, sizeof(NR_RRCReconfiguration_v1530_IEs_t));
    ies->nonCriticalExtension = v1530;
    auto *v1540 = (NR_RRCReconfiguration_v1540_IEs_t *)calloc_or_fail(1, sizeof(NR_RRCReconfiguration_v1540_IEs_t));
    v1530->nonCriticalExtension = v1540;
    auto *v1560 = (NR_RRCReconfiguration_v1560_IEs_t *)calloc_or_fail(1, sizeof(NR_RRCReconfiguration_v1560_IEs_t));
    v1540->nonCriticalExtension = v1560;
    auto *v1610 = (NR_RRCReconfiguration_v1610_IEs_t *)calloc_or_fail(1, sizeof(NR_RRCReconfiguration_v1610_IEs_t));
    v1560->nonCriticalExtension = v1610;

    v1610->bap_Config_r16 = (NR_SetupRelease_BAP_Config_r16_t *)calloc_or_fail(1, sizeof(NR_SetupRelease_BAP_Config_r16_t));
    v1610->bap_Config_r16->present = NR_SetupRelease_BAP_Config_r16_PR_setup;
    auto *bap_cfg = (NR_BAP_Config_r16_t *)calloc_or_fail(1, sizeof(NR_BAP_Config_r16_t));
    v1610->bap_Config_r16->choice.setup = bap_cfg;
    bap_cfg->bap_Address_r16 = (BIT_STRING_t *)calloc_or_fail(1, sizeof(BIT_STRING_t));
    init_bit_string(bap_cfg->bap_Address_r16, mt_bap, 2, 6);
    bap_cfg->defaultUL_BAP_RoutingID_r16 = (NR_BAP_RoutingID_r16_t *)calloc_or_fail(1, sizeof(NR_BAP_RoutingID_r16_t));
    init_bit_string(&bap_cfg->defaultUL_BAP_RoutingID_r16->bap_Address_r16, donor_bap, 2, 6);
    init_bit_string(&bap_cfg->defaultUL_BAP_RoutingID_r16->bap_PathId_r16, path_id, 2, 6);
    bap_cfg->defaultUL_BH_RLC_Channel_r16 = (NR_BH_RLC_ChannelID_r16_t *)calloc_or_fail(1, sizeof(NR_BH_RLC_ChannelID_r16_t));
    init_bit_string(bap_cfg->defaultUL_BH_RLC_Channel_r16, ch_id_bytes, 2, 0);

    if (f1c_ip || f1u_ip) {
      v1610->iab_IP_AddressConfigurationList_r16 =
          (NR_IAB_IP_AddressConfigurationList_r16_t *)calloc_or_fail(1, sizeof(NR_IAB_IP_AddressConfigurationList_r16_t));
      v1610->iab_IP_AddressConfigurationList_r16->iab_IP_AddressToAddModList_r16 =
          (decltype(v1610->iab_IP_AddressConfigurationList_r16->iab_IP_AddressToAddModList_r16))calloc_or_fail(
              1, sizeof(*v1610->iab_IP_AddressConfigurationList_r16->iab_IP_AddressToAddModList_r16));
      auto add_ip_entry = [&](long idx, long usage, const uint8_t ip4[4]) {
        auto *ip_cfg = (NR_IAB_IP_AddressConfiguration_r16_t *)calloc_or_fail(1, sizeof(NR_IAB_IP_AddressConfiguration_r16_t));
        ip_cfg->iab_IP_AddressIndex_r16 = idx;
        ip_cfg->iab_IP_Usage_r16 = (decltype(ip_cfg->iab_IP_Usage_r16))calloc_or_fail(1, sizeof(*ip_cfg->iab_IP_Usage_r16));
        *ip_cfg->iab_IP_Usage_r16 = static_cast<decltype(*ip_cfg->iab_IP_Usage_r16)>(usage);
        ip_cfg->iab_IP_Address_r16 = (NR_IAB_IP_Address_r16_t *)calloc_or_fail(1, sizeof(NR_IAB_IP_Address_r16_t));
        ip_cfg->iab_IP_Address_r16->present = NR_IAB_IP_Address_r16_PR_iPv4_Address_r16;
        init_bit_string(&ip_cfg->iab_IP_Address_r16->choice.iPv4_Address_r16, ip4, 4, 0);
        ip_cfg->iab_donor_DU_BAP_Address_r16 = (BIT_STRING_t *)calloc_or_fail(1, sizeof(BIT_STRING_t));
        init_bit_string(ip_cfg->iab_donor_DU_BAP_Address_r16, donor_bap, 2, 6);
        ASN_SEQUENCE_ADD(&v1610->iab_IP_AddressConfigurationList_r16->iab_IP_AddressToAddModList_r16->list, ip_cfg);
      };
      if (f1c_ip)
        add_ip_entry(1, NR_IAB_IP_Usage_r16_f1_C, f1c_ip);
      if (f1u_ip)
        add_ip_entry(2, NR_IAB_IP_Usage_r16_f1_U, f1u_ip);
    }
    return reconf;
  };

  const uint8_t mt[2] = {0x00, 0x80};      /* 0x002 */
  const uint8_t donor1[2] = {0x00, 0x40};  /* 0x001 */
  const uint8_t donor2[2] = {0x40, 0x40};  /* 0x101 */
  const uint8_t init_f1c[4] = {10, 53, 3, 10};
  const uint8_t init_f1u[4] = {10, 53, 3, 11};
  NR_RRCReconfiguration_t *r1 = make_reconf(init_f1c, init_f1u, mt, donor1);
  nr_rrc_iab_process_reconfiguration(rrc_, r1, 0);
  ASN_STRUCT_FREE(asn_DEF_NR_RRCReconfiguration, r1);

  const int cfd = socket(AF_UNIX, SOCK_SEQPACKET, 0);
  ASSERT_GE(cfd, 0);
  struct sockaddr_un addr = {};
  addr.sun_family = AF_UNIX;
  snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", uds_path);
  ASSERT_EQ(connect(cfd, reinterpret_cast<struct sockaddr *>(&addr), sizeof(addr)), 0);

  auto recv_mt = [&](iab_ipc_hdr_t *out_hdr, iab_ipc_mt_ready_t *out_body) {
    uint8_t rx[2048] = {};
    struct pollfd pfd = {cfd, POLLIN, 0};
    if (poll(&pfd, 1, 2000) <= 0)
      return false;
    const ssize_t n = recv(cfd, rx, sizeof(rx), 0);
    if (n != static_cast<ssize_t>(sizeof(iab_ipc_hdr_t) + sizeof(iab_ipc_mt_ready_t)))
      return false;
    memcpy(out_hdr, rx, sizeof(*out_hdr));
    memcpy(out_body, rx + sizeof(*out_hdr), sizeof(*out_body));
    return true;
  };

  iab_ipc_hdr_t hdr = {};
  iab_ipc_mt_ready_t body = {};
  ASSERT_TRUE(recv_mt(&hdr, &body));
  EXPECT_EQ(hdr.msg_type, IAB_IPC_MSG_MT_READY);
  uint32_t ip_3_10 = 0, ip_3_11 = 0, ip_3_20 = 0, ip_4_10 = 0;
  ASSERT_EQ(inet_pton(AF_INET, "10.53.3.10", &ip_3_10), 1);
  ASSERT_EQ(inet_pton(AF_INET, "10.53.3.11", &ip_3_11), 1);
  ASSERT_EQ(inet_pton(AF_INET, "10.53.3.20", &ip_3_20), 1);
  ASSERT_EQ(inet_pton(AF_INET, "10.53.4.10", &ip_4_10), 1);
  EXPECT_EQ(body.f1c_ipv4_be, ip_3_10);
  EXPECT_EQ(body.f1u_ipv4_be, ip_3_11);

  // Intra-donor f1_C-only update (same donor, same /24) must preserve existing f1u_ipv4_be (10.53.3.11)
  const uint8_t intra_f1c[4] = {10, 53, 3, 20};
  NR_RRCReconfiguration_t *r2 = make_reconf(intra_f1c, nullptr, mt, donor1);
  nr_rrc_iab_process_reconfiguration(rrc_, r2, 0);
  ASN_STRUCT_FREE(asn_DEF_NR_RRCReconfiguration, r2);
  EXPECT_TRUE(rrc_->iab_ctx.has_f1u_ipv4);
  EXPECT_EQ(rrc_->iab_ctx.f1u_ipv4_be, ip_3_11);
  ASSERT_TRUE(recv_mt(&hdr, &body));
  EXPECT_EQ(hdr.msg_type, IAB_IPC_MSG_MT_UPDATE);
  EXPECT_EQ(body.f1c_ipv4_be, ip_3_20);
  EXPECT_EQ(body.f1u_ipv4_be, ip_3_11);

  // Step 1 of inter-donor migration: BAP config switches donor to 0x101 before IP allocation arrives
  NR_RRCReconfiguration_t *r_ho = make_reconf(nullptr, nullptr, mt, donor2);
  nr_rrc_iab_process_reconfiguration(rrc_, r_ho, 0);
  ASN_STRUCT_FREE(asn_DEF_NR_RRCReconfiguration, r_ho);
  ASSERT_TRUE(recv_mt(&hdr, &body));
  EXPECT_EQ(hdr.msg_type, IAB_IPC_MSG_MT_UPDATE);

  // Step 2: post-migration RRCReconfiguration assigns only f1_C (10.53.4.10) on new /24 prefix -> clears stale 10.53.3.11
  const uint8_t mig_f1c[4] = {10, 53, 4, 10};
  NR_RRCReconfiguration_t *r3 = make_reconf(mig_f1c, nullptr, mt, donor2);
  nr_rrc_iab_process_reconfiguration(rrc_, r3, 0);
  ASN_STRUCT_FREE(asn_DEF_NR_RRCReconfiguration, r3);
  EXPECT_FALSE(rrc_->iab_ctx.has_f1u_ipv4);
  EXPECT_EQ(rrc_->iab_ctx.f1u_ipv4_be, 0u);
  EXPECT_EQ(rrc_->iab_ctx.f1c_ipv4_be, ip_4_10);
  EXPECT_TRUE(rrc_->iab_ctx.bap_tun.routes[0].has_prefsrc);
  EXPECT_TRUE(rrc_->iab_ctx.bap_tun.routes[0].has_gw);
  uint32_t expected_gw = 0;
  ASSERT_EQ(inet_pton(AF_INET, "10.53.3.1", &expected_gw), 1);
  EXPECT_EQ(memcmp(rrc_->iab_ctx.bap_tun.routes[0].gw_addr, &expected_gw, 4), 0);
  EXPECT_EQ(memcmp(rrc_->iab_ctx.bap_tun.routes[0].prefsrc_addr, &ip_4_10, 4), 0);
  ASSERT_TRUE(recv_mt(&hdr, &body));
  EXPECT_EQ(hdr.msg_type, IAB_IPC_MSG_MT_UPDATE);
  EXPECT_EQ(body.f1c_ipv4_be, ip_4_10);
  EXPECT_EQ(body.f1u_ipv4_be, ip_4_10);

  close(cfd);
  nr_rrc_iab_teardown(rrc_);
  rmdir(tmp_dir);
}

TEST_F(DurantaIabM2Test, MiabIpReleaseListAndDonorMismatchF1uPrefsrc)
{
  char tmp_dir[] = "/tmp/nr_rrc_p7_rel_XXXXXX";
  ASSERT_NE(mkdtemp(tmp_dir), nullptr);
  char uds_path[108] = {};
  snprintf(uds_path, sizeof(uds_path), "%s/bus.sock", tmp_dir);

  nr_rrc_set_iab_mt_mode(0, true, true, false);
  nr_rrc_set_iab_ipc_uds_path(0, uds_path);
  ASSERT_TRUE(rrc_->iab_ctx.ipc_initialized);

  memset(&rrc_->iab_ctx.bap_tun, 0, sizeof(rrc_->iab_ctx.bap_tun));
  rrc_->iab_ctx.bap_tun.fd = -1;
  rrc_->iab_ctx.bap_tun.stop_efd = -1;
  rrc_->iab_ctx.bap_tun.dry_run_no_netlink = true;
  snprintf(rrc_->iab_ctx.bap_tun.ifname, sizeof(rrc_->iab_ctx.bap_tun.ifname), "oaibap0");
  rrc_->iab_ctx.bap_tun_initialized = true;
  ASSERT_EQ(nr_bap_tun_replace_host_route(&rrc_->iab_ctx.bap_tun, "10.53.1.10", "10.53.3.1"), 0);

  auto make_reconf = [&](const uint8_t *f1c_ip,
                         const uint8_t *f1u_ip,
                         long release_idx,
                         const uint8_t mt_bap[2],
                         const uint8_t donor_bap[2]) {
    const uint8_t path_id[2] = {0x00, 0x00};
    const uint8_t ch_id_bytes[2] = {0x00, 0x01};
    auto *reconf = (NR_RRCReconfiguration_t *)calloc_or_fail(1, sizeof(NR_RRCReconfiguration_t));
    reconf->rrc_TransactionIdentifier = 1;
    reconf->criticalExtensions.present = NR_RRCReconfiguration__criticalExtensions_PR_rrcReconfiguration;
    auto *ies = (NR_RRCReconfiguration_IEs_t *)calloc_or_fail(1, sizeof(NR_RRCReconfiguration_IEs_t));
    reconf->criticalExtensions.choice.rrcReconfiguration = ies;
    auto *v1530 = (NR_RRCReconfiguration_v1530_IEs_t *)calloc_or_fail(1, sizeof(NR_RRCReconfiguration_v1530_IEs_t));
    ies->nonCriticalExtension = v1530;
    auto *v1540 = (NR_RRCReconfiguration_v1540_IEs_t *)calloc_or_fail(1, sizeof(NR_RRCReconfiguration_v1540_IEs_t));
    v1530->nonCriticalExtension = v1540;
    auto *v1560 = (NR_RRCReconfiguration_v1560_IEs_t *)calloc_or_fail(1, sizeof(NR_RRCReconfiguration_v1560_IEs_t));
    v1540->nonCriticalExtension = v1560;
    auto *v1610 = (NR_RRCReconfiguration_v1610_IEs_t *)calloc_or_fail(1, sizeof(NR_RRCReconfiguration_v1610_IEs_t));
    v1560->nonCriticalExtension = v1610;

    v1610->bap_Config_r16 = (NR_SetupRelease_BAP_Config_r16_t *)calloc_or_fail(1, sizeof(NR_SetupRelease_BAP_Config_r16_t));
    v1610->bap_Config_r16->present = NR_SetupRelease_BAP_Config_r16_PR_setup;
    auto *bap_cfg = (NR_BAP_Config_r16_t *)calloc_or_fail(1, sizeof(NR_BAP_Config_r16_t));
    v1610->bap_Config_r16->choice.setup = bap_cfg;
    bap_cfg->bap_Address_r16 = (BIT_STRING_t *)calloc_or_fail(1, sizeof(BIT_STRING_t));
    init_bit_string(bap_cfg->bap_Address_r16, mt_bap, 2, 6);
    bap_cfg->defaultUL_BAP_RoutingID_r16 = (NR_BAP_RoutingID_r16_t *)calloc_or_fail(1, sizeof(NR_BAP_RoutingID_r16_t));
    init_bit_string(&bap_cfg->defaultUL_BAP_RoutingID_r16->bap_Address_r16, donor_bap, 2, 6);
    init_bit_string(&bap_cfg->defaultUL_BAP_RoutingID_r16->bap_PathId_r16, path_id, 2, 6);
    bap_cfg->defaultUL_BH_RLC_Channel_r16 = (NR_BH_RLC_ChannelID_r16_t *)calloc_or_fail(1, sizeof(NR_BH_RLC_ChannelID_r16_t));
    init_bit_string(bap_cfg->defaultUL_BH_RLC_Channel_r16, ch_id_bytes, 2, 0);

    if (f1c_ip || f1u_ip || release_idx > 0) {
      v1610->iab_IP_AddressConfigurationList_r16 =
          (NR_IAB_IP_AddressConfigurationList_r16_t *)calloc_or_fail(1, sizeof(NR_IAB_IP_AddressConfigurationList_r16_t));
      if (release_idx > 0) {
        v1610->iab_IP_AddressConfigurationList_r16->iab_IP_AddressToReleaseList_r16 =
            (decltype(v1610->iab_IP_AddressConfigurationList_r16->iab_IP_AddressToReleaseList_r16))calloc_or_fail(
                1, sizeof(*v1610->iab_IP_AddressConfigurationList_r16->iab_IP_AddressToReleaseList_r16));
        auto *rel_item = (NR_IAB_IP_AddressIndex_r16_t *)calloc_or_fail(1, sizeof(NR_IAB_IP_AddressIndex_r16_t));
        *rel_item = release_idx;
        ASN_SEQUENCE_ADD(&v1610->iab_IP_AddressConfigurationList_r16->iab_IP_AddressToReleaseList_r16->list, rel_item);
      }
      if (f1c_ip || f1u_ip) {
        v1610->iab_IP_AddressConfigurationList_r16->iab_IP_AddressToAddModList_r16 =
            (decltype(v1610->iab_IP_AddressConfigurationList_r16->iab_IP_AddressToAddModList_r16))calloc_or_fail(
                1, sizeof(*v1610->iab_IP_AddressConfigurationList_r16->iab_IP_AddressToAddModList_r16));
        auto add_ip_entry = [&](long idx, long usage, const uint8_t ip4[4]) {
          auto *ip_cfg =
              (NR_IAB_IP_AddressConfiguration_r16_t *)calloc_or_fail(1, sizeof(NR_IAB_IP_AddressConfiguration_r16_t));
          ip_cfg->iab_IP_AddressIndex_r16 = idx;
          ip_cfg->iab_IP_Usage_r16 =
              (decltype(ip_cfg->iab_IP_Usage_r16))calloc_or_fail(1, sizeof(*ip_cfg->iab_IP_Usage_r16));
          *ip_cfg->iab_IP_Usage_r16 = static_cast<decltype(*ip_cfg->iab_IP_Usage_r16)>(usage);
          ip_cfg->iab_IP_Address_r16 = (NR_IAB_IP_Address_r16_t *)calloc_or_fail(1, sizeof(NR_IAB_IP_Address_r16_t));
          ip_cfg->iab_IP_Address_r16->present = NR_IAB_IP_Address_r16_PR_iPv4_Address_r16;
          init_bit_string(&ip_cfg->iab_IP_Address_r16->choice.iPv4_Address_r16, ip4, 4, 0);
          ip_cfg->iab_donor_DU_BAP_Address_r16 = (BIT_STRING_t *)calloc_or_fail(1, sizeof(BIT_STRING_t));
          init_bit_string(ip_cfg->iab_donor_DU_BAP_Address_r16, donor_bap, 2, 6);
          ASN_SEQUENCE_ADD(&v1610->iab_IP_AddressConfigurationList_r16->iab_IP_AddressToAddModList_r16->list, ip_cfg);
        };
        if (f1c_ip)
          add_ip_entry(1, NR_IAB_IP_Usage_r16_f1_C, f1c_ip);
        if (f1u_ip)
          add_ip_entry(2, NR_IAB_IP_Usage_r16_f1_U, f1u_ip);
      }
    }
    return reconf;
  };

  const uint8_t mt[2] = {0x00, 0x80};      /* 0x002 */
  const uint8_t donor1[2] = {0x00, 0x40};  /* 0x001 */
  const uint8_t donor2[2] = {0x40, 0x40};  /* 0x101 */
  const uint8_t init_f1u[4] = {10, 53, 3, 11};
  const uint8_t mig_f1u[4] = {10, 53, 4, 11};
  const uint8_t mig_f1c_same24[4] = {10, 53, 3, 130};
  const uint8_t init_f1c[4] = {10, 53, 3, 10};

  // Start with F1-U only (had_f1c == false) and migrate F1-U -> prefsrc still updates on host routes
  NR_RRCReconfiguration_t *r1 = make_reconf(nullptr, init_f1u, 0, mt, donor1);
  nr_rrc_iab_process_reconfiguration(rrc_, r1, 0);
  ASN_STRUCT_FREE(asn_DEF_NR_RRCReconfiguration, r1);
  EXPECT_FALSE(rrc_->iab_ctx.has_f1c_ipv4);
  EXPECT_TRUE(rrc_->iab_ctx.has_f1u_ipv4);

  const int cfd = socket(AF_UNIX, SOCK_SEQPACKET, 0);
  ASSERT_GE(cfd, 0);
  struct sockaddr_un addr = {};
  addr.sun_family = AF_UNIX;
  snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", uds_path);
  ASSERT_EQ(connect(cfd, reinterpret_cast<struct sockaddr *>(&addr), sizeof(addr)), 0);

  auto recv_mt = [&](iab_ipc_hdr_t *out_hdr, iab_ipc_mt_ready_t *out_body) {
    uint8_t rx[2048] = {};
    struct pollfd pfd = {cfd, POLLIN, 0};
    if (poll(&pfd, 1, 2000) <= 0)
      return false;
    const ssize_t n = recv(cfd, rx, sizeof(rx), 0);
    if (n != static_cast<ssize_t>(sizeof(iab_ipc_hdr_t) + sizeof(iab_ipc_mt_ready_t)))
      return false;
    memcpy(out_hdr, rx, sizeof(*out_hdr));
    memcpy(out_body, rx + sizeof(*out_hdr), sizeof(*out_body));
    return true;
  };

  iab_ipc_hdr_t hdr = {};
  iab_ipc_mt_ready_t body = {};
  ASSERT_TRUE(recv_mt(&hdr, &body));
  EXPECT_EQ(hdr.msg_type, IAB_IPC_MSG_MT_READY);

  uint32_t ip_3_10 = 0, ip_3_11 = 0, ip_4_11 = 0, ip_3_130 = 0;
  ASSERT_EQ(inet_pton(AF_INET, "10.53.3.10", &ip_3_10), 1);
  ASSERT_EQ(inet_pton(AF_INET, "10.53.3.11", &ip_3_11), 1);
  ASSERT_EQ(inet_pton(AF_INET, "10.53.4.11", &ip_4_11), 1);
  ASSERT_EQ(inet_pton(AF_INET, "10.53.3.130", &ip_3_130), 1);

  NR_RRCReconfiguration_t *r_f1u_mig = make_reconf(nullptr, mig_f1u, 0, mt, donor2);
  nr_rrc_iab_process_reconfiguration(rrc_, r_f1u_mig, 0);
  ASN_STRUCT_FREE(asn_DEF_NR_RRCReconfiguration, r_f1u_mig);
  EXPECT_TRUE(rrc_->iab_ctx.bap_tun.routes[0].has_prefsrc);
  EXPECT_TRUE(rrc_->iab_ctx.bap_tun.routes[0].has_gw);
  EXPECT_EQ(memcmp(rrc_->iab_ctx.bap_tun.routes[0].prefsrc_addr, &ip_4_11, 4), 0);
  ASSERT_TRUE(recv_mt(&hdr, &body));
  EXPECT_EQ(hdr.msg_type, IAB_IPC_MSG_MT_UPDATE);
  EXPECT_EQ(body.f1c_ipv4_be, ip_4_11);
  EXPECT_EQ(body.f1u_ipv4_be, ip_4_11);

  // Configure both f1_C and f1_U on donor1, then release idx=2 (f1_U) via ToReleaseList -> clears F1-U & sends MT_UPDATE
  NR_RRCReconfiguration_t *r_both = make_reconf(init_f1c, init_f1u, 0, mt, donor1);
  nr_rrc_iab_process_reconfiguration(rrc_, r_both, 0);
  ASN_STRUCT_FREE(asn_DEF_NR_RRCReconfiguration, r_both);
  ASSERT_TRUE(recv_mt(&hdr, &body));
  EXPECT_EQ(body.f1c_ipv4_be, ip_3_10);
  EXPECT_EQ(body.f1u_ipv4_be, ip_3_11);

  NR_RRCReconfiguration_t *r_rel = make_reconf(nullptr, nullptr, 2, mt, donor1);
  nr_rrc_iab_process_reconfiguration(rrc_, r_rel, 0);
  ASN_STRUCT_FREE(asn_DEF_NR_RRCReconfiguration, r_rel);
  EXPECT_TRUE(rrc_->iab_ctx.has_f1c_ipv4);
  EXPECT_FALSE(rrc_->iab_ctx.has_f1u_ipv4);
  EXPECT_EQ(rrc_->iab_ctx.f1u_ipv4_be, 0u);
  ASSERT_TRUE(recv_mt(&hdr, &body));
  EXPECT_EQ(hdr.msg_type, IAB_IPC_MSG_MT_UPDATE);
  EXPECT_EQ(body.f1c_ipv4_be, ip_3_10);
  EXPECT_EQ(body.f1u_ipv4_be, ip_3_10);

  // Donor mismatch must clear stale f1u_ipv4_be even when new f1_C stays in the same /24 (e.g. /25 split)
  NR_RRCReconfiguration_t *r_both2 = make_reconf(init_f1c, init_f1u, 0, mt, donor1);
  nr_rrc_iab_process_reconfiguration(rrc_, r_both2, 0);
  ASN_STRUCT_FREE(asn_DEF_NR_RRCReconfiguration, r_both2);
  ASSERT_TRUE(recv_mt(&hdr, &body));
  EXPECT_EQ(rrc_->iab_ctx.f1u_donor_bap_address, 0x001u);

  NR_RRCReconfiguration_t *r_ho_step1 = make_reconf(nullptr, nullptr, 0, mt, donor2);
  nr_rrc_iab_process_reconfiguration(rrc_, r_ho_step1, 0);
  ASN_STRUCT_FREE(asn_DEF_NR_RRCReconfiguration, r_ho_step1);
  ASSERT_TRUE(recv_mt(&hdr, &body));

  NR_RRCReconfiguration_t *r_same24 = make_reconf(mig_f1c_same24, nullptr, 0, mt, donor2);
  nr_rrc_iab_process_reconfiguration(rrc_, r_same24, 0);
  ASN_STRUCT_FREE(asn_DEF_NR_RRCReconfiguration, r_same24);
  EXPECT_FALSE(rrc_->iab_ctx.has_f1u_ipv4);
  EXPECT_EQ(rrc_->iab_ctx.f1u_ipv4_be, 0u);
  ASSERT_TRUE(recv_mt(&hdr, &body));
  EXPECT_EQ(hdr.msg_type, IAB_IPC_MSG_MT_UPDATE);
  EXPECT_EQ(body.f1c_ipv4_be, ip_3_130);
  EXPECT_EQ(body.f1u_ipv4_be, ip_3_130);

  close(cfd);
  nr_rrc_iab_teardown(rrc_);
  rmdir(tmp_dir);
}

TEST_F(DurantaIabM2Test, Phase9OtaTimingDeltaCase7AndGuardSymbolsPreservation)
{
  static_assert(sizeof(iab_ipc_timing_sync_t) == 24, "TIMING_SYNC wire ABI must stay 24 bytes");
  char tmp_dir[] = "/tmp/nr_rrc_p9_timing_XXXXXX";
  ASSERT_NE(mkdtemp(tmp_dir), nullptr);
  char uds_path[108] = {};
  snprintf(uds_path, sizeof(uds_path), "%s/t.sock", tmp_dir);

  nr_rrc_set_iab_mt_mode(0, true, false, false);
  nr_rrc_set_iab_ipc_uds_path(0, uds_path);

  const int cfd = socket(AF_UNIX, SOCK_SEQPACKET, 0);
  ASSERT_GE(cfd, 0);
  struct sockaddr_un addr = {};
  addr.sun_family = AF_UNIX;
  snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", uds_path);
  ASSERT_EQ(connect(cfd, (const struct sockaddr *)&addr, sizeof(addr)), 0);

  auto recv_timing = [&](iab_ipc_timing_sync_t *out_sync) -> bool {
    for (int iter = 0; iter < 10; iter++) {
      struct pollfd pfd = {.fd = cfd, .events = POLLIN, .revents = 0};
      if (poll(&pfd, 1, 2000) <= 0)
        return false;
      uint8_t buf[512] = {};
      const ssize_t n = recv(cfd, buf, sizeof(buf), 0);
      if (n < (ssize_t)sizeof(iab_ipc_hdr_t))
        return false;
      iab_ipc_hdr_t hdr = {};
      memcpy(&hdr, buf, sizeof(hdr));
      if (hdr.msg_type == IAB_IPC_MSG_TIMING_SYNC && n >= (ssize_t)(sizeof(hdr) + sizeof(*out_sync))) {
        memcpy(out_sync, buf + sizeof(hdr), sizeof(*out_sync));
        return true;
      }
    }
    return false;
  };

  /* Register MAC timing callbacks and publish MT_READY via RRCReconfiguration */
  auto *cg = (NR_CellGroupConfig_t *)calloc_or_fail(1, sizeof(NR_CellGroupConfig_t));
  cg->cellGroupId = 0;
  void *cg_buf = nullptr;
  ssize_t cg_len = uper_encode_to_new_buffer(&asn_DEF_NR_CellGroupConfig, nullptr, cg, &cg_buf);
  ASN_STRUCT_FREE(asn_DEF_NR_CellGroupConfig, cg);
  ASSERT_GT(cg_len, 0);

  const uint8_t mt_bap[2] = {0x00, 0x80};
  const uint8_t donor_bap[2] = {0x00, 0x40};
  const uint8_t path_id[2] = {0x00, 0x00};
  const uint8_t ch_id_bytes[2] = {0x00, 0x01};
  auto *reconf = (NR_RRCReconfiguration_t *)calloc_or_fail(1, sizeof(NR_RRCReconfiguration_t));
  reconf->rrc_TransactionIdentifier = 1;
  reconf->criticalExtensions.present = NR_RRCReconfiguration__criticalExtensions_PR_rrcReconfiguration;
  auto *ies = (NR_RRCReconfiguration_IEs_t *)calloc_or_fail(1, sizeof(NR_RRCReconfiguration_IEs_t));
  reconf->criticalExtensions.choice.rrcReconfiguration = ies;
  auto *v1530 = (NR_RRCReconfiguration_v1530_IEs_t *)calloc_or_fail(1, sizeof(NR_RRCReconfiguration_v1530_IEs_t));
  ies->nonCriticalExtension = v1530;
  v1530->masterCellGroup = (OCTET_STRING_t *)calloc_or_fail(1, sizeof(OCTET_STRING_t));
  ASSERT_EQ(OCTET_STRING_fromBuf(v1530->masterCellGroup, (const char *)cg_buf, (int)cg_len), 0);
  free(cg_buf);
  auto *v1540 = (NR_RRCReconfiguration_v1540_IEs_t *)calloc_or_fail(1, sizeof(NR_RRCReconfiguration_v1540_IEs_t));
  v1530->nonCriticalExtension = v1540;
  auto *v1560 = (NR_RRCReconfiguration_v1560_IEs_t *)calloc_or_fail(1, sizeof(NR_RRCReconfiguration_v1560_IEs_t));
  v1540->nonCriticalExtension = v1560;
  auto *v1610 = (NR_RRCReconfiguration_v1610_IEs_t *)calloc_or_fail(1, sizeof(NR_RRCReconfiguration_v1610_IEs_t));
  v1560->nonCriticalExtension = v1610;
  v1610->bap_Config_r16 = (NR_SetupRelease_BAP_Config_r16_t *)calloc_or_fail(1, sizeof(NR_SetupRelease_BAP_Config_r16_t));
  v1610->bap_Config_r16->present = NR_SetupRelease_BAP_Config_r16_PR_setup;
  auto *bap_cfg = (NR_BAP_Config_r16_t *)calloc_or_fail(1, sizeof(NR_BAP_Config_r16_t));
  v1610->bap_Config_r16->choice.setup = bap_cfg;
  bap_cfg->bap_Address_r16 = (BIT_STRING_t *)calloc_or_fail(1, sizeof(BIT_STRING_t));
  init_bit_string(bap_cfg->bap_Address_r16, mt_bap, 2, 6);
  bap_cfg->defaultUL_BAP_RoutingID_r16 = (NR_BAP_RoutingID_r16_t *)calloc_or_fail(1, sizeof(NR_BAP_RoutingID_r16_t));
  init_bit_string(&bap_cfg->defaultUL_BAP_RoutingID_r16->bap_Address_r16, donor_bap, 2, 6);
  init_bit_string(&bap_cfg->defaultUL_BAP_RoutingID_r16->bap_PathId_r16, path_id, 2, 6);
  bap_cfg->defaultUL_BH_RLC_Channel_r16 = (NR_BH_RLC_ChannelID_r16_t *)calloc_or_fail(1, sizeof(NR_BH_RLC_ChannelID_r16_t));
  init_bit_string(bap_cfg->defaultUL_BH_RLC_Channel_r16, ch_id_bytes, 2, 0);
  v1610->iab_IP_AddressConfigurationList_r16 =
      (NR_IAB_IP_AddressConfigurationList_r16_t *)calloc_or_fail(1, sizeof(NR_IAB_IP_AddressConfigurationList_r16_t));
  v1610->iab_IP_AddressConfigurationList_r16->iab_IP_AddressToAddModList_r16 =
      (decltype(v1610->iab_IP_AddressConfigurationList_r16->iab_IP_AddressToAddModList_r16))calloc_or_fail(
          1, sizeof(*v1610->iab_IP_AddressConfigurationList_r16->iab_IP_AddressToAddModList_r16));
  uint8_t ipv4[4] = {10, 60, 0, 9};
  auto *ip_cfg = (NR_IAB_IP_AddressConfiguration_r16_t *)calloc_or_fail(1, sizeof(NR_IAB_IP_AddressConfiguration_r16_t));
  ip_cfg->iab_IP_AddressIndex_r16 = 1;
  ip_cfg->iab_IP_Address_r16 = (NR_IAB_IP_Address_r16_t *)calloc_or_fail(1, sizeof(NR_IAB_IP_Address_r16_t));
  ip_cfg->iab_IP_Address_r16->present = NR_IAB_IP_Address_r16_PR_iPv4_Address_r16;
  init_bit_string(&ip_cfg->iab_IP_Address_r16->choice.iPv4_Address_r16, ipv4, sizeof(ipv4), 0);
  ASN_SEQUENCE_ADD(&v1610->iab_IP_AddressConfigurationList_r16->iab_IP_AddressToAddModList_r16->list, ip_cfg);

  nr_rrc_iab_process_reconfiguration(rrc_, reconf, 0);
  ASN_STRUCT_FREE(asn_DEF_NR_RRCReconfiguration, reconf);

  /* Drain MT_READY to synchronize with server accept() thread before triggering timing callbacks */
  {
    struct pollfd pfd_ready = {.fd = cfd, .events = POLLIN, .revents = 0};
    ASSERT_GT(poll(&pfd_ready, 1, 2000), 0);
    uint8_t rbuf[512] = {};
    ASSERT_GE(recv(cfd, rbuf, sizeof(rbuf), 0), (ssize_t)sizeof(iab_ipc_hdr_t));
  }

  /* FR1: t_delta=2 => (-17664 + 64) * Tc = -8952 ns */
  rrc_->arfcn_ssb = 632628L;
  ASSERT_NE(mac_->iab_timing_delta_cb, nullptr);
  ASSERT_NE(mac_->iab_provided_guard_symbols_cb, nullptr);
  ASSERT_NE(mac_->iab_ta_update_cb, nullptr);
  ASSERT_NE(mac_->iab_case7_ta_offset_cb, nullptr);
  mac_->iab_timing_delta_cb(0, 2, mac_->iab_ce_cb_ctx);
  iab_ipc_timing_sync_t sync = {};
  ASSERT_TRUE(recv_timing(&sync));
  EXPECT_EQ(sync.t_delta_ns, -8952LL);
  EXPECT_EQ(rrc_->iab_ctx.last_t_delta_ns, -8952LL);

  /* TA update callback: ta_ns = 40000 ns => floor(T_TA/2) + T_delta = 20000 - 8952 = 11048 ns */
  mac_->iab_ta_update_cb(0, 40000ULL, 100u, 5u, mac_->iab_timing_cb_ctx);
  ASSERT_TRUE(recv_timing(&sync));
  EXPECT_EQ(sync.ta_ns, 40000ULL);
  EXPECT_EQ(sync.sfn, 100u);
  EXPECT_EQ(sync.slot, 5u);
  EXPECT_EQ(sync.t_delta_ns, -8952LL);
  EXPECT_EQ(nr_rrc_iab_compute_du_tx_delta_ns(&rrc_->iab_ctx), 11048LL);

  /* Provided Guard Symbols MUST preserve active last_t_delta_ns (never zero it) */
  nr_mac_iab_guard_symbols_ce_t gs = {};
  gs.serving_cell_id = 1;
  gs.scs = 1;
  gs.nmb_gs[0] = 2;
  mac_->iab_provided_guard_symbols_cb(0, &gs, mac_->iab_ce_cb_ctx);
  ASSERT_TRUE(recv_timing(&sync));
  EXPECT_EQ(sync.t_delta_ns, -8952LL);
  EXPECT_EQ(sync.ta_ns, 40000ULL);

  /* Case-7 TA offset: raw=560 in FR1 => (-17664 + 32*560)*Tc = 256*Tc = 130 ns */
  mac_->iab_case7_ta_offset_cb(0, 560u, mac_->iab_timing_cb_ctx);
  ASSERT_TRUE(recv_timing(&sync));
  EXPECT_EQ(rrc_->iab_ctx.last_t_offset_2_ns, 130LL);
  EXPECT_EQ(sync.t_delta_ns, -8822LL);
  EXPECT_EQ(nr_rrc_iab_compute_du_tx_delta_ns(&rrc_->iab_ctx), 11178LL);

  /* FR2: t_delta=0 => -70528 * Tc = -35872 ns */
  rrc_->arfcn_ssb = 2054167L;
  mac_->iab_timing_delta_cb(0, 0u, mac_->iab_ce_cb_ctx);
  ASSERT_TRUE(recv_timing(&sync));
  EXPECT_EQ(rrc_->iab_ctx.last_t_delta_ns, -35872LL);

  close(cfd);
  nr_rrc_iab_teardown(rrc_);
  rmdir(tmp_dir);
}

TEST_F(DurantaIabM2Test, Phase9IpsecInstallBeforeMtReadyAndDisabledBypass)
{
  char tmp_dir[] = "/tmp/nr_rrc_p9_ipsec_XXXXXX";
  ASSERT_NE(mkdtemp(tmp_dir), nullptr);
  char uds_path[108] = {};
  snprintf(uds_path, sizeof(uds_path), "%s/s.sock", tmp_dir);

  auto make_ip_reconf = [&](uint8_t last_octet) {
    const uint8_t mt_bap[2] = {0x00, 0x80};
    const uint8_t donor_bap[2] = {0x00, 0x40};
    const uint8_t path_id[2] = {0x00, 0x00};
    const uint8_t ch_id_bytes[2] = {0x00, 0x01};
    auto *reconf = (NR_RRCReconfiguration_t *)calloc_or_fail(1, sizeof(NR_RRCReconfiguration_t));
    reconf->rrc_TransactionIdentifier = 1;
    reconf->criticalExtensions.present = NR_RRCReconfiguration__criticalExtensions_PR_rrcReconfiguration;
    auto *ies = (NR_RRCReconfiguration_IEs_t *)calloc_or_fail(1, sizeof(NR_RRCReconfiguration_IEs_t));
    reconf->criticalExtensions.choice.rrcReconfiguration = ies;
    auto *v1530 = (NR_RRCReconfiguration_v1530_IEs_t *)calloc_or_fail(1, sizeof(NR_RRCReconfiguration_v1530_IEs_t));
    ies->nonCriticalExtension = v1530;
    auto *v1540 = (NR_RRCReconfiguration_v1540_IEs_t *)calloc_or_fail(1, sizeof(NR_RRCReconfiguration_v1540_IEs_t));
    v1530->nonCriticalExtension = v1540;
    auto *v1560 = (NR_RRCReconfiguration_v1560_IEs_t *)calloc_or_fail(1, sizeof(NR_RRCReconfiguration_v1560_IEs_t));
    v1540->nonCriticalExtension = v1560;
    auto *v1610 = (NR_RRCReconfiguration_v1610_IEs_t *)calloc_or_fail(1, sizeof(NR_RRCReconfiguration_v1610_IEs_t));
    v1560->nonCriticalExtension = v1610;

    v1610->bap_Config_r16 = (NR_SetupRelease_BAP_Config_r16_t *)calloc_or_fail(1, sizeof(NR_SetupRelease_BAP_Config_r16_t));
    v1610->bap_Config_r16->present = NR_SetupRelease_BAP_Config_r16_PR_setup;
    auto *bap_cfg = (NR_BAP_Config_r16_t *)calloc_or_fail(1, sizeof(NR_BAP_Config_r16_t));
    v1610->bap_Config_r16->choice.setup = bap_cfg;
    bap_cfg->bap_Address_r16 = (BIT_STRING_t *)calloc_or_fail(1, sizeof(BIT_STRING_t));
    init_bit_string(bap_cfg->bap_Address_r16, mt_bap, 2, 6);
    bap_cfg->defaultUL_BAP_RoutingID_r16 = (NR_BAP_RoutingID_r16_t *)calloc_or_fail(1, sizeof(NR_BAP_RoutingID_r16_t));
    init_bit_string(&bap_cfg->defaultUL_BAP_RoutingID_r16->bap_Address_r16, donor_bap, 2, 6);
    init_bit_string(&bap_cfg->defaultUL_BAP_RoutingID_r16->bap_PathId_r16, path_id, 2, 6);
    bap_cfg->defaultUL_BH_RLC_Channel_r16 = (NR_BH_RLC_ChannelID_r16_t *)calloc_or_fail(1, sizeof(NR_BH_RLC_ChannelID_r16_t));
    init_bit_string(bap_cfg->defaultUL_BH_RLC_Channel_r16, ch_id_bytes, 2, 0);

    v1610->iab_IP_AddressConfigurationList_r16 =
        (NR_IAB_IP_AddressConfigurationList_r16_t *)calloc_or_fail(1, sizeof(NR_IAB_IP_AddressConfigurationList_r16_t));
    v1610->iab_IP_AddressConfigurationList_r16->iab_IP_AddressToAddModList_r16 =
        (decltype(v1610->iab_IP_AddressConfigurationList_r16->iab_IP_AddressToAddModList_r16))calloc_or_fail(
            1, sizeof(*v1610->iab_IP_AddressConfigurationList_r16->iab_IP_AddressToAddModList_r16));
    uint8_t ipv4[4] = {10, 60, 0, last_octet};
    auto *ip_cfg = (NR_IAB_IP_AddressConfiguration_r16_t *)calloc_or_fail(1, sizeof(NR_IAB_IP_AddressConfiguration_r16_t));
    ip_cfg->iab_IP_AddressIndex_r16 = 1;
    ip_cfg->iab_IP_Address_r16 = (NR_IAB_IP_Address_r16_t *)calloc_or_fail(1, sizeof(NR_IAB_IP_Address_r16_t));
    ip_cfg->iab_IP_Address_r16->present = NR_IAB_IP_Address_r16_PR_iPv4_Address_r16;
    init_bit_string(&ip_cfg->iab_IP_Address_r16->choice.iPv4_Address_r16, ipv4, sizeof(ipv4), 0);
    ASN_SEQUENCE_ADD(&v1610->iab_IP_AddressConfigurationList_r16->iab_IP_AddressToAddModList_r16->list, ip_cfg);
    return reconf;
  };

  /* 1) Default ipsec_enabled=0 must NOT install IPsec SAs/SPDs */
  nr_bap_ipsec_config_t cfg_off = {};
  cfg_off.enabled = false;
  cfg_off.dry_run_no_netlink = true;
  nr_rrc_set_iab_ipsec_config(0, &cfg_off);
  nr_rrc_set_iab_mt_mode(0, true, false, false);
  nr_rrc_set_iab_ipc_uds_path(0, uds_path);

  NR_RRCReconfiguration_t *r0 = make_ip_reconf(10);
  nr_rrc_iab_process_reconfiguration(rrc_, r0, 0);
  ASN_STRUCT_FREE(asn_DEF_NR_RRCReconfiguration, r0);
  EXPECT_TRUE(rrc_->iab_ctx.ipc_mt_ready_published);
  EXPECT_FALSE(rrc_->iab_ctx.ipsec_state.installed);
  nr_rrc_iab_teardown(rrc_);

  /* 2) Enabled IPsec (dry_run_no_netlink) installs 4 SAs/SPDs BEFORE MT_READY and flushes on teardown */
  nr_bap_ipsec_config_t cfg_on = {};
  cfg_on.enabled = true;
  cfg_on.dry_run_no_netlink = true;
  snprintf(cfg_on.backend, sizeof(cfg_on.backend), "xfrm");
  memset(cfg_on.psk_hex, 'a', 64);
  cfg_on.psk_hex[64] = '\0';
  snprintf(cfg_on.cu_cp_addr, sizeof(cfg_on.cu_cp_addr), "10.53.1.10");
  snprintf(cfg_on.cu_up_addr, sizeof(cfg_on.cu_up_addr), "10.53.2.11");
  cfg_on.spi_base = NR_BAP_IPSEC_DEFAULT_SPI_BASE;
  nr_rrc_set_iab_ipsec_config(0, &cfg_on);
  nr_rrc_set_iab_mt_mode(0, true, false, false);
  nr_rrc_set_iab_ipc_uds_path(0, uds_path);

  const int cfd = socket(AF_UNIX, SOCK_SEQPACKET, 0);
  ASSERT_GE(cfd, 0);
  struct sockaddr_un addr = {};
  addr.sun_family = AF_UNIX;
  snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", uds_path);
  ASSERT_EQ(connect(cfd, (const struct sockaddr *)&addr, sizeof(addr)), 0);

  NR_RRCReconfiguration_t *r1 = make_ip_reconf(11);
  nr_rrc_iab_process_reconfiguration(rrc_, r1, 0);
  ASN_STRUCT_FREE(asn_DEF_NR_RRCReconfiguration, r1);
  EXPECT_TRUE(rrc_->iab_ctx.ipsec_state.installed);
  EXPECT_EQ(rrc_->iab_ctx.ipsec_state.num_installed, 4u);
  EXPECT_TRUE(rrc_->iab_ctx.ipc_mt_ready_published);

  struct pollfd pfd = {.fd = cfd, .events = POLLIN, .revents = 0};
  ASSERT_GT(poll(&pfd, 1, 2000), 0);
  uint8_t buf[512] = {};
  const ssize_t n = recv(cfd, buf, sizeof(buf), 0);
  ASSERT_GE(n, (ssize_t)(sizeof(iab_ipc_hdr_t) + sizeof(iab_ipc_mt_ready_t)));
  iab_ipc_hdr_t hdr = {};
  memcpy(&hdr, buf, sizeof(hdr));
  EXPECT_EQ(hdr.msg_type, IAB_IPC_MSG_MT_READY);

  close(cfd);
  nr_rrc_iab_teardown(rrc_);
  EXPECT_FALSE(rrc_->iab_ctx.ipsec_state.installed);
  EXPECT_EQ(rrc_->iab_ctx.ipsec_state.num_installed, 0u);
  rmdir(tmp_dir);
}

TEST_F(DurantaIabM2Test, Phase9DuReadyReplaysCachedTimingSync)
{
  char tmp_dir[] = "/tmp/nr_rrc_p9_dureplay_XXXXXX";
  ASSERT_NE(mkdtemp(tmp_dir), nullptr);
  char uds_path[108] = {};
  snprintf(uds_path, sizeof(uds_path), "%s/dr.sock", tmp_dir);

  nr_rrc_set_iab_mt_mode(0, true, false, false);
  nr_rrc_set_iab_ipc_uds_path(0, uds_path);

  /* Cache TA + timing_delta BEFORE DU_READY and before any client connects */
  rrc_->arfcn_ssb = 632628L;
  ASSERT_NE(mac_->iab_ta_update_cb, nullptr);
  mac_->iab_ta_update_cb(0, 13021ULL, 42u, 3u, mac_->iab_timing_cb_ctx);

  auto *cg = (NR_CellGroupConfig_t *)calloc_or_fail(1, sizeof(NR_CellGroupConfig_t));
  cg->cellGroupId = 0;
  void *cg_buf = nullptr;
  ssize_t cg_len = uper_encode_to_new_buffer(&asn_DEF_NR_CellGroupConfig, nullptr, cg, &cg_buf);
  ASN_STRUCT_FREE(asn_DEF_NR_CellGroupConfig, cg);
  ASSERT_GT(cg_len, 0);

  const uint8_t mt_bap[2] = {0x00, 0x80};
  const uint8_t donor_bap[2] = {0x00, 0x40};
  const uint8_t path_id[2] = {0x00, 0x00};
  const uint8_t ch_id_bytes[2] = {0x00, 0x01};
  auto *reconf = (NR_RRCReconfiguration_t *)calloc_or_fail(1, sizeof(NR_RRCReconfiguration_t));
  reconf->rrc_TransactionIdentifier = 1;
  reconf->criticalExtensions.present = NR_RRCReconfiguration__criticalExtensions_PR_rrcReconfiguration;
  auto *ies = (NR_RRCReconfiguration_IEs_t *)calloc_or_fail(1, sizeof(NR_RRCReconfiguration_IEs_t));
  reconf->criticalExtensions.choice.rrcReconfiguration = ies;
  auto *v1530 = (NR_RRCReconfiguration_v1530_IEs_t *)calloc_or_fail(1, sizeof(NR_RRCReconfiguration_v1530_IEs_t));
  ies->nonCriticalExtension = v1530;
  v1530->masterCellGroup = (OCTET_STRING_t *)calloc_or_fail(1, sizeof(OCTET_STRING_t));
  ASSERT_EQ(OCTET_STRING_fromBuf(v1530->masterCellGroup, (const char *)cg_buf, (int)cg_len), 0);
  free(cg_buf);
  auto *v1540 = (NR_RRCReconfiguration_v1540_IEs_t *)calloc_or_fail(1, sizeof(NR_RRCReconfiguration_v1540_IEs_t));
  v1530->nonCriticalExtension = v1540;
  auto *v1560 = (NR_RRCReconfiguration_v1560_IEs_t *)calloc_or_fail(1, sizeof(NR_RRCReconfiguration_v1560_IEs_t));
  v1540->nonCriticalExtension = v1560;
  auto *v1610 = (NR_RRCReconfiguration_v1610_IEs_t *)calloc_or_fail(1, sizeof(NR_RRCReconfiguration_v1610_IEs_t));
  v1560->nonCriticalExtension = v1610;
  v1610->bap_Config_r16 = (NR_SetupRelease_BAP_Config_r16_t *)calloc_or_fail(1, sizeof(NR_SetupRelease_BAP_Config_r16_t));
  v1610->bap_Config_r16->present = NR_SetupRelease_BAP_Config_r16_PR_setup;
  auto *bap_cfg = (NR_BAP_Config_r16_t *)calloc_or_fail(1, sizeof(NR_BAP_Config_r16_t));
  v1610->bap_Config_r16->choice.setup = bap_cfg;
  bap_cfg->bap_Address_r16 = (BIT_STRING_t *)calloc_or_fail(1, sizeof(BIT_STRING_t));
  init_bit_string(bap_cfg->bap_Address_r16, mt_bap, 2, 6);
  bap_cfg->defaultUL_BAP_RoutingID_r16 = (NR_BAP_RoutingID_r16_t *)calloc_or_fail(1, sizeof(NR_BAP_RoutingID_r16_t));
  init_bit_string(&bap_cfg->defaultUL_BAP_RoutingID_r16->bap_Address_r16, donor_bap, 2, 6);
  init_bit_string(&bap_cfg->defaultUL_BAP_RoutingID_r16->bap_PathId_r16, path_id, 2, 6);
  bap_cfg->defaultUL_BH_RLC_Channel_r16 = (NR_BH_RLC_ChannelID_r16_t *)calloc_or_fail(1, sizeof(NR_BH_RLC_ChannelID_r16_t));
  init_bit_string(bap_cfg->defaultUL_BH_RLC_Channel_r16, ch_id_bytes, 2, 0);
  v1610->iab_IP_AddressConfigurationList_r16 =
      (NR_IAB_IP_AddressConfigurationList_r16_t *)calloc_or_fail(1, sizeof(NR_IAB_IP_AddressConfigurationList_r16_t));
  v1610->iab_IP_AddressConfigurationList_r16->iab_IP_AddressToAddModList_r16 =
      (decltype(v1610->iab_IP_AddressConfigurationList_r16->iab_IP_AddressToAddModList_r16))calloc_or_fail(
          1, sizeof(*v1610->iab_IP_AddressConfigurationList_r16->iab_IP_AddressToAddModList_r16));
  uint8_t ipv4[4] = {10, 60, 0, 12};
  auto *ip_cfg = (NR_IAB_IP_AddressConfiguration_r16_t *)calloc_or_fail(1, sizeof(NR_IAB_IP_AddressConfiguration_r16_t));
  ip_cfg->iab_IP_AddressIndex_r16 = 1;
  ip_cfg->iab_IP_Address_r16 = (NR_IAB_IP_Address_r16_t *)calloc_or_fail(1, sizeof(NR_IAB_IP_Address_r16_t));
  ip_cfg->iab_IP_Address_r16->present = NR_IAB_IP_Address_r16_PR_iPv4_Address_r16;
  init_bit_string(&ip_cfg->iab_IP_Address_r16->choice.iPv4_Address_r16, ipv4, sizeof(ipv4), 0);
  ASN_SEQUENCE_ADD(&v1610->iab_IP_AddressConfigurationList_r16->iab_IP_AddressToAddModList_r16->list, ip_cfg);
  nr_rrc_iab_process_reconfiguration(rrc_, reconf, 0);
  ASN_STRUCT_FREE(asn_DEF_NR_RRCReconfiguration, reconf);

  mac_->iab_timing_delta_cb(0, 2, mac_->iab_ce_cb_ctx);

  const int cfd = socket(AF_UNIX, SOCK_SEQPACKET, 0);
  ASSERT_GE(cfd, 0);
  struct sockaddr_un addr = {};
  addr.sun_family = AF_UNIX;
  snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", uds_path);
  ASSERT_EQ(connect(cfd, (const struct sockaddr *)&addr, sizeof(addr)), 0);

  /* Drain MT_READY */
  {
    struct pollfd pfd = {.fd = cfd, .events = POLLIN, .revents = 0};
    ASSERT_GT(poll(&pfd, 1, 2000), 0);
    uint8_t rbuf[512] = {};
    ASSERT_GE(recv(cfd, rbuf, sizeof(rbuf), 0), (ssize_t)sizeof(iab_ipc_hdr_t));
  }

  /* Send DU_READY -> MT MUST replay cached ta_ns & t_delta_ns */
  struct {
    iab_ipc_hdr_t hdr;
    iab_ipc_du_ready_t body;
  } __attribute__((packed)) du_ready = {};
  du_ready.hdr.magic = IAB_IPC_MAGIC;
  du_ready.hdr.version = IAB_IPC_VERSION;
  du_ready.hdr.msg_type = IAB_IPC_MSG_DU_READY;
  du_ready.hdr.seq = 1;
  du_ready.hdr.payload_len = sizeof(du_ready.body);
  du_ready.body.gnb_du_id = 1;
  du_ready.body.du_bap_address = 0x002u;
  du_ready.body.status = 0;
  ASSERT_EQ(send(cfd, &du_ready, sizeof(du_ready), 0), (ssize_t)sizeof(du_ready));

  bool got_replay = false;
  for (int iter = 0; iter < 5 && !got_replay; ++iter) {
    struct pollfd pfd = {.fd = cfd, .events = POLLIN, .revents = 0};
    if (poll(&pfd, 1, 2000) <= 0)
      break;
    uint8_t buf[512] = {};
    const ssize_t n = recv(cfd, buf, sizeof(buf), 0);
    if (n >= (ssize_t)(sizeof(iab_ipc_hdr_t) + sizeof(iab_ipc_timing_sync_t))) {
      iab_ipc_hdr_t hdr = {};
      memcpy(&hdr, buf, sizeof(hdr));
      if (hdr.msg_type == IAB_IPC_MSG_TIMING_SYNC) {
        iab_ipc_timing_sync_t sync = {};
        memcpy(&sync, buf + sizeof(hdr), sizeof(sync));
        EXPECT_EQ(sync.ta_ns, 13021ULL);
        EXPECT_EQ(sync.t_delta_ns, -8952LL);
        EXPECT_EQ(sync.sfn, 42u);
        EXPECT_EQ(sync.slot, 3u);
        got_replay = true;
      }
    }
  }
  EXPECT_TRUE(got_replay);

  close(cfd);
  nr_rrc_iab_teardown(rrc_);
  rmdir(tmp_dir);
}

TEST_F(DurantaIabM2Test, Phase9IpsecFlushedOnIpReleaseAndBapRelease)
{
  char tmp_dir[] = "/tmp/nr_rrc_p9_iprel_XXXXXX";
  ASSERT_NE(mkdtemp(tmp_dir), nullptr);
  char uds_path[108] = {};
  snprintf(uds_path, sizeof(uds_path), "%s/rel.sock", tmp_dir);

  nr_bap_ipsec_config_t cfg_on = {};
  cfg_on.enabled = true;
  cfg_on.dry_run_no_netlink = true;
  snprintf(cfg_on.backend, sizeof(cfg_on.backend), "xfrm");
  memset(cfg_on.psk_hex, 'b', 64);
  cfg_on.psk_hex[64] = '\0';
  snprintf(cfg_on.cu_cp_addr, sizeof(cfg_on.cu_cp_addr), "10.53.1.10");
  snprintf(cfg_on.cu_up_addr, sizeof(cfg_on.cu_up_addr), "10.53.2.11");
  cfg_on.spi_base = NR_BAP_IPSEC_DEFAULT_SPI_BASE;
  nr_rrc_set_iab_ipsec_config(0, &cfg_on);
  nr_rrc_set_iab_mt_mode(0, true, false, false);
  nr_rrc_set_iab_ipc_uds_path(0, uds_path);

  auto make_reconf_ip = [&](bool add_ip, long release_idx, bool release_bap) {
    const uint8_t mt_bap[2] = {0x00, 0x80};
    const uint8_t donor_bap[2] = {0x00, 0x40};
    const uint8_t path_id[2] = {0x00, 0x00};
    const uint8_t ch_id_bytes[2] = {0x00, 0x01};
    auto *reconf = (NR_RRCReconfiguration_t *)calloc_or_fail(1, sizeof(NR_RRCReconfiguration_t));
    reconf->rrc_TransactionIdentifier = 1;
    reconf->criticalExtensions.present = NR_RRCReconfiguration__criticalExtensions_PR_rrcReconfiguration;
    auto *ies = (NR_RRCReconfiguration_IEs_t *)calloc_or_fail(1, sizeof(NR_RRCReconfiguration_IEs_t));
    reconf->criticalExtensions.choice.rrcReconfiguration = ies;
    auto *v1530 = (NR_RRCReconfiguration_v1530_IEs_t *)calloc_or_fail(1, sizeof(NR_RRCReconfiguration_v1530_IEs_t));
    ies->nonCriticalExtension = v1530;
    auto *v1540 = (NR_RRCReconfiguration_v1540_IEs_t *)calloc_or_fail(1, sizeof(NR_RRCReconfiguration_v1540_IEs_t));
    v1530->nonCriticalExtension = v1540;
    auto *v1560 = (NR_RRCReconfiguration_v1560_IEs_t *)calloc_or_fail(1, sizeof(NR_RRCReconfiguration_v1560_IEs_t));
    v1540->nonCriticalExtension = v1560;
    auto *v1610 = (NR_RRCReconfiguration_v1610_IEs_t *)calloc_or_fail(1, sizeof(NR_RRCReconfiguration_v1610_IEs_t));
    v1560->nonCriticalExtension = v1610;

    v1610->bap_Config_r16 = (NR_SetupRelease_BAP_Config_r16_t *)calloc_or_fail(1, sizeof(NR_SetupRelease_BAP_Config_r16_t));
    if (release_bap) {
      v1610->bap_Config_r16->present = NR_SetupRelease_BAP_Config_r16_PR_release;
      return reconf;
    }
    v1610->bap_Config_r16->present = NR_SetupRelease_BAP_Config_r16_PR_setup;
    auto *bap_cfg = (NR_BAP_Config_r16_t *)calloc_or_fail(1, sizeof(NR_BAP_Config_r16_t));
    v1610->bap_Config_r16->choice.setup = bap_cfg;
    bap_cfg->bap_Address_r16 = (BIT_STRING_t *)calloc_or_fail(1, sizeof(BIT_STRING_t));
    init_bit_string(bap_cfg->bap_Address_r16, mt_bap, 2, 6);
    bap_cfg->defaultUL_BAP_RoutingID_r16 = (NR_BAP_RoutingID_r16_t *)calloc_or_fail(1, sizeof(NR_BAP_RoutingID_r16_t));
    init_bit_string(&bap_cfg->defaultUL_BAP_RoutingID_r16->bap_Address_r16, donor_bap, 2, 6);
    init_bit_string(&bap_cfg->defaultUL_BAP_RoutingID_r16->bap_PathId_r16, path_id, 2, 6);
    bap_cfg->defaultUL_BH_RLC_Channel_r16 = (NR_BH_RLC_ChannelID_r16_t *)calloc_or_fail(1, sizeof(NR_BH_RLC_ChannelID_r16_t));
    init_bit_string(bap_cfg->defaultUL_BH_RLC_Channel_r16, ch_id_bytes, 2, 0);

    if (add_ip || release_idx > 0) {
      v1610->iab_IP_AddressConfigurationList_r16 =
          (NR_IAB_IP_AddressConfigurationList_r16_t *)calloc_or_fail(1, sizeof(NR_IAB_IP_AddressConfigurationList_r16_t));
      if (release_idx > 0) {
        v1610->iab_IP_AddressConfigurationList_r16->iab_IP_AddressToReleaseList_r16 =
            (decltype(v1610->iab_IP_AddressConfigurationList_r16->iab_IP_AddressToReleaseList_r16))calloc_or_fail(
                1, sizeof(*v1610->iab_IP_AddressConfigurationList_r16->iab_IP_AddressToReleaseList_r16));
        auto *rel_item = (NR_IAB_IP_AddressIndex_r16_t *)calloc_or_fail(1, sizeof(NR_IAB_IP_AddressIndex_r16_t));
        *rel_item = release_idx;
        ASN_SEQUENCE_ADD(&v1610->iab_IP_AddressConfigurationList_r16->iab_IP_AddressToReleaseList_r16->list, rel_item);
      }
      if (add_ip) {
        v1610->iab_IP_AddressConfigurationList_r16->iab_IP_AddressToAddModList_r16 =
            (decltype(v1610->iab_IP_AddressConfigurationList_r16->iab_IP_AddressToAddModList_r16))calloc_or_fail(
                1, sizeof(*v1610->iab_IP_AddressConfigurationList_r16->iab_IP_AddressToAddModList_r16));
        uint8_t ipv4[4] = {10, 60, 0, 20};
        auto *ip_cfg = (NR_IAB_IP_AddressConfiguration_r16_t *)calloc_or_fail(1, sizeof(NR_IAB_IP_AddressConfiguration_r16_t));
        ip_cfg->iab_IP_AddressIndex_r16 = 1;
        ip_cfg->iab_IP_Address_r16 = (NR_IAB_IP_Address_r16_t *)calloc_or_fail(1, sizeof(NR_IAB_IP_Address_r16_t));
        ip_cfg->iab_IP_Address_r16->present = NR_IAB_IP_Address_r16_PR_iPv4_Address_r16;
        init_bit_string(&ip_cfg->iab_IP_Address_r16->choice.iPv4_Address_r16, ipv4, sizeof(ipv4), 0);
        ASN_SEQUENCE_ADD(&v1610->iab_IP_AddressConfigurationList_r16->iab_IP_AddressToAddModList_r16->list, ip_cfg);
      }
    }
    return reconf;
  };

  NR_RRCReconfiguration_t *r_add = make_reconf_ip(true, 0, false);
  nr_rrc_iab_process_reconfiguration(rrc_, r_add, 0);
  ASN_STRUCT_FREE(asn_DEF_NR_RRCReconfiguration, r_add);
  EXPECT_TRUE(rrc_->iab_ctx.ipsec_state.installed);

  /* Releasing all IPv4 addresses must immediately flush IPsec SAs/SPDs */
  NR_RRCReconfiguration_t *r_rel_ip = make_reconf_ip(false, 1, false);
  nr_rrc_iab_process_reconfiguration(rrc_, r_rel_ip, 0);
  ASN_STRUCT_FREE(asn_DEF_NR_RRCReconfiguration, r_rel_ip);
  EXPECT_FALSE(rrc_->iab_ctx.ipsec_state.installed);

  /* Re-install, then verify BAP-Config-r16 release flushes IPsec */
  NR_RRCReconfiguration_t *r_readd = make_reconf_ip(true, 0, false);
  nr_rrc_iab_process_reconfiguration(rrc_, r_readd, 0);
  ASN_STRUCT_FREE(asn_DEF_NR_RRCReconfiguration, r_readd);
  EXPECT_TRUE(rrc_->iab_ctx.ipsec_state.installed);

  NR_RRCReconfiguration_t *r_rel_bap = make_reconf_ip(false, 0, true);
  nr_rrc_iab_process_reconfiguration(rrc_, r_rel_bap, 0);
  ASN_STRUCT_FREE(asn_DEF_NR_RRCReconfiguration, r_rel_bap);
  EXPECT_FALSE(rrc_->iab_ctx.ipsec_state.installed);

  nr_rrc_iab_teardown(rrc_);
  rmdir(tmp_dir);
}

TEST_F(DurantaIabM2Test, Phase9UpstreamBhRlfRecoveryWithinGuardAndTimeoutFallback)
{
  char tmp_dir[] = "/tmp/nr_rrc_p9_rlfrec_XXXXXX";
  ASSERT_NE(mkdtemp(tmp_dir), nullptr);
  char uds_path[108] = {};
  snprintf(uds_path, sizeof(uds_path), "%s/rlf.sock", tmp_dir);

  nr_rrc_set_iab_mt_mode(0, true, false, false);
  nr_rrc_set_iab_ipc_uds_path(0, uds_path);
  rrc_->nrRrcState = RRC_STATE_CONNECTED_NR;
  rrc_->as_security_activated = true;
  rrc_->Srb[1] = RB_ESTABLISHED;
  rrc_->Srb[2] = RB_ESTABLISHED;

  const uint8_t mt_bap[2] = {0x00, 0xc0};    /* 0x003 */
  const uint8_t donor_bap[2] = {0x00, 0x40}; /* 0x001 */
  const uint8_t path_id[2] = {0x00, 0x00};
  const uint8_t ch_id_bytes[2] = {0x00, 0x01};
  auto *reconf = (NR_RRCReconfiguration_t *)calloc_or_fail(1, sizeof(NR_RRCReconfiguration_t));
  reconf->rrc_TransactionIdentifier = 1;
  reconf->criticalExtensions.present = NR_RRCReconfiguration__criticalExtensions_PR_rrcReconfiguration;
  auto *ies = (NR_RRCReconfiguration_IEs_t *)calloc_or_fail(1, sizeof(NR_RRCReconfiguration_IEs_t));
  reconf->criticalExtensions.choice.rrcReconfiguration = ies;
  auto *v1530 = (NR_RRCReconfiguration_v1530_IEs_t *)calloc_or_fail(1, sizeof(NR_RRCReconfiguration_v1530_IEs_t));
  ies->nonCriticalExtension = v1530;
  auto *v1540 = (NR_RRCReconfiguration_v1540_IEs_t *)calloc_or_fail(1, sizeof(NR_RRCReconfiguration_v1540_IEs_t));
  v1530->nonCriticalExtension = v1540;
  auto *v1560 = (NR_RRCReconfiguration_v1560_IEs_t *)calloc_or_fail(1, sizeof(NR_RRCReconfiguration_v1560_IEs_t));
  v1540->nonCriticalExtension = v1560;
  auto *v1610 = (NR_RRCReconfiguration_v1610_IEs_t *)calloc_or_fail(1, sizeof(NR_RRCReconfiguration_v1610_IEs_t));
  v1560->nonCriticalExtension = v1610;
  v1610->bap_Config_r16 = (NR_SetupRelease_BAP_Config_r16_t *)calloc_or_fail(1, sizeof(NR_SetupRelease_BAP_Config_r16_t));
  v1610->bap_Config_r16->present = NR_SetupRelease_BAP_Config_r16_PR_setup;
  auto *bap_cfg = (NR_BAP_Config_r16_t *)calloc_or_fail(1, sizeof(NR_BAP_Config_r16_t));
  v1610->bap_Config_r16->choice.setup = bap_cfg;
  bap_cfg->bap_Address_r16 = (BIT_STRING_t *)calloc_or_fail(1, sizeof(BIT_STRING_t));
  init_bit_string(bap_cfg->bap_Address_r16, mt_bap, 2, 6);
  bap_cfg->defaultUL_BAP_RoutingID_r16 = (NR_BAP_RoutingID_r16_t *)calloc_or_fail(1, sizeof(NR_BAP_RoutingID_r16_t));
  init_bit_string(&bap_cfg->defaultUL_BAP_RoutingID_r16->bap_Address_r16, donor_bap, 2, 6);
  init_bit_string(&bap_cfg->defaultUL_BAP_RoutingID_r16->bap_PathId_r16, path_id, 2, 6);
  bap_cfg->defaultUL_BH_RLC_Channel_r16 = (NR_BH_RLC_ChannelID_r16_t *)calloc_or_fail(1, sizeof(NR_BH_RLC_ChannelID_r16_t));
  init_bit_string(bap_cfg->defaultUL_BH_RLC_Channel_r16, ch_id_bytes, 2, 0);
  v1610->iab_IP_AddressConfigurationList_r16 =
      (NR_IAB_IP_AddressConfigurationList_r16_t *)calloc_or_fail(1, sizeof(NR_IAB_IP_AddressConfigurationList_r16_t));
  v1610->iab_IP_AddressConfigurationList_r16->iab_IP_AddressToAddModList_r16 =
      (decltype(v1610->iab_IP_AddressConfigurationList_r16->iab_IP_AddressToAddModList_r16))calloc_or_fail(
          1, sizeof(*v1610->iab_IP_AddressConfigurationList_r16->iab_IP_AddressToAddModList_r16));
  uint8_t ipv4[4] = {10, 60, 0, 30};
  auto *ip_cfg = (NR_IAB_IP_AddressConfiguration_r16_t *)calloc_or_fail(1, sizeof(NR_IAB_IP_AddressConfiguration_r16_t));
  ip_cfg->iab_IP_AddressIndex_r16 = 1;
  ip_cfg->iab_IP_Address_r16 = (NR_IAB_IP_Address_r16_t *)calloc_or_fail(1, sizeof(NR_IAB_IP_Address_r16_t));
  ip_cfg->iab_IP_Address_r16->present = NR_IAB_IP_Address_r16_PR_iPv4_Address_r16;
  init_bit_string(&ip_cfg->iab_IP_Address_r16->choice.iPv4_Address_r16, ipv4, sizeof(ipv4), 0);
  ASN_SEQUENCE_ADD(&v1610->iab_IP_AddressConfigurationList_r16->iab_IP_AddressToAddModList_r16->list, ip_cfg);
  nr_rrc_iab_process_reconfiguration(rrc_, reconf, 0);
  ASN_STRUCT_FREE(asn_DEF_NR_RRCReconfiguration, reconf);

  const int cfd = socket(AF_UNIX, SOCK_SEQPACKET, 0);
  ASSERT_GE(cfd, 0);
  struct sockaddr_un addr = {};
  addr.sun_family = AF_UNIX;
  snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", uds_path);
  ASSERT_EQ(connect(cfd, (const struct sockaddr *)&addr, sizeof(addr)), 0);

  auto recv_rlf = [&](iab_ipc_bh_rlf_event_t *out_evt) -> bool {
    for (int iter = 0; iter < 5; ++iter) {
      struct pollfd pfd = {.fd = cfd, .events = POLLIN, .revents = 0};
      if (poll(&pfd, 1, 2000) <= 0)
        return false;
      uint8_t buf[512] = {};
      const ssize_t n = recv(cfd, buf, sizeof(buf), 0);
      if (n < (ssize_t)sizeof(iab_ipc_hdr_t))
        return false;
      iab_ipc_hdr_t hdr = {};
      memcpy(&hdr, buf, sizeof(hdr));
      if (hdr.msg_type == IAB_IPC_MSG_BH_RLF_EVENT && n >= (ssize_t)(sizeof(hdr) + sizeof(*out_evt))) {
        memcpy(out_evt, buf + sizeof(hdr), sizeof(*out_evt));
        return true;
      }
    }
    return false;
  };

  /* Drain MT_READY */
  {
    struct pollfd pfd = {.fd = cfd, .events = POLLIN, .revents = 0};
    ASSERT_GT(poll(&pfd, 1, 2000), 0);
    uint8_t rbuf[512] = {};
    ASSERT_GE(recv(cfd, rbuf, sizeof(rbuf), 0), (ssize_t)sizeof(iab_ipc_hdr_t));
  }

  /* 1) Upstream BH_RLF_INDICATION keeps parent radio link intact (no immediate T311) */
  const uint8_t rlf_ind = (uint8_t)(NR_BAP_CTRL_BH_RLF_INDICATION << 3);
  ASSERT_EQ(nr_bap_entity_handle_rx_pdu(&rrc_->iab_ctx.bap_entity, 0x001u, 1u, &rlf_ind, 1u), 0);
  iab_ipc_bh_rlf_event_t evt = {};
  ASSERT_TRUE(recv_rlf(&evt));
  EXPECT_EQ(evt.state, IAB_IPC_BH_RLF_DETECTED);
  EXPECT_FALSE(nr_timer_is_active(&rrc_->timers_and_constants.T311));

  /* Advance 1000ms (< 4500ms guard), still no RRCReestablishment; then BH_RLF_RECOVERY_INDICATION arrives */
  nr_bap_entity_on_timer_tick_ms(&rrc_->iab_ctx.bap_entity, 1000ULL);
  EXPECT_FALSE(nr_timer_is_active(&rrc_->timers_and_constants.T311));

  const uint8_t rlf_rec = (uint8_t)(NR_BAP_CTRL_BH_RLF_RECOVERY_INDICATION << 3);
  ASSERT_EQ(nr_bap_entity_handle_rx_pdu(&rrc_->iab_ctx.bap_entity, 0x001u, 1u, &rlf_rec, 1u), 0);
  ASSERT_TRUE(recv_rlf(&evt));
  EXPECT_EQ(evt.state, IAB_IPC_BH_RLF_NORMAL);
  EXPECT_FALSE(nr_timer_is_active(&rrc_->timers_and_constants.T311));

  /* 2) If recovery never arrives within 4500ms guard, timeout triggers RRCReestablishment */
  ASSERT_EQ(nr_bap_entity_handle_rx_pdu(&rrc_->iab_ctx.bap_entity, 0x001u, 1u, &rlf_ind, 1u), 0);
  ASSERT_TRUE(recv_rlf(&evt));
  EXPECT_EQ(evt.state, IAB_IPC_BH_RLF_DETECTED);
  nr_bap_entity_on_timer_tick_ms(&rrc_->iab_ctx.bap_entity, 6000ULL);
  EXPECT_TRUE(nr_timer_is_active(&rrc_->timers_and_constants.T311));
  while (notifiedFIFO_elt_t *elt = pollNotifiedFIFO(&mac_nf_)) {
    delNotifiedFIFO_elt(elt);
  }
  nr_timer_stop(&rrc_->timers_and_constants.T311);
  rrc_->ra_trigger = RA_NOT_RUNNING;
  rrc_->as_security_activated = false;
  rrc_->Srb[1] = RB_NOT_PRESENT;
  rrc_->Srb[2] = RB_NOT_PRESENT;
  rrc_->nrRrcState = RRC_STATE_IDLE_NR;

  close(cfd);
  nr_rrc_iab_teardown(rrc_);
  rmdir(tmp_dir);
}

/*
 * Phase 8 (REQ-IAB-NRDC-001): Capability encoding for NR-DC dual-parent IAB-MT
 */
TEST_F(DurantaIabM2Test, NrdcCapabilitySimultaneousRxTxAndMcgRlfRecovery)
{
  nr_rrc_set_iab_mt_mode(0, true, false, false);
  nr_rrc_set_iab_nrdc_config(0, true, 20, true);

  asn1cFreeStruc(asn_DEF_NR_UE_NR_Capability, rrc_->UECap.UE_NR_Capability);
  nr_rrc_populate_iab_ue_capability(rrc_);
  NR_UE_NR_Capability_t *cap = rrc_->UECap.UE_NR_Capability;
  ASSERT_NE(cap, nullptr);
  ASSERT_NE(cap->nonCriticalExtension, nullptr);
  ASSERT_NE(cap->nonCriticalExtension->nonCriticalExtension, nullptr);
  ASSERT_NE(cap->nonCriticalExtension->nonCriticalExtension->nonCriticalExtension, nullptr);
  ASSERT_NE(cap->nonCriticalExtension->nonCriticalExtension->nonCriticalExtension->nonCriticalExtension, nullptr);
  ASSERT_NE(cap->nonCriticalExtension->nonCriticalExtension->nonCriticalExtension->nonCriticalExtension->nonCriticalExtension, nullptr);
  NR_UE_NR_Capability_v1610_t *v1610 =
      cap->nonCriticalExtension->nonCriticalExtension->nonCriticalExtension->nonCriticalExtension->nonCriticalExtension->nonCriticalExtension;
  ASSERT_NE(v1610, nullptr);
  ASSERT_NE(v1610->mcgRLF_RecoveryViaSCG_r16, nullptr);
  EXPECT_EQ(*v1610->mcgRLF_RecoveryViaSCG_r16, NR_UE_NR_Capability_v1610__mcgRLF_RecoveryViaSCG_r16_supported);

  NR_UE_NR_Capability_v1700_t *v1700 =
      (v1610->nonCriticalExtension && v1610->nonCriticalExtension->nonCriticalExtension
       && v1610->nonCriticalExtension->nonCriticalExtension->nonCriticalExtension)
          ? v1610->nonCriticalExtension->nonCriticalExtension->nonCriticalExtension->nonCriticalExtension
          : nullptr;
  ASSERT_NE(v1700, nullptr);
  ASSERT_NE(v1700->bap_Parameters_v1700, nullptr);
  ASSERT_NE(v1700->bap_Parameters_v1700->bapHeaderRewriting_Rerouting_r17, nullptr);
  ASSERT_NE(v1700->bap_Parameters_v1700->bapHeaderRewriting_Routing_r17, nullptr);

  ASSERT_NE(cap->rf_Parameters.ext12, nullptr);
  ASSERT_NE(cap->rf_Parameters.ext12->supportedBandCombinationList_v1700, nullptr);
  ASSERT_GE(cap->rf_Parameters.ext12->supportedBandCombinationList_v1700->list.count, 1);
  NR_BandCombination_v1700_t *bc17 = cap->rf_Parameters.ext12->supportedBandCombinationList_v1700->list.array[0];
  ASSERT_NE(bc17->ca_ParametersNRDC_v1700, nullptr);
  ASSERT_NE(bc17->ca_ParametersNRDC_v1700->simultaneousRxTx_IAB_MultipleParents_r17, nullptr);
  EXPECT_EQ(*bc17->ca_ParametersNRDC_v1700->simultaneousRxTx_IAB_MultipleParents_r17,
            NR_CA_ParametersNRDC_v1700__simultaneousRxTx_IAB_MultipleParents_r17_supported);

  // UPER encode/decode round-trip check
  uint8_t cap_buf[4096] = {};
  const asn_enc_rval_t enc =
      uper_encode_to_buffer(&asn_DEF_NR_UE_NR_Capability, nullptr, cap, cap_buf, sizeof(cap_buf));
  ASSERT_GT(enc.encoded, 0);
  NR_UE_NR_Capability_t *decoded = nullptr;
  const asn_dec_rval_t dec = uper_decode_complete(
      nullptr, &asn_DEF_NR_UE_NR_Capability, reinterpret_cast<void **>(&decoded), cap_buf, (enc.encoded + 7) / 8);
  ASSERT_EQ(dec.code, RC_OK);
  ASN_STRUCT_FREE(asn_DEF_NR_UE_NR_Capability, decoded);
  asn1cFreeStruc(asn_DEF_NR_UE_NR_Capability, rrc_->UECap.UE_NR_Capability);
}

/*
 * Phase 8 (REQ-IAB-NRDC-001): mrdc-SecondaryCellGroupConfig setup/release,
 * radioBearerConfig2 SCG SRB3, and scg-Response in RRCReconfigurationComplete.
 */
TEST_F(DurantaIabM2Test, NrdcMrdcSecondaryCellGroupSetupSrb3AndRelease)
{
  nr_rrc_set_iab_mt_mode(0, true, false, false);
  nr_rrc_set_iab_nrdc_config(0, true, 20, true);
  rrc_->nrRrcState = RRC_STATE_CONNECTED_NR;
  rrc_->as_security_activated = true;
  rrc_->Srb[1] = RB_ESTABLISHED;
  rrc_->Srb[2] = RB_ESTABLISHED;

  // Build SCG CellGroupConfig (cellGroupId = 1, SCG BAP address 0x002, SCG BH-RLC ch=2 lcid=321)
  auto *scg_cg = static_cast<NR_CellGroupConfig_t *>(calloc_or_fail(1, sizeof(NR_CellGroupConfig_t)));
  scg_cg->cellGroupId = 1;
  scg_cg->ext2 = static_cast<decltype(scg_cg->ext2)>(calloc_or_fail(1, sizeof(*scg_cg->ext2)));
  const uint8_t mt_bap[2] = {0x00, 0x80};
  const uint8_t scg_ch_bytes[2] = {0x00, 0x02};
  scg_cg->ext2->bap_Address_r16 = static_cast<BIT_STRING_t *>(calloc_or_fail(1, sizeof(BIT_STRING_t)));
  init_bit_string(scg_cg->ext2->bap_Address_r16, mt_bap, 2, 6);
  scg_cg->ext2->bh_RLC_ChannelToAddModList_r16 =
      static_cast<decltype(scg_cg->ext2->bh_RLC_ChannelToAddModList_r16)>(
          calloc_or_fail(1, sizeof(*scg_cg->ext2->bh_RLC_ChannelToAddModList_r16)));
  auto *bh = static_cast<NR_BH_RLC_ChannelConfig_r16_t *>(calloc_or_fail(1, sizeof(NR_BH_RLC_ChannelConfig_r16_t)));
  bh->bh_LogicalChannelIdentity_r16 =
      static_cast<NR_BH_LogicalChannelIdentity_r16_t *>(calloc_or_fail(1, sizeof(NR_BH_LogicalChannelIdentity_r16_t)));
  bh->bh_LogicalChannelIdentity_r16->present = NR_BH_LogicalChannelIdentity_r16_PR_bh_LogicalChannelIdentityExt_r16;
  bh->bh_LogicalChannelIdentity_r16->choice.bh_LogicalChannelIdentityExt_r16 = 321;
  init_bit_string(&bh->bh_RLC_ChannelID_r16, scg_ch_bytes, 2, 0);
  ASN_SEQUENCE_ADD(&scg_cg->ext2->bh_RLC_ChannelToAddModList_r16->list, bh);

  uint8_t scg_cg_buf[512] = {};
  const asn_enc_rval_t cg_enc =
      uper_encode_to_buffer(&asn_DEF_NR_CellGroupConfig, nullptr, scg_cg, scg_cg_buf, sizeof(scg_cg_buf));
  ASSERT_GT(cg_enc.encoded, 0);
  ASN_STRUCT_FREE(asn_DEF_NR_CellGroupConfig, scg_cg);

  auto *inner_scg_reconf = static_cast<NR_RRCReconfiguration_t *>(calloc_or_fail(1, sizeof(NR_RRCReconfiguration_t)));
  inner_scg_reconf->rrc_TransactionIdentifier = 2;
  inner_scg_reconf->criticalExtensions.present = NR_RRCReconfiguration__criticalExtensions_PR_rrcReconfiguration;
  inner_scg_reconf->criticalExtensions.choice.rrcReconfiguration =
      static_cast<NR_RRCReconfiguration_IEs_t *>(calloc_or_fail(1, sizeof(NR_RRCReconfiguration_IEs_t)));
  inner_scg_reconf->criticalExtensions.choice.rrcReconfiguration->secondaryCellGroup =
      static_cast<OCTET_STRING_t *>(calloc_or_fail(1, sizeof(OCTET_STRING_t)));
  OCTET_STRING_fromBuf(inner_scg_reconf->criticalExtensions.choice.rrcReconfiguration->secondaryCellGroup,
                       reinterpret_cast<const char *>(scg_cg_buf),
                       (cg_enc.encoded + 7) / 8);

  uint8_t inner_buf[512] = {};
  const asn_enc_rval_t inner_enc =
      uper_encode_to_buffer(&asn_DEF_NR_RRCReconfiguration, nullptr, inner_scg_reconf, inner_buf, sizeof(inner_buf));
  ASSERT_GT(inner_enc.encoded, 0);
  ASN_STRUCT_FREE(asn_DEF_NR_RRCReconfiguration, inner_scg_reconf);

  // Build radioBearerConfig2 (SCG SRB3 with keyToUse = secondary)
  auto *rbc2 = static_cast<NR_RadioBearerConfig_t *>(calloc_or_fail(1, sizeof(NR_RadioBearerConfig_t)));
  rbc2->securityConfig = static_cast<NR_SecurityConfig_t *>(calloc_or_fail(1, sizeof(NR_SecurityConfig_t)));
  rbc2->securityConfig->keyToUse = static_cast<long *>(calloc_or_fail(1, sizeof(long)));
  *rbc2->securityConfig->keyToUse = NR_SecurityConfig__keyToUse_secondary;
  rbc2->srb_ToAddModList = static_cast<NR_SRB_ToAddModList_t *>(calloc_or_fail(1, sizeof(NR_SRB_ToAddModList_t)));
  auto *srb3 = static_cast<NR_SRB_ToAddMod_t *>(calloc_or_fail(1, sizeof(NR_SRB_ToAddMod_t)));
  srb3->srb_Identity = 3;
  ASN_SEQUENCE_ADD(&rbc2->srb_ToAddModList->list, srb3);
  uint8_t rbc2_buf[256] = {};
  const asn_enc_rval_t rbc2_enc =
      uper_encode_to_buffer(&asn_DEF_NR_RadioBearerConfig, nullptr, rbc2, rbc2_buf, sizeof(rbc2_buf));
  ASSERT_GT(rbc2_enc.encoded, 0);
  ASN_STRUCT_FREE(asn_DEF_NR_RadioBearerConfig, rbc2);

  // Outer MN RRCReconfiguration carrying radioBearerConfig2 + mrdc-SecondaryCellGroupConfig (setup -> nr-SCG)
  auto *outer = static_cast<NR_RRCReconfiguration_t *>(calloc_or_fail(1, sizeof(NR_RRCReconfiguration_t)));
  outer->rrc_TransactionIdentifier = 1;
  outer->criticalExtensions.present = NR_RRCReconfiguration__criticalExtensions_PR_rrcReconfiguration;
  auto *ies = static_cast<NR_RRCReconfiguration_IEs_t *>(calloc_or_fail(1, sizeof(NR_RRCReconfiguration_IEs_t)));
  outer->criticalExtensions.choice.rrcReconfiguration = ies;
  auto *v1530 = static_cast<NR_RRCReconfiguration_v1530_IEs_t *>(calloc_or_fail(1, sizeof(NR_RRCReconfiguration_v1530_IEs_t)));
  ies->nonCriticalExtension = v1530;
  auto *v1540 = static_cast<NR_RRCReconfiguration_v1540_IEs_t *>(calloc_or_fail(1, sizeof(NR_RRCReconfiguration_v1540_IEs_t)));
  v1530->nonCriticalExtension = v1540;
  auto *v1560 = static_cast<NR_RRCReconfiguration_v1560_IEs_t *>(calloc_or_fail(1, sizeof(NR_RRCReconfiguration_v1560_IEs_t)));
  v1540->nonCriticalExtension = v1560;
  v1560->sk_Counter = static_cast<long *>(calloc_or_fail(1, sizeof(long)));
  *v1560->sk_Counter = 1;
  v1560->radioBearerConfig2 = static_cast<OCTET_STRING_t *>(calloc_or_fail(1, sizeof(OCTET_STRING_t)));
  OCTET_STRING_fromBuf(v1560->radioBearerConfig2, reinterpret_cast<const char *>(rbc2_buf), (rbc2_enc.encoded + 7) / 8);
  v1560->mrdc_SecondaryCellGroupConfig =
      static_cast<NR_SetupRelease_MRDC_SecondaryCellGroupConfig_t *>(
          calloc_or_fail(1, sizeof(NR_SetupRelease_MRDC_SecondaryCellGroupConfig_t)));
  v1560->mrdc_SecondaryCellGroupConfig->present = NR_SetupRelease_MRDC_SecondaryCellGroupConfig_PR_setup;
  auto *mrdc_setup =
      static_cast<NR_MRDC_SecondaryCellGroupConfig_t *>(calloc_or_fail(1, sizeof(NR_MRDC_SecondaryCellGroupConfig_t)));
  mrdc_setup->mrdc_SecondaryCellGroup.present = NR_MRDC_SecondaryCellGroupConfig__mrdc_SecondaryCellGroup_PR_nr_SCG;
  OCTET_STRING_fromBuf(
      &mrdc_setup->mrdc_SecondaryCellGroup.choice.nr_SCG, reinterpret_cast<const char *>(inner_buf), (inner_enc.encoded + 7) / 8);
  v1560->mrdc_SecondaryCellGroupConfig->choice.setup = mrdc_setup;

  nr_rrc_iab_process_reconfiguration(rrc_, outer, 0);
  ASN_STRUCT_FREE(asn_DEF_NR_RRCReconfiguration, outer);

  EXPECT_TRUE(rrc_->iab_ctx.nrdc_scg_active);
  EXPECT_EQ(rrc_->Srb[3], RB_ESTABLISHED);
  EXPECT_TRUE(rrc_->iab_ctx.has_pending_scg_response);
  EXPECT_GT(rrc_->iab_ctx.pending_scg_response_len, 0u);
  EXPECT_EQ(pollNotifiedFIFO(&mac_nf_), nullptr);

  notifiedFIFO_elt_t *scg_elt = pollNotifiedFIFO(&mac_nf_scg_);
  ASSERT_NE(scg_elt, nullptr);
  auto *scg_msg = static_cast<nr_mac_rrc_message_t *>(NotifiedFifoData(scg_elt));
  EXPECT_EQ(scg_msg->payload_type, NR_MAC_RRC_CONFIG_CG);
  ASSERT_NE(scg_msg->payload.config_cg.cellGroupConfig, nullptr);
  EXPECT_EQ(scg_msg->payload.config_cg.cellGroupConfig->cellGroupId, 1);
  ASN_STRUCT_FREE(asn_DEF_NR_CellGroupConfig, scg_msg->payload.config_cg.cellGroupConfig);
  delNotifiedFIFO_elt(scg_elt);

  // Verify scg-Response encoded cleanly in RRCReconfigurationComplete
  uint8_t ul_buf[512] = {};
  const uint8_t ul_len = do_NR_RRCReconfigurationComplete_nrdc(
      ul_buf, sizeof(ul_buf), 1, rrc_->iab_ctx.pending_scg_response_buf, rrc_->iab_ctx.pending_scg_response_len);
  ASSERT_GT(ul_len, 0);
  NR_UL_DCCH_Message_t *ul_dcch = nullptr;
  const asn_dec_rval_t ul_dec =
      uper_decode_complete(nullptr, &asn_DEF_NR_UL_DCCH_Message, reinterpret_cast<void **>(&ul_dcch), ul_buf, ul_len);
  ASSERT_EQ(ul_dec.code, RC_OK);
  ASSERT_EQ(ul_dcch->message.present, NR_UL_DCCH_MessageType_PR_c1);
  ASSERT_EQ(ul_dcch->message.choice.c1->present, NR_UL_DCCH_MessageType__c1_PR_rrcReconfigurationComplete);
  NR_RRCReconfigurationComplete_IEs_t *rc_ies =
      ul_dcch->message.choice.c1->choice.rrcReconfigurationComplete->criticalExtensions.choice.rrcReconfigurationComplete;
  ASSERT_NE(rc_ies->nonCriticalExtension, nullptr);
  ASSERT_NE(rc_ies->nonCriticalExtension->nonCriticalExtension, nullptr);
  ASSERT_NE(rc_ies->nonCriticalExtension->nonCriticalExtension->scg_Response, nullptr);
  EXPECT_EQ(rc_ies->nonCriticalExtension->nonCriticalExtension->scg_Response->present,
            NR_RRCReconfigurationComplete_v1560_IEs__scg_Response_PR_nr_SCG_Response);
  ASN_STRUCT_FREE(asn_DEF_NR_UL_DCCH_Message, ul_dcch);

  // Now send mrdc-SecondaryCellGroupConfig = release
  auto *rel = static_cast<NR_RRCReconfiguration_t *>(calloc_or_fail(1, sizeof(NR_RRCReconfiguration_t)));
  rel->rrc_TransactionIdentifier = 2;
  rel->criticalExtensions.present = NR_RRCReconfiguration__criticalExtensions_PR_rrcReconfiguration;
  rel->criticalExtensions.choice.rrcReconfiguration =
      static_cast<NR_RRCReconfiguration_IEs_t *>(calloc_or_fail(1, sizeof(NR_RRCReconfiguration_IEs_t)));
  rel->criticalExtensions.choice.rrcReconfiguration->nonCriticalExtension =
      static_cast<NR_RRCReconfiguration_v1530_IEs_t *>(calloc_or_fail(1, sizeof(NR_RRCReconfiguration_v1530_IEs_t)));
  rel->criticalExtensions.choice.rrcReconfiguration->nonCriticalExtension->nonCriticalExtension =
      static_cast<NR_RRCReconfiguration_v1540_IEs_t *>(calloc_or_fail(1, sizeof(NR_RRCReconfiguration_v1540_IEs_t)));
  rel->criticalExtensions.choice.rrcReconfiguration->nonCriticalExtension->nonCriticalExtension->nonCriticalExtension =
      static_cast<NR_RRCReconfiguration_v1560_IEs_t *>(calloc_or_fail(1, sizeof(NR_RRCReconfiguration_v1560_IEs_t)));
  auto *rel_v1560 =
      rel->criticalExtensions.choice.rrcReconfiguration->nonCriticalExtension->nonCriticalExtension->nonCriticalExtension;
  rel_v1560->mrdc_SecondaryCellGroupConfig =
      static_cast<NR_SetupRelease_MRDC_SecondaryCellGroupConfig_t *>(
          calloc_or_fail(1, sizeof(NR_SetupRelease_MRDC_SecondaryCellGroupConfig_t)));
  rel_v1560->mrdc_SecondaryCellGroupConfig->present = NR_SetupRelease_MRDC_SecondaryCellGroupConfig_PR_release;

  nr_rrc_iab_process_reconfiguration(rrc_, rel, 0);
  ASN_STRUCT_FREE(asn_DEF_NR_RRCReconfiguration, rel);

  EXPECT_FALSE(rrc_->iab_ctx.nrdc_scg_active);
  EXPECT_EQ(rrc_->Srb[3], RB_NOT_PRESENT);
  notifiedFIFO_elt_t *rst_elt = pollNotifiedFIFO(&mac_nf_scg_);
  ASSERT_NE(rst_elt, nullptr);
  auto *rst_msg = static_cast<nr_mac_rrc_message_t *>(NotifiedFifoData(rst_elt));
  EXPECT_EQ(rst_msg->payload_type, NR_MAC_RRC_CONFIG_RESET);
  EXPECT_EQ(rst_msg->payload.config_reset.cause, GO_TO_NRDC_IDLE);
  delNotifiedFIFO_elt(rst_elt);

  rrc_->as_security_activated = false;
  rrc_->Srb[1] = RB_NOT_PRESENT;
  rrc_->Srb[2] = RB_NOT_PRESENT;
  rrc_->nrRrcState = RRC_STATE_IDLE_NR;
}

/*
 * Phase 8 (REQ-IAB-NRDC-001): Dual iab-IP-AddressConfigurationList-r16 (MCG + SCG IPs active
 * simultaneously on oaibap0), non-flushing nr_bap_ipsec_add_path, 16B SCG_STATUS IPC,
 * and lock-free peer_cg_ue_id routing dispatch.
 */
TEST_F(DurantaIabM2Test, NrdcDualIabIpIpsecNonFlushingAndLockFreeDispatch)
{
  char tmp_dir[] = "/tmp/nr_rrc_p8_dual_XXXXXX";
  ASSERT_NE(mkdtemp(tmp_dir), nullptr);
  char uds_path[108] = {};
  snprintf(uds_path, sizeof(uds_path), "%s/s.sock", tmp_dir);

  nr_bap_ipsec_config_t ipsec_cfg = {};
  ipsec_cfg.enabled = true;
  ipsec_cfg.dry_run_no_netlink = true;
  ipsec_cfg.spi_base = 500u;
  snprintf(ipsec_cfg.backend, sizeof(ipsec_cfg.backend), "xfrm");
  snprintf(ipsec_cfg.psk_hex, sizeof(ipsec_cfg.psk_hex), "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90");
  snprintf(ipsec_cfg.cu_cp_addr, sizeof(ipsec_cfg.cu_cp_addr), "10.53.1.10");
  snprintf(ipsec_cfg.cu_up_addr, sizeof(ipsec_cfg.cu_up_addr), "10.53.2.11");
  nr_rrc_set_iab_ipsec_config(0, &ipsec_cfg);
  nr_rrc_set_iab_mt_mode(0, true, false, false);
  nr_rrc_set_iab_nrdc_config(0, true, 20, true);
  nr_rrc_set_iab_ipc_uds_path(0, uds_path);

  auto make_cg_reconf = [&](uint16_t parent_bap, uint16_t path_id, uint16_t ch_id, uint8_t ip_octet, long ip_idx) {
    const uint8_t mt_bap[2] = {0x00, 0x80}; /* 0x002 */
    const uint8_t peer_b[2] = {static_cast<uint8_t>((parent_bap >> 2) & 0xff),
                               static_cast<uint8_t>((parent_bap & 0x3) << 6)};
    const uint8_t path_b[2] = {static_cast<uint8_t>((path_id >> 2) & 0xff),
                               static_cast<uint8_t>((path_id & 0x3) << 6)};
    const uint8_t ch_b[2] = {0x00, static_cast<uint8_t>(ch_id & 0xff)};
    auto *reconf = static_cast<NR_RRCReconfiguration_t *>(calloc_or_fail(1, sizeof(NR_RRCReconfiguration_t)));
    reconf->rrc_TransactionIdentifier = 1;
    reconf->criticalExtensions.present = NR_RRCReconfiguration__criticalExtensions_PR_rrcReconfiguration;
    auto *ies = static_cast<NR_RRCReconfiguration_IEs_t *>(calloc_or_fail(1, sizeof(NR_RRCReconfiguration_IEs_t)));
    reconf->criticalExtensions.choice.rrcReconfiguration = ies;
    auto *v1530 = static_cast<NR_RRCReconfiguration_v1530_IEs_t *>(calloc_or_fail(1, sizeof(NR_RRCReconfiguration_v1530_IEs_t)));
    ies->nonCriticalExtension = v1530;
    auto *v1540 = static_cast<NR_RRCReconfiguration_v1540_IEs_t *>(calloc_or_fail(1, sizeof(NR_RRCReconfiguration_v1540_IEs_t)));
    v1530->nonCriticalExtension = v1540;
    auto *v1560 = static_cast<NR_RRCReconfiguration_v1560_IEs_t *>(calloc_or_fail(1, sizeof(NR_RRCReconfiguration_v1560_IEs_t)));
    v1540->nonCriticalExtension = v1560;
    auto *v1610 = static_cast<NR_RRCReconfiguration_v1610_IEs_t *>(calloc_or_fail(1, sizeof(NR_RRCReconfiguration_v1610_IEs_t)));
    v1560->nonCriticalExtension = v1610;

    v1610->bap_Config_r16 = static_cast<NR_SetupRelease_BAP_Config_r16_t *>(calloc_or_fail(1, sizeof(NR_SetupRelease_BAP_Config_r16_t)));
    v1610->bap_Config_r16->present = NR_SetupRelease_BAP_Config_r16_PR_setup;
    auto *bap_cfg = static_cast<NR_BAP_Config_r16_t *>(calloc_or_fail(1, sizeof(NR_BAP_Config_r16_t)));
    v1610->bap_Config_r16->choice.setup = bap_cfg;
    bap_cfg->bap_Address_r16 = static_cast<BIT_STRING_t *>(calloc_or_fail(1, sizeof(BIT_STRING_t)));
    init_bit_string(bap_cfg->bap_Address_r16, mt_bap, 2, 6);
    bap_cfg->defaultUL_BAP_RoutingID_r16 = static_cast<NR_BAP_RoutingID_r16_t *>(calloc_or_fail(1, sizeof(NR_BAP_RoutingID_r16_t)));
    init_bit_string(&bap_cfg->defaultUL_BAP_RoutingID_r16->bap_Address_r16, peer_b, 2, 6);
    init_bit_string(&bap_cfg->defaultUL_BAP_RoutingID_r16->bap_PathId_r16, path_b, 2, 6);
    bap_cfg->defaultUL_BH_RLC_Channel_r16 = static_cast<NR_BH_RLC_ChannelID_r16_t *>(calloc_or_fail(1, sizeof(NR_BH_RLC_ChannelID_r16_t)));
    init_bit_string(bap_cfg->defaultUL_BH_RLC_Channel_r16, ch_b, 2, 0);

    v1610->iab_IP_AddressConfigurationList_r16 =
        static_cast<NR_IAB_IP_AddressConfigurationList_r16_t *>(calloc_or_fail(1, sizeof(NR_IAB_IP_AddressConfigurationList_r16_t)));
    v1610->iab_IP_AddressConfigurationList_r16->iab_IP_AddressToAddModList_r16 =
        static_cast<decltype(v1610->iab_IP_AddressConfigurationList_r16->iab_IP_AddressToAddModList_r16)>(
            calloc_or_fail(1, sizeof(*v1610->iab_IP_AddressConfigurationList_r16->iab_IP_AddressToAddModList_r16)));
    const uint8_t ipv4[4] = {10, 60, ip_idx == 1 ? uint8_t{0} : uint8_t{1}, ip_octet};
    auto *ip_cfg = static_cast<NR_IAB_IP_AddressConfiguration_r16_t *>(calloc_or_fail(1, sizeof(NR_IAB_IP_AddressConfiguration_r16_t)));
    ip_cfg->iab_IP_AddressIndex_r16 = ip_idx;
    ip_cfg->iab_IP_Address_r16 = static_cast<NR_IAB_IP_Address_r16_t *>(calloc_or_fail(1, sizeof(NR_IAB_IP_Address_r16_t)));
    ip_cfg->iab_IP_Address_r16->present = NR_IAB_IP_Address_r16_PR_iPv4_Address_r16;
    init_bit_string(&ip_cfg->iab_IP_Address_r16->choice.iPv4_Address_r16, ipv4, 4, 0);
    ASN_SEQUENCE_ADD(&v1610->iab_IP_AddressConfigurationList_r16->iab_IP_AddressToAddModList_r16->list, ip_cfg);
    return reconf;
  };

  NR_RRCReconfiguration_t *r_mcg = make_cg_reconf(0x001u, 0u, 1u, 10u, 1);
  nr_rrc_iab_process_reconfiguration(rrc_, r_mcg, 0);
  ASN_STRUCT_FREE(asn_DEF_NR_RRCReconfiguration, r_mcg);

  ASSERT_TRUE(rrc_->iab_ctx.bap_initialized);
  EXPECT_EQ(rrc_->iab_ctx.ipsec_state.num_installed, 4u);
  const int pre_tun_fd = rrc_->iab_ctx.bap_tun.fd;
  ASSERT_GE(pre_tun_fd, 0);

  // Connect UDS client before SCG update so SCG_STATUS message is captured
  const int cfd = socket(AF_UNIX, SOCK_SEQPACKET, 0);
  ASSERT_GE(cfd, 0);
  struct sockaddr_un addr = {};
  addr.sun_family = AF_UNIX;
  snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", uds_path);
  ASSERT_EQ(connect(cfd, reinterpret_cast<struct sockaddr *>(&addr), sizeof(addr)), 0);
  usleep(25000);

  NR_RRCReconfiguration_t *r_scg = make_cg_reconf(0x004u, 1u, 2u, 20u, 2);
  nr_rrc_iab_process_reconfiguration(rrc_, r_scg, 1);
  ASN_STRUCT_FREE(asn_DEF_NR_RRCReconfiguration, r_scg);

  EXPECT_EQ(rrc_->iab_ctx.bap_tun.fd, pre_tun_fd);
  EXPECT_GE(rrc_->iab_ctx.bap_tun.num_addrs, 2u);
  EXPECT_TRUE(rrc_->iab_ctx.has_scg_f1c_ipv4);
  EXPECT_EQ(rrc_->iab_ctx.ipsec_state.num_installed, 8u);
  EXPECT_EQ(rrc_->iab_ctx.peer_cg_ue_id[0x001u].load(), 0u);
  EXPECT_EQ(rrc_->iab_ctx.peer_cg_ue_id[0x004u].load(), 1u);

  // Verify IAB_IPC_MSG_SCG_STATUS arrived over UDS with SCG parent=0x004 and IP 10.60.1.20
  uint32_t expected_scg_ip = 0;
  ASSERT_EQ(inet_pton(AF_INET, "10.60.1.20", &expected_scg_ip), 1);
  bool saw_scg_status = false;
  for (int attempt = 0; attempt < 8 && !saw_scg_status; ++attempt) {
    struct pollfd pfd = {.fd = cfd, .events = POLLIN, .revents = 0};
    if (poll(&pfd, 1, 1000) <= 0)
      break;
    uint8_t rx[512] = {};
    const ssize_t n = recv(cfd, rx, sizeof(rx), 0);
    if (n < static_cast<ssize_t>(sizeof(iab_ipc_hdr_t)))
      continue;
    iab_ipc_hdr_t hdr = {};
    memcpy(&hdr, rx, sizeof(hdr));
    if (hdr.msg_type == IAB_IPC_MSG_SCG_STATUS && n == static_cast<ssize_t>(sizeof(iab_ipc_hdr_t) + sizeof(iab_ipc_scg_status_t))) {
      iab_ipc_scg_status_t st = {};
      memcpy(&st, rx + sizeof(hdr), sizeof(st));
      if (st.active == 1u && st.scg_parent_bap_address == 0x004u) {
        EXPECT_EQ(st.link_up, 1u);
        EXPECT_EQ(st.scg_f1c_ipv4_be, expected_scg_ip);
        saw_scg_status = true;
      }
    }
  }
  EXPECT_TRUE(saw_scg_status);

  close(cfd);
  nr_rrc_iab_teardown(rrc_);
  rmdir(tmp_dir);
}

/*
 * Phase 8 (REQ-IAB-NRDC-001 + REQ-IAB-OTA-001): SCG TA/T_delta stays isolated from MCG SFN0
 * while active_timing_cg_id == 0, switching to SCG timing only on MCG BH RLF.
 */
TEST_F(DurantaIabM2Test, NrdcPerCgTimingIsolationAndActiveSwitchOnMcgFailure)
{
  char tmp_dir[] = "/tmp/nr_rrc_p8_timing_XXXXXX";
  ASSERT_NE(mkdtemp(tmp_dir), nullptr);
  char uds_path[108] = {};
  snprintf(uds_path, sizeof(uds_path), "%s/s.sock", tmp_dir);

  nr_rrc_set_iab_mt_mode(0, true, false, false);
  nr_rrc_set_iab_nrdc_config(0, true, 20, true);
  nr_rrc_set_iab_ipc_uds_path(0, uds_path);
  ASSERT_TRUE(rrc_->iab_ctx.ipc_initialized);

  rrc_->arfcn_ssb = 632628L;
  rrc_->iab_ctx.bap_address_configured = true;
  rrc_->iab_ctx.local_bap_address = 0x002u;
  rrc_->iab_ctx.peer_bap_address = 0x001u;
  rrc_->iab_ctx.nrdc_scg_active = true;
  rrc_->iab_ctx.scg_peer_bap_address = 0x004u;

  nr_bap_entity_config_t cfg = {};
  cfg.role = NR_BAP_ROLE_IAB_MT;
  cfg.local_bap_address = 0x002u;
  cfg.has_default_ul = true;
  cfg.default_ul_routing_id = {0x001u, 0u};
  cfg.default_ul_next_hop = 0x001u;
  cfg.default_ul_bh_rlc_ch = 1u;
  ASSERT_EQ(nr_bap_entity_init(&rrc_->iab_ctx.bap_entity, &cfg, &rrc_->iab_ctx.bap_cbs), 0);
  rrc_->iab_ctx.bap_initialized = true;
  const nr_bap_routing_id_t scg_rid = {0x001u, 1u};
  ASSERT_EQ(nr_bap_entity_add_route(&rrc_->iab_ctx.bap_entity, &scg_rid, 0x004u), 0);

  const int cfd = socket(AF_UNIX, SOCK_SEQPACKET, 0);
  ASSERT_GE(cfd, 0);
  struct sockaddr_un addr = {};
  addr.sun_family = AF_UNIX;
  snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", uds_path);
  ASSERT_EQ(connect(cfd, reinterpret_cast<struct sockaddr *>(&addr), sizeof(addr)), 0);
  usleep(25000);

  auto recv_timing = [&](iab_ipc_timing_sync_t *out, int timeout_ms = 500) {
    struct pollfd pfd = {.fd = cfd, .events = POLLIN, .revents = 0};
    while (poll(&pfd, 1, timeout_ms) > 0) {
      uint8_t rx[512] = {};
      const ssize_t n = recv(cfd, rx, sizeof(rx), 0);
      if (n < static_cast<ssize_t>(sizeof(iab_ipc_hdr_t)))
        continue;
      iab_ipc_hdr_t h = {};
      memcpy(&h, rx, sizeof(h));
      if (h.msg_type == IAB_IPC_MSG_TIMING_SYNC && n == static_cast<ssize_t>(sizeof(h) + sizeof(*out))) {
        memcpy(out, rx + sizeof(h), sizeof(*out));
        return true;
      }
    }
    return false;
  };

  // MCG (cg=0) TA + T_delta => emits TIMING_SYNC with MCG values
  mac_->iab_ta_update_cb(0, 40000ULL, 100u, 5u, mac_->iab_timing_cb_ctx);
  iab_ipc_timing_sync_t ts = {};
  ASSERT_TRUE(recv_timing(&ts, 1500));
  EXPECT_EQ(ts.ta_ns, 40000ULL);
  EXPECT_EQ(rrc_->iab_ctx.active_timing_cg_id.load(), 0u);

  // SCG (cg=1) TA + T_delta updates cg_timing[1] ONLY without corrupting MCG or emitting TIMING_SYNC
  mac_scg_->iab_ta_update_cb(1, 96000ULL, 300u, 9u, mac_scg_->iab_timing_cb_ctx);
  EXPECT_FALSE(recv_timing(&ts, 50));
  EXPECT_EQ(rrc_->iab_ctx.cg_timing[0].last_ta_ns, 40000ULL);
  EXPECT_EQ(rrc_->iab_ctx.cg_timing[1].last_ta_ns, 96000ULL);
  EXPECT_EQ(rrc_->iab_ctx.active_timing_cg_id.load(), 0u);

  // MCG fast BH RLF with SCG UP must switch active_timing_cg_id to 1 & emit SCG TIMING_SYNC
  rrc_->nrRrcState = RRC_STATE_CONNECTED_NR;
  rrc_->as_security_activated = true;
  rrc_->Srb[1] = RB_ESTABLISHED;
  rrc_->Srb[2] = RB_ESTABLISHED;
  rrc_->Srb[3] = RB_ESTABLISHED;
  rrc_->iab_ctx.cg_silent_frames[0] = 2u;
  nr_rrc_iab_nrdc_fast_rlf_tick(rrc_, 0);
  EXPECT_EQ(rrc_->iab_ctx.active_timing_cg_id.load(), 1u);
  ASSERT_TRUE(recv_timing(&ts, 1500));
  EXPECT_EQ(ts.ta_ns, 96000ULL);

  close(cfd);
  rrc_->as_security_activated = false;
  rrc_->Srb[1] = RB_NOT_PRESENT;
  rrc_->Srb[2] = RB_NOT_PRESENT;
  rrc_->Srb[3] = RB_NOT_PRESENT;
  rrc_->nrRrcState = RRC_STATE_IDLE_NR;
  nr_rrc_iab_teardown(rrc_);
  rmdir(tmp_dir);
}

/*
 * Phase 8 (REQ-IAB-NRDC-001): Fast BH RLF failover suppresses IAB_IPC_BH_RLF_DETECTED
 * and T311 RRCReestablishment when alternate UP parent exists, and verifies
 * SCGFailureInformation / MCGFailureInformation-r16 encoding.
 */
TEST_F(DurantaIabM2Test, NrdcFastBhRlfFailoverMcgToScgAndScgToMcg)
{
  nr_rrc_set_iab_mt_mode(0, true, false, false);
  nr_rrc_set_iab_nrdc_config(0, true, 20, true);
  rrc_->nrRrcState = RRC_STATE_CONNECTED_NR;
  rrc_->as_security_activated = true;
  rrc_->Srb[1] = RB_ESTABLISHED;
  rrc_->Srb[2] = RB_ESTABLISHED;
  rrc_->Srb[3] = RB_ESTABLISHED;

  nr_bap_entity_config_t cfg = {};
  cfg.role = NR_BAP_ROLE_IAB_MT;
  cfg.local_bap_address = 0x002u;
  cfg.has_default_ul = true;
  cfg.default_ul_routing_id = {0x001u, 0u};
  cfg.default_ul_next_hop = 0x001u;
  cfg.default_ul_bh_rlc_ch = 1u;
  ASSERT_EQ(nr_bap_entity_init(&rrc_->iab_ctx.bap_entity, &cfg, &rrc_->iab_ctx.bap_cbs), 0);
  rrc_->iab_ctx.bap_initialized = true;
  rrc_->iab_ctx.local_bap_address = 0x002u;
  rrc_->iab_ctx.peer_bap_address = 0x001u;
  rrc_->iab_ctx.nrdc_scg_active = true;
  rrc_->iab_ctx.scg_peer_bap_address = 0x004u;
  const nr_bap_routing_id_t mcg_rid = {0x001u, 0u};
  const nr_bap_routing_id_t scg_rid = {0x001u, 1u};
  ASSERT_EQ(nr_bap_entity_add_route(&rrc_->iab_ctx.bap_entity, &mcg_rid, 0x001u), 0);
  ASSERT_EQ(nr_bap_entity_add_route(&rrc_->iab_ctx.bap_entity, &scg_rid, 0x004u), 0);

  // 1) SCG fast RLF tick (2 * 10ms = 20ms) while MCG is UP -> marks 0x004 DOWN, keeps T311 off
  nr_rrc_iab_nrdc_fast_rlf_tick(rrc_, 1);
  EXPECT_FALSE(rrc_->iab_ctx.cg_link_failed[1]);
  nr_rrc_iab_nrdc_fast_rlf_tick(rrc_, 1);
  EXPECT_TRUE(rrc_->iab_ctx.cg_link_failed[1]);
  EXPECT_TRUE(rrc_->iab_ctx.scg_failure_sent);
  EXPECT_FALSE(nr_bap_atomic_load(&rrc_->iab_ctx.bap_entity.link_up[0x004u], nr_bap_mo_acquire));
  EXPECT_TRUE(nr_bap_atomic_load(&rrc_->iab_ctx.bap_entity.link_up[0x001u], nr_bap_mo_acquire));
  EXPECT_FALSE(nr_timer_is_active(&rrc_->timers_and_constants.T311));

  // Recover SCG link, then fail MCG -> marks 0x001 DOWN, switches active timing to SCG, keeps T311 off
  ASSERT_EQ(nr_bap_entity_set_link_state(&rrc_->iab_ctx.bap_entity, 0x004u, true), 0);
  rrc_->iab_ctx.cg_link_failed[1] = false;
  rrc_->iab_ctx.scg_failure_sent = false;
  handle_rlf_detection(rrc_);
  EXPECT_TRUE(rrc_->iab_ctx.cg_link_failed[0]);
  EXPECT_TRUE(rrc_->iab_ctx.mcg_failure_sent);
  EXPECT_FALSE(nr_bap_atomic_load(&rrc_->iab_ctx.bap_entity.link_up[0x001u], nr_bap_mo_acquire));
  EXPECT_EQ(rrc_->iab_ctx.active_timing_cg_id.load(), 1u);
  EXPECT_FALSE(nr_timer_is_active(&rrc_->timers_and_constants.T311));

  // 2) Verify UPER encoding & round-trip of SCGFailureInformation & MCGFailureInformation-r16
  uint8_t scg_fail_buf[128] = {};
  const int scg_fail_len =
      do_SCGFailureInformation_r16(scg_fail_buf, sizeof(scg_fail_buf), NR_FailureReportSCG__failureType_rlc_MaxNumRetx, -1L);
  ASSERT_GT(scg_fail_len, 0);
  NR_UL_DCCH_Message_t *scg_dcch = nullptr;
  ASSERT_EQ(uper_decode_complete(
                nullptr, &asn_DEF_NR_UL_DCCH_Message, reinterpret_cast<void **>(&scg_dcch), scg_fail_buf, scg_fail_len)
                .code,
            RC_OK);
  EXPECT_EQ(scg_dcch->message.choice.c1->present, NR_UL_DCCH_MessageType__c1_PR_scgFailureInformation);
  ASN_STRUCT_FREE(asn_DEF_NR_UL_DCCH_Message, scg_dcch);

  uint8_t mcg_fail_buf[128] = {};
  const int mcg_fail_len =
      do_MCGFailureInformation_r16(mcg_fail_buf, sizeof(mcg_fail_buf), NR_FailureReportMCG_r16__failureType_r16_t310_Expiry);
  ASSERT_GT(mcg_fail_len, 0);
  NR_UL_DCCH_Message_t *mcg_dcch = nullptr;
  ASSERT_EQ(uper_decode_complete(
                nullptr, &asn_DEF_NR_UL_DCCH_Message, reinterpret_cast<void **>(&mcg_dcch), mcg_fail_buf, mcg_fail_len)
                .code,
            RC_OK);
  EXPECT_EQ(mcg_dcch->message.present, NR_UL_DCCH_MessageType_PR_messageClassExtension);
  ASN_STRUCT_FREE(asn_DEF_NR_UL_DCCH_Message, mcg_dcch);

  rrc_->as_security_activated = false;
  rrc_->Srb[1] = RB_NOT_PRESENT;
  rrc_->Srb[2] = RB_NOT_PRESENT;
  rrc_->Srb[3] = RB_NOT_PRESENT;
  rrc_->nrRrcState = RRC_STATE_IDLE_NR;
  nr_rrc_iab_teardown(rrc_);
}

/*
 * Phase 8 (REQ-IAB-NRDC-001): Single-RF TDD TDM active-slot mask partitioning & mac_scg_ isolation.
 */
TEST_F(DurantaIabM2Test, NrdcSingleRfTdmSlotMaskAndScgMacIdleIsolation)
{
  EXPECT_EQ(mac_scg_->state, UE_NRDC_IDLE);

  const uint64_t mcg_mask[3] = {0x0000000000055555ULL, 0ULL, 0ULL}; /* even slots 0,2,...,18 */
  const uint64_t scg_mask[3] = {0x00000000000AAAAAULL, 0ULL, 0ULL}; /* odd slots 1,3,...,19 */
  nr_mac_set_iab_tdm_mask(0, true, 20u, mcg_mask);
  nr_mac_set_iab_tdm_mask(1, true, 20u, scg_mask);

  for (slot_t s = 0; s < 20; ++s) {
    if ((s % 2) == 0) {
      EXPECT_TRUE(nr_mac_is_tdm_slot_active(mac_, 0, s));
      EXPECT_FALSE(nr_mac_is_tdm_slot_active(mac_scg_, 0, s));
    } else {
      EXPECT_FALSE(nr_mac_is_tdm_slot_active(mac_, 0, s));
      EXPECT_TRUE(nr_mac_is_tdm_slot_active(mac_scg_, 0, s));
    }
  }
}

/*
 * Phase 8 (REQ-IAB-NRDC-001): Hardening UE 1 (UE_NRDC_IDLE with NULL BWPs) against partial
 * CellGroupConfig without spCellConfig, and full SCG reconfigurationWithSync -> MIB -> RA attach.
 */
TEST_F(DurantaIabM2Test, NrdcScgNullSpCellConfigAndFullReconfWithSyncAttachFlow)
{
  nr_rrc_set_iab_mt_mode(0, true, false, false);
  nr_rrc_set_iab_nrdc_config(0, true, 20, true);
  rrc_->nrRrcState = RRC_STATE_CONNECTED_NR;
  rrc_->as_security_activated = true;
  rrc_->phyCellID = 1;
  rrc_->arfcn_ssb = 632628L;
  rrc_->Srb[1] = RB_ESTABLISHED;
  rrc_->Srb[2] = RB_ESTABLISHED;

  ASSERT_EQ(mac_scg_->state, UE_NRDC_IDLE);
  mac_scg_->current_DL_BWP = nullptr;
  mac_scg_->current_UL_BWP = nullptr;

  // Populate capability so get_feature_set_ids/handle_mac_uecap_info runs inside nr_rrc_mac_config_req_cg
  asn1cFreeStruc(asn_DEF_NR_UE_NR_Capability, rrc_->UECap.UE_NR_Capability);
  nr_rrc_populate_iab_ue_capability(rrc_);

  // 1) Partial CellGroupConfig WITHOUT spCellConfig while UE 1 has NULL BWPs (regression test for config_ue.c:3357/3373)
  auto *cg_no_sp = static_cast<NR_CellGroupConfig_t *>(calloc_or_fail(1, sizeof(NR_CellGroupConfig_t)));
  cg_no_sp->cellGroupId = 1;
  cg_no_sp->mac_CellGroupConfig = static_cast<NR_MAC_CellGroupConfig_t *>(calloc_or_fail(1, sizeof(NR_MAC_CellGroupConfig_t)));
  cg_no_sp->mac_CellGroupConfig->tag_Config = static_cast<NR_TAG_Config_t *>(calloc_or_fail(1, sizeof(NR_TAG_Config_t)));
  cg_no_sp->mac_CellGroupConfig->tag_Config->tag_ToAddModList =
      static_cast<decltype(cg_no_sp->mac_CellGroupConfig->tag_Config->tag_ToAddModList)>(
          calloc_or_fail(1, sizeof(*cg_no_sp->mac_CellGroupConfig->tag_Config->tag_ToAddModList)));
  auto *tag0 = static_cast<NR_TAG_t *>(calloc_or_fail(1, sizeof(NR_TAG_t)));
  tag0->tag_Id = 0;
  tag0->timeAlignmentTimer = NR_TimeAlignmentTimer_infinity;
  ASN_SEQUENCE_ADD(&cg_no_sp->mac_CellGroupConfig->tag_Config->tag_ToAddModList->list, tag0);
  cg_no_sp->mac_CellGroupConfig->ext1 =
      static_cast<decltype(cg_no_sp->mac_CellGroupConfig->ext1)>(calloc_or_fail(1, sizeof(*cg_no_sp->mac_CellGroupConfig->ext1)));
  cg_no_sp->mac_CellGroupConfig->ext1->dataInactivityTimer =
      static_cast<struct NR_SetupRelease_DataInactivityTimer *>(calloc_or_fail(1, sizeof(struct NR_SetupRelease_DataInactivityTimer)));
  cg_no_sp->mac_CellGroupConfig->ext1->dataInactivityTimer->present = NR_SetupRelease_DataInactivityTimer_PR_setup;
  cg_no_sp->mac_CellGroupConfig->ext1->dataInactivityTimer->choice.setup = NR_DataInactivityTimer_s60;

  nr_rrc_mac_config_req_cg(1, 0, 0, 0, cg_no_sp, rrc_->UECap.UE_NR_Capability);
  ASN_STRUCT_FREE(asn_DEF_NR_CellGroupConfig, cg_no_sp);
  EXPECT_EQ(mac_scg_->state, UE_NRDC_IDLE);

  // 2) Full SCG CellGroupConfig WITH spCellConfig + reconfigurationWithSync (PCI=10, ARFCN=632628), BH-RLC ch_id=1, SRB3
  auto *scg_cg = static_cast<NR_CellGroupConfig_t *>(calloc_or_fail(1, sizeof(NR_CellGroupConfig_t)));
  scg_cg->cellGroupId = 1;
  scg_cg->spCellConfig = static_cast<NR_SpCellConfig_t *>(calloc_or_fail(1, sizeof(NR_SpCellConfig_t)));
  auto *rws = static_cast<NR_ReconfigurationWithSync_t *>(calloc_or_fail(1, sizeof(NR_ReconfigurationWithSync_t)));
  scg_cg->spCellConfig->reconfigurationWithSync = rws;
  rws->newUE_Identity = 0x4601;
  rws->t304 = NR_ReconfigurationWithSync__t304_ms1000;
  auto *scc = static_cast<NR_ServingCellConfigCommon_t *>(calloc_or_fail(1, sizeof(NR_ServingCellConfigCommon_t)));
  rws->spCellConfigCommon = scc;
  scc->physCellId = static_cast<NR_PhysCellId_t *>(calloc_or_fail(1, sizeof(NR_PhysCellId_t)));
  *scc->physCellId = 10;
  scc->ssbSubcarrierSpacing = static_cast<NR_SubcarrierSpacing_t *>(calloc_or_fail(1, sizeof(NR_SubcarrierSpacing_t)));
  *scc->ssbSubcarrierSpacing = NR_SubcarrierSpacing_kHz30;
  scc->ssb_periodicityServingCell = static_cast<long *>(calloc_or_fail(1, sizeof(long)));
  *scc->ssb_periodicityServingCell = NR_ServingCellConfigCommon__ssb_periodicityServingCell_ms20;
  scc->dmrs_TypeA_Position = NR_ServingCellConfigCommon__dmrs_TypeA_Position_pos2;
  scc->tdd_UL_DL_ConfigurationCommon =
      static_cast<NR_TDD_UL_DL_ConfigCommon_t *>(calloc_or_fail(1, sizeof(NR_TDD_UL_DL_ConfigCommon_t)));
  scc->tdd_UL_DL_ConfigurationCommon->referenceSubcarrierSpacing = NR_SubcarrierSpacing_kHz30;
  scc->tdd_UL_DL_ConfigurationCommon->pattern1.dl_UL_TransmissionPeriodicity =
      NR_TDD_UL_DL_Pattern__dl_UL_TransmissionPeriodicity_ms5;
  scc->tdd_UL_DL_ConfigurationCommon->pattern1.nrofDownlinkSlots = 7;
  scc->tdd_UL_DL_ConfigurationCommon->pattern1.nrofDownlinkSymbols = 6;
  scc->tdd_UL_DL_ConfigurationCommon->pattern1.nrofUplinkSlots = 2;
  scc->tdd_UL_DL_ConfigurationCommon->pattern1.nrofUplinkSymbols = 4;

  scc->downlinkConfigCommon = static_cast<NR_DownlinkConfigCommon_t *>(calloc_or_fail(1, sizeof(NR_DownlinkConfigCommon_t)));
  auto *fdl = static_cast<NR_FrequencyInfoDL_t *>(calloc_or_fail(1, sizeof(NR_FrequencyInfoDL_t)));
  scc->downlinkConfigCommon->frequencyInfoDL = fdl;
  fdl->absoluteFrequencySSB = static_cast<NR_ARFCN_ValueNR_t *>(calloc_or_fail(1, sizeof(NR_ARFCN_ValueNR_t)));
  *fdl->absoluteFrequencySSB = 632628L;
  fdl->absoluteFrequencyPointA = 632000L;
  auto *dl_band = static_cast<NR_FreqBandIndicatorNR_t *>(calloc_or_fail(1, sizeof(NR_FreqBandIndicatorNR_t)));
  *dl_band = 78;
  ASN_SEQUENCE_ADD(&fdl->frequencyBandList.list, dl_band);
  auto *dl_scs_c = static_cast<NR_SCS_SpecificCarrier_t *>(calloc_or_fail(1, sizeof(NR_SCS_SpecificCarrier_t)));
  dl_scs_c->offsetToCarrier = 0;
  dl_scs_c->subcarrierSpacing = NR_SubcarrierSpacing_kHz30;
  dl_scs_c->carrierBandwidth = 51;
  ASN_SEQUENCE_ADD(&fdl->scs_SpecificCarrierList.list, dl_scs_c);
  scc->downlinkConfigCommon->initialDownlinkBWP =
      static_cast<NR_BWP_DownlinkCommon_t *>(calloc_or_fail(1, sizeof(NR_BWP_DownlinkCommon_t)));
  scc->downlinkConfigCommon->initialDownlinkBWP->genericParameters.locationAndBandwidth = 13750;
  scc->downlinkConfigCommon->initialDownlinkBWP->genericParameters.subcarrierSpacing = NR_SubcarrierSpacing_kHz30;

  scc->uplinkConfigCommon = static_cast<NR_UplinkConfigCommon_t *>(calloc_or_fail(1, sizeof(NR_UplinkConfigCommon_t)));
  auto *ful = static_cast<NR_FrequencyInfoUL_t *>(calloc_or_fail(1, sizeof(NR_FrequencyInfoUL_t)));
  scc->uplinkConfigCommon->frequencyInfoUL = ful;
  ful->frequencyBandList = static_cast<struct NR_MultiFrequencyBandListNR *>(calloc_or_fail(1, sizeof(struct NR_MultiFrequencyBandListNR)));
  auto *ul_band = static_cast<NR_FreqBandIndicatorNR_t *>(calloc_or_fail(1, sizeof(NR_FreqBandIndicatorNR_t)));
  *ul_band = 78;
  ASN_SEQUENCE_ADD(&ful->frequencyBandList->list, ul_band);
  auto *ul_scs_c = static_cast<NR_SCS_SpecificCarrier_t *>(calloc_or_fail(1, sizeof(NR_SCS_SpecificCarrier_t)));
  ul_scs_c->offsetToCarrier = 0;
  ul_scs_c->subcarrierSpacing = NR_SubcarrierSpacing_kHz30;
  ul_scs_c->carrierBandwidth = 51;
  ASN_SEQUENCE_ADD(&ful->scs_SpecificCarrierList.list, ul_scs_c);
  scc->uplinkConfigCommon->initialUplinkBWP =
      static_cast<NR_BWP_UplinkCommon_t *>(calloc_or_fail(1, sizeof(NR_BWP_UplinkCommon_t)));
  scc->uplinkConfigCommon->initialUplinkBWP->genericParameters.locationAndBandwidth = 13750;
  scc->uplinkConfigCommon->initialUplinkBWP->genericParameters.subcarrierSpacing = NR_SubcarrierSpacing_kHz30;

  // SRB3 RLC bearer + BH-RLC ch_id=1 on SCG
  scg_cg->rlc_BearerToAddModList =
      static_cast<decltype(scg_cg->rlc_BearerToAddModList)>(calloc_or_fail(1, sizeof(*scg_cg->rlc_BearerToAddModList)));
  auto *srb3_bearer = static_cast<NR_RLC_BearerConfig_t *>(calloc_or_fail(1, sizeof(NR_RLC_BearerConfig_t)));
  srb3_bearer->logicalChannelIdentity = 3;
  srb3_bearer->servedRadioBearer =
      static_cast<decltype(srb3_bearer->servedRadioBearer)>(calloc_or_fail(1, sizeof(*srb3_bearer->servedRadioBearer)));
  srb3_bearer->servedRadioBearer->present = NR_RLC_BearerConfig__servedRadioBearer_PR_srb_Identity;
  srb3_bearer->servedRadioBearer->choice.srb_Identity = 3;
  ASN_SEQUENCE_ADD(&scg_cg->rlc_BearerToAddModList->list, srb3_bearer);

  scg_cg->ext2 = static_cast<decltype(scg_cg->ext2)>(calloc_or_fail(1, sizeof(*scg_cg->ext2)));
  const uint8_t mt_bap[2] = {0x00, 0x80};
  const uint8_t scg_ch_bytes[2] = {0x00, 0x01};
  scg_cg->ext2->bap_Address_r16 = static_cast<BIT_STRING_t *>(calloc_or_fail(1, sizeof(BIT_STRING_t)));
  init_bit_string(scg_cg->ext2->bap_Address_r16, mt_bap, 2, 6);
  scg_cg->ext2->bh_RLC_ChannelToAddModList_r16 =
      static_cast<decltype(scg_cg->ext2->bh_RLC_ChannelToAddModList_r16)>(
          calloc_or_fail(1, sizeof(*scg_cg->ext2->bh_RLC_ChannelToAddModList_r16)));
  auto *bh = static_cast<NR_BH_RLC_ChannelConfig_r16_t *>(calloc_or_fail(1, sizeof(NR_BH_RLC_ChannelConfig_r16_t)));
  bh->bh_LogicalChannelIdentity_r16 =
      static_cast<NR_BH_LogicalChannelIdentity_r16_t *>(calloc_or_fail(1, sizeof(NR_BH_LogicalChannelIdentity_r16_t)));
  bh->bh_LogicalChannelIdentity_r16->present = NR_BH_LogicalChannelIdentity_r16_PR_bh_LogicalChannelIdentityExt_r16;
  bh->bh_LogicalChannelIdentity_r16->choice.bh_LogicalChannelIdentityExt_r16 = 320;
  init_bit_string(&bh->bh_RLC_ChannelID_r16, scg_ch_bytes, 2, 0);
  ASN_SEQUENCE_ADD(&scg_cg->ext2->bh_RLC_ChannelToAddModList_r16->list, bh);

  uint8_t scg_cg_buf[1024] = {};
  const asn_enc_rval_t cg_enc =
      uper_encode_to_buffer(&asn_DEF_NR_CellGroupConfig, nullptr, scg_cg, scg_cg_buf, sizeof(scg_cg_buf));
  ASSERT_GT(cg_enc.encoded, 0);
  ASN_STRUCT_FREE(asn_DEF_NR_CellGroupConfig, scg_cg);

  auto *inner_reconf = static_cast<NR_RRCReconfiguration_t *>(calloc_or_fail(1, sizeof(NR_RRCReconfiguration_t)));
  inner_reconf->rrc_TransactionIdentifier = 1;
  inner_reconf->criticalExtensions.present = NR_RRCReconfiguration__criticalExtensions_PR_rrcReconfiguration;
  inner_reconf->criticalExtensions.choice.rrcReconfiguration =
      static_cast<NR_RRCReconfiguration_IEs_t *>(calloc_or_fail(1, sizeof(NR_RRCReconfiguration_IEs_t)));
  inner_reconf->criticalExtensions.choice.rrcReconfiguration->secondaryCellGroup =
      static_cast<OCTET_STRING_t *>(calloc_or_fail(1, sizeof(OCTET_STRING_t)));
  OCTET_STRING_fromBuf(inner_reconf->criticalExtensions.choice.rrcReconfiguration->secondaryCellGroup,
                       reinterpret_cast<const char *>(scg_cg_buf),
                       (cg_enc.encoded + 7) / 8);
  uint8_t inner_buf[1024] = {};
  const asn_enc_rval_t inner_enc =
      uper_encode_to_buffer(&asn_DEF_NR_RRCReconfiguration, nullptr, inner_reconf, inner_buf, sizeof(inner_buf));
  ASSERT_GT(inner_enc.encoded, 0);
  ASN_STRUCT_FREE(asn_DEF_NR_RRCReconfiguration, inner_reconf);

  auto *rbc2 = static_cast<NR_RadioBearerConfig_t *>(calloc_or_fail(1, sizeof(NR_RadioBearerConfig_t)));
  rbc2->securityConfig = static_cast<NR_SecurityConfig_t *>(calloc_or_fail(1, sizeof(NR_SecurityConfig_t)));
  rbc2->securityConfig->keyToUse = static_cast<long *>(calloc_or_fail(1, sizeof(long)));
  *rbc2->securityConfig->keyToUse = NR_SecurityConfig__keyToUse_secondary;
  rbc2->srb_ToAddModList = static_cast<NR_SRB_ToAddModList_t *>(calloc_or_fail(1, sizeof(NR_SRB_ToAddModList_t)));
  auto *srb3 = static_cast<NR_SRB_ToAddMod_t *>(calloc_or_fail(1, sizeof(NR_SRB_ToAddMod_t)));
  srb3->srb_Identity = 3;
  ASN_SEQUENCE_ADD(&rbc2->srb_ToAddModList->list, srb3);
  uint8_t rbc2_buf[256] = {};
  const asn_enc_rval_t rbc2_enc =
      uper_encode_to_buffer(&asn_DEF_NR_RadioBearerConfig, nullptr, rbc2, rbc2_buf, sizeof(rbc2_buf));
  ASSERT_GT(rbc2_enc.encoded, 0);
  ASN_STRUCT_FREE(asn_DEF_NR_RadioBearerConfig, rbc2);

  auto *outer = static_cast<NR_RRCReconfiguration_t *>(calloc_or_fail(1, sizeof(NR_RRCReconfiguration_t)));
  outer->rrc_TransactionIdentifier = 3;
  outer->criticalExtensions.present = NR_RRCReconfiguration__criticalExtensions_PR_rrcReconfiguration;
  auto *ies = static_cast<NR_RRCReconfiguration_IEs_t *>(calloc_or_fail(1, sizeof(NR_RRCReconfiguration_IEs_t)));
  outer->criticalExtensions.choice.rrcReconfiguration = ies;
  auto *v1530 = static_cast<NR_RRCReconfiguration_v1530_IEs_t *>(calloc_or_fail(1, sizeof(NR_RRCReconfiguration_v1530_IEs_t)));
  ies->nonCriticalExtension = v1530;
  auto *v1540 = static_cast<NR_RRCReconfiguration_v1540_IEs_t *>(calloc_or_fail(1, sizeof(NR_RRCReconfiguration_v1540_IEs_t)));
  v1530->nonCriticalExtension = v1540;
  auto *v1560 = static_cast<NR_RRCReconfiguration_v1560_IEs_t *>(calloc_or_fail(1, sizeof(NR_RRCReconfiguration_v1560_IEs_t)));
  v1540->nonCriticalExtension = v1560;
  v1560->radioBearerConfig2 = static_cast<OCTET_STRING_t *>(calloc_or_fail(1, sizeof(OCTET_STRING_t)));
  OCTET_STRING_fromBuf(v1560->radioBearerConfig2, reinterpret_cast<const char *>(rbc2_buf), (rbc2_enc.encoded + 7) / 8);
  v1560->mrdc_SecondaryCellGroupConfig =
      static_cast<NR_SetupRelease_MRDC_SecondaryCellGroupConfig_t *>(
          calloc_or_fail(1, sizeof(NR_SetupRelease_MRDC_SecondaryCellGroupConfig_t)));
  v1560->mrdc_SecondaryCellGroupConfig->present = NR_SetupRelease_MRDC_SecondaryCellGroupConfig_PR_setup;
  auto *mrdc_setup =
      static_cast<NR_MRDC_SecondaryCellGroupConfig_t *>(calloc_or_fail(1, sizeof(NR_MRDC_SecondaryCellGroupConfig_t)));
  mrdc_setup->mrdc_SecondaryCellGroup.present = NR_MRDC_SecondaryCellGroupConfig__mrdc_SecondaryCellGroup_PR_nr_SCG;
  OCTET_STRING_fromBuf(
      &mrdc_setup->mrdc_SecondaryCellGroup.choice.nr_SCG, reinterpret_cast<const char *>(inner_buf), (inner_enc.encoded + 7) / 8);
  v1560->mrdc_SecondaryCellGroupConfig->choice.setup = mrdc_setup;

  nr_rrc_iab_process_reconfiguration(rrc_, outer, 0);
  ASN_STRUCT_FREE(asn_DEF_NR_RRCReconfiguration, outer);

  // MCG PCell preserved; SRB3 established; SCG CellGroupConfig routed to mac_nf_scg_
  EXPECT_EQ(rrc_->phyCellID, 1);
  EXPECT_EQ(rrc_->arfcn_ssb, 632628L);
  EXPECT_EQ(rrc_->Srb[3], RB_ESTABLISHED);
  EXPECT_TRUE(rrc_->active_RLC_entity_scg[2]);
  EXPECT_EQ(pollNotifiedFIFO(&mac_nf_), nullptr);

  notifiedFIFO_elt_t *scg_elt = pollNotifiedFIFO(&mac_nf_scg_);
  ASSERT_NE(scg_elt, nullptr);
  auto *scg_msg = static_cast<nr_mac_rrc_message_t *>(NotifiedFifoData(scg_elt));
  ASSERT_EQ(scg_msg->payload_type, NR_MAC_RRC_CONFIG_CG);
  ASSERT_NE(scg_msg->payload.config_cg.cellGroupConfig, nullptr);

  nr_rrc_mac_config_req_cg(1,
                           0,
                           scg_msg->payload.config_cg.hfn,
                           scg_msg->payload.config_cg.frame,
                           scg_msg->payload.config_cg.cellGroupConfig,
                           scg_msg->payload.config_cg.UE_NR_Capability);
  ASN_STRUCT_FREE(asn_DEF_NR_CellGroupConfig, scg_msg->payload.config_cg.cellGroupConfig);
  delNotifiedFIFO_elt(scg_elt);

  EXPECT_EQ(mac_scg_->state, UE_NOT_SYNC_RECONF);
  EXPECT_EQ(mac_scg_->physCellId, 10);
  EXPECT_EQ(mac_scg_->crnti, 0x4601);
  EXPECT_NE(mac_scg_->current_DL_BWP, nullptr);
  EXPECT_NE(mac_scg_->current_UL_BWP, nullptr);
  EXPECT_GE(nr_mac_find_bh_lc_idx(mac_scg_, 320), 0);

  // Simulate UE 1 MIB arrival -> transitions UE_NOT_SYNC_RECONF -> UE_PERFORMING_RA
  NR_MIB_t mib = {};
  uint8_t sfn_byte = 0x10;
  init_bit_string(&mib.systemFrameNumber, &sfn_byte, 1, 2);
  mib.subCarrierSpacingCommon = NR_MIB__subCarrierSpacingCommon_scs30or120;
  mib.ssb_SubcarrierOffset = 0;
  mib.dmrs_TypeA_Position = NR_MIB__dmrs_TypeA_Position_pos2;
  mib.cellBarred = NR_MIB__cellBarred_notBarred;
  mib.intraFreqReselection = NR_MIB__intraFreqReselection_allowed;
  nr_rrc_mac_config_req_mib(1, 0, &mib, false);
  free(mib.systemFrameNumber.buf);
  EXPECT_EQ(mac_scg_->state, UE_PERFORMING_RA);

  nr_rrc_mac_config_req_reset(1, GO_TO_NRDC_IDLE);
  EXPECT_EQ(mac_scg_->state, UE_NRDC_IDLE);
  asn1cFreeStruc(asn_DEF_NR_UE_NR_Capability, rrc_->UECap.UE_NR_Capability);
  rrc_->as_security_activated = false;
  nr_pdcp_release_srb(rrc_->ue_id, 3);
  rrc_->Srb[1] = RB_NOT_PRESENT;
  rrc_->Srb[2] = RB_NOT_PRESENT;
  rrc_->Srb[3] = RB_NOT_PRESENT;
  rrc_->nrRrcState = RRC_STATE_IDLE_NR;
}

/*
 * Phase 8 (REQ-IAB-NRDC-001): SCG iab-IP-AddressConfigurationList-r16 entry delivered
 * inside an outer cg_id == 0 MN RRCReconfiguration (before nrdc_scg_active turns true)
 * MUST NOT overwrite primary MCG f1c_ipv4_be / f1u_ipv4_be / donor_bap_address.
 */
TEST_F(DurantaIabM2Test, NrdcOuterCg0ScgIpDoesNotOverwriteMcgIpOrDonor)
{
  char tmp_dir[] = "/tmp/nr_rrc_p8_cg0_ip_XXXXXX";
  ASSERT_NE(mkdtemp(tmp_dir), nullptr);
  char uds_path[108] = {};
  snprintf(uds_path, sizeof(uds_path), "%s/s.sock", tmp_dir);

  nr_bap_ipsec_config_t ipsec_cfg = {};
  ipsec_cfg.enabled = true;
  ipsec_cfg.dry_run_no_netlink = true;
  ipsec_cfg.spi_base = 600u;
  snprintf(ipsec_cfg.backend, sizeof(ipsec_cfg.backend), "xfrm");
  snprintf(ipsec_cfg.psk_hex, sizeof(ipsec_cfg.psk_hex), "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90");
  snprintf(ipsec_cfg.cu_cp_addr, sizeof(ipsec_cfg.cu_cp_addr), "10.53.1.10");
  snprintf(ipsec_cfg.cu_up_addr, sizeof(ipsec_cfg.cu_up_addr), "10.53.2.11");
  nr_rrc_set_iab_ipsec_config(0, &ipsec_cfg);
  nr_rrc_set_iab_mt_mode(0, true, false, false);
  nr_rrc_set_iab_nrdc_config(0, true, 20, true);
  nr_rrc_set_iab_ipc_uds_path(0, uds_path);

  auto add_ip_cfg = [](NR_IAB_IP_AddressConfigurationList_r16_t *list_container,
                       long idx,
                       const uint8_t ipv4[4],
                       long usage,
                       uint16_t donor_bap) {
    auto *ip_cfg =
        static_cast<NR_IAB_IP_AddressConfiguration_r16_t *>(calloc_or_fail(1, sizeof(NR_IAB_IP_AddressConfiguration_r16_t)));
    ip_cfg->iab_IP_AddressIndex_r16 = idx;
    ip_cfg->iab_IP_Address_r16 = static_cast<NR_IAB_IP_Address_r16_t *>(calloc_or_fail(1, sizeof(NR_IAB_IP_Address_r16_t)));
    ip_cfg->iab_IP_Address_r16->present = NR_IAB_IP_Address_r16_PR_iPv4_Address_r16;
    init_bit_string(&ip_cfg->iab_IP_Address_r16->choice.iPv4_Address_r16, ipv4, 4, 0);
    ip_cfg->iab_IP_Usage_r16 = static_cast<long *>(calloc_or_fail(1, sizeof(long)));
    *ip_cfg->iab_IP_Usage_r16 = usage;
    const uint8_t donor_b[2] = {static_cast<uint8_t>((donor_bap >> 2) & 0xff),
                                static_cast<uint8_t>((donor_bap & 0x3) << 6)};
    ip_cfg->iab_donor_DU_BAP_Address_r16 = static_cast<BIT_STRING_t *>(calloc_or_fail(1, sizeof(BIT_STRING_t)));
    init_bit_string(ip_cfg->iab_donor_DU_BAP_Address_r16, donor_b, 2, 6);
    ASN_SEQUENCE_ADD(&list_container->iab_IP_AddressToAddModList_r16->list, ip_cfg);
  };

  // 1) Initial MCG RRCReconfiguration: idx=1 10.53.3.10 (f1-C) + idx=2 10.53.3.11 (f1-U), donor=0x001
  const uint8_t mt_bap[2] = {0x00, 0x80}; /* 0x002 */
  const uint8_t mcg_peer_b[2] = {0x00, 0x40}; /* 0x001 */
  const uint8_t path0_b[2] = {0x00, 0x00};
  const uint8_t ch1_b[2] = {0x00, 0x01};
  auto *r_mcg = static_cast<NR_RRCReconfiguration_t *>(calloc_or_fail(1, sizeof(NR_RRCReconfiguration_t)));
  r_mcg->rrc_TransactionIdentifier = 1;
  r_mcg->criticalExtensions.present = NR_RRCReconfiguration__criticalExtensions_PR_rrcReconfiguration;
  auto *ies1 = static_cast<NR_RRCReconfiguration_IEs_t *>(calloc_or_fail(1, sizeof(NR_RRCReconfiguration_IEs_t)));
  r_mcg->criticalExtensions.choice.rrcReconfiguration = ies1;
  auto *v1530_1 = static_cast<NR_RRCReconfiguration_v1530_IEs_t *>(calloc_or_fail(1, sizeof(NR_RRCReconfiguration_v1530_IEs_t)));
  ies1->nonCriticalExtension = v1530_1;
  auto *v1540_1 = static_cast<NR_RRCReconfiguration_v1540_IEs_t *>(calloc_or_fail(1, sizeof(NR_RRCReconfiguration_v1540_IEs_t)));
  v1530_1->nonCriticalExtension = v1540_1;
  auto *v1560_1 = static_cast<NR_RRCReconfiguration_v1560_IEs_t *>(calloc_or_fail(1, sizeof(NR_RRCReconfiguration_v1560_IEs_t)));
  v1540_1->nonCriticalExtension = v1560_1;
  auto *v1610_1 = static_cast<NR_RRCReconfiguration_v1610_IEs_t *>(calloc_or_fail(1, sizeof(NR_RRCReconfiguration_v1610_IEs_t)));
  v1560_1->nonCriticalExtension = v1610_1;
  v1610_1->bap_Config_r16 = static_cast<NR_SetupRelease_BAP_Config_r16_t *>(calloc_or_fail(1, sizeof(NR_SetupRelease_BAP_Config_r16_t)));
  v1610_1->bap_Config_r16->present = NR_SetupRelease_BAP_Config_r16_PR_setup;
  auto *bap1 = static_cast<NR_BAP_Config_r16_t *>(calloc_or_fail(1, sizeof(NR_BAP_Config_r16_t)));
  v1610_1->bap_Config_r16->choice.setup = bap1;
  bap1->bap_Address_r16 = static_cast<BIT_STRING_t *>(calloc_or_fail(1, sizeof(BIT_STRING_t)));
  init_bit_string(bap1->bap_Address_r16, mt_bap, 2, 6);
  bap1->defaultUL_BAP_RoutingID_r16 = static_cast<NR_BAP_RoutingID_r16_t *>(calloc_or_fail(1, sizeof(NR_BAP_RoutingID_r16_t)));
  init_bit_string(&bap1->defaultUL_BAP_RoutingID_r16->bap_Address_r16, mcg_peer_b, 2, 6);
  init_bit_string(&bap1->defaultUL_BAP_RoutingID_r16->bap_PathId_r16, path0_b, 2, 6);
  bap1->defaultUL_BH_RLC_Channel_r16 = static_cast<NR_BH_RLC_ChannelID_r16_t *>(calloc_or_fail(1, sizeof(NR_BH_RLC_ChannelID_r16_t)));
  init_bit_string(bap1->defaultUL_BH_RLC_Channel_r16, ch1_b, 2, 0);
  v1610_1->iab_IP_AddressConfigurationList_r16 =
      static_cast<NR_IAB_IP_AddressConfigurationList_r16_t *>(calloc_or_fail(1, sizeof(NR_IAB_IP_AddressConfigurationList_r16_t)));
  v1610_1->iab_IP_AddressConfigurationList_r16->iab_IP_AddressToAddModList_r16 =
      static_cast<decltype(v1610_1->iab_IP_AddressConfigurationList_r16->iab_IP_AddressToAddModList_r16)>(
          calloc_or_fail(1, sizeof(*v1610_1->iab_IP_AddressConfigurationList_r16->iab_IP_AddressToAddModList_r16)));
  const uint8_t ip_3_10_b[4] = {10, 53, 3, 10};
  const uint8_t ip_3_11_b[4] = {10, 53, 3, 11};
  const uint8_t ip_4_10_b[4] = {10, 53, 4, 10};
  add_ip_cfg(v1610_1->iab_IP_AddressConfigurationList_r16, 1, ip_3_10_b, NR_IAB_IP_Usage_r16_f1_C, 0x001u);
  add_ip_cfg(v1610_1->iab_IP_AddressConfigurationList_r16, 2, ip_3_11_b, NR_IAB_IP_Usage_r16_f1_U, 0x001u);

  nr_rrc_iab_process_reconfiguration(rrc_, r_mcg, 0);
  ASN_STRUCT_FREE(asn_DEF_NR_RRCReconfiguration, r_mcg);

  uint32_t exp_mcg_f1c = 0, exp_mcg_f1u = 0, exp_scg_ip = 0;
  ASSERT_EQ(inet_pton(AF_INET, "10.53.3.10", &exp_mcg_f1c), 1);
  ASSERT_EQ(inet_pton(AF_INET, "10.53.3.11", &exp_mcg_f1u), 1);
  ASSERT_EQ(inet_pton(AF_INET, "10.53.4.10", &exp_scg_ip), 1);
  EXPECT_EQ(rrc_->iab_ctx.f1c_ipv4_be, exp_mcg_f1c);
  EXPECT_EQ(rrc_->iab_ctx.f1u_ipv4_be, exp_mcg_f1u);
  EXPECT_EQ(rrc_->iab_ctx.donor_bap_address, 0x001u);
  EXPECT_FALSE(rrc_->iab_ctx.nrdc_scg_active);

  // 2) MN NR-DC RRCReconfiguration at cg_id == 0 (BEFORE nrdc_scg_active turns true!) carrying SCG IP 10.53.4.10 (donor=0x00a)
  auto *r_nrdc = static_cast<NR_RRCReconfiguration_t *>(calloc_or_fail(1, sizeof(NR_RRCReconfiguration_t)));
  r_nrdc->rrc_TransactionIdentifier = 2;
  r_nrdc->criticalExtensions.present = NR_RRCReconfiguration__criticalExtensions_PR_rrcReconfiguration;
  auto *ies2 = static_cast<NR_RRCReconfiguration_IEs_t *>(calloc_or_fail(1, sizeof(NR_RRCReconfiguration_IEs_t)));
  r_nrdc->criticalExtensions.choice.rrcReconfiguration = ies2;
  auto *v1530_2 = static_cast<NR_RRCReconfiguration_v1530_IEs_t *>(calloc_or_fail(1, sizeof(NR_RRCReconfiguration_v1530_IEs_t)));
  ies2->nonCriticalExtension = v1530_2;
  auto *v1540_2 = static_cast<NR_RRCReconfiguration_v1540_IEs_t *>(calloc_or_fail(1, sizeof(NR_RRCReconfiguration_v1540_IEs_t)));
  v1530_2->nonCriticalExtension = v1540_2;
  auto *v1560_2 = static_cast<NR_RRCReconfiguration_v1560_IEs_t *>(calloc_or_fail(1, sizeof(NR_RRCReconfiguration_v1560_IEs_t)));
  v1540_2->nonCriticalExtension = v1560_2;
  auto *v1610_2 = static_cast<NR_RRCReconfiguration_v1610_IEs_t *>(calloc_or_fail(1, sizeof(NR_RRCReconfiguration_v1610_IEs_t)));
  v1560_2->nonCriticalExtension = v1610_2;
  v1610_2->iab_IP_AddressConfigurationList_r16 =
      static_cast<NR_IAB_IP_AddressConfigurationList_r16_t *>(calloc_or_fail(1, sizeof(NR_IAB_IP_AddressConfigurationList_r16_t)));
  v1610_2->iab_IP_AddressConfigurationList_r16->iab_IP_AddressToAddModList_r16 =
      static_cast<decltype(v1610_2->iab_IP_AddressConfigurationList_r16->iab_IP_AddressToAddModList_r16)>(
          calloc_or_fail(1, sizeof(*v1610_2->iab_IP_AddressConfigurationList_r16->iab_IP_AddressToAddModList_r16)));
  add_ip_cfg(v1610_2->iab_IP_AddressConfigurationList_r16, 3, ip_4_10_b, NR_IAB_IP_Usage_r16_spare, 0x00au);

  nr_rrc_iab_process_reconfiguration(rrc_, r_nrdc, 0);
  ASN_STRUCT_FREE(asn_DEF_NR_RRCReconfiguration, r_nrdc);

  // MCG anchor MUST remain untouched; SCG fields + oaibap0 + IPsec SAs populated cleanly
  EXPECT_EQ(rrc_->iab_ctx.f1c_ipv4_be, exp_mcg_f1c);
  EXPECT_EQ(rrc_->iab_ctx.f1u_ipv4_be, exp_mcg_f1u);
  EXPECT_EQ(rrc_->iab_ctx.donor_bap_address, 0x001u);
  EXPECT_FALSE(rrc_->iab_ctx.ipc_mt_update_pending);
  EXPECT_TRUE(rrc_->iab_ctx.has_scg_f1c_ipv4);
  EXPECT_EQ(rrc_->iab_ctx.scg_f1c_ipv4_be, exp_scg_ip);
  EXPECT_EQ(rrc_->iab_ctx.scg_f1u_ipv4_be, exp_scg_ip);
  EXPECT_EQ(rrc_->iab_ctx.scg_donor_bap_address, 0x00au);
  EXPECT_EQ(rrc_->iab_ctx.ipsec_state.num_installed, 8u);

  nr_rrc_iab_teardown(rrc_);
  rmdir(tmp_dir);
}

/*
 * Stage B2 (REQ-IAB-NRDC-001): Cross-donor MCG (0x001) cut when ONLY (dst=0x00a, path=1)->0x00a
 * SCG route is active:
 *  - nr_bap_entity_has_alternate_up_path(0x001) returns true,
 *  - IAB_IPC_BH_RLF_DETECTED is suppressed,
 *  - MCGFailureInformation-r16 sent over SCG SRB3 (mcg_failure_sent == true),
 *  - T310 stopped & T311 NOT started (zero RRCReestablishment / oaibap0 intact),
 *  - F1-C/F1-U UL traffic reroutes to next_hop=0x00a / peer_cg_ue_id[0x00a] == 1.
 */
TEST_F(DurantaIabM2Test, NrdcStageB2McgCutCrossDonorSrb3AndNoReestablishment)
{
  char tmp_dir[] = "/tmp/nr_rrc_p8_b2_XXXXXX";
  ASSERT_NE(mkdtemp(tmp_dir), nullptr);
  char uds_path[108] = {};
  snprintf(uds_path, sizeof(uds_path), "%s/s.sock", tmp_dir);

  nr_rrc_set_iab_mt_mode(0, true, false, false);
  nr_rrc_set_iab_nrdc_config(0, true, 20, true);
  nr_rrc_set_iab_ipc_uds_path(0, uds_path);

  rrc_->nrRrcState = RRC_STATE_CONNECTED_NR;
  rrc_->as_security_activated = true;
  rrc_->Srb[1] = RB_ESTABLISHED;
  rrc_->Srb[2] = RB_ESTABLISHED;
  rrc_->Srb[3] = RB_ESTABLISHED;
  nr_timer_setup(&rrc_->timers_and_constants.T310, 1000, 10);
  nr_timer_start(&rrc_->timers_and_constants.T310);

  nr_bap_entity_config_t cfg = {};
  cfg.role = NR_BAP_ROLE_IAB_MT;
  cfg.local_bap_address = 0x002u;
  cfg.has_default_ul = true;
  cfg.default_ul_routing_id = {0x001u, 0u};
  cfg.default_ul_next_hop = 0x001u;
  cfg.default_ul_bh_rlc_ch = 1u;
  cfg.bap_ctrl_pdu_ch = 1u;
  ASSERT_EQ(nr_bap_entity_init(&rrc_->iab_ctx.bap_entity, &cfg, &rrc_->iab_ctx.bap_cbs), 0);
  rrc_->iab_ctx.bap_initialized = true;
  rrc_->iab_ctx.local_bap_address = 0x002u;
  rrc_->iab_ctx.peer_bap_address = 0x001u;
  rrc_->iab_ctx.donor_bap_address = 0x001u;
  rrc_->iab_ctx.nrdc_scg_active = true;
  rrc_->iab_ctx.scg_donor_bap_address = 0x00au;
  rrc_->iab_ctx.scg_peer_bap_address = 0x00au;
  rrc_->iab_ctx.scg_ul_path_id = 1u;
  rrc_->iab_ctx.scg_ul_bh_rlc_ch = 1u;
  atomic_store_explicit(&rrc_->iab_ctx.peer_cg_ue_id[0x001u], 0u, std::memory_order_release);
  atomic_store_explicit(&rrc_->iab_ctx.peer_cg_ue_id[0x00au], 1u, std::memory_order_release);

  const nr_bap_routing_id_t rid_mcg = {0x001u, 0u};
  const nr_bap_routing_id_t rid_scg = {0x00au, 1u};
  ASSERT_EQ(nr_bap_entity_add_route(&rrc_->iab_ctx.bap_entity, &rid_mcg, 0x001u), 0);
  ASSERT_EQ(nr_bap_entity_configure_secondary_ul(&rrc_->iab_ctx.bap_entity, &rid_scg, 0x00au, 1u), 0);
  ASSERT_EQ(nr_rlc_add_bh_rlc_channel(1, 1, 320, 0x00au, nullptr, &rrc_->iab_ctx.bap_entity, 0), 0);

  nr_bap_traffic_map_entry_t tmap = {};
  ASSERT_EQ(inet_pton(AF_INET, "10.53.1.10", tmap.dst_ip.bytes), 1);
  tmap.dst_ip.is_ipv6 = false;
  tmap.dst_ip.prefix_len = 32u;
  tmap.routing_id = rid_mcg;
  tmap.next_hop = 0x001u;
  tmap.egress_ch = 1u;
  tmap.valid = true;
  ASSERT_EQ(nr_bap_entity_add_traffic_map_ip(&rrc_->iab_ctx.bap_entity, &tmap), 0);

  // Connect raw UDS client and replay exact F1AP BAPMappingConfiguration BAP_ROUTE_CFG sequence:
  // (0x001, path=1) -> 0x00a, (0x00a, path=0) -> 0x00a, (0x00a, path=1) -> 0x00a
  ASSERT_TRUE(rrc_->iab_ctx.ipc_initialized);
  const int cfd = socket(AF_UNIX, SOCK_SEQPACKET, 0);
  ASSERT_GE(cfd, 0);
  struct sockaddr_un addr = {};
  addr.sun_family = AF_UNIX;
  snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", uds_path);
  ASSERT_EQ(connect(cfd, reinterpret_cast<struct sockaddr *>(&addr), sizeof(addr)), 0);
  usleep(25000);

  auto send_bap_route_cfg = [&](uint16_t bap_addr, uint16_t path_id, uint16_t next_hop) {
    struct {
      iab_ipc_hdr_t hdr;
      iab_ipc_bap_route_cfg_t cfg;
    } __attribute__((packed)) wire = {};
    wire.hdr.magic = IAB_IPC_MAGIC;
    wire.hdr.version = IAB_IPC_VERSION;
    wire.hdr.msg_type = IAB_IPC_MSG_BAP_ROUTE_CFG;
    wire.hdr.payload_len = sizeof(wire.cfg);
    wire.cfg.bap_address = bap_addr;
    wire.cfg.bap_path_id = path_id;
    wire.cfg.next_hop_bap_address = next_hop;
    wire.cfg.is_remove = 0u;
    ASSERT_EQ(send(cfd, &wire, sizeof(wire), 0), static_cast<ssize_t>(sizeof(wire)));
  };
  send_bap_route_cfg(0x001u, 1u, 0x00au);
  send_bap_route_cfg(0x00au, 0u, 0x00au);
  send_bap_route_cfg(0x00au, 1u, 0x00au);

  const nr_bap_routing_id_t rid_scg0 = {0x00au, 0u};
  for (int i = 0; i < 40 && !nr_bap_entity_has_route_for_id(&rrc_->iab_ctx.bap_entity, &rid_scg0); ++i) {
    usleep(5000);
  }
  ASSERT_TRUE(nr_bap_entity_has_route_for_id(&rrc_->iab_ctx.bap_entity, &rid_scg0));

  size_t num_downstream = 99u;
  ASSERT_EQ(nr_bap_entity_get_peer_counts(&rrc_->iab_ctx.bap_entity, nullptr, &num_downstream), 0);
  EXPECT_EQ(num_downstream, 0u);

  // Verify cross-donor alternate UP parent detection BEFORE cut
  EXPECT_TRUE(nr_bap_entity_has_alternate_up_path(&rrc_->iab_ctx.bap_entity, 0x001u));

  // Cut MCG (0x001) via fast RLF tick (2 * 10ms = 20ms) and follow-up handle_rlf_detection()
  nr_rrc_iab_nrdc_fast_rlf_tick(rrc_, 0);
  EXPECT_FALSE(rrc_->iab_ctx.cg_link_failed[0]);
  nr_rrc_iab_nrdc_fast_rlf_tick(rrc_, 0);
  handle_rlf_detection(rrc_);

  EXPECT_TRUE(rrc_->iab_ctx.cg_link_failed[0]);
  EXPECT_FALSE(rrc_->iab_ctx.cg_link_failed[1]);
  EXPECT_TRUE(rrc_->iab_ctx.mcg_failure_sent);
  EXPECT_FALSE(nr_bap_atomic_load(&rrc_->iab_ctx.bap_entity.link_up[0x001u], nr_bap_mo_acquire));
  EXPECT_TRUE(nr_bap_atomic_load(&rrc_->iab_ctx.bap_entity.link_up[0x00au], nr_bap_mo_acquire));
  EXPECT_EQ(rrc_->iab_ctx.active_timing_cg_id.load(), 1u);
  EXPECT_FALSE(nr_timer_is_active(&rrc_->timers_and_constants.T311));
  EXPECT_FALSE(nr_timer_is_active(&rrc_->timers_and_constants.T310));
  EXPECT_EQ(atomic_load(&rrc_->iab_ctx.peer_cg_ue_id[0x00au]), 1u);

  // Drain IPC socket: SCG_STATUS may appear, BH_RLF MUST NOT appear
  bool saw_bh_rlf = false;
  bool saw_scg_status = false;
  struct pollfd pfd = {.fd = cfd, .events = POLLIN, .revents = 0};
  while (poll(&pfd, 1, 50) > 0) {
    uint8_t rx[512] = {};
    const ssize_t n = recv(cfd, rx, sizeof(rx), 0);
    if (n >= static_cast<ssize_t>(sizeof(iab_ipc_hdr_t))) {
      iab_ipc_hdr_t h = {};
      memcpy(&h, rx, sizeof(h));
      if (h.msg_type == IAB_IPC_MSG_BH_RLF_EVENT) {
        saw_bh_rlf = true;
      } else if (h.msg_type == IAB_IPC_MSG_SCG_STATUS) {
        saw_scg_status = true;
      }
    }
  }
  EXPECT_FALSE(saw_bh_rlf);
  EXPECT_TRUE(saw_scg_status);

  // Also verify UL F1-C packet for 10.53.1.10 succeeds over BAP without -EHOSTUNREACH (resolves via 0x00a)
  uint8_t pkt_f1c[28] = {0x45, 0x00, 0x00, 28, 0, 1, 0, 0, 64, 132, 0, 0, 10, 53, 3, 10, 10, 53, 1, 10};
  EXPECT_EQ(nr_bap_entity_handle_tx_sdu(&rrc_->iab_ctx.bap_entity, pkt_f1c, sizeof(pkt_f1c)), 0);
  EXPECT_EQ(rrc_->iab_ctx.bap_entity.stats.rerouted_pdus, 1u);

  close(cfd);
  nr_rlc_release_bh_rlc_channel(1, 320);
  rrc_->as_security_activated = false;
  rrc_->Srb[1] = RB_NOT_PRESENT;
  rrc_->Srb[2] = RB_NOT_PRESENT;
  rrc_->Srb[3] = RB_NOT_PRESENT;
  rrc_->nrRrcState = RRC_STATE_IDLE_NR;
  nr_rrc_iab_teardown(rrc_);
  rmdir(tmp_dir);
}

/*
 * Phase 8 (REQ-IAB-NRDC-001 + TS 33.501 Annex A.16): Verify S-KgNB derivation from
 * sk-Counter (FC = 0x79) before radioBearerConfig2 SRB3 setup, MCG keyToUse preservation,
 * and SRB3 MAC-I computation with S-KgNB-derived K_RRCint.
 */
TEST_F(DurantaIabM2Test, NrdcSKgNBAnnexA16DerivationAndSrb3SecurityIsolation)
{
  nr_rrc_set_iab_mt_mode(0, true, false, false);
  nr_rrc_set_iab_nrdc_config(0, true, 20, true);
  for (uint8_t i = 0; i < 32; ++i) {
    rrc_->kgnb[i] = i;
  }
  rrc_->cipheringAlgorithm = NR_CipheringAlgorithm_nea0;
  rrc_->integrityProtAlgorithm = NR_IntegrityProtAlgorithm_nia2;
  rrc_->keyToUse = NR_SecurityConfig__keyToUse_master;
  rrc_->as_security_activated = true;
  rrc_->nrRrcState = RRC_STATE_CONNECTED_NR;
  rrc_->Srb[1] = RB_ESTABLISHED;
  nr_pdcp_release_srb(rrc_->ue_id, 3);
  rrc_->Srb[3] = RB_NOT_PRESENT;

  // Encode radioBearerConfig2: keyToUse=secondary, NIA2/NEA0, SRB3
  auto *rb2 = static_cast<NR_RadioBearerConfig_t *>(calloc_or_fail(1, sizeof(NR_RadioBearerConfig_t)));
  rb2->securityConfig = static_cast<NR_SecurityConfig_t *>(calloc_or_fail(1, sizeof(NR_SecurityConfig_t)));
  rb2->securityConfig->keyToUse = static_cast<long *>(calloc_or_fail(1, sizeof(long)));
  *rb2->securityConfig->keyToUse = NR_SecurityConfig__keyToUse_secondary;
  rb2->securityConfig->securityAlgorithmConfig =
      static_cast<NR_SecurityAlgorithmConfig_t *>(calloc_or_fail(1, sizeof(NR_SecurityAlgorithmConfig_t)));
  rb2->securityConfig->securityAlgorithmConfig->cipheringAlgorithm = NR_CipheringAlgorithm_nea0;
  rb2->securityConfig->securityAlgorithmConfig->integrityProtAlgorithm =
      static_cast<NR_IntegrityProtAlgorithm_t *>(calloc_or_fail(1, sizeof(NR_IntegrityProtAlgorithm_t)));
  *rb2->securityConfig->securityAlgorithmConfig->integrityProtAlgorithm = NR_IntegrityProtAlgorithm_nia2;
  rb2->srb_ToAddModList = static_cast<NR_SRB_ToAddModList_t *>(calloc_or_fail(1, sizeof(NR_SRB_ToAddModList_t)));
  auto *srb3 = static_cast<NR_SRB_ToAddMod_t *>(calloc_or_fail(1, sizeof(NR_SRB_ToAddMod_t)));
  srb3->srb_Identity = 3;
  ASN_SEQUENCE_ADD(&rb2->srb_ToAddModList->list, srb3);

  uint8_t rb2_buf[128] = {};
  const asn_enc_rval_t rb2_enc = uper_encode_to_buffer(&asn_DEF_NR_RadioBearerConfig, nullptr, rb2, rb2_buf, sizeof(rb2_buf));
  ASSERT_GT(rb2_enc.encoded, 0);
  ASN_STRUCT_FREE(asn_DEF_NR_RadioBearerConfig, rb2);
  const size_t rb2_bytes = static_cast<size_t>((rb2_enc.encoded + 7) / 8);

  // Outer RRCReconfiguration with sk-Counter = 1 + radioBearerConfig2
  auto *reconf = static_cast<NR_RRCReconfiguration_t *>(calloc_or_fail(1, sizeof(NR_RRCReconfiguration_t)));
  reconf->rrc_TransactionIdentifier = 3;
  reconf->criticalExtensions.present = NR_RRCReconfiguration__criticalExtensions_PR_rrcReconfiguration;
  auto *ies = static_cast<NR_RRCReconfiguration_IEs_t *>(calloc_or_fail(1, sizeof(NR_RRCReconfiguration_IEs_t)));
  reconf->criticalExtensions.choice.rrcReconfiguration = ies;
  auto *v1530 = static_cast<NR_RRCReconfiguration_v1530_IEs_t *>(calloc_or_fail(1, sizeof(NR_RRCReconfiguration_v1530_IEs_t)));
  ies->nonCriticalExtension = v1530;
  auto *v1540 = static_cast<NR_RRCReconfiguration_v1540_IEs_t *>(calloc_or_fail(1, sizeof(NR_RRCReconfiguration_v1540_IEs_t)));
  v1530->nonCriticalExtension = v1540;
  auto *v1560 = static_cast<NR_RRCReconfiguration_v1560_IEs_t *>(calloc_or_fail(1, sizeof(NR_RRCReconfiguration_v1560_IEs_t)));
  v1540->nonCriticalExtension = v1560;
  v1560->sk_Counter = static_cast<long *>(calloc_or_fail(1, sizeof(long)));
  *v1560->sk_Counter = 1L;
  v1560->radioBearerConfig2 = static_cast<OCTET_STRING_t *>(calloc_or_fail(1, sizeof(OCTET_STRING_t)));
  OCTET_STRING_fromBuf(v1560->radioBearerConfig2, reinterpret_cast<const char *>(rb2_buf), static_cast<int>(rb2_bytes));

  nr_rrc_iab_process_reconfiguration(rrc_, reconf, 0);
  ASN_STRUCT_FREE(asn_DEF_NR_RRCReconfiguration, reconf);

  // 1) Verify TS 33.501 A.16 known-answer vector for (kgnb = 00..1f, sk_Counter = 1)
  static const uint8_t kExpectedSKgNB[32] = {
      0xa9, 0xe0, 0x2e, 0xe6, 0xa7, 0x0e, 0x01, 0x78, 0x18, 0xae, 0xaa, 0x0c, 0xcc, 0x32, 0xab, 0xca,
      0xba, 0x05, 0xd6, 0x5c, 0x91, 0x75, 0x5f, 0xda, 0x1e, 0x46, 0xbf, 0xf7, 0x5b, 0x84, 0x37, 0x3e,
  };
  ASSERT_TRUE(rrc_->has_s_kgnb);
  EXPECT_EQ(memcmp(rrc_->s_kgnb, kExpectedSKgNB, 32), 0);

  // 2) Verify MCG keyToUse/algorithms were NOT overwritten by radioBearerConfig2
  EXPECT_EQ(rrc_->keyToUse, NR_SecurityConfig__keyToUse_master);
  EXPECT_EQ(rrc_->cipheringAlgorithm, NR_CipheringAlgorithm_nea0);
  EXPECT_EQ(rrc_->integrityProtAlgorithm, NR_IntegrityProtAlgorithm_nia2);
  EXPECT_EQ(rrc_->Srb[3], RB_ESTABLISHED);

  // 3) Transmit a 3-byte MCGFailureInformation-r16 on SRB3 and verify MAC-I matches S-KgNB K_RRCint (NOT KgNB)
  std::vector<uint8_t> pdcp_pdu;
  auto capture_cb = +[](void *data, ue_id_t, int, char *buf, int size, int) {
    auto *out = static_cast<std::vector<uint8_t> *>(data);
    out->assign(reinterpret_cast<const uint8_t *>(buf), reinterpret_cast<const uint8_t *>(buf) + size);
  };
  uint8_t msg[3] = {0x12, 0x34, 0x56};
  ASSERT_TRUE(nr_pdcp_data_req_srb(rrc_->ue_id, 3, 0, sizeof(msg), msg, capture_cb, &pdcp_pdu));
  ASSERT_EQ(pdcp_pdu.size(), 2u + sizeof(msg) + 4u);

  auto compute_mac_i = [](const uint8_t key32[32], const uint8_t *pdu, size_t payload_plus_hdr, uint8_t out_mac[4]) {
    uint8_t krrcint[16] = {};
    const eia_alg_id_e alg = static_cast<eia_alg_id_e>(NR_IntegrityProtAlgorithm_nia2);
    nr_derive_key(RRC_INT_ALG, NR_IntegrityProtAlgorithm_nia2, key32, krrcint);
    stream_security_context_t *ctx = stream_integrity_init(alg, krrcint);
    nas_stream_cipher_t cipher = {};
    cipher.context = ctx;
    cipher.count = 0u;
    cipher.bearer = 3u - 1u;
    cipher.direction = SECU_DIRECTION_UPLINK;
    cipher.message = const_cast<uint8_t *>(pdu);
    cipher.blength = static_cast<uint32_t>(payload_plus_hdr * 8u);
    stream_compute_integrity(alg, &cipher, out_mac);
    stream_integrity_free(alg, ctx);
  };

  uint8_t mac_skgnb[4] = {}, mac_kgnb[4] = {};
  compute_mac_i(rrc_->s_kgnb, pdcp_pdu.data(), 2u + sizeof(msg), mac_skgnb);
  compute_mac_i(rrc_->kgnb, pdcp_pdu.data(), 2u + sizeof(msg), mac_kgnb);
  EXPECT_NE(memcmp(mac_skgnb, mac_kgnb, 4), 0);
  EXPECT_EQ(memcmp(pdcp_pdu.data() + 2u + sizeof(msg), mac_skgnb, 4), 0);

  nr_pdcp_release_srb(rrc_->ue_id, 3);
  rrc_->as_security_activated = false;
  rrc_->Srb[1] = RB_NOT_PRESENT;
  rrc_->Srb[3] = RB_NOT_PRESENT;
  rrc_->nrRrcState = RRC_STATE_IDLE_NR;
  nr_rrc_iab_teardown(rrc_);
  EXPECT_FALSE(rrc_->has_s_kgnb);
}

/*
 * Stage B2 Frame-628 regression test:
 * After MCG (0x001) fails over to SCG (0x00a), F1AP BAPMappingConfiguration triggers
 * PARENT_ROUTE_CFG(parent=0x00a, donor=0x001, path=0, ch=1, replace=1).
 * Verify:
 *  1) peer_bap_address stays 0x001 & CG 0 bh_ch_map[0].peer_bap_addr stays 0x001,
 *  2) PRE_BSR_TRIGGER targets mac_scg_ (UE 1), NEVER dead mac_ (UE 0),
 *  3) CG 0 delayed max-retx (0x001) NEVER marks SCG 0x00a DOWN and F1 UL keeps working.
 */
TEST_F(DurantaIabM2Test, NrdcStageB2PostCutParentRouteCfgPreBsrAndMcgRlcMaxRetx)
{
  char tmp_dir[] = "/tmp/nr_rrc_p8_f628_XXXXXX";
  ASSERT_NE(mkdtemp(tmp_dir), nullptr);
  char uds_path[108] = {};
  snprintf(uds_path, sizeof(uds_path), "%s/s.sock", tmp_dir);

  nr_rrc_set_iab_mt_mode(0, true, false, false);
  nr_rrc_set_iab_nrdc_config(0, true, 20, true);
  nr_rrc_set_iab_ipc_uds_path(0, uds_path);

  rrc_->nrRrcState = RRC_STATE_CONNECTED_NR;
  rrc_->as_security_activated = true;
  rrc_->Srb[1] = RB_ESTABLISHED;
  rrc_->Srb[2] = RB_ESTABLISHED;
  rrc_->Srb[3] = RB_ESTABLISHED;

  nr_bap_entity_config_t cfg = {};
  cfg.role = NR_BAP_ROLE_IAB_MT;
  cfg.local_bap_address = 0x002u;
  cfg.has_default_ul = true;
  cfg.default_ul_routing_id = {0x001u, 0u};
  cfg.default_ul_next_hop = 0x001u;
  cfg.default_ul_bh_rlc_ch = 1u;
  cfg.bap_ctrl_pdu_ch = 1u;
  ASSERT_EQ(nr_bap_entity_init(&rrc_->iab_ctx.bap_entity, &cfg, &rrc_->iab_ctx.bap_cbs), 0);
  rrc_->iab_ctx.bap_initialized = true;
  rrc_->iab_ctx.local_bap_address = 0x002u;
  rrc_->iab_ctx.peer_bap_address = 0x001u;
  rrc_->iab_ctx.donor_bap_address = 0x001u;
  rrc_->iab_ctx.default_ul_bh_rlc_ch = 1u;
  rrc_->iab_ctx.nrdc_scg_active = true;
  rrc_->iab_ctx.scg_donor_bap_address = 0x00au;
  rrc_->iab_ctx.scg_peer_bap_address = 0x00au;
  rrc_->iab_ctx.scg_ul_path_id = 1u;
  rrc_->iab_ctx.scg_ul_bh_rlc_ch = 1u;
  atomic_store_explicit(&rrc_->iab_ctx.peer_cg_ue_id[0x001u], 0u, std::memory_order_release);
  atomic_store_explicit(&rrc_->iab_ctx.peer_cg_ue_id[0x00au], 1u, std::memory_order_release);

  rrc_->iab_ctx.bh_ch_map[0] = {true, 1u, 320, 0x001u, 0u};
  rrc_->iab_ctx.bh_ch_map[1] = {true, 1u, 320, 0x00au, 1u};
  ASSERT_EQ(nr_rlc_add_bh_rlc_channel(0, 1, 320, 0x001u, nullptr, &rrc_->iab_ctx.bap_entity, 0), 0);
  ASSERT_EQ(nr_rlc_add_bh_rlc_channel(1, 1, 320, 0x00au, nullptr, &rrc_->iab_ctx.bap_entity, 0), 0);

  const nr_bap_routing_id_t rid_mcg = {0x001u, 0u};
  const nr_bap_routing_id_t rid_scg = {0x00au, 1u};
  ASSERT_EQ(nr_bap_entity_add_route(&rrc_->iab_ctx.bap_entity, &rid_mcg, 0x001u), 0);
  ASSERT_EQ(nr_bap_entity_add_route(&rrc_->iab_ctx.bap_entity, &rid_scg, 0x00au), 0);
  ASSERT_EQ(nr_bap_entity_configure_secondary_ul(&rrc_->iab_ctx.bap_entity, &rid_scg, 0x00au, 1u), 0);

  // Trigger MCG 20ms fast BH RLF
  nr_rrc_iab_nrdc_fast_rlf_tick(rrc_, 0);
  nr_rrc_iab_nrdc_fast_rlf_tick(rrc_, 0);
  ASSERT_TRUE(rrc_->iab_ctx.cg_link_failed[0]);
  ASSERT_FALSE(rrc_->iab_ctx.cg_link_failed[1]);

  ASSERT_TRUE(rrc_->iab_ctx.ipc_initialized);
  const int cfd = socket(AF_UNIX, SOCK_SEQPACKET, 0);
  ASSERT_GE(cfd, 0);
  struct sockaddr_un addr = {};
  addr.sun_family = AF_UNIX;
  snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", uds_path);
  ASSERT_EQ(connect(cfd, reinterpret_cast<struct sockaddr *>(&addr), sizeof(addr)), 0);
  usleep(25000);

  // 1) Replay post-cut PARENT_ROUTE_CFG (parent=0x00a, donor=0x001, path=0, ch=1, replace=1)
  struct {
    iab_ipc_hdr_t hdr;
    iab_ipc_parent_route_cfg_t cfg;
  } __attribute__((packed)) route_wire = {};
  route_wire.hdr.magic = IAB_IPC_MAGIC;
  route_wire.hdr.version = IAB_IPC_VERSION;
  route_wire.hdr.msg_type = IAB_IPC_MSG_PARENT_ROUTE_CFG;
  route_wire.hdr.payload_len = sizeof(route_wire.cfg);
  route_wire.cfg.parent_bap_address = 0x00au;
  route_wire.cfg.donor_bap_address = 0x001u;
  route_wire.cfg.default_ul_path_id = 0u;
  route_wire.cfg.default_ul_bh_rlc_ch = 1u;
  route_wire.cfg.replace_routes = 1u;
  ASSERT_EQ(send(cfd, &route_wire, sizeof(route_wire), 0), static_cast<ssize_t>(sizeof(route_wire)));

  nr_bap_entity_config_t cur_cfg = {};
  for (int i = 0; i < 40; ++i) {
    ASSERT_EQ(nr_bap_entity_get_cfg(&rrc_->iab_ctx.bap_entity, &cur_cfg), 0);
    if (cur_cfg.default_ul_next_hop == 0x00au)
      break;
    usleep(5000);
  }
  ASSERT_EQ(cur_cfg.default_ul_next_hop, 0x00au);
  EXPECT_EQ(rrc_->iab_ctx.peer_bap_address, 0x001u);
  EXPECT_EQ(rrc_->iab_ctx.bh_ch_map[0].peer_bap_addr, 0x001u);
  EXPECT_EQ(rrc_->iab_ctx.bh_ch_map[1].peer_bap_addr, 0x00au);
  EXPECT_EQ(atomic_load(&rrc_->iab_ctx.peer_cg_ue_id[0x00au]), 1u);

  // 2) Fire PRE_BSR_TRIGGER -> MUST dispatch to SCG mac_scg_ (UE 1), NEVER dead mac_ (UE 0)
  mac_->scheduling_info.preemptive_bsr_pending = false;
  mac_scg_->scheduling_info.preemptive_bsr_pending = false;
  struct {
    iab_ipc_hdr_t hdr;
    iab_ipc_pre_bsr_trigger_t trig;
  } __attribute__((packed)) bsr_wire = {};
  bsr_wire.hdr.magic = IAB_IPC_MAGIC;
  bsr_wire.hdr.version = IAB_IPC_VERSION;
  bsr_wire.hdr.msg_type = IAB_IPC_MSG_PRE_BSR_TRIGGER;
  bsr_wire.hdr.payload_len = sizeof(bsr_wire.trig);
  bsr_wire.trig.lcg_id = 2u;
  bsr_wire.trig.pending_bytes = 2048u;
  bsr_wire.trig.delay_budget_ms = 2u;
  ASSERT_EQ(send(cfd, &bsr_wire, sizeof(bsr_wire), 0), static_cast<ssize_t>(sizeof(bsr_wire)));
  for (int i = 0; i < 40 && !mac_scg_->scheduling_info.preemptive_bsr_pending; ++i) {
    usleep(5000);
  }
  EXPECT_TRUE(mac_scg_->scheduling_info.preemptive_bsr_pending);
  EXPECT_FALSE(mac_->scheduling_info.preemptive_bsr_pending);

  // 3) Simulate delayed CG 0 max-retx on bh_ch_map[0].peer_bap_addr (0x001) + NR_RRC_RLC_MAXRTX(gnb=0)
  ASSERT_EQ(nr_bap_entity_trigger_bh_rlf(&rrc_->iab_ctx.bap_entity, rrc_->iab_ctx.bh_ch_map[0].peer_bap_addr), 0);
  EXPECT_TRUE(nr_bap_atomic_load(&rrc_->iab_ctx.bap_entity.link_up[0x00au], std::memory_order_acquire));
  EXPECT_EQ(nr_bap_entity_get_bh_rlf_state(&rrc_->iab_ctx.bap_entity, 0x00au), NR_BAP_BH_RLF_NORMAL);
  EXPECT_FALSE(nr_timer_is_active(&rrc_->timers_and_constants.T311));

  // Verify UL traffic (F1-C 10.53.1.10 / ping) keeps forwarding over SCG 0x00a without error
  uint8_t pkt_ul[28] = {0x45, 0x00, 0x00, 28, 0, 1, 0, 0, 64, 132, 0, 0, 10, 53, 3, 10, 10, 53, 1, 10};
  EXPECT_EQ(nr_bap_entity_handle_tx_sdu(&rrc_->iab_ctx.bap_entity, pkt_ul, sizeof(pkt_ul)), 0);

  close(cfd);
  nr_rlc_release_bh_rlc_channel(0, 320);
  nr_rlc_release_bh_rlc_channel(1, 320);
  rrc_->as_security_activated = false;
  rrc_->Srb[1] = RB_NOT_PRESENT;
  rrc_->Srb[2] = RB_NOT_PRESENT;
  rrc_->Srb[3] = RB_NOT_PRESENT;
  rrc_->nrRrcState = RRC_STATE_IDLE_NR;
  nr_rrc_iab_teardown(rrc_);
  rmdir(tmp_dir);
}

/*
 * Stage C (REQ-IAB-NRDC-001 + IPsec): Subsequent nr_rrc_iab_maybe_publish_ipc() calls
 * (e.g. MT_UPDATE or SCG BAP/IP arrival) MUST NOT flush SCG 10.53.4.10 SAs when MCG
 * 10.53.3.10/10.53.3.11 + SCG 10.53.4.10 are both installed (num_installed remains 8).
 */
TEST_F(DurantaIabM2Test, NrdcIpsecPublishIpcDoesNotFlushScgPaths)
{
  char tmp_dir[] = "/tmp/nr_rrc_p8_ipsec_noflush_XXXXXX";
  ASSERT_NE(mkdtemp(tmp_dir), nullptr);
  char uds_path[108] = {};
  snprintf(uds_path, sizeof(uds_path), "%s/s.sock", tmp_dir);

  nr_bap_ipsec_config_t ipsec_cfg = {};
  ipsec_cfg.enabled = true;
  ipsec_cfg.dry_run_no_netlink = true;
  ipsec_cfg.spi_base = 700u;
  snprintf(ipsec_cfg.backend, sizeof(ipsec_cfg.backend), "xfrm");
  snprintf(ipsec_cfg.psk_hex, sizeof(ipsec_cfg.psk_hex), "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90");
  snprintf(ipsec_cfg.cu_cp_addr, sizeof(ipsec_cfg.cu_cp_addr), "10.53.1.10");
  snprintf(ipsec_cfg.cu_up_addr, sizeof(ipsec_cfg.cu_up_addr), "10.53.2.11");
  nr_rrc_set_iab_ipsec_config(0, &ipsec_cfg);
  nr_rrc_set_iab_mt_mode(0, true, false, false);
  nr_rrc_set_iab_nrdc_config(0, true, 20, true);
  nr_rrc_set_iab_ipc_uds_path(0, uds_path);
  ASSERT_TRUE(rrc_->iab_ctx.ipc_initialized);
  const int cfd = socket(AF_UNIX, SOCK_SEQPACKET, 0);
  ASSERT_GE(cfd, 0);
  struct sockaddr_un addr = {};
  addr.sun_family = AF_UNIX;
  snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", uds_path);
  ASSERT_EQ(connect(cfd, reinterpret_cast<struct sockaddr *>(&addr), sizeof(addr)), 0);
  usleep(25000);

  uint32_t mcg_f1c = 0, mcg_f1u = 0, scg_ip = 0;
  ASSERT_EQ(inet_pton(AF_INET, "10.53.3.10", &mcg_f1c), 1);
  ASSERT_EQ(inet_pton(AF_INET, "10.53.3.11", &mcg_f1u), 1);
  ASSERT_EQ(inet_pton(AF_INET, "10.53.4.10", &scg_ip), 1);

  nr_bap_entity_config_t bcfg = {};
  bcfg.role = NR_BAP_ROLE_IAB_MT;
  bcfg.local_bap_address = 0x002u;
  bcfg.has_default_ul = true;
  bcfg.default_ul_routing_id = {0x001u, 0u};
  bcfg.default_ul_next_hop = 0x001u;
  bcfg.default_ul_bh_rlc_ch = 1u;
  bcfg.bap_ctrl_pdu_ch = 1u;
  ASSERT_EQ(nr_bap_entity_init(&rrc_->iab_ctx.bap_entity, &bcfg, &rrc_->iab_ctx.bap_cbs), 0);
  rrc_->iab_ctx.bap_initialized = true;
  rrc_->iab_ctx.bap_address_configured = true;
  rrc_->iab_ctx.local_bap_address = 0x002u;
  rrc_->iab_ctx.peer_bap_address = 0x001u;
  rrc_->iab_ctx.donor_bap_address = 0x001u;
  rrc_->iab_ctx.default_ul_bh_rlc_ch = 1u;
  rrc_->iab_ctx.has_f1c_ipv4 = true;
  rrc_->iab_ctx.f1c_ipv4_be = mcg_f1c;
  rrc_->iab_ctx.has_f1u_ipv4 = true;
  rrc_->iab_ctx.f1u_ipv4_be = mcg_f1u;

  // Trigger initial MT_READY publish via empty RRCReconfiguration (calls nr_rrc_iab_maybe_publish_ipc)
  auto make_empty_reconf = [](long ti) {
    auto *r = static_cast<NR_RRCReconfiguration_t *>(calloc_or_fail(1, sizeof(NR_RRCReconfiguration_t)));
    r->rrc_TransactionIdentifier = ti;
    r->criticalExtensions.present = NR_RRCReconfiguration__criticalExtensions_PR_rrcReconfiguration;
    r->criticalExtensions.choice.rrcReconfiguration =
        static_cast<NR_RRCReconfiguration_IEs_t *>(calloc_or_fail(1, sizeof(NR_RRCReconfiguration_IEs_t)));
    r->criticalExtensions.choice.rrcReconfiguration->nonCriticalExtension =
        static_cast<NR_RRCReconfiguration_v1530_IEs_t *>(calloc_or_fail(1, sizeof(NR_RRCReconfiguration_v1530_IEs_t)));
    return r;
  };
  NR_RRCReconfiguration_t *r1 = make_empty_reconf(1);
  nr_rrc_iab_process_reconfiguration(rrc_, r1, 0);
  ASN_STRUCT_FREE(asn_DEF_NR_RRCReconfiguration, r1);
  ASSERT_TRUE(rrc_->iab_ctx.ipc_mt_ready_published);
  ASSERT_EQ(rrc_->iab_ctx.ipsec_state.num_installed, 4u);
  EXPECT_TRUE(nr_bap_ipsec_has_path(&rrc_->iab_ctx.ipsec_state, mcg_f1c, mcg_f1u));

  // Add SCG 10.53.4.10 path -> 8 ESP tunnels total
  rrc_->iab_ctx.nrdc_scg_active = true;
  rrc_->iab_ctx.scg_donor_bap_address = 0x00au;
  rrc_->iab_ctx.scg_peer_bap_address = 0x00au;
  rrc_->iab_ctx.has_scg_f1c_ipv4 = true;
  rrc_->iab_ctx.scg_f1c_ipv4_be = scg_ip;
  rrc_->iab_ctx.has_scg_f1u_ipv4 = true;
  rrc_->iab_ctx.scg_f1u_ipv4_be = scg_ip;
  ASSERT_EQ(nr_bap_ipsec_add_path(&rrc_->iab_ctx.ipsec_state, scg_ip, scg_ip), 0);
  ASSERT_EQ(rrc_->iab_ctx.ipsec_state.num_installed, 8u);
  EXPECT_TRUE(nr_bap_ipsec_has_path(&rrc_->iab_ctx.ipsec_state, mcg_f1c, mcg_f1u));
  EXPECT_TRUE(nr_bap_ipsec_has_path(&rrc_->iab_ctx.ipsec_state, scg_ip, scg_ip));

  // Subsequent MT_UPDATE publish MUST NOT flush SCG 10.53.4.10 tunnels!
  rrc_->iab_ctx.ipc_mt_update_pending = true;
  NR_RRCReconfiguration_t *r2 = make_empty_reconf(2);
  nr_rrc_iab_process_reconfiguration(rrc_, r2, 0);
  ASN_STRUCT_FREE(asn_DEF_NR_RRCReconfiguration, r2);
  EXPECT_FALSE(rrc_->iab_ctx.ipc_mt_update_pending);
  EXPECT_EQ(rrc_->iab_ctx.ipsec_state.num_installed, 8u);
  EXPECT_TRUE(nr_bap_ipsec_has_path(&rrc_->iab_ctx.ipsec_state, mcg_f1c, mcg_f1u));
  EXPECT_TRUE(nr_bap_ipsec_has_path(&rrc_->iab_ctx.ipsec_state, scg_ip, scg_ip));

  close(cfd);
  nr_rrc_iab_teardown(rrc_);
  rmdir(tmp_dir);
}

/*
 * Gate 2 Part B regressions:
 *  1) UL DSCP offload rule uses prefix_len=0 + DSCP={46,34,26} matching 10.53.2.11, and is refreshed
 *     AFTER mrdc-SecondaryCellGroupConfig sets scg_ul_path_id / SCG BH-RLC channel & SCG_STATUS order.
 *  2) NR_RRC_MAC_MSG3_IND(gnb_id=1) is gated strictly to gnb_id==0; stale NR_RRC_RLC_MAXRTX(gnb=1)
 *     after SCG release does NOT trigger MCG RLF / RRCReestablishment.
 *  3) Both-parents-failed (MCG fail then SCG fail) triggers RRCReestablishment instead of deadlocking;
 *     asymmetric MCG recovery clears cg_link_failed[0]/mcg_failure_sent, restores active_timing_cg_id=0
 *     and (0x001, 0)->0x001 default route, and re-enables TDM masks.
 *  4) Repeated SCG add/release via mrdc-SecondaryCellGroupConfig release & iab_IP_AddressToReleaseList_r16
 *     cleans SCG XFRM tunnels without flushing MCG SAs or leaking entries[].
 *  5) Single-RF TDM uses frame-spanning (frame*slots_per_frame + slot) % period contiguous windows and
 *     un-throttles SCG immediately when cg_link_failed[0] triggers.
 */
TEST_F(DurantaIabM2Test, Gate2NrdcDscpOffloadReleaseCleanupAsymmetricRecoveryAndTdm)
{
  char tmp_dir[] = "/tmp/nr_rrc_g2_partb_XXXXXX";
  ASSERT_NE(mkdtemp(tmp_dir), nullptr);
  char uds_path[108] = {};
  snprintf(uds_path, sizeof(uds_path), "%s/s.sock", tmp_dir);

  nr_bap_ipsec_config_t ipsec_cfg = {};
  ipsec_cfg.enabled = true;
  ipsec_cfg.dry_run_no_netlink = true;
  ipsec_cfg.spi_base = 3000u;
  snprintf(ipsec_cfg.backend, sizeof(ipsec_cfg.backend), "xfrm");
  snprintf(ipsec_cfg.psk_hex, sizeof(ipsec_cfg.psk_hex), "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90");
  snprintf(ipsec_cfg.cu_cp_addr, sizeof(ipsec_cfg.cu_cp_addr), "10.53.1.10");
  snprintf(ipsec_cfg.cu_up_addr, sizeof(ipsec_cfg.cu_up_addr), "10.53.2.11");
  nr_rrc_set_iab_ipsec_config(0, &ipsec_cfg);
  nr_rrc_set_iab_mt_mode(0, true, false, false);
  get_nrUE_params()->nrdc_enabled = 1;
  nr_rrc_set_iab_nrdc_config(0, true, 20, false); /* single-RF TDD TDM enabled */
  nr_rrc_set_iab_ipc_uds_path(0, uds_path);

  const int cfd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_NONBLOCK, 0);
  ASSERT_GE(cfd, 0);
  struct sockaddr_un addr = {};
  addr.sun_family = AF_UNIX;
  snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", uds_path);
  ASSERT_EQ(connect(cfd, reinterpret_cast<struct sockaddr *>(&addr), sizeof(addr)), 0);
  usleep(25000);

  rrc_->nrRrcState = RRC_STATE_CONNECTED_NR;
  rrc_->as_security_activated = true;
  rrc_->rnti = 0x4601;
  rrc_->Srb[1] = RB_ESTABLISHED;
  rrc_->Srb[2] = RB_ESTABLISHED;
  rrc_->Srb[3] = RB_ESTABLISHED;

  uint8_t kgnb_vec[32];
  for (size_t i = 0; i < sizeof(kgnb_vec); ++i)
    kgnb_vec[i] = static_cast<uint8_t>(i);
  memcpy(rrc_->kgnb, kgnb_vec, sizeof(kgnb_vec));

  // Helper to build MCG setup/addMod RRCReconfiguration
  auto make_mcg_reconf = [&]() {
    auto *r = static_cast<NR_RRCReconfiguration_t *>(calloc_or_fail(1, sizeof(NR_RRCReconfiguration_t)));
    r->rrc_TransactionIdentifier = 1;
    r->criticalExtensions.present = NR_RRCReconfiguration__criticalExtensions_PR_rrcReconfiguration;
    auto *ies = static_cast<NR_RRCReconfiguration_IEs_t *>(calloc_or_fail(1, sizeof(NR_RRCReconfiguration_IEs_t)));
    r->criticalExtensions.choice.rrcReconfiguration = ies;
    auto *v1530 = static_cast<NR_RRCReconfiguration_v1530_IEs_t *>(calloc_or_fail(1, sizeof(NR_RRCReconfiguration_v1530_IEs_t)));
    auto *v1540 = static_cast<NR_RRCReconfiguration_v1540_IEs_t *>(calloc_or_fail(1, sizeof(NR_RRCReconfiguration_v1540_IEs_t)));
    auto *v1560 = static_cast<NR_RRCReconfiguration_v1560_IEs_t *>(calloc_or_fail(1, sizeof(NR_RRCReconfiguration_v1560_IEs_t)));
    auto *v1610 = static_cast<NR_RRCReconfiguration_v1610_IEs_t *>(calloc_or_fail(1, sizeof(NR_RRCReconfiguration_v1610_IEs_t)));
    ies->nonCriticalExtension = v1530;
    v1530->nonCriticalExtension = v1540;
    v1540->nonCriticalExtension = v1560;
    v1560->nonCriticalExtension = v1610;

    v1610->bap_Config_r16 = static_cast<NR_SetupRelease_BAP_Config_r16_t *>(calloc_or_fail(1, sizeof(NR_SetupRelease_BAP_Config_r16_t)));
    v1610->bap_Config_r16->present = NR_SetupRelease_BAP_Config_r16_PR_setup;
    auto *bap = static_cast<NR_BAP_Config_r16_t *>(calloc_or_fail(1, sizeof(NR_BAP_Config_r16_t)));
    v1610->bap_Config_r16->choice.setup = bap;
    bap->bap_Address_r16 = static_cast<std::remove_pointer_t<decltype(bap->bap_Address_r16)> *>(
        calloc_or_fail(1, sizeof(*bap->bap_Address_r16)));
    const uint8_t bap2[2] = {0x00, 0x80}; /* 0x002 */
    init_bit_string(bap->bap_Address_r16, bap2, sizeof(bap2), 6);
    bap->defaultUL_BAP_RoutingID_r16 = static_cast<NR_BAP_RoutingID_r16_t *>(calloc_or_fail(1, sizeof(NR_BAP_RoutingID_r16_t)));
    const uint8_t d1[2] = {0x00, 0x40}; /* 0x001 */
    const uint8_t p0[2] = {0x00, 0x00}; /* 0 */
    init_bit_string(&bap->defaultUL_BAP_RoutingID_r16->bap_Address_r16, d1, sizeof(d1), 6);
    init_bit_string(&bap->defaultUL_BAP_RoutingID_r16->bap_PathId_r16, p0, sizeof(p0), 6);
    bap->defaultUL_BH_RLC_Channel_r16 = static_cast<std::remove_pointer_t<decltype(bap->defaultUL_BH_RLC_Channel_r16)> *>(
        calloc_or_fail(1, sizeof(*bap->defaultUL_BH_RLC_Channel_r16)));
    const uint8_t ch1[2] = {0x00, 0x01};
    init_bit_string(bap->defaultUL_BH_RLC_Channel_r16, ch1, sizeof(ch1), 0);

    v1610->iab_IP_AddressConfigurationList_r16 =
        static_cast<NR_IAB_IP_AddressConfigurationList_r16_t *>(calloc_or_fail(1, sizeof(NR_IAB_IP_AddressConfigurationList_r16_t)));
    using IpAddModListT = std::remove_pointer_t<decltype(v1610->iab_IP_AddressConfigurationList_r16->iab_IP_AddressToAddModList_r16)>;
    v1610->iab_IP_AddressConfigurationList_r16->iab_IP_AddressToAddModList_r16 =
        static_cast<IpAddModListT *>(calloc_or_fail(1, sizeof(IpAddModListT)));
    auto *ip1 = static_cast<NR_IAB_IP_AddressConfiguration_r16_t *>(calloc_or_fail(1, sizeof(NR_IAB_IP_AddressConfiguration_r16_t)));
    ip1->iab_IP_AddressIndex_r16 = 1;
    ip1->iab_IP_Address_r16 = static_cast<NR_IAB_IP_Address_r16_t *>(calloc_or_fail(1, sizeof(NR_IAB_IP_Address_r16_t)));
    ip1->iab_IP_Address_r16->present = NR_IAB_IP_Address_r16_PR_iPv4_Address_r16;
    const uint8_t ip_f1c[4] = {10, 53, 3, 10};
    init_bit_string(&ip1->iab_IP_Address_r16->choice.iPv4_Address_r16, ip_f1c, 4, 0);
    ip1->iab_IP_Usage_r16 = static_cast<long *>(calloc_or_fail(1, sizeof(long)));
    *ip1->iab_IP_Usage_r16 = NR_IAB_IP_Usage_r16_f1_C;
    ip1->iab_donor_DU_BAP_Address_r16 = static_cast<std::remove_pointer_t<decltype(ip1->iab_donor_DU_BAP_Address_r16)> *>(
        calloc_or_fail(1, sizeof(*ip1->iab_donor_DU_BAP_Address_r16)));
    init_bit_string(ip1->iab_donor_DU_BAP_Address_r16, d1, sizeof(d1), 6);
    ASN_SEQUENCE_ADD(&v1610->iab_IP_AddressConfigurationList_r16->iab_IP_AddressToAddModList_r16->list, ip1);

    auto *ip2 = static_cast<NR_IAB_IP_AddressConfiguration_r16_t *>(calloc_or_fail(1, sizeof(NR_IAB_IP_AddressConfiguration_r16_t)));
    ip2->iab_IP_AddressIndex_r16 = 2;
    ip2->iab_IP_Address_r16 = static_cast<NR_IAB_IP_Address_r16_t *>(calloc_or_fail(1, sizeof(NR_IAB_IP_Address_r16_t)));
    ip2->iab_IP_Address_r16->present = NR_IAB_IP_Address_r16_PR_iPv4_Address_r16;
    const uint8_t ip_f1u[4] = {10, 53, 3, 11};
    init_bit_string(&ip2->iab_IP_Address_r16->choice.iPv4_Address_r16, ip_f1u, 4, 0);
    ip2->iab_IP_Usage_r16 = static_cast<long *>(calloc_or_fail(1, sizeof(long)));
    *ip2->iab_IP_Usage_r16 = NR_IAB_IP_Usage_r16_f1_U;
    ip2->iab_donor_DU_BAP_Address_r16 = static_cast<std::remove_pointer_t<decltype(ip2->iab_donor_DU_BAP_Address_r16)> *>(
        calloc_or_fail(1, sizeof(*ip2->iab_donor_DU_BAP_Address_r16)));
    init_bit_string(ip2->iab_donor_DU_BAP_Address_r16, d1, sizeof(d1), 6);
    ASN_SEQUENCE_ADD(&v1610->iab_IP_AddressConfigurationList_r16->iab_IP_AddressToAddModList_r16->list, ip2);
    return r;
  };

  NR_RRCReconfiguration_t *rmcg = make_mcg_reconf();
  nr_rrc_iab_process_reconfiguration(rrc_, rmcg, 0);
  ASN_STRUCT_FREE(asn_DEF_NR_RRCReconfiguration, rmcg);
  ASSERT_EQ(rrc_->iab_ctx.ipsec_state.num_installed, 4u);

  // Build SCG addition (outer RRCReconfiguration carrying SCG IP 10.53.4.10 in v1610 + mrdc-SecondaryCellGroupConfig)
  auto make_scg_add_reconf = [&]() {
    // Inner SCG RRCReconfiguration: v1610 BAP_Config(0x00a, path=1, ch=1) + secondaryCellGroup(cg=1, BH ch=1)
    auto *scg_cg = static_cast<NR_CellGroupConfig_t *>(calloc_or_fail(1, sizeof(NR_CellGroupConfig_t)));
    scg_cg->cellGroupId = 1;
    scg_cg->ext2 = static_cast<std::remove_pointer_t<decltype(scg_cg->ext2)> *>(calloc_or_fail(1, sizeof(*scg_cg->ext2)));
    scg_cg->ext2->bh_RLC_ChannelToAddModList_r16 =
        static_cast<std::remove_pointer_t<decltype(scg_cg->ext2->bh_RLC_ChannelToAddModList_r16)> *>(
            calloc_or_fail(1, sizeof(*scg_cg->ext2->bh_RLC_ChannelToAddModList_r16)));
    auto *bh = static_cast<NR_BH_RLC_ChannelConfig_r16_t *>(calloc_or_fail(1, sizeof(NR_BH_RLC_ChannelConfig_r16_t)));
    const uint8_t ch1[2] = {0x00, 0x01};
    init_bit_string(&bh->bh_RLC_ChannelID_r16, ch1, sizeof(ch1), 0);
    bh->bh_LogicalChannelIdentity_r16 =
        static_cast<NR_BH_LogicalChannelIdentity_r16_t *>(calloc_or_fail(1, sizeof(NR_BH_LogicalChannelIdentity_r16_t)));
    bh->bh_LogicalChannelIdentity_r16->present = NR_BH_LogicalChannelIdentity_r16_PR_bh_LogicalChannelIdentityExt_r16;
    bh->bh_LogicalChannelIdentity_r16->choice.bh_LogicalChannelIdentityExt_r16 = 320;
    ASN_SEQUENCE_ADD(&scg_cg->ext2->bh_RLC_ChannelToAddModList_r16->list, bh);

    uint8_t cg_buf[128] = {};
    asn_enc_rval_t cg_er = uper_encode_to_buffer(&asn_DEF_NR_CellGroupConfig, nullptr, scg_cg, cg_buf, sizeof(cg_buf));
    EXPECT_GT(cg_er.encoded, 0);
    ASN_STRUCT_FREE(asn_DEF_NR_CellGroupConfig, scg_cg);

    auto *inner = static_cast<NR_RRCReconfiguration_t *>(calloc_or_fail(1, sizeof(NR_RRCReconfiguration_t)));
    inner->rrc_TransactionIdentifier = 2;
    inner->criticalExtensions.present = NR_RRCReconfiguration__criticalExtensions_PR_rrcReconfiguration;
    auto *in_ies = static_cast<NR_RRCReconfiguration_IEs_t *>(calloc_or_fail(1, sizeof(NR_RRCReconfiguration_IEs_t)));
    inner->criticalExtensions.choice.rrcReconfiguration = in_ies;
    in_ies->secondaryCellGroup = static_cast<OCTET_STRING_t *>(calloc_or_fail(1, sizeof(OCTET_STRING_t)));
    OCTET_STRING_fromBuf(in_ies->secondaryCellGroup, reinterpret_cast<const char *>(cg_buf), static_cast<int>((cg_er.encoded + 7) / 8));
    auto *in_v1530 = static_cast<NR_RRCReconfiguration_v1530_IEs_t *>(calloc_or_fail(1, sizeof(NR_RRCReconfiguration_v1530_IEs_t)));
    auto *in_v1540 = static_cast<NR_RRCReconfiguration_v1540_IEs_t *>(calloc_or_fail(1, sizeof(NR_RRCReconfiguration_v1540_IEs_t)));
    auto *in_v1560 = static_cast<NR_RRCReconfiguration_v1560_IEs_t *>(calloc_or_fail(1, sizeof(NR_RRCReconfiguration_v1560_IEs_t)));
    auto *in_v1610 = static_cast<NR_RRCReconfiguration_v1610_IEs_t *>(calloc_or_fail(1, sizeof(NR_RRCReconfiguration_v1610_IEs_t)));
    in_ies->nonCriticalExtension = in_v1530;
    in_v1530->nonCriticalExtension = in_v1540;
    in_v1540->nonCriticalExtension = in_v1560;
    in_v1560->nonCriticalExtension = in_v1610;
    in_v1610->bap_Config_r16 = static_cast<NR_SetupRelease_BAP_Config_r16_t *>(calloc_or_fail(1, sizeof(NR_SetupRelease_BAP_Config_r16_t)));
    in_v1610->bap_Config_r16->present = NR_SetupRelease_BAP_Config_r16_PR_setup;
    auto *sbap = static_cast<NR_BAP_Config_r16_t *>(calloc_or_fail(1, sizeof(NR_BAP_Config_r16_t)));
    in_v1610->bap_Config_r16->choice.setup = sbap;
    sbap->defaultUL_BAP_RoutingID_r16 = static_cast<NR_BAP_RoutingID_r16_t *>(calloc_or_fail(1, sizeof(NR_BAP_RoutingID_r16_t)));
    const uint8_t d10[2] = {0x02, 0x80}; /* 0x00a */
    const uint8_t p1[2] = {0x00, 0x40};  /* 1 */
    init_bit_string(&sbap->defaultUL_BAP_RoutingID_r16->bap_Address_r16, d10, sizeof(d10), 6);
    init_bit_string(&sbap->defaultUL_BAP_RoutingID_r16->bap_PathId_r16, p1, sizeof(p1), 6);
    sbap->defaultUL_BH_RLC_Channel_r16 = static_cast<std::remove_pointer_t<decltype(sbap->defaultUL_BH_RLC_Channel_r16)> *>(
        calloc_or_fail(1, sizeof(*sbap->defaultUL_BH_RLC_Channel_r16)));
    init_bit_string(sbap->defaultUL_BH_RLC_Channel_r16, ch1, sizeof(ch1), 0);

    uint8_t in_buf[256] = {};
    asn_enc_rval_t in_er = uper_encode_to_buffer(&asn_DEF_NR_RRCReconfiguration, nullptr, inner, in_buf, sizeof(in_buf));
    EXPECT_GT(in_er.encoded, 0);
    ASN_STRUCT_FREE(asn_DEF_NR_RRCReconfiguration, inner);

    auto *outer = static_cast<NR_RRCReconfiguration_t *>(calloc_or_fail(1, sizeof(NR_RRCReconfiguration_t)));
    outer->rrc_TransactionIdentifier = 2;
    outer->criticalExtensions.present = NR_RRCReconfiguration__criticalExtensions_PR_rrcReconfiguration;
    auto *o_ies = static_cast<NR_RRCReconfiguration_IEs_t *>(calloc_or_fail(1, sizeof(NR_RRCReconfiguration_IEs_t)));
    outer->criticalExtensions.choice.rrcReconfiguration = o_ies;
    auto *o_v1530 = static_cast<NR_RRCReconfiguration_v1530_IEs_t *>(calloc_or_fail(1, sizeof(NR_RRCReconfiguration_v1530_IEs_t)));
    auto *o_v1540 = static_cast<NR_RRCReconfiguration_v1540_IEs_t *>(calloc_or_fail(1, sizeof(NR_RRCReconfiguration_v1540_IEs_t)));
    auto *o_v1560 = static_cast<NR_RRCReconfiguration_v1560_IEs_t *>(calloc_or_fail(1, sizeof(NR_RRCReconfiguration_v1560_IEs_t)));
    auto *o_v1610 = static_cast<NR_RRCReconfiguration_v1610_IEs_t *>(calloc_or_fail(1, sizeof(NR_RRCReconfiguration_v1610_IEs_t)));
    o_ies->nonCriticalExtension = o_v1530;
    o_v1530->nonCriticalExtension = o_v1540;
    o_v1540->nonCriticalExtension = o_v1560;
    o_v1560->nonCriticalExtension = o_v1610;

    o_v1610->iab_IP_AddressConfigurationList_r16 =
        static_cast<NR_IAB_IP_AddressConfigurationList_r16_t *>(calloc_or_fail(1, sizeof(NR_IAB_IP_AddressConfigurationList_r16_t)));
    using IpAddModListScgT = std::remove_pointer_t<decltype(o_v1610->iab_IP_AddressConfigurationList_r16->iab_IP_AddressToAddModList_r16)>;
    o_v1610->iab_IP_AddressConfigurationList_r16->iab_IP_AddressToAddModList_r16 =
        static_cast<IpAddModListScgT *>(calloc_or_fail(1, sizeof(IpAddModListScgT)));
    auto *ip_s = static_cast<NR_IAB_IP_AddressConfiguration_r16_t *>(calloc_or_fail(1, sizeof(NR_IAB_IP_AddressConfiguration_r16_t)));
    ip_s->iab_IP_AddressIndex_r16 = 3;
    ip_s->iab_IP_Address_r16 = static_cast<NR_IAB_IP_Address_r16_t *>(calloc_or_fail(1, sizeof(NR_IAB_IP_Address_r16_t)));
    ip_s->iab_IP_Address_r16->present = NR_IAB_IP_Address_r16_PR_iPv4_Address_r16;
    const uint8_t ip4[4] = {10, 53, 4, 10};
    init_bit_string(&ip_s->iab_IP_Address_r16->choice.iPv4_Address_r16, ip4, 4, 0);
    ip_s->iab_donor_DU_BAP_Address_r16 = static_cast<std::remove_pointer_t<decltype(ip_s->iab_donor_DU_BAP_Address_r16)> *>(
        calloc_or_fail(1, sizeof(*ip_s->iab_donor_DU_BAP_Address_r16)));
    init_bit_string(ip_s->iab_donor_DU_BAP_Address_r16, d10, sizeof(d10), 6);
    ASN_SEQUENCE_ADD(&o_v1610->iab_IP_AddressConfigurationList_r16->iab_IP_AddressToAddModList_r16->list, ip_s);

    o_v1560->mrdc_SecondaryCellGroupConfig = static_cast<NR_SetupRelease_MRDC_SecondaryCellGroupConfig_t *>(
        calloc_or_fail(1, sizeof(NR_SetupRelease_MRDC_SecondaryCellGroupConfig_t)));
    o_v1560->mrdc_SecondaryCellGroupConfig->present = NR_SetupRelease_MRDC_SecondaryCellGroupConfig_PR_setup;
    o_v1560->mrdc_SecondaryCellGroupConfig->choice.setup =
        static_cast<NR_MRDC_SecondaryCellGroupConfig_t *>(calloc_or_fail(1, sizeof(NR_MRDC_SecondaryCellGroupConfig_t)));
    o_v1560->mrdc_SecondaryCellGroupConfig->choice.setup->mrdc_SecondaryCellGroup.present =
        NR_MRDC_SecondaryCellGroupConfig__mrdc_SecondaryCellGroup_PR_nr_SCG;
    OCTET_STRING_fromBuf(&o_v1560->mrdc_SecondaryCellGroupConfig->choice.setup->mrdc_SecondaryCellGroup.choice.nr_SCG,
                         reinterpret_cast<const char *>(in_buf),
                         static_cast<int>((in_er.encoded + 7) / 8));
    return outer;
  };

  auto drain_mac_fifos = [&]() {
    for (notifiedFIFO_t *nf : {&mac_nf_, &mac_nf_scg_}) {
      while (notifiedFIFO_elt_t *elt = pollNotifiedFIFO(nf)) {
        auto *msg = static_cast<nr_mac_rrc_message_t *>(NotifiedFifoData(elt));
        if (msg->payload_type == NR_MAC_RRC_CONFIG_CG && msg->payload.config_cg.cellGroupConfig) {
          ASN_STRUCT_FREE(asn_DEF_NR_CellGroupConfig, msg->payload.config_cg.cellGroupConfig);
        }
        delNotifiedFIFO_elt(elt);
      }
    }
  };

  // Cycle 1: Add SCG (verifies DSCP offload rule + IPsec 8 tunnels + single-RF TDM frame-spanning masks)
  NR_RRCReconfiguration_t *rscg1 = make_scg_add_reconf();
  nr_rrc_iab_process_reconfiguration(rrc_, rscg1, 0);
  ASN_STRUCT_FREE(asn_DEF_NR_RRCReconfiguration, rscg1);
  drain_mac_fifos();

  ASSERT_TRUE(rrc_->iab_ctx.nrdc_scg_active);
  EXPECT_EQ(rrc_->iab_ctx.scg_ul_path_id, 1u);
  EXPECT_EQ(rrc_->iab_ctx.ipsec_state.num_installed, 8u);

  // Verify DSCP=46/34/26 UL packet destined to CU-UP 10.53.2.11 maps to SCG (0x00a, path=1) -> 0x00a!
  for (uint8_t dscp : {46u, 34u, 26u, 0u}) {
    uint8_t pkt[28] = {0x45, static_cast<uint8_t>((dscp & 0x3Fu) << 2), 0, 28, 0, 1, 0, 0, 64, 17, 0, 0, 10, 53, 3, 11, 10, 53, 2, 11};
    nr_bap_parsed_ip_info_t ip_info = {};
    nr_bap_map_target_t target = {};
    nr_bap_parse_ip_packet(pkt, sizeof(pkt), &ip_info);
    const uint32_t s_idx = nr_bap_atomic_load(&rrc_->iab_ctx.bap_entity.active_snap_idx, std::memory_order_acquire) & 1u;
    const nr_bap_tables_snapshot_t *snap = &rrc_->iab_ctx.bap_entity.snapshots[s_idx];
    ASSERT_EQ(nr_bap_traffic_map_lookup_ip(&snap->traffic_map, &ip_info, &target), 0);
    if (dscp == 0u) {
      EXPECT_EQ(target.next_hop, 0x001u);
      EXPECT_EQ(target.routing_id.path_id, 0u);
    } else {
      EXPECT_EQ(target.next_hop, 0x00au);
      EXPECT_EQ(target.routing_id.bap_address, 0x00au);
      EXPECT_EQ(target.routing_id.path_id, 1u);
    }
  }

  // Verify frame-spanning contiguous TDM masks (20-slot period -> slots 0..9 MCG, slots 10..19 SCG)
  ASSERT_TRUE(mac_->tdm_slot_mask_enabled);
  ASSERT_TRUE(mac_scg_->tdm_slot_mask_enabled);
  mac_->frame_structure.numb_slots_frame = 20;
  mac_scg_->frame_structure.numb_slots_frame = 20;
  EXPECT_TRUE(nr_mac_is_tdm_slot_active(mac_, 0, 0));
  EXPECT_TRUE(nr_mac_is_tdm_slot_active(mac_, 0, 9));
  EXPECT_FALSE(nr_mac_is_tdm_slot_active(mac_, 0, 10));
  EXPECT_TRUE(nr_mac_is_tdm_slot_active(mac_scg_, 0, 10));
  EXPECT_TRUE(nr_mac_is_tdm_slot_active(mac_scg_, 0, 19));
  // With 40-slot period on MCG test check cross-frame global_slot wrapping
  mac_->tdm_period_slots = 40;
  EXPECT_TRUE(nr_mac_is_tdm_slot_active(mac_, 2, 5));  /* (2*20+5)%40 = 5 (<10) -> active */
  EXPECT_FALSE(nr_mac_is_tdm_slot_active(mac_, 1, 5)); /* (1*20+5)%40 = 25 -> inactive */
  mac_->tdm_period_slots = 20;                         /* restore 20-slot masks */

  // Trigger MCG failure -> SCG TDM mask un-throttled immediately!
  nr_rrc_iab_nrdc_fast_rlf_tick(rrc_, 0);
  nr_rrc_iab_nrdc_fast_rlf_tick(rrc_, 0);
  ASSERT_TRUE(rrc_->iab_ctx.cg_link_failed[0]);
  EXPECT_EQ(rrc_->iab_ctx.active_timing_cg_id.load(), 1u);
  EXPECT_FALSE(mac_scg_->tdm_slot_mask_enabled);
  EXPECT_TRUE(nr_mac_is_tdm_slot_active(mac_scg_, 0, 0));

  // Asymmetric MCG recovery via activity -> clears cg_link_failed[0] & mcg_failure_sent, restores active_timing_cg_id=0 & (0x001,0)->0x001!
  nr_rrc_iab_nrdc_mark_cg_activity(rrc_, 0);
  EXPECT_FALSE(rrc_->iab_ctx.cg_link_failed[0]);
  EXPECT_FALSE(rrc_->iab_ctx.mcg_failure_sent);
  EXPECT_EQ(rrc_->iab_ctx.active_timing_cg_id.load(), 0u);
  EXPECT_TRUE(nr_bap_entity_is_link_up(&rrc_->iab_ctx.bap_entity, 0x001u));
  EXPECT_TRUE(mac_scg_->tdm_slot_mask_enabled);

  // Release SCG via mrdc-SecondaryCellGroupConfig release -> IPsec returns to 4 (MCG intact!), BH CH 1 CG 1 released!
  auto make_scg_rel_reconf = []() {
    auto *r = static_cast<NR_RRCReconfiguration_t *>(calloc_or_fail(1, sizeof(NR_RRCReconfiguration_t)));
    r->rrc_TransactionIdentifier = 3;
    r->criticalExtensions.present = NR_RRCReconfiguration__criticalExtensions_PR_rrcReconfiguration;
    auto *ies = static_cast<NR_RRCReconfiguration_IEs_t *>(calloc_or_fail(1, sizeof(NR_RRCReconfiguration_IEs_t)));
    r->criticalExtensions.choice.rrcReconfiguration = ies;
    auto *v1530 = static_cast<NR_RRCReconfiguration_v1530_IEs_t *>(calloc_or_fail(1, sizeof(NR_RRCReconfiguration_v1530_IEs_t)));
    auto *v1540 = static_cast<NR_RRCReconfiguration_v1540_IEs_t *>(calloc_or_fail(1, sizeof(NR_RRCReconfiguration_v1540_IEs_t)));
    auto *v1560 = static_cast<NR_RRCReconfiguration_v1560_IEs_t *>(calloc_or_fail(1, sizeof(NR_RRCReconfiguration_v1560_IEs_t)));
    ies->nonCriticalExtension = v1530;
    v1530->nonCriticalExtension = v1540;
    v1540->nonCriticalExtension = v1560;
    v1560->mrdc_SecondaryCellGroupConfig = static_cast<NR_SetupRelease_MRDC_SecondaryCellGroupConfig_t *>(
        calloc_or_fail(1, sizeof(NR_SetupRelease_MRDC_SecondaryCellGroupConfig_t)));
    v1560->mrdc_SecondaryCellGroupConfig->present = NR_SetupRelease_MRDC_SecondaryCellGroupConfig_PR_release;
    return r;
  };
  NR_RRCReconfiguration_t *rscg_rel = make_scg_rel_reconf();
  nr_rrc_iab_process_reconfiguration(rrc_, rscg_rel, 0);
  ASN_STRUCT_FREE(asn_DEF_NR_RRCReconfiguration, rscg_rel);
  drain_mac_fifos();

  EXPECT_FALSE(rrc_->iab_ctx.nrdc_scg_active);
  EXPECT_EQ(rrc_->iab_ctx.ipsec_state.num_installed, 4u);
  uint32_t mcg_f1c = 0, mcg_f1u = 0, scg_ip = 0;
  ASSERT_EQ(inet_pton(AF_INET, "10.53.3.10", &mcg_f1c), 1);
  ASSERT_EQ(inet_pton(AF_INET, "10.53.3.11", &mcg_f1u), 1);
  ASSERT_EQ(inet_pton(AF_INET, "10.53.4.10", &scg_ip), 1);
  EXPECT_TRUE(nr_bap_ipsec_has_path(&rrc_->iab_ctx.ipsec_state, mcg_f1c, mcg_f1u));
  EXPECT_FALSE(nr_bap_ipsec_has_path(&rrc_->iab_ctx.ipsec_state, scg_ip, scg_ip));

  // Verify gated NR_RRC_MAC_MSG3_IND(gnb_id=1) & stale NR_RRC_RLC_MAXRTX(gnb=1) do NOT touch MCG rnti or trigger RLF!
  nr_mac_rrc_msg3_ind(1, 0x9999, false);
  (void)rrc_nrue(nullptr);
  EXPECT_EQ(rrc_->rnti, 0x4601);

  MessageDef *maxrtx_msg = itti_alloc_new_message(TASK_RLC_UE, 0, NR_RRC_RLC_MAXRTX);
  NR_RRC_RLC_MAXRTX(maxrtx_msg).ue_id = rrc_->ue_id;
  NR_RRC_RLC_MAXRTX(maxrtx_msg).gnb_index = 1;
  itti_send_msg_to_task(TASK_RRC_NRUE, 0, maxrtx_msg);
  (void)rrc_nrue(nullptr);
  EXPECT_FALSE(nr_timer_is_active(&rrc_->timers_and_constants.T311));
  EXPECT_NE(rrc_->ra_trigger, RRC_CONNECTION_REESTABLISHMENT);

  // Re-add SCG + test iab_IP_AddressToReleaseList_r16 SCG IP release + both-parents-failed deadlock resolution
  NR_RRCReconfiguration_t *rscg2 = make_scg_add_reconf();
  nr_rrc_iab_process_reconfiguration(rrc_, rscg2, 0);
  ASN_STRUCT_FREE(asn_DEF_NR_RRCReconfiguration, rscg2);
  drain_mac_fifos();
  EXPECT_EQ(rrc_->iab_ctx.ipsec_state.num_installed, 8u);

  // Release idx=3 (SCG 10.53.4.10) via iab_IP_AddressToReleaseList_r16 -> IPsec drops to 4, MCG preserved!
  auto *r_iprel = static_cast<NR_RRCReconfiguration_t *>(calloc_or_fail(1, sizeof(NR_RRCReconfiguration_t)));
  r_iprel->rrc_TransactionIdentifier = 1;
  r_iprel->criticalExtensions.present = NR_RRCReconfiguration__criticalExtensions_PR_rrcReconfiguration;
  auto *rel_ies = static_cast<NR_RRCReconfiguration_IEs_t *>(calloc_or_fail(1, sizeof(NR_RRCReconfiguration_IEs_t)));
  r_iprel->criticalExtensions.choice.rrcReconfiguration = rel_ies;
  auto *rel_v1530 = static_cast<NR_RRCReconfiguration_v1530_IEs_t *>(calloc_or_fail(1, sizeof(NR_RRCReconfiguration_v1530_IEs_t)));
  auto *rel_v1540 = static_cast<NR_RRCReconfiguration_v1540_IEs_t *>(calloc_or_fail(1, sizeof(NR_RRCReconfiguration_v1540_IEs_t)));
  auto *rel_v1560 = static_cast<NR_RRCReconfiguration_v1560_IEs_t *>(calloc_or_fail(1, sizeof(NR_RRCReconfiguration_v1560_IEs_t)));
  auto *rel_v1610 = static_cast<NR_RRCReconfiguration_v1610_IEs_t *>(calloc_or_fail(1, sizeof(NR_RRCReconfiguration_v1610_IEs_t)));
  rel_ies->nonCriticalExtension = rel_v1530;
  rel_v1530->nonCriticalExtension = rel_v1540;
  rel_v1540->nonCriticalExtension = rel_v1560;
  rel_v1560->nonCriticalExtension = rel_v1610;
  rel_v1610->iab_IP_AddressConfigurationList_r16 =
      static_cast<NR_IAB_IP_AddressConfigurationList_r16_t *>(calloc_or_fail(1, sizeof(NR_IAB_IP_AddressConfigurationList_r16_t)));
  using IpRelListT = std::remove_pointer_t<decltype(rel_v1610->iab_IP_AddressConfigurationList_r16->iab_IP_AddressToReleaseList_r16)>;
  rel_v1610->iab_IP_AddressConfigurationList_r16->iab_IP_AddressToReleaseList_r16 =
      static_cast<IpRelListT *>(calloc_or_fail(1, sizeof(IpRelListT)));
  auto *rel_id = static_cast<NR_IAB_IP_AddressIndex_r16_t *>(calloc_or_fail(1, sizeof(NR_IAB_IP_AddressIndex_r16_t)));
  *rel_id = 3;
  ASN_SEQUENCE_ADD(&rel_v1610->iab_IP_AddressConfigurationList_r16->iab_IP_AddressToReleaseList_r16->list, rel_id);
  nr_rrc_iab_process_reconfiguration(rrc_, r_iprel, 0);
  ASN_STRUCT_FREE(asn_DEF_NR_RRCReconfiguration, r_iprel);
  EXPECT_EQ(rrc_->iab_ctx.ipsec_state.num_installed, 4u);
  EXPECT_TRUE(nr_bap_ipsec_has_path(&rrc_->iab_ctx.ipsec_state, mcg_f1c, mcg_f1u));

  // Both-parents-failed deadlock fix: MCG fails first, then SCG fails -> triggers RRCReestablishment (T311 + SRB suspend)!
  nr_timer_stop(&rrc_->timers_and_constants.T311);
  nr_rrc_iab_nrdc_fast_rlf_tick(rrc_, 0);
  nr_rrc_iab_nrdc_fast_rlf_tick(rrc_, 0);
  ASSERT_TRUE(rrc_->iab_ctx.cg_link_failed[0]);
  ASSERT_FALSE(nr_timer_is_active(&rrc_->timers_and_constants.T311));
  ASSERT_EQ(rrc_->Srb[1], RB_ESTABLISHED);

  nr_rrc_iab_nrdc_fast_rlf_tick(rrc_, 1);
  nr_rrc_iab_nrdc_fast_rlf_tick(rrc_, 1);
  EXPECT_TRUE(rrc_->iab_ctx.cg_link_failed[1]);
  EXPECT_TRUE(nr_timer_is_active(&rrc_->timers_and_constants.T311));
  EXPECT_EQ(rrc_->Srb[1], RB_SUSPENDED);

  nr_timer_stop(&rrc_->timers_and_constants.T311);
  close(cfd);
  nr_rlc_release_bh_rlc_channel(1, 320);
  rrc_->as_security_activated = false;
  rrc_->Srb[1] = RB_NOT_PRESENT;
  rrc_->Srb[2] = RB_NOT_PRESENT;
  rrc_->Srb[3] = RB_NOT_PRESENT;
  rrc_->nrRrcState = RRC_STATE_IDLE_NR;
  rrc_->ra_trigger = RA_NOT_RUNNING;
  nr_rrc_iab_teardown(rrc_);
  drain_mac_fifos();
  rmdir(tmp_dir);
}

} // namespace

int main(int argc, char **argv)
{
  testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
