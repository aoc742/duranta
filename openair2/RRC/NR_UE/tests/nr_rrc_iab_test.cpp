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
#include "openair2/LAYER2/nr_bap/nr_bap_tun.h"
#include "openair2/LAYER2/nr_rlc/nr_rlc_oai_api.h"
#include "openair2/RRC/NR/MESSAGES/asn1_msg.h"
#include "openair2/RRC/NR_UE/L2_interface_ue.h"
#include "openair2/RRC/NR_UE/rrc_defs.h"
#include "openair2/RRC/NR_UE/rrc_proto.h"
#include "openair3/NAS/NR_UE/nr_nas_msg.h"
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
#include "NR_PLMN-Identity.h"
#include "NR_PLMN-IdentityInfo.h"
#include "NR_RRCReconfiguration-IEs.h"
#include "NR_RRCReconfiguration-v1530-IEs.h"
#include "NR_RRCReconfiguration-v1540-IEs.h"
#include "NR_RRCReconfiguration-v1560-IEs.h"
#include "NR_RRCReconfiguration-v1610-IEs.h"
#include "NR_RRCSetupComplete-IEs.h"
#include "NR_RRCSetupComplete-v1610-IEs.h"
#include "NR_RRCSetupComplete-v1690-IEs.h"
#include "NR_RRCSetupComplete-v1700-IEs.h"
#include "NR_RRCSetupComplete-v1800-IEs.h"
#include "NR_SIB1.h"
#include "NR_SetupRelease.h"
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
    char arg0[] = "nr_rrc_iab_test";
    char *argv[] = {arg0, nullptr};
    uniqCfg = load_configmodule(1, argv, CONFIG_ENABLECMDLINEONLY);
    ASSERT_NE(uniqCfg, nullptr);
    if (!suite_initialized_) {
      logInit();
      memset(&g_test_softmodem_params, 0, sizeof(g_test_softmodem_params));
      itti_init(TASK_MAX, tasks_info);
      nas_init_nrue(1);
      nr_l2_init_ue(0, 1, 3);
      rrc_ = nr_rrc_init_ue(nullptr, 0, 1);
      initNotifiedFIFO(&mac_nf_);
      nr_rrc_set_mac_queue(0, &mac_nf_);
      mac_ = get_mac_inst(0);
      mac_->if_module = nullptr;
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
    nr_rrc_set_iab_mt_mode(0, false, false, false);
    nas_set_iab_mt_mode(0, false, false, false);
  }

  static NR_UE_RRC_INST_t *rrc_;
  static NR_UE_MAC_INST_t *mac_;
  static notifiedFIFO_t mac_nf_;
  static bool suite_initialized_;
};

NR_UE_RRC_INST_t *DurantaIabM2Test::rrc_ = nullptr;
NR_UE_MAC_INST_t *DurantaIabM2Test::mac_ = nullptr;
notifiedFIFO_t DurantaIabM2Test::mac_nf_;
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

} // namespace

int main(int argc, char **argv)
{
  testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
