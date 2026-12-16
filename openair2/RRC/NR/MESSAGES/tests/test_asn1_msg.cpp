/*
 * SPDX-License-Identifier: LicenseRef-CSSL-1.0
 */

#include <gtest/gtest.h>
#include <cstring>
#ifdef __cplusplus
extern "C" {
#endif
#include "openair2/RRC/NR/MESSAGES/asn1_msg.h"
#include "common/ran_context.h"
#include <stdbool.h>
#include "common/utils/assertions.h"
#include "common/utils/LOG/log.h"
#include "NR_DRB-ToAddMod.h"
#include "NR_DRB-ToAddModList.h"
#include "NR_SRB-ToAddModList.h"
#include "NR_InterFreqCarrierFreqInfo.h"
#include "ds/byte_array.h"
#include "common/utils/nr/nr_common.h"
#include "NR_SIB2.h"
#include "NR_SIB3.h"
#include "NR_SIB4.h"
#include "NR_IntraFreqNeighCellInfo.h"
#include "NR_IntraFreqNeighCellList.h"
#include "NR_InterFreqCarrierFreqInfo.h"
#include "NR_InterFreqNeighCellInfo.h"
#include "NR_InterFreqNeighCellList.h"
#include "asn_application.h"
#include "NR_PCCH-Message.h"
#include "NR_PagingRecord.h"
#include "openair3/UTILS/conversions.h"
#include "NR_CA-BandwidthClassNR-r17.h"
#include "NR_BCCH-DL-SCH-Message.h"
#include "NR_SIB1.h"
#include "NR_SIB1-v1610-IEs.h"
#include "NR_SIB1-v1630-IEs.h"
#include "NR_SIB1-v1700-IEs.h"
#include "NR_SIB1-v1740-IEs.h"
#include "NR_SIB1-v1800-IEs.h"
#include "NR_PLMN-IdentityInfo.h"
#include "NR_PLMN-Identity.h"
#include "NR_MCC.h"
#include "NR_UL-DCCH-Message.h"
#include "NR_RRCSetupComplete.h"
#include "NR_RRCSetupComplete-IEs.h"
#include "NR_RRCSetupComplete-v1610-IEs.h"
#include "NR_RRCSetupComplete-v1690-IEs.h"
#include "NR_RRCSetupComplete-v1700-IEs.h"
#include "NR_RRCSetupComplete-v1800-IEs.h"
#include "NR_DL-DCCH-Message.h"
#include "NR_RRCReconfiguration.h"
#include "NR_RRCReconfiguration-IEs.h"
#include "NR_RRCReconfiguration-v1530-IEs.h"
#include "NR_RRCReconfiguration-v1540-IEs.h"
#include "NR_RRCReconfiguration-v1560-IEs.h"
#include "NR_RRCReconfiguration-v1610-IEs.h"
#include "NR_SetupRelease.h"
#include "NR_BAP-Config-r16.h"
#include "NR_BAP-RoutingID-r16.h"
#include "NR_IAB-IP-AddressConfigurationList-r16.h"
#include "NR_IAB-IP-AddressConfiguration-r16.h"
#include "NR_IAB-IP-Address-r16.h"
#include "NR_CellGroupConfig.h"
#include "NR_BH-RLC-ChannelConfig-r16.h"
#include "NR_BH-LogicalChannelIdentity-r16.h"
#include "NR_IAB-ResourceConfig-r17.h"
#include "NR_IABOtherInformation-r16.h"
#include "NR_IABOtherInformation-r16-IEs.h"
#include "NR_IAB-IP-AddressNumReq-r16.h"
#include "NR_UE-NR-Capability.h"
#include "NR_UE-NR-Capability-v1530.h"
#include "NR_UE-NR-Capability-v1540.h"
#include "NR_UE-NR-Capability-v1550.h"
#include "NR_UE-NR-Capability-v1560.h"
#include "NR_UE-NR-Capability-v1570.h"
#include "NR_UE-NR-Capability-v1610.h"
#include "NR_UE-NR-Capability-v1640.h"
#include "NR_UE-NR-Capability-v1650.h"
#include "NR_UE-NR-Capability-v1690.h"
#include "NR_UE-NR-Capability-v1700.h"
#include "NR_BAP-Parameters-r16.h"
#include "NR_BAP-Parameters-v1700.h"
#include "NR_BandNR.h"
#include "NR_MeasResultServMO.h"
#include "NR_MeasResultNR.h"
#include "NR_MeasResultListNR.h"
#include "NR_MeasurementReport.h"
#include "NR_MeasurementReport-IEs.h"
RAN_CONTEXT_t RC;
#ifdef __cplusplus
}
#endif

static NR_SIB2_t *encode_and_decode_sib2(const NR_SIB2_t *sib2, byte_array_t *ba_out)
{
  *ba_out = do_SIB2_NR(sib2);
  EXPECT_GT(ba_out->len, 0);
  EXPECT_NE(ba_out->buf, nullptr);

  NR_SIB2_t *decoded = nullptr;
  asn_dec_rval_t dec = uper_decode(nullptr, &asn_DEF_NR_SIB2, (void **)&decoded, ba_out->buf, ba_out->len, 0, 0);
  EXPECT_EQ(dec.code, RC_OK);
  EXPECT_NE(decoded, nullptr);
  return decoded;
}

static NR_SIB3_t *encode_and_decode_sib3(const NR_SIB3_t *sib3, byte_array_t *ba_out)
{
  *ba_out = do_SIB3_NR(sib3);
  EXPECT_GT(ba_out->len, 0);
  EXPECT_NE(ba_out->buf, nullptr);

  NR_SIB3_t *decoded = nullptr;
  asn_dec_rval_t dec = uper_decode(nullptr, &asn_DEF_NR_SIB3, (void **)&decoded, ba_out->buf, ba_out->len, 0, 0);
  EXPECT_EQ(dec.code, RC_OK);
  EXPECT_NE(decoded, nullptr);
  return decoded;
}

static NR_SIB4_t *encode_and_decode_sib4(NR_SIB4_t *sib4, byte_array_t *ba_out)
{
  *ba_out = do_SIB4_NR(sib4);
  EXPECT_GT(ba_out->len, 0);
  EXPECT_NE(ba_out->buf, nullptr);

  NR_SIB4_t *decoded = nullptr;
  asn_dec_rval_t dec = uper_decode(nullptr, &asn_DEF_NR_SIB4, (void **)&decoded, ba_out->buf, ba_out->len, 0, 0);
  EXPECT_EQ(dec.code, RC_OK);
  EXPECT_NE(decoded, nullptr);
  return decoded;
}

TEST(nr_asn1, rrc_reject)
{
  unsigned char buf[1000];
  EXPECT_GT(do_RRCReject(buf), 0);
}

TEST(nr_asn1, sa_capability_enquiry)
{
  unsigned char buf[1000];
  EXPECT_GT(do_NR_SA_UECapabilityEnquiry(buf, 0, 78), 0);
}

TEST(nr_asn1, rrc_reconfiguration_complete_for_nsa)
{
  unsigned char buf[1000];
  EXPECT_GT(do_NR_RRCReconfigurationComplete_for_nsa(buf, 1000, 0), 0);
}

TEST(nr_asn1, ul_information_transfer)
{
  unsigned char *buf = NULL;
  unsigned char pdu[20] = {0};
  EXPECT_GT(do_NR_ULInformationTransfer(&buf, 20, pdu), 0);
  EXPECT_NE(buf, nullptr);
  free(buf);
}

TEST(nr_asn1, rrc_reestablishment_request)
{
  unsigned char buf[1000];
  const uint16_t c_rnti = 1;
  const uint32_t cell_id = 177;
  EXPECT_GT(do_RRCReestablishmentRequest(buf, NR_ReestablishmentCause_reconfigurationFailure, cell_id, c_rnti, 0), 0);
}

TEST(nr_asn1, rrc_reestablishment)
{
  unsigned char buf[1000];
  const uint8_t nh_ncc = 0;
  EXPECT_GT(do_RRCReestablishment(nh_ncc, buf, 1000, 0), 0);
}

static void encode_decode_paging(nr_paging_params_t params, nr_paging_params_t *decoded_params)
{
  byte_array_t msg = do_NR_Paging(1, &params);
  ASSERT_NE(msg.buf, nullptr);
  ASSERT_GT(msg.len, 0u);

  int count = 0;
  int dec_ret = nr_pcch_decode(msg, decoded_params, &count);
  ASSERT_EQ(dec_ret, 0);
  ASSERT_GE(count, 1);

  free_byte_array(msg);
}

/* Encode NR Paging (PCCH) with do_NR_Paging, validate with nr_pcch_decode (same decoder as UE). */
TEST(nr_asn1, paging)
{
  nr_paging_params_t decoded_params[NR_PCCH_MAX_PAGING_RECORDS];

  /* Full 48-bit identity (AMF Set ID + Pointer + M-TMSI) */
  {
    const uint64_t fiveg_s_tmsi = nr_construct_5g_s_tmsi(1, 0, 0xc00006f8U);
    EXPECT_EQ(fiveg_s_tmsi, 0x0040c00006f8ULL);
    nr_paging_params_t params = {.ue_identity_type = NR_PagingUE_Identity_PR_ng_5G_S_TMSI,
                                 .ue_identity = {.fiveg_s_tmsi = fiveg_s_tmsi},
                                 .access_type = false,
                                 .paging_cause = NULL};
    encode_decode_paging(params, decoded_params);
    EXPECT_EQ(decoded_params[0].ue_identity.fiveg_s_tmsi, fiveg_s_tmsi);
  }

  /* accessType enc/dec: encode with access_type true */
  {
    nr_paging_params_t params = {.ue_identity_type = NR_PagingUE_Identity_PR_ng_5G_S_TMSI,
                                 .ue_identity = {.fiveg_s_tmsi = nr_construct_5g_s_tmsi(0, 0, 0xDEADBEEFU)},
                                 .access_type = true,
                                 .paging_cause = NULL};
    encode_decode_paging(params, decoded_params);
    EXPECT_TRUE(decoded_params[0].access_type);
  }

  /* 3 PagingRecords in one PCCH */
  {
    const uint64_t tmsi[] = {nr_construct_5g_s_tmsi(1, 0, 0xc00006f8U),
                             nr_construct_5g_s_tmsi(2, 1, 0xdeadbeefU),
                             nr_construct_5g_s_tmsi(0, 0, 0x12345678U)};
    nr_paging_params_t params[3] = {
        {.ue_identity_type = NR_PagingUE_Identity_PR_ng_5G_S_TMSI, .ue_identity = {.fiveg_s_tmsi = tmsi[0]}},
        {.ue_identity_type = NR_PagingUE_Identity_PR_ng_5G_S_TMSI,
         .ue_identity = {.fiveg_s_tmsi = tmsi[1]},
         .access_type = true},
        {.ue_identity_type = NR_PagingUE_Identity_PR_ng_5G_S_TMSI, .ue_identity = {.fiveg_s_tmsi = tmsi[2]}},
    };

    byte_array_t msg = do_NR_Paging(3, params);
    ASSERT_NE(msg.buf, nullptr);
    ASSERT_GT(msg.len, 0u);

    int count = 0;
    ASSERT_EQ(nr_pcch_decode(msg, decoded_params, &count), 0);
    ASSERT_EQ(count, 3);
    for (int i = 0; i < 3; i++) {
      EXPECT_EQ(decoded_params[i].ue_identity.fiveg_s_tmsi, tmsi[i]);
      EXPECT_EQ(decoded_params[i].access_type, params[i].access_type);
    }

    free_byte_array(msg);
  }

  /* fullI-RNTI (40 bits): encode/decode roundtrip */
  const uint8_t test_full_i_rntis[][NR_PAGING_FULL_I_RNTI_SIZE] = {
      {0x00, 0x00, 0x00, 0x00, 0x00},
      {0xFF, 0xFF, 0xFF, 0xFF, 0xFF},
      {0x12, 0x34, 0x56, 0x78, 0x9A},
  };

  for (size_t i = 0; i < sizeofArray(test_full_i_rntis); i++) {
    nr_paging_params_t params = {.ue_identity_type = NR_PagingUE_Identity_PR_fullI_RNTI,
                                 .ue_identity = {.full_i_rnti = {0}},
                                 .access_type = false,
                                 .paging_cause = NULL};
    memcpy(params.ue_identity.full_i_rnti, test_full_i_rntis[i], NR_PAGING_FULL_I_RNTI_SIZE);

    encode_decode_paging(params, decoded_params);
    ASSERT_EQ(decoded_params[0].ue_identity_type, NR_PagingUE_Identity_PR_fullI_RNTI);
    ASSERT_EQ(memcmp(decoded_params[0].ue_identity.full_i_rnti, test_full_i_rntis[i], NR_PAGING_FULL_I_RNTI_SIZE), 0)
        << "Decoded fullI-RNTI should match original";
  }
}

void free_RRCReconfiguration_params(nr_rrc_reconfig_param_t params)
{
  ASN_STRUCT_FREE(asn_DEF_NR_MeasConfig, params.meas_config);
  ASN_STRUCT_FREE(asn_DEF_NR_DRB_ToAddModList, params.drb_config_list);
  ASN_STRUCT_FREE(asn_DEF_NR_SRB_ToAddModList, params.srb_config_list);
  ASN_STRUCT_FREE(asn_DEF_NR_SecurityConfig, params.security_config);
  for (int i = 0; i < params.num_nas_msg; i++)
    FREE_AND_ZERO_BYTE_ARRAY(params.dedicated_NAS_msg_list[i]);
}

static NR_SRB_ToAddModList_t *make_srb_config_list(void)
{
  NR_SRB_ToAddModList_t *list = (NR_SRB_ToAddModList_t *)calloc_or_fail(1, sizeof(*list));
  for (int i = 1; i <= 2; i++) {
    NR_SRB_ToAddMod_t *srb = (NR_SRB_ToAddMod_t *)calloc_or_fail(1, sizeof(*srb));
    ASN_SEQUENCE_ADD(&list->list, srb);
    srb->srb_Identity = i;
    srb->reestablishPDCP = (long *)calloc_or_fail(1, sizeof(*srb->reestablishPDCP));
    *srb->reestablishPDCP = 0;
  }
  return list;
}

static NR_DRB_ToAddModList_t *make_drb_config_list(void)
{
  NR_DRB_ToAddModList_t *list = (NR_DRB_ToAddModList_t *)calloc_or_fail(1, sizeof(*list));
  for (int i = 1; i <= 2; i++) {
    NR_DRB_ToAddMod_t *drb = (NR_DRB_ToAddMod_t *)calloc_or_fail(1, sizeof(*drb));
    ASN_SEQUENCE_ADD(&list->list, drb);
    drb->drb_Identity = i;
    drb->reestablishPDCP = (long *)calloc_or_fail(1, sizeof(*drb->reestablishPDCP));
    *drb->reestablishPDCP = 0;
  }
  return list;
}

// Encoding failure must not free caller-owned SRB/DRB lists.
TEST(nr_asn1, rrc_reconfiguration_encode_failure_keeps_params_owned)
{
  nr_rrc_reconfig_param_t params = {};
  params.srb_config_list = make_srb_config_list();
  params.drb_config_list = make_drb_config_list();

  int drb_rel[] = {3};
  params.drb_rel = drb_rel;
  params.n_drb_rel = 1;

  // A transaction ID outside 0..3 forces encoding failure.
  params.transaction_id = 4;

  byte_array_t msg = do_RRCReconfiguration(&params);

  EXPECT_EQ(msg.len, 0);
  free_byte_array(msg);

  free_RRCReconfiguration_params(params);
}

TEST(nr_asn1, rrc_reconfiguration)
{
  // nr_rrc_reconfig_param_t setup
  nr_rrc_reconfig_param_t params = {};
  params.srb_config_list = make_srb_config_list();
  params.drb_config_list = make_drb_config_list();
  int drb_rel[] = {3};
  params.drb_rel = drb_rel;
  params.n_drb_rel = 1;
  params.num_nas_msg = 2;
  params.masterKeyUpdate = false;
  params.nextHopChainingCount = 1;

  byte_array_t nas_pdu_1;
  nas_pdu_1.buf = (uint8_t *)malloc_or_fail(4);
  memcpy(nas_pdu_1.buf, "NAS1", 4);
  nas_pdu_1.len = 4;

  byte_array_t nas_pdu_2;
  nas_pdu_2.buf = (uint8_t *)malloc_or_fail(4);
  memcpy(nas_pdu_2.buf, "NAS2", 4);
  nas_pdu_2.len = 4;

  params.dedicated_NAS_msg_list[0] = nas_pdu_1;
  params.dedicated_NAS_msg_list[1] = nas_pdu_2;

  byte_array_t msg = do_RRCReconfiguration(&params);

  EXPECT_GT(msg.len, 0);
  EXPECT_NE(msg.buf, nullptr);

  LOG_D(NR_RRC, "RRCReconfiguration: Encoded (%ld bytes)\n", msg.len);

  free_byte_array(msg);
  free_RRCReconfiguration_params(params);
}

TEST(nr_asn1, sib2_basic_encode_decode)
{
  NR_SIB2_t *sib2 = (NR_SIB2_t *)calloc_or_fail(1, sizeof(*sib2));
  sib2->cellReselectionInfoCommon.q_Hyst = NR_SIB2__cellReselectionInfoCommon__q_Hyst_dB0;
  sib2->cellReselectionServingFreqInfo.cellReselectionPriority = 3;
  sib2->cellReselectionServingFreqInfo.threshServingLowP = 10;
  sib2->intraFreqCellReselectionInfo.q_RxLevMin = -56;
  sib2->intraFreqCellReselectionInfo.s_IntraSearchP = 22;
  sib2->intraFreqCellReselectionInfo.t_ReselectionNR = 1;
  sib2->intraFreqCellReselectionInfo.deriveSSB_IndexFromCell = true;

  byte_array_t ba = {};
  NR_SIB2_t *decoded = encode_and_decode_sib2(sib2, &ba);

  EXPECT_EQ(decoded->cellReselectionServingFreqInfo.cellReselectionPriority,
            sib2->cellReselectionServingFreqInfo.cellReselectionPriority);
  EXPECT_EQ(decoded->cellReselectionServingFreqInfo.threshServingLowP, sib2->cellReselectionServingFreqInfo.threshServingLowP);

  ASN_STRUCT_FREE(asn_DEF_NR_SIB2, sib2);
  ASN_STRUCT_FREE(asn_DEF_NR_SIB2, decoded);
  free_byte_array(ba);
}

TEST(nr_asn1, sib3_basic_encode_decode)
{
  NR_SIB3_t *sib3 = (NR_SIB3_t *)calloc_or_fail(1, sizeof(*sib3));
  sib3->intraFreqNeighCellList = (struct NR_IntraFreqNeighCellList *)calloc_or_fail(1, sizeof(*sib3->intraFreqNeighCellList));

  NR_IntraFreqNeighCellInfo_t *cell = (NR_IntraFreqNeighCellInfo_t *)calloc_or_fail(1, sizeof(*cell));
  cell->physCellId = 100;
  cell->q_OffsetCell = NR_Q_OffsetRange_dB0;
  ASN_SEQUENCE_ADD(&sib3->intraFreqNeighCellList->list, cell);

  byte_array_t ba = {};
  NR_SIB3_t *decoded = encode_and_decode_sib3(sib3, &ba);

  ASSERT_NE(decoded->intraFreqNeighCellList, nullptr);
  EXPECT_EQ(decoded->intraFreqNeighCellList->list.count, 1);
  EXPECT_EQ(decoded->intraFreqNeighCellList->list.array[0]->physCellId, cell->physCellId);

  ASN_STRUCT_FREE(asn_DEF_NR_SIB3, sib3);
  ASN_STRUCT_FREE(asn_DEF_NR_SIB3, decoded);
  free_byte_array(ba);
}

TEST(nr_asn1, sib4_basic_encode_decode)
{
  NR_SIB4_t *sib4 = (NR_SIB4_t *)calloc_or_fail(1, sizeof(*sib4));

  NR_InterFreqCarrierFreqInfo_t *carrier = (NR_InterFreqCarrierFreqInfo_t *)calloc_or_fail(1, sizeof(*carrier));
  carrier->dl_CarrierFreq = 2000;
  carrier->ssbSubcarrierSpacing = NR_SubcarrierSpacing_kHz15;
  carrier->deriveSSB_IndexFromCell = true;
  carrier->q_RxLevMin = -56;
  carrier->t_ReselectionNR = 1;
  carrier->threshX_HighP = 5;
  carrier->threshX_LowP = 3;
  carrier->interFreqNeighCellList = (struct NR_InterFreqNeighCellList *)calloc_or_fail(1, sizeof(*carrier->interFreqNeighCellList));

  NR_InterFreqNeighCellInfo_t *ncell = (NR_InterFreqNeighCellInfo_t *)calloc_or_fail(1, sizeof(*ncell));
  ncell->physCellId = 200;
  ncell->q_OffsetCell = NR_Q_OffsetRange_dB0;
  ASN_SEQUENCE_ADD(&carrier->interFreqNeighCellList->list, ncell);
  ASN_SEQUENCE_ADD(&sib4->interFreqCarrierFreqList.list, carrier);

  byte_array_t ba = {};
  NR_SIB4_t *decoded = encode_and_decode_sib4(sib4, &ba);

  ASSERT_GT(decoded->interFreqCarrierFreqList.list.count, 0);
  EXPECT_EQ(decoded->interFreqCarrierFreqList.list.array[0]->dl_CarrierFreq, carrier->dl_CarrierFreq);

  ASN_STRUCT_FREE(asn_DEF_NR_SIB4, sib4);
  ASN_STRUCT_FREE(asn_DEF_NR_SIB4, decoded);
  free_byte_array(ba);
}

TEST(nr_asn1, inter_freq_carrier_freq_info_ranges)
{
  NR_SIB4_t *sib4 = (NR_SIB4_t *)calloc_or_fail(1, sizeof(*sib4));
  ASN_SEQUENCE_ADD(&sib4->interFreqCarrierFreqList.list,
                   (NR_InterFreqCarrierFreqInfo_t *)calloc_or_fail(1, sizeof(NR_InterFreqCarrierFreqInfo_t)));

  NR_InterFreqCarrierFreqInfo_t *carrier = sib4->interFreqCarrierFreqList.list.array[0];
  carrier->dl_CarrierFreq = 640000;
  carrier->ssbSubcarrierSpacing = NR_SubcarrierSpacing_kHz30;
  carrier->deriveSSB_IndexFromCell = 1;
  carrier->threshX_HighP = 0;
  carrier->threshX_LowP = 0;

  NR_Q_OffsetRange_t *qoff = (NR_Q_OffsetRange_t *)calloc_or_fail(1, sizeof(*qoff));
  *qoff = 15; // arbitrary valid Q-OffsetRange enum
  carrier->q_OffsetFreq = qoff;

  // Optional threshX_Q struct
  carrier->threshX_Q = (decltype(carrier->threshX_Q))calloc_or_fail(1, sizeof(*carrier->threshX_Q));
  carrier->threshX_Q->threshX_HighQ = 0;
  carrier->threshX_Q->threshX_LowQ = 0;

  auto try_encode = [](NR_SIB4_t *s, bool expect_success) {
    byte_array_t ba = do_SIB4_NR(s);
    int len = (int)ba.len;
    if (expect_success) {
      EXPECT_GT(len, 0);
      EXPECT_NE(ba.buf, nullptr);
    } else {
      EXPECT_LE(len, 0);
    }
    free_byte_array(ba);
  };

  // Valid lower bounds for all constrained scalars
  carrier->q_RxLevMin = -70;
  carrier->t_ReselectionNR = 0;
  carrier->threshX_HighP = 0;
  carrier->threshX_LowP = 0;
  carrier->threshX_Q->threshX_HighQ = 0;
  carrier->threshX_Q->threshX_LowQ = 0;
  *qoff = 15;
  try_encode(sib4, true);

  // Invalid q_RxLevMin (below ASN.1 range)
  carrier->q_RxLevMin = -80;
  carrier->t_ReselectionNR = 0;
  try_encode(sib4, false);

  // Invalid t_ReselectionNR (above ASN.1 range)
  carrier->q_RxLevMin = -70;
  carrier->t_ReselectionNR = 8;
  try_encode(sib4, false);

  // Restore valid q_RxLevMin / t_ReselectionNR
  carrier->q_RxLevMin = -70;
  carrier->t_ReselectionNR = 0;

  // Invalid threshX_HighP (below 0)
  carrier->threshX_HighP = -1;
  try_encode(sib4, false);
  carrier->threshX_HighP = 0;

  // Invalid threshX_LowP (below 0)
  carrier->threshX_LowP = -1;
  try_encode(sib4, false);
  carrier->threshX_LowP = 0;

  // Invalid threshX_HighQ (below 0)
  carrier->threshX_Q->threshX_HighQ = -1;
  try_encode(sib4, false);
  carrier->threshX_Q->threshX_HighQ = 0;

  // Invalid threshX_LowQ (below 0)
  carrier->threshX_Q->threshX_LowQ = -1;
  try_encode(sib4, false);
  carrier->threshX_Q->threshX_LowQ = 0;

  // Invalid q_OffsetFreq (outside [-24,24] enum range)
  *qoff = 99;
  try_encode(sib4, false);

  ASN_STRUCT_FREE(asn_DEF_NR_SIB4, sib4);
}

static void init_bit_string(BIT_STRING_t *bs, const uint8_t *bytes, size_t size, int bits_unused)
{
  bs->buf = (uint8_t *)calloc_or_fail(size, 1);
  memcpy(bs->buf, bytes, size);
  bs->size = size;
  bs->bits_unused = bits_unused;
}

template <typename T>
static T *uper_roundtrip(const asn_TYPE_descriptor_t *td, const T *src)
{
  void *buf = nullptr;
  ssize_t enc_len = uper_encode_to_new_buffer(td, nullptr, src, &buf);
  EXPECT_GT(enc_len, 0);
  EXPECT_NE(buf, nullptr);
  T *decoded = nullptr;
  if (enc_len > 0 && buf != nullptr) {
    asn_dec_rval_t dec = uper_decode_complete(nullptr, td, (void **)&decoded, buf, (size_t)enc_len);
    EXPECT_EQ(dec.code, RC_OK);
    EXPECT_NE(decoded, nullptr);
  }
  free(buf);
  return decoded;
}

TEST(nr_asn1, ca_bandwidth_class_nr_r17_uper_roundtrip)
{
  const NR_CA_BandwidthClassNR_r17_t values[] = {
      NR_CA_BandwidthClassNR_r17_r,
      NR_CA_BandwidthClassNR_r17_s,
      NR_CA_BandwidthClassNR_r17_t_val,
      NR_CA_BandwidthClassNR_r17_u,
  };
  for (NR_CA_BandwidthClassNR_r17_t val : values) {
    uint8_t *buf = nullptr;
    ssize_t enc_len = uper_encode_to_new_buffer(&asn_DEF_NR_CA_BandwidthClassNR_r17, nullptr, &val, (void **)&buf);
    ASSERT_EQ(enc_len, 1);
    ASSERT_NE(buf, nullptr);
    if (val == NR_CA_BandwidthClassNR_r17_t_val) {
      EXPECT_EQ(val, 2L);
      EXPECT_EQ(buf[0], 0x40);
    }

    NR_CA_BandwidthClassNR_r17_t *decoded = nullptr;
    asn_dec_rval_t dec =
        uper_decode_complete(nullptr, &asn_DEF_NR_CA_BandwidthClassNR_r17, (void **)&decoded, buf, (size_t)enc_len);
    ASSERT_EQ(dec.code, RC_OK);
    ASSERT_NE(decoded, nullptr);
    EXPECT_EQ(*decoded, val);
    if (val == NR_CA_BandwidthClassNR_r17_t_val) {
      EXPECT_EQ(*decoded, 2L);
    }

    ASN_STRUCT_FREE(asn_DEF_NR_CA_BandwidthClassNR_r17, decoded);
    free(buf);
  }
}

TEST(nr_asn1, sib1_iab_and_mobile_iab_roundtrip)
{
  NR_BCCH_DL_SCH_Message_t *msg = (NR_BCCH_DL_SCH_Message_t *)calloc_or_fail(1, sizeof(*msg));
  msg->message.present = NR_BCCH_DL_SCH_MessageType_PR_c1;
  msg->message.choice.c1 = (decltype(msg->message.choice.c1))calloc_or_fail(1, sizeof(*msg->message.choice.c1));
  msg->message.choice.c1->present = NR_BCCH_DL_SCH_MessageType__c1_PR_systemInformationBlockType1;

  NR_SIB1_t *sib1 = (NR_SIB1_t *)calloc_or_fail(1, sizeof(*sib1));
  msg->message.choice.c1->choice.systemInformationBlockType1 = sib1;

  NR_PLMN_IdentityInfo_t *plmn_info = (NR_PLMN_IdentityInfo_t *)calloc_or_fail(1, sizeof(*plmn_info));
  NR_PLMN_Identity_t *plmn = (NR_PLMN_Identity_t *)calloc_or_fail(1, sizeof(*plmn));
  plmn->mcc = (struct NR_MCC *)calloc_or_fail(1, sizeof(*plmn->mcc));
  for (long d : {0L, 0L, 1L}) {
    NR_MCC_MNC_Digit_t *digit = (NR_MCC_MNC_Digit_t *)calloc_or_fail(1, sizeof(*digit));
    *digit = d;
    ASN_SEQUENCE_ADD(&plmn->mcc->list, digit);
  }
  for (long d : {0L, 1L}) {
    NR_MCC_MNC_Digit_t *digit = (NR_MCC_MNC_Digit_t *)calloc_or_fail(1, sizeof(*digit));
    *digit = d;
    ASN_SEQUENCE_ADD(&plmn->mnc.list, digit);
  }
  ASN_SEQUENCE_ADD(&plmn_info->plmn_IdentityList.list, plmn);

  const uint8_t cell_id_bytes[5] = {0x00, 0x00, 0x06, 0x6c, 0x10};
  init_bit_string(&plmn_info->cellIdentity, cell_id_bytes, sizeof(cell_id_bytes), 4);
  plmn_info->cellReservedForOperatorUse = NR_PLMN_IdentityInfo__cellReservedForOperatorUse_notReserved;

  plmn_info->ext1 = (decltype(plmn_info->ext1))calloc_or_fail(1, sizeof(*plmn_info->ext1));
  plmn_info->ext1->iab_Support_r16 = (long *)calloc_or_fail(1, sizeof(long));
  *plmn_info->ext1->iab_Support_r16 = NR_PLMN_IdentityInfo__ext1__iab_Support_r16_true;

  plmn_info->ext3 = (decltype(plmn_info->ext3))calloc_or_fail(1, sizeof(*plmn_info->ext3));
  plmn_info->ext3->mobileIAB_Support_r18 = (long *)calloc_or_fail(1, sizeof(long));
  *plmn_info->ext3->mobileIAB_Support_r18 = NR_PLMN_IdentityInfo__ext3__mobileIAB_Support_r18_true;

  ASN_SEQUENCE_ADD(&sib1->cellAccessRelatedInfo.plmn_IdentityInfoList.list, plmn_info);

  sib1->nonCriticalExtension = (NR_SIB1_v1610_IEs_t *)calloc_or_fail(1, sizeof(NR_SIB1_v1610_IEs_t));
  NR_SIB1_v1630_IEs_t *v1630 = (NR_SIB1_v1630_IEs_t *)calloc_or_fail(1, sizeof(*v1630));
  sib1->nonCriticalExtension->nonCriticalExtension = v1630;
  NR_SIB1_v1700_IEs_t *v1700 = (NR_SIB1_v1700_IEs_t *)calloc_or_fail(1, sizeof(*v1700));
  v1630->nonCriticalExtension = v1700;
  NR_SIB1_v1740_IEs_t *v1740 = (NR_SIB1_v1740_IEs_t *)calloc_or_fail(1, sizeof(*v1740));
  v1700->nonCriticalExtension = v1740;
  NR_SIB1_v1800_IEs_t *v1800 = (NR_SIB1_v1800_IEs_t *)calloc_or_fail(1, sizeof(*v1800));
  v1740->nonCriticalExtension = v1800;
  v1800->mobileIAB_Cell_r18 = (long *)calloc_or_fail(1, sizeof(long));
  *v1800->mobileIAB_Cell_r18 = NR_SIB1_v1800_IEs__mobileIAB_Cell_r18_true;

  NR_BCCH_DL_SCH_Message_t *decoded = uper_roundtrip(&asn_DEF_NR_BCCH_DL_SCH_Message, msg);
  ASSERT_NE(decoded, nullptr);
  ASSERT_EQ(decoded->message.present, NR_BCCH_DL_SCH_MessageType_PR_c1);
  ASSERT_EQ(decoded->message.choice.c1->present, NR_BCCH_DL_SCH_MessageType__c1_PR_systemInformationBlockType1);
  NR_SIB1_t *dsib1 = decoded->message.choice.c1->choice.systemInformationBlockType1;
  ASSERT_EQ(dsib1->cellAccessRelatedInfo.plmn_IdentityInfoList.list.count, 1);
  NR_PLMN_IdentityInfo_t *dplmn = dsib1->cellAccessRelatedInfo.plmn_IdentityInfoList.list.array[0];
  ASSERT_NE(dplmn->ext1, nullptr);
  ASSERT_NE(dplmn->ext1->iab_Support_r16, nullptr);
  EXPECT_EQ(*dplmn->ext1->iab_Support_r16, NR_PLMN_IdentityInfo__ext1__iab_Support_r16_true);
  ASSERT_NE(dplmn->ext3, nullptr);
  ASSERT_NE(dplmn->ext3->mobileIAB_Support_r18, nullptr);
  EXPECT_EQ(*dplmn->ext3->mobileIAB_Support_r18, NR_PLMN_IdentityInfo__ext3__mobileIAB_Support_r18_true);

  ASSERT_NE(dsib1->nonCriticalExtension, nullptr);
  ASSERT_NE(dsib1->nonCriticalExtension->nonCriticalExtension, nullptr);
  ASSERT_NE(dsib1->nonCriticalExtension->nonCriticalExtension->nonCriticalExtension, nullptr);
  ASSERT_NE(dsib1->nonCriticalExtension->nonCriticalExtension->nonCriticalExtension->nonCriticalExtension, nullptr);
  NR_SIB1_v1800_IEs_t *dv1800 =
      dsib1->nonCriticalExtension->nonCriticalExtension->nonCriticalExtension->nonCriticalExtension->nonCriticalExtension;
  ASSERT_NE(dv1800, nullptr);
  ASSERT_NE(dv1800->mobileIAB_Cell_r18, nullptr);
  EXPECT_EQ(*dv1800->mobileIAB_Cell_r18, NR_SIB1_v1800_IEs__mobileIAB_Cell_r18_true);

  ASN_STRUCT_FREE(asn_DEF_NR_BCCH_DL_SCH_Message, msg);
  ASN_STRUCT_FREE(asn_DEF_NR_BCCH_DL_SCH_Message, decoded);
}

TEST(nr_asn1, rrc_setup_complete_iab_and_miab_roundtrip)
{
  NR_UL_DCCH_Message_t *msg = (NR_UL_DCCH_Message_t *)calloc_or_fail(1, sizeof(*msg));
  msg->message.present = NR_UL_DCCH_MessageType_PR_c1;
  msg->message.choice.c1 = (decltype(msg->message.choice.c1))calloc_or_fail(1, sizeof(*msg->message.choice.c1));
  msg->message.choice.c1->present = NR_UL_DCCH_MessageType__c1_PR_rrcSetupComplete;

  NR_RRCSetupComplete_t *sc = (NR_RRCSetupComplete_t *)calloc_or_fail(1, sizeof(*sc));
  msg->message.choice.c1->choice.rrcSetupComplete = sc;
  sc->rrc_TransactionIdentifier = 1;
  sc->criticalExtensions.present = NR_RRCSetupComplete__criticalExtensions_PR_rrcSetupComplete;

  NR_RRCSetupComplete_IEs_t *ies = (NR_RRCSetupComplete_IEs_t *)calloc_or_fail(1, sizeof(*ies));
  sc->criticalExtensions.choice.rrcSetupComplete = ies;
  ies->selectedPLMN_Identity = 1;
  const uint8_t nas_bytes[4] = {0x7e, 0x00, 0x41, 0x79};
  ASSERT_EQ(OCTET_STRING_fromBuf(&ies->dedicatedNAS_Message, (const char *)nas_bytes, sizeof(nas_bytes)), 0);

  NR_RRCSetupComplete_v1610_IEs_t *v1610 = (NR_RRCSetupComplete_v1610_IEs_t *)calloc_or_fail(1, sizeof(*v1610));
  ies->nonCriticalExtension = v1610;
  v1610->iab_NodeIndication_r16 = (long *)calloc_or_fail(1, sizeof(long));
  *v1610->iab_NodeIndication_r16 = NR_RRCSetupComplete_v1610_IEs__iab_NodeIndication_r16_true;

  NR_RRCSetupComplete_v1690_IEs_t *v1690 = (NR_RRCSetupComplete_v1690_IEs_t *)calloc_or_fail(1, sizeof(*v1690));
  v1610->nonCriticalExtension = v1690;
  NR_RRCSetupComplete_v1700_IEs_t *v1700 = (NR_RRCSetupComplete_v1700_IEs_t *)calloc_or_fail(1, sizeof(*v1700));
  v1690->nonCriticalExtension = v1700;
  NR_RRCSetupComplete_v1800_IEs_t *v1800 = (NR_RRCSetupComplete_v1800_IEs_t *)calloc_or_fail(1, sizeof(*v1800));
  v1700->nonCriticalExtension = v1800;
  v1800->mobileIAB_NodeIndication_r18 = (long *)calloc_or_fail(1, sizeof(long));
  *v1800->mobileIAB_NodeIndication_r18 = NR_RRCSetupComplete_v1800_IEs__mobileIAB_NodeIndication_r18_true;

  NR_UL_DCCH_Message_t *decoded = uper_roundtrip(&asn_DEF_NR_UL_DCCH_Message, msg);
  ASSERT_NE(decoded, nullptr);
  ASSERT_EQ(decoded->message.present, NR_UL_DCCH_MessageType_PR_c1);
  ASSERT_EQ(decoded->message.choice.c1->present, NR_UL_DCCH_MessageType__c1_PR_rrcSetupComplete);
  NR_RRCSetupComplete_t *dsc = decoded->message.choice.c1->choice.rrcSetupComplete;
  ASSERT_EQ(dsc->criticalExtensions.present, NR_RRCSetupComplete__criticalExtensions_PR_rrcSetupComplete);
  NR_RRCSetupComplete_v1610_IEs_t *dv1610 = dsc->criticalExtensions.choice.rrcSetupComplete->nonCriticalExtension;
  ASSERT_NE(dv1610, nullptr);
  ASSERT_NE(dv1610->iab_NodeIndication_r16, nullptr);
  EXPECT_EQ(*dv1610->iab_NodeIndication_r16, NR_RRCSetupComplete_v1610_IEs__iab_NodeIndication_r16_true);
  ASSERT_NE(dv1610->nonCriticalExtension, nullptr);
  ASSERT_NE(dv1610->nonCriticalExtension->nonCriticalExtension, nullptr);
  NR_RRCSetupComplete_v1800_IEs_t *dv1800 = dv1610->nonCriticalExtension->nonCriticalExtension->nonCriticalExtension;
  ASSERT_NE(dv1800, nullptr);
  ASSERT_NE(dv1800->mobileIAB_NodeIndication_r18, nullptr);
  EXPECT_EQ(*dv1800->mobileIAB_NodeIndication_r18, NR_RRCSetupComplete_v1800_IEs__mobileIAB_NodeIndication_r18_true);

  ASN_STRUCT_FREE(asn_DEF_NR_UL_DCCH_Message, msg);
  ASN_STRUCT_FREE(asn_DEF_NR_UL_DCCH_Message, decoded);
}

TEST(nr_asn1, rrc_reconfig_and_cell_group_iab_roundtrip)
{
  /* Part 1: DL-DCCH RRCReconfiguration v1610 with BAP-Config-r16 and IAB-IP-AddressConfigurationList-r16 */
  NR_DL_DCCH_Message_t *dl_msg = (NR_DL_DCCH_Message_t *)calloc_or_fail(1, sizeof(*dl_msg));
  dl_msg->message.present = NR_DL_DCCH_MessageType_PR_c1;
  dl_msg->message.choice.c1 = (decltype(dl_msg->message.choice.c1))calloc_or_fail(1, sizeof(*dl_msg->message.choice.c1));
  dl_msg->message.choice.c1->present = NR_DL_DCCH_MessageType__c1_PR_rrcReconfiguration;

  NR_RRCReconfiguration_t *reconf = (NR_RRCReconfiguration_t *)calloc_or_fail(1, sizeof(*reconf));
  dl_msg->message.choice.c1->choice.rrcReconfiguration = reconf;
  reconf->rrc_TransactionIdentifier = 2;
  reconf->criticalExtensions.present = NR_RRCReconfiguration__criticalExtensions_PR_rrcReconfiguration;

  NR_RRCReconfiguration_IEs_t *ies = (NR_RRCReconfiguration_IEs_t *)calloc_or_fail(1, sizeof(*ies));
  reconf->criticalExtensions.choice.rrcReconfiguration = ies;
  NR_RRCReconfiguration_v1530_IEs_t *v1530 = (NR_RRCReconfiguration_v1530_IEs_t *)calloc_or_fail(1, sizeof(*v1530));
  ies->nonCriticalExtension = v1530;
  NR_RRCReconfiguration_v1540_IEs_t *v1540 = (NR_RRCReconfiguration_v1540_IEs_t *)calloc_or_fail(1, sizeof(*v1540));
  v1530->nonCriticalExtension = v1540;
  NR_RRCReconfiguration_v1560_IEs_t *v1560 = (NR_RRCReconfiguration_v1560_IEs_t *)calloc_or_fail(1, sizeof(*v1560));
  v1540->nonCriticalExtension = v1560;
  NR_RRCReconfiguration_v1610_IEs_t *v1610 = (NR_RRCReconfiguration_v1610_IEs_t *)calloc_or_fail(1, sizeof(*v1610));
  v1560->nonCriticalExtension = v1610;

  v1610->bap_Config_r16 = (NR_SetupRelease_BAP_Config_r16_t *)calloc_or_fail(1, sizeof(NR_SetupRelease_BAP_Config_r16_t));
  v1610->bap_Config_r16->present = NR_SetupRelease_BAP_Config_r16_PR_setup;
  NR_BAP_Config_r16_t *bap_cfg = (NR_BAP_Config_r16_t *)calloc_or_fail(1, sizeof(*bap_cfg));
  v1610->bap_Config_r16->choice.setup = bap_cfg;

  const uint8_t mt_bap_addr[2] = {0x0a, 0x80}; /* 10-bit BAP addr 0x02a */
  bap_cfg->bap_Address_r16 = (BIT_STRING_t *)calloc_or_fail(1, sizeof(BIT_STRING_t));
  init_bit_string(bap_cfg->bap_Address_r16, mt_bap_addr, sizeof(mt_bap_addr), 6);

  bap_cfg->defaultUL_BAP_RoutingID_r16 = (NR_BAP_RoutingID_r16_t *)calloc_or_fail(1, sizeof(NR_BAP_RoutingID_r16_t));
  const uint8_t donor_bap_addr[2] = {0x00, 0x40}; /* 10-bit BAP addr 0x001 */
  const uint8_t bap_path_id[2] = {0x01, 0xc0};    /* 10-bit path id 0x007 */
  init_bit_string(&bap_cfg->defaultUL_BAP_RoutingID_r16->bap_Address_r16, donor_bap_addr, sizeof(donor_bap_addr), 6);
  init_bit_string(&bap_cfg->defaultUL_BAP_RoutingID_r16->bap_PathId_r16, bap_path_id, sizeof(bap_path_id), 6);

  const uint8_t def_bh_rlc[2] = {0x00, 0x03};
  bap_cfg->defaultUL_BH_RLC_Channel_r16 = (NR_BH_RLC_ChannelID_r16_t *)calloc_or_fail(1, sizeof(NR_BH_RLC_ChannelID_r16_t));
  init_bit_string(bap_cfg->defaultUL_BH_RLC_Channel_r16, def_bh_rlc, sizeof(def_bh_rlc), 0);
  bap_cfg->flowControlFeedbackType_r16 = (long *)calloc_or_fail(1, sizeof(long));
  *bap_cfg->flowControlFeedbackType_r16 = NR_BAP_Config_r16__flowControlFeedbackType_r16_both;

  v1610->iab_IP_AddressConfigurationList_r16 =
      (NR_IAB_IP_AddressConfigurationList_r16_t *)calloc_or_fail(1, sizeof(NR_IAB_IP_AddressConfigurationList_r16_t));
  v1610->iab_IP_AddressConfigurationList_r16->iab_IP_AddressToAddModList_r16 =
      (decltype(v1610->iab_IP_AddressConfigurationList_r16->iab_IP_AddressToAddModList_r16))calloc_or_fail(
          1, sizeof(*v1610->iab_IP_AddressConfigurationList_r16->iab_IP_AddressToAddModList_r16));

  NR_IAB_IP_AddressConfiguration_r16_t *ip_cfg =
      (NR_IAB_IP_AddressConfiguration_r16_t *)calloc_or_fail(1, sizeof(*ip_cfg));
  ip_cfg->iab_IP_AddressIndex_r16 = 3;
  ip_cfg->iab_IP_Address_r16 = (NR_IAB_IP_Address_r16_t *)calloc_or_fail(1, sizeof(NR_IAB_IP_Address_r16_t));
  ip_cfg->iab_IP_Address_r16->present = NR_IAB_IP_Address_r16_PR_iPv4_Address_r16;
  const uint8_t ipv4_addr[4] = {10, 53, 3, 10};
  init_bit_string(&ip_cfg->iab_IP_Address_r16->choice.iPv4_Address_r16, ipv4_addr, sizeof(ipv4_addr), 0);
  ip_cfg->iab_IP_Usage_r16 = (NR_IAB_IP_Usage_r16_t *)calloc_or_fail(1, sizeof(NR_IAB_IP_Usage_r16_t));
  *ip_cfg->iab_IP_Usage_r16 = NR_IAB_IP_Usage_r16_f1_C;
  ip_cfg->iab_donor_DU_BAP_Address_r16 = (BIT_STRING_t *)calloc_or_fail(1, sizeof(BIT_STRING_t));
  init_bit_string(ip_cfg->iab_donor_DU_BAP_Address_r16, donor_bap_addr, sizeof(donor_bap_addr), 6);
  ASN_SEQUENCE_ADD(&v1610->iab_IP_AddressConfigurationList_r16->iab_IP_AddressToAddModList_r16->list, ip_cfg);

  NR_DL_DCCH_Message_t *dl_dec = uper_roundtrip(&asn_DEF_NR_DL_DCCH_Message, dl_msg);
  ASSERT_NE(dl_dec, nullptr);
  NR_RRCReconfiguration_v1610_IEs_t *dv1610 = dl_dec->message.choice.c1->choice.rrcReconfiguration->criticalExtensions.choice
                                                .rrcReconfiguration->nonCriticalExtension->nonCriticalExtension
                                                ->nonCriticalExtension->nonCriticalExtension;
  ASSERT_NE(dv1610, nullptr);
  ASSERT_NE(dv1610->bap_Config_r16, nullptr);
  ASSERT_EQ(dv1610->bap_Config_r16->present, NR_SetupRelease_BAP_Config_r16_PR_setup);
  NR_BAP_Config_r16_t *dbap = dv1610->bap_Config_r16->choice.setup;
  ASSERT_NE(dbap->bap_Address_r16, nullptr);
  ASSERT_EQ(dbap->bap_Address_r16->size, 2u);
  EXPECT_EQ(dbap->bap_Address_r16->buf[0], mt_bap_addr[0]);
  EXPECT_EQ(dbap->bap_Address_r16->buf[1] & 0xc0, mt_bap_addr[1]);
  ASSERT_NE(dbap->defaultUL_BAP_RoutingID_r16, nullptr);
  EXPECT_EQ(dbap->defaultUL_BAP_RoutingID_r16->bap_PathId_r16.buf[0], bap_path_id[0]);
  ASSERT_NE(dbap->defaultUL_BH_RLC_Channel_r16, nullptr);
  EXPECT_EQ(memcmp(dbap->defaultUL_BH_RLC_Channel_r16->buf, def_bh_rlc, sizeof(def_bh_rlc)), 0);
  ASSERT_NE(dbap->flowControlFeedbackType_r16, nullptr);
  EXPECT_EQ(*dbap->flowControlFeedbackType_r16, NR_BAP_Config_r16__flowControlFeedbackType_r16_both);

  ASSERT_NE(dv1610->iab_IP_AddressConfigurationList_r16, nullptr);
  ASSERT_NE(dv1610->iab_IP_AddressConfigurationList_r16->iab_IP_AddressToAddModList_r16, nullptr);
  ASSERT_EQ(dv1610->iab_IP_AddressConfigurationList_r16->iab_IP_AddressToAddModList_r16->list.count, 1);
  NR_IAB_IP_AddressConfiguration_r16_t *dip =
      dv1610->iab_IP_AddressConfigurationList_r16->iab_IP_AddressToAddModList_r16->list.array[0];
  EXPECT_EQ(dip->iab_IP_AddressIndex_r16, 3L);
  ASSERT_NE(dip->iab_IP_Address_r16, nullptr);
  ASSERT_EQ(dip->iab_IP_Address_r16->present, NR_IAB_IP_Address_r16_PR_iPv4_Address_r16);
  EXPECT_EQ(memcmp(dip->iab_IP_Address_r16->choice.iPv4_Address_r16.buf, ipv4_addr, sizeof(ipv4_addr)), 0);
  ASSERT_NE(dip->iab_IP_Usage_r16, nullptr);
  EXPECT_EQ(*dip->iab_IP_Usage_r16, NR_IAB_IP_Usage_r16_f1_C);

  ASN_STRUCT_FREE(asn_DEF_NR_DL_DCCH_Message, dl_msg);
  ASN_STRUCT_FREE(asn_DEF_NR_DL_DCCH_Message, dl_dec);

  /* Part 2: NR_CellGroupConfig with ext2 (bap_Address_r16 + bh_RLC_ChannelToAddModList_r16) and ext4 (IAB-ResourceConfig-r17) */
  NR_CellGroupConfig_t *cg = (NR_CellGroupConfig_t *)calloc_or_fail(1, sizeof(*cg));
  cg->cellGroupId = 0;

  cg->ext2 = (decltype(cg->ext2))calloc_or_fail(1, sizeof(*cg->ext2));
  cg->ext2->bap_Address_r16 = (BIT_STRING_t *)calloc_or_fail(1, sizeof(BIT_STRING_t));
  init_bit_string(cg->ext2->bap_Address_r16, mt_bap_addr, sizeof(mt_bap_addr), 6);
  cg->ext2->bh_RLC_ChannelToAddModList_r16 =
      (decltype(cg->ext2->bh_RLC_ChannelToAddModList_r16))calloc_or_fail(
          1, sizeof(*cg->ext2->bh_RLC_ChannelToAddModList_r16));

  NR_BH_RLC_ChannelConfig_r16_t *bh_ch = (NR_BH_RLC_ChannelConfig_r16_t *)calloc_or_fail(1, sizeof(*bh_ch));
  bh_ch->bh_LogicalChannelIdentity_r16 =
      (NR_BH_LogicalChannelIdentity_r16_t *)calloc_or_fail(1, sizeof(NR_BH_LogicalChannelIdentity_r16_t));
  bh_ch->bh_LogicalChannelIdentity_r16->present = NR_BH_LogicalChannelIdentity_r16_PR_bh_LogicalChannelIdentityExt_r16;
  bh_ch->bh_LogicalChannelIdentity_r16->choice.bh_LogicalChannelIdentityExt_r16 = 320;
  init_bit_string(&bh_ch->bh_RLC_ChannelID_r16, def_bh_rlc, sizeof(def_bh_rlc), 0);
  ASN_SEQUENCE_ADD(&cg->ext2->bh_RLC_ChannelToAddModList_r16->list, bh_ch);

  cg->ext4 = (decltype(cg->ext4))calloc_or_fail(1, sizeof(*cg->ext4));
  cg->ext4->iab_ResourceConfigToAddModList_r17 =
      (decltype(cg->ext4->iab_ResourceConfigToAddModList_r17))calloc_or_fail(
          1, sizeof(*cg->ext4->iab_ResourceConfigToAddModList_r17));
  NR_IAB_ResourceConfig_r17_t *res_cfg = (NR_IAB_ResourceConfig_r17_t *)calloc_or_fail(1, sizeof(*res_cfg));
  res_cfg->iab_ResourceConfigID_r17 = 42;
  res_cfg->slotList_r17 = (decltype(res_cfg->slotList_r17))calloc_or_fail(1, sizeof(*res_cfg->slotList_r17));
  long *slot0 = (long *)calloc_or_fail(1, sizeof(long));
  *slot0 = 7;
  ASN_SEQUENCE_ADD(&res_cfg->slotList_r17->list, slot0);
  res_cfg->periodicitySlotList_r17 = (long *)calloc_or_fail(1, sizeof(long));
  *res_cfg->periodicitySlotList_r17 = NR_IAB_ResourceConfig_r17__periodicitySlotList_r17_ms5;
  res_cfg->slotListSubcarrierSpacing_r17 = (NR_SubcarrierSpacing_t *)calloc_or_fail(1, sizeof(NR_SubcarrierSpacing_t));
  *res_cfg->slotListSubcarrierSpacing_r17 = NR_SubcarrierSpacing_kHz30;
  ASN_SEQUENCE_ADD(&cg->ext4->iab_ResourceConfigToAddModList_r17->list, res_cfg);

  NR_CellGroupConfig_t *cg_dec = uper_roundtrip(&asn_DEF_NR_CellGroupConfig, cg);
  ASSERT_NE(cg_dec, nullptr);
  ASSERT_NE(cg_dec->ext2, nullptr);
  ASSERT_NE(cg_dec->ext2->bap_Address_r16, nullptr);
  EXPECT_EQ(cg_dec->ext2->bap_Address_r16->buf[0], mt_bap_addr[0]);
  ASSERT_NE(cg_dec->ext2->bh_RLC_ChannelToAddModList_r16, nullptr);
  ASSERT_EQ(cg_dec->ext2->bh_RLC_ChannelToAddModList_r16->list.count, 1);
  NR_BH_RLC_ChannelConfig_r16_t *dbh = cg_dec->ext2->bh_RLC_ChannelToAddModList_r16->list.array[0];
  ASSERT_NE(dbh->bh_LogicalChannelIdentity_r16, nullptr);
  EXPECT_EQ(dbh->bh_LogicalChannelIdentity_r16->present, NR_BH_LogicalChannelIdentity_r16_PR_bh_LogicalChannelIdentityExt_r16);
  EXPECT_EQ(dbh->bh_LogicalChannelIdentity_r16->choice.bh_LogicalChannelIdentityExt_r16, 320L);
  EXPECT_EQ(memcmp(dbh->bh_RLC_ChannelID_r16.buf, def_bh_rlc, sizeof(def_bh_rlc)), 0);

  ASSERT_NE(cg_dec->ext4, nullptr);
  ASSERT_NE(cg_dec->ext4->iab_ResourceConfigToAddModList_r17, nullptr);
  ASSERT_EQ(cg_dec->ext4->iab_ResourceConfigToAddModList_r17->list.count, 1);
  NR_IAB_ResourceConfig_r17_t *dres = cg_dec->ext4->iab_ResourceConfigToAddModList_r17->list.array[0];
  EXPECT_EQ(dres->iab_ResourceConfigID_r17, 42L);
  ASSERT_NE(dres->slotList_r17, nullptr);
  ASSERT_EQ(dres->slotList_r17->list.count, 1);
  EXPECT_EQ(*dres->slotList_r17->list.array[0], 7L);
  ASSERT_NE(dres->periodicitySlotList_r17, nullptr);
  EXPECT_EQ(*dres->periodicitySlotList_r17, NR_IAB_ResourceConfig_r17__periodicitySlotList_r17_ms5);

  ASN_STRUCT_FREE(asn_DEF_NR_CellGroupConfig, cg);
  ASN_STRUCT_FREE(asn_DEF_NR_CellGroupConfig, cg_dec);
}

TEST(nr_asn1, iab_other_information_and_ue_cap_roundtrip)
{
  /* Part 1: UL-DCCH c2 -> iabOtherInformation_r16 with iab_IP_Request_r16 */
  NR_UL_DCCH_Message_t *ul_msg = (NR_UL_DCCH_Message_t *)calloc_or_fail(1, sizeof(*ul_msg));
  ul_msg->message.present = NR_UL_DCCH_MessageType_PR_messageClassExtension;
  ul_msg->message.choice.messageClassExtension =
      (decltype(ul_msg->message.choice.messageClassExtension))calloc_or_fail(
          1, sizeof(*ul_msg->message.choice.messageClassExtension));
  ul_msg->message.choice.messageClassExtension->present = NR_UL_DCCH_MessageType__messageClassExtension_PR_c2;
  ul_msg->message.choice.messageClassExtension->choice.c2 =
      (decltype(ul_msg->message.choice.messageClassExtension->choice.c2))calloc_or_fail(
          1, sizeof(*ul_msg->message.choice.messageClassExtension->choice.c2));
  ul_msg->message.choice.messageClassExtension->choice.c2->present =
      NR_UL_DCCH_MessageType__messageClassExtension__c2_PR_iabOtherInformation_r16;

  NR_IABOtherInformation_r16_t *iab_info = (NR_IABOtherInformation_r16_t *)calloc_or_fail(1, sizeof(*iab_info));
  ul_msg->message.choice.messageClassExtension->choice.c2->choice.iabOtherInformation_r16 = iab_info;
  iab_info->dummy = 3;
  iab_info->criticalExtensions.present = NR_IABOtherInformation_r16__criticalExtensions_PR_iabOtherInformation_r16;
  NR_IABOtherInformation_r16_IEs_t *iab_ies = (NR_IABOtherInformation_r16_IEs_t *)calloc_or_fail(1, sizeof(*iab_ies));
  iab_info->criticalExtensions.choice.iabOtherInformation_r16 = iab_ies;
  iab_ies->ip_InfoType_r16.present = NR_IABOtherInformation_r16_IEs__ip_InfoType_r16_PR_iab_IP_Request_r16;
  iab_ies->ip_InfoType_r16.choice.iab_IP_Request_r16 =
      (decltype(iab_ies->ip_InfoType_r16.choice.iab_IP_Request_r16))calloc_or_fail(
          1, sizeof(*iab_ies->ip_InfoType_r16.choice.iab_IP_Request_r16));

  NR_IAB_IP_AddressNumReq_r16_t *num_req = (NR_IAB_IP_AddressNumReq_r16_t *)calloc_or_fail(1, sizeof(*num_req));
  num_req->f1_C_Traffic_NumReq_r16 = (long *)calloc_or_fail(1, sizeof(long));
  *num_req->f1_C_Traffic_NumReq_r16 = 1;
  num_req->f1_U_Traffic_NumReq_r16 = (long *)calloc_or_fail(1, sizeof(long));
  *num_req->f1_U_Traffic_NumReq_r16 = 2;
  iab_ies->ip_InfoType_r16.choice.iab_IP_Request_r16->iab_IPv4_AddressNumReq_r16 = num_req;

  NR_UL_DCCH_Message_t *ul_dec = uper_roundtrip(&asn_DEF_NR_UL_DCCH_Message, ul_msg);
  ASSERT_NE(ul_dec, nullptr);
  ASSERT_EQ(ul_dec->message.present, NR_UL_DCCH_MessageType_PR_messageClassExtension);
  ASSERT_EQ(ul_dec->message.choice.messageClassExtension->present, NR_UL_DCCH_MessageType__messageClassExtension_PR_c2);
  ASSERT_EQ(ul_dec->message.choice.messageClassExtension->choice.c2->present,
            NR_UL_DCCH_MessageType__messageClassExtension__c2_PR_iabOtherInformation_r16);
  NR_IABOtherInformation_r16_t *diab =
      ul_dec->message.choice.messageClassExtension->choice.c2->choice.iabOtherInformation_r16;
  EXPECT_EQ(diab->dummy, 3L);
  NR_IABOtherInformation_r16_IEs_t *dies = diab->criticalExtensions.choice.iabOtherInformation_r16;
  ASSERT_EQ(dies->ip_InfoType_r16.present, NR_IABOtherInformation_r16_IEs__ip_InfoType_r16_PR_iab_IP_Request_r16);
  NR_IAB_IP_AddressNumReq_r16_t *dreq = dies->ip_InfoType_r16.choice.iab_IP_Request_r16->iab_IPv4_AddressNumReq_r16;
  ASSERT_NE(dreq, nullptr);
  ASSERT_NE(dreq->f1_C_Traffic_NumReq_r16, nullptr);
  EXPECT_EQ(*dreq->f1_C_Traffic_NumReq_r16, 1L);
  ASSERT_NE(dreq->f1_U_Traffic_NumReq_r16, nullptr);
  EXPECT_EQ(*dreq->f1_U_Traffic_NumReq_r16, 2L);

  ASN_STRUCT_FREE(asn_DEF_NR_UL_DCCH_Message, ul_msg);
  ASN_STRUCT_FREE(asn_DEF_NR_UL_DCCH_Message, ul_dec);

  /* Part 2: NR_UE_NR_Capability (v1610 + v1700 IAB/BAP capabilities) */
  NR_UE_NR_Capability_t *cap = (NR_UE_NR_Capability_t *)calloc_or_fail(1, sizeof(*cap));
  cap->accessStratumRelease = NR_AccessStratumRelease_rel18;
  cap->pdcp_Parameters.maxNumberROHC_ContextSessions = NR_PDCP_Parameters__maxNumberROHC_ContextSessions_cs2;
  NR_BandNR_t *band = (NR_BandNR_t *)calloc_or_fail(1, sizeof(*band));
  band->bandNR = 78;
  ASN_SEQUENCE_ADD(&cap->rf_Parameters.supportedBandListNR.list, band);

  NR_UE_NR_Capability_v1530_t *c1530 = (NR_UE_NR_Capability_v1530_t *)calloc_or_fail(1, sizeof(*c1530));
  cap->nonCriticalExtension = c1530;
  NR_UE_NR_Capability_v1540_t *c1540 = (NR_UE_NR_Capability_v1540_t *)calloc_or_fail(1, sizeof(*c1540));
  c1530->nonCriticalExtension = c1540;
  NR_UE_NR_Capability_v1550_t *c1550 = (NR_UE_NR_Capability_v1550_t *)calloc_or_fail(1, sizeof(*c1550));
  c1540->nonCriticalExtension = c1550;
  NR_UE_NR_Capability_v1560_t *c1560 = (NR_UE_NR_Capability_v1560_t *)calloc_or_fail(1, sizeof(*c1560));
  c1550->nonCriticalExtension = c1560;
  NR_UE_NR_Capability_v1570_t *c1570 = (NR_UE_NR_Capability_v1570_t *)calloc_or_fail(1, sizeof(*c1570));
  c1560->nonCriticalExtension = c1570;
  NR_UE_NR_Capability_v1610_t *c1610 = (NR_UE_NR_Capability_v1610_t *)calloc_or_fail(1, sizeof(*c1610));
  c1570->nonCriticalExtension = c1610;
  c1610->bh_RLF_Indication_r16 = (long *)calloc_or_fail(1, sizeof(long));
  *c1610->bh_RLF_Indication_r16 = NR_UE_NR_Capability_v1610__bh_RLF_Indication_r16_supported;
  c1610->bap_Parameters_r16 = (NR_BAP_Parameters_r16_t *)calloc_or_fail(1, sizeof(NR_BAP_Parameters_r16_t));
  c1610->bap_Parameters_r16->flowControlBH_RLC_ChannelBased_r16 = (long *)calloc_or_fail(1, sizeof(long));
  *c1610->bap_Parameters_r16->flowControlBH_RLC_ChannelBased_r16 =
      NR_BAP_Parameters_r16__flowControlBH_RLC_ChannelBased_r16_supported;
  c1610->bap_Parameters_r16->flowControlRouting_ID_Based_r16 = (long *)calloc_or_fail(1, sizeof(long));
  *c1610->bap_Parameters_r16->flowControlRouting_ID_Based_r16 =
      NR_BAP_Parameters_r16__flowControlRouting_ID_Based_r16_supported;

  NR_UE_NR_Capability_v1640_t *c1640 = (NR_UE_NR_Capability_v1640_t *)calloc_or_fail(1, sizeof(*c1640));
  c1610->nonCriticalExtension = c1640;
  NR_UE_NR_Capability_v1650_t *c1650 = (NR_UE_NR_Capability_v1650_t *)calloc_or_fail(1, sizeof(*c1650));
  c1640->nonCriticalExtension = c1650;
  NR_UE_NR_Capability_v1690_t *c1690 = (NR_UE_NR_Capability_v1690_t *)calloc_or_fail(1, sizeof(*c1690));
  c1650->nonCriticalExtension = c1690;
  NR_UE_NR_Capability_v1700_t *c1700 = (NR_UE_NR_Capability_v1700_t *)calloc_or_fail(1, sizeof(*c1700));
  c1690->nonCriticalExtension = c1700;
  c1700->bh_RLF_DetectionRecovery_Indication_r17 = (long *)calloc_or_fail(1, sizeof(long));
  *c1700->bh_RLF_DetectionRecovery_Indication_r17 =
      NR_UE_NR_Capability_v1700__bh_RLF_DetectionRecovery_Indication_r17_supported;
  c1700->bap_Parameters_v1700 = (NR_BAP_Parameters_v1700_t *)calloc_or_fail(1, sizeof(NR_BAP_Parameters_v1700_t));
  c1700->bap_Parameters_v1700->bapHeaderRewriting_Rerouting_r17 = (long *)calloc_or_fail(1, sizeof(long));
  *c1700->bap_Parameters_v1700->bapHeaderRewriting_Rerouting_r17 =
      NR_BAP_Parameters_v1700__bapHeaderRewriting_Rerouting_r17_supported;
  c1700->bap_Parameters_v1700->bapHeaderRewriting_Routing_r17 = (long *)calloc_or_fail(1, sizeof(long));
  *c1700->bap_Parameters_v1700->bapHeaderRewriting_Routing_r17 =
      NR_BAP_Parameters_v1700__bapHeaderRewriting_Routing_r17_supported;

  NR_UE_NR_Capability_t *cap_dec = uper_roundtrip(&asn_DEF_NR_UE_NR_Capability, cap);
  ASSERT_NE(cap_dec, nullptr);
  EXPECT_EQ(cap_dec->accessStratumRelease, NR_AccessStratumRelease_rel18);
  NR_UE_NR_Capability_v1610_t *dc1610 = cap_dec->nonCriticalExtension->nonCriticalExtension->nonCriticalExtension
                                           ->nonCriticalExtension->nonCriticalExtension->nonCriticalExtension;
  ASSERT_NE(dc1610, nullptr);
  ASSERT_NE(dc1610->bh_RLF_Indication_r16, nullptr);
  EXPECT_EQ(*dc1610->bh_RLF_Indication_r16, NR_UE_NR_Capability_v1610__bh_RLF_Indication_r16_supported);
  ASSERT_NE(dc1610->bap_Parameters_r16, nullptr);
  ASSERT_NE(dc1610->bap_Parameters_r16->flowControlRouting_ID_Based_r16, nullptr);
  EXPECT_EQ(*dc1610->bap_Parameters_r16->flowControlRouting_ID_Based_r16,
            NR_BAP_Parameters_r16__flowControlRouting_ID_Based_r16_supported);

  NR_UE_NR_Capability_v1700_t *dc1700 =
      dc1610->nonCriticalExtension->nonCriticalExtension->nonCriticalExtension->nonCriticalExtension;
  ASSERT_NE(dc1700, nullptr);
  ASSERT_NE(dc1700->bh_RLF_DetectionRecovery_Indication_r17, nullptr);
  EXPECT_EQ(*dc1700->bh_RLF_DetectionRecovery_Indication_r17,
            NR_UE_NR_Capability_v1700__bh_RLF_DetectionRecovery_Indication_r17_supported);
  ASSERT_NE(dc1700->bap_Parameters_v1700, nullptr);
  ASSERT_NE(dc1700->bap_Parameters_v1700->bapHeaderRewriting_Rerouting_r17, nullptr);
  EXPECT_EQ(*dc1700->bap_Parameters_v1700->bapHeaderRewriting_Rerouting_r17,
            NR_BAP_Parameters_v1700__bapHeaderRewriting_Rerouting_r17_supported);

  ASN_STRUCT_FREE(asn_DEF_NR_UE_NR_Capability, cap);
  ASN_STRUCT_FREE(asn_DEF_NR_UE_NR_Capability, cap_dec);
}

TEST(nr_asn1, do_rrc_setup_complete_iab_and_miab_helpers)
{
  const char nas_payload[] = {0x7e, 0x00, 0x41, 0x79};

  /* 1) Legacy UE via do_RRCSetupComplete omits v1610 IAB indications */
  {
    uint8_t buf[256] = {0};
    int len = do_RRCSetupComplete(buf, sizeof(buf), 1, 1, true, UINT64_MAX, sizeof(nas_payload), nas_payload);
    ASSERT_GT(len, 0);

    NR_UL_DCCH_Message_t *dec = nullptr;
    asn_dec_rval_t r = uper_decode_complete(nullptr, &asn_DEF_NR_UL_DCCH_Message, (void **)&dec, buf, (size_t)len);
    ASSERT_EQ(r.code, RC_OK);
    ASSERT_NE(dec, nullptr);
    NR_RRCSetupComplete_IEs_t *ies = dec->message.choice.c1->choice.rrcSetupComplete->criticalExtensions.choice.rrcSetupComplete;
    EXPECT_EQ(ies->nonCriticalExtension, nullptr);
    ASN_STRUCT_FREE(asn_DEF_NR_UL_DCCH_Message, dec);
  }

  /* 2) Fixed IAB-MT sets v1610->iab_NodeIndication_r16 */
  {
    uint8_t buf[256] = {0};
    int len = do_RRCSetupComplete_iab(
        buf, sizeof(buf), 1, 1, true, UINT64_MAX, sizeof(nas_payload), nas_payload, true, false);
    ASSERT_GT(len, 0);

    NR_UL_DCCH_Message_t *dec = nullptr;
    asn_dec_rval_t r = uper_decode_complete(nullptr, &asn_DEF_NR_UL_DCCH_Message, (void **)&dec, buf, (size_t)len);
    ASSERT_EQ(r.code, RC_OK);
    ASSERT_NE(dec, nullptr);
    NR_RRCSetupComplete_IEs_t *ies = dec->message.choice.c1->choice.rrcSetupComplete->criticalExtensions.choice.rrcSetupComplete;
    ASSERT_NE(ies->nonCriticalExtension, nullptr);
    ASSERT_NE(ies->nonCriticalExtension->iab_NodeIndication_r16, nullptr);
    EXPECT_EQ(*ies->nonCriticalExtension->iab_NodeIndication_r16, NR_RRCSetupComplete_v1610_IEs__iab_NodeIndication_r16_true);
    EXPECT_EQ(ies->nonCriticalExtension->nonCriticalExtension, nullptr);
    ASN_STRUCT_FREE(asn_DEF_NR_UL_DCCH_Message, dec);
  }

  /* 3) Mobile IAB-MT sets v1800->mobileIAB_NodeIndication_r18 */
  {
    uint8_t buf[256] = {0};
    int len = do_RRCSetupComplete_iab(
        buf, sizeof(buf), 2, 1, true, UINT64_MAX, sizeof(nas_payload), nas_payload, false, true);
    ASSERT_GT(len, 0);

    NR_UL_DCCH_Message_t *dec = nullptr;
    asn_dec_rval_t r = uper_decode_complete(nullptr, &asn_DEF_NR_UL_DCCH_Message, (void **)&dec, buf, (size_t)len);
    ASSERT_EQ(r.code, RC_OK);
    ASSERT_NE(dec, nullptr);
    NR_RRCSetupComplete_IEs_t *ies = dec->message.choice.c1->choice.rrcSetupComplete->criticalExtensions.choice.rrcSetupComplete;
    ASSERT_NE(ies->nonCriticalExtension, nullptr);
    EXPECT_EQ(ies->nonCriticalExtension->iab_NodeIndication_r16, nullptr);
    ASSERT_NE(ies->nonCriticalExtension->nonCriticalExtension, nullptr);
    ASSERT_NE(ies->nonCriticalExtension->nonCriticalExtension->nonCriticalExtension, nullptr);
    NR_RRCSetupComplete_v1800_IEs_t *v1800 =
        ies->nonCriticalExtension->nonCriticalExtension->nonCriticalExtension->nonCriticalExtension;
    ASSERT_NE(v1800, nullptr);
    ASSERT_NE(v1800->mobileIAB_NodeIndication_r18, nullptr);
    EXPECT_EQ(*v1800->mobileIAB_NodeIndication_r18, NR_RRCSetupComplete_v1800_IEs__mobileIAB_NodeIndication_r18_true);
    ASN_STRUCT_FREE(asn_DEF_NR_UL_DCCH_Message, dec);
  }
}

TEST(nr_asn1, do_iab_other_information_r16_roundtrip)
{
  uint8_t buf[128] = {0};
  int len = do_IABOtherInformation_r16(buf, sizeof(buf), 2, 1, 2);
  ASSERT_GT(len, 0);

  NR_UL_DCCH_Message_t *dec = nullptr;
  asn_dec_rval_t r = uper_decode_complete(nullptr, &asn_DEF_NR_UL_DCCH_Message, (void **)&dec, buf, (size_t)len);
  ASSERT_EQ(r.code, RC_OK);
  ASSERT_NE(dec, nullptr);
  ASSERT_EQ(dec->message.present, NR_UL_DCCH_MessageType_PR_messageClassExtension);
  ASSERT_EQ(dec->message.choice.messageClassExtension->present, NR_UL_DCCH_MessageType__messageClassExtension_PR_c2);
  ASSERT_EQ(dec->message.choice.messageClassExtension->choice.c2->present,
            NR_UL_DCCH_MessageType__messageClassExtension__c2_PR_iabOtherInformation_r16);
  NR_IABOtherInformation_r16_t *info =
      dec->message.choice.messageClassExtension->choice.c2->choice.iabOtherInformation_r16;
  EXPECT_EQ(info->dummy, 2L);
  NR_IABOtherInformation_r16_IEs_t *ies = info->criticalExtensions.choice.iabOtherInformation_r16;
  ASSERT_EQ(ies->ip_InfoType_r16.present, NR_IABOtherInformation_r16_IEs__ip_InfoType_r16_PR_iab_IP_Request_r16);
  NR_IAB_IP_AddressNumReq_r16_t *req = ies->ip_InfoType_r16.choice.iab_IP_Request_r16->iab_IPv4_AddressNumReq_r16;
  ASSERT_NE(req, nullptr);
  ASSERT_NE(req->f1_C_Traffic_NumReq_r16, nullptr);
  EXPECT_EQ(*req->f1_C_Traffic_NumReq_r16, 1L);
  ASSERT_NE(req->f1_U_Traffic_NumReq_r16, nullptr);
  EXPECT_EQ(*req->f1_U_Traffic_NumReq_r16, 2L);
  ASN_STRUCT_FREE(asn_DEF_NR_UL_DCCH_Message, dec);
}

TEST(nr_asn1, do_nr_measurement_report_sa_and_ts38133_rsrp_index)
{
  // TS 38.133 Table 10.1.6.1-1 [0..127] bounds & calibration points
  EXPECT_EQ(get_rsrp_index(-160), 0u);
  EXPECT_EQ(get_rsrp_index(-157), 0u);
  EXPECT_EQ(get_rsrp_index(-156), 1u);
  EXPECT_EQ(get_rsrp_index(-70), 87u);
  EXPECT_EQ(get_rsrp_index(-60), 97u);
  EXPECT_GT(get_rsrp_index(-60), get_rsrp_index(-70));
  EXPECT_EQ(get_rsrp_index(-31), 126u);
  EXPECT_EQ(get_rsrp_index(-30), 127u);
  EXPECT_EQ(get_rsrp_index(-10), 127u);

  uint8_t buf[256] = {0};
  const uint16_t neigh_pcis[2] = {1u, 3u};
  const int neigh_rsrp[2] = {get_rsrp_index(-60), get_rsrp_index(-75)};
  const int len = do_nrMeasurementReport_SA(1,
                                            NR_MeasTriggerQuantityOffset_PR_rsrp,
                                            true,
                                            NR_NR_RS_Type_ssb,
                                            2u,
                                            get_rsrp_index(-70),
                                            2,
                                            neigh_pcis,
                                            neigh_rsrp,
                                            buf,
                                            sizeof(buf));
  ASSERT_GT(len, 0);

  NR_UL_DCCH_Message_t *dec = nullptr;
  asn_dec_rval_t r = uper_decode_complete(nullptr, &asn_DEF_NR_UL_DCCH_Message, (void **)&dec, buf, (size_t)len);
  ASSERT_EQ(r.code, RC_OK);
  ASSERT_NE(dec, nullptr);
  ASSERT_EQ(dec->message.present, NR_UL_DCCH_MessageType_PR_c1);
  ASSERT_EQ(dec->message.choice.c1->present, NR_UL_DCCH_MessageType__c1_PR_measurementReport);
  NR_MeasurementReport_IEs_t *mr =
      dec->message.choice.c1->choice.measurementReport->criticalExtensions.choice.measurementReport;
  ASSERT_NE(mr, nullptr);
  ASSERT_EQ(mr->measResults.measResultServingMOList.list.count, 1);
  NR_MeasResultServMO_t *serv_mo = mr->measResults.measResultServingMOList.list.array[0];
  ASSERT_NE(serv_mo->measResultServingCell.physCellId, nullptr);
  EXPECT_EQ(*serv_mo->measResultServingCell.physCellId, 2u);
  ASSERT_NE(serv_mo->measResultServingCell.measResult.cellResults.resultsSSB_Cell, nullptr);
  ASSERT_NE(serv_mo->measResultServingCell.measResult.cellResults.resultsSSB_Cell->rsrp, nullptr);
  EXPECT_EQ(*serv_mo->measResultServingCell.measResult.cellResults.resultsSSB_Cell->rsrp, 87u);

  // Best neighbor cell on serving MO must match strongest sorted neighbor (PCI=1, RSRP=97)
  ASSERT_NE(serv_mo->measResultBestNeighCell, nullptr);
  ASSERT_NE(serv_mo->measResultBestNeighCell->physCellId, nullptr);
  EXPECT_EQ(*serv_mo->measResultBestNeighCell->physCellId, 1u);
  ASSERT_NE(serv_mo->measResultBestNeighCell->measResult.cellResults.resultsSSB_Cell, nullptr);
  ASSERT_NE(serv_mo->measResultBestNeighCell->measResult.cellResults.resultsSSB_Cell->rsrp, nullptr);
  EXPECT_EQ(*serv_mo->measResultBestNeighCell->measResult.cellResults.resultsSSB_Cell->rsrp, 97u);

  // Neighbor list
  ASSERT_NE(mr->measResults.measResultNeighCells, nullptr);
  ASSERT_EQ(mr->measResults.measResultNeighCells->present, NR_MeasResults__measResultNeighCells_PR_measResultListNR);
  NR_MeasResultListNR_t *nlist = mr->measResults.measResultNeighCells->choice.measResultListNR;
  ASSERT_EQ(nlist->list.count, 2);
  EXPECT_EQ(*nlist->list.array[0]->physCellId, 1u);
  EXPECT_EQ(*nlist->list.array[0]->measResult.cellResults.resultsSSB_Cell->rsrp, 97u);
  EXPECT_EQ(*nlist->list.array[1]->physCellId, 3u);
  EXPECT_EQ(*nlist->list.array[1]->measResult.cellResults.resultsSSB_Cell->rsrp, 82u);

  ASN_STRUCT_FREE(asn_DEF_NR_UL_DCCH_Message, dec);
}

int main(int argc, char **argv)
{
  logInit();
  testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
