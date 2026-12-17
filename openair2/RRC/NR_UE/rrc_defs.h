/*
 * SPDX-License-Identifier: LicenseRef-CSSL-1.0
 */

/*
 * \brief RRC structures/types definition
 */

#ifndef __OPENAIR_NR_RRC_DEFS_H__
#define __OPENAIR_NR_RRC_DEFS_H__

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <netinet/in.h>

#include "common/platform_types.h"
#include "commonDef.h"
#include "common/platform_constants.h"
#include "common/utils/LOG/log.h"

#include "NR_asn_constant.h"
#include "NR_MeasConfig.h"
#include "NR_CellGroupConfig.h"
#include "NR_RadioBearerConfig.h"
#include "NR_RLC-BearerConfig.h"
#include "NR_TAG.h"
#include "NR_asn_constant.h"
#include "NR_MIB.h"
#include "NR_SIB1.h"
#include "NR_BCCH-BCH-Message.h"
#include "NR_DL-DCCH-Message.h"
#include "NR_SystemInformation.h"
#include "NR_UE-NR-Capability.h"
#include "NR_SL-PreconfigurationNR-r16.h"
#include "NR_MasterInformationBlockSidelink.h"
#include "NR_ReestablishmentCause.h"
#include "NR_MeasurementReport.h"
#include "NR_VarMeasReport.h"

#include "RRC/NR/nr_rrc_common.h"
#include "as_message.h"
#include "common/utils/nr/nr_common.h"
#include "notified_fifo.h"
#include "RRC/NR_UE/nr_mac_rrc_types.h"
#include "LAYER2/nr_bap/nr_bap_entity.h"
#include "LAYER2/nr_bap/nr_bap_ipc.h"
#include "LAYER2/nr_bap/nr_bap_ipsec.h"
#include "LAYER2/nr_bap/nr_bap_tun.h"

#define NB_CNX_UE 2//MAX_MANAGED_RG_PER_MOBILE
#define NR_MAX_MEAS_OBJ 64
#define NR_MAX_MEAS_CONFIG 64
#define NR_MAX_MEAS_ID 64
#define MAX_QUANTITY_CONFIG 2
#define NUMBER_OF_NEIGHBORING_CELLS_MAX 8

typedef enum {
  nr_SecondaryCellGroupConfig_r15=0,
  nr_RadioBearerConfigX_r15=1
} nsa_message_t;

#define MAX_UE_NR_CAPABILITY_SIZE 2048
#define NR_RRC_MAX_BH_RLC_CH 64
#define NR_RRC_MAX_IAB_RESOURCE_CFGS 32

typedef struct nr_iab_bh_ch_map_s {
  bool active;
  uint16_t bh_rlc_ch_id;
  logical_chan_id_t bh_lcid;
  uint16_t peer_bap_addr;
  uint8_t cg_id; /* 0 = MCG, 1 = SCG */
} nr_iab_bh_ch_map_t;

typedef struct nr_iab_cg_timing_s {
  uint64_t last_ta_ns;
  uint16_t last_sfn;
  uint16_t last_slot;
  uint16_t last_t_delta_slots;
  int64_t last_t_delta_ns;
  int64_t last_t_offset_2_ns;
  bool has_ta_update;
  bool has_t_delta;
  bool has_t_offset_2;
} nr_iab_cg_timing_t;

typedef struct nr_iab_resource_cfg_entry_s {
  bool active;
  uint16_t resource_cfg_id;
  long periodicity_slot_list;
  bool has_periodicity;
  long scs;
  bool has_scs;
  size_t num_slots;
  long *slots;
} nr_iab_resource_cfg_entry_t;

typedef struct nr_iab_ip_addr_entry_s {
  bool active;
  long index;
  char ip_str[INET6_ADDRSTRLEN];
  uint8_t prefix_len;
  bool is_ipv4;
  bool is_scg;
  uint32_t ipv4_be;
  uint8_t usage_mask; /* bit0: f1_C, bit1: f1_U */
} nr_iab_ip_addr_entry_t;

typedef struct nr_iab_mt_ctx_s {
  nr_bap_entity_t bap_entity;
  nr_bap_tun_t bap_tun;
  nr_bap_entity_callbacks_t bap_cbs;
  nr_bap_ctrl_event_cbs_t bap_ctrl_cbs;
  nr_bap_ipc_server_t ipc_srv;
  bool bap_initialized;
  bool bap_tun_initialized;
  bool bap_address_configured;
  bool ip_request_sent;
  bool ipc_initialized;
  bool ipc_mt_ready_published;
  bool ipc_mt_update_pending;
  bool ipc_hsna_pending;
  bool has_last_sent_hsna_cfg;
  bool iab_tdd_mac_cbs_registered;
  uint64_t bap_tick_ms;
  uint16_t local_bap_address;
  uint16_t donor_bap_address;
  uint16_t peer_bap_address;
  uint16_t default_ul_bh_rlc_ch;
  bool has_f1c_ipv4;
  bool has_f1u_ipv4;
  uint32_t f1c_ipv4_be;
  uint32_t f1u_ipv4_be;
  uint16_t f1u_donor_bap_address;
  bool has_ai_rnti;
  bool has_ai_ss_id;
  bool has_ai_coreset_id;
  uint16_t ai_rnti;
  uint16_t dci_payload_size_iab;
  uint8_t ai_field_width_bits;
  uint8_t position_in_dci_ai;
  int32_t ai_ss_id;
  int32_t ai_coreset_id;
  uint8_t ai_nrof_candidates[5];
  uint16_t tdd_period_slots;
  uint16_t tdd_num_slots;
  struct {
    bool configured;
    uint8_t dir; /* 0=unset, 1=DL, 2=UL, 3=Flex */
  } iab_mt_tdd_slots[160];
  uint16_t num_ai_combs;
  struct {
    uint16_t comb_id;
    uint8_t num_res;
    uint8_t res[160];
  } ai_combs[64];
  iab_ipc_tdd_hsna_cfg_t pending_hsna_cfg;
  iab_ipc_tdd_hsna_cfg_t last_sent_hsna_cfg;
  uint64_t last_ta_ns;
  uint16_t last_sfn;
  uint16_t last_slot;
  uint16_t last_t_delta_slots;
  int64_t last_t_delta_ns;
  int64_t last_t_offset_2_ns;
  bool has_ta_update;
  bool has_t_delta;
  bool has_t_offset_2;
  nr_iab_cg_timing_t cg_timing[2];
  IAB_IPC_ATOMIC(uint8_t) active_timing_cg_id;
  IAB_IPC_ATOMIC(uint8_t) peer_cg_ue_id[NR_BAP_MAX_ADDRESS + 1];
  bool nrdc_enabled;
  bool simultaneous_rx_tx_multiple_parents;
  bool nrdc_scg_active;
  uint16_t scg_peer_bap_address;
  uint16_t scg_donor_bap_address;
  uint16_t scg_ul_path_id;
  uint16_t scg_ul_bh_rlc_ch;
  bool has_scg_f1c_ipv4;
  uint32_t scg_f1c_ipv4_be;
  bool has_scg_f1u_ipv4;
  uint32_t scg_f1u_ipv4_be;
  uint32_t fast_rlf_ms;
  bool cg_link_failed[2];
  bool cg_rlf_reported[2];
  uint32_t cg_silent_frames[2];
  bool mcg_failure_sent;
  bool scg_failure_sent;
  uint8_t pending_scg_response_buf[64];
  size_t pending_scg_response_len;
  bool has_pending_scg_response;
  nr_bap_ipsec_config_t ipsec_cfg;
  nr_bap_ipsec_state_t ipsec_state;
  char ipc_uds_path[IAB_IPC_UDS_PATH_MAX];
  nr_iab_bh_ch_map_t bh_ch_map[NR_RRC_MAX_BH_RLC_CH];
  nr_iab_resource_cfg_entry_t iab_resources[NR_RRC_MAX_IAB_RESOURCE_CFGS];
  nr_iab_ip_addr_entry_t ip_addrs[NR_BAP_TUN_MAX_ADDRS];
} nr_iab_mt_ctx_t;

void nr_rrc_set_iab_ipc_uds_path(instance_t instance, const char *uds_path);
void nr_rrc_set_iab_ipsec_config(instance_t instance, const nr_bap_ipsec_config_t *cfg);
int64_t nr_rrc_iab_compute_du_tx_delta_ns(const nr_iab_mt_ctx_t *ctx);
typedef struct OAI_NR_UECapability_s {
  uint8_t sdu[MAX_UE_NR_CAPABILITY_SIZE];
  uint16_t sdu_size;
  NR_UE_NR_Capability_t *UE_NR_Capability;
} OAI_NR_UECapability_t;

typedef enum Rrc_State_NR_e {
  RRC_STATE_IDLE_NR = 0,
  RRC_STATE_INACTIVE_NR,
  RRC_STATE_CONNECTED_NR,
  RRC_STATE_DETACH_NR,
} Rrc_State_NR_t;

// 3GPP TS 38.300 Section 9.2.6
typedef enum RA_trigger_e {
  RA_NOT_RUNNING,
  RRC_CONNECTION_SETUP,
  RRC_CONNECTION_REESTABLISHMENT,
  RRC_RESUME_REQUEST,
  DURING_HANDOVER,
  NON_SYNCHRONISED,
  TRANSITION_FROM_RRC_INACTIVE,
  TO_ESTABLISH_TA,
  REQUEST_FOR_OTHER_SI,
  BEAM_FAILURE_RECOVERY,
} RA_trigger_t;

typedef struct UE_RRC_SI_INFO_NR_r17_s {
  bool sib15_validity;
  NR_timer_t sib15_timer;
  bool sib16_validity;
  NR_timer_t sib16_timer;
  bool sib17_validity;
  NR_timer_t sib17_timer;
  bool sib18_validity;
  NR_timer_t sib18_timer;
  bool sib19_validity;
  NR_timer_t sib19_timer;
  bool sib20_validity;
  NR_timer_t sib20_timer;
  bool sib21_validity;
  NR_timer_t sib21_timer;
} NR_UE_RRC_SI_INFO_r17;

typedef struct UE_RRC_SI_INFO_NR_s {
  bool sib_pending;
  uint32_t default_otherSI_map[MAX_SI_GROUPS];
  bool sib1_validity;
  NR_timer_t sib1_timer;
  /// stored SIB1, to revert back to the source PCell upon T304 expiry
  NR_SIB1_t *sib1;
  bool sib2_validity;
  NR_timer_t sib2_timer;
  bool sib3_validity;
  NR_timer_t sib3_timer;
  bool sib4_validity;
  NR_timer_t sib4_timer;
  bool sib5_validity;
  NR_timer_t sib5_timer;
  bool sib6_validity;
  NR_timer_t sib6_timer;
  bool sib7_validity;
  NR_timer_t sib7_timer;
  bool sib8_validity;
  NR_timer_t sib8_timer;
  bool sib9_validity;
  NR_timer_t sib9_timer;
  bool sib10_validity;
  NR_timer_t sib10_timer;
  bool sib11_validity;
  NR_timer_t sib11_timer;
  bool sib12_validity;
  NR_timer_t sib12_timer;
  bool sib13_validity;
  NR_timer_t sib13_timer;
  bool sib14_validity;
  NR_timer_t sib14_timer;
  NR_UE_RRC_SI_INFO_r17 SInfo_r17;
  // Extracted from SIB1
  int scs;
  int sib19_periodicity;
  int sib19_windowposition;
  int si_windowlength;
} NR_UE_RRC_SI_INFO;

typedef struct NR_UE_Timers_Constants_s {
  // timers
  NR_timer_t T300;
  NR_timer_t T301;
  NR_timer_t T302;
  NR_timer_t T304;
  NR_timer_t T310;
  NR_timer_t T311;
  NR_timer_t T319;
  NR_timer_t T320;
  NR_timer_t T321;
  NR_timer_t T325;
  NR_timer_t T380;
  NR_timer_t T390;
  // NTN timer T430 which guards UL SYNC
  NR_timer_t T430;
  // counters
  uint32_t N310_cnt;
  uint32_t N311_cnt;
  // constants (limits configured by the network)
  uint32_t N310_k;
  uint32_t N311_k;
  NR_UE_TimersAndConstants_t *sib1_TimersAndConstants;
} NR_UE_Timers_Constants_t;

typedef enum {
  OUT_OF_SYNC = 0,
  IN_SYNC = 1
} nr_sync_msg_t;

typedef enum { RB_NOT_PRESENT, RB_ESTABLISHED, RB_SUSPENDED } NR_RB_status_t;

typedef struct meas_report_params_s {
  long trigger_quantity;
  long rs_type;
  int reports_sent;
  int max_reports;
  int max_report_cells;
  long report_interval_ms;
  bool neighbor_cell_valid;
  bool report_rsrp;
  NR_timer_t TA2;
  NR_timer_t TA3;
  NR_timer_t periodic_report_timer;
} meas_report_params_t;

typedef struct l3_measurements_s {
  float ssb_filter_coeff_rsrp;
  float csi_RS_filter_coeff_rsrp;
  meas_t serving_cell;
  meas_t neighboring_cell[NUMBER_OF_NEIGHBORING_CELLS_MAX];
  meas_report_params_t meas_report[NR_MAX_MEAS_ID];
} l3_measurements_t;

typedef struct rrcPerNB {
  NR_MeasObjectToAddMod_t *MeasObj[NR_MAX_MEAS_OBJ];
  NR_ReportConfigToAddMod_t *ReportConfig[NR_MAX_MEAS_CONFIG];
  NR_QuantityConfigNR_t *QuantityConfig[MAX_QUANTITY_CONFIG];
  NR_MeasIdToAddMod_t *MeasId[NR_MAX_MEAS_ID];
  NR_VarMeasReport_t *MeasReport[NR_MAX_MEAS_ID];
  NR_MeasGapConfig_t *measGapConfig;
  NR_UE_RRC_SI_INFO SInfo;
  NR_RSRP_Range_t s_measure;
  l3_measurements_t l3_measurements;
} rrcPerNB_t;

typedef struct NR_UE_RRC_INST_s {
  instance_t ue_id;
  rrcPerNB_t perNB[NB_CNX_UE];
  bool access_barred;
  rnti_t rnti;
  uint32_t phyCellID;
  long arfcn_ssb;
  uint64_t cell_identity;

  OAI_NR_UECapability_t UECap;
  NR_UE_Timers_Constants_t timers_and_constants;

  RA_trigger_t ra_trigger;
  NR_ReestablishmentCause_t reestablishment_cause;
  uint32_t reestab_source_pci;
  rnti_t reestab_source_crnti;
  plmn_t plmnID;

  NR_BWP_Id_t dl_bwp_id;
  NR_BWP_Id_t ul_bwp_id;

  NR_RB_status_t Srb[NR_NUM_SRB];
  NR_RB_status_t status_DRBs[MAX_DRBS_PER_UE];
  bool active_RLC_entity[NR_MAX_NUM_LCID];
  bool active_RLC_entity_scg[NR_MAX_NUM_LCID];

  /* KgNB as computed from parameters within USIM card */
  uint8_t kgnb[32];
  /* S-KgNB for NR-DC SCG derived per 3GPP TS 33.501 Annex A.16 */
  uint8_t s_kgnb[32];
  bool has_s_kgnb;
  NR_CipheringAlgorithm_t scg_cipheringAlgorithm;
  e_NR_IntegrityProtAlgorithm scg_integrityProtAlgorithm;
  bool has_scg_security_algos;
  /* Used integrity/ciphering algorithms */
  //RRC_LIST_TYPE(NR_SecurityAlgorithmConfig_t, NR_SecurityAlgorithmConfig) SecurityAlgorithmConfig_list;
  NR_CipheringAlgorithm_t  cipheringAlgorithm;
  e_NR_IntegrityProtAlgorithm  integrityProtAlgorithm;
  long keyToUse;
  bool as_security_activated;
  /// Next Hop Chaining Count
  uint8_t nh[32];
  uint64_t nhcc;

  bool detach_after_release;
  NR_timer_t release_timer;
  NR_RRCRelease_t *RRCRelease;
  long selected_plmn_identity;
  Rrc_State_NR_t nrRrcState;
  // flag to identify 1st reconfiguration after reestablishment
  bool reconfig_after_reestab;
  // 5G-S-TMSI
  uint64_t fiveG_S_TMSI;
  // Frame timing received from MAC
  int current_hfn;
  int current_frame;
  bool sched_reconfsync_sib1;
  //Sidelink params
  NR_SL_PreconfigurationNR_r16_t *sl_preconfig;
  // NTN params
  bool is_NTN_UE;
  NR_NTN_Config_r17_t *target_ntncfg;
  bool process_target_ntncfg;
  notifiedFIFO_t *mac_input_nf[2];
  /* NAS PDU deferred until UL-DCCH exists: consumed in RRCSetupComplete/RRCResumeComplete dedicatedNAS-Message */
  as_nas_info_t pending_initial_nas;
  /// source PCell snapshot, to revert back to the source PCell upon T304 expiry (TS 38.331 5.3.5.8.3)
  struct {
    bool valid;
    uint32_t phyCellID;
    rnti_t rnti;
    uint8_t kgnb[32];
    uint8_t nh[32];
    uint64_t nhcc;
    NR_CipheringAlgorithm_t cipheringAlgorithm;
    e_NR_IntegrityProtAlgorithm integrityProtAlgorithm;
    long keyToUse;
    NR_RB_status_t Srb[NR_NUM_SRB];
    NR_RB_status_t status_DRBs[MAX_DRBS_PER_UE];
    NR_SIB1_t *sib1;
    bool meas_config;
  } ho_source;
  /* 3GPP Rel-16/17/18 IAB-MT / mIAB-MT state */
  bool is_iab_mt;
  bool is_miab_mt;
  bool iab_allow_nas_pdu_session;
  nr_iab_mt_ctx_t iab_ctx;
} NR_UE_RRC_INST_t;

#define RRCLOG_D(f, ...) LOG_D(NR_RRC, "[UE %ld] RNTI 0x%04x " f, rrc->ue_id, rrc->rnti __VA_OPT__(, ) __VA_ARGS__)
#define RRCLOG_I(f, ...) LOG_I(NR_RRC, "[UE %ld] RNTI 0x%04x " f, rrc->ue_id, rrc->rnti __VA_OPT__(, ) __VA_ARGS__)
#define RRCLOG_W(f, ...) LOG_W(NR_RRC, "[UE %ld] RNTI 0x%04x " f, rrc->ue_id, rrc->rnti __VA_OPT__(, ) __VA_ARGS__)
#define RRCLOG_E(f, ...) LOG_E(NR_RRC, "[UE %ld] RNTI 0x%04x " f, rrc->ue_id, rrc->rnti __VA_OPT__(, ) __VA_ARGS__)
#define RRCLOG_A(f, ...) LOG_A(NR_RRC, "[UE %ld] RNTI 0x%04x " f, rrc->ue_id, rrc->rnti __VA_OPT__(, ) __VA_ARGS__)
#endif
