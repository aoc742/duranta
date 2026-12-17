/*
 * SPDX-License-Identifier: LicenseRef-CSSL-1.0
 */

/*!
 * \brief       Header file for nr_rlc_oai_api
 */

#ifndef _NR_RLC_OAI_API_H_
#define _NR_RLC_OAI_API_H_

#include "NR_RLC-BearerConfig.h"
#include "NR_RLC-Config.h"
#include "NR_LogicalChannelIdentity.h"
#include "NR_RadioBearerConfig.h"
#include "NR_CellGroupConfig.h"
#include "nr_rlc_ue_manager.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
  int (*handle_rx_pdu)(void *bap_ctx, uint16_t prior_hop, uint16_t ingress_ch, const uint8_t *pdu, size_t pdu_len);
  int (*trigger_bh_rlf)(void *bap_ctx, uint16_t peer_bap_addr);
  int (*set_local_avail_buf_kb)(void *bap_ctx, uint16_t ch_id, uint32_t avail_kb);
} nr_rlc_bh_bap_ops_t;

void nr_rlc_register_bh_bap_ops(const nr_rlc_bh_bap_ops_t *ops);


struct NR_RLC_Config;
struct NR_LogicalChannelConfig;

int nr_rlc_module_init(nr_rlc_op_mode_t mode);
typedef struct nr_rlc_data_ind {
  logical_chan_id_t ch;
  uint8_t *buf;
  tb_size_t len;
} nr_rlc_data_ind_t;
void nr_mac_rlc_data_ind(const module_id_t  module_idP,
                         const uint16_t ue_id,
                         const bool gnb_flagP,
                         const nr_rlc_data_ind_t *data,
                         int num_data);
/* \brief Fill up to pdu_siz_len RLC PDUs into buffer pointed to by buffer_pP,
 * or until tb_sizeP is reached.  Each PDU is preceded by 3 bytes (nothing is
 * written) that have to be filled by the consumer (with a MAC sub-PDU
 * subheader).  This function fills up to an entire TB in a single call, unlike
 * nr_mac_rlc_data_req() that fills only one RLC PDU in one step.  */
int nr_mac_rlc_multi_data_req(const module_id_t module_idP,
                              const uint16_t ue_id,
                              const bool gnb_flagP,
                              const logical_chan_id_t channel_idP,
                              const tb_size_t tb_sizeP,
                              char *buffer_pP,
                              tb_size_t *pdu_siz,
                              int pdu_siz_len);
int nr_mac_rlc_multi_data_req_ext(const module_id_t module_idP,
                                  const uint16_t ue_id,
                                  const bool gnb_flagP,
                                  const logical_chan_id_t channel_idP,
                                  tb_size_t tb_sizeP,
                                  char *buffer_pP,
                                  tb_size_t *pdu_siz,
                                  int pdu_siz_len,
                                  uint8_t subhdr_bytes);
/* \brief Fill one RLC PDU into buffer pointed to by buffer_pP, or until
 * tb_sizeP is reached. Note that NO header is prepended (for a MAC sub-PDU
 * subheader), and the user of the API has to fill the necessary data. */
tbs_size_t nr_mac_rlc_data_req(const module_id_t  module_idP,
                               const uint16_t ue_id,
                               const bool gnb_flagP,
                               const logical_chan_id_t channel_idP,
                               const tb_size_t tb_sizeP,
                               char *buffer_pP);
rlc_op_status_t nr_rlc_data_req(const protocol_ctxt_t *const ctxt_pP,
                                const srb_flag_t srb_flagP,
                                const rb_id_t rb_idP,
                                const mui_t muiP,
                                sdu_size_t sdu_sizeP,
                                uint8_t *sdu_pP);
void nr_mac_rlc_status_ind(uint16_t ue_id, frame_t frame, int n_ch, const logical_chan_id_t *ch, mac_rlc_status_resp_t *ret);

void nr_rlc_add_srb(int ue_id, int srb_id, const NR_RLC_BearerConfig_t *rlc_BearerConfig);
void nr_rlc_add_drb(int ue_id, int drb_id, const NR_RLC_BearerConfig_t *rlc_BearerConfig);
void nr_rlc_add_drb_sl(int srcid, int drb_id, const NR_SL_RLC_BearerConfig_r16_t *rlc_BearerConfig);

void nr_rlc_set_rlf_handler(int ue_id, rlf_handler_t rlf_h);

logical_chan_id_t nr_rlc_get_lcid_from_rb(int ue_id, bool is_srb, int rb_id);
void nr_rlc_reestablish_entity(int ue_id, int lc_id);
void nr_rlc_remove_ue(int ue_id);
bool nr_rlc_update_id(int from_id, int to_id);

/* test function for CI to trigger reestablishments */
void nr_rlc_test_trigger_reestablishment(int ue_id);

void nr_rlc_release_entity(int ue_id, logical_chan_id_t channel_id);

void nr_rlc_reconfigure_entity(int ue_id, int lc_id, NR_RLC_Config_t *rlc_Config);

int nr_rlc_get_available_tx_space(const int ue_id, const logical_chan_id_t channel_idP);

int nr_rlc_tx_list_occupancy(int ue_id, logical_chan_id_t lcid);

void nr_rlc_activate_avg_time_to_tx(const int ue_id, const logical_chan_id_t channel_id, const bool is_on);

void nr_rlc_srb_recv_sdu(const int ue_id, const logical_chan_id_t channel_id, unsigned char *buf, int size);

bool nr_rlc_activate_srb0(int ue_id,
                          void *data,
                          void (*send_initial_ul_rrc_message)(int rnti, const uint8_t *sdu, sdu_size_t sdu_len, void *data));

bool nr_rlc_get_statistics(int ue_id, int srb_flag, int rb_id, nr_rlc_statistics_t *out);

int nr_rlc_add_bh_rlc_channel(int ue_id,
                              uint16_t bh_rlc_ch_id,
                              logical_chan_id_t bh_lcid,
                              uint16_t peer_bap_addr,
                              const struct NR_RLC_Config *rlc_cfg,
                              void *bap_ctx,
                              uint32_t tx_buf_cap_bytes);
void nr_rlc_release_bh_rlc_channel(int ue_id, logical_chan_id_t bh_lcid);
int nr_rlc_reestablish_bh_rlc_channel(int ue_id, uint16_t bh_rlc_ch_id);
int nr_rlc_update_bh_rlc_peer(int ue_id, uint16_t bh_rlc_ch_id, uint16_t new_peer_bap_addr);
void nr_rlc_bh_refresh_fc_feedback(int ue_id);
int nr_rlc_bh_data_req(int ue_id, uint16_t bh_rlc_ch_id, const uint8_t *buf, size_t len);
uint32_t nr_rlc_bh_get_avail_buf_kb(int ue_id, uint16_t bh_rlc_ch_id);
void nr_rlc_set_srb3_pdcp_ue_id(int rlc_ue_id, int pdcp_ue_id);

#ifdef __cplusplus
}
#endif

#endif /* _NR_RLC_OAI_API_H_ */
