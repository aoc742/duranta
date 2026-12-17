/*
 * SPDX-License-Identifier: LicenseRef-CSSL-1.0
 */

#ifndef NR_BAP_ENTITY_H_
#define NR_BAP_ENTITY_H_

#include "nr_bap_mapping.h"
#include "nr_bap_pdu.h"
#include "nr_bap_routing.h"

#include <pthread.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
  void (*on_fc_per_ch)(void *ctx, uint16_t peer, const nr_bap_fc_ch_entry_t *entries, size_t count);
  void (*on_fc_per_route)(void *ctx, uint16_t peer, const nr_bap_fc_route_entry_t *entries, size_t count);
  void (*on_fc_polling)(void *ctx, uint16_t peer);
  void (*on_bh_rlf_ind)(void *ctx, uint16_t peer);
  void (*on_bh_rlf_recovery)(void *ctx, uint16_t peer);
  void (*on_upstream_bh_rlf_timeout)(void *ctx, uint16_t peer);
} nr_bap_ctrl_event_cbs_t;

typedef struct {
  int (*tx_rlc_cb)(void *ctx, uint16_t next_hop_bap_addr, uint16_t egress_ch, const uint8_t *pdu, size_t pdu_len);
  void (*rx_tun_cb)(void *ctx, const uint8_t *sdu, size_t sdu_len);
  const nr_bap_ctrl_event_cbs_t *ctrl_cbs;
  void *ctx;
  int (*tx_du_transit_cb)(void *ctx,
                          uint16_t prior_hop,
                          uint16_t ingress_ch,
                          uint16_t next_hop,
                          uint16_t egress_ch,
                          const uint8_t *pdu,
                          size_t pdu_len);
  void (*on_local_bh_rlf)(void *ctx, uint16_t peer_bap_addr, bool has_alt_parent);
} nr_bap_entity_callbacks_t;

typedef struct {
  uint16_t local_bap_address;
  nr_bap_node_role_t role;
  bool has_default_ul;
  nr_bap_routing_id_t default_ul_routing_id;
  uint16_t default_ul_next_hop;
  uint16_t default_ul_bh_rlc_ch;
  uint16_t bap_ctrl_pdu_ch;
  nr_bap_fc_feedback_type_t fc_feedback_type;
  uint32_t fc_poll_prohibit_ms;
  uint32_t fc_feedback_period_ms;
} nr_bap_entity_config_t;

typedef struct {
  NR_BAP_ATOMIC(uint32_t) key_state; /* 0 = empty, 1 = publishing, 2 = valid */
  uint16_t peer;
  uint16_t ch_id;
  NR_BAP_ATOMIC(uint32_t) avail_kb;
} nr_bap_fc_ch_state_t;

typedef struct {
  NR_BAP_ATOMIC(uint32_t) key_state;
  uint16_t peer;
  nr_bap_routing_id_t routing_id;
  NR_BAP_ATOMIC(uint32_t) avail_kb;
} nr_bap_fc_route_state_t;

typedef struct {
  NR_BAP_ATOMIC(uint32_t) key_state;
  NR_BAP_ATOMIC(bool) valid;
  uint16_t ch_id;
  NR_BAP_ATOMIC(uint32_t) avail_kb;
} nr_bap_local_ch_buf_t;

typedef struct {
  NR_BAP_ATOMIC(uint32_t) key_state;
  nr_bap_routing_id_t routing_id;
  NR_BAP_ATOMIC(uint32_t) avail_kb;
} nr_bap_local_route_buf_t;

typedef struct {
  uint16_t peer;
  nr_bap_bh_rlf_state_t state;
  bool has_last_fc_tx;
  uint64_t last_fc_tx_ms;
  bool upstream_rlf_timer_active;
  uint64_t upstream_rlf_deadline_ms;
  bool valid;
} nr_bap_peer_state_t;

typedef struct {
  nr_bap_entity_config_t cfg;
  nr_bap_entity_callbacks_t cbs;
  nr_bap_routing_table_t routing;
  nr_bap_traffic_map_table_t traffic_map;
  nr_bap_transit_map_table_t transit_map;
  uint16_t child_peers[NR_BAP_MAX_CHILD_PEERS];
  size_t num_child_peers;
  uint16_t downstream_peers[NR_BAP_MAX_CHILD_PEERS];
  size_t num_downstream_peers;
  bool has_secondary_ul;
  nr_bap_routing_id_t secondary_ul_routing_id;
  uint16_t secondary_ul_next_hop;
  uint16_t secondary_ul_bh_rlc_ch;
} nr_bap_tables_snapshot_t;

typedef struct {
  NR_BAP_ATOMIC(uint64_t) tx_data_pdus;
  NR_BAP_ATOMIC(uint64_t) rx_data_pdus;
  NR_BAP_ATOMIC(uint64_t) rx_local_sdus;
  NR_BAP_ATOMIC(uint64_t) forwarded_pdus;
  NR_BAP_ATOMIC(uint64_t) rewritten_pdus;
  NR_BAP_ATOMIC(uint64_t) rerouted_pdus;
  NR_BAP_ATOMIC(uint64_t) dropped_no_route;
  NR_BAP_ATOMIC(uint64_t) dropped_no_mapping;
  NR_BAP_ATOMIC(uint64_t) tx_ctrl_pdus;
  NR_BAP_ATOMIC(uint64_t) rx_ctrl_pdus;
  NR_BAP_ATOMIC(uint64_t) rx_reserved_ctrl_pdus;
  NR_BAP_ATOMIC(uint64_t) fc_throttled_pdus;
} nr_bap_atomic_stats_t;

typedef struct {
  pthread_mutex_t ctrl_lock;
  bool lock_initialized;

  /* Double-buffered immutable control-plane tables with lock-free epoch acquisition */
  nr_bap_tables_snapshot_t snapshots[2];
  NR_BAP_ATOMIC(uint32_t) active_snap_idx;
  NR_BAP_ATOMIC(uint32_t) snap_readers[2];

  /* External lock-free atomic link state (indexed by 10-bit BAP address 0..1023) */
  NR_BAP_ATOMIC(bool) link_up[NR_BAP_MAX_ADDRESS + 1u];

  /* External lock-free flow-control credit & local buffer arrays */
  nr_bap_fc_ch_state_t peer_ch_fc[NR_BAP_MAX_FC_CH_TRACKED];
  nr_bap_fc_route_state_t peer_route_fc[NR_BAP_MAX_FC_ROUTE_TRACKED];
  nr_bap_local_ch_buf_t local_ch_buf[NR_BAP_MAX_FC_ENTRIES];
  NR_BAP_ATOMIC(size_t) num_local_ch_buf;
  nr_bap_local_route_buf_t local_route_buf[NR_BAP_MAX_FC_ENTRIES];

  /* Control-plane only peer RLF & timer state (guarded by ctrl_lock) */
  nr_bap_peer_state_t peers[NR_BAP_MAX_PEER_LINKS];
  size_t num_peers;
  bool propagated_rlf_to_children;
  NR_BAP_ATOMIC(uint64_t) now_ms;

  /* Lock-free atomic stats & per-hop processing latency histogram */
  nr_bap_atomic_stats_t stats;
  nr_bap_latency_hist_t latency_hist;
} nr_bap_entity_t;

int nr_bap_entity_init(nr_bap_entity_t *ent, const nr_bap_entity_config_t *cfg, const nr_bap_entity_callbacks_t *cbs);
void nr_bap_entity_destroy(nr_bap_entity_t *ent);

int nr_bap_entity_set_callbacks(nr_bap_entity_t *ent, const nr_bap_entity_callbacks_t *cbs);
int nr_bap_entity_get_callbacks(nr_bap_entity_t *ent, nr_bap_entity_callbacks_t *out_cbs);
int nr_bap_entity_get_cfg(nr_bap_entity_t *ent, nr_bap_entity_config_t *out_cfg);
int nr_bap_entity_get_default_ul(nr_bap_entity_t *ent,
                                 bool *out_has_default_ul,
                                 nr_bap_routing_id_t *out_routing_id,
                                 uint16_t *out_next_hop,
                                 uint16_t *out_bh_rlc_ch);
int nr_bap_entity_configure_default_ul(nr_bap_entity_t *ent,
                                       const nr_bap_entity_config_t *cfg,
                                       const nr_bap_entity_callbacks_t *opt_cbs,
                                       bool replace_old_ul_route,
                                       bool update_transit_default_ch);
int nr_bap_entity_configure_secondary_ul(nr_bap_entity_t *ent,
                                         const nr_bap_routing_id_t *routing_id,
                                         uint16_t next_hop,
                                         uint16_t bh_rlc_ch);
void nr_bap_entity_clear_secondary_ul(nr_bap_entity_t *ent);

int nr_bap_entity_add_route(nr_bap_entity_t *ent, const nr_bap_routing_id_t *id, uint16_t next_hop);
int nr_bap_entity_add_downstream_route(nr_bap_entity_t *ent, const nr_bap_routing_id_t *id, uint16_t next_hop);
int nr_bap_entity_remove_route(nr_bap_entity_t *ent, const nr_bap_routing_id_t *id);
bool nr_bap_entity_has_route_for_id(nr_bap_entity_t *ent, const nr_bap_routing_id_t *id);
int nr_bap_entity_set_link_state(nr_bap_entity_t *ent, uint16_t peer_bap_addr, bool is_up);
bool nr_bap_entity_is_link_up(nr_bap_entity_t *ent, uint16_t peer_bap_addr);
int nr_bap_entity_get_peer_counts(nr_bap_entity_t *ent, size_t *out_child_peers, size_t *out_downstream_peers);

int nr_bap_entity_add_rewrite(nr_bap_entity_t *ent, const nr_bap_rewrite_entry_t *entry);
int nr_bap_entity_remove_rewrite(nr_bap_entity_t *ent, const nr_bap_routing_id_t *ingress_id);
int nr_bap_entity_add_traffic_map_ip(nr_bap_entity_t *ent, const nr_bap_traffic_map_entry_t *entry);
int nr_bap_entity_remove_traffic_map_by_next_hop(nr_bap_entity_t *ent, uint16_t next_hop);
int nr_bap_entity_set_non_up_map(nr_bap_entity_t *ent,
                                 nr_bap_non_up_traffic_type_t type,
                                 const nr_bap_map_target_t *target);
int nr_bap_entity_add_transit_map(nr_bap_entity_t *ent, const nr_bap_transit_map_entry_t *entry);
int nr_bap_entity_add_child_peer(nr_bap_entity_t *ent, uint16_t child_bap_addr);

int nr_bap_entity_set_local_bh_rlc_avail_buf_kb(nr_bap_entity_t *ent, uint16_t ch_id, uint32_t avail_kb);
int nr_bap_entity_set_local_route_avail_buf_kb(nr_bap_entity_t *ent,
                                               const nr_bap_routing_id_t *routing_id,
                                               uint32_t avail_kb);
bool nr_bap_entity_is_tx_throttled(nr_bap_entity_t *ent,
                                   uint16_t next_hop,
                                   uint16_t egress_ch,
                                   const nr_bap_routing_id_t *routing_id);

int nr_bap_entity_handle_tx_sdu(nr_bap_entity_t *ent, const uint8_t *sdu, size_t sdu_len);
int nr_bap_entity_handle_tx_non_up_sdu(nr_bap_entity_t *ent,
                                       nr_bap_non_up_traffic_type_t type,
                                       const uint8_t *sdu,
                                       size_t sdu_len);
int nr_bap_entity_handle_rx_pdu(nr_bap_entity_t *ent,
                                uint16_t prior_hop,
                                uint16_t ingress_ch,
                                const uint8_t *pdu,
                                size_t pdu_len);
int nr_bap_entity_send_transit_pdu(nr_bap_entity_t *ent,
                                   uint16_t next_hop,
                                   uint16_t egress_ch,
                                   const uint8_t *pdu,
                                   size_t pdu_len);

int nr_bap_entity_send_fc_polling(nr_bap_entity_t *ent, uint16_t peer);
int nr_bap_entity_trigger_bh_rlf(nr_bap_entity_t *ent, uint16_t peer);
int nr_bap_entity_trigger_bh_rlf_recovery(nr_bap_entity_t *ent, uint16_t peer);
bool nr_bap_entity_has_alternate_up_path(nr_bap_entity_t *ent, uint16_t failed_peer);
nr_bap_bh_rlf_state_t nr_bap_entity_get_bh_rlf_state(nr_bap_entity_t *ent, uint16_t peer);
void nr_bap_entity_on_timer_tick_ms(nr_bap_entity_t *ent, uint64_t now_ms);
void nr_bap_entity_get_stats(nr_bap_entity_t *ent, nr_bap_stats_t *out_stats);
void nr_bap_entity_get_latency_summary(nr_bap_entity_t *ent, nr_bap_latency_summary_t *out_summary);

#ifdef __cplusplus
}
#endif

#endif /* NR_BAP_ENTITY_H_ */
