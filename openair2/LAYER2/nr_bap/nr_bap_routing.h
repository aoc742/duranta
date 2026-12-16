/*
 * SPDX-License-Identifier: LicenseRef-CSSL-1.0
 */

#ifndef NR_BAP_ROUTING_H_
#define NR_BAP_ROUTING_H_

#include "nr_bap_types.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef enum {
  NR_BAP_ROUTE_DROP_NO_ROUTE = 0,
  NR_BAP_ROUTE_LOCAL_DELIVERY = 1,
  NR_BAP_ROUTE_FORWARD = 2,
} nr_bap_route_action_kind_t;

typedef struct {
  nr_bap_route_action_kind_t kind;
  uint16_t next_hop;
  nr_bap_routing_id_t effective_routing_id;
  bool rel17_rewritten;
  bool header_rewritten;
  bool rerouted;
} nr_bap_route_action_t;

typedef struct {
  uint16_t peer_bap_addr;
  bool is_up;
  bool valid;
} nr_bap_peer_link_state_t;

typedef struct {
  uint16_t local_bap_addr;
  nr_bap_routing_entry_t routes[NR_BAP_MAX_ROUTING_ENTRIES];
  size_t num_routes;
  nr_bap_rewrite_entry_t rewrites[NR_BAP_MAX_REWRITE_ENTRIES];
  size_t num_rewrites;
  nr_bap_peer_link_state_t links[NR_BAP_MAX_PEER_LINKS];
  size_t num_links;
} nr_bap_routing_table_t;

void nr_bap_routing_init(nr_bap_routing_table_t *tbl, uint16_t local_bap_addr);
void nr_bap_routing_set_local_addr(nr_bap_routing_table_t *tbl, uint16_t local_bap_addr);

int nr_bap_routing_add_or_update(nr_bap_routing_table_t *tbl, const nr_bap_routing_id_t *id, uint16_t next_hop);
int nr_bap_routing_remove(nr_bap_routing_table_t *tbl, const nr_bap_routing_id_t *id);
void nr_bap_routing_clear_routes(nr_bap_routing_table_t *tbl);

int nr_bap_routing_add_or_update_rewrite(nr_bap_routing_table_t *tbl, const nr_bap_rewrite_entry_t *entry);
int nr_bap_routing_remove_rewrite(nr_bap_routing_table_t *tbl, const nr_bap_routing_id_t *ingress_id);
void nr_bap_routing_clear_rewrites(nr_bap_routing_table_t *tbl);

int nr_bap_routing_set_link_state(nr_bap_routing_table_t *tbl, uint16_t peer_bap_addr, bool is_up);
bool nr_bap_routing_is_link_up(const nr_bap_routing_table_t *tbl, uint16_t peer_bap_addr);
bool nr_bap_routing_has_any_up_link(const nr_bap_routing_table_t *tbl);
bool nr_bap_routing_has_any_up_route_excluding(const nr_bap_routing_table_t *tbl,
                                               const uint16_t *excluded,
                                               size_t num_excluded);
bool nr_bap_routing_has_any_up_route_for_dst_excluding(const nr_bap_routing_table_t *tbl,
                                                       uint16_t required_dst_addr,
                                                       const uint16_t *excluded,
                                                       size_t num_excluded);
bool nr_bap_routing_has_route_for_id(const nr_bap_routing_table_t *tbl, const nr_bap_routing_id_t *id);

void nr_bap_routing_resolve_rx(const nr_bap_routing_table_t *tbl,
                               const nr_bap_routing_id_t *rx_id,
                               bool has_prior_hop,
                               uint16_t prior_hop,
                               nr_bap_route_action_t *out_action);

void nr_bap_routing_resolve_tx(const nr_bap_routing_table_t *tbl,
                               const nr_bap_routing_id_t *tx_id,
                               nr_bap_route_action_t *out_action);

#ifdef __cplusplus
}
#endif

#endif /* NR_BAP_ROUTING_H_ */
