/*
 * SPDX-License-Identifier: LicenseRef-CSSL-1.0
 */

#include "nr_bap_routing.h"

#include <errno.h>
#include <string.h>

void nr_bap_routing_init(nr_bap_routing_table_t *tbl, uint16_t local_bap_addr)
{
  if (tbl == NULL) {
    return;
  }
  memset(tbl, 0, sizeof(*tbl));
  tbl->local_bap_addr = local_bap_addr;
}

void nr_bap_routing_set_local_addr(nr_bap_routing_table_t *tbl, uint16_t local_bap_addr)
{
  if (tbl != NULL) {
    tbl->local_bap_addr = local_bap_addr;
  }
}

int nr_bap_routing_add_or_update(nr_bap_routing_table_t *tbl, const nr_bap_routing_id_t *id, uint16_t next_hop)
{
  if (tbl == NULL || !nr_bap_is_valid_routing_id(id) || !nr_bap_is_valid_address(next_hop)) {
    return -EINVAL;
  }
  for (size_t i = 0; i < tbl->num_routes; ++i) {
    if (tbl->routes[i].valid && nr_bap_routing_id_eq(&tbl->routes[i].routing_id, id)) {
      tbl->routes[i].next_hop = next_hop;
      return 0;
    }
  }
  if (tbl->num_routes >= NR_BAP_MAX_ROUTING_ENTRIES) {
    return -ENOSPC;
  }
  tbl->routes[tbl->num_routes].routing_id = *id;
  tbl->routes[tbl->num_routes].next_hop = next_hop;
  tbl->routes[tbl->num_routes].valid = true;
  tbl->num_routes++;
  return 0;
}

int nr_bap_routing_remove(nr_bap_routing_table_t *tbl, const nr_bap_routing_id_t *id)
{
  if (tbl == NULL || id == NULL) {
    return -EINVAL;
  }
  for (size_t i = 0; i < tbl->num_routes; ++i) {
    if (tbl->routes[i].valid && nr_bap_routing_id_eq(&tbl->routes[i].routing_id, id)) {
      tbl->routes[i] = tbl->routes[tbl->num_routes - 1];
      memset(&tbl->routes[tbl->num_routes - 1], 0, sizeof(tbl->routes[tbl->num_routes - 1]));
      tbl->num_routes--;
      return 0;
    }
  }
  return -ENOENT;
}

void nr_bap_routing_clear_routes(nr_bap_routing_table_t *tbl)
{
  if (tbl != NULL) {
    memset(tbl->routes, 0, sizeof(tbl->routes));
    tbl->num_routes = 0;
  }
}

int nr_bap_routing_add_or_update_rewrite(nr_bap_routing_table_t *tbl, const nr_bap_rewrite_entry_t *entry)
{
  if (tbl == NULL || entry == NULL || !nr_bap_is_valid_routing_id(&entry->ingress)
      || !nr_bap_is_valid_routing_id(&entry->egress)) {
    return -EINVAL;
  }
  for (size_t i = 0; i < tbl->num_rewrites; ++i) {
    if (tbl->rewrites[i].valid && nr_bap_routing_id_eq(&tbl->rewrites[i].ingress, &entry->ingress)) {
      tbl->rewrites[i] = *entry;
      tbl->rewrites[i].valid = true;
      return 0;
    }
  }
  if (tbl->num_rewrites >= NR_BAP_MAX_REWRITE_ENTRIES) {
    return -ENOSPC;
  }
  tbl->rewrites[tbl->num_rewrites] = *entry;
  tbl->rewrites[tbl->num_rewrites].valid = true;
  tbl->num_rewrites++;
  return 0;
}

int nr_bap_routing_remove_rewrite(nr_bap_routing_table_t *tbl, const nr_bap_routing_id_t *ingress_id)
{
  if (tbl == NULL || ingress_id == NULL) {
    return -EINVAL;
  }
  for (size_t i = 0; i < tbl->num_rewrites; ++i) {
    if (tbl->rewrites[i].valid && nr_bap_routing_id_eq(&tbl->rewrites[i].ingress, ingress_id)) {
      tbl->rewrites[i] = tbl->rewrites[tbl->num_rewrites - 1];
      memset(&tbl->rewrites[tbl->num_rewrites - 1], 0, sizeof(tbl->rewrites[tbl->num_rewrites - 1]));
      tbl->num_rewrites--;
      return 0;
    }
  }
  return -ENOENT;
}

void nr_bap_routing_clear_rewrites(nr_bap_routing_table_t *tbl)
{
  if (tbl != NULL) {
    memset(tbl->rewrites, 0, sizeof(tbl->rewrites));
    tbl->num_rewrites = 0;
  }
}

int nr_bap_routing_set_link_state(nr_bap_routing_table_t *tbl, uint16_t peer_bap_addr, bool is_up)
{
  if (tbl == NULL || !nr_bap_is_valid_address(peer_bap_addr)) {
    return -EINVAL;
  }
  for (size_t i = 0; i < tbl->num_links; ++i) {
    if (tbl->links[i].valid && tbl->links[i].peer_bap_addr == peer_bap_addr) {
      tbl->links[i].is_up = is_up;
      return 0;
    }
  }
  if (tbl->num_links >= NR_BAP_MAX_PEER_LINKS) {
    return -ENOSPC;
  }
  tbl->links[tbl->num_links].peer_bap_addr = peer_bap_addr;
  tbl->links[tbl->num_links].is_up = is_up;
  tbl->links[tbl->num_links].valid = true;
  tbl->num_links++;
  return 0;
}

bool nr_bap_routing_is_link_up(const nr_bap_routing_table_t *tbl, uint16_t peer_bap_addr)
{
  if (tbl == NULL) {
    return false;
  }
  for (size_t i = 0; i < tbl->num_links; ++i) {
    if (tbl->links[i].valid && tbl->links[i].peer_bap_addr == peer_bap_addr) {
      return tbl->links[i].is_up;
    }
  }
  return true;
}

bool nr_bap_routing_has_any_up_link(const nr_bap_routing_table_t *tbl)
{
  if (tbl == NULL) {
    return false;
  }
  for (size_t i = 0; i < tbl->num_routes; ++i) {
    if (tbl->routes[i].valid && nr_bap_routing_is_link_up(tbl, tbl->routes[i].next_hop)) {
      return true;
    }
  }
  for (size_t i = 0; i < tbl->num_links; ++i) {
    if (tbl->links[i].valid && tbl->links[i].is_up) {
      return true;
    }
  }
  return false;
}

bool nr_bap_routing_has_any_up_route_for_dst_excluding(const nr_bap_routing_table_t *tbl,
                                                       uint16_t required_dst_addr,
                                                       const uint16_t *excluded,
                                                       size_t num_excluded)
{
  if (tbl == NULL) {
    return false;
  }
  const bool filter_dst = nr_bap_is_valid_address(required_dst_addr);
  for (size_t i = 0; i < tbl->num_routes; ++i) {
    const nr_bap_routing_entry_t *r = &tbl->routes[i];
    if (!r->valid) {
      continue;
    }
    if (filter_dst && r->routing_id.bap_address != required_dst_addr) {
      continue;
    }
    bool is_excluded = false;
    for (size_t j = 0; j < num_excluded; ++j) {
      if (r->next_hop == excluded[j]) {
        is_excluded = true;
        break;
      }
    }
    if (!is_excluded && nr_bap_routing_is_link_up(tbl, r->next_hop)) {
      return true;
    }
  }
  return false;
}

bool nr_bap_routing_has_any_up_route_excluding(const nr_bap_routing_table_t *tbl,
                                               const uint16_t *excluded,
                                               size_t num_excluded)
{
  return nr_bap_routing_has_any_up_route_for_dst_excluding(tbl, NR_BAP_INVALID_ADDRESS, excluded, num_excluded);
}

bool nr_bap_routing_has_route_for_id(const nr_bap_routing_table_t *tbl, const nr_bap_routing_id_t *id)
{
  if (tbl == NULL || id == NULL) {
    return false;
  }
  for (size_t i = 0; i < tbl->num_routes; ++i) {
    if (tbl->routes[i].valid && nr_bap_routing_id_eq(&tbl->routes[i].routing_id, id)) {
      return true;
    }
  }
  return false;
}

static const nr_bap_routing_entry_t *find_exact_route(const nr_bap_routing_table_t *tbl, const nr_bap_routing_id_t *id)
{
  for (size_t i = 0; i < tbl->num_routes; ++i) {
    if (tbl->routes[i].valid && nr_bap_routing_id_eq(&tbl->routes[i].routing_id, id)) {
      return &tbl->routes[i];
    }
  }
  return NULL;
}

static const nr_bap_routing_entry_t *find_alt_route(const nr_bap_routing_table_t *tbl,
                                                    uint16_t dest_addr,
                                                    bool has_prior_hop,
                                                    uint16_t prior_hop)
{
  const nr_bap_routing_entry_t *best = NULL;
  for (size_t i = 0; i < tbl->num_routes; ++i) {
    const nr_bap_routing_entry_t *r = &tbl->routes[i];
    if (!r->valid || r->routing_id.bap_address != dest_addr) {
      continue;
    }
    if (!nr_bap_routing_is_link_up(tbl, r->next_hop)) {
      continue;
    }
    if (has_prior_hop && r->next_hop == prior_hop) {
      continue;
    }
    if (best == NULL || r->routing_id.path_id < best->routing_id.path_id) {
      best = r;
    }
  }
  return best;
}

void nr_bap_routing_resolve_rx(const nr_bap_routing_table_t *tbl,
                               const nr_bap_routing_id_t *rx_id,
                               bool has_prior_hop,
                               uint16_t prior_hop,
                               nr_bap_route_action_t *out_action)
{
  if (out_action == NULL) {
    return;
  }
  memset(out_action, 0, sizeof(*out_action));
  out_action->kind = NR_BAP_ROUTE_DROP_NO_ROUTE;
  out_action->next_hop = NR_BAP_INVALID_ADDRESS;

  if (tbl == NULL || !nr_bap_is_valid_routing_id(rx_id)) {
    return;
  }

  nr_bap_routing_id_t effective_id = *rx_id;
  bool rewritten = false;

  /* Rel-17 BAP header rewriting (TS 38.340 §5.2.1.2a). */
  for (size_t i = 0; i < tbl->num_rewrites; ++i) {
    if (tbl->rewrites[i].valid && nr_bap_routing_id_eq(&tbl->rewrites[i].ingress, rx_id)) {
      effective_id = tbl->rewrites[i].egress;
      rewritten = true;
      break;
    }
  }

  if (effective_id.bap_address == tbl->local_bap_addr) {
    out_action->kind = NR_BAP_ROUTE_LOCAL_DELIVERY;
    out_action->next_hop = tbl->local_bap_addr;
    out_action->effective_routing_id = effective_id;
    out_action->rel17_rewritten = rewritten;
    out_action->header_rewritten = rewritten;
    out_action->rerouted = false;
    return;
  }

  const nr_bap_routing_entry_t *exact = find_exact_route(tbl, &effective_id);
  if (exact != NULL && nr_bap_routing_is_link_up(tbl, exact->next_hop)) {
    out_action->kind = NR_BAP_ROUTE_FORWARD;
    out_action->next_hop = exact->next_hop;
    out_action->effective_routing_id = effective_id;
    out_action->rel17_rewritten = rewritten;
    out_action->header_rewritten = rewritten;
    out_action->rerouted = false;
    return;
  }

  /* Local fast rerouting (TS 38.340 §5.2.1.2) with 2-hop loop prevention. */
  const nr_bap_routing_entry_t *alt = find_alt_route(tbl, effective_id.bap_address, has_prior_hop, prior_hop);
  if (alt != NULL) {
    effective_id.path_id = alt->routing_id.path_id;
    out_action->kind = NR_BAP_ROUTE_FORWARD;
    out_action->next_hop = alt->next_hop;
    out_action->effective_routing_id = effective_id;
    out_action->rel17_rewritten = rewritten;
    out_action->header_rewritten = true;
    out_action->rerouted = true;
  }
}

void nr_bap_routing_resolve_tx(const nr_bap_routing_table_t *tbl,
                               const nr_bap_routing_id_t *tx_id,
                               nr_bap_route_action_t *out_action)
{
  if (out_action == NULL) {
    return;
  }
  memset(out_action, 0, sizeof(*out_action));
  out_action->kind = NR_BAP_ROUTE_DROP_NO_ROUTE;
  out_action->next_hop = NR_BAP_INVALID_ADDRESS;

  if (tbl == NULL || !nr_bap_is_valid_routing_id(tx_id)) {
    return;
  }

  const nr_bap_routing_entry_t *exact = find_exact_route(tbl, tx_id);
  if (exact != NULL && nr_bap_routing_is_link_up(tbl, exact->next_hop)) {
    out_action->kind = NR_BAP_ROUTE_FORWARD;
    out_action->next_hop = exact->next_hop;
    out_action->effective_routing_id = *tx_id;
    out_action->header_rewritten = false;
    out_action->rerouted = false;
    return;
  }

  const nr_bap_routing_entry_t *alt = find_alt_route(tbl, tx_id->bap_address, false, NR_BAP_INVALID_ADDRESS);
  if (alt != NULL) {
    nr_bap_routing_id_t eff = *tx_id;
    eff.path_id = alt->routing_id.path_id;
    out_action->kind = NR_BAP_ROUTE_FORWARD;
    out_action->next_hop = alt->next_hop;
    out_action->effective_routing_id = eff;
    out_action->header_rewritten = true;
    out_action->rerouted = true;
  }
}
