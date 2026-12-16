/*
 * SPDX-License-Identifier: LicenseRef-CSSL-1.0
 */

#include "nr_bap_entity.h"
#include "common/utils/LOG/log.h"

#include <errno.h>
#include <string.h>

static nr_bap_peer_state_t *get_or_create_peer_state(nr_bap_entity_t *ent, uint16_t peer)
{
  for (size_t i = 0; i < ent->num_peers; ++i) {
    if (ent->peers[i].valid && ent->peers[i].peer == peer) {
      return &ent->peers[i];
    }
  }
  if (ent->num_peers >= NR_BAP_MAX_PEER_LINKS) {
    return NULL;
  }
  nr_bap_peer_state_t *ps = &ent->peers[ent->num_peers++];
  memset(ps, 0, sizeof(*ps));
  ps->peer = peer;
  ps->state = NR_BAP_BH_RLF_NORMAL;
  ps->valid = true;
  return ps;
}

static const nr_bap_peer_state_t *find_peer_state(const nr_bap_entity_t *ent, uint16_t peer)
{
  for (size_t i = 0; i < ent->num_peers; ++i) {
    if (ent->peers[i].valid && ent->peers[i].peer == peer) {
      return &ent->peers[i];
    }
  }
  return NULL;
}

static bool is_child_peer_locked(const nr_bap_entity_t *ent, uint16_t addr)
{
  for (size_t i = 0; i < ent->num_child_peers; ++i) {
    if (ent->child_peers[i] == addr) {
      return true;
    }
  }
  return false;
}

static bool is_downstream_peer_locked(const nr_bap_entity_t *ent, uint16_t addr)
{
  for (size_t i = 0; i < ent->num_downstream_peers; ++i) {
    if (ent->downstream_peers[i] == addr) {
      return true;
    }
  }
  return false;
}

static void add_downstream_peer_locked(nr_bap_entity_t *ent, uint16_t addr)
{
  if (!nr_bap_is_valid_address(addr) || is_downstream_peer_locked(ent, addr)) {
    return;
  }
  if (ent->num_downstream_peers < NR_BAP_MAX_CHILD_PEERS) {
    ent->downstream_peers[ent->num_downstream_peers++] = addr;
  }
}

static void prune_downstream_peers_locked(nr_bap_entity_t *ent)
{
  size_t write_idx = 0;
  for (size_t i = 0; i < ent->num_downstream_peers; ++i) {
    const uint16_t nh = ent->downstream_peers[i];
    bool still_present = false;
    for (size_t r = 0; r < ent->routing.num_routes; ++r) {
      const nr_bap_routing_entry_t *entry = &ent->routing.routes[r];
      if (!entry->valid || entry->next_hop != nh) {
        continue;
      }
      if (ent->cfg.has_default_ul && nr_bap_is_valid_address(ent->cfg.default_ul_routing_id.bap_address)
          && entry->routing_id.bap_address == ent->cfg.default_ul_routing_id.bap_address) {
        continue;
      }
      still_present = true;
      break;
    }
    if (still_present) {
      ent->downstream_peers[write_idx++] = nh;
    }
  }
  ent->num_downstream_peers = write_idx;
}

static bool has_explicit_transit_mapping_locked(const nr_bap_transit_map_table_t *tbl,
                                                bool has_prior_hop,
                                                uint16_t prior_hop,
                                                uint16_t ingress_ch,
                                                uint16_t next_hop)
{
  for (size_t i = 0; i < tbl->num_entries; ++i) {
    const nr_bap_transit_map_entry_t *e = &tbl->entries[i];
    if (!e->valid || e->next_hop != next_hop) {
      continue;
    }
    if (e->prior_hop != NR_BAP_INVALID_ADDRESS && (!has_prior_hop || e->prior_hop != prior_hop)) {
      continue;
    }
    if (e->has_ingress_ch && e->ingress_ch != ingress_ch) {
      continue;
    }
    return true;
  }
  return false;
}

static bool has_alternate_up_parent_path_locked(const nr_bap_entity_t *ent, uint16_t failed_peer)
{
  uint16_t excluded[(NR_BAP_MAX_CHILD_PEERS * 2u) + 1u];
  size_t num_excluded = 0;
  if (nr_bap_is_valid_address(failed_peer)) {
    excluded[num_excluded++] = failed_peer;
  }
  for (size_t i = 0; i < ent->num_child_peers; ++i) {
    excluded[num_excluded++] = ent->child_peers[i];
  }
  for (size_t i = 0; i < ent->num_downstream_peers; ++i) {
    excluded[num_excluded++] = ent->downstream_peers[i];
  }
  uint16_t required_dst = NR_BAP_INVALID_ADDRESS;
  if (ent->cfg.role == NR_BAP_ROLE_IAB_MT && ent->cfg.has_default_ul
      && nr_bap_is_valid_address(ent->cfg.default_ul_routing_id.bap_address)) {
    required_dst = ent->cfg.default_ul_routing_id.bap_address;
  }
  if (nr_bap_routing_has_any_up_route_for_dst_excluding(&ent->routing, required_dst, excluded, num_excluded)) {
    return true;
  }
  if (ent->cfg.has_default_ul && nr_bap_is_valid_address(ent->cfg.default_ul_next_hop)
      && ent->cfg.default_ul_next_hop != failed_peer && !is_child_peer_locked(ent, ent->cfg.default_ul_next_hop)
      && !is_downstream_peer_locked(ent, ent->cfg.default_ul_next_hop)
      && nr_bap_routing_is_link_up(&ent->routing, ent->cfg.default_ul_next_hop)) {
    return true;
  }
  return false;
}

static bool has_route_with_next_hop_locked(const nr_bap_routing_table_t *tbl, uint16_t next_hop)
{
  if (tbl == NULL || !nr_bap_is_valid_address(next_hop)) {
    return false;
  }
  for (size_t i = 0; i < tbl->num_routes; ++i) {
    if (tbl->routes[i].valid && tbl->routes[i].next_hop == next_hop) {
      return true;
    }
  }
  return false;
}

static void set_peer_ch_fc(nr_bap_entity_t *ent, uint16_t peer, uint16_t ch_id, uint32_t avail_kb)
{
  for (size_t i = 0; i < ent->num_peer_ch_fc; ++i) {
    if (ent->peer_ch_fc[i].valid && ent->peer_ch_fc[i].peer == peer && ent->peer_ch_fc[i].ch_id == ch_id) {
      ent->peer_ch_fc[i].avail_kb = avail_kb;
      return;
    }
  }
  if (ent->num_peer_ch_fc < NR_BAP_MAX_FC_CH_TRACKED) {
    nr_bap_fc_ch_state_t *s = &ent->peer_ch_fc[ent->num_peer_ch_fc++];
    s->peer = peer;
    s->ch_id = ch_id;
    s->avail_kb = avail_kb;
    s->valid = true;
  }
}

static void set_peer_route_fc(nr_bap_entity_t *ent, uint16_t peer, const nr_bap_routing_id_t *id, uint32_t avail_kb)
{
  for (size_t i = 0; i < ent->num_peer_route_fc; ++i) {
    if (ent->peer_route_fc[i].valid && ent->peer_route_fc[i].peer == peer
        && nr_bap_routing_id_eq(&ent->peer_route_fc[i].routing_id, id)) {
      ent->peer_route_fc[i].avail_kb = avail_kb;
      return;
    }
  }
  if (ent->num_peer_route_fc < NR_BAP_MAX_FC_ROUTE_TRACKED) {
    nr_bap_fc_route_state_t *s = &ent->peer_route_fc[ent->num_peer_route_fc++];
    s->peer = peer;
    s->routing_id = *id;
    s->avail_kb = avail_kb;
    s->valid = true;
  }
}

static bool is_tx_throttled_locked(const nr_bap_entity_t *ent,
                                   uint16_t next_hop,
                                   uint16_t egress_ch,
                                   const nr_bap_routing_id_t *routing_id)
{
  for (size_t i = 0; i < ent->num_peer_ch_fc; ++i) {
    if (ent->peer_ch_fc[i].valid && ent->peer_ch_fc[i].peer == next_hop && ent->peer_ch_fc[i].ch_id == egress_ch) {
      if (ent->peer_ch_fc[i].avail_kb == 0) {
        return true;
      }
      break;
    }
  }
  for (size_t i = 0; i < ent->num_peer_route_fc; ++i) {
    if (ent->peer_route_fc[i].valid && ent->peer_route_fc[i].peer == next_hop
        && nr_bap_routing_id_eq(&ent->peer_route_fc[i].routing_id, routing_id)) {
      if (ent->peer_route_fc[i].avail_kb == 0) {
        return true;
      }
      break;
    }
  }
  return false;
}

static void consume_tx_credit_locked(nr_bap_entity_t *ent,
                                     uint16_t next_hop,
                                     uint16_t egress_ch,
                                     const nr_bap_routing_id_t *routing_id,
                                     size_t pdu_len)
{
  const uint32_t kb = (uint32_t)((pdu_len + 1023u) / 1024u);
  for (size_t i = 0; i < ent->num_peer_ch_fc; ++i) {
    if (ent->peer_ch_fc[i].valid && ent->peer_ch_fc[i].peer == next_hop && ent->peer_ch_fc[i].ch_id == egress_ch) {
      ent->peer_ch_fc[i].avail_kb = ent->peer_ch_fc[i].avail_kb > kb ? ent->peer_ch_fc[i].avail_kb - kb : 0u;
      break;
    }
  }
  for (size_t i = 0; i < ent->num_peer_route_fc; ++i) {
    if (ent->peer_route_fc[i].valid && ent->peer_route_fc[i].peer == next_hop
        && nr_bap_routing_id_eq(&ent->peer_route_fc[i].routing_id, routing_id)) {
      ent->peer_route_fc[i].avail_kb = ent->peer_route_fc[i].avail_kb > kb ? ent->peer_route_fc[i].avail_kb - kb : 0u;
      break;
    }
  }
}

typedef struct {
  uint8_t buf[1 + NR_BAP_MAX_FC_ENTRIES * NR_BAP_FC_PER_ROUTE_ENTRY_LEN];
  size_t len;
} nr_bap_ctrl_wire_t;

static void build_fc_feedback_pdus_locked(const nr_bap_entity_t *ent,
                                          nr_bap_ctrl_wire_t out_pdus[2],
                                          size_t *out_count)
{
  *out_count = 0;
  if (ent->cfg.fc_feedback_type == NR_BAP_FC_NONE) {
    return;
  }

  if ((ent->cfg.fc_feedback_type == NR_BAP_FC_PER_BH_RLC_CH || ent->cfg.fc_feedback_type == NR_BAP_FC_BOTH)
      && ent->num_local_ch_buf > 0) {
    nr_bap_ctrl_pdu_t pdu;
    memset(&pdu, 0, sizeof(pdu));
    pdu.type = NR_BAP_CTRL_FC_PER_BH_RLC_CH;
    pdu.num_entries = ent->num_local_ch_buf;
    for (size_t i = 0; i < ent->num_local_ch_buf; ++i) {
      pdu.ch_entries[i].ch_id = ent->local_ch_buf[i].ch_id;
      pdu.ch_entries[i].avail_buf_size_kb = ent->local_ch_buf[i].avail_kb;
    }
    if (nr_bap_encode_ctrl_pdu(out_pdus[*out_count].buf,
                               sizeof(out_pdus[*out_count].buf),
                               &pdu,
                               &out_pdus[*out_count].len)
        == 0) {
      (*out_count)++;
    }
  }

  if ((ent->cfg.fc_feedback_type == NR_BAP_FC_PER_ROUTING_ID || ent->cfg.fc_feedback_type == NR_BAP_FC_BOTH)
      && ent->num_local_route_buf > 0) {
    nr_bap_ctrl_pdu_t pdu;
    memset(&pdu, 0, sizeof(pdu));
    pdu.type = NR_BAP_CTRL_FC_PER_ROUTING_ID;
    pdu.num_entries = ent->num_local_route_buf;
    for (size_t i = 0; i < ent->num_local_route_buf; ++i) {
      pdu.route_entries[i].routing_id = ent->local_route_buf[i].routing_id;
      pdu.route_entries[i].avail_buf_size_kb = ent->local_route_buf[i].avail_kb;
    }
    if (nr_bap_encode_ctrl_pdu(out_pdus[*out_count].buf,
                               sizeof(out_pdus[*out_count].buf),
                               &pdu,
                               &out_pdus[*out_count].len)
        == 0) {
      (*out_count)++;
    }
  }
}

int nr_bap_entity_init(nr_bap_entity_t *ent, const nr_bap_entity_config_t *cfg, const nr_bap_entity_callbacks_t *cbs)
{
  if (ent == NULL || cfg == NULL || !nr_bap_is_valid_address(cfg->local_bap_address)) {
    return -EINVAL;
  }
  memset(ent, 0, sizeof(*ent));
  if (pthread_mutex_init(&ent->lock, NULL) != 0) {
    return -ENOMEM;
  }
  ent->lock_initialized = true;
  ent->cfg = *cfg;
  if (cbs != NULL) {
    ent->cbs = *cbs;
  }
  nr_bap_routing_init(&ent->routing, cfg->local_bap_address);
  nr_bap_traffic_map_init(&ent->traffic_map);
  nr_bap_transit_map_init(&ent->transit_map);
  if (cfg->has_default_ul) {
    nr_bap_traffic_map_set_default_ul(&ent->traffic_map,
                                      &cfg->default_ul_routing_id,
                                      cfg->default_ul_next_hop,
                                      cfg->default_ul_bh_rlc_ch);
    nr_bap_transit_map_set_default_ul(&ent->transit_map, cfg->default_ul_bh_rlc_ch);
  }
  return 0;
}

void nr_bap_entity_destroy(nr_bap_entity_t *ent)
{
  if (ent != NULL && ent->lock_initialized) {
    pthread_mutex_destroy(&ent->lock);
    ent->lock_initialized = false;
  }
}

int nr_bap_entity_add_route(nr_bap_entity_t *ent, const nr_bap_routing_id_t *id, uint16_t next_hop)
{
  if (ent == NULL) {
    return -EINVAL;
  }
  pthread_mutex_lock(&ent->lock);
  const int rc = nr_bap_routing_add_or_update(&ent->routing, id, next_hop);
  pthread_mutex_unlock(&ent->lock);
  return rc;
}

int nr_bap_entity_add_downstream_route(nr_bap_entity_t *ent, const nr_bap_routing_id_t *id, uint16_t next_hop)
{
  if (ent == NULL) {
    return -EINVAL;
  }
  pthread_mutex_lock(&ent->lock);
  const int rc = nr_bap_routing_add_or_update(&ent->routing, id, next_hop);
  if (rc == 0) {
    add_downstream_peer_locked(ent, next_hop);
  }
  pthread_mutex_unlock(&ent->lock);
  return rc;
}

int nr_bap_entity_remove_route(nr_bap_entity_t *ent, const nr_bap_routing_id_t *id)
{
  if (ent == NULL) {
    return -EINVAL;
  }
  pthread_mutex_lock(&ent->lock);
  const int rc = nr_bap_routing_remove(&ent->routing, id);
  if (rc == 0) {
    prune_downstream_peers_locked(ent);
  }
  pthread_mutex_unlock(&ent->lock);
  return rc;
}

int nr_bap_entity_add_rewrite(nr_bap_entity_t *ent, const nr_bap_rewrite_entry_t *entry)
{
  if (ent == NULL) {
    return -EINVAL;
  }
  pthread_mutex_lock(&ent->lock);
  const int rc = nr_bap_routing_add_or_update_rewrite(&ent->routing, entry);
  pthread_mutex_unlock(&ent->lock);
  return rc;
}

int nr_bap_entity_remove_rewrite(nr_bap_entity_t *ent, const nr_bap_routing_id_t *ingress_id)
{
  if (ent == NULL) {
    return -EINVAL;
  }
  pthread_mutex_lock(&ent->lock);
  const int rc = nr_bap_routing_remove_rewrite(&ent->routing, ingress_id);
  pthread_mutex_unlock(&ent->lock);
  return rc;
}

int nr_bap_entity_add_traffic_map_ip(nr_bap_entity_t *ent, const nr_bap_traffic_map_entry_t *entry)
{
  if (ent == NULL) {
    return -EINVAL;
  }
  pthread_mutex_lock(&ent->lock);
  const int rc = nr_bap_traffic_map_add_ip(&ent->traffic_map, entry);
  pthread_mutex_unlock(&ent->lock);
  return rc;
}

int nr_bap_entity_set_non_up_map(nr_bap_entity_t *ent,
                                 nr_bap_non_up_traffic_type_t type,
                                 const nr_bap_map_target_t *target)
{
  if (ent == NULL) {
    return -EINVAL;
  }
  pthread_mutex_lock(&ent->lock);
  const int rc = nr_bap_traffic_map_set_non_up(&ent->traffic_map, type, target);
  pthread_mutex_unlock(&ent->lock);
  return rc;
}

int nr_bap_entity_add_transit_map(nr_bap_entity_t *ent, const nr_bap_transit_map_entry_t *entry)
{
  if (ent == NULL) {
    return -EINVAL;
  }
  pthread_mutex_lock(&ent->lock);
  const int rc = nr_bap_transit_map_add_or_update(&ent->transit_map, entry);
  pthread_mutex_unlock(&ent->lock);
  return rc;
}

int nr_bap_entity_add_child_peer(nr_bap_entity_t *ent, uint16_t child_bap_addr)
{
  if (ent == NULL || !nr_bap_is_valid_address(child_bap_addr)) {
    return -EINVAL;
  }
  pthread_mutex_lock(&ent->lock);
  for (size_t i = 0; i < ent->num_child_peers; ++i) {
    if (ent->child_peers[i] == child_bap_addr) {
      pthread_mutex_unlock(&ent->lock);
      return 0;
    }
  }
  if (ent->num_child_peers >= NR_BAP_MAX_CHILD_PEERS) {
    pthread_mutex_unlock(&ent->lock);
    return -ENOSPC;
  }
  ent->child_peers[ent->num_child_peers++] = child_bap_addr;
  pthread_mutex_unlock(&ent->lock);
  return 0;
}

int nr_bap_entity_set_local_bh_rlc_avail_buf_kb(nr_bap_entity_t *ent, uint16_t ch_id, uint32_t avail_kb)
{
  if (ent == NULL || avail_kb > NR_BAP_MAX_AVAIL_BUF_KB) {
    return -EINVAL;
  }
  pthread_mutex_lock(&ent->lock);
  for (size_t i = 0; i < ent->num_local_ch_buf; ++i) {
    if (ent->local_ch_buf[i].valid && ent->local_ch_buf[i].ch_id == ch_id) {
      ent->local_ch_buf[i].avail_kb = avail_kb;
      pthread_mutex_unlock(&ent->lock);
      return 0;
    }
  }
  if (ent->num_local_ch_buf >= NR_BAP_MAX_FC_ENTRIES) {
    pthread_mutex_unlock(&ent->lock);
    return -ENOSPC;
  }
  ent->local_ch_buf[ent->num_local_ch_buf].ch_id = ch_id;
  ent->local_ch_buf[ent->num_local_ch_buf].avail_kb = avail_kb;
  ent->local_ch_buf[ent->num_local_ch_buf].valid = true;
  ent->num_local_ch_buf++;
  pthread_mutex_unlock(&ent->lock);
  return 0;
}

int nr_bap_entity_set_local_route_avail_buf_kb(nr_bap_entity_t *ent,
                                               const nr_bap_routing_id_t *routing_id,
                                               uint32_t avail_kb)
{
  if (ent == NULL || !nr_bap_is_valid_routing_id(routing_id) || avail_kb > NR_BAP_MAX_AVAIL_BUF_KB) {
    return -EINVAL;
  }
  pthread_mutex_lock(&ent->lock);
  for (size_t i = 0; i < ent->num_local_route_buf; ++i) {
    if (ent->local_route_buf[i].valid && nr_bap_routing_id_eq(&ent->local_route_buf[i].routing_id, routing_id)) {
      ent->local_route_buf[i].avail_kb = avail_kb;
      pthread_mutex_unlock(&ent->lock);
      return 0;
    }
  }
  if (ent->num_local_route_buf >= NR_BAP_MAX_FC_ENTRIES) {
    pthread_mutex_unlock(&ent->lock);
    return -ENOSPC;
  }
  ent->local_route_buf[ent->num_local_route_buf].routing_id = *routing_id;
  ent->local_route_buf[ent->num_local_route_buf].avail_kb = avail_kb;
  ent->local_route_buf[ent->num_local_route_buf].valid = true;
  ent->num_local_route_buf++;
  pthread_mutex_unlock(&ent->lock);
  return 0;
}

bool nr_bap_entity_is_tx_throttled(nr_bap_entity_t *ent,
                                   uint16_t next_hop,
                                   uint16_t egress_ch,
                                   const nr_bap_routing_id_t *routing_id)
{
  if (ent == NULL || routing_id == NULL) {
    return false;
  }
  pthread_mutex_lock(&ent->lock);
  const bool throttled = is_tx_throttled_locked(ent, next_hop, egress_ch, routing_id);
  pthread_mutex_unlock(&ent->lock);
  return throttled;
}

static int dispatch_tx_target_locked(nr_bap_entity_t *ent,
                                     const nr_bap_map_target_t *target,
                                     const uint8_t *sdu,
                                     size_t sdu_len,
                                     uint8_t pdu_buf[NR_BAP_MAX_PDU_BUF],
                                     size_t *out_pdu_len,
                                     uint16_t *out_next_hop,
                                     uint16_t *out_egress_ch,
                                     int (**out_cb)(void *, uint16_t, uint16_t, const uint8_t *, size_t),
                                     void **out_ctx)
{
  nr_bap_route_action_t act;
  nr_bap_routing_resolve_tx(&ent->routing, &target->routing_id, &act);

  nr_bap_routing_id_t eff_id = target->routing_id;
  uint16_t eff_next_hop = target->next_hop;
  uint16_t eff_egress_ch = target->egress_ch;

  if (act.kind == NR_BAP_ROUTE_FORWARD) {
    eff_id = act.effective_routing_id;
    eff_next_hop = act.next_hop;
    if (act.rerouted) {
      uint16_t alt_ch = eff_egress_ch;
      if (nr_bap_transit_map_lookup(&ent->transit_map,
                                    false,
                                    NR_BAP_INVALID_ADDRESS,
                                    false,
                                    0,
                                    eff_next_hop,
                                    &alt_ch)
          == 0) {
        eff_egress_ch = alt_ch;
      }
      ent->stats.rerouted_pdus++;
    }
  } else {
    /* Direct traffic-map fallback only if routing table had no explicit entry and link is UP. */
    if (nr_bap_routing_has_route_for_id(&ent->routing, &target->routing_id)
        || !nr_bap_routing_is_link_up(&ent->routing, target->next_hop)) {
      ent->stats.dropped_no_route++;
      return -EHOSTUNREACH;
    }
  }

  if (is_tx_throttled_locked(ent, eff_next_hop, eff_egress_ch, &eff_id)) {
    ent->stats.fc_throttled_pdus++;
    return -EAGAIN;
  }

  const nr_bap_data_hdr_t hdr = {.routing_id = eff_id};
  if (nr_bap_encode_data_hdr(pdu_buf, &hdr) != 0) {
    return -EINVAL;
  }
  memcpy(pdu_buf + NR_BAP_DATA_HDR_LEN, sdu, sdu_len);
  const size_t total_len = NR_BAP_DATA_HDR_LEN + sdu_len;

  consume_tx_credit_locked(ent, eff_next_hop, eff_egress_ch, &eff_id, total_len);
  ent->stats.tx_data_pdus++;

  *out_pdu_len = total_len;
  *out_next_hop = eff_next_hop;
  *out_egress_ch = eff_egress_ch;
  *out_cb = ent->cbs.tx_rlc_cb;
  *out_ctx = ent->cbs.ctx;
  return 0;
}

int nr_bap_entity_handle_tx_sdu(nr_bap_entity_t *ent, const uint8_t *sdu, size_t sdu_len)
{
  if (ent == NULL || sdu == NULL || sdu_len == 0 || (NR_BAP_DATA_HDR_LEN + sdu_len) > NR_BAP_MAX_PDU_BUF) {
    return -EINVAL;
  }

  nr_bap_parsed_ip_info_t ip_info;
  nr_bap_parse_ip_packet(sdu, sdu_len, &ip_info);
  if (!ip_info.valid) {
    return -EINVAL;
  }

  uint8_t pdu_buf[NR_BAP_MAX_PDU_BUF];
  size_t pdu_len = 0;
  uint16_t next_hop = 0;
  uint16_t egress_ch = 0;
  int (*tx_cb)(void *, uint16_t, uint16_t, const uint8_t *, size_t) = NULL;
  void *cb_ctx = NULL;

  pthread_mutex_lock(&ent->lock);
  nr_bap_map_target_t target;
  if (nr_bap_traffic_map_lookup_ip(&ent->traffic_map, &ip_info, &target) != 0) {
    ent->stats.dropped_no_mapping++;
    pthread_mutex_unlock(&ent->lock);
    return -ENOENT;
  }
  const int rc =
      dispatch_tx_target_locked(ent, &target, sdu, sdu_len, pdu_buf, &pdu_len, &next_hop, &egress_ch, &tx_cb, &cb_ctx);
  pthread_mutex_unlock(&ent->lock);

  if (rc != 0) {
    return rc;
  }
  if (tx_cb != NULL) {
    return tx_cb(cb_ctx, next_hop, egress_ch, pdu_buf, pdu_len);
  }
  return 0;
}

int nr_bap_entity_handle_tx_non_up_sdu(nr_bap_entity_t *ent,
                                       nr_bap_non_up_traffic_type_t type,
                                       const uint8_t *sdu,
                                       size_t sdu_len)
{
  if (ent == NULL || sdu == NULL || sdu_len == 0 || (NR_BAP_DATA_HDR_LEN + sdu_len) > NR_BAP_MAX_PDU_BUF) {
    return -EINVAL;
  }

  uint8_t pdu_buf[NR_BAP_MAX_PDU_BUF];
  size_t pdu_len = 0;
  uint16_t next_hop = 0;
  uint16_t egress_ch = 0;
  int (*tx_cb)(void *, uint16_t, uint16_t, const uint8_t *, size_t) = NULL;
  void *cb_ctx = NULL;

  pthread_mutex_lock(&ent->lock);
  nr_bap_map_target_t target;
  if (nr_bap_traffic_map_lookup_non_up(&ent->traffic_map, type, &target) != 0) {
    ent->stats.dropped_no_mapping++;
    pthread_mutex_unlock(&ent->lock);
    return -ENOENT;
  }
  const int rc =
      dispatch_tx_target_locked(ent, &target, sdu, sdu_len, pdu_buf, &pdu_len, &next_hop, &egress_ch, &tx_cb, &cb_ctx);
  pthread_mutex_unlock(&ent->lock);

  if (rc != 0) {
    return rc;
  }
  if (tx_cb != NULL) {
    return tx_cb(cb_ctx, next_hop, egress_ch, pdu_buf, pdu_len);
  }
  return 0;
}

int nr_bap_entity_handle_rx_pdu(nr_bap_entity_t *ent,
                                uint16_t prior_hop,
                                uint16_t ingress_ch,
                                const uint8_t *pdu,
                                size_t pdu_len)
{
  if (ent == NULL || pdu == NULL || pdu_len == 0) {
    return -EINVAL;
  }

  const int pdu_kind = nr_bap_is_data_pdu(pdu, pdu_len);
  if (pdu_kind < 0) {
    return -EINVAL;
  }

  if (pdu_kind == 1) {
    nr_bap_data_hdr_t hdr;
    const int drc = nr_bap_decode_data_hdr(pdu, pdu_len, &hdr);
    if (drc != 0) {
      return drc;
    }

    uint8_t fwd_buf[NR_BAP_MAX_PDU_BUF];
    const uint8_t *fwd_ptr = pdu;
    nr_bap_route_action_t act;
    uint16_t egress_ch = 0;
    int (*tx_cb)(void *, uint16_t, uint16_t, const uint8_t *, size_t) = NULL;
    void (*rx_cb)(void *, const uint8_t *, size_t) = NULL;
    void *cb_ctx = NULL;

    pthread_mutex_lock(&ent->lock);
    ent->stats.rx_data_pdus++;
    nr_bap_routing_resolve_rx(&ent->routing, &hdr.routing_id, nr_bap_is_valid_address(prior_hop), prior_hop, &act);

    if (act.kind == NR_BAP_ROUTE_LOCAL_DELIVERY) {
      if (act.rel17_rewritten) {
        ent->stats.rewritten_pdus++;
      }
      ent->stats.rx_local_sdus++;
      rx_cb = ent->cbs.rx_tun_cb;
      cb_ctx = ent->cbs.ctx;
      pthread_mutex_unlock(&ent->lock);

      if (rx_cb != NULL) {
        rx_cb(cb_ctx, pdu + NR_BAP_DATA_HDR_LEN, pdu_len - NR_BAP_DATA_HDR_LEN);
      }
      return 0;
    }

    if (act.kind == NR_BAP_ROUTE_DROP_NO_ROUTE) {
      ent->stats.dropped_no_route++;
      pthread_mutex_unlock(&ent->lock);
      return -EHOSTUNREACH;
    }

    if (ent->cbs.tx_du_transit_cb != NULL
        && (is_child_peer_locked(ent, act.next_hop)
            || (ent->cfg.has_default_ul && act.next_hop != ent->cfg.default_ul_next_hop
                && (!nr_bap_is_valid_address(prior_hop) || prior_hop != ent->cfg.local_bap_address)
                && !has_explicit_transit_mapping_locked(&ent->transit_map,
                                                        nr_bap_is_valid_address(prior_hop),
                                                        prior_hop,
                                                        ingress_ch,
                                                        act.next_hop)))) {
      if (act.header_rewritten && act.rerouted) {
        if (pdu_len > NR_BAP_MAX_PDU_BUF) {
          pthread_mutex_unlock(&ent->lock);
          return -EMSGSIZE;
        }
        memcpy(fwd_buf, pdu, pdu_len);
        if (nr_bap_rewrite_data_hdr(fwd_buf, pdu_len, &act.effective_routing_id) != 0) {
          pthread_mutex_unlock(&ent->lock);
          return -EINVAL;
        }
        fwd_ptr = fwd_buf;
      }
      if (act.rerouted) {
        ent->stats.rerouted_pdus++;
      }
      int (*transit_cb)(void *, uint16_t, uint16_t, uint16_t, uint16_t, const uint8_t *, size_t) =
          ent->cbs.tx_du_transit_cb;
      ent->stats.forwarded_pdus++;
      cb_ctx = ent->cbs.ctx;
      pthread_mutex_unlock(&ent->lock);
      return transit_cb(cb_ctx, prior_hop, ingress_ch, act.next_hop, 0, fwd_ptr, pdu_len);
    }

    if (nr_bap_transit_map_lookup(&ent->transit_map,
                                  nr_bap_is_valid_address(prior_hop),
                                  prior_hop,
                                  true,
                                  ingress_ch,
                                  act.next_hop,
                                  &egress_ch)
        != 0) {
      ent->stats.dropped_no_mapping++;
      pthread_mutex_unlock(&ent->lock);
      return -ENOENT;
    }

    if (is_tx_throttled_locked(ent, act.next_hop, egress_ch, &act.effective_routing_id)) {
      ent->stats.fc_throttled_pdus++;
      pthread_mutex_unlock(&ent->lock);
      return -EAGAIN;
    }

    if (act.header_rewritten) {
      if (pdu_len > NR_BAP_MAX_PDU_BUF) {
        pthread_mutex_unlock(&ent->lock);
        return -EMSGSIZE;
      }
      memcpy(fwd_buf, pdu, pdu_len);
      if (nr_bap_rewrite_data_hdr(fwd_buf, pdu_len, &act.effective_routing_id) != 0) {
        pthread_mutex_unlock(&ent->lock);
        return -EINVAL;
      }
      fwd_ptr = fwd_buf;
    }
    if (act.rel17_rewritten) {
      ent->stats.rewritten_pdus++;
    }
    if (act.rerouted) {
      ent->stats.rerouted_pdus++;
    }

    consume_tx_credit_locked(ent, act.next_hop, egress_ch, &act.effective_routing_id, pdu_len);
    ent->stats.forwarded_pdus++;
    tx_cb = ent->cbs.tx_rlc_cb;
    cb_ctx = ent->cbs.ctx;
    pthread_mutex_unlock(&ent->lock);

    if (tx_cb != NULL) {
      return tx_cb(cb_ctx, act.next_hop, egress_ch, fwd_ptr, pdu_len);
    }
    return 0;
  }

  /* Control PDU */
  nr_bap_ctrl_pdu_t ctrl;
  const int crc = nr_bap_decode_ctrl_pdu(pdu, pdu_len, &ctrl);
  if (crc == 1) {
    pthread_mutex_lock(&ent->lock);
    ent->stats.rx_reserved_ctrl_pdus++;
    pthread_mutex_unlock(&ent->lock);
    return 0;
  }
  if (crc != 0) {
    return crc;
  }

  nr_bap_ctrl_event_cbs_t ctrl_cbs;
  memset(&ctrl_cbs, 0, sizeof(ctrl_cbs));
  int (*tx_cb)(void *, uint16_t, uint16_t, const uint8_t *, size_t) = NULL;
  void *cb_ctx = NULL;
  uint16_t ctrl_ch = 0;

  nr_bap_ctrl_wire_t reply_pdus[2];
  size_t num_replies = 0;

  uint16_t prop_children[NR_BAP_MAX_CHILD_PEERS];
  size_t num_prop_children = 0;
  uint8_t prop_byte = 0;
  bool send_prop = false;

  pthread_mutex_lock(&ent->lock);
  ent->stats.rx_ctrl_pdus++;
  if (ent->cbs.ctrl_cbs != NULL) {
    ctrl_cbs = *ent->cbs.ctrl_cbs;
  }
  tx_cb = ent->cbs.tx_rlc_cb;
  cb_ctx = ent->cbs.ctx;
  ctrl_ch = (ent->cfg.bap_ctrl_pdu_ch != 0u) ? ent->cfg.bap_ctrl_pdu_ch : ent->cfg.default_ul_bh_rlc_ch;

  const bool pre_proc32_fallback =
      (ent->cfg.role == NR_BAP_ROLE_IAB_MT && ent->cfg.has_default_ul
       && nr_bap_is_valid_address(ent->cfg.default_ul_next_hop)
       && nr_bap_is_valid_address(prior_hop) && prior_hop != ent->cfg.default_ul_next_hop
       && !is_child_peer_locked(ent, prior_hop)
       && (ent->cfg.default_ul_bh_rlc_ch == 0u || ingress_ch == ent->cfg.default_ul_bh_rlc_ch)
       && !has_route_with_next_hop_locked(&ent->routing, prior_hop)
       && !has_alternate_up_parent_path_locked(ent, ent->cfg.default_ul_next_hop));
  const uint16_t ctrl_peer = pre_proc32_fallback ? ent->cfg.default_ul_next_hop : prior_hop;

  switch (ctrl.type) {
    case NR_BAP_CTRL_FC_PER_BH_RLC_CH:
      if (!nr_bap_is_valid_address(ctrl_peer)) {
        pthread_mutex_unlock(&ent->lock);
        return 0;
      }
      for (size_t i = 0; i < ctrl.num_entries; ++i) {
        set_peer_ch_fc(ent, ctrl_peer, ctrl.ch_entries[i].ch_id, ctrl.ch_entries[i].avail_buf_size_kb);
      }
      break;
    case NR_BAP_CTRL_FC_PER_ROUTING_ID:
      if (!nr_bap_is_valid_address(ctrl_peer)) {
        pthread_mutex_unlock(&ent->lock);
        return 0;
      }
      for (size_t i = 0; i < ctrl.num_entries; ++i) {
        set_peer_route_fc(ent, ctrl_peer, &ctrl.route_entries[i].routing_id, ctrl.route_entries[i].avail_buf_size_kb);
      }
      break;
    case NR_BAP_CTRL_FC_POLLING: {
      if (!nr_bap_is_valid_address(ctrl_peer)) {
        pthread_mutex_unlock(&ent->lock);
        return 0;
      }
      nr_bap_peer_state_t *ps = get_or_create_peer_state(ent, ctrl_peer);
      const bool prohibit_active =
          (ps != NULL && ps->has_last_fc_tx && ent->cfg.fc_poll_prohibit_ms > 0
           && (ent->now_ms - ps->last_fc_tx_ms) < (uint64_t)ent->cfg.fc_poll_prohibit_ms);
      if (!prohibit_active) {
        build_fc_feedback_pdus_locked(ent, reply_pdus, &num_replies);
        if (num_replies > 0 && ps != NULL) {
          ps->has_last_fc_tx = true;
          ps->last_fc_tx_ms = ent->now_ms;
          ent->stats.tx_ctrl_pdus += num_replies;
        }
      }
      break;
    }
    case NR_BAP_CTRL_BH_RLF_INDICATION: {
      if (!nr_bap_is_valid_address(ctrl_peer)) {
        pthread_mutex_unlock(&ent->lock);
        return 0;
      }
      nr_bap_peer_state_t *ps = get_or_create_peer_state(ent, ctrl_peer);
      if (ps != NULL) {
        ps->state = NR_BAP_BH_RLF_DETECTED;
      }
      nr_bap_routing_set_link_state(&ent->routing, ctrl_peer, false);
      if ((ent->cfg.role == NR_BAP_ROLE_IAB_DU || ent->cfg.role == NR_BAP_ROLE_DONOR_DU)
          && !has_alternate_up_parent_path_locked(ent, ctrl_peer) && ent->num_child_peers > 0) {
        prop_byte = (uint8_t)(NR_BAP_CTRL_BH_RLF_INDICATION << 3);
        send_prop = true;
        num_prop_children = ent->num_child_peers;
        memcpy(prop_children, ent->child_peers, num_prop_children * sizeof(uint16_t));
        ent->propagated_rlf_to_children = true;
        ent->stats.tx_ctrl_pdus += num_prop_children;
      }
      break;
    }
    case NR_BAP_CTRL_BH_RLF_RECOVERY_INDICATION: {
      if (!nr_bap_is_valid_address(ctrl_peer)) {
        pthread_mutex_unlock(&ent->lock);
        return 0;
      }
      nr_bap_peer_state_t *ps = get_or_create_peer_state(ent, ctrl_peer);
      if (ps != NULL) {
        if (ps->state == NR_BAP_BH_RLF_DETECTED) {
          ps->state = NR_BAP_BH_RLF_RECOVERING;
        }
        ps->state = NR_BAP_BH_RLF_NORMAL;
      }
      nr_bap_routing_set_link_state(&ent->routing, ctrl_peer, true);
      if (ent->propagated_rlf_to_children && ent->num_child_peers > 0) {
        prop_byte = (uint8_t)(NR_BAP_CTRL_BH_RLF_RECOVERY_INDICATION << 3);
        send_prop = true;
        num_prop_children = ent->num_child_peers;
        memcpy(prop_children, ent->child_peers, num_prop_children * sizeof(uint16_t));
        ent->propagated_rlf_to_children = false;
        ent->stats.tx_ctrl_pdus += num_prop_children;
      }
      break;
    }
    default:
      break;
  }
  pthread_mutex_unlock(&ent->lock);

  switch (ctrl.type) {
    case NR_BAP_CTRL_FC_PER_BH_RLC_CH:
      if (ctrl_cbs.on_fc_per_ch != NULL) {
        ctrl_cbs.on_fc_per_ch(cb_ctx, ctrl_peer, ctrl.ch_entries, ctrl.num_entries);
      }
      break;
    case NR_BAP_CTRL_FC_PER_ROUTING_ID:
      if (ctrl_cbs.on_fc_per_route != NULL) {
        ctrl_cbs.on_fc_per_route(cb_ctx, ctrl_peer, ctrl.route_entries, ctrl.num_entries);
      }
      break;
    case NR_BAP_CTRL_FC_POLLING:
      if (ctrl_cbs.on_fc_polling != NULL) {
        ctrl_cbs.on_fc_polling(cb_ctx, ctrl_peer);
      }
      break;
    case NR_BAP_CTRL_BH_RLF_INDICATION:
      if (ctrl_cbs.on_bh_rlf_ind != NULL) {
        ctrl_cbs.on_bh_rlf_ind(cb_ctx, ctrl_peer);
      }
      break;
    case NR_BAP_CTRL_BH_RLF_RECOVERY_INDICATION:
      if (ctrl_cbs.on_bh_rlf_recovery != NULL) {
        ctrl_cbs.on_bh_rlf_recovery(cb_ctx, ctrl_peer);
      }
      break;
    default:
      break;
  }

  if (tx_cb != NULL) {
    for (size_t i = 0; i < num_replies; ++i) {
      tx_cb(cb_ctx, ctrl_peer, ctrl_ch, reply_pdus[i].buf, reply_pdus[i].len);
    }
    if (send_prop) {
      for (size_t i = 0; i < num_prop_children; ++i) {
        tx_cb(cb_ctx, prop_children[i], ctrl_ch, &prop_byte, 1);
      }
    }
  }
  return 0;
}

int nr_bap_entity_send_transit_pdu(nr_bap_entity_t *ent,
                                   uint16_t next_hop,
                                   uint16_t egress_ch,
                                   const uint8_t *pdu,
                                   size_t pdu_len)
{
  if (ent == NULL || pdu == NULL || pdu_len == 0 || pdu_len > NR_BAP_MAX_PDU_BUF || !nr_bap_is_valid_address(next_hop)) {
    return -EINVAL;
  }

  const int pdu_kind = nr_bap_is_data_pdu(pdu, pdu_len);
  if (pdu_kind < 0) {
    return -EINVAL;
  }

  nr_bap_data_hdr_t hdr;
  memset(&hdr, 0, sizeof(hdr));
  if (pdu_kind == 1) {
    const int drc = nr_bap_decode_data_hdr(pdu, pdu_len, &hdr);
    if (drc != 0) {
      return drc;
    }
  }

  int (*tx_cb)(void *, uint16_t, uint16_t, const uint8_t *, size_t) = NULL;
  void *cb_ctx = NULL;

  pthread_mutex_lock(&ent->lock);
  if (!nr_bap_routing_is_link_up(&ent->routing, next_hop)) {
    ent->stats.dropped_no_route++;
    pthread_mutex_unlock(&ent->lock);
    return -EHOSTUNREACH;
  }
  if (pdu_kind == 1) {
    if (is_tx_throttled_locked(ent, next_hop, egress_ch, &hdr.routing_id)) {
      ent->stats.fc_throttled_pdus++;
      pthread_mutex_unlock(&ent->lock);
      return -EAGAIN;
    }
    consume_tx_credit_locked(ent, next_hop, egress_ch, &hdr.routing_id, pdu_len);
    ent->stats.forwarded_pdus++;
  } else {
    ent->stats.tx_ctrl_pdus++;
  }
  tx_cb = ent->cbs.tx_rlc_cb;
  cb_ctx = ent->cbs.ctx;
  pthread_mutex_unlock(&ent->lock);

  if (tx_cb != NULL) {
    return tx_cb(cb_ctx, next_hop, egress_ch, pdu, pdu_len);
  }
  return 0;
}

int nr_bap_entity_send_fc_polling(nr_bap_entity_t *ent, uint16_t peer)
{
  if (ent == NULL || !nr_bap_is_valid_address(peer)) {
    return -EINVAL;
  }
  const uint8_t wire = (uint8_t)(NR_BAP_CTRL_FC_POLLING << 3);
  int (*tx_cb)(void *, uint16_t, uint16_t, const uint8_t *, size_t) = NULL;
  void *cb_ctx = NULL;
  uint16_t ctrl_ch = 0;

  pthread_mutex_lock(&ent->lock);
  tx_cb = ent->cbs.tx_rlc_cb;
  cb_ctx = ent->cbs.ctx;
  ctrl_ch = (ent->cfg.bap_ctrl_pdu_ch != 0u) ? ent->cfg.bap_ctrl_pdu_ch : ent->cfg.default_ul_bh_rlc_ch;
  ent->stats.tx_ctrl_pdus++;
  pthread_mutex_unlock(&ent->lock);

  if (tx_cb != NULL) {
    return tx_cb(cb_ctx, peer, ctrl_ch, &wire, 1);
  }
  return 0;
}

int nr_bap_entity_trigger_bh_rlf(nr_bap_entity_t *ent, uint16_t peer)
{
  if (ent == NULL || !nr_bap_is_valid_address(peer)) {
    return -EINVAL;
  }

  uint16_t children[NR_BAP_MAX_CHILD_PEERS];
  size_t num_children = 0;
  int (*tx_cb)(void *, uint16_t, uint16_t, const uint8_t *, size_t) = NULL;
  void (*local_rlf_cb)(void *, uint16_t, bool) = NULL;
  void *cb_ctx = NULL;
  uint16_t ctrl_ch = 0;
  bool has_alt_parent = false;

  pthread_mutex_lock(&ent->lock);
  nr_bap_routing_set_link_state(&ent->routing, peer, false);
  has_alt_parent = has_alternate_up_parent_path_locked(ent, peer);
  nr_bap_peer_state_t *ps = get_or_create_peer_state(ent, peer);
  if (ps != NULL) {
    ps->state = NR_BAP_BH_RLF_DETECTED;
  }
  if (ent->num_child_peers > 0) {
    ent->propagated_rlf_to_children = true;
  }
  num_children = ent->num_child_peers;
  if (num_children > 0) {
    memcpy(children, ent->child_peers, num_children * sizeof(uint16_t));
  }
  tx_cb = ent->cbs.tx_rlc_cb;
  local_rlf_cb = ent->cbs.on_local_bh_rlf;
  cb_ctx = ent->cbs.ctx;
  ctrl_ch = (ent->cfg.bap_ctrl_pdu_ch != 0u) ? ent->cfg.bap_ctrl_pdu_ch : ent->cfg.default_ul_bh_rlc_ch;
  ent->stats.tx_ctrl_pdus += num_children;
  pthread_mutex_unlock(&ent->lock);

  if (g_log != NULL) {
    LOG_W(BAP, "BH RLF detected on peer BAP 0x%03x (notifying %zu child peers)\n", peer, num_children);
  }

  if (local_rlf_cb != NULL) {
    local_rlf_cb(cb_ctx, peer, has_alt_parent);
  }

  const uint8_t wire = (uint8_t)(NR_BAP_CTRL_BH_RLF_INDICATION << 3);
  if (tx_cb != NULL) {
    for (size_t i = 0; i < num_children; ++i) {
      tx_cb(cb_ctx, children[i], ctrl_ch, &wire, 1);
    }
  }
  return 0;
}

int nr_bap_entity_trigger_bh_rlf_recovery(nr_bap_entity_t *ent, uint16_t peer)
{
  if (ent == NULL || !nr_bap_is_valid_address(peer)) {
    return -EINVAL;
  }

  uint16_t children[NR_BAP_MAX_CHILD_PEERS];
  size_t num_children = 0;
  int (*tx_cb)(void *, uint16_t, uint16_t, const uint8_t *, size_t) = NULL;
  void *cb_ctx = NULL;
  uint16_t ctrl_ch = 0;

  pthread_mutex_lock(&ent->lock);
  nr_bap_peer_state_t *ps = get_or_create_peer_state(ent, peer);
  if (ps != NULL) {
    if (ps->state == NR_BAP_BH_RLF_DETECTED) {
      ps->state = NR_BAP_BH_RLF_RECOVERING;
    }
    ps->state = NR_BAP_BH_RLF_NORMAL;
  }
  ent->propagated_rlf_to_children = false;
  nr_bap_routing_set_link_state(&ent->routing, peer, true);
  num_children = ent->num_child_peers;
  if (num_children > 0) {
    memcpy(children, ent->child_peers, num_children * sizeof(uint16_t));
  }
  tx_cb = ent->cbs.tx_rlc_cb;
  cb_ctx = ent->cbs.ctx;
  ctrl_ch = (ent->cfg.bap_ctrl_pdu_ch != 0u) ? ent->cfg.bap_ctrl_pdu_ch : ent->cfg.default_ul_bh_rlc_ch;
  ent->stats.tx_ctrl_pdus += num_children;
  pthread_mutex_unlock(&ent->lock);

  if (g_log != NULL) {
    LOG_I(BAP, "BH RLF recovered on peer BAP 0x%03x (notifying %zu child peers)\n", peer, num_children);
  }

  const uint8_t wire = (uint8_t)(NR_BAP_CTRL_BH_RLF_RECOVERY_INDICATION << 3);
  if (tx_cb != NULL) {
    for (size_t i = 0; i < num_children; ++i) {
      tx_cb(cb_ctx, children[i], ctrl_ch, &wire, 1);
    }
  }
  return 0;
}

bool nr_bap_entity_has_alternate_up_path(nr_bap_entity_t *ent, uint16_t failed_peer)
{
  if (ent == NULL || !ent->lock_initialized) {
    return false;
  }
  pthread_mutex_lock(&ent->lock);
  const bool has_alt = has_alternate_up_parent_path_locked(ent, failed_peer);
  pthread_mutex_unlock(&ent->lock);
  return has_alt;
}

nr_bap_bh_rlf_state_t nr_bap_entity_get_bh_rlf_state(nr_bap_entity_t *ent, uint16_t peer)
{
  if (ent == NULL) {
    return NR_BAP_BH_RLF_NORMAL;
  }
  pthread_mutex_lock(&ent->lock);
  const nr_bap_peer_state_t *ps = find_peer_state(ent, peer);
  const nr_bap_bh_rlf_state_t st = ps != NULL ? ps->state : NR_BAP_BH_RLF_NORMAL;
  pthread_mutex_unlock(&ent->lock);
  return st;
}

void nr_bap_entity_on_timer_tick_ms(nr_bap_entity_t *ent, uint64_t now_ms)
{
  if (ent == NULL) {
    return;
  }

  nr_bap_ctrl_wire_t fb_pdus[2];
  size_t num_fb = 0;
  uint16_t target_peers[NR_BAP_MAX_PEER_LINKS + NR_BAP_MAX_CHILD_PEERS];
  size_t num_target_peers = 0;
  int (*tx_cb)(void *, uint16_t, uint16_t, const uint8_t *, size_t) = NULL;
  void *cb_ctx = NULL;
  uint16_t ctrl_ch = 0;

  pthread_mutex_lock(&ent->lock);
  ent->now_ms = now_ms;
  if (ent->cfg.fc_feedback_period_ms > 0) {
    build_fc_feedback_pdus_locked(ent, fb_pdus, &num_fb);
    if (num_fb > 0) {
      for (size_t i = 0; i < ent->num_child_peers; ++i) {
        (void)get_or_create_peer_state(ent, ent->child_peers[i]);
      }
      if (ent->cfg.role == NR_BAP_ROLE_IAB_MT && ent->cfg.has_default_ul
          && nr_bap_is_valid_address(ent->cfg.default_ul_next_hop)) {
        (void)get_or_create_peer_state(ent, ent->cfg.default_ul_next_hop);
      }
      for (size_t i = 0; i < ent->num_peers; ++i) {
        nr_bap_peer_state_t *ps = &ent->peers[i];
        if (!ps->valid || !nr_bap_routing_is_link_up(&ent->routing, ps->peer)) {
          continue;
        }
        if (!ps->has_last_fc_tx || (now_ms - ps->last_fc_tx_ms) >= (uint64_t)ent->cfg.fc_feedback_period_ms) {
          target_peers[num_target_peers++] = ps->peer;
          ps->has_last_fc_tx = true;
          ps->last_fc_tx_ms = now_ms;
          ent->stats.tx_ctrl_pdus += num_fb;
        }
      }
    }
  }
  tx_cb = ent->cbs.tx_rlc_cb;
  cb_ctx = ent->cbs.ctx;
  ctrl_ch = (ent->cfg.bap_ctrl_pdu_ch != 0u) ? ent->cfg.bap_ctrl_pdu_ch : ent->cfg.default_ul_bh_rlc_ch;
  pthread_mutex_unlock(&ent->lock);

  if (tx_cb != NULL) {
    for (size_t p = 0; p < num_target_peers; ++p) {
      for (size_t f = 0; f < num_fb; ++f) {
        tx_cb(cb_ctx, target_peers[p], ctrl_ch, fb_pdus[f].buf, fb_pdus[f].len);
      }
    }
  }
}

void nr_bap_entity_get_stats(nr_bap_entity_t *ent, nr_bap_stats_t *out_stats)
{
  if (ent == NULL || out_stats == NULL) {
    return;
  }
  pthread_mutex_lock(&ent->lock);
  *out_stats = ent->stats;
  pthread_mutex_unlock(&ent->lock);
}
