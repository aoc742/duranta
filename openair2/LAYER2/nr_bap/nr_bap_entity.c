/*
 * SPDX-License-Identifier: LicenseRef-CSSL-1.0
 */

#include "nr_bap_entity.h"
#include "common/utils/LOG/log.h"

#include <errno.h>
#include <sched.h>
#include <string.h>

static inline const nr_bap_tables_snapshot_t *bap_snap_acquire(nr_bap_entity_t *ent, uint32_t *out_idx)
{
  for (;;) {
    const uint32_t idx = atomic_load_explicit(&ent->active_snap_idx, memory_order_seq_cst);
    atomic_fetch_add_explicit(&ent->snap_readers[idx], 1u, memory_order_seq_cst);
    if (atomic_load_explicit(&ent->active_snap_idx, memory_order_seq_cst) == idx) {
      *out_idx = idx;
      return &ent->snapshots[idx];
    }
    atomic_fetch_sub_explicit(&ent->snap_readers[idx], 1u, memory_order_release);
  }
}

static inline void bap_snap_release(nr_bap_entity_t *ent, uint32_t idx)
{
  atomic_fetch_sub_explicit(&ent->snap_readers[idx], 1u, memory_order_release);
}

static inline nr_bap_tables_snapshot_t *bap_snap_prepare_next_locked(nr_bap_entity_t *ent, uint32_t *out_next_idx)
{
  const uint32_t cur = atomic_load_explicit(&ent->active_snap_idx, memory_order_relaxed);
  const uint32_t next = cur ^ 1u;
  ent->snapshots[next] = ent->snapshots[cur];
  *out_next_idx = next;
  return &ent->snapshots[next];
}

static inline void bap_snap_commit_locked(nr_bap_entity_t *ent, uint32_t next_idx)
{
  const uint32_t old_idx = atomic_load_explicit(&ent->active_snap_idx, memory_order_relaxed);
  atomic_store_explicit(&ent->active_snap_idx, next_idx, memory_order_seq_cst);
  while (atomic_load_explicit(&ent->snap_readers[old_idx], memory_order_seq_cst) != 0u) {
    sched_yield();
  }
}

static inline bool bap_is_link_up_atomic(const nr_bap_entity_t *ent, uint16_t peer)
{
  if (!nr_bap_is_valid_address(peer)) {
    return false;
  }
  return atomic_load_explicit((_Atomic(bool) *)&ent->link_up[peer], memory_order_acquire);
}

static nr_bap_peer_state_t *get_or_create_peer_state_locked(nr_bap_entity_t *ent, uint16_t peer)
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

static const nr_bap_peer_state_t *find_peer_state_locked(const nr_bap_entity_t *ent, uint16_t peer)
{
  for (size_t i = 0; i < ent->num_peers; ++i) {
    if (ent->peers[i].valid && ent->peers[i].peer == peer) {
      return &ent->peers[i];
    }
  }
  return NULL;
}

static bool is_child_peer_snap(const nr_bap_tables_snapshot_t *snap, uint16_t addr)
{
  for (size_t i = 0; i < snap->num_child_peers; ++i) {
    if (snap->child_peers[i] == addr) {
      return true;
    }
  }
  return false;
}

static bool is_downstream_peer_snap(const nr_bap_tables_snapshot_t *snap, uint16_t addr)
{
  for (size_t i = 0; i < snap->num_downstream_peers; ++i) {
    if (snap->downstream_peers[i] == addr) {
      return true;
    }
  }
  return false;
}

static void add_downstream_peer_snap(nr_bap_tables_snapshot_t *snap, uint16_t addr)
{
  if (!nr_bap_is_valid_address(addr) || is_downstream_peer_snap(snap, addr)) {
    return;
  }
  if (snap->num_downstream_peers < NR_BAP_MAX_CHILD_PEERS) {
    snap->downstream_peers[snap->num_downstream_peers++] = addr;
  }
}

static void remove_downstream_peer_snap(nr_bap_tables_snapshot_t *snap, uint16_t addr)
{
  if (!nr_bap_is_valid_address(addr)) {
    return;
  }
  size_t write_idx = 0;
  for (size_t i = 0; i < snap->num_downstream_peers; ++i) {
    if (snap->downstream_peers[i] != addr) {
      snap->downstream_peers[write_idx++] = snap->downstream_peers[i];
    }
  }
  snap->num_downstream_peers = write_idx;
}

static void prune_downstream_peers_snap(nr_bap_tables_snapshot_t *snap)
{
  size_t write_idx = 0;
  for (size_t i = 0; i < snap->num_downstream_peers; ++i) {
    const uint16_t nh = snap->downstream_peers[i];
    if ((snap->cfg.has_default_ul && nh == snap->cfg.default_ul_next_hop)
        || (snap->has_secondary_ul && nh == snap->secondary_ul_next_hop)) {
      continue;
    }
    bool still_present = false;
    for (size_t r = 0; r < snap->routing.num_routes; ++r) {
      const nr_bap_routing_entry_t *entry = &snap->routing.routes[r];
      if (!entry->valid || entry->next_hop != nh) {
        continue;
      }
      if (snap->cfg.has_default_ul && nr_bap_is_valid_address(snap->cfg.default_ul_routing_id.bap_address)
          && entry->routing_id.bap_address == snap->cfg.default_ul_routing_id.bap_address) {
        continue;
      }
      if (snap->has_secondary_ul && nr_bap_is_valid_address(snap->secondary_ul_routing_id.bap_address)
          && entry->routing_id.bap_address == snap->secondary_ul_routing_id.bap_address) {
        continue;
      }
      still_present = true;
      break;
    }
    if (still_present) {
      snap->downstream_peers[write_idx++] = nh;
    }
  }
  snap->num_downstream_peers = write_idx;
}

static bool has_explicit_transit_mapping_snap(const nr_bap_transit_map_table_t *tbl,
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

static bool is_excluded_peer(uint16_t peer, const uint16_t *excluded, size_t num_excluded)
{
  for (size_t i = 0; i < num_excluded; ++i) {
    if (excluded[i] == peer) {
      return true;
    }
  }
  return false;
}

static bool has_alternate_up_parent_path_snap(const nr_bap_entity_t *ent,
                                              const nr_bap_tables_snapshot_t *snap,
                                              uint16_t failed_peer)
{
  uint16_t excluded[(NR_BAP_MAX_CHILD_PEERS * 2u) + 1u];
  size_t num_excluded = 0;
  if (nr_bap_is_valid_address(failed_peer)) {
    excluded[num_excluded++] = failed_peer;
  }
  for (size_t i = 0; i < snap->num_child_peers; ++i) {
    excluded[num_excluded++] = snap->child_peers[i];
  }
  for (size_t i = 0; i < snap->num_downstream_peers; ++i) {
    const uint16_t dp = snap->downstream_peers[i];
    if ((snap->cfg.has_default_ul && dp == snap->cfg.default_ul_next_hop)
        || (snap->has_secondary_ul && dp == snap->secondary_ul_next_hop)) {
      continue;
    }
    excluded[num_excluded++] = dp;
  }
  uint16_t required_dst = NR_BAP_INVALID_ADDRESS;
  if (snap->cfg.role == NR_BAP_ROLE_IAB_MT && snap->cfg.has_default_ul
      && nr_bap_is_valid_address(snap->cfg.default_ul_routing_id.bap_address)) {
    required_dst = snap->cfg.default_ul_routing_id.bap_address;
  }
  /* 1) Check routing table for required_dst verifying both atomic link_up and routing link state */
  for (size_t i = 0; i < snap->routing.num_routes; ++i) {
    const nr_bap_routing_entry_t *r = &snap->routing.routes[i];
    if (!r->valid || !nr_bap_is_valid_address(r->next_hop)) {
      continue;
    }
    if (nr_bap_is_valid_address(required_dst) && r->routing_id.bap_address != required_dst) {
      continue;
    }
    if (!is_excluded_peer(r->next_hop, excluded, num_excluded)
        && bap_is_link_up_atomic(ent, r->next_hop)
        && nr_bap_routing_is_link_up(&snap->routing, r->next_hop)) {
      return true;
    }
  }
  /* 2) Check explicit default UL parent */
  if (snap->cfg.has_default_ul && nr_bap_is_valid_address(snap->cfg.default_ul_next_hop)
      && !is_excluded_peer(snap->cfg.default_ul_next_hop, excluded, num_excluded)
      && bap_is_link_up_atomic(ent, snap->cfg.default_ul_next_hop)
      && nr_bap_routing_is_link_up(&snap->routing, snap->cfg.default_ul_next_hop)) {
    return true;
  }
  /* 3) Check explicit NR-DC secondary (SCG) UL parent (may target a distinct donor BAP address e.g. 0x00a) */
  if (snap->has_secondary_ul && nr_bap_is_valid_address(snap->secondary_ul_next_hop)
      && !is_excluded_peer(snap->secondary_ul_next_hop, excluded, num_excluded)
      && bap_is_link_up_atomic(ent, snap->secondary_ul_next_hop)
      && nr_bap_routing_is_link_up(&snap->routing, snap->secondary_ul_next_hop)) {
    return true;
  }
  /* 4) Check UL traffic-map entries resolving through an ACTIVE route to an UP alternate parent */
  if (snap->cfg.role == NR_BAP_ROLE_IAB_MT) {
    for (size_t i = 0; i < snap->traffic_map.num_ip_entries; ++i) {
      const nr_bap_traffic_map_entry_t *e = &snap->traffic_map.ip_entries[i];
      if (!e->valid) {
        continue;
      }
      nr_bap_route_action_t act;
      nr_bap_routing_resolve_tx(&snap->routing, &e->routing_id, &act);
      if (act.kind != NR_BAP_ROUTE_FORWARD || !nr_bap_is_valid_address(act.next_hop)) {
        continue;
      }
      const uint16_t nh = act.next_hop;
      if (!is_excluded_peer(nh, excluded, num_excluded) && bap_is_link_up_atomic(ent, nh)
          && nr_bap_routing_is_link_up(&snap->routing, nh)) {
        return true;
      }
    }
  }
  return false;
}

static bool has_route_with_next_hop_snap(const nr_bap_routing_table_t *tbl, uint16_t next_hop)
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
  for (size_t i = 0; i < NR_BAP_MAX_FC_CH_TRACKED; ++i) {
    if (atomic_load_explicit(&ent->peer_ch_fc[i].key_state, memory_order_acquire) == 2u
        && ent->peer_ch_fc[i].peer == peer && ent->peer_ch_fc[i].ch_id == ch_id) {
      atomic_store_explicit(&ent->peer_ch_fc[i].avail_kb, avail_kb, memory_order_release);
      return;
    }
  }
  pthread_mutex_lock(&ent->ctrl_lock);
  for (size_t i = 0; i < NR_BAP_MAX_FC_CH_TRACKED; ++i) {
    const uint32_t st = atomic_load_explicit(&ent->peer_ch_fc[i].key_state, memory_order_relaxed);
    if (st == 2u && ent->peer_ch_fc[i].peer == peer && ent->peer_ch_fc[i].ch_id == ch_id) {
      atomic_store_explicit(&ent->peer_ch_fc[i].avail_kb, avail_kb, memory_order_release);
      pthread_mutex_unlock(&ent->ctrl_lock);
      return;
    }
  }
  for (size_t i = 0; i < NR_BAP_MAX_FC_CH_TRACKED; ++i) {
    if (atomic_load_explicit(&ent->peer_ch_fc[i].key_state, memory_order_relaxed) == 0u) {
      atomic_store_explicit(&ent->peer_ch_fc[i].key_state, 1u, memory_order_relaxed);
      ent->peer_ch_fc[i].peer = peer;
      ent->peer_ch_fc[i].ch_id = ch_id;
      atomic_store_explicit(&ent->peer_ch_fc[i].avail_kb, avail_kb, memory_order_relaxed);
      atomic_store_explicit(&ent->peer_ch_fc[i].key_state, 2u, memory_order_release);
      break;
    }
  }
  pthread_mutex_unlock(&ent->ctrl_lock);
}

static void set_peer_route_fc(nr_bap_entity_t *ent, uint16_t peer, const nr_bap_routing_id_t *id, uint32_t avail_kb)
{
  for (size_t i = 0; i < NR_BAP_MAX_FC_ROUTE_TRACKED; ++i) {
    if (atomic_load_explicit(&ent->peer_route_fc[i].key_state, memory_order_acquire) == 2u
        && ent->peer_route_fc[i].peer == peer && nr_bap_routing_id_eq(&ent->peer_route_fc[i].routing_id, id)) {
      atomic_store_explicit(&ent->peer_route_fc[i].avail_kb, avail_kb, memory_order_release);
      return;
    }
  }
  pthread_mutex_lock(&ent->ctrl_lock);
  for (size_t i = 0; i < NR_BAP_MAX_FC_ROUTE_TRACKED; ++i) {
    const uint32_t st = atomic_load_explicit(&ent->peer_route_fc[i].key_state, memory_order_relaxed);
    if (st == 2u && ent->peer_route_fc[i].peer == peer
        && nr_bap_routing_id_eq(&ent->peer_route_fc[i].routing_id, id)) {
      atomic_store_explicit(&ent->peer_route_fc[i].avail_kb, avail_kb, memory_order_release);
      pthread_mutex_unlock(&ent->ctrl_lock);
      return;
    }
  }
  for (size_t i = 0; i < NR_BAP_MAX_FC_ROUTE_TRACKED; ++i) {
    if (atomic_load_explicit(&ent->peer_route_fc[i].key_state, memory_order_relaxed) == 0u) {
      atomic_store_explicit(&ent->peer_route_fc[i].key_state, 1u, memory_order_relaxed);
      ent->peer_route_fc[i].peer = peer;
      ent->peer_route_fc[i].routing_id = *id;
      atomic_store_explicit(&ent->peer_route_fc[i].avail_kb, avail_kb, memory_order_relaxed);
      atomic_store_explicit(&ent->peer_route_fc[i].key_state, 2u, memory_order_release);
      break;
    }
  }
  pthread_mutex_unlock(&ent->ctrl_lock);
}

static bool is_tx_throttled_atomic(const nr_bap_entity_t *ent,
                                   uint16_t next_hop,
                                   uint16_t egress_ch,
                                   const nr_bap_routing_id_t *routing_id)
{
  for (size_t i = 0; i < NR_BAP_MAX_FC_CH_TRACKED; ++i) {
    const uint32_t st = atomic_load_explicit((_Atomic(uint32_t) *)&ent->peer_ch_fc[i].key_state, memory_order_acquire);
    if (st == 0u) {
      break;
    }
    if (st == 2u && ent->peer_ch_fc[i].peer == next_hop && ent->peer_ch_fc[i].ch_id == egress_ch) {
      if (atomic_load_explicit((_Atomic(uint32_t) *)&ent->peer_ch_fc[i].avail_kb, memory_order_acquire) == 0u) {
        return true;
      }
      break;
    }
  }
  for (size_t i = 0; i < NR_BAP_MAX_FC_ROUTE_TRACKED; ++i) {
    const uint32_t st = atomic_load_explicit((_Atomic(uint32_t) *)&ent->peer_route_fc[i].key_state, memory_order_acquire);
    if (st == 0u) {
      break;
    }
    if (st == 2u && ent->peer_route_fc[i].peer == next_hop
        && nr_bap_routing_id_eq(&ent->peer_route_fc[i].routing_id, routing_id)) {
      if (atomic_load_explicit((_Atomic(uint32_t) *)&ent->peer_route_fc[i].avail_kb, memory_order_acquire) == 0u) {
        return true;
      }
      break;
    }
  }
  return false;
}

static void consume_tx_credit_atomic(nr_bap_entity_t *ent,
                                     uint16_t next_hop,
                                     uint16_t egress_ch,
                                     const nr_bap_routing_id_t *routing_id,
                                     size_t pdu_len)
{
  const uint32_t kb = (uint32_t)((pdu_len + 1023u) / 1024u);
  for (size_t i = 0; i < NR_BAP_MAX_FC_CH_TRACKED; ++i) {
    const uint32_t st = atomic_load_explicit(&ent->peer_ch_fc[i].key_state, memory_order_acquire);
    if (st == 0u) {
      break;
    }
    if (st == 2u && ent->peer_ch_fc[i].peer == next_hop && ent->peer_ch_fc[i].ch_id == egress_ch) {
      uint32_t cur = atomic_load_explicit(&ent->peer_ch_fc[i].avail_kb, memory_order_relaxed);
      while (cur > 0u) {
        const uint32_t next = (cur > kb) ? (cur - kb) : 0u;
        if (atomic_compare_exchange_weak_explicit(
                &ent->peer_ch_fc[i].avail_kb, &cur, next, memory_order_acq_rel, memory_order_relaxed)) {
          break;
        }
      }
      break;
    }
  }
  for (size_t i = 0; i < NR_BAP_MAX_FC_ROUTE_TRACKED; ++i) {
    const uint32_t st = atomic_load_explicit(&ent->peer_route_fc[i].key_state, memory_order_acquire);
    if (st == 0u) {
      break;
    }
    if (st == 2u && ent->peer_route_fc[i].peer == next_hop
        && nr_bap_routing_id_eq(&ent->peer_route_fc[i].routing_id, routing_id)) {
      uint32_t cur = atomic_load_explicit(&ent->peer_route_fc[i].avail_kb, memory_order_relaxed);
      while (cur > 0u) {
        const uint32_t next = (cur > kb) ? (cur - kb) : 0u;
        if (atomic_compare_exchange_weak_explicit(
                &ent->peer_route_fc[i].avail_kb, &cur, next, memory_order_acq_rel, memory_order_relaxed)) {
          break;
        }
      }
      break;
    }
  }
}

typedef struct {
  uint8_t buf[1 + NR_BAP_MAX_FC_ENTRIES * NR_BAP_FC_PER_ROUTE_ENTRY_LEN];
  size_t len;
} nr_bap_ctrl_wire_t;

static void build_fc_feedback_pdus(const nr_bap_entity_t *ent,
                                   const nr_bap_tables_snapshot_t *snap,
                                   nr_bap_ctrl_wire_t out_pdus[2],
                                   size_t *out_count)
{
  *out_count = 0;
  if (snap->cfg.fc_feedback_type == NR_BAP_FC_NONE) {
    return;
  }

  if (snap->cfg.fc_feedback_type == NR_BAP_FC_PER_BH_RLC_CH || snap->cfg.fc_feedback_type == NR_BAP_FC_BOTH) {
    nr_bap_ctrl_pdu_t pdu;
    memset(&pdu, 0, sizeof(pdu));
    pdu.type = NR_BAP_CTRL_FC_PER_BH_RLC_CH;
    for (size_t i = 0; i < NR_BAP_MAX_FC_ENTRIES; ++i) {
      const uint32_t st = atomic_load_explicit((_Atomic(uint32_t) *)&ent->local_ch_buf[i].key_state, memory_order_acquire);
      if (st == 0u) {
        break;
      }
      if (st == 2u) {
        pdu.ch_entries[pdu.num_entries].ch_id = ent->local_ch_buf[i].ch_id;
        pdu.ch_entries[pdu.num_entries].avail_buf_size_kb =
            atomic_load_explicit((_Atomic(uint32_t) *)&ent->local_ch_buf[i].avail_kb, memory_order_acquire);
        pdu.num_entries++;
      }
    }
    if (pdu.num_entries > 0
        && nr_bap_encode_ctrl_pdu(out_pdus[*out_count].buf, sizeof(out_pdus[*out_count].buf), &pdu, &out_pdus[*out_count].len)
               == 0) {
      (*out_count)++;
    }
  }

  if (snap->cfg.fc_feedback_type == NR_BAP_FC_PER_ROUTING_ID || snap->cfg.fc_feedback_type == NR_BAP_FC_BOTH) {
    nr_bap_ctrl_pdu_t pdu;
    memset(&pdu, 0, sizeof(pdu));
    pdu.type = NR_BAP_CTRL_FC_PER_ROUTING_ID;
    for (size_t i = 0; i < NR_BAP_MAX_FC_ENTRIES; ++i) {
      const uint32_t st =
          atomic_load_explicit((_Atomic(uint32_t) *)&ent->local_route_buf[i].key_state, memory_order_acquire);
      if (st == 0u) {
        break;
      }
      if (st == 2u) {
        pdu.route_entries[pdu.num_entries].routing_id = ent->local_route_buf[i].routing_id;
        pdu.route_entries[pdu.num_entries].avail_buf_size_kb =
            atomic_load_explicit((_Atomic(uint32_t) *)&ent->local_route_buf[i].avail_kb, memory_order_acquire);
        pdu.num_entries++;
      }
    }
    if (pdu.num_entries > 0
        && nr_bap_encode_ctrl_pdu(out_pdus[*out_count].buf, sizeof(out_pdus[*out_count].buf), &pdu, &out_pdus[*out_count].len)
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
  if (pthread_mutex_init(&ent->ctrl_lock, NULL) != 0) {
    return -ENOMEM;
  }
  ent->lock_initialized = true;

  atomic_init(&ent->active_snap_idx, 0u);
  atomic_init(&ent->snap_readers[0], 0u);
  atomic_init(&ent->snap_readers[1], 0u);
  for (size_t i = 0; i <= NR_BAP_MAX_ADDRESS; ++i) {
    atomic_init(&ent->link_up[i], true);
  }
  atomic_init(&ent->now_ms, 0ULL);
  nr_bap_latency_hist_reset(&ent->latency_hist);

  nr_bap_tables_snapshot_t *snap = &ent->snapshots[0];
  snap->cfg = *cfg;
  if (cbs != NULL) {
    snap->cbs = *cbs;
  }
  nr_bap_routing_init(&snap->routing, cfg->local_bap_address);
  nr_bap_traffic_map_init(&snap->traffic_map);
  nr_bap_transit_map_init(&snap->transit_map);
  if (cfg->has_default_ul) {
    nr_bap_traffic_map_set_default_ul(&snap->traffic_map,
                                      &cfg->default_ul_routing_id,
                                      cfg->default_ul_next_hop,
                                      cfg->default_ul_bh_rlc_ch);
    nr_bap_transit_map_set_default_ul(&snap->transit_map, cfg->default_ul_bh_rlc_ch);
  }
  ent->snapshots[1] = *snap;
  return 0;
}

void nr_bap_entity_destroy(nr_bap_entity_t *ent)
{
  if (ent != NULL && ent->lock_initialized) {
    nr_bap_latency_summary_t sum;
    nr_bap_latency_hist_summarize(&ent->latency_hist, &sum);
    if (sum.count > 0 && g_log != NULL) {
      LOG_I(BAP,
            "BAP entity processing latency summary: count=%llu p50=%.1f us p99=%.1f us max=%.1f us\n",
            (unsigned long long)sum.count,
            sum.p50_us,
            sum.p99_us,
            (double)sum.max_ns / 1000.0);
    }
    pthread_mutex_destroy(&ent->ctrl_lock);
    ent->lock_initialized = false;
  }
}

int nr_bap_entity_set_callbacks(nr_bap_entity_t *ent, const nr_bap_entity_callbacks_t *cbs)
{
  if (ent == NULL || cbs == NULL || !ent->lock_initialized) {
    return -EINVAL;
  }
  pthread_mutex_lock(&ent->ctrl_lock);
  uint32_t next_idx = 0;
  nr_bap_tables_snapshot_t *next = bap_snap_prepare_next_locked(ent, &next_idx);
  next->cbs = *cbs;
  bap_snap_commit_locked(ent, next_idx);
  pthread_mutex_unlock(&ent->ctrl_lock);
  return 0;
}

int nr_bap_entity_get_callbacks(nr_bap_entity_t *ent, nr_bap_entity_callbacks_t *out_cbs)
{
  if (ent == NULL || out_cbs == NULL) {
    return -EINVAL;
  }
  uint32_t snap_idx = 0;
  const nr_bap_tables_snapshot_t *snap = bap_snap_acquire(ent, &snap_idx);
  *out_cbs = snap->cbs;
  bap_snap_release(ent, snap_idx);
  return 0;
}

int nr_bap_entity_get_cfg(nr_bap_entity_t *ent, nr_bap_entity_config_t *out_cfg)
{
  if (ent == NULL || out_cfg == NULL) {
    return -EINVAL;
  }
  uint32_t snap_idx = 0;
  const nr_bap_tables_snapshot_t *snap = bap_snap_acquire(ent, &snap_idx);
  *out_cfg = snap->cfg;
  bap_snap_release(ent, snap_idx);
  return 0;
}

int nr_bap_entity_get_default_ul(nr_bap_entity_t *ent,
                                 bool *out_has_default_ul,
                                 nr_bap_routing_id_t *out_routing_id,
                                 uint16_t *out_next_hop,
                                 uint16_t *out_bh_rlc_ch)
{
  if (ent == NULL) {
    return -EINVAL;
  }
  uint32_t snap_idx = 0;
  const nr_bap_tables_snapshot_t *snap = bap_snap_acquire(ent, &snap_idx);
  if (out_has_default_ul != NULL) {
    *out_has_default_ul = snap->cfg.has_default_ul;
  }
  if (out_routing_id != NULL) {
    *out_routing_id = snap->cfg.default_ul_routing_id;
  }
  if (out_next_hop != NULL) {
    *out_next_hop = snap->cfg.default_ul_next_hop;
  }
  if (out_bh_rlc_ch != NULL) {
    *out_bh_rlc_ch = snap->cfg.default_ul_bh_rlc_ch;
  }
  bap_snap_release(ent, snap_idx);
  return 0;
}

int nr_bap_entity_get_peer_counts(nr_bap_entity_t *ent, size_t *out_child_peers, size_t *out_downstream_peers)
{
  if (ent == NULL) {
    return -EINVAL;
  }
  uint32_t snap_idx = 0;
  const nr_bap_tables_snapshot_t *snap = bap_snap_acquire(ent, &snap_idx);
  if (out_child_peers != NULL) {
    *out_child_peers = snap->num_child_peers;
  }
  if (out_downstream_peers != NULL) {
    *out_downstream_peers = snap->num_downstream_peers;
  }
  bap_snap_release(ent, snap_idx);
  return 0;
}

int nr_bap_entity_configure_default_ul(nr_bap_entity_t *ent,
                                       const nr_bap_entity_config_t *cfg,
                                       const nr_bap_entity_callbacks_t *opt_cbs,
                                       bool replace_old_ul_route,
                                       bool update_transit_default_ch)
{
  if (ent == NULL || cfg == NULL || !ent->lock_initialized || !nr_bap_is_valid_address(cfg->local_bap_address)) {
    return -EINVAL;
  }
  pthread_mutex_lock(&ent->ctrl_lock);
  uint32_t next_idx = 0;
  nr_bap_tables_snapshot_t *next = bap_snap_prepare_next_locked(ent, &next_idx);
  const nr_bap_routing_id_t old_ul_id = next->cfg.default_ul_routing_id;
  const bool old_has_ul = next->cfg.has_default_ul;

  if (replace_old_ul_route && old_has_ul) {
    (void)nr_bap_routing_remove(&next->routing, &old_ul_id);
  }
  next->cfg = *cfg;
  if (opt_cbs != NULL) {
    next->cbs = *opt_cbs;
  }
  nr_bap_routing_set_local_addr(&next->routing, cfg->local_bap_address);
  if (cfg->has_default_ul) {
    remove_downstream_peer_snap(next, cfg->default_ul_next_hop);
    (void)nr_bap_routing_add_or_update(&next->routing, &cfg->default_ul_routing_id, cfg->default_ul_next_hop);
    (void)nr_bap_routing_set_link_state(&next->routing, cfg->default_ul_next_hop, true);
    if (nr_bap_is_valid_address(cfg->default_ul_next_hop)) {
      atomic_store_explicit(&ent->link_up[cfg->default_ul_next_hop], true, memory_order_release);
    }
    nr_bap_traffic_map_set_default_ul(
        &next->traffic_map, &cfg->default_ul_routing_id, cfg->default_ul_next_hop, cfg->default_ul_bh_rlc_ch);
  }
  if (update_transit_default_ch && cfg->default_ul_bh_rlc_ch != 0u) {
    nr_bap_transit_map_set_default_ul(&next->transit_map, cfg->default_ul_bh_rlc_ch);
  }
  bap_snap_commit_locked(ent, next_idx);
  pthread_mutex_unlock(&ent->ctrl_lock);
  return 0;
}

int nr_bap_entity_configure_secondary_ul(nr_bap_entity_t *ent,
                                         const nr_bap_routing_id_t *routing_id,
                                         uint16_t next_hop,
                                         uint16_t bh_rlc_ch)
{
  if (ent == NULL || !ent->lock_initialized || !nr_bap_is_valid_address(next_hop)) {
    return -EINVAL;
  }
  pthread_mutex_lock(&ent->ctrl_lock);
  uint32_t next_idx = 0;
  nr_bap_tables_snapshot_t *next = bap_snap_prepare_next_locked(ent, &next_idx);
  next->has_secondary_ul = true;
  if (routing_id && nr_bap_is_valid_routing_id(routing_id)) {
    next->secondary_ul_routing_id = *routing_id;
  } else {
    next->secondary_ul_routing_id.bap_address = next_hop;
    next->secondary_ul_routing_id.path_id = 1u;
  }
  next->secondary_ul_next_hop = next_hop;
  next->secondary_ul_bh_rlc_ch = bh_rlc_ch;
  remove_downstream_peer_snap(next, next_hop);
  if (nr_bap_is_valid_routing_id(&next->secondary_ul_routing_id)) {
    (void)nr_bap_routing_add_or_update(&next->routing, &next->secondary_ul_routing_id, next_hop);
  }
  atomic_store_explicit(&ent->link_up[next_hop], true, memory_order_release);
  (void)nr_bap_routing_set_link_state(&next->routing, next_hop, true);
  bap_snap_commit_locked(ent, next_idx);
  pthread_mutex_unlock(&ent->ctrl_lock);
  return 0;
}

void nr_bap_entity_clear_secondary_ul(nr_bap_entity_t *ent)
{
  if (ent == NULL || !ent->lock_initialized) {
    return;
  }
  pthread_mutex_lock(&ent->ctrl_lock);
  uint32_t next_idx = 0;
  nr_bap_tables_snapshot_t *next = bap_snap_prepare_next_locked(ent, &next_idx);
  next->has_secondary_ul = false;
  memset(&next->secondary_ul_routing_id, 0, sizeof(next->secondary_ul_routing_id));
  next->secondary_ul_next_hop = 0;
  next->secondary_ul_bh_rlc_ch = 0;
  bap_snap_commit_locked(ent, next_idx);
  pthread_mutex_unlock(&ent->ctrl_lock);
}

int nr_bap_entity_add_route(nr_bap_entity_t *ent, const nr_bap_routing_id_t *id, uint16_t next_hop)
{
  if (ent == NULL) {
    return -EINVAL;
  }
  pthread_mutex_lock(&ent->ctrl_lock);
  uint32_t next_idx = 0;
  nr_bap_tables_snapshot_t *next = bap_snap_prepare_next_locked(ent, &next_idx);
  const int rc = nr_bap_routing_add_or_update(&next->routing, id, next_hop);
  if (rc == 0) {
    remove_downstream_peer_snap(next, next_hop);
    bap_snap_commit_locked(ent, next_idx);
  }
  pthread_mutex_unlock(&ent->ctrl_lock);
  return rc;
}

int nr_bap_entity_add_downstream_route(nr_bap_entity_t *ent, const nr_bap_routing_id_t *id, uint16_t next_hop)
{
  if (ent == NULL) {
    return -EINVAL;
  }
  pthread_mutex_lock(&ent->ctrl_lock);
  uint32_t next_idx = 0;
  nr_bap_tables_snapshot_t *next = bap_snap_prepare_next_locked(ent, &next_idx);
  const int rc = nr_bap_routing_add_or_update(&next->routing, id, next_hop);
  if (rc == 0) {
    const bool is_parent_ul = (next->cfg.has_default_ul && next_hop == next->cfg.default_ul_next_hop)
                              || (next->has_secondary_ul && next_hop == next->secondary_ul_next_hop);
    if (!is_parent_ul) {
      add_downstream_peer_snap(next, next_hop);
    }
    bap_snap_commit_locked(ent, next_idx);
  }
  pthread_mutex_unlock(&ent->ctrl_lock);
  return rc;
}

int nr_bap_entity_remove_route(nr_bap_entity_t *ent, const nr_bap_routing_id_t *id)
{
  if (ent == NULL) {
    return -EINVAL;
  }
  pthread_mutex_lock(&ent->ctrl_lock);
  uint32_t next_idx = 0;
  nr_bap_tables_snapshot_t *next = bap_snap_prepare_next_locked(ent, &next_idx);
  const int rc = nr_bap_routing_remove(&next->routing, id);
  if (rc == 0) {
    prune_downstream_peers_snap(next);
    bap_snap_commit_locked(ent, next_idx);
  }
  pthread_mutex_unlock(&ent->ctrl_lock);
  return rc;
}

bool nr_bap_entity_has_route_for_id(nr_bap_entity_t *ent, const nr_bap_routing_id_t *id)
{
  if (ent == NULL || id == NULL) {
    return false;
  }
  uint32_t snap_idx = 0;
  const nr_bap_tables_snapshot_t *snap = bap_snap_acquire(ent, &snap_idx);
  const bool found = nr_bap_routing_has_route_for_id(&snap->routing, id);
  bap_snap_release(ent, snap_idx);
  return found;
}

int nr_bap_entity_set_link_state(nr_bap_entity_t *ent, uint16_t peer_bap_addr, bool is_up)
{
  if (ent == NULL || !nr_bap_is_valid_address(peer_bap_addr)) {
    return -EINVAL;
  }
  pthread_mutex_lock(&ent->ctrl_lock);
  atomic_store_explicit(&ent->link_up[peer_bap_addr], is_up, memory_order_release);
  uint32_t next_idx = 0;
  nr_bap_tables_snapshot_t *next = bap_snap_prepare_next_locked(ent, &next_idx);
  const int rc = nr_bap_routing_set_link_state(&next->routing, peer_bap_addr, is_up);
  if (rc == 0) {
    bap_snap_commit_locked(ent, next_idx);
  }
  pthread_mutex_unlock(&ent->ctrl_lock);
  return rc;
}

bool nr_bap_entity_is_link_up(nr_bap_entity_t *ent, uint16_t peer_bap_addr)
{
  if (ent == NULL || !nr_bap_is_valid_address(peer_bap_addr)) {
    return false;
  }
  return atomic_load_explicit(&ent->link_up[peer_bap_addr], memory_order_acquire);
}

int nr_bap_entity_add_rewrite(nr_bap_entity_t *ent, const nr_bap_rewrite_entry_t *entry)
{
  if (ent == NULL) {
    return -EINVAL;
  }
  pthread_mutex_lock(&ent->ctrl_lock);
  uint32_t next_idx = 0;
  nr_bap_tables_snapshot_t *next = bap_snap_prepare_next_locked(ent, &next_idx);
  const int rc = nr_bap_routing_add_or_update_rewrite(&next->routing, entry);
  if (rc == 0) {
    bap_snap_commit_locked(ent, next_idx);
  }
  pthread_mutex_unlock(&ent->ctrl_lock);
  return rc;
}

int nr_bap_entity_remove_rewrite(nr_bap_entity_t *ent, const nr_bap_routing_id_t *ingress_id)
{
  if (ent == NULL) {
    return -EINVAL;
  }
  pthread_mutex_lock(&ent->ctrl_lock);
  uint32_t next_idx = 0;
  nr_bap_tables_snapshot_t *next = bap_snap_prepare_next_locked(ent, &next_idx);
  const int rc = nr_bap_routing_remove_rewrite(&next->routing, ingress_id);
  if (rc == 0) {
    bap_snap_commit_locked(ent, next_idx);
  }
  pthread_mutex_unlock(&ent->ctrl_lock);
  return rc;
}

int nr_bap_entity_add_traffic_map_ip(nr_bap_entity_t *ent, const nr_bap_traffic_map_entry_t *entry)
{
  if (ent == NULL) {
    return -EINVAL;
  }
  pthread_mutex_lock(&ent->ctrl_lock);
  uint32_t next_idx = 0;
  nr_bap_tables_snapshot_t *next = bap_snap_prepare_next_locked(ent, &next_idx);
  const int rc = nr_bap_traffic_map_add_ip(&next->traffic_map, entry);
  if (rc == 0) {
    bap_snap_commit_locked(ent, next_idx);
  }
  pthread_mutex_unlock(&ent->ctrl_lock);
  return rc;
}

int nr_bap_entity_remove_traffic_map_by_next_hop(nr_bap_entity_t *ent, uint16_t next_hop)
{
  if (ent == NULL || !ent->lock_initialized) {
    return -EINVAL;
  }
  pthread_mutex_lock(&ent->ctrl_lock);
  uint32_t next_idx = 0;
  nr_bap_tables_snapshot_t *next = bap_snap_prepare_next_locked(ent, &next_idx);
  const size_t removed = nr_bap_traffic_map_remove_by_next_hop(&next->traffic_map, next_hop);
  if (removed > 0u) {
    bap_snap_commit_locked(ent, next_idx);
  }
  pthread_mutex_unlock(&ent->ctrl_lock);
  return 0;
}

int nr_bap_entity_set_non_up_map(nr_bap_entity_t *ent,
                                 nr_bap_non_up_traffic_type_t type,
                                 const nr_bap_map_target_t *target)
{
  if (ent == NULL) {
    return -EINVAL;
  }
  pthread_mutex_lock(&ent->ctrl_lock);
  uint32_t next_idx = 0;
  nr_bap_tables_snapshot_t *next = bap_snap_prepare_next_locked(ent, &next_idx);
  const int rc = nr_bap_traffic_map_set_non_up(&next->traffic_map, type, target);
  if (rc == 0) {
    bap_snap_commit_locked(ent, next_idx);
  }
  pthread_mutex_unlock(&ent->ctrl_lock);
  return rc;
}

int nr_bap_entity_add_transit_map(nr_bap_entity_t *ent, const nr_bap_transit_map_entry_t *entry)
{
  if (ent == NULL) {
    return -EINVAL;
  }
  pthread_mutex_lock(&ent->ctrl_lock);
  uint32_t next_idx = 0;
  nr_bap_tables_snapshot_t *next = bap_snap_prepare_next_locked(ent, &next_idx);
  const int rc = nr_bap_transit_map_add_or_update(&next->transit_map, entry);
  if (rc == 0) {
    bap_snap_commit_locked(ent, next_idx);
  }
  pthread_mutex_unlock(&ent->ctrl_lock);
  return rc;
}

int nr_bap_entity_add_child_peer(nr_bap_entity_t *ent, uint16_t child_bap_addr)
{
  if (ent == NULL || !nr_bap_is_valid_address(child_bap_addr)) {
    return -EINVAL;
  }
  pthread_mutex_lock(&ent->ctrl_lock);
  uint32_t next_idx = 0;
  nr_bap_tables_snapshot_t *next = bap_snap_prepare_next_locked(ent, &next_idx);
  for (size_t i = 0; i < next->num_child_peers; ++i) {
    if (next->child_peers[i] == child_bap_addr) {
      pthread_mutex_unlock(&ent->ctrl_lock);
      return 0;
    }
  }
  if (next->num_child_peers >= NR_BAP_MAX_CHILD_PEERS) {
    pthread_mutex_unlock(&ent->ctrl_lock);
    return -ENOSPC;
  }
  next->child_peers[next->num_child_peers++] = child_bap_addr;
  bap_snap_commit_locked(ent, next_idx);
  pthread_mutex_unlock(&ent->ctrl_lock);
  return 0;
}

int nr_bap_entity_set_local_bh_rlc_avail_buf_kb(nr_bap_entity_t *ent, uint16_t ch_id, uint32_t avail_kb)
{
  if (ent == NULL || avail_kb > NR_BAP_MAX_AVAIL_BUF_KB) {
    return -EINVAL;
  }
  for (size_t i = 0; i < NR_BAP_MAX_FC_ENTRIES; ++i) {
    const uint32_t st = atomic_load_explicit(&ent->local_ch_buf[i].key_state, memory_order_acquire);
    if (st == 0u) {
      break;
    }
    if (st == 2u && ent->local_ch_buf[i].ch_id == ch_id) {
      atomic_store_explicit(&ent->local_ch_buf[i].avail_kb, avail_kb, memory_order_release);
      return 0;
    }
  }
  pthread_mutex_lock(&ent->ctrl_lock);
  for (size_t i = 0; i < NR_BAP_MAX_FC_ENTRIES; ++i) {
    const uint32_t st = atomic_load_explicit(&ent->local_ch_buf[i].key_state, memory_order_relaxed);
    if (st == 2u && ent->local_ch_buf[i].ch_id == ch_id) {
      atomic_store_explicit(&ent->local_ch_buf[i].avail_kb, avail_kb, memory_order_release);
      pthread_mutex_unlock(&ent->ctrl_lock);
      return 0;
    }
  }
  for (size_t i = 0; i < NR_BAP_MAX_FC_ENTRIES; ++i) {
    if (atomic_load_explicit(&ent->local_ch_buf[i].key_state, memory_order_relaxed) == 0u) {
      atomic_store_explicit(&ent->local_ch_buf[i].key_state, 1u, memory_order_relaxed);
      ent->local_ch_buf[i].ch_id = ch_id;
      atomic_store_explicit(&ent->local_ch_buf[i].avail_kb, avail_kb, memory_order_relaxed);
      atomic_store_explicit(&ent->local_ch_buf[i].valid, true, memory_order_relaxed);
      atomic_store_explicit(&ent->local_ch_buf[i].key_state, 2u, memory_order_release);
      if ((i + 1u) > atomic_load_explicit(&ent->num_local_ch_buf, memory_order_relaxed)) {
        atomic_store_explicit(&ent->num_local_ch_buf, i + 1u, memory_order_release);
      }
      pthread_mutex_unlock(&ent->ctrl_lock);
      return 0;
    }
  }
  pthread_mutex_unlock(&ent->ctrl_lock);
  return -ENOSPC;
}

int nr_bap_entity_set_local_route_avail_buf_kb(nr_bap_entity_t *ent,
                                               const nr_bap_routing_id_t *routing_id,
                                               uint32_t avail_kb)
{
  if (ent == NULL || !nr_bap_is_valid_routing_id(routing_id) || avail_kb > NR_BAP_MAX_AVAIL_BUF_KB) {
    return -EINVAL;
  }
  for (size_t i = 0; i < NR_BAP_MAX_FC_ENTRIES; ++i) {
    const uint32_t st = atomic_load_explicit(&ent->local_route_buf[i].key_state, memory_order_acquire);
    if (st == 0u) {
      break;
    }
    if (st == 2u && nr_bap_routing_id_eq(&ent->local_route_buf[i].routing_id, routing_id)) {
      atomic_store_explicit(&ent->local_route_buf[i].avail_kb, avail_kb, memory_order_release);
      return 0;
    }
  }
  pthread_mutex_lock(&ent->ctrl_lock);
  for (size_t i = 0; i < NR_BAP_MAX_FC_ENTRIES; ++i) {
    const uint32_t st = atomic_load_explicit(&ent->local_route_buf[i].key_state, memory_order_relaxed);
    if (st == 2u && nr_bap_routing_id_eq(&ent->local_route_buf[i].routing_id, routing_id)) {
      atomic_store_explicit(&ent->local_route_buf[i].avail_kb, avail_kb, memory_order_release);
      pthread_mutex_unlock(&ent->ctrl_lock);
      return 0;
    }
  }
  for (size_t i = 0; i < NR_BAP_MAX_FC_ENTRIES; ++i) {
    if (atomic_load_explicit(&ent->local_route_buf[i].key_state, memory_order_relaxed) == 0u) {
      atomic_store_explicit(&ent->local_route_buf[i].key_state, 1u, memory_order_relaxed);
      ent->local_route_buf[i].routing_id = *routing_id;
      atomic_store_explicit(&ent->local_route_buf[i].avail_kb, avail_kb, memory_order_relaxed);
      atomic_store_explicit(&ent->local_route_buf[i].key_state, 2u, memory_order_release);
      pthread_mutex_unlock(&ent->ctrl_lock);
      return 0;
    }
  }
  pthread_mutex_unlock(&ent->ctrl_lock);
  return -ENOSPC;
}

bool nr_bap_entity_is_tx_throttled(nr_bap_entity_t *ent,
                                   uint16_t next_hop,
                                   uint16_t egress_ch,
                                   const nr_bap_routing_id_t *routing_id)
{
  if (ent == NULL || routing_id == NULL) {
    return false;
  }
  return is_tx_throttled_atomic(ent, next_hop, egress_ch, routing_id);
}

static int dispatch_tx_target_lockfree(nr_bap_entity_t *ent,
                                     const nr_bap_tables_snapshot_t *snap,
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
  nr_bap_routing_resolve_tx(&snap->routing, &target->routing_id, &act);

  nr_bap_routing_id_t eff_id = target->routing_id;
  uint16_t eff_next_hop = target->next_hop;
  uint16_t eff_egress_ch = target->egress_ch;

  if (act.kind == NR_BAP_ROUTE_FORWARD && bap_is_link_up_atomic(ent, act.next_hop)) {
    eff_id = act.effective_routing_id;
    eff_next_hop = act.next_hop;
    if (act.rerouted) {
      uint16_t alt_ch = eff_egress_ch;
      if (nr_bap_transit_map_lookup(&snap->transit_map,
                                    false,
                                    NR_BAP_INVALID_ADDRESS,
                                    false,
                                    0,
                                    eff_next_hop,
                                    &alt_ch)
          == 0) {
        eff_egress_ch = alt_ch;
      }
      atomic_fetch_add_explicit(&ent->stats.rerouted_pdus, 1ULL, memory_order_relaxed);
    }
  } else if (!nr_bap_routing_has_route_for_id(&snap->routing, &target->routing_id)
             && nr_bap_is_valid_address(target->next_hop)
             && bap_is_link_up_atomic(ent, target->next_hop)
             && nr_bap_routing_is_link_up(&snap->routing, target->next_hop)) {
    /* Direct traffic-map send when routing table had no explicit entry and link is UP. */
  } else if (snap->cfg.role == NR_BAP_ROLE_IAB_MT) {
    /* Cross-CG / cross-donor NR-DC fast failover: primary route & same-dst paths are DOWN,
     * fail over atomically to the surviving UP parent path (SCG <-> MCG) and rewrite BAP header. */
    bool found_alt_parent = false;
    if (snap->has_secondary_ul && nr_bap_is_valid_address(snap->secondary_ul_next_hop)
        && snap->secondary_ul_next_hop != target->next_hop
        && !is_child_peer_snap(snap, snap->secondary_ul_next_hop)
        && !is_downstream_peer_snap(snap, snap->secondary_ul_next_hop)
        && bap_is_link_up_atomic(ent, snap->secondary_ul_next_hop)
        && nr_bap_routing_is_link_up(&snap->routing, snap->secondary_ul_next_hop)) {
      eff_id = snap->secondary_ul_routing_id;
      eff_next_hop = snap->secondary_ul_next_hop;
      if (snap->secondary_ul_bh_rlc_ch != 0u) {
        eff_egress_ch = snap->secondary_ul_bh_rlc_ch;
      }
      found_alt_parent = true;
    } else if (snap->cfg.has_default_ul && nr_bap_is_valid_address(snap->cfg.default_ul_next_hop)
               && snap->cfg.default_ul_next_hop != target->next_hop
               && !is_child_peer_snap(snap, snap->cfg.default_ul_next_hop)
               && !is_downstream_peer_snap(snap, snap->cfg.default_ul_next_hop)
               && bap_is_link_up_atomic(ent, snap->cfg.default_ul_next_hop)
               && nr_bap_routing_is_link_up(&snap->routing, snap->cfg.default_ul_next_hop)) {
      eff_id = snap->cfg.default_ul_routing_id;
      eff_next_hop = snap->cfg.default_ul_next_hop;
      if (snap->cfg.default_ul_bh_rlc_ch != 0u) {
        eff_egress_ch = snap->cfg.default_ul_bh_rlc_ch;
      }
      found_alt_parent = true;
    } else {
      for (size_t i = 0; i < snap->traffic_map.num_ip_entries; ++i) {
        const nr_bap_traffic_map_entry_t *e = &snap->traffic_map.ip_entries[i];
        if (!e->valid) {
          continue;
        }
        uint16_t nh = e->next_hop;
        nr_bap_routing_id_t cand_id = e->routing_id;
        nr_bap_route_action_t cand_act;
        nr_bap_routing_resolve_tx(&snap->routing, &e->routing_id, &cand_act);
        if (cand_act.kind == NR_BAP_ROUTE_FORWARD && nr_bap_is_valid_address(cand_act.next_hop)) {
          nh = cand_act.next_hop;
          cand_id = cand_act.effective_routing_id;
        }
        if (nr_bap_is_valid_address(nh) && nh != target->next_hop
            && !is_child_peer_snap(snap, nh) && !is_downstream_peer_snap(snap, nh)
            && bap_is_link_up_atomic(ent, nh) && nr_bap_routing_is_link_up(&snap->routing, nh)) {
          eff_id = cand_id;
          eff_next_hop = nh;
          if (e->egress_ch != 0u) {
            eff_egress_ch = e->egress_ch;
          }
          found_alt_parent = true;
          break;
        }
      }
    }
    if (!found_alt_parent) {
      atomic_fetch_add_explicit(&ent->stats.dropped_no_route, 1ULL, memory_order_relaxed);
      return -EHOSTUNREACH;
    }
    atomic_fetch_add_explicit(&ent->stats.rerouted_pdus, 1ULL, memory_order_relaxed);
  } else {
    atomic_fetch_add_explicit(&ent->stats.dropped_no_route, 1ULL, memory_order_relaxed);
    return -EHOSTUNREACH;
  }

  if (is_tx_throttled_atomic(ent, eff_next_hop, eff_egress_ch, &eff_id)) {
    atomic_fetch_add_explicit(&ent->stats.fc_throttled_pdus, 1ULL, memory_order_relaxed);
    return -EAGAIN;
  }

  const nr_bap_data_hdr_t hdr = {.routing_id = eff_id};
  if (nr_bap_encode_data_hdr(pdu_buf, &hdr) != 0) {
    return -EINVAL;
  }
  memcpy(pdu_buf + NR_BAP_DATA_HDR_LEN, sdu, sdu_len);
  const size_t total_len = NR_BAP_DATA_HDR_LEN + sdu_len;

  consume_tx_credit_atomic(ent, eff_next_hop, eff_egress_ch, &eff_id, total_len);
  atomic_fetch_add_explicit(&ent->stats.tx_data_pdus, 1ULL, memory_order_relaxed);

  *out_pdu_len = total_len;
  *out_next_hop = eff_next_hop;
  *out_egress_ch = eff_egress_ch;
  *out_cb = snap->cbs.tx_rlc_cb;
  *out_ctx = snap->cbs.ctx;
  return 0;
}

int nr_bap_entity_handle_tx_sdu(nr_bap_entity_t *ent, const uint8_t *sdu, size_t sdu_len)
{
  if (ent == NULL || sdu == NULL || sdu_len == 0 || (NR_BAP_DATA_HDR_LEN + sdu_len) > NR_BAP_MAX_PDU_BUF) {
    return -EINVAL;
  }

  const uint64_t t0_ns = nr_bap_mono_ns();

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

  uint32_t snap_idx = 0;
  const nr_bap_tables_snapshot_t *snap = bap_snap_acquire(ent, &snap_idx);
  nr_bap_map_target_t target;
  if (nr_bap_traffic_map_lookup_ip(&snap->traffic_map, &ip_info, &target) != 0) {
    bap_snap_release(ent, snap_idx);
    atomic_fetch_add_explicit(&ent->stats.dropped_no_mapping, 1ULL, memory_order_relaxed);
    nr_bap_latency_hist_record(&ent->latency_hist, nr_bap_mono_ns() - t0_ns);
    return -ENOENT;
  }
  const int rc =
      dispatch_tx_target_lockfree(ent, snap, &target, sdu, sdu_len, pdu_buf, &pdu_len, &next_hop, &egress_ch, &tx_cb, &cb_ctx);
  bap_snap_release(ent, snap_idx);

  nr_bap_latency_hist_record(&ent->latency_hist, nr_bap_mono_ns() - t0_ns);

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

  const uint64_t t0_ns = nr_bap_mono_ns();

  uint8_t pdu_buf[NR_BAP_MAX_PDU_BUF];
  size_t pdu_len = 0;
  uint16_t next_hop = 0;
  uint16_t egress_ch = 0;
  int (*tx_cb)(void *, uint16_t, uint16_t, const uint8_t *, size_t) = NULL;
  void *cb_ctx = NULL;

  uint32_t snap_idx = 0;
  const nr_bap_tables_snapshot_t *snap = bap_snap_acquire(ent, &snap_idx);
  nr_bap_map_target_t target;
  if (nr_bap_traffic_map_lookup_non_up(&snap->traffic_map, type, &target) != 0) {
    bap_snap_release(ent, snap_idx);
    atomic_fetch_add_explicit(&ent->stats.dropped_no_mapping, 1ULL, memory_order_relaxed);
    nr_bap_latency_hist_record(&ent->latency_hist, nr_bap_mono_ns() - t0_ns);
    return -ENOENT;
  }
  const int rc =
      dispatch_tx_target_lockfree(ent, snap, &target, sdu, sdu_len, pdu_buf, &pdu_len, &next_hop, &egress_ch, &tx_cb, &cb_ctx);
  bap_snap_release(ent, snap_idx);

  nr_bap_latency_hist_record(&ent->latency_hist, nr_bap_mono_ns() - t0_ns);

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

  const uint64_t t0_ns = nr_bap_mono_ns();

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

    atomic_fetch_add_explicit(&ent->stats.rx_data_pdus, 1ULL, memory_order_relaxed);

    uint32_t snap_idx = 0;
    const nr_bap_tables_snapshot_t *snap = bap_snap_acquire(ent, &snap_idx);
    nr_bap_routing_resolve_rx(&snap->routing, &hdr.routing_id, nr_bap_is_valid_address(prior_hop), prior_hop, &act);

    if (act.kind == NR_BAP_ROUTE_LOCAL_DELIVERY) {
      if (act.rel17_rewritten) {
        atomic_fetch_add_explicit(&ent->stats.rewritten_pdus, 1ULL, memory_order_relaxed);
      }
      atomic_fetch_add_explicit(&ent->stats.rx_local_sdus, 1ULL, memory_order_relaxed);
      rx_cb = snap->cbs.rx_tun_cb;
      cb_ctx = snap->cbs.ctx;
      bap_snap_release(ent, snap_idx);

      nr_bap_latency_hist_record(&ent->latency_hist, nr_bap_mono_ns() - t0_ns);

      if (rx_cb != NULL) {
        rx_cb(cb_ctx, pdu + NR_BAP_DATA_HDR_LEN, pdu_len - NR_BAP_DATA_HDR_LEN);
      }
      return 0;
    }

    if (act.kind == NR_BAP_ROUTE_DROP_NO_ROUTE || !bap_is_link_up_atomic(ent, act.next_hop)) {
      bap_snap_release(ent, snap_idx);
      atomic_fetch_add_explicit(&ent->stats.dropped_no_route, 1ULL, memory_order_relaxed);
      nr_bap_latency_hist_record(&ent->latency_hist, nr_bap_mono_ns() - t0_ns);
      return -EHOSTUNREACH;
    }

    if (snap->cbs.tx_du_transit_cb != NULL
        && (is_child_peer_snap(snap, act.next_hop)
            || (snap->cfg.has_default_ul && act.next_hop != snap->cfg.default_ul_next_hop
                && (!nr_bap_is_valid_address(prior_hop) || prior_hop != snap->cfg.local_bap_address)
                && !has_explicit_transit_mapping_snap(&snap->transit_map,
                                                      nr_bap_is_valid_address(prior_hop),
                                                      prior_hop,
                                                      ingress_ch,
                                                      act.next_hop)))) {
      if (act.header_rewritten && act.rerouted) {
        if (pdu_len > NR_BAP_MAX_PDU_BUF) {
          bap_snap_release(ent, snap_idx);
          return -EMSGSIZE;
        }
        memcpy(fwd_buf, pdu, pdu_len);
        if (nr_bap_rewrite_data_hdr(fwd_buf, pdu_len, &act.effective_routing_id) != 0) {
          bap_snap_release(ent, snap_idx);
          return -EINVAL;
        }
        fwd_ptr = fwd_buf;
      }
      if (act.rerouted) {
        atomic_fetch_add_explicit(&ent->stats.rerouted_pdus, 1ULL, memory_order_relaxed);
      }
      int (*transit_cb)(void *, uint16_t, uint16_t, uint16_t, uint16_t, const uint8_t *, size_t) =
          snap->cbs.tx_du_transit_cb;
      atomic_fetch_add_explicit(&ent->stats.forwarded_pdus, 1ULL, memory_order_relaxed);
      cb_ctx = snap->cbs.ctx;
      bap_snap_release(ent, snap_idx);

      nr_bap_latency_hist_record(&ent->latency_hist, nr_bap_mono_ns() - t0_ns);
      return transit_cb(cb_ctx, prior_hop, ingress_ch, act.next_hop, 0, fwd_ptr, pdu_len);
    }

    if (nr_bap_transit_map_lookup(&snap->transit_map,
                                  nr_bap_is_valid_address(prior_hop),
                                  prior_hop,
                                  true,
                                  ingress_ch,
                                  act.next_hop,
                                  &egress_ch)
        != 0) {
      bap_snap_release(ent, snap_idx);
      atomic_fetch_add_explicit(&ent->stats.dropped_no_mapping, 1ULL, memory_order_relaxed);
      nr_bap_latency_hist_record(&ent->latency_hist, nr_bap_mono_ns() - t0_ns);
      return -ENOENT;
    }

    if (is_tx_throttled_atomic(ent, act.next_hop, egress_ch, &act.effective_routing_id)) {
      bap_snap_release(ent, snap_idx);
      atomic_fetch_add_explicit(&ent->stats.fc_throttled_pdus, 1ULL, memory_order_relaxed);
      nr_bap_latency_hist_record(&ent->latency_hist, nr_bap_mono_ns() - t0_ns);
      return -EAGAIN;
    }

    if (act.header_rewritten) {
      if (pdu_len > NR_BAP_MAX_PDU_BUF) {
        bap_snap_release(ent, snap_idx);
        return -EMSGSIZE;
      }
      memcpy(fwd_buf, pdu, pdu_len);
      if (nr_bap_rewrite_data_hdr(fwd_buf, pdu_len, &act.effective_routing_id) != 0) {
        bap_snap_release(ent, snap_idx);
        return -EINVAL;
      }
      fwd_ptr = fwd_buf;
    }
    if (act.rel17_rewritten) {
      atomic_fetch_add_explicit(&ent->stats.rewritten_pdus, 1ULL, memory_order_relaxed);
    }
    if (act.rerouted) {
      atomic_fetch_add_explicit(&ent->stats.rerouted_pdus, 1ULL, memory_order_relaxed);
    }

    consume_tx_credit_atomic(ent, act.next_hop, egress_ch, &act.effective_routing_id, pdu_len);
    atomic_fetch_add_explicit(&ent->stats.forwarded_pdus, 1ULL, memory_order_relaxed);
    tx_cb = snap->cbs.tx_rlc_cb;
    cb_ctx = snap->cbs.ctx;
    bap_snap_release(ent, snap_idx);

    nr_bap_latency_hist_record(&ent->latency_hist, nr_bap_mono_ns() - t0_ns);

    if (tx_cb != NULL) {
      return tx_cb(cb_ctx, act.next_hop, egress_ch, fwd_ptr, pdu_len);
    }
    return 0;
  }

  /* Control PDU */
  nr_bap_ctrl_pdu_t ctrl;
  const int crc = nr_bap_decode_ctrl_pdu(pdu, pdu_len, &ctrl);
  if (crc == 1) {
    atomic_fetch_add_explicit(&ent->stats.rx_reserved_ctrl_pdus, 1ULL, memory_order_relaxed);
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

  atomic_fetch_add_explicit(&ent->stats.rx_ctrl_pdus, 1ULL, memory_order_relaxed);

  uint32_t snap_idx = 0;
  const nr_bap_tables_snapshot_t *snap = bap_snap_acquire(ent, &snap_idx);
  if (snap->cbs.ctrl_cbs != NULL) {
    ctrl_cbs = *snap->cbs.ctrl_cbs;
  }
  tx_cb = snap->cbs.tx_rlc_cb;
  cb_ctx = snap->cbs.ctx;
  ctrl_ch = (snap->cfg.bap_ctrl_pdu_ch != 0u) ? snap->cfg.bap_ctrl_pdu_ch : snap->cfg.default_ul_bh_rlc_ch;

  const bool pre_proc32_fallback =
      (snap->cfg.role == NR_BAP_ROLE_IAB_MT && snap->cfg.has_default_ul
       && nr_bap_is_valid_address(snap->cfg.default_ul_next_hop)
       && nr_bap_is_valid_address(prior_hop) && prior_hop != snap->cfg.default_ul_next_hop
       && !is_child_peer_snap(snap, prior_hop)
       && (snap->cfg.default_ul_bh_rlc_ch == 0u || ingress_ch == snap->cfg.default_ul_bh_rlc_ch)
       && !has_route_with_next_hop_snap(&snap->routing, prior_hop)
       && !has_alternate_up_parent_path_snap(ent, snap, snap->cfg.default_ul_next_hop));
  const uint16_t ctrl_peer = pre_proc32_fallback ? snap->cfg.default_ul_next_hop : prior_hop;

  if (ctrl.type == NR_BAP_CTRL_FC_PER_BH_RLC_CH || ctrl.type == NR_BAP_CTRL_FC_PER_ROUTING_ID) {
    bap_snap_release(ent, snap_idx);
    if (!nr_bap_is_valid_address(ctrl_peer)) {
      return 0;
    }
    if (ctrl.type == NR_BAP_CTRL_FC_PER_BH_RLC_CH) {
      for (size_t i = 0; i < ctrl.num_entries; ++i) {
        set_peer_ch_fc(ent, ctrl_peer, ctrl.ch_entries[i].ch_id, ctrl.ch_entries[i].avail_buf_size_kb);
      }
      if (ctrl_cbs.on_fc_per_ch != NULL) {
        ctrl_cbs.on_fc_per_ch(cb_ctx, ctrl_peer, ctrl.ch_entries, ctrl.num_entries);
      }
    } else {
      for (size_t i = 0; i < ctrl.num_entries; ++i) {
        set_peer_route_fc(ent, ctrl_peer, &ctrl.route_entries[i].routing_id, ctrl.route_entries[i].avail_buf_size_kb);
      }
      if (ctrl_cbs.on_fc_per_route != NULL) {
        ctrl_cbs.on_fc_per_route(cb_ctx, ctrl_peer, ctrl.route_entries, ctrl.num_entries);
      }
    }
    return 0;
  }
  bap_snap_release(ent, snap_idx);

  if (!nr_bap_is_valid_address(ctrl_peer)) {
    return 0;
  }

  pthread_mutex_lock(&ent->ctrl_lock);
  const uint32_t cur_idx = atomic_load_explicit(&ent->active_snap_idx, memory_order_relaxed);
  const nr_bap_tables_snapshot_t *cur_snap = &ent->snapshots[cur_idx];
  switch (ctrl.type) {
    case NR_BAP_CTRL_FC_POLLING: {
      nr_bap_peer_state_t *ps = get_or_create_peer_state_locked(ent, ctrl_peer);
      const uint64_t now_ms = atomic_load_explicit(&ent->now_ms, memory_order_relaxed);
      const bool prohibit_active =
          (ps != NULL && ps->has_last_fc_tx && cur_snap->cfg.fc_poll_prohibit_ms > 0
           && (now_ms - ps->last_fc_tx_ms) < (uint64_t)cur_snap->cfg.fc_poll_prohibit_ms);
      if (!prohibit_active) {
        build_fc_feedback_pdus(ent, cur_snap, reply_pdus, &num_replies);
        if (num_replies > 0 && ps != NULL) {
          ps->has_last_fc_tx = true;
          ps->last_fc_tx_ms = now_ms;
          atomic_fetch_add_explicit(&ent->stats.tx_ctrl_pdus, (uint64_t)num_replies, memory_order_relaxed);
        }
      }
      break;
    }
    case NR_BAP_CTRL_BH_RLF_INDICATION: {
      nr_bap_peer_state_t *ps = get_or_create_peer_state_locked(ent, ctrl_peer);
      if (ps != NULL) {
        ps->state = NR_BAP_BH_RLF_DETECTED;
        if (cur_snap->cfg.role == NR_BAP_ROLE_IAB_MT && !ps->upstream_rlf_timer_active) {
          ps->upstream_rlf_timer_active = true;
          ps->upstream_rlf_deadline_ms = atomic_load_explicit(&ent->now_ms, memory_order_relaxed) + 4500ULL;
        }
      }
      atomic_store_explicit(&ent->link_up[ctrl_peer], false, memory_order_release);
      uint32_t next_idx = 0;
      nr_bap_tables_snapshot_t *next = bap_snap_prepare_next_locked(ent, &next_idx);
      nr_bap_routing_set_link_state(&next->routing, ctrl_peer, false);
      bap_snap_commit_locked(ent, next_idx);

      if ((next->cfg.role == NR_BAP_ROLE_IAB_DU || next->cfg.role == NR_BAP_ROLE_DONOR_DU)
          && !has_alternate_up_parent_path_snap(ent, next, ctrl_peer) && next->num_child_peers > 0) {
        prop_byte = (uint8_t)(NR_BAP_CTRL_BH_RLF_INDICATION << 3);
        send_prop = true;
        num_prop_children = next->num_child_peers;
        memcpy(prop_children, next->child_peers, num_prop_children * sizeof(uint16_t));
        ent->propagated_rlf_to_children = true;
        atomic_fetch_add_explicit(&ent->stats.tx_ctrl_pdus, (uint64_t)num_prop_children, memory_order_relaxed);
      }
      break;
    }
    case NR_BAP_CTRL_BH_RLF_RECOVERY_INDICATION: {
      nr_bap_peer_state_t *ps = get_or_create_peer_state_locked(ent, ctrl_peer);
      if (ps != NULL) {
        if (ps->state == NR_BAP_BH_RLF_DETECTED) {
          ps->state = NR_BAP_BH_RLF_RECOVERING;
        }
        ps->state = NR_BAP_BH_RLF_NORMAL;
        ps->upstream_rlf_timer_active = false;
        ps->upstream_rlf_deadline_ms = 0ULL;
      }
      atomic_store_explicit(&ent->link_up[ctrl_peer], true, memory_order_release);
      uint32_t next_idx = 0;
      nr_bap_tables_snapshot_t *next = bap_snap_prepare_next_locked(ent, &next_idx);
      nr_bap_routing_set_link_state(&next->routing, ctrl_peer, true);
      bap_snap_commit_locked(ent, next_idx);

      if (ent->propagated_rlf_to_children && next->num_child_peers > 0) {
        prop_byte = (uint8_t)(NR_BAP_CTRL_BH_RLF_RECOVERY_INDICATION << 3);
        send_prop = true;
        num_prop_children = next->num_child_peers;
        memcpy(prop_children, next->child_peers, num_prop_children * sizeof(uint16_t));
        ent->propagated_rlf_to_children = false;
        atomic_fetch_add_explicit(&ent->stats.tx_ctrl_pdus, (uint64_t)num_prop_children, memory_order_relaxed);
      }
      break;
    }
    default:
      break;
  }
  pthread_mutex_unlock(&ent->ctrl_lock);

  switch (ctrl.type) {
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

  const uint64_t t0_ns = nr_bap_mono_ns();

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

  uint32_t snap_idx = 0;
  const nr_bap_tables_snapshot_t *snap = bap_snap_acquire(ent, &snap_idx);
  if (!bap_is_link_up_atomic(ent, next_hop) || !nr_bap_routing_is_link_up(&snap->routing, next_hop)) {
    bap_snap_release(ent, snap_idx);
    atomic_fetch_add_explicit(&ent->stats.dropped_no_route, 1ULL, memory_order_relaxed);
    nr_bap_latency_hist_record(&ent->latency_hist, nr_bap_mono_ns() - t0_ns);
    return -EHOSTUNREACH;
  }
  if (pdu_kind == 1) {
    if (is_tx_throttled_atomic(ent, next_hop, egress_ch, &hdr.routing_id)) {
      bap_snap_release(ent, snap_idx);
      atomic_fetch_add_explicit(&ent->stats.fc_throttled_pdus, 1ULL, memory_order_relaxed);
      nr_bap_latency_hist_record(&ent->latency_hist, nr_bap_mono_ns() - t0_ns);
      return -EAGAIN;
    }
    consume_tx_credit_atomic(ent, next_hop, egress_ch, &hdr.routing_id, pdu_len);
    atomic_fetch_add_explicit(&ent->stats.forwarded_pdus, 1ULL, memory_order_relaxed);
  } else {
    atomic_fetch_add_explicit(&ent->stats.tx_ctrl_pdus, 1ULL, memory_order_relaxed);
  }
  int (*tx_cb)(void *, uint16_t, uint16_t, const uint8_t *, size_t) = snap->cbs.tx_rlc_cb;
  void *cb_ctx = snap->cbs.ctx;
  bap_snap_release(ent, snap_idx);

  nr_bap_latency_hist_record(&ent->latency_hist, nr_bap_mono_ns() - t0_ns);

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

  uint32_t snap_idx = 0;
  const nr_bap_tables_snapshot_t *snap = bap_snap_acquire(ent, &snap_idx);
  int (*tx_cb)(void *, uint16_t, uint16_t, const uint8_t *, size_t) = snap->cbs.tx_rlc_cb;
  void *cb_ctx = snap->cbs.ctx;
  const uint16_t ctrl_ch =
      (snap->cfg.bap_ctrl_pdu_ch != 0u) ? snap->cfg.bap_ctrl_pdu_ch : snap->cfg.default_ul_bh_rlc_ch;
  bap_snap_release(ent, snap_idx);

  atomic_fetch_add_explicit(&ent->stats.tx_ctrl_pdus, 1ULL, memory_order_relaxed);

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

  /* Mark link DOWN atomically before taking ctrl_lock so lock-free hot paths
   * reroute to an alternate parent in <1 us without waiting for control-plane lock. */
  atomic_store_explicit(&ent->link_up[peer], false, memory_order_release);

  pthread_mutex_lock(&ent->ctrl_lock);
  uint32_t next_idx = 0;
  nr_bap_tables_snapshot_t *next = bap_snap_prepare_next_locked(ent, &next_idx);
  nr_bap_routing_set_link_state(&next->routing, peer, false);
  bap_snap_commit_locked(ent, next_idx);

  has_alt_parent = has_alternate_up_parent_path_snap(ent, next, peer);
  nr_bap_peer_state_t *ps = get_or_create_peer_state_locked(ent, peer);
  if (ps != NULL) {
    ps->state = NR_BAP_BH_RLF_DETECTED;
  }
  if (next->num_child_peers > 0) {
    ent->propagated_rlf_to_children = true;
  }
  num_children = next->num_child_peers;
  if (num_children > 0) {
    memcpy(children, next->child_peers, num_children * sizeof(uint16_t));
  }
  tx_cb = next->cbs.tx_rlc_cb;
  local_rlf_cb = next->cbs.on_local_bh_rlf;
  cb_ctx = next->cbs.ctx;
  ctrl_ch = (next->cfg.bap_ctrl_pdu_ch != 0u) ? next->cfg.bap_ctrl_pdu_ch : next->cfg.default_ul_bh_rlc_ch;
  atomic_fetch_add_explicit(&ent->stats.tx_ctrl_pdus, (uint64_t)num_children, memory_order_relaxed);
  pthread_mutex_unlock(&ent->ctrl_lock);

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

  pthread_mutex_lock(&ent->ctrl_lock);
  nr_bap_peer_state_t *ps = get_or_create_peer_state_locked(ent, peer);
  if (ps != NULL) {
    if (ps->state == NR_BAP_BH_RLF_DETECTED) {
      ps->state = NR_BAP_BH_RLF_RECOVERING;
    }
    ps->state = NR_BAP_BH_RLF_NORMAL;
    ps->upstream_rlf_timer_active = false;
    ps->upstream_rlf_deadline_ms = 0ULL;
  }
  ent->propagated_rlf_to_children = false;
  atomic_store_explicit(&ent->link_up[peer], true, memory_order_release);
  uint32_t next_idx = 0;
  nr_bap_tables_snapshot_t *next = bap_snap_prepare_next_locked(ent, &next_idx);
  nr_bap_routing_set_link_state(&next->routing, peer, true);
  bap_snap_commit_locked(ent, next_idx);

  num_children = next->num_child_peers;
  if (num_children > 0) {
    memcpy(children, next->child_peers, num_children * sizeof(uint16_t));
  }
  tx_cb = next->cbs.tx_rlc_cb;
  cb_ctx = next->cbs.ctx;
  ctrl_ch = (next->cfg.bap_ctrl_pdu_ch != 0u) ? next->cfg.bap_ctrl_pdu_ch : next->cfg.default_ul_bh_rlc_ch;
  atomic_fetch_add_explicit(&ent->stats.tx_ctrl_pdus, (uint64_t)num_children, memory_order_relaxed);
  pthread_mutex_unlock(&ent->ctrl_lock);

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
  uint32_t snap_idx = 0;
  const nr_bap_tables_snapshot_t *snap = bap_snap_acquire(ent, &snap_idx);
  const bool has_alt = has_alternate_up_parent_path_snap(ent, snap, failed_peer);
  bap_snap_release(ent, snap_idx);
  return has_alt;
}

nr_bap_bh_rlf_state_t nr_bap_entity_get_bh_rlf_state(nr_bap_entity_t *ent, uint16_t peer)
{
  if (ent == NULL) {
    return NR_BAP_BH_RLF_NORMAL;
  }
  pthread_mutex_lock(&ent->ctrl_lock);
  const nr_bap_peer_state_t *ps = find_peer_state_locked(ent, peer);
  const nr_bap_bh_rlf_state_t st = ps != NULL ? ps->state : NR_BAP_BH_RLF_NORMAL;
  pthread_mutex_unlock(&ent->ctrl_lock);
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
  uint16_t timeout_peers[NR_BAP_MAX_PEER_LINKS];
  size_t num_timeout_peers = 0;
  void (*timeout_cb)(void *, uint16_t) = NULL;
  int (*tx_cb)(void *, uint16_t, uint16_t, const uint8_t *, size_t) = NULL;
  void *cb_ctx = NULL;
  uint16_t ctrl_ch = 0;

  pthread_mutex_lock(&ent->ctrl_lock);
  atomic_store_explicit(&ent->now_ms, now_ms, memory_order_relaxed);
  const uint32_t cur_idx = atomic_load_explicit(&ent->active_snap_idx, memory_order_relaxed);
  const nr_bap_tables_snapshot_t *snap = &ent->snapshots[cur_idx];
  if (snap->cbs.ctrl_cbs != NULL) {
    timeout_cb = snap->cbs.ctrl_cbs->on_upstream_bh_rlf_timeout;
  }
  for (size_t i = 0; i < ent->num_peers; ++i) {
    nr_bap_peer_state_t *ps = &ent->peers[i];
    if (ps->valid && ps->upstream_rlf_timer_active && now_ms >= ps->upstream_rlf_deadline_ms) {
      ps->upstream_rlf_timer_active = false;
      ps->upstream_rlf_deadline_ms = 0ULL;
      if (num_timeout_peers < NR_BAP_MAX_PEER_LINKS) {
        timeout_peers[num_timeout_peers++] = ps->peer;
      }
    }
  }
  if (snap->cfg.fc_feedback_period_ms > 0) {
    build_fc_feedback_pdus(ent, snap, fb_pdus, &num_fb);
    if (num_fb > 0) {
      for (size_t i = 0; i < snap->num_child_peers; ++i) {
        (void)get_or_create_peer_state_locked(ent, snap->child_peers[i]);
      }
      if (snap->cfg.role == NR_BAP_ROLE_IAB_MT && snap->cfg.has_default_ul
          && nr_bap_is_valid_address(snap->cfg.default_ul_next_hop)) {
        (void)get_or_create_peer_state_locked(ent, snap->cfg.default_ul_next_hop);
      }
      for (size_t i = 0; i < ent->num_peers; ++i) {
        nr_bap_peer_state_t *ps = &ent->peers[i];
        if (!ps->valid || !bap_is_link_up_atomic(ent, ps->peer) || !nr_bap_routing_is_link_up(&snap->routing, ps->peer)) {
          continue;
        }
        if (!ps->has_last_fc_tx || (now_ms - ps->last_fc_tx_ms) >= (uint64_t)snap->cfg.fc_feedback_period_ms) {
          target_peers[num_target_peers++] = ps->peer;
          ps->has_last_fc_tx = true;
          ps->last_fc_tx_ms = now_ms;
          atomic_fetch_add_explicit(&ent->stats.tx_ctrl_pdus, (uint64_t)num_fb, memory_order_relaxed);
        }
      }
    }
  }
  tx_cb = snap->cbs.tx_rlc_cb;
  cb_ctx = snap->cbs.ctx;
  ctrl_ch = (snap->cfg.bap_ctrl_pdu_ch != 0u) ? snap->cfg.bap_ctrl_pdu_ch : snap->cfg.default_ul_bh_rlc_ch;
  pthread_mutex_unlock(&ent->ctrl_lock);

  if (timeout_cb != NULL) {
    for (size_t t = 0; t < num_timeout_peers; ++t) {
      timeout_cb(cb_ctx, timeout_peers[t]);
    }
  }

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
  out_stats->tx_data_pdus = atomic_load_explicit(&ent->stats.tx_data_pdus, memory_order_relaxed);
  out_stats->rx_data_pdus = atomic_load_explicit(&ent->stats.rx_data_pdus, memory_order_relaxed);
  out_stats->rx_local_sdus = atomic_load_explicit(&ent->stats.rx_local_sdus, memory_order_relaxed);
  out_stats->forwarded_pdus = atomic_load_explicit(&ent->stats.forwarded_pdus, memory_order_relaxed);
  out_stats->rewritten_pdus = atomic_load_explicit(&ent->stats.rewritten_pdus, memory_order_relaxed);
  out_stats->rerouted_pdus = atomic_load_explicit(&ent->stats.rerouted_pdus, memory_order_relaxed);
  out_stats->dropped_no_route = atomic_load_explicit(&ent->stats.dropped_no_route, memory_order_relaxed);
  out_stats->dropped_no_mapping = atomic_load_explicit(&ent->stats.dropped_no_mapping, memory_order_relaxed);
  out_stats->tx_ctrl_pdus = atomic_load_explicit(&ent->stats.tx_ctrl_pdus, memory_order_relaxed);
  out_stats->rx_ctrl_pdus = atomic_load_explicit(&ent->stats.rx_ctrl_pdus, memory_order_relaxed);
  out_stats->rx_reserved_ctrl_pdus = atomic_load_explicit(&ent->stats.rx_reserved_ctrl_pdus, memory_order_relaxed);
  out_stats->fc_throttled_pdus = atomic_load_explicit(&ent->stats.fc_throttled_pdus, memory_order_relaxed);
}

void nr_bap_entity_get_latency_summary(nr_bap_entity_t *ent, nr_bap_latency_summary_t *out_summary)
{
  if (ent == NULL || out_summary == NULL) {
    return;
  }
  nr_bap_latency_hist_summarize(&ent->latency_hist, out_summary);
}
