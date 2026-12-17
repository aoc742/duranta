/*
 * SPDX-License-Identifier: LicenseRef-CSSL-1.0
 */

#include "nr_bap_mapping.h"

#include <errno.h>
#include <string.h>

nr_bap_ip_addr_t nr_bap_ip_addr_from_ipv4_be(uint32_t ipv4_net_be, uint8_t prefix_len)
{
  nr_bap_ip_addr_t addr;
  memset(&addr, 0, sizeof(addr));
  addr.is_ipv6 = false;
  addr.prefix_len = prefix_len > 32u ? 32u : prefix_len;
  memcpy(addr.bytes, &ipv4_net_be, 4);
  return addr;
}

nr_bap_ip_addr_t nr_bap_ip_addr_from_ipv4_bytes(const uint8_t octets[4], uint8_t prefix_len)
{
  nr_bap_ip_addr_t addr;
  memset(&addr, 0, sizeof(addr));
  addr.is_ipv6 = false;
  addr.prefix_len = prefix_len > 32u ? 32u : prefix_len;
  if (octets != NULL) {
    memcpy(addr.bytes, octets, 4);
  }
  return addr;
}

nr_bap_ip_addr_t nr_bap_ip_addr_from_ipv6_bytes(const uint8_t octets[16], uint8_t prefix_len)
{
  nr_bap_ip_addr_t addr;
  memset(&addr, 0, sizeof(addr));
  addr.is_ipv6 = true;
  addr.prefix_len = prefix_len > 128u ? 128u : prefix_len;
  if (octets != NULL) {
    memcpy(addr.bytes, octets, 16);
  }
  return addr;
}

bool nr_bap_ip_addr_matches(const nr_bap_ip_addr_t *rule, const uint8_t *dst_ip, size_t dst_ip_len, bool pkt_is_ipv6)
{
  if (rule == NULL || dst_ip == NULL || rule->is_ipv6 != pkt_is_ipv6) {
    return false;
  }
  const size_t needed = rule->is_ipv6 ? 16u : 4u;
  const uint8_t max_prefix = rule->is_ipv6 ? 128u : 32u;
  if (dst_ip_len < needed || rule->prefix_len > max_prefix) {
    return false;
  }
  if (rule->prefix_len == 0) {
    return true;
  }
  const size_t full_bytes = (size_t)(rule->prefix_len / 8u);
  if (full_bytes > 0 && memcmp(rule->bytes, dst_ip, full_bytes) != 0) {
    return false;
  }
  const uint8_t rem_bits = (uint8_t)(rule->prefix_len % 8u);
  if (rem_bits != 0) {
    const uint8_t mask = (uint8_t)((0xFFu << (8u - rem_bits)) & 0xFFu);
    if ((rule->bytes[full_bytes] & mask) != (dst_ip[full_bytes] & mask)) {
      return false;
    }
  }
  return true;
}

void nr_bap_parse_ip_packet(const uint8_t *pkt, size_t len, nr_bap_parsed_ip_info_t *out_info)
{
  if (out_info == NULL) {
    return;
  }
  memset(out_info, 0, sizeof(*out_info));
  if (pkt == NULL || len == 0) {
    return;
  }
  const uint8_t version = (uint8_t)(pkt[0] >> 4);
  if (version == 4u) {
    const uint8_t ihl = (uint8_t)(pkt[0] & 0x0Fu);
    if (ihl < 5u || len < 20u) {
      return;
    }
    out_info->valid = true;
    out_info->is_ipv6 = false;
    out_info->dscp = (uint8_t)((pkt[1] >> 2) & 0x3Fu);
    out_info->ipv6_flow_label = 0;
    memcpy(out_info->dst_addr, pkt + 16, 4);
  } else if (version == 6u) {
    if (len < 40u) {
      return;
    }
    out_info->valid = true;
    out_info->is_ipv6 = true;
    out_info->dscp = (uint8_t)(((pkt[0] & 0x0Fu) << 2) | ((pkt[1] >> 6) & 0x03u));
    out_info->ipv6_flow_label = ((uint32_t)(pkt[1] & 0x0Fu) << 16) | ((uint32_t)pkt[2] << 8) | (uint32_t)pkt[3];
    memcpy(out_info->dst_addr, pkt + 24, 16);
  }
}

void nr_bap_traffic_map_init(nr_bap_traffic_map_table_t *tbl)
{
  if (tbl != NULL) {
    memset(tbl, 0, sizeof(*tbl));
  }
}

void nr_bap_traffic_map_set_default_ul(nr_bap_traffic_map_table_t *tbl,
                                       const nr_bap_routing_id_t *routing_id,
                                       uint16_t next_hop,
                                       uint16_t egress_ch)
{
  if (tbl == NULL || !nr_bap_is_valid_routing_id(routing_id) || !nr_bap_is_valid_address(next_hop)) {
    return;
  }
  tbl->has_default_ul = true;
  tbl->default_ul.routing_id = *routing_id;
  tbl->default_ul.next_hop = next_hop;
  tbl->default_ul.egress_ch = egress_ch;
}

void nr_bap_traffic_map_clear_default_ul(nr_bap_traffic_map_table_t *tbl)
{
  if (tbl != NULL) {
    tbl->has_default_ul = false;
    memset(&tbl->default_ul, 0, sizeof(tbl->default_ul));
  }
}

int nr_bap_traffic_map_add_ip(nr_bap_traffic_map_table_t *tbl, const nr_bap_traffic_map_entry_t *entry)
{
  if (tbl == NULL || entry == NULL || !nr_bap_is_valid_routing_id(&entry->routing_id)
      || !nr_bap_is_valid_address(entry->next_hop) || entry->num_dscp > NR_BAP_MAX_DSCP_LIST) {
    return -EINVAL;
  }
  if ((!entry->dst_ip.is_ipv6 && entry->dst_ip.prefix_len > 32u)
      || (entry->dst_ip.is_ipv6 && entry->dst_ip.prefix_len > 128u)) {
    return -EINVAL;
  }
  if (entry->has_flow_label && (!entry->dst_ip.is_ipv6 || entry->ipv6_flow_label > NR_BAP_MAX_IPV6_FLOW_LABEL)) {
    return -EINVAL;
  }
  for (size_t i = 0; i < entry->num_dscp; ++i) {
    if (entry->dscp_list[i] > NR_BAP_MAX_DSCP) {
      return -EINVAL;
    }
  }
  for (size_t i = 0; i < tbl->num_ip_entries; ++i) {
    nr_bap_traffic_map_entry_t *cur = &tbl->ip_entries[i];
    if (!cur->valid) {
      continue;
    }
    if (cur->dst_ip.is_ipv6 == entry->dst_ip.is_ipv6
        && cur->dst_ip.prefix_len == entry->dst_ip.prefix_len
        && memcmp(cur->dst_ip.bytes, entry->dst_ip.bytes, entry->dst_ip.is_ipv6 ? 16u : 4u) == 0
        && cur->has_flow_label == entry->has_flow_label
        && (!entry->has_flow_label || cur->ipv6_flow_label == entry->ipv6_flow_label)
        && cur->num_dscp == entry->num_dscp
        && (entry->num_dscp == 0 || memcmp(cur->dscp_list, entry->dscp_list, entry->num_dscp) == 0)) {
      *cur = *entry;
      cur->valid = true;
      return 0;
    }
  }
  if (tbl->num_ip_entries >= NR_BAP_MAX_TRAFFIC_MAP_ENTRIES) {
    return -ENOSPC;
  }
  tbl->ip_entries[tbl->num_ip_entries] = *entry;
  tbl->ip_entries[tbl->num_ip_entries].valid = true;
  tbl->num_ip_entries++;
  return 0;
}

size_t nr_bap_traffic_map_remove_by_next_hop(nr_bap_traffic_map_table_t *tbl, uint16_t next_hop)
{
  if (tbl == NULL) {
    return 0u;
  }
  size_t removed = 0u;
  size_t write_idx = 0u;
  for (size_t i = 0; i < tbl->num_ip_entries; ++i) {
    if (tbl->ip_entries[i].valid && tbl->ip_entries[i].next_hop == next_hop) {
      ++removed;
      continue;
    }
    if (write_idx != i) {
      tbl->ip_entries[write_idx] = tbl->ip_entries[i];
    }
    ++write_idx;
  }
  for (size_t i = write_idx; i < tbl->num_ip_entries; ++i) {
    memset(&tbl->ip_entries[i], 0, sizeof(tbl->ip_entries[i]));
  }
  tbl->num_ip_entries = write_idx;
  return removed;
}

void nr_bap_traffic_map_clear_ip(nr_bap_traffic_map_table_t *tbl)
{
  if (tbl != NULL) {
    memset(tbl->ip_entries, 0, sizeof(tbl->ip_entries));
    tbl->num_ip_entries = 0;
  }
}

int nr_bap_traffic_map_set_non_up(nr_bap_traffic_map_table_t *tbl,
                                  nr_bap_non_up_traffic_type_t type,
                                  const nr_bap_map_target_t *target)
{
  if (tbl == NULL || target == NULL || (unsigned)type >= 4u || !nr_bap_is_valid_routing_id(&target->routing_id)
      || !nr_bap_is_valid_address(target->next_hop)) {
    return -EINVAL;
  }
  tbl->non_up[type].configured = true;
  tbl->non_up[type].target = *target;
  return 0;
}

static bool dscp_matches(const nr_bap_traffic_map_entry_t *e, uint8_t dscp)
{
  if (e->num_dscp == 0) {
    return true;
  }
  for (size_t i = 0; i < e->num_dscp; ++i) {
    if (e->dscp_list[i] == dscp) {
      return true;
    }
  }
  return false;
}

int nr_bap_traffic_map_lookup_ip(const nr_bap_traffic_map_table_t *tbl,
                                 const nr_bap_parsed_ip_info_t *ip_info,
                                 nr_bap_map_target_t *out_target)
{
  if (tbl == NULL || ip_info == NULL || out_target == NULL || !ip_info->valid) {
    return -EINVAL;
  }

  const nr_bap_traffic_map_entry_t *best = NULL;
  int best_prefix = -1;
  int best_spec = -1;

  for (size_t i = 0; i < tbl->num_ip_entries; ++i) {
    const nr_bap_traffic_map_entry_t *e = &tbl->ip_entries[i];
    if (!e->valid) {
      continue;
    }
    const size_t dst_len = ip_info->is_ipv6 ? 16u : 4u;
    if (!nr_bap_ip_addr_matches(&e->dst_ip, ip_info->dst_addr, dst_len, ip_info->is_ipv6)) {
      continue;
    }
    if (!dscp_matches(e, ip_info->dscp)) {
      continue;
    }
    if (e->has_flow_label && (!ip_info->is_ipv6 || e->ipv6_flow_label != ip_info->ipv6_flow_label)) {
      continue;
    }
    const int prefix = (int)e->dst_ip.prefix_len;
    const int spec = (e->has_flow_label ? 1 : 0) + (e->num_dscp > 0 ? 1 : 0);
    if (prefix > best_prefix || (prefix == best_prefix && spec > best_spec)) {
      best = e;
      best_prefix = prefix;
      best_spec = spec;
    }
  }

  if (best != NULL) {
    out_target->routing_id = best->routing_id;
    out_target->next_hop = best->next_hop;
    out_target->egress_ch = best->egress_ch;
    return 0;
  }

  if (tbl->has_default_ul) {
    *out_target = tbl->default_ul;
    return 0;
  }

  return -ENOENT;
}

int nr_bap_traffic_map_lookup_non_up(const nr_bap_traffic_map_table_t *tbl,
                                     nr_bap_non_up_traffic_type_t type,
                                     nr_bap_map_target_t *out_target)
{
  if (tbl == NULL || out_target == NULL || (unsigned)type >= 4u) {
    return -EINVAL;
  }
  if (tbl->non_up[type].configured) {
    *out_target = tbl->non_up[type].target;
    return 0;
  }
  if (tbl->non_up[NR_BAP_NON_UP_ALL].configured) {
    *out_target = tbl->non_up[NR_BAP_NON_UP_ALL].target;
    return 0;
  }
  if (tbl->has_default_ul) {
    *out_target = tbl->default_ul;
    return 0;
  }
  return -ENOENT;
}

void nr_bap_transit_map_init(nr_bap_transit_map_table_t *tbl)
{
  if (tbl != NULL) {
    memset(tbl, 0, sizeof(*tbl));
  }
}

void nr_bap_transit_map_set_default_ul(nr_bap_transit_map_table_t *tbl, uint16_t egress_ch)
{
  if (tbl != NULL) {
    tbl->has_default_ul_ch = true;
    tbl->default_ul_bh_rlc_ch = egress_ch;
  }
}

void nr_bap_transit_map_clear_default_ul(nr_bap_transit_map_table_t *tbl)
{
  if (tbl != NULL) {
    tbl->has_default_ul_ch = false;
    tbl->default_ul_bh_rlc_ch = 0;
  }
}

static bool transit_key_eq(const nr_bap_transit_map_entry_t *a,
                           uint16_t prior_hop,
                           bool has_ingress_ch,
                           uint16_t ingress_ch,
                           uint16_t next_hop)
{
  if (a->prior_hop != prior_hop || a->has_ingress_ch != has_ingress_ch || a->next_hop != next_hop) {
    return false;
  }
  if (has_ingress_ch && a->ingress_ch != ingress_ch) {
    return false;
  }
  return true;
}

int nr_bap_transit_map_add_or_update(nr_bap_transit_map_table_t *tbl, const nr_bap_transit_map_entry_t *entry)
{
  if (tbl == NULL || entry == NULL || !nr_bap_is_valid_address(entry->next_hop)) {
    return -EINVAL;
  }
  if (entry->prior_hop != NR_BAP_INVALID_ADDRESS && !nr_bap_is_valid_address(entry->prior_hop)) {
    return -EINVAL;
  }
  for (size_t i = 0; i < tbl->num_entries; ++i) {
    if (tbl->entries[i].valid
        && transit_key_eq(&tbl->entries[i], entry->prior_hop, entry->has_ingress_ch, entry->ingress_ch, entry->next_hop)) {
      tbl->entries[i].egress_ch = entry->egress_ch;
      return 0;
    }
  }
  if (tbl->num_entries >= NR_BAP_MAX_TRANSIT_MAP_ENTRIES) {
    return -ENOSPC;
  }
  tbl->entries[tbl->num_entries] = *entry;
  tbl->entries[tbl->num_entries].valid = true;
  if (!tbl->entries[tbl->num_entries].has_ingress_ch) {
    tbl->entries[tbl->num_entries].ingress_ch = 0;
  }
  tbl->num_entries++;
  return 0;
}

int nr_bap_transit_map_remove(nr_bap_transit_map_table_t *tbl,
                              uint16_t prior_hop,
                              bool has_ingress_ch,
                              uint16_t ingress_ch,
                              uint16_t next_hop)
{
  if (tbl == NULL) {
    return -EINVAL;
  }
  for (size_t i = 0; i < tbl->num_entries; ++i) {
    if (tbl->entries[i].valid && transit_key_eq(&tbl->entries[i], prior_hop, has_ingress_ch, ingress_ch, next_hop)) {
      tbl->entries[i] = tbl->entries[tbl->num_entries - 1];
      memset(&tbl->entries[tbl->num_entries - 1], 0, sizeof(tbl->entries[tbl->num_entries - 1]));
      tbl->num_entries--;
      return 0;
    }
  }
  return -ENOENT;
}

void nr_bap_transit_map_clear(nr_bap_transit_map_table_t *tbl)
{
  if (tbl != NULL) {
    memset(tbl->entries, 0, sizeof(tbl->entries));
    tbl->num_entries = 0;
  }
}

static bool find_transit_exact(const nr_bap_transit_map_table_t *tbl,
                               uint16_t prior_hop,
                               bool has_ingress_ch,
                               uint16_t ingress_ch,
                               uint16_t next_hop,
                               uint16_t *out_egress_ch)
{
  for (size_t i = 0; i < tbl->num_entries; ++i) {
    if (tbl->entries[i].valid && transit_key_eq(&tbl->entries[i], prior_hop, has_ingress_ch, ingress_ch, next_hop)) {
      *out_egress_ch = tbl->entries[i].egress_ch;
      return true;
    }
  }
  return false;
}

int nr_bap_transit_map_lookup(const nr_bap_transit_map_table_t *tbl,
                              bool has_prior_hop,
                              uint16_t prior_hop,
                              bool has_ingress_ch,
                              uint16_t ingress_ch,
                              uint16_t next_hop,
                              uint16_t *out_egress_ch)
{
  if (tbl == NULL || out_egress_ch == NULL) {
    return -EINVAL;
  }
  if (has_prior_hop && has_ingress_ch && find_transit_exact(tbl, prior_hop, true, ingress_ch, next_hop, out_egress_ch)) {
    return 0;
  }
  if (has_prior_hop && find_transit_exact(tbl, prior_hop, false, 0, next_hop, out_egress_ch)) {
    return 0;
  }
  if (has_ingress_ch && find_transit_exact(tbl, NR_BAP_INVALID_ADDRESS, true, ingress_ch, next_hop, out_egress_ch)) {
    return 0;
  }
  if (find_transit_exact(tbl, NR_BAP_INVALID_ADDRESS, false, 0, next_hop, out_egress_ch)) {
    return 0;
  }
  if (tbl->has_default_ul_ch) {
    *out_egress_ch = tbl->default_ul_bh_rlc_ch;
    return 0;
  }
  return -ENOENT;
}
