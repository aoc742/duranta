/*
 * SPDX-License-Identifier: LicenseRef-CSSL-1.0
 */

#ifndef NR_BAP_MAPPING_H_
#define NR_BAP_MAPPING_H_

#include "nr_bap_types.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
  bool valid;
  bool is_ipv6;
  uint8_t dscp;
  uint32_t ipv6_flow_label;
  uint8_t dst_addr[16];
} nr_bap_parsed_ip_info_t;

typedef struct {
  nr_bap_routing_id_t routing_id;
  uint16_t next_hop;
  uint16_t egress_ch;
} nr_bap_map_target_t;

typedef struct {
  bool configured;
  nr_bap_map_target_t target;
} nr_bap_non_up_slot_t;

typedef struct {
  nr_bap_traffic_map_entry_t ip_entries[NR_BAP_MAX_TRAFFIC_MAP_ENTRIES];
  size_t num_ip_entries;
  nr_bap_non_up_slot_t non_up[4];
  bool has_default_ul;
  nr_bap_map_target_t default_ul;
} nr_bap_traffic_map_table_t;

typedef struct {
  nr_bap_transit_map_entry_t entries[NR_BAP_MAX_TRANSIT_MAP_ENTRIES];
  size_t num_entries;
  bool has_default_ul_ch;
  uint16_t default_ul_bh_rlc_ch;
} nr_bap_transit_map_table_t;

nr_bap_ip_addr_t nr_bap_ip_addr_from_ipv4_be(uint32_t ipv4_net_be, uint8_t prefix_len);
nr_bap_ip_addr_t nr_bap_ip_addr_from_ipv4_bytes(const uint8_t octets[4], uint8_t prefix_len);
nr_bap_ip_addr_t nr_bap_ip_addr_from_ipv6_bytes(const uint8_t octets[16], uint8_t prefix_len);
bool nr_bap_ip_addr_matches(const nr_bap_ip_addr_t *rule, const uint8_t *dst_ip, size_t dst_ip_len, bool pkt_is_ipv6);

void nr_bap_parse_ip_packet(const uint8_t *pkt, size_t len, nr_bap_parsed_ip_info_t *out_info);

void nr_bap_traffic_map_init(nr_bap_traffic_map_table_t *tbl);
void nr_bap_traffic_map_set_default_ul(nr_bap_traffic_map_table_t *tbl,
                                       const nr_bap_routing_id_t *routing_id,
                                       uint16_t next_hop,
                                       uint16_t egress_ch);
void nr_bap_traffic_map_clear_default_ul(nr_bap_traffic_map_table_t *tbl);
int nr_bap_traffic_map_add_ip(nr_bap_traffic_map_table_t *tbl, const nr_bap_traffic_map_entry_t *entry);
size_t nr_bap_traffic_map_remove_by_next_hop(nr_bap_traffic_map_table_t *tbl, uint16_t next_hop);
void nr_bap_traffic_map_clear_ip(nr_bap_traffic_map_table_t *tbl);
int nr_bap_traffic_map_set_non_up(nr_bap_traffic_map_table_t *tbl,
                                  nr_bap_non_up_traffic_type_t type,
                                  const nr_bap_map_target_t *target);
int nr_bap_traffic_map_lookup_ip(const nr_bap_traffic_map_table_t *tbl,
                                 const nr_bap_parsed_ip_info_t *ip_info,
                                 nr_bap_map_target_t *out_target);
int nr_bap_traffic_map_lookup_non_up(const nr_bap_traffic_map_table_t *tbl,
                                     nr_bap_non_up_traffic_type_t type,
                                     nr_bap_map_target_t *out_target);

void nr_bap_transit_map_init(nr_bap_transit_map_table_t *tbl);
void nr_bap_transit_map_set_default_ul(nr_bap_transit_map_table_t *tbl, uint16_t egress_ch);
void nr_bap_transit_map_clear_default_ul(nr_bap_transit_map_table_t *tbl);
int nr_bap_transit_map_add_or_update(nr_bap_transit_map_table_t *tbl, const nr_bap_transit_map_entry_t *entry);
int nr_bap_transit_map_remove(nr_bap_transit_map_table_t *tbl,
                              uint16_t prior_hop,
                              bool has_ingress_ch,
                              uint16_t ingress_ch,
                              uint16_t next_hop);
void nr_bap_transit_map_clear(nr_bap_transit_map_table_t *tbl);
int nr_bap_transit_map_lookup(const nr_bap_transit_map_table_t *tbl,
                              bool has_prior_hop,
                              uint16_t prior_hop,
                              bool has_ingress_ch,
                              uint16_t ingress_ch,
                              uint16_t next_hop,
                              uint16_t *out_egress_ch);

#ifdef __cplusplus
}
#endif

#endif /* NR_BAP_MAPPING_H_ */
