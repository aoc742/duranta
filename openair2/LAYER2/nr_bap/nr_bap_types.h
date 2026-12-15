/*
 * SPDX-License-Identifier: LicenseRef-CSSL-1.0
 */

#ifndef NR_BAP_TYPES_H_
#define NR_BAP_TYPES_H_

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define NR_BAP_MAX_ADDRESS 1023U
#define NR_BAP_MAX_PATH_ID 1023U
#define NR_BAP_INVALID_ADDRESS 0xFFFFU
#define NR_BAP_INVALID_PATH_ID 0xFFFFU
#define NR_BAP_MAX_AVAIL_BUF_KB 0xFFFFFFU
#define NR_BAP_MAX_DSCP 63U
#define NR_BAP_MAX_IPV6_FLOW_LABEL 0xFFFFFU

#define NR_BAP_DATA_HDR_LEN 3U
#define NR_BAP_CTRL_HDR_LEN 1U
#define NR_BAP_FC_PER_CH_ENTRY_LEN 5U
#define NR_BAP_FC_PER_ROUTE_ENTRY_LEN 6U

#define NR_BAP_MAX_FC_ENTRIES 64U
#define NR_BAP_MAX_ROUTING_ENTRIES 256U
#define NR_BAP_MAX_REWRITE_ENTRIES 128U
#define NR_BAP_MAX_TRAFFIC_MAP_ENTRIES 256U
#define NR_BAP_MAX_TRANSIT_MAP_ENTRIES 256U
#define NR_BAP_MAX_DSCP_LIST 16U
#define NR_BAP_MAX_CHILD_PEERS 64U
#define NR_BAP_MAX_PEER_LINKS 64U
#define NR_BAP_MAX_FC_CH_TRACKED 256U
#define NR_BAP_MAX_FC_ROUTE_TRACKED 256U
#define NR_BAP_MAX_PDU_BUF 9216U

typedef enum {
  NR_BAP_ROLE_DONOR_DU = 0,
  NR_BAP_ROLE_IAB_DU = 1,
  NR_BAP_ROLE_IAB_MT = 2,
} nr_bap_node_role_t;

typedef enum {
  NR_BAP_FC_NONE = 0,
  NR_BAP_FC_PER_BH_RLC_CH = 1,
  NR_BAP_FC_PER_ROUTING_ID = 2,
  NR_BAP_FC_BOTH = 3,
} nr_bap_fc_feedback_type_t;

typedef enum {
  NR_BAP_NON_UP_F1AP_UE = 0,
  NR_BAP_NON_UP_F1AP_NON_UE = 1,
  NR_BAP_NON_UP_NON_F1 = 2,
  NR_BAP_NON_UP_ALL = 3,
} nr_bap_non_up_traffic_type_t;

typedef enum {
  NR_BAP_CTRL_FC_PER_BH_RLC_CH = 0,
  NR_BAP_CTRL_FC_PER_ROUTING_ID = 1,
  NR_BAP_CTRL_FC_POLLING = 2,
  NR_BAP_CTRL_BH_RLF_INDICATION = 3,
  NR_BAP_CTRL_BH_RLF_RECOVERY_INDICATION = 4,
} nr_bap_ctrl_pdu_type_t;

typedef enum {
  NR_BAP_BH_RLF_NORMAL = 0,
  NR_BAP_BH_RLF_DETECTED = 1,
  NR_BAP_BH_RLF_RECOVERING = 2,
} nr_bap_bh_rlf_state_t;

typedef struct {
  uint16_t bap_address;
  uint16_t path_id;
} nr_bap_routing_id_t;

typedef struct {
  nr_bap_routing_id_t routing_id;
} nr_bap_data_hdr_t;

typedef struct {
  uint16_t ch_id;
  uint32_t avail_buf_size_kb;
} nr_bap_fc_ch_entry_t;

typedef struct {
  nr_bap_routing_id_t routing_id;
  uint32_t avail_buf_size_kb;
} nr_bap_fc_route_entry_t;

typedef struct {
  nr_bap_ctrl_pdu_type_t type;
  size_t num_entries;
  nr_bap_fc_ch_entry_t ch_entries[NR_BAP_MAX_FC_ENTRIES];
  nr_bap_fc_route_entry_t route_entries[NR_BAP_MAX_FC_ENTRIES];
} nr_bap_ctrl_pdu_t;

typedef struct {
  nr_bap_routing_id_t routing_id;
  uint16_t next_hop;
  bool valid;
} nr_bap_routing_entry_t;

typedef struct {
  nr_bap_routing_id_t ingress;
  nr_bap_routing_id_t egress;
  bool non_f1_terminating;
  bool valid;
} nr_bap_rewrite_entry_t;

typedef struct {
  bool is_ipv6;
  uint8_t prefix_len;
  uint8_t bytes[16];
} nr_bap_ip_addr_t;

typedef struct {
  nr_bap_ip_addr_t dst_ip;
  uint8_t dscp_list[NR_BAP_MAX_DSCP_LIST];
  size_t num_dscp;
  bool has_flow_label;
  uint32_t ipv6_flow_label;
  nr_bap_routing_id_t routing_id;
  uint16_t next_hop;
  uint16_t egress_ch;
  bool valid;
} nr_bap_traffic_map_entry_t;

typedef struct {
  uint16_t prior_hop;
  bool has_ingress_ch;
  uint16_t ingress_ch;
  uint16_t next_hop;
  uint16_t egress_ch;
  bool valid;
} nr_bap_transit_map_entry_t;

typedef struct {
  uint64_t tx_data_pdus;
  uint64_t rx_data_pdus;
  uint64_t rx_local_sdus;
  uint64_t forwarded_pdus;
  uint64_t rewritten_pdus;
  uint64_t rerouted_pdus;
  uint64_t dropped_no_route;
  uint64_t dropped_no_mapping;
  uint64_t tx_ctrl_pdus;
  uint64_t rx_ctrl_pdus;
  uint64_t rx_reserved_ctrl_pdus;
  uint64_t fc_throttled_pdus;
} nr_bap_stats_t;

static inline bool nr_bap_is_valid_address(uint16_t addr)
{
  return addr <= NR_BAP_MAX_ADDRESS;
}

static inline bool nr_bap_is_valid_path_id(uint16_t path_id)
{
  return path_id <= NR_BAP_MAX_PATH_ID;
}

static inline bool nr_bap_is_valid_routing_id(const nr_bap_routing_id_t *id)
{
  return id != NULL && nr_bap_is_valid_address(id->bap_address) && nr_bap_is_valid_path_id(id->path_id);
}

static inline bool nr_bap_routing_id_eq(const nr_bap_routing_id_t *a, const nr_bap_routing_id_t *b)
{
  return a != NULL && b != NULL && a->bap_address == b->bap_address && a->path_id == b->path_id;
}

#ifdef __cplusplus
}
#endif

#endif /* NR_BAP_TYPES_H_ */
