/*
 * SPDX-License-Identifier: LicenseRef-CSSL-1.0
 */

#ifndef NR_BAP_TYPES_H_
#define NR_BAP_TYPES_H_

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <time.h>

#ifdef __cplusplus
extern "C++" {
#include <atomic>
}
#define NR_BAP_ATOMIC(T) std::atomic<T>
#define nr_bap_atomic_load(ptr, mo) (ptr)->load(mo)
#define nr_bap_atomic_store(ptr, val, mo) (ptr)->store((val), (mo))
#define nr_bap_atomic_fetch_add(ptr, val, mo) (ptr)->fetch_add((val), (mo))
#define nr_bap_atomic_fetch_sub(ptr, val, mo) (ptr)->fetch_sub((val), (mo))
#define nr_bap_atomic_cas_weak(ptr, exp, des, s_mo, f_mo) (ptr)->compare_exchange_weak(*(exp), (des), (s_mo), (f_mo))
#define nr_bap_mo_relaxed std::memory_order_relaxed
#define nr_bap_mo_acquire std::memory_order_acquire
#define nr_bap_mo_release std::memory_order_release
#define nr_bap_mo_acq_rel std::memory_order_acq_rel
#else
#include <stdatomic.h>
#define NR_BAP_ATOMIC(T) _Atomic(T)
#define nr_bap_atomic_load(ptr, mo) atomic_load_explicit((ptr), (mo))
#define nr_bap_atomic_store(ptr, val, mo) atomic_store_explicit((ptr), (val), (mo))
#define nr_bap_atomic_fetch_add(ptr, val, mo) atomic_fetch_add_explicit((ptr), (val), (mo))
#define nr_bap_atomic_fetch_sub(ptr, val, mo) atomic_fetch_sub_explicit((ptr), (val), (mo))
#define nr_bap_atomic_cas_weak(ptr, exp, des, s_mo, f_mo) atomic_compare_exchange_weak_explicit((ptr), (exp), (des), (s_mo), (f_mo))
#define nr_bap_mo_relaxed memory_order_relaxed
#define nr_bap_mo_acquire memory_order_acquire
#define nr_bap_mo_release memory_order_release
#define nr_bap_mo_acq_rel memory_order_acq_rel
#endif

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

#define NR_BAP_LATENCY_NUM_BUCKETS 8U

typedef struct {
  /* Buckets: <10us, <25us, <50us, <100us, <200us, <500us, <1000us, >=1000us */
  NR_BAP_ATOMIC(uint64_t) buckets[NR_BAP_LATENCY_NUM_BUCKETS];
  NR_BAP_ATOMIC(uint64_t) count;
  NR_BAP_ATOMIC(uint64_t) sum_ns;
  NR_BAP_ATOMIC(uint64_t) max_ns;
} nr_bap_latency_hist_t;

typedef struct {
  uint64_t buckets[NR_BAP_LATENCY_NUM_BUCKETS];
  uint64_t count;
  uint64_t sum_ns;
  uint64_t max_ns;
  double p50_us;
  double p99_us;
} nr_bap_latency_summary_t;

static inline uint64_t nr_bap_mono_ns(void)
{
  struct timespec ts;
  clock_gettime(CLOCK_MONOTONIC, &ts);
  return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

static inline void nr_bap_latency_hist_reset(nr_bap_latency_hist_t *hist)
{
  if (hist == NULL) {
    return;
  }
  for (size_t i = 0; i < NR_BAP_LATENCY_NUM_BUCKETS; ++i) {
    nr_bap_atomic_store(&hist->buckets[i], 0ULL, nr_bap_mo_relaxed);
  }
  nr_bap_atomic_store(&hist->count, 0ULL, nr_bap_mo_relaxed);
  nr_bap_atomic_store(&hist->sum_ns, 0ULL, nr_bap_mo_relaxed);
  nr_bap_atomic_store(&hist->max_ns, 0ULL, nr_bap_mo_relaxed);
}

static inline void nr_bap_latency_hist_record(nr_bap_latency_hist_t *hist, uint64_t latency_ns)
{
  if (hist == NULL) {
    return;
  }
  size_t b = 7u;
  if (latency_ns < 10000ULL) {
    b = 0u;
  } else if (latency_ns < 25000ULL) {
    b = 1u;
  } else if (latency_ns < 50000ULL) {
    b = 2u;
  } else if (latency_ns < 100000ULL) {
    b = 3u;
  } else if (latency_ns < 200000ULL) {
    b = 4u;
  } else if (latency_ns < 500000ULL) {
    b = 5u;
  } else if (latency_ns < 1000000ULL) {
    b = 6u;
  }
  nr_bap_atomic_fetch_add(&hist->buckets[b], 1ULL, nr_bap_mo_relaxed);
  nr_bap_atomic_fetch_add(&hist->count, 1ULL, nr_bap_mo_relaxed);
  nr_bap_atomic_fetch_add(&hist->sum_ns, latency_ns, nr_bap_mo_relaxed);
  uint64_t cur = nr_bap_atomic_load(&hist->max_ns, nr_bap_mo_relaxed);
  while (latency_ns > cur && !nr_bap_atomic_cas_weak(&hist->max_ns, &cur, latency_ns, nr_bap_mo_relaxed, nr_bap_mo_relaxed)) {
  }
}

static inline void nr_bap_latency_hist_summarize(const nr_bap_latency_hist_t *hist, nr_bap_latency_summary_t *out)
{
  static const double kBucketUpperUs[NR_BAP_LATENCY_NUM_BUCKETS] = {10.0, 25.0, 50.0, 100.0, 200.0, 500.0, 1000.0, 2000.0};
  if (out == NULL) {
    return;
  }
  out->count = 0;
  out->sum_ns = 0;
  out->max_ns = 0;
  out->p50_us = 0.0;
  out->p99_us = 0.0;
  for (size_t i = 0; i < NR_BAP_LATENCY_NUM_BUCKETS; ++i) {
    out->buckets[i] = 0;
  }
  if (hist == NULL) {
    return;
  }
  uint64_t total_from_buckets = 0;
  for (size_t i = 0; i < NR_BAP_LATENCY_NUM_BUCKETS; ++i) {
    out->buckets[i] = nr_bap_atomic_load((NR_BAP_ATOMIC(uint64_t) *)&hist->buckets[i], nr_bap_mo_relaxed);
    total_from_buckets += out->buckets[i];
  }
  out->count = nr_bap_atomic_load((NR_BAP_ATOMIC(uint64_t) *)&hist->count, nr_bap_mo_relaxed);
  out->sum_ns = nr_bap_atomic_load((NR_BAP_ATOMIC(uint64_t) *)&hist->sum_ns, nr_bap_mo_relaxed);
  out->max_ns = nr_bap_atomic_load((NR_BAP_ATOMIC(uint64_t) *)&hist->max_ns, nr_bap_mo_relaxed);
  if (total_from_buckets == 0) {
    return;
  }
  const uint64_t t50 = (total_from_buckets * 50ULL + 99ULL) / 100ULL;
  const uint64_t t99 = (total_from_buckets * 99ULL + 99ULL) / 100ULL;
  uint64_t acc = 0;
  bool got50 = false;
  bool got99 = false;
  const double max_us = (double)out->max_ns / 1000.0;
  for (size_t i = 0; i < NR_BAP_LATENCY_NUM_BUCKETS; ++i) {
    acc += out->buckets[i];
    const double ub = (i == 7u && max_us > kBucketUpperUs[i]) ? max_us : kBucketUpperUs[i];
    if (!got50 && acc >= t50) {
      out->p50_us = (ub < max_us || i < 7u) ? ub : max_us;
      got50 = true;
    }
    if (!got99 && acc >= t99) {
      out->p99_us = (ub < max_us || i < 7u) ? ub : max_us;
      got99 = true;
    }
  }
}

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
