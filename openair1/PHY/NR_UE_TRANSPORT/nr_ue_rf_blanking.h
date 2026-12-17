/*
 * SPDX-License-Identifier: LicenseRef-CSSL-1.0
 */

#ifndef NR_UE_RF_BLANKING_H_
#define NR_UE_RF_BLANKING_H_

#include <stdbool.h>
#include <stdint.h>
#include <string.h>

#ifdef __cplusplus
#include <atomic>
#define NR_UE_RF_ATOMIC(T) std::atomic<T>
#define nr_rf_atomic_load(p) (p)->load(std::memory_order_acquire)
#define nr_rf_atomic_store(p, v) (p)->store((v), std::memory_order_release)
#define nr_rf_atomic_fetch_add(p, v) (p)->fetch_add((v), std::memory_order_relaxed)
#define nr_rf_atomic_cas(p, exp, des) (p)->compare_exchange_weak(*(exp), (des), std::memory_order_acq_rel, std::memory_order_acquire)
#else
#include <stdatomic.h>
#define NR_UE_RF_ATOMIC(T) _Atomic T
#define nr_rf_atomic_load(p) atomic_load_explicit((p), memory_order_acquire)
#define nr_rf_atomic_store(p, v) atomic_store_explicit((p), (v), memory_order_release)
#define nr_rf_atomic_fetch_add(p, v) atomic_fetch_add_explicit((p), (v), memory_order_relaxed)
#define nr_rf_atomic_cas(p, exp, des) atomic_compare_exchange_weak_explicit((p), (exp), (des), memory_order_acq_rel, memory_order_acquire)
#endif

typedef struct nr_ue_rf_blanking_state_s {
  NR_UE_RF_ATOMIC(bool) enabled;
  NR_UE_RF_ATOMIC(uint32_t) guard_samples;
  NR_UE_RF_ATOMIC(uint64_t) tx_window_start_ts;
  NR_UE_RF_ATOMIC(uint64_t) tx_window_end_ts;
  NR_UE_RF_ATOMIC(uint64_t) tx_calls;
  NR_UE_RF_ATOMIC(uint64_t) rx_calls;
  NR_UE_RF_ATOMIC(uint64_t) tx_blank_events;
  NR_UE_RF_ATOMIC(uint64_t) rx_blanked_calls;
  NR_UE_RF_ATOMIC(uint64_t) rx_blanked_samples;
} nr_ue_rf_blanking_state_t;

static inline void nr_ue_rf_blanking_init(nr_ue_rf_blanking_state_t *st, bool enabled, uint32_t guard_samples)
{
  if (!st)
    return;
  nr_rf_atomic_store(&st->enabled, enabled);
  nr_rf_atomic_store(&st->guard_samples, guard_samples);
  nr_rf_atomic_store(&st->tx_window_start_ts, 0ULL);
  nr_rf_atomic_store(&st->tx_window_end_ts, 0ULL);
  nr_rf_atomic_store(&st->tx_calls, 0ULL);
  nr_rf_atomic_store(&st->rx_calls, 0ULL);
  nr_rf_atomic_store(&st->tx_blank_events, 0ULL);
  nr_rf_atomic_store(&st->rx_blanked_calls, 0ULL);
  nr_rf_atomic_store(&st->rx_blanked_samples, 0ULL);
}

static inline void nr_ue_rf_blanking_set_enabled(nr_ue_rf_blanking_state_t *st, bool enabled, uint32_t guard_samples)
{
  if (!st)
    return;
  nr_rf_atomic_store(&st->guard_samples, guard_samples);
  nr_rf_atomic_store(&st->enabled, enabled);
}

/* Lock-free, zero-alloc TX window registration (call before/on RF TX write) */
static inline void nr_ue_rf_blanking_note_tx(nr_ue_rf_blanking_state_t *st, uint64_t tx_ts, int nsamps)
{
  if (!st || nsamps <= 0)
    return;
  nr_rf_atomic_fetch_add(&st->tx_calls, 1ULL);
  if (!nr_rf_atomic_load(&st->enabled))
    return;
  const uint64_t guard = (uint64_t)nr_rf_atomic_load(&st->guard_samples);
  const uint64_t start_ts = (tx_ts > guard) ? (tx_ts - guard) : 0ULL;
  const uint64_t end_ts = tx_ts + (uint64_t)nsamps + guard;
  nr_rf_atomic_store(&st->tx_window_start_ts, start_ts);
  uint64_t cur_end = nr_rf_atomic_load(&st->tx_window_end_ts);
  while (end_ts > cur_end) {
    if (nr_rf_atomic_cas(&st->tx_window_end_ts, &cur_end, end_ts))
      break;
  }
  nr_rf_atomic_fetch_add(&st->tx_blank_events, 1ULL);
}

/* Lock-free, zero-alloc RX half-duplex blanking hook (zeros overlapping c16_t IQ samples) */
static inline int nr_ue_rf_blanking_on_rx(nr_ue_rf_blanking_state_t *st,
                                          uint64_t rx_ts,
                                          void **samples_void,
                                          int nb_ant,
                                          int nsamps)
{
  if (!st || nsamps <= 0)
    return 0;
  nr_rf_atomic_fetch_add(&st->rx_calls, 1ULL);
  if (!nr_rf_atomic_load(&st->enabled) || !samples_void || nb_ant <= 0)
    return 0;

  const uint64_t win_end = nr_rf_atomic_load(&st->tx_window_end_ts);
  const uint64_t win_start = nr_rf_atomic_load(&st->tx_window_start_ts);
  const uint64_t rx_end = rx_ts + (uint64_t)nsamps;
  if (win_end <= win_start || rx_end <= win_start || rx_ts >= win_end)
    return 0;

  const uint64_t ov_start = (rx_ts > win_start) ? rx_ts : win_start;
  const uint64_t ov_end = (rx_end < win_end) ? rx_end : win_end;
  if (ov_end <= ov_start)
    return 0;

  const int offset = (int)(ov_start - rx_ts);
  const int count = (int)(ov_end - ov_start);
  for (int ant = 0; ant < nb_ant; ant++) {
    if (samples_void[ant]) {
      uint8_t *base = (uint8_t *)samples_void[ant];
      memset(base + ((size_t)offset * 4u), 0, (size_t)count * 4u);
    }
  }
  nr_rf_atomic_fetch_add(&st->rx_blanked_calls, 1ULL);
  nr_rf_atomic_fetch_add(&st->rx_blanked_samples, (uint64_t)count);
  return count;
}

#endif /* NR_UE_RF_BLANKING_H_ */
