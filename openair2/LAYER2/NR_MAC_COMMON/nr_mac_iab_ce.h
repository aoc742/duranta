/*
 * SPDX-License-Identifier: LicenseRef-CSSL-1.0
 */

#ifndef __LAYER2_NR_MAC_IAB_CE_H__
#define __LAYER2_NR_MAC_IAB_CE_H__

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "nr_mac.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
  uint16_t t_delta; /* 0..1199 */
} nr_mac_iab_timing_delta_ce_t;

typedef struct {
  uint16_t t_offset_2; /* 0..1199 */
} nr_mac_iab_case7_ta_offset_ce_t;

typedef struct {
  uint8_t serving_cell_id; /* 0..31 */
  uint8_t scs;             /* 0..3: 15, 30, 60, 120 kHz */
  uint8_t nmb_gs[8];       /* each 0..4; 5..7 reserved */
} nr_mac_iab_guard_symbols_ce_t;

typedef struct {
  uint8_t lcg_bitmap;
  uint8_t bs_levels[8];
} nr_mac_iab_preemptive_bsr_ce_t;

typedef struct {
  uint8_t elcid; /* 246, 248, or 249 */
  uint8_t lcg_bitmap[32];
  uint8_t bs_levels[NR_MAX_IAB_LCGID];
} nr_mac_iab_ext_bsr_ce_t;

static inline bool nr_mac_is_bh_elcid(uint32_t lcid)
{
  return lcid >= NR_BH_ELCID_BASE && lcid <= NR_BH_ELCID_MAX;
}

static inline uint8_t nr_mac_elcid2_subheader_size(uint16_t sdu_len)
{
  return sdu_len < 256u ? 4u : 5u;
}

int nr_mac_pack_elcid2_subheader(uint8_t *out, uint32_t bh_lcid, uint16_t sdu_len);
int nr_mac_unpack_elcid2_subheader(const uint8_t *in,
                                   size_t rem,
                                   uint32_t *out_bh_lcid,
                                   uint16_t *out_sdu_len,
                                   uint16_t *out_hdr_len);

int nr_mac_pack_elcid1_fixed_subheader(uint8_t out[2], uint8_t elcid);
int nr_mac_pack_elcid1_var_subheader(uint8_t *out, uint8_t elcid, uint16_t len);
int nr_mac_unpack_elcid1_subheader(const uint8_t *in,
                                   size_t rem,
                                   bool is_var_len,
                                   uint8_t *out_elcid,
                                   uint16_t *out_len,
                                   uint16_t *out_hdr_len);

int nr_mac_pack_timing_delta_ce(uint8_t out[2], uint16_t t_delta);
int nr_mac_unpack_timing_delta_ce(const uint8_t *in, size_t len, uint16_t *out_t_delta);

int nr_mac_pack_case7_ta_offset_ce(uint8_t out[2], uint16_t t_offset_2);
int nr_mac_unpack_case7_ta_offset_ce(const uint8_t *in, size_t len, uint16_t *out_t_offset_2);

int nr_mac_pack_guard_symbols_ce(uint8_t out[4], uint8_t serving_cell_id, uint8_t scs, const uint8_t nmb_gs[8]);
int nr_mac_unpack_guard_symbols_ce(const uint8_t *in,
                                   size_t len,
                                   uint8_t *out_serving_cell_id,
                                   uint8_t *out_scs,
                                   uint8_t out_nmb_gs[8]);

int nr_mac_pack_preemptive_bsr_ce(uint8_t *out, size_t out_cap, uint8_t lcg_bitmap, const uint8_t bs_levels[8]);
int nr_mac_unpack_preemptive_bsr_ce(const uint8_t *in, size_t len, uint8_t *out_lcg_bitmap, uint8_t out_bs_levels[8]);

int nr_mac_pack_ext_long_bsr_ce(uint8_t *out, size_t out_cap, const uint8_t lcg_bitmap[32], const uint8_t bs_levels[256]);
int nr_mac_unpack_ext_long_bsr_ce(uint8_t elcid,
                                  const uint8_t *in,
                                  size_t len,
                                  uint8_t out_lcg_bitmap[32],
                                  uint8_t out_bs_levels[256]);

int nr_mac_pack_ext_short_bsr_ce(uint8_t out[2], uint8_t ext_lcg_id, uint8_t bs_level);
int nr_mac_unpack_ext_short_bsr_ce(const uint8_t *in, size_t len, uint8_t *out_ext_lcg_id, uint8_t *out_bs_level);
size_t nr_mac_ext_long_trunc_bsr_max_entries(size_t padding_len);

#ifdef __cplusplus
}
#endif

#endif /* __LAYER2_NR_MAC_IAB_CE_H__ */
