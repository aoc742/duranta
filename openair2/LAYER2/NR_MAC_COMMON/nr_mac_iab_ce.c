/*
 * SPDX-License-Identifier: LicenseRef-CSSL-1.0
 */

#include "nr_mac_iab_ce.h"

#include <string.h>

static uint16_t popcount_u8(uint8_t v)
{
  uint16_t c = 0;
  for (uint8_t b = 0; b < 8u; b++) {
    c += (uint16_t)((v >> b) & 1u);
  }
  return c;
}

int nr_mac_pack_elcid2_subheader(uint8_t *out, uint32_t bh_lcid, uint16_t sdu_len)
{
  if (!out || !nr_mac_is_bh_elcid(bh_lcid) || sdu_len == 0u) {
    return -1;
  }

  const uint16_t wire_elcid = (uint16_t)(bh_lcid - NR_BH_ELCID_BASE);
  out[1] = (uint8_t)((wire_elcid >> 8) & 0xFFu);
  out[2] = (uint8_t)(wire_elcid & 0xFFu);

  if (sdu_len <= 255u) {
    out[0] = DL_SCH_LCID_EXT_2_OCT; /* R=0, F=0, LCID=33 (0x21) */
    out[3] = (uint8_t)sdu_len;
    return 4;
  }

  out[0] = (uint8_t)(0x40u | DL_SCH_LCID_EXT_2_OCT); /* R=0, F=1, LCID=33 (0x61) */
  out[3] = (uint8_t)((sdu_len >> 8) & 0xFFu);
  out[4] = (uint8_t)(sdu_len & 0xFFu);
  return 5;
}

int nr_mac_unpack_elcid2_subheader(const uint8_t *in,
                                   size_t rem,
                                   uint32_t *out_bh_lcid,
                                   uint16_t *out_sdu_len,
                                   uint16_t *out_hdr_len)
{
  if (!in || !out_bh_lcid || !out_sdu_len || !out_hdr_len || rem < 4u) {
    return -1;
  }

  if ((in[0] & 0x3Fu) != DL_SCH_LCID_EXT_2_OCT) {
    return -1;
  }

  const bool f_bit = (in[0] & 0x40u) != 0u;
  const uint16_t hdr_len = f_bit ? 5u : 4u;
  if (rem < hdr_len) {
    return -1;
  }

  const uint16_t wire_elcid = (uint16_t)(((uint16_t)in[1] << 8) | in[2]);
  const uint16_t sdu_len = f_bit ? (uint16_t)(((uint16_t)in[3] << 8) | in[4]) : (uint16_t)in[3];

  if (sdu_len == 0u || rem < (size_t)hdr_len + (size_t)sdu_len) {
    return -1;
  }

  *out_bh_lcid = (uint32_t)NR_BH_ELCID_BASE + (uint32_t)wire_elcid;
  *out_sdu_len = sdu_len;
  *out_hdr_len = hdr_len;
  return (int)hdr_len;
}

int nr_mac_pack_elcid1_fixed_subheader(uint8_t out[2], uint8_t elcid)
{
  if (!out) {
    return -1;
  }
  out[0] = DL_SCH_LCID_EXT_1_OCT; /* 0x22 */
  out[1] = elcid;
  return 2;
}

int nr_mac_pack_elcid1_var_subheader(uint8_t *out, uint8_t elcid, uint16_t len)
{
  if (!out || len == 0u) {
    return -1;
  }
  out[1] = elcid;
  if (len <= 255u) {
    out[0] = DL_SCH_LCID_EXT_1_OCT; /* 0x22 */
    out[2] = (uint8_t)len;
    return 3;
  }
  out[0] = (uint8_t)(0x40u | DL_SCH_LCID_EXT_1_OCT); /* 0x62 */
  out[2] = (uint8_t)((len >> 8) & 0xFFu);
  out[3] = (uint8_t)(len & 0xFFu);
  return 4;
}

int nr_mac_unpack_elcid1_subheader(const uint8_t *in,
                                   size_t rem,
                                   bool is_var_len,
                                   uint8_t *out_elcid,
                                   uint16_t *out_len,
                                   uint16_t *out_hdr_len)
{
  if (!in || !out_elcid || !out_hdr_len || rem < 2u) {
    return -1;
  }
  if ((in[0] & 0x3Fu) != DL_SCH_LCID_EXT_1_OCT) {
    return -1;
  }

  *out_elcid = in[1];
  if (!is_var_len) {
    *out_hdr_len = 2u;
    if (out_len) {
      *out_len = 0u;
    }
    return 2;
  }

  const bool f_bit = (in[0] & 0x40u) != 0u;
  const uint16_t hdr_len = f_bit ? 4u : 3u;
  if (rem < hdr_len) {
    return -1;
  }

  const uint16_t len = f_bit ? (uint16_t)(((uint16_t)in[2] << 8) | in[3]) : (uint16_t)in[2];
  if (len == 0u || rem < (size_t)hdr_len + (size_t)len) {
    return -1;
  }

  if (out_len) {
    *out_len = len;
  }
  *out_hdr_len = hdr_len;
  return (int)hdr_len;
}

int nr_mac_pack_timing_delta_ce(uint8_t out[2], uint16_t t_delta)
{
  if (!out || t_delta > 1199u) {
    return -1;
  }
  out[0] = (uint8_t)((t_delta >> 3) & 0xFFu);
  out[1] = (uint8_t)((t_delta & 0x07u) << 5);
  return 2;
}

int nr_mac_unpack_timing_delta_ce(const uint8_t *in, size_t len, uint16_t *out_t_delta)
{
  if (!in || !out_t_delta || len < 2u) {
    return -1;
  }
  const uint16_t t_delta = (uint16_t)(((uint16_t)in[0] << 3) | ((in[1] >> 5) & 0x07u));
  if (t_delta > 1199u) {
    return -1;
  }
  *out_t_delta = t_delta;
  return 2;
}

int nr_mac_pack_case7_ta_offset_ce(uint8_t out[2], uint16_t t_offset_2)
{
  if (!out || t_offset_2 > 1199u) {
    return -1;
  }
  out[0] = (uint8_t)((t_offset_2 >> 3) & 0xFFu);
  out[1] = (uint8_t)((t_offset_2 & 0x07u) << 5);
  return 2;
}

int nr_mac_unpack_case7_ta_offset_ce(const uint8_t *in, size_t len, uint16_t *out_t_offset_2)
{
  if (!in || !out_t_offset_2 || len < 2u) {
    return -1;
  }
  const uint16_t t_offset_2 = (uint16_t)(((uint16_t)in[0] << 3) | ((in[1] >> 5) & 0x07u));
  if (t_offset_2 > 1199u) {
    return -1;
  }
  *out_t_offset_2 = t_offset_2;
  return 2;
}

int nr_mac_pack_guard_symbols_ce(uint8_t out[4], uint8_t serving_cell_id, uint8_t scs, const uint8_t nmb_gs[8])
{
  if (!out || !nmb_gs || serving_cell_id > 31u || scs > 3u) {
    return -1;
  }
  for (int i = 0; i < 8; i++) {
    if (nmb_gs[i] > 4u) {
      return -1;
    }
  }

  out[0] = (uint8_t)(((serving_cell_id & 0x1Fu) << 2) | (scs & 0x03u));
  out[1] = (uint8_t)(((nmb_gs[0] & 0x07u) << 5) | ((nmb_gs[1] & 0x07u) << 2) | ((nmb_gs[2] >> 1) & 0x03u));
  out[2] = (uint8_t)(((nmb_gs[2] & 0x01u) << 7) | ((nmb_gs[3] & 0x07u) << 4) | ((nmb_gs[4] & 0x07u) << 1)
                     | ((nmb_gs[5] >> 2) & 0x01u));
  out[3] = (uint8_t)(((nmb_gs[5] & 0x03u) << 6) | ((nmb_gs[6] & 0x07u) << 3) | (nmb_gs[7] & 0x07u));
  return 4;
}

int nr_mac_unpack_guard_symbols_ce(const uint8_t *in,
                                   size_t len,
                                   uint8_t *out_serving_cell_id,
                                   uint8_t *out_scs,
                                   uint8_t out_nmb_gs[8])
{
  if (!in || !out_serving_cell_id || !out_scs || !out_nmb_gs || len < 4u) {
    return -1;
  }

  uint8_t gs[8];
  gs[0] = (uint8_t)((in[1] >> 5) & 0x07u);
  gs[1] = (uint8_t)((in[1] >> 2) & 0x07u);
  gs[2] = (uint8_t)(((in[1] & 0x03u) << 1) | ((in[2] >> 7) & 0x01u));
  gs[3] = (uint8_t)((in[2] >> 4) & 0x07u);
  gs[4] = (uint8_t)((in[2] >> 1) & 0x07u);
  gs[5] = (uint8_t)(((in[2] & 0x01u) << 2) | ((in[3] >> 6) & 0x03u));
  gs[6] = (uint8_t)((in[3] >> 3) & 0x07u);
  gs[7] = (uint8_t)(in[3] & 0x07u);

  for (int i = 0; i < 8; i++) {
    if (gs[i] > 4u) {
      return -1;
    }
  }

  *out_serving_cell_id = (uint8_t)((in[0] >> 2) & 0x1Fu);
  *out_scs = (uint8_t)(in[0] & 0x03u);
  memcpy(out_nmb_gs, gs, sizeof(gs));
  return 4;
}

int nr_mac_pack_preemptive_bsr_ce(uint8_t *out, size_t out_cap, uint8_t lcg_bitmap, const uint8_t bs_levels[8])
{
  if (!out || !bs_levels) {
    return -1;
  }
  const size_t k = popcount_u8(lcg_bitmap);
  if (out_cap < 1u + k) {
    return -1;
  }

  out[0] = lcg_bitmap;
  size_t pos = 1u;
  for (uint8_t i = 0; i < 8u; i++) {
    if ((lcg_bitmap >> i) & 1u) {
      out[pos++] = bs_levels[i];
    }
  }
  return (int)pos;
}

int nr_mac_unpack_preemptive_bsr_ce(const uint8_t *in, size_t len, uint8_t *out_lcg_bitmap, uint8_t out_bs_levels[8])
{
  if (!in || !out_lcg_bitmap || !out_bs_levels || len < 1u) {
    return -1;
  }

  const uint8_t bmp = in[0];
  const size_t k = popcount_u8(bmp);
  if (len != 1u + k) {
    return -1;
  }

  memset(out_bs_levels, 0, 8u);
  size_t pos = 1u;
  for (uint8_t i = 0; i < 8u; i++) {
    if ((bmp >> i) & 1u) {
      out_bs_levels[i] = in[pos++];
    }
  }
  *out_lcg_bitmap = bmp;
  return (int)pos;
}

int nr_mac_pack_ext_long_bsr_ce(uint8_t *out, size_t out_cap, const uint8_t lcg_bitmap[32], const uint8_t bs_levels[256])
{
  if (!out || !lcg_bitmap || !bs_levels) {
    return -1;
  }

  size_t k = 0;
  for (size_t i = 0; i < 32u; i++) {
    k += popcount_u8(lcg_bitmap[i]);
  }
  if (out_cap < 32u + k) {
    return -1;
  }

  memcpy(out, lcg_bitmap, 32u);
  size_t pos = 32u;
  for (size_t lcg = 0; lcg < 256u; lcg++) {
    if ((lcg_bitmap[lcg / 8u] >> (lcg % 8u)) & 1u) {
      out[pos++] = bs_levels[lcg];
    }
  }
  return (int)pos;
}

int nr_mac_unpack_ext_long_bsr_ce(uint8_t elcid,
                                  const uint8_t *in,
                                  size_t len,
                                  uint8_t out_lcg_bitmap[32],
                                  uint8_t out_bs_levels[256])
{
  if (!in || !out_lcg_bitmap || !out_bs_levels) {
    return -1;
  }

  if (elcid == UL_SCH_ELCID_EXT_SHORT_TRUNC_BSR || elcid == UL_SCH_ELCID_EXT_SHORT_BSR) {
    return -1;
  }
  if (elcid != UL_SCH_ELCID_EXT_LONG_TRUNC_BSR && elcid != UL_SCH_ELCID_EXT_LONG_BSR
      && elcid != UL_SCH_ELCID_EXT_PREEMPTIVE_BSR) {
    return -1;
  }
  if (len < 32u) {
    return -1;
  }

  size_t k = 0;
  for (size_t i = 0; i < 32u; i++) {
    k += popcount_u8(in[i]);
  }

  if (elcid == UL_SCH_ELCID_EXT_LONG_TRUNC_BSR) {
    if (len > 32u + k) {
      return -1;
    }
  } else {
    if (len != 32u + k) {
      return -1;
    }
  }

  memcpy(out_lcg_bitmap, in, 32u);
  memset(out_bs_levels, 0, 256u);
  size_t pos = 32u;
  for (size_t lcg = 0; lcg < 256u && pos < len; lcg++) {
    if ((in[lcg / 8u] >> (lcg % 8u)) & 1u) {
      out_bs_levels[lcg] = in[pos++];
    }
  }
  return (int)len;
}

int nr_mac_pack_ext_short_bsr_ce(uint8_t out[2], uint8_t ext_lcg_id, uint8_t bs_level)
{
  if (!out) {
    return -1;
  }
  out[0] = ext_lcg_id;
  out[1] = bs_level;
  return 2;
}

int nr_mac_unpack_ext_short_bsr_ce(const uint8_t *in, size_t len, uint8_t *out_ext_lcg_id, uint8_t *out_bs_level)
{
  if (!in || !out_ext_lcg_id || !out_bs_level || len < 2u) {
    return -1;
  }
  *out_ext_lcg_id = in[0];
  *out_bs_level = in[1];
  return 2;
}

size_t nr_mac_ext_long_trunc_bsr_max_entries(size_t padding_len)
{
  /* 1-oct eLCID variable CE subheader is 3B (F=0) for CE len <= 255 (<= 223 LCGs)
     and 4B (F=1) for CE len >= 256 (>= 224 LCGs).
     At padding_len == 259, 224 LCGs would need 4 + 32 + 224 = 260 > 259, so cap at 223 (F=0, 258B). */
  if (padding_len < 36u) {
    return 0u;
  }
  if (padding_len <= 258u) {
    return padding_len - 35u;
  }
  if (padding_len == 259u) {
    return 223u;
  }
  const size_t max_entries = padding_len - 36u;
  return max_entries > (size_t)NR_MAX_IAB_LCGID ? (size_t)NR_MAX_IAB_LCGID : max_entries;
}
