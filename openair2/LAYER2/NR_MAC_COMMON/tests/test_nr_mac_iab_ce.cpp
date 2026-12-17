/*
 * SPDX-License-Identifier: LicenseRef-CSSL-1.0
 */

#include "gtest/gtest.h"

#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

extern "C" {
#include "common/utils/LOG/log.h"
#include "openair2/LAYER2/NR_MAC_COMMON/nr_mac.h"
#include "openair2/LAYER2/NR_MAC_COMMON/nr_mac_iab_ce.h"
}

namespace {

std::vector<uint8_t> hex_to_bytes(const std::string &hex)
{
  std::vector<uint8_t> out;
  EXPECT_EQ(hex.size() % 2u, 0u);
  out.reserve(hex.size() / 2u);
  for (size_t i = 0; i < hex.size(); i += 2) {
    unsigned int b = 0;
    EXPECT_EQ(sscanf(hex.c_str() + i, "%2x", &b), 1);
    out.push_back(static_cast<uint8_t>(b));
  }
  return out;
}

std::string bytes_to_hex(const uint8_t *data, size_t len)
{
  std::string out;
  out.reserve(len * 2u);
  char buf[4];
  for (size_t i = 0; i < len; ++i) {
    snprintf(buf, sizeof(buf), "%02x", data[i]);
    out += buf;
  }
  return out;
}

std::string repeat_hex(const char *byte_hex, size_t count)
{
  std::string out;
  out.reserve(count * 2u);
  for (size_t i = 0; i < count; ++i) {
    out += byte_hex;
  }
  return out;
}

// Canonical TS 38.321 golden vectors matching SPEC_PHASE2.md §3.4 & docs/iab/test_vectors/mac_elcid_ces.json
TEST(nr_mac_iab_ce, golden_vectors_2oct_elcid_subheaders)
{
  // 1. bh_sdu_min_elcid_f0: ext_lcid=320 (wire=0x0000), payload "deadbeef" (4B) -> "21000004deadbeef"
  {
    const std::string expected_hex = "21000004deadbeef";
    uint8_t buf[8] = {0};
    const int hdr_len = nr_mac_pack_elcid2_subheader(buf, 320u, 4u);
    ASSERT_EQ(hdr_len, 4);
    buf[4] = 0xde;
    buf[5] = 0xad;
    buf[6] = 0xbe;
    buf[7] = 0xef;
    EXPECT_EQ(bytes_to_hex(buf, sizeof(buf)), expected_hex);

    uint32_t out_lcid = 0;
    uint16_t out_sdu_len = 0;
    uint16_t out_hdr_len = 0;
    ASSERT_EQ(nr_mac_unpack_elcid2_subheader(buf, sizeof(buf), &out_lcid, &out_sdu_len, &out_hdr_len), 4);
    EXPECT_EQ(out_lcid, 320u);
    EXPECT_EQ(out_sdu_len, 4u);
    EXPECT_EQ(out_hdr_len, 4u);

    // R bit ignored on RX
    buf[0] |= 0x80u;
    ASSERT_EQ(nr_mac_unpack_elcid2_subheader(buf, sizeof(buf), &out_lcid, &out_sdu_len, &out_hdr_len), 4);
    EXPECT_EQ(out_lcid, 320u);
    EXPECT_EQ(out_sdu_len, 4u);
  }

  // 2. bh_sdu_max_elcid_f1: ext_lcid=65855 (wire=0xFFFF), 300B pattern (0xAA x 300) -> "61ffff012c" + 300x"aa"
  {
    const std::string expected_hex = "61ffff012c" + repeat_hex("aa", 300);
    std::vector<uint8_t> buf(5u + 300u, 0xAAu);
    const int hdr_len = nr_mac_pack_elcid2_subheader(buf.data(), 65855u, 300u);
    ASSERT_EQ(hdr_len, 5);
    EXPECT_EQ(bytes_to_hex(buf.data(), buf.size()), expected_hex);

    uint32_t out_lcid = 0;
    uint16_t out_sdu_len = 0;
    uint16_t out_hdr_len = 0;
    ASSERT_EQ(nr_mac_unpack_elcid2_subheader(buf.data(), buf.size(), &out_lcid, &out_sdu_len, &out_hdr_len), 5);
    EXPECT_EQ(out_lcid, 65855u);
    EXPECT_EQ(out_sdu_len, 300u);
    EXPECT_EQ(out_hdr_len, 5u);
  }

  // 3. bh_sdu_mid_elcid_f0_255: ext_lcid=1000 (wire=0x02a8), 255B pattern -> "2102a8ff" + 255x"55"
  {
    const std::string expected_hex = "2102a8ff" + repeat_hex("55", 255);
    std::vector<uint8_t> buf(4u + 255u, 0x55u);
    const int hdr_len = nr_mac_pack_elcid2_subheader(buf.data(), 1000u, 255u);
    ASSERT_EQ(hdr_len, 4);
    EXPECT_EQ(bytes_to_hex(buf.data(), buf.size()), expected_hex);

    uint32_t out_lcid = 0;
    uint16_t out_sdu_len = 0;
    uint16_t out_hdr_len = 0;
    ASSERT_EQ(nr_mac_unpack_elcid2_subheader(buf.data(), buf.size(), &out_lcid, &out_sdu_len, &out_hdr_len), 4);
    EXPECT_EQ(out_lcid, 1000u);
    EXPECT_EQ(out_sdu_len, 255u);
    EXPECT_EQ(out_hdr_len, 4u);
  }

  // Boundary checks on pack_elcid2_subheader
  uint8_t dummy[8] = {0};
  EXPECT_LT(nr_mac_pack_elcid2_subheader(dummy, 319u, 10u), 0);
  EXPECT_LT(nr_mac_pack_elcid2_subheader(dummy, 65856u, 10u), 0);
  EXPECT_LT(nr_mac_pack_elcid2_subheader(dummy, 320u, 0u), 0);
}

TEST(nr_mac_iab_ce, golden_vectors_timing_delta_and_guard_symbols)
{
  // 4. dl_ce_timing_delta_0: T_delta=0 -> "22ff0000"
  {
    uint8_t subpdu[4] = {0};
    ASSERT_EQ(nr_mac_pack_elcid1_fixed_subheader(subpdu, DL_SCH_ELCID_TIMING_DELTA), 2);
    ASSERT_EQ(nr_mac_pack_timing_delta_ce(subpdu + 2, 0u), 2);
    EXPECT_EQ(bytes_to_hex(subpdu, sizeof(subpdu)), "22ff0000");

    uint8_t elcid = 0;
    uint16_t hdr_len = 0;
    ASSERT_EQ(nr_mac_unpack_elcid1_subheader(subpdu, sizeof(subpdu), false, &elcid, nullptr, &hdr_len), 2);
    EXPECT_EQ(elcid, DL_SCH_ELCID_TIMING_DELTA);
    uint16_t td = 9999u;
    ASSERT_EQ(nr_mac_unpack_timing_delta_ce(subpdu + hdr_len, sizeof(subpdu) - hdr_len, &td), 2);
    EXPECT_EQ(td, 0u);
  }

  // 5. dl_ce_timing_delta_1199: T_delta=1199 (0x4AF) -> "22ff95e0"
  {
    uint8_t subpdu[4] = {0};
    ASSERT_EQ(nr_mac_pack_elcid1_fixed_subheader(subpdu, DL_SCH_ELCID_TIMING_DELTA), 2);
    ASSERT_EQ(nr_mac_pack_timing_delta_ce(subpdu + 2, 1199u), 2);
    EXPECT_EQ(bytes_to_hex(subpdu, sizeof(subpdu)), "22ff95e0");

    uint16_t td = 0u;
    ASSERT_EQ(nr_mac_unpack_timing_delta_ce(subpdu + 2, 2, &td), 2);
    EXPECT_EQ(td, 1199u);

    // R bits [4..0] in second octet ignored on RX
    subpdu[3] |= 0x1Fu;
    ASSERT_EQ(nr_mac_unpack_timing_delta_ce(subpdu + 2, 2, &td), 2);
    EXPECT_EQ(td, 1199u);
  }

  // 5b. dl_ce_case7_ta_offset (elcid=242 / 0xF2): T_offset,2 = 0 ("22f20000"), 552 ("22f24500"), 1199 ("22f295e0")
  {
    struct Case7Vec {
      uint16_t val;
      const char *hex;
    };
    const Case7Vec vecs[] = {
        {0u, "22f20000"},
        {552u, "22f24500"},
        {1199u, "22f295e0"},
    };
    for (const auto &v : vecs) {
      uint8_t subpdu[4] = {0};
      ASSERT_EQ(nr_mac_pack_elcid1_fixed_subheader(subpdu, DL_SCH_ELCID_CASE7_TA_OFFSET), 2);
      ASSERT_EQ(nr_mac_pack_case7_ta_offset_ce(subpdu + 2, v.val), 2);
      EXPECT_EQ(bytes_to_hex(subpdu, sizeof(subpdu)), v.hex);

      uint8_t elcid = 0;
      uint16_t hdr_len = 0;
      ASSERT_EQ(nr_mac_unpack_elcid1_subheader(subpdu, sizeof(subpdu), false, &elcid, nullptr, &hdr_len), 2);
      EXPECT_EQ(elcid, DL_SCH_ELCID_CASE7_TA_OFFSET);
      uint16_t toff = 9999u;
      ASSERT_EQ(nr_mac_unpack_case7_ta_offset_ce(subpdu + hdr_len, sizeof(subpdu) - hdr_len, &toff), 2);
      EXPECT_EQ(toff, v.val);

      subpdu[3] |= 0x1Fu;
      ASSERT_EQ(nr_mac_unpack_case7_ta_offset_ce(subpdu + hdr_len, sizeof(subpdu) - hdr_len, &toff), 2);
      EXPECT_EQ(toff, v.val);
    }
    uint8_t out[2] = {0};
    EXPECT_LT(nr_mac_pack_case7_ta_offset_ce(out, 1200u), 0);
    EXPECT_LT(nr_mac_pack_case7_ta_offset_ce(nullptr, 0u), 0);
    const auto bad_c7 = hex_to_bytes("22f2f000");
    uint16_t toff = 0;
    EXPECT_LT(nr_mac_unpack_case7_ta_offset_ce(bad_c7.data() + 2, bad_c7.size() - 2, &toff), 0);
    EXPECT_LT(nr_mac_unpack_case7_ta_offset_ce(bad_c7.data() + 2, 1, &toff), 0);
  }

  // 6. dl_ce_provided_guard_symbols: cell_id=5, scs=1, nmb_gs={1,2,3,4,0,1,2,3} -> "22fe1529c053"
  {
    const uint8_t gs[8] = {1, 2, 3, 4, 0, 1, 2, 3};
    uint8_t subpdu[6] = {0};
    ASSERT_EQ(nr_mac_pack_elcid1_fixed_subheader(subpdu, DL_SCH_ELCID_PROVIDED_GUARD_SYMBOLS), 2);
    ASSERT_EQ(nr_mac_pack_guard_symbols_ce(subpdu + 2, 5u, 1u, gs), 4);
    EXPECT_EQ(bytes_to_hex(subpdu, sizeof(subpdu)), "22fe1529c053");

    uint8_t cell_id = 0, scs = 0;
    uint8_t dec_gs[8] = {0};
    ASSERT_EQ(nr_mac_unpack_guard_symbols_ce(subpdu + 2, 4, &cell_id, &scs, dec_gs), 4);
    EXPECT_EQ(cell_id, 5u);
    EXPECT_EQ(scs, 1u);
    for (int i = 0; i < 8; ++i) {
      EXPECT_EQ(dec_gs[i], gs[i]);
    }
  }

  // 7. ul_ce_desired_guard_symbols: cell_id=5, scs=1, nmb_gs={1,2,3,4,0,1,2,3} -> "22fe1529c053"
  {
    const uint8_t gs[8] = {1, 2, 3, 4, 0, 1, 2, 3};
    uint8_t subpdu[6] = {0};
    ASSERT_EQ(nr_mac_pack_elcid1_fixed_subheader(subpdu, UL_SCH_ELCID_DESIRED_GUARD_SYMBOLS), 2);
    ASSERT_EQ(nr_mac_pack_guard_symbols_ce(subpdu + 2, 5u, 1u, gs), 4);
    EXPECT_EQ(bytes_to_hex(subpdu, sizeof(subpdu)), "22fe1529c053");
  }
}

TEST(nr_mac_iab_ce, golden_vectors_preemptive_and_extended_bsr)
{
  // 8. ul_ce_preemptive_bsr_lcg_1_5: LCG 1 (bs=42), LCG 5 (bs=128) -> "22ff03222a80"
  {
    uint8_t bs_levels[8] = {0};
    bs_levels[1] = 42u;
    bs_levels[5] = 128u;
    const uint8_t bitmap = static_cast<uint8_t>((1u << 1) | (1u << 5));
    uint8_t ce_buf[16] = {0};
    const int ce_len = nr_mac_pack_preemptive_bsr_ce(ce_buf, sizeof(ce_buf), bitmap, bs_levels);
    ASSERT_EQ(ce_len, 3);

    uint8_t subpdu[19] = {0};
    const int hdr_len = nr_mac_pack_elcid1_var_subheader(subpdu, UL_SCH_ELCID_PREEMPTIVE_BSR, static_cast<uint16_t>(ce_len));
    ASSERT_EQ(hdr_len, 3);
    memcpy(subpdu + hdr_len, ce_buf, static_cast<size_t>(ce_len));
    EXPECT_EQ(bytes_to_hex(subpdu, static_cast<size_t>(hdr_len + ce_len)), "22ff03222a80");

    uint8_t elcid = 0;
    uint16_t vlen = 0, uhdr = 0;
    ASSERT_EQ(nr_mac_unpack_elcid1_subheader(subpdu, static_cast<size_t>(hdr_len + ce_len), true, &elcid, &vlen, &uhdr), 3);
    EXPECT_EQ(elcid, UL_SCH_ELCID_PREEMPTIVE_BSR);
    EXPECT_EQ(vlen, 3u);

    uint8_t dec_bmp = 0;
    uint8_t dec_bs[8] = {0};
    ASSERT_EQ(nr_mac_unpack_preemptive_bsr_ce(subpdu + uhdr, vlen, &dec_bmp, dec_bs), 3);
    EXPECT_EQ(dec_bmp, 0x22u);
    EXPECT_EQ(dec_bs[1], 42u);
    EXPECT_EQ(dec_bs[5], 128u);
  }

  // 9. ul_ce_ext_long_bsr_lcg_200: LCG 200 (byte 25 bit 0 -> 0x01, bs=99) -> "22f821" + 25x"00" + "01" + 6x"00" + "63"
  {
    const std::string expected_hex = "22f821" + repeat_hex("00", 25) + "01" + repeat_hex("00", 6) + "63";
    uint8_t bmp[32] = {0};
    uint8_t bs[NR_MAX_IAB_LCGID] = {0};
    bmp[200u / 8u] |= static_cast<uint8_t>(1u << (200u % 8u));
    bs[200] = 99u;

    uint8_t ce_buf[300] = {0};
    const int ce_len = nr_mac_pack_ext_long_bsr_ce(ce_buf, sizeof(ce_buf), bmp, bs);
    ASSERT_EQ(ce_len, 33);

    uint8_t subpdu[304] = {0};
    const int hdr_len = nr_mac_pack_elcid1_var_subheader(subpdu, UL_SCH_ELCID_EXT_LONG_BSR, static_cast<uint16_t>(ce_len));
    ASSERT_EQ(hdr_len, 3);
    memcpy(subpdu + hdr_len, ce_buf, static_cast<size_t>(ce_len));
    EXPECT_EQ(bytes_to_hex(subpdu, static_cast<size_t>(hdr_len + ce_len)), expected_hex);

    uint8_t elcid = 0;
    uint16_t vlen = 0, uhdr = 0;
    ASSERT_EQ(nr_mac_unpack_elcid1_subheader(subpdu, static_cast<size_t>(hdr_len + ce_len), true, &elcid, &vlen, &uhdr), 3);
    EXPECT_EQ(elcid, UL_SCH_ELCID_EXT_LONG_BSR);
    EXPECT_EQ(vlen, 33u);

    uint8_t dec_bmp[32] = {0};
    uint8_t dec_bs[NR_MAX_IAB_LCGID] = {0};
    ASSERT_EQ(nr_mac_unpack_ext_long_bsr_ce(elcid, subpdu + uhdr, vlen, dec_bmp, dec_bs), 33);
    EXPECT_EQ(dec_bmp[25], 0x01u);
    EXPECT_EQ(dec_bs[200], 99u);
  }

  // 10. ul_ce_ext_preemptive_bsr_256_f1: all 256 LCGs set (0xFF x 32 + 256B 0x10, 288B -> F=1) -> "62f90120" + 32x"ff" + 256x"10"
  {
    const std::string expected_hex = "62f90120" + repeat_hex("ff", 32) + repeat_hex("10", 256);
    uint8_t bmp[32];
    memset(bmp, 0xFF, sizeof(bmp));
    uint8_t bs[NR_MAX_IAB_LCGID];
    memset(bs, 0x10, sizeof(bs));

    uint8_t ce_buf[300] = {0};
    const int ce_len = nr_mac_pack_ext_long_bsr_ce(ce_buf, sizeof(ce_buf), bmp, bs);
    ASSERT_EQ(ce_len, 288);

    uint8_t subpdu[304] = {0};
    const int hdr_len =
        nr_mac_pack_elcid1_var_subheader(subpdu, UL_SCH_ELCID_EXT_PREEMPTIVE_BSR, static_cast<uint16_t>(ce_len));
    ASSERT_EQ(hdr_len, 4);
    memcpy(subpdu + hdr_len, ce_buf, static_cast<size_t>(ce_len));
    EXPECT_EQ(bytes_to_hex(subpdu, static_cast<size_t>(hdr_len + ce_len)), expected_hex);

    uint8_t elcid = 0;
    uint16_t vlen = 0, uhdr = 0;
    ASSERT_EQ(nr_mac_unpack_elcid1_subheader(subpdu, static_cast<size_t>(hdr_len + ce_len), true, &elcid, &vlen, &uhdr), 4);
    EXPECT_EQ(elcid, UL_SCH_ELCID_EXT_PREEMPTIVE_BSR);
    EXPECT_EQ(vlen, 288u);

    uint8_t dec_bmp[32] = {0};
    uint8_t dec_bs[NR_MAX_IAB_LCGID] = {0};
    ASSERT_EQ(nr_mac_unpack_ext_long_bsr_ce(elcid, subpdu + uhdr, vlen, dec_bmp, dec_bs), 288);
    for (int i = 0; i < 256; ++i) {
      EXPECT_EQ(dec_bs[i], 0x10u);
    }
  }

  // Extended Long Truncated BSR (246): L <= 32 + popcount is valid
  {
    uint8_t bmp[32] = {0};
    bmp[0] = 0x07u; /* 3 LCGs set */
    uint8_t payload[34] = {0};
    memcpy(payload, bmp, 32);
    payload[32] = 11u;
    payload[33] = 22u; /* truncated to 2 entries */

    uint8_t dec_bmp[32] = {0};
    uint8_t dec_bs[NR_MAX_IAB_LCGID] = {0};
    ASSERT_EQ(nr_mac_unpack_ext_long_bsr_ce(UL_SCH_ELCID_EXT_LONG_TRUNC_BSR, payload, sizeof(payload), dec_bmp, dec_bs), 34);
    EXPECT_EQ(dec_bs[0], 11u);
    EXPECT_EQ(dec_bs[1], 22u);
    EXPECT_EQ(dec_bs[2], 0u);
  }
}

TEST(nr_mac_iab_ce, malformed_negative_vectors)
{
  // 11a. Truncated / zero-length 2-oct eLCID ("2100", "61ffff01", "21000000", "21000005aabb")
  const char *bad_elcid2[] = {"2100", "61ffff01", "21000000", "21000005aabb"};
  for (const char *hex : bad_elcid2) {
    const auto wire = hex_to_bytes(hex);
    uint32_t out_lcid = 0;
    uint16_t out_sdu_len = 0;
    uint16_t out_hdr_len = 0;
    EXPECT_LT(nr_mac_unpack_elcid2_subheader(wire.data(), wire.size(), &out_lcid, &out_sdu_len, &out_hdr_len), 0)
        << "Expected rejection for " << hex;
  }

  // 11b. T_delta > 1199 ("22fff000")
  {
    const auto wire = hex_to_bytes("22fff000");
    uint16_t td = 0;
    EXPECT_LT(nr_mac_unpack_timing_delta_ce(wire.data() + 2, wire.size() - 2, &td), 0);
    EXPECT_LT(nr_mac_pack_timing_delta_ce(nullptr, 1200u), 0);
    uint8_t out[2];
    EXPECT_LT(nr_mac_pack_timing_delta_ce(out, 1200u), 0);
  }

  // 11c. Guard Symbols with NmbGS > 4 (Oct 1 = cell/scs, Oct 2 bits 7..5 = NmbGS1: 5=0xA0, 7=0xE0)
  {
    const auto prov_bad = hex_to_bytes("22fe00a00000");
    const auto des_bad = hex_to_bytes("22fe00e00000");
    uint8_t cell_id = 0, scs = 0;
    uint8_t gs[8] = {0};
    EXPECT_LT(nr_mac_unpack_guard_symbols_ce(prov_bad.data() + 2, prov_bad.size() - 2, &cell_id, &scs, gs), 0);
    EXPECT_LT(nr_mac_unpack_guard_symbols_ce(des_bad.data() + 2, des_bad.size() - 2, &cell_id, &scs, gs), 0);

    uint8_t bad_gs[8] = {5, 0, 0, 0, 0, 0, 0, 0};
    uint8_t out[4];
    EXPECT_LT(nr_mac_pack_guard_symbols_ce(out, 0, 0, bad_gs), 0);
  }

  // 11d. Truncated variable 8-LCG Pre-emptive BSR ("22ff01ff")
  {
    const auto wire = hex_to_bytes("22ff01ff");
    uint8_t elcid = 0;
    uint16_t vlen = 0, hdr = 0;
    ASSERT_EQ(nr_mac_unpack_elcid1_subheader(wire.data(), wire.size(), true, &elcid, &vlen, &hdr), 3);
    uint8_t bmp = 0;
    uint8_t bs[8] = {0};
    EXPECT_LT(nr_mac_unpack_preemptive_bsr_ce(wire.data() + hdr, vlen, &bmp, bs), 0);
  }

  // 11e. Malformed 256-LCG Extended BSR:
  // - L < 32 ("22f81f" + 31x"00")
  {
    const auto wire = hex_to_bytes("22f81f" + repeat_hex("00", 31));
    uint8_t elcid = 0;
    uint16_t vlen = 0, hdr = 0;
    ASSERT_EQ(nr_mac_unpack_elcid1_subheader(wire.data(), wire.size(), true, &elcid, &vlen, &hdr), 3);
    uint8_t bmp[32] = {0};
    uint8_t bs[NR_MAX_IAB_LCGID] = {0};
    EXPECT_LT(nr_mac_unpack_ext_long_bsr_ce(elcid, wire.data() + hdr, vlen, bmp, bs), 0);
  }
  // - L != 32 + popcount(bitmap) for 248 ("22f821" + 32x"00" + "00")
  {
    const auto wire = hex_to_bytes("22f821" + repeat_hex("00", 32) + "00");
    uint8_t elcid = 0;
    uint16_t vlen = 0, hdr = 0;
    ASSERT_EQ(nr_mac_unpack_elcid1_subheader(wire.data(), wire.size(), true, &elcid, &vlen, &hdr), 3);
    uint8_t bmp[32] = {0};
    uint8_t bs[NR_MAX_IAB_LCGID] = {0};
    EXPECT_LT(nr_mac_unpack_ext_long_bsr_ce(elcid, wire.data() + hdr, vlen, bmp, bs), 0);
  }
  // - L != 32 + popcount(bitmap) for 249:
  //   (a) subheader length L=257 exceeding remaining bytes ("62f90101" + 32x"ff" + "10") rejected at subheader check
  //   (b) subheader length L=33 ("22f921" + 32x"ff" + "10") rejected by unpack_ext_long_bsr_ce (popcount=256 != 1)
  {
    const auto wire_trunc = hex_to_bytes("62f90101" + repeat_hex("ff", 32) + "10");
    uint8_t elcid = 0;
    uint16_t vlen = 0, hdr = 0;
    EXPECT_LT(nr_mac_unpack_elcid1_subheader(wire_trunc.data(), wire_trunc.size(), true, &elcid, &vlen, &hdr), 0);

    const auto wire_mismatch = hex_to_bytes("22f921" + repeat_hex("ff", 32) + "10");
    ASSERT_EQ(nr_mac_unpack_elcid1_subheader(wire_mismatch.data(), wire_mismatch.size(), true, &elcid, &vlen, &hdr), 3);
    uint8_t bmp[32] = {0};
    uint8_t bs[NR_MAX_IAB_LCGID] = {0};
    EXPECT_LT(nr_mac_unpack_ext_long_bsr_ce(elcid, wire_mismatch.data() + hdr, vlen, bmp, bs), 0);
  }
  // - Non-variable 247 (EXTENDED_SHORT_BSR fixed 2B, "22f7052a") and 245 MUST NOT be decoded as 32B bitmap!
  {
    const auto wire = hex_to_bytes("22f7052a");
    uint8_t elcid = 0;
    uint16_t vlen = 0, hdr = 0;
    ASSERT_EQ(nr_mac_unpack_elcid1_subheader(wire.data(), wire.size(), false, &elcid, &vlen, &hdr), 2);
    EXPECT_EQ(elcid, UL_SCH_ELCID_EXT_SHORT_BSR);

    uint8_t bmp[32] = {0};
    uint8_t bs[NR_MAX_IAB_LCGID] = {0};
    EXPECT_LT(nr_mac_unpack_ext_long_bsr_ce(UL_SCH_ELCID_EXT_SHORT_BSR, wire.data() + hdr, wire.size() - hdr, bmp, bs), 0);
    EXPECT_LT(nr_mac_unpack_ext_long_bsr_ce(UL_SCH_ELCID_EXT_SHORT_TRUNC_BSR, wire.data() + hdr, wire.size() - hdr, bmp, bs), 0);

    uint8_t ext_lcg = 0, bs_lvl = 0;
    ASSERT_EQ(nr_mac_unpack_ext_short_bsr_ce(wire.data() + hdr, wire.size() - hdr, &ext_lcg, &bs_lvl), 2);
    EXPECT_EQ(ext_lcg, 5u);
    EXPECT_EQ(bs_lvl, 0x2au);
  }
}

TEST(nr_mac_iab_ce, ext_long_trunc_bsr_padding_boundary_258_to_292)
{
  EXPECT_EQ(nr_mac_ext_long_trunc_bsr_max_entries(0u), 0u);
  EXPECT_EQ(nr_mac_ext_long_trunc_bsr_max_entries(35u), 0u);
  EXPECT_EQ(nr_mac_ext_long_trunc_bsr_max_entries(36u), 1u);
  EXPECT_EQ(nr_mac_ext_long_trunc_bsr_max_entries(258u), 223u);
  EXPECT_EQ(nr_mac_ext_long_trunc_bsr_max_entries(259u), 223u);
  EXPECT_EQ(nr_mac_ext_long_trunc_bsr_max_entries(260u), 224u);
  EXPECT_EQ(nr_mac_ext_long_trunc_bsr_max_entries(291u), 255u);
  EXPECT_EQ(nr_mac_ext_long_trunc_bsr_max_entries(292u), 256u);
  EXPECT_EQ(nr_mac_ext_long_trunc_bsr_max_entries(300u), 256u);

  const size_t boundaries[] = {36u, 258u, 259u, 260u, 291u};
  for (size_t pad : boundaries) {
    const size_t max_entries = nr_mac_ext_long_trunc_bsr_max_entries(pad);
    uint8_t bmp[32] = {0};
    uint8_t bs[NR_MAX_IAB_LCGID] = {0};
    for (size_t i = 0; i < max_entries; ++i) {
      bmp[i / 8u] |= static_cast<uint8_t>(1u << (i % 8u));
      bs[i] = static_cast<uint8_t>((i % 63u) + 1u);
    }

    uint8_t ce_buf[300] = {0};
    const int ce_len = nr_mac_pack_ext_long_bsr_ce(ce_buf, sizeof(ce_buf), bmp, bs);
    ASSERT_EQ(ce_len, static_cast<int>(32u + max_entries));

    uint8_t subpdu[304] = {0};
    const int hdr_len =
        nr_mac_pack_elcid1_var_subheader(subpdu, UL_SCH_ELCID_EXT_LONG_TRUNC_BSR, static_cast<uint16_t>(ce_len));
    ASSERT_EQ(hdr_len, (pad >= 260u) ? 4 : 3);
    EXPECT_LE(static_cast<size_t>(hdr_len + ce_len), pad);
    memcpy(subpdu + hdr_len, ce_buf, static_cast<size_t>(ce_len));

    uint8_t elcid = 0;
    uint16_t vlen = 0, uhdr = 0;
    ASSERT_EQ(nr_mac_unpack_elcid1_subheader(subpdu, static_cast<size_t>(hdr_len + ce_len), true, &elcid, &vlen, &uhdr),
              hdr_len);
    EXPECT_EQ(elcid, UL_SCH_ELCID_EXT_LONG_TRUNC_BSR);

    uint8_t dec_bmp[32] = {0};
    uint8_t dec_bs[NR_MAX_IAB_LCGID] = {0};
    ASSERT_EQ(nr_mac_unpack_ext_long_bsr_ce(elcid, subpdu + uhdr, vlen, dec_bmp, dec_bs), ce_len);
  }
}

} // namespace

int main(int argc, char **argv)
{
  logInit();
  testing::InitGoogleTest(&argc, argv);
  const int rc = RUN_ALL_TESTS();
  logTerm();
  return rc;
}
