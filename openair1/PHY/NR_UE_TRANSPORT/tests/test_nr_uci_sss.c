/*
 * SPDX-License-Identifier: LicenseRef-CSSL-1.0
 */

#include <inttypes.h>
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "PHY/CODING/nrSmallBlock/nr_small_block_defs.h"
#include "PHY/MODULATION/modulation_UE.h"
#include "PHY/NR_REFSIG/pss_nr.h"
#include "PHY/NR_REFSIG/ss_pbch_nr.h"
#include "PHY/NR_REFSIG/sss_nr.h"
#include "PHY/NR_UE_TRANSPORT/nr_transport_proto_ue.h"
#include "PHY/NR_UE_TRANSPORT/pucch_nr.h"
#include "SCHED_NR_UE/defs.h"
#include "common/utils/LOG/log.h"
#include "common/utils/bits.h"
#include "executables/nr-uesoftmodem.h"
#include "radio/COMMON/common_lib.h"

openair0_config_t openair0_cfg_g[MAX_CARDS];

static nrUE_params_t g_test_nrue_params = {0};

nrUE_params_t *get_nrUE_params(void)
{
  return &g_test_nrue_params;
}

void nr_fill_rx_indication(fapi_nr_rx_indication_t *rx_ind,
                           uint8_t pdu_type,
                           PHY_VARS_NR_UE *ue,
                           int cw_idx,
                           int harq_pid,
                           NR_UE_DLSCH_t *dlsch,
                           const UE_nr_rxtx_proc_t *proc,
                           void *typeSpecific)
{
  AssertFatal(false, "Unexpected RX indication in test_nr_uci_sss\n");
}

void trs_freq_correction(PHY_VARS_NR_UE *ue, int cfo)
{
  AssertFatal(false, "Unexpected frequency correction in test_nr_uci_sss\n");
}

static void generate_sss_seq(int nid1, int nid2, int16_t d[LENGTH_SSS_NR])
{
  int16_t x0[LENGTH_SSS_NR] = {1, 0, 0, 0, 0, 0, 0};
  int16_t x1[LENGTH_SSS_NR] = {1, 0, 0, 0, 0, 0, 0};
  for (int i = 0; i < LENGTH_SSS_NR - 7; i++) {
    x0[i + 7] = (x0[i + 4] + x0[i]) % 2;
    x1[i + 7] = (x1[i + 1] + x1[i]) % 2;
  }
  const int m0 = 15 * (nid1 / 112) + (5 * nid2);
  const int m1 = nid1 % 112;
  for (int n = 0; n < LENGTH_SSS_NR; n++) {
    d[n] = (1 - 2 * x0[(n + m0) % LENGTH_SSS_NR]) * (1 - 2 * x1[(n + m1) % LENGTH_SSS_NR]);
  }
}

static int test_uci_smallblock_bit_order(void)
{
  // 1. A=3 HARQ-ACK case from get_downlink_ack():
  //    o_ACK has DAI-1 at bit 0, DAI-2 at bit 1, DAI-3 at bit 2.
  //    get_downlink_ack() stores ack_payload = reverse_bits(o_ACK, 3).
  //    With DAI-1=1, DAI-2=0, DAI-3=0 -> o_ACK = 0b001, ack_payload = 0b100.
  //    nr_uci_encoding() must reverse back to 0b001 so DAI-1 drives nrSmallBlockBasis[0] (0xffffffff).
  {
    const uint64_t o_ack = 0x1ULL; // DAI-1=1, DAI-2=0, DAI-3=0
    const uint64_t ack_payload = reverse_bits(o_ack, 3);
    uint64_t b[8] = {0};
    nr_uci_encoding(ack_payload, 3, 2, 32, 0, b, false);
    const uint32_t encoded = (uint32_t)(b[0] & 0xffffffffULL);
    const uint32_t expected = nrSmallBlockBasis[0];
    if (encoded != expected) {
      fprintf(stderr, "FAIL A=3 DAI-1: encoded=0x%08x expected=0x%08x\n", encoded, expected);
      return 1;
    }
  }

  // 2. A=3 DAI-1=0, DAI-2=1, DAI-3=1 -> o_ACK = 0b110, ack_payload = 0b011.
  //    DAI-1=0 must NOT activate nrSmallBlockBasis[0]; output must equal basis[1] ^ basis[2].
  {
    const uint64_t o_ack = 0x6ULL; // DAI-1=0, DAI-2=1, DAI-3=1
    const uint64_t ack_payload = reverse_bits(o_ack, 3);
    uint64_t b[8] = {0};
    nr_uci_encoding(ack_payload, 3, 2, 32, 0, b, false);
    const uint32_t encoded = (uint32_t)(b[0] & 0xffffffffULL);
    const uint32_t expected = nrSmallBlockBasis[1] ^ nrSmallBlockBasis[2];
    if (encoded != expected) {
      fprintf(stderr, "FAIL A=3 DAI-2/3: encoded=0x%08x expected=0x%08x\n", encoded, expected);
      return 1;
    }
  }

  // 3. A=2 (Qm=2): o_ACK = 0b01 (DAI-1=1, DAI-2=0), ack_payload = reverse_bits(0b01, 2) = 0b10.
  {
    const uint64_t o_ack = 0x1ULL;
    const uint64_t ack_payload = reverse_bits(o_ack, 2);
    uint64_t b[8] = {0};
    nr_uci_encoding(ack_payload, 2, 1, 6, 2, b, true);
    const uint32_t expected = encodeSmallBlock((uint32_t)o_ack, 2, 2);
    if ((b[0] & 0x3fULL) != expected) {
      fprintf(stderr, "FAIL A=2: encoded=0x%llx expected=0x%02x\n", (unsigned long long)(b[0] & 0x3fULL), expected);
      return 1;
    }
  }

  // 4. A=1 (Qm=2): stays identity on bit 0
  {
    uint64_t b[8] = {0};
    nr_uci_encoding(1ULL, 1, 1, 2, 2, b, true);
    const uint32_t expected = encodeSmallBlock(1U, 1, 2);
    if ((b[0] & 0x3ULL) != expected) {
      fprintf(stderr, "FAIL A=1: encoded=0x%llx expected=0x%02x\n", (unsigned long long)(b[0] & 0x3ULL), expected);
      return 1;
    }
  }

  printf("PASS: test_uci_smallblock_bit_order\n");
  return 0;
}

static int test_sss_metric_floor_rejects_phantom_pci(void)
{
  enum { fft_size = 1024, ssb_start = 400, amp = 2000 };
  const int pss_symbol = 0;
  const int sss_symbol = SSS_SYMBOL_NB - PSS_SYMBOL_NB;
  const int k_start = ssb_start + PSS_SSS_SUB_CARRIER_START;

  c16_t rxdataF[NR_N_SYMBOLS_SSB][1][fft_size];
  memset(rxdataF, 0, sizeof(rxdataF));

  // Synthesize genuine PCI=2 (N_ID_1=0, N_ID_2=2) PSS and SSS symbols
  int16_t pss_seq[LENGTH_PSS_NR];
  int16_t sss_seq[LENGTH_SSS_NR];
  generate_pss_nr(2, pss_seq);
  generate_sss_seq(0, 2, sss_seq);
  for (int i = 0; i < LENGTH_PSS_NR; i++) {
    rxdataF[pss_symbol][0][k_start + i] = (c16_t){(int16_t)(pss_seq[i] * amp), 0};
    rxdataF[sss_symbol][0][k_start + i] = (c16_t){(int16_t)(sss_seq[i] * amp), 0};
  }

  pss_detection_result_t pss_res = {.nid2 = 2, .freq_offset = 0, .success = true};
  nr_sss_params_t params = {
      .nb_antennas_rx = 1,
      .samples_per_slot_wCP = 14 * fft_size,
      .ofdm_symbol_size = fft_size,
      .ssb_start_subcarrier = ssb_start,
      .subcarrier_spacing = 30000,
      .exclude_nid_cells = NULL,
      .num_exclude_nid_cells = 0,
  };

  // 1. Genuine PCI=2 must be detected cleanly
  sss_detection_result_t res_ok = rx_sss_nr(&params, &pss_res, -1, rxdataF);
  if (!res_ok.success || res_ok.nid_cell != 2) {
    fprintf(stderr, "FAIL genuine PCI=2: success=%d nid_cell=%d\n", res_ok.success, res_ok.nid_cell);
    return 1;
  }

  // 2. When PCI=2 is excluded (already discovered neighbor), blind search must NOT detect phantom PCI=599
  const uint16_t excluded[1] = {2};
  params.exclude_nid_cells = excluded;
  params.num_exclude_nid_cells = 1;
  sss_detection_result_t res_excl = rx_sss_nr(&params, &pss_res, -1, rxdataF);
  if (res_excl.success) {
    fprintf(stderr, "FAIL excluded PCI=2 detected phantom PCI=%d\n", res_excl.nid_cell);
    return 1;
  }

  // 3. Targeted validation for phantom PCI=599 against PCI=2 SSB must fail
  params.exclude_nid_cells = NULL;
  params.num_exclude_nid_cells = 0;
  sss_detection_result_t res_599 = rx_sss_nr(&params, &pss_res, 599, rxdataF);
  if (res_599.success) {
    fprintf(stderr, "FAIL targeted PCI=599 falsely passed against PCI=2 SSB\n");
    return 1;
  }

  printf("PASS: test_sss_metric_floor_rejects_phantom_pci\n");
  return 0;
}

static void add_ofdm_symbol_with_cp(c16_t *rx, int sym_start, int cp_len, int n_fft, const c16_t *sym_t)
{
  for (int i = 0; i < cp_len; i++) {
    const c16_t s = sym_t[n_fft - cp_len + i];
    rx[sym_start - cp_len + i].r += s.r;
    rx[sym_start - cp_len + i].i += s.i;
  }
  for (int i = 0; i < n_fft; i++) {
    rx[sym_start + i].r += sym_t[i].r;
    rx[sym_start + i].i += sym_t[i].i;
  }
}

static int test_search_ssb_boundary_continue_past_oob_nid2(void)
{
  enum {
    n_fft = 768,
    cp_len = 54,
    n_rb_dl = 51,
    ssb_start_sc = 186,
    first_carrier_offset = n_fft - (n_rb_dl * NR_NB_SC_PER_RB) / 2,
    slot_samples = 11520,
    headroom = NR_N_SYMBOLS_SSB * (n_fft + cp_len),
    rxdata_size = slot_samples + headroom
  };

  c16_t *rx_ch = calloc(rxdata_size, sizeof(c16_t));
  if (rx_ch == NULL) {
    fprintf(stderr, "FAIL: OOM allocating rx_ch\n");
    return 1;
  }
  c16_t *rxdata[1] = {rx_ch};

  c16_t pss_time[NUMBER_PSS_SEQUENCE][n_fft] __attribute__((aligned(32)));
  for (int nid2 = 0; nid2 < NUMBER_PSS_SEQUENCE; nid2++) {
    generate_pss_nr_time(n_fft, first_carrier_offset, nid2, ssb_start_sc, pss_time[nid2]);
  }

  // Generate time-domain SSS symbol for PCI=1 (N_ID_1=0, N_ID_2=1)
  c16_t sss_freq[n_fft] __attribute__((aligned(32)));
  c16_t sss_time[n_fft] __attribute__((aligned(32)));
  memset(sss_freq, 0, sizeof(sss_freq));
  int16_t sss_seq[LENGTH_SSS_NR];
  generate_sss_seq(0, 1, sss_seq);
  unsigned int k = CIRCULAR_INC(first_carrier_offset, ssb_start_sc + PSS_SSS_SUB_CARRIER_START, n_fft);
  for (int i = 0; i < LENGTH_SSS_NR; i++) {
    sss_freq[k] = (c16_t){.r = (int16_t)(sss_seq[i] * ((1U << SCALING_PSS_NR) - 1)), .i = 0};
    k = CIRCULAR_INC(k, 1, n_fft);
  }
  idft((int16_t)get_idft(n_fft), (int16_t *)sss_freq, (int16_t *)sss_time, 1);

  // 1. Out-of-bounds false/tail nid2=0 PSS at sample 12000 (12000 - 54 + 3288 >= 14808)
  add_ofdm_symbol_with_cp(rx_ch, 12000, cp_len, n_fft, pss_time[0]);

  // 2. Valid PCI=1 (nid2=1) SSB in the [10806..11519] slot-end boundary region (sync_pos = 11100)
  const int valid_sync_pos = 11100;
  add_ofdm_symbol_with_cp(rx_ch, valid_sync_pos, cp_len, n_fft, pss_time[1]);
  add_ofdm_symbol_with_cp(rx_ch, valid_sync_pos + 2 * (n_fft + cp_len), cp_len, n_fft, sss_time);

  c16_t rxdataF[NR_N_SYMBOLS_SSB][1][n_fft] __attribute__((aligned(32)));
  memset(rxdataF, 0, sizeof(rxdataF));

  nr_ssb_search_params_t params = {
      .dl_CarrierFreq = 0,
      .sampling_rate = 23040000,
      .slots_per_frame = 20,
      .slots_per_subframe = 2,
      .numerology_index = 1,
      .ofdm_symbol_size = n_fft,
      .ofdm_offset_divisor = 8,
      .nb_antennas_rx = 1,
      .symbols_per_slot = 14,
      .N_RB_DL = n_rb_dl,
      .rxdata_size = rxdata_size,
      .rxdata = rxdata,
      .nb_prefix_samples = cp_len,
      .nb_prefix_samples0 = cp_len + 12,
      .ssb_start_subcarrier = ssb_start_sc,
      .subcarrier_spacing = 30000,
      .samples_per_slot_wCP = slot_samples,
      .target_nid_cell = -1,
      .exclude_nid_cells = NULL,
      .num_exclude_nid_cells = 0,
      .apply_freq_offset = false,
      .fo_flag = false,
      .rxdataF = rxdataF,
      .pssTime = pss_time,
  };

  const bool found = nr_search_ssb_common(&params);
  int failed = 0;
  if (!found || !params.sss_res.success || params.sss_res.nid_cell != 1 || params.pss_res.nid2 != 1
      || abs(params.pss_res.pos - valid_sync_pos) > 1) {
    fprintf(stderr,
            "FAIL boundary SSB search: found=%d sss_ok=%d nid_cell=%d nid2=%d pos=%d (expected 11100)\n",
            found,
            params.sss_res.success,
            params.sss_res.nid_cell,
            params.pss_res.nid2,
            params.pss_res.pos);
    failed = 1;
  } else {
    printf("PASS: test_search_ssb_boundary_continue_past_oob_nid2 (nid_cell=%d pos=%d)\n",
           params.sss_res.nid_cell,
           params.pss_res.pos);
  }

  free(rx_ch);
  return failed;
}

int main(void)
{
  load_dftslib();
  int failures = 0;
  failures += test_uci_smallblock_bit_order();
  failures += test_sss_metric_floor_rejects_phantom_pci();
  failures += test_search_ssb_boundary_continue_past_oob_nid2();
  logTerm();
  return failures == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}
