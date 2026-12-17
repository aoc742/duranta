/*
 * SPDX-License-Identifier: LicenseRef-CSSL-1.0
 */

#include "gtest/gtest.h"

#include <algorithm>
#include <arpa/inet.h>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <thread>
#include <unistd.h>
#include <vector>
#include "openair1/PHY/NR_UE_TRANSPORT/nr_ue_rf_blanking.h"

#if defined(__SANITIZE_ADDRESS__)
#define HAS_ASAN_HOOKS 1
#elif defined(__has_feature)
#if __has_feature(address_sanitizer)
#define HAS_ASAN_HOOKS 1
#else
#define HAS_ASAN_HOOKS 0
#endif
#else
#define HAS_ASAN_HOOKS 0
#endif

#if HAS_ASAN_HOOKS
#if defined(__has_include)
#if __has_include(<sanitizer/allocator_interface.h>)
#include <sanitizer/allocator_interface.h>
#else
extern "C" {
size_t __sanitizer_get_current_allocated_bytes(void);
int __sanitizer_install_malloc_and_free_hooks(void (*malloc_hook)(const volatile void *, size_t),
                                              void (*free_hook)(const volatile void *));
}
#endif
#else
#include <sanitizer/allocator_interface.h>
#endif
#endif

extern "C" {
#include "common/utils/LOG/log.h"
#include "nr_bap_entity.h"
#include "nr_bap_ipc.h"
}

namespace {

thread_local bool g_in_hot_path = false;
std::atomic<uint64_t> g_hot_path_alloc_count{0};

#if HAS_ASAN_HOOKS
void rt_asan_malloc_hook(const volatile void * /*ptr*/, size_t /*size*/)
{
  if (g_in_hot_path) {
    g_hot_path_alloc_count.fetch_add(1u, std::memory_order_relaxed);
  }
}

void rt_asan_free_hook(const volatile void * /*ptr*/)
{
}

struct ScopedNoHeapAlloc {
  size_t bytes_before = 0;
  ScopedNoHeapAlloc()
  {
    g_hot_path_alloc_count.store(0u, std::memory_order_relaxed);
    __sanitizer_install_malloc_and_free_hooks(rt_asan_malloc_hook, rt_asan_free_hook);
    bytes_before = __sanitizer_get_current_allocated_bytes();
    g_in_hot_path = true;
  }
  ~ScopedNoHeapAlloc()
  {
    g_in_hot_path = false;
    __sanitizer_install_malloc_and_free_hooks(nullptr, nullptr);
  }
  uint64_t allocs() const { return g_hot_path_alloc_count.load(std::memory_order_relaxed); }
  size_t bytes_delta() const
  {
    const size_t after = __sanitizer_get_current_allocated_bytes();
    return (after > bytes_before) ? (after - bytes_before) : 0u;
  }
};
#else
struct ScopedNoHeapAlloc {
  ScopedNoHeapAlloc() { g_hot_path_alloc_count.store(0u, std::memory_order_relaxed); }
  uint64_t allocs() const { return 0u; }
  size_t bytes_delta() const { return 0u; }
};
#endif

struct RtMockCtx {
  std::atomic<uint64_t> tx_rlc_count{0};
  std::atomic<uint64_t> rx_tun_count{0};
  std::atomic<uint64_t> transit_count{0};
};

int rt_tx_rlc_cb(void *ctx, uint16_t /*next_hop*/, uint16_t /*egress_ch*/, const uint8_t * /*pdu*/, size_t /*len*/)
{
  static_cast<RtMockCtx *>(ctx)->tx_rlc_count.fetch_add(1u, std::memory_order_relaxed);
  return 0;
}

void rt_rx_tun_cb(void *ctx, const uint8_t * /*sdu*/, size_t /*len*/)
{
  static_cast<RtMockCtx *>(ctx)->rx_tun_count.fetch_add(1u, std::memory_order_relaxed);
}

int rt_tx_du_transit_cb(void *ctx,
                        uint16_t /*prior_hop*/,
                        uint16_t /*ingress_ch*/,
                        uint16_t /*next_hop*/,
                        uint16_t /*egress_ch*/,
                        const uint8_t * /*pdu*/,
                        size_t /*len*/)
{
  static_cast<RtMockCtx *>(ctx)->transit_count.fetch_add(1u, std::memory_order_relaxed);
  return 0;
}

std::vector<uint8_t> make_ipv4_packet(uint32_t dst_ip_host, uint8_t dscp, size_t total_len)
{
  std::vector<uint8_t> pkt(total_len, 0xA5u);
  pkt[0] = 0x45u;
  pkt[1] = static_cast<uint8_t>((dscp & 0x3Fu) << 2);
  pkt[2] = static_cast<uint8_t>((total_len >> 8) & 0xFFu);
  pkt[3] = static_cast<uint8_t>(total_len & 0xFFu);
  pkt[9] = 17u; // UDP
  const uint32_t src_be = htonl(0x0A350302u);
  const uint32_t dst_be = htonl(dst_ip_host);
  memcpy(pkt.data() + 12, &src_be, 4);
  memcpy(pkt.data() + 16, &dst_be, 4);
  return pkt;
}

TEST(NrBapRtTest, TenThousandPduZeroAllocAndSub200UsLatency)
{
  constexpr uint32_t kIters = 10000u;

  RtMockCtx ctx;
  nr_bap_entity_t ent;
  nr_bap_entity_config_t cfg = {};
  cfg.local_bap_address = 0x002u;
  cfg.role = NR_BAP_ROLE_IAB_MT;
  cfg.has_default_ul = true;
  cfg.default_ul_routing_id = {0x001u, 1u};
  cfg.default_ul_next_hop = 0x001u;
  cfg.default_ul_bh_rlc_ch = 1u;
  cfg.bap_ctrl_pdu_ch = 1u;

  nr_bap_entity_callbacks_t cbs = {};
  cbs.tx_rlc_cb = rt_tx_rlc_cb;
  cbs.rx_tun_cb = rt_rx_tun_cb;
  cbs.tx_du_transit_cb = rt_tx_du_transit_cb;
  cbs.ctx = &ctx;

  ASSERT_EQ(nr_bap_entity_init(&ent, &cfg, &cbs), 0);
  ASSERT_EQ(nr_bap_entity_add_route(&ent, &cfg.default_ul_routing_id, 0x001u), 0);
  const nr_bap_routing_id_t fwd_id = {0x003u, 1u};
  ASSERT_EQ(nr_bap_entity_add_downstream_route(&ent, &fwd_id, 0x003u), 0);
  ASSERT_EQ(nr_bap_entity_add_child_peer(&ent, 0x003u), 0);
  const nr_bap_transit_map_entry_t tm = {0x001u, true, 1u, 0x003u, 2u, true};
  ASSERT_EQ(nr_bap_entity_add_transit_map(&ent, &tm), 0);

  nr_bap_traffic_map_entry_t tmap = {};
  tmap.valid = true;
  tmap.dst_ip = nr_bap_ip_addr_from_ipv4_be(htonl(0x0A35010Au), 32);
  tmap.routing_id = cfg.default_ul_routing_id;
  tmap.next_hop = 0x001u;
  tmap.egress_ch = 1u;
  ASSERT_EQ(nr_bap_entity_add_traffic_map_ip(&ent, &tmap), 0);

  char tmp_dir[] = "/tmp/iab_rt_test_XXXXXX";
  ASSERT_NE(mkdtemp(tmp_dir), nullptr);
  char uds_path[108] = {};
  snprintf(uds_path, sizeof(uds_path), "%s/rt.sock", tmp_dir);

  nr_bap_ipc_server_t srv;
  ASSERT_EQ(nr_bap_ipc_start(&srv, uds_path, nullptr), 0);

  const auto sdu = make_ipv4_packet(0x0A35010Au, 0u, 128u);
  uint8_t local_rx_pdu[131] = {};
  const nr_bap_data_hdr_t local_hdr = {.routing_id = {0x002u, 1u}};
  ASSERT_EQ(nr_bap_encode_data_hdr(local_rx_pdu, &local_hdr), 0);
  memcpy(local_rx_pdu + NR_BAP_DATA_HDR_LEN, sdu.data(), sdu.size());

  uint8_t fwd_rx_pdu[131] = {};
  const nr_bap_data_hdr_t fwd_hdr = {.routing_id = fwd_id};
  ASSERT_EQ(nr_bap_encode_data_hdr(fwd_rx_pdu, &fwd_hdr), 0);
  memcpy(fwd_rx_pdu + NR_BAP_DATA_HDR_LEN, sdu.data(), sdu.size());

  // Warmup 64 iterations
  for (uint32_t i = 0; i < 64u; ++i) {
    ASSERT_EQ(nr_bap_entity_handle_tx_sdu(&ent, sdu.data(), sdu.size()), 0);
    ASSERT_EQ(nr_bap_entity_handle_rx_pdu(&ent, 0x001u, 1u, local_rx_pdu, sizeof(local_rx_pdu)), 0);
    ASSERT_EQ(nr_bap_entity_handle_rx_pdu(&ent, 0x001u, 1u, fwd_rx_pdu, sizeof(fwd_rx_pdu)), 0);
  }

  nr_bap_latency_hist_t wall_hist;
  nr_bap_latency_hist_reset(&wall_hist);

  {
    ScopedNoHeapAlloc guard;
    for (uint32_t i = 0; i < kIters; ++i) {
      const uint64_t t0 = nr_bap_mono_ns();
      ASSERT_EQ(nr_bap_entity_handle_tx_sdu(&ent, sdu.data(), sdu.size()), 0);
      ASSERT_EQ(nr_bap_entity_handle_rx_pdu(&ent, 0x001u, 1u, local_rx_pdu, sizeof(local_rx_pdu)), 0);
      ASSERT_EQ(nr_bap_entity_handle_rx_pdu(&ent, 0x001u, 1u, fwd_rx_pdu, sizeof(fwd_rx_pdu)), 0);
      ASSERT_EQ(nr_bap_ipc_push_mt_to_du(&srv, 0x001u, 0x003u, 1u, 2u, IAB_SHM_FLAG_NONE, fwd_rx_pdu, sizeof(fwd_rx_pdu)), 0);
      nr_bap_latency_hist_record(&wall_hist, nr_bap_mono_ns() - t0);

      // Drain SHM mt_to_du ring so 10k pushes never fill the 1024-slot ring
      const uint64_t w = srv.shm->mt_to_du.write_idx.load(std::memory_order_acquire);
      srv.shm->mt_to_du.read_idx.store(w, std::memory_order_release);
    }
    EXPECT_EQ(guard.allocs(), 0u);
    EXPECT_EQ(guard.bytes_delta(), 0u);
  }

  nr_bap_latency_summary_t ent_sum = {};
  nr_bap_entity_get_latency_summary(&ent, &ent_sum);
  EXPECT_GE(ent_sum.count, 3u * kIters);
  EXPECT_LT(ent_sum.p99_us, 200.0);

  nr_bap_latency_summary_t wall_sum = {};
  nr_bap_latency_hist_summarize(&wall_hist, &wall_sum);
  EXPECT_EQ(wall_sum.count, kIters);
  EXPECT_LT(wall_sum.p99_us, 200.0);

  nr_bap_ipc_stop(&srv);
  unlink(uds_path);
  rmdir(tmp_dir);
  nr_bap_entity_destroy(&ent);
}

TEST(NrBapRtTest, ConcurrentLockFreeTxRxAndControlUpdates)
{
  RtMockCtx ctx;
  nr_bap_entity_t ent;
  nr_bap_entity_config_t cfg = {};
  cfg.local_bap_address = 0x002u;
  cfg.role = NR_BAP_ROLE_IAB_MT;
  cfg.has_default_ul = true;
  cfg.default_ul_routing_id = {0x001u, 1u};
  cfg.default_ul_next_hop = 0x001u;
  cfg.default_ul_bh_rlc_ch = 1u;
  nr_bap_entity_callbacks_t cbs = {};
  cbs.tx_rlc_cb = rt_tx_rlc_cb;
  cbs.rx_tun_cb = rt_rx_tun_cb;
  cbs.ctx = &ctx;
  ASSERT_EQ(nr_bap_entity_init(&ent, &cfg, &cbs), 0);
  ASSERT_EQ(nr_bap_entity_add_route(&ent, &cfg.default_ul_routing_id, 0x001u), 0);

  const auto sdu = make_ipv4_packet(0x0A35010Au, 0u, 64u);
  uint8_t local_rx_pdu[67] = {};
  const nr_bap_data_hdr_t local_hdr = {.routing_id = {0x002u, 1u}};
  ASSERT_EQ(nr_bap_encode_data_hdr(local_rx_pdu, &local_hdr), 0);
  memcpy(local_rx_pdu + NR_BAP_DATA_HDR_LEN, sdu.data(), sdu.size());

  std::atomic<bool> stop{false};
  std::thread tx_thr([&] {
    while (!stop.load(std::memory_order_relaxed)) {
      (void)nr_bap_entity_handle_tx_sdu(&ent, sdu.data(), sdu.size());
    }
  });
  std::thread rx_thr([&] {
    while (!stop.load(std::memory_order_relaxed)) {
      (void)nr_bap_entity_handle_rx_pdu(&ent, 0x001u, 1u, local_rx_pdu, sizeof(local_rx_pdu));
    }
  });
  std::thread ctrl_thr([&] {
    for (uint16_t i = 0; i < 100u; ++i) {
      const nr_bap_routing_id_t rid = {static_cast<uint16_t>(0x010u + (i % 16u)), 1u};
      (void)nr_bap_entity_add_route(&ent, &rid, 0x001u);
      (void)nr_bap_entity_set_local_bh_rlc_avail_buf_kb(&ent, 1u, 1024u);
      usleep(100);
    }
    stop.store(true, std::memory_order_relaxed);
  });

  ctrl_thr.join();
  tx_thr.join();
  rx_thr.join();

  nr_bap_stats_t st = {};
  nr_bap_entity_get_stats(&ent, &st);
  EXPECT_GT(st.tx_data_pdus, 0u);
  EXPECT_GT(st.rx_local_sdus, 0u);

  nr_bap_entity_destroy(&ent);
}

TEST(NrBapRtTest, GracefulEpermRtThreadDegradation)
{
  // Setting RT priority/affinity on container without SYS_NICE must degrade cleanly without aborting
  nr_bap_ipc_set_rt_params(80, 0);
  nr_bap_tun_set_rt_params(80, 0);

  char tmp_dir[] = "/tmp/iab_rt_eperm_XXXXXX";
  ASSERT_NE(mkdtemp(tmp_dir), nullptr);
  char uds_path[108] = {};
  snprintf(uds_path, sizeof(uds_path), "%s/rt.sock", tmp_dir);

  nr_bap_ipc_server_t srv;
  ASSERT_EQ(nr_bap_ipc_start(&srv, uds_path, nullptr), 0);
  nr_bap_ipc_stop(&srv);
  unlink(uds_path);
  rmdir(tmp_dir);

  nr_bap_ipc_set_rt_params(0, -1);
  nr_bap_tun_set_rt_params(0, -1);
}

TEST(NrBapRtTest, HalfDuplexRfBlankingZeroAlloc)
{
  nr_ue_rf_blanking_state_t st;
  nr_ue_rf_blanking_init(&st, true, 4u);

  uint32_t rx_buf[32];
  for (int i = 0; i < 32; ++i)
    rx_buf[i] = 0x12345678u;
  void *ptrs[1] = {rx_buf};

  {
    ScopedNoHeapAlloc guard;
    nr_ue_rf_blanking_note_tx(&st, 1010ULL, 8);
    // Window is [1006, 1022); RX [1000, 1032) overlaps indices 6..21 (16 samples)
    const int blanked = nr_ue_rf_blanking_on_rx(&st, 1000ULL, ptrs, 1, 32);
    EXPECT_EQ(blanked, 16);
    EXPECT_EQ(guard.allocs(), 0u);
    EXPECT_EQ(guard.bytes_delta(), 0u);
  }

  for (int i = 0; i < 6; ++i)
    EXPECT_EQ(rx_buf[i], 0x12345678u);
  for (int i = 6; i < 22; ++i)
    EXPECT_EQ(rx_buf[i], 0u);
  for (int i = 22; i < 32; ++i)
    EXPECT_EQ(rx_buf[i], 0x12345678u);
  EXPECT_EQ(nr_rf_atomic_load(&st.rx_blanked_calls), 1ULL);
  EXPECT_EQ(nr_rf_atomic_load(&st.rx_blanked_samples), 16ULL);
}

TEST(NrBapRtTest, DualCgZeroAllocAndSub200UsP99)
{
  RtMockCtx ctx;
  nr_bap_entity_t ent;
  nr_bap_entity_config_t cfg = {};
  cfg.local_bap_address = 0x002u;
  cfg.role = NR_BAP_ROLE_IAB_MT;
  cfg.has_default_ul = true;
  cfg.default_ul_routing_id = {0x001u, 0u};
  cfg.default_ul_next_hop = 0x001u;
  cfg.default_ul_bh_rlc_ch = 1u;
  cfg.bap_ctrl_pdu_ch = 1u;

  const nr_bap_entity_callbacks_t cbs = {
      rt_tx_rlc_cb,
      rt_rx_tun_cb,
      nullptr,
      &ctx,
      nullptr,
      nullptr,
  };
  ASSERT_EQ(nr_bap_entity_init(&ent, &cfg, &cbs), 0);

  const nr_bap_routing_id_t rid_mcg = {0x001u, 0u};
  const nr_bap_routing_id_t rid_scg = {0x001u, 1u};
  ASSERT_EQ(nr_bap_entity_add_route(&ent, &rid_mcg, 0x001u), 0);
  ASSERT_EQ(nr_bap_entity_add_route(&ent, &rid_scg, 0x004u), 0);

  nr_bap_traffic_map_entry_t tmap_mcg = {};
  tmap_mcg.dst_ip.prefix_len = 0u;
  tmap_mcg.num_dscp = 1u;
  tmap_mcg.dscp_list[0] = 46u;
  tmap_mcg.routing_id = rid_mcg;
  tmap_mcg.next_hop = 0x001u;
  tmap_mcg.egress_ch = 1u;
  tmap_mcg.valid = true;
  ASSERT_EQ(nr_bap_entity_add_traffic_map_ip(&ent, &tmap_mcg), 0);

  nr_bap_traffic_map_entry_t tmap_scg = {};
  tmap_scg.dst_ip.prefix_len = 0u;
  tmap_scg.num_dscp = 1u;
  tmap_scg.dscp_list[0] = 0u;
  tmap_scg.routing_id = rid_scg;
  tmap_scg.next_hop = 0x004u;
  tmap_scg.egress_ch = 2u;
  tmap_scg.valid = true;
  ASSERT_EQ(nr_bap_entity_add_traffic_map_ip(&ent, &tmap_scg), 0);

  uint8_t ul_ef[128] = {0x45, static_cast<uint8_t>(46u << 2), 0x00, 128, 0, 1, 0, 0, 64, 17, 0, 0,
                        10,   53,                              3,    10, 10, 53, 1, 10};
  uint8_t ul_be[128] = {0x45, 0x00, 0x00, 128, 0, 2, 0, 0, 64, 17, 0, 0, 10, 53, 4, 10, 10, 53, 2, 11};
  uint8_t dl_pdu[131] = {};
  const nr_bap_data_hdr_t dl_hdr = {{0x002u, 0u}};
  ASSERT_EQ(nr_bap_encode_data_hdr(dl_pdu, &dl_hdr), 0);

  constexpr int kIters = 1000;
  std::vector<double> lat_us;
  lat_us.reserve(kIters);

  {
    ScopedNoHeapAlloc guard;
    for (int i = 0; i < kIters; ++i) {
      const auto t0 = std::chrono::steady_clock::now();
      ASSERT_EQ(nr_bap_entity_handle_tx_sdu(&ent, ul_ef, sizeof(ul_ef)), 0);
      ASSERT_EQ(nr_bap_entity_handle_tx_sdu(&ent, ul_be, sizeof(ul_be)), 0);
      ASSERT_EQ(nr_bap_entity_handle_rx_pdu(&ent, 0x001u, 1u, dl_pdu, sizeof(dl_pdu)), 0);
      ASSERT_EQ(nr_bap_entity_handle_rx_pdu(&ent, 0x004u, 2u, dl_pdu, sizeof(dl_pdu)), 0);
      const auto t1 = std::chrono::steady_clock::now();
      lat_us.push_back(std::chrono::duration<double, std::micro>(t1 - t0).count());
    }
    EXPECT_EQ(guard.allocs(), 0u);
    EXPECT_EQ(guard.bytes_delta(), 0u);
  }

  std::sort(lat_us.begin(), lat_us.end());
  const double p99 = lat_us[static_cast<size_t>(kIters * 99 / 100)];
  EXPECT_LT(p99, 200.0);

  nr_bap_stats_t st = {};
  nr_bap_entity_get_stats(&ent, &st);
  EXPECT_EQ(st.tx_data_pdus, static_cast<uint64_t>(2 * kIters));
  EXPECT_EQ(st.rx_local_sdus, static_cast<uint64_t>(2 * kIters));

  nr_bap_entity_destroy(&ent);
}

} // namespace

int main(int argc, char **argv)
{
  logInit();
  g_log->log_component[BAP].level = OAILOG_WARNING;
  testing::InitGoogleTest(&argc, argv);
  const int rc = RUN_ALL_TESTS();
  logTerm();
  return rc;
}
