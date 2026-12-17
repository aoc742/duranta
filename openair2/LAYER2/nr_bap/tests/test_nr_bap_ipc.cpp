/*
 * SPDX-License-Identifier: LicenseRef-CSSL-1.0
 */

#include "gtest/gtest.h"

#include <arpa/inet.h>
#include <atomic>
#include <cerrno>
#include <chrono>
#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <mutex>
#include <poll.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <thread>
#include <unistd.h>
#include <vector>

extern "C" {
#include "common/utils/LOG/log.h"
#include "nr_bap_ipc.h"
}

namespace {

static_assert(std::atomic<uint64_t>::is_always_lock_free, "SHM ring indices must be lock-free");
static_assert(std::atomic<uint32_t>::is_always_lock_free, "SHM magic must be lock-free");
static_assert(sizeof(iab_ipc_hdr_t) == 16, "iab_ipc_hdr_t ABI size");
static_assert(sizeof(iab_ipc_mt_ready_t) == 120, "iab_ipc_mt_ready_t ABI size");
static_assert(sizeof(iab_ipc_du_ready_t) == 16, "iab_ipc_du_ready_t ABI size");
static_assert(sizeof(iab_ipc_timing_sync_t) == 24, "iab_ipc_timing_sync_t ABI size");
static_assert(sizeof(iab_ipc_tdd_hsna_cfg_t) == 484, "iab_ipc_tdd_hsna_cfg_t ABI size");
static_assert(sizeof(iab_ipc_pre_bsr_trigger_t) == 8, "iab_ipc_pre_bsr_trigger_t ABI size");
static_assert(sizeof(iab_ipc_bh_rlf_event_t) == 8, "iab_ipc_bh_rlf_event_t ABI size");
static_assert(sizeof(iab_ipc_scg_status_t) == 16, "iab_ipc_scg_status_t ABI size");
static_assert(sizeof(iab_shm_slot_t) == 2112, "iab_shm_slot_t ABI size");
static_assert(offsetof(iab_shm_slot_t, data) == 64, "iab_shm_slot_t data offset");
static_assert(offsetof(iab_shm_spsc_ring_t, write_idx) == 0, "write_idx offset");
static_assert(offsetof(iab_shm_spsc_ring_t, read_idx) == 64, "read_idx offset");
static_assert(offsetof(iab_shm_spsc_ring_t, dropped_full) == 128, "dropped_full offset");
static_assert(offsetof(iab_shm_spsc_ring_t, slots) == 192, "slots offset");
static_assert(offsetof(iab_shm_region_t, mt_to_du) == 64, "mt_to_du offset");

struct TempDir {
  char path[96] = {};
  TempDir()
  {
    snprintf(path, sizeof(path), "/tmp/iab_ipc_test_XXXXXX");
    char *res = mkdtemp(path);
    EXPECT_NE(res, nullptr);
  }
  ~TempDir()
  {
    if (path[0] != '\0') {
      rmdir(path);
    }
  }
};

struct MockIpcCtx {
  std::mutex mtx;
  std::condition_variable cv;
  bool got_du_ready = false;
  iab_ipc_du_ready_t du_ready = {};
  std::vector<iab_ipc_pre_bsr_trigger_t> pre_bsrs;
  std::vector<iab_ipc_timing_sync_t> timing_syncs;
  std::vector<iab_ipc_tdd_hsna_cfg_t> hsna_cfgs;
  std::vector<iab_ipc_bh_rlf_event_t> bh_rlfs;

  std::atomic<uint64_t> du_to_mt_rx_count{0};
  std::atomic<uint64_t> du_to_mt_mismatch{0};
  std::vector<std::vector<uint8_t>> du_to_mt_pdus;
  bool capture_pdus = false;
};

void cb_du_ready(void *ctx, const iab_ipc_du_ready_t *du_ready)
{
  auto *m = static_cast<MockIpcCtx *>(ctx);
  {
    std::lock_guard<std::mutex> lk(m->mtx);
    m->du_ready = *du_ready;
    m->got_du_ready = true;
  }
  m->cv.notify_all();
}

void cb_pre_bsr(void *ctx, const iab_ipc_pre_bsr_trigger_t *trig)
{
  auto *m = static_cast<MockIpcCtx *>(ctx);
  {
    std::lock_guard<std::mutex> lk(m->mtx);
    m->pre_bsrs.push_back(*trig);
  }
  m->cv.notify_all();
}

void cb_timing_sync(void *ctx, const iab_ipc_timing_sync_t *sync)
{
  auto *m = static_cast<MockIpcCtx *>(ctx);
  {
    std::lock_guard<std::mutex> lk(m->mtx);
    m->timing_syncs.push_back(*sync);
  }
  m->cv.notify_all();
}

void cb_hsna_cfg(void *ctx, const iab_ipc_tdd_hsna_cfg_t *cfg)
{
  auto *m = static_cast<MockIpcCtx *>(ctx);
  {
    std::lock_guard<std::mutex> lk(m->mtx);
    m->hsna_cfgs.push_back(*cfg);
  }
  m->cv.notify_all();
}

void cb_bh_rlf(void *ctx, const iab_ipc_bh_rlf_event_t *evt)
{
  auto *m = static_cast<MockIpcCtx *>(ctx);
  {
    std::lock_guard<std::mutex> lk(m->mtx);
    m->bh_rlfs.push_back(*evt);
  }
  m->cv.notify_all();
}

int cb_du_to_mt_pdu(void *ctx,
                    uint16_t prior_hop,
                    uint16_t next_hop,
                    uint16_t ingress_ch,
                    uint16_t egress_ch,
                    uint16_t flags,
                    const uint8_t *pdu,
                    size_t pdu_len)
{
  auto *m = static_cast<MockIpcCtx *>(ctx);
  const uint64_t idx = m->du_to_mt_rx_count.load(std::memory_order_relaxed);
  if (!m->capture_pdus) {
    if (pdu_len != 64u || prior_hop != 0x002u || next_hop != 0x001u || ingress_ch != 1u || egress_ch != 2u
        || (flags & IAB_SHM_FLAG_PRE_ROUTED) == 0u) {
      m->du_to_mt_mismatch.fetch_add(1, std::memory_order_relaxed);
    } else {
      uint32_t seq = 0;
      memcpy(&seq, pdu, sizeof(seq));
      if (seq != static_cast<uint32_t>(idx)) {
        m->du_to_mt_mismatch.fetch_add(1, std::memory_order_relaxed);
      }
    }
  } else {
    std::lock_guard<std::mutex> lk(m->mtx);
    m->du_to_mt_pdus.emplace_back(pdu, pdu + pdu_len);
  }
  m->du_to_mt_rx_count.fetch_add(1, std::memory_order_release);
  if (m->capture_pdus) {
    m->cv.notify_all();
  }
  return 0;
}

int connect_uds_client(const char *uds_path)
{
  const int fd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
  if (fd < 0) {
    return -1;
  }
  struct sockaddr_un addr = {};
  addr.sun_family = AF_UNIX;
  snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", uds_path);
  for (int attempt = 0; attempt < 50; ++attempt) {
    if (connect(fd, reinterpret_cast<const struct sockaddr *>(&addr), sizeof(addr)) == 0) {
      return fd;
    }
    usleep(2000);
  }
  close(fd);
  return -1;
}

bool recv_seqpacket_with_fds(int fd,
                             iab_ipc_hdr_t *out_hdr,
                             std::vector<uint8_t> *out_payload,
                             int out_fds[2],
                             int *out_num_fds)
{
  uint8_t buf[sizeof(iab_ipc_hdr_t) + 1024];
  union {
    char buf[CMSG_SPACE(sizeof(int) * 2)];
    struct cmsghdr align;
  } cmsg_buf = {};

  struct iovec iov = {buf, sizeof(buf)};
  struct msghdr msg = {};
  msg.msg_iov = &iov;
  msg.msg_iovlen = 1;
  msg.msg_control = cmsg_buf.buf;
  msg.msg_controllen = sizeof(cmsg_buf.buf);

  struct pollfd pfd = {fd, POLLIN, 0};
  if (poll(&pfd, 1, 2000) <= 0) {
    return false;
  }

  const ssize_t n = recvmsg(fd, &msg, 0);
  if (n < static_cast<ssize_t>(sizeof(iab_ipc_hdr_t))) {
    return false;
  }
  memcpy(out_hdr, buf, sizeof(*out_hdr));
  if (out_hdr->payload_len != static_cast<size_t>(n) - sizeof(iab_ipc_hdr_t)) {
    return false;
  }
  out_payload->assign(buf + sizeof(iab_ipc_hdr_t), buf + n);

  if (out_num_fds != nullptr) {
    *out_num_fds = 0;
    for (struct cmsghdr *cm = CMSG_FIRSTHDR(&msg); cm != nullptr; cm = CMSG_NXTHDR(&msg, cm)) {
      if (cm->cmsg_level == SOL_SOCKET && cm->cmsg_type == SCM_RIGHTS) {
        const size_t nbytes = cm->cmsg_len - CMSG_LEN(0);
        const size_t cnt = nbytes / sizeof(int);
        for (size_t i = 0; i < cnt && i < 2; ++i) {
          memcpy(&out_fds[i], CMSG_DATA(cm) + i * sizeof(int), sizeof(int));
          (*out_num_fds)++;
        }
      }
    }
  }
  return true;
}

bool send_client_ctrl(int fd, uint16_t msg_type, uint32_t seq, const void *payload, uint32_t payload_len)
{
  iab_ipc_hdr_t hdr = {IAB_IPC_MAGIC, IAB_IPC_VERSION, msg_type, seq, payload_len};
  struct iovec iov[2] = {{&hdr, sizeof(hdr)}, {const_cast<void *>(payload), payload_len}};
  struct msghdr msg = {};
  msg.msg_iov = iov;
  msg.msg_iovlen = (payload != nullptr && payload_len > 0) ? 2 : 1;
  return sendmsg(fd, &msg, MSG_NOSIGNAL) >= 0;
}

TEST(NrBapIpcTest, AbiLayoutAndLockFreeAtomics)
{
  EXPECT_EQ(sizeof(iab_ipc_hdr_t), 16u);
  EXPECT_EQ(sizeof(iab_ipc_mt_ready_t), 120u);
  EXPECT_EQ(sizeof(iab_ipc_du_ready_t), 16u);
  EXPECT_EQ(sizeof(iab_ipc_timing_sync_t), 24u);
  EXPECT_EQ(sizeof(iab_ipc_tdd_hsna_cfg_t), 484u);
  EXPECT_EQ(sizeof(iab_ipc_pre_bsr_trigger_t), 8u);
  EXPECT_EQ(sizeof(iab_ipc_bh_rlf_event_t), 8u);
  EXPECT_EQ(sizeof(iab_shm_slot_t), IAB_IPC_SHM_SLOT_BYTES);
  EXPECT_TRUE(std::atomic<uint64_t>::is_always_lock_free);
  EXPECT_TRUE(std::atomic<uint32_t>::is_always_lock_free);
}

TEST(NrBapIpcTest, HandshakeAndControlMessagesRoundTrip)
{
  TempDir tmp;
  char uds_path[108];
  snprintf(uds_path, sizeof(uds_path), "%s/ctrl.sock", tmp.path);

  MockIpcCtx ctx;
  nr_bap_ipc_callbacks_t cbs = {};
  cbs.on_du_ready = cb_du_ready;
  cbs.on_du_to_mt_pdu = cb_du_to_mt_pdu;
  cbs.on_pre_bsr_trigger = cb_pre_bsr;
  cbs.on_timing_sync = cb_timing_sync;
  cbs.on_tdd_hsna_cfg = cb_hsna_cfg;
  cbs.on_bh_rlf_event = cb_bh_rlf;
  cbs.ctx = &ctx;

  nr_bap_ipc_server_t srv;
  ASSERT_EQ(nr_bap_ipc_start(&srv, uds_path, &cbs), 0);
  const std::string shm_name = srv.shm_name;

  const int cfd = connect_uds_client(uds_path);
  ASSERT_GE(cfd, 0);

  iab_ipc_mt_ready_t mt_ready = {};
  mt_ready.bap_address = 0x002;
  mt_ready.donor_bap_address = 0x001;
  mt_ready.parent_bap_address = 0x001;
  mt_ready.default_ul_path_id = 1;
  mt_ready.default_ul_bh_rlc_ch = 1;
  mt_ready.has_ipv4 = 1;
  mt_ready.f1c_ipv4_be = htonl(0x0a350302u);
  mt_ready.f1u_ipv4_be = htonl(0x0a350302u);
  snprintf(mt_ready.ifname, sizeof(mt_ready.ifname), "oaibap0");
  ASSERT_EQ(nr_bap_ipc_publish_mt_ready(&srv, &mt_ready), 0);

  iab_ipc_hdr_t hdr = {};
  std::vector<uint8_t> payload;
  int efds[2] = {-1, -1};
  int nfds = 0;
  ASSERT_TRUE(recv_seqpacket_with_fds(cfd, &hdr, &payload, efds, &nfds));
  EXPECT_EQ(hdr.magic, IAB_IPC_MAGIC);
  EXPECT_EQ(hdr.version, IAB_IPC_VERSION);
  EXPECT_EQ(hdr.msg_type, IAB_IPC_MSG_MT_READY);
  ASSERT_EQ(payload.size(), sizeof(iab_ipc_mt_ready_t));
  ASSERT_EQ(nfds, 2);
  ASSERT_GE(efds[0], 0);
  ASSERT_GE(efds[1], 0);

  iab_ipc_mt_ready_t rx_mt = {};
  memcpy(&rx_mt, payload.data(), sizeof(rx_mt));
  EXPECT_EQ(rx_mt.bap_address, 0x002u);
  EXPECT_EQ(rx_mt.donor_bap_address, 0x001u);
  EXPECT_EQ(rx_mt.f1c_ipv4_be, htonl(0x0a350302u));
  EXPECT_STREQ(rx_mt.ifname, "oaibap0");
  EXPECT_STREQ(rx_mt.shm_name, shm_name.c_str());

  // Attach POSIX SHM as DU client
  const int shm_fd = shm_open(rx_mt.shm_name, O_RDWR, 0660);
  ASSERT_GE(shm_fd, 0);
  auto *shm = static_cast<iab_shm_region_t *>(
      mmap(nullptr, sizeof(iab_shm_region_t), PROT_READ | PROT_WRITE, MAP_SHARED, shm_fd, 0));
  ASSERT_NE(shm, MAP_FAILED);
  EXPECT_EQ(shm->magic.load(std::memory_order_acquire), IAB_IPC_MAGIC);
  EXPECT_EQ(shm->version, IAB_IPC_VERSION);
  EXPECT_EQ(shm->ring_capacity, IAB_IPC_SHM_RING_CAP);
  EXPECT_EQ(shm->slot_stride, sizeof(iab_shm_slot_t));

  // Client sends DU_READY
  iab_ipc_du_ready_t du_ready = {1ULL, 0x002u, 0u, 0u};
  ASSERT_TRUE(send_client_ctrl(cfd, IAB_IPC_MSG_DU_READY, 1, &du_ready, sizeof(du_ready)));
  {
    std::unique_lock<std::mutex> lk(ctx.mtx);
    ASSERT_TRUE(ctx.cv.wait_for(lk, std::chrono::seconds(2), [&] { return ctx.got_du_ready; }));
    EXPECT_EQ(ctx.du_ready.gnb_du_id, 1ULL);
    EXPECT_EQ(ctx.du_ready.du_bap_address, 0x002u);
    EXPECT_EQ(ctx.du_ready.status, 0u);
  }

  // Client sends PRE_BSR_TRIGGER -> server callback fires
  iab_ipc_pre_bsr_trigger_t bsr = {3, 12, 0, 4096};
  ASSERT_TRUE(send_client_ctrl(cfd, IAB_IPC_MSG_PRE_BSR_TRIGGER, 2, &bsr, sizeof(bsr)));
  {
    std::unique_lock<std::mutex> lk(ctx.mtx);
    ASSERT_TRUE(ctx.cv.wait_for(lk, std::chrono::seconds(2), [&] { return !ctx.pre_bsrs.empty(); }));
    EXPECT_EQ(ctx.pre_bsrs[0].lcg_id, 3u);
    EXPECT_EQ(ctx.pre_bsrs[0].delay_budget_ms, 12u);
    EXPECT_EQ(ctx.pre_bsrs[0].pending_bytes, 4096u);
  }

  // Server sends BH_RLF_EVENT, TIMING_SYNC, TDD_HSNA_CFG -> client receives
  iab_ipc_bh_rlf_event_t rlf = {0x001u, IAB_IPC_BH_RLF_DETECTED, 0, 42u};
  ASSERT_EQ(nr_bap_ipc_send_bh_rlf(&srv, &rlf), 0);
  ASSERT_TRUE(recv_seqpacket_with_fds(cfd, &hdr, &payload, nullptr, nullptr));
  EXPECT_EQ(hdr.msg_type, IAB_IPC_MSG_BH_RLF_EVENT);
  ASSERT_EQ(payload.size(), sizeof(rlf));
  iab_ipc_bh_rlf_event_t rx_rlf = {};
  memcpy(&rx_rlf, payload.data(), sizeof(rx_rlf));
  EXPECT_EQ(rx_rlf.parent_bap_address, 0x001u);
  EXPECT_EQ(rx_rlf.state, IAB_IPC_BH_RLF_DETECTED);
  EXPECT_EQ(rx_rlf.cause, 42u);

  iab_ipc_timing_sync_t tsync = {-1250LL, 5000ULL, 100, 7, -32};
  ASSERT_EQ(nr_bap_ipc_send_timing_sync(&srv, &tsync), 0);
  ASSERT_TRUE(recv_seqpacket_with_fds(cfd, &hdr, &payload, nullptr, nullptr));
  EXPECT_EQ(hdr.msg_type, IAB_IPC_MSG_TIMING_SYNC);
  iab_ipc_timing_sync_t rx_ts = {};
  memcpy(&rx_ts, payload.data(), sizeof(rx_ts));
  EXPECT_EQ(rx_ts.t_delta_ns, -1250LL);
  EXPECT_EQ(rx_ts.sfn, 100u);
  EXPECT_EQ(rx_ts.slot, 7u);

  iab_ipc_tdd_hsna_cfg_t hsna = {};
  hsna.period_slots = 10;
  hsna.num_entries = 10;
  hsna.dl_type[0] = 0;
  hsna.ul_type[1] = 1;
  hsna.flex_type[2] = 2;
  ASSERT_EQ(nr_bap_ipc_send_hsna_cfg(&srv, &hsna), 0);
  ASSERT_TRUE(recv_seqpacket_with_fds(cfd, &hdr, &payload, nullptr, nullptr));
  EXPECT_EQ(hdr.msg_type, IAB_IPC_MSG_TDD_HSNA_CFG);
  iab_ipc_tdd_hsna_cfg_t rx_hsna = {};
  memcpy(&rx_hsna, payload.data(), sizeof(rx_hsna));
  EXPECT_EQ(rx_hsna.period_slots, 10u);
  EXPECT_EQ(rx_hsna.ul_type[1], 1u);
  EXPECT_EQ(rx_hsna.flex_type[2], 2u);

  munmap(shm, sizeof(iab_shm_region_t));
  close(shm_fd);
  close(efds[0]);
  close(efds[1]);
  close(cfd);
  nr_bap_ipc_stop(&srv);

  struct stat st = {};
  EXPECT_NE(stat(uds_path, &st), 0);
  EXPECT_EQ(shm_open(shm_name.c_str(), O_RDWR, 0660), -1);
}

TEST(NrBapIpcTest, BidirectionalTenThousandPduStress)
{
  TempDir tmp;
  char uds_path[108];
  snprintf(uds_path, sizeof(uds_path), "%s/stress.sock", tmp.path);

  MockIpcCtx ctx;
  nr_bap_ipc_callbacks_t cbs = {};
  cbs.on_du_to_mt_pdu = cb_du_to_mt_pdu;
  cbs.ctx = &ctx;

  nr_bap_ipc_server_t srv;
  ASSERT_EQ(nr_bap_ipc_start(&srv, uds_path, &cbs), 0);
  const int cfd = connect_uds_client(uds_path);
  ASSERT_GE(cfd, 0);

  iab_ipc_mt_ready_t mt_ready = {};
  mt_ready.bap_address = 0x002;
  ASSERT_EQ(nr_bap_ipc_publish_mt_ready(&srv, &mt_ready), 0);

  iab_ipc_hdr_t hdr = {};
  std::vector<uint8_t> payload;
  int efds[2] = {-1, -1};
  int nfds = 0;
  ASSERT_TRUE(recv_seqpacket_with_fds(cfd, &hdr, &payload, efds, &nfds));
  ASSERT_EQ(nfds, 2);
  iab_ipc_mt_ready_t rx_mt = {};
  memcpy(&rx_mt, payload.data(), sizeof(rx_mt));

  const int shm_fd = shm_open(rx_mt.shm_name, O_RDWR, 0660);
  ASSERT_GE(shm_fd, 0);
  auto *shm = static_cast<iab_shm_region_t *>(
      mmap(nullptr, sizeof(iab_shm_region_t), PROT_READ | PROT_WRITE, MAP_SHARED, shm_fd, 0));
  ASSERT_NE(shm, MAP_FAILED);

  constexpr uint32_t kNumPdus = 10000;
  std::atomic<uint64_t> mt_to_du_rx_count{0};
  std::atomic<uint64_t> mt_to_du_mismatch{0};

  // Mock DU consumer thread for MT -> DU ring
  std::thread du_consumer([&] {
    while (mt_to_du_rx_count.load(std::memory_order_relaxed) < kNumPdus) {
      uint64_t efd_val = 0;
      while (read(efds[0], &efd_val, sizeof(efd_val)) > 0) {
      }
      for (;;) {
        const uint64_t r = shm->mt_to_du.read_idx.load(std::memory_order_relaxed);
        const uint64_t w = shm->mt_to_du.write_idx.load(std::memory_order_acquire);
        if (r == w) {
          break;
        }
        const iab_shm_slot_t &slot = shm->mt_to_du.slots[r & (IAB_IPC_SHM_RING_CAP - 1u)];
        uint32_t seq = 0;
        memcpy(&seq, slot.data, sizeof(seq));
        if (slot.pdu_len != 64u || seq != static_cast<uint32_t>(mt_to_du_rx_count.load(std::memory_order_relaxed))) {
          mt_to_du_mismatch.fetch_add(1, std::memory_order_relaxed);
        }
        shm->mt_to_du.read_idx.store(r + 1u, std::memory_order_release);
        mt_to_du_rx_count.fetch_add(1, std::memory_order_release);
      }
      if (mt_to_du_rx_count.load(std::memory_order_relaxed) >= kNumPdus) {
        break;
      }
      if (shm->mt_to_du.read_idx.load(std::memory_order_relaxed)
          != shm->mt_to_du.write_idx.load(std::memory_order_acquire)) {
        continue;
      }
      struct pollfd pfd = {efds[0], POLLIN, 0};
      poll(&pfd, 1, 50);
    }
  });

  // Mock DU producer thread for DU -> MT ring
  std::thread du_producer([&] {
    uint8_t buf[64] = {};
    for (uint32_t i = 0; i < kNumPdus; ++i) {
      memcpy(buf, &i, sizeof(i));
      for (;;) {
        const uint64_t w = shm->du_to_mt.write_idx.load(std::memory_order_relaxed);
        const uint64_t r = shm->du_to_mt.read_idx.load(std::memory_order_acquire);
        if ((w - r) < IAB_IPC_SHM_RING_CAP) {
          iab_shm_slot_t &slot = shm->du_to_mt.slots[w & (IAB_IPC_SHM_RING_CAP - 1u)];
          slot.prior_hop_bap = 0x002u;
          slot.next_hop_bap = 0x001u;
          slot.ingress_ch = 1u;
          slot.egress_ch = 2u;
          slot.pdu_len = sizeof(buf);
          slot.flags = IAB_SHM_FLAG_PRE_ROUTED;
          memcpy(slot.data, buf, sizeof(buf));
          shm->du_to_mt.write_idx.store(w + 1u, std::memory_order_release);
          const uint64_t one = 1;
          const ssize_t wr = write(efds[1], &one, sizeof(one));
          (void)wr;
          break;
        }
        std::this_thread::yield();
      }
    }
  });

  // Main thread acts as MT producer pushing 10,000 PDUs into MT -> DU
  {
    uint8_t buf[64] = {};
    for (uint32_t i = 0; i < kNumPdus; ++i) {
      memcpy(buf, &i, sizeof(i));
      while (nr_bap_ipc_push_mt_to_du(&srv, 0x001u, 0x003u, 1u, 0u, IAB_SHM_FLAG_NONE, buf, sizeof(buf)) == -ENOSPC) {
        std::this_thread::yield();
      }
    }
  }

  du_consumer.join();
  du_producer.join();

  const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(5);
  while (ctx.du_to_mt_rx_count.load(std::memory_order_acquire) < kNumPdus
         && std::chrono::steady_clock::now() < deadline) {
    usleep(500);
  }

  EXPECT_EQ(mt_to_du_rx_count.load(), kNumPdus);
  EXPECT_EQ(mt_to_du_mismatch.load(), 0u);
  EXPECT_EQ(ctx.du_to_mt_rx_count.load(), kNumPdus);
  EXPECT_EQ(ctx.du_to_mt_mismatch.load(), 0u);
  EXPECT_EQ(shm->du_to_mt.dropped_full.load(), 0u);

  munmap(shm, sizeof(iab_shm_region_t));
  close(shm_fd);
  close(efds[0]);
  close(efds[1]);
  close(cfd);
  nr_bap_ipc_stop(&srv);
}

TEST(NrBapIpcTest, RingFullBackpressureAndRecovery)
{
  TempDir tmp;
  char uds_path[108];
  snprintf(uds_path, sizeof(uds_path), "%s/full.sock", tmp.path);

  nr_bap_ipc_server_t srv;
  ASSERT_EQ(nr_bap_ipc_start(&srv, uds_path, nullptr), 0);

  uint8_t pdu[16] = {0x80, 0x00, 0x01, 0xaa};
  for (uint32_t i = 0; i < IAB_IPC_SHM_RING_CAP; ++i) {
    ASSERT_EQ(nr_bap_ipc_push_mt_to_du(&srv, 1, 3, 1, 0, IAB_SHM_FLAG_NONE, pdu, sizeof(pdu)), 0);
  }
  EXPECT_EQ(nr_bap_ipc_push_mt_to_du(&srv, 1, 3, 1, 0, IAB_SHM_FLAG_NONE, pdu, sizeof(pdu)), -ENOSPC);
  EXPECT_EQ(srv.shm->mt_to_du.dropped_full.load(std::memory_order_acquire), 1u);

  // Drain 4 slots and verify pushes recover
  const uint64_t r = srv.shm->mt_to_du.read_idx.load(std::memory_order_relaxed);
  srv.shm->mt_to_du.read_idx.store(r + 4u, std::memory_order_release);
  for (int i = 0; i < 4; ++i) {
    EXPECT_EQ(nr_bap_ipc_push_mt_to_du(&srv, 1, 3, 1, 0, IAB_SHM_FLAG_NONE, pdu, sizeof(pdu)), 0);
  }
  EXPECT_EQ(nr_bap_ipc_push_mt_to_du(&srv, 1, 3, 1, 0, IAB_SHM_FLAG_NONE, pdu, sizeof(pdu)), -ENOSPC);
  EXPECT_EQ(srv.shm->mt_to_du.dropped_full.load(std::memory_order_acquire), 2u);

  nr_bap_ipc_stop(&srv);
}

TEST(NrBapIpcTest, MultipleCreateDestroyAndReconnectCycles)
{
  TempDir tmp;
  char uds_path[108];
  snprintf(uds_path, sizeof(uds_path), "%s/reconn.sock", tmp.path);

  for (int cycle = 0; cycle < 3; ++cycle) {
    nr_bap_ipc_server_t srv;
    ASSERT_EQ(nr_bap_ipc_start(&srv, uds_path, nullptr), 0);

    iab_ipc_mt_ready_t mt_ready = {};
    mt_ready.bap_address = static_cast<uint16_t>(2 + cycle);
    ASSERT_EQ(nr_bap_ipc_publish_mt_ready(&srv, &mt_ready), 0);

    // Connect client #1, receive MT_READY, then disconnect
    int c1 = connect_uds_client(uds_path);
    ASSERT_GE(c1, 0);
    iab_ipc_hdr_t hdr = {};
    std::vector<uint8_t> payload;
    int efds1[2] = {-1, -1};
    int nfds1 = 0;
    ASSERT_TRUE(recv_seqpacket_with_fds(c1, &hdr, &payload, efds1, &nfds1));
    ASSERT_EQ(nfds1, 2);
    close(efds1[0]);
    close(efds1[1]);
    close(c1);

    // Reconnect client #2 and verify MT_READY is re-sent cleanly
    int c2 = connect_uds_client(uds_path);
    ASSERT_GE(c2, 0);
    int efds2[2] = {-1, -1};
    int nfds2 = 0;
    ASSERT_TRUE(recv_seqpacket_with_fds(c2, &hdr, &payload, efds2, &nfds2));
    EXPECT_EQ(hdr.msg_type, IAB_IPC_MSG_MT_READY);
    ASSERT_EQ(nfds2, 2);
    iab_ipc_mt_ready_t rx = {};
    memcpy(&rx, payload.data(), sizeof(rx));
    EXPECT_EQ(rx.bap_address, static_cast<uint16_t>(2 + cycle));
    close(efds2[0]);
    close(efds2[1]);
    close(c2);

    nr_bap_ipc_stop(&srv);
  }
}

TEST(NrBapIpcTest, MtUpdateAndParentRouteCfgRoundTrip)
{
  TempDir tmp;
  char uds_path[108];
  snprintf(uds_path, sizeof(uds_path), "%s/pr.sock", tmp.path);

  struct RouteCbCtx {
    std::atomic<int> calls{0};
    iab_ipc_parent_route_cfg_t last{};
  } cb_ctx;

  nr_bap_ipc_callbacks_t cbs = {};
  cbs.ctx = &cb_ctx;
  cbs.on_parent_route_cfg = [](void *c, const iab_ipc_parent_route_cfg_t *cfg) {
    auto *rc = static_cast<RouteCbCtx *>(c);
    rc->last = *cfg;
    rc->calls.fetch_add(1, std::memory_order_release);
  };

  nr_bap_ipc_server_t srv;
  ASSERT_EQ(nr_bap_ipc_start(&srv, uds_path, &cbs), 0);

  iab_ipc_mt_ready_t init_ready = {};
  init_ready.bap_address = 0x003;
  init_ready.donor_bap_address = 0x001;
  init_ready.parent_bap_address = 0x001;
  init_ready.default_ul_path_id = 0;
  init_ready.default_ul_bh_rlc_ch = 1;
  ASSERT_EQ(nr_bap_ipc_publish_mt_ready(&srv, &init_ready), 0);

  int cfd = connect_uds_client(uds_path);
  ASSERT_GE(cfd, 0);

  iab_ipc_hdr_t hdr = {};
  std::vector<uint8_t> payload;
  int efds[2] = {-1, -1};
  int nfds = 0;
  ASSERT_TRUE(recv_seqpacket_with_fds(cfd, &hdr, &payload, efds, &nfds));
  EXPECT_EQ(hdr.msg_type, IAB_IPC_MSG_MT_READY);
  ASSERT_EQ(nfds, 2);
  close(efds[0]);
  close(efds[1]);

  // Client sends PARENT_ROUTE_CFG (16 bytes)
  iab_ipc_parent_route_cfg_t route_cfg = {};
  static_assert(sizeof(route_cfg) == 16, "wire ABI must be 16 bytes");
  route_cfg.parent_bap_address = 0x002;
  route_cfg.donor_bap_address = 0x001;
  route_cfg.default_ul_path_id = 3;
  route_cfg.default_ul_bh_rlc_ch = 2;
  route_cfg.replace_routes = 1;

  struct {
    iab_ipc_hdr_t hdr;
    iab_ipc_parent_route_cfg_t cfg;
  } __attribute__((packed)) wire = {};
  wire.hdr.magic = IAB_IPC_MAGIC;
  wire.hdr.version = IAB_IPC_VERSION;
  wire.hdr.msg_type = IAB_IPC_MSG_PARENT_ROUTE_CFG;
  wire.hdr.payload_len = sizeof(route_cfg);
  wire.cfg = route_cfg;
  ASSERT_EQ(send(cfd, &wire, sizeof(wire), 0), static_cast<ssize_t>(sizeof(wire)));

  for (int i = 0; i < 100 && cb_ctx.calls.load(std::memory_order_acquire) == 0; ++i) {
    usleep(5000);
  }
  ASSERT_EQ(cb_ctx.calls.load(std::memory_order_acquire), 1);
  EXPECT_EQ(cb_ctx.last.parent_bap_address, 0x002u);
  EXPECT_EQ(cb_ctx.last.donor_bap_address, 0x001u);
  EXPECT_EQ(cb_ctx.last.default_ul_path_id, 3u);
  EXPECT_EQ(cb_ctx.last.default_ul_bh_rlc_ch, 2u);
  EXPECT_EQ(cb_ctx.last.replace_routes, 1u);

  // Server pushes MT_UPDATE (0 fds) to connected client
  iab_ipc_mt_ready_t upd = init_ready;
  upd.parent_bap_address = 0x002;
  upd.default_ul_path_id = 3;
  upd.default_ul_bh_rlc_ch = 2;
  ASSERT_EQ(nr_bap_ipc_publish_mt_update(&srv, &upd), 0);

  int ufds[2] = {-1, -1};
  int nufds = 0;
  ASSERT_TRUE(recv_seqpacket_with_fds(cfd, &hdr, &payload, ufds, &nufds));
  EXPECT_EQ(hdr.msg_type, IAB_IPC_MSG_MT_UPDATE);
  EXPECT_EQ(nufds, 0);
  ASSERT_EQ(payload.size(), sizeof(iab_ipc_mt_ready_t));
  iab_ipc_mt_ready_t rx_upd = {};
  memcpy(&rx_upd, payload.data(), sizeof(rx_upd));
  EXPECT_EQ(rx_upd.parent_bap_address, 0x002u);
  EXPECT_EQ(rx_upd.default_ul_path_id, 3u);
  EXPECT_EQ(rx_upd.default_ul_bh_rlc_ch, 2u);

  close(cfd);
  nr_bap_ipc_stop(&srv);
}

TEST(NrBapIpcTest, BapRouteCfgRoundTrip)
{
  TempDir tmp;
  char uds_path[108];
  snprintf(uds_path, sizeof(uds_path), "%s/br.sock", tmp.path);

  struct RouteCbCtx {
    std::atomic<int> calls{0};
    iab_ipc_bap_route_cfg_t last{};
  } cb_ctx;

  nr_bap_ipc_callbacks_t cbs = {};
  cbs.ctx = &cb_ctx;
  cbs.on_bap_route_cfg = [](void *c, const iab_ipc_bap_route_cfg_t *cfg) {
    auto *rc = static_cast<RouteCbCtx *>(c);
    rc->last = *cfg;
    rc->calls.fetch_add(1, std::memory_order_release);
  };

  nr_bap_ipc_server_t srv;
  ASSERT_EQ(nr_bap_ipc_start(&srv, uds_path, &cbs), 0);

  int cfd = connect_uds_client(uds_path);
  ASSERT_GE(cfd, 0);

  iab_ipc_bap_route_cfg_t bcfg = {};
  static_assert(sizeof(bcfg) == 16, "iab_ipc_bap_route_cfg_t must be 16 bytes");
  bcfg.bap_address = 0x003;
  bcfg.bap_path_id = 0;
  bcfg.next_hop_bap_address = 0x003;
  bcfg.is_remove = 0;

  struct {
    iab_ipc_hdr_t hdr;
    iab_ipc_bap_route_cfg_t cfg;
  } __attribute__((packed)) wire = {};
  wire.hdr.magic = IAB_IPC_MAGIC;
  wire.hdr.version = IAB_IPC_VERSION;
  wire.hdr.msg_type = IAB_IPC_MSG_BAP_ROUTE_CFG;
  wire.hdr.payload_len = sizeof(bcfg);
  wire.cfg = bcfg;
  ASSERT_EQ(send(cfd, &wire, sizeof(wire), 0), static_cast<ssize_t>(sizeof(wire)));

  for (int i = 0; i < 100 && cb_ctx.calls.load(std::memory_order_acquire) == 0; ++i) {
    usleep(5000);
  }
  ASSERT_EQ(cb_ctx.calls.load(std::memory_order_acquire), 1);
  EXPECT_EQ(cb_ctx.last.bap_address, 0x003u);
  EXPECT_EQ(cb_ctx.last.bap_path_id, 0u);
  EXPECT_EQ(cb_ctx.last.next_hop_bap_address, 0x003u);
  EXPECT_EQ(cb_ctx.last.is_remove, 0u);

  wire.cfg.is_remove = 1;
  ASSERT_EQ(send(cfd, &wire, sizeof(wire), 0), static_cast<ssize_t>(sizeof(wire)));
  for (int i = 0; i < 100 && cb_ctx.calls.load(std::memory_order_acquire) < 2; ++i) {
    usleep(5000);
  }
  ASSERT_EQ(cb_ctx.calls.load(std::memory_order_acquire), 2);
  EXPECT_EQ(cb_ctx.last.is_remove, 1u);

  close(cfd);
  nr_bap_ipc_stop(&srv);
}

TEST(NrBapIpcTest, DuToMtBackpressureRetryDeliversWithoutDrop)
{
  TempDir tmp;
  char uds_path[108];
  snprintf(uds_path, sizeof(uds_path), "%s/bp.sock", tmp.path);

  struct BackpressureCtx {
    nr_bap_ipc_server_t *srv = nullptr;
    std::mutex mtx;
    std::condition_variable cv;
    std::atomic<int> attempts{0};
    std::vector<uint64_t> observed_read_idx;
    std::vector<std::vector<uint8_t>> delivered_pdus;
    std::vector<uint16_t> delivered_next_hops;
    std::vector<uint16_t> delivered_egress_chs;
  } bp_ctx;

  nr_bap_ipc_callbacks_t cbs = {};
  cbs.ctx = &bp_ctx;
  cbs.on_du_to_mt_pdu = [](void *c,
                          uint16_t /*prior_hop*/,
                          uint16_t next_hop,
                          uint16_t /*ingress_ch*/,
                          uint16_t egress_ch,
                          uint16_t /*flags*/,
                          const uint8_t *pdu,
                          size_t pdu_len) -> int {
    auto *b = static_cast<BackpressureCtx *>(c);
    const int call_idx = b->attempts.fetch_add(1, std::memory_order_acq_rel);
    const uint64_t cur_read_idx = b->srv->shm->du_to_mt.read_idx.load(std::memory_order_acquire);
    {
      std::lock_guard<std::mutex> lk(b->mtx);
      b->observed_read_idx.push_back(cur_read_idx);
    }
    if (call_idx < 3) {
      return -EAGAIN;
    }
    {
      std::lock_guard<std::mutex> lk(b->mtx);
      b->delivered_pdus.emplace_back(pdu, pdu + pdu_len);
      b->delivered_next_hops.push_back(next_hop);
      b->delivered_egress_chs.push_back(egress_ch);
    }
    b->cv.notify_all();
    return 0;
  };

  nr_bap_ipc_server_t srv;
  bp_ctx.srv = &srv;
  ASSERT_EQ(nr_bap_ipc_start(&srv, uds_path, &cbs), 0);

  const uint8_t pdu1[12] = {0x80, 0x01, 0x02, 0x03, 0xaa, 0xbb, 0xcc, 0xdd, 0x11, 0x22, 0x33, 0x44};
  const uint8_t pdu2[8] = {0x80, 0x04, 0x05, 0x06, 0xee, 0xff, 0x77, 0x88};

  // Push PDU #1 into du_to_mt ring
  {
    const uint64_t w = srv.shm->du_to_mt.write_idx.load(std::memory_order_relaxed);
    iab_shm_slot_t &slot = srv.shm->du_to_mt.slots[w & (IAB_IPC_SHM_RING_CAP - 1u)];
    slot.prior_hop_bap = 0x002u;
    slot.next_hop_bap = 0x001u;
    slot.ingress_ch = 1u;
    slot.egress_ch = 2u;
    slot.pdu_len = sizeof(pdu1);
    slot.flags = IAB_SHM_FLAG_PRE_ROUTED;
    memcpy(slot.data, pdu1, sizeof(pdu1));
    srv.shm->du_to_mt.write_idx.store(w + 1u, std::memory_order_release);
    const uint64_t one = 1;
    ASSERT_EQ(write(srv.du_to_mt_efd, &one, sizeof(one)), static_cast<ssize_t>(sizeof(one)));
  }

  {
    std::unique_lock<std::mutex> lk(bp_ctx.mtx);
    ASSERT_TRUE(bp_ctx.cv.wait_for(lk, std::chrono::seconds(2), [&] { return bp_ctx.delivered_pdus.size() >= 1u; }));
  }

  // Push PDU #2 and verify immediate delivery without further backpressure
  {
    const uint64_t w = srv.shm->du_to_mt.write_idx.load(std::memory_order_relaxed);
    iab_shm_slot_t &slot = srv.shm->du_to_mt.slots[w & (IAB_IPC_SHM_RING_CAP - 1u)];
    slot.prior_hop_bap = 0x002u;
    slot.next_hop_bap = 0x001u;
    slot.ingress_ch = 1u;
    slot.egress_ch = 3u;
    slot.pdu_len = sizeof(pdu2);
    slot.flags = IAB_SHM_FLAG_PRE_ROUTED;
    memcpy(slot.data, pdu2, sizeof(pdu2));
    srv.shm->du_to_mt.write_idx.store(w + 1u, std::memory_order_release);
    const uint64_t one = 1;
    ASSERT_EQ(write(srv.du_to_mt_efd, &one, sizeof(one)), static_cast<ssize_t>(sizeof(one)));
  }

  {
    std::unique_lock<std::mutex> lk(bp_ctx.mtx);
    ASSERT_TRUE(bp_ctx.cv.wait_for(lk, std::chrono::seconds(2), [&] { return bp_ctx.delivered_pdus.size() >= 2u; }));
    EXPECT_EQ(bp_ctx.attempts.load(std::memory_order_acquire), 5);
    ASSERT_EQ(bp_ctx.observed_read_idx.size(), 5u);
    // First 4 calls (3x -EAGAIN + 1x success) must observe read_idx == 0 before advancing
    EXPECT_EQ(bp_ctx.observed_read_idx[0], 0u);
    EXPECT_EQ(bp_ctx.observed_read_idx[1], 0u);
    EXPECT_EQ(bp_ctx.observed_read_idx[2], 0u);
    EXPECT_EQ(bp_ctx.observed_read_idx[3], 0u);
    // Second PDU must observe read_idx == 1
    EXPECT_EQ(bp_ctx.observed_read_idx[4], 1u);

    ASSERT_EQ(bp_ctx.delivered_pdus[0].size(), sizeof(pdu1));
    EXPECT_EQ(memcmp(bp_ctx.delivered_pdus[0].data(), pdu1, sizeof(pdu1)), 0);
    EXPECT_EQ(bp_ctx.delivered_next_hops[0], 0x001u);
    EXPECT_EQ(bp_ctx.delivered_egress_chs[0], 2u);

    ASSERT_EQ(bp_ctx.delivered_pdus[1].size(), sizeof(pdu2));
    EXPECT_EQ(memcmp(bp_ctx.delivered_pdus[1].data(), pdu2, sizeof(pdu2)), 0);
    EXPECT_EQ(bp_ctx.delivered_egress_chs[1], 3u);
  }
  EXPECT_EQ(srv.shm->du_to_mt.read_idx.load(std::memory_order_acquire), 2u);

  nr_bap_ipc_stop(&srv);
}

TEST(NrBapIpcTest, StopExitsImmediatelyDuringDuToMtBackpressure)
{
  TempDir tmp;
  char uds_path[108];
  snprintf(uds_path, sizeof(uds_path), "%s/stop.sock", tmp.path);

  struct StopCtx {
    std::mutex mtx;
    std::condition_variable cv;
    std::atomic<int> attempts{0};
  } stop_ctx;

  nr_bap_ipc_callbacks_t cbs = {};
  cbs.ctx = &stop_ctx;
  cbs.on_du_to_mt_pdu = [](void *c,
                          uint16_t /*prior_hop*/,
                          uint16_t /*next_hop*/,
                          uint16_t /*ingress_ch*/,
                          uint16_t /*egress_ch*/,
                          uint16_t /*flags*/,
                          const uint8_t * /*pdu*/,
                          size_t /*pdu_len*/) -> int {
    auto *s = static_cast<StopCtx *>(c);
    s->attempts.fetch_add(1, std::memory_order_release);
    s->cv.notify_all();
    return -EAGAIN;
  };

  nr_bap_ipc_server_t srv;
  ASSERT_EQ(nr_bap_ipc_start(&srv, uds_path, &cbs), 0);

  const uint8_t pdu[16] = {0x80, 0x01, 0x02, 0x03};
  {
    const uint64_t w = srv.shm->du_to_mt.write_idx.load(std::memory_order_relaxed);
    iab_shm_slot_t &slot = srv.shm->du_to_mt.slots[w & (IAB_IPC_SHM_RING_CAP - 1u)];
    slot.prior_hop_bap = 0x002u;
    slot.next_hop_bap = 0x001u;
    slot.ingress_ch = 1u;
    slot.egress_ch = 2u;
    slot.pdu_len = sizeof(pdu);
    slot.flags = IAB_SHM_FLAG_PRE_ROUTED;
    memcpy(slot.data, pdu, sizeof(pdu));
    srv.shm->du_to_mt.write_idx.store(w + 1u, std::memory_order_release);
    const uint64_t one = 1;
    ASSERT_EQ(write(srv.du_to_mt_efd, &one, sizeof(one)), static_cast<ssize_t>(sizeof(one)));
  }

  {
    std::unique_lock<std::mutex> lk(stop_ctx.mtx);
    ASSERT_TRUE(stop_ctx.cv.wait_for(lk, std::chrono::seconds(2), [&] {
      return stop_ctx.attempts.load(std::memory_order_acquire) >= 1;
    }));
  }

  const auto t0 = std::chrono::steady_clock::now();
  nr_bap_ipc_stop(&srv);
  const auto elapsed_ms =
      std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - t0).count();

  // Must wake immediately on rx_stop_efd rather than sleeping through the 500 ms retry window
  EXPECT_LT(elapsed_ms, 150);
  EXPECT_LT(stop_ctx.attempts.load(std::memory_order_acquire), 50);
}

TEST(NrBapIpc, Phase7TddAndMtUpdateMessagesRoundtrip)
{
  // Verify exact ABI struct sizes mandated by SPEC_PHASE7
  EXPECT_EQ(IAB_IPC_MAGIC, 0x49414235u);
  EXPECT_EQ(IAB_IPC_VERSION, 1u);
  EXPECT_EQ(sizeof(iab_ipc_timing_sync_t), 24u);
  EXPECT_EQ(sizeof(iab_ipc_tdd_hsna_cfg_t), 484u);
  EXPECT_EQ(sizeof(iab_ipc_pre_bsr_trigger_t), 8u);

  char dir[] = "/tmp/bap_ipc_p7_XXXXXX";
  ASSERT_NE(mkdtemp(dir), nullptr);
  char uds[108];
  snprintf(uds, sizeof(uds), "%s/bus.sock", dir);

  struct CbCtx {
    std::mutex mtx;
    std::condition_variable cv;
    bool got_pre_bsr = false;
    iab_ipc_pre_bsr_trigger_t trig = {};
  } cb_ctx;

  nr_bap_ipc_callbacks_t cbs = {};
  cbs.ctx = &cb_ctx;
  cbs.on_pre_bsr_trigger = [](void *c, const iab_ipc_pre_bsr_trigger_t *t) {
    auto *ctx = static_cast<CbCtx *>(c);
    std::lock_guard<std::mutex> lk(ctx->mtx);
    ctx->trig = *t;
    ctx->got_pre_bsr = true;
    ctx->cv.notify_all();
  };

  nr_bap_ipc_server_t srv;
  ASSERT_EQ(nr_bap_ipc_start(&srv, uds, &cbs), 0);

  const int cfd = socket(AF_UNIX, SOCK_SEQPACKET, 0);
  ASSERT_GE(cfd, 0);
  struct sockaddr_un uaddr = {};
  uaddr.sun_family = AF_UNIX;
  snprintf(uaddr.sun_path, sizeof(uaddr.sun_path), "%s", uds);
  ASSERT_EQ(connect(cfd, reinterpret_cast<struct sockaddr *>(&uaddr), sizeof(uaddr)), 0);

  auto recv_frame = [](int fd, iab_ipc_hdr_t *out_hdr, std::vector<uint8_t> *out_payload) -> bool {
    struct pollfd pfd = {fd, POLLIN, 0};
    if (poll(&pfd, 1, 2000) <= 0)
      return false;
    uint8_t buf[2048] = {};
    const ssize_t n = recv(fd, buf, sizeof(buf), 0);
    if (n < static_cast<ssize_t>(sizeof(iab_ipc_hdr_t)))
      return false;
    memcpy(out_hdr, buf, sizeof(*out_hdr));
    out_payload->assign(buf + sizeof(iab_ipc_hdr_t), buf + n);
    return true;
  };

  iab_ipc_mt_ready_t mt = {};
  mt.bap_address = 0x002;
  mt.donor_bap_address = 0x001;
  mt.parent_bap_address = 0x001;
  mt.has_ipv4 = 1;
  ASSERT_EQ(inet_pton(AF_INET, "10.53.3.20", &mt.f1c_ipv4_be), 1);
  mt.f1u_ipv4_be = mt.f1c_ipv4_be;
  ASSERT_EQ(nr_bap_ipc_publish_mt_ready(&srv, &mt), 0);

  iab_ipc_hdr_t hdr = {};
  std::vector<uint8_t> payload;
  ASSERT_TRUE(recv_frame(cfd, &hdr, &payload));
  EXPECT_EQ(hdr.msg_type, IAB_IPC_MSG_MT_READY);

  // Msg 3: TIMING_SYNC
  iab_ipc_timing_sync_t sync = {};
  sync.t_delta_ns = -125000;
  sync.ta_ns = 32000;
  sync.sfn = 42;
  sync.slot = 7;
  ASSERT_EQ(nr_bap_ipc_send_timing_sync(&srv, &sync), 0);
  ASSERT_TRUE(recv_frame(cfd, &hdr, &payload));
  EXPECT_EQ(hdr.msg_type, IAB_IPC_MSG_TIMING_SYNC);
  ASSERT_EQ(payload.size(), sizeof(sync));
  iab_ipc_timing_sync_t got_sync = {};
  memcpy(&got_sync, payload.data(), sizeof(got_sync));
  EXPECT_EQ(got_sync.t_delta_ns, -125000);
  EXPECT_EQ(got_sync.sfn, 42u);

  // Msg 4: TDD_HSNA_CFG
  iab_ipc_tdd_hsna_cfg_t hsna = {};
  hsna.period_slots = 10;
  hsna.num_entries = 10;
  hsna.dl_type[0] = 0; // H
  hsna.dl_type[1] = 3; // S_IA
  hsna.ul_type[1] = 2; // NA
  ASSERT_EQ(nr_bap_ipc_send_hsna_cfg(&srv, &hsna), 0);
  ASSERT_TRUE(recv_frame(cfd, &hdr, &payload));
  EXPECT_EQ(hdr.msg_type, IAB_IPC_MSG_TDD_HSNA_CFG);
  ASSERT_EQ(payload.size(), sizeof(hsna));
  iab_ipc_tdd_hsna_cfg_t got_hsna = {};
  memcpy(&got_hsna, payload.data(), sizeof(got_hsna));
  EXPECT_EQ(got_hsna.dl_type[1], 3u);
  EXPECT_EQ(got_hsna.ul_type[1], 2u);

  // Msg 7: MT_UPDATE (handoff IP update)
  ASSERT_EQ(inet_pton(AF_INET, "10.53.4.20", &mt.f1c_ipv4_be), 1);
  mt.f1u_ipv4_be = mt.f1c_ipv4_be;
  ASSERT_EQ(nr_bap_ipc_publish_mt_update(&srv, &mt), 0);
  ASSERT_TRUE(recv_frame(cfd, &hdr, &payload));
  EXPECT_EQ(hdr.msg_type, IAB_IPC_MSG_MT_UPDATE);

  // Msg 5: PRE_BSR_TRIGGER (DU -> MT)
  struct {
    iab_ipc_hdr_t hdr;
    iab_ipc_pre_bsr_trigger_t body;
  } __attribute__((packed)) msg5 = {};
  msg5.hdr.magic = IAB_IPC_MAGIC;
  msg5.hdr.version = IAB_IPC_VERSION;
  msg5.hdr.msg_type = IAB_IPC_MSG_PRE_BSR_TRIGGER;
  msg5.hdr.seq = 1;
  msg5.hdr.payload_len = sizeof(msg5.body);
  msg5.body.lcg_id = 3;
  msg5.body.delay_budget_ms = 2;
  msg5.body.pending_bytes = 8192;
  ASSERT_EQ(send(cfd, &msg5, sizeof(msg5), 0), static_cast<ssize_t>(sizeof(msg5)));

  {
    std::unique_lock<std::mutex> lk(cb_ctx.mtx);
    ASSERT_TRUE(cb_ctx.cv.wait_for(lk, std::chrono::seconds(2), [&] { return cb_ctx.got_pre_bsr; }));
    EXPECT_EQ(cb_ctx.trig.lcg_id, 3u);
    EXPECT_EQ(cb_ctx.trig.pending_bytes, 8192u);
  }

  close(cfd);

  // MT_UPDATE before a client is connected/reconnected returns -ENOTCONN while refreshing cached mt_ready
  ASSERT_EQ(inet_pton(AF_INET, "10.53.4.21", &mt.f1c_ipv4_be), 1);
  mt.f1u_ipv4_be = mt.f1c_ipv4_be;
  // Wait briefly for ctrl_thread to process EOF and reset client_fd = -1
  for (int i = 0; i < 40 && atomic_load_explicit(&srv.client_connected, std::memory_order_acquire); ++i) {
    usleep(5000);
  }
  EXPECT_EQ(nr_bap_ipc_publish_mt_update(&srv, &mt), -ENOTCONN);
  EXPECT_EQ(srv.mt_ready.f1c_ipv4_be, mt.f1c_ipv4_be);

  nr_bap_ipc_stop(&srv);
  unlink(uds);
  rmdir(dir);
}

TEST(NrBapIpcTest, ShmRingLatencyTimestampAndBackwardCompatZeroSkip)
{
  TempDir tmp;
  char uds_path[108];
  snprintf(uds_path, sizeof(uds_path), "%s/lat.sock", tmp.path);

  MockIpcCtx ctx;
  ctx.capture_pdus = true;
  nr_bap_ipc_callbacks_t cbs = {};
  cbs.on_du_to_mt_pdu = cb_du_to_mt_pdu;
  cbs.ctx = &ctx;

  nr_bap_ipc_server_t srv;
  ASSERT_EQ(nr_bap_ipc_start(&srv, uds_path, &cbs), 0);
  const int cfd = connect_uds_client(uds_path);
  ASSERT_GE(cfd, 0);

  iab_ipc_mt_ready_t mt_ready = {};
  mt_ready.bap_address = 0x002;
  ASSERT_EQ(nr_bap_ipc_publish_mt_ready(&srv, &mt_ready), 0);

  iab_ipc_hdr_t hdr = {};
  std::vector<uint8_t> payload;
  int efds[2] = {-1, -1};
  int nfds = 0;
  ASSERT_TRUE(recv_seqpacket_with_fds(cfd, &hdr, &payload, efds, &nfds));
  iab_ipc_mt_ready_t rx_mt = {};
  memcpy(&rx_mt, payload.data(), sizeof(rx_mt));

  const int shm_fd = shm_open(rx_mt.shm_name, O_RDWR, 0660);
  ASSERT_GE(shm_fd, 0);
  auto *shm = static_cast<iab_shm_region_t *>(
      mmap(nullptr, sizeof(iab_shm_region_t), PROT_READ | PROT_WRITE, MAP_SHARED, shm_fd, 0));
  ASSERT_NE(shm, MAP_FAILED);

  // 1. MT->DU push stamps hdr_pad[0..7] with non-zero CLOCK_MONOTONIC timestamp
  uint8_t pdu[32] = {0x80, 0x00, 0x01, 0x55};
  ASSERT_EQ(nr_bap_ipc_push_mt_to_du(&srv, 0x002u, 0x001u, 1u, 1u, IAB_SHM_FLAG_NONE, pdu, sizeof(pdu)), 0);
  uint64_t stamped_ns = 0;
  memcpy(&stamped_ns, shm->mt_to_du.slots[0].hdr_pad, sizeof(stamped_ns));
  EXPECT_GT(stamped_ns, 0ULL);

  // 2. DU->MT slot with tx_mono_ns == 0 (legacy producer) is delivered without recording latency
  {
    const uint64_t w = shm->du_to_mt.write_idx.load(std::memory_order_relaxed);
    iab_shm_slot_t &slot = shm->du_to_mt.slots[w & (IAB_IPC_SHM_RING_CAP - 1u)];
    memset(&slot, 0, sizeof(slot));
    slot.prior_hop_bap = 0x002u;
    slot.next_hop_bap = 0x001u;
    slot.ingress_ch = 1u;
    slot.egress_ch = 2u;
    slot.pdu_len = sizeof(pdu);
    slot.flags = IAB_SHM_FLAG_PRE_ROUTED;
    memcpy(slot.data, pdu, sizeof(pdu));
    shm->du_to_mt.write_idx.store(w + 1u, std::memory_order_release);
    const uint64_t one = 1;
    ASSERT_EQ(write(efds[1], &one, sizeof(one)), static_cast<ssize_t>(sizeof(one)));
  }
  {
    std::unique_lock<std::mutex> lk(ctx.mtx);
    ASSERT_TRUE(ctx.cv.wait_for(lk, std::chrono::seconds(2), [&] { return ctx.du_to_mt_rx_count.load() == 1u; }));
  }
  nr_bap_latency_summary_t sum = {};
  nr_bap_ipc_get_rx_latency_summary(&srv, &sum);
  EXPECT_EQ(sum.count, 0u);

  // 3. DU->MT slot with valid tx_mono_ns records sample into ipc_rx_latency_hist
  {
    const uint64_t w = shm->du_to_mt.write_idx.load(std::memory_order_relaxed);
    iab_shm_slot_t &slot = shm->du_to_mt.slots[w & (IAB_IPC_SHM_RING_CAP - 1u)];
    memset(&slot, 0, sizeof(slot));
    slot.prior_hop_bap = 0x002u;
    slot.next_hop_bap = 0x001u;
    slot.ingress_ch = 1u;
    slot.egress_ch = 2u;
    slot.pdu_len = sizeof(pdu);
    slot.flags = IAB_SHM_FLAG_PRE_ROUTED;
    const uint64_t ts_ns = nr_bap_mono_ns();
    memcpy(slot.hdr_pad, &ts_ns, sizeof(ts_ns));
    memcpy(slot.data, pdu, sizeof(pdu));
    shm->du_to_mt.write_idx.store(w + 1u, std::memory_order_release);
    const uint64_t one = 1;
    ASSERT_EQ(write(efds[1], &one, sizeof(one)), static_cast<ssize_t>(sizeof(one)));
  }
  {
    std::unique_lock<std::mutex> lk(ctx.mtx);
    ASSERT_TRUE(ctx.cv.wait_for(lk, std::chrono::seconds(2), [&] { return ctx.du_to_mt_rx_count.load() == 2u; }));
  }
  nr_bap_ipc_get_rx_latency_summary(&srv, &sum);
  EXPECT_EQ(sum.count, 1u);
  EXPECT_LT(sum.p99_us, 10000.0);

  munmap(shm, sizeof(iab_shm_region_t));
  close(shm_fd);
  close(efds[0]);
  close(efds[1]);
  close(cfd);
  nr_bap_ipc_stop(&srv);
}

TEST(NrBapIpcTest, ScgStatusMsg16ByteRoundTrip)
{
  char tmp_dir[] = "/tmp/iab_ipc_scg_XXXXXX";
  ASSERT_NE(mkdtemp(tmp_dir), nullptr);
  char uds_path[108] = {};
  snprintf(uds_path, sizeof(uds_path), "%s/bap.sock", tmp_dir);

  nr_bap_ipc_callbacks_t cbs = {};
  nr_bap_ipc_server_t srv;
  ASSERT_EQ(nr_bap_ipc_start(&srv, uds_path, &cbs), 0);

  const int cfd = socket(AF_UNIX, SOCK_SEQPACKET, 0);
  ASSERT_GE(cfd, 0);
  struct sockaddr_un addr = {};
  addr.sun_family = AF_UNIX;
  snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", uds_path);
  ASSERT_EQ(connect(cfd, reinterpret_cast<struct sockaddr *>(&addr), sizeof(addr)), 0);

  // Wait briefly for server accept
  std::this_thread::sleep_for(std::chrono::milliseconds(20));

  uint32_t f1c_be = 0, f1u_be = 0;
  ASSERT_EQ(inet_pton(AF_INET, "10.53.4.10", &f1c_be), 1);
  ASSERT_EQ(inet_pton(AF_INET, "10.53.4.11", &f1u_be), 1);

  iab_ipc_scg_status_t scg = {};
  scg.scg_parent_bap_address = 0x004u;
  scg.scg_donor_bap_address = 0x001u;
  scg.scg_f1c_ipv4_be = f1c_be;
  scg.scg_f1u_ipv4_be = f1u_be;
  scg.active = 1u;
  scg.link_up = 1u;
  ASSERT_EQ(nr_bap_ipc_send_scg_status(&srv, &scg), 0);

  struct pollfd pfd = {.fd = cfd, .events = POLLIN, .revents = 0};
  ASSERT_GT(poll(&pfd, 1, 2000), 0);
  uint8_t buf[64] = {};
  const ssize_t n = recv(cfd, buf, sizeof(buf), 0);
  ASSERT_EQ(n, static_cast<ssize_t>(sizeof(iab_ipc_hdr_t) + sizeof(iab_ipc_scg_status_t)));

  iab_ipc_hdr_t hdr = {};
  memcpy(&hdr, buf, sizeof(hdr));
  EXPECT_EQ(hdr.magic, IAB_IPC_MAGIC);
  EXPECT_EQ(hdr.version, IAB_IPC_VERSION);
  EXPECT_EQ(hdr.msg_type, IAB_IPC_MSG_SCG_STATUS);
  EXPECT_EQ(hdr.payload_len, 16u);

  iab_ipc_scg_status_t rx = {};
  memcpy(&rx, buf + sizeof(hdr), sizeof(rx));
  EXPECT_EQ(rx.scg_parent_bap_address, 0x004u);
  EXPECT_EQ(rx.scg_donor_bap_address, 0x001u);
  EXPECT_EQ(rx.scg_f1c_ipv4_be, f1c_be);
  EXPECT_EQ(rx.scg_f1u_ipv4_be, f1u_be);
  EXPECT_EQ(rx.active, 1u);
  EXPECT_EQ(rx.link_up, 1u);

  close(cfd);
  nr_bap_ipc_stop(&srv);
  unlink(uds_path);
  rmdir(tmp_dir);
}

} // namespace

int main(int argc, char **argv)
{
  logInit();
  g_log->log_component[BAP].level = OAILOG_INFO;
  testing::InitGoogleTest(&argc, argv);
  const int rc = RUN_ALL_TESTS();
  logTerm();
  return rc;
}
