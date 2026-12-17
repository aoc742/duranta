/*
 * SPDX-License-Identifier: LicenseRef-CSSL-1.0
 */

#define _GNU_SOURCE
#include "nr_bap_ipc.h"
#include "common/utils/LOG/log.h"

#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/eventfd.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/uio.h>
#include <sys/un.h>
#include <unistd.h>

static IAB_IPC_ATOMIC(uint32_t) g_iab_shm_seq = 0;
static IAB_IPC_ATOMIC(int) g_iab_ipc_rt_prio = 0;
static IAB_IPC_ATOMIC(int) g_iab_ipc_cpu_core = -1;
static IAB_IPC_ATOMIC(bool) g_iab_ipc_sched_warned = false;
static IAB_IPC_ATOMIC(bool) g_iab_ipc_aff_warned = false;

void nr_bap_ipc_set_rt_params(int rt_priority, int cpu_core)
{
  if (rt_priority < 0) {
    rt_priority = 0;
  } else if (rt_priority > 99) {
    rt_priority = 99;
  }
  atomic_store_explicit(&g_iab_ipc_rt_prio, rt_priority, memory_order_release);
  atomic_store_explicit(&g_iab_ipc_cpu_core, cpu_core, memory_order_release);
}

static void apply_ipc_rt_attrs(const char *role_name)
{
  const int prio = atomic_load_explicit(&g_iab_ipc_rt_prio, memory_order_acquire);
  const int core = atomic_load_explicit(&g_iab_ipc_cpu_core, memory_order_acquire);

  if (prio > 0) {
    struct sched_param sp;
    memset(&sp, 0, sizeof(sp));
    sp.sched_priority = prio;
    const int rc = pthread_setschedparam(pthread_self(), SCHED_FIFO, &sp);
    if (rc != 0 && !atomic_exchange_explicit(&g_iab_ipc_sched_warned, true, memory_order_acq_rel)) {
      if (g_log != NULL) {
        LOG_W(BAP,
              "IAB RT: SCHED_FIFO prio=%d for %s degraded to SCHED_OTHER (%s)\n",
              prio,
              role_name,
              strerror(rc));
      }
    }
  }
  if (core >= 0 && core < CPU_SETSIZE) {
    cpu_set_t cs;
    CPU_ZERO(&cs);
    CPU_SET((size_t)core, &cs);
    const int rc = pthread_setaffinity_np(pthread_self(), sizeof(cs), &cs);
    if (rc != 0 && !atomic_exchange_explicit(&g_iab_ipc_aff_warned, true, memory_order_acq_rel)) {
      if (g_log != NULL) {
        LOG_W(BAP,
              "IAB RT: CPU affinity core=%d for %s failed (%s), leaving unpinned\n",
              core,
              role_name,
              strerror(rc));
      }
    }
  }
}

static int mkdir_parent_recursive(const char *file_path)
{
  if (file_path == NULL || file_path[0] == '\0') {
    return -EINVAL;
  }
  char tmp[IAB_IPC_UDS_PATH_MAX];
  const size_t len = strlen(file_path);
  if (len >= sizeof(tmp)) {
    return -ENAMETOOLONG;
  }
  memcpy(tmp, file_path, len + 1u);

  char *slash = strrchr(tmp, '/');
  if (slash == NULL || slash == tmp) {
    return 0;
  }
  *slash = '\0';

  for (char *p = tmp + 1; *p != '\0'; ++p) {
    if (*p == '/') {
      *p = '\0';
      if (mkdir(tmp, 0775) != 0 && errno != EEXIST) {
        return -errno;
      }
      *p = '/';
    }
  }
  if (mkdir(tmp, 0775) != 0 && errno != EEXIST) {
    return -errno;
  }
  return 0;
}

static int set_nonblock_cloexec(int fd)
{
  int flags = fcntl(fd, F_GETFL, 0);
  if (flags < 0 || fcntl(fd, F_SETFL, flags | O_NONBLOCK) != 0) {
    return -errno;
  }
  int fdflags = fcntl(fd, F_GETFD, 0);
  if (fdflags < 0 || fcntl(fd, F_SETFD, fdflags | FD_CLOEXEC) != 0) {
    return -errno;
  }
  return 0;
}

static int send_seqpacket_locked(nr_bap_ipc_server_t *srv,
                                 uint16_t msg_type,
                                 const void *payload,
                                 uint32_t payload_len,
                                 const int *fds,
                                 size_t num_fds)
{
  if (srv->client_fd < 0) {
    return -ENOTCONN;
  }

  iab_ipc_hdr_t hdr;
  hdr.magic = IAB_IPC_MAGIC;
  hdr.version = IAB_IPC_VERSION;
  hdr.msg_type = msg_type;
  hdr.seq = ++srv->tx_seq;
  hdr.payload_len = payload_len;

  struct iovec iov[2];
  size_t iov_cnt = 1;
  iov[0].iov_base = &hdr;
  iov[0].iov_len = sizeof(hdr);
  if (payload != NULL && payload_len > 0u) {
    iov[1].iov_base = (void *)(uintptr_t)payload;
    iov[1].iov_len = payload_len;
    iov_cnt = 2;
  }

  struct msghdr msg;
  memset(&msg, 0, sizeof(msg));
  msg.msg_iov = iov;
  msg.msg_iovlen = iov_cnt;

  union {
    char buf[CMSG_SPACE(sizeof(int) * 2)];
    struct cmsghdr align;
  } cmsg_buf;

  if (fds != NULL && num_fds > 0u && num_fds <= 2u) {
    memset(&cmsg_buf, 0, sizeof(cmsg_buf));
    msg.msg_control = cmsg_buf.buf;
    msg.msg_controllen = (socklen_t)CMSG_SPACE(sizeof(int) * num_fds);
    struct cmsghdr *cmsg = CMSG_FIRSTHDR(&msg);
    cmsg->cmsg_level = SOL_SOCKET;
    cmsg->cmsg_type = SCM_RIGHTS;
    cmsg->cmsg_len = CMSG_LEN(sizeof(int) * num_fds);
    memcpy(CMSG_DATA(cmsg), fds, sizeof(int) * num_fds);
  }

  for (;;) {
    const ssize_t sent = sendmsg(srv->client_fd, &msg, MSG_NOSIGNAL);
    if (sent >= 0) {
      return 0;
    }
    if (errno == EINTR) {
      continue;
    }
    return -errno;
  }
}

static void dispatch_ctrl_msg(nr_bap_ipc_server_t *srv, const uint8_t *buf, size_t len)
{
  if (len < sizeof(iab_ipc_hdr_t)) {
    return;
  }
  iab_ipc_hdr_t hdr;
  memcpy(&hdr, buf, sizeof(hdr));
  if (hdr.magic != IAB_IPC_MAGIC || hdr.version != IAB_IPC_VERSION) {
    return;
  }
  if (hdr.payload_len != (len - sizeof(iab_ipc_hdr_t))) {
    return;
  }
  const uint8_t *payload = buf + sizeof(iab_ipc_hdr_t);

  switch (hdr.msg_type) {
    case IAB_IPC_MSG_DU_READY:
      if (hdr.payload_len == sizeof(iab_ipc_du_ready_t) && srv->cbs.on_du_ready != NULL) {
        iab_ipc_du_ready_t du_ready;
        memcpy(&du_ready, payload, sizeof(du_ready));
        srv->cbs.on_du_ready(srv->cbs.ctx, &du_ready);
      }
      break;
    case IAB_IPC_MSG_PRE_BSR_TRIGGER:
      if (hdr.payload_len == sizeof(iab_ipc_pre_bsr_trigger_t) && srv->cbs.on_pre_bsr_trigger != NULL) {
        iab_ipc_pre_bsr_trigger_t trig;
        memcpy(&trig, payload, sizeof(trig));
        srv->cbs.on_pre_bsr_trigger(srv->cbs.ctx, &trig);
      }
      break;
    case IAB_IPC_MSG_TIMING_SYNC:
      if (hdr.payload_len == sizeof(iab_ipc_timing_sync_t) && srv->cbs.on_timing_sync != NULL) {
        iab_ipc_timing_sync_t sync;
        memcpy(&sync, payload, sizeof(sync));
        srv->cbs.on_timing_sync(srv->cbs.ctx, &sync);
      }
      break;
    case IAB_IPC_MSG_TDD_HSNA_CFG:
      if (hdr.payload_len == sizeof(iab_ipc_tdd_hsna_cfg_t) && srv->cbs.on_tdd_hsna_cfg != NULL) {
        iab_ipc_tdd_hsna_cfg_t cfg;
        memcpy(&cfg, payload, sizeof(cfg));
        srv->cbs.on_tdd_hsna_cfg(srv->cbs.ctx, &cfg);
      }
      break;
    case IAB_IPC_MSG_BH_RLF_EVENT:
      if (hdr.payload_len == sizeof(iab_ipc_bh_rlf_event_t) && srv->cbs.on_bh_rlf_event != NULL) {
        iab_ipc_bh_rlf_event_t evt;
        memcpy(&evt, payload, sizeof(evt));
        srv->cbs.on_bh_rlf_event(srv->cbs.ctx, &evt);
      }
      break;
    case IAB_IPC_MSG_PARENT_ROUTE_CFG:
      if (hdr.payload_len == sizeof(iab_ipc_parent_route_cfg_t) && srv->cbs.on_parent_route_cfg != NULL) {
        iab_ipc_parent_route_cfg_t cfg;
        memcpy(&cfg, payload, sizeof(cfg));
        srv->cbs.on_parent_route_cfg(srv->cbs.ctx, &cfg);
      }
      break;
    case IAB_IPC_MSG_BAP_ROUTE_CFG:
      if (hdr.payload_len == sizeof(iab_ipc_bap_route_cfg_t) && srv->cbs.on_bap_route_cfg != NULL) {
        iab_ipc_bap_route_cfg_t cfg;
        memcpy(&cfg, payload, sizeof(cfg));
        srv->cbs.on_bap_route_cfg(srv->cbs.ctx, &cfg);
      }
      break;
    case IAB_IPC_MSG_SCG_STATUS:
      if (hdr.payload_len == sizeof(iab_ipc_scg_status_t) && srv->cbs.on_scg_status != NULL) {
        iab_ipc_scg_status_t status;
        memcpy(&status, payload, sizeof(status));
        srv->cbs.on_scg_status(srv->cbs.ctx, &status);
      }
      break;
    default:
      break;
  }
}

static void *ipc_ctrl_thread_main(void *arg)
{
  nr_bap_ipc_server_t *srv = (nr_bap_ipc_server_t *)arg;
  apply_ipc_rt_attrs("iab_ipc_ctrl");
  uint8_t rx_buf[sizeof(iab_ipc_hdr_t) + 2048u];

  while (atomic_load_explicit(&srv->running, memory_order_acquire) != 0) {
    struct pollfd pfds[3];
    nfds_t nfds = 2;

    pfds[0].fd = srv->ctrl_stop_efd;
    pfds[0].events = POLLIN;
    pfds[0].revents = 0;

    pfds[1].fd = srv->listen_fd;
    pfds[1].events = POLLIN;
    pfds[1].revents = 0;

    pthread_mutex_lock(&srv->ctrl_mtx);
    const int cur_client = srv->client_fd;
    pthread_mutex_unlock(&srv->ctrl_mtx);

    if (cur_client >= 0) {
      pfds[2].fd = cur_client;
      pfds[2].events = POLLIN;
      pfds[2].revents = 0;
      nfds = 3;
    }

    const int prc = poll(pfds, nfds, -1);
    if (prc < 0) {
      if (errno == EINTR) {
        continue;
      }
      break;
    }

    if ((pfds[0].revents & POLLIN) != 0) {
      uint64_t val = 0;
      const ssize_t r = read(srv->ctrl_stop_efd, &val, sizeof(val));
      (void)r;
      break;
    }

    bool replaced_client = false;
    if ((pfds[1].revents & POLLIN) != 0) {
      for (;;) {
        const int cfd = accept(srv->listen_fd, NULL, NULL);
        if (cfd < 0) {
          if (errno == EINTR) {
            continue;
          }
          break;
        }
        if (set_nonblock_cloexec(cfd) != 0) {
          close(cfd);
          continue;
        }

        pthread_mutex_lock(&srv->ctrl_mtx);
        if (srv->client_fd >= 0) {
          if (srv->client_fd == cur_client) {
            replaced_client = true;
          }
          close(srv->client_fd);
        }
        srv->client_fd = cfd;
        srv->mt_ready_sent_to_client = false;
        atomic_store_explicit(&srv->client_connected, true, memory_order_release);

        if (srv->has_mt_ready) {
          const int fds[2] = {srv->mt_to_du_efd, srv->du_to_mt_efd};
          if (send_seqpacket_locked(srv, IAB_IPC_MSG_MT_READY, &srv->mt_ready, sizeof(srv->mt_ready), fds, 2u) == 0) {
            srv->mt_ready_sent_to_client = true;
          }
        }
        pthread_mutex_unlock(&srv->ctrl_mtx);
      }
    }

    if (!replaced_client && nfds == 3 && cur_client >= 0) {
      bool disconnect = false;
      if ((pfds[2].revents & POLLIN) != 0) {
        for (;;) {
          const ssize_t n = recv(cur_client, rx_buf, sizeof(rx_buf), 0);
          if (n > 0) {
            dispatch_ctrl_msg(srv, rx_buf, (size_t)n);
            continue;
          }
          if (n == 0) {
            disconnect = true;
            break;
          }
          if (errno == EINTR) {
            continue;
          }
          if (errno == EAGAIN || errno == EWOULDBLOCK) {
            break;
          }
          disconnect = true;
          break;
        }
      }
      if (!disconnect && (pfds[2].revents & (POLLHUP | POLLERR | POLLNVAL)) != 0) {
        disconnect = true;
      }
      if (disconnect) {
        pthread_mutex_lock(&srv->ctrl_mtx);
        if (srv->client_fd == cur_client) {
          close(srv->client_fd);
          srv->client_fd = -1;
          srv->mt_ready_sent_to_client = false;
          atomic_store_explicit(&srv->client_connected, false, memory_order_release);
        }
        pthread_mutex_unlock(&srv->ctrl_mtx);
      }
    }
  }
  return NULL;
}

static void *ipc_rx_thread_main(void *arg)
{
  nr_bap_ipc_server_t *srv = (nr_bap_ipc_server_t *)arg;
  apply_ipc_rt_attrs("iab_ipc_rx");
  iab_shm_spsc_ring_t *ring = &srv->shm->du_to_mt;
  uint8_t local_pdu[IAB_IPC_MAX_PDU_BYTES];

  while (atomic_load_explicit(&srv->running, memory_order_acquire) != 0) {
    uint64_t efd_val = 0;
    while (read(srv->du_to_mt_efd, &efd_val, sizeof(efd_val)) > 0) {
    }

    for (;;) {
      const uint64_t r = atomic_load_explicit(&ring->read_idx, memory_order_relaxed);
      const uint64_t w = atomic_load_explicit(&ring->write_idx, memory_order_acquire);
      if (r == w) {
        break;
      }

      const iab_shm_slot_t *slot = &ring->slots[r & (IAB_IPC_SHM_RING_CAP - 1u)];
      const uint16_t prior_hop = slot->prior_hop_bap;
      const uint16_t next_hop = slot->next_hop_bap;
      const uint16_t ingress_ch = slot->ingress_ch;
      const uint16_t egress_ch = slot->egress_ch;
      const uint16_t pdu_len = slot->pdu_len;
      const uint16_t flags = slot->flags;
      uint64_t tx_mono_ns = 0;
      memcpy(&tx_mono_ns, slot->hdr_pad, sizeof(tx_mono_ns));
      if (tx_mono_ns != 0ULL) {
        const uint64_t now_ns = nr_bap_mono_ns();
        if (now_ns >= tx_mono_ns) {
          nr_bap_latency_hist_record(&srv->ipc_rx_latency_hist, now_ns - tx_mono_ns);
        }
      }
      const bool valid_len = (pdu_len > 0u && pdu_len <= IAB_IPC_MAX_PDU_BYTES);
      if (valid_len) {
        memcpy(local_pdu, slot->data, pdu_len);
      }

      bool stopping = false;
      if (valid_len && srv->cbs.on_du_to_mt_pdu != NULL) {
        int cb_rc = 0;
        for (int attempt = 0; attempt <= 250; ++attempt) {
          cb_rc = srv->cbs.on_du_to_mt_pdu(
              srv->cbs.ctx, prior_hop, next_hop, ingress_ch, egress_ch, flags, local_pdu, pdu_len);
          if (cb_rc != -EAGAIN || attempt == 250) {
            break;
          }
          if (atomic_load_explicit(&srv->running, memory_order_acquire) == 0) {
            stopping = true;
            break;
          }
          struct pollfd stop_pfd = {
              .fd = srv->rx_stop_efd,
              .events = POLLIN,
              .revents = 0,
          };
          const int prc = poll(&stop_pfd, 1, 2);
          if (prc > 0 && (stop_pfd.revents & POLLIN) != 0) {
            uint64_t val = 0;
            const ssize_t rr = read(srv->rx_stop_efd, &val, sizeof(val));
            (void)rr;
            stopping = true;
            break;
          }
          if (prc < 0 && errno != EINTR) {
            stopping = true;
            break;
          }
          if (atomic_load_explicit(&srv->running, memory_order_acquire) == 0) {
            stopping = true;
            break;
          }
        }
        if (!stopping && cb_rc == -EAGAIN && g_log != NULL) {
          LOG_W(BAP,
                "du_to_mt backpressure retries exhausted (len=%u next_hop=0x%03x egress_ch=%u), dropping PDU\n",
                pdu_len,
                next_hop,
                egress_ch);
        }
      }

      if (stopping) {
        break;
      }

      atomic_store_explicit(&ring->read_idx, r + 1u, memory_order_release);
    }

    if (atomic_load_explicit(&srv->running, memory_order_acquire) == 0) {
      break;
    }

    /* Double-check write_idx after draining eventfd to prevent missed wakeups */
    const uint64_t r_chk = atomic_load_explicit(&ring->read_idx, memory_order_relaxed);
    const uint64_t w_chk = atomic_load_explicit(&ring->write_idx, memory_order_acquire);
    if (r_chk != w_chk) {
      continue;
    }

    struct pollfd pfds[2];
    pfds[0].fd = srv->du_to_mt_efd;
    pfds[0].events = POLLIN;
    pfds[0].revents = 0;
    pfds[1].fd = srv->rx_stop_efd;
    pfds[1].events = POLLIN;
    pfds[1].revents = 0;

    const int prc = poll(pfds, 2, -1);
    if (prc < 0) {
      if (errno == EINTR) {
        continue;
      }
      break;
    }
    if ((pfds[1].revents & POLLIN) != 0) {
      uint64_t val = 0;
      const ssize_t r = read(srv->rx_stop_efd, &val, sizeof(val));
      (void)r;
      break;
    }
  }
  return NULL;
}

static void cleanup_partial_server(nr_bap_ipc_server_t *srv)
{
  if (srv->rx_stop_efd >= 0) {
    close(srv->rx_stop_efd);
    srv->rx_stop_efd = -1;
  }
  if (srv->ctrl_stop_efd >= 0) {
    close(srv->ctrl_stop_efd);
    srv->ctrl_stop_efd = -1;
  }
  if (srv->du_to_mt_efd >= 0) {
    close(srv->du_to_mt_efd);
    srv->du_to_mt_efd = -1;
  }
  if (srv->mt_to_du_efd >= 0) {
    close(srv->mt_to_du_efd);
    srv->mt_to_du_efd = -1;
  }
  if (srv->shm != NULL && srv->shm != MAP_FAILED) {
    munmap(srv->shm, srv->shm_size);
    srv->shm = NULL;
  }
  if (srv->shm_fd >= 0) {
    close(srv->shm_fd);
    srv->shm_fd = -1;
  }
  if (srv->shm_name[0] != '\0') {
    shm_unlink(srv->shm_name);
    srv->shm_name[0] = '\0';
  }
  if (srv->client_fd >= 0) {
    close(srv->client_fd);
    srv->client_fd = -1;
  }
  if (srv->listen_fd >= 0) {
    close(srv->listen_fd);
    srv->listen_fd = -1;
  }
  if (srv->uds_path[0] != '\0') {
    unlink(srv->uds_path);
    srv->uds_path[0] = '\0';
  }
  if (srv->ctrl_mtx_init) {
    pthread_mutex_destroy(&srv->ctrl_mtx);
    srv->ctrl_mtx_init = false;
  }
  srv->initialized = false;
}

int nr_bap_ipc_start(nr_bap_ipc_server_t *srv, const char *uds_path, const nr_bap_ipc_callbacks_t *cbs)
{
  if (srv == NULL || uds_path == NULL || uds_path[0] == '\0') {
    return -EINVAL;
  }
  const size_t path_len = strlen(uds_path);
  if (path_len >= sizeof(srv->uds_path)) {
    return -ENAMETOOLONG;
  }

  memset(srv, 0, sizeof(*srv));
  srv->listen_fd = -1;
  srv->client_fd = -1;
  srv->shm_fd = -1;
  srv->mt_to_du_efd = -1;
  srv->du_to_mt_efd = -1;
  srv->ctrl_stop_efd = -1;
  srv->rx_stop_efd = -1;
  if (cbs != NULL) {
    srv->cbs = *cbs;
  }

  if (pthread_mutex_init(&srv->ctrl_mtx, NULL) != 0) {
    return -ENOMEM;
  }
  srv->ctrl_mtx_init = true;

  const int dir_rc = mkdir_parent_recursive(uds_path);
  if (dir_rc != 0) {
    cleanup_partial_server(srv);
    return dir_rc;
  }

  (void)unlink(uds_path);

  const int lfd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
  if (lfd < 0) {
    const int err = -errno;
    cleanup_partial_server(srv);
    return err;
  }
  srv->listen_fd = lfd;

  struct sockaddr_un addr;
  memset(&addr, 0, sizeof(addr));
  addr.sun_family = AF_UNIX;
  memcpy(addr.sun_path, uds_path, path_len + 1u);

  if (bind(srv->listen_fd, (const struct sockaddr *)&addr, sizeof(addr)) != 0) {
    const int err = -errno;
    cleanup_partial_server(srv);
    return err;
  }
  memcpy(srv->uds_path, uds_path, path_len + 1u);
  (void)chmod(srv->uds_path, 0666);

  if (listen(srv->listen_fd, 4) != 0) {
    const int err = -errno;
    cleanup_partial_server(srv);
    return err;
  }

  int shm_fd = -1;
  for (int attempt = 0; attempt < 16; ++attempt) {
    const uint32_t seq = atomic_fetch_add_explicit(&g_iab_shm_seq, 1u, memory_order_relaxed) + 1u;
    snprintf(srv->shm_name, sizeof(srv->shm_name), "/iab_bap_%ld_%u", (long)getpid(), seq);
    shm_fd = shm_open(srv->shm_name, O_CREAT | O_EXCL | O_RDWR, 0660);
    if (shm_fd >= 0) {
      break;
    }
    if (errno != EEXIST) {
      const int err = -errno;
      srv->shm_name[0] = '\0';
      cleanup_partial_server(srv);
      return err;
    }
  }
  if (shm_fd < 0) {
    srv->shm_name[0] = '\0';
    cleanup_partial_server(srv);
    return -EEXIST;
  }
  srv->shm_fd = shm_fd;
  srv->shm_size = sizeof(iab_shm_region_t);

  if (ftruncate(srv->shm_fd, (off_t)srv->shm_size) != 0) {
    const int err = -errno;
    cleanup_partial_server(srv);
    return err;
  }

  void *mapped = mmap(NULL, srv->shm_size, PROT_READ | PROT_WRITE, MAP_SHARED, srv->shm_fd, 0);
  if (mapped == MAP_FAILED) {
    const int err = -errno;
    cleanup_partial_server(srv);
    return err;
  }
  srv->shm = (iab_shm_region_t *)mapped;
  memset(srv->shm, 0, srv->shm_size);
  srv->shm->version = IAB_IPC_VERSION;
  srv->shm->ring_capacity = IAB_IPC_SHM_RING_CAP;
  srv->shm->slot_stride = (uint32_t)sizeof(iab_shm_slot_t);
  atomic_init(&srv->shm->mt_to_du.write_idx, 0);
  atomic_init(&srv->shm->mt_to_du.read_idx, 0);
  atomic_init(&srv->shm->mt_to_du.dropped_full, 0);
  atomic_init(&srv->shm->du_to_mt.write_idx, 0);
  atomic_init(&srv->shm->du_to_mt.read_idx, 0);
  atomic_init(&srv->shm->du_to_mt.dropped_full, 0);
  atomic_store_explicit(&srv->shm->magic, IAB_IPC_MAGIC, memory_order_release);

  srv->mt_to_du_efd = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
  srv->du_to_mt_efd = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
  srv->ctrl_stop_efd = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
  srv->rx_stop_efd = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
  if (srv->mt_to_du_efd < 0 || srv->du_to_mt_efd < 0 || srv->ctrl_stop_efd < 0 || srv->rx_stop_efd < 0) {
    const int err = -errno;
    cleanup_partial_server(srv);
    return err;
  }

  atomic_store_explicit(&srv->running, 1, memory_order_release);
  nr_bap_latency_hist_reset(&srv->ipc_rx_latency_hist);
  srv->initialized = true;

  if (pthread_create(&srv->ctrl_thread, NULL, ipc_ctrl_thread_main, srv) != 0) {
    const int err = -errno;
    atomic_store_explicit(&srv->running, 0, memory_order_release);
    cleanup_partial_server(srv);
    return err;
  }
  srv->ctrl_thread_started = true;

  if (pthread_create(&srv->rx_thread, NULL, ipc_rx_thread_main, srv) != 0) {
    const int err = -errno;
    nr_bap_ipc_stop(srv);
    return err;
  }
  srv->rx_thread_started = true;

  if (g_log != NULL) {
    LOG_I(BAP, "Started colocated IAB IPC server uds=%s shm=%s\n", srv->uds_path, srv->shm_name);
  }
  return 0;
}

void nr_bap_ipc_stop(nr_bap_ipc_server_t *srv)
{
  if (srv == NULL || !srv->initialized) {
    return;
  }

  atomic_store_explicit(&srv->running, 0, memory_order_release);
  const uint64_t one = 1;
  if (srv->ctrl_stop_efd >= 0) {
    const ssize_t w = write(srv->ctrl_stop_efd, &one, sizeof(one));
    (void)w;
  }
  if (srv->rx_stop_efd >= 0) {
    const ssize_t w = write(srv->rx_stop_efd, &one, sizeof(one));
    (void)w;
  }

  if (srv->ctrl_thread_started) {
    pthread_join(srv->ctrl_thread, NULL);
    srv->ctrl_thread_started = false;
  }
  if (srv->rx_thread_started) {
    pthread_join(srv->rx_thread, NULL);
    srv->rx_thread_started = false;
  }

  nr_bap_latency_summary_t sum;
  nr_bap_latency_hist_summarize(&srv->ipc_rx_latency_hist, &sum);
  if (sum.count > 0 && g_log != NULL) {
    LOG_I(BAP,
          "IAB IPC du_to_mt ring latency summary: count=%llu p50=%.1f us p99=%.1f us max=%.1f us\n",
          (unsigned long long)sum.count,
          sum.p50_us,
          sum.p99_us,
          (double)sum.max_ns / 1000.0);
  }

  cleanup_partial_server(srv);
}

void nr_bap_ipc_get_rx_latency_summary(const nr_bap_ipc_server_t *srv, nr_bap_latency_summary_t *out_summary)
{
  if (srv == NULL || out_summary == NULL) {
    return;
  }
  nr_bap_latency_hist_summarize(&srv->ipc_rx_latency_hist, out_summary);
}

static int publish_mt_state_locked(nr_bap_ipc_server_t *srv, const iab_ipc_mt_ready_t *state, bool require_client)
{
  srv->mt_ready = *state;
  snprintf(srv->mt_ready.shm_name, sizeof(srv->mt_ready.shm_name), "%s", srv->shm_name);
  srv->mt_ready.flags |= 0x01u; /* bit0: has_eventfds */
  srv->has_mt_ready = true;

  if (srv->client_fd < 0) {
    return require_client ? -ENOTCONN : 0;
  }

  if (!srv->mt_ready_sent_to_client) {
    const int fds[2] = {srv->mt_to_du_efd, srv->du_to_mt_efd};
    const int rc = send_seqpacket_locked(srv, IAB_IPC_MSG_MT_READY, &srv->mt_ready, sizeof(srv->mt_ready), fds, 2u);
    if (rc == 0) {
      srv->mt_ready_sent_to_client = true;
    }
    return rc;
  }
  return send_seqpacket_locked(srv, IAB_IPC_MSG_MT_UPDATE, &srv->mt_ready, sizeof(srv->mt_ready), NULL, 0u);
}

int nr_bap_ipc_publish_mt_ready(nr_bap_ipc_server_t *srv, const iab_ipc_mt_ready_t *ready)
{
  if (srv == NULL || !srv->initialized || ready == NULL) {
    return -EINVAL;
  }

  pthread_mutex_lock(&srv->ctrl_mtx);
  const int rc = publish_mt_state_locked(srv, ready, false);
  pthread_mutex_unlock(&srv->ctrl_mtx);
  return rc;
}

int nr_bap_ipc_publish_mt_update(nr_bap_ipc_server_t *srv, const iab_ipc_mt_ready_t *update)
{
  if (srv == NULL || !srv->initialized || update == NULL) {
    return -EINVAL;
  }

  pthread_mutex_lock(&srv->ctrl_mtx);
  const int rc = publish_mt_state_locked(srv, update, true);
  pthread_mutex_unlock(&srv->ctrl_mtx);
  return rc;
}

int nr_bap_ipc_send_bh_rlf(nr_bap_ipc_server_t *srv, const iab_ipc_bh_rlf_event_t *evt)
{
  if (srv == NULL || !srv->initialized || evt == NULL) {
    return -EINVAL;
  }
  pthread_mutex_lock(&srv->ctrl_mtx);
  const int rc = send_seqpacket_locked(srv, IAB_IPC_MSG_BH_RLF_EVENT, evt, sizeof(*evt), NULL, 0u);
  pthread_mutex_unlock(&srv->ctrl_mtx);
  return rc;
}

int nr_bap_ipc_send_timing_sync(nr_bap_ipc_server_t *srv, const iab_ipc_timing_sync_t *sync)
{
  if (srv == NULL || !srv->initialized || sync == NULL) {
    return -EINVAL;
  }
  pthread_mutex_lock(&srv->ctrl_mtx);
  const int rc = send_seqpacket_locked(srv, IAB_IPC_MSG_TIMING_SYNC, sync, sizeof(*sync), NULL, 0u);
  pthread_mutex_unlock(&srv->ctrl_mtx);
  return rc;
}

int nr_bap_ipc_send_hsna_cfg(nr_bap_ipc_server_t *srv, const iab_ipc_tdd_hsna_cfg_t *cfg)
{
  if (srv == NULL || !srv->initialized || cfg == NULL) {
    return -EINVAL;
  }
  pthread_mutex_lock(&srv->ctrl_mtx);
  const int rc = send_seqpacket_locked(srv, IAB_IPC_MSG_TDD_HSNA_CFG, cfg, sizeof(*cfg), NULL, 0u);
  pthread_mutex_unlock(&srv->ctrl_mtx);
  return rc;
}

int nr_bap_ipc_send_scg_status(nr_bap_ipc_server_t *srv, const iab_ipc_scg_status_t *status)
{
  if (srv == NULL || !srv->initialized || status == NULL) {
    return -EINVAL;
  }
  pthread_mutex_lock(&srv->ctrl_mtx);
  const int rc = send_seqpacket_locked(srv, IAB_IPC_MSG_SCG_STATUS, status, sizeof(*status), NULL, 0u);
  pthread_mutex_unlock(&srv->ctrl_mtx);
  return rc;
}

int nr_bap_ipc_push_mt_to_du(nr_bap_ipc_server_t *srv,
                             uint16_t prior_hop,
                             uint16_t next_hop,
                             uint16_t ingress_ch,
                             uint16_t egress_ch,
                             uint16_t flags,
                             const uint8_t *pdu,
                             size_t pdu_len)
{
  if (srv == NULL || !srv->initialized || srv->shm == NULL || pdu == NULL || pdu_len == 0u) {
    return -EINVAL;
  }
  if (pdu_len > IAB_IPC_MAX_PDU_BYTES) {
    return -EMSGSIZE;
  }

  iab_shm_spsc_ring_t *ring = &srv->shm->mt_to_du;
  const uint64_t w = atomic_load_explicit(&ring->write_idx, memory_order_relaxed);
  const uint64_t r = atomic_load_explicit(&ring->read_idx, memory_order_acquire);
  if ((w - r) >= IAB_IPC_SHM_RING_CAP) {
    atomic_fetch_add_explicit(&ring->dropped_full, 1u, memory_order_relaxed);
    return -ENOSPC;
  }

  iab_shm_slot_t *slot = &ring->slots[w & (IAB_IPC_SHM_RING_CAP - 1u)];
  slot->prior_hop_bap = prior_hop;
  slot->next_hop_bap = next_hop;
  slot->ingress_ch = ingress_ch;
  slot->egress_ch = egress_ch;
  slot->pdu_len = (uint16_t)pdu_len;
  slot->flags = flags;
  slot->reserved0 = 0u;
  const uint64_t tx_mono_ns = nr_bap_mono_ns();
  for (size_t i = 0; i < sizeof(tx_mono_ns); ++i) {
    slot->hdr_pad[i] = (uint8_t)((tx_mono_ns >> (i * 8u)) & 0xFFu);
  }
  memcpy(slot->data, pdu, pdu_len);

  atomic_store_explicit(&ring->write_idx, w + 1u, memory_order_release);

  const uint64_t one = 1;
  const ssize_t wr = write(srv->mt_to_du_efd, &one, sizeof(one));
  (void)wr;
  return 0;
}
