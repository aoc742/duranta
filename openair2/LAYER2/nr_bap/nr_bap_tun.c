/*
 * SPDX-License-Identifier: LicenseRef-CSSL-1.0
 */

#define _GNU_SOURCE
#include "nr_bap_tun.h"
#include "nr_bap_ipc.h"
#include "common/utils/LOG/log.h"
#include "common/utils/tuntap_if.h"

#include <arpa/inet.h>
#include <errno.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <poll.h>
#include <sched.h>
#include <stdatomic.h>
#include <string.h>
#include <sys/eventfd.h>
#include <sys/socket.h>
#include <unistd.h>

static _Atomic(int) g_iab_tun_rt_prio = 0;
static _Atomic(int) g_iab_tun_cpu_core = -1;
static _Atomic(bool) g_iab_tun_sched_warned = false;
static _Atomic(bool) g_iab_tun_aff_warned = false;

void nr_bap_tun_set_rt_params(int rt_priority, int cpu_core)
{
  if (rt_priority < 0) {
    rt_priority = 0;
  } else if (rt_priority > 99) {
    rt_priority = 99;
  }
  atomic_store_explicit(&g_iab_tun_rt_prio, rt_priority, memory_order_release);
  atomic_store_explicit(&g_iab_tun_cpu_core, cpu_core, memory_order_release);
}

static void apply_tun_rt_attrs(void)
{
  const int prio = atomic_load_explicit(&g_iab_tun_rt_prio, memory_order_acquire);
  const int core = atomic_load_explicit(&g_iab_tun_cpu_core, memory_order_acquire);
  if (prio > 0) {
    struct sched_param sp;
    memset(&sp, 0, sizeof(sp));
    sp.sched_priority = prio;
    const int rc = pthread_setschedparam(pthread_self(), SCHED_FIFO, &sp);
    if (rc != 0 && !atomic_exchange_explicit(&g_iab_tun_sched_warned, true, memory_order_acq_rel)) {
      if (g_log != NULL) {
        LOG_W(BAP,
              "IAB RT: SCHED_FIFO prio=%d for iab_tun_reader degraded to SCHED_OTHER (%s)\n",
              prio,
              strerror(rc));
      }
    }
  }
  if (core >= 0 && core < CPU_SETSIZE) {
    cpu_set_t cs;
    CPU_ZERO(&cs);
    CPU_SET((size_t)core, &cs);
    const int rc = pthread_setaffinity_np(pthread_self(), sizeof(cs), &cs);
    if (rc != 0 && !atomic_exchange_explicit(&g_iab_tun_aff_warned, true, memory_order_acq_rel)) {
      if (g_log != NULL) {
        LOG_W(BAP,
              "IAB RT: CPU affinity core=%d for iab_tun_reader failed (%s), leaving unpinned\n",
              core,
              strerror(rc));
      }
    }
  }
}

static bool is_valid_ip_packet(const uint8_t *pkt, size_t len)
{
  if (pkt == NULL || len < 20u) {
    return false;
  }
  const uint8_t ver = (uint8_t)(pkt[0] >> 4);
  if (ver == 4u) {
    return (pkt[0] & 0x0Fu) >= 5u && len >= 20u;
  }
  if (ver == 6u) {
    return len >= 40u;
  }
  return false;
}

int nr_bap_tun_classify_and_tx(nr_bap_entity_t *bap, const uint8_t *pkt, size_t pkt_len)
{
  if (bap == NULL || !is_valid_ip_packet(pkt, pkt_len)) {
    return -EINVAL;
  }
  return nr_bap_entity_handle_tx_sdu(bap, pkt, pkt_len);
}

int nr_bap_tun_deliver_rx(nr_bap_tun_t *tun, const uint8_t *sdu, size_t sdu_len)
{
  if (tun == NULL || !is_valid_ip_packet(sdu, sdu_len)) {
    return -EINVAL;
  }
  if (tun->fd < 0) {
    return -EBADF;
  }
  for (;;) {
    const ssize_t written = write(tun->fd, sdu, sdu_len);
    if (written == (ssize_t)sdu_len) {
      __atomic_fetch_add(&tun->rx_tun_packets, 1, __ATOMIC_RELAXED);
      return 0;
    }
    if (written < 0 && errno == EINTR) {
      continue;
    }
    if (written < 0) {
      __atomic_fetch_add(&tun->tun_drop_errors, 1, __ATOMIC_RELAXED);
      return -errno;
    }
    __atomic_fetch_add(&tun->tun_drop_errors, 1, __ATOMIC_RELAXED);
    return -EIO;
  }
}

static void *bap_tun_reader_main(void *arg)
{
  nr_bap_tun_t *tun = (nr_bap_tun_t *)arg;
  apply_tun_rt_attrs();
  uint8_t pkt_buf[NR_BAP_MAX_PDU_BUF];

  while (__atomic_load_n(&tun->running, __ATOMIC_ACQUIRE) != 0) {
    struct pollfd pfds[2];
    pfds[0].fd = tun->fd;
    pfds[0].events = POLLIN;
    pfds[0].revents = 0;
    pfds[1].fd = tun->stop_efd;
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
      const ssize_t r = read(tun->stop_efd, &val, sizeof(val));
      (void)r;
      break;
    }

    if ((pfds[0].revents & POLLIN) != 0) {
      for (;;) {
        const ssize_t n = read(tun->fd, pkt_buf, sizeof(pkt_buf));
        if (n < 0) {
          if (errno == EINTR) {
            continue;
          }
          if (errno == EAGAIN || errno == EWOULDBLOCK) {
            break;
          }
          __atomic_fetch_add(&tun->tun_drop_errors, 1, __ATOMIC_RELAXED);
          break;
        }
        if (n == 0) {
          break;
        }
        __atomic_fetch_add(&tun->tx_tun_packets, 1, __ATOMIC_RELAXED);
        if (tun->bap != NULL) {
          int txrc = nr_bap_tun_classify_and_tx(tun->bap, pkt_buf, (size_t)n);
          int backoff_ms = 2;
          int elapsed_ms = 0;
          const int max_retry_ms = 1000;
          while (txrc == -EAGAIN && __atomic_load_n(&tun->running, __ATOMIC_ACQUIRE) != 0 && elapsed_ms < max_retry_ms) {
            struct pollfd stop_pfd = {.fd = tun->stop_efd, .events = POLLIN, .revents = 0};
            const int sprc = poll(&stop_pfd, 1, backoff_ms);
            if (sprc > 0 && (stop_pfd.revents & POLLIN) != 0) {
              return NULL;
            }
            elapsed_ms += backoff_ms;
            if (backoff_ms < 10) {
              backoff_ms = (backoff_ms * 2 > 10) ? 10 : backoff_ms * 2;
            }
            txrc = nr_bap_tun_classify_and_tx(tun->bap, pkt_buf, (size_t)n);
          }
          if (txrc != 0) {
            __atomic_fetch_add(&tun->tun_drop_errors, 1, __ATOMIC_RELAXED);
          }
        }
      }
    }

    if ((pfds[0].revents & (POLLERR | POLLHUP | POLLNVAL)) != 0) {
      break;
    }
  }
  return NULL;
}

static int start_tun_common(nr_bap_tun_t *tun, int fd, const char *ifname, nr_bap_entity_t *bap)
{
  tun->fd = fd;
  tun->bap = bap;
  snprintf(tun->ifname, sizeof(tun->ifname), "%s", ifname != NULL && ifname[0] != '\0' ? ifname : NR_BAP_TUN_DEFAULT_IFNAME);
  tun->stop_efd = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
  if (tun->stop_efd < 0) {
    return -errno;
  }
  __atomic_store_n(&tun->running, 1, __ATOMIC_RELEASE);
  if (pthread_create(&tun->reader_thread, NULL, bap_tun_reader_main, tun) != 0) {
    __atomic_store_n(&tun->running, 0, __ATOMIC_RELEASE);
    close(tun->stop_efd);
    tun->stop_efd = -1;
    return -errno;
  }
  tun->thread_started = true;
  return 0;
}

int nr_bap_tun_create(nr_bap_tun_t *tun, const char *ifname, nr_bap_entity_t *bap)
{
  if (tun == NULL) {
    return -EINVAL;
  }
  memset(tun, 0, sizeof(*tun));
  tun->fd = -1;
  tun->stop_efd = -1;

  const char *name = (ifname != NULL && ifname[0] != '\0') ? ifname : NR_BAP_TUN_DEFAULT_IFNAME;
  if (strlen(name) >= IFNAMSIZ) {
    return -ENAMETOOLONG;
  }

  const int fd = tuntap_alloc(IFF_TUN, name);
  if (fd < 0) {
    return fd < -1 ? fd : -EIO;
  }

  const int sock_fd = socket(AF_INET, SOCK_DGRAM, 0);
  if (sock_fd < 0) {
    const int err = -errno;
    close(fd);
    return err;
  }
  const short flags = tuntap_set_up(name, sock_fd);
  close(sock_fd);
  if (flags < 0) {
    close(fd);
    return -EIO;
  }

  const int rc = start_tun_common(tun, fd, name, bap);
  if (rc != 0) {
    close(fd);
    return rc;
  }

  if (g_log != NULL) {
    LOG_I(BAP, "Created BAP TUN interface %s (fd=%d, O_NONBLOCK)\n", tun->ifname, tun->fd);
  }
  return 0;
}

int nr_bap_tun_attach_fd(nr_bap_tun_t *tun, int fd, const char *ifname, nr_bap_entity_t *bap)
{
  if (tun == NULL || fd < 0) {
    return -EINVAL;
  }
  memset(tun, 0, sizeof(*tun));
  tun->fd = -1;
  tun->stop_efd = -1;
  return start_tun_common(tun, fd, ifname, bap);
}

void nr_bap_tun_destroy(nr_bap_tun_t *tun)
{
  if (tun == NULL) {
    return;
  }
  __atomic_store_n(&tun->running, 0, __ATOMIC_RELEASE);
  if (tun->stop_efd >= 0) {
    const uint64_t one = 1;
    const ssize_t w = write(tun->stop_efd, &one, sizeof(one));
    (void)w;
  }
  if (tun->thread_started) {
    pthread_join(tun->reader_thread, NULL);
    tun->thread_started = false;
  }
  if (tun->stop_efd >= 0) {
    close(tun->stop_efd);
    tun->stop_efd = -1;
  }
  if (tun->fd >= 0) {
    close(tun->fd);
    tun->fd = -1;
  }
}

static int netlink_addr_op(const char *ifname, bool add, bool is_ipv6, const uint8_t *addr_bytes, uint8_t prefix_len)
{
  const unsigned int ifindex = if_nametoindex(ifname);
  if (ifindex == 0) {
    return -ENODEV;
  }

  struct {
    struct nlmsghdr nh;
    struct ifaddrmsg ifa;
    char attr_buf[128];
  } req;
  memset(&req, 0, sizeof(req));

  req.nh.nlmsg_len = NLMSG_LENGTH(sizeof(req.ifa));
  req.nh.nlmsg_type = add ? RTM_NEWADDR : RTM_DELADDR;
  req.nh.nlmsg_flags = (uint16_t)(NLM_F_REQUEST | NLM_F_ACK | (add ? (NLM_F_CREATE | NLM_F_REPLACE) : 0));
  req.nh.nlmsg_seq = 1;

  req.ifa.ifa_family = is_ipv6 ? AF_INET6 : AF_INET;
  req.ifa.ifa_prefixlen = prefix_len;
  req.ifa.ifa_scope = RT_SCOPE_UNIVERSE;
  req.ifa.ifa_index = ifindex;

  const size_t addr_len = is_ipv6 ? 16u : 4u;

  struct rtattr *rta = (struct rtattr *)((char *)&req + NLMSG_ALIGN(req.nh.nlmsg_len));
  rta->rta_type = IFA_LOCAL;
  rta->rta_len = (uint16_t)RTA_LENGTH(addr_len);
  memcpy(RTA_DATA(rta), addr_bytes, addr_len);
  req.nh.nlmsg_len = NLMSG_ALIGN(req.nh.nlmsg_len) + RTA_ALIGN(rta->rta_len);

  rta = (struct rtattr *)((char *)&req + NLMSG_ALIGN(req.nh.nlmsg_len));
  rta->rta_type = IFA_ADDRESS;
  rta->rta_len = (uint16_t)RTA_LENGTH(addr_len);
  memcpy(RTA_DATA(rta), addr_bytes, addr_len);
  req.nh.nlmsg_len = NLMSG_ALIGN(req.nh.nlmsg_len) + RTA_ALIGN(rta->rta_len);

  const int nl_fd = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_ROUTE);
  if (nl_fd < 0) {
    return -errno;
  }

  struct sockaddr_nl dst;
  memset(&dst, 0, sizeof(dst));
  dst.nl_family = AF_NETLINK;

  const ssize_t sent = sendto(nl_fd, &req, req.nh.nlmsg_len, 0, (const struct sockaddr *)&dst, sizeof(dst));
  if (sent < 0) {
    const int err = -errno;
    close(nl_fd);
    return err;
  }

  char resp[512];
  const ssize_t recvd = recv(nl_fd, resp, sizeof(resp), 0);
  close(nl_fd);
  if (recvd < 0) {
    return -errno;
  }

  const struct nlmsghdr *nh = (const struct nlmsghdr *)resp;
  if (!NLMSG_OK(nh, (size_t)recvd) || nh->nlmsg_type != NLMSG_ERROR) {
    return -EPROTO;
  }
  const struct nlmsgerr *err = (const struct nlmsgerr *)NLMSG_DATA(nh);
  if (err->error == 0) {
    return 0;
  }
  return err->error;
}

static int parse_ip_str(const char *ip_str, uint8_t prefix_len, bool *out_is_ipv6, uint8_t out_bytes[16])
{
  if (ip_str == NULL) {
    return -EINVAL;
  }
  memset(out_bytes, 0, 16);
  if (strchr(ip_str, ':') != NULL) {
    if (prefix_len > 128u || inet_pton(AF_INET6, ip_str, out_bytes) != 1) {
      return -EINVAL;
    }
    *out_is_ipv6 = true;
    return 0;
  }
  if (prefix_len > 32u || inet_pton(AF_INET, ip_str, out_bytes) != 1) {
    return -EINVAL;
  }
  *out_is_ipv6 = false;
  return 0;
}

int nr_bap_tun_add_ip_addr(nr_bap_tun_t *tun, const char *ip_str, uint8_t prefix_len)
{
  if (tun == NULL) {
    return -EINVAL;
  }
  bool is_ipv6 = false;
  uint8_t bytes[16];
  if (parse_ip_str(ip_str, prefix_len, &is_ipv6, bytes) != 0) {
    return -EINVAL;
  }
  if (!tun->dry_run_no_netlink) {
    const int rc = netlink_addr_op(tun->ifname, true, is_ipv6, bytes, prefix_len);
    if (rc != 0 && rc != -EEXIST) {
      return rc;
    }
  }

  const size_t cmp_len = is_ipv6 ? 16u : 4u;
  for (size_t i = 0; i < tun->num_addrs; ++i) {
    if (tun->addrs[i].valid && tun->addrs[i].is_ipv6 == is_ipv6 && tun->addrs[i].prefix_len == prefix_len
        && memcmp(tun->addrs[i].addr, bytes, cmp_len) == 0) {
      return 0;
    }
  }
  if (tun->num_addrs >= NR_BAP_TUN_MAX_ADDRS) {
    return -ENOSPC;
  }
  tun->addrs[tun->num_addrs].is_ipv6 = is_ipv6;
  tun->addrs[tun->num_addrs].prefix_len = prefix_len;
  memcpy(tun->addrs[tun->num_addrs].addr, bytes, cmp_len);
  tun->addrs[tun->num_addrs].valid = true;
  tun->num_addrs++;
  return 0;
}

int nr_bap_tun_del_ip_addr(nr_bap_tun_t *tun, const char *ip_str, uint8_t prefix_len)
{
  if (tun == NULL) {
    return -EINVAL;
  }
  bool is_ipv6 = false;
  uint8_t bytes[16];
  if (parse_ip_str(ip_str, prefix_len, &is_ipv6, bytes) != 0) {
    return -EINVAL;
  }
  if (!tun->dry_run_no_netlink) {
    const int rc = netlink_addr_op(tun->ifname, false, is_ipv6, bytes, prefix_len);
    if (rc != 0) {
      return rc;
    }
  }

  const size_t cmp_len = is_ipv6 ? 16u : 4u;
  for (size_t i = 0; i < tun->num_addrs; ++i) {
    if (tun->addrs[i].valid && tun->addrs[i].is_ipv6 == is_ipv6 && tun->addrs[i].prefix_len == prefix_len
        && memcmp(tun->addrs[i].addr, bytes, cmp_len) == 0) {
      tun->addrs[i] = tun->addrs[tun->num_addrs - 1];
      memset(&tun->addrs[tun->num_addrs - 1], 0, sizeof(tun->addrs[tun->num_addrs - 1]));
      tun->num_addrs--;
      break;
    }
  }
  return 0;
}

int nr_bap_tun_transition_ip_addr(nr_bap_tun_t *tun,
                                  const char *old_ip,
                                  uint8_t old_prefix,
                                  const char *new_ip,
                                  uint8_t new_prefix,
                                  bool keep_old)
{
  if (tun == NULL || new_ip == NULL || new_ip[0] == '\0') {
    return -EINVAL;
  }
  const int add_rc = nr_bap_tun_add_ip_addr(tun, new_ip, new_prefix);
  if (add_rc != 0) {
    return add_rc;
  }
  if (!keep_old && old_ip != NULL && old_ip[0] != '\0'
      && (strcmp(old_ip, new_ip) != 0 || old_prefix != new_prefix)) {
    const int del_rc = nr_bap_tun_del_ip_addr(tun, old_ip, old_prefix);
    if (del_rc != 0 && del_rc != -EADDRNOTAVAIL && del_rc != -ENOENT) {
      return del_rc;
    }
  }
  return 0;
}

static int netlink_route_op(const char *ifname,
                            bool add,
                            bool is_ipv6,
                            const uint8_t *dst_bytes,
                            const uint8_t *gw_bytes,
                            const uint8_t *prefsrc_bytes)
{
  const unsigned int ifindex = if_nametoindex(ifname);
  if (ifindex == 0) {
    return -ENODEV;
  }

  struct {
    struct nlmsghdr nh;
    struct rtmsg rt;
    char attr_buf[192];
  } req;
  memset(&req, 0, sizeof(req));

  req.nh.nlmsg_len = NLMSG_LENGTH(sizeof(req.rt));
  req.nh.nlmsg_type = add ? RTM_NEWROUTE : RTM_DELROUTE;
  req.nh.nlmsg_flags = (uint16_t)(NLM_F_REQUEST | NLM_F_ACK | (add ? (NLM_F_CREATE | NLM_F_REPLACE) : 0));
  req.nh.nlmsg_seq = 1;

  req.rt.rtm_family = is_ipv6 ? AF_INET6 : AF_INET;
  req.rt.rtm_dst_len = is_ipv6 ? 128u : 32u;
  req.rt.rtm_table = RT_TABLE_MAIN;
  req.rt.rtm_protocol = RTPROT_STATIC;
  req.rt.rtm_scope = gw_bytes ? RT_SCOPE_UNIVERSE : RT_SCOPE_LINK;
  req.rt.rtm_type = RTN_UNICAST;

  const size_t addr_len = is_ipv6 ? 16u : 4u;

  struct rtattr *rta = (struct rtattr *)((char *)&req + NLMSG_ALIGN(req.nh.nlmsg_len));
  rta->rta_type = RTA_DST;
  rta->rta_len = (uint16_t)RTA_LENGTH(addr_len);
  memcpy(RTA_DATA(rta), dst_bytes, addr_len);
  req.nh.nlmsg_len = NLMSG_ALIGN(req.nh.nlmsg_len) + RTA_ALIGN(rta->rta_len);

  if (gw_bytes != NULL) {
    rta = (struct rtattr *)((char *)&req + NLMSG_ALIGN(req.nh.nlmsg_len));
    rta->rta_type = RTA_GATEWAY;
    rta->rta_len = (uint16_t)RTA_LENGTH(addr_len);
    memcpy(RTA_DATA(rta), gw_bytes, addr_len);
    req.nh.nlmsg_len = NLMSG_ALIGN(req.nh.nlmsg_len) + RTA_ALIGN(rta->rta_len);
  }

  if (add && prefsrc_bytes != NULL) {
    rta = (struct rtattr *)((char *)&req + NLMSG_ALIGN(req.nh.nlmsg_len));
    rta->rta_type = RTA_PREFSRC;
    rta->rta_len = (uint16_t)RTA_LENGTH(addr_len);
    memcpy(RTA_DATA(rta), prefsrc_bytes, addr_len);
    req.nh.nlmsg_len = NLMSG_ALIGN(req.nh.nlmsg_len) + RTA_ALIGN(rta->rta_len);
  }

  uint32_t oif = (uint32_t)ifindex;
  rta = (struct rtattr *)((char *)&req + NLMSG_ALIGN(req.nh.nlmsg_len));
  rta->rta_type = RTA_OIF;
  rta->rta_len = (uint16_t)RTA_LENGTH(sizeof(oif));
  memcpy(RTA_DATA(rta), &oif, sizeof(oif));
  req.nh.nlmsg_len = NLMSG_ALIGN(req.nh.nlmsg_len) + RTA_ALIGN(rta->rta_len);

  const int nl_fd = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_ROUTE);
  if (nl_fd < 0) {
    return -errno;
  }

  struct sockaddr_nl dst;
  memset(&dst, 0, sizeof(dst));
  dst.nl_family = AF_NETLINK;

  const ssize_t sent = sendto(nl_fd, &req, req.nh.nlmsg_len, 0, (const struct sockaddr *)&dst, sizeof(dst));
  if (sent < 0) {
    const int err = -errno;
    close(nl_fd);
    return err;
  }

  char resp[512];
  const ssize_t recvd = recv(nl_fd, resp, sizeof(resp), 0);
  close(nl_fd);
  if (recvd < 0) {
    return -errno;
  }

  const struct nlmsghdr *nh = (const struct nlmsghdr *)resp;
  if (!NLMSG_OK(nh, (size_t)recvd) || nh->nlmsg_type != NLMSG_ERROR) {
    return -EPROTO;
  }
  const struct nlmsgerr *err = (const struct nlmsgerr *)NLMSG_DATA(nh);
  return err->error;
}

int nr_bap_tun_replace_host_route(nr_bap_tun_t *tun, const char *dst_ip, const char *gw_ip)
{
  if (tun == NULL || dst_ip == NULL) {
    return -EINVAL;
  }
  bool dst_v6 = false;
  uint8_t dst_bytes[16];
  if (parse_ip_str(dst_ip, strchr(dst_ip, ':') ? 128u : 32u, &dst_v6, dst_bytes) != 0) {
    return -EINVAL;
  }
  bool has_gw = (gw_ip != NULL && gw_ip[0] != '\0');
  bool gw_v6 = false;
  uint8_t gw_bytes[16] = {0};
  if (has_gw) {
    if (parse_ip_str(gw_ip, strchr(gw_ip, ':') ? 128u : 32u, &gw_v6, gw_bytes) != 0 || gw_v6 != dst_v6) {
      return -EINVAL;
    }
  }
  if (!tun->dry_run_no_netlink) {
    const int rc = netlink_route_op(tun->ifname, true, dst_v6, dst_bytes, has_gw ? gw_bytes : NULL, NULL);
    if (rc != 0) {
      return rc;
    }
  }

  const size_t cmp_len = dst_v6 ? 16u : 4u;
  for (size_t i = 0; i < tun->num_routes; ++i) {
    if (tun->routes[i].valid && tun->routes[i].is_ipv6 == dst_v6 && memcmp(tun->routes[i].dst_addr, dst_bytes, cmp_len) == 0) {
      tun->routes[i].has_gw = has_gw;
      if (has_gw) {
        memcpy(tun->routes[i].gw_addr, gw_bytes, cmp_len);
      } else {
        memset(tun->routes[i].gw_addr, 0, sizeof(tun->routes[i].gw_addr));
      }
      tun->routes[i].has_prefsrc = false;
      memset(tun->routes[i].prefsrc_addr, 0, sizeof(tun->routes[i].prefsrc_addr));
      return 0;
    }
  }
  if (tun->num_routes >= NR_BAP_TUN_MAX_ROUTES) {
    return -ENOSPC;
  }
  tun->routes[tun->num_routes].is_ipv6 = dst_v6;
  memcpy(tun->routes[tun->num_routes].dst_addr, dst_bytes, cmp_len);
  tun->routes[tun->num_routes].has_gw = has_gw;
  if (has_gw) {
    memcpy(tun->routes[tun->num_routes].gw_addr, gw_bytes, cmp_len);
  }
  tun->routes[tun->num_routes].has_prefsrc = false;
  memset(tun->routes[tun->num_routes].prefsrc_addr, 0, sizeof(tun->routes[tun->num_routes].prefsrc_addr));
  tun->routes[tun->num_routes].valid = true;
  tun->num_routes++;
  return 0;
}

int nr_bap_tun_update_host_routes_prefsrc(nr_bap_tun_t *tun, const char *prefsrc_ip)
{
  if (tun == NULL || prefsrc_ip == NULL || prefsrc_ip[0] == '\0') {
    return -EINVAL;
  }
  bool is_v6 = false;
  uint8_t prefsrc_bytes[16];
  if (parse_ip_str(prefsrc_ip, strchr(prefsrc_ip, ':') ? 128u : 32u, &is_v6, prefsrc_bytes) != 0) {
    return -EINVAL;
  }
  const size_t addr_len = is_v6 ? 16u : 4u;

  if (!tun->dry_run_no_netlink) {
    const unsigned int ifindex = if_nametoindex(tun->ifname);
    if (ifindex == 0) {
      return -ENODEV;
    }

    const int nl_fd = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_ROUTE);
    if (nl_fd < 0) {
      return -errno;
    }

    struct {
      struct nlmsghdr nh;
      struct rtmsg rt;
    } dump_req;
    memset(&dump_req, 0, sizeof(dump_req));
    dump_req.nh.nlmsg_len = NLMSG_LENGTH(sizeof(dump_req.rt));
    dump_req.nh.nlmsg_type = RTM_GETROUTE;
    dump_req.nh.nlmsg_flags = NLM_F_REQUEST | NLM_F_DUMP;
    dump_req.nh.nlmsg_seq = 1;
    dump_req.rt.rtm_family = is_v6 ? AF_INET6 : AF_INET;
    dump_req.rt.rtm_table = RT_TABLE_MAIN;

    struct sockaddr_nl dst;
    memset(&dst, 0, sizeof(dst));
    dst.nl_family = AF_NETLINK;
    if (sendto(nl_fd, &dump_req, dump_req.nh.nlmsg_len, 0, (const struct sockaddr *)&dst, sizeof(dst)) < 0) {
      const int err = -errno;
      close(nl_fd);
      return err;
    }

    struct {
      uint8_t dst[16];
      uint8_t gw[16];
      bool has_gw;
    } matched[64];
    size_t num_matched = 0;
    const uint8_t host_len = is_v6 ? 128u : 32u;
    bool done = false;
    int dump_rc = 0;

    while (!done) {
      char buf[8192];
      const ssize_t n = recv(nl_fd, buf, sizeof(buf), 0);
      if (n < 0) {
        if (errno == EINTR) {
          continue;
        }
        dump_rc = -errno;
        break;
      }
      if (n == 0) {
        break;
      }
      int rem = (int)n;
      for (const struct nlmsghdr *nh = (const struct nlmsghdr *)buf; NLMSG_OK(nh, (size_t)rem);
           nh = NLMSG_NEXT(nh, rem)) {
        if (nh->nlmsg_type == NLMSG_DONE) {
          done = true;
          break;
        }
        if (nh->nlmsg_type == NLMSG_ERROR) {
          const struct nlmsgerr *err = (const struct nlmsgerr *)NLMSG_DATA(nh);
          dump_rc = (err->error < 0) ? err->error : -EPROTO;
          done = true;
          break;
        }
        if (nh->nlmsg_type != RTM_NEWROUTE || nh->nlmsg_len < NLMSG_LENGTH(sizeof(struct rtmsg))) {
          continue;
        }
        const struct rtmsg *rt = (const struct rtmsg *)NLMSG_DATA(nh);
        if (rt->rtm_family != (is_v6 ? AF_INET6 : AF_INET) || rt->rtm_table != RT_TABLE_MAIN
            || rt->rtm_type != RTN_UNICAST || rt->rtm_dst_len != host_len) {
          continue;
        }
        uint32_t oif = 0;
        bool has_dst = false;
        bool has_gw = false;
        uint8_t dst_bytes[16] = {0};
        uint8_t gw_bytes[16] = {0};
        int attr_len = (int)RTM_PAYLOAD(nh);
        for (const struct rtattr *rta = RTM_RTA(rt); RTA_OK(rta, attr_len); rta = RTA_NEXT(rta, attr_len)) {
          if (rta->rta_type == RTA_OIF && RTA_PAYLOAD(rta) >= sizeof(oif)) {
            memcpy(&oif, RTA_DATA(rta), sizeof(oif));
          } else if (rta->rta_type == RTA_DST && RTA_PAYLOAD(rta) >= addr_len) {
            memcpy(dst_bytes, RTA_DATA(rta), addr_len);
            has_dst = true;
          } else if (rta->rta_type == RTA_GATEWAY && RTA_PAYLOAD(rta) >= addr_len) {
            memcpy(gw_bytes, RTA_DATA(rta), addr_len);
            has_gw = true;
          }
        }
        if (oif == ifindex && has_dst && num_matched < 64u) {
          memcpy(matched[num_matched].dst, dst_bytes, addr_len);
          matched[num_matched].has_gw = has_gw;
          if (has_gw) {
            memcpy(matched[num_matched].gw, gw_bytes, addr_len);
          } else {
            memset(matched[num_matched].gw, 0, sizeof(matched[num_matched].gw));
          }
          num_matched++;
        }
      }
    }
    close(nl_fd);
    if (dump_rc != 0) {
      return dump_rc;
    }

    for (size_t i = 0; i < num_matched; ++i) {
      const int rc = netlink_route_op(tun->ifname,
                                      true,
                                      is_v6,
                                      matched[i].dst,
                                      matched[i].has_gw ? matched[i].gw : NULL,
                                      prefsrc_bytes);
      if (rc != 0) {
        return rc;
      }
    }
  }

  for (size_t i = 0; i < tun->num_routes; ++i) {
    if (tun->routes[i].valid && tun->routes[i].is_ipv6 == is_v6) {
      tun->routes[i].has_prefsrc = true;
      memcpy(tun->routes[i].prefsrc_addr, prefsrc_bytes, addr_len);
    }
  }
  return 0;
}

int nr_bap_tun_del_host_route(nr_bap_tun_t *tun, const char *dst_ip)
{
  if (tun == NULL || dst_ip == NULL) {
    return -EINVAL;
  }
  bool dst_v6 = false;
  uint8_t dst_bytes[16];
  if (parse_ip_str(dst_ip, strchr(dst_ip, ':') ? 128u : 32u, &dst_v6, dst_bytes) != 0) {
    return -EINVAL;
  }
  if (!tun->dry_run_no_netlink) {
    const int rc = netlink_route_op(tun->ifname, false, dst_v6, dst_bytes, NULL, NULL);
    if (rc != 0 && rc != -ESRCH && rc != -ENOENT) {
      return rc;
    }
  }

  const size_t cmp_len = dst_v6 ? 16u : 4u;
  for (size_t i = 0; i < tun->num_routes; ++i) {
    if (tun->routes[i].valid && tun->routes[i].is_ipv6 == dst_v6 && memcmp(tun->routes[i].dst_addr, dst_bytes, cmp_len) == 0) {
      tun->routes[i] = tun->routes[tun->num_routes - 1];
      memset(&tun->routes[tun->num_routes - 1], 0, sizeof(tun->routes[tun->num_routes - 1]));
      tun->num_routes--;
      break;
    }
  }
  return 0;
}
