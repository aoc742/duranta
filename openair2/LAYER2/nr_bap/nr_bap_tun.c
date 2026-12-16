/*
 * SPDX-License-Identifier: LicenseRef-CSSL-1.0
 */

#include "nr_bap_tun.h"
#include "common/utils/LOG/log.h"
#include "common/utils/tuntap_if.h"

#include <arpa/inet.h>
#include <errno.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <poll.h>
#include <string.h>
#include <sys/eventfd.h>
#include <sys/socket.h>
#include <unistd.h>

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
  const int rc = netlink_addr_op(tun->ifname, true, is_ipv6, bytes, prefix_len);
  if (rc != 0 && rc != -EEXIST) {
    return rc;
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
  const int rc = netlink_addr_op(tun->ifname, false, is_ipv6, bytes, prefix_len);
  if (rc != 0) {
    return rc;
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
