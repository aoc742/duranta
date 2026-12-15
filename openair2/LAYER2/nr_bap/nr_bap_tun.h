/*
 * SPDX-License-Identifier: LicenseRef-CSSL-1.0
 */

#ifndef NR_BAP_TUN_H_
#define NR_BAP_TUN_H_

#include "nr_bap_entity.h"

#include <net/if.h>
#include <pthread.h>

#ifdef __cplusplus
extern "C" {
#endif

#define NR_BAP_TUN_DEFAULT_IFNAME "oaibap0"
#define NR_BAP_TUN_MAX_ADDRS 16U

typedef struct {
  bool is_ipv6;
  uint8_t prefix_len;
  uint8_t addr[16];
  bool valid;
} nr_bap_tun_addr_t;

typedef struct {
  int fd;
  int stop_efd;
  char ifname[IFNAMSIZ];
  nr_bap_entity_t *bap;
  pthread_t reader_thread;
  bool thread_started;
  volatile int running;
  nr_bap_tun_addr_t addrs[NR_BAP_TUN_MAX_ADDRS];
  size_t num_addrs;
  uint64_t rx_tun_packets;
  uint64_t tx_tun_packets;
  uint64_t tun_drop_errors;
} nr_bap_tun_t;

/**
 * Allocate oaibap0 TUN device (tuntap_alloc(IFF_TUN, ifname), O_NONBLOCK kept),
 * bring interface UP via tuntap_set_up(), and start poll()+eventfd reader thread.
 */
int nr_bap_tun_create(nr_bap_tun_t *tun, const char *ifname, nr_bap_entity_t *bap);

/**
 * Attach an existing non-blocking packet fd (e.g. socketpair in unit tests)
 * and start the poll()+eventfd reader thread without CAP_NET_ADMIN.
 */
int nr_bap_tun_attach_fd(nr_bap_tun_t *tun, int fd, const char *ifname, nr_bap_entity_t *bap);

/**
 * Signal stop_efd, join reader thread, and close stop_efd + fd.
 */
void nr_bap_tun_destroy(nr_bap_tun_t *tun);

/**
 * Add an IPv4 or IPv6 address to oaibap0 via AF_NETLINK NETLINK_ROUTE RTM_NEWADDR.
 */
int nr_bap_tun_add_ip_addr(nr_bap_tun_t *tun, const char *ip_str, uint8_t prefix_len);

/**
 * Remove an IPv4 or IPv6 address from oaibap0 via AF_NETLINK NETLINK_ROUTE RTM_DELADDR.
 */
int nr_bap_tun_del_ip_addr(nr_bap_tun_t *tun, const char *ip_str, uint8_t prefix_len);

/**
 * Pure TX classification helper: validates IPv4/IPv6 packet and forwards into nr_bap_entity_handle_tx_sdu().
 * Callable in unit tests without /dev/net/tun or CAP_NET_ADMIN.
 */
int nr_bap_tun_classify_and_tx(nr_bap_entity_t *bap, const uint8_t *pkt, size_t pkt_len);

/**
 * Deliver a decoded BAP SDU (IPv4/IPv6 packet) into the TUN fd.
 */
int nr_bap_tun_deliver_rx(nr_bap_tun_t *tun, const uint8_t *sdu, size_t sdu_len);

#ifdef __cplusplus
}
#endif

#endif /* NR_BAP_TUN_H_ */
