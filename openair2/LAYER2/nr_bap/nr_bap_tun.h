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
#define NR_BAP_TUN_MAX_ROUTES 16U

typedef struct {
  bool is_ipv6;
  uint8_t prefix_len;
  uint8_t addr[16];
  bool valid;
} nr_bap_tun_addr_t;

typedef struct {
  bool is_ipv6;
  uint8_t dst_addr[16];
  uint8_t gw_addr[16];
  uint8_t prefsrc_addr[16];
  bool has_gw;
  bool has_prefsrc;
  bool valid;
} nr_bap_tun_route_t;

typedef struct {
  int fd;
  int stop_efd;
  char ifname[IFNAMSIZ];
  nr_bap_entity_t *bap;
  pthread_t reader_thread;
  bool thread_started;
  volatile int running;
  bool dry_run_no_netlink;
  nr_bap_tun_addr_t addrs[NR_BAP_TUN_MAX_ADDRS];
  size_t num_addrs;
  nr_bap_tun_route_t routes[NR_BAP_TUN_MAX_ROUTES];
  size_t num_routes;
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
 * Make-before-break IP transition on oaibap0: adds new_ip first, optionally preserves old_ip
 * (keep_old = true) or gracefully removes old_ip (keep_old = false), without tearing down tun->fd.
 */
int nr_bap_tun_transition_ip_addr(nr_bap_tun_t *tun,
                                  const char *old_ip,
                                  uint8_t old_prefix,
                                  const char *new_ip,
                                  uint8_t new_prefix,
                                  bool keep_old);

/**
 * Add or atomically replace a host route (/32 IPv4 or /128 IPv6) via oaibap0 toward gw_ip
 * using AF_NETLINK NETLINK_ROUTE RTM_NEWROUTE (NLM_F_CREATE | NLM_F_REPLACE).
 */
int nr_bap_tun_replace_host_route(nr_bap_tun_t *tun, const char *dst_ip, const char *gw_ip);

/**
 * Update prefsrc on all existing host routes (/32 IPv4 or /128 IPv6) bound to oaibap0 so
 * subsequent sockets/ASCONF packets select prefsrc_ip via RTM_NEWROUTE (NLM_F_REPLACE).
 */
int nr_bap_tun_update_host_routes_prefsrc(nr_bap_tun_t *tun, const char *prefsrc_ip);

/**
 * Remove a host route (/32 IPv4 or /128 IPv6) via oaibap0 using RTM_DELROUTE.
 */
int nr_bap_tun_del_host_route(nr_bap_tun_t *tun, const char *dst_ip);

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
