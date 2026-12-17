/*
 * SPDX-License-Identifier: LicenseRef-CSSL-1.0
 */

#include "nr_bap_ipsec.h"
#include "common/utils/LOG/log.h"

#include <errno.h>
#include <linux/rtnetlink.h>
#include <openssl/evp.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

static int hex_nibble(char c)
{
  if (c >= '0' && c <= '9') {
    return c - '0';
  }
  if (c >= 'a' && c <= 'f') {
    return 10 + (c - 'a');
  }
  if (c >= 'A' && c <= 'F') {
    return 10 + (c - 'A');
  }
  return -1;
}

int nr_bap_ipsec_decode_hex_psk(const char *psk_hex, uint8_t out_psk[32])
{
  if (psk_hex == NULL || out_psk == NULL || strlen(psk_hex) != 64u) {
    return -EINVAL;
  }
  for (size_t i = 0; i < 32u; ++i) {
    const int hi = hex_nibble(psk_hex[2u * i]);
    const int lo = hex_nibble(psk_hex[2u * i + 1u]);
    if (hi < 0 || lo < 0) {
      memset(out_psk, 0, 32u);
      return -EINVAL;
    }
    out_psk[i] = (uint8_t)((hi << 4) | lo);
  }
  return 0;
}

int nr_bap_ipsec_derive_gcm_key(const uint8_t psk_raw[32],
                                uint32_t src_ipv4_be,
                                uint32_t dst_ipv4_be,
                                const char *ascii_tag,
                                uint8_t out_key_mat[NR_BAP_IPSEC_AEAD_KEY_BYTES])
{
  if (psk_raw == NULL || ascii_tag == NULL || out_key_mat == NULL) {
    return -EINVAL;
  }
  const size_t tag_len = strlen(ascii_tag);
  if (tag_len == 0u) {
    return -EINVAL;
  }

  EVP_MD_CTX *ctx = EVP_MD_CTX_new();
  if (ctx == NULL) {
    return -ENOMEM;
  }

  uint8_t digest[EVP_MAX_MD_SIZE];
  unsigned int dlen = 0;
  int rc = -EIO;

  if (EVP_DigestInit_ex(ctx, EVP_sha256(), NULL) == 1 && EVP_DigestUpdate(ctx, psk_raw, 32u) == 1
      && EVP_DigestUpdate(ctx, &src_ipv4_be, sizeof(src_ipv4_be)) == 1
      && EVP_DigestUpdate(ctx, &dst_ipv4_be, sizeof(dst_ipv4_be)) == 1
      && EVP_DigestUpdate(ctx, ascii_tag, tag_len) == 1 && EVP_DigestFinal_ex(ctx, digest, &dlen) == 1
      && dlen >= NR_BAP_IPSEC_AEAD_KEY_BYTES) {
    memcpy(out_key_mat, digest, NR_BAP_IPSEC_AEAD_KEY_BYTES);
    rc = 0;
  }
  memset(digest, 0, sizeof(digest));
  EVP_MD_CTX_free(ctx);
  return rc;
}

uint32_t nr_bap_ipsec_compute_spi(uint32_t spi_base, uint32_t iab_du_ipv4_be, nr_bap_ipsec_dir_role_t role)
{
  const uint16_t id16 = (uint16_t)(ntohl(iab_du_ipv4_be) & 0xFFFFu);
  return spi_base + ((uint32_t)id16 << 2) + ((uint32_t)role & 0x3u);
}

static size_t add_nl_attr(uint8_t *buf, size_t buf_cap, struct nlmsghdr *nh, uint16_t type, const void *data, size_t data_len)
{
  const size_t rta_len = RTA_LENGTH(data_len);
  const size_t aligned_msg = NLMSG_ALIGN(nh->nlmsg_len);
  const size_t aligned_rta = RTA_ALIGN(rta_len);
  if (aligned_msg + aligned_rta > buf_cap) {
    return 0u;
  }
  struct rtattr *rta = (struct rtattr *)(buf + aligned_msg);
  memset(rta, 0, aligned_rta);
  rta->rta_type = type;
  rta->rta_len = (uint16_t)rta_len;
  if (data != NULL && data_len > 0u) {
    memcpy(RTA_DATA(rta), data, data_len);
  }
  nh->nlmsg_len = (uint32_t)(aligned_msg + aligned_rta);
  return nh->nlmsg_len;
}

size_t nr_bap_ipsec_build_newsa_msg(uint8_t *buf,
                                    size_t buf_cap,
                                    uint32_t seq,
                                    uint32_t src_ipv4_be,
                                    uint32_t dst_ipv4_be,
                                    uint32_t spi,
                                    const uint8_t key_mat[NR_BAP_IPSEC_AEAD_KEY_BYTES])
{
  if (buf == NULL || key_mat == NULL || buf_cap < NLMSG_SPACE(sizeof(struct xfrm_usersa_info))) {
    return 0u;
  }
  memset(buf, 0, buf_cap);
  struct nlmsghdr *nh = (struct nlmsghdr *)buf;
  nh->nlmsg_len = NLMSG_LENGTH(sizeof(struct xfrm_usersa_info));
  nh->nlmsg_type = XFRM_MSG_NEWSA;
  nh->nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_REPLACE;
  nh->nlmsg_seq = seq;

  struct xfrm_usersa_info *sa = (struct xfrm_usersa_info *)NLMSG_DATA(nh);
  sa->sel.family = AF_INET;
  sa->id.daddr.a4 = dst_ipv4_be;
  sa->id.spi = htonl(spi);
  sa->id.proto = IPPROTO_ESP;
  sa->saddr.a4 = src_ipv4_be;
  sa->lft.soft_byte_limit = XFRM_INF;
  sa->lft.hard_byte_limit = XFRM_INF;
  sa->lft.soft_packet_limit = XFRM_INF;
  sa->lft.hard_packet_limit = XFRM_INF;
  sa->reqid = spi;
  sa->family = AF_INET;
  sa->mode = XFRM_MODE_TUNNEL;
  sa->replay_window = 32u;
  sa->flags = XFRM_STATE_NOPMTUDISC;

  struct {
    struct xfrm_algo_aead hdr;
    uint8_t key[NR_BAP_IPSEC_AEAD_KEY_BYTES];
  } __attribute__((packed)) aead;
  memset(&aead, 0, sizeof(aead));
  snprintf(aead.hdr.alg_name, sizeof(aead.hdr.alg_name), "%s", NR_BAP_IPSEC_AEAD_ALG_NAME);
  aead.hdr.alg_key_len = NR_BAP_IPSEC_AEAD_KEY_BITS;
  aead.hdr.alg_icv_len = NR_BAP_IPSEC_AEAD_ICV_BITS;
  memcpy(aead.key, key_mat, NR_BAP_IPSEC_AEAD_KEY_BYTES);

  return add_nl_attr(buf, buf_cap, nh, XFRMA_ALG_AEAD, &aead, sizeof(aead));
}

size_t nr_bap_ipsec_build_newpolicy_msg(uint8_t *buf,
                                        size_t buf_cap,
                                        uint32_t seq,
                                        uint32_t inner_src_ipv4_be,
                                        uint32_t inner_dst_ipv4_be,
                                        uint32_t outer_src_ipv4_be,
                                        uint32_t outer_dst_ipv4_be,
                                        uint32_t spi,
                                        uint8_t proto,
                                        uint8_t dir,
                                        uint16_t sport_be,
                                        uint16_t sport_mask_be,
                                        uint16_t dport_be,
                                        uint16_t dport_mask_be)
{
  if (buf == NULL || buf_cap < NLMSG_SPACE(sizeof(struct xfrm_userpolicy_info))) {
    return 0u;
  }
  memset(buf, 0, buf_cap);
  struct nlmsghdr *nh = (struct nlmsghdr *)buf;
  nh->nlmsg_len = NLMSG_LENGTH(sizeof(struct xfrm_userpolicy_info));
  nh->nlmsg_type = XFRM_MSG_NEWPOLICY;
  nh->nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_REPLACE;
  nh->nlmsg_seq = seq;

  struct xfrm_userpolicy_info *pol = (struct xfrm_userpolicy_info *)NLMSG_DATA(nh);
  pol->sel.family = AF_INET;
  pol->sel.saddr.a4 = inner_src_ipv4_be;
  pol->sel.prefixlen_s = 32u;
  pol->sel.daddr.a4 = inner_dst_ipv4_be;
  pol->sel.prefixlen_d = 32u;
  pol->sel.proto = proto;
  pol->sel.sport = sport_be;
  pol->sel.sport_mask = sport_mask_be;
  pol->sel.dport = dport_be;
  pol->sel.dport_mask = dport_mask_be;

  pol->lft.soft_byte_limit = XFRM_INF;
  pol->lft.hard_byte_limit = XFRM_INF;
  pol->lft.soft_packet_limit = XFRM_INF;
  pol->lft.hard_packet_limit = XFRM_INF;
  pol->priority = 100u;
  pol->dir = dir;
  pol->action = XFRM_POLICY_ALLOW;

  struct xfrm_user_tmpl tmpl;
  memset(&tmpl, 0, sizeof(tmpl));
  tmpl.id.daddr.a4 = outer_dst_ipv4_be;
  tmpl.id.proto = IPPROTO_ESP;
  tmpl.saddr.a4 = outer_src_ipv4_be;
  tmpl.family = AF_INET;
  tmpl.reqid = spi;
  tmpl.mode = XFRM_MODE_TUNNEL;
  tmpl.aalgos = ~0u;
  tmpl.ealgos = ~0u;
  tmpl.calgos = ~0u;

  return add_nl_attr(buf, buf_cap, nh, XFRMA_TMPL, &tmpl, sizeof(tmpl));
}

static int xfrm_send_recv(const void *msg, size_t msg_len)
{
  const int fd = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_XFRM);
  if (fd < 0) {
    return -errno;
  }
  struct sockaddr_nl dst;
  memset(&dst, 0, sizeof(dst));
  dst.nl_family = AF_NETLINK;

  const ssize_t sent = sendto(fd, msg, msg_len, 0, (const struct sockaddr *)&dst, sizeof(dst));
  if (sent < 0) {
    const int err = -errno;
    close(fd);
    return err;
  }

  char resp[512];
  const ssize_t recvd = recv(fd, resp, sizeof(resp), 0);
  close(fd);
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

static int xfrm_del_sa(uint32_t seq, uint32_t dst_ipv4_be, uint32_t spi)
{
  uint8_t buf[NLMSG_SPACE(sizeof(struct xfrm_usersa_id))];
  memset(buf, 0, sizeof(buf));
  struct nlmsghdr *nh = (struct nlmsghdr *)buf;
  nh->nlmsg_len = NLMSG_LENGTH(sizeof(struct xfrm_usersa_id));
  nh->nlmsg_type = XFRM_MSG_DELSA;
  nh->nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK;
  nh->nlmsg_seq = seq;

  struct xfrm_usersa_id *sid = (struct xfrm_usersa_id *)NLMSG_DATA(nh);
  sid->daddr.a4 = dst_ipv4_be;
  sid->spi = htonl(spi);
  sid->family = AF_INET;
  sid->proto = IPPROTO_ESP;

  const int rc = xfrm_send_recv(buf, nh->nlmsg_len);
  return (rc == -ENOENT || rc == -ESRCH) ? 0 : rc;
}

static int xfrm_del_policy(uint32_t seq, const nr_bap_ipsec_installed_entry_t *e)
{
  uint8_t buf[NLMSG_SPACE(sizeof(struct xfrm_userpolicy_id))];
  memset(buf, 0, sizeof(buf));
  struct nlmsghdr *nh = (struct nlmsghdr *)buf;
  nh->nlmsg_len = NLMSG_LENGTH(sizeof(struct xfrm_userpolicy_id));
  nh->nlmsg_type = XFRM_MSG_DELPOLICY;
  nh->nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK;
  nh->nlmsg_seq = seq;

  struct xfrm_userpolicy_id *pid = (struct xfrm_userpolicy_id *)NLMSG_DATA(nh);
  pid->sel.family = AF_INET;
  pid->sel.saddr.a4 = e->src_ipv4_be;
  pid->sel.prefixlen_s = 32u;
  pid->sel.daddr.a4 = e->dst_ipv4_be;
  pid->sel.prefixlen_d = 32u;
  pid->sel.proto = e->proto;
  pid->sel.sport = e->sport_be;
  pid->sel.sport_mask = e->sport_mask_be;
  pid->sel.dport = e->dport_be;
  pid->sel.dport_mask = e->dport_mask_be;
  pid->dir = e->policy_dir;

  const int rc = xfrm_send_recv(buf, nh->nlmsg_len);
  return (rc == -ENOENT || rc == -ESRCH) ? 0 : rc;
}

static int mkdir_parent_recursive(const char *path)
{
  char tmp[256];
  const size_t len = strlen(path);
  if (len == 0u || len >= sizeof(tmp)) {
    return -EINVAL;
  }
  memcpy(tmp, path, len + 1u);
  char *slash = strrchr(tmp, '/');
  if (slash == NULL || slash == tmp) {
    return 0;
  }
  *slash = '\0';
  for (char *p = tmp + 1; *p != '\0'; ++p) {
    if (*p == '/') {
      *p = '\0';
      if (mkdir(tmp, 0755) != 0 && errno != EEXIST) {
        return -errno;
      }
      *p = '/';
    }
  }
  if (mkdir(tmp, 0755) != 0 && errno != EEXIST) {
    return -errno;
  }
  return 0;
}

static int write_strongswan_conf(const nr_bap_ipsec_state_t *st, uint32_t f1c_be, uint32_t f1u_be)
{
  const char *path =
      (st->cfg.strongswan_conf_path[0] != '\0') ? st->cfg.strongswan_conf_path : NR_BAP_IPSEC_DEFAULT_STRONGSWAN_CONF;
  const int drc = mkdir_parent_recursive(path);
  if (drc != 0) {
    return drc;
  }

  char f1c_str[INET_ADDRSTRLEN] = "0.0.0.0";
  char f1u_str[INET_ADDRSTRLEN] = "0.0.0.0";
  if (f1c_be != 0u) {
    (void)inet_ntop(AF_INET, &f1c_be, f1c_str, sizeof(f1c_str));
  }
  if (f1u_be != 0u) {
    (void)inet_ntop(AF_INET, &f1u_be, f1u_str, sizeof(f1u_str));
  }

  FILE *fp = fopen(path, "w");
  if (fp == NULL) {
    return -errno;
  }
  fprintf(fp,
          "# Auto-generated by Duranta IAB-MT nr_bap_ipsec (TS 33.501 NDS/IP)\n"
          "connections {\n"
          "  iab-f1c {\n"
          "    local_addrs = %s\n"
          "    remote_addrs = %s\n"
          "    local { auth = psk; id = %s; }\n"
          "    remote { auth = psk; id = %s; }\n"
          "    children {\n"
          "      f1c-sctp {\n"
          "        local_ts = %s/32[sctp]\n"
          "        remote_ts = %s/32[sctp]\n"
          "        esp_proposals = aes128gcm16\n"
          "        mode = tunnel\n"
          "        start_action = trap\n"
          "      }\n"
          "    }\n"
          "  }\n"
          "  iab-f1u {\n"
          "    local_addrs = %s\n"
          "    remote_addrs = %s\n"
          "    local { auth = psk; id = %s; }\n"
          "    remote { auth = psk; id = %s; }\n"
          "    children {\n"
          "      f1u-gtpu {\n"
          "        local_ts = %s/32[udp]\n"
          "        remote_ts = %s/32[udp/2152]\n"
          "        esp_proposals = aes128gcm16\n"
          "        mode = tunnel\n"
          "        start_action = trap\n"
          "      }\n"
          "    }\n"
          "  }\n"
          "}\n"
          "secrets {\n"
          "  ike-iab {\n"
          "    secret = 0x%s\n"
          "  }\n"
          "}\n",
          f1c_str,
          st->cfg.cu_cp_addr,
          f1c_str,
          st->cfg.cu_cp_addr,
          f1c_str,
          st->cfg.cu_cp_addr,
          f1u_str,
          st->cfg.cu_up_addr,
          f1u_str,
          st->cfg.cu_up_addr,
          f1u_str,
          st->cfg.cu_up_addr,
          st->cfg.psk_hex);
  fclose(fp);
  (void)chmod(path, 0600);
  return 0;
}

void nr_bap_ipsec_init(nr_bap_ipsec_state_t *st, const nr_bap_ipsec_config_t *cfg)
{
  if (st == NULL) {
    return;
  }
  memset(st, 0, sizeof(*st));
  if (cfg != NULL) {
    st->cfg = *cfg;
  }
  if (st->cfg.backend[0] == '\0') {
    snprintf(st->cfg.backend, sizeof(st->cfg.backend), "xfrm");
  }
  if (st->cfg.spi_base == 0u) {
    st->cfg.spi_base = NR_BAP_IPSEC_DEFAULT_SPI_BASE;
  }
  if (st->cfg.strongswan_conf_path[0] == '\0') {
    snprintf(st->cfg.strongswan_conf_path, sizeof(st->cfg.strongswan_conf_path), "%s", NR_BAP_IPSEC_DEFAULT_STRONGSWAN_CONF);
  }
  st->initialized = true;
}

static bool has_installed_entry(const nr_bap_ipsec_state_t *st,
                                uint32_t src_be,
                                uint32_t dst_be,
                                uint32_t spi,
                                uint8_t proto,
                                uint8_t policy_dir,
                                uint16_t sport_be,
                                uint16_t sport_mask_be,
                                uint16_t dport_be,
                                uint16_t dport_mask_be)
{
  if (st == NULL) {
    return false;
  }
  for (size_t i = 0; i < st->num_installed; ++i) {
    const nr_bap_ipsec_installed_entry_t *e = &st->entries[i];
    if (e->active && e->src_ipv4_be == src_be && e->dst_ipv4_be == dst_be && e->spi == spi
        && e->proto == proto && e->policy_dir == policy_dir && e->sport_be == sport_be
        && e->sport_mask_be == sport_mask_be && e->dport_be == dport_be
        && e->dport_mask_be == dport_mask_be) {
      return true;
    }
  }
  return false;
}

static int install_sa_and_spd(nr_bap_ipsec_state_t *st,
                              const uint8_t psk_raw[32],
                              uint32_t src_be,
                              uint32_t dst_be,
                              uint32_t spi,
                              const char *kdf_tag,
                              uint8_t proto,
                              uint8_t policy_dir,
                              uint16_t sport_be,
                              uint16_t sport_mask_be,
                              uint16_t dport_be,
                              uint16_t dport_mask_be)
{
  if (has_installed_entry(st, src_be, dst_be, spi, proto, policy_dir, sport_be, sport_mask_be, dport_be, dport_mask_be)) {
    return 0;
  }
  if (st->num_installed >= NR_BAP_IPSEC_MAX_ENTRIES) {
    return -ENOSPC;
  }
  uint8_t key_mat[NR_BAP_IPSEC_AEAD_KEY_BYTES];
  int rc = nr_bap_ipsec_derive_gcm_key(psk_raw, src_be, dst_be, kdf_tag, key_mat);
  if (rc != 0) {
    return rc;
  }

  if (!st->cfg.dry_run_no_netlink) {
    uint8_t nl_buf[512];
    const size_t sa_len = nr_bap_ipsec_build_newsa_msg(nl_buf, sizeof(nl_buf), ++st->nl_seq, src_be, dst_be, spi, key_mat);
    if (sa_len == 0u) {
      memset(key_mat, 0, sizeof(key_mat));
      return -ENOMEM;
    }
    rc = xfrm_send_recv(nl_buf, sa_len);
    if (rc != 0) {
      memset(key_mat, 0, sizeof(key_mat));
      return rc;
    }

    const size_t pol_len = nr_bap_ipsec_build_newpolicy_msg(nl_buf,
                                                           sizeof(nl_buf),
                                                           ++st->nl_seq,
                                                           src_be,
                                                           dst_be,
                                                           src_be,
                                                           dst_be,
                                                           spi,
                                                           proto,
                                                           policy_dir,
                                                           sport_be,
                                                           sport_mask_be,
                                                           dport_be,
                                                           dport_mask_be);
    if (pol_len == 0u) {
      memset(key_mat, 0, sizeof(key_mat));
      return -ENOMEM;
    }
    rc = xfrm_send_recv(nl_buf, pol_len);
    if (rc != 0) {
      memset(key_mat, 0, sizeof(key_mat));
      return rc;
    }
  }
  memset(key_mat, 0, sizeof(key_mat));

  nr_bap_ipsec_installed_entry_t *e = &st->entries[st->num_installed++];
  e->active = true;
  e->src_ipv4_be = src_be;
  e->dst_ipv4_be = dst_be;
  e->spi = spi;
  e->proto = proto;
  e->policy_dir = policy_dir;
  e->sport_be = sport_be;
  e->sport_mask_be = sport_mask_be;
  e->dport_be = dport_be;
  e->dport_mask_be = dport_mask_be;
  return 0;
}

static bool is_valid_tunnel_ipv4_be(uint32_t ipv4_be)
{
  const uint32_t host = ntohl(ipv4_be);
  if (host == 0u) {
    return false;
  }
  if ((host & 0xFF000000u) == 0x7F000000u) {
    return false;
  }
  return true;
}

static int ipsec_install_common(nr_bap_ipsec_state_t *st,
                                uint32_t iab_du_f1c_ipv4_be,
                                uint32_t iab_du_f1u_ipv4_be,
                                bool flush_existing)
{
  if (st == NULL || !st->initialized) {
    return -EINVAL;
  }
  if (!st->cfg.enabled) {
    return 0;
  }

  if ((iab_du_f1c_ipv4_be != 0u && !is_valid_tunnel_ipv4_be(iab_du_f1c_ipv4_be))
      || (iab_du_f1u_ipv4_be != 0u && !is_valid_tunnel_ipv4_be(iab_du_f1u_ipv4_be))) {
    return -EINVAL;
  }

  const uint32_t f1c_ip = (iab_du_f1c_ipv4_be != 0u) ? iab_du_f1c_ipv4_be : iab_du_f1u_ipv4_be;
  const uint32_t f1u_ip = (iab_du_f1u_ipv4_be != 0u) ? iab_du_f1u_ipv4_be : f1c_ip;
  if (!is_valid_tunnel_ipv4_be(f1c_ip) || !is_valid_tunnel_ipv4_be(f1u_ip)) {
    return -EINVAL;
  }

  uint32_t cu_cp_be = 0u;
  uint32_t cu_up_be = 0u;
  bool has_cu_cp = false;
  bool has_cu_up = false;
  if (st->cfg.cu_cp_addr[0] != '\0') {
    if (inet_pton(AF_INET, st->cfg.cu_cp_addr, &cu_cp_be) != 1 || !is_valid_tunnel_ipv4_be(cu_cp_be)) {
      return -EINVAL;
    }
    has_cu_cp = true;
  }
  if (st->cfg.cu_up_addr[0] != '\0') {
    if (inet_pton(AF_INET, st->cfg.cu_up_addr, &cu_up_be) != 1 || !is_valid_tunnel_ipv4_be(cu_up_be)) {
      return -EINVAL;
    }
    has_cu_up = true;
  }
  if (!has_cu_cp && !has_cu_up) {
    return -EINVAL;
  }

  uint8_t psk_raw[32];
  const int psk_rc = nr_bap_ipsec_decode_hex_psk(st->cfg.psk_hex, psk_raw);
  if (psk_rc != 0) {
    return psk_rc;
  }

  if (flush_existing && st->installed && st->active_f1c_ipv4_be == f1c_ip && st->active_f1u_ipv4_be == f1u_ip
      && st->active_cu_cp_ipv4_be == cu_cp_be && st->active_cu_up_ipv4_be == cu_up_be) {
    memset(psk_raw, 0, sizeof(psk_raw));
    return 0;
  }

  if (!flush_existing && nr_bap_ipsec_has_path(st, f1c_ip, f1u_ip)) {
    memset(psk_raw, 0, sizeof(psk_raw));
    return 0;
  }

  if (flush_existing && st->installed) {
    (void)nr_bap_ipsec_flush(st);
  }

  if (strcmp(st->cfg.backend, "strongswan") == 0) {
    const int sw_rc = write_strongswan_conf(st, f1c_ip, f1u_ip);
    memset(psk_raw, 0, sizeof(psk_raw));
    if (sw_rc == 0) {
      st->installed = true;
      st->active_f1c_ipv4_be = f1c_ip;
      st->active_f1u_ipv4_be = f1u_ip;
      st->active_cu_cp_ipv4_be = cu_cp_be;
      st->active_cu_up_ipv4_be = cu_up_be;
    }
    return sw_rc;
  }

  if (strcmp(st->cfg.backend, "xfrm") != 0) {
    memset(psk_raw, 0, sizeof(psk_raw));
    return -EINVAL;
  }

  const size_t prev_num_installed = st->num_installed;
  int rc = 0;
  if (has_cu_cp && f1c_ip != 0u) {
    const uint32_t spi_u2d = nr_bap_ipsec_compute_spi(st->cfg.spi_base, f1c_ip, NR_BAP_IPSEC_DIR_F1C_U2D);
    const uint32_t spi_d2u = nr_bap_ipsec_compute_spi(st->cfg.spi_base, f1c_ip, NR_BAP_IPSEC_DIR_F1C_D2U);
    rc = install_sa_and_spd(st, psk_raw, f1c_ip, cu_cp_be, spi_u2d, "IAB-F1C-GCM", IPPROTO_SCTP, XFRM_POLICY_OUT, 0, 0, 0, 0);
    if (rc == 0) {
      rc = install_sa_and_spd(st, psk_raw, cu_cp_be, f1c_ip, spi_d2u, "IAB-F1C-GCM", IPPROTO_SCTP, XFRM_POLICY_IN, 0, 0, 0, 0);
    }
  }

  if (rc == 0 && has_cu_up && f1u_ip != 0u) {
    const uint32_t spi_u2d = nr_bap_ipsec_compute_spi(st->cfg.spi_base, f1u_ip, NR_BAP_IPSEC_DIR_F1U_U2D);
    const uint32_t spi_d2u = nr_bap_ipsec_compute_spi(st->cfg.spi_base, f1u_ip, NR_BAP_IPSEC_DIR_F1U_D2U);
    const uint16_t port_be = htons(NR_BAP_IPSEC_GTPU_PORT);
    rc = install_sa_and_spd(
        st, psk_raw, f1u_ip, cu_up_be, spi_u2d, "IAB-F1U-GCM", IPPROTO_UDP, XFRM_POLICY_OUT, 0, 0, port_be, 0xFFFFu);
    if (rc == 0) {
      rc = install_sa_and_spd(
          st, psk_raw, cu_up_be, f1u_ip, spi_d2u, "IAB-F1U-GCM", IPPROTO_UDP, XFRM_POLICY_IN, port_be, 0xFFFFu, 0, 0);
    }
  }

  memset(psk_raw, 0, sizeof(psk_raw));

  if (rc != 0) {
    if (flush_existing) {
      (void)nr_bap_ipsec_flush(st);
    } else {
      for (size_t i = prev_num_installed; i < st->num_installed; ++i) {
        if (st->entries[i].active && !st->cfg.dry_run_no_netlink) {
          (void)xfrm_del_policy(++st->nl_seq, &st->entries[i]);
          (void)xfrm_del_sa(++st->nl_seq, st->entries[i].dst_ipv4_be, st->entries[i].spi);
        }
        memset(&st->entries[i], 0, sizeof(st->entries[i]));
      }
      st->num_installed = prev_num_installed;
    }
    return rc;
  }

  const bool was_installed = st->installed;
  st->installed = true;
  if (flush_existing || !was_installed || st->active_f1c_ipv4_be == 0u) {
    st->active_f1c_ipv4_be = f1c_ip;
  }
  if (flush_existing || !was_installed || st->active_f1u_ipv4_be == 0u) {
    st->active_f1u_ipv4_be = f1u_ip;
  }
  st->active_cu_cp_ipv4_be = cu_cp_be;
  st->active_cu_up_ipv4_be = cu_up_be;

  if (g_log != NULL) {
    char f1c_s[INET_ADDRSTRLEN] = "";
    char f1u_s[INET_ADDRSTRLEN] = "";
    (void)inet_ntop(AF_INET, &f1c_ip, f1c_s, sizeof(f1c_s));
    (void)inet_ntop(AF_INET, &f1u_ip, f1u_s, sizeof(f1u_s));
    LOG_I(BAP,
          "IAB IPsec: Installed %zu ESP rfc4106(gcm(aes)) tunnels (f1c=%s->%s f1u=%s->%s spi_base=0x%x dry_run=%d flush=%d)\n",
          st->num_installed,
          f1c_s,
          st->cfg.cu_cp_addr,
          f1u_s,
          st->cfg.cu_up_addr,
          st->cfg.spi_base,
          st->cfg.dry_run_no_netlink ? 1 : 0,
          flush_existing ? 1 : 0);
  }
  return 0;
}

int nr_bap_ipsec_install(nr_bap_ipsec_state_t *st, uint32_t iab_du_f1c_ipv4_be, uint32_t iab_du_f1u_ipv4_be)
{
  return ipsec_install_common(st, iab_du_f1c_ipv4_be, iab_du_f1u_ipv4_be, true);
}

int nr_bap_ipsec_add_path(nr_bap_ipsec_state_t *st, uint32_t iab_du_f1c_ipv4_be, uint32_t iab_du_f1u_ipv4_be)
{
  return ipsec_install_common(st, iab_du_f1c_ipv4_be, iab_du_f1u_ipv4_be, false);
}

bool nr_bap_ipsec_has_path(const nr_bap_ipsec_state_t *st, uint32_t iab_du_f1c_ipv4_be, uint32_t iab_du_f1u_ipv4_be)
{
  if (st == NULL || !st->initialized || !st->cfg.enabled || !st->installed) {
    return false;
  }
  const uint32_t f1c_ip = (iab_du_f1c_ipv4_be != 0u) ? iab_du_f1c_ipv4_be : iab_du_f1u_ipv4_be;
  const uint32_t f1u_ip = (iab_du_f1u_ipv4_be != 0u) ? iab_du_f1u_ipv4_be : f1c_ip;
  if (!is_valid_tunnel_ipv4_be(f1c_ip) || !is_valid_tunnel_ipv4_be(f1u_ip)) {
    return false;
  }
  if (strcmp(st->cfg.backend, "strongswan") == 0) {
    return st->active_f1c_ipv4_be == f1c_ip && st->active_f1u_ipv4_be == f1u_ip;
  }
  if (strcmp(st->cfg.backend, "xfrm") != 0) {
    return false;
  }

  uint32_t cu_cp_be = 0u;
  uint32_t cu_up_be = 0u;
  bool checked_any = false;
  if (st->cfg.cu_cp_addr[0] != '\0') {
    if (inet_pton(AF_INET, st->cfg.cu_cp_addr, &cu_cp_be) != 1 || !is_valid_tunnel_ipv4_be(cu_cp_be)) {
      return false;
    }
    const uint32_t spi_u2d = nr_bap_ipsec_compute_spi(st->cfg.spi_base, f1c_ip, NR_BAP_IPSEC_DIR_F1C_U2D);
    const uint32_t spi_d2u = nr_bap_ipsec_compute_spi(st->cfg.spi_base, f1c_ip, NR_BAP_IPSEC_DIR_F1C_D2U);
    if (!has_installed_entry(st, f1c_ip, cu_cp_be, spi_u2d, IPPROTO_SCTP, XFRM_POLICY_OUT, 0, 0, 0, 0)
        || !has_installed_entry(st, cu_cp_be, f1c_ip, spi_d2u, IPPROTO_SCTP, XFRM_POLICY_IN, 0, 0, 0, 0)) {
      return false;
    }
    checked_any = true;
  }
  if (st->cfg.cu_up_addr[0] != '\0') {
    if (inet_pton(AF_INET, st->cfg.cu_up_addr, &cu_up_be) != 1 || !is_valid_tunnel_ipv4_be(cu_up_be)) {
      return false;
    }
    const uint32_t spi_u2d = nr_bap_ipsec_compute_spi(st->cfg.spi_base, f1u_ip, NR_BAP_IPSEC_DIR_F1U_U2D);
    const uint32_t spi_d2u = nr_bap_ipsec_compute_spi(st->cfg.spi_base, f1u_ip, NR_BAP_IPSEC_DIR_F1U_D2U);
    const uint16_t port_be = htons(NR_BAP_IPSEC_GTPU_PORT);
    if (!has_installed_entry(st, f1u_ip, cu_up_be, spi_u2d, IPPROTO_UDP, XFRM_POLICY_OUT, 0, 0, port_be, 0xFFFFu)
        || !has_installed_entry(st, cu_up_be, f1u_ip, spi_d2u, IPPROTO_UDP, XFRM_POLICY_IN, port_be, 0xFFFFu, 0, 0)) {
      return false;
    }
    checked_any = true;
  }
  return checked_any;
}

int nr_bap_ipsec_remove_path(nr_bap_ipsec_state_t *st, uint32_t iab_du_f1c_ipv4_be, uint32_t iab_du_f1u_ipv4_be)
{
  if (st == NULL || !st->initialized) {
    return -EINVAL;
  }
  if (!st->cfg.enabled || !st->installed || (iab_du_f1c_ipv4_be == 0u && iab_du_f1u_ipv4_be == 0u)) {
    return 0;
  }

  int first_err = 0;
  size_t write_idx = 0u;
  const size_t prev_count = st->num_installed;
  for (size_t i = 0; i < prev_count; ++i) {
    nr_bap_ipsec_installed_entry_t *e = &st->entries[i];
    const bool match_f1c = (iab_du_f1c_ipv4_be != 0u && e->proto == IPPROTO_SCTP
                            && (e->src_ipv4_be == iab_du_f1c_ipv4_be || e->dst_ipv4_be == iab_du_f1c_ipv4_be));
    const bool match_f1u = (iab_du_f1u_ipv4_be != 0u && e->proto == IPPROTO_UDP
                            && (e->src_ipv4_be == iab_du_f1u_ipv4_be || e->dst_ipv4_be == iab_du_f1u_ipv4_be));
    if (e->active && (match_f1c || match_f1u)) {
      if (!st->cfg.dry_run_no_netlink) {
        const int rc_pol = xfrm_del_policy(++st->nl_seq, e);
        if (rc_pol != 0 && first_err == 0) {
          first_err = rc_pol;
        }
        const int rc_sa = xfrm_del_sa(++st->nl_seq, e->dst_ipv4_be, e->spi);
        if (rc_sa != 0 && first_err == 0) {
          first_err = rc_sa;
        }
      }
      continue;
    }
    if (e->active) {
      if (write_idx != i) {
        st->entries[write_idx] = *e;
      }
      ++write_idx;
    }
  }
  for (size_t i = write_idx; i < prev_count; ++i) {
    memset(&st->entries[i], 0, sizeof(st->entries[i]));
  }
  st->num_installed = write_idx;
  if (st->num_installed == 0u) {
    st->installed = false;
    st->active_f1c_ipv4_be = 0u;
    st->active_f1u_ipv4_be = 0u;
    st->active_cu_cp_ipv4_be = 0u;
    st->active_cu_up_ipv4_be = 0u;
  } else {
    if (iab_du_f1c_ipv4_be != 0u && st->active_f1c_ipv4_be == iab_du_f1c_ipv4_be) {
      st->active_f1c_ipv4_be = 0u;
      for (size_t i = 0; i < st->num_installed; ++i) {
        if (st->entries[i].active && st->entries[i].proto == IPPROTO_SCTP
            && st->entries[i].policy_dir == XFRM_POLICY_OUT) {
          st->active_f1c_ipv4_be = st->entries[i].src_ipv4_be;
          break;
        }
      }
    }
    if (iab_du_f1u_ipv4_be != 0u && st->active_f1u_ipv4_be == iab_du_f1u_ipv4_be) {
      st->active_f1u_ipv4_be = 0u;
      for (size_t i = 0; i < st->num_installed; ++i) {
        if (st->entries[i].active && st->entries[i].proto == IPPROTO_UDP
            && st->entries[i].policy_dir == XFRM_POLICY_OUT) {
          st->active_f1u_ipv4_be = st->entries[i].src_ipv4_be;
          break;
        }
      }
    }
  }
  return first_err;
}

int nr_bap_ipsec_flush(nr_bap_ipsec_state_t *st)
{
  if (st == NULL) {
    return -EINVAL;
  }
  int first_err = 0;
  if (!st->cfg.dry_run_no_netlink) {
    for (size_t i = 0; i < st->num_installed; ++i) {
      if (!st->entries[i].active) {
        continue;
      }
      const int rc_pol = xfrm_del_policy(++st->nl_seq, &st->entries[i]);
      if (rc_pol != 0 && first_err == 0) {
        first_err = rc_pol;
      }
      const int rc_sa = xfrm_del_sa(++st->nl_seq, st->entries[i].dst_ipv4_be, st->entries[i].spi);
      if (rc_sa != 0 && first_err == 0) {
        first_err = rc_sa;
      }
    }
  }
  memset(st->entries, 0, sizeof(st->entries));
  st->num_installed = 0;
  st->installed = false;
  st->active_f1c_ipv4_be = 0u;
  st->active_f1u_ipv4_be = 0u;
  st->active_cu_cp_ipv4_be = 0u;
  st->active_cu_up_ipv4_be = 0u;
  return first_err;
}
