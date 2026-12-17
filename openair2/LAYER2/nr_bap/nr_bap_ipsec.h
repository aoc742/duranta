/*
 * SPDX-License-Identifier: LicenseRef-CSSL-1.0
 */

#ifndef NR_BAP_IPSEC_H_
#define NR_BAP_IPSEC_H_

#include <arpa/inet.h>
#include <linux/netlink.h>
#include <linux/xfrm.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define NR_BAP_IPSEC_DEFAULT_SPI_BASE 0x10000u
#define NR_BAP_IPSEC_AEAD_ALG_NAME "rfc4106(gcm(aes))"
#define NR_BAP_IPSEC_AEAD_KEY_BITS 160u
#define NR_BAP_IPSEC_AEAD_KEY_BYTES 20u /* 16B AES-128 key + 4B RFC4106 salt */
#define NR_BAP_IPSEC_AEAD_ICV_BITS 128u
#define NR_BAP_IPSEC_GTPU_PORT 2152u
#define NR_BAP_IPSEC_DEFAULT_STRONGSWAN_CONF "/run/iab-ipsec/swanctl_iab.conf"
#define NR_BAP_IPSEC_MAX_ENTRIES 16u

typedef enum {
  NR_BAP_IPSEC_DIR_F1C_U2D = 0,
  NR_BAP_IPSEC_DIR_F1C_D2U = 1,
  NR_BAP_IPSEC_DIR_F1U_U2D = 2,
  NR_BAP_IPSEC_DIR_F1U_D2U = 3,
} nr_bap_ipsec_dir_role_t;

typedef struct {
  bool enabled;
  char backend[16]; /* "xfrm" | "strongswan" */
  char psk_hex[65]; /* 64 hex chars + NUL */
  char cu_cp_addr[INET6_ADDRSTRLEN];
  char cu_up_addr[INET6_ADDRSTRLEN];
  uint32_t spi_base;
  bool dry_run_no_netlink;
  char strongswan_conf_path[256];
} nr_bap_ipsec_config_t;

typedef struct {
  bool active;
  uint32_t src_ipv4_be;
  uint32_t dst_ipv4_be;
  uint32_t spi;
  uint8_t proto; /* IPPROTO_SCTP or IPPROTO_UDP */
  uint8_t policy_dir; /* XFRM_POLICY_OUT or XFRM_POLICY_IN */
  uint16_t sport_be;
  uint16_t sport_mask_be;
  uint16_t dport_be;
  uint16_t dport_mask_be;
} nr_bap_ipsec_installed_entry_t;

typedef struct {
  nr_bap_ipsec_config_t cfg;
  bool initialized;
  bool installed;
  uint32_t active_f1c_ipv4_be;
  uint32_t active_f1u_ipv4_be;
  uint32_t active_cu_cp_ipv4_be;
  uint32_t active_cu_up_ipv4_be;
  size_t num_installed;
  nr_bap_ipsec_installed_entry_t entries[NR_BAP_IPSEC_MAX_ENTRIES];
  uint32_t nl_seq;
} nr_bap_ipsec_state_t;

int nr_bap_ipsec_decode_hex_psk(const char *psk_hex, uint8_t out_psk[32]);

int nr_bap_ipsec_derive_gcm_key(const uint8_t psk_raw[32],
                                uint32_t src_ipv4_be,
                                uint32_t dst_ipv4_be,
                                const char *ascii_tag,
                                uint8_t out_key_mat[NR_BAP_IPSEC_AEAD_KEY_BYTES]);

uint32_t nr_bap_ipsec_compute_spi(uint32_t spi_base,
                                  uint32_t iab_du_ipv4_be,
                                  nr_bap_ipsec_dir_role_t role);

size_t nr_bap_ipsec_build_newsa_msg(uint8_t *buf,
                                    size_t buf_cap,
                                    uint32_t seq,
                                    uint32_t src_ipv4_be,
                                    uint32_t dst_ipv4_be,
                                    uint32_t spi,
                                    const uint8_t key_mat[NR_BAP_IPSEC_AEAD_KEY_BYTES]);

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
                                        uint16_t dport_mask_be);

void nr_bap_ipsec_init(nr_bap_ipsec_state_t *st, const nr_bap_ipsec_config_t *cfg);
int nr_bap_ipsec_install(nr_bap_ipsec_state_t *st, uint32_t iab_du_f1c_ipv4_be, uint32_t iab_du_f1u_ipv4_be);
int nr_bap_ipsec_add_path(nr_bap_ipsec_state_t *st, uint32_t iab_du_f1c_ipv4_be, uint32_t iab_du_f1u_ipv4_be);
bool nr_bap_ipsec_has_path(const nr_bap_ipsec_state_t *st, uint32_t iab_du_f1c_ipv4_be, uint32_t iab_du_f1u_ipv4_be);
int nr_bap_ipsec_remove_path(nr_bap_ipsec_state_t *st, uint32_t iab_du_f1c_ipv4_be, uint32_t iab_du_f1u_ipv4_be);
int nr_bap_ipsec_flush(nr_bap_ipsec_state_t *st);

#ifdef __cplusplus
}
#endif

#endif /* NR_BAP_IPSEC_H_ */
