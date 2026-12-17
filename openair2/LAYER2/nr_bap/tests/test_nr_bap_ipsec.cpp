/*
 * SPDX-License-Identifier: LicenseRef-CSSL-1.0
 */

#include "gtest/gtest.h"

#include <arpa/inet.h>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <linux/rtnetlink.h>
#include <string>
#include <unistd.h>

extern "C" {
#include "common/utils/LOG/log.h"
#include "nr_bap_ipsec.h"
}

namespace {

constexpr const char *kTestPskHex = "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90";

TEST(NrBapIpsecTest, HexPskDecodingAndValidation)
{
  uint8_t psk[32] = {};
  ASSERT_EQ(nr_bap_ipsec_decode_hex_psk(kTestPskHex, psk), 0);
  EXPECT_EQ(psk[0], 0xa1u);
  EXPECT_EQ(psk[15], 0x90u);
  EXPECT_EQ(psk[31], 0x90u);

  EXPECT_LT(nr_bap_ipsec_decode_hex_psk(nullptr, psk), 0);
  EXPECT_LT(nr_bap_ipsec_decode_hex_psk("deadbeef", psk), 0);
  EXPECT_LT(nr_bap_ipsec_decode_hex_psk("zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz", psk), 0);
}

TEST(NrBapIpsecTest, DeterministicSha256KdfAndSubnetSafeSpi)
{
  uint8_t psk[32] = {};
  ASSERT_EQ(nr_bap_ipsec_decode_hex_psk(kTestPskHex, psk), 0);

  uint32_t ip_3_10 = 0, ip_4_10 = 0, ip_cucp = 0, ip_cuup = 0;
  ASSERT_EQ(inet_pton(AF_INET, "10.53.3.10", &ip_3_10), 1);
  ASSERT_EQ(inet_pton(AF_INET, "10.53.4.10", &ip_4_10), 1);
  ASSERT_EQ(inet_pton(AF_INET, "10.53.1.10", &ip_cucp), 1);
  ASSERT_EQ(inet_pton(AF_INET, "10.53.2.11", &ip_cuup), 1);

  uint8_t k_f1c_a[NR_BAP_IPSEC_AEAD_KEY_BYTES] = {};
  uint8_t k_f1c_b[NR_BAP_IPSEC_AEAD_KEY_BYTES] = {};
  uint8_t k_f1u[NR_BAP_IPSEC_AEAD_KEY_BYTES] = {};
  ASSERT_EQ(nr_bap_ipsec_derive_gcm_key(psk, ip_3_10, ip_cucp, "IAB-F1C-GCM", k_f1c_a), 0);
  ASSERT_EQ(nr_bap_ipsec_derive_gcm_key(psk, ip_3_10, ip_cucp, "IAB-F1C-GCM", k_f1c_b), 0);
  ASSERT_EQ(nr_bap_ipsec_derive_gcm_key(psk, ip_3_10, ip_cuup, "IAB-F1U-GCM", k_f1u), 0);
  EXPECT_EQ(memcmp(k_f1c_a, k_f1c_b, sizeof(k_f1c_a)), 0);
  EXPECT_NE(memcmp(k_f1c_a, k_f1u, sizeof(k_f1c_a)), 0);

  // Direction asymmetry: U2D vs D2U keys differ
  uint8_t k_f1c_rev[NR_BAP_IPSEC_AEAD_KEY_BYTES] = {};
  ASSERT_EQ(nr_bap_ipsec_derive_gcm_key(psk, ip_cucp, ip_3_10, "IAB-F1C-GCM", k_f1c_rev), 0);
  EXPECT_NE(memcmp(k_f1c_a, k_f1c_rev, sizeof(k_f1c_a)), 0);

  // Subnet-safe SPI: 10.53.3.10 (id16=0x030a) vs 10.53.4.10 (id16=0x040a) MUST NOT collide
  const uint32_t spi_3_10_u2d = nr_bap_ipsec_compute_spi(0x10000u, ip_3_10, NR_BAP_IPSEC_DIR_F1C_U2D);
  const uint32_t spi_3_10_d2u = nr_bap_ipsec_compute_spi(0x10000u, ip_3_10, NR_BAP_IPSEC_DIR_F1C_D2U);
  const uint32_t spi_3_10_f1u = nr_bap_ipsec_compute_spi(0x10000u, ip_3_10, NR_BAP_IPSEC_DIR_F1U_U2D);
  const uint32_t spi_4_10_u2d = nr_bap_ipsec_compute_spi(0x10000u, ip_4_10, NR_BAP_IPSEC_DIR_F1C_U2D);
  EXPECT_EQ(spi_3_10_u2d, 0x10000u + (0x030Au << 2) + 0u);
  EXPECT_EQ(spi_3_10_d2u, 0x10000u + (0x030Au << 2) + 1u);
  EXPECT_EQ(spi_3_10_f1u, 0x10000u + (0x030Au << 2) + 2u);
  EXPECT_EQ(spi_4_10_u2d, 0x10000u + (0x040Au << 2) + 0u);
  EXPECT_NE(spi_3_10_u2d, spi_4_10_u2d);
  EXPECT_GE(spi_3_10_u2d, 256u);
}

TEST(NrBapIpsecTest, NetlinkXfrmMessageFramingAndDryRunInstall)
{
  uint8_t psk[32] = {};
  ASSERT_EQ(nr_bap_ipsec_decode_hex_psk(kTestPskHex, psk), 0);
  uint32_t iab_ip = 0, cucp_ip = 0, cuup_ip = 0;
  ASSERT_EQ(inet_pton(AF_INET, "10.53.3.10", &iab_ip), 1);
  ASSERT_EQ(inet_pton(AF_INET, "10.53.1.10", &cucp_ip), 1);
  ASSERT_EQ(inet_pton(AF_INET, "10.53.2.11", &cuup_ip), 1);

  uint8_t key_mat[NR_BAP_IPSEC_AEAD_KEY_BYTES] = {};
  ASSERT_EQ(nr_bap_ipsec_derive_gcm_key(psk, iab_ip, cucp_ip, "IAB-F1C-GCM", key_mat), 0);

  uint8_t msg_buf[512] = {};
  const uint32_t spi = nr_bap_ipsec_compute_spi(0x10000u, iab_ip, NR_BAP_IPSEC_DIR_F1C_U2D);
  const size_t sa_len = nr_bap_ipsec_build_newsa_msg(msg_buf, sizeof(msg_buf), 1u, iab_ip, cucp_ip, spi, key_mat);
  ASSERT_GT(sa_len, NLMSG_LENGTH(sizeof(struct xfrm_usersa_info)));

  const auto *nh = reinterpret_cast<const struct nlmsghdr *>(msg_buf);
  EXPECT_EQ(nh->nlmsg_type, XFRM_MSG_NEWSA);
  const auto *sa = reinterpret_cast<const struct xfrm_usersa_info *>(NLMSG_DATA(nh));
  EXPECT_EQ(sa->mode, XFRM_MODE_TUNNEL);
  EXPECT_EQ(sa->id.proto, IPPROTO_ESP);
  EXPECT_EQ(sa->id.spi, htonl(spi));
  EXPECT_EQ(sa->saddr.a4, iab_ip);
  EXPECT_EQ(sa->id.daddr.a4, cucp_ip);

  // Verify XFRMA_ALG_AEAD attribute
  const auto *rta = reinterpret_cast<const struct rtattr *>(msg_buf + NLMSG_ALIGN(NLMSG_LENGTH(sizeof(*sa))));
  EXPECT_EQ(rta->rta_type, XFRMA_ALG_AEAD);
  const auto *aead = reinterpret_cast<const struct xfrm_algo_aead *>(RTA_DATA(rta));
  EXPECT_STREQ(aead->alg_name, "rfc4106(gcm(aes))");
  EXPECT_EQ(aead->alg_key_len, 160u);
  EXPECT_EQ(aead->alg_icv_len, 128u);

  // Verify F1-U UDP:2152 SPD policy framing
  const size_t pol_len = nr_bap_ipsec_build_newpolicy_msg(msg_buf,
                                                          sizeof(msg_buf),
                                                          2u,
                                                          iab_ip,
                                                          cuup_ip,
                                                          iab_ip,
                                                          cuup_ip,
                                                          spi + 2u,
                                                          IPPROTO_UDP,
                                                          XFRM_POLICY_OUT,
                                                          0,
                                                          0,
                                                          htons(2152u),
                                                          0xFFFFu);
  ASSERT_GT(pol_len, NLMSG_LENGTH(sizeof(struct xfrm_userpolicy_info)));
  const auto *pnh = reinterpret_cast<const struct nlmsghdr *>(msg_buf);
  EXPECT_EQ(pnh->nlmsg_type, XFRM_MSG_NEWPOLICY);
  const auto *pol = reinterpret_cast<const struct xfrm_userpolicy_info *>(NLMSG_DATA(pnh));
  EXPECT_EQ(pol->dir, XFRM_POLICY_OUT);
  EXPECT_EQ(pol->sel.proto, IPPROTO_UDP);
  EXPECT_EQ(pol->sel.dport, htons(2152u));
  EXPECT_EQ(pol->sel.dport_mask, 0xFFFFu);

  // Verify dry-run install + idempotency + flush + disabled bypass
  nr_bap_ipsec_config_t cfg = {};
  cfg.enabled = false;
  snprintf(cfg.backend, sizeof(cfg.backend), "xfrm");
  snprintf(cfg.psk_hex, sizeof(cfg.psk_hex), "%s", kTestPskHex);
  snprintf(cfg.cu_cp_addr, sizeof(cfg.cu_cp_addr), "10.53.1.10");
  snprintf(cfg.cu_up_addr, sizeof(cfg.cu_up_addr), "10.53.2.11");
  cfg.spi_base = 0x10000u;
  cfg.dry_run_no_netlink = true;

  nr_bap_ipsec_state_t st;
  nr_bap_ipsec_init(&st, &cfg);
  EXPECT_EQ(nr_bap_ipsec_install(&st, iab_ip, iab_ip), 0);
  EXPECT_FALSE(st.installed);

  cfg.enabled = true;
  nr_bap_ipsec_init(&st, &cfg);
  ASSERT_EQ(nr_bap_ipsec_install(&st, iab_ip, 0u), 0);
  EXPECT_TRUE(st.installed);
  EXPECT_EQ(st.num_installed, 4u);
  EXPECT_EQ(st.active_f1u_ipv4_be, iab_ip);
  EXPECT_EQ(nr_bap_ipsec_flush(&st), 0);
  EXPECT_FALSE(st.installed);
  EXPECT_EQ(st.num_installed, 0u);
}

TEST(NrBapIpsecTest, StrongSwanConfigGeneration)
{
  char tmp_dir[] = "/tmp/iab_ipsec_sw_XXXXXX";
  ASSERT_NE(mkdtemp(tmp_dir), nullptr);
  char conf_path[256] = {};
  snprintf(conf_path, sizeof(conf_path), "%s/swanctl_iab.conf", tmp_dir);

  nr_bap_ipsec_config_t cfg = {};
  cfg.enabled = true;
  snprintf(cfg.backend, sizeof(cfg.backend), "strongswan");
  snprintf(cfg.psk_hex, sizeof(cfg.psk_hex), "%s", kTestPskHex);
  snprintf(cfg.cu_cp_addr, sizeof(cfg.cu_cp_addr), "10.53.1.10");
  snprintf(cfg.cu_up_addr, sizeof(cfg.cu_up_addr), "10.53.2.11");
  snprintf(cfg.strongswan_conf_path, sizeof(cfg.strongswan_conf_path), "%s", conf_path);

  uint32_t f1c_ip = 0, f1u_ip = 0;
  ASSERT_EQ(inet_pton(AF_INET, "10.53.3.10", &f1c_ip), 1);
  ASSERT_EQ(inet_pton(AF_INET, "10.53.3.11", &f1u_ip), 1);

  nr_bap_ipsec_state_t st;
  nr_bap_ipsec_init(&st, &cfg);
  ASSERT_EQ(nr_bap_ipsec_install(&st, f1c_ip, f1u_ip), 0);
  EXPECT_TRUE(st.installed);

  std::ifstream ifs(conf_path);
  ASSERT_TRUE(ifs.is_open());
  std::string content((std::istreambuf_iterator<char>(ifs)), std::istreambuf_iterator<char>());
  EXPECT_NE(content.find("aes128gcm16"), std::string::npos);
  EXPECT_NE(content.find("id = 10.53.3.10;"), std::string::npos);
  EXPECT_NE(content.find("id = 10.53.1.10;"), std::string::npos);
  EXPECT_NE(content.find("id = 10.53.3.11;"), std::string::npos);
  EXPECT_NE(content.find("id = 10.53.2.11;"), std::string::npos);
  EXPECT_NE(content.find("10.53.3.10/32[sctp]"), std::string::npos);
  EXPECT_NE(content.find("10.53.3.11/32[udp]"), std::string::npos);
  EXPECT_NE(content.find("10.53.2.11/32[udp/2152]"), std::string::npos);

  unlink(conf_path);
  rmdir(tmp_dir);
}

TEST(NrBapIpsecTest, SpiBaseBelow256UnclampedAndLoopbackZeroIpRejected)
{
  uint32_t iab_ip = 0;
  ASSERT_EQ(inet_pton(AF_INET, "10.60.0.10", &iab_ip), 1);
  // 10.60.0.10 host order lower 16 bits = 0x000A = 10 => (10 << 2) = 40
  EXPECT_EQ(nr_bap_ipsec_compute_spi(100u, iab_ip, NR_BAP_IPSEC_DIR_F1C_U2D), 100u + 40u);
  EXPECT_EQ(nr_bap_ipsec_compute_spi(100u, iab_ip, NR_BAP_IPSEC_DIR_F1U_D2U), 100u + 40u + 3u);

  nr_bap_ipsec_config_t cfg = {};
  cfg.enabled = true;
  cfg.dry_run_no_netlink = true;
  cfg.spi_base = 100u;
  snprintf(cfg.backend, sizeof(cfg.backend), "xfrm");
  snprintf(cfg.psk_hex, sizeof(cfg.psk_hex), "%s", kTestPskHex);
  snprintf(cfg.cu_cp_addr, sizeof(cfg.cu_cp_addr), "10.53.1.10");
  snprintf(cfg.cu_up_addr, sizeof(cfg.cu_up_addr), "10.53.2.11");

  nr_bap_ipsec_state_t st;
  nr_bap_ipsec_init(&st, &cfg);
  EXPECT_EQ(st.cfg.spi_base, 100u);

  // Reject 0.0.0.0 and 127.0.0.0/8 on inner/local IAB-DU IPv4
  EXPECT_LT(nr_bap_ipsec_install(&st, 0u, 0u), 0);
  uint32_t lo_ip = 0;
  ASSERT_EQ(inet_pton(AF_INET, "127.0.0.1", &lo_ip), 1);
  EXPECT_LT(nr_bap_ipsec_install(&st, lo_ip, iab_ip), 0);
  EXPECT_LT(nr_bap_ipsec_install(&st, iab_ip, lo_ip), 0);
  EXPECT_FALSE(st.installed);

  // Reject 127.0.0.0/8 or 0.0.0.0 on CU-CP / CU-UP outer endpoint
  snprintf(cfg.cu_cp_addr, sizeof(cfg.cu_cp_addr), "127.0.0.2");
  nr_bap_ipsec_init(&st, &cfg);
  EXPECT_LT(nr_bap_ipsec_install(&st, iab_ip, iab_ip), 0);
  snprintf(cfg.cu_cp_addr, sizeof(cfg.cu_cp_addr), "0.0.0.0");
  nr_bap_ipsec_init(&st, &cfg);
  EXPECT_LT(nr_bap_ipsec_install(&st, iab_ip, iab_ip), 0);
}

TEST(NrBapIpsecTest, MultiPathNonDestructiveAddPath)
{
  nr_bap_ipsec_config_t cfg = {};
  cfg.enabled = true;
  cfg.dry_run_no_netlink = true;
  cfg.spi_base = 1000u;
  snprintf(cfg.backend, sizeof(cfg.backend), "xfrm");
  snprintf(cfg.psk_hex, sizeof(cfg.psk_hex), "%s", kTestPskHex);
  snprintf(cfg.cu_cp_addr, sizeof(cfg.cu_cp_addr), "10.53.1.10");
  snprintf(cfg.cu_up_addr, sizeof(cfg.cu_up_addr), "10.53.2.11");

  uint32_t mcg_ip = 0, scg_ip = 0, extra_ip = 0;
  ASSERT_EQ(inet_pton(AF_INET, "10.53.3.10", &mcg_ip), 1);
  ASSERT_EQ(inet_pton(AF_INET, "10.53.4.10", &scg_ip), 1);
  ASSERT_EQ(inet_pton(AF_INET, "10.53.5.10", &extra_ip), 1);

  nr_bap_ipsec_state_t st;
  nr_bap_ipsec_init(&st, &cfg);
  ASSERT_EQ(nr_bap_ipsec_install(&st, mcg_ip, mcg_ip), 0);
  ASSERT_EQ(st.num_installed, 4u);

  nr_bap_ipsec_installed_entry_t saved_mcg[4] = {};
  memcpy(saved_mcg, st.entries, sizeof(saved_mcg));

  // Adding SCG path appends 4 SAs/SPDs cleanly without flushing MCG entries[0..3] or clobbering active_f1*
  EXPECT_TRUE(nr_bap_ipsec_has_path(&st, mcg_ip, mcg_ip));
  EXPECT_FALSE(nr_bap_ipsec_has_path(&st, scg_ip, scg_ip));
  ASSERT_EQ(nr_bap_ipsec_add_path(&st, scg_ip, scg_ip), 0);
  EXPECT_EQ(st.num_installed, 8u);
  EXPECT_EQ(st.active_f1c_ipv4_be, mcg_ip);
  EXPECT_EQ(st.active_f1u_ipv4_be, mcg_ip);
  EXPECT_TRUE(nr_bap_ipsec_has_path(&st, mcg_ip, mcg_ip));
  EXPECT_TRUE(nr_bap_ipsec_has_path(&st, scg_ip, scg_ip));
  EXPECT_EQ(memcmp(st.entries, saved_mcg, sizeof(saved_mcg)), 0);
  EXPECT_EQ(st.entries[4].src_ipv4_be, scg_ip);
  EXPECT_NE(st.entries[4].spi, st.entries[0].spi);

  // Idempotent on repeat call for already-installed MCG or SCG IPs
  ASSERT_EQ(nr_bap_ipsec_add_path(&st, mcg_ip, mcg_ip), 0);
  ASSERT_EQ(nr_bap_ipsec_add_path(&st, scg_ip, scg_ip), 0);
  EXPECT_EQ(st.num_installed, 8u);

  // Supports additional paths up to NR_BAP_IPSEC_MAX_ENTRIES (16u)
  ASSERT_EQ(nr_bap_ipsec_add_path(&st, extra_ip, extra_ip), 0);
  EXPECT_EQ(st.num_installed, 12u);
  EXPECT_EQ(memcmp(st.entries, saved_mcg, sizeof(saved_mcg)), 0);
  EXPECT_LE(st.num_installed, NR_BAP_IPSEC_MAX_ENTRIES);

  EXPECT_EQ(nr_bap_ipsec_flush(&st), 0);
  EXPECT_EQ(st.num_installed, 0u);
}

TEST(NrBapIpsecTest, RemovePathPreservesMcgAndPreventsLeakAcrossCycles)
{
  nr_bap_ipsec_config_t cfg = {};
  cfg.enabled = true;
  cfg.dry_run_no_netlink = true;
  cfg.spi_base = 2000u;
  snprintf(cfg.backend, sizeof(cfg.backend), "xfrm");
  snprintf(cfg.psk_hex, sizeof(cfg.psk_hex), "%s", kTestPskHex);
  snprintf(cfg.cu_cp_addr, sizeof(cfg.cu_cp_addr), "10.53.1.10");
  snprintf(cfg.cu_up_addr, sizeof(cfg.cu_up_addr), "10.53.2.11");

  uint32_t mcg_f1c = 0, mcg_f1u = 0, scg_ip = 0;
  ASSERT_EQ(inet_pton(AF_INET, "10.53.3.10", &mcg_f1c), 1);
  ASSERT_EQ(inet_pton(AF_INET, "10.53.3.11", &mcg_f1u), 1);
  ASSERT_EQ(inet_pton(AF_INET, "10.53.4.10", &scg_ip), 1);

  nr_bap_ipsec_state_t st;
  nr_bap_ipsec_init(&st, &cfg);
  ASSERT_EQ(nr_bap_ipsec_install(&st, mcg_f1c, mcg_f1u), 0);
  ASSERT_EQ(st.num_installed, 4u);

  nr_bap_ipsec_installed_entry_t saved_mcg[4] = {};
  memcpy(saved_mcg, st.entries, sizeof(saved_mcg));

  for (int cycle = 0; cycle < 5; ++cycle) {
    ASSERT_EQ(nr_bap_ipsec_add_path(&st, scg_ip, scg_ip), 0);
    EXPECT_EQ(st.num_installed, 8u);
    EXPECT_TRUE(nr_bap_ipsec_has_path(&st, mcg_f1c, mcg_f1u));
    EXPECT_TRUE(nr_bap_ipsec_has_path(&st, scg_ip, scg_ip));

    ASSERT_EQ(nr_bap_ipsec_remove_path(&st, scg_ip, scg_ip), 0);
    EXPECT_EQ(st.num_installed, 4u);
    EXPECT_TRUE(st.installed);
    EXPECT_TRUE(nr_bap_ipsec_has_path(&st, mcg_f1c, mcg_f1u));
    EXPECT_FALSE(nr_bap_ipsec_has_path(&st, scg_ip, scg_ip));
    EXPECT_EQ(memcmp(st.entries, saved_mcg, sizeof(saved_mcg)), 0);
  }

  ASSERT_EQ(nr_bap_ipsec_remove_path(&st, mcg_f1c, mcg_f1u), 0);
  EXPECT_EQ(st.num_installed, 0u);
  EXPECT_FALSE(st.installed);
  EXPECT_FALSE(nr_bap_ipsec_has_path(&st, mcg_f1c, mcg_f1u));
}

} // namespace

int main(int argc, char **argv)
{
  logInit();
  testing::InitGoogleTest(&argc, argv);
  const int rc = RUN_ALL_TESTS();
  logTerm();
  return rc;
}
