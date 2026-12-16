# SPDX-License-Identifier: LicenseRef-CSSL-1.0

add_executable(nr_rrc_iab_test nr_rrc_iab_test.cpp)
target_link_libraries(nr_rrc_iab_test PRIVATE
  -Wl,--start-group
  NR_L2_UE
  nr_rrc
  nr_rlc
  nr_bap
  nr_nas
  lib_uicc
  usim_lib
  MAC_NR_COMMON
  SECURITY
  ITTI
  UTIL
  nr_common
  CONFIG_LIB
  softmodem_common
  -Wl,--end-group
  asn1_nr_rrc_hdrs
  asn1_lte_rrc_hdrs
  GTest::gtest
  minimal_lib
  pthread
  m
)
target_compile_definitions(nr_rrc_iab_test PRIVATE ENABLE_TESTS)
add_dependencies(tests nr_rrc_iab_test)
add_test(NAME nr_rrc_iab_test COMMAND ./nr_rrc_iab_test)
