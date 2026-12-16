# SPDX-License-Identifier: LicenseRef-CSSL-1.0

add_executable(test_nr_csi_im test_nr_csi_im.c)
target_link_libraries(test_nr_csi_im PRIVATE
  -Wl,--start-group PHY_NR_UE PHY_NR_COMMON -Wl,--end-group
  ds minimal_lib m)
add_dependencies(tests test_nr_csi_im)
add_test(NAME test_nr_csi_im COMMAND test_nr_csi_im)

add_executable(test_nr_uci_sss test_nr_uci_sss.c ../../TOOLS/dfts_load.c)
target_link_libraries(test_nr_uci_sss PRIVATE
  -Wl,--start-group PHY_NR_UE PHY_NR_COMMON -Wl,--end-group
  crc_byte ds minimal_lib shlib_loader m)
add_dependencies(tests test_nr_uci_sss)
add_dependencies(test_nr_uci_sss dfts)
add_test(NAME test_nr_uci_sss COMMAND test_nr_uci_sss)
set_tests_properties(test_nr_uci_sss PROPERTIES ENVIRONMENT "LD_LIBRARY_PATH=${CMAKE_BINARY_DIR}")
