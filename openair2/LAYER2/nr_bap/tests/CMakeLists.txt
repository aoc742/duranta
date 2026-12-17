# SPDX-License-Identifier: LicenseRef-CSSL-1.0

add_executable(test_nr_bap test_nr_bap.cpp)
target_link_libraries(test_nr_bap PRIVATE nr_bap_core nr_bap GTest::gtest GTest::gtest_main minimal_lib UTIL)
target_include_directories(test_nr_bap PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/..)
add_dependencies(tests test_nr_bap)
add_test(NAME test_nr_bap COMMAND ./test_nr_bap)

add_executable(test_nr_bap_ipc test_nr_bap_ipc.cpp)
target_link_libraries(test_nr_bap_ipc PRIVATE nr_bap nr_bap_core GTest::gtest GTest::gtest_main minimal_lib UTIL)
target_include_directories(test_nr_bap_ipc PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/..)
add_dependencies(tests test_nr_bap_ipc)
add_test(NAME test_nr_bap_ipc COMMAND ./test_nr_bap_ipc)

add_executable(test_nr_bap_rt test_nr_bap_rt.cpp)
target_link_libraries(test_nr_bap_rt PRIVATE nr_bap nr_bap_core GTest::gtest GTest::gtest_main minimal_lib UTIL)
target_include_directories(test_nr_bap_rt PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/..)
add_dependencies(tests test_nr_bap_rt)
add_test(NAME test_nr_bap_rt COMMAND ./test_nr_bap_rt)

add_executable(test_nr_bap_ipsec test_nr_bap_ipsec.cpp)
target_link_libraries(test_nr_bap_ipsec PRIVATE nr_bap nr_bap_core GTest::gtest GTest::gtest_main minimal_lib UTIL)
target_include_directories(test_nr_bap_ipsec PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/..)
add_dependencies(tests test_nr_bap_ipsec)
add_test(NAME test_nr_bap_ipsec COMMAND ./test_nr_bap_ipsec)
