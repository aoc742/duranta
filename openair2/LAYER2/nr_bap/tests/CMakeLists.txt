# SPDX-License-Identifier: LicenseRef-CSSL-1.0

add_executable(test_nr_bap test_nr_bap.cpp)
target_link_libraries(test_nr_bap PRIVATE nr_bap_core nr_bap GTest::gtest GTest::gtest_main minimal_lib UTIL)
target_include_directories(test_nr_bap PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/..)
add_dependencies(tests test_nr_bap)
add_test(NAME test_nr_bap COMMAND ./test_nr_bap)
