# SPDX-License-Identifier: LicenseRef-CSSL-1.0

pkg_check_modules(OpenSSL REQUIRED IMPORTED_TARGET openssl)

add_library(nr_bap_core OBJECT
            nr_bap_pdu.c
            nr_bap_routing.c
            nr_bap_mapping.c
            nr_bap_entity.c)
target_include_directories(nr_bap_core PRIVATE ../../..)
target_link_libraries(nr_bap_core PRIVATE log_headers)

add_library(nr_bap STATIC
            nr_bap_tun.c
            nr_bap_ipc.c
            nr_bap_ipsec.c)
target_link_libraries(nr_bap PUBLIC pthread rt nr_bap_core log_headers UTIL PkgConfig::OpenSSL)
target_include_directories(nr_bap PRIVATE ../../..)

if(ENABLE_TESTS)
  add_subdirectory(tests)
endif()
