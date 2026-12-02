# SPDX-License-Identifier: Apache-2.0
if(CANOKEY_APPLET_ADMIN OR CANOKEY_APPLET_PASS OR CANOKEY_APPLET_OATH OR
   CANOKEY_APPLET_OPENPGP OR CANOKEY_APPLET_PIV OR CANOKEY_APPLET_CTAP OR CANOKEY_APPLET_NDEF)
  find_package(OpenSSL REQUIRED)
  add_library(test-card-crypto-callbacks STATIC ${CANOKEY_ROOT}/crates/virtual-card/c/crypto.c)
  target_link_libraries(test-card-crypto-callbacks PRIVATE OpenSSL::Crypto)
  target_include_directories(test-card-crypto-callbacks PRIVATE ${CANOKEY_ROOT}/include ${CANOKEY_ROOT}/crates/platform-api/include ${CANOKEY_ROOT}/crates/crypto-backend/include)
  target_compile_options(test-card-crypto-callbacks PRIVATE -Wall -Wextra -Werror -UNDEBUG)
  if(CANOKEY_APDU_REPLAY AND CANOKEY_HOST_SANITIZERS)
    target_compile_options(test-card-crypto-callbacks PRIVATE -fno-omit-frame-pointer -fsanitize=address,undefined)
  endif()
endif()
if(CANOKEY_APPLET_PASS OR CANOKEY_APPLET_OATH OR CANOKEY_APPLET_OPENPGP OR CANOKEY_APPLET_PIV OR CANOKEY_APPLET_CTAP)
  find_package(OpenSSL REQUIRED)
  set(USE_MBEDCRYPTO ON CACHE BOOL "" FORCE)
  if(NOT TARGET canokey-crypto)
    add_subdirectory("${CANOKEY_ROOT}/third_party/canokey-crypto" "${CMAKE_CURRENT_BINARY_DIR}/crypto")
  endif()
  # Exercise the production adapters against host crypto primitives. The Rust
  # HMAC for PASS/OATH/CTAP runs over canokey-crypto SHA; mac_crypto.c checks
  # the context reservation.
  add_library(test-card-crypto-backend STATIC ${CANOKEY_ROOT}/crates/crypto-backend/c/mac_crypto.c)
  if(CANOKEY_APPLET_OPENPGP OR CANOKEY_APPLET_PIV OR CANOKEY_APPLET_CTAP)
    target_sources(test-card-crypto-backend PRIVATE
      ${CANOKEY_ROOT}/crates/crypto-backend/c/key_crypto.c ${CANOKEY_ROOT}/crates/crypto-backend/c/digest_crypto.c)
  endif()
  target_link_libraries(test-card-crypto-backend PUBLIC canokey-crypto)
  target_include_directories(test-card-crypto-backend PUBLIC "${CANOKEY_ROOT}/include" "${CANOKEY_ROOT}/crates/platform-api/include" "${CANOKEY_ROOT}/crates/crypto-backend/include")
  target_compile_definitions(test-card-crypto-backend PUBLIC
    $<$<BOOL:${CANOKEY_APPLET_OPENPGP}>:CANOKEY_APPLET_OPENPGP>
    $<$<BOOL:${CANOKEY_APPLET_CTAP}>:CANOKEY_APPLET_CTAP>
    $<$<BOOL:${CANOKEY_APPLET_PIV}>:CANOKEY_APPLET_PIV>)
  if(CANOKEY_APPLET_PIV OR CANOKEY_APPLET_CTAP)
    target_sources(test-card-crypto-backend PRIVATE ${CANOKEY_ROOT}/crates/crypto-backend/c/piv_crypto.c)
  endif()
endif()
