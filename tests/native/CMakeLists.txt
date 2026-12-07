# Thin LittleFS helpers have no applet, protocol, crypto or device-simulator dependency.
find_package(CMocka CONFIG REQUIRED)
add_executable(test_fs test_fs.c fs.c
  ${CANOKEY_ROOT}/third_party/littlefs/lfs.c
  ${CANOKEY_ROOT}/third_party/littlefs/lfs_util.c
  ${CANOKEY_ROOT}/third_party/littlefs/bd/lfs_filebd.c)
target_include_directories(test_fs PRIVATE
  ${CANOKEY_ROOT}/include ${CANOKEY_ROOT}/third_party/littlefs ${CMOCKA_INCLUDE_DIR})
target_compile_definitions(test_fs PRIVATE TEST)
target_link_libraries(test_fs PRIVATE ${CMOCKA_LIBRARIES})
add_test(NAME test_fs COMMAND test_fs)

# Sanitizer diagnostics are correctness failures, not passing-test log output.
set_tests_properties(test_fs PROPERTIES
    ENVIRONMENT "UBSAN_OPTIONS=halt_on_error=1")
