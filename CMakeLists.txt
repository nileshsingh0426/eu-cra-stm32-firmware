cmake_minimum_required(VERSION 3.20.0)
find_package(Zephyr REQUIRED HINTS $ENV{ZEPHYR_BASE})
project(eu_cra_stm32_firmware)

target_include_directories(app PRIVATE
    src
    ${ZEPHYR_MBEDTLS_MODULE_DIR}/include
    ${ZEPHYR_TF_PSA_CRYPTO_MODULE_DIR}/include
    ${ZEPHYR_TF_PSA_CRYPTO_MODULE_DIR}/drivers/builtin/include
)


target_sources(app PRIVATE
    src/main.c
    src/access_ctrl.c
    src/secure_comm.c
    src/sec_boot_ctrl.c
    src/watchdog_mgr.c
    src/audit_log.c
    src/cmd_parser.c
    src/uart_console.c
)

target_link_libraries(app PRIVATE mbedTLS)
