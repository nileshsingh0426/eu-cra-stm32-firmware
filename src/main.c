#include <zephyr/kernel.h>
#include <zephyr/sys/printk.h>
#include "watchdog_mgr.h"
#include "audit_log.h"
#include "secure_comm.h"
#include "sec_boot_ctrl.h"
#include "access_ctrl.h"
#include "uart_console.h"

#define FIRMWARE_VERSION "1.0.0"
#define TARGET_MCU "STM32F401RE"

int main(void)
{
    printk("====================================================================\n");
    printk("EU CRA Hardened STM32 Access Vault v%s | MCU: %s\n", FIRMWARE_VERSION, TARGET_MCU);
    printk("Hardening: ARM MPU + Stack Canaries + HMAC-SHA256 + ChaCha20-Poly1305\n");
    printk("====================================================================\n");

    sec_boot_init();
    watchdog_mgr_init();
    secure_comm_init();
    access_ctrl_init();
    audit_log_record(AUDIT_EVT_BOOT_OK, 0x01);

    uart_console_start();

    uint32_t heartbeat_tick = 0;
    while (1) {
        access_ctrl_tick();
        watchdog_mgr_feed();

        /* Transmit periodic encrypted health telemetry every 10 seconds */
        if ((heartbeat_tick % 20) == 0) {
            const char *status_msg = "HEARTBEAT:LOCKED_OK";
            secure_frame_t frame;
            secure_comm_protect_payload((const uint8_t *)status_msg, 19, &frame);
        }

        heartbeat_tick++;
        k_sleep(K_MSEC(500));
    }
    return 0;
}
