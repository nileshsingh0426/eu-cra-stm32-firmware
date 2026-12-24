#include "cmd_parser.h"
#include "audit_log.h"
#include "secure_comm.h"
#include "sec_boot_ctrl.h"
#include "access_ctrl.h"
#include <string.h>
#include <zephyr/sys/printk.h>
#include <zephyr/sys/reboot.h>
#include <zephyr/kernel.h>

static void print_help_menu(void)
{
    printk("+OK STM32 EU CRA Interactive Commands:\n");
    printk("  HELP             - Show this menu\n");
    printk("  STATUS           - Show MCU, Secure Boot, RDP & Comm status\n");
    printk("  LOCK_STATUS      - Show Smart Lock, Tamper & Challenge nonce\n");
    printk("  GET_CHALLENGE    - Rotate 32-bit cryptographic challenge\n");
    printk("  UNLOCK <PIN>     - Authenticate & unlock LD2 for 5s (Default: CRA2026)\n");
    printk("  TAMPER_RESET     - Clear physical tamper alert state\n");
    printk("  SEC_BOOT_ENABLE  - Enable Secure Boot & RDP Level 1 policy\n");
    printk("  SEC_BOOT_DISABLE - Disable Secure Boot policy (Dev mode)\n");
    printk("  SEC_COMM_ENABLE  - Enable ChaCha20-Poly1305 AEAD transport\n");
    printk("  SEC_COMM_DISABLE - Disable AEAD transport (Plaintext mode)\n");
    printk("  DUMP_AUDIT       - Print tamper-evident security audit log\n");
    printk("  REBOOT_SAFE      - Perform controlled warm reboot\n");
}

int cmd_parser_process(const char *raw_input, size_t max_buf_len)
{
    if (raw_input == NULL || max_buf_len == 0 || max_buf_len > CMD_MAX_LEN) {
        audit_log_record(AUDIT_EVT_CMD_REJECTED, 0xE1);
        printk("-ERR INVALID_BUFFER\n");
        return -1;
    }

    size_t len = strnlen(raw_input, max_buf_len);
    if (len == 0 || len >= max_buf_len) {
        audit_log_record(AUDIT_EVT_CMD_REJECTED, 0xE2);
        printk("-ERR FRAME_LENGTH_EXCEEDED\n");
        return -2;
    }

    if (strncmp(raw_input, "HELP", CMD_MAX_LEN) == 0) {
        print_help_menu();
        return 0;
    }

    if (strncmp(raw_input, "STATUS", CMD_MAX_LEN) == 0) {
        sec_boot_state_t sb = sec_boot_get_state();
        printk("+OK MCU=STM32F401RE | Uptime=%lldms | SecureBoot=%s | RDP=%u | SecureComm=%s | Audit=%u\n",
               k_uptime_get(),
               sb.secure_boot_policy_enabled ? "ENABLED" : "DISABLED",
               sb.stm32_rdp_level,
               secure_comm_is_enabled() ? "ENABLED" : "DISABLED",
               audit_log_get_count());
        return 0;
    }

    if (strncmp(raw_input, "LOCK_STATUS", CMD_MAX_LEN) == 0) {
        access_state_t ac = access_ctrl_get_state();
        printk("+OK LOCK=%s | TAMPER=%s | FAILED=%u | CHALLENGE=0x%08x\n",
               ac.is_unlocked ? "UNLOCKED" : "LOCKED",
               ac.tamper_tripped ? "TRIPPED" : "OK",
               ac.failed_attempts,
               ac.current_challenge);
        return 0;
    }

    if (strncmp(raw_input, "GET_CHALLENGE", CMD_MAX_LEN) == 0) {
        printk("+OK NONCE=0x%08x\n", access_ctrl_new_challenge());
        return 0;
    }

    if (strncmp(raw_input, "UNLOCK ", 7) == 0) {
        int res = access_ctrl_attempt_unlock(raw_input + 7);
        if (res == 0) {
            printk("+OK ACCESS_GRANTED_5S\n");
        } else {
            printk("-ERR ACCESS_DENIED (code=%d)\n", res);
        }
        return res;
    }

    if (strncmp(raw_input, "TAMPER_RESET", CMD_MAX_LEN) == 0) {
        access_ctrl_reset_tamper();
        printk("+OK TAMPER_CLEARED\n");
        return 0;
    }

    if (strncmp(raw_input, "SEC_BOOT_ENABLE", CMD_MAX_LEN) == 0) {
        sec_boot_set_enabled(true);
        printk("+OK SECURE_BOOT=ENABLED RDP=1\n");
        return 0;
    }

    if (strncmp(raw_input, "SEC_BOOT_DISABLE", CMD_MAX_LEN) == 0) {
        sec_boot_set_enabled(false);
        printk("+OK SECURE_BOOT=DISABLED RDP=0\n");
        return 0;
    }

    if (strncmp(raw_input, "SEC_COMM_ENABLE", CMD_MAX_LEN) == 0) {
        secure_comm_set_enabled(true);
        printk("+OK SECURE_COMM=ENABLED\n");
        return 0;
    }

    if (strncmp(raw_input, "SEC_COMM_DISABLE", CMD_MAX_LEN) == 0) {
        secure_comm_set_enabled(false);
        printk("+OK SECURE_COMM=DISABLED\n");
        return 0;
    }

    if (strncmp(raw_input, "DUMP_AUDIT", CMD_MAX_LEN) == 0) {
        printk("+OK AUDIT_LOG_BEGIN\n");
        audit_log_dump_recent();
        printk("+OK AUDIT_LOG_END\n");
        return 0;
    }

    if (strncmp(raw_input, "REBOOT_SAFE", CMD_MAX_LEN) == 0) {
        printk("+OK REBOOTING_SYSTEM\n");
        k_sleep(K_MSEC(200));
        sys_reboot(SYS_REBOOT_WARM);
        return 0;
    }

    printk("-ERR UNKNOWN_CMD '%s' (Type HELP)\n", raw_input);
    audit_log_record(AUDIT_EVT_CMD_REJECTED, 0xE3);
    return -3;
}
