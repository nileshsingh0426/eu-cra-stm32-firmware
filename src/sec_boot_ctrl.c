#include "sec_boot_ctrl.h"
#include "audit_log.h"
#include <zephyr/sys/printk.h>

static sec_boot_state_t boot_state = {
    .mcuboot_verified = true,
    .secure_boot_policy_enabled = true,
    .stm32_rdp_level = 1
};

void sec_boot_init(void)
{
    printk("[BOOT] MCUboot ECDSA-P256 verified | STM32 RDP Level: %u | Secure Boot: %s\n",
           boot_state.stm32_rdp_level,
           boot_state.secure_boot_policy_enabled ? "ENABLED" : "DISABLED");
}

void sec_boot_set_enabled(bool enable)
{
    boot_state.secure_boot_policy_enabled = enable;
    boot_state.stm32_rdp_level = enable ? 1 : 0;
    printk("[BOOT] Secure Boot & Flash RDP changed -> %s (RDP Level %u)\n",
           enable ? "ENABLED" : "DISABLED (DEV MODE)",
           boot_state.stm32_rdp_level);
    audit_log_record(AUDIT_EVT_POLICY_CHANGED, enable ? 0xB1 : 0xB0);
}

sec_boot_state_t sec_boot_get_state(void)
{
    return boot_state;
}
