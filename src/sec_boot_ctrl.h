#ifndef SEC_BOOT_CTRL_H
#define SEC_BOOT_CTRL_H

#include <stdint.h>
#include <stdbool.h>

typedef struct {
    bool mcuboot_verified;
    bool secure_boot_policy_enabled;
    uint8_t stm32_rdp_level;
} sec_boot_state_t;

void sec_boot_init(void);
void sec_boot_set_enabled(bool enable);
sec_boot_state_t sec_boot_get_state(void);

#endif /* SEC_BOOT_CTRL_H */
