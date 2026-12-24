#ifndef ACCESS_CTRL_H
#define ACCESS_CTRL_H

#include <stdint.h>
#include <stdbool.h>

typedef struct {
    bool is_unlocked;
    bool tamper_tripped;
    uint8_t failed_attempts;
    int64_t lockout_until_ms;
    int64_t auto_relock_at_ms;
    uint32_t current_challenge;
} access_state_t;

int access_ctrl_init(void);
uint32_t access_ctrl_new_challenge(void);
int access_ctrl_attempt_unlock(const char *provided_pin);
void access_ctrl_tick(void);
void access_ctrl_trigger_tamper(void);
void access_ctrl_reset_tamper(void);
access_state_t access_ctrl_get_state(void);

#endif /* ACCESS_CTRL_H */
