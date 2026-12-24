#ifndef AUDIT_LOG_H
#define AUDIT_LOG_H

#include <stdint.h>

typedef enum {
    AUDIT_EVT_BOOT_OK = 1,
    AUDIT_EVT_ACCESS_GRANTED = 2,
    AUDIT_EVT_CMD_REJECTED = 3,
    AUDIT_EVT_POLICY_CHANGED = 4,
    AUDIT_EVT_TAMPER_ALERT = 5
} audit_event_type_t;

void audit_log_record(audit_event_type_t event, uint32_t detail_code);
uint32_t audit_log_get_count(void);
void audit_log_dump_recent(void);

#endif /* AUDIT_LOG_H */
