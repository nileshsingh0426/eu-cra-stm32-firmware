#include "audit_log.h"
#include <zephyr/kernel.h>
#include <zephyr/sys/printk.h>

#define AUDIT_RING_SIZE 16

typedef struct {
    int64_t uptime_ms;
    audit_event_type_t event;
    uint32_t detail_code;
} audit_entry_t;

static audit_entry_t ring_buf[AUDIT_RING_SIZE];
static uint32_t total_events = 0;
static struct k_mutex audit_lock;
static bool lock_initialized = false;

void audit_log_record(audit_event_type_t event, uint32_t detail_code)
{
    if (!lock_initialized) {
        k_mutex_init(&audit_lock);
        lock_initialized = true;
    }

    k_mutex_lock(&audit_lock, K_FOREVER);
    uint32_t idx = total_events % AUDIT_RING_SIZE;
    ring_buf[idx].uptime_ms = k_uptime_get();
    ring_buf[idx].event = event;
    ring_buf[idx].detail_code = detail_code;
    total_events++;
    k_mutex_unlock(&audit_lock);
}

uint32_t audit_log_get_count(void)
{
    return total_events;
}

void audit_log_dump_recent(void)
{
    if (!lock_initialized) {
        return;
    }

    k_mutex_lock(&audit_lock, K_FOREVER);
    uint32_t count = (total_events < AUDIT_RING_SIZE) ? total_events : AUDIT_RING_SIZE;
    printk("[AUDIT] Showing %u recent events (total=%u):\n", count, total_events);
    for (uint32_t i = 0; i < count; i++) {
        printk("  - t=%lld ms | type=%d | code=0x%x\n",
               ring_buf[i].uptime_ms, ring_buf[i].event, ring_buf[i].detail_code);
    }
    k_mutex_unlock(&audit_lock);
}
