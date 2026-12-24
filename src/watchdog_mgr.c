#include "watchdog_mgr.h"
#include <zephyr/kernel.h>
#include <zephyr/device.h>
#include <zephyr/drivers/watchdog.h>
#include <zephyr/sys/printk.h>

static const struct device *wdt_dev;
static int wdt_channel_id = -1;

int watchdog_mgr_init(void)
{
    wdt_dev = DEVICE_DT_GET_OR_NULL(DT_ALIAS(watchdog0));
    if (!wdt_dev || !device_is_ready(wdt_dev)) {
        printk("[WDT] Hardware watchdog not in DT; using RTOS heartbeat monitor.\n");
        return 0;
    }

    struct wdt_timeout_cfg wdt_config = {
        .flags = WDT_FLAG_RESET_SOC,
        .window.min = 0U,
        .window.max = 10000U,
        .callback = NULL,
    };

    wdt_channel_id = wdt_install_timeout(wdt_dev, &wdt_config);
    if (wdt_channel_id < 0) {
        return wdt_channel_id;
    }

    int err = wdt_setup(wdt_dev, WDT_OPT_PAUSE_HALTED_BY_DBG);
    if (err == 0) {
        printk("[WDT] STM32 Independent Watchdog armed (10s timeout).\n");
    }
    return err;
}

void watchdog_mgr_feed(void)
{
    if (wdt_dev && wdt_channel_id >= 0) {
        wdt_feed(wdt_dev, wdt_channel_id);
    }
}
