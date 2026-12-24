#include "access_ctrl.h"
#include "audit_log.h"
#include <string.h>
#include <zephyr/kernel.h>
#include <zephyr/device.h>
#include <zephyr/drivers/gpio.h>
#include <zephyr/random/random.h>
#include <zephyr/sys/printk.h>
#include <psa/crypto.h>

#define LED0_NODE DT_ALIAS(led0)
#define SW0_NODE  DT_ALIAS(sw0)

#define MAX_FAILED_ATTEMPTS 3
#define LOCKOUT_DURATION_MS 30000
#define AUTO_RELOCK_MS      5000

#if DT_NODE_HAS_STATUS_OKAY(LED0_NODE)
static const struct gpio_dt_spec lock_actuator_led = GPIO_DT_SPEC_GET(LED0_NODE, gpios);
#endif

#if DT_NODE_HAS_STATUS_OKAY(SW0_NODE)
static const struct gpio_dt_spec tamper_btn = GPIO_DT_SPEC_GET(SW0_NODE, gpios);
static struct gpio_callback tamper_cb_data;
#endif

static uint8_t device_vault_key[32] = {
    0x91, 0xA4, 0x3C, 0x7F, 0x10, 0xE2, 0x55, 0x8B,
    0x4D, 0x62, 0xC9, 0x03, 0xF1, 0x7A, 0x28, 0xD4,
    0x6E, 0x19, 0xB0, 0x85, 0x3F, 0xC2, 0x47, 0x9A,
    0x0D, 0x58, 0xE6, 0x71, 0x2B, 0xA9, 0x14, 0xF0
};

static psa_key_id_t vault_key_id = 0;
static const char *operator_master_pin = "CRA2026";

static access_state_t state = {
    .is_unlocked = false,
    .tamper_tripped = false,
    .failed_attempts = 0,
    .lockout_until_ms = 0,
    .auto_relock_at_ms = 0,
    .current_challenge = 0
};

static void secure_zeroize(void *buf, size_t len)
{
    volatile uint8_t *p = (volatile uint8_t *)buf;
    while (len--) {
        *p++ = 0;
    }
}

static void set_lock_hardware(bool unlock)
{
    state.is_unlocked = unlock;
#if DT_NODE_HAS_STATUS_OKAY(LED0_NODE)
    if (gpio_is_ready_dt(&lock_actuator_led)) {
        gpio_pin_set_dt(&lock_actuator_led, unlock ? 1 : 0);
    }
#endif
}

#if DT_NODE_HAS_STATUS_OKAY(SW0_NODE)
static void tamper_switch_isr(const struct device *dev, struct gpio_callback *cb, uint32_t pins)
{
    ARG_UNUSED(dev);
    ARG_UNUSED(cb);
    ARG_UNUSED(pins);
    access_ctrl_trigger_tamper();
}
#endif

int access_ctrl_init(void)
{
    psa_crypto_init();

    psa_key_attributes_t attr = PSA_KEY_ATTRIBUTES_INIT;
    psa_set_key_usage_flags(&attr, PSA_KEY_USAGE_SIGN_MESSAGE);
    psa_set_key_algorithm(&attr, PSA_ALG_HMAC(PSA_ALG_SHA_256));
    psa_set_key_type(&attr, PSA_KEY_TYPE_HMAC);
    psa_set_key_bits(&attr, 256);
    psa_import_key(&attr, device_vault_key, sizeof(device_vault_key), &vault_key_id);

#if DT_NODE_HAS_STATUS_OKAY(LED0_NODE)
    if (gpio_is_ready_dt(&lock_actuator_led)) {
        gpio_pin_configure_dt(&lock_actuator_led, GPIO_OUTPUT_INACTIVE);
    }
#endif

#if DT_NODE_HAS_STATUS_OKAY(SW0_NODE)
    if (gpio_is_ready_dt(&tamper_btn)) {
        gpio_pin_configure_dt(&tamper_btn, GPIO_INPUT);
        gpio_pin_interrupt_configure_dt(&tamper_btn, GPIO_INT_EDGE_TO_ACTIVE);
        gpio_init_callback(&tamper_cb_data, tamper_switch_isr, BIT(tamper_btn.pin));
        gpio_add_callback(tamper_btn.port, &tamper_cb_data);
    }
#endif

    set_lock_hardware(false);
    access_ctrl_new_challenge();
    printk("[ACCESS] Smart Lock (LD2) & Tamper Switch (B1) armed (State: LOCKED).\n");
    return 0;
}

uint32_t access_ctrl_new_challenge(void)
{
    state.current_challenge = sys_rand32_get();
    return state.current_challenge;
}

static bool constant_time_str_eq(const char *a, const char *b)
{
    size_t len_a = strlen(a);
    size_t len_b = strlen(b);
    if (len_a != len_b) {
        return false;
    }
    uint8_t diff = 0;
    for (size_t i = 0; i < len_a; i++) {
        diff |= (uint8_t)(a[i] ^ b[i]);
    }
    return diff == 0;
}

int access_ctrl_attempt_unlock(const char *provided_pin)
{
    int64_t now = k_uptime_get();

    if (state.tamper_tripped) {
        printk("[ACCESS] DENIED: Physical tamper active & vault keys zeroized!\n");
        audit_log_record(AUDIT_EVT_TAMPER_ALERT, 0xF1);
        return -1;
    }

    if (now < state.lockout_until_ms) {
        printk("[ACCESS] DENIED: Brute-force lockout active (%lld ms left).\n",
               state.lockout_until_ms - now);
        audit_log_record(AUDIT_EVT_CMD_REJECTED, 0xF2);
        return -2;
    }

    if (provided_pin != NULL && constant_time_str_eq(provided_pin, operator_master_pin)) {
        uint8_t hmac_out[32] = {0};
        size_t hmac_len = 0;
        psa_mac_compute(
            vault_key_id,
            PSA_ALG_HMAC(PSA_ALG_SHA_256),
            (const uint8_t *)&state.current_challenge,
            sizeof(uint32_t),
            hmac_out,
            sizeof(hmac_out),
            &hmac_len
        );

        state.failed_attempts = 0;
        set_lock_hardware(true);
        state.auto_relock_at_ms = now + AUTO_RELOCK_MS;
        access_ctrl_new_challenge();

        printk("[ACCESS] GRANTED: LD2 ON (5s) | PSA-HMAC[0..3]=%02x%02x%02x%02x\n",
               hmac_out[0], hmac_out[1], hmac_out[2], hmac_out[3]);
        audit_log_record(AUDIT_EVT_ACCESS_GRANTED, 0xA1);
        return 0;
    }

    state.failed_attempts++;
    printk("[ACCESS] INVALID PIN (%u/%u failed attempts).\n",
           state.failed_attempts, MAX_FAILED_ATTEMPTS);
    audit_log_record(AUDIT_EVT_CMD_REJECTED, 0xF3);

    if (state.failed_attempts >= MAX_FAILED_ATTEMPTS) {
        state.lockout_until_ms = now + LOCKOUT_DURATION_MS;
        state.failed_attempts = 0;
        printk("[ALERT] Brute-force lockout triggered for 30 seconds!\n");
        audit_log_record(AUDIT_EVT_CMD_REJECTED, 0xF4);
    }
    return -3;
}

void access_ctrl_tick(void)
{
    int64_t now = k_uptime_get();
    if (state.is_unlocked && now >= state.auto_relock_at_ms) {
        set_lock_hardware(false);
        printk("[ACCESS] Auto-relock timer expired -> LD2 OFF (LOCKED).\n");
    }
}

void access_ctrl_trigger_tamper(void)
{
    if (!state.tamper_tripped) {
        state.tamper_tripped = true;
        set_lock_hardware(false);
        psa_destroy_key(vault_key_id);
        vault_key_id = 0;
        secure_zeroize(device_vault_key, sizeof(device_vault_key));
        printk("[TAMPER] B1 INTRUSION DETECTED! Locked & PSA vault keys destroyed!\n");
        audit_log_record(AUDIT_EVT_TAMPER_ALERT, 0xFF);
    }
}

void access_ctrl_reset_tamper(void)
{
    state.tamper_tripped = false;
    state.failed_attempts = 0;
    state.lockout_until_ms = 0;
    access_ctrl_new_challenge();
    printk("[ACCESS] Tamper cleared by operator.\n");
    audit_log_record(AUDIT_EVT_POLICY_CHANGED, 0xA2);
}

access_state_t access_ctrl_get_state(void)
{
    return state;
}
