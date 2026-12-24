#include "secure_comm.h"
#include "audit_log.h"
#include <string.h>
#include <mbedtls/chachapoly.h>
#include <zephyr/sys/printk.h>

static const uint8_t session_key[32] = {
    0x45, 0x55, 0x5F, 0x43, 0x52, 0x41, 0x5F, 0x32,
    0x30, 0x32, 0x36, 0x5F, 0x53, 0x54, 0x4D, 0x33,
    0x32, 0x5F, 0x41, 0x45, 0x41, 0x44, 0x5F, 0x4B,
    0x45, 0x59, 0x5F, 0x30, 0x30, 0x30, 0x31, 0x21
};

static bool sec_comm_enabled = true;
static uint64_t tx_replay_counter = 1;

int secure_comm_init(void)
{
    sec_comm_enabled = true;
    tx_replay_counter = 1;
    printk("[COMM] ChaCha20-Poly1305 AEAD secure transport active.\n");
    return 0;
}

void secure_comm_set_enabled(bool enable)
{
    sec_comm_enabled = enable;
    printk("[COMM] Secure communications toggled -> %s\n", enable ? "ENABLED" : "DISABLED (PLAINTEXT)");
    audit_log_record(AUDIT_EVT_POLICY_CHANGED, enable ? 0xC1 : 0xC0);
}

bool secure_comm_is_enabled(void)
{
    return sec_comm_enabled;
}

int secure_comm_protect_payload(const uint8_t *in_data, size_t len, secure_frame_t *out_frame)
{
    if (!in_data || !out_frame || len == 0 || len > sizeof(out_frame->ciphertext)) {
        return -1;
    }

    memset(out_frame, 0, sizeof(secure_frame_t));
    out_frame->payload_len = len;

    if (!sec_comm_enabled) {
        memcpy(out_frame->ciphertext, in_data, len);
        out_frame->encrypted = false;
        return 0;
    }

    memcpy(out_frame->nonce + 4, &tx_replay_counter, sizeof(uint64_t));
    tx_replay_counter++;

    mbedtls_chachapoly_context ctx;
    mbedtls_chachapoly_init(&ctx);

    int ret = mbedtls_chachapoly_setkey(&ctx, session_key);
    if (ret == 0) {
        ret = mbedtls_chachapoly_encrypt_and_tag(
            &ctx, len, out_frame->nonce, NULL, 0,
            in_data, out_frame->ciphertext, out_frame->auth_tag
        );
    }

    mbedtls_chachapoly_free(&ctx);
    out_frame->encrypted = (ret == 0);
    return ret;
}
