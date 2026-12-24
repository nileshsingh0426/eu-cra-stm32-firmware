#include "secure_comm.h"
#include "audit_log.h"
#include <string.h>
#include <psa/crypto.h>
#include <zephyr/sys/printk.h>

static const uint8_t session_key[32] = {
    0x45, 0x55, 0x5F, 0x43, 0x52, 0x41, 0x5F, 0x32,
    0x30, 0x32, 0x36, 0x5F, 0x53, 0x54, 0x4D, 0x33,
    0x32, 0x5F, 0x41, 0x45, 0x41, 0x44, 0x5F, 0x4B,
    0x45, 0x59, 0x5F, 0x30, 0x30, 0x30, 0x31, 0x21
};

static bool sec_comm_enabled = true;
static uint64_t tx_replay_counter = 1;
static psa_key_id_t aead_key_id = 0;

int secure_comm_init(void)
{
    psa_crypto_init();
    sec_comm_enabled = true;
    tx_replay_counter = 1;

    psa_key_attributes_t attr = PSA_KEY_ATTRIBUTES_INIT;
    psa_set_key_usage_flags(&attr, PSA_KEY_USAGE_ENCRYPT);
    psa_set_key_algorithm(&attr, PSA_ALG_CHACHA20_POLY1305);
    psa_set_key_type(&attr, PSA_KEY_TYPE_CHACHA20);
    psa_set_key_bits(&attr, 256);

    psa_status_t status = psa_import_key(&attr, session_key, sizeof(session_key), &aead_key_id);
    if (status == PSA_SUCCESS) {
        printk("[COMM] PSA Crypto ChaCha20-Poly1305 AEAD transport active.\n");
    }
    return (status == PSA_SUCCESS) ? 0 : -1;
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

    uint8_t combined_out[sizeof(out_frame->ciphertext) + SEC_COMM_TAG_LEN];
    size_t combined_len = 0;

    psa_status_t status = psa_aead_encrypt(
        aead_key_id,
        PSA_ALG_CHACHA20_POLY1305,
        out_frame->nonce, SEC_COMM_NONCE_LEN,
        NULL, 0,
        in_data, len,
        combined_out, sizeof(combined_out),
        &combined_len
    );

    if (status == PSA_SUCCESS && combined_len == len + SEC_COMM_TAG_LEN) {
        memcpy(out_frame->ciphertext, combined_out, len);
        memcpy(out_frame->auth_tag, combined_out + len, SEC_COMM_TAG_LEN);
        out_frame->encrypted = true;
        return 0;
    }

    out_frame->encrypted = false;
    return -2;
}
