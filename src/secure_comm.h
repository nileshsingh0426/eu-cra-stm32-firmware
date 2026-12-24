#ifndef SECURE_COMM_H
#define SECURE_COMM_H

#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>

#define SEC_COMM_TAG_LEN 16
#define SEC_COMM_NONCE_LEN 12

typedef struct {
    uint8_t nonce[SEC_COMM_NONCE_LEN];
    uint8_t ciphertext[64];
    size_t payload_len;
    uint8_t auth_tag[SEC_COMM_TAG_LEN];
    bool encrypted;
} secure_frame_t;

int secure_comm_init(void);
void secure_comm_set_enabled(bool enable);
bool secure_comm_is_enabled(void);
int secure_comm_protect_payload(const uint8_t *in_data, size_t len, secure_frame_t *out_frame);

#endif /* SECURE_COMM_H */
