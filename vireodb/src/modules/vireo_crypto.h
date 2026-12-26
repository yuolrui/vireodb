#ifndef VIREO_CRYPTO_H
#define VIREO_CRYPTO_H

#include "vireodb.h"
#include "vireo_crc.h"
#include <stddef.h>
#include <stdint.h>

/* Authenticated encryption envelope layout:
 *   key_id(4B) | nonce(12B) | ciphertext(len B) | hmac_sha256_tag(32B)
 */
#define VIREO_CRYPTO_KEY_ID_LEN 4u
#define VIREO_CRYPTO_NONCE_LEN  12u
#define VIREO_CRYPTO_TAG_LEN    32u
#define VIREO_CRYPTO_OVERHEAD   (VIREO_CRYPTO_KEY_ID_LEN + VIREO_CRYPTO_NONCE_LEN + VIREO_CRYPTO_TAG_LEN)

/* Constant-time memory comparison (returns 0 if equal, non-zero otherwise). */
int vireo_crypto_ct_equal(const uint8_t *a, const uint8_t *b, size_t len);

/* Build unique 12-byte nonce from partition_id + block_offset/seq. */
void vireo_crypto_make_nonce(uint64_t part_id, uint64_t offset_or_seq, uint8_t nonce[12]);

/* Pure C11 RFC 8439 ChaCha20 stream cipher (XOR in-place or out != in). */
void vireo_chacha20_xor(const uint8_t key[32],
                        const uint8_t nonce[12],
                        uint32_t counter,
                        const uint8_t *in,
                        uint8_t *out,
                        size_t len);

/* Pure C11 RFC 2104 HMAC-SHA256 (one-shot and streaming). */
typedef struct vireo_hmac_sha256_ctx {
    vireo_sha256_ctx_t inner;
    uint8_t            opad[64];
} vireo_hmac_sha256_ctx_t;

void vireo_hmac_sha256_init(vireo_hmac_sha256_ctx_t *ctx, const uint8_t *key, size_t key_len);
void vireo_hmac_sha256_update(vireo_hmac_sha256_ctx_t *ctx, const uint8_t *data, size_t len);
void vireo_hmac_sha256_final(vireo_hmac_sha256_ctx_t *ctx, uint8_t out[32]);

void vireo_hmac_sha256(const uint8_t *key,
                       size_t key_len,
                       const uint8_t *data,
                       size_t data_len,
                       uint8_t out[32]);

#endif /* VIREO_CRYPTO_H */
