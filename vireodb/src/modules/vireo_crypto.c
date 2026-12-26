#include "vireo_crypto.h"
#include "vireo_crc.h"

#include <stdlib.h>
#include <string.h>

void vireo_guard_zeroize(void *ptr, size_t len) {
    if (!ptr || len == 0) return;
    volatile uint8_t *p = (volatile uint8_t *)ptr;
    while (len--) {
        *p++ = 0;
    }
}

int vireo_crypto_ct_equal(const uint8_t *a, const uint8_t *b, size_t len) {
    uint8_t diff = 0;
    for (size_t i = 0; i < len; i++) {
        diff |= (uint8_t)(a[i] ^ b[i]);
    }
    return diff;
}

void vireo_crypto_make_nonce(uint64_t part_id, uint64_t offset_or_seq, uint8_t nonce[12]) {
    vireo_put_u32(nonce + 0, (uint32_t)(part_id & 0xFFFFFFFFu));
    vireo_put_u64(nonce + 4, offset_or_seq);
}

static inline uint32_t rotl32(uint32_t x, uint32_t n) {
    return (x << n) | (x >> (32u - n));
}

#define QUARTERROUND(a, b, c, d) \
    do { \
        a += b; d ^= a; d = rotl32(d, 16); \
        c += d; b ^= c; b = rotl32(b, 12); \
        a += b; d ^= a; d = rotl32(d, 8);  \
        c += d; b ^= c; b = rotl32(b, 7);  \
    } while (0)

static void chacha20_block(const uint32_t in[16], uint8_t out[64]) {
    uint32_t x[16];
    for (int i = 0; i < 16; i++) x[i] = in[i];

    for (int i = 0; i < 10; i++) {
        /* Column rounds */
        QUARTERROUND(x[0], x[4], x[8],  x[12]);
        QUARTERROUND(x[1], x[5], x[9],  x[13]);
        QUARTERROUND(x[2], x[6], x[10], x[14]);
        QUARTERROUND(x[3], x[7], x[11], x[15]);
        /* Diagonal rounds */
        QUARTERROUND(x[0], x[5], x[10], x[15]);
        QUARTERROUND(x[1], x[6], x[11], x[12]);
        QUARTERROUND(x[2], x[7], x[8],  x[13]);
        QUARTERROUND(x[3], x[4], x[9],  x[14]);
    }

    for (int i = 0; i < 16; i++) {
        vireo_put_u32(out + (size_t)i * 4u, x[i] + in[i]);
    }
}

void vireo_chacha20_xor(const uint8_t key[32],
                        const uint8_t nonce[12],
                        uint32_t counter,
                        const uint8_t *in,
                        uint8_t *out,
                        size_t len) {
    uint32_t state[16];
    /* "expand 32-byte k" */
    state[0] = 0x61707865u;
    state[1] = 0x3320646eu;
    state[2] = 0x79622d32u;
    state[3] = 0x6b206574u;
    for (int i = 0; i < 8; i++) {
        state[4 + i] = vireo_get_u32(key + (size_t)i * 4u);
    }
    state[12] = counter;
    state[13] = vireo_get_u32(nonce + 0);
    state[14] = vireo_get_u32(nonce + 4);
    state[15] = vireo_get_u32(nonce + 8);

    uint8_t block[64];
    size_t pos = 0;
    while (pos < len) {
        chacha20_block(state, block);
        state[12]++;
        size_t chunk = len - pos;
        if (chunk > 64u) chunk = 64u;
        for (size_t i = 0; i < chunk; i++) {
            out[pos + i] = (uint8_t)(in[pos + i] ^ block[i]);
        }
        pos += chunk;
    }
    vireo_guard_zeroize(block, sizeof(block));
    vireo_guard_zeroize(state, sizeof(state));
}

void vireo_hmac_sha256_init(vireo_hmac_sha256_ctx_t *ctx, const uint8_t *key, size_t key_len) {
    uint8_t kpad[64];
    uint8_t ipad[64];
    memset(kpad, 0, sizeof(kpad));
    if (key && key_len > 64u) {
        vireo_sha256(key, key_len, kpad);
    } else if (key && key_len > 0) {
        memcpy(kpad, key, key_len);
    }
    for (size_t i = 0; i < 64u; i++) {
        ipad[i] = (uint8_t)(kpad[i] ^ 0x36u);
        ctx->opad[i] = (uint8_t)(kpad[i] ^ 0x5cu);
    }
    vireo_sha256_init(&ctx->inner);
    vireo_sha256_update(&ctx->inner, ipad, 64u);
    vireo_guard_zeroize(kpad, sizeof(kpad));
    vireo_guard_zeroize(ipad, sizeof(ipad));
}

void vireo_hmac_sha256_update(vireo_hmac_sha256_ctx_t *ctx, const uint8_t *data, size_t len) {
    if (data && len > 0) {
        vireo_sha256_update(&ctx->inner, data, len);
    }
}

void vireo_hmac_sha256_final(vireo_hmac_sha256_ctx_t *ctx, uint8_t out[32]) {
    uint8_t inner_digest[32];
    vireo_sha256_final(&ctx->inner, inner_digest);

    vireo_sha256_ctx_t outer;
    vireo_sha256_init(&outer);
    vireo_sha256_update(&outer, ctx->opad, 64u);
    vireo_sha256_update(&outer, inner_digest, 32u);
    vireo_sha256_final(&outer, out);

    vireo_guard_zeroize(inner_digest, sizeof(inner_digest));
    vireo_guard_zeroize(ctx, sizeof(*ctx));
}

void vireo_hmac_sha256(const uint8_t *key,
                       size_t key_len,
                       const uint8_t *data,
                       size_t data_len,
                       uint8_t out[32]) {
    vireo_hmac_sha256_ctx_t ctx;
    vireo_hmac_sha256_init(&ctx, key, key_len);
    vireo_hmac_sha256_update(&ctx, data, data_len);
    vireo_hmac_sha256_final(&ctx, out);
}

/* Derive independent encryption and MAC subkeys from master key via domain separation */
static void derive_subkeys(const uint8_t master[32], uint8_t enc_key[32], uint8_t mac_key[32]) {
    static const uint8_t enc_label[] = "VireoGuard-ENC-v1";
    static const uint8_t mac_label[] = "VireoGuard-MAC-v1";
    vireo_hmac_sha256(master, 32, enc_label, sizeof(enc_label) - 1u, enc_key);
    vireo_hmac_sha256(master, 32, mac_label, sizeof(mac_label) - 1u, mac_key);
}

static void compute_envelope_tag(const uint8_t mac_key[32],
                                 const uint8_t *aad,
                                 size_t aad_len,
                                 const uint8_t *header_and_ct,
                                 size_t len,
                                 uint8_t tag[32]) {
    uint8_t kpad[64], ipad[64], opad[64];
    memset(kpad, 0, sizeof(kpad));
    memcpy(kpad, mac_key, 32);
    for (size_t i = 0; i < 64; i++) {
        ipad[i] = (uint8_t)(kpad[i] ^ 0x36u);
        opad[i] = (uint8_t)(kpad[i] ^ 0x5cu);
    }

    uint8_t inner[32];
    uint8_t aad_len_le[8];
    vireo_put_u64(aad_len_le, (uint64_t)aad_len);

    vireo_sha256_ctx_t ctx;
    vireo_sha256_init(&ctx);
    vireo_sha256_update(&ctx, ipad, 64);
    vireo_sha256_update(&ctx, aad_len_le, 8);
    if (aad && aad_len > 0) vireo_sha256_update(&ctx, aad, aad_len);
    vireo_sha256_update(&ctx, header_and_ct, len);
    vireo_sha256_final(&ctx, inner);

    vireo_sha256_init(&ctx);
    vireo_sha256_update(&ctx, opad, 64);
    vireo_sha256_update(&ctx, inner, 32);
    vireo_sha256_final(&ctx, tag);

    vireo_guard_zeroize(&ctx, sizeof(ctx));
    vireo_guard_zeroize(kpad, sizeof(kpad));
    vireo_guard_zeroize(ipad, sizeof(ipad));
    vireo_guard_zeroize(opad, sizeof(opad));
    vireo_guard_zeroize(inner, sizeof(inner));
}

int vireo_guard_hmac_sha256(const uint8_t *key,
                            size_t key_len,
                            const uint8_t *data,
                            size_t data_len,
                            uint8_t out[32]) {
    if (!key || key_len == 0 || !out || (data_len > 0 && !data)) return VIREO_ERR_INVALID_ARG;
    vireo_hmac_sha256(key, key_len, data, data_len, out);
    return VIREO_OK;
}

int vireo_guard_encrypt(const vireo_key_t *key,
                        const uint8_t nonce[12],
                        const uint8_t *aad,
                        size_t aad_len,
                        const uint8_t *plain,
                        size_t len,
                        uint8_t **out_buf,
                        size_t *out_len) {
    if (!key || !nonce || !out_buf || !out_len || (len > 0 && !plain)) {
        return VIREO_ERR_INVALID_ARG;
    }
    *out_buf = NULL;
    *out_len = 0;
    if (len > SIZE_MAX - VIREO_CRYPTO_OVERHEAD ||
        (uint64_t)len > (uint64_t)UINT32_MAX * 64u) {
        return VIREO_ERR_TOO_LARGE;
    }

    size_t total = VIREO_CRYPTO_OVERHEAD + len;
    uint8_t *buf = (uint8_t *)malloc(total);
    if (!buf) return VIREO_ERR_NO_MEMORY;

    uint8_t enc_key[32], mac_key[32];
    derive_subkeys(key->bytes, enc_key, mac_key);

    vireo_put_u32(buf + 0, key->key_id);
    memcpy(buf + VIREO_CRYPTO_KEY_ID_LEN, nonce, VIREO_CRYPTO_NONCE_LEN);
    if (len > 0) {
        vireo_chacha20_xor(enc_key, nonce, 1u, plain,
                           buf + VIREO_CRYPTO_KEY_ID_LEN + VIREO_CRYPTO_NONCE_LEN, len);
    }

    size_t body_len = VIREO_CRYPTO_KEY_ID_LEN + VIREO_CRYPTO_NONCE_LEN + len;
    compute_envelope_tag(mac_key, aad, aad_len, buf, body_len, buf + body_len);

    vireo_guard_zeroize(enc_key, sizeof(enc_key));
    vireo_guard_zeroize(mac_key, sizeof(mac_key));

    *out_buf = buf;
    *out_len = total;
    return VIREO_OK;
}

int vireo_guard_decrypt(const vireo_key_t *key,
                        const uint8_t *cipher,
                        size_t cipher_len,
                        const uint8_t *aad,
                        size_t aad_len,
                        uint8_t **out_plain,
                        size_t *out_len) {
    if (!key || !cipher || !out_plain || !out_len) return VIREO_ERR_INVALID_ARG;
    *out_plain = NULL;
    *out_len = 0;

    if (cipher_len < VIREO_CRYPTO_OVERHEAD) return VIREO_ERR_AUTH_FAILED;
    uint32_t env_key_id = vireo_get_u32(cipher + 0);
    if (env_key_id != key->key_id) return VIREO_ERR_AUTH_FAILED;

    size_t body_len = cipher_len - VIREO_CRYPTO_TAG_LEN;
    size_t pt_len = body_len - VIREO_CRYPTO_KEY_ID_LEN - VIREO_CRYPTO_NONCE_LEN;

    uint8_t enc_key[32], mac_key[32], expect_tag[32];
    derive_subkeys(key->bytes, enc_key, mac_key);
    compute_envelope_tag(mac_key, aad, aad_len, cipher, body_len, expect_tag);

    int bad = vireo_crypto_ct_equal(expect_tag, cipher + body_len, VIREO_CRYPTO_TAG_LEN);
    vireo_guard_zeroize(expect_tag, sizeof(expect_tag));
    vireo_guard_zeroize(mac_key, sizeof(mac_key));
    if (bad != 0) {
        vireo_guard_zeroize(enc_key, sizeof(enc_key));
        return VIREO_ERR_AUTH_FAILED;
    }

    uint8_t *pt = (uint8_t *)malloc(pt_len > 0 ? pt_len : 1u);
    if (!pt) {
        vireo_guard_zeroize(enc_key, sizeof(enc_key));
        return VIREO_ERR_NO_MEMORY;
    }
    if (pt_len > 0) {
        const uint8_t *nonce = cipher + VIREO_CRYPTO_KEY_ID_LEN;
        vireo_chacha20_xor(enc_key, nonce, 1u,
                           cipher + VIREO_CRYPTO_KEY_ID_LEN + VIREO_CRYPTO_NONCE_LEN,
                           pt, pt_len);
    }
    vireo_guard_zeroize(enc_key, sizeof(enc_key));
    *out_plain = pt;
    *out_len = pt_len;
    return VIREO_OK;
}
