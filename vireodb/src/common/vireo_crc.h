#ifndef VIREO_CRC_H
#define VIREO_CRC_H

#include <stddef.h>
#include <stdint.h>

/* IEEE 802.3 CRC32 (tableless or cached table, thread-safe) */
uint32_t vireo_crc32_update(uint32_t crc, const void *data, size_t len);
uint32_t vireo_crc32(const void *data, size_t len);

/* FNV-1a 64-bit hash (for fast field indexing) */
uint64_t vireo_fnv1a_64(const void *data, size_t len);

/* Compact SHA-256 (for optional audit hash chain & integrity verification) */
typedef struct vireo_sha256_ctx {
    uint32_t state[8];
    uint64_t bitlen;
    uint8_t  buf[64];
    size_t   buflen;
} vireo_sha256_ctx_t;

void vireo_sha256_init(vireo_sha256_ctx_t *ctx);
void vireo_sha256_update(vireo_sha256_ctx_t *ctx, const void *data, size_t len);
void vireo_sha256_final(vireo_sha256_ctx_t *ctx, uint8_t out[32]);
void vireo_sha256(const void *data, size_t len, uint8_t out[32]);

/* Little-endian serialization helpers */
static inline void vireo_put_u16(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)(v & 0xFFu);
    p[1] = (uint8_t)((v >> 8) & 0xFFu);
}
static inline void vireo_put_u32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xFFu);
    p[1] = (uint8_t)((v >> 8) & 0xFFu);
    p[2] = (uint8_t)((v >> 16) & 0xFFu);
    p[3] = (uint8_t)((v >> 24) & 0xFFu);
}
static inline void vireo_put_u64(uint8_t *p, uint64_t v) {
    for (int i = 0; i < 8; i++) p[i] = (uint8_t)((v >> (8 * i)) & 0xFFu);
}
static inline uint16_t vireo_get_u16(const uint8_t *p) {
    return (uint16_t)p[0] | ((uint16_t)p[1] << 8);
}
static inline uint32_t vireo_get_u32(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}
static inline uint64_t vireo_get_u64(const uint8_t *p) {
    uint64_t v = 0;
    for (int i = 0; i < 8; i++) v |= ((uint64_t)p[i] << (8 * i));
    return v;
}

#endif /* VIREO_CRC_H */
