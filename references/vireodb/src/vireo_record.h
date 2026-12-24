#ifndef VIREO_RECORD_H
#define VIREO_RECORD_H

#include "vireodb.h"
#include <stddef.h>
#include <stdint.h>

#define VIREO_REC_MAGIC        0x43455256u /* "VREC" LE */
#define VIREO_REC_VERSION      1u
#define VIREO_REC_HEADER_SIZE  32u
#define VIREO_REC_TRAILER_SIZE 4u

#define VIREO_REC_FLAG_HASH_CHAIN  (1u << 0)
#define VIREO_REC_FLAG_IDEMPOTENCY (1u << 1)
#define VIREO_REC_FLAG_UNKNOWN_TLV (1u << 2)

/*
 * Encode a vireo_record_t into a contiguous wire buffer.
 * On success, allocates *out_buf via malloc (caller frees) and sets *out_len.
 * If with_hash != 0, chains prev_hash[32] and computes record_hash[32] (SHA-256).
 */
int vireo_record_encode(const vireo_record_t *rec,
                        uint64_t seq,
                        int64_t ts_ms,
                        uint32_t max_record_bytes,
                        int with_hash,
                        const uint8_t prev_hash[32],
                        uint8_t out_hash[32],
                        uint8_t **out_buf,
                        size_t *out_len);

/*
 * Decode a single record starting at buf[0..buf_len].
 * Sets *consumed to total encoded bytes on success.
 * Populates *out_rec with pointers referencing an internal heap arena stored in out_rec->_arena.
 * Caller must call vireo_record_free_decoded(out_rec).
 */
int vireo_record_decode(const uint8_t *buf,
                        size_t buf_len,
                        vireo_record_t *out_rec,
                        size_t *consumed);

/* Release the arena allocated by vireo_record_decode(). */
void vireo_record_free_decoded(vireo_record_t *rec);

/* Compute the expected SHA-256 hash for a decoded record (returns VIREO_ERR_CHECKSUM on mismatch). */
int vireo_record_verify_hash(const uint8_t *encoded, size_t encoded_len, const uint8_t expected_prev[32]);

/* Peek header metadata (seq, ts_ms, total_len, level, event_type) without full decoding. */
int vireo_record_peek(const uint8_t *buf,
                      size_t buf_len,
                      uint64_t *out_seq,
                      int64_t *out_ts_ms,
                      uint8_t *out_level,
                      uint32_t *out_event_type,
                      size_t *out_total_len);

#endif /* VIREO_RECORD_H */
