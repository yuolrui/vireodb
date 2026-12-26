#include "vireo_record.h"
#include "vireo_crc.h"

#include <stdlib.h>
#include <string.h>

/* String slots encoded in fixed order */
#define STR_FIELD_COUNT 11

static size_t safe_strlen(const char *s) {
    return s ? strlen(s) : 0;
}

typedef struct enc_buf {
    uint8_t *data;
    size_t len;
    size_t cap;
} enc_buf_t;

static int eb_reserve(enc_buf_t *b, size_t extra, uint32_t max_bytes) {
    if (extra > SIZE_MAX - b->len) return VIREO_ERR_TOO_LARGE;
    size_t need = b->len + extra;
    if (max_bytes > 0 && need > max_bytes) return VIREO_ERR_TOO_LARGE;
    if (need <= b->cap) return VIREO_OK;
    size_t ncap = b->cap == 0 ? 512u : b->cap;
    while (ncap < need) {
        if (ncap > SIZE_MAX / 2u) { ncap = need; break; }
        ncap *= 2u;
    }
    if (max_bytes > 0 && ncap > max_bytes) ncap = max_bytes;
    uint8_t *np = (uint8_t *)realloc(b->data, ncap);
    if (!np) return VIREO_ERR_NO_MEMORY;
    b->data = np;
    b->cap = ncap;
    return VIREO_OK;
}

static int eb_append(enc_buf_t *b, const void *src, size_t n, uint32_t max_bytes) {
    int err = eb_reserve(b, n, max_bytes);
    if (err != VIREO_OK) return err;
    if (n > 0) memcpy(b->data + b->len, src, n);
    b->len += n;
    return VIREO_OK;
}

static int eb_put_lpstr(enc_buf_t *b, const char *s, size_t slen, uint32_t max_bytes) {
    if (slen > UINT32_MAX) return VIREO_ERR_TOO_LARGE;
    uint8_t lenbuf[4];
    vireo_put_u32(lenbuf, (uint32_t)slen);
    int err = eb_append(b, lenbuf, 4, max_bytes);
    if (err != VIREO_OK) return err;
    if (slen > 0) err = eb_append(b, s, slen, max_bytes);
    return err;
}

int vireo_record_encode(const vireo_record_t *rec,
                        uint64_t seq,
                        int64_t ts_ms,
                        uint32_t max_record_bytes,
                        int with_hash,
                        const uint8_t prev_hash[32],
                        uint8_t out_hash[32],
                        uint8_t **out_buf,
                        size_t *out_len) {
    if (!rec || !out_buf || !out_len) return VIREO_ERR_INVALID_ARG;
    *out_buf = NULL;
    *out_len = 0;

    if (rec->extra_count > VIREO_MAX_KV_COUNT) return VIREO_ERR_TOO_LARGE;
    if (rec->extra_count > 0 && !rec->extras) return VIREO_ERR_INVALID_ARG;

    enc_buf_t b;
    memset(&b, 0, sizeof(b));

    uint16_t flags = 0;
    if (with_hash) flags |= VIREO_REC_FLAG_HASH_CHAIN;
    if (rec->idempotency_key != 0) flags |= VIREO_REC_FLAG_IDEMPOTENCY;
    if (rec->unknown_tlv && rec->unknown_tlv_len > 0) flags |= VIREO_REC_FLAG_UNKNOWN_TLV;

    uint8_t hdr[VIREO_REC_HEADER_SIZE];
    memset(hdr, 0, sizeof(hdr));
    vireo_put_u32(hdr + 0, VIREO_REC_MAGIC);
    vireo_put_u16(hdr + 4, (uint16_t)VIREO_REC_VERSION);
    vireo_put_u16(hdr + 6, flags);
    /* payload_len at +8 filled later */
    vireo_put_u64(hdr + 12, seq);
    vireo_put_u64(hdr + 20, (uint64_t)ts_ms);
    /* event_type at +28 (3B? No, keep full 4B -> total 32B: magic(4)+ver(2)+flags(2)+payload_len(4)+seq(8)+ts(8)+event_type(3)+level(1)? Wait: better use 32-bit event_type cleanly!) */
    /* Layout: magic(4) ver(2) flags(2) payload_len(4) seq(8) ts_ms(8) level(1) extra_count(1) reserved(2) = 32B, and event_type(4) at start of payload! */
    hdr[28] = rec->level;
    hdr[29] = (uint8_t)rec->extra_count;
    hdr[30] = 0;
    hdr[31] = 0;

    int err = eb_append(&b, hdr, sizeof(hdr), max_record_bytes);
    if (err != VIREO_OK) goto fail;

    uint8_t etbuf[4];
    vireo_put_u32(etbuf, rec->event_type);
    err = eb_append(&b, etbuf, 4, max_record_bytes);
    if (err != VIREO_OK) goto fail;

    const char *cat = (rec->category && rec->category[0] != '\0') ? rec->category : "audit";
    const char *strs[STR_FIELD_COUNT] = {
        cat,
        rec->device_id,
        rec->src_ip,
        rec->dst_ip,
        rec->action,
        rec->policy,
        rec->result,
        rec->user,
        rec->session_id,
        rec->request_id,
        rec->message
    };
    size_t slens[STR_FIELD_COUNT];
    for (int i = 0; i < STR_FIELD_COUNT; i++) {
        if (i == 10 && rec->message != NULL && rec->message_len > 0) {
            slens[i] = rec->message_len;
        } else {
            slens[i] = safe_strlen(strs[i]);
        }
        err = eb_put_lpstr(&b, strs[i], slens[i], max_record_bytes);
        if (err != VIREO_OK) goto fail;
    }

    /* Extras KV */
    for (uint16_t i = 0; i < rec->extra_count; i++) {
        const vireo_kv_t *kv = &rec->extras[i];
        if (!kv->key) { err = VIREO_ERR_INVALID_ARG; goto fail; }
        uint32_t klen = kv->key_len > 0 ? kv->key_len : (uint32_t)strlen(kv->key);
        uint8_t tbuf[1] = { (uint8_t)kv->type };
        err = eb_append(&b, tbuf, 1, max_record_bytes);
        if (err != VIREO_OK) goto fail;
        err = eb_put_lpstr(&b, kv->key, klen, max_record_bytes);
        if (err != VIREO_OK) goto fail;

        uint8_t vbuf[8];
        switch (kv->type) {
            case VIREO_VAL_INT64:
                vireo_put_u64(vbuf, (uint64_t)kv->i64);
                err = eb_append(&b, vbuf, 8, max_record_bytes);
                break;
            case VIREO_VAL_UINT64:
                vireo_put_u64(vbuf, kv->u64);
                err = eb_append(&b, vbuf, 8, max_record_bytes);
                break;
            case VIREO_VAL_DOUBLE: {
                uint64_t bits = 0;
                memcpy(&bits, &kv->f64, 8);
                vireo_put_u64(vbuf, bits);
                err = eb_append(&b, vbuf, 8, max_record_bytes);
                break;
            }
            case VIREO_VAL_STRING:
            case VIREO_VAL_BYTES: {
                uint32_t dlen = kv->data_len;
                if (dlen > 0 && !kv->data) { err = VIREO_ERR_INVALID_ARG; goto fail; }
                uint8_t dlbuf[4];
                vireo_put_u32(dlbuf, dlen);
                err = eb_append(&b, dlbuf, 4, max_record_bytes);
                if (err == VIREO_OK && dlen > 0) {
                    err = eb_append(&b, kv->data, dlen, max_record_bytes);
                }
                break;
            }
            default:
                err = VIREO_ERR_INVALID_ARG;
                goto fail;
        }
        if (err != VIREO_OK) goto fail;
    }

    if (flags & VIREO_REC_FLAG_IDEMPOTENCY) {
        uint8_t idbuf[8];
        vireo_put_u64(idbuf, rec->idempotency_key);
        err = eb_append(&b, idbuf, 8, max_record_bytes);
        if (err != VIREO_OK) goto fail;
    }

    if (flags & VIREO_REC_FLAG_UNKNOWN_TLV) {
        uint8_t ulen[4];
        vireo_put_u32(ulen, rec->unknown_tlv_len);
        err = eb_append(&b, ulen, 4, max_record_bytes);
        if (err == VIREO_OK) {
            err = eb_append(&b, rec->unknown_tlv, rec->unknown_tlv_len, max_record_bytes);
        }
        if (err != VIREO_OK) goto fail;
    }

    if (with_hash) {
        uint8_t ph[32];
        if (prev_hash) memcpy(ph, prev_hash, 32);
        else memset(ph, 0, 32);
        err = eb_append(&b, ph, 32, max_record_bytes);
        if (err != VIREO_OK) goto fail;

        /* Update payload_len including prev_hash + record_hash(32) before hashing */
        if (b.len - VIREO_REC_HEADER_SIZE > (size_t)UINT32_MAX - 32u) {
            err = VIREO_ERR_TOO_LARGE;
            goto fail;
        }
        uint32_t payload_len = (uint32_t)((b.len - VIREO_REC_HEADER_SIZE) + 32u);
        vireo_put_u32(b.data + 8, payload_len);

        uint8_t rh[32];
        vireo_sha256(b.data, b.len, rh);
        err = eb_append(&b, rh, 32, max_record_bytes);
        if (err != VIREO_OK) goto fail;
        if (out_hash) memcpy(out_hash, rh, 32);
    } else {
        if (b.len - VIREO_REC_HEADER_SIZE > (size_t)UINT32_MAX) {
            err = VIREO_ERR_TOO_LARGE;
            goto fail;
        }
        uint32_t payload_len = (uint32_t)(b.len - VIREO_REC_HEADER_SIZE);
        vireo_put_u32(b.data + 8, payload_len);
    }

    uint32_t crc = vireo_crc32(b.data, b.len);
    uint8_t crcbuf[4];
    vireo_put_u32(crcbuf, crc);
    err = eb_append(&b, crcbuf, 4, max_record_bytes);
    if (err != VIREO_OK) goto fail;

    *out_buf = b.data;
    *out_len = b.len;
    return VIREO_OK;

fail:
    free(b.data);
    return err;
}

int vireo_record_peek(const uint8_t *buf,
                      size_t buf_len,
                      uint64_t *out_seq,
                      int64_t *out_ts_ms,
                      uint8_t *out_level,
                      uint32_t *out_event_type,
                      size_t *out_total_len) {
    if (!buf || buf_len < VIREO_REC_HEADER_SIZE + 4u + VIREO_REC_TRAILER_SIZE) {
        return VIREO_ERR_CORRUPT;
    }
    uint32_t magic = vireo_get_u32(buf + 0);
    if (magic != VIREO_REC_MAGIC) return VIREO_ERR_CORRUPT;
    uint16_t ver = vireo_get_u16(buf + 4);
    if (ver == 0 || ver > VIREO_REC_VERSION) return VIREO_ERR_VERSION_MISMATCH;
    uint32_t payload_len = vireo_get_u32(buf + 8);
    if (payload_len < 4u) return VIREO_ERR_CORRUPT;
    if ((size_t)payload_len > buf_len - VIREO_REC_HEADER_SIZE - VIREO_REC_TRAILER_SIZE) {
        return VIREO_ERR_CORRUPT;
    }
    size_t total = (size_t)VIREO_REC_HEADER_SIZE + (size_t)payload_len + VIREO_REC_TRAILER_SIZE;

    if (out_seq) *out_seq = vireo_get_u64(buf + 12);
    if (out_ts_ms) *out_ts_ms = (int64_t)vireo_get_u64(buf + 20);
    if (out_level) *out_level = buf[28];
    if (out_event_type) *out_event_type = vireo_get_u32(buf + VIREO_REC_HEADER_SIZE);
    if (out_total_len) *out_total_len = total;
    return VIREO_OK;
}

typedef struct arena {
    uint8_t *base;
    size_t len;
    size_t cap;
} arena_t;

static char *arena_copy_str(arena_t *a, const uint8_t *src, size_t n) {
    if (n == 0) return NULL;
    if (a->len >= a->cap || n >= a->cap - a->len) return NULL;
    char *dst = (char *)(a->base + a->len);
    memcpy(dst, src, n);
    dst[n] = '\0';
    a->len += n + 1;
    return dst;
}

static uint8_t *arena_copy_bytes(arena_t *a, const uint8_t *src, size_t n) {
    if (n == 0) return NULL;
    if (a->len > a->cap || n > a->cap - a->len) return NULL;
    uint8_t *dst = a->base + a->len;
    memcpy(dst, src, n);
    a->len += n;
    return dst;
}

int vireo_record_decode(const uint8_t *buf,
                        size_t buf_len,
                        vireo_record_t *out_rec,
                        size_t *consumed) {
    if (!buf || !out_rec || !consumed) return VIREO_ERR_INVALID_ARG;
    memset(out_rec, 0, sizeof(*out_rec));
    *consumed = 0;

    if (buf_len < VIREO_REC_HEADER_SIZE + 4u + VIREO_REC_TRAILER_SIZE) {
        return VIREO_ERR_CORRUPT;
    }
    uint32_t magic = vireo_get_u32(buf + 0);
    if (magic != VIREO_REC_MAGIC) return VIREO_ERR_CORRUPT;
    uint16_t ver = vireo_get_u16(buf + 4);
    uint16_t flags = vireo_get_u16(buf + 6);
    uint32_t payload_len = vireo_get_u32(buf + 8);
    if (payload_len < 4u) return VIREO_ERR_CORRUPT;
    if ((size_t)payload_len > buf_len - VIREO_REC_HEADER_SIZE - VIREO_REC_TRAILER_SIZE) {
        return VIREO_ERR_CORRUPT;
    }
    size_t total = (size_t)VIREO_REC_HEADER_SIZE + (size_t)payload_len + VIREO_REC_TRAILER_SIZE;

    /* Verify CRC32 before checking version or parsing any variable-length fields */
    uint32_t expect_crc = vireo_get_u32(buf + total - VIREO_REC_TRAILER_SIZE);
    uint32_t actual_crc = vireo_crc32(buf, total - VIREO_REC_TRAILER_SIZE);
    if (expect_crc != actual_crc) return VIREO_ERR_CHECKSUM;
    if (ver == 0 || ver > VIREO_REC_VERSION) return VIREO_ERR_VERSION_MISMATCH;

    size_t pos = VIREO_REC_HEADER_SIZE;
    size_t end = VIREO_REC_HEADER_SIZE + payload_len;

    uint8_t extra_count = buf[29];
    if (extra_count > VIREO_MAX_KV_COUNT) return VIREO_ERR_CORRUPT;

    /* Allocate generous single arena: payload + NULs + kv structs */
    size_t kv_bytes = (size_t)extra_count * sizeof(vireo_kv_t);
    size_t overhead = (size_t)STR_FIELD_COUNT + (size_t)extra_count * 2u + kv_bytes + 64u;
    if ((size_t)payload_len > SIZE_MAX - overhead) return VIREO_ERR_TOO_LARGE;
    size_t arena_cap = (size_t)payload_len + overhead;
    uint8_t *mem = (uint8_t *)malloc(arena_cap);
    if (!mem) return VIREO_ERR_NO_MEMORY;

    arena_t a;
    a.base = mem;
    a.len = 0;
    a.cap = arena_cap;

    vireo_kv_t *kvs = NULL;
    if (extra_count > 0) {
        kvs = (vireo_kv_t *)mem;
        memset(kvs, 0, kv_bytes);
        a.len = kv_bytes;
    }

    out_rec->seq = vireo_get_u64(buf + 12);
    out_rec->ts_ms = (int64_t)vireo_get_u64(buf + 20);
    out_rec->level = buf[28];
    out_rec->event_type = vireo_get_u32(buf + pos);
    pos += 4;

    const char *strs[STR_FIELD_COUNT];
    uint32_t slens[STR_FIELD_COUNT];
    memset(strs, 0, sizeof(strs));
    memset(slens, 0, sizeof(slens));

    for (int i = 0; i < STR_FIELD_COUNT; i++) {
        if (pos + 4 > end) goto corrupt;
        uint32_t sl = vireo_get_u32(buf + pos);
        pos += 4;
        if (sl > end - pos) goto corrupt;
        slens[i] = sl;
        if (sl > 0) {
            strs[i] = arena_copy_str(&a, buf + pos, sl);
            if (!strs[i]) goto corrupt;
            pos += sl;
        }
    }

    out_rec->category   = strs[0] ? strs[0] : "audit";
    out_rec->device_id  = strs[1];
    out_rec->src_ip     = strs[2];
    out_rec->dst_ip     = strs[3];
    out_rec->action     = strs[4];
    out_rec->policy     = strs[5];
    out_rec->result     = strs[6];
    out_rec->user       = strs[7];
    out_rec->session_id = strs[8];
    out_rec->request_id = strs[9];
    out_rec->message    = strs[10];
    out_rec->message_len = slens[10];

    for (uint8_t i = 0; i < extra_count; i++) {
        if (pos + 5 > end) goto corrupt;
        uint8_t t = buf[pos++];
        uint32_t klen = vireo_get_u32(buf + pos);
        pos += 4;
        if (klen > end - pos) goto corrupt;
        kvs[i].key = arena_copy_str(&a, buf + pos, klen);
        if (klen > 0 && !kvs[i].key) goto corrupt;
        kvs[i].key_len = klen;
        kvs[i].type = (vireo_val_type_t)t;
        pos += klen;

        switch ((vireo_val_type_t)t) {
            case VIREO_VAL_INT64:
                if (pos + 8 > end) goto corrupt;
                kvs[i].i64 = (int64_t)vireo_get_u64(buf + pos);
                pos += 8;
                break;
            case VIREO_VAL_UINT64:
                if (pos + 8 > end) goto corrupt;
                kvs[i].u64 = vireo_get_u64(buf + pos);
                pos += 8;
                break;
            case VIREO_VAL_DOUBLE: {
                if (pos + 8 > end) goto corrupt;
                uint64_t bits = vireo_get_u64(buf + pos);
                memcpy(&kvs[i].f64, &bits, 8);
                pos += 8;
                break;
            }
            case VIREO_VAL_STRING:
            case VIREO_VAL_BYTES: {
                if (pos + 4 > end) goto corrupt;
                uint32_t dlen = vireo_get_u32(buf + pos);
                pos += 4;
                if (dlen > end - pos) goto corrupt;
                if (dlen > 0) {
                    if (t == VIREO_VAL_STRING) {
                        kvs[i].data = (const uint8_t *)arena_copy_str(&a, buf + pos, dlen);
                    } else {
                        kvs[i].data = arena_copy_bytes(&a, buf + pos, dlen);
                    }
                    if (!kvs[i].data) goto corrupt;
                    pos += dlen;
                }
                kvs[i].data_len = dlen;
                break;
            }
            default:
                goto corrupt;
        }
    }
    out_rec->extras = kvs;
    out_rec->extra_count = extra_count;

    if (flags & VIREO_REC_FLAG_IDEMPOTENCY) {
        if (pos + 8 > end) goto corrupt;
        out_rec->idempotency_key = vireo_get_u64(buf + pos);
        pos += 8;
    }

    if (flags & VIREO_REC_FLAG_UNKNOWN_TLV) {
        if (pos + 4 > end) goto corrupt;
        uint32_t ulen = vireo_get_u32(buf + pos);
        pos += 4;
        if (ulen > end - pos) goto corrupt;
        if (ulen > 0) {
            out_rec->unknown_tlv = arena_copy_bytes(&a, buf + pos, ulen);
            if (!out_rec->unknown_tlv) goto corrupt;
            pos += ulen;
        }
        out_rec->unknown_tlv_len = ulen;
    }

    if (flags & VIREO_REC_FLAG_HASH_CHAIN) {
        if (pos + 64 > end) goto corrupt;
        memcpy(out_rec->prev_hash, buf + pos, 32);
        pos += 32;
        memcpy(out_rec->record_hash, buf + pos, 32);
        pos += 32;
        out_rec->has_hash = 1;
    }

    out_rec->_arena = mem;
    *consumed = total;
    return VIREO_OK;

corrupt:
    free(mem);
    memset(out_rec, 0, sizeof(*out_rec));
    return VIREO_ERR_CORRUPT;
}

void vireo_record_free_decoded(vireo_record_t *rec) {
    if (!rec) return;
    if (rec->_arena) {
        free(rec->_arena);
        rec->_arena = NULL;
    }
    memset(rec, 0, sizeof(*rec));
}

int vireo_record_verify_hash(const uint8_t *encoded, size_t encoded_len, const uint8_t expected_prev[32]) {
    if (!encoded || encoded_len < VIREO_REC_HEADER_SIZE + 64 + VIREO_REC_TRAILER_SIZE) {
        return VIREO_ERR_CORRUPT;
    }
    uint16_t flags = vireo_get_u16(encoded + 6);
    if (!(flags & VIREO_REC_FLAG_HASH_CHAIN)) return VIREO_OK;

    size_t trailer_pos = encoded_len - VIREO_REC_TRAILER_SIZE;
    size_t hash_pos = trailer_pos - 32;
    size_t prev_pos = hash_pos - 32;

    if (expected_prev && memcmp(encoded + prev_pos, expected_prev, 32) != 0) {
        return VIREO_ERR_CHECKSUM;
    }

    uint8_t actual[32];
    vireo_sha256(encoded, hash_pos, actual);
    if (memcmp(actual, encoded + hash_pos, 32) != 0) {
        return VIREO_ERR_CHECKSUM;
    }
    return VIREO_OK;
}
