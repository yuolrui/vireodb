#define _POSIX_C_SOURCE 200809L

#include "vireo_db.h"
#include "vireo_crc.h"
#include "vireo_crypto.h"
#include "vireo_os.h"
#include "vireo_record.h"

#include <errno.h>
#include <fcntl.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

/*
 * Offline delta bundle format (.vsync):
 *   Header (64B):
 *     0..3   magic ("VSYN" = 0x4E595356 LE)
 *     4..7   version (uint32 LE = 1)
 *     8..15  record_count (uint64 LE)
 *     16..23 min_seq (uint64 LE)
 *     24..31 max_seq (uint64 LE)
 *     32..39 payload_len (uint64 LE)
 *     40..47 created_ts_ms (int64 LE)
 *     48..51 header_crc32 (uint32 LE over bytes 0..47)
 *     52..55 flags (uint32 LE; 0 for v1 unsigned, 1 for v2 HMAC-signed)
 *     56..59 sign_key_id (uint32 LE; 0 for v1 unsigned)
 *     60..63 reserved (0)
 *   Payload (payload_len bytes):
 *     Repeated: rec_len (uint32 LE) | encoded_record[rec_len] | rec_crc32 (uint32 LE)
 *   Trailer (32B):
 *     v1: SHA-256 digest over Header[0..63] + Payload[0..payload_len-1]
 *     v2: HMAC-SHA256(sign_key, Header[0..63] + Payload[0..payload_len-1])
 */
#define VIREO_SYNC_MAGIC          0x4E595356u
#define VIREO_SYNC_VERSION_V1     1u
#define VIREO_SYNC_VERSION_V2     2u
#define VIREO_SYNC_FLAG_SIGNED    1u
#define VIREO_SYNC_HDR_SIZE       64u
#define VIREO_SYNC_TRL_SIZE       32u
#define VIREO_SYNC_MAX_REC        (1024u * 1024u)

typedef struct vireo_u64_set {
    uint64_t *keys;
    uint8_t  *used;
    size_t    cap;
    size_t    len;
} vireo_u64_set_t;

static int u64_set_init(vireo_u64_set_t *s, size_t initial_cap) {
    size_t cap = 64u;
    while (cap < initial_cap) {
        if (cap > SIZE_MAX / 2u) return VIREO_ERR_NO_MEMORY;
        cap *= 2u;
    }
    s->keys = (uint64_t *)calloc(cap, sizeof(uint64_t));
    s->used = (uint8_t *)calloc(cap, sizeof(uint8_t));
    if (!s->keys || !s->used) {
        free(s->keys);
        free(s->used);
        s->keys = NULL;
        s->used = NULL;
        return VIREO_ERR_NO_MEMORY;
    }
    s->cap = cap;
    s->len = 0;
    return VIREO_OK;
}

static void u64_set_destroy(vireo_u64_set_t *s) {
    free(s->keys);
    free(s->used);
    s->keys = NULL;
    s->used = NULL;
    s->cap = 0;
    s->len = 0;
}

static uint64_t hash_u64(uint64_t x) {
    x = (x ^ (x >> 30)) * 0xbf58476d1ce4e5b9ULL;
    x = (x ^ (x >> 27)) * 0x94d049bb133111ebULL;
    return x ^ (x >> 31);
}

static int u64_set_grow(vireo_u64_set_t *s) {
    if (s->cap > SIZE_MAX / 2u) return VIREO_ERR_NO_MEMORY;
    vireo_u64_set_t next;
    int err = u64_set_init(&next, s->cap * 2u);
    if (err != VIREO_OK) return err;
    for (size_t i = 0; i < s->cap; i++) {
        if (!s->used[i]) continue;
        size_t idx = (size_t)(hash_u64(s->keys[i]) & (uint64_t)(next.cap - 1u));
        while (next.used[idx]) idx = (idx + 1u) & (next.cap - 1u);
        next.used[idx] = 1u;
        next.keys[idx] = s->keys[i];
        next.len++;
    }
    u64_set_destroy(s);
    *s = next;
    return VIREO_OK;
}

static int u64_set_contains(const vireo_u64_set_t *s, uint64_t k) {
    if (s->cap == 0) return 0;
    size_t idx = (size_t)(hash_u64(k) & (uint64_t)(s->cap - 1u));
    while (s->used[idx]) {
        if (s->keys[idx] == k) return 1;
        idx = (idx + 1u) & (s->cap - 1u);
    }
    return 0;
}

static int u64_set_insert(vireo_u64_set_t *s, uint64_t k, int *inserted) {
    if (inserted) *inserted = 0;
    if ((s->len + 1u) * 10u >= s->cap * 7u) {
        int err = u64_set_grow(s);
        if (err != VIREO_OK) return err;
    }
    size_t idx = (size_t)(hash_u64(k) & (uint64_t)(s->cap - 1u));
    while (s->used[idx]) {
        if (s->keys[idx] == k) return VIREO_OK;
        idx = (idx + 1u) & (s->cap - 1u);
    }
    s->used[idx] = 1u;
    s->keys[idx] = k;
    s->len++;
    if (inserted) *inserted = 1;
    return VIREO_OK;
}

static void encode_sync_header(uint8_t hdr[VIREO_SYNC_HDR_SIZE],
                               uint64_t record_count,
                               uint64_t min_seq,
                               uint64_t max_seq,
                               uint64_t payload_len,
                               int64_t created_ts_ms,
                               const vireo_key_t *sign_key) {
    memset(hdr, 0, VIREO_SYNC_HDR_SIZE);
    vireo_put_u32(hdr + 0, VIREO_SYNC_MAGIC);
    vireo_put_u32(hdr + 4, sign_key ? VIREO_SYNC_VERSION_V2 : VIREO_SYNC_VERSION_V1);
    vireo_put_u64(hdr + 8, record_count);
    vireo_put_u64(hdr + 16, min_seq);
    vireo_put_u64(hdr + 24, max_seq);
    vireo_put_u64(hdr + 32, payload_len);
    vireo_put_u64(hdr + 40, (uint64_t)created_ts_ms);
    uint32_t hcrc = vireo_crc32(hdr, 48u);
    vireo_put_u32(hdr + 48, hcrc);
    if (sign_key) {
        vireo_put_u32(hdr + 52, VIREO_SYNC_FLAG_SIGNED);
        vireo_put_u32(hdr + 56, sign_key->key_id);
    }
}

static int parse_sync_header(const uint8_t hdr[VIREO_SYNC_HDR_SIZE],
                             uint64_t *out_count,
                             uint64_t *out_min_seq,
                             uint64_t *out_max_seq,
                             uint64_t *out_payload_len,
                             int *out_is_signed,
                             uint32_t *out_sign_key_id) {
    if (vireo_get_u32(hdr + 0) != VIREO_SYNC_MAGIC) return VIREO_ERR_CORRUPT;
    uint32_t expect_crc = vireo_get_u32(hdr + 48);
    if (vireo_crc32(hdr, 48u) != expect_crc) return VIREO_ERR_CHECKSUM;
    uint32_t ver = vireo_get_u32(hdr + 4);
    if (ver != VIREO_SYNC_VERSION_V1 && ver != VIREO_SYNC_VERSION_V2) {
        return VIREO_ERR_VERSION_MISMATCH;
    }
    uint32_t flags = vireo_get_u32(hdr + 52);
    uint32_t key_id = vireo_get_u32(hdr + 56);
    int is_signed = 0;
    if (ver == VIREO_SYNC_VERSION_V2) {
        if ((flags & VIREO_SYNC_FLAG_SIGNED) == 0u || (flags & ~VIREO_SYNC_FLAG_SIGNED) != 0u) {
            return VIREO_ERR_CORRUPT;
        }
        is_signed = 1;
    } else if (flags != 0u) {
        return VIREO_ERR_CORRUPT;
    }
    *out_count = vireo_get_u64(hdr + 8);
    *out_min_seq = vireo_get_u64(hdr + 16);
    *out_max_seq = vireo_get_u64(hdr + 24);
    *out_payload_len = vireo_get_u64(hdr + 32);
    if (out_is_signed) *out_is_signed = is_signed;
    if (out_sign_key_id) *out_sign_key_id = is_signed ? key_id : 0u;
    return VIREO_OK;
}

static int load_existing_dedup_keys(vireo_db *db, vireo_u64_set_t *keys) {
    (void)vireo_flush(db, 0);
    vireo_query_t q;
    memset(&q, 0, sizeof(q));
    q.order = VIREO_SORT_ASC;
    q.limit = 0;
    q.include_archived = 1;

    vireo_cursor *cur = NULL;
    int err = vireo_cursor_open(db, &q, &cur);
    if (err != VIREO_OK) return err;

    vireo_record_t rec;
    int has_row = 0;
    while ((err = vireo_cursor_next(cur, &rec, &has_row)) == VIREO_OK && has_row) {
        if (rec.idempotency_key != 0) {
            err = u64_set_insert(keys, rec.idempotency_key, NULL);
        }
        vireo_record_free_decoded(&rec);
        if (err != VIREO_OK) break;
    }
    vireo_cursor_close(cur);
    return err;
}

static int sync_export_internal(vireo_db *db,
                                const char *category,
                                uint64_t since_seq,
                                const char *bundle_path,
                                const vireo_key_t *sign_key,
                                vireo_sync_stats_t *stats) {
    if (!db || !bundle_path) return VIREO_ERR_INVALID_ARG;
    if (!vireo_os_path_is_safe(bundle_path)) return VIREO_ERR_INVALID_ARG;
    if (stats) memset(stats, 0, sizeof(*stats));
    (void)vireo_flush(db, 0);

    static _Atomic uint64_t sync_tmp_seq = 0;
    uint64_t tseq = atomic_fetch_add_explicit(&sync_tmp_seq, 1u, memory_order_relaxed) + 1u;
    char tmp_path[VIREO_MAX_PATH_LEN];
    int n = snprintf(tmp_path, sizeof(tmp_path), "%s.tmp.%ld.%llu",
                     bundle_path, (long)getpid(), (unsigned long long)tseq);
    if (n < 0 || (size_t)n >= sizeof(tmp_path)) return VIREO_ERR_TOO_LARGE;

    int fd = open(tmp_path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    if (fd < 0) return vireo_os_errno_to_vireo(errno);

    uint8_t hdr[VIREO_SYNC_HDR_SIZE];
    memset(hdr, 0, sizeof(hdr));
    int err = vireo_os_write_all(fd, hdr, sizeof(hdr));
    if (err != VIREO_OK) {
        vireo_os_close(fd);
        (void)vireo_os_unlink(tmp_path);
        return err;
    }

    vireo_query_t q;
    memset(&q, 0, sizeof(q));
    q.category = category;
    q.order = VIREO_SORT_ASC;
    q.limit = 0;
    q.include_archived = 1;

    vireo_cursor *cur = NULL;
    err = vireo_cursor_open(db, &q, &cur);
    if (err != VIREO_OK) {
        vireo_os_close(fd);
        (void)vireo_os_unlink(tmp_path);
        return err;
    }

    uint64_t exported = 0;
    uint64_t min_seq = 0;
    uint64_t max_seq = 0;
    uint64_t payload_len = 0;

    vireo_record_t rec;
    int has_row = 0;
    while ((err = vireo_cursor_next(cur, &rec, &has_row)) == VIREO_OK && has_row) {
        if (rec.seq <= since_seq) {
            vireo_record_free_decoded(&rec);
            continue;
        }
        uint64_t rseq = rec.seq;
        uint8_t *enc = NULL;
        size_t enc_len = 0;
        vireo_record_t to_enc = rec;
        if (to_enc.idempotency_key == 0) {
            /* Preserve deterministic source identity for idempotent import. */
            to_enc.idempotency_key = rseq;
        }
        err = vireo_record_encode(&to_enc, rseq, rec.ts_ms, VIREO_SYNC_MAX_REC,
                                  0, NULL, NULL, &enc, &enc_len);
        vireo_record_free_decoded(&rec);
        if (err != VIREO_OK) break;

        uint8_t len_le[4], crc_le[4];
        vireo_put_u32(len_le, (uint32_t)enc_len);
        vireo_put_u32(crc_le, vireo_crc32(enc, enc_len));

        err = vireo_os_write_all(fd, len_le, 4);
        if (err == VIREO_OK) err = vireo_os_write_all(fd, enc, enc_len);
        if (err == VIREO_OK) err = vireo_os_write_all(fd, crc_le, 4);
        free(enc);
        if (err != VIREO_OK) break;

        payload_len += 4u + (uint64_t)enc_len + 4u;
        if (exported == 0 || rseq < min_seq) min_seq = rseq;
        if (rseq > max_seq) max_seq = rseq;
        exported++;
    }
    vireo_cursor_close(cur);

    if (err != VIREO_OK) {
        vireo_os_close(fd);
        (void)vireo_os_unlink(tmp_path);
        return err;
    }

    encode_sync_header(hdr, exported, min_seq, max_seq, payload_len, vireo_os_now_utc_ms(), sign_key);
    err = vireo_os_pwrite_all(fd, hdr, sizeof(hdr), 0);
    if (err == VIREO_OK) err = vireo_os_fsync(fd);
    vireo_os_close(fd);
    if (err != VIREO_OK) {
        (void)vireo_os_unlink(tmp_path);
        return err;
    }

    /* Compute SHA-256 (v1) or HMAC-SHA256 (v2) over final header + payload and append trailer. */
    int rfd = open(tmp_path, O_RDWR | O_CLOEXEC);
    if (rfd < 0) {
        err = vireo_os_errno_to_vireo(errno);
        (void)vireo_os_unlink(tmp_path);
        return err;
    }

    vireo_sha256_ctx_t sctx;
    vireo_hmac_sha256_ctx_t hctx;
    if (sign_key) {
        vireo_hmac_sha256_init(&hctx, sign_key->bytes, sizeof(sign_key->bytes));
    } else {
        vireo_sha256_init(&sctx);
    }
    uint8_t buf[8192];
    uint64_t off = 0;
    uint64_t total_body = VIREO_SYNC_HDR_SIZE + payload_len;
    while (off < total_body) {
        size_t want = sizeof(buf);
        if (total_body - off < want) want = (size_t)(total_body - off);
        size_t got = 0;
        err = vireo_os_pread_exact(rfd, buf, want, off, &got);
        if (err != VIREO_OK || got == 0) {
            if (err == VIREO_OK) err = VIREO_ERR_IO;
            break;
        }
        if (sign_key) {
            vireo_hmac_sha256_update(&hctx, buf, got);
        } else {
            vireo_sha256_update(&sctx, buf, got);
        }
        off += got;
    }

    uint8_t digest[VIREO_SYNC_TRL_SIZE];
    if (sign_key) {
        vireo_hmac_sha256_final(&hctx, digest);
    }
    if (err == VIREO_OK) {
        if (!sign_key) vireo_sha256_final(&sctx, digest);
        err = vireo_os_pwrite_all(rfd, digest, sizeof(digest), total_body);
    }
    vireo_guard_zeroize(digest, sizeof(digest));
    if (err == VIREO_OK) err = vireo_os_fsync(rfd);
    vireo_os_close(rfd);
    if (err != VIREO_OK) {
        (void)vireo_os_unlink(tmp_path);
        return err;
    }

    err = vireo_os_rename(tmp_path, bundle_path);
    if (err != VIREO_OK) {
        (void)vireo_os_unlink(tmp_path);
        return err;
    }
    const char *slash = strrchr(bundle_path, '/');
    if (slash) {
        char pdir[VIREO_MAX_PATH_LEN];
        size_t plen = (size_t)(slash - bundle_path);
        if (plen == 0) {
            (void)vireo_os_fsync_dir("/");
        } else if (plen < sizeof(pdir)) {
            memcpy(pdir, bundle_path, plen);
            pdir[plen] = '\0';
            (void)vireo_os_fsync_dir(pdir);
        }
    } else {
        (void)vireo_os_fsync_dir(".");
    }

    if (stats) {
        stats->exported = exported;
        stats->max_seq = max_seq;
        stats->bundle_bytes = total_body + VIREO_SYNC_TRL_SIZE;
        stats->is_signed = sign_key ? 1 : 0;
        stats->sign_key_id = sign_key ? sign_key->key_id : 0u;
    }
    vireo_log_emit(&db->logger, VIREO_LOG_INFO,
                   "sync export completed: records=%llu max_seq=%llu signed=%d bundle=%s",
                   (unsigned long long)exported, (unsigned long long)max_seq,
                   sign_key ? 1 : 0, bundle_path);
    return VIREO_OK;
}

int vireo_sync_export(vireo_db *db,
                      const char *category,
                      uint64_t since_seq,
                      const char *bundle_path,
                      vireo_sync_stats_t *stats) {
    return sync_export_internal(db, category, since_seq, bundle_path, NULL, stats);
}

int vireo_sync_export_signed(vireo_db *db,
                             const char *category,
                             uint64_t since_seq,
                             const char *bundle_path,
                             const vireo_key_t *sign_key,
                             vireo_sync_stats_t *stats) {
    if (!sign_key) return VIREO_ERR_INVALID_ARG;
    return sync_export_internal(db, category, since_seq, bundle_path, sign_key, stats);
}

static int verify_bundle_fd(int fd,
                            uint64_t file_size,
                            const vireo_key_t *sign_key,
                            uint64_t *out_count,
                            uint64_t *out_max_seq,
                            uint64_t *out_payload_len,
                            int *out_is_signed,
                            uint32_t *out_sign_key_id) {
    if (file_size < VIREO_SYNC_HDR_SIZE + VIREO_SYNC_TRL_SIZE) {
        return VIREO_ERR_CORRUPT;
    }

    uint8_t hdr[VIREO_SYNC_HDR_SIZE];
    size_t got = 0;
    int err = vireo_os_pread_exact(fd, hdr, sizeof(hdr), 0, &got);
    if (err != VIREO_OK || got != sizeof(hdr)) return VIREO_ERR_CORRUPT;

    uint64_t count = 0, min_seq = 0, max_seq = 0, payload_len = 0;
    int is_signed = 0;
    uint32_t bundle_key_id = 0;
    err = parse_sync_header(hdr, &count, &min_seq, &max_seq, &payload_len,
                            &is_signed, &bundle_key_id);
    if (err != VIREO_OK) return err;
    (void)min_seq;

    /* Enforce strict signature policy: no silent downgrade or missing-key bypass. */
    if (is_signed) {
        if (!sign_key || sign_key->key_id != bundle_key_id) return VIREO_ERR_AUTH_FAILED;
    } else if (sign_key != NULL) {
        return VIREO_ERR_AUTH_FAILED;
    }

    if (payload_len != file_size - VIREO_SYNC_HDR_SIZE - VIREO_SYNC_TRL_SIZE) {
        return VIREO_ERR_CORRUPT;
    }

    vireo_sha256_ctx_t sctx;
    vireo_hmac_sha256_ctx_t hctx;
    if (is_signed) {
        vireo_hmac_sha256_init(&hctx, sign_key->bytes, sizeof(sign_key->bytes));
    } else {
        vireo_sha256_init(&sctx);
    }
    uint8_t buf[8192];
    uint64_t total_body = VIREO_SYNC_HDR_SIZE + payload_len;
    uint64_t off = 0;
    while (off < total_body) {
        size_t want = sizeof(buf);
        if (total_body - off < want) want = (size_t)(total_body - off);
        err = vireo_os_pread_exact(fd, buf, want, off, &got);
        if (err != VIREO_OK || got == 0) {
            if (is_signed) vireo_guard_zeroize(&hctx, sizeof(hctx));
            return VIREO_ERR_CORRUPT;
        }
        if (is_signed) {
            vireo_hmac_sha256_update(&hctx, buf, got);
        } else {
            vireo_sha256_update(&sctx, buf, got);
        }
        off += got;
    }

    uint8_t expect_digest[VIREO_SYNC_TRL_SIZE];
    uint8_t actual_digest[VIREO_SYNC_TRL_SIZE];
    if (is_signed) {
        vireo_hmac_sha256_final(&hctx, actual_digest);
    } else {
        vireo_sha256_final(&sctx, actual_digest);
    }
    err = vireo_os_pread_exact(fd, expect_digest, sizeof(expect_digest), total_body, &got);
    if (err != VIREO_OK || got != sizeof(expect_digest)) {
        vireo_guard_zeroize(actual_digest, sizeof(actual_digest));
        return VIREO_ERR_CORRUPT;
    }
    if (is_signed) {
        int bad = vireo_crypto_ct_equal(actual_digest, expect_digest, VIREO_SYNC_TRL_SIZE);
        vireo_guard_zeroize(actual_digest, sizeof(actual_digest));
        if (bad != 0) return VIREO_ERR_AUTH_FAILED;
    } else if (memcmp(actual_digest, expect_digest, VIREO_SYNC_TRL_SIZE) != 0) {
        return VIREO_ERR_CHECKSUM;
    }

    /* Validate every framed record CRC inside payload. */
    off = VIREO_SYNC_HDR_SIZE;
    uint64_t seen = 0;
    while (off < total_body) {
        if (total_body - off < 8u) return VIREO_ERR_CORRUPT;
        uint8_t len_le[4];
        err = vireo_os_pread_exact(fd, len_le, 4u, off, &got);
        if (err != VIREO_OK || got != 4u) return VIREO_ERR_CORRUPT;
        uint32_t rlen = vireo_get_u32(len_le);
        if (rlen == 0 || rlen > VIREO_SYNC_MAX_REC || total_body - off < (uint64_t)rlen + 8u) {
            return VIREO_ERR_CORRUPT;
        }
        uint8_t *rbuf = (uint8_t *)malloc(rlen);
        if (!rbuf) return VIREO_ERR_NO_MEMORY;
        err = vireo_os_pread_exact(fd, rbuf, rlen, off + 4u, &got);
        if (err != VIREO_OK || got != rlen) {
            free(rbuf);
            return VIREO_ERR_CORRUPT;
        }
        uint8_t crc_le[4];
        err = vireo_os_pread_exact(fd, crc_le, 4u, off + 4u + rlen, &got);
        if (err != VIREO_OK || got != 4u) {
            free(rbuf);
            return VIREO_ERR_CORRUPT;
        }
        uint32_t expect_crc = vireo_get_u32(crc_le);
        uint32_t actual_crc = vireo_crc32(rbuf, rlen);
        free(rbuf);
        if (actual_crc != expect_crc) return VIREO_ERR_CHECKSUM;
        off += 4u + (uint64_t)rlen + 4u;
        seen++;
    }
    if (seen != count) return VIREO_ERR_CORRUPT;

    if (out_count) *out_count = count;
    if (out_max_seq) *out_max_seq = max_seq;
    if (out_payload_len) *out_payload_len = payload_len;
    if (out_is_signed) *out_is_signed = is_signed;
    if (out_sign_key_id) *out_sign_key_id = bundle_key_id;
    return VIREO_OK;
}

static int sync_verify_internal(const char *bundle_path,
                                const vireo_key_t *sign_key,
                                vireo_sync_stats_t *stats) {
    if (!bundle_path || !vireo_os_path_is_safe(bundle_path)) return VIREO_ERR_INVALID_ARG;
    if (stats) memset(stats, 0, sizeof(*stats));

    uint64_t fsize = 0;
    int err = vireo_os_file_size(bundle_path, &fsize);
    if (err != VIREO_OK) return err;

    int fd = -1;
    err = vireo_os_open_read(bundle_path, &fd);
    if (err != VIREO_OK) return err;

    uint64_t count = 0, max_seq = 0, payload_len = 0;
    int is_signed = 0;
    uint32_t sign_key_id = 0;
    err = verify_bundle_fd(fd, fsize, sign_key, &count, &max_seq, &payload_len,
                           &is_signed, &sign_key_id);
    vireo_os_close(fd);
    if (err != VIREO_OK) return err;

    if (stats) {
        stats->exported = count;
        stats->max_seq = max_seq;
        stats->bundle_bytes = fsize;
        stats->is_signed = is_signed;
        stats->sign_key_id = sign_key_id;
    }
    return VIREO_OK;
}

int vireo_sync_verify(const char *bundle_path, vireo_sync_stats_t *stats) {
    return sync_verify_internal(bundle_path, NULL, stats);
}

int vireo_sync_verify_signed(const char *bundle_path,
                             const vireo_key_t *sign_key,
                             vireo_sync_stats_t *stats) {
    if (!sign_key) return VIREO_ERR_INVALID_ARG;
    return sync_verify_internal(bundle_path, sign_key, stats);
}

static int sync_import_internal(vireo_db *db,
                                const char *bundle_path,
                                const vireo_key_t *sign_key,
                                vireo_sync_stats_t *stats) {
    if (!db || !bundle_path || !vireo_os_path_is_safe(bundle_path)) {
        return VIREO_ERR_INVALID_ARG;
    }
    if (db->read_only || db->read_only_degraded) {
        return db->degraded_disk_full ? VIREO_ERR_DISK_FULL : VIREO_ERR_READ_ONLY;
    }
    if (stats) memset(stats, 0, sizeof(*stats));

    uint64_t fsize = 0;
    int err = vireo_os_file_size(bundle_path, &fsize);
    if (err != VIREO_OK) return err;

    int fd = -1;
    err = vireo_os_open_read(bundle_path, &fd);
    if (err != VIREO_OK) return err;

    uint64_t count = 0, max_seq = 0, payload_len = 0;
    int is_signed = 0;
    uint32_t sign_key_id = 0;
    err = verify_bundle_fd(fd, fsize, sign_key, &count, &max_seq, &payload_len,
                           &is_signed, &sign_key_id);
    if (err != VIREO_OK) {
        vireo_os_close(fd);
        return err;
    }

    vireo_u64_set_t seen_keys;
    memset(&seen_keys, 0, sizeof(seen_keys));
    err = u64_set_init(&seen_keys, 128u);
    if (err != VIREO_OK) {
        vireo_os_close(fd);
        return err;
    }
    err = load_existing_dedup_keys(db, &seen_keys);
    if (err != VIREO_OK) {
        u64_set_destroy(&seen_keys);
        vireo_os_close(fd);
        return err;
    }

    uint64_t imported = 0, skipped = 0, failed = 0;
    uint64_t total_body = VIREO_SYNC_HDR_SIZE + payload_len;
    uint64_t off = VIREO_SYNC_HDR_SIZE;
    while (off < total_body) {
        uint8_t len_le[4];
        size_t got = 0;
        err = vireo_os_pread_exact(fd, len_le, 4u, off, &got);
        if (err != VIREO_OK || got != 4u) {
            err = VIREO_ERR_CORRUPT;
            break;
        }
        uint32_t rlen = vireo_get_u32(len_le);
        uint8_t *rbuf = (uint8_t *)malloc(rlen);
        if (!rbuf) {
            err = VIREO_ERR_NO_MEMORY;
            break;
        }
        err = vireo_os_pread_exact(fd, rbuf, rlen, off + 4u, &got);
        if (err != VIREO_OK || got != rlen) {
            free(rbuf);
            err = VIREO_ERR_CORRUPT;
            break;
        }

        vireo_record_t rec;
        size_t consumed = 0;
        int derr = vireo_record_decode(rbuf, rlen, &rec, &consumed);
        free(rbuf);
        if (derr != VIREO_OK) {
            failed++;
            off += 4u + (uint64_t)rlen + 4u;
            continue;
        }

        uint64_t dedup_key = rec.idempotency_key != 0 ? rec.idempotency_key : rec.seq;
        if (dedup_key != 0 && u64_set_contains(&seen_keys, dedup_key)) {
            skipped++;
            vireo_record_free_decoded(&rec);
            off += 4u + (uint64_t)rlen + 4u;
            continue;
        }

        vireo_record_t to_ins = rec;
        to_ins.seq = 0; /* assign local monotonic sequence on destination DB */
        to_ins.idempotency_key = dedup_key;
        to_ins._arena = NULL;
        int ierr = vireo_insert(db, &to_ins);
        vireo_record_free_decoded(&rec);
        if (ierr == VIREO_OK) {
            imported++;
            if (dedup_key != 0) (void)u64_set_insert(&seen_keys, dedup_key, NULL);
        } else {
            failed++;
        }
        off += 4u + (uint64_t)rlen + 4u;
    }

    u64_set_destroy(&seen_keys);
    vireo_os_close(fd);
    int ferr = VIREO_OK;
    if (imported > 0) ferr = vireo_flush(db, 0);

    if (stats) {
        stats->imported = imported;
        stats->skipped_dup = skipped;
        stats->failed = failed;
        stats->max_seq = max_seq;
        stats->bundle_bytes = fsize;
        stats->is_signed = is_signed;
        stats->sign_key_id = sign_key_id;
    }
    vireo_log_emit(&db->logger, VIREO_LOG_INFO,
                   "sync import completed: imported=%llu skipped=%llu failed=%llu signed=%d bundle=%s",
                   (unsigned long long)imported, (unsigned long long)skipped,
                   (unsigned long long)failed, is_signed, bundle_path);
    if (err != VIREO_OK) return err;
    if (failed > 0) return VIREO_ERR_PARTIAL_FAILURE;
    return ferr;
}

int vireo_sync_import(vireo_db *db,
                      const char *bundle_path,
                      vireo_sync_stats_t *stats) {
    return sync_import_internal(db, bundle_path, NULL, stats);
}

int vireo_sync_import_signed(vireo_db *db,
                             const char *bundle_path,
                             const vireo_key_t *sign_key,
                             vireo_sync_stats_t *stats) {
    if (!sign_key) return VIREO_ERR_INVALID_ARG;
    return sync_import_internal(db, bundle_path, sign_key, stats);
}
