#include "vireo_archive.h"
#include "vireo_crc.h"
#include "vireo_os.h"

#include <stdlib.h>
#include <string.h>

/*
 * Simple, deterministic byte-level LZSS/LZ77 codec:
 *   Control byte followed by 8 items (bit 0 = literal byte, bit 1 = match).
 *   Match item = 2 bytes:
 *     offset = ((b0 << 4) | (b1 >> 4)) + 1   (1..4096)
 *     length = (b1 & 0x0F) + 3               (3..18)
 */
int vireo_lz_compress(const uint8_t *src, size_t src_len, uint8_t **out_dst, size_t *out_len) {
    if (!out_dst || !out_len || (src_len > 0 && !src)) return VIREO_ERR_INVALID_ARG;
    *out_dst = NULL;
    *out_len = 0;

    /* Worst-case expansion: 1 control byte per 8 literals */
    size_t overhead = (src_len / 8u) + 16u;
    if (src_len > SIZE_MAX - overhead) return VIREO_ERR_TOO_LARGE;
    size_t max_out = src_len + overhead;
    uint8_t *dst = (uint8_t *)malloc(max_out);
    if (!dst) return VIREO_ERR_NO_MEMORY;

    /* Hash table mapping 3-byte trigram -> last seen position */
    int32_t htab[4096];
    for (int i = 0; i < 4096; i++) htab[i] = -1;

    size_t ip = 0, op = 0;
    while (ip < src_len) {
        size_t ctrl_pos = op++;
        uint8_t ctrl = 0;
        for (int bit = 0; bit < 8 && ip < src_len; bit++) {
            size_t best_len = 0;
            size_t best_off = 0;
            if (ip + 3 <= src_len && ip <= (size_t)INT32_MAX) {
                uint32_t h = (((uint32_t)src[ip] << 8) ^ ((uint32_t)src[ip + 1] << 4) ^ src[ip + 2]) & 4095u;
                int32_t cand = htab[h];
                htab[h] = (int32_t)ip;
                if (cand >= 0 && ip > (size_t)cand && (ip - (size_t)cand) <= 4096u) {
                    size_t off = ip - (size_t)cand;
                    size_t max_m = src_len - ip;
                    if (max_m > 18u) max_m = 18u;
                    size_t m = 0;
                    while (m < max_m && src[cand + (int32_t)m] == src[ip + m]) m++;
                    if (m >= 3u) {
                        best_len = m;
                        best_off = off;
                    }
                }
            }
            if (best_len >= 3u) {
                ctrl |= (uint8_t)(1u << bit);
                uint32_t enc_off = (uint32_t)(best_off - 1u);
                uint32_t enc_len = (uint32_t)(best_len - 3u);
                dst[op++] = (uint8_t)((enc_off >> 4) & 0xFFu);
                dst[op++] = (uint8_t)(((enc_off & 0x0Fu) << 4) | (enc_len & 0x0Fu));
                ip += best_len;
            } else {
                dst[op++] = src[ip++];
            }
        }
        dst[ctrl_pos] = ctrl;
    }

    *out_dst = dst;
    *out_len = op;
    return VIREO_OK;
}

int vireo_lz_decompress(const uint8_t *src, size_t src_len, size_t expect_len, uint8_t **out_dst) {
    if (!out_dst || (src_len > 0 && !src)) return VIREO_ERR_INVALID_ARG;
    *out_dst = NULL;

    uint8_t *dst = (uint8_t *)malloc(expect_len > 0 ? expect_len : 1);
    if (!dst) return VIREO_ERR_NO_MEMORY;

    size_t ip = 0, op = 0;
    while (ip < src_len && op < expect_len) {
        uint8_t ctrl = src[ip++];
        for (int bit = 0; bit < 8 && op < expect_len; bit++) {
            if (ctrl & (1u << bit)) {
                if (ip + 2 > src_len) { free(dst); return VIREO_ERR_ARCHIVE; }
                uint8_t b0 = src[ip++];
                uint8_t b1 = src[ip++];
                size_t off = (((size_t)b0 << 4) | ((size_t)b1 >> 4)) + 1u;
                size_t len = (size_t)(b1 & 0x0Fu) + 3u;
                if (off > op || op + len > expect_len) { free(dst); return VIREO_ERR_ARCHIVE; }
                for (size_t k = 0; k < len; k++) {
                    dst[op] = dst[op - off];
                    op++;
                }
            } else {
                if (ip >= src_len) { free(dst); return VIREO_ERR_ARCHIVE; }
                dst[op++] = src[ip++];
            }
        }
    }

    if (op != expect_len) {
        free(dst);
        return VIREO_ERR_ARCHIVE;
    }
    *out_dst = dst;
    return VIREO_OK;
}

int vireo_archive_compress_file(const char *vdb_path,
                                const char *archive_path,
                                const char *tmp_dir,
                                const vireo_part_meta_t *pm,
                                uint32_t file_mode,
                                uint64_t *out_archive_bytes) {
    if (!vdb_path || !archive_path || !pm) return VIREO_ERR_INVALID_ARG;

    uint8_t *raw = NULL;
    size_t raw_len = 0;
    int err = vireo_os_read_file_all(vdb_path, &raw, &raw_len, 256u * 1024u * 1024u);
    if (err != VIREO_OK) return err;

    uint8_t *comp = NULL;
    size_t comp_len = 0;
    err = vireo_lz_compress(raw, raw_len, &comp, &comp_len);
    if (err != VIREO_OK) { free(raw); return err; }

    /* If compression did not shrink data, store raw with flag bit 0 = stored */
    uint32_t flags = 0;
    const uint8_t *payload = comp;
    size_t payload_len = comp_len;
    if (comp_len >= raw_len) {
        flags = 1u; /* stored uncompressed */
        payload = raw;
        payload_len = raw_len;
    }

    size_t total = VIREO_ARCH_HDR_LEN + payload_len;
    uint8_t *out = (uint8_t *)malloc(total);
    if (!out) { free(comp); free(raw); return VIREO_ERR_NO_MEMORY; }

    memset(out, 0, VIREO_ARCH_HDR_LEN);
    vireo_put_u32(out + 0,  VIREO_ARCH_MAGIC);
    vireo_put_u32(out + 4,  VIREO_ARCH_VERSION);
    vireo_put_u64(out + 8,  pm->id);
    vireo_put_u32(out + 16, flags);
    vireo_put_u32(out + 20, vireo_crc32(raw, raw_len));
    vireo_put_u64(out + 24, (uint64_t)raw_len);
    vireo_put_u64(out + 32, (uint64_t)payload_len);
    vireo_put_u64(out + 40, pm->record_count);
    vireo_put_u64(out + 48, (uint64_t)pm->min_ts_ms);
    vireo_put_u32(out + 56, vireo_crc32(payload, payload_len));
    vireo_put_u32(out + 60, vireo_crc32(out, 60));

    if (payload_len > 0) memcpy(out + VIREO_ARCH_HDR_LEN, payload, payload_len);
    free(comp);
    free(raw);

    err = vireo_os_atomic_write(archive_path, tmp_dir, out, total, file_mode, 0, 0);
    free(out);
    if (err == VIREO_OK && out_archive_bytes) *out_archive_bytes = (uint64_t)total;
    return err;
}

static int parse_and_verify_archive(const uint8_t *buf,
                                    size_t len,
                                    uint32_t *out_flags,
                                    uint64_t *out_orig_len,
                                    uint64_t *out_comp_len,
                                    uint32_t *out_orig_crc) {
    if (len < VIREO_ARCH_HDR_LEN) return VIREO_ERR_ARCHIVE;
    if (vireo_get_u32(buf + 0) != VIREO_ARCH_MAGIC) return VIREO_ERR_ARCHIVE;
    if (vireo_get_u32(buf + 60) != vireo_crc32(buf, 60)) return VIREO_ERR_CHECKSUM;
    uint32_t ver = vireo_get_u32(buf + 4);
    if (ver == 0 || ver > VIREO_ARCH_VERSION) return VIREO_ERR_VERSION_MISMATCH;

    uint32_t flags = vireo_get_u32(buf + 16);
    uint32_t orig_crc = vireo_get_u32(buf + 20);
    uint64_t orig_len = vireo_get_u64(buf + 24);
    uint64_t comp_len = vireo_get_u64(buf + 32);
    uint32_t comp_crc = vireo_get_u32(buf + 56);

    if (comp_len != len - VIREO_ARCH_HDR_LEN) return VIREO_ERR_ARCHIVE;
    if (orig_len > 256u * 1024u * 1024u) return VIREO_ERR_ARCHIVE;
    if ((flags & 1u) && orig_len != comp_len) return VIREO_ERR_ARCHIVE;
    if (vireo_crc32(buf + VIREO_ARCH_HDR_LEN, (size_t)comp_len) != comp_crc) {
        return VIREO_ERR_CHECKSUM;
    }
    if (out_flags) *out_flags = flags;
    if (out_orig_len) *out_orig_len = orig_len;
    if (out_comp_len) *out_comp_len = comp_len;
    if (out_orig_crc) *out_orig_crc = orig_crc;
    return VIREO_OK;
}

int vireo_archive_verify_file(const char *archive_path, uint64_t *out_orig_size) {
    if (!archive_path) return VIREO_ERR_INVALID_ARG;
    uint8_t *buf = NULL;
    size_t len = 0;
    int err = vireo_os_read_file_all(archive_path, &buf, &len, 256u * 1024u * 1024u);
    if (err != VIREO_OK) return err;
    uint64_t orig_len = 0;
    err = parse_and_verify_archive(buf, len, NULL, &orig_len, NULL, NULL);
    free(buf);
    if (err == VIREO_OK && out_orig_size) *out_orig_size = orig_len;
    return err;
}

int vireo_archive_decompress_file(const char *archive_path,
                                  const char *out_vdb_path,
                                  uint32_t file_mode) {
    if (!archive_path || !out_vdb_path) return VIREO_ERR_INVALID_ARG;
    uint8_t *buf = NULL;
    size_t len = 0;
    int err = vireo_os_read_file_all(archive_path, &buf, &len, 256u * 1024u * 1024u);
    if (err != VIREO_OK) return err;

    uint32_t flags = 0, orig_crc = 0;
    uint64_t orig_len = 0, comp_len = 0;
    err = parse_and_verify_archive(buf, len, &flags, &orig_len, &comp_len, &orig_crc);
    if (err != VIREO_OK) { free(buf); return err; }

    uint8_t *raw = NULL;
    int own_raw = 0;
    if (flags & 1u) {
        raw = buf + VIREO_ARCH_HDR_LEN;
    } else {
        err = vireo_lz_decompress(buf + VIREO_ARCH_HDR_LEN, (size_t)comp_len, (size_t)orig_len, &raw);
        if (err != VIREO_OK) { free(buf); return err; }
        own_raw = 1;
    }

    if (vireo_crc32(raw, (size_t)orig_len) != orig_crc) {
        if (own_raw) free(raw);
        free(buf);
        return VIREO_ERR_CHECKSUM;
    }

    err = vireo_os_atomic_write(out_vdb_path, NULL, raw, (size_t)orig_len, file_mode, 0, 0);
    if (own_raw) free(raw);
    free(buf);
    return err;
}
