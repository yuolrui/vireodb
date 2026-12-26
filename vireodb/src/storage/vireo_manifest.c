#define _POSIX_C_SOURCE 200809L

#include "vireo_manifest.h"
#include "vireo_crc.h"
#include "vireo_os.h"

#include <ctype.h>
#include <dirent.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void bytes_to_hex(const uint8_t *in, size_t n, char *out) {
    static const char hex[] = "0123456789abcdef";
    for (size_t i = 0; i < n; i++) {
        out[i * 2]     = hex[(in[i] >> 4) & 0xFu];
        out[i * 2 + 1] = hex[in[i] & 0xFu];
    }
    out[n * 2] = '\0';
}

static int hex_val(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static int hex_to_bytes(const char *hex, uint8_t *out, size_t n) {
    if (!hex || strlen(hex) < n * 2) return 0;
    for (size_t i = 0; i < n; i++) {
        int hi = hex_val(hex[i * 2]);
        int lo = hex_val(hex[i * 2 + 1]);
        if (hi < 0 || lo < 0) return 0;
        out[i] = (uint8_t)((hi << 4) | lo);
    }
    return 1;
}

/* Minimal strict flat-JSON field extractor (no external dependencies). */
static int json_find_value(const char *json, const char *key, const char **val_start) {
    char pat[64];
    int n = snprintf(pat, sizeof(pat), "\"%s\"", key);
    if (n <= 0 || (size_t)n >= sizeof(pat)) return 0;
    const char *p = strstr(json, pat);
    if (!p) return 0;
    p += n;
    while (*p && isspace((unsigned char)*p)) p++;
    if (*p != ':') return 0;
    p++;
    while (*p && isspace((unsigned char)*p)) p++;
    *val_start = p;
    return 1;
}

static int json_get_u64(const char *json, const char *key, uint64_t *out) {
    const char *v = NULL;
    if (!json_find_value(json, key, &v)) return 0;
    char *end = NULL;
    unsigned long long x = strtoull(v, &end, 10);
    if (end == v) return 0;
    *out = (uint64_t)x;
    return 1;
}

static int json_get_i64(const char *json, const char *key, int64_t *out) {
    const char *v = NULL;
    if (!json_find_value(json, key, &v)) return 0;
    char *end = NULL;
    long long x = strtoll(v, &end, 10);
    if (end == v) return 0;
    *out = (int64_t)x;
    return 1;
}

static int json_get_u32(const char *json, const char *key, uint32_t *out) {
    uint64_t tmp = 0;
    if (!json_get_u64(json, key, &tmp)) return 0;
    *out = (uint32_t)tmp;
    return 1;
}

static int json_get_str(const char *json, const char *key, char *out, size_t out_sz) {
    const char *v = NULL;
    if (!json_find_value(json, key, &v)) return 0;
    if (*v != '"') return 0;
    v++;
    size_t i = 0;
    while (*v && *v != '"' && i + 1 < out_sz) {
        if (*v == '\\' && v[1] != '\0') v++;
        out[i++] = *v++;
    }
    if (*v != '"') return 0;
    out[i] = '\0';
    return 1;
}

/* Verify trailing "crc32": <val> over the prefix up to ,"crc32" */
static int verify_json_crc(const char *buf, size_t len) {
    const char *marker = strstr(buf, ",\"crc32\":");
    if (!marker) {
        marker = strstr(buf, "\n  \"crc32\":");
        if (!marker) return 0;
        /* step back before preceding comma */
        const char *comma = marker;
        while (comma > buf && isspace((unsigned char)comma[-1])) comma--;
        if (comma == buf || comma[-1] != ',') return 0;
        uint32_t expect = 0;
        if (!json_get_u32(buf, "crc32", &expect)) return 0;
        size_t prefix_len = (size_t)((comma - 1) - buf);
        uint32_t actual = vireo_crc32(buf, prefix_len);
        (void)len;
        return expect == actual;
    }
    uint32_t expect = 0;
    if (!json_get_u32(buf, "crc32", &expect)) return 0;
    uint32_t actual = vireo_crc32(buf, (size_t)(marker - buf));
    return expect == actual;
}

int vireo_meta_save(const char *root_dir,
                    const vireo_db_meta_t *meta,
                    uint32_t file_mode,
                    int fault_rename) {
    if (!root_dir || !meta) return VIREO_ERR_INVALID_ARG;
    char path[VIREO_MAX_PATH_LEN];
    char tmp_dir[VIREO_MAX_PATH_LEN];
    int err = vireo_os_join_path(path, sizeof(path), root_dir, "meta.json");
    if (err != VIREO_OK) return err;
    err = vireo_os_join_path(tmp_dir, sizeof(tmp_dir), root_dir, "tmp");
    if (err != VIREO_OK) return err;

    char hash_hex[65];
    bytes_to_hex(meta->last_hash, 32, hash_hex);

    char body[1024];
    int blen = snprintf(body, sizeof(body),
        "{\n"
        "  \"format_version\": %u,\n"
        "  \"created_ts_ms\": %lld,\n"
        "  \"next_part_id\": %llu,\n"
        "  \"last_seq\": %llu,\n"
        "  \"last_ts_ms\": %lld,\n"
        "  \"wal_checkpoint_tx\": %llu,\n"
        "  \"wal_active_seg\": %u,\n"
        "  \"has_hash_chain\": %d,\n"
        "  \"is_encrypted\": %d,\n"
        "  \"enc_key_id\": %u,\n"
        "  \"last_hash\": \"%s\"",
        meta->format_version,
        (long long)meta->created_ts_ms,
        (unsigned long long)meta->next_part_id,
        (unsigned long long)meta->last_seq,
        (long long)meta->last_ts_ms,
        (unsigned long long)meta->wal_checkpoint_tx,
        meta->wal_active_seg,
        meta->has_hash_chain,
        meta->is_encrypted,
        meta->enc_key_id,
        hash_hex);
    if (blen < 0 || (size_t)blen >= sizeof(body) - 64) return VIREO_ERR_TOO_LARGE;

    uint32_t crc = vireo_crc32(body, (size_t)blen);
    int total = snprintf(body + blen, sizeof(body) - (size_t)blen,
                         ",\n  \"crc32\": %u\n}\n", crc);
    if (total < 0 || (size_t)(blen + total) >= sizeof(body)) return VIREO_ERR_TOO_LARGE;

    return vireo_os_atomic_write(path, tmp_dir, body, (size_t)(blen + total),
                                 file_mode, 1, fault_rename);
}

static int parse_meta_buf(const char *buf, size_t len, vireo_db_meta_t *meta) {
    if (!verify_json_crc(buf, len)) return VIREO_ERR_CHECKSUM;
    memset(meta, 0, sizeof(*meta));
    if (!json_get_u32(buf, "format_version", &meta->format_version)) return VIREO_ERR_CORRUPT;
    if (meta->format_version == 0 || meta->format_version > VIREO_FORMAT_VERSION) {
        return VIREO_ERR_VERSION_MISMATCH;
    }
    (void)json_get_i64(buf, "created_ts_ms", &meta->created_ts_ms);
    (void)json_get_u64(buf, "next_part_id", &meta->next_part_id);
    (void)json_get_u64(buf, "last_seq", &meta->last_seq);
    (void)json_get_i64(buf, "last_ts_ms", &meta->last_ts_ms);
    (void)json_get_u64(buf, "wal_checkpoint_tx", &meta->wal_checkpoint_tx);
    (void)json_get_u32(buf, "wal_active_seg", &meta->wal_active_seg);
    uint32_t hc = 0;
    (void)json_get_u32(buf, "has_hash_chain", &hc);
    meta->has_hash_chain = (int)hc;
    uint32_t enc = 0;
    (void)json_get_u32(buf, "is_encrypted", &enc);
    meta->is_encrypted = (int)enc;
    (void)json_get_u32(buf, "enc_key_id", &meta->enc_key_id);
    char hex[65];
    if (json_get_str(buf, "last_hash", hex, sizeof(hex))) {
        (void)hex_to_bytes(hex, meta->last_hash, 32);
    }
    if (meta->next_part_id == 0) meta->next_part_id = 1;
    if (meta->wal_active_seg == 0) meta->wal_active_seg = 1;
    return VIREO_OK;
}

int vireo_meta_load(const char *root_dir, vireo_db_meta_t *meta, int *used_backup) {
    if (!root_dir || !meta) return VIREO_ERR_INVALID_ARG;
    if (used_backup) *used_backup = 0;

    char path[VIREO_MAX_PATH_LEN];
    int err = vireo_os_join_path(path, sizeof(path), root_dir, "meta.json");
    if (err != VIREO_OK) return err;

    uint8_t *buf = NULL;
    size_t len = 0;
    err = vireo_os_read_file_all(path, &buf, &len, 65536);
    if (err == VIREO_OK) {
        err = parse_meta_buf((const char *)buf, len, meta);
        free(buf);
        if (err == VIREO_OK || err == VIREO_ERR_VERSION_MISMATCH) return err;
    }

    /* Try .bak fallback */
    char bak[VIREO_MAX_PATH_LEN];
    int n = snprintf(bak, sizeof(bak), "%s.bak", path);
    if (n > 0 && (size_t)n < sizeof(bak)) {
        uint8_t *bbuf = NULL;
        size_t blen = 0;
        int berr = vireo_os_read_file_all(bak, &bbuf, &blen, 65536);
        if (berr == VIREO_OK) {
            berr = parse_meta_buf((const char *)bbuf, blen, meta);
            free(bbuf);
            if (berr == VIREO_OK) {
                if (used_backup) *used_backup = 1;
                return VIREO_OK;
            }
        }
    }
    return err == VIREO_OK ? VIREO_ERR_CORRUPT : err;
}

static int part_meta_path(const char *root_dir, uint64_t part_id, char *out, size_t out_sz) {
    char name[64];
    snprintf(name, sizeof(name), "manifest/partitions/p%06llu.json", (unsigned long long)part_id);
    return vireo_os_join_path(out, out_sz, root_dir, name);
}

int vireo_part_meta_save(const char *root_dir,
                         const vireo_part_meta_t *pm,
                         uint32_t file_mode,
                         int fault_rename) {
    if (!root_dir || !pm) return VIREO_ERR_INVALID_ARG;
    char path[VIREO_MAX_PATH_LEN];
    char tmp_dir[VIREO_MAX_PATH_LEN];
    int err = part_meta_path(root_dir, pm->id, path, sizeof(path));
    if (err != VIREO_OK) return err;
    err = vireo_os_join_path(tmp_dir, sizeof(tmp_dir), root_dir, "tmp");
    if (err != VIREO_OK) return err;

    char body[2048];
    int blen = snprintf(body, sizeof(body),
        "{\n"
        "  \"id\": %llu,\n"
        "  \"category\": \"%s\",\n"
        "  \"format_version\": %u,\n"
        "  \"state\": %u,\n"
        "  \"created_ts_ms\": %lld,\n"
        "  \"sealed_ts_ms\": %lld,\n"
        "  \"min_ts_ms\": %lld,\n"
        "  \"max_ts_ms\": %lld,\n"
        "  \"min_seq\": %llu,\n"
        "  \"max_seq\": %llu,\n"
        "  \"record_count\": %llu,\n"
        "  \"logical_bytes\": %llu,\n"
        "  \"physical_bytes\": %llu,\n"
        "  \"corrupt_records\": %llu,\n"
        "  \"data_crc32\": %u,\n"
        "  \"index_version\": %u,\n"
        "  \"has_index\": %d,\n"
        "  \"index_corrupt\": %d,\n"
        "  \"is_archived\": %d,\n"
        "  \"data_relpath\": \"%s\",\n"
        "  \"idx_relpath\": \"%s\",\n"
        "  \"archive_relpath\": \"%s\"",
        (unsigned long long)pm->id,
        pm->category,
        pm->format_version,
        (unsigned)pm->state,
        (long long)pm->created_ts_ms,
        (long long)pm->sealed_ts_ms,
        (long long)pm->min_ts_ms,
        (long long)pm->max_ts_ms,
        (unsigned long long)pm->min_seq,
        (unsigned long long)pm->max_seq,
        (unsigned long long)pm->record_count,
        (unsigned long long)pm->logical_bytes,
        (unsigned long long)pm->physical_bytes,
        (unsigned long long)pm->corrupt_records,
        pm->data_crc32,
        pm->index_version,
        pm->has_index,
        pm->index_corrupt,
        pm->is_archived,
        pm->data_relpath,
        pm->idx_relpath,
        pm->archive_relpath);
    if (blen < 0 || (size_t)blen >= sizeof(body) - 64) return VIREO_ERR_TOO_LARGE;

    uint32_t crc = vireo_crc32(body, (size_t)blen);
    int total = snprintf(body + blen, sizeof(body) - (size_t)blen,
                         ",\n  \"crc32\": %u\n}\n", crc);
    if (total < 0 || (size_t)(blen + total) >= sizeof(body)) return VIREO_ERR_TOO_LARGE;

    return vireo_os_atomic_write(path, tmp_dir, body, (size_t)(blen + total),
                                 file_mode, 1, fault_rename);
}

static int parse_part_buf(const char *buf, size_t len, vireo_part_meta_t *pm) {
    if (!verify_json_crc(buf, len)) return VIREO_ERR_CHECKSUM;
    memset(pm, 0, sizeof(*pm));
    if (!json_get_u64(buf, "id", &pm->id)) return VIREO_ERR_CORRUPT;
    if (!json_get_str(buf, "category", pm->category, sizeof(pm->category))) return VIREO_ERR_CORRUPT;
    uint32_t st = 0, hi = 0, ic = 0, ia = 0;
    (void)json_get_u32(buf, "format_version", &pm->format_version);
    if (pm->format_version == 0 || pm->format_version > VIREO_FORMAT_VERSION) {
        return VIREO_ERR_VERSION_MISMATCH;
    }
    (void)json_get_u32(buf, "state", &st);
    pm->state = (vireo_part_state_t)st;
    (void)json_get_i64(buf, "created_ts_ms", &pm->created_ts_ms);
    (void)json_get_i64(buf, "sealed_ts_ms", &pm->sealed_ts_ms);
    (void)json_get_i64(buf, "min_ts_ms", &pm->min_ts_ms);
    (void)json_get_i64(buf, "max_ts_ms", &pm->max_ts_ms);
    (void)json_get_u64(buf, "min_seq", &pm->min_seq);
    (void)json_get_u64(buf, "max_seq", &pm->max_seq);
    (void)json_get_u64(buf, "record_count", &pm->record_count);
    (void)json_get_u64(buf, "logical_bytes", &pm->logical_bytes);
    (void)json_get_u64(buf, "physical_bytes", &pm->physical_bytes);
    (void)json_get_u64(buf, "corrupt_records", &pm->corrupt_records);
    (void)json_get_u32(buf, "data_crc32", &pm->data_crc32);
    (void)json_get_u32(buf, "index_version", &pm->index_version);
    (void)json_get_u32(buf, "has_index", &hi);
    (void)json_get_u32(buf, "index_corrupt", &ic);
    (void)json_get_u32(buf, "is_archived", &ia);
    pm->has_index = (int)hi;
    pm->index_corrupt = (int)ic;
    pm->is_archived = (int)ia;
    (void)json_get_str(buf, "data_relpath", pm->data_relpath, sizeof(pm->data_relpath));
    (void)json_get_str(buf, "idx_relpath", pm->idx_relpath, sizeof(pm->idx_relpath));
    (void)json_get_str(buf, "archive_relpath", pm->archive_relpath, sizeof(pm->archive_relpath));
    return VIREO_OK;
}

int vireo_part_meta_load(const char *root_dir,
                         uint64_t part_id,
                         vireo_part_meta_t *pm,
                         int *used_backup) {
    if (!root_dir || !pm) return VIREO_ERR_INVALID_ARG;
    if (used_backup) *used_backup = 0;

    char path[VIREO_MAX_PATH_LEN];
    int err = part_meta_path(root_dir, part_id, path, sizeof(path));
    if (err != VIREO_OK) return err;

    uint8_t *buf = NULL;
    size_t len = 0;
    err = vireo_os_read_file_all(path, &buf, &len, 65536);
    if (err == VIREO_OK) {
        err = parse_part_buf((const char *)buf, len, pm);
        free(buf);
        if (err == VIREO_OK || err == VIREO_ERR_VERSION_MISMATCH) return err;
    }

    char bak[VIREO_MAX_PATH_LEN];
    int n = snprintf(bak, sizeof(bak), "%s.bak", path);
    if (n > 0 && (size_t)n < sizeof(bak)) {
        uint8_t *bbuf = NULL;
        size_t blen = 0;
        int berr = vireo_os_read_file_all(bak, &bbuf, &blen, 65536);
        if (berr == VIREO_OK) {
            berr = parse_part_buf((const char *)bbuf, blen, pm);
            free(bbuf);
            if (berr == VIREO_OK) {
                if (used_backup) *used_backup = 1;
                return VIREO_OK;
            }
        }
    }
    return err == VIREO_OK ? VIREO_ERR_CORRUPT : err;
}

int vireo_part_meta_remove(const char *root_dir, uint64_t part_id) {
    char path[VIREO_MAX_PATH_LEN];
    int err = part_meta_path(root_dir, part_id, path, sizeof(path));
    if (err != VIREO_OK) return err;
    (void)vireo_os_unlink(path);
    char bak[VIREO_MAX_PATH_LEN];
    if (snprintf(bak, sizeof(bak), "%s.bak", path) < (int)sizeof(bak)) {
        (void)vireo_os_unlink(bak);
    }
    char dir[VIREO_MAX_PATH_LEN];
    if (vireo_os_join_path(dir, sizeof(dir), root_dir, "manifest/partitions") == VIREO_OK) {
        (void)vireo_os_fsync_dir(dir);
    }
    return VIREO_OK;
}

int vireo_manifest_idx_save(const char *root_dir,
                            const uint64_t *ids,
                            size_t count,
                            uint32_t file_mode,
                            int fault_rename) {
    if (!root_dir || (count > 0 && !ids)) return VIREO_ERR_INVALID_ARG;
    char path[VIREO_MAX_PATH_LEN];
    char tmp_dir[VIREO_MAX_PATH_LEN];
    int err = vireo_os_join_path(path, sizeof(path), root_dir, "manifest/partitions.idx");
    if (err != VIREO_OK) return err;
    err = vireo_os_join_path(tmp_dir, sizeof(tmp_dir), root_dir, "tmp");
    if (err != VIREO_OK) return err;

    /* Binary format: magic("VPID") + version(u32) + count(u32) + ids[count](u64) + crc32(u32) */
    if (count > UINT32_MAX || count > (SIZE_MAX - 16u) / 8u) {
        return VIREO_ERR_TOO_LARGE;
    }
    size_t body_len = 12u + count * 8u;
    size_t total = body_len + 4u;
    uint8_t *buf = (uint8_t *)malloc(total);
    if (!buf) return VIREO_ERR_NO_MEMORY;
    vireo_put_u32(buf + 0, 0x44495056u); /* "VPID" LE */
    vireo_put_u32(buf + 4, VIREO_FORMAT_VERSION);
    vireo_put_u32(buf + 8, (uint32_t)count);
    for (size_t i = 0; i < count; i++) {
        vireo_put_u64(buf + 12u + i * 8u, ids[i]);
    }
    uint32_t crc = vireo_crc32(buf, body_len);
    vireo_put_u32(buf + body_len, crc);

    err = vireo_os_atomic_write(path, tmp_dir, buf, total, file_mode, 1, fault_rename);
    free(buf);
    return err;
}

static int parse_manifest_idx(const uint8_t *buf, size_t len, uint64_t **out_ids, size_t *out_count) {
    if (len < 16u) return VIREO_ERR_CORRUPT;
    if (vireo_get_u32(buf + 0) != 0x44495056u) return VIREO_ERR_CORRUPT;
    uint32_t ecrc = vireo_get_u32(buf + len - 4u);
    uint32_t acrc = vireo_crc32(buf, len - 4u);
    if (ecrc != acrc) return VIREO_ERR_CHECKSUM;
    uint32_t ver = vireo_get_u32(buf + 4);
    if (ver == 0 || ver > VIREO_FORMAT_VERSION) return VIREO_ERR_VERSION_MISMATCH;
    uint32_t count = vireo_get_u32(buf + 8);
    if ((size_t)count != (len - 16u) / 8u || (len - 16u) % 8u != 0) return VIREO_ERR_CORRUPT;

    uint64_t *ids = NULL;
    if (count > 0) {
        ids = (uint64_t *)malloc((size_t)count * sizeof(uint64_t));
        if (!ids) return VIREO_ERR_NO_MEMORY;
        for (uint32_t i = 0; i < count; i++) {
            ids[i] = vireo_get_u64(buf + 12u + (size_t)i * 8u);
        }
    }
    *out_ids = ids;
    *out_count = count;
    return VIREO_OK;
}

int vireo_manifest_idx_load(const char *root_dir,
                            uint64_t **out_ids,
                            size_t *out_count,
                            int *used_backup) {
    if (!root_dir || !out_ids || !out_count) return VIREO_ERR_INVALID_ARG;
    *out_ids = NULL;
    *out_count = 0;
    if (used_backup) *used_backup = 0;

    char path[VIREO_MAX_PATH_LEN];
    int err = vireo_os_join_path(path, sizeof(path), root_dir, "manifest/partitions.idx");
    if (err != VIREO_OK) return err;

    uint8_t *buf = NULL;
    size_t len = 0;
    err = vireo_os_read_file_all(path, &buf, &len, 4u * 1024u * 1024u);
    if (err == VIREO_OK) {
        err = parse_manifest_idx(buf, len, out_ids, out_count);
        free(buf);
        if (err == VIREO_OK || err == VIREO_ERR_VERSION_MISMATCH) return err;
    }

    char bak[VIREO_MAX_PATH_LEN];
    if (snprintf(bak, sizeof(bak), "%s.bak", path) < (int)sizeof(bak)) {
        uint8_t *bbuf = NULL;
        size_t blen = 0;
        int berr = vireo_os_read_file_all(bak, &bbuf, &blen, 4u * 1024u * 1024u);
        if (berr == VIREO_OK) {
            berr = parse_manifest_idx(bbuf, blen, out_ids, out_count);
            free(bbuf);
            if (berr == VIREO_OK) {
                if (used_backup) *used_backup = 1;
                return VIREO_OK;
            }
        }
    }

    /* Final fallback: scan manifest/partitions/ directory for pXXXXXX.json */
    char pdir[VIREO_MAX_PATH_LEN];
    if (vireo_os_join_path(pdir, sizeof(pdir), root_dir, "manifest/partitions") == VIREO_OK) {
        DIR *d = opendir(pdir);
        if (d) {
            uint64_t *ids = NULL;
            size_t cnt = 0, cap = 0;
            struct dirent *ent;
            while ((ent = readdir(d)) != NULL) {
                unsigned long long id = 0;
                char tail = 0;
                if (ent->d_name[0] == 'p' &&
                    sscanf(ent->d_name, "p%llu.json%c", &id, &tail) == 1 && id > 0) {
                    if (cnt == cap) {
                        size_t ncap = cap == 0 ? 16 : cap * 2;
                        uint64_t *np = (uint64_t *)realloc(ids, ncap * sizeof(uint64_t));
                        if (!np) { free(ids); closedir(d); return VIREO_ERR_NO_MEMORY; }
                        ids = np;
                        cap = ncap;
                    }
                    ids[cnt++] = (uint64_t)id;
                }
            }
            closedir(d);
            /* Insertion sort by ID */
            for (size_t i = 1; i < cnt; i++) {
                uint64_t k = ids[i];
                size_t j = i;
                while (j > 0 && ids[j - 1] > k) { ids[j] = ids[j - 1]; j--; }
                ids[j] = k;
            }
            *out_ids = ids;
            *out_count = cnt;
            if (used_backup) *used_backup = 1;
            return VIREO_OK;
        }
    }
    return err == VIREO_OK ? VIREO_ERR_CORRUPT : err;
}
