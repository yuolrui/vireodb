#include "vireo_index.h"
#include "vireo_crc.h"
#include "vireo_os.h"

#include <stdlib.h>
#include <string.h>

#define IDX_HDR_SIZE   24u
#define IDX_ENTRY_SIZE 64u

void vireo_bloom_add_u64(uint64_t *bloom, uint64_t h) {
    uint64_t b1 = h & 63u;
    uint64_t b2 = (h >> 17) & 63u;
    *bloom |= (1ULL << b1) | (1ULL << b2);
}

int vireo_bloom_may_contain_u64(uint64_t bloom, uint64_t h) {
    uint64_t b1 = h & 63u;
    uint64_t b2 = (h >> 17) & 63u;
    uint64_t mask = (1ULL << b1) | (1ULL << b2);
    return (bloom & mask) == mask;
}

void vireo_bloom_add_str(uint64_t *bloom, const char *s) {
    if (!s || s[0] == '\0') return;
    vireo_bloom_add_u64(bloom, vireo_fnv1a_64(s, strlen(s)));
}

int vireo_bloom_may_contain_str(uint64_t bloom, const char *s) {
    if (!s || s[0] == '\0') return 1;
    return vireo_bloom_may_contain_u64(bloom, vireo_fnv1a_64(s, strlen(s)));
}

void vireo_index_init(vireo_part_index_t *idx, uint64_t part_id) {
    memset(idx, 0, sizeof(*idx));
    idx->part_id = part_id;
    idx->version = VIREO_IDX_VERSION;
}

void vireo_index_free(vireo_part_index_t *idx) {
    if (!idx) return;
    free(idx->entries);
    memset(idx, 0, sizeof(*idx));
}

int vireo_index_add(vireo_part_index_t *idx, const vireo_idx_entry_t *e) {
    if (!idx || !e) return VIREO_ERR_INVALID_ARG;
    if (idx->count == idx->cap) {
        size_t ncap = idx->cap == 0 ? 32u : idx->cap * 2u;
        vireo_idx_entry_t *np = (vireo_idx_entry_t *)realloc(idx->entries, ncap * sizeof(*np));
        if (!np) return VIREO_ERR_NO_MEMORY;
        idx->entries = np;
        idx->cap = ncap;
    }
    idx->entries[idx->count++] = *e;
    return VIREO_OK;
}

int vireo_index_save(const char *idx_path,
                     const char *tmp_dir,
                     const vireo_part_index_t *idx,
                     uint32_t file_mode) {
    if (!idx_path || !idx) return VIREO_ERR_INVALID_ARG;
    const size_t esz = 72u;
    if (idx->count > (SIZE_MAX - IDX_HDR_SIZE - 4u) / esz) return VIREO_ERR_TOO_LARGE;

    size_t body_len = IDX_HDR_SIZE + idx->count * esz;
    size_t total = body_len + 4u;
    uint8_t *buf = (uint8_t *)malloc(total);
    if (!buf) return VIREO_ERR_NO_MEMORY;

    vireo_put_u32(buf + 0, VIREO_IDX_MAGIC);
    vireo_put_u32(buf + 4, idx->version);
    vireo_put_u64(buf + 8, idx->part_id);
    vireo_put_u32(buf + 16, (uint32_t)idx->count);
    vireo_put_u32(buf + 20, (uint32_t)esz);

    for (size_t i = 0; i < idx->count; i++) {
        uint8_t *p = buf + IDX_HDR_SIZE + i * esz;
        const vireo_idx_entry_t *e = &idx->entries[i];
        vireo_put_u64(p + 0,  e->block_offset);
        vireo_put_u32(p + 8,  e->block_len);
        vireo_put_u32(p + 12, e->record_count);
        vireo_put_u64(p + 16, (uint64_t)e->min_ts_ms);
        vireo_put_u64(p + 24, (uint64_t)e->max_ts_ms);
        vireo_put_u64(p + 32, e->min_seq);
        vireo_put_u64(p + 40, e->max_seq);
        vireo_put_u32(p + 48, e->level_mask);
        vireo_put_u32(p + 52, e->reserved);
        vireo_put_u64(p + 56, e->device_bloom);
        vireo_put_u64(p + 64, e->event_bloom);
    }

    uint32_t crc = vireo_crc32(buf, body_len);
    vireo_put_u32(buf + body_len, crc);
    int err = vireo_os_atomic_write(idx_path, tmp_dir, buf, total, file_mode, 0, 0);
    free(buf);
    return err;
}

int vireo_index_load(const char *idx_path, vireo_part_index_t *idx) {
    if (!idx_path || !idx) return VIREO_ERR_INVALID_ARG;
    memset(idx, 0, sizeof(*idx));

    uint8_t *buf = NULL;
    size_t len = 0;
    int err = vireo_os_read_file_all(idx_path, &buf, &len, 32u * 1024u * 1024u);
    if (err != VIREO_OK) return err;

    if (len < IDX_HDR_SIZE + 4u) { free(buf); return VIREO_ERR_CORRUPT; }
    if (vireo_get_u32(buf + 0) != VIREO_IDX_MAGIC) { free(buf); return VIREO_ERR_CORRUPT; }
    uint32_t ver = vireo_get_u32(buf + 4);
    if (ver == 0 || ver > VIREO_IDX_VERSION) { free(buf); return VIREO_ERR_VERSION_MISMATCH; }
    uint64_t part_id = vireo_get_u64(buf + 8);
    uint32_t count = vireo_get_u32(buf + 16);
    uint32_t esz = vireo_get_u32(buf + 20);
    if (esz != 72u) { free(buf); return VIREO_ERR_CORRUPT; }
    if ((len - IDX_HDR_SIZE - 4u) % esz != 0 ||
        (size_t)count != (len - IDX_HDR_SIZE - 4u) / esz) {
        free(buf);
        return VIREO_ERR_CORRUPT;
    }
    size_t expect_len = len;

    uint32_t ecrc = vireo_get_u32(buf + expect_len - 4u);
    uint32_t acrc = vireo_crc32(buf, expect_len - 4u);
    if (ecrc != acrc) { free(buf); return VIREO_ERR_CHECKSUM; }

    vireo_index_init(idx, part_id);
    idx->version = ver;
    for (uint32_t i = 0; i < count; i++) {
        const uint8_t *p = buf + IDX_HDR_SIZE + (size_t)i * esz;
        vireo_idx_entry_t e;
        memset(&e, 0, sizeof(e));
        e.block_offset = vireo_get_u64(p + 0);
        e.block_len    = vireo_get_u32(p + 8);
        e.record_count = vireo_get_u32(p + 12);
        e.min_ts_ms    = (int64_t)vireo_get_u64(p + 16);
        e.max_ts_ms    = (int64_t)vireo_get_u64(p + 24);
        e.min_seq      = vireo_get_u64(p + 32);
        e.max_seq      = vireo_get_u64(p + 40);
        e.level_mask   = vireo_get_u32(p + 48);
        e.reserved     = vireo_get_u32(p + 52);
        e.device_bloom = vireo_get_u64(p + 56);
        e.event_bloom  = vireo_get_u64(p + 64);
        err = vireo_index_add(idx, &e);
        if (err != VIREO_OK) {
            vireo_index_free(idx);
            free(buf);
            return err;
        }
    }
    free(buf);
    return VIREO_OK;
}
