#ifndef VIREO_INDEX_H
#define VIREO_INDEX_H

#include "vireodb.h"
#include <stddef.h>
#include <stdint.h>

#define VIREO_IDX_MAGIC   0x58444956u /* "VIDX" LE */
#define VIREO_IDX_VERSION 1u

/* One sparse entry per Record Block inside a .vdb partition */
typedef struct vireo_idx_entry {
    uint64_t block_offset;
    uint32_t block_len;
    uint32_t record_count;
    int64_t  min_ts_ms;
    int64_t  max_ts_ms;
    uint64_t min_seq;
    uint64_t max_seq;
    uint32_t level_mask;
    uint32_t reserved;
    uint64_t device_bloom;     /* 64-bit bloom filter for device_id */
    uint64_t event_bloom;      /* 64-bit bloom filter for event_type */
} vireo_idx_entry_t;

typedef struct vireo_part_index {
    uint64_t part_id;
    uint32_t version;
    vireo_idx_entry_t *entries;
    size_t count;
    size_t cap;
} vireo_part_index_t;

void vireo_bloom_add_u64(uint64_t *bloom, uint64_t h);
int  vireo_bloom_may_contain_u64(uint64_t bloom, uint64_t h);
void vireo_bloom_add_str(uint64_t *bloom, const char *s);
int  vireo_bloom_may_contain_str(uint64_t bloom, const char *s);

void vireo_index_init(vireo_part_index_t *idx, uint64_t part_id);
void vireo_index_free(vireo_part_index_t *idx);
int  vireo_index_add(vireo_part_index_t *idx, const vireo_idx_entry_t *e);

int vireo_index_save(const char *idx_path,
                     const char *tmp_dir,
                     const vireo_part_index_t *idx,
                     uint32_t file_mode);
int vireo_index_load(const char *idx_path, vireo_part_index_t *idx);

#endif /* VIREO_INDEX_H */
