#ifndef VIREO_MANIFEST_H
#define VIREO_MANIFEST_H

#include "vireodb.h"
#include <stdint.h>

typedef struct vireo_db_meta {
    uint32_t format_version;
    int64_t  created_ts_ms;
    uint64_t next_part_id;
    uint64_t last_seq;
    int64_t  last_ts_ms;
    uint64_t wal_checkpoint_tx;
    uint32_t wal_active_seg;
    uint8_t  last_hash[32];
    int      has_hash_chain;
    int      is_encrypted;
    uint32_t enc_key_id;
} vireo_db_meta_t;

typedef struct vireo_part_meta {
    uint64_t id;
    char category[VIREO_MAX_CATEGORY_LEN];
    uint32_t format_version;
    vireo_part_state_t state;
    int64_t  created_ts_ms;
    int64_t  sealed_ts_ms;
    int64_t  min_ts_ms;
    int64_t  max_ts_ms;
    uint64_t min_seq;
    uint64_t max_seq;
    uint64_t record_count;
    uint64_t logical_bytes;
    uint64_t physical_bytes;
    uint64_t corrupt_records;
    uint32_t data_crc32;
    uint32_t index_version;
    int      has_index;
    int      index_corrupt;
    int      is_archived;
    char     data_relpath[128];
    char     idx_relpath[128];
    char     archive_relpath[128];
} vireo_part_meta_t;

/* Save/load database-level meta.json atomically with CRC32 + .bak fallback */
int vireo_meta_save(const char *root_dir,
                    const vireo_db_meta_t *meta,
                    uint32_t file_mode,
                    int fault_rename);
int vireo_meta_load(const char *root_dir, vireo_db_meta_t *meta, int *used_backup);

/* Save/load/remove individual partition manifest JSON with CRC32 + .bak fallback */
int vireo_part_meta_save(const char *root_dir,
                         const vireo_part_meta_t *pm,
                         uint32_t file_mode,
                         int fault_rename);
int vireo_part_meta_load(const char *root_dir,
                         uint64_t part_id,
                         vireo_part_meta_t *pm,
                         int *used_backup);
int vireo_part_meta_remove(const char *root_dir, uint64_t part_id);

/* Save/load manifest/partitions.idx */
int vireo_manifest_idx_save(const char *root_dir,
                            const uint64_t *ids,
                            size_t count,
                            uint32_t file_mode,
                            int fault_rename);
int vireo_manifest_idx_load(const char *root_dir,
                            uint64_t **out_ids,
                            size_t *out_count,
                            int *used_backup);

#endif /* VIREO_MANIFEST_H */
