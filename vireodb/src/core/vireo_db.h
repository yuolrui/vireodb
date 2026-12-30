#ifndef VIREO_DB_INTERNAL_H
#define VIREO_DB_INTERNAL_H

#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#include "vireodb.h"
#include "vireo_cache.h"
#include "vireo_index.h"
#include "vireo_manifest.h"
#include "vireo_mem.h"
#include "vireo_os.h"
#include "vireo_wal.h"

#include <pthread.h>

typedef struct vireo_part_slot {
    vireo_part_meta_t meta;
    uint32_t ref_count;
    int write_fd;           /* >= 0 only when ACTIVE and open */
    int deleted_in_mem;     /* tombstoned after physical delete */
    vireo_part_index_t idx; /* cached in-memory index for active/sealed partitions */
    int idx_loaded;
} vireo_part_slot_t;

typedef struct vireo_wbuf_rec {
    uint64_t part_id;
    uint64_t seq;
    int64_t  ts_ms;
    uint8_t  level;
    uint32_t event_type;
    char     device_id[64];
    uint8_t *data;
    size_t   len;
} vireo_wbuf_rec_t;

typedef struct vireo_write_buf {
    vireo_wbuf_rec_t *recs;
    size_t count;
    size_t cap;
    size_t bytes;
    uint64_t last_flush_ms;
    int      has_base;
    uint64_t base_last_seq;
    int64_t  base_last_ts_ms;
    uint8_t  base_last_hash[32];
    char category[VIREO_MAX_CATEGORY_LEN];
    uint64_t part_id;
} vireo_write_buf_t;

typedef struct vireo_fault_state {
    vireo_fault_point_t point;
    uint32_t trigger_after;
    uint32_t counter;
    int fail_err;
} vireo_fault_state_t;

struct vireo_db {
    char root_dir[VIREO_MAX_PATH_LEN];
    char tmp_dir[VIREO_MAX_PATH_LEN];
    vireo_config_t cfg;
    vireo_logger_t logger;
    vireo_mem_tracker_t mem;
    vireo_cache_t cache;
    vireo_file_lock_t flock;
    vireo_wal_t wal;
    vireo_db_meta_t meta;

    pthread_rwlock_t meta_rwlock; /* protects parts[], meta, stats */
    pthread_mutex_t  write_mu;    /* serializes write path */
    pthread_mutex_t  state_mu;    /* serializes _vireo_state CAS/put/del/compact (lock order: state_mu > write_mu > meta_rwlock) */

    vireo_part_slot_t **parts;
    size_t part_count;
    size_t part_cap;

    vireo_write_buf_t *wbufs;
    size_t wbuf_count;
    size_t wbuf_cap;

    uint32_t open_fds;
    int read_only;
    int read_only_degraded;
    int degraded_disk_full;
    int degraded_corrupt;
    int degraded_clock_rollback;
    int degraded_index;
    int hash_chain_enabled;
    int encrypted;

    /* Observability counters */
    uint64_t write_count;
    uint64_t write_bytes;
    uint64_t write_failures;
    uint64_t batch_commits;
    uint64_t fsync_count;
    uint64_t query_count;
    uint64_t query_total_us;
    uint64_t scanned_records;
    uint64_t wal_recovery_count;
    uint64_t corrupt_records;
    uint64_t clock_rollback_warnings;
    uint64_t maint_runs;
    uint64_t maint_deleted_partitions;
    uint64_t maint_archived_partitions;

    /* Optional background flush/maintenance worker */
    pthread_t       bg_thread;
    pthread_mutex_t bg_mu;
    pthread_cond_t  bg_cv;
    int             bg_sync_init;
    int             bg_started;
    int             bg_stop;
    int             bg_paused;

    vireo_fault_state_t fault;
    char last_err[256];
};

/* Internal helpers shared between vireo_db.c, vireo_query.c, vireo_api.c */
void vireo_db_set_error(vireo_db *db, const char *fmt, ...);
int  vireo_db_lock_write(vireo_db *db);
void vireo_db_unlock_write(vireo_db *db);
int  vireo_db_consume_fault(vireo_db *db, vireo_fault_point_t point, int *out_err);

vireo_part_slot_t *vireo_db_find_part_locked(vireo_db *db, uint64_t part_id);
void vireo_db_release_part_ref(vireo_db *db, uint64_t part_id);
int  vireo_db_flush_locked(vireo_db *db, int force_sync);
int  vireo_db_seal_part_locked(vireo_db *db, vireo_part_slot_t *slot);
int  vireo_db_save_manifest_idx_locked(vireo_db *db);
int  vireo_db_delete_part_files_locked(vireo_db *db, vireo_part_slot_t *slot);
int  vireo_db_full_path(vireo_db *db, const char *rel, char *out, size_t out_sz);
int  vireo_db_ensure_part_index(vireo_db *db, vireo_part_slot_t *slot, vireo_part_index_t *out_idx, int *out_used_idx);

/* Internal implementations invoked by vireo_api.c */
int vireo_internal_open(const char *path, const vireo_config_t *config, vireo_db **db_out);
int vireo_internal_close(vireo_db *db);
int vireo_internal_insert_batch(vireo_db *db,
                                const vireo_record_t *records,
                                size_t count,
                                vireo_batch_status_t *statuses,
                                size_t *succeeded);
int vireo_internal_flush(vireo_db *db, int force_sync);
int vireo_internal_rotate(vireo_db *db, const char *category);
int vireo_internal_delete_partition(vireo_db *db, uint64_t part_id);
int vireo_internal_archive_partition(vireo_db *db, uint64_t part_id);
int vireo_internal_rebuild_index(vireo_db *db, uint64_t part_id);
int vireo_internal_run_maintenance(vireo_db *db);
int vireo_internal_set_bg_paused(vireo_db *db, int paused);
int vireo_internal_get_bg_paused(vireo_db *db, int *out_paused);
int vireo_internal_verify_integrity(vireo_db *db, uint64_t part_id, uint64_t *checked, uint64_t *bad);
int vireo_internal_backup(vireo_db *db, const char *dest_dir);
int vireo_internal_rotate_key(vireo_db *db, const vireo_key_t *new_key);

/* Query engine internals */
int vireo_internal_cursor_open(vireo_db *db, const vireo_query_t *query, vireo_cursor **out_cursor);
int vireo_internal_cursor_next(vireo_cursor *cursor, vireo_record_t *out_record, int *has_row);
int vireo_internal_cursor_close(vireo_cursor *cursor);
int vireo_internal_query(vireo_db *db, const vireo_query_t *query, vireo_result_t *result);
int vireo_internal_free_result(vireo_result_t *result);
int vireo_internal_aggregate(vireo_db *db, const vireo_agg_query_t *agg, vireo_agg_result_t *result);
int vireo_internal_free_agg_result(vireo_agg_result_t *result);

#endif /* VIREO_DB_INTERNAL_H */
