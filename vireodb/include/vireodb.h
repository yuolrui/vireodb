#ifndef VIREODB_H
#define VIREODB_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/**
 * @file vireodb.h
 * @brief Public C API for VireoDB - embedded lightweight local storage engine.
 *
 * Thread safety:
 *   - Multiple threads may execute read/query operations concurrently.
 *   - Write operations are serialized internally with bounded lock timeouts.
 *   - Individual vireo_cursor / vireo_result objects are not thread-safe and
 *     must be used and freed by a single thread at a time.
 *   - vireo_open() / vireo_close() must not race with active calls on the same
 *     handle.
 *
 * Memory ownership:
 *   - Input pointers passed to vireo_open/insert/query remain owned by caller.
 *   - Outputs populated by vireo_query(), vireo_aggregate(),
 *     vireo_cursor_next() must be released with vireo_free_result(),
 *     vireo_free_agg_result(), or vireo_cursor_close().
 */

#define VIREO_VERSION_MAJOR 0
#define VIREO_VERSION_MINOR 3
#define VIREO_VERSION_PATCH 0

#define VIREO_FORMAT_VERSION 1

/* Limits */
#define VIREO_MAX_CATEGORY_LEN   32
#define VIREO_MAX_KV_COUNT       32
#define VIREO_MAX_PATH_LEN       512

/* Opaque handles */
typedef struct vireo_db     vireo_db;
typedef struct vireo_cursor vireo_cursor;

/* Error codes */
typedef enum vireo_err {
    VIREO_OK                         = 0,
    VIREO_ERR_INVALID_ARG            = -1,
    VIREO_ERR_NO_MEMORY              = -2,
    VIREO_ERR_NOT_FOUND              = -3,
    VIREO_ERR_PERMISSION             = -4,
    VIREO_ERR_DISK_FULL              = -5,
    VIREO_ERR_CORRUPT                = -6,
    VIREO_ERR_CHECKSUM               = -7,
    VIREO_ERR_LOCK_TIMEOUT           = -8,
    VIREO_ERR_LOCK_BUSY              = -9,
    VIREO_ERR_UNSUPPORTED            = -10,
    VIREO_ERR_TOO_LARGE              = -11,
    VIREO_ERR_IO                     = -12,
    VIREO_ERR_READ_ONLY              = -13,
    VIREO_ERR_PARTITION_DELETED      = -14,
    VIREO_ERR_PARTIAL_FAILURE        = -15,
    VIREO_ERR_LIMIT_REACHED          = -16,
    VIREO_ERR_BAD_STATE              = -17,
    VIREO_ERR_ARCHIVE                = -18,
    VIREO_ERR_VERSION_MISMATCH       = -19,
    VIREO_ERR_AUTH_FAILED            = -20,
    VIREO_ERR_INTERNAL               = -99
} vireo_err_t;

/* Error retryability classification */
typedef enum vireo_err_class {
    VIREO_ERR_CLASS_NONE      = 0,
    VIREO_ERR_CLASS_RETRYABLE = 1,
    VIREO_ERR_CLASS_CALLER    = 2,
    VIREO_ERR_CLASS_FATAL     = 3
} vireo_err_class_t;

/* Durability / sync mode */
typedef enum vireo_sync_mode {
    VIREO_SYNC_FULL   = 0, /* fsync WAL + data + manifest on every commit */
    VIREO_SYNC_BATCH  = 1, /* fsync on batch flush / timeout / close */
    VIREO_SYNC_BUFFER = 2  /* OS page cache only; flush on seal/close/explicit */
} vireo_sync_mode_t;

/* Log levels */
typedef enum vireo_log_level {
    VIREO_LOG_TRACE = 0,
    VIREO_LOG_DEBUG = 1,
    VIREO_LOG_INFO  = 2,
    VIREO_LOG_WARN  = 3,
    VIREO_LOG_ERROR = 4,
    VIREO_LOG_FATAL = 5
} vireo_log_level_t;

/* Partition states */
typedef enum vireo_part_state {
    VIREO_PART_CREATING       = 0,
    VIREO_PART_ACTIVE         = 1,
    VIREO_PART_SEALING        = 2,
    VIREO_PART_SEALED         = 3,
    VIREO_PART_ARCHIVING      = 4,
    VIREO_PART_ARCHIVED       = 5,
    VIREO_PART_PENDING_DELETE = 6,
    VIREO_PART_DELETED        = 7
} vireo_part_state_t;

/* Open flags */
#define VIREO_OPEN_CREATE       (1u << 0)
#define VIREO_OPEN_READ_ONLY    (1u << 1)
#define VIREO_OPEN_SINGLE_PROC  (1u << 2) /* skip cross-process fcntl lock if requested */
#define VIREO_OPEN_SALVAGE_MODE (1u << 3) /* read-only best-effort recovery */
#define VIREO_OPEN_HASH_CHAIN   (1u << 4) /* enable SHA-256 audit hash chain */
#define VIREO_OPEN_STRICT_LOCK  (1u << 5) /* fail if FS does not support reliable flock/fcntl */
#define VIREO_OPEN_ENCRYPTED    (1u << 6) /* enable VireoGuard ChaCha20+HMAC-SHA256 block encryption */

/* Health status */
typedef enum vireo_health_status {
    VIREO_HEALTH_OK       = 0,
    VIREO_HEALTH_DEGRADED = 1, /* e.g., read-only fallback, corrupt records skipped */
    VIREO_HEALTH_CRITICAL = 2
} vireo_health_status_t;

/* Log callback */
typedef void (*vireo_log_fn)(vireo_log_level_t level, const char *msg, void *user_data);

/* Caller-supplied 256-bit key for VireoGuard static encryption */
typedef struct vireo_key {
    uint32_t key_id;
    uint8_t  bytes[32];
} vireo_key_t;

/* Configuration (mirrors vireo.* logical configuration keys) */
typedef struct vireo_config {
    uint32_t open_flags;                 /* vireo.open_flags */
    vireo_sync_mode_t sync_mode;         /* vireo.sync_mode */
    vireo_log_level_t log_level;         /* vireo.log_level */
    vireo_log_fn log_cb;                 /* optional custom logger */
    void *log_user_data;

    /* Resource limits (0 means library default) */
    size_t max_memory_bytes;             /* vireo.max_memory_bytes (default 16 MiB) */
    size_t page_cache_bytes;             /* vireo.page_cache_bytes (default 4 MiB) */
    size_t write_buffer_bytes;           /* vireo.write_buffer_bytes (default 512 KiB) */
    uint64_t max_file_bytes;             /* vireo.max_file_bytes (default 64 MiB) */
    uint32_t max_partitions;             /* vireo.max_partitions (default 256) */
    uint32_t max_open_fds;               /* vireo.max_open_fds (default 32) */
    size_t max_result_bytes;             /* vireo.max_result_bytes (default 1 MiB) */
    uint32_t max_record_bytes;           /* vireo.max_record_bytes (default 64 KiB) */
    uint32_t max_batch_records;          /* vireo.max_batch_records (default 1024) */
    uint64_t flush_interval_ms;          /* vireo.flush_interval_ms (default 1000 ms) */
    uint64_t min_free_disk_bytes;        /* vireo.min_free_disk_bytes (default 1 MiB) */

    /* Partition rolling & retention */
    uint64_t partition_window_sec;       /* vireo.partition_window_sec (default 3600 s) */
    uint64_t partition_max_records;      /* vireo.partition_max_records (default 100000) */
    uint64_t retention_sec;              /* vireo.retention_sec (0 = never expire) */
    uint64_t archive_after_sec;          /* vireo.archive_after_sec (0 = disabled) */
    uint64_t archive_retention_sec;      /* vireo.archive_retention_sec (0 = never expire) */
    uint64_t clock_rollback_margin_sec;  /* vireo.clock_rollback_margin_sec (default 300 s) */

    /* WAL settings */
    uint64_t wal_max_segment_bytes;      /* vireo.wal_max_segment_bytes (default 4 MiB) */
    uint32_t wal_max_segments;           /* vireo.wal_max_segments (default 8) */

    /* Indexing */
    uint32_t sparse_index_interval;      /* vireo.sparse_index_interval (default 64 records) */
    int enable_field_index;              /* vireo.enable_field_index (default 1) */

    /* Locking & maintenance budgets */
    uint32_t lock_timeout_ms;            /* vireo.lock_timeout_ms (default 5000 ms) */
    uint64_t maint_max_io_bytes;         /* vireo.maint_max_io_bytes (default 8 MiB/run) */
    uint32_t maint_max_partitions;       /* vireo.maint_max_partitions (default 4/run) */
    uint64_t maint_max_duration_ms;      /* vireo.maint_max_duration_ms (default 200 ms/run) */
    uint32_t file_mode;                  /* vireo.file_mode (default 0600) */
    uint32_t dir_mode;                   /* vireo.dir_mode (default 0700) */

    /* Optional VireoGuard static encryption key (never persisted to disk or logs) */
    int has_encryption_key;
    vireo_key_t encryption_key;

    /* Optional built-in background worker (0/0 = disabled, manual calls only) */
    uint32_t bg_maint_interval_ms;       /* vireo.bg_maint_interval_ms (default 0) */
    int bg_auto_flush;                   /* vireo.bg_auto_flush (default 0) */

    /* Optional rotating database self-log file (NULL = disabled) */
    const char *log_file_path;           /* vireo.log_file_path */
    uint64_t log_max_bytes;              /* vireo.log_max_bytes (default 256 KiB) */
    uint32_t log_max_files;              /* vireo.log_max_files (default 3, max 16) */
    uint64_t log_rate_window_ms;         /* vireo.log_rate_window_ms (default 200 ms) */
} vireo_config_t;

/* Extensible key-value value types */
typedef enum vireo_val_type {
    VIREO_VAL_INT64  = 1,
    VIREO_VAL_UINT64 = 2,
    VIREO_VAL_DOUBLE = 3,
    VIREO_VAL_STRING = 4,
    VIREO_VAL_BYTES  = 5
} vireo_val_type_t;

typedef struct vireo_kv {
    const char *key;
    uint32_t key_len;
    vireo_val_type_t type;
    int64_t i64;
    uint64_t u64;
    double f64;
    const uint8_t *data; /* used for STRING (no NUL requirement) and BYTES */
    uint32_t data_len;
} vireo_kv_t;

/* Structured log/event/metric record */
typedef struct vireo_record {
    uint64_t seq;          /* assigned monotonically on insert if 0 */
    int64_t  ts_ms;        /* UTC epoch milliseconds (assigned if 0) */
    const char *category;  /* e.g. "audit", "events", "metrics" (default "audit") */
    uint8_t  level;        /* vireo_log_level_t */
    uint8_t  reserved[3];
    uint32_t event_type;

    const char *device_id;
    const char *src_ip;
    const char *dst_ip;
    const char *action;
    const char *policy;
    const char *result;
    const char *user;
    const char *session_id;
    const char *request_id;
    const char *message;
    uint32_t message_len;  /* if 0 and message != NULL, strlen(message) is used */

    const vireo_kv_t *extras;
    uint16_t extra_count;

    /* Optional caller-supplied idempotency key (0 = none) */
    uint64_t idempotency_key;

    /* Populated on read if hash chain was stored */
    uint8_t prev_hash[32];
    uint8_t record_hash[32];
    uint8_t has_hash;

    /* Raw unknown extension TLV bytes preserved across format versions */
    const uint8_t *unknown_tlv;
    uint32_t unknown_tlv_len;

    /* Internal ownership buffer used by returned query results */
    void *_arena;
} vireo_record_t;

/* Per-record batch write status */
typedef struct vireo_batch_status {
    int err;
    uint64_t seq;
    uint64_t partition_id;
} vireo_batch_status_t;

/* Sort order */
typedef enum vireo_sort_order {
    VIREO_SORT_ASC  = 0, /* oldest first (ts_ms, seq) */
    VIREO_SORT_DESC = 1  /* newest first (ts_ms, seq) */
} vireo_sort_order_t;

/* Query filter & pagination */
typedef struct vireo_query {
    const char *category;      /* NULL = all categories */
    int64_t start_ts_ms;       /* inclusive if != 0 */
    int64_t end_ts_ms;         /* inclusive if != 0 */
    int has_start_ts;
    int has_end_ts;

    const char *device_id;     /* exact match if != NULL */
    int has_event_type;
    uint32_t event_type;
    uint32_t level_mask;       /* bit (1u << level); 0 = all levels */
    int has_min_level;
    uint8_t min_level;
    int has_max_level;
    uint8_t max_level;

    const char *src_ip;
    const char *dst_ip;
    const char *action;
    const char *policy;
    const char *result;
    const char *user;
    const char *session_id;
    const char *request_id;
    const char *keyword;       /* simple substring match against message */

    /* Optional KV equality or numeric range filter */
    const char *kv_key;
    int kv_has_eq_str;
    const char *kv_eq_str;
    int kv_has_min_i64;
    int64_t kv_min_i64;
    int kv_has_max_i64;
    int64_t kv_max_i64;

    vireo_sort_order_t order;
    uint64_t offset;           /* skip first N matching rows (simple pagination) */
    uint32_t limit;            /* max rows returned (0 = library default page size) */
    int include_archived;      /* 1 = transparently decompress archived partitions */

    /* Optional opaque snapshot cursor token from previous page */
    uint64_t cursor_part_id;
    uint64_t cursor_offset;
    uint64_t cursor_seq;
    int use_cursor;
} vireo_query_t;

/* Query result page */
typedef struct vireo_result {
    vireo_record_t *records;
    size_t count;
    size_t capacity;
    uint64_t scanned_records;
    uint64_t pruned_partitions;
    uint64_t skipped_corrupt;
    int has_more;

    /* Token for fetching next page cleanly bound to snapshot */
    uint64_t next_part_id;
    uint64_t next_offset;
    uint64_t next_seq;
    uint64_t snapshot_seq;
    void *_internal;
} vireo_result_t;

/* Aggregation dimension */
typedef enum vireo_agg_group_by {
    VIREO_GROUP_NONE       = 0,
    VIREO_GROUP_TIME       = 1,
    VIREO_GROUP_EVENT_TYPE = 2,
    VIREO_GROUP_LEVEL      = 3,
    VIREO_GROUP_DEVICE_ID  = 4
} vireo_agg_group_by_t;

typedef struct vireo_agg_query {
    vireo_query_t filter;
    vireo_agg_group_by_t group_by;
    uint64_t bucket_ms; /* used when group_by == VIREO_GROUP_TIME */
} vireo_agg_query_t;

typedef struct vireo_agg_bucket {
    int64_t  bucket_ts_ms;
    uint32_t event_type;
    uint8_t  level;
    char     key[64];
    uint64_t count;
    uint64_t bytes;
} vireo_agg_bucket_t;

typedef struct vireo_agg_result {
    vireo_agg_bucket_t *buckets;
    size_t count;
    uint64_t total_count;
    uint64_t scanned_records;
    uint64_t skipped_corrupt;
} vireo_agg_result_t;

/* Partition metadata info exposed to callers */
typedef struct vireo_partition_info {
    uint64_t id;
    char category[VIREO_MAX_CATEGORY_LEN];
    vireo_part_state_t state;
    int64_t min_ts_ms;
    int64_t max_ts_ms;
    int64_t created_ts_ms;
    int64_t sealed_ts_ms;
    uint64_t min_seq;
    uint64_t max_seq;
    uint64_t record_count;
    uint64_t logical_bytes;
    uint64_t physical_bytes;
    uint32_t data_crc32;
    uint32_t ref_count;
    int has_index;
    int index_corrupt;
    int is_archived;
    uint64_t corrupt_records;
} vireo_partition_info_t;

/* Runtime metrics & observability */
typedef struct vireo_stats {
    uint64_t write_count;
    uint64_t write_bytes;
    uint64_t write_failures;
    uint64_t batch_commits;
    uint64_t fsync_count;

    uint64_t query_count;
    uint64_t query_total_us;
    uint64_t scanned_records;

    uint64_t cache_hits;
    uint64_t cache_misses;
    uint64_t cache_bytes_used;

    uint32_t partition_count;
    uint32_t active_partitions;
    uint32_t sealed_partitions;
    uint32_t archived_partitions;
    uint32_t pending_delete_partitions;
    uint64_t total_data_bytes;
    uint64_t total_archive_bytes;
    uint64_t disk_free_bytes;

    uint64_t wal_bytes;
    uint64_t wal_recovery_count;
    uint64_t corrupt_records;
    uint64_t clock_rollback_warnings;

    size_t   memory_used_bytes;
    size_t   memory_peak_bytes;
    size_t   memory_limit_bytes;
    uint32_t open_fds;
    uint32_t open_fd_limit;

    uint64_t maint_runs;
    uint64_t maint_deleted_partitions;
    uint64_t maint_archived_partitions;
    uint64_t last_seq;
    int read_only_degraded;
} vireo_stats_t;

typedef struct vireo_health {
    vireo_health_status_t status;
    int read_only;
    int degraded_disk_full;
    int degraded_corrupt;
    int degraded_clock_rollback;
    int degraded_index;
    int lock_supported;
    char detail[256];
} vireo_health_t;

/* Fault injection hooks (for deterministic testing; compiled in, inactive by default) */
typedef enum vireo_fault_point {
    VIREO_FAULT_NONE             = 0,
    VIREO_FAULT_ALLOC_FAIL       = 1,
    VIREO_FAULT_WAL_WRITE_FAIL   = 2,
    VIREO_FAULT_WAL_FSYNC_FAIL   = 3,
    VIREO_FAULT_DATA_WRITE_FAIL  = 4,
    VIREO_FAULT_DATA_PARTIAL     = 5,
    VIREO_FAULT_DATA_FSYNC_FAIL  = 6,
    VIREO_FAULT_MANIFEST_RENAME  = 7,
    VIREO_FAULT_DISK_FULL        = 8,
    VIREO_FAULT_DELETE_CRASH     = 9,
    VIREO_FAULT_REKEY_CRASH      = 10
} vireo_fault_point_t;

/* ---------------- Public API ---------------- */

/** Initialize config with safe embedded defaults. */
void vireo_config_init(vireo_config_t *config);

/** Return human-readable error message for an error code. */
const char *vireo_strerror(int err);

/** Classify whether an error is retryable, caller bug, or fatal. */
vireo_err_class_t vireo_error_class(int err);

/** Return library version string (e.g. "0.3.0"). */
const char *vireo_version(void);

/**
 * Open or create a VireoDB directory.
 * Performs lock acquisition, metadata validation, WAL recovery, tmp cleanup,
 * and pending-delete completion.
 * Blocking: yes (disk recovery IO).
 */
int vireo_open(const char *path, const vireo_config_t *config, vireo_db **db);

/**
 * Flush buffers, persist manifest, release locks, and close database.
 * Blocking: yes (fsync). Safe to call with NULL.
 */
int vireo_close(vireo_db *db);

/**
 * Insert a single record.
 * Thread-safe (serialized write lock with timeout).
 * If out_seq != NULL, receives assigned monotonic sequence number.
 */
int vireo_insert(vireo_db *db, const vireo_record_t *record);
int vireo_insert_ex(vireo_db *db, const vireo_record_t *record, uint64_t *out_seq);

/**
 * Insert a batch of records.
 * Populates per-record status array if statuses != NULL.
 * Returns VIREO_OK if all succeeded, VIREO_ERR_PARTIAL_FAILURE if some failed,
 * or another error if the batch could not start.
 */
int vireo_insert_batch(vireo_db *db,
                       const vireo_record_t *records,
                       size_t count,
                       vireo_batch_status_t *statuses,
                       size_t *succeeded);

/** Flush pending write buffer and WAL according to sync_mode (or full fsync if force_sync != 0). */
int vireo_flush(vireo_db *db, int force_sync);

/** Force-seal the active partition for a category (or all categories if category == NULL). */
int vireo_rotate(vireo_db *db, const char *category);

/**
 * Execute a bounded page query and materialize up to query->limit records.
 * Caller must release result with vireo_free_result().
 */
int vireo_query(vireo_db *db, const vireo_query_t *query, vireo_result_t *result);

/** Release memory allocated by vireo_query(). */
int vireo_free_result(vireo_result_t *result);

/**
 * Streaming cursor API: reads matching records one at a time without loading
 * all matches into memory. Caller must call vireo_cursor_close().
 */
int vireo_cursor_open(vireo_db *db, const vireo_query_t *query, vireo_cursor **cursor);
int vireo_cursor_next(vireo_cursor *cursor, vireo_record_t *out_record, int *has_row);
int vireo_cursor_close(vireo_cursor *cursor);

/**
 * Aggregate counts and byte totals matching query filter.
 * Caller must release result with vireo_free_agg_result().
 */
int vireo_aggregate(vireo_db *db, const vireo_agg_query_t *agg, vireo_agg_result_t *result);
int vireo_free_agg_result(vireo_agg_result_t *result);

/**
 * Convenience helper: query most recent N records for a category (or all).
 */
int vireo_query_recent(vireo_db *db, const char *category, uint32_t n, vireo_result_t *result);

/** List partitions (up to max_count). Returns actual count via out_count. */
int vireo_list_partitions(vireo_db *db,
                          vireo_partition_info_t *out,
                          size_t max_count,
                          size_t *out_count);

/** Mark a sealed partition for deletion and delete files once ref_count == 0. */
int vireo_delete_partition(vireo_db *db, uint64_t partition_id);

/** Archive (compress) a sealed partition into archive/<category>/. */
int vireo_archive_partition(vireo_db *db, uint64_t partition_id);

/** Rebuild sidecar index for a partition (or all non-archived partitions if id == 0). */
int vireo_rebuild_index(vireo_db *db, uint64_t partition_id);

/**
 * Run one rate-limited maintenance cycle (expiration delete, archiving, tmp cleanup).
 * Respects maint_max_io_bytes, maint_max_partitions, and maint_max_duration_ms.
 */
int vireo_run_maintenance(vireo_db *db);

/** Pause or resume the optional built-in background maintenance/flush thread. */
int vireo_set_bg_paused(vireo_db *db, int paused);
int vireo_get_bg_paused(vireo_db *db, int *out_paused);

/** Verify SHA-256 audit hash chain integrity for a partition (or 0 for all). */
int vireo_verify_integrity(vireo_db *db, uint64_t partition_id, uint64_t *checked, uint64_t *bad);

/** Create a consistent online backup copy of the database into dest_dir. */
int vireo_backup(vireo_db *db, const char *dest_dir);

/** Retrieve runtime metrics snapshot. */
int vireo_get_stats(vireo_db *db, vireo_stats_t *stats);

/** Retrieve database health check snapshot. */
int vireo_get_health(vireo_db *db, vireo_health_t *health);

/** Retrieve last error detail message associated with this handle (or global if NULL). */
const char *vireo_last_error(vireo_db *db);

/** Inject a deterministic fault for testing (trigger_after == 0 disables). */
int vireo_test_set_fault(vireo_db *db, vireo_fault_point_t point, uint32_t trigger_after, int fail_err);

/* ---------------- Stage 5: VireoGuard (Encryption & Integrity) ---------------- */

/** Securely wipe sensitive key material from memory. */
void vireo_guard_zeroize(void *ptr, size_t len);

/** Compute RFC 2104 HMAC-SHA256 tag. */
int vireo_guard_hmac_sha256(const uint8_t *key,
                            size_t key_len,
                            const uint8_t *data,
                            size_t data_len,
                            uint8_t out[32]);

/**
 * Encrypt plaintext using ChaCha20 + HMAC-SHA256 (Encrypt-then-MAC).
 * Caller must free *out_buf with free().
 */
int vireo_guard_encrypt(const vireo_key_t *key,
                        const uint8_t nonce[12],
                        const uint8_t *aad,
                        size_t aad_len,
                        const uint8_t *plain,
                        size_t len,
                        uint8_t **out_buf,
                        size_t *out_len);

/**
 * Authenticate and decrypt an envelope produced by vireo_guard_encrypt().
 * Returns VIREO_ERR_AUTH_FAILED if key_id mismatch or HMAC tag fails.
 */
int vireo_guard_decrypt(const vireo_key_t *key,
                        const uint8_t *cipher,
                        size_t cipher_len,
                        const uint8_t *aad,
                        size_t aad_len,
                        uint8_t **out_plain,
                        size_t *out_len);

/**
 * Atomically rotate the encryption key of an open encrypted database.
 * Stages re-encrypted partitions and archives in tmp/ before committing,
 * updates meta.json enc_key_id, rotates WAL, and zeroizes old key material.
 */
int vireo_rotate_key(vireo_db *db, const vireo_key_t *new_key);

/* ---------------- Stage 5: VireoSync (Offline Delta Bundles) ---------------- */

typedef struct vireo_sync_stats {
    uint64_t exported;
    uint64_t imported;
    uint64_t skipped_dup;
    uint64_t failed;
    uint64_t max_seq;
    uint64_t bundle_bytes;
    int      is_signed;
    uint32_t sign_key_id;
} vireo_sync_stats_t;

/** Export records with seq > since_seq into a CRC32/SHA-256 verified .vsync bundle. */
int vireo_sync_export(vireo_db *db,
                      const char *category,
                      uint64_t since_seq,
                      const char *bundle_path,
                      vireo_sync_stats_t *stats);

/** Export records with seq > since_seq into an HMAC-SHA256 signed .vsync v2 bundle. */
int vireo_sync_export_signed(vireo_db *db,
                             const char *category,
                             uint64_t since_seq,
                             const char *bundle_path,
                             const vireo_key_t *sign_key,
                             vireo_sync_stats_t *stats);

/** Idempotently import records from a .vsync bundle (deduplicated by idempotency_key/seq). */
int vireo_sync_import(vireo_db *db,
                      const char *bundle_path,
                      vireo_sync_stats_t *stats);

/** Verify HMAC-SHA256 signature (rejects unsigned downgrade) and idempotently import a signed .vsync bundle. */
int vireo_sync_import_signed(vireo_db *db,
                             const char *bundle_path,
                             const vireo_key_t *sign_key,
                             vireo_sync_stats_t *stats);

/** Validate a .vsync bundle header, SHA-256 digest, and record CRC32 without importing. */
int vireo_sync_verify(const char *bundle_path, vireo_sync_stats_t *stats);

/** Validate a signed .vsync v2 bundle header, HMAC-SHA256 tag, and record CRC32 without importing. */
int vireo_sync_verify_signed(const char *bundle_path,
                             const vireo_key_t *sign_key,
                             vireo_sync_stats_t *stats);

/* ---------------- Stage 5: Upgrade & Migration Safety ---------------- */

typedef struct vireo_upgrade_report {
    uint32_t db_format_version;
    uint32_t lib_format_version;
    int      compatible;
    int      needs_migration;
    int      is_encrypted;
    uint32_t enc_key_id;
    uint32_t partition_count;
    uint32_t corrupt_manifests;
    uint64_t total_bytes;
    char     detail[256];
} vireo_upgrade_report_t;

/** Inspect an offline or open DB directory for version compatibility and upgrade readiness. */
int vireo_check_upgrade(const char *db_path, vireo_upgrade_report_t *report);

/** Atomically snapshot meta.json and manifest/ into dest_dir before any upgrade or migration. */
int vireo_backup_metadata(vireo_db *db, const char *dest_dir);

/**
 * Safely migrate/normalize an offline DB directory metadata after snapshotting
 * metadata into backup_dir. Refuses future/incompatible format versions and
 * rolls back meta.json from backup_dir on write failure.
 */
int vireo_migrate_db(const char *db_path,
                     const char *backup_dir,
                     vireo_upgrade_report_t *report);

/* ---------------- Optional Lightweight Parameterized SQL Subset ---------------- */

typedef enum vireo_sql_param_type {
    VIREO_SQL_PARAM_NULL   = 0,
    VIREO_SQL_PARAM_INT64  = 1,
    VIREO_SQL_PARAM_UINT64 = 2,
    VIREO_SQL_PARAM_STRING = 3
} vireo_sql_param_type_t;

typedef struct vireo_sql_param {
    vireo_sql_param_type_t type;
    int64_t  i64;
    uint64_t u64;
    const char *str; /* NUL-terminated when type == VIREO_SQL_PARAM_STRING */
} vireo_sql_param_t;

typedef enum vireo_sql_result_kind {
    VIREO_SQL_RES_ROWS   = 1,
    VIREO_SQL_RES_AGG    = 2,
    VIREO_SQL_RES_INSERT = 3
} vireo_sql_result_kind_t;

typedef struct vireo_sql_result {
    vireo_sql_result_kind_t kind;
    vireo_result_t rows;
    vireo_agg_result_t agg;
    uint64_t inserted_seq;
} vireo_sql_result_t;

/**
 * Execute a single-category, parameterized SQL subset statement over VireoDB.
 * Supports:
 *   - SELECT (* | col list | COUNT(*) | <group_col>, COUNT(*)) FROM <cat|*>
 *     [WHERE <AND-predicates, LIKE '%kw%'>]
 *     [GROUP BY event_type | level | device_id | time_bucket(<ms>)]
 *     [ORDER BY ts_ms|seq [ASC|DESC]] [LIMIT <n>] [OFFSET <m>]
 *   - INSERT INTO <category> (<cols>) VALUES (<vals>)
 * Rejects JOIN, UNION, subqueries, OR, DDL, DELETE/UPDATE, comments, and
 * multi-statement inputs. Caller must release *out via vireo_sql_free_result().
 */
int vireo_sql_exec(vireo_db *db,
                   const char *sql,
                   const vireo_sql_param_t *params,
                   size_t param_count,
                   vireo_sql_result_t *out);

/** Release resources allocated by vireo_sql_exec() or vireo_ipc_client_sql(). */
int vireo_sql_free_result(vireo_sql_result_t *res);

/* ---------------- Append-Only Versioned State (Key-Value Put/Get/Delete/List) ---------------- */

#define VIREO_STATE_CATEGORY    "_vireo_state"
#define VIREO_STATE_MAX_KEY_LEN 256u
#define VIREO_STATE_MAX_VAL_LEN 16384u

typedef struct vireo_state_entry {
    char    *key;
    char    *value;
    uint64_t seq;
    int64_t  ts_ms;
} vireo_state_entry_t;

typedef struct vireo_state_list {
    vireo_state_entry_t *entries;
    size_t count;
} vireo_state_list_t;

/**
 * Append a new version for key (create or update) in the reserved append-only
 * "_vireo_state" category. Preserves WAL durability, encryption, and hash chain.
 */
int vireo_state_put(vireo_db *db, const char *key, const char *value, uint64_t *out_seq);

/**
 * Optimistic compare-and-swap state update serialized under db->state_mu.
 * When expected_seq == 0, succeeds only if key is absent or deleted.
 * When expected_seq > 0, succeeds only if key's current live version seq matches.
 * Returns VIREO_ERR_BAD_STATE on version mismatch.
 */
int vireo_state_put_if_seq(vireo_db *db,
                           const char *key,
                           const char *value,
                           uint64_t expected_seq,
                           uint64_t *out_seq);

/** Retrieve the latest live version for key; returns VIREO_ERR_NOT_FOUND if absent or deleted. */
int vireo_state_get(vireo_db *db, const char *key, vireo_state_entry_t *out);

/** Append a tombstone record deleting key without mutating prior history. */
int vireo_state_delete(vireo_db *db, const char *key, uint64_t *out_seq);

/**
 * List latest live entries matching optional key prefix (newest first).
 * If limit == 0, defaults to 1024 entries.
 */
int vireo_state_list(vireo_db *db, const char *prefix, uint32_t limit, vireo_state_list_t *out);

/**
 * Compact "_vireo_state" by sealing existing state partitions, durably writing
 * a fresh checkpoint of all live entries, and (when hash chain is disabled)
 * deleting superseded state partitions to reclaim space.
 */
int vireo_state_compact(vireo_db *db, uint64_t *out_kept, uint64_t *out_reclaimed_parts);

/** Release resources allocated by vireo_state_get() or vireo_ipc_*_state_get(). */
int vireo_state_free_entry(vireo_state_entry_t *entry);

/** Release resources allocated by vireo_state_list() or vireo_ipc_*_state_list(). */
int vireo_state_free_list(vireo_state_list_t *list);

/* ---------------- Stage 5: Local Controlled UDS IPC ---------------- */

#define VIREO_IPC_MAX_MSG_LEN      (256u * 1024u)
#define VIREO_IPC_MAX_ALLOWED_UIDS 8u

typedef struct vireo_ipc_server vireo_ipc_server;

typedef struct vireo_ipc_config {
    uint32_t socket_mode;   /* default 0600 */
    uint32_t max_clients;   /* default 8 */
    uint32_t max_msg_bytes; /* default 65536 (capped at VIREO_IPC_MAX_MSG_LEN) */
    uint32_t allowed_uid;   /* enforced when restrict_uid != 0 and allowed_uid_count == 0 */
    int      restrict_uid;  /* 1 = allow only allowed_uid / allowed_uids[] via SO_PEERCRED */
    uint32_t allowed_uids[VIREO_IPC_MAX_ALLOWED_UIDS]; /* optional multi-UID allowlist */
    uint32_t allowed_uid_count; /* count of valid entries in allowed_uids[] (0..8) */
} vireo_ipc_config_t;

/**
 * Start a local Unix Domain Socket server (AF_UNIX only; NO TCP/UDP listening).
 * Enforces socket permissions, peer UID check, bounded message size and clients.
 */
int vireo_ipc_server_start(vireo_db *db,
                           const char *socket_path,
                           const vireo_ipc_config_t *cfg,
                           vireo_ipc_server **out_srv);

/** Stop IPC server, join worker thread, and unlink socket file. */
int vireo_ipc_server_stop(vireo_ipc_server *srv);

/** Local UDS IPC client helpers. */
int vireo_ipc_client_ping(const char *socket_path, char *out_ver, size_t ver_sz);
int vireo_ipc_client_insert(const char *socket_path, const vireo_record_t *rec, uint64_t *out_seq);
int vireo_ipc_client_query_recent(const char *socket_path,
                                  const char *category,
                                  uint32_t n,
                                  vireo_result_t *result);
int vireo_ipc_client_query(const char *socket_path,
                           const vireo_query_t *query,
                           vireo_result_t *result);
int vireo_ipc_client_aggregate(const char *socket_path,
                               const vireo_agg_query_t *agg,
                               vireo_agg_result_t *result);
int vireo_ipc_client_sql(const char *socket_path,
                         const char *sql,
                         const vireo_sql_param_t *params,
                         size_t param_count,
                         vireo_sql_result_t *out);
int vireo_ipc_client_stats(const char *socket_path, vireo_stats_t *stats);
int vireo_ipc_client_health(const char *socket_path, vireo_health_t *health);
int vireo_ipc_client_state_put(const char *socket_path, const char *key, const char *value, uint64_t *out_seq);
int vireo_ipc_client_state_cas_put(const char *socket_path, const char *key, const char *value, uint64_t expected_seq, uint64_t *out_seq);
int vireo_ipc_client_state_get(const char *socket_path, const char *key, vireo_state_entry_t *out);
int vireo_ipc_client_state_delete(const char *socket_path, const char *key, uint64_t *out_seq);
int vireo_ipc_client_state_list(const char *socket_path, const char *prefix, uint32_t limit, vireo_state_list_t *out);
int vireo_ipc_client_state_compact(const char *socket_path, uint64_t *out_kept, uint64_t *out_reclaimed_parts);
int vireo_ipc_client_flush(const char *socket_path, int force_sync);
int vireo_ipc_client_maint(const char *socket_path);
int vireo_ipc_client_backup(const char *socket_path, const char *dest_dir);

/** Persistent keep-alive UDS IPC client connection (reuse across multiple RPCs). */
typedef struct vireo_ipc_conn vireo_ipc_conn;

int vireo_ipc_connect(const char *socket_path, uint32_t timeout_ms, vireo_ipc_conn **out_conn);
int vireo_ipc_close(vireo_ipc_conn *conn);
int vireo_ipc_conn_ping(vireo_ipc_conn *conn, char *out_ver, size_t ver_sz);
int vireo_ipc_conn_insert(vireo_ipc_conn *conn, const vireo_record_t *rec, uint64_t *out_seq);
int vireo_ipc_conn_query_recent(vireo_ipc_conn *conn,
                                const char *category,
                                uint32_t n,
                                vireo_result_t *result);
int vireo_ipc_conn_query(vireo_ipc_conn *conn,
                         const vireo_query_t *query,
                         vireo_result_t *result);
int vireo_ipc_conn_aggregate(vireo_ipc_conn *conn,
                             const vireo_agg_query_t *agg,
                             vireo_agg_result_t *result);
int vireo_ipc_conn_sql(vireo_ipc_conn *conn,
                       const char *sql,
                       const vireo_sql_param_t *params,
                       size_t param_count,
                       vireo_sql_result_t *out);
int vireo_ipc_conn_stats(vireo_ipc_conn *conn, vireo_stats_t *stats);
int vireo_ipc_conn_health(vireo_ipc_conn *conn, vireo_health_t *health);
int vireo_ipc_conn_state_put(vireo_ipc_conn *conn, const char *key, const char *value, uint64_t *out_seq);
int vireo_ipc_conn_state_cas_put(vireo_ipc_conn *conn, const char *key, const char *value, uint64_t expected_seq, uint64_t *out_seq);
int vireo_ipc_conn_state_get(vireo_ipc_conn *conn, const char *key, vireo_state_entry_t *out);
int vireo_ipc_conn_state_delete(vireo_ipc_conn *conn, const char *key, uint64_t *out_seq);
int vireo_ipc_conn_state_list(vireo_ipc_conn *conn, const char *prefix, uint32_t limit, vireo_state_list_t *out);
int vireo_ipc_conn_state_compact(vireo_ipc_conn *conn, uint64_t *out_kept, uint64_t *out_reclaimed_parts);
int vireo_ipc_conn_flush(vireo_ipc_conn *conn, int force_sync);
int vireo_ipc_conn_maint(vireo_ipc_conn *conn);
int vireo_ipc_conn_backup(vireo_ipc_conn *conn, const char *dest_dir);

#ifdef __cplusplus
}
#endif

#endif /* VIREODB_H */
