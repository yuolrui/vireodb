#define _POSIX_C_SOURCE 200809L

#include "vireo_db.h"
#include <stdio.h>
#include <string.h>

void vireo_config_init(vireo_config_t *config) {
    if (!config) return;
    memset(config, 0, sizeof(*config));
    config->open_flags                = VIREO_OPEN_CREATE;
    config->sync_mode                 = VIREO_SYNC_BATCH;
    config->log_level                 = VIREO_LOG_INFO;
    config->max_memory_bytes          = 16u * 1024u * 1024u;
    config->page_cache_bytes          = 4u * 1024u * 1024u;
    config->write_buffer_bytes        = 512u * 1024u;
    config->max_file_bytes            = 64u * 1024u * 1024u;
    config->max_partitions            = 256u;
    config->max_open_fds              = 32u;
    config->max_result_bytes          = 1024u * 1024u;
    config->max_record_bytes          = 64u * 1024u;
    config->max_batch_records         = 1024u;
    config->flush_interval_ms         = 1000u;
    config->min_free_disk_bytes       = 1024u * 1024u;
    config->partition_window_sec      = 3600u;
    config->partition_max_records     = 100000u;
    config->retention_sec             = 0;
    config->archive_after_sec         = 0;
    config->archive_retention_sec     = 0;
    config->clock_rollback_margin_sec = 300u;
    config->wal_max_segment_bytes     = 4u * 1024u * 1024u;
    config->wal_max_segments          = 8u;
    config->sparse_index_interval     = 64u;
    config->enable_field_index        = 1;
    config->lock_timeout_ms           = 5000u;
    config->maint_max_io_bytes        = 8u * 1024u * 1024u;
    config->maint_max_partitions      = 4u;
    config->maint_max_duration_ms     = 200u;
    config->file_mode                 = 0600u;
    config->dir_mode                  = 0700u;
}

const char *vireo_version(void) {
    return "0.3.0";
}

const char *vireo_strerror(int err) {
    switch (err) {
        case VIREO_OK:                    return "ok";
        case VIREO_ERR_INVALID_ARG:       return "invalid argument";
        case VIREO_ERR_NO_MEMORY:         return "out of memory";
        case VIREO_ERR_NOT_FOUND:         return "not found";
        case VIREO_ERR_PERMISSION:        return "permission denied";
        case VIREO_ERR_DISK_FULL:         return "disk full";
        case VIREO_ERR_CORRUPT:           return "data corrupt";
        case VIREO_ERR_CHECKSUM:          return "checksum mismatch";
        case VIREO_ERR_LOCK_TIMEOUT:      return "lock timeout";
        case VIREO_ERR_LOCK_BUSY:         return "resource busy or locked";
        case VIREO_ERR_UNSUPPORTED:       return "operation unsupported";
        case VIREO_ERR_TOO_LARGE:         return "data exceeds configured limit";
        case VIREO_ERR_IO:                return "I/O error";
        case VIREO_ERR_READ_ONLY:         return "database is read-only";
        case VIREO_ERR_PARTITION_DELETED: return "partition deleted or expired";
        case VIREO_ERR_PARTIAL_FAILURE:   return "partial batch failure";
        case VIREO_ERR_LIMIT_REACHED:     return "resource limit reached";
        case VIREO_ERR_BAD_STATE:         return "invalid partition or db state";
        case VIREO_ERR_ARCHIVE:           return "archive format error";
        case VIREO_ERR_VERSION_MISMATCH:  return "incompatible format version";
        case VIREO_ERR_AUTH_FAILED:       return "authentication or integrity verification failed";
        case VIREO_ERR_INTERNAL:          return "internal error";
        default:                          return "unknown error";
    }
}

vireo_err_class_t vireo_error_class(int err) {
    switch (err) {
        case VIREO_OK:
            return VIREO_ERR_CLASS_NONE;
        case VIREO_ERR_LOCK_TIMEOUT:
        case VIREO_ERR_LOCK_BUSY:
        case VIREO_ERR_IO:
        case VIREO_ERR_PARTIAL_FAILURE:
            return VIREO_ERR_CLASS_RETRYABLE;
        case VIREO_ERR_INVALID_ARG:
        case VIREO_ERR_TOO_LARGE:
        case VIREO_ERR_NOT_FOUND:
        case VIREO_ERR_BAD_STATE:
        case VIREO_ERR_UNSUPPORTED:
        case VIREO_ERR_READ_ONLY:
        case VIREO_ERR_PARTITION_DELETED:
        case VIREO_ERR_LIMIT_REACHED:
            return VIREO_ERR_CLASS_CALLER;
        default:
            return VIREO_ERR_CLASS_FATAL;
    }
}

int vireo_open(const char *path, const vireo_config_t *config, vireo_db **db) {
    return vireo_internal_open(path, config, db);
}

int vireo_close(vireo_db *db) {
    return vireo_internal_close(db);
}

int vireo_insert(vireo_db *db, const vireo_record_t *record) {
    return vireo_insert_ex(db, record, NULL);
}

int vireo_insert_ex(vireo_db *db, const vireo_record_t *record, uint64_t *out_seq) {
    if (!db || !record) return VIREO_ERR_INVALID_ARG;
    vireo_batch_status_t st;
    memset(&st, 0, sizeof(st));
    size_t ok = 0;
    int err = vireo_internal_insert_batch(db, record, 1, &st, &ok);
    if (err == VIREO_OK && out_seq) *out_seq = st.seq;
    return err == VIREO_OK ? VIREO_OK : (st.err != 0 ? st.err : err);
}

int vireo_insert_batch(vireo_db *db,
                       const vireo_record_t *records,
                       size_t count,
                       vireo_batch_status_t *statuses,
                       size_t *succeeded) {
    return vireo_internal_insert_batch(db, records, count, statuses, succeeded);
}

int vireo_flush(vireo_db *db, int force_sync) {
    return vireo_internal_flush(db, force_sync);
}

int vireo_rotate(vireo_db *db, const char *category) {
    return vireo_internal_rotate(db, category);
}

int vireo_query(vireo_db *db, const vireo_query_t *query, vireo_result_t *result) {
    return vireo_internal_query(db, query, result);
}

int vireo_free_result(vireo_result_t *result) {
    return vireo_internal_free_result(result);
}

int vireo_cursor_open(vireo_db *db, const vireo_query_t *query, vireo_cursor **cursor) {
    return vireo_internal_cursor_open(db, query, cursor);
}

int vireo_cursor_next(vireo_cursor *cursor, vireo_record_t *out_record, int *has_row) {
    return vireo_internal_cursor_next(cursor, out_record, has_row);
}

int vireo_cursor_close(vireo_cursor *cursor) {
    return vireo_internal_cursor_close(cursor);
}

int vireo_aggregate(vireo_db *db, const vireo_agg_query_t *agg, vireo_agg_result_t *result) {
    return vireo_internal_aggregate(db, agg, result);
}

int vireo_free_agg_result(vireo_agg_result_t *result) {
    return vireo_internal_free_agg_result(result);
}

int vireo_query_recent(vireo_db *db, const char *category, uint32_t n, vireo_result_t *result) {
    vireo_query_t q;
    memset(&q, 0, sizeof(q));
    q.category = category;
    q.order = VIREO_SORT_DESC;
    q.limit = n > 0 ? n : 10u;
    return vireo_internal_query(db, &q, result);
}

int vireo_list_partitions(vireo_db *db,
                          vireo_partition_info_t *out,
                          size_t max_count,
                          size_t *out_count) {
    if (!db || !out_count || (max_count > 0 && !out)) return VIREO_ERR_INVALID_ARG;
    *out_count = 0;

    pthread_rwlock_rdlock(&db->meta_rwlock);
    size_t n = 0;
    for (size_t i = 0; i < db->part_count; i++) {
        vireo_part_slot_t *s = db->parts[i];
        if (!s || s->deleted_in_mem || s->meta.state == VIREO_PART_DELETED) continue;
        if (n < max_count) {
            vireo_partition_info_t *pi = &out[n];
            memset(pi, 0, sizeof(*pi));
            pi->id = s->meta.id;
            snprintf(pi->category, sizeof(pi->category), "%s", s->meta.category);
            pi->state = s->meta.state;
            pi->min_ts_ms = s->meta.min_ts_ms;
            pi->max_ts_ms = s->meta.max_ts_ms;
            pi->created_ts_ms = s->meta.created_ts_ms;
            pi->sealed_ts_ms = s->meta.sealed_ts_ms;
            pi->min_seq = s->meta.min_seq;
            pi->max_seq = s->meta.max_seq;
            pi->record_count = s->meta.record_count;
            pi->logical_bytes = s->meta.logical_bytes;
            pi->physical_bytes = s->meta.physical_bytes;
            pi->data_crc32 = s->meta.data_crc32;
            pi->ref_count = s->ref_count;
            pi->has_index = s->meta.has_index;
            pi->index_corrupt = s->meta.index_corrupt;
            pi->is_archived = s->meta.is_archived;
            pi->corrupt_records = s->meta.corrupt_records;
        }
        n++;
    }
    pthread_rwlock_unlock(&db->meta_rwlock);
    *out_count = n;
    return VIREO_OK;
}

int vireo_delete_partition(vireo_db *db, uint64_t partition_id) {
    return vireo_internal_delete_partition(db, partition_id);
}

int vireo_archive_partition(vireo_db *db, uint64_t partition_id) {
    return vireo_internal_archive_partition(db, partition_id);
}

int vireo_rebuild_index(vireo_db *db, uint64_t partition_id) {
    return vireo_internal_rebuild_index(db, partition_id);
}

int vireo_run_maintenance(vireo_db *db) {
    return vireo_internal_run_maintenance(db);
}

int vireo_set_bg_paused(vireo_db *db, int paused) {
    return vireo_internal_set_bg_paused(db, paused);
}

int vireo_get_bg_paused(vireo_db *db, int *out_paused) {
    return vireo_internal_get_bg_paused(db, out_paused);
}

int vireo_verify_integrity(vireo_db *db, uint64_t partition_id, uint64_t *checked, uint64_t *bad) {
    return vireo_internal_verify_integrity(db, partition_id, checked, bad);
}

int vireo_backup(vireo_db *db, const char *dest_dir) {
    return vireo_internal_backup(db, dest_dir);
}

int vireo_rotate_key(vireo_db *db, const vireo_key_t *new_key) {
    return vireo_internal_rotate_key(db, new_key);
}

int vireo_get_stats(vireo_db *db, vireo_stats_t *stats) {
    if (!db || !stats) return VIREO_ERR_INVALID_ARG;
    memset(stats, 0, sizeof(*stats));

    pthread_rwlock_rdlock(&db->meta_rwlock);
    stats->write_count = db->write_count;
    stats->write_bytes = db->write_bytes;
    stats->write_failures = db->write_failures;
    stats->batch_commits = db->batch_commits;
    stats->fsync_count = db->fsync_count + db->wal.fsync_count;
    stats->query_count = db->query_count;
    stats->query_total_us = db->query_total_us;
    stats->scanned_records = db->scanned_records;
    stats->wal_bytes = db->wal.total_bytes;
    stats->wal_recovery_count = db->wal_recovery_count;
    stats->corrupt_records = db->corrupt_records;
    stats->clock_rollback_warnings = db->clock_rollback_warnings;
    stats->open_fds = db->open_fds;
    stats->open_fd_limit = db->cfg.max_open_fds;
    stats->maint_runs = db->maint_runs;
    stats->maint_deleted_partitions = db->maint_deleted_partitions;
    stats->maint_archived_partitions = db->maint_archived_partitions;
    stats->last_seq = db->meta.last_seq;
    stats->read_only_degraded = db->read_only_degraded;

    for (size_t i = 0; i < db->part_count; i++) {
        vireo_part_slot_t *s = db->parts[i];
        if (!s || s->deleted_in_mem || s->meta.state == VIREO_PART_DELETED) continue;
        stats->partition_count++;
        if (s->meta.state == VIREO_PART_ACTIVE) stats->active_partitions++;
        else if (s->meta.state == VIREO_PART_SEALED) stats->sealed_partitions++;
        else if (s->meta.state == VIREO_PART_ARCHIVED) stats->archived_partitions++;
        else if (s->meta.state == VIREO_PART_PENDING_DELETE) stats->pending_delete_partitions++;
        if (s->meta.is_archived) stats->total_archive_bytes += s->meta.physical_bytes;
        else stats->total_data_bytes += s->meta.physical_bytes;
    }
    pthread_rwlock_unlock(&db->meta_rwlock);

    vireo_cache_stats(&db->cache, &stats->cache_hits, &stats->cache_misses, &stats->cache_bytes_used);
    stats->memory_used_bytes = vireo_mem_used(&db->mem);
    stats->memory_peak_bytes = vireo_mem_peak(&db->mem);
    stats->memory_limit_bytes = db->cfg.max_memory_bytes;
    (void)vireo_os_disk_free(db->root_dir, &stats->disk_free_bytes);
    return VIREO_OK;
}

int vireo_get_health(vireo_db *db, vireo_health_t *health) {
    if (!db || !health) return VIREO_ERR_INVALID_ARG;
    memset(health, 0, sizeof(*health));

    pthread_rwlock_rdlock(&db->meta_rwlock);
    health->read_only = db->read_only || db->read_only_degraded;
    health->degraded_disk_full = db->degraded_disk_full;
    health->degraded_corrupt = db->degraded_corrupt;
    health->degraded_clock_rollback = db->degraded_clock_rollback;
    health->degraded_index = db->degraded_index;
    health->lock_supported = db->flock.supported;

    if (db->degraded_disk_full) {
        health->status = VIREO_HEALTH_CRITICAL;
        snprintf(health->detail, sizeof(health->detail), "disk full fallback active (read-only)");
    } else if (db->degraded_corrupt || db->degraded_index || db->degraded_clock_rollback || !db->flock.supported) {
        health->status = VIREO_HEALTH_DEGRADED;
        snprintf(health->detail, sizeof(health->detail),
                 "degraded: corrupt=%d index=%d clock_rollback=%d lock_supported=%d",
                 db->degraded_corrupt, db->degraded_index,
                 db->degraded_clock_rollback, db->flock.supported);
    } else {
        health->status = VIREO_HEALTH_OK;
        snprintf(health->detail, sizeof(health->detail), "healthy");
    }
    pthread_rwlock_unlock(&db->meta_rwlock);
    return VIREO_OK;
}

const char *vireo_last_error(vireo_db *db) {
    if (!db) return "";
    return db->last_err;
}

int vireo_test_set_fault(vireo_db *db, vireo_fault_point_t point, uint32_t trigger_after, int fail_err) {
    if (!db) return VIREO_ERR_INVALID_ARG;
    if (point == VIREO_FAULT_ALLOC_FAIL) {
        pthread_mutex_lock(&db->mem.mu);
        db->mem.fault_alloc_after = trigger_after;
        db->mem.fault_alloc_count = 0;
        pthread_mutex_unlock(&db->mem.mu);
        return VIREO_OK;
    }
    pthread_rwlock_wrlock(&db->meta_rwlock);
    db->fault.point = point;
    db->fault.trigger_after = trigger_after;
    db->fault.counter = 0;
    db->fault.fail_err = fail_err;
    pthread_rwlock_unlock(&db->meta_rwlock);
    return VIREO_OK;
}
