#define _XOPEN_SOURCE 700

#include "vireo_db.h"
#include "vireo_archive.h"
#include "vireo_crc.h"
#include "vireo_crypto.h"
#include "vireo_partition.h"
#include "vireo_record.h"

#include <dirent.h>
#include <errno.h>
#include <stdarg.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

static void format_part_ts(int64_t ts_ms, char *out, size_t out_sz) {
    time_t sec = (time_t)(ts_ms / 1000);
    struct tm tmv;
    if (gmtime_r(&sec, &tmv) != NULL) {
        snprintf(out, out_sz, "%04d%02d%02d_%02d%02d",
                 tmv.tm_year + 1900, tmv.tm_mon + 1, tmv.tm_mday,
                 tmv.tm_hour, tmv.tm_min);
    } else {
        snprintf(out, out_sz, "00000000_0000");
    }
}

void vireo_db_set_error(vireo_db *db, const char *fmt, ...) {
    if (!db || !fmt) return;
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(db->last_err, sizeof(db->last_err), fmt, ap);
    va_end(ap);
}

int vireo_db_lock_write(vireo_db *db) {
    uint64_t start = vireo_os_now_mono_ms();
    uint32_t timeout = db->cfg.lock_timeout_ms;
    for (;;) {
        int rc = pthread_mutex_trylock(&db->write_mu);
        if (rc == 0) return VIREO_OK;
        if (rc != EBUSY) return VIREO_ERR_INTERNAL;
        if (timeout == 0 || (vireo_os_now_mono_ms() - start) >= timeout) {
            return VIREO_ERR_LOCK_TIMEOUT;
        }
        vireo_os_sleep_ms(1);
    }
}

void vireo_db_unlock_write(vireo_db *db) {
    pthread_mutex_unlock(&db->write_mu);
}

int vireo_db_consume_fault(vireo_db *db, vireo_fault_point_t point, int *out_err) {
    if (!db || db->fault.point != point || db->fault.trigger_after == 0) return 0;
    db->fault.counter++;
    if (db->fault.counter >= db->fault.trigger_after) {
        int e = db->fault.fail_err ? db->fault.fail_err : VIREO_ERR_IO;
        db->fault.point = VIREO_FAULT_NONE;
        db->fault.trigger_after = 0;
        db->fault.counter = 0;
        if (out_err) *out_err = e;
        return 1;
    }
    return 0;
}

int vireo_db_full_path(vireo_db *db, const char *rel, char *out, size_t out_sz) {
    return vireo_os_join_path(out, out_sz, db->root_dir, rel);
}

vireo_part_slot_t *vireo_db_find_part_locked(vireo_db *db, uint64_t part_id) {
    for (size_t i = 0; i < db->part_count; i++) {
        if (db->parts[i] && db->parts[i]->meta.id == part_id && !db->parts[i]->deleted_in_mem) {
            return db->parts[i];
        }
    }
    return NULL;
}

void vireo_db_release_part_ref(vireo_db *db, uint64_t part_id) {
    if (!db) return;
    pthread_rwlock_wrlock(&db->meta_rwlock);
    vireo_part_slot_t *slot = vireo_db_find_part_locked(db, part_id);
    if (slot && slot->ref_count > 0) {
        slot->ref_count--;
    }
    pthread_rwlock_unlock(&db->meta_rwlock);
}

static int add_part_slot_locked(vireo_db *db, vireo_part_slot_t *slot) {
    if (db->part_count == db->part_cap) {
        size_t ncap = db->part_cap == 0 ? 16u : db->part_cap * 2u;
        vireo_part_slot_t **np = (vireo_part_slot_t **)realloc(db->parts, ncap * sizeof(*np));
        if (!np) return VIREO_ERR_NO_MEMORY;
        db->parts = np;
        db->part_cap = ncap;
    }
    db->parts[db->part_count++] = slot;
    return VIREO_OK;
}

int vireo_db_save_manifest_idx_locked(vireo_db *db) {
    size_t live = 0;
    for (size_t i = 0; i < db->part_count; i++) {
        if (db->parts[i] && !db->parts[i]->deleted_in_mem &&
            db->parts[i]->meta.state != VIREO_PART_DELETED) {
            live++;
        }
    }
    uint64_t *ids = NULL;
    if (live > 0) {
        ids = (uint64_t *)malloc(live * sizeof(uint64_t));
        if (!ids) return VIREO_ERR_NO_MEMORY;
        size_t k = 0;
        for (size_t i = 0; i < db->part_count; i++) {
            if (db->parts[i] && !db->parts[i]->deleted_in_mem &&
                db->parts[i]->meta.state != VIREO_PART_DELETED) {
                ids[k++] = db->parts[i]->meta.id;
            }
        }
    }
    int ferr = 0;
    int fault_ren = vireo_db_consume_fault(db, VIREO_FAULT_MANIFEST_RENAME, &ferr);
    int err = vireo_manifest_idx_save(db->root_dir, ids, live, db->cfg.file_mode, fault_ren);
    free(ids);
    if (fault_ren && err != VIREO_OK) return ferr ? ferr : err;
    return err;
}

static void close_slot_write_fd(vireo_db *db, vireo_part_slot_t *slot) {
    if (slot->write_fd >= 0) {
        (void)vireo_os_close(slot->write_fd);
        slot->write_fd = -1;
        if (db->open_fds > 0) db->open_fds--;
    }
}

static int ensure_slot_write_fd(vireo_db *db, vireo_part_slot_t *slot) {
    if (slot->write_fd >= 0) return VIREO_OK;
    /* Enforce max_open_fds by closing another idle write FD if needed */
    if (db->open_fds >= db->cfg.max_open_fds) {
        for (size_t i = 0; i < db->part_count; i++) {
            vireo_part_slot_t *other = db->parts[i];
            if (other && other != slot && other->write_fd >= 0) {
                close_slot_write_fd(db, other);
                break;
            }
        }
    }
    char vdb_path[VIREO_MAX_PATH_LEN];
    int err = vireo_db_full_path(db, slot->meta.data_relpath, vdb_path, sizeof(vdb_path));
    if (err != VIREO_OK) return err;
    int fd = -1;
    err = vireo_os_open_rw(vdb_path, db->cfg.file_mode, 0, &fd);
    if (err != VIREO_OK) return err;
    slot->write_fd = fd;
    db->open_fds++;
    return VIREO_OK;
}

static vireo_write_buf_t *get_or_create_wbuf(vireo_db *db, const char *category) {
    for (size_t i = 0; i < db->wbuf_count; i++) {
        if (strcmp(db->wbufs[i].category, category) == 0) {
            return &db->wbufs[i];
        }
    }
    if (db->wbuf_count == db->wbuf_cap) {
        size_t ncap = db->wbuf_cap == 0 ? 4u : db->wbuf_cap * 2u;
        vireo_write_buf_t *np = (vireo_write_buf_t *)realloc(db->wbufs, ncap * sizeof(*np));
        if (!np) return NULL;
        db->wbufs = np;
        db->wbuf_cap = ncap;
    }
    vireo_write_buf_t *wb = &db->wbufs[db->wbuf_count++];
    memset(wb, 0, sizeof(*wb));
    snprintf(wb->category, sizeof(wb->category), "%s", category);
    wb->last_flush_ms = vireo_os_now_mono_ms();
    return wb;
}

static void clear_wbuf(vireo_db *db, vireo_write_buf_t *wb) {
    for (size_t i = 0; i < wb->count; i++) {
        vireo_mem_free(&db->mem, wb->recs[i].data, wb->recs[i].len);
    }
    wb->count = 0;
    wb->bytes = 0;
    wb->has_base = 0;
    wb->last_flush_ms = vireo_os_now_mono_ms();
}

static void rollback_wbuf_locked(vireo_db *db, vireo_write_buf_t *wb) {
    if (wb->has_base) {
        int other_has_recs = 0;
        for (size_t i = 0; i < db->wbuf_count; i++) {
            if (&db->wbufs[i] != wb && db->wbufs[i].count > 0) {
                other_has_recs = 1;
                break;
            }
        }
        if (!other_has_recs) {
            pthread_rwlock_wrlock(&db->meta_rwlock);
            db->meta.last_seq = wb->base_last_seq;
            db->meta.last_ts_ms = wb->base_last_ts_ms;
            if (db->hash_chain_enabled) {
                memcpy(db->meta.last_hash, wb->base_last_hash, 32);
            }
            pthread_rwlock_unlock(&db->meta_rwlock);
        }
    }
    clear_wbuf(db, wb);
}

static void mark_dropped_wbuf_statuses(const vireo_write_buf_t *wb,
                                       vireo_batch_status_t *statuses,
                                       size_t status_count,
                                       int err) {
    if (!statuses || !wb || wb->count == 0) return;
    for (size_t j = 0; j < wb->count; j++) {
        uint64_t seq = wb->recs[j].seq;
        uint64_t pid = wb->recs[j].part_id;
        for (size_t k = 0; k < status_count; k++) {
            if (statuses[k].err == VIREO_OK &&
                statuses[k].seq == seq &&
                statuses[k].partition_id == pid) {
                statuses[k].err = err;
                break;
            }
        }
    }
}

static int create_new_partition_locked(vireo_db *db,
                                       const char *category,
                                       int64_t ts_ms,
                                       vireo_part_slot_t **out_slot) {
    size_t active_live = 0;
    for (size_t i = 0; i < db->part_count; i++) {
        if (db->parts[i] && !db->parts[i]->deleted_in_mem &&
            db->parts[i]->meta.state != VIREO_PART_DELETED) {
            active_live++;
        }
    }
    if (active_live >= db->cfg.max_partitions) {
        return VIREO_ERR_LIMIT_REACHED;
    }

    char cat_dir[VIREO_MAX_PATH_LEN];
    char rel_dir[64];
    snprintf(rel_dir, sizeof(rel_dir), "data/%s", category);
    int err = vireo_db_full_path(db, rel_dir, cat_dir, sizeof(cat_dir));
    if (err != VIREO_OK) return err;
    err = vireo_os_mkdir_p(cat_dir, db->cfg.dir_mode);
    if (err != VIREO_OK) return err;

    uint64_t pid = db->meta.next_part_id++;
    char tsbuf[32];
    format_part_ts(ts_ms, tsbuf, sizeof(tsbuf));

    vireo_part_slot_t *slot = (vireo_part_slot_t *)calloc(1, sizeof(*slot));
    if (!slot) return VIREO_ERR_NO_MEMORY;
    slot->write_fd = -1;
    slot->meta.id = pid;
    snprintf(slot->meta.category, sizeof(slot->meta.category), "%s", category);
    slot->meta.format_version = VIREO_FORMAT_VERSION;
    slot->meta.state = VIREO_PART_CREATING;
    slot->meta.created_ts_ms = ts_ms;
    slot->meta.index_version = VIREO_IDX_VERSION;
    snprintf(slot->meta.data_relpath, sizeof(slot->meta.data_relpath),
             "data/%s/p%06llu_%s.vdb", category, (unsigned long long)pid, tsbuf);
    snprintf(slot->meta.idx_relpath, sizeof(slot->meta.idx_relpath),
             "data/%s/p%06llu_%s.idx", category, (unsigned long long)pid, tsbuf);
    snprintf(slot->meta.archive_relpath, sizeof(slot->meta.archive_relpath),
             "archive/%s/p%06llu_%s.vdb.vza", category, (unsigned long long)pid, tsbuf);

    char vdb_path[VIREO_MAX_PATH_LEN];
    err = vireo_db_full_path(db, slot->meta.data_relpath, vdb_path, sizeof(vdb_path));
    if (err != VIREO_OK) { free(slot); return err; }

    int fd = -1;
    err = vireo_part_create_file(vdb_path, pid, category, ts_ms, db->cfg.file_mode, &fd);
    if (err != VIREO_OK) { free(slot); return err; }
    (void)vireo_os_fsync_dir(cat_dir);

    slot->write_fd = fd;
    db->open_fds++;
    slot->meta.physical_bytes = VIREO_VDB_HDR_SIZE;
    slot->meta.state = VIREO_PART_ACTIVE;
    vireo_index_init(&slot->idx, pid);
    slot->idx_loaded = 1;

    err = vireo_part_meta_save(db->root_dir, &slot->meta, db->cfg.file_mode, 0);
    if (err == VIREO_OK) {
        err = add_part_slot_locked(db, slot);
    }
    if (err == VIREO_OK) {
        err = vireo_db_save_manifest_idx_locked(db);
    }
    if (err == VIREO_OK) {
        err = vireo_meta_save(db->root_dir, &db->meta, db->cfg.file_mode, 0);
    }
    if (err != VIREO_OK) {
        close_slot_write_fd(db, slot);
        (void)vireo_os_unlink(vdb_path);
        vireo_index_free(&slot->idx);
        free(slot);
        return err;
    }
    *out_slot = slot;
    return VIREO_OK;
}

static vireo_part_slot_t *find_active_part_locked(vireo_db *db, const char *category) {
    for (size_t i = 0; i < db->part_count; i++) {
        vireo_part_slot_t *s = db->parts[i];
        if (s && !s->deleted_in_mem &&
            s->meta.state == VIREO_PART_ACTIVE &&
            strcmp(s->meta.category, category) == 0) {
            return s;
        }
    }
    return NULL;
}

static int should_roll_part(const vireo_db *db,
                            const vireo_part_slot_t *slot,
                            int64_t next_ts_ms,
                            size_t buffered_count,
                            size_t extra_bytes) {
    if (slot->meta.record_count + buffered_count == 0) return 0;
    if (db->cfg.max_file_bytes > 0 &&
        slot->meta.physical_bytes + extra_bytes + VIREO_BLK_HDR_SIZE >= db->cfg.max_file_bytes) {
        return 1;
    }
    if (db->cfg.partition_max_records > 0 &&
        slot->meta.record_count + buffered_count >= db->cfg.partition_max_records) {
        return 1;
    }
    if (db->cfg.partition_window_sec > 0 && slot->meta.min_ts_ms > 0) {
        int64_t window_ms = (int64_t)db->cfg.partition_window_sec * 1000LL;
        if (next_ts_ms > slot->meta.min_ts_ms && (next_ts_ms - slot->meta.min_ts_ms) >= window_ms) {
            return 1;
        }
    }
    return 0;
}

static int flush_one_wbuf_locked(vireo_db *db, vireo_write_buf_t *wb, int force_sync) {
    if (!wb || wb->count == 0) return VIREO_OK;

    vireo_part_slot_t *slot = vireo_db_find_part_locked(db, wb->part_id);
    if (!slot || slot->meta.state != VIREO_PART_ACTIVE) {
        slot = find_active_part_locked(db, wb->category);
        if (!slot) {
            int cerr = create_new_partition_locked(db, wb->category, wb->recs[0].ts_ms, &slot);
            if (cerr != VIREO_OK) return cerr;
        }
        wb->part_id = slot->meta.id;
    }

    int err = ensure_slot_write_fd(db, slot);
    if (err != VIREO_OK) return err;

    int do_sync = force_sync || (db->cfg.sync_mode == VIREO_SYNC_FULL) ||
                  (db->cfg.sync_mode == VIREO_SYNC_BATCH);

    /* Fault injection: disk full */
    int ferr = 0;
    if (vireo_db_consume_fault(db, VIREO_FAULT_DISK_FULL, &ferr)) {
        db->degraded_disk_full = 1;
        db->read_only_degraded = 1;
        return VIREO_ERR_DISK_FULL;
    }

    /* Step 1: WAL append DATA + COMMIT */
    uint64_t tx_id = db->wal.next_tx_id++;
    if (vireo_db_consume_fault(db, VIREO_FAULT_WAL_WRITE_FAIL, &ferr)) {
        return ferr;
    }
    for (size_t i = 0; i < wb->count; i++) {
        err = vireo_wal_append_data(&db->wal, tx_id, slot->meta.id,
                                    wb->recs[i].seq, wb->recs[i].data, wb->recs[i].len);
        if (err != VIREO_OK) return err;
    }
    int wal_fsync = do_sync;
    if (wal_fsync && vireo_db_consume_fault(db, VIREO_FAULT_WAL_FSYNC_FAIL, &ferr)) {
        return ferr;
    }
    err = vireo_wal_append_commit(&db->wal, tx_id, wal_fsync);
    if (err != VIREO_OK) return err;
    if (wal_fsync) db->fsync_count++;

    /* Step 2: Assemble contiguous record block payload */
    uint8_t *block = (uint8_t *)malloc(wb->bytes > 0 ? wb->bytes : 1);
    if (!block) return VIREO_ERR_NO_MEMORY;

    size_t pos = 0;
    int64_t min_ts = wb->recs[0].ts_ms, max_ts = wb->recs[0].ts_ms;
    uint64_t min_seq = wb->recs[0].seq, max_seq = wb->recs[0].seq;
    uint32_t lmask = 0;
    uint64_t dev_bloom = 0, evt_bloom = 0;

    for (size_t i = 0; i < wb->count; i++) {
        vireo_wbuf_rec_t *r = &wb->recs[i];
        memcpy(block + pos, r->data, r->len);
        pos += r->len;
        if (r->ts_ms < min_ts) min_ts = r->ts_ms;
        if (r->ts_ms > max_ts) max_ts = r->ts_ms;
        if (r->seq < min_seq) min_seq = r->seq;
        if (r->seq > max_seq) max_seq = r->seq;
        if (r->level < 32) lmask |= (1u << r->level);
        if (r->device_id[0]) vireo_bloom_add_str(&dev_bloom, r->device_id);
        vireo_bloom_add_u64(&evt_bloom, (uint64_t)r->event_type);
    }

    /* Step 3: Append block to .vdb */
    if (vireo_db_consume_fault(db, VIREO_FAULT_DATA_WRITE_FAIL, &ferr)) {
        free(block);
        return ferr;
    }
    int partial_fault = vireo_db_consume_fault(db, VIREO_FAULT_DATA_PARTIAL, &ferr);
    uint64_t blk_off = 0, new_size = slot->meta.physical_bytes;
    const vireo_key_t *enc_key = db->encrypted ? &db->cfg.encryption_key : NULL;
    err = vireo_part_append_block(slot->write_fd, slot->meta.id, slot->meta.physical_bytes,
                                  block, pos, (uint32_t)wb->count,
                                  min_ts, max_ts, min_seq, max_seq, lmask,
                                  enc_key, partial_fault, &blk_off, &new_size);
    if (err != VIREO_OK) {
        free(block);
        return err;
    }
    if (do_sync) {
        if (vireo_db_consume_fault(db, VIREO_FAULT_DATA_FSYNC_FAIL, &ferr)) {
            free(block);
            return ferr;
        }
        err = vireo_os_fsync(slot->write_fd);
        if (err != VIREO_OK) { free(block); return err; }
        db->fsync_count++;
    }

    /* Step 4: Update in-memory sparse index & partition stats */
    pthread_rwlock_wrlock(&db->meta_rwlock);
    slot->meta.data_crc32 = vireo_crc32_update(slot->meta.data_crc32, block, pos);
    free(block);

    slot->meta.record_count += wb->count;
    slot->meta.logical_bytes += pos;
    slot->meta.physical_bytes = new_size;
    if (slot->meta.min_ts_ms == 0 || min_ts < slot->meta.min_ts_ms) slot->meta.min_ts_ms = min_ts;
    if (max_ts > slot->meta.max_ts_ms) slot->meta.max_ts_ms = max_ts;
    if (slot->meta.min_seq == 0 || min_seq < slot->meta.min_seq) slot->meta.min_seq = min_seq;
    if (max_seq > slot->meta.max_seq) slot->meta.max_seq = max_seq;

    if (db->cfg.enable_field_index) {
        if (!slot->idx_loaded) {
            vireo_index_init(&slot->idx, slot->meta.id);
            slot->idx_loaded = 1;
        }
        vireo_idx_entry_t ie;
        memset(&ie, 0, sizeof(ie));
        ie.block_offset = blk_off;
        ie.block_len = (uint32_t)pos;
        ie.record_count = (uint32_t)wb->count;
        ie.min_ts_ms = min_ts;
        ie.max_ts_ms = max_ts;
        ie.min_seq = min_seq;
        ie.max_seq = max_seq;
        ie.level_mask = lmask;
        ie.device_bloom = dev_bloom;
        ie.event_bloom = evt_bloom;
        (void)vireo_index_add(&slot->idx, &ie);
        slot->meta.has_index = 1;
    }

    db->meta.wal_checkpoint_tx = tx_id;
    db->meta.wal_active_seg = db->wal.active_seg;
    db->batch_commits++;
    vireo_part_meta_t pm_copy = slot->meta;
    vireo_db_meta_t meta_copy = db->meta;
    pthread_rwlock_unlock(&db->meta_rwlock);

    /* Step 5: Persist manifest + sidecar idx + meta.json atomically */
    int mfault = vireo_db_consume_fault(db, VIREO_FAULT_MANIFEST_RENAME, &ferr);
    err = vireo_part_meta_save(db->root_dir, &pm_copy, db->cfg.file_mode, mfault);
    if (err != VIREO_OK) return mfault ? ferr : err;

    err = vireo_meta_save(db->root_dir, &meta_copy, db->cfg.file_mode, 0);
    if (err != VIREO_OK) return err;

    if (db->cfg.enable_field_index && slot->idx_loaded) {
        char idx_path[VIREO_MAX_PATH_LEN];
        if (vireo_db_full_path(db, slot->meta.idx_relpath, idx_path, sizeof(idx_path)) == VIREO_OK) {
            (void)vireo_index_save(idx_path, db->tmp_dir, &slot->idx, db->cfg.file_mode);
        }
    }

    /* Step 6: WAL checkpoint */
    (void)vireo_wal_checkpoint(&db->wal, tx_id, do_sync);
    clear_wbuf(db, wb);
    return VIREO_OK;
}

int vireo_db_flush_locked(vireo_db *db, int force_sync) {
    int first_err = VIREO_OK;
    for (size_t i = 0; i < db->wbuf_count; i++) {
        int err = flush_one_wbuf_locked(db, &db->wbufs[i], force_sync);
        if (err != VIREO_OK && first_err == VIREO_OK) first_err = err;
    }
    return first_err;
}

int vireo_db_seal_part_locked(vireo_db *db, vireo_part_slot_t *slot) {
    if (!slot || slot->meta.state != VIREO_PART_ACTIVE) return VIREO_OK;

    /* Flush any buffered writes belonging to this partition */
    for (size_t i = 0; i < db->wbuf_count; i++) {
        if (db->wbufs[i].part_id == slot->meta.id && db->wbufs[i].count > 0) {
            int ferr = flush_one_wbuf_locked(db, &db->wbufs[i], 1);
            if (ferr != VIREO_OK) return ferr;
        }
    }

    slot->meta.state = VIREO_PART_SEALING;
    int err = ensure_slot_write_fd(db, slot);
    if (err == VIREO_OK) {
        uint64_t new_sz = slot->meta.physical_bytes;
        err = vireo_part_write_footer(slot->write_fd, slot->meta.physical_bytes, &slot->meta, &new_sz);
        if (err == VIREO_OK) {
            slot->meta.physical_bytes = new_sz;
            db->fsync_count++;
        }
    }
    close_slot_write_fd(db, slot);

    if (db->cfg.enable_field_index && slot->idx_loaded) {
        char idx_path[VIREO_MAX_PATH_LEN];
        if (vireo_db_full_path(db, slot->meta.idx_relpath, idx_path, sizeof(idx_path)) == VIREO_OK) {
            if (vireo_index_save(idx_path, db->tmp_dir, &slot->idx, db->cfg.file_mode) == VIREO_OK) {
                slot->meta.has_index = 1;
                slot->meta.index_corrupt = 0;
            }
        }
    }

    slot->meta.state = VIREO_PART_SEALED;
    slot->meta.sealed_ts_ms = vireo_os_now_utc_ms();
    (void)vireo_part_meta_save(db->root_dir, &slot->meta, db->cfg.file_mode, 0);
    return err;
}

int vireo_db_delete_part_files_locked(vireo_db *db, vireo_part_slot_t *slot) {
    char p[VIREO_MAX_PATH_LEN];
    if (slot->meta.idx_relpath[0]) {
        if (vireo_db_full_path(db, slot->meta.idx_relpath, p, sizeof(p)) == VIREO_OK) {
            (void)vireo_os_unlink(p);
        }
    }
    if (slot->meta.archive_relpath[0]) {
        if (vireo_db_full_path(db, slot->meta.archive_relpath, p, sizeof(p)) == VIREO_OK) {
            (void)vireo_os_unlink(p);
        }
    }
    if (slot->meta.data_relpath[0]) {
        if (vireo_db_full_path(db, slot->meta.data_relpath, p, sizeof(p)) == VIREO_OK) {
            (void)vireo_os_unlink(p);
        }
    }
    vireo_cache_invalidate_partition(&db->cache, slot->meta.id);
    (void)vireo_part_meta_remove(db->root_dir, slot->meta.id);
    slot->meta.state = VIREO_PART_DELETED;
    slot->deleted_in_mem = 1;
    vireo_index_free(&slot->idx);
    slot->idx_loaded = 0;
    return vireo_db_save_manifest_idx_locked(db);
}

int vireo_db_ensure_part_index(vireo_db *db, vireo_part_slot_t *slot, vireo_part_index_t *out_idx, int *out_used_idx) {
    *out_used_idx = 0;
    memset(out_idx, 0, sizeof(*out_idx));
    if (!db->cfg.enable_field_index || slot->meta.is_archived || !slot->meta.idx_relpath[0]) {
        return VIREO_OK;
    }

    pthread_rwlock_rdlock(&db->meta_rwlock);
    if (slot->idx_loaded && !slot->meta.index_corrupt) {
        vireo_index_init(out_idx, slot->idx.part_id);
        for (size_t i = 0; i < slot->idx.count; i++) {
            if (vireo_index_add(out_idx, &slot->idx.entries[i]) != VIREO_OK) {
                vireo_index_free(out_idx);
                pthread_rwlock_unlock(&db->meta_rwlock);
                return VIREO_OK;
            }
        }
        *out_used_idx = 1;
        pthread_rwlock_unlock(&db->meta_rwlock);
        return VIREO_OK;
    }
    pthread_rwlock_unlock(&db->meta_rwlock);

    char idx_path[VIREO_MAX_PATH_LEN];
    if (vireo_db_full_path(db, slot->meta.idx_relpath, idx_path, sizeof(idx_path)) != VIREO_OK) {
        return VIREO_OK;
    }
    if (!vireo_os_file_exists(idx_path)) return VIREO_OK;

    int err = vireo_index_load(idx_path, out_idx);
    if (err != VIREO_OK) {
        /* Degrade gracefully to sequential scan and mark index corrupt */
        pthread_rwlock_wrlock(&db->meta_rwlock);
        slot->meta.index_corrupt = 1;
        db->degraded_index = 1;
        pthread_rwlock_unlock(&db->meta_rwlock);
        vireo_log_emit(&db->logger, VIREO_LOG_WARN,
                       "corrupt index for partition %llu, falling back to sequential scan",
                       (unsigned long long)slot->meta.id);
        return VIREO_OK;
    }
    *out_used_idx = 1;
    return VIREO_OK;
}

static int replay_wal_records(vireo_db *db, const vireo_wal_record_t *recs, size_t count) {
    if (count == 0) return VIREO_OK;
    int replayed = 0;

    for (size_t i = 0; i < count; i++) {
        const vireo_wal_record_t *wr = &recs[i];
        vireo_record_t dec;
        size_t consumed = 0;
        if (vireo_record_decode(wr->payload, wr->len, &dec, &consumed) != VIREO_OK) {
            db->corrupt_records++;
            db->degraded_corrupt = 1;
            continue;
        }
        /* Skip if seq already present in partition metadata */
        vireo_part_slot_t *slot = vireo_db_find_part_locked(db, wr->part_id);
        if (slot && wr->seq <= slot->meta.max_seq && slot->meta.record_count > 0) {
            vireo_record_free_decoded(&dec);
            continue;
        }
        const char *cat = (dec.category && dec.category[0]) ? dec.category : "audit";
        if (!slot || slot->meta.state != VIREO_PART_ACTIVE) {
            slot = find_active_part_locked(db, cat);
            if (!slot) {
                if (create_new_partition_locked(db, cat, dec.ts_ms, &slot) != VIREO_OK) {
                    vireo_record_free_decoded(&dec);
                    continue;
                }
            }
        }
        if (ensure_slot_write_fd(db, slot) != VIREO_OK) {
            vireo_record_free_decoded(&dec);
            continue;
        }
        uint64_t blk_off = 0, new_sz = slot->meta.physical_bytes;
        uint32_t lmask = dec.level < 32 ? (1u << dec.level) : 0;
        const vireo_key_t *enc_key = db->encrypted ? &db->cfg.encryption_key : NULL;
        if (vireo_part_append_block(slot->write_fd, slot->meta.id, slot->meta.physical_bytes,
                                    wr->payload, wr->len, 1,
                                    dec.ts_ms, dec.ts_ms, dec.seq, dec.seq, lmask,
                                    enc_key, 0, &blk_off, &new_sz) == VIREO_OK) {
            (void)vireo_os_fsync(slot->write_fd);
            slot->meta.record_count++;
            slot->meta.logical_bytes += wr->len;
            slot->meta.physical_bytes = new_sz;
            if (slot->meta.min_ts_ms == 0 || dec.ts_ms < slot->meta.min_ts_ms) slot->meta.min_ts_ms = dec.ts_ms;
            if (dec.ts_ms > slot->meta.max_ts_ms) slot->meta.max_ts_ms = dec.ts_ms;
            if (slot->meta.min_seq == 0 || dec.seq < slot->meta.min_seq) slot->meta.min_seq = dec.seq;
            if (dec.seq > slot->meta.max_seq) slot->meta.max_seq = dec.seq;
            if (dec.seq > db->meta.last_seq) db->meta.last_seq = dec.seq;
            if (dec.ts_ms > db->meta.last_ts_ms) db->meta.last_ts_ms = dec.ts_ms;
            if (dec.has_hash) memcpy(db->meta.last_hash, dec.record_hash, 32);
            (void)vireo_part_meta_save(db->root_dir, &slot->meta, db->cfg.file_mode, 0);
            replayed++;
        }
        vireo_record_free_decoded(&dec);
    }

    if (replayed > 0) {
        db->wal_recovery_count += (uint64_t)replayed;
        vireo_log_emit(&db->logger, VIREO_LOG_INFO, "replayed %d committed WAL record(s)", replayed);
    }
    return VIREO_OK;
}

static int recover_rekey_journal(vireo_db *db);

static void *bg_worker_main(void *arg) {
    vireo_db *db = (vireo_db *)arg;
    uint64_t last_maint_ms = vireo_os_now_mono_ms();

    uint64_t flush_tick = db->cfg.flush_interval_ms / 2u;
    if (flush_tick < 10u) flush_tick = 10u;
    if (flush_tick > 200u) flush_tick = 200u;

    uint64_t tick_ms = 200u;
    if (db->cfg.bg_maint_interval_ms > 0) {
        tick_ms = db->cfg.bg_maint_interval_ms;
        if (tick_ms < 10u) tick_ms = 10u;
        if (db->cfg.bg_auto_flush && flush_tick < tick_ms) tick_ms = flush_tick;
    } else if (db->cfg.bg_auto_flush) {
        tick_ms = flush_tick;
    }

    for (;;) {
        struct timespec ts;
        if (clock_gettime(CLOCK_MONOTONIC, &ts) == 0) {
            uint64_t add_ns = (uint64_t)ts.tv_nsec + (tick_ms % 1000u) * 1000000u;
            ts.tv_sec += (time_t)(tick_ms / 1000u + add_ns / 1000000000u);
            ts.tv_nsec = (long)(add_ns % 1000000000u);
        } else {
            ts.tv_sec = 0;
            ts.tv_nsec = 0;
        }

        pthread_mutex_lock(&db->bg_mu);
        if (!db->bg_stop && ts.tv_sec != 0) {
            (void)pthread_cond_timedwait(&db->bg_cv, &db->bg_mu, &ts);
        }
        int should_stop = db->bg_stop;
        int is_paused = db->bg_paused;
        pthread_mutex_unlock(&db->bg_mu);

        if (should_stop) break;
        if (is_paused || db->read_only) continue;

        uint64_t now_ms = vireo_os_now_mono_ms();

        if (db->cfg.bg_auto_flush) {
            if (pthread_mutex_trylock(&db->write_mu) == 0) {
                int need_flush = 0;
                for (size_t i = 0; i < db->wbuf_count; i++) {
                    if (db->wbufs[i].count > 0 &&
                        now_ms >= db->wbufs[i].last_flush_ms &&
                        (now_ms - db->wbufs[i].last_flush_ms) >= db->cfg.flush_interval_ms) {
                        need_flush = 1;
                        break;
                    }
                }
                if (need_flush) {
                    (void)vireo_db_flush_locked(db, db->cfg.sync_mode != VIREO_SYNC_BUFFER);
                }
                pthread_mutex_unlock(&db->write_mu);
            }
        }

        if (db->cfg.bg_maint_interval_ms > 0) {
            uint64_t maint_interval = db->cfg.bg_maint_interval_ms;
            if (maint_interval < 10u) maint_interval = 10u;
            if (now_ms >= last_maint_ms && (now_ms - last_maint_ms) >= maint_interval) {
                (void)vireo_internal_run_maintenance(db);
                last_maint_ms = vireo_os_now_mono_ms();
            }
        }
    }
    return NULL;
}

static int bg_worker_start(vireo_db *db) {
    if (db->read_only || (db->cfg.bg_maint_interval_ms == 0 && !db->cfg.bg_auto_flush)) {
        return VIREO_OK;
    }
    if (pthread_mutex_init(&db->bg_mu, NULL) != 0) {
        return VIREO_ERR_INTERNAL;
    }
    pthread_condattr_t cattr;
    if (pthread_condattr_init(&cattr) != 0) {
        pthread_mutex_destroy(&db->bg_mu);
        return VIREO_ERR_INTERNAL;
    }
    (void)pthread_condattr_setclock(&cattr, CLOCK_MONOTONIC);
    if (pthread_cond_init(&db->bg_cv, &cattr) != 0) {
        pthread_condattr_destroy(&cattr);
        pthread_mutex_destroy(&db->bg_mu);
        return VIREO_ERR_INTERNAL;
    }
    pthread_condattr_destroy(&cattr);
    db->bg_sync_init = 1;
    db->bg_stop = 0;
    db->bg_paused = 0;
    if (pthread_create(&db->bg_thread, NULL, bg_worker_main, db) != 0) {
        pthread_cond_destroy(&db->bg_cv);
        pthread_mutex_destroy(&db->bg_mu);
        db->bg_sync_init = 0;
        return VIREO_ERR_INTERNAL;
    }
    db->bg_started = 1;
    return VIREO_OK;
}

static void bg_worker_stop(vireo_db *db) {
    if (db->bg_started) {
        pthread_mutex_lock(&db->bg_mu);
        db->bg_stop = 1;
        pthread_cond_broadcast(&db->bg_cv);
        pthread_mutex_unlock(&db->bg_mu);
        (void)pthread_join(db->bg_thread, NULL);
        db->bg_started = 0;
    }
    if (db->bg_sync_init) {
        pthread_cond_destroy(&db->bg_cv);
        pthread_mutex_destroy(&db->bg_mu);
        db->bg_sync_init = 0;
    }
}

int vireo_internal_set_bg_paused(vireo_db *db, int paused) {
    if (!db) return VIREO_ERR_INVALID_ARG;
    if (!db->bg_sync_init) return VIREO_OK;
    pthread_mutex_lock(&db->bg_mu);
    db->bg_paused = paused ? 1 : 0;
    pthread_cond_broadcast(&db->bg_cv);
    pthread_mutex_unlock(&db->bg_mu);
    return VIREO_OK;
}

int vireo_internal_get_bg_paused(vireo_db *db, int *out_paused) {
    if (!db || !out_paused) return VIREO_ERR_INVALID_ARG;
    if (!db->bg_sync_init) {
        *out_paused = 0;
        return VIREO_OK;
    }
    pthread_mutex_lock(&db->bg_mu);
    *out_paused = db->bg_paused;
    pthread_mutex_unlock(&db->bg_mu);
    return VIREO_OK;
}

int vireo_internal_open(const char *path, const vireo_config_t *config, vireo_db **db_out) {
    if (!path || !db_out) return VIREO_ERR_INVALID_ARG;
    *db_out = NULL;
    if (!vireo_os_path_is_safe(path)) return VIREO_ERR_INVALID_ARG;

    vireo_config_t cfg;
    if (config) cfg = *config;
    else vireo_config_init(&cfg);

    if ((cfg.open_flags & VIREO_OPEN_ENCRYPTED) && !cfg.has_encryption_key) {
        return VIREO_ERR_INVALID_ARG;
    }

    if (cfg.max_memory_bytes == 0) cfg.max_memory_bytes = 16u * 1024u * 1024u;
    if (cfg.page_cache_bytes == 0) cfg.page_cache_bytes = 4u * 1024u * 1024u;
    if (cfg.write_buffer_bytes == 0) cfg.write_buffer_bytes = 512u * 1024u;
    if (cfg.max_file_bytes == 0) cfg.max_file_bytes = 64u * 1024u * 1024u;
    if (cfg.max_partitions == 0) cfg.max_partitions = 256u;
    if (cfg.max_open_fds == 0) cfg.max_open_fds = 32u;
    if (cfg.max_result_bytes == 0) cfg.max_result_bytes = 1024u * 1024u;
    if (cfg.max_record_bytes == 0) cfg.max_record_bytes = 64u * 1024u;
    if (cfg.max_batch_records == 0) cfg.max_batch_records = 1024u;
    if (cfg.flush_interval_ms == 0) cfg.flush_interval_ms = 1000u;
    if (cfg.min_free_disk_bytes == 0) cfg.min_free_disk_bytes = 1024u * 1024u;
    if (cfg.partition_window_sec == 0) cfg.partition_window_sec = 3600u;
    if (cfg.partition_max_records == 0) cfg.partition_max_records = 100000u;
    if (cfg.clock_rollback_margin_sec == 0) cfg.clock_rollback_margin_sec = 300u;
    if (cfg.wal_max_segment_bytes == 0) cfg.wal_max_segment_bytes = 4u * 1024u * 1024u;
    if (cfg.wal_max_segments == 0) cfg.wal_max_segments = 8u;
    if (cfg.sparse_index_interval == 0) cfg.sparse_index_interval = 64u;
    if (cfg.lock_timeout_ms == 0) cfg.lock_timeout_ms = 5000u;
    if (cfg.maint_max_io_bytes == 0) cfg.maint_max_io_bytes = 8u * 1024u * 1024u;
    if (cfg.maint_max_partitions == 0) cfg.maint_max_partitions = 4u;
    if (cfg.maint_max_duration_ms == 0) cfg.maint_max_duration_ms = 200u;
    if (cfg.file_mode == 0) cfg.file_mode = 0600u;
    if (cfg.dir_mode == 0) cfg.dir_mode = 0700u;

    vireo_db *db = (vireo_db *)calloc(1, sizeof(*db));
    if (!db) return VIREO_ERR_NO_MEMORY;
    snprintf(db->root_dir, sizeof(db->root_dir), "%s", path);
    db->cfg = cfg;
    db->wal.fd = -1;
    db->flock.fd = -1;
    db->flock.supported = 1;
    db->logger.level = cfg.log_level;
    db->logger.cb = cfg.log_cb;
    db->logger.user_data = cfg.log_user_data;
    db->logger.rate_window_ms = cfg.log_rate_window_ms > 0 ? cfg.log_rate_window_ms : 200u;
    db->logger.log_fd = -1;
    db->read_only = (cfg.open_flags & (VIREO_OPEN_READ_ONLY | VIREO_OPEN_SALVAGE_MODE)) ? 1 : 0;
    db->hash_chain_enabled = (cfg.open_flags & VIREO_OPEN_HASH_CHAIN) ? 1 : 0;

    int err = vireo_os_join_path(db->tmp_dir, sizeof(db->tmp_dir), path, "tmp");
    if (err != VIREO_OK) { free(db); return err; }

    if (cfg.log_file_path && cfg.log_file_path[0]) {
        err = vireo_log_open_file(&db->logger, cfg.log_file_path,
                                  cfg.log_max_bytes, cfg.log_max_files, cfg.file_mode);
        if (err != VIREO_OK) { free(db); return err; }
    }

    err = vireo_mem_init(&db->mem, cfg.max_memory_bytes);
    if (err != VIREO_OK) { vireo_log_close_file(&db->logger); free(db); return err; }
    err = vireo_cache_init(&db->cache, &db->mem, cfg.page_cache_bytes);
    if (err != VIREO_OK) { vireo_mem_destroy(&db->mem); vireo_log_close_file(&db->logger); free(db); return err; }
    if (pthread_rwlock_init(&db->meta_rwlock, NULL) != 0) {
        vireo_cache_destroy(&db->cache);
        vireo_mem_destroy(&db->mem);
        vireo_log_close_file(&db->logger);
        free(db);
        return VIREO_ERR_INTERNAL;
    }
    if (pthread_mutex_init(&db->write_mu, NULL) != 0) {
        pthread_rwlock_destroy(&db->meta_rwlock);
        vireo_cache_destroy(&db->cache);
        vireo_mem_destroy(&db->mem);
        vireo_log_close_file(&db->logger);
        free(db);
        return VIREO_ERR_INTERNAL;
    }
    if (pthread_mutex_init(&db->state_mu, NULL) != 0) {
        pthread_mutex_destroy(&db->write_mu);
        pthread_rwlock_destroy(&db->meta_rwlock);
        vireo_cache_destroy(&db->cache);
        vireo_mem_destroy(&db->mem);
        vireo_log_close_file(&db->logger);
        free(db);
        return VIREO_ERR_INTERNAL;
    }

    int exists = vireo_os_file_exists(path);
    if (!exists && !(cfg.open_flags & VIREO_OPEN_CREATE)) {
        err = VIREO_ERR_NOT_FOUND;
        goto fail;
    }

    if (!db->read_only) {
        const char *subdirs[] = {
            "", "manifest", "manifest/partitions", "wal", "data", "archive", "tmp", "locks"
        };
        for (size_t i = 0; i < sizeof(subdirs) / sizeof(subdirs[0]); i++) {
            char sp[VIREO_MAX_PATH_LEN];
            if (subdirs[i][0] == '\0') snprintf(sp, sizeof(sp), "%s", path);
            else if (vireo_os_join_path(sp, sizeof(sp), path, subdirs[i]) != VIREO_OK) {
                err = VIREO_ERR_TOO_LARGE;
                goto fail;
            }
            err = vireo_os_mkdir_p(sp, cfg.dir_mode);
            if (err != VIREO_OK) goto fail;
        }
    }

    /* Acquire cross-process file lock */
    if (!(cfg.open_flags & VIREO_OPEN_SINGLE_PROC)) {
        char lpath[VIREO_MAX_PATH_LEN];
        err = vireo_os_join_path(lpath, sizeof(lpath), path, "locks/vireo.lock");
        if (err != VIREO_OK) goto fail;
        err = vireo_os_lock_acquire(&db->flock, lpath, cfg.file_mode,
                                    db->read_only, cfg.lock_timeout_ms,
                                    (cfg.open_flags & VIREO_OPEN_STRICT_LOCK) ? 1 : 0);
        if (err != VIREO_OK) goto fail;
    }

    /* Roll forward any committed key rotation journal BEFORE wiping tmp/. */
    err = recover_rekey_journal(db);
    if (err != VIREO_OK) goto fail;

    /* Clean leftover temp files on writable open */
    if (!db->read_only) {
        (void)vireo_os_clean_dir_files(db->tmp_dir);
    }

    /* Load or initialize meta.json */
    char meta_path[VIREO_MAX_PATH_LEN];
    char meta_bak_path[VIREO_MAX_PATH_LEN];
    err = vireo_os_join_path(meta_path, sizeof(meta_path), path, "meta.json");
    if (err != VIREO_OK) goto fail;
    err = vireo_os_join_path(meta_bak_path, sizeof(meta_bak_path), path, "meta.json.bak");
    if (err != VIREO_OK) goto fail;
    if (vireo_os_file_exists(meta_path) || vireo_os_file_exists(meta_bak_path)) {
        int used_bak = 0;
        err = vireo_meta_load(path, &db->meta, &used_bak);
        if (err != VIREO_OK) {
            if (cfg.open_flags & VIREO_OPEN_SALVAGE_MODE) {
                memset(&db->meta, 0, sizeof(db->meta));
                db->meta.format_version = VIREO_FORMAT_VERSION;
                db->meta.next_part_id = 1;
                db->meta.wal_active_seg = 1;
                db->degraded_corrupt = 1;
            } else {
                goto fail;
            }
        } else if (used_bak) {
            db->degraded_corrupt = 1;
            vireo_log_emit(&db->logger, VIREO_LOG_WARN, "recovered meta.json from backup");
            if (!db->read_only) (void)vireo_meta_save(path, &db->meta, cfg.file_mode, 0);
        }
        if (db->meta.has_hash_chain) db->hash_chain_enabled = 1;
        if (db->meta.is_encrypted) {
            if (!(cfg.open_flags & VIREO_OPEN_ENCRYPTED) || !cfg.has_encryption_key ||
                cfg.encryption_key.key_id != db->meta.enc_key_id) {
                err = VIREO_ERR_AUTH_FAILED;
                goto fail;
            }
            db->encrypted = 1;
            db->cache.zeroize_on_free = 1;
        } else if (cfg.open_flags & VIREO_OPEN_ENCRYPTED) {
            err = VIREO_ERR_BAD_STATE;
            goto fail;
        }
    } else if (cfg.open_flags & VIREO_OPEN_SALVAGE_MODE) {
        memset(&db->meta, 0, sizeof(db->meta));
        db->meta.format_version = VIREO_FORMAT_VERSION;
        db->meta.next_part_id = 1;
        db->meta.wal_active_seg = 1;
        db->degraded_corrupt = 1;
        if (cfg.open_flags & VIREO_OPEN_ENCRYPTED) {
            db->meta.is_encrypted = 1;
            db->meta.enc_key_id = cfg.encryption_key.key_id;
            db->encrypted = 1;
            db->cache.zeroize_on_free = 1;
        }
        vireo_log_emit(&db->logger, VIREO_LOG_WARN,
                       "meta.json missing in salvage mode; scanning data partitions");
    } else {
        if (!(cfg.open_flags & VIREO_OPEN_CREATE)) { err = VIREO_ERR_NOT_FOUND; goto fail; }
        db->meta.format_version = VIREO_FORMAT_VERSION;
        db->meta.created_ts_ms = vireo_os_now_utc_ms();
        db->meta.next_part_id = 1;
        db->meta.wal_active_seg = 1;
        db->meta.has_hash_chain = db->hash_chain_enabled;
        if (cfg.open_flags & VIREO_OPEN_ENCRYPTED) {
            db->meta.is_encrypted = 1;
            db->meta.enc_key_id = cfg.encryption_key.key_id;
            db->encrypted = 1;
            db->cache.zeroize_on_free = 1;
        }
        err = vireo_meta_save(path, &db->meta, cfg.file_mode, 0);
        if (err != VIREO_OK) goto fail;
    }

    /* Load partition manifest index */
    char midx_path[VIREO_MAX_PATH_LEN];
    char midx_bak[VIREO_MAX_PATH_LEN];
    uint64_t *ids = NULL;
    size_t id_count = 0;
    int idx_bak = 0;
    int midx_exists = (vireo_os_join_path(midx_path, sizeof(midx_path), path, "manifest/partitions.idx") == VIREO_OK &&
                       vireo_os_file_exists(midx_path)) ||
                      (vireo_os_join_path(midx_bak, sizeof(midx_bak), path, "manifest/partitions.idx.bak") == VIREO_OK &&
                       vireo_os_file_exists(midx_bak));
    err = midx_exists ? vireo_manifest_idx_load(path, &ids, &id_count, &idx_bak) : VIREO_ERR_NOT_FOUND;
    if (err == VIREO_OK) {
        if (idx_bak) {
            db->degraded_corrupt = 1;
            vireo_log_emit(&db->logger, VIREO_LOG_WARN, "recovered manifest/partitions.idx from backup/scan");
        }
        for (size_t i = 0; i < id_count; i++) {
            vireo_part_meta_t pm;
            int pm_bak = 0;
            int perr = vireo_part_meta_load(path, ids[i], &pm, &pm_bak);
            if (perr != VIREO_OK) {
                db->corrupt_records++;
                db->degraded_corrupt = 1;
                vireo_log_emit(&db->logger, VIREO_LOG_WARN,
                               "skipping unreadable partition manifest p%06llu",
                               (unsigned long long)ids[i]);
                continue;
            }
            if (pm_bak) {
                db->degraded_corrupt = 1;
                if (!db->read_only) (void)vireo_part_meta_save(path, &pm, cfg.file_mode, 0);
            }
            if (pm.id >= db->meta.next_part_id) db->meta.next_part_id = pm.id + 1;
            if (pm.max_seq > db->meta.last_seq) db->meta.last_seq = pm.max_seq;
            if (pm.max_ts_ms > db->meta.last_ts_ms) db->meta.last_ts_ms = pm.max_ts_ms;

            vireo_part_slot_t *slot = (vireo_part_slot_t *)calloc(1, sizeof(*slot));
            if (!slot) { free(ids); err = VIREO_ERR_NO_MEMORY; goto fail; }
            slot->meta = pm;
            slot->write_fd = -1;
            (void)add_part_slot_locked(db, slot);
        }
        free(ids);
    }

    /* Salvage fallback: scan data/<category> .vdb files directly when manifests are missing/corrupt. */
    if ((cfg.open_flags & VIREO_OPEN_SALVAGE_MODE) && db->part_count == 0) {
        char data_root[VIREO_MAX_PATH_LEN];
        if (vireo_os_join_path(data_root, sizeof(data_root), path, "data") == VIREO_OK) {
            DIR *dd = opendir(data_root);
            if (dd) {
                const vireo_key_t *skey = db->encrypted ? &db->cfg.encryption_key : NULL;
                struct dirent *cat_ent;
                while ((cat_ent = readdir(dd)) != NULL) {
                    if (cat_ent->d_name[0] == '.') continue;
                    size_t clen = strlen(cat_ent->d_name);
                    if (clen >= VIREO_MAX_CATEGORY_LEN) continue;
                    if (vireo_os_validate_name(cat_ent->d_name, VIREO_MAX_CATEGORY_LEN) != VIREO_OK) continue;
                    char cat_dir[VIREO_MAX_PATH_LEN];
                    if (vireo_os_join_path(cat_dir, sizeof(cat_dir), data_root, cat_ent->d_name) != VIREO_OK) continue;
                    DIR *cd = opendir(cat_dir);
                    if (!cd) continue;
                    struct dirent *fent;
                    while ((fent = readdir(cd)) != NULL) {
                        size_t flen = strlen(fent->d_name);
                        if (flen < 5 || strcmp(fent->d_name + flen - 4, ".vdb") != 0) continue;
                        if (5u + clen + 1u + flen >= 128u) continue;
                        unsigned long long pid = 0;
                        if (sscanf(fent->d_name, "p%llu_", &pid) != 1 || pid == 0) continue;
                        char vdb_path[VIREO_MAX_PATH_LEN];
                        if (vireo_os_join_path(vdb_path, sizeof(vdb_path), cat_dir, fent->d_name) != VIREO_OK) continue;
                        vireo_part_slot_t *slot = (vireo_part_slot_t *)calloc(1, sizeof(*slot));
                        if (!slot) continue;
                        slot->write_fd = -1;
                        slot->meta.id = (uint64_t)pid;
                        memcpy(slot->meta.category, cat_ent->d_name, clen + 1u);
                        slot->meta.format_version = VIREO_FORMAT_VERSION;
                        slot->meta.state = VIREO_PART_SEALED;
                        int rn = snprintf(slot->meta.data_relpath, sizeof(slot->meta.data_relpath),
                                          "data/%.*s/%.*s",
                                          (int)(VIREO_MAX_CATEGORY_LEN - 1u), cat_ent->d_name,
                                          (int)(sizeof(slot->meta.data_relpath) - VIREO_MAX_CATEGORY_LEN - 8u), fent->d_name);
                        if (rn < 0 || (size_t)rn >= sizeof(slot->meta.data_relpath)) {
                            free(slot);
                            continue;
                        }
                        uint64_t bad = 0, vend = 0;
                        vireo_part_index_t idx;
                        memset(&idx, 0, sizeof(idx));
                        if (vireo_part_scan_and_index(vdb_path, slot->meta.id, 0, skey,
                                                      &slot->meta, &idx, &bad, &vend) == VIREO_OK &&
                            slot->meta.record_count > 0) {
                            if (bad > 0) {
                                db->corrupt_records += bad;
                                db->degraded_corrupt = 1;
                            }
                            if (slot->meta.id >= db->meta.next_part_id) db->meta.next_part_id = slot->meta.id + 1;
                            if (slot->meta.max_seq > db->meta.last_seq) db->meta.last_seq = slot->meta.max_seq;
                            if (slot->meta.max_ts_ms > db->meta.last_ts_ms) db->meta.last_ts_ms = slot->meta.max_ts_ms;
                            slot->idx = idx;
                            slot->idx_loaded = 1;
                            db->degraded_corrupt = 1;
                            (void)add_part_slot_locked(db, slot);
                        } else {
                            vireo_index_free(&idx);
                            free(slot);
                        }
                    }
                    closedir(cd);
                }
                closedir(dd);
            }
        }
    }

    /* Complete interrupted PENDING_DELETE cleanups & scan/repair unsealed .vdb files */
    if (!db->read_only) {
        for (size_t i = 0; i < db->part_count; i++) {
            vireo_part_slot_t *s = db->parts[i];
            if (!s) continue;
            if (s->meta.state == VIREO_PART_PENDING_DELETE) {
                (void)vireo_db_delete_part_files_locked(db, s);
                db->maint_deleted_partitions++;
                continue;
            }
            if (!s->meta.is_archived && s->meta.data_relpath[0]) {
                char vdb_path[VIREO_MAX_PATH_LEN];
                if (vireo_db_full_path(db, s->meta.data_relpath, vdb_path, sizeof(vdb_path)) == VIREO_OK) {
                    if (s->meta.state == VIREO_PART_ACTIVE || s->meta.state == VIREO_PART_SEALING) {
                        uint64_t bad = 0, vend = 0;
                        vireo_part_index_t rebuilt;
                        memset(&rebuilt, 0, sizeof(rebuilt));
                        const vireo_key_t *enc_key = db->encrypted ? &db->cfg.encryption_key : NULL;
                        if (vireo_part_scan_and_index(vdb_path, s->meta.id, 1, enc_key, &s->meta,
                                                      &rebuilt, &bad, &vend) == VIREO_OK) {
                            if (bad > 0) {
                                db->corrupt_records += bad;
                                db->degraded_corrupt = 1;
                                vireo_log_emit(&db->logger, VIREO_LOG_WARN,
                                               "isolated %llu corrupt block(s) in partition %llu",
                                               (unsigned long long)bad, (unsigned long long)s->meta.id);
                            }
                            if (s->meta.max_seq > db->meta.last_seq) db->meta.last_seq = s->meta.max_seq;
                            vireo_index_free(&s->idx);
                            s->idx = rebuilt;
                            s->idx_loaded = 1;
                            (void)vireo_part_meta_save(db->root_dir, &s->meta, cfg.file_mode, 0);
                        } else {
                            vireo_index_free(&rebuilt);
                        }
                    } else if (s->meta.idx_relpath[0]) {
                        char idx_path[VIREO_MAX_PATH_LEN];
                        if (vireo_db_full_path(db, s->meta.idx_relpath, idx_path, sizeof(idx_path)) == VIREO_OK &&
                            vireo_os_file_exists(idx_path)) {
                            vireo_part_index_t test_idx;
                            if (vireo_index_load(idx_path, &test_idx) != VIREO_OK) {
                                s->meta.index_corrupt = 1;
                                db->degraded_index = 1;
                            } else {
                                s->idx = test_idx;
                                s->idx_loaded = 1;
                            }
                        }
                    }
                }
            }
        }
    }

    /* WAL recovery */
    vireo_wal_record_t *wrecs = NULL;
    size_t wcount = 0;
    uint64_t max_tx = db->meta.wal_checkpoint_tx;
    uint64_t wal_corrupt = 0;
    uint32_t max_seg = db->meta.wal_active_seg;
    const vireo_key_t *enc_key = db->encrypted ? &db->cfg.encryption_key : NULL;
    int werr = vireo_wal_recover(path, db->meta.wal_checkpoint_tx, !db->read_only,
                                 enc_key, &wrecs, &wcount, &max_tx, &wal_corrupt, &max_seg);
    if (werr == VIREO_ERR_AUTH_FAILED) {
        err = VIREO_ERR_AUTH_FAILED;
        goto fail;
    }
    if (werr == VIREO_OK) {
        if (wal_corrupt > 0) {
            db->corrupt_records += wal_corrupt;
            db->degraded_corrupt = 1;
            vireo_log_emit(&db->logger, VIREO_LOG_WARN,
                           "truncated %llu corrupt WAL frame(s) during recovery",
                           (unsigned long long)wal_corrupt);
        }
        if (max_seg > db->meta.wal_active_seg) db->meta.wal_active_seg = max_seg;
        if (!db->read_only && wcount > 0) {
            (void)replay_wal_records(db, wrecs, wcount);
        }
        vireo_wal_free_records(wrecs, wcount);
    }

    err = vireo_wal_open(&db->wal, path, db->meta.wal_active_seg,
                         max_tx, cfg.wal_max_segment_bytes,
                         cfg.wal_max_segments, cfg.file_mode, db->read_only,
                         enc_key);
    if (err != VIREO_OK) goto fail;

    if (!db->read_only) {
        (void)vireo_meta_save(db->root_dir, &db->meta, cfg.file_mode, 0);
        (void)vireo_db_save_manifest_idx_locked(db);
    }

    err = bg_worker_start(db);
    if (err != VIREO_OK) goto fail;

    *db_out = db;
    return VIREO_OK;

fail:
    bg_worker_stop(db);
    vireo_wal_close(&db->wal);
    vireo_os_lock_release(&db->flock);
    for (size_t i = 0; i < db->part_count; i++) {
        if (db->parts[i]) {
            close_slot_write_fd(db, db->parts[i]);
            vireo_index_free(&db->parts[i]->idx);
            free(db->parts[i]);
        }
    }
    free(db->parts);
    pthread_mutex_destroy(&db->state_mu);
    pthread_mutex_destroy(&db->write_mu);
    pthread_rwlock_destroy(&db->meta_rwlock);
    vireo_guard_zeroize(&db->cfg.encryption_key, sizeof(db->cfg.encryption_key));
    vireo_cache_destroy(&db->cache);
    vireo_mem_destroy(&db->mem);
    vireo_log_close_file(&db->logger);
    free(db);
    return err;
}

int vireo_internal_close(vireo_db *db) {
    if (!db) return VIREO_OK;
    bg_worker_stop(db);
    int flush_err = VIREO_OK;
    if (!db->read_only) {
        pthread_mutex_lock(&db->write_mu);
        flush_err = vireo_db_flush_locked(db, 1);
        (void)vireo_meta_save(db->root_dir, &db->meta, db->cfg.file_mode, 0);
        (void)vireo_db_save_manifest_idx_locked(db);
        pthread_mutex_unlock(&db->write_mu);
    }

    vireo_wal_close(&db->wal);

    for (size_t i = 0; i < db->wbuf_count; i++) {
        clear_wbuf(db, &db->wbufs[i]);
        free(db->wbufs[i].recs);
    }
    free(db->wbufs);

    for (size_t i = 0; i < db->part_count; i++) {
        if (db->parts[i]) {
            close_slot_write_fd(db, db->parts[i]);
            vireo_index_free(&db->parts[i]->idx);
            free(db->parts[i]);
        }
    }
    free(db->parts);

    vireo_os_lock_release(&db->flock);
    pthread_mutex_destroy(&db->state_mu);
    pthread_mutex_destroy(&db->write_mu);
    pthread_rwlock_destroy(&db->meta_rwlock);
    vireo_guard_zeroize(&db->cfg.encryption_key, sizeof(db->cfg.encryption_key));
    vireo_cache_destroy(&db->cache);
    vireo_mem_destroy(&db->mem);
    vireo_log_close_file(&db->logger);
    free(db);
    return flush_err;
}

int vireo_internal_insert_batch(vireo_db *db,
                                const vireo_record_t *records,
                                size_t count,
                                vireo_batch_status_t *statuses,
                                size_t *succeeded) {
    if (!db || (!records && count > 0)) return VIREO_ERR_INVALID_ARG;
    if (succeeded) *succeeded = 0;
    if (count == 0) return VIREO_OK;
    if (db->read_only || db->read_only_degraded) {
        return db->degraded_disk_full ? VIREO_ERR_DISK_FULL : VIREO_ERR_READ_ONLY;
    }

    int err = vireo_db_lock_write(db);
    if (err != VIREO_OK) return err;

    /* Disk space guard before accepting writes */
    int dferr = 0;
    if (vireo_db_consume_fault(db, VIREO_FAULT_DISK_FULL, &dferr)) {
        db->degraded_disk_full = 1;
        db->read_only_degraded = 1;
        vireo_db_set_error(db, "disk full fault active");
        vireo_db_unlock_write(db);
        return VIREO_ERR_DISK_FULL;
    }
    uint64_t free_bytes = 0;
    if (vireo_os_disk_free(db->root_dir, &free_bytes) == VIREO_OK &&
        free_bytes < db->cfg.min_free_disk_bytes) {
        db->degraded_disk_full = 1;
        db->read_only_degraded = 1;
        vireo_db_set_error(db, "disk free %llu below min threshold %llu",
                           (unsigned long long)free_bytes,
                           (unsigned long long)db->cfg.min_free_disk_bytes);
        vireo_db_unlock_write(db);
        return VIREO_ERR_DISK_FULL;
    }

    size_t ok_cnt = 0;
    size_t fail_cnt = 0;
    int first_err = VIREO_OK;

    for (size_t i = 0; i < count; i++) {
        const vireo_record_t *rec = &records[i];
        const char *cat = (rec->category && rec->category[0] != '\0') ? rec->category : "audit";
        if (vireo_os_validate_name(cat, VIREO_MAX_CATEGORY_LEN) != VIREO_OK) {
            if (statuses) { statuses[i].err = VIREO_ERR_INVALID_ARG; statuses[i].seq = 0; statuses[i].partition_id = 0; }
            if (first_err == VIREO_OK) first_err = VIREO_ERR_INVALID_ARG;
            fail_cnt++;
            db->write_failures++;
            continue;
        }

        int64_t ts_ms = rec->ts_ms != 0 ? rec->ts_ms : vireo_os_now_utc_ms();
        uint64_t seq = rec->seq != 0 ? rec->seq : (db->meta.last_seq + 1u);

        /* Clock rollback detection (overflow-safe) */
        uint64_t margin_ms = (db->cfg.clock_rollback_margin_sec > UINT64_MAX / 1000u)
                           ? UINT64_MAX
                           : (db->cfg.clock_rollback_margin_sec * 1000u);
        if (db->meta.last_ts_ms > 0 && ts_ms < db->meta.last_ts_ms &&
            ((uint64_t)db->meta.last_ts_ms - (uint64_t)ts_ms) > margin_ms) {
            db->clock_rollback_warnings++;
            db->degraded_clock_rollback = 1;
            vireo_log_emit(&db->logger, VIREO_LOG_WARN,
                           "clock rollback detected: rec_ts=%lld last_ts=%lld",
                           (long long)ts_ms, (long long)db->meta.last_ts_ms);
        }

        uint8_t *enc = NULL;
        size_t enc_len = 0;
        uint8_t new_hash[32];
        int eerr = vireo_record_encode(rec, seq, ts_ms, db->cfg.max_record_bytes,
                                       db->hash_chain_enabled, db->meta.last_hash,
                                       new_hash, &enc, &enc_len);
        if (eerr != VIREO_OK) {
            if (statuses) { statuses[i].err = eerr; statuses[i].seq = 0; statuses[i].partition_id = 0; }
            if (first_err == VIREO_OK) first_err = eerr;
            fail_cnt++;
            db->write_failures++;
            continue;
        }

        /* Enforce hard memory budget for buffered record copy */
        uint8_t *tracked = (uint8_t *)vireo_mem_alloc(&db->mem, enc_len);
        if (!tracked) {
            free(enc);
            if (statuses) { statuses[i].err = VIREO_ERR_NO_MEMORY; statuses[i].seq = 0; statuses[i].partition_id = 0; }
            if (first_err == VIREO_OK) first_err = VIREO_ERR_NO_MEMORY;
            fail_cnt++;
            db->write_failures++;
            continue;
        }
        memcpy(tracked, enc, enc_len);
        free(enc);

        vireo_write_buf_t *wb = get_or_create_wbuf(db, cat);
        if (!wb) {
            vireo_mem_free(&db->mem, tracked, enc_len);
            if (statuses) { statuses[i].err = VIREO_ERR_NO_MEMORY; statuses[i].seq = 0; statuses[i].partition_id = 0; }
            if (first_err == VIREO_OK) first_err = VIREO_ERR_NO_MEMORY;
            fail_cnt++;
            db->write_failures++;
            continue;
        }

        vireo_part_slot_t *slot = find_active_part_locked(db, cat);
        if (slot && should_roll_part(db, slot, ts_ms, wb->count, wb->bytes + enc_len)) {
            int serr = vireo_db_seal_part_locked(db, slot);
            if (serr != VIREO_OK) {
                vireo_mem_free(&db->mem, tracked, enc_len);
                if (statuses) { statuses[i].err = serr; statuses[i].seq = 0; statuses[i].partition_id = 0; }
                if (first_err == VIREO_OK) first_err = serr;
                fail_cnt++;
                db->write_failures++;
                continue;
            }
            slot = NULL;
        }
        if (!slot) {
            int cerr = create_new_partition_locked(db, cat, ts_ms, &slot);
            if (cerr != VIREO_OK) {
                vireo_mem_free(&db->mem, tracked, enc_len);
                if (statuses) { statuses[i].err = cerr; statuses[i].seq = 0; statuses[i].partition_id = 0; }
                if (first_err == VIREO_OK) first_err = cerr;
                fail_cnt++;
                db->write_failures++;
                continue;
            }
        }
        wb->part_id = slot->meta.id;

        if (wb->count == wb->cap) {
            size_t ncap = wb->cap == 0 ? 64u : wb->cap * 2u;
            vireo_wbuf_rec_t *np = (vireo_wbuf_rec_t *)realloc(wb->recs, ncap * sizeof(*np));
            if (!np) {
                vireo_mem_free(&db->mem, tracked, enc_len);
                if (statuses) { statuses[i].err = VIREO_ERR_NO_MEMORY; statuses[i].seq = 0; statuses[i].partition_id = 0; }
                if (first_err == VIREO_OK) first_err = VIREO_ERR_NO_MEMORY;
                fail_cnt++;
                db->write_failures++;
                continue;
            }
            wb->recs = np;
            wb->cap = ncap;
        }

        if (wb->count == 0) {
            wb->has_base = 1;
            wb->base_last_seq = db->meta.last_seq;
            wb->base_last_ts_ms = db->meta.last_ts_ms;
            memcpy(wb->base_last_hash, db->meta.last_hash, 32);
        }

        vireo_wbuf_rec_t *wr = &wb->recs[wb->count++];
        memset(wr, 0, sizeof(*wr));
        wr->part_id = slot->meta.id;
        wr->seq = seq;
        wr->ts_ms = ts_ms;
        wr->level = rec->level;
        wr->event_type = rec->event_type;
        if (rec->device_id) snprintf(wr->device_id, sizeof(wr->device_id), "%s", rec->device_id);
        wr->data = tracked;
        wr->len = enc_len;
        wb->bytes += enc_len;

        pthread_rwlock_wrlock(&db->meta_rwlock);
        if (seq > db->meta.last_seq) db->meta.last_seq = seq;
        if (ts_ms > db->meta.last_ts_ms) db->meta.last_ts_ms = ts_ms;
        if (db->hash_chain_enabled) memcpy(db->meta.last_hash, new_hash, 32);
        db->write_count++;
        db->write_bytes += enc_len;
        pthread_rwlock_unlock(&db->meta_rwlock);

        if (statuses) {
            statuses[i].err = VIREO_OK;
            statuses[i].seq = seq;
            statuses[i].partition_id = slot->meta.id;
        }
        ok_cnt++;

        uint64_t now_mono = vireo_os_now_mono_ms();
        int need_flush = (wb->bytes >= db->cfg.write_buffer_bytes) ||
                         (wb->count >= db->cfg.max_batch_records) ||
                         (db->cfg.sync_mode == VIREO_SYNC_FULL) ||
                         ((now_mono - wb->last_flush_ms) >= db->cfg.flush_interval_ms);
        if (need_flush) {
            int ferr = flush_one_wbuf_locked(db, wb, db->cfg.sync_mode == VIREO_SYNC_FULL);
            if (ferr != VIREO_OK) {
                if (first_err == VIREO_OK) first_err = ferr;
                size_t dropped = wb->count;
                pthread_rwlock_wrlock(&db->meta_rwlock);
                db->write_failures += dropped;
                if (db->write_count >= dropped) db->write_count -= dropped;
                else db->write_count = 0;
                pthread_rwlock_unlock(&db->meta_rwlock);
                mark_dropped_wbuf_statuses(wb, statuses, count, ferr);
                if (statuses) statuses[i].err = ferr;
                if (ok_cnt >= dropped) ok_cnt -= dropped;
                else ok_cnt = 0;
                fail_cnt += dropped;
                /* Roll back failed buffered records & meta tail so caller can retry safely */
                rollback_wbuf_locked(db, wb);
                break;
            }
        }
    }

    /* Flush batch if sync_mode != BUFFER and caller passed multiple records */
    if (count > 1 && db->cfg.sync_mode != VIREO_SYNC_BUFFER) {
        for (size_t bi = 0; bi < db->wbuf_count; bi++) {
            vireo_write_buf_t *wb = &db->wbufs[bi];
            if (wb->count == 0) continue;
            int ferr = flush_one_wbuf_locked(db, wb, 1);
            if (ferr != VIREO_OK) {
                if (first_err == VIREO_OK) first_err = ferr;
                size_t dropped = wb->count;
                pthread_rwlock_wrlock(&db->meta_rwlock);
                db->write_failures += dropped;
                if (db->write_count >= dropped) db->write_count -= dropped;
                else db->write_count = 0;
                pthread_rwlock_unlock(&db->meta_rwlock);
                mark_dropped_wbuf_statuses(wb, statuses, count, ferr);
                if (ok_cnt >= dropped) ok_cnt -= dropped;
                else ok_cnt = 0;
                fail_cnt += dropped;
                rollback_wbuf_locked(db, wb);
            }
        }
    }

    vireo_db_unlock_write(db);
    if (succeeded) *succeeded = ok_cnt;
    if (fail_cnt > 0 && ok_cnt > 0) return VIREO_ERR_PARTIAL_FAILURE;
    return first_err;
}

int vireo_internal_flush(vireo_db *db, int force_sync) {
    if (!db) return VIREO_ERR_INVALID_ARG;
    if (db->read_only) return VIREO_OK;
    int err = vireo_db_lock_write(db);
    if (err != VIREO_OK) return err;
    err = vireo_db_flush_locked(db, force_sync);
    vireo_db_unlock_write(db);
    return err;
}

int vireo_internal_rotate(vireo_db *db, const char *category) {
    if (!db) return VIREO_ERR_INVALID_ARG;
    if (db->read_only) return VIREO_ERR_READ_ONLY;
    int err = vireo_db_lock_write(db);
    if (err != VIREO_OK) return err;
    int first_err = VIREO_OK;
    for (size_t i = 0; i < db->part_count; i++) {
        vireo_part_slot_t *s = db->parts[i];
        if (s && !s->deleted_in_mem && s->meta.state == VIREO_PART_ACTIVE) {
            if (!category || strcmp(s->meta.category, category) == 0) {
                int serr = vireo_db_seal_part_locked(db, s);
                if (serr != VIREO_OK && first_err == VIREO_OK) first_err = serr;
            }
        }
    }
    vireo_db_unlock_write(db);
    return first_err;
}

int vireo_internal_delete_partition(vireo_db *db, uint64_t part_id) {
    if (!db || part_id == 0) return VIREO_ERR_INVALID_ARG;
    if (db->read_only) return VIREO_ERR_READ_ONLY;

    int err = vireo_db_lock_write(db);
    if (err != VIREO_OK) return err;

    pthread_rwlock_wrlock(&db->meta_rwlock);
    vireo_part_slot_t *slot = vireo_db_find_part_locked(db, part_id);
    if (!slot) {
        pthread_rwlock_unlock(&db->meta_rwlock);
        vireo_db_unlock_write(db);
        return VIREO_ERR_NOT_FOUND;
    }
    if (slot->meta.state == VIREO_PART_ACTIVE) {
        pthread_rwlock_unlock(&db->meta_rwlock);
        vireo_db_unlock_write(db);
        return VIREO_ERR_BAD_STATE;
    }

    /* Step 1: persist PENDING_DELETE before touching files */
    slot->meta.state = VIREO_PART_PENDING_DELETE;
    err = vireo_part_meta_save(db->root_dir, &slot->meta, db->cfg.file_mode, 0);
    if (err != VIREO_OK) {
        pthread_rwlock_unlock(&db->meta_rwlock);
        vireo_db_unlock_write(db);
        return err;
    }

    int ferr = 0;
    if (vireo_db_consume_fault(db, VIREO_FAULT_DELETE_CRASH, &ferr)) {
        pthread_rwlock_unlock(&db->meta_rwlock);
        vireo_db_unlock_write(db);
        return ferr; /* Simulates crash after PENDING_DELETE persisted */
    }

    if (slot->ref_count > 0) {
        pthread_rwlock_unlock(&db->meta_rwlock);
        vireo_db_unlock_write(db);
        return VIREO_ERR_LOCK_BUSY;
    }

    err = vireo_db_delete_part_files_locked(db, slot);
    if (err == VIREO_OK) {
        db->maint_deleted_partitions++;
        vireo_log_emit(&db->logger, VIREO_LOG_INFO, "deleted partition %llu", (unsigned long long)part_id);
    }
    pthread_rwlock_unlock(&db->meta_rwlock);
    vireo_db_unlock_write(db);
    return err;
}

int vireo_internal_archive_partition(vireo_db *db, uint64_t part_id) {
    if (!db || part_id == 0) return VIREO_ERR_INVALID_ARG;
    if (db->read_only) return VIREO_ERR_READ_ONLY;

    int err = vireo_db_lock_write(db);
    if (err != VIREO_OK) return err;

    pthread_rwlock_wrlock(&db->meta_rwlock);
    vireo_part_slot_t *slot = vireo_db_find_part_locked(db, part_id);
    if (!slot) {
        pthread_rwlock_unlock(&db->meta_rwlock);
        vireo_db_unlock_write(db);
        return VIREO_ERR_NOT_FOUND;
    }
    if (slot->meta.state != VIREO_PART_SEALED || slot->meta.is_archived) {
        pthread_rwlock_unlock(&db->meta_rwlock);
        vireo_db_unlock_write(db);
        return VIREO_ERR_BAD_STATE;
    }
    if (slot->ref_count > 0) {
        pthread_rwlock_unlock(&db->meta_rwlock);
        vireo_db_unlock_write(db);
        return VIREO_ERR_LOCK_BUSY;
    }
    slot->meta.state = VIREO_PART_ARCHIVING;
    vireo_part_meta_t pm = slot->meta;
    pthread_rwlock_unlock(&db->meta_rwlock);

    char arch_dir_rel[64], arch_dir[VIREO_MAX_PATH_LEN];
    snprintf(arch_dir_rel, sizeof(arch_dir_rel), "archive/%s", pm.category);
    err = vireo_db_full_path(db, arch_dir_rel, arch_dir, sizeof(arch_dir));
    if (err == VIREO_OK) err = vireo_os_mkdir_p(arch_dir, db->cfg.dir_mode);

    char vdb_path[VIREO_MAX_PATH_LEN], arch_path[VIREO_MAX_PATH_LEN], idx_path[VIREO_MAX_PATH_LEN];
    if (err == VIREO_OK) err = vireo_db_full_path(db, pm.data_relpath, vdb_path, sizeof(vdb_path));
    if (err == VIREO_OK) err = vireo_db_full_path(db, pm.archive_relpath, arch_path, sizeof(arch_path));
    if (err == VIREO_OK) err = vireo_db_full_path(db, pm.idx_relpath, idx_path, sizeof(idx_path));

    uint64_t arch_bytes = 0;
    if (err == VIREO_OK) {
        err = vireo_archive_compress_file(vdb_path, arch_path, db->tmp_dir,
                                          &pm, db->cfg.file_mode, &arch_bytes);
    }

    pthread_rwlock_wrlock(&db->meta_rwlock);
    if (err == VIREO_OK && slot->ref_count > 0) {
        err = VIREO_ERR_LOCK_BUSY;
    }
    if (err == VIREO_OK) {
        vireo_part_meta_t next_meta = slot->meta;
        next_meta.state = VIREO_PART_ARCHIVED;
        next_meta.is_archived = 1;
        next_meta.physical_bytes = arch_bytes;
        next_meta.has_index = 0;
        err = vireo_part_meta_save(db->root_dir, &next_meta, db->cfg.file_mode, 0);
        if (err == VIREO_OK) {
            slot->meta = next_meta;
            vireo_index_free(&slot->idx);
            slot->idx_loaded = 0;
            (void)vireo_os_unlink(vdb_path);
            (void)vireo_os_unlink(idx_path);
            vireo_cache_invalidate_partition(&db->cache, slot->meta.id);
            db->maint_archived_partitions++;
            vireo_log_emit(&db->logger, VIREO_LOG_INFO,
                           "archived partition %llu (%llu bytes)",
                           (unsigned long long)part_id, (unsigned long long)arch_bytes);
        }
    }
    if (err != VIREO_OK) {
        (void)vireo_os_unlink(arch_path);
        slot->meta.state = VIREO_PART_SEALED;
        (void)vireo_part_meta_save(db->root_dir, &slot->meta, db->cfg.file_mode, 0);
    }
    pthread_rwlock_unlock(&db->meta_rwlock);
    vireo_db_unlock_write(db);
    return err;
}

int vireo_internal_rebuild_index(vireo_db *db, uint64_t part_id) {
    if (!db) return VIREO_ERR_INVALID_ARG;
    if (db->read_only) return VIREO_ERR_READ_ONLY;

    int err = vireo_db_lock_write(db);
    if (err != VIREO_OK) return err;

    int first_err = VIREO_OK;
    for (size_t i = 0; i < db->part_count; i++) {
        vireo_part_slot_t *s = db->parts[i];
        if (!s || s->deleted_in_mem || s->meta.is_archived ||
            s->meta.state == VIREO_PART_DELETED || s->meta.state == VIREO_PART_PENDING_DELETE) {
            continue;
        }
        if (part_id != 0 && s->meta.id != part_id) continue;

        char vdb_path[VIREO_MAX_PATH_LEN], idx_path[VIREO_MAX_PATH_LEN];
        if (vireo_db_full_path(db, s->meta.data_relpath, vdb_path, sizeof(vdb_path)) != VIREO_OK ||
            vireo_db_full_path(db, s->meta.idx_relpath, idx_path, sizeof(idx_path)) != VIREO_OK) {
            continue;
        }
        vireo_part_index_t rebuilt;
        memset(&rebuilt, 0, sizeof(rebuilt));
        uint64_t bad = 0, vend = 0;
        const vireo_key_t *enc_key = db->encrypted ? &db->cfg.encryption_key : NULL;
        int serr = vireo_part_scan_and_index(vdb_path, s->meta.id, 0, enc_key, &s->meta, &rebuilt, &bad, &vend);
        if (serr == VIREO_OK) {
            serr = vireo_index_save(idx_path, db->tmp_dir, &rebuilt, db->cfg.file_mode);
            if (serr == VIREO_OK) {
                pthread_rwlock_wrlock(&db->meta_rwlock);
                vireo_index_free(&s->idx);
                s->idx = rebuilt;
                s->idx_loaded = 1;
                s->meta.has_index = 1;
                s->meta.index_corrupt = 0;
                (void)vireo_part_meta_save(db->root_dir, &s->meta, db->cfg.file_mode, 0);
                pthread_rwlock_unlock(&db->meta_rwlock);
                continue;
            }
        }
        vireo_index_free(&rebuilt);
        if (first_err == VIREO_OK) first_err = serr;
    }

    int any_corrupt = 0;
    pthread_rwlock_rdlock(&db->meta_rwlock);
    for (size_t i = 0; i < db->part_count; i++) {
        if (db->parts[i] && !db->parts[i]->deleted_in_mem && db->parts[i]->meta.index_corrupt) {
            any_corrupt = 1;
            break;
        }
    }
    db->degraded_index = any_corrupt;
    pthread_rwlock_unlock(&db->meta_rwlock);
    vireo_db_unlock_write(db);
    return first_err;
}

int vireo_internal_run_maintenance(vireo_db *db) {
    if (!db) return VIREO_ERR_INVALID_ARG;
    if (db->read_only) return VIREO_OK;

    uint64_t start_ms = vireo_os_now_mono_ms();
    int64_t now_utc = vireo_os_now_utc_ms();
    uint64_t margin_ms = (db->cfg.clock_rollback_margin_sec > UINT64_MAX / 1000u)
                       ? UINT64_MAX
                       : (db->cfg.clock_rollback_margin_sec * 1000u);
    uint64_t io_used = 0;
    uint32_t parts_done = 0;

    /* Note: Do not purge tmp/ during online maintenance because concurrent readers
     * (qarch_*), integrity checks (verify_arch_*), or key rotation (rekey_*) may
     * hold active temp files. Full tmp/ cleanup runs safely in vireo_internal_open(). */

    /* Collect candidate IDs safely under read lock */
    uint64_t *del_ids = NULL;
    size_t del_n = 0;
    uint64_t *arch_ids = NULL;
    size_t arch_n = 0;

    pthread_rwlock_rdlock(&db->meta_rwlock);
    if (db->part_count > 0) {
        del_ids = (uint64_t *)calloc(db->part_count, sizeof(uint64_t));
        arch_ids = (uint64_t *)calloc(db->part_count, sizeof(uint64_t));
    }
    for (size_t i = 0; i < db->part_count && del_ids && arch_ids; i++) {
        vireo_part_slot_t *s = db->parts[i];
        if (!s || s->deleted_in_mem || s->meta.state == VIREO_PART_DELETED) continue;
        if (s->meta.state == VIREO_PART_PENDING_DELETE) {
            del_ids[del_n++] = s->meta.id;
            continue;
        }
        int is_state = (strcmp(s->meta.category, VIREO_STATE_CATEGORY) == 0);
        int64_t ref_ts = s->meta.max_ts_ms > 0 ? s->meta.max_ts_ms : s->meta.sealed_ts_ms;
        if (ref_ts <= 0 || now_utc <= ref_ts) continue;
        uint64_t age_ms = (uint64_t)now_utc - (uint64_t)ref_ts;
        if (s->meta.state == VIREO_PART_ARCHIVED && db->cfg.archive_retention_sec > 0 && !is_state) {
            uint64_t base_ms = (db->cfg.archive_retention_sec > UINT64_MAX / 1000u)
                             ? UINT64_MAX : (db->cfg.archive_retention_sec * 1000u);
            uint64_t exp_ms = (base_ms > UINT64_MAX - margin_ms) ? UINT64_MAX : (base_ms + margin_ms);
            if (age_ms >= exp_ms) {
                del_ids[del_n++] = s->meta.id;
            }
        } else if (s->meta.state == VIREO_PART_SEALED) {
            if (db->cfg.retention_sec > 0 && !is_state) {
                uint64_t base_ms = (db->cfg.retention_sec > UINT64_MAX / 1000u)
                                 ? UINT64_MAX : (db->cfg.retention_sec * 1000u);
                uint64_t exp_ms = (base_ms > UINT64_MAX - margin_ms) ? UINT64_MAX : (base_ms + margin_ms);
                if (age_ms >= exp_ms) {
                    del_ids[del_n++] = s->meta.id;
                    continue;
                }
            }
            if (db->cfg.archive_after_sec > 0) {
                uint64_t arch_ms = (db->cfg.archive_after_sec > UINT64_MAX / 1000u)
                                 ? UINT64_MAX : (db->cfg.archive_after_sec * 1000u);
                if (age_ms >= arch_ms) {
                    arch_ids[arch_n++] = s->meta.id;
                }
            }
        }
    }
    pthread_rwlock_unlock(&db->meta_rwlock);

    for (size_t i = 0; i < del_n; i++) {
        if (parts_done >= db->cfg.maint_max_partitions) break;
        if ((vireo_os_now_mono_ms() - start_ms) >= db->cfg.maint_max_duration_ms) break;
        if (vireo_internal_delete_partition(db, del_ids[i]) == VIREO_OK) {
            parts_done++;
        }
    }
    for (size_t i = 0; i < arch_n; i++) {
        if (parts_done >= db->cfg.maint_max_partitions) break;
        if (io_used >= db->cfg.maint_max_io_bytes) break;
        if ((vireo_os_now_mono_ms() - start_ms) >= db->cfg.maint_max_duration_ms) break;
        uint64_t est_bytes = 0;
        pthread_rwlock_rdlock(&db->meta_rwlock);
        vireo_part_slot_t *s = vireo_db_find_part_locked(db, arch_ids[i]);
        if (s) est_bytes = s->meta.physical_bytes;
        pthread_rwlock_unlock(&db->meta_rwlock);
        if (vireo_internal_archive_partition(db, arch_ids[i]) == VIREO_OK) {
            parts_done++;
            io_used += est_bytes;
        }
    }

    free(del_ids);
    free(arch_ids);
    uint64_t free_bytes = 0;
    int recovered_disk = 0;
    if (vireo_os_disk_free(db->root_dir, &free_bytes) == VIREO_OK &&
        free_bytes >= db->cfg.min_free_disk_bytes) {
        recovered_disk = 1;
    }
    pthread_rwlock_wrlock(&db->meta_rwlock);
    db->maint_runs++;
    if (db->degraded_disk_full && recovered_disk && parts_done > 0) {
        db->degraded_disk_full = 0;
        db->read_only_degraded = 0;
        vireo_log_emit(&db->logger, VIREO_LOG_INFO,
                       "disk space recovered (%llu bytes free); leaving degraded read-only mode",
                       (unsigned long long)free_bytes);
    }
    pthread_rwlock_unlock(&db->meta_rwlock);
    return VIREO_OK;
}

int vireo_internal_verify_integrity(vireo_db *db, uint64_t part_id, uint64_t *checked, uint64_t *bad) {
    if (!db) return VIREO_ERR_INVALID_ARG;
    if (checked) *checked = 0;
    if (bad) *bad = 0;

    uint64_t tot_checked = 0, tot_bad = 0;
    uint8_t prev_hash[32];
    memset(prev_hash, 0, 32);
    int have_prev = 0;

    pthread_rwlock_rdlock(&db->meta_rwlock);
    size_t n = db->part_count;
    uint64_t *ids = n > 0 ? (uint64_t *)calloc(n, sizeof(uint64_t)) : NULL;
    size_t cnt = 0;
    for (size_t i = 0; i < n && ids; i++) {
        vireo_part_slot_t *s = db->parts[i];
        if (!s || s->deleted_in_mem || s->meta.state == VIREO_PART_DELETED) continue;
        if (part_id != 0 && s->meta.id != part_id) continue;
        ids[cnt++] = s->meta.id;
    }
    pthread_rwlock_unlock(&db->meta_rwlock);

    for (size_t i = 0; i < cnt; i++) {
        char rel[128];
        char arch_rel[128];
        int is_arch = 0;
        int held_ref = 0;
        rel[0] = '\0';
        arch_rel[0] = '\0';
        pthread_rwlock_wrlock(&db->meta_rwlock);
        vireo_part_slot_t *s = vireo_db_find_part_locked(db, ids[i]);
        if (s && s->meta.state != VIREO_PART_DELETED && s->meta.state != VIREO_PART_PENDING_DELETE) {
            s->ref_count++;
            held_ref = 1;
            is_arch = s->meta.is_archived;
            snprintf(rel, sizeof(rel), "%s", s->meta.data_relpath);
            snprintf(arch_rel, sizeof(arch_rel), "%s", s->meta.archive_relpath);
        }
        pthread_rwlock_unlock(&db->meta_rwlock);
        if (!held_ref) continue;

        char vdb_path[VIREO_MAX_PATH_LEN];
        char tmp_arch_vdb[VIREO_MAX_PATH_LEN];
        tmp_arch_vdb[0] = '\0';

        if (is_arch) {
            char arch_path[VIREO_MAX_PATH_LEN];
            if (!arch_rel[0] || vireo_db_full_path(db, arch_rel, arch_path, sizeof(arch_path)) != VIREO_OK) {
                tot_bad++;
                vireo_db_release_part_ref(db, ids[i]);
                continue;
            }
            static _Atomic uint64_t vfy_tmp_seq = 0;
            uint64_t tseq = atomic_fetch_add_explicit(&vfy_tmp_seq, 1u, memory_order_relaxed) + 1u;
            char tname[96];
            snprintf(tname, sizeof(tname), "verify_arch_%llu_%ld_%llu.vdb",
                     (unsigned long long)ids[i], (long)getpid(), (unsigned long long)tseq);
            if (vireo_os_join_path(tmp_arch_vdb, sizeof(tmp_arch_vdb), db->tmp_dir, tname) != VIREO_OK) {
                tot_bad++;
                vireo_db_release_part_ref(db, ids[i]);
                continue;
            }
            if (vireo_archive_decompress_file(arch_path, tmp_arch_vdb, db->cfg.file_mode) != VIREO_OK) {
                tot_bad++;
                (void)vireo_os_unlink(tmp_arch_vdb);
                vireo_db_release_part_ref(db, ids[i]);
                continue;
            }
            snprintf(vdb_path, sizeof(vdb_path), "%s", tmp_arch_vdb);
        } else {
            if (!rel[0] || vireo_db_full_path(db, rel, vdb_path, sizeof(vdb_path)) != VIREO_OK) {
                tot_bad++;
                vireo_db_release_part_ref(db, ids[i]);
                continue;
            }
        }

        int fd = -1;
        if (vireo_os_open_read(vdb_path, &fd) != VIREO_OK) {
            tot_bad++;
            if (tmp_arch_vdb[0]) (void)vireo_os_unlink(tmp_arch_vdb);
            vireo_db_release_part_ref(db, ids[i]);
            continue;
        }
        uint64_t fsz = 0;
        if (vireo_os_file_size(vdb_path, &fsz) != VIREO_OK) {
            tot_bad++;
            vireo_os_close(fd);
            if (tmp_arch_vdb[0]) (void)vireo_os_unlink(tmp_arch_vdb);
            vireo_db_release_part_ref(db, ids[i]);
            continue;
        }

        uint64_t off = VIREO_VDB_HDR_SIZE;
        while (off < fsz) {
            if (fsz - off < 4u) { tot_bad++; break; }
            vireo_block_hdr_t bh;
            int herr = vireo_part_read_block_hdr(fd, off, &bh);
            if (herr == VIREO_ERR_NOT_FOUND) break; /* footer */
            if (herr != VIREO_OK) { tot_bad++; break; }
            if (fsz - off < VIREO_BLK_HDR_SIZE || bh.block_len > fsz - off - VIREO_BLK_HDR_SIZE) {
                tot_bad++;
                break;
            }
            uint8_t *payload = NULL;
            size_t plen = 0;
            const vireo_key_t *enc_key = db->encrypted ? &db->cfg.encryption_key : NULL;
            if (vireo_part_read_block_payload(fd, ids[i], off, &bh, enc_key, &payload, &plen) != VIREO_OK) {
                tot_bad++;
                break;
            }
            size_t pos = 0;
            while (pos < plen) {
                vireo_record_t rec;
                size_t consumed = 0;
                if (vireo_record_decode(payload + pos, plen - pos, &rec, &consumed) != VIREO_OK) {
                    tot_bad++;
                    break;
                }
                tot_checked++;
                if (rec.has_hash) {
                    if (vireo_record_verify_hash(payload + pos, consumed,
                                                 have_prev ? prev_hash : NULL) != VIREO_OK) {
                        tot_bad++;
                    }
                    memcpy(prev_hash, rec.record_hash, 32);
                    have_prev = 1;
                }
                vireo_record_free_decoded(&rec);
                pos += consumed;
            }
            free(payload);
            off += VIREO_BLK_HDR_SIZE + bh.block_len;
        }
        vireo_os_close(fd);
        if (tmp_arch_vdb[0]) (void)vireo_os_unlink(tmp_arch_vdb);
        vireo_db_release_part_ref(db, ids[i]);
    }
    free(ids);
    if (checked) *checked = tot_checked;
    if (bad) *bad = tot_bad;
    return tot_bad == 0 ? VIREO_OK : VIREO_ERR_CHECKSUM;
}

static int copy_tree_recursive(const char *src, const char *dst, uint32_t dir_mode, uint32_t file_mode) {
    int err = vireo_os_mkdir_p(dst, dir_mode);
    if (err != VIREO_OK) return err;
    DIR *d = opendir(src);
    if (!d) return VIREO_OK;
    struct dirent *ent;
    while ((ent = readdir(d)) != NULL) {
        if (strcmp(ent->d_name, ".") == 0 || strcmp(ent->d_name, "..") == 0) continue;
        if (strcmp(ent->d_name, "locks") == 0 || strcmp(ent->d_name, "tmp") == 0) continue;
        char sp[VIREO_MAX_PATH_LEN], dp[VIREO_MAX_PATH_LEN];
        int jerr = vireo_os_join_path(sp, sizeof(sp), src, ent->d_name);
        if (jerr == VIREO_OK) {
            jerr = vireo_os_join_path(dp, sizeof(dp), dst, ent->d_name);
        }
        if (jerr != VIREO_OK) {
            closedir(d);
            return jerr;
        }
        DIR *sub = opendir(sp);
        if (sub) {
            closedir(sub);
            err = copy_tree_recursive(sp, dp, dir_mode, file_mode);
            if (err != VIREO_OK) { closedir(d); return err; }
        } else {
            err = vireo_os_copy_file(sp, dp, file_mode);
            if (err != VIREO_OK) { closedir(d); return err; }
        }
    }
    closedir(d);
    (void)vireo_os_fsync_dir(dst);
    return VIREO_OK;
}

int vireo_internal_backup(vireo_db *db, const char *dest_dir) {
    if (!db || !dest_dir || !vireo_os_path_is_safe(dest_dir)) return VIREO_ERR_INVALID_ARG;
    if (vireo_os_path_is_nested(db->root_dir, dest_dir)) return VIREO_ERR_INVALID_ARG;

    int err = vireo_db_lock_write(db);
    if (err != VIREO_OK) return err;

    if (!db->read_only) {
        err = vireo_db_flush_locked(db, 1);
        if (err != VIREO_OK) { vireo_db_unlock_write(db); return err; }
        (void)vireo_meta_save(db->root_dir, &db->meta, db->cfg.file_mode, 0);
        (void)vireo_db_save_manifest_idx_locked(db);
    }

    err = copy_tree_recursive(db->root_dir, dest_dir, db->cfg.dir_mode, db->cfg.file_mode);
    if (err == VIREO_OK) {
        const char *extra[] = { "tmp", "locks" };
        for (size_t i = 0; i < 2; i++) {
            char p[VIREO_MAX_PATH_LEN];
            if (vireo_os_join_path(p, sizeof(p), dest_dir, extra[i]) == VIREO_OK) {
                (void)vireo_os_mkdir_p(p, db->cfg.dir_mode);
            }
        }
        char lpath[VIREO_MAX_PATH_LEN];
        if (vireo_os_join_path(lpath, sizeof(lpath), dest_dir, "locks/vireo.lock") == VIREO_OK) {
            int lfd = -1;
            if (vireo_os_open_rw(lpath, db->cfg.file_mode, 1, &lfd) == VIREO_OK) {
                (void)vireo_os_fsync(lfd);
                (void)vireo_os_close(lfd);
            }
        }
        vireo_log_emit(&db->logger, VIREO_LOG_INFO, "backup completed to %s", dest_dir);
    }
    vireo_db_unlock_write(db);
    return err;
}

typedef struct rotate_stage_item {
    uint64_t part_id;
    char     staged_name[128];
    char     target_rel[128];
    char     staged_path[VIREO_MAX_PATH_LEN];
    char     target_path[VIREO_MAX_PATH_LEN];
    char     parent_dir[VIREO_MAX_PATH_LEN];
    uint64_t new_size;
    int      is_archived;
} rotate_stage_item_t;

#define VIREO_REKEY_MAGIC    0x594B5256u /* "VRKY" */
#define VIREO_REKEY_VERSION  1u
#define VIREO_REKEY_HDR_SIZE 32u
#define VIREO_REKEY_ENT_SIZE 280u
#define VIREO_REKEY_RELPATH  "manifest/rekey.journal"

static int rekey_journal_path(const char *root_dir, char *out, size_t out_sz) {
    return vireo_os_join_path(out, out_sz, root_dir, VIREO_REKEY_RELPATH);
}

static int rekey_journal_save(vireo_db *db,
                              uint32_t old_key_id,
                              uint32_t new_key_id,
                              uint32_t new_wal_seg,
                              const rotate_stage_item_t *items,
                              size_t count) {
    if (count > 14000u) return VIREO_ERR_TOO_LARGE;
    size_t total = VIREO_REKEY_HDR_SIZE + count * VIREO_REKEY_ENT_SIZE;
    uint8_t *buf = (uint8_t *)calloc(1, total);
    if (!buf) return VIREO_ERR_NO_MEMORY;

    vireo_put_u32(buf + 0,  VIREO_REKEY_MAGIC);
    vireo_put_u32(buf + 4,  VIREO_REKEY_VERSION);
    vireo_put_u32(buf + 8,  old_key_id);
    vireo_put_u32(buf + 12, new_key_id);
    vireo_put_u32(buf + 16, new_wal_seg);
    vireo_put_u32(buf + 20, (uint32_t)count);
    vireo_put_u32(buf + 24, 1u); /* COMMIT_READY */

    for (size_t i = 0; i < count; i++) {
        uint8_t *e = buf + VIREO_REKEY_HDR_SIZE + i * VIREO_REKEY_ENT_SIZE;
        vireo_put_u64(e + 0, items[i].part_id);
        vireo_put_u64(e + 8, items[i].new_size);
        vireo_put_u32(e + 16, items[i].is_archived ? 1u : 0u);
        vireo_put_u32(e + 20, 0u);
        snprintf((char *)(e + 24), 128, "%s", items[i].staged_name);
        snprintf((char *)(e + 152), 128, "%s", items[i].target_rel);
    }

    uint32_t crc = vireo_crc32(buf, 28u);
    if (count > 0) {
        crc = vireo_crc32_update(crc, buf + VIREO_REKEY_HDR_SIZE, count * VIREO_REKEY_ENT_SIZE);
    }
    vireo_put_u32(buf + 28, crc);

    char jpath[VIREO_MAX_PATH_LEN];
    int err = rekey_journal_path(db->root_dir, jpath, sizeof(jpath));
    if (err == VIREO_OK) {
        err = vireo_os_atomic_write(jpath, db->tmp_dir, buf, total, db->cfg.file_mode, 0, 0);
    }
    free(buf);
    return err;
}

static int recover_rekey_journal(vireo_db *db) {
    char jpath[VIREO_MAX_PATH_LEN];
    int err = rekey_journal_path(db->root_dir, jpath, sizeof(jpath));
    if (err != VIREO_OK) return err;
    if (!vireo_os_file_exists(jpath)) return VIREO_OK;

    if (db->read_only) {
        vireo_log_emit(&db->logger, VIREO_LOG_ERROR,
                       "pending key rotation journal found; reopen read-write to complete recovery");
        return VIREO_ERR_BAD_STATE;
    }

    uint8_t *buf = NULL;
    size_t len = 0;
    err = vireo_os_read_file_all(jpath, &buf, &len, 4u * 1024u * 1024u);
    if (err != VIREO_OK) return err;

    if (len < VIREO_REKEY_HDR_SIZE) {
        free(buf);
        return VIREO_ERR_CORRUPT;
    }

    /* Verify CRC32 before checking version or trusting entry count. */
    uint32_t expect_crc = vireo_get_u32(buf + 28);
    uint32_t actual_crc = vireo_crc32(buf, 28u);
    if (len > VIREO_REKEY_HDR_SIZE) {
        actual_crc = vireo_crc32_update(actual_crc, buf + VIREO_REKEY_HDR_SIZE, len - VIREO_REKEY_HDR_SIZE);
    }
    if (expect_crc != actual_crc) {
        free(buf);
        return VIREO_ERR_CHECKSUM;
    }

    uint32_t magic       = vireo_get_u32(buf + 0);
    uint32_t ver         = vireo_get_u32(buf + 4);
    uint32_t old_key_id  = vireo_get_u32(buf + 8);
    uint32_t new_key_id  = vireo_get_u32(buf + 12);
    uint32_t new_wal_seg = vireo_get_u32(buf + 16);
    uint32_t count       = vireo_get_u32(buf + 20);
    uint32_t flags       = vireo_get_u32(buf + 24);

    if (magic != VIREO_REKEY_MAGIC || (flags & 1u) == 0) {
        free(buf);
        return VIREO_ERR_CORRUPT;
    }
    if (ver != VIREO_REKEY_VERSION) {
        free(buf);
        return VIREO_ERR_VERSION_MISMATCH;
    }
    if (count > 14000u || VIREO_REKEY_HDR_SIZE + (size_t)count * VIREO_REKEY_ENT_SIZE != len) {
        free(buf);
        return VIREO_ERR_CORRUPT;
    }

    int arch_updated = 0;
    for (uint32_t i = 0; i < count; i++) {
        const uint8_t *e = buf + VIREO_REKEY_HDR_SIZE + (size_t)i * VIREO_REKEY_ENT_SIZE;
        uint64_t part_id    = vireo_get_u64(e + 0);
        uint64_t new_size   = vireo_get_u64(e + 8);
        uint32_t is_arch    = vireo_get_u32(e + 16);
        char staged_name[128], target_rel[128];
        memcpy(staged_name, e + 24, 128);
        memcpy(target_rel, e + 152, 128);
        staged_name[127] = '\0';
        target_rel[127] = '\0';

        if (vireo_os_validate_name(staged_name, sizeof(staged_name)) != VIREO_OK ||
            !vireo_os_path_is_safe(target_rel)) {
            free(buf);
            return VIREO_ERR_CORRUPT;
        }

        char spath[VIREO_MAX_PATH_LEN], tpath[VIREO_MAX_PATH_LEN], pdir[VIREO_MAX_PATH_LEN];
        err = vireo_os_join_path(spath, sizeof(spath), db->tmp_dir, staged_name);
        if (err == VIREO_OK) err = vireo_db_full_path(db, target_rel, tpath, sizeof(tpath));
        if (err != VIREO_OK) { free(buf); return err; }

        snprintf(pdir, sizeof(pdir), "%s", tpath);
        char *slash = strrchr(pdir, '/');
        if (slash) *slash = '\0';

        if (vireo_os_file_exists(spath)) {
            err = vireo_os_rename(spath, tpath);
            if (err != VIREO_OK) { free(buf); return err; }
            (void)vireo_os_fsync_dir(pdir);
        } else if (!vireo_os_file_exists(tpath)) {
            free(buf);
            return VIREO_ERR_CORRUPT;
        }

        if (is_arch && new_size > 0 && part_id > 0) {
            vireo_part_meta_t pm;
            int pm_bak = 0;
            if (vireo_part_meta_load(db->root_dir, part_id, &pm, &pm_bak) == VIREO_OK) {
                pm.physical_bytes = new_size;
                (void)vireo_part_meta_save(db->root_dir, &pm, db->cfg.file_mode, 0);
                arch_updated = 1;
            }
        }
    }
    free(buf);

    if (arch_updated) {
        uint64_t *ids = NULL;
        size_t id_cnt = 0;
        int idx_bak = 0;
        if (vireo_manifest_idx_load(db->root_dir, &ids, &id_cnt, &idx_bak) == VIREO_OK) {
            (void)vireo_manifest_idx_save(db->root_dir, ids, id_cnt, db->cfg.file_mode, 0);
            free(ids);
        }
    }

    char wal_dir[VIREO_MAX_PATH_LEN];
    if (vireo_os_join_path(wal_dir, sizeof(wal_dir), db->root_dir, "wal") == VIREO_OK) {
        (void)vireo_os_clean_dir_files(wal_dir);
    }

    vireo_db_meta_t meta;
    int used_bak = 0;
    err = vireo_meta_load(db->root_dir, &meta, &used_bak);
    if (err != VIREO_OK) return err;
    meta.enc_key_id = new_key_id;
    if (new_wal_seg > meta.wal_active_seg) meta.wal_active_seg = new_wal_seg;
    err = vireo_meta_save(db->root_dir, &meta, db->cfg.file_mode, 0);
    if (err != VIREO_OK) return err;

    (void)vireo_os_unlink(jpath);
    char mdir[VIREO_MAX_PATH_LEN];
    if (vireo_os_join_path(mdir, sizeof(mdir), db->root_dir, "manifest") == VIREO_OK) {
        (void)vireo_os_fsync_dir(mdir);
    }
    vireo_log_emit(&db->logger, VIREO_LOG_INFO,
                   "recovered pending key rotation: %u -> %u (%u partition(s))",
                   old_key_id, new_key_id, count);
    return VIREO_OK;
}

int vireo_internal_rotate_key(vireo_db *db, const vireo_key_t *new_key) {
    if (!db || !new_key) return VIREO_ERR_INVALID_ARG;
    if (db->read_only) return VIREO_ERR_READ_ONLY;
    if (!db->encrypted) return VIREO_ERR_BAD_STATE;

    int err = vireo_db_lock_write(db);
    if (err != VIREO_OK) return err;

    /* Flush all pending writes and checkpoint WAL before staging re-encryption. */
    err = vireo_db_flush_locked(db, 1);
    if (err != VIREO_OK) {
        vireo_db_unlock_write(db);
        return err;
    }

    pthread_rwlock_wrlock(&db->meta_rwlock);
    for (size_t i = 0; i < db->part_count; i++) {
        vireo_part_slot_t *s = db->parts[i];
        if (!s || s->deleted_in_mem || s->meta.state == VIREO_PART_DELETED) continue;
        if (s->ref_count > 0) {
            pthread_rwlock_unlock(&db->meta_rwlock);
            vireo_db_unlock_write(db);
            return VIREO_ERR_LOCK_BUSY;
        }
    }

    size_t max_items = db->part_count > 0 ? db->part_count : 1u;
    rotate_stage_item_t *items = (rotate_stage_item_t *)calloc(max_items, sizeof(*items));
    if (!items) {
        pthread_rwlock_unlock(&db->meta_rwlock);
        vireo_db_unlock_write(db);
        return VIREO_ERR_NO_MEMORY;
    }

    vireo_key_t old_key = db->cfg.encryption_key;
    size_t item_cnt = 0;
    for (size_t i = 0; i < db->part_count; i++) {
        vireo_part_slot_t *s = db->parts[i];
        if (!s || s->deleted_in_mem || s->meta.state == VIREO_PART_DELETED ||
            s->meta.state == VIREO_PART_PENDING_DELETE) {
            continue;
        }
        close_slot_write_fd(db, s);

        rotate_stage_item_t *it = &items[item_cnt++];
        it->part_id = s->meta.id;
        it->is_archived = s->meta.is_archived;

        const char *rel = s->meta.is_archived ? s->meta.archive_relpath : s->meta.data_relpath;
        snprintf(it->target_rel, sizeof(it->target_rel), "%s", rel);
        err = vireo_db_full_path(db, rel, it->target_path, sizeof(it->target_path));
        if (err != VIREO_OK) goto stage_fail;

        snprintf(it->parent_dir, sizeof(it->parent_dir), "%s", it->target_path);
        char *slash = strrchr(it->parent_dir, '/');
        if (slash) *slash = '\0';

        snprintf(it->staged_name, sizeof(it->staged_name), "rekey_p%06llu.%s",
                 (unsigned long long)s->meta.id, s->meta.is_archived ? "vza" : "vdb");
        err = vireo_os_join_path(it->staged_path, sizeof(it->staged_path), db->tmp_dir, it->staged_name);
        if (err != VIREO_OK) goto stage_fail;

        if (s->meta.is_archived) {
            char t_src[VIREO_MAX_PATH_LEN], t_dst[VIREO_MAX_PATH_LEN];
            char sn1[64], sn2[64];
            snprintf(sn1, sizeof(sn1), "rekey_src_%06llu.vdb", (unsigned long long)s->meta.id);
            snprintf(sn2, sizeof(sn2), "rekey_dst_%06llu.vdb", (unsigned long long)s->meta.id);
            err = vireo_os_join_path(t_src, sizeof(t_src), db->tmp_dir, sn1);
            if (err == VIREO_OK) err = vireo_os_join_path(t_dst, sizeof(t_dst), db->tmp_dir, sn2);
            if (err == VIREO_OK) {
                err = vireo_archive_decompress_file(it->target_path, t_src, db->cfg.file_mode);
            }
            if (err == VIREO_OK) {
                err = vireo_part_reencrypt_file(t_src, t_dst, s->meta.id, &old_key, new_key,
                                                db->cfg.file_mode, NULL);
            }
            if (err == VIREO_OK) {
                err = vireo_archive_compress_file(t_dst, it->staged_path, db->tmp_dir,
                                                  &s->meta, db->cfg.file_mode, &it->new_size);
            }
            (void)vireo_os_unlink(t_src);
            (void)vireo_os_unlink(t_dst);
            if (err != VIREO_OK) goto stage_fail;
        } else {
            err = vireo_part_reencrypt_file(it->target_path, it->staged_path,
                                            s->meta.id, &old_key, new_key,
                                            db->cfg.file_mode, &it->new_size);
            if (err != VIREO_OK) goto stage_fail;
        }
    }

    /* Persist all staged files and commit journal before renaming any target file. */
    (void)vireo_os_fsync_dir(db->tmp_dir);
    uint32_t old_seg = db->wal.active_seg;
    uint32_t new_wal_seg = old_seg + 1u;
    uint64_t ckpt_tx = db->wal.checkpoint_tx;

    if (item_cnt > 0) {
        err = rekey_journal_save(db, old_key.key_id, new_key->key_id, new_wal_seg, items, item_cnt);
        if (err != VIREO_OK) goto stage_fail;
    }

    /* Commit phase (journaled): atomically swap all staged files into place. */
    int arch_updated = 0;
    for (size_t i = 0; i < item_cnt; i++) {
        err = vireo_os_rename(items[i].staged_path, items[i].target_path);
        if (err != VIREO_OK) goto commit_fail;
        (void)vireo_os_fsync_dir(items[i].parent_dir);
        vireo_cache_invalidate_partition(&db->cache, items[i].part_id);
        vireo_part_slot_t *s = vireo_db_find_part_locked(db, items[i].part_id);
        if (s && items[i].is_archived && items[i].new_size > 0) {
            s->meta.physical_bytes = items[i].new_size;
            (void)vireo_part_meta_save(db->root_dir, &s->meta, db->cfg.file_mode, 0);
            arch_updated = 1;
        }
        int ferr = 0;
        if (i + 1u < item_cnt && vireo_db_consume_fault(db, VIREO_FAULT_REKEY_CRASH, &ferr)) {
            /* Keep journal and remaining staged files intact for roll-forward on reopen. */
            err = ferr;
            goto commit_fail;
        }
    }
    if (arch_updated) {
        (void)vireo_db_save_manifest_idx_locked(db);
    }

    /* Rotate WAL segment and remove ALL old WAL segments encrypted with old_key. */
    vireo_wal_close(&db->wal);
    char wal_dir[VIREO_MAX_PATH_LEN];
    if (vireo_os_join_path(wal_dir, sizeof(wal_dir), db->root_dir, "wal") == VIREO_OK) {
        (void)vireo_os_clean_dir_files(wal_dir);
    }

    db->cfg.encryption_key = *new_key;
    db->meta.enc_key_id = new_key->key_id;
    db->meta.wal_active_seg = new_wal_seg;

    err = vireo_meta_save(db->root_dir, &db->meta, db->cfg.file_mode, 0);
    if (err == VIREO_OK && item_cnt > 0) {
        char jpath[VIREO_MAX_PATH_LEN];
        if (rekey_journal_path(db->root_dir, jpath, sizeof(jpath)) == VIREO_OK) {
            (void)vireo_os_unlink(jpath);
            char mdir[VIREO_MAX_PATH_LEN];
            if (vireo_os_join_path(mdir, sizeof(mdir), db->root_dir, "manifest") == VIREO_OK) {
                (void)vireo_os_fsync_dir(mdir);
            }
        }
    }
    if (err == VIREO_OK) {
        err = vireo_wal_open(&db->wal, db->root_dir, db->meta.wal_active_seg,
                             ckpt_tx, db->cfg.wal_max_segment_bytes,
                             db->cfg.wal_max_segments, db->cfg.file_mode, 0,
                             &db->cfg.encryption_key);
    }

    if (err == VIREO_OK) {
        vireo_log_emit(&db->logger, VIREO_LOG_INFO,
                       "encryption key rotated: %u -> %u", old_key.key_id, new_key->key_id);
    }
    vireo_guard_zeroize(&old_key, sizeof(old_key));
    free(items);
    pthread_rwlock_unlock(&db->meta_rwlock);
    vireo_db_unlock_write(db);
    return err;

commit_fail:
    /* Preserve manifest/rekey.journal and staged files so next vireo_open() rolls forward. */
    vireo_guard_zeroize(&old_key, sizeof(old_key));
    free(items);
    pthread_rwlock_unlock(&db->meta_rwlock);
    vireo_db_unlock_write(db);
    return err;

stage_fail:
    for (size_t i = 0; i < item_cnt; i++) {
        (void)vireo_os_unlink(items[i].staged_path);
    }
    vireo_guard_zeroize(&old_key, sizeof(old_key));
    free(items);
    pthread_rwlock_unlock(&db->meta_rwlock);
    vireo_db_unlock_write(db);
    return err;
}
