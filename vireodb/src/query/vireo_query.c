#define _POSIX_C_SOURCE 200809L

#include "vireo_db.h"
#include "vireo_archive.h"
#include "vireo_crc.h"
#include "vireo_partition.h"
#include "vireo_record.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct snap_part {
    uint64_t id;
    uint64_t min_seq;
    uint64_t max_seq;
    int64_t  min_ts_ms;
    int64_t  max_ts_ms;
    int      is_archived;
    char     data_relpath[128];
    char     archive_relpath[128];
    vireo_part_index_t idx;
    int      has_idx;
} snap_part_t;

struct vireo_cursor {
    vireo_db *db;
    vireo_query_t q;
    /* Owned copies of query filter strings */
    char *str_storage[13];
    uint64_t snapshot_seq;
    uint64_t start_us;

    snap_part_t *parts;
    size_t part_count;
    size_t part_idx;

    int cur_fd;
    char cur_tmp_vdb[VIREO_MAX_PATH_LEN];
    uint64_t cur_file_size;

    /* Block traversal inside current partition */
    size_t blk_idx;           /* used when cur part has_idx */
    uint64_t scan_off;        /* used for sequential fallback */
    uint64_t *seq_offsets;    /* collected offsets for DESC sequential fallback */
    size_t seq_off_cnt;
    size_t seq_off_idx;

    /* Current block decoded into a small array for ASC/DESC emission */
    vireo_record_t *blk_recs;
    size_t blk_rec_cnt;
    size_t blk_rec_pos;
    uint64_t cur_blk_offset;

    /* Stats & pagination */
    uint64_t scanned_records;
    uint64_t pruned_partitions;
    uint64_t skipped_corrupt;
    uint64_t skipped_for_offset;
    uint64_t emitted_count;
    uint64_t last_part_id;
    uint64_t last_offset;
    uint64_t last_seq;
    int done;
    int err;
};

static char *dup_or_null(const char *s) {
    if (!s) return NULL;
    size_t n = strlen(s) + 1;
    char *c = (char *)malloc(n);
    if (c) memcpy(c, s, n);
    return c;
}

static int str_eq_opt(const char *filter, const char *val) {
    if (!filter) return 1;
    if (!val) return 0;
    return strcmp(filter, val) == 0;
}

static int match_record(const vireo_query_t *q, const vireo_record_t *r, uint64_t snapshot_seq) {
    if (r->seq > snapshot_seq) return 0;
    if (q->category && !str_eq_opt(q->category, r->category)) return 0;
    if (q->has_start_ts && r->ts_ms < q->start_ts_ms) return 0;
    if (q->has_end_ts && r->ts_ms > q->end_ts_ms) return 0;
    if (q->has_event_type && r->event_type != q->event_type) return 0;
    if (q->level_mask != 0) {
        if (r->level >= 32 || !(q->level_mask & (1u << r->level))) return 0;
    }
    if (q->has_min_level && r->level < q->min_level) return 0;
    if (q->has_max_level && r->level > q->max_level) return 0;
    if (!str_eq_opt(q->device_id, r->device_id)) return 0;
    if (!str_eq_opt(q->src_ip, r->src_ip)) return 0;
    if (!str_eq_opt(q->dst_ip, r->dst_ip)) return 0;
    if (!str_eq_opt(q->action, r->action)) return 0;
    if (!str_eq_opt(q->policy, r->policy)) return 0;
    if (!str_eq_opt(q->result, r->result)) return 0;
    if (!str_eq_opt(q->user, r->user)) return 0;
    if (!str_eq_opt(q->session_id, r->session_id)) return 0;
    if (!str_eq_opt(q->request_id, r->request_id)) return 0;
    if (q->keyword && q->keyword[0] != '\0') {
        if (!r->message || strstr(r->message, q->keyword) == NULL) return 0;
    }
    if (q->kv_key && q->kv_key[0] != '\0') {
        int found = 0;
        for (uint16_t i = 0; i < r->extra_count; i++) {
            const vireo_kv_t *kv = &r->extras[i];
            if (!kv->key || strcmp(kv->key, q->kv_key) != 0) continue;
            if (q->kv_has_eq_str) {
                size_t elen = q->kv_eq_str ? strlen(q->kv_eq_str) : 0u;
                if (kv->type == VIREO_VAL_STRING && kv->data &&
                    kv->data_len == elen &&
                    (elen == 0 || memcmp(kv->data, q->kv_eq_str, elen) == 0)) {
                    found = 1;
                    break;
                }
            } else if (q->kv_has_min_i64 || q->kv_has_max_i64) {
                int64_t val = 0;
                if (kv->type == VIREO_VAL_INT64) {
                    val = kv->i64;
                } else if (kv->type == VIREO_VAL_UINT64) {
                    if (kv->u64 > (uint64_t)INT64_MAX) continue;
                    val = (int64_t)kv->u64;
                } else {
                    continue;
                }
                if (q->kv_has_min_i64 && val < q->kv_min_i64) continue;
                if (q->kv_has_max_i64 && val > q->kv_max_i64) continue;
                found = 1;
                break;
            } else {
                found = 1;
                break;
            }
        }
        if (!found) return 0;
    }
    return 1;
}

static int idx_entry_may_match(const vireo_query_t *q, const vireo_idx_entry_t *e, uint64_t snapshot_seq) {
    if (e->min_seq > snapshot_seq) return 0;
    if (q->has_start_ts && e->max_ts_ms < q->start_ts_ms) return 0;
    if (q->has_end_ts && e->min_ts_ms > q->end_ts_ms) return 0;
    if (q->level_mask != 0 && (e->level_mask & q->level_mask) == 0) return 0;
    if ((q->has_min_level || q->has_max_level) && e->level_mask != 0) {
        uint32_t lo = q->has_min_level ? q->min_level : 0u;
        uint32_t hi = q->has_max_level ? q->max_level : 31u;
        if (lo > hi || lo >= 32u) return 0;
        if (hi >= 32u) hi = 31u;
        uint32_t range_mask = 0u;
        for (uint32_t lv = lo; lv <= hi; lv++) range_mask |= (1u << lv);
        if ((e->level_mask & range_mask) == 0) return 0;
    }
    if (q->device_id && q->device_id[0] && e->device_bloom != 0) {
        if (!vireo_bloom_may_contain_str(e->device_bloom, q->device_id)) return 0;
    }
    if (q->has_event_type && e->event_bloom != 0) {
        if (!vireo_bloom_may_contain_u64(e->event_bloom, (uint64_t)q->event_type)) return 0;
    }
    return 1;
}

static void clear_blk_recs(vireo_cursor *c) {
    for (size_t i = 0; i < c->blk_rec_cnt; i++) {
        vireo_record_free_decoded(&c->blk_recs[i]);
    }
    free(c->blk_recs);
    c->blk_recs = NULL;
    c->blk_rec_cnt = 0;
    c->blk_rec_pos = 0;
}

static void close_cur_part(vireo_cursor *c) {
    clear_blk_recs(c);
    free(c->seq_offsets);
    c->seq_offsets = NULL;
    c->seq_off_cnt = 0;
    c->seq_off_idx = 0;
    if (c->cur_fd >= 0) {
        (void)vireo_os_close(c->cur_fd);
        c->cur_fd = -1;
    }
    if (c->cur_tmp_vdb[0]) {
        (void)vireo_os_unlink(c->cur_tmp_vdb);
        c->cur_tmp_vdb[0] = '\0';
    }
}

static int open_part_for_cursor(vireo_cursor *c, const snap_part_t *sp) {
    close_cur_part(c);
    char path[VIREO_MAX_PATH_LEN];
    int err = VIREO_OK;

    if (sp->is_archived) {
        char arch_path[VIREO_MAX_PATH_LEN];
        err = vireo_db_full_path(c->db, sp->archive_relpath, arch_path, sizeof(arch_path));
        if (err != VIREO_OK) return err;
        char tmp_name[96];
        snprintf(tmp_name, sizeof(tmp_name), "qarch_p%llu_%lx.vdb",
                 (unsigned long long)sp->id, (unsigned long)(uintptr_t)c);
        err = vireo_os_join_path(c->cur_tmp_vdb, sizeof(c->cur_tmp_vdb), c->db->tmp_dir, tmp_name);
        if (err != VIREO_OK) return err;
        err = vireo_archive_decompress_file(arch_path, c->cur_tmp_vdb, c->db->cfg.file_mode);
        if (err != VIREO_OK) {
            c->cur_tmp_vdb[0] = '\0';
            return err;
        }
        snprintf(path, sizeof(path), "%s", c->cur_tmp_vdb);
    } else {
        err = vireo_db_full_path(c->db, sp->data_relpath, path, sizeof(path));
        if (err != VIREO_OK) return err;
    }

    int fd = -1;
    err = vireo_os_open_read(path, &fd);
    if (err != VIREO_OK) {
        if (c->cur_tmp_vdb[0]) {
            (void)vireo_os_unlink(c->cur_tmp_vdb);
            c->cur_tmp_vdb[0] = '\0';
        }
        return err;
    }
    uint64_t fsz = 0;
    err = vireo_os_file_size(path, &fsz);
    if (err != VIREO_OK) {
        vireo_os_close(fd);
        if (c->cur_tmp_vdb[0]) {
            (void)vireo_os_unlink(c->cur_tmp_vdb);
            c->cur_tmp_vdb[0] = '\0';
        }
        return err;
    }

    c->cur_fd = fd;
    c->cur_file_size = fsz;
    c->scan_off = VIREO_VDB_HDR_SIZE;
    c->blk_idx = (c->q.order == VIREO_SORT_DESC && sp->has_idx && sp->idx.count > 0)
                 ? sp->idx.count : 0;

    /* For DESC without sidecar index, pre-scan block offsets once */
    if (c->q.order == VIREO_SORT_DESC && !sp->has_idx) {
        uint64_t off = VIREO_VDB_HDR_SIZE;
        size_t cap = 0;
        while (off < fsz) {
            if (fsz - off < VIREO_BLK_HDR_SIZE) break;
            vireo_block_hdr_t bh;
            int herr = vireo_part_read_block_hdr(fd, off, &bh);
            if (herr != VIREO_OK) break;
            if (bh.block_len > fsz - off - VIREO_BLK_HDR_SIZE) break;
            if (c->seq_off_cnt == cap) {
                size_t ncap = cap == 0 ? 32u : cap * 2u;
                uint64_t *np = (uint64_t *)realloc(c->seq_offsets, ncap * sizeof(*np));
                if (!np) break;
                c->seq_offsets = np;
                cap = ncap;
            }
            c->seq_offsets[c->seq_off_cnt++] = off;
            off += VIREO_BLK_HDR_SIZE + bh.block_len;
        }
        c->seq_off_idx = c->seq_off_cnt;
    }
    return VIREO_OK;
}

static int load_block_into_cursor(vireo_cursor *c, uint64_t part_id, uint64_t blk_off) {
    clear_blk_recs(c);
    uint8_t *payload = NULL;
    size_t plen = 0;

    if (!vireo_cache_get(&c->db->cache, part_id, blk_off, &payload, &plen)) {
        vireo_block_hdr_t bh;
        int herr = vireo_part_read_block_hdr(c->cur_fd, blk_off, &bh);
        if (herr != VIREO_OK) {
            if (herr != VIREO_ERR_NOT_FOUND) c->skipped_corrupt++;
            return herr;
        }
        const vireo_key_t *enc_key = c->db->encrypted ? &c->db->cfg.encryption_key : NULL;
        herr = vireo_part_read_block_payload(c->cur_fd, part_id, blk_off, &bh,
                                             enc_key, &payload, &plen);
        if (herr != VIREO_OK) {
            c->skipped_corrupt++;
            return herr;
        }
        vireo_cache_put(&c->db->cache, part_id, blk_off, payload, plen);
    }

    size_t pos = 0;
    size_t cap = 0;
    while (pos < plen) {
        vireo_record_t rec;
        size_t consumed = 0;
        if (vireo_record_decode(payload + pos, plen - pos, &rec, &consumed) != VIREO_OK) {
            c->skipped_corrupt++;
            break;
        }
        c->scanned_records++;
        if (match_record(&c->q, &rec, c->snapshot_seq)) {
            if (c->blk_rec_cnt == cap) {
                size_t ncap = cap == 0 ? 32u : cap * 2u;
                vireo_record_t *np = (vireo_record_t *)realloc(c->blk_recs, ncap * sizeof(*np));
                if (!np) {
                    vireo_record_free_decoded(&rec);
                    free(payload);
                    return VIREO_ERR_NO_MEMORY;
                }
                c->blk_recs = np;
                cap = ncap;
            }
            c->blk_recs[c->blk_rec_cnt++] = rec;
        } else {
            vireo_record_free_decoded(&rec);
        }
        pos += consumed;
    }
    free(payload);
    c->cur_blk_offset = blk_off;
    c->blk_rec_pos = (c->q.order == VIREO_SORT_DESC && c->blk_rec_cnt > 0) ? c->blk_rec_cnt : 0;
    return VIREO_OK;
}

static int compare_part_asc(const void *a, const void *b) {
    const snap_part_t *pa = (const snap_part_t *)a;
    const snap_part_t *pb = (const snap_part_t *)b;
    if (pa->min_ts_ms != pb->min_ts_ms) return (pa->min_ts_ms < pb->min_ts_ms) ? -1 : 1;
    if (pa->id != pb->id) return (pa->id < pb->id) ? -1 : 1;
    return 0;
}

static int compare_part_desc(const void *a, const void *b) {
    const snap_part_t *pa = (const snap_part_t *)a;
    const snap_part_t *pb = (const snap_part_t *)b;
    if (pa->max_ts_ms != pb->max_ts_ms) return (pa->max_ts_ms > pb->max_ts_ms) ? -1 : 1;
    if (pa->id != pb->id) return (pa->id > pb->id) ? -1 : 1;
    return 0;
}

int vireo_internal_cursor_open(vireo_db *db, const vireo_query_t *query, vireo_cursor **out_cursor) {
    if (!db || !out_cursor) return VIREO_ERR_INVALID_ARG;
    *out_cursor = NULL;

    vireo_cursor *c = (vireo_cursor *)calloc(1, sizeof(*c));
    if (!c) return VIREO_ERR_NO_MEMORY;
    c->db = db;
    c->cur_fd = -1;
    c->start_us = vireo_os_now_mono_us();

    if (query) {
        c->q = *query;
        const char **fields[13] = {
            &c->q.category, &c->q.device_id, &c->q.src_ip, &c->q.dst_ip,
            &c->q.action, &c->q.policy, &c->q.result, &c->q.user,
            &c->q.session_id, &c->q.request_id, &c->q.keyword,
            &c->q.kv_key, &c->q.kv_eq_str
        };
        for (int i = 0; i < 13; i++) {
            if (*fields[i]) {
                c->str_storage[i] = dup_or_null(*fields[i]);
                if (!c->str_storage[i]) {
                    vireo_internal_cursor_close(c);
                    return VIREO_ERR_NO_MEMORY;
                }
                *fields[i] = c->str_storage[i];
            }
        }
    }

    /* Check if cursor references a deleted partition */
    if (c->q.use_cursor && c->q.cursor_part_id > 0) {
        pthread_rwlock_rdlock(&db->meta_rwlock);
        vireo_part_slot_t *ps = vireo_db_find_part_locked(db, c->q.cursor_part_id);
        int gone = (!ps || ps->meta.state == VIREO_PART_PENDING_DELETE || ps->meta.state == VIREO_PART_DELETED);
        pthread_rwlock_unlock(&db->meta_rwlock);
        if (gone) {
            vireo_internal_cursor_close(c);
            return VIREO_ERR_PARTITION_DELETED;
        }
    }

    /* Flush buffered writes? No, snapshots expose only committed records <= snapshot_seq */
    pthread_rwlock_wrlock(&db->meta_rwlock);
    c->snapshot_seq = db->meta.last_seq;
    size_t cap = db->part_count;
    if (cap > 0) {
        c->parts = (snap_part_t *)calloc(cap, sizeof(snap_part_t));
        if (!c->parts) {
            pthread_rwlock_unlock(&db->meta_rwlock);
            vireo_internal_cursor_close(c);
            return VIREO_ERR_NO_MEMORY;
        }
    }

    for (size_t i = 0; i < db->part_count; i++) {
        vireo_part_slot_t *s = db->parts[i];
        if (!s || s->deleted_in_mem ||
            s->meta.state == VIREO_PART_DELETED ||
            s->meta.state == VIREO_PART_PENDING_DELETE ||
            s->meta.record_count == 0) {
            continue;
        }
        if (s->meta.is_archived && !c->q.include_archived) {
            c->pruned_partitions++;
            continue;
        }
        if (c->q.category && strcmp(c->q.category, s->meta.category) != 0) {
            c->pruned_partitions++;
            continue;
        }
        if (c->q.has_start_ts && s->meta.max_ts_ms < c->q.start_ts_ms) {
            c->pruned_partitions++;
            continue;
        }
        if (c->q.has_end_ts && s->meta.min_ts_ms > c->q.end_ts_ms) {
            c->pruned_partitions++;
            continue;
        }

        s->ref_count++;
        snap_part_t *sp = &c->parts[c->part_count++];
        sp->id = s->meta.id;
        sp->min_seq = s->meta.min_seq;
        sp->max_seq = s->meta.max_seq;
        sp->min_ts_ms = s->meta.min_ts_ms;
        sp->max_ts_ms = s->meta.max_ts_ms;
        sp->is_archived = s->meta.is_archived;
        snprintf(sp->data_relpath, sizeof(sp->data_relpath), "%s", s->meta.data_relpath);
        snprintf(sp->archive_relpath, sizeof(sp->archive_relpath), "%s", s->meta.archive_relpath);
    }
    pthread_rwlock_unlock(&db->meta_rwlock);

    /* Load/validate sidecar indexes outside meta_rwlock */
    for (size_t i = 0; i < c->part_count; i++) {
        pthread_rwlock_rdlock(&db->meta_rwlock);
        vireo_part_slot_t *s = vireo_db_find_part_locked(db, c->parts[i].id);
        pthread_rwlock_unlock(&db->meta_rwlock);
        if (s) {
            int used = 0;
            (void)vireo_db_ensure_part_index(db, s, &c->parts[i].idx, &used);
            c->parts[i].has_idx = used;
        }
    }

    if (c->part_count > 1) {
        qsort(c->parts, c->part_count, sizeof(snap_part_t),
              c->q.order == VIREO_SORT_DESC ? compare_part_desc : compare_part_asc);
    }

    *out_cursor = c;
    return VIREO_OK;
}

static int fetch_next_matching(vireo_cursor *c, vireo_record_t *out_rec) {
    for (;;) {
        /* 1. Drain current block buffer */
        if (c->q.order == VIREO_SORT_DESC) {
            while (c->blk_rec_pos > 0) {
                size_t idx = --c->blk_rec_pos;
                *out_rec = c->blk_recs[idx];
                memset(&c->blk_recs[idx], 0, sizeof(vireo_record_t));
                if (c->q.use_cursor && c->q.cursor_seq > 0 && out_rec->seq >= c->q.cursor_seq) {
                    vireo_record_free_decoded(out_rec);
                    continue;
                }
                return 1;
            }
        } else {
            while (c->blk_rec_pos < c->blk_rec_cnt) {
                size_t idx = c->blk_rec_pos++;
                *out_rec = c->blk_recs[idx];
                memset(&c->blk_recs[idx], 0, sizeof(vireo_record_t));
                if (c->q.use_cursor && c->q.cursor_seq > 0 && out_rec->seq <= c->q.cursor_seq) {
                    vireo_record_free_decoded(out_rec);
                    continue;
                }
                return 1;
            }
        }

        /* 2. Need next block in current partition */
        if (c->cur_fd < 0) {
            if (c->part_idx >= c->part_count) {
                c->done = 1;
                return 0;
            }
            snap_part_t *sp = &c->parts[c->part_idx];
            int oerr = open_part_for_cursor(c, sp);
            if (oerr != VIREO_OK) {
                c->skipped_corrupt++;
                c->part_idx++;
                continue;
            }
        }

        snap_part_t *sp = &c->parts[c->part_idx];
        uint64_t next_blk_off = 0;
        int have_blk = 0;

        if (sp->has_idx) {
            if (c->q.order == VIREO_SORT_DESC) {
                while (c->blk_idx > 0) {
                    size_t i = --c->blk_idx;
                    if (idx_entry_may_match(&c->q, &sp->idx.entries[i], c->snapshot_seq)) {
                        next_blk_off = sp->idx.entries[i].block_offset;
                        have_blk = 1;
                        break;
                    }
                }
            } else {
                while (c->blk_idx < sp->idx.count) {
                    size_t i = c->blk_idx++;
                    if (idx_entry_may_match(&c->q, &sp->idx.entries[i], c->snapshot_seq)) {
                        next_blk_off = sp->idx.entries[i].block_offset;
                        have_blk = 1;
                        break;
                    }
                }
            }
        } else {
            if (c->q.order == VIREO_SORT_DESC) {
                if (c->seq_off_idx > 0) {
                    next_blk_off = c->seq_offsets[--c->seq_off_idx];
                    have_blk = 1;
                }
            } else {
                if (c->scan_off < c->cur_file_size) {
                    if (c->cur_file_size - c->scan_off < VIREO_BLK_HDR_SIZE) {
                        have_blk = 0;
                    } else {
                        vireo_block_hdr_t bh;
                        int herr = vireo_part_read_block_hdr(c->cur_fd, c->scan_off, &bh);
                        if (herr == VIREO_OK && bh.block_len <= c->cur_file_size - c->scan_off - VIREO_BLK_HDR_SIZE) {
                            next_blk_off = c->scan_off;
                            c->scan_off += VIREO_BLK_HDR_SIZE + bh.block_len;
                            have_blk = 1;
                        } else {
                            if (herr != VIREO_ERR_NOT_FOUND) c->skipped_corrupt++;
                            have_blk = 0;
                        }
                    }
                }
            }
        }

        if (!have_blk) {
            close_cur_part(c);
            c->part_idx++;
            continue;
        }

        (void)load_block_into_cursor(c, sp->id, next_blk_off);
    }
}

int vireo_internal_cursor_next(vireo_cursor *cursor, vireo_record_t *out_record, int *has_row) {
    if (!cursor || !out_record || !has_row) return VIREO_ERR_INVALID_ARG;
    memset(out_record, 0, sizeof(*out_record));
    *has_row = 0;
    if (cursor->done) return VIREO_OK;

    for (;;) {
        vireo_record_t r;
        int got = fetch_next_matching(cursor, &r);
        if (!got) return cursor->err;

        if (!cursor->q.use_cursor && cursor->skipped_for_offset < cursor->q.offset) {
            cursor->skipped_for_offset++;
            vireo_record_free_decoded(&r);
            continue;
        }

        cursor->emitted_count++;
        cursor->last_part_id = (cursor->part_idx < cursor->part_count) ? cursor->parts[cursor->part_idx].id : 0;
        cursor->last_offset = cursor->cur_blk_offset;
        cursor->last_seq = r.seq;
        *out_record = r;
        *has_row = 1;
        return VIREO_OK;
    }
}

int vireo_internal_cursor_close(vireo_cursor *cursor) {
    if (!cursor) return VIREO_OK;
    close_cur_part(cursor);
    if (cursor->db) {
        for (size_t i = 0; i < cursor->part_count; i++) {
            vireo_db_release_part_ref(cursor->db, cursor->parts[i].id);
            vireo_index_free(&cursor->parts[i].idx);
        }
        uint64_t elapsed_us = vireo_os_now_mono_us() - cursor->start_us;
        pthread_rwlock_wrlock(&cursor->db->meta_rwlock);
        cursor->db->query_count++;
        cursor->db->query_total_us += elapsed_us;
        cursor->db->scanned_records += cursor->scanned_records;
        pthread_rwlock_unlock(&cursor->db->meta_rwlock);
    } else {
        for (size_t i = 0; i < cursor->part_count; i++) {
            vireo_index_free(&cursor->parts[i].idx);
        }
    }
    free(cursor->parts);
    for (int i = 0; i < 13; i++) free(cursor->str_storage[i]);
    free(cursor);
    return VIREO_OK;
}

static size_t estimate_record_bytes(const vireo_record_t *r) {
    size_t sz = sizeof(*r) + r->message_len + 64u;
    if (r->device_id) sz += strlen(r->device_id);
    if (r->src_ip) sz += strlen(r->src_ip);
    if (r->dst_ip) sz += strlen(r->dst_ip);
    return sz;
}

int vireo_internal_query(vireo_db *db, const vireo_query_t *query, vireo_result_t *result) {
    if (!db || !result) return VIREO_ERR_INVALID_ARG;
    memset(result, 0, sizeof(*result));

    vireo_cursor *cur = NULL;
    int err = vireo_internal_cursor_open(db, query, &cur);
    if (err != VIREO_OK) return err;

    uint32_t limit = (query && query->limit > 0) ? query->limit : 100u;
    size_t max_bytes = db->cfg.max_result_bytes;
    size_t used_bytes = 0;

    result->snapshot_seq = cur->snapshot_seq;
    for (;;) {
        if (result->count >= limit) {
            /* Peek one more to set has_more accurately */
            vireo_record_t peek;
            int more = 0;
            if (vireo_internal_cursor_next(cur, &peek, &more) == VIREO_OK && more) {
                result->has_more = 1;
                vireo_record_free_decoded(&peek);
            }
            break;
        }
        vireo_record_t rec;
        int has_row = 0;
        err = vireo_internal_cursor_next(cur, &rec, &has_row);
        if (err != VIREO_OK) break;
        if (!has_row) break;

        size_t est = estimate_record_bytes(&rec);
        if (result->count > 0 && max_bytes > 0 &&
            (used_bytes > max_bytes || est > max_bytes - used_bytes)) {
            result->has_more = 1;
            vireo_record_free_decoded(&rec);
            break;
        }

        if (result->count == result->capacity) {
            size_t ncap = result->capacity == 0 ? 16u : result->capacity * 2u;
            if (ncap > limit) ncap = limit;
            vireo_record_t *np = (vireo_record_t *)realloc(result->records, ncap * sizeof(*np));
            if (!np) {
                vireo_record_free_decoded(&rec);
                err = VIREO_ERR_NO_MEMORY;
                break;
            }
            result->records = np;
            result->capacity = ncap;
        }
        result->records[result->count++] = rec;
        used_bytes += est;
        result->next_part_id = cur->last_part_id;
        result->next_offset = cur->last_offset;
        result->next_seq = cur->last_seq;
    }

    result->scanned_records = cur->scanned_records;
    result->pruned_partitions = cur->pruned_partitions;
    result->skipped_corrupt = cur->skipped_corrupt;
    (void)vireo_internal_cursor_close(cur);

    if (err != VIREO_OK) {
        (void)vireo_internal_free_result(result);
    }
    return err;
}

int vireo_internal_free_result(vireo_result_t *result) {
    if (!result) return VIREO_OK;
    for (size_t i = 0; i < result->count; i++) {
        vireo_record_free_decoded(&result->records[i]);
    }
    free(result->records);
    memset(result, 0, sizeof(*result));
    return VIREO_OK;
}

int vireo_internal_aggregate(vireo_db *db, const vireo_agg_query_t *agg, vireo_agg_result_t *result) {
    if (!db || !agg || !result) return VIREO_ERR_INVALID_ARG;
    memset(result, 0, sizeof(*result));

    vireo_query_t fq = agg->filter;
    fq.offset = 0;
    fq.limit = 0;
    fq.use_cursor = 0;
    fq.order = VIREO_SORT_ASC;

    vireo_cursor *cur = NULL;
    int err = vireo_internal_cursor_open(db, &fq, &cur);
    if (err != VIREO_OK) return err;

    size_t cap = 0;
    uint64_t bucket_ms = agg->bucket_ms > 0 ? agg->bucket_ms : 60000u;
    if (bucket_ms > (uint64_t)INT64_MAX) bucket_ms = (uint64_t)INT64_MAX;

    for (;;) {
        vireo_record_t r;
        int has_row = 0;
        err = vireo_internal_cursor_next(cur, &r, &has_row);
        if (err != VIREO_OK || !has_row) break;

        result->total_count++;
        uint64_t rbytes = (uint64_t)estimate_record_bytes(&r);

        int64_t bts = 0;
        uint32_t bet = 0;
        uint8_t blv = 0;
        const char *bkey = "";

        switch (agg->group_by) {
            case VIREO_GROUP_TIME:
                bts = (r.ts_ms / (int64_t)bucket_ms) * (int64_t)bucket_ms;
                break;
            case VIREO_GROUP_EVENT_TYPE:
                bet = r.event_type;
                break;
            case VIREO_GROUP_LEVEL:
                blv = r.level;
                break;
            case VIREO_GROUP_DEVICE_ID:
                bkey = r.device_id ? r.device_id : "";
                break;
            case VIREO_GROUP_NONE:
            default:
                break;
        }

        size_t found = result->count;
        for (size_t i = 0; i < result->count; i++) {
            vireo_agg_bucket_t *b = &result->buckets[i];
            int match = 0;
            if (agg->group_by == VIREO_GROUP_NONE) match = 1;
            else if (agg->group_by == VIREO_GROUP_TIME && b->bucket_ts_ms == bts) match = 1;
            else if (agg->group_by == VIREO_GROUP_EVENT_TYPE && b->event_type == bet) match = 1;
            else if (agg->group_by == VIREO_GROUP_LEVEL && b->level == blv) match = 1;
            else if (agg->group_by == VIREO_GROUP_DEVICE_ID && strcmp(b->key, bkey) == 0) match = 1;
            if (match) { found = i; break; }
        }

        if (found == result->count) {
            if (result->count == cap) {
                size_t ncap = cap == 0 ? 16u : cap * 2u;
                vireo_agg_bucket_t *np = (vireo_agg_bucket_t *)realloc(result->buckets, ncap * sizeof(*np));
                if (!np) {
                    vireo_record_free_decoded(&r);
                    err = VIREO_ERR_NO_MEMORY;
                    break;
                }
                result->buckets = np;
                cap = ncap;
            }
            vireo_agg_bucket_t *nb = &result->buckets[result->count++];
            memset(nb, 0, sizeof(*nb));
            nb->bucket_ts_ms = bts;
            nb->event_type = bet;
            nb->level = blv;
            snprintf(nb->key, sizeof(nb->key), "%s", bkey);
            nb->count = 1;
            nb->bytes = rbytes;
        } else {
            result->buckets[found].count++;
            result->buckets[found].bytes += rbytes;
        }
        vireo_record_free_decoded(&r);
    }

    result->scanned_records = cur->scanned_records;
    result->skipped_corrupt = cur->skipped_corrupt;
    (void)vireo_internal_cursor_close(cur);
    if (err != VIREO_OK) (void)vireo_internal_free_agg_result(result);
    return err;
}

int vireo_internal_free_agg_result(vireo_agg_result_t *result) {
    if (!result) return VIREO_OK;
    free(result->buckets);
    memset(result, 0, sizeof(*result));
    return VIREO_OK;
}
