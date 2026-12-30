#define _POSIX_C_SOURCE 200809L

#include "vireo_db.h"
#include "vireo_os.h"
#include "vireo_record.h"

#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#define STATE_ACTION_PUT "PUT"
#define STATE_ACTION_DEL "DEL"
#define STATE_DEFAULT_LIST_LIMIT 1024u

static char *dup_str(const char *s) {
    if (!s) s = "";
    size_t n = strlen(s);
    char *copy = (char *)malloc(n + 1u);
    if (!copy) return NULL;
    if (n > 0) memcpy(copy, s, n);
    copy[n] = '\0';
    return copy;
}

static uint64_t hash_str_fnv1a(const char *s) {
    uint64_t h = 14695981039346656037ull;
    for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
        h ^= (uint64_t)(*p);
        h *= 1099511628211ull;
    }
    return h;
}

typedef struct str_set {
    char **keys;
    size_t cap;
    size_t count;
} str_set_t;

static void str_set_free(str_set_t *set) {
    if (set->keys) {
        for (size_t i = 0; i < set->cap; i++) {
            free(set->keys[i]);
        }
        free(set->keys);
    }
    set->keys = NULL;
    set->cap = 0;
    set->count = 0;
}

static int str_set_grow(str_set_t *set) {
    size_t new_cap = set->cap ? set->cap * 2u : 64u;
    char **nk = (char **)calloc(new_cap, sizeof(char *));
    if (!nk) return VIREO_ERR_NO_MEMORY;
    size_t mask = new_cap - 1u;
    for (size_t i = 0; i < set->cap; i++) {
        if (!set->keys[i]) continue;
        size_t pos = (size_t)(hash_str_fnv1a(set->keys[i]) & mask);
        while (nk[pos]) pos = (pos + 1u) & mask;
        nk[pos] = set->keys[i];
    }
    free(set->keys);
    set->keys = nk;
    set->cap = new_cap;
    return VIREO_OK;
}

/* Returns 1 if inserted (newly seen), 0 if already present, negative on error. */
static int str_set_add(str_set_t *set, const char *key) {
    if (!set->cap || (set->count + 1u) * 2u >= set->cap) {
        int err = str_set_grow(set);
        if (err != VIREO_OK) return err;
    }
    size_t mask = set->cap - 1u;
    size_t pos = (size_t)(hash_str_fnv1a(key) & mask);
    while (set->keys[pos]) {
        if (strcmp(set->keys[pos], key) == 0) return 0;
        pos = (pos + 1u) & mask;
    }
    char *copy = dup_str(key);
    if (!copy) return VIREO_ERR_NO_MEMORY;
    set->keys[pos] = copy;
    set->count++;
    return 1;
}

static int validate_key(const char *key) {
    if (!key || key[0] == '\0') return VIREO_ERR_INVALID_ARG;
    size_t len = strlen(key);
    if (len > VIREO_STATE_MAX_KEY_LEN) return VIREO_ERR_TOO_LARGE;
    return VIREO_OK;
}

static int state_put_unlocked(vireo_db *db, const char *key, const char *value, uint64_t *out_seq) {
    vireo_record_t rec;
    memset(&rec, 0, sizeof(rec));
    rec.ts_ms = vireo_os_now_utc_ms();
    rec.category = VIREO_STATE_CATEGORY;
    rec.level = VIREO_LOG_INFO;
    rec.event_type = 1u;
    rec.device_id = key;
    rec.action = STATE_ACTION_PUT;
    rec.message = value;
    return vireo_insert_ex(db, &rec, out_seq);
}

int vireo_state_put(vireo_db *db, const char *key, const char *value, uint64_t *out_seq) {
    if (!db || !value) return VIREO_ERR_INVALID_ARG;
    int err = validate_key(key);
    if (err != VIREO_OK) return err;
    if (strlen(value) > VIREO_STATE_MAX_VAL_LEN) return VIREO_ERR_TOO_LARGE;

    pthread_mutex_lock(&db->state_mu);
    err = state_put_unlocked(db, key, value, out_seq);
    pthread_mutex_unlock(&db->state_mu);
    return err;
}

int vireo_state_put_if_seq(vireo_db *db,
                           const char *key,
                           const char *value,
                           uint64_t expected_seq,
                           uint64_t *out_seq) {
    if (!db || !value) return VIREO_ERR_INVALID_ARG;
    int err = validate_key(key);
    if (err != VIREO_OK) return err;
    if (strlen(value) > VIREO_STATE_MAX_VAL_LEN) return VIREO_ERR_TOO_LARGE;
    if (db->read_only) return VIREO_ERR_READ_ONLY;

    pthread_mutex_lock(&db->state_mu);
    vireo_state_entry_t cur;
    memset(&cur, 0, sizeof(cur));
    err = vireo_state_get(db, key, &cur);
    if (err == VIREO_ERR_NOT_FOUND) {
        if (expected_seq != 0u) {
            pthread_mutex_unlock(&db->state_mu);
            return VIREO_ERR_BAD_STATE;
        }
    } else if (err == VIREO_OK) {
        uint64_t cur_seq = cur.seq;
        (void)vireo_state_free_entry(&cur);
        if (expected_seq == 0u || cur_seq != expected_seq) {
            pthread_mutex_unlock(&db->state_mu);
            return VIREO_ERR_BAD_STATE;
        }
    } else {
        pthread_mutex_unlock(&db->state_mu);
        return err;
    }

    err = state_put_unlocked(db, key, value, out_seq);
    pthread_mutex_unlock(&db->state_mu);
    return err;
}

int vireo_state_delete(vireo_db *db, const char *key, uint64_t *out_seq) {
    if (!db) return VIREO_ERR_INVALID_ARG;
    int err = validate_key(key);
    if (err != VIREO_OK) return err;

    vireo_record_t rec;
    memset(&rec, 0, sizeof(rec));
    rec.ts_ms = vireo_os_now_utc_ms();
    rec.category = VIREO_STATE_CATEGORY;
    rec.level = VIREO_LOG_INFO;
    rec.event_type = 2u;
    rec.device_id = key;
    rec.action = STATE_ACTION_DEL;
    rec.message = "";

    pthread_mutex_lock(&db->state_mu);
    err = vireo_insert_ex(db, &rec, out_seq);
    pthread_mutex_unlock(&db->state_mu);
    return err;
}

int vireo_state_get(vireo_db *db, const char *key, vireo_state_entry_t *out) {
    if (!db || !out) return VIREO_ERR_INVALID_ARG;
    memset(out, 0, sizeof(*out));
    int err = validate_key(key);
    if (err != VIREO_OK) return err;

    err = vireo_flush(db, 0);
    if (err != VIREO_OK) return err;

    vireo_query_t q;
    memset(&q, 0, sizeof(q));
    q.category = VIREO_STATE_CATEGORY;
    q.device_id = key;
    q.order = VIREO_SORT_DESC;
    q.include_archived = 1;

    vireo_cursor *cur = NULL;
    err = vireo_cursor_open(db, &q, &cur);
    if (err != VIREO_OK) return err;

    vireo_record_t rec;
    memset(&rec, 0, sizeof(rec));
    int has_row = 0;
    err = vireo_cursor_next(cur, &rec, &has_row);
    if (err == VIREO_OK && !has_row) {
        err = VIREO_ERR_NOT_FOUND;
    } else if (err == VIREO_OK) {
        if (rec.action && strcmp(rec.action, STATE_ACTION_DEL) == 0) {
            err = VIREO_ERR_NOT_FOUND;
        } else {
            out->key = dup_str(rec.device_id ? rec.device_id : key);
            out->value = dup_str(rec.message ? rec.message : "");
            if (!out->key || !out->value) {
                (void)vireo_state_free_entry(out);
                err = VIREO_ERR_NO_MEMORY;
            } else {
                out->seq = rec.seq;
                out->ts_ms = rec.ts_ms;
            }
        }
        vireo_record_free_decoded(&rec);
    }
    (void)vireo_cursor_close(cur);
    return err;
}

static int state_list_impl(vireo_db *db,
                           const char *prefix,
                           uint32_t limit,
                           int unbounded,
                           vireo_state_list_t *out) {
    if (!db || !out) return VIREO_ERR_INVALID_ARG;
    memset(out, 0, sizeof(*out));
    if (!unbounded && limit == 0) limit = STATE_DEFAULT_LIST_LIMIT;
    size_t prefix_len = prefix ? strlen(prefix) : 0u;
    if (prefix_len > VIREO_STATE_MAX_KEY_LEN) return VIREO_ERR_TOO_LARGE;

    int err = vireo_flush(db, 0);
    if (err != VIREO_OK) return err;

    vireo_query_t q;
    memset(&q, 0, sizeof(q));
    q.category = VIREO_STATE_CATEGORY;
    q.order = VIREO_SORT_DESC;
    q.include_archived = 1;

    vireo_cursor *cur = NULL;
    err = vireo_cursor_open(db, &q, &cur);
    if (err != VIREO_OK) return err;

    str_set_t seen;
    memset(&seen, 0, sizeof(seen));
    size_t cap = 0;

    while (unbounded || out->count < (size_t)limit) {
        vireo_record_t rec;
        memset(&rec, 0, sizeof(rec));
        int has_row = 0;
        err = vireo_cursor_next(cur, &rec, &has_row);
        if (err != VIREO_OK || !has_row) break;
        if (!rec.device_id || rec.device_id[0] == '\0') {
            vireo_record_free_decoded(&rec);
            continue;
        }
        if (prefix_len > 0 && strncmp(rec.device_id, prefix, prefix_len) != 0) {
            vireo_record_free_decoded(&rec);
            continue;
        }

        int added = str_set_add(&seen, rec.device_id);
        if (added < 0) {
            vireo_record_free_decoded(&rec);
            err = added;
            break;
        }
        if (added == 0) {
            vireo_record_free_decoded(&rec);
            continue; /* already saw a newer PUT or DEL for this key */
        }

        if (rec.action && strcmp(rec.action, STATE_ACTION_DEL) == 0) {
            vireo_record_free_decoded(&rec);
            continue; /* tombstone hides older values */
        }

        if (out->count == cap) {
            size_t new_cap = cap ? cap * 2u : 16u;
            vireo_state_entry_t *ne = (vireo_state_entry_t *)realloc(
                out->entries, new_cap * sizeof(vireo_state_entry_t));
            if (!ne) {
                vireo_record_free_decoded(&rec);
                err = VIREO_ERR_NO_MEMORY;
                break;
            }
            out->entries = ne;
            cap = new_cap;
        }
        vireo_state_entry_t *e = &out->entries[out->count];
        memset(e, 0, sizeof(*e));
        e->key = dup_str(rec.device_id);
        e->value = dup_str(rec.message ? rec.message : "");
        if (!e->key || !e->value) {
            free(e->key);
            free(e->value);
            vireo_record_free_decoded(&rec);
            err = VIREO_ERR_NO_MEMORY;
            break;
        }
        e->seq = rec.seq;
        e->ts_ms = rec.ts_ms;
        out->count++;
        vireo_record_free_decoded(&rec);
    }

    str_set_free(&seen);
    (void)vireo_cursor_close(cur);
    if (err != VIREO_OK) {
        (void)vireo_state_free_list(out);
    }
    return err;
}

int vireo_state_list(vireo_db *db, const char *prefix, uint32_t limit, vireo_state_list_t *out) {
    return state_list_impl(db, prefix, limit, 0, out);
}

int vireo_state_compact(vireo_db *db, uint64_t *out_kept, uint64_t *out_reclaimed_parts) {
    if (!db) return VIREO_ERR_INVALID_ARG;
    if (out_kept) *out_kept = 0;
    if (out_reclaimed_parts) *out_reclaimed_parts = 0;
    if (db->read_only) return VIREO_ERR_READ_ONLY;

    pthread_mutex_lock(&db->state_mu);
    int err = vireo_flush(db, 1);
    if (err != VIREO_OK) {
        pthread_mutex_unlock(&db->state_mu);
        return err;
    }

    /* Collect existing _vireo_state partition IDs before sealing/checkpointing. */
    uint64_t *old_ids = NULL;
    size_t old_n = 0;
    pthread_rwlock_rdlock(&db->meta_rwlock);
    if (db->part_count > 0) {
        old_ids = (uint64_t *)calloc(db->part_count, sizeof(uint64_t));
        if (!old_ids) {
            pthread_rwlock_unlock(&db->meta_rwlock);
            pthread_mutex_unlock(&db->state_mu);
            return VIREO_ERR_NO_MEMORY;
        }
        for (size_t i = 0; i < db->part_count; i++) {
            vireo_part_slot_t *s = db->parts[i];
            if (!s || s->deleted_in_mem || s->meta.state == VIREO_PART_DELETED) continue;
            if (strcmp(s->meta.category, VIREO_STATE_CATEGORY) == 0 &&
                (s->meta.state == VIREO_PART_ACTIVE ||
                 s->meta.state == VIREO_PART_SEALED ||
                 s->meta.state == VIREO_PART_ARCHIVED)) {
                old_ids[old_n++] = s->meta.id;
            }
        }
    }
    int has_chain = db->hash_chain_enabled;
    pthread_rwlock_unlock(&db->meta_rwlock);

    if (old_n == 0) {
        free(old_ids);
        pthread_mutex_unlock(&db->state_mu);
        return VIREO_OK;
    }

    vireo_state_list_t live;
    err = state_list_impl(db, NULL, 0, 1, &live);
    if (err != VIREO_OK) {
        free(old_ids);
        pthread_mutex_unlock(&db->state_mu);
        return err;
    }

    err = vireo_rotate(db, VIREO_STATE_CATEGORY);
    if (err != VIREO_OK) {
        (void)vireo_state_free_list(&live);
        free(old_ids);
        pthread_mutex_unlock(&db->state_mu);
        return err;
    }

    /* Durably re-append all live entries into a fresh _vireo_state partition. */
    for (size_t i = live.count; i > 0; i--) {
        const vireo_state_entry_t *e = &live.entries[i - 1u];
        err = state_put_unlocked(db, e->key, e->value, NULL);
        if (err != VIREO_OK) {
            (void)vireo_state_free_list(&live);
            free(old_ids);
            pthread_mutex_unlock(&db->state_mu);
            return err;
        }
    }
    err = vireo_flush(db, 1);
    if (err != VIREO_OK) {
        (void)vireo_state_free_list(&live);
        free(old_ids);
        pthread_mutex_unlock(&db->state_mu);
        return err;
    }

    uint64_t kept = (uint64_t)live.count;
    (void)vireo_state_free_list(&live);

    uint64_t reclaimed = 0;
    if (!has_chain) {
        for (size_t i = 0; i < old_n; i++) {
            if (vireo_delete_partition(db, old_ids[i]) == VIREO_OK) {
                reclaimed++;
            }
        }
    }
    free(old_ids);
    pthread_mutex_unlock(&db->state_mu);
    if (out_kept) *out_kept = kept;
    if (out_reclaimed_parts) *out_reclaimed_parts = reclaimed;
    return VIREO_OK;
}

int vireo_state_free_entry(vireo_state_entry_t *entry) {
    if (!entry) return VIREO_ERR_INVALID_ARG;
    free(entry->key);
    free(entry->value);
    memset(entry, 0, sizeof(*entry));
    return VIREO_OK;
}

int vireo_state_free_list(vireo_state_list_t *list) {
    if (!list) return VIREO_ERR_INVALID_ARG;
    if (list->entries) {
        for (size_t i = 0; i < list->count; i++) {
            free(list->entries[i].key);
            free(list->entries[i].value);
        }
        free(list->entries);
    }
    memset(list, 0, sizeof(*list));
    return VIREO_OK;
}
