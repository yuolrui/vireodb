#include "vireo_cache.h"
#include <stdlib.h>
#include <string.h>

static void cache_wipe_free(vireo_cache_t *c, uint8_t *data, size_t len) {
    if (data && len > 0 && c->zeroize_on_free) {
        volatile uint8_t *p = (volatile uint8_t *)data;
        for (size_t i = 0; i < len; i++) p[i] = 0;
    }
    vireo_mem_free(c->mem, data, len);
}

static void unlink_entry(vireo_cache_t *c, vireo_cache_entry_t *e) {
    if (e->prev) e->prev->next = e->next;
    else c->head = e->next;
    if (e->next) e->next->prev = e->prev;
    else c->tail = e->prev;
    e->prev = e->next = NULL;
}

static void push_front(vireo_cache_t *c, vireo_cache_entry_t *e) {
    e->prev = NULL;
    e->next = c->head;
    if (c->head) c->head->prev = e;
    else c->tail = e;
    c->head = e;
}

int vireo_cache_init(vireo_cache_t *c, vireo_mem_tracker_t *mem, size_t max_bytes) {
    if (!c) return VIREO_ERR_INVALID_ARG;
    memset(c, 0, sizeof(*c));
    c->mem = mem;
    c->max_bytes = max_bytes;
    if (pthread_mutex_init(&c->mu, NULL) != 0) return VIREO_ERR_INTERNAL;
    return VIREO_OK;
}

void vireo_cache_destroy(vireo_cache_t *c) {
    if (!c) return;
    pthread_mutex_lock(&c->mu);
    vireo_cache_entry_t *e = c->head;
    while (e) {
        vireo_cache_entry_t *next = e->next;
        cache_wipe_free(c, e->data, e->len);
        vireo_mem_free(c->mem, e, sizeof(*e));
        e = next;
    }
    c->head = c->tail = NULL;
    c->used_bytes = 0;
    pthread_mutex_unlock(&c->mu);
    pthread_mutex_destroy(&c->mu);
}

int vireo_cache_get(vireo_cache_t *c, uint64_t part_id, uint64_t offset, uint8_t **out_buf, size_t *out_len) {
    if (!c || !out_buf || !out_len || c->max_bytes == 0) return 0;
    *out_buf = NULL;
    *out_len = 0;

    pthread_mutex_lock(&c->mu);
    for (vireo_cache_entry_t *e = c->head; e; e = e->next) {
        if (e->part_id == part_id && e->offset == offset) {
            uint8_t *copy = (uint8_t *)malloc(e->len > 0 ? e->len : 1);
            if (!copy) {
                c->misses++;
                pthread_mutex_unlock(&c->mu);
                return 0;
            }
            if (e->len > 0) memcpy(copy, e->data, e->len);
            unlink_entry(c, e);
            push_front(c, e);
            c->hits++;
            *out_buf = copy;
            *out_len = e->len;
            pthread_mutex_unlock(&c->mu);
            return 1;
        }
    }
    c->misses++;
    pthread_mutex_unlock(&c->mu);
    return 0;
}

void vireo_cache_put(vireo_cache_t *c, uint64_t part_id, uint64_t offset, const uint8_t *data, size_t len) {
    if (!c || !data || len == 0 || c->max_bytes == 0) return;
    if (len > c->max_bytes) return; /* Do not cache oversized single block */

    pthread_mutex_lock(&c->mu);
    for (vireo_cache_entry_t *e = c->head; e; e = e->next) {
        if (e->part_id == part_id && e->offset == offset) {
            unlink_entry(c, e);
            push_front(c, e);
            pthread_mutex_unlock(&c->mu);
            return;
        }
    }

    while (c->tail && (c->used_bytes > c->max_bytes - len)) {
        vireo_cache_entry_t *victim = c->tail;
        unlink_entry(c, victim);
        c->used_bytes -= victim->len;
        cache_wipe_free(c, victim->data, victim->len);
        vireo_mem_free(c->mem, victim, sizeof(*victim));
    }

    vireo_cache_entry_t *ne = (vireo_cache_entry_t *)vireo_mem_calloc(c->mem, 1, sizeof(*ne));
    if (!ne) {
        pthread_mutex_unlock(&c->mu);
        return;
    }
    ne->data = (uint8_t *)vireo_mem_alloc(c->mem, len);
    if (!ne->data) {
        vireo_mem_free(c->mem, ne, sizeof(*ne));
        pthread_mutex_unlock(&c->mu);
        return;
    }
    memcpy(ne->data, data, len);
    ne->part_id = part_id;
    ne->offset = offset;
    ne->len = len;
    push_front(c, ne);
    c->used_bytes += len;
    pthread_mutex_unlock(&c->mu);
}

void vireo_cache_invalidate_partition(vireo_cache_t *c, uint64_t part_id) {
    if (!c) return;
    pthread_mutex_lock(&c->mu);
    vireo_cache_entry_t *e = c->head;
    while (e) {
        vireo_cache_entry_t *next = e->next;
        if (e->part_id == part_id) {
            unlink_entry(c, e);
            c->used_bytes -= e->len;
            cache_wipe_free(c, e->data, e->len);
            vireo_mem_free(c->mem, e, sizeof(*e));
        }
        e = next;
    }
    pthread_mutex_unlock(&c->mu);
}

void vireo_cache_stats(vireo_cache_t *c, uint64_t *hits, uint64_t *misses, size_t *used_bytes) {
    if (!c) return;
    pthread_mutex_lock(&c->mu);
    if (hits) *hits = c->hits;
    if (misses) *misses = c->misses;
    if (used_bytes) *used_bytes = c->used_bytes;
    pthread_mutex_unlock(&c->mu);
}
