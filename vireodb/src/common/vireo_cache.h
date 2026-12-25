#ifndef VIREO_CACHE_H
#define VIREO_CACHE_H

#include "vireo_mem.h"
#include <pthread.h>
#include <stddef.h>
#include <stdint.h>

typedef struct vireo_cache_entry {
    uint64_t part_id;
    uint64_t offset;
    uint8_t *data;
    size_t   len;
    struct vireo_cache_entry *prev;
    struct vireo_cache_entry *next;
} vireo_cache_entry_t;

typedef struct vireo_cache {
    pthread_mutex_t mu;
    vireo_mem_tracker_t *mem;
    size_t max_bytes;
    size_t used_bytes;
    uint64_t hits;
    uint64_t misses;
    vireo_cache_entry_t *head; /* MRU */
    vireo_cache_entry_t *tail; /* LRU */
    int zeroize_on_free;       /* wipe cached bytes before freeing (e.g. encrypted DB) */
} vireo_cache_t;

int vireo_cache_init(vireo_cache_t *c, vireo_mem_tracker_t *mem, size_t max_bytes);
void vireo_cache_destroy(vireo_cache_t *c);

/* Copy cached block payload into newly allocated *out_buf (caller frees). Returns 1 on hit, 0 on miss. */
int vireo_cache_get(vireo_cache_t *c, uint64_t part_id, uint64_t offset, uint8_t **out_buf, size_t *out_len);

/* Insert/update block in LRU cache; evicts LRU entries until within max_bytes. */
void vireo_cache_put(vireo_cache_t *c, uint64_t part_id, uint64_t offset, const uint8_t *data, size_t len);

/* Evict all blocks belonging to a partition (called on delete/archive). */
void vireo_cache_invalidate_partition(vireo_cache_t *c, uint64_t part_id);

void vireo_cache_stats(vireo_cache_t *c, uint64_t *hits, uint64_t *misses, size_t *used_bytes);

#endif /* VIREO_CACHE_H */
