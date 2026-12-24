#ifndef VIREO_MEM_H
#define VIREO_MEM_H

#include "vireodb.h"
#include <pthread.h>
#include <stddef.h>
#include <stdint.h>

typedef struct vireo_mem_tracker {
    pthread_mutex_t mu;
    size_t used_bytes;
    size_t peak_bytes;
    size_t limit_bytes;
    uint32_t fault_alloc_after; /* 0 = disabled */
    uint32_t fault_alloc_count;
} vireo_mem_tracker_t;

int vireo_mem_init(vireo_mem_tracker_t *m, size_t limit_bytes);
void vireo_mem_destroy(vireo_mem_tracker_t *m);
void *vireo_mem_alloc(vireo_mem_tracker_t *m, size_t size);
void *vireo_mem_calloc(vireo_mem_tracker_t *m, size_t count, size_t size);
void *vireo_mem_realloc(vireo_mem_tracker_t *m, void *ptr, size_t old_size, size_t new_size);
void vireo_mem_free(vireo_mem_tracker_t *m, void *ptr, size_t size);
char *vireo_mem_strdup(vireo_mem_tracker_t *m, const char *s);
size_t vireo_mem_used(vireo_mem_tracker_t *m);
size_t vireo_mem_peak(vireo_mem_tracker_t *m);

#endif /* VIREO_MEM_H */
