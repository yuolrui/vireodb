#include "vireo_mem.h"
#include <stdlib.h>
#include <string.h>

int vireo_mem_init(vireo_mem_tracker_t *m, size_t limit_bytes) {
    if (!m) return VIREO_ERR_INVALID_ARG;
    memset(m, 0, sizeof(*m));
    m->limit_bytes = limit_bytes > 0 ? limit_bytes : (16u * 1024u * 1024u);
    if (pthread_mutex_init(&m->mu, NULL) != 0) return VIREO_ERR_INTERNAL;
    return VIREO_OK;
}

void vireo_mem_destroy(vireo_mem_tracker_t *m) {
    if (!m) return;
    pthread_mutex_destroy(&m->mu);
}

static int reserve_bytes(vireo_mem_tracker_t *m, size_t delta) {
    pthread_mutex_lock(&m->mu);
    if (m->fault_alloc_after > 0) {
        m->fault_alloc_count++;
        if (m->fault_alloc_count >= m->fault_alloc_after) {
            m->fault_alloc_after = 0;
            pthread_mutex_unlock(&m->mu);
            return 0;
        }
    }
    if (delta > m->limit_bytes || m->used_bytes > m->limit_bytes - delta) {
        pthread_mutex_unlock(&m->mu);
        return 0;
    }
    m->used_bytes += delta;
    if (m->used_bytes > m->peak_bytes) m->peak_bytes = m->used_bytes;
    pthread_mutex_unlock(&m->mu);
    return 1;
}

static void release_bytes(vireo_mem_tracker_t *m, size_t delta) {
    pthread_mutex_lock(&m->mu);
    if (m->used_bytes >= delta) m->used_bytes -= delta;
    else m->used_bytes = 0;
    pthread_mutex_unlock(&m->mu);
}

void *vireo_mem_alloc(vireo_mem_tracker_t *m, size_t size) {
    if (size == 0) size = 1;
    if (m && !reserve_bytes(m, size)) return NULL;
    void *p = malloc(size);
    if (!p) {
        if (m) release_bytes(m, size);
        return NULL;
    }
    return p;
}

void *vireo_mem_calloc(vireo_mem_tracker_t *m, size_t count, size_t size) {
    if (count > 0 && size > SIZE_MAX / count) return NULL;
    size_t total = count * size;
    if (total == 0) total = 1;
    if (m && !reserve_bytes(m, total)) return NULL;
    void *p = calloc(1, total);
    if (!p) {
        if (m) release_bytes(m, total);
        return NULL;
    }
    return p;
}

void *vireo_mem_realloc(vireo_mem_tracker_t *m, void *ptr, size_t old_size, size_t new_size) {
    if (!ptr) return vireo_mem_alloc(m, new_size);
    if (new_size == 0) {
        vireo_mem_free(m, ptr, old_size);
        return NULL;
    }
    if (m && new_size > old_size) {
        if (!reserve_bytes(m, new_size - old_size)) return NULL;
    }
    void *np = realloc(ptr, new_size);
    if (!np) {
        if (m && new_size > old_size) release_bytes(m, new_size - old_size);
        return NULL;
    }
    if (m && old_size > new_size) {
        release_bytes(m, old_size - new_size);
    }
    return np;
}

void vireo_mem_free(vireo_mem_tracker_t *m, void *ptr, size_t size) {
    if (!ptr) return;
    free(ptr);
    if (m) release_bytes(m, size == 0 ? 1 : size);
}

char *vireo_mem_strdup(vireo_mem_tracker_t *m, const char *s) {
    if (!s) return NULL;
    size_t len = strlen(s) + 1;
    char *copy = (char *)vireo_mem_alloc(m, len);
    if (!copy) return NULL;
    memcpy(copy, s, len);
    return copy;
}

size_t vireo_mem_used(vireo_mem_tracker_t *m) {
    if (!m) return 0;
    pthread_mutex_lock(&m->mu);
    size_t u = m->used_bytes;
    pthread_mutex_unlock(&m->mu);
    return u;
}

size_t vireo_mem_peak(vireo_mem_tracker_t *m) {
    if (!m) return 0;
    pthread_mutex_lock(&m->mu);
    size_t p = m->peak_bytes;
    pthread_mutex_unlock(&m->mu);
    return p;
}
