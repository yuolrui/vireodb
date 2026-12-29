#define _XOPEN_SOURCE 700

#include "vireo_os.h"

#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <time.h>
#include <unistd.h>

static const char *vireo_level_str(vireo_log_level_t level) {
    switch (level) {
        case VIREO_LOG_TRACE: return "TRACE";
        case VIREO_LOG_DEBUG: return "DEBUG";
        case VIREO_LOG_INFO:  return "INFO";
        case VIREO_LOG_WARN:  return "WARN";
        case VIREO_LOG_ERROR: return "ERROR";
        case VIREO_LOG_FATAL: return "FATAL";
        default:              return "INFO";
    }
}

static void log_rotate_locked(vireo_logger_t *logger) {
    if (logger->log_fd >= 0) {
        (void)close(logger->log_fd);
        logger->log_fd = -1;
    }
    char src[VIREO_MAX_PATH_LEN + 16];
    char dst[VIREO_MAX_PATH_LEN + 16];

    for (uint32_t i = logger->log_max_files; i >= 1u; i--) {
        int dn = snprintf(dst, sizeof(dst), "%s.%u", logger->log_path, (unsigned)i);
        if (dn < 0 || (size_t)dn >= sizeof(dst)) continue;
        if (i == logger->log_max_files) {
            (void)unlink(dst);
        }
        if (i == 1u) {
            (void)rename(logger->log_path, dst);
        } else {
            int sn = snprintf(src, sizeof(src), "%s.%u", logger->log_path, (unsigned)(i - 1u));
            if (sn > 0 && (size_t)sn < sizeof(src)) {
                (void)rename(src, dst);
            }
        }
    }

    int fd = open(logger->log_path, O_WRONLY | O_CREAT | O_TRUNC | O_APPEND | O_CLOEXEC,
                  (mode_t)(logger->log_file_mode ? logger->log_file_mode : 0600u));
    logger->log_fd = fd;
    logger->log_bytes = 0u;
}

int vireo_log_open_file(vireo_logger_t *logger,
                        const char *path,
                        uint64_t max_bytes,
                        uint32_t max_files,
                        uint32_t file_mode) {
    if (!logger || !path || !vireo_os_path_is_safe(path)) return VIREO_ERR_INVALID_ARG;
    size_t plen = strlen(path);
    if (plen == 0 || plen >= sizeof(logger->log_path)) return VIREO_ERR_TOO_LARGE;

    if (logger->file_mu_init) vireo_log_close_file(logger);

    uint32_t mode = file_mode ? file_mode : 0600u;
    int fd = open(path, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, (mode_t)mode);
    if (fd < 0) return vireo_os_errno_to_vireo(errno);

    struct stat st;
    uint64_t cur_sz = 0;
    if (fstat(fd, &st) == 0 && st.st_size > 0) cur_sz = (uint64_t)st.st_size;

    if (pthread_mutex_init(&logger->file_mu, NULL) != 0) {
        (void)close(fd);
        return VIREO_ERR_INTERNAL;
    }
    logger->file_mu_init = 1;
    logger->log_fd = fd;
    memcpy(logger->log_path, path, plen + 1u);
    logger->log_max_bytes = max_bytes > 0 ? max_bytes : (256u * 1024u);
    if (max_files == 0) max_files = 3u;
    if (max_files > 16u) max_files = 16u;
    logger->log_max_files = max_files;
    logger->log_file_mode = mode;
    logger->log_bytes = cur_sz;
    return VIREO_OK;
}

void vireo_log_close_file(vireo_logger_t *logger) {
    if (!logger) return;
    if (logger->file_mu_init) {
        pthread_mutex_lock(&logger->file_mu);
        if (logger->log_fd >= 0) {
            (void)close(logger->log_fd);
            logger->log_fd = -1;
        }
        pthread_mutex_unlock(&logger->file_mu);
        pthread_mutex_destroy(&logger->file_mu);
        logger->file_mu_init = 0;
    } else {
        logger->log_fd = -1;
    }
}

void vireo_log_emit(vireo_logger_t *logger, vireo_log_level_t level, const char *fmt, ...) {
    if (!fmt) return;
    if (logger && level < logger->level) return;

    uint64_t now_mono = vireo_os_now_mono_ms();
    if (logger && logger->rate_window_ms > 0 && level <= VIREO_LOG_WARN) {
        int64_t prev_emit = atomic_load_explicit(&logger->last_emit_ms, memory_order_relaxed);
        if (prev_emit > 0 &&
            now_mono >= (uint64_t)prev_emit &&
            (now_mono - (uint64_t)prev_emit) < logger->rate_window_ms) {
            atomic_fetch_add_explicit(&logger->suppressed, 1u, memory_order_relaxed);
            return;
        }
        atomic_store_explicit(&logger->last_emit_ms, (int64_t)now_mono, memory_order_relaxed);
    }

    char body[512];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(body, sizeof(body), fmt, ap);
    va_end(ap);

    char line[600];
    uint64_t sup = logger ? atomic_exchange_explicit(&logger->suppressed, 0u, memory_order_relaxed) : 0u;
    if (sup > 0) {
        snprintf(line, sizeof(line), "[vireo][%s] %s (suppressed=%llu)",
                 vireo_level_str(level), body, (unsigned long long)sup);
    } else {
        snprintf(line, sizeof(line), "[vireo][%s] %s", vireo_level_str(level), body);
    }

    int wrote_file = 0;
    if (logger && logger->file_mu_init) {
        char fline[640];
        int fn = snprintf(fline, sizeof(fline), "%lld %s\n",
                          (long long)vireo_os_now_utc_ms(), line);
        if (fn > 0) {
            size_t flen = (size_t)fn >= sizeof(fline) ? sizeof(fline) - 1u : (size_t)fn;
            pthread_mutex_lock(&logger->file_mu);
            if (logger->log_fd >= 0 && logger->log_max_bytes > 0 &&
                logger->log_bytes > 0 &&
                logger->log_bytes + flen > logger->log_max_bytes) {
                log_rotate_locked(logger);
            }
            if (logger->log_fd >= 0) {
                ssize_t wn = write(logger->log_fd, fline, flen);
                if (wn > 0) {
                    logger->log_bytes += (uint64_t)wn;
                    wrote_file = 1;
                }
            }
            pthread_mutex_unlock(&logger->file_mu);
        }
    }

    if (logger && logger->cb) {
        logger->cb(level, line, logger->user_data);
    } else if (!wrote_file && level >= VIREO_LOG_WARN) {
        fprintf(stderr, "%s\n", line);
    }
}

int64_t vireo_os_now_utc_ms(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_REALTIME, &ts) != 0) {
        return 0;
    }
    return (int64_t)ts.tv_sec * 1000 + (int64_t)(ts.tv_nsec / 1000000);
}

uint64_t vireo_os_now_mono_ms(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        return 0;
    }
    return (uint64_t)ts.tv_sec * 1000u + (uint64_t)(ts.tv_nsec / 1000000);
}

uint64_t vireo_os_now_mono_us(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        return 0;
    }
    return (uint64_t)ts.tv_sec * 1000000u + (uint64_t)(ts.tv_nsec / 1000);
}

void vireo_os_sleep_ms(uint32_t ms) {
    struct timespec req;
    req.tv_sec = (time_t)(ms / 1000u);
    req.tv_nsec = (long)(ms % 1000u) * 1000000L;
    while (nanosleep(&req, &req) == -1 && errno == EINTR) {
        /* continue sleeping */
    }
}

int vireo_os_validate_name(const char *name, size_t max_len) {
    if (!name || name[0] == '\0') return VIREO_ERR_INVALID_ARG;
    size_t len = strlen(name);
    if (len == 0 || len >= max_len) return VIREO_ERR_INVALID_ARG;
    if (strcmp(name, ".") == 0 || strcmp(name, "..") == 0) return VIREO_ERR_INVALID_ARG;
    for (size_t i = 0; i < len; i++) {
        unsigned char c = (unsigned char)name[i];
        if (!(isalnum(c) || c == '_' || c == '-' || c == '.')) {
            return VIREO_ERR_INVALID_ARG;
        }
    }
    return VIREO_OK;
}

int vireo_os_path_is_safe(const char *path) {
    if (!path || path[0] == '\0') return 0;
    if (strlen(path) >= VIREO_MAX_PATH_LEN) return 0;
    /* Reject explicit ".." path segments */
    const char *p = path;
    while (*p) {
        if (p[0] == '.' && p[1] == '.' &&
            (p == path || p[-1] == '/') &&
            (p[2] == '/' || p[2] == '\0')) {
            return 0;
        }
        p++;
    }
    return 1;
}

static char *resolve_nearest_ancestor(const char *path) {
    char *rp = realpath(path, NULL);
    if (rp) return rp;

    char probe[VIREO_MAX_PATH_LEN];
    int n = snprintf(probe, sizeof(probe), "%s", path);
    if (n < 0 || (size_t)n >= sizeof(probe)) return NULL;

    for (;;) {
        char *sl = strrchr(probe, '/');
        if (!sl) {
            return realpath(".", NULL);
        }
        if (sl == probe) {
            probe[1] = '\0';
        } else {
            *sl = '\0';
        }
        rp = realpath(probe, NULL);
        if (rp || strcmp(probe, "/") == 0) return rp;
    }
}

int vireo_os_path_is_nested(const char *parent, const char *child) {
    if (!parent || !child) return 0;
    char *rparent = resolve_nearest_ancestor(parent);
    char *rchild = resolve_nearest_ancestor(child);
    const char *p = rparent ? rparent : parent;
    const char *c = rchild ? rchild : child;
    size_t plen = strlen(p);
    while (plen > 1 && p[plen - 1] == '/') plen--;
    int nested = (strncmp(c, p, plen) == 0 && (c[plen] == '\0' || c[plen] == '/'));
    free(rparent);
    free(rchild);
    return nested;
}

int vireo_os_join_path(char *out, size_t out_sz, const char *dir, const char *name) {
    if (!out || out_sz == 0 || !dir || !name) return VIREO_ERR_INVALID_ARG;
    if (strstr(name, "..") != NULL) {
        if (!vireo_os_path_is_safe(name)) return VIREO_ERR_INVALID_ARG;
    }
    size_t dlen = strlen(dir);
    int n;
    if (dlen > 0 && dir[dlen - 1] == '/') {
        n = snprintf(out, out_sz, "%s%s", dir, name);
    } else {
        n = snprintf(out, out_sz, "%s/%s", dir, name);
    }
    if (n < 0 || (size_t)n >= out_sz) return VIREO_ERR_TOO_LARGE;
    return VIREO_OK;
}

int vireo_os_errno_to_vireo(int errnum) {
    switch (errnum) {
        case 0:      return VIREO_OK;
        case EINVAL: return VIREO_ERR_INVALID_ARG;
        case ENOMEM: return VIREO_ERR_NO_MEMORY;
        case ENOENT: return VIREO_ERR_NOT_FOUND;
        case EACCES:
        case EPERM:  return VIREO_ERR_PERMISSION;
        case ENOSPC:
        case EDQUOT: return VIREO_ERR_DISK_FULL;
        case EROFS:  return VIREO_ERR_READ_ONLY;
        case EAGAIN:
#if defined(EWOULDBLOCK) && (EWOULDBLOCK != EAGAIN)
        case EWOULDBLOCK:
#endif
                     return VIREO_ERR_LOCK_BUSY;
        case ENOLCK:
        case EOPNOTSUPP:
#if defined(ENOTSUP) && (ENOTSUP != EOPNOTSUPP)
        case ENOTSUP:
#endif
                     return VIREO_ERR_UNSUPPORTED;
        case EFBIG:
        case ENAMETOOLONG:
                     return VIREO_ERR_TOO_LARGE;
        case EMFILE:
        case ENFILE: return VIREO_ERR_LIMIT_REACHED;
        default:     return VIREO_ERR_IO;
    }
}

int vireo_os_mkdir_p(const char *path, uint32_t mode) {
    if (!path || path[0] == '\0') return VIREO_ERR_INVALID_ARG;
    char tmp[VIREO_MAX_PATH_LEN];
    size_t len = strlen(path);
    if (len >= sizeof(tmp)) return VIREO_ERR_TOO_LARGE;
    memcpy(tmp, path, len + 1);

    if (len > 1 && tmp[len - 1] == '/') {
        tmp[len - 1] = '\0';
    }

    for (char *p = tmp + 1; *p; p++) {
        if (*p == '/') {
            *p = '\0';
            if (mkdir(tmp, (mode_t)mode) != 0 && errno != EEXIST) {
                return vireo_os_errno_to_vireo(errno);
            }
            *p = '/';
        }
    }
    if (mkdir(tmp, (mode_t)mode) != 0 && errno != EEXIST) {
        return vireo_os_errno_to_vireo(errno);
    }
    struct stat st;
    if (stat(tmp, &st) != 0 || !S_ISDIR(st.st_mode)) {
        return VIREO_ERR_IO;
    }
    return VIREO_OK;
}

int vireo_os_file_exists(const char *path) {
    if (!path) return 0;
    struct stat st;
    return stat(path, &st) == 0;
}

int vireo_os_file_size(const char *path, uint64_t *out_size) {
    if (!path || !out_size) return VIREO_ERR_INVALID_ARG;
    struct stat st;
    if (stat(path, &st) != 0) return vireo_os_errno_to_vireo(errno);
    if (st.st_size < 0) return VIREO_ERR_IO;
    *out_size = (uint64_t)st.st_size;
    return VIREO_OK;
}

int vireo_os_open_read(const char *path, int *out_fd) {
    if (!path || !out_fd) return VIREO_ERR_INVALID_ARG;
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return vireo_os_errno_to_vireo(errno);
    *out_fd = fd;
    return VIREO_OK;
}

int vireo_os_open_append(const char *path, uint32_t mode, int *out_fd) {
    if (!path || !out_fd) return VIREO_ERR_INVALID_ARG;
    int fd = open(path, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, (mode_t)mode);
    if (fd < 0) return vireo_os_errno_to_vireo(errno);
    *out_fd = fd;
    return VIREO_OK;
}

int vireo_os_open_rw(const char *path, uint32_t mode, int create, int *out_fd) {
    if (!path || !out_fd) return VIREO_ERR_INVALID_ARG;
    int flags = O_RDWR | O_CLOEXEC;
    if (create) flags |= O_CREAT;
    int fd = open(path, flags, (mode_t)mode);
    if (fd < 0) return vireo_os_errno_to_vireo(errno);
    *out_fd = fd;
    return VIREO_OK;
}

int vireo_os_close(int fd) {
    if (fd < 0) return VIREO_OK;
    if (close(fd) != 0) return vireo_os_errno_to_vireo(errno);
    return VIREO_OK;
}

int vireo_os_pread_exact(int fd, void *buf, size_t len, uint64_t offset, size_t *out_read) {
    if (fd < 0 || (!buf && len > 0)) return VIREO_ERR_INVALID_ARG;
    uint8_t *p = (uint8_t *)buf;
    size_t total = 0;
    while (total < len) {
        if (offset > (uint64_t)INT64_MAX || total > (uint64_t)INT64_MAX - offset) {
            return VIREO_ERR_INVALID_ARG;
        }
        ssize_t n = pread(fd, p + total, len - total, (off_t)(offset + total));
        if (n < 0) {
            if (errno == EINTR) continue;
            return vireo_os_errno_to_vireo(errno);
        }
        if (n == 0) break;
        total += (size_t)n;
    }
    if (out_read) *out_read = total;
    return VIREO_OK;
}

int vireo_os_write_all(int fd, const void *buf, size_t len) {
    if (fd < 0 || (!buf && len > 0)) return VIREO_ERR_INVALID_ARG;
    const uint8_t *p = (const uint8_t *)buf;
    size_t total = 0;
    while (total < len) {
        ssize_t n = write(fd, p + total, len - total);
        if (n < 0) {
            if (errno == EINTR) continue;
            return vireo_os_errno_to_vireo(errno);
        }
        if (n == 0) return VIREO_ERR_IO;
        total += (size_t)n;
    }
    return VIREO_OK;
}

int vireo_os_pwrite_all(int fd, const void *buf, size_t len, uint64_t offset) {
    if (fd < 0 || (!buf && len > 0)) return VIREO_ERR_INVALID_ARG;
    const uint8_t *p = (const uint8_t *)buf;
    size_t total = 0;
    while (total < len) {
        if (offset > (uint64_t)INT64_MAX || total > (uint64_t)INT64_MAX - offset) {
            return VIREO_ERR_INVALID_ARG;
        }
        ssize_t n = pwrite(fd, p + total, len - total, (off_t)(offset + total));
        if (n < 0) {
            if (errno == EINTR) continue;
            return vireo_os_errno_to_vireo(errno);
        }
        if (n == 0) return VIREO_ERR_IO;
        total += (size_t)n;
    }
    return VIREO_OK;
}

int vireo_os_fsync(int fd) {
    if (fd < 0) return VIREO_ERR_INVALID_ARG;
    while (fsync(fd) != 0) {
        if (errno == EINTR) continue;
        return vireo_os_errno_to_vireo(errno);
    }
    return VIREO_OK;
}

int vireo_os_fsync_dir(const char *dir_path) {
    if (!dir_path) return VIREO_ERR_INVALID_ARG;
    int fd = open(dir_path, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (fd < 0) {
        /* Some filesystems (e.g. FAT32) may not support fsync on dir */
        if (errno == EINVAL || errno == EROFS) return VIREO_OK;
        return vireo_os_errno_to_vireo(errno);
    }
    int rc = fsync(fd);
    int saved = errno;
    close(fd);
    if (rc != 0 && saved != EINVAL && saved != EROFS) {
        return vireo_os_errno_to_vireo(saved);
    }
    return VIREO_OK;
}

int vireo_os_truncate(int fd, uint64_t size) {
    if (fd < 0 || size > (uint64_t)INT64_MAX) return VIREO_ERR_INVALID_ARG;
    while (ftruncate(fd, (off_t)size) != 0) {
        if (errno == EINTR) continue;
        return vireo_os_errno_to_vireo(errno);
    }
    return VIREO_OK;
}

int vireo_os_unlink(const char *path) {
    if (!path) return VIREO_ERR_INVALID_ARG;
    if (unlink(path) != 0) {
        if (errno == ENOENT) return VIREO_OK;
        return vireo_os_errno_to_vireo(errno);
    }
    return VIREO_OK;
}

int vireo_os_rename(const char *src, const char *dst) {
    if (!src || !dst) return VIREO_ERR_INVALID_ARG;
    if (rename(src, dst) != 0) {
        return vireo_os_errno_to_vireo(errno);
    }
    return VIREO_OK;
}

int vireo_os_read_file_all(const char *path, uint8_t **out_buf, size_t *out_len, size_t max_bytes) {
    if (!path || !out_buf || !out_len) return VIREO_ERR_INVALID_ARG;
    *out_buf = NULL;
    *out_len = 0;

    int fd = -1;
    int err = vireo_os_open_read(path, &fd);
    if (err != VIREO_OK) return err;

    struct stat st;
    if (fstat(fd, &st) != 0) {
        err = vireo_os_errno_to_vireo(errno);
        close(fd);
        return err;
    }
    if (!S_ISREG(st.st_mode)) {
        close(fd);
        return VIREO_ERR_INVALID_ARG;
    }
    if (st.st_size < 0) {
        close(fd);
        return VIREO_ERR_IO;
    }
    size_t sz = (size_t)st.st_size;
    if (sz == SIZE_MAX || (max_bytes > 0 && sz > max_bytes)) {
        close(fd);
        return VIREO_ERR_TOO_LARGE;
    }

    uint8_t *buf = (uint8_t *)malloc(sz + 1);
    if (!buf) {
        close(fd);
        return VIREO_ERR_NO_MEMORY;
    }
    size_t got = 0;
    err = vireo_os_pread_exact(fd, buf, sz, 0, &got);
    close(fd);
    if (err != VIREO_OK) {
        free(buf);
        return err;
    }
    buf[got] = '\0';
    *out_buf = buf;
    *out_len = got;
    return VIREO_OK;
}

static void parent_dir(const char *path, char *out, size_t out_sz) {
    const char *slash = strrchr(path, '/');
    if (!slash) {
        snprintf(out, out_sz, ".");
        return;
    }
    size_t len = (size_t)(slash - path);
    if (len == 0) {
        snprintf(out, out_sz, "/");
        return;
    }
    if (len >= out_sz) len = out_sz - 1;
    memcpy(out, path, len);
    out[len] = '\0';
}

int vireo_os_atomic_write(const char *path,
                          const char *tmp_dir,
                          const void *data,
                          size_t len,
                          uint32_t mode,
                          int keep_backup,
                          int skip_rename_fault) {
    if (!path || (!data && len > 0)) return VIREO_ERR_INVALID_ARG;

    char pdir[VIREO_MAX_PATH_LEN];
    parent_dir(path, pdir, sizeof(pdir));
    const char *base = strrchr(path, '/');
    base = base ? (base + 1) : path;

    /* Prefer same directory as destination so rename() is guaranteed atomic */
    (void)tmp_dir;
    char tmp_path[VIREO_MAX_PATH_LEN];
    static _Atomic uint64_t tmp_seq = 0;
    uint64_t seq_id = atomic_fetch_add_explicit(&tmp_seq, 1u, memory_order_relaxed) + 1u;
    int n = snprintf(tmp_path, sizeof(tmp_path), "%s/.%s.%lu.%llu.tmp",
                     pdir, base, (unsigned long)getpid(), (unsigned long long)seq_id);
    if (n < 0 || (size_t)n >= sizeof(tmp_path)) return VIREO_ERR_TOO_LARGE;

    int fd = open(tmp_path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, (mode_t)mode);
    if (fd < 0) return vireo_os_errno_to_vireo(errno);

    int err = vireo_os_write_all(fd, data, len);
    if (err == VIREO_OK) err = vireo_os_fsync(fd);
    int close_err = vireo_os_close(fd);
    if (err == VIREO_OK) err = close_err;
    if (err != VIREO_OK) {
        unlink(tmp_path);
        return err;
    }

    if (skip_rename_fault) {
        unlink(tmp_path);
        return VIREO_ERR_IO;
    }

    if (keep_backup && vireo_os_file_exists(path)) {
        char bak_path[VIREO_MAX_PATH_LEN];
        char bak_tmp[VIREO_MAX_PATH_LEN];
        int bn = snprintf(bak_path, sizeof(bak_path), "%s.bak", path);
        int btn = snprintf(bak_tmp, sizeof(bak_tmp), "%s/.%s.bak.%lu.%llu.tmp",
                           pdir, base, (unsigned long)getpid(), (unsigned long long)seq_id);
        if (bn > 0 && (size_t)bn < sizeof(bak_path) &&
            btn > 0 && (size_t)btn < sizeof(bak_tmp)) {
            if (vireo_os_copy_file(path, bak_tmp, mode) == VIREO_OK) {
                if (vireo_os_rename(bak_tmp, bak_path) != VIREO_OK) {
                    (void)unlink(bak_tmp);
                }
            }
        }
    }

    err = vireo_os_rename(tmp_path, path);
    if (err != VIREO_OK) {
        unlink(tmp_path);
        return err;
    }
    (void)vireo_os_fsync_dir(pdir);
    return VIREO_OK;
}

int vireo_os_clean_dir_files(const char *dir_path) {
    if (!dir_path) return VIREO_ERR_INVALID_ARG;
    DIR *d = opendir(dir_path);
    if (!d) {
        if (errno == ENOENT) return VIREO_OK;
        return vireo_os_errno_to_vireo(errno);
    }
    struct dirent *ent;
    int removed = 0;
    while ((ent = readdir(d)) != NULL) {
        if (strcmp(ent->d_name, ".") == 0 || strcmp(ent->d_name, "..") == 0) continue;
        char full[VIREO_MAX_PATH_LEN];
        if (vireo_os_join_path(full, sizeof(full), dir_path, ent->d_name) == VIREO_OK) {
            struct stat st;
            if (lstat(full, &st) == 0 && S_ISREG(st.st_mode)) {
                if (unlink(full) == 0) removed++;
            }
        }
    }
    closedir(d);
    if (removed > 0) (void)vireo_os_fsync_dir(dir_path);
    return VIREO_OK;
}

int vireo_os_copy_file(const char *src, const char *dst, uint32_t mode) {
    if (!src || !dst) return VIREO_ERR_INVALID_ARG;
    int in_fd = -1, out_fd = -1;
    int err = vireo_os_open_read(src, &in_fd);
    if (err != VIREO_OK) return err;

    out_fd = open(dst, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, (mode_t)mode);
    if (out_fd < 0) {
        err = vireo_os_errno_to_vireo(errno);
        close(in_fd);
        return err;
    }

    uint8_t buf[16384];
    for (;;) {
        ssize_t n = read(in_fd, buf, sizeof(buf));
        if (n < 0) {
            if (errno == EINTR) continue;
            err = vireo_os_errno_to_vireo(errno);
            break;
        }
        if (n == 0) break;
        err = vireo_os_write_all(out_fd, buf, (size_t)n);
        if (err != VIREO_OK) break;
    }

    if (err == VIREO_OK) err = vireo_os_fsync(out_fd);
    close(in_fd);
    int cerr = vireo_os_close(out_fd);
    if (err == VIREO_OK) err = cerr;
    if (err != VIREO_OK) unlink(dst);
    return err;
}

int vireo_os_disk_free(const char *path, uint64_t *out_free_bytes) {
    if (!path || !out_free_bytes) return VIREO_ERR_INVALID_ARG;
    struct statvfs st;
    if (statvfs(path, &st) != 0) {
        return vireo_os_errno_to_vireo(errno);
    }
    uint64_t bavail = (uint64_t)st.f_bavail;
    uint64_t frsize = (uint64_t)st.f_frsize;
    if (frsize > 0 && bavail > UINT64_MAX / frsize) {
        *out_free_bytes = UINT64_MAX;
    } else {
        *out_free_bytes = bavail * frsize;
    }
    return VIREO_OK;
}

int vireo_os_lock_acquire(vireo_file_lock_t *lock,
                          const char *lock_path,
                          uint32_t mode,
                          int read_only,
                          uint32_t timeout_ms,
                          int strict) {
    if (!lock || !lock_path) return VIREO_ERR_INVALID_ARG;
    memset(lock, 0, sizeof(*lock));
    lock->fd = -1;
    lock->read_only = read_only;

    int flags = read_only ? (O_RDONLY | O_CLOEXEC) : (O_RDWR | O_CREAT | O_CLOEXEC);
    int fd = open(lock_path, flags, (mode_t)mode);
    if (fd < 0) {
        /* Read-only fallback if lock file doesn't exist yet */
        if (read_only && errno == ENOENT) {
            lock->supported = 0;
            return VIREO_OK;
        }
        return vireo_os_errno_to_vireo(errno);
    }

    struct flock fl;
    memset(&fl, 0, sizeof(fl));
    fl.l_type = read_only ? F_RDLCK : F_WRLCK;
    fl.l_whence = SEEK_SET;
    fl.l_start = 0;
    fl.l_len = 0; /* entire file */

    uint64_t start = vireo_os_now_mono_ms();
    for (;;) {
        if (fcntl(fd, F_SETLK, &fl) == 0) {
            lock->fd = fd;
            lock->locked = 1;
            lock->supported = 1;
            if (!read_only) {
                char pidbuf[32];
                int n = snprintf(pidbuf, sizeof(pidbuf), "%lu\n", (unsigned long)getpid());
                if (n > 0) {
                    if (ftruncate(fd, 0) == 0) {
                        ssize_t wn = pwrite(fd, pidbuf, (size_t)n, 0);
                        (void)wn;
                    }
                }
            }
            return VIREO_OK;
        }
        int e = errno;
        if (e == ENOLCK || e == EOPNOTSUPP
#if defined(ENOTSUP) && (ENOTSUP != EOPNOTSUPP)
            || e == ENOTSUP
#endif
        ) {
            close(fd);
            lock->supported = 0;
            if (strict) return VIREO_ERR_UNSUPPORTED;
            return VIREO_OK;
        }
        if (e != EACCES && e != EAGAIN) {
            close(fd);
            return vireo_os_errno_to_vireo(e);
        }
        if (timeout_ms == 0 || (vireo_os_now_mono_ms() - start) >= timeout_ms) {
            close(fd);
            return VIREO_ERR_LOCK_TIMEOUT;
        }
        vireo_os_sleep_ms(10);
    }
}

void vireo_os_lock_release(vireo_file_lock_t *lock) {
    if (!lock) return;
    if (lock->fd >= 0) {
        if (lock->locked) {
            struct flock fl;
            memset(&fl, 0, sizeof(fl));
            fl.l_type = F_UNLCK;
            fl.l_whence = SEEK_SET;
            fl.l_start = 0;
            fl.l_len = 0;
            (void)fcntl(lock->fd, F_SETLK, &fl);
        }
        close(lock->fd);
    }
    lock->fd = -1;
    lock->locked = 0;
}
