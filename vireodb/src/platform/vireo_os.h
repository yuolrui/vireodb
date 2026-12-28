#ifndef VIREO_OS_H
#define VIREO_OS_H

#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#include "vireodb.h"
#include <pthread.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stddef.h>

/* Logging helper */
typedef struct vireo_logger {
    vireo_log_level_t level;
    vireo_log_fn cb;
    void *user_data;
    uint64_t rate_window_ms;
    _Atomic uint64_t suppressed;
    _Atomic int64_t last_emit_ms;

    /* Optional rotating log file */
    pthread_mutex_t file_mu;
    int file_mu_init;
    int log_fd;
    char log_path[VIREO_MAX_PATH_LEN];
    uint64_t log_max_bytes;
    uint32_t log_max_files;
    uint32_t log_file_mode;
    uint64_t log_bytes;
} vireo_logger_t;

int vireo_log_open_file(vireo_logger_t *logger,
                        const char *path,
                        uint64_t max_bytes,
                        uint32_t max_files,
                        uint32_t file_mode);
void vireo_log_close_file(vireo_logger_t *logger);
void vireo_log_emit(vireo_logger_t *logger, vireo_log_level_t level, const char *fmt, ...);

/* Time helpers */
int64_t vireo_os_now_utc_ms(void);
uint64_t vireo_os_now_mono_ms(void);
uint64_t vireo_os_now_mono_us(void);
void vireo_os_sleep_ms(uint32_t ms);

/* Path & name safety */
int vireo_os_validate_name(const char *name, size_t max_len);
int vireo_os_path_is_safe(const char *path);
int vireo_os_path_is_nested(const char *parent, const char *child);
int vireo_os_join_path(char *out, size_t out_sz, const char *dir, const char *name);

/* Directory & file operations */
int vireo_os_mkdir_p(const char *path, uint32_t mode);
int vireo_os_file_exists(const char *path);
int vireo_os_file_size(const char *path, uint64_t *out_size);
int vireo_os_open_read(const char *path, int *out_fd);
int vireo_os_open_append(const char *path, uint32_t mode, int *out_fd);
int vireo_os_open_rw(const char *path, uint32_t mode, int create, int *out_fd);
int vireo_os_close(int fd);
int vireo_os_pread_exact(int fd, void *buf, size_t len, uint64_t offset, size_t *out_read);
int vireo_os_write_all(int fd, const void *buf, size_t len);
int vireo_os_pwrite_all(int fd, const void *buf, size_t len, uint64_t offset);
int vireo_os_fsync(int fd);
int vireo_os_fsync_dir(const char *dir_path);
int vireo_os_truncate(int fd, uint64_t size);
int vireo_os_unlink(const char *path);
int vireo_os_rename(const char *src, const char *dst);
int vireo_os_read_file_all(const char *path, uint8_t **out_buf, size_t *out_len, size_t max_bytes);
int vireo_os_atomic_write(const char *path,
                          const char *tmp_dir,
                          const void *data,
                          size_t len,
                          uint32_t mode,
                          int keep_backup,
                          int skip_rename_fault);
int vireo_os_clean_dir_files(const char *dir_path);
int vireo_os_copy_file(const char *src, const char *dst, uint32_t mode);
int vireo_os_disk_free(const char *path, uint64_t *out_free_bytes);
int vireo_os_errno_to_vireo(int errnum);

/* Cross-process file lock */
typedef struct vireo_file_lock {
    int fd;
    int locked;
    int supported;
    int read_only;
} vireo_file_lock_t;

int vireo_os_lock_acquire(vireo_file_lock_t *lock,
                          const char *lock_path,
                          uint32_t mode,
                          int read_only,
                          uint32_t timeout_ms,
                          int strict);
void vireo_os_lock_release(vireo_file_lock_t *lock);

#endif /* VIREO_OS_H */
