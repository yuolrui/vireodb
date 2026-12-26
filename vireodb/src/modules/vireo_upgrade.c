#define _XOPEN_SOURCE 700

#include "vireo_db.h"
#include "vireo_manifest.h"
#include "vireo_os.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int vireo_check_upgrade(const char *db_path, vireo_upgrade_report_t *report) {
    if (!db_path || !report) return VIREO_ERR_INVALID_ARG;
    if (!vireo_os_path_is_safe(db_path)) return VIREO_ERR_INVALID_ARG;
    memset(report, 0, sizeof(*report));
    report->lib_format_version = VIREO_FORMAT_VERSION;

    vireo_db_meta_t meta;
    int used_bak = 0;
    int err = vireo_meta_load(db_path, &meta, &used_bak);
    if (err != VIREO_OK) {
        snprintf(report->detail, sizeof(report->detail),
                 "failed to load meta.json: %s", vireo_strerror(err));
        return err;
    }

    report->db_format_version = meta.format_version;
    report->compatible = (meta.format_version == VIREO_FORMAT_VERSION);
    report->needs_migration = (meta.format_version < VIREO_FORMAT_VERSION);
    report->is_encrypted = meta.is_encrypted;
    report->enc_key_id = meta.enc_key_id;

    uint64_t *ids = NULL;
    size_t id_count = 0;
    int idx_bak = 0;
    err = vireo_manifest_idx_load(db_path, &ids, &id_count, &idx_bak);
    if (err == VIREO_OK && ids) {
        for (size_t i = 0; i < id_count; i++) {
            vireo_part_meta_t pm;
            int pm_bak = 0;
            if (vireo_part_meta_load(db_path, ids[i], &pm, &pm_bak) != VIREO_OK) {
                report->corrupt_manifests++;
                continue;
            }
            if (pm.state != VIREO_PART_DELETED) {
                report->partition_count++;
                report->total_bytes += pm.physical_bytes;
            }
        }
        free(ids);
    } else if (err != VIREO_OK && err != VIREO_ERR_NOT_FOUND) {
        report->corrupt_manifests++;
    }

    if (report->compatible) {
        snprintf(report->detail, sizeof(report->detail),
                 "compatible format v%u (partitions=%u, corrupt_manifests=%u, encrypted=%d, key_id=%u%s)",
                 report->db_format_version,
                 report->partition_count,
                 report->corrupt_manifests,
                 report->is_encrypted,
                 report->enc_key_id,
                 (used_bak || idx_bak) ? ", backup_used=1" : "");
    } else if (report->needs_migration) {
        snprintf(report->detail, sizeof(report->detail),
                 "migration required from format v%u to v%u",
                 report->db_format_version, report->lib_format_version);
    } else {
        snprintf(report->detail, sizeof(report->detail),
                 "newer db format v%u unsupported by lib v%u",
                 report->db_format_version, report->lib_format_version);
    }
    return VIREO_OK;
}

static int copy_file_atomic(const char *src, const char *dst, uint32_t mode) {
    char tmp[VIREO_MAX_PATH_LEN];
    int n = snprintf(tmp, sizeof(tmp), "%s.tmp", dst);
    if (n < 0 || (size_t)n >= sizeof(tmp)) return VIREO_ERR_TOO_LARGE;
    int err = vireo_os_copy_file(src, tmp, mode);
    if (err != VIREO_OK) {
        (void)vireo_os_unlink(tmp);
        return err;
    }
    err = vireo_os_rename(tmp, dst);
    if (err != VIREO_OK) {
        (void)vireo_os_unlink(tmp);
        return err;
    }
    return VIREO_OK;
}

static int path_is_same_or_nested(const char *parent, const char *child) {
    char *rp = realpath(parent, NULL);
    const char *p = rp ? rp : parent;
    size_t plen = strlen(p);
    while (plen > 1 && p[plen - 1] == '/') plen--;

    char *rc = realpath(child, NULL);
    const char *c = rc ? rc : child;
    int nested = (strncmp(c, p, plen) == 0 && (c[plen] == '\0' || c[plen] == '/'));
    free(rp);
    free(rc);
    return nested;
}

int vireo_backup_metadata(vireo_db *db, const char *dest_dir) {
    if (!db || !dest_dir || !vireo_os_path_is_safe(dest_dir)) {
        return VIREO_ERR_INVALID_ARG;
    }
    if (path_is_same_or_nested(db->root_dir, dest_dir)) {
        return VIREO_ERR_INVALID_ARG;
    }

    if (!db->read_only) {
        int ferr = vireo_flush(db, 1);
        if (ferr != VIREO_OK) return ferr;
    }

    char manifest_dir[VIREO_MAX_PATH_LEN];
    char parts_dir[VIREO_MAX_PATH_LEN];
    char src[VIREO_MAX_PATH_LEN];
    char dst[VIREO_MAX_PATH_LEN];

    int err = vireo_os_mkdir_p(dest_dir, db->cfg.dir_mode);
    if (err != VIREO_OK) return err;
    err = vireo_os_join_path(manifest_dir, sizeof(manifest_dir), dest_dir, "manifest");
    if (err != VIREO_OK) return err;
    err = vireo_os_mkdir_p(manifest_dir, db->cfg.dir_mode);
    if (err != VIREO_OK) return err;
    err = vireo_os_join_path(parts_dir, sizeof(parts_dir), manifest_dir, "partitions");
    if (err != VIREO_OK) return err;
    err = vireo_os_mkdir_p(parts_dir, db->cfg.dir_mode);
    if (err != VIREO_OK) return err;

    pthread_rwlock_rdlock(&db->meta_rwlock);

    err = vireo_os_join_path(src, sizeof(src), db->root_dir, "meta.json");
    if (err == VIREO_OK) err = vireo_os_join_path(dst, sizeof(dst), dest_dir, "meta.json");
    if (err == VIREO_OK && vireo_os_file_exists(src)) {
        err = copy_file_atomic(src, dst, db->cfg.file_mode);
    }

    if (err == VIREO_OK) {
        err = vireo_os_join_path(src, sizeof(src), db->root_dir, "manifest/partitions.idx");
        if (err == VIREO_OK) err = vireo_os_join_path(dst, sizeof(dst), dest_dir, "manifest/partitions.idx");
        if (err == VIREO_OK && vireo_os_file_exists(src)) {
            err = copy_file_atomic(src, dst, db->cfg.file_mode);
        }
    }

    for (size_t i = 0; err == VIREO_OK && i < db->part_count; i++) {
        vireo_part_slot_t *s = db->parts[i];
        if (!s || s->deleted_in_mem || s->meta.state == VIREO_PART_DELETED) continue;
        char rel[96];
        snprintf(rel, sizeof(rel), "manifest/partitions/p%06llu.json",
                 (unsigned long long)s->meta.id);
        err = vireo_os_join_path(src, sizeof(src), db->root_dir, rel);
        if (err == VIREO_OK) err = vireo_os_join_path(dst, sizeof(dst), dest_dir, rel);
        if (err == VIREO_OK && vireo_os_file_exists(src)) {
            err = copy_file_atomic(src, dst, db->cfg.file_mode);
        }
    }

    pthread_rwlock_unlock(&db->meta_rwlock);

    if (err == VIREO_OK) {
        (void)vireo_os_fsync_dir(parts_dir);
        (void)vireo_os_fsync_dir(manifest_dir);
        (void)vireo_os_fsync_dir(dest_dir);
        vireo_log_emit(&db->logger, VIREO_LOG_INFO, "metadata backup completed to %s", dest_dir);
    }
    return err;
}

static int snapshot_offline_metadata(const char *db_path, const char *backup_dir, uint32_t dir_mode, uint32_t file_mode) {
    char manifest_dir[VIREO_MAX_PATH_LEN];
    char parts_dir[VIREO_MAX_PATH_LEN];
    char src[VIREO_MAX_PATH_LEN];
    char dst[VIREO_MAX_PATH_LEN];

    int err = vireo_os_mkdir_p(backup_dir, dir_mode);
    if (err != VIREO_OK) return err;
    err = vireo_os_join_path(manifest_dir, sizeof(manifest_dir), backup_dir, "manifest");
    if (err != VIREO_OK) return err;
    err = vireo_os_mkdir_p(manifest_dir, dir_mode);
    if (err != VIREO_OK) return err;
    err = vireo_os_join_path(parts_dir, sizeof(parts_dir), manifest_dir, "partitions");
    if (err != VIREO_OK) return err;
    err = vireo_os_mkdir_p(parts_dir, dir_mode);
    if (err != VIREO_OK) return err;

    err = vireo_os_join_path(src, sizeof(src), db_path, "meta.json");
    if (err == VIREO_OK) err = vireo_os_join_path(dst, sizeof(dst), backup_dir, "meta.json");
    if (err == VIREO_OK && vireo_os_file_exists(src)) {
        err = copy_file_atomic(src, dst, file_mode);
    }

    if (err == VIREO_OK) {
        err = vireo_os_join_path(src, sizeof(src), db_path, "manifest/partitions.idx");
        if (err == VIREO_OK) err = vireo_os_join_path(dst, sizeof(dst), backup_dir, "manifest/partitions.idx");
        if (err == VIREO_OK && vireo_os_file_exists(src)) {
            err = copy_file_atomic(src, dst, file_mode);
        }
    }

    if (err == VIREO_OK) {
        uint64_t *ids = NULL;
        size_t id_count = 0;
        int idx_bak = 0;
        int lerr = vireo_manifest_idx_load(db_path, &ids, &id_count, &idx_bak);
        if (lerr == VIREO_OK && ids) {
            for (size_t i = 0; err == VIREO_OK && i < id_count; i++) {
                char rel[96];
                snprintf(rel, sizeof(rel), "manifest/partitions/p%06llu.json",
                         (unsigned long long)ids[i]);
                err = vireo_os_join_path(src, sizeof(src), db_path, rel);
                if (err == VIREO_OK) err = vireo_os_join_path(dst, sizeof(dst), backup_dir, rel);
                if (err == VIREO_OK && vireo_os_file_exists(src)) {
                    err = copy_file_atomic(src, dst, file_mode);
                }
            }
            free(ids);
        }
    }

    if (err == VIREO_OK) {
        (void)vireo_os_fsync_dir(parts_dir);
        (void)vireo_os_fsync_dir(manifest_dir);
        (void)vireo_os_fsync_dir(backup_dir);
    }
    return err;
}

int vireo_migrate_db(const char *db_path,
                     const char *backup_dir,
                     vireo_upgrade_report_t *report) {
    if (!db_path || !backup_dir) return VIREO_ERR_INVALID_ARG;
    if (!vireo_os_path_is_safe(db_path) || !vireo_os_path_is_safe(backup_dir)) {
        return VIREO_ERR_INVALID_ARG;
    }
    if (path_is_same_or_nested(db_path, backup_dir)) {
        return VIREO_ERR_INVALID_ARG;
    }
    if (report) memset(report, 0, sizeof(*report));

    /* Acquire exclusive lock if lock file directory already exists. */
    vireo_file_lock_t lock;
    memset(&lock, 0, sizeof(lock));
    lock.fd = -1;
    char lock_path[VIREO_MAX_PATH_LEN];
    if (vireo_os_join_path(lock_path, sizeof(lock_path), db_path, "locks/vireo.lock") == VIREO_OK &&
        vireo_os_file_exists(lock_path)) {
        int lerr = vireo_os_lock_acquire(&lock, lock_path, 0600u, 0, 500u, 0);
        if (lerr != VIREO_OK) return lerr;
    }

    vireo_db_meta_t meta;
    memset(&meta, 0, sizeof(meta));
    int used_bak = 0;
    int err = vireo_meta_load(db_path, &meta, &used_bak);
    if (err != VIREO_OK) {
        if (report) {
            report->db_format_version = meta.format_version;
            report->lib_format_version = VIREO_FORMAT_VERSION;
            snprintf(report->detail, sizeof(report->detail),
                     "failed to load meta.json: %s", vireo_strerror(err));
        }
        vireo_os_lock_release(&lock);
        return err;
    }

    if (meta.format_version == 0 || meta.format_version > VIREO_FORMAT_VERSION) {
        if (report) {
            report->db_format_version = meta.format_version;
            report->lib_format_version = VIREO_FORMAT_VERSION;
            report->is_encrypted = meta.is_encrypted;
            report->enc_key_id = meta.enc_key_id;
            snprintf(report->detail, sizeof(report->detail),
                     "refusing unsupported format v%u (library supports up to v%u)",
                     meta.format_version, (unsigned)VIREO_FORMAT_VERSION);
        }
        vireo_os_lock_release(&lock);
        return VIREO_ERR_VERSION_MISMATCH;
    }

    /* Always snapshot metadata before any write/normalization step. */
    err = snapshot_offline_metadata(db_path, backup_dir, 0700u, 0600u);
    if (err != VIREO_OK) {
        vireo_os_lock_release(&lock);
        return err;
    }

    char tmp_dir[VIREO_MAX_PATH_LEN];
    err = vireo_os_join_path(tmp_dir, sizeof(tmp_dir), db_path, "tmp");
    if (err == VIREO_OK) err = vireo_os_mkdir_p(tmp_dir, 0700u);
    if (err != VIREO_OK) {
        vireo_os_lock_release(&lock);
        return err;
    }

    int meta_dirty = (meta.format_version < VIREO_FORMAT_VERSION) || used_bak;
    if (meta_dirty) {
        meta.format_version = VIREO_FORMAT_VERSION;
        err = vireo_meta_save(db_path, &meta, 0600u, 0);
        if (err != VIREO_OK) {
            /* Best-effort rollback of meta.json from pre-migration backup. */
            char bsrc[VIREO_MAX_PATH_LEN], mdst[VIREO_MAX_PATH_LEN];
            if (vireo_os_join_path(bsrc, sizeof(bsrc), backup_dir, "meta.json") == VIREO_OK &&
                vireo_os_join_path(mdst, sizeof(mdst), db_path, "meta.json") == VIREO_OK &&
                vireo_os_file_exists(bsrc)) {
                (void)copy_file_atomic(bsrc, mdst, 0600u);
            }
            vireo_os_lock_release(&lock);
            return err;
        }
    }

    /* If manifest index was recovered from .bak, rewrite primary atomically. */
    uint64_t *ids = NULL;
    size_t id_count = 0;
    int idx_bak = 0;
    if (vireo_manifest_idx_load(db_path, &ids, &id_count, &idx_bak) == VIREO_OK) {
        if (idx_bak) {
            err = vireo_manifest_idx_save(db_path, ids, id_count, 0600u, 0);
        }
        free(ids);
        if (err != VIREO_OK) {
            vireo_os_lock_release(&lock);
            return err;
        }
    }

    vireo_os_lock_release(&lock);

    if (report) {
        err = vireo_check_upgrade(db_path, report);
    }
    return err;
}
