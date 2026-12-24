#define _POSIX_C_SOURCE 200809L

#include "vireodb.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static const char *part_state_name(vireo_part_state_t st) {
    switch (st) {
        case VIREO_PART_CREATING:       return "CREATING";
        case VIREO_PART_ACTIVE:         return "ACTIVE";
        case VIREO_PART_SEALING:        return "SEALING";
        case VIREO_PART_SEALED:         return "SEALED";
        case VIREO_PART_ARCHIVING:      return "ARCHIVING";
        case VIREO_PART_ARCHIVED:       return "ARCHIVED";
        case VIREO_PART_PENDING_DELETE: return "PENDING_DELETE";
        case VIREO_PART_DELETED:        return "DELETED";
        default:                        return "UNKNOWN";
    }
}

static const char *health_name(vireo_health_status_t st) {
    switch (st) {
        case VIREO_HEALTH_OK:       return "OK";
        case VIREO_HEALTH_DEGRADED: return "DEGRADED";
        case VIREO_HEALTH_CRITICAL: return "CRITICAL";
        default:                    return "UNKNOWN";
    }
}

static void print_usage(const char *prog) {
    fprintf(stderr,
        "VireoDB CLI Ops Tool (%s)\n"
        "Usage:\n"
        "  %s version\n"
        "  %s info <db_dir>\n"
        "  %s stats <db_dir>\n"
        "  %s health <db_dir>\n"
        "  %s partitions <db_dir>\n"
        "  %s recent <db_dir> [category|all] [limit]\n"
        "  %s verify <db_dir>\n"
        "  %s rebuild-index <db_dir> [part_id]\n"
        "  %s salvage <db_dir> [limit]\n"
        "  %s backup <db_dir> <dest_dir>\n"
        "  %s backup-meta <db_dir> <dest_dir>\n"
        "  %s maint <db_dir>\n"
        "  %s sync-export <db_dir> <category|all> <since_seq> <bundle_path>\n"
        "  %s sync-verify <bundle_path>\n"
        "  %s sync-import <db_dir> <bundle_path>\n",
        vireo_version(),
        prog, prog, prog, prog, prog, prog, prog,
        prog, prog, prog, prog, prog, prog, prog, prog);
}

static int open_db(const char *path, uint32_t flags, vireo_db **db) {
    vireo_config_t cfg;
    vireo_config_init(&cfg);
    cfg.open_flags = flags;
    int err = vireo_open(path, &cfg, db);
    if (err != VIREO_OK) {
        fprintf(stderr, "error: vireo_open(%s): %s\n", path, vireo_strerror(err));
    }
    return err;
}

static void print_records(const vireo_result_t *res) {
    printf("records=%zu scanned=%llu pruned_partitions=%llu skipped_corrupt=%llu\n",
           res->count,
           (unsigned long long)res->scanned_records,
           (unsigned long long)res->pruned_partitions,
           (unsigned long long)res->skipped_corrupt);
    for (size_t i = 0; i < res->count; i++) {
        const vireo_record_t *r = &res->records[i];
        printf("seq=%llu ts=%lld cat=%s lvl=%u evt=%u dev=%s action=%s msg=%s\n",
               (unsigned long long)r->seq,
               (long long)r->ts_ms,
               r->category ? r->category : "-",
               (unsigned)r->level,
               r->event_type,
               r->device_id ? r->device_id : "-",
               r->action ? r->action : "-",
               r->message ? r->message : "-");
    }
}

int main(int argc, char **argv) {
    if (argc < 2) {
        print_usage(argv[0]);
        return 1;
    }
    const char *cmd = argv[1];

    if (strcmp(cmd, "version") == 0) {
        printf("vireodb %s (format v%u)\n", vireo_version(), VIREO_FORMAT_VERSION);
        return 0;
    }

    if (strcmp(cmd, "info") == 0 && argc >= 3) {
        vireo_upgrade_report_t rep;
        int err = vireo_check_upgrade(argv[2], &rep);
        if (err != VIREO_OK) {
            fprintf(stderr, "error: vireo_check_upgrade: %s\n", vireo_strerror(err));
            return 1;
        }
        printf("db_format=%u lib_format=%u compatible=%d needs_migration=%d "
               "encrypted=%d key_id=%u partitions=%u corrupt_manifests=%u total_bytes=%llu\n"
               "detail=%s\n",
               rep.db_format_version, rep.lib_format_version,
               rep.compatible, rep.needs_migration,
               rep.is_encrypted, rep.enc_key_id,
               rep.partition_count, rep.corrupt_manifests,
               (unsigned long long)rep.total_bytes, rep.detail);
        return 0;
    }

    if (strcmp(cmd, "stats") == 0 && argc >= 3) {
        vireo_db *db = NULL;
        if (open_db(argv[2], VIREO_OPEN_READ_ONLY, &db) != VIREO_OK) return 1;
        vireo_stats_t st;
        int err = vireo_get_stats(db, &st);
        vireo_close(db);
        if (err != VIREO_OK) { fprintf(stderr, "error: %s\n", vireo_strerror(err)); return 1; }
        printf("writes=%llu bytes=%llu failures=%llu queries=%llu corrupt=%llu\n"
               "partitions=%u (active=%u sealed=%u archived=%u pending_del=%u)\n"
               "data_bytes=%llu archive_bytes=%llu wal_bytes=%llu free_disk=%llu\n"
               "mem_used=%zu mem_peak=%zu mem_limit=%zu last_seq=%llu\n",
               (unsigned long long)st.write_count, (unsigned long long)st.write_bytes,
               (unsigned long long)st.write_failures, (unsigned long long)st.query_count,
               (unsigned long long)st.corrupt_records,
               st.partition_count, st.active_partitions, st.sealed_partitions,
               st.archived_partitions, st.pending_delete_partitions,
               (unsigned long long)st.total_data_bytes, (unsigned long long)st.total_archive_bytes,
               (unsigned long long)st.wal_bytes, (unsigned long long)st.disk_free_bytes,
               st.memory_used_bytes, st.memory_peak_bytes, st.memory_limit_bytes,
               (unsigned long long)st.last_seq);
        return 0;
    }

    if (strcmp(cmd, "health") == 0 && argc >= 3) {
        vireo_db *db = NULL;
        if (open_db(argv[2], VIREO_OPEN_READ_ONLY, &db) != VIREO_OK) return 1;
        vireo_health_t h;
        int err = vireo_get_health(db, &h);
        vireo_close(db);
        if (err != VIREO_OK) { fprintf(stderr, "error: %s\n", vireo_strerror(err)); return 1; }
        printf("status=%s read_only=%d disk_full=%d corrupt=%d clock_rollback=%d "
               "index_degraded=%d lock_supported=%d\ndetail=%s\n",
               health_name(h.status), h.read_only, h.degraded_disk_full,
               h.degraded_corrupt, h.degraded_clock_rollback,
               h.degraded_index, h.lock_supported, h.detail);
        return h.status == VIREO_HEALTH_CRITICAL ? 2 : 0;
    }

    if (strcmp(cmd, "partitions") == 0 && argc >= 3) {
        vireo_db *db = NULL;
        if (open_db(argv[2], VIREO_OPEN_READ_ONLY, &db) != VIREO_OK) return 1;
        vireo_partition_info_t parts[256];
        size_t cnt = 0;
        int err = vireo_list_partitions(db, parts, 256, &cnt);
        vireo_close(db);
        if (err != VIREO_OK) { fprintf(stderr, "error: %s\n", vireo_strerror(err)); return 1; }
        size_t shown = cnt < 256 ? cnt : 256;
        printf("total=%zu\n", cnt);
        for (size_t i = 0; i < shown; i++) {
            const vireo_partition_info_t *p = &parts[i];
            printf("id=%llu cat=%s state=%s records=%llu seq=[%llu,%llu] "
                   "phys=%llu crc=0x%08x idx=%d idx_corrupt=%d archived=%d corrupt=%llu\n",
                   (unsigned long long)p->id, p->category, part_state_name(p->state),
                   (unsigned long long)p->record_count,
                   (unsigned long long)p->min_seq, (unsigned long long)p->max_seq,
                   (unsigned long long)p->physical_bytes, p->data_crc32,
                   p->has_index, p->index_corrupt, p->is_archived,
                   (unsigned long long)p->corrupt_records);
        }
        return 0;
    }

    if ((strcmp(cmd, "recent") == 0 || strcmp(cmd, "salvage") == 0) && argc >= 3) {
        int salvage = (strcmp(cmd, "salvage") == 0);
        const char *cat = NULL;
        uint32_t limit = 20u;
        if (salvage) {
            if (argc >= 4) limit = (uint32_t)strtoul(argv[3], NULL, 10);
        } else {
            if (argc >= 4 && strcmp(argv[3], "all") != 0) cat = argv[3];
            if (argc >= 5) limit = (uint32_t)strtoul(argv[4], NULL, 10);
        }
        uint32_t flags = VIREO_OPEN_READ_ONLY | (salvage ? VIREO_OPEN_SALVAGE_MODE : 0u);
        vireo_db *db = NULL;
        if (open_db(argv[2], flags, &db) != VIREO_OK) return 1;
        vireo_result_t res;
        int err = vireo_query_recent(db, cat, limit > 0 ? limit : 20u, &res);
        if (err == VIREO_OK) {
            print_records(&res);
            vireo_free_result(&res);
        } else {
            fprintf(stderr, "error: vireo_query_recent: %s\n", vireo_strerror(err));
        }
        vireo_close(db);
        return err == VIREO_OK ? 0 : 1;
    }

    if (strcmp(cmd, "verify") == 0 && argc >= 3) {
        vireo_db *db = NULL;
        if (open_db(argv[2], VIREO_OPEN_READ_ONLY, &db) != VIREO_OK) return 1;
        uint64_t checked = 0, bad = 0;
        int err = vireo_verify_integrity(db, 0, &checked, &bad);
        vireo_close(db);
        printf("checked=%llu bad=%llu status=%s\n",
               (unsigned long long)checked, (unsigned long long)bad, vireo_strerror(err));
        return (err == VIREO_OK && bad == 0) ? 0 : 2;
    }

    if (strcmp(cmd, "rebuild-index") == 0 && argc >= 3) {
        uint64_t pid = argc >= 4 ? (uint64_t)strtoull(argv[3], NULL, 10) : 0;
        vireo_db *db = NULL;
        if (open_db(argv[2], 0, &db) != VIREO_OK) return 1;
        int err = vireo_rebuild_index(db, pid);
        vireo_close(db);
        if (err != VIREO_OK) { fprintf(stderr, "error: %s\n", vireo_strerror(err)); return 1; }
        printf("rebuild-index ok\n");
        return 0;
    }

    if (strcmp(cmd, "backup") == 0 && argc >= 4) {
        vireo_db *db = NULL;
        if (open_db(argv[2], VIREO_OPEN_READ_ONLY, &db) != VIREO_OK) return 1;
        int err = vireo_backup(db, argv[3]);
        vireo_close(db);
        if (err != VIREO_OK) { fprintf(stderr, "error: %s\n", vireo_strerror(err)); return 1; }
        printf("backup ok -> %s\n", argv[3]);
        return 0;
    }

    if (strcmp(cmd, "backup-meta") == 0 && argc >= 4) {
        vireo_db *db = NULL;
        if (open_db(argv[2], VIREO_OPEN_READ_ONLY, &db) != VIREO_OK) return 1;
        int err = vireo_backup_metadata(db, argv[3]);
        vireo_close(db);
        if (err != VIREO_OK) { fprintf(stderr, "error: %s\n", vireo_strerror(err)); return 1; }
        printf("backup-meta ok -> %s\n", argv[3]);
        return 0;
    }

    if (strcmp(cmd, "maint") == 0 && argc >= 3) {
        vireo_db *db = NULL;
        if (open_db(argv[2], 0, &db) != VIREO_OK) return 1;
        int err = vireo_run_maintenance(db);
        vireo_close(db);
        if (err != VIREO_OK) { fprintf(stderr, "error: %s\n", vireo_strerror(err)); return 1; }
        printf("maintenance ok\n");
        return 0;
    }

    if (strcmp(cmd, "sync-export") == 0 && argc >= 6) {
        const char *cat = strcmp(argv[3], "all") == 0 ? NULL : argv[3];
        uint64_t since_seq = (uint64_t)strtoull(argv[4], NULL, 10);
        vireo_db *db = NULL;
        if (open_db(argv[2], VIREO_OPEN_READ_ONLY, &db) != VIREO_OK) return 1;
        vireo_sync_stats_t st;
        int err = vireo_sync_export(db, cat, since_seq, argv[5], &st);
        vireo_close(db);
        if (err != VIREO_OK) { fprintf(stderr, "error: %s\n", vireo_strerror(err)); return 1; }
        printf("exported=%llu max_seq=%llu bytes=%llu\n",
               (unsigned long long)st.exported, (unsigned long long)st.max_seq,
               (unsigned long long)st.bundle_bytes);
        return 0;
    }

    if (strcmp(cmd, "sync-verify") == 0 && argc >= 3) {
        vireo_sync_stats_t st;
        int err = vireo_sync_verify(argv[2], &st);
        if (err != VIREO_OK) { fprintf(stderr, "error: %s\n", vireo_strerror(err)); return 1; }
        printf("valid=1 records=%llu max_seq=%llu bytes=%llu\n",
               (unsigned long long)st.exported, (unsigned long long)st.max_seq,
               (unsigned long long)st.bundle_bytes);
        return 0;
    }

    if (strcmp(cmd, "sync-import") == 0 && argc >= 4) {
        vireo_db *db = NULL;
        if (open_db(argv[2], VIREO_OPEN_CREATE, &db) != VIREO_OK) return 1;
        vireo_sync_stats_t st;
        int err = vireo_sync_import(db, argv[3], &st);
        vireo_close(db);
        printf("imported=%llu skipped_dup=%llu failed=%llu status=%s\n",
               (unsigned long long)st.imported, (unsigned long long)st.skipped_dup,
               (unsigned long long)st.failed, vireo_strerror(err));
        return err == VIREO_OK ? 0 : 1;
    }

    print_usage(argv[0]);
    return 1;
}
