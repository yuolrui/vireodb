#define _POSIX_C_SOURCE 200809L

#include "vireodb.h"

#include <ctype.h>
#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static volatile sig_atomic_t g_serve_stop = 0;
static volatile sig_atomic_t g_serve_flush = 0;
static volatile sig_atomic_t g_serve_maint = 0;

static void on_serve_signal(int sig) {
    if (sig == SIGHUP) {
        g_serve_flush = 1;
    } else if (sig == SIGUSR1) {
        g_serve_maint = 1;
    } else {
        g_serve_stop = 1;
    }
}

typedef struct cli_opts {
    int has_key;
    vireo_key_t key;
    int has_new_key;
    vireo_key_t new_key;
    int has_sign_key;
    vireo_key_t sign_key;
    int redact;
    int json;
    uint32_t socket_mode;
    int has_allow_uid;
    uint32_t allow_uid;
    uint32_t allow_uids[VIREO_IPC_MAX_ALLOWED_UIDS];
    uint32_t allow_uid_count;
    uint32_t max_msg_bytes;
    uint32_t max_clients;
    uint64_t max_mem_bytes;
    uint32_t max_open_fds;
    int has_sync_mode;
    vireo_sync_mode_t sync_mode;
    const char *log_file;
    uint64_t retention_sec;
    uint64_t archive_after_sec;
    uint64_t archive_retention_sec;
    uint32_t bg_maint_interval_ms;
    uint64_t partition_max_records;
    int hash_chain;
} cli_opts_t;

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

static int hex_val(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

/* Load a 32-byte key (raw 32 bytes or 64 hex chars with optional trailing whitespace). */
static int load_key_file(const char *path, uint32_t key_id, vireo_key_t *out_key) {
    if (!path || !out_key) return VIREO_ERR_INVALID_ARG;
    FILE *fp = fopen(path, "rb");
    if (!fp) {
        fprintf(stderr, "error: cannot open key file %s\n", path);
        return VIREO_ERR_NOT_FOUND;
    }
    uint8_t buf[128];
    size_t n = fread(buf, 1, sizeof(buf), fp);
    int read_err = ferror(fp);
    int extra = read_err ? EOF : fgetc(fp);
    if (!read_err && ferror(fp)) read_err = 1;
    fclose(fp);
    if (read_err) {
        vireo_guard_zeroize(buf, sizeof(buf));
        fprintf(stderr, "error: failed to read key file %s\n", path);
        return VIREO_ERR_IO;
    }
    if (extra != EOF) {
        vireo_guard_zeroize(buf, sizeof(buf));
        fprintf(stderr, "error: key file %s is unexpectedly large\n", path);
        return VIREO_ERR_INVALID_ARG;
    }

    memset(out_key, 0, sizeof(*out_key));
    out_key->key_id = key_id;

    if (n == 32u) {
        memcpy(out_key->bytes, buf, 32u);
        vireo_guard_zeroize(buf, sizeof(buf));
        return VIREO_OK;
    }

    /* Trim trailing whitespace for hex-encoded key files. */
    while (n > 0 && isspace((unsigned char)buf[n - 1])) n--;
    if (n == 64u) {
        for (size_t i = 0; i < 32u; i++) {
            int hi = hex_val((char)buf[i * 2u]);
            int lo = hex_val((char)buf[i * 2u + 1u]);
            if (hi < 0 || lo < 0) {
                vireo_guard_zeroize(buf, sizeof(buf));
                vireo_guard_zeroize(out_key, sizeof(*out_key));
                fprintf(stderr, "error: invalid hex character in key file %s\n", path);
                return VIREO_ERR_INVALID_ARG;
            }
            out_key->bytes[i] = (uint8_t)((hi << 4) | lo);
        }
        vireo_guard_zeroize(buf, sizeof(buf));
        return VIREO_OK;
    }

    vireo_guard_zeroize(buf, sizeof(buf));
    fprintf(stderr, "error: key file %s must contain 32 raw bytes or 64 hex chars\n", path);
    return VIREO_ERR_INVALID_ARG;
}

static void print_usage(const char *prog) {
    fprintf(stderr,
        "VireoDB CLI Ops Tool (%s)\n"
        "Usage:\n"
        "  %s [options] <command> [args...]\n\n"
        "Options:\n"
        "  --key-file <path>      32-byte raw or 64-char hex encryption key file\n"
        "  --key-id <id>          Encryption key ID (uint32)\n"
        "  --new-key-file <path>  New encryption key file (for rotate-key)\n"
        "  --new-key-id <id>      New encryption key ID (for rotate-key)\n"
        "  --sign-key-file <path> 32-byte raw or 64-char hex HMAC key file (for sync-*)\n"
        "  --sign-key-id <id>     HMAC signing key ID (uint32, for sync-*)\n"
        "  --redact               Mask sensitive fields (IP/user/session/request) on export/sql\n"
        "  --json                 Output JSON for info/stats/health/partitions/ipc-stats/ipc-health\n"
        "  --socket-mode <octal>  AF_UNIX socket mode for serve (default 0600)\n"
        "  --allow-uid <uid>      Allowed peer UID for serve (repeatable up to 8; default: euid)\n"
        "  --max-msg-bytes <n>    Max IPC frame payload bytes for serve (default 65536)\n"
        "  --max-clients <n>      Max concurrent IPC clients for serve (1..64, default 8)\n"
        "  --max-mem-bytes <n>    Hard memory budget in bytes for serve (min 65536)\n"
        "  --max-open-fds <n>     Max open partition FDs for serve (min 4)\n"
        "  --sync-mode <mode>     Durability mode for serve: full|batch|buffer\n"
        "  --log-file <path>      Optional rotating self-log file path for serve\n"
        "  --retention-sec <sec>  Sealed partition retention seconds for serve (0 = never)\n"
        "  --archive-after-sec <s> Archive sealed partitions after seconds (0 = disabled)\n"
        "  --archive-retention-sec <s> Archived partition retention seconds (0 = never)\n"
        "  --bg-maint-ms <ms>     Background maintenance interval ms for serve (0 = manual)\n"
        "  --partition-max-records <n> Roll partition after N records for serve\n"
        "  --hash-chain           Enable SHA-256 tamper-evident hash chain for serve\n\n"
        "Commands:\n"
        "  version\n"
        "  info <db_dir>\n"
        "  stats <db_dir>\n"
        "  health <db_dir>\n"
        "  partitions <db_dir>\n"
        "  recent <db_dir> [category|all] [limit]\n"
        "  export <db_dir> [category|all] [limit]\n"
        "  sql <db_dir> <statement>\n"
        "  state-put <db_dir> <key> <value>\n"
        "  state-cas <db_dir> <key> <value> <expected_seq>\n"
        "  state-get <db_dir> <key>\n"
        "  state-del <db_dir> <key>\n"
        "  state-list <db_dir> [prefix] [limit]\n"
        "  state-compact <db_dir>\n"
        "  serve <db_dir> <socket_path>\n"
        "  ping <socket_path>\n"
        "  ipc-stats <socket_path>\n"
        "  ipc-health <socket_path>\n"
        "  ipc-recent <socket_path> [category|all] [limit]\n"
        "  ipc-sql <socket_path> <statement>\n"
        "  ipc-state-put <socket_path> <key> <value>\n"
        "  ipc-state-cas <socket_path> <key> <value> <expected_seq>\n"
        "  ipc-state-get <socket_path> <key>\n"
        "  ipc-state-del <socket_path> <key>\n"
        "  ipc-state-list <socket_path> [prefix] [limit]\n"
        "  ipc-state-compact <socket_path>\n"
        "  ipc-flush <socket_path>\n"
        "  ipc-maint <socket_path>\n"
        "  ipc-backup <socket_path> <dest_dir>\n"
        "  verify <db_dir>\n"
        "  verify-backup <backup_dir>\n"
        "  rebuild-index <db_dir> [part_id]\n"
        "  salvage <db_dir> [limit]\n"
        "  backup <db_dir> <dest_dir>\n"
        "  backup-meta <db_dir> <dest_dir>\n"
        "  migrate <db_dir> <meta_backup_dir>\n"
        "  maint <db_dir>\n"
        "  rotate-key <db_dir>\n"
        "  sync-export <db_dir> <category|all> <since_seq> <bundle_path>\n"
        "  sync-verify <bundle_path>\n"
        "  sync-import <db_dir> <bundle_path>\n",
        vireo_version(), prog);
}

static int open_db(const char *path, uint32_t flags, const cli_opts_t *opts, vireo_db **db) {
    vireo_config_t cfg;
    vireo_config_init(&cfg);
    cfg.open_flags = flags;
    if (opts && opts->has_key) {
        cfg.open_flags |= VIREO_OPEN_ENCRYPTED;
        cfg.has_encryption_key = 1;
        cfg.encryption_key = opts->key;
    }
    int err = vireo_open(path, &cfg, db);
    vireo_guard_zeroize(&cfg.encryption_key, sizeof(cfg.encryption_key));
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

static void fprint_json_bytes(FILE *fp, const uint8_t *s, size_t len) {
    fputc('"', fp);
    for (size_t i = 0; i < len; i++) {
        unsigned char c = s[i];
        switch (c) {
            case '"':  fputs("\\\"", fp); break;
            case '\\': fputs("\\\\", fp); break;
            case '\b': fputs("\\b", fp);  break;
            case '\f': fputs("\\f", fp);  break;
            case '\n': fputs("\\n", fp);  break;
            case '\r': fputs("\\r", fp);  break;
            case '\t': fputs("\\t", fp);  break;
            default:
                if (c < 0x20u) fprintf(fp, "\\u%04x", (unsigned)c);
                else fputc((int)c, fp);
                break;
        }
    }
    fputc('"', fp);
}

static void fprint_json_str(FILE *fp, const char *s) {
    if (!s) {
        fputs("null", fp);
        return;
    }
    fprint_json_bytes(fp, (const uint8_t *)s, strlen(s));
}

static void mask_ip(const char *ip, char *out, size_t out_sz) {
    if (!ip || ip[0] == '\0') { out[0] = '\0'; return; }
    const char *dot = strrchr(ip, '.');
    if (dot) {
        size_t keep = (size_t)(dot - ip);
        if (keep + 4u < out_sz) {
            memcpy(out, ip, keep);
            memcpy(out + keep, ".*", 3u);
            return;
        }
    }
    const char *colon = strrchr(ip, ':');
    if (colon) {
        size_t keep = (size_t)(colon - ip);
        if (keep + 4u < out_sz) {
            memcpy(out, ip, keep);
            memcpy(out + keep, ":*", 3u);
            return;
        }
    }
    snprintf(out, out_sz, "***");
}

static void print_record_jsonl(const vireo_record_t *r, int redact) {
    char sip[64], dip[64];
    const char *src_ip = r->src_ip;
    const char *dst_ip = r->dst_ip;
    const char *user = r->user;
    const char *sess = r->session_id;
    const char *req = r->request_id;
    if (redact) {
        if (src_ip) { mask_ip(src_ip, sip, sizeof(sip)); src_ip = sip; }
        if (dst_ip) { mask_ip(dst_ip, dip, sizeof(dip)); dst_ip = dip; }
        if (user) user = "***";
        if (sess) sess = "***";
        if (req) req = "***";
    }
    printf("{\"seq\":%llu,\"ts_ms\":%lld,\"category\":",
           (unsigned long long)r->seq, (long long)r->ts_ms);
    fprint_json_str(stdout, r->category ? r->category : "audit");
    printf(",\"level\":%u,\"event_type\":%u,\"device_id\":",
           (unsigned)r->level, r->event_type);
    fprint_json_str(stdout, r->device_id);
    fputs(",\"src_ip\":", stdout);     fprint_json_str(stdout, src_ip);
    fputs(",\"dst_ip\":", stdout);     fprint_json_str(stdout, dst_ip);
    fputs(",\"action\":", stdout);     fprint_json_str(stdout, r->action);
    fputs(",\"policy\":", stdout);     fprint_json_str(stdout, r->policy);
    fputs(",\"result\":", stdout);     fprint_json_str(stdout, r->result);
    fputs(",\"user\":", stdout);       fprint_json_str(stdout, user);
    fputs(",\"session_id\":", stdout); fprint_json_str(stdout, sess);
    fputs(",\"request_id\":", stdout); fprint_json_str(stdout, req);
    fputs(",\"message\":", stdout);    fprint_json_str(stdout, r->message);
    if (r->extra_count > 0 && r->extras) {
        fputs(",\"kv\":{", stdout);
        for (uint16_t i = 0; i < r->extra_count; i++) {
            const vireo_kv_t *kv = &r->extras[i];
            if (i > 0) fputc(',', stdout);
            if (kv->key && kv->key_len > 0) {
                fprint_json_bytes(stdout, (const uint8_t *)kv->key, kv->key_len);
            } else {
                fputs("\"\"", stdout);
            }
            fputc(':', stdout);
            switch (kv->type) {
                case VIREO_VAL_INT64:
                    printf("%lld", (long long)kv->i64);
                    break;
                case VIREO_VAL_UINT64:
                    printf("%llu", (unsigned long long)kv->u64);
                    break;
                case VIREO_VAL_DOUBLE:
                    if (kv->f64 == kv->f64 && kv->f64 <= 1e308 && kv->f64 >= -1e308) {
                        printf("%.17g", kv->f64);
                    } else {
                        fputs("null", stdout);
                    }
                    break;
                case VIREO_VAL_STRING:
                    if (kv->data && kv->data_len > 0) {
                        fprint_json_bytes(stdout, kv->data, kv->data_len);
                    } else {
                        fputs("\"\"", stdout);
                    }
                    break;
                case VIREO_VAL_BYTES:
                    fputc('"', stdout);
                    for (uint32_t j = 0; kv->data && j < kv->data_len; j++) {
                        printf("%02x", (unsigned)kv->data[j]);
                    }
                    fputc('"', stdout);
                    break;
                default:
                    fputs("null", stdout);
                    break;
            }
        }
        fputc('}', stdout);
    }
    puts("}");
}

static void print_stats(const vireo_stats_t *st, int as_json) {
    if (as_json) {
        printf("{\"write_count\":%llu,\"write_bytes\":%llu,\"write_failures\":%llu,"
               "\"batch_commits\":%llu,\"fsync_count\":%llu,\"query_count\":%llu,"
               "\"query_total_us\":%llu,\"scanned_records\":%llu,\"cache_hits\":%llu,"
               "\"cache_misses\":%llu,\"cache_bytes_used\":%llu,"
               "\"partition_count\":%u,\"active_partitions\":%u,\"sealed_partitions\":%u,"
               "\"archived_partitions\":%u,\"pending_delete_partitions\":%u,"
               "\"total_data_bytes\":%llu,\"total_archive_bytes\":%llu,\"disk_free_bytes\":%llu,"
               "\"wal_bytes\":%llu,\"wal_recovery_count\":%llu,\"corrupt_records\":%llu,"
               "\"clock_rollback_warnings\":%llu,\"memory_used_bytes\":%zu,"
               "\"memory_peak_bytes\":%zu,\"memory_limit_bytes\":%zu,"
               "\"open_fds\":%u,\"open_fd_limit\":%u,\"maint_runs\":%llu,"
               "\"maint_deleted_partitions\":%llu,\"maint_archived_partitions\":%llu,"
               "\"last_seq\":%llu,\"read_only_degraded\":%s}\n",
               (unsigned long long)st->write_count, (unsigned long long)st->write_bytes,
               (unsigned long long)st->write_failures, (unsigned long long)st->batch_commits,
               (unsigned long long)st->fsync_count, (unsigned long long)st->query_count,
               (unsigned long long)st->query_total_us, (unsigned long long)st->scanned_records,
               (unsigned long long)st->cache_hits, (unsigned long long)st->cache_misses,
               (unsigned long long)st->cache_bytes_used,
               st->partition_count, st->active_partitions, st->sealed_partitions,
               st->archived_partitions, st->pending_delete_partitions,
               (unsigned long long)st->total_data_bytes, (unsigned long long)st->total_archive_bytes,
               (unsigned long long)st->disk_free_bytes, (unsigned long long)st->wal_bytes,
               (unsigned long long)st->wal_recovery_count, (unsigned long long)st->corrupt_records,
               (unsigned long long)st->clock_rollback_warnings, st->memory_used_bytes,
               st->memory_peak_bytes, st->memory_limit_bytes,
               st->open_fds, st->open_fd_limit, (unsigned long long)st->maint_runs,
               (unsigned long long)st->maint_deleted_partitions,
               (unsigned long long)st->maint_archived_partitions,
               (unsigned long long)st->last_seq,
               st->read_only_degraded ? "true" : "false");
        return;
    }
    printf("writes=%llu bytes=%llu failures=%llu queries=%llu corrupt=%llu\n"
           "partitions=%u (active=%u sealed=%u archived=%u pending_del=%u)\n"
           "data_bytes=%llu archive_bytes=%llu wal_bytes=%llu free_disk=%llu\n"
           "mem_used=%zu mem_peak=%zu mem_limit=%zu last_seq=%llu\n",
           (unsigned long long)st->write_count, (unsigned long long)st->write_bytes,
           (unsigned long long)st->write_failures, (unsigned long long)st->query_count,
           (unsigned long long)st->corrupt_records,
           st->partition_count, st->active_partitions, st->sealed_partitions,
           st->archived_partitions, st->pending_delete_partitions,
           (unsigned long long)st->total_data_bytes, (unsigned long long)st->total_archive_bytes,
           (unsigned long long)st->wal_bytes, (unsigned long long)st->disk_free_bytes,
           st->memory_used_bytes, st->memory_peak_bytes, st->memory_limit_bytes,
           (unsigned long long)st->last_seq);
}

static void print_health(const vireo_health_t *h, int as_json) {
    if (as_json) {
        printf("{\"status\":\"%s\",\"status_code\":%d,\"read_only\":%s,"
               "\"degraded_disk_full\":%s,\"degraded_corrupt\":%s,"
               "\"degraded_clock_rollback\":%s,\"degraded_index\":%s,"
               "\"lock_supported\":%s,\"detail\":",
               health_name(h->status), (int)h->status,
               h->read_only ? "true" : "false",
               h->degraded_disk_full ? "true" : "false",
               h->degraded_corrupt ? "true" : "false",
               h->degraded_clock_rollback ? "true" : "false",
               h->degraded_index ? "true" : "false",
               h->lock_supported ? "true" : "false");
        fprint_json_str(stdout, h->detail);
        puts("}");
        return;
    }
    printf("status=%s read_only=%d disk_full=%d corrupt=%d clock_rollback=%d "
           "index_degraded=%d lock_supported=%d\ndetail=%s\n",
           health_name(h->status), h->read_only, h->degraded_disk_full,
           h->degraded_corrupt, h->degraded_clock_rollback,
           h->degraded_index, h->lock_supported, h->detail);
}

static void print_sql_result(const vireo_sql_result_t *sres, int redact) {
    if (sres->kind == VIREO_SQL_RES_ROWS) {
        for (size_t i = 0; i < sres->rows.count; i++) {
            print_record_jsonl(&sres->rows.records[i], redact);
        }
    } else if (sres->kind == VIREO_SQL_RES_AGG) {
        printf("{\"total_count\":%llu,\"scanned_records\":%llu,\"buckets\":[",
               (unsigned long long)sres->agg.total_count,
               (unsigned long long)sres->agg.scanned_records);
        for (size_t i = 0; i < sres->agg.count; i++) {
            const vireo_agg_bucket_t *b = &sres->agg.buckets[i];
            if (i > 0) fputc(',', stdout);
            printf("{\"bucket_ts_ms\":%lld,\"event_type\":%u,\"level\":%u,\"key\":",
                   (long long)b->bucket_ts_ms, b->event_type, (unsigned)b->level);
            fprint_json_str(stdout, b->key);
            printf(",\"count\":%llu,\"bytes\":%llu}",
                   (unsigned long long)b->count, (unsigned long long)b->bytes);
        }
        puts("]}");
    } else if (sres->kind == VIREO_SQL_RES_INSERT) {
        printf("{\"inserted_seq\":%llu}\n", (unsigned long long)sres->inserted_seq);
    }
}

static int parse_u64_strict(const char *s, uint64_t *out) {
    if (!s || s[0] == '\0' || !isdigit((unsigned char)s[0])) {
        return VIREO_ERR_INVALID_ARG;
    }
    errno = 0;
    char *end = NULL;
    unsigned long long v = strtoull(s, &end, 10);
    if (errno == ERANGE || !end || *end != '\0') {
        return VIREO_ERR_INVALID_ARG;
    }
    *out = (uint64_t)v;
    return VIREO_OK;
}

static int parse_u32_strict(const char *s, uint32_t *out) {
    uint64_t v = 0;
    if (parse_u64_strict(s, &v) != VIREO_OK || v > 0xFFFFFFFFull) {
        return VIREO_ERR_INVALID_ARG;
    }
    *out = (uint32_t)v;
    return VIREO_OK;
}

static int parse_args(int argc, char **argv, cli_opts_t *opts, char **pos, int *pos_cnt, int max_pos) {
    memset(opts, 0, sizeof(*opts));
    *pos_cnt = 0;
    const char *key_file = NULL;
    const char *new_key_file = NULL;
    const char *sign_key_file = NULL;
    uint32_t key_id = 0;
    uint32_t new_key_id = 0;
    uint32_t sign_key_id = 0;
    int got_key_id = 0;
    int got_new_key_id = 0;
    int got_sign_key_id = 0;

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--key-file") == 0 && i + 1 < argc) {
            key_file = argv[++i];
        } else if (strcmp(argv[i], "--key-id") == 0 && i + 1 < argc) {
            if (parse_u32_strict(argv[++i], &key_id) != VIREO_OK) {
                fprintf(stderr, "error: invalid --key-id value\n");
                return VIREO_ERR_INVALID_ARG;
            }
            got_key_id = 1;
        } else if (strcmp(argv[i], "--new-key-file") == 0 && i + 1 < argc) {
            new_key_file = argv[++i];
        } else if (strcmp(argv[i], "--new-key-id") == 0 && i + 1 < argc) {
            if (parse_u32_strict(argv[++i], &new_key_id) != VIREO_OK) {
                fprintf(stderr, "error: invalid --new-key-id value\n");
                return VIREO_ERR_INVALID_ARG;
            }
            got_new_key_id = 1;
        } else if (strcmp(argv[i], "--sign-key-file") == 0 && i + 1 < argc) {
            sign_key_file = argv[++i];
        } else if (strcmp(argv[i], "--sign-key-id") == 0 && i + 1 < argc) {
            if (parse_u32_strict(argv[++i], &sign_key_id) != VIREO_OK) {
                fprintf(stderr, "error: invalid --sign-key-id value\n");
                return VIREO_ERR_INVALID_ARG;
            }
            got_sign_key_id = 1;
        } else if (strcmp(argv[i], "--redact") == 0) {
            opts->redact = 1;
        } else if (strcmp(argv[i], "--json") == 0) {
            opts->json = 1;
        } else if (strcmp(argv[i], "--socket-mode") == 0 && i + 1 < argc) {
            const char *ms = argv[++i];
            if (!ms[0]) {
                fprintf(stderr, "error: invalid --socket-mode value\n");
                return VIREO_ERR_INVALID_ARG;
            }
            errno = 0;
            char *end = NULL;
            unsigned long mv = strtoul(ms, &end, 8);
            if (errno == ERANGE || !end || *end != '\0' || mv == 0 || mv > 0777ul) {
                fprintf(stderr, "error: --socket-mode must be an octal permission in 0001..0777\n");
                return VIREO_ERR_INVALID_ARG;
            }
            opts->socket_mode = (uint32_t)mv;
        } else if (strcmp(argv[i], "--allow-uid") == 0 && i + 1 < argc) {
            uint32_t uid = 0;
            if (parse_u32_strict(argv[++i], &uid) != VIREO_OK) {
                fprintf(stderr, "error: invalid --allow-uid value\n");
                return VIREO_ERR_INVALID_ARG;
            }
            if (opts->allow_uid_count >= VIREO_IPC_MAX_ALLOWED_UIDS) {
                fprintf(stderr, "error: at most %u --allow-uid options allowed\n",
                        VIREO_IPC_MAX_ALLOWED_UIDS);
                return VIREO_ERR_INVALID_ARG;
            }
            opts->allow_uids[opts->allow_uid_count++] = uid;
            opts->allow_uid = opts->allow_uids[0];
            opts->has_allow_uid = 1;
        } else if (strcmp(argv[i], "--max-msg-bytes") == 0 && i + 1 < argc) {
            if (parse_u32_strict(argv[++i], &opts->max_msg_bytes) != VIREO_OK ||
                opts->max_msg_bytes < 1024u || opts->max_msg_bytes > VIREO_IPC_MAX_MSG_LEN) {
                fprintf(stderr, "error: --max-msg-bytes must be in 1024..%u\n", VIREO_IPC_MAX_MSG_LEN);
                return VIREO_ERR_INVALID_ARG;
            }
        } else if (strcmp(argv[i], "--max-clients") == 0 && i + 1 < argc) {
            if (parse_u32_strict(argv[++i], &opts->max_clients) != VIREO_OK ||
                opts->max_clients < 1u || opts->max_clients > 64u) {
                fprintf(stderr, "error: --max-clients must be in 1..64\n");
                return VIREO_ERR_INVALID_ARG;
            }
        } else if (strcmp(argv[i], "--max-mem-bytes") == 0 && i + 1 < argc) {
            if (parse_u64_strict(argv[++i], &opts->max_mem_bytes) != VIREO_OK ||
                opts->max_mem_bytes < 65536ull) {
                fprintf(stderr, "error: --max-mem-bytes must be >= 65536\n");
                return VIREO_ERR_INVALID_ARG;
            }
        } else if (strcmp(argv[i], "--max-open-fds") == 0 && i + 1 < argc) {
            if (parse_u32_strict(argv[++i], &opts->max_open_fds) != VIREO_OK ||
                opts->max_open_fds < 4u) {
                fprintf(stderr, "error: --max-open-fds must be >= 4\n");
                return VIREO_ERR_INVALID_ARG;
            }
        } else if (strcmp(argv[i], "--sync-mode") == 0 && i + 1 < argc) {
            const char *sm = argv[++i];
            if (strcmp(sm, "full") == 0) opts->sync_mode = VIREO_SYNC_FULL;
            else if (strcmp(sm, "batch") == 0) opts->sync_mode = VIREO_SYNC_BATCH;
            else if (strcmp(sm, "buffer") == 0) opts->sync_mode = VIREO_SYNC_BUFFER;
            else {
                fprintf(stderr, "error: --sync-mode must be full, batch, or buffer\n");
                return VIREO_ERR_INVALID_ARG;
            }
            opts->has_sync_mode = 1;
        } else if (strcmp(argv[i], "--log-file") == 0 && i + 1 < argc) {
            opts->log_file = argv[++i];
        } else if (strcmp(argv[i], "--retention-sec") == 0 && i + 1 < argc) {
            if (parse_u64_strict(argv[++i], &opts->retention_sec) != VIREO_OK) {
                fprintf(stderr, "error: invalid --retention-sec value\n");
                return VIREO_ERR_INVALID_ARG;
            }
        } else if (strcmp(argv[i], "--archive-after-sec") == 0 && i + 1 < argc) {
            if (parse_u64_strict(argv[++i], &opts->archive_after_sec) != VIREO_OK) {
                fprintf(stderr, "error: invalid --archive-after-sec value\n");
                return VIREO_ERR_INVALID_ARG;
            }
        } else if (strcmp(argv[i], "--archive-retention-sec") == 0 && i + 1 < argc) {
            if (parse_u64_strict(argv[++i], &opts->archive_retention_sec) != VIREO_OK) {
                fprintf(stderr, "error: invalid --archive-retention-sec value\n");
                return VIREO_ERR_INVALID_ARG;
            }
        } else if (strcmp(argv[i], "--bg-maint-ms") == 0 && i + 1 < argc) {
            if (parse_u32_strict(argv[++i], &opts->bg_maint_interval_ms) != VIREO_OK) {
                fprintf(stderr, "error: invalid --bg-maint-ms value\n");
                return VIREO_ERR_INVALID_ARG;
            }
        } else if (strcmp(argv[i], "--partition-max-records") == 0 && i + 1 < argc) {
            if (parse_u64_strict(argv[++i], &opts->partition_max_records) != VIREO_OK ||
                opts->partition_max_records < 1ull) {
                fprintf(stderr, "error: --partition-max-records must be >= 1\n");
                return VIREO_ERR_INVALID_ARG;
            }
        } else if (strcmp(argv[i], "--hash-chain") == 0) {
            opts->hash_chain = 1;
        } else if (strncmp(argv[i], "--", 2) == 0) {
            fprintf(stderr, "error: unknown or incomplete option %s\n", argv[i]);
            return VIREO_ERR_INVALID_ARG;
        } else if (*pos_cnt < max_pos) {
            pos[(*pos_cnt)++] = argv[i];
        } else {
            return VIREO_ERR_INVALID_ARG;
        }
    }

    if (key_file) {
        if (!got_key_id) {
            fprintf(stderr, "error: --key-file requires --key-id\n");
            return VIREO_ERR_INVALID_ARG;
        }
        int err = load_key_file(key_file, key_id, &opts->key);
        if (err != VIREO_OK) return err;
        opts->has_key = 1;
    }
    if (new_key_file) {
        if (!got_new_key_id) {
            fprintf(stderr, "error: --new-key-file requires --new-key-id\n");
            vireo_guard_zeroize(&opts->key, sizeof(opts->key));
            return VIREO_ERR_INVALID_ARG;
        }
        int err = load_key_file(new_key_file, new_key_id, &opts->new_key);
        if (err != VIREO_OK) {
            vireo_guard_zeroize(&opts->key, sizeof(opts->key));
            return err;
        }
        opts->has_new_key = 1;
    }
    if (sign_key_file) {
        if (!got_sign_key_id) {
            fprintf(stderr, "error: --sign-key-file requires --sign-key-id\n");
            vireo_guard_zeroize(&opts->key, sizeof(opts->key));
            vireo_guard_zeroize(&opts->new_key, sizeof(opts->new_key));
            return VIREO_ERR_INVALID_ARG;
        }
        int err = load_key_file(sign_key_file, sign_key_id, &opts->sign_key);
        if (err != VIREO_OK) {
            vireo_guard_zeroize(&opts->key, sizeof(opts->key));
            vireo_guard_zeroize(&opts->new_key, sizeof(opts->new_key));
            return err;
        }
        opts->has_sign_key = 1;
    }
    return VIREO_OK;
}

int main(int argc, char **argv) {
    cli_opts_t opts;
    char *pos[16];
    int npos = 0;

    if (parse_args(argc, argv, &opts, pos, &npos, 16) != VIREO_OK || npos < 1) {
        vireo_guard_zeroize(&opts.key, sizeof(opts.key));
        vireo_guard_zeroize(&opts.new_key, sizeof(opts.new_key));
        vireo_guard_zeroize(&opts.sign_key, sizeof(opts.sign_key));
        print_usage(argv[0]);
        return 1;
    }

    int rc = 1;
    const char *cmd = pos[0];

    if (strcmp(cmd, "version") == 0) {
        printf("vireodb %s (format v%u)\n", vireo_version(), VIREO_FORMAT_VERSION);
        rc = 0;
        goto out;
    }

    if (strcmp(cmd, "info") == 0 && npos >= 2) {
        vireo_upgrade_report_t rep;
        int err = vireo_check_upgrade(pos[1], &rep);
        if (err != VIREO_OK) {
            fprintf(stderr, "error: vireo_check_upgrade: %s\n", vireo_strerror(err));
            goto out;
        }
        if (opts.json) {
            printf("{\"db_format_version\":%u,\"lib_format_version\":%u,"
                   "\"compatible\":%s,\"needs_migration\":%s,"
                   "\"is_encrypted\":%s,\"enc_key_id\":%u,"
                   "\"partition_count\":%u,\"corrupt_manifests\":%u,"
                   "\"total_bytes\":%llu,\"detail\":",
                   rep.db_format_version, rep.lib_format_version,
                   rep.compatible ? "true" : "false",
                   rep.needs_migration ? "true" : "false",
                   rep.is_encrypted ? "true" : "false",
                   rep.enc_key_id, rep.partition_count, rep.corrupt_manifests,
                   (unsigned long long)rep.total_bytes);
            fprint_json_str(stdout, rep.detail);
            puts("}");
        } else {
            printf("db_format=%u lib_format=%u compatible=%d needs_migration=%d "
                   "encrypted=%d key_id=%u partitions=%u corrupt_manifests=%u total_bytes=%llu\n"
                   "detail=%s\n",
                   rep.db_format_version, rep.lib_format_version,
                   rep.compatible, rep.needs_migration,
                   rep.is_encrypted, rep.enc_key_id,
                   rep.partition_count, rep.corrupt_manifests,
                   (unsigned long long)rep.total_bytes, rep.detail);
        }
        rc = 0;
        goto out;
    }

    if (strcmp(cmd, "stats") == 0 && npos >= 2) {
        vireo_db *db = NULL;
        if (open_db(pos[1], VIREO_OPEN_READ_ONLY, &opts, &db) != VIREO_OK) goto out;
        vireo_stats_t st;
        int err = vireo_get_stats(db, &st);
        vireo_close(db);
        if (err != VIREO_OK) { fprintf(stderr, "error: %s\n", vireo_strerror(err)); goto out; }
        print_stats(&st, opts.json);
        rc = 0;
        goto out;
    }

    if (strcmp(cmd, "health") == 0 && npos >= 2) {
        vireo_db *db = NULL;
        if (open_db(pos[1], VIREO_OPEN_READ_ONLY, &opts, &db) != VIREO_OK) goto out;
        vireo_health_t h;
        int err = vireo_get_health(db, &h);
        vireo_close(db);
        if (err != VIREO_OK) { fprintf(stderr, "error: %s\n", vireo_strerror(err)); goto out; }
        print_health(&h, opts.json);
        rc = h.status == VIREO_HEALTH_CRITICAL ? 2 : 0;
        goto out;
    }

    if (strcmp(cmd, "partitions") == 0 && npos >= 2) {
        vireo_db *db = NULL;
        if (open_db(pos[1], VIREO_OPEN_READ_ONLY, &opts, &db) != VIREO_OK) goto out;
        vireo_partition_info_t parts[256];
        size_t cnt = 0;
        int err = vireo_list_partitions(db, parts, 256, &cnt);
        vireo_close(db);
        if (err != VIREO_OK) { fprintf(stderr, "error: %s\n", vireo_strerror(err)); goto out; }
        size_t shown = cnt < 256 ? cnt : 256;
        if (opts.json) {
            printf("{\"total\":%zu,\"partitions\":[", cnt);
            for (size_t i = 0; i < shown; i++) {
                const vireo_partition_info_t *p = &parts[i];
                if (i > 0) fputc(',', stdout);
                printf("{\"id\":%llu,\"category\":", (unsigned long long)p->id);
                fprint_json_str(stdout, p->category);
                printf(",\"state\":\"%s\",\"record_count\":%llu,\"min_seq\":%llu,"
                       "\"max_seq\":%llu,\"physical_bytes\":%llu,\"logical_bytes\":%llu,"
                       "\"data_crc32\":%u,\"has_index\":%s,\"index_corrupt\":%s,"
                       "\"is_archived\":%s,\"corrupt_records\":%llu}",
                       part_state_name(p->state),
                       (unsigned long long)p->record_count,
                       (unsigned long long)p->min_seq, (unsigned long long)p->max_seq,
                       (unsigned long long)p->physical_bytes,
                       (unsigned long long)p->logical_bytes,
                       p->data_crc32,
                       p->has_index ? "true" : "false",
                       p->index_corrupt ? "true" : "false",
                       p->is_archived ? "true" : "false",
                       (unsigned long long)p->corrupt_records);
            }
            puts("]}");
            rc = 0;
            goto out;
        }
        if (cnt > shown) {
            printf("total=%zu (showing %zu)\n", cnt, shown);
        } else {
            printf("total=%zu\n", cnt);
        }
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
        rc = 0;
        goto out;
    }

    if ((strcmp(cmd, "recent") == 0 || strcmp(cmd, "salvage") == 0) && npos >= 2) {
        int salvage = (strcmp(cmd, "salvage") == 0);
        const char *cat = NULL;
        uint32_t limit = 20u;
        if (salvage) {
            if (npos >= 3) {
                if (parse_u32_strict(pos[2], &limit) != VIREO_OK || limit == 0) {
                    fprintf(stderr, "error: invalid limit value '%s'\n", pos[2]);
                    goto out;
                }
            }
        } else {
            if (npos >= 3 && strcmp(pos[2], "all") != 0) cat = pos[2];
            if (npos >= 4) {
                if (parse_u32_strict(pos[3], &limit) != VIREO_OK || limit == 0) {
                    fprintf(stderr, "error: invalid limit value '%s'\n", pos[3]);
                    goto out;
                }
            }
        }
        uint32_t flags = VIREO_OPEN_READ_ONLY | (salvage ? VIREO_OPEN_SALVAGE_MODE : 0u);
        vireo_db *db = NULL;
        if (open_db(pos[1], flags, &opts, &db) != VIREO_OK) goto out;
        vireo_result_t res;
        int err = vireo_query_recent(db, cat, limit > 0 ? limit : 20u, &res);
        if (err == VIREO_OK) {
            print_records(&res);
            vireo_free_result(&res);
        } else {
            fprintf(stderr, "error: vireo_query_recent: %s\n", vireo_strerror(err));
        }
        vireo_close(db);
        rc = err == VIREO_OK ? 0 : 1;
        goto out;
    }

    if (strcmp(cmd, "export") == 0 && npos >= 2) {
        const char *cat = (npos >= 3 && strcmp(pos[2], "all") != 0) ? pos[2] : NULL;
        uint32_t limit = 0u;
        if (npos >= 4 && parse_u32_strict(pos[3], &limit) != VIREO_OK) {
            fprintf(stderr, "error: invalid limit value '%s'\n", pos[3]);
            goto out;
        }
        vireo_db *db = NULL;
        if (open_db(pos[1], VIREO_OPEN_READ_ONLY, &opts, &db) != VIREO_OK) goto out;
        vireo_query_t q;
        memset(&q, 0, sizeof(q));
        q.category = cat;
        q.order = VIREO_SORT_ASC;
        q.include_archived = 1;
        vireo_cursor *cur = NULL;
        int err = vireo_cursor_open(db, &q, &cur);
        if (err != VIREO_OK) {
            fprintf(stderr, "error: vireo_cursor_open: %s\n", vireo_strerror(err));
            vireo_close(db);
            goto out;
        }
        uint64_t exported = 0;
        for (;;) {
            if (limit > 0 && exported >= limit) break;
            vireo_record_t rec;
            int has_row = 0;
            err = vireo_cursor_next(cur, &rec, &has_row);
            if (err != VIREO_OK || !has_row) break;
            print_record_jsonl(&rec, opts.redact);
            exported++;
        }
        vireo_cursor_close(cur);
        vireo_close(db);
        if (err != VIREO_OK) {
            fprintf(stderr, "error: vireo_cursor_next: %s\n", vireo_strerror(err));
            goto out;
        }
        rc = 0;
        goto out;
    }

    if (strcmp(cmd, "sql") == 0 && npos >= 3) {
        const char *stmt = pos[2];
        const char *sp = stmt;
        while (*sp && isspace((unsigned char)*sp)) sp++;
        int is_select = (tolower((unsigned char)sp[0]) == 's' &&
                         tolower((unsigned char)sp[1]) == 'e' &&
                         tolower((unsigned char)sp[2]) == 'l' &&
                         tolower((unsigned char)sp[3]) == 'e' &&
                         tolower((unsigned char)sp[4]) == 'c' &&
                         tolower((unsigned char)sp[5]) == 't' &&
                         !isalnum((unsigned char)sp[6]) && sp[6] != '_');
        vireo_db *db = NULL;
        if (open_db(pos[1], is_select ? VIREO_OPEN_READ_ONLY : 0u, &opts, &db) != VIREO_OK) goto out;
        vireo_sql_result_t sres;
        memset(&sres, 0, sizeof(sres));
        int err = vireo_sql_exec(db, stmt, NULL, 0, &sres);
        if (err != VIREO_OK) {
            fprintf(stderr, "error: vireo_sql_exec: %s\n", vireo_strerror(err));
            vireo_close(db);
            goto out;
        }
        print_sql_result(&sres, opts.redact);
        vireo_sql_free_result(&sres);
        vireo_close(db);
        rc = 0;
        goto out;
    }

    if (strcmp(cmd, "ping") == 0 && npos >= 2) {
        char ver[64];
        memset(ver, 0, sizeof(ver));
        int err = vireo_ipc_client_ping(pos[1], ver, sizeof(ver));
        if (err != VIREO_OK) {
            fprintf(stderr, "error: vireo_ipc_client_ping(%s): %s\n", pos[1], vireo_strerror(err));
            goto out;
        }
        printf("pong version=%s\n", ver);
        rc = 0;
        goto out;
    }

    if (strcmp(cmd, "ipc-stats") == 0 && npos >= 2) {
        vireo_stats_t st;
        int err = vireo_ipc_client_stats(pos[1], &st);
        if (err != VIREO_OK) {
            fprintf(stderr, "error: vireo_ipc_client_stats(%s): %s\n", pos[1], vireo_strerror(err));
            goto out;
        }
        print_stats(&st, opts.json);
        rc = 0;
        goto out;
    }

    if (strcmp(cmd, "ipc-health") == 0 && npos >= 2) {
        vireo_health_t h;
        int err = vireo_ipc_client_health(pos[1], &h);
        if (err != VIREO_OK) {
            fprintf(stderr, "error: vireo_ipc_client_health(%s): %s\n", pos[1], vireo_strerror(err));
            goto out;
        }
        print_health(&h, opts.json);
        rc = h.status == VIREO_HEALTH_CRITICAL ? 2 : 0;
        goto out;
    }

    if (strcmp(cmd, "ipc-recent") == 0 && npos >= 2) {
        const char *cat = (npos >= 3 && strcmp(pos[2], "all") != 0) ? pos[2] : NULL;
        uint32_t limit = 20u;
        if (npos >= 4 && (parse_u32_strict(pos[3], &limit) != VIREO_OK || limit == 0)) {
            fprintf(stderr, "error: invalid limit value '%s'\n", pos[3]);
            goto out;
        }
        vireo_result_t res;
        int err = vireo_ipc_client_query_recent(pos[1], cat, limit, &res);
        if (err != VIREO_OK) {
            fprintf(stderr, "error: vireo_ipc_client_query_recent(%s): %s\n", pos[1], vireo_strerror(err));
            goto out;
        }
        print_records(&res);
        vireo_free_result(&res);
        rc = 0;
        goto out;
    }

    if (strcmp(cmd, "ipc-sql") == 0 && npos >= 3) {
        vireo_sql_result_t sres;
        memset(&sres, 0, sizeof(sres));
        int err = vireo_ipc_client_sql(pos[1], pos[2], NULL, 0, &sres);
        if (err != VIREO_OK) {
            fprintf(stderr, "error: vireo_ipc_client_sql(%s): %s\n", pos[1], vireo_strerror(err));
            goto out;
        }
        print_sql_result(&sres, opts.redact);
        vireo_sql_free_result(&sres);
        rc = 0;
        goto out;
    }

    if (strcmp(cmd, "state-put") == 0 && npos >= 4) {
        vireo_db *db = NULL;
        if (open_db(pos[1], VIREO_OPEN_CREATE, &opts, &db) != VIREO_OK) goto out;
        uint64_t seq = 0;
        int err = vireo_state_put(db, pos[2], pos[3], &seq);
        vireo_close(db);
        if (err != VIREO_OK) { fprintf(stderr, "error: vireo_state_put: %s\n", vireo_strerror(err)); goto out; }
        printf("{\"seq\":%llu}\n", (unsigned long long)seq);
        rc = 0;
        goto out;
    }

    if (strcmp(cmd, "state-get") == 0 && npos >= 3) {
        vireo_db *db = NULL;
        if (open_db(pos[1], VIREO_OPEN_READ_ONLY, &opts, &db) != VIREO_OK) goto out;
        vireo_state_entry_t ent;
        int err = vireo_state_get(db, pos[2], &ent);
        vireo_close(db);
        if (err != VIREO_OK) { fprintf(stderr, "error: vireo_state_get: %s\n", vireo_strerror(err)); goto out; }
        fputs("{\"key\":", stdout); fprint_json_str(stdout, ent.key);
        fputs(",\"value\":", stdout); fprint_json_str(stdout, ent.value);
        printf(",\"seq\":%llu,\"ts_ms\":%lld}\n", (unsigned long long)ent.seq, (long long)ent.ts_ms);
        (void)vireo_state_free_entry(&ent);
        rc = 0;
        goto out;
    }

    if (strcmp(cmd, "state-del") == 0 && npos >= 3) {
        vireo_db *db = NULL;
        if (open_db(pos[1], 0u, &opts, &db) != VIREO_OK) goto out;
        uint64_t seq = 0;
        int err = vireo_state_delete(db, pos[2], &seq);
        vireo_close(db);
        if (err != VIREO_OK) { fprintf(stderr, "error: vireo_state_delete: %s\n", vireo_strerror(err)); goto out; }
        printf("{\"deleted_seq\":%llu}\n", (unsigned long long)seq);
        rc = 0;
        goto out;
    }

    if (strcmp(cmd, "state-list") == 0 && npos >= 2) {
        const char *prefix = (npos >= 3 && strcmp(pos[2], "*") != 0) ? pos[2] : NULL;
        uint32_t limit = 100u;
        if (npos >= 4 && parse_u32_strict(pos[3], &limit) != VIREO_OK) {
            fprintf(stderr, "error: invalid limit value '%s'\n", pos[3]);
            goto out;
        }
        vireo_db *db = NULL;
        if (open_db(pos[1], VIREO_OPEN_READ_ONLY, &opts, &db) != VIREO_OK) goto out;
        vireo_state_list_t list;
        int err = vireo_state_list(db, prefix, limit, &list);
        vireo_close(db);
        if (err != VIREO_OK) { fprintf(stderr, "error: vireo_state_list: %s\n", vireo_strerror(err)); goto out; }
        for (size_t i = 0; i < list.count; i++) {
            const vireo_state_entry_t *e = &list.entries[i];
            fputs("{\"key\":", stdout); fprint_json_str(stdout, e->key);
            fputs(",\"value\":", stdout); fprint_json_str(stdout, e->value);
            printf(",\"seq\":%llu,\"ts_ms\":%lld}\n", (unsigned long long)e->seq, (long long)e->ts_ms);
        }
        (void)vireo_state_free_list(&list);
        rc = 0;
        goto out;
    }

    if (strcmp(cmd, "state-compact") == 0 && npos >= 2) {
        vireo_db *db = NULL;
        if (open_db(pos[1], 0u, &opts, &db) != VIREO_OK) goto out;
        uint64_t kept = 0, reclaimed = 0;
        int err = vireo_state_compact(db, &kept, &reclaimed);
        vireo_close(db);
        if (err != VIREO_OK) { fprintf(stderr, "error: vireo_state_compact: %s\n", vireo_strerror(err)); goto out; }
        printf("{\"kept\":%llu,\"reclaimed_partitions\":%llu}\n",
               (unsigned long long)kept, (unsigned long long)reclaimed);
        rc = 0;
        goto out;
    }

    if (strcmp(cmd, "state-cas") == 0 && npos >= 5) {
        uint64_t expected_seq = 0;
        if (parse_u64_strict(pos[4], &expected_seq) != VIREO_OK) {
            fprintf(stderr, "error: invalid expected_seq '%s'\n", pos[4]);
            goto out;
        }
        vireo_db *db = NULL;
        if (open_db(pos[1], 0u, &opts, &db) != VIREO_OK) goto out;
        uint64_t seq = 0;
        int err = vireo_state_put_if_seq(db, pos[2], pos[3], expected_seq, &seq);
        vireo_close(db);
        if (err != VIREO_OK) { fprintf(stderr, "error: vireo_state_put_if_seq: %s\n", vireo_strerror(err)); goto out; }
        printf("{\"seq\":%llu}\n", (unsigned long long)seq);
        rc = 0;
        goto out;
    }

    if (strcmp(cmd, "ipc-state-put") == 0 && npos >= 4) {
        uint64_t seq = 0;
        int err = vireo_ipc_client_state_put(pos[1], pos[2], pos[3], &seq);
        if (err != VIREO_OK) { fprintf(stderr, "error: vireo_ipc_client_state_put(%s): %s\n", pos[1], vireo_strerror(err)); goto out; }
        printf("{\"seq\":%llu}\n", (unsigned long long)seq);
        rc = 0;
        goto out;
    }

    if (strcmp(cmd, "ipc-state-get") == 0 && npos >= 3) {
        vireo_state_entry_t ent;
        int err = vireo_ipc_client_state_get(pos[1], pos[2], &ent);
        if (err != VIREO_OK) { fprintf(stderr, "error: vireo_ipc_client_state_get(%s): %s\n", pos[1], vireo_strerror(err)); goto out; }
        fputs("{\"key\":", stdout); fprint_json_str(stdout, ent.key);
        fputs(",\"value\":", stdout); fprint_json_str(stdout, ent.value);
        printf(",\"seq\":%llu,\"ts_ms\":%lld}\n", (unsigned long long)ent.seq, (long long)ent.ts_ms);
        (void)vireo_state_free_entry(&ent);
        rc = 0;
        goto out;
    }

    if (strcmp(cmd, "ipc-state-del") == 0 && npos >= 3) {
        uint64_t seq = 0;
        int err = vireo_ipc_client_state_delete(pos[1], pos[2], &seq);
        if (err != VIREO_OK) { fprintf(stderr, "error: vireo_ipc_client_state_delete(%s): %s\n", pos[1], vireo_strerror(err)); goto out; }
        printf("{\"deleted_seq\":%llu}\n", (unsigned long long)seq);
        rc = 0;
        goto out;
    }

    if (strcmp(cmd, "ipc-state-list") == 0 && npos >= 2) {
        const char *prefix = (npos >= 3 && strcmp(pos[2], "*") != 0) ? pos[2] : NULL;
        uint32_t limit = 100u;
        if (npos >= 4 && parse_u32_strict(pos[3], &limit) != VIREO_OK) {
            fprintf(stderr, "error: invalid limit value '%s'\n", pos[3]);
            goto out;
        }
        vireo_state_list_t list;
        int err = vireo_ipc_client_state_list(pos[1], prefix, limit, &list);
        if (err != VIREO_OK) { fprintf(stderr, "error: vireo_ipc_client_state_list(%s): %s\n", pos[1], vireo_strerror(err)); goto out; }
        for (size_t i = 0; i < list.count; i++) {
            const vireo_state_entry_t *e = &list.entries[i];
            fputs("{\"key\":", stdout); fprint_json_str(stdout, e->key);
            fputs(",\"value\":", stdout); fprint_json_str(stdout, e->value);
            printf(",\"seq\":%llu,\"ts_ms\":%lld}\n", (unsigned long long)e->seq, (long long)e->ts_ms);
        }
        (void)vireo_state_free_list(&list);
        rc = 0;
        goto out;
    }

    if (strcmp(cmd, "ipc-state-cas") == 0 && npos >= 5) {
        uint64_t expected_seq = 0;
        if (parse_u64_strict(pos[4], &expected_seq) != VIREO_OK) {
            fprintf(stderr, "error: invalid expected_seq '%s'\n", pos[4]);
            goto out;
        }
        uint64_t seq = 0;
        int err = vireo_ipc_client_state_cas_put(pos[1], pos[2], pos[3], expected_seq, &seq);
        if (err != VIREO_OK) { fprintf(stderr, "error: vireo_ipc_client_state_cas_put(%s): %s\n", pos[1], vireo_strerror(err)); goto out; }
        printf("{\"seq\":%llu}\n", (unsigned long long)seq);
        rc = 0;
        goto out;
    }

    if (strcmp(cmd, "ipc-state-compact") == 0 && npos >= 2) {
        uint64_t kept = 0, reclaimed = 0;
        int err = vireo_ipc_client_state_compact(pos[1], &kept, &reclaimed);
        if (err != VIREO_OK) { fprintf(stderr, "error: vireo_ipc_client_state_compact(%s): %s\n", pos[1], vireo_strerror(err)); goto out; }
        printf("{\"kept\":%llu,\"reclaimed_partitions\":%llu}\n",
               (unsigned long long)kept, (unsigned long long)reclaimed);
        rc = 0;
        goto out;
    }

    if (strcmp(cmd, "ipc-flush") == 0 && npos >= 2) {
        int err = vireo_ipc_client_flush(pos[1], 1);
        if (err != VIREO_OK) { fprintf(stderr, "error: vireo_ipc_client_flush(%s): %s\n", pos[1], vireo_strerror(err)); goto out; }
        puts("{\"flushed\":true}");
        rc = 0;
        goto out;
    }

    if (strcmp(cmd, "ipc-maint") == 0 && npos >= 2) {
        int err = vireo_ipc_client_maint(pos[1]);
        if (err != VIREO_OK) { fprintf(stderr, "error: vireo_ipc_client_maint(%s): %s\n", pos[1], vireo_strerror(err)); goto out; }
        puts("{\"maint\":true}");
        rc = 0;
        goto out;
    }

    if (strcmp(cmd, "ipc-backup") == 0 && npos >= 3) {
        int err = vireo_ipc_client_backup(pos[1], pos[2]);
        if (err != VIREO_OK) { fprintf(stderr, "error: vireo_ipc_client_backup(%s): %s\n", pos[1], vireo_strerror(err)); goto out; }
        fputs("{\"backup_dir\":", stdout);
        fprint_json_str(stdout, pos[2]);
        puts("}");
        rc = 0;
        goto out;
    }

    if (strcmp(cmd, "serve") == 0 && npos >= 3) {
        vireo_config_t cfg;
        vireo_config_init(&cfg);
        cfg.open_flags = VIREO_OPEN_CREATE;
        cfg.bg_auto_flush = 1;
        if (opts.max_mem_bytes > 0) cfg.max_memory_bytes = (size_t)opts.max_mem_bytes;
        if (opts.max_open_fds > 0) cfg.max_open_fds = opts.max_open_fds;
        if (opts.has_sync_mode) cfg.sync_mode = opts.sync_mode;
        if (opts.log_file) cfg.log_file_path = opts.log_file;
        if (opts.retention_sec > 0) cfg.retention_sec = opts.retention_sec;
        if (opts.archive_after_sec > 0) cfg.archive_after_sec = opts.archive_after_sec;
        if (opts.archive_retention_sec > 0) cfg.archive_retention_sec = opts.archive_retention_sec;
        if (opts.bg_maint_interval_ms > 0) cfg.bg_maint_interval_ms = opts.bg_maint_interval_ms;
        if (opts.partition_max_records > 0) cfg.partition_max_records = opts.partition_max_records;
        if (opts.hash_chain) cfg.open_flags |= VIREO_OPEN_HASH_CHAIN;
        if (opts.has_key) {
            cfg.open_flags |= VIREO_OPEN_ENCRYPTED;
            cfg.has_encryption_key = 1;
            cfg.encryption_key = opts.key;
        }
        vireo_db *db = NULL;
        int err = vireo_open(pos[1], &cfg, &db);
        vireo_guard_zeroize(&cfg.encryption_key, sizeof(cfg.encryption_key));
        if (err != VIREO_OK) {
            fprintf(stderr, "error: vireo_open(%s): %s\n", pos[1], vireo_strerror(err));
            goto out;
        }
        vireo_ipc_config_t icfg;
        memset(&icfg, 0, sizeof(icfg));
        icfg.socket_mode = opts.socket_mode ? opts.socket_mode : 0600u;
        icfg.max_clients = opts.max_clients ? opts.max_clients : 8u;
        icfg.max_msg_bytes = opts.max_msg_bytes ? opts.max_msg_bytes : 65536u;
        icfg.restrict_uid = 1;
        if (opts.allow_uid_count > 0) {
            icfg.allowed_uid = opts.allow_uids[0];
            icfg.allowed_uid_count = opts.allow_uid_count;
            memcpy(icfg.allowed_uids, opts.allow_uids, sizeof(uint32_t) * opts.allow_uid_count);
        } else {
            icfg.allowed_uid = (uint32_t)geteuid();
        }

        vireo_ipc_server *srv = NULL;
        err = vireo_ipc_server_start(db, pos[2], &icfg, &srv);
        if (err != VIREO_OK) {
            fprintf(stderr, "error: vireo_ipc_server_start(%s): %s\n", pos[2], vireo_strerror(err));
            vireo_close(db);
            goto out;
        }

        g_serve_stop = 0;
        g_serve_flush = 0;
        g_serve_maint = 0;
        sigset_t block_set, old_set;
        sigemptyset(&block_set);
        sigaddset(&block_set, SIGINT);
        sigaddset(&block_set, SIGTERM);
        sigaddset(&block_set, SIGHUP);
        sigaddset(&block_set, SIGUSR1);
        (void)sigprocmask(SIG_BLOCK, &block_set, &old_set);

        struct sigaction sa;
        memset(&sa, 0, sizeof(sa));
        sa.sa_handler = on_serve_signal;
        sigemptyset(&sa.sa_mask);
        (void)sigaction(SIGINT, &sa, NULL);
        (void)sigaction(SIGTERM, &sa, NULL);
        (void)sigaction(SIGHUP, &sa, NULL);
        (void)sigaction(SIGUSR1, &sa, NULL);

        printf("listening=%s mode=%04o allowed_uids=", pos[2], (unsigned)icfg.socket_mode);
        if (icfg.allowed_uid_count > 0) {
            for (uint32_t i = 0; i < icfg.allowed_uid_count; i++) {
                printf("%s%u", i ? "," : "", icfg.allowed_uids[i]);
            }
        } else {
            printf("%u", icfg.allowed_uid);
        }
        printf(" max_clients=%u max_msg_bytes=%u sync_mode=%d hash_chain=%d retention_sec=%llu archive_after_sec=%llu bg_maint_ms=%u\n",
               icfg.max_clients, icfg.max_msg_bytes, (int)cfg.sync_mode,
               opts.hash_chain, (unsigned long long)cfg.retention_sec,
               (unsigned long long)cfg.archive_after_sec, cfg.bg_maint_interval_ms);
        fflush(stdout);

        while (!g_serve_stop) {
            (void)sigsuspend(&old_set);
            if (g_serve_flush) {
                g_serve_flush = 0;
                int ferr = vireo_flush(db, 1);
                if (ferr != VIREO_OK) {
                    fprintf(stderr, "error: SIGHUP flush failed: %s\n", vireo_strerror(ferr));
                }
            }
            if (g_serve_maint) {
                g_serve_maint = 0;
                int merr = vireo_run_maintenance(db);
                if (merr != VIREO_OK) {
                    fprintf(stderr, "error: SIGUSR1 maintenance failed: %s\n", vireo_strerror(merr));
                }
            }
        }
        (void)sigprocmask(SIG_SETMASK, &old_set, NULL);

        int stop_err = vireo_ipc_server_stop(srv);
        if (stop_err != VIREO_OK) {
            fprintf(stderr, "error: vireo_ipc_server_stop: %s\n", vireo_strerror(stop_err));
        }
        int close_err = vireo_close(db);
        if (close_err != VIREO_OK) {
            fprintf(stderr, "error: vireo_close: %s\n", vireo_strerror(close_err));
        }
        rc = (stop_err == VIREO_OK && close_err == VIREO_OK) ? 0 : 1;
        goto out;
    }

    if (strcmp(cmd, "verify") == 0 && npos >= 2) {
        vireo_db *db = NULL;
        if (open_db(pos[1], VIREO_OPEN_READ_ONLY, &opts, &db) != VIREO_OK) goto out;
        uint64_t checked = 0, bad = 0;
        int err = vireo_verify_integrity(db, 0, &checked, &bad);
        vireo_close(db);
        printf("checked=%llu bad=%llu status=%s\n",
               (unsigned long long)checked, (unsigned long long)bad, vireo_strerror(err));
        rc = (err == VIREO_OK && bad == 0) ? 0 : 2;
        goto out;
    }

    if (strcmp(cmd, "verify-backup") == 0 && npos >= 2) {
        vireo_upgrade_report_t rep;
        int uerr = vireo_check_upgrade(pos[1], &rep);
        if (uerr != VIREO_OK) {
            fprintf(stderr, "error: vireo_check_upgrade: %s\n", vireo_strerror(uerr));
            goto out;
        }
        vireo_db *db = NULL;
        if (open_db(pos[1], VIREO_OPEN_READ_ONLY, &opts, &db) != VIREO_OK) goto out;
        vireo_health_t h;
        int herr = vireo_get_health(db, &h);
        uint64_t checked = 0, bad = 0;
        int verr = vireo_verify_integrity(db, 0, &checked, &bad);
        vireo_close(db);
        int ok = (rep.compatible && rep.corrupt_manifests == 0 &&
                  herr == VIREO_OK && h.status != VIREO_HEALTH_CRITICAL &&
                  verr == VIREO_OK && bad == 0);
        printf("backup_valid=%d compatible=%d corrupt_manifests=%u health=%s lock_supported=%d "
               "checked=%llu bad=%llu status=%s\n",
               ok, rep.compatible, rep.corrupt_manifests,
               herr == VIREO_OK ? health_name(h.status) : "UNKNOWN",
               herr == VIREO_OK ? h.lock_supported : 0,
               (unsigned long long)checked, (unsigned long long)bad,
               vireo_strerror(verr));
        rc = ok ? 0 : 2;
        goto out;
    }

    if (strcmp(cmd, "rebuild-index") == 0 && npos >= 2) {
        uint64_t pid = 0;
        if (npos >= 3 && parse_u64_strict(pos[2], &pid) != VIREO_OK) {
            fprintf(stderr, "error: invalid partition id '%s'\n", pos[2]);
            goto out;
        }
        vireo_db *db = NULL;
        if (open_db(pos[1], 0, &opts, &db) != VIREO_OK) goto out;
        int err = vireo_rebuild_index(db, pid);
        vireo_close(db);
        if (err != VIREO_OK) { fprintf(stderr, "error: %s\n", vireo_strerror(err)); goto out; }
        printf("rebuild-index ok\n");
        rc = 0;
        goto out;
    }

    if (strcmp(cmd, "rotate-key") == 0 && npos >= 2) {
        if (!opts.has_key || !opts.has_new_key) {
            fprintf(stderr, "error: rotate-key requires --key-file, --key-id, --new-key-file, and --new-key-id\n");
            goto out;
        }
        vireo_db *db = NULL;
        if (open_db(pos[1], 0, &opts, &db) != VIREO_OK) goto out;
        int err = vireo_rotate_key(db, &opts.new_key);
        vireo_close(db);
        if (err != VIREO_OK) { fprintf(stderr, "error: vireo_rotate_key: %s\n", vireo_strerror(err)); goto out; }
        printf("rotate-key ok key_id=%u -> %u\n", opts.key.key_id, opts.new_key.key_id);
        rc = 0;
        goto out;
    }

    if (strcmp(cmd, "backup") == 0 && npos >= 3) {
        vireo_db *db = NULL;
        if (open_db(pos[1], VIREO_OPEN_READ_ONLY, &opts, &db) != VIREO_OK) goto out;
        int err = vireo_backup(db, pos[2]);
        vireo_close(db);
        if (err != VIREO_OK) { fprintf(stderr, "error: %s\n", vireo_strerror(err)); goto out; }
        printf("backup ok -> %s\n", pos[2]);
        rc = 0;
        goto out;
    }

    if (strcmp(cmd, "backup-meta") == 0 && npos >= 3) {
        vireo_db *db = NULL;
        if (open_db(pos[1], VIREO_OPEN_READ_ONLY, &opts, &db) != VIREO_OK) goto out;
        int err = vireo_backup_metadata(db, pos[2]);
        vireo_close(db);
        if (err != VIREO_OK) { fprintf(stderr, "error: %s\n", vireo_strerror(err)); goto out; }
        printf("backup-meta ok -> %s\n", pos[2]);
        rc = 0;
        goto out;
    }

    if (strcmp(cmd, "migrate") == 0 && npos >= 3) {
        vireo_upgrade_report_t rep;
        int err = vireo_migrate_db(pos[1], pos[2], &rep);
        if (err != VIREO_OK) {
            fprintf(stderr, "error: vireo_migrate_db: %s (%s)\n", vireo_strerror(err), rep.detail);
            goto out;
        }
        printf("migrate ok backup=%s db_format=%u lib_format=%u compatible=%d detail=%s\n",
               pos[2], rep.db_format_version, rep.lib_format_version, rep.compatible, rep.detail);
        rc = 0;
        goto out;
    }

    if (strcmp(cmd, "maint") == 0 && npos >= 2) {
        vireo_db *db = NULL;
        if (open_db(pos[1], 0, &opts, &db) != VIREO_OK) goto out;
        int err = vireo_run_maintenance(db);
        vireo_close(db);
        if (err != VIREO_OK) { fprintf(stderr, "error: %s\n", vireo_strerror(err)); goto out; }
        printf("maintenance ok\n");
        rc = 0;
        goto out;
    }

    if (strcmp(cmd, "sync-export") == 0 && npos >= 5) {
        const char *cat = strcmp(pos[2], "all") == 0 ? NULL : pos[2];
        uint64_t since_seq = 0;
        if (parse_u64_strict(pos[3], &since_seq) != VIREO_OK) {
            fprintf(stderr, "error: invalid since_seq value '%s'\n", pos[3]);
            goto out;
        }
        vireo_db *db = NULL;
        if (open_db(pos[1], VIREO_OPEN_READ_ONLY, &opts, &db) != VIREO_OK) goto out;
        vireo_sync_stats_t st;
        memset(&st, 0, sizeof(st));
        int err = opts.has_sign_key
            ? vireo_sync_export_signed(db, cat, since_seq, pos[4], &opts.sign_key, &st)
            : vireo_sync_export(db, cat, since_seq, pos[4], &st);
        vireo_close(db);
        if (err != VIREO_OK) { fprintf(stderr, "error: %s\n", vireo_strerror(err)); goto out; }
        printf("exported=%llu max_seq=%llu bytes=%llu signed=%d sign_key_id=%u\n",
               (unsigned long long)st.exported, (unsigned long long)st.max_seq,
               (unsigned long long)st.bundle_bytes, st.is_signed, st.sign_key_id);
        rc = 0;
        goto out;
    }

    if (strcmp(cmd, "sync-verify") == 0 && npos >= 2) {
        vireo_sync_stats_t st;
        memset(&st, 0, sizeof(st));
        int err = opts.has_sign_key
            ? vireo_sync_verify_signed(pos[1], &opts.sign_key, &st)
            : vireo_sync_verify(pos[1], &st);
        if (err != VIREO_OK) { fprintf(stderr, "error: %s\n", vireo_strerror(err)); goto out; }
        printf("valid=1 records=%llu max_seq=%llu bytes=%llu signed=%d sign_key_id=%u\n",
               (unsigned long long)st.exported, (unsigned long long)st.max_seq,
               (unsigned long long)st.bundle_bytes, st.is_signed, st.sign_key_id);
        rc = 0;
        goto out;
    }

    if (strcmp(cmd, "sync-import") == 0 && npos >= 3) {
        vireo_db *db = NULL;
        if (open_db(pos[1], VIREO_OPEN_CREATE, &opts, &db) != VIREO_OK) goto out;
        vireo_sync_stats_t st;
        memset(&st, 0, sizeof(st));
        int err = opts.has_sign_key
            ? vireo_sync_import_signed(db, pos[2], &opts.sign_key, &st)
            : vireo_sync_import(db, pos[2], &st);
        vireo_close(db);
        printf("imported=%llu skipped_dup=%llu failed=%llu signed=%d sign_key_id=%u status=%s\n",
               (unsigned long long)st.imported, (unsigned long long)st.skipped_dup,
               (unsigned long long)st.failed, st.is_signed, st.sign_key_id, vireo_strerror(err));
        rc = err == VIREO_OK ? 0 : 1;
        goto out;
    }

    print_usage(argv[0]);

out:
    vireo_guard_zeroize(&opts.key, sizeof(opts.key));
    vireo_guard_zeroize(&opts.new_key, sizeof(opts.new_key));
    vireo_guard_zeroize(&opts.sign_key, sizeof(opts.sign_key));
    return rc;
}
