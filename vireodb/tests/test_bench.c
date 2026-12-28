#define _POSIX_C_SOURCE 200809L

#include "vireodb.h"
#include "vireo_os.h"

#include <assert.h>
#include <dirent.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

static int read_proc_fd_count(void) {
    DIR *d = opendir("/proc/self/fd");
    if (!d) return -1;
    int cnt = 0;
    struct dirent *e;
    while ((e = readdir(d)) != NULL) {
        if (e->d_name[0] != '.') cnt++;
    }
    closedir(d);
    return cnt;
}

static long read_proc_rss_kb(void) {
    FILE *fp = fopen("/proc/self/status", "r");
    if (!fp) return -1;
    char line[256];
    long rss = -1;
    while (fgets(line, sizeof(line), fp) != NULL) {
        if (strncmp(line, "VmRSS:", 6) == 0) {
            (void)sscanf(line + 6, "%ld", &rss);
            break;
        }
    }
    fclose(fp);
    return rss;
}

static void rm_rf(const char *dir) {
    char cmd[256];
    snprintf(cmd, sizeof(cmd), "rm -rf '%s'", dir);
    int rc = system(cmd);
    (void)rc;
}

static int cmp_u64(const void *a, const void *b) {
    uint64_t x = *(const uint64_t *)a;
    uint64_t y = *(const uint64_t *)b;
    return (x > y) - (x < y);
}

static double avg_us(const uint64_t *samples, size_t n) {
    if (n == 0) return 0.0;
    double sum = 0.0;
    for (size_t i = 0; i < n; i++) sum += (double)samples[i];
    return sum / (double)n;
}

static uint64_t pct_us(uint64_t *samples, size_t n, double p) {
    if (n == 0) return 0;
    qsort(samples, n, sizeof(samples[0]), cmp_u64);
    size_t idx = (size_t)((double)(n - 1) * p);
    if (idx >= n) idx = n - 1;
    return samples[idx];
}

static void fill_audit_rec(vireo_record_t *r, size_t g, int64_t base_ts,
                           char devs[16][16], const char *msg) {
    memset(r, 0, sizeof(*r));
    r->category = "audit";
    r->ts_ms = base_ts + (int64_t)g * 10LL;
    r->level = (uint8_t)(g % 5);
    r->event_type = (uint32_t)(1000 + (g % 10));
    r->device_id = devs[g % 16];
    r->src_ip = "192.168.10.25";
    r->dst_ip = "203.0.113.42";
    r->action = (g % 3 == 0) ? "DENY" : "ALLOW";
    r->policy = "edge-default";
    r->user = "netops";
    r->message = msg;
}

static void bench_single_writes(const char *dir, vireo_sync_mode_t mode,
                                size_t count, const char *label) {
    rm_rf(dir);
    vireo_config_t cfg;
    vireo_config_init(&cfg);
    cfg.sync_mode = mode;
    cfg.write_buffer_bytes = 256u * 1024u;
    cfg.max_batch_records = 256u;

    vireo_db *db = NULL;
    assert(vireo_open(dir, &cfg, &db) == VIREO_OK);

    uint64_t *lat = (uint64_t *)calloc(count, sizeof(uint64_t));
    assert(lat != NULL);
    char devs[16][16];
    for (int i = 0; i < 16; i++) snprintf(devs[i], sizeof(devs[i]), "fw-%02d", i);
    const char *msg = "firewall policy matched outbound session; src_port=54321 dst_port=443 proto=TCP bytes=1840";
    int64_t base_ts = 1760000000000LL;

    uint64_t t_all0 = vireo_os_now_mono_us();
    for (size_t i = 0; i < count; i++) {
        vireo_record_t r;
        fill_audit_rec(&r, i, base_ts, devs, msg);
        uint64_t t0 = vireo_os_now_mono_us();
        assert(vireo_insert(db, &r) == VIREO_OK);
        lat[i] = vireo_os_now_mono_us() - t0;
    }
    assert(vireo_flush(db, 1) == VIREO_OK);
    uint64_t t_all1 = vireo_os_now_mono_us();

    vireo_stats_t st;
    assert(vireo_get_stats(db, &st) == VIREO_OK);

    double avg = avg_us(lat, count);
    uint64_t p99 = pct_us(lat, count, 0.99);
    double total_sec = (double)(t_all1 - t_all0) / 1e6;
    printf("  Single write %-10s : %.0f rec/s | avg=%.1f us | p99=%llu us | fsyncs=%llu (n=%zu)\n",
           label, (double)count / total_sec, avg, (unsigned long long)p99,
           (unsigned long long)st.fsync_count, count);

    free(lat);
    assert(vireo_close(db) == VIREO_OK);
    rm_rf(dir);
}

static void bench_batch_and_queries(const char *dir, int encrypted,
                                    int enable_field_index,
                                    size_t total_records,
                                    int64_t base_ts,
                                    uint64_t part_max_records,
                                    int run_archive_and_reopen) {
    rm_rf(dir);
    vireo_config_t cfg;
    vireo_config_init(&cfg);
    cfg.sync_mode = VIREO_SYNC_BATCH;
    cfg.write_buffer_bytes = 256u * 1024u;
    cfg.max_batch_records = 256u;
    cfg.enable_field_index = enable_field_index;
    cfg.partition_max_records = part_max_records;
    cfg.max_file_bytes = 16u * 1024u * 1024u;
    if (encrypted) {
        cfg.open_flags |= VIREO_OPEN_ENCRYPTED;
        cfg.has_encryption_key = 1;
        cfg.encryption_key.key_id = 1;
        for (size_t i = 0; i < 32; i++) cfg.encryption_key.bytes[i] = (uint8_t)(0xA5u ^ i);
    }

    vireo_db *db = NULL;
    assert(vireo_open(dir, &cfg, &db) == VIREO_OK);

    const size_t BATCH = 250;
    vireo_record_t *recs = (vireo_record_t *)calloc(BATCH, sizeof(*recs));
    assert(recs != NULL);
    char devs[16][16];
    for (int i = 0; i < 16; i++) snprintf(devs[i], sizeof(devs[i]), "fw-%02d", i);
    const char *msg = "firewall policy matched outbound session; src_port=54321 dst_port=443 proto=TCP bytes=1840";

    uint64_t t0 = vireo_os_now_mono_us();
    size_t written = 0;
    while (written < total_records) {
        size_t chunk = (total_records - written < BATCH) ? (total_records - written) : BATCH;
        for (size_t i = 0; i < chunk; i++) {
            fill_audit_rec(&recs[i], written + i, base_ts, devs, msg);
        }
        size_t ok = 0;
        assert(vireo_insert_batch(db, recs, chunk, NULL, &ok) == VIREO_OK);
        written += ok;
    }
    assert(vireo_flush(db, 1) == VIREO_OK);
    uint64_t t1 = vireo_os_now_mono_us();
    free(recs);

    vireo_stats_t st;
    assert(vireo_get_stats(db, &st) == VIREO_OK);

    double write_sec = (double)(t1 - t0) / 1e6;
    if (run_archive_and_reopen) {
        printf("  Batch write %-11s : %.0f rec/s (%.2f ms total) | data=%llu B | logical=%llu B | amp=%.2fx | mem_peak=%zu B | fds=%u/%u | fsyncs=%llu\n",
               encrypted ? "encrypted" : "plaintext",
               (double)total_records / write_sec,
               (double)(t1 - t0) / 1e3,
               (unsigned long long)st.total_data_bytes,
               (unsigned long long)st.write_bytes,
               st.write_bytes > 0 ? (double)st.total_data_bytes / (double)st.write_bytes : 0.0,
               st.memory_peak_bytes,
               st.open_fds, st.open_fd_limit,
               (unsigned long long)st.fsync_count);
    }

    assert(vireo_close(db) == VIREO_OK);

    /* Reopen to measure recovery latency and get a cold page cache */
    uint64_t r0 = vireo_os_now_mono_us();
    assert(vireo_open(dir, &cfg, &db) == VIREO_OK);
    uint64_t r1 = vireo_os_now_mono_us();
    if (run_archive_and_reopen) {
        printf("  Reopen %-16s : %.2f ms\n",
               encrypted ? "(encrypted)" : "(plaintext)",
               (double)(r1 - r0) / 1e3);
    }

    vireo_query_t q;
    memset(&q, 0, sizeof(q));
    q.category = "audit";
    q.has_start_ts = 1; q.start_ts_ms = base_ts + 20000;
    q.has_end_ts = 1;   q.end_ts_ms = base_ts + 60000;
    q.device_id = "fw-03";
    q.limit = 200;

    vireo_result_t res;
    uint64_t q0 = vireo_os_now_mono_us();
    assert(vireo_query(db, &q, &res) == VIREO_OK);
    uint64_t q1 = vireo_os_now_mono_us();
    vireo_stats_t st_cold;
    assert(vireo_get_stats(db, &st_cold) == VIREO_OK);
    size_t cold_count = res.count;
    uint64_t cold_scanned = res.scanned_records;
    uint64_t cold_pruned = res.pruned_partitions;
    vireo_free_result(&res);

    uint64_t q2 = vireo_os_now_mono_us();
    assert(vireo_query(db, &q, &res) == VIREO_OK);
    uint64_t q3 = vireo_os_now_mono_us();
    vireo_stats_t st_hot;
    assert(vireo_get_stats(db, &st_hot) == VIREO_OK);
    vireo_free_result(&res);

    if (run_archive_and_reopen && !encrypted) {
        printf("  Query cold cache        : %.2f ms (matched=%zu scanned=%llu pruned=%llu hits=%llu misses=%llu)\n",
               (double)(q1 - q0) / 1e3, cold_count,
               (unsigned long long)cold_scanned, (unsigned long long)cold_pruned,
               (unsigned long long)st_cold.cache_hits, (unsigned long long)st_cold.cache_misses);
        printf("  Query hot cache         : %.2f ms (delta_hits=%llu delta_misses=%llu)\n",
               (double)(q3 - q2) / 1e3,
               (unsigned long long)(st_hot.cache_hits - st_cold.cache_hits),
               (unsigned long long)(st_hot.cache_misses - st_cold.cache_misses));
    } else if (!run_archive_and_reopen) {
        printf("  Query %-17s : cold=%.2f ms hot=%.2f ms (matched=%zu scanned=%llu pruned=%llu)\n",
               enable_field_index ? "(indexed)" : "(no-field-idx)",
               (double)(q1 - q0) / 1e3, (double)(q3 - q2) / 1e3,
               cold_count, (unsigned long long)cold_scanned, (unsigned long long)cold_pruned);
    }

    if (run_archive_and_reopen && !encrypted) {
        /* Cursor pagination benchmark (pages of 100 across full time window) */
        vireo_query_t pq;
        memset(&pq, 0, sizeof(pq));
        pq.category = "audit";
        pq.has_start_ts = 1; pq.start_ts_ms = base_ts;
        pq.has_end_ts = 1;   pq.end_ts_ms = base_ts + (int64_t)total_records * 10LL;
        pq.device_id = "fw-03";
        pq.limit = 100;

        uint64_t p0 = vireo_os_now_mono_us();
        size_t pages = 0, total_rows = 0;
        for (;;) {
            vireo_result_t pr;
            assert(vireo_query(db, &pq, &pr) == VIREO_OK);
            total_rows += pr.count;
            pages++;
            int more = pr.has_more;
            pq.use_cursor = 1;
            pq.cursor_part_id = pr.next_part_id;
            pq.cursor_offset = pr.next_offset;
            pq.cursor_seq = pr.next_seq;
            vireo_free_result(&pr);
            if (!more || pages > 100) break;
        }
        uint64_t p1 = vireo_os_now_mono_us();
        printf("  Cursor pagination (100) : %.2f ms total (%zu pages, %zu rows, %.2f ms/page)\n",
               (double)(p1 - p0) / 1e3, pages, total_rows,
               pages > 0 ? ((double)(p1 - p0) / 1e3) / (double)pages : 0.0);

        /* Archive compression ratio on sealed partition */
        vireo_partition_info_t parts[32];
        size_t pcount = 0;
        assert(vireo_list_partitions(db, parts, 32, &pcount) == VIREO_OK);
        for (size_t i = 0; i < pcount; i++) {
            if (parts[i].state == VIREO_PART_SEALED && parts[i].physical_bytes > 0) {
                uint64_t raw_bytes = parts[i].physical_bytes;
                uint64_t a0 = vireo_os_now_mono_us();
                assert(vireo_archive_partition(db, parts[i].id) == VIREO_OK);
                uint64_t a1 = vireo_os_now_mono_us();
                vireo_stats_t sta;
                assert(vireo_get_stats(db, &sta) == VIREO_OK);
                printf("  Archive compression     : %llu B -> %llu B (ratio=%.2fx, %.1f%% saved, %.2f ms)\n",
                       (unsigned long long)raw_bytes,
                       (unsigned long long)sta.total_archive_bytes,
                       sta.total_archive_bytes > 0 ? (double)raw_bytes / (double)sta.total_archive_bytes : 0.0,
                       raw_bytes > 0 ? (1.0 - (double)sta.total_archive_bytes / (double)raw_bytes) * 100.0 : 0.0,
                       (double)(a1 - a0) / 1e3);
                break;
            }
        }
    }

    assert(vireo_close(db) == VIREO_OK);
    rm_rf(dir);
}

/* ---------------- Short Concurrent Soak Test ---------------- */

typedef struct soak_ctx {
    vireo_db *db;
    atomic_int stop;
    atomic_int errors;
    atomic_uint_fast64_t writes;
    atomic_uint_fast64_t queries;
    atomic_uint_fast64_t maints;
} soak_ctx_t;

static void *soak_writer(void *arg) {
    soak_ctx_t *ctx = (soak_ctx_t *)arg;
    char devs[16][16];
    for (int i = 0; i < 16; i++) snprintf(devs[i], sizeof(devs[i]), "fw-%02d", i);
    const char *msg = "soak audit event; proto=UDP dst_port=53 action=ALLOW";
    int64_t base_ts = 1760000000000LL;
    size_t seq_i = 0;
    while (!atomic_load(&ctx->stop)) {
        vireo_record_t batch[16];
        for (int i = 0; i < 16; i++) {
            fill_audit_rec(&batch[i], seq_i++, base_ts, devs, msg);
        }
        size_t ok = 0;
        int err = vireo_insert_batch(ctx->db, batch, 16, NULL, &ok);
        if (err != VIREO_OK) {
            atomic_fetch_add(&ctx->errors, 1);
            break;
        }
        atomic_fetch_add(&ctx->writes, ok);
        struct timespec ts = {0, 2000000L}; /* 2 ms */
        nanosleep(&ts, NULL);
    }
    return NULL;
}

static void *soak_reader(void *arg) {
    soak_ctx_t *ctx = (soak_ctx_t *)arg;
    while (!atomic_load(&ctx->stop)) {
        vireo_result_t res;
        int err = vireo_query_recent(ctx->db, "audit", 50, &res);
        if (err != VIREO_OK) {
            atomic_fetch_add(&ctx->errors, 1);
            break;
        }
        vireo_free_result(&res);
        atomic_fetch_add(&ctx->queries, 1);
        struct timespec ts = {0, 3000000L}; /* 3 ms */
        nanosleep(&ts, NULL);
    }
    return NULL;
}

static void bench_concurrent_soak(const char *dir) {
    rm_rf(dir);
    vireo_config_t cfg;
    vireo_config_init(&cfg);
    cfg.sync_mode = VIREO_SYNC_BATCH;
    cfg.partition_max_records = 500;
    cfg.write_buffer_bytes = 64u * 1024u;
    cfg.max_memory_bytes = 8u * 1024u * 1024u;

    int fd_before = read_proc_fd_count();
    long rss_before = read_proc_rss_kb();

    vireo_db *db = NULL;
    assert(vireo_open(dir, &cfg, &db) == VIREO_OK);

    soak_ctx_t ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.db = db;
    atomic_init(&ctx.stop, 0);
    atomic_init(&ctx.errors, 0);
    atomic_init(&ctx.writes, 0);
    atomic_init(&ctx.queries, 0);
    atomic_init(&ctx.maints, 0);

    pthread_t wt, rt1, rt2;
    assert(pthread_create(&wt, NULL, soak_writer, &ctx) == 0);
    assert(pthread_create(&rt1, NULL, soak_reader, &ctx) == 0);
    assert(pthread_create(&rt2, NULL, soak_reader, &ctx) == 0);

    uint64_t t0 = vireo_os_now_mono_us();
    while (vireo_os_now_mono_us() - t0 < 1500000ULL) {
        struct timespec ts = {0, 150000000L}; /* 150 ms */
        nanosleep(&ts, NULL);
        if (vireo_run_maintenance(db) != VIREO_OK) {
            atomic_fetch_add(&ctx.errors, 1);
            break;
        }
        atomic_fetch_add(&ctx.maints, 1);
    }
    atomic_store(&ctx.stop, 1);
    pthread_join(wt, NULL);
    pthread_join(rt1, NULL);
    pthread_join(rt2, NULL);

    assert(vireo_flush(db, 1) == VIREO_OK);
    vireo_stats_t st;
    assert(vireo_get_stats(db, &st) == VIREO_OK);
    assert(atomic_load(&ctx.errors) == 0);
    assert(st.memory_used_bytes <= st.memory_limit_bytes);
    assert(st.open_fds <= st.open_fd_limit);

    assert(vireo_close(db) == VIREO_OK);
    int fd_after = read_proc_fd_count();
    long rss_after = read_proc_rss_kb();
    assert(fd_before < 0 || fd_after <= fd_before + 1);

    printf("  Soak (1.5s, 1W+2R+M)    : writes=%llu queries=%llu maints=%llu errors=%d mem_peak=%zu/%zu B fds=%u/%u proc_fd=%d->%d rss_kb=%ld->%ld\n",
           (unsigned long long)atomic_load(&ctx.writes),
           (unsigned long long)atomic_load(&ctx.queries),
           (unsigned long long)atomic_load(&ctx.maints),
           atomic_load(&ctx.errors),
           st.memory_peak_bytes, st.memory_limit_bytes,
           st.open_fds, st.open_fd_limit,
           fd_before, fd_after, rss_before, rss_after);

    rm_rf(dir);
}

static void bench_sparse_index_pruning(const char *dir, int enable_field_index) {
    rm_rf(dir);
    vireo_config_t cfg;
    vireo_config_init(&cfg);
    cfg.sync_mode = VIREO_SYNC_BATCH;
    cfg.partition_max_records = 500;
    cfg.write_buffer_bytes = 64u * 1024u;
    cfg.enable_field_index = enable_field_index;

    vireo_db *db = NULL;
    assert(vireo_open(dir, &cfg, &db) == VIREO_OK);

    char devs[16][16];
    for (int i = 0; i < 16; i++) snprintf(devs[i], sizeof(devs[i]), "fw-%02d", i);
    const char *msg = "sparse index audit log entry; proto=TCP dst_port=443 action=ALLOW";
    int64_t base_ts = 1760000000000LL;
    const size_t total = 10000;

    vireo_record_t batch[250];
    size_t idx = 0;
    while (idx < total) {
        size_t n = (total - idx) < 250 ? (total - idx) : 250;
        for (size_t i = 0; i < n; i++) {
            fill_audit_rec(&batch[i], idx + i, base_ts, devs, msg);
            if ((idx + i) >= 3500 && (idx + i) < 3505) {
                batch[i].device_id = "rare-vip";
            }
        }
        size_t ok = 0;
        assert(vireo_insert_batch(db, batch, n, NULL, &ok) == VIREO_OK && ok == n);
        idx += n;
    }
    assert(vireo_flush(db, 1) == VIREO_OK);

    vireo_query_t q;
    memset(&q, 0, sizeof(q));
    q.category = "audit";
    q.device_id = "rare-vip";
    q.limit = 50;

    uint64_t t0 = vireo_os_now_mono_us();
    vireo_result_t res;
    assert(vireo_query(db, &q, &res) == VIREO_OK);
    uint64_t t1 = vireo_os_now_mono_us();
    assert(res.count == 5);
    printf("  Sparse query (%s) : %.2f ms (matched=%zu scanned=%llu pruned=%llu)\n",
           enable_field_index ? "idx=1" : "idx=0",
           (double)(t1 - t0) / 1e3,
           res.count,
           (unsigned long long)res.scanned_records,
           (unsigned long long)res.pruned_partitions);
    vireo_free_result(&res);

    assert(vireo_close(db) == VIREO_OK);
    rm_rf(dir);
}

typedef struct ipc_bench_ctx {
    const char *sock;
    int id;
    int keep_alive;
    atomic_int_fast64_t *next_ts;
    atomic_int stop;
    atomic_int errors;
    atomic_uint_fast64_t inserts;
    atomic_uint_fast64_t selects;
    atomic_uint_fast64_t total_us;
} ipc_bench_ctx_t;

static void *ipc_bench_worker(void *arg) {
    ipc_bench_ctx_t *c = (ipc_bench_ctx_t *)arg;
    char dev[32];
    snprintf(dev, sizeof(dev), "ipc-w-%d", c->id);
    vireo_ipc_conn *conn = NULL;
    if (c->keep_alive) {
        if (vireo_ipc_connect(c->sock, 2000u, &conn) != VIREO_OK) {
            atomic_fetch_add(&c->errors, 1);
            return NULL;
        }
    }
    int64_t i = 0;
    while (!atomic_load(&c->stop)) {
        vireo_sql_result_t sres;
        uint64_t t0 = vireo_os_now_mono_us();
        int err;
        if ((i % 3) != 2) {
            vireo_sql_param_t p[3];
            memset(p, 0, sizeof(p));
            p[0].type = VIREO_SQL_PARAM_INT64;
            p[0].i64 = atomic_fetch_add(c->next_ts, 1);
            p[1].type = VIREO_SQL_PARAM_STRING; p[1].str = dev;
            p[2].type = VIREO_SQL_PARAM_STRING; p[2].str = "ipc bench payload";
            if (conn) {
                err = vireo_ipc_conn_sql(conn,
                                         "INSERT INTO audit (ts_ms, device_id, message) VALUES (?, ?, ?)",
                                         p, 3, &sres);
            } else {
                err = vireo_ipc_client_sql(c->sock,
                                           "INSERT INTO audit (ts_ms, device_id, message) VALUES (?, ?, ?)",
                                           p, 3, &sres);
            }
            if (err == VIREO_OK) atomic_fetch_add(&c->inserts, 1);
        } else {
            vireo_sql_param_t p;
            memset(&p, 0, sizeof(p));
            p.type = VIREO_SQL_PARAM_STRING;
            p.str = dev;
            if (conn) {
                err = vireo_ipc_conn_sql(conn,
                                         "SELECT * FROM audit WHERE device_id = ? ORDER BY ts_ms DESC LIMIT 5",
                                         &p, 1, &sres);
            } else {
                err = vireo_ipc_client_sql(c->sock,
                                           "SELECT * FROM audit WHERE device_id = ? ORDER BY ts_ms DESC LIMIT 5",
                                           &p, 1, &sres);
            }
            if (err == VIREO_OK) atomic_fetch_add(&c->selects, 1);
        }
        uint64_t dt = vireo_os_now_mono_us() - t0;
        atomic_fetch_add(&c->total_us, dt);
        vireo_sql_free_result(&sres);
        if (err != VIREO_OK) {
            fprintf(stderr, "ipc_bench_worker err=%d (%s) ka=%d id=%d iter=%lld\n",
                    err, vireo_strerror(err), c->keep_alive, c->id, (long long)i);
            atomic_fetch_add(&c->errors, 1);
            break;
        }
        i++;
    }
    if (conn) (void)vireo_ipc_close(conn);
    return NULL;
}

static void bench_ipc_sql_concurrent(const char *dir, const char *sock, int keep_alive) {
    rm_rf(dir);
    unlink(sock);

    int fd_before = read_proc_fd_count();

    vireo_config_t cfg;
    vireo_config_init(&cfg);
    cfg.sync_mode = VIREO_SYNC_BATCH;
    cfg.partition_max_records = 1000;
    vireo_db *db = NULL;
    assert(vireo_open(dir, &cfg, &db) == VIREO_OK);

    vireo_ipc_config_t icfg;
    memset(&icfg, 0, sizeof(icfg));
    icfg.socket_mode = 0600u;
    icfg.max_clients = 8u;
    icfg.restrict_uid = 1;
    icfg.allowed_uid = (uint32_t)getuid();
    icfg.max_msg_bytes = 65536u;

    vireo_ipc_server *srv = NULL;
    assert(vireo_ipc_server_start(db, sock, &icfg, &srv) == VIREO_OK);

    atomic_int_fast64_t next_ts;
    atomic_init(&next_ts, 1762300000000LL);
    ipc_bench_ctx_t ctxs[4];
    pthread_t ths[4];
    for (int i = 0; i < 4; i++) {
        memset(&ctxs[i], 0, sizeof(ctxs[i]));
        ctxs[i].sock = sock;
        ctxs[i].id = i;
        ctxs[i].keep_alive = keep_alive;
        ctxs[i].next_ts = &next_ts;
        atomic_init(&ctxs[i].stop, 0);
        atomic_init(&ctxs[i].errors, 0);
        atomic_init(&ctxs[i].inserts, 0);
        atomic_init(&ctxs[i].selects, 0);
        atomic_init(&ctxs[i].total_us, 0);
        assert(pthread_create(&ths[i], NULL, ipc_bench_worker, &ctxs[i]) == 0);
    }

    uint64_t t0 = vireo_os_now_mono_us();
    vireo_os_sleep_ms(1000);
    for (int i = 0; i < 4; i++) atomic_store(&ctxs[i].stop, 1);
    for (int i = 0; i < 4; i++) pthread_join(ths[i], NULL);
    uint64_t elapsed_us = vireo_os_now_mono_us() - t0;

    uint64_t ins = 0, sel = 0, sum_us = 0;
    int errs = 0;
    for (int i = 0; i < 4; i++) {
        ins += atomic_load(&ctxs[i].inserts);
        sel += atomic_load(&ctxs[i].selects);
        sum_us += atomic_load(&ctxs[i].total_us);
        errs += atomic_load(&ctxs[i].errors);
    }
    assert(errs == 0);
    uint64_t total_ops = ins + sel;
    double sec = (double)elapsed_us / 1e6;

    assert(vireo_ipc_server_stop(srv) == VIREO_OK);
    assert(vireo_close(db) == VIREO_OK);
    int fd_after = read_proc_fd_count();
    assert(fd_before < 0 || fd_after <= fd_before + 1);

    printf("  IPC SQL %-15s : %.0f ops/s (ins=%llu sel=%llu avg=%.1f us errors=%d proc_fd=%d->%d)\n",
           keep_alive ? "(4W keep-alive)" : "(4W short-conn)",
           sec > 0.0 ? (double)total_ops / sec : 0.0,
           (unsigned long long)ins,
           (unsigned long long)sel,
           total_ops > 0 ? (double)sum_us / (double)total_ops : 0.0,
           errs, fd_before, fd_after);

    unlink(sock);
    rm_rf(dir);
}

int main(void) {
    printf("VireoDB %s Benchmark & Soak Suite:\n", vireo_version());

    /* 1. Single-record write latency (avg & p99) */
    bench_single_writes("/tmp/vireo_bench_sfull", VIREO_SYNC_FULL, 200, "SYNC_FULL");
    bench_single_writes("/tmp/vireo_bench_sbatch", VIREO_SYNC_BATCH, 2000, "SYNC_BATCH");

    /* 2. Batch write throughput, reopen, cold/hot query, pagination, archive ratio */
    int64_t base_ts = 1760000000000LL;
    bench_batch_and_queries("/tmp/vireo_bench_plain", 0, 1, 10000, base_ts, 2000, 1);
    bench_batch_and_queries("/tmp/vireo_bench_enc",   1, 1, 10000, base_ts, 2000, 1);

    /* 3. Indexed vs unindexed scan comparison (uniform + sparse rare device) */
    bench_batch_and_queries("/tmp/vireo_bench_idx1", 0, 1, 10000, base_ts, 2000, 0);
    bench_batch_and_queries("/tmp/vireo_bench_idx0", 0, 0, 10000, base_ts, 2000, 0);
    bench_sparse_index_pruning("/tmp/vireo_bench_sp1", 1);
    bench_sparse_index_pruning("/tmp/vireo_bench_sp0", 0);

    /* 4. Concurrent writer + readers + maintenance soak check */
    bench_concurrent_soak("/tmp/vireo_bench_soak");

    /* 5. Concurrent AF_UNIX IPC SQL throughput check (short-conn vs keep-alive) */
    bench_ipc_sql_concurrent("/tmp/vireo_bench_ipc", "/tmp/vireo_bench_ipc.sock", 0);
    bench_ipc_sql_concurrent("/tmp/vireo_bench_ipc_ka", "/tmp/vireo_bench_ipc_ka.sock", 1);

    printf("Benchmark suite completed successfully.\n");
    return 0;
}
