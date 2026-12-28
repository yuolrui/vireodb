#define _POSIX_C_SOURCE 200809L

#include "vireodb.h"
#include "vireo_os.h"

#include <assert.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

static void rm_rf(const char *path) {
    char cmd[600];
    snprintf(cmd, sizeof(cmd), "rm -rf '%s'", path);
    int rc = system(cmd);
    (void)rc;
}

static void make_rec(vireo_record_t *r, const char *cat, int64_t ts, uint8_t lvl,
                     uint32_t evt, const char *dev, const char *msg, vireo_kv_t *kv) {
    memset(r, 0, sizeof(*r));
    r->category = cat;
    r->ts_ms = ts;
    r->level = lvl;
    r->event_type = evt;
    r->device_id = dev;
    r->src_ip = "10.0.0.1";
    r->dst_ip = "10.0.0.2";
    r->action = (evt % 2 == 0) ? "ALLOW" : "DENY";
    r->message = msg;
    if (kv) {
        r->extras = kv;
        r->extra_count = 1;
    }
}

static void test_crud_query_agg_cursor_recent(void) {
    const char *dir = "/tmp/vireo_int_basic";
    rm_rf(dir);

    vireo_config_t cfg;
    vireo_config_init(&cfg);
    cfg.open_flags = VIREO_OPEN_CREATE | VIREO_OPEN_HASH_CHAIN;
    cfg.sync_mode = VIREO_SYNC_BATCH;

    vireo_db *db = NULL;
    assert(vireo_open(dir, &cfg, &db) == VIREO_OK);

    int64_t base_ts = 1760000000000LL;
    vireo_record_t batch[40];
    vireo_kv_t kvs[40];
    char msgs[40][64];
    for (int i = 0; i < 40; i++) {
        kvs[i].key = "score";
        kvs[i].key_len = 5;
        kvs[i].type = VIREO_VAL_INT64;
        kvs[i].i64 = i * 10;
        snprintf(msgs[i], sizeof(msgs[i]), "event-%02d %s", i, (i % 5 == 0) ? "ALERT" : "normal");
        make_rec(&batch[i], (i < 30) ? "audit" : "events",
                 base_ts + (int64_t)i * 1000LL,
                 (uint8_t)(i % 4),
                 (uint32_t)(1000 + (i % 3)),
                 (i % 2 == 0) ? "fw-01" : "fw-02",
                 msgs[i], &kvs[i]);
    }
    vireo_batch_status_t st[40];
    size_t ok = 0;
    assert(vireo_insert_batch(db, batch, 40, st, &ok) == VIREO_OK);
    assert(ok == 40);

    /* Query time range + device + keyword + KV numeric range */
    vireo_query_t q;
    memset(&q, 0, sizeof(q));
    q.category = "audit";
    q.has_start_ts = 1; q.start_ts_ms = base_ts + 5000;
    q.has_end_ts = 1;   q.end_ts_ms = base_ts + 25000;
    q.device_id = "fw-01";
    q.keyword = "ALERT";
    q.kv_key = "score";
    q.kv_has_min_i64 = 1; q.kv_min_i64 = 100;
    q.kv_has_max_i64 = 1; q.kv_max_i64 = 250;
    q.order = VIREO_SORT_ASC;
    q.limit = 10;

    vireo_result_t res;
    assert(vireo_query(db, &q, &res) == VIREO_OK);
    assert(res.count == 2); /* i=10 and i=20 */
    assert(res.records[0].ts_ms == base_ts + 10000);
    assert(res.records[1].ts_ms == base_ts + 20000);
    vireo_free_result(&res);

    /* Recent N */
    assert(vireo_query_recent(db, "audit", 5, &res) == VIREO_OK);
    assert(res.count == 5);
    assert(res.records[0].seq > res.records[4].seq);
    vireo_free_result(&res);

    /* Cursor pagination (2 pages of 4) */
    memset(&q, 0, sizeof(q));
    q.category = "events";
    q.order = VIREO_SORT_ASC;
    q.limit = 4;
    assert(vireo_query(db, &q, &res) == VIREO_OK);
    assert(res.count == 4 && res.has_more == 1);
    uint64_t last_seq = res.next_seq;
    uint64_t last_pid = res.next_part_id;
    vireo_free_result(&res);

    q.use_cursor = 1;
    q.cursor_seq = last_seq;
    q.cursor_part_id = last_pid;
    assert(vireo_query(db, &q, &res) == VIREO_OK);
    assert(res.count == 4 && res.records[0].seq > last_seq);
    vireo_free_result(&res);

    /* Streaming cursor */
    vireo_cursor *cur = NULL;
    memset(&q, 0, sizeof(q));
    q.category = "audit";
    assert(vireo_cursor_open(db, &q, &cur) == VIREO_OK);
    int seen = 0;
    for (;;) {
        vireo_record_t r;
        int has = 0;
        assert(vireo_cursor_next(cur, &r, &has) == VIREO_OK);
        if (!has) break;
        seen++;
        free(r._arena);
    }
    assert(seen == 30);
    assert(vireo_cursor_close(cur) == VIREO_OK);

    /* Aggregation by device_id */
    vireo_agg_query_t aq;
    memset(&aq, 0, sizeof(aq));
    aq.filter.category = "audit";
    aq.group_by = VIREO_GROUP_DEVICE_ID;
    vireo_agg_result_t ares;
    assert(vireo_aggregate(db, &aq, &ares) == VIREO_OK);
    assert(ares.total_count == 30 && ares.count == 2);
    assert(ares.buckets[0].count == 15 && ares.buckets[1].count == 15);
    vireo_free_agg_result(&ares);

    /* Huge time bucket must not wrap signed or trigger UB */
    memset(&aq, 0, sizeof(aq));
    aq.filter.category = "audit";
    aq.group_by = VIREO_GROUP_TIME;
    aq.bucket_ms = UINT64_MAX;
    assert(vireo_aggregate(db, &aq, &ares) == VIREO_OK);
    assert(ares.total_count == 30 && ares.count == 1);
    vireo_free_agg_result(&ares);

    /* UINT64 KV > INT64_MAX must not wrap negative in int64 range filters */
    vireo_kv_t ukv;
    memset(&ukv, 0, sizeof(ukv));
    ukv.key = "bigu";
    ukv.key_len = 4;
    ukv.type = VIREO_VAL_UINT64;
    ukv.u64 = UINT64_MAX;
    vireo_record_t urec;
    make_rec(&urec, "metrics", base_ts + 50000LL, VIREO_LOG_INFO, 1999, "fw-99", "uint64 max test", &ukv);
    assert(vireo_insert(db, &urec) == VIREO_OK);
    assert(vireo_flush(db, 1) == VIREO_OK);

    memset(&q, 0, sizeof(q));
    q.category = "metrics";
    q.kv_key = "bigu";
    q.kv_has_max_i64 = 1;
    q.kv_max_i64 = -1;
    assert(vireo_query(db, &q, &res) == VIREO_OK);
    assert(res.count == 0);
    vireo_free_result(&res);

    /* Hash chain integrity check */
    uint64_t checked = 0, bad = 0;
    assert(vireo_verify_integrity(db, 0, &checked, &bad) == VIREO_OK);
    assert(checked == 41 && bad == 0);

    /* Reopen persistence check */
    assert(vireo_close(db) == VIREO_OK);
    assert(vireo_open(dir, &cfg, &db) == VIREO_OK);
    assert(vireo_query_recent(db, NULL, 100, &res) == VIREO_OK);
    assert(res.count == 41);
    vireo_free_result(&res);
    assert(vireo_close(db) == VIREO_OK);

    rm_rf(dir);
    printf("[PASS] test_crud_query_agg_cursor_recent\n");
}

static void test_roll_archive_index_rebuild_delete(void) {
    const char *dir = "/tmp/vireo_int_lifecycle";
    rm_rf(dir);

    vireo_config_t cfg;
    vireo_config_init(&cfg);
    cfg.partition_max_records = 10;
    cfg.sync_mode = VIREO_SYNC_BATCH;

    vireo_db *db = NULL;
    assert(vireo_open(dir, &cfg, &db) == VIREO_OK);

    int64_t base_ts = 1760000000000LL;
    for (int i = 0; i < 25; i++) {
        vireo_record_t r;
        make_rec(&r, "audit", base_ts + i * 1000LL, VIREO_LOG_INFO, 2001, "gw-1", "rolled payload data repeated repeated repeated", NULL);
        assert(vireo_insert(db, &r) == VIREO_OK);
    }
    assert(vireo_flush(db, 1) == VIREO_OK);

    vireo_partition_info_t parts[16];
    size_t pcnt = 0;
    assert(vireo_list_partitions(db, parts, 16, &pcnt) == VIREO_OK);
    assert(pcnt >= 3);

    uint64_t sealed_id = parts[0].id;
    assert(parts[0].state == VIREO_PART_SEALED);

    /* Archive sealed partition */
    assert(vireo_archive_partition(db, sealed_id) == VIREO_OK);

    /* Without include_archived, archived partition is pruned */
    vireo_query_t q;
    memset(&q, 0, sizeof(q));
    q.category = "audit";
    q.limit = 100;
    vireo_result_t res;
    assert(vireo_query(db, &q, &res) == VIREO_OK);
    assert(res.count == 15);
    vireo_free_result(&res);

    /* With include_archived, transparent decompression returns all 25 */
    q.include_archived = 1;
    assert(vireo_query(db, &q, &res) == VIREO_OK);
    assert(res.count == 25);
    vireo_free_result(&res);

    /* Rebuild index on sealed partition #2 */
    assert(vireo_rebuild_index(db, parts[1].id) == VIREO_OK);

    /* Delete archived partition */
    assert(vireo_delete_partition(db, sealed_id) == VIREO_OK);
    assert(vireo_query(db, &q, &res) == VIREO_OK);
    assert(res.count == 15);
    vireo_free_result(&res);

    /* Online backup & reopen */
    const char *bak_dir = "/tmp/vireo_int_backup";
    rm_rf(bak_dir);
    assert(vireo_backup(db, bak_dir) == VIREO_OK);
    assert(vireo_close(db) == VIREO_OK);

    vireo_db *db2 = NULL;
    assert(vireo_open(bak_dir, &cfg, &db2) == VIREO_OK);
    assert(vireo_query(db2, &q, &res) == VIREO_OK);
    assert(res.count == 15);
    vireo_free_result(&res);
    assert(vireo_close(db2) == VIREO_OK);

    rm_rf(dir);
    rm_rf(bak_dir);
    printf("[PASS] test_roll_archive_index_rebuild_delete\n");
}

typedef struct worker_arg {
    vireo_db *db;
    int tid;
    int count;
} worker_arg_t;

static void *writer_thread(void *arg) {
    worker_arg_t *w = (worker_arg_t *)arg;
    for (int i = 0; i < w->count; i++) {
        vireo_record_t r;
        char msg[64];
        snprintf(msg, sizeof(msg), "t%d-i%d", w->tid, i);
        make_rec(&r, "audit", 1760000100000LL + i, VIREO_LOG_INFO, 3000, "mt-dev", msg, NULL);
        int err = vireo_insert(w->db, &r);
        assert(err == VIREO_OK);
    }
    return NULL;
}

static void *reader_thread(void *arg) {
    worker_arg_t *w = (worker_arg_t *)arg;
    for (int i = 0; i < 20; i++) {
        vireo_result_t res;
        int err = vireo_query_recent(w->db, "audit", 10, &res);
        assert(err == VIREO_OK);
        vireo_free_result(&res);
    }
    return NULL;
}

static void test_multithread_and_multiproc_lock(void) {
    const char *dir = "/tmp/vireo_int_mt";
    rm_rf(dir);

    vireo_config_t cfg;
    vireo_config_init(&cfg);
    cfg.sync_mode = VIREO_SYNC_BUFFER;
    cfg.lock_timeout_ms = 200;

    vireo_db *db = NULL;
    assert(vireo_open(dir, &cfg, &db) == VIREO_OK);

    pthread_t tw[4], tr[2];
    worker_arg_t wa[4];
    for (int i = 0; i < 4; i++) {
        wa[i].db = db; wa[i].tid = i; wa[i].count = 50;
        assert(pthread_create(&tw[i], NULL, writer_thread, &wa[i]) == 0);
    }
    for (int i = 0; i < 2; i++) {
        assert(pthread_create(&tr[i], NULL, reader_thread, &wa[i]) == 0);
    }
    for (int i = 0; i < 4; i++) pthread_join(tw[i], NULL);
    for (int i = 0; i < 2; i++) pthread_join(tr[i], NULL);
    assert(vireo_flush(db, 1) == VIREO_OK);

    vireo_stats_t st;
    assert(vireo_get_stats(db, &st) == VIREO_OK);
    assert(st.write_count == 200);

    /* Multi-process write lock conflict test */
    pid_t pid = fork();
    assert(pid >= 0);
    if (pid == 0) {
        vireo_db *child_db = NULL;
        vireo_config_t ccfg = cfg;
        ccfg.lock_timeout_ms = 100;
        int cerr = vireo_open(dir, &ccfg, &child_db);
        _exit(cerr == VIREO_ERR_LOCK_TIMEOUT ? 0 : 1);
    }
    int wstatus = 0;
    assert(waitpid(pid, &wstatus, 0) == pid);
    assert(WIFEXITED(wstatus) && WEXITSTATUS(wstatus) == 0);

    assert(vireo_close(db) == VIREO_OK);
    rm_rf(dir);
    printf("[PASS] test_multithread_and_multiproc_lock\n");
}

static void test_bg_scheduler(void) {
    const char *dir = "/tmp/vireo_it_bg";
    rm_rf(dir);

    vireo_config_t cfg;
    vireo_config_init(&cfg);
    cfg.open_flags = VIREO_OPEN_CREATE;
    cfg.sync_mode = VIREO_SYNC_BATCH;
    cfg.flush_interval_ms = 30u;
    cfg.bg_maint_interval_ms = 40u;
    cfg.bg_auto_flush = 1;

    vireo_db *db = NULL;
    assert(vireo_open(dir, &cfg, &db) == VIREO_OK);

    vireo_record_t r;
    memset(&r, 0, sizeof(r));
    r.category = "audit";
    r.level = VIREO_LOG_INFO;
    r.event_type = 9001u;
    r.device_id = "bg-node";
    r.message = "auto-flush-me";
    assert(vireo_insert(db, &r) == VIREO_OK);

    /* Wait without calling vireo_flush() or vireo_run_maintenance() manually. */
    struct timespec nap = {0, 260000000L}; /* 260 ms */
    nanosleep(&nap, NULL);

    vireo_stats_t st;
    assert(vireo_get_stats(db, &st) == VIREO_OK);
    assert(st.batch_commits >= 1u);
    assert(st.maint_runs >= 1u);

    /* Pause background worker, let any in-flight tick settle, then ensure maint_runs stops advancing. */
    assert(vireo_set_bg_paused(db, 1) == VIREO_OK);
    int paused = 0;
    assert(vireo_get_bg_paused(db, &paused) == VIREO_OK && paused == 1);
    struct timespec settle = {0, 50000000L}; /* 50 ms */
    nanosleep(&settle, NULL);
    assert(vireo_get_stats(db, &st) == VIREO_OK);
    uint64_t runs_paused = st.maint_runs;
    struct timespec wait_paused = {0, 140000000L}; /* 140 ms */
    nanosleep(&wait_paused, NULL);
    assert(vireo_get_stats(db, &st) == VIREO_OK);
    assert(st.maint_runs == runs_paused);

    /* Resume and verify maintenance runs advance again. */
    assert(vireo_set_bg_paused(db, 0) == VIREO_OK);
    assert(vireo_get_bg_paused(db, &paused) == VIREO_OK && paused == 0);
    nanosleep(&wait_paused, NULL);
    assert(vireo_get_stats(db, &st) == VIREO_OK);
    assert(st.maint_runs > runs_paused);

    vireo_result_t res;
    assert(vireo_query_recent(db, "audit", 5, &res) == VIREO_OK);
    assert(res.count == 1u);
    vireo_free_result(&res);

    assert(vireo_close(db) == VIREO_OK);
    rm_rf(dir);
    printf("[PASS] test_bg_scheduler\n");
}

int main(void) {
    test_crud_query_agg_cursor_recent();
    test_roll_archive_index_rebuild_delete();
    test_multithread_and_multiproc_lock();
    test_bg_scheduler();
    printf("All integration tests passed.\n");
    return 0;
}
