#define _POSIX_C_SOURCE 200809L

#include "vireodb.h"
#include "vireo_os.h"

#include <assert.h>
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/wait.h>
#include <unistd.h>

static void rm_rf(const char *path) {
    char cmd[600];
    snprintf(cmd, sizeof(cmd), "rm -rf '%s'", path);
    int rc = system(cmd);
    (void)rc;
}

static void insert_sample(vireo_db *db, int64_t ts, const char *msg) {
    vireo_record_t r;
    memset(&r, 0, sizeof(r));
    r.category = "audit";
    r.ts_ms = ts;
    r.level = VIREO_LOG_INFO;
    r.event_type = 500;
    r.device_id = "fi-dev";
    r.message = msg;
    assert(vireo_insert(db, &r) == VIREO_OK);
}

static void test_corrupt_tail_and_wal_recovery(void) {
    const char *dir = "/tmp/vireo_fi_wal";
    rm_rf(dir);

    vireo_config_t cfg;
    vireo_config_init(&cfg);
    cfg.sync_mode = VIREO_SYNC_FULL;

    vireo_db *db = NULL;
    assert(vireo_open(dir, &cfg, &db) == VIREO_OK);
    for (int i = 0; i < 5; i++) {
        insert_sample(db, 1760000000000LL + i * 1000, "committed record");
    }
    /* Inject partial data block fault */
    assert(vireo_test_set_fault(db, VIREO_FAULT_DATA_PARTIAL, 1, VIREO_ERR_IO) == VIREO_OK);
    vireo_record_t r;
    memset(&r, 0, sizeof(r));
    r.category = "audit";
    r.ts_ms = 1760000010000LL;
    r.level = VIREO_LOG_ERROR;
    r.event_type = 501;
    r.device_id = "fi-dev";
    r.message = "partial write victim";
    assert(vireo_insert(db, &r) == VIREO_ERR_IO);
    assert(vireo_close(db) == VIREO_OK);

    /* Append garbage bytes to WAL to simulate torn tail */
    char wal_path[512];
    snprintf(wal_path, sizeof(wal_path), "%s/wal/wal-0001.log", dir);
    int fd = open(wal_path, O_WRONLY | O_APPEND);
    if (fd >= 0) {
        const char junk[17] = "TORN_WAL_TAIL!!!!";
        assert(write(fd, junk, sizeof(junk)) == (ssize_t)sizeof(junk));
        close(fd);
    }

    /* Reopen must succeed, truncate corrupt tails, and keep committed records */
    assert(vireo_open(dir, &cfg, &db) == VIREO_OK);
    vireo_health_t h;
    assert(vireo_get_health(db, &h) == VIREO_OK);
    assert(h.degraded_corrupt == 1);

    vireo_result_t res;
    assert(vireo_query_recent(db, "audit", 20, &res) == VIREO_OK);
    assert(res.count >= 5); /* 5 committed + WAL-replayed committed tx */
    vireo_free_result(&res);
    assert(vireo_close(db) == VIREO_OK);

    rm_rf(dir);
    printf("[PASS] test_corrupt_tail_and_wal_recovery\n");
}

static void test_manifest_backup_and_corrupt_index_fallback(void) {
    const char *dir = "/tmp/vireo_fi_meta";
    rm_rf(dir);

    vireo_config_t cfg;
    vireo_config_init(&cfg);
    cfg.sync_mode = VIREO_SYNC_FULL;

    vireo_db *db = NULL;
    assert(vireo_open(dir, &cfg, &db) == VIREO_OK);
    insert_sample(db, 1760000000000LL, "first");
    insert_sample(db, 1760000001000LL, "second");
    assert(vireo_rotate(db, "audit") == VIREO_OK);
    assert(vireo_close(db) == VIREO_OK);

    /* Corrupt meta.json -> should recover from meta.json.bak */
    char mpath[512];
    snprintf(mpath, sizeof(mpath), "%s/meta.json", dir);
    int fd = open(mpath, O_WRONLY | O_TRUNC);
    assert(fd >= 0);
    assert(write(fd, "{corrupt json", 13) == 13);
    close(fd);

    /* Corrupt manifest/partitions.idx -> should recover from .bak or dir scan */
    char ipath[512];
    snprintf(ipath, sizeof(ipath), "%s/manifest/partitions.idx", dir);
    fd = open(ipath, O_WRONLY | O_TRUNC);
    assert(fd >= 0);
    assert(write(fd, "BAD!", 4) == 4);
    close(fd);

    /* Corrupt sidecar .idx file -> should degrade to sequential scan */
    char cmd[600];
    snprintf(cmd, sizeof(cmd), "for f in '%s'/data/audit/*.idx; do printf 'CORRUPT' > \"$f\"; done", dir);
    assert(system(cmd) == 0);

    assert(vireo_open(dir, &cfg, &db) == VIREO_OK);
    vireo_health_t h;
    assert(vireo_get_health(db, &h) == VIREO_OK);
    assert(h.degraded_corrupt == 1 && h.degraded_index == 1);

    vireo_result_t res;
    assert(vireo_query_recent(db, "audit", 10, &res) == VIREO_OK);
    assert(res.count == 2);
    vireo_free_result(&res);

    /* Rebuild index clears degraded_index */
    assert(vireo_rebuild_index(db, 0) == VIREO_OK);
    assert(vireo_get_health(db, &h) == VIREO_OK);
    assert(h.degraded_index == 0);
    assert(vireo_close(db) == VIREO_OK);

    rm_rf(dir);
    printf("[PASS] test_manifest_backup_and_corrupt_index_fallback\n");
}

static void test_disk_full_delete_crash_clock_rollback_oom(void) {
    const char *dir = "/tmp/vireo_fi_misc";
    rm_rf(dir);

    vireo_config_t cfg;
    vireo_config_init(&cfg);
    cfg.sync_mode = VIREO_SYNC_FULL;
    cfg.clock_rollback_margin_sec = 60;

    vireo_db *db = NULL;
    assert(vireo_open(dir, &cfg, &db) == VIREO_OK);
    insert_sample(db, 1760000500000LL, "before rollback");
    /* Trigger clock rollback warning (10 minutes backwards) */
    insert_sample(db, 1760000500000LL - 600000LL, "after rollback");
    vireo_stats_t st;
    assert(vireo_get_stats(db, &st) == VIREO_OK);
    assert(st.clock_rollback_warnings == 1);

    /* Simulate OOM fault */
    assert(vireo_test_set_fault(db, VIREO_FAULT_ALLOC_FAIL, 1, VIREO_ERR_NO_MEMORY) == VIREO_OK);
    vireo_record_t r;
    memset(&r, 0, sizeof(r));
    r.category = "audit";
    r.ts_ms = 1760000501000LL;
    r.message = "oom test";
    assert(vireo_insert(db, &r) == VIREO_ERR_NO_MEMORY);

    /* Rotate and simulate crash after PENDING_DELETE persisted */
    assert(vireo_rotate(db, "audit") == VIREO_OK);
    vireo_partition_info_t parts[4];
    size_t pcnt = 0;
    assert(vireo_list_partitions(db, parts, 4, &pcnt) == VIREO_OK);
    assert(pcnt == 1);
    assert(vireo_test_set_fault(db, VIREO_FAULT_DELETE_CRASH, 1, VIREO_ERR_IO) == VIREO_OK);
    assert(vireo_delete_partition(db, parts[0].id) == VIREO_ERR_IO);

    /* Disk full fault transitions DB to degraded read-only mode */
    assert(vireo_test_set_fault(db, VIREO_FAULT_DISK_FULL, 1, VIREO_ERR_DISK_FULL) == VIREO_OK);
    assert(vireo_insert(db, &r) == VIREO_ERR_DISK_FULL);
    vireo_health_t h;
    assert(vireo_get_health(db, &h) == VIREO_OK);
    assert(h.status == VIREO_HEALTH_CRITICAL && h.degraded_disk_full == 1 && h.read_only == 1);
    assert(vireo_close(db) == VIREO_OK);

    /* Reopen completes interrupted PENDING_DELETE cleanup */
    assert(vireo_open(dir, &cfg, &db) == VIREO_OK);
    assert(vireo_list_partitions(db, parts, 4, &pcnt) == VIREO_OK);
    assert(pcnt == 0);
    assert(vireo_close(db) == VIREO_OK);

    rm_rf(dir);
    printf("[PASS] test_disk_full_delete_crash_clock_rollback_oom\n");
}

static void test_batch_hash_chain_rollback(void) {
    const char *dir = "/tmp/vireo_fi_batch_hc";
    rm_rf(dir);

    vireo_config_t cfg;
    vireo_config_init(&cfg);
    cfg.open_flags |= VIREO_OPEN_HASH_CHAIN;
    cfg.sync_mode = VIREO_SYNC_BATCH;

    vireo_db *db = NULL;
    assert(vireo_open(dir, &cfg, &db) == VIREO_OK);

    /* Commit initial records */
    insert_sample(db, 1760000100000LL, "hc seed 1");
    insert_sample(db, 1760000101000LL, "hc seed 2");
    assert(vireo_flush(db, 1) == VIREO_OK);

    /* Batch of 3 records fails on flush -> all 3 statuses must report error and tail rolls back */
    vireo_record_t batch[3];
    vireo_batch_status_t st[3];
    memset(batch, 0, sizeof(batch));
    memset(st, 0, sizeof(st));
    for (int i = 0; i < 3; i++) {
        batch[i].category = "audit";
        batch[i].ts_ms = 1760000102000LL + i * 1000;
        batch[i].level = VIREO_LOG_INFO;
        batch[i].event_type = 510;
        batch[i].device_id = "fi-dev";
        batch[i].message = "batch victim";
    }
    size_t ok_cnt = 99;
    assert(vireo_test_set_fault(db, VIREO_FAULT_WAL_WRITE_FAIL, 1, VIREO_ERR_IO) == VIREO_OK);
    assert(vireo_insert_batch(db, batch, 3, st, &ok_cnt) == VIREO_ERR_IO);
    assert(ok_cnt == 0);
    for (int i = 0; i < 3; i++) {
        assert(st[i].err == VIREO_ERR_IO);
    }

    /* Subsequent writes after rollback must preserve hash-chain integrity */
    insert_sample(db, 1760000110000LL, "hc after rollback 1");
    insert_sample(db, 1760000111000LL, "hc after rollback 2");
    assert(vireo_flush(db, 1) == VIREO_OK);

    uint64_t checked = 0, bad = 0;
    assert(vireo_verify_integrity(db, 0, &checked, &bad) == VIREO_OK);
    assert(checked == 4 && bad == 0);
    assert(vireo_close(db) == VIREO_OK);

    rm_rf(dir);
    printf("[PASS] test_batch_hash_chain_rollback\n");
}

static void test_wal_replay_hash_chain_continuity(void) {
    const char *dir = "/tmp/vireo_fi_wal_hc";
    rm_rf(dir);

    vireo_config_t cfg;
    vireo_config_init(&cfg);
    cfg.open_flags |= VIREO_OPEN_HASH_CHAIN;
    cfg.sync_mode = VIREO_SYNC_FULL;

    vireo_db *db = NULL;
    assert(vireo_open(dir, &cfg, &db) == VIREO_OK);
    insert_sample(db, 1760000200000LL, "hc before crash 1");
    insert_sample(db, 1760000201000LL, "hc before crash 2");

    /* Committed WAL + partial data write */
    assert(vireo_test_set_fault(db, VIREO_FAULT_DATA_PARTIAL, 1, VIREO_ERR_IO) == VIREO_OK);
    vireo_record_t r;
    memset(&r, 0, sizeof(r));
    r.category = "audit";
    r.ts_ms = 1760000202000LL;
    r.level = VIREO_LOG_WARN;
    r.event_type = 520;
    r.device_id = "fi-dev";
    r.message = "hc replayed from wal";
    assert(vireo_insert(db, &r) == VIREO_ERR_IO);
    assert(vireo_close(db) == VIREO_OK);

    /* Reopen replays WAL record and must advance meta.last_hash */
    assert(vireo_open(dir, &cfg, &db) == VIREO_OK);
    insert_sample(db, 1760000203000LL, "hc after wal replay");

    uint64_t checked = 0, bad = 0;
    assert(vireo_verify_integrity(db, 0, &checked, &bad) == VIREO_OK);
    assert(checked == 4 && bad == 0);
    assert(vireo_close(db) == VIREO_OK);

    rm_rf(dir);
    printf("[PASS] test_wal_replay_hash_chain_continuity\n");
}

typedef struct {
    vireo_db *db;
    int do_maint;
    int failed;
} verify_race_ctx_t;

static void *verify_race_worker(void *arg) {
    verify_race_ctx_t *ctx = (verify_race_ctx_t *)arg;
    for (int i = 0; i < 8; i++) {
        if (ctx->do_maint) {
            if (vireo_run_maintenance(ctx->db) != VIREO_OK) {
                ctx->failed = 1;
                return NULL;
            }
        } else {
            uint64_t checked = 0, bad = 0;
            if (vireo_verify_integrity(ctx->db, 0, &checked, &bad) != VIREO_OK ||
                checked < 5 || bad != 0) {
                ctx->failed = 1;
                return NULL;
            }
        }
    }
    return NULL;
}

static void test_concurrent_verify_archived_and_maintenance(void) {
    const char *dir = "/tmp/vireo_fi_vfy_race";
    rm_rf(dir);

    vireo_config_t cfg;
    vireo_config_init(&cfg);
    cfg.sync_mode = VIREO_SYNC_FULL;
    cfg.open_flags |= VIREO_OPEN_HASH_CHAIN;

    vireo_db *db = NULL;
    assert(vireo_open(dir, &cfg, &db) == VIREO_OK);
    for (int i = 0; i < 5; i++) {
        insert_sample(db, 1760000300000LL + i * 1000, "archived verify race");
    }
    assert(vireo_rotate(db, "audit") == VIREO_OK);
    vireo_partition_info_t parts[4];
    size_t pcnt = 0;
    assert(vireo_list_partitions(db, parts, 4, &pcnt) == VIREO_OK);
    assert(pcnt == 1);
    assert(vireo_archive_partition(db, parts[0].id) == VIREO_OK);

    pthread_t th[3];
    verify_race_ctx_t ctx[3] = {
        { db, 0, 0 },
        { db, 0, 0 },
        { db, 1, 0 }
    };
    for (int i = 0; i < 3; i++) {
        assert(pthread_create(&th[i], NULL, verify_race_worker, &ctx[i]) == 0);
    }
    for (int i = 0; i < 3; i++) {
        assert(pthread_join(th[i], NULL) == 0);
        assert(ctx[i].failed == 0);
    }
    assert(vireo_close(db) == VIREO_OK);

    rm_rf(dir);
    printf("[PASS] test_concurrent_verify_archived_and_maintenance\n");
}

static void test_sigkill_crash_recovery(void) {
    const char *dir = "/tmp/vireo_fi_sigkill";
    rm_rf(dir);

    int fds[2];
    assert(pipe(fds) == 0);

    pid_t pid = fork();
    assert(pid >= 0);
    if (pid == 0) {
        close(fds[0]);
        vireo_config_t cfg;
        vireo_config_init(&cfg);
        cfg.sync_mode = VIREO_SYNC_FULL;
        cfg.open_flags = VIREO_OPEN_CREATE | VIREO_OPEN_HASH_CHAIN;
        cfg.partition_max_records = 10u;
        vireo_db *db = NULL;
        if (vireo_open(dir, &cfg, &db) != VIREO_OK) _exit(2);
        for (int i = 0; i < 20; i++) {
            vireo_record_t r;
            memset(&r, 0, sizeof(r));
            r.category = "audit";
            r.ts_ms = 1760000400000LL + i * 1000;
            r.level = VIREO_LOG_INFO;
            r.event_type = 600u;
            r.device_id = "sigkill-dev";
            r.message = "committed before sigkill";
            if (vireo_insert(db, &r) != VIREO_OK) _exit(3);
        }
        if (vireo_flush(db, 1) != VIREO_OK) _exit(4);
        char ready = 'R';
        ssize_t wn = write(fds[1], &ready, 1);
        (void)wn;
        close(fds[1]);
        /* Keep appending until abruptly killed with SIGKILL (no vireo_close). */
        for (int i = 20; ; i++) {
            vireo_record_t r;
            memset(&r, 0, sizeof(r));
            r.category = "audit";
            r.ts_ms = 1760000400000LL + i * 1000;
            r.level = VIREO_LOG_INFO;
            r.event_type = 601u;
            r.device_id = "sigkill-dev";
            r.message = "inflight write";
            (void)vireo_insert(db, &r);
        }
    }

    close(fds[1]);
    char ready = 0;
    assert(read(fds[0], &ready, 1) == 1 && ready == 'R');
    close(fds[0]);
    vireo_os_sleep_ms(5); /* allow some in-flight writes before hard kill */
    assert(kill(pid, SIGKILL) == 0);
    int wstatus = 0;
    assert(waitpid(pid, &wstatus, 0) == pid);
    assert(WIFSIGNALED(wstatus) && WTERMSIG(wstatus) == SIGKILL);

    /* Reopen and verify all 20 confirmed records survived and hash chain is intact. */
    vireo_config_t cfg;
    vireo_config_init(&cfg);
    cfg.open_flags = VIREO_OPEN_HASH_CHAIN;
    vireo_db *db = NULL;
    assert(vireo_open(dir, &cfg, &db) == VIREO_OK);

    vireo_query_t q;
    memset(&q, 0, sizeof(q));
    q.category = "audit";
    q.limit = 10000u;
    vireo_result_t res;
    assert(vireo_query(db, &q, &res) == VIREO_OK);
    assert(res.count >= 20u && res.skipped_corrupt == 0u);
    vireo_free_result(&res);

    uint64_t checked = 0, bad = 0;
    assert(vireo_verify_integrity(db, 0, &checked, &bad) == VIREO_OK);
    assert(checked >= 20u && bad == 0u);

    assert(vireo_close(db) == VIREO_OK);
    rm_rf(dir);
    printf("[PASS] test_sigkill_crash_recovery (recovered=%llu)\n", (unsigned long long)checked);
}

static void test_fd_exhaustion_graceful(void) {
    const char *dir = "/tmp/vireo_fi_emfile";
    const char *dir2 = "/tmp/vireo_fi_emfile2";
    rm_rf(dir);
    rm_rf(dir2);

    vireo_config_t cfg;
    vireo_config_init(&cfg);
    cfg.sync_mode = VIREO_SYNC_FULL;
    vireo_db *db = NULL;
    assert(vireo_open(dir, &cfg, &db) == VIREO_OK);
    for (int i = 0; i < 3; i++) {
        insert_sample(db, 1760000500000LL + i * 1000, "survives emfile");
    }
    assert(vireo_close(db) == VIREO_OK);

    pid_t pid = fork();
    assert(pid >= 0);
    if (pid == 0) {
        struct rlimit rl;
        if (getrlimit(RLIMIT_NOFILE, &rl) != 0) _exit(2);
        rlim_t target = rl.rlim_cur > 64u ? 64u : rl.rlim_cur;
        rl.rlim_cur = target;
        if (setrlimit(RLIMIT_NOFILE, &rl) != 0) _exit(3);

        int dummies[128];
        int ndum = 0;
        while (ndum < 128) {
            int fd = open("/dev/null", O_RDONLY);
            if (fd < 0) break;
            dummies[ndum++] = fd;
        }
        vireo_db *db2 = NULL;
        vireo_config_t c2;
        vireo_config_init(&c2);
        int oerr = vireo_open(dir2, &c2, &db2);
        for (int i = 0; i < ndum; i++) close(dummies[i]);
        if (oerr != VIREO_ERR_LIMIT_REACHED) _exit(4);
        _exit(0);
    }

    int wstatus = 0;
    assert(waitpid(pid, &wstatus, 0) == pid);
    assert(WIFEXITED(wstatus) && WEXITSTATUS(wstatus) == 0);

    assert(vireo_open(dir, &cfg, &db) == VIREO_OK);
    vireo_result_t res;
    assert(vireo_query_recent(db, "audit", 10, &res) == VIREO_OK);
    assert(res.count == 3u);
    vireo_free_result(&res);
    assert(vireo_close(db) == VIREO_OK);

    rm_rf(dir);
    rm_rf(dir2);
    printf("[PASS] test_fd_exhaustion_graceful (EMFILE -> VIREO_ERR_LIMIT_REACHED)\n");
}

int main(void) {
    test_corrupt_tail_and_wal_recovery();
    test_manifest_backup_and_corrupt_index_fallback();
    test_disk_full_delete_crash_clock_rollback_oom();
    test_batch_hash_chain_rollback();
    test_wal_replay_hash_chain_continuity();
    test_concurrent_verify_archived_and_maintenance();
    test_sigkill_crash_recovery();
    test_fd_exhaustion_graceful();
    printf("All fault injection tests passed.\n");
    return 0;
}
