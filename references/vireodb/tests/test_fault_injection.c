#define _POSIX_C_SOURCE 200809L

#include "vireodb.h"
#include "vireo_os.h"

#include <assert.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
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

int main(void) {
    test_corrupt_tail_and_wal_recovery();
    test_manifest_backup_and_corrupt_index_fallback();
    test_disk_full_delete_crash_clock_rollback_oom();
    printf("All fault injection tests passed.\n");
    return 0;
}
