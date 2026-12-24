#include "vireodb.h"
#include <stdio.h>
#include <string.h>

int main(void) {
    const char *db_path = "/tmp/vireodb_example";
    vireo_config_t cfg;
    vireo_config_init(&cfg);
    cfg.open_flags = VIREO_OPEN_CREATE | VIREO_OPEN_HASH_CHAIN;
    cfg.sync_mode = VIREO_SYNC_FULL;

    vireo_db *db = NULL;
    int err = vireo_open(db_path, &cfg, &db);
    if (err != VIREO_OK) {
        fprintf(stderr, "vireo_open failed: %s\n", vireo_strerror(err));
        return 1;
    }

    vireo_kv_t extras[1] = {
        { .key = "port", .key_len = 4, .type = VIREO_VAL_INT64, .i64 = 443 }
    };
    vireo_record_t rec;
    memset(&rec, 0, sizeof(rec));
    rec.category   = "audit";
    rec.level      = VIREO_LOG_WARN;
    rec.event_type = 1001;
    rec.device_id  = "fw-edge-01";
    rec.src_ip     = "10.0.0.12";
    rec.dst_ip     = "203.0.113.5";
    rec.action     = "DENY";
    rec.policy     = "block-outbound";
    rec.result     = "dropped";
    rec.user       = "svc-agent";
    rec.message    = "blocked suspicious TLS handshake";
    rec.extras     = extras;
    rec.extra_count = 1;

    uint64_t seq = 0;
    err = vireo_insert_ex(db, &rec, &seq);
    if (err != VIREO_OK) {
        fprintf(stderr, "insert failed: %s\n", vireo_strerror(err));
        vireo_close(db);
        return 1;
    }
    printf("Inserted record seq=%llu\n", (unsigned long long)seq);

    vireo_query_t q;
    memset(&q, 0, sizeof(q));
    q.category = "audit";
    q.device_id = "fw-edge-01";
    q.keyword = "TLS";
    q.order = VIREO_SORT_DESC;
    q.limit = 10;

    vireo_result_t res;
    err = vireo_query(db, &q, &res);
    if (err == VIREO_OK) {
        printf("Query returned %zu row(s) (scanned=%llu)\n",
               res.count, (unsigned long long)res.scanned_records);
        for (size_t i = 0; i < res.count; i++) {
            printf("  seq=%llu dev=%s action=%s msg=%s\n",
                   (unsigned long long)res.records[i].seq,
                   res.records[i].device_id ? res.records[i].device_id : "-",
                   res.records[i].action ? res.records[i].action : "-",
                   res.records[i].message ? res.records[i].message : "-");
        }
        vireo_free_result(&res);
    }

    uint64_t checked = 0, bad = 0;
    err = vireo_verify_integrity(db, 0, &checked, &bad);
    printf("Integrity check: err=%s checked=%llu bad=%llu\n",
           vireo_strerror(err), (unsigned long long)checked, (unsigned long long)bad);

    vireo_stats_t st;
    vireo_get_stats(db, &st);
    printf("Stats: writes=%llu partitions=%u mem=%zu/%zu\n",
           (unsigned long long)st.write_count, st.partition_count,
           st.memory_used_bytes, st.memory_limit_bytes);

    vireo_close(db);
    return 0;
}
