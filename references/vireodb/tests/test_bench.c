#define _POSIX_C_SOURCE 200809L

#include "vireodb.h"
#include "vireo_os.h"

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int main(void) {
    const char *dir = "/tmp/vireo_bench_db";
    char cmd[256];
    snprintf(cmd, sizeof(cmd), "rm -rf '%s'", dir);
    int rc = system(cmd);
    (void)rc;

    vireo_config_t cfg;
    vireo_config_init(&cfg);
    cfg.sync_mode = VIREO_SYNC_BATCH;
    cfg.write_buffer_bytes = 256u * 1024u;
    cfg.max_batch_records = 256u;

    vireo_db *db = NULL;
    assert(vireo_open(dir, &cfg, &db) == VIREO_OK);

    const size_t N = 10000;
    const size_t BATCH = 250;
    vireo_record_t *recs = (vireo_record_t *)calloc(BATCH, sizeof(*recs));
    char devs[16][16];
    for (int i = 0; i < 16; i++) snprintf(devs[i], sizeof(devs[i]), "fw-%02d", i);
    const char *msg = "firewall policy matched outbound session; src_port=54321 dst_port=443 proto=TCP bytes=1840";

    int64_t base_ts = 1760000000000LL;
    uint64_t t0 = vireo_os_now_mono_us();
    size_t written = 0;
    while (written < N) {
        size_t chunk = (N - written < BATCH) ? (N - written) : BATCH;
        for (size_t i = 0; i < chunk; i++) {
            size_t g = written + i;
            memset(&recs[i], 0, sizeof(recs[i]));
            recs[i].category = "audit";
            recs[i].ts_ms = base_ts + (int64_t)g * 10LL;
            recs[i].level = (uint8_t)(g % 5);
            recs[i].event_type = (uint32_t)(1000 + (g % 10));
            recs[i].device_id = devs[g % 16];
            recs[i].src_ip = "192.168.10.25";
            recs[i].dst_ip = "203.0.113.42";
            recs[i].action = (g % 3 == 0) ? "DENY" : "ALLOW";
            recs[i].policy = "edge-default";
            recs[i].user = "netops";
            recs[i].message = msg;
        }
        size_t ok = 0;
        assert(vireo_insert_batch(db, recs, chunk, NULL, &ok) == VIREO_OK);
        written += ok;
    }
    assert(vireo_flush(db, 1) == VIREO_OK);
    uint64_t t1 = vireo_os_now_mono_us();

    /* Time range + device filter query */
    vireo_query_t q;
    memset(&q, 0, sizeof(q));
    q.category = "audit";
    q.has_start_ts = 1; q.start_ts_ms = base_ts + 20000;
    q.has_end_ts = 1;   q.end_ts_ms = base_ts + 40000;
    q.device_id = "fw-03";
    q.limit = 200;

    vireo_result_t res;
    uint64_t q0 = vireo_os_now_mono_us();
    assert(vireo_query(db, &q, &res) == VIREO_OK);
    uint64_t q1 = vireo_os_now_mono_us();

    vireo_stats_t st;
    assert(vireo_get_stats(db, &st) == VIREO_OK);

    double write_sec = (double)(t1 - t0) / 1e6;
    double q_ms = (double)(q1 - q0) / 1e3;
    printf("VireoDB Benchmark (%zu realistic audit records):\n", N);
    printf("  Batch write throughput : %.0f rec/s (%.2f ms total)\n",
           (double)N / write_sec, (double)(t1 - t0) / 1e3);
    printf("  Filtered query latency : %.2f ms (matched=%zu scanned=%llu)\n",
           q_ms, res.count, (unsigned long long)res.scanned_records);
    printf("  Storage & memory       : data=%llu B, mem_peak=%zu B, fsyncs=%llu\n",
           (unsigned long long)st.total_data_bytes, st.memory_peak_bytes,
           (unsigned long long)st.fsync_count);

    vireo_free_result(&res);
    free(recs);
    assert(vireo_close(db) == VIREO_OK);

    /* Measure reopen recovery time */
    uint64_t r0 = vireo_os_now_mono_us();
    assert(vireo_open(dir, &cfg, &db) == VIREO_OK);
    uint64_t r1 = vireo_os_now_mono_us();
    printf("  Reopen latency         : %.2f ms\n", (double)(r1 - r0) / 1e3);
    assert(vireo_close(db) == VIREO_OK);

    rc = system(cmd);
    (void)rc;
    return 0;
}
