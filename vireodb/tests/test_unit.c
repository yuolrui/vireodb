#include "vireodb.h"
#include "vireo_archive.h"
#include "vireo_cache.h"
#include "vireo_crc.h"
#include "vireo_index.h"
#include "vireo_mem.h"
#include "vireo_os.h"
#include "vireo_record.h"

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void test_crc_and_sha256(void) {
    const char *msg = "123456789";
    uint32_t crc = vireo_crc32(msg, strlen(msg));
    assert(crc == 0xCBF43926u);

    /* Known SHA-256("abc") */
    uint8_t digest[32];
    vireo_sha256("abc", 3, digest);
    const uint8_t expect[32] = {
        0xba,0x78,0x16,0xbf,0x8f,0x01,0xcf,0xea,0x41,0x41,0x40,0xde,0x5d,0xae,0x22,0x23,
        0xb0,0x03,0x61,0xa3,0x96,0x17,0x7a,0x9c,0xb4,0x10,0xff,0x61,0xf2,0x00,0x15,0xad
    };
    assert(memcmp(digest, expect, 32) == 0);
    printf("[PASS] test_crc_and_sha256\n");
}

static void test_record_codec_and_bounds(void) {
    vireo_kv_t kvs[3];
    memset(kvs, 0, sizeof(kvs));
    kvs[0].key = "port"; kvs[0].key_len = 4; kvs[0].type = VIREO_VAL_INT64; kvs[0].i64 = 8443;
    kvs[1].key = "latency"; kvs[1].key_len = 7; kvs[1].type = VIREO_VAL_DOUBLE; kvs[1].f64 = 12.5;
    const char *tag = "edge-gw";
    kvs[2].key = "tag"; kvs[2].key_len = 3; kvs[2].type = VIREO_VAL_STRING;
    kvs[2].data = (const uint8_t *)tag; kvs[2].data_len = (uint32_t)strlen(tag);

    const uint8_t raw_tlv[5] = { 0xAA, 0xBB, 0x01, 0x02, 0x03 };
    vireo_record_t in;
    memset(&in, 0, sizeof(in));
    in.category = "audit";
    in.level = VIREO_LOG_ERROR;
    in.event_type = 4201;
    in.device_id = "dev-99";
    in.src_ip = "192.168.1.10";
    in.dst_ip = "10.1.2.3";
    in.action = "DROP";
    in.policy = "p-sec";
    in.result = "blocked";
    in.user = "admin";
    in.session_id = "sess-1";
    in.request_id = "req-1";
    in.message = "binary\0safe message";
    in.message_len = 19;
    in.idempotency_key = 987654321ULL;
    in.extras = kvs;
    in.extra_count = 3;
    in.unknown_tlv = raw_tlv;
    in.unknown_tlv_len = sizeof(raw_tlv);

    uint8_t prev[32];
    memset(prev, 0x11, 32);
    uint8_t out_hash[32];
    uint8_t *enc = NULL;
    size_t enc_len = 0;
    int err = vireo_record_encode(&in, 77, 1700000000123LL, 65536, 1, prev, out_hash, &enc, &enc_len);
    assert(err == VIREO_OK);

    assert(vireo_record_verify_hash(enc, enc_len, prev) == VIREO_OK);

    vireo_record_t out;
    size_t consumed = 0;
    assert(vireo_record_decode(enc, enc_len, &out, &consumed) == VIREO_OK);
    assert(consumed == enc_len);
    assert(out.seq == 77);
    assert(out.ts_ms == 1700000000123LL);
    assert(out.event_type == 4201);
    assert(out.level == VIREO_LOG_ERROR);
    assert(strcmp(out.device_id, "dev-99") == 0);
    assert(out.message_len == 19);
    assert(memcmp(out.message, "binary\0safe message", 19) == 0);
    assert(out.extra_count == 3);
    assert(out.extras[0].i64 == 8443);
    assert(strcmp((const char *)out.extras[2].data, "edge-gw") == 0);
    assert(out.idempotency_key == 987654321ULL);
    assert(out.unknown_tlv_len == 5 && memcmp(out.unknown_tlv, raw_tlv, 5) == 0);
    assert(out.has_hash == 1 && memcmp(out.record_hash, out_hash, 32) == 0);
    vireo_record_free_decoded(&out);

    /* Truncated input */
    assert(vireo_record_decode(enc, enc_len - 3, &out, &consumed) == VIREO_ERR_CORRUPT);
    /* Corrupted byte -> checksum failure */
    enc[enc_len / 2] ^= 0xFFu;
    assert(vireo_record_decode(enc, enc_len, &out, &consumed) == VIREO_ERR_CHECKSUM);
    enc[enc_len / 2] ^= 0xFFu;

    /* Single-bit corruption in version field -> checksum failure (not version mismatch) */
    enc[4] ^= 0x01u;
    assert(vireo_record_decode(enc, enc_len, &out, &consumed) == VIREO_ERR_CHECKSUM);

    /* Intact future-version record with valid CRC -> VIREO_ERR_VERSION_MISMATCH */
    vireo_put_u16(enc + 4, (uint16_t)(VIREO_REC_VERSION + 1u));
    vireo_put_u32(enc + enc_len - 4u, vireo_crc32(enc, enc_len - 4u));
    assert(vireo_record_decode(enc, enc_len, &out, &consumed) == VIREO_ERR_VERSION_MISMATCH);
    free(enc);
    printf("[PASS] test_record_codec_and_bounds\n");
}

static void test_mem_limit_and_cache_lru(void) {
    vireo_mem_tracker_t mem;
    assert(vireo_mem_init(&mem, 1024) == VIREO_OK);
    void *a = vireo_mem_alloc(&mem, 600);
    assert(a != NULL);
    assert(vireo_mem_alloc(&mem, 600) == NULL); /* exceeds 1024 limit */
    vireo_mem_free(&mem, a, 600);
    assert(vireo_mem_used(&mem) == 0);

    vireo_cache_t cache;
    assert(vireo_cache_init(&cache, &mem, 500) == VIREO_OK);
    uint8_t d1[200], d2[200], d3[200];
    memset(d1, 1, sizeof(d1));
    memset(d2, 2, sizeof(d2));
    memset(d3, 3, sizeof(d3));

    vireo_cache_put(&cache, 1, 0, d1, sizeof(d1));
    vireo_cache_put(&cache, 1, 200, d2, sizeof(d2));
    uint8_t *got = NULL;
    size_t glen = 0;
    assert(vireo_cache_get(&cache, 1, 0, &got, &glen) == 1); /* touches (1,0) -> MRU */
    assert(glen == 200 && got[0] == 1);
    free(got);

    vireo_cache_put(&cache, 1, 400, d3, sizeof(d3)); /* evicts LRU (1,200) */
    assert(vireo_cache_get(&cache, 1, 200, &got, &glen) == 0);
    assert(vireo_cache_get(&cache, 1, 0, &got, &glen) == 1);
    free(got);

    uint64_t hits = 0, misses = 0;
    size_t used = 0;
    vireo_cache_stats(&cache, &hits, &misses, &used);
    assert(hits == 2 && misses == 1 && used == 400);

    vireo_cache_destroy(&cache);
    assert(vireo_mem_used(&mem) == 0);
    vireo_mem_destroy(&mem);
    printf("[PASS] test_mem_limit_and_cache_lru\n");
}

static void test_lz_roundtrip(void) {
    char sample[4096];
    for (size_t i = 0; i < sizeof(sample); i++) {
        sample[i] = (char)("WARN audit device=fw-01 action=DENY src=10.0.0.1 dst=8.8.8.8; "[i % 60]);
    }
    uint8_t *comp = NULL, *decomp = NULL;
    size_t clen = 0;
    assert(vireo_lz_compress((const uint8_t *)sample, sizeof(sample), &comp, &clen) == VIREO_OK);
    assert(clen < sizeof(sample));
    assert(vireo_lz_decompress(comp, clen, sizeof(sample), &decomp) == VIREO_OK);
    assert(memcmp(sample, decomp, sizeof(sample)) == 0);
    free(comp);
    free(decomp);
    printf("[PASS] test_lz_roundtrip (4096 -> %zu bytes)\n", clen);
}

static void test_path_safety_and_bloom(void) {
    assert(vireo_os_path_is_safe("/tmp/vireo_ok") == 1);
    assert(vireo_os_path_is_safe("../escape") == 0);
    assert(vireo_os_path_is_safe("/tmp/../etc") == 0);
    assert(vireo_os_validate_name("audit_01", 32) == VIREO_OK);
    assert(vireo_os_validate_name("../bad", 32) == VIREO_ERR_INVALID_ARG);
    assert(vireo_os_validate_name("bad/name", 32) == VIREO_ERR_INVALID_ARG);

    uint64_t b = 0;
    vireo_bloom_add_str(&b, "fw-01");
    vireo_bloom_add_str(&b, "gw-02");
    assert(vireo_bloom_may_contain_str(b, "fw-01") == 1);
    assert(vireo_bloom_may_contain_str(b, "gw-02") == 1);
    printf("[PASS] test_path_safety_and_bloom\n");
}

static void test_index_and_atomic_backup(void) {
    const char *idx_path = "/tmp/vireo_unit_test.idx";
    vireo_part_index_t idx;
    vireo_index_init(&idx, 42u);
    vireo_idx_entry_t e;
    memset(&e, 0, sizeof(e));
    e.block_offset = 64u;
    e.block_len = 256u;
    e.record_count = 3u;
    e.min_ts_ms = 1000;
    e.max_ts_ms = 3000;
    e.min_seq = 1u;
    e.max_seq = 3u;
    e.level_mask = 1u << VIREO_LOG_INFO;
    vireo_bloom_add_str(&e.device_bloom, "gw-1");
    assert(vireo_index_add(&idx, &e) == VIREO_OK);
    assert(vireo_index_save(idx_path, "/tmp", &idx, 0600u) == VIREO_OK);
    vireo_index_free(&idx);

    assert(vireo_index_load(idx_path, &idx) == VIREO_OK);
    assert(idx.part_id == 42u && idx.count == 1u);
    assert(vireo_bloom_may_contain_str(idx.entries[0].device_bloom, "gw-1") == 1);
    vireo_index_free(&idx);

    /* Bit-flip version byte -> VIREO_ERR_CHECKSUM */
    uint8_t *raw = NULL;
    size_t rlen = 0;
    assert(vireo_os_read_file_all(idx_path, &raw, &rlen, 65536u) == VIREO_OK);
    raw[4] ^= 0x02u;
    assert(vireo_os_atomic_write(idx_path, "/tmp", raw, rlen, 0600u, 0, 0) == VIREO_OK);
    assert(vireo_index_load(idx_path, &idx) == VIREO_ERR_CHECKSUM);

    /* Intact future version with valid CRC -> VIREO_ERR_VERSION_MISMATCH */
    vireo_put_u32(raw + 4, VIREO_IDX_VERSION + 1u);
    vireo_put_u32(raw + rlen - 4u, vireo_crc32(raw, rlen - 4u));
    assert(vireo_os_atomic_write(idx_path, "/tmp", raw, rlen, 0600u, 0, 0) == VIREO_OK);
    free(raw);
    assert(vireo_index_load(idx_path, &idx) == VIREO_ERR_VERSION_MISMATCH);
    (void)vireo_os_unlink(idx_path);

    /* Atomic write keep_backup creates valid .bak atomically */
    const char *ap = "/tmp/vireo_unit_atomic.txt";
    const char *bp = "/tmp/vireo_unit_atomic.txt.bak";
    assert(vireo_os_atomic_write(ap, "/tmp", "v1", 2u, 0600u, 1, 0) == VIREO_OK);
    assert(vireo_os_atomic_write(ap, "/tmp", "v2", 2u, 0600u, 1, 0) == VIREO_OK);
    uint8_t *buf = NULL;
    size_t blen = 0;
    assert(vireo_os_read_file_all(ap, &buf, &blen, 64u) == VIREO_OK);
    assert(blen == 2u && memcmp(buf, "v2", 2u) == 0);
    free(buf);
    assert(vireo_os_read_file_all(bp, &buf, &blen, 64u) == VIREO_OK);
    assert(blen == 2u && memcmp(buf, "v1", 2u) == 0);
    free(buf);
    (void)vireo_os_unlink(ap);
    (void)vireo_os_unlink(bp);
    printf("[PASS] test_index_and_atomic_backup\n");
}

static void test_log_file_rotation(void) {
    const char *lp = "/tmp/vireo_ut_self.log";
    const char *lp1 = "/tmp/vireo_ut_self.log.1";
    const char *lp2 = "/tmp/vireo_ut_self.log.2";
    const char *lp3 = "/tmp/vireo_ut_self.log.3";
    (void)vireo_os_unlink(lp);
    (void)vireo_os_unlink(lp1);
    (void)vireo_os_unlink(lp2);
    (void)vireo_os_unlink(lp3);

    vireo_logger_t lg;
    memset(&lg, 0, sizeof(lg));
    lg.level = VIREO_LOG_INFO;
    lg.log_fd = -1;
    lg.rate_window_ms = 0u;

    assert(vireo_log_open_file(&lg, "/tmp/../tmp/bad.log", 256u, 2u, 0600u) == VIREO_ERR_INVALID_ARG);
    assert(vireo_log_open_file(&lg, lp, 256u, 2u, 0600u) == VIREO_OK);

    for (int i = 0; i < 20; i++) {
        vireo_log_emit(&lg, VIREO_LOG_INFO, "rotation test message number=%02d payload=abcdefghijklmnopqrstuvwxyz", i);
    }
    vireo_log_close_file(&lg);

    assert(vireo_os_file_exists(lp));
    assert(vireo_os_file_exists(lp1));
    assert(vireo_os_file_exists(lp2));
    assert(!vireo_os_file_exists(lp3));

    uint64_t sz = 0;
    assert(vireo_os_file_size(lp, &sz) == VIREO_OK && sz > 0 && sz <= 256u);

    uint8_t *buf = NULL;
    size_t blen = 0;
    assert(vireo_os_read_file_all(lp, &buf, &blen, 1024u) == VIREO_OK);
    assert(strstr((const char *)buf, "[vireo][INFO]") != NULL);
    free(buf);

    (void)vireo_os_unlink(lp);
    (void)vireo_os_unlink(lp1);
    (void)vireo_os_unlink(lp2);
    printf("[PASS] test_log_file_rotation\n");
}

int main(void) {
    test_crc_and_sha256();
    test_record_codec_and_bounds();
    test_mem_limit_and_cache_lru();
    test_lz_roundtrip();
    test_path_safety_and_bloom();
    test_index_and_atomic_backup();
    test_log_file_rotation();
    printf("All unit tests passed.\n");
    return 0;
}
