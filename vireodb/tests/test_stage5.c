#define _POSIX_C_SOURCE 200809L

#include "vireodb.h"
#include "vireo_archive.h"
#include "vireo_crc.h"
#include "vireo_manifest.h"
#include "vireo_os.h"
#include "vireo_wal.h"

#include <assert.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

static void rm_tree(const char *path) {
    char cmd[512];
    snprintf(cmd, sizeof(cmd), "rm -rf %s", path);
    int ignored = system(cmd);
    (void)ignored;
}

static void test_version_and_errors(void) {
    assert(strcmp(vireo_version(), "0.3.0") == 0);
    assert(strstr(vireo_strerror(VIREO_ERR_AUTH_FAILED), "auth") != NULL);
    assert(vireo_error_class(VIREO_ERR_LIMIT_REACHED) == VIREO_ERR_CLASS_CALLER);
    assert(vireo_error_class(VIREO_ERR_LOCK_TIMEOUT) == VIREO_ERR_CLASS_RETRYABLE);
    assert(vireo_error_class(VIREO_ERR_CORRUPT) == VIREO_ERR_CLASS_FATAL);

    /* Ensure VIREO_OPEN_ENCRYPTED without a key fails explicitly. */
    vireo_config_t cfg;
    vireo_config_init(&cfg);
    cfg.open_flags = VIREO_OPEN_CREATE | VIREO_OPEN_ENCRYPTED;
    vireo_db *db = NULL;
    assert(vireo_open("/tmp/vireo_s5_enc_nokey", &cfg, &db) == VIREO_ERR_INVALID_ARG);
    printf("[PASS] version, error strings, encrypted open key-required guard\n");
}

static int file_contains_bytes(const char *path, const uint8_t *needle, size_t nlen) {
    FILE *fp = fopen(path, "rb");
    if (!fp) return 0;
    fseek(fp, 0, SEEK_END);
    long sz = ftell(fp);
    if (sz <= 0 || (size_t)sz < nlen) { fclose(fp); return 0; }
    fseek(fp, 0, SEEK_SET);
    uint8_t *buf = (uint8_t *)malloc((size_t)sz);
    if (!buf) { fclose(fp); return 0; }
    size_t got = fread(buf, 1, (size_t)sz, fp);
    fclose(fp);
    int found = 0;
    for (size_t i = 0; i + nlen <= got; i++) {
        if (memcmp(buf + i, needle, nlen) == 0) { found = 1; break; }
    }
    free(buf);
    return found;
}

static void test_encrypted_db_end_to_end(void) {
    const char *dir = "/tmp/vireo_s5_enc_db";
    rm_tree(dir);

    const char *secret_msg = "TOP_SECRET_AUDIT_MARKER_9876543210";
    vireo_key_t key;
    key.key_id = 7u;
    for (int i = 0; i < 32; i++) key.bytes[i] = (uint8_t)(0xA5u ^ (uint8_t)i);

    vireo_config_t cfg;
    vireo_config_init(&cfg);
    cfg.open_flags = VIREO_OPEN_CREATE | VIREO_OPEN_ENCRYPTED | VIREO_OPEN_HASH_CHAIN;
    cfg.sync_mode = VIREO_SYNC_FULL;
    cfg.has_encryption_key = 1;
    cfg.encryption_key = key;

    vireo_db *db = NULL;
    assert(vireo_open(dir, &cfg, &db) == VIREO_OK);
    for (int i = 0; i < 5; i++) {
        vireo_record_t r;
        memset(&r, 0, sizeof(r));
        r.category = "audit";
        r.level = VIREO_LOG_WARN;
        r.event_type = 9001u + (uint32_t)i;
        r.device_id = "enc-gw-01";
        r.action = "DENY";
        r.message = secret_msg;
        assert(vireo_insert(db, &r) == VIREO_OK);
    }
    assert(vireo_flush(db, 1) == VIREO_OK);

    vireo_partition_info_t parts[4];
    size_t pcnt = 0;
    assert(vireo_list_partitions(db, parts, 4, &pcnt) == VIREO_OK);
    assert(pcnt == 1);
    assert(vireo_close(db) == VIREO_OK);

    /* Confirm meta.json contains neither plaintext marker nor raw key bytes. */
    char meta_path[256];
    snprintf(meta_path, sizeof(meta_path), "%s/meta.json", dir);
    assert(!file_contains_bytes(meta_path, key.bytes, 32));
    assert(!file_contains_bytes(meta_path, (const uint8_t *)secret_msg, strlen(secret_msg)));

    /* Confirm no .vdb or wal-*.log file leaks plaintext marker or raw key bytes. */
    char cmd[512];
    snprintf(cmd, sizeof(cmd),
             "grep -rqa '%s' %s/data %s/wal", secret_msg, dir, dir);
    assert(system(cmd) != 0);

    /* Upgrade inspection reports encrypted=1 and key_id=7. */
    vireo_upgrade_report_t rep;
    assert(vireo_check_upgrade(dir, &rep) == VIREO_OK);
    assert(rep.is_encrypted == 1 && rep.enc_key_id == 7u && rep.compatible == 1);

    /* Reopen without encryption flag -> must fail auth. */
    vireo_config_t plain_cfg;
    vireo_config_init(&plain_cfg);
    plain_cfg.open_flags = 0;
    assert(vireo_open(dir, &plain_cfg, &db) == VIREO_ERR_AUTH_FAILED);

    /* Reopen with wrong key_id -> must fail auth. */
    vireo_config_t bad_cfg = cfg;
    bad_cfg.encryption_key.key_id = 8u;
    assert(vireo_open(dir, &bad_cfg, &db) == VIREO_ERR_AUTH_FAILED);

    /* Reopen with correct key -> transparent decrypt, query, rebuild index, verify hash chain. */
    assert(vireo_open(dir, &cfg, &db) == VIREO_OK);
    vireo_result_t res;
    assert(vireo_query_recent(db, "audit", 10, &res) == VIREO_OK);
    assert(res.count == 5);
    for (size_t i = 0; i < res.count; i++) {
        assert(strcmp(res.records[i].message, secret_msg) == 0);
    }
    vireo_free_result(&res);

    assert(vireo_rebuild_index(db, 0) == VIREO_OK);
    uint64_t checked = 0, bad = 0;
    assert(vireo_verify_integrity(db, 0, &checked, &bad) == VIREO_OK);
    assert(checked == 5 && bad == 0);
    assert(vireo_close(db) == VIREO_OK);

    rm_tree(dir);
    printf("[PASS] VireoGuard transparent block+WAL encryption, no-plaintext check, auth guards, hash chain\n");
}

static void test_vireo_guard_aead(void) {
    vireo_key_t key;
    key.key_id = 42u;
    for (int i = 0; i < 32; i++) key.bytes[i] = (uint8_t)(i + 1);

    uint8_t nonce[12] = {1,2,3,4,5,6,7,8,9,10,11,12};
    const uint8_t aad[] = "part=1;blk=0";
    const uint8_t plain[] = "sensitive firewall audit payload 10.0.0.5 -> DENY";

    uint8_t *cipher = NULL;
    size_t cipher_len = 0;
    assert(vireo_guard_encrypt(&key, nonce, aad, sizeof(aad) - 1u,
                               plain, sizeof(plain) - 1u, &cipher, &cipher_len) == VIREO_OK);
    assert(cipher != NULL && cipher_len == (sizeof(plain) - 1u) + 48u);

    uint8_t *dec = NULL;
    size_t dec_len = 0;
    assert(vireo_guard_decrypt(&key, cipher, cipher_len, aad, sizeof(aad) - 1u,
                               &dec, &dec_len) == VIREO_OK);
    assert(dec_len == sizeof(plain) - 1u);
    assert(memcmp(dec, plain, dec_len) == 0);
    free(dec);

    /* Tamper with ciphertext -> must fail auth */
    cipher[20] ^= 0x01u;
    assert(vireo_guard_decrypt(&key, cipher, cipher_len, aad, sizeof(aad) - 1u,
                               &dec, &dec_len) == VIREO_ERR_AUTH_FAILED);
    cipher[20] ^= 0x01u;

    /* Wrong AAD -> must fail auth */
    assert(vireo_guard_decrypt(&key, cipher, cipher_len, (const uint8_t *)"bad", 3u,
                               &dec, &dec_len) == VIREO_ERR_AUTH_FAILED);

    /* Wrong key_id -> must fail auth */
    vireo_key_t bad_key = key;
    bad_key.key_id = 99u;
    assert(vireo_guard_decrypt(&bad_key, cipher, cipher_len, aad, sizeof(aad) - 1u,
                               &dec, &dec_len) == VIREO_ERR_AUTH_FAILED);

    free(cipher);

    uint8_t mac[32];
    assert(vireo_guard_hmac_sha256(key.bytes, 32, plain, sizeof(plain) - 1u, mac) == VIREO_OK);
    vireo_guard_zeroize(key.bytes, sizeof(key.bytes));
    for (int i = 0; i < 32; i++) assert(key.bytes[i] == 0);

    printf("[PASS] VireoGuard ChaCha20+HMAC-SHA256 encrypt/decrypt/tamper/zeroize\n");
}

static void test_vireo_sync_and_upgrade(void) {
    const char *src_dir = "/tmp/vireo_s5_src";
    const char *dst_dir = "/tmp/vireo_s5_dst";
    const char *meta_bak = "/tmp/vireo_s5_meta_bak";
    const char *bundle = "/tmp/vireo_s5_delta.vsync";
    rm_tree(src_dir);
    rm_tree(dst_dir);
    rm_tree(meta_bak);
    unlink(bundle);

    vireo_config_t cfg;
    vireo_config_init(&cfg);
    cfg.open_flags = VIREO_OPEN_CREATE;
    cfg.sync_mode = VIREO_SYNC_BATCH;

    vireo_db *src = NULL;
    assert(vireo_open(src_dir, &cfg, &src) == VIREO_OK);
    for (int i = 1; i <= 10; i++) {
        char msg[64];
        snprintf(msg, sizeof(msg), "sync event #%d", i);
        vireo_record_t r;
        memset(&r, 0, sizeof(r));
        r.category = "audit";
        r.level = VIREO_LOG_INFO;
        r.event_type = 200u + (uint32_t)i;
        r.device_id = "gw-01";
        r.action = "ALLOW";
        r.message = msg;
        r.idempotency_key = (uint64_t)(1000 + i);
        assert(vireo_insert(src, &r) == VIREO_OK);
    }
    assert(vireo_flush(src, 1) == VIREO_OK);

    /* Backup metadata & check upgrade report */
    assert(vireo_backup_metadata(src, meta_bak) == VIREO_OK);
    vireo_upgrade_report_t rep;
    assert(vireo_check_upgrade(src_dir, &rep) == VIREO_OK);
    assert(rep.compatible == 1 && rep.needs_migration == 0);
    assert(rep.partition_count >= 1 && rep.corrupt_manifests == 0);

    /* Export delta bundle with seq > 3 */
    vireo_sync_stats_t st;
    assert(vireo_sync_export(src, "audit", 3, bundle, &st) == VIREO_OK);
    assert(st.exported == 7 && st.max_seq == 10);
    assert(vireo_sync_verify(bundle, &st) == VIREO_OK);
    assert(st.exported == 7 && st.max_seq == 10);
    assert(vireo_close(src) == VIREO_OK);

    /* Import into destination DB twice (second time must skip all duplicates) */
    vireo_db *dst = NULL;
    assert(vireo_open(dst_dir, &cfg, &dst) == VIREO_OK);
    assert(vireo_sync_import(dst, bundle, &st) == VIREO_OK);
    assert(st.imported == 7 && st.skipped_dup == 0 && st.failed == 0 && st.max_seq == 10);

    assert(vireo_sync_import(dst, bundle, &st) == VIREO_OK);
    assert(st.imported == 0 && st.skipped_dup == 7 && st.failed == 0 && st.max_seq == 10);
    assert(vireo_close(dst) == VIREO_OK);

    /* Corrupt bundle byte -> verify must reject with checksum error */
    FILE *fp = fopen(bundle, "r+b");
    assert(fp != NULL);
    fseek(fp, 70, SEEK_SET);
    int c = fgetc(fp);
    fseek(fp, 70, SEEK_SET);
    fputc(c ^ 0xFF, fp);
    fclose(fp);
    assert(vireo_sync_verify(bundle, &st) == VIREO_ERR_CHECKSUM);

    rm_tree(src_dir);
    rm_tree(dst_dir);
    rm_tree(meta_bak);
    unlink(bundle);
    printf("[PASS] VireoSync export/verify/idempotent import + Upgrade check & metadata backup\n");
}

static void test_vireo_ipc_uds(void) {
    const char *db_dir = "/tmp/vireo_s5_ipc_db";
    const char *sock = "/tmp/vireo_s5_ipc.sock";
    rm_tree(db_dir);
    unlink(sock);

    vireo_config_t cfg;
    vireo_config_init(&cfg);
    cfg.open_flags = VIREO_OPEN_CREATE;
    vireo_db *db = NULL;
    assert(vireo_open(db_dir, &cfg, &db) == VIREO_OK);

    vireo_ipc_config_t icfg;
    memset(&icfg, 0, sizeof(icfg));
    icfg.socket_mode = 0600u;
    icfg.max_clients = 4u;
    icfg.max_msg_bytes = 65536u;
    icfg.restrict_uid = 1;
    icfg.allowed_uid = (uint32_t)geteuid();

    vireo_ipc_server *srv = NULL;
    assert(vireo_ipc_server_start(db, sock, &icfg, &srv) == VIREO_OK);

    char ver[32] = {0};
    assert(vireo_ipc_client_ping(sock, ver, sizeof(ver)) == VIREO_OK);
    assert(strcmp(ver, "0.3.0") == 0);

    vireo_record_t r;
    memset(&r, 0, sizeof(r));
    r.category = "audit";
    r.level = VIREO_LOG_WARN;
    r.event_type = 501;
    r.device_id = "sensor-ipc";
    r.action = "DENY";
    r.message = "local ipc write test";
    uint64_t seq = 0;
    assert(vireo_ipc_client_insert(sock, &r, &seq) == VIREO_OK);
    assert(seq >= 1);

    vireo_result_t res;
    assert(vireo_ipc_client_query_recent(sock, "audit", 5, &res) == VIREO_OK);
    assert(res.count == 1);
    assert(strcmp(res.records[0].device_id, "sensor-ipc") == 0);
    assert(strcmp(res.records[0].message, "local ipc write test") == 0);
    vireo_free_result(&res);

    vireo_stats_t st;
    assert(vireo_ipc_client_stats(sock, &st) == VIREO_OK);
    assert(st.write_count == 1);

    vireo_health_t h;
    assert(vireo_ipc_client_health(sock, &h) == VIREO_OK);
    assert(h.status == VIREO_HEALTH_OK);

    /* Guard against self-recursive backup into db_dir or its subdirectory */
    assert(vireo_backup(db, db_dir) == VIREO_ERR_INVALID_ARG);
    assert(vireo_backup(db, "/tmp/vireo_s5_ipc_db/nested_bak") == VIREO_ERR_INVALID_ARG);

    assert(vireo_ipc_server_stop(srv) == VIREO_OK);

    /* Verify SO_PEERCRED UID rejection */
    icfg.allowed_uid = (uint32_t)geteuid() + 1u;
    assert(vireo_ipc_server_start(db, sock, &icfg, &srv) == VIREO_OK);
    assert(vireo_ipc_client_ping(sock, ver, sizeof(ver)) == VIREO_ERR_PERMISSION);
    assert(vireo_ipc_server_stop(srv) == VIREO_OK);

    /* Verify IPC_OP_QUERY_RECENT respects max_msg_bytes including the 4-byte status header */
    icfg.allowed_uid = (uint32_t)geteuid();
    icfg.max_msg_bytes = 256u;
    assert(vireo_ipc_server_start(db, sock, &icfg, &srv) == VIREO_OK);
    char bigmsg[120];
    memset(bigmsg, 'X', sizeof(bigmsg) - 1);
    bigmsg[sizeof(bigmsg) - 1] = '\0';
    r.message = bigmsg;
    for (int i = 0; i < 4; i++) {
        assert(vireo_insert(db, &r) == VIREO_OK);
    }
    assert(vireo_ipc_client_query_recent(sock, "audit", 4, &res) == VIREO_OK);
    assert(res.count >= 1 && res.count < 4);
    vireo_free_result(&res);
    assert(vireo_ipc_server_stop(srv) == VIREO_OK);

    assert(vireo_close(db) == VIREO_OK);
    rm_tree(db_dir);
    printf("[PASS] VireoIPC local AF_UNIX server/client + SO_PEERCRED UID guard\n");
}

static void test_rotate_key(void) {
    const char *dir = "/tmp/vireo_s5_rotate_db";
    rm_tree(dir);

    const char *secret_msg = "ROTATE_SECRET_PAYLOAD_1122334455";
    vireo_key_t old_key;
    old_key.key_id = 7u;
    for (int i = 0; i < 32; i++) old_key.bytes[i] = (uint8_t)(0x33u + (uint8_t)i);

    vireo_key_t new_key;
    new_key.key_id = 12u;
    for (int i = 0; i < 32; i++) new_key.bytes[i] = (uint8_t)(0xC9u ^ (uint8_t)i);

    vireo_config_t cfg;
    vireo_config_init(&cfg);
    cfg.open_flags = VIREO_OPEN_CREATE | VIREO_OPEN_ENCRYPTED | VIREO_OPEN_HASH_CHAIN;
    cfg.sync_mode = VIREO_SYNC_FULL;
    cfg.partition_max_records = 5u;
    cfg.has_encryption_key = 1;
    cfg.encryption_key = old_key;

    vireo_db *db = NULL;
    assert(vireo_open(dir, &cfg, &db) == VIREO_OK);

    /* Insert 12 records across 3 partitions (2 sealed + 1 active). */
    for (int i = 0; i < 12; i++) {
        char msg[128];
        snprintf(msg, sizeof(msg), "%s#%d", secret_msg, i);
        vireo_record_t r;
        memset(&r, 0, sizeof(r));
        r.category = "audit";
        r.level = VIREO_LOG_INFO;
        r.event_type = 3000u + (uint32_t)i;
        r.device_id = "rot-gw";
        r.action = "ALLOW";
        r.message = msg;
        assert(vireo_insert(db, &r) == VIREO_OK);
    }
    assert(vireo_flush(db, 1) == VIREO_OK);

    vireo_partition_info_t parts[8];
    size_t pcnt = 0;
    assert(vireo_list_partitions(db, parts, 8, &pcnt) == VIREO_OK);
    assert(pcnt >= 3);

    /* Archive the first sealed partition. */
    uint64_t archived_id = 0;
    for (size_t i = 0; i < pcnt; i++) {
        if (parts[i].state == VIREO_PART_SEALED) {
            archived_id = parts[i].id;
            break;
        }
    }
    assert(archived_id != 0);
    assert(vireo_archive_partition(db, archived_id) == VIREO_OK);

    /* Atomically rotate key from key_id=7 to key_id=12. */
    assert(vireo_rotate_key(db, &new_key) == VIREO_OK);

    /* Verify old WAL segment wal-0001.log was removed during rotation. */
    char old_wal[256];
    snprintf(old_wal, sizeof(old_wal), "%s/wal/wal-0001.log", dir);
    assert(access(old_wal, F_OK) != 0);

    /* Verify in-session query across active + sealed + archived returns all 12 rows. */
    vireo_query_t q;
    memset(&q, 0, sizeof(q));
    q.category = "audit";
    q.order = VIREO_SORT_ASC;
    q.limit = 32;
    q.include_archived = 1;
    vireo_result_t res;
    assert(vireo_query(db, &q, &res) == VIREO_OK);
    assert(res.count == 12);
    for (size_t i = 0; i < res.count; i++) {
        assert(strstr(res.records[i].message, secret_msg) != NULL);
    }
    vireo_free_result(&res);
    assert(vireo_close(db) == VIREO_OK);

    /* Confirm metadata records enc_key_id=12 and no raw key bytes leaked. */
    vireo_upgrade_report_t rep;
    assert(vireo_check_upgrade(dir, &rep) == VIREO_OK);
    assert(rep.is_encrypted == 1 && rep.enc_key_id == 12u);

    char meta_path[256];
    snprintf(meta_path, sizeof(meta_path), "%s/meta.json", dir);
    assert(!file_contains_bytes(meta_path, old_key.bytes, 32));
    assert(!file_contains_bytes(meta_path, new_key.bytes, 32));

    /* Confirm no plaintext marker leaked into data/, archive/, or wal/. */
    char cmd[512];
    snprintf(cmd, sizeof(cmd),
             "grep -rqa '%s' %s/data %s/archive %s/wal",
             secret_msg, dir, dir, dir);
    assert(system(cmd) != 0);

    /* Reopen with old key -> must be rejected. */
    assert(vireo_open(dir, &cfg, &db) == VIREO_ERR_AUTH_FAILED);

    /* Reopen with new key -> all 12 records readable and hash chain intact. */
    cfg.encryption_key = new_key;
    assert(vireo_open(dir, &cfg, &db) == VIREO_OK);
    assert(vireo_query(db, &q, &res) == VIREO_OK);
    assert(res.count == 12);
    for (size_t i = 0; i < res.count; i++) {
        char expected[128];
        snprintf(expected, sizeof(expected), "%s#%zu", secret_msg, i);
        assert(strcmp(res.records[i].message, expected) == 0);
    }
    vireo_free_result(&res);

    uint64_t checked = 0, bad = 0;
    assert(vireo_verify_integrity(db, 0, &checked, &bad) == VIREO_OK);
    assert(checked == 12 && bad == 0);
    assert(vireo_close(db) == VIREO_OK);

    /* Tamper with the archived .vza file and confirm verify_integrity detects it. */
    char tcmd[512];
    snprintf(tcmd, sizeof(tcmd),
             "python3 -c \"import glob; p=glob.glob('%s/archive/audit/*.vza')[0]; "
             "b=bytearray(open(p,'rb').read()); b[-1]^=0xFF; open(p,'wb').write(b)\"",
             dir);
    assert(system(tcmd) == 0);

    assert(vireo_open(dir, &cfg, &db) == VIREO_OK);
    checked = 0; bad = 0;
    assert(vireo_verify_integrity(db, 0, &checked, &bad) == VIREO_ERR_CHECKSUM);
    assert(bad >= 1);
    assert(vireo_close(db) == VIREO_OK);

    rm_tree(dir);
    printf("[PASS] VireoGuard atomic key rotation + archive integrity tamper detection\n");
}

typedef struct arch_reader_ctx {
    vireo_db *db;
    int ok;
} arch_reader_ctx_t;

static void *arch_reader_fn(void *arg) {
    arch_reader_ctx_t *ctx = (arch_reader_ctx_t *)arg;
    ctx->ok = 1;
    for (int iter = 0; iter < 10; iter++) {
        vireo_query_t q;
        memset(&q, 0, sizeof(q));
        q.category = "audit";
        q.include_archived = 1;
        q.limit = 32;
        vireo_result_t res;
        if (vireo_query(ctx->db, &q, &res) != VIREO_OK || res.count != 12) {
            ctx->ok = 0;
            vireo_free_result(&res);
            return NULL;
        }
        vireo_free_result(&res);
    }
    return NULL;
}

static void test_salvage_and_concurrent_archive_query(void) {
    const char *dir = "/tmp/vireo_s5_salvage_db";
    rm_tree(dir);

    vireo_config_t cfg;
    vireo_config_init(&cfg);
    cfg.open_flags = VIREO_OPEN_CREATE;
    cfg.sync_mode = VIREO_SYNC_FULL;
    cfg.partition_max_records = 5u;

    vireo_db *db = NULL;
    assert(vireo_open(dir, &cfg, &db) == VIREO_OK);
    for (int i = 0; i < 12; i++) {
        vireo_record_t r;
        memset(&r, 0, sizeof(r));
        r.category = "audit";
        r.level = VIREO_LOG_INFO;
        r.event_type = 4000u + (uint32_t)i;
        r.device_id = "slv-gw";
        r.action = "ALLOW";
        r.message = "salvageable event";
        assert(vireo_insert(db, &r) == VIREO_OK);
    }
    assert(vireo_flush(db, 1) == VIREO_OK);

    vireo_partition_info_t parts[8];
    size_t pcnt = 0;
    assert(vireo_list_partitions(db, parts, 8, &pcnt) == VIREO_OK);
    uint64_t arch_id = 0;
    for (size_t i = 0; i < pcnt; i++) {
        if (parts[i].state == VIREO_PART_SEALED) { arch_id = parts[i].id; break; }
    }
    assert(arch_id != 0);
    assert(vireo_archive_partition(db, arch_id) == VIREO_OK);

    /* Concurrent reads over archived partition must not collide on temp files. */
    pthread_t ths[4];
    arch_reader_ctx_t ctxs[4];
    for (int i = 0; i < 4; i++) {
        ctxs[i].db = db;
        ctxs[i].ok = 0;
        assert(pthread_create(&ths[i], NULL, arch_reader_fn, &ctxs[i]) == 0);
    }
    for (int i = 0; i < 4; i++) {
        pthread_join(ths[i], NULL);
        assert(ctxs[i].ok == 1);
    }
    assert(vireo_close(db) == VIREO_OK);

    /* Destroy meta.json and entire manifest/ tree, then salvage raw .vdb partitions. */
    char cmd[512];
    snprintf(cmd, sizeof(cmd), "rm -rf %s/meta.json %s/meta.json.bak %s/manifest", dir, dir, dir);
    assert(system(cmd) == 0);

    vireo_config_t scfg;
    vireo_config_init(&scfg);
    scfg.open_flags = VIREO_OPEN_READ_ONLY | VIREO_OPEN_SALVAGE_MODE;
    assert(vireo_open(dir, &scfg, &db) == VIREO_OK);

    vireo_health_t h;
    assert(vireo_get_health(db, &h) == VIREO_OK);
    assert(h.degraded_corrupt == 1);

    vireo_result_t res;
    assert(vireo_query_recent(db, "audit", 32, &res) == VIREO_OK);
    assert(res.count == 7); /* 12 total - 5 archived = 7 raw .vdb rows salvaged */
    vireo_free_result(&res);
    assert(vireo_close(db) == VIREO_OK);

    rm_tree(dir);
    printf("[PASS] Concurrent archived queries + SALVAGE mode raw .vdb recovery without manifest\n");
}

static void test_signed_sync_migrate_and_archive_guard(void) {
    const char *src_dir = "/tmp/vireo_s5_ss_src";
    const char *dst_dir = "/tmp/vireo_s5_ss_dst";
    const char *mig_bak = "/tmp/vireo_s5_mig_bak";
    const char *u_bundle = "/tmp/vireo_s5_unsigned.vsync";
    const char *s_bundle = "/tmp/vireo_s5_signed.vsync";
    const char *bad_vza = "/tmp/vireo_s5_bad.vza";
    const char *bad_out = "/tmp/vireo_s5_bad.out";
    rm_tree(src_dir);
    rm_tree(dst_dir);
    rm_tree(mig_bak);
    unlink(u_bundle);
    unlink(s_bundle);
    unlink(bad_vza);
    unlink(bad_out);

    vireo_config_t cfg;
    vireo_config_init(&cfg);
    cfg.open_flags = VIREO_OPEN_CREATE;
    cfg.sync_mode = VIREO_SYNC_FULL;

    vireo_db *src = NULL;
    assert(vireo_open(src_dir, &cfg, &src) == VIREO_OK);
    for (int i = 1; i <= 4; i++) {
        vireo_record_t r;
        memset(&r, 0, sizeof(r));
        r.category = "audit";
        r.level = VIREO_LOG_WARN;
        r.event_type = 800u + (uint32_t)i;
        r.device_id = "edge-sig-01";
        r.action = "DENY";
        r.message = "signed sync event";
        r.idempotency_key = (uint64_t)(5000 + i);
        assert(vireo_insert(src, &r) == VIREO_OK);
    }
    assert(vireo_flush(src, 1) == VIREO_OK);

    vireo_key_t skey;
    skey.key_id = 55u;
    for (int i = 0; i < 32; i++) skey.bytes[i] = (uint8_t)(0x5Au ^ (uint8_t)(i * 3));

    vireo_sync_stats_t st;
    assert(vireo_sync_export(src, "audit", 0, u_bundle, &st) == VIREO_OK);
    assert(st.is_signed == 0 && st.sign_key_id == 0u);
    assert(vireo_sync_export_signed(src, "audit", 0, s_bundle, &skey, &st) == VIREO_OK);
    assert(st.exported == 4 && st.is_signed == 1 && st.sign_key_id == 55u);
    assert(vireo_close(src) == VIREO_OK);

    /* Strict verification rules: no unsigned downgrade, no missing/wrong key bypass. */
    assert(vireo_sync_verify_signed(s_bundle, &skey, &st) == VIREO_OK);
    assert(st.is_signed == 1 && st.sign_key_id == 55u && st.exported == 4);
    assert(vireo_sync_verify(s_bundle, &st) == VIREO_ERR_AUTH_FAILED);
    assert(vireo_sync_verify_signed(u_bundle, &skey, &st) == VIREO_ERR_AUTH_FAILED);

    vireo_key_t wrong_id = skey;
    wrong_id.key_id = 56u;
    assert(vireo_sync_verify_signed(s_bundle, &wrong_id, &st) == VIREO_ERR_AUTH_FAILED);

    vireo_key_t wrong_bytes = skey;
    wrong_bytes.bytes[0] ^= 0x01u;
    assert(vireo_sync_verify_signed(s_bundle, &wrong_bytes, &st) == VIREO_ERR_AUTH_FAILED);

    /* Import signed bundle idempotently. */
    vireo_db *dst = NULL;
    assert(vireo_open(dst_dir, &cfg, &dst) == VIREO_OK);
    assert(vireo_sync_import_signed(dst, s_bundle, &skey, &st) == VIREO_OK);
    assert(st.imported == 4 && st.skipped_dup == 0 && st.is_signed == 1 && st.sign_key_id == 55u);
    assert(vireo_sync_import_signed(dst, s_bundle, &skey, &st) == VIREO_OK);
    assert(st.imported == 0 && st.skipped_dup == 4);
    assert(vireo_close(dst) == VIREO_OK);

    /* Tamper with payload byte inside signed bundle -> rejected with AUTH_FAILED. */
    FILE *fp = fopen(s_bundle, "r+b");
    assert(fp != NULL);
    fseek(fp, 72, SEEK_SET);
    int ch = fgetc(fp);
    fseek(fp, 72, SEEK_SET);
    fputc(ch ^ 0x40, fp);
    fclose(fp);
    assert(vireo_sync_verify_signed(s_bundle, &skey, &st) == VIREO_ERR_AUTH_FAILED);

    /* Backup-safe migration: refuse nested backup dir, succeed on v1 DB, refuse future v99. */
    vireo_upgrade_report_t rep;
    char nested_bak[256];
    snprintf(nested_bak, sizeof(nested_bak), "%s/nested_bak", src_dir);
    assert(vireo_migrate_db(src_dir, nested_bak, &rep) == VIREO_ERR_INVALID_ARG);
    assert(vireo_migrate_db(src_dir, mig_bak, &rep) == VIREO_OK);
    assert(rep.compatible == 1 && rep.db_format_version == VIREO_FORMAT_VERSION);
    char bak_meta[256];
    snprintf(bak_meta, sizeof(bak_meta), "%s/meta.json", mig_bak);
    assert(access(bak_meta, F_OK) == 0);

    vireo_db_meta_t future_meta;
    int used_bak = 0;
    assert(vireo_meta_load(src_dir, &future_meta, &used_bak) == VIREO_OK);
    future_meta.format_version = 99u;
    assert(vireo_meta_save(src_dir, &future_meta, 0600u, 0) == VIREO_OK);
    assert(vireo_migrate_db(src_dir, mig_bak, &rep) == VIREO_ERR_VERSION_MISMATCH);
    assert(rep.db_format_version == 99u);

    /* Crafted stored .vza archive with mismatched orig_len != comp_len must fail safely. */
    uint8_t fake_arch[64 + 8];
    memset(fake_arch, 0, sizeof(fake_arch));
    vireo_put_u32(fake_arch + 0, 0x415A5256u);  /* "VRZA" LE */
    vireo_put_u32(fake_arch + 4, 1u);           /* format version 1 */
    vireo_put_u32(fake_arch + 8, 1u);           /* flags = stored/uncompressed */
    vireo_put_u64(fake_arch + 16, 128u);        /* orig_len (lied: larger than comp_len) */
    vireo_put_u64(fake_arch + 24, 8u);          /* comp_len */
    uint32_t body_crc = vireo_crc32(fake_arch + 64, 8u);
    vireo_put_u32(fake_arch + 32, body_crc);
    vireo_put_u32(fake_arch + 36, body_crc);
    vireo_put_u32(fake_arch + 60, vireo_crc32(fake_arch, 60u));
    FILE *afp = fopen(bad_vza, "wb");
    assert(afp != NULL);
    assert(fwrite(fake_arch, 1, sizeof(fake_arch), afp) == sizeof(fake_arch));
    fclose(afp);
    assert(vireo_archive_decompress_file(bad_vza, bad_out, 0600u) == VIREO_ERR_ARCHIVE);

    rm_tree(src_dir);
    rm_tree(dst_dir);
    rm_tree(mig_bak);
    unlink(u_bundle);
    unlink(s_bundle);
    unlink(bad_vza);
    unlink(bad_out);
    printf("[PASS] Signed VireoSync v2, backup-safe migrate_db, and crafted stored .vza rejection\n");
}

typedef struct {
    const char *sock_path;
    int ready;
    pthread_mutex_t mu;
    pthread_cond_t cv;
} mock_ipc_ctx_t;

static void *mock_ipc_bad_count_server(void *arg) {
    mock_ipc_ctx_t *ctx = (mock_ipc_ctx_t *)arg;
    int lfd = socket(AF_UNIX, SOCK_STREAM, 0);
    assert(lfd >= 0);
    unlink(ctx->sock_path);
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", ctx->sock_path);
    assert(bind(lfd, (struct sockaddr *)&addr, sizeof(addr)) == 0);
    assert(listen(lfd, 1) == 0);
    pthread_mutex_lock(&ctx->mu);
    ctx->ready = 1;
    pthread_cond_signal(&ctx->cv);
    pthread_mutex_unlock(&ctx->mu);

    int cfd = accept(lfd, NULL, NULL);
    if (cfd >= 0) {
        uint8_t req_hdr[16];
        size_t got = 0;
        while (got < sizeof(req_hdr)) {
            ssize_t n = recv(cfd, req_hdr + got, sizeof(req_hdr) - got, 0);
            if (n <= 0) break;
            got += (size_t)n;
        }
        uint32_t rlen = got == 16 ? vireo_get_u32(req_hdr + 8) : 0;
        uint8_t discard[64];
        while (rlen > 0) {
            size_t chunk = rlen < sizeof(discard) ? rlen : sizeof(discard);
            ssize_t n = recv(cfd, discard, chunk, 0);
            if (n <= 0) break;
            rlen -= (uint32_t)n;
        }
        /* Reply with status=OK (0) and crafted count=0xFFFFFFFF */
        uint8_t body[8];
        vireo_put_u32(body + 0, 0u);
        vireo_put_u32(body + 4, 0xFFFFFFFFu);
        uint8_t hdr[16];
        vireo_put_u32(hdr + 0, 0x43504956u);
        vireo_put_u16(hdr + 4, 1u);
        vireo_put_u16(hdr + 6, 3u);
        vireo_put_u32(hdr + 8, (uint32_t)sizeof(body));
        vireo_put_u32(hdr + 12, vireo_crc32(body, sizeof(body)));
        ssize_t s1 = send(cfd, hdr, sizeof(hdr), MSG_NOSIGNAL);
        ssize_t s2 = send(cfd, body, sizeof(body), MSG_NOSIGNAL);
        (void)s1; (void)s2;
        close(cfd);
    }
    close(lfd);
    unlink(ctx->sock_path);
    return NULL;
}

static void test_hardening_guards(void) {
    /* 1. Archive header version bit-flip must return VIREO_ERR_CHECKSUM */
    const char *bad_vza = "/tmp/vireo_s5_hdrflip.vza";
    const char *bad_out = "/tmp/vireo_s5_hdrflip.vdb";
    uint8_t arch[72];
    memset(arch, 0, sizeof(arch));
    vireo_put_u32(arch + 0, VIREO_ARCH_MAGIC);
    vireo_put_u32(arch + 4, VIREO_ARCH_VERSION);
    vireo_put_u32(arch + 16, 1u);
    vireo_put_u64(arch + 24, 8u);
    vireo_put_u64(arch + 32, 8u);
    uint32_t bcrc = vireo_crc32(arch + 64, 8u);
    vireo_put_u32(arch + 20, bcrc);
    vireo_put_u32(arch + 56, bcrc);
    /* Corrupt version byte after computing CRC -> checksum error */
    vireo_put_u32(arch + 60, vireo_crc32(arch, 60u));
    arch[4] ^= 0x40u;
    FILE *fp = fopen(bad_vza, "wb");
    assert(fp != NULL);
    assert(fwrite(arch, 1, sizeof(arch), fp) == sizeof(arch));
    fclose(fp);
    assert(vireo_archive_decompress_file(bad_vza, bad_out, 0600u) == VIREO_ERR_CHECKSUM);
    unlink(bad_vza);
    unlink(bad_out);

    /* 2. WAL recovery must ignore stray wal-0001.log.tmp files */
    const char *wdir = "/tmp/vireo_s5_wal_tmp";
    rm_tree(wdir);
    assert(vireo_os_mkdir_p("/tmp/vireo_s5_wal_tmp/wal", 0700u) == VIREO_OK);
    const char *stray = "/tmp/vireo_s5_wal_tmp/wal/wal-0001.log.tmp";
    fp = fopen(stray, "wb");
    assert(fp != NULL);
    assert(fwrite("NOT_A_WAL_SEG", 1, 13, fp) == 13);
    fclose(fp);
    const char *stray_plus = "/tmp/vireo_s5_wal_tmp/wal/wal-+1.log";
    fp = fopen(stray_plus, "wb");
    assert(fp != NULL);
    assert(fwrite("BAD_SIGN_SEG", 1, 12, fp) == 12);
    fclose(fp);
    const char *stray_space = "/tmp/vireo_s5_wal_tmp/wal/wal- 1.log";
    fp = fopen(stray_space, "wb");
    assert(fp != NULL);
    assert(fwrite("BAD_SPACE_SEG", 1, 13, fp) == 13);
    fclose(fp);
    vireo_wal_record_t *wrecs = NULL;
    size_t wcnt = 0;
    uint64_t max_tx = 0, wal_corrupt = 0;
    uint32_t max_seg = 0;
    assert(vireo_wal_recover(wdir, 0, 1, NULL, &wrecs, &wcnt, &max_tx, &wal_corrupt, &max_seg) == VIREO_OK);
    assert(wcnt == 0 && wal_corrupt == 0);
    vireo_wal_free_records(wrecs, wcnt);
    uint64_t stray_sz = 0;
    assert(vireo_os_file_size(stray, &stray_sz) == VIREO_OK && stray_sz == 13u);
    assert(vireo_os_file_size(stray_plus, &stray_sz) == VIREO_OK && stray_sz == 12u);
    assert(vireo_os_file_size(stray_space, &stray_sz) == VIREO_OK && stray_sz == 13u);
    rm_tree(wdir);

    /* 3. vireo_backup_metadata must reject nested path inside DB root */
    const char *dbdir = "/tmp/vireo_s5_meta_nest";
    const char *nested = "/tmp/vireo_s5_meta_nest/meta_bak_inside";
    rm_tree(dbdir);
    vireo_config_t cfg;
    vireo_config_init(&cfg);
    vireo_db *db = NULL;
    assert(vireo_open(dbdir, &cfg, &db) == VIREO_OK);
    assert(vireo_backup_metadata(db, nested) == VIREO_ERR_INVALID_ARG);
    assert(vireo_backup_metadata(db, dbdir) == VIREO_ERR_INVALID_ARG);
    assert(vireo_close(db) == VIREO_OK);
    rm_tree(dbdir);

    /* 4. IPC client rejects unsafe path traversal and crafted huge record count */
    vireo_result_t res;
    assert(vireo_ipc_client_query_recent("/tmp/../tmp/bad.sock", "audit", 5, &res) == VIREO_ERR_INVALID_ARG);

    const char *msock = "/tmp/vireo_s5_badcnt.sock";
    mock_ipc_ctx_t ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.sock_path = msock;
    pthread_mutex_init(&ctx.mu, NULL);
    pthread_cond_init(&ctx.cv, NULL);
    pthread_t th;
    assert(pthread_create(&th, NULL, mock_ipc_bad_count_server, &ctx) == 0);
    pthread_mutex_lock(&ctx.mu);
    while (!ctx.ready) pthread_cond_wait(&ctx.cv, &ctx.mu);
    pthread_mutex_unlock(&ctx.mu);

    assert(vireo_ipc_client_query_recent(msock, "audit", 5, &res) == VIREO_ERR_CORRUPT);
    assert(pthread_join(th, NULL) == 0);
    pthread_cond_destroy(&ctx.cv);
    pthread_mutex_destroy(&ctx.mu);

    /* 5. Sync dedup across archived partitions + read-only import fast-fail */
    const char *s_src = "/tmp/vireo_s5_archsync_src";
    const char *s_dst = "/tmp/vireo_s5_archsync_dst";
    const char *s_bnd = "/tmp/vireo_s5_archsync.vsync";
    rm_tree(s_src);
    rm_tree(s_dst);
    unlink(s_bnd);
    vireo_config_t scfg;
    vireo_config_init(&scfg);
    scfg.sync_mode = VIREO_SYNC_FULL;
    vireo_db *sdb = NULL, *ddb = NULL;
    assert(vireo_open(s_src, &scfg, &sdb) == VIREO_OK);
    for (int i = 0; i < 3; i++) {
        vireo_record_t r;
        memset(&r, 0, sizeof(r));
        r.category = "audit";
        r.ts_ms = 1761000000000LL + i * 1000;
        r.level = VIREO_LOG_INFO;
        r.event_type = 888;
        r.device_id = "sync-arch";
        r.idempotency_key = 9001u + (uint64_t)i;
        r.message = "archived dedup test";
        assert(vireo_insert(sdb, &r) == VIREO_OK);
    }
    assert(vireo_rotate(sdb, "audit") == VIREO_OK);
    vireo_partition_info_t pi[4];
    size_t picnt = 0;
    assert(vireo_list_partitions(sdb, pi, 4, &picnt) == VIREO_OK && picnt == 1);
    assert(vireo_archive_partition(sdb, pi[0].id) == VIREO_OK);
    vireo_sync_stats_t sst;
    assert(vireo_sync_export(sdb, "audit", 0, s_bnd, &sst) == VIREO_OK);
    assert(sst.exported == 3u);
    assert(vireo_close(sdb) == VIREO_OK);

    assert(vireo_open(s_dst, &scfg, &ddb) == VIREO_OK);
    assert(vireo_sync_import(ddb, s_bnd, &sst) == VIREO_OK);
    assert(sst.imported == 3u && sst.skipped_dup == 0u);
    assert(vireo_rotate(ddb, "audit") == VIREO_OK);
    assert(vireo_list_partitions(ddb, pi, 4, &picnt) == VIREO_OK && picnt == 1);
    assert(vireo_archive_partition(ddb, pi[0].id) == VIREO_OK);
    assert(vireo_sync_import(ddb, s_bnd, &sst) == VIREO_OK);
    assert(sst.imported == 0u && sst.skipped_dup == 3u);
    assert(vireo_close(ddb) == VIREO_OK);

    vireo_config_t rocfg;
    vireo_config_init(&rocfg);
    rocfg.open_flags = VIREO_OPEN_READ_ONLY;
    assert(vireo_open(s_dst, &rocfg, &ddb) == VIREO_OK);
    assert(vireo_sync_import(ddb, s_bnd, &sst) == VIREO_ERR_READ_ONLY);
    assert(vireo_close(ddb) == VIREO_OK);
    rm_tree(s_src);
    rm_tree(s_dst);
    unlink(s_bnd);

    /* 6. Manifest fallback ignores pXXXXXX.json.tmp and refuses .bak fallback on future version */
    const char *mdir = "/tmp/vireo_s5_mf_guard";
    rm_tree(mdir);
    assert(vireo_os_mkdir_p("/tmp/vireo_s5_mf_guard/manifest/partitions", 0700u) == VIREO_OK);
    fp = fopen("/tmp/vireo_s5_mf_guard/manifest/partitions/p000099.json.tmp", "wb");
    assert(fp != NULL);
    fputs("{}", fp);
    fclose(fp);
    vireo_part_meta_t pm;
    memset(&pm, 0, sizeof(pm));
    pm.id = 1u;
    snprintf(pm.category, sizeof(pm.category), "audit");
    pm.format_version = VIREO_FORMAT_VERSION;
    pm.state = VIREO_PART_SEALED;
    assert(vireo_part_meta_save(mdir, &pm, 0600u, 0) == VIREO_OK);
    uint64_t *mids = NULL;
    size_t mcnt = 0;
    int ub = 0;
    assert(vireo_manifest_idx_load(mdir, &mids, &mcnt, &ub) == VIREO_OK);
    assert(mcnt == 1u && mids[0] == 1u);
    free(mids);

    /* Save a valid backup first, then overwrite p000001.json with valid-CRC future version 99 */
    assert(vireo_part_meta_save(mdir, &pm, 0600u, 0) == VIREO_OK);
    char body[256];
    int bl = snprintf(body, sizeof(body),
                      "{\n  \"id\": 1,\n  \"category\": \"audit\",\n  \"format_version\": 99");
    uint32_t mcrc = vireo_crc32(body, (size_t)bl);
    char full[320];
    int fl = snprintf(full, sizeof(full), "%s,\n  \"crc32\": %u\n}\n", body, mcrc);
    assert(vireo_os_atomic_write("/tmp/vireo_s5_mf_guard/manifest/partitions/p000001.json",
                                 NULL, full, (size_t)fl, 0600u, 0, 0) == VIREO_OK);
    assert(vireo_part_meta_load(mdir, 1u, &pm, &ub) == VIREO_ERR_VERSION_MISMATCH);
    rm_tree(mdir);

    /* 7. Symlinked non-existent nested backup rejected & busy archive preserves .vdb */
    const char *bdir = "/tmp/vireo_s5_bk_guard";
    const char *blink = "/tmp/vireo_s5_bk_link";
    rm_tree(bdir);
    unlink(blink);
    vireo_config_t bcfg;
    vireo_config_init(&bcfg);
    bcfg.open_flags = VIREO_OPEN_CREATE;
    vireo_db *bdb = NULL;
    assert(vireo_open(bdir, &bcfg, &bdb) == VIREO_OK);
    vireo_record_t brec;
    memset(&brec, 0, sizeof(brec));
    brec.category = "audit";
    brec.message = "backup-guard";
    assert(vireo_insert(bdb, &brec) == VIREO_OK);
    assert(vireo_rotate(bdb, "audit") == VIREO_OK);
    assert(symlink(bdir, blink) == 0);
    assert(vireo_backup(bdb, "/tmp/vireo_s5_bk_link/new_sub/bak") == VIREO_ERR_INVALID_ARG);
    assert(vireo_backup_metadata(bdb, "/tmp/vireo_s5_bk_link/new_meta_sub/bak") == VIREO_ERR_INVALID_ARG);
    vireo_upgrade_report_t up_rep;
    assert(vireo_migrate_db(bdir, "/tmp/vireo_s5_bk_link/new_mig_sub/bak", &up_rep) == VIREO_ERR_INVALID_ARG);
    vireo_partition_info_t bpi[4];
    size_t bpicnt = 0;
    assert(vireo_list_partitions(bdb, bpi, 4, &bpicnt) == VIREO_OK && bpicnt == 1);
    vireo_query_t bq;
    memset(&bq, 0, sizeof(bq));
    bq.category = "audit";
    vireo_cursor *bcur = NULL;
    assert(vireo_cursor_open(bdb, &bq, &bcur) == VIREO_OK);
    assert(vireo_archive_partition(bdb, bpi[0].id) == VIREO_ERR_LOCK_BUSY);
    assert(vireo_cursor_close(bcur) == VIREO_OK);
    assert(vireo_archive_partition(bdb, bpi[0].id) == VIREO_OK);
    assert(vireo_close(bdb) == VIREO_OK);
    unlink(blink);
    rm_tree(bdir);

    printf("[PASS] Hardening guards (archive CRC order, WAL strict names, nested backup/meta/migrate, IPC bounds, sync/manifest, archive busy)\n");
}

static void test_rekey_crash_recovery(void) {
    const char *dir = "/tmp/vireo_s5_rekey_crash";
    const char *jpath = "/tmp/vireo_s5_rekey_crash/manifest/rekey.journal";
    rm_tree(dir);

    vireo_key_t k1, k2;
    k1.key_id = 1u;
    k2.key_id = 2u;
    for (int i = 0; i < 32; i++) {
        k1.bytes[i] = (uint8_t)(0x11u + (uint8_t)i);
        k2.bytes[i] = (uint8_t)(0xA5u ^ (uint8_t)i);
    }

    vireo_config_t cfg;
    vireo_config_init(&cfg);
    cfg.open_flags = VIREO_OPEN_CREATE | VIREO_OPEN_ENCRYPTED | VIREO_OPEN_HASH_CHAIN;
    cfg.sync_mode = VIREO_SYNC_FULL;
    cfg.partition_max_records = 4u;
    cfg.has_encryption_key = 1;
    cfg.encryption_key = k1;

    vireo_db *db = NULL;
    assert(vireo_open(dir, &cfg, &db) == VIREO_OK);
    for (int i = 0; i < 10; i++) {
        char msg[64];
        snprintf(msg, sizeof(msg), "rekey-crash-msg-%d", i);
        vireo_record_t r;
        memset(&r, 0, sizeof(r));
        r.category = "audit";
        r.level = VIREO_LOG_INFO;
        r.event_type = 4100u + (uint32_t)i;
        r.device_id = "rk-gw";
        r.message = msg;
        assert(vireo_insert(db, &r) == VIREO_OK);
    }
    assert(vireo_flush(db, 1) == VIREO_OK);

    vireo_partition_info_t parts[8];
    size_t pcnt = 0;
    assert(vireo_list_partitions(db, parts, 8, &pcnt) == VIREO_OK && pcnt == 3);
    assert(vireo_archive_partition(db, parts[0].id) == VIREO_OK);

    /* Simulate crash after renaming the first partition, leaving journal + remaining staged files. */
    assert(vireo_test_set_fault(db, VIREO_FAULT_REKEY_CRASH, 1u, VIREO_ERR_IO) == VIREO_OK);
    assert(vireo_rotate_key(db, &k2) == VIREO_ERR_IO);
    assert(access(jpath, F_OK) == 0);
    assert(vireo_close(db) == VIREO_OK);

    /* Read-only open must refuse to read a mid-rotation DB until RW recovery completes. */
    vireo_config_t rocfg = cfg;
    rocfg.open_flags = VIREO_OPEN_READ_ONLY | VIREO_OPEN_ENCRYPTED;
    rocfg.encryption_key = k2;
    assert(vireo_open(dir, &rocfg, &db) == VIREO_ERR_BAD_STATE);

    /* RW open with old key rolls forward journal cleanly, then rejects old key_id. */
    vireo_config_t oldcfg = cfg;
    oldcfg.open_flags = VIREO_OPEN_ENCRYPTED;
    oldcfg.encryption_key = k1;
    assert(vireo_open(dir, &oldcfg, &db) == VIREO_ERR_AUTH_FAILED);
    assert(access(jpath, F_OK) != 0);

    /* RW open with new key succeeds with all 10 records intact across archived/sealed/active. */
    vireo_config_t newcfg = cfg;
    newcfg.open_flags = VIREO_OPEN_ENCRYPTED;
    newcfg.encryption_key = k2;
    assert(vireo_open(dir, &newcfg, &db) == VIREO_OK);

    vireo_query_t q;
    memset(&q, 0, sizeof(q));
    q.category = "audit";
    q.include_archived = 1;
    q.limit = 32;
    vireo_result_t res;
    assert(vireo_query(db, &q, &res) == VIREO_OK);
    assert(res.count == 10 && res.skipped_corrupt == 0);
    vireo_free_result(&res);

    uint64_t checked = 0, bad = 0;
    assert(vireo_verify_integrity(db, 0, &checked, &bad) == VIREO_OK);
    assert(checked == 10 && bad == 0);

    assert(vireo_close(db) == VIREO_OK);
    rm_tree(dir);
    printf("[PASS] Crash-recoverable key rotation journal (mid-commit roll-forward + RO/old-key guards)\n");
}

static void test_sql_subset_and_ipc_extended(void) {
    const char *dir = "/tmp/vireo_s5_sql_ipc";
    const char *sock = "/tmp/vireo_s5_sql_ipc.sock";
    rm_tree(dir);
    unlink(sock);

    vireo_config_t cfg;
    vireo_config_init(&cfg);
    cfg.open_flags = VIREO_OPEN_CREATE;
    cfg.sync_mode = VIREO_SYNC_FULL;

    vireo_db *db = NULL;
    assert(vireo_open(dir, &cfg, &db) == VIREO_OK);

    /* 1. Parameterized INSERT INTO via SQL subset (including escaped quote literal). */
    vireo_sql_param_t ins_params[6];
    memset(ins_params, 0, sizeof(ins_params));
    ins_params[0].type = VIREO_SQL_PARAM_INT64;  ins_params[0].i64 = 1762000001000LL;
    ins_params[1].type = VIREO_SQL_PARAM_UINT64; ins_params[1].u64 = VIREO_LOG_WARN;
    ins_params[2].type = VIREO_SQL_PARAM_UINT64; ins_params[2].u64 = 301u;
    ins_params[3].type = VIREO_SQL_PARAM_STRING; ins_params[3].str = "fw-edge-1";
    ins_params[4].type = VIREO_SQL_PARAM_STRING; ins_params[4].str = "DENY";
    ins_params[5].type = VIREO_SQL_PARAM_STRING; ins_params[5].str = "ssh timeout from 10.0.0.5";

    vireo_sql_result_t sres;
    assert(vireo_sql_exec(db,
                          "INSERT INTO audit (ts_ms, level, event_type, device_id, action, message) "
                          "VALUES (?, ?, ?, ?, ?, ?)",
                          ins_params, 6, &sres) == VIREO_OK);
    assert(sres.kind == VIREO_SQL_RES_INSERT && sres.inserted_seq == 1u);
    vireo_sql_free_result(&sres);

    assert(vireo_sql_exec(db,
                          "INSERT INTO audit (ts_ms, level, event_type, device_id, action, message, src_ip) "
                          "VALUES (1762000002000, 2, 302, 'fw-edge-1', 'ALLOW', 'it''s DROP -- safe literal', '10.0.0.9');",
                          NULL, 0, &sres) == VIREO_OK);
    assert(sres.kind == VIREO_SQL_RES_INSERT && sres.inserted_seq == 2u);
    vireo_sql_free_result(&sres);

    assert(vireo_sql_exec(db,
                          "INSERT INTO audit (ts_ms, level, event_type, device_id, action, message) "
                          "VALUES (1762000003500, 4, 301, 'fw-edge-2', 'DENY', 'ssh timeout retry')",
                          NULL, 0, &sres) == VIREO_OK);
    assert(sres.kind == VIREO_SQL_RES_INSERT && sres.inserted_seq == 3u);
    vireo_sql_free_result(&sres);
    assert(vireo_flush(db, 1) == VIREO_OK);

    /* 2. SELECT with WHERE, LIKE, parameterized bindings, ORDER BY, LIMIT, OFFSET. */
    vireo_sql_param_t qp[3];
    memset(qp, 0, sizeof(qp));
    qp[0].type = VIREO_SQL_PARAM_INT64;  qp[0].i64 = 1762000001000LL;
    qp[1].type = VIREO_SQL_PARAM_STRING; qp[1].str = "%timeout%";
    qp[2].type = VIREO_SQL_PARAM_UINT64; qp[2].u64 = 1u;
    assert(vireo_sql_exec(db,
                          "SELECT ts_ms, device_id, message FROM audit "
                          "WHERE ts_ms >= ? AND message LIKE ? "
                          "ORDER BY ts_ms DESC LIMIT ? OFFSET 0;",
                          qp, 3, &sres) == VIREO_OK);
    assert(sres.kind == VIREO_SQL_RES_ROWS && sres.rows.count == 1u);
    assert(strcmp(sres.rows.records[0].device_id, "fw-edge-2") == 0);
    assert(sres.rows.records[0].ts_ms == 1762000003500LL);
    vireo_sql_free_result(&sres);

    /* String literal containing SQL-like keywords must still match normally. */
    assert(vireo_sql_exec(db,
                          "SELECT * FROM audit WHERE src_ip = '10.0.0.9' AND message LIKE '%DROP --%'",
                          NULL, 0, &sres) == VIREO_OK);
    assert(sres.kind == VIREO_SQL_RES_ROWS && sres.rows.count == 1u);
    assert(strcmp(sres.rows.records[0].src_ip, "10.0.0.9") == 0);
    vireo_sql_free_result(&sres);

    /* 3. COUNT(*) and GROUP BY (device_id, event_type, level, time_bucket). */
    assert(vireo_sql_exec(db, "SELECT COUNT(*) FROM audit WHERE action = 'DENY'",
                          NULL, 0, &sres) == VIREO_OK);
    assert(sres.kind == VIREO_SQL_RES_AGG && sres.agg.total_count == 2u);
    vireo_sql_free_result(&sres);

    assert(vireo_sql_exec(db, "SELECT device_id, COUNT(*) AS cnt FROM audit GROUP BY device_id",
                          NULL, 0, &sres) == VIREO_OK);
    assert(sres.kind == VIREO_SQL_RES_AGG && sres.agg.count == 2u && sres.agg.total_count == 3u);
    vireo_sql_free_result(&sres);

    assert(vireo_sql_exec(db, "SELECT time_bucket(2000) AS b, COUNT(*) FROM audit GROUP BY time_bucket(2000)",
                          NULL, 0, &sres) == VIREO_OK);
    assert(sres.kind == VIREO_SQL_RES_AGG && sres.agg.count == 2u && sres.agg.total_count == 3u);
    vireo_sql_free_result(&sres);

    /* 4. Reject unsupported / dangerous SQL constructs and param mismatches. */
    assert(vireo_sql_exec(db, "SELECT * FROM audit JOIN events", NULL, 0, &sres) == VIREO_ERR_UNSUPPORTED);
    assert(vireo_sql_exec(db, "SELECT * FROM audit UNION SELECT * FROM events", NULL, 0, &sres) == VIREO_ERR_UNSUPPORTED);
    assert(vireo_sql_exec(db, "SELECT * FROM audit WHERE device_id = (SELECT device_id FROM audit)", NULL, 0, &sres) == VIREO_ERR_UNSUPPORTED);
    assert(vireo_sql_exec(db, "DROP TABLE audit", NULL, 0, &sres) == VIREO_ERR_UNSUPPORTED);
    assert(vireo_sql_exec(db, "DELETE FROM audit WHERE ts_ms > 0", NULL, 0, &sres) == VIREO_ERR_UNSUPPORTED);
    assert(vireo_sql_exec(db, "UPDATE audit SET action = 'ALLOW'", NULL, 0, &sres) == VIREO_ERR_UNSUPPORTED);
    assert(vireo_sql_exec(db, "SELECT * FROM audit WHERE action = 'ALLOW' OR action = 'DENY'", NULL, 0, &sres) == VIREO_ERR_UNSUPPORTED);
    assert(vireo_sql_exec(db, "SELECT * FROM audit -- trailing comment", NULL, 0, &sres) == VIREO_ERR_UNSUPPORTED);
    assert(vireo_sql_exec(db, "SELECT /* c */ * FROM audit", NULL, 0, &sres) == VIREO_ERR_UNSUPPORTED);
    assert(vireo_sql_exec(db, "SELECT * FROM audit; SELECT * FROM audit", NULL, 0, &sres) == VIREO_ERR_UNSUPPORTED);
    assert(vireo_sql_exec(db, "SELECT * FROM audit WHERE message LIKE '%a%b%'", NULL, 0, &sres) == VIREO_ERR_UNSUPPORTED);
    assert(vireo_sql_exec(db, "SELECT * FROM audit WHERE device_id = ?", NULL, 0, &sres) == VIREO_ERR_INVALID_ARG);
    assert(vireo_sql_exec(db, "SELECT * FROM audit", qp, 1, &sres) == VIREO_ERR_INVALID_ARG);

    /* 5. Extended VireoIPC (AF_UNIX): query, aggregate, and SQL (rows, agg, insert, reject). */
    vireo_ipc_config_t icfg;
    memset(&icfg, 0, sizeof(icfg));
    icfg.socket_mode = 0600u;
    icfg.restrict_uid = 1;
    icfg.allowed_uid = (uint32_t)getuid();
    icfg.max_msg_bytes = 65536u;

    vireo_ipc_server *srv = NULL;
    assert(vireo_ipc_server_start(db, sock, &icfg, &srv) == VIREO_OK);

    /* IPC structured query */
    vireo_query_t iq;
    memset(&iq, 0, sizeof(iq));
    iq.category = "audit";
    iq.action = "ALLOW";
    iq.src_ip = "10.0.0.9";
    iq.limit = 10;
    vireo_result_t ires;
    assert(vireo_ipc_client_query(sock, &iq, &ires) == VIREO_OK);
    assert(ires.count == 1u);
    assert(ires.records[0].seq == 2u);
    assert(ires.records[0].src_ip && strcmp(ires.records[0].src_ip, "10.0.0.9") == 0);
    assert(ires.records[0].device_id && strcmp(ires.records[0].device_id, "fw-edge-1") == 0);
    vireo_free_result(&ires);

    /* IPC aggregate */
    vireo_agg_query_t iaq;
    memset(&iaq, 0, sizeof(iaq));
    iaq.filter.category = "audit";
    iaq.group_by = VIREO_GROUP_EVENT_TYPE;
    vireo_agg_result_t iares;
    assert(vireo_ipc_client_aggregate(sock, &iaq, &iares) == VIREO_OK);
    assert(iares.total_count == 3u && iares.count == 2u);
    vireo_free_agg_result(&iares);

    /* IPC SQL INSERT + SELECT + GROUP BY + rejection */
    vireo_sql_param_t ip_ins[3];
    memset(ip_ins, 0, sizeof(ip_ins));
    ip_ins[0].type = VIREO_SQL_PARAM_INT64;  ip_ins[0].i64 = 1762000004000LL;
    ip_ins[1].type = VIREO_SQL_PARAM_STRING; ip_ins[1].str = "php-worker";
    ip_ins[2].type = VIREO_SQL_PARAM_STRING; ip_ins[2].str = "ipc sql insert";
    assert(vireo_ipc_client_sql(sock,
                                "INSERT INTO audit (ts_ms, device_id, message) VALUES (?, ?, ?)",
                                ip_ins, 3, &sres) == VIREO_OK);
    assert(sres.kind == VIREO_SQL_RES_INSERT && sres.inserted_seq == 4u);
    vireo_sql_free_result(&sres);

    vireo_sql_param_t ip_sel;
    memset(&ip_sel, 0, sizeof(ip_sel));
    ip_sel.type = VIREO_SQL_PARAM_STRING;
    ip_sel.str = "php-worker";
    assert(vireo_ipc_client_sql(sock,
                                "SELECT * FROM audit WHERE device_id = ? LIMIT 10",
                                &ip_sel, 1, &sres) == VIREO_OK);
    assert(sres.kind == VIREO_SQL_RES_ROWS && sres.rows.count == 1u);
    assert(strcmp(sres.rows.records[0].message, "ipc sql insert") == 0);
    vireo_sql_free_result(&sres);

    assert(vireo_ipc_client_sql(sock,
                                "SELECT COUNT(*) FROM audit",
                                NULL, 0, &sres) == VIREO_OK);
    assert(sres.kind == VIREO_SQL_RES_AGG && sres.agg.total_count == 4u);
    vireo_sql_free_result(&sres);

    assert(vireo_ipc_client_sql(sock,
                                "DROP TABLE audit",
                                NULL, 0, &sres) == VIREO_ERR_UNSUPPORTED);

    assert(vireo_ipc_server_stop(srv) == VIREO_OK);
    assert(vireo_close(db) == VIREO_OK);
    unlink(sock);
    rm_tree(dir);
    printf("[PASS] Lightweight parameterized SQL subset + extended AF_UNIX IPC (query, aggregate, SQL)\n");
}

typedef struct {
    const char *sock;
    int worker_id;
    int ok;
} ipc_conc_ctx_t;

static void *ipc_conc_worker_fn(void *arg) {
    ipc_conc_ctx_t *c = (ipc_conc_ctx_t *)arg;
    c->ok = 1;
    for (int i = 0; i < 8; i++) {
        char dev[32];
        snprintf(dev, sizeof(dev), "w-%d", c->worker_id);
        vireo_sql_param_t p[3];
        memset(p, 0, sizeof(p));
        p[0].type = VIREO_SQL_PARAM_INT64;  p[0].i64 = 1762200000000LL + c->worker_id * 100 + i;
        p[1].type = VIREO_SQL_PARAM_STRING; p[1].str = dev;
        p[2].type = VIREO_SQL_PARAM_STRING; p[2].str = "conc ipc msg";
        vireo_sql_result_t sres;
        if (vireo_ipc_client_sql(c->sock,
                                 "INSERT INTO audit (ts_ms, device_id, message) VALUES (?, ?, ?)",
                                 p, 3, &sres) != VIREO_OK ||
            sres.kind != VIREO_SQL_RES_INSERT) {
            c->ok = 0;
            vireo_sql_free_result(&sres);
            return NULL;
        }
        vireo_sql_free_result(&sres);
    }
    return NULL;
}

static int open_raw_unix_conn(const char *sock_path) {
    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", sock_path);
    if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        close(fd);
        return -1;
    }
    return fd;
}

static void test_ipc_concurrency_and_slow_client(void) {
    const char *dir = "/tmp/vireo_s5_ipc_conc";
    const char *sock = "/tmp/vireo_s5_ipc_conc.sock";
    rm_tree(dir);
    unlink(sock);

    vireo_config_t cfg;
    vireo_config_init(&cfg);
    cfg.open_flags = VIREO_OPEN_CREATE;
    cfg.sync_mode = VIREO_SYNC_BATCH;

    vireo_db *db = NULL;
    assert(vireo_open(dir, &cfg, &db) == VIREO_OK);

    /* 1. Slow idle client must not block fast ping; max_clients=2 sheds 3rd client with LOCK_BUSY. */
    vireo_ipc_config_t icfg;
    memset(&icfg, 0, sizeof(icfg));
    icfg.socket_mode = 0600u;
    icfg.max_clients = 2u;
    icfg.restrict_uid = 1;
    icfg.allowed_uid = (uint32_t)getuid();
    icfg.max_msg_bytes = 65536u;

    vireo_ipc_server *srv = NULL;
    assert(vireo_ipc_server_start(db, sock, &icfg, &srv) == VIREO_OK);

    int slow1 = open_raw_unix_conn(sock);
    assert(slow1 >= 0);
    vireo_os_sleep_ms(30);

    uint64_t t0 = vireo_os_now_mono_ms();
    char ver[32];
    assert(vireo_ipc_client_ping(sock, ver, sizeof(ver)) == VIREO_OK);
    uint64_t dt = vireo_os_now_mono_ms() - t0;
    assert(dt < 500u); /* must complete immediately without waiting for slow1's 2s timeout */

    int slow2 = open_raw_unix_conn(sock);
    assert(slow2 >= 0);
    vireo_os_sleep_ms(30);
    /* Both slots occupied -> 3rd client is immediately shed with VIREO_ERR_LOCK_BUSY. */
    assert(vireo_ipc_client_ping(sock, ver, sizeof(ver)) == VIREO_ERR_LOCK_BUSY);

    close(slow1);
    close(slow2);
    assert(vireo_ipc_server_stop(srv) == VIREO_OK);

    /* 2. Concurrent multi-client SQL inserts with max_clients=8. */
    icfg.max_clients = 8u;
    assert(vireo_ipc_server_start(db, sock, &icfg, &srv) == VIREO_OK);
    pthread_t ths[4];
    ipc_conc_ctx_t ctxs[4];
    for (int i = 0; i < 4; i++) {
        ctxs[i].sock = sock;
        ctxs[i].worker_id = i;
        ctxs[i].ok = 0;
        assert(pthread_create(&ths[i], NULL, ipc_conc_worker_fn, &ctxs[i]) == 0);
    }
    for (int i = 0; i < 4; i++) {
        pthread_join(ths[i], NULL);
        assert(ctxs[i].ok == 1);
    }
    vireo_sql_result_t sres;
    assert(vireo_ipc_client_sql(sock, "SELECT COUNT(*) FROM audit", NULL, 0, &sres) == VIREO_OK);
    assert(sres.kind == VIREO_SQL_RES_AGG && sres.agg.total_count == 32u);
    vireo_sql_free_result(&sres);

    assert(vireo_ipc_server_stop(srv) == VIREO_OK);
    assert(vireo_close(db) == VIREO_OK);
    unlink(sock);
    rm_tree(dir);
    printf("[PASS] VireoIPC bounded concurrent workers (slow-client isolation + max_clients shedding + 4x8 SQL inserts)\n");
}

static void test_sql_kv_and_ipc_keepalive(void) {
    const char *dir = "/tmp/vireo_s5_kv_ka";
    const char *sock = "/tmp/vireo_s5_kv_ka.sock";
    rm_tree(dir);
    unlink(sock);

    vireo_config_t cfg;
    vireo_config_init(&cfg);
    cfg.open_flags = VIREO_OPEN_CREATE;
    cfg.sync_mode = VIREO_SYNC_BATCH;

    vireo_db *db = NULL;
    assert(vireo_open(dir, &cfg, &db) == VIREO_OK);

    /* Insert records with extensible KV metadata (env string + port int64). */
    const char *envs[3] = { "prod", "staging", "prod" };
    int64_t ports[3] = { 443, 8080, 8443 };
    for (int i = 0; i < 3; i++) {
        vireo_kv_t kvs[2];
        memset(kvs, 0, sizeof(kvs));
        kvs[0].key = "env";
        kvs[0].key_len = 3u;
        kvs[0].type = VIREO_VAL_STRING;
        kvs[0].data = (const uint8_t *)envs[i];
        kvs[0].data_len = (uint32_t)strlen(envs[i]);

        kvs[1].key = "port";
        kvs[1].key_len = 4u;
        kvs[1].type = VIREO_VAL_INT64;
        kvs[1].i64 = ports[i];

        vireo_record_t r;
        memset(&r, 0, sizeof(r));
        r.ts_ms = 1762400000000LL + (int64_t)i * 1000LL;
        r.category = "audit";
        r.level = VIREO_LOG_INFO;
        r.event_type = 900u + (uint32_t)i;
        r.device_id = "kv-gw";
        r.action = "ALLOW";
        r.message = "kv test event";
        r.extras = kvs;
        r.extra_count = 2u;
        assert(vireo_insert(db, &r) == VIREO_OK);
    }
    assert(vireo_flush(db, 1) == VIREO_OK);

    /* 1. SQL kv('key') string equality and int64 range filters (literal + bound params). */
    vireo_sql_result_t sres;
    assert(vireo_sql_exec(db,
                          "SELECT * FROM audit WHERE kv('env') = 'prod' ORDER BY ts_ms ASC LIMIT 10",
                          NULL, 0, &sres) == VIREO_OK);
    assert(sres.kind == VIREO_SQL_RES_ROWS && sres.rows.count == 2u);
    assert(sres.rows.records[0].event_type == 900u);
    assert(sres.rows.records[1].event_type == 902u);
    vireo_sql_free_result(&sres);

    vireo_sql_param_t kp[2];
    memset(kp, 0, sizeof(kp));
    kp[0].type = VIREO_SQL_PARAM_INT64; kp[0].i64 = 1000;
    kp[1].type = VIREO_SQL_PARAM_INT64; kp[1].i64 = 8443;
    assert(vireo_sql_exec(db,
                          "SELECT * FROM audit WHERE kv('port') >= ? AND kv('port') <= ? ORDER BY ts_ms ASC",
                          kp, 2, &sres) == VIREO_OK);
    assert(sres.kind == VIREO_SQL_RES_ROWS && sres.rows.count == 2u);
    assert(sres.rows.records[0].event_type == 901u);
    assert(sres.rows.records[1].event_type == 902u);
    vireo_sql_free_result(&sres);

    assert(vireo_sql_exec(db,
                          "SELECT * FROM audit WHERE kv('port') = 443",
                          NULL, 0, &sres) == VIREO_OK);
    assert(sres.kind == VIREO_SQL_RES_ROWS && sres.rows.count == 1u);
    assert(sres.rows.records[0].event_type == 900u);
    vireo_sql_free_result(&sres);

    /* Multiple distinct kv(...) keys must be rejected explicitly. */
    assert(vireo_sql_exec(db,
                          "SELECT * FROM audit WHERE kv('env') = 'prod' AND kv('port') = 443",
                          NULL, 0, &sres) == VIREO_ERR_UNSUPPORTED);

    /* Bound kv key + value params. */
    vireo_sql_param_t kbp[2];
    memset(kbp, 0, sizeof(kbp));
    kbp[0].type = VIREO_SQL_PARAM_STRING; kbp[0].str = "env";
    kbp[1].type = VIREO_SQL_PARAM_STRING; kbp[1].str = "staging";
    assert(vireo_sql_exec(db,
                          "SELECT COUNT(*) FROM audit WHERE kv(?) = ?",
                          kbp, 2, &sres) == VIREO_OK);
    assert(sres.kind == VIREO_SQL_RES_AGG && sres.agg.total_count == 1u);
    vireo_sql_free_result(&sres);

    /* 2. Persistent keep-alive vireo_ipc_conn across ping/query/aggregate/sql + fast stop wake-up. */
    vireo_ipc_config_t icfg;
    memset(&icfg, 0, sizeof(icfg));
    icfg.socket_mode = 0600u;
    icfg.max_clients = 4u;
    icfg.restrict_uid = 1;
    icfg.allowed_uid = (uint32_t)getuid();
    icfg.max_msg_bytes = 65536u;

    vireo_ipc_server *srv = NULL;
    assert(vireo_ipc_server_start(db, sock, &icfg, &srv) == VIREO_OK);

    vireo_ipc_conn *conn = NULL;
    assert(vireo_ipc_connect(sock, 2000u, &conn) == VIREO_OK);
    assert(conn != NULL);

    char ver[32];
    assert(vireo_ipc_conn_ping(conn, ver, sizeof(ver)) == VIREO_OK);
    assert(strcmp(ver, vireo_version()) == 0);

    vireo_query_t q;
    memset(&q, 0, sizeof(q));
    q.category = "audit";
    q.kv_key = "env";
    q.kv_has_eq_str = 1;
    q.kv_eq_str = "prod";
    q.limit = 10;
    vireo_result_t qres;
    assert(vireo_ipc_conn_query(conn, &q, &qres) == VIREO_OK);
    assert(qres.count == 2u);
    vireo_free_result(&qres);

    vireo_agg_query_t aq;
    memset(&aq, 0, sizeof(aq));
    aq.filter.category = "audit";
    aq.group_by = VIREO_GROUP_LEVEL;
    vireo_agg_result_t ares;
    assert(vireo_ipc_conn_aggregate(conn, &aq, &ares) == VIREO_OK);
    assert(ares.total_count == 3u);
    vireo_free_agg_result(&ares);

    for (int i = 0; i < 5; i++) {
        assert(vireo_ipc_conn_sql(conn,
                                  "SELECT * FROM audit WHERE kv('port') > 1000 ORDER BY ts_ms ASC",
                                  NULL, 0, &sres) == VIREO_OK);
        assert(sres.kind == VIREO_SQL_RES_ROWS && sres.rows.count == 2u);
        vireo_sql_free_result(&sres);
    }

    /* SQL INSERT INTO with kv('key') columns (literal + bound params) + duplicate/NULL rejection. */
    vireo_sql_param_t ikp[2];
    memset(ikp, 0, sizeof(ikp));
    ikp[0].type = VIREO_SQL_PARAM_STRING; ikp[0].str = "canary";
    ikp[1].type = VIREO_SQL_PARAM_INT64;  ikp[1].i64 = 9443;
    assert(vireo_ipc_conn_sql(conn,
                              "INSERT INTO audit (ts_ms, event_type, device_id, message, kv('env'), kv('port')) "
                              "VALUES (1762400005000, 910, 'kv-sql', 'inserted via sql kv', ?, ?)",
                              ikp, 2, &sres) == VIREO_OK);
    assert(sres.kind == VIREO_SQL_RES_INSERT && sres.inserted_seq == 4u);
    vireo_sql_free_result(&sres);

    assert(vireo_ipc_conn_sql(conn,
                              "SELECT * FROM audit WHERE kv('env') = 'canary'",
                              NULL, 0, &sres) == VIREO_OK);
    assert(sres.kind == VIREO_SQL_RES_ROWS && sres.rows.count == 1u);
    assert(sres.rows.records[0].event_type == 910u);
    assert(sres.rows.records[0].extra_count == 2u && sres.rows.records[0].extras != NULL);
    assert(strcmp(sres.rows.records[0].extras[0].key, "env") == 0 &&
           sres.rows.records[0].extras[0].type == VIREO_VAL_STRING &&
           strcmp((const char *)sres.rows.records[0].extras[0].data, "canary") == 0);
    assert(strcmp(sres.rows.records[0].extras[1].key, "port") == 0 &&
           sres.rows.records[0].extras[1].type == VIREO_VAL_INT64 &&
           sres.rows.records[0].extras[1].i64 == 9443);
    vireo_sql_free_result(&sres);

    assert(vireo_ipc_conn_sql(conn,
                              "SELECT * FROM audit WHERE kv('port') = 9443",
                              NULL, 0, &sres) == VIREO_OK);
    assert(sres.kind == VIREO_SQL_RES_ROWS && sres.rows.count == 1u);
    assert(sres.rows.records[0].event_type == 910u);
    assert(sres.rows.records[0].extra_count == 2u);
    vireo_sql_free_result(&sres);

    /* Round-trip all 5 vireo_val_type_t types through IPC query. */
    static const uint8_t k_raw[3] = {0xde, 0xad, 0xbe};
    vireo_kv_t all_kv[5];
    memset(all_kv, 0, sizeof(all_kv));
    all_kv[0].key = "i"; all_kv[0].key_len = 1; all_kv[0].type = VIREO_VAL_INT64;  all_kv[0].i64 = -42;
    all_kv[1].key = "u"; all_kv[1].key_len = 1; all_kv[1].type = VIREO_VAL_UINT64; all_kv[1].u64 = 18000000000000000000ULL;
    all_kv[2].key = "d"; all_kv[2].key_len = 1; all_kv[2].type = VIREO_VAL_DOUBLE; all_kv[2].f64 = 3.25;
    all_kv[3].key = "s"; all_kv[3].key_len = 1; all_kv[3].type = VIREO_VAL_STRING; all_kv[3].data = (const uint8_t *)"ok"; all_kv[3].data_len = 2;
    all_kv[4].key = "b"; all_kv[4].key_len = 1; all_kv[4].type = VIREO_VAL_BYTES;  all_kv[4].data = k_raw; all_kv[4].data_len = 3;
    vireo_record_t t_rec;
    memset(&t_rec, 0, sizeof(t_rec));
    t_rec.ts_ms = 1762400005500LL;
    t_rec.category = "audit";
    t_rec.event_type = 915u;
    t_rec.device_id = "kv-types";
    t_rec.message = "all kv types";
    t_rec.extras = all_kv;
    t_rec.extra_count = 5u;
    uint64_t tseq = 0;
    assert(vireo_insert_ex(db, &t_rec, &tseq) == VIREO_OK && tseq == 5u);
    assert(vireo_flush(db, 1) == VIREO_OK);

    vireo_query_t tq;
    memset(&tq, 0, sizeof(tq));
    tq.category = "audit";
    tq.device_id = "kv-types";
    assert(vireo_ipc_conn_query(conn, &tq, &qres) == VIREO_OK);
    assert(qres.count == 1u && qres.records[0].extra_count == 5u);
    assert(qres.records[0].extras[0].type == VIREO_VAL_INT64 && qres.records[0].extras[0].i64 == -42);
    assert(qres.records[0].extras[1].type == VIREO_VAL_UINT64 && qres.records[0].extras[1].u64 == 18000000000000000000ULL);
    assert(qres.records[0].extras[2].type == VIREO_VAL_DOUBLE && qres.records[0].extras[2].f64 == 3.25);
    assert(qres.records[0].extras[3].type == VIREO_VAL_STRING && strcmp((const char *)qres.records[0].extras[3].data, "ok") == 0);
    assert(qres.records[0].extras[4].type == VIREO_VAL_BYTES && qres.records[0].extras[4].data_len == 3u &&
           memcmp(qres.records[0].extras[4].data, k_raw, 3u) == 0);
    vireo_free_result(&qres);

    assert(vireo_ipc_conn_sql(conn,
                              "INSERT INTO audit (ts_ms, kv('env'), kv('env')) VALUES (1762400006000, 'a', 'b')",
                              NULL, 0, &sres) == VIREO_ERR_INVALID_ARG);
    assert(vireo_ipc_conn_sql(conn,
                              "INSERT INTO audit (ts_ms, kv('env')) VALUES (1762400006000, NULL)",
                              NULL, 0, &sres) == VIREO_ERR_INVALID_ARG);

    /* Remaining persistent conn_* helpers: insert, query_recent, stats, health. */
    vireo_record_t irec;
    memset(&irec, 0, sizeof(irec));
    irec.ts_ms = 1762400007000LL;
    irec.category = "audit";
    irec.level = VIREO_LOG_WARN;
    irec.event_type = 920u;
    irec.device_id = "ka-dev";
    irec.action = "DENY";
    irec.message = "conn insert";
    uint64_t iseq = 0;
    assert(vireo_ipc_conn_insert(conn, &irec, &iseq) == VIREO_OK && iseq == 6u);

    assert(vireo_ipc_conn_query_recent(conn, "audit", 2, &qres) == VIREO_OK);
    assert(qres.count == 2u && qres.records[0].seq == 6u);
    vireo_free_result(&qres);

    vireo_stats_t cst;
    assert(vireo_ipc_conn_stats(conn, &cst) == VIREO_OK && cst.write_count >= 6u);

    vireo_health_t ch;
    assert(vireo_ipc_conn_health(conn, &ch) == VIREO_OK && ch.status == VIREO_HEALTH_OK);

    /* Server stop must wake up and drain idle keep-alive worker immediately (< 500 ms). */
    uint64_t t0 = vireo_os_now_mono_ms();
    assert(vireo_ipc_server_stop(srv) == VIREO_OK);
    uint64_t stop_ms = vireo_os_now_mono_ms() - t0;
    assert(stop_ms < 500u);

    assert(vireo_ipc_close(conn) == VIREO_OK);
    assert(vireo_close(db) == VIREO_OK);
    unlink(sock);
    rm_tree(dir);
    printf("[PASS] SQL kv() read/write + full IPC conn_* keep-alive API + fast shutdown wake-up (%llu ms)\n",
           (unsigned long long)stop_ms);
}

static void test_ipc_truncation_cursor_safety(void) {
    char dir[256], sock[256];
    snprintf(dir, sizeof(dir), "/tmp/vireo_ipc_trunc_%ld", (long)getpid());
    snprintf(sock, sizeof(sock), "/tmp/vireo_ipc_trunc_%ld.sock", (long)getpid());
    rm_tree(dir);
    unlink(sock);

    vireo_config_t cfg;
    vireo_config_init(&cfg);
    cfg.open_flags = VIREO_OPEN_CREATE;
    vireo_db *db = NULL;
    assert(vireo_open(dir, &cfg, &db) == VIREO_OK);

    /* Each message is 80 bytes so only 1-2 rows fit per 360-byte IPC frame. */
    char msg[81];
    memset(msg, 'M', 80);
    msg[80] = '\0';
    for (int i = 0; i < 5; i++) {
        vireo_record_t r;
        memset(&r, 0, sizeof(r));
        r.ts_ms = 1762600000000LL + i * 1000LL;
        r.category = "audit";
        r.event_type = (uint32_t)(100 + i);
        r.device_id = "cur";
        r.message = msg;
        uint64_t seq = 0;
        assert(vireo_insert_ex(db, &r, &seq) == VIREO_OK && seq == (uint64_t)(i + 1));
    }
    assert(vireo_flush(db, 1) == VIREO_OK);

    vireo_ipc_config_t icfg;
    memset(&icfg, 0, sizeof(icfg));
    icfg.socket_mode = 0600u;
    icfg.max_clients = 4u;
    icfg.max_msg_bytes = 360u;
    icfg.restrict_uid = 1;
    icfg.allowed_uid = (uint32_t)geteuid();

    vireo_ipc_server *srv = NULL;
    assert(vireo_ipc_server_start(db, sock, &icfg, &srv) == VIREO_OK);

    vireo_ipc_conn *conn = NULL;
    assert(vireo_ipc_connect(sock, 2000u, &conn) == VIREO_OK);

    vireo_query_t q;
    memset(&q, 0, sizeof(q));
    q.category = "audit";
    q.order = VIREO_SORT_ASC;
    q.limit = 10u; /* larger than frame capacity, forcing server-side frame truncation */

    uint64_t seen_seqs[16];
    size_t seen = 0;
    int pages = 0;
    for (;;) {
        vireo_result_t res;
        assert(vireo_ipc_conn_query(conn, &q, &res) == VIREO_OK);
        assert(res.count > 0);
        pages++;
        for (size_t i = 0; i < res.count; i++) {
            assert(seen < 16u);
            seen_seqs[seen++] = res.records[i].seq;
        }
        int more = res.has_more;
        uint64_t np = res.next_part_id;
        uint64_t no = res.next_offset;
        uint64_t ns = res.next_seq;
        vireo_free_result(&res);
        if (!more) break;
        /* Truncated frame must zero part_id/offset so cursor resumes strictly by next_seq. */
        assert(np == 0u && no == 0u && ns == seen_seqs[seen - 1u]);
        q.use_cursor = 1;
        q.cursor_part_id = np;
        q.cursor_offset = no;
        q.cursor_seq = ns;
    }
    assert(pages >= 3 && seen == 5u);
    for (size_t i = 0; i < 5u; i++) {
        assert(seen_seqs[i] == (uint64_t)(i + 1));
    }

    /* Single oversized row must return VIREO_ERR_TOO_LARGE instead of empty has_more=1 loop. */
    char huge[320];
    memset(huge, 'H', sizeof(huge) - 1);
    huge[sizeof(huge) - 1] = '\0';
    vireo_record_t hr;
    memset(&hr, 0, sizeof(hr));
    hr.ts_ms = 1762600010000LL;
    hr.category = "audit";
    hr.device_id = "huge";
    hr.message = huge;
    uint64_t hseq = 0;
    assert(vireo_insert_ex(db, &hr, &hseq) == VIREO_OK && hseq == 6u);
    assert(vireo_flush(db, 1) == VIREO_OK);

    memset(&q, 0, sizeof(q));
    q.category = "audit";
    q.device_id = "huge";
    q.limit = 5u;
    vireo_result_t hres;
    assert(vireo_ipc_conn_query(conn, &q, &hres) == VIREO_ERR_TOO_LARGE);

    assert(vireo_ipc_close(conn) == VIREO_OK);
    assert(vireo_ipc_server_stop(srv) == VIREO_OK);
    assert(vireo_close(db) == VIREO_OK);
    unlink(sock);
    rm_tree(dir);
    printf("[PASS] IPC frame-truncation cursor safety (pages=%d, zero gaps/dups, oversized -> TOO_LARGE)\n", pages);
}

static void test_state_and_multi_uid_ipc(void) {
    char dir[256], sock[256];
    snprintf(dir, sizeof(dir), "/tmp/vireo_state_%ld", (long)getpid());
    snprintf(sock, sizeof(sock), "/tmp/vireo_state_%ld.sock", (long)getpid());
    rm_tree(dir);
    unlink(sock);

    vireo_config_t cfg;
    vireo_config_init(&cfg);
    cfg.open_flags = VIREO_OPEN_CREATE | VIREO_OPEN_ENCRYPTED;
    cfg.has_encryption_key = 1;
    cfg.encryption_key.key_id = 1u;
    memset(cfg.encryption_key.bytes, 0x5A, sizeof(cfg.encryption_key.bytes));

    vireo_db *db = NULL;
    assert(vireo_open(dir, &cfg, &db) == VIREO_OK);

    /* Direct append-only state API (encrypted at rest) */
    uint64_t seq1 = 0, seq2 = 0, seq3 = 0, seq4 = 0;
    assert(vireo_state_put(db, "cfg:mode", "strict", &seq1) == VIREO_OK);
    assert(vireo_state_put(db, "cfg:mode", "balanced", &seq2) == VIREO_OK && seq2 > seq1);
    assert(vireo_state_put(db, "cfg:owner", "ops", &seq3) == VIREO_OK);
    assert(vireo_state_put(db, "net:mtu", "1500", &seq4) == VIREO_OK);

    vireo_state_entry_t ent;
    assert(vireo_state_get(db, "cfg:mode", &ent) == VIREO_OK);
    assert(strcmp(ent.key, "cfg:mode") == 0 && strcmp(ent.value, "balanced") == 0 && ent.seq == seq2);
    assert(vireo_state_free_entry(&ent) == VIREO_OK);

    vireo_state_list_t lst;
    assert(vireo_state_list(db, "cfg:", 10u, &lst) == VIREO_OK);
    assert(lst.count == 2u);
    assert(vireo_state_free_list(&lst) == VIREO_OK);

    uint64_t dseq = 0;
    assert(vireo_state_delete(db, "cfg:owner", &dseq) == VIREO_OK && dseq > seq4);
    assert(vireo_state_get(db, "cfg:owner", &ent) == VIREO_ERR_NOT_FOUND);
    assert(vireo_state_list(db, "cfg:", 10u, &lst) == VIREO_OK && lst.count == 1u);
    assert(strcmp(lst.entries[0].key, "cfg:mode") == 0);
    assert(vireo_state_free_list(&lst) == VIREO_OK);

    /* Full edit history remains auditable in the reserved _vireo_state category. */
    vireo_query_t hq;
    memset(&hq, 0, sizeof(hq));
    hq.category = VIREO_STATE_CATEGORY;
    hq.device_id = "cfg:mode";
    hq.order = VIREO_SORT_ASC;
    vireo_result_t hres;
    assert(vireo_query(db, &hq, &hres) == VIREO_OK && hres.count == 2u);
    assert(strcmp(hres.records[0].message, "strict") == 0);
    assert(strcmp(hres.records[1].message, "balanced") == 0);
    vireo_free_result(&hres);

    /* Invalid allowed_uid_count must fail cleanly. */
    vireo_ipc_config_t bad_icfg;
    memset(&bad_icfg, 0, sizeof(bad_icfg));
    bad_icfg.allowed_uid_count = VIREO_IPC_MAX_ALLOWED_UIDS + 1u;
    vireo_ipc_server *srv = NULL;
    assert(vireo_ipc_server_start(db, sock, &bad_icfg, &srv) == VIREO_ERR_INVALID_ARG);

    /* Multi-UID allowlist rejecting current euid must return VIREO_ERR_PERMISSION. */
    vireo_ipc_config_t icfg;
    memset(&icfg, 0, sizeof(icfg));
    icfg.socket_mode = 0600u;
    icfg.max_clients = 4u;
    icfg.max_msg_bytes = 65536u;
    icfg.restrict_uid = 1;
    icfg.allowed_uids[0] = (uint32_t)geteuid() + 1000u;
    icfg.allowed_uids[1] = (uint32_t)geteuid() + 1001u;
    icfg.allowed_uid_count = 2u;
    assert(vireo_ipc_server_start(db, sock, &icfg, &srv) == VIREO_OK);
    char ver[64];
    assert(vireo_ipc_client_ping(sock, ver, sizeof(ver)) == VIREO_ERR_PERMISSION);
    assert(vireo_ipc_server_stop(srv) == VIREO_OK);

    /* Multi-UID allowlist including current euid grants access to IPC state ops. */
    icfg.allowed_uids[1] = (uint32_t)geteuid();
    assert(vireo_ipc_server_start(db, sock, &icfg, &srv) == VIREO_OK);

    assert(vireo_ipc_client_state_put(sock, "ipc:k1", "v1", NULL) == VIREO_OK);
    vireo_ipc_conn *conn = NULL;
    assert(vireo_ipc_connect(sock, 2000u, &conn) == VIREO_OK);
    assert(vireo_ipc_conn_state_put(conn, "ipc:k1", "v2", NULL) == VIREO_OK);
    assert(vireo_ipc_conn_state_put(conn, "ipc:k2", "v_del", NULL) == VIREO_OK);
    assert(vireo_ipc_conn_state_get(conn, "ipc:k1", &ent) == VIREO_OK);
    assert(strcmp(ent.value, "v2") == 0);
    assert(vireo_state_free_entry(&ent) == VIREO_OK);
    assert(vireo_ipc_conn_state_list(conn, "ipc:", 10u, &lst) == VIREO_OK && lst.count == 2u);
    assert(vireo_state_free_list(&lst) == VIREO_OK);
    assert(vireo_ipc_conn_state_delete(conn, "ipc:k2", NULL) == VIREO_OK);
    assert(vireo_ipc_client_state_get(sock, "ipc:k2", &ent) == VIREO_ERR_NOT_FOUND);
    assert(vireo_ipc_client_state_list(sock, "ipc:", 10u, &lst) == VIREO_OK && lst.count == 1u);
    assert(vireo_state_free_list(&lst) == VIREO_OK);

    assert(vireo_ipc_close(conn) == VIREO_OK);
    assert(vireo_ipc_server_stop(srv) == VIREO_OK);
    assert(vireo_close(db) == VIREO_OK);
    unlink(sock);
    rm_tree(dir);
    printf("[PASS] Append-only state API (encrypted + history + tombstones) + multi-UID IPC allowlist\n");
}

static void test_ipc_idle_keepalive_and_no_op0(void) {
    char dir[256], sock[104];
    snprintf(dir, sizeof(dir), "/tmp/vireo_idle_ka_%ld", (long)getpid());
    snprintf(sock, sizeof(sock), "/tmp/vireo_idle_ka_%ld.sock", (long)getpid());
    rm_tree(dir);
    unlink(sock);

    vireo_config_t cfg;
    vireo_config_init(&cfg);
    cfg.open_flags = VIREO_OPEN_CREATE;
    vireo_db *db = NULL;
    assert(vireo_open(dir, &cfg, &db) == VIREO_OK);

    vireo_ipc_config_t icfg;
    memset(&icfg, 0, sizeof(icfg));
    icfg.socket_mode = 0600u;
    icfg.max_clients = 4u;
    icfg.max_msg_bytes = 65536u;
    icfg.restrict_uid = 1;
    icfg.allowed_uid = (uint32_t)geteuid();
    vireo_ipc_server *srv = NULL;
    assert(vireo_ipc_server_start(db, sock, &icfg, &srv) == VIREO_OK);

    /* 1. Keep-alive connection must survive > 2s idle without being dropped. */
    vireo_ipc_conn *conn = NULL;
    assert(vireo_ipc_connect(sock, 2000u, &conn) == VIREO_OK);
    char ver[64];
    assert(vireo_ipc_conn_ping(conn, ver, sizeof(ver)) == VIREO_OK && strcmp(ver, "0.3.0") == 0);
    struct timespec nap = { 2, 500000000L }; /* 2.5 s > legacy 2 s SO_RCVTIMEO */
    (void)nanosleep(&nap, NULL);
    memset(ver, 0, sizeof(ver));
    assert(vireo_ipc_conn_ping(conn, ver, sizeof(ver)) == VIREO_OK && strcmp(ver, "0.3.0") == 0);
    assert(vireo_ipc_close(conn) == VIREO_OK);

    /* 2. Partial header stalling past 2s must close silently (no unsolicited opcode=0 frame). */
    int raw = socket(AF_UNIX, SOCK_STREAM, 0);
    assert(raw >= 0);
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", sock);
    assert(connect(raw, (struct sockaddr *)&addr, sizeof(addr)) == 0);
    uint8_t partial[4] = { 0x56, 0x49, 0x50, 0x43 };
    assert(send(raw, partial, sizeof(partial), 0) == (ssize_t)sizeof(partial));
    struct timeval tv = { 4, 0 };
    (void)setsockopt(raw, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    uint8_t rbuf[32];
    ssize_t rn = recv(raw, rbuf, sizeof(rbuf), 0);
    assert(rn == 0); /* clean EOF, zero unsolicited bytes */
    close(raw);

    assert(vireo_ipc_server_stop(srv) == VIREO_OK);
    assert(vireo_close(db) == VIREO_OK);
    unlink(sock);
    rm_tree(dir);
    printf("[PASS] IPC idle keep-alive (>2.5s) + partial-header silent close (no op=0 frame)\n");
}

static void test_state_retention_and_compact(void) {
    /* Part 1: Non-hash-chain DB — _vireo_state exempt from retention_sec, compact reclaims old partitions. */
    const char *dir1 = "/tmp/vireo_test_state_compact_plain";
    rm_tree(dir1);

    vireo_config_t cfg;
    vireo_config_init(&cfg);
    cfg.open_flags = VIREO_OPEN_CREATE;
    cfg.retention_sec = 1u;
    cfg.clock_rollback_margin_sec = 0u;
    vireo_db *db = NULL;
    assert(vireo_open(dir1, &cfg, &db) == VIREO_OK);

    /* Write an audit record and a _vireo_state record backdated 1h (well past retention_sec=1s + default 300s margin). */
    int64_t old_ts = ((int64_t)time(NULL) - 3600LL) * 1000LL;
    vireo_record_t audit;
    memset(&audit, 0, sizeof(audit));
    audit.ts_ms = old_ts;
    audit.category = "audit";
    audit.level = VIREO_LOG_INFO;
    audit.event_type = 1u;
    audit.device_id = "dev1";
    audit.action = "TEST";
    audit.message = "old audit row";
    assert(vireo_insert_ex(db, &audit, NULL) == VIREO_OK);

    vireo_record_t old_st;
    memset(&old_st, 0, sizeof(old_st));
    old_st.ts_ms = old_ts;
    old_st.category = VIREO_STATE_CATEGORY;
    old_st.level = VIREO_LOG_INFO;
    old_st.event_type = 1u;
    old_st.device_id = "cfg.keep";
    old_st.action = "PUT";
    old_st.message = "v1";
    assert(vireo_insert_ex(db, &old_st, NULL) == VIREO_OK);
    old_st.device_id = "cfg.drop";
    old_st.message = "temp";
    assert(vireo_insert_ex(db, &old_st, NULL) == VIREO_OK);

    assert(vireo_flush(db, 1) == VIREO_OK);
    assert(vireo_rotate(db, "audit") == VIREO_OK);
    assert(vireo_rotate(db, VIREO_STATE_CATEGORY) == VIREO_OK);
    assert(vireo_run_maintenance(db) == VIREO_OK);

    /* Expired audit partition must be gone; _vireo_state keys must survive retention. */
    vireo_query_t aq;
    memset(&aq, 0, sizeof(aq));
    aq.category = "audit";
    aq.include_archived = 1;
    vireo_cursor *acur = NULL;
    assert(vireo_cursor_open(db, &aq, &acur) == VIREO_OK);
    int has_audit = 0;
    vireo_record_t arow;
    memset(&arow, 0, sizeof(arow));
    assert(vireo_cursor_next(acur, &arow, &has_audit) == VIREO_OK);
    assert(has_audit == 0);
    assert(vireo_cursor_close(acur) == VIREO_OK);

    vireo_state_entry_t ent;
    assert(vireo_state_get(db, "cfg.keep", &ent) == VIREO_OK);
    assert(strcmp(ent.value, "v1") == 0);
    (void)vireo_state_free_entry(&ent);

    /* Mutate + tombstone across another rotation, then compact. */
    assert(vireo_state_put(db, "cfg.keep", "v2", NULL) == VIREO_OK);
    assert(vireo_state_put(db, "cfg.extra", "ok", NULL) == VIREO_OK);
    assert(vireo_state_delete(db, "cfg.drop", NULL) == VIREO_OK);
    assert(vireo_rotate(db, VIREO_STATE_CATEGORY) == VIREO_OK);
    assert(vireo_state_put(db, "cfg.keep", "v3", NULL) == VIREO_OK);

    uint64_t kept = 0, reclaimed = 0;
    assert(vireo_state_compact(db, &kept, &reclaimed) == VIREO_OK);
    assert(kept == 2u);
    assert(reclaimed >= 2u);

    assert(vireo_state_get(db, "cfg.keep", &ent) == VIREO_OK);
    assert(strcmp(ent.value, "v3") == 0);
    (void)vireo_state_free_entry(&ent);
    assert(vireo_state_get(db, "cfg.extra", &ent) == VIREO_OK);
    assert(strcmp(ent.value, "ok") == 0);
    (void)vireo_state_free_entry(&ent);
    assert(vireo_state_get(db, "cfg.drop", &ent) == VIREO_ERR_NOT_FOUND);

    uint64_t checked = 0, bad = 0;
    assert(vireo_verify_integrity(db, 0, &checked, &bad) == VIREO_OK);
    assert(bad == 0u);

    /* Compacting when all keys are deleted should yield kept == 0 and reclaim old partitions. */
    assert(vireo_state_delete(db, "cfg.keep", NULL) == VIREO_OK);
    assert(vireo_state_delete(db, "cfg.extra", NULL) == VIREO_OK);
    kept = 99; reclaimed = 0;
    assert(vireo_state_compact(db, &kept, &reclaimed) == VIREO_OK);
    assert(kept == 0u);
    assert(reclaimed >= 1u);
    assert(vireo_state_get(db, "cfg.keep", &ent) == VIREO_ERR_NOT_FOUND);
    assert(vireo_close(db) == VIREO_OK);
    rm_tree(dir1);

    /* Part 2: Hash-chained DB — compact must preserve old partitions so hash chain stays intact. */
    const char *dir2 = "/tmp/vireo_test_state_compact_chain";
    rm_tree(dir2);

    vireo_config_init(&cfg);
    cfg.open_flags = VIREO_OPEN_CREATE | VIREO_OPEN_HASH_CHAIN;
    db = NULL;
    assert(vireo_open(dir2, &cfg, &db) == VIREO_OK);
    assert(vireo_state_put(db, "chain.k", "a", NULL) == VIREO_OK);
    assert(vireo_state_put(db, "chain.k", "b", NULL) == VIREO_OK);
    assert(vireo_state_put(db, "chain.del", "x", NULL) == VIREO_OK);
    assert(vireo_state_delete(db, "chain.del", NULL) == VIREO_OK);
    assert(vireo_insert_ex(db, &audit, NULL) == VIREO_OK);
    assert(vireo_rotate(db, VIREO_STATE_CATEGORY) == VIREO_OK);

    kept = 0; reclaimed = 99;
    assert(vireo_state_compact(db, &kept, &reclaimed) == VIREO_OK);
    assert(kept == 1u);
    assert(reclaimed == 0u);
    assert(vireo_state_get(db, "chain.k", &ent) == VIREO_OK);
    assert(strcmp(ent.value, "b") == 0);
    (void)vireo_state_free_entry(&ent);
    assert(vireo_state_get(db, "chain.del", &ent) == VIREO_ERR_NOT_FOUND);

    checked = 0; bad = 0;
    assert(vireo_verify_integrity(db, 0, &checked, &bad) == VIREO_OK);
    assert(bad == 0u);
    assert(vireo_close(db) == VIREO_OK);
    rm_tree(dir2);

    printf("[PASS] _vireo_state retention exemption + vireo_state_compact (plain & hash-chain)\n");
}

typedef struct state_race_ctx {
    vireo_db *db;
    int id;
    int iters;
} state_race_ctx_t;

static void *state_race_writer(void *arg) {
    state_race_ctx_t *ctx = (state_race_ctx_t *)arg;
    char key[32], val[32];
    snprintf(key, sizeof(key), "race.k%d", ctx->id);
    for (int i = 1; i <= ctx->iters; i++) {
        snprintf(val, sizeof(val), "v%d", i);
        assert(vireo_state_put(ctx->db, key, val, NULL) == VIREO_OK);
    }
    return NULL;
}

static void *state_race_compactor(void *arg) {
    state_race_ctx_t *ctx = (state_race_ctx_t *)arg;
    for (int i = 0; i < ctx->iters; i++) {
        uint64_t kept = 0, reclaimed = 0;
        assert(vireo_state_compact(ctx->db, &kept, &reclaimed) == VIREO_OK);
    }
    return NULL;
}

static void test_state_cas_and_online_compact(void) {
    const char *dir = "/tmp/vireo_test_state_cas_online";
    char sock[104];
    snprintf(sock, sizeof(sock), "/tmp/vireo_test_state_cas_online.sock");
    rm_tree(dir);
    unlink(sock);

    vireo_config_t cfg;
    vireo_config_init(&cfg);
    cfg.open_flags = VIREO_OPEN_CREATE;
    vireo_db *db = NULL;
    assert(vireo_open(dir, &cfg, &db) == VIREO_OK);

    /* 1. Direct C CAS semantics: create-only, stale reject, match update, tombstone reset. */
    uint64_t s1 = 0, s2 = 0, s3 = 0;
    assert(vireo_state_put_if_seq(db, "cas.k", "init", 999u, &s1) == VIREO_ERR_BAD_STATE);
    assert(vireo_state_put_if_seq(db, "cas.k", "v1", 0u, &s1) == VIREO_OK && s1 > 0u);
    assert(vireo_state_put_if_seq(db, "cas.k", "dup", 0u, &s2) == VIREO_ERR_BAD_STATE);
    assert(vireo_state_put_if_seq(db, "cas.k", "v2", s1, &s2) == VIREO_OK && s2 > s1);
    assert(vireo_state_put_if_seq(db, "cas.k", "stale", s1, &s3) == VIREO_ERR_BAD_STATE);
    assert(vireo_state_delete(db, "cas.k", &s3) == VIREO_OK && s3 > s2);
    assert(vireo_state_put_if_seq(db, "cas.k", "after_del", s2, &s3) == VIREO_ERR_BAD_STATE);
    assert(vireo_state_put_if_seq(db, "cas.k", "reborn", 0u, &s3) == VIREO_OK && s3 > s2);

    /* 2. Concurrent state_put + state_compact must lose zero final updates. */
    pthread_t wt[3], ct;
    state_race_ctx_t wctx[3] = {
        { db, 0, 20 },
        { db, 1, 20 },
        { db, 2, 20 }
    };
    state_race_ctx_t cctx = { db, 0, 6 };
    for (int i = 0; i < 3; i++) assert(pthread_create(&wt[i], NULL, state_race_writer, &wctx[i]) == 0);
    assert(pthread_create(&ct, NULL, state_race_compactor, &cctx) == 0);
    for (int i = 0; i < 3; i++) pthread_join(wt[i], NULL);
    pthread_join(ct, NULL);
    for (int i = 0; i < 3; i++) {
        char key[32];
        snprintf(key, sizeof(key), "race.k%d", i);
        vireo_state_entry_t ent;
        assert(vireo_state_get(db, key, &ent) == VIREO_OK);
        assert(strcmp(ent.value, "v20") == 0);
        (void)vireo_state_free_entry(&ent);
    }

    /* 3. Online AF_UNIX IPC CAS + state-compact (both short and keep-alive conn_* APIs). */
    vireo_ipc_config_t icfg;
    memset(&icfg, 0, sizeof(icfg));
    icfg.socket_mode = 0600u;
    icfg.max_clients = 4u;
    icfg.max_msg_bytes = 65536u;
    icfg.restrict_uid = 1;
    icfg.allowed_uid = (uint32_t)geteuid();
    vireo_ipc_server *srv = NULL;
    assert(vireo_ipc_server_start(db, sock, &icfg, &srv) == VIREO_OK);

    uint64_t ipc_s1 = 0, ipc_s2 = 0;
    assert(vireo_ipc_client_state_cas_put(sock, "ipc.cas", "one", 0u, &ipc_s1) == VIREO_OK && ipc_s1 > 0u);
    assert(vireo_ipc_client_state_cas_put(sock, "ipc.cas", "bad", 0u, &ipc_s2) == VIREO_ERR_BAD_STATE);

    vireo_ipc_conn *conn = NULL;
    assert(vireo_ipc_connect(sock, 2000u, &conn) == VIREO_OK);
    assert(vireo_ipc_conn_state_cas_put(conn, "ipc.cas", "two", ipc_s1, &ipc_s2) == VIREO_OK && ipc_s2 > ipc_s1);
    assert(vireo_ipc_conn_state_cas_put(conn, "ipc.cas", "stale", ipc_s1, NULL) == VIREO_ERR_BAD_STATE);

    uint64_t kept = 0, reclaimed = 0;
    assert(vireo_ipc_conn_state_compact(conn, &kept, &reclaimed) == VIREO_OK);
    assert(kept == 5u); /* cas.k + race.k0..2 + ipc.cas */
    assert(reclaimed >= 1u);

    vireo_state_entry_t ent;
    assert(vireo_ipc_conn_state_get(conn, "ipc.cas", &ent) == VIREO_OK);
    assert(strcmp(ent.value, "two") == 0);
    (void)vireo_state_free_entry(&ent);
    assert(vireo_ipc_close(conn) == VIREO_OK);

    uint64_t kept2 = 0, reclaimed2 = 0;
    assert(vireo_ipc_client_state_compact(sock, &kept2, &reclaimed2) == VIREO_OK);
    assert(kept2 == 5u && reclaimed2 >= 1u);

    assert(vireo_ipc_server_stop(srv) == VIREO_OK);
    uint64_t checked = 0, bad = 0;
    assert(vireo_verify_integrity(db, 0, &checked, &bad) == VIREO_OK);
    assert(bad == 0u);
    assert(vireo_close(db) == VIREO_OK);
    unlink(sock);
    rm_tree(dir);
    printf("[PASS] state CAS (create/match/conflict/tombstone) + concurrent compact race + online IPC compact\n");
}

static void test_ipc_online_ops(void) {
    const char *dir = "/tmp/vireo_test_ipc_ops_db";
    const char *bdir = "/tmp/vireo_test_ipc_ops_bak";
    const char *nested = "/tmp/vireo_test_ipc_ops_db/nested_bak";
    char sock[104];
    snprintf(sock, sizeof(sock), "/tmp/vireo_test_ipc_ops.sock");
    rm_tree(dir);
    rm_tree(bdir);
    unlink(sock);

    vireo_config_t cfg;
    vireo_config_init(&cfg);
    cfg.open_flags = VIREO_OPEN_CREATE;
    vireo_db *db = NULL;
    assert(vireo_open(dir, &cfg, &db) == VIREO_OK);

    vireo_ipc_config_t icfg;
    memset(&icfg, 0, sizeof(icfg));
    icfg.socket_mode = 0600u;
    icfg.max_clients = 4u;
    icfg.max_msg_bytes = 65536u;
    icfg.restrict_uid = 1;
    icfg.allowed_uid = (uint32_t)geteuid();
    vireo_ipc_server *srv = NULL;
    assert(vireo_ipc_server_start(db, sock, &icfg, &srv) == VIREO_OK);

    vireo_ipc_conn *conn = NULL;
    assert(vireo_ipc_connect(sock, 2000u, &conn) == VIREO_OK);
    assert(vireo_ipc_conn_state_put(conn, "ops.k", "live_val", NULL) == VIREO_OK);
    assert(vireo_ipc_conn_flush(conn, 1) == VIREO_OK);
    assert(vireo_ipc_conn_maint(conn) == VIREO_OK);
    assert(vireo_ipc_conn_backup(conn, nested) == VIREO_ERR_INVALID_ARG);
    assert(vireo_ipc_conn_backup(conn, "/tmp/../tmp/bad") == VIREO_ERR_INVALID_ARG);
    assert(vireo_ipc_conn_backup(conn, bdir) == VIREO_OK);
    assert(vireo_ipc_close(conn) == VIREO_OK);

    /* Short-connection helpers also work while server runs. */
    assert(vireo_ipc_client_flush(sock, 0) == VIREO_OK);
    assert(vireo_ipc_client_maint(sock) == VIREO_OK);
    assert(vireo_ipc_client_backup(sock, "") == VIREO_ERR_INVALID_ARG);

    /* Verify backup is standalone, readable, consistent, and contains committed state. */
    vireo_config_t bcfg;
    vireo_config_init(&bcfg);
    bcfg.open_flags = VIREO_OPEN_READ_ONLY;
    vireo_db *bdb = NULL;
    assert(vireo_open(bdir, &bcfg, &bdb) == VIREO_OK);
    uint64_t checked = 0, bad = 0;
    assert(vireo_verify_integrity(bdb, 0, &checked, &bad) == VIREO_OK && bad == 0u);
    vireo_state_entry_t ent;
    assert(vireo_state_get(bdb, "ops.k", &ent) == VIREO_OK);
    assert(strcmp(ent.value, "live_val") == 0);
    (void)vireo_state_free_entry(&ent);
    assert(vireo_close(bdb) == VIREO_OK);

    assert(vireo_ipc_server_stop(srv) == VIREO_OK);
    assert(vireo_close(db) == VIREO_OK);
    unlink(sock);
    rm_tree(dir);
    rm_tree(bdir);
    printf("[PASS] online IPC ops (flush, maint, backup, nested/traversal guards, standalone verify)\n");
}

typedef struct retry_mock_ctx {
    int lfd;
    int drop_first;
    int total_requests;
    int delay_ms;
    int stop;
} retry_mock_ctx_t;

static void mock_put_u16(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)(v & 0xFFu);
    p[1] = (uint8_t)((v >> 8) & 0xFFu);
}

static void mock_put_u32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xFFu);
    p[1] = (uint8_t)((v >> 8) & 0xFFu);
    p[2] = (uint8_t)((v >> 16) & 0xFFu);
    p[3] = (uint8_t)((v >> 24) & 0xFFu);
}

static uint32_t mock_get_u32(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static uint16_t mock_get_u16(const uint8_t *p) {
    return (uint16_t)p[0] | (uint16_t)((uint16_t)p[1] << 8);
}

static void *retry_mock_server(void *arg) {
    retry_mock_ctx_t *ctx = (retry_mock_ctx_t *)arg;
    while (!ctx->stop) {
        int cfd = accept(ctx->lfd, NULL, NULL);
        if (cfd < 0) break;
        for (;;) {
            uint8_t hdr[16];
            size_t got = 0;
            while (got < sizeof(hdr)) {
                ssize_t n = recv(cfd, hdr + got, sizeof(hdr) - got, 0);
                if (n <= 0) break;
                got += (size_t)n;
            }
            if (got < sizeof(hdr)) break;
            uint16_t op = mock_get_u16(hdr + 6);
            uint32_t blen = mock_get_u32(hdr + 8);
            if (blen > 0) {
                uint8_t *buf = (uint8_t *)malloc(blen);
                assert(buf != NULL);
                size_t bg = 0;
                while (bg < blen) {
                    ssize_t n = recv(cfd, buf + bg, blen - bg, 0);
                    if (n <= 0) break;
                    bg += (size_t)n;
                }
                free(buf);
                if (bg < blen) break;
            }
            ctx->total_requests++;
            if (ctx->delay_ms > 0) {
                vireo_os_sleep_ms((uint32_t)ctx->delay_ms);
            }
            if (ctx->drop_first) {
                ctx->drop_first = 0;
                break; /* simulate clean EOF before reply */
            }
            /* Reply OK (+ "0.3.0" for PING op=1) */
            uint8_t body[9] = { 0, 0, 0, 0, '0', '.', '3', '.', '0' };
            uint32_t blen_rep = (op == 1u) ? 9u : 4u;
            uint8_t rhdr[16];
            mock_put_u32(rhdr + 0, 0x43504956u);
            mock_put_u16(rhdr + 4, 1u);
            mock_put_u16(rhdr + 6, op);
            mock_put_u32(rhdr + 8, blen_rep);
            mock_put_u32(rhdr + 12, vireo_crc32(body, blen_rep));
            (void)send(cfd, rhdr, sizeof(rhdr), 0);
            (void)send(cfd, body, blen_rep, 0);
        }
        close(cfd);
    }
    return NULL;
}

static void test_ipc_idempotent_retry_guard(void) {
    char sock[104];
    snprintf(sock, sizeof(sock), "/tmp/vireo_retry_guard_%ld.sock", (long)getpid());
    unlink(sock);

    int lfd = socket(AF_UNIX, SOCK_STREAM, 0);
    assert(lfd >= 0);
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", sock);
    assert(bind(lfd, (struct sockaddr *)&addr, sizeof(addr)) == 0);
    assert(listen(lfd, 8) == 0);

    retry_mock_ctx_t ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.lfd = lfd;
    ctx.drop_first = 1;
    pthread_t th;
    assert(pthread_create(&th, NULL, retry_mock_server, &ctx) == 0);

    /* 1. Idempotent PING auto-retries once on clean EOF and succeeds (2 server hits). */
    vireo_ipc_conn *conn = NULL;
    assert(vireo_ipc_connect(sock, 2000u, &conn) == VIREO_OK);
    char ver[32];
    memset(ver, 0, sizeof(ver));
    assert(vireo_ipc_conn_ping(conn, ver, sizeof(ver)) == VIREO_OK);
    assert(strcmp(ver, "0.3.0") == 0);
    assert(ctx.total_requests == 2);

    /* 2. Non-idempotent INSERT must NOT auto-retry on EOF (only 1 hit, returns VIREO_ERR_IO). */
    ctx.drop_first = 1;
    ctx.total_requests = 0;
    vireo_record_t rec;
    memset(&rec, 0, sizeof(rec));
    rec.category = "audit";
    rec.message = "once-only";
    assert(vireo_ipc_conn_insert(conn, &rec, NULL) == VIREO_ERR_IO);
    assert(ctx.total_requests == 1);

    /* 3. Subsequent call on the same handle transparently dials a fresh socket and succeeds. */
    memset(ver, 0, sizeof(ver));
    assert(vireo_ipc_conn_ping(conn, ver, sizeof(ver)) == VIREO_OK);
    assert(strcmp(ver, "0.3.0") == 0);
    assert(vireo_ipc_close(conn) == VIREO_OK);

    /* 4. Slow-op timeout elevation & restoration on keep-alive connection. */
    ctx.drop_first = 0;
    ctx.delay_ms = 350;
    vireo_ipc_conn *sconn = NULL;
    assert(vireo_ipc_connect(sock, 200u, &sconn) == VIREO_OK);
    /* FLUSH elevates timeout to 30s, so 350ms server delay succeeds. */
    assert(vireo_ipc_conn_flush(sconn, 1) == VIREO_OK);
    /* Original 200ms timeout must be restored, so 350ms PING times out. */
    assert(vireo_ipc_conn_ping(sconn, ver, sizeof(ver)) != VIREO_OK);
    assert(vireo_ipc_close(sconn) == VIREO_OK);

    ctx.stop = 1;
    shutdown(lfd, SHUT_RDWR);
    close(lfd);
    pthread_join(th, NULL);
    unlink(sock);
    printf("[PASS] IPC idempotent-only EOF retry + keep-alive slow-op timeout elevation/restore\n");
}

int main(void) {
    test_version_and_errors();
    test_vireo_guard_aead();
    test_encrypted_db_end_to_end();
    test_rotate_key();
    test_rekey_crash_recovery();
    test_salvage_and_concurrent_archive_query();
    test_vireo_sync_and_upgrade();
    test_signed_sync_migrate_and_archive_guard();
    test_vireo_ipc_uds();
    test_sql_subset_and_ipc_extended();
    test_ipc_concurrency_and_slow_client();
    test_sql_kv_and_ipc_keepalive();
    test_ipc_truncation_cursor_safety();
    test_state_and_multi_uid_ipc();
    test_ipc_idle_keepalive_and_no_op0();
    test_state_retention_and_compact();
    test_state_cas_and_online_compact();
    test_ipc_online_ops();
    test_ipc_idempotent_retry_guard();
    test_hardening_guards();
    printf("ALL STAGE 5 TESTS PASSED\n");
    return 0;
}
