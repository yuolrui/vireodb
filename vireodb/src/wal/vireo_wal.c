#define _POSIX_C_SOURCE 200809L

#include "vireo_wal.h"
#include "vireo_crc.h"
#include "vireo_crypto.h"
#include "vireo_os.h"

#include <ctype.h>
#include <dirent.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void build_wal_aad(uint64_t tx_id, uint64_t part_id, uint64_t seq, uint8_t aad[24]) {
    vireo_put_u64(aad + 0, tx_id);
    vireo_put_u64(aad + 8, part_id);
    vireo_put_u64(aad + 16, seq);
}

static int seg_path(const char *wal_dir, uint32_t seg, const char *ext, char *out, size_t out_sz) {
    char name[64];
    snprintf(name, sizeof(name), "wal-%04u.%s", seg, ext);
    return vireo_os_join_path(out, out_sz, wal_dir, name);
}

static int write_wal_idx(vireo_wal_t *w, uint32_t seg, uint64_t checkpoint_tx) {
    char path[VIREO_MAX_PATH_LEN];
    int err = seg_path(w->wal_dir, seg, "idx", path, sizeof(path));
    if (err != VIREO_OK) return err;
    uint8_t buf[24];
    vireo_put_u32(buf + 0, 0x58495756u); /* "VWIX" */
    vireo_put_u32(buf + 4, seg);
    vireo_put_u64(buf + 8, checkpoint_tx);
    vireo_put_u32(buf + 16, 0u);
    uint32_t crc = vireo_crc32(buf, 20);
    vireo_put_u32(buf + 20, crc);
    return vireo_os_atomic_write(path, w->wal_dir, buf, sizeof(buf), w->file_mode, 0, 0);
}

static int open_active_seg(vireo_wal_t *w) {
    char path[VIREO_MAX_PATH_LEN];
    int err = seg_path(w->wal_dir, w->active_seg, "log", path, sizeof(path));
    if (err != VIREO_OK) return err;

    int fd = -1;
    err = vireo_os_open_rw(path, w->file_mode, 1, &fd);
    if (err != VIREO_OK) return err;

    uint64_t sz = 0;
    (void)vireo_os_file_size(path, &sz);
    w->fd = fd;
    w->seg_bytes = sz;
    return VIREO_OK;
}

int vireo_wal_open(vireo_wal_t *w,
                   const char *root_dir,
                   uint32_t active_seg,
                   uint64_t checkpoint_tx,
                   uint64_t max_seg_bytes,
                   uint32_t max_segments,
                   uint32_t file_mode,
                   int read_only,
                   const vireo_key_t *enc_key) {
    if (!w || !root_dir) return VIREO_ERR_INVALID_ARG;
    memset(w, 0, sizeof(*w));
    w->fd = -1;
    int err = vireo_os_join_path(w->wal_dir, sizeof(w->wal_dir), root_dir, "wal");
    if (err != VIREO_OK) return err;
    w->active_seg = active_seg > 0 ? active_seg : 1u;
    w->checkpoint_tx = checkpoint_tx;
    w->next_tx_id = checkpoint_tx + 1u;
    w->max_seg_bytes = max_seg_bytes > 0 ? max_seg_bytes : (4u * 1024u * 1024u);
    w->max_segments = max_segments > 0 ? max_segments : 8u;
    w->file_mode = file_mode ? file_mode : 0600u;
    if (enc_key) {
        w->encrypted = 1;
        w->enc_key = *enc_key;
    }

    if (read_only) return VIREO_OK;
    return open_active_seg(w);
}

void vireo_wal_close(vireo_wal_t *w) {
    if (!w) return;
    if (w->fd >= 0) {
        (void)vireo_os_fsync(w->fd);
        (void)vireo_os_close(w->fd);
        w->fd = -1;
    }
    if (w->encrypted) {
        vireo_guard_zeroize(&w->enc_key, sizeof(w->enc_key));
        w->encrypted = 0;
    }
}

static int append_frame(vireo_wal_t *w,
                        uint16_t type,
                        uint64_t tx_id,
                        uint64_t part_id,
                        uint64_t seq,
                        const uint8_t *payload,
                        size_t len) {
    if (!w || w->fd < 0) return VIREO_ERR_BAD_STATE;
    if (len > UINT32_MAX) return VIREO_ERR_TOO_LARGE;

    const uint8_t *write_buf = payload;
    size_t write_len = len;
    uint8_t *cipher = NULL;

    if (w->encrypted && type == VIREO_WAL_TYPE_DATA && len > 0 && payload) {
        uint8_t nonce[12];
        uint8_t aad[24];
        vireo_crypto_make_nonce(part_id, (tx_id << 20) ^ seq, nonce);
        build_wal_aad(tx_id, part_id, seq, aad);
        int cerr = vireo_guard_encrypt(&w->enc_key, nonce, aad, sizeof(aad),
                                       payload, len, &cipher, &write_len);
        if (cerr != VIREO_OK) return cerr;
        if (write_len > UINT32_MAX) {
            free(cipher);
            return VIREO_ERR_TOO_LARGE;
        }
        write_buf = cipher;
    }

    size_t total = VIREO_WAL_HDR_SIZE + write_len + VIREO_WAL_TRL_SIZE;
    uint8_t hdr[VIREO_WAL_HDR_SIZE];
    memset(hdr, 0, sizeof(hdr));
    vireo_put_u32(hdr + 0,  VIREO_WAL_MAGIC);
    vireo_put_u16(hdr + 4,  (uint16_t)VIREO_WAL_VERSION);
    vireo_put_u16(hdr + 6,  type);
    vireo_put_u32(hdr + 8,  (uint32_t)write_len);
    vireo_put_u64(hdr + 12, tx_id);
    vireo_put_u64(hdr + 20, part_id);
    vireo_put_u64(hdr + 28, seq);

    uint32_t crc = vireo_crc32(hdr, sizeof(hdr));
    if (write_len > 0 && write_buf) {
        crc = vireo_crc32_update(crc, write_buf, write_len);
    }
    uint8_t trl[VIREO_WAL_TRL_SIZE];
    vireo_put_u32(trl, crc);

    int err = vireo_os_pwrite_all(w->fd, hdr, sizeof(hdr), w->seg_bytes);
    if (err == VIREO_OK && write_len > 0 && write_buf) {
        err = vireo_os_pwrite_all(w->fd, write_buf, write_len, w->seg_bytes + sizeof(hdr));
    }
    if (err == VIREO_OK) {
        err = vireo_os_pwrite_all(w->fd, trl, sizeof(trl), w->seg_bytes + sizeof(hdr) + write_len);
    }
    free(cipher);
    if (err != VIREO_OK) return err;

    w->seg_bytes += total;
    w->total_bytes += total;
    return VIREO_OK;
}

int vireo_wal_append_data(vireo_wal_t *w,
                          uint64_t tx_id,
                          uint64_t part_id,
                          uint64_t seq,
                          const uint8_t *payload,
                          size_t len) {
    return append_frame(w, (uint16_t)VIREO_WAL_TYPE_DATA, tx_id, part_id, seq, payload, len);
}

int vireo_wal_append_commit(vireo_wal_t *w, uint64_t tx_id, int do_sync) {
    int err = append_frame(w, (uint16_t)VIREO_WAL_TYPE_COMMIT, tx_id, 0, 0, NULL, 0);
    if (err != VIREO_OK) return err;
    if (do_sync) {
        err = vireo_wal_sync(w);
    }
    return err;
}

int vireo_wal_sync(vireo_wal_t *w) {
    if (!w || w->fd < 0) return VIREO_OK;
    int err = vireo_os_fsync(w->fd);
    if (err == VIREO_OK) w->fsync_count++;
    return err;
}

static void prune_old_segments(vireo_wal_t *w) {
    if (w->active_seg <= 1) return;
    /* Keep at most max_segments, and drop fully-checkpointed previous segments */
    uint32_t keep_from = (w->active_seg > w->max_segments) ? (w->active_seg - w->max_segments + 1u) : 1u;
    for (uint32_t s = 1; s < w->active_seg; s++) {
        if (s < keep_from || (w->seg_bytes == 0 && s < w->active_seg)) {
            char lp[VIREO_MAX_PATH_LEN], ip[VIREO_MAX_PATH_LEN];
            if (seg_path(w->wal_dir, s, "log", lp, sizeof(lp)) == VIREO_OK) (void)vireo_os_unlink(lp);
            if (seg_path(w->wal_dir, s, "idx", ip, sizeof(ip)) == VIREO_OK) (void)vireo_os_unlink(ip);
        }
    }
    (void)vireo_os_fsync_dir(w->wal_dir);
}

int vireo_wal_checkpoint(vireo_wal_t *w, uint64_t tx_id, int do_sync) {
    if (!w || w->fd < 0) return VIREO_ERR_BAD_STATE;
    int err = append_frame(w, (uint16_t)VIREO_WAL_TYPE_CHECKPOINT, tx_id, 0, 0, NULL, 0);
    if (err != VIREO_OK) return err;
    if (do_sync) {
        err = vireo_wal_sync(w);
        if (err != VIREO_OK) return err;
    }
    w->checkpoint_tx = tx_id;
    (void)write_wal_idx(w, w->active_seg, tx_id);

    /* Rotate and drop old segment once segment reaches threshold */
    if (w->seg_bytes >= w->max_seg_bytes) {
        uint32_t old_seg = w->active_seg;
        (void)vireo_os_close(w->fd);
        w->fd = -1;
        w->active_seg++;
        w->seg_bytes = 0;
        err = open_active_seg(w);
        if (err != VIREO_OK) return err;
        (void)write_wal_idx(w, w->active_seg, tx_id);
        /* Remove fully checkpointed segment immediately */
        char lp[VIREO_MAX_PATH_LEN], ip[VIREO_MAX_PATH_LEN];
        if (seg_path(w->wal_dir, old_seg, "log", lp, sizeof(lp)) == VIREO_OK) (void)vireo_os_unlink(lp);
        if (seg_path(w->wal_dir, old_seg, "idx", ip, sizeof(ip)) == VIREO_OK) (void)vireo_os_unlink(ip);
        prune_old_segments(w);
    }
    return VIREO_OK;
}

static int tx_list_contains(const uint64_t *arr, size_t n, uint64_t tx) {
    for (size_t i = 0; i < n; i++) {
        if (arr[i] == tx) return 1;
    }
    return 0;
}

static int tx_list_add(uint64_t **arr, size_t *n, size_t *cap, uint64_t tx) {
    if (tx_list_contains(*arr, *n, tx)) return VIREO_OK;
    if (*n == *cap) {
        size_t ncap = *cap == 0 ? 32u : (*cap * 2u);
        uint64_t *np = (uint64_t *)realloc(*arr, ncap * sizeof(uint64_t));
        if (!np) return VIREO_ERR_NO_MEMORY;
        *arr = np;
        *cap = ncap;
    }
    (*arr)[(*n)++] = tx;
    return VIREO_OK;
}

void vireo_wal_free_records(vireo_wal_record_t *recs, size_t count) {
    if (!recs) return;
    for (size_t i = 0; i < count; i++) {
        free(recs[i].payload);
    }
    free(recs);
}

int vireo_wal_recover(const char *root_dir,
                      uint64_t checkpoint_tx,
                      int repair,
                      const vireo_key_t *enc_key,
                      vireo_wal_record_t **out_recs,
                      size_t *out_count,
                      uint64_t *out_max_tx,
                      uint64_t *out_corrupt_frames,
                      uint32_t *out_max_seg) {
    if (!root_dir || !out_recs || !out_count) return VIREO_ERR_INVALID_ARG;
    *out_recs = NULL;
    *out_count = 0;
    if (out_max_tx) *out_max_tx = checkpoint_tx;
    if (out_corrupt_frames) *out_corrupt_frames = 0;
    if (out_max_seg) *out_max_seg = 1u;

    char wal_dir[VIREO_MAX_PATH_LEN];
    int err = vireo_os_join_path(wal_dir, sizeof(wal_dir), root_dir, "wal");
    if (err != VIREO_OK) return err;

    DIR *d = opendir(wal_dir);
    if (!d) return VIREO_OK;

    uint32_t *segs = NULL;
    size_t seg_cnt = 0, seg_cap = 0;
    struct dirent *ent;
    while ((ent = readdir(d)) != NULL) {
        unsigned s = 0;
        char tail = 0;
        if (strncmp(ent->d_name, "wal-", 4) == 0 &&
            isdigit((unsigned char)ent->d_name[4]) &&
            sscanf(ent->d_name, "wal-%u.log%c", &s, &tail) == 1 && s > 0) {
            if (seg_cnt == seg_cap) {
                size_t ncap = seg_cap == 0 ? 8u : seg_cap * 2u;
                uint32_t *np = (uint32_t *)realloc(segs, ncap * sizeof(uint32_t));
                if (!np) { free(segs); closedir(d); return VIREO_ERR_NO_MEMORY; }
                segs = np;
                seg_cap = ncap;
            }
            segs[seg_cnt++] = s;
        }
    }
    closedir(d);

    for (size_t i = 1; i < seg_cnt; i++) {
        uint32_t k = segs[i];
        size_t j = i;
        while (j > 0 && segs[j - 1] > k) { segs[j] = segs[j - 1]; j--; }
        segs[j] = k;
    }

    if (seg_cnt > 0 && out_max_seg) *out_max_seg = segs[seg_cnt - 1];

    vireo_wal_record_t *all_data = NULL;
    size_t data_cnt = 0, data_cap = 0;
    uint64_t *committed = NULL;
    size_t comm_cnt = 0, comm_cap = 0;
    uint64_t max_tx = checkpoint_tx;
    uint64_t corrupt_frames = 0;

    for (size_t si = 0; si < seg_cnt; si++) {
        char path[VIREO_MAX_PATH_LEN];
        if (seg_path(wal_dir, segs[si], "log", path, sizeof(path)) != VIREO_OK) continue;

        int fd = -1;
        if (repair) err = vireo_os_open_rw(path, 0600, 0, &fd);
        else err = vireo_os_open_read(path, &fd);
        if (err != VIREO_OK) continue;

        uint64_t fsz = 0;
        if (vireo_os_file_size(path, &fsz) != VIREO_OK) { vireo_os_close(fd); continue; }

        uint64_t off = 0;
        uint64_t valid_end = 0;
        int need_trunc = 0;

        while (off < fsz) {
            if (fsz - off < VIREO_WAL_HDR_SIZE + VIREO_WAL_TRL_SIZE) {
                corrupt_frames++;
                need_trunc = 1;
                break;
            }
            uint8_t hdr[VIREO_WAL_HDR_SIZE];
            size_t got = 0;
            if (vireo_os_pread_exact(fd, hdr, sizeof(hdr), off, &got) != VIREO_OK || got != sizeof(hdr)) {
                corrupt_frames++;
                need_trunc = 1;
                break;
            }
            if (vireo_get_u32(hdr + 0) != VIREO_WAL_MAGIC) {
                corrupt_frames++;
                need_trunc = 1;
                break;
            }
            uint16_t ver   = vireo_get_u16(hdr + 4);
            uint16_t ftype = vireo_get_u16(hdr + 6);
            uint32_t plen  = vireo_get_u32(hdr + 8);
            uint64_t tx_id = vireo_get_u64(hdr + 12);
            uint64_t pid   = vireo_get_u64(hdr + 20);
            uint64_t seq   = vireo_get_u64(hdr + 28);

            if (plen > 32u * 1024u * 1024u ||
                fsz - off - VIREO_WAL_HDR_SIZE - VIREO_WAL_TRL_SIZE < plen) {
                corrupt_frames++;
                need_trunc = 1;
                break;
            }

            uint8_t *payload = NULL;
            if (plen > 0) {
                payload = (uint8_t *)malloc(plen);
                if (!payload) { vireo_os_close(fd); err = VIREO_ERR_NO_MEMORY; goto fail; }
                size_t pgot = 0;
                if (vireo_os_pread_exact(fd, payload, plen, off + VIREO_WAL_HDR_SIZE, &pgot) != VIREO_OK ||
                    pgot != plen) {
                    free(payload);
                    corrupt_frames++;
                    need_trunc = 1;
                    break;
                }
            }

            uint8_t trl[VIREO_WAL_TRL_SIZE];
            size_t tgot = 0;
            if (vireo_os_pread_exact(fd, trl, sizeof(trl), off + VIREO_WAL_HDR_SIZE + plen, &tgot) != VIREO_OK ||
                tgot != sizeof(trl)) {
                free(payload);
                corrupt_frames++;
                need_trunc = 1;
                break;
            }

            uint32_t expect_crc = vireo_get_u32(trl);
            uint32_t actual_crc = vireo_crc32(hdr, sizeof(hdr));
            if (plen > 0 && payload) actual_crc = vireo_crc32_update(actual_crc, payload, plen);
            if (expect_crc != actual_crc) {
                free(payload);
                corrupt_frames++;
                need_trunc = 1;
                break;
            }

            if (ver == 0 || ver > VIREO_WAL_VERSION) {
                free(payload);
                corrupt_frames++;
                need_trunc = 1;
                break;
            }

            if (tx_id > max_tx) max_tx = tx_id;

            if (ftype == VIREO_WAL_TYPE_DATA && tx_id > checkpoint_tx) {
                uint8_t *rec_payload = payload;
                size_t rec_len = plen;
                if (enc_key && plen > 0 && payload) {
                    uint8_t aad[24];
                    build_wal_aad(tx_id, pid, seq, aad);
                    uint8_t *plain = NULL;
                    size_t plain_len = 0;
                    int derr = vireo_guard_decrypt(enc_key, payload, plen, aad, sizeof(aad),
                                                   &plain, &plain_len);
                    free(payload);
                    if (derr != VIREO_OK) {
                        if (derr == VIREO_ERR_AUTH_FAILED) {
                            vireo_os_close(fd);
                            err = VIREO_ERR_AUTH_FAILED;
                            goto fail;
                        }
                        corrupt_frames++;
                        need_trunc = 1;
                        break;
                    }
                    rec_payload = plain;
                    rec_len = plain_len;
                }
                if (data_cnt == data_cap) {
                    size_t ncap = data_cap == 0 ? 64u : data_cap * 2u;
                    vireo_wal_record_t *np = (vireo_wal_record_t *)realloc(all_data, ncap * sizeof(*np));
                    if (!np) { free(rec_payload); vireo_os_close(fd); err = VIREO_ERR_NO_MEMORY; goto fail; }
                    all_data = np;
                    data_cap = ncap;
                }
                all_data[data_cnt].tx_id = tx_id;
                all_data[data_cnt].part_id = pid;
                all_data[data_cnt].seq = seq;
                all_data[data_cnt].payload = rec_payload;
                all_data[data_cnt].len = rec_len;
                data_cnt++;
            } else {
                free(payload);
                if (ftype == VIREO_WAL_TYPE_COMMIT && tx_id > checkpoint_tx) {
                    if (tx_list_add(&committed, &comm_cnt, &comm_cap, tx_id) != VIREO_OK) {
                        vireo_os_close(fd);
                        err = VIREO_ERR_NO_MEMORY;
                        goto fail;
                    }
                } else if (ftype == VIREO_WAL_TYPE_CHECKPOINT && tx_id > checkpoint_tx) {
                    checkpoint_tx = tx_id;
                }
            }

            off += VIREO_WAL_HDR_SIZE + plen + VIREO_WAL_TRL_SIZE;
            valid_end = off;
        }

        if (repair && need_trunc) {
            (void)vireo_os_truncate(fd, valid_end);
            (void)vireo_os_fsync(fd);
        }
        vireo_os_close(fd);
    }

    /* Filter only DATA frames belonging to committed tx_id > final checkpoint_tx */
    vireo_wal_record_t *out = NULL;
    size_t out_n = 0;
    if (data_cnt > 0 && comm_cnt > 0) {
        out = (vireo_wal_record_t *)malloc(data_cnt * sizeof(*out));
        if (!out) { err = VIREO_ERR_NO_MEMORY; goto fail; }
        for (size_t i = 0; i < data_cnt; i++) {
            if (all_data[i].tx_id > checkpoint_tx &&
                tx_list_contains(committed, comm_cnt, all_data[i].tx_id)) {
                out[out_n++] = all_data[i];
                all_data[i].payload = NULL;
            } else {
                free(all_data[i].payload);
                all_data[i].payload = NULL;
            }
        }
    } else {
        for (size_t i = 0; i < data_cnt; i++) free(all_data[i].payload);
    }

    free(all_data);
    free(committed);
    free(segs);

    *out_recs = out;
    *out_count = out_n;
    if (out_max_tx) *out_max_tx = max_tx;
    if (out_corrupt_frames) *out_corrupt_frames = corrupt_frames;
    return VIREO_OK;

fail:
    vireo_wal_free_records(all_data, data_cnt);
    free(committed);
    free(segs);
    return err;
}
