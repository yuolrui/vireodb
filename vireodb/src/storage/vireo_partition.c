#include "vireo_partition.h"
#include "vireo_crc.h"
#include "vireo_crypto.h"
#include "vireo_os.h"
#include "vireo_record.h"

#include <stdlib.h>
#include <string.h>

static void build_block_aad(uint64_t part_id,
                            uint64_t file_offset,
                            uint32_t record_count,
                            int64_t min_ts_ms,
                            int64_t max_ts_ms,
                            uint64_t min_seq,
                            uint64_t max_seq,
                            uint32_t level_mask,
                            uint8_t aad[56]) {
    vireo_put_u64(aad + 0,  part_id);
    vireo_put_u64(aad + 8,  file_offset);
    vireo_put_u32(aad + 16, record_count);
    vireo_put_u32(aad + 20, level_mask);
    vireo_put_u64(aad + 24, (uint64_t)min_ts_ms);
    vireo_put_u64(aad + 32, (uint64_t)max_ts_ms);
    vireo_put_u64(aad + 40, min_seq);
    vireo_put_u64(aad + 48, max_seq);
}

static void encode_block_hdr(uint8_t buf[VIREO_BLK_HDR_SIZE], const vireo_block_hdr_t *h) {
    memset(buf, 0, VIREO_BLK_HDR_SIZE);
    vireo_put_u32(buf + 0,  h->magic);
    vireo_put_u32(buf + 4,  h->version);
    vireo_put_u32(buf + 8,  h->block_len);
    vireo_put_u32(buf + 12, h->record_count);
    vireo_put_u64(buf + 16, (uint64_t)h->min_ts_ms);
    vireo_put_u64(buf + 24, (uint64_t)h->max_ts_ms);
    vireo_put_u64(buf + 32, h->min_seq);
    vireo_put_u64(buf + 40, h->max_seq);
    vireo_put_u32(buf + 48, h->level_mask);
    vireo_put_u32(buf + 52, h->payload_crc32);
}

static void decode_block_hdr(const uint8_t buf[VIREO_BLK_HDR_SIZE], vireo_block_hdr_t *h) {
    h->magic         = vireo_get_u32(buf + 0);
    h->version       = vireo_get_u32(buf + 4);
    h->block_len     = vireo_get_u32(buf + 8);
    h->record_count  = vireo_get_u32(buf + 12);
    h->min_ts_ms     = (int64_t)vireo_get_u64(buf + 16);
    h->max_ts_ms     = (int64_t)vireo_get_u64(buf + 24);
    h->min_seq       = vireo_get_u64(buf + 32);
    h->max_seq       = vireo_get_u64(buf + 40);
    h->level_mask    = vireo_get_u32(buf + 48);
    h->payload_crc32 = vireo_get_u32(buf + 52);
}

int vireo_part_create_file(const char *path,
                           uint64_t part_id,
                           const char *category,
                           int64_t created_ts_ms,
                           uint32_t file_mode,
                           int *out_fd) {
    if (!path || !category || !out_fd) return VIREO_ERR_INVALID_ARG;
    *out_fd = -1;

    int fd = -1;
    int err = vireo_os_open_rw(path, file_mode, 1, &fd);
    if (err != VIREO_OK) return err;

    uint8_t hdr[VIREO_VDB_HDR_SIZE];
    memset(hdr, 0, sizeof(hdr));
    vireo_put_u32(hdr + 0, VIREO_VDB_MAGIC);
    vireo_put_u32(hdr + 4, VIREO_FORMAT_VERSION);
    vireo_put_u64(hdr + 8, part_id);
    vireo_put_u64(hdr + 16, (uint64_t)created_ts_ms);
    vireo_put_u32(hdr + 24, 0u); /* flags */
    size_t clen = strlen(category);
    if (clen >= 32) clen = 31;
    memcpy(hdr + 28, category, clen);
    uint32_t crc = vireo_crc32(hdr, 60);
    vireo_put_u32(hdr + 60, crc);

    err = vireo_os_pwrite_all(fd, hdr, sizeof(hdr), 0);
    if (err == VIREO_OK) err = vireo_os_fsync(fd);
    if (err != VIREO_OK) {
        vireo_os_close(fd);
        (void)vireo_os_unlink(path);
        return err;
    }
    *out_fd = fd;
    return VIREO_OK;
}

int vireo_part_verify_header(int fd, uint64_t *out_part_id, uint32_t *out_version) {
    uint8_t hdr[VIREO_VDB_HDR_SIZE];
    size_t got = 0;
    int err = vireo_os_pread_exact(fd, hdr, sizeof(hdr), 0, &got);
    if (err != VIREO_OK) return err;
    if (got != sizeof(hdr)) return VIREO_ERR_CORRUPT;
    if (vireo_get_u32(hdr + 0) != VIREO_VDB_MAGIC) return VIREO_ERR_CORRUPT;
    uint32_t ecrc = vireo_get_u32(hdr + 60);
    uint32_t acrc = vireo_crc32(hdr, 60);
    if (ecrc != acrc) return VIREO_ERR_CHECKSUM;
    uint32_t ver = vireo_get_u32(hdr + 4);
    if (ver == 0 || ver > VIREO_FORMAT_VERSION) return VIREO_ERR_VERSION_MISMATCH;
    if (out_part_id) *out_part_id = vireo_get_u64(hdr + 8);
    if (out_version) *out_version = ver;
    return VIREO_OK;
}

int vireo_part_append_block(int fd,
                            uint64_t part_id,
                            uint64_t file_offset,
                            const uint8_t *payload,
                            size_t payload_len,
                            uint32_t record_count,
                            int64_t min_ts_ms,
                            int64_t max_ts_ms,
                            uint64_t min_seq,
                            uint64_t max_seq,
                            uint32_t level_mask,
                            const vireo_key_t *enc_key,
                            int partial_fault,
                            uint64_t *out_offset,
                            uint64_t *out_new_size) {
    if (fd < 0 || (!payload && payload_len > 0)) return VIREO_ERR_INVALID_ARG;
    if (payload_len > UINT32_MAX) return VIREO_ERR_TOO_LARGE;

    const uint8_t *write_buf = payload;
    size_t write_len = payload_len;
    uint8_t *cipher = NULL;

    if (enc_key) {
        uint8_t nonce[12];
        uint8_t aad[56];
        vireo_crypto_make_nonce(part_id, file_offset, nonce);
        build_block_aad(part_id, file_offset, record_count,
                        min_ts_ms, max_ts_ms, min_seq, max_seq, level_mask, aad);
        int cerr = vireo_guard_encrypt(enc_key, nonce, aad, sizeof(aad),
                                       payload, payload_len, &cipher, &write_len);
        if (cerr != VIREO_OK) return cerr;
        if (write_len > UINT32_MAX) {
            free(cipher);
            return VIREO_ERR_TOO_LARGE;
        }
        write_buf = cipher;
    }

    vireo_block_hdr_t h;
    h.magic         = VIREO_BLK_MAGIC;
    h.version       = VIREO_FORMAT_VERSION;
    h.block_len     = (uint32_t)write_len;
    h.record_count  = record_count;
    h.min_ts_ms     = min_ts_ms;
    h.max_ts_ms     = max_ts_ms;
    h.min_seq       = min_seq;
    h.max_seq       = max_seq;
    h.level_mask    = level_mask;
    h.payload_crc32 = vireo_crc32(write_buf, write_len);

    uint8_t hbuf[VIREO_BLK_HDR_SIZE];
    encode_block_hdr(hbuf, &h);

    int err = vireo_os_pwrite_all(fd, hbuf, sizeof(hbuf), file_offset);
    if (err != VIREO_OK) { free(cipher); return err; }

    if (partial_fault) {
        size_t trunc_len = write_len / 2u;
        if (trunc_len > 0) {
            (void)vireo_os_pwrite_all(fd, write_buf, trunc_len, file_offset + VIREO_BLK_HDR_SIZE);
        }
        free(cipher);
        return VIREO_ERR_IO;
    }

    if (write_len > 0) {
        err = vireo_os_pwrite_all(fd, write_buf, write_len, file_offset + VIREO_BLK_HDR_SIZE);
        if (err != VIREO_OK) { free(cipher); return err; }
    }

    free(cipher);
    if (out_offset) *out_offset = file_offset;
    if (out_new_size) *out_new_size = file_offset + VIREO_BLK_HDR_SIZE + write_len;
    return VIREO_OK;
}

int vireo_part_read_block_hdr(int fd, uint64_t offset, vireo_block_hdr_t *out_hdr) {
    if (fd < 0 || !out_hdr) return VIREO_ERR_INVALID_ARG;
    uint8_t hbuf[VIREO_BLK_HDR_SIZE];
    size_t got = 0;
    int err = vireo_os_pread_exact(fd, hbuf, sizeof(hbuf), offset, &got);
    if (err != VIREO_OK) return err;
    if (got != sizeof(hbuf)) return VIREO_ERR_CORRUPT;
    decode_block_hdr(hbuf, out_hdr);
    if (out_hdr->magic == VIREO_FTR_MAGIC) return VIREO_ERR_NOT_FOUND; /* hit footer */
    if (out_hdr->magic != VIREO_BLK_MAGIC) return VIREO_ERR_CORRUPT;
    if (out_hdr->version == 0 || out_hdr->version > VIREO_FORMAT_VERSION) {
        return VIREO_ERR_VERSION_MISMATCH;
    }
    return VIREO_OK;
}

int vireo_part_read_block_payload(int fd,
                                  uint64_t part_id,
                                  uint64_t block_offset,
                                  const vireo_block_hdr_t *hdr,
                                  const vireo_key_t *enc_key,
                                  uint8_t **out_payload,
                                  size_t *out_payload_len) {
    if (fd < 0 || !hdr || !out_payload) return VIREO_ERR_INVALID_ARG;
    *out_payload = NULL;
    if (out_payload_len) *out_payload_len = 0;
    if (hdr->block_len > 64u * 1024u * 1024u) return VIREO_ERR_TOO_LARGE;

    uint8_t *buf = (uint8_t *)malloc(hdr->block_len > 0 ? hdr->block_len : 1);
    if (!buf) return VIREO_ERR_NO_MEMORY;

    size_t got = 0;
    int err = vireo_os_pread_exact(fd, buf, hdr->block_len, block_offset + VIREO_BLK_HDR_SIZE, &got);
    if (err != VIREO_OK || got != hdr->block_len) {
        free(buf);
        return err != VIREO_OK ? err : VIREO_ERR_CORRUPT;
    }
    uint32_t crc = vireo_crc32(buf, hdr->block_len);
    if (crc != hdr->payload_crc32) {
        free(buf);
        return VIREO_ERR_CHECKSUM;
    }

    if (enc_key) {
        uint8_t aad[56];
        build_block_aad(part_id, block_offset, hdr->record_count,
                        hdr->min_ts_ms, hdr->max_ts_ms, hdr->min_seq, hdr->max_seq,
                        hdr->level_mask, aad);
        uint8_t *plain = NULL;
        size_t plain_len = 0;
        err = vireo_guard_decrypt(enc_key, buf, hdr->block_len, aad, sizeof(aad),
                                  &plain, &plain_len);
        free(buf);
        if (err != VIREO_OK) return err;
        *out_payload = plain;
        if (out_payload_len) *out_payload_len = plain_len;
        return VIREO_OK;
    }

    *out_payload = buf;
    if (out_payload_len) *out_payload_len = hdr->block_len;
    return VIREO_OK;
}

int vireo_part_write_footer(int fd,
                            uint64_t footer_offset,
                            const vireo_part_meta_t *pm,
                            uint64_t *out_new_size) {
    if (fd < 0 || !pm) return VIREO_ERR_INVALID_ARG;
    uint8_t ftr[VIREO_VDB_FTR_SIZE];
    memset(ftr, 0, sizeof(ftr));
    vireo_put_u32(ftr + 0,  VIREO_FTR_MAGIC);
    vireo_put_u32(ftr + 4,  VIREO_FORMAT_VERSION);
    vireo_put_u64(ftr + 8,  pm->record_count);
    vireo_put_u64(ftr + 16, pm->logical_bytes);
    vireo_put_u64(ftr + 24, (uint64_t)pm->min_ts_ms);
    vireo_put_u64(ftr + 32, (uint64_t)pm->max_ts_ms);
    vireo_put_u64(ftr + 40, pm->min_seq);
    vireo_put_u64(ftr + 48, pm->max_seq);
    vireo_put_u32(ftr + 56, pm->data_crc32);
    uint32_t crc = vireo_crc32(ftr, 60);
    vireo_put_u32(ftr + 60, crc);

    int err = vireo_os_pwrite_all(fd, ftr, sizeof(ftr), footer_offset);
    if (err == VIREO_OK) err = vireo_os_fsync(fd);
    if (err == VIREO_OK && out_new_size) *out_new_size = footer_offset + sizeof(ftr);
    return err;
}

int vireo_part_scan_and_index(const char *vdb_path,
                              uint64_t part_id,
                              int repair,
                              const vireo_key_t *enc_key,
                              vireo_part_meta_t *io_pm,
                              vireo_part_index_t *out_idx,
                              uint64_t *out_corrupt_blocks,
                              uint64_t *out_valid_end) {
    if (!vdb_path || !io_pm) return VIREO_ERR_INVALID_ARG;
    if (out_corrupt_blocks) *out_corrupt_blocks = 0;
    if (out_valid_end) *out_valid_end = VIREO_VDB_HDR_SIZE;

    int fd = -1;
    int err = repair ? vireo_os_open_rw(vdb_path, 0600, 0, &fd)
                     : vireo_os_open_read(vdb_path, &fd);
    if (err != VIREO_OK) return err;

    uint64_t file_sz = 0;
    err = vireo_os_file_size(vdb_path, &file_sz);
    if (err != VIREO_OK) { vireo_os_close(fd); return err; }

    err = vireo_part_verify_header(fd, NULL, NULL);
    if (err != VIREO_OK) {
        vireo_os_close(fd);
        return err;
    }

    if (out_idx) vireo_index_init(out_idx, part_id);

    uint64_t off = VIREO_VDB_HDR_SIZE;
    uint64_t valid_end = VIREO_VDB_HDR_SIZE;
    uint64_t total_recs = 0;
    uint64_t logical_bytes = 0;
    int64_t min_ts = 0, max_ts = 0;
    uint64_t min_seq = 0, max_seq = 0;
    int have_any = 0;
    uint64_t corrupt_blocks = 0;
    uint32_t data_crc = 0;
    int saw_footer = 0;

    while (off < file_sz) {
        if (file_sz - off < 4u) {
            corrupt_blocks++;
            break;
        }
        uint8_t magbuf[4];
        size_t mg = 0;
        if (vireo_os_pread_exact(fd, magbuf, 4, off, &mg) != VIREO_OK || mg != 4) {
            corrupt_blocks++;
            break;
        }
        uint32_t magic = vireo_get_u32(magbuf);
        if (magic == VIREO_FTR_MAGIC) {
            if (file_sz - off >= VIREO_VDB_FTR_SIZE) {
                saw_footer = 1;
                valid_end = off + VIREO_VDB_FTR_SIZE;
            }
            break;
        }
        if (magic != VIREO_BLK_MAGIC || file_sz - off < VIREO_BLK_HDR_SIZE) {
            corrupt_blocks++;
            break;
        }

        vireo_block_hdr_t bh;
        err = vireo_part_read_block_hdr(fd, off, &bh);
        if (err != VIREO_OK) {
            corrupt_blocks++;
            break;
        }
        if (file_sz - off - VIREO_BLK_HDR_SIZE < bh.block_len) {
            /* Incomplete tail block */
            corrupt_blocks++;
            break;
        }

        uint8_t *payload = NULL;
        size_t plen = 0;
        err = vireo_part_read_block_payload(fd, part_id, off, &bh, enc_key, &payload, &plen);
        if (err != VIREO_OK) {
            corrupt_blocks++;
            /* If more bytes follow, skip this corrupt block if plausible, else stop */
            if (bh.block_len <= file_sz - off - VIREO_BLK_HDR_SIZE) {
                uint64_t next_off = off + VIREO_BLK_HDR_SIZE + bh.block_len;
                if (file_sz - next_off >= 4u) {
                    uint8_t nmag[4];
                    size_t ng = 0;
                    if (vireo_os_pread_exact(fd, nmag, 4, next_off, &ng) == VIREO_OK && ng == 4 &&
                        (vireo_get_u32(nmag) == VIREO_BLK_MAGIC || vireo_get_u32(nmag) == VIREO_FTR_MAGIC)) {
                        off = next_off;
                        valid_end = next_off;
                        continue;
                    }
                }
            }
            break;
        }

        vireo_idx_entry_t ie;
        memset(&ie, 0, sizeof(ie));
        ie.block_offset = off;
        ie.block_len    = bh.block_len;
        ie.record_count = bh.record_count;
        ie.min_ts_ms    = bh.min_ts_ms;
        ie.max_ts_ms    = bh.max_ts_ms;
        ie.min_seq      = bh.min_seq;
        ie.max_seq      = bh.max_seq;
        ie.level_mask   = bh.level_mask;

        /* Scan records inside block to populate bloom filters */
        size_t pos = 0;
        while (pos < plen) {
            vireo_record_t rec;
            size_t consumed = 0;
            if (vireo_record_decode(payload + pos, plen - pos, &rec, &consumed) != VIREO_OK) {
                corrupt_blocks++;
                break;
            }
            if (rec.device_id && rec.device_id[0]) {
                vireo_bloom_add_str(&ie.device_bloom, rec.device_id);
            }
            vireo_bloom_add_u64(&ie.event_bloom, (uint64_t)rec.event_type);
            vireo_record_free_decoded(&rec);
            pos += consumed;
        }

        data_crc = vireo_crc32_update(data_crc, payload, plen);
        free(payload);

        if (out_idx) {
            (void)vireo_index_add(out_idx, &ie);
        }

        total_recs += bh.record_count;
        logical_bytes += plen;
        if (!have_any) {
            min_ts = bh.min_ts_ms;
            max_ts = bh.max_ts_ms;
            min_seq = bh.min_seq;
            max_seq = bh.max_seq;
            have_any = 1;
        } else {
            if (bh.min_ts_ms < min_ts) min_ts = bh.min_ts_ms;
            if (bh.max_ts_ms > max_ts) max_ts = bh.max_ts_ms;
            if (bh.min_seq < min_seq) min_seq = bh.min_seq;
            if (bh.max_seq > max_seq) max_seq = bh.max_seq;
        }

        off += VIREO_BLK_HDR_SIZE + bh.block_len;
        valid_end = off;
    }

    if (repair && !saw_footer && corrupt_blocks > 0 && valid_end < file_sz) {
        (void)vireo_os_truncate(fd, valid_end);
        (void)vireo_os_fsync(fd);
    }

    vireo_os_close(fd);

    io_pm->record_count = total_recs;
    io_pm->logical_bytes = logical_bytes;
    io_pm->physical_bytes = valid_end;
    io_pm->data_crc32 = data_crc;
    if (have_any) {
        io_pm->min_ts_ms = min_ts;
        io_pm->max_ts_ms = max_ts;
        io_pm->min_seq = min_seq;
        io_pm->max_seq = max_seq;
    }
    io_pm->corrupt_records += corrupt_blocks;
    if (out_corrupt_blocks) *out_corrupt_blocks = corrupt_blocks;
    if (out_valid_end) *out_valid_end = valid_end;
    return VIREO_OK;
}

int vireo_part_reencrypt_file(const char *src_vdb,
                              const char *dst_vdb,
                              uint64_t part_id,
                              const vireo_key_t *old_key,
                              const vireo_key_t *new_key,
                              uint32_t file_mode,
                              uint64_t *out_new_size) {
    if (!src_vdb || !dst_vdb || !old_key || !new_key) return VIREO_ERR_INVALID_ARG;
    if (out_new_size) *out_new_size = 0;

    int src_fd = -1;
    int err = vireo_os_open_read(src_vdb, &src_fd);
    if (err != VIREO_OK) return err;

    uint64_t file_sz = 0;
    err = vireo_os_file_size(src_vdb, &file_sz);
    if (err != VIREO_OK) { vireo_os_close(src_fd); return err; }

    err = vireo_part_verify_header(src_fd, NULL, NULL);
    if (err != VIREO_OK) { vireo_os_close(src_fd); return err; }

    uint8_t file_hdr[VIREO_VDB_HDR_SIZE];
    size_t got = 0;
    err = vireo_os_pread_exact(src_fd, file_hdr, sizeof(file_hdr), 0, &got);
    if (err != VIREO_OK || got != sizeof(file_hdr)) {
        vireo_os_close(src_fd);
        return err != VIREO_OK ? err : VIREO_ERR_CORRUPT;
    }

    int dst_fd = -1;
    err = vireo_os_open_rw(dst_vdb, file_mode ? file_mode : 0600u, 1, &dst_fd);
    if (err != VIREO_OK) { vireo_os_close(src_fd); return err; }

    err = vireo_os_pwrite_all(dst_fd, file_hdr, sizeof(file_hdr), 0);
    if (err != VIREO_OK) goto fail;

    uint64_t off = VIREO_VDB_HDR_SIZE;
    uint64_t out_sz = VIREO_VDB_HDR_SIZE;
    while (off < file_sz) {
        uint8_t magbuf[4];
        size_t mg = 0;
        err = vireo_os_pread_exact(src_fd, magbuf, 4u, off, &mg);
        if (err != VIREO_OK || mg != 4u) { err = VIREO_ERR_CORRUPT; goto fail; }

        uint32_t magic = vireo_get_u32(magbuf);
        if (magic == VIREO_FTR_MAGIC) {
            if (file_sz - off < VIREO_VDB_FTR_SIZE) { err = VIREO_ERR_CORRUPT; goto fail; }
            uint8_t ftr[VIREO_VDB_FTR_SIZE];
            err = vireo_os_pread_exact(src_fd, ftr, sizeof(ftr), off, &got);
            if (err != VIREO_OK || got != sizeof(ftr)) { err = VIREO_ERR_CORRUPT; goto fail; }
            err = vireo_os_pwrite_all(dst_fd, ftr, sizeof(ftr), out_sz);
            if (err != VIREO_OK) goto fail;
            out_sz += sizeof(ftr);
            break;
        }

        if (file_sz - off < VIREO_BLK_HDR_SIZE) { err = VIREO_ERR_CORRUPT; goto fail; }
        vireo_block_hdr_t bh;
        err = vireo_part_read_block_hdr(src_fd, off, &bh);
        if (err != VIREO_OK) goto fail;
        if (file_sz - off - VIREO_BLK_HDR_SIZE < bh.block_len) { err = VIREO_ERR_CORRUPT; goto fail; }

        uint8_t *plain = NULL;
        size_t plain_len = 0;
        err = vireo_part_read_block_payload(src_fd, part_id, off, &bh, old_key, &plain, &plain_len);
        if (err != VIREO_OK) goto fail;

        uint64_t new_blk_off = 0;
        uint64_t new_end = 0;
        err = vireo_part_append_block(dst_fd, part_id, out_sz, plain, plain_len,
                                      bh.record_count, bh.min_ts_ms, bh.max_ts_ms,
                                      bh.min_seq, bh.max_seq, bh.level_mask,
                                      new_key, 0, &new_blk_off, &new_end);
        vireo_guard_zeroize(plain, plain_len);
        free(plain);
        if (err != VIREO_OK) goto fail;

        off += VIREO_BLK_HDR_SIZE + bh.block_len;
        out_sz = new_end;
    }

    err = vireo_os_fsync(dst_fd);
    vireo_os_close(dst_fd);
    vireo_os_close(src_fd);
    if (err != VIREO_OK) {
        (void)vireo_os_unlink(dst_vdb);
        return err;
    }
    if (out_new_size) *out_new_size = out_sz;
    return VIREO_OK;

fail:
    vireo_os_close(dst_fd);
    vireo_os_close(src_fd);
    (void)vireo_os_unlink(dst_vdb);
    return err;
}
