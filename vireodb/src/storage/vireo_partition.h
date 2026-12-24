#ifndef VIREO_PARTITION_H
#define VIREO_PARTITION_H

#include "vireodb.h"
#include "vireo_index.h"
#include "vireo_manifest.h"
#include <stddef.h>
#include <stdint.h>

#define VIREO_VDB_MAGIC      0x42445256u /* "VRDB" LE */
#define VIREO_BLK_MAGIC      0x4B4C4256u /* "VBLK" LE */
#define VIREO_FTR_MAGIC      0x52544656u /* "VFTR" LE */
#define VIREO_VDB_HDR_SIZE   64u
#define VIREO_BLK_HDR_SIZE   56u
#define VIREO_VDB_FTR_SIZE   64u

typedef struct vireo_block_hdr {
    uint32_t magic;
    uint32_t version;
    uint32_t block_len;     /* payload bytes following header */
    uint32_t record_count;
    int64_t  min_ts_ms;
    int64_t  max_ts_ms;
    uint64_t min_seq;
    uint64_t max_seq;
    uint32_t level_mask;
    uint32_t payload_crc32;
} vireo_block_hdr_t;

/* Initialize a new .vdb partition file with 64-byte header. */
int vireo_part_create_file(const char *path,
                           uint64_t part_id,
                           const char *category,
                           int64_t created_ts_ms,
                           uint32_t file_mode,
                           int *out_fd);

/* Verify a .vdb file header. */
int vireo_part_verify_header(int fd, uint64_t *out_part_id, uint32_t *out_version);

/*
 * Append a Record Block at the end of a .vdb file.
 * Sets *out_offset to the block start offset in the file.
 * If partial_fault != 0, writes a truncated block to simulate crash.
 */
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
                            uint64_t *out_new_size);

/* Read a block header at offset. */
int vireo_part_read_block_hdr(int fd, uint64_t offset, vireo_block_hdr_t *out_hdr);

/* Read, CRC-verify, and optionally decrypt block payload. Caller frees *out_payload. */
int vireo_part_read_block_payload(int fd,
                                  uint64_t part_id,
                                  uint64_t block_offset,
                                  const vireo_block_hdr_t *hdr,
                                  const vireo_key_t *enc_key,
                                  uint8_t **out_payload,
                                  size_t *out_payload_len);

/* Write footer on seal (optional index offset/len recorded). */
int vireo_part_write_footer(int fd,
                            uint64_t footer_offset,
                            const vireo_part_meta_t *pm,
                            uint64_t *out_new_size);

/*
 * Scan a .vdb file from VIREO_VDB_HDR_SIZE, rebuild sparse+bloom index,
 * compute accurate stats, detect corrupt blocks/truncated tail, and optionally
 * truncate an incomplete tail (when repair != 0).
 */
int vireo_part_scan_and_index(const char *vdb_path,
                              uint64_t part_id,
                              int repair,
                              const vireo_key_t *enc_key,
                              vireo_part_meta_t *io_pm,
                              vireo_part_index_t *out_idx,
                              uint64_t *out_corrupt_blocks,
                              uint64_t *out_valid_end);

/* Re-encrypt every block of src_vdb into dst_vdb preserving block offsets and footer. */
int vireo_part_reencrypt_file(const char *src_vdb,
                              const char *dst_vdb,
                              uint64_t part_id,
                              const vireo_key_t *old_key,
                              const vireo_key_t *new_key,
                              uint32_t file_mode,
                              uint64_t *out_new_size);

#endif /* VIREO_PARTITION_H */
