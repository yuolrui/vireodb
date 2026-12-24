#ifndef VIREO_ARCHIVE_H
#define VIREO_ARCHIVE_H

#include "vireodb.h"
#include "vireo_manifest.h"
#include <stddef.h>
#include <stdint.h>

#define VIREO_ARCH_MAGIC   0x415A5256u /* "VRZA" LE */
#define VIREO_ARCH_VERSION 1u
#define VIREO_ARCH_HDR_LEN 64u

/*
 * Built-in pure C11 lossless LZ77-style byte stream codec (zero dependencies).
 * Produces output buffer allocated with malloc (caller frees).
 */
int vireo_lz_compress(const uint8_t *src, size_t src_len, uint8_t **out_dst, size_t *out_len);
int vireo_lz_decompress(const uint8_t *src, size_t src_len, size_t expect_len, uint8_t **out_dst);

/* Compress a sealed .vdb file into a .vdb.vza archive container atomically. */
int vireo_archive_compress_file(const char *vdb_path,
                                const char *archive_path,
                                const char *tmp_dir,
                                const vireo_part_meta_t *pm,
                                uint32_t file_mode,
                                uint64_t *out_archive_bytes);

/* Decompress and CRC-verify a .vdb.vza archive into a destination .vdb file. */
int vireo_archive_decompress_file(const char *archive_path,
                                  const char *out_vdb_path,
                                  uint32_t file_mode);

/* Validate archive header & compressed payload CRC32 without full write. */
int vireo_archive_verify_file(const char *archive_path, uint64_t *out_orig_size);

#endif /* VIREO_ARCHIVE_H */
