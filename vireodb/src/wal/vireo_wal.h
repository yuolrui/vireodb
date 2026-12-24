#ifndef VIREO_WAL_H
#define VIREO_WAL_H

#include "vireodb.h"
#include <stddef.h>
#include <stdint.h>

#define VIREO_WAL_MAGIC      0x4C415756u /* "VWAL" LE */
#define VIREO_WAL_VERSION    1u
#define VIREO_WAL_HDR_SIZE   36u
#define VIREO_WAL_TRL_SIZE   4u

#define VIREO_WAL_TYPE_DATA       1u
#define VIREO_WAL_TYPE_COMMIT     2u
#define VIREO_WAL_TYPE_CHECKPOINT 3u

typedef struct vireo_wal_record {
    uint64_t tx_id;
    uint64_t part_id;
    uint64_t seq;
    uint8_t *payload;
    size_t   len;
} vireo_wal_record_t;

typedef struct vireo_wal {
    char wal_dir[VIREO_MAX_PATH_LEN];
    uint32_t file_mode;
    uint32_t active_seg;
    uint64_t max_seg_bytes;
    uint32_t max_segments;
    int fd;
    uint64_t seg_bytes;
    uint64_t next_tx_id;
    uint64_t checkpoint_tx;
    uint64_t total_bytes;
    uint64_t fsync_count;
    int      encrypted;
    vireo_key_t enc_key;
} vireo_wal_t;

int vireo_wal_open(vireo_wal_t *w,
                   const char *root_dir,
                   uint32_t active_seg,
                   uint64_t checkpoint_tx,
                   uint64_t max_seg_bytes,
                   uint32_t max_segments,
                   uint32_t file_mode,
                   int read_only,
                   const vireo_key_t *enc_key);
void vireo_wal_close(vireo_wal_t *w);

/* Append a DATA frame for tx_id (does not fsync yet). */
int vireo_wal_append_data(vireo_wal_t *w,
                          uint64_t tx_id,
                          uint64_t part_id,
                          uint64_t seq,
                          const uint8_t *payload,
                          size_t len);

/* Append a COMMIT frame for tx_id; fsyncs if do_sync != 0. */
int vireo_wal_append_commit(vireo_wal_t *w, uint64_t tx_id, int do_sync);

/* Mark tx_id as safely persisted in partition files and rotate/prune old segments. */
int vireo_wal_checkpoint(vireo_wal_t *w, uint64_t tx_id, int do_sync);

int vireo_wal_sync(vireo_wal_t *w);

/*
 * Scan all wal-*.log segments in order, collect DATA frames belonging to
 * committed transactions with tx_id > checkpoint_tx, ignore uncommitted tails,
 * and truncate any corrupt frame tails when repair != 0.
 * Caller frees each rec.payload and the *out_recs array.
 */
int vireo_wal_recover(const char *root_dir,
                      uint64_t checkpoint_tx,
                      int repair,
                      const vireo_key_t *enc_key,
                      vireo_wal_record_t **out_recs,
                      size_t *out_count,
                      uint64_t *out_max_tx,
                      uint64_t *out_corrupt_frames,
                      uint32_t *out_max_seg);

void vireo_wal_free_records(vireo_wal_record_t *recs, size_t count);

#endif /* VIREO_WAL_H */
