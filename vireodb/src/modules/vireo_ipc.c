#define _GNU_SOURCE
#define _POSIX_C_SOURCE 200809L

#include "vireodb.h"
#include "vireo_crc.h"
#include "vireo_os.h"

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

/*
 * Local Unix Domain Socket (AF_UNIX ONLY - no TCP/UDP) frame protocol:
 *   0..3   magic ("VIPC" = 0x43504956 LE)
 *   4..5   version (uint16 LE = 1)
 *   6..7   opcode (uint16 LE)
 *   8..11  body_len (uint32 LE)
 *   12..15 crc32 (uint32 LE over body)
 *   body[body_len]
 */
#define VIREO_IPC_MAGIC    0x43504956u
#define VIREO_IPC_VERSION  1u
#define VIREO_IPC_HDR_LEN  16u

enum {
    IPC_OP_PING         = 1,
    IPC_OP_INSERT       = 2,
    IPC_OP_QUERY_RECENT = 3,
    IPC_OP_STATS        = 4,
    IPC_OP_HEALTH       = 5,
    IPC_OP_QUERY        = 6,
    IPC_OP_AGGREGATE    = 7,
    IPC_OP_SQL          = 8,
    IPC_OP_SQL_EX       = 9,
    IPC_OP_STATE_PUT    = 10,
    IPC_OP_STATE_GET    = 11,
    IPC_OP_STATE_DEL     = 12,
    IPC_OP_STATE_LIST    = 13,
    IPC_OP_STATE_COMPACT = 14,
    IPC_OP_STATE_CAS_PUT = 15,
    IPC_OP_FLUSH         = 16,
    IPC_OP_MAINT         = 17,
    IPC_OP_BACKUP        = 18
};

#define IPC_MAX_SQL_PARAMS 128u

#define IPC_MAX_CLIENTS_CAP 64u
#define IPC_IDLE_TIMEOUT_MS 60000u

struct vireo_ipc_server {
    vireo_db *db;
    char socket_path[VIREO_MAX_PATH_LEN];
    vireo_ipc_config_t cfg;
    int listen_fd;
    int wake_fds[2];
    pthread_mutex_t mu;
    pthread_cond_t cv;
    int sync_init;
    uint32_t active_clients;
    int active_fds[IPC_MAX_CLIENTS_CAP];
    int stop_flag;
    pthread_t thread;
    int started;
};

struct vireo_ipc_conn {
    int fd;
    uint32_t timeout_ms;
    char socket_path[VIREO_MAX_PATH_LEN];
};

typedef struct ipc_conn_arg {
    vireo_ipc_server *srv;
    int cfd;
    int slot;
} ipc_conn_arg_t;

static void set_cloexec(int fd) {
    int flags = fcntl(fd, F_GETFD);
    if (flags >= 0) {
        (void)fcntl(fd, F_SETFD, flags | FD_CLOEXEC);
    }
}

static void set_nonblock(int fd) {
    int flags = fcntl(fd, F_GETFL);
    if (flags >= 0) {
        (void)fcntl(fd, F_SETFL, flags | O_NONBLOCK);
    }
}

static int write_exact(int fd, const void *buf, size_t len) {
    const uint8_t *p = (const uint8_t *)buf;
    size_t sent = 0;
    while (sent < len) {
        ssize_t n = send(fd, p + sent, len - sent, MSG_NOSIGNAL);
        if (n < 0) {
            if (errno == EINTR) continue;
            return VIREO_ERR_IO;
        }
        if (n == 0) return VIREO_ERR_IO;
        sent += (size_t)n;
    }
    return VIREO_OK;
}

static int read_exact(int fd, void *buf, size_t len, int *out_eof) {
    uint8_t *p = (uint8_t *)buf;
    size_t got = 0;
    if (out_eof) *out_eof = 0;
    while (got < len) {
        ssize_t n = recv(fd, p + got, len - got, 0);
        if (n < 0) {
            if (errno == EINTR) continue;
            return VIREO_ERR_IO;
        }
        if (n == 0) {
            if (got == 0 && out_eof) *out_eof = 1;
            return VIREO_ERR_IO;
        }
        got += (size_t)n;
    }
    return VIREO_OK;
}

static int send_frame(int fd, uint16_t opcode, const void *body, uint32_t body_len) {
    uint8_t hdr[VIREO_IPC_HDR_LEN];
    vireo_put_u32(hdr + 0, VIREO_IPC_MAGIC);
    vireo_put_u16(hdr + 4, VIREO_IPC_VERSION);
    vireo_put_u16(hdr + 6, opcode);
    vireo_put_u32(hdr + 8, body_len);
    vireo_put_u32(hdr + 12, body_len > 0 ? vireo_crc32(body, body_len) : 0u);
    int err = write_exact(fd, hdr, sizeof(hdr));
    if (err == VIREO_OK && body_len > 0) {
        err = write_exact(fd, body, body_len);
    }
    return err;
}

static int ipc_is_stopping(vireo_ipc_server *srv);

static int read_header_with_idle(vireo_ipc_server *srv,
                                 int fd,
                                 uint8_t hdr[VIREO_IPC_HDR_LEN],
                                 int *out_clean_eof) {
    size_t got = 0;
    uint64_t idle_start = vireo_os_now_mono_ms();
    if (out_clean_eof) *out_clean_eof = 0;
    while (got < VIREO_IPC_HDR_LEN) {
        ssize_t n = recv(fd, hdr + got, VIREO_IPC_HDR_LEN - got, 0);
        if (n < 0) {
            if (errno == EINTR) continue;
            if (got == 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
                if (ipc_is_stopping(srv)) {
                    if (out_clean_eof) *out_clean_eof = 1;
                    return VIREO_ERR_IO;
                }
                if (vireo_os_now_mono_ms() - idle_start >= IPC_IDLE_TIMEOUT_MS) {
                    if (out_clean_eof) *out_clean_eof = 1;
                    return VIREO_ERR_IO;
                }
                continue;
            }
            return VIREO_ERR_IO;
        }
        if (n == 0) {
            if (got == 0 && out_clean_eof) *out_clean_eof = 1;
            return VIREO_ERR_IO;
        }
        got += (size_t)n;
    }
    return VIREO_OK;
}

static int recv_frame_ex(vireo_ipc_server *idle_srv,
                         int fd, uint32_t max_msg_bytes,
                         uint16_t *out_opcode, uint8_t **out_body, uint32_t *out_len,
                         int *out_clean_eof) {
    uint8_t hdr[VIREO_IPC_HDR_LEN];
    int eof = 0;
    if (out_clean_eof) *out_clean_eof = 0;
    int err = idle_srv
        ? read_header_with_idle(idle_srv, fd, hdr, &eof)
        : read_exact(fd, hdr, sizeof(hdr), &eof);
    if (err != VIREO_OK) {
        if (eof && out_clean_eof) *out_clean_eof = 1;
        return err;
    }
    if (vireo_get_u32(hdr + 0) != VIREO_IPC_MAGIC) return VIREO_ERR_CORRUPT;
    if (vireo_get_u16(hdr + 4) != VIREO_IPC_VERSION) return VIREO_ERR_VERSION_MISMATCH;
    uint16_t op = vireo_get_u16(hdr + 6);
    uint32_t len = vireo_get_u32(hdr + 8);
    uint32_t crc = vireo_get_u32(hdr + 12);
    if (len > max_msg_bytes || len > VIREO_IPC_MAX_MSG_LEN) return VIREO_ERR_TOO_LARGE;

    uint8_t *body = NULL;
    if (len > 0) {
        body = (uint8_t *)malloc(len);
        if (!body) return VIREO_ERR_NO_MEMORY;
        err = read_exact(fd, body, len, NULL);
        if (err != VIREO_OK) {
            free(body);
            return err;
        }
        if (vireo_crc32(body, len) != crc) {
            free(body);
            return VIREO_ERR_CHECKSUM;
        }
    }
    *out_opcode = op;
    *out_body = body;
    *out_len = len;
    return VIREO_OK;
}

static int recv_frame(int fd, uint32_t max_msg_bytes,
                      uint16_t *out_opcode, uint8_t **out_body, uint32_t *out_len,
                      int *out_clean_eof) {
    return recv_frame_ex(NULL, fd, max_msg_bytes, out_opcode, out_body, out_len, out_clean_eof);
}

static int put_str(uint8_t **p, uint8_t *end, const char *s) {
    uint32_t len = s ? (uint32_t)strlen(s) : 0u;
    if ((size_t)(end - *p) < 4u + (size_t)len) return VIREO_ERR_TOO_LARGE;
    vireo_put_u32(*p, len);
    *p += 4;
    if (len > 0) {
        memcpy(*p, s, len);
        *p += len;
    }
    return VIREO_OK;
}

static int get_str(const uint8_t **p, const uint8_t *end, char **out_s) {
    *out_s = NULL;
    if ((size_t)(end - *p) < 4u) return VIREO_ERR_CORRUPT;
    uint32_t len = vireo_get_u32(*p);
    *p += 4;
    if ((size_t)(end - *p) < (size_t)len) return VIREO_ERR_CORRUPT;
    if (len == 0) return VIREO_OK;
    char *s = (char *)malloc((size_t)len + 1u);
    if (!s) return VIREO_ERR_NO_MEMORY;
    memcpy(s, *p, len);
    s[len] = '\0';
    *p += len;
    *out_s = s;
    return VIREO_OK;
}

static int send_status_reply(int fd, uint16_t op, int status_err, const void *extra, uint32_t extra_len) {
    uint32_t total = 4u + extra_len;
    uint8_t *buf = (uint8_t *)malloc(total);
    if (!buf) return VIREO_ERR_NO_MEMORY;
    vireo_put_u32(buf, (uint32_t)(int32_t)status_err);
    if (extra_len > 0 && extra) memcpy(buf + 4, extra, extra_len);
    int err = send_frame(fd, op, buf, total);
    free(buf);
    return err;
}

/* Query flag bits for IPC_OP_QUERY / IPC_OP_AGGREGATE */
enum {
    QF_HAS_START_TS     = (1u << 0),
    QF_HAS_END_TS       = (1u << 1),
    QF_HAS_EVENT_TYPE   = (1u << 2),
    QF_HAS_MIN_LEVEL    = (1u << 3),
    QF_HAS_MAX_LEVEL    = (1u << 4),
    QF_KV_HAS_EQ_STR    = (1u << 5),
    QF_KV_HAS_MIN_I64   = (1u << 6),
    QF_KV_HAS_MAX_I64   = (1u << 7),
    QF_INCLUDE_ARCHIVED = (1u << 8),
    QF_USE_CURSOR       = (1u << 9),
    QF_INCLUDE_KV       = (1u << 10)
};

/* ExtendedRows response header flags (stored in reserved uint32 at offset 64). */
enum {
    ER_FLAG_HAS_KV      = (1u << 0)
};

typedef struct {
    vireo_query_t q;
    char *s[13]; /* owned decoded string pointers */
} ipc_query_holder_t;

static void ipc_query_holder_free(ipc_query_holder_t *h) {
    for (size_t i = 0; i < 13u; i++) {
        free(h->s[i]);
        h->s[i] = NULL;
    }
    memset(&h->q, 0, sizeof(h->q));
}

static size_t str_wire_len(const char *s) {
    return 4u + (s ? strlen(s) : 0u);
}

static size_t calc_query_wire_len(const vireo_query_t *q) {
    return 96u +
           str_wire_len(q->category) +
           str_wire_len(q->device_id) +
           str_wire_len(q->src_ip) +
           str_wire_len(q->dst_ip) +
           str_wire_len(q->action) +
           str_wire_len(q->policy) +
           str_wire_len(q->result) +
           str_wire_len(q->user) +
           str_wire_len(q->session_id) +
           str_wire_len(q->request_id) +
           str_wire_len(q->keyword) +
           str_wire_len(q->kv_key) +
           str_wire_len(q->kv_eq_str);
}

static int pack_query(uint8_t **p, uint8_t *end, const vireo_query_t *q, int include_kv) {
    if ((size_t)(end - *p) < 88u) return VIREO_ERR_TOO_LARGE;
    uint32_t flags = 0;
    if (q->has_start_ts) flags |= QF_HAS_START_TS;
    if (q->has_end_ts) flags |= QF_HAS_END_TS;
    if (q->has_event_type) flags |= QF_HAS_EVENT_TYPE;
    if (q->has_min_level) flags |= QF_HAS_MIN_LEVEL;
    if (q->has_max_level) flags |= QF_HAS_MAX_LEVEL;
    if (q->kv_has_eq_str) flags |= QF_KV_HAS_EQ_STR;
    if (q->kv_has_min_i64) flags |= QF_KV_HAS_MIN_I64;
    if (q->kv_has_max_i64) flags |= QF_KV_HAS_MAX_I64;
    if (q->include_archived) flags |= QF_INCLUDE_ARCHIVED;
    if (q->use_cursor) flags |= QF_USE_CURSOR;
    if (include_kv) flags |= QF_INCLUDE_KV;

    vireo_put_u32(*p, flags); *p += 4;
    vireo_put_u64(*p, (uint64_t)q->start_ts_ms); *p += 8;
    vireo_put_u64(*p, (uint64_t)q->end_ts_ms); *p += 8;
    vireo_put_u32(*p, q->event_type); *p += 4;
    vireo_put_u32(*p, q->level_mask); *p += 4;
    *(*p)++ = q->min_level;
    *(*p)++ = q->max_level;
    *(*p)++ = (uint8_t)q->order;
    *(*p)++ = 0u;
    vireo_put_u64(*p, (uint64_t)q->kv_min_i64); *p += 8;
    vireo_put_u64(*p, (uint64_t)q->kv_max_i64); *p += 8;
    vireo_put_u64(*p, q->offset); *p += 8;
    vireo_put_u32(*p, q->limit); *p += 4;
    vireo_put_u64(*p, q->cursor_part_id); *p += 8;
    vireo_put_u64(*p, q->cursor_offset); *p += 8;
    vireo_put_u64(*p, q->cursor_seq); *p += 8;
    vireo_put_u32(*p, 0u); *p += 4;

    const char *strs[13] = {
        q->category, q->device_id, q->src_ip, q->dst_ip,
        q->action, q->policy, q->result, q->user,
        q->session_id, q->request_id, q->keyword, q->kv_key, q->kv_eq_str
    };
    for (size_t i = 0; i < 13u; i++) {
        int err = put_str(p, end, strs[i]);
        if (err != VIREO_OK) return err;
    }
    return VIREO_OK;
}

static int unpack_query(const uint8_t **p, const uint8_t *end,
                        ipc_query_holder_t *h, int *out_include_kv) {
    memset(h, 0, sizeof(*h));
    if (out_include_kv) *out_include_kv = 0;
    if ((size_t)(end - *p) < 88u) return VIREO_ERR_CORRUPT;
    uint32_t flags = vireo_get_u32(*p); *p += 4;
    h->q.has_start_ts = (flags & QF_HAS_START_TS) != 0;
    h->q.has_end_ts = (flags & QF_HAS_END_TS) != 0;
    h->q.has_event_type = (flags & QF_HAS_EVENT_TYPE) != 0;
    h->q.has_min_level = (flags & QF_HAS_MIN_LEVEL) != 0;
    h->q.has_max_level = (flags & QF_HAS_MAX_LEVEL) != 0;
    h->q.kv_has_eq_str = (flags & QF_KV_HAS_EQ_STR) != 0;
    h->q.kv_has_min_i64 = (flags & QF_KV_HAS_MIN_I64) != 0;
    h->q.kv_has_max_i64 = (flags & QF_KV_HAS_MAX_I64) != 0;
    h->q.include_archived = (flags & QF_INCLUDE_ARCHIVED) != 0;
    h->q.use_cursor = (flags & QF_USE_CURSOR) != 0;
    if (out_include_kv) *out_include_kv = (flags & QF_INCLUDE_KV) != 0;

    h->q.start_ts_ms = (int64_t)vireo_get_u64(*p); *p += 8;
    h->q.end_ts_ms = (int64_t)vireo_get_u64(*p); *p += 8;
    h->q.event_type = vireo_get_u32(*p); *p += 4;
    h->q.level_mask = vireo_get_u32(*p); *p += 4;
    h->q.min_level = *(*p)++;
    h->q.max_level = *(*p)++;
    uint8_t ord = *(*p)++;
    (*p)++;
    h->q.order = (ord == (uint8_t)VIREO_SORT_DESC) ? VIREO_SORT_DESC : VIREO_SORT_ASC;
    h->q.kv_min_i64 = (int64_t)vireo_get_u64(*p); *p += 8;
    h->q.kv_max_i64 = (int64_t)vireo_get_u64(*p); *p += 8;
    h->q.offset = vireo_get_u64(*p); *p += 8;
    h->q.limit = vireo_get_u32(*p); *p += 4;
    h->q.cursor_part_id = vireo_get_u64(*p); *p += 8;
    h->q.cursor_offset = vireo_get_u64(*p); *p += 8;
    h->q.cursor_seq = vireo_get_u64(*p); *p += 8;
    if ((size_t)(end - *p) < 4u) return VIREO_ERR_CORRUPT;
    *p += 4; /* reserved */

    for (size_t i = 0; i < 13u; i++) {
        int err = get_str(p, end, &h->s[i]);
        if (err != VIREO_OK) {
            ipc_query_holder_free(h);
            return err;
        }
    }
    h->q.category   = h->s[0];
    h->q.device_id  = h->s[1];
    h->q.src_ip     = h->s[2];
    h->q.dst_ip     = h->s[3];
    h->q.action     = h->s[4];
    h->q.policy     = h->s[5];
    h->q.result     = h->s[6];
    h->q.user       = h->s[7];
    h->q.session_id = h->s[8];
    h->q.request_id = h->s[9];
    h->q.keyword    = h->s[10];
    h->q.kv_key     = h->s[11];
    h->q.kv_eq_str  = h->s[12];
    return VIREO_OK;
}

static int pack_kv_list(uint8_t **w, uint8_t *wend, const vireo_record_t *rec) {
    if ((size_t)(wend - *w) < 2u) return VIREO_ERR_TOO_LARGE;
    uint16_t cnt = (rec->extras && rec->extra_count <= VIREO_MAX_KV_COUNT)
        ? rec->extra_count : 0u;
    vireo_put_u16(*w, cnt); *w += 2;
    for (uint16_t i = 0; i < cnt; i++) {
        const vireo_kv_t *kv = &rec->extras[i];
        if ((size_t)(wend - *w) < 4u + (size_t)kv->key_len + 1u) {
            return VIREO_ERR_TOO_LARGE;
        }
        vireo_put_u32(*w, kv->key_len); *w += 4;
        if (kv->key_len > 0 && kv->key) {
            memcpy(*w, kv->key, kv->key_len);
            *w += kv->key_len;
        }
        *(*w)++ = (uint8_t)kv->type;
        switch (kv->type) {
            case VIREO_VAL_INT64:
                if ((size_t)(wend - *w) < 8u) return VIREO_ERR_TOO_LARGE;
                vireo_put_u64(*w, (uint64_t)kv->i64); *w += 8;
                break;
            case VIREO_VAL_UINT64:
                if ((size_t)(wend - *w) < 8u) return VIREO_ERR_TOO_LARGE;
                vireo_put_u64(*w, kv->u64); *w += 8;
                break;
            case VIREO_VAL_DOUBLE: {
                if ((size_t)(wend - *w) < 8u) return VIREO_ERR_TOO_LARGE;
                uint64_t bits = 0;
                memcpy(&bits, &kv->f64, 8);
                vireo_put_u64(*w, bits); *w += 8;
                break;
            }
            case VIREO_VAL_STRING:
            case VIREO_VAL_BYTES:
                if ((size_t)(wend - *w) < 4u + (size_t)kv->data_len) {
                    return VIREO_ERR_TOO_LARGE;
                }
                vireo_put_u32(*w, kv->data_len); *w += 4;
                if (kv->data_len > 0 && kv->data) {
                    memcpy(*w, kv->data, kv->data_len);
                    *w += kv->data_len;
                }
                break;
            default:
                return VIREO_ERR_INVALID_ARG;
        }
    }
    return VIREO_OK;
}

static int pack_result_rows_into(uint8_t *buf, size_t cap,
                                 const vireo_result_t *res,
                                 int extended,
                                 int include_kv,
                                 uint32_t *out_len) {
    size_t hdr_len = extended ? 68u : 4u;
    if (cap < hdr_len) return VIREO_ERR_TOO_LARGE;
    int emit_kv = (extended && include_kv);
    uint8_t *w = buf + hdr_len;
    uint8_t *wend = buf + cap;
    uint32_t packed = 0;
    size_t min_row = extended ? (29u + 11u * 4u + (emit_kv ? 2u : 0u)) : (21u + 4u * 4u);

    for (size_t i = 0; i < res->count; i++) {
        uint8_t *save = w;
        const vireo_record_t *rec = &res->records[i];
        if ((size_t)(wend - w) < min_row) break;
        vireo_put_u64(w, rec->seq); w += 8;
        vireo_put_u64(w, (uint64_t)rec->ts_ms); w += 8;
        *w++ = rec->level;
        vireo_put_u32(w, rec->event_type); w += 4;
        if (extended) {
            vireo_put_u64(w, rec->idempotency_key); w += 8;
            if (put_str(&w, wend, rec->category) != VIREO_OK ||
                put_str(&w, wend, rec->device_id) != VIREO_OK ||
                put_str(&w, wend, rec->src_ip) != VIREO_OK ||
                put_str(&w, wend, rec->dst_ip) != VIREO_OK ||
                put_str(&w, wend, rec->action) != VIREO_OK ||
                put_str(&w, wend, rec->policy) != VIREO_OK ||
                put_str(&w, wend, rec->result) != VIREO_OK ||
                put_str(&w, wend, rec->user) != VIREO_OK ||
                put_str(&w, wend, rec->session_id) != VIREO_OK ||
                put_str(&w, wend, rec->request_id) != VIREO_OK ||
                put_str(&w, wend, rec->message) != VIREO_OK ||
                (emit_kv && pack_kv_list(&w, wend, rec) != VIREO_OK)) {
                w = save;
                break;
            }
        } else {
            if (put_str(&w, wend, rec->category) != VIREO_OK ||
                put_str(&w, wend, rec->device_id) != VIREO_OK ||
                put_str(&w, wend, rec->action) != VIREO_OK ||
                put_str(&w, wend, rec->message) != VIREO_OK) {
                w = save;
                break;
            }
        }
        packed++;
    }

    if (extended) {
        if (packed == 0 && res->count > 0) {
            return VIREO_ERR_TOO_LARGE;
        }
        int truncated = (packed < res->count);
        uint64_t next_part_id = truncated ? 0u : res->next_part_id;
        uint64_t next_offset  = truncated ? 0u : res->next_offset;
        uint64_t next_seq     = truncated ? res->records[packed - 1u].seq : res->next_seq;
        uint8_t *h = buf;
        vireo_put_u32(h, packed); h += 4;
        vireo_put_u64(h, res->scanned_records); h += 8;
        vireo_put_u64(h, res->pruned_partitions); h += 8;
        vireo_put_u64(h, res->skipped_corrupt); h += 8;
        vireo_put_u32(h, (res->has_more || truncated) ? 1u : 0u); h += 4;
        vireo_put_u64(h, next_part_id); h += 8;
        vireo_put_u64(h, next_offset); h += 8;
        vireo_put_u64(h, next_seq); h += 8;
        vireo_put_u64(h, res->snapshot_seq); h += 8;
        vireo_put_u32(h, emit_kv ? ER_FLAG_HAS_KV : 0u);
    } else {
        vireo_put_u32(buf, packed);
    }
    *out_len = (uint32_t)(w - buf);
    return VIREO_OK;
}

static int unpack_result_rows(const uint8_t *data, uint32_t len,
                              int extended, vireo_result_t *result) {
    memset(result, 0, sizeof(*result));
    size_t hdr_len = extended ? 68u : 4u;
    size_t min_row = extended ? (29u + 11u * 4u) : 21u;
    if (!data || len < hdr_len) return VIREO_ERR_CORRUPT;

    uint32_t count = vireo_get_u32(data);
    int has_kv = 0;
    if (extended) {
        uint32_t er_flags = vireo_get_u32(data + 64u);
        has_kv = (er_flags & ER_FLAG_HAS_KV) != 0u;
        min_row += has_kv ? 2u : 0u;
    }
    if (count > ((size_t)len - hdr_len) / min_row) return VIREO_ERR_CORRUPT;
    if (extended) {
        const uint8_t *h = data + 4u;
        result->scanned_records = vireo_get_u64(h); h += 8;
        result->pruned_partitions = vireo_get_u64(h); h += 8;
        result->skipped_corrupt = vireo_get_u64(h); h += 8;
        result->has_more = vireo_get_u32(h) != 0u; h += 4;
        result->next_part_id = vireo_get_u64(h); h += 8;
        result->next_offset = vireo_get_u64(h); h += 8;
        result->next_seq = vireo_get_u64(h); h += 8;
        result->snapshot_seq = vireo_get_u64(h); h += 8;
    }

    if (count > 0) {
        result->records = (vireo_record_t *)calloc(count, sizeof(vireo_record_t));
        if (!result->records) return VIREO_ERR_NO_MEMORY;
        result->capacity = count;
    }

    const uint8_t *r = data + hdr_len;
    const uint8_t *rend = data + len;
    for (uint32_t i = 0; i < count; i++) {
        size_t fixed_len = extended ? 29u : 21u;
        if ((size_t)(rend - r) < fixed_len) {
            vireo_free_result(result);
            return VIREO_ERR_CORRUPT;
        }
        vireo_record_t *rec = &result->records[i];
        rec->seq = vireo_get_u64(r); r += 8;
        rec->ts_ms = (int64_t)vireo_get_u64(r); r += 8;
        rec->level = *r++;
        rec->event_type = vireo_get_u32(r); r += 4;
        if (extended) {
            rec->idempotency_key = vireo_get_u64(r); r += 8;
        }

        char *strs[11];
        memset(strs, 0, sizeof(strs));
        size_t nstrs = extended ? 11u : 4u;
        int ok = 1;
        for (size_t s = 0; s < nstrs; s++) {
            if (get_str(&r, rend, &strs[s]) != VIREO_OK) {
                ok = 0;
                break;
            }
        }
        if (!ok) {
            for (size_t s = 0; s < nstrs; s++) free(strs[s]);
            vireo_free_result(result);
            return VIREO_ERR_CORRUPT;
        }

        uint16_t kv_count = 0;
        const uint8_t *kv_start = r;
        size_t kv_arena_bytes = 0;
        if (has_kv) {
            if ((size_t)(rend - r) < 2u) {
                for (size_t s = 0; s < nstrs; s++) free(strs[s]);
                vireo_free_result(result);
                return VIREO_ERR_CORRUPT;
            }
            kv_count = vireo_get_u16(r); r += 2;
            if (kv_count > VIREO_MAX_KV_COUNT) {
                for (size_t s = 0; s < nstrs; s++) free(strs[s]);
                vireo_free_result(result);
                return VIREO_ERR_CORRUPT;
            }
            kv_start = r;
            kv_arena_bytes = (size_t)kv_count * sizeof(vireo_kv_t);
            const uint8_t *scan = kv_start;
            for (uint16_t k = 0; k < kv_count; k++) {
                if ((size_t)(rend - scan) < 4u) { ok = 0; break; }
                uint32_t klen = vireo_get_u32(scan); scan += 4;
                if ((size_t)(rend - scan) < (size_t)klen + 1u) { ok = 0; break; }
                scan += klen;
                kv_arena_bytes += (size_t)klen + 1u;
                uint8_t ktype = *scan++;
                if (ktype == VIREO_VAL_INT64 || ktype == VIREO_VAL_UINT64 || ktype == VIREO_VAL_DOUBLE) {
                    if ((size_t)(rend - scan) < 8u) { ok = 0; break; }
                    scan += 8;
                } else if (ktype == VIREO_VAL_STRING || ktype == VIREO_VAL_BYTES) {
                    if ((size_t)(rend - scan) < 4u) { ok = 0; break; }
                    uint32_t dlen = vireo_get_u32(scan); scan += 4;
                    if ((size_t)(rend - scan) < (size_t)dlen) { ok = 0; break; }
                    scan += dlen;
                    if (dlen > 0 || ktype == VIREO_VAL_STRING) {
                        kv_arena_bytes += (size_t)dlen + (ktype == VIREO_VAL_STRING ? 1u : 0u);
                    }
                } else {
                    ok = 0;
                    break;
                }
            }
            if (!ok) {
                for (size_t s = 0; s < nstrs; s++) free(strs[s]);
                vireo_free_result(result);
                return VIREO_ERR_CORRUPT;
            }
            r = scan;
        }

        size_t total = kv_arena_bytes + 1u;
        for (size_t s = 0; s < nstrs; s++) {
            if (strs[s]) total += strlen(strs[s]) + 1u;
        }
        char *arena = (char *)malloc(total);
        if (!arena) {
            for (size_t s = 0; s < nstrs; s++) free(strs[s]);
            vireo_free_result(result);
            return VIREO_ERR_NO_MEMORY;
        }
        char *ap = arena;
        /* Keep vireo_kv_t array at offset 0 of arena for guaranteed max alignment. */
        if (kv_count > 0) {
            vireo_kv_t *kvs = (vireo_kv_t *)ap;
            ap += (size_t)kv_count * sizeof(vireo_kv_t);
            const uint8_t *kp = kv_start;
            for (uint16_t k = 0; k < kv_count; k++) {
                uint32_t klen = vireo_get_u32(kp); kp += 4;
                if (klen > 0) memcpy(ap, kp, klen);
                ap[klen] = '\0';
                kvs[k].key = ap;
                kvs[k].key_len = klen;
                ap += (size_t)klen + 1u;
                kp += klen;

                uint8_t ktype = *kp++;
                kvs[k].type = (vireo_val_type_t)ktype;
                kvs[k].i64 = 0;
                kvs[k].u64 = 0;
                kvs[k].f64 = 0.0;
                kvs[k].data = NULL;
                kvs[k].data_len = 0;
                if (ktype == VIREO_VAL_INT64) {
                    kvs[k].i64 = (int64_t)vireo_get_u64(kp); kp += 8;
                } else if (ktype == VIREO_VAL_UINT64) {
                    kvs[k].u64 = vireo_get_u64(kp); kp += 8;
                } else if (ktype == VIREO_VAL_DOUBLE) {
                    uint64_t bits = vireo_get_u64(kp); kp += 8;
                    memcpy(&kvs[k].f64, &bits, 8);
                } else if (ktype == VIREO_VAL_STRING || ktype == VIREO_VAL_BYTES) {
                    uint32_t dlen = vireo_get_u32(kp); kp += 4;
                    if (ktype == VIREO_VAL_STRING) {
                        if (dlen > 0) memcpy(ap, kp, dlen);
                        ap[dlen] = '\0';
                        kvs[k].data = (const uint8_t *)ap;
                        ap += (size_t)dlen + 1u;
                    } else if (dlen > 0) {
                        memcpy(ap, kp, dlen);
                        kvs[k].data = (const uint8_t *)ap;
                        ap += dlen;
                    }
                    kvs[k].data_len = dlen;
                    kp += dlen;
                }
            }
            rec->extras = kvs;
            rec->extra_count = kv_count;
        }
        const char *ptrs[11];
        for (size_t s = 0; s < nstrs; s++) {
            if (strs[s]) {
                size_t sl = strlen(strs[s]) + 1u;
                memcpy(ap, strs[s], sl);
                ptrs[s] = ap;
                ap += sl;
                free(strs[s]);
            } else {
                ptrs[s] = NULL;
            }
        }
        rec->_arena = arena;
        if (extended) {
            rec->category   = ptrs[0];
            rec->device_id  = ptrs[1];
            rec->src_ip     = ptrs[2];
            rec->dst_ip     = ptrs[3];
            rec->action     = ptrs[4];
            rec->policy     = ptrs[5];
            rec->result     = ptrs[6];
            rec->user       = ptrs[7];
            rec->session_id = ptrs[8];
            rec->request_id = ptrs[9];
            rec->message    = ptrs[10];
        } else {
            rec->category  = ptrs[0];
            rec->device_id = ptrs[1];
            rec->action    = ptrs[2];
            rec->message   = ptrs[3];
        }
        rec->message_len = rec->message ? (uint32_t)strlen(rec->message) : 0u;
        result->count++;
    }
    return VIREO_OK;
}

static int pack_agg_result_into(uint8_t *buf, size_t cap,
                                const vireo_agg_result_t *res,
                                uint32_t *out_len) {
    if (cap < 28u) return VIREO_ERR_TOO_LARGE;
    uint8_t *w = buf + 28u;
    uint8_t *wend = buf + cap;
    uint32_t packed = 0;
    for (size_t i = 0; i < res->count; i++) {
        uint8_t *save = w;
        const vireo_agg_bucket_t *b = &res->buckets[i];
        if ((size_t)(wend - w) < 33u) break;
        vireo_put_u64(w, (uint64_t)b->bucket_ts_ms); w += 8;
        vireo_put_u32(w, b->event_type); w += 4;
        *w++ = b->level;
        vireo_put_u64(w, b->count); w += 8;
        vireo_put_u64(w, b->bytes); w += 8;
        if (put_str(&w, wend, b->key) != VIREO_OK) {
            w = save;
            break;
        }
        packed++;
    }
    vireo_put_u32(buf + 0, packed);
    vireo_put_u64(buf + 4, res->total_count);
    vireo_put_u64(buf + 12, res->scanned_records);
    vireo_put_u64(buf + 20, res->skipped_corrupt);
    *out_len = (uint32_t)(w - buf);
    return VIREO_OK;
}

static int unpack_agg_result(const uint8_t *data, uint32_t len,
                             vireo_agg_result_t *result) {
    memset(result, 0, sizeof(*result));
    if (!data || len < 28u) return VIREO_ERR_CORRUPT;
    uint32_t count = vireo_get_u32(data + 0);
    if (count > ((size_t)len - 28u) / 33u) return VIREO_ERR_CORRUPT;
    result->total_count = vireo_get_u64(data + 4);
    result->scanned_records = vireo_get_u64(data + 12);
    result->skipped_corrupt = vireo_get_u64(data + 20);
    if (count > 0) {
        result->buckets = (vireo_agg_bucket_t *)calloc(count, sizeof(vireo_agg_bucket_t));
        if (!result->buckets) return VIREO_ERR_NO_MEMORY;
    }
    const uint8_t *r = data + 28u;
    const uint8_t *rend = data + len;
    for (uint32_t i = 0; i < count; i++) {
        if ((size_t)(rend - r) < 29u) {
            vireo_free_agg_result(result);
            return VIREO_ERR_CORRUPT;
        }
        vireo_agg_bucket_t *b = &result->buckets[i];
        b->bucket_ts_ms = (int64_t)vireo_get_u64(r); r += 8;
        b->event_type = vireo_get_u32(r); r += 4;
        b->level = *r++;
        b->count = vireo_get_u64(r); r += 8;
        b->bytes = vireo_get_u64(r); r += 8;
        char *key = NULL;
        if (get_str(&r, rend, &key) != VIREO_OK) {
            vireo_free_agg_result(result);
            return VIREO_ERR_CORRUPT;
        }
        if (key) {
            snprintf(b->key, sizeof(b->key), "%s", key);
            free(key);
        }
        result->count++;
    }
    return VIREO_OK;
}

static int sql_starts_with_select(const char *sql) {
    if (!sql) return 0;
    while (*sql && isspace((unsigned char)*sql)) sql++;
    return (tolower((unsigned char)sql[0]) == 's' &&
            tolower((unsigned char)sql[1]) == 'e' &&
            tolower((unsigned char)sql[2]) == 'l' &&
            tolower((unsigned char)sql[3]) == 'e' &&
            tolower((unsigned char)sql[4]) == 'c' &&
            tolower((unsigned char)sql[5]) == 't' &&
            !isalnum((unsigned char)sql[6]) && sql[6] != '_');
}

static int ipc_is_stopping(vireo_ipc_server *srv);

static int handle_client_frame(vireo_ipc_server *srv, int cfd) {
    uint16_t op = 0;
    uint8_t *body = NULL;
    uint32_t body_len = 0;
    int clean_eof = 0;
    int err = recv_frame_ex(srv, cfd, srv->cfg.max_msg_bytes, &op, &body, &body_len, &clean_eof);
    if (err != VIREO_OK) {
        /* Never emit an unsolicited opcode=0 frame on idle timeout or I/O failure. */
        if (err != VIREO_ERR_IO && !clean_eof && !ipc_is_stopping(srv)) {
            (void)send_status_reply(cfd, op, err, NULL, 0);
        }
        return -1;
    }

    int rep_err = VIREO_OK;
    switch (op) {
        case IPC_OP_PING: {
            const char *ver = vireo_version();
            rep_err = send_status_reply(cfd, op, VIREO_OK, ver, (uint32_t)strlen(ver));
            break;
        }
        case IPC_OP_INSERT: {
            if (!body || body_len < 13u) {
                rep_err = send_status_reply(cfd, op, VIREO_ERR_INVALID_ARG, NULL, 0);
                break;
            }
            const uint8_t *p = body;
            const uint8_t *end = body + body_len;
            vireo_record_t rec;
            memset(&rec, 0, sizeof(rec));
            rec.ts_ms = (int64_t)vireo_get_u64(p); p += 8;
            rec.level = *p++;
            rec.event_type = vireo_get_u32(p); p += 4;
            char *cat = NULL, *dev = NULL, *act = NULL, *msg = NULL;
            if (get_str(&p, end, &cat) == VIREO_OK &&
                get_str(&p, end, &dev) == VIREO_OK &&
                get_str(&p, end, &act) == VIREO_OK &&
                get_str(&p, end, &msg) == VIREO_OK) {
                rec.category = cat;
                rec.device_id = dev;
                rec.action = act;
                rec.message = msg;
                rec.message_len = msg ? (uint32_t)strlen(msg) : 0u;
                uint64_t seq = 0;
                int ierr = vireo_insert_ex(srv->db, &rec, &seq);
                uint8_t out[8];
                vireo_put_u64(out, seq);
                rep_err = send_status_reply(cfd, op, ierr, out, ierr == VIREO_OK ? 8u : 0u);
            } else {
                rep_err = send_status_reply(cfd, op, VIREO_ERR_CORRUPT, NULL, 0);
            }
            free(cat);
            free(dev);
            free(act);
            free(msg);
            break;
        }
        case IPC_OP_QUERY_RECENT: {
            if (!body || body_len < 4u) {
                rep_err = send_status_reply(cfd, op, VIREO_ERR_INVALID_ARG, NULL, 0);
                break;
            }
            const uint8_t *p = body;
            const uint8_t *end = body + body_len;
            uint32_t n = vireo_get_u32(p); p += 4;
            char *cat = NULL;
            if (get_str(&p, end, &cat) != VIREO_OK) {
                rep_err = send_status_reply(cfd, op, VIREO_ERR_CORRUPT, NULL, 0);
                break;
            }
            vireo_result_t res;
            memset(&res, 0, sizeof(res));
            (void)vireo_flush(srv->db, 0);
            int qerr = vireo_query_recent(srv->db, cat, n, &res);
            free(cat);
            if (qerr != VIREO_OK) {
                rep_err = send_status_reply(cfd, op, qerr, NULL, 0);
                break;
            }
            if (srv->cfg.max_msg_bytes < 8u) {
                vireo_free_result(&res);
                rep_err = send_status_reply(cfd, op, VIREO_ERR_TOO_LARGE, NULL, 0);
                break;
            }
            /* Reserve 4 bytes for the status code prepended by send_status_reply(). */
            size_t cap = (size_t)srv->cfg.max_msg_bytes - 4u;
            uint8_t *buf = (uint8_t *)malloc(cap);
            if (!buf) {
                vireo_free_result(&res);
                rep_err = send_status_reply(cfd, op, VIREO_ERR_NO_MEMORY, NULL, 0);
                break;
            }
            uint32_t packed_len = 0;
            int perr = pack_result_rows_into(buf, cap, &res, 0, 0, &packed_len);
            vireo_free_result(&res);
            if (perr == VIREO_OK) {
                rep_err = send_status_reply(cfd, op, VIREO_OK, buf, packed_len);
            } else {
                rep_err = send_status_reply(cfd, op, perr, NULL, 0);
            }
            free(buf);
            break;
        }
        case IPC_OP_STATS: {
            vireo_stats_t st;
            int serr = vireo_get_stats(srv->db, &st);
            rep_err = send_status_reply(cfd, op, serr, &st, serr == VIREO_OK ? (uint32_t)sizeof(st) : 0u);
            break;
        }
        case IPC_OP_HEALTH: {
            vireo_health_t h;
            int herr = vireo_get_health(srv->db, &h);
            rep_err = send_status_reply(cfd, op, herr, &h, herr == VIREO_OK ? (uint32_t)sizeof(h) : 0u);
            break;
        }
        case IPC_OP_QUERY: {
            if (!body || body_len < 88u) {
                rep_err = send_status_reply(cfd, op, VIREO_ERR_INVALID_ARG, NULL, 0);
                break;
            }
            const uint8_t *p = body;
            const uint8_t *end = body + body_len;
            ipc_query_holder_t qh;
            int include_kv = 0;
            int uerr = unpack_query(&p, end, &qh, &include_kv);
            if (uerr != VIREO_OK) {
                rep_err = send_status_reply(cfd, op, uerr, NULL, 0);
                break;
            }
            (void)vireo_flush(srv->db, 0);
            vireo_result_t res;
            memset(&res, 0, sizeof(res));
            int qerr = vireo_query(srv->db, &qh.q, &res);
            ipc_query_holder_free(&qh);
            if (qerr != VIREO_OK) {
                rep_err = send_status_reply(cfd, op, qerr, NULL, 0);
                break;
            }
            if (srv->cfg.max_msg_bytes < 72u) {
                vireo_free_result(&res);
                rep_err = send_status_reply(cfd, op, VIREO_ERR_TOO_LARGE, NULL, 0);
                break;
            }
            size_t cap = (size_t)srv->cfg.max_msg_bytes - 4u;
            uint8_t *buf = (uint8_t *)malloc(cap);
            if (!buf) {
                vireo_free_result(&res);
                rep_err = send_status_reply(cfd, op, VIREO_ERR_NO_MEMORY, NULL, 0);
                break;
            }
            uint32_t packed_len = 0;
            int perr = pack_result_rows_into(buf, cap, &res, 1, include_kv, &packed_len);
            vireo_free_result(&res);
            if (perr == VIREO_OK) {
                rep_err = send_status_reply(cfd, op, VIREO_OK, buf, packed_len);
            } else {
                rep_err = send_status_reply(cfd, op, perr, NULL, 0);
            }
            free(buf);
            break;
        }
        case IPC_OP_AGGREGATE: {
            if (!body || body_len < 100u) {
                rep_err = send_status_reply(cfd, op, VIREO_ERR_INVALID_ARG, NULL, 0);
                break;
            }
            const uint8_t *p = body;
            const uint8_t *end = body + body_len;
            uint32_t gb = vireo_get_u32(p); p += 4;
            uint64_t bms = vireo_get_u64(p); p += 8;
            ipc_query_holder_t qh;
            int uerr = unpack_query(&p, end, &qh, NULL);
            if (uerr != VIREO_OK) {
                rep_err = send_status_reply(cfd, op, uerr, NULL, 0);
                break;
            }
            vireo_agg_query_t aq;
            memset(&aq, 0, sizeof(aq));
            aq.filter = qh.q;
            aq.group_by = (vireo_agg_group_by_t)gb;
            aq.bucket_ms = bms;
            (void)vireo_flush(srv->db, 0);
            vireo_agg_result_t ares;
            memset(&ares, 0, sizeof(ares));
            int aerr = vireo_aggregate(srv->db, &aq, &ares);
            ipc_query_holder_free(&qh);
            if (aerr != VIREO_OK) {
                rep_err = send_status_reply(cfd, op, aerr, NULL, 0);
                break;
            }
            if (srv->cfg.max_msg_bytes < 32u) {
                vireo_free_agg_result(&ares);
                rep_err = send_status_reply(cfd, op, VIREO_ERR_TOO_LARGE, NULL, 0);
                break;
            }
            size_t cap = (size_t)srv->cfg.max_msg_bytes - 4u;
            uint8_t *buf = (uint8_t *)malloc(cap);
            if (!buf) {
                vireo_free_agg_result(&ares);
                rep_err = send_status_reply(cfd, op, VIREO_ERR_NO_MEMORY, NULL, 0);
                break;
            }
            uint32_t packed_len = 0;
            int perr = pack_agg_result_into(buf, cap, &ares, &packed_len);
            vireo_free_agg_result(&ares);
            if (perr == VIREO_OK) {
                rep_err = send_status_reply(cfd, op, VIREO_OK, buf, packed_len);
            } else {
                rep_err = send_status_reply(cfd, op, perr, NULL, 0);
            }
            free(buf);
            break;
        }
        case IPC_OP_SQL:
        case IPC_OP_SQL_EX: {
            int emit_kv = (op == IPC_OP_SQL_EX);
            if (!body || body_len < 8u) {
                rep_err = send_status_reply(cfd, op, VIREO_ERR_INVALID_ARG, NULL, 0);
                break;
            }
            const uint8_t *p = body;
            const uint8_t *end = body + body_len;
            char *sql = NULL;
            if (get_str(&p, end, &sql) != VIREO_OK || !sql) {
                free(sql);
                rep_err = send_status_reply(cfd, op, VIREO_ERR_INVALID_ARG, NULL, 0);
                break;
            }
            if ((size_t)(end - p) < 4u) {
                free(sql);
                rep_err = send_status_reply(cfd, op, VIREO_ERR_CORRUPT, NULL, 0);
                break;
            }
            uint32_t pcnt = vireo_get_u32(p); p += 4;
            if (pcnt > IPC_MAX_SQL_PARAMS) {
                free(sql);
                rep_err = send_status_reply(cfd, op, VIREO_ERR_TOO_LARGE, NULL, 0);
                break;
            }
            if ((size_t)pcnt > (size_t)(end - p)) {
                free(sql);
                rep_err = send_status_reply(cfd, op, VIREO_ERR_CORRUPT, NULL, 0);
                break;
            }
            vireo_sql_param_t *params = NULL;
            char **pstrs = NULL;
            if (pcnt > 0) {
                params = (vireo_sql_param_t *)calloc(pcnt, sizeof(vireo_sql_param_t));
                pstrs = (char **)calloc(pcnt, sizeof(char *));
                if (!params || !pstrs) {
                    free(params); free(pstrs); free(sql);
                    rep_err = send_status_reply(cfd, op, VIREO_ERR_NO_MEMORY, NULL, 0);
                    break;
                }
            }
            int dec_err = VIREO_OK;
            for (uint32_t i = 0; i < pcnt; i++) {
                if ((size_t)(end - p) < 1u) { dec_err = VIREO_ERR_CORRUPT; break; }
                uint8_t ptype = *p++;
                params[i].type = (vireo_sql_param_type_t)ptype;
                if (ptype == VIREO_SQL_PARAM_INT64) {
                    if ((size_t)(end - p) < 8u) { dec_err = VIREO_ERR_CORRUPT; break; }
                    params[i].i64 = (int64_t)vireo_get_u64(p); p += 8;
                } else if (ptype == VIREO_SQL_PARAM_UINT64) {
                    if ((size_t)(end - p) < 8u) { dec_err = VIREO_ERR_CORRUPT; break; }
                    params[i].u64 = vireo_get_u64(p); p += 8;
                } else if (ptype == VIREO_SQL_PARAM_STRING) {
                    if (get_str(&p, end, &pstrs[i]) != VIREO_OK) { dec_err = VIREO_ERR_CORRUPT; break; }
                    params[i].str = pstrs[i] ? pstrs[i] : "";
                } else if (ptype != VIREO_SQL_PARAM_NULL) {
                    dec_err = VIREO_ERR_INVALID_ARG;
                    break;
                }
            }
            if (dec_err != VIREO_OK) {
                for (uint32_t i = 0; i < pcnt; i++) free(pstrs ? pstrs[i] : NULL);
                free(pstrs); free(params); free(sql);
                rep_err = send_status_reply(cfd, op, dec_err, NULL, 0);
                break;
            }
            if (sql_starts_with_select(sql)) {
                (void)vireo_flush(srv->db, 0);
            }
            vireo_sql_result_t sres;
            memset(&sres, 0, sizeof(sres));
            int serr = vireo_sql_exec(srv->db, sql, params, pcnt, &sres);
            for (uint32_t i = 0; i < pcnt; i++) free(pstrs ? pstrs[i] : NULL);
            free(pstrs); free(params); free(sql);
            if (serr != VIREO_OK) {
                rep_err = send_status_reply(cfd, op, serr, NULL, 0);
                break;
            }
            if (srv->cfg.max_msg_bytes < 16u) {
                vireo_sql_free_result(&sres);
                rep_err = send_status_reply(cfd, op, VIREO_ERR_TOO_LARGE, NULL, 0);
                break;
            }
            size_t cap = (size_t)srv->cfg.max_msg_bytes - 4u;
            uint8_t *buf = (uint8_t *)malloc(cap);
            if (!buf) {
                vireo_sql_free_result(&sres);
                rep_err = send_status_reply(cfd, op, VIREO_ERR_NO_MEMORY, NULL, 0);
                break;
            }
            vireo_put_u32(buf, (uint32_t)sres.kind);
            uint32_t payload_len = 0;
            int perr = VIREO_OK;
            if (sres.kind == VIREO_SQL_RES_ROWS) {
                perr = pack_result_rows_into(buf + 4u, cap - 4u, &sres.rows, 1, emit_kv, &payload_len);
            } else if (sres.kind == VIREO_SQL_RES_AGG) {
                perr = pack_agg_result_into(buf + 4u, cap - 4u, &sres.agg, &payload_len);
            } else if (sres.kind == VIREO_SQL_RES_INSERT) {
                if (cap < 12u) {
                    perr = VIREO_ERR_TOO_LARGE;
                } else {
                    vireo_put_u64(buf + 4u, sres.inserted_seq);
                    payload_len = 8u;
                }
            } else {
                perr = VIREO_ERR_INTERNAL;
            }
            vireo_sql_free_result(&sres);
            if (perr == VIREO_OK) {
                rep_err = send_status_reply(cfd, op, VIREO_OK, buf, 4u + payload_len);
            } else {
                rep_err = send_status_reply(cfd, op, perr, NULL, 0);
            }
            free(buf);
            break;
        }
        case IPC_OP_STATE_PUT: {
            if (!body || body_len < 8u) {
                rep_err = send_status_reply(cfd, op, VIREO_ERR_INVALID_ARG, NULL, 0);
                break;
            }
            const uint8_t *p = body;
            const uint8_t *end = body + body_len;
            char *key = NULL, *val = NULL;
            if (get_str(&p, end, &key) != VIREO_OK || get_str(&p, end, &val) != VIREO_OK) {
                free(key); free(val);
                rep_err = send_status_reply(cfd, op, VIREO_ERR_CORRUPT, NULL, 0);
                break;
            }
            uint64_t seq = 0;
            int serr = vireo_state_put(srv->db, key ? key : "", val ? val : "", &seq);
            free(key); free(val);
            if (serr == VIREO_OK) {
                uint8_t outb[8];
                vireo_put_u64(outb, seq);
                rep_err = send_status_reply(cfd, op, VIREO_OK, outb, 8u);
            } else {
                rep_err = send_status_reply(cfd, op, serr, NULL, 0);
            }
            break;
        }
        case IPC_OP_STATE_GET: {
            if (!body || body_len < 4u) {
                rep_err = send_status_reply(cfd, op, VIREO_ERR_INVALID_ARG, NULL, 0);
                break;
            }
            const uint8_t *p = body;
            const uint8_t *end = body + body_len;
            char *key = NULL;
            if (get_str(&p, end, &key) != VIREO_OK) {
                free(key);
                rep_err = send_status_reply(cfd, op, VIREO_ERR_CORRUPT, NULL, 0);
                break;
            }
            vireo_state_entry_t ent;
            memset(&ent, 0, sizeof(ent));
            int serr = vireo_state_get(srv->db, key ? key : "", &ent);
            free(key);
            if (serr != VIREO_OK) {
                rep_err = send_status_reply(cfd, op, serr, NULL, 0);
                break;
            }
            size_t klen = ent.key ? strlen(ent.key) : 0u;
            size_t vlen = ent.value ? strlen(ent.value) : 0u;
            size_t need = 16u + 4u + klen + 4u + vlen;
            if (need + 4u > srv->cfg.max_msg_bytes) {
                (void)vireo_state_free_entry(&ent);
                rep_err = send_status_reply(cfd, op, VIREO_ERR_TOO_LARGE, NULL, 0);
                break;
            }
            uint8_t *buf = (uint8_t *)malloc(need);
            if (!buf) {
                (void)vireo_state_free_entry(&ent);
                rep_err = send_status_reply(cfd, op, VIREO_ERR_NO_MEMORY, NULL, 0);
                break;
            }
            uint8_t *bp = buf;
            uint8_t *bend = buf + need;
            vireo_put_u64(bp, ent.seq); bp += 8;
            vireo_put_u64(bp, (uint64_t)ent.ts_ms); bp += 8;
            int perr = put_str(&bp, bend, ent.key);
            if (perr == VIREO_OK) perr = put_str(&bp, bend, ent.value);
            (void)vireo_state_free_entry(&ent);
            if (perr == VIREO_OK) {
                rep_err = send_status_reply(cfd, op, VIREO_OK, buf, (uint32_t)(bp - buf));
            } else {
                rep_err = send_status_reply(cfd, op, perr, NULL, 0);
            }
            free(buf);
            break;
        }
        case IPC_OP_STATE_DEL: {
            if (!body || body_len < 4u) {
                rep_err = send_status_reply(cfd, op, VIREO_ERR_INVALID_ARG, NULL, 0);
                break;
            }
            const uint8_t *p = body;
            const uint8_t *end = body + body_len;
            char *key = NULL;
            if (get_str(&p, end, &key) != VIREO_OK) {
                free(key);
                rep_err = send_status_reply(cfd, op, VIREO_ERR_CORRUPT, NULL, 0);
                break;
            }
            uint64_t seq = 0;
            int serr = vireo_state_delete(srv->db, key ? key : "", &seq);
            free(key);
            if (serr == VIREO_OK) {
                uint8_t outb[8];
                vireo_put_u64(outb, seq);
                rep_err = send_status_reply(cfd, op, VIREO_OK, outb, 8u);
            } else {
                rep_err = send_status_reply(cfd, op, serr, NULL, 0);
            }
            break;
        }
        case IPC_OP_STATE_LIST: {
            if (!body || body_len < 8u) {
                rep_err = send_status_reply(cfd, op, VIREO_ERR_INVALID_ARG, NULL, 0);
                break;
            }
            const uint8_t *p = body;
            const uint8_t *end = body + body_len;
            uint32_t limit = vireo_get_u32(p); p += 4;
            char *prefix = NULL;
            if (get_str(&p, end, &prefix) != VIREO_OK) {
                free(prefix);
                rep_err = send_status_reply(cfd, op, VIREO_ERR_CORRUPT, NULL, 0);
                break;
            }
            vireo_state_list_t list;
            memset(&list, 0, sizeof(list));
            int serr = vireo_state_list(srv->db, prefix, limit, &list);
            free(prefix);
            if (serr != VIREO_OK) {
                rep_err = send_status_reply(cfd, op, serr, NULL, 0);
                break;
            }
            if (srv->cfg.max_msg_bytes < 8u) {
                (void)vireo_state_free_list(&list);
                rep_err = send_status_reply(cfd, op, VIREO_ERR_TOO_LARGE, NULL, 0);
                break;
            }
            size_t cap = (size_t)srv->cfg.max_msg_bytes - 4u;
            uint8_t *buf = (uint8_t *)malloc(cap);
            if (!buf) {
                (void)vireo_state_free_list(&list);
                rep_err = send_status_reply(cfd, op, VIREO_ERR_NO_MEMORY, NULL, 0);
                break;
            }
            uint8_t *bp = buf + 4u;
            uint8_t *bend = buf + cap;
            uint32_t packed = 0;
            for (size_t i = 0; i < list.count; i++) {
                const vireo_state_entry_t *e = &list.entries[i];
                size_t klen = e->key ? strlen(e->key) : 0u;
                size_t vlen = e->value ? strlen(e->value) : 0u;
                size_t need = 16u + 4u + klen + 4u + vlen;
                if ((size_t)(bend - bp) < need) break;
                vireo_put_u64(bp, e->seq); bp += 8;
                vireo_put_u64(bp, (uint64_t)e->ts_ms); bp += 8;
                (void)put_str(&bp, bend, e->key);
                (void)put_str(&bp, bend, e->value);
                packed++;
            }
            vireo_put_u32(buf, packed);
            (void)vireo_state_free_list(&list);
            rep_err = send_status_reply(cfd, op, VIREO_OK, buf, (uint32_t)(bp - buf));
            free(buf);
            break;
        }
        case IPC_OP_STATE_COMPACT: {
            uint64_t kept = 0, reclaimed = 0;
            int serr = vireo_state_compact(srv->db, &kept, &reclaimed);
            if (serr == VIREO_OK) {
                uint8_t outb[16];
                vireo_put_u64(outb, kept);
                vireo_put_u64(outb + 8u, reclaimed);
                rep_err = send_status_reply(cfd, op, VIREO_OK, outb, 16u);
            } else {
                rep_err = send_status_reply(cfd, op, serr, NULL, 0);
            }
            break;
        }
        case IPC_OP_STATE_CAS_PUT: {
            if (!body || body_len < 16u) {
                rep_err = send_status_reply(cfd, op, VIREO_ERR_INVALID_ARG, NULL, 0);
                break;
            }
            const uint8_t *p = body;
            const uint8_t *end = body + body_len;
            uint64_t expected_seq = vireo_get_u64(p); p += 8;
            char *key = NULL, *val = NULL;
            if (get_str(&p, end, &key) != VIREO_OK || get_str(&p, end, &val) != VIREO_OK) {
                free(key); free(val);
                rep_err = send_status_reply(cfd, op, VIREO_ERR_CORRUPT, NULL, 0);
                break;
            }
            uint64_t seq = 0;
            int serr = vireo_state_put_if_seq(srv->db, key ? key : "", val ? val : "", expected_seq, &seq);
            free(key); free(val);
            if (serr == VIREO_OK) {
                uint8_t outb[8];
                vireo_put_u64(outb, seq);
                rep_err = send_status_reply(cfd, op, VIREO_OK, outb, 8u);
            } else {
                rep_err = send_status_reply(cfd, op, serr, NULL, 0);
            }
            break;
        }
        case IPC_OP_FLUSH: {
            int force_sync = 1;
            if (body && body_len >= 1u) force_sync = (body[0] != 0u) ? 1 : 0;
            int serr = vireo_flush(srv->db, force_sync);
            rep_err = send_status_reply(cfd, op, serr, NULL, 0);
            break;
        }
        case IPC_OP_MAINT: {
            int serr = vireo_run_maintenance(srv->db);
            rep_err = send_status_reply(cfd, op, serr, NULL, 0);
            break;
        }
        case IPC_OP_BACKUP: {
            if (!body || body_len < 4u) {
                rep_err = send_status_reply(cfd, op, VIREO_ERR_INVALID_ARG, NULL, 0);
                break;
            }
            const uint8_t *p = body;
            const uint8_t *end = body + body_len;
            char *dest = NULL;
            if (get_str(&p, end, &dest) != VIREO_OK || !dest || dest[0] == '\0') {
                free(dest);
                rep_err = send_status_reply(cfd, op, VIREO_ERR_INVALID_ARG, NULL, 0);
                break;
            }
            int serr = (strlen(dest) >= VIREO_MAX_PATH_LEN)
                     ? VIREO_ERR_TOO_LARGE
                     : vireo_backup(srv->db, dest);
            free(dest);
            rep_err = send_status_reply(cfd, op, serr, NULL, 0);
            break;
        }
        default:
            rep_err = send_status_reply(cfd, op, VIREO_ERR_UNSUPPORTED, NULL, 0);
            break;
    }

    free(body);
    return (rep_err == VIREO_OK) ? 0 : -1;
}

static int ipc_is_stopping(vireo_ipc_server *srv) {
    pthread_mutex_lock(&srv->mu);
    int stopping = srv->stop_flag;
    pthread_mutex_unlock(&srv->mu);
    return stopping;
}

static void *ipc_conn_worker(void *arg) {
    ipc_conn_arg_t *carg = (ipc_conn_arg_t *)arg;
    vireo_ipc_server *srv = carg->srv;
    int cfd = carg->cfd;
    int slot = carg->slot;
    free(carg);

    struct timeval tv;
    tv.tv_sec = 2;
    tv.tv_usec = 0;
    (void)setsockopt(cfd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    (void)setsockopt(cfd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

    int authed = 1;
#ifdef __linux__
    if (srv->cfg.restrict_uid) {
        struct ucred cred;
        socklen_t clen = sizeof(cred);
        int uid_ok = 0;
        if (getsockopt(cfd, SOL_SOCKET, SO_PEERCRED, &cred, &clen) == 0 &&
            clen == sizeof(cred)) {
            uint32_t puid = (uint32_t)cred.uid;
            if (srv->cfg.allowed_uid_count > 0) {
                for (uint32_t i = 0; i < srv->cfg.allowed_uid_count; i++) {
                    if (srv->cfg.allowed_uids[i] == puid) {
                        uid_ok = 1;
                        break;
                    }
                }
            } else {
                uid_ok = (puid == srv->cfg.allowed_uid);
            }
        }
        if (!uid_ok) {
            (void)send_status_reply(cfd, IPC_OP_PING, VIREO_ERR_PERMISSION, NULL, 0);
            authed = 0;
        }
    }
#endif

    if (authed) {
        while (!ipc_is_stopping(srv)) {
            if (handle_client_frame(srv, cfd) != 0) break;
        }
    }

    /* Unregister fd before closing so stop() never shuts down a reused fd. */
    pthread_mutex_lock(&srv->mu);
    if (slot >= 0 && slot < (int)IPC_MAX_CLIENTS_CAP && srv->active_fds[slot] == cfd) {
        srv->active_fds[slot] = -1;
    }
    close(cfd);
    if (srv->active_clients > 0) srv->active_clients--;
    pthread_cond_signal(&srv->cv);
    pthread_mutex_unlock(&srv->mu);
    return NULL;
}

static void *ipc_worker(void *arg) {
    vireo_ipc_server *srv = (vireo_ipc_server *)arg;
    struct pollfd pfds[2];
    pfds[0].fd = srv->listen_fd;
    pfds[0].events = POLLIN;
    pfds[1].fd = srv->wake_fds[0];
    pfds[1].events = POLLIN;

    while (!ipc_is_stopping(srv)) {
        int rc = poll(pfds, 2, 250);
        if (rc < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (pfds[1].revents & POLLIN) break;
        if (pfds[0].revents & POLLIN) {
            int cfd = accept(srv->listen_fd, NULL, NULL);
            if (cfd < 0) {
                if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK ||
                    errno == ECONNABORTED || errno == EPROTO) {
                    continue;
                }
                if (errno == EMFILE || errno == ENFILE ||
                    errno == ENOBUFS || errno == ENOMEM) {
                    (void)poll(NULL, 0, 10);
                    continue;
                }
                break;
            }
            set_cloexec(cfd);

            pthread_mutex_lock(&srv->mu);
            if (!srv->stop_flag && srv->active_clients >= srv->cfg.max_clients) {
                /* Brief grace wait so exiting short-conn workers can release their slot. */
                struct timespec ts;
                if (clock_gettime(CLOCK_REALTIME, &ts) == 0) {
                    ts.tv_nsec += 5000000L; /* 5 ms */
                    if (ts.tv_nsec >= 1000000000L) {
                        ts.tv_sec += 1;
                        ts.tv_nsec -= 1000000000L;
                    }
                    while (!srv->stop_flag && srv->active_clients >= srv->cfg.max_clients) {
                        if (pthread_cond_timedwait(&srv->cv, &srv->mu, &ts) != 0) break;
                    }
                }
            }
            int reject_err = VIREO_OK;
            int slot = -1;
            if (srv->stop_flag) {
                reject_err = VIREO_ERR_BAD_STATE;
            } else if (srv->active_clients >= srv->cfg.max_clients) {
                reject_err = VIREO_ERR_LOCK_BUSY;
            } else {
                for (uint32_t i = 0; i < IPC_MAX_CLIENTS_CAP; i++) {
                    if (srv->active_fds[i] < 0) {
                        slot = (int)i;
                        srv->active_fds[i] = cfd;
                        break;
                    }
                }
                if (slot < 0) {
                    reject_err = VIREO_ERR_LOCK_BUSY;
                } else {
                    srv->active_clients++;
                }
            }
            pthread_mutex_unlock(&srv->mu);

            if (reject_err != VIREO_OK) {
                struct timeval tv;
                tv.tv_sec = 0;
                tv.tv_usec = 100000;
                (void)setsockopt(cfd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
                (void)send_status_reply(cfd, IPC_OP_PING, reject_err, NULL, 0);
                close(cfd);
                continue;
            }

            ipc_conn_arg_t *carg = (ipc_conn_arg_t *)malloc(sizeof(*carg));
            if (!carg) {
                pthread_mutex_lock(&srv->mu);
                if (slot >= 0 && srv->active_fds[slot] == cfd) srv->active_fds[slot] = -1;
                close(cfd);
                if (srv->active_clients > 0) srv->active_clients--;
                pthread_cond_signal(&srv->cv);
                pthread_mutex_unlock(&srv->mu);
                continue;
            }
            carg->srv = srv;
            carg->cfd = cfd;
            carg->slot = slot;

            pthread_attr_t attr;
            pthread_attr_init(&attr);
            pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
            pthread_t tid;
            int terr = pthread_create(&tid, &attr, ipc_conn_worker, carg);
            pthread_attr_destroy(&attr);
            if (terr != 0) {
                free(carg);
                struct timeval tv;
                tv.tv_sec = 0;
                tv.tv_usec = 100000;
                (void)setsockopt(cfd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
                (void)send_status_reply(cfd, IPC_OP_PING, VIREO_ERR_INTERNAL, NULL, 0);
                pthread_mutex_lock(&srv->mu);
                if (slot >= 0 && srv->active_fds[slot] == cfd) srv->active_fds[slot] = -1;
                close(cfd);
                if (srv->active_clients > 0) srv->active_clients--;
                pthread_cond_signal(&srv->cv);
                pthread_mutex_unlock(&srv->mu);
            }
        }
    }
    return NULL;
}

int vireo_ipc_server_start(vireo_db *db,
                           const char *socket_path,
                           const vireo_ipc_config_t *cfg,
                           vireo_ipc_server **out_srv) {
    if (!db || !socket_path || !out_srv) return VIREO_ERR_INVALID_ARG;
    *out_srv = NULL;
    if (!vireo_os_path_is_safe(socket_path)) return VIREO_ERR_INVALID_ARG;

    struct sockaddr_un addr;
    if (strlen(socket_path) >= sizeof(addr.sun_path)) return VIREO_ERR_TOO_LARGE;

    vireo_ipc_server *srv = (vireo_ipc_server *)calloc(1, sizeof(*srv));
    if (!srv) return VIREO_ERR_NO_MEMORY;
    srv->db = db;
    srv->listen_fd = -1;
    srv->wake_fds[0] = -1;
    srv->wake_fds[1] = -1;
    for (uint32_t i = 0; i < IPC_MAX_CLIENTS_CAP; i++) {
        srv->active_fds[i] = -1;
    }
    snprintf(srv->socket_path, sizeof(srv->socket_path), "%s", socket_path);

    if (cfg) {
        if (cfg->allowed_uid_count > VIREO_IPC_MAX_ALLOWED_UIDS) {
            free(srv);
            return VIREO_ERR_INVALID_ARG;
        }
        srv->cfg = *cfg;
    }
    if (srv->cfg.socket_mode == 0) srv->cfg.socket_mode = 0600u;
    if (srv->cfg.max_clients == 0) srv->cfg.max_clients = 8u;
    if (srv->cfg.max_clients > IPC_MAX_CLIENTS_CAP) srv->cfg.max_clients = IPC_MAX_CLIENTS_CAP;
    if (srv->cfg.max_msg_bytes == 0) srv->cfg.max_msg_bytes = 65536u;
    if (srv->cfg.max_msg_bytes > VIREO_IPC_MAX_MSG_LEN) {
        srv->cfg.max_msg_bytes = VIREO_IPC_MAX_MSG_LEN;
    }

    if (pthread_mutex_init(&srv->mu, NULL) != 0) {
        free(srv);
        return VIREO_ERR_INTERNAL;
    }
    if (pthread_cond_init(&srv->cv, NULL) != 0) {
        pthread_mutex_destroy(&srv->mu);
        free(srv);
        return VIREO_ERR_INTERNAL;
    }
    srv->sync_init = 1;

    if (pipe(srv->wake_fds) != 0) {
        int e = vireo_os_errno_to_vireo(errno);
        pthread_cond_destroy(&srv->cv);
        pthread_mutex_destroy(&srv->mu);
        free(srv);
        return e;
    }
    set_cloexec(srv->wake_fds[0]);
    set_cloexec(srv->wake_fds[1]);
    set_nonblock(srv->wake_fds[1]);

    srv->listen_fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (srv->listen_fd < 0) {
        int e = vireo_os_errno_to_vireo(errno);
        close(srv->wake_fds[0]);
        close(srv->wake_fds[1]);
        pthread_cond_destroy(&srv->cv);
        pthread_mutex_destroy(&srv->mu);
        free(srv);
        return e;
    }
    set_cloexec(srv->listen_fd);

    (void)unlink(socket_path);
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", socket_path);

    if (bind(srv->listen_fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        int e = vireo_os_errno_to_vireo(errno);
        close(srv->listen_fd);
        close(srv->wake_fds[0]);
        close(srv->wake_fds[1]);
        pthread_cond_destroy(&srv->cv);
        pthread_mutex_destroy(&srv->mu);
        free(srv);
        return e;
    }
    if (chmod(socket_path, (mode_t)srv->cfg.socket_mode) != 0) {
        int e = vireo_os_errno_to_vireo(errno);
        close(srv->listen_fd);
        (void)unlink(socket_path);
        close(srv->wake_fds[0]);
        close(srv->wake_fds[1]);
        pthread_cond_destroy(&srv->cv);
        pthread_mutex_destroy(&srv->mu);
        free(srv);
        return e;
    }

    if (listen(srv->listen_fd, (int)srv->cfg.max_clients) != 0) {
        int e = vireo_os_errno_to_vireo(errno);
        close(srv->listen_fd);
        (void)unlink(socket_path);
        close(srv->wake_fds[0]);
        close(srv->wake_fds[1]);
        pthread_cond_destroy(&srv->cv);
        pthread_mutex_destroy(&srv->mu);
        free(srv);
        return e;
    }

    if (pthread_create(&srv->thread, NULL, ipc_worker, srv) != 0) {
        close(srv->listen_fd);
        (void)unlink(socket_path);
        close(srv->wake_fds[0]);
        close(srv->wake_fds[1]);
        pthread_cond_destroy(&srv->cv);
        pthread_mutex_destroy(&srv->mu);
        free(srv);
        return VIREO_ERR_INTERNAL;
    }
    srv->started = 1;
    *out_srv = srv;
    return VIREO_OK;
}

int vireo_ipc_server_stop(vireo_ipc_server *srv) {
    if (!srv) return VIREO_OK;
    if (srv->sync_init) {
        pthread_mutex_lock(&srv->mu);
        srv->stop_flag = 1;
        for (uint32_t i = 0; i < IPC_MAX_CLIENTS_CAP; i++) {
            if (srv->active_fds[i] >= 0) {
                (void)shutdown(srv->active_fds[i], SHUT_RD);
            }
        }
        pthread_cond_broadcast(&srv->cv);
        pthread_mutex_unlock(&srv->mu);
    }
    char b = 1;
    if (srv->wake_fds[1] >= 0) {
        ssize_t ignored = write(srv->wake_fds[1], &b, 1);
        (void)ignored;
    }
    if (srv->started) {
        pthread_join(srv->thread, NULL);
        srv->started = 0;
    }
    if (srv->sync_init) {
        pthread_mutex_lock(&srv->mu);
        for (uint32_t i = 0; i < IPC_MAX_CLIENTS_CAP; i++) {
            if (srv->active_fds[i] >= 0) {
                (void)shutdown(srv->active_fds[i], SHUT_RD);
            }
        }
        while (srv->active_clients > 0) {
            pthread_cond_wait(&srv->cv, &srv->mu);
        }
        pthread_mutex_unlock(&srv->mu);
        pthread_cond_destroy(&srv->cv);
        pthread_mutex_destroy(&srv->mu);
        srv->sync_init = 0;
    }
    if (srv->listen_fd >= 0) close(srv->listen_fd);
    if (srv->wake_fds[0] >= 0) close(srv->wake_fds[0]);
    if (srv->wake_fds[1] >= 0) close(srv->wake_fds[1]);
    if (srv->socket_path[0] != '\0') (void)unlink(srv->socket_path);
    free(srv);
    return VIREO_OK;
}

static int fd_rpc(int fd,
                  uint16_t op,
                  const void *req_body,
                  uint32_t req_len,
                  int *out_status,
                  uint8_t **out_extra,
                  uint32_t *out_extra_len,
                  int *out_clean_eof) {
    if (out_extra) *out_extra = NULL;
    if (out_extra_len) *out_extra_len = 0;
    if (out_clean_eof) *out_clean_eof = 0;

    int err = send_frame(fd, op, req_body, req_len);
    if (err != VIREO_OK) return err;

    uint16_t rep_op = 0;
    uint8_t *rep = NULL;
    uint32_t rep_len = 0;
    int eof = 0;
    err = recv_frame(fd, VIREO_IPC_MAX_MSG_LEN, &rep_op, &rep, &rep_len, &eof);
    if (err != VIREO_OK) {
        if (out_clean_eof) *out_clean_eof = eof;
        return err;
    }
    if (rep_op != op || rep_len < 4u || !rep) {
        free(rep);
        return VIREO_ERR_CORRUPT;
    }

    *out_status = (int)(int32_t)vireo_get_u32(rep);
    if (out_extra && out_extra_len && rep_len > 4u) {
        uint32_t elen = rep_len - 4u;
        uint8_t *ebuf = (uint8_t *)malloc(elen);
        if (!ebuf) {
            free(rep);
            return VIREO_ERR_NO_MEMORY;
        }
        memcpy(ebuf, rep + 4u, elen);
        *out_extra = ebuf;
        *out_extra_len = elen;
    }
    free(rep);
    return VIREO_OK;
}

static int dial_uds(const char *socket_path, uint32_t timeout_ms, int *out_fd) {
    if (!socket_path || !out_fd) return VIREO_ERR_INVALID_ARG;
    if (!vireo_os_path_is_safe(socket_path)) return VIREO_ERR_INVALID_ARG;
    struct sockaddr_un addr;
    if (strlen(socket_path) >= sizeof(addr.sun_path)) return VIREO_ERR_TOO_LARGE;

    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) return vireo_os_errno_to_vireo(errno);
    set_cloexec(fd);

    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", socket_path);

    if (timeout_ms == 0) timeout_ms = 2000u;
    struct timeval tv;
    tv.tv_sec = (time_t)(timeout_ms / 1000u);
    tv.tv_usec = (suseconds_t)((timeout_ms % 1000u) * 1000u);
    (void)setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    (void)setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

    if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        int e = vireo_os_errno_to_vireo(errno);
        close(fd);
        return e;
    }
    *out_fd = fd;
    return VIREO_OK;
}

static int is_idempotent_op(uint16_t op) {
    switch (op) {
        case IPC_OP_PING:
        case IPC_OP_QUERY_RECENT:
        case IPC_OP_STATS:
        case IPC_OP_HEALTH:
        case IPC_OP_QUERY:
        case IPC_OP_AGGREGATE:
        case IPC_OP_STATE_GET:
        case IPC_OP_STATE_LIST:
        case IPC_OP_FLUSH:
        case IPC_OP_MAINT:
            return 1;
        default:
            return 0;
    }
}

static uint32_t op_default_timeout_ms(uint16_t op) {
    switch (op) {
        case IPC_OP_BACKUP:
        case IPC_OP_STATE_COMPACT:
        case IPC_OP_MAINT:
        case IPC_OP_FLUSH:
            return 30000u;
        default:
            return 2000u;
    }
}

static int client_rpc(const char *socket_path,
                      uint16_t op,
                      const void *req_body,
                      uint32_t req_len,
                      int *out_status,
                      uint8_t **out_extra,
                      uint32_t *out_extra_len) {
    if (!socket_path || !out_status) return VIREO_ERR_INVALID_ARG;
    int fd = -1;
    int err = dial_uds(socket_path, op_default_timeout_ms(op), &fd);
    if (err != VIREO_OK) return err;
    err = fd_rpc(fd, op, req_body, req_len, out_status, out_extra, out_extra_len, NULL);
    close(fd);
    return err;
}

static void set_sock_timeout_ms(int fd, uint32_t timeout_ms) {
    struct timeval tv;
    tv.tv_sec = (time_t)(timeout_ms / 1000u);
    tv.tv_usec = (suseconds_t)((timeout_ms % 1000u) * 1000u);
    (void)setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    (void)setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
}

static int conn_or_path_rpc(vireo_ipc_conn *conn,
                            const char *socket_path,
                            uint16_t op,
                            const void *req_body,
                            uint32_t req_len,
                            int *out_status,
                            uint8_t **out_extra,
                            uint32_t *out_extra_len) {
    if (conn) {
        uint32_t op_to = op_default_timeout_ms(op);
        uint32_t eff_to = (op_to > 2000u && op_to > conn->timeout_ms) ? op_to : conn->timeout_ms;
        if (conn->fd < 0) {
            if (conn->socket_path[0] == '\0') return VIREO_ERR_BAD_STATE;
            int nfd = -1;
            int derr = dial_uds(conn->socket_path, eff_to, &nfd);
            if (derr != VIREO_OK) return derr;
            conn->fd = nfd;
        } else if (eff_to > conn->timeout_ms) {
            set_sock_timeout_ms(conn->fd, eff_to);
        }
        int eof = 0;
        int err = fd_rpc(conn->fd, op, req_body, req_len, out_status, out_extra, out_extra_len, &eof);
        if (err != VIREO_OK) {
            close(conn->fd);
            conn->fd = -1;
            /* Auto-retry once on clean EOF only for idempotent RPCs to avoid duplicate writes. */
            if (err == VIREO_ERR_IO && eof && is_idempotent_op(op) && conn->socket_path[0] != '\0') {
                int nfd = -1;
                if (dial_uds(conn->socket_path, eff_to, &nfd) == VIREO_OK) {
                    conn->fd = nfd;
                    err = fd_rpc(conn->fd, op, req_body, req_len, out_status, out_extra, out_extra_len, NULL);
                    if (err != VIREO_OK) {
                        close(conn->fd);
                        conn->fd = -1;
                    } else if (eff_to > conn->timeout_ms) {
                        set_sock_timeout_ms(conn->fd, conn->timeout_ms);
                    }
                }
            }
        } else if (eff_to > conn->timeout_ms && conn->fd >= 0) {
            set_sock_timeout_ms(conn->fd, conn->timeout_ms);
        }
        return err;
    }
    return client_rpc(socket_path, op, req_body, req_len, out_status, out_extra, out_extra_len);
}

int vireo_ipc_connect(const char *socket_path, uint32_t timeout_ms, vireo_ipc_conn **out_conn) {
    if (!socket_path || !out_conn) return VIREO_ERR_INVALID_ARG;
    *out_conn = NULL;
    int fd = -1;
    int err = dial_uds(socket_path, timeout_ms, &fd);
    if (err != VIREO_OK) return err;
    vireo_ipc_conn *c = (vireo_ipc_conn *)calloc(1, sizeof(*c));
    if (!c) {
        close(fd);
        return VIREO_ERR_NO_MEMORY;
    }
    c->fd = fd;
    c->timeout_ms = timeout_ms ? timeout_ms : 2000u;
    snprintf(c->socket_path, sizeof(c->socket_path), "%s", socket_path);
    *out_conn = c;
    return VIREO_OK;
}

int vireo_ipc_close(vireo_ipc_conn *conn) {
    if (!conn) return VIREO_OK;
    if (conn->fd >= 0) close(conn->fd);
    conn->fd = -1;
    free(conn);
    return VIREO_OK;
}

static int ping_impl(vireo_ipc_conn *conn, const char *socket_path, char *out_ver, size_t ver_sz) {
    int status = 0;
    uint8_t *extra = NULL;
    uint32_t extra_len = 0;
    int err = conn_or_path_rpc(conn, socket_path, IPC_OP_PING, NULL, 0, &status, &extra, &extra_len);
    if (err != VIREO_OK) return err;
    if (status == VIREO_OK && out_ver && ver_sz > 0) {
        size_t copy = extra_len < ver_sz - 1u ? extra_len : ver_sz - 1u;
        if (extra && copy > 0) memcpy(out_ver, extra, copy);
        out_ver[copy] = '\0';
    }
    free(extra);
    return status;
}

int vireo_ipc_client_ping(const char *socket_path, char *out_ver, size_t ver_sz) {
    if (!socket_path) return VIREO_ERR_INVALID_ARG;
    return ping_impl(NULL, socket_path, out_ver, ver_sz);
}

int vireo_ipc_conn_ping(vireo_ipc_conn *conn, char *out_ver, size_t ver_sz) {
    if (!conn) return VIREO_ERR_INVALID_ARG;
    return ping_impl(conn, NULL, out_ver, ver_sz);
}

static int insert_impl(vireo_ipc_conn *conn,
                       const char *socket_path,
                       const vireo_record_t *rec,
                       uint64_t *out_seq) {
    if (!rec) return VIREO_ERR_INVALID_ARG;
    size_t cap = 64u +
                 (rec->category ? strlen(rec->category) : 0u) +
                 (rec->device_id ? strlen(rec->device_id) : 0u) +
                 (rec->action ? strlen(rec->action) : 0u) +
                 (rec->message ? strlen(rec->message) : 0u);
    if (cap > VIREO_IPC_MAX_MSG_LEN) return VIREO_ERR_TOO_LARGE;

    uint8_t *buf = (uint8_t *)malloc(cap);
    if (!buf) return VIREO_ERR_NO_MEMORY;
    uint8_t *p = buf;
    uint8_t *end = buf + cap;
    vireo_put_u64(p, (uint64_t)rec->ts_ms); p += 8;
    *p++ = rec->level;
    vireo_put_u32(p, rec->event_type); p += 4;
    int err = put_str(&p, end, rec->category);
    if (err == VIREO_OK) err = put_str(&p, end, rec->device_id);
    if (err == VIREO_OK) err = put_str(&p, end, rec->action);
    if (err == VIREO_OK) err = put_str(&p, end, rec->message);
    if (err != VIREO_OK) {
        free(buf);
        return err;
    }

    int status = 0;
    uint8_t *extra = NULL;
    uint32_t extra_len = 0;
    err = conn_or_path_rpc(conn, socket_path, IPC_OP_INSERT, buf, (uint32_t)(p - buf),
                           &status, &extra, &extra_len);
    free(buf);
    if (err != VIREO_OK) return err;
    if (status == VIREO_OK && out_seq && extra && extra_len >= 8u) {
        *out_seq = vireo_get_u64(extra);
    }
    free(extra);
    return status;
}

int vireo_ipc_client_insert(const char *socket_path, const vireo_record_t *rec, uint64_t *out_seq) {
    if (!socket_path) return VIREO_ERR_INVALID_ARG;
    return insert_impl(NULL, socket_path, rec, out_seq);
}

int vireo_ipc_conn_insert(vireo_ipc_conn *conn, const vireo_record_t *rec, uint64_t *out_seq) {
    if (!conn) return VIREO_ERR_INVALID_ARG;
    return insert_impl(conn, NULL, rec, out_seq);
}

static int query_recent_impl(vireo_ipc_conn *conn,
                             const char *socket_path,
                             const char *category,
                             uint32_t n,
                             vireo_result_t *result) {
    if (!result) return VIREO_ERR_INVALID_ARG;
    memset(result, 0, sizeof(*result));
    size_t cat_len = category ? strlen(category) : 0u;
    if (cat_len > VIREO_IPC_MAX_MSG_LEN - 8u) return VIREO_ERR_TOO_LARGE;
    size_t cap = 8u + cat_len;
    uint8_t *req = (uint8_t *)malloc(cap);
    if (!req) return VIREO_ERR_NO_MEMORY;
    uint8_t *p = req;
    vireo_put_u32(p, n); p += 4;
    int err = put_str(&p, req + cap, category);
    if (err != VIREO_OK) {
        free(req);
        return err;
    }

    int status = 0;
    uint8_t *extra = NULL;
    uint32_t extra_len = 0;
    err = conn_or_path_rpc(conn, socket_path, IPC_OP_QUERY_RECENT, req, (uint32_t)(p - req),
                           &status, &extra, &extra_len);
    free(req);
    if (err != VIREO_OK) return err;
    if (status != VIREO_OK) {
        free(extra);
        return status;
    }
    err = unpack_result_rows(extra, extra_len, 0, result);
    free(extra);
    return err;
}

int vireo_ipc_client_query_recent(const char *socket_path,
                                  const char *category,
                                  uint32_t n,
                                  vireo_result_t *result) {
    if (!socket_path) return VIREO_ERR_INVALID_ARG;
    return query_recent_impl(NULL, socket_path, category, n, result);
}

int vireo_ipc_conn_query_recent(vireo_ipc_conn *conn,
                                const char *category,
                                uint32_t n,
                                vireo_result_t *result) {
    if (!conn) return VIREO_ERR_INVALID_ARG;
    return query_recent_impl(conn, NULL, category, n, result);
}

static int query_impl(vireo_ipc_conn *conn,
                      const char *socket_path,
                      const vireo_query_t *query,
                      vireo_result_t *result) {
    if (!query || !result) return VIREO_ERR_INVALID_ARG;
    memset(result, 0, sizeof(*result));
    size_t cap = calc_query_wire_len(query);
    if (cap > VIREO_IPC_MAX_MSG_LEN) return VIREO_ERR_TOO_LARGE;

    uint8_t *req = (uint8_t *)malloc(cap);
    if (!req) return VIREO_ERR_NO_MEMORY;
    uint8_t *p = req;
    int err = pack_query(&p, req + cap, query, 1);
    if (err != VIREO_OK) {
        free(req);
        return err;
    }

    int status = 0;
    uint8_t *extra = NULL;
    uint32_t extra_len = 0;
    err = conn_or_path_rpc(conn, socket_path, IPC_OP_QUERY, req, (uint32_t)(p - req),
                           &status, &extra, &extra_len);
    free(req);
    if (err != VIREO_OK) return err;
    if (status != VIREO_OK) {
        free(extra);
        return status;
    }
    err = unpack_result_rows(extra, extra_len, 1, result);
    free(extra);
    return err;
}

int vireo_ipc_client_query(const char *socket_path,
                           const vireo_query_t *query,
                           vireo_result_t *result) {
    if (!socket_path) return VIREO_ERR_INVALID_ARG;
    return query_impl(NULL, socket_path, query, result);
}

int vireo_ipc_conn_query(vireo_ipc_conn *conn,
                         const vireo_query_t *query,
                         vireo_result_t *result) {
    if (!conn) return VIREO_ERR_INVALID_ARG;
    return query_impl(conn, NULL, query, result);
}

static int aggregate_impl(vireo_ipc_conn *conn,
                          const char *socket_path,
                          const vireo_agg_query_t *agg,
                          vireo_agg_result_t *result) {
    if (!agg || !result) return VIREO_ERR_INVALID_ARG;
    memset(result, 0, sizeof(*result));
    size_t cap = 12u + calc_query_wire_len(&agg->filter);
    if (cap > VIREO_IPC_MAX_MSG_LEN) return VIREO_ERR_TOO_LARGE;

    uint8_t *req = (uint8_t *)malloc(cap);
    if (!req) return VIREO_ERR_NO_MEMORY;
    uint8_t *p = req;
    vireo_put_u32(p, (uint32_t)agg->group_by); p += 4;
    vireo_put_u64(p, agg->bucket_ms); p += 8;
    int err = pack_query(&p, req + cap, &agg->filter, 0);
    if (err != VIREO_OK) {
        free(req);
        return err;
    }

    int status = 0;
    uint8_t *extra = NULL;
    uint32_t extra_len = 0;
    err = conn_or_path_rpc(conn, socket_path, IPC_OP_AGGREGATE, req, (uint32_t)(p - req),
                           &status, &extra, &extra_len);
    free(req);
    if (err != VIREO_OK) return err;
    if (status != VIREO_OK) {
        free(extra);
        return status;
    }
    err = unpack_agg_result(extra, extra_len, result);
    free(extra);
    return err;
}

int vireo_ipc_client_aggregate(const char *socket_path,
                               const vireo_agg_query_t *agg,
                               vireo_agg_result_t *result) {
    if (!socket_path) return VIREO_ERR_INVALID_ARG;
    return aggregate_impl(NULL, socket_path, agg, result);
}

int vireo_ipc_conn_aggregate(vireo_ipc_conn *conn,
                             const vireo_agg_query_t *agg,
                             vireo_agg_result_t *result) {
    if (!conn) return VIREO_ERR_INVALID_ARG;
    return aggregate_impl(conn, NULL, agg, result);
}

static int sql_impl(vireo_ipc_conn *conn,
                    const char *socket_path,
                    const char *sql,
                    const vireo_sql_param_t *params,
                    size_t param_count,
                    vireo_sql_result_t *out) {
    if (!sql || !out) return VIREO_ERR_INVALID_ARG;
    if (param_count > 0 && !params) return VIREO_ERR_INVALID_ARG;
    if (param_count > IPC_MAX_SQL_PARAMS) return VIREO_ERR_TOO_LARGE;
    memset(out, 0, sizeof(*out));

    size_t cap = 16u + strlen(sql);
    for (size_t i = 0; i < param_count; i++) {
        if (params[i].type == VIREO_SQL_PARAM_STRING) {
            if (!params[i].str) return VIREO_ERR_INVALID_ARG;
            size_t sl = strlen(params[i].str);
            if (sl > VIREO_IPC_MAX_MSG_LEN || cap + 5u + sl > VIREO_IPC_MAX_MSG_LEN) {
                return VIREO_ERR_TOO_LARGE;
            }
            cap += 5u + sl;
        } else if (params[i].type == VIREO_SQL_PARAM_INT64 ||
                   params[i].type == VIREO_SQL_PARAM_UINT64) {
            if (cap + 9u > VIREO_IPC_MAX_MSG_LEN) return VIREO_ERR_TOO_LARGE;
            cap += 9u;
        } else if (params[i].type == VIREO_SQL_PARAM_NULL) {
            if (cap + 1u > VIREO_IPC_MAX_MSG_LEN) return VIREO_ERR_TOO_LARGE;
            cap += 1u;
        } else {
            return VIREO_ERR_INVALID_ARG;
        }
    }
    if (cap > VIREO_IPC_MAX_MSG_LEN) return VIREO_ERR_TOO_LARGE;

    uint8_t *req = (uint8_t *)malloc(cap);
    if (!req) return VIREO_ERR_NO_MEMORY;
    uint8_t *p = req;
    uint8_t *end = req + cap;
    int err = put_str(&p, end, sql);
    if (err == VIREO_OK) {
        if ((size_t)(end - p) < 4u) {
            err = VIREO_ERR_TOO_LARGE;
        } else {
            vireo_put_u32(p, (uint32_t)param_count); p += 4;
        }
    }
    for (size_t i = 0; err == VIREO_OK && i < param_count; i++) {
        *p++ = (uint8_t)params[i].type;
        if (params[i].type == VIREO_SQL_PARAM_INT64) {
            vireo_put_u64(p, (uint64_t)params[i].i64); p += 8;
        } else if (params[i].type == VIREO_SQL_PARAM_UINT64) {
            vireo_put_u64(p, params[i].u64); p += 8;
        } else if (params[i].type == VIREO_SQL_PARAM_STRING) {
            err = put_str(&p, end, params[i].str);
        }
    }
    if (err != VIREO_OK) {
        free(req);
        return err;
    }

    int status = 0;
    uint8_t *extra = NULL;
    uint32_t extra_len = 0;
    err = conn_or_path_rpc(conn, socket_path, IPC_OP_SQL_EX, req, (uint32_t)(p - req),
                           &status, &extra, &extra_len);
    free(req);
    if (err != VIREO_OK) return err;
    if (status != VIREO_OK) {
        free(extra);
        return status;
    }
    if (!extra || extra_len < 4u) {
        free(extra);
        return VIREO_ERR_CORRUPT;
    }

    uint32_t kind = vireo_get_u32(extra);
    out->kind = (vireo_sql_result_kind_t)kind;
    if (kind == VIREO_SQL_RES_ROWS) {
        err = unpack_result_rows(extra + 4u, extra_len - 4u, 1, &out->rows);
    } else if (kind == VIREO_SQL_RES_AGG) {
        err = unpack_agg_result(extra + 4u, extra_len - 4u, &out->agg);
    } else if (kind == VIREO_SQL_RES_INSERT) {
        if (extra_len < 12u) {
            err = VIREO_ERR_CORRUPT;
        } else {
            out->inserted_seq = vireo_get_u64(extra + 4u);
            err = VIREO_OK;
        }
    } else {
        err = VIREO_ERR_CORRUPT;
    }
    free(extra);
    if (err != VIREO_OK) vireo_sql_free_result(out);
    return err;
}

int vireo_ipc_client_sql(const char *socket_path,
                         const char *sql,
                         const vireo_sql_param_t *params,
                         size_t param_count,
                         vireo_sql_result_t *out) {
    if (!socket_path) return VIREO_ERR_INVALID_ARG;
    return sql_impl(NULL, socket_path, sql, params, param_count, out);
}

int vireo_ipc_conn_sql(vireo_ipc_conn *conn,
                       const char *sql,
                       const vireo_sql_param_t *params,
                       size_t param_count,
                       vireo_sql_result_t *out) {
    if (!conn) return VIREO_ERR_INVALID_ARG;
    return sql_impl(conn, NULL, sql, params, param_count, out);
}

static int stats_impl(vireo_ipc_conn *conn, const char *socket_path, vireo_stats_t *stats) {
    if (!stats) return VIREO_ERR_INVALID_ARG;
    int status = 0;
    uint8_t *extra = NULL;
    uint32_t extra_len = 0;
    int err = conn_or_path_rpc(conn, socket_path, IPC_OP_STATS, NULL, 0, &status, &extra, &extra_len);
    if (err != VIREO_OK) return err;
    if (status == VIREO_OK) {
        if (!extra || extra_len != sizeof(*stats)) {
            free(extra);
            return VIREO_ERR_CORRUPT;
        }
        memcpy(stats, extra, sizeof(*stats));
    }
    free(extra);
    return status;
}

int vireo_ipc_client_stats(const char *socket_path, vireo_stats_t *stats) {
    if (!socket_path) return VIREO_ERR_INVALID_ARG;
    return stats_impl(NULL, socket_path, stats);
}

int vireo_ipc_conn_stats(vireo_ipc_conn *conn, vireo_stats_t *stats) {
    if (!conn) return VIREO_ERR_INVALID_ARG;
    return stats_impl(conn, NULL, stats);
}

static int health_impl(vireo_ipc_conn *conn, const char *socket_path, vireo_health_t *health) {
    if (!health) return VIREO_ERR_INVALID_ARG;
    int status = 0;
    uint8_t *extra = NULL;
    uint32_t extra_len = 0;
    int err = conn_or_path_rpc(conn, socket_path, IPC_OP_HEALTH, NULL, 0, &status, &extra, &extra_len);
    if (err != VIREO_OK) return err;
    if (status == VIREO_OK) {
        if (!extra || extra_len != sizeof(*health)) {
            free(extra);
            return VIREO_ERR_CORRUPT;
        }
        memcpy(health, extra, sizeof(*health));
    }
    free(extra);
    return status;
}

int vireo_ipc_client_health(const char *socket_path, vireo_health_t *health) {
    if (!socket_path) return VIREO_ERR_INVALID_ARG;
    return health_impl(NULL, socket_path, health);
}

int vireo_ipc_conn_health(vireo_ipc_conn *conn, vireo_health_t *health) {
    if (!conn) return VIREO_ERR_INVALID_ARG;
    return health_impl(conn, NULL, health);
}

static int state_put_impl(vireo_ipc_conn *conn,
                          const char *socket_path,
                          const char *key,
                          const char *value,
                          uint64_t *out_seq) {
    if (!key || !value) return VIREO_ERR_INVALID_ARG;
    size_t klen = strlen(key);
    size_t vlen = strlen(value);
    if (klen == 0 || klen > VIREO_STATE_MAX_KEY_LEN || vlen > VIREO_STATE_MAX_VAL_LEN) {
        return klen == 0 ? VIREO_ERR_INVALID_ARG : VIREO_ERR_TOO_LARGE;
    }
    size_t cap = 8u + klen + vlen;
    uint8_t *req = (uint8_t *)malloc(cap);
    if (!req) return VIREO_ERR_NO_MEMORY;
    uint8_t *p = req;
    uint8_t *end = req + cap;
    int err = put_str(&p, end, key);
    if (err == VIREO_OK) err = put_str(&p, end, value);
    if (err != VIREO_OK) { free(req); return err; }

    int status = 0;
    uint8_t *extra = NULL;
    uint32_t extra_len = 0;
    err = conn_or_path_rpc(conn, socket_path, IPC_OP_STATE_PUT, req, (uint32_t)(p - req),
                           &status, &extra, &extra_len);
    free(req);
    if (err != VIREO_OK) return err;
    if (status == VIREO_OK && out_seq) {
        if (!extra || extra_len < 8u) { free(extra); return VIREO_ERR_CORRUPT; }
        *out_seq = vireo_get_u64(extra);
    }
    free(extra);
    return status;
}

int vireo_ipc_client_state_put(const char *socket_path, const char *key, const char *value, uint64_t *out_seq) {
    if (!socket_path) return VIREO_ERR_INVALID_ARG;
    return state_put_impl(NULL, socket_path, key, value, out_seq);
}

int vireo_ipc_conn_state_put(vireo_ipc_conn *conn, const char *key, const char *value, uint64_t *out_seq) {
    if (!conn) return VIREO_ERR_INVALID_ARG;
    return state_put_impl(conn, NULL, key, value, out_seq);
}

static int state_get_impl(vireo_ipc_conn *conn,
                          const char *socket_path,
                          const char *key,
                          vireo_state_entry_t *out) {
    if (!key || !out) return VIREO_ERR_INVALID_ARG;
    memset(out, 0, sizeof(*out));
    size_t klen = strlen(key);
    if (klen == 0) return VIREO_ERR_INVALID_ARG;
    if (klen > VIREO_STATE_MAX_KEY_LEN) return VIREO_ERR_TOO_LARGE;

    size_t cap = 4u + klen;
    uint8_t *req = (uint8_t *)malloc(cap);
    if (!req) return VIREO_ERR_NO_MEMORY;
    uint8_t *p = req;
    int err = put_str(&p, req + cap, key);
    if (err != VIREO_OK) { free(req); return err; }

    int status = 0;
    uint8_t *extra = NULL;
    uint32_t extra_len = 0;
    err = conn_or_path_rpc(conn, socket_path, IPC_OP_STATE_GET, req, (uint32_t)(p - req),
                           &status, &extra, &extra_len);
    free(req);
    if (err != VIREO_OK) return err;
    if (status != VIREO_OK) { free(extra); return status; }
    if (!extra || extra_len < 24u) { free(extra); return VIREO_ERR_CORRUPT; }

    const uint8_t *rp = extra;
    const uint8_t *rend = extra + extra_len;
    out->seq = vireo_get_u64(rp); rp += 8;
    out->ts_ms = (int64_t)vireo_get_u64(rp); rp += 8;
    err = get_str(&rp, rend, &out->key);
    if (err == VIREO_OK) err = get_str(&rp, rend, &out->value);
    free(extra);
    if (err == VIREO_OK) {
        if (!out->key) { out->key = (char *)calloc(1, 1); }
        if (!out->value) { out->value = (char *)calloc(1, 1); }
        if (!out->key || !out->value) err = VIREO_ERR_NO_MEMORY;
    }
    if (err != VIREO_OK) (void)vireo_state_free_entry(out);
    return err;
}

int vireo_ipc_client_state_get(const char *socket_path, const char *key, vireo_state_entry_t *out) {
    if (!socket_path) return VIREO_ERR_INVALID_ARG;
    return state_get_impl(NULL, socket_path, key, out);
}

int vireo_ipc_conn_state_get(vireo_ipc_conn *conn, const char *key, vireo_state_entry_t *out) {
    if (!conn) return VIREO_ERR_INVALID_ARG;
    return state_get_impl(conn, NULL, key, out);
}

static int state_delete_impl(vireo_ipc_conn *conn,
                             const char *socket_path,
                             const char *key,
                             uint64_t *out_seq) {
    if (!key) return VIREO_ERR_INVALID_ARG;
    size_t klen = strlen(key);
    if (klen == 0) return VIREO_ERR_INVALID_ARG;
    if (klen > VIREO_STATE_MAX_KEY_LEN) return VIREO_ERR_TOO_LARGE;

    size_t cap = 4u + klen;
    uint8_t *req = (uint8_t *)malloc(cap);
    if (!req) return VIREO_ERR_NO_MEMORY;
    uint8_t *p = req;
    int err = put_str(&p, req + cap, key);
    if (err != VIREO_OK) { free(req); return err; }

    int status = 0;
    uint8_t *extra = NULL;
    uint32_t extra_len = 0;
    err = conn_or_path_rpc(conn, socket_path, IPC_OP_STATE_DEL, req, (uint32_t)(p - req),
                           &status, &extra, &extra_len);
    free(req);
    if (err != VIREO_OK) return err;
    if (status == VIREO_OK && out_seq) {
        if (!extra || extra_len < 8u) { free(extra); return VIREO_ERR_CORRUPT; }
        *out_seq = vireo_get_u64(extra);
    }
    free(extra);
    return status;
}

int vireo_ipc_client_state_delete(const char *socket_path, const char *key, uint64_t *out_seq) {
    if (!socket_path) return VIREO_ERR_INVALID_ARG;
    return state_delete_impl(NULL, socket_path, key, out_seq);
}

int vireo_ipc_conn_state_delete(vireo_ipc_conn *conn, const char *key, uint64_t *out_seq) {
    if (!conn) return VIREO_ERR_INVALID_ARG;
    return state_delete_impl(conn, NULL, key, out_seq);
}

static int state_list_impl(vireo_ipc_conn *conn,
                           const char *socket_path,
                           const char *prefix,
                           uint32_t limit,
                           vireo_state_list_t *out) {
    if (!out) return VIREO_ERR_INVALID_ARG;
    memset(out, 0, sizeof(*out));
    size_t plen = prefix ? strlen(prefix) : 0u;
    if (plen > VIREO_STATE_MAX_KEY_LEN) return VIREO_ERR_TOO_LARGE;

    size_t cap = 8u + plen;
    uint8_t *req = (uint8_t *)malloc(cap);
    if (!req) return VIREO_ERR_NO_MEMORY;
    uint8_t *p = req;
    vireo_put_u32(p, limit); p += 4;
    int err = put_str(&p, req + cap, prefix ? prefix : "");
    if (err != VIREO_OK) { free(req); return err; }

    int status = 0;
    uint8_t *extra = NULL;
    uint32_t extra_len = 0;
    err = conn_or_path_rpc(conn, socket_path, IPC_OP_STATE_LIST, req, (uint32_t)(p - req),
                           &status, &extra, &extra_len);
    free(req);
    if (err != VIREO_OK) return err;
    if (status != VIREO_OK) { free(extra); return status; }
    if (!extra || extra_len < 4u) { free(extra); return VIREO_ERR_CORRUPT; }

    const uint8_t *rp = extra;
    const uint8_t *rend = extra + extra_len;
    uint32_t cnt = vireo_get_u32(rp); rp += 4;
    if (cnt > 0) {
        out->entries = (vireo_state_entry_t *)calloc(cnt, sizeof(vireo_state_entry_t));
        if (!out->entries) { free(extra); return VIREO_ERR_NO_MEMORY; }
        for (uint32_t i = 0; i < cnt; i++) {
            if ((size_t)(rend - rp) < 24u) { err = VIREO_ERR_CORRUPT; break; }
            vireo_state_entry_t *e = &out->entries[i];
            e->seq = vireo_get_u64(rp); rp += 8;
            e->ts_ms = (int64_t)vireo_get_u64(rp); rp += 8;
            err = get_str(&rp, rend, &e->key);
            if (err == VIREO_OK) err = get_str(&rp, rend, &e->value);
            if (err != VIREO_OK) break;
            if (!e->key) e->key = (char *)calloc(1, 1);
            if (!e->value) e->value = (char *)calloc(1, 1);
            if (!e->key || !e->value) { err = VIREO_ERR_NO_MEMORY; break; }
            out->count++;
        }
    }
    free(extra);
    if (err != VIREO_OK) (void)vireo_state_free_list(out);
    return err;
}

int vireo_ipc_client_state_list(const char *socket_path, const char *prefix, uint32_t limit, vireo_state_list_t *out) {
    if (!socket_path) return VIREO_ERR_INVALID_ARG;
    return state_list_impl(NULL, socket_path, prefix, limit, out);
}

int vireo_ipc_conn_state_list(vireo_ipc_conn *conn, const char *prefix, uint32_t limit, vireo_state_list_t *out) {
    if (!conn) return VIREO_ERR_INVALID_ARG;
    return state_list_impl(conn, NULL, prefix, limit, out);
}

static int state_cas_put_impl(vireo_ipc_conn *conn,
                              const char *socket_path,
                              const char *key,
                              const char *value,
                              uint64_t expected_seq,
                              uint64_t *out_seq) {
    if (!key || !value) return VIREO_ERR_INVALID_ARG;
    if (out_seq) *out_seq = 0;
    size_t klen = strlen(key);
    size_t vlen = strlen(value);
    if (klen == 0u || klen > VIREO_STATE_MAX_KEY_LEN || vlen > VIREO_STATE_MAX_VAL_LEN) {
        return (klen == 0u) ? VIREO_ERR_INVALID_ARG : VIREO_ERR_TOO_LARGE;
    }

    size_t cap = 8u + 4u + klen + 4u + vlen;
    uint8_t *req = (uint8_t *)malloc(cap);
    if (!req) return VIREO_ERR_NO_MEMORY;
    uint8_t *p = req;
    vireo_put_u64(p, expected_seq); p += 8;
    int err = put_str(&p, req + cap, key);
    if (err == VIREO_OK) err = put_str(&p, req + cap, value);
    if (err != VIREO_OK) { free(req); return err; }

    int status = 0;
    uint8_t *extra = NULL;
    uint32_t extra_len = 0;
    err = conn_or_path_rpc(conn, socket_path, IPC_OP_STATE_CAS_PUT, req, (uint32_t)(p - req),
                           &status, &extra, &extra_len);
    free(req);
    if (err != VIREO_OK) return err;
    if (status != VIREO_OK) { free(extra); return status; }
    if (!extra || extra_len < 8u) { free(extra); return VIREO_ERR_CORRUPT; }
    if (out_seq) *out_seq = vireo_get_u64(extra);
    free(extra);
    return VIREO_OK;
}

int vireo_ipc_client_state_cas_put(const char *socket_path,
                                   const char *key,
                                   const char *value,
                                   uint64_t expected_seq,
                                   uint64_t *out_seq) {
    if (!socket_path) return VIREO_ERR_INVALID_ARG;
    return state_cas_put_impl(NULL, socket_path, key, value, expected_seq, out_seq);
}

int vireo_ipc_conn_state_cas_put(vireo_ipc_conn *conn,
                                 const char *key,
                                 const char *value,
                                 uint64_t expected_seq,
                                 uint64_t *out_seq) {
    if (!conn) return VIREO_ERR_INVALID_ARG;
    return state_cas_put_impl(conn, NULL, key, value, expected_seq, out_seq);
}

static int state_compact_impl(vireo_ipc_conn *conn,
                              const char *socket_path,
                              uint64_t *out_kept,
                              uint64_t *out_reclaimed_parts) {
    if (out_kept) *out_kept = 0;
    if (out_reclaimed_parts) *out_reclaimed_parts = 0;
    int status = 0;
    uint8_t *extra = NULL;
    uint32_t extra_len = 0;
    int err = conn_or_path_rpc(conn, socket_path, IPC_OP_STATE_COMPACT, NULL, 0,
                               &status, &extra, &extra_len);
    if (err != VIREO_OK) return err;
    if (status != VIREO_OK) { free(extra); return status; }
    if (!extra || extra_len < 16u) { free(extra); return VIREO_ERR_CORRUPT; }
    if (out_kept) *out_kept = vireo_get_u64(extra);
    if (out_reclaimed_parts) *out_reclaimed_parts = vireo_get_u64(extra + 8u);
    free(extra);
    return VIREO_OK;
}

int vireo_ipc_client_state_compact(const char *socket_path,
                                   uint64_t *out_kept,
                                   uint64_t *out_reclaimed_parts) {
    if (!socket_path) return VIREO_ERR_INVALID_ARG;
    return state_compact_impl(NULL, socket_path, out_kept, out_reclaimed_parts);
}

int vireo_ipc_conn_state_compact(vireo_ipc_conn *conn,
                                 uint64_t *out_kept,
                                 uint64_t *out_reclaimed_parts) {
    if (!conn) return VIREO_ERR_INVALID_ARG;
    return state_compact_impl(conn, NULL, out_kept, out_reclaimed_parts);
}

static int simple_op_impl(vireo_ipc_conn *conn,
                          const char *socket_path,
                          uint16_t op,
                          const uint8_t *req,
                          uint32_t req_len) {
    int status = 0;
    uint8_t *extra = NULL;
    uint32_t extra_len = 0;
    int err = conn_or_path_rpc(conn, socket_path, op, req, req_len,
                               &status, &extra, &extra_len);
    free(extra);
    if (err != VIREO_OK) return err;
    return status;
}

int vireo_ipc_client_flush(const char *socket_path, int force_sync) {
    if (!socket_path) return VIREO_ERR_INVALID_ARG;
    uint8_t b = force_sync ? 1u : 0u;
    return simple_op_impl(NULL, socket_path, IPC_OP_FLUSH, &b, 1u);
}

int vireo_ipc_conn_flush(vireo_ipc_conn *conn, int force_sync) {
    if (!conn) return VIREO_ERR_INVALID_ARG;
    uint8_t b = force_sync ? 1u : 0u;
    return simple_op_impl(conn, NULL, IPC_OP_FLUSH, &b, 1u);
}

int vireo_ipc_client_maint(const char *socket_path) {
    if (!socket_path) return VIREO_ERR_INVALID_ARG;
    return simple_op_impl(NULL, socket_path, IPC_OP_MAINT, NULL, 0u);
}

int vireo_ipc_conn_maint(vireo_ipc_conn *conn) {
    if (!conn) return VIREO_ERR_INVALID_ARG;
    return simple_op_impl(conn, NULL, IPC_OP_MAINT, NULL, 0u);
}

static int backup_impl(vireo_ipc_conn *conn, const char *socket_path, const char *dest_dir) {
    if (!dest_dir || dest_dir[0] == '\0') return VIREO_ERR_INVALID_ARG;
    size_t dlen = strlen(dest_dir);
    if (dlen >= VIREO_MAX_PATH_LEN) return VIREO_ERR_TOO_LARGE;
    size_t cap = 4u + dlen;
    uint8_t *req = (uint8_t *)malloc(cap);
    if (!req) return VIREO_ERR_NO_MEMORY;
    uint8_t *p = req;
    int err = put_str(&p, req + cap, dest_dir);
    if (err == VIREO_OK) {
        err = simple_op_impl(conn, socket_path, IPC_OP_BACKUP, req, (uint32_t)(p - req));
    }
    free(req);
    return err;
}

int vireo_ipc_client_backup(const char *socket_path, const char *dest_dir) {
    if (!socket_path) return VIREO_ERR_INVALID_ARG;
    return backup_impl(NULL, socket_path, dest_dir);
}

int vireo_ipc_conn_backup(vireo_ipc_conn *conn, const char *dest_dir) {
    if (!conn) return VIREO_ERR_INVALID_ARG;
    return backup_impl(conn, NULL, dest_dir);
}
