#define _GNU_SOURCE
#define _POSIX_C_SOURCE 200809L

#include "vireodb.h"
#include "vireo_crc.h"
#include "vireo_os.h"

#include <errno.h>
#include <poll.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/un.h>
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
    IPC_OP_HEALTH       = 5
};

struct vireo_ipc_server {
    vireo_db *db;
    char socket_path[VIREO_MAX_PATH_LEN];
    vireo_ipc_config_t cfg;
    int listen_fd;
    int wake_fds[2];
    volatile int stop_flag;
    pthread_t thread;
    int started;
};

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

static int read_exact(int fd, void *buf, size_t len) {
    uint8_t *p = (uint8_t *)buf;
    size_t got = 0;
    while (got < len) {
        ssize_t n = recv(fd, p + got, len - got, 0);
        if (n < 0) {
            if (errno == EINTR) continue;
            return VIREO_ERR_IO;
        }
        if (n == 0) return VIREO_ERR_IO;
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

static int recv_frame(int fd, uint32_t max_msg_bytes,
                      uint16_t *out_opcode, uint8_t **out_body, uint32_t *out_len) {
    uint8_t hdr[VIREO_IPC_HDR_LEN];
    int err = read_exact(fd, hdr, sizeof(hdr));
    if (err != VIREO_OK) return err;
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
        err = read_exact(fd, body, len);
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

static void handle_client(vireo_ipc_server *srv, int cfd) {
#ifdef __linux__
    if (srv->cfg.restrict_uid) {
        struct ucred cred;
        socklen_t clen = sizeof(cred);
        if (getsockopt(cfd, SOL_SOCKET, SO_PEERCRED, &cred, &clen) != 0 ||
            clen != sizeof(cred) ||
            (uint32_t)cred.uid != srv->cfg.allowed_uid) {
            (void)send_status_reply(cfd, IPC_OP_PING, VIREO_ERR_PERMISSION, NULL, 0);
            return;
        }
    }
#endif

    uint16_t op = 0;
    uint8_t *body = NULL;
    uint32_t body_len = 0;
    int err = recv_frame(cfd, srv->cfg.max_msg_bytes, &op, &body, &body_len);
    if (err != VIREO_OK) {
        (void)send_status_reply(cfd, op, err, NULL, 0);
        return;
    }

    switch (op) {
        case IPC_OP_PING: {
            const char *ver = vireo_version();
            (void)send_status_reply(cfd, op, VIREO_OK, ver, (uint32_t)strlen(ver));
            break;
        }
        case IPC_OP_INSERT: {
            if (!body || body_len < 13u) {
                (void)send_status_reply(cfd, op, VIREO_ERR_INVALID_ARG, NULL, 0);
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
                (void)send_status_reply(cfd, op, ierr, out, ierr == VIREO_OK ? 8u : 0u);
            } else {
                (void)send_status_reply(cfd, op, VIREO_ERR_CORRUPT, NULL, 0);
            }
            free(cat);
            free(dev);
            free(act);
            free(msg);
            break;
        }
        case IPC_OP_QUERY_RECENT: {
            if (!body || body_len < 4u) {
                (void)send_status_reply(cfd, op, VIREO_ERR_INVALID_ARG, NULL, 0);
                break;
            }
            const uint8_t *p = body;
            const uint8_t *end = body + body_len;
            uint32_t n = vireo_get_u32(p); p += 4;
            char *cat = NULL;
            if (get_str(&p, end, &cat) != VIREO_OK) {
                (void)send_status_reply(cfd, op, VIREO_ERR_CORRUPT, NULL, 0);
                break;
            }
            vireo_result_t res;
            memset(&res, 0, sizeof(res));
            (void)vireo_flush(srv->db, 0);
            int qerr = vireo_query_recent(srv->db, cat, n, &res);
            free(cat);
            if (qerr != VIREO_OK) {
                (void)send_status_reply(cfd, op, qerr, NULL, 0);
                break;
            }
            if (srv->cfg.max_msg_bytes < 8u) {
                vireo_free_result(&res);
                (void)send_status_reply(cfd, op, VIREO_ERR_TOO_LARGE, NULL, 0);
                break;
            }
            /* Reserve 4 bytes for the status code prepended by send_status_reply(). */
            size_t cap = (size_t)srv->cfg.max_msg_bytes - 4u;
            uint8_t *buf = (uint8_t *)malloc(cap);
            if (!buf) {
                vireo_free_result(&res);
                (void)send_status_reply(cfd, op, VIREO_ERR_NO_MEMORY, NULL, 0);
                break;
            }
            uint8_t *w = buf + 4;
            uint8_t *wend = buf + cap;
            uint32_t packed = 0;
            for (size_t i = 0; i < res.count; i++) {
                uint8_t *save = w;
                if ((size_t)(wend - w) < 21u) break;
                vireo_put_u64(w, res.records[i].seq); w += 8;
                vireo_put_u64(w, (uint64_t)res.records[i].ts_ms); w += 8;
                *w++ = res.records[i].level;
                vireo_put_u32(w, res.records[i].event_type); w += 4;
                if (put_str(&w, wend, res.records[i].category) != VIREO_OK ||
                    put_str(&w, wend, res.records[i].device_id) != VIREO_OK ||
                    put_str(&w, wend, res.records[i].action) != VIREO_OK ||
                    put_str(&w, wend, res.records[i].message) != VIREO_OK) {
                    w = save;
                    break;
                }
                packed++;
            }
            vireo_free_result(&res);
            vireo_put_u32(buf, packed);
            (void)send_status_reply(cfd, op, VIREO_OK, buf, (uint32_t)(w - buf));
            free(buf);
            break;
        }
        case IPC_OP_STATS: {
            vireo_stats_t st;
            int serr = vireo_get_stats(srv->db, &st);
            (void)send_status_reply(cfd, op, serr, &st, serr == VIREO_OK ? (uint32_t)sizeof(st) : 0u);
            break;
        }
        case IPC_OP_HEALTH: {
            vireo_health_t h;
            int herr = vireo_get_health(srv->db, &h);
            (void)send_status_reply(cfd, op, herr, &h, herr == VIREO_OK ? (uint32_t)sizeof(h) : 0u);
            break;
        }
        default:
            (void)send_status_reply(cfd, op, VIREO_ERR_UNSUPPORTED, NULL, 0);
            break;
    }

    free(body);
}

static void *ipc_worker(void *arg) {
    vireo_ipc_server *srv = (vireo_ipc_server *)arg;
    struct pollfd pfds[2];
    pfds[0].fd = srv->listen_fd;
    pfds[0].events = POLLIN;
    pfds[1].fd = srv->wake_fds[0];
    pfds[1].events = POLLIN;

    while (!srv->stop_flag) {
        int rc = poll(pfds, 2, 250);
        if (rc < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (pfds[1].revents & POLLIN) break;
        if (pfds[0].revents & POLLIN) {
            int cfd = accept(srv->listen_fd, NULL, NULL);
            if (cfd < 0) {
                if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) continue;
                break;
            }
            struct timeval tv;
            tv.tv_sec = 2;
            tv.tv_usec = 0;
            (void)setsockopt(cfd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
            (void)setsockopt(cfd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
            handle_client(srv, cfd);
            close(cfd);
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
    snprintf(srv->socket_path, sizeof(srv->socket_path), "%s", socket_path);

    if (cfg) srv->cfg = *cfg;
    if (srv->cfg.socket_mode == 0) srv->cfg.socket_mode = 0600u;
    if (srv->cfg.max_clients == 0) srv->cfg.max_clients = 8u;
    if (srv->cfg.max_clients > 64u) srv->cfg.max_clients = 64u;
    if (srv->cfg.max_msg_bytes == 0) srv->cfg.max_msg_bytes = 65536u;
    if (srv->cfg.max_msg_bytes > VIREO_IPC_MAX_MSG_LEN) {
        srv->cfg.max_msg_bytes = VIREO_IPC_MAX_MSG_LEN;
    }

    if (pipe(srv->wake_fds) != 0) {
        free(srv);
        return vireo_os_errno_to_vireo(errno);
    }

    srv->listen_fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (srv->listen_fd < 0) {
        int e = vireo_os_errno_to_vireo(errno);
        close(srv->wake_fds[0]);
        close(srv->wake_fds[1]);
        free(srv);
        return e;
    }

    (void)unlink(socket_path);
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", socket_path);

    if (bind(srv->listen_fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        int e = vireo_os_errno_to_vireo(errno);
        close(srv->listen_fd);
        close(srv->wake_fds[0]);
        close(srv->wake_fds[1]);
        free(srv);
        return e;
    }
    (void)chmod(socket_path, (mode_t)srv->cfg.socket_mode);

    if (listen(srv->listen_fd, (int)srv->cfg.max_clients) != 0) {
        int e = vireo_os_errno_to_vireo(errno);
        close(srv->listen_fd);
        (void)unlink(socket_path);
        close(srv->wake_fds[0]);
        close(srv->wake_fds[1]);
        free(srv);
        return e;
    }

    if (pthread_create(&srv->thread, NULL, ipc_worker, srv) != 0) {
        close(srv->listen_fd);
        (void)unlink(socket_path);
        close(srv->wake_fds[0]);
        close(srv->wake_fds[1]);
        free(srv);
        return VIREO_ERR_INTERNAL;
    }
    srv->started = 1;
    *out_srv = srv;
    return VIREO_OK;
}

int vireo_ipc_server_stop(vireo_ipc_server *srv) {
    if (!srv) return VIREO_OK;
    srv->stop_flag = 1;
    char b = 1;
    if (srv->wake_fds[1] >= 0) {
        ssize_t ignored = write(srv->wake_fds[1], &b, 1);
        (void)ignored;
    }
    if (srv->started) {
        pthread_join(srv->thread, NULL);
        srv->started = 0;
    }
    if (srv->listen_fd >= 0) close(srv->listen_fd);
    if (srv->wake_fds[0] >= 0) close(srv->wake_fds[0]);
    if (srv->wake_fds[1] >= 0) close(srv->wake_fds[1]);
    if (srv->socket_path[0] != '\0') (void)unlink(srv->socket_path);
    free(srv);
    return VIREO_OK;
}

static int client_rpc(const char *socket_path,
                      uint16_t op,
                      const void *req_body,
                      uint32_t req_len,
                      int *out_status,
                      uint8_t **out_extra,
                      uint32_t *out_extra_len) {
    if (!socket_path || !out_status) return VIREO_ERR_INVALID_ARG;
    if (!vireo_os_path_is_safe(socket_path)) return VIREO_ERR_INVALID_ARG;
    if (out_extra) *out_extra = NULL;
    if (out_extra_len) *out_extra_len = 0;

    struct sockaddr_un addr;
    if (strlen(socket_path) >= sizeof(addr.sun_path)) return VIREO_ERR_TOO_LARGE;

    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) return vireo_os_errno_to_vireo(errno);

    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", socket_path);

    struct timeval tv;
    tv.tv_sec = 2;
    tv.tv_usec = 0;
    (void)setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    (void)setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

    if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        int e = vireo_os_errno_to_vireo(errno);
        close(fd);
        return e;
    }

    int err = send_frame(fd, op, req_body, req_len);
    if (err != VIREO_OK) {
        close(fd);
        return err;
    }

    uint16_t rep_op = 0;
    uint8_t *rep = NULL;
    uint32_t rep_len = 0;
    err = recv_frame(fd, VIREO_IPC_MAX_MSG_LEN, &rep_op, &rep, &rep_len);
    close(fd);
    if (err != VIREO_OK) return err;
    if (rep_len < 4u || !rep) {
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

int vireo_ipc_client_ping(const char *socket_path, char *out_ver, size_t ver_sz) {
    if (!socket_path) return VIREO_ERR_INVALID_ARG;
    int status = 0;
    uint8_t *extra = NULL;
    uint32_t extra_len = 0;
    int err = client_rpc(socket_path, IPC_OP_PING, NULL, 0, &status, &extra, &extra_len);
    if (err != VIREO_OK) return err;
    if (status == VIREO_OK && out_ver && ver_sz > 0) {
        size_t copy = extra_len < ver_sz - 1u ? extra_len : ver_sz - 1u;
        if (extra && copy > 0) memcpy(out_ver, extra, copy);
        out_ver[copy] = '\0';
    }
    free(extra);
    return status;
}

int vireo_ipc_client_insert(const char *socket_path, const vireo_record_t *rec, uint64_t *out_seq) {
    if (!socket_path || !rec) return VIREO_ERR_INVALID_ARG;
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
    err = client_rpc(socket_path, IPC_OP_INSERT, buf, (uint32_t)(p - buf),
                     &status, &extra, &extra_len);
    free(buf);
    if (err != VIREO_OK) return err;
    if (status == VIREO_OK && out_seq && extra && extra_len >= 8u) {
        *out_seq = vireo_get_u64(extra);
    }
    free(extra);
    return status;
}

int vireo_ipc_client_query_recent(const char *socket_path,
                                  const char *category,
                                  uint32_t n,
                                  vireo_result_t *result) {
    if (!socket_path || !result) return VIREO_ERR_INVALID_ARG;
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
    err = client_rpc(socket_path, IPC_OP_QUERY_RECENT, req, (uint32_t)(p - req),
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

    uint32_t count = vireo_get_u32(extra);
    if (count > (extra_len - 4u) / 21u) {
        free(extra);
        return VIREO_ERR_CORRUPT;
    }
    if (count > 0) {
        result->records = (vireo_record_t *)calloc(count, sizeof(vireo_record_t));
        if (!result->records) {
            free(extra);
            return VIREO_ERR_NO_MEMORY;
        }
        result->capacity = count;
    }
    const uint8_t *r = extra + 4u;
    const uint8_t *rend = extra + extra_len;
    for (uint32_t i = 0; i < count; i++) {
        if ((size_t)(rend - r) < 21u) {
            vireo_free_result(result);
            free(extra);
            return VIREO_ERR_CORRUPT;
        }
        vireo_record_t *rec = &result->records[i];
        rec->seq = vireo_get_u64(r); r += 8;
        rec->ts_ms = (int64_t)vireo_get_u64(r); r += 8;
        rec->level = *r++;
        rec->event_type = vireo_get_u32(r); r += 4;
        char *cat = NULL, *dev = NULL, *act = NULL, *msg = NULL;
        if (get_str(&r, rend, &cat) != VIREO_OK ||
            get_str(&r, rend, &dev) != VIREO_OK ||
            get_str(&r, rend, &act) != VIREO_OK ||
            get_str(&r, rend, &msg) != VIREO_OK) {
            free(cat); free(dev); free(act); free(msg);
            vireo_free_result(result);
            free(extra);
            return VIREO_ERR_CORRUPT;
        }
        rec->category = cat;
        rec->device_id = dev;
        rec->action = act;
        rec->message = msg;
        rec->message_len = msg ? (uint32_t)strlen(msg) : 0u;
        /* Pack allocated strings into a small arena list via _arena? Use malloc'd array freed in vireo_free_result */
        size_t clen = cat ? strlen(cat) + 1u : 0u;
        size_t dlen = dev ? strlen(dev) + 1u : 0u;
        size_t alen = act ? strlen(act) + 1u : 0u;
        size_t mlen = msg ? strlen(msg) + 1u : 0u;
        char *arena = (char *)malloc(clen + dlen + alen + mlen + 1u);
        if (!arena) {
            free(cat); free(dev); free(act); free(msg);
            vireo_free_result(result);
            free(extra);
            return VIREO_ERR_NO_MEMORY;
        }
        char *ap = arena;
        if (cat) { memcpy(ap, cat, clen); rec->category = ap; ap += clen; } else rec->category = NULL;
        if (dev) { memcpy(ap, dev, dlen); rec->device_id = ap; ap += dlen; } else rec->device_id = NULL;
        if (act) { memcpy(ap, act, alen); rec->action = ap; ap += alen; } else rec->action = NULL;
        if (msg) { memcpy(ap, msg, mlen); rec->message = ap; ap += mlen; } else rec->message = NULL;
        rec->_arena = arena;
        free(cat); free(dev); free(act); free(msg);
        result->count++;
    }
    free(extra);
    return VIREO_OK;
}

int vireo_ipc_client_stats(const char *socket_path, vireo_stats_t *stats) {
    if (!socket_path || !stats) return VIREO_ERR_INVALID_ARG;
    int status = 0;
    uint8_t *extra = NULL;
    uint32_t extra_len = 0;
    int err = client_rpc(socket_path, IPC_OP_STATS, NULL, 0, &status, &extra, &extra_len);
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

int vireo_ipc_client_health(const char *socket_path, vireo_health_t *health) {
    if (!socket_path || !health) return VIREO_ERR_INVALID_ARG;
    int status = 0;
    uint8_t *extra = NULL;
    uint32_t extra_len = 0;
    int err = client_rpc(socket_path, IPC_OP_HEALTH, NULL, 0, &status, &extra, &extra_len);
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
