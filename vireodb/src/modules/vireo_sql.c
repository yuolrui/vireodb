#define _POSIX_C_SOURCE 200809L

#include "vireodb.h"
#include "vireo_os.h"

#include <ctype.h>
#include <errno.h>
#include <limits.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

/*
 * Lightweight, zero-dependency, single-category parameterized SQL subset.
 * Translates validated SELECT / COUNT(*) / GROUP BY / ORDER BY / LIMIT / OFFSET
 * and INSERT INTO statements directly into VireoDB's native C API.
 *
 * Explicitly rejects comments (--, slash-star), multi-statements, JOIN, UNION,
 * subqueries, OR, DDL, DELETE, UPDATE, and unknown clauses/columns.
 */

#define SQL_MAX_LEN         65536u
#define SQL_MAX_TOKENS      256u
#define SQL_MAX_ALLOCS      128u
#define SQL_MAX_INSERT_COLS 32u
#define SQL_MAX_KV_COLS     16u

typedef enum {
    TOK_EOF = 0,
    TOK_IDENT,
    TOK_INT,
    TOK_STRING,
    TOK_PARAM,
    TOK_STAR,
    TOK_COMMA,
    TOK_LPAREN,
    TOK_RPAREN,
    TOK_SEMI,
    TOK_OP /* =, >=, <=, >, < */
} sql_tok_kind_t;

typedef struct {
    sql_tok_kind_t kind;
    const char *text; /* owned by sql_ctx_t::allocs or points to static */
    size_t len;
    int64_t i64;
    uint64_t u64;
    int is_neg;
} sql_tok_t;

typedef struct {
    sql_tok_t toks[SQL_MAX_TOKENS];
    size_t count;
    size_t pos;

    char *allocs[SQL_MAX_ALLOCS];
    size_t alloc_count;

    const vireo_sql_param_t *params;
    size_t param_count;
    size_t next_param;
} sql_ctx_t;

static void sql_ctx_free(sql_ctx_t *ctx) {
    for (size_t i = 0; i < ctx->alloc_count; i++) {
        free(ctx->allocs[i]);
    }
    ctx->alloc_count = 0;
}

static char *sql_ctx_dup_len(sql_ctx_t *ctx, const char *s, size_t len) {
    if (ctx->alloc_count >= SQL_MAX_ALLOCS) return NULL;
    char *copy = (char *)malloc(len + 1u);
    if (!copy) return NULL;
    if (len > 0) memcpy(copy, s, len);
    copy[len] = '\0';
    ctx->allocs[ctx->alloc_count++] = copy;
    return copy;
}

static char *sql_ctx_dup(sql_ctx_t *ctx, const char *s) {
    return sql_ctx_dup_len(ctx, s, strlen(s));
}

static int str_ieq(const char *a, const char *b) {
    while (*a && *b) {
        if (tolower((unsigned char)*a) != tolower((unsigned char)*b)) return 0;
        a++;
        b++;
    }
    return *a == '\0' && *b == '\0';
}

static int tok_is_kw(const sql_tok_t *t, const char *kw) {
    return t->kind == TOK_IDENT && str_ieq(t->text, kw);
}

static int tok_is_op(const sql_tok_t *t, const char *op) {
    return t->kind == TOK_OP && strcmp(t->text, op) == 0;
}

static const sql_tok_t *peek(const sql_ctx_t *ctx) {
    if (ctx->pos < ctx->count) return &ctx->toks[ctx->pos];
    return &ctx->toks[ctx->count - 1u];
}

static const sql_tok_t *next_tok(sql_ctx_t *ctx) {
    const sql_tok_t *t = peek(ctx);
    if (ctx->pos < ctx->count - 1u) ctx->pos++;
    return t;
}

static int parse_u64_dec(const char *s, size_t len, uint64_t *out) {
    if (len == 0) return VIREO_ERR_INVALID_ARG;
    uint64_t v = 0;
    for (size_t i = 0; i < len; i++) {
        if (!isdigit((unsigned char)s[i])) return VIREO_ERR_INVALID_ARG;
        uint64_t d = (uint64_t)(s[i] - '0');
        if (v > (UINT64_MAX - d) / 10u) return VIREO_ERR_INVALID_ARG;
        v = v * 10u + d;
    }
    *out = v;
    return VIREO_OK;
}

static int is_forbidden_keyword(const char *s) {
    static const char *const k_bad[] = {
        "JOIN", "UNION", "INTERSECT", "EXCEPT",
        "DROP", "DELETE", "UPDATE", "ALTER", "CREATE", "TRUNCATE",
        "ATTACH", "DETACH", "PRAGMA", "VACUUM",
        "GRANT", "REVOKE", "EXEC", "EXECUTE",
        "OR", "HAVING", "DISTINCT", "EXISTS", "IN", "BETWEEN", "CASE", "WHEN",
        NULL
    };
    for (size_t i = 0; k_bad[i] != NULL; i++) {
        if (str_ieq(s, k_bad[i])) return 1;
    }
    return 0;
}

static int sql_tokenize(sql_ctx_t *ctx, const char *sql) {
    size_t slen = strlen(sql);
    if (slen == 0 || slen > SQL_MAX_LEN) return VIREO_ERR_INVALID_ARG;

    const char *p = sql;
    const char *end = sql + slen;
    int seen_semi = 0;

    while (p < end) {
        while (p < end && isspace((unsigned char)*p)) p++;
        if (p >= end) break;

        if (seen_semi) {
            /* Only whitespace is allowed after a single trailing semicolon. */
            return VIREO_ERR_UNSUPPORTED;
        }

        /* Reject SQL comments explicitly. */
        if ((p[0] == '-' && (p + 1 < end) && p[1] == '-') ||
            (p[0] == '/' && (p + 1 < end) && p[1] == '*') ||
            (p[0] == '*' && (p + 1 < end) && p[1] == '/')) {
            return VIREO_ERR_UNSUPPORTED;
        }

        if (ctx->count >= SQL_MAX_TOKENS - 1u) return VIREO_ERR_TOO_LARGE;
        sql_tok_t *t = &ctx->toks[ctx->count];
        memset(t, 0, sizeof(*t));

        char c = *p;
        if (c == ';') {
            t->kind = TOK_SEMI;
            t->text = ";";
            t->len = 1;
            ctx->count++;
            seen_semi = 1;
            p++;
        } else if (c == '*') {
            t->kind = TOK_STAR;
            t->text = "*";
            t->len = 1;
            ctx->count++;
            p++;
        } else if (c == ',') {
            t->kind = TOK_COMMA;
            t->text = ",";
            t->len = 1;
            ctx->count++;
            p++;
        } else if (c == '(') {
            t->kind = TOK_LPAREN;
            t->text = "(";
            t->len = 1;
            ctx->count++;
            p++;
        } else if (c == ')') {
            t->kind = TOK_RPAREN;
            t->text = ")";
            t->len = 1;
            ctx->count++;
            p++;
        } else if (c == '?') {
            t->kind = TOK_PARAM;
            t->text = "?";
            t->len = 1;
            ctx->count++;
            p++;
        } else if (c == '=') {
            t->kind = TOK_OP;
            t->text = "=";
            t->len = 1;
            ctx->count++;
            p++;
        } else if (c == '>') {
            if (p + 1 < end && p[1] == '=') {
                t->kind = TOK_OP;
                t->text = ">=";
                t->len = 2;
                p += 2;
            } else {
                t->kind = TOK_OP;
                t->text = ">";
                t->len = 1;
                p++;
            }
            ctx->count++;
        } else if (c == '<') {
            if (p + 1 < end && p[1] == '=') {
                t->kind = TOK_OP;
                t->text = "<=";
                t->len = 2;
                p += 2;
            } else {
                t->kind = TOK_OP;
                t->text = "<";
                t->len = 1;
                p++;
            }
            ctx->count++;
        } else if (c == '\'') {
            p++;
            char *buf = (char *)malloc((size_t)(end - p) + 1u);
            if (!buf) return VIREO_ERR_NO_MEMORY;
            size_t bi = 0;
            int closed = 0;
            while (p < end) {
                if (*p == '\'') {
                    if (p + 1 < end && p[1] == '\'') {
                        buf[bi++] = '\'';
                        p += 2;
                        continue;
                    }
                    p++;
                    closed = 1;
                    break;
                }
                if (*p == '\0') {
                    free(buf);
                    return VIREO_ERR_INVALID_ARG;
                }
                buf[bi++] = *p++;
            }
            if (!closed) {
                free(buf);
                return VIREO_ERR_INVALID_ARG;
            }
            buf[bi] = '\0';
            if (ctx->alloc_count >= SQL_MAX_ALLOCS) {
                free(buf);
                return VIREO_ERR_TOO_LARGE;
            }
            ctx->allocs[ctx->alloc_count++] = buf;
            t->kind = TOK_STRING;
            t->text = buf;
            t->len = bi;
            ctx->count++;
        } else if (isdigit((unsigned char)c) ||
                   (c == '-' && p + 1 < end && isdigit((unsigned char)p[1]))) {
            int is_neg = 0;
            if (c == '-') {
                is_neg = 1;
                p++;
            }
            const char *start = p;
            while (p < end && isdigit((unsigned char)*p)) p++;
            size_t dlen = (size_t)(p - start);
            uint64_t uval = 0;
            if (parse_u64_dec(start, dlen, &uval) != VIREO_OK) return VIREO_ERR_INVALID_ARG;
            if (is_neg) {
                if (uval > (uint64_t)INT64_MAX + 1u) return VIREO_ERR_INVALID_ARG;
                t->i64 = (uval == (uint64_t)INT64_MAX + 1u) ? INT64_MIN : -(int64_t)uval;
            } else {
                t->u64 = uval;
                t->i64 = (uval <= (uint64_t)INT64_MAX) ? (int64_t)uval : INT64_MAX;
            }
            t->is_neg = is_neg;
            t->kind = TOK_INT;
            t->text = "";
            ctx->count++;
        } else if (isalpha((unsigned char)c) || c == '_') {
            const char *start = p;
            while (p < end && (isalnum((unsigned char)*p) || *p == '_' || *p == '-')) p++;
            size_t ilen = (size_t)(p - start);
            char *id = sql_ctx_dup_len(ctx, start, ilen);
            if (!id) return VIREO_ERR_NO_MEMORY;
            if (is_forbidden_keyword(id)) return VIREO_ERR_UNSUPPORTED;
            if (ctx->count > 0 && str_ieq(id, "SELECT")) {
                /* Reject nested subqueries and multi-SELECT statements. */
                return VIREO_ERR_UNSUPPORTED;
            }
            t->kind = TOK_IDENT;
            t->text = id;
            t->len = ilen;
            ctx->count++;
        } else {
            return VIREO_ERR_INVALID_ARG;
        }
    }

    if (ctx->count == 0) return VIREO_ERR_INVALID_ARG;

    /* Append EOF sentinel (do not overwrite last real token). */
    if (ctx->count < SQL_MAX_TOKENS) {
        ctx->toks[ctx->count].kind = TOK_EOF;
        ctx->toks[ctx->count].text = "";
        ctx->count++;
    } else {
        return VIREO_ERR_TOO_LARGE;
    }
    return VIREO_OK;
}

static int consume_i64_value(sql_ctx_t *ctx, int64_t *out) {
    const sql_tok_t *t = next_tok(ctx);
    if (t->kind == TOK_INT) {
        if (!t->is_neg && t->u64 > (uint64_t)INT64_MAX) return VIREO_ERR_INVALID_ARG;
        *out = t->i64;
        return VIREO_OK;
    }
    if (t->kind == TOK_PARAM) {
        if (ctx->next_param >= ctx->param_count) return VIREO_ERR_INVALID_ARG;
        const vireo_sql_param_t *p = &ctx->params[ctx->next_param++];
        if (p->type == VIREO_SQL_PARAM_INT64) {
            *out = p->i64;
            return VIREO_OK;
        }
        if (p->type == VIREO_SQL_PARAM_UINT64 && p->u64 <= (uint64_t)INT64_MAX) {
            *out = (int64_t)p->u64;
            return VIREO_OK;
        }
        return VIREO_ERR_INVALID_ARG;
    }
    return VIREO_ERR_INVALID_ARG;
}

static int consume_u64_value(sql_ctx_t *ctx, uint64_t *out) {
    const sql_tok_t *t = next_tok(ctx);
    if (t->kind == TOK_INT) {
        if (t->is_neg) return VIREO_ERR_INVALID_ARG;
        *out = t->u64;
        return VIREO_OK;
    }
    if (t->kind == TOK_PARAM) {
        if (ctx->next_param >= ctx->param_count) return VIREO_ERR_INVALID_ARG;
        const vireo_sql_param_t *p = &ctx->params[ctx->next_param++];
        if (p->type == VIREO_SQL_PARAM_UINT64) {
            *out = p->u64;
            return VIREO_OK;
        }
        if (p->type == VIREO_SQL_PARAM_INT64 && p->i64 >= 0) {
            *out = (uint64_t)p->i64;
            return VIREO_OK;
        }
        return VIREO_ERR_INVALID_ARG;
    }
    return VIREO_ERR_INVALID_ARG;
}

static int consume_opt_string_value(sql_ctx_t *ctx, const char **out, int allow_null) {
    const sql_tok_t *t = next_tok(ctx);
    if (t->kind == TOK_STRING) {
        *out = t->text;
        return VIREO_OK;
    }
    if (allow_null && tok_is_kw(t, "NULL")) {
        *out = NULL;
        return VIREO_OK;
    }
    if (t->kind == TOK_PARAM) {
        if (ctx->next_param >= ctx->param_count) return VIREO_ERR_INVALID_ARG;
        const vireo_sql_param_t *p = &ctx->params[ctx->next_param++];
        if (p->type == VIREO_SQL_PARAM_NULL && allow_null) {
            *out = NULL;
            return VIREO_OK;
        }
        if (p->type == VIREO_SQL_PARAM_STRING && p->str != NULL) {
            char *dup = sql_ctx_dup(ctx, p->str);
            if (!dup) return VIREO_ERR_NO_MEMORY;
            *out = dup;
            return VIREO_OK;
        }
        return VIREO_ERR_INVALID_ARG;
    }
    return VIREO_ERR_INVALID_ARG;
}

static int is_known_select_col(const char *col) {
    static const char *const k_cols[] = {
        "seq", "ts_ms", "category", "level", "event_type",
        "device_id", "src_ip", "dst_ip", "action", "policy",
        "result", "user", "session_id", "request_id", "message",
        "idempotency_key", NULL
    };
    for (size_t i = 0; k_cols[i] != NULL; i++) {
        if (str_ieq(col, k_cols[i])) return 1;
    }
    return 0;
}

static int parse_time_bucket_expr(sql_ctx_t *ctx, uint64_t *out_ms) {
    const sql_tok_t *fn = next_tok(ctx);
    if (!tok_is_kw(fn, "time_bucket")) return VIREO_ERR_UNSUPPORTED;
    if (next_tok(ctx)->kind != TOK_LPAREN) return VIREO_ERR_INVALID_ARG;
    uint64_t ms = 0;
    int err = consume_u64_value(ctx, &ms);
    if (err != VIREO_OK) return err;
    if (ms == 0) return VIREO_ERR_INVALID_ARG;
    if (next_tok(ctx)->kind != TOK_RPAREN) return VIREO_ERR_INVALID_ARG;
    *out_ms = ms;
    return VIREO_OK;
}

static int skip_optional_alias(sql_ctx_t *ctx) {
    if (tok_is_kw(peek(ctx), "AS")) {
        (void)next_tok(ctx);
        if (next_tok(ctx)->kind != TOK_IDENT) return VIREO_ERR_INVALID_ARG;
    }
    return VIREO_OK;
}

static int parse_like_keyword(sql_ctx_t *ctx, const char **out_kw) {
    const char *raw = NULL;
    int err = consume_opt_string_value(ctx, &raw, 0);
    if (err != VIREO_OK) return err;
    size_t len = strlen(raw);
    size_t start = 0;
    while (start < len && raw[start] == '%') start++;
    size_t end = len;
    while (end > start && raw[end - 1u] == '%') end--;
    /* Reject internal wildcard characters because VireoDB uses substring match. */
    for (size_t i = start; i < end; i++) {
        if (raw[i] == '%' || raw[i] == '_') return VIREO_ERR_UNSUPPORTED;
    }
    if (end == start) {
        *out_kw = NULL;
        return VIREO_OK;
    }
    char *kw = sql_ctx_dup_len(ctx, raw + start, end - start);
    if (!kw) return VIREO_ERR_NO_MEMORY;
    *out_kw = kw;
    return VIREO_OK;
}

static int parse_where_clause(sql_ctx_t *ctx, vireo_query_t *q) {
    for (;;) {
        const sql_tok_t *col = next_tok(ctx);
        if (col->kind != TOK_IDENT) return VIREO_ERR_INVALID_ARG;

        if (str_ieq(col->text, "message")) {
            if (!tok_is_kw(next_tok(ctx), "LIKE")) return VIREO_ERR_UNSUPPORTED;
            const char *kw = NULL;
            int err = parse_like_keyword(ctx, &kw);
            if (err != VIREO_OK) return err;
            q->keyword = kw;
        } else if (str_ieq(col->text, "ts_ms")) {
            const sql_tok_t *op = next_tok(ctx);
            if (op->kind != TOK_OP) return VIREO_ERR_INVALID_ARG;
            int64_t val = 0;
            int err = consume_i64_value(ctx, &val);
            if (err != VIREO_OK) return err;
            if (tok_is_op(op, ">=")) {
                q->has_start_ts = 1;
                q->start_ts_ms = val;
            } else if (tok_is_op(op, ">")) {
                if (val == INT64_MAX) return VIREO_ERR_INVALID_ARG;
                q->has_start_ts = 1;
                q->start_ts_ms = val + 1;
            } else if (tok_is_op(op, "<=")) {
                q->has_end_ts = 1;
                q->end_ts_ms = val;
            } else if (tok_is_op(op, "<")) {
                if (val == INT64_MIN) return VIREO_ERR_INVALID_ARG;
                q->has_end_ts = 1;
                q->end_ts_ms = val - 1;
            } else if (tok_is_op(op, "=")) {
                q->has_start_ts = 1;
                q->start_ts_ms = val;
                q->has_end_ts = 1;
                q->end_ts_ms = val;
            } else {
                return VIREO_ERR_UNSUPPORTED;
            }
        } else if (str_ieq(col->text, "level")) {
            const sql_tok_t *op = next_tok(ctx);
            if (op->kind != TOK_OP) return VIREO_ERR_INVALID_ARG;
            uint64_t val = 0;
            int err = consume_u64_value(ctx, &val);
            if (err != VIREO_OK || val > 255u) return VIREO_ERR_INVALID_ARG;
            if (tok_is_op(op, "=")) {
                q->has_min_level = 1;
                q->min_level = (uint8_t)val;
                q->has_max_level = 1;
                q->max_level = (uint8_t)val;
            } else if (tok_is_op(op, ">=")) {
                q->has_min_level = 1;
                q->min_level = (uint8_t)val;
            } else if (tok_is_op(op, ">")) {
                if (val >= 255u) return VIREO_ERR_INVALID_ARG;
                q->has_min_level = 1;
                q->min_level = (uint8_t)(val + 1u);
            } else if (tok_is_op(op, "<=")) {
                q->has_max_level = 1;
                q->max_level = (uint8_t)val;
            } else if (tok_is_op(op, "<")) {
                if (val == 0u) return VIREO_ERR_INVALID_ARG;
                q->has_max_level = 1;
                q->max_level = (uint8_t)(val - 1u);
            } else {
                return VIREO_ERR_UNSUPPORTED;
            }
        } else if (str_ieq(col->text, "event_type")) {
            if (!tok_is_op(next_tok(ctx), "=")) return VIREO_ERR_UNSUPPORTED;
            uint64_t val = 0;
            int err = consume_u64_value(ctx, &val);
            if (err != VIREO_OK || val > UINT32_MAX) return VIREO_ERR_INVALID_ARG;
            q->has_event_type = 1;
            q->event_type = (uint32_t)val;
        } else if (str_ieq(col->text, "include_archived")) {
            if (!tok_is_op(next_tok(ctx), "=")) return VIREO_ERR_UNSUPPORTED;
            uint64_t val = 0;
            int err = consume_u64_value(ctx, &val);
            if (err != VIREO_OK || val > 1u) return VIREO_ERR_INVALID_ARG;
            q->include_archived = (int)val;
        } else if (str_ieq(col->text, "device_id") ||
                   str_ieq(col->text, "src_ip") ||
                   str_ieq(col->text, "dst_ip") ||
                   str_ieq(col->text, "action") ||
                   str_ieq(col->text, "policy") ||
                   str_ieq(col->text, "result") ||
                   str_ieq(col->text, "user") ||
                   str_ieq(col->text, "session_id") ||
                   str_ieq(col->text, "request_id")) {
            if (!tok_is_op(next_tok(ctx), "=")) return VIREO_ERR_UNSUPPORTED;
            const char *s = NULL;
            int err = consume_opt_string_value(ctx, &s, 0);
            if (err != VIREO_OK) return err;
            if (str_ieq(col->text, "device_id")) q->device_id = s;
            else if (str_ieq(col->text, "src_ip")) q->src_ip = s;
            else if (str_ieq(col->text, "dst_ip")) q->dst_ip = s;
            else if (str_ieq(col->text, "action")) q->action = s;
            else if (str_ieq(col->text, "policy")) q->policy = s;
            else if (str_ieq(col->text, "result")) q->result = s;
            else if (str_ieq(col->text, "user")) q->user = s;
            else if (str_ieq(col->text, "session_id")) q->session_id = s;
            else if (str_ieq(col->text, "request_id")) q->request_id = s;
        } else if (str_ieq(col->text, "kv")) {
            if (next_tok(ctx)->kind != TOK_LPAREN) return VIREO_ERR_INVALID_ARG;
            const char *key = NULL;
            int err = consume_opt_string_value(ctx, &key, 0);
            if (err != VIREO_OK || !key || key[0] == '\0') return VIREO_ERR_INVALID_ARG;
            if (next_tok(ctx)->kind != TOK_RPAREN) return VIREO_ERR_INVALID_ARG;
            if (q->kv_key && strcmp(q->kv_key, key) != 0) {
                return VIREO_ERR_UNSUPPORTED;
            }
            q->kv_key = key;

            const sql_tok_t *op = next_tok(ctx);
            if (op->kind != TOK_OP) return VIREO_ERR_INVALID_ARG;

            const sql_tok_t *rhs = peek(ctx);
            int rhs_is_str = (rhs->kind == TOK_STRING);
            if (rhs->kind == TOK_PARAM && ctx->next_param < ctx->param_count) {
                rhs_is_str = (ctx->params[ctx->next_param].type == VIREO_SQL_PARAM_STRING);
            }
            if (rhs_is_str) {
                if (!tok_is_op(op, "=")) return VIREO_ERR_UNSUPPORTED;
                const char *val = NULL;
                err = consume_opt_string_value(ctx, &val, 0);
                if (err != VIREO_OK) return err;
                q->kv_has_eq_str = 1;
                q->kv_eq_str = val;
            } else {
                int64_t val = 0;
                err = consume_i64_value(ctx, &val);
                if (err != VIREO_OK) return err;
                if (tok_is_op(op, "=")) {
                    q->kv_has_min_i64 = 1;
                    q->kv_min_i64 = val;
                    q->kv_has_max_i64 = 1;
                    q->kv_max_i64 = val;
                } else if (tok_is_op(op, ">=")) {
                    q->kv_has_min_i64 = 1;
                    q->kv_min_i64 = val;
                } else if (tok_is_op(op, ">")) {
                    if (val == INT64_MAX) return VIREO_ERR_INVALID_ARG;
                    q->kv_has_min_i64 = 1;
                    q->kv_min_i64 = val + 1;
                } else if (tok_is_op(op, "<=")) {
                    q->kv_has_max_i64 = 1;
                    q->kv_max_i64 = val;
                } else if (tok_is_op(op, "<")) {
                    if (val == INT64_MIN) return VIREO_ERR_INVALID_ARG;
                    q->kv_has_max_i64 = 1;
                    q->kv_max_i64 = val - 1;
                } else {
                    return VIREO_ERR_UNSUPPORTED;
                }
            }
        } else {
            return VIREO_ERR_UNSUPPORTED;
        }

        if (tok_is_kw(peek(ctx), "AND")) {
            (void)next_tok(ctx);
            continue;
        }
        break;
    }
    return VIREO_OK;
}

static int exec_select(vireo_db *db, sql_ctx_t *ctx, vireo_sql_result_t *out) {
    int has_count = 0;
    int has_non_agg_col = 0;
    int has_group_by = 0;
    int has_order_by = 0;
    int has_limit = 0;
    int has_offset = 0;

    /* Parse SELECT projection list. */
    for (;;) {
        const sql_tok_t *t = peek(ctx);
        if (t->kind == TOK_STAR) {
            (void)next_tok(ctx);
            has_non_agg_col = 1;
        } else if (tok_is_kw(t, "COUNT")) {
            (void)next_tok(ctx);
            if (next_tok(ctx)->kind != TOK_LPAREN) return VIREO_ERR_INVALID_ARG;
            if (next_tok(ctx)->kind != TOK_STAR) return VIREO_ERR_UNSUPPORTED;
            if (next_tok(ctx)->kind != TOK_RPAREN) return VIREO_ERR_INVALID_ARG;
            int err = skip_optional_alias(ctx);
            if (err != VIREO_OK) return err;
            has_count = 1;
        } else if (tok_is_kw(t, "time_bucket")) {
            uint64_t ignored_ms = 0;
            int err = parse_time_bucket_expr(ctx, &ignored_ms);
            if (err != VIREO_OK) return err;
            err = skip_optional_alias(ctx);
            if (err != VIREO_OK) return err;
            has_non_agg_col = 1;
        } else if (t->kind == TOK_IDENT && is_known_select_col(t->text)) {
            (void)next_tok(ctx);
            int err = skip_optional_alias(ctx);
            if (err != VIREO_OK) return err;
            has_non_agg_col = 1;
        } else {
            return VIREO_ERR_UNSUPPORTED;
        }

        if (peek(ctx)->kind == TOK_COMMA) {
            (void)next_tok(ctx);
            continue;
        }
        break;
    }

    if (!tok_is_kw(next_tok(ctx), "FROM")) return VIREO_ERR_INVALID_ARG;

    vireo_agg_query_t aq;
    memset(&aq, 0, sizeof(aq));

    const sql_tok_t *cat_tok = next_tok(ctx);
    if (cat_tok->kind == TOK_STAR) {
        aq.filter.category = NULL;
    } else if (cat_tok->kind == TOK_IDENT) {
        if (str_ieq(cat_tok->text, "all")) {
            aq.filter.category = NULL;
        } else {
            if (vireo_os_validate_name(cat_tok->text, VIREO_MAX_CATEGORY_LEN - 1u) != VIREO_OK) {
                return VIREO_ERR_INVALID_ARG;
            }
            aq.filter.category = cat_tok->text;
        }
    } else {
        return VIREO_ERR_INVALID_ARG;
    }

    if (tok_is_kw(peek(ctx), "WHERE")) {
        (void)next_tok(ctx);
        int err = parse_where_clause(ctx, &aq.filter);
        if (err != VIREO_OK) return err;
    }

    if (tok_is_kw(peek(ctx), "GROUP")) {
        (void)next_tok(ctx);
        if (!tok_is_kw(next_tok(ctx), "BY")) return VIREO_ERR_INVALID_ARG;
        const sql_tok_t *g = peek(ctx);
        if (tok_is_kw(g, "event_type")) {
            (void)next_tok(ctx);
            aq.group_by = VIREO_GROUP_EVENT_TYPE;
        } else if (tok_is_kw(g, "level")) {
            (void)next_tok(ctx);
            aq.group_by = VIREO_GROUP_LEVEL;
        } else if (tok_is_kw(g, "device_id")) {
            (void)next_tok(ctx);
            aq.group_by = VIREO_GROUP_DEVICE_ID;
        } else if (tok_is_kw(g, "time_bucket")) {
            uint64_t ms = 0;
            int err = parse_time_bucket_expr(ctx, &ms);
            if (err != VIREO_OK) return err;
            aq.group_by = VIREO_GROUP_TIME;
            aq.bucket_ms = ms;
        } else {
            return VIREO_ERR_UNSUPPORTED;
        }
        has_group_by = 1;
    }

    if (tok_is_kw(peek(ctx), "ORDER")) {
        (void)next_tok(ctx);
        if (!tok_is_kw(next_tok(ctx), "BY")) return VIREO_ERR_INVALID_ARG;
        const sql_tok_t *ocol = next_tok(ctx);
        if (!tok_is_kw(ocol, "ts_ms") && !tok_is_kw(ocol, "seq")) {
            return VIREO_ERR_UNSUPPORTED;
        }
        if (tok_is_kw(peek(ctx), "DESC")) {
            (void)next_tok(ctx);
            aq.filter.order = VIREO_SORT_DESC;
        } else if (tok_is_kw(peek(ctx), "ASC")) {
            (void)next_tok(ctx);
            aq.filter.order = VIREO_SORT_ASC;
        }
        has_order_by = 1;
    }

    if (tok_is_kw(peek(ctx), "LIMIT")) {
        (void)next_tok(ctx);
        uint64_t lim = 0;
        int err = consume_u64_value(ctx, &lim);
        if (err != VIREO_OK || lim > UINT32_MAX) return VIREO_ERR_INVALID_ARG;
        aq.filter.limit = (uint32_t)lim;
        has_limit = 1;
    }

    if (tok_is_kw(peek(ctx), "OFFSET")) {
        (void)next_tok(ctx);
        uint64_t off = 0;
        int err = consume_u64_value(ctx, &off);
        if (err != VIREO_OK) return err;
        aq.filter.offset = off;
        has_offset = 1;
    }

    if (peek(ctx)->kind == TOK_SEMI) (void)next_tok(ctx);
    if (peek(ctx)->kind != TOK_EOF) return VIREO_ERR_UNSUPPORTED;
    if (ctx->next_param != ctx->param_count) return VIREO_ERR_INVALID_ARG;

    if (has_count || has_group_by) {
        if (has_order_by || has_limit || has_offset) return VIREO_ERR_UNSUPPORTED;
        out->kind = VIREO_SQL_RES_AGG;
        return vireo_aggregate(db, &aq, &out->agg);
    }

    if (!has_non_agg_col) return VIREO_ERR_INVALID_ARG;
    out->kind = VIREO_SQL_RES_ROWS;
    return vireo_query(db, &aq.filter, &out->rows);
}

static int find_insert_col_idx(const char *col) {
    static const char *const k_ins[] = {
        "ts_ms", "level", "event_type", "device_id",
        "src_ip", "dst_ip", "action", "policy",
        "result", "user", "session_id", "request_id",
        "message", "idempotency_key", NULL
    };
    for (int i = 0; k_ins[i] != NULL; i++) {
        if (str_ieq(col, k_ins[i])) return i;
    }
    return -1;
}

static int exec_insert(vireo_db *db, sql_ctx_t *ctx, vireo_sql_result_t *out) {
    if (!tok_is_kw(next_tok(ctx), "INTO")) return VIREO_ERR_INVALID_ARG;
    const sql_tok_t *cat_tok = next_tok(ctx);
    if (cat_tok->kind != TOK_IDENT ||
        vireo_os_validate_name(cat_tok->text, VIREO_MAX_CATEGORY_LEN - 1u) != VIREO_OK) {
        return VIREO_ERR_INVALID_ARG;
    }

    if (next_tok(ctx)->kind != TOK_LPAREN) return VIREO_ERR_INVALID_ARG;
    int col_ids[SQL_MAX_INSERT_COLS];
    const char *kv_keys[SQL_MAX_KV_COLS];
    uint32_t seen_mask = 0;
    size_t col_count = 0;
    size_t kv_col_count = 0;
    for (;;) {
        const sql_tok_t *c = next_tok(ctx);
        if (c->kind != TOK_IDENT) return VIREO_ERR_INVALID_ARG;
        if (col_count >= SQL_MAX_INSERT_COLS) return VIREO_ERR_TOO_LARGE;
        if (str_ieq(c->text, "kv")) {
            if (kv_col_count >= SQL_MAX_KV_COLS) return VIREO_ERR_TOO_LARGE;
            if (next_tok(ctx)->kind != TOK_LPAREN) return VIREO_ERR_INVALID_ARG;
            const char *k = NULL;
            int kerr = consume_opt_string_value(ctx, &k, 0);
            if (kerr != VIREO_OK || !k || k[0] == '\0') return VIREO_ERR_INVALID_ARG;
            if (next_tok(ctx)->kind != TOK_RPAREN) return VIREO_ERR_INVALID_ARG;
            for (size_t j = 0; j < kv_col_count; j++) {
                if (strcmp(kv_keys[j], k) == 0) return VIREO_ERR_INVALID_ARG;
            }
            kv_keys[kv_col_count] = k;
            col_ids[col_count++] = 100 + (int)kv_col_count;
            kv_col_count++;
        } else {
            int idx = find_insert_col_idx(c->text);
            if (idx < 0) return VIREO_ERR_UNSUPPORTED;
            if (seen_mask & (1u << (unsigned)idx)) return VIREO_ERR_INVALID_ARG;
            seen_mask |= (1u << (unsigned)idx);
            col_ids[col_count++] = idx;
        }
        if (peek(ctx)->kind == TOK_COMMA) {
            (void)next_tok(ctx);
            continue;
        }
        break;
    }
    if (next_tok(ctx)->kind != TOK_RPAREN) return VIREO_ERR_INVALID_ARG;
    if (!tok_is_kw(next_tok(ctx), "VALUES")) return VIREO_ERR_INVALID_ARG;
    if (next_tok(ctx)->kind != TOK_LPAREN) return VIREO_ERR_INVALID_ARG;

    vireo_record_t rec;
    memset(&rec, 0, sizeof(rec));
    rec.category = cat_tok->text;
    vireo_kv_t kvs[SQL_MAX_KV_COLS];
    memset(kvs, 0, sizeof(kvs));

    for (size_t i = 0; i < col_count; i++) {
        int err = VIREO_OK;
        if (col_ids[i] >= 100) {
            size_t ki = (size_t)(col_ids[i] - 100);
            kvs[ki].key = kv_keys[ki];
            kvs[ki].key_len = (uint32_t)strlen(kv_keys[ki]);
            const sql_tok_t *vt = peek(ctx);
            if (vt->kind == TOK_STRING) {
                const char *s = NULL;
                err = consume_opt_string_value(ctx, &s, 0);
                if (err == VIREO_OK) {
                    kvs[ki].type = VIREO_VAL_STRING;
                    kvs[ki].data = (const uint8_t *)s;
                    kvs[ki].data_len = (uint32_t)strlen(s);
                }
            } else if (vt->kind == TOK_INT) {
                if (vt->is_neg) {
                    int64_t v = 0;
                    err = consume_i64_value(ctx, &v);
                    if (err == VIREO_OK) {
                        kvs[ki].type = VIREO_VAL_INT64;
                        kvs[ki].i64 = v;
                    }
                } else {
                    uint64_t v = 0;
                    err = consume_u64_value(ctx, &v);
                    if (err == VIREO_OK) {
                        if (v <= (uint64_t)INT64_MAX) {
                            kvs[ki].type = VIREO_VAL_INT64;
                            kvs[ki].i64 = (int64_t)v;
                        } else {
                            kvs[ki].type = VIREO_VAL_UINT64;
                            kvs[ki].u64 = v;
                        }
                    }
                }
            } else if (vt->kind == TOK_PARAM) {
                if (ctx->next_param >= ctx->param_count) {
                    err = VIREO_ERR_INVALID_ARG;
                } else {
                    const vireo_sql_param_t *p = &ctx->params[ctx->next_param++];
                    (void)next_tok(ctx);
                    if (p->type == VIREO_SQL_PARAM_STRING && p->str != NULL) {
                        char *dup = sql_ctx_dup(ctx, p->str);
                        if (!dup) {
                            err = VIREO_ERR_NO_MEMORY;
                        } else {
                            kvs[ki].type = VIREO_VAL_STRING;
                            kvs[ki].data = (const uint8_t *)dup;
                            kvs[ki].data_len = (uint32_t)strlen(dup);
                        }
                    } else if (p->type == VIREO_SQL_PARAM_INT64) {
                        kvs[ki].type = VIREO_VAL_INT64;
                        kvs[ki].i64 = p->i64;
                    } else if (p->type == VIREO_SQL_PARAM_UINT64) {
                        if (p->u64 <= (uint64_t)INT64_MAX) {
                            kvs[ki].type = VIREO_VAL_INT64;
                            kvs[ki].i64 = (int64_t)p->u64;
                        } else {
                            kvs[ki].type = VIREO_VAL_UINT64;
                            kvs[ki].u64 = p->u64;
                        }
                    } else {
                        err = VIREO_ERR_INVALID_ARG;
                    }
                }
            } else {
                err = VIREO_ERR_INVALID_ARG;
            }
        } else {
            switch (col_ids[i]) {
                case 0: /* ts_ms */
                    err = consume_i64_value(ctx, &rec.ts_ms);
                    break;
                case 1: { /* level */
                    uint64_t v = 0;
                    err = consume_u64_value(ctx, &v);
                    if (err == VIREO_OK && v > 255u) err = VIREO_ERR_INVALID_ARG;
                    if (err == VIREO_OK) rec.level = (uint8_t)v;
                    break;
                }
                case 2: { /* event_type */
                    uint64_t v = 0;
                    err = consume_u64_value(ctx, &v);
                    if (err == VIREO_OK && v > UINT32_MAX) err = VIREO_ERR_INVALID_ARG;
                    if (err == VIREO_OK) rec.event_type = (uint32_t)v;
                    break;
                }
                case 3:  err = consume_opt_string_value(ctx, &rec.device_id, 1); break;
                case 4:  err = consume_opt_string_value(ctx, &rec.src_ip, 1); break;
                case 5:  err = consume_opt_string_value(ctx, &rec.dst_ip, 1); break;
                case 6:  err = consume_opt_string_value(ctx, &rec.action, 1); break;
                case 7:  err = consume_opt_string_value(ctx, &rec.policy, 1); break;
                case 8:  err = consume_opt_string_value(ctx, &rec.result, 1); break;
                case 9:  err = consume_opt_string_value(ctx, &rec.user, 1); break;
                case 10: err = consume_opt_string_value(ctx, &rec.session_id, 1); break;
                case 11: err = consume_opt_string_value(ctx, &rec.request_id, 1); break;
                case 12:
                    err = consume_opt_string_value(ctx, &rec.message, 1);
                    if (err == VIREO_OK && rec.message) {
                        rec.message_len = (uint32_t)strlen(rec.message);
                    }
                    break;
                case 13: /* idempotency_key */
                    err = consume_u64_value(ctx, &rec.idempotency_key);
                    break;
                default:
                    err = VIREO_ERR_UNSUPPORTED;
                    break;
            }
        }
        if (err != VIREO_OK) return err;
        if (i + 1u < col_count) {
            if (next_tok(ctx)->kind != TOK_COMMA) return VIREO_ERR_INVALID_ARG;
        }
    }
    if (next_tok(ctx)->kind != TOK_RPAREN) return VIREO_ERR_INVALID_ARG;
    if (peek(ctx)->kind == TOK_SEMI) (void)next_tok(ctx);
    if (peek(ctx)->kind != TOK_EOF) return VIREO_ERR_UNSUPPORTED;
    if (ctx->next_param != ctx->param_count) return VIREO_ERR_INVALID_ARG;

    if (kv_col_count > 0) {
        rec.extras = kvs;
        rec.extra_count = (uint16_t)kv_col_count;
    }

    uint64_t seq = 0;
    int err = vireo_insert_ex(db, &rec, &seq);
    if (err != VIREO_OK) return err;
    out->kind = VIREO_SQL_RES_INSERT;
    out->inserted_seq = seq;
    return VIREO_OK;
}

int vireo_sql_exec(vireo_db *db,
                   const char *sql,
                   const vireo_sql_param_t *params,
                   size_t param_count,
                   vireo_sql_result_t *out) {
    if (!db || !sql || !out) return VIREO_ERR_INVALID_ARG;
    if (param_count > 0 && !params) return VIREO_ERR_INVALID_ARG;
    memset(out, 0, sizeof(*out));

    sql_ctx_t ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.params = params;
    ctx.param_count = param_count;

    int err = sql_tokenize(&ctx, sql);
    if (err == VIREO_OK) {
        const sql_tok_t *head = next_tok(&ctx);
        if (tok_is_kw(head, "SELECT")) {
            err = exec_select(db, &ctx, out);
        } else if (tok_is_kw(head, "INSERT")) {
            err = exec_insert(db, &ctx, out);
        } else {
            err = VIREO_ERR_UNSUPPORTED;
        }
    }

    sql_ctx_free(&ctx);
    if (err != VIREO_OK) {
        vireo_sql_free_result(out);
    }
    return err;
}

int vireo_sql_free_result(vireo_sql_result_t *res) {
    if (!res) return VIREO_OK;
    if (res->kind == VIREO_SQL_RES_ROWS) {
        vireo_free_result(&res->rows);
    } else if (res->kind == VIREO_SQL_RES_AGG) {
        vireo_free_agg_result(&res->agg);
    }
    memset(res, 0, sizeof(*res));
    return VIREO_OK;
}
