#!/usr/bin/env python3
"""Minimal zero-dependency Python 3 client for VireoDB AF_UNIX IPC (VIPC v1)."""

import socket
import struct
import sys
import time
import zlib

VIPC_MAGIC = 0x43504956
VIPC_VERSION = 1

OP_PING = 1
OP_INSERT = 2
OP_QUERY_RECENT = 3
OP_STATS = 4
OP_HEALTH = 5
OP_QUERY = 6
OP_AGGREGATE = 7
OP_SQL = 8
OP_SQL_EX = 9
OP_STATE_PUT = 10
OP_STATE_GET = 11
OP_STATE_DEL = 12
OP_STATE_LIST = 13
OP_STATE_COMPACT = 14
OP_STATE_CAS_PUT = 15
OP_FLUSH = 16
OP_MAINT = 17
OP_BACKUP = 18

ER_FLAG_HAS_KV = 1

QF_HAS_START_TS = 1 << 0
QF_HAS_END_TS = 1 << 1
QF_HAS_EVENT_TYPE = 1 << 2
QF_HAS_MIN_LEVEL = 1 << 3
QF_HAS_MAX_LEVEL = 1 << 4
QF_KV_HAS_EQ_STR = 1 << 5
QF_KV_HAS_MIN_I64 = 1 << 6
QF_KV_HAS_MAX_I64 = 1 << 7
QF_INCLUDE_ARCHIVED = 1 << 8
QF_USE_CURSOR = 1 << 9
QF_INCLUDE_KV = 1 << 10

SORT_ASC = 0
SORT_DESC = 1

GROUP_NONE = 0
GROUP_TIME = 1
GROUP_EVENT_TYPE = 2
GROUP_LEVEL = 3
GROUP_DEVICE_ID = 4

VAL_INT64 = 1
VAL_UINT64 = 2
VAL_DOUBLE = 3
VAL_STRING = 4
VAL_BYTES = 5

PARAM_NULL = 0
PARAM_INT64 = 1
PARAM_UINT64 = 2
PARAM_STRING = 3

SQL_RES_ROWS = 1
SQL_RES_AGG = 2
SQL_RES_INSERT = 3

QUERY_STRS = (
    "category", "device_id", "src_ip", "dst_ip", "action",
    "policy", "result", "user", "session_id", "request_id",
    "keyword", "kv_key", "kv_eq_str",
)

ROW_EXT_STRS = (
    "category", "device_id", "src_ip", "dst_ip", "action",
    "policy", "result", "user", "session_id", "request_id", "message",
)


def _pack_str(s: str | None) -> bytes:
    if not s:
        return struct.pack("<I", 0)
    b = s.encode("utf-8")
    return struct.pack("<I", len(b)) + b


def _unpack_str(buf: bytes, off: int) -> tuple[str | None, int]:
    (length,) = struct.unpack_from("<I", buf, off)
    off += 4
    if off + length > len(buf):
        raise ValueError("truncated string in VIPC payload")
    if length == 0:
        return None, off
    return buf[off:off + length].decode("utf-8", errors="replace"), off + length


def _recv_exact(sock: socket.socket, n: int) -> bytes:
    chunks = []
    got = 0
    while got < n:
        chunk = sock.recv(n - got)
        if not chunk:
            raise ConnectionError("unexpected EOF from VireoDB IPC server")
        chunks.append(chunk)
        got += len(chunk)
    return b"".join(chunks)


def _unpack_ext_rows(buf: bytes, off: int) -> dict:
    (
        count, scanned, pruned, skipped, has_more,
        next_part_id, next_offset, next_seq, snapshot_seq, er_flags
    ) = struct.unpack_from("<IQQQIQQQQI", buf, off)
    off += 68
    has_kv = bool(er_flags & ER_FLAG_HAS_KV)
    rows = []
    for _ in range(count):
        seq, ts_ms, level, event_type, idem = struct.unpack_from("<QqBIQ", buf, off)
        off += 29
        row = {
            "seq": seq,
            "ts_ms": ts_ms,
            "level": level,
            "event_type": event_type,
            "idempotency_key": idem,
        }
        for name in ROW_EXT_STRS:
            row[name], off = _unpack_str(buf, off)
        if has_kv:
            (kv_count,) = struct.unpack_from("<H", buf, off)
            off += 2
            kv_map = {}
            for _ in range(kv_count):
                key, off = _unpack_str(buf, off)
                (ktype,) = struct.unpack_from("<B", buf, off)
                off += 1
                if ktype == VAL_INT64:
                    (val,) = struct.unpack_from("<q", buf, off)
                    off += 8
                elif ktype == VAL_UINT64:
                    (val,) = struct.unpack_from("<Q", buf, off)
                    off += 8
                elif ktype == VAL_DOUBLE:
                    (val,) = struct.unpack_from("<d", buf, off)
                    off += 8
                elif ktype == VAL_STRING:
                    (dlen,) = struct.unpack_from("<I", buf, off)
                    off += 4
                    if off + dlen > len(buf):
                        raise ValueError("truncated kv string in VIPC payload")
                    val = buf[off:off + dlen].decode("utf-8", errors="replace")
                    off += dlen
                elif ktype == VAL_BYTES:
                    (dlen,) = struct.unpack_from("<I", buf, off)
                    off += 4
                    if off + dlen > len(buf):
                        raise ValueError("truncated kv bytes in VIPC payload")
                    val = buf[off:off + dlen]
                    off += dlen
                else:
                    raise ValueError(f"unknown kv value type: {ktype}")
                kv_map[key or ""] = val
            row["kv"] = kv_map
        rows.append(row)
    return {
        "kind": "rows",
        "rows": rows,
        "scanned_records": scanned,
        "pruned_partitions": pruned,
        "skipped_corrupt": skipped,
        "has_more": bool(has_more),
        "next_part_id": next_part_id,
        "next_offset": next_offset,
        "next_seq": next_seq,
        "snapshot_seq": snapshot_seq,
    }


def _unpack_agg(buf: bytes, off: int) -> dict:
    count, total_count, scanned, skipped = struct.unpack_from("<IQQQ", buf, off)
    off += 28
    buckets = []
    for _ in range(count):
        bucket_ts_ms, event_type, level, bcount, bbytes = struct.unpack_from("<qIBQQ", buf, off)
        off += 29
        key, off = _unpack_str(buf, off)
        buckets.append({
            "bucket_ts_ms": bucket_ts_ms,
            "event_type": event_type,
            "level": level,
            "key": key or "",
            "count": bcount,
            "bytes": bbytes,
        })
    return {
        "kind": "agg",
        "total_count": total_count,
        "scanned_records": scanned,
        "skipped_corrupt": skipped,
        "buckets": buckets,
    }


def _pack_query(flt: dict | None = None, include_kv: bool = True) -> bytes:
    f = flt or {}
    flags = 0
    start_ts = f.get("start_ts_ms")
    end_ts = f.get("end_ts_ms")
    event_type = f.get("event_type")
    min_level = f.get("min_level")
    max_level = f.get("max_level")
    kv_eq_str = f.get("kv_eq_str")
    kv_min_i64 = f.get("kv_min_i64")
    kv_max_i64 = f.get("kv_max_i64")
    if start_ts is not None:
        flags |= QF_HAS_START_TS
    if end_ts is not None:
        flags |= QF_HAS_END_TS
    if event_type is not None:
        flags |= QF_HAS_EVENT_TYPE
    if min_level is not None:
        flags |= QF_HAS_MIN_LEVEL
    if max_level is not None:
        flags |= QF_HAS_MAX_LEVEL
    if kv_eq_str is not None:
        flags |= QF_KV_HAS_EQ_STR
    if kv_min_i64 is not None:
        flags |= QF_KV_HAS_MIN_I64
    if kv_max_i64 is not None:
        flags |= QF_KV_HAS_MAX_I64
    if f.get("include_archived"):
        flags |= QF_INCLUDE_ARCHIVED
    if f.get("use_cursor"):
        flags |= QF_USE_CURSOR
    if include_kv:
        flags |= QF_INCLUDE_KV
    hdr = struct.pack(
        "<IqqIIBBBBqqQIQQQI",
        flags,
        int(start_ts or 0),
        int(end_ts or 0),
        int(event_type or 0),
        int(f.get("level_mask") or 0),
        int(min_level or 0) & 0xFF,
        int(max_level or 0) & 0xFF,
        int(f.get("order") or SORT_ASC) & 0xFF,
        0,
        int(kv_min_i64 or 0),
        int(kv_max_i64 or 0),
        int(f.get("offset") or 0),
        int(f.get("limit") or 0),
        int(f.get("cursor_part_id") or 0),
        int(f.get("cursor_offset") or 0),
        int(f.get("cursor_seq") or 0),
        0,
    )
    return hdr + b"".join(_pack_str(f.get(name)) for name in QUERY_STRS)


class VireoClient:
    def __init__(self, socket_path: str, timeout: float = 2.0, keep_alive: bool = False):
        self.socket_path = socket_path
        self.timeout = timeout
        self.keep_alive = keep_alive
        self._sock: socket.socket | None = None

    def connect(self) -> None:
        if self._sock is None:
            s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            s.settimeout(self.timeout)
            s.connect(self.socket_path)
            self._sock = s

    def close(self) -> None:
        if self._sock is not None:
            try:
                self._sock.close()
            finally:
                self._sock = None

    def __enter__(self) -> "VireoClient":
        self.keep_alive = True
        self.connect()
        return self

    def __exit__(self, _exc_type, _exc, _tb) -> None:
        self.close()

    _IDEMPOTENT_OPS = frozenset({
        OP_PING, OP_QUERY_RECENT, OP_STATS, OP_HEALTH, OP_QUERY, OP_AGGREGATE,
        OP_STATE_GET, OP_STATE_LIST, OP_FLUSH, OP_MAINT,
    })

    _SLOW_OPS = frozenset({
        OP_FLUSH, OP_MAINT, OP_STATE_COMPACT, OP_BACKUP,
    })

    def _rpc(self, opcode: int, body: bytes = b"") -> tuple[int, bytes]:
        crc = zlib.crc32(body) & 0xFFFFFFFF if body else 0
        hdr = struct.pack("<IHHII", VIPC_MAGIC, VIPC_VERSION, opcode, len(body), crc)
        eff_timeout = max(self.timeout, 30.0) if opcode in self._SLOW_OPS else self.timeout
        if self.keep_alive:
            can_retry = opcode in self._IDEMPOTENT_OPS
            for attempt in range(2):
                if self._sock is None:
                    self.connect()
                s = self._sock
                try:
                    if eff_timeout != self.timeout:
                        s.settimeout(eff_timeout)
                    s.sendall(hdr + body)
                    rep_hdr = _recv_exact(s, 16)
                    magic, ver, rep_op, rep_len, rep_crc = struct.unpack("<IHHII", rep_hdr)
                    if magic != VIPC_MAGIC or ver != VIPC_VERSION or rep_op != opcode:
                        raise ValueError("invalid VIPC response header")
                    rep_body = _recv_exact(s, rep_len) if rep_len > 0 else b""
                    if rep_len > 0 and (zlib.crc32(rep_body) & 0xFFFFFFFF) != rep_crc:
                        raise ValueError("VIPC response CRC32 mismatch")
                    if eff_timeout != self.timeout:
                        s.settimeout(self.timeout)
                    break
                except ConnectionError:
                    self.close()
                    if not can_retry or attempt == 1:
                        raise
                except Exception:
                    self.close()
                    raise
        else:
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
                s.settimeout(eff_timeout)
                s.connect(self.socket_path)
                s.sendall(hdr + body)
                rep_hdr = _recv_exact(s, 16)
                magic, ver, rep_op, rep_len, rep_crc = struct.unpack("<IHHII", rep_hdr)
                if magic != VIPC_MAGIC or ver != VIPC_VERSION or rep_op != opcode:
                    raise ValueError("invalid VIPC response header")
                rep_body = _recv_exact(s, rep_len) if rep_len > 0 else b""
                if rep_len > 0 and (zlib.crc32(rep_body) & 0xFFFFFFFF) != rep_crc:
                    raise ValueError("VIPC response CRC32 mismatch")
        if len(rep_body) < 4:
            raise ValueError("VIPC response missing status code")
        (status,) = struct.unpack_from("<i", rep_body, 0)
        return status, rep_body[4:]

    def ping(self) -> str:
        status, extra = self._rpc(OP_PING)
        if status != 0:
            raise RuntimeError(f"vireo ping error: {status}")
        return extra.decode("utf-8", errors="replace")

    def insert(
        self,
        category: str = "audit",
        message: str = "",
        ts_ms: int = 0,
        level: int = 2,
        event_type: int = 0,
        device_id: str | None = None,
        action: str | None = None,
    ) -> int:
        body = (
            struct.pack("<qBI", ts_ms, level & 0xFF, event_type & 0xFFFFFFFF)
            + _pack_str(category)
            + _pack_str(device_id)
            + _pack_str(action)
            + _pack_str(message)
        )
        status, extra = self._rpc(OP_INSERT, body)
        if status != 0:
            raise RuntimeError(f"vireo insert error: {status}")
        (seq,) = struct.unpack_from("<Q", extra, 0)
        return seq

    def sql(self, statement: str, params: list | None = None, include_kv: bool = False) -> dict:
        params = params or []
        parts = [_pack_str(statement), struct.pack("<I", len(params))]
        for p in params:
            if p is None:
                parts.append(struct.pack("<B", PARAM_NULL))
            elif isinstance(p, bool):
                parts.append(struct.pack("<Bq", PARAM_INT64, int(p)))
            elif isinstance(p, int):
                if p >= 0:
                    parts.append(struct.pack("<BQ", PARAM_UINT64, p))
                else:
                    parts.append(struct.pack("<Bq", PARAM_INT64, p))
            elif isinstance(p, str):
                parts.append(struct.pack("<B", PARAM_STRING) + _pack_str(p))
            else:
                raise TypeError(f"unsupported SQL param type: {type(p).__name__}")
        op = OP_SQL_EX if include_kv else OP_SQL
        status, extra = self._rpc(op, b"".join(parts))
        if status != 0:
            raise RuntimeError(f"vireo sql error: {status}")
        (kind,) = struct.unpack_from("<I", extra, 0)
        if kind == SQL_RES_ROWS:
            return _unpack_ext_rows(extra, 4)
        if kind == SQL_RES_AGG:
            return _unpack_agg(extra, 4)
        if kind == SQL_RES_INSERT:
            (seq,) = struct.unpack_from("<Q", extra, 4)
            return {"kind": "insert", "inserted_seq": seq}
        raise ValueError(f"unknown SQL result kind: {kind}")

    def query_recent(self, category: str | None = None, limit: int = 10) -> list[dict]:
        body = struct.pack("<I", limit) + _pack_str(category)
        status, extra = self._rpc(OP_QUERY_RECENT, body)
        if status != 0:
            raise RuntimeError(f"vireo query_recent error: {status}")
        (count,) = struct.unpack_from("<I", extra, 0)
        off = 4
        rows = []
        for _ in range(count):
            seq, ts_ms, level, event_type = struct.unpack_from("<QqBI", extra, off)
            off += 21
            cat, off = _unpack_str(extra, off)
            dev, off = _unpack_str(extra, off)
            act, off = _unpack_str(extra, off)
            msg, off = _unpack_str(extra, off)
            rows.append({
                "seq": seq,
                "ts_ms": ts_ms,
                "level": level,
                "event_type": event_type,
                "category": cat,
                "device_id": dev,
                "action": act,
                "message": msg,
            })
        return rows

    def query(self, flt: dict | None = None, include_kv: bool = True) -> dict:
        body = _pack_query(flt, include_kv=include_kv)
        status, extra = self._rpc(OP_QUERY, body)
        if status != 0:
            raise RuntimeError(f"vireo query error: {status}")
        return _unpack_ext_rows(extra, 0)

    def aggregate(
        self,
        flt: dict | None = None,
        group_by: int = GROUP_NONE,
        bucket_ms: int = 0,
    ) -> dict:
        body = struct.pack("<IQ", group_by, bucket_ms) + _pack_query(flt, include_kv=False)
        status, extra = self._rpc(OP_AGGREGATE, body)
        if status != 0:
            raise RuntimeError(f"vireo aggregate error: {status}")
        return _unpack_agg(extra, 0)

    def state_put(self, key: str, value: str) -> int:
        body = _pack_str(key) + _pack_str(value)
        status, extra = self._rpc(OP_STATE_PUT, body)
        if status != 0:
            raise RuntimeError(f"vireo state_put error: {status}")
        (seq,) = struct.unpack_from("<Q", extra, 0)
        return seq

    def state_get(self, key: str) -> dict | None:
        status, extra = self._rpc(OP_STATE_GET, _pack_str(key))
        if status == -3:  # VIREO_ERR_NOT_FOUND
            return None
        if status != 0:
            raise RuntimeError(f"vireo state_get error: {status}")
        seq, ts_ms = struct.unpack_from("<Qq", extra, 0)
        k, off = _unpack_str(extra, 16)
        v, _ = _unpack_str(extra, off)
        return {"key": k or "", "value": v or "", "seq": seq, "ts_ms": ts_ms}

    def state_delete(self, key: str) -> int:
        status, extra = self._rpc(OP_STATE_DEL, _pack_str(key))
        if status != 0:
            raise RuntimeError(f"vireo state_delete error: {status}")
        (seq,) = struct.unpack_from("<Q", extra, 0)
        return seq

    def state_list(self, prefix: str = "", limit: int = 100) -> list[dict]:
        body = struct.pack("<I", limit) + _pack_str(prefix)
        status, extra = self._rpc(OP_STATE_LIST, body)
        if status != 0:
            raise RuntimeError(f"vireo state_list error: {status}")
        (count,) = struct.unpack_from("<I", extra, 0)
        off = 4
        out = []
        for _ in range(count):
            seq, ts_ms = struct.unpack_from("<Qq", extra, off)
            off += 16
            k, off = _unpack_str(extra, off)
            v, off = _unpack_str(extra, off)
            out.append({"key": k or "", "value": v or "", "seq": seq, "ts_ms": ts_ms})
        return out

    def state_cas_put(self, key: str, value: str, expected_seq: int) -> int | None:
        """Optimistic CAS update. Returns new seq, or None on version mismatch (-17)."""
        body = struct.pack("<Q", expected_seq) + _pack_str(key) + _pack_str(value)
        status, extra = self._rpc(OP_STATE_CAS_PUT, body)
        if status == -17:  # VIREO_ERR_BAD_STATE (version conflict)
            return None
        if status != 0:
            raise RuntimeError(f"vireo state_cas_put error: {status}")
        (seq,) = struct.unpack_from("<Q", extra, 0)
        return seq

    def state_compact(self) -> dict:
        status, extra = self._rpc(OP_STATE_COMPACT)
        if status != 0:
            raise RuntimeError(f"vireo state_compact error: {status}")
        kept, reclaimed = struct.unpack_from("<QQ", extra, 0)
        return {"kept": kept, "reclaimed_partitions": reclaimed}

    def flush(self, force_sync: bool = True) -> None:
        status, _ = self._rpc(OP_FLUSH, struct.pack("<B", 1 if force_sync else 0))
        if status != 0:
            raise RuntimeError(f"vireo flush error: {status}")

    def maint(self) -> None:
        status, _ = self._rpc(OP_MAINT)
        if status != 0:
            raise RuntimeError(f"vireo maint error: {status}")

    def backup(self, dest_dir: str) -> None:
        status, _ = self._rpc(OP_BACKUP, _pack_str(dest_dir))
        if status != 0:
            raise RuntimeError(f"vireo backup error: {status}")

    def stats(self) -> dict:
        """Fetch vireo_stats_t (LP64 64-bit Linux layout, 240 bytes)."""
        status, extra = self._rpc(OP_STATS)
        if status != 0:
            raise RuntimeError(f"vireo stats error: {status}")
        if len(extra) != 240:
            raise ValueError(f"unexpected vireo_stats_t size: {len(extra)}")
        vals = struct.unpack("<11Q5I4x7Q3Q2I4Qi4x", extra)
        names = (
            "write_count", "write_bytes", "write_failures", "batch_commits", "fsync_count",
            "query_count", "query_total_us", "scanned_records",
            "cache_hits", "cache_misses", "cache_bytes_used",
            "partition_count", "active_partitions", "sealed_partitions",
            "archived_partitions", "pending_delete_partitions",
            "total_data_bytes", "total_archive_bytes", "disk_free_bytes",
            "wal_bytes", "wal_recovery_count", "corrupt_records",
            "clock_rollback_warnings",
            "memory_used_bytes", "memory_peak_bytes", "memory_limit_bytes",
            "open_fds", "open_fd_limit",
            "maint_runs", "maint_deleted_partitions", "maint_archived_partitions",
            "last_seq", "read_only_degraded",
        )
        return dict(zip(names, vals))

    def health(self) -> dict:
        """Fetch vireo_health_t (284 bytes)."""
        status, extra = self._rpc(OP_HEALTH)
        if status != 0:
            raise RuntimeError(f"vireo health error: {status}")
        if len(extra) != 284:
            raise ValueError(f"unexpected vireo_health_t size: {len(extra)}")
        st, ro, df, dc, cr, di, ls = struct.unpack_from("<7i", extra, 0)
        detail = extra[28:284].split(b"\x00", 1)[0].decode("utf-8", errors="replace")
        return {
            "status": st,
            "read_only": bool(ro),
            "degraded_disk_full": bool(df),
            "degraded_corrupt": bool(dc),
            "degraded_clock_rollback": bool(cr),
            "degraded_index": bool(di),
            "lock_supported": bool(ls),
            "detail": detail,
        }


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print(f"usage: {sys.argv[0]} <unix_socket_path>", file=sys.stderr)
        sys.exit(1)
    client = VireoClient(sys.argv[1])
    ver = client.ping()
    assert ver == "0.3.0", ver
    ins1 = client.sql(
        "INSERT INTO audit (ts_ms, level, event_type, device_id, action, message) VALUES (?, ?, ?, ?, ?, ?)",
        [1762100001000, 3, 501, "py-gw", "DENY", "blocked via python"],
    )
    ins2 = client.sql(
        "INSERT INTO audit (ts_ms, level, event_type, device_id, action, message) VALUES (?, ?, ?, ?, ?, ?)",
        [1762100002000, 2, 502, "py-gw", "ALLOW", "allowed via python"],
    )
    assert ins1["inserted_seq"] == 1 and ins2["inserted_seq"] == 2
    rows = client.sql(
        "SELECT * FROM audit WHERE device_id = ? AND message LIKE ? ORDER BY ts_ms DESC LIMIT 5",
        ["py-gw", "%blocked%"],
    )
    assert len(rows["rows"]) == 1 and rows["rows"][0]["action"] == "DENY"
    agg = client.sql("SELECT COUNT(*) FROM audit WHERE device_id = ?", ["py-gw"])
    assert agg["total_count"] == 2
    recent = client.query_recent("audit", 5)
    assert len(recent) == 2
    rejected = False
    try:
        client.sql("DROP TABLE audit")
    except RuntimeError:
        rejected = True
    assert rejected, "DROP TABLE must be rejected"
    with VireoClient(sys.argv[1], keep_alive=True) as kclient:
        assert kclient.ping() == "0.3.0"
        seq3 = kclient.insert(
            category="audit",
            ts_ms=1762100003000,
            level=2,
            event_type=503,
            device_id="py-gw",
            action="ALLOW",
            message="fast binary insert",
        )
        assert seq3 == 3
        ins_kv = kclient.sql(
            "INSERT INTO audit (ts_ms, level, event_type, device_id, message, kv('env'), kv('port')) "
            "VALUES (?, ?, ?, ?, ?, ?, ?)",
            [1762100004000, 3, 504, "py-gw", "kv via python", "prod", 8443],
        )
        assert ins_kv["inserted_seq"] == 4
        kv_env = kclient.sql("SELECT * FROM audit WHERE kv('env') = ?", ["prod"], include_kv=True)
        assert len(kv_env["rows"]) == 1 and kv_env["rows"][0]["event_type"] == 504
        assert kv_env["rows"][0]["kv"] == {"env": "prod", "port": 8443}, kv_env["rows"][0]["kv"]
        kv_legacy = kclient.sql("SELECT * FROM audit WHERE kv('env') = ?", ["prod"], include_kv=False)
        assert len(kv_legacy["rows"]) == 1 and "kv" not in kv_legacy["rows"][0]
        kv_port = kclient.sql("SELECT * FROM audit WHERE kv('port') >= ?", [8000], include_kv=True)
        assert len(kv_port["rows"]) == 1 and kv_port["rows"][0]["kv"]["port"] == 8443
        kv_rejected = False
        try:
            kclient.sql("SELECT * FROM audit WHERE kv('env') = ? AND kv('port') >= ?", ["prod", 8000])
        except RuntimeError:
            kv_rejected = True
        assert kv_rejected, "multiple distinct kv keys must be rejected"
        krows = kclient.sql("SELECT COUNT(*) FROM audit WHERE device_id = ?", ["py-gw"])
        assert krows["total_count"] == 4
        qpage1 = kclient.query({"category": "audit", "limit": 2, "order": SORT_ASC})
        assert len(qpage1["rows"]) == 2 and qpage1["has_more"]
        qpage2 = kclient.query({
            "category": "audit",
            "limit": 2,
            "order": SORT_ASC,
            "use_cursor": True,
            "cursor_part_id": qpage1["next_part_id"],
            "cursor_offset": qpage1["next_offset"],
            "cursor_seq": qpage1["next_seq"],
        })
        assert len(qpage2["rows"]) == 2 and qpage2["rows"][1]["kv"] == {"env": "prod", "port": 8443}
        qagg = kclient.aggregate({"category": "audit"}, group_by=GROUP_LEVEL)
        assert qagg["total_count"] == 4 and len(qagg["buckets"]) >= 2
        s1 = kclient.state_put("cfg:mode", "strict")
        s2 = kclient.state_put("cfg:mode", "balanced")
        s3 = kclient.state_put("cfg:owner", "ops")
        assert s2 > s1 and s3 > s2
        ent = kclient.state_get("cfg:mode")
        assert ent is not None and ent["value"] == "balanced"
        lst = kclient.state_list("cfg:", limit=10)
        assert len(lst) == 2 and {e["key"] for e in lst} == {"cfg:mode", "cfg:owner"}
        kclient.state_delete("cfg:owner")
        assert kclient.state_get("cfg:owner") is None
        assert len(kclient.state_list("cfg:", limit=10)) == 1
        assert kclient.state_cas_put("cfg:mode", "bad", 1) is None
        s_cas = kclient.state_cas_put("cfg:mode", "strict-v2", s2)
        assert s_cas is not None and s_cas > s2
        assert kclient.state_cas_put("cfg:new", "created", 0) is not None
        assert kclient.state_cas_put("cfg:new", "dup", 0) is None
        comp = kclient.state_compact()
        assert comp["kept"] == 2 and comp["reclaimed_partitions"] >= 1
        assert kclient.state_get("cfg:mode")["value"] == "strict-v2"
        kclient.flush(True)
        kclient.maint()
        st = kclient.stats()
        hl = kclient.health()
        assert st["write_count"] >= 4 and st["last_seq"] >= 4 and st["memory_limit_bytes"] > 0
        assert hl["status"] == 0 and not hl["degraded_corrupt"], hl
        idle_sock = kclient._sock
        time.sleep(2.6)
        assert kclient.ping() == "0.3.0" and kclient._sock is idle_sock
    print(f"[PASS] Python VIPC client (short + keep-alive + idle>2.5s + query/agg + kv + state/cas/compact + flush/maint + stats/health) verified against vireodb {ver}")
