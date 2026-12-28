#!/usr/bin/env python3
"""Minimal zero-dependency Python 3 client for VireoDB AF_UNIX IPC (VIPC v1)."""

import socket
import struct
import sys
import zlib

VIPC_MAGIC = 0x43504956
VIPC_VERSION = 1

OP_PING = 1
OP_INSERT = 2
OP_QUERY_RECENT = 3
OP_QUERY = 6
OP_AGGREGATE = 7
OP_SQL = 8
OP_SQL_EX = 9

ER_FLAG_HAS_KV = 1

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

    def _rpc(self, opcode: int, body: bytes = b"") -> tuple[int, bytes]:
        crc = zlib.crc32(body) & 0xFFFFFFFF if body else 0
        hdr = struct.pack("<IHHII", VIPC_MAGIC, VIPC_VERSION, opcode, len(body), crc)
        if self.keep_alive:
            if self._sock is None:
                self.connect()
            s = self._sock
            try:
                s.sendall(hdr + body)
                rep_hdr = _recv_exact(s, 16)
                magic, ver, _op, rep_len, rep_crc = struct.unpack("<IHHII", rep_hdr)
                if magic != VIPC_MAGIC or ver != VIPC_VERSION:
                    raise ValueError("invalid VIPC response header")
                rep_body = _recv_exact(s, rep_len) if rep_len > 0 else b""
                if rep_len > 0 and (zlib.crc32(rep_body) & 0xFFFFFFFF) != rep_crc:
                    raise ValueError("VIPC response CRC32 mismatch")
            except Exception:
                self.close()
                raise
        else:
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
                s.settimeout(self.timeout)
                s.connect(self.socket_path)
                s.sendall(hdr + body)
                rep_hdr = _recv_exact(s, 16)
                magic, ver, _op, rep_len, rep_crc = struct.unpack("<IHHII", rep_hdr)
                if magic != VIPC_MAGIC or ver != VIPC_VERSION:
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
        assert kclient.ping() == "0.3.0"
    print(f"[PASS] Python VIPC client (short + keep-alive + kv readback) verified against vireodb {ver}")
