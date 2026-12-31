# VireoIPC (`VIPC` v1) 本地协议规范

VireoIPC 仅监听本机 **Unix Domain Socket (`AF_UNIX`, `SOCK_STREAM`)**，不开放任何 TCP/UDP 端口。适合 PHP-FPM、Python、Go、Node.js 等多进程运行时安全并发访问同一个 VireoDB 实例（单服务端进程持有 `fcntl` 写锁）。

启动服务端：

```bash
vireoctl serve /path/to/vireo_db /tmp/vireodb.sock
# 可选：--socket-mode 0600 --allow-uid $(id -u) [--allow-uid <uid2>...] --max-msg-bytes 65536 --max-clients 8
# 生命周期与防篡改：--retention-sec <sec> --archive-after-sec <sec> --archive-retention-sec <sec> --bg-maint-ms <ms> --partition-max-records <n> --hash-chain
# 加密库附加：--key-file /path/to/key --key-id 1
```

## 1. 帧格式（小端序 Little-Endian）

服务端同时兼容**短连接**与**长连接复用（Keep-Alive）**：同一个 `AF_UNIX` 连接可连续发送多个请求帧，服务端仅在建连时执行一次 `SO_PEERCRED` 校验；客户端主动关闭（EOF）时服务端静默释放会话。服务端单次收发超时 2 秒、请求间**空闲保活上限 60 秒**（新帧未收到任何字节时 `EAGAIN` 继续等待并轮询停机标记；空闲超时、半包超时或 I/O 异常直接静默关闭，**不会**回发无主 `opcode=0` 错误帧），支持 `--max-clients <1..64>`（默认 `8`）限制并发会话数，并在收到停止信号时通过 `shutdown(fd, SHUT_RD)` 立即唤醒空闲长连接工作线程退出。C/Python/PHP 客户端均校验响应帧 `opcode` 与请求一致，遇旧连接断开时均立即关闭并失效句柄；为防止重复写入，**仅对幂等操作**（`PING`/`STATS`/`HEALTH`/`QUERY`/`QUERY_RECENT`/`AGGREGATE`/`STATE_GET`/`STATE_LIST`/`FLUSH`/`MAINT`）在干净 EOF 时自动重连重试一次，非幂等写操作直接返回错误并由下次调用建立新连接。C/Python/PHP 客户端在短连接与长连接上对常规请求使用默认 2 秒超时（或自定义超时），对慢运维请求（`FLUSH`/`MAINT`/`STATE_COMPACT`/`BACKUP`）均临时提升至至少 30 秒，完成后恢复原超时。C 客户端可使用 `vireo_ipc_connect` / `vireo_ipc_conn_{ping,insert,query_recent,stats,health,query,aggregate,sql,state_put,state_cas_put,state_get,state_delete,state_list,state_compact,flush,maint,backup}` / `vireo_ipc_close`；Python/PHP 示例客户端均支持可选 `keep_alive` 模式、`insert()` 写入接口、监控接口（`stats()`/`health()`）、追加式状态编辑/CAS/在线压缩以及在线运维（`flush`/`maint`/`backup`）接口。

| 偏移 | 类型 | 说明 |
| --- | --- | --- |
| `0..3` | `uint32` | Magic = `0x43504956`（ASCII `"VIPC"`） |
| `4..5` | `uint16` | Version = `1` |
| `6..7` | `uint16` | Opcode（见下表） |
| `8..11` | `uint32` | `body_len`（不超过服务端 `max_msg_bytes` 与 `262144`） |
| `12..15` | `uint32` | `crc32`（IEEE CRC32 覆盖 `body[0..body_len-1]`；空体为 `0`） |
| `16..` | `bytes` | `body` |

所有字符串采用 **长度前缀** 编码：`uint32 len` + `len` 字节 UTF-8/原始字节（无末尾 `\0`；`len=0` 表示空或 NULL）。

**响应体首 4 字节** 恒为 `int32 status`（`0` = `VIREO_OK`，负数对应 `VIREO_ERR_*` 错误码）。

## 2. Opcode 与载荷

| Opcode | 名称 | 请求体 | 响应载荷（`status == 0` 后） |
| --- | --- | --- | --- |
| `1` | `PING` | 空 | ASCII 版本号字节（如 `"0.3.0"`） |
| `2` | `INSERT` | `int64 ts_ms`, `uint8 level`, `uint32 event_type`, `str category`, `str device_id`, `str action`, `str message` | `uint64 seq` |
| `3` | `QUERY_RECENT` | `uint32 n`, `str category` | `uint32 count` + `count` 条精简行（`seq`, `ts_ms`, `level`, `event_type`, `cat`, `dev`, `action`, `msg`） |
| `4` | `STATS` | 空 | C `vireo_stats_t` 原始结构（64 位 Linux LP64 布局为 `240` 字节，含结构体对齐填充） |
| `5` | `HEALTH` | 空 | C `vireo_health_t` 原始结构（64 位 Linux LP64 布局为 `284` 字节：`7×int32` + `detail[256]`） |
| `6` | `QUERY` | `QueryFilter`（88B 固定头 + 13 个字符串；`flags` 位 `10` = `QF_INCLUDE_KV` 请求回传 `kv`） | `ExtendedRows`（68B 分页元信息 + `count` 条完整行） |
| `7` | `AGGREGATE` | `uint32 group_by`, `uint64 bucket_ms`, `QueryFilter` | `AggResult`（28B 头 + `count` 个分桶） |
| `8` | `SQL` | `str sql`, `uint32 param_count`（`<=128`）, `param[]` | `uint32 kind`（`1`=Rows, `2`=Agg, `3`=Insert）+ 对应载荷（不含 `kv`） |
| `9` | `SQL_EX` | 同 `SQL` | 同 `SQL`，但 `ExtendedRows` 头部置位 `ER_FLAG_HAS_KV (1)` 并附带每行 `kv` 扩展字段 |
| `10` | `STATE_PUT` | `str key`, `str value` | `uint64 seq`（追加式新版本，保留 `_vireo_state` 分类历史） |
| `11` | `STATE_GET` | `str key` | `uint64 seq`, `int64 ts_ms`, `str key`, `str value`（不存在或已删除返回 `-3` `VIREO_ERR_NOT_FOUND`） |
| `12` | `STATE_DEL` | `str key` | `uint64 seq`（追加 tombstone 删除标记） |
| `13` | `STATE_LIST` | `uint32 limit`, `str prefix` | `uint32 count` + `count` 项 `(uint64 seq, int64 ts_ms, str key, str value)`（仅返回未删除的最新版本） |
| `14` | `STATE_COMPACT` | 空 | `uint64 kept`, `uint64 reclaimed_partitions`（在线压缩 `_vireo_state`；开启哈希链时仅写入检查点，`reclaimed_partitions=0`） |
| `15` | `STATE_CAS_PUT` | `uint64 expected_seq`, `str key`, `str value` | `uint64 seq`（`expected_seq==0` 要求键不存在或已删除；`>0` 要求当前版本 `seq` 匹配；冲突返回 `-17` `VIREO_ERR_BAD_STATE`） |
| `16` | `FLUSH` | 可选 `uint8 force_sync`（默认 `1`） | 空（触发在线刷盘；与 `SIGHUP` 等价） |
| `17` | `MAINT` | 空 | 空（触发在线维护/归档/限速过期清理；与 `SIGUSR1` 等价） |
| `18` | `BACKUP` | `str dest_dir` | 空（在线一致快照备份到 `dest_dir`，拒绝路径穿越与嵌套目录） |

### `SQL` 参数编码（`param[i]`）

| `uint8 type` | 后续字段 | 含义 |
| --- | --- | --- |
| `0` | 无 | `NULL` |
| `1` | `int64` | 有符号 64 位整数 |
| `2` | `uint64` | 无符号 64 位整数 |
| `3` | `str`（`uint32 len` + bytes） | 字符串参数 |

### `SQL` 响应载荷

- `kind == 1` (`VIREO_SQL_RES_ROWS`)：`ExtendedRows`
  - 头部（68B）：`uint32 count`, `uint64 scanned_records`, `uint64 pruned_partitions`, `uint64 skipped_corrupt`, `uint32 has_more`, `uint64 next_part_id`, `uint64 next_offset`, `uint64 next_seq`, `uint64 snapshot_seq`, `uint32 flags`（旧版保留字段；置位 `1` 表示 `ER_FLAG_HAS_KV`）
  - 每行：`uint64 seq`, `int64 ts_ms`, `uint8 level`, `uint32 event_type`, `uint64 idempotency_key` + 11 个字符串（`category`, `device_id`, `src_ip`, `dst_ip`, `action`, `policy`, `result`, `user`, `session_id`, `request_id`, `message`）
  - 若 `flags & ER_FLAG_HAS_KV`（来自 `SQL_EX` 或带 `QF_INCLUDE_KV` 的 `QUERY`），每行 `message` 后追加 `uint16 kv_count` 及 `kv_count` 个条目：`str key` + `uint8 type`（`1`=`int64` 8B、`2`=`uint64` 8B、`3`=`double` 8B IEEE-754、`4`=`string` `str`、`5`=`bytes` `uint32 len + raw`）
  - **帧截断续传**：若结果集因 `max_msg_bytes` 提前截断，服务端返回 `has_more=1`、`next_part_id=0`、`next_offset=0`、`next_seq=<最后一条已打包记录的 seq>`，客户端按游标续传不漏行；若单行本身超过帧上限，直接返回 `VIREO_ERR_TOO_LARGE`。
- `kind == 2` (`VIREO_SQL_RES_AGG`)：`AggResult`
  - 头部（28B）：`uint32 count`, `uint64 total_count`, `uint64 scanned_records`, `uint64 skipped_corrupt`
  - 每桶：`int64 bucket_ts_ms`, `uint32 event_type`, `uint8 level`, `uint64 count`, `uint64 bytes`, `str key`
- `kind == 3` (`VIREO_SQL_RES_INSERT`)：`uint64 inserted_seq`

## 3. 安全边界

- **默认对端 UID 校验**：`vireoctl serve` 默认仅允许同 `euid` 进程连接（Linux `SO_PEERCRED`）；可通过重复传入 `--allow-uid <uid>`（最多 `8` 个）为不同运行用户（如 C 服务与 PHP-FPM）配置白名单。
- **权限隔离**：默认 socket 文件权限 `0600`。
- **SQL 子集限制**：仅允许单分类 `SELECT`/`COUNT(*)`/`GROUP BY`/`ORDER BY`/`LIMIT`/`OFFSET` 与 `INSERT INTO`（`SELECT ... WHERE` 支持 `kv('key')` 字符串等值与整数范围过滤，单查询限一个 `kv` 键；`INSERT INTO` 支持最多 16 个不重复的非 `NULL` `kv('key')` 扩展列，支持字面量或 `?` 绑定参数），拒绝多语句、注释、`JOIN`/`UNION`/子查询、`OR`、`DROP`/`DELETE`/`UPDATE`。轻量级可编辑状态通过独立的追加式 `STATE_*` 接口提供（基于 `_vireo_state` 保留分类与 tombstone），不破坏审计日志的防篡改哈希链。
