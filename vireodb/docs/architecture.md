# VireoDB 架构设计文档（v0.3.0）

> 本文档与 `vireodb/` 分层源码实现及 [operations.md](operations.md)、[benchmark_report.md](benchmark_report.md) 保持一致。

## 1. 总体架构与分层目录

```text
┌────────────────────────────────────────────────────────────────┐
│ 公开 API 与工具层                                                │
│ include/vireodb.h, src/core/vireo_api.c, tools/vireoctl.c       │
│ 句柄管理、参数校验、错误码分类、CLI 运维/巡检/抢救/轮换密钥        │
├────────────────────────────────────────────────────────────────┤
│ 可选扩展模块层 (src/modules/)                                    │
│ vireo_crypto.{h,c} (VireoGuard) | vireo_sync.c (VireoSync)     │
│ vireo_upgrade.c (升级/备份)      | vireo_ipc.c (AF_UNIX IPC)     │
│ vireo_sql.c (轻量参数化 SQL 子集)| vireo_state.c (追加式状态 KV) │
├────────────────────────────────────────────────────────────────┤
│ 核心编排层 (src/core/vireo_db.{h,c})                             │
│ 并发控制、快照引用计数、写入/刷新/滚动/归档/密钥轮换/抢救模式       │
├────────────────────────────────────────────────────────────────┤
│ 查询与索引层 (src/query/)                                        │
│ vireo_index.{h,c}, vireo_query.c                               │
│ 分区裁剪、块统计过滤、稀疏/字段索引、流式游标、分页、聚合、归档读   │
├────────────────────────────────────────────────────────────────┤
│ 事务与恢复层 (src/wal/vireo_wal.{h,c})                           │
│ 分段 WAL、加密/校验帧、fsync 策略、启动重放、损坏尾部截断隔离      │
├────────────────────────────────────────────────────────────────┤
│ 存储与编码层 (src/storage/)                                      │
│ vireo_manifest.{h,c}, vireo_partition.{h,c},                   │
│ vireo_archive.{h,c}, vireo_record.{h,c}                        │
│ 状态机、原子 manifest、.vdb/.idx 文件、LZ77 归档、TLV 记录编解码   │
├────────────────────────────────────────────────────────────────┤
│ 公共基础层 (src/common/)                                         │
│ vireo_crc.{h,c}, vireo_mem.{h,c}, vireo_cache.{h,c}            │
│ CRC32/SHA-256、内存硬上限追踪器、LRU 块缓存（加密模式自动擦除）     │
├────────────────────────────────────────────────────────────────┤
│ 系统适配层 (src/platform/vireo_os.{h,c})                         │
│ POSIX IO、原子替换+dirfsync、fcntl 锁、statvfs、时钟、           │
│ 路径穿越校验、权限控制、限速日志、确定性故障注入点                  │
└────────────────────────────────────────────────────────────────┘
```

### 第三方依赖与构建

- **零外部第三方库依赖**：仅依赖 C11 标准库、POSIX 接口与 `pthread`。
- 压缩归档使用内置纯 C11 LZ77/字面量压缩容器（`.vdb.vza`），包含原始元数据、压缩/解压 CRC32 与格式版本。
- 编译标准：`-std=c11 -Wall -Wextra -Werror -Wpedantic`；提供 `Makefile`（含 `-MMD -MP` 依赖追踪、`install`、`asan`、`bench`）、`CMakeLists.txt` 与 `vireodb.pc.in`。

## 2. 磁盘目录结构与分区状态机

```text
vireo_data/
├── meta.json                    # 格式版本、创建时间、全局 seq、哈希链尾、is_encrypted、enc_key_id
├── meta.json.bak                # meta.json 原子备份
├── manifest/
│   ├── partitions.idx           # 分区清单索引（原子替换 + .bak 备份）
│   └── partitions/
│       └── p000001.json         # 单分区元数据（含 CRC32 校验）
├── wal/
│   ├── wal-0001.log             # 分段追加 WAL（支持可选 ChaCha20+HMAC-SHA256）
│   └── wal-0001.idx             # WAL 段元数据/checkpoint 信息
├── data/
│   ├── audit/
│   │   ├── p000001_<ts>.vdb     # 顺序块分区数据文件
│   │   └── p000001_<ts>.idx     # 稀疏时间索引 + 字段哈希/统计索引
│   ├── events/
│   └── metrics/
├── archive/
│   └── audit/
│       └── p000001_<ts>.vdb.vza # 内置 LZ77 压缩归档容器
├── tmp/                         # 原子写、备份、解压查询与密钥轮换暂存目录（启动自动清理）
└── locks/
    └── vireo.lock               # 跨进程 fcntl 锁文件
```

### 分区状态机

```text
CREATING -> ACTIVE -> SEALING -> SEALED -> ARCHIVING -> ARCHIVED
                                   │                       │
                                   └──────> PENDING_DELETE -> DELETED
```

- `ACTIVE`：每类目最多一个可追加活动分区。
- `SEALED`：不可变只读分区，允许并发查询、建索引、归档与过期标记。
- `ARCHIVED`：已压缩至 `archive/<cat>/`，查询时使用按游标/请求隔离的临时文件（`qarch_p<id>_<ptr>.vdb`）透明解压并校验，避免并发读冲突。
- `PENDING_DELETE`：持久化标记后拒绝新引用，待 `ref_count == 0` 后依次清理 `.idx`、`.vdb.vza`、`.vdb` 与 manifest；异常退出后启动时续清。

## 3. 二进制格式、校验和与版本兼容

### `.vdb` 分区文件布局

| 区域 | 大小 | 内容 |
| --- | --- | --- |
| File Header | 64B (`VIREO_VDB_HDR_SIZE`) | Magic (`VRDB`), format_version, partition_id, flags, created_ts_ms, category, header_crc32 |
| Record Blocks | 变长追加 | Block Header **56B** (`VIREO_BLK_HDR_SIZE`: Magic `VBLK`, version, block_len, record_count, min_ts_ms, max_ts_ms, min_seq, max_seq, level_mask, payload_crc32) + 记录载荷（明文或 VireoGuard 信封） |
| Footer | 64B (`VIREO_VDB_FTR_SIZE`) | Magic (`VFTR`), version, record_count, logical_bytes, min_ts, max_ts, index_offset, index_len, footer_crc32 |

- 若崩溃导致活动分区缺少 Footer，恢复扫描器按块推进至最后合法 Record Block。

### 记录编码格式 (`VIREO_REC_*`)

| 字段 | 说明 |
| --- | --- |
| Header (32B) | Magic (`VREC`), version(1), flags (`HASH_CHAIN`/`IDEMPOTENCY`/`UNKNOWN_TLV`), payload_len, seq, ts_ms, event_type, level |
| Payload | 长度前缀字段：category, device_id, src_ip, dst_ip, action, policy, result, user, session_id, request_id, message, idempotency_key |
| Extras | `extra_count` + KV 列表（type + key_len + key + val_len + value） |
| Audit Hash（可选） | 启用 `VIREO_OPEN_HASH_CHAIN` 时存储 `prev_hash[32]` + `record_hash[32]` (SHA-256) |
| Unknown TLV | 透传保留未来扩展 TLV 字节，支持前向兼容 |
| Trailer (4B) | 覆盖 Header + Payload 的 IEEE CRC32 |

### WAL 帧与归档容器格式

- **WAL 帧**：Header **36B** (`VIREO_WAL_HDR_SIZE`: Magic `VWAL`, version, type=`DATA`/`COMMIT`/`CHECKPOINT`, frame_len, tx_id, part_id, seq) + payload（明文或 VireoGuard 信封） + Trailer **4B** CRC32。
- **归档容器 (`.vdb.vza`)**：Header **64B** (`VIREO_ARCH_HDR_LEN`: Magic `VRZA`, version, 原始/压缩长度、原始元数据与 CRC32 校验字段) + 内置 LZ77 压缩流。
- **统一校验顺序**：所有持久化格式（记录、`.vdb` 分区头、`.idx` 索引、manifest 索引、`.vdb.vza` 归档与 `.vsync` 同步包）均先校验 CRC32，再检查格式版本或信任头部计数值；单分区元数据遇 `VIREO_ERR_VERSION_MISMATCH` 直接返回错误，不再回退至 `.bak`；manifest 回退扫描仅接受精确的 `p<id>.json`，忽略 `*.json.tmp` 临时文件。

## 4. 事务提交、崩溃恢复与抢救模式

### 写入与刷盘顺序

1. 校验磁盘可用空间（低于 `min_free_disk_bytes` 降级只读并返回 `VIREO_ERR_DISK_FULL`）。
2. 检测时钟回拨并记录告警，保持单调 `seq` 驱动顺序。
3. 在 `meta_rwlock` 保护下分配 `seq`/`ts_ms` 并推进哈希链状态；若刷新失败，严格回滚 `last_seq`/`last_ts_ms`/`last_hash`，防止内存链尾超前于落盘数据。
4. 先写 WAL `DATA` + `COMMIT` 帧并按策略 `fsync`，再追加 `.vdb` Record Block。
5. 达到时间窗口/文件大小/记录数阈值时封存分区，生成 `.idx` 与 Footer。
6. 原子更新分区 manifest、`partitions.idx` 与 `meta.json`（临时文件 + `fsync` + `rename` + `dirfsync`）。
7. 推进 WAL checkpoint 并回收旧段。

### 启动恢复与 `VIREO_OPEN_SALVAGE_MODE`

1. 清理 `tmp/` 残留文件，续清 `PENDING_DELETE` 分区。
2. 加载 `meta.json`（损坏时回退 `meta.json.bak`）和 `manifest/partitions.idx`（损坏时回退 `.bak`）。
3. **抢救模式**：当 `VIREO_OPEN_SALVAGE_MODE` 启用且 `meta.json` / `meta.json.bak` / `manifest/` 全部缺失时，初始化降级内存元数据并直接扫描 `data/<category>/*.vdb` 重建可读取分区视图。
4. 重放 WAL 中 `tx_id > checkpoint_tx` 的完整已提交事务（按 `seq` 幂等去重并同步推进 `meta.last_hash`），截断损坏尾部。
5. `vireo_verify_integrity()` 在分区引用计数 (`ref_count`) 保护下覆盖活动/封存 `.vdb` 与归档 `.vza` 分区（使用带进程号与原子序号的隔离临时文件，校验容器头、块边界/CRC/HMAC 与记录 SHA-256 链尾，并在退出路径释放引用与清理临时文件）；在线 `vireo_run_maintenance()` 不再盲目清空 `tmp/` 目录，并在释放空间后自动解除磁盘满降级只读状态。

## 5. 产品扩展模块 (`src/modules/`)

### VireoGuard（静态加密与密钥轮换）

- 算法：纯 C11 **ChaCha20 + RFC 2104 HMAC-SHA256**（Encrypt-then-MAC），绑定 AAD（`part_id` + 块偏移/WAL 帧上下文）。
- 启用 `VIREO_OPEN_ENCRYPTED` 时：
  - 数据块载荷与 WAL 帧载荷均透明加密认证；
  - `meta.json` 仅记录 `is_encrypted` 与 `enc_key_id`，绝不落盘原始密钥；
  - LRU 页缓存在 `zeroize_on_free` 开启下，于淘汰、分区失效与关闭时使用 `volatile` 擦除明文块缓冲；
  - `vireo_rotate_key(db, &new_key)` 原子重加密所有 `ACTIVE`、`SEALED` 与 `ARCHIVED` 分区（在 `tmp/` 暂存验证后切换），更新 `enc_key_id`，清理旧 WAL 段并擦除旧密钥内存。

### VireoSync（离线增量包）

- `.vsync` v1（SHA-256 校验）与 v2（`--sign-key-file`/`--sign-key-id` 流式 **HMAC-SHA256** 防篡改签名，恒定时间比对并禁止静默降级）。
- 导出与去重查询均包含已归档分区 (`include_archived=1`)，避免归档后重复导入产生静默重复记录；导出前自动刷盘并记录准确的 `min_seq`/`max_seq` 与签名元信息；导入在只读/磁盘满句柄上直接快速失败，按 `idempotency_key` 与去重集合防重，导出与导入均输出 `INFO` 审计日志，导入后自动刷盘。

### VireoUpgrade（升级、迁移与元数据快照）

- `vireo_check_upgrade()` 评估格式版本兼容与是否需要迁移；`vireo_backup_metadata()` 拒绝同目录/嵌套路径并输出备份审计日志，生成一致性元数据原子快照。
- `vireo_migrate_db()` 在排他锁保护下拒绝未来不兼容版本与嵌套备份路径，先原子备份 `meta.json` 与 `manifest/` 再执行格式规范化/升级，失败自动回滚。

### VireoIPC（本机受控 IPC）、追加式状态 KV 与轻量 SQL 子集

- 仅使用本机 `AF_UNIX` 域套接字（默认权限 `0600`），通过 `SO_PEERCRED`（校验 `clen == sizeof(cred)`）校验对端 UID（支持 `--allow-uid` 最多 8 个白名单 UID），不监听任何 TCP/UDP 端口。
- 协议支持 `PING`、`INSERT`、`QUERY_RECENT`、`STATS`、`HEALTH`、`QUERY`、`AGGREGATE`、`SQL`、`SQL_EX`、`STATE_{PUT,GET,DEL,LIST,COMPACT,CAS_PUT}`、`FLUSH`、`MAINT`、`BACKUP`（见 [ipc_protocol.md](ipc_protocol.md)）。
- 限制 `max_clients`（上限 64）、校验客户端/服务端套接字路径安全性及响应 `count`/参数数量边界防恶意分配；单次收发超时 2 秒、请求间**空闲保活上限 60 秒**（空闲/半包超时静默关闭，不回发无主 `opcode=0` 帧）；C/Python/PHP 客户端在短连接与长连接上均对慢操作（`FLUSH`/`MAINT`/`STATE_COMPACT`/`BACKUP`）临时提升至 30 秒超时，并**仅对幂等操作**在干净 EOF 时自动重连重试一次。
- `src/modules/vireo_sql.c` 提供可选单分类参数化 SQL 子集（`SELECT`/`WHERE`/`LIKE`/`COUNT(*)`/`GROUP BY`/`ORDER BY`/`LIMIT`/`OFFSET` 与 `INSERT INTO`，支持单键 `kv()` 过滤与最多 16 个 `kv()` 写入列），显式拒绝注释、多语句、`JOIN`/`UNION`/子查询、`OR`、DDL、`DELETE`/`UPDATE`。
- `src/modules/vireo_state.c` 基于保留分类 `_vireo_state` 与 `state_mu` 互斥锁提供追加式版本化 KV（`PUT`/`CAS_PUT`/`GET`/`DEL`/`LIST`/`COMPACT`），豁免日志过期策略；启用哈希链时 `compact` 仅写检查点不删旧分区以维持链完整性。

### 后台维护调度与轮转自日志

- `bg_auto_flush` / `bg_maint_interval_ms` 启用可选内置后台线程（基于 `CLOCK_MONOTONIC`），支持 `vireo_set_bg_paused()` 暂停/恢复。
- `log_file_path` / `log_max_bytes` / `log_max_files` / `log_rate_window_ms` 支持数据库自日志限速与轮转落盘。

### CLI 工具与部署模板：`vireoctl` / `deploy/`

- 支持 `version`、`info`、`stats`、`health`、`partitions`、`recent`、`export`（支持 `--redact`）、`sql`、`state-{put,cas,get,del,list,compact}`、`serve`（支持生命周期、`--hash-chain`、`--allow-uid`、`SIGHUP` 刷盘、`SIGUSR1` 在线维护）、`ping`、`ipc-{stats,health,recent,sql,state-*,flush,maint,backup}`、`verify`、`verify-backup`、`rebuild-index`、`salvage`、`backup`、`backup-meta`、`migrate`、`maint`、`sync-{export,verify,import}`（支持 `--sign-key-file`/`--sign-key-id`）、`rotate-key`。
- 监控命令 `info`/`stats`/`health`/`partitions`/`ipc-stats`/`ipc-health` 支持 `--json` 机器可读输出；`deploy/` 提供加固后的 `vireodb.service`（systemd）与 `vireodb.init`（OpenWrt procd）模板。
- 加密库支持 `--key-file`/`--key-id`（及 `rotate-key` 的 `--new-key-file`/`--new-key-id`），严格校验数值型密钥 ID，兼容 32 字节原始密钥或 64 位十六进制文本，退出前统一调用 `vireo_guard_zeroize()` 擦除内存。

## 6. 内存预算、并发锁与快照隔离

- `vireo_mem` 统一追踪所有堆分配，硬限制 `max_memory_bytes`（默认 16 MiB），超限返回 `VIREO_ERR_NO_MEMORY`。
- `vireo_cache` 提供字节上限 LRU 块缓存（默认 4 MiB），命中/未命中通过 `vireo_get_stats()` 暴露。
- 跨进程：`locks/vireo.lock` 使用 POSIX `fcntl(F_SETLK)` 共享/排他锁；支持 `VIREO_OPEN_STRICT_LOCK` 或降级标记 `lock_supported=0`。
- 进程内：`meta_rwlock` 保护分区清单、引用计数与全局链尾；`write_mu` 串行化写入并支持 `lock_timeout_ms` 超时。
- 查询捕获 `snapshot_seq` 与目标分区 `ref_count`，已封存分区不可变，游标翻页时遇到已删除分区返回 `VIREO_ERR_PARTITION_DELETED`。

## 7. 测试与验证矩阵

- `tests/test_unit.c`：CRC32/SHA-256、记录编解码（含边界、CRC 优先于版本校验与未知 TLV）、LRU 缓存（含防溢出）、内存硬上限、LZ77 压缩/解压、路径穿越拦截、索引校验顺序与 `.bak` 原子写。
- `tests/test_integration.c`：写入/查询/分页/游标/聚合、分区滚动、过期清理、归档透明查询、索引损坏降级与重建、并发读写、多进程锁冲突、在线备份恢复、SHA-256 哈希链校验。
- `tests/test_fault_injection.c`：WAL 写/同步失败、数据部分写与尾部截断、字节篡改、manifest 损坏与 `.bak` 回退、磁盘满降级、删除中途崩溃续清、时钟回拨告警、内存分配失败、批次哈希链回滚、WAL 重放链尾连续性、并发校验归档与在线维护。
- `tests/test_stage5.c`：版本与错误分类、VireoGuard AEAD、加密库端到端、密钥轮换（含 `.vza` 篡改检出）、缺失 `meta.json`+`manifest/` 的抢救模式与 4 线程并发归档查询、VireoSync 导出/校验/导入（含签名 v2 与已归档去重/只读快速失败）、升级检查与安全迁移、VireoIPC `AF_UNIX` 会话、硬边界回归（归档 CRC 顺序、WAL `.tmp` 忽略、嵌套 `backup_metadata` 拒绝、IPC 边界及 manifest `.tmp`/版本不匹配）。
- `tests/test_bench.c`：单条 `SYNC_FULL`/`SYNC_BATCH` 延迟（avg/p99）、明文/加密批量吞吐、冷/热缓存与游标分页、索引 vs 顺序扫描、归档压缩率、重开恢复耗时及 1.5s 并发压测。

实测数据见 [docs/benchmark_report.md](benchmark_report.md)。

## 8. 已知边界

- 不提供完整 SQL、JOIN、分布式集群、TCP/UDP 监听、全文检索或高频随机行删除/`VACUUM`。
- 内置 LZ77 压缩比低于 Zstandard，但保持零外部依赖。
- 当前验证环境仅安装 `x86_64` `gcc`；ARM/MIPS 交叉编译、`cmake` 与 `pkg-config` 运行时校验需在目标工具链环境补充执行。
