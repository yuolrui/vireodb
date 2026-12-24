# VireoDB 架构设计文档（v0.2）

> 本文档对应 [VireoDB-技术方案.md](../../upload/VireoDB-技术方案.md) 第 19 节的全部设计项，并与 `src/` 实际实现保持一致。

## 1. 总体架构与模块职责

```text
┌──────────────────────────────────────────────────────────┐
│ 公开 API 层：include/vireodb.h, src/vireo_api.c           │
│ 句柄管理、参数校验、错误码映射、配置默认值、日志入口        │
├──────────────────────────────────────────────────────────┤
│ 查询与统计层：src/vireo_query.{h,c}, src/vireo_index.{h,c}│
│ 分区裁剪、块统计过滤、稀疏/字段索引、流式游标、分页、聚合    │
├──────────────────────────────────────────────────────────┤
│ 事务与恢复层：src/vireo_wal.{h,c}                         │
│ 分段 WAL、提交协议、fsync 策略、启动重放、损坏尾部隔离      │
├──────────────────────────────────────────────────────────┤
│ 分区与存储层：src/vireo_manifest.{h,c},                   │
│               src/vireo_partition.{h,c},                 │
│               src/vireo_archive.{h,c}                    │
│ 目录结构、状态机、原子 manifest、.vdb/.idx 文件、压缩归档   │
├──────────────────────────────────────────────────────────┤
│ 记录编码与校验层：src/vireo_record.{h,c},                 │
│                   src/vireo_crc.{h,c}                    │
│ 定长+变长 TLV 记录编解码、未知字段保留、CRC32、SHA-256 链  │
├──────────────────────────────────────────────────────────┤
│ 缓存与内存层：src/vireo_mem.{h,c}, src/vireo_cache.{h,c}  │
│ 硬上限内存追踪器、写批缓冲、LRU 块缓存（命中/淘汰统计）     │
├──────────────────────────────────────────────────────────┤
│ 系统适配层：src/vireo_os.{h,c}                            │
│ POSIX IO、原子替换+dirfsync、fcntl 锁、statvfs、时钟、     │
│ 路径穿越校验、权限控制、限速日志、故障注入点               │
└──────────────────────────────────────────────────────────┘
```

### 第三方依赖说明

- **无外部第三方库依赖**。仅使用 C11 标准库、POSIX 系统接口与 `pthread`。
- 压缩归档使用内置的纯 C11 LZ77/字面量压缩容器（`.vdb.vza`），包含原始元数据、压缩/解压 CRC32 与格式版本。

## 2. 磁盘目录结构、分区状态机与文件生命周期

```text
vireo_data/
├── meta.json                    # 数据库级格式版本、创建时间、全局 seq、哈希链尾
├── manifest/
│   ├── partitions.idx           # 文本分区清单（原子替换 + .bak 备份）
│   └── partitions/
│       └── p000001.json         # 单分区元数据（含 CRC32 校验）
├── wal/
│   ├── wal-0001.log             # 分段追加 WAL
│   └── wal-0001.idx             # WAL 段元数据/checkpoint 信息
├── data/
│   ├── audit/
│   │   ├── p000001_<ts>.vdb     # 顺序块分区数据文件
│   │   └── p000001_<ts>.idx     # 稀疏时间索引 + 字段哈希倒排/统计索引
│   ├── events/
│   └── metrics/
├── archive/
│   └── audit/
│       └── p000001_<ts>.vdb.vza # 内置 LZ77 压缩归档容器
├── tmp/                         # 原子写、备份、解压查询临时文件（启动自动清理）
└── locks/
    └── vireo.lock               # 跨进程 fcntl 锁文件
```

### 分区状态机

```text
CREATING -> ACTIVE -> SEALING -> SEALED -> ARCHIVING -> ARCHIVED
                                   │                       │
                                   └──────> PENDING_DELETE -> DELETED
```

- `ACTIVE`：唯一可追加写入的活动分区（每数据类别最多一个）。
- `SEALED`：不可变只读分区，允许并发查询、建索引、归档与过期标记。
- `ARCHIVED`：数据已压缩至 `archive/<cat>/`，查询时按需流式解压至内存/临时文件并校验 CRC32。
- `PENDING_DELETE`：元数据先行持久化，拒绝新引用；待 `ref_count == 0` 后依次删除 `.idx`、`.vdb.vza`、`.vdb` 与 manifest。若中途断电，重启时自动续清残留文件。

## 3. 记录编码格式、块格式、校验和与版本兼容

### `.vdb` 分区文件布局

| 区域 | 内容 |
| --- | --- |
| File Header (64B) | Magic (`VRDB`), format_version(1), partition_id, flags, created_ts_ms, category, header_crc32 |
| Record Blocks (追加) | Block Header (48B: Magic `VBLK`, version, block_len, record_count, min_ts_ms, max_ts_ms, min_seq, max_seq, level_mask, payload_crc32) + 多条编码记录 |
| Index Block (封存写入) | Magic `VIDX`, sparse_count, 稀疏条目(min_ts, min_seq, block_offset) |
| Footer (64B, 封存写入) | Magic `VFTR`, version, record_count, logical_bytes, min_ts, max_ts, index_offset, index_len, footer_crc32 |

- 若分区崩溃未封存，缺少 Footer 时恢复器按块扫描至最后合法 Record Block，不因尾部不完整丢失已提交块。

### 记录编码格式

| 字段 | 说明 |
| --- | --- |
| Header (32B) | Magic (`VREC`), version(1), flags(bit0=hash_chain), payload_len, seq, ts_ms, event_type, level |
| Payload | 长度前缀字段：category, device_id, src_ip, dst_ip, action, policy, result, user, session_id, request_id, message, idempotency_key |
| Extras | `extra_count` + KV 列表（type + key_len + key + val_len + value） |
| Audit Hash (可选) | 启用 `VIREO_OPEN_HASH_CHAIN` 时写入 `prev_hash[32]` + `record_hash[32]` (SHA-256) |
| Unknown TLV | 保留旧版本未知扩展 TLV 字节，避免前向升级破坏 |
| Trailer (4B) | 覆盖 Header + Payload 的 IEEE CRC32 |

读取时严格先检查魔数、版本、长度边界与剩余字节，再校验 CRC32，绝不依赖 `\0` 终止符。

## 4. WAL、刷盘顺序、崩溃恢复与损坏隔离

### WAL 帧格式

- Magic `VWAL` (4B) | version (2B) | flags (2B: `BEGIN`/`DATA`/`COMMIT`/`CHECKPOINT`) | frame_len (4B) | tx_id (8B) | partition_id (8B) | seq (8B) | payload | crc32 (4B)

### 写入与提交顺序

1. 检查磁盘剩余空间（低于 `min_free_disk_bytes` 进入保护只读模式并返回 `VIREO_ERR_DISK_FULL`）。
2. 检查时钟回拨：若 `now_ms + margin < last_ts_ms`，记录告警指标并保留单调 `seq` 驱动顺序。
3. 将批次写入 WAL 帧，写入 `COMMIT` 帧。
4. `VIREO_SYNC_FULL` 下对 WAL `fsync`；`VIREO_SYNC_BATCH` 下达批上限/超时/close 时 `fsync`。
5. 追加 Record Block 到活动分区 `.vdb`；需要时 `fsync`。
6. 若满足时间窗口 / 文件大小 / 记录数阈值，封存分区并写 `.idx` + Footer。
7. 原子更新 `manifest/partitions/pXXXXXX.json`、`manifest/partitions.idx`、`meta.json`（临时文件 + `fsync` + `rename` + `dirfsync`）。
8. WAL checkpoint 标记已落盘 `tx_id`，必要时回收旧 WAL 段。

### 启动崩溃恢复

1. 清理 `tmp/` 残留临时文件。
2. 扫描 `manifest/`；若主文件损坏则回退 `.bak`，若仍损坏记录告警并跳过损坏清单项。
3. 对状态为 `PENDING_DELETE` 的分区继续完成文件清理。
4. 扫描 `wal/wal-*.log`：按 `tx_id` 收集完整且 CRC 合法的已提交事务；遇到不完整或 CRC 错帧则隔离/截断该损坏尾部并计入 `corrupt_records`。
5. 幂等重放缺失记录至对应分区（基于 `seq` 去重），更新 `manifest` 与 `meta.json`。
6. 检查每个 `.vdb` 的末尾块与 `.idx` 完整性：`.vdb` 尾部损坏则截断/隔离坏块；`.idx` 损坏则标记降级顺序扫描（并支持 `vireo_rebuild_index` 重建）。

## 5. 分区滚动、过期清理、归档与空间释放

- 滚动条件（满足其一即滚动）：
  - 当前记录时间与分区 `min_ts_ms` 跨度 >= `partition_window_sec`；
  - 分区大小 >= `max_file_bytes`；
  - 分区记录数 >= `partition_max_records`；
  - 写入不同 `category` 时独立滚动，互不阻塞。
- 过期清理保护：
  - 仅针对 `SEALED` / `ARCHIVED` 分区；
  - 判断条件结合 `max_ts_ms` 与 `clock_rollback_margin_sec`，防止时钟回拨误删热数据；
  - 严格执行“先落盘 `PENDING_DELETE` -> 等待 `ref_count == 0` -> 删 `.idx`/归档 -> 删 `.vdb` -> 删 manifest”。
- 归档：内置 LZ77 无损压缩生成 `.vdb.vza`，保留原分区时间范围、记录数、原始 CRC32、压缩 CRC32。
- 后台限速：`vireo_run_maintenance()` 严格受 `maint_max_io_bytes`、`maint_max_partitions`、`maint_max_duration_ms` 预算约束。

## 6. 公开 C API

详见 [include/vireodb.h](../include/vireodb.h)。核心分组：
- 生命周期：`vireo_config_init`, `vireo_open`, `vireo_close`, `vireo_version`, `vireo_strerror`, `vireo_error_class`, `vireo_last_error`
- 写入与刷新：`vireo_insert`, `vireo_insert_ex`, `vireo_insert_batch`, `vireo_flush`, `vireo_rotate`
- 查询与聚合：`vireo_query`, `vireo_free_result`, `vireo_query_recent`, `vireo_cursor_open/next/close`, `vireo_aggregate`, `vireo_free_agg_result`
- 分区与运维：`vireo_list_partitions`, `vireo_delete_partition`, `vireo_archive_partition`, `vireo_rebuild_index`, `vireo_run_maintenance`, `vireo_verify_integrity`, `vireo_backup`
- 可观测性：`vireo_get_stats`, `vireo_get_health`
- 测试钩子：`vireo_test_set_fault`

## 7. 内存预算、缓存策略与限速

- `vireo_mem` 统一包装所有堆分配，硬限制 `max_memory_bytes`（默认 16 MiB），超限返回 `VIREO_ERR_NO_MEMORY`。
- `vireo_cache` 实现定长字节上限 LRU 块缓存（默认 4 MiB），避免查询重复读盘并统计 `cache_hits` / `cache_misses`。
- 写入缓冲 `write_buffer_bytes`（默认 512 KiB），查询结果单页硬上限 `max_result_bytes`（默认 1 MiB）。
- `vireo_cursor` 仅持有当前块缓存与单条记录解码缓冲区，绝不一次性加载全量结果。

## 8. 并发、锁与查询快照模型

- 跨进程：`locks/vireo.lock` 使用 POSIX `fcntl(F_SETLK)` 排他/共享锁（`VIREO_OPEN_READ_ONLY` 为读锁，读写模式为写锁）。支持异常退出后内核自动释放锁；若文件系统返回 `ENOLCK`/`EOPNOTSUPP`，在 `VIREO_OPEN_STRICT_LOCK` 下拒绝打开，否则明确记录 `lock_supported=0` 并降级提示。
- 进程内：
  - `meta_rwlock` 保护分区清单快照与引用计数；
  - `write_mu` + `pthread_mutex_timedlock`（或可移植轮询回退）实现写串行化与 `lock_timeout_ms` 超时返回 `VIREO_ERR_LOCK_TIMEOUT`；
  - 查询开始时捕获 `snapshot_seq` 与分区 ID 列表并增加 `ref_count`，查询期间已封存分区不可变，活动分区仅读取 `seq <= snapshot_seq` 的已提交数据；
  - 若游标翻页时目标分区已被删除，返回 `VIREO_ERR_PARTITION_DELETED`。

## 9. 测试与验证矩阵

- `tests/test_unit.c`：CRC32/SHA-256、记录编解码（含边界与未知 TLV）、LRU 缓存、内存上限、LZ77 压缩/解压、路径穿越拦截、原子写。
- `tests/test_integration.c`：增删查改闭环、分页游标、时间/字段/KV/关键字过滤、排序与聚合、分区滚动、过期清理、归档与透明查询、索引损坏降级与重建、多线程并发读写、多进程锁冲突、在线备份与恢复、SHA-256 哈希链验证。
- `tests/test_fault_injection.c`：WAL 写失败、数据部分写/尾部截断、数据/WAL 字节篡改、manifest 损坏与 `.bak` 回退、磁盘满降级、删除中途崩溃续清、时钟回拨告警、内存分配失败。
- `tests/test_bench.c`：真实审计日志结构下的单条/批量写入吞吐与延迟、时间范围查询延迟、索引命中 vs 顺序扫描、恢复耗时与内存占用。

## 10. 已知限制与后续路线

- 第一阶段不支持完整 SQL、JOIN、分布式集群、网络监听与高频随机更新/逐行删除。
- 归档压缩使用内置轻量化 LZ77，压缩比低于 Zstandard，但零外部依赖；后续可提供可选 zstd 插件后端。
- 静态加密与密钥管理（VireoGuard）预留了扩展位与 `prev_hash`/`record_hash` 审计链，密钥存储待硬件平台适配时接入。
