# VireoDB 构建、部署、备份与故障排查手册

## 1. 构建方式

### Make

```bash
make all                          # 构建 libvireodb.a, libvireodb.so, vireoctl, 示例与全部测试
make test                         # 运行单元测试、集成测试、故障注入与 Stage 5 测试
make asan                         # AddressSanitizer + UBSan 全量回归
make bench                        # 性能基准测试
make install PREFIX=/usr/local    # 安装头文件、库、vireoctl 与 pkg-config 文件
```

### CMake

```bash
cmake -S . -B build-cmake
cmake --build build-cmake -j
ctest --test-dir build-cmake --output-on-failure
cmake --install build-cmake --prefix /usr/local
```

### 交叉编译示例

```bash
CC=aarch64-linux-gnu-gcc AR=aarch64-linux-gnu-ar make all
```

### vireoctl 运维命令速查

```bash
vireoctl version
vireoctl [--json] info <db_dir>
vireoctl [--json] stats <db_dir>
vireoctl [--json] health <db_dir>
vireoctl [--json] partitions <db_dir>
vireoctl recent <db_dir> [category|all] [limit]
vireoctl [--redact] export <db_dir> [category|all] [limit]
vireoctl [--redact] sql <db_dir> "<SELECT ... | INSERT ...>"
vireoctl state-put <db_dir> <key> <value>
vireoctl state-cas <db_dir> <key> <value> <expected_seq>
vireoctl state-get <db_dir> <key>
vireoctl state-del <db_dir> <key>
vireoctl state-list <db_dir> [prefix] [limit]
vireoctl state-compact <db_dir>
# _vireo_state 分类不受 retention_sec / archive_retention_sec 自动过期删除影响；可用 state-compact 安全压缩旧版本与 tombstone
vireoctl [--socket-mode 0600] [--allow-uid <uid>]... [--max-msg-bytes <n>] [--max-clients <n>] [--max-mem-bytes <n>] [--max-open-fds <n>] [--sync-mode full|batch|buffer] [--retention-sec <sec>] [--archive-after-sec <sec>] [--archive-retention-sec <sec>] [--bg-maint-ms <ms>] [--partition-max-records <n>] [--hash-chain] [--log-file <path>] serve <db_dir> <socket_path>
# --allow-uid 可重复指定最多 8 个 UID（例如 C 守护进程与 PHP-FPM 不同用户时）
# 运行期向 vireoctl serve 发送 SIGHUP 可触发立即 fsync 刷盘，发送 SIGUSR1 可触发在线维护（归档与限速清理），均不中断服务
vireoctl ping <socket_path>
vireoctl [--json] ipc-stats <socket_path>
vireoctl [--json] ipc-health <socket_path>
vireoctl ipc-recent <socket_path> [category|all] [limit]
vireoctl [--redact] ipc-sql <socket_path> "<SELECT ... | INSERT ...>"
vireoctl ipc-state-put <socket_path> <key> <value>
vireoctl ipc-state-cas <socket_path> <key> <value> <expected_seq>
vireoctl ipc-state-get <socket_path> <key>
vireoctl ipc-state-del <socket_path> <key>
vireoctl ipc-state-list <socket_path> [prefix] [limit]
vireoctl ipc-state-compact <socket_path>
vireoctl ipc-flush <socket_path>
vireoctl ipc-maint <socket_path>
vireoctl ipc-backup <socket_path> <dest_dir>
vireoctl verify <db_dir>
vireoctl verify-backup <backup_dir>
vireoctl rebuild-index <db_dir> [part_id]
vireoctl salvage <db_dir> [limit]
vireoctl backup <db_dir> <dest_dir>
vireoctl backup-meta <db_dir> <dest_dir>
vireoctl migrate <db_dir> <meta_backup_dir>
vireoctl maint <db_dir>
vireoctl --key-file <old.key> --key-id <id> --new-key-file <new.key> --new-key-id <new_id> rotate-key <db_dir>
vireoctl [--sign-key-file <k> --sign-key-id <id>] sync-export <db_dir> <category|all> <since_seq> <bundle_path>
vireoctl [--sign-key-file <k> --sign-key-id <id>] sync-verify <bundle_path>
vireoctl [--sign-key-file <k> --sign-key-id <id>] sync-import <db_dir> <bundle_path>
```

> 加密库操作需附加 `--key-file <path> --key-id <id>`（支持 32 字节原始密钥或 64 位十六进制密钥文件，程序退出前自动清零内存，不在命令行暴露密钥内容）。`.vsync` 离线增量包附加 `--sign-key-file`/`--sign-key-id` 后启用 HMAC-SHA256 防篡改签名（v2 格式，校验与导入拒绝降级为未签名包）。`vireoctl serve` 仅监听本机 `AF_UNIX` 域套接字，默认权限 `0600` 并限制仅允许当前 `euid` 连接（协议见 [ipc_protocol.md](ipc_protocol.md)）。

## 2. 嵌入式部署建议

- 将数据库目录放在独立可写分区（推荐权限 `0700`，文件 `0600`）。
- 128 MB 设备推荐配置：
  - `max_memory_bytes = 8 * 1024 * 1024`
  - `page_cache_bytes = 2 * 1024 * 1024`
  - `write_buffer_bytes = 256 * 1024`
  - `max_file_bytes = 16 * 1024 * 1024`
  - `max_open_fds = 16`
  - `min_free_disk_bytes = 4 * 1024 * 1024`
  - `sync_mode = VIREO_SYNC_BATCH`（审计关键场景改为 `VIREO_SYNC_FULL`）
- 定期调用 `vireo_run_maintenance()` 执行限速过期清理与归档，避免在业务高峰期一次性删除大量分区。

## 3. 在线备份与恢复

- 使用 `vireo_backup(db, "/path/to/backup_dir")` 创建一致备份；不要在写入期间直接 `cp -r` 数据目录。
- 备份完成后可执行 `vireoctl verify-backup /path/to/backup_dir` 校验格式兼容、清单完整性、健康状态与全部 `.vdb`/`.vza` 记录哈希链。
- 导出日志排查时可附加 `--redact`（`vireoctl --redact export <db_dir> all`），以流式 JSONL 输出并脱敏 `src_ip`/`dst_ip`/`user`/`session_id`/`request_id`。
- 恢复时将备份目录作为新的 `vireo_open()` 路径打开，启动时会自动完成 WAL 重放与完整性校验。

## 4. 故障排查

| 现象 | 排查与处置 |
| --- | --- |
| `VIREO_ERR_DISK_FULL` | 查看 `vireo_get_health()` 与 `disk_free_bytes`，调低 `retention_sec` 并执行 `vireo_run_maintenance()` 释放过期分区。 |
| `degraded_index == 1` | `.idx` 损坏已自动降级为顺序扫描，调用 `vireo_rebuild_index(db, 0)` 重建索引。 |
| `degraded_corrupt == 1` | 损坏记录/坏块/坏 WAL 帧已隔离跳过，数据仍可读取；查看 `corrupt_records` 指标定位。 |
| `degraded_clock_rollback == 1` | 设备 NTP/RTC 时钟发生回拨；内部排序由单调 `seq` 保障，过期清理已叠加 `clock_rollback_margin_sec` 保护。 |
| `VIREO_ERR_LOCK_TIMEOUT` | 检查是否另有进程持有 `locks/vireo.lock`；多进程访问请协调为单写者或使用只读模式打开。 |
| 严重元数据损坏 | 使用 `VIREO_OPEN_SALVAGE_MODE` 只读抢救模式打开并导出数据。 |
