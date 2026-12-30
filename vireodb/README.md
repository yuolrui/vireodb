# VireoDB (v0.3.0)

面向资源受限设备、网络安全设备及边缘节点的嵌入式轻量本地数据存储与查询引擎（纯 C11 + POSIX，零外部第三方依赖）。

## 目录结构

```text
vireodb/
├── CMakeLists.txt
├── Makefile
├── include/
│   └── vireodb.h              # 唯一公开 C API 头文件 (v0.3.0)
├── src/
│   ├── platform/              # 系统适配层：文件 IO、fsync、fcntl 锁、时钟、限速日志
│   │   ├── vireo_os.h
│   │   └── vireo_os.c
│   ├── common/                # 基础组件：CRC32/SHA-256、内存硬上限追踪、LRU 块缓存
│   │   ├── vireo_crc.{h,c}
│   │   ├── vireo_mem.{h,c}
│   │   └── vireo_cache.{h,c}
│   ├── storage/               # 存储层：记录编解码、分区文件、原子 Manifest、LZ77 归档
│   │   ├── vireo_record.{h,c}
│   │   ├── vireo_partition.{h,c}
│   │   ├── vireo_manifest.{h,c}
│   │   └── vireo_archive.{h,c}
│   ├── wal/                   # 事务与恢复层：分段 WAL、重放与尾部坏帧隔离
│   │   └── vireo_wal.{h,c}
│   ├── query/                 # 索引与查询层：稀疏/字段索引、流式游标、分页与聚合
│   │   ├── vireo_index.{h,c}
│   │   └── vireo_query.c
│   ├── core/                  # 核心编排与公开 API 入口
│   │   ├── vireo_db.{h,c}
│   │   └── vireo_api.c
│   └── modules/               # 可选扩展组件 (Stage 5 产品矩阵)
│       ├── vireo_crypto.{h,c} # VireoGuard: ChaCha20 + HMAC-SHA256 (Encrypt-then-MAC)
│       ├── vireo_sync.c       # VireoSync: .vsync 离线增量导出/校验/幂等导入
│       ├── vireo_upgrade.c    # 升级兼容检查与元数据原子快照备份
│       ├── vireo_ipc.c        # 本机受控 AF_UNIX IPC (权限 + 多 UID + 查询/聚合/SQL/状态/CAS/在线压缩)
│       ├── vireo_sql.c        # 可选轻量参数化 SQL 子集模块 (单分类 SELECT/INSERT)
│       └── vireo_state.c      # 追加式版本化状态 KV (PUT/CAS/GET/DEL/LIST/COMPACT, 豁免日志过期)
├── tools/
│   └── vireoctl.c             # CLI 运维、巡检、备份、同步、SQL 与 AF_UNIX serve 工具
├── vireodb.pc.in              # pkg-config 模板
├── examples/
│   ├── basic_usage.c
│   ├── vireodb_client.py      # 零依赖 Python 3 AF_UNIX 客户端示例与冒烟测试
│   └── vireodb_client.php     # 零依赖 PHP AF_UNIX 客户端示例
├── tests/
│   ├── test_unit.c
│   ├── test_integration.c
│   ├── test_fault_injection.c
│   ├── test_stage5.c
│   └── test_bench.c
└── docs/
    ├── architecture.md
    ├── operations.md
    ├── ipc_protocol.md
    └── benchmark_report.md
```

## 构建与测试

```bash
make all                          # 构建 libvireodb.a, libvireodb.so, vireoctl, 示例与测试
make test                         # 运行单元测试、集成测试、故障注入与 Stage 5 测试
make asan                         # AddressSanitizer + UBSan 全量回归
make bench                        # 性能基准测试
make install PREFIX=/usr/local    # 安装头文件、静态/动态库、vireoctl 与 vireodb.pc
```

加密数据库支持通过 `vireo_rotate_key(db, &new_key)` 在线原子轮换静态加密密钥（覆盖 active、sealed 与 archived 分区并清理旧 WAL 段）。

## 多语言访问（`AF_UNIX` IPC + SQL 子集）

```bash
./build/vireoctl serve /path/to/vireo_db /tmp/vireodb.sock
python3 examples/vireodb_client.py /tmp/vireodb.sock
```

协议帧格式见 [docs/ipc_protocol.md](docs/ipc_protocol.md)，PHP 客户端见 [examples/vireodb_client.php](examples/vireodb_client.php)。

## 已知边界

- 定位为嵌入式本地存储与受控查询，不提供 TCP/UDP 网络监听、完整 SQL（`JOIN`/子查询/`UNION`）、DDL 或高频随机更新/逐行删除。
- `VIREO_OPEN_ENCRYPTED` 已完整接入分区块与 WAL 帧的透明静态加密（ChaCha20 + HMAC-SHA256，Encrypt-then-MAC + AAD 绑定），元数据仅保存 `is_encrypted` 与 `enc_key_id`，绝不落盘原始密钥。
- 若使用相同 `key_id` 但错误密钥字节打开加密库，所有数据块与 WAL 帧均会因 HMAC-SHA256 认证失败被拒绝读取。
- 密钥轮换（`vireo_rotate_key`）通过 `manifest/rekey.journal` 支持崩溃前滚恢复；轮换未完成前只读打开会返回 `VIREO_ERR_BAD_STATE`。
