<?php
/**
 * Minimal zero-dependency PHP client for VireoDB AF_UNIX IPC (VIPC v1).
 *
 * Start the server first:
 *   vireoctl serve /path/to/vireo_db /tmp/vireodb.sock
 *
 * Usage:
 *   $db = new VireoClient('/tmp/vireodb.sock');
 *   $db->sql(
 *       'INSERT INTO audit (ts_ms, level, device_id, action, message) VALUES (?, ?, ?, ?, ?)',
 *       [1762100001000, 3, 'php-fpm-1', 'DENY', 'login blocked']
 *   );
 *   $res = $db->sql(
 *       'SELECT * FROM audit WHERE device_id = ? AND message LIKE ? ORDER BY ts_ms DESC LIMIT 20',
 *       ['php-fpm-1', '%blocked%']
 *   );
 */
class VireoClient
{
    private const MAGIC = 0x43504956;
    private const VERSION = 1;

    private const OP_PING = 1;
    private const OP_INSERT = 2;
    private const OP_QUERY_RECENT = 3;
    private const OP_STATS = 4;
    private const OP_HEALTH = 5;
    private const OP_QUERY = 6;
    private const OP_AGGREGATE = 7;
    private const OP_SQL = 8;
    private const OP_SQL_EX = 9;
    private const OP_STATE_PUT = 10;
    private const OP_STATE_GET = 11;
    private const OP_STATE_DEL = 12;
    private const OP_STATE_LIST = 13;
    private const OP_STATE_COMPACT = 14;
    private const OP_STATE_CAS_PUT = 15;
    private const OP_FLUSH = 16;
    private const OP_MAINT = 17;
    private const OP_BACKUP = 18;

    private const ER_FLAG_HAS_KV = 1;

    private const QF_HAS_START_TS = 1;
    private const QF_HAS_END_TS = 2;
    private const QF_HAS_EVENT_TYPE = 4;
    private const QF_HAS_MIN_LEVEL = 8;
    private const QF_HAS_MAX_LEVEL = 16;
    private const QF_KV_HAS_EQ_STR = 32;
    private const QF_KV_HAS_MIN_I64 = 64;
    private const QF_KV_HAS_MAX_I64 = 128;
    private const QF_INCLUDE_ARCHIVED = 256;
    private const QF_USE_CURSOR = 512;
    private const QF_INCLUDE_KV = 1024;

    public const SORT_ASC = 0;
    public const SORT_DESC = 1;

    public const GROUP_NONE = 0;
    public const GROUP_TIME = 1;
    public const GROUP_EVENT_TYPE = 2;
    public const GROUP_LEVEL = 3;
    public const GROUP_DEVICE_ID = 4;

    private const VAL_INT64 = 1;
    private const VAL_UINT64 = 2;
    private const VAL_DOUBLE = 3;
    private const VAL_STRING = 4;
    private const VAL_BYTES = 5;

    private const PARAM_NULL = 0;
    private const PARAM_INT64 = 1;
    private const PARAM_UINT64 = 2;
    private const PARAM_STRING = 3;

    private const SQL_RES_ROWS = 1;
    private const SQL_RES_AGG = 2;
    private const SQL_RES_INSERT = 3;

    private const ROW_EXT_STRS = [
        'category', 'device_id', 'src_ip', 'dst_ip', 'action',
        'policy', 'result', 'user', 'session_id', 'request_id', 'message',
    ];

    private const QUERY_STRS = [
        'category', 'device_id', 'src_ip', 'dst_ip', 'action',
        'policy', 'result', 'user', 'session_id', 'request_id',
        'keyword', 'kv_key', 'kv_eq_str',
    ];

    private string $socketPath;
    private float $timeout;
    private bool $keepAlive;
    /** @var resource|null */
    private $fp = null;

    public function __construct(string $socketPath, float $timeout = 2.0, bool $keepAlive = false)
    {
        $this->socketPath = $socketPath;
        $this->timeout = $timeout;
        $this->keepAlive = $keepAlive;
    }

    public function __destruct()
    {
        $this->close();
    }

    public function open(): void
    {
        if (is_resource($this->fp)) {
            return;
        }
        $fp = @stream_socket_client('unix://' . $this->socketPath, $errno, $errstr, $this->timeout);
        if ($fp === false) {
            throw new RuntimeException("Cannot connect to {$this->socketPath}: {$errstr} ({$errno})");
        }
        $sec = (int)$this->timeout;
        $usec = (int)(($this->timeout - $sec) * 1000000);
        stream_set_timeout($fp, $sec, $usec);
        $this->fp = $fp;
    }

    public function close(): void
    {
        if (is_resource($this->fp)) {
            fclose($this->fp);
        }
        $this->fp = null;
    }

    public function ping(): string
    {
        [$status, $extra] = $this->rpc(self::OP_PING, '');
        if ($status !== 0) {
            throw new RuntimeException("VireoDB ping error: {$status}");
        }
        return $extra;
    }

    public function insert(
        string $category = 'audit',
        string $message = '',
        int $tsMs = 0,
        int $level = 2,
        int $eventType = 0,
        ?string $deviceId = null,
        ?string $action = null
    ): int {
        $body = pack('qCV', $tsMs, $level & 0xFF, $eventType & 0xFFFFFFFF)
            . self::packStr($category)
            . self::packStr($deviceId)
            . self::packStr($action)
            . self::packStr($message);
        [$status, $extra] = $this->rpc(self::OP_INSERT, $body);
        if ($status !== 0) {
            throw new RuntimeException("VireoDB insert error: {$status}");
        }
        return unpack('Pseq', $extra, 0)['seq'];
    }

    public function sql(string $statement, array $params = [], bool $includeKv = false): array
    {
        $body = self::packStr($statement) . pack('V', count($params));
        foreach ($params as $p) {
            if ($p === null) {
                $body .= pack('C', self::PARAM_NULL);
            } elseif (is_int($p)) {
                if ($p >= 0) {
                    $body .= pack('CP', self::PARAM_UINT64, $p);
                } else {
                    $body .= pack('Cq', self::PARAM_INT64, $p);
                }
            } elseif (is_string($p)) {
                $body .= pack('C', self::PARAM_STRING) . self::packStr($p);
            } else {
                throw new InvalidArgumentException('Unsupported SQL parameter type');
            }
        }

        $op = $includeKv ? self::OP_SQL_EX : self::OP_SQL;
        [$status, $extra] = $this->rpc($op, $body);
        if ($status !== 0) {
            throw new RuntimeException("VireoDB sql error: {$status}");
        }

        $kind = unpack('Vkind', $extra, 0)['kind'];
        if ($kind === self::SQL_RES_ROWS) {
            return self::unpackExtRows($extra, 4);
        }
        if ($kind === self::SQL_RES_AGG) {
            return self::unpackAgg($extra, 4);
        }
        if ($kind === self::SQL_RES_INSERT) {
            return [
                'kind' => 'insert',
                'inserted_seq' => unpack('Pseq', $extra, 4)['seq'],
            ];
        }
        throw new RuntimeException("Unknown VireoDB SQL result kind: {$kind}");
    }

    public function queryRecent(?string $category = null, int $limit = 10): array
    {
        $body = pack('V', $limit) . self::packStr($category);
        [$status, $extra] = $this->rpc(self::OP_QUERY_RECENT, $body);
        if ($status !== 0) {
            throw new RuntimeException("VireoDB queryRecent error: {$status}");
        }

        $count = unpack('Vcount', $extra, 0)['count'];
        $off = 4;
        $rows = [];
        for ($i = 0; $i < $count; $i++) {
            $hdr = unpack('Pseq/qts_ms/Clevel/Vevent_type', $extra, $off);
            $off += 21;
            [$cat, $off] = self::unpackStr($extra, $off);
            [$dev, $off] = self::unpackStr($extra, $off);
            [$act, $off] = self::unpackStr($extra, $off);
            [$msg, $off] = self::unpackStr($extra, $off);
            $rows[] = [
                'seq' => $hdr['seq'],
                'ts_ms' => $hdr['ts_ms'],
                'level' => $hdr['level'],
                'event_type' => $hdr['event_type'],
                'category' => $cat,
                'device_id' => $dev,
                'action' => $act,
                'message' => $msg,
            ];
        }
        return $rows;
    }

    public function query(array $filter = [], bool $includeKv = true): array
    {
        $body = self::packQuery($filter, $includeKv);
        [$status, $extra] = $this->rpc(self::OP_QUERY, $body);
        if ($status !== 0) {
            throw new RuntimeException("VireoDB query error: {$status}");
        }
        return self::unpackExtRows($extra, 0);
    }

    public function aggregate(array $filter = [], int $groupBy = self::GROUP_NONE, int $bucketMs = 0): array
    {
        $body = pack('VP', $groupBy, $bucketMs) . self::packQuery($filter, false);
        [$status, $extra] = $this->rpc(self::OP_AGGREGATE, $body);
        if ($status !== 0) {
            throw new RuntimeException("VireoDB aggregate error: {$status}");
        }
        return self::unpackAgg($extra, 0);
    }

    public function statePut(string $key, string $value): int
    {
        $body = self::packStr($key) . self::packStr($value);
        [$status, $extra] = $this->rpc(self::OP_STATE_PUT, $body);
        if ($status !== 0) {
            throw new RuntimeException("VireoDB statePut error: {$status}");
        }
        return unpack('Pseq', $extra, 0)['seq'];
    }

    public function stateGet(string $key): ?array
    {
        [$status, $extra] = $this->rpc(self::OP_STATE_GET, self::packStr($key));
        if ($status === -3) { // VIREO_ERR_NOT_FOUND
            return null;
        }
        if ($status !== 0) {
            throw new RuntimeException("VireoDB stateGet error: {$status}");
        }
        $hdr = unpack('Pseq/qts_ms', $extra, 0);
        [$k, $off] = self::unpackStr($extra, 16);
        [$v, ] = self::unpackStr($extra, $off);
        return ['key' => $k ?? '', 'value' => $v ?? '', 'seq' => $hdr['seq'], 'ts_ms' => $hdr['ts_ms']];
    }

    public function stateDelete(string $key): int
    {
        [$status, $extra] = $this->rpc(self::OP_STATE_DEL, self::packStr($key));
        if ($status !== 0) {
            throw new RuntimeException("VireoDB stateDelete error: {$status}");
        }
        return unpack('Pseq', $extra, 0)['seq'];
    }

    public function stateList(string $prefix = '', int $limit = 100): array
    {
        $body = pack('V', $limit) . self::packStr($prefix);
        [$status, $extra] = $this->rpc(self::OP_STATE_LIST, $body);
        if ($status !== 0) {
            throw new RuntimeException("VireoDB stateList error: {$status}");
        }
        $count = unpack('Vcount', $extra, 0)['count'];
        $off = 4;
        $out = [];
        for ($i = 0; $i < $count; $i++) {
            $hdr = unpack('Pseq/qts_ms', $extra, $off);
            $off += 16;
            [$k, $off] = self::unpackStr($extra, $off);
            [$v, $off] = self::unpackStr($extra, $off);
            $out[] = ['key' => $k ?? '', 'value' => $v ?? '', 'seq' => $hdr['seq'], 'ts_ms' => $hdr['ts_ms']];
        }
        return $out;
    }

    /** Optimistic CAS update. Returns new seq, or null on version conflict (-17). */
    public function stateCasPut(string $key, string $value, int $expectedSeq): ?int
    {
        $body = pack('P', $expectedSeq) . self::packStr($key) . self::packStr($value);
        [$status, $extra] = $this->rpc(self::OP_STATE_CAS_PUT, $body);
        if ($status === -17) { // VIREO_ERR_BAD_STATE
            return null;
        }
        if ($status !== 0) {
            throw new RuntimeException("VireoDB stateCasPut error: {$status}");
        }
        return unpack('Pseq', $extra, 0)['seq'];
    }

    public function stateCompact(): array
    {
        [$status, $extra] = $this->rpc(self::OP_STATE_COMPACT, '');
        if ($status !== 0) {
            throw new RuntimeException("VireoDB stateCompact error: {$status}");
        }
        $r = unpack('Pkept/Preclaimed', $extra, 0);
        return ['kept' => $r['kept'], 'reclaimed_partitions' => $r['reclaimed']];
    }

    public function flush(bool $forceSync = true): void
    {
        [$status] = $this->rpc(self::OP_FLUSH, pack('C', $forceSync ? 1 : 0));
        if ($status !== 0) {
            throw new RuntimeException("VireoDB flush error: {$status}");
        }
    }

    public function maint(): void
    {
        [$status] = $this->rpc(self::OP_MAINT, '');
        if ($status !== 0) {
            throw new RuntimeException("VireoDB maint error: {$status}");
        }
    }

    public function backup(string $destDir): void
    {
        [$status] = $this->rpc(self::OP_BACKUP, self::packStr($destDir));
        if ($status !== 0) {
            throw new RuntimeException("VireoDB backup error: {$status}");
        }
    }

    /** Fetch vireo_stats_t (LP64 64-bit Linux layout, 240 bytes). */
    public function stats(): array
    {
        [$status, $extra] = $this->rpc(self::OP_STATS, '');
        if ($status !== 0) {
            throw new RuntimeException("VireoDB stats error: {$status}");
        }
        if (strlen($extra) !== 240) {
            throw new RuntimeException('Unexpected vireo_stats_t size: ' . strlen($extra));
        }
        return unpack(
            'Pwrite_count/Pwrite_bytes/Pwrite_failures/Pbatch_commits/Pfsync_count/' .
            'Pquery_count/Pquery_total_us/Pscanned_records/' .
            'Pcache_hits/Pcache_misses/Pcache_bytes_used/' .
            'Vpartition_count/Vactive_partitions/Vsealed_partitions/' .
            'Varchived_partitions/Vpending_delete_partitions/x4/' .
            'Ptotal_data_bytes/Ptotal_archive_bytes/Pdisk_free_bytes/' .
            'Pwal_bytes/Pwal_recovery_count/Pcorrupt_records/Pclock_rollback_warnings/' .
            'Pmemory_used_bytes/Pmemory_peak_bytes/Pmemory_limit_bytes/' .
            'Vopen_fds/Vopen_fd_limit/' .
            'Pmaint_runs/Pmaint_deleted_partitions/Pmaint_archived_partitions/' .
            'Plast_seq/lread_only_degraded',
            $extra
        );
    }

    /** Fetch vireo_health_t (284 bytes). */
    public function health(): array
    {
        [$status, $extra] = $this->rpc(self::OP_HEALTH, '');
        if ($status !== 0) {
            throw new RuntimeException("VireoDB health error: {$status}");
        }
        if (strlen($extra) !== 284) {
            throw new RuntimeException('Unexpected vireo_health_t size: ' . strlen($extra));
        }
        $h = unpack(
            'lstatus/lread_only/ldegraded_disk_full/ldegraded_corrupt/' .
            'ldegraded_clock_rollback/ldegraded_index/llock_supported',
            $extra
        );
        $rawDetail = substr($extra, 28, 256);
        $nul = strpos($rawDetail, "\0");
        $h['detail'] = $nul === false ? $rawDetail : substr($rawDetail, 0, $nul);
        return $h;
    }

    private static function packQuery(array $f, bool $includeKv): string
    {
        $flags = 0;
        if (isset($f['start_ts_ms'])) $flags |= self::QF_HAS_START_TS;
        if (isset($f['end_ts_ms'])) $flags |= self::QF_HAS_END_TS;
        if (isset($f['event_type'])) $flags |= self::QF_HAS_EVENT_TYPE;
        if (isset($f['min_level'])) $flags |= self::QF_HAS_MIN_LEVEL;
        if (isset($f['max_level'])) $flags |= self::QF_HAS_MAX_LEVEL;
        if (isset($f['kv_eq_str'])) $flags |= self::QF_KV_HAS_EQ_STR;
        if (isset($f['kv_min_i64'])) $flags |= self::QF_KV_HAS_MIN_I64;
        if (isset($f['kv_max_i64'])) $flags |= self::QF_KV_HAS_MAX_I64;
        if (!empty($f['include_archived'])) $flags |= self::QF_INCLUDE_ARCHIVED;
        if (!empty($f['use_cursor'])) $flags |= self::QF_USE_CURSOR;
        if ($includeKv) $flags |= self::QF_INCLUDE_KV;

        $body = pack(
            'VqqVVCCCCqqQVPPPV',
            $flags,
            (int)($f['start_ts_ms'] ?? 0),
            (int)($f['end_ts_ms'] ?? 0),
            (int)($f['event_type'] ?? 0),
            (int)($f['level_mask'] ?? 0),
            (int)($f['min_level'] ?? 0) & 0xFF,
            (int)($f['max_level'] ?? 0) & 0xFF,
            (int)($f['order'] ?? self::SORT_ASC) & 0xFF,
            0,
            (int)($f['kv_min_i64'] ?? 0),
            (int)($f['kv_max_i64'] ?? 0),
            (int)($f['offset'] ?? 0),
            (int)($f['limit'] ?? 0),
            (int)($f['cursor_part_id'] ?? 0),
            (int)($f['cursor_offset'] ?? 0),
            (int)($f['cursor_seq'] ?? 0),
            0
        );
        foreach (self::QUERY_STRS as $name) {
            $body .= self::packStr($f[$name] ?? null);
        }
        return $body;
    }

    private const IDEMPOTENT_OPS = [
        self::OP_PING, self::OP_QUERY_RECENT, self::OP_STATS, self::OP_HEALTH,
        self::OP_QUERY, self::OP_AGGREGATE, self::OP_STATE_GET, self::OP_STATE_LIST,
        self::OP_FLUSH, self::OP_MAINT,
    ];

    private const SLOW_OPS = [
        self::OP_FLUSH, self::OP_MAINT, self::OP_STATE_COMPACT, self::OP_BACKUP,
    ];

    private function rpc(int $opcode, string $body): array
    {
        $len = strlen($body);
        $crc = $len > 0 ? (crc32($body) & 0xFFFFFFFF) : 0;
        $frame = pack('VvvVV', self::MAGIC, self::VERSION, $opcode, $len, $crc) . $body;
        $effTimeout = in_array($opcode, self::SLOW_OPS, true) ? max($this->timeout, 30.0) : $this->timeout;
        $effSec = (int)$effTimeout;
        $effUsec = (int)(($effTimeout - $effSec) * 1000000);

        if ($this->keepAlive) {
            $canRetry = in_array($opcode, self::IDEMPOTENT_OPS, true);
            for ($attempt = 0; $attempt < 2; $attempt++) {
                $this->open();
                $fp = $this->fp;
                try {
                    if ($effTimeout !== $this->timeout) {
                        stream_set_timeout($fp, $effSec, $effUsec);
                    }
                    self::writeAll($fp, $frame);
                    $repHdr = self::readExact($fp, 16);
                    $hdr = unpack('Vmagic/vver/vop/Vlen/Vcrc', $repHdr);
                    if ($hdr['magic'] !== self::MAGIC || $hdr['ver'] !== self::VERSION || $hdr['op'] !== $opcode) {
                        throw new RuntimeException('Invalid VIPC response header');
                    }
                    $repBody = $hdr['len'] > 0 ? self::readExact($fp, $hdr['len']) : '';
                    if ($hdr['len'] > 0 && ((crc32($repBody) & 0xFFFFFFFF) !== $hdr['crc'])) {
                        throw new RuntimeException('VIPC response CRC32 mismatch');
                    }
                    if ($effTimeout !== $this->timeout) {
                        $sec = (int)$this->timeout;
                        $usec = (int)(($this->timeout - $sec) * 1000000);
                        stream_set_timeout($fp, $sec, $usec);
                    }
                    break;
                } catch (Throwable $e) {
                    $this->close();
                    $isStale = $e instanceof RuntimeException && (
                        strpos($e->getMessage(), 'Unexpected EOF') !== false ||
                        strpos($e->getMessage(), 'Failed to send') !== false
                    );
                    if (!$canRetry || !$isStale || $attempt === 1) {
                        throw $e;
                    }
                }
            }
        } else {
            $fp = @stream_socket_client('unix://' . $this->socketPath, $errno, $errstr, $effTimeout);
            if ($fp === false) {
                throw new RuntimeException("Cannot connect to {$this->socketPath}: {$errstr} ({$errno})");
            }
            stream_set_timeout($fp, $effSec, $effUsec);

            try {
                self::writeAll($fp, $frame);
                $repHdr = self::readExact($fp, 16);
                $hdr = unpack('Vmagic/vver/vop/Vlen/Vcrc', $repHdr);
                if ($hdr['magic'] !== self::MAGIC || $hdr['ver'] !== self::VERSION || $hdr['op'] !== $opcode) {
                    throw new RuntimeException('Invalid VIPC response header');
                }
                $repBody = $hdr['len'] > 0 ? self::readExact($fp, $hdr['len']) : '';
                if ($hdr['len'] > 0 && ((crc32($repBody) & 0xFFFFFFFF) !== $hdr['crc'])) {
                    throw new RuntimeException('VIPC response CRC32 mismatch');
                }
            } finally {
                fclose($fp);
            }
        }

        if (strlen($repBody) < 4) {
            throw new RuntimeException('VIPC response missing status code');
        }
        $status = unpack('lstatus', $repBody, 0)['status'];
        return [$status, substr($repBody, 4)];
    }

    private static function unpackExtRows(string $buf, int $off): array
    {
        $hdr = unpack(
            'Vcount/Pscanned/Ppruned/Pskipped/Vhas_more/Pnext_part_id/Pnext_offset/Pnext_seq/Psnapshot_seq/Vresv',
            $buf,
            $off
        );
        $off += 68;
        $hasKv = ($hdr['resv'] & self::ER_FLAG_HAS_KV) !== 0;
        $rows = [];
        for ($i = 0; $i < $hdr['count']; $i++) {
            $r = unpack('Pseq/qts_ms/Clevel/Vevent_type/Pidem', $buf, $off);
            $off += 29;
            $row = [
                'seq' => $r['seq'],
                'ts_ms' => $r['ts_ms'],
                'level' => $r['level'],
                'event_type' => $r['event_type'],
                'idempotency_key' => $r['idem'],
            ];
            foreach (self::ROW_EXT_STRS as $name) {
                [$row[$name], $off] = self::unpackStr($buf, $off);
            }
            if ($hasKv) {
                $kvCount = unpack('vcnt', $buf, $off)['cnt'];
                $off += 2;
                $kvMap = [];
                for ($k = 0; $k < $kvCount; $k++) {
                    [$key, $off] = self::unpackStr($buf, $off);
                    $ktype = unpack('Ct', $buf, $off)['t'];
                    $off += 1;
                    if ($ktype === self::VAL_INT64) {
                        $val = unpack('qv', $buf, $off)['v'];
                        $off += 8;
                    } elseif ($ktype === self::VAL_UINT64) {
                        $val = unpack('Pv', $buf, $off)['v'];
                        $off += 8;
                    } elseif ($ktype === self::VAL_DOUBLE) {
                        $val = unpack('ev', $buf, $off)['v'];
                        $off += 8;
                    } elseif ($ktype === self::VAL_STRING || $ktype === self::VAL_BYTES) {
                        $dlen = unpack('Vlen', $buf, $off)['len'];
                        $off += 4;
                        if ($off + $dlen > strlen($buf)) {
                            throw new RuntimeException('Truncated kv value in VIPC payload');
                        }
                        $val = $dlen > 0 ? substr($buf, $off, $dlen) : '';
                        $off += $dlen;
                    } else {
                        throw new RuntimeException("Unknown kv value type: {$ktype}");
                    }
                    $kvMap[$key ?? ''] = $val;
                }
                $row['kv'] = $kvMap;
            }
            $rows[] = $row;
        }
        return [
            'kind' => 'rows',
            'rows' => $rows,
            'scanned_records' => $hdr['scanned'],
            'pruned_partitions' => $hdr['pruned'],
            'skipped_corrupt' => $hdr['skipped'],
            'has_more' => $hdr['has_more'] !== 0,
            'next_part_id' => $hdr['next_part_id'],
            'next_offset' => $hdr['next_offset'],
            'next_seq' => $hdr['next_seq'],
            'snapshot_seq' => $hdr['snapshot_seq'],
        ];
    }

    private static function unpackAgg(string $buf, int $off): array
    {
        $hdr = unpack('Vcount/Ptotal/Pscanned/Pskipped', $buf, $off);
        $off += 28;
        $buckets = [];
        for ($i = 0; $i < $hdr['count']; $i++) {
            $b = unpack('qbucket_ts_ms/Vevent_type/Clevel/Pcount/Pbytes', $buf, $off);
            $off += 29;
            [$key, $off] = self::unpackStr($buf, $off);
            $buckets[] = [
                'bucket_ts_ms' => $b['bucket_ts_ms'],
                'event_type' => $b['event_type'],
                'level' => $b['level'],
                'key' => $key ?? '',
                'count' => $b['count'],
                'bytes' => $b['bytes'],
            ];
        }
        return [
            'kind' => 'agg',
            'total_count' => $hdr['total'],
            'scanned_records' => $hdr['scanned'],
            'skipped_corrupt' => $hdr['skipped'],
            'buckets' => $buckets,
        ];
    }

    private static function packStr(?string $s): string
    {
        if ($s === null || $s === '') {
            return pack('V', 0);
        }
        return pack('V', strlen($s)) . $s;
    }

    private static function unpackStr(string $buf, int $off): array
    {
        $len = unpack('Vlen', $buf, $off)['len'];
        $off += 4;
        if ($off + $len > strlen($buf)) {
            throw new RuntimeException('Truncated string in VIPC payload');
        }
        if ($len === 0) {
            return [null, $off];
        }
        return [substr($buf, $off, $len), $off + $len];
    }

    private static function writeAll($fp, string $data): void
    {
        $total = strlen($data);
        $sent = 0;
        while ($sent < $total) {
            $n = fwrite($fp, substr($data, $sent));
            if ($n === false || $n === 0) {
                throw new RuntimeException('Failed to send VIPC frame');
            }
            $sent += $n;
        }
    }

    private static function readExact($fp, int $len): string
    {
        $out = '';
        while (strlen($out) < $len) {
            $chunk = fread($fp, $len - strlen($out));
            if ($chunk === false || $chunk === '') {
                throw new RuntimeException('Unexpected EOF from VireoDB IPC server');
            }
            $out .= $chunk;
        }
        return $out;
    }
}
