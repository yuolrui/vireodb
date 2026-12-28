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
    private const OP_SQL = 8;
    private const OP_SQL_EX = 9;

    private const ER_FLAG_HAS_KV = 1;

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

    private function rpc(int $opcode, string $body): array
    {
        $len = strlen($body);
        $crc = $len > 0 ? (crc32($body) & 0xFFFFFFFF) : 0;
        $frame = pack('VvvVV', self::MAGIC, self::VERSION, $opcode, $len, $crc) . $body;

        if ($this->keepAlive) {
            $this->open();
            $fp = $this->fp;
            try {
                self::writeAll($fp, $frame);
                $repHdr = self::readExact($fp, 16);
                $hdr = unpack('Vmagic/vver/vop/Vlen/Vcrc', $repHdr);
                if ($hdr['magic'] !== self::MAGIC || $hdr['ver'] !== self::VERSION) {
                    throw new RuntimeException('Invalid VIPC response header');
                }
                $repBody = $hdr['len'] > 0 ? self::readExact($fp, $hdr['len']) : '';
                if ($hdr['len'] > 0 && ((crc32($repBody) & 0xFFFFFFFF) !== $hdr['crc'])) {
                    throw new RuntimeException('VIPC response CRC32 mismatch');
                }
            } catch (Throwable $e) {
                $this->close();
                throw $e;
            }
        } else {
            $fp = @stream_socket_client('unix://' . $this->socketPath, $errno, $errstr, $this->timeout);
            if ($fp === false) {
                throw new RuntimeException("Cannot connect to {$this->socketPath}: {$errstr} ({$errno})");
            }
            $sec = (int)$this->timeout;
            $usec = (int)(($this->timeout - $sec) * 1000000);
            stream_set_timeout($fp, $sec, $usec);

            try {
                self::writeAll($fp, $frame);
                $repHdr = self::readExact($fp, 16);
                $hdr = unpack('Vmagic/vver/vop/Vlen/Vcrc', $repHdr);
                if ($hdr['magic'] !== self::MAGIC || $hdr['ver'] !== self::VERSION) {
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
