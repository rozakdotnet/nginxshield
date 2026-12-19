<?php

declare(strict_types=1);

/*
 * Nginxshield firewall engine.
 * Processes new Nginx access-log records only. Does not store raw URLs.
 */

/*
 * Nginx Firewall + Anti-DDoS base (not fully yet)
 *
 * Features:
 * - Consecutive HTTP error detection
 * - Request-rate detection (10s / 60s)
 * - IP whitelist
 * - Temporary IP blocking
 * - Security reasons and evidence for the NginxShield dashboard
 * - JSON security event history
 * - visit hmlab.id for new updates
 *
 * No raw traffic or URL history is stored.
 */

$config = require dirname(__DIR__) . '/config/config.php';

$logFile       = $config['paths']['nginx_access_log'];
$stateFile     = $config['paths']['state_json'];
$denyFile      = $config['paths']['nginx_deny_include'];
$whitelistFile = $config['paths']['ip_whitelist'];
$eventFile     = $config['paths']['security_events'];
$trafficAutoBlock = (bool) $config['detection']['traffic_auto_block'];
$threshold10s = (int) $config['detection']['threshold_10s'];
$threshold60s = (int) $config['detection']['threshold_60s'];
$errorThreshold = (int) $config['detection']['error_threshold'];
$errorWindow = (int) $config['detection']['error_window'];
$banDuration = (int) $config['detection']['ban_duration'];
$rateWindow = (int) $config['detection']['rate_window'];
$alertCooldown = (int) $config['detection']['alert_cooldown'];

/*
 * Prevent overlapping executions.
 */
$lock = fopen($config['paths']['engine_lock'], 'c');

if (!$lock || !flock($lock, LOCK_EX | LOCK_NB)) {
    exit;
}

if (!is_file($logFile) || !is_readable($logFile)) {
    exit;
}

/*
 * Write security event as JSON Lines.
 */
$securityEventCount = (int) ($state['security_event_count'] ?? 0);

/*
 * Initialize counter for existing installations.
 */
if (!isset($state['security_event_count'])) {
    $securityEventCount = 0;

    if (is_file($eventFile)) {
        $lines = file($eventFile, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES);

        foreach ($lines ?: [] as $line) {
            if (is_array(json_decode($line, true))) {
                $securityEventCount++;
            }
        }
    }
}

/*
 * Write security event and increment cumulative counter.
 */
$writeEvent = static function (array $event) use (
    $eventFile,
    &$securityEventCount
): void {
    $written = file_put_contents(
        $eventFile,
        json_encode($event, JSON_UNESCAPED_SLASHES) . PHP_EOL,
        FILE_APPEND | LOCK_EX
    );

    if ($written !== false) {
        $securityEventCount++;
    }
};

/*
 * Read log metadata.
 */
clearstatcache(true, $logFile);

$inode = fileinode($logFile);
$size = filesize($logFile);

if ($inode === false || $size === false) {
    exit;
}

/*
 * Load existing state.
 */
$state = [];

if (is_file($stateFile)) {
    $decoded = json_decode(
        (string) file_get_contents($stateFile),
        true
    );

    if (is_array($decoded)) {
        $state = $decoded;
    }
}

/*
 * First run: start from new requests only.
 */
if (!isset($state['inode'], $state['offset'])) {
    $state = [
        'inode' => $inode,
        'offset' => $size,
        'counts' => [],
        'rate' => [],
        'blocked' => [],
        'reasons' => [],
        'alerts' => [],
        '_meta' => ['last_run' => time(), 'engine' => 'nginxshield'],
    ];

    file_put_contents(
        $stateFile,
        json_encode($state, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES),
        LOCK_EX
    );

    exit;
}

/*
 * Handle log rotation or truncation.
 */
if ($state['inode'] !== $inode || $size < $state['offset']) {
    $state['inode'] = $inode;
    $state['offset'] = 0;
}

/*
 * Load state components.
 * Legacy traffic data is intentionally ignored.
 */
$counts  = $state['counts'] ?? [];
$rate    = $state['rate'] ?? [];
$blocked = $state['blocked'] ?? [];
$reasons = $state['reasons'] ?? [];
$alerts  = $state['alerts'] ?? [];

$now = time();

/*
 * Load whitelist.
 */
$whitelist = [];

if (is_file($whitelistFile)) {
    foreach (
        file($whitelistFile, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES) as $item
    ) {
        $item = trim(explode('#', $item, 2)[0]);

        if (filter_var($item, FILTER_VALIDATE_IP)) {
            $whitelist[$item] = true;
        }
    }
}

/*
 * Whitelist always overrides automatic blocking.
 */
foreach ($whitelist as $ip => $_) {
    unset(
        $blocked[$ip],
        $counts[$ip],
        $rate[$ip],
        $reasons[$ip],
        $alerts[$ip]
    );
}

/*
 * Remove expired bans.
 */
foreach ($blocked as $ip => $expires) {
    if ((int) $expires <= $now) {
        unset($blocked[$ip], $reasons[$ip]);
    }
}

/*
 * Open access log.
 */
$fp = fopen($logFile, 'rb');

if (!$fp) {
    exit;
}

fseek($fp, (int) $state['offset']);

/*
 * Process new access log entries.
 */
while (($line = fgets($fp)) !== false) {
    if (!preg_match(
        '/^(\S+)\s+\S+\s+\S+\s+\[([^\]]+)\]\s+"[^"]*"\s+(\d{3})\b/',
        $line,
        $match
    )) {
        continue;
    }

    $ip = $match[1];
    $status = (int) $match[3];

    if (!filter_var($ip, FILTER_VALIDATE_IP)) {
        continue;
    }

    /*
     * Ignore private, reserved and whitelisted IPs.
     */
    if (
        !filter_var(
            $ip,
            FILTER_VALIDATE_IP,
            FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE
        )
        || isset($whitelist[$ip])
    ) {
        continue;
    }

    /*
     * Already blocked.
     */
    if (isset($blocked[$ip])) {
        continue;
    }

    /*
     * Parse access log timestamp.
     */
    $date = DateTime::createFromFormat(
        'd/M/Y:H:i:s O',
        $match[2]
    );

    if (!$date) {
        continue;
    }

    $eventTime = $date->getTimestamp();

    /*
     * 1. HTTP ERROR DETECTION
     *
     * Preserve original consecutive-error behavior.
     */
    if (($status >= 400 && $status <= 499) || $status === 444) {
        $previous = $counts[$ip] ?? [
            'count' => 0,
            'last' => 0,
        ];

        if (
            $eventTime < (int) $previous['last']
            || ($eventTime - (int) $previous['last']) > $errorWindow
        ) {
            $previous['count'] = 0;
        }

        $previous['count']++;
        $previous['last'] = $eventTime;

        if ($previous['count'] >= $errorThreshold) {
            $blocked[$ip] = $now + $banDuration;

            $reasons[$ip] = [
                'category' => 'http_error',
                'reason' => ['consecutive_http_errors'],
                'action' => 'blocked',
                'detected_at' => date('c', $eventTime),
                'evidence' => [
                    'consecutive_errors' => $previous['count'],
                    'last_status' => $status,
                    'threshold' => $errorThreshold,
                    'window_seconds' => $errorWindow,
                ],
            ];

            $writeEvent([
                'time' => date('c', $now),
                'event' => 'http_error_block',
                'ip' => $ip,
                'reason' => ['consecutive_http_errors'],
                'evidence' => [
                    'consecutive_errors' => $previous['count'],
                    'last_status' => $status,
                ],
                'action' => 'blocked',
            ]);

            unset($counts[$ip], $rate[$ip]);
        } else {
            $counts[$ip] = $previous;
        }
    } else {
        /*
         * Any non-error response resets consecutive error count.
         */
        unset($counts[$ip]);
    }

    if (isset($blocked[$ip])) {
        continue;
    }

    /*
     * 2. REQUEST RATE COUNTER
     *
     * Store aggregated requests per second.
     * No individual request or URL is stored.
     */
    $rate[$ip] ??= [
        'buckets' => [],
    ];

    $rate[$ip]['buckets'] ??= [];

    /*
     * Use log timestamp as the aggregation bucket.
     */
    $bucket = (string) $eventTime;

    $rate[$ip]['buckets'][$bucket] =
        ($rate[$ip]['buckets'][$bucket] ?? 0) + 1;
}

/*
 * Save current log position.
 */
$offset = ftell($fp);
fclose($fp);

/*
 * 3. REQUEST RATE ANALYSIS
 */
foreach ($rate as $ip => $data) {
    if (isset($blocked[$ip])) {
        unset($rate[$ip]);
        continue;
    }

    if (isset($whitelist[$ip])) {
        unset($rate[$ip], $alerts[$ip], $reasons[$ip]);
        continue;
    }

    $buckets = $data['buckets'] ?? [];

    $count10 = 0;
    $count60 = 0;

    /*
     * Remove expired buckets and calculate counters.
     */
    foreach ($buckets as $timestamp => $count) {
        $timestamp = (int) $timestamp;

        if ($timestamp < $now - $rateWindow) {
            unset($buckets[$timestamp]);
            continue;
        }

        $count = (int) $count;

        if ($timestamp >= $now - 10) {
            $count10 += $count;
        }

        $count60 += $count;
    }

    if (!$buckets) {
        unset($rate[$ip]);
        continue;
    }

    $rate[$ip] = [
        'buckets' => $buckets,
    ];

    /*
     * Determine traffic anomaly.
     */
    $reasonList = [];

    if ($count10 >= $threshold10s) {
        $reasonList[] = 'request_rate_10s';
    }

    if ($count60 >= $threshold60s) {
        $reasonList[] = 'request_rate_60s';
    }

    if (!$reasonList) {
        continue;
    }

    /*
     * Determine action.
     */
    $action = $trafficAutoBlock ? 'blocked' : 'monitor';

    $reasons[$ip] = [
        'category' => 'traffic_anomaly',
        'reason' => $reasonList,
        'action' => $action,
        'detected_at' => date('c', $now),
        'evidence' => [
            'requests_10s' => $count10,
            'requests_60s' => $count60,
            'threshold_10s' => $threshold10s,
            'threshold_60s' => $threshold60s,
        ],
    ];

    /*
     * Log only once per cooldown period.
     */
    $lastAlert = (int) ($alerts[$ip] ?? 0);

    if (($now - $lastAlert) >= $alertCooldown) {
        $writeEvent([
            'time' => date('c', $now),
            'event' => 'traffic_anomaly',
            'ip' => $ip,
            'reason' => $reasonList,
            'evidence' => [
                'requests_10s' => $count10,
                'requests_60s' => $count60,
                'threshold_10s' => $threshold10s,
                'threshold_60s' => $threshold60s,
            ],
            'action' => $action,
        ]);

        $alerts[$ip] = $now;
    }

    /*
     * Automatic traffic blocking.
     * Disabled by default.
     */
    if ($trafficAutoBlock) {
        $blocked[$ip] = $now + $banDuration;
        unset($counts[$ip], $rate[$ip]);
    }
}

/*
 * 4. CLEANUP
 */

/* Remove idle HTTP error counters. */
foreach ($counts as $ip => $data) {
    if (($now - (int) $data['last']) > $errorWindow) {
        unset($counts[$ip]);
    }
}

/* Remove expired alert cooldown records. */
foreach ($alerts as $ip => $timestamp) {
    if (($now - (int) $timestamp) > 600) {
        unset($alerts[$ip]);
    }
}

/*
 * Keep monitoring reasons for 24 hours.
 * Blocked IP reasons remain until the ban expires.
 */
foreach ($reasons as $ip => $reason) {
    if (isset($blocked[$ip])) {
        continue;
    }

    $detectedAt = strtotime(
        (string) ($reason['detected_at'] ?? '')
    );

    if ($detectedAt === false || ($now - $detectedAt) > 86400) {
        unset($reasons[$ip]);
    }
}

/*
 * 5. GENERATE NGINX DENY LIST
 */
ksort($blocked);

$content = "# Automatically managed by NginxShield\n";

foreach ($blocked as $ip => $expires) {
    $content .= "deny {$ip};\n";
}

$oldContent = is_file($denyFile)
    ? (string) file_get_contents($denyFile)
    : '';

if ($content !== $oldContent) {
    $tmpFile = $denyFile . '.tmp';

    if (file_put_contents($tmpFile, $content, LOCK_EX) !== false
        && rename($tmpFile, $denyFile)) {

        exec('/usr/sbin/nginx -t 2>&1', $testOutput, $testCode);

        if ($testCode === 0) {
            exec('/bin/systemctl reload nginx 2>&1', $reloadOutput, $reloadCode);

            if ($reloadCode !== 0) {
                file_put_contents($denyFile, $oldContent, LOCK_EX);

                exec('/usr/sbin/nginx -t 2>&1', $rollbackTest, $rollbackCode);

                if ($rollbackCode === 0) {
                    exec('/bin/systemctl reload nginx 2>&1');
                }
            }
        } else {
            file_put_contents($denyFile, $oldContent, LOCK_EX);
        }
    }
}

/*
 * 6. SAVE SECURITY STATE
 *
 * Legacy traffic field is intentionally removed.
 */
$state = [
    'inode' => $inode,
    'offset' => $offset,
    'counts' => $counts,
    'rate' => $rate,
    'blocked' => $blocked,
    'reasons' => $reasons,
    'alerts' => $alerts,
    'security_event_count' => $securityEventCount,
    '_meta' => ['last_run' => $now, 'engine' => 'nginxshield'],
];

$json = json_encode(
    $state,
    JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES
);

if ($json !== false) {
    $stateTmp = $stateFile . '.tmp';

    if (file_put_contents($stateTmp, $json, LOCK_EX) !== false) {
        rename($stateTmp, $stateFile);
    }
}
