<?php

declare(strict_types=1);

final class FirewallReader
{
    public function __construct(private readonly array $config)
    {
    }
    public function dashboard(): array
    {
        $paths = $this->config['paths'];
        $state = $this->readJson((string) $paths['state_json']);
        $now = time();
        $blocked = [];
        foreach (($state['blocked'] ?? []) as $ip => $expires) {
            $expires = (int) $expires;
            if ($expires > $now && filter_var((string) $ip, FILTER_VALIDATE_IP)) {
                $reason = $state['reasons'][$ip] ?? [];
                $blocked[] = [
                    'ip' => (string) $ip,
                    'reason' => $this->reasonLabel($reason),
                    'expires_at' => date(DATE_ATOM, $expires),
                    'expires_timestamp' => $expires,
                    'remaining_seconds' => $expires - $now,
                ];
            }
        }
        usort($blocked, static fn (array $a, array $b): int => $a['expires_timestamp'] <=> $b['expires_timestamp']);

        $anomalies = [];
        foreach (($state['reasons'] ?? []) as $ip => $reason) {
            if (($reason['category'] ?? '') === 'traffic_anomaly') {
                $anomalies[] = [
                    'ip' => (string) $ip,
                    'reason' => $this->reasonLabel($reason),
                    'action' => (string) ($reason['action'] ?? 'monitor'),
                    'detected_at' => (string) ($reason['detected_at'] ?? ''),
                    'evidence' => $reason['evidence'] ?? new stdClass(),
                ];
            }
        }

        $events = $this->readEvents((string) $paths['security_events']);
        $lastRun = (int) ($state['_meta']['last_run'] ?? 0);
        $staleAfter = (int) ($this->config['dashboard']['engine_stale_after'] ?? 35);

        return [
            'status' => [
                'engine' => ($lastRun > 0 && ($now - $lastRun) <= $staleAfter) ? 'active' : 'inactive',
                'last_run' => $lastRun > 0 ? date(DATE_ATOM, $lastRun) : null,
                'seconds_since_run' => $lastRun > 0 ? max(0, $now - $lastRun) : null,
            ],
            'summary' => [
                'blocked_ips' => count($blocked),
                'traffic_anomalies' => count($anomalies),
                'security_events' => (int) ($state['security_event_count'] ?? count($events)),
            ],
            'blocked' => $blocked,
            'anomalies' => $anomalies,
            'events' => $events,
            'updated_at' => date(DATE_ATOM),
        ];
    }

    private function readJson(string $path): array
    {
        if (!is_file($path) || !is_readable($path)) {
            return [];
        }
        $data = json_decode((string) file_get_contents($path), true);
        return is_array($data) ? $data : [];
    }

    private function readEvents(string $path): array
    {
        if (!is_file($path) || !is_readable($path)) {
            return [];
        }
        $lines = file($path, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES);
        if (!is_array($lines)) {
            return [];
        }
        $limit = max(1, (int) ($this->config['dashboard']['event_limit'] ?? 30));
        $events = [];
        foreach (array_slice(array_reverse($lines), 0, $limit) as $line) {
            $event = json_decode($line, true);
            if (is_array($event)) {
                $events[] = $event;
            }
        }
        return $events;
    }

    private function reasonLabel(array $reason): string
    {
        $labels = [
            'consecutive_http_errors' => 'Consecutive HTTP errors',
            'request_rate_10s' => 'High request rate (10s)',
            'request_rate_60s' => 'High request rate (60s)',
        ];
        $items = $reason['reason'] ?? [];
        if (!is_array($items)) {
            $items = [$items];
        }
        $names = array_map(static fn ($item): string => $labels[(string) $item] ?? (string) $item, $items);
        return $names ? implode(', ', $names) : 'Reason unavailable';
    }
}
