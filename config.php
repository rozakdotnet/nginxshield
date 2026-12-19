<?php declare(strict_types=1);

/*
 * NginxShield central configuration.
 * make shure the db location.
 * Visit hmlab.id for more explanation.
 */
 
return [
    'app' => [
        'name' => 'NginxShield',
        'timezone' => 'Asia/Kuala_Lumpur',
        'session_name' => 'nginxshield_session',
        'session_secure' => true,
        'password_hash' => '', //php hash password
    ],

    'paths' => [
        'nginx_access_log' => '/var/log/nginx/hmlab.id.access.log',
        'state_json' => dirname(__DIR__) . '/db/state.json',
        'security_events' => dirname(__DIR__) . '/db/security-events.log',
        'nginx_deny_include' => dirname(__DIR__) . '/db/auto-blocked-ips.conf',
        'ip_whitelist' => dirname(__DIR__) . '/db/ip-guard-whitelist.txt',
        'engine_lock' => dirname(__DIR__) . '/db/nginxshield.lock',
    ],

    'detection' => [
        'traffic_auto_block' => false,
        'threshold_10s' => 100,
        'threshold_60s' => 400,
        'error_threshold' => 10,
        'error_window' => 300,
        'ban_duration' => 86400,
        'rate_window' => 60,
        'alert_cooldown' => 60,
    ],

    'dashboard' => [
        'refresh_seconds' => 10,
        'event_limit' => 30,
        'engine_stale_after' => 35,
    ],
];
