<?php
declare(strict_types=1);

$config = require dirname(__DIR__) . '/config/config.php';
header('X-Content-Type-Options: nosniff');
header('Referrer-Policy: same-origin');
header('X-Frame-Options: DENY');
header('Cache-Control: no-store, max-age=0');
date_default_timezone_set((string) ($config['app']['timezone'] ?? 'UTC'));

require_once dirname(__DIR__) . '/app/Auth.php';
require_once dirname(__DIR__) . '/app/FirewallReader.php';
require_once dirname(__DIR__) . '/app/Http.php';

Auth::start($config);

if (isset($_GET['logout'])) {
    Auth::logout();
    header('Location: ./');
    exit;
}

$error = '';
if ($_SERVER['REQUEST_METHOD'] === 'POST' && isset($_POST['password'])) {
    if (Auth::login((string) $_POST['password'], $config)) {
        header('Location: ./');
        exit;
    }
    $error = 'Invalid password.';
}

if (isset($_GET['api'])) {
    if (!Auth::authenticated()) {
        Http::json(['error' => 'Unauthenticated'], 401);
    }
    if ($_GET['api'] !== 'dashboard') {
        Http::json(['error' => 'Not found'], 404);
    }
    $reader = new FirewallReader($config);
    Http::json($reader->dashboard());
}

if (!Auth::authenticated()):
?>
<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Sign in · NginxShield</title><link rel="stylesheet" href="assets/style.css">
</head>
<body class="login-page">
<main class="login-card">
    <div class="brand-mark">NS</div>
    <p class="eyebrow">NGINX SECURITY MONITOR</p>
    <h1>Welcome back</h1><p class="muted">Sign in to view your firewall dashboard.</p>
    <?php if ($error !== ''): ?><div class="login-error"><?= htmlspecialchars($error, ENT_QUOTES, 'UTF-8') ?></div><?php endif; ?>
    <form method="post" autocomplete="off">
        <label for="password">Dashboard password</label>
        <input id="password" name="password" type="password" required autofocus>
        <button type="submit">Sign in <span>→</span></button>
    </form>
    <p class="login-foot">Protected local dashboard</p>
</main>
</body></html>
<?php
exit;
endif;
?>
<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="color-scheme" content="dark">
<title>NginxShield · Security Overview</title>
<link rel="stylesheet" href="assets/style.css">
<script defer src="assets/app.js"></script>
</head>
<body>
<div class="shell">
    <aside class="rail">
        <div class="brand"><div class="brand-mark">NS</div><span>NginxShield</span></div>
        <div class="rail-caption">MONITORING</div>
        <div class="nav-item active"><span class="nav-icon">◫</span> Overview</div>
        <div class="rail-bottom"><span class="pulse-dot"></span><span>Read-only console</span></div>
    </aside>
    <main class="main">
        <header class="topbar">
            <div><p class="eyebrow">SECURITY CENTER / OVERVIEW</p><h1>Firewall overview</h1></div>
            <div class="top-actions"><div id="engine-status" class="status-pill unknown"><i></i><span>Checking engine</span></div><a class="logout" href="?logout=1">Sign out ↗</a></div>
        </header>
        <section class="welcome-row">
            <div><h2>Network protection</h2><p>Live view of detected threats and automated IP protection.</p></div>
            <div class="updated">LAST UPDATED <strong id="updated-at">—</strong></div>
        </section>
        <section class="metrics">
            <article class="metric-card"><div class="metric-top"><span>Blocked IPs</span><span class="metric-symbol red">⊘</span></div><div class="metric-value" id="blocked-count">—</div><div class="metric-note">Currently active bans</div></article>
            <article class="metric-card"><div class="metric-top"><span>Traffic anomalies</span><span class="metric-symbol amber">⌁</span></div><div class="metric-value" id="anomaly-count">—</div><div class="metric-note">IPs under rate monitoring</div></article>
            <article class="metric-card"><div class="metric-top"><span>Security events</span><span class="metric-symbol blue">◷</span></div><div class="metric-value" id="event-count">—</div><div class="metric-note">Recent recorded events</div></article>
        </section>
        <section class="content-grid">
            <article class="panel blocked-panel">
                <div class="panel-heading"><div><p class="eyebrow">ACTIVE PROTECTION</p><h3>Blocked IP addresses</h3></div><span class="count-chip" id="blocked-chip">0 ACTIVE</span></div>
                <div class="table-wrap"><table><thead><tr><th>IP address</th><th>Reason</th><th>Expires at</th><th>Time remaining</th></tr></thead><tbody id="blocked-body"><tr><td colspan="4" class="empty">Loading firewall state…</td></tr></tbody></table></div>
            </article>
            <article class="panel anomaly-panel">
                <div class="panel-heading"><div><p class="eyebrow">OBSERVABILITY</p><h3>Traffic anomalies</h3></div><span class="subtle">Rate detection</span></div>
                <div id="anomaly-list" class="anomaly-list"><div class="empty">Loading…</div></div>
            </article>
            <article class="panel events-panel">
                <div class="panel-heading"><div><p class="eyebrow">AUDIT TRAIL</p><h3>Recent security events</h3></div><span class="subtle">Newest first</span></div>
                <div id="event-list" class="event-list"><div class="empty">Loading…</div></div>
            </article>
        </section>
        <footer><span>NginxShield</span><span>Dashboard data is read-only · Auto-refresh every 10 seconds</span></footer>
    </main>
</div>
<div id="toast" class="toast" role="status"></div>
</body></html>
