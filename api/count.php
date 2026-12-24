<?php
// Shared session total for all novvicki.pl sites: GET api/count.php?host=<site host>
// Returns {"sessions": N, "since": "YYYY-MM-DD"} for the site that host belongs to.
//
// N = web.sessions for the site's hosts (the host dimension), counted from the site's since date.
// Same method as build_stats() in podcast-digest: Splunk computes hourly sums with a delay
// (current hours come back empty), so full hours older than 2 hours use hourly resolution and
// the last hours minute resolution. The border is a full hour, so nothing is counted twice.
//
// Config: web.ini (see visit.php): splunk_api_token, splunk_realm, and an optional
// offset[<site host>] added to the displayed total. Results are cached for 1 minute per site
// in web-count.json next to web.ini (a zero is never cached). The token never reaches the browser.

const SITES = [
    'novvicki.pl' => ['hosts' => ['novvicki.pl', 'www.novvicki.pl'], 'since' => '2026-12-02'],
    'indie-campers.novvicki.pl' => ['hosts' => ['indie-campers.novvicki.pl'], 'since' => '2026-12-02'],
    'podcast-digest.novvicki.pl' => ['hosts' => ['podcast-digest.novvicki.pl', 'nowickit.github.io'],
        'since' => '2026-12-02'],
    'polowanie.novvicki.pl' => ['hosts' => ['polowanie.novvicki.pl'], 'since' => '2026-12-04'],
    // moved from splitit.novvicki.pl (same folder): one total for both addresses
    'splitit.appstash.pl' => ['hosts' => ['splitit.appstash.pl', 'splitit.novvicki.pl'], 'since' => '2026-12-21'],
    'merdamy.appstash.pl' => ['hosts' => ['merdamy.appstash.pl'], 'since' => '2026-12-23'],
    'appstash.pl' => ['hosts' => ['appstash.pl'], 'since' => '2026-12-24'],
    'dachowy.fun' => ['hosts' => ['dachowy.fun'], 'since' => '2026-12-24'],
];

header('Content-Type: application/json');

// pages on the other hosts read this file too
$origin = $_SERVER['HTTP_ORIGIN'] ?? '';
$allowed = [];
foreach (SITES as $site) {
    foreach ($site['hosts'] as $h) {
        $allowed[] = "https://$h";
    }
}
if (in_array($origin, $allowed, true)) {
    header("Access-Control-Allow-Origin: $origin");
}
header('Vary: Origin');

$host = strtolower((string) ($_GET['host'] ?? ''));
$key = null;
foreach (SITES as $name => $site) {
    if (in_array($host, $site['hosts'], true)) {
        $key = $name;
    }
}
if ($key === null) {
    http_response_code(400);
    echo json_encode(['error' => 'unknown host']);
    exit;
}
$site = SITES[$key];

$config_file = '';
foreach ([dirname(__DIR__, 2), dirname(__DIR__, 3), dirname(__DIR__)] as $dir) {
    if (is_readable("$dir/web.ini")) {
        $config_file = "$dir/web.ini";
        break;
    }
}
$config = $config_file !== '' ? parse_ini_file($config_file) : false;
if (!$config || empty($config['splunk_api_token'])) {
    http_response_code(503);
    echo json_encode(['error' => $config_file === '' ? 'web.ini not found'
        : ($config === false ? 'web.ini could not be parsed' : 'splunk_api_token is empty')]);
    exit;
}
header('Cache-Control: public, max-age=60');
$realm = $config['splunk_realm'] ?? 'us1';
$api = $config['api_url'] ?? "https://api.$realm.signalfx.com";
$cache_file = dirname($config_file) . '/web-count.json';
$cache = is_readable($cache_file) ? (json_decode((string) file_get_contents($cache_file), true) ?: []) : [];

$offset = (int) ($config['offset'][$key] ?? 0);
$reply = fn(int $sessions) => json_encode(['sessions' => $sessions + $offset, 'since' => $site['since']]);

if (isset($cache[$key]) && time() - $cache[$key]['t'] < 60) {
    echo $reply($cache[$key]['sessions']);
    exit;
}

// returns [ok, sum of points] for one query and window; 404 means no data in that period
function window_sum(string $api, string $token, string $query, int $begin, int $finish, int $resolution, callable $keep): array {
    if ($finish <= $begin) {
        return [true, 0];
    }
    $q = http_build_query(['query' => $query, 'startMs' => $begin, 'endMs' => $finish, 'resolution' => $resolution]);
    $ch = curl_init("$api/v1/timeserieswindow?$q");
    curl_setopt_array($ch, [
        CURLOPT_HTTPHEADER => ["X-SF-Token: $token"],
        CURLOPT_RETURNTRANSFER => true,
        CURLOPT_TIMEOUT => 15,
    ]);
    $resp = curl_exec($ch);
    $status = curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
    curl_close($ch);
    if ($status === 404) {
        return [true, 0];
    }
    if ($status < 200 || $status >= 300 || $resp === false) {
        return [false, 0];
    }
    $sum = 0;
    foreach ((json_decode($resp, true)['data'] ?? []) as $series) {
        foreach ($series as [$ts, $v]) {
            if ($keep($ts)) {
                $sum += $v ?? 0;
            }
        }
    }
    return [true, $sum];
}

$queries = [];
foreach ($site['hosts'] as $h) {
    $queries[] = "sf_metric:\"web.sessions\" AND host:\"$h\"";
}

$hour = 3600000;
$start = (int) (strtotime($site['since'] . ' 00:00:00 UTC') * 1000);
$now = (int) (microtime(true) * 1000);
$border = max($start, intdiv($now - 2 * $hour, $hour) * $hour);

$total = 0;
foreach ($queries as $query) {
    [$ok1, $old] = window_sum($api, $config['splunk_api_token'], $query, $start, $border, $hour, fn($ts) => $ts < $border);
    [$ok2, $recent] = window_sum($api, $config['splunk_api_token'], $query, $border, $now, 60000, fn($ts) => $ts >= $border);
    if (!$ok1 || !$ok2) {
        // Splunk unavailable: serve the last known value if there is one
        if (isset($cache[$key])) {
            echo $reply($cache[$key]['sessions']);
        } else {
            http_response_code(502);
            echo '{}';
        }
        exit;
    }
    $total += $old + $recent;
}

$sessions = (int) round($total);
if ($sessions > 0) {
    // re-read just before writing so parallel requests for other sites are not overwritten
    $fresh = is_readable($cache_file) ? (json_decode((string) file_get_contents($cache_file), true) ?: []) : [];
    $fresh[$key] = ['sessions' => $sessions, 't' => time()];
    @file_put_contents($cache_file, json_encode($fresh), LOCK_EX);
}
echo $reply($sessions);
