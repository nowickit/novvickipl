<?php
// Clicks on Samo Sedno episode links (mail, site, Facebook, RSS). Called as
//   https://podcast-digest.novvicki.pl/o/<id>?t=<seconds>&s=<source>&k=<kind>   (o.php in the site repo)
// or directly as https://novvicki.pl/api/click.php?v=<id>&t=...
//
// It only ever redirects to https://youtu.be/<id>?t=<seconds>: the id must be 11 characters of
// [A-Za-z0-9_-], so the link cannot be turned into a redirect to any other site (no open redirect).
// The redirect goes out first (fastcgi_finish_request), counting happens after it: the person
// clicking never waits for Splunk.
//
// Splunk Observability Cloud (same token and conventions as visit.php):
//   web.clicks           counter, +1 per click by a person; dimensions host, source, kind, device, country
//   event web.click      details per click: episode id, start second, referrer, browser, city, network,
//                        visitor_hash (daily HMAC, as in visit.php). Skipped with Do Not Track / GPC.
//   web.click_scanners   counter, link previews (Facebook, messengers), mail and security link
//                        checkers, cloud networks; dimensions host, source, reason. Never in web.clicks.
//   web.rate_limited     counter, reason=clicks, the first time an address goes over LIMIT_CLICKS in an hour
//
// IP address: used during the request (country, network owner, hourly limit) and never stored or sent.
// Config: web.ini in the hosting home directory, outside the web root and the repository.

const LIMIT_CLICKS = 60;     // counted clicks per IP address per hour; more still redirect, uncounted
const LIMIT_KEYS = 20000;
// fb = post FB ze zdjęciem (grafika), fbl = post FB z linkiem (podgląd z YouTube): test A/B od 17.12.2026
const SOURCES = ['mail', 'fb', 'fbl', 'site', 'rss', 'x'];
const KINDS = ['start', 'answer', 'thumb', 'moment', 'video'];
// same list as visit.php: networks of mail/security link checkers and cloud hosts, not people
const SCANNER_NETWORKS = '/OpenDNS|Microsoft|Google|Amazon|Proofpoint|Mimecast|Barracuda|Palo Alto|'
    . 'Forcepoint|Fortinet|Trend ?Micro|Sophos|Kaspersky|Symantec|Broadcom|McAfee|Trellix|Check ?Point|'
    . 'DigitalOcean|Hetzner|Linode|Vultr|Choopa|Constant Company|Oracle|Alibaba|Tencent|Censys|Contabo|'
    . 'Nazwa\\.pl|home\\.pl|LH\\.pl|cyber_?Folks|Atman|Beyond\\.pl|OVH|Scaleway|Hostinger|IONOS|netcup|'
    . 'Facebook|Meta Platforms|LeaseWeb|intercolo/i';
const BOT_UA = '/bot|crawl|spider|slurp|preview|facebookexternalhit|facebookcatalog|meta-externalagent|'
    . 'whatsapp|telegram|discord|slack|skype|headless|lighthouse|python|curl|wget|httpclient|go-http|'
    . 'okhttp|java\/|libwww|scanner|monitor|validator/i';

// ---------- redirect first ----------

$id = (string) ($_GET['v'] ?? '');
$t = (int) ($_GET['t'] ?? 0);
$t = $t > 0 && $t < 86400 ? $t : 0;
$valid = preg_match('/^[A-Za-z0-9_-]{11}$/', $id) === 1;
$target = $valid ? "https://youtu.be/$id" . ($t ? "?t=$t" : '') : 'https://podcast-digest.novvicki.pl/';

header('Cache-Control: no-store');
header('X-Robots-Tag: noindex');
header('Referrer-Policy: no-referrer');
header("Location: $target", true, 302);
header('Content-Length: 0');
if (function_exists('fastcgi_finish_request')) {
    fastcgi_finish_request();
} else {
    ignore_user_abort(true);
    flush();
}
if (!$valid || $_SERVER['REQUEST_METHOD'] !== 'GET') {
    exit;  // HEAD requests are link checkers; invalid ids are not clicks
}

// ---------- config ----------

$config = [];
$config_dir = '';
foreach ([dirname(__DIR__, 2), dirname(__DIR__, 3), dirname(__DIR__)] as $dir) {
    if (is_readable("$dir/web.ini")) {
        $config = parse_ini_file("$dir/web.ini") ?: [];
        $config_dir = $dir;
        break;
    }
}
if (empty($config['splunk_ingest_token'])) {
    exit;
}
$token = $config['splunk_ingest_token'];
$ingest = $config['ingest_url'] ?? 'https://ingest.' . ($config['splunk_realm'] ?? 'us1') . '.signalfx.com';

function post(string $url, string $token, array $body): int {
    $ch = curl_init($url);
    curl_setopt_array($ch, [
        CURLOPT_POST => true,
        CURLOPT_POSTFIELDS => json_encode($body),
        CURLOPT_HTTPHEADER => ['Content-Type: application/json', "X-SF-Token: $token"],
        CURLOPT_RETURNTRANSFER => true,
        CURLOPT_TIMEOUT => 5,
    ]);
    curl_exec($ch);
    $status = curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
    curl_close($ch);
    return $status;
}

function first_match(string $text, array $rules, string $fallback): string {
    foreach ($rules as $pattern => $name) {
        if (preg_match($pattern, $text)) {
            return $name;
        }
    }
    return $fallback;
}

$host = 'podcast-digest.novvicki.pl';
$source = in_array($_GET['s'] ?? '', SOURCES, true) ? $_GET['s'] : 'other';
$kind = in_array($_GET['k'] ?? '', KINDS, true) ? $_GET['k'] : 'start';
$ua = $_SERVER['HTTP_USER_AGENT'] ?? '';
$ip = $_SERVER['REMOTE_ADDR'] ?? '';

// ---------- IP address: country and network owner (never kept) ----------

$geo = [];
$geo_dir = $config['geo_dir'] ?? "$config_dir/geo";
if ($ip !== '' && is_readable("$geo_dir/dbip-city-lite.mmdb")) {
    try {
        foreach (['Reader/Decoder', 'Reader/InvalidDatabaseException', 'Reader/Metadata', 'Reader/Util', 'Reader'] as $f) {
            require_once __DIR__ . "/lib/MaxMind/Db/$f.php";
        }
        $db = new MaxMind\Db\Reader("$geo_dir/dbip-city-lite.mmdb");
        $c = $db->get($ip) ?? [];
        $db->close();
        $geo = ['country' => $c['country']['iso_code'] ?? '', 'city' => $c['city']['names']['en'] ?? ''];
        if (is_readable("$geo_dir/dbip-asn-lite.mmdb")) {
            $db = new MaxMind\Db\Reader("$geo_dir/dbip-asn-lite.mmdb");
            $a = $db->get($ip) ?? [];
            $db->close();
            $geo['network'] = $a['autonomous_system_organization'] ?? '';
        }
    } catch (Throwable $e) {
        $geo = [];
    }
}
$country = preg_match('/^[A-Z]{2}$/', $geo['country'] ?? '') ? $geo['country'] : 'other';

// ---------- previews and scanners: reported apart, never counted as clicks ----------

$scanner = '';
if ($ua === '' || preg_match(BOT_UA, $ua)) {
    $scanner = 'bot';
} elseif (($geo['network'] ?? '') !== '' && preg_match(SCANNER_NETWORKS, $geo['network'])) {
    $scanner = 'network';
}
if ($scanner !== '') {
    post("$ingest/v2/datapoint", $token, ['counter' => [['metric' => 'web.click_scanners', 'value' => 1,
        'dimensions' => ['host' => $host, 'source' => $source, 'reason' => $scanner]]]]);
    exit;
}

// ---------- hourly limit per address (daily HMAC of the IP, as in visit.php) ----------

$secret = $config['ip_hash_secret'] ?? hash('sha256', $token);
$day_key = hash_hmac('sha256', gmdate('Y-m-d'), $secret);
if ($ip !== '' && $config_dir !== '') {
    $ip_key = substr(hash_hmac('sha256', "click|$ip", $day_key), 0, 16);
    $fh = @fopen("$config_dir/web-limits.json", 'c+');
    if ($fh && flock($fh, LOCK_EX)) {
        $s = json_decode((string) stream_get_contents($fh), true) ?: [];
        if (($s['hour'] ?? '') !== gmdate('Y-m-d\TH')) {
            $s = ['hour' => gmdate('Y-m-d\TH'), 'ip' => [], 'ha' => 0];
        }
        $s['clicks'] = $s['clicks'] ?? [];
        $n = 0;
        if (isset($s['clicks'][$ip_key]) || count($s['clicks']) < LIMIT_KEYS) {
            $n = $s['clicks'][$ip_key] = ($s['clicks'][$ip_key] ?? 0) + 1;
        }
        ftruncate($fh, 0);
        rewind($fh);
        fwrite($fh, json_encode($s));
        flock($fh, LOCK_UN);
        fclose($fh);
        if ($n === 0 || $n > LIMIT_CLICKS) {
            if ($n === LIMIT_CLICKS + 1) {
                post("$ingest/v2/datapoint", $token, ['counter' => [['metric' => 'web.rate_limited', 'value' => 1,
                    'dimensions' => ['host' => $host, 'reason' => 'clicks']]]]);
            }
            exit;
        }
    } elseif ($fh) {
        fclose($fh);
    }
}

// ---------- count ----------

$device = first_match($ua, [
    '/iPad|Tablet/' => 'tablet',
    '/Android(?!.*Mobile)/' => 'tablet',
    '/Mobi|iPhone|iPod|Android/' => 'mobile',
], 'desktop');
$dims = ['host' => $host, 'source' => $source, 'kind' => $kind, 'device' => $device, 'country' => $country];
post("$ingest/v2/datapoint", $token, ['counter' => [['metric' => 'web.clicks', 'value' => 1, 'dimensions' => $dims]]]);

if (($_SERVER['HTTP_DNT'] ?? '') === '1' || ($_SERVER['HTTP_SEC_GPC'] ?? '') === '1') {
    exit;
}
$browser = first_match($ua, [
    '/FBAN|FBAV|FB_IAB|MESSENGER/' => 'facebook',
    '/Instagram/' => 'instagram',
    '/GSA\//' => 'google-app',
    '/Edg(A|iOS)?\//' => 'edge',
    '/OPR\/|Opera/' => 'opera',
    '/SamsungBrowser/' => 'samsung',
    '/Firefox\/|FxiOS/' => 'firefox',
    '/Chrome\/|CriOS/' => 'chrome',
    '/Safari\//' => 'safari',
], 'other');
$referrer = strtolower((string) parse_url($_SERVER['HTTP_REFERER'] ?? '', PHP_URL_HOST));
$properties = array_filter([
    'video' => $id,
    'start_s' => $t > 0 ? $t : null,
    'referrer_host' => mb_substr($referrer, 0, 100),
    'browser' => $browser,
    'user_agent' => mb_substr($ua, 0, 300),
    'city' => $geo['city'] ?? '',
    'network' => $geo['network'] ?? '',
    'visitor_hash' => $ip !== '' ? substr(hash_hmac('sha256', "$ip|$ua", $day_key), 0, 16) : '',
], fn($v) => $v !== null && $v !== '');
post("$ingest/v2/event", $token, [[
    'category' => 'USER_DEFINED',
    'eventType' => 'web.click',
    'dimensions' => $dims,
    'properties' => $properties,
    'timestamp' => (int) round(microtime(true) * 1000),
]]);
