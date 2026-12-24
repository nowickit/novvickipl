<?php
// Shared visit collector for all novvicki.pl sites. Pages load api/web.js, which sends:
//   e=view  on every page load (new=1 on the first load of a browser session)
//   e=end   when the page is hidden or closed (active seconds, scroll depth buckets)
//
// Splunk Observability Cloud (one metric family, the host dimension tells the sites apart):
//   web.sessions         counter, +1 per new session, low-cardinality dimensions for charts
//   web.pageviews        counter, +1 per page load
//   web.engaged_seconds  counter, active (visible) seconds; divide by web.pageviews for an average
//   web.scroll_depth     counter, +1 per page view that reached 25/50/75/100 % (dimension depth)
//   web.unique_visitors  counter, +1 the first time a device (IP + browser) visits a site on a day
//   event web.session    custom event per new session with the full details (exact screen,
//                        viewport, time zone, user agent, UTM tags, city, network...). Skipped
//                        with Do Not Track.
//   web.scanner_visits   counter, +1 per session of a link scanner or bot (see the scanners section);
//   event web.scanner    the same details as web.session. Scanners never touch the counters above.
//   web.rate_limited     counter, +1 the first time an address goes over a limit in an hour (see LIMIT_*)
//
// IP address: used during the request and never stored or sent anywhere.
//   - looked up in local DB-IP Lite databases (geo/ next to web.ini, outside the web root):
//     real country (metric dimension), region, city and network owner (event only).
//     IP geolocation by DB-IP (https://db-ip.com), CC BY 4.0. Update monthly: tools/update-geo.sh
//   - turned into visitor_hash = HMAC(IP + user agent) with a key that changes every day, so the
//     same device can be recognised within one day but not followed across days. Today's hashes
//     are kept in web-visitors.json next to web.ini to count unique visitors; the file resets daily.
//
// Config: web.ini in the hosting home directory, outside the web root and the repository
// (.htaccess also blocks .ini). Tokens never reach the browser.
//   splunk_ingest_token = "..."
//   splunk_api_token    = "..."          (count.php)
//   splunk_realm        = "us1"
//   ha_webhook_url      = "https://..."  (optional Home Assistant notification)
//   ha_notify_hosts     = "novvicki.pl"  (comma list of hosts that notify Home Assistant)
//   ha_scanner_hosts    = "novvicki.pl"  (same for scanner visits; default adds indie-campers)
//   offset[indie-campers.novvicki.pl] = 1000   (count.php, added to the displayed total)
//   ip_hash_secret      = "..."          (random string, base of the daily visitor_hash key)
//   geo_dir             = "/path/geo"    (optional, default: geo/ next to web.ini)

header('Cache-Control: no-store');

// sites allowed to report, with their known pages; www. and the GitHub Pages copy keep their own host
const HOSTS = [
    'novvicki.pl' => ['index'],
    'www.novvicki.pl' => ['index'],
    'indie-campers.novvicki.pl' => ['index'],
    'podcast-digest.novvicki.pl' => ['index', 'odcinki', 'testy-ab', 'tworcy', 'skrot', 'tytuly'],
    'nowickit.github.io' => ['index', 'odcinki', 'testy-ab', 'tworcy', 'skrot', 'tytuly'],
    'polowanie.novvicki.pl' => ['index'],
    'splitit.novvicki.pl' => ['index'],
    'splitit.appstash.pl' => ['index'],
    'merdamy.appstash.pl' => ['index'],
    'appstash.pl' => ['index'],
    'dachowy.fun' => ['index', 'jakie-auto', 'namiot-dachowy', 'na-ktora-strone', 'wilgoc-w-namiocie', 'pierwsza-noc',
        'gdzie-nocowac', 'newsletter', 'regulamin', 'polityka-prywatnosci'],
];

if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
    http_response_code(405);
    exit;
}

$ua = $_SERVER['HTTP_USER_AGENT'] ?? '';
// bots and link previews (messengers, search engines) are not visits
if ($ua === '' || preg_match('/bot|crawl|spider|slurp|preview|facebookexternalhit|headless|lighthouse|python|curl|wget|httpclient/i', $ua)) {
    http_response_code(204);
    exit;
}

// the browser's Origin header names the site; the host parameter is the fallback
$origin_host = strtolower((string) parse_url($_SERVER['HTTP_ORIGIN'] ?? '', PHP_URL_HOST));
$host = $origin_host !== '' ? $origin_host : strtolower((string) ($_GET['host'] ?? ''));
if (!isset(HOSTS[$host])) {
    http_response_code(400);
    exit;
}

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
    http_response_code(503);
    exit;
}
$realm = $config['splunk_realm'] ?? 'us1';
$ingest = $config['ingest_url'] ?? "https://ingest.$realm.signalfx.com";

function param(string $name, int $max = 60): string {
    $v = (string) ($_GET[$name] ?? '');
    return mb_substr(preg_replace('/[\x00-\x1f\x7f]/u', '', $v) ?? '', 0, $max);
}

function num(string $name, float $min, float $max): ?float {
    $v = $_GET[$name] ?? '';
    if ($v === '' || !is_numeric($v)) {
        return null;
    }
    return max($min, min($max, (float) $v));
}

function pick(string $value, array $allowed, string $fallback): string {
    return in_array($value, $allowed, true) ? $value : $fallback;
}

function first_match(string $text, array $rules, string $fallback): string {
    foreach ($rules as $pattern => $name) {
        if (preg_match($pattern, $text)) {
            return $name;
        }
    }
    return $fallback;
}

function version(string $text, array $patterns): string {
    foreach ($patterns as $pattern) {
        if (preg_match($pattern, $text, $m)) {
            return str_replace('_', '.', $m[1]);
        }
    }
    return '';
}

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

// ---------- page, browser, system, device ----------

$path = param('path', 120);
$page_name = preg_replace('/\.html?$/', '', basename($path));
$page = pick($page_name === '' ? 'index' : $page_name, HOSTS[$host], 'other');

// rule order matters: in-app browsers first, Chrome before Safari
$browser = first_match($ua, [
    '/FBAN|FBAV|FB_IAB|MESSENGER/' => 'facebook',
    '/Instagram/' => 'instagram',
    '/LinkedInApp/' => 'linkedin',
    '/GSA\//' => 'google-app',
    '/Edg(A|iOS)?\//' => 'edge',
    '/OPR\/|Opera/' => 'opera',
    '/SamsungBrowser/' => 'samsung',
    '/Firefox\/|FxiOS/' => 'firefox',
    '/Chrome\/|CriOS/' => 'chrome',
    '/Safari\//' => 'safari',
], 'other');
$browser_version = version($ua, [
    '/Edg(?:A|iOS)?\/(\d+)/', '/OPR\/(\d+)/', '/SamsungBrowser\/(\d+)/', '/(?:Firefox|FxiOS)\/(\d+)/',
    '/(?:Chrome|CriOS)\/(\d+)/', '/Version\/(\d+(?:\.\d+)?)/',
]);
$os = first_match($ua, [
    '/iPhone|iPad|iPod/' => 'ios',
    '/Android/' => 'android',
    '/CrOS/' => 'chromeos',
    '/Windows/' => 'windows',
    '/Mac OS X|Macintosh/' => 'macos',
    '/Linux/' => 'linux',
], 'other');
$os_version = version($ua, [
    '/(?:iPhone|CPU) OS (\d+[_.]\d+)/', '/Android (\d+(?:\.\d+)?)/', '/Windows NT (\d+\.\d+)/',
    '/Mac OS X (\d+[_.]\d+)/', '/CrOS \S+ (\d+)/',
]);
$touch = (int) (num('touch', 0, 20) ?? 0);
$device = first_match($ua, [
    '/iPad|Tablet/' => 'tablet',
    '/Android(?!.*Mobile)/' => 'tablet',
    '/Mobi|iPhone|iPod|Android/' => 'mobile',
], 'desktop');
if ($device === 'desktop' && $os === 'macos' && $touch > 1) {
    $device = 'tablet';  // iPadOS reports itself as a Mac
    $os = 'ios';
}

$dims_base = ['host' => $host, 'page' => $page, 'device' => $device];
$token = $config['splunk_ingest_token'];

// ---------- IP address: geolocation and network owner (the IP itself is never kept) ----------

$ip = $_SERVER['REMOTE_ADDR'] ?? '';
$geo = [];
$geo_dir = $config['geo_dir'] ?? "$config_dir/geo";
if ($ip !== '' && is_readable("$geo_dir/dbip-city-lite.mmdb")) {
    try {
        foreach (['Reader/Decoder', 'Reader/InvalidDatabaseException', 'Reader/Metadata', 'Reader/Util', 'Reader'] as $f) {
            require_once __DIR__ . "/lib/MaxMind/Db/$f.php";
        }
        $city_db = new MaxMind\Db\Reader("$geo_dir/dbip-city-lite.mmdb");
        $c = $city_db->get($ip) ?? [];
        $city_db->close();
        $geo = [
            'country' => $c['country']['iso_code'] ?? '',
            'region' => $c['subdivisions'][0]['names']['en'] ?? '',
            'city' => $c['city']['names']['en'] ?? '',
            'eu' => $c['country']['is_in_european_union'] ?? null,
        ];
        if (is_readable("$geo_dir/dbip-asn-lite.mmdb")) {
            $asn_db = new MaxMind\Db\Reader("$geo_dir/dbip-asn-lite.mmdb");
            $a = $asn_db->get($ip) ?? [];
            $asn_db->close();
            $geo['network'] = $a['autonomous_system_organization'] ?? '';
            $geo['asn'] = $a['autonomous_system_number'] ?? null;
        }
    } catch (Throwable $e) {
        $geo = [];  // a missing or broken database never blocks counting
    }
}

// ---------- scanners: link checkers of mail and security services, cloud crawlers ----------
// They open pages in a real browser (so the user agent filter above misses them), usually right
// after a link is sent by e-mail or chat. They are reported (event web.scanner, counter
// web.scanner_visits, Home Assistant) but never counted as visits. Networks that also carry real
// people (Cloudflare WARP, iCloud Private Relay on Akamai/Fastly, Cisco Systems offices, Zscaler)
// and commercial VPN hosts (M247, Datacamp, Leaseweb) are deliberately not listed.
const SCANNER_NETWORKS = '/OpenDNS|Microsoft|Google|Amazon|Proofpoint|Mimecast|Barracuda|Palo Alto|'
    . 'Forcepoint|Fortinet|Trend ?Micro|Sophos|Kaspersky|Symantec|Broadcom|McAfee|Trellix|Check ?Point|'
    . 'DigitalOcean|Hetzner|Linode|Vultr|Choopa|Constant Company|Oracle|Alibaba|Tencent|Censys|Contabo|'
    . 'Nazwa\\.pl|home\\.pl|LH\\.pl|cyber_?Folks|Atman|Beyond\\.pl|OVH|Scaleway|Hostinger|IONOS|netcup|'
    . 'Facebook|Meta Platforms|LeaseWeb|intercolo/i';
$scanner = '';
// a window larger than the screen at normal zoom is impossible in a real browser; headless Chrome
// reports an 800x600 screen whatever its window size (zooming out lowers pixel_ratio below 1)
$vw_q = num('vw', 0, 20000);
$sw_q = num('sw', 0, 20000);
$impossible = ($_GET['hl'] ?? '') === '1' || ($vw_q && $sw_q && $vw_q > $sw_q + 1
    && (num('vh', 0, 20000) ?? 0) > (num('sh', 0, 20000) ?? 0) + 1 && (num('dpr', 0, 10) ?? 1) >= 1);
// a browser that claims to be Safari or Firefox (or anything on iOS, where every browser is WebKit)
// but reports device memory or connection type is Chromium in disguise: neither API exists outside
// Chromium. Seen 2026-12-22: "Safari 26" with memory_gb 8 and 4g, from China with a New York time zone,
// referrer www.serpcraft.online. Check now and then that Safari and Firefox still lack both APIs.
$fake_browser = (in_array($browser, ['safari', 'firefox'], true) || $os === 'ios')
    && (param('mem', 10) !== '' || param('net', 10) !== '');
// referrer spam: sites that send bots so that their name shows up in visit reports
const SPAM_REFERRERS = '/(^|\.)(serpcraft\.online)$/';
if (($_GET['wd'] ?? '') === '1') {
    $scanner = 'automated browser';
} elseif ($impossible) {
    $scanner = 'impossible window';
} elseif ($fake_browser) {
    $scanner = 'fake browser';
} elseif (preg_match(SPAM_REFERRERS, strtolower(param('ref', 100)))) {
    $scanner = 'spam referrer';
} elseif (($geo['network'] ?? '') !== '' && preg_match(SCANNER_NETWORKS, $geo['network'])) {
    $scanner = 'network';
}

// ---------- limits: one device cannot inflate the counters or flood the phone ----------
// Counted per hour in web-limits.json next to web.ini, keyed by a daily HMAC of the IP address
// (never the IP itself); the file starts over every hour. Over the limit the beacon is dropped;
// the first drop per address and hour is reported as web.rate_limited (dimensions host, reason).
const LIMIT_REQUESTS = 300;  // beacons (views and ends) per IP address per hour, all sites
const LIMIT_SESSIONS = 10;   // new sessions per IP address per hour, all sites
const LIMIT_NOTIFY = 15;     // Home Assistant notifications per hour, all visitors together
const LIMIT_KEYS = 20000;    // addresses tracked per hour; keeps the file small under a flood

// runs $fn on this hour's limit state under an exclusive lock and saves it; null if unavailable
function with_limits(string $file, callable $fn) {
    $fh = @fopen($file, 'c+');
    if (!$fh || !flock($fh, LOCK_EX)) {
        return null;  // no lock, no limit: counting never breaks because of this file
    }
    $state = json_decode((string) stream_get_contents($fh), true) ?: [];
    if (($state['hour'] ?? '') !== gmdate('Y-m-d\TH')) {
        $state = ['hour' => gmdate('Y-m-d\TH'), 'ip' => [], 'ha' => 0];
    }
    $result = $fn($state);
    ftruncate($fh, 0);
    rewind($fh);
    fwrite($fh, json_encode($state));
    flock($fh, LOCK_UN);
    fclose($fh);
    return $result;
}

$secret = $config['ip_hash_secret'] ?? hash('sha256', $config['splunk_ingest_token']);
$day_key = hash_hmac('sha256', gmdate('Y-m-d'), $secret);
$limits_file = "$config_dir/web-limits.json";
if ($ip !== '' && $config_dir !== '') {
    $ip_key = substr(hash_hmac('sha256', "limit|$ip", $day_key), 0, 16);
    $starts_session = ($_GET['e'] ?? '') !== 'end' && ($_GET['new'] ?? '') === '1';
    $limited = with_limits($limits_file, function (array &$s) use ($ip_key, $starts_session) {
        if (!isset($s['ip'][$ip_key])) {
            if (count($s['ip']) >= LIMIT_KEYS) {
                return ['flood', false];
            }
            $s['ip'][$ip_key] = ['r' => 0, 's' => 0];
        }
        $c = &$s['ip'][$ip_key];
        $c['r']++;
        if ($c['r'] > LIMIT_REQUESTS) {
            return ['requests', $c['r'] === LIMIT_REQUESTS + 1];
        }
        if ($starts_session && ++$c['s'] > LIMIT_SESSIONS) {
            return ['sessions', $c['s'] === LIMIT_SESSIONS + 1];
        }
        return null;
    });
    if ($limited) {
        [$reason, $first] = $limited;
        if ($first) {
            post("$ingest/v2/datapoint", $token, ['counter' => [['metric' => 'web.rate_limited', 'value' => 1,
                'dimensions' => ['host' => $host, 'reason' => $reason]]]]);
        }
        http_response_code(204);
        exit;
    }
}

// ---------- end of a page view: active time and scroll depth ----------

if (($_GET['e'] ?? '') === 'end') {
    if ($scanner !== '') {
        http_response_code(204);  // a scanner's time on the page is not engagement
        exit;
    }
    $counters = [];
    $sec = (int) (num('sec', 0, 1800) ?? 0);
    if ($sec > 0) {
        $counters[] = ['metric' => 'web.engaged_seconds', 'value' => $sec, 'dimensions' => $dims_base];
    }
    foreach (array_unique(explode(',', param('scroll', 20))) as $depth) {
        if (in_array($depth, ['25', '50', '75', '100'], true)) {
            $counters[] = ['metric' => 'web.scroll_depth', 'value' => 1,
                'dimensions' => $dims_base + ['depth' => $depth]];
        }
    }
    $status = $counters ? post("$ingest/v2/datapoint", $token, ['counter' => $counters]) : 200;
    http_response_code($status >= 200 && $status < 300 ? 204 : 502);
    exit;
}

// ---------- page view / new session ----------

// where the visit came from: the page sends only the previous page's host name
$ref = strtolower(param('ref', 100));
$referrer = $ref === '' ? 'direct' : first_match($ref, [
    '/(^|\.)(novvicki\.pl|nowickit\.github\.io)$/' => 'internal',
    '/(^|\.)(chatgpt\.com|openai\.com|perplexity\.ai|claude\.ai|gemini\.google\.com|copilot\.microsoft\.com)$/' => 'ai',
    '/(^|\.)google\./' => 'google',
    '/(^|\.)bing\.com$/' => 'bing',
    '/(^|\.)duckduckgo\.com$/' => 'duckduckgo',
    '/(^|\.)messenger\.com$/' => 'messenger',
    '/(^|\.)(facebook\.com|fb\.com|fb\.me)$/' => 'facebook',
    '/(^|\.)instagram\.com$/' => 'instagram',
    '/(^|\.)(linkedin\.com|lnkd\.in)$/' => 'linkedin',
    '/(^|\.)(t\.co|twitter\.com|x\.com)$/' => 'x',
    '/(^|\.)(youtube\.com|youtu\.be)$/' => 'youtube',
    '/(^|\.)github\.com$/' => 'github',
    '/(^|\.)reddit\.com$/' => 'reddit',
    '/(^|\.)(whatsapp\.com|wa\.me)$/' => 'whatsapp',
    '/(^|\.)(trustpilot\.com|tripadvisor\.)/' => 'reviews',
], 'other');

// approximate country from the device's time zone (no IP address); unlisted zones = "other"
$zones = [
    'Europe/Warsaw' => 'PL', 'Europe/Berlin' => 'DE', 'Europe/Busingen' => 'DE', 'Europe/London' => 'GB',
    'Europe/Dublin' => 'IE', 'Europe/Paris' => 'FR', 'Europe/Amsterdam' => 'NL', 'Europe/Brussels' => 'BE',
    'Europe/Luxembourg' => 'LU', 'Europe/Vienna' => 'AT', 'Europe/Zurich' => 'CH', 'Europe/Prague' => 'CZ',
    'Europe/Bratislava' => 'SK', 'Europe/Budapest' => 'HU', 'Europe/Ljubljana' => 'SI', 'Europe/Zagreb' => 'HR',
    'Europe/Rome' => 'IT', 'Europe/Madrid' => 'ES', 'Atlantic/Canary' => 'ES', 'Europe/Lisbon' => 'PT',
    'Europe/Copenhagen' => 'DK', 'Europe/Stockholm' => 'SE', 'Europe/Oslo' => 'NO', 'Europe/Helsinki' => 'FI',
    'Europe/Tallinn' => 'EE', 'Europe/Riga' => 'LV', 'Europe/Vilnius' => 'LT', 'Europe/Kyiv' => 'UA',
    'Europe/Kiev' => 'UA', 'Europe/Minsk' => 'BY', 'Europe/Bucharest' => 'RO', 'Europe/Sofia' => 'BG',
    'Europe/Athens' => 'GR', 'Europe/Istanbul' => 'TR', 'Europe/Belgrade' => 'RS', 'Europe/Moscow' => 'RU',
    'Europe/Chisinau' => 'MD', 'Europe/Malta' => 'MT', 'Asia/Nicosia' => 'CY', 'Atlantic/Reykjavik' => 'IS',
    'America/New_York' => 'US', 'America/Chicago' => 'US', 'America/Denver' => 'US', 'America/Boise' => 'US',
    'America/Phoenix' => 'US', 'America/Los_Angeles' => 'US', 'America/Anchorage' => 'US',
    'Pacific/Honolulu' => 'US', 'America/Detroit' => 'US', 'America/Indiana/Indianapolis' => 'US',
    'America/Toronto' => 'CA', 'America/Vancouver' => 'CA', 'America/Edmonton' => 'CA',
    'America/Winnipeg' => 'CA', 'America/Halifax' => 'CA', 'America/Mexico_City' => 'MX',
    'America/Sao_Paulo' => 'BR', 'America/Argentina/Buenos_Aires' => 'AR', 'Asia/Dubai' => 'AE',
    'Asia/Jerusalem' => 'IL', 'Asia/Tel_Aviv' => 'IL', 'Asia/Kolkata' => 'IN', 'Asia/Calcutta' => 'IN',
    'Asia/Singapore' => 'SG', 'Asia/Bangkok' => 'TH', 'Asia/Tokyo' => 'JP', 'Asia/Seoul' => 'KR',
    'Asia/Shanghai' => 'CN', 'Asia/Hong_Kong' => 'HK', 'Asia/Taipei' => 'TW', 'Asia/Manila' => 'PH',
    'Australia/Sydney' => 'AU', 'Australia/Melbourne' => 'AU', 'Australia/Brisbane' => 'AU',
    'Australia/Perth' => 'AU', 'Pacific/Auckland' => 'NZ', 'Africa/Johannesburg' => 'ZA', 'Africa/Cairo' => 'EG',
];
$tz = param('tz', 60);
$country = $zones[$tz] ?? 'other';

// ---------- daily visitor hash (the IP itself is never kept) ----------

if (preg_match('/^[A-Z]{2}$/', $geo['country'] ?? '')) {
    $country = $geo['country'];  // real country from the IP beats the time zone guess
}

$visitor_hash = '';
$first_today = false;
if ($ip !== '') {
    $visitor_hash = substr(hash_hmac('sha256', "$ip|$ua", $day_key), 0, 16);
}

$vw = (int) (num('vw', 0, 10000) ?? 0);
$is_new = ($_GET['new'] ?? '') === '1';
$visits = (int) (num('visits', 0, 100000) ?? 0);
$utm_source = strtolower(param('utm_source'));

$dimensions = $dims_base + [
    'browser' => $browser,
    'os' => $os,
    'referrer' => $referrer,
    'source' => $utm_source === '' ? 'none' : pick($utm_source, ['facebook', 'linkedin', 'instagram', 'x',
        'reddit', 'whatsapp', 'messenger', 'email', 'newsletter', 'google', 'youtube'], 'other'),
    'lang' => pick(strtolower(substr(param('lang', 10), 0, 2)), ['pl', 'en', 'de', 'uk', 'es', 'fr', 'it', 'nl'], 'other'),
    'theme' => pick(param('theme'), ['dark', 'light'], 'light'),
    'screen' => $vw === 0 ? 'unknown' : ($vw < 600 ? 'small' : ($vw < 1100 ? 'medium' : 'large')),
    'country' => $country,
    'visitor' => $visits > 1 ? 'returning' : 'new',
];

if ($scanner !== '') {
    $network = mb_substr(preg_replace('/[^\p{L}\p{N} .,&-]/u', '', $geo['network'] ?? '') ?: 'unknown', 0, 40);
    $scan_dims = $dims_base + ['country' => $country, 'network' => $network, 'reason' => $scanner];
    $counters = $is_new ? [['metric' => 'web.scanner_visits', 'value' => 1, 'dimensions' => $scan_dims]] : [];
    $dimensions += ['network' => $network, 'reason' => $scanner];  // event and Home Assistant
} else {
    $counters = [['metric' => 'web.pageviews', 'value' => 1,
        'dimensions' => $dims_base + ['referrer' => $referrer, 'country' => $country]]];
    if ($is_new) {
        $counters[] = ['metric' => 'web.sessions', 'value' => 1, 'dimensions' => $dimensions];
    }
}

// unique visitors: has this device (visitor_hash) already visited this site today?
if ($is_new && $scanner === '' && $visitor_hash !== '' && $config_dir !== '') {
    $fh = @fopen("$config_dir/web-visitors.json", 'c+');
    if ($fh && flock($fh, LOCK_EX)) {
        $seen = json_decode((string) stream_get_contents($fh), true) ?: [];
        if (($seen['date'] ?? '') !== gmdate('Y-m-d')) {
            $seen = ['date' => gmdate('Y-m-d'), 'hosts' => []];  // new day, new key: forget yesterday
        }
        if (empty($seen['hosts'][$host][$visitor_hash])) {
            $seen['hosts'][$host][$visitor_hash] = 1;
            $first_today = true;
            ftruncate($fh, 0);
            rewind($fh);
            fwrite($fh, json_encode($seen));
        }
        flock($fh, LOCK_UN);
    }
    if ($fh) {
        fclose($fh);
    }
    if ($first_today) {
        $counters[] = ['metric' => 'web.unique_visitors', 'value' => 1,
            'dimensions' => $dims_base + ['country' => $country]];
    }
}
$status = $counters ? post("$ingest/v2/datapoint", $token, ['counter' => $counters]) : 200;

// detailed event, once per session, unless the browser asks not to be tracked (scanners: always)
if ($is_new && ($scanner !== '' || ($_GET['dnt'] ?? '') !== '1')) {
    $sw = num('sw', 0, 20000);
    $properties = array_filter([
        'path' => $path,
        'referrer_host' => $ref,
        'utm_source' => param('utm_source'),
        'utm_medium' => param('utm_medium'),
        'utm_campaign' => param('utm_campaign'),
        'click_id' => pick(param('click'), ['facebook', 'google', 'bing'], ''),
        'browser_version' => $browser_version,
        'os_version' => $os_version,
        'user_agent' => mb_substr($ua, 0, 300),
        'language' => param('lang', 20),
        'languages' => param('langs', 60),
        'timezone' => $tz,
        'utc_offset_min' => num('tzo', -840, 840),
        'screen' => $sw !== null ? (int) $sw . 'x' . (int) (num('sh', 0, 20000) ?? 0) : '',
        'viewport' => $vw ? $vw . 'x' . (int) (num('vh', 0, 20000) ?? 0) : '',
        'pixel_ratio' => num('dpr', 0, 10),
        'touch_points' => $touch,
        'reduced_motion' => param('motion') === 'reduce',
        'high_contrast' => param('contrast') === 'more',
        'installed_app' => ($_GET['pwa'] ?? '') === '1',
        'connection' => pick(param('net'), ['slow-2g', '2g', '3g', '4g'], ''),
        'save_data' => ($_GET['save'] ?? '') === '1',
        'cpu_cores' => num('cores', 0, 256),
        'memory_gb' => num('mem', 0, 64),
        'visit_number' => $visits ?: null,
        'days_since_last_visit' => num('last', 0, 10000),
        'navigation' => pick(param('nav'), ['navigate', 'reload', 'back_forward', 'prerender'], ''),
        'ttfb_ms' => num('ttfb', 0, 120000),
        'city' => $geo['city'] ?? '',
        'region' => $geo['region'] ?? '',
        'in_eu' => $geo['eu'] ?? null,
        'network' => $geo['network'] ?? '',
        'asn' => $geo['asn'] ?? null,
        'visitor_hash' => $visitor_hash,
        'first_visit_today' => $scanner === '' ? $first_today : null,
        'scanner_reason' => $scanner,
        'viewport_is_screen' => $vw && $sw !== null && $vw === (int) $sw
            && (int) (num('vh', 0, 20000) ?? 0) === (int) (num('sh', 0, 20000) ?? 0),
    ], fn($v) => $v !== null && $v !== '');
    // Splunk silently drops events whose properties contain JSON booleans: send "yes"/"no"
    $properties = array_map(fn($v) => is_bool($v) ? ($v ? 'yes' : 'no') : $v, $properties);
    post("$ingest/v2/event", $token, [[
        'category' => 'USER_DEFINED',
        'eventType' => $scanner !== '' ? 'web.scanner' : 'web.session',
        'dimensions' => $dimensions,
        'properties' => $properties,
        'timestamp' => (int) round(microtime(true) * 1000),
    ]]);
}

// optional Home Assistant notification for the hosts listed in ha_notify_hosts
// (scanners: ha_scanner_hosts, by default also the indie-campers page)
$notify = array_map('trim', explode(',', $scanner !== ''
    ? ($config['ha_scanner_hosts'] ?? 'novvicki.pl,www.novvicki.pl,indie-campers.novvicki.pl')
    : ($config['ha_notify_hosts'] ?? 'novvicki.pl,www.novvicki.pl')));
// at most LIMIT_NOTIFY per hour; the last one allowed says that the rest of the hour is muted
$notify_count = 0;
if ($is_new && !empty($config['ha_webhook_url']) && in_array($host, $notify, true) && $config_dir !== '') {
    $notify_count = with_limits($limits_file, function (array &$s) {
        return $s['ha'] = ($s['ha'] ?? 0) + 1;
    }) ?? 1;
}
if ($notify_count >= 1 && $notify_count <= LIMIT_NOTIFY) {
    $ha = curl_init($config['ha_webhook_url']);
    curl_setopt_array($ha, [
        CURLOPT_POST => true,
        CURLOPT_POSTFIELDS => json_encode($dimensions + ['city' => $geo['city'] ?? '',
            'network' => $geo['network'] ?? '', 'first_today' => $first_today,
            'scanner' => $scanner !== '', 'scanner_reason' => $scanner,
            'muted' => $notify_count === LIMIT_NOTIFY]),
        CURLOPT_HTTPHEADER => ['Content-Type: application/json'],
        CURLOPT_RETURNTRANSFER => true,
        CURLOPT_TIMEOUT => 4,
    ]);
    curl_exec($ha);
    curl_close($ha);
}

http_response_code($status >= 200 && $status < 300 ? 204 : 502);
