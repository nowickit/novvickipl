<?php
// novvicki.pl: licznik sesji. Strona wysyła tu sygnał przy pierwszym wejściu w sesji
// przeglądarki, a skrypt dodaje 1 do metryki novvicki.sessions w Splunk Observability Cloud.
// Token do wysyłania (tylko ingest) jest w pliku novvicki.ini w katalogu domowym hostingu,
// poza katalogiem strony i poza repozytorium. Nigdy nie trafia do przeglądarki.
//
// Prywatność: nie zapisujemy adresu IP ani pełnego identyfikatora przeglądarki. Każdy wymiar
// ma krótką, zamkniętą listę wartości (to też ogranicza liczbę szeregów czasowych w Splunku).

header('Cache-Control: no-store');

if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
    http_response_code(405);
    exit;
}

$ua = $_SERVER['HTTP_USER_AGENT'] ?? '';
// boty i podglądy linków (komunikatory, wyszukiwarki) nie są wizytami
if ($ua === '' || preg_match('/bot|crawl|spider|slurp|preview|facebookexternalhit|headless|lighthouse/i', $ua)) {
    http_response_code(204);
    exit;
}

$config_file = getenv('NOVVICKI_CONFIG') ?: dirname(__DIR__, 2) . '/novvicki.ini';
$config = is_readable($config_file) ? parse_ini_file($config_file) : false;
if (!$config || empty($config['splunk_ingest_token'])) {
    http_response_code(503);
    exit;
}
$realm = $config['splunk_realm'] ?? 'us1';
$url = $config['ingest_url'] ?? "https://ingest.$realm.signalfx.com/v2/datapoint";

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

// przeglądarka, system i typ urządzenia z identyfikatora przeglądarki (kolejność reguł ma znaczenie)
$browser = first_match($ua, [
    '/FBAN|FBAV|FB_IAB/' => 'facebook',
    '/Instagram/' => 'instagram',
    '/Edg(A|iOS)?\//' => 'edge',
    '/OPR\/|Opera/' => 'opera',
    '/SamsungBrowser/' => 'samsung',
    '/Firefox\/|FxiOS/' => 'firefox',
    '/Chrome\/|CriOS/' => 'chrome',
    '/Safari\//' => 'safari',
], 'inna');
$os = first_match($ua, [
    '/iPhone|iPad|iPod/' => 'ios',
    '/Android/' => 'android',
    '/CrOS/' => 'chromeos',
    '/Windows/' => 'windows',
    '/Mac OS X|Macintosh/' => 'macos',
    '/Linux/' => 'linux',
], 'inny');
$device = first_match($ua, [
    '/iPad|Tablet/' => 'tablet',
    '/Android(?!.*Mobile)/' => 'tablet',
    '/Mobi|iPhone|iPod|Android/' => 'mobile',
], 'desktop');

// skąd przyszła wizyta: strona wysyła tylko nazwę domeny poprzedniej strony
$ref = strtolower($_GET['ref'] ?? '');
$referrer = $ref === '' ? 'bezposrednio' : first_match($ref, [
    '/(^|\.)novvicki\.pl$/' => 'wewnetrzny',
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
], 'inny');

// przybliżony kraj ze strefy czasowej urządzenia (bez adresu IP); strefy spoza listy = "inny"
$zones = [
    'Europe/Warsaw' => 'PL',
    'Europe/Berlin' => 'DE',
    'Europe/Busingen' => 'DE',
    'Europe/London' => 'GB',
    'Europe/Dublin' => 'IE',
    'Europe/Paris' => 'FR',
    'Europe/Amsterdam' => 'NL',
    'Europe/Brussels' => 'BE',
    'Europe/Luxembourg' => 'LU',
    'Europe/Vienna' => 'AT',
    'Europe/Zurich' => 'CH',
    'Europe/Prague' => 'CZ',
    'Europe/Bratislava' => 'SK',
    'Europe/Budapest' => 'HU',
    'Europe/Ljubljana' => 'SI',
    'Europe/Zagreb' => 'HR',
    'Europe/Rome' => 'IT',
    'Europe/Madrid' => 'ES',
    'Atlantic/Canary' => 'ES',
    'Europe/Lisbon' => 'PT',
    'Europe/Copenhagen' => 'DK',
    'Europe/Stockholm' => 'SE',
    'Europe/Oslo' => 'NO',
    'Europe/Helsinki' => 'FI',
    'Europe/Tallinn' => 'EE',
    'Europe/Riga' => 'LV',
    'Europe/Vilnius' => 'LT',
    'Europe/Kyiv' => 'UA',
    'Europe/Kiev' => 'UA',
    'Europe/Minsk' => 'BY',
    'Europe/Bucharest' => 'RO',
    'Europe/Sofia' => 'BG',
    'Europe/Athens' => 'GR',
    'Europe/Istanbul' => 'TR',
    'Europe/Belgrade' => 'RS',
    'Europe/Moscow' => 'RU',
    'Europe/Chisinau' => 'MD',
    'Europe/Malta' => 'MT',
    'Asia/Nicosia' => 'CY',
    'Atlantic/Reykjavik' => 'IS',
    'America/New_York' => 'US',
    'America/Chicago' => 'US',
    'America/Denver' => 'US',
    'America/Phoenix' => 'US',
    'America/Los_Angeles' => 'US',
    'America/Anchorage' => 'US',
    'Pacific/Honolulu' => 'US',
    'America/Detroit' => 'US',
    'America/Indiana/Indianapolis' => 'US',
    'America/Toronto' => 'CA',
    'America/Vancouver' => 'CA',
    'America/Edmonton' => 'CA',
    'America/Winnipeg' => 'CA',
    'America/Halifax' => 'CA',
    'America/Mexico_City' => 'MX',
    'America/Sao_Paulo' => 'BR',
    'America/Argentina/Buenos_Aires' => 'AR',
    'Asia/Dubai' => 'AE',
    'Asia/Jerusalem' => 'IL',
    'Asia/Tel_Aviv' => 'IL',
    'Asia/Kolkata' => 'IN',
    'Asia/Singapore' => 'SG',
    'Asia/Bangkok' => 'TH',
    'Asia/Tokyo' => 'JP',
    'Asia/Seoul' => 'KR',
    'Asia/Shanghai' => 'CN',
    'Asia/Hong_Kong' => 'HK',
    'Asia/Taipei' => 'TW',
    'Australia/Sydney' => 'AU',
    'Australia/Melbourne' => 'AU',
    'Australia/Brisbane' => 'AU',
    'Australia/Perth' => 'AU',
    'Pacific/Auckland' => 'NZ',
    'Africa/Johannesburg' => 'ZA',
    'Africa/Cairo' => 'EG',
];
$country = $zones[$_GET['tz'] ?? ''] ?? 'inny';

$dimensions = [
    'host' => pick($_GET['host'] ?? '', ['novvicki.pl', 'www.novvicki.pl'], 'inny'),
    'browser' => $browser,
    'os' => $os,
    'device' => $device,
    'referrer' => $referrer,
    'lang' => pick($_GET['lang'] ?? '', ['pl', 'en', 'de', 'uk'], 'inny'),
    'screen' => pick($_GET['screen'] ?? '', ['maly', 'sredni', 'duzy'], 'sredni'),
    'country' => $country,
];

$body = json_encode(['counter' => [[
    'metric' => 'novvicki.sessions',
    'value' => 1,
    'dimensions' => $dimensions,
]]]);

$ch = curl_init($url);
curl_setopt_array($ch, [
    CURLOPT_POST => true,
    CURLOPT_POSTFIELDS => $body,
    CURLOPT_HTTPHEADER => ['Content-Type: application/json', 'X-SF-Token: ' . $config['splunk_ingest_token']],
    CURLOPT_RETURNTRANSFER => true,
    CURLOPT_TIMEOUT => 5,
]);
curl_exec($ch);
$status = curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
curl_close($ch);

// powiadomienie w Home Assistant (opcjonalne): te same ogólne wymiary, bez IP.
// Adres webhooka (ha_webhook_url) jest w novvicki.ini, bo id webhooka działa jak hasło.
if (!empty($config['ha_webhook_url'])) {
    $ha = curl_init($config['ha_webhook_url']);
    curl_setopt_array($ha, [
        CURLOPT_POST => true,
        CURLOPT_POSTFIELDS => json_encode($dimensions),
        CURLOPT_HTTPHEADER => ['Content-Type: application/json'],
        CURLOPT_RETURNTRANSFER => true,
        CURLOPT_TIMEOUT => 4,
    ]);
    curl_exec($ha);
    curl_close($ha);
}

http_response_code($status >= 200 && $status < 300 ? 204 : 502);
