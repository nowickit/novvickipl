<?php
// novvicki.pl: łączna liczba sesji od stats_since, odczytana z metryki novvicki.sessions
// w Splunk Observability Cloud. Ta sama metoda co w indie-campers i podcast-digest: Splunk liczy
// sumy godzinowe z opóźnieniem, więc pełne godziny starsze niż 2 h idą w rozdzielczości
// godzinowej, a ostatnie godziny w minutowej. Granica to pełna godzina, nic nie liczy się dwa razy.
//
// Wynik jest trzymany przez 1 minutę w pliku obok novvicki.ini (zera nie zapisujemy), więc
// odsłony strony nie odpytują API Splunka. Token API (odczyt) jest w novvicki.ini i nigdy nie
// trafia do przeglądarki.

header('Content-Type: application/json');
header('Cache-Control: public, max-age=60');

// novvicki.ini: katalog domowy nad katalogiem strony (preferowany) albo sam katalog strony
// (.htaccess blokuje pobieranie plików .ini)
$config_file = getenv('NOVVICKI_CONFIG') ?: '';
if ($config_file === '') {
    foreach ([dirname(__DIR__, 2), dirname(__DIR__, 3), dirname(__DIR__)] as $dir) {
        if (is_readable("$dir/novvicki.ini")) {
            $config_file = "$dir/novvicki.ini";
            break;
        }
    }
}
$config = $config_file !== '' ? parse_ini_file($config_file) : false;
if (!$config || empty($config['splunk_api_token'])) {
    http_response_code(503);
    echo json_encode(['error' => $config_file === '' ? 'novvicki.ini not found'
        : ($config === false ? 'novvicki.ini could not be parsed' : 'splunk_api_token is empty')]);
    exit;
}
$realm = $config['splunk_realm'] ?? 'us1';
$since = $config['stats_since'] ?? '2026-12-01';
$api = $config['api_url'] ?? "https://api.$realm.signalfx.com";
$cache = dirname($config_file) . '/novvicki-count.json';

if (is_readable($cache) && time() - filemtime($cache) < 60) {
    readfile($cache);
    exit;
}

// zwraca [ok, suma punktów] dla jednego okna; 404 oznacza brak danych w tym okresie
function window_sum(string $api, string $token, int $begin, int $finish, int $resolution, callable $keep): array {
    if ($finish <= $begin) {
        return [true, 0];
    }
    $q = http_build_query(['query' => 'sf_metric:"novvicki.sessions"', 'startMs' => $begin,
                           'endMs' => $finish, 'resolution' => $resolution]);
    $ch = curl_init("$api/v1/timeserieswindow?$q");
    curl_setopt_array($ch, [
        CURLOPT_HTTPHEADER => ['X-SF-Token: ' . $token],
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

$hour = 3600000;
$start = (int) (strtotime($since . ' 00:00:00 UTC') * 1000);
$now = (int) (microtime(true) * 1000);
$border = max($start, intdiv($now - 2 * $hour, $hour) * $hour);

[$ok1, $old] = window_sum($api, $config['splunk_api_token'], $start, $border, $hour, fn($ts) => $ts < $border);
[$ok2, $recent] = window_sum($api, $config['splunk_api_token'], $border, $now, 60000, fn($ts) => $ts >= $border);

if (!$ok1 || !$ok2) {
    // Splunk niedostępny: podaj ostatnią znaną wartość, jeśli jest
    if (is_readable($cache)) {
        readfile($cache);
    } else {
        http_response_code(502);
        echo '{}';
    }
    exit;
}

$sessions = (int) round($old + $recent);
// opcjonalna wartość startowa dodawana do wyniku (display_offset w novvicki.ini)
$offset = (int) ($config['display_offset'] ?? 0);
$json = json_encode(['sessions' => $sessions + $offset, 'since' => $since]);
if ($sessions > 0) {
    @file_put_contents($cache, $json, LOCK_EX);  // zero zwykle znaczy, że pierwszej wizyty jeszcze nie ma w Splunku
}
echo $json;
