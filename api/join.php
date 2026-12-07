<?php
/**
 * Sign-up endpoint for static hosting (Hostinger / Apache + PHP).
 * Mirrors worker/index.js: same validation, honeypot, origin check, throttle.
 *
 * /api/join is rewritten to this file by .htaccess, so the client posts to the
 * same path whether it is served by Cloudflare or by this host.
 *
 * Rows are appended to storage/signups.csv, which .htaccess blocks from the web.
 * For a proper database, replace append_row() with a MySQL insert (Hostinger
 * supplies the credentials in hPanel → Databases).
 */

declare(strict_types=1);

// A JSON endpoint must never leak notices or warnings into the body: on newer
// PHP releases a single deprecation would corrupt the response and the browser's
// res.json() would fail even though the row was written.
ini_set('display_errors', '0');
ini_set('log_errors', '1');

header('Content-Type: application/json; charset=utf-8');
header('Cache-Control: no-store');

const WINDOW_SECONDS = 600;
const MAX_PER_WINDOW = 6;

/** @param array<string, mixed> $payload */
function reply(array $payload, int $status = 200): void
{
    http_response_code($status);
    echo json_encode($payload, JSON_UNESCAPED_UNICODE);
    exit;
}

if (($_SERVER['REQUEST_METHOD'] ?? '') !== 'POST') {
    header('Allow: POST');
    reply(['ok' => false, 'error' => 'Method not allowed.'], 405);
}

// Same-origin only: the browser sends Origin on cross-site and same-site POSTs.
// HTTP_HOST can carry a port (staging hosts, non-standard ports), so compare
// host names only — otherwise a legitimate same-origin post is rejected.
$origin = $_SERVER['HTTP_ORIGIN'] ?? '';
if ($origin !== '') {
    $originHost = parse_url($origin, PHP_URL_HOST);
    $host = preg_replace('/:\d+$/', '', $_SERVER['HTTP_HOST'] ?? '') ?? '';
    if (!is_string($originHost) || $originHost === '' || strcasecmp($originHost, $host) !== 0) {
        reply(['ok' => false, 'error' => 'Forbidden.'], 403);
    }
}

$storage = dirname(__DIR__) . '/storage';
if (!is_dir($storage) && !@mkdir($storage, 0750, true) && !is_dir($storage)) {
    error_log('join.php: cannot create storage directory');
    reply(['ok' => false, 'error' => 'Could not save your details. Try again.'], 500);
}

$ip = $_SERVER['HTTP_CF_CONNECTING_IP'] ?? $_SERVER['REMOTE_ADDR'] ?? 'unknown';
$ipHash = hash('sha256', $ip . '|okiya');

// Simple rolling-window throttle, one small file per address.
$throttleFile = $storage . '/throttle-' . $ipHash . '.txt';
$now = time();
$recent = [];
if (is_file($throttleFile)) {
    $lines = @file($throttleFile, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES) ?: [];
    foreach ($lines as $line) {
        $at = (int) $line;
        if ($at > 0 && ($now - $at) < WINDOW_SECONDS) {
            $recent[] = $at;
        }
    }
}
if (count($recent) >= MAX_PER_WINDOW) {
    reply(['ok' => false, 'error' => 'Too many attempts. Try again in a few minutes.'], 429);
}
$recent[] = $now;
@file_put_contents($throttleFile, implode("\n", $recent), LOCK_EX);

$raw = file_get_contents('php://input', false, null, 0, 8192);
$data = is_string($raw) && $raw !== '' ? json_decode($raw, true) : null;
if (!is_array($data)) {
    reply(['ok' => false, 'error' => 'Malformed request.'], 400);
}

// Honeypot: answer like a success, store nothing.
if (!empty($data['website'])) {
    reply(['ok' => true]);
}

/** Trim, collapse whitespace, cap length. */
function field(array $data, string $key, int $max): string
{
    $value = $data[$key] ?? '';
    if (!is_string($value)) {
        return '';
    }
    $value = preg_replace('/\s+/u', ' ', trim($value)) ?? '';

    return mb_substr($value, 0, $max);
}

$name = field($data, 'name', 80);
$phoneRaw = preg_replace('/[\s().-]/', '', field($data, 'phone', 24)) ?? '';
$email = field($data, 'email', 254);
$county = field($data, 'county', 60);
$constituency = field($data, 'constituency', 60);
$role = field($data, 'role', 40) ?: 'movement';
$source = field($data, 'source', 20) ?: 'hero';

if (mb_strlen($name) < 2) {
    reply(['ok' => false, 'error' => 'Please enter your full name.'], 400);
}

if (!preg_match('/^(?:\+?254|0)[17]\d{8}$/', $phoneRaw)) {
    reply(['ok' => false, 'error' => 'Enter a valid Kenyan mobile number.'], 400);
}

if ($email !== '' && !filter_var($email, FILTER_VALIDATE_EMAIL)) {
    reply(['ok' => false, 'error' => 'That email address does not look right.'], 400);
}

if (mb_strlen($county) < 2) {
    reply(['ok' => false, 'error' => 'Tell us your county or country.'], 400);
}

if (!in_array($role, ['movement', 'constituency-coordinator', 'polling-agent', 'diaspora', 'general'], true)) {
    reply(['ok' => false, 'error' => 'Choose a valid role.'], 400);
}

if (!in_array($source, ['hero', 'volunteer', 'store'], true)) {
    reply(['ok' => false, 'error' => 'Unknown sign-up source.'], 400);
}

if (str_starts_with($phoneRaw, '0')) {
    $phone = '+254' . substr($phoneRaw, 1);
} elseif (str_starts_with($phoneRaw, '254')) {
    $phone = '+' . $phoneRaw;
} else {
    $phone = $phoneRaw;
}

$row = [$name, $phone, $email, $county, $constituency, $role, $source, gmdate('c'), $ipHash];

$handle = @fopen($storage . '/signups.csv', 'ab');
if ($handle === false) {
    error_log('join.php: cannot open signups.csv');
    reply(['ok' => false, 'error' => 'Could not save your details. Try again.'], 500);
}

if (!flock($handle, LOCK_EX)) {
    fclose($handle);
    reply(['ok' => false, 'error' => 'Could not save your details. Try again.'], 500);
}

// Explicit delimiter/enclosure/escape: PHP 8.4+ warns when $escape defaults.
// fstat(), not ftell(): a handle opened with 'ab' reports position 0 before its
// first write, so ftell() would append the header row on every single sign-up.
$stat = fstat($handle);
if ($stat !== false && $stat['size'] === 0) {
    fputcsv($handle, ['name', 'phone', 'email', 'county', 'constituency', 'role', 'source', 'created_at', 'ip_hash'], ',', '"', '');
}

fputcsv($handle, $row, ',', '"', '');
fflush($handle);
flock($handle, LOCK_UN);
fclose($handle);

reply(['ok' => true], 201);
