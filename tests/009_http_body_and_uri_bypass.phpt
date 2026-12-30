--TEST--
sql_rasp: HTTP request bodies (spoofed Content-Type, PUT/PATCH, emoji, deep JSON), URI ../ bypass, and HTTP 403 JSON
--EXTENSIONS--
sql_rasp
pdo_sqlite
--FILE--
<?php
$tmpDir = sys_get_temp_dir() . '/sql_rasp_http_' . getmypid();
@mkdir($tmpDir, 0755, true);
$wlFile = $tmpDir . '/wl.conf';
$logFile = $tmpDir . '/rasp.log';
$router = $tmpDir . '/router.php';

file_put_contents($wlFile, "uri:/internal/export:*\n");

file_put_contents($router, <<<'PHP'
<?php
$pdo = new PDO('sqlite::memory:');
$pdo->exec('CREATE TABLE users (id INT, name TEXT)');
$pdo->exec("INSERT INTO users VALUES (1, 'alice')");

$uri = $_SERVER['REQUEST_URI'] ?? '/';
$raw = strpos($uri, '/late') === 0 ? '' : file_get_contents('php://input');

if (strpos($uri, '/json') === 0) {
    $data = json_decode($raw, true);
    // Drill down to leaf string
    $val = $data;
    while (is_array($val)) {
        $val = reset($val);
    }
    $pdo->prepare("SELECT * FROM users WHERE name = '" . $val . "'");
    echo "OK:" . strlen($raw);
    exit;
}

if (strpos($uri, '/form') === 0) {
    parse_str($raw, $data);
    $val = $data['name'] ?? '';
    $pdo->prepare("SELECT * FROM users WHERE name = '" . $val . "'");
    echo "OK:" . $val;
    exit;
}

if (strpos($uri, '/late') === 0) {
    // The body has not been read when the first query runs; it then arrives in two pieces
    $in = fopen('php://input', 'r');
    $first = fread($in, 10);
    $pdo->query("SELECT count(*) FROM users");
    parse_str($first . stream_get_contents($in), $data);
    $pdo->prepare("SELECT * FROM users WHERE id = " . $data['id']);
    echo "OK";
    exit;
}

if (strpos($uri, '/bare') === 0) {
    $pdo->prepare("SELECT * FROM users WHERE id = " . json_decode($raw));
    echo "OK";
    exit;
}

if (strpos($uri, '/pick') === 0) {
    // Uses one field of a (possibly padded) JSON or form body
    $data = json_decode($raw, true);
    if (!is_array($data)) {
        parse_str($raw, $data);
    }
    $pdo->prepare("SELECT * FROM users WHERE id = " . $data['id']);
    echo "OK";
    exit;
}

// Default / traversal check
$pdo->query("SELECT * FROM users; SELECT 1");
echo "OK_URI";
PHP
);

$port = 18923 + (getmypid() % 1000);
$phpBin = PHP_BINARY;
$cmd = sprintf(
    '%s -d extension=sql_rasp.so -d sql_rasp.mode=block -d sql_rasp.block_action=abort -d sql_rasp.log_path=%s -d sql_rasp.whitelist_file=%s -d %s -S 127.0.0.1:%d %s >/dev/null 2>&1 & echo $!',
    escapeshellarg($phpBin),
    escapeshellarg($logFile),
    escapeshellarg($wlFile),
    escapeshellarg("sql_rasp.block_response_body='{\"code\":403,\"msg\":\"Forbidden\"}'"),
    $port,
    escapeshellarg($router)
);
$pid = (int)trim((string)shell_exec($cmd));

// Wait for server startup
$ready = false;
for ($i = 0; $i < 40; $i++) {
    $fp = @fsockopen('127.0.0.1', $port, $errno, $errstr, 0.1);
    if ($fp) {
        fclose($fp);
        $ready = true;
        break;
    }
    usleep(50000);
}

function send_http($port, $method, $path, $contentType, $body) {
    $fp = fsockopen('127.0.0.1', $port, $errno, $errstr, 2);
    $req = "$method $path HTTP/1.0\r\nHost: 127.0.0.1\r\nConnection: close\r\n";
    if ($contentType !== null) {
        $req .= "Content-Type: $contentType\r\n";
    }
    $req .= "Content-Length: " . strlen($body) . "\r\n\r\n" . $body;
    fwrite($fp, $req);
    $resp = stream_get_contents($fp);
    fclose($fp);
    [$headers, $respBody] = explode("\r\n\r\n", $resp, 2);
    preg_match('#HTTP/1\.[01]\s+(\d+)#', $headers, $m);
    return [(int)($m[1] ?? 0), $respBody];
}

if (!$ready) {
    echo "SERVER_FAILED\n";
    exit(1);
}

// 1. Safe JSON request: php://input stays intact -> 200 OK
[$c1, $b1] = send_http($port, 'POST', '/json', 'application/json', '{"name":"alice"}');
echo "safe_json=$c1:$b1\n";

// 2. Spoofed Content-Type (text/plain) with JSON SQLi -> MUST 403 with valid JSON!
[$c2, $b2] = send_http($port, 'POST', '/json', 'text/plain', '{"name":"a\' OR 1=1 -- "}');
$j2 = json_decode($b2, true);
echo "spoof_ct=$c2:" . (is_array($j2) && ($j2['code'] ?? 0) === 403 ? "json_ok" : "bad_json") . "\n";

// 3. Emoji UTF-16 surrogate pair in JSON -> MUST 403!
[$c3, $b3] = send_http($port, 'POST', '/json', 'application/json', '{"name":"\\uD83D\\uDE00\' OR 1=1 -- "}');
echo "emoji_json=$c3\n";

// 4. Deeply nested (100 levels) JSON -> MUST 403!
$deep = str_repeat('{"a":', 100) . '"a\' OR 1=1 -- "' . str_repeat('}', 100);
[$c4, $b4] = send_http($port, 'POST', '/json', 'application/json', $deep);
echo "deep_json=$c4\n";

// 5. PUT with form-urlencoded body -> MUST 403!
[$c5, $b5] = send_http($port, 'PUT', '/form', 'application/x-www-form-urlencoded', "name=" . rawurlencode("a' OR 1=1 -- "));
echo "put_form=$c5\n";

// 6. PATCH with form-urlencoded body -> MUST 403!
[$c6, $b6] = send_http($port, 'PATCH', '/form', 'application/x-www-form-urlencoded', "name=" . rawurlencode("a' OR 1=1 -- "));
echo "patch_form=$c6\n";

// 7. Legitimate whitelisted URI -> 200 OK
[$c7, $b7] = send_http($port, 'GET', '/internal/export/csv', null, '');
echo "wl_ok=$c7\n";

// 8. URI whitelist ../ traversal bypass -> MUST 403!
[$c8, $b8] = send_http($port, 'GET', '/internal/export/../api/user', null, '');
echo "wl_traversal=$c8\n";

// 9. URI whitelist %2e%2e traversal bypass -> MUST 403!
[$c9, $b9] = send_http($port, 'GET', '/internal/export/%2e%2e/api/user', null, '');
echo "wl_enc_traversal=$c9\n";

// 10. Padding must not push the payload out of view
$inj = '1 OR 1=1';
$cases = [
    'pad_body'   => ['POST', '/pick', 'application/json', json_encode(['pad' => str_repeat('a', 400000), 'id' => $inj])],
    'pad_items'  => ['POST', '/pick', 'application/json', json_encode(['pad' => array_map(function ($i) { return "(p$i"; }, range(1, 6000)), 'id' => $inj])],
    'pad_value'  => ['PUT', '/pick', 'application/x-www-form-urlencoded', 'id=' . urlencode("$inj /*" . str_repeat('a', 90000) . '*/')],
    'brace_form' => ['PUT', '/pick', 'application/x-www-form-urlencoded', '{&id=' . urlencode($inj)],
    'brack_form' => ['PUT', '/pick', 'application/x-www-form-urlencoded', '[&id=' . urlencode($inj) . '&x=]'],
    'late_body'  => ['PUT', '/late', 'application/x-www-form-urlencoded', 'pad=' . str_repeat('a', 20000) . '&id=' . urlencode($inj)],
    'bare_json'  => ['POST', '/bare', 'application/json', '"1 \u004fR 1=1"'],
    'big_ok'     => ['POST', '/pick', 'application/json', json_encode(['pad' => str_repeat("it's; fine -- ", 30000), 'id' => '1'])],
];
// Over the 8 MB inspection limit: allowed, reported as incomplete, and not reparsed as a form
$cases['huge_json'] = ['POST', '/pick', 'application/json', json_encode(['id' => '1', 'pad' => str_repeat('a (b)=c&', 1100000)])];
foreach ($cases as $name => $c) {
    [$code] = send_http($port, $c[0], $c[1], $c[2], $c[3]);
    echo "$name=$code\n";
}

echo "incomplete_logged=", substr_count(file_get_contents($logFile), '"rule":"RASP_INPUT_INCOMPLETE"'), "\n";

// 11. Every log line is valid JSON on its own, whatever bytes the request contained
send_http($port, 'POST', '/pick', 'application/x-www-form-urlencoded', "id=1+OR+1%3D1+%C3%22,%22action%22:%22x%E0%0A{%22forged%22:1}%0A");
$bad = 0;
$forged = 0;
foreach (file($logFile, FILE_IGNORE_NEW_LINES) as $line) {
    $e = json_decode($line, true);
    if (!is_array($e) || !isset($e['rule'], $e['sql'])) $bad++;
    if (isset($e['forged']) || ($e['action'] ?? '') === 'x') $forged++;
}
echo "log_bad=$bad log_forged=$forged\n";

if ($pid > 0) {
    exec("kill " . (int)$pid . " 2>/dev/null");
}
@unlink($wlFile);
@unlink($logFile);
@unlink($router);
@rmdir($tmpDir);
?>
--EXPECT--
safe_json=200:OK:16
spoof_ct=403:json_ok
emoji_json=403
deep_json=403
put_form=403
patch_form=403
wl_ok=200
wl_traversal=403
wl_enc_traversal=403
pad_body=403
pad_items=403
pad_value=403
brace_form=403
brack_form=403
late_body=403
bare_json=403
big_ok=200
huge_json=200
incomplete_logged=1
log_bad=0 log_forged=0
