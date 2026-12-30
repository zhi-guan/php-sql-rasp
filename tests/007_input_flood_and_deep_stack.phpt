--TEST--
sql_rasp: 128-item input flooding does not bypass Rule A and deep 15-frame stack matches file whitelist
--EXTENSIONS--
sql_rasp
pdo_sqlite
--INI--
sql_rasp.mode=block
sql_rasp.block_action=exception
sql_rasp.log_path=/tmp/sql_rasp_phpt_007.log
sql_rasp.whitelist_file=/tmp/sql_rasp_phpt_007_wl.conf
--FILE--
<?php
@unlink('/tmp/sql_rasp_phpt_007.log');

// Pre-populate whitelist targeting ONLY the deep business call line below (frame #15+)
// Line numbers in this file are deterministic; compute dynamically relative to __LINE__.
$wl_line = __LINE__ + 60;
file_put_contents('/tmp/sql_rasp_phpt_007_wl.conf', "file:" . __FILE__ . ":" . $wl_line . ":SQLI_STACKED_QUERY\n");

$pdo = new PDO('sqlite::memory:');
$pdo->exec('CREATE TABLE users (id INT, name TEXT)');

// 1. Flood $_GET with 200 unique high-risk dummy items, then hide real payload in $_POST
for ($i = 0; $i < 200; $i++) {
    $_GET["pad_$i"] = "'dummy_$i";
}
$_POST['real'] = "alice' OR 1=1 -- ";

try {
    $pdo->prepare("SELECT * FROM users WHERE name = '" . $_POST['real'] . "'");
    echo "FAIL_FLOOD_BYPASSED\n";
} catch (PDOException $e) {
    echo "flood_blocked=" . (strpos($e->getMessage(), 'RASP_SQLI_TOKEN_BREAK') !== false ? "yes" : "no") . "\n";
}

// 1b. A payload padded beyond the 64 KB fixed buffer is still tracked
$_GET = $_POST = [];
$pdo->exec("CREATE TABLE warmup (id INT)");
$_POST['big'] = "1 OR 1=1 /*" . str_repeat('a', 100000) . "*/";
try {
    $pdo->prepare("SELECT * FROM users WHERE id = " . $_POST['big']);
    echo "FAIL_BIG_BYPASSED\n";
} catch (PDOException $e) {
    echo "big_value_blocked=" . (strpos($e->getMessage(), 'RASP_SQLI_TOKEN_BREAK') !== false ? "yes" : "no") . "\n";
}

// 1c. Replacing a value under an existing key is noticed
$_POST['big'] = "2 OR 2=2";
try {
    $pdo->prepare("SELECT * FROM users WHERE id = " . $_POST['big']);
    echo "FAIL_REPLACED_BYPASSED\n";
} catch (PDOException $e) {
    echo "replaced_value_blocked=yes\n";
}

// 2. Deep 15-frame stack trace (> old 8-frame limit)
function deep_exec($pdo, $depth, $sql) {
    if ($depth > 0) {
        return deep_exec($pdo, $depth - 1, $sql);
    }
    return $pdo->query($sql);
}

@unlink('/tmp/sql_rasp_phpt_007.log');
try {
    deep_exec($pdo, 14, "SELECT * FROM users; DROP TABLE users");
} catch (PDOException $e) {
    echo "deep_blocked=yes\n";
}

$log_line = trim((string)@file_get_contents('/tmp/sql_rasp_phpt_007.log'));
$entry = json_decode($log_line, true);
echo "stack_gt_8=" . (is_array($entry) && isset($entry['stack']) && count($entry['stack']) >= 15 ? "yes" : "no") . "\n";

// 3. Whitelist check at frame #15+ (must be at exact line $wl_line!)
if (__LINE__ + 1 !== $wl_line) { echo "LINE_MISMATCH " . (__LINE__ + 1) . " != $wl_line\n"; }
deep_exec($pdo, 14, "SELECT * FROM users; SELECT 1");
echo "deep_whitelisted=yes\n";

@unlink('/tmp/sql_rasp_phpt_007.log');
@unlink('/tmp/sql_rasp_phpt_007_wl.conf');
?>
--EXPECT--
flood_blocked=yes
big_value_blocked=yes
replaced_value_blocked=yes
deep_blocked=yes
stack_gt_8=yes
deep_whitelisted=yes
