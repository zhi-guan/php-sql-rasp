--TEST--
sql_rasp: PDO parameterized query passes while SQLi concatenation blocks
--EXTENSIONS--
sql_rasp
pdo
pdo_sqlite
--INI--
sql_rasp.mode=block
sql_rasp.block_action=exception
sql_rasp.log_path=/tmp/sql_rasp_phpt_001.log
sql_rasp.whitelist_file=
--FILE--
<?php
@unlink('/tmp/sql_rasp_phpt_001.log');
$pdo = new PDO('sqlite::memory:');
$pdo->exec('CREATE TABLE users (id INT, name TEXT)');
$pdo->exec("INSERT INTO users VALUES (1, 'alice')");

// 1. Safe parameterized query with malicious-looking user input -> MUST PASS
$_GET['search'] = "' OR 1=1 -- ";
$stmt = $pdo->prepare('SELECT * FROM users WHERE name = ?');
$stmt->execute([$_GET['search']]);
echo "safe_param_ok\n";

// 2. Vulnerable string concatenation via PDO::prepare -> MUST BLOCK (Rule A)
try {
    $pdo->prepare("SELECT * FROM users WHERE name = '" . $_GET['search'] . "'");
    echo "FAIL_NOT_BLOCKED\n";
} catch (PDOException $e) {
    echo "blocked_rule_a=" . (strpos($e->getMessage(), 'RASP_SQLI_TOKEN_BREAK') !== false ? "yes" : "no") . "\n";
}

// 3. Stacked query without external input -> MUST BLOCK (Rule B)
try {
    $pdo->query("SELECT * FROM users WHERE id = 1; DROP TABLE users");
    echo "FAIL_STACKED_NOT_BLOCKED\n";
} catch (PDOException $e) {
    echo "blocked_rule_b=" . (strpos($e->getMessage(), 'SQLI_STACKED_QUERY') !== false ? "yes" : "no") . "\n";
}
@unlink('/tmp/sql_rasp_phpt_001.log');
?>
--EXPECT--
safe_param_ok
blocked_rule_a=yes
blocked_rule_b=yes
