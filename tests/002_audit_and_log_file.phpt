--TEST--
sql_rasp: audit mode logs to file and does not block; UNION SELECT is audit-only by default
--EXTENSIONS--
sql_rasp
pdo
pdo_sqlite
--INI--
sql_rasp.mode=block
sql_rasp.block_action=exception
sql_rasp.log_path=/tmp/sql_rasp_phpt_002.log
sql_rasp.whitelist_file=
--FILE--
<?php
@unlink('/tmp/sql_rasp_phpt_002.log');
$pdo = new PDO('sqlite::memory:');
$pdo->exec('CREATE TABLE t1 (id INT)');
$pdo->exec('CREATE TABLE t2 (id INT)');
$pdo->exec('INSERT INTO t1 VALUES (1)');
$pdo->exec('INSERT INTO t2 VALUES (2)');

// UNION SELECT without Rule A match is audit-only by default -> executes AND logs
$rows = $pdo->query('SELECT id FROM t1 UNION SELECT id FROM t2')->fetchAll(PDO::FETCH_COLUMN);
echo "rows=" . implode(',', $rows) . "\n";

$log = @file_get_contents('/tmp/sql_rasp_phpt_002.log');
echo "logged_union=" . (strpos((string)$log, 'SQLI_UNION_SELECT') !== false ? "yes" : "no") . "\n";
echo "logged_action=" . (strpos((string)$log, '"action":"logged"') !== false ? "yes" : "no") . "\n";
@unlink('/tmp/sql_rasp_phpt_002.log');
?>
--EXPECT--
rows=1,2
logged_union=yes
logged_action=yes
