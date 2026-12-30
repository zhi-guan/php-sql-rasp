--TEST--
sql_rasp: optional whitelist allows specific URI and default abort mode throws RuntimeException in CLI
--EXTENSIONS--
sql_rasp
pdo
pdo_sqlite
--INI--
sql_rasp.mode=block
sql_rasp.block_action=abort
sql_rasp.whitelist_file=/tmp/sql_rasp_phpt_003_wl.conf
sql_rasp.log_path=/tmp/sql_rasp_phpt_003.log
--FILE--
<?php
@unlink('/tmp/sql_rasp_phpt_003.log');
file_put_contents('/tmp/sql_rasp_phpt_003_wl.conf', "uri:/internal/export:*\n");

$pdo = new PDO('sqlite::memory:');
$pdo->exec('CREATE TABLE t (id INT)');

// 1. Whitelisted URI passes even with stacked query
$_SERVER['REQUEST_URI'] = '/internal/export/report';
$pdo->query('SELECT * FROM t; SELECT 1');
echo "whitelisted_ok\n";

// 2. Non-whitelisted URI triggers default abort (RuntimeException in CLI with code 403)
$_SERVER['REQUEST_URI'] = '/api/public';
try {
    $pdo->query('SELECT * FROM t; DROP TABLE t');
    echo "FAIL_NOT_BLOCKED\n";
} catch (RuntimeException $e) {
    echo "cli_abort_code=" . $e->getCode() . "\n";
}

@unlink('/tmp/sql_rasp_phpt_003_wl.conf');
@unlink('/tmp/sql_rasp_phpt_003.log');
?>
--EXPECT--
whitelisted_ok
cli_abort_code=403
