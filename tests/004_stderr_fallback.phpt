--TEST--
sql_rasp: empty log_path silently falls back to stderr with valid JSON
--EXTENSIONS--
sql_rasp
pdo_sqlite
--INI--
error_log=
sql_rasp.mode=audit
sql_rasp.service_name=stderr-test-svc
sql_rasp.log_path=
sql_rasp.whitelist_file=
--FILE--
<?php
$pdo = new PDO('sqlite::memory:');
$pdo->exec('CREATE TABLE t (id INT)');
$pdo->query('SELECT * FROM t; SELECT 1');
echo "audit_finished\n";
?>
--EXPECTF--
{"ts":"%s","service":"stderr-test-svc","mode":"audit","action":"logged","rule":"SQLI_STACKED_QUERY","driver":"PDO::query",%s}
audit_finished
