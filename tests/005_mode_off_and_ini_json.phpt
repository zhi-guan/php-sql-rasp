--TEST--
sql_rasp: unquoted mode=off reliably disables RASP and README php.ini block_response_body is valid JSON
--EXTENSIONS--
sql_rasp
pdo_sqlite
--INI--
sql_rasp.mode=off
sql_rasp.block_action=exception
sql_rasp.log_path=/tmp/sql_rasp_phpt_005.log
--FILE--
<?php
@unlink('/tmp/sql_rasp_phpt_005.log');
$pdo = new PDO('sqlite::memory:');
$pdo->exec('CREATE TABLE t (id INT)');

// 1. Unquoted mode=off is parsed as "" by PHP INI; RASP MUST be completely disabled!
$pdo->query('SELECT * FROM t; SELECT 1');
echo "off_passed=yes\n";
echo "off_no_log=" . (!file_exists('/tmp/sql_rasp_phpt_005.log') ? "yes" : "no") . "\n";

// 2. Verify README php.ini syntax for both unquoted mode=off and quoted block_response_body
$iniFile = '/tmp/sql_rasp_phpt_005_test.ini';
file_put_contents($iniFile, <<<'INI'
[sql_rasp]
extension = sql_rasp.so
sql_rasp.mode = off
sql_rasp.block_response_body = '{"code":403,"msg":"Forbidden: illegal SQL detected"}'
INI
);
$out = shell_exec(escapeshellarg(PHP_BINARY) . ' -n -c ' . escapeshellarg($iniFile) . ' -r ' . escapeshellarg(
    '$b = ini_get("sql_rasp.block_response_body"); $d = json_decode($b, true); ' .
    'echo (is_array($d) && ($d["code"] ?? 0) === 403 ? "ini_json_valid=yes" : "ini_json_valid=no") . "\n";'
));
echo trim((string)$out) . "\n";
@unlink($iniFile);
@unlink('/tmp/sql_rasp_phpt_005.log');
?>
--EXPECT--
off_passed=yes
off_no_log=yes
ini_json_valid=yes
