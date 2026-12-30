--TEST--
sql_rasp: mysqli_stmt::__construct, mysqli_stmt::prepare, mysqli_stmt_prepare hooks
--EXTENSIONS--
sql_rasp
mysqli
--INI--
sql_rasp.mode=block
sql_rasp.block_action=abort
sql_rasp.log_path=/tmp/sql_rasp_phpt_008.log
sql_rasp.whitelist_file=
--FILE--
<?php
@unlink('/tmp/sql_rasp_phpt_008.log');
$m = mysqli_init();

// 1. mysqli_stmt::__construct(mysqli $link, string $query) -> intercepted BEFORE orig_handler!
try {
    new mysqli_stmt($m, "SELECT 1; DROP TABLE users");
    echo "FAIL_CTOR_NOT_BLOCKED\n";
} catch (RuntimeException $e) {
    echo "stmt_ctor_blocked=" . ($e->getCode() === 403 ? "yes" : "no") . "\n";
}

// Verify log records mysqli_stmt::__construct driver label
$log = (string)@file_get_contents('/tmp/sql_rasp_phpt_008.log');
echo "logged_stmt_ctor=" . (strpos($log, '"driver":"mysqli_stmt::__construct"') !== false ? "yes" : "no") . "\n";

// 2. Verify mysqli_stmt::prepare and mysqli_stmt_prepare hooks are installed via extension info
ob_start();
phpinfo(INFO_MODULES);
$info = ob_get_clean();
// Active DB Hooks >= 14 (PDO 3 + mysqli OOP 4+ + mysqli proc 4+ + mysqli_stmt 3)
if (preg_match('/Active DB Hooks\s*=>\s*(\d+)/', $info, $matches)) {
    echo "hooks_ge_14=" . ((int)$matches[1] >= 14 ? "yes" : "no") . "\n";
} else {
    echo "hooks_ge_14=no\n";
}

@unlink('/tmp/sql_rasp_phpt_008.log');
?>
--EXPECT--
stmt_ctor_blocked=yes
logged_stmt_ctor=yes
hooks_ge_14=yes
