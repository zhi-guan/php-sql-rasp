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

// 2. Both prepare entry points. No server needed: the hook must fire before the original handler,
//    so an unconnected statement object is enough.
class UnconnectedStmt extends mysqli_stmt {
    public function __construct() {}
}
$stmt = new UnconnectedStmt();
foreach (['method' => function ($sql) use ($stmt) { return $stmt->prepare($sql); },
          'function' => function ($sql) use ($stmt) { return mysqli_stmt_prepare($stmt, $sql); }] as $name => $call) {
    try {
        $call("SELECT 1; DROP TABLE users");
        echo "FAIL_{$name}_NOT_BLOCKED\n";
    } catch (RuntimeException $e) {
        echo "stmt_prepare_$name=" . ($e->getCode() === 403 ? "yes" : "no") . "\n";
    }
}

@unlink('/tmp/sql_rasp_phpt_008.log');
?>
--EXPECT--
stmt_ctor_blocked=yes
logged_stmt_ctor=yes
stmt_prepare_method=yes
stmt_prepare_function=yes
