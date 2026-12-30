--TEST--
sql_rasp: __toString() objects (incl. TOCTOU) and SQLi in array keys are caught
--EXTENSIONS--
sql_rasp
pdo_sqlite
--INI--
sql_rasp.mode=block
sql_rasp.block_action=exception
sql_rasp.log_path=/tmp/sql_rasp_phpt_006.log
sql_rasp.whitelist_file=
--FILE--
<?php
@unlink('/tmp/sql_rasp_phpt_006.log');
$pdo = new PDO('sqlite::memory:');
$pdo->exec('CREATE TABLE users (id INT, name TEXT)');
$pdo->exec("INSERT INTO users VALUES (1, 'alice')");

class SqlObj {
    public $sql;
    public function __construct($sql) { $this->sql = $sql; }
    public function __toString() { return $this->sql; }
}

class ToctouSqlObj {
    public $calls = 0;
    public function __toString() {
        $this->calls++;
        if ($this->calls === 1) {
            return "SELECT id FROM users WHERE id = 1";
        }
        return "SELECT id FROM users; DROP TABLE users";
    }
}

// 1. Malicious __toString() object -> MUST BLOCK
try {
    $pdo->query(new SqlObj("SELECT * FROM users; DROP TABLE users"));
    echo "FAIL_TOSTRING_NOT_BLOCKED\n";
} catch (PDOException $e) {
    echo "tostring_blocked=" . (strpos($e->getMessage(), 'SQLI_STACKED_QUERY') !== false ? "yes" : "no") . "\n";
}

// 2. TOCTOU __toString() object -> __toString() called ONCE, benign SQL executes, table intact
$toctou = new ToctouSqlObj();
$rows = $pdo->query($toctou)->fetchAll(PDO::FETCH_COLUMN);
echo "toctou_calls=" . $toctou->calls . "\n";
echo "toctou_rows=" . implode(',', $rows) . "\n";

// 3. SQLi payload in $_POST array key (column name injection) -> MUST BLOCK via Rule A
$_POST['filter'] = ["id=1 OR 1=1 -- " => "x"];
$col = array_key_first($_POST['filter']);
try {
    $pdo->prepare("SELECT * FROM users WHERE $col = 1");
    echo "FAIL_KEY_NOT_BLOCKED\n";
} catch (PDOException $e) {
    echo "array_key_blocked=" . (strpos($e->getMessage(), 'RASP_SQLI_TOKEN_BREAK') !== false ? "yes" : "no") . "\n";
}

@unlink('/tmp/sql_rasp_phpt_006.log');
?>
--EXPECT--
tostring_blocked=yes
toctou_calls=1
toctou_rows=1
array_key_blocked=yes
