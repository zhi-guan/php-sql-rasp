# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

`sql_rasp` is a pure-C PHP extension that hooks `PDO` and `mysqli` methods to detect, log and optionally block SQL injection just before a query reaches the DB. One source tree must compile on PHP 7.3 through 8.5. `RFC.md` (Chinese) is the approved design document and explains the reasoning behind most constraints below; `README.md` covers install and INI configuration.

## Commands

C unit tests (no PHP needed; the fastest loop for tokenizer, detector, JSON, whitelist and logger changes):

```bash
gcc -std=c99 -D_POSIX_C_SOURCE=200809L -O1 -g -Wall -Wextra -Werror -fsanitize=address,undefined \
    -I. tests/c_unit_test.c rasp_json.c rasp_tokenizer.c rasp_detector.c rasp_whitelist.c rasp_logger.c \
    -o tests/c_unit_test && ./tests/c_unit_test
```

There is no test filter: to run one group, temporarily comment out the other `test_*()` calls in `main()`. On macOS this also leaves an un-ignored `tests/c_unit_test.dSYM/`; delete it.

Extension build plus phpt tests on both ends of the supported range (the phpt suite runs during the image build):

```bash
docker build -f docker/Dockerfile.php73 -t sql-rasp-test:php73 .
docker build -f docker/Dockerfile.php85 -t sql-rasp-test:php85 .
```

Single phpt test, using a built image:

```bash
docker run --rm sql-rasp-test:php85 sh -c \
  'NO_INTERACTION=1 php run-tests.php -p /usr/local/bin/php -q --show-diff -d extension=sql_rasp.so tests/001_pdo_safe_and_block.phpt'
```

With a local PHP toolchain: `phpize && ./configure --enable-sql-rasp && make`, then `NO_INTERACTION=1 make test TESTS=tests/001_pdo_safe_and_block.phpt`. `make test` already loads the built module; do not also pass `-d extension=`, the "already loaded" warning fails the tests.

## Architecture

**Two layers.** Only `sql_rasp.c`, `rasp_input.c`, `php_sql_rasp.h` and `rasp_compat.h` may use Zend/PHP APIs. The other modules (`rasp_detector`, `rasp_tokenizer`, `rasp_json`, `rasp_whitelist`, `rasp_logger`) are plain C99 with no Zend dependency, which is what lets the unit tests compile without PHP. PHP version differences belong in `rasp_compat.h`.

**Hooking.** At MINIT, `rasp_install_all_hooks()` overwrites `internal_function.handler` for each target method or function and saves the original in `g_hooks[]`; MSHUTDOWN restores them. `zend_execute_internal` and `zend_observer` are deliberately not used (cost, and coexistence with `skywalking_agent.so`). Each slot has its own trampoline that passes its index to `rasp_dispatch_hook()`, so a new hook needs a `RASP_DEFINE_TRAMPOLINE(n)`, an install call and room under `RASP_MAX_HOOK_SLOTS`. The SQL argument is read directly from the call frame, never through `zend_parse_parameters`; it is argument 1 for methods and 2 for procedural `mysqli_*`.

**Dispatch order** (`rasp_dispatch_hook`): fast skip → whitelist reload → `*`-rule URI/SQL whitelist → input collection → detection → rule-specific URI/SQL whitelist → backtrace and `file:` whitelist → rate-limited log → block or call the original. The backtrace is expensive and must only be taken after a rule hits. `RASP_G(in_hook)` is the re-entrancy guard; every exit path, including the one before `zend_bailout()`, must reset it.

**Detection** (`rasp_detect_sql`):
- Fast skip: only exact, verified boilerplate (`BEGIN`, `SET NAMES x`, `SHOW TABLES`...). Everything else is scanned in full, whatever its length.
- Rule A (`RASP_SQLI_TOKEN_BREAK`, always block-level): a suspicious request input appears verbatim in the SQL and spans two or more tokens, or touches a comment or unclosed string. Number/comma lists are exempt. Parameterized queries pass because the value never appears in the SQL.
- Rule B (`SQLI_*`): token patterns that need no request input (Yar RPC, second-order injection). String literals are single tokens, so their contents never match. A block-level match wins over an audit-level one.
- Lexing depends on the dialect (PDO driver name, or MySQL for mysqli). Because the server version is unknown, SQL with MySQL/MariaDB executable comments is scanned several times, as servers that do and do not execute them (`detect_dialect`).
- Rule A cost must not depend on the number of inputs: `rasp_input_index_build()` runs once per request, then `rule_a_scan()` looks up each SQL position once, for the longest input only. `test_rule_a_against_oracle` checks it against a brute-force definition. Exhausting the work budget is a block-level `RASP_INPUT_COMPLEXITY`.
- Do not add caps on matches, inputs or lengths: every earlier cap was a bypass by padding. Anything that cannot be inspected must be logged (`RASP_INPUT_INCOMPLETE`).

A new Rule B rule touches: the bitmask and default masks in `rasp_detector.h`, `rasp_parse_rule_b_mask()`, `eval_rule_b_mask()`, and the INI default strings in `sql_rasp.c` (which duplicate the default masks).

**Input collection** (`rasp_input.c`): reads GET, POST, COOKIE (values and keys) and the raw body lazily. It re-collects when a superglobal changes or more of the body has been read, and never forgets earlier values. The body format is decided by content, not by Content-Type. The `php://input` position must be restored after reading.

## Constraints

- **No `malloc`/`free` on the request path.** Use the fixed buffers in module globals or the stack; this prevents leaks across `zend_bailout()` in long-lived FPM workers. Inputs and bodies that outgrow them use `emalloc`, after checking `rasp_has_memory_headroom()`. The exception is whitelist reloads.
- **Fail open and silent.** A missing whitelist or unwritable log path must never raise a PHP error; logging falls back to the PHP error log.
- **Never modify the SQL or user input.**
- Blocking requires both `mode=block` and a block-level rule. `block_action=abort` sends the 403 body and bails out under web SAPIs but throws `RuntimeException` in CLI; phpt test 009 covers the 403 path through the built-in web server. `block_action=exception` throws `PDOException` for PDO and returns `false` for mysqli.
- NTS PHP-FPM is the target. Swoole/Hyperf coroutines are out of scope because they share the process globals.

## Test notes

- phpt tests use in-memory `pdo_sqlite`, so no DB server is needed. `mysqli_stmt` hooks are tested on unconnected objects; the other mysqli hooks have no phpt coverage.
- `.gitignore` excludes `tests/*.php` and `tests/*.sh` (generated by run-tests), so helper files with those names will not be committed.
