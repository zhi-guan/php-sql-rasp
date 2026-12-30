# sql_rasp — 跨框架 PHP SQL 注入统一拦截扩展

轻量级纯 C PHP 扩展，通过直接 Hook `PDO` 与 `mysqli` 底层方法，跨框架统一拦截与观测 SQL 注入（ThinkPHP 3/5/6/8、Yaf + Eloquent、Yaf + ThinkORM，兼容 MySQL & PostgreSQL）。

一套 C 源码同时支持 **PHP 7.3 ~ PHP 8.5** 编译。详细设计见 [RFC.md](RFC.md)。

## 快速编译与安装

在目标 PHP 容器（PHP 7.3 或 PHP 8.5）内执行：

```bash
cd sql_rasp
phpize
./configure --enable-sql-rasp
make -j$(nproc)
make install
```

验证安装：

```bash
php -d extension=sql_rasp.so -m | grep sql_rasp
php -d extension=sql_rasp.so --ri sql_rasp
```

## 推荐配置（`z-sql-rasp.ini`）

在 `/usr/local/etc/php/conf.d/z-sql-rasp.ini` 中配置：

```ini
[sql_rasp]
extension = sql_rasp.so

; off | audit (先观测) | block (拦截)
; 支持不加引号的 off / 0 / false，也支持 "off"
sql_rasp.mode = audit

; 服务名（日志聚合用）
sql_rasp.service_name = SASS-online-member

; 日志文件路径（生产 FPM 强烈建议配置可写路径，避免受 FPM zlog 单行长度限制）
; 留空或不可写时不报错，自动降级走 PHP error_log / FPM SAPI 日志通道（不会因 catch_workers_output=no 丢弃）
sql_rasp.log_path = /var/log/php/sql_rasp.log

; 阻断方式: abort (默认，HTTP 返回 403 JSON 并中止请求) | exception (PDO 抛 PDOException / mysqli 返回 false)
sql_rasp.block_action = abort
sql_rasp.block_http_code = 403
sql_rasp.block_response_body = '{"code":403,"msg":"Forbidden: illegal SQL detected"}'

; 可选白名单文件路径；留空则不启用、不报错
sql_rasp.whitelist_file =
sql_rasp.whitelist_reload_interval = 30

; 规则配置（一期将注释截断与无入参 UNION 先放 audit 观测）
sql_rasp.rule_a_enabled = 1
sql_rasp.rule_b_block_rules = SQLI_STACKED_QUERY,SQLI_DANGEROUS_FUNC,SQLI_FILE_IO
sql_rasp.rule_b_audit_rules = SQLI_COMMENT_TRUNC,SQLI_SENSITIVE_META,SQLI_UNION_SELECT

; 同源（完整调用栈 + 规则）告警限流（每进程每分钟最大条数）；丢弃的条数会记入下一条日志的 suppressed 字段
sql_rasp.log_rate_limit_per_min = 60
```

## 规则与告警

| 规则 ID | 级别 | 含义 |
| :--- | :--- | :--- |
| `RASP_SQLI_TOKEN_BREAK` | 阻断 | 外部入参破坏了 SQL 词法结构（规则 A） |
| `RASP_INPUT_COMPLEXITY` | 阻断 | 入参与 SQL 的比较量超过上限，仅刻意构造的数据会触及 |
| `RASP_INPUT_INCOMPLETE` | 仅记录 | 请求体超过 8 MB 或内存余量不足，部分入参未检查（每个请求最多一条） |
| `SQLI_*` | 可配置 | 规则 B，级别由 `rule_b_block_rules` / `rule_b_audit_rules` 决定 |

- `RASP_INPUT_COMPLEXITY` 与规则 A 一样不能通过 `rule_b_*` 降级，只能用白名单豁免，或设 `rule_a_enabled = 0` 关闭整个规则 A。
- 若 MySQL 可执行注释（`/*!版本号 ... */`）使用了过多不同的版本号，`SQLI_COMMENT_TRUNC` 会按阻断级处理。
- “阻断”级规则只在 `sql_rasp.mode = block` 时真正拦截。灰度阶段建议对以上规则 ID 分别配置告警。

## 本地测试

### 1. 纯 C 核心单元测试（含 ASan / UBSan 内存检测）

```bash
gcc -std=c99 -D_POSIX_C_SOURCE=200809L -O1 -g -Wall -Wextra -Werror -fsanitize=address,undefined \
    -I. tests/c_unit_test.c rasp_json.c rasp_tokenizer.c rasp_detector.c rasp_whitelist.c rasp_logger.c \
    -o tests/c_unit_test
./tests/c_unit_test
```

### 2. Docker 双版本编译与 `phpt` 集成测试

```bash
# PHP 7.3
docker build -f docker/Dockerfile.php73 -t sql-rasp-test:php73 .

# PHP 8.5
docker build -f docker/Dockerfile.php85 -t sql-rasp-test:php85 .
```
