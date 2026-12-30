# RFC: 跨框架 PHP SQL 注入统一拦截扩展（`sql_rasp`）技术设计方案

- **状态**: Approved（已确认，进入实现阶段）
- **适用范围**: 全平台 50+ PHP 子项目（ThinkPHP 3.2 / 5.x / 6.x / 8.x、Yaf + Eloquent、Yaf + ThinkORM）
- **版本兼容目标**: PHP 7.3（当前线上） → PHP 8.5（2~3 个月内目标迁移版本），一套 C 源码双版本编译
- **源码位置**: 工作区独立子目录 `sql_rasp/`（独立维护，后续可手动编译安装进各 PHP 镜像）

---

## 1. 背景与目标

### 1.1 现状痛点
工作区内约 50+ PHP 服务存在大量历史 SQL 字符串拼接风险（如 `where("bus_id={$bus_id}")`、`whereRaw("title ~ '{$search}'")`、`Db::raw(...)`、原生 `query($sql)`、动态 `order($order)`），直接逐个改造面临三大困难：
1. **框架碎片化**：覆盖 ThinkPHP 3.2（`mysqli`）、ThinkPHP 5/6/8（`PDO`）、Yaf + Eloquent（`PDO` MySQL & PgSQL）、Yaf + ThinkORM（`PDO`）及 Hyperf（Swoole），无法在业务框架层写一套拦截器。
2. **改造与回归面巨大**：历史代码动辄数百处拼接，其中大量是内部变量或已隐式转整型，直接全量手工改造容易引入业务回归。
3. **现有防护仍有盲区**：
   - 已有外网 WAF 无法覆盖**内网服务间调用**、**Yar RPC**（`Yar_Server` 二进制协议）与**二次注入**，且看不到最终 SQL 语义，规则调严容易误杀正常业务（搜索、富文本、合同模板、支付回调验签）。
   - 开源方案 **OpenRASP（PHP 版）** 官方仅支持到 PHP 7.4，无法覆盖团队未来 2~3 个月内向 **PHP 8.5** 的升级迁移。

### 1.2 设计目标（Goals）
1. **框架无关、业务零侵入**：在统一基础镜像加载纯 C PHP 扩展 `sql_rasp.so`，无需改动 50+ 子项目业务代码。
2. **跨版本统一演进**：一套 C 源码同时编译适配 **PHP 7.3** 与 **PHP 8.5**（兼容 PHP 7.4/8.x 过渡环境）。
3. **低误报 + 精准定位**：工作在 DB 执行前最后一刻，参数化查询天然放行；命中时输出精确到 PHP 文件与行号的调用栈，将海量静态告警收敛为少量真实高危接口清单。
4. **安全可控灰度**：支持 `off` / `audit`（仅观测）/ `block`（阻断）三级模式与可选白名单热加载，与现有 `skywalking_agent.so`、`yaf.so`、`yar.so`、`swoole.so` 稳定共存。

### 1.3 非目标（Non-Goals）
- **不替代长期的参数化查询规范**：RASP 是纵深防御与止血/观测层，不承诺 100% 拦截单 Token 逻辑注入（如 `ORDER BY` 合法列名切换）或业务越权。
- **不实现重型 RASP 全家桶**：仅聚焦 SQL 注入（不 Hook 命令执行、SSRF、文件读写），确保扩展体积极小、性能损耗极低、可维护性高。
- **不修改业务输入数据**：绝不做全局 `addslashes` 或自动改写 SQL，避免数据污染与第三方回调验签失败。

---

## 2. 总体架构

```mermaid
flowchart TD
    Req["外部 HTTP / 内网调用 / Yar RPC / MQ 消费"] --> WAF["现有外网 WAF (仅覆盖外网 HTTP)"]
    WAF --> App["多框架业务代码\nTP3 / TP5 / TP6 / TP8 / Yaf+Eloquent / Yaf+ThinkORM"]
    Req -->|"内网 / Yar RPC"| App

    App -->|"TP3 走 mysqli"| MysqliHook["sql_rasp Hook\nmysqli::query / prepare / real_query / multi_query / execute_query"]
    App -->|"TP5-8 / ThinkORM / Eloquent 走 PDO"| PdoHook["sql_rasp Hook\nPDO::prepare / query / exec"]

    MysqliHook --> FastPath["Stage 0: Fast Path\n跳过事务控制 / SHOW COLUMNS / 白名单"]
    PdoHook --> FastPath

    FastPath -->|"放行"| OrigHandler["调用原始 PDO / mysqli Handler"]
    FastPath -->|"进入检测"| RuleA["Stage 1: 规则组 A (核心)\n外部入参 strstr 预筛 + SQL 词法跨 Token 边界检测"]

    RuleA -->|"命中注入"| Decision{"运行模式\nsql_rasp.mode"}
    RuleA -->|"未命中"| RuleB["Stage 2: 规则组 B (兜底)\n非字面量高危语法: 堆叠 / SLEEP / PG_SLEEP / OUTFILE / 注释符"]

    RuleB -->|"命中注入"| Decision
    RuleB -->|"通过"| OrigHandler

    Decision -->|"audit 模式"| LogPass["写结构化 JSON 日志 (含调用栈) -> 放行"]
    LogPass --> OrigHandler
    Decision -->|"block 模式"| LogBlock["写结构化 JSON 日志 -> 默认返回 HTTP 403 (可配抛异常)"]

    OrigHandler --> DB["MySQL / PostgreSQL"]
```

### 与现有基础设施的协同关系
- **与现有 WAF 互补**：WAF 在入口挡泛扫描与畸形包；`sql_rasp` 在数据库前挡 WAF 漏网的内网流量、Yar RPC、编码绕过与二次注入。
- **与 `skywalking_agent.so` 共存**：基础镜像中已全局加载 `skywalking_agent.so`（且显式设置了 `skywalking_agent.enable_zend_observer = 0`）。`sql_rasp` 不抢占全局 `zend_execute_internal` 钩子链，而是直接替换目标 DB 方法的 handler 指针，与 SkyWalking 互不干扰。

---

## 3. 底层 Hook 机制与 PHP 7.3 → 8.5 兼容设计

### 3.1 为什么选择“直接替换 Method Handler”

| Hook 方案 | PHP 7.3 支持 | PHP 8.5 支持 | 非 DB 函数性能开销 | 与 SkyWalking 冲突风险 | 拦截阻断能力 |
| :--- | :---: | :---: | :---: | :---: | :---: |
| `zend_observer` | 不支持 | 支持 | 仅观测目标函数 | 低 | 弱（设计用于只读观测） |
| `zend_execute_internal` | 支持 | 支持 | **高（拦截所有内置函数）** | **中~高（共享全局钩子链）** | 强 |
| **直接替换 `internal_function.handler`（采用）** | **支持** | **支持** | **零（仅触发于 DB 函数）** | **极低** | **强（可直接 403 或抛异常，不调原函数）** |

### 3.2 Hook 目标清单与模块加载顺序

在 `zend_module_entry` 中声明 `zend_module_dep`（将 `pdo`、`mysqli` 设为 `ZEND_MOD_OPTIONAL`），保证 `sql_rasp` 的 `PHP_MINIT_FUNCTION` 在 `pdo` 和 `mysqli` 注册完类与函数之后执行：

> **必须 Hook `PDO::prepare` 与 `mysqli::prepare`！**
> Eloquent、ThinkORM、TP5/6/8 的 `whereRaw("...")` 与 `where("id={$id}")` 在底层几乎全部走 `PDO::prepare()` 而非 `PDO::query()`。如果只 Hook `query()`，90% 以上的 ORM 拼接漏洞会漏防。

| 类别 | 目标类 / 函数表 | 目标方法 / 函数 | 备注 |
| :--- | :--- | :--- | :--- |
| **PDO 基类** | `CG(class_table)` → `"pdo"` | `prepare`, `query`, `exec` | 覆盖 PHP 7.3~8.5 全部 PDO MySQL / PgSQL 调用 |
| **PDO 8.4+ 驱动子类** | `CG(class_table)` → `"pdo\\mysql"`, `"pdo\\pgsql"` | `prepare`, `query`, `exec` | PHP 8.4+ `PDO::connect()` 可能返回子类；检查若覆盖了父类 handler 则一并 Hook |
| **mysqli 面向对象** | `CG(class_table)` → `"mysqli"` | `query`, `real_query`, `multi_query`, `prepare`, `execute_query` (PHP 8.2+) | 覆盖 TP3 (`mainsite`/`coach`/`membership`/`boss`/`iot`) 及 PHP 8.2+ 新 API |
| **mysqli 过程式** | `CG(function_table)` | `mysqli_query`, `mysqli_real_query`, `mysqli_multi_query`, `mysqli_prepare`, `mysqli_execute_query` (PHP 8.2+) | 覆盖直接过程式调用；第 1 个参数是 `$link`，第 2 个参数才是 `$query` |

**Handler 替换与透传流程**：
1. `MINIT` 阶段：查找 `zend_function *fn`，保存 `orig_handler = fn->internal_function.handler`，将其改写为 `sql_rasp_xxx_handler`。
2. 运行时进入 wrapper：
   - 若 `RASP_G(mode) == MODE_OFF`，直接 `orig_handler(INTERNAL_FUNCTION_PARAM_PASSTHRU); return;`。
   - **只读提取 SQL 参数**：通过 `ZEND_CALL_ARG(execute_data, arg_index)`（1-based）读取 `zval*`，不调用 `zend_parse_parameters`，避免干扰 `PDO::query` 等多态签名。
   - 执行检测：通过则直接 `orig_handler(INTERNAL_FUNCTION_PARAM_PASSTHRU)`；阻断则写日志并执行阻断动作（403 或抛异常）。
3. `MSHUTDOWN` 阶段：恢复所有原始 handler 指针，确保进程优雅退出无悬空指针。

### 3.3 PHP 7.3 与 PHP 8.5 核心 C API 差异兼容层

在头文件 `rasp_compat.h` 中集中封装以下跨版本差异，检测核心保持纯 C、零 Zend 依赖：

| 差异点 | PHP 7.3 实现 | PHP 8.0 ~ 8.5 实现 |
| :--- | :--- | :--- |
| 线程安全宏 `TSRMLS_*` | 部分 API 含 `TSRMLS_CC` | PHP 8.0 已彻底移除；NTS 模式下统一不写 `TSRMLS_*` |
| `PDOException` 类指针获取 | `zend_hash_str_find_ptr(CG(class_table), "pdoexception", ...)` | 相同（避免硬链接 `php_pdo_get_exception()` 符号依赖） |
| `zend_fetch_debug_backtrace` | 4 参数 `(zval*, int, int, int)` | 相同 |
| `php_stream` 请求体读取 | `SG(request_info).request_body` | 相同；读取后必须调用 `php_stream_rewind()` |
| `ZEND_ARG_INFO` 声明 | 宽松校验 | PHP 8.0+ 要求扩展导出函数严格带 `arginfo` |
| `mysqli::execute_query` / `Pdo\Mysql` | 不存在，查表返回 `NULL` 自动跳过 | `#if PHP_VERSION_ID >= 80200` / `>= 80400` 自动启用对应 Hook |

### 3.4 零 `malloc` 热路径内存安全架构（千万级用户防泄漏保障）

针对长驻 PHP-FPM（NTS）Worker 进程最敏感的内存泄漏与 glibc 堆碎片问题，`sql_rasp` 在架构上彻底消除了请求热路径上的动态 C 堆分配：

| 热路径模块 | 内存分配策略 | 单 Worker 内存上界 |
| :--- | :--- | :--- |
| **入参收集（`rasp_input.c`）** | 固定内联 64 KB Arena + 128 项固定数组（常规请求 **0 次分配**）；超出部分转存到 Zend 请求级内存（`emalloc`），不丢弃入参 | 约 110 KB 恒定（含入参索引）；转存部分 ≤16 MB，且受 `memory_limit` 余量约束，请求结束归零 |
| **SQL 词法切分（`rasp_tokenizer.c`）** | 复用 `RASP_G(tok_scratch[4096])` 固定缓冲（**0 次 `malloc`/`realloc`/`free`**） | 96 KB（恒定） |
| **JSON 解析（`rasp_json.c`）** | 在请求体缓冲内原地解码，字符串长度不限（**0 次 `malloc`/`free`**） | 0 堆内存 |
| **日志格式化（`rasp_logger.c`）** | 32 KB 栈上定长缓冲 `rasp_fbuf_t`（**0 次 `malloc`/`free`**） | 0 堆内存 |
| **>4KB 请求体读取** | ≤4KB 走栈缓冲；>4KB 使用 Zend `emalloc`/`efree`，即使中途 `zend_bailout` 也由 Zend MM 强制回收 | ≤8 MB（扫描后立即释放） |
| **可选白名单（`rasp_whitelist.c`）** | 未配置时占 0 字节；配置后硬限 4096 条，仅文件 `mtime` 变更时重载，`GSHUTDOWN` 全量释放 | 有界 |

由此保证：**无论单个 FPM Worker 连续处理 1 万次还是 1 亿次请求，也不论发生多少次 `zend_bailout()` 403 拦截，扩展自身内存占用严格恒定（约 210 KB，不含超大请求的请求级临时内存），从根源上杜绝请求级内存泄漏。**

### 3.5 特殊项目边界：`eventbus`（Hyperf / Swoole 协程）
`eventbus` 使用独立镜像 `hyperf/hyperf:8.0-alpine-v3.12-swoole`（Alpine `musl` + Swoole 单线程多协程）。由于协程并发会共享 PHP 进程级 Globals，一期 `sql_rasp` 专注覆盖全部 ~50 个 PHP-FPM 子项目；`eventbus` 建议在应用层单独加 Hyperf DB Listener + HTTP Middleware。

---

## 4. 检测引擎详细设计

### 4.1 Stage 0: Fast Path（性能与稳定性防线）
1. **长度与前缀过滤**：
   - `sql_len < 6` 直接放行；
   - 仅放行经过严格校验的单条固定语句：事务控制（`BEGIN` / `COMMIT` / `ROLLBACK` / `START TRANSACTION` 等完整匹配）、`SET NAMES <字符集>`、`SAVEPOINT <名称>`、不含 `WHERE`/`LIKE` 的 `SHOW`、`DESC`/`DESCRIBE <表>`；含分号、括号、注释符的一律进入检测，`EXPLAIN` 与其他 `SET` 不跳过；
   - 不按长度截断：任意长度的 SQL 都完整扫描（只检测首尾会留下可被填充数据利用的盲区）。
2. **白名单命中**：
   - 先匹配 `REQUEST_URI` 前缀与 `sql_prefix`；
   - 规则命中后再取调用栈并匹配 `file:line` 白名单（正常放行的 SQL 绝不调用 `zend_fetch_debug_backtrace()`）。

### 4.2 Stage 1: 规则组 A — 外部输入跨越 SQL 词法边界检测（核心算法）

#### 第一步：惰性收集外部输入（每个请求最多收集一次）
仅当请求首次执行到需要检测的 SQL 时，收集并缓存到 `RASP_G(inputs)`：
- 来源：`$_GET`、`$_POST`、`$_COOKIE`，以及 `SG(request_info).request_body`（JSON / 表单 / 原始文本，按内容而非 Content-Type 判断；最多读取 8MB，**读完恢复流位置** 确保不破坏后续 `file_get_contents('php://input')`）。
- **噪声过滤**：
  - 丢弃长度 `< 3` 的值；
  - 丢弃仅含安全字符 `[a-zA-Z0-9_.\-:@/]` 的纯安全值（无空白、无引号、无分号/括号/注释符）；
  - 每个请求只构建一次入参索引（排序 + 前缀过滤），之后每条 SQL 只扫描一遍，耗时与入参数量基本无关；
  - 单条 SQL 的比较量超过 1 GB（约 0.1 秒，仅刻意构造的自相似数据会触及）时，按阻断级 `RASP_INPUT_COMPLEXITY` 处理，不静默放行；
  - 不限制条数与单值长度，避免用填充数据把真正的注入参数挤出检测范围；
  - 请求体超过 8 MB 或内存余量不足、无法完整检查时，每个请求记录一条审计级 `RASP_INPUT_INCOMPLETE` 日志。

#### 第二步：`strstr` 预筛 + 词法边界判定
1. 遍历候选入参，用 `strstr(sql, param_val)` 检查是否原样出现在 SQL 中（绝大多数 PDO 参数化查询在此 0 命中，微秒级放行）。
2. 命中区间 `[pos, pos + len)` 后，用内置轻量 MySQL & PgSQL 词法切分器（处理单/双引号、反引号、`\` 与 `''` 转义、`$$` 美元引号、`#`/`--`/`/**/` 注释）切分 SQL：
   - 区间完全落在**单个**字符串字面量 Token 内 → 未破坏 SQL 语法结构，放行；
   - 区间跨越 **≥ 2 个 Token**（如 `' OR 1=1 -- `、`123 OR SLEEP(5)`、`a' OR pg_sleep(5)::text='`）→ 命中 `RASP_SQLI_TOKEN_BREAK`。

### 4.3 Stage 2: 规则组 B — 无入参依赖的高危语法兜底

专门拦截 **Yar RPC**、**二次注入**、**解码后拼接** 等流量。**所有规则仅在非字符串字面量 Token 流上执行**，避免误杀业务文本：

| 规则 ID | 检测逻辑（非字符串字面量 Token） | 一期默认级别 | 说明 |
| :--- | :--- | :---: | :--- |
| `SQLI_STACKED_QUERY` | 出现 `;` Token 且后续仍有非空白/非注释 Token | `block` | 拦截堆叠查询（如 `; DROP TABLE`） |
| `SQLI_DANGEROUS_FUNC` | 函数调用 `SLEEP(`、`BENCHMARK(`、`PG_SLEEP(`、`UPDATEXML(`、`EXTRACTVALUE(`、`LOAD_FILE(`、`SYS_EVAL(` | `block` | 拦截时间盲注、报错注入、读文件 |
| `SQLI_FILE_IO` | `INTO OUTFILE` / `INTO DUMPFILE` / PgSQL `COPY ... TO PROGRAM` | `block` | 拦截写 Webshell 与命令执行 |
| `SQLI_COMMENT_TRUNC` | 出现 `-- `（后跟空白/换行）、`#` 或 `/*!` 内联注释 | `audit` | 一期先观测，排查 DBA 注释或框架行为后再切 `block` |
| `SQLI_SENSITIVE_META` | 查 `information_schema` / `pg_catalog` / `mysql.user` / `performance_schema` | `audit` | 一期先观测，排查 ORM 元数据查询 |
| `SQLI_UNION_SELECT` | 无规则 A 命中时出现 `UNION [ALL] SELECT` | `audit` | 少数历史报表可能手写 `UNION`（若同时命中规则 A 则直接由规则 A 拦截） |

---

## 5. 配置、日志、阻断与可选白名单

### 5.1 `php.ini` 配置清单
鉴于基础镜像 `www.conf` 默认 `;clear_env = no`（PHP-FPM Worker 不继承容器环境变量），统一通过 `/usr/local/etc/php/conf.d/z-sql-rasp.ini` 配置（与 `z-skywalking.ini` 保持一致）：

```ini
[sql_rasp]
extension = sql_rasp.so

; 运行模式: off | audit | block
sql_rasp.mode = audit

; 服务名（便于多服务日志聚合）
sql_rasp.service_name = SASS-online-mainsite

; 日志文件路径：生产 FPM 强烈建议配置可写路径；留空或不可写时不报错，自动降级走 PHP error_log / FPM SAPI 日志通道
sql_rasp.log_path = /var/log/php/sql_rasp.log

; 可选白名单文件路径：留空则默认不启用、不报错；后续按需指定本地文件或挂载 K8s ConfigMap
sql_rasp.whitelist_file =

; 阻断动作: abort (默认，HTTP 返回 403 JSON 并中止请求；CLI 抛 RuntimeException)
;          exception (PDO 抛 PDOException / mysqli 返回 false，交由框架处理)
sql_rasp.block_action = abort
sql_rasp.block_http_code = 403
sql_rasp.block_response_body = '{"code":403,"msg":"Forbidden: illegal SQL detected"}'

; 白名单热加载检查间隔（秒）
sql_rasp.whitelist_reload_interval = 30

; 细粒度规则开关
sql_rasp.rule_a_enabled = 1
sql_rasp.rule_b_block_rules = SQLI_STACKED_QUERY,SQLI_DANGEROUS_FUNC,SQLI_FILE_IO
sql_rasp.rule_b_audit_rules = SQLI_COMMENT_TRUNC,SQLI_SENSITIVE_META,SQLI_UNION_SELECT

; 同源（完整调用栈 + rule）限流：每进程每分钟最多写 N 条日志；被丢弃的条数记入下一条日志的 suppressed 字段
sql_rasp.log_rate_limit_per_min = 60
```

### 5.2 日志输出与降级策略
- 配置了 `sql_rasp.log_path` 且可写 → 以 `O_APPEND` 原子写入 JSON Lines；
- 未配置（为空）或文件打开/写入失败 → **不报错、不影响业务**，静默降级输出到 `stderr`。

日志格式示例（单行 JSON）：
```json
{
  "ts": "2026-12-29T22:55:10+08:00",
  "service": "SASS-online-member",
  "mode": "block",
  "action": "blocked",
  "rule": "RASP_SQLI_TOKEN_BREAK",
  "driver": "PDO::prepare",
  "uri": "/api/course/detail",
  "method": "POST",
  "client_ip": "10.0.12.34",
  "matched_param": {
    "source": "POST",
    "key": "bus_id",
    "value": "123 OR SLEEP(5)"
  },
  "sql": "SELECT sub_mch_id FROM rb_ad_pay_conf WHERE ( bus_id=123 OR SLEEP(5) and deleted=0 )",
  "stack": [
    "/code/member/app/common/service/AdCourse.php:114",
    "/code/member/app/api/controller/Course.php:58"
  ]
}
```

### 5.3 两种阻断方式
- **`abort`（默认）**：Web/FPM 请求下通过 SAPI 设置 HTTP 403 状态码、`Content-Type: application/json; charset=utf-8`，输出 `block_response_body`，调用 `zend_bailout()` 安全结束当前请求（不杀 Worker 进程）；CLI 模式下自动转为抛 `RuntimeException`。
- **`exception`（可选）**：对 PDO 抛出 `PDOException`（SQLSTATE `42000`），对 mysqli 返回 `false`，交由业务框架现有异常处理器统一兜底。

### 5.4 白名单机制（纯可选配置）
仅在 `php.ini` 预留 `sql_rasp.whitelist_file =`；**不配置或文件不存在时默认不启用、绝不报错**。未来按需指定文件路径或挂载 K8s ConfigMap 后，每 30 秒通过 `stat()` 检查 `mtime` 自动热重载，无需重启 PHP-FPM：
```text
# 格式: <type>:<pattern>[:<rule_id|*>]
file:/code/mainsite/App/Report/Model/StatModel.class.php:218:SQLI_UNION_SELECT
uri:/internal/bi/export:*
sql_prefix:SELECT COLUMN_NAME FROM information_schema.COLUMNS:SQLI_SENSITIVE_META
```

---

## 6. 目录结构与双版本编译

在工作区根目录下创建独立子目录 `sql_rasp/` 单独维护，便于编译后手动安装进各 PHP 镜像：

```text
sql_rasp/
├── RFC.md                 # 本技术设计文档
├── README.md              # 编译、安装与配置指南
├── config.m4              # phpize 构建配置
├── php_sql_rasp.h         # 模块定义、Globals、INI 配置
├── rasp_compat.h          # PHP 7.3 ~ PHP 8.5 API 兼容层
├── sql_rasp.c             # 扩展生命周期、PDO/mysqli Hook、403/异常阻断
├── rasp_input.c           # 外部输入惰性收集（含 php://input 无损读取）
├── rasp_json.c            # 纯 C 轻量 JSON 叶子字符串提取与 JSON 转义
├── rasp_tokenizer.c       # 纯 C MySQL & PostgreSQL SQL 词法切分器
├── rasp_detector.c        # 纯 C 双层检测引擎（Fast Path + 规则组 A/B）
├── rasp_whitelist.c       # 纯 C 可选白名单解析与 mtime 热重载
├── rasp_logger.c          # 纯 C JSON Lines 日志写入、stderr 降级与限流
├── docker/                # PHP 7.3 / PHP 8.5 编译与测试 Dockerfile
└── tests/                 # 纯 C 单元测试（ASan/UBSan）+ PHP phpt 测试套件
```

编译命令（PHP 7.3 与 PHP 8.5 镜像内完全相同）：
```bash
cd sql_rasp
phpize && ./configure --enable-sql-rasp && make -j$(nproc) && make install
```

---

## 7. 测试、稳定性与性能验收标准

1. **纯 C 核心单元测试**：`gcc -Wall -Wextra -Werror -fsanitize=address,undefined` 覆盖词法切分、规则 A/B 正反例（含 MySQL & PgSQL）、JSON 提取与转义、白名单解析与热重载、日志降级与限流，0 警告、0 内存错误。
2. **PHP 7.3 / 8.5 双版本 `phpt` 集成测试**：覆盖 `PDO::prepare/query/exec`、`mysqli` OOP/过程式、参数化查询零误报、`php://input` 完整性、`abort`(403) 与 `exception` 模式、`log_path` 与 `stderr` 降级、白名单放行、与 `skywalking_agent.so` 共存。
3. **线上灰度验收红线**：P99 延迟增量 `< 1ms`，QPS 降幅 `< 2%`，CPU 增量 `< 3%`，30 分钟压测 0 core dump / 0 内存泄漏。

---

## 8. 分阶段灰度上线与回滚预案

- **Phase 0（第 1~2 周）**：在 PHP 7.3 与 PHP 8.5 测试环境启用 `audit` 模式验证稳定性与性能。
- **Phase 1（第 3 周）**：线上选 2 个非核心 PHP 7.3 服务（TP + Yaf）灰度 `audit` 72 小时。
- **Phase 2（第 4~5 周）**：PHP 7.3 全量开 `audit`，收敛极少数误报并导出真实高危拼接清单。
- **Phase 3（第 6~8 周）**：按风险优先级分批切换为 `block`（默认 403）。
- **Phase 4（第 2~3 个月）**：PHP 8.5 迁移镜像同步内置 `sql_rasp.so`，并对盲区（如动态 `ORDER BY`）定向修复。
- **分钟级回滚**：将 `z-sql-rasp.ini` 的 `sql_rasp.mode` 改为 `off` 滚动重启即可完全透传关闭。

---

## 9. 评审决策记录（已确认）

| 决策项 | 确认结论 |
| :--- | :--- |
| 1. 日志采集方式 | 支持 `sql_rasp.log_path` 指定文件；不配置或不可写时不报错，自动静默降级输出到 `stderr` |
| 2. 阻断响应形态 | 同时支持 `abort`（返回 403 JSON）与 `exception`（抛异常/返回 false），可配置，**默认 `abort` 返回 403** |
| 3. 规则 B 灰度策略 | `SQLI_COMMENT_TRUNC` 与无入参命中的 `SQLI_UNION_SELECT` 一期先放 `audit` 观测 |
| 4. 源码维护位置 | 在工作区创建独立子目录 `sql_rasp/` 单独维护，便于后续手动编译安装进各 PHP 镜像 |
| 5. 白名单机制 | 仅在 `php.ini` 预留可选配置项 `sql_rasp.whitelist_file =`，不配置则默认不启用、不报错；按需指定本地文件或挂 K8s ConfigMap |
