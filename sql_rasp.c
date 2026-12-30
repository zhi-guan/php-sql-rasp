#ifdef HAVE_CONFIG_H
# include "config.h"
#endif

#include <string.h>
#include <stdio.h>
#include <time.h>

#include "php.h"
#include "php_ini.h"
#include "ext/standard/info.h"
#include "main/SAPI.h"
#include "main/php_output.h"
#include "zend_exceptions.h"

#include "php_sql_rasp.h"
#include "rasp_detector.h"
#include "rasp_input.h"
#include "rasp_whitelist.h"
#include "rasp_logger.h"

ZEND_DECLARE_MODULE_GLOBALS(sql_rasp)

#define RASP_MAX_STACK_FRAMES 32
#define RASP_MAX_HOOK_SLOTS   24

typedef struct {
    zend_function *fn;
    zif_handler    orig_handler;
    zif_handler    hook_handler;
    const char    *label;
    uint32_t       sql_arg_index; /* 1-based argument index */
    int            is_pdo;
    int            is_ctor;       /* 1 for constructors like mysqli_stmt::__construct */
    rasp_dialect_t dialect;
    int            active;
} rasp_hook_slot_t;

static rasp_hook_slot_t g_hooks[RASP_MAX_HOOK_SLOTS];

/* Forward declaration of unified dispatch function */
static void rasp_dispatch_hook(size_t slot_idx, INTERNAL_FUNCTION_PARAMETERS);

#define RASP_DEFINE_TRAMPOLINE(idx) \
    static void rasp_trampoline_##idx(INTERNAL_FUNCTION_PARAMETERS) { \
        rasp_dispatch_hook((idx), INTERNAL_FUNCTION_PARAM_PASSTHRU); \
    }

RASP_DEFINE_TRAMPOLINE(0)
RASP_DEFINE_TRAMPOLINE(1)
RASP_DEFINE_TRAMPOLINE(2)
RASP_DEFINE_TRAMPOLINE(3)
RASP_DEFINE_TRAMPOLINE(4)
RASP_DEFINE_TRAMPOLINE(5)
RASP_DEFINE_TRAMPOLINE(6)
RASP_DEFINE_TRAMPOLINE(7)
RASP_DEFINE_TRAMPOLINE(8)
RASP_DEFINE_TRAMPOLINE(9)
RASP_DEFINE_TRAMPOLINE(10)
RASP_DEFINE_TRAMPOLINE(11)
RASP_DEFINE_TRAMPOLINE(12)
RASP_DEFINE_TRAMPOLINE(13)
RASP_DEFINE_TRAMPOLINE(14)
RASP_DEFINE_TRAMPOLINE(15)
RASP_DEFINE_TRAMPOLINE(16)
RASP_DEFINE_TRAMPOLINE(17)
RASP_DEFINE_TRAMPOLINE(18)
RASP_DEFINE_TRAMPOLINE(19)
RASP_DEFINE_TRAMPOLINE(20)
RASP_DEFINE_TRAMPOLINE(21)

static int rasp_str_eq_ci(const char *a, const char *b) {
    if (!a || !b) {
        return 0;
    }
    while (*a && *b) {
        if (rasp_ascii_tolower(*a) != rasp_ascii_tolower(*b)) {
            return 0;
        }
        a++;
        b++;
    }
    return (*a == '\0' && *b == '\0');
}

/* Fallback logger routed through PHP error_log / FPM SAPI log channel (never lost when catch_workers_output=no) */
static void rasp_php_log_fallback(const char *msg, size_t len) {
    (void)len;
    if (msg && msg[0] != '\0') {
        rasp_php_log_message(msg);
    }
}

/* ==================== INI Update Handlers ==================== */

static PHP_INI_MH(OnUpdateRaspMode) {
    int rc = OnUpdateString(entry, new_value, mh_arg1, mh_arg2, mh_arg3, stage);
    if (rc != SUCCESS) {
        return rc;
    }
    if (!new_value) {
        RASP_G(mode) = RASP_MODE_AUDIT;
        return SUCCESS;
    }
    /*
     * PHP INI parser converts unquoted off / false / no / none to "" (empty string).
     * Treat empty string as RASP_MODE_OFF so `sql_rasp.mode = off` reliably disables RASP!
     */
    if (ZSTR_LEN(new_value) == 0) {
        RASP_G(mode) = RASP_MODE_OFF;
        return SUCCESS;
    }
    const char *v = ZSTR_VAL(new_value);
    if (rasp_str_eq_ci(v, "off") || rasp_str_eq_ci(v, "0") ||
        rasp_str_eq_ci(v, "false") || rasp_str_eq_ci(v, "no") ||
        rasp_str_eq_ci(v, "none")) {
        RASP_G(mode) = RASP_MODE_OFF;
    } else if (rasp_str_eq_ci(v, "block")) {
        RASP_G(mode) = RASP_MODE_BLOCK;
    } else {
        RASP_G(mode) = RASP_MODE_AUDIT;
    }
    return SUCCESS;
}

static PHP_INI_MH(OnUpdateRaspBlockAction) {
    int rc = OnUpdateString(entry, new_value, mh_arg1, mh_arg2, mh_arg3, stage);
    if (rc != SUCCESS) {
        return rc;
    }
    const char *v = (new_value && ZSTR_LEN(new_value) > 0) ? ZSTR_VAL(new_value) : "abort";
    if (rasp_str_eq_ci(v, "exception")) {
        RASP_G(block_action) = RASP_ACTION_EXCEPTION;
    } else {
        RASP_G(block_action) = RASP_ACTION_ABORT;
    }
    return SUCCESS;
}

static PHP_INI_MH(OnUpdateRaspRuleBBlock) {
    int rc = OnUpdateString(entry, new_value, mh_arg1, mh_arg2, mh_arg3, stage);
    if (rc != SUCCESS) {
        return rc;
    }
    RASP_G(rule_b_block_mask) = rasp_parse_rule_b_mask(new_value ? ZSTR_VAL(new_value) : "");
    return SUCCESS;
}

static PHP_INI_MH(OnUpdateRaspRuleBAudit) {
    int rc = OnUpdateString(entry, new_value, mh_arg1, mh_arg2, mh_arg3, stage);
    if (rc != SUCCESS) {
        return rc;
    }
    RASP_G(rule_b_audit_mask) = rasp_parse_rule_b_mask(new_value ? ZSTR_VAL(new_value) : "");
    return SUCCESS;
}

PHP_INI_BEGIN()
    STD_PHP_INI_ENTRY("sql_rasp.mode", "audit", PHP_INI_SYSTEM, OnUpdateRaspMode, mode_str, zend_sql_rasp_globals, sql_rasp_globals)
    STD_PHP_INI_ENTRY("sql_rasp.service_name", "php-service", PHP_INI_SYSTEM, OnUpdateString, service_name, zend_sql_rasp_globals, sql_rasp_globals)
    STD_PHP_INI_ENTRY("sql_rasp.log_path", "", PHP_INI_SYSTEM, OnUpdateString, log_path, zend_sql_rasp_globals, sql_rasp_globals)
    STD_PHP_INI_ENTRY("sql_rasp.whitelist_file", "", PHP_INI_SYSTEM, OnUpdateString, whitelist_file, zend_sql_rasp_globals, sql_rasp_globals)
    STD_PHP_INI_ENTRY("sql_rasp.block_action", "abort", PHP_INI_SYSTEM, OnUpdateRaspBlockAction, block_action_str, zend_sql_rasp_globals, sql_rasp_globals)
    STD_PHP_INI_ENTRY("sql_rasp.block_http_code", "403", PHP_INI_SYSTEM, OnUpdateLong, block_http_code, zend_sql_rasp_globals, sql_rasp_globals)
    STD_PHP_INI_ENTRY("sql_rasp.block_response_body", "{\"code\":403,\"msg\":\"Forbidden: illegal SQL detected\"}", PHP_INI_SYSTEM, OnUpdateString, block_response_body, zend_sql_rasp_globals, sql_rasp_globals)
    STD_PHP_INI_ENTRY("sql_rasp.max_sql_len", "65536", PHP_INI_SYSTEM, OnUpdateLong, max_sql_len, zend_sql_rasp_globals, sql_rasp_globals)
    STD_PHP_INI_ENTRY("sql_rasp.max_input_items", "128", PHP_INI_SYSTEM, OnUpdateLong, max_input_items, zend_sql_rasp_globals, sql_rasp_globals)
    STD_PHP_INI_ENTRY("sql_rasp.whitelist_reload_interval", "30", PHP_INI_SYSTEM, OnUpdateLong, whitelist_reload_interval, zend_sql_rasp_globals, sql_rasp_globals)
    STD_PHP_INI_BOOLEAN("sql_rasp.rule_a_enabled", "1", PHP_INI_SYSTEM, OnUpdateBool, rule_a_enabled, zend_sql_rasp_globals, sql_rasp_globals)
    STD_PHP_INI_ENTRY("sql_rasp.rule_b_block_rules", "SQLI_STACKED_QUERY,SQLI_DANGEROUS_FUNC,SQLI_FILE_IO", PHP_INI_SYSTEM, OnUpdateRaspRuleBBlock, rule_b_block_rules_str, zend_sql_rasp_globals, sql_rasp_globals)
    STD_PHP_INI_ENTRY("sql_rasp.rule_b_audit_rules", "SQLI_COMMENT_TRUNC,SQLI_SENSITIVE_META,SQLI_UNION_SELECT", PHP_INI_SYSTEM, OnUpdateRaspRuleBAudit, rule_b_audit_rules_str, zend_sql_rasp_globals, sql_rasp_globals)
    STD_PHP_INI_ENTRY("sql_rasp.log_rate_limit_per_min", "60", PHP_INI_SYSTEM, OnUpdateLong, log_rate_limit_per_min, zend_sql_rasp_globals, sql_rasp_globals)
PHP_INI_END()

/* ==================== Request Context & Dialect Helpers ==================== */

static const char *rasp_get_server_str(const char *key, size_t key_len) {
    rasp_activate_auto_global("_SERVER", sizeof("_SERVER") - 1);
    zval *server = zend_hash_str_find(&EG(symbol_table), "_SERVER", sizeof("_SERVER") - 1);
    if (!server) {
        server = &PG(http_globals)[TRACK_VARS_SERVER];
    }
    ZVAL_DEREF(server);
    if (Z_TYPE_P(server) != IS_ARRAY) {
        return NULL;
    }
    zval *val = zend_hash_str_find(Z_ARRVAL_P(server), key, key_len);
    if (!val) {
        return NULL;
    }
    ZVAL_DEREF(val);
    if (Z_TYPE_P(val) == IS_STRING) {
        return Z_STRVAL_P(val);
    }
    return NULL;
}

static rasp_dialect_t rasp_resolve_pdo_dialect(zval *this_ptr) {
    if (!this_ptr || Z_TYPE_P(this_ptr) != IS_OBJECT) {
        return RASP_DIALECT_AUTO;
    }

    zend_class_entry *ce = Z_OBJCE_P(this_ptr);
    if (ce && ce->name) {
        if (rasp_str_eq_ci(ZSTR_VAL(ce->name), "pdo\\mysql")) {
            return RASP_DIALECT_MYSQL;
        }
        if (rasp_str_eq_ci(ZSTR_VAL(ce->name), "pdo\\pgsql")) {
            return RASP_DIALECT_PGSQL;
        }
        if (rasp_str_eq_ci(ZSTR_VAL(ce->name), "pdo\\sqlite")) {
            return RASP_DIALECT_STANDARD;
        }
    }

    uint32_t handle = Z_OBJ_HANDLE_P(this_ptr);
    size_t idx = handle % RASP_PDO_CACHE_CAP;
    if (RASP_G(pdo_cache)[idx].valid && RASP_G(pdo_cache)[idx].obj_handle == handle) {
        return RASP_G(pdo_cache)[idx].dialect;
    }

    rasp_dialect_t dialect = RASP_DIALECT_AUTO;
    zend_object *prev_exc = EG(exception);

    zval fn_name, arg, retval;
    ZVAL_STRINGL(&fn_name, "getAttribute", sizeof("getAttribute") - 1);
    ZVAL_LONG(&arg, 16); /* PDO::ATTR_DRIVER_NAME == 16 across PHP 5.1 ~ 8.5 */
    ZVAL_UNDEF(&retval);

    if (call_user_function(NULL, this_ptr, &fn_name, &retval, 1, &arg) == SUCCESS) {
        if (Z_TYPE(retval) == IS_STRING) {
            if (rasp_str_eq_ci(Z_STRVAL(retval), "mysql")) {
                dialect = RASP_DIALECT_MYSQL;
            } else if (rasp_str_eq_ci(Z_STRVAL(retval), "pgsql")) {
                dialect = RASP_DIALECT_PGSQL;
            } else if (rasp_str_eq_ci(Z_STRVAL(retval), "sqlite")) {
                dialect = RASP_DIALECT_STANDARD;
            }
        }
        zval_ptr_dtor(&retval);
    }
    zval_ptr_dtor(&fn_name);

    if (!prev_exc && EG(exception)) {
        zend_clear_exception();
    }

    RASP_G(pdo_cache)[idx].obj_handle = handle;
    RASP_G(pdo_cache)[idx].dialect    = dialect;
    RASP_G(pdo_cache)[idx].valid      = 1;
    return dialect;
}

static size_t rasp_collect_backtrace(char frame_bufs[RASP_MAX_STACK_FRAMES][384], const char *frame_ptrs[RASP_MAX_STACK_FRAMES]) {
    zval bt;
    ZVAL_UNDEF(&bt);
    zend_fetch_debug_backtrace(&bt, 0, DEBUG_BACKTRACE_IGNORE_ARGS, RASP_MAX_STACK_FRAMES);

    size_t count = 0;
    if (Z_TYPE(bt) == IS_ARRAY) {
        zval *entry;
        ZEND_HASH_FOREACH_VAL(Z_ARRVAL(bt), entry) {
            if (count >= RASP_MAX_STACK_FRAMES) {
                break;
            }
            if (Z_TYPE_P(entry) != IS_ARRAY) {
                continue;
            }
            zval *file_zv = zend_hash_str_find(Z_ARRVAL_P(entry), "file", sizeof("file") - 1);
            zval *line_zv = zend_hash_str_find(Z_ARRVAL_P(entry), "line", sizeof("line") - 1);
            if (file_zv && Z_TYPE_P(file_zv) == IS_STRING) {
                zend_long line_no = (line_zv && Z_TYPE_P(line_zv) == IS_LONG) ? Z_LVAL_P(line_zv) : 0;
                snprintf(frame_bufs[count], sizeof(frame_bufs[count]), "%s:%ld", Z_STRVAL_P(file_zv), (long)line_no);
                frame_ptrs[count] = frame_bufs[count];
                count++;
            }
        } ZEND_HASH_FOREACH_END();
    }
    zval_ptr_dtor(&bt);
    return count;
}

static int rasp_is_cli_sapi(void) {
    if (!sapi_module.name) {
        return 1;
    }
    return (strcmp(sapi_module.name, "cli") == 0 || strcmp(sapi_module.name, "phpdbg") == 0);
}

static void rasp_throw_exception_by_name(const char *class_lower, size_t class_len, zend_long code, const char *rule_id) {
    zend_class_entry *ce = zend_hash_str_find_ptr(CG(class_table), class_lower, class_len);
    if (!ce) {
        ce = zend_hash_str_find_ptr(CG(class_table), "runtimeexception", sizeof("runtimeexception") - 1);
    }
    if (!ce) {
        ce = zend_ce_exception;
    }
    zend_throw_exception_ex(ce, code, "SQL RASP blocked illegal SQL [%s]", rule_id ? rule_id : "SQLI");
}

static void rasp_execute_block(int is_pdo, int is_ctor, const char *rule_id, zval *return_value) {
    if (RASP_G(block_action) == RASP_ACTION_ABORT) {
        if (!rasp_is_cli_sapi()) {
            zend_long http_code = RASP_G(block_http_code);
            if (http_code < 100 || http_code > 599) {
                http_code = 403;
            }
            const char *body = (RASP_G(block_response_body) && RASP_G(block_response_body)[0] != '\0')
                ? RASP_G(block_response_body)
                : "{\"code\":403,\"msg\":\"Forbidden: illegal SQL detected\"}";

            php_output_discard_all();

            sapi_header_line ctr = {0};
            ctr.line = (char *)"Content-Type: application/json; charset=utf-8";
            ctr.line_len = sizeof("Content-Type: application/json; charset=utf-8") - 1;
            ctr.response_code = (int)http_code;
            sapi_header_op(SAPI_HEADER_REPLACE, &ctr);
            SG(sapi_headers).http_response_code = (int)http_code;

            PHPWRITE(body, strlen(body));
            sapi_flush();

            RASP_G(in_hook) = 0;
            zend_bailout();
            return;
        }
        /* In CLI mode, HTTP 403 headers are meaningless; throw RuntimeException cleanly. */
        RASP_G(in_hook) = 0;
        rasp_throw_exception_by_name("runtimeexception", sizeof("runtimeexception") - 1, 403, rule_id);
        RETVAL_FALSE;
        return;
    }

    /* RASP_ACTION_EXCEPTION */
    RASP_G(in_hook) = 0;
    if (is_pdo) {
        rasp_throw_exception_by_name("pdoexception", sizeof("pdoexception") - 1, 42000, rule_id);
    } else if (is_ctor) {
        rasp_throw_exception_by_name("mysqli_sql_exception", sizeof("mysqli_sql_exception") - 1, 42000, rule_id);
    }
    RETVAL_FALSE;
}

/* ==================== Core Hook Dispatch ==================== */

static void rasp_dispatch_hook(size_t slot_idx, INTERNAL_FUNCTION_PARAMETERS) {
    rasp_hook_slot_t *slot = &g_hooks[slot_idx];
    if (!slot->orig_handler) {
        RETURN_FALSE;
    }

    if (RASP_G(mode) == RASP_MODE_OFF || RASP_G(in_hook)) {
        slot->orig_handler(INTERNAL_FUNCTION_PARAM_PASSTHRU);
        return;
    }

    if (ZEND_CALL_NUM_ARGS(execute_data) < slot->sql_arg_index) {
        slot->orig_handler(INTERNAL_FUNCTION_PARAM_PASSTHRU);
        return;
    }

    zval *raw_arg = ZEND_CALL_ARG(execute_data, slot->sql_arg_index);
    if (!raw_arg) {
        slot->orig_handler(INTERNAL_FUNCTION_PARAM_PASSTHRU);
        return;
    }
    zval *sql_zv = raw_arg;
    ZVAL_DEREF(sql_zv);

    zval tmp_str;
    int has_tmp_str = 0;

    /*
     * Support objects implementing __toString() / Stringable (e.g. ORM Expression/Raw objects).
     * When strict_types=1 is active in the caller, PHP will reject the object with TypeError
     * without calling __toString(), so pass straight through to orig_handler.
     * Otherwise cast once and replace the by-value call frame arg to prevent double __toString()
     * side effects and TOCTOU bypasses.
     */
    if (Z_TYPE_P(sql_zv) == IS_OBJECT) {
        if (ZEND_ARG_USES_STRICT_TYPES()) {
            slot->orig_handler(INTERNAL_FUNCTION_PARAM_PASSTHRU);
            return;
        }
        ZVAL_UNDEF(&tmp_str);
        if (rasp_cast_object_to_string(sql_zv, &tmp_str) == SUCCESS &&
            !EG(exception) &&
            Z_TYPE(tmp_str) == IS_STRING) {
            if (Z_TYPE_P(raw_arg) == IS_OBJECT) {
                zval_ptr_dtor(raw_arg);
                ZVAL_COPY_VALUE(raw_arg, &tmp_str);
                sql_zv = raw_arg;
            } else {
                sql_zv = &tmp_str;
                has_tmp_str = 1;
            }
        } else {
            if (Z_TYPE(tmp_str) != IS_UNDEF) {
                zval_ptr_dtor(&tmp_str);
            }
            if (EG(exception)) {
                return;
            }
            slot->orig_handler(INTERNAL_FUNCTION_PARAM_PASSTHRU);
            return;
        }
    }

    if (Z_TYPE_P(sql_zv) != IS_STRING || Z_STRLEN_P(sql_zv) == 0) {
        if (has_tmp_str) {
            zval_ptr_dtor(&tmp_str);
        }
        slot->orig_handler(INTERNAL_FUNCTION_PARAM_PASSTHRU);
        return;
    }

    const char *sql = Z_STRVAL_P(sql_zv);
    size_t sql_len = Z_STRLEN_P(sql_zv);

    /* Fast path before touching globals/inputs/whitelist */
    if (rasp_sql_fast_skip(sql, sql_len)) {
        if (has_tmp_str) {
            zval_ptr_dtor(&tmp_str);
        }
        slot->orig_handler(INTERNAL_FUNCTION_PARAM_PASSTHRU);
        return;
    }

    RASP_G(in_hook) = 1;

    /* Optional whitelist hot reload (no-op if whitelist_file is empty) */
    rasp_whitelist_maybe_reload(
        &RASP_G(whitelist),
        RASP_G(whitelist_file),
        RASP_G(whitelist_reload_interval)
    );

    const char *uri = rasp_get_server_str("REQUEST_URI", sizeof("REQUEST_URI") - 1);
    if (uri && rasp_whitelist_match_uri(&RASP_G(whitelist), uri, NULL)) {
        RASP_G(in_hook) = 0;
        if (has_tmp_str) zval_ptr_dtor(&tmp_str);
        slot->orig_handler(INTERNAL_FUNCTION_PARAM_PASSTHRU);
        return;
    }
    if (rasp_whitelist_match_sql(&RASP_G(whitelist), sql, sql_len, NULL)) {
        RASP_G(in_hook) = 0;
        if (has_tmp_str) zval_ptr_dtor(&tmp_str);
        slot->orig_handler(INTERNAL_FUNCTION_PARAM_PASSTHRU);
        return;
    }

    /* Lazily collect external inputs once per request if Rule A is enabled */
    if (RASP_G(rule_a_enabled)) {
        size_t max_items = RASP_G(max_input_items) > 0 ? (size_t)RASP_G(max_input_items) : 128;
        rasp_input_collect_once(&RASP_G(inputs), max_items);
    }

    rasp_dialect_t dialect = slot->dialect;
    if (dialect == RASP_DIALECT_AUTO && slot->is_pdo) {
        dialect = rasp_resolve_pdo_dialect(getThis());
    }

    rasp_detect_config_t dcfg;
    dcfg.rule_a_enabled    = RASP_G(rule_a_enabled) ? 1 : 0;
    dcfg.rule_b_block_mask = RASP_G(rule_b_block_mask);
    dcfg.rule_b_audit_mask = RASP_G(rule_b_audit_mask);
    dcfg.max_sql_len       = RASP_G(max_sql_len) > 0 ? (size_t)RASP_G(max_sql_len) : 65536;
    dcfg.dialect           = dialect;

    rasp_detect_result_t dres;
    rasp_detect_sql(
        sql,
        sql_len,
        RASP_G(inputs).items,
        RASP_G(inputs).count,
        &dcfg,
        RASP_G(tok_scratch),
        RASP_TOK_SCRATCH_CAP,
        &dres
    );

    /*
     * Overflow Rule A fallback: if an attacker flooded > max_input_items suspicious parameters,
     * stream-scan remaining live inputs whenever no block-level match has occurred yet.
     */
    if (dcfg.rule_a_enabled && RASP_G(inputs).truncated && (!dres.matched || !dres.is_block_level)) {
        const rasp_input_item_t *ov_hit = rasp_input_scan_overflow(&RASP_G(inputs), sql, sql_len, &dcfg);
        if (ov_hit) {
            dres.matched        = 1;
            dres.is_block_level = 1;
            dres.rule_id        = "RASP_SQLI_TOKEN_BREAK";
            dres.matched_input  = ov_hit;
        }
    }

    if (!dres.matched) {
        RASP_G(in_hook) = 0;
        if (has_tmp_str) zval_ptr_dtor(&tmp_str);
        slot->orig_handler(INTERNAL_FUNCTION_PARAM_PASSTHRU);
        return;
    }

    /* Rule matched: check rule-specific URI/SQL whitelist first */
    if ((uri && rasp_whitelist_match_uri(&RASP_G(whitelist), uri, dres.rule_id)) ||
        rasp_whitelist_match_sql(&RASP_G(whitelist), sql, sql_len, dres.rule_id)) {
        RASP_G(in_hook) = 0;
        if (has_tmp_str) zval_ptr_dtor(&tmp_str);
        slot->orig_handler(INTERNAL_FUNCTION_PARAM_PASSTHRU);
        return;
    }

    /* Collect PHP stack trace only on detection hit (up to 32 frames for deep ORM stacks) */
    char frame_bufs[RASP_MAX_STACK_FRAMES][384];
    const char *frame_ptrs[RASP_MAX_STACK_FRAMES];
    size_t frame_count = rasp_collect_backtrace(frame_bufs, frame_ptrs);

    if (frame_count > 0 && rasp_whitelist_match_stack(&RASP_G(whitelist), frame_ptrs, frame_count, dres.rule_id)) {
        RASP_G(in_hook) = 0;
        if (has_tmp_str) zval_ptr_dtor(&tmp_str);
        slot->orig_handler(INTERNAL_FUNCTION_PARAM_PASSTHRU);
        return;
    }

    int should_block = (RASP_G(mode) == RASP_MODE_BLOCK && dres.is_block_level);

    /* Rate-limited structured JSON logging */
    const char *top_frame = (frame_count > 0) ? frame_ptrs[0] : (uri ? uri : "unknown");
    if (rasp_ratelimiter_allow(
            &RASP_G(ratelimiter),
            top_frame,
            dres.rule_id,
            RASP_G(log_rate_limit_per_min),
            time(NULL))) {
        rasp_log_event_t ev;
        memset(&ev, 0, sizeof(ev));
        ev.service_name  = RASP_G(service_name);
        ev.mode_str      = (RASP_G(mode) == RASP_MODE_BLOCK) ? "block" : "audit";
        ev.action_str    = should_block ? "blocked" : "logged";
        ev.rule_id       = dres.rule_id;
        ev.driver        = slot->label;
        ev.uri           = uri;
        ev.method        = rasp_get_server_str("REQUEST_METHOD", sizeof("REQUEST_METHOD") - 1);
        ev.client_ip     = rasp_get_server_str("HTTP_X_FORWARDED_FOR", sizeof("HTTP_X_FORWARDED_FOR") - 1);
        if (!ev.client_ip) {
            ev.client_ip = rasp_get_server_str("REMOTE_ADDR", sizeof("REMOTE_ADDR") - 1);
        }
        ev.matched_input = dres.matched_input;
        ev.sql           = sql;
        ev.sql_len       = sql_len;
        ev.stack_frames  = frame_ptrs;
        ev.stack_count   = frame_count;

        rasp_log_emit(RASP_G(log_path), &ev);
    }

    if (has_tmp_str) {
        zval_ptr_dtor(&tmp_str);
    }

    if (should_block) {
        rasp_execute_block(slot->is_pdo, slot->is_ctor, dres.rule_id, return_value);
        return;
    }

    RASP_G(in_hook) = 0;
    slot->orig_handler(INTERNAL_FUNCTION_PARAM_PASSTHRU);
}

/* ==================== Hook Installation / Removal ==================== */

static int rasp_is_our_handler(zif_handler h) {
    for (size_t i = 0; i < RASP_MAX_HOOK_SLOTS; i++) {
        if (g_hooks[i].active && g_hooks[i].hook_handler == h) {
            return 1;
        }
    }
    return 0;
}

static void rasp_install_method_hook(
    size_t slot_idx,
    const char *class_lower,
    const char *method_lower,
    const char *label,
    uint32_t sql_arg_index,
    int is_pdo,
    int is_ctor,
    rasp_dialect_t dialect,
    zif_handler trampoline
) {
    zend_class_entry *ce = zend_hash_str_find_ptr(CG(class_table), class_lower, strlen(class_lower));
    if (!ce) {
        return;
    }
    zend_function *fn = zend_hash_str_find_ptr(&ce->function_table, method_lower, strlen(method_lower));
    if (!fn || fn->type != ZEND_INTERNAL_FUNCTION || !fn->internal_function.handler) {
        return;
    }
    if (rasp_is_our_handler(fn->internal_function.handler)) {
        /* Inherited handler already hooked on parent class */
        return;
    }

    g_hooks[slot_idx].fn            = fn;
    g_hooks[slot_idx].orig_handler  = fn->internal_function.handler;
    g_hooks[slot_idx].hook_handler  = trampoline;
    g_hooks[slot_idx].label         = label;
    g_hooks[slot_idx].sql_arg_index = sql_arg_index;
    g_hooks[slot_idx].is_pdo        = is_pdo;
    g_hooks[slot_idx].is_ctor       = is_ctor;
    g_hooks[slot_idx].dialect       = dialect;
    g_hooks[slot_idx].active        = 1;

    fn->internal_function.handler = trampoline;
}

static void rasp_install_function_hook(
    size_t slot_idx,
    const char *func_lower,
    const char *label,
    uint32_t sql_arg_index,
    rasp_dialect_t dialect,
    zif_handler trampoline
) {
    zend_function *fn = zend_hash_str_find_ptr(CG(function_table), func_lower, strlen(func_lower));
    if (!fn || fn->type != ZEND_INTERNAL_FUNCTION || !fn->internal_function.handler) {
        return;
    }
    if (rasp_is_our_handler(fn->internal_function.handler)) {
        return;
    }

    g_hooks[slot_idx].fn            = fn;
    g_hooks[slot_idx].orig_handler  = fn->internal_function.handler;
    g_hooks[slot_idx].hook_handler  = trampoline;
    g_hooks[slot_idx].label         = label;
    g_hooks[slot_idx].sql_arg_index = sql_arg_index;
    g_hooks[slot_idx].is_pdo        = 0;
    g_hooks[slot_idx].is_ctor       = 0;
    g_hooks[slot_idx].dialect       = dialect;
    g_hooks[slot_idx].active        = 1;

    fn->internal_function.handler = trampoline;
}

static void rasp_install_all_hooks(void) {
    memset(g_hooks, 0, sizeof(g_hooks));

    /* PDO base class (PHP 7.3 ~ 8.5) */
    rasp_install_method_hook(0, "pdo", "prepare", "PDO::prepare", 1, 1, 0, RASP_DIALECT_AUTO, rasp_trampoline_0);
    rasp_install_method_hook(1, "pdo", "query",   "PDO::query",   1, 1, 0, RASP_DIALECT_AUTO, rasp_trampoline_1);
    rasp_install_method_hook(2, "pdo", "exec",    "PDO::exec",    1, 1, 0, RASP_DIALECT_AUTO, rasp_trampoline_2);

#if RASP_HAS_PDO_SUBCLASSES
    /* PHP 8.4+ driver subclasses (skipped automatically if they inherit PDO's hooked handler) */
    rasp_install_method_hook(3, "pdo\\mysql", "prepare", "Pdo\\Mysql::prepare", 1, 1, 0, RASP_DIALECT_MYSQL, rasp_trampoline_3);
    rasp_install_method_hook(4, "pdo\\mysql", "query",   "Pdo\\Mysql::query",   1, 1, 0, RASP_DIALECT_MYSQL, rasp_trampoline_4);
    rasp_install_method_hook(5, "pdo\\mysql", "exec",    "Pdo\\Mysql::exec",    1, 1, 0, RASP_DIALECT_MYSQL, rasp_trampoline_5);
    rasp_install_method_hook(6, "pdo\\pgsql", "prepare", "Pdo\\Pgsql::prepare", 1, 1, 0, RASP_DIALECT_PGSQL, rasp_trampoline_6);
    rasp_install_method_hook(7, "pdo\\pgsql", "query",   "Pdo\\Pgsql::query",   1, 1, 0, RASP_DIALECT_PGSQL, rasp_trampoline_7);
    rasp_install_method_hook(8, "pdo\\pgsql", "exec",    "Pdo\\Pgsql::exec",    1, 1, 0, RASP_DIALECT_PGSQL, rasp_trampoline_8);
#endif

    /* mysqli OOP methods */
    rasp_install_method_hook(9,  "mysqli", "query",       "mysqli::query",       1, 0, 0, RASP_DIALECT_MYSQL, rasp_trampoline_9);
    rasp_install_method_hook(10, "mysqli", "real_query",  "mysqli::real_query",  1, 0, 0, RASP_DIALECT_MYSQL, rasp_trampoline_10);
    rasp_install_method_hook(11, "mysqli", "multi_query", "mysqli::multi_query", 1, 0, 0, RASP_DIALECT_MYSQL, rasp_trampoline_11);
    rasp_install_method_hook(12, "mysqli", "prepare",     "mysqli::prepare",     1, 0, 0, RASP_DIALECT_MYSQL, rasp_trampoline_12);
#if RASP_HAS_MYSQLI_EXECUTE_QUERY
    rasp_install_method_hook(13, "mysqli", "execute_query", "mysqli::execute_query", 1, 0, 0, RASP_DIALECT_MYSQL, rasp_trampoline_13);
#endif

    /* mysqli procedural functions (arg 1 = $link, arg 2 = $query) */
    rasp_install_function_hook(14, "mysqli_query",       "mysqli_query",       2, RASP_DIALECT_MYSQL, rasp_trampoline_14);
    rasp_install_function_hook(15, "mysqli_real_query",  "mysqli_real_query",  2, RASP_DIALECT_MYSQL, rasp_trampoline_15);
    rasp_install_function_hook(16, "mysqli_multi_query", "mysqli_multi_query", 2, RASP_DIALECT_MYSQL, rasp_trampoline_16);
    rasp_install_function_hook(17, "mysqli_prepare",     "mysqli_prepare",     2, RASP_DIALECT_MYSQL, rasp_trampoline_17);
#if RASP_HAS_MYSQLI_EXECUTE_QUERY
    rasp_install_function_hook(18, "mysqli_execute_query", "mysqli_execute_query", 2, RASP_DIALECT_MYSQL, rasp_trampoline_18);
#endif

    /* mysqli_stmt entry points */
    rasp_install_method_hook(19, "mysqli_stmt", "__construct", "mysqli_stmt::__construct", 2, 0, 1, RASP_DIALECT_MYSQL, rasp_trampoline_19);
    rasp_install_method_hook(20, "mysqli_stmt", "prepare",     "mysqli_stmt::prepare",     1, 0, 0, RASP_DIALECT_MYSQL, rasp_trampoline_20);
    rasp_install_function_hook(21, "mysqli_stmt_prepare",      "mysqli_stmt_prepare",      2, RASP_DIALECT_MYSQL, rasp_trampoline_21);
}

static void rasp_restore_all_hooks(void) {
    for (size_t i = 0; i < RASP_MAX_HOOK_SLOTS; i++) {
        if (g_hooks[i].active && g_hooks[i].fn && g_hooks[i].orig_handler) {
            g_hooks[i].fn->internal_function.handler = g_hooks[i].orig_handler;
            g_hooks[i].active = 0;
        }
    }
}

/* ==================== Module Lifecycle ==================== */

static PHP_GINIT_FUNCTION(sql_rasp) {
#if defined(COMPILE_DL_SQL_RASP) && defined(ZTS)
    ZEND_TSRMLS_CACHE_UPDATE();
#endif
    memset(sql_rasp_globals, 0, sizeof(*sql_rasp_globals));
    sql_rasp_globals->mode                      = RASP_MODE_AUDIT;
    sql_rasp_globals->block_action              = RASP_ACTION_ABORT;
    sql_rasp_globals->block_http_code           = 403;
    sql_rasp_globals->max_sql_len               = 65536;
    sql_rasp_globals->max_input_items           = 128;
    sql_rasp_globals->rule_a_enabled            = 1;
    sql_rasp_globals->rule_b_block_mask         = RASP_RULE_B_DEFAULT_BLOCK;
    sql_rasp_globals->rule_b_audit_mask         = RASP_RULE_B_DEFAULT_AUDIT;
    sql_rasp_globals->log_rate_limit_per_min    = 60;
    sql_rasp_globals->whitelist_reload_interval = 30;

    rasp_input_store_init(&sql_rasp_globals->inputs);
    rasp_whitelist_init(&sql_rasp_globals->whitelist);
    rasp_ratelimiter_init(&sql_rasp_globals->ratelimiter);
}

static PHP_GSHUTDOWN_FUNCTION(sql_rasp) {
    rasp_input_store_reset(&sql_rasp_globals->inputs);
    rasp_whitelist_free(&sql_rasp_globals->whitelist);
}

static PHP_MINIT_FUNCTION(sql_rasp) {
    REGISTER_INI_ENTRIES();
    rasp_log_set_fallback(rasp_php_log_fallback);
    rasp_install_all_hooks();
    return SUCCESS;
}

static PHP_MSHUTDOWN_FUNCTION(sql_rasp) {
    rasp_restore_all_hooks();
    rasp_log_set_fallback(NULL);
    UNREGISTER_INI_ENTRIES();
    return SUCCESS;
}

static PHP_RINIT_FUNCTION(sql_rasp) {
    (void)type;
    (void)module_number;
#if defined(COMPILE_DL_SQL_RASP) && defined(ZTS)
    ZEND_TSRMLS_CACHE_UPDATE();
#endif
    RASP_G(in_hook) = 0;
    rasp_input_store_reset(&RASP_G(inputs));
    memset(RASP_G(pdo_cache), 0, sizeof(RASP_G(pdo_cache)));
    return SUCCESS;
}

static PHP_RSHUTDOWN_FUNCTION(sql_rasp) {
    (void)type;
    (void)module_number;
    RASP_G(in_hook) = 0;
    rasp_input_store_reset(&RASP_G(inputs));
    memset(RASP_G(pdo_cache), 0, sizeof(RASP_G(pdo_cache)));
    return SUCCESS;
}

static PHP_MINFO_FUNCTION(sql_rasp) {
    size_t hooked_count = 0;
    for (size_t i = 0; i < RASP_MAX_HOOK_SLOTS; i++) {
        if (g_hooks[i].active) {
            hooked_count++;
        }
    }
    char count_buf[32];
    snprintf(count_buf, sizeof(count_buf), "%zu", hooked_count);

    const char *eff_mode = "audit";
    if (RASP_G(mode) == RASP_MODE_OFF) {
        eff_mode = "off";
    } else if (RASP_G(mode) == RASP_MODE_BLOCK) {
        eff_mode = "block";
    }

    php_info_print_table_start();
    php_info_print_table_header(2, "sql_rasp support", "enabled");
    php_info_print_table_row(2, "Extension Version", PHP_SQL_RASP_VERSION);
    php_info_print_table_row(2, "Effective Mode", eff_mode);
    php_info_print_table_row(2, "Active DB Hooks", count_buf);
    php_info_print_table_end();

    DISPLAY_INI_ENTRIES();
}

static const zend_module_dep sql_rasp_deps[] = {
    ZEND_MOD_OPTIONAL("pdo")
    ZEND_MOD_OPTIONAL("mysqli")
    ZEND_MOD_END
};

zend_module_entry sql_rasp_module_entry = {
    STANDARD_MODULE_HEADER_EX,
    NULL,
    sql_rasp_deps,
    "sql_rasp",
    NULL,
    PHP_MINIT(sql_rasp),
    PHP_MSHUTDOWN(sql_rasp),
    PHP_RINIT(sql_rasp),
    PHP_RSHUTDOWN(sql_rasp),
    PHP_MINFO(sql_rasp),
    PHP_SQL_RASP_VERSION,
    PHP_MODULE_GLOBALS(sql_rasp),
    PHP_GINIT(sql_rasp),
    PHP_GSHUTDOWN(sql_rasp),
    NULL,
    STANDARD_MODULE_PROPERTIES_EX
};

#ifdef COMPILE_DL_SQL_RASP
# ifdef ZTS
ZEND_TSRMLS_CACHE_DEFINE()
# endif
ZEND_GET_MODULE(sql_rasp)
#endif
