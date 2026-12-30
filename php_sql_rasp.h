#ifndef PHP_SQL_RASP_H
#define PHP_SQL_RASP_H

extern zend_module_entry sql_rasp_module_entry;
#define phpext_sql_rasp_ptr &sql_rasp_module_entry

#define PHP_SQL_RASP_VERSION "0.2.0"

#include "rasp_compat.h"
#include "rasp_tokenizer.h"
#include "rasp_input.h"
#include "rasp_whitelist.h"
#include "rasp_logger.h"

#define RASP_PDO_CACHE_CAP 32

typedef enum {
    RASP_MODE_OFF = 0,
    RASP_MODE_AUDIT = 1,
    RASP_MODE_BLOCK = 2
} rasp_mode_t;

typedef enum {
    RASP_ACTION_ABORT = 0,      /* Default: HTTP 403 JSON + zend_bailout (CLI -> RuntimeException) */
    RASP_ACTION_EXCEPTION = 1   /* PDO -> PDOException, mysqli -> return false / ctor throws */
} rasp_block_action_t;

typedef struct {
    uint32_t       obj_handle;
    rasp_dialect_t dialect;
    int            valid;
} rasp_pdo_cache_entry_t;

ZEND_BEGIN_MODULE_GLOBALS(sql_rasp)
    /* INI settings */
    char               *mode_str;
    rasp_mode_t         mode;
    char               *service_name;
    char               *log_path;
    char               *whitelist_file;
    char               *block_action_str;
    rasp_block_action_t block_action;
    zend_long           block_http_code;
    char               *block_response_body;
    zend_long           max_sql_len;
    zend_long           max_input_items;
    zend_long           whitelist_reload_interval;
    zend_bool           rule_a_enabled;
    char               *rule_b_block_rules_str;
    char               *rule_b_audit_rules_str;
    uint32_t            rule_b_block_mask;
    uint32_t            rule_b_audit_mask;
    zend_long           log_rate_limit_per_min;

    /*
     * Fixed-size per-worker buffers (NTS single-threaded):
     * ZERO malloc/realloc/free on the entire request/SQL/JSON/logging hot path.
     */
    rasp_input_store_t     inputs;
    rasp_token_t           tok_scratch[RASP_TOK_SCRATCH_CAP];
    rasp_whitelist_t       whitelist;
    rasp_ratelimiter_t     ratelimiter;
    rasp_pdo_cache_entry_t pdo_cache[RASP_PDO_CACHE_CAP];
    int                    in_hook; /* Re-entrancy guard */
ZEND_END_MODULE_GLOBALS(sql_rasp)

ZEND_EXTERN_MODULE_GLOBALS(sql_rasp)

#define RASP_G(v) ZEND_MODULE_GLOBALS_ACCESSOR(sql_rasp, v)

#endif /* PHP_SQL_RASP_H */
