#ifndef RASP_COMPAT_H
#define RASP_COMPAT_H

#include "php.h"
#include "zend_exceptions.h"
#include "zend_builtin_functions.h"

/*
 * Compatibility macros across PHP 7.3 through PHP 8.5.
 */

#ifndef ZEND_ARG_INFO_WITH_DEFAULT_VALUE
# define RASP_PHP_7X 1
#endif

#if PHP_VERSION_ID >= 80000
# define RASP_IS_PHP8 1
#else
# define RASP_IS_PHP8 0
#endif

/* PHP 8.2 added mysqli::execute_query / mysqli_execute_query */
#if PHP_VERSION_ID >= 80200
# define RASP_HAS_MYSQLI_EXECUTE_QUERY 1
#else
# define RASP_HAS_MYSQLI_EXECUTE_QUERY 0
#endif

/* PHP 8.4 added Pdo\Mysql and Pdo\Pgsql driver subclasses */
#if PHP_VERSION_ID >= 80400
# define RASP_HAS_PDO_SUBCLASSES 1
#else
# define RASP_HAS_PDO_SUBCLASSES 0
#endif

/* Safe case-insensitive ASCII helpers */
static inline char rasp_ascii_tolower(char c) {
    return (c >= 'A' && c <= 'Z') ? (char)(c + ('a' - 'A')) : c;
}

/* PHP 7.3 zend_is_auto_global_str takes non-const char* */
static inline void rasp_activate_auto_global(const char *name, size_t len) {
#if PHP_VERSION_ID >= 80000
    zend_is_auto_global_str(name, len);
#else
    zend_is_auto_global_str((char *)name, len);
#endif
}

/* PHP 7.3 php_log_err takes non-const char*, PHP 8+ takes const char* */
static inline void rasp_php_log_message(const char *msg) {
#if PHP_VERSION_ID >= 80000
    php_log_err(msg);
#else
    php_log_err((char *)msg);
#endif
}

/* Whether size more bytes fit under memory_limit, leaving 1/8 of it to the application */
static inline int rasp_has_memory_headroom(size_t size) {
    zend_long limit = PG(memory_limit);
    if (limit <= 0) {
        return 1;
    }
    size_t usable = (size_t)limit - (size_t)limit / 8;
    size_t used   = zend_memory_usage(1);
    return used < usable && size < usable - used;
}

/*
 * PDO driver name of a PDO object ("mysql", "pgsql", ...), written to out_name.
 * Calls PDO::getAttribute() itself, never an override in a userland subclass.
 */
static inline int rasp_pdo_driver_name(zval *pdo, zval *out_name) {
    zend_class_entry *ce = zend_hash_str_find_ptr(CG(class_table), "pdo", sizeof("pdo") - 1);
    zend_function *fn = ce ? zend_hash_str_find_ptr(&ce->function_table, "getattribute", sizeof("getattribute") - 1) : NULL;
    if (!fn) {
        return FAILURE;
    }

    zval arg;
    ZVAL_LONG(&arg, 16); /* PDO::ATTR_DRIVER_NAME */
    ZVAL_UNDEF(out_name);

    zend_fcall_info fci;
    zend_fcall_info_cache fcc;
    memset(&fci, 0, sizeof(fci));
    memset(&fcc, 0, sizeof(fcc));
    fci.size             = sizeof(fci);
    ZVAL_UNDEF(&fci.function_name);
    fci.object           = Z_OBJ_P(pdo);
    fci.retval           = out_name;
    fci.param_count      = 1;
    fci.params           = &arg;
    fcc.function_handler = fn;
    fcc.called_scope     = Z_OBJCE_P(pdo);
    fcc.object           = Z_OBJ_P(pdo);
    return zend_call_function(&fci, &fcc);
}

/* Cast an object with __toString() to IS_STRING across PHP 7.3 ~ 8.5 */
static inline int rasp_cast_object_to_string(zval *obj_zv, zval *out_str) {
    if (!obj_zv || Z_TYPE_P(obj_zv) != IS_OBJECT || !Z_OBJ_HANDLER_P(obj_zv, cast_object)) {
        return FAILURE;
    }
#if PHP_VERSION_ID >= 80000
    return Z_OBJ_HANDLER_P(obj_zv, cast_object)(Z_OBJ_P(obj_zv), out_str, IS_STRING);
#else
    return Z_OBJ_HANDLER_P(obj_zv, cast_object)(obj_zv, out_str, IS_STRING);
#endif
}

#endif /* RASP_COMPAT_H */
