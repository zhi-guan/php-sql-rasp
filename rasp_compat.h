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

#endif /* RASP_COMPAT_H */
