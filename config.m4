PHP_ARG_ENABLE([sql_rasp],
  [whether to enable sql_rasp support],
  [AS_HELP_STRING([--enable-sql-rasp],
    [Enable sql_rasp SQL injection RASP extension])],
  [no])

if test "$PHP_SQL_RASP" != "no"; then
  AC_DEFINE(HAVE_SQL_RASP, 1, [Have sql_rasp support])

  PHP_NEW_EXTENSION(sql_rasp,
    sql_rasp.c \
    rasp_input.c \
    rasp_json.c \
    rasp_tokenizer.c \
    rasp_detector.c \
    rasp_whitelist.c \
    rasp_logger.c,
    $ext_shared,, -DZEND_ENABLE_STATIC_TSRMLS_CACHE=1)
fi
