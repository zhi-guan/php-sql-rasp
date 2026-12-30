#ifndef RASP_WHITELIST_H
#define RASP_WHITELIST_H

#include <stddef.h>
#include <time.h>

typedef enum {
    RASP_WL_FILE = 1,       /* file:<path>:<line>:<rule|*> */
    RASP_WL_URI,            /* uri:<prefix>:<rule|*> */
    RASP_WL_SQL_PREFIX      /* sql_prefix:<prefix>:<rule|*> */
} rasp_wl_type_t;

typedef struct {
    rasp_wl_type_t type;
    char          *pattern; /* for FILE: "path:line" */
    size_t         pattern_len;
    char          *rule;    /* "*" or exact rule_id */
} rasp_wl_entry_t;

typedef struct {
    char            *filepath;
    time_t           last_check;
    time_t           last_mtime;
    rasp_wl_entry_t *entries;
    size_t           count;
    size_t           cap;
} rasp_whitelist_t;

void rasp_whitelist_init(rasp_whitelist_t *wl);
void rasp_whitelist_free(rasp_whitelist_t *wl);

/*
 * Check and reload whitelist file if needed.
 * Completely optional: empty/NULL filepath or missing file is silently ignored.
 */
void rasp_whitelist_maybe_reload(rasp_whitelist_t *wl, const char *filepath, long reload_interval_sec);

int rasp_whitelist_match_uri(const rasp_whitelist_t *wl, const char *uri, const char *rule_id);
int rasp_whitelist_match_sql(const rasp_whitelist_t *wl, const char *sql, size_t sql_len, const char *rule_id);
int rasp_whitelist_match_stack(const rasp_whitelist_t *wl, const char *const *frames, size_t frame_count, const char *rule_id);

#endif /* RASP_WHITELIST_H */
