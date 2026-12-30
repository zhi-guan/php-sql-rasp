#ifndef RASP_JSON_H
#define RASP_JSON_H

#include <stddef.h>

/* Fixed-capacity buffer writer: ZERO heap allocation (no malloc/realloc/free). */
typedef struct {
    char  *data;
    size_t len;
    size_t cap;       /* Total buffer size including NUL terminator */
    int    truncated;
} rasp_fbuf_t;

void rasp_fbuf_init(rasp_fbuf_t *buf, char *storage, size_t cap);
void rasp_fbuf_append(rasp_fbuf_t *buf, const char *s, size_t len);
void rasp_fbuf_append_cstr(rasp_fbuf_t *buf, const char *s);
void rasp_fbuf_append_char(rasp_fbuf_t *buf, char c);
void rasp_fbuf_append_json_escaped(rasp_fbuf_t *buf, const char *s, size_t len);

/*
 * Callback invoked for each leaf string extracted from a JSON document.
 * Returning non-zero stops further extraction.
 */
typedef int (*rasp_json_leaf_cb)(
    const char *key, size_t key_len,
    const char *val, size_t val_len,
    void *ctx
);

/* Extract leaf strings from JSON with ZERO malloc/free calls. Safe against malformed/deeply nested JSON. */
void rasp_json_extract_strings(const char *json, size_t len, rasp_json_leaf_cb cb, void *ctx);

#endif /* RASP_JSON_H */
