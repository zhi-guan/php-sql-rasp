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
 * Append a JSON-escaped string bounded to at most max_escaped_bytes of interior bytes
 * (not counting the surrounding quotes), guaranteeing balanced closing quotes.
 */
void rasp_fbuf_append_json_escaped_bounded(rasp_fbuf_t *buf, const char *s, size_t len, size_t max_escaped_bytes);

/*
 * Callback invoked for each leaf string (or object key) extracted from a JSON document.
 * Returning non-zero stops further extraction.
 */
typedef int (*rasp_json_leaf_cb)(
    const char *key, size_t key_len,
    const char *val, size_t val_len,
    void *ctx
);

typedef enum {
    RASP_JSON_INVALID = 0, /* Not JSON */
    RASP_JSON_COMPLETE,    /* One well-formed document */
    RASP_JSON_CUT          /* Well-formed as far as it goes, but the input ended early */
} rasp_json_status_t;

/*
 * Extract leaf strings from JSON with ZERO malloc/free calls.
 * Iterative parser supporting up to 1024 nesting levels and UTF-16 surrogate pairs (emoji).
 *
 * Strings are decoded in place, so json is modified and there is no limit on string length.
 * Strings seen before an error or the end of the input have still been reported.
 */
rasp_json_status_t rasp_json_extract_strings(char *json, size_t len, rasp_json_leaf_cb cb, void *ctx);

/*
 * Same as rasp_json_extract_strings, plus optional key_cb invoked for every JSON object key
 * (allowing detection of SQLi payloads injected via object/array keys).
 */
rasp_json_status_t rasp_json_extract_all(
    char *json,
    size_t len,
    rasp_json_leaf_cb leaf_cb,
    rasp_json_leaf_cb key_cb,
    void *ctx
);

#endif /* RASP_JSON_H */
