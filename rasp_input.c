#ifdef HAVE_CONFIG_H
# include "config.h"
#endif

#include <string.h>
#include <stdio.h>

#include "php.h"
#include "main/SAPI.h"
#include "main/php_streams.h"

#include "rasp_input.h"
#include "rasp_json.h"
#include "rasp_compat.h"

#define RASP_MAX_ARRAY_DEPTH      64
#define RASP_MAX_JSON_BODY        262144 /* 256 KB */
#define RASP_OVERFLOW_SCAN_LIMIT  4096

void rasp_input_store_init(rasp_input_store_t *store) {
    store->count                = 0;
    store->arena_used           = 0;
    store->collected            = 0;
    store->body_collected       = 0;
    store->truncated            = 0;
    store->last_superglobal_sig = 0;
    memset(&store->overflow_item, 0, sizeof(store->overflow_item));
}

void rasp_input_store_reset(rasp_input_store_t *store) {
    /* O(1) bump-pointer reset: ZERO malloc/free per request, impossible to leak */
    store->count                = 0;
    store->arena_used           = 0;
    store->collected            = 0;
    store->body_collected       = 0;
    store->truncated            = 0;
    store->last_superglobal_sig = 0;
}

static char *arena_dup_str(rasp_input_store_t *store, const char *s, size_t len) {
    if (len + 1 > RASP_INPUT_ARENA_SIZE - store->arena_used) {
        return NULL;
    }
    char *dst = store->arena + store->arena_used;
    memcpy(dst, s, len);
    dst[len] = '\0';
    store->arena_used += len + 1;
    return dst;
}

static void store_add_item(
    rasp_input_store_t *store,
    size_t max_items,
    const char *source,
    const char *key,
    size_t key_len,
    const char *val,
    size_t val_len
) {
    if (max_items > RASP_INPUT_MAX_ITEMS) {
        max_items = RASP_INPUT_MAX_ITEMS;
    }
    if (!val || val_len > RASP_MAX_SINGLE_INPUT_LEN) {
        return;
    }

    int level = rasp_input_suspicion_level(val, val_len);
    if (level <= 0) {
        return;
    }

    /* Deduplicate identical values so repeated dummy params cannot exhaust slots */
    for (size_t i = 0; i < store->count; i++) {
        if (store->items[i].val_len == val_len &&
            memcmp(store->items[i].val, val, val_len) == 0) {
            return;
        }
    }

    if (store->count >= max_items) {
        store->truncated = 1;
        /* Priority eviction: let high-risk syntax-breaker items replace low-risk whitespace-only items */
        if (level >= 2) {
            for (size_t i = 0; i < store->count; i++) {
                if (store->priorities[i] < 2) {
                    char *val_copy = arena_dup_str(store, val, val_len);
                    if (!val_copy) {
                        return;
                    }
                    const char *key_ptr = "";
                    if (key && key_len > 0) {
                        size_t kl = key_len > 128 ? 128 : key_len;
                        char *kc = arena_dup_str(store, key, kl);
                        if (kc) {
                            key_ptr = kc;
                        }
                    }
                    store->items[i].source  = source;
                    store->items[i].key     = key_ptr;
                    store->items[i].val     = val_copy;
                    store->items[i].val_len = val_len;
                    store->priorities[i]    = (uint8_t)level;
                    return;
                }
            }
        }
        return;
    }

    char *val_copy = arena_dup_str(store, val, val_len);
    if (!val_copy) {
        store->truncated = 1; /* 64KB request arena full */
        return;
    }

    const char *key_ptr = "";
    if (key && key_len > 0) {
        size_t kl = key_len > 128 ? 128 : key_len;
        char *kc = arena_dup_str(store, key, kl);
        if (kc) {
            key_ptr = kc;
        }
    }

    store->items[store->count].source  = source;
    store->items[store->count].key     = key_ptr;
    store->items[store->count].val     = val_copy;
    store->items[store->count].val_len = val_len;
    store->priorities[store->count]    = (uint8_t)level;
    store->count++;
}

static void collect_from_hashtable(
    rasp_input_store_t *store,
    size_t max_items,
    const char *source,
    HashTable *ht,
    const char *parent_key,
    int depth
) {
    if (!ht || depth > RASP_MAX_ARRAY_DEPTH) {
        return;
    }

    zend_string *str_key;
    zend_ulong num_key;
    zval *val;

    ZEND_HASH_FOREACH_KEY_VAL(ht, num_key, str_key, val) {
        if (!val) {
            continue;
        }
        ZVAL_DEREF(val);

        const char *k = parent_key ? parent_key : "";
        size_t klen   = parent_key ? strlen(parent_key) : 0;
        char num_buf[32];
        if (str_key) {
            k    = ZSTR_VAL(str_key);
            klen = ZSTR_LEN(str_key);
            /* Also collect suspicious array keys (defeats column-name SQLi via array keys) */
            store_add_item(store, max_items, source, k, klen, k, klen);
        } else if (!parent_key) {
            klen = (size_t)snprintf(num_buf, sizeof(num_buf), "%lu", (unsigned long)num_key);
            k    = num_buf;
        }

        if (Z_TYPE_P(val) == IS_STRING) {
            store_add_item(store, max_items, source, k, klen, Z_STRVAL_P(val), Z_STRLEN_P(val));
        } else if (Z_TYPE_P(val) == IS_ARRAY) {
            collect_from_hashtable(store, max_items, source, Z_ARRVAL_P(val), k, depth + 1);
        }
    } ZEND_HASH_FOREACH_END();
}

/* ==================== Request Body Helpers (JSON / Form-Urlencoded / Raw) ==================== */

static int str_contains_ci(const char *haystack, const char *needle) {
    if (!haystack || !needle) {
        return 0;
    }
    size_t nlen = strlen(needle);
    if (nlen == 0) {
        return 1;
    }
    for (const char *p = haystack; *p; p++) {
        size_t i = 0;
        while (i < nlen && p[i] && rasp_ascii_tolower(p[i]) == rasp_ascii_tolower(needle[i])) {
            i++;
        }
        if (i == nlen) {
            return 1;
        }
    }
    return 0;
}

static int url_hex_val(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static size_t url_decode_segment(const char *src, size_t len, char *dst, size_t dst_cap) {
    if (!src || !dst || dst_cap == 0) {
        return 0;
    }
    size_t out = 0;
    for (size_t i = 0; i < len && out + 1 < dst_cap; i++) {
        char c = src[i];
        if (c == '+') {
            dst[out++] = ' ';
        } else if (c == '%' && i + 2 < len) {
            int hi = url_hex_val(src[i + 1]);
            int lo = url_hex_val(src[i + 2]);
            if (hi >= 0 && lo >= 0) {
                dst[out++] = (char)((hi << 4) | lo);
                i += 2;
                continue;
            }
            dst[out++] = c;
        } else {
            dst[out++] = c;
        }
    }
    dst[out] = '\0';
    return out;
}

typedef int (*body_item_cb)(
    const char *source,
    const char *key, size_t key_len,
    const char *val, size_t val_len,
    void *ctx
);

static void parse_urlencoded_body(const char *body, size_t len, body_item_cb cb, void *ctx) {
    char kbuf[256];
    char vbuf[RASP_MAX_SINGLE_INPUT_LEN + 1];

    size_t i = 0;
    while (i < len) {
        size_t pair_start = i;
        while (i < len && body[i] != '&') {
            i++;
        }
        size_t pair_len = i - pair_start;
        if (i < len && body[i] == '&') {
            i++;
        }
        if (pair_len == 0) {
            continue;
        }

        const char *pair = body + pair_start;
        const char *eq = (const char *)memchr(pair, '=', pair_len);
        if (eq) {
            size_t raw_klen = (size_t)(eq - pair);
            size_t raw_vlen = pair_len - raw_klen - 1;
            size_t dklen = url_decode_segment(pair, raw_klen, kbuf, sizeof(kbuf));
            if (dklen > 0) {
                if (cb("BODY", kbuf, dklen, kbuf, dklen, ctx) != 0) return;
                /* Also extract inner bracket keys like filter[col=1 OR 1=1] matching PHP parse_str() */
                const char *lb = (const char *)memchr(kbuf, '[', dklen);
                while (lb) {
                    const char *rb = (const char *)memchr(lb + 1, ']', (size_t)((kbuf + dklen) - (lb + 1)));
                    if (!rb) break;
                    size_t seg_len = (size_t)(rb - (lb + 1));
                    if (seg_len >= 3) {
                        if (cb("BODY", lb + 1, seg_len, lb + 1, seg_len, ctx) != 0) return;
                    }
                    lb = (const char *)memchr(rb + 1, '[', (size_t)((kbuf + dklen) - (rb + 1)));
                }
            }
            if (raw_vlen > 0 && raw_vlen <= RASP_MAX_SINGLE_INPUT_LEN * 3) {
                size_t dvlen = url_decode_segment(eq + 1, raw_vlen, vbuf, sizeof(vbuf));
                if (dvlen > 0) {
                    if (cb("BODY", kbuf, dklen, vbuf, dvlen, ctx) != 0) return;
                }
            }
        } else {
            size_t dvlen = url_decode_segment(pair, pair_len, vbuf, sizeof(vbuf));
            if (dvlen > 0) {
                if (cb("BODY", "raw", 3, vbuf, dvlen, ctx) != 0) return;
            }
        }
    }
}

typedef struct {
    body_item_cb cb;
    void        *ctx;
} json_bridge_ctx_t;

static int json_leaf_bridge(const char *key, size_t key_len, const char *val, size_t val_len, void *ctx) {
    json_bridge_ctx_t *b = (json_bridge_ctx_t *)ctx;
    return b->cb("JSON", key, key_len, val, val_len, b->ctx);
}

static int json_key_bridge(const char *key, size_t key_len, const char *val, size_t val_len, void *ctx) {
    json_bridge_ctx_t *b = (json_bridge_ctx_t *)ctx;
    return b->cb("JSON", key, key_len, val, val_len, b->ctx);
}

/*
 * Non-destructively read SG(request_info).request_body and extract inputs regardless of
 * Content-Type or HTTP method (handles JSON with text/plain or missing Content-Type,
 * PUT/PATCH/DELETE form-urlencoded bodies, and raw text bodies).
 */
static void scan_request_body(HashTable *ht_post, body_item_cb cb, void *ctx) {
    if (!SG(request_info).request_body) {
        return;
    }

    const char *ct = SG(request_info).content_type;
    /* Skip multipart/form-data (PHP already parsed fields into $_POST; raw body may be huge binary files) */
    if (ct && str_contains_ci(ct, "multipart/form-data")) {
        return;
    }

    php_stream *stream = SG(request_info).request_body;
    zend_off_t orig_pos = php_stream_tell(stream);
    if (php_stream_rewind(stream) != 0) {
        return;
    }

    /* Fast path: 4KB stack buffer (zero alloc). Larger bodies use Zend emalloc (auto-freed on bailout). */
    char stack_buf[4096 + 1];
    char *heap_buf = NULL;
    size_t cap = 4096;
    size_t total = 0;

    while (total < RASP_MAX_JSON_BODY) {
        char *dst = heap_buf ? heap_buf : stack_buf;
        if (total >= cap) {
            size_t new_cap = cap * 2;
            if (new_cap > RASP_MAX_JSON_BODY) {
                new_cap = RASP_MAX_JSON_BODY;
            }
            if (!heap_buf) {
                heap_buf = (char *)emalloc(new_cap + 1);
                memcpy(heap_buf, stack_buf, total);
            } else {
                heap_buf = (char *)erealloc(heap_buf, new_cap + 1);
            }
            cap = new_cap;
            dst = heap_buf;
        }
        ssize_t n = (ssize_t)php_stream_read(stream, dst + total, cap - total);
        if (n <= 0) {
            break;
        }
        total += (size_t)n;
    }

    char *final_buf = heap_buf ? heap_buf : stack_buf;
    final_buf[total] = '\0';

    if (orig_pos >= 0) {
        php_stream_seek(stream, orig_pos, SEEK_SET);
    } else {
        php_stream_rewind(stream);
    }

    if (total > 0) {
        size_t p = 0;
        while (p < total && (final_buf[p] == ' ' || final_buf[p] == '\t' || final_buf[p] == '\r' || final_buf[p] == '\n')) {
            p++;
        }

        if (p < total && (final_buf[p] == '{' || final_buf[p] == '[')) {
            /* Parse as JSON regardless of Content-Type (defeats Content-Type spoofing & PUT/PATCH JSON) */
            json_bridge_ctx_t bctx;
            bctx.cb  = cb;
            bctx.ctx = ctx;
            rasp_json_extract_all(final_buf + p, total - p, json_leaf_bridge, json_key_bridge, &bctx);
        } else {
            const char *method = SG(request_info).request_method;
            int is_post_form_populated =
                (method && strcasecmp(method, "POST") == 0) &&
                (ct && str_contains_ci(ct, "x-www-form-urlencoded")) &&
                (ht_post && zend_hash_num_elements(ht_post) > 0);

            if (!is_post_form_populated) {
                if (memchr(final_buf, '=', total) != NULL) {
                    /* Parse PUT/PATCH/DELETE form-urlencoded bodies (or unlabelled k=v bodies) */
                    parse_urlencoded_body(final_buf, total, cb, ctx);
                } else if (total <= RASP_MAX_SINGLE_INPUT_LEN) {
                    /* Raw body fallback (e.g. text/plain payload read directly via php://input) */
                    cb("BODY", "raw", 3, final_buf, total, ctx);
                }
            }
        }
    }

    if (heap_buf) {
        efree(heap_buf);
    }
}

typedef struct {
    rasp_input_store_t *store;
    size_t              max_items;
} body_store_ctx_t;

static int on_body_item_store(
    const char *source,
    const char *key, size_t key_len,
    const char *val, size_t val_len,
    void *ctx
) {
    body_store_ctx_t *bctx = (body_store_ctx_t *)ctx;
    store_add_item(bctx->store, bctx->max_items, source, key, key_len, val, val_len);
    /* Keep scanning even when full so priority-2 items can evict priority-1 items and truncated is set */
    return 0;
}

static HashTable *get_live_superglobal(const char *name, size_t name_len, int track_var) {
    rasp_activate_auto_global(name, name_len);
    zval *zv = zend_hash_str_find(&EG(symbol_table), name, name_len);
    if (!zv) {
        zv = &PG(http_globals)[track_var];
    }
    ZVAL_DEREF(zv);
    return (Z_TYPE_P(zv) == IS_ARRAY) ? Z_ARRVAL_P(zv) : NULL;
}

void rasp_input_collect_once(rasp_input_store_t *store, size_t max_items) {
    if (max_items > RASP_INPUT_MAX_ITEMS) {
        max_items = RASP_INPUT_MAX_ITEMS;
    }

    HashTable *ht_get    = get_live_superglobal("_GET",    sizeof("_GET") - 1,    TRACK_VARS_GET);
    HashTable *ht_post   = get_live_superglobal("_POST",   sizeof("_POST") - 1,   TRACK_VARS_POST);
    HashTable *ht_cookie = get_live_superglobal("_COOKIE", sizeof("_COOKIE") - 1, TRACK_VARS_COOKIE);

    unsigned int sig =
        ((ht_get    ? (unsigned int)zend_hash_num_elements(ht_get)    : 0u) << 16) ^
        ((ht_post   ? (unsigned int)zend_hash_num_elements(ht_post)   : 0u) << 8) ^
        (ht_cookie  ? (unsigned int)zend_hash_num_elements(ht_cookie) : 0u);

    if (store->collected && store->last_superglobal_sig == sig) {
        /*
         * For PUT/PATCH/DELETE, SG(request_info).request_body stays NULL until the app first
         * reads php://input. If an earlier SQL query ran before php://input was opened, scan
         * the request body as soon as it becomes available.
         */
        if (!store->body_collected && SG(request_info).request_body != NULL) {
            body_store_ctx_t bctx;
            bctx.store     = store;
            bctx.max_items = max_items;
            scan_request_body(ht_post, on_body_item_store, &bctx);
            store->body_collected = 1;
        }
        return;
    }

    if (store->collected) {
        rasp_input_store_reset(store);
    }

    store->collected            = 1;
    store->last_superglobal_sig = sig;

    if (ht_get) {
        collect_from_hashtable(store, max_items, "GET", ht_get, NULL, 0);
    }
    if (ht_post) {
        collect_from_hashtable(store, max_items, "POST", ht_post, NULL, 0);
    }
    if (ht_cookie) {
        collect_from_hashtable(store, max_items, "COOKIE", ht_cookie, NULL, 0);
    }

    if (SG(request_info).request_body != NULL) {
        body_store_ctx_t bctx;
        bctx.store     = store;
        bctx.max_items = max_items;
        scan_request_body(ht_post, on_body_item_store, &bctx);
        store->body_collected = 1;
    }
}

/* ==================== Overflow Streaming Rule A Fallback ==================== */

typedef struct {
    rasp_input_store_t         *store;
    const char                 *sql;
    size_t                      sql_len;
    const rasp_detect_config_t *cfg;
    size_t                      checked;
    int                         matched;
} overflow_scan_ctx_t;

static int overflow_try_candidate(
    overflow_scan_ctx_t *octx,
    const char *source,
    const char *key, size_t key_len,
    const char *val, size_t val_len
) {
    if (octx->matched || octx->checked >= RASP_OVERFLOW_SCAN_LIMIT) {
        return 1;
    }
    if (!val || val_len < 3 || val_len > RASP_MAX_SINGLE_INPUT_LEN || val_len > octx->sql_len) {
        return 0;
    }
    if (!rasp_input_is_suspicious(val, val_len)) {
        return 0;
    }
    octx->checked++;

    if (rasp_detect_single_input_rule_a(octx->sql, octx->sql_len, val, val_len, octx->cfg)) {
        size_t kl = (key && key_len > 0) ? (key_len < sizeof(octx->store->overflow_key_buf) - 1 ? key_len : sizeof(octx->store->overflow_key_buf) - 1) : 0;
        if (kl > 0) {
            memcpy(octx->store->overflow_key_buf, key, kl);
        }
        octx->store->overflow_key_buf[kl] = '\0';

        size_t vl = val_len < sizeof(octx->store->overflow_val_buf) - 1 ? val_len : sizeof(octx->store->overflow_val_buf) - 1;
        memcpy(octx->store->overflow_val_buf, val, vl);
        octx->store->overflow_val_buf[vl] = '\0';

        octx->store->overflow_item.source  = source;
        octx->store->overflow_item.key     = octx->store->overflow_key_buf;
        octx->store->overflow_item.val     = octx->store->overflow_val_buf;
        octx->store->overflow_item.val_len = vl;
        octx->matched = 1;
        return 1;
    }
    return 0;
}

static void overflow_scan_hashtable(
    overflow_scan_ctx_t *octx,
    const char *source,
    HashTable *ht,
    const char *parent_key,
    int depth
) {
    if (!ht || depth > RASP_MAX_ARRAY_DEPTH || octx->matched || octx->checked >= RASP_OVERFLOW_SCAN_LIMIT) {
        return;
    }

    zend_string *str_key;
    zend_ulong num_key;
    zval *val;

    ZEND_HASH_FOREACH_KEY_VAL(ht, num_key, str_key, val) {
        if (octx->matched || octx->checked >= RASP_OVERFLOW_SCAN_LIMIT) {
            break;
        }
        if (!val) {
            continue;
        }
        ZVAL_DEREF(val);

        const char *k = parent_key ? parent_key : "";
        size_t klen   = parent_key ? strlen(parent_key) : 0;
        char num_buf[32];
        if (str_key) {
            k    = ZSTR_VAL(str_key);
            klen = ZSTR_LEN(str_key);
            if (overflow_try_candidate(octx, source, k, klen, k, klen)) {
                break;
            }
        } else if (!parent_key) {
            klen = (size_t)snprintf(num_buf, sizeof(num_buf), "%lu", (unsigned long)num_key);
            k    = num_buf;
        }

        if (Z_TYPE_P(val) == IS_STRING) {
            if (overflow_try_candidate(octx, source, k, klen, Z_STRVAL_P(val), Z_STRLEN_P(val))) {
                break;
            }
        } else if (Z_TYPE_P(val) == IS_ARRAY) {
            overflow_scan_hashtable(octx, source, Z_ARRVAL_P(val), k, depth + 1);
        }
    } ZEND_HASH_FOREACH_END();
}

static int on_body_item_overflow(
    const char *source,
    const char *key, size_t key_len,
    const char *val, size_t val_len,
    void *ctx
) {
    overflow_scan_ctx_t *octx = (overflow_scan_ctx_t *)ctx;
    return overflow_try_candidate(octx, source, key, key_len, val, val_len);
}

const rasp_input_item_t *rasp_input_scan_overflow(
    rasp_input_store_t *store,
    const char *sql,
    size_t sql_len,
    const rasp_detect_config_t *cfg
) {
    if (!store || !store->truncated || !sql || sql_len == 0 || !cfg || !cfg->rule_a_enabled) {
        return NULL;
    }

    overflow_scan_ctx_t octx;
    octx.store   = store;
    octx.sql     = sql;
    octx.sql_len = sql_len;
    octx.cfg     = cfg;
    octx.checked = 0;
    octx.matched = 0;

    HashTable *ht_get    = get_live_superglobal("_GET",    sizeof("_GET") - 1,    TRACK_VARS_GET);
    HashTable *ht_post   = get_live_superglobal("_POST",   sizeof("_POST") - 1,   TRACK_VARS_POST);
    HashTable *ht_cookie = get_live_superglobal("_COOKIE", sizeof("_COOKIE") - 1, TRACK_VARS_COOKIE);

    if (ht_get && !octx.matched) {
        overflow_scan_hashtable(&octx, "GET", ht_get, NULL, 0);
    }
    if (ht_post && !octx.matched) {
        overflow_scan_hashtable(&octx, "POST", ht_post, NULL, 0);
    }
    if (ht_cookie && !octx.matched) {
        overflow_scan_hashtable(&octx, "COOKIE", ht_cookie, NULL, 0);
    }
    if (!octx.matched && octx.checked < RASP_OVERFLOW_SCAN_LIMIT) {
        scan_request_body(ht_post, on_body_item_overflow, &octx);
    }

    return octx.matched ? &store->overflow_item : NULL;
}
