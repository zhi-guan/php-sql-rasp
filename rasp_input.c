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

#define RASP_MAX_ARRAY_DEPTH 8
#define RASP_MAX_JSON_BODY   262144 /* 256 KB */

void rasp_input_store_init(rasp_input_store_t *store) {
    store->count                = 0;
    store->arena_used           = 0;
    store->collected            = 0;
    store->last_superglobal_sig = 0;
}

void rasp_input_store_reset(rasp_input_store_t *store) {
    /* O(1) bump-pointer reset: ZERO malloc/free per request, impossible to leak */
    store->count                = 0;
    store->arena_used           = 0;
    store->collected            = 0;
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
    if (store->count >= max_items) {
        return;
    }
    if (val_len > RASP_MAX_SINGLE_INPUT_LEN) {
        return;
    }
    if (!rasp_input_is_suspicious(val, val_len)) {
        return;
    }

    char *val_copy = arena_dup_str(store, val, val_len);
    if (!val_copy) {
        return; /* 64KB request arena full */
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
    if (!ht || depth > RASP_MAX_ARRAY_DEPTH || store->count >= max_items) {
        return;
    }

    zend_string *str_key;
    zend_ulong num_key;
    zval *val;

    ZEND_HASH_FOREACH_KEY_VAL(ht, num_key, str_key, val) {
        if (store->count >= max_items) {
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

typedef struct {
    rasp_input_store_t *store;
    size_t              max_items;
} json_cb_ctx_t;

static int on_json_leaf(const char *key, size_t key_len, const char *val, size_t val_len, void *ctx) {
    json_cb_ctx_t *jctx = (json_cb_ctx_t *)ctx;
    store_add_item(jctx->store, jctx->max_items, "JSON", key, key_len, val, val_len);
    return (jctx->store->count >= jctx->max_items) ? 1 : 0;
}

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

static void collect_from_json_body(rasp_input_store_t *store, size_t max_items) {
    if (store->count >= max_items) {
        return;
    }
    if (!SG(request_info).request_body) {
        return;
    }
    const char *ct = SG(request_info).content_type;
    if (!ct || !str_contains_ci(ct, "json")) {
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
        json_cb_ctx_t jctx;
        jctx.store     = store;
        jctx.max_items = max_items;
        rasp_json_extract_strings(final_buf, total, on_json_leaf, &jctx);
    }

    if (heap_buf) {
        efree(heap_buf);
    }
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

    collect_from_json_body(store, max_items);
}
