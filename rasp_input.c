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

#define RASP_MAX_ARRAY_DEPTH  64
#define RASP_BODY_STACK_BUF   4096
#define RASP_MAX_BODY         (8u * 1024u * 1024u)
#define RASP_MAX_RAW_BODY     (1024u * 1024u)
#define RASP_MAX_KEY_LABEL    128
#define RASP_MAX_SPILL        (16u * 1024u * 1024u)
#define RASP_SPILL_CHUNK      65536u

/* ==================== Storage ==================== */

struct rasp_spill_chunk {
    struct rasp_spill_chunk *next;
    size_t                   used;
    size_t                   cap;
    char                     data[1];
};

void rasp_input_store_init(rasp_input_store_t *store) {
    store->items          = store->fixed_items;
    store->count          = 0;
    store->cap            = RASP_INPUT_MAX_ITEMS;
    store->arena_used     = 0;
    store->spill          = NULL;
    store->spill_total    = 0;
    store->index.count    = 0;
    store->index_count    = 0;
    store->collected      = 0;
    store->incomplete     = 0;
    store->body_seen      = 0;
    store->superglobal_sig = 0;
}

void rasp_input_store_reset(rasp_input_store_t *store) {
    struct rasp_spill_chunk *c = store->spill;
    while (c) {
        struct rasp_spill_chunk *next = c->next;
        efree(c);
        c = next;
    }
    if (store->items != store->fixed_items) {
        efree(store->items);
    }
    rasp_input_store_init(store);
}

/*
 * Request memory for unusually large inputs. Allocating past memory_limit would raise a fatal
 * error in the business request, so refuse (and report the gap) when headroom is short.
 */
static void *spill_alloc(rasp_input_store_t *store, size_t size) {
    if (size > RASP_MAX_SPILL - store->spill_total || !rasp_has_memory_headroom(size)) {
        store->incomplete = 1;
        return NULL;
    }
    store->spill_total += size;
    return emalloc(size);
}

static char *store_dup_str(rasp_input_store_t *store, const char *s, size_t len) {
    char *dst;
    if (len < RASP_INPUT_ARENA_SIZE - store->arena_used) {
        dst = store->arena + store->arena_used;
        store->arena_used += len + 1;
    } else {
        struct rasp_spill_chunk *c = store->spill;
        if (!c || c->cap - c->used < len + 1) {
            size_t cap = len + 1 > RASP_SPILL_CHUNK ? len + 1 : RASP_SPILL_CHUNK;
            c = (struct rasp_spill_chunk *)spill_alloc(store, sizeof(*c) + cap);
            if (!c) {
                return NULL;
            }
            c->next = store->spill;
            c->used = 0;
            c->cap  = cap;
            store->spill = c;
        }
        dst = c->data + c->used;
        c->used += len + 1;
    }
    memcpy(dst, s, len);
    dst[len] = '\0';
    return dst;
}

static int store_grow(rasp_input_store_t *store) {
    size_t new_cap = store->cap * 2;
    rasp_input_item_t *items = (rasp_input_item_t *)spill_alloc(store, new_cap * sizeof(*items));
    if (!items) {
        return 0;
    }
    memcpy(items, store->items, store->count * sizeof(*items));
    if (store->items != store->fixed_items) {
        efree(store->items);
        store->spill_total -= store->cap * sizeof(*items);
    }
    store->items = items;
    store->cap   = new_cap;
    return 1;
}

static void store_add_item(
    rasp_input_store_t *store,
    const char *source,
    const char *key,
    size_t key_len,
    const char *val,
    size_t val_len
) {
    if (!val || !rasp_input_is_suspicious(val, val_len)) {
        return;
    }

    /* Collected before the last index build */
    if (rasp_input_sorted_contains(store->items, store->index_count, val, val_len)) {
        return;
    }
    /* Skip repeats (same value in $_POST and the raw body); bounded so flooding stays linear */
    size_t recent = store->count > RASP_INPUT_MAX_ITEMS ? store->count - RASP_INPUT_MAX_ITEMS : 0;
    if (recent < store->index_count) {
        recent = store->index_count;
    }
    for (size_t i = store->count; i > recent; i--) {
        const rasp_input_item_t *it = &store->items[i - 1];
        if (it->val_len == val_len && memcmp(it->val, val, val_len) == 0) {
            return;
        }
    }

    if (store->count == store->cap && !store_grow(store)) {
        return;
    }
    char *val_copy = store_dup_str(store, val, val_len);
    if (!val_copy) {
        return;
    }
    const char *key_copy = NULL;
    if (key && key_len > 0) {
        key_copy = store_dup_str(store, key, key_len > RASP_MAX_KEY_LABEL ? RASP_MAX_KEY_LABEL : key_len);
    }

    rasp_input_item_t *it = &store->items[store->count++];
    it->source  = source;
    it->key     = key_copy ? key_copy : "";
    it->val     = val_copy;
    it->val_len = val_len;
    it->parent  = 0;
}

/* ==================== Superglobals ==================== */

static void collect_from_hashtable(
    rasp_input_store_t *store,
    const char *source,
    HashTable *ht,
    const char *parent_key,
    size_t parent_key_len,
    int depth
) {
    if (!ht || depth > RASP_MAX_ARRAY_DEPTH) {
        return;
    }

    zend_string *str_key;
    zend_ulong num_key;
    zval *val;

    ZEND_HASH_FOREACH_KEY_VAL(ht, num_key, str_key, val) {
        ZVAL_DEREF(val);

        const char *k = parent_key;
        size_t klen   = parent_key_len;
        char num_buf[32];
        if (str_key) {
            k    = ZSTR_VAL(str_key);
            klen = ZSTR_LEN(str_key);
            /* Keys reach SQL too, e.g. as column names in where[...] conditions */
            store_add_item(store, source, k, klen, k, klen);
        } else if (!parent_key) {
            klen = (size_t)snprintf(num_buf, sizeof(num_buf), "%lu", (unsigned long)num_key);
            k    = num_buf;
        }

        if (Z_TYPE_P(val) == IS_STRING) {
            store_add_item(store, source, k, klen, Z_STRVAL_P(val), Z_STRLEN_P(val));
        } else if (Z_TYPE_P(val) == IS_ARRAY) {
            collect_from_hashtable(store, source, Z_ARRVAL_P(val), k, klen, depth + 1);
        }
    } ZEND_HASH_FOREACH_END();
}

static zend_ulong sig_mix(zend_ulong h, zend_ulong v) {
    return (h ^ v) * (zend_ulong)16777619u + (h >> 7);
}

/* Changes when an entry is added, removed or assigned a different string, at any depth */
static zend_ulong hashtable_sig(zend_ulong h, HashTable *ht, int depth) {
    if (!ht || depth > RASP_MAX_ARRAY_DEPTH) {
        return h;
    }
    zend_string *str_key;
    zval *val;
    h = sig_mix(h, zend_hash_num_elements(ht));
    ZEND_HASH_FOREACH_STR_KEY_VAL(ht, str_key, val) {
        if (str_key) {
            h = sig_mix(h, ZSTR_HASH(str_key));
        }
        ZVAL_DEREF(val);
        if (Z_TYPE_P(val) == IS_STRING) {
            h = sig_mix(h, (zend_ulong)(uintptr_t)Z_STR_P(val));
            h = sig_mix(h, (zend_ulong)Z_STRLEN_P(val));
        } else if (Z_TYPE_P(val) == IS_ARRAY) {
            h = hashtable_sig(h, Z_ARRVAL_P(val), depth + 1);
        }
    } ZEND_HASH_FOREACH_END();
    return h;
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

/* ==================== Request Body (JSON / Form-Urlencoded / Raw) ==================== */

static int str_contains_ci(const char *haystack, const char *needle) {
    size_t nlen = strlen(needle);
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

/* Decoded text is never longer than the encoded text, so decode in place */
static size_t url_decode_in_place(char *s, size_t len) {
    size_t out = 0;
    for (size_t i = 0; i < len; i++) {
        char c = s[i];
        if (c == '+') {
            c = ' ';
        } else if (c == '%' && i + 2 < len) {
            int hi = url_hex_val(s[i + 1]);
            int lo = url_hex_val(s[i + 2]);
            if (hi >= 0 && lo >= 0) {
                c = (char)((hi << 4) | lo);
                i += 2;
            }
        }
        s[out++] = c;
    }
    return out;
}

static void collect_form_body(rasp_input_store_t *store, char *body, size_t len) {
    size_t i = 0;
    while (i < len) {
        char *pair = body + i;
        char *amp  = (char *)memchr(pair, '&', len - i);
        size_t pair_len = amp ? (size_t)(amp - pair) : len - i;
        i += pair_len + 1;

        char *eq = (char *)memchr(pair, '=', pair_len);
        size_t klen = url_decode_in_place(pair, eq ? (size_t)(eq - pair) : pair_len);
        store_add_item(store, "BODY", pair, klen, pair, klen);

        /* Inner keys as parse_str() sees them: filter[col=1 OR 1=1] */
        char *end = pair + klen;
        char *lb  = (char *)memchr(pair, '[', klen);
        while (lb) {
            char *rb = (char *)memchr(lb + 1, ']', (size_t)(end - (lb + 1)));
            if (!rb) {
                break;
            }
            store_add_item(store, "BODY", pair, klen, lb + 1, (size_t)(rb - (lb + 1)));
            lb = (char *)memchr(rb + 1, '[', (size_t)(end - (rb + 1)));
        }

        if (eq) {
            char *val = eq + 1;
            size_t vlen = url_decode_in_place(val, pair_len - (size_t)(val - pair));
            store_add_item(store, "BODY", pair, klen, val, vlen);
        }
    }
}

static int on_json_string(const char *key, size_t key_len, const char *val, size_t val_len, void *ctx) {
    store_add_item((rasp_input_store_t *)ctx, "JSON", key, key_len, val, val_len);
    return 0;
}

static size_t read_body(php_stream *stream, char *buf, size_t cap) {
    size_t total = 0;
    while (total < cap) {
        ssize_t n = (ssize_t)php_stream_read(stream, buf + total, cap - total);
        if (n <= 0) {
            break;
        }
        total += (size_t)n;
    }
    return total;
}

/*
 * Extract inputs from SG(request_info).request_body without disturbing php://input.
 * The format is decided by content, not by the client-controlled Content-Type.
 */
static void collect_from_body(rasp_input_store_t *store, HashTable *ht_post) {
    php_stream *stream = SG(request_info).request_body;
    const char *ct     = SG(request_info).content_type;
    const char *method = SG(request_info).request_method;

    /* PHP parsed the fields into $_POST; the raw body may be a huge upload */
    if (ct && str_contains_ci(ct, "multipart/form-data")) {
        return;
    }

    zend_off_t orig_pos = php_stream_tell(stream);
    if (php_stream_seek(stream, 0, SEEK_END) != 0) {
        return;
    }
    zend_off_t end_pos = php_stream_tell(stream);
    size_t size = end_pos > 0 ? (size_t)end_pos : 0;
    int truncated = 0;
    if (size > RASP_MAX_BODY) {
        size = RASP_MAX_BODY;
        truncated = 1;
    }

    char stack_buf[RASP_BODY_STACK_BUF + 1];
    char *buf = stack_buf;
    if (size > RASP_BODY_STACK_BUF) {
        if (rasp_has_memory_headroom(size + 1)) {
            buf = (char *)emalloc(size + 1);
        } else {
            size = RASP_BODY_STACK_BUF;
            truncated = 1;
        }
    }
    if (truncated) {
        store->incomplete = 1;
    }

    php_stream_rewind(stream);
    size_t len = read_body(stream, buf, size);

    size_t p = 0;
    while (p < len && (buf[p] == ' ' || buf[p] == '\t' || buf[p] == '\r' || buf[p] == '\n')) {
        p++;
    }

    int is_json = 0;
    if (p < len && buf[p] == '"' && len <= RASP_MAX_RAW_BODY) {
        /* Could be used as a JSON string or as plain text: keep both readings */
        store_add_item(store, "BODY", "raw", 3, buf, len);
    }
    if (p < len && (buf[p] == '{' || buf[p] == '[' || buf[p] == '"')) {
        rasp_json_status_t st = rasp_json_extract_all(buf + p, len - p, on_json_string, on_json_string, store);
        /* If we cut the body short ourselves, an early end does not make it something else */
        is_json = (st == RASP_JSON_COMPLETE) || (st == RASP_JSON_CUT && truncated);
        if (!is_json) {
            /* Not JSON after all, e.g. a form body starting with '{'. Parsing changed buf: reload. */
            php_stream_rewind(stream);
            len = read_body(stream, buf, size);
        }
    }
    if (!is_json && len > 0) {
        int form_in_post =
            method && strcasecmp(method, "POST") == 0 &&
            ct && str_contains_ci(ct, "x-www-form-urlencoded") &&
            ht_post && zend_hash_num_elements(ht_post) > 0;
        if (!form_in_post) {
            if (len <= RASP_MAX_RAW_BODY) {
                store_add_item(store, "BODY", "raw", 3, buf, len);
            }
            if (memchr(buf, '=', len) != NULL) {
                collect_form_body(store, buf, len);
            }
        }
    }

    php_stream_seek(stream, orig_pos >= 0 ? orig_pos : 0, SEEK_SET);
    if (buf != stack_buf) {
        efree(buf);
    }
}

/* ==================== Entry point ==================== */

void rasp_input_collect(rasp_input_store_t *store) {
    HashTable *ht_get    = get_live_superglobal("_GET",    sizeof("_GET") - 1,    TRACK_VARS_GET);
    HashTable *ht_post   = get_live_superglobal("_POST",   sizeof("_POST") - 1,   TRACK_VARS_POST);
    HashTable *ht_cookie = get_live_superglobal("_COOKIE", sizeof("_COOKIE") - 1, TRACK_VARS_COOKIE);

    zend_ulong sig = hashtable_sig(5381, ht_get, 0);
    sig = hashtable_sig(sig, ht_post, 0);
    sig = hashtable_sig(sig, ht_cookie, 0);

    if (!store->collected || store->superglobal_sig != sig) {
        /*
         * Keep what was collected before: frameworks may clear or rewrite superglobals after
         * copying them. Only start over when a long-running CLI worker has piled up spill memory.
         */
        if (store->spill_total > RASP_MAX_SPILL / 2) {
            rasp_input_store_reset(store);
        }
        store->collected       = 1;
        store->superglobal_sig = sig;
        collect_from_hashtable(store, "GET", ht_get, NULL, 0, 0);
        collect_from_hashtable(store, "POST", ht_post, NULL, 0, 0);
        collect_from_hashtable(store, "COOKIE", ht_cookie, NULL, 0, 0);
    }

    /*
     * For PUT/PATCH/DELETE the body only becomes available as the application reads php://input,
     * possibly after earlier queries and possibly in pieces: rescan whenever more has arrived.
     */
    if (SG(request_info).request_body != NULL && SG(read_post_bytes) > store->body_seen) {
        store->body_seen = SG(read_post_bytes);
        collect_from_body(store, ht_post);
    }

    if (store->index_count != store->count) {
        store->count       = rasp_input_index_build(&store->index, store->items, store->count);
        store->index_count = store->count;
    }
}
