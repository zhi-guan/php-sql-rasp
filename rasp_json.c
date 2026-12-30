#include "rasp_json.h"

#include <string.h>
#include <stdio.h>
#include <stdint.h>

#define RASP_JSON_MAX_DEPTH     1024
#define RASP_JSON_KEY_STACK_CAP 32
#define RASP_JSON_KEY_BUF_LEN   128

void rasp_fbuf_init(rasp_fbuf_t *buf, char *storage, size_t cap) {
    buf->data      = storage;
    buf->len       = 0;
    buf->cap       = cap;
    buf->truncated = 0;
    if (storage && cap > 0) {
        storage[0] = '\0';
    }
}

void rasp_fbuf_append(rasp_fbuf_t *buf, const char *s, size_t len) {
    if (!buf || !buf->data || buf->cap == 0 || !s || len == 0) {
        return;
    }
    size_t avail = (buf->len + 1 < buf->cap) ? (buf->cap - 1 - buf->len) : 0;
    if (avail == 0) {
        buf->truncated = 1;
        return;
    }
    size_t to_copy = len;
    if (to_copy > avail) {
        to_copy = avail;
        buf->truncated = 1;
    }
    memcpy(buf->data + buf->len, s, to_copy);
    buf->len += to_copy;
    buf->data[buf->len] = '\0';
}

void rasp_fbuf_append_cstr(rasp_fbuf_t *buf, const char *s) {
    if (!s) {
        return;
    }
    rasp_fbuf_append(buf, s, strlen(s));
}

void rasp_fbuf_append_char(rasp_fbuf_t *buf, char c) {
    rasp_fbuf_append(buf, &c, 1);
}

/* Length of the valid UTF-8 sequence at s (RFC 3629), or 0 if the bytes are not valid UTF-8 */
static size_t utf8_seq_len(const unsigned char *s, size_t avail) {
    unsigned char c = s[0];
    size_t n;
    unsigned char lo = 0x80, hi = 0xBF; /* Allowed range of the second byte */

    if (c < 0x80) return 1;
    if (c >= 0xC2 && c <= 0xDF) {
        n = 2;
    } else if (c >= 0xE0 && c <= 0xEF) {
        n = 3;
        if (c == 0xE0) lo = 0xA0;
        if (c == 0xED) hi = 0x9F;
    } else if (c >= 0xF0 && c <= 0xF4) {
        n = 4;
        if (c == 0xF0) lo = 0x90;
        if (c == 0xF4) hi = 0x8F;
    } else {
        return 0;
    }
    if (avail < n || s[1] < lo || s[1] > hi) {
        return 0;
    }
    for (size_t i = 2; i < n; i++) {
        if ((s[i] & 0xC0) != 0x80) {
            return 0;
        }
    }
    return n;
}

void rasp_fbuf_append_json_escaped_bounded(rasp_fbuf_t *buf, const char *s, size_t len, size_t max_escaped_bytes) {
    rasp_fbuf_append_char(buf, '"');
    size_t written = 0;

    for (size_t i = 0; i < len; i++) {
        unsigned char c = (unsigned char)s[i];
        const char *seq = NULL;
        char esc[7];
        size_t slen = 1;

        switch (c) {
            case '"':  seq = "\\\""; slen = 2; break;
            case '\\': seq = "\\\\"; slen = 2; break;
            case '\b': seq = "\\b";  slen = 2; break;
            case '\f': seq = "\\f";  slen = 2; break;
            case '\n': seq = "\\n";  slen = 2; break;
            case '\r': seq = "\\r";  slen = 2; break;
            case '\t': seq = "\\t";  slen = 2; break;
            default:
                if (c < 0x20) {
                    snprintf(esc, sizeof(esc), "\\u%04x", (unsigned int)c);
                    seq  = esc;
                    slen = 6;
                } else {
                    /* Copy whole valid sequences only; a stray lead byte must not swallow a quote or newline */
                    size_t n = utf8_seq_len((const unsigned char *)s + i, len - i);
                    if (n > 0) {
                        seq  = s + i;
                        slen = n;
                        i   += n - 1;
                    } else {
                        seq  = "\\ufffd";
                        slen = 6;
                    }
                }
                break;
        }

        if (written + slen > max_escaped_bytes) {
            break;
        }
        rasp_fbuf_append(buf, seq, slen);
        written += slen;
    }

    rasp_fbuf_append_char(buf, '"');
}

void rasp_fbuf_append_json_escaped(rasp_fbuf_t *buf, const char *s, size_t len) {
    rasp_fbuf_append_json_escaped_bounded(buf, s, len, (size_t)-1);
}

/* ==================== Zero-Alloc Iterative JSON String Extractor ==================== */

typedef struct {
    char             *src; /* Mutable: strings are decoded in place */
    size_t            len;
    size_t            pos;
    rasp_json_leaf_cb leaf_cb;
    rasp_json_leaf_cb key_cb;
    void             *ctx;
    int               stop;
    int               cut;     /* Input ended in the middle of a token */
    /* Bitset for up to 1024 container nesting levels (1 = object, 0 = array) */
    uint8_t           container_is_obj[RASP_JSON_MAX_DEPTH / 8];
    /* Key stack for the first 32 levels; deeper levels reuse the top slot */
    char              key_stack[RASP_JSON_KEY_STACK_CAP][RASP_JSON_KEY_BUF_LEN];
    size_t            key_len_stack[RASP_JSON_KEY_STACK_CAP];
} json_parser_t;

static void jp_set_container(json_parser_t *p, int depth, int is_obj) {
    size_t idx = (size_t)depth >> 3;
    uint8_t bit = (uint8_t)(1u << ((unsigned int)depth & 7u));
    if (is_obj) {
        p->container_is_obj[idx] |= bit;
    } else {
        p->container_is_obj[idx] &= (uint8_t)(~bit);
    }
}

static int jp_get_container_is_obj(const json_parser_t *p, int depth) {
    size_t idx = (size_t)depth >> 3;
    uint8_t bit = (uint8_t)(1u << ((unsigned int)depth & 7u));
    return (p->container_is_obj[idx] & bit) != 0;
}

static void jp_skip_ws(json_parser_t *p) {
    while (p->pos < p->len) {
        char c = p->src[p->pos];
        if (c == ' ' || c == '\t' || c == '\n' || c == '\r') {
            p->pos++;
        } else {
            break;
        }
    }
}

static int hex_val(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static int jp_parse_hex4(const char *s, unsigned int *out_cp) {
    int h0 = hex_val(s[0]);
    int h1 = hex_val(s[1]);
    int h2 = hex_val(s[2]);
    int h3 = hex_val(s[3]);
    if (h0 < 0 || h1 < 0 || h2 < 0 || h3 < 0) {
        return -1;
    }
    *out_cp = (unsigned int)((h0 << 12) | (h1 << 8) | (h2 << 4) | h3);
    return 0;
}

static size_t jp_put_utf8(char *u, unsigned int cp) {
    if (cp < 0x80u) {
        u[0] = (char)cp;
        return 1;
    }
    if (cp < 0x800u) {
        u[0] = (char)(0xC0u | (cp >> 6));
        u[1] = (char)(0x80u | (cp & 0x3Fu));
        return 2;
    }
    if (cp < 0x10000u) {
        u[0] = (char)(0xE0u | (cp >> 12));
        u[1] = (char)(0x80u | ((cp >> 6) & 0x3Fu));
        u[2] = (char)(0x80u | (cp & 0x3Fu));
        return 3;
    }
    u[0] = (char)(0xF0u | (cp >> 18));
    u[1] = (char)(0x80u | ((cp >> 12) & 0x3Fu));
    u[2] = (char)(0x80u | ((cp >> 6) & 0x3Fu));
    u[3] = (char)(0x80u | (cp & 0x3Fu));
    return 4;
}

/*
 * Decode the string at the cursor in place. Every escape is at least as long as the bytes it
 * decodes to, so the output never overtakes the input and strings of any length are supported.
 */
static int jp_parse_string(json_parser_t *p, char **out_str, size_t *out_len) {
    if (p->pos >= p->len || p->src[p->pos] != '"') {
        return -1;
    }
    p->pos++; /* skip opening quote */
    char *start = p->src + p->pos;
    char *w = start;

    while (p->pos < p->len) {
        char c = p->src[p->pos++];
        if (c == '"') {
            *w = '\0'; /* At most overwrites the closing quote */
            *out_str = start;
            *out_len = (size_t)(w - start);
            return 0;
        }
        if (c != '\\') {
            *w++ = c;
            continue;
        }
        if (p->pos >= p->len) {
            break;
        }
        char esc = p->src[p->pos++];
        switch (esc) {
            case 'b': *w++ = '\b'; break;
            case 'f': *w++ = '\f'; break;
            case 'n': *w++ = '\n'; break;
            case 'r': *w++ = '\r'; break;
            case 't': *w++ = '\t'; break;
            case 'u': {
                unsigned int cp = 0;
                if (p->pos + 4 > p->len) {
                    p->cut = 1;
                    return -1;
                }
                if (jp_parse_hex4(p->src + p->pos, &cp) != 0) {
                    return -1;
                }
                p->pos += 4;
                if (cp >= 0xD800u && cp <= 0xDFFFu) {
                    unsigned int lo = 0;
                    if (cp <= 0xDBFFu && p->pos + 6 <= p->len &&
                        p->src[p->pos] == '\\' && p->src[p->pos + 1] == 'u' &&
                        jp_parse_hex4(p->src + p->pos + 2, &lo) == 0 &&
                        lo >= 0xDC00u && lo <= 0xDFFFu) {
                        p->pos += 6;
                        cp = 0x10000u + (((cp - 0xD800u) << 10) | (lo - 0xDC00u));
                    } else {
                        cp = 0xFFFDu; /* Unpaired surrogate */
                    }
                }
                w += jp_put_utf8(w, cp);
                break;
            }
            default: *w++ = esc; break; /* \" \\ \/ */
        }
    }
    p->cut = 1;
    return -1;
}

/* true / false / null or a number. Anything else is not JSON (json_decode() rejects it as well). */
static int jp_parse_primitive(json_parser_t *p) {
    const char *s = p->src + p->pos;
    size_t avail  = p->len - p->pos;
    if ((avail >= 4 && (memcmp(s, "true", 4) == 0 || memcmp(s, "null", 4) == 0))) {
        p->pos += 4;
        return 0;
    }
    if (avail >= 5 && memcmp(s, "false", 5) == 0) {
        p->pos += 5;
        return 0;
    }
    if (avail < 5 && (memcmp(s, "true", avail) == 0 || memcmp(s, "null", avail) == 0 || memcmp(s, "false", avail) == 0)) {
        p->cut = 1;
        return -1;
    }
    size_t n = 0;
    while (n < avail && ((s[n] >= '0' && s[n] <= '9') || s[n] == '-' || s[n] == '+' ||
                         s[n] == '.' || s[n] == 'e' || s[n] == 'E')) {
        n++;
    }
    p->pos += n;
    return n > 0 ? 0 : -1;
}

typedef enum {
    JS_EXPECT_VALUE = 0,
    JS_EXPECT_OBJ_KEY_OR_END,
    JS_EXPECT_OBJ_KEY,
    JS_EXPECT_OBJ_COLON,
    JS_EXPECT_ARR_VAL_OR_END,
    JS_EXPECT_AFTER_VALUE
} jp_state_t;

rasp_json_status_t rasp_json_extract_all(
    char *json,
    size_t len,
    rasp_json_leaf_cb leaf_cb,
    rasp_json_leaf_cb key_cb,
    void *ctx
) {
    if (!json || len == 0 || (!leaf_cb && !key_cb)) {
        return RASP_JSON_INVALID;
    }

    json_parser_t p;
    p.src     = json;
    p.len     = len;
    p.pos     = 0;
    p.leaf_cb = leaf_cb;
    p.key_cb  = key_cb;
    p.ctx     = ctx;
    p.stop    = 0;
    p.cut     = 0;
    memset(p.container_is_obj, 0, sizeof(p.container_is_obj));
    p.key_stack[0][0] = '\0';
    p.key_len_stack[0] = 0;

    int depth = 0;
    jp_state_t state = JS_EXPECT_VALUE;

    while (!p.stop) {
        jp_skip_ws(&p);
        if (p.pos >= p.len) {
            break;
        }
        char c = p.src[p.pos];

        if (state == JS_EXPECT_OBJ_KEY_OR_END && c == '}') {
            p.pos++;
            if (depth <= 0) break;
            depth--;
            state = JS_EXPECT_AFTER_VALUE;
            continue;
        }

        if (state == JS_EXPECT_OBJ_KEY_OR_END || state == JS_EXPECT_OBJ_KEY) {
            if (c != '"') {
                break; /* syntax error */
            }
            char *full_key = NULL;
            size_t full_len = 0;
            if (jp_parse_string(&p, &full_key, &full_len) != 0) {
                break;
            }

            /* Store truncated key name in key_stack for enclosing child values */
            int kslot = (depth > 0) ? (depth - 1) : 0;
            if (kslot >= RASP_JSON_KEY_STACK_CAP) {
                kslot = RASP_JSON_KEY_STACK_CAP - 1;
            }
            size_t copy_len = full_len;
            if (copy_len >= RASP_JSON_KEY_BUF_LEN) {
                copy_len = RASP_JSON_KEY_BUF_LEN - 1;
            }
            memcpy(p.key_stack[kslot], full_key, copy_len);
            p.key_stack[kslot][copy_len] = '\0';
            p.key_len_stack[kslot] = copy_len;

            /* Notify key_cb with full decoded key (detects SQLi in JSON object keys) */
            if (full_len > 0 && p.key_cb) {
                if (p.key_cb(p.key_stack[kslot], copy_len, full_key, full_len, p.ctx) != 0) {
                    p.stop = 1;
                    break;
                }
            }

            state = JS_EXPECT_OBJ_COLON;
            continue;
        }

        if (state == JS_EXPECT_OBJ_COLON) {
            if (c != ':') {
                break;
            }
            p.pos++;
            state = JS_EXPECT_VALUE;
            continue;
        }

        if (state == JS_EXPECT_ARR_VAL_OR_END && c == ']') {
            p.pos++;
            if (depth <= 0) break;
            depth--;
            state = JS_EXPECT_AFTER_VALUE;
            continue;
        }

        if (state == JS_EXPECT_VALUE || state == JS_EXPECT_ARR_VAL_OR_END) {
            if (c == '{') {
                if (depth >= RASP_JSON_MAX_DEPTH) {
                    break;
                }
                jp_set_container(&p, depth, 1);
                depth++;
                int kslot = (depth - 1 < RASP_JSON_KEY_STACK_CAP) ? (depth - 1) : (RASP_JSON_KEY_STACK_CAP - 1);
                p.key_stack[kslot][0] = '\0';
                p.key_len_stack[kslot] = 0;
                p.pos++;
                state = JS_EXPECT_OBJ_KEY_OR_END;
                continue;
            }
            if (c == '[') {
                if (depth >= RASP_JSON_MAX_DEPTH) {
                    break;
                }
                /* Propagate parent key into array elements (e.g. {"tags": ["a", "b"]}) */
                int prev_slot = (depth > 0) ? (depth - 1) : 0;
                if (prev_slot >= RASP_JSON_KEY_STACK_CAP) prev_slot = RASP_JSON_KEY_STACK_CAP - 1;
                jp_set_container(&p, depth, 0);
                depth++;
                int cur_slot = (depth - 1 < RASP_JSON_KEY_STACK_CAP) ? (depth - 1) : (RASP_JSON_KEY_STACK_CAP - 1);
                if (cur_slot != prev_slot) {
                    memcpy(p.key_stack[cur_slot], p.key_stack[prev_slot], p.key_len_stack[prev_slot] + 1);
                    p.key_len_stack[cur_slot] = p.key_len_stack[prev_slot];
                }
                p.pos++;
                state = JS_EXPECT_ARR_VAL_OR_END;
                continue;
            }
            if (c == '"') {
                char *val = NULL;
                size_t val_len = 0;
                if (jp_parse_string(&p, &val, &val_len) != 0) {
                    break;
                }
                if (val_len > 0 && p.leaf_cb) {
                    const char *ck = "";
                    size_t ck_len = 0;
                    if (depth > 0) {
                        int kslot = (depth - 1 < RASP_JSON_KEY_STACK_CAP) ? (depth - 1) : (RASP_JSON_KEY_STACK_CAP - 1);
                        ck = p.key_stack[kslot];
                        ck_len = p.key_len_stack[kslot];
                    }
                    if (p.leaf_cb(ck, ck_len, val, val_len, p.ctx) != 0) {
                        p.stop = 1;
                        break;
                    }
                }
                state = JS_EXPECT_AFTER_VALUE;
                continue;
            }
            if (jp_parse_primitive(&p) != 0) {
                break;
            }
            state = JS_EXPECT_AFTER_VALUE;
            continue;
        }

        if (state == JS_EXPECT_AFTER_VALUE) {
            if (depth == 0) {
                break;
            }
            int in_obj = jp_get_container_is_obj(&p, depth - 1);
            if (c == ',') {
                p.pos++;
                state = in_obj ? JS_EXPECT_OBJ_KEY : JS_EXPECT_VALUE;
                continue;
            }
            if (in_obj && c == '}') {
                p.pos++;
                depth--;
                state = JS_EXPECT_AFTER_VALUE;
                continue;
            }
            if (!in_obj && c == ']') {
                p.pos++;
                depth--;
                state = JS_EXPECT_AFTER_VALUE;
                continue;
            }
            break; /* syntax error */
        }
    }

    if (p.cut) {
        return RASP_JSON_CUT;
    }
    if (p.stop || p.pos < p.len) {
        return RASP_JSON_INVALID; /* Stopped by a callback, or at a syntax error */
    }
    return (state == JS_EXPECT_AFTER_VALUE && depth == 0) ? RASP_JSON_COMPLETE : RASP_JSON_CUT;
}

rasp_json_status_t rasp_json_extract_strings(char *json, size_t len, rasp_json_leaf_cb cb, void *ctx) {
    return rasp_json_extract_all(json, len, cb, NULL, ctx);
}
