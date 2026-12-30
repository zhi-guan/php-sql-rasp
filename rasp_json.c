#include "rasp_json.h"

#include <string.h>
#include <stdio.h>
#include <stdint.h>

#define RASP_JSON_MAX_DEPTH     1024
#define RASP_JSON_KEY_STACK_CAP 32
#define RASP_JSON_KEY_BUF_LEN   128
#define RASP_JSON_VAL_BUF_LEN   4096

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
                    /* Avoid splitting a multi-byte UTF-8 sequence when near the budget limit */
                    size_t utf8_len = 1;
                    if ((c & 0xE0) == 0xC0) utf8_len = 2;
                    else if ((c & 0xF0) == 0xE0) utf8_len = 3;
                    else if ((c & 0xF8) == 0xF0) utf8_len = 4;

                    if (utf8_len > 1 && i + utf8_len <= len) {
                        seq  = s + i;
                        slen = utf8_len;
                        i   += utf8_len - 1;
                    } else {
                        seq  = s + i;
                        slen = 1;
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
    const char       *src;
    size_t            len;
    size_t            pos;
    rasp_json_leaf_cb leaf_cb;
    rasp_json_leaf_cb key_cb;
    void             *ctx;
    int               stop;
    /* Bitset for up to 1024 container nesting levels (1 = object, 0 = array) */
    uint8_t           container_is_obj[RASP_JSON_MAX_DEPTH / 8];
    /* Key stack for the first 32 levels; deeper levels reuse the top slot */
    char              key_stack[RASP_JSON_KEY_STACK_CAP][RASP_JSON_KEY_BUF_LEN];
    size_t            key_len_stack[RASP_JSON_KEY_STACK_CAP];
    /* Value scratch buffer (also used for long keys > 127 bytes so key_cb sees full key) */
    char              val_storage[RASP_JSON_VAL_BUF_LEN + 1];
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

static void jp_append_utf8(rasp_fbuf_t *out, unsigned int cp) {
    if (cp < 0x80u) {
        rasp_fbuf_append_char(out, (char)cp);
    } else if (cp < 0x800u) {
        char u[2];
        u[0] = (char)(0xC0u | (cp >> 6));
        u[1] = (char)(0x80u | (cp & 0x3Fu));
        rasp_fbuf_append(out, u, 2);
    } else if (cp < 0x10000u) {
        char u[3];
        u[0] = (char)(0xE0u | (cp >> 12));
        u[1] = (char)(0x80u | ((cp >> 6) & 0x3Fu));
        u[2] = (char)(0x80u | (cp & 0x3Fu));
        rasp_fbuf_append(out, u, 3);
    } else if (cp <= 0x10FFFFu) {
        char u[4];
        u[0] = (char)(0xF0u | (cp >> 18));
        u[1] = (char)(0x80u | ((cp >> 12) & 0x3Fu));
        u[2] = (char)(0x80u | ((cp >> 6) & 0x3Fu));
        u[3] = (char)(0x80u | (cp & 0x3Fu));
        rasp_fbuf_append(out, u, 4);
    }
}

static int jp_parse_string(json_parser_t *p, rasp_fbuf_t *out) {
    if (p->pos >= p->len || p->src[p->pos] != '"') {
        return -1;
    }
    p->pos++; /* skip opening quote */
    while (p->pos < p->len) {
        char c = p->src[p->pos++];
        if (c == '"') {
            return 0;
        }
        if (c == '\\') {
            if (p->pos >= p->len) {
                return -1;
            }
            char esc = p->src[p->pos++];
            char decoded = esc;
            switch (esc) {
                case '"':  decoded = '"';  break;
                case '\\': decoded = '\\'; break;
                case '/':  decoded = '/';  break;
                case 'b':  decoded = '\b'; break;
                case 'f':  decoded = '\f'; break;
                case 'n':  decoded = '\n'; break;
                case 'r':  decoded = '\r'; break;
                case 't':  decoded = '\t'; break;
                case 'u': {
                    if (p->pos + 4 > p->len) {
                        return -1;
                    }
                    unsigned int cp = 0;
                    if (jp_parse_hex4(p->src + p->pos, &cp) != 0) {
                        return -1;
                    }
                    p->pos += 4;

                    /* Handle UTF-16 surrogate pairs (e.g. emoji \uD83D\uDE00 -> 4-byte UTF-8) */
                    if (cp >= 0xD800u && cp <= 0xDBFFu) {
                        if (p->pos + 6 <= p->len &&
                            p->src[p->pos] == '\\' && p->src[p->pos + 1] == 'u') {
                            unsigned int cp2 = 0;
                            if (jp_parse_hex4(p->src + p->pos + 2, &cp2) == 0 &&
                                cp2 >= 0xDC00u && cp2 <= 0xDFFFu) {
                                p->pos += 6;
                                unsigned int full_cp = 0x10000u + (((cp - 0xD800u) << 10) | (cp2 - 0xDC00u));
                                jp_append_utf8(out, full_cp);
                                continue;
                            }
                        }
                        /* Unpaired high surrogate: emit UTF-8 replacement char U+FFFD */
                        jp_append_utf8(out, 0xFFFDu);
                        continue;
                    }
                    if (cp >= 0xDC00u && cp <= 0xDFFFu) {
                        jp_append_utf8(out, 0xFFFDu);
                        continue;
                    }

                    jp_append_utf8(out, cp);
                    continue;
                }
                default:
                    decoded = esc;
                    break;
            }
            rasp_fbuf_append_char(out, decoded);
        } else {
            rasp_fbuf_append_char(out, c);
        }
    }
    return -1;
}

static int jp_parse_primitive(json_parser_t *p) {
    size_t start = p->pos;
    while (p->pos < p->len) {
        char c = p->src[p->pos];
        if (c == ',' || c == '}' || c == ']' || c == ' ' || c == '\t' || c == '\n' || c == '\r') {
            break;
        }
        p->pos++;
    }
    return (p->pos > start) ? 0 : -1;
}

typedef enum {
    JS_EXPECT_VALUE = 0,
    JS_EXPECT_OBJ_KEY_OR_END,
    JS_EXPECT_OBJ_KEY,
    JS_EXPECT_OBJ_COLON,
    JS_EXPECT_ARR_VAL_OR_END,
    JS_EXPECT_AFTER_VALUE
} jp_state_t;

void rasp_json_extract_all(
    const char *json,
    size_t len,
    rasp_json_leaf_cb leaf_cb,
    rasp_json_leaf_cb key_cb,
    void *ctx
) {
    if (!json || len == 0 || (!leaf_cb && !key_cb)) {
        return;
    }

    json_parser_t p;
    p.src     = json;
    p.len     = len;
    p.pos     = 0;
    p.leaf_cb = leaf_cb;
    p.key_cb  = key_cb;
    p.ctx     = ctx;
    p.stop    = 0;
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
            rasp_fbuf_t key_full;
            rasp_fbuf_init(&key_full, p.val_storage, sizeof(p.val_storage));
            if (jp_parse_string(&p, &key_full) != 0) {
                break;
            }

            /* Store truncated key name in key_stack for enclosing child values */
            int kslot = (depth > 0) ? (depth - 1) : 0;
            if (kslot >= RASP_JSON_KEY_STACK_CAP) {
                kslot = RASP_JSON_KEY_STACK_CAP - 1;
            }
            size_t copy_len = key_full.len;
            if (copy_len >= RASP_JSON_KEY_BUF_LEN) {
                copy_len = RASP_JSON_KEY_BUF_LEN - 1;
            }
            memcpy(p.key_stack[kslot], key_full.data, copy_len);
            p.key_stack[kslot][copy_len] = '\0';
            p.key_len_stack[kslot] = copy_len;

            /* Notify key_cb with full decoded key (detects SQLi in JSON object keys) */
            if (!key_full.truncated && key_full.len > 0 && p.key_cb) {
                if (p.key_cb(p.key_stack[kslot], copy_len, key_full.data, key_full.len, p.ctx) != 0) {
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
                rasp_fbuf_t val;
                rasp_fbuf_init(&val, p.val_storage, sizeof(p.val_storage));
                if (jp_parse_string(&p, &val) != 0) {
                    break;
                }
                if (!val.truncated && val.len > 0 && p.leaf_cb) {
                    const char *ck = "";
                    size_t ck_len = 0;
                    if (depth > 0) {
                        int kslot = (depth - 1 < RASP_JSON_KEY_STACK_CAP) ? (depth - 1) : (RASP_JSON_KEY_STACK_CAP - 1);
                        ck = p.key_stack[kslot];
                        ck_len = p.key_len_stack[kslot];
                    }
                    if (p.leaf_cb(ck, ck_len, val.data, val.len, p.ctx) != 0) {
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
}

void rasp_json_extract_strings(const char *json, size_t len, rasp_json_leaf_cb cb, void *ctx) {
    rasp_json_extract_all(json, len, cb, NULL, ctx);
}
