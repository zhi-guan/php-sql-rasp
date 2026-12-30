#include "rasp_json.h"

#include <string.h>
#include <stdio.h>

#define RASP_JSON_MAX_DEPTH   32
#define RASP_JSON_KEY_BUF_LEN 128
#define RASP_JSON_VAL_BUF_LEN 4096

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

void rasp_fbuf_append_json_escaped(rasp_fbuf_t *buf, const char *s, size_t len) {
    rasp_fbuf_append_char(buf, '"');
    for (size_t i = 0; i < len; i++) {
        unsigned char c = (unsigned char)s[i];
        switch (c) {
            case '"':  rasp_fbuf_append(buf, "\\\"", 2); break;
            case '\\': rasp_fbuf_append(buf, "\\\\", 2); break;
            case '\b': rasp_fbuf_append(buf, "\\b", 2);  break;
            case '\f': rasp_fbuf_append(buf, "\\f", 2);  break;
            case '\n': rasp_fbuf_append(buf, "\\n", 2);  break;
            case '\r': rasp_fbuf_append(buf, "\\r", 2);  break;
            case '\t': rasp_fbuf_append(buf, "\\t", 2);  break;
            default:
                if (c < 0x20) {
                    char esc[7];
                    snprintf(esc, sizeof(esc), "\\u%04x", (unsigned int)c);
                    rasp_fbuf_append(buf, esc, 6);
                } else {
                    rasp_fbuf_append_char(buf, (char)c);
                }
                break;
        }
    }
    rasp_fbuf_append_char(buf, '"');
}

/* ==================== Zero-Alloc JSON String Extractor ==================== */

typedef struct {
    const char       *src;
    size_t            len;
    size_t            pos;
    rasp_json_leaf_cb cb;
    void             *ctx;
    int               stop;
    /* Single top-level value scratch buffer: avoids heap alloc & avoids 4KB per recursion frame */
    char              val_storage[RASP_JSON_VAL_BUF_LEN + 1];
} json_parser_t;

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
                case 'u':
                    if (p->pos + 4 <= p->len) {
                        int h0 = hex_val(p->src[p->pos]);
                        int h1 = hex_val(p->src[p->pos + 1]);
                        int h2 = hex_val(p->src[p->pos + 2]);
                        int h3 = hex_val(p->src[p->pos + 3]);
                        if (h0 >= 0 && h1 >= 0 && h2 >= 0 && h3 >= 0) {
                            unsigned int cp = (unsigned int)((h0 << 12) | (h1 << 8) | (h2 << 4) | h3);
                            p->pos += 4;
                            if (cp < 0x80) {
                                rasp_fbuf_append_char(out, (char)cp);
                            } else if (cp < 0x800) {
                                char u[2];
                                u[0] = (char)(0xC0 | (cp >> 6));
                                u[1] = (char)(0x80 | (cp & 0x3F));
                                rasp_fbuf_append(out, u, 2);
                            } else {
                                char u[3];
                                u[0] = (char)(0xE0 | (cp >> 12));
                                u[1] = (char)(0x80 | ((cp >> 6) & 0x3F));
                                u[2] = (char)(0x80 | (cp & 0x3F));
                                rasp_fbuf_append(out, u, 3);
                            }
                            continue;
                        }
                    }
                    return -1;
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

static int jp_parse_value(json_parser_t *p, const char *cur_key, size_t cur_key_len, int depth);

static int jp_parse_object(json_parser_t *p, int depth) {
    p->pos++; /* skip '{' */
    jp_skip_ws(p);
    if (p->pos < p->len && p->src[p->pos] == '}') {
        p->pos++;
        return 0;
    }
    while (p->pos < p->len && !p->stop) {
        jp_skip_ws(p);
        char key_storage[RASP_JSON_KEY_BUF_LEN];
        rasp_fbuf_t key;
        rasp_fbuf_init(&key, key_storage, sizeof(key_storage));
        if (jp_parse_string(p, &key) != 0) {
            return -1;
        }
        jp_skip_ws(p);
        if (p->pos >= p->len || p->src[p->pos] != ':') {
            return -1;
        }
        p->pos++; /* skip ':' */
        if (jp_parse_value(p, key.data, key.len, depth + 1) != 0) {
            return -1;
        }
        jp_skip_ws(p);
        if (p->pos < p->len && p->src[p->pos] == ',') {
            p->pos++;
            continue;
        }
        if (p->pos < p->len && p->src[p->pos] == '}') {
            p->pos++;
            return 0;
        }
        return -1;
    }
    return 0;
}

static int jp_parse_array(json_parser_t *p, const char *cur_key, size_t cur_key_len, int depth) {
    p->pos++; /* skip '[' */
    jp_skip_ws(p);
    if (p->pos < p->len && p->src[p->pos] == ']') {
        p->pos++;
        return 0;
    }
    while (p->pos < p->len && !p->stop) {
        if (jp_parse_value(p, cur_key, cur_key_len, depth + 1) != 0) {
            return -1;
        }
        jp_skip_ws(p);
        if (p->pos < p->len && p->src[p->pos] == ',') {
            p->pos++;
            continue;
        }
        if (p->pos < p->len && p->src[p->pos] == ']') {
            p->pos++;
            return 0;
        }
        return -1;
    }
    return 0;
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

static int jp_parse_value(json_parser_t *p, const char *cur_key, size_t cur_key_len, int depth) {
    if (p->stop || depth > RASP_JSON_MAX_DEPTH) {
        return -1;
    }
    jp_skip_ws(p);
    if (p->pos >= p->len) {
        return -1;
    }
    char c = p->src[p->pos];
    if (c == '{') {
        return jp_parse_object(p, depth);
    }
    if (c == '[') {
        return jp_parse_array(p, cur_key, cur_key_len, depth);
    }
    if (c == '"') {
        rasp_fbuf_t val;
        rasp_fbuf_init(&val, p->val_storage, sizeof(p->val_storage));
        if (jp_parse_string(p, &val) != 0) {
            return -1;
        }
        /* Skip truncated giant blobs (>4KB) just like $_POST single-input cap */
        if (!val.truncated && val.len > 0 && p->cb) {
            if (p->cb(cur_key ? cur_key : "", cur_key_len, val.data, val.len, p->ctx) != 0) {
                p->stop = 1;
            }
        }
        return 0;
    }
    return jp_parse_primitive(p);
}

void rasp_json_extract_strings(const char *json, size_t len, rasp_json_leaf_cb cb, void *ctx) {
    if (!json || len == 0 || !cb) {
        return;
    }
    json_parser_t p;
    p.src  = json;
    p.len  = len;
    p.pos  = 0;
    p.cb   = cb;
    p.ctx  = ctx;
    p.stop = 0;

    jp_parse_value(&p, "", 0, 0);
}
