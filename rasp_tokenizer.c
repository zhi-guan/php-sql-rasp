#include "rasp_tokenizer.h"

#include <string.h>

static int is_ws(unsigned char c) {
    return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\v' || c == '\f';
}

static int is_digit(unsigned char c) {
    return c >= '0' && c <= '9';
}

static int is_hex(unsigned char c) {
    return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
}

static int is_ident_start(unsigned char c) {
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_' || c == '@' || c >= 0x80;
}

static int is_ident_cont(unsigned char c) {
    return is_ident_start(c) || is_digit(c) || c == '$';
}

static int is_tag_char(unsigned char c) {
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_';
}

void rasp_token_list_attach(rasp_token_list_t *list, rasp_token_t *storage, size_t cap) {
    list->items     = storage;
    list->count     = 0;
    list->cap       = cap;
    list->truncated = 0;
}

static int push_token(rasp_token_list_t *list, rasp_tok_type_t type, size_t start, size_t len) {
    if (list->count >= list->cap) {
        list->truncated = 1;
        return 1;
    }
    list->items[list->count].type  = type;
    list->items[list->count].start = start;
    list->items[list->count].len   = len;
    list->count++;
    return 0;
}

/* Try parsing PostgreSQL dollar-quoted string $tag$...$tag$ starting at pos. */
static int try_pg_dollar_quote(const char *sql, size_t sql_len, size_t pos, size_t *out_end, int *closed) {
    if (pos + 1 >= sql_len || sql[pos] != '$') {
        return 0;
    }
    size_t j = pos + 1;
    while (j < sql_len && j - pos <= 32 && is_tag_char((unsigned char)sql[j])) {
        j++;
    }
    if (j >= sql_len || sql[j] != '$') {
        return 0;
    }
    size_t tag_len = (j - pos) + 1;
    const char *tag = sql + pos;
    size_t cur = j + 1;
    while (cur + tag_len <= sql_len) {
        if (sql[cur] == '$' && memcmp(sql + cur, tag, tag_len) == 0) {
            *out_end = cur + tag_len;
            *closed  = 1;
            return 1;
        }
        cur++;
    }
    *out_end = sql_len;
    *closed  = 0;
    return 1;
}

void rasp_tokenize_sql(const char *sql, size_t sql_len, rasp_token_list_t *out) {
    if (!sql || !out || !out->items || out->cap == 0) {
        return;
    }
    out->count     = 0;
    out->truncated = 0;

    size_t i = 0;
    while (i < sql_len) {
        unsigned char c = (unsigned char)sql[i];

        if (is_ws(c)) {
            i++;
            continue;
        }

        /* Single-line comment: '#' (MySQL) */
        if (c == '#') {
            size_t start = i;
            i++;
            while (i < sql_len && sql[i] != '\n') {
                i++;
            }
            if (push_token(out, RASP_TOK_COMMENT_LINE, start, i - start) != 0) return;
            continue;
        }

        /* Single-line comment: '--' followed by whitespace, EOF, '-', '+', or '/' */
        if (c == '-' && i + 1 < sql_len && sql[i + 1] == '-') {
            int is_comment = 0;
            if (i + 2 >= sql_len) {
                is_comment = 1;
            } else {
                unsigned char n = (unsigned char)sql[i + 2];
                if (is_ws(n) || n == '-' || n == '+' || n == '/') {
                    is_comment = 1;
                }
            }
            if (is_comment) {
                size_t start = i;
                i += 2;
                while (i < sql_len && sql[i] != '\n') {
                    i++;
                }
                if (push_token(out, RASP_TOK_COMMENT_LINE, start, i - start) != 0) return;
                continue;
            }
        }

        /* Block comment or MySQL executable inline comment */
        if (c == '/' && i + 1 < sql_len && sql[i + 1] == '*') {
            size_t start = i;
            int is_inline = (i + 2 < sql_len && sql[i + 2] == '!');
            i += 2;
            while (i + 1 < sql_len && !(sql[i] == '*' && sql[i + 1] == '/')) {
                i++;
            }
            if (i + 1 < sql_len) {
                i += 2;
            } else {
                i = sql_len;
            }
            rasp_tok_type_t tt = is_inline ? RASP_TOK_COMMENT_INLINE : RASP_TOK_COMMENT_BLOCK;
            if (push_token(out, tt, start, i - start) != 0) return;
            continue;
        }

        /* Quoted string: '...' or "..." (handles both backslash and doubled quote escapes) */
        if (c == '\'' || c == '"') {
            char quote = (char)c;
            size_t start = i;
            int closed = 0;
            i++;
            while (i < sql_len) {
                if (sql[i] == '\\' && i + 1 < sql_len) {
                    i += 2;
                    continue;
                }
                if (sql[i] == quote) {
                    if (i + 1 < sql_len && sql[i + 1] == quote) {
                        i += 2;
                        continue;
                    }
                    i++;
                    closed = 1;
                    break;
                }
                i++;
            }
            rasp_tok_type_t tt = closed ? RASP_TOK_STRING : RASP_TOK_UNCLOSED_STRING;
            if (push_token(out, tt, start, i - start) != 0) return;
            continue;
        }

        /* PostgreSQL dollar-quoted string: $$...$$ or $tag$...$tag$ */
        if (c == '$') {
            size_t end_pos = 0;
            int closed = 0;
            if (try_pg_dollar_quote(sql, sql_len, i, &end_pos, &closed)) {
                rasp_tok_type_t tt = closed ? RASP_TOK_STRING : RASP_TOK_UNCLOSED_STRING;
                if (push_token(out, tt, i, end_pos - i) != 0) return;
                i = end_pos;
                continue;
            }
        }

        /* Backtick identifier: `...` */
        if (c == '`') {
            size_t start = i;
            i++;
            while (i < sql_len) {
                if (sql[i] == '`') {
                    if (i + 1 < sql_len && sql[i + 1] == '`') {
                        i += 2;
                        continue;
                    }
                    i++;
                    break;
                }
                i++;
            }
            if (push_token(out, RASP_TOK_BACKTICK, start, i - start) != 0) return;
            continue;
        }

        /* Numbers: 0xHEX or decimal/float */
        if (is_digit(c)) {
            size_t start = i;
            if (c == '0' && i + 1 < sql_len && (sql[i + 1] == 'x' || sql[i + 1] == 'X')) {
                i += 2;
                while (i < sql_len && is_hex((unsigned char)sql[i])) {
                    i++;
                }
            } else {
                while (i < sql_len && is_digit((unsigned char)sql[i])) {
                    i++;
                }
                if (i < sql_len && sql[i] == '.' && i + 1 < sql_len && is_digit((unsigned char)sql[i + 1])) {
                    i++;
                    while (i < sql_len && is_digit((unsigned char)sql[i])) {
                        i++;
                    }
                }
            }
            if (push_token(out, RASP_TOK_NUMBER, start, i - start) != 0) return;
            continue;
        }

        /* Words / identifiers / keywords */
        if (is_ident_start(c)) {
            size_t start = i;
            i++;
            while (i < sql_len && is_ident_cont((unsigned char)sql[i])) {
                i++;
            }
            if (push_token(out, RASP_TOK_WORD, start, i - start) != 0) return;
            continue;
        }

        /* Single-character punctuation */
        if (c == ';') {
            if (push_token(out, RASP_TOK_SEMI, i, 1) != 0) return;
            i++;
            continue;
        }
        if (c == '(') {
            if (push_token(out, RASP_TOK_LPAREN, i, 1) != 0) return;
            i++;
            continue;
        }
        if (c == ')') {
            if (push_token(out, RASP_TOK_RPAREN, i, 1) != 0) return;
            i++;
            continue;
        }
        if (c == ',') {
            if (push_token(out, RASP_TOK_COMMA, i, 1) != 0) return;
            i++;
            continue;
        }
        if (c == '.') {
            if (push_token(out, RASP_TOK_DOT, i, 1) != 0) return;
            i++;
            continue;
        }

        /* Two-char operators */
        if (i + 1 < sql_len) {
            char n = sql[i + 1];
            if ((c == '<' && (n == '=' || n == '>')) ||
                (c == '>' && n == '=') ||
                (c == '!' && n == '=') ||
                (c == ':' && (n == ':' || n == '=')) ||
                (c == '|' && n == '|') ||
                (c == '&' && n == '&') ||
                (c == '~' && n == '*')) {
                if (push_token(out, RASP_TOK_OP, i, 2) != 0) return;
                i += 2;
                continue;
            }
        }

        /* Fallback single-char operator */
        if (push_token(out, RASP_TOK_OP, i, 1) != 0) return;
        i++;
    }
}

int rasp_tok_equals_ci(const char *sql, const rasp_token_t *tok, const char *lit) {
    size_t lit_len = strlen(lit);
    if (tok->len != lit_len) {
        return 0;
    }
    const char *s = sql + tok->start;
    for (size_t i = 0; i < lit_len; i++) {
        char a = s[i];
        char b = lit[i];
        if (a >= 'A' && a <= 'Z') a = (char)(a + ('a' - 'A'));
        if (b >= 'A' && b <= 'Z') b = (char)(b + ('a' - 'A'));
        if (a != b) {
            return 0;
        }
    }
    return 1;
}
