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

void rasp_lexer_init(rasp_lexer_t *lex, const char *sql, size_t sql_len, rasp_dialect_t dialect) {
    memset(lex, 0, sizeof(*lex));
    lex->sql               = sql;
    lex->sql_len           = sql ? sql_len : 0;
    lex->dialect           = dialect;
    lex->skip_version_from = RASP_NO_VERSION_SKIP;
}

/* Try parsing PostgreSQL dollar-quoted string $tag$...$tag$ starting at pos. */
static int try_pg_dollar_quote(const char *sql, size_t limit, size_t pos, size_t *out_end, int *closed) {
    if (pos + 1 >= limit || sql[pos] != '$') {
        return 0;
    }
    size_t j = pos + 1;
    /* PostgreSQL dollar-quote tag cannot start with a digit ($1 is a placeholder) */
    if (j < limit && is_digit((unsigned char)sql[j])) {
        return 0;
    }
    while (j < limit && j - pos <= 32 && is_tag_char((unsigned char)sql[j])) {
        j++;
    }
    if (j >= limit || sql[j] != '$') {
        return 0;
    }
    size_t tag_len = (j - pos) + 1;
    const char *tag = sql + pos;
    size_t cur = j + 1;
    while (cur + tag_len <= limit) {
        if (sql[cur] == '$' && memcmp(sql + cur, tag, tag_len) == 0) {
            *out_end = cur + tag_len;
            *closed  = 1;
            return 1;
        }
        cur++;
    }
    *out_end = limit;
    *closed  = 0;
    return 1;
}

static void scan_quoted_string(
    rasp_lexer_t *lex,
    size_t limit,
    size_t start,
    size_t quote_pos,
    char quote,
    int allow_backslash,
    rasp_tok_type_t closed_type,
    rasp_token_t *out_tok
) {
    const char *sql = lex->sql;
    size_t i = quote_pos + 1;
    int closed = 0;

    while (i < limit) {
        char ch = sql[i];
        if (allow_backslash && ch == '\\') {
            if (i + 1 < limit) {
                if (sql[i + 1] == quote) {
                    lex->pg_ambiguous = 1;
                }
                i += 2;
                continue;
            }
            i++;
            continue;
        }
        if (ch == quote) {
            if (i + 1 < limit && sql[i + 1] == quote) {
                i += 2;
                continue;
            }
            i++;
            closed = 1;
            break;
        }
        i++;
    }

    out_tok->type  = closed ? closed_type : RASP_TOK_UNCLOSED_STRING;
    out_tok->start = start;
    out_tok->len   = i - start;
    lex->pos       = i;
}

int rasp_lexer_next(rasp_lexer_t *lex, rasp_token_t *out_tok) {
    if (!lex || !lex->sql || !out_tok) {
        return 0;
    }

    const char *sql = lex->sql;
    size_t limit = lex->sql_len;
    size_t i = lex->pos;

    while (i < limit && is_ws((unsigned char)sql[i])) {
        i++;
    }
    if (i >= limit) {
        lex->pos = i;
        return 0;
    }

    unsigned char c = (unsigned char)sql[i];

    /* Closing marker of MySQL executable inline comment */
    if (lex->in_inline_comment && c == '*' && i + 1 < limit && sql[i + 1] == '/') {
        lex->in_inline_comment = 0;
        out_tok->type  = RASP_TOK_COMMENT_INLINE;
        out_tok->start = i;
        out_tok->len   = 2;
        lex->pos       = i + 2;
        return 1;
    }

    /* '#' handling: MySQL comment vs PostgreSQL JSON/bitwise operators (#>>, #>, #-, ##, #) */
    if (c == '#') {
        int is_hash_comment = 0;
        if (lex->dialect == RASP_DIALECT_MYSQL) {
            is_hash_comment = 1;
        } else if (lex->dialect == RASP_DIALECT_AUTO) {
            /* In AUTO mode, treat PostgreSQL JSON path operators #>>, #>, #- as operators */
            if (i + 1 < limit && (sql[i + 1] == '>' || sql[i + 1] == '-')) {
                is_hash_comment = 0;
            } else {
                is_hash_comment = 1;
            }
        } else {
            /* PGSQL / STANDARD: '#' is never a comment */
            is_hash_comment = 0;
        }

        if (is_hash_comment) {
            size_t start = i;
            i++;
            while (i < limit && sql[i] != '\n') {
                i++;
            }
            out_tok->type  = RASP_TOK_COMMENT_LINE;
            out_tok->start = start;
            out_tok->len   = i - start;
            lex->pos       = i;
            return 1;
        }

        /* Operator starting with '#' */
        size_t op_len = 1;
        if (i + 2 < limit && sql[i + 1] == '>' && sql[i + 2] == '>') {
            op_len = 3;
        } else if (i + 1 < limit && (sql[i + 1] == '>' || sql[i + 1] == '-' || sql[i + 1] == '#' || sql[i + 1] == '=')) {
            op_len = 2;
        }
        out_tok->type  = RASP_TOK_OP;
        out_tok->start = i;
        out_tok->len   = op_len;
        lex->pos       = i + op_len;
        return 1;
    }

    /*
     * Single-line comment: '--'.
     * MySQL only starts a comment when '--' is followed by whitespace, a control character or EOF,
     * so "1--+sleep(5)" is executable there. PostgreSQL and SQLite accept a bare '--'.
     */
    if (c == '-' && i + 1 < limit && sql[i + 1] == '-') {
        int is_comment = 1;
        if (lex->dialect == RASP_DIALECT_MYSQL || lex->dialect == RASP_DIALECT_AUTO) {
            if (i + 2 < limit) {
                unsigned char n = (unsigned char)sql[i + 2];
                is_comment = (n <= 0x20 || n == 0x7f);
            }
            if (!is_comment) {
                lex->pg_ambiguous = 1;
            }
        }
        if (is_comment) {
            size_t start = i;
            i += 2;
            while (i < limit && sql[i] != '\n') {
                if (sql[i] == '\r') {
                    /* PostgreSQL also ends a line comment at a bare CR */
                    if (lex->dialect == RASP_DIALECT_PGSQL) {
                        break;
                    }
                    lex->pg_ambiguous = 1;
                }
                i++;
            }
            out_tok->type  = RASP_TOK_COMMENT_LINE;
            out_tok->start = start;
            out_tok->len   = i - start;
            lex->pos       = i;
            return 1;
        }
    }

    /* Block comment or MySQL / MariaDB executable comment */
    if (c == '/' && i + 1 < limit && sql[i + 1] == '*') {
        size_t start = i;
        size_t body  = i + 2;
        int version_skipped = 0;

        if (lex->dialect == RASP_DIALECT_MYSQL || lex->dialect == RASP_DIALECT_AUTO) {
            int executable = 0;
            int mariadb    = 0;
            if (body < limit && sql[body] == '!') {
                executable = 1;
                body += 1;
            } else if (body + 1 < limit && sql[body] == 'M' && sql[body + 1] == '!') {
                executable = 1;
                mariadb    = 1;
                body += 2;
            }
            if (executable) {
                /* A version is exactly 5 or 6 digits; fewer digits are part of the SQL body */
                unsigned int version = 0;
                size_t nd = 0;
                while (nd < 6 && body + nd < limit && is_digit((unsigned char)sql[body + nd])) {
                    version = version * 10u + (unsigned int)(sql[body + nd] - '0');
                    nd++;
                }
                if (nd >= 5) {
                    body += nd;
                } else {
                    version = 0;
                }
                if (mariadb) {
                    lex->has_mariadb_comment = 1;
                }
                if (version > 0 && version >= lex->skip_version_from) {
                    version_skipped = 1;
                } else if (!(mariadb && lex->skip_mariadb)) {
                    /*
                     * Emit only the opening marker and keep lexing the interior, so Rule B sees
                     * SLEEP, stacked ';', OUTFILE etc. inside the executable comment.
                     */
                    if (version > lex->max_executed_version) {
                        lex->max_executed_version = version;
                    }
                    lex->in_inline_comment = 1;
                    out_tok->type  = RASP_TOK_COMMENT_INLINE;
                    out_tok->start = start;
                    out_tok->len   = body - start;
                    lex->pos       = body;
                    return 1;
                }
            }
        }

        /* PostgreSQL nests freely; MySQL allows one nested comment inside a version-skipped one */
        int max_depth = (lex->dialect == RASP_DIALECT_PGSQL) ? 0x7fffffff : (version_skipped ? 2 : 1);
        int depth = 1;
        i += 2;
        while (i < limit && depth > 0) {
            if (i + 1 < limit && sql[i] == '/' && sql[i + 1] == '*') {
                lex->pg_ambiguous = 1;
                if (depth < max_depth) {
                    depth++;
                    i += 2;
                    continue;
                }
            }
            if (i + 1 < limit && sql[i] == '*' && sql[i + 1] == '/') {
                depth--;
                i += 2;
                continue;
            }
            i++;
        }
        out_tok->type  = (depth == 0) ? RASP_TOK_COMMENT_BLOCK : RASP_TOK_COMMENT_UNCLOSED;
        out_tok->start = start;
        out_tok->len   = i - start;
        lex->pos       = i;
        return 1;
    }

    /* PostgreSQL escape string literal: E'...' or e'...' (always allows backslash escapes) */
    if ((c == 'E' || c == 'e') && i + 1 < limit && sql[i + 1] == '\'') {
        scan_quoted_string(lex, limit, i, i + 1, '\'', 1, RASP_TOK_STRING, out_tok);
        return 1;
    }

    /* Quoted string: '...' or "..." */
    if (c == '\'' || c == '"') {
        int allow_bs = (lex->dialect == RASP_DIALECT_MYSQL || lex->dialect == RASP_DIALECT_AUTO);
        if (c == '"' && lex->dialect == RASP_DIALECT_AUTO) {
            lex->pg_ambiguous = 1;
        }
        /* "..." is a quoted identifier in PostgreSQL / standard SQL: "pg_sleep"(5) is a function call */
        rasp_tok_type_t closed_type = (c == '"' && !allow_bs) ? RASP_TOK_QUOTED_IDENT : RASP_TOK_STRING;
        scan_quoted_string(lex, limit, i, i, (char)c, allow_bs, closed_type, out_tok);
        return 1;
    }

    /* PostgreSQL dollar-quoted string: $$...$$ or $tag$...$tag$ (in MySQL '$' is an identifier character) */
    if (c == '$' && (lex->dialect == RASP_DIALECT_PGSQL || lex->dialect == RASP_DIALECT_AUTO)) {
        size_t end_pos = 0;
        int closed = 0;
        if (try_pg_dollar_quote(sql, limit, i, &end_pos, &closed)) {
            out_tok->type  = closed ? RASP_TOK_STRING : RASP_TOK_UNCLOSED_STRING;
            out_tok->start = i;
            out_tok->len   = end_pos - i;
            lex->pos       = end_pos;
            return 1;
        }
    }

    /* Backtick identifier: `...` */
    if (c == '`') {
        size_t start = i;
        lex->has_backtick = 1;
        i++;
        while (i < limit) {
            if (sql[i] == '`') {
                if (i + 1 < limit && sql[i + 1] == '`') {
                    i += 2;
                    continue;
                }
                i++;
                break;
            }
            i++;
        }
        out_tok->type  = RASP_TOK_QUOTED_IDENT;
        out_tok->start = start;
        out_tok->len   = i - start;
        lex->pos       = i;
        return 1;
    }

    /* Numbers: 0xHEX or decimal/float */
    if (is_digit(c)) {
        size_t start = i;
        if (c == '0' && i + 1 < limit && (sql[i + 1] == 'x' || sql[i + 1] == 'X')) {
            i += 2;
            while (i < limit && is_hex((unsigned char)sql[i])) {
                i++;
            }
        } else {
            while (i < limit && is_digit((unsigned char)sql[i])) {
                i++;
            }
            if (i < limit && sql[i] == '.' && i + 1 < limit && is_digit((unsigned char)sql[i + 1])) {
                i++;
                while (i < limit && is_digit((unsigned char)sql[i])) {
                    i++;
                }
            }
        }
        out_tok->type  = RASP_TOK_NUMBER;
        out_tok->start = start;
        out_tok->len   = i - start;
        lex->pos       = i;
        return 1;
    }

    /* Words / identifiers / keywords */
    if (is_ident_start(c) || (c == '$' && lex->dialect == RASP_DIALECT_MYSQL)) {
        size_t start = i;
        i++;
        while (i < limit && is_ident_cont((unsigned char)sql[i])) {
            i++;
        }
        out_tok->type  = RASP_TOK_WORD;
        out_tok->start = start;
        out_tok->len   = i - start;
        lex->pos       = i;
        return 1;
    }

    /* Single-character punctuation */
    if (c == ';') {
        out_tok->type = RASP_TOK_SEMI; out_tok->start = i; out_tok->len = 1; lex->pos = i + 1; return 1;
    }
    if (c == '(') {
        out_tok->type = RASP_TOK_LPAREN; out_tok->start = i; out_tok->len = 1; lex->pos = i + 1; return 1;
    }
    if (c == ')') {
        out_tok->type = RASP_TOK_RPAREN; out_tok->start = i; out_tok->len = 1; lex->pos = i + 1; return 1;
    }
    if (c == ',') {
        out_tok->type = RASP_TOK_COMMA; out_tok->start = i; out_tok->len = 1; lex->pos = i + 1; return 1;
    }
    if (c == '.') {
        out_tok->type = RASP_TOK_DOT; out_tok->start = i; out_tok->len = 1; lex->pos = i + 1; return 1;
    }

    /* Multi-char operators: ->>, ->, <=, <>, >=, !=, ::, :=, ||, &&, ~*, !~, !~* */
    if (c == '-' && i + 2 < limit && sql[i + 1] == '>' && sql[i + 2] == '>') {
        out_tok->type = RASP_TOK_OP; out_tok->start = i; out_tok->len = 3; lex->pos = i + 3; return 1;
    }
    if (c == '!' && i + 2 < limit && sql[i + 1] == '~' && sql[i + 2] == '*') {
        out_tok->type = RASP_TOK_OP; out_tok->start = i; out_tok->len = 3; lex->pos = i + 3; return 1;
    }
    if (i + 1 < limit) {
        char n = sql[i + 1];
        if ((c == '<' && (n == '=' || n == '>')) ||
            (c == '>' && n == '=') ||
            (c == '!' && (n == '=' || n == '~')) ||
            (c == ':' && (n == ':' || n == '=')) ||
            (c == '|' && n == '|') ||
            (c == '&' && n == '&') ||
            (c == '~' && n == '*') ||
            (c == '-' && n == '>')) {
            out_tok->type = RASP_TOK_OP; out_tok->start = i; out_tok->len = 2; lex->pos = i + 2; return 1;
        }
    }

    /* Fallback single-char operator */
    out_tok->type  = RASP_TOK_OP;
    out_tok->start = i;
    out_tok->len   = 1;
    lex->pos       = i + 1;
    return 1;
}

void rasp_tokenize_sql_dialect(const char *sql, size_t sql_len, rasp_dialect_t dialect, rasp_token_list_t *out) {
    if (!sql || !out || !out->items || out->cap == 0) {
        return;
    }
    out->count     = 0;
    out->truncated = 0;

    rasp_lexer_t lex;
    rasp_lexer_init(&lex, sql, sql_len, dialect);

    rasp_token_t tok;
    while (rasp_lexer_next(&lex, &tok)) {
        if (out->count >= out->cap) {
            out->truncated = 1;
            return;
        }
        out->items[out->count++] = tok;
    }
}

void rasp_tokenize_sql(const char *sql, size_t sql_len, rasp_token_list_t *out) {
    rasp_tokenize_sql_dialect(sql, sql_len, RASP_DIALECT_AUTO, out);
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
