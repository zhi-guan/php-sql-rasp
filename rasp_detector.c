#include "rasp_detector.h"
#include "rasp_tokenizer.h"

#include <string.h>

/* Rule B patterns look at most this many tokens behind / ahead of the current one */
#define RASP_RULE_B_CONTEXT       4
/* Rule A inputs tracked per lexer pass; more inputs simply take more passes */
#define RASP_RULE_A_BATCH         128
#define RASP_GRAM_FILTER_BYTES    8192
#define RASP_GRAM_FILTER_MIN_INPUTS 8
/* Distinct executable-comment versions worth simulating before calling the SQL obfuscated */
#define RASP_MAX_VERSION_PASSES   8
#define RASP_NOT_FOUND            ((size_t)-1)

static char to_lower_ascii(char c) {
    return (c >= 'A' && c <= 'Z') ? (char)(c + ('a' - 'A')) : c;
}

static int is_sql_ws(unsigned char c) {
    return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\v' || c == '\f';
}

static int starts_with_ci(const char *s, size_t len, const char *prefix) {
    size_t plen = strlen(prefix);
    if (len < plen) {
        return 0;
    }
    for (size_t i = 0; i < plen; i++) {
        if (to_lower_ascii(s[i]) != to_lower_ascii(prefix[i])) {
            return 0;
        }
    }
    return 1;
}

static int str_eq_ci_n(const char *a, size_t alen, const char *b) {
    size_t blen = strlen(b);
    if (alen != blen) {
        return 0;
    }
    for (size_t i = 0; i < blen; i++) {
        if (to_lower_ascii(a[i]) != to_lower_ascii(b[i])) {
            return 0;
        }
    }
    return 1;
}

uint32_t rasp_parse_rule_b_mask(const char *csv) {
    if (!csv || !csv[0]) {
        return RASP_RULE_B_NONE;
    }
    uint32_t mask = 0;
    const char *p = csv;
    while (*p) {
        while (*p == ' ' || *p == '\t' || *p == ',') {
            p++;
        }
        const char *start = p;
        while (*p && *p != ',' && *p != ' ' && *p != '\t') {
            p++;
        }
        size_t len = (size_t)(p - start);
        if (len == 0) {
            continue;
        }
        if (str_eq_ci_n(start, len, "SQLI_STACKED_QUERY")) {
            mask |= RASP_RULE_B_STACKED_QUERY;
        } else if (str_eq_ci_n(start, len, "SQLI_DANGEROUS_FUNC")) {
            mask |= RASP_RULE_B_DANGEROUS_FUNC;
        } else if (str_eq_ci_n(start, len, "SQLI_FILE_IO")) {
            mask |= RASP_RULE_B_FILE_IO;
        } else if (str_eq_ci_n(start, len, "SQLI_COMMENT_TRUNC")) {
            mask |= RASP_RULE_B_COMMENT_TRUNC;
        } else if (str_eq_ci_n(start, len, "SQLI_SENSITIVE_META")) {
            mask |= RASP_RULE_B_SENSITIVE_META;
        } else if (str_eq_ci_n(start, len, "SQLI_UNION_SELECT")) {
            mask |= RASP_RULE_B_UNION_SELECT;
        }
    }
    return mask;
}

int rasp_input_is_suspicious(const char *val, size_t len) {
    if (!val || len < 3) {
        return 0;
    }

    int has_syntax_breaker = 0;
    int has_ws = 0;
    int only_id_list = 1;

    for (size_t i = 0; i < len; i++) {
        unsigned char c = (unsigned char)val[i];
        if (c == '\'' || c == '"' || c == '`' || c == ';' ||
            c == '(' || c == ')' || c == '#' || c == '=' ||
            c == '<' || c == '>' || c == '\\' || c == '$' ||
            c == '~' || c == '*' || c == '|' || c == '\0') {
            has_syntax_breaker = 1;
            only_id_list = 0;
            break;
        }
        if (c == '-' && i + 1 < len && val[i + 1] == '-') {
            has_syntax_breaker = 1;
            only_id_list = 0;
            break;
        }
        if (c == '/' && i + 1 < len && val[i + 1] == '*') {
            has_syntax_breaker = 1;
            only_id_list = 0;
            break;
        }
        if (is_sql_ws(c)) {
            has_ws = 1;
            if (!(c == ' ' && i > 0 && val[i - 1] == ',')) {
                only_id_list = 0;
            }
            continue;
        }
        if (!((c >= '0' && c <= '9') || c == ',')) {
            only_id_list = 0;
        }
    }

    if (only_id_list) {
        return 0;
    }
    return has_syntax_breaker || has_ws;
}

static int is_safe_ident_char(unsigned char c) {
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
           (c >= '0' && c <= '9') || c == '_' || c == '.' || c == '`' || c == '-';
}

static int has_only_safe_ident_and_ws(const char *s, size_t len) {
    if (len == 0) {
        return 0;
    }
    for (size_t i = 0; i < len; i++) {
        unsigned char c = (unsigned char)s[i];
        if (!is_safe_ident_char(c) && !is_sql_ws(c)) {
            return 0;
        }
    }
    return 1;
}

static int contains_ci_word(const char *s, size_t len, const char *word) {
    size_t wlen = strlen(word);
    if (len < wlen) {
        return 0;
    }
    for (size_t i = 0; i + wlen <= len; i++) {
        if (i > 0 && !is_sql_ws((unsigned char)s[i - 1])) {
            continue;
        }
        if (i + wlen < len && !is_sql_ws((unsigned char)s[i + wlen])) {
            continue;
        }
        if (str_eq_ci_n(s + i, wlen, word)) {
            return 1;
        }
    }
    return 0;
}

/*
 * Fast path: skip ONLY strictly verified, single-statement boilerplate SQL.
 * Never skips EXPLAIN, stacked statements, comments, subqueries, or arbitrary SET/SHOW clauses.
 */
int rasp_sql_fast_skip(const char *sql, size_t sql_len) {
    if (!sql || sql_len < 6) {
        return 1;
    }

    size_t start = 0;
    while (start < sql_len && is_sql_ws((unsigned char)sql[start])) {
        start++;
    }
    size_t end = sql_len;
    while (end > start && is_sql_ws((unsigned char)sql[end - 1])) {
        end--;
    }
    /* Allow a single optional trailing semicolon */
    if (end > start && sql[end - 1] == ';') {
        end--;
        while (end > start && is_sql_ws((unsigned char)sql[end - 1])) {
            end--;
        }
    }

    const char *s = sql + start;
    size_t rem = end - start;
    if (rem < 5) {
        return 1;
    }

    /* Quick reject if any semicolon, comment marker, or paren appears in the body */
    for (size_t i = 0; i < rem; i++) {
        char c = s[i];
        if (c == ';' || c == '(' || c == ')' || c == '#' || c == '\\' || c == '$') {
            return 0;
        }
        if (c == '-' && i + 1 < rem && s[i + 1] == '-') {
            return 0;
        }
        if (c == '/' && i + 1 < rem && s[i + 1] == '*') {
            return 0;
        }
    }

    /* 1. Exact transaction control statements */
    if (str_eq_ci_n(s, rem, "begin") ||
        str_eq_ci_n(s, rem, "begin work") ||
        str_eq_ci_n(s, rem, "begin transaction") ||
        str_eq_ci_n(s, rem, "start transaction") ||
        str_eq_ci_n(s, rem, "commit") ||
        str_eq_ci_n(s, rem, "commit work") ||
        str_eq_ci_n(s, rem, "rollback") ||
        str_eq_ci_n(s, rem, "rollback work")) {
        return 1;
    }

    /* 2. SET NAMES <charset> / SET CHARACTER SET <charset> (no expressions/subqueries) */
    if (starts_with_ci(s, rem, "set ")) {
        size_t p = 4;
        while (p < rem && is_sql_ws((unsigned char)s[p])) p++;
        if (starts_with_ci(s + p, rem - p, "names ")) {
            p += 6;
            while (p < rem && is_sql_ws((unsigned char)s[p])) p++;
            if (p < rem && (s[p] == '\'' || s[p] == '"')) {
                char q = s[p++];
                size_t cs_start = p;
                while (p < rem && s[p] != q) {
                    if (!is_safe_ident_char((unsigned char)s[p])) return 0;
                    p++;
                }
                if (p > cs_start && p < rem && s[p] == q && p + 1 == rem) {
                    return 1;
                }
                return 0;
            }
            if (p < rem) {
                for (size_t k = p; k < rem; k++) {
                    if (!is_safe_ident_char((unsigned char)s[k])) return 0;
                }
                return 1;
            }
        }
        return 0;
    }

    /* 3. SAVEPOINT <ident> / ROLLBACK TO [SAVEPOINT] <ident> */
    if (starts_with_ci(s, rem, "savepoint ")) {
        return has_only_safe_ident_and_ws(s + 10, rem - 10);
    }

    /* 4. SHOW [FULL] COLUMNS FROM <table> / SHOW TABLES / DESCRIBE <table> / DESC <table> (no WHERE/LIKE) */
    if (starts_with_ci(s, rem, "show ")) {
        if (contains_ci_word(s, rem, "where") || contains_ci_word(s, rem, "like")) {
            return 0;
        }
        return has_only_safe_ident_and_ws(s + 5, rem - 5);
    }
    if (starts_with_ci(s, rem, "describe ")) {
        return has_only_safe_ident_and_ws(s + 9, rem - 9);
    }
    if (starts_with_ci(s, rem, "desc ")) {
        return has_only_safe_ident_and_ws(s + 5, rem - 5);
    }

    return 0;
}

/* Offset of the first occurrence of needle at or after from, or RASP_NOT_FOUND */
static size_t find_from(const char *hay, size_t hlen, const char *needle, size_t nlen, size_t from) {
    if (nlen == 0 || nlen > hlen) {
        return RASP_NOT_FOUND;
    }
    size_t last = hlen - nlen;
    while (from <= last) {
        const char *p = (const char *)memchr(hay + from, (unsigned char)needle[0], last - from + 1);
        if (!p) {
            return RASP_NOT_FOUND;
        }
        from = (size_t)(p - hay);
        if (p[nlen - 1] == needle[nlen - 1] && memcmp(p, needle, nlen) == 0) {
            return from;
        }
        from++;
    }
    return RASP_NOT_FOUND;
}

/* ==================== Rule A: input spans vs. token boundaries ==================== */

typedef struct {
    const rasp_input_item_t *input;
    size_t                   start;      /* Current occurrence of the input in the SQL */
    int                      overlapped; /* Tokens this occurrence has touched so far (saturates at 2) */
    int                      numeric;    /* All of them are numbers or commas */
} rule_a_span_t;

static int is_numeric_tok(rasp_tok_type_t tt) {
    return tt == RASP_TOK_NUMBER || tt == RASP_TOK_COMMA;
}

static int is_comment_tok(rasp_tok_type_t tt) {
    return tt == RASP_TOK_COMMENT_LINE ||
           tt == RASP_TOK_COMMENT_INLINE ||
           tt == RASP_TOK_COMMENT_BLOCK ||
           tt == RASP_TOK_COMMENT_UNCLOSED;
}

/*
 * Move sp to its next occurrence at or after from. prev is the token before the one being
 * processed: it is the only earlier token whose overlap still matters, because the previous
 * occurrence already covered (and cleared) everything before it.
 */
static void span_advance(rule_a_span_t *sp, const char *sql, size_t sql_len, size_t from, const rasp_token_t *prev) {
    sp->start      = find_from(sql, sql_len, sp->input->val, sp->input->val_len, from);
    sp->overlapped = 0;
    sp->numeric    = 1;
    if (sp->start != RASP_NOT_FOUND && prev->len > 0 && sp->start < prev->start + prev->len) {
        sp->overlapped = 1;
        sp->numeric    = is_numeric_tok(prev->type);
    }
}

/* Feed one token to one span. Returns 1 if the input breaks out of a single token. */
static int span_feed(rule_a_span_t *sp, const char *sql, size_t sql_len, const rasp_token_t *t, const rasp_token_t *prev) {
    size_t len   = sp->input->val_len;
    size_t t_end = t->start + t->len;

    while (sp->start != RASP_NOT_FOUND && t_end > sp->start) {
        size_t end = sp->start + len;
        size_t next;

        if (t->start >= end) {
            /* Occurrence ended before this token. Later ones that also do are equally harmless. */
            next = t->start + 1 > len ? t->start + 1 - len : 0;
        } else {
            int overlapped = sp->overlapped + 1;
            int numeric    = sp->numeric && is_numeric_tok(t->type);
            if (t->type == RASP_TOK_UNCLOSED_STRING || is_comment_tok(t->type) ||
                (overlapped >= 2 && !numeric)) {
                return 1;
            }
            if (end > t_end) {
                sp->overlapped = overlapped > 2 ? 2 : overlapped;
                sp->numeric    = numeric;
                return 0; /* Continues into the next token */
            }
            /* Fully inside this token: skip straight to the first occurrence that leaves it */
            next = t_end + 1 - len;
        }
        if (next <= sp->start) {
            next = sp->start + 1;
        }
        span_advance(sp, sql, sql_len, next, prev);
    }
    return 0;
}

static unsigned int gram_hash(const char *p) {
    unsigned int v = ((unsigned int)(unsigned char)p[0] << 16) |
                     ((unsigned int)(unsigned char)p[1] << 8) |
                     (unsigned int)(unsigned char)p[2];
    return (v * 2654435761u) >> 16;
}

/* Cheap "cannot occur in this SQL" test, so flooding with unrelated inputs costs almost nothing */
static int gram_filter_may_contain(const uint8_t *filter, const char *val, size_t len) {
    size_t grams = len - 2;
    size_t step  = grams > 16 ? grams / 16 : 1;
    for (size_t i = 0; i < grams; i += step) {
        unsigned int h = gram_hash(val + i);
        if (!(filter[h >> 3] & (1u << (h & 7u)))) {
            return 0;
        }
    }
    return 1;
}

typedef struct {
    unsigned int max_executed_version;
    int          has_mariadb_comment;
    int          pg_ambiguous;
    int          has_backtick;
} lex_flags_t;

/* How to interpret the SQL in one pass */
typedef struct {
    rasp_dialect_t dialect;
    unsigned int   skip_version_from;
    int            skip_mariadb;
} lex_view_t;

static void lexer_open(rasp_lexer_t *lex, const char *sql, size_t sql_len, const lex_view_t *view) {
    rasp_lexer_init(lex, sql, sql_len, view->dialect);
    lex->skip_version_from = view->skip_version_from;
    lex->skip_mariadb      = view->skip_mariadb;
}

static void lexer_collect_flags(const rasp_lexer_t *lex, lex_flags_t *flags) {
    if (lex->max_executed_version > flags->max_executed_version) {
        flags->max_executed_version = lex->max_executed_version;
    }
    flags->has_mariadb_comment |= lex->has_mariadb_comment;
    flags->pg_ambiguous        |= lex->pg_ambiguous;
    flags->has_backtick        |= lex->has_backtick;
}

static const rasp_input_item_t *rule_a_scan_batch(
    const char *sql,
    size_t sql_len,
    rule_a_span_t *spans,
    size_t span_count,
    const lex_view_t *view,
    lex_flags_t *flags
) {
    rasp_lexer_t lex;
    lexer_open(&lex, sql, sql_len, view);

    rasp_token_t tok;
    rasp_token_t prev;
    memset(&prev, 0, sizeof(prev));

    size_t nearest = 0; /* No live span starts before this offset */
    while (span_count > 0 && rasp_lexer_next(&lex, &tok)) {
        if (tok.start + tok.len > nearest) {
            nearest = RASP_NOT_FOUND;
            for (size_t i = 0; i < span_count;) {
                if (span_feed(&spans[i], sql, sql_len, &tok, &prev)) {
                    return spans[i].input;
                }
                if (spans[i].start == RASP_NOT_FOUND) {
                    spans[i] = spans[--span_count];
                    continue;
                }
                if (spans[i].start < nearest) {
                    nearest = spans[i].start;
                }
                i++;
            }
        }
        prev = tok;
    }
    lexer_collect_flags(&lex, flags);
    return NULL;
}

/* Returns the first input that occurs in the SQL and is not confined to one harmless token */
static const rasp_input_item_t *rule_a_scan(
    const char *sql,
    size_t sql_len,
    const rasp_input_item_t *inputs,
    size_t input_count,
    const lex_view_t *view,
    lex_flags_t *flags
) {
    uint8_t filter[RASP_GRAM_FILTER_BYTES];
    int use_filter = (input_count >= RASP_GRAM_FILTER_MIN_INPUTS);
    if (use_filter) {
        memset(filter, 0, sizeof(filter));
        for (size_t i = 0; i + 3 <= sql_len; i++) {
            unsigned int h = gram_hash(sql + i);
            filter[h >> 3] |= (uint8_t)(1u << (h & 7u));
        }
    }

    rule_a_span_t spans[RASP_RULE_A_BATCH];
    size_t span_count = 0;

    for (size_t idx = 0; idx < input_count; idx++) {
        const rasp_input_item_t *in = &inputs[idx];
        if (in->val && in->val_len >= 3 && in->val_len <= sql_len &&
            (!use_filter || gram_filter_may_contain(filter, in->val, in->val_len))) {
            size_t at = find_from(sql, sql_len, in->val, in->val_len, 0);
            if (at != RASP_NOT_FOUND) {
                rule_a_span_t *sp = &spans[span_count++];
                sp->input      = in;
                sp->start      = at;
                sp->overlapped = 0;
                sp->numeric    = 1;
            }
        }
        if (span_count == RASP_RULE_A_BATCH || (span_count > 0 && idx + 1 == input_count)) {
            const rasp_input_item_t *hit = rule_a_scan_batch(sql, sql_len, spans, span_count, view, flags);
            if (hit) {
                return hit;
            }
            span_count = 0;
        }
    }
    return NULL;
}

/* ==================== Rule B: high-risk syntax without input correlation ==================== */

static int ident_equals_ci(const char *sql, const rasp_token_t *t, const char *lit) {
    if (t->type == RASP_TOK_WORD) {
        return rasp_tok_equals_ci(sql, t, lit);
    }
    if (t->type == RASP_TOK_QUOTED_IDENT && t->len >= 2) {
        return str_eq_ci_n(sql + t->start + 1, t->len - 2, lit);
    }
    return 0;
}

static int word_equals_ci(const char *sql, const rasp_token_t *t, const char *lit) {
    return t->type == RASP_TOK_WORD && rasp_tok_equals_ci(sql, t, lit);
}

/* tokens[i] is a dangerous function name followed by '(' */
static int is_dangerous_call(const char *sql, const rasp_token_t *tokens, size_t count, size_t i) {
    static const char *const funcs[] = {
        "sleep", "benchmark", "pg_sleep", "updatexml", "extractvalue",
        "load_file", "sys_eval", "sys_exec", "dbms_pipe", "waitfor"
    };
    if (i + 1 >= count || tokens[i + 1].type != RASP_TOK_LPAREN) {
        return 0;
    }
    int named = 0;
    for (size_t k = 0; k < sizeof(funcs) / sizeof(funcs[0]); k++) {
        if (ident_equals_ci(sql, &tokens[i], funcs[k])) {
            named = 1;
            break;
        }
    }
    if (!named) {
        return 0;
    }
    if (i > 0) {
        /* A table that happens to share the name: INSERT INTO sleep (...), CREATE TABLE `sleep` (...) */
        const rasp_token_t *before = &tokens[i - 1];
        if (word_equals_ci(sql, before, "into") || word_equals_ci(sql, before, "table") ||
            word_equals_ci(sql, before, "exists") || word_equals_ci(sql, before, "references")) {
            return 0;
        }
        /* db.`sleep` (...) is a table or user function; pg_catalog."pg_sleep" (...) is the real one */
        if (before->type == RASP_TOK_DOT && tokens[i].type == RASP_TOK_QUOTED_IDENT &&
            !ident_equals_ci(sql, &tokens[i], "pg_sleep")) {
            return 0;
        }
    }
    return 1;
}

/*
 * Evaluate tokens[from, to); tokens up to count are available as look-ahead.
 * tokens never contains comments. COPY ... PROGRAM and comment rules are handled while streaming.
 */
static const char *eval_rule_b_mask(
    const char *sql,
    const rasp_token_t *tokens,
    size_t from,
    size_t to,
    size_t count,
    uint32_t mask
) {
    if (mask == RASP_RULE_B_NONE) {
        return NULL;
    }

    for (size_t i = from; i < to; i++) {
        const rasp_token_t *t = &tokens[i];

        /* Stacked queries: ';' followed by any token */
        if (t->type == RASP_TOK_SEMI) {
            if ((mask & RASP_RULE_B_STACKED_QUERY) && i + 1 < count) {
                return "SQLI_STACKED_QUERY";
            }
            continue;
        }

        if ((mask & RASP_RULE_B_DANGEROUS_FUNC) && is_dangerous_call(sql, tokens, count, i)) {
            return "SQLI_DANGEROUS_FUNC";
        }

        if (t->type != RASP_TOK_WORD) {
            continue;
        }

        /* INTO OUTFILE / DUMPFILE */
        if ((mask & RASP_RULE_B_FILE_IO) && i + 1 < count && word_equals_ci(sql, t, "into") &&
            (word_equals_ci(sql, &tokens[i + 1], "outfile") || word_equals_ci(sql, &tokens[i + 1], "dumpfile"))) {
            return "SQLI_FILE_IO";
        }

        /* Sensitive metadata tables */
        if (mask & RASP_RULE_B_SENSITIVE_META) {
            if (word_equals_ci(sql, t, "information_schema") ||
                word_equals_ci(sql, t, "pg_catalog") ||
                word_equals_ci(sql, t, "performance_schema")) {
                return "SQLI_SENSITIVE_META";
            }
            if (i + 2 < count && word_equals_ci(sql, t, "mysql") &&
                tokens[i + 1].type == RASP_TOK_DOT && ident_equals_ci(sql, &tokens[i + 2], "user")) {
                return "SQLI_SENSITIVE_META";
            }
        }

        /* UNION [ALL|DISTINCT] SELECT */
        if ((mask & RASP_RULE_B_UNION_SELECT) && word_equals_ci(sql, t, "union")) {
            size_t nxt = i + 1;
            if (nxt < count &&
                (word_equals_ci(sql, &tokens[nxt], "all") || word_equals_ci(sql, &tokens[nxt], "distinct"))) {
                nxt++;
            }
            if (nxt < count && word_equals_ci(sql, &tokens[nxt], "select")) {
                return "SQLI_UNION_SELECT";
            }
        }
    }
    return NULL;
}

/* Tracks a PostgreSQL COPY statement of any length: COPY ... TO|FROM PROGRAM 'cmd' */
typedef struct {
    int started; /* Current statement has at least one token */
    int in_copy;
    int depth;
    int after_direction;
} copy_state_t;

static int copy_feed(copy_state_t *cs, const char *sql, const rasp_token_t *t) {
    if (t->type == RASP_TOK_SEMI) {
        memset(cs, 0, sizeof(*cs));
        return 0;
    }
    if (!cs->started) {
        cs->started = 1;
        cs->in_copy = word_equals_ci(sql, t, "copy");
        return 0;
    }
    if (!cs->in_copy) {
        return 0;
    }
    if (t->type == RASP_TOK_LPAREN) {
        cs->depth++;
    } else if (t->type == RASP_TOK_RPAREN) {
        cs->depth--;
    }
    if (cs->after_direction && word_equals_ci(sql, t, "program")) {
        return 1;
    }
    /* Only at depth 0: COPY (SELECT ... FROM program) TO STDOUT is harmless */
    cs->after_direction = (cs->depth == 0) && (word_equals_ci(sql, t, "to") || word_equals_ci(sql, t, "from"));
    return 0;
}

static void set_result(rasp_detect_result_t *res, int block, const char *rule, const rasp_input_item_t *input) {
    res->matched        = 1;
    res->is_block_level = block;
    res->rule_id        = rule;
    res->matched_input  = input;
}

static void rule_b_scan(
    const char *sql,
    size_t sql_len,
    const rasp_detect_config_t *cfg,
    const lex_view_t *view,
    rasp_token_t *tokens,
    size_t tok_cap,
    rasp_detect_result_t *res,
    lex_flags_t *flags
) {
    uint32_t block_mask = cfg->rule_b_block_mask;
    uint32_t audit_mask = cfg->rule_b_audit_mask & ~block_mask;
    if ((block_mask | audit_mask) == RASP_RULE_B_NONE) {
        return;
    }

    rasp_lexer_t lex;
    lexer_open(&lex, sql, sql_len, view);

    const char *block_rule = NULL;
    const char *audit_rule = NULL;
    int comment_seen = 0;
    copy_state_t copy;
    memset(&copy, 0, sizeof(copy));

    size_t count = 0;
    size_t from  = 0; /* tokens before this were already evaluated and are kept as look-behind */
    int more = 1;

    while (more && !block_rule) {
        rasp_token_t tok;
        more = rasp_lexer_next(&lex, &tok);
        if (more) {
            if (is_comment_tok(tok.type)) {
                if (tok.type != RASP_TOK_COMMENT_BLOCK) {
                    comment_seen = 1;
                }
                continue; /* Comments never sit between the tokens of a pattern */
            }
            if (view->dialect != RASP_DIALECT_MYSQL && copy_feed(&copy, sql, &tok)) {
                if (block_mask & RASP_RULE_B_FILE_IO) {
                    block_rule = "SQLI_FILE_IO";
                } else if (audit_mask & RASP_RULE_B_FILE_IO) {
                    audit_rule = "SQLI_FILE_IO";
                }
            }
            tokens[count++] = tok;
        }

        if (!block_rule && (!more || count == tok_cap)) {
            size_t to = more ? count - RASP_RULE_B_CONTEXT : count;
            block_rule = eval_rule_b_mask(sql, tokens, from, to, count, block_mask);
            if (!block_rule && !audit_rule) {
                audit_rule = eval_rule_b_mask(sql, tokens, from, to, count, audit_mask);
            }
            if (more) {
                size_t keep = 2 * RASP_RULE_B_CONTEXT;
                memmove(tokens, tokens + (count - keep), keep * sizeof(rasp_token_t));
                count = keep;
                from  = RASP_RULE_B_CONTEXT;
            }
        }
    }
    lexer_collect_flags(&lex, flags);

    if (comment_seen) {
        if (!block_rule && (block_mask & RASP_RULE_B_COMMENT_TRUNC)) {
            block_rule = "SQLI_COMMENT_TRUNC";
        } else if (!audit_rule && (audit_mask & RASP_RULE_B_COMMENT_TRUNC)) {
            audit_rule = "SQLI_COMMENT_TRUNC";
        }
    }
    if (block_rule) {
        set_result(res, 1, block_rule, NULL);
    } else if (audit_rule && !res->matched) {
        set_result(res, 0, audit_rule, NULL);
    }
}

/* ==================== Entry point ==================== */

typedef struct {
    const char                 *sql;
    size_t                      sql_len;
    const rasp_input_item_t    *inputs;
    size_t                      input_count;
    const rasp_detect_config_t *cfg;
    rasp_token_t               *tok_scratch;
    size_t                      tok_cap;
} detect_job_t;

/* One pass under a single interpretation. Returns 1 once a block-level match is recorded in res. */
static int detect_view(const detect_job_t *job, const lex_view_t *view, rasp_detect_result_t *res, lex_flags_t *flags) {
    if (job->cfg->rule_a_enabled && job->inputs && job->input_count > 0) {
        const rasp_input_item_t *hit =
            rule_a_scan(job->sql, job->sql_len, job->inputs, job->input_count, view, flags);
        if (hit) {
            set_result(res, 1, "RASP_SQLI_TOKEN_BREAK", hit);
            return 1;
        }
    }
    rule_b_scan(job->sql, job->sql_len, job->cfg, view, job->tok_scratch, job->tok_cap, res, flags);
    return res->matched && res->is_block_level;
}

/*
 * A quote inside a versioned comment that the server ignores would hide the SQL after that comment.
 * Since the server version is unknown, repeat the scan as an older server would see it, dropping
 * one version at a time.
 */
static int detect_dialect(const detect_job_t *job, rasp_dialect_t dialect, rasp_detect_result_t *res, lex_flags_t *all_flags) {
    for (int skip_mariadb = 0; skip_mariadb <= 1; skip_mariadb++) {
        lex_view_t view;
        view.dialect           = dialect;
        view.skip_version_from = RASP_NO_VERSION_SKIP;
        view.skip_mariadb      = skip_mariadb;

        for (int pass = 0;; pass++) {
            if (pass == RASP_MAX_VERSION_PASSES) {
                /* No legitimate statement mixes this many versions: treat it as an evasion attempt */
                if (job->cfg->rule_b_block_mask != RASP_RULE_B_NONE) {
                    set_result(res, 1, "SQLI_COMMENT_TRUNC", NULL);
                    return 1;
                }
                break;
            }
            lex_flags_t flags;
            memset(&flags, 0, sizeof(flags));
            if (detect_view(job, &view, res, &flags)) {
                return 1;
            }
            all_flags->has_mariadb_comment |= flags.has_mariadb_comment;
            all_flags->pg_ambiguous        |= flags.pg_ambiguous;
            all_flags->has_backtick        |= flags.has_backtick;
            if (flags.max_executed_version == 0) {
                break;
            }
            view.skip_version_from = flags.max_executed_version;
        }
        if (!all_flags->has_mariadb_comment) {
            break;
        }
    }
    return 0;
}

void rasp_detect_sql(
    const char *sql,
    size_t sql_len,
    const rasp_input_item_t *inputs,
    size_t input_count,
    const rasp_detect_config_t *cfg,
    rasp_token_t *tok_scratch,
    size_t tok_cap,
    rasp_detect_result_t *res
) {
    memset(res, 0, sizeof(*res));
    if (!sql || sql_len == 0 || !cfg || !tok_scratch || tok_cap < 4 * RASP_RULE_B_CONTEXT) {
        return;
    }
    if (rasp_sql_fast_skip(sql, sql_len)) {
        return;
    }

    detect_job_t job;
    job.sql         = sql;
    job.sql_len     = sql_len;
    job.inputs      = inputs;
    job.input_count = input_count;
    job.cfg         = cfg;
    job.tok_scratch = tok_scratch;
    job.tok_cap     = tok_cap;

    lex_flags_t flags;
    memset(&flags, 0, sizeof(flags));
    if (detect_dialect(&job, cfg->dialect, res, &flags)) {
        return;
    }

    /*
     * Unknown driver, and the SQL contains something PostgreSQL lexes differently (and no MySQL-only
     * backticks): also check it under PostgreSQL rules.
     */
    if (cfg->dialect == RASP_DIALECT_AUTO && flags.pg_ambiguous && !flags.has_backtick) {
        detect_dialect(&job, RASP_DIALECT_PGSQL, res, &flags);
    }
}
