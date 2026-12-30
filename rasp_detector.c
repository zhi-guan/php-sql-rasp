#include "rasp_detector.h"
#include "rasp_tokenizer.h"

#include <stdlib.h>
#include <string.h>

/* Rule B patterns look at most this many tokens behind / ahead of the current one */
#define RASP_RULE_B_CONTEXT       6
/*
 * Bytes Rule A may compare per statement (roughly 0.1 s). Real traffic stays orders of magnitude
 * below; only input crafted to be self-similar gets near it.
 */
#define RASP_RULE_A_WORK          ((size_t)1 << 30)
/* Distinct executable-comment versions worth simulating before calling the SQL obfuscated */
#define RASP_MAX_VERSION_PASSES   8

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

/* ==================== Rule A: input index ==================== */

#define KEY_LEN 8 /* Inputs at least this long are found through their first 8 bytes */

static unsigned int hash3(const char *p) {
    unsigned int v = ((unsigned int)(unsigned char)p[0] << 16) |
                     ((unsigned int)(unsigned char)p[1] << 8) |
                     (unsigned int)(unsigned char)p[2];
    return (v * 2654435761u) >> 16;
}

static unsigned int hash8(const char *p) {
    uint64_t v;
    memcpy(&v, p, sizeof(v));
    return (unsigned int)((v * 0x9E3779B97F4A7C15ull) >> 46); /* 18 bits */
}

static void filter_set(uint8_t *filter, unsigned int h) {
    filter[h >> 3] |= (uint8_t)(1u << (h & 7u));
}

static int filter_has(const uint8_t *filter, unsigned int h) {
    return (filter[h >> 3] >> (h & 7u)) & 1;
}

static size_t common_prefix(const char *a, const char *b, size_t max) {
    size_t i = 0;
    while (i + 8 <= max && memcmp(a + i, b + i, 8) == 0) {
        i += 8;
    }
    while (i < max && a[i] == b[i]) {
        i++;
    }
    return i;
}

static int cmp_items(const void *pa, const void *pb) {
    const rasp_input_item_t *a = (const rasp_input_item_t *)pa;
    const rasp_input_item_t *b = (const rasp_input_item_t *)pb;
    int c = memcmp(a->val, b->val, a->val_len < b->val_len ? a->val_len : b->val_len);
    if (c != 0) {
        return c;
    }
    return (a->val_len > b->val_len) - (a->val_len < b->val_len);
}

int rasp_input_sorted_contains(const rasp_input_item_t *items, size_t count, const char *val, size_t val_len) {
    rasp_input_item_t key;
    memset(&key, 0, sizeof(key));
    key.val     = val;
    key.val_len = val_len;
    return count > 0 && bsearch(&key, items, count, sizeof(*items), cmp_items) != NULL;
}

static int is_prefix_of(const rasp_input_item_t *p, const rasp_input_item_t *s) {
    return p->val_len <= s->val_len && memcmp(p->val, s->val, p->val_len) == 0;
}

size_t rasp_input_index_build(rasp_input_index_t *idx, rasp_input_item_t *items, size_t count) {
    memset(idx, 0, sizeof(*idx));

    size_t n = 0;
    for (size_t i = 0; i < count; i++) {
        if (items[i].val && items[i].val_len >= 3) {
            items[n++] = items[i];
        }
    }
    if (n > 1) {
        qsort(items, n, sizeof(*items), cmp_items);
    }

    size_t out = 0;
    for (size_t i = 0; i < n; i++) {
        if (out > 0 && cmp_items(&items[out - 1], &items[i]) == 0) {
            continue;
        }
        rasp_input_item_t *it = &items[out];
        *it = items[i];

        /* Longest other input that is a prefix of this one: an ancestor of the previous entry */
        size_t p = out;
        while (p > 0 && !is_prefix_of(&items[p - 1], it)) {
            p = items[p - 1].parent;
        }
        it->parent = p;
        out++;

        if (it->val_len > idx->max_len) {
            idx->max_len = it->val_len;
        }
        if (it->val_len < KEY_LEN) {
            filter_set(idx->short_filter, hash3(it->val));
        } else {
            filter_set(idx->long_filter, hash8(it->val));
        }
    }
    idx->items = items;
    idx->count = out;
    return out;
}

/* First item in [lo, hi) whose first klen bytes compare >= (or > if after) key */
static size_t key_bound(const rasp_input_item_t *items, size_t lo, size_t hi, const char *key, size_t klen, int after) {
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        const rasp_input_item_t *it = &items[mid];
        size_t n = it->val_len < klen ? it->val_len : klen;
        int c = memcmp(it->val, key, n);
        if (c == 0 && it->val_len < klen) {
            c = -1;
        }
        if (c < 0 || (after && c == 0)) {
            lo = mid + 1;
        } else {
            hi = mid;
        }
    }
    return lo;
}

typedef struct {
    const char               *sql;
    size_t                    sql_len;
    const rasp_input_index_t *idx;
    size_t                   *work; /* Remaining budget, in bytes compared */
} rule_a_ctx_t;

static int spend(size_t *work, size_t cost) {
    if (*work < cost) {
        *work = 0;
        return 0;
    }
    *work -= cost;
    return 1;
}

/*
 * An input that occurs at pos and extends past barrier (includes sql[barrier]), or NULL.
 * Work is bounded by ctx->work; the caller treats an exhausted budget as a match.
 */
static const rasp_input_item_t *find_crossing(const rule_a_ctx_t *ctx, size_t pos, size_t barrier) {
    const rasp_input_item_t *items = ctx->idx->items;
    const char *s = ctx->sql + pos;
    size_t avail  = ctx->sql_len - pos;
    size_t need   = barrier >= pos ? barrier - pos + 1 : 1;

    if (avail >= KEY_LEN && filter_has(ctx->idx->long_filter, hash8(s))) {
        size_t lo = key_bound(items, 0, ctx->idx->count, s, KEY_LEN, 0);
        size_t hi = key_bound(items, lo, ctx->idx->count, s, KEY_LEN, 1);
        if (!spend(ctx->work, 256)) {
            return NULL;
        }
        if (hi - lo <= 8) {
            for (size_t i = lo; i < hi; i++) {
                size_t len = items[i].val_len;
                /* Compare at the barrier first: long repetitive values differ there */
                if (len < need || len > avail ||
                    items[i].val[need - 1] != s[need - 1] ||
                    (need > 1 && items[i].val[need - 2] != s[need - 2])) {
                    continue;
                }
                size_t l = common_prefix(items[i].val, s, len);
                if (l == len) {
                    return &items[i];
                }
                if (!spend(ctx->work, l)) {
                    return NULL;
                }
            }
        } else {
            /* Greatest input <= s. Every input that is a prefix of s is one of its ancestors. */
            size_t a = lo, b = hi, best_lcp = 0;
            while (a < b) {
                size_t mid = a + (b - a) / 2;
                size_t len = items[mid].val_len;
                size_t max = len < avail ? len : avail;
                size_t l   = common_prefix(items[mid].val, s, max);
                if (!spend(ctx->work, l + 16)) {
                    return NULL;
                }
                int le = (l == len) ||
                         (l < max && (unsigned char)items[mid].val[l] < (unsigned char)s[l]);
                if (le) {
                    a = mid + 1;
                    best_lcp = l;
                } else {
                    b = mid;
                }
            }
            size_t i = a; /* 1-based, 0 = none, like item.parent */
            while (i > lo && items[i - 1].val_len > best_lcp) {
                i = items[i - 1].parent;
                if (!spend(ctx->work, 16)) {
                    return NULL;
                }
            }
            if (i > lo && items[i - 1].val_len >= need) {
                return &items[i - 1];
            }
        }
    }

    if (need < KEY_LEN && avail >= 3 && filter_has(ctx->idx->short_filter, hash3(s))) {
        size_t len = avail < KEY_LEN - 1 ? avail : KEY_LEN - 1;
        for (; len >= 3 && len >= need; len--) {
            size_t i = key_bound(items, 0, ctx->idx->count, s, len, 0);
            if (i < ctx->idx->count && items[i].val_len == len && memcmp(items[i].val, s, len) == 0) {
                return &items[i];
            }
        }
        if (!spend(ctx->work, 256)) {
            return NULL;
        }
    }
    return NULL;
}

/* Look for an input starting in [from, to) and reaching past barrier */
static const rasp_input_item_t *scan_range(const rule_a_ctx_t *ctx, size_t from, size_t to, size_t barrier) {
    if (barrier + 1 > ctx->idx->max_len && from < barrier + 1 - ctx->idx->max_len) {
        from = barrier + 1 - ctx->idx->max_len; /* Even the longest input cannot reach from here */
    }
    for (size_t pos = from; pos < to; pos++) {
        const rasp_input_item_t *hit = find_crossing(ctx, pos, barrier);
        if (hit || *ctx->work == 0) {
            return hit;
        }
    }
    return NULL;
}

static int is_numeric_tok(rasp_tok_type_t tt) {
    return tt == RASP_TOK_NUMBER || tt == RASP_TOK_COMMA;
}

static int is_comment_tok(rasp_tok_type_t tt) {
    return tt == RASP_TOK_COMMENT_LINE ||
           tt == RASP_TOK_COMMENT_INLINE ||
           tt == RASP_TOK_COMMENT_BLOCK ||
           tt == RASP_TOK_COMMENT_UNCLOSED;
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

/*
 * Returns an input that occurs in the SQL and is not confined to one harmless token (or to a run of
 * numbers and commas).
 *
 * For every start position there is one barrier, the start of the token an occurrence must not
 * reach. So each position is examined once, for the longest input only, however many inputs or
 * occurrences there are.
 */
static const rasp_input_item_t *rule_a_scan(const rule_a_ctx_t *ctx, const lex_view_t *view, lex_flags_t *flags) {
    rasp_lexer_t lex;
    lexer_open(&lex, ctx->sql, ctx->sql_len, view);

    rasp_token_t t;
    size_t from = 0, to = 0; /* Start positions still waiting for their barrier */
    int numeric = 0;
    const rasp_input_item_t *hit = NULL;

    while (!hit && *ctx->work > 0 && rasp_lexer_next(&lex, &t)) {
        size_t end = t.start + t.len;
        if (from < to) {
            if (numeric && is_numeric_tok(t.type)) {
                to = end;
                continue;
            }
            hit  = scan_range(ctx, from, to, t.start);
            from = to;
        }
        to = end;
        if (!hit && (t.type == RASP_TOK_UNCLOSED_STRING || is_comment_tok(t.type))) {
            hit  = scan_range(ctx, from, to, t.start); /* Merely touching this token is harmful */
            from = to;
        }
        numeric = is_numeric_tok(t.type);
    }
    lexer_collect_flags(&lex, flags);
    return hit;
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
    /*
     * A table that happens to share the name: INSERT INTO db.sleep (...), CREATE TABLE `sleep` (...).
     * The keyword decides, not the qualifier: MariaDB runs mariadb_schema.sleep(5).
     */
    size_t first = i;
    while (first >= 2 && tokens[first - 1].type == RASP_TOK_DOT &&
           (tokens[first - 2].type == RASP_TOK_WORD || tokens[first - 2].type == RASP_TOK_QUOTED_IDENT)) {
        first -= 2;
    }
    if (first > 0) {
        const rasp_token_t *before = &tokens[first - 1];
        if (word_equals_ci(sql, before, "into") || word_equals_ci(sql, before, "table") ||
            word_equals_ci(sql, before, "exists") || word_equals_ci(sql, before, "references")) {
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
    const rasp_input_index_t   *inputs;
    size_t                      rule_a_work;
    const rasp_detect_config_t *cfg;
    rasp_token_t               *tok_scratch;
    size_t                      tok_cap;
} detect_job_t;

/* One pass under a single interpretation. Returns 1 once a block-level match is recorded in res. */
static int detect_view(detect_job_t *job, const lex_view_t *view, rasp_detect_result_t *res, lex_flags_t *flags) {
    if (job->cfg->rule_a_enabled && job->inputs && job->inputs->count > 0) {
        rule_a_ctx_t ctx;
        ctx.sql     = job->sql;
        ctx.sql_len = job->sql_len;
        ctx.idx     = job->inputs;
        ctx.work    = &job->rule_a_work;
        const rasp_input_item_t *hit = rule_a_scan(&ctx, view, flags);
        if (hit) {
            set_result(res, 1, "RASP_SQLI_TOKEN_BREAK", hit);
            return 1;
        }
        if (job->rule_a_work == 0) {
            /* Giving up quietly would be a bypass */
            set_result(res, 1, "RASP_INPUT_COMPLEXITY", NULL);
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
static int detect_dialect(detect_job_t *job, rasp_dialect_t dialect, rasp_detect_result_t *res, lex_flags_t *all_flags) {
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
    const rasp_input_index_t *inputs,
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
    job.rule_a_work = RASP_RULE_A_WORK;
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
