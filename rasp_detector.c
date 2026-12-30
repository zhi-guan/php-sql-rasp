#include "rasp_detector.h"
#include "rasp_tokenizer.h"

#include <string.h>

#define RASP_TOK_OVERLAP         24
#define RASP_MAX_RULE_A_SPANS    64
#define RASP_OVERSIZED_WIN       4096
#define RASP_HARD_LEX_SCAN_CAP   (4u * 1024u * 1024u) /* 4 MB max state-tracked scan */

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

int rasp_input_suspicion_level(const char *val, size_t len) {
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
    if (has_syntax_breaker) {
        return 2;
    }
    return has_ws ? 1 : 0;
}

int rasp_input_is_suspicious(const char *val, size_t len) {
    return rasp_input_suspicion_level(val, len) > 0;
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

static const char *rasp_memmem(const char *haystack, size_t hlen, const char *needle, size_t nlen) {
    if (nlen == 0 || nlen > hlen) {
        return NULL;
    }
    const char *end = haystack + (hlen - nlen) + 1;
    char first = needle[0];
    for (const char *p = haystack; p < end; p++) {
        if (*p == first && memcmp(p, needle, nlen) == 0) {
            return p;
        }
    }
    return NULL;
}

typedef struct {
    size_t                   start;
    size_t                   end;
    const rasp_input_item_t *input;
    size_t                   overlapped;
    int                      all_num_or_comma;
    int                      hit_dangerous_single;
} rule_a_span_t;

static void collect_rule_a_spans_in_range(
    const char *sql,
    size_t range_start,
    size_t range_end,
    const rasp_input_item_t *inputs,
    size_t input_count,
    rule_a_span_t *spans,
    size_t *span_count,
    size_t max_spans
) {
    if (!inputs || input_count == 0 || range_start >= range_end) {
        return;
    }
    size_t seg_len = range_end - range_start;
    for (size_t idx = 0; idx < input_count && *span_count < max_spans; idx++) {
        const rasp_input_item_t *in = &inputs[idx];
        if (!in->val || in->val_len < 3 || in->val_len > seg_len) {
            continue;
        }

        const char *search_from = sql + range_start;
        size_t rem_len = seg_len;
        int occ = 0;

        while (occ < 8 && rem_len >= in->val_len && *span_count < max_spans) {
            const char *found = rasp_memmem(search_from, rem_len, in->val, in->val_len);
            if (!found) {
                break;
            }
            occ++;

            size_t ms = (size_t)(found - sql);
            size_t me = ms + in->val_len;

            /* Avoid duplicate spans when head/tail ranges overlap */
            int dup = 0;
            for (size_t k = 0; k < *span_count; k++) {
                if (spans[k].start == ms && spans[k].end == me) {
                    dup = 1;
                    break;
                }
            }
            if (!dup) {
                rule_a_span_t *sp = &spans[*span_count];
                sp->start                = ms;
                sp->end                  = me;
                sp->input                = in;
                sp->overlapped           = 0;
                sp->all_num_or_comma     = 1;
                sp->hit_dangerous_single = 0;
                (*span_count)++;
            }

            size_t advance = (size_t)(found - search_from) + 1;
            search_from += advance;
            rem_len     -= advance;
        }
    }
}

static int is_dangerous_single_tok(rasp_tok_type_t tt) {
    return tt == RASP_TOK_UNCLOSED_STRING ||
           tt == RASP_TOK_COMMENT_LINE ||
           tt == RASP_TOK_COMMENT_INLINE ||
           tt == RASP_TOK_COMMENT_BLOCK ||
           tt == RASP_TOK_COMMENT_UNCLOSED;
}

static const rasp_input_item_t *feed_token_to_rule_a_spans(
    const rasp_token_t *t,
    rule_a_span_t *spans,
    size_t span_count
) {
    size_t t_start = t->start;
    size_t t_end   = t->start + t->len;
    for (size_t i = 0; i < span_count; i++) {
        rule_a_span_t *sp = &spans[i];
        if (t_end <= sp->start || t_start >= sp->end) {
            continue;
        }
        sp->overlapped++;
        if (is_dangerous_single_tok(t->type)) {
            sp->hit_dangerous_single = 1;
        }
        if (t->type != RASP_TOK_NUMBER && t->type != RASP_TOK_COMMA) {
            sp->all_num_or_comma = 0;
        }
        if (sp->hit_dangerous_single || (sp->overlapped >= 2 && !sp->all_num_or_comma)) {
            return sp->input;
        }
    }
    return NULL;
}

static int is_comment_tok(rasp_tok_type_t tt) {
    return tt == RASP_TOK_COMMENT_LINE ||
           tt == RASP_TOK_COMMENT_INLINE ||
           tt == RASP_TOK_COMMENT_BLOCK ||
           tt == RASP_TOK_COMMENT_UNCLOSED;
}

static size_t next_non_comment(const rasp_token_list_t *tokens, size_t from) {
    size_t i = from;
    while (i < tokens->count && is_comment_tok(tokens->items[i].type)) {
        i++;
    }
    return i;
}

static int is_dangerous_func_name(const char *sql, const rasp_token_t *tok) {
    static const char *const funcs[] = {
        "sleep", "benchmark", "pg_sleep", "updatexml", "extractvalue",
        "load_file", "sys_eval", "sys_exec", "dbms_pipe", "waitfor"
    };
    for (size_t i = 0; i < sizeof(funcs) / sizeof(funcs[0]); i++) {
        if (rasp_tok_equals_ci(sql, tok, funcs[i])) {
            return 1;
        }
    }
    return 0;
}

static const char *eval_rule_b_mask(const char *sql, const rasp_token_list_t *tokens, uint32_t mask, int *in_copy_stmt) {
    if (mask == RASP_RULE_B_NONE) {
        return NULL;
    }

    int local_in_copy = in_copy_stmt ? *in_copy_stmt : 0;

    for (size_t i = 0; i < tokens->count; i++) {
        const rasp_token_t *t = &tokens->items[i];

        if (t->type == RASP_TOK_SEMI) {
            local_in_copy = 0;
            /* 1. Stacked queries: ';' followed by any non-comment token */
            if (mask & RASP_RULE_B_STACKED_QUERY) {
                size_t nxt = next_non_comment(tokens, i + 1);
                if (nxt < tokens->count) {
                    return "SQLI_STACKED_QUERY";
                }
            }
            continue;
        }

        /* 2. Comment truncation / MySQL inline executable comment / unclosed block comment */
        if ((mask & RASP_RULE_B_COMMENT_TRUNC) &&
            (t->type == RASP_TOK_COMMENT_LINE ||
             t->type == RASP_TOK_COMMENT_INLINE ||
             t->type == RASP_TOK_COMMENT_UNCLOSED)) {
            return "SQLI_COMMENT_TRUNC";
        }

        if (t->type != RASP_TOK_WORD) {
            continue;
        }

        /* 3. Dangerous function calls: WORD followed by '(' */
        if ((mask & RASP_RULE_B_DANGEROUS_FUNC) && is_dangerous_func_name(sql, t)) {
            size_t nxt = next_non_comment(tokens, i + 1);
            if (nxt < tokens->count && tokens->items[nxt].type == RASP_TOK_LPAREN) {
                return "SQLI_DANGEROUS_FUNC";
            }
        }

        /* 4. File I/O & command execution: INTO OUTFILE/DUMPFILE, COPY ... TO/FROM PROGRAM */
        if (mask & RASP_RULE_B_FILE_IO) {
            if (rasp_tok_equals_ci(sql, t, "into")) {
                size_t nxt = next_non_comment(tokens, i + 1);
                if (nxt < tokens->count && tokens->items[nxt].type == RASP_TOK_WORD &&
                    (rasp_tok_equals_ci(sql, &tokens->items[nxt], "outfile") ||
                     rasp_tok_equals_ci(sql, &tokens->items[nxt], "dumpfile"))) {
                    return "SQLI_FILE_IO";
                }
            }
            if (rasp_tok_equals_ci(sql, t, "copy")) {
                local_in_copy = 1;
            }
            if (local_in_copy &&
                (rasp_tok_equals_ci(sql, t, "to") || rasp_tok_equals_ci(sql, t, "from"))) {
                size_t nxt = next_non_comment(tokens, i + 1);
                if (nxt < tokens->count && tokens->items[nxt].type == RASP_TOK_WORD &&
                    rasp_tok_equals_ci(sql, &tokens->items[nxt], "program")) {
                    return "SQLI_FILE_IO";
                }
            }
        }

        /* 5. Sensitive metadata tables */
        if (mask & RASP_RULE_B_SENSITIVE_META) {
            if (rasp_tok_equals_ci(sql, t, "information_schema") ||
                rasp_tok_equals_ci(sql, t, "pg_catalog") ||
                rasp_tok_equals_ci(sql, t, "performance_schema")) {
                return "SQLI_SENSITIVE_META";
            }
            if (rasp_tok_equals_ci(sql, t, "mysql")) {
                size_t dot = next_non_comment(tokens, i + 1);
                if (dot < tokens->count && tokens->items[dot].type == RASP_TOK_DOT) {
                    size_t tbl = next_non_comment(tokens, dot + 1);
                    if (tbl < tokens->count &&
                        (tokens->items[tbl].type == RASP_TOK_WORD || tokens->items[tbl].type == RASP_TOK_BACKTICK)) {
                        if (rasp_tok_equals_ci(sql, &tokens->items[tbl], "user") ||
                            rasp_tok_equals_ci(sql, &tokens->items[tbl], "`user`")) {
                            return "SQLI_SENSITIVE_META";
                        }
                    }
                }
            }
        }

        /* 6. UNION [ALL|DISTINCT] SELECT */
        if ((mask & RASP_RULE_B_UNION_SELECT) && rasp_tok_equals_ci(sql, t, "union")) {
            size_t nxt = next_non_comment(tokens, i + 1);
            if (nxt < tokens->count && tokens->items[nxt].type == RASP_TOK_WORD) {
                if (rasp_tok_equals_ci(sql, &tokens->items[nxt], "all") ||
                    rasp_tok_equals_ci(sql, &tokens->items[nxt], "distinct")) {
                    nxt = next_non_comment(tokens, nxt + 1);
                }
                if (nxt < tokens->count && tokens->items[nxt].type == RASP_TOK_WORD &&
                    rasp_tok_equals_ci(sql, &tokens->items[nxt], "select")) {
                    return "SQLI_UNION_SELECT";
                }
            }
        }
    }

    if (in_copy_stmt) {
        *in_copy_stmt = local_in_copy;
    }
    return NULL;
}

static void flush_rule_b_chunk(
    const char *sql,
    rasp_token_list_t *tokens,
    const rasp_detect_config_t *cfg,
    int *in_copy_stmt,
    const char **out_block_rule,
    const char **out_audit_rule,
    int keep_overlap
) {
    if (tokens->count == 0) {
        return;
    }
    if (!(*out_block_rule) && cfg->rule_b_block_mask != RASP_RULE_B_NONE) {
        int copy_state = *in_copy_stmt;
        const char *hit = eval_rule_b_mask(sql, tokens, cfg->rule_b_block_mask, &copy_state);
        *in_copy_stmt = copy_state;
        if (hit) {
            *out_block_rule = hit;
            return;
        }
    }
    uint32_t audit_only = cfg->rule_b_audit_mask & ~cfg->rule_b_block_mask;
    if (!(*out_audit_rule) && audit_only != RASP_RULE_B_NONE) {
        const char *hit = eval_rule_b_mask(sql, tokens, audit_only, NULL);
        if (hit) {
            *out_audit_rule = hit;
        }
    }

    if (keep_overlap && tokens->count > 0) {
        size_t overlap = RASP_TOK_OVERLAP;
        if (overlap >= tokens->cap) {
            overlap = tokens->cap / 4;
        }
        if (overlap > tokens->count) {
            overlap = tokens->count;
        }
        if (overlap > 0) {
            memmove(tokens->items, tokens->items + (tokens->count - overlap), overlap * sizeof(rasp_token_t));
        }
        tokens->count = overlap;
    } else {
        tokens->count = 0;
        *in_copy_stmt = 0;
    }
}

typedef struct {
    int has_backslash_quote;
    int has_nested_block_comment;
    int has_backtick;
} detect_lex_flags_t;

static void detect_pass(
    const char *sql,
    size_t sql_len,
    const rasp_input_item_t *inputs,
    size_t input_count,
    const rasp_detect_config_t *cfg,
    rasp_dialect_t dialect,
    rasp_token_t *tok_scratch,
    size_t tok_cap,
    rasp_detect_result_t *res,
    detect_lex_flags_t *out_flags
) {
    size_t max_len = cfg->max_sql_len > 0 ? cfg->max_sql_len : 65536;
    int oversized = (sql_len > max_len);
    size_t win = RASP_OVERSIZED_WIN;
    if (win > sql_len) {
        win = sql_len;
    }
    size_t head_end   = oversized ? win : sql_len;
    size_t tail_start = oversized ? (sql_len - win) : 0;

    /* Stage 1 pre-screen: collect candidate Rule A memmem spans */
    rule_a_span_t spans[RASP_MAX_RULE_A_SPANS];
    size_t span_count = 0;
    if (cfg->rule_a_enabled && inputs && input_count > 0) {
        if (!oversized) {
            collect_rule_a_spans_in_range(sql, 0, sql_len, inputs, input_count, spans, &span_count, RASP_MAX_RULE_A_SPANS);
        } else {
            collect_rule_a_spans_in_range(sql, 0, head_end, inputs, input_count, spans, &span_count, RASP_MAX_RULE_A_SPANS);
            if (sql_len <= RASP_HARD_LEX_SCAN_CAP && tail_start > 0) {
                collect_rule_a_spans_in_range(sql, tail_start, sql_len, inputs, input_count, spans, &span_count, RASP_MAX_RULE_A_SPANS);
            }
        }
    }

    uint32_t combined_b = cfg->rule_b_block_mask | cfg->rule_b_audit_mask;
    if (span_count == 0 && combined_b == RASP_RULE_B_NONE) {
        return;
    }

    rasp_lexer_t lex;
    rasp_lexer_init(&lex, sql, sql_len, dialect);

    rasp_token_list_t tokens;
    rasp_token_list_attach(&tokens, tok_scratch, tok_cap);

    const char *block_rule = NULL;
    const char *audit_rule = NULL;
    int in_copy_stmt = 0;
    int skipped_middle = 0;

    /*
     * For SQL <= RASP_HARD_LEX_SCAN_CAP (4MB): stream from byte 0 with exact lexical state!
     * - If <= max_sql_len: EVERY token is checked (eliminating the >4096 token blind spot).
     * - If > max_sql_len: only tokens overlapping head [0, 4KB) or tail [sql_len-4KB, sql_len)
     *   are evaluated, while the middle is state-tracked so strings/comments are NEVER cut in half!
     * For extreme SQL > 4MB: only scan head with bounded single-token limit so huge strings never FP.
     */
    size_t scan_limit = (oversized && sql_len > RASP_HARD_LEX_SCAN_CAP)
        ? (head_end + 65536)
        : sql_len;
    if (scan_limit > sql_len) {
        scan_limit = sql_len;
    }

    rasp_token_t tok;
    while (rasp_lexer_next_bounded(&lex, scan_limit, &tok)) {
        if (oversized && sql_len > RASP_HARD_LEX_SCAN_CAP && tok.start >= head_end) {
            break;
        }

        int in_window = 1;
        if (oversized) {
            size_t tok_end = tok.start + tok.len;
            int overlaps_head = (tok.start < head_end);
            int overlaps_tail = (sql_len <= RASP_HARD_LEX_SCAN_CAP) && (tok_end > tail_start);
            in_window = overlaps_head || overlaps_tail;
        }

        if (!in_window) {
            if (!skipped_middle && tokens.count > 0) {
                flush_rule_b_chunk(sql, &tokens, cfg, &in_copy_stmt, &block_rule, &audit_rule, 0);
                if (block_rule) {
                    break;
                }
                skipped_middle = 1;
            }
            continue;
        }

        /* Feed token to Rule A spans (highest confidence, always block-level) */
        if (span_count > 0) {
            const rasp_input_item_t *a_hit = feed_token_to_rule_a_spans(&tok, spans, span_count);
            if (a_hit) {
                res->matched        = 1;
                res->is_block_level = 1;
                res->rule_id        = "RASP_SQLI_TOKEN_BREAK";
                res->matched_input  = a_hit;
                if (out_flags) {
                    out_flags->has_backslash_quote      = lex.has_backslash_quote;
                    out_flags->has_nested_block_comment = lex.has_nested_block_comment;
                    out_flags->has_backtick             = lex.has_backtick;
                }
                return;
            }
        }

        if (combined_b != RASP_RULE_B_NONE) {
            if (tokens.count >= tokens.cap) {
                flush_rule_b_chunk(sql, &tokens, cfg, &in_copy_stmt, &block_rule, &audit_rule, 1);
                if (block_rule) {
                    break;
                }
            }
            tokens.items[tokens.count++] = tok;
        }
    }

    if (out_flags) {
        out_flags->has_backslash_quote      = lex.has_backslash_quote;
        out_flags->has_nested_block_comment = lex.has_nested_block_comment;
        out_flags->has_backtick             = lex.has_backtick;
    }

    if (!block_rule && tokens.count > 0) {
        flush_rule_b_chunk(sql, &tokens, cfg, &in_copy_stmt, &block_rule, &audit_rule, 0);
    }

    if (block_rule) {
        res->matched        = 1;
        res->is_block_level = 1;
        res->rule_id        = block_rule;
        res->matched_input  = NULL;
        return;
    }

    if (audit_rule) {
        res->matched        = 1;
        res->is_block_level = 0;
        res->rule_id        = audit_rule;
        res->matched_input  = NULL;
        return;
    }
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
    if (!sql || sql_len == 0 || !cfg || !tok_scratch || tok_cap == 0) {
        return;
    }

    if (rasp_sql_fast_skip(sql, sql_len)) {
        return;
    }

    detect_lex_flags_t flags;
    memset(&flags, 0, sizeof(flags));

    detect_pass(sql, sql_len, inputs, input_count, cfg, cfg->dialect, tok_scratch, tok_cap, res, &flags);

    /*
     * In AUTO dialect mode (when DB driver is unknown), if no block-level match was found
     * and the SQL contained PostgreSQL-ambiguous constructs (\' inside quotes or nested block comments)
     * without MySQL-exclusive backticks, also evaluate under PostgreSQL lexical rules.
     */
    if (cfg->dialect == RASP_DIALECT_AUTO &&
        (!res->matched || !res->is_block_level) &&
        !flags.has_backtick &&
        (flags.has_backslash_quote || flags.has_nested_block_comment)) {
        rasp_detect_result_t pg_res;
        memset(&pg_res, 0, sizeof(pg_res));
        detect_pass(sql, sql_len, inputs, input_count, cfg, RASP_DIALECT_PGSQL, tok_scratch, tok_cap, &pg_res, NULL);
        if (pg_res.matched && (!res->matched || pg_res.is_block_level)) {
            *res = pg_res;
        }
    }
}

static int single_input_rule_a_pass(
    const char *sql,
    size_t sql_len,
    const rasp_input_item_t *item,
    const rasp_detect_config_t *cfg,
    rasp_dialect_t dialect,
    detect_lex_flags_t *out_flags
) {
    size_t max_len = cfg->max_sql_len > 0 ? cfg->max_sql_len : 65536;
    int oversized = (sql_len > max_len);
    size_t win = RASP_OVERSIZED_WIN;
    if (win > sql_len) {
        win = sql_len;
    }
    size_t head_end   = oversized ? win : sql_len;
    size_t tail_start = oversized ? (sql_len - win) : 0;

    rule_a_span_t spans[16];
    size_t span_count = 0;
    if (!oversized) {
        collect_rule_a_spans_in_range(sql, 0, sql_len, item, 1, spans, &span_count, 16);
    } else {
        collect_rule_a_spans_in_range(sql, 0, head_end, item, 1, spans, &span_count, 16);
        if (sql_len <= RASP_HARD_LEX_SCAN_CAP && tail_start > 0) {
            collect_rule_a_spans_in_range(sql, tail_start, sql_len, item, 1, spans, &span_count, 16);
        }
    }
    if (span_count == 0) {
        return 0;
    }

    size_t scan_limit = (oversized && sql_len > RASP_HARD_LEX_SCAN_CAP)
        ? (head_end + 65536)
        : sql_len;
    if (scan_limit > sql_len) {
        scan_limit = sql_len;
    }

    rasp_lexer_t lex;
    rasp_lexer_init(&lex, sql, sql_len, dialect);
    rasp_token_t tok;
    while (rasp_lexer_next_bounded(&lex, scan_limit, &tok)) {
        if (oversized && sql_len > RASP_HARD_LEX_SCAN_CAP && tok.start >= head_end) {
            break;
        }
        if (feed_token_to_rule_a_spans(&tok, spans, span_count) != NULL) {
            return 1;
        }
    }

    if (out_flags) {
        out_flags->has_backslash_quote      = lex.has_backslash_quote;
        out_flags->has_nested_block_comment = lex.has_nested_block_comment;
        out_flags->has_backtick             = lex.has_backtick;
    }
    return 0;
}

int rasp_detect_single_input_rule_a(
    const char *sql,
    size_t sql_len,
    const char *val,
    size_t val_len,
    const rasp_detect_config_t *cfg
) {
    if (!sql || sql_len == 0 || !val || val_len < 3 || !cfg || !cfg->rule_a_enabled) {
        return 0;
    }
    /* Fast pre-check before touching lexer */
    if (!rasp_memmem(sql, sql_len, val, val_len)) {
        return 0;
    }

    rasp_input_item_t item;
    memset(&item, 0, sizeof(item));
    item.val     = val;
    item.val_len = val_len;

    detect_lex_flags_t flags;
    memset(&flags, 0, sizeof(flags));
    if (single_input_rule_a_pass(sql, sql_len, &item, cfg, cfg->dialect, &flags)) {
        return 1;
    }
    if (cfg->dialect == RASP_DIALECT_AUTO &&
        !flags.has_backtick &&
        (flags.has_backslash_quote || flags.has_nested_block_comment)) {
        if (single_input_rule_a_pass(sql, sql_len, &item, cfg, RASP_DIALECT_PGSQL, NULL)) {
            return 1;
        }
    }
    return 0;
}
