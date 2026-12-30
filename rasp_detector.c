#include "rasp_detector.h"
#include "rasp_tokenizer.h"

#include <string.h>

static char to_lower_ascii(char c) {
    return (c >= 'A' && c <= 'Z') ? (char)(c + ('a' - 'A')) : c;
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
            c == '~' || c == '*' || c == '|') {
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
        if (c == ' ' || c == '\t' || c == '\n' || c == '\r') {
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

int rasp_sql_fast_skip(const char *sql, size_t sql_len) {
    if (!sql || sql_len < 12) {
        return 1;
    }
    size_t i = 0;
    while (i < sql_len && (sql[i] == ' ' || sql[i] == '\t' || sql[i] == '\n' || sql[i] == '\r')) {
        i++;
    }
    const char *s = sql + i;
    size_t rem = sql_len - i;
    if (rem < 12) {
        return 1;
    }

    if (starts_with_ci(s, rem, "set ") ||
        starts_with_ci(s, rem, "begin") ||
        starts_with_ci(s, rem, "start transaction") ||
        starts_with_ci(s, rem, "commit") ||
        starts_with_ci(s, rem, "rollback") ||
        starts_with_ci(s, rem, "savepoint ") ||
        starts_with_ci(s, rem, "show ") ||
        starts_with_ci(s, rem, "describe ") ||
        starts_with_ci(s, rem, "desc ") ||
        starts_with_ci(s, rem, "explain ")) {
        return 1;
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

static int check_span_breaks_tokens(
    const rasp_token_list_t *tokens,
    size_t match_start,
    size_t match_end
) {
    size_t overlapped = 0;
    int all_num_or_comma = 1;
    int hit_dangerous_single = 0;

    for (size_t i = 0; i < tokens->count; i++) {
        const rasp_token_t *t = &tokens->items[i];
        size_t t_start = t->start;
        size_t t_end   = t->start + t->len;
        if (t_end <= match_start) {
            continue;
        }
        if (t_start >= match_end) {
            break;
        }
        overlapped++;

        if (t->type == RASP_TOK_UNCLOSED_STRING ||
            t->type == RASP_TOK_COMMENT_LINE ||
            t->type == RASP_TOK_COMMENT_INLINE) {
            hit_dangerous_single = 1;
        }
        if (t->type != RASP_TOK_NUMBER && t->type != RASP_TOK_COMMA) {
            all_num_or_comma = 0;
        }
    }

    if (hit_dangerous_single) {
        return 1;
    }
    if (overlapped >= 2 && !all_num_or_comma) {
        return 1;
    }
    return 0;
}

static int run_rule_a_on_segment(
    const char *sql,
    size_t sql_len,
    const rasp_input_item_t *inputs,
    size_t input_count,
    rasp_token_list_t *tokens,
    int *tokenized,
    const rasp_input_item_t **out_matched_input
) {
    if (!inputs || input_count == 0) {
        return 0;
    }

    for (size_t idx = 0; idx < input_count; idx++) {
        const rasp_input_item_t *in = &inputs[idx];
        if (!in->val || in->val_len < 3 || in->val_len > sql_len) {
            continue;
        }

        const char *search_from = sql;
        size_t rem_len = sql_len;
        int occ = 0;

        while (occ < 8 && rem_len >= in->val_len) {
            const char *found = rasp_memmem(search_from, rem_len, in->val, in->val_len);
            if (!found) {
                break;
            }
            occ++;

            if (!(*tokenized)) {
                rasp_tokenize_sql(sql, sql_len, tokens);
                *tokenized = 1;
            }

            size_t match_start = (size_t)(found - sql);
            size_t match_end   = match_start + in->val_len;

            if (check_span_breaks_tokens(tokens, match_start, match_end)) {
                *out_matched_input = in;
                return 1;
            }

            size_t advance = (size_t)(found - search_from) + 1;
            search_from += advance;
            rem_len     -= advance;
        }
    }
    return 0;
}

static int is_comment_tok(rasp_tok_type_t tt) {
    return tt == RASP_TOK_COMMENT_LINE || tt == RASP_TOK_COMMENT_INLINE || tt == RASP_TOK_COMMENT_BLOCK;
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

static const char *eval_rule_b_mask(const char *sql, const rasp_token_list_t *tokens, uint32_t mask) {
    if (mask == RASP_RULE_B_NONE) {
        return NULL;
    }

    for (size_t i = 0; i < tokens->count; i++) {
        const rasp_token_t *t = &tokens->items[i];

        /* 1. Stacked queries: ';' followed by any non-comment token */
        if ((mask & RASP_RULE_B_STACKED_QUERY) && t->type == RASP_TOK_SEMI) {
            size_t nxt = next_non_comment(tokens, i + 1);
            if (nxt < tokens->count) {
                return "SQLI_STACKED_QUERY";
            }
        }

        /* 2. Comment truncation / MySQL inline executable comment */
        if ((mask & RASP_RULE_B_COMMENT_TRUNC) &&
            (t->type == RASP_TOK_COMMENT_LINE || t->type == RASP_TOK_COMMENT_INLINE)) {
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

        /* 4. File I/O & command execution: INTO OUTFILE/DUMPFILE, COPY ... TO PROGRAM */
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
                size_t limit = (i + 20 < tokens->count) ? (i + 20) : tokens->count;
                for (size_t j = i + 1; j < limit; j++) {
                    if (tokens->items[j].type == RASP_TOK_WORD &&
                        rasp_tok_equals_ci(sql, &tokens->items[j], "to")) {
                        size_t nxt = next_non_comment(tokens, j + 1);
                        if (nxt < tokens->count && tokens->items[nxt].type == RASP_TOK_WORD &&
                            rasp_tok_equals_ci(sql, &tokens->items[nxt], "program")) {
                            return "SQLI_FILE_IO";
                        }
                    }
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

    return NULL;
}

static void detect_on_segment(
    const char *sql,
    size_t sql_len,
    const rasp_input_item_t *inputs,
    size_t input_count,
    const rasp_detect_config_t *cfg,
    rasp_token_t *tok_scratch,
    size_t tok_cap,
    rasp_detect_result_t *res,
    int *out_truncated
) {
    rasp_token_list_t tokens;
    rasp_token_list_attach(&tokens, tok_scratch, tok_cap);
    int tokenized = 0;

    if (out_truncated) {
        *out_truncated = 0;
    }

    /* Stage 1: Rule A (highest confidence, always block-level) */
    if (cfg->rule_a_enabled && inputs && input_count > 0) {
        const rasp_input_item_t *hit = NULL;
        if (run_rule_a_on_segment(sql, sql_len, inputs, input_count, &tokens, &tokenized, &hit)) {
            res->matched        = 1;
            res->is_block_level = 1;
            res->rule_id        = "RASP_SQLI_TOKEN_BREAK";
            res->matched_input  = hit;
            return;
        }
    }

    /* Stage 2: Rule B (evaluate block-level rules before audit-level rules) */
    uint32_t combined_b = cfg->rule_b_block_mask | cfg->rule_b_audit_mask;
    if (combined_b != RASP_RULE_B_NONE) {
        if (!tokenized) {
            rasp_tokenize_sql(sql, sql_len, &tokens);
            tokenized = 1;
        }
        if (out_truncated && tokens.truncated) {
            *out_truncated = 1;
        }

        const char *hit_rule = eval_rule_b_mask(sql, &tokens, cfg->rule_b_block_mask);
        if (hit_rule) {
            res->matched        = 1;
            res->is_block_level = 1;
            res->rule_id        = hit_rule;
            res->matched_input  = NULL;
            return;
        }

        uint32_t audit_only = cfg->rule_b_audit_mask & ~cfg->rule_b_block_mask;
        hit_rule = eval_rule_b_mask(sql, &tokens, audit_only);
        if (hit_rule) {
            res->matched        = 1;
            res->is_block_level = 0;
            res->rule_id        = hit_rule;
            res->matched_input  = NULL;
            return;
        }
    } else if (out_truncated && tokenized && tokens.truncated) {
        *out_truncated = 1;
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

    size_t max_len = cfg->max_sql_len > 0 ? cfg->max_sql_len : 65536;
    if (sql_len <= max_len) {
        int truncated = 0;
        detect_on_segment(sql, sql_len, inputs, input_count, cfg, tok_scratch, tok_cap, res, &truncated);
        /*
         * If a dense SQL (<64KB) exceeded tok_scratch (e.g. IN (1,2,...,2500) > 4096 tokens),
         * also scan the last 4KB window so tail injections cannot hide past token #4096.
         */
        if (!res->matched && truncated && sql_len > 4096) {
            detect_on_segment(sql + (sql_len - 4096), 4096, inputs, input_count, cfg, tok_scratch, tok_cap, res, NULL);
        }
        return;
    }

    /* Oversized SQL protection: inspect first 4KB and last 4KB */
    size_t win = 4096;
    if (win > sql_len) {
        win = sql_len;
    }
    detect_on_segment(sql, win, inputs, input_count, cfg, tok_scratch, tok_cap, res, NULL);
    if (!res->matched && sql_len > win) {
        detect_on_segment(sql + (sql_len - win), win, inputs, input_count, cfg, tok_scratch, tok_cap, res, NULL);
    }
}
