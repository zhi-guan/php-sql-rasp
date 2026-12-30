#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <assert.h>
#include <unistd.h>
#include <fcntl.h>

#include "rasp_json.h"
#include "rasp_tokenizer.h"
#include "rasp_detector.h"
#include "rasp_whitelist.h"
#include "rasp_logger.h"

static int g_passed = 0;

#define ASSERT_TRUE(cond) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL at %s:%d: %s\n", __FILE__, __LINE__, #cond); \
        exit(1); \
    } \
    g_passed++; \
} while (0)

#define ASSERT_STR_EQ(a, b) do { \
    if (!(a) || !(b) || strcmp((a), (b)) != 0) { \
        fprintf(stderr, "FAIL at %s:%d: '%s' != '%s'\n", __FILE__, __LINE__, (a) ? (a) : "(null)", (b) ? (b) : "(null)"); \
        exit(1); \
    } \
    g_passed++; \
} while (0)

/* ==================== 1. JSON Extractor & Escaper Tests ==================== */

typedef struct {
    char keys[16][64];
    char vals[16][256];
    int  count;
} json_collect_t;

static int test_json_cb(const char *k, size_t klen, const char *v, size_t vlen, void *ctx) {
    json_collect_t *c = (json_collect_t *)ctx;
    if (c->count < 16) {
        size_t kl = klen < 63 ? klen : 63;
        size_t vl = vlen < 255 ? vlen : 255;
        memcpy(c->keys[c->count], k, kl);
        c->keys[c->count][kl] = '\0';
        memcpy(c->vals[c->count], v, vl);
        c->vals[c->count][vl] = '\0';
        c->count++;
    }
    return 0;
}

static void test_json_module(void) {
    const char *payload = "{\"user\":{\"name\":\"O\\u0027Reilly\",\"search\":\"' OR 1=1 -- \"},\"tags\":[\"a\",\"b\\nc\"],\"num\":42}";
    json_collect_t col;
    memset(&col, 0, sizeof(col));
    rasp_json_extract_strings(payload, strlen(payload), test_json_cb, &col);

    ASSERT_TRUE(col.count == 4);
    ASSERT_STR_EQ(col.keys[0], "name");
    ASSERT_STR_EQ(col.vals[0], "O'Reilly");
    ASSERT_STR_EQ(col.keys[1], "search");
    ASSERT_STR_EQ(col.vals[1], "' OR 1=1 -- ");
    ASSERT_STR_EQ(col.keys[3], "tags");
    ASSERT_STR_EQ(col.vals[3], "b\nc");

    /* Malformed & deeply nested JSON must never crash */
    const char *bad = "{{{{[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[{\"a\":\"unterminated";
    memset(&col, 0, sizeof(col));
    rasp_json_extract_strings(bad, strlen(bad), test_json_cb, &col);
    ASSERT_TRUE(col.count == 0);

    /* JSON escaping (zero-alloc fixed buffer) */
    char esc_storage[64];
    rasp_fbuf_t b;
    rasp_fbuf_init(&b, esc_storage, sizeof(esc_storage));
    rasp_fbuf_append_json_escaped(&b, "a\"b\\c\n\x01", 7);
    ASSERT_STR_EQ(b.data, "\"a\\\"b\\\\c\\n\\u0001\"");
}

/* ==================== 2. Tokenizer Tests ==================== */

static rasp_token_t g_tok_buf[RASP_TOK_SCRATCH_CAP];

static void test_tokenizer(void) {
    rasp_token_list_t tl;

    /* MySQL escaped quote & backslash before closing quote */
    rasp_token_list_attach(&tl, g_tok_buf, RASP_TOK_SCRATCH_CAP);
    const char *s1 = "SELECT `id` FROM `users` WHERE name = 'abc\\\\' AND note = 'it''s ok' /* trace=1 */";
    rasp_tokenize_sql(s1, strlen(s1), &tl);
    int found_block_comment = 0;
    int found_unclosed = 0;
    for (size_t i = 0; i < tl.count; i++) {
        if (tl.items[i].type == RASP_TOK_COMMENT_BLOCK) found_block_comment = 1;
        if (tl.items[i].type == RASP_TOK_UNCLOSED_STRING) found_unclosed = 1;
    }
    ASSERT_TRUE(found_block_comment == 1);
    ASSERT_TRUE(found_unclosed == 0);

    /* PostgreSQL dollar-quoted string + regex operator */
    rasp_token_list_attach(&tl, g_tok_buf, RASP_TOK_SCRATCH_CAP);
    const char *s2 = "SELECT * FROM gym WHERE title ~* $$hello; DROP TABLE gym$$::text";
    rasp_tokenize_sql(s2, strlen(s2), &tl);
    int found_semi = 0;
    for (size_t i = 0; i < tl.count; i++) {
        if (tl.items[i].type == RASP_TOK_SEMI) found_semi = 1;
    }
    ASSERT_TRUE(found_semi == 0); /* semicolon inside $$...$$ is part of string literal */

    /* MySQL inline executable comment */
    rasp_token_list_attach(&tl, g_tok_buf, RASP_TOK_SCRATCH_CAP);
    const char *s3 = "SELECT * FROM t WHERE id = 1 /*!50000UNION SELECT 1,2*/";
    rasp_tokenize_sql(s3, strlen(s3), &tl);
    int found_inline = 0;
    for (size_t i = 0; i < tl.count; i++) {
        if (tl.items[i].type == RASP_TOK_COMMENT_INLINE) found_inline = 1;
    }
    ASSERT_TRUE(found_inline == 1);
}

/* ==================== 3. Detector Tests (Zero FP + True Positives) ==================== */

static rasp_detect_config_t default_cfg(void) {
    rasp_detect_config_t cfg;
    cfg.rule_a_enabled    = 1;
    cfg.rule_b_block_mask = RASP_RULE_B_DEFAULT_BLOCK;
    cfg.rule_b_audit_mask = RASP_RULE_B_DEFAULT_AUDIT;
    cfg.max_sql_len       = 65536;
    return cfg;
}

static void test_detector_zero_fp(void) {
    rasp_detect_config_t cfg = default_cfg();
    rasp_detect_result_t res;

    /* 1. Safe parameterized query with hostile input */
    rasp_input_item_t hostile[] = {
        {"POST", "search", "' OR 1=1 UNION SELECT SLEEP(5) -- ", 34}
    };
    const char *safe_prep = "SELECT * FROM rb_gym WHERE title = ? AND address = ?";
    rasp_detect_sql(safe_prep, strlen(safe_prep), hostile, 1, &cfg, g_tok_buf, RASP_TOK_SCRATCH_CAP, &res);
    ASSERT_TRUE(res.matched == 0);

    /* 2. Legitimate string literal with space inside single quotes */
    rasp_input_item_t space_in[] = {
        {"GET", "search", "hello world", 11}
    };
    const char *safe_like = "SELECT * FROM rb_gym WHERE title LIKE '%hello world%'";
    rasp_detect_sql(safe_like, strlen(safe_like), space_in, 1, &cfg, g_tok_buf, RASP_TOK_SCRATCH_CAP, &res);
    ASSERT_TRUE(res.matched == 0);

    /* 3. Legacy IN (1,2,3) comma-separated numeric list must NOT false-positive */
    ASSERT_TRUE(rasp_input_is_suspicious("1,2,3", 5) == 0);
    ASSERT_TRUE(rasp_input_is_suspicious("1, 2, 3", 7) == 0);
    rasp_input_item_t id_list[] = {
        {"GET", "ids", "1,2,3", 5}
    };
    const char *safe_in = "SELECT * FROM rb_course WHERE id IN (1,2,3) AND deleted = 0";
    rasp_detect_sql(safe_in, strlen(safe_in), id_list, 1, &cfg, g_tok_buf, RASP_TOK_SCRATCH_CAP, &res);
    ASSERT_TRUE(res.matched == 0);

    /* 4. Hostile keywords safely inside string literal (no Rule A break) */
    const char *safe_literal = "INSERT INTO rb_log (msg) VALUES ('user typed SLEEP(5); DROP TABLE x -- ')";
    rasp_detect_sql(safe_literal, strlen(safe_literal), NULL, 0, &cfg, g_tok_buf, RASP_TOK_SCRATCH_CAP, &res);
    ASSERT_TRUE(res.matched == 0);

    /* 5. Normal DBA block comment */
    const char *safe_comment = "/* trace_id=abc123 */ SELECT id, name FROM rb_user WHERE id = 100";
    rasp_detect_sql(safe_comment, strlen(safe_comment), NULL, 0, &cfg, g_tok_buf, RASP_TOK_SCRATCH_CAP, &res);
    ASSERT_TRUE(res.matched == 0);

    /* 6. Fast path boilerplate */
    const char *fp_sql = "SET NAMES utf8mb4";
    ASSERT_TRUE(rasp_sql_fast_skip(fp_sql, strlen(fp_sql)) == 1);
    const char *fp_show = "SHOW FULL COLUMNS FROM rb_user";
    ASSERT_TRUE(rasp_sql_fast_skip(fp_show, strlen(fp_show)) == 1);
}

static void test_detector_rule_a(void) {
    rasp_detect_config_t cfg = default_cfg();
    rasp_detect_result_t res;

    /* 1. Numeric concatenation (real pattern from member/AdCourse.php) */
    rasp_input_item_t in1[] = {
        {"POST", "bus_id", "123 OR SLEEP(5)", 15}
    };
    const char *sql1 = "SELECT sub_mch_id FROM rb_ad_pay_conf WHERE ( bus_id=123 OR SLEEP(5) and deleted=0 )";
    rasp_detect_sql(sql1, strlen(sql1), in1, 1, &cfg, g_tok_buf, RASP_TOK_SCRATCH_CAP, &res);
    ASSERT_TRUE(res.matched == 1);
    ASSERT_TRUE(res.is_block_level == 1);
    ASSERT_STR_EQ(res.rule_id, "RASP_SQLI_TOKEN_BREAK");
    ASSERT_TRUE(res.matched_input == &in1[0]);

    /* 2. PgSQL regex concatenation (real pattern from cmember/GymService.php) */
    rasp_input_item_t in2[] = {
        {"GET", "search", "a' OR 1=1 -- ", 13}
    };
    const char *sql2 = "SELECT * FROM gym WHERE title ~ 'a' OR 1=1 -- ' OR address ~ 'a' OR 1=1 -- '";
    rasp_detect_sql(sql2, strlen(sql2), in2, 1, &cfg, g_tok_buf, RASP_TOK_SCRATCH_CAP, &res);
    ASSERT_TRUE(res.matched == 1);
    ASSERT_TRUE(res.is_block_level == 1);
    ASSERT_STR_EQ(res.rule_id, "RASP_SQLI_TOKEN_BREAK");

    /* 3. Attacking IN ($ids) with closing paren + OR */
    ASSERT_TRUE(rasp_input_is_suspicious("1,2) OR 1=1 -- ", 15) == 1);
    rasp_input_item_t in3[] = {
        {"GET", "ids", "1,2) OR 1=1 -- ", 15}
    };
    const char *sql3 = "SELECT * FROM rb_course WHERE id IN (1,2) OR 1=1 -- )";
    rasp_detect_sql(sql3, strlen(sql3), in3, 1, &cfg, g_tok_buf, RASP_TOK_SCRATCH_CAP, &res);
    ASSERT_TRUE(res.matched == 1);
    ASSERT_TRUE(res.is_block_level == 1);
    ASSERT_STR_EQ(res.rule_id, "RASP_SQLI_TOKEN_BREAK");

    /* 4. Single unclosed quote breaking string literal */
    rasp_input_item_t in4[] = {
        {"POST", "name", "abc'", 4}
    };
    const char *sql4 = "SELECT * FROM rb_user WHERE name = 'abc'' AND status = 1";
    /* Note: 'abc'' AND status = 1 is an unclosed string because '' is escaped quote! */
    rasp_detect_sql(sql4, strlen(sql4), in4, 1, &cfg, g_tok_buf, RASP_TOK_SCRATCH_CAP, &res);
    ASSERT_TRUE(res.matched == 1);
    ASSERT_TRUE(res.is_block_level == 1);
}

static void test_detector_rule_b(void) {
    rasp_detect_config_t cfg = default_cfg();
    rasp_detect_result_t res;

    /* 1. Stacked query (no external input -> Yar RPC / second-order) */
    const char *s1 = "SELECT * FROM rb_user WHERE id = 1; DROP TABLE rb_user";
    rasp_detect_sql(s1, strlen(s1), NULL, 0, &cfg, g_tok_buf, RASP_TOK_SCRATCH_CAP, &res);
    ASSERT_TRUE(res.matched == 1 && res.is_block_level == 1);
    ASSERT_STR_EQ(res.rule_id, "SQLI_STACKED_QUERY");

    /* Trailing semicolon alone is valid SQL, NOT stacked query */
    const char *s1_ok = "SELECT * FROM rb_user WHERE id = 1;";
    rasp_detect_sql(s1_ok, strlen(s1_ok), NULL, 0, &cfg, g_tok_buf, RASP_TOK_SCRATCH_CAP, &res);
    ASSERT_TRUE(res.matched == 0);

    /* 2. Dangerous functions (MySQL & PgSQL) */
    const char *s2 = "SELECT * FROM rb_user WHERE id = 1 AND PG_SLEEP(5) IS NULL";
    rasp_detect_sql(s2, strlen(s2), NULL, 0, &cfg, g_tok_buf, RASP_TOK_SCRATCH_CAP, &res);
    ASSERT_TRUE(res.matched == 1 && res.is_block_level == 1);
    ASSERT_STR_EQ(res.rule_id, "SQLI_DANGEROUS_FUNC");

    const char *s2b = "SELECT * FROM rb_user WHERE id = 1 AND UPDATEXML(1,CONCAT(0x7e,VERSION()),1)";
    rasp_detect_sql(s2b, strlen(s2b), NULL, 0, &cfg, g_tok_buf, RASP_TOK_SCRATCH_CAP, &res);
    ASSERT_TRUE(res.matched == 1 && res.is_block_level == 1);
    ASSERT_STR_EQ(res.rule_id, "SQLI_DANGEROUS_FUNC");

    /* 3. File I/O (MySQL OUTFILE & PgSQL COPY TO PROGRAM) */
    const char *s3 = "SELECT '<?php system($_GET[1]);?>' INTO OUTFILE '/var/www/shell.php'";
    rasp_detect_sql(s3, strlen(s3), NULL, 0, &cfg, g_tok_buf, RASP_TOK_SCRATCH_CAP, &res);
    ASSERT_TRUE(res.matched == 1 && res.is_block_level == 1);
    ASSERT_STR_EQ(res.rule_id, "SQLI_FILE_IO");

    const char *s3b = "COPY users TO PROGRAM 'id > /tmp/pwn'";
    rasp_detect_sql(s3b, strlen(s3b), NULL, 0, &cfg, g_tok_buf, RASP_TOK_SCRATCH_CAP, &res);
    ASSERT_TRUE(res.matched == 1 && res.is_block_level == 1);
    ASSERT_STR_EQ(res.rule_id, "SQLI_FILE_IO");

    /* 4. Audit-only rules by default: UNION SELECT, COMMENT_TRUNC, SENSITIVE_META */
    const char *s4 = "SELECT id FROM t1 UNION ALL SELECT id FROM t2";
    rasp_detect_sql(s4, strlen(s4), NULL, 0, &cfg, g_tok_buf, RASP_TOK_SCRATCH_CAP, &res);
    ASSERT_TRUE(res.matched == 1 && res.is_block_level == 0);
    ASSERT_STR_EQ(res.rule_id, "SQLI_UNION_SELECT");

    const char *s5 = "SELECT * FROM rb_user WHERE id = 1 -- truncated";
    rasp_detect_sql(s5, strlen(s5), NULL, 0, &cfg, g_tok_buf, RASP_TOK_SCRATCH_CAP, &res);
    ASSERT_TRUE(res.matched == 1 && res.is_block_level == 0);
    ASSERT_STR_EQ(res.rule_id, "SQLI_COMMENT_TRUNC");

    const char *s6 = "SELECT table_name FROM information_schema.tables";
    rasp_detect_sql(s6, strlen(s6), NULL, 0, &cfg, g_tok_buf, RASP_TOK_SCRATCH_CAP, &res);
    ASSERT_TRUE(res.matched == 1 && res.is_block_level == 0);
    ASSERT_STR_EQ(res.rule_id, "SQLI_SENSITIVE_META");

    /* 5. Block-level rule takes precedence over audit-level rule */
    const char *s7 = "SELECT * FROM rb_user WHERE id = 1 AND SLEEP(5) -- comment";
    rasp_detect_sql(s7, strlen(s7), NULL, 0, &cfg, g_tok_buf, RASP_TOK_SCRATCH_CAP, &res);
    ASSERT_TRUE(res.matched == 1 && res.is_block_level == 1);
    ASSERT_STR_EQ(res.rule_id, "SQLI_DANGEROUS_FUNC");

    /* 6. Oversized SQL tail injection detection */
    size_t big_len = 70000;
    char *big = (char *)malloc(big_len + 64);
    ASSERT_TRUE(big != NULL);
    memcpy(big, "INSERT INTO t VALUES ", 21);
    memset(big + 21, ' ', big_len - 21);
    strcpy(big + big_len, "(1); DROP TABLE t");
    rasp_detect_sql(big, strlen(big), NULL, 0, &cfg, g_tok_buf, RASP_TOK_SCRATCH_CAP, &res);
    ASSERT_TRUE(res.matched == 1 && res.is_block_level == 1);
    ASSERT_STR_EQ(res.rule_id, "SQLI_STACKED_QUERY");
    free(big);

    /* 7. Dense SQL (<64KB, >4096 tokens) with tail injection past token #4096 */
    char *dense = (char *)malloc(32768);
    ASSERT_TRUE(dense != NULL);
    size_t pos = (size_t)snprintf(dense, 32768, "SELECT * FROM t WHERE id IN (");
    for (int i = 0; i < 2500; i++) {
        pos += (size_t)snprintf(dense + pos, 32768 - pos, "%s%d", i ? "," : "", i);
    }
    pos += (size_t)snprintf(dense + pos, 32768 - pos, ") OR SLEEP(5)");
    ASSERT_TRUE(pos < 65536);
    rasp_detect_sql(dense, pos, NULL, 0, &cfg, g_tok_buf, RASP_TOK_SCRATCH_CAP, &res);
    ASSERT_TRUE(res.matched == 1 && res.is_block_level == 1);
    ASSERT_STR_EQ(res.rule_id, "SQLI_DANGEROUS_FUNC");
    free(dense);
}

/* ==================== 4. Whitelist & Logger Tests ==================== */

static void test_whitelist_and_logger(void) {
    /* Optional whitelist: empty & missing file must never error */
    rasp_whitelist_t wl;
    rasp_whitelist_init(&wl);
    rasp_whitelist_maybe_reload(&wl, "", 30);
    ASSERT_TRUE(wl.count == 0);
    rasp_whitelist_maybe_reload(&wl, "/tmp/definitely_missing_rasp_wl_12345.conf", 30);
    ASSERT_TRUE(wl.count == 0);

    /* Create temporary whitelist file */
    const char *wl_path = "/tmp/test_sql_rasp_wl.conf";
    FILE *fp = fopen(wl_path, "w");
    ASSERT_TRUE(fp != NULL);
    fprintf(fp, "# comment\n");
    fprintf(fp, "file:/code/mainsite/Stat.php:218:SQLI_UNION_SELECT\n");
    fprintf(fp, "uri:/internal/bi/export:*\n");
    fprintf(fp, "sql_prefix:SELECT COLUMN_NAME FROM information_schema:SQLI_SENSITIVE_META\n");
    fclose(fp);

    rasp_whitelist_maybe_reload(&wl, wl_path, 1);
    ASSERT_TRUE(wl.count == 3);
    ASSERT_TRUE(rasp_whitelist_match_uri(&wl, "/internal/bi/export/csv", NULL) == 1);
    ASSERT_TRUE(rasp_whitelist_match_uri(&wl, "/api/public", NULL) == 0);

    const char *frames[] = {"/code/mainsite/Stat.php:218", "/code/mainsite/index.php:10"};
    ASSERT_TRUE(rasp_whitelist_match_stack(&wl, frames, 2, "SQLI_UNION_SELECT") == 1);
    ASSERT_TRUE(rasp_whitelist_match_stack(&wl, frames, 2, "SQLI_STACKED_QUERY") == 0);

    const char *meta_sql = "  SELECT COLUMN_NAME FROM information_schema.COLUMNS";
    ASSERT_TRUE(rasp_whitelist_match_sql(&wl, meta_sql, strlen(meta_sql), "SQLI_SENSITIVE_META") == 1);
    ASSERT_TRUE(rasp_whitelist_match_sql(&wl, meta_sql, strlen(meta_sql), "SQLI_FILE_IO") == 0);

    unlink(wl_path);
    rasp_whitelist_free(&wl);

    /* Rate limiter */
    rasp_ratelimiter_t rl;
    rasp_ratelimiter_init(&rl);
    ASSERT_TRUE(rasp_ratelimiter_allow(&rl, "a.php:10", "RULE1", 2, 1000) == 1);
    ASSERT_TRUE(rasp_ratelimiter_allow(&rl, "a.php:10", "RULE1", 2, 1001) == 1);
    ASSERT_TRUE(rasp_ratelimiter_allow(&rl, "a.php:10", "RULE1", 2, 1002) == 0);
    ASSERT_TRUE(rasp_ratelimiter_allow(&rl, "a.php:10", "RULE1", 2, 1061) == 1); /* new window */

    /* Logger: file output */
    const char *log_path = "/tmp/test_sql_rasp_out.log";
    unlink(log_path);
    rasp_input_item_t mp = {"POST", "bus_id", "123 OR SLEEP(5)", 15};
    rasp_log_event_t ev;
    memset(&ev, 0, sizeof(ev));
    ev.service_name  = "test-svc";
    ev.mode_str      = "block";
    ev.action_str    = "blocked";
    ev.rule_id       = "RASP_SQLI_TOKEN_BREAK";
    ev.driver        = "PDO::prepare";
    ev.uri           = "/api/test";
    ev.method        = "POST";
    ev.client_ip     = "127.0.0.1";
    ev.matched_input = &mp;
    ev.sql           = "SELECT * FROM t WHERE bus_id=123 OR SLEEP(5)";
    ev.sql_len       = strlen(ev.sql);
    ev.stack_frames  = frames;
    ev.stack_count   = 2;

    rasp_log_emit(log_path, &ev);
    FILE *lfp = fopen(log_path, "r");
    ASSERT_TRUE(lfp != NULL);
    char lbuf[4096];
    ASSERT_TRUE(fgets(lbuf, sizeof(lbuf), lfp) != NULL);
    fclose(lfp);
    ASSERT_TRUE(strstr(lbuf, "\"service\":\"test-svc\"") != NULL);
    ASSERT_TRUE(strstr(lbuf, "\"rule\":\"RASP_SQLI_TOKEN_BREAK\"") != NULL);
    ASSERT_TRUE(strstr(lbuf, "\"bus_id\"") != NULL);
    ASSERT_TRUE(strstr(lbuf, "/code/mainsite/Stat.php:218") != NULL);
    unlink(log_path);

    /* Logger: empty or unwritable path must silently fall back to stderr (redirect stderr to pipe to verify) */
    int pipefd[2];
    ASSERT_TRUE(pipe(pipefd) == 0);
    int saved_stderr = dup(STDERR_FILENO);
    ASSERT_TRUE(saved_stderr >= 0);
    dup2(pipefd[1], STDERR_FILENO);
    close(pipefd[1]);

    rasp_log_emit("", &ev);
    rasp_log_emit("/nonexistent_dir_rasp_999/out.log", &ev);

    dup2(saved_stderr, STDERR_FILENO);
    close(saved_stderr);

    char err_buf[8192];
    ssize_t en = read(pipefd[0], err_buf, sizeof(err_buf) - 1);
    close(pipefd[0]);
    ASSERT_TRUE(en > 0);
    err_buf[en] = '\0';
    /* Both calls fell back to stderr cleanly */
    char *first = strstr(err_buf, "\"rule\":\"RASP_SQLI_TOKEN_BREAK\"");
    ASSERT_TRUE(first != NULL);
    ASSERT_TRUE(strstr(first + 1, "\"rule\":\"RASP_SQLI_TOKEN_BREAK\"") != NULL);
}

int main(void) {
    test_json_module();
    test_tokenizer();
    test_detector_zero_fp();
    test_detector_rule_a();
    test_detector_rule_b();
    test_whitelist_and_logger();

    printf("ALL C UNIT TESTS PASSED (%d assertions)\n", g_passed);
    return 0;
}
