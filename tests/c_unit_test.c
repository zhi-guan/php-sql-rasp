#include <stdio.h>
#include <stdarg.h>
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

/* Never returns NULL */
static void *xmalloc(size_t n) {
    void *p = malloc(n);
    if (!p) {
        abort();
    }
    return p;
}

/* Write a short formatted piece at dst and return its length */
static size_t appendf(char *dst, const char *fmt, ...) {
    char piece[256];
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(piece, sizeof(piece), fmt, ap);
    va_end(ap);
    ASSERT_TRUE(n >= 0 && (size_t)n < sizeof(piece));
    memcpy(dst, piece, (size_t)n + 1);
    g_passed--; /* A helper, not a test assertion */
    return (size_t)n;
}

/* ==================== 1. JSON Extractor & Escaper Tests ==================== */

typedef struct {
    char keys[32][64];
    char vals[32][256];
    int  count;
} json_collect_t;

static int test_json_cb(const char *k, size_t klen, const char *v, size_t vlen, void *ctx) {
    json_collect_t *c = (json_collect_t *)ctx;
    if (c->count < 32) {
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

/* The extractors decode in place: run them on a heap copy (exact size, so ASan sees overruns) */
static rasp_json_status_t extract_all_copy(const char *json, size_t len, rasp_json_leaf_cb leaf_cb, rasp_json_leaf_cb key_cb, void *ctx) {
    char *copy = (char *)xmalloc(len ? len : 1);
    memcpy(copy, json, len);
    rasp_json_status_t ok = rasp_json_extract_all(copy, len, leaf_cb, key_cb, ctx);
    free(copy);
    return ok;
}

static int count_long_cb(const char *k, size_t klen, const char *v, size_t vlen, void *ctx) {
    (void)k; (void)klen; (void)v;
    *(size_t *)ctx = vlen;
    return 0;
}

static void test_json_module(void) {
    const char *payload = "{\"user\":{\"name\":\"O\\u0027Reilly\",\"search\":\"' OR 1=1 -- \"},\"tags\":[\"a\",\"b\\nc\"],\"num\":42}";
    json_collect_t col;
    memset(&col, 0, sizeof(col));
    extract_all_copy(payload, strlen(payload), test_json_cb, NULL, &col);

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
    extract_all_copy(bad, strlen(bad), test_json_cb, NULL, &col);
    ASSERT_TRUE(col.count == 0);

    /* Deeply nested valid JSON (200 levels > old 32 limit, matches PHP json_decode 512) */
    char deep_json[4096];
    size_t dpos = 0;
    for (int i = 0; i < 200; i++) {
        dpos += (size_t)snprintf(deep_json + dpos, sizeof(deep_json) - dpos, "{\"a\":");
    }
    dpos += (size_t)snprintf(deep_json + dpos, sizeof(deep_json) - dpos, "\"' OR 1=1 -- \"");
    for (int i = 0; i < 200; i++) {
        deep_json[dpos++] = '}';
    }
    deep_json[dpos] = '\0';
    memset(&col, 0, sizeof(col));
    extract_all_copy(deep_json, dpos, test_json_cb, NULL, &col);
    ASSERT_TRUE(col.count == 1);
    ASSERT_STR_EQ(col.vals[0], "' OR 1=1 -- ");

    /* Emoji UTF-16 surrogate pair decoding (\uD83D\uDE00 -> 4-byte UTF-8 F0 9F 98 80) */
    const char *emoji_json = "{\"q\":\"\\uD83D\\uDE00' OR 1=1 -- \"}";
    memset(&col, 0, sizeof(col));
    extract_all_copy(emoji_json, strlen(emoji_json), test_json_cb, NULL, &col);
    ASSERT_TRUE(col.count == 1);
    ASSERT_STR_EQ(col.vals[0], "\xF0\x9F\x98\x80' OR 1=1 -- ");

    /* JSON object key extraction (catches SQLi in keys) */
    const char *key_sqli_json = "{\"filter\":{\"id=1 OR 1=1 -- \":\"ok\"}}";
    json_collect_t kcol;
    memset(&kcol, 0, sizeof(kcol));
    extract_all_copy(key_sqli_json, strlen(key_sqli_json), NULL, test_json_cb, &kcol);
    ASSERT_TRUE(kcol.count == 2);
    ASSERT_STR_EQ(kcol.vals[1], "id=1 OR 1=1 -- ");

    /* Strings longer than any internal buffer are reported in full, escapes included */
    char *long_json = (char *)xmalloc(20064);
    size_t lp = (size_t)snprintf(long_json, 64, "{\"id\":\"1 OR 1=1 \\u002f*");
    memset(long_json + lp, 'a', 20000);
    lp += 20000;
    lp += (size_t)snprintf(long_json + lp, 16, "*\\/\"}");
    size_t long_seen = 0;
    ASSERT_TRUE(extract_all_copy(long_json, lp, count_long_cb, NULL, &long_seen) == RASP_JSON_COMPLETE);
    ASSERT_TRUE(long_seen == strlen("1 OR 1=1 /*") + 20000 + 2);
    free(long_json);

    /* The return value tells real JSON from form bodies that merely look like it */
    memset(&kcol, 0, sizeof(kcol));
    ASSERT_TRUE(extract_all_copy(" {\"a\":[1,-2.5e3,true,null]} ", 28, test_json_cb, NULL, &kcol) == RASP_JSON_COMPLETE);
    ASSERT_TRUE(extract_all_copy("{&id=1+OR+1%3D1", 15, test_json_cb, NULL, &kcol) == RASP_JSON_INVALID);
    ASSERT_TRUE(extract_all_copy("[&id=1+OR+1%3D1&x=]", 19, test_json_cb, NULL, &kcol) == RASP_JSON_INVALID);
    /* Every proper prefix of a document is "cut", never "not JSON" */
    const char *doc = "{\"a\\u00e9\": [\"x\\n\", true, false, null, -1.5], \"b\": {}}";
    for (size_t cut = 1; cut < strlen(doc); cut++) {
        ASSERT_TRUE(extract_all_copy(doc, cut, test_json_cb, NULL, &kcol) == RASP_JSON_CUT);
    }
    ASSERT_TRUE(extract_all_copy(doc, strlen(doc), test_json_cb, NULL, &kcol) == RASP_JSON_COMPLETE);
    memset(&kcol, 0, sizeof(kcol));
    ASSERT_TRUE(extract_all_copy("\"\\u0027 OR 1=1\"", 15, test_json_cb, NULL, &kcol) == RASP_JSON_COMPLETE);
    ASSERT_STR_EQ(kcol.vals[0], "' OR 1=1");
    ASSERT_TRUE(extract_all_copy("{}&id=1", 7, test_json_cb, NULL, &kcol) == RASP_JSON_INVALID);

    /* JSON escaping (zero-alloc fixed buffer + bounded) */
    char esc_storage[64];
    rasp_fbuf_t b;
    rasp_fbuf_init(&b, esc_storage, sizeof(esc_storage));
    rasp_fbuf_append_json_escaped(&b, "a\"b\\c\n\x01", 7);
    ASSERT_STR_EQ(b.data, "\"a\\\"b\\\\c\\n\\u0001\"");

    rasp_fbuf_init(&b, esc_storage, sizeof(esc_storage));
    rasp_fbuf_append_json_escaped_bounded(&b, "abcdefghij", 10, 4);
    ASSERT_STR_EQ(b.data, "\"abcd\"");

    /* Invalid UTF-8 must not swallow the quote or newline that follows it */
    rasp_fbuf_init(&b, esc_storage, sizeof(esc_storage));
    rasp_fbuf_append_json_escaped(&b, "\xC3\"\xE0\n\xE4\xBD\xA0\xF0\x9F", 9);
    ASSERT_STR_EQ(b.data, "\"\\ufffd\\\"\\ufffd\\n\xE4\xBD\xA0\\ufffd\\ufffd\"");
}

/* ==================== 2. Tokenizer Tests ==================== */

static rasp_token_t g_tok_buf[RASP_TOK_SCRATCH_CAP];

static void test_tokenizer(void) {
    rasp_token_list_t tl;

    /* MySQL escaped quote & backslash before closing quote */
    rasp_token_list_attach(&tl, g_tok_buf, RASP_TOK_SCRATCH_CAP);
    const char *s1 = "SELECT `id` FROM `users` WHERE name = 'abc\\\\' AND note = 'it''s ok' /* trace=1 */";
    rasp_tokenize_sql_dialect(s1, strlen(s1), RASP_DIALECT_MYSQL, &tl);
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
    rasp_tokenize_sql_dialect(s2, strlen(s2), RASP_DIALECT_PGSQL, &tl);
    int found_semi = 0;
    for (size_t i = 0; i < tl.count; i++) {
        if (tl.items[i].type == RASP_TOK_SEMI) found_semi = 1;
    }
    ASSERT_TRUE(found_semi == 0); /* semicolon inside $$...$$ is part of string literal */

    /* MySQL inline executable comment must tokenize interior tokens too! */
    rasp_token_list_attach(&tl, g_tok_buf, RASP_TOK_SCRATCH_CAP);
    const char *s3 = "SELECT * FROM t WHERE id = 1 /*!50000UNION SELECT 1,2*/";
    rasp_tokenize_sql_dialect(s3, strlen(s3), RASP_DIALECT_MYSQL, &tl);
    int found_inline = 0, found_union = 0, found_select = 0;
    for (size_t i = 0; i < tl.count; i++) {
        if (tl.items[i].type == RASP_TOK_COMMENT_INLINE) found_inline = 1;
        if (tl.items[i].type == RASP_TOK_WORD && rasp_tok_equals_ci(s3, &tl.items[i], "union")) found_union = 1;
        if (tl.items[i].type == RASP_TOK_WORD && rasp_tok_equals_ci(s3, &tl.items[i], "select") && i > 0) found_select = 1;
    }
    ASSERT_TRUE(found_inline == 1);
    ASSERT_TRUE(found_union == 1);
    ASSERT_TRUE(found_select == 1);

    /* PgSQL #>> JSON operator must NOT be treated as a MySQL '#' comment */
    rasp_token_list_attach(&tl, g_tok_buf, RASP_TOK_SCRATCH_CAP);
    const char *s4 = "SELECT * FROM gym WHERE extra #>> '{a,b}' = 'ok'";
    rasp_tokenize_sql(s4, strlen(s4), &tl);
    int found_line_comment = 0, found_op_hash = 0;
    for (size_t i = 0; i < tl.count; i++) {
        if (tl.items[i].type == RASP_TOK_COMMENT_LINE) found_line_comment = 1;
        if (tl.items[i].type == RASP_TOK_OP && tl.items[i].len == 3 &&
            memcmp(s4 + tl.items[i].start, "#>>", 3) == 0) {
            found_op_hash = 1;
        }
    }
    ASSERT_TRUE(found_line_comment == 0);
    ASSERT_TRUE(found_op_hash == 1);
}

static rasp_input_index_t g_index;

/* Index the inputs on the fly (tests use small ad-hoc arrays) */
static void detect(const char *sql, size_t len, rasp_input_item_t *in, size_t n, const rasp_detect_config_t *cfg, rasp_detect_result_t *res) {
    rasp_input_index_build(&g_index, in, n);
    rasp_detect_sql(sql, len, &g_index, cfg, g_tok_buf, RASP_TOK_SCRATCH_CAP, res);
}

/* ==================== 3. Detector Tests (Zero FP + True Positives) ==================== */

static rasp_detect_config_t default_cfg(void) {
    rasp_detect_config_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.rule_a_enabled    = 1;
    cfg.rule_b_block_mask = RASP_RULE_B_DEFAULT_BLOCK;
    cfg.rule_b_audit_mask = RASP_RULE_B_DEFAULT_AUDIT;
    cfg.dialect           = RASP_DIALECT_AUTO;
    return cfg;
}

static void test_detector_zero_fp(void) {
    rasp_detect_config_t cfg = default_cfg();
    rasp_detect_result_t res;

    /* 1. Safe parameterized query with hostile input */
    rasp_input_item_t hostile[] = {
        {"POST", "search", "' OR 1=1 UNION SELECT SLEEP(5) -- ", 34, 0}
    };
    const char *safe_prep = "SELECT * FROM rb_gym WHERE title = ? AND address = ?";
    detect(safe_prep, strlen(safe_prep), hostile, 1, &cfg, &res);
    ASSERT_TRUE(res.matched == 0);

    /* 2. Legitimate string literal with space inside single quotes */
    rasp_input_item_t space_in[] = {
        {"GET", "search", "hello world", 11, 0}
    };
    const char *safe_like = "SELECT * FROM rb_gym WHERE title LIKE '%hello world%'";
    detect(safe_like, strlen(safe_like), space_in, 1, &cfg, &res);
    ASSERT_TRUE(res.matched == 0);

    /* 3. Legacy IN (1,2,3) comma-separated numeric list must NOT false-positive */
    ASSERT_TRUE(rasp_input_is_suspicious("1,2,3", 5) == 0);
    ASSERT_TRUE(rasp_input_is_suspicious("1, 2, 3", 7) == 0);
    rasp_input_item_t id_list[] = {
        {"GET", "ids", "1,2,3", 5, 0}
    };
    const char *safe_in = "SELECT * FROM rb_course WHERE id IN (1,2,3) AND deleted = 0";
    detect(safe_in, strlen(safe_in), id_list, 1, &cfg, &res);
    ASSERT_TRUE(res.matched == 0);

    /* 4. Hostile keywords safely inside string literal (no Rule A break) */
    const char *safe_literal = "INSERT INTO rb_log (msg) VALUES ('user typed SLEEP(5); DROP TABLE x -- ')";
    detect(safe_literal, strlen(safe_literal), NULL, 0, &cfg, &res);
    ASSERT_TRUE(res.matched == 0);

    /* 5. Normal DBA block comment */
    const char *safe_comment = "/* trace_id=abc123 */ SELECT id, name FROM rb_user WHERE id = 100";
    detect(safe_comment, strlen(safe_comment), NULL, 0, &cfg, &res);
    ASSERT_TRUE(res.matched == 0);

    /* 6. Fast path boilerplate */
    const char *fp_sql = "SET NAMES utf8mb4";
    ASSERT_TRUE(rasp_sql_fast_skip(fp_sql, strlen(fp_sql)) == 1);
    const char *fp_show = "SHOW FULL COLUMNS FROM rb_user";
    ASSERT_TRUE(rasp_sql_fast_skip(fp_show, strlen(fp_show)) == 1);
    ASSERT_TRUE(rasp_sql_fast_skip("BEGIN", 5) == 1);
    ASSERT_TRUE(rasp_sql_fast_skip("BEGIN; DROP TABLE x", 19) == 0);
    ASSERT_TRUE(rasp_sql_fast_skip("COMMIT;", 7) == 1);
    ASSERT_TRUE(rasp_sql_fast_skip("START TRANSACTION", 17) == 1);

    /* 7. PgSQL JSONB #>>, #>, #- operators must NOT false-positive */
    const char *pg_json = "SELECT id FROM rb_gym WHERE meta #>> '{city,code}' = 'sh' AND meta #> '{tags}' IS NOT NULL AND meta #- '{old}' IS NOT NULL";
    detect(pg_json, strlen(pg_json), NULL, 0, &cfg, &res);
    ASSERT_TRUE(res.matched == 0);

    /* 8. MySQL backslash-escaped quote inside string literal must NOT false-positive in MYSQL dialect */
    rasp_detect_config_t mysql_cfg = default_cfg();
    mysql_cfg.dialect = RASP_DIALECT_MYSQL;
    const char *mysql_bs = "INSERT INTO rb_note (msg) VALUES ('don\\'t; SLEEP(5) -- ok')";
    detect(mysql_bs, strlen(mysql_bs), NULL, 0, &mysql_cfg, &res);
    ASSERT_TRUE(res.matched == 0);

    /* 9. PgSQL E'...' escape string literal must NOT false-positive in PGSQL dialect */
    rasp_detect_config_t pg_cfg = default_cfg();
    pg_cfg.dialect = RASP_DIALECT_PGSQL;
    const char *pg_esc = "INSERT INTO rb_note (msg) VALUES (E'don\\'t; SLEEP(5) -- ok')";
    detect(pg_esc, strlen(pg_esc), NULL, 0, &pg_cfg, &res);
    ASSERT_TRUE(res.matched == 0);

    /* 10. Oversized (>64KB) legitimate INSERT with huge text containing ; -- SLEEP(5) must NOT false-positive! */
    size_t body_len = 80000;
    char *big_ok = (char *)xmalloc(body_len + 256);
    size_t off = (size_t)snprintf(big_ok, 128, "INSERT INTO articles (body) VALUES ('");
    /* Put hostile-looking text near both head (byte 100) and tail (byte 79500) INSIDE the string literal */
    const char *chunk = "normal article text; SLEEP(5); -- not sql; /* comment */ ";
    size_t clen = strlen(chunk);
    while (off + clen < body_len) {
        memcpy(big_ok + off, chunk, clen);
        off += clen;
    }
    memcpy(big_ok + off, "')", 3);
    off += 2;
    rasp_input_item_t article_in[] = {
        {"POST", "body", "normal article text; SLEEP(5);", 30, 0}
    };
    detect(big_ok, off, article_in, 1, &cfg, &res);
    ASSERT_TRUE(res.matched == 0);
    free(big_ok);

    /* 11. Oversized (>64KB) legitimate multi-row batch INSERT must NOT false-positive! */
    size_t batch_cap = 100000;
    char *batch = (char *)xmalloc(batch_cap);
    size_t bpos = (size_t)snprintf(batch, batch_cap, "INSERT INTO t (id, txt) VALUES ");
    for (int i = 0; i < 3200 && bpos + 64 < batch_cap; i++) {
        bpos += (size_t)snprintf(batch + bpos, batch_cap - bpos, "%s(%d,'row %d; -- text')", i ? "," : "", i, i);
    }
    ASSERT_TRUE(bpos > 65536);
    detect(batch, bpos, NULL, 0, &cfg, &res);
    ASSERT_TRUE(res.matched == 0);
    free(batch);
}

static void test_detector_rule_a(void) {
    rasp_detect_config_t cfg = default_cfg();
    rasp_detect_result_t res;

    /* 1. Numeric concatenation (real pattern from member/AdCourse.php) */
    rasp_input_item_t in1[] = {
        {"POST", "bus_id", "123 OR SLEEP(5)", 15, 0}
    };
    const char *sql1 = "SELECT sub_mch_id FROM rb_ad_pay_conf WHERE ( bus_id=123 OR SLEEP(5) and deleted=0 )";
    detect(sql1, strlen(sql1), in1, 1, &cfg, &res);
    ASSERT_TRUE(res.matched == 1);
    ASSERT_TRUE(res.is_block_level == 1);
    ASSERT_STR_EQ(res.rule_id, "RASP_SQLI_TOKEN_BREAK");
    ASSERT_TRUE(res.matched_input == &in1[0]);

    /* 2. PgSQL regex concatenation (real pattern from cmember/GymService.php) */
    rasp_input_item_t in2[] = {
        {"GET", "search", "a' OR 1=1 -- ", 13, 0}
    };
    const char *sql2 = "SELECT * FROM gym WHERE title ~ 'a' OR 1=1 -- ' OR address ~ 'a' OR 1=1 -- '";
    detect(sql2, strlen(sql2), in2, 1, &cfg, &res);
    ASSERT_TRUE(res.matched == 1);
    ASSERT_TRUE(res.is_block_level == 1);
    ASSERT_STR_EQ(res.rule_id, "RASP_SQLI_TOKEN_BREAK");

    /* 3. Attacking IN ($ids) with closing paren + OR */
    ASSERT_TRUE(rasp_input_is_suspicious("1,2) OR 1=1 -- ", 15) == 1);
    rasp_input_item_t in3[] = {
        {"GET", "ids", "1,2) OR 1=1 -- ", 15, 0}
    };
    const char *sql3 = "SELECT * FROM rb_course WHERE id IN (1,2) OR 1=1 -- )";
    detect(sql3, strlen(sql3), in3, 1, &cfg, &res);
    ASSERT_TRUE(res.matched == 1);
    ASSERT_TRUE(res.is_block_level == 1);
    ASSERT_STR_EQ(res.rule_id, "RASP_SQLI_TOKEN_BREAK");

    /* 4. Single unclosed quote breaking string literal */
    rasp_input_item_t in4[] = {
        {"POST", "name", "abc'", 4, 0}
    };
    const char *sql4 = "SELECT * FROM rb_user WHERE name = 'abc'' AND status = 1";
    detect(sql4, strlen(sql4), in4, 1, &cfg, &res);
    ASSERT_TRUE(res.matched == 1);
    ASSERT_TRUE(res.is_block_level == 1);

    /* 5. %0b (\v) and %0c (\f) whitespace bypass */
    ASSERT_TRUE(rasp_input_is_suspicious("1\vOR\v1", 6) == 1);
    ASSERT_TRUE(rasp_input_is_suspicious("1\fOR\f1", 6) == 1);
    rasp_input_item_t in5[] = {
        {"GET", "id", "1\vOR\v1", 6, 0}
    };
    const char *sql5 = "SELECT * FROM rb_user WHERE id = 1\vOR\v1";
    detect(sql5, strlen(sql5), in5, 1, &cfg, &res);
    ASSERT_TRUE(res.matched == 1 && res.is_block_level == 1);
    ASSERT_STR_EQ(res.rule_id, "RASP_SQLI_TOKEN_BREAK");

    /* 6. Rule A direct hit on normal block comment token outside quotes */
    rasp_input_item_t in6[] = {
        {"GET", "col", "/*x*/", 5, 0}
    };
    const char *sql6 = "SELECT * FROM rb_user WHERE id = 1/*x*/";
    detect(sql6, strlen(sql6), in6, 1, &cfg, &res);
    ASSERT_TRUE(res.matched == 1 && res.is_block_level == 1);
    ASSERT_STR_EQ(res.rule_id, "RASP_SQLI_TOKEN_BREAK");

    /* Block comment text inside a string literal must NOT false-positive! */
    const char *sql6_safe = "SELECT * FROM rb_user WHERE note = '/*x*/'";
    detect(sql6_safe, strlen(sql6_safe), in6, 1, &cfg, &res);
    ASSERT_TRUE(res.matched == 0);

    /* 7. PgSQL backslash bypass (\' closes string in standard_conforming_strings) */
    rasp_input_item_t in7[] = {
        {"GET", "search", "\\' OR 1=1 -- ", 13, 0}
    };
    const char *sql7 = "SELECT * FROM gym WHERE title ~ '\\' OR 1=1 -- '";
    detect(sql7, strlen(sql7), in7, 1, &cfg, &res);
    ASSERT_TRUE(res.matched == 1 && res.is_block_level == 1);
    ASSERT_STR_EQ(res.rule_id, "RASP_SQLI_TOKEN_BREAK");

    rasp_detect_config_t pg_cfg = default_cfg();
    pg_cfg.dialect = RASP_DIALECT_PGSQL;
    detect(sql7, strlen(sql7), in7, 1, &pg_cfg, &res);
    ASSERT_TRUE(res.matched == 1 && res.is_block_level == 1);
    ASSERT_STR_EQ(res.rule_id, "RASP_SQLI_TOKEN_BREAK");
}

static void test_detector_rule_b(void) {
    rasp_detect_config_t cfg = default_cfg();
    rasp_detect_result_t res;

    /* 1. Stacked query (no external input -> Yar RPC / second-order) */
    const char *s1 = "SELECT * FROM rb_user WHERE id = 1; DROP TABLE rb_user";
    detect(s1, strlen(s1), NULL, 0, &cfg, &res);
    ASSERT_TRUE(res.matched == 1 && res.is_block_level == 1);
    ASSERT_STR_EQ(res.rule_id, "SQLI_STACKED_QUERY");

    /* Trailing semicolon alone is valid SQL, NOT stacked query */
    const char *s1_ok = "SELECT * FROM rb_user WHERE id = 1;";
    detect(s1_ok, strlen(s1_ok), NULL, 0, &cfg, &res);
    ASSERT_TRUE(res.matched == 0);

    /* 2. Dangerous functions (MySQL & PgSQL) */
    const char *s2 = "SELECT * FROM rb_user WHERE id = 1 AND PG_SLEEP(5) IS NULL";
    detect(s2, strlen(s2), NULL, 0, &cfg, &res);
    ASSERT_TRUE(res.matched == 1 && res.is_block_level == 1);
    ASSERT_STR_EQ(res.rule_id, "SQLI_DANGEROUS_FUNC");

    const char *s2b = "SELECT * FROM rb_user WHERE id = 1 AND UPDATEXML(1,CONCAT(0x7e,VERSION()),1)";
    detect(s2b, strlen(s2b), NULL, 0, &cfg, &res);
    ASSERT_TRUE(res.matched == 1 && res.is_block_level == 1);
    ASSERT_STR_EQ(res.rule_id, "SQLI_DANGEROUS_FUNC");

    /* Short 11-byte DO SLEEP(5) must NOT be skipped by fast path */
    const char *s2c = "DO SLEEP(5)";
    detect(s2c, strlen(s2c), NULL, 0, &cfg, &res);
    ASSERT_TRUE(res.matched == 1 && res.is_block_level == 1);
    ASSERT_STR_EQ(res.rule_id, "SQLI_DANGEROUS_FUNC");

    /* 3. File I/O (MySQL OUTFILE & PgSQL COPY TO/FROM PROGRAM) */
    const char *s3 = "SELECT '<?php system($_GET[1]);?>' INTO OUTFILE '/var/www/shell.php'";
    detect(s3, strlen(s3), NULL, 0, &cfg, &res);
    ASSERT_TRUE(res.matched == 1 && res.is_block_level == 1);
    ASSERT_STR_EQ(res.rule_id, "SQLI_FILE_IO");

    const char *s3b = "COPY users TO PROGRAM 'id > /tmp/pwn'";
    detect(s3b, strlen(s3b), NULL, 0, &cfg, &res);
    ASSERT_TRUE(res.matched == 1 && res.is_block_level == 1);
    ASSERT_STR_EQ(res.rule_id, "SQLI_FILE_IO");

    /* COPY ... FROM PROGRAM (PgSQL RCE) */
    const char *s3c = "COPY cmd_exec FROM PROGRAM 'id'";
    detect(s3c, strlen(s3c), NULL, 0, &cfg, &res);
    ASSERT_TRUE(res.matched == 1 && res.is_block_level == 1);
    ASSERT_STR_EQ(res.rule_id, "SQLI_FILE_IO");

    /* COPY with >20 column tokens before FROM PROGRAM */
    const char *s3d = "COPY t (c1,c2,c3,c4,c5,c6,c7,c8,c9,c10,c11,c12,c13,c14,c15) FROM PROGRAM 'whoami'";
    detect(s3d, strlen(s3d), NULL, 0, &cfg, &res);
    ASSERT_TRUE(res.matched == 1 && res.is_block_level == 1);
    ASSERT_STR_EQ(res.rule_id, "SQLI_FILE_IO");

    /* 4. MySQL executable inline comment MUST NOT downgrade block rules to audit! */
    const char *s_inl1 = "SELECT * FROM rb_user WHERE id = 1 /*!50000 AND SLEEP(5)*/";
    detect(s_inl1, strlen(s_inl1), NULL, 0, &cfg, &res);
    ASSERT_TRUE(res.matched == 1 && res.is_block_level == 1);
    ASSERT_STR_EQ(res.rule_id, "SQLI_DANGEROUS_FUNC");

    const char *s_inl2 = "SELECT * FROM rb_user WHERE id = 1 /*!50000; DROP TABLE rb_user*/";
    detect(s_inl2, strlen(s_inl2), NULL, 0, &cfg, &res);
    ASSERT_TRUE(res.matched == 1 && res.is_block_level == 1);
    ASSERT_STR_EQ(res.rule_id, "SQLI_STACKED_QUERY");

    const char *s_inl3 = "SELECT * FROM rb_user WHERE id = 1 /*!SLEEP*/(5)";
    detect(s_inl3, strlen(s_inl3), NULL, 0, &cfg, &res);
    ASSERT_TRUE(res.matched == 1 && res.is_block_level == 1);
    ASSERT_STR_EQ(res.rule_id, "SQLI_DANGEROUS_FUNC");

    /* 5. PgSQL backslash stacked query & nested block comment bypass */
    const char *s_pg_bs = "SELECT * FROM gym WHERE title ~ '\\'; DROP TABLE gym -- '";
    detect(s_pg_bs, strlen(s_pg_bs), NULL, 0, &cfg, &res);
    ASSERT_TRUE(res.matched == 1 && res.is_block_level == 1);
    ASSERT_STR_EQ(res.rule_id, "SQLI_STACKED_QUERY");

    const char *s_pg_nest = "SELECT 1 /* /* */ ' */ ; DROP TABLE users -- '";
    detect(s_pg_nest, strlen(s_pg_nest), NULL, 0, &cfg, &res);
    ASSERT_TRUE(res.matched == 1 && res.is_block_level == 1);
    ASSERT_STR_EQ(res.rule_id, "SQLI_STACKED_QUERY");

    /* Unclosed block comment triggers SQLI_COMMENT_TRUNC */
    const char *s_unclosed_blk = "SELECT * FROM rb_user WHERE id = 1 /*";
    detect(s_unclosed_blk, strlen(s_unclosed_blk), NULL, 0, &cfg, &res);
    ASSERT_TRUE(res.matched == 1 && res.is_block_level == 0);
    ASSERT_STR_EQ(res.rule_id, "SQLI_COMMENT_TRUNC");

    /* 6. SET / BEGIN / EXPLAIN / SHOW prefix bypasses MUST be detected! */
    const char *s_pre1 = "SET @a = SLEEP(5)";
    detect(s_pre1, strlen(s_pre1), NULL, 0, &cfg, &res);
    ASSERT_TRUE(res.matched == 1 && res.is_block_level == 1);
    ASSERT_STR_EQ(res.rule_id, "SQLI_DANGEROUS_FUNC");

    const char *s_pre2 = "SET NAMES utf8; DROP TABLE rb_user";
    detect(s_pre2, strlen(s_pre2), NULL, 0, &cfg, &res);
    ASSERT_TRUE(res.matched == 1 && res.is_block_level == 1);
    ASSERT_STR_EQ(res.rule_id, "SQLI_STACKED_QUERY");

    const char *s_pre3 = "BEGIN; DROP TABLE rb_user";
    detect(s_pre3, strlen(s_pre3), NULL, 0, &cfg, &res);
    ASSERT_TRUE(res.matched == 1 && res.is_block_level == 1);
    ASSERT_STR_EQ(res.rule_id, "SQLI_STACKED_QUERY");

    const char *s_pre4 = "EXPLAIN ANALYZE SELECT pg_sleep(5)";
    detect(s_pre4, strlen(s_pre4), NULL, 0, &cfg, &res);
    ASSERT_TRUE(res.matched == 1 && res.is_block_level == 1);
    ASSERT_STR_EQ(res.rule_id, "SQLI_DANGEROUS_FUNC");

    const char *s_pre5 = "SHOW TABLES WHERE Tables_in_db = '' OR SLEEP(5)";
    detect(s_pre5, strlen(s_pre5), NULL, 0, &cfg, &res);
    ASSERT_TRUE(res.matched == 1 && res.is_block_level == 1);
    ASSERT_STR_EQ(res.rule_id, "SQLI_DANGEROUS_FUNC");

    /* 7. Audit-only rules by default: UNION SELECT, COMMENT_TRUNC, SENSITIVE_META */
    const char *s4 = "SELECT id FROM t1 UNION ALL SELECT id FROM t2";
    detect(s4, strlen(s4), NULL, 0, &cfg, &res);
    ASSERT_TRUE(res.matched == 1 && res.is_block_level == 0);
    ASSERT_STR_EQ(res.rule_id, "SQLI_UNION_SELECT");

    const char *s5 = "SELECT * FROM rb_user WHERE id = 1 -- truncated";
    detect(s5, strlen(s5), NULL, 0, &cfg, &res);
    ASSERT_TRUE(res.matched == 1 && res.is_block_level == 0);
    ASSERT_STR_EQ(res.rule_id, "SQLI_COMMENT_TRUNC");

    const char *s6 = "SELECT table_name FROM information_schema.tables";
    detect(s6, strlen(s6), NULL, 0, &cfg, &res);
    ASSERT_TRUE(res.matched == 1 && res.is_block_level == 0);
    ASSERT_STR_EQ(res.rule_id, "SQLI_SENSITIVE_META");

    /* 8. Block-level rule takes precedence over audit-level rule */
    const char *s7 = "SELECT * FROM rb_user WHERE id = 1 AND SLEEP(5) -- comment";
    detect(s7, strlen(s7), NULL, 0, &cfg, &res);
    ASSERT_TRUE(res.matched == 1 && res.is_block_level == 1);
    ASSERT_STR_EQ(res.rule_id, "SQLI_DANGEROUS_FUNC");

    /* 9. Oversized SQL tail injection detection (both spaces and after 70KB string literal) */
    size_t big_len = 70000;
    char *big = (char *)xmalloc(big_len + 64);
    memcpy(big, "INSERT INTO t VALUES ", 21);
    memset(big + 21, ' ', big_len - 21);
    strcpy(big + big_len, "(1); DROP TABLE t");
    detect(big, strlen(big), NULL, 0, &cfg, &res);
    ASSERT_TRUE(res.matched == 1 && res.is_block_level == 1);
    ASSERT_STR_EQ(res.rule_id, "SQLI_STACKED_QUERY");

    memcpy(big, "INSERT INTO t VALUES ('", 23);
    memset(big + 23, 'a', big_len - 23);
    strcpy(big + big_len, "'); DROP TABLE t");
    detect(big, strlen(big), NULL, 0, &cfg, &res);
    ASSERT_TRUE(res.matched == 1 && res.is_block_level == 1);
    ASSERT_STR_EQ(res.rule_id, "SQLI_STACKED_QUERY");
    free(big);

    /* 10. Dense SQL (<64KB) with injection past token #4096 AND >4KB before end (middle blind spot!) */
    char *dense = (char *)xmalloc(60000);
    size_t pos = (size_t)snprintf(dense, 60000, "SELECT * FROM t WHERE id IN (");
    for (int i = 0; i < 2500; i++) {
        pos += (size_t)snprintf(dense + pos, 60000 - pos, "%s%d", i ? "," : "", i);
    }
    pos += (size_t)snprintf(dense + pos, 60000 - pos, ") OR SLEEP(5) OR id IN (");
    for (int i = 0; i < 2500; i++) {
        pos += (size_t)snprintf(dense + pos, 60000 - pos, "%s%d", i ? "," : "", i);
    }
    pos += (size_t)snprintf(dense + pos, 60000 - pos, ")");
    ASSERT_TRUE(pos < 65536);
    detect(dense, pos, NULL, 0, &cfg, &res);
    ASSERT_TRUE(res.matched == 1 && res.is_block_level == 1);
    ASSERT_STR_EQ(res.rule_id, "SQLI_DANGEROUS_FUNC");
    free(dense);

    /* 11. Rule A in middle blind spot (>4096 tokens before AND >4KB after) */
    char *dense_a = (char *)xmalloc(60000);
    pos = (size_t)snprintf(dense_a, 60000, "SELECT * FROM t WHERE id IN (");
    for (int i = 0; i < 2500; i++) {
        pos += (size_t)snprintf(dense_a + pos, 60000 - pos, "%s%d", i ? "," : "", i);
    }
    pos += (size_t)snprintf(dense_a + pos, 60000 - pos, ") AND name = 'x' OR 1=1 OR 'a'='a' AND id IN (");
    for (int i = 0; i < 2500; i++) {
        pos += (size_t)snprintf(dense_a + pos, 60000 - pos, "%s%d", i ? "," : "", i);
    }
    pos += (size_t)snprintf(dense_a + pos, 60000 - pos, ")");
    ASSERT_TRUE(pos < 65536);
    rasp_input_item_t mid_in[] = {
        {"POST", "name", "x' OR 1=1 OR 'a", 15, 0}
    };
    detect(dense_a, pos, mid_in, 1, &cfg, &res);
    ASSERT_TRUE(res.matched == 1 && res.is_block_level == 1);
    ASSERT_STR_EQ(res.rule_id, "RASP_SQLI_TOKEN_BREAK");
    free(dense_a);
}

/* Expected outcome of a statement: "-" = no match, otherwise rule id with block level */
static void expect(const char *sql, size_t len, rasp_input_item_t *in, size_t n, rasp_dialect_t d, const char *rule, int block) {
    rasp_detect_config_t cfg = default_cfg();
    rasp_detect_result_t res;
    cfg.dialect = d;
    detect(sql, len, in, n, &cfg, &res);
    if (strcmp(rule, "-") == 0 ? res.matched : (!res.matched || strcmp(res.rule_id, rule) != 0 || res.is_block_level != block)) {
        fprintf(stderr, "unexpected result for: %.200s\n  got %s block=%d\n", sql, res.matched ? res.rule_id : "-", res.is_block_level);
    }
    ASSERT_TRUE(strcmp(rule, "-") == 0 ? !res.matched : (res.matched && strcmp(res.rule_id, rule) == 0 && res.is_block_level == block));
}

static void test_review_regressions(void) {
    const rasp_dialect_t MY = RASP_DIALECT_MYSQL, PG = RASP_DIALECT_PGSQL, AU = RASP_DIALECT_AUTO;
#define EXPECT_B(sql, d, rule, block) expect(sql, strlen(sql), NULL, 0, d, rule, block)

    /* Harmless inputs repeating inside a literal must not use up a match budget */
    static const char *const vals[] = {
        "a b", "b a", "a b ", " b a", "b a ", " a b", "a b a", "b a b", "1 OR 1=1"
    };
    rasp_input_item_t many[9];
    for (int i = 0; i < 9; i++) {
        many[i].source = "GET"; many[i].key = "k"; many[i].val = vals[i]; many[i].val_len = strlen(vals[i]);
    }
    const char *s = "UPDATE t SET title='x a b a b a b a b a b a b a b a b a b a b a b y' WHERE id=1 OR 1=1";
    rasp_input_item_t payload = many[8]; /* detect() reorders the array */
    expect(s, strlen(s), many, 8, MY, "-", 0);
    many[8] = payload;
    expect(s, strlen(s), many, 9, MY, "RASP_SQLI_TOKEN_BREAK", 1);

    /* The payload itself repeated in a literal first */
    s = "UPDATE t SET a='1 OR 1=1 1 OR 1=1 1 OR 1=1 1 OR 1=1 1 OR 1=1 1 OR 1=1 1 OR 1=1 1 OR 1=1 1 OR 1=1' WHERE id=1 OR 1=1";
    expect(s, strlen(s), &payload, 1, MY, "RASP_SQLI_TOKEN_BREAK", 1);

    /* Overlapping occurrences: the harmful one starts inside the harmless one */
    rasp_input_item_t quote_in[] = {{"GET", "k", "' '", 3, 0}};
    s = "SELECT ' ' ' FROM t";
    expect(s, strlen(s), quote_in, 1, MY, "RASP_SQLI_TOKEN_BREAK", 1);
    rasp_input_item_t ws_in[] = {{"GET", "k", "id ", 3, 0}};
    s = "SELECT id  , id FROM t";
    expect(s, strlen(s), ws_in, 1, MY, "-", 0);

    /* More inputs than one batch, payload last */
    enum { N = 5000 };
    rasp_input_item_t *flood = (rasp_input_item_t *)xmalloc(N * sizeof(*flood));
    char (*fv)[16] = (char (*)[16])xmalloc(N * 16);
    for (int i = 0; i < N; i++) {
        snprintf(fv[i], 16, "(p%d", i);
        memset(&flood[i], 0, sizeof(flood[i]));
        flood[i].source = "GET"; flood[i].key = "k"; flood[i].val = fv[i]; flood[i].val_len = strlen(fv[i]);
    }
    flood[N - 1] = payload;
    char *all = (char *)xmalloc(N * 8 + 128);
    size_t o = appendf(all, "UPDATE t SET a='");
    for (int i = 0; i < N - 1; i++) {
        o += appendf(all + o, "%s", fv[i]); /* every flood value occurs, harmlessly */
    }
    o += appendf(all + o, "' WHERE id=2");
    expect(all, o, flood, N, MY, "-", 0);
    o += appendf(all + o, " AND x=1 OR 1=1");
    expect(all, o, flood, N, MY, "RASP_SQLI_TOKEN_BREAK", 1);
    free(all); free(fv); free(flood);

    /* Position in large statements: tail beyond 4 MB, middle beyond 64 KB */
    size_t pad = 5u * 1024u * 1024u;
    char *big = (char *)xmalloc(pad * 2 + 256);
    rasp_input_item_t slp[] = {{"GET", "id", "1 OR SLEEP(5)", 13, 0}};
    o = appendf(big, "UPDATE t SET a='");
    memset(big + o, 'a', pad); o += pad;
    size_t head = o;
    o += appendf(big + o, "' WHERE id=1");
    expect(big, o, slp, 1, MY, "-", 0);
    o += appendf(big + o, " OR SLEEP(5)");
    expect(big, o, slp, 1, MY, "RASP_SQLI_TOKEN_BREAK", 1);
    expect(big, o, NULL, 0, MY, "SQLI_DANGEROUS_FUNC", 1);
    o = head;
    o += appendf(big + o, "', id=1 OR SLEEP(5), b='");
    memset(big + o, 'b', pad); o += pad;
    o += appendf(big + o, "'");
    expect(big, o, slp, 1, MY, "RASP_SQLI_TOKEN_BREAK", 1);
    expect(big, o, NULL, 0, MY, "SQLI_DANGEROUS_FUNC", 1);

    /* Patterns straddling every possible token-buffer boundary, padded with comments */
    for (int k = 0; k < 24; k++) {
        o = appendf(big, "SELECT 1");
        for (int i = 0; i < RASP_TOK_SCRATCH_CAP / 2 - 12 + k / 2; i++) {
            o += appendf(big + o, ",1");
        }
        if (k & 1) {
            o += appendf(big + o, " x");
        }
        size_t base = o;
        o += appendf(big + o, ", sleep");
        for (int i = 0; i < 40; i++) {
            o += appendf(big + o, "/**/");
        }
        o += appendf(big + o, "(5)");
        expect(big, o, NULL, 0, MY, "SQLI_DANGEROUS_FUNC", 1);
        o = base;
        o += appendf(big + o, " INTO a.b.sleep (a, b) VALUES (1,2)");
        expect(big, o, NULL, 0, MY, "-", 0);
    }
    free(big);

    /* Input crafted to exhaust the comparison budget is reported, not waved through */
    size_t lit = 4000000, vlen = 600000;
    char *self = (char *)xmalloc(lit + 64);
    char *vbuf = (char *)xmalloc(12 * vlen);
    rasp_input_item_t crafted[12];
    memset(vbuf, 'a', 12 * vlen);
    for (size_t i = 0; i < 12; i++) {
        crafted[i] = payload;
        crafted[i].val     = vbuf + i * vlen;
        crafted[i].val_len = vlen;
        vbuf[i * vlen + vlen - 1000 - i] = ' ';
    }
    o = appendf(self, "INSERT INTO t VALUES ('");
    memset(self + o, 'a', lit); o += lit;
    o += appendf(self + o, "')");
    expect(self, o, crafted, 12, MY, "RASP_INPUT_COMPLEXITY", 1);
    free(self); free(vbuf);

    /* Executable comments, whichever of them the server really runs */
    EXPECT_B("SELECT * FROM u WHERE id = 1 OR /*!99999 ' */ sleep(5) -- '", MY, "SQLI_DANGEROUS_FUNC", 1);
    EXPECT_B("SELECT * FROM u WHERE id = 1 /*!99999 ' */ OR /*!50000 sleep(5)*/ -- '", MY, "SQLI_DANGEROUS_FUNC", 1);
    EXPECT_B("SELECT * FROM u WHERE id = 1 OR /*M!50000sleep(5)*/", MY, "SQLI_DANGEROUS_FUNC", 1);
    EXPECT_B("SELECT * FROM u WHERE id = 1 OR /*M! ' */ sleep(5) -- '", MY, "SQLI_DANGEROUS_FUNC", 1);
    EXPECT_B("SELECT * FROM u WHERE id = 1 OR /*!1*/ + /*!sleep(5)*/", MY, "SQLI_DANGEROUS_FUNC", 1);
    EXPECT_B("SELECT /*!40001 SQL_NO_CACHE */ * FROM u", MY, "SQLI_COMMENT_TRUNC", 0);
    EXPECT_B("SELECT '/*!99999' , 'sleep(5)'", MY, "-", 0);
    EXPECT_B("SELECT 1 /*!90009*/ /*!90008*/ /*!90007*/ /*!90006*/ /*!90005*/ /*!90004*/ /*!90003*/ /*!90002*/ /*!90001 ' */ sleep(5) -- '",
             MY, "SQLI_COMMENT_TRUNC", 1);

    /* Dialect-specific lexing */
    EXPECT_B("SELECT * FROM u WHERE id = 1--+sleep(5)", MY, "SQLI_DANGEROUS_FUNC", 1);
    EXPECT_B("SELECT * FROM u WHERE id = 1--sleep(5)", PG, "SQLI_COMMENT_TRUNC", 0);
    EXPECT_B("SELECT 1 $$,sleep(5) $$", MY, "SQLI_DANGEROUS_FUNC", 1);
    EXPECT_B("SELECT $$,sleep(5) $$", PG, "-", 0);
    EXPECT_B("SELECT 1 --\r; DROP TABLE u", PG, "SQLI_STACKED_QUERY", 1);
    EXPECT_B("SELECT 1 --\r; DROP TABLE u", AU, "SQLI_STACKED_QUERY", 1);
    EXPECT_B("SELECT \"pg_sleep\"(5)", PG, "SQLI_DANGEROUS_FUNC", 1);
    EXPECT_B("SELECT pg_catalog.\"pg_sleep\"(5)", PG, "SQLI_DANGEROUS_FUNC", 1);
    EXPECT_B("SELECT `sleep`(5)", MY, "SQLI_DANGEROUS_FUNC", 1);

    /* Tables sharing a name with a function */
    EXPECT_B("INSERT INTO `sleep` (user_id, hours) VALUES (1, 8)", MY, "-", 0);
    EXPECT_B("INSERT INTO \"public\".\"sleep\" (user_id) VALUES (1)", PG, "-", 0);
    EXPECT_B("CREATE TABLE IF NOT EXISTS sleep (id INT)", MY, "-", 0);

    EXPECT_B("INSERT INTO public.sleep (user_id) VALUES (1)", PG, "-", 0);
    EXPECT_B("INSERT INTO db.public.sleep (user_id) VALUES (1)", PG, "-", 0);
    EXPECT_B("SELECT mariadb_schema.sleep(5)", MY, "SQLI_DANGEROUS_FUNC", 1);
    EXPECT_B("SELECT mariadb_schema.`sleep`(5)", MY, "SQLI_DANGEROUS_FUNC", 1);
    EXPECT_B("SELECT \"pg_sleep\"(5)", AU, "SQLI_DANGEROUS_FUNC", 1);
    EXPECT_B("SELECT \"pg_sleep\", 5", AU, "-", 0);

    /* COPY ... PROGRAM only as a PostgreSQL statement */
    EXPECT_B("SELECT id, copy FROM program WHERE id = 3", MY, "-", 0);
    EXPECT_B("SELECT id, copy FROM program WHERE id = 3", PG, "-", 0);
    EXPECT_B("COPY (SELECT id FROM program) TO STDOUT", PG, "-", 0);
    EXPECT_B("COPY (SELECT id FROM t) TO /* x */ PROGRAM 'sh'", PG, "SQLI_FILE_IO", 1);
#undef EXPECT_B
}

/* Rule A by definition: try every input at every position against the token list */
static int rule_a_oracle(const char *sql, size_t len, const rasp_input_item_t *in, size_t n) {
    rasp_token_list_t tl;
    rasp_token_list_attach(&tl, g_tok_buf, RASP_TOK_SCRATCH_CAP);
    rasp_tokenize_sql_dialect(sql, len, RASP_DIALECT_MYSQL, &tl);
    for (size_t k = 0; k < n; k++) {
        for (size_t p = 0; p + in[k].val_len <= len; p++) {
            if (in[k].val_len < 3 || memcmp(sql + p, in[k].val, in[k].val_len) != 0) continue;
            size_t touched = 0;
            int numeric = 1;
            for (size_t i = 0; i < tl.count; i++) {
                const rasp_token_t *t = &tl.items[i];
                if (t->start + t->len <= p || t->start >= p + in[k].val_len) continue;
                touched++;
                if (t->type != RASP_TOK_NUMBER && t->type != RASP_TOK_COMMA) numeric = 0;
                if (t->type == RASP_TOK_UNCLOSED_STRING || t->type == RASP_TOK_COMMENT_LINE ||
                    t->type == RASP_TOK_COMMENT_BLOCK || t->type == RASP_TOK_COMMENT_UNCLOSED) return 1;
            }
            if (touched >= 2 && !numeric) return 1;
        }
    }
    return 0;
}

static size_t rnd(size_t n) {
    static unsigned int seed = 12345;
    seed = seed * 1103515245u + 12345u;
    return ((seed >> 16) & 0x7fff) % n;
}

/* Small alphabets make overlapping, nested and near-miss matches the norm */
static void test_rule_a_against_oracle(void) {
    static const char *const alphabets[] = {"a '", "ab ',1", "1, a", "a'#\n ", "aaaaaaab '"};
    rasp_detect_config_t cfg = default_cfg();
    cfg.dialect = RASP_DIALECT_MYSQL;
    cfg.rule_b_block_mask = cfg.rule_b_audit_mask = RASP_RULE_B_NONE;
    int hits = 0, bad = 0;
    enum { ROUNDS = 60000 };
    for (int r = 0; r < ROUNDS; r++) {
        const char *al = alphabets[rnd(5)];
        size_t an = strlen(al);
        char sql[80];
        size_t len = (size_t)snprintf(sql, sizeof(sql), "SELECT ");
        size_t body = 8 + rnd(60);
        for (size_t i = 0; i < body; i++) sql[len++] = al[rnd(an)];
        char vals[24][24];
        rasp_input_item_t in[24];
        size_t n = 1 + rnd(24);
        int clustered = rnd(2); /* Many inputs sharing one start: long common prefixes */
        size_t anchor = rnd(len - 12);
        for (size_t k = 0; k < n; k++) {
            size_t vl = 3 + rnd(20);
            if (clustered) {
                size_t max = len - anchor < 23 ? len - anchor : 23;
                vl = 8 + rnd(max - 7);
                memcpy(vals[k], sql + anchor, vl);
                if (rnd(8)) {
                    vals[k][vl - 1 - rnd(vl - 7)] = al[rnd(an)];
                }
            } else if (rnd(2)) { /* a real substring, sometimes with one byte changed */
                if (vl > len) vl = len;
                memcpy(vals[k], sql + rnd(len - vl + 1), vl);
                if (rnd(2)) {
                    size_t at = rnd(vl);
                    vals[k][at] = al[rnd(an)];
                }
            } else {
                for (size_t i = 0; i < vl; i++) vals[k][i] = al[rnd(an)];
            }
            in[k].source = "GET"; in[k].key = "k"; in[k].val = vals[k]; in[k].val_len = vl; in[k].parent = 0;
        }
        int want = rule_a_oracle(sql, len, in, n);
        rasp_detect_result_t res;
        detect(sql, len, in, n, &cfg, &res);
        hits += want;
        if (res.matched != want && bad++ == 0) {
            fprintf(stderr, "oracle mismatch, want %d: %.*s\n", want, (int)len, sql);
        }
    }
    ASSERT_TRUE(bad == 0);
    ASSERT_TRUE(hits > ROUNDS / 10 && hits < ROUNDS * 9 / 10);
}

/* ==================== 4. Whitelist & Logger Tests ==================== */

static char g_captured_fallback[32768];
static size_t g_captured_fallback_len = 0;

static void test_fallback_sink(const char *msg, size_t len) {
    if (len >= sizeof(g_captured_fallback)) {
        len = sizeof(g_captured_fallback) - 1;
    }
    memcpy(g_captured_fallback, msg, len);
    g_captured_fallback[len] = '\0';
    g_captured_fallback_len = len;
}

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
    ASSERT_TRUE(rasp_whitelist_match_uri(&wl, "/internal/bi/export", NULL) == 1);
    ASSERT_TRUE(rasp_whitelist_match_uri(&wl, "/internal/bi/export/csv?a=1", NULL) == 1);
    ASSERT_TRUE(rasp_whitelist_match_uri(&wl, "/api/public", NULL) == 0);

    /* URI whitelist path-traversal and prefix-boundary bypasses MUST be rejected! */
    ASSERT_TRUE(rasp_whitelist_match_uri(&wl, "/internal/bi/export/../api/user", NULL) == 0);
    ASSERT_TRUE(rasp_whitelist_match_uri(&wl, "/internal/bi/export/%2e%2e/api/user", NULL) == 0);
    ASSERT_TRUE(rasp_whitelist_match_uri(&wl, "/internal/bi/export/..%2fapi/user", NULL) == 0);
    ASSERT_TRUE(rasp_whitelist_match_uri(&wl, "/internal/bi/export/..\\api/user", NULL) == 0);
    ASSERT_TRUE(rasp_whitelist_match_uri(&wl, "/internal/bi/export_evil", NULL) == 0);
    ASSERT_TRUE(rasp_whitelist_match_uri(&wl, "/internal/bi/export/%00/x", NULL) == 0);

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
    const char *stack_a[] = {"/vendor/Connection.php:10", "/app/A.php:5"};
    const char *stack_b[] = {"/vendor/Connection.php:10", "/app/B.php:7"};
    unsigned long dropped = 99;
    ASSERT_TRUE(rasp_ratelimiter_allow(&rl, stack_a, 2, "RULE1", 2, 1000, &dropped) == 1 && dropped == 0);
    ASSERT_TRUE(rasp_ratelimiter_allow(&rl, stack_a, 2, "RULE1", 2, 1001, &dropped) == 1);
    ASSERT_TRUE(rasp_ratelimiter_allow(&rl, stack_a, 2, "RULE1", 2, 1002, &dropped) == 0);
    ASSERT_TRUE(rasp_ratelimiter_allow(&rl, stack_a, 2, "RULE1", 2, 1003, &dropped) == 0);
    /* Same framework frame, different endpoint: independent budget */
    ASSERT_TRUE(rasp_ratelimiter_allow(&rl, stack_b, 2, "RULE1", 2, 1003, &dropped) == 1 && dropped == 0);
    ASSERT_TRUE(rasp_ratelimiter_allow(&rl, stack_b, 2, "RULE1", 2, 1003, NULL) == 1);
    /* New window reports what was dropped */
    ASSERT_TRUE(rasp_ratelimiter_allow(&rl, stack_a, 2, "RULE1", 2, 1061, &dropped) == 1 && dropped == 2);

    /* Logger: file output */
    const char *log_path = "/tmp/test_sql_rasp_out.log";
    unlink(log_path);
    rasp_input_item_t mp = {"POST", "bus_id", "123 OR SLEEP(5)", 15, 0};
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
    char lbuf[8192];
    ASSERT_TRUE(fgets(lbuf, sizeof(lbuf), lfp) != NULL);
    fclose(lfp);
    ASSERT_TRUE(strstr(lbuf, "\"service\":\"test-svc\"") != NULL);
    ASSERT_TRUE(strstr(lbuf, "\"rule\":\"RASP_SQLI_TOKEN_BREAK\"") != NULL);
    ASSERT_TRUE(strstr(lbuf, "\"bus_id\"") != NULL);
    ASSERT_TRUE(strstr(lbuf, "/code/mainsite/Stat.php:218") != NULL);
    unlink(log_path);

    /* Logger: huge 16KB URL must NOT crowd out "sql" or break JSON format! */
    char *huge_url = (char *)xmalloc(16384);
    huge_url[0] = '/';
    memset(huge_url + 1, 'x', 16382);
    huge_url[16383] = '\0';

    rasp_log_event_t ev_huge = ev;
    ev_huge.uri = huge_url;
    rasp_log_emit(log_path, &ev_huge);
    free(huge_url);

    lfp = fopen(log_path, "r");
    ASSERT_TRUE(lfp != NULL);
    char hbuf[32768];
    ASSERT_TRUE(fgets(hbuf, sizeof(hbuf), lfp) != NULL);
    fclose(lfp);
    unlink(log_path);

    size_t hlen = strlen(hbuf);
    ASSERT_TRUE(hlen > 50);
    ASSERT_TRUE(hbuf[hlen - 1] == '\n');
    ASSERT_TRUE(hlen >= 3 && hbuf[hlen - 2] == '}' && hbuf[hlen - 3] == ']');
    ASSERT_TRUE(strstr(hbuf, "\"sql\":\"SELECT * FROM t WHERE bus_id=123 OR SLEEP(5)\"") != NULL);

    /* Verify logged line parses back cleanly with our JSON parser */
    json_collect_t jcheck;
    memset(&jcheck, 0, sizeof(jcheck));
    extract_all_copy(hbuf, hlen, test_json_cb, NULL, &jcheck);
    int saw_sql = 0;
    for (int i = 0; i < jcheck.count; i++) {
        if (strcmp(jcheck.keys[i], "sql") == 0 &&
            strcmp(jcheck.vals[i], "SELECT * FROM t WHERE bus_id=123 OR SLEEP(5)") == 0) {
            saw_sql = 1;
        }
    }
    ASSERT_TRUE(saw_sql == 1);

    /* Logger: custom fallback sink (e.g. PHP php_log_err / FPM SAPI channel) */
    g_captured_fallback[0] = '\0';
    g_captured_fallback_len = 0;
    rasp_log_set_fallback(test_fallback_sink);
    rasp_log_emit("", &ev);
    rasp_log_set_fallback(NULL);
    ASSERT_TRUE(g_captured_fallback_len > 0);
    ASSERT_TRUE(g_captured_fallback[g_captured_fallback_len - 1] == '}');
    ASSERT_TRUE(strstr(g_captured_fallback, "\"rule\":\"RASP_SQLI_TOKEN_BREAK\"") != NULL);

    /* Logger: empty or unwritable path without fallback silently falls back to stderr */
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
    test_review_regressions();
    test_rule_a_against_oracle();
    test_whitelist_and_logger();

    printf("ALL C UNIT TESTS PASSED (%d assertions)\n", g_passed);
    return 0;
}
