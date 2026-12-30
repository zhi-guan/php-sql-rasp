#ifndef RASP_DETECTOR_H
#define RASP_DETECTOR_H

#include <stddef.h>
#include <stdint.h>
#include "rasp_tokenizer.h"

/* Rule B bitmask definitions */
#define RASP_RULE_B_NONE           0u
#define RASP_RULE_B_STACKED_QUERY  (1u << 0)
#define RASP_RULE_B_DANGEROUS_FUNC (1u << 1)
#define RASP_RULE_B_FILE_IO        (1u << 2)
#define RASP_RULE_B_COMMENT_TRUNC  (1u << 3)
#define RASP_RULE_B_SENSITIVE_META (1u << 4)
#define RASP_RULE_B_UNION_SELECT   (1u << 5)

#define RASP_RULE_B_DEFAULT_BLOCK  (RASP_RULE_B_STACKED_QUERY | RASP_RULE_B_DANGEROUS_FUNC | RASP_RULE_B_FILE_IO)
#define RASP_RULE_B_DEFAULT_AUDIT  (RASP_RULE_B_COMMENT_TRUNC | RASP_RULE_B_SENSITIVE_META | RASP_RULE_B_UNION_SELECT)

typedef struct {
    const char *source;   /* "GET", "POST", "COOKIE", "JSON", "BODY" */
    const char *key;
    const char *val;
    size_t      val_len;
} rasp_input_item_t;

typedef struct {
    int            rule_a_enabled;
    uint32_t       rule_b_block_mask;
    uint32_t       rule_b_audit_mask;
    size_t         max_sql_len;
    rasp_dialect_t dialect; /* 0 = RASP_DIALECT_AUTO */
} rasp_detect_config_t;

typedef struct {
    int                      matched;
    int                      is_block_level; /* 1 = eligible for block, 0 = audit-only rule */
    const char              *rule_id;
    const rasp_input_item_t *matched_input;  /* non-NULL when matched by Rule A */
} rasp_detect_result_t;

/* Parse comma-separated rule names (e.g. "SQLI_STACKED_QUERY,SQLI_DANGEROUS_FUNC") to bitmask */
uint32_t rasp_parse_rule_b_mask(const char *csv);

/*
 * Suspicion level helper for external input values:
 *   0 = safe / ignore
 *   1 = whitespace-only (lower priority)
 *   2 = contains SQL syntax breaker (higher priority)
 */
int rasp_input_suspicion_level(const char *val, size_t len);

/* Filter helper: returns 1 if an external input value is worth tracking for Rule A */
int rasp_input_is_suspicious(const char *val, size_t len);

/* Fast path check: returns 1 if SQL is strictly safe boilerplate to skip immediately */
int rasp_sql_fast_skip(const char *sql, size_t sql_len);

/*
 * Run full Stage 0 + Stage 1 (Rule A) + Stage 2 (Rule B) detection with ZERO heap allocations.
 * tok_scratch/tok_cap provide caller-owned scratch memory (recommended: RASP_TOK_SCRATCH_CAP).
 */
void rasp_detect_sql(
    const char *sql,
    size_t sql_len,
    const rasp_input_item_t *inputs,
    size_t input_count,
    const rasp_detect_config_t *cfg,
    rasp_token_t *tok_scratch,
    size_t tok_cap,
    rasp_detect_result_t *res
);

/*
 * Check Rule A only for a single external input item against SQL (used for overflow streaming
 * when an attacker floods > max_input_items inputs).
 * Returns 1 if the input breaks SQL token boundaries, 0 otherwise.
 */
int rasp_detect_single_input_rule_a(
    const char *sql,
    size_t sql_len,
    const char *val,
    size_t val_len,
    const rasp_detect_config_t *cfg
);

#endif /* RASP_DETECTOR_H */
