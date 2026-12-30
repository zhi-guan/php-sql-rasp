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
    size_t      parent;   /* Set by rasp_input_index_build() */
} rasp_input_item_t;

/* Lookup structure over a set of inputs; built once and reused for every statement of a request */
typedef struct {
    const rasp_input_item_t *items; /* Sorted by value, no duplicates */
    size_t                   count;
    size_t                   max_len;
    uint8_t                  short_filter[8192];
    uint8_t                  long_filter[32768];
} rasp_input_index_t;

typedef struct {
    int            rule_a_enabled;
    uint32_t       rule_b_block_mask;
    uint32_t       rule_b_audit_mask;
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

/* Filter helper: returns 1 if an external input value is worth tracking for Rule A */
int rasp_input_is_suspicious(const char *val, size_t len);

/*
 * Build idx over items, sorting and deduplicating them in place. Returns the new item count.
 * items must stay unchanged while idx is in use.
 */
size_t rasp_input_index_build(rasp_input_index_t *idx, rasp_input_item_t *items, size_t count);

/* Whether val is among the first count items, which rasp_input_index_build() has sorted */
int rasp_input_sorted_contains(const rasp_input_item_t *items, size_t count, const char *val, size_t val_len);

/* Fast path check: returns 1 if SQL is strictly safe boilerplate to skip immediately */
int rasp_sql_fast_skip(const char *sql, size_t sql_len);

/*
 * Run full Stage 0 + Stage 1 (Rule A) + Stage 2 (Rule B) detection with ZERO heap allocations.
 * inputs may be NULL.
 * tok_scratch/tok_cap provide caller-owned scratch memory (recommended: RASP_TOK_SCRATCH_CAP).
 */
void rasp_detect_sql(
    const char *sql,
    size_t sql_len,
    const rasp_input_index_t *inputs,
    const rasp_detect_config_t *cfg,
    rasp_token_t *tok_scratch,
    size_t tok_cap,
    rasp_detect_result_t *res
);

#endif /* RASP_DETECTOR_H */
