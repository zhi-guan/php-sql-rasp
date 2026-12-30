#ifndef RASP_LOGGER_H
#define RASP_LOGGER_H

#include <stddef.h>
#include <time.h>
#include "rasp_detector.h"

#define RASP_RL_BUCKETS 64

typedef struct {
    unsigned long hash;
    time_t        window_start;
    unsigned int  count;
} rasp_rl_slot_t;

typedef struct {
    rasp_rl_slot_t slots[RASP_RL_BUCKETS];
} rasp_ratelimiter_t;

typedef struct {
    const char              *service_name;
    const char              *mode_str;    /* "audit" | "block" */
    const char              *action_str;  /* "logged" | "blocked" */
    const char              *rule_id;
    const char              *driver;      /* e.g. "PDO::prepare" */
    const char              *uri;
    const char              *method;
    const char              *client_ip;
    const rasp_input_item_t *matched_input;
    const char              *sql;
    size_t                   sql_len;
    const char *const       *stack_frames;
    size_t                   stack_count;
} rasp_log_event_t;

/*
 * Optional fallback log sink (e.g. PHP's php_log_err / SAPI log channel).
 * Receives NUL-terminated JSON line without trailing newline.
 */
typedef void (*rasp_log_fallback_fn)(const char *msg, size_t len);

void rasp_log_set_fallback(rasp_log_fallback_fn fn);

void rasp_ratelimiter_init(rasp_ratelimiter_t *rl);

/* Returns 1 if allowed to log, 0 if rate-limited. limit <= 0 disables rate limiting. */
int rasp_ratelimiter_allow(rasp_ratelimiter_t *rl, const char *key1, const char *key2, long limit_per_min, time_t now);

/*
 * Write structured JSON line to log_path.
 * If log_path is NULL/empty or cannot be opened/written, delegates to registered fallback sink
 * (PHP error_log / FPM SAPI log channel) or stderr in standalone C mode.
 */
void rasp_log_emit(const char *log_path, const rasp_log_event_t *ev);

#endif /* RASP_LOGGER_H */
