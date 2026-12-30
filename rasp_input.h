#ifndef RASP_INPUT_H
#define RASP_INPUT_H

#include <stddef.h>
#include <stdint.h>
#include "rasp_detector.h"

#define RASP_INPUT_MAX_ITEMS      128
#define RASP_INPUT_ARENA_SIZE     65536 /* 64 KB fixed bump arena per worker: ZERO per-request malloc/free */
#define RASP_MAX_SINGLE_INPUT_LEN 4096

typedef struct {
    rasp_input_item_t items[RASP_INPUT_MAX_ITEMS];
    uint8_t           priorities[RASP_INPUT_MAX_ITEMS];
    size_t            count;
    char              arena[RASP_INPUT_ARENA_SIZE];
    size_t            arena_used;
    int               collected;
    int               body_collected; /* Set once SG(request_info).request_body has been scanned */
    int               truncated;      /* Set when input count or arena capacity was exceeded */
    unsigned int      last_superglobal_sig;

    /* Fixed storage for a match found during overflow streaming scan */
    rasp_input_item_t overflow_item;
    char              overflow_key_buf[129];
    char              overflow_val_buf[513];
} rasp_input_store_t;

void rasp_input_store_init(rasp_input_store_t *store);
void rasp_input_store_reset(rasp_input_store_t *store);

/* Lazily collect suspicious inputs from $_GET, $_POST, $_COOKIE, and php://input (JSON / form / raw) */
void rasp_input_collect_once(rasp_input_store_t *store, size_t max_items);

/*
 * Overflow fallback: when store->truncated is set (e.g. attacker flooded >128 dummy params),
 * stream-scan remaining live inputs directly against sql with ZERO arena growth.
 * Returns pointer to store->overflow_item on Rule A match, or NULL if none matched.
 */
const rasp_input_item_t *rasp_input_scan_overflow(
    rasp_input_store_t *store,
    const char *sql,
    size_t sql_len,
    const rasp_detect_config_t *cfg
);

#endif /* RASP_INPUT_H */
