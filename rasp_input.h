#ifndef RASP_INPUT_H
#define RASP_INPUT_H

#include <stddef.h>
#include "rasp_detector.h"

#define RASP_INPUT_MAX_ITEMS      128
#define RASP_INPUT_ARENA_SIZE     65536 /* 64 KB fixed bump arena per worker: ZERO per-request malloc/free */
#define RASP_MAX_SINGLE_INPUT_LEN 4096

typedef struct {
    rasp_input_item_t items[RASP_INPUT_MAX_ITEMS];
    size_t            count;
    char              arena[RASP_INPUT_ARENA_SIZE];
    size_t            arena_used;
    int               collected;
    unsigned int      last_superglobal_sig;
} rasp_input_store_t;

void rasp_input_store_init(rasp_input_store_t *store);
void rasp_input_store_reset(rasp_input_store_t *store);

/* Lazily collect suspicious inputs from $_GET, $_POST, $_COOKIE, and JSON php://input */
void rasp_input_collect_once(rasp_input_store_t *store, size_t max_items);

#endif /* RASP_INPUT_H */
