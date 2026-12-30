#ifndef RASP_INPUT_H
#define RASP_INPUT_H

#include <stddef.h>
#include <stdint.h>
#include "rasp_detector.h"

#define RASP_INPUT_MAX_ITEMS      128
#define RASP_INPUT_ARENA_SIZE     65536

struct rasp_spill_chunk;

/*
 * Suspicious inputs of the current request. Typical requests fit in the fixed per-worker buffers
 * (no allocation at all). Larger ones spill into Zend request memory instead of being dropped,
 * so padding a request cannot push a payload out of view.
 */
typedef struct {
    rasp_input_item_t       *items; /* fixed_items, or a spilled copy once it outgrows them */
    size_t                   count;
    size_t                   cap;
    rasp_input_item_t        fixed_items[RASP_INPUT_MAX_ITEMS];
    char                     arena[RASP_INPUT_ARENA_SIZE];
    size_t                   arena_used;
    struct rasp_spill_chunk *spill;
    size_t                   spill_total;
    rasp_input_index_t       index;           /* Over items; valid while index_count == count */
    size_t                   index_count;
    int                      collected;
    int                      incomplete;      /* Some input could not be inspected (size / memory_limit) */
    int64_t                  body_seen;       /* SG(read_post_bytes) at the last body scan */
    unsigned long long       superglobal_sig;
} rasp_input_store_t;

/* Set to empty WITHOUT freeing: for startup, when any spill memory is already gone */
void rasp_input_store_init(rasp_input_store_t *store);

/* Free spill memory and set to empty. Must run while the Zend request heap is alive. */
void rasp_input_store_reset(rasp_input_store_t *store);

/*
 * Bring the store up to date with $_GET, $_POST, $_COOKIE and php://input (JSON / form / raw).
 * Cheap when nothing changed since the previous call.
 */
void rasp_input_collect(rasp_input_store_t *store);

#endif /* RASP_INPUT_H */
