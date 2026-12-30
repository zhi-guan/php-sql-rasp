#include "rasp_whitelist.h"

#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include <sys/stat.h>

#define RASP_WL_MAX_ENTRIES  4096
#define RASP_WL_MAX_URI_NORM 2048

static char wl_tolower(char c) {
    return (c >= 'A' && c <= 'Z') ? (char)(c + ('a' - 'A')) : c;
}

static int wl_is_ws(unsigned char c) {
    return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\v' || c == '\f';
}

static int wl_hex_val(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static int wl_str_eq_ci(const char *a, const char *b) {
    if (!a || !b) return 0;
    while (*a && *b) {
        if (wl_tolower(*a) != wl_tolower(*b)) return 0;
        a++;
        b++;
    }
    return (*a == '\0' && *b == '\0');
}

static int wl_starts_with_ci(const char *s, size_t slen, const char *prefix, size_t plen) {
    if (slen < plen) return 0;
    for (size_t i = 0; i < plen; i++) {
        if (wl_tolower(s[i]) != wl_tolower(prefix[i])) return 0;
    }
    return 1;
}

static void wl_clear_entries(rasp_whitelist_t *wl) {
    for (size_t i = 0; i < wl->count; i++) {
        free(wl->entries[i].pattern);
        free(wl->entries[i].rule);
    }
    wl->count = 0;
}

void rasp_whitelist_init(rasp_whitelist_t *wl) {
    memset(wl, 0, sizeof(*wl));
}

void rasp_whitelist_free(rasp_whitelist_t *wl) {
    wl_clear_entries(wl);
    free(wl->entries);
    free(wl->filepath);
    memset(wl, 0, sizeof(*wl));
}

static char *wl_strndup(const char *s, size_t n) {
    char *p = (char *)malloc(n + 1);
    if (!p) return NULL;
    memcpy(p, s, n);
    p[n] = '\0';
    return p;
}

static void wl_push_entry(rasp_whitelist_t *wl, rasp_wl_type_t type, const char *pat, size_t pat_len, const char *rule, size_t rule_len) {
    if (pat_len == 0 || wl->count >= RASP_WL_MAX_ENTRIES) {
        return;
    }
    if (wl->count >= wl->cap) {
        size_t new_cap = wl->cap ? wl->cap * 2 : 16;
        rasp_wl_entry_t *p = (rasp_wl_entry_t *)realloc(wl->entries, new_cap * sizeof(rasp_wl_entry_t));
        if (!p) {
            return;
        }
        wl->entries = p;
        wl->cap     = new_cap;
    }
    char *pdup = wl_strndup(pat, pat_len);
    char *rdup = (rule && rule_len > 0) ? wl_strndup(rule, rule_len) : wl_strndup("*", 1);
    if (!pdup || !rdup) {
        free(pdup);
        free(rdup);
        return;
    }
    wl->entries[wl->count].type        = type;
    wl->entries[wl->count].pattern     = pdup;
    wl->entries[wl->count].pattern_len = pat_len;
    wl->entries[wl->count].rule        = rdup;
    wl->count++;
}

static void wl_parse_line(rasp_whitelist_t *wl, char *line) {
    /* Strip leading/trailing whitespace */
    while (*line == ' ' || *line == '\t') line++;
    size_t len = strlen(line);
    while (len > 0 && (line[len - 1] == '\n' || line[len - 1] == '\r' || line[len - 1] == ' ' || line[len - 1] == '\t')) {
        line[--len] = '\0';
    }
    if (len == 0 || line[0] == '#') {
        return;
    }

    rasp_wl_type_t type;
    const char *rest = NULL;
    if (strncmp(line, "file:", 5) == 0) {
        type = RASP_WL_FILE;
        rest = line + 5;
    } else if (strncmp(line, "uri:", 4) == 0) {
        type = RASP_WL_URI;
        rest = line + 4;
    } else if (strncmp(line, "sql_prefix:", 11) == 0) {
        type = RASP_WL_SQL_PREFIX;
        rest = line + 11;
    } else {
        return;
    }

    size_t rlen = strlen(rest);
    if (rlen == 0) {
        return;
    }

    /*
     * Rule suffix is after the LAST ':':
     *   file:/code/a.php:123:SQLI_UNION_SELECT  -> pat="/code/a.php:123", rule="SQLI_UNION_SELECT"
     *   file:/code/a.php:123:*                  -> pat="/code/a.php:123", rule="*"
     *   file:/code/a.php:123                    -> pat="/code/a.php:123", rule="*" (numeric suffix = line, not rule)
     *   uri:/internal/export:*                  -> pat="/internal/export", rule="*"
     *   sql_prefix:SELECT 1:SQLI_SENSITIVE_META -> pat="SELECT 1", rule="SQLI_SENSITIVE_META"
     */
    const char *last_colon = strrchr(rest, ':');
    const char *pat = rest;
    size_t pat_len = rlen;
    const char *rule = "*";
    size_t rule_len = 1;

    if (last_colon && last_colon > rest) {
        const char *cand = last_colon + 1;
        size_t cand_len = strlen(cand);
        int is_all_digits = (cand_len > 0);
        for (size_t i = 0; i < cand_len; i++) {
            if (cand[i] < '0' || cand[i] > '9') {
                is_all_digits = 0;
                break;
            }
        }
        /* Treat trailing segment as rule_id if it's "*" or a non-numeric identifier */
        if (cand_len > 0 && (strcmp(cand, "*") == 0 || !is_all_digits)) {
            pat_len  = (size_t)(last_colon - rest);
            rule     = cand;
            rule_len = cand_len;
        }
    }

    wl_push_entry(wl, type, pat, pat_len, rule, rule_len);
}

static void wl_load_file(rasp_whitelist_t *wl, const char *filepath) {
    wl_clear_entries(wl);
    FILE *fp = fopen(filepath, "r");
    if (!fp) {
        return;
    }
    char line[2048];
    while (fgets(line, sizeof(line), fp) != NULL) {
        wl_parse_line(wl, line);
    }
    fclose(fp);
}

void rasp_whitelist_maybe_reload(rasp_whitelist_t *wl, const char *filepath, long reload_interval_sec) {
    /* Optional feature: disabled silently when empty/NULL */
    if (!filepath || filepath[0] == '\0') {
        if (wl->count > 0) {
            wl_clear_entries(wl);
        }
        if (wl->filepath) {
            free(wl->filepath);
            wl->filepath   = NULL;
            wl->last_mtime = 0;
            wl->last_check = 0;
        }
        return;
    }

    if (reload_interval_sec <= 0) {
        reload_interval_sec = 30;
    }

    int path_changed = (!wl->filepath || strcmp(wl->filepath, filepath) != 0);
    time_t now = time(NULL);

    if (!path_changed && wl->last_check != 0 && (now - wl->last_check) < reload_interval_sec) {
        return;
    }

    wl->last_check = now;
    if (path_changed) {
        free(wl->filepath);
        wl->filepath   = wl_strndup(filepath, strlen(filepath));
        wl->last_mtime = 0;
    }

    struct stat st;
    if (stat(filepath, &st) != 0) {
        /* File missing or unreadable: disable silently with zero error */
        wl_clear_entries(wl);
        wl->last_mtime = 0;
        return;
    }

    if (path_changed || st.st_mtime != wl->last_mtime) {
        wl_load_file(wl, filepath);
        wl->last_mtime = st.st_mtime;
    }
}

static int rule_matches(const char *entry_rule, const char *rule_id) {
    if (strcmp(entry_rule, "*") == 0) {
        return 1;
    }
    if (!rule_id) {
        return 0;
    }
    return wl_str_eq_ci(entry_rule, rule_id);
}

/*
 * Normalize URI path to defeat path-traversal bypasses against uri: whitelists:
 *   - Strips query string (?...) and fragment (#...)
 *   - Percent-decodes %XX (rejects %00 NUL bytes)
 *   - Converts '\' to '/'
 *   - Collapses '//' and resolves '.' and '..' segments
 * Returns normalized length, or -1 if malformed/too long (caller MUST NOT whitelist).
 */
static int wl_normalize_uri_path(const char *uri, char *out, size_t out_cap) {
    if (!uri || !out || out_cap < 4) {
        return -1;
    }

    /* Extract path portion before '?' or '#' */
    size_t raw_len = 0;
    while (uri[raw_len] != '\0' && uri[raw_len] != '?' && uri[raw_len] != '#') {
        raw_len++;
    }
    if (raw_len == 0 || raw_len >= out_cap) {
        return -1;
    }

    /* Step 1: Percent-decode into temporary stack buffer */
    char dec[RASP_WL_MAX_URI_NORM];
    if (raw_len >= sizeof(dec)) {
        return -1;
    }
    size_t dec_len = 0;
    for (size_t i = 0; i < raw_len; i++) {
        char c = uri[i];
        if (c == '%' && i + 2 < raw_len) {
            int hi = wl_hex_val(uri[i + 1]);
            int lo = wl_hex_val(uri[i + 2]);
            if (hi >= 0 && lo >= 0) {
                unsigned char decoded = (unsigned char)((hi << 4) | lo);
                if (decoded == 0) {
                    return -1; /* Reject NUL byte smuggling */
                }
                c = (char)decoded;
                i += 2;
            }
        }
        if (c == '\\') {
            c = '/';
        }
        dec[dec_len++] = c;
    }
    dec[dec_len] = '\0';

    /* Step 2: Collapse '//' and resolve '.' and '..' segments */
    size_t out_len = 0;
    size_t i = 0;
    if (dec_len > 0 && dec[0] == '/') {
        out[out_len++] = '/';
        i = 1;
    }

    while (i < dec_len) {
        while (i < dec_len && dec[i] == '/') {
            i++;
        }
        if (i >= dec_len) {
            break;
        }
        size_t seg_start = i;
        while (i < dec_len && dec[i] != '/') {
            i++;
        }
        size_t seg_len = i - seg_start;

        if (seg_len == 1 && dec[seg_start] == '.') {
            continue;
        }
        if (seg_len == 2 && dec[seg_start] == '.' && dec[seg_start + 1] == '.') {
            /* Pop previous path segment */
            if (out_len > 1 && out[out_len - 1] == '/') {
                out_len--;
            }
            while (out_len > 0 && out[out_len - 1] != '/') {
                out_len--;
            }
            if (out_len == 0 && dec[0] == '/') {
                out[out_len++] = '/';
            }
            continue;
        }

        if (out_len > 0 && out[out_len - 1] != '/') {
            if (out_len + 1 >= out_cap) return -1;
            out[out_len++] = '/';
        }
        if (out_len + seg_len >= out_cap) {
            return -1;
        }
        memcpy(out + out_len, dec + seg_start, seg_len);
        out_len += seg_len;
    }

    if (out_len == 0) {
        out[out_len++] = '/';
    }
    out[out_len] = '\0';
    return (int)out_len;
}

int rasp_whitelist_match_uri(const rasp_whitelist_t *wl, const char *uri, const char *rule_id) {
    if (!wl || wl->count == 0 || !uri) {
        return 0;
    }

    char norm[RASP_WL_MAX_URI_NORM];
    int norm_len = wl_normalize_uri_path(uri, norm, sizeof(norm));
    if (norm_len <= 0) {
        return 0;
    }
    size_t ulen = (size_t)norm_len;

    for (size_t i = 0; i < wl->count; i++) {
        const rasp_wl_entry_t *e = &wl->entries[i];
        if (e->type != RASP_WL_URI) continue;
        if (!rule_matches(e->rule, rule_id)) continue;

        size_t plen = e->pattern_len;
        /* Ignore trailing '/' in pattern unless pattern is "/" */
        while (plen > 1 && e->pattern[plen - 1] == '/') {
            plen--;
        }

        if (plen == 1 && e->pattern[0] == '/') {
            if (norm[0] == '/') {
                return 1;
            }
            continue;
        }

        /* Must match at path segment boundary (exact match or followed by '/') */
        if (ulen >= plen && memcmp(norm, e->pattern, plen) == 0 &&
            (ulen == plen || norm[plen] == '/')) {
            return 1;
        }
    }
    return 0;
}

int rasp_whitelist_match_sql(const rasp_whitelist_t *wl, const char *sql, size_t sql_len, const char *rule_id) {
    if (!wl || wl->count == 0 || !sql || sql_len == 0) {
        return 0;
    }
    size_t skip = 0;
    while (skip < sql_len && wl_is_ws((unsigned char)sql[skip])) {
        skip++;
    }
    const char *s = sql + skip;
    size_t slen   = sql_len - skip;

    for (size_t i = 0; i < wl->count; i++) {
        const rasp_wl_entry_t *e = &wl->entries[i];
        if (e->type != RASP_WL_SQL_PREFIX) continue;
        if (!rule_matches(e->rule, rule_id)) continue;
        if (wl_starts_with_ci(s, slen, e->pattern, e->pattern_len)) {
            return 1;
        }
    }
    return 0;
}

int rasp_whitelist_match_stack(const rasp_whitelist_t *wl, const char *const *frames, size_t frame_count, const char *rule_id) {
    if (!wl || wl->count == 0 || !frames || frame_count == 0) {
        return 0;
    }
    for (size_t i = 0; i < wl->count; i++) {
        const rasp_wl_entry_t *e = &wl->entries[i];
        if (e->type != RASP_WL_FILE) continue;
        if (!rule_matches(e->rule, rule_id)) continue;
        for (size_t f = 0; f < frame_count; f++) {
            if (frames[f] && strcmp(frames[f], e->pattern) == 0) {
                return 1;
            }
        }
    }
    return 0;
}
