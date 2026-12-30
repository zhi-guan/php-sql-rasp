#if !defined(_POSIX_C_SOURCE) && !defined(_GNU_SOURCE)
# define _POSIX_C_SOURCE 200809L
#endif

#include "rasp_logger.h"
#include "rasp_json.h"

#include <string.h>
#include <stdio.h>
#include <fcntl.h>
#include <unistd.h>
#include <errno.h>

/*
 * Strict per-field escaped byte caps ensure the worst-case total JSON line
 * (~21 KB) ALWAYS fits inside RASP_LOG_LINE_BUF_CAP (32 KB), so an oversized
 * URI or control-char flood can NEVER crowd out the "sql" field or break JSON!
 */
#define RASP_LOG_MAX_META_ESC    128
#define RASP_LOG_MAX_URI_ESC     1024
#define RASP_LOG_MAX_KEY_ESC     256
#define RASP_LOG_MAX_PARAM_RAW   512
#define RASP_LOG_MAX_PARAM_ESC   1024
#define RASP_LOG_MAX_SQL_RAW     2048
#define RASP_LOG_MAX_SQL_ESC     4096
#define RASP_LOG_MAX_FRAME_ESC   384
#define RASP_LOG_MAX_FRAMES      32
#define RASP_LOG_LINE_BUF_CAP    32768 /* 32 KB fixed stack buffer: ZERO malloc/free */

static rasp_log_fallback_fn g_fallback_fn = NULL;

void rasp_log_set_fallback(rasp_log_fallback_fn fn) {
    g_fallback_fn = fn;
}

void rasp_ratelimiter_init(rasp_ratelimiter_t *rl) {
    memset(rl, 0, sizeof(*rl));
}

static unsigned long hash_str(unsigned long h, const char *s) {
    if (s) {
        while (*s) {
            h = ((h << 5) + h) + (unsigned char)(*s++);
        }
    }
    return ((h << 5) + h) + (unsigned char)'|';
}

int rasp_ratelimiter_allow(
    rasp_ratelimiter_t *rl,
    const char *const *frames,
    size_t frame_count,
    const char *rule_id,
    long limit_per_min,
    time_t now,
    unsigned long *suppressed
) {
    if (suppressed) {
        *suppressed = 0;
    }
    if (!rl || limit_per_min <= 0) {
        return 1;
    }
    unsigned long h = hash_str(5381, rule_id);
    for (size_t i = 0; i < frame_count; i++) {
        h = hash_str(h, frames[i]);
    }
    if (h == 0) {
        h = 1;
    }
    rasp_rl_slot_t *slot = &rl->slots[h % RASP_RL_BUCKETS];

    if (slot->hash != h || (now - slot->window_start) >= 60) {
        if (suppressed && slot->hash == h) {
            *suppressed = slot->suppressed;
        }
        slot->hash         = h;
        slot->window_start = now;
        slot->count        = 1;
        slot->suppressed   = 0;
        return 1;
    }

    if ((long)slot->count < limit_per_min) {
        slot->count++;
        return 1;
    }
    slot->suppressed++;
    return 0;
}

static int write_all_fd(int fd, const char *data, size_t len) {
    size_t off = 0;
    while (off < len) {
        ssize_t n = write(fd, data + off, len - off);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            return 0;
        }
        if (n == 0) {
            return 0;
        }
        off += (size_t)n;
    }
    return 1;
}

static void append_kv_str_bounded(
    rasp_fbuf_t *buf,
    const char *key,
    const char *val,
    size_t max_raw_len,
    size_t max_esc_len,
    int comma_before
) {
    if (comma_before) {
        rasp_fbuf_append_char(buf, ',');
    }
    rasp_fbuf_append_char(buf, '"');
    rasp_fbuf_append_cstr(buf, key);
    rasp_fbuf_append(buf, "\":", 2);
    if (val) {
        /* Use strnlen-like scan bounded by max_raw_len so giant strings (e.g. 1MB URL) are O(max_raw_len) */
        size_t len = 0;
        while (len < max_raw_len && val[len] != '\0') {
            len++;
        }
        rasp_fbuf_append_json_escaped_bounded(buf, val, len, max_esc_len);
    } else {
        rasp_fbuf_append(buf, "null", 4);
    }
}

void rasp_log_emit(const char *log_path, const rasp_log_event_t *ev) {
    if (!ev) {
        return;
    }

    char line_storage[RASP_LOG_LINE_BUF_CAP];
    rasp_fbuf_t buf;
    rasp_fbuf_init(&buf, line_storage, sizeof(line_storage));

    char ts_buf[40];
    time_t now = time(NULL);
    struct tm tm_now;
    if (localtime_r(&now, &tm_now) != NULL) {
        strftime(ts_buf, sizeof(ts_buf), "%Y-%m-%dT%H:%M:%S%z", &tm_now);
    } else {
        snprintf(ts_buf, sizeof(ts_buf), "%ld", (long)now);
    }

    rasp_fbuf_append_char(&buf, '{');
    append_kv_str_bounded(&buf, "ts", ts_buf, 64, 64, 0);
    append_kv_str_bounded(&buf, "service", ev->service_name ? ev->service_name : "php-service", 128, RASP_LOG_MAX_META_ESC, 1);
    append_kv_str_bounded(&buf, "mode", ev->mode_str ? ev->mode_str : "audit", 32, 32, 1);
    append_kv_str_bounded(&buf, "action", ev->action_str ? ev->action_str : "logged", 32, 32, 1);
    append_kv_str_bounded(&buf, "rule", ev->rule_id ? ev->rule_id : "UNKNOWN", 64, 64, 1);
    append_kv_str_bounded(&buf, "driver", ev->driver ? ev->driver : "unknown", 64, 64, 1);
    append_kv_str_bounded(&buf, "uri", ev->uri, 1024, RASP_LOG_MAX_URI_ESC, 1);
    append_kv_str_bounded(&buf, "method", ev->method, 32, 32, 1);
    append_kv_str_bounded(&buf, "client_ip", ev->client_ip, 128, RASP_LOG_MAX_META_ESC, 1);

    rasp_fbuf_append_cstr(&buf, ",\"matched_param\":");
    if (ev->matched_input) {
        rasp_fbuf_append_char(&buf, '{');
        append_kv_str_bounded(&buf, "source", ev->matched_input->source, 32, 32, 0);
        append_kv_str_bounded(&buf, "key", ev->matched_input->key, 256, RASP_LOG_MAX_KEY_ESC, 1);
        rasp_fbuf_append_cstr(&buf, ",\"value\":");
        size_t vlen = ev->matched_input->val_len;
        if (vlen > RASP_LOG_MAX_PARAM_RAW) {
            vlen = RASP_LOG_MAX_PARAM_RAW;
        }
        rasp_fbuf_append_json_escaped_bounded(
            &buf,
            ev->matched_input->val ? ev->matched_input->val : "",
            vlen,
            RASP_LOG_MAX_PARAM_ESC
        );
        rasp_fbuf_append_char(&buf, '}');
    } else {
        rasp_fbuf_append_cstr(&buf, "null");
    }

    rasp_fbuf_append_cstr(&buf, ",\"sql\":");
    if (ev->sql) {
        size_t slen = ev->sql_len;
        if (slen > RASP_LOG_MAX_SQL_RAW) {
            slen = RASP_LOG_MAX_SQL_RAW;
        }
        rasp_fbuf_append_json_escaped_bounded(&buf, ev->sql, slen, RASP_LOG_MAX_SQL_ESC);
    } else {
        rasp_fbuf_append_cstr(&buf, "null");
    }

    rasp_fbuf_append_cstr(&buf, ",\"stack\":[");
    size_t max_frames = ev->stack_count;
    if (max_frames > RASP_LOG_MAX_FRAMES) {
        max_frames = RASP_LOG_MAX_FRAMES;
    }
    for (size_t i = 0; i < max_frames; i++) {
        if (i > 0) {
            rasp_fbuf_append_char(&buf, ',');
        }
        const char *fr = ev->stack_frames[i];
        if (fr) {
            size_t flen = 0;
            while (flen < RASP_LOG_MAX_FRAME_ESC && fr[flen] != '\0') {
                flen++;
            }
            rasp_fbuf_append_json_escaped_bounded(&buf, fr, flen, RASP_LOG_MAX_FRAME_ESC);
        } else {
            rasp_fbuf_append_cstr(&buf, "null");
        }
    }
    rasp_fbuf_append_char(&buf, ']');
    if (ev->suppressed > 0) {
        char num[48];
        snprintf(num, sizeof(num), ",\"suppressed\":%lu", ev->suppressed);
        rasp_fbuf_append_cstr(&buf, num);
    }
    rasp_fbuf_append_cstr(&buf, "}\n");

    if (buf.len == 0) {
        return;
    }

    int written = 0;
    if (log_path && log_path[0] != '\0') {
        int fd = open(log_path, O_WRONLY | O_CREAT | O_APPEND, 0644);
        if (fd >= 0) {
            written = write_all_fd(fd, buf.data, buf.len);
            close(fd);
        }
    }

    if (!written) {
        if (g_fallback_fn) {
            /* Fallback sinks like php_log_err append their own newline */
            size_t msg_len = buf.len;
            if (msg_len > 0 && buf.data[msg_len - 1] == '\n') {
                buf.data[msg_len - 1] = '\0';
                msg_len--;
            }
            g_fallback_fn(buf.data, msg_len);
        } else {
            write_all_fd(STDERR_FILENO, buf.data, buf.len);
        }
    }
}
