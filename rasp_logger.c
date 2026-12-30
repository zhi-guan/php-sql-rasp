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

#define RASP_LOG_MAX_SQL_LEN   2048
#define RASP_LOG_MAX_PARAM_LEN 512
#define RASP_LOG_LINE_BUF_CAP  12288 /* 12 KB fixed stack buffer: ZERO malloc/free */

void rasp_ratelimiter_init(rasp_ratelimiter_t *rl) {
    memset(rl, 0, sizeof(*rl));
}

static unsigned long djb2_hash2(const char *a, const char *b) {
    unsigned long h = 5381;
    if (a) {
        while (*a) {
            h = ((h << 5) + h) + (unsigned char)(*a++);
        }
    }
    h = ((h << 5) + h) + (unsigned char)'|';
    if (b) {
        while (*b) {
            h = ((h << 5) + h) + (unsigned char)(*b++);
        }
    }
    return h ? h : 1;
}

int rasp_ratelimiter_allow(rasp_ratelimiter_t *rl, const char *key1, const char *key2, long limit_per_min, time_t now) {
    if (!rl || limit_per_min <= 0) {
        return 1;
    }
    unsigned long h = djb2_hash2(key1, key2);
    size_t idx = h % RASP_RL_BUCKETS;
    rasp_rl_slot_t *slot = &rl->slots[idx];

    if (slot->hash != h || (now - slot->window_start) >= 60) {
        slot->hash         = h;
        slot->window_start = now;
        slot->count        = 1;
        return 1;
    }

    if ((long)slot->count < limit_per_min) {
        slot->count++;
        return 1;
    }
    return 0;
}

static void write_all_fd(int fd, const char *data, size_t len) {
    size_t off = 0;
    while (off < len) {
        ssize_t n = write(fd, data + off, len - off);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            break;
        }
        off += (size_t)n;
    }
}

static void append_kv_str(rasp_fbuf_t *buf, const char *key, const char *val, int comma_before) {
    if (comma_before) {
        rasp_fbuf_append_char(buf, ',');
    }
    rasp_fbuf_append_char(buf, '"');
    rasp_fbuf_append_cstr(buf, key);
    rasp_fbuf_append(buf, "\":", 2);
    if (val) {
        rasp_fbuf_append_json_escaped(buf, val, strlen(val));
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
    append_kv_str(&buf, "ts", ts_buf, 0);
    append_kv_str(&buf, "service", ev->service_name ? ev->service_name : "php-service", 1);
    append_kv_str(&buf, "mode", ev->mode_str ? ev->mode_str : "audit", 1);
    append_kv_str(&buf, "action", ev->action_str ? ev->action_str : "logged", 1);
    append_kv_str(&buf, "rule", ev->rule_id ? ev->rule_id : "UNKNOWN", 1);
    append_kv_str(&buf, "driver", ev->driver ? ev->driver : "unknown", 1);
    append_kv_str(&buf, "uri", ev->uri, 1);
    append_kv_str(&buf, "method", ev->method, 1);
    append_kv_str(&buf, "client_ip", ev->client_ip, 1);

    rasp_fbuf_append_cstr(&buf, ",\"matched_param\":");
    if (ev->matched_input) {
        rasp_fbuf_append_char(&buf, '{');
        append_kv_str(&buf, "source", ev->matched_input->source, 0);
        append_kv_str(&buf, "key", ev->matched_input->key, 1);
        rasp_fbuf_append_cstr(&buf, ",\"value\":");
        size_t vlen = ev->matched_input->val_len;
        if (vlen > RASP_LOG_MAX_PARAM_LEN) {
            vlen = RASP_LOG_MAX_PARAM_LEN;
        }
        rasp_fbuf_append_json_escaped(&buf, ev->matched_input->val ? ev->matched_input->val : "", vlen);
        rasp_fbuf_append_char(&buf, '}');
    } else {
        rasp_fbuf_append_cstr(&buf, "null");
    }

    rasp_fbuf_append_cstr(&buf, ",\"sql\":");
    if (ev->sql) {
        size_t slen = ev->sql_len;
        if (slen > RASP_LOG_MAX_SQL_LEN) {
            slen = RASP_LOG_MAX_SQL_LEN;
        }
        rasp_fbuf_append_json_escaped(&buf, ev->sql, slen);
    } else {
        rasp_fbuf_append_cstr(&buf, "null");
    }

    rasp_fbuf_append_cstr(&buf, ",\"stack\":[");
    for (size_t i = 0; i < ev->stack_count; i++) {
        if (i > 0) {
            rasp_fbuf_append_char(&buf, ',');
        }
        const char *fr = ev->stack_frames[i];
        if (fr) {
            rasp_fbuf_append_json_escaped(&buf, fr, strlen(fr));
        } else {
            rasp_fbuf_append_cstr(&buf, "null");
        }
    }
    rasp_fbuf_append_cstr(&buf, "]}\n");

    if (buf.len == 0) {
        return;
    }

    /* Guarantee trailing newline even if truncated */
    if (buf.truncated) {
        buf.data[buf.len - 1] = '\n';
    }

    int written = 0;
    if (log_path && log_path[0] != '\0') {
        int fd = open(log_path, O_WRONLY | O_CREAT | O_APPEND, 0644);
        if (fd >= 0) {
            ssize_t n = write(fd, buf.data, buf.len);
            if (n == (ssize_t)buf.len) {
                written = 1;
            }
            close(fd);
        }
    }

    if (!written) {
        write_all_fd(STDERR_FILENO, buf.data, buf.len);
    }
}
