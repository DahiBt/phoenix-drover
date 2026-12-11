#include "config.h"

#include <stdio.h>
#include <string.h>

void config_defaults(drover_config *out) {
    memset(out, 0, sizeof(*out));
    out->kind = CFG_DIRECT;
    out->udp_decoy = 1;
    out->udp_delay_ms = 0;
    out->handshake_timeout_ms = 20000;
    out->log_debug = 0;
}

static void set_err(char *err, size_t err_len, const char *msg) {
    if (err == NULL || err_len == 0) {
        return;
    }
    snprintf(err, err_len, "%s", msg);
}

static int is_ws(char c) {
    return c == ' ' || c == '\t' || c == '\r' || c == '\n';
}

static char to_lower(char c) {
    if (c >= 'A' && c <= 'Z') {
        return (char)(c + 32);
    }
    return c;
}

static int hex_val(char c) {
    if (c >= '0' && c <= '9') {
        return c - '0';
    }
    if (c >= 'a' && c <= 'f') {
        return c - 'a' + 10;
    }
    if (c >= 'A' && c <= 'F') {
        return c - 'A' + 10;
    }
    return -1;
}

static int starts_with(const char *s, const char *prefix) {
    size_t n = strlen(prefix);
    return strncmp(s, prefix, n) == 0;
}

static int decode_userinfo(const char *s, size_t n, char *out, size_t out_cap) {
    size_t w = 0;
    size_t i = 0;
    if (out_cap == 0) {
        return -1;
    }
    while (i < n) {
        unsigned char ch;
        if (s[i] == '%' && i + 2 < n) {
            int hi = hex_val(s[i + 1]);
            int lo = hex_val(s[i + 2]);
            if (hi < 0 || lo < 0) {
                return -1;
            }
            ch = (unsigned char)((hi << 4) | lo);
            i += 3;
        } else {
            ch = (unsigned char)s[i];
            i += 1;
        }
        if (w + 1 >= out_cap) {
            return -1;
        }
        out[w++] = (char)ch;
    }
    out[w] = '\0';
    return 0;
}

static int parse_port(const char *s, int *port) {
    long v = 0;
    if (s == NULL || *s == '\0') {
        return -1;
    }
    for (const char *p = s; *p; p++) {
        if (*p < '0' || *p > '9') {
            return -1;
        }
        v = v * 10 + (*p - '0');
        if (v > 65535) {
            return -1;
        }
    }
    if (v < 1) {
        return -1;
    }
    *port = (int)v;
    return 0;
}

static int parse_proxy_url(const char *url, drover_config *out, char *err, size_t err_len) {
    const char *p = url;
    const char *at;
    const char *hostport;
    const char *host_b;
    const char *host_e;
    const char *port_s;
    char host[256];
    size_t host_n;

    while (*p && is_ws(*p)) {
        p++;
    }
    if (*p == '\0' || strcmp(p, "direct") == 0) {
        out->kind = CFG_DIRECT;
        out->host[0] = '\0';
        out->port = 0;
        out->user[0] = '\0';
        out->pass[0] = '\0';
        return 0;
    }
    if (starts_with(p, "https://")) {
        set_err(err, err_len, "proxy URL must be http:// or socks5:// (the hop to the proxy is not TLS)");
        return -1;
    }
    if (starts_with(p, "socks4://") || starts_with(p, "socks4a://")) {
        set_err(err, err_len, "socks4 is not supported");
        return -1;
    }
    if (starts_with(p, "http://")) {
        out->kind = CFG_HTTP;
        p += 7;
    } else if (starts_with(p, "socks5h://")) {
        out->kind = CFG_SOCKS5;
        p += 10;
    } else if (starts_with(p, "socks5://")) {
        out->kind = CFG_SOCKS5;
        p += 9;
    } else {
        set_err(err, err_len, "proxy must be empty, direct, http://, or socks5://");
        return -1;
    }
    if (strchr(p, '/') != NULL || strchr(p, ' ') != NULL || strchr(p, '?') != NULL) {
        set_err(err, err_len, "proxy URL must be scheme://[user:pass@]host:port");
        return -1;
    }
    at = strrchr(p, '@');
    hostport = p;
    out->user[0] = '\0';
    out->pass[0] = '\0';
    if (at != NULL) {
        const char *colon = NULL;
        const char *u;
        for (u = p; u < at; u++) {
            if (*u == ':') {
                colon = u;
                break;
            }
        }
        if (colon == NULL) {
            if (decode_userinfo(p, (size_t)(at - p), out->user, sizeof out->user) != 0) {
                set_err(err, err_len, "proxy username is invalid or too long");
                return -1;
            }
        } else {
            if (decode_userinfo(p, (size_t)(colon - p), out->user, sizeof out->user) != 0 ||
                decode_userinfo(colon + 1, (size_t)(at - colon - 1), out->pass, sizeof out->pass) != 0) {
                set_err(err, err_len, "proxy userinfo is invalid or too long");
                return -1;
            }
        }
        hostport = at + 1;
    }
    if (*hostport == '[') {
        const char *rb = strchr(hostport, ']');
        if (rb == NULL || rb[1] != ':') {
            set_err(err, err_len, "IPv6 proxy host must look like [addr]:port");
            return -1;
        }
        host_b = hostport + 1;
        host_e = rb;
        port_s = rb + 2;
    } else {
        const char *colon = strrchr(hostport, ':');
        if (colon == NULL || colon == hostport) {
            set_err(err, err_len, "proxy URL needs an explicit port");
            return -1;
        }
        host_b = hostport;
        host_e = colon;
        port_s = colon + 1;
    }
    host_n = (size_t)(host_e - host_b);
    if (host_n == 0 || host_n >= sizeof host) {
        set_err(err, err_len, "proxy host is missing or too long");
        return -1;
    }
    memcpy(host, host_b, host_n);
    host[host_n] = '\0';
    if (parse_port(port_s, &out->port) != 0) {
        set_err(err, err_len, "proxy port must be 1-65535");
        return -1;
    }
    memcpy(out->host, host, host_n + 1);
    return 0;
}

static int parse_bool(const char *v, int *out) {
    if (strcmp(v, "1") == 0 || strcmp(v, "true") == 0 || strcmp(v, "yes") == 0 || strcmp(v, "on") == 0) {
        *out = 1;
        return 0;
    }
    if (strcmp(v, "0") == 0 || strcmp(v, "false") == 0 || strcmp(v, "no") == 0 || strcmp(v, "off") == 0) {
        *out = 0;
        return 0;
    }
    return -1;
}

static int parse_i(const char *v, int min_v, int max_v, int *out) {
    long n = 0;
    int neg = 0;
    const char *p = v;
    if (*p == '-') {
        neg = 1;
        p++;
    }
    if (*p == '\0') {
        return -1;
    }
    for (; *p; p++) {
        if (*p < '0' || *p > '9') {
            return -1;
        }
        n = n * 10 + (*p - '0');
        if (n > 1000000) {
            return -1;
        }
    }
    if (neg) {
        n = -n;
    }
    if (n < min_v) {
        n = min_v;
    }
    if (n > max_v) {
        n = max_v;
    }
    *out = (int)n;
    return 0;
}

int config_parse(const char *text, drover_config *out, char *err, size_t err_len) {
    const char *line = text;
    if (out == NULL) {
        set_err(err, err_len, "missing config");
        return -1;
    }
    config_defaults(out);
    if (text == NULL) {
        return 0;
    }
    while (*line) {
        const char *eol = line;
        char raw[1024];
        size_t n;
        char *eq;
        char *key;
        char *val;
        char *end;
        while (*eol && *eol != '\n') {
            eol++;
        }
        n = (size_t)(eol - line);
        if (n >= sizeof raw) {
            set_err(err, err_len, "config line is too long");
            return -1;
        }
        memcpy(raw, line, n);
        raw[n] = '\0';
        if (n > 0 && raw[n - 1] == '\r') {
            raw[n - 1] = '\0';
        }
        key = raw;
        while (*key && is_ws(*key)) {
            key++;
        }
        if (*key != '\0' && *key != '#' && *key != ';') {
            eq = strchr(key, '=');
            if (eq == NULL) {
                set_err(err, err_len, "config line is missing '='");
                return -1;
            }
            *eq = '\0';
            val = eq + 1;
            end = eq;
            while (end > key && is_ws(end[-1])) {
                end--;
            }
            *end = '\0';
            while (*val && is_ws(*val)) {
                val++;
            }
            end = val + strlen(val);
            while (end > val && is_ws(end[-1])) {
                end--;
            }
            *end = '\0';
            for (char *k = key; *k; k++) {
                *k = to_lower(*k);
            }
            if (strcmp(key, "proxy") == 0) {
                if (parse_proxy_url(val, out, err, err_len) != 0) {
                    return -1;
                }
            } else if (strcmp(key, "udp_decoy") == 0) {
                if (parse_bool(val, &out->udp_decoy) != 0) {
                    set_err(err, err_len, "udp_decoy must be true or false");
                    return -1;
                }
            } else if (strcmp(key, "udp_delay_ms") == 0) {
                if (parse_i(val, 0, 500, &out->udp_delay_ms) != 0) {
                    set_err(err, err_len, "udp_delay_ms must be a number");
                    return -1;
                }
            } else if (strcmp(key, "handshake_timeout_ms") == 0) {
                if (parse_i(val, 1000, 120000, &out->handshake_timeout_ms) != 0) {
                    set_err(err, err_len, "handshake_timeout_ms must be a number");
                    return -1;
                }
            } else if (strcmp(key, "log") == 0) {
                if (strcmp(val, "debug") == 0) {
                    out->log_debug = 1;
                } else if (strcmp(val, "info") == 0) {
                    out->log_debug = 0;
                } else {
                    set_err(err, err_len, "log must be info or debug");
                    return -1;
                }
            }
        }
        if (*eol == '\0') {
            break;
        }
        line = eol + 1;
    }
    set_err(err, err_len, "");
    return 0;
}
