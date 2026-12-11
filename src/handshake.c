#include "handshake.h"

#include <stdio.h>
#include <string.h>

const char *ph_status_str(int status) {
    switch (status) {
    case PH_OK:
        return "ok";
    case PH_ERR_IO:
        return "i/o error";
    case PH_ERR_PROTO:
        return "protocol error";
    case PH_ERR_AUTH:
        return "proxy authentication failed";
    case PH_ERR_DENIED:
        return "proxy refused the connection";
    case PH_ERR_ARGS:
        return "bad arguments";
    default:
        return "unknown error";
    }
}

static int write_all(ph_io *io, const uint8_t *data, int len) {
    if (io == NULL || io->write_all == NULL) {
        return -1;
    }
    if (len < 0) {
        return -1;
    }
    if (len == 0) {
        return 0;
    }
    return io->write_all(io->ctx, data, len);
}

static int read_exact(ph_io *io, uint8_t *buf, int n) {
    int off = 0;
    if (n < 0) {
        return -1;
    }
    while (off < n) {
        int r = io->read_some(io->ctx, buf + off, n - off);
        if (r < 0) {
            return -1;
        }
        if (r == 0) {
            return -1;
        }
        off += r;
    }
    return 0;
}

static int b64_encode(const uint8_t *in, int len, char *out, int out_cap) {
    static const char tab[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    int i = 0;
    int w = 0;
    if (len < 0 || out_cap <= 0) {
        return -1;
    }
    while (i + 3 <= len) {
        unsigned v = ((unsigned)in[i] << 16) | ((unsigned)in[i + 1] << 8) | (unsigned)in[i + 2];
        if (w + 4 >= out_cap) {
            return -1;
        }
        out[w++] = tab[(v >> 18) & 63];
        out[w++] = tab[(v >> 12) & 63];
        out[w++] = tab[(v >> 6) & 63];
        out[w++] = tab[v & 63];
        i += 3;
    }
    if (i < len) {
        unsigned v = (unsigned)in[i] << 16;
        if (i + 1 < len) {
            v |= (unsigned)in[i + 1] << 8;
        }
        if (w + 4 >= out_cap) {
            return -1;
        }
        out[w++] = tab[(v >> 18) & 63];
        out[w++] = tab[(v >> 12) & 63];
        if (i + 1 < len) {
            out[w++] = tab[(v >> 6) & 63];
            out[w++] = '=';
        } else {
            out[w++] = '=';
            out[w++] = '=';
        }
    }
    if (w >= out_cap) {
        return -1;
    }
    out[w] = '\0';
    return w;
}

static int format_host(const ph_endpoint *dest, char *host, size_t cap, int with_port) {
    int n;
    if (dest->family == 4) {
        if (with_port) {
            n = snprintf(host, cap, "%u.%u.%u.%u:%u",
                         dest->ip[0], dest->ip[1], dest->ip[2], dest->ip[3], dest->port);
        } else {
            n = snprintf(host, cap, "%u.%u.%u.%u",
                         dest->ip[0], dest->ip[1], dest->ip[2], dest->ip[3]);
        }
    } else if (dest->family == 6) {
        if (with_port) {
            n = snprintf(host, cap,
                         "[%02x%02x:%02x%02x:%02x%02x:%02x%02x:%02x%02x:%02x%02x:%02x%02x:%02x%02x]:%u",
                         dest->ip[0], dest->ip[1], dest->ip[2], dest->ip[3],
                         dest->ip[4], dest->ip[5], dest->ip[6], dest->ip[7],
                         dest->ip[8], dest->ip[9], dest->ip[10], dest->ip[11],
                         dest->ip[12], dest->ip[13], dest->ip[14], dest->ip[15],
                         dest->port);
        } else {
            n = snprintf(host, cap,
                         "%02x%02x:%02x%02x:%02x%02x:%02x%02x:%02x%02x:%02x%02x:%02x%02x:%02x%02x",
                         dest->ip[0], dest->ip[1], dest->ip[2], dest->ip[3],
                         dest->ip[4], dest->ip[5], dest->ip[6], dest->ip[7],
                         dest->ip[8], dest->ip[9], dest->ip[10], dest->ip[11],
                         dest->ip[12], dest->ip[13], dest->ip[14], dest->ip[15]);
        }
    } else {
        return -1;
    }
    if (n < 0 || (size_t)n >= cap) {
        return -1;
    }
    return 0;
}

static int endpoint_ok(const ph_endpoint *dest) {
    if (dest == NULL) {
        return 0;
    }
    if (dest->family != 4 && dest->family != 6) {
        return 0;
    }
    if (dest->port == 0) {
        return 0;
    }
    return 1;
}

static int auth_present(const ph_auth *auth) {
    if (auth == NULL) {
        return 0;
    }
    if (auth->user != NULL && auth->user[0] != '\0') {
        return 1;
    }
    if (auth->pass != NULL && auth->pass[0] != '\0') {
        return 1;
    }
    return 0;
}

int ph_http_connect(ph_io *io, const ph_endpoint *dest, const ph_auth *auth) {
    char hostport[128];
    char req[1024];
    char b64[400];
    uint8_t acc[4096];
    int acc_n = 0;
    int header_end = -1;
    int status = 0;
    int i;
    int n;
    const char *user = "";
    const char *pass = "";

    if (io == NULL || !endpoint_ok(dest)) {
        return PH_ERR_ARGS;
    }
    if (format_host(dest, hostport, sizeof hostport, 1) != 0) {
        return PH_ERR_ARGS;
    }
    if (auth_present(auth)) {
        char raw[400];
        int raw_n;
        user = auth->user != NULL ? auth->user : "";
        pass = auth->pass != NULL ? auth->pass : "";
        raw_n = snprintf(raw, sizeof raw, "%s:%s", user, pass);
        if (raw_n < 0 || raw_n >= (int)sizeof raw) {
            return PH_ERR_ARGS;
        }
        if (b64_encode((const uint8_t *)raw, raw_n, b64, (int)sizeof b64) < 0) {
            return PH_ERR_ARGS;
        }
        n = snprintf(req, sizeof req,
                     "CONNECT %s HTTP/1.1\r\n"
                     "Host: %s\r\n"
                     "Proxy-Authorization: Basic %s\r\n"
                     "Proxy-Connection: keep-alive\r\n"
                     "\r\n",
                     hostport, hostport, b64);
    } else {
        n = snprintf(req, sizeof req,
                     "CONNECT %s HTTP/1.1\r\n"
                     "Host: %s\r\n"
                     "Proxy-Connection: keep-alive\r\n"
                     "\r\n",
                     hostport, hostport);
    }
    if (n < 0 || n >= (int)sizeof req) {
        return PH_ERR_ARGS;
    }
    if (write_all(io, (const uint8_t *)req, n) != 0) {
        return PH_ERR_IO;
    }
    /* One byte at a time so a byte that follows the header block stays in the
       socket for the application. CONNECT replies are small. */
    while (acc_n + 1 < (int)sizeof acc) {
        int r = io->read_some(io->ctx, acc + acc_n, 1);
        if (r < 0) {
            return PH_ERR_IO;
        }
        if (r == 0) {
            return PH_ERR_PROTO;
        }
        acc_n += r;
        if (acc_n >= 4) {
            for (i = 0; i + 3 < acc_n; i++) {
                if (acc[i] == '\r' && acc[i + 1] == '\n' && acc[i + 2] == '\r' && acc[i + 3] == '\n') {
                    header_end = i;
                    break;
                }
            }
            if (header_end >= 0) {
                break;
            }
        }
    }
    if (header_end < 0) {
        return PH_ERR_PROTO;
    }
    if (acc_n < 12 || memcmp(acc, "HTTP/", 5) != 0) {
        return PH_ERR_PROTO;
    }
    for (i = 0; i < header_end; i++) {
        if (acc[i] == ' ') {
            if (i + 3 >= header_end || acc[i + 1] < '0' || acc[i + 1] > '9') {
                return PH_ERR_PROTO;
            }
            status = (acc[i + 1] - '0') * 100 + (acc[i + 2] - '0') * 10 + (acc[i + 3] - '0');
            break;
        }
    }
    if (status == 0) {
        return PH_ERR_PROTO;
    }
    if (status == 407) {
        return PH_ERR_AUTH;
    }
    if (status < 200 || status > 299) {
        return PH_ERR_DENIED;
    }
    return PH_OK;
}

static int socks_fail(uint8_t rep) {
    if (rep == 0x02) {
        return PH_ERR_DENIED;
    }
    if (rep == 0x01) {
        return PH_ERR_IO;
    }
    return PH_ERR_DENIED;
}

int ph_socks5_connect(ph_io *io, const ph_endpoint *dest, const ph_auth *auth) {
    uint8_t greet[4];
    uint8_t grepr[2];
    uint8_t req[4 + 1 + 255 + 2];
    uint8_t head[4];
    int req_n;
    int use_auth;

    if (io == NULL || !endpoint_ok(dest)) {
        return PH_ERR_ARGS;
    }
    use_auth = auth_present(auth);
    if (use_auth) {
        greet[0] = 0x05;
        greet[1] = 0x01;
        greet[2] = 0x02;
        if (write_all(io, greet, 3) != 0) {
            return PH_ERR_IO;
        }
    } else {
        greet[0] = 0x05;
        greet[1] = 0x01;
        greet[2] = 0x00;
        if (write_all(io, greet, 3) != 0) {
            return PH_ERR_IO;
        }
    }
    if (read_exact(io, grepr, 2) != 0) {
        return PH_ERR_IO;
    }
    if (grepr[0] != 0x05) {
        return PH_ERR_PROTO;
    }
    if (grepr[1] == 0xFF) {
        return PH_ERR_AUTH;
    }
    if (use_auth) {
        const char *user = auth->user != NULL ? auth->user : "";
        const char *pass = auth->pass != NULL ? auth->pass : "";
        size_t ulen = strlen(user);
        size_t plen = strlen(pass);
        uint8_t authbuf[2 + 255 + 1 + 255];
        uint8_t arep[2];
        int an;
        if (grepr[1] != 0x02) {
            return PH_ERR_AUTH;
        }
        if (ulen > 255 || plen > 255) {
            return PH_ERR_ARGS;
        }
        authbuf[0] = 0x01;
        authbuf[1] = (uint8_t)ulen;
        memcpy(authbuf + 2, user, ulen);
        authbuf[2 + ulen] = (uint8_t)plen;
        memcpy(authbuf + 3 + ulen, pass, plen);
        an = (int)(3 + ulen + plen);
        if (write_all(io, authbuf, an) != 0) {
            return PH_ERR_IO;
        }
        if (read_exact(io, arep, 2) != 0) {
            return PH_ERR_IO;
        }
        if (arep[0] != 0x01) {
            return PH_ERR_PROTO;
        }
        if (arep[1] != 0x00) {
            return PH_ERR_AUTH;
        }
    } else if (grepr[1] != 0x00) {
        return PH_ERR_AUTH;
    }

    req[0] = 0x05;
    req[1] = 0x01;
    req[2] = 0x00;
    if (dest->family == 4) {
        req[3] = 0x01;
        memcpy(req + 4, dest->ip, 4);
        req[8] = (uint8_t)(dest->port >> 8);
        req[9] = (uint8_t)(dest->port & 0xFF);
        req_n = 10;
    } else {
        req[3] = 0x04;
        memcpy(req + 4, dest->ip, 16);
        req[20] = (uint8_t)(dest->port >> 8);
        req[21] = (uint8_t)(dest->port & 0xFF);
        req_n = 22;
    }
    if (write_all(io, req, req_n) != 0) {
        return PH_ERR_IO;
    }
    if (read_exact(io, head, 4) != 0) {
        return PH_ERR_IO;
    }
    if (head[0] != 0x05) {
        return PH_ERR_PROTO;
    }
    if (head[1] != 0x00) {
        return socks_fail(head[1]);
    }
    if (head[3] == 0x01) {
        uint8_t rest[4 + 2];
        if (read_exact(io, rest, 6) != 0) {
            return PH_ERR_IO;
        }
    } else if (head[3] == 0x04) {
        uint8_t rest[16 + 2];
        if (read_exact(io, rest, 18) != 0) {
            return PH_ERR_IO;
        }
    } else if (head[3] == 0x03) {
        uint8_t lenb;
        uint8_t rest[255 + 2];
        if (read_exact(io, &lenb, 1) != 0) {
            return PH_ERR_IO;
        }
        if (read_exact(io, rest, (int)lenb + 2) != 0) {
            return PH_ERR_IO;
        }
    } else {
        return PH_ERR_PROTO;
    }
    return PH_OK;
}
