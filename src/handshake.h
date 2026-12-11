#ifndef PHOENIX_DROVER_HANDSHAKE_H
#define PHOENIX_DROVER_HANDSHAKE_H

#include <stdint.h>

typedef enum {
    PH_OK = 0,
    PH_ERR_IO = -1,
    PH_ERR_PROTO = -2,
    PH_ERR_AUTH = -3,
    PH_ERR_DENIED = -4,
    PH_ERR_ARGS = -5
} ph_status;

typedef struct {
    void *ctx;
    /* Write the whole buffer. 0 on success, -1 on failure. */
    int (*write_all)(void *ctx, const uint8_t *data, int len);
    /* Read at least one byte, up to cap. >0 count, 0 clean EOF, -1 error. */
    int (*read_some)(void *ctx, uint8_t *data, int cap);
} ph_io;

typedef struct {
    int family; /* 4 or 6 */
    uint8_t ip[16];
    uint16_t port; /* host byte order */
} ph_endpoint;

typedef struct {
    const char *user; /* NULL or empty: no auth */
    const char *pass;
} ph_auth;

int ph_http_connect(ph_io *io, const ph_endpoint *dest, const ph_auth *auth);
int ph_socks5_connect(ph_io *io, const ph_endpoint *dest, const ph_auth *auth);
const char *ph_status_str(int status);

#endif
