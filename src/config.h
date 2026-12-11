#ifndef PHOENIX_DROVER_CONFIG_H
#define PHOENIX_DROVER_CONFIG_H

#include <stddef.h>

typedef enum {
    CFG_DIRECT = 0,
    CFG_HTTP = 1,
    CFG_SOCKS5 = 2
} cfg_kind;

typedef struct {
    cfg_kind kind;
    char host[256];
    int port;
    char user[192];
    char pass[192];
    int udp_decoy;
    int udp_delay_ms;
    int handshake_timeout_ms;
    int log_debug;
} drover_config;

void config_defaults(drover_config *out);

/* Parse a drover.ini body. On success returns 0 and fills *out (starting from
   defaults). On failure returns -1 and writes a short message into err. */
int config_parse(const char *text, drover_config *out, char *err, size_t err_len);

#endif
