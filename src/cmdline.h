#ifndef PHOENIX_DROVER_CMDLINE_H
#define PHOENIX_DROVER_CMDLINE_H

#include <stddef.h>

/* Copy the command line with Chromium-style proxy switches removed:
   --proxy-server, --proxy-bypass-list, --proxy-pac-url, --no-proxy-server.
   A switch that does not contain '=' also drops the following value token.
   Returns 0, or -1 if the result does not fit. */
int cmdline_strip_proxy(const char *in, char *out, size_t out_cap);

#endif
