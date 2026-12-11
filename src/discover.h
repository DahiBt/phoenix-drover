#ifndef PHOENIX_DROVER_DISCOVER_H
#define PHOENIX_DROVER_DISCOVER_H

#include <stddef.h>
#include <stdint.h>

/* Discord voice IP-discovery request.
   Phoenix's media engine (discord_media_core.dll from the development package
   2.0.101081) classifies a datagram as discovery when its length is 74 and
   the header bytes are 00, type, 00, 0x46. Type 1 is the request the client
   sends; type 2 is the server's answer. Decoys belong in front of a request. */
enum {
    DISCOVER_PACKET_LEN = 74,
    DISCOVER_TYPE_REQUEST = 1,
    DISCOVER_LENGTH_FIELD = 70
};

int discover_is_ip_request(const uint8_t *data, size_t len);

#endif
