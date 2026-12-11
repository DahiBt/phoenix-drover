#include "discover.h"

int discover_is_ip_request(const uint8_t *data, size_t len) {
    if (data == NULL || len != DISCOVER_PACKET_LEN) {
        return 0;
    }
    if (data[0] != 0x00 || data[1] != DISCOVER_TYPE_REQUEST) {
        return 0;
    }
    if (data[2] != 0x00 || data[3] != DISCOVER_LENGTH_FIELD) {
        return 0;
    }
    return 1;
}
