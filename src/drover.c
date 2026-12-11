#define WIN32_LEAN_AND_MEAN
#define _WIN32_WINNT 0x0601

#include "cmdline.h"
#include "config.h"
#include "discover.h"
#include "drover.h"
#include "handshake.h"
#include "inject.h"
#include "version.h"

#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <winhttp.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "MinHook.h"

#define SOCK_SLOTS 512
#define DECOY_PER_SOCK 8
#define LOG_ERR 0
#define LOG_INFO 1
#define LOG_DBG 2

typedef BOOL(WINAPI *FnConnectEx)(SOCKET, const struct sockaddr *, int, PVOID, DWORD, LPDWORD, LPOVERLAPPED);

typedef struct {
    int family;
    uint16_t port;
    uint8_t addr[16];
} dest_key;

typedef struct {
    SOCKET sock;
    int used;
    int kind; /* 0 unknown, 1 udp, 2 tcp */
    int has_peer;
    struct sockaddr_storage peer;
    int peer_len;
    int decoy_n;
    dest_key decoy[DECOY_PER_SOCK];
} sock_rec;

static HMODULE g_module;
static DWORD g_tls = TLS_OUT_OF_INDEXES;
static CRITICAL_SECTION g_log_cs;
static CRITICAL_SECTION g_map_cs;
static HANDLE g_log = INVALID_HANDLE_VALUE;
static drover_config g_cfg;
static wchar_t g_dll_path[1024];
static wchar_t g_dll_dir[1024];
static char g_tag[128];
static uint8_t g_packet[2048];
static int g_packet_len;
static sock_rec g_slots[SOCK_SLOTS];
static struct sockaddr_storage g_proxy_addr[8];
static int g_proxy_len[8];
static int g_proxy_count;
static volatile LONG g_proxy_errs;
static volatile LONG g_tunnel_ok;
static volatile LONG g_udp_samples;
static volatile LONG g_table_warned;
static wchar_t g_cmd_w[32768];
static char g_cmd_a[32768];
static int g_cmd_on;

static int(WSAAPI *real_connect)(SOCKET, const struct sockaddr *, int);
static int(WSAAPI *real_WSAConnect)(SOCKET, const struct sockaddr *, int, LPWSABUF, LPWSABUF, LPQOS, LPQOS);
static int(WSAAPI *real_send)(SOCKET, const char *, int, int);
static int(WSAAPI *real_sendto)(SOCKET, const char *, int, int, const struct sockaddr *, int);
static int(WSAAPI *real_recv)(SOCKET, char *, int, int);
static int(WSAAPI *real_WSASend)(SOCKET, LPWSABUF, DWORD, LPDWORD, DWORD, LPWSAOVERLAPPED, LPWSAOVERLAPPED_COMPLETION_ROUTINE);
static int(WSAAPI *real_WSASendTo)(SOCKET, LPWSABUF, DWORD, LPDWORD, DWORD, const struct sockaddr *, int, LPWSAOVERLAPPED, LPWSAOVERLAPPED_COMPLETION_ROUTINE);
static int(WSAAPI *real_WSASendMsg)(SOCKET, LPWSAMSG, DWORD, LPDWORD, LPWSAOVERLAPPED, LPWSAOVERLAPPED_COMPLETION_ROUTINE);
static int(WSAAPI *real_closesocket)(SOCKET);
static int(WSAAPI *real_getpeername)(SOCKET, struct sockaddr *, int *);
static int(WSAAPI *real_WSAIoctl)(SOCKET, DWORD, LPVOID, DWORD, LPVOID, DWORD, LPDWORD, LPWSAOVERLAPPED, LPWSAOVERLAPPED_COMPLETION_ROUTINE);
static FnConnectEx real_ConnectEx;
static BOOL(WINAPI *real_CreateProcessW)(LPCWSTR, LPWSTR, LPSECURITY_ATTRIBUTES, LPSECURITY_ATTRIBUTES, BOOL, DWORD, LPVOID, LPCWSTR, LPSTARTUPINFOW, LPPROCESS_INFORMATION);
static BOOL(WINAPI *real_CreateProcessWithTokenW)(HANDLE, DWORD, LPCWSTR, LPWSTR, DWORD, LPVOID, LPCWSTR, LPSTARTUPINFOW, LPPROCESS_INFORMATION);
static DWORD(WINAPI *real_GetEnvironmentVariableA)(LPCSTR, LPSTR, DWORD);
static DWORD(WINAPI *real_GetEnvironmentVariableW)(LPCWSTR, LPWSTR, DWORD);
static LPWSTR(WINAPI *real_GetCommandLineW)(void);
static LPSTR(WINAPI *real_GetCommandLineA)(void);
static WINBOOL(WINAPI *real_GetIEProxy)(WINHTTP_CURRENT_USER_IE_PROXY_CONFIG *);
static WINBOOL(WINAPI *real_GetProxyForUrl)(HINTERNET, LPCWSTR, WINHTTP_AUTOPROXY_OPTIONS *, WINHTTP_PROXY_INFO *);
static WINBOOL(WINAPI *real_GetDefaultProxy)(WINHTTP_PROXY_INFO *);

static const unsigned char k_connectex_guid[16] = {
    0xb9, 0x07, 0xa2, 0x25, 0xf3, 0xdd, 0x60, 0x46,
    0x8e, 0xe9, 0x76, 0xe5, 0x8c, 0x74, 0x06, 0x3e};

static void wide_to_utf8(const wchar_t *w, char *out, size_t cap) {
    if (cap == 0) {
        return;
    }
    out[0] = '\0';
    if (w == NULL) {
        return;
    }
    WideCharToMultiByte(CP_UTF8, 0, w, -1, out, (int)cap, NULL, NULL);
    out[cap - 1] = '\0';
}

static void log_msg(int level, const char *fmt, ...) {
    char line[1400];
    char body[1100];
    SYSTEMTIME st;
    va_list ap;
    int n;
    DWORD wrote = 0;

    if (level == LOG_DBG && !g_cfg.log_debug) {
        return;
    }
    va_start(ap, fmt);
    vsnprintf(body, sizeof body, fmt, ap);
    va_end(ap);
    GetLocalTime(&st);
    n = snprintf(line, sizeof line, "%04u-%02u-%02u %02u:%02u:%02u.%03u pid=%lu %s %s %s\r\n",
                 st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond, st.wMilliseconds,
                 GetCurrentProcessId(), g_tag[0] ? g_tag : "drover",
                 level == LOG_ERR ? "ERROR" : (level == LOG_DBG ? "DEBUG" : "INFO"), body);
    if (n < 0) {
        return;
    }
    if (n >= (int)sizeof line) {
        n = (int)sizeof line - 1;
    }
    EnterCriticalSection(&g_log_cs);
    if (g_log != INVALID_HANDLE_VALUE) {
        WriteFile(g_log, line, (DWORD)n, &wrote, NULL);
    }
    LeaveCriticalSection(&g_log_cs);
    if (level == LOG_ERR) {
        OutputDebugStringA(line);
    }
}

static void log_open(const wchar_t *dir) {
    wchar_t path[1100];
    _snwprintf(path, sizeof path / sizeof path[0], L"%s\\phoenix-drover.log", dir);
    g_log = CreateFileW(path, FILE_APPEND_DATA, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
}

static int hook_enter(void) {
    if (g_tls == TLS_OUT_OF_INDEXES) {
        return 0;
    }
    if (TlsGetValue(g_tls) != NULL) {
        return 0;
    }
    TlsSetValue(g_tls, (void *)1);
    return 1;
}

static void hook_leave(void) {
    if (g_tls != TLS_OUT_OF_INDEXES) {
        TlsSetValue(g_tls, NULL);
    }
}

static sock_rec *slot_find(SOCKET s) {
    int i;
    for (i = 0; i < SOCK_SLOTS; i++) {
        if (g_slots[i].used && g_slots[i].sock == s) {
            return &g_slots[i];
        }
    }
    return NULL;
}

static sock_rec *slot_alloc(SOCKET s) {
    sock_rec *found = slot_find(s);
    int i;
    if (found != NULL) {
        return found;
    }
    for (i = 0; i < SOCK_SLOTS; i++) {
        if (!g_slots[i].used) {
            memset(&g_slots[i], 0, sizeof g_slots[i]);
            g_slots[i].used = 1;
            g_slots[i].sock = s;
            return &g_slots[i];
        }
    }
    if (InterlockedCompareExchange(&g_table_warned, 1, 0) == 0) {
        log_msg(LOG_ERR, "socket table is full; close tracking and one-shot decoys may repeat");
    }
    return NULL;
}

static void slot_drop(SOCKET s) {
    sock_rec *rec;
    EnterCriticalSection(&g_map_cs);
    rec = slot_find(s);
    if (rec != NULL) {
        rec->used = 0;
    }
    LeaveCriticalSection(&g_map_cs);
}

static int socket_is_udp(SOCKET s) {
    sock_rec *rec;
    int kind = 0;
    int typ = 0;
    int len = sizeof typ;

    EnterCriticalSection(&g_map_cs);
    rec = slot_find(s);
    if (rec != NULL && rec->kind != 0) {
        kind = rec->kind;
    }
    LeaveCriticalSection(&g_map_cs);
    if (kind != 0) {
        return kind == 1;
    }
    if (getsockopt(s, SOL_SOCKET, SO_TYPE, (char *)&typ, &len) != 0) {
        return 0;
    }
    kind = (typ == SOCK_DGRAM) ? 1 : 2;
    EnterCriticalSection(&g_map_cs);
    rec = slot_alloc(s);
    if (rec != NULL && rec->kind == 0) {
        rec->kind = kind;
    }
    LeaveCriticalSection(&g_map_cs);
    return kind == 1;
}

static int socket_is_stream(SOCKET s) {
    int typ = 0;
    int len = sizeof typ;
    sock_rec *rec;
    int kind = 0;

    EnterCriticalSection(&g_map_cs);
    rec = slot_find(s);
    if (rec != NULL && rec->kind != 0) {
        kind = rec->kind;
    }
    LeaveCriticalSection(&g_map_cs);
    if (kind != 0) {
        return kind == 2;
    }
    if (getsockopt(s, SOL_SOCKET, SO_TYPE, (char *)&typ, &len) != 0) {
        return 0;
    }
    kind = (typ == SOCK_DGRAM) ? 1 : (typ == SOCK_STREAM ? 2 : 0);
    if (kind == 0) {
        return 0;
    }
    EnterCriticalSection(&g_map_cs);
    rec = slot_alloc(s);
    if (rec != NULL && rec->kind == 0) {
        rec->kind = kind;
    }
    LeaveCriticalSection(&g_map_cs);
    return kind == 2;
}

static void remember_peer(SOCKET s, const struct sockaddr *sa, int len) {
    sock_rec *rec;
    if (sa == NULL || len <= 0 || len > (int)sizeof(struct sockaddr_storage)) {
        return;
    }
    EnterCriticalSection(&g_map_cs);
    rec = slot_alloc(s);
    if (rec != NULL) {
        memset(&rec->peer, 0, sizeof rec->peer);
        memcpy(&rec->peer, sa, (size_t)len);
        rec->peer_len = len;
        rec->has_peer = 1;
    }
    LeaveCriticalSection(&g_map_cs);
}

static int lookup_peer(SOCKET s, struct sockaddr *name, int *namelen) {
    sock_rec *rec;
    int n = 0;
    int ok = 0;
    struct sockaddr_storage peer;

    if (name == NULL || namelen == NULL) {
        return 0;
    }
    EnterCriticalSection(&g_map_cs);
    rec = slot_find(s);
    if (rec != NULL && rec->has_peer) {
        n = rec->peer_len;
        memcpy(&peer, &rec->peer, (size_t)n);
        ok = 1;
    }
    LeaveCriticalSection(&g_map_cs);
    if (!ok) {
        return 0;
    }
    if (*namelen < n) {
        *namelen = n;
        WSASetLastError(WSAEFAULT);
        return -1;
    }
    memcpy(name, &peer, (size_t)n);
    *namelen = n;
    return 1;
}

static int key_from_sa(const struct sockaddr *to, int tolen, dest_key *key) {
    memset(key, 0, sizeof *key);
    if (to == NULL || tolen <= 0) {
        return 1;
    }
    if (to->sa_family == AF_INET && tolen >= (int)sizeof(struct sockaddr_in)) {
        const struct sockaddr_in *in = (const struct sockaddr_in *)to;
        key->family = AF_INET;
        key->port = in->sin_port;
        memcpy(key->addr, &in->sin_addr, 4);
        return 1;
    }
    if (to->sa_family == AF_INET6 && tolen >= (int)sizeof(struct sockaddr_in6)) {
        const struct sockaddr_in6 *in6 = (const struct sockaddr_in6 *)to;
        key->family = AF_INET6;
        key->port = in6->sin6_port;
        memcpy(key->addr, &in6->sin6_addr, 16);
        return 1;
    }
    key->family = -1;
    return 1;
}

static int same_key(const dest_key *a, const dest_key *b) {
    return a->family == b->family && a->port == b->port && memcmp(a->addr, b->addr, 16) == 0;
}

/* 1 if this destination should get decoys now. */
static int decoy_claim(SOCKET s, const dest_key *key) {
    sock_rec *rec;
    int i;
    int claim = 1;

    EnterCriticalSection(&g_map_cs);
    rec = slot_alloc(s);
    if (rec != NULL) {
        for (i = 0; i < rec->decoy_n; i++) {
            if (same_key(&rec->decoy[i], key)) {
                claim = 0;
                break;
            }
        }
        if (claim && rec->decoy_n < DECOY_PER_SOCK) {
            rec->decoy[rec->decoy_n++] = *key;
        }
    }
    LeaveCriticalSection(&g_map_cs);
    return claim;
}

static void fmt_sa(const struct sockaddr *sa, int len, char *out, size_t cap) {
    if (sa == NULL) {
        snprintf(out, cap, "(connected)");
        return;
    }
    if (sa->sa_family == AF_INET && len >= (int)sizeof(struct sockaddr_in)) {
        const struct sockaddr_in *in = (const struct sockaddr_in *)sa;
        unsigned a = ntohl(in->sin_addr.s_addr);
        snprintf(out, cap, "%u.%u.%u.%u:%u", (a >> 24) & 255, (a >> 16) & 255, (a >> 8) & 255, a & 255, ntohs(in->sin_port));
        return;
    }
    if (sa->sa_family == AF_INET6 && len >= (int)sizeof(struct sockaddr_in6)) {
        const struct sockaddr_in6 *in6 = (const struct sockaddr_in6 *)sa;
        const unsigned char *b = (const unsigned char *)&in6->sin6_addr;
        snprintf(out, cap, "[%02x%02x:%02x%02x:%02x%02x:%02x%02x:%02x%02x:%02x%02x:%02x%02x:%02x%02x]:%u",
                 b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7], b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15],
                 ntohs(in6->sin6_port));
        return;
    }
    snprintf(out, cap, "af=%d", sa->sa_family);
}

static int is_loopback(const struct sockaddr *sa, int len) {
    if (sa == NULL) {
        return 0;
    }
    if (sa->sa_family == AF_INET && len >= (int)sizeof(struct sockaddr_in)) {
        unsigned a = ntohl(((const struct sockaddr_in *)sa)->sin_addr.s_addr);
        return (a >> 24) == 127;
    }
    if (sa->sa_family == AF_INET6 && len >= (int)sizeof(struct sockaddr_in6)) {
        const struct in6_addr *a = &((const struct sockaddr_in6 *)sa)->sin6_addr;
        unsigned v4;
        if (IN6_IS_ADDR_LOOPBACK(a)) {
            return 1;
        }
        if (IN6_IS_ADDR_V4MAPPED(a)) {
            memcpy(&v4, a->s6_addr + 12, 4);
            v4 = ntohl(v4);
            return (v4 >> 24) == 127;
        }
    }
    return 0;
}

static int endpoint_from_sa(const struct sockaddr *sa, int len, ph_endpoint *ep) {
    memset(ep, 0, sizeof *ep);
    if (sa->sa_family == AF_INET && len >= (int)sizeof(struct sockaddr_in)) {
        const struct sockaddr_in *in = (const struct sockaddr_in *)sa;
        ep->family = 4;
        memcpy(ep->ip, &in->sin_addr, 4);
        ep->port = ntohs(in->sin_port);
        return ep->port != 0;
    }
    if (sa->sa_family == AF_INET6 && len >= (int)sizeof(struct sockaddr_in6)) {
        const struct sockaddr_in6 *in6 = (const struct sockaddr_in6 *)sa;
        ep->port = ntohs(in6->sin6_port);
        if (IN6_IS_ADDR_V4MAPPED(&in6->sin6_addr)) {
            ep->family = 4;
            memcpy(ep->ip, in6->sin6_addr.s6_addr + 12, 4);
        } else {
            ep->family = 6;
            memcpy(ep->ip, &in6->sin6_addr, 16);
        }
        return ep->port != 0;
    }
    return 0;
}

static int sockaddr_is_proxy(const struct sockaddr *sa, int len) {
    int i;
    if (sa == NULL || g_proxy_count <= 0) {
        return 0;
    }
    for (i = 0; i < g_proxy_count; i++) {
        const struct sockaddr *p = (const struct sockaddr *)&g_proxy_addr[i];
        if (p->sa_family != sa->sa_family || len < g_proxy_len[i]) {
            continue;
        }
        if (p->sa_family == AF_INET) {
            const struct sockaddr_in *a = (const struct sockaddr_in *)sa;
            const struct sockaddr_in *b = (const struct sockaddr_in *)p;
            if (a->sin_port == b->sin_port && a->sin_addr.s_addr == b->sin_addr.s_addr) {
                return 1;
            }
        } else if (p->sa_family == AF_INET6) {
            const struct sockaddr_in6 *a = (const struct sockaddr_in6 *)sa;
            const struct sockaddr_in6 *b = (const struct sockaddr_in6 *)p;
            if (a->sin6_port == b->sin6_port && memcmp(&a->sin6_addr, &b->sin6_addr, sizeof a->sin6_addr) == 0) {
                return 1;
            }
        }
    }
    return 0;
}

static void ensure_wsa(void) {
    static volatile LONG once = 0;
    WSADATA data;
    if (InterlockedCompareExchange(&once, 1, 0) != 0) {
        return;
    }
    if (WSAStartup(MAKEWORD(2, 2), &data) != 0) {
        log_msg(LOG_ERR, "WSAStartup failed (%d)", WSAGetLastError());
    }
}

static int resolve_proxy(void) {
    struct addrinfo hints;
    struct addrinfo *res = NULL;
    struct addrinfo *ai;
    char port[16];
    int err;
    int count = 0;
    struct sockaddr_storage addrs[8];
    int lens[8];

    if (g_cfg.kind == CFG_DIRECT || g_cfg.host[0] == '\0') {
        return -1;
    }
    ensure_wsa();
    memset(&hints, 0, sizeof hints);
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_family = AF_UNSPEC;
    snprintf(port, sizeof port, "%d", g_cfg.port);
    err = getaddrinfo(g_cfg.host, port, &hints, &res);
    if (err != 0) {
        log_msg(LOG_ERR, "resolve %s:%d failed: %s", g_cfg.host, g_cfg.port, gai_strerror(err));
        return -1;
    }
    for (ai = res; ai != NULL && count < 8; ai = ai->ai_next) {
        if (ai->ai_addr == NULL || ai->ai_addrlen <= 0 || ai->ai_addrlen > (int)sizeof(struct sockaddr_storage)) {
            continue;
        }
        if (ai->ai_family != AF_INET && ai->ai_family != AF_INET6) {
            continue;
        }
        memset(&addrs[count], 0, sizeof addrs[count]);
        memcpy(&addrs[count], ai->ai_addr, (size_t)ai->ai_addrlen);
        lens[count] = (int)ai->ai_addrlen;
        count++;
    }
    freeaddrinfo(res);
    if (count == 0) {
        log_msg(LOG_ERR, "resolve %s:%d returned no TCP address", g_cfg.host, g_cfg.port);
        return -1;
    }
    memcpy(g_proxy_addr, addrs, sizeof addrs);
    memcpy(g_proxy_len, lens, sizeof lens);
    g_proxy_count = count;
    log_msg(LOG_INFO, "resolved %s:%d to %d address(es)", g_cfg.host, g_cfg.port, count);
    return 0;
}

static int wait_socket(SOCKET s, int want_write, int timeout_ms) {
    fd_set fds;
    struct timeval tv;
    int rc;
    if (timeout_ms < 0) {
        timeout_ms = 0;
    }
    FD_ZERO(&fds);
    FD_SET(s, &fds);
    tv.tv_sec = timeout_ms / 1000;
    tv.tv_usec = (timeout_ms % 1000) * 1000;
    rc = select(0, want_write ? NULL : &fds, want_write ? &fds : NULL, NULL, &tv);
    if (rc == 0) {
        return -1;
    }
    if (rc < 0) {
        return -1;
    }
    return 0;
}

typedef struct {
    SOCKET s;
    ULONGLONG deadline;
} winio;

static int io_remaining(winio *w) {
    ULONGLONG now = GetTickCount64();
    if (now >= w->deadline) {
        return 0;
    }
    if (w->deadline - now > 600000ULL) {
        return 600000;
    }
    return (int)(w->deadline - now);
}

static int win_write_all(void *ctx, const uint8_t *data, int len) {
    winio *w = ctx;
    int off = 0;
    if (real_send == NULL) {
        return -1;
    }
    while (off < len) {
        int rc = real_send(w->s, (const char *)data + off, len - off, 0);
        if (rc > 0) {
            off += rc;
            continue;
        }
        if (rc == 0) {
            return -1;
        }
        {
            int err = WSAGetLastError();
            if (err == WSAEWOULDBLOCK || err == WSAEINPROGRESS) {
                if (wait_socket(w->s, 1, io_remaining(w)) != 0) {
                    return -1;
                }
                continue;
            }
        }
        return -1;
    }
    return 0;
}

static int win_read_some(void *ctx, uint8_t *data, int cap) {
    winio *w = ctx;
    if (real_recv == NULL || cap <= 0) {
        return -1;
    }
    for (;;) {
        int rc = real_recv(w->s, (char *)data, cap, 0);
        if (rc > 0) {
            return rc;
        }
        if (rc == 0) {
            return 0;
        }
        {
            int err = WSAGetLastError();
            if (err == WSAEWOULDBLOCK || err == WSAEINPROGRESS) {
                if (wait_socket(w->s, 0, io_remaining(w)) != 0) {
                    return -1;
                }
                continue;
            }
        }
        return -1;
    }
}

static int tcp_connect_proxy(SOCKET s, const struct sockaddr *addr, int len, int timeout_ms) {
    int rc;
    int err;
    int so = 0;
    int sl = sizeof so;

    if (real_connect == NULL) {
        return WSAECONNREFUSED;
    }
    rc = real_connect(s, addr, len);
    if (rc == 0) {
        return 0;
    }
    err = WSAGetLastError();
    if (err == WSAEISCONN) {
        return WSAEISCONN;
    }
    if (err != WSAEWOULDBLOCK && err != WSAEINPROGRESS && err != WSAEALREADY) {
        return err;
    }
    if (wait_socket(s, 1, timeout_ms) != 0) {
        return WSAETIMEDOUT;
    }
    if (getsockopt(s, SOL_SOCKET, SO_ERROR, (char *)&so, &sl) != 0) {
        return WSAGetLastError();
    }
    return so;
}

static int ph_to_wsa(int st) {
    switch (st) {
    case PH_OK:
        return 0;
    case PH_ERR_AUTH:
        return WSAEACCES;
    case PH_ERR_DENIED:
        return WSAECONNREFUSED;
    case PH_ERR_ARGS:
        return WSAEINVAL;
    case PH_ERR_IO:
        return WSAETIMEDOUT;
    default:
        return WSAECONNRESET;
    }
}

static int proxy_establish(SOCKET s, const struct sockaddr *name, int namelen, char *detail, size_t detail_cap) {
    ph_endpoint ep;
    ph_auth auth;
    ph_auth *authp = NULL;
    winio io_state;
    ph_io io;
    int st;
    int i;
    int last = WSAECONNREFUSED;
    DWORD timeout;
    DWORD old_rcv = 0;
    DWORD old_snd = 0;
    int have_rcv = 0;
    int have_snd = 0;
    int rlen = sizeof old_rcv;
    int slen = sizeof old_snd;

    detail[0] = '\0';
    if (!endpoint_from_sa(name, namelen, &ep)) {
        snprintf(detail, detail_cap, "unsupported address");
        return WSAEAFNOSUPPORT;
    }
    if (g_proxy_count <= 0 && resolve_proxy() != 0) {
        snprintf(detail, detail_cap, "proxy DNS failed");
        return WSAEHOSTUNREACH;
    }
    timeout = (DWORD)g_cfg.handshake_timeout_ms;
    have_rcv = getsockopt(s, SOL_SOCKET, SO_RCVTIMEO, (char *)&old_rcv, &rlen) == 0;
    have_snd = getsockopt(s, SOL_SOCKET, SO_SNDTIMEO, (char *)&old_snd, &slen) == 0;
    if (have_rcv) {
        setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, (char *)&timeout, sizeof timeout);
    }
    if (have_snd) {
        setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, (char *)&timeout, sizeof timeout);
    }

    for (i = 0; i < g_proxy_count; i++) {
        last = tcp_connect_proxy(s, (const struct sockaddr *)&g_proxy_addr[i], g_proxy_len[i], (int)timeout);
        if (last == 0) {
            break;
        }
    }
    if (last != 0) {
        snprintf(detail, detail_cap, "tcp to proxy failed (%d)", last);
        goto out;
    }

    io_state.s = s;
    io_state.deadline = GetTickCount64() + timeout;
    io.ctx = &io_state;
    io.write_all = win_write_all;
    io.read_some = win_read_some;
    if (g_cfg.user[0] != '\0' || g_cfg.pass[0] != '\0') {
        auth.user = g_cfg.user;
        auth.pass = g_cfg.pass;
        authp = &auth;
    }
    if (g_cfg.kind == CFG_HTTP) {
        st = ph_http_connect(&io, &ep, authp);
    } else if (g_cfg.kind == CFG_SOCKS5) {
        st = ph_socks5_connect(&io, &ep, authp);
    } else {
        st = PH_ERR_ARGS;
    }
    if (st != PH_OK) {
        last = ph_to_wsa(st);
        snprintf(detail, detail_cap, "%s (%d)", ph_status_str(st), st);
        goto out;
    }
    remember_peer(s, name, namelen);
    last = 0;
out:
    if (have_rcv) {
        setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, (char *)&old_rcv, sizeof old_rcv);
    }
    if (have_snd) {
        setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, (char *)&old_snd, sizeof old_snd);
    }
    return last;
}

static int should_proxy(SOCKET s, const struct sockaddr *name, int namelen) {
    if (g_cfg.kind == CFG_DIRECT || name == NULL || namelen <= 0) {
        return 0;
    }
    if (real_connect == NULL || real_send == NULL || real_recv == NULL) {
        return 0;
    }
    if (!socket_is_stream(s)) {
        return 0;
    }
    if (is_loopback(name, namelen)) {
        return 0;
    }
    if (sockaddr_is_proxy(name, namelen)) {
        return 0;
    }
    return 1;
}

static void note_proxy_result(const struct sockaddr *name, int namelen, int err, const char *detail) {
    char dest[160];
    fmt_sa(name, namelen, dest, sizeof dest);
    if (err == 0) {
        if (InterlockedCompareExchange(&g_tunnel_ok, 1, 0) == 0) {
            log_msg(LOG_INFO, "tunnel up for %s via %s:%d", dest, g_cfg.host, g_cfg.port);
        } else if (g_cfg.log_debug) {
            log_msg(LOG_DBG, "tunnel %s", dest);
        }
        return;
    }
    {
        LONG n = InterlockedIncrement(&g_proxy_errs);
        if (n <= 80 || (n % 50) == 0) {
            log_msg(LOG_ERR, "proxy to %s via %s:%d failed: %s", dest, g_cfg.host, g_cfg.port, detail[0] ? detail : "error");
            if (n == 80) {
                log_msg(LOG_ERR, "further proxy errors are sampled (every 50th)");
            }
        }
    }
}

static int finish_connect(SOCKET s, const struct sockaddr *name, int namelen) {
    char detail[256];
    int err;
    if (!should_proxy(s, name, namelen)) {
        return 1; /* caller should use the real function */
    }
    err = proxy_establish(s, name, namelen, detail, sizeof detail);
    note_proxy_result(name, namelen, err, detail);
    if (err != 0) {
        WSASetLastError(err);
        return -1;
    }
    WSASetLastError(0);
    return 0;
}

static int WSAAPI hook_connect(SOCKET s, const struct sockaddr *name, int namelen) {
    int steered;
    int err = 0;
    if (!hook_enter()) {
        return real_connect(s, name, namelen);
    }
    steered = finish_connect(s, name, namelen);
    if (steered < 0) {
        err = WSAGetLastError();
    }
    hook_leave();
    if (steered == 1) {
        return real_connect(s, name, namelen);
    }
    if (steered < 0) {
        WSASetLastError(err);
        return SOCKET_ERROR;
    }
    WSASetLastError(0);
    return 0;
}

static int WSAAPI hook_WSAConnect(SOCKET s, const struct sockaddr *name, int namelen, LPWSABUF caller, LPWSABUF callee, LPQOS sqos, LPQOS gqos) {
    int steered;
    int err = 0;
    if (!hook_enter()) {
        return real_WSAConnect(s, name, namelen, caller, callee, sqos, gqos);
    }
    steered = finish_connect(s, name, namelen);
    if (steered < 0) {
        err = WSAGetLastError();
    }
    hook_leave();
    if (steered == 1) {
        return real_WSAConnect(s, name, namelen, caller, callee, sqos, gqos);
    }
    if (steered == 0 && caller != NULL && caller->buf != NULL && caller->len > 0) {
        log_msg(LOG_ERR, "WSAConnect caller-data was not forwarded on a proxied socket");
    }
    if (steered < 0) {
        WSASetLastError(err);
        return SOCKET_ERROR;
    }
    WSASetLastError(0);
    return 0;
}

static BOOL WINAPI hook_ConnectEx(SOCKET s, const struct sockaddr *name, int namelen, PVOID sendbuf, DWORD sendlen, LPDWORD sent, LPOVERLAPPED ov) {
    int steered;
    int err = 0;
    (void)ov;
    if (real_ConnectEx == NULL) {
        SetLastError(ERROR_NOT_SUPPORTED);
        return FALSE;
    }
    if (!hook_enter()) {
        return real_ConnectEx(s, name, namelen, sendbuf, sendlen, sent, ov);
    }
    steered = finish_connect(s, name, namelen);
    if (steered == 0 && sendbuf != NULL && sendlen > 0 && real_send != NULL) {
        int n = real_send(s, (const char *)sendbuf, (int)sendlen, 0);
        if (n < 0) {
            steered = -1;
        } else if (sent != NULL) {
            *sent = (DWORD)n;
        }
    } else if (steered == 0 && sent != NULL) {
        *sent = 0;
    }
    err = (steered < 0) ? WSAGetLastError() : 0;
    hook_leave();
    if (steered == 1) {
        return real_ConnectEx(s, name, namelen, sendbuf, sendlen, sent, ov);
    }
    if (steered != 0) {
        SetLastError(err != 0 ? (DWORD)err : (DWORD)WSAECONNREFUSED);
        return FALSE;
    }
    SetLastError(0);
    return TRUE;
}

static int WSAAPI hook_WSAIoctl(SOCKET s, DWORD code, LPVOID inbuf, DWORD inlen, LPVOID outbuf, DWORD outlen, LPDWORD returned, LPWSAOVERLAPPED ov, LPWSAOVERLAPPED_COMPLETION_ROUTINE cr) {
    int rc = real_WSAIoctl(s, code, inbuf, inlen, outbuf, outlen, returned, ov, cr);
    if (rc == 0 && code == SIO_GET_EXTENSION_FUNCTION_POINTER && inbuf != NULL && inlen >= sizeof k_connectex_guid &&
        outbuf != NULL && outlen >= sizeof(void *) && memcmp(inbuf, k_connectex_guid, sizeof k_connectex_guid) == 0) {
        real_ConnectEx = *(FnConnectEx *)outbuf;
        *(FnConnectEx *)outbuf = hook_ConnectEx;
        log_msg(LOG_INFO, "wrapped ConnectEx from WSAIoctl");
    }
    return rc;
}

static int raw_udp(SOCKET s, const char *buf, int len, const struct sockaddr *to, int tolen) {
    if (to != NULL && tolen > 0) {
        if (real_sendto == NULL) {
            return SOCKET_ERROR;
        }
        return real_sendto(s, buf, len, 0, to, tolen);
    }
    if (real_send == NULL) {
        return SOCKET_ERROR;
    }
    return real_send(s, buf, len, 0);
}

static void send_decoys(SOCKET s, const struct sockaddr *to, int tolen, const char *where) {
    char b0 = 0;
    char b1 = 1;
    int delay = g_cfg.udp_delay_ms;
    if (g_packet_len > 0) {
        if (raw_udp(s, (const char *)g_packet, g_packet_len, to, tolen) == SOCKET_ERROR) {
            log_msg(LOG_ERR, "custom discovery packet to %s failed (%d)", where, WSAGetLastError());
        }
    }
    if (raw_udp(s, &b0, 1, to, tolen) == SOCKET_ERROR || raw_udp(s, &b1, 1, to, tolen) == SOCKET_ERROR) {
        log_msg(LOG_ERR, "discovery decoy to %s failed (%d)", where, WSAGetLastError());
    } else {
        log_msg(LOG_INFO, "sent voice discovery decoys before the 74-byte request to %s", where);
    }
    if (delay > 0) {
        if (delay > 500) {
            delay = 500;
        }
        Sleep((DWORD)delay);
    }
}

static void maybe_decoy(SOCKET s, const struct sockaddr *to, int tolen, const uint8_t *data, size_t len) {
    dest_key key;
    char where[160];
    if (!g_cfg.udp_decoy || data == NULL || len == 0 || !socket_is_udp(s)) {
        return;
    }
    if (g_cfg.log_debug) {
        LONG n = InterlockedIncrement(&g_udp_samples);
        if (n <= 8) {
            char hex[40];
            size_t i;
            size_t w = 0;
            size_t show = len < 8 ? len : 8;
            for (i = 0; i < show && w + 3 < sizeof hex; i++) {
                w += (size_t)snprintf(hex + w, sizeof hex - w, "%02x", data[i]);
            }
            log_msg(LOG_DBG, "udp len=%u head=%s", (unsigned)len, hex);
        }
    }
    if (!discover_is_ip_request(data, len)) {
        return;
    }
    if (!key_from_sa(to, tolen, &key) || !decoy_claim(s, &key)) {
        return;
    }
    fmt_sa(to, tolen, where, sizeof where);
    send_decoys(s, to, tolen, where);
}

static int gather_exact(LPWSABUF bufs, DWORD count, uint8_t *out, size_t need, size_t *total) {
    size_t n = 0;
    DWORD i;
    if (bufs == NULL || count == 0) {
        return 0;
    }
    for (i = 0; i < count; i++) {
        if (bufs[i].len > 1024 * 1024) {
            return 0;
        }
        n += bufs[i].len;
        if (n > need) {
            *total = n;
            return 0;
        }
    }
    *total = n;
    if (n != need) {
        return 0;
    }
    n = 0;
    for (i = 0; i < count; i++) {
        if (bufs[i].len == 0) {
            continue;
        }
        if (bufs[i].buf == NULL) {
            return 0;
        }
        memcpy(out + n, bufs[i].buf, bufs[i].len);
        n += bufs[i].len;
    }
    return 1;
}

static int WSAAPI hook_send(SOCKET s, const char *buf, int len, int flags) {
    if (hook_enter()) {
        if (buf != NULL && len > 0) {
            maybe_decoy(s, NULL, 0, (const uint8_t *)buf, (size_t)len);
        }
        hook_leave();
    }
    return real_send(s, buf, len, flags);
}

static int WSAAPI hook_sendto(SOCKET s, const char *buf, int len, int flags, const struct sockaddr *to, int tolen) {
    if (hook_enter()) {
        if (buf != NULL && len > 0) {
            maybe_decoy(s, to, tolen, (const uint8_t *)buf, (size_t)len);
        }
        hook_leave();
    }
    return real_sendto(s, buf, len, flags, to, tolen);
}

static int WSAAPI hook_WSASend(SOCKET s, LPWSABUF bufs, DWORD count, LPDWORD sent, DWORD flags, LPWSAOVERLAPPED ov, LPWSAOVERLAPPED_COMPLETION_ROUTINE cr) {
    if (hook_enter()) {
        uint8_t tmp[DISCOVER_PACKET_LEN];
        size_t total = 0;
        if (gather_exact(bufs, count, tmp, DISCOVER_PACKET_LEN, &total)) {
            maybe_decoy(s, NULL, 0, tmp, total);
        }
        hook_leave();
    }
    return real_WSASend(s, bufs, count, sent, flags, ov, cr);
}

static int WSAAPI hook_WSASendTo(SOCKET s, LPWSABUF bufs, DWORD count, LPDWORD sent, DWORD flags, const struct sockaddr *to, int tolen, LPWSAOVERLAPPED ov, LPWSAOVERLAPPED_COMPLETION_ROUTINE cr) {
    if (hook_enter()) {
        uint8_t tmp[DISCOVER_PACKET_LEN];
        size_t total = 0;
        if (gather_exact(bufs, count, tmp, DISCOVER_PACKET_LEN, &total)) {
            maybe_decoy(s, to, tolen, tmp, total);
        }
        hook_leave();
    }
    return real_WSASendTo(s, bufs, count, sent, flags, to, tolen, ov, cr);
}

static int WSAAPI hook_WSASendMsg(SOCKET s, LPWSAMSG msg, DWORD flags, LPDWORD sent, LPWSAOVERLAPPED ov, LPWSAOVERLAPPED_COMPLETION_ROUTINE cr) {
    if (hook_enter()) {
        uint8_t tmp[DISCOVER_PACKET_LEN];
        size_t total = 0;
        if (msg != NULL && gather_exact(msg->lpBuffers, msg->dwBufferCount, tmp, DISCOVER_PACKET_LEN, &total)) {
            maybe_decoy(s, (const struct sockaddr *)msg->name, msg->namelen, tmp, total);
        }
        hook_leave();
    }
    return real_WSASendMsg(s, msg, flags, sent, ov, cr);
}

static int WSAAPI hook_closesocket(SOCKET s) {
    slot_drop(s);
    return real_closesocket(s);
}

static int WSAAPI hook_getpeername(SOCKET s, struct sockaddr *name, int *namelen) {
    int looked = lookup_peer(s, name, namelen);
    if (looked < 0) {
        return SOCKET_ERROR;
    }
    if (looked > 0) {
        return 0;
    }
    return real_getpeername(s, name, namelen);
}

static int forcing_proxy(void) {
    return g_cfg.kind != CFG_DIRECT;
}

static int hidden_env_a(LPCSTR name) {
    static const char *names[] = {"http_proxy", "https_proxy", "all_proxy", "no_proxy", "socks_server", "socks_version", "grpc_proxy", NULL};
    int i;
    if (name == NULL) {
        return 0;
    }
    for (i = 0; names[i] != NULL; i++) {
        if (_stricmp(name, names[i]) == 0) {
            return 1;
        }
    }
    return 0;
}

static int hidden_env_w(LPCWSTR name) {
    static const wchar_t *names[] = {L"http_proxy", L"https_proxy", L"all_proxy", L"no_proxy", L"socks_server", L"socks_version", L"grpc_proxy", NULL};
    int i;
    if (name == NULL) {
        return 0;
    }
    for (i = 0; names[i] != NULL; i++) {
        if (_wcsicmp(name, names[i]) == 0) {
            return 1;
        }
    }
    return 0;
}

static DWORD WINAPI hook_GetEnvironmentVariableA(LPCSTR name, LPSTR buf, DWORD n) {
    if (forcing_proxy() && hidden_env_a(name)) {
        SetLastError(ERROR_ENVVAR_NOT_FOUND);
        return 0;
    }
    return real_GetEnvironmentVariableA(name, buf, n);
}

static DWORD WINAPI hook_GetEnvironmentVariableW(LPCWSTR name, LPWSTR buf, DWORD n) {
    if (forcing_proxy() && hidden_env_w(name)) {
        SetLastError(ERROR_ENVVAR_NOT_FOUND);
        return 0;
    }
    return real_GetEnvironmentVariableW(name, buf, n);
}

static LPWSTR WINAPI hook_GetCommandLineW(void) {
    if (g_cmd_on) {
        return g_cmd_w;
    }
    return real_GetCommandLineW();
}

static LPSTR WINAPI hook_GetCommandLineA(void) {
    if (g_cmd_on && g_cmd_a[0] != '\0') {
        return g_cmd_a;
    }
    return real_GetCommandLineA();
}

static WINBOOL WINAPI hook_GetIEProxy(WINHTTP_CURRENT_USER_IE_PROXY_CONFIG *cfg) {
    if (forcing_proxy() && cfg != NULL) {
        cfg->fAutoDetect = FALSE;
        cfg->lpszAutoConfigUrl = NULL;
        cfg->lpszProxy = NULL;
        cfg->lpszProxyBypass = NULL;
        return TRUE;
    }
    return real_GetIEProxy(cfg);
}

static WINBOOL WINAPI hook_GetProxyForUrl(HINTERNET session, LPCWSTR url, WINHTTP_AUTOPROXY_OPTIONS *opts, WINHTTP_PROXY_INFO *info) {
    if (forcing_proxy() && info != NULL) {
        info->dwAccessType = WINHTTP_ACCESS_TYPE_NO_PROXY;
        info->lpszProxy = NULL;
        info->lpszProxyBypass = NULL;
        return TRUE;
    }
    return real_GetProxyForUrl(session, url, opts, info);
}

static WINBOOL WINAPI hook_GetDefaultProxy(WINHTTP_PROXY_INFO *info) {
    if (forcing_proxy() && info != NULL) {
        info->dwAccessType = WINHTTP_ACCESS_TYPE_NO_PROXY;
        info->lpszProxy = NULL;
        info->lpszProxyBypass = NULL;
        return TRUE;
    }
    return real_GetDefaultProxy(info);
}

static const wchar_t *path_base(const wchar_t *path) {
    const wchar_t *base = path;
    const wchar_t *p;
    if (path == NULL) {
        return L"";
    }
    for (p = path; *p != L'\0'; p++) {
        if (*p == L'\\' || *p == L'/') {
            base = p + 1;
        }
    }
    return base;
}

static void first_token(const wchar_t *cmd, wchar_t *out, size_t cap) {
    size_t w = 0;
    int quote = 0;
    if (cap == 0) {
        return;
    }
    out[0] = L'\0';
    if (cmd == NULL) {
        return;
    }
    while (*cmd == L' ' || *cmd == L'\t') {
        cmd++;
    }
    if (*cmd == L'"') {
        quote = 1;
        cmd++;
    }
    while (*cmd != L'\0' && w + 1 < cap) {
        if (quote && *cmd == L'"') {
            break;
        }
        if (!quote && (*cmd == L' ' || *cmd == L'\t')) {
            break;
        }
        out[w++] = *cmd++;
    }
    out[w] = L'\0';
}

static int exe_is_target(const wchar_t *path) {
    static const wchar_t *names[] = {
        L"DiscordDevelopment.exe",
        L"Discord.exe",
        L"DiscordCanary.exe",
        L"DiscordPTB.exe",
        L"discord_media.exe",
        NULL};
    const wchar_t *base = path_base(path);
    int i;
    if (base[0] == L'\0') {
        return 0;
    }
    for (i = 0; names[i] != NULL; i++) {
        if (_wcsicmp(base, names[i]) == 0) {
            return 1;
        }
    }
    return 0;
}

static int child_is_target(LPCWSTR app, LPCWSTR cmd) {
    wchar_t tok[1024];
    if (app != NULL && app[0] != L'\0') {
        return exe_is_target(app);
    }
    first_token(cmd, tok, sizeof tok / sizeof tok[0]);
    return exe_is_target(tok);
}

static void inject_child(PROCESS_INFORMATION *pi, int added_suspend, LPCWSTR app, LPCWSTR cmd) {
    wchar_t shown[1024];
    char utf[1200];
    DWORD err = 0;
    int queued = 0;

    if (app != NULL && app[0] != L'\0') {
        _snwprintf(shown, sizeof shown / sizeof shown[0], L"%s", app);
    } else {
        first_token(cmd, shown, sizeof shown / sizeof shown[0]);
    }
    wide_to_utf8(shown, utf, sizeof utf);
    if (pi != NULL && pi->hProcess != NULL && pi->hThread != NULL) {
        queued = drover_queue_dll(pi->hProcess, pi->hThread, g_dll_path);
        if (!queued) {
            err = GetLastError();
        }
    }
    if (added_suspend && pi != NULL && pi->hThread != NULL) {
        ResumeThread(pi->hThread);
    }
    if (queued) {
        log_msg(LOG_INFO, "queued drover into child pid %lu (%s)", pi->dwProcessId, utf);
    } else {
        log_msg(LOG_ERR, "failed to queue drover into child %s (%lu)", utf, err);
    }
}

static BOOL WINAPI hook_CreateProcessW(LPCWSTR app, LPWSTR cmd, LPSECURITY_ATTRIBUTES pa, LPSECURITY_ATTRIBUTES ta, BOOL inherit, DWORD flags, LPVOID env, LPCWSTR dir, LPSTARTUPINFOW si, LPPROCESS_INFORMATION pi) {
    int want = (pi != NULL) && child_is_target(app, cmd);
    int added = 0;
    BOOL ok;
    if (want && (flags & CREATE_SUSPENDED) == 0) {
        flags |= CREATE_SUSPENDED;
        added = 1;
    }
    ok = real_CreateProcessW(app, cmd, pa, ta, inherit, flags, env, dir, si, pi);
    if (ok && want) {
        inject_child(pi, added, app, cmd);
    }
    return ok;
}

static BOOL WINAPI hook_CreateProcessWithTokenW(HANDLE token, DWORD logon, LPCWSTR app, LPWSTR cmd, DWORD flags, LPVOID env, LPCWSTR dir, LPSTARTUPINFOW si, LPPROCESS_INFORMATION pi) {
    int want = (pi != NULL) && child_is_target(app, cmd);
    int added = 0;
    BOOL ok;
    if (want && (flags & CREATE_SUSPENDED) == 0) {
        flags |= CREATE_SUSPENDED;
        added = 1;
    }
    ok = real_CreateProcessWithTokenW(token, logon, app, cmd, flags, env, dir, si, pi);
    if (ok && want) {
        inject_child(pi, added, app, cmd);
    }
    return ok;
}

static void hook_api(const wchar_t *mod, const char *name, void *detour, void **orig) {
    MH_STATUS st;
    *orig = NULL;
    st = MH_CreateHookApi(mod, name, detour, orig);
    if (st != MH_OK) {
        log_msg(LOG_ERR, "hook %s failed: %s", name, MH_StatusToString(st));
        *orig = NULL;
    }
}

static void install_hooks(void) {
    MH_STATUS st = MH_Initialize();
    HMODULE ws2;
    if (st != MH_OK && st != MH_ERROR_ALREADY_INITIALIZED) {
        log_msg(LOG_ERR, "MinHook init failed: %s", MH_StatusToString(st));
        return;
    }
    ws2 = GetModuleHandleW(L"ws2_32.dll");
    if (ws2 == NULL) {
        ws2 = LoadLibraryW(L"ws2_32.dll");
    }
    if (ws2 != NULL) {
        FARPROC proc = GetProcAddress(ws2, "recv");
        memcpy(&real_recv, &proc, sizeof real_recv);
    }
    if (real_recv == NULL) {
        log_msg(LOG_ERR, "ws2_32!recv is missing; TCP proxy handshake cannot run");
    }
    hook_api(L"ws2_32.dll", "connect", (void *)hook_connect, (void **)&real_connect);
    hook_api(L"ws2_32.dll", "WSAConnect", (void *)hook_WSAConnect, (void **)&real_WSAConnect);
    hook_api(L"ws2_32.dll", "send", (void *)hook_send, (void **)&real_send);
    hook_api(L"ws2_32.dll", "sendto", (void *)hook_sendto, (void **)&real_sendto);
    hook_api(L"ws2_32.dll", "WSASend", (void *)hook_WSASend, (void **)&real_WSASend);
    hook_api(L"ws2_32.dll", "WSASendTo", (void *)hook_WSASendTo, (void **)&real_WSASendTo);
    hook_api(L"ws2_32.dll", "WSASendMsg", (void *)hook_WSASendMsg, (void **)&real_WSASendMsg);
    hook_api(L"ws2_32.dll", "closesocket", (void *)hook_closesocket, (void **)&real_closesocket);
    hook_api(L"ws2_32.dll", "getpeername", (void *)hook_getpeername, (void **)&real_getpeername);
    hook_api(L"ws2_32.dll", "WSAIoctl", (void *)hook_WSAIoctl, (void **)&real_WSAIoctl);
    hook_api(L"kernel32.dll", "CreateProcessW", (void *)hook_CreateProcessW, (void **)&real_CreateProcessW);
    hook_api(L"advapi32.dll", "CreateProcessWithTokenW", (void *)hook_CreateProcessWithTokenW, (void **)&real_CreateProcessWithTokenW);
    hook_api(L"kernel32.dll", "GetEnvironmentVariableA", (void *)hook_GetEnvironmentVariableA, (void **)&real_GetEnvironmentVariableA);
    hook_api(L"kernel32.dll", "GetEnvironmentVariableW", (void *)hook_GetEnvironmentVariableW, (void **)&real_GetEnvironmentVariableW);
    hook_api(L"kernel32.dll", "GetCommandLineA", (void *)hook_GetCommandLineA, (void **)&real_GetCommandLineA);
    hook_api(L"kernel32.dll", "GetCommandLineW", (void *)hook_GetCommandLineW, (void **)&real_GetCommandLineW);
    hook_api(L"winhttp.dll", "WinHttpGetIEProxyConfigForCurrentUser", (void *)hook_GetIEProxy, (void **)&real_GetIEProxy);
    hook_api(L"winhttp.dll", "WinHttpGetProxyForUrl", (void *)hook_GetProxyForUrl, (void **)&real_GetProxyForUrl);
    hook_api(L"winhttp.dll", "WinHttpGetDefaultProxyConfiguration", (void *)hook_GetDefaultProxy, (void **)&real_GetDefaultProxy);
    st = MH_EnableHook(MH_ALL_HOOKS);
    if (st != MH_OK) {
        log_msg(LOG_ERR, "enabling hooks failed: %s", MH_StatusToString(st));
        return;
    }
    log_msg(LOG_INFO, "hooks enabled");
}

static void prepare_cmdline(void) {
    wchar_t *src;
    char utf[32768];
    char stripped[32768];
    int n;
    if (g_cfg.kind == CFG_DIRECT) {
        return;
    }
    src = GetCommandLineW();
    if (src == NULL) {
        return;
    }
    n = WideCharToMultiByte(CP_UTF8, 0, src, -1, utf, (int)sizeof utf, NULL, NULL);
    if (n <= 0) {
        log_msg(LOG_ERR, "could not read the command line");
        return;
    }
    if (cmdline_strip_proxy(utf, stripped, sizeof stripped) != 0) {
        log_msg(LOG_ERR, "command line is too long to strip proxy flags");
        return;
    }
    if (strcmp(utf, stripped) == 0) {
        return;
    }
    if (MultiByteToWideChar(CP_UTF8, 0, stripped, -1, g_cmd_w, (int)(sizeof g_cmd_w / sizeof g_cmd_w[0])) <= 0) {
        log_msg(LOG_ERR, "could not store the stripped command line");
        return;
    }
    g_cmd_a[0] = '\0';
    WideCharToMultiByte(CP_ACP, 0, g_cmd_w, -1, g_cmd_a, (int)sizeof g_cmd_a, NULL, NULL);
    g_cmd_on = 1;
    log_msg(LOG_INFO, "stripped proxy switches from the process command line");
}

static void load_packet(void) {
    wchar_t path[1100];
    HANDLE file;
    LARGE_INTEGER sz;
    DWORD got = 0;
    _snwprintf(path, sizeof path / sizeof path[0], L"%s\\drover-packet.bin", g_dll_dir);
    file = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (file == INVALID_HANDLE_VALUE) {
        return;
    }
    if (!GetFileSizeEx(file, &sz) || sz.QuadPart <= 0) {
        log_msg(LOG_INFO, "drover-packet.bin is empty; not sending it");
        CloseHandle(file);
        return;
    }
    if (sz.QuadPart > (LONGLONG)sizeof g_packet) {
        log_msg(LOG_ERR, "drover-packet.bin is %lld bytes; maximum is %u, so it will not be sent", sz.QuadPart, (unsigned)sizeof g_packet);
        CloseHandle(file);
        return;
    }
    if (!ReadFile(file, g_packet, (DWORD)sz.QuadPart, &got, NULL) || got != (DWORD)sz.QuadPart) {
        log_msg(LOG_ERR, "reading drover-packet.bin failed (%lu)", GetLastError());
        CloseHandle(file);
        return;
    }
    g_packet_len = (int)got;
    log_msg(LOG_INFO, "loaded drover-packet.bin (%d bytes) for the voice decoy", g_packet_len);
    CloseHandle(file);
}

static void load_config(void) {
    wchar_t path[1100];
    HANDLE file;
    DWORD got = 0;
    uint8_t *buf;
    char err[256];
    char *text;
    int is_utf16 = 0;
    _snwprintf(path, sizeof path / sizeof path[0], L"%s\\drover.ini", g_dll_dir);
    config_defaults(&g_cfg);
    file = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (file == INVALID_HANDLE_VALUE) {
        log_msg(LOG_INFO, "no drover.ini; direct mode, udp decoy on");
        return;
    }
    buf = (uint8_t *)malloc(65536 + 2);
    if (buf == NULL) {
        log_msg(LOG_ERR, "out of memory reading drover.ini; direct mode");
        CloseHandle(file);
        return;
    }
    if (!ReadFile(file, buf, 65536, &got, NULL)) {
        log_msg(LOG_ERR, "reading drover.ini failed (%lu); direct mode", GetLastError());
        free(buf);
        CloseHandle(file);
        return;
    }
    CloseHandle(file);
    buf[got] = 0;
    buf[got + 1] = 0;
    text = (char *)buf;
    if (got >= 2 && buf[0] == 0xFF && buf[1] == 0xFE) {
        int need;
        is_utf16 = 1;
        need = WideCharToMultiByte(CP_UTF8, 0, (wchar_t *)(buf + 2), -1, NULL, 0, NULL, NULL);
        text = (char *)malloc((size_t)need + 1);
        if (text == NULL || need <= 0 || WideCharToMultiByte(CP_UTF8, 0, (wchar_t *)(buf + 2), -1, text, need, NULL, NULL) <= 0) {
            log_msg(LOG_ERR, "drover.ini is UTF-16 and could not be decoded; direct mode");
            free(buf);
            free(text);
            return;
        }
    } else if (got >= 3 && buf[0] == 0xEF && buf[1] == 0xBB && buf[2] == 0xBF) {
        text = (char *)buf + 3;
    }
    if (config_parse(text, &g_cfg, err, sizeof err) != 0) {
        log_msg(LOG_ERR, "drover.ini rejected (%s); direct mode", err[0] ? err : "parse error");
        config_defaults(&g_cfg);
    }
    if (is_utf16) {
        free(text);
    }
    free(buf);
}

static void log_config(void) {
    if (g_cfg.kind == CFG_DIRECT) {
        log_msg(LOG_INFO, "mode=direct udp_decoy=%d udp_delay_ms=%d", g_cfg.udp_decoy, g_cfg.udp_delay_ms);
        return;
    }
    log_msg(LOG_INFO, "mode=%s host=%s port=%d auth=%s udp_decoy=%d udp_delay_ms=%d timeout_ms=%d log=%s",
            g_cfg.kind == CFG_HTTP ? "http" : "socks5", g_cfg.host, g_cfg.port,
            (g_cfg.user[0] || g_cfg.pass[0]) ? "yes" : "no", g_cfg.udp_decoy, g_cfg.udp_delay_ms,
            g_cfg.handshake_timeout_ms, g_cfg.log_debug ? "debug" : "info");
}

static DWORD WINAPI init_thread(LPVOID arg) {
    wchar_t exe[1024];
    char exe_utf[1200];
    wchar_t *slash;
    (void)arg;
    if (GetModuleFileNameW(g_module, g_dll_path, (DWORD)(sizeof g_dll_path / sizeof g_dll_path[0])) == 0) {
        return 0;
    }
    _snwprintf(g_dll_dir, sizeof g_dll_dir / sizeof g_dll_dir[0], L"%s", g_dll_path);
    slash = wcsrchr(g_dll_dir, L'\\');
    if (slash != NULL) {
        *slash = L'\0';
    }
    if (GetModuleFileNameW(NULL, exe, (DWORD)(sizeof exe / sizeof exe[0])) > 0) {
        wide_to_utf8(path_base(exe), g_tag, sizeof g_tag);
        wide_to_utf8(exe, exe_utf, sizeof exe_utf);
    } else {
        snprintf(g_tag, sizeof g_tag, "unknown");
        snprintf(exe_utf, sizeof exe_utf, "unknown");
    }
    log_open(g_dll_dir);
    log_msg(LOG_INFO, "phoenix-drover %s attached to %s", PHOENIX_DROVER_VERSION, exe_utf);
    load_config();
    log_config();
    load_packet();
    prepare_cmdline();
    if (g_cfg.kind != CFG_DIRECT) {
        resolve_proxy();
    }
    install_hooks();
    return 0;
}

void drover_start(HMODULE module) {
    static LONG started = 0;
    if (InterlockedCompareExchange(&started, 1, 0) != 0) {
        return;
    }
    g_module = module;
    InitializeCriticalSection(&g_log_cs);
    InitializeCriticalSection(&g_map_cs);
    g_tls = TlsAlloc();
    if (CreateThread(NULL, 0, init_thread, NULL, 0, NULL) == NULL) {
        OutputDebugStringA("phoenix-drover: CreateThread failed, hooks not installed\n");
    }
}
