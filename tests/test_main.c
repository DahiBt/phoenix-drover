#include "../src/cmdline.h"
#include "../src/config.h"
#include "../src/discover.h"
#include "../src/handshake.h"

#include <stdio.h>
#include <string.h>

static int g_failed;

static void expect_true(int cond, const char *msg) {
    if (!cond) {
        fprintf(stderr, "FAIL %s\n", msg);
        g_failed++;
    }
}

static void expect_eq_int(int got, int want, const char *msg) {
    if (got != want) {
        fprintf(stderr, "FAIL %s (got %d want %d)\n", msg, got, want);
        g_failed++;
    }
}

static void expect_streq(const char *got, const char *want, const char *msg) {
    if (got == NULL || strcmp(got, want) != 0) {
        fprintf(stderr, "FAIL %s (got \"%s\" want \"%s\")\n", msg, got ? got : "(null)", want);
        g_failed++;
    }
}

typedef struct {
    const uint8_t *in;
    int in_len;
    int in_pos;
    int chunk;
    uint8_t out[8192];
    int out_len;
    int fail_write;
} memio;

static int mem_write(void *ctx, const uint8_t *data, int len) {
    memio *m = ctx;
    if (m->fail_write || len < 0 || m->out_len + len > (int)sizeof m->out) {
        return -1;
    }
    memcpy(m->out + m->out_len, data, (size_t)len);
    m->out_len += len;
    return 0;
}

static int mem_read(void *ctx, uint8_t *data, int cap) {
    memio *m = ctx;
    int n;
    if (cap <= 0) {
        return -1;
    }
    if (m->in_pos >= m->in_len) {
        return 0;
    }
    n = m->in_len - m->in_pos;
    if (n > cap) {
        n = cap;
    }
    if (m->chunk > 0 && n > m->chunk) {
        n = m->chunk;
    }
    memcpy(data, m->in + m->in_pos, (size_t)n);
    m->in_pos += n;
    return n;
}

static ph_io io_of(memio *m) {
    ph_io io;
    io.ctx = m;
    io.write_all = mem_write;
    io.read_some = mem_read;
    return io;
}

static void test_config(void) {
    drover_config cfg;
    char err[256];
    const char *ini =
        "# comment\r\n"
        "\n"
        "proxy = http://user:p%40ss@proxy.example:8080\r\n"
        "udp_decoy = false\r\n"
        "udp_delay_ms = 5000\r\n"
        "handshake_timeout_ms = 50\r\n"
        "log = debug\r\n"
        "unknown = kept\r\n";
    expect_eq_int(config_parse(ini, &cfg, err, sizeof err), 0, "parse http proxy");
    expect_eq_int(cfg.kind, CFG_HTTP, "kind http");
    expect_streq(cfg.host, "proxy.example", "http host");
    expect_eq_int(cfg.port, 8080, "http port");
    expect_streq(cfg.user, "user", "http user");
    expect_streq(cfg.pass, "p@ss", "http pass decoded");
    expect_eq_int(cfg.udp_decoy, 0, "udp off");
    expect_eq_int(cfg.udp_delay_ms, 500, "delay capped");
    expect_eq_int(cfg.handshake_timeout_ms, 1000, "timeout floored");
    expect_eq_int(cfg.log_debug, 1, "debug log");

    expect_eq_int(config_parse("proxy =\nudp_decoy = true\n", &cfg, err, sizeof err), 0, "empty proxy");
    expect_eq_int(cfg.kind, CFG_DIRECT, "direct kind");
    expect_eq_int(cfg.udp_decoy, 1, "udp default on");

    expect_eq_int(config_parse("proxy = socks5://[2001:db8::1]:1080\n", &cfg, err, sizeof err), 0, "socks ipv6");
    expect_eq_int(cfg.kind, CFG_SOCKS5, "socks kind");
    expect_streq(cfg.host, "2001:db8::1", "ipv6 host");
    expect_eq_int(cfg.port, 1080, "socks port");

    expect_eq_int(config_parse("proxy = socks5h://alice@10.0.0.1:9050\n", &cfg, err, sizeof err), 0, "socks5h user");
    expect_streq(cfg.user, "alice", "socks user");
    expect_streq(cfg.pass, "", "socks pass empty");
    expect_eq_int(cfg.port, 9050, "socks5h port");

    expect_eq_int(config_parse("proxy = https://h:1\n", &cfg, err, sizeof err), -1, "reject https");
    expect_true(strstr(err, "http://") != NULL, "https error mentions http");
    expect_eq_int(config_parse("proxy = socks4://h:1\n", &cfg, err, sizeof err), -1, "reject socks4");
    expect_eq_int(config_parse("proxy = http://host\n", &cfg, err, sizeof err), -1, "port required");
    expect_eq_int(config_parse("not a line\n", &cfg, err, sizeof err), -1, "missing equals");
    expect_eq_int(config_parse("log = verbose\n", &cfg, err, sizeof err), -1, "bad log");
    expect_eq_int(config_parse(NULL, &cfg, err, sizeof err), 0, "null text is defaults");
    expect_eq_int(cfg.kind, CFG_DIRECT, "null is direct");
    expect_eq_int(cfg.udp_decoy, 1, "default decoy");
}

static void test_cmdline(void) {
    char out[1024];
    expect_eq_int(cmdline_strip_proxy(
                      "\"C:\\\\Program Files\\\\DiscordDevelopment.exe\" --proxy-server=http://1.2.3.4:8080 --foo",
                      out, sizeof out),
                  0, "strip inline");
    expect_streq(out, "\"C:\\\\Program Files\\\\DiscordDevelopment.exe\" --foo", "inline result");

    expect_eq_int(cmdline_strip_proxy(
                      "DiscordDevelopment.exe --proxy-server http://h:1 --proxy-bypass-list <-loopback> --ok",
                      out, sizeof out),
                  0, "strip two flags");
    expect_streq(out, "DiscordDevelopment.exe --ok", "two flag result");

    expect_eq_int(cmdline_strip_proxy("DiscordDevelopment.exe --proxy-server --keep", out, sizeof out), 0, "bare switch");
    expect_streq(out, "DiscordDevelopment.exe --keep", "bare switch keeps next flag");

    expect_eq_int(cmdline_strip_proxy("DiscordDevelopment.exe --no-proxy-server --x", out, sizeof out), 0, "no-proxy");
    expect_streq(out, "DiscordDevelopment.exe --x", "no-proxy result");

    expect_eq_int(cmdline_strip_proxy("DiscordDevelopment.exe --foo", out, sizeof out), 0, "unchanged call");
    expect_streq(out, "DiscordDevelopment.exe --foo", "unchanged result");
}

static void fill_request(uint8_t pkt[74]) {
    memset(pkt, 0xab, 74);
    pkt[0] = 0x00;
    pkt[1] = 0x01;
    pkt[2] = 0x00;
    pkt[3] = 0x46;
}

static void test_discover(void) {
    uint8_t pkt[74];
    uint8_t stun[20];
    fill_request(pkt);
    expect_true(discover_is_ip_request(pkt, 74), "type 1 request");
    pkt[1] = 0x02;
    expect_true(!discover_is_ip_request(pkt, 74), "type 2 is a reply");
    fill_request(pkt);
    pkt[3] = 0x47;
    expect_true(!discover_is_ip_request(pkt, 74), "wrong length field");
    fill_request(pkt);
    pkt[0] = 0x01;
    expect_true(!discover_is_ip_request(pkt, 74), "bad first byte");
    expect_true(!discover_is_ip_request(pkt, 73), "short");
    expect_true(!discover_is_ip_request(NULL, 74), "null");
    memset(stun, 0, sizeof stun);
    stun[0] = 0x00;
    stun[1] = 0x01;
    stun[4] = 0x21;
    stun[5] = 0x12;
    stun[6] = 0xa4;
    stun[7] = 0x42;
    expect_true(!discover_is_ip_request(stun, sizeof stun), "stun is not discovery");
}

static int contains(const memio *m, const char *s) {
    size_t n = strlen(s);
    if ((size_t)m->out_len < n) {
        return 0;
    }
    for (int i = 0; i + (int)n <= m->out_len; i++) {
        if (memcmp(m->out + i, s, n) == 0) {
            return 1;
        }
    }
    return 0;
}

static void test_http(void) {
    memio m;
    ph_io io;
    ph_endpoint ep;
    ph_auth auth;
    const char *ok =
        "HTTP/1.1 200 Connection Established\r\n"
        "Proxy-Agent: test\r\n"
        "\r\n";
    const char *denied = "HTTP/1.1 407 Proxy Authentication Required\r\n\r\n";
    const char *refused = "HTTP/1.0 403 Forbidden\r\nX: y\r\n\r\n";
    memset(&m, 0, sizeof m);
    memset(&ep, 0, sizeof ep);
    ep.family = 4;
    ep.ip[0] = 1;
    ep.ip[1] = 2;
    ep.ip[2] = 3;
    ep.ip[3] = 4;
    ep.port = 443;
    auth.user = "user";
    auth.pass = "pass";
    m.in = (const uint8_t *)ok;
    m.in_len = (int)strlen(ok);
    m.chunk = 1;
    io = io_of(&m);
    expect_eq_int(ph_http_connect(&io, &ep, &auth), PH_OK, "http 200");
    expect_true(contains(&m, "CONNECT 1.2.3.4:443 HTTP/1.1\r\n"), "connect line");
    expect_true(contains(&m, "Host: 1.2.3.4:443\r\n"), "host header");
    expect_true(contains(&m, "Proxy-Authorization: Basic dXNlcjpwYXNz\r\n"), "basic auth");
    expect_true(m.out[m.out_len - 2] == '\r' && m.out[m.out_len - 1] == '\n', "request ends");
    expect_eq_int(m.in_pos, m.in_len, "http response consumed");

    memset(&m, 0, sizeof m);
    m.in = (const uint8_t *)denied;
    m.in_len = (int)strlen(denied);
    io = io_of(&m);
    expect_eq_int(ph_http_connect(&io, &ep, NULL), PH_ERR_AUTH, "http 407");

    memset(&m, 0, sizeof m);
    m.in = (const uint8_t *)refused;
    m.in_len = (int)strlen(refused);
    io = io_of(&m);
    expect_eq_int(ph_http_connect(&io, &ep, NULL), PH_ERR_DENIED, "http 403");

    memset(&m, 0, sizeof m);
    m.in = (const uint8_t *)"not http\r\n\r\n";
    m.in_len = (int)strlen((const char *)m.in);
    io = io_of(&m);
    expect_eq_int(ph_http_connect(&io, &ep, NULL), PH_ERR_PROTO, "http garbage");

    ep.port = 0;
    expect_eq_int(ph_http_connect(&io, &ep, NULL), PH_ERR_ARGS, "port 0");
}

static void test_socks(void) {
    memio m;
    ph_io io;
    ph_endpoint ep;
    ph_auth auth;
    uint8_t script[64];
    int n = 0;
    memset(&ep, 0, sizeof ep);
    ep.family = 4;
    ep.ip[0] = 8;
    ep.ip[1] = 8;
    ep.ip[2] = 8;
    ep.ip[3] = 8;
    ep.port = 443;
    /* no auth, ipv4 success, plus a trailing byte that must stay unread */
    script[n++] = 0x05;
    script[n++] = 0x00;
    script[n++] = 0x05;
    script[n++] = 0x00;
    script[n++] = 0x00;
    script[n++] = 0x01;
    script[n++] = 0;
    script[n++] = 0;
    script[n++] = 0;
    script[n++] = 0;
    script[n++] = 0;
    script[n++] = 0;
    script[n++] = 0x99;
    memset(&m, 0, sizeof m);
    m.in = script;
    m.in_len = n;
    m.chunk = 1;
    io = io_of(&m);
    expect_eq_int(ph_socks5_connect(&io, &ep, NULL), PH_OK, "socks no auth");
    expect_eq_int(m.out[0], 0x05, "greet ver");
    expect_eq_int(m.out[1], 0x01, "one method");
    expect_eq_int(m.out[2], 0x00, "no auth method");
    expect_eq_int(m.out[3], 0x05, "req ver");
    expect_eq_int(m.out[4], 0x01, "connect cmd");
    expect_eq_int(m.out[5], 0x00, "rsv");
    expect_eq_int(m.out[6], 0x01, "ipv4 atyp");
    expect_eq_int(m.out[7], 8, "addr");
    expect_eq_int(m.out[10], 8, "addr last");
    expect_eq_int(m.out[11], 0x01, "port hi");
    expect_eq_int(m.out[12], 0xbb, "port lo");
    expect_eq_int(m.out_len, 13, "socks request size");
    expect_eq_int(m.in_pos, n - 1, "left the trailing byte");

    /* user/pass then refusal */
    n = 0;
    script[n++] = 0x05;
    script[n++] = 0x02;
    script[n++] = 0x01;
    script[n++] = 0x00;
    script[n++] = 0x05;
    script[n++] = 0x05;
    script[n++] = 0x00;
    script[n++] = 0x01;
    script[n++] = 0;
    script[n++] = 0;
    script[n++] = 0;
    script[n++] = 0;
    script[n++] = 0;
    script[n++] = 0;
    memset(&m, 0, sizeof m);
    m.in = script;
    m.in_len = n;
    io = io_of(&m);
    auth.user = "u";
    auth.pass = "p";
    expect_eq_int(ph_socks5_connect(&io, &ep, &auth), PH_ERR_DENIED, "socks refused");
    expect_eq_int(m.out[2], 0x02, "offered userpass");
    expect_eq_int(m.out[3], 0x01, "auth ver");
    expect_eq_int(m.out[4], 1, "ulen");
    expect_eq_int(m.out[5], 'u', "user byte");
    expect_eq_int(m.out[6], 1, "plen");
    expect_eq_int(m.out[7], 'p', "pass byte");

    /* auth rejected */
    n = 0;
    script[n++] = 0x05;
    script[n++] = 0x02;
    script[n++] = 0x01;
    script[n++] = 0x01;
    memset(&m, 0, sizeof m);
    m.in = script;
    m.in_len = n;
    io = io_of(&m);
    expect_eq_int(ph_socks5_connect(&io, &ep, &auth), PH_ERR_AUTH, "socks auth fail");

    /* ipv6 success with a domain-style bind address in the reply */
    memset(&ep, 0, sizeof ep);
    ep.family = 6;
    ep.ip[0] = 0x20;
    ep.ip[1] = 0x01;
    ep.ip[2] = 0x0d;
    ep.ip[3] = 0xb8;
    ep.ip[15] = 0x01;
    ep.port = 53;
    n = 0;
    script[n++] = 0x05;
    script[n++] = 0x00;
    script[n++] = 0x05;
    script[n++] = 0x00;
    script[n++] = 0x00;
    script[n++] = 0x03;
    script[n++] = 3;
    script[n++] = 'a';
    script[n++] = 'b';
    script[n++] = 'c';
    script[n++] = 0x00;
    script[n++] = 53;
    memset(&m, 0, sizeof m);
    m.in = script;
    m.in_len = n;
    io = io_of(&m);
    expect_eq_int(ph_socks5_connect(&io, &ep, NULL), PH_OK, "socks ipv6");
    expect_eq_int(m.out[6], 0x04, "ipv6 atyp");
    expect_eq_int(m.out[7], 0x20, "ipv6 first");
    expect_eq_int(m.out[22], 0x01, "ipv6 last");
    expect_eq_int(m.out[23], 0x00, "port 53 hi");
    expect_eq_int(m.out[24], 53, "port 53 lo");
    expect_eq_int(m.in_pos, n, "domain reply consumed");
}

int main(void) {
    test_config();
    test_cmdline();
    test_discover();
    test_http();
    test_socks();
    if (g_failed) {
        fprintf(stderr, "%d failure(s)\n", g_failed);
        return 1;
    }
    printf("all tests passed\n");
    return 0;
}
