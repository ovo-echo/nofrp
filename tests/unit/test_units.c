/* test_units.c - unit tests for the NoFRP common modules */
#include "config.h"
#include "crypto.h"
#include "log.h"
#include "netns.h"
#include "nofrp.h"
#include "protocol.h"
#include "transport.h"
#include "tunnel.h"
#include "util.h"

#include <arpa/inet.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

static int g_checks, g_failures;

#define CHECK(cond, ...)                                                     \
    do {                                                                     \
        g_checks++;                                                          \
        if (!(cond)) {                                                       \
            g_failures++;                                                    \
            fprintf(stderr, "FAIL %s:%d: ", __FILE__, __LINE__);             \
            fprintf(stderr, __VA_ARGS__);                                    \
            fputc('\n', stderr);                                             \
        }                                                                    \
    } while (0)

#define TEST(fn) static void fn(void)

static const uint8_t KEY[32] = {
    0x00,0x01,0x02,0x03,0x04,0x05,0x06,0x07,0x08,0x09,0x0a,0x0b,0x0c,0x0d,0x0e,0x0f,
    0x10,0x11,0x12,0x13,0x14,0x15,0x16,0x17,0x18,0x19,0x1a,0x1b,0x1c,0x1d,0x1e,0x1f
};

TEST(test_crypto_vectors)
{
    uint8_t out[32];
    CHECK(nofrp_hmac_sha256((const uint8_t *)"Jefe", 4,
                            (const uint8_t *)"what do ya want for nothing?", 28, out) == 0,
          "hmac failed");
    char hex[65];
    hex_encode(out, 32, hex, sizeof(hex));
    CHECK(!strcmp(hex, "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"),
          "RFC 4231 HMAC vector mismatch: %s", hex);

    CHECK(nofrp_sha256("abc", 3, out) == 0, "sha256 failed");
    hex_encode(out, 32, hex, sizeof(hex));
    CHECK(!strcmp(hex, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"),
          "SHA-256 vector mismatch: %s", hex);
}

TEST(test_util)
{
    uint16_t u16;
    uint32_t u32;
    uint64_t sz;
    bool b;
    uint32_t ip;
    CHECK(parse_u16("65535", &u16) == 0 && u16 == 65535, "u16");
    CHECK(parse_u16("65536", &u16) < 0, "u16 range");
    CHECK(parse_u16("abc", &u16) < 0, "u16 parse");
    CHECK(parse_u32("0x10", &u32) == 0 && u32 == 16, "u32 hex");
    CHECK(parse_size("8k", &sz) == 0 && sz == 8192, "size k");
    CHECK(parse_size("2M", &sz) == 0 && sz == 2u * 1024 * 1024, "size M");
    CHECK(parse_size("12x", &sz) < 0, "size bad");
    CHECK(parse_bool("yes", &b) == 0 && b, "bool yes");
    CHECK(parse_bool("off", &b) == 0 && !b, "bool off");
    CHECK(parse_bool("maybe", &b) < 0, "bool bad");
    CHECK(parse_ipv4("198.51.100.7", &ip) == 0 && ntohl(ip) == 0xc6336407u, "ipv4");

    uint8_t raw[4], dec[4];
    size_t declen = 0;
    char hex[16];
    CHECK(hex_encode(raw, 0, hex, sizeof(hex)) == 0 && !strcmp(hex, ""), "hex empty");
    uint8_t data[3] = { 0xde, 0xad, 0xbe };
    CHECK(hex_encode(data, 3, hex, sizeof(hex)) == 0 && !strcmp(hex, "deadbe"), "hex enc");
    CHECK(hex_decode("deadbe", dec, sizeof(dec), &declen) == 0 && declen == 3 &&
              !memcmp(dec, data, 3), "hex dec");
    CHECK(hex_decode("xyz", dec, sizeof(dec), &declen) < 0, "hex bad");
    CHECK(ct_equal("abcd", "abcd", 4) && !ct_equal("abcd", "abce", 4), "ct_equal");
}

TEST(test_frame_roundtrip)
{
    uint8_t buf[128];
    const char *msg = "hello-frame";
    ssize_t n = nofrp_frame_encode(buf, sizeof(buf), NOFRP_T_PING, 0x1122334455667788ull,
                                   42, msg, strlen(msg));
    CHECK(n == (ssize_t)(NOFRP_HDR_LEN + strlen(msg)), "encoded length %zd", n);
    struct nofrp_frame_hdr h;
    uint16_t plen = 0;
    CHECK(nofrp_frame_decode_hdr(buf, (size_t)n, &h, &plen) == 0, "decode hdr");
    CHECK(h.magic == NOFRP_MAGIC && h.version == NOFRP_PROTO_VERSION, "hdr fields");
    CHECK(h.type == NOFRP_T_PING && h.seq == 42 && h.session == 0x1122334455667788ull,
          "hdr type/seq/session");
    CHECK(plen == strlen(msg) && !memcmp(buf + NOFRP_HDR_LEN, msg, plen), "payload");

    uint8_t bad[NOFRP_HDR_LEN];
    memcpy(bad, buf, sizeof(bad));
    bad[0] ^= 0xff;
    CHECK(nofrp_frame_decode_hdr(bad, sizeof(bad), &h, &plen) < 0, "bad magic");
    memcpy(bad, buf, sizeof(bad));
    bad[4] = 99;
    CHECK(nofrp_frame_decode_hdr(bad, sizeof(bad), &h, &plen) < 0, "bad version");
    memcpy(bad, buf, sizeof(bad));
    bad[5] = 200;
    CHECK(nofrp_frame_decode_hdr(bad, sizeof(bad), &h, &plen) < 0, "bad type");
    memcpy(bad, buf, sizeof(bad));
    bad[6] = 1;
    CHECK(nofrp_frame_decode_hdr(bad, sizeof(bad), &h, &plen) < 0, "bad flags");
    CHECK(nofrp_frame_encode(buf, 10, NOFRP_T_PING, 0, 0, msg, 1) < 0, "small buffer");
    CHECK(nofrp_frame_encode(buf, sizeof(buf), 99, 0, 0, NULL, 0) < 0, "bad type");
}

struct collect {
    int n;
    uint8_t types[8];
    uint64_t sessions[8];
    uint32_t seqs[8];
    uint8_t data[8][64];
    size_t lens[8];
    int stop_at;
};

static int collect_cb(void *ctx, uint8_t type, uint64_t session, uint32_t seq,
                      const uint8_t *p, size_t len)
{
    struct collect *c = ctx;
    if (c->n >= 8)
        return -1;
    c->types[c->n] = type;
    c->sessions[c->n] = session;
    c->seqs[c->n] = seq;
    c->lens[c->n] = len;
    if (p && len <= sizeof(c->data[0]))
        memcpy(c->data[c->n], p, len);
    c->n++;
    if (c->stop_at && c->n >= c->stop_at)
        return -1;
    return 0;
}

TEST(test_reader)
{
    uint8_t buf[512];
    size_t off = 0;
    for (int i = 0; i < 3; i++) {
        char payload[16];
        snprintf(payload, sizeof(payload), "frame-%d", i);
        ssize_t n = nofrp_frame_encode(buf + off, sizeof(buf) - off, NOFRP_T_IPV4,
                                       100 + (uint64_t)i, (uint32_t)i, payload,
                                       strlen(payload));
        CHECK(n > 0, "encode %d", i);
        off += (size_t)n;
    }

    struct nofrp_reader r;
    nofrp_reader_init(&r, 4096);
    struct collect c;
    memset(&c, 0, sizeof(c));
    /* feed one byte at a time: exercises every split point */
    for (size_t i = 0; i < off; i++) {
        int rc = nofrp_reader_feed(&r, buf + i, 1, collect_cb, &c);
        CHECK(rc >= 0, "feed byte %zu: %d", i, rc);
    }
    CHECK(c.n == 3, "parsed %d frames", c.n);
    for (int i = 0; i < 3 && i < c.n; i++) {
        char want[16];
        snprintf(want, sizeof(want), "frame-%d", i);
        CHECK(c.types[i] == NOFRP_T_IPV4, "type %d", i);
        CHECK(c.sessions[i] == 100 + (uint64_t)i, "session %d", i);
        CHECK(c.seqs[i] == (uint32_t)i, "seq %d", i);
        CHECK(c.lens[i] == strlen(want) && !memcmp(c.data[i], want, c.lens[i]),
              "payload %d", i);
    }
    nofrp_reader_free(&r);

    /* several frames in a single feed */
    nofrp_reader_init(&r, 4096);
    memset(&c, 0, sizeof(c));
    CHECK(nofrp_reader_feed(&r, buf, off, collect_cb, &c) == 1 && c.n == 3, "bulk feed");
    nofrp_reader_free(&r);

    /* payload longer than the configured limit must be rejected */
    uint8_t hdr[NOFRP_HDR_LEN];
    nofrp_frame_encode_hdr(hdr, NOFRP_T_IPV4, 0, 0, 200);
    nofrp_reader_init(&r, 100);
    memset(&c, 0, sizeof(c));
    CHECK(nofrp_reader_feed(&r, hdr, sizeof(hdr), collect_cb, &c) < 0,
          "oversized frame accepted");
    nofrp_reader_free(&r);

    /* callback abort */
    nofrp_reader_init(&r, 4096);
    memset(&c, 0, sizeof(c));
    c.stop_at = 1;
    CHECK(nofrp_reader_feed(&r, buf, off, collect_cb, &c) == -2, "callback abort ignored");
    nofrp_reader_free(&r);
}

TEST(test_control_payloads)
{
    uint8_t hello[NOFRP_HELLO_PAYLOAD_LEN], nonce[NOFRP_HELLO_NONCE_LEN];
    uint32_t cid = 0;
    uint16_t mtu = 0;
    memset(nonce, 0x5a, sizeof(nonce));
    CHECK(nofrp_build_hello(hello, 9, 1400, nonce) == 0, "build hello");
    CHECK(nofrp_parse_hello(hello, sizeof(hello), &cid, &mtu, nonce) == 0 &&
              cid == 9 && mtu == 1400, "parse hello");
    CHECK(nofrp_parse_hello(hello, sizeof(hello) - 1, &cid, &mtu, nonce) < 0,
          "hello length");

    uint8_t ch[NOFRP_CHALLENGE_PAYLOAD_LEN], challenge[NOFRP_CHALLENGE_LEN];
    memset(challenge, 0x33, sizeof(challenge));
    uint64_t ts = 0;
    CHECK(nofrp_build_challenge(ch, 123456789, challenge) == 0, "build challenge");
    CHECK(nofrp_parse_challenge(ch, sizeof(ch), &ts, challenge) == 0 &&
              ts == 123456789, "parse challenge");

    uint8_t aok[NOFRP_AUTH_OK_PAYLOAD_LEN];
    uint16_t pmtu = 0, flags = 0;
    uint32_t hb = 0, to = 0, mf = 0;
    CHECK(nofrp_build_auth_ok(aok, 1400, 1, 5000, 20000, 1600) == 0, "build auth ok");
    CHECK(nofrp_parse_auth_ok(aok, sizeof(aok), &pmtu, &flags, &hb, &to, &mf) == 0 &&
              pmtu == 1400 && flags == 1 && hb == 5000 && to == 20000 && mf == 1600,
          "parse auth ok");

    uint8_t ping[NOFRP_PING_PAYLOAD_LEN];
    uint64_t a = 0, b = 0;
    CHECK(nofrp_build_ping(ping, 777, 888) == 0, "build ping");
    CHECK(nofrp_parse_ping(ping, sizeof(ping), &a, &b) == 0 && a == 777 && b == 888,
          "parse ping");

    uint8_t close[NOFRP_CLOSE_PAYLOAD_LEN], code = 0;
    CHECK(nofrp_build_close(close, NOFRP_CLOSE_REPLACED, 0) == 0, "build close");
    CHECK(nofrp_parse_close(close, sizeof(close), &code) == 0 && code == NOFRP_CLOSE_REPLACED,
          "parse close");
    CHECK(nofrp_parse_close(close, 1, &code) < 0, "close length");
}

TEST(test_auth_hmac)
{
    static const uint8_t challenge[NOFRP_CHALLENGE_LEN] = {
        0x40,0x41,0x42,0x43,0x44,0x45,0x46,0x47,0x48,0x49,0x4a,0x4b,0x4c,0x4d,0x4e,0x4f,
        0x50,0x51,0x52,0x53,0x54,0x55,0x56,0x57,0x58,0x59,0x5a,0x5b,0x5c,0x5d,0x5e,0x5f
    };
    uint8_t mac[NOFRP_HMAC_LEN];
    char hex[65];
    CHECK(nofrp_auth_hmac(7, 0x1122334455667788ull, challenge, KEY, mac) == 0, "auth mac");
    hex_encode(mac, 32, hex, sizeof(hex));
    CHECK(!strcmp(hex, "60868104667d4ed67d12227227f7675e590bebf30e2f54225c3a338c66f80ab9"),
          "auth HMAC vector mismatch: %s", hex);
}

TEST(test_knock)
{
    uint8_t knock[NOFRP_KNOCK_PAYLOAD_LEN];
    
    uint32_t cid = 0;
    uint64_t nonce = 0;
    const uint64_t ts = 1700000000123ull;
    CHECK(nofrp_build_knock(knock, 7, ts, 0x0102030405060708ull, KEY) == 0, "build knock");
    CHECK(nofrp_knock_verify(knock, sizeof(knock), 7, KEY, ts + 1000, 60000, &cid, &nonce) == 0,
          "verify knock");
    CHECK(cid == 7 && nonce == 0x0102030405060708ull, "knock fields");
    uint8_t wrong[32];
    memcpy(wrong, KEY, 32);
    wrong[0] ^= 1;
    CHECK(nofrp_knock_verify(knock, sizeof(knock), 7, wrong, ts, 60000, NULL, NULL) < 0,
          "wrong token accepted");
    CHECK(nofrp_knock_verify(knock, sizeof(knock), 8, KEY, ts, 60000, NULL, NULL) < 0,
          "wrong client accepted");
    CHECK(nofrp_knock_verify(knock, sizeof(knock), 7, KEY, ts + 120000, 60000, NULL, NULL) < 0,
          "stale knock accepted");
    knock[20] ^= 0x80;
    CHECK(nofrp_knock_verify(knock, sizeof(knock), 7, KEY, ts, 60000, NULL, NULL) < 0,
          "tampered knock accepted");
}

TEST(test_ipv4)
{
    /* 192.0.2.1 -> 198.51.100.1, udp 1234 -> 5678, payload "ping" */
    static const uint8_t want[] = {
        0x45,0x00,0x00,0x20,0x12,0x34,0x00,0x00,0x40,0x11,0x7c,0x63,
        0xc0,0x00,0x02,0x01,0xc6,0x33,0x64,0x01,
        0x04,0xd2,0x16,0x2e,0x00,0x0c,0x19,0xcf,0x70,0x69,0x6e,0x67
    };
    uint8_t pkt[sizeof(want)];
    memcpy(pkt, want, sizeof(want));
    CHECK(nofrp_ipv4_validate(pkt, sizeof(pkt)) == 0, "validate valid packet");
    CHECK(nofrp_ipv4_hdr_checksum(pkt, sizeof(pkt)) == 0, "header checksum not zero");

    memset(pkt + 10, 0, 2);
    pkt[26] = 0x12;
    pkt[27] = 0x34; /* wrong transport checksum must be repaired */
    CHECK(nofrp_ipv4_fix_packet(pkt, sizeof(pkt)) == 0, "fix packet");
    CHECK(!memcmp(pkt, want, sizeof(want)), "checksum repair mismatch");

    /* UDP checksum 0 means "disabled" and must stay 0 on IPv4 */
    uint8_t no_csum[sizeof(want)];
    memcpy(no_csum, want, sizeof(want));
    no_csum[26] = no_csum[27] = 0;
    CHECK(nofrp_ipv4_fix_packet(no_csum, sizeof(no_csum)) == 0, "fix no-checksum udp");
    CHECK(no_csum[26] == 0 && no_csum[27] == 0, "disabled UDP checksum was filled in");

    pkt[0] = 0x65;
    CHECK(nofrp_ipv4_validate(pkt, sizeof(pkt)) < 0, "bad version accepted");
    pkt[0] = 0x45;
    pkt[3] = 0x21;
    CHECK(nofrp_ipv4_validate(pkt, sizeof(pkt)) < 0, "length mismatch accepted");

    /* first fragment: transport checksum must not be recomputed */
    uint8_t frag[40];
    memcpy(frag, want, sizeof(want));
    frag[6] = 0x20; /* MF */
    frag[7] = 0x01;
    frag[3] = 40;
    memset(frag + 10, 0, 2);
    CHECK(nofrp_ipv4_fix_packet(frag, sizeof(frag)) == 0, "fix fragment");
    CHECK(frag[26] == 0x19 && frag[27] == 0xcf, "fragment transport checksum modified");
}

struct test_opts {
    char host[32];
    uint16_t port;
    bool flag;
    int number;
    enum nofrp_log_level level;
};

static const struct cfg_field test_fields[] = {
    { "host", CFG_STR, offsetof(struct test_opts, host), 32, 0, 0, "127.0.0.1", "host" },
    { "port", CFG_U16, offsetof(struct test_opts, port), 0, 1, 65535, "7000", "port" },
    { "flag", CFG_BOOL, offsetof(struct test_opts, flag), 0, 0, 0, "no", "flag" },
    { "number", CFG_INT, offsetof(struct test_opts, number), 0, -5, 5, "0", "number" },
    { "level", CFG_LEVEL, offsetof(struct test_opts, level), 0, 0, 0, "info", "level" },
};
static const struct cfg_spec test_spec = {
    .app = "test", .usage = "test", .description = "test",
    .fields = test_fields, .nfields = 5, .struct_size = sizeof(struct test_opts),
};

TEST(test_config)
{
    char path[] = "/tmp/nofrp-test-XXXXXX";
    int fd = mkstemp(path);
    CHECK(fd >= 0, "mkstemp");
    const char *text = "# comment\nhost = 10.0.0.9\nport = 1234\nflag = yes\n"
                       "level = debug\n";
    CHECK(write(fd, text, strlen(text)) == (ssize_t)strlen(text), "write config");
    close(fd);

    struct test_opts o;
    struct cfg_meta meta;
    char err[256];
    char *argv[] = { (char *)"test", (char *)"--config", path, (char *)"--port",
                     (char *)"4321", NULL };
    CHECK(cfg_load(&test_spec, &o, 5, argv, &meta, err, sizeof(err)) == 0,
          "cfg_load: %s", err);
    CHECK(!strcmp(o.host, "10.0.0.9") && o.port == 4321 && o.flag, "config values");
    CHECK(o.level == NOFRP_LOG_DEBUG, "log level");

    char *bad_argv[] = { (char *)"test", (char *)"--config", path,
                         (char *)"--number", (char *)"99", NULL };
    CHECK(cfg_load(&test_spec, &o, 5, bad_argv, &meta, err, sizeof(err)) < 0,
          "out of range value accepted");
    char *unknown[] = { (char *)"test", (char *)"--nope", (char *)"1", NULL };
    CHECK(cfg_load(&test_spec, &o, 3, unknown, &meta, err, sizeof(err)) < 0,
          "unknown option accepted");
    unlink(path);
}

TEST(test_netns_names)
{
    CHECK(netns_name_valid("nofrp-biz"), "valid name");
    CHECK(netns_name_valid("a.b_c-1"), "valid name 2");
    CHECK(!netns_name_valid(""), "empty name");
    CHECK(!netns_name_valid(".."), "dotdot");
    CHECK(!netns_name_valid("a/b"), "slash");
    CHECK(!netns_name_valid("has space"), "space");
}

TEST(test_tunnel_stream)
{
    int sv[2];
    CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0, "socketpair");
    struct transport tr;
    memset(&tr, 0, sizeof(tr));
    tr.fd = sv[0];
    struct nofrp_tunnel tun;
    CHECK(tunnel_init(&tun, &tr, 512, 4096) == 0, "tunnel_init");
    tun.session = 0xaabbccddeeff0011ull;

    for (int i = 0; i < 3; i++) {
        char payload[32];
        snprintf(payload, sizeof(payload), "tunnel-frame-%d", i);
        CHECK(tunnel_send(&tun, NOFRP_T_IPV4, payload, strlen(payload)) == 0, "send %d", i);
    }
    CHECK(tunnel_flush(&tun) == 0, "flush");
    CHECK(!tunnel_has_pending(&tun), "pending after flush");

    struct nofrp_reader r;
    nofrp_reader_init(&r, 512);
    struct collect c;
    memset(&c, 0, sizeof(c));
    char byte;
    int total = 0;
    while (total < 3) {
        ssize_t n = read(sv[1], &byte, 1);
        CHECK(n == 1, "read byte");
        if (n != 1)
            break;
        if (nofrp_reader_feed(&r, (uint8_t *)&byte, 1, collect_cb, &c) < 0) {
            CHECK(0, "reader rejected stream");
            break;
        }
        total = c.n;
    }
    CHECK(c.n == 3, "received %d frames", c.n);
    for (int i = 0; i < 3 && i < c.n; i++) {
        char want[32];
        snprintf(want, sizeof(want), "tunnel-frame-%d", i);
        CHECK(c.sessions[i] == 0xaabbccddeeff0011ull, "session %d", i);
        CHECK(c.seqs[i] == (uint32_t)i, "seq %d", i);
        CHECK(c.lens[i] == strlen(want) && !memcmp(c.data[i], want, c.lens[i]),
              "payload %d", i);
    }
    nofrp_reader_free(&r);
    tunnel_close(&tun);

    /* bounded send queue: one large frame does not fit into a tiny queue */
    int sv2[2];
    CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, sv2) == 0, "socketpair2");
    struct transport tr2;
    memset(&tr2, 0, sizeof(tr2));
    tr2.fd = sv2[0];
    struct nofrp_tunnel t2;
    CHECK(tunnel_init(&t2, &tr2, 512, 64) == 0, "tunnel_init2");
    uint8_t big[128];
    memset(big, 0x11, sizeof(big));
    CHECK(tunnel_send(&t2, NOFRP_T_IPV4, big, sizeof(big)) < 0, "queue limit ignored");
    tunnel_close(&t2);
    close(sv[1]);
    close(sv2[1]);
}

int main(void)
{
    log_init("test", NOFRP_LOG_ERROR, false);
    struct { const char *name; void (*fn)(void); } tests[] = {
        { "crypto_vectors", test_crypto_vectors },
        { "util", test_util },
        { "frame_roundtrip", test_frame_roundtrip },
        { "reader", test_reader },
        { "control_payloads", test_control_payloads },
        { "auth_hmac", test_auth_hmac },
        { "knock", test_knock },
        { "ipv4", test_ipv4 },
        { "config", test_config },
        { "netns_names", test_netns_names },
        { "tunnel_stream", test_tunnel_stream },
    };
    for (size_t i = 0; i < sizeof(tests) / sizeof(tests[0]); i++) {
        int before = g_failures;
        tests[i].fn();
        printf("%-20s %s\n", tests[i].name, g_failures == before ? "ok" : "FAILED");
    }
    printf("\n%d checks, %d failures\n", g_checks, g_failures);
    return g_failures == 0 ? 0 : 1;
}
