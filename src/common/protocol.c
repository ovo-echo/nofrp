/* protocol.c - frame codec, control payload codec and IPv4 helpers */
#include "protocol.h"
#include "crypto.h"
#include "log.h"
#include "util.h"

#include <arpa/inet.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define PUT8(p, v)  do { (p)[0] = (uint8_t)(v); } while (0)
#define PUT16(p, v) do { uint16_t _v = htons((uint16_t)(v)); memcpy((p), &_v, 2); } while (0)
#define PUT32(p, v) do { uint32_t _v = htonl((uint32_t)(v)); memcpy((p), &_v, 4); } while (0)
#define PUT64(p, v) do { uint64_t _v = nofrp_hton64((uint64_t)(v)); memcpy((p), &_v, 8); } while (0)

static uint16_t get16(const uint8_t *p)
{
    uint16_t v;
    memcpy(&v, p, 2);
    return ntohs(v);
}

static uint32_t get32(const uint8_t *p)
{
    uint32_t v;
    memcpy(&v, p, 4);
    return ntohl(v);
}

uint64_t nofrp_hton64(uint64_t v)
{
#if __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__
    return ((uint64_t)htonl((uint32_t)(v & 0xffffffffu)) << 32) |
           htonl((uint32_t)(v >> 32));
#else
    return v;
#endif
}

static uint64_t get64(const uint8_t *p)
{
    uint64_t v;
    memcpy(&v, p, 8);
    return nofrp_hton64(v);
}

int nofrp_frame_encode_hdr(uint8_t out[NOFRP_HDR_LEN], uint8_t type,
                           uint64_t session, uint32_t seq, size_t plen)
{
    if (!out || plen > NOFRP_MAX_PAYLOAD || !nofrp_type_valid(type))
        return -1;
    PUT32(out + 0, NOFRP_MAGIC);
    PUT8(out + 4, NOFRP_PROTO_VERSION);
    PUT8(out + 5, type);
    PUT8(out + 6, 0);
    PUT8(out + 7, 0);
    PUT16(out + 8, (uint16_t)plen);
    PUT16(out + 10, 0);
    PUT32(out + 12, seq);
    PUT64(out + 16, session);
    return 0;
}

ssize_t nofrp_frame_encode(uint8_t *out, size_t cap, uint8_t type,
                           uint64_t session, uint32_t seq,
                           const void *payload, size_t plen)
{
    if (!out || cap < NOFRP_HDR_LEN || plen > NOFRP_MAX_PAYLOAD || !nofrp_type_valid(type))
        return -1;
    if (cap < NOFRP_HDR_LEN + plen)
        return -1;
    if (nofrp_frame_encode_hdr(out, type, session, seq, plen) < 0)
        return -1;
    if (plen && payload)
        memcpy(out + NOFRP_HDR_LEN, payload, plen);
    return (ssize_t)(NOFRP_HDR_LEN + plen);
}

int nofrp_frame_decode_hdr(const uint8_t *buf, size_t len,
                           struct nofrp_frame_hdr *hdr, uint16_t *plen)
{
    if (!buf || len < NOFRP_HDR_LEN)
        return -1;
    hdr->magic = get32(buf + 0);
    hdr->version = buf[4];
    hdr->type = buf[5];
    hdr->flags = buf[6];
    hdr->reserved = buf[7];
    hdr->length = get16(buf + 8);
    hdr->reserved2 = get16(buf + 10);
    hdr->seq = get32(buf + 12);
    hdr->session = get64(buf + 16);
    if (hdr->magic != NOFRP_MAGIC || hdr->version != NOFRP_PROTO_VERSION)
        return -1;
    if (hdr->reserved != 0 || hdr->reserved2 != 0 || hdr->flags != 0)
        return -1;
    if (!nofrp_type_valid(hdr->type))
        return -1;
    if (plen)
        *plen = hdr->length;
    return 0;
}

bool nofrp_type_valid(uint8_t type)
{
    return type >= NOFRP_T_HELLO && type < NOFRP_T__MAX;
}

bool nofrp_type_is_control(uint8_t type)
{
    return type != NOFRP_T_IPV4;
}

const char *nofrp_type_name(uint8_t type)
{
    switch (type) {
    case NOFRP_T_HELLO:     return "HELLO";
    case NOFRP_T_CHALLENGE: return "CHALLENGE";
    case NOFRP_T_AUTH:      return "AUTH";
    case NOFRP_T_AUTH_OK:   return "AUTH_OK";
    case NOFRP_T_AUTH_FAIL: return "AUTH_FAIL";
    case NOFRP_T_IPV4:      return "IPV4";
    case NOFRP_T_PING:      return "PING";
    case NOFRP_T_PONG:      return "PONG";
    case NOFRP_T_CLOSE:     return "CLOSE";
    case NOFRP_T_ERROR:     return "ERROR";
    case NOFRP_T_KNOCK:     return "KNOCK";
    case NOFRP_T_KNOCK_ACK: return "KNOCK_ACK";
    default:                return "UNKNOWN";
    }
}

void nofrp_reader_init(struct nofrp_reader *r, size_t max_payload)
{
    memset(r, 0, sizeof(*r));
    uint64_t m = max_payload;
    if (m < 64) m = 64;
    if (m > NOFRP_MAX_PAYLOAD) m = NOFRP_MAX_PAYLOAD;
    r->max_payload = (size_t)m;
}

void nofrp_reader_free(struct nofrp_reader *r)
{
    free(r->payload);
    r->payload = NULL;
    r->payload_cap = 0;
    r->payload_have = r->payload_len = 0;
    r->in_payload = false;
}

void nofrp_reader_reset(struct nofrp_reader *r)
{
    r->hdr_have = 0;
    r->payload_have = 0;
    r->payload_len = 0;
    r->in_payload = false;
}

/* Reuse the payload buffer across frames: allocate only when the frame is
 * larger than anything seen before, never per packet. */
static int reader_alloc(struct nofrp_reader *r, size_t n)
{
    if (n <= r->payload_cap)
        return 0;
    uint8_t *p = realloc(r->payload, n);
    if (!p)
        return -1;
    r->payload = p;
    r->payload_cap = n;
    return 0;
}

int nofrp_reader_feed(struct nofrp_reader *r, const uint8_t *data, size_t len,
                      nofrp_frame_cb cb, void *ctx)
{
    size_t off = 0;
    int processed = 0;
    while (off < len) {
        if (!r->in_payload) {
            size_t want = NOFRP_HDR_LEN - r->hdr_have;
            size_t take = len - off < want ? len - off : want;
            memcpy(r->hdr + r->hdr_have, data + off, take);
            r->hdr_have += take;
            off += take;
            if (r->hdr_have < NOFRP_HDR_LEN)
                continue;
            struct nofrp_frame_hdr h;
            uint16_t plen = 0;
            if (nofrp_frame_decode_hdr(r->hdr, NOFRP_HDR_LEN, &h, &plen) < 0)
                return -1;
            if (plen > r->max_payload) {
                LOGE("frame payload %u exceeds limit %zu", plen, r->max_payload);
                return -1;
            }
            r->type = h.type;
            r->seq = h.seq;
            r->session = h.session;
            r->payload_len = plen;
            r->payload_have = 0;
            if (reader_alloc(r, plen) < 0)
                return -1;
            r->hdr_have = 0;
            if (plen == 0) {
                int rc = cb(ctx, r->type, r->session, r->seq, NULL, 0);
                if (rc < 0)
                    return -2;
                processed = 1;
            } else {
                r->in_payload = true;
            }
            continue;
        }
        /* payload accumulation */
        size_t want = r->payload_len - r->payload_have;
        size_t take = len - off < want ? len - off : want;
        if (take) {
            memcpy(r->payload + r->payload_have, data + off, take);
            r->payload_have += take;
            off += take;
        }
        if (r->payload_have < r->payload_len)
            continue;
        int rc = cb(ctx, r->type, r->session, r->seq, r->payload, r->payload_len);
        if (rc < 0)
            return -2;
        processed = 1;
        r->in_payload = false;
        r->payload_have = r->payload_len = 0;
    }
    return processed;
}

int nofrp_auth_hmac(uint32_t client_id, uint64_t session,
                    const uint8_t challenge[NOFRP_CHALLENGE_LEN],
                    const uint8_t token[32], uint8_t out[NOFRP_HMAC_LEN])
{
    if (!challenge || !token || !out)
        return -1;
    uint8_t canon[13 + 4 + 8 + NOFRP_CHALLENGE_LEN];
    size_t n = 0;
    memcpy(canon + n, "NOFRP-AUTH-v1", 13); n += 13;
    PUT32(canon + n, client_id); n += 4;
    PUT64(canon + n, session); n += 8;
    memcpy(canon + n, challenge, NOFRP_CHALLENGE_LEN); n += NOFRP_CHALLENGE_LEN;
    return nofrp_hmac_sha256(token, 32, canon, n, out);
}

int nofrp_build_knock_ack(uint8_t out[NOFRP_KNOCK_ACK_LEN], uint32_t client_id,
                          uint32_t observed_ip_be, uint16_t observed_port)
{
    if (!out)
        return -1;
    PUT32(out + 0, NOFRP_KNOCK_ACK_MAGIC);
    PUT32(out + 4, client_id);
    PUT32(out + 8, observed_ip_be);
    PUT16(out + 12, observed_port);
    PUT16(out + 14, 0);
    return 0;
}

int nofrp_parse_knock_ack(const uint8_t *p, size_t len, uint32_t *client_id,
                          uint32_t *observed_ip_be, uint16_t *observed_port)
{
    if (!p || len != NOFRP_KNOCK_ACK_LEN || get32(p) != NOFRP_KNOCK_ACK_MAGIC)
        return -1;
    if (client_id) *client_id = get32(p + 4);
    if (observed_ip_be) *observed_ip_be = get32(p + 8);
    if (observed_port) *observed_port = get16(p + 12);
    return 0;
}

int nofrp_build_hello(uint8_t out[NOFRP_HELLO_PAYLOAD_LEN], uint32_t client_id,
                      uint16_t mtu, const uint8_t nonce[NOFRP_HELLO_NONCE_LEN])
{
    if (!out || !nonce)
        return -1;
    PUT32(out + 0, client_id);
    PUT16(out + 4, NOFRP_PROTO_VERSION);
    PUT16(out + 6, NOFRP_PROTO_VERSION);
    PUT16(out + 8, mtu);
    PUT16(out + 10, 0);
    memcpy(out + 12, nonce, NOFRP_HELLO_NONCE_LEN);
    return 0;
}

int nofrp_parse_hello(const uint8_t *p, size_t len, uint32_t *client_id,
                      uint16_t *mtu, uint8_t nonce[NOFRP_HELLO_NONCE_LEN])
{
    if (!p || len != NOFRP_HELLO_PAYLOAD_LEN)
        return -1;
    uint16_t vmin = get16(p + 4), vmax = get16(p + 6);
    if (vmin > NOFRP_PROTO_VERSION || vmax < NOFRP_PROTO_VERSION)
        return -1;
    if (client_id) *client_id = get32(p + 0);
    if (mtu) *mtu = get16(p + 8);
    if (nonce) memcpy(nonce, p + 12, NOFRP_HELLO_NONCE_LEN);
    return 0;
}

int nofrp_build_challenge(uint8_t out[NOFRP_CHALLENGE_PAYLOAD_LEN], uint64_t ts_ms,
                          const uint8_t challenge[NOFRP_CHALLENGE_LEN])
{
    if (!out || !challenge)
        return -1;
    PUT64(out + 0, ts_ms);
    memcpy(out + 8, challenge, NOFRP_CHALLENGE_LEN);
    return 0;
}

int nofrp_parse_challenge(const uint8_t *p, size_t len, uint64_t *ts_ms,
                          uint8_t challenge[NOFRP_CHALLENGE_LEN])
{
    if (!p || len != NOFRP_CHALLENGE_PAYLOAD_LEN)
        return -1;
    if (ts_ms) *ts_ms = get64(p + 0);
    if (challenge) memcpy(challenge, p + 8, NOFRP_CHALLENGE_LEN);
    return 0;
}

int nofrp_build_auth(uint8_t out[NOFRP_AUTH_PAYLOAD_LEN], uint32_t client_id,
                     const uint8_t hmac[NOFRP_HMAC_LEN])
{
    if (!out || !hmac)
        return -1;
    PUT32(out + 0, client_id);
    memcpy(out + 4, hmac, NOFRP_HMAC_LEN);
    return 0;
}

int nofrp_parse_auth(const uint8_t *p, size_t len, uint32_t *client_id,
                     uint8_t hmac[NOFRP_HMAC_LEN])
{
    if (!p || len != NOFRP_AUTH_PAYLOAD_LEN)
        return -1;
    if (client_id) *client_id = get32(p + 0);
    if (hmac) memcpy(hmac, p + 4, NOFRP_HMAC_LEN);
    return 0;
}

int nofrp_build_auth_ok(uint8_t out[NOFRP_AUTH_OK_PAYLOAD_LEN], uint16_t mtu,
                        uint16_t flags, uint32_t heartbeat_ms, uint32_t timeout_ms,
                        uint32_t max_frame)
{
    if (!out)
        return -1;
    PUT16(out + 0, mtu);
    PUT16(out + 2, flags);
    PUT32(out + 4, heartbeat_ms);
    PUT32(out + 8, timeout_ms);
    PUT32(out + 12, max_frame);
    return 0;
}

int nofrp_parse_auth_ok(const uint8_t *p, size_t len, uint16_t *mtu,
                        uint16_t *flags, uint32_t *heartbeat_ms,
                        uint32_t *timeout_ms, uint32_t *max_frame)
{
    if (!p || len != NOFRP_AUTH_OK_PAYLOAD_LEN)
        return -1;
    if (mtu) *mtu = get16(p + 0);
    if (flags) *flags = get16(p + 2);
    if (heartbeat_ms) *heartbeat_ms = get32(p + 4);
    if (timeout_ms) *timeout_ms = get32(p + 8);
    if (max_frame) *max_frame = get32(p + 12);
    return 0;
}

int nofrp_build_auth_fail(uint8_t out[NOFRP_AUTH_FAIL_PAYLOAD_LEN], uint8_t code,
                          uint8_t retry_after_s)
{
    if (!out)
        return -1;
    out[0] = code;
    out[1] = retry_after_s;
    return 0;
}

int nofrp_parse_auth_fail(const uint8_t *p, size_t len, uint8_t *code,
                          uint8_t *retry_after_s)
{
    if (!p || len != NOFRP_AUTH_FAIL_PAYLOAD_LEN)
        return -1;
    if (code) *code = p[0];
    if (retry_after_s) *retry_after_s = p[1];
    return 0;
}

int nofrp_build_close(uint8_t out[NOFRP_CLOSE_PAYLOAD_LEN], uint8_t code, uint8_t reserved)
{
    if (!out)
        return -1;
    out[0] = code;
    out[1] = reserved;
    return 0;
}

int nofrp_parse_close(const uint8_t *p, size_t len, uint8_t *code)
{
    if (!p || len != NOFRP_CLOSE_PAYLOAD_LEN)
        return -1;
    if (code) *code = p[0];
    return 0;
}

int nofrp_build_ping(uint8_t out[NOFRP_PING_PAYLOAD_LEN], uint64_t ts_ms, uint64_t nonce)
{
    if (!out)
        return -1;
    PUT64(out + 0, ts_ms);
    PUT64(out + 8, nonce);
    return 0;
}

int nofrp_parse_ping(const uint8_t *p, size_t len, uint64_t *ts_ms, uint64_t *nonce)
{
    if (!p || len != NOFRP_PING_PAYLOAD_LEN)
        return -1;
    if (ts_ms) *ts_ms = get64(p + 0);
    if (nonce) *nonce = get64(p + 8);
    return 0;
}

static size_t knock_canonical(uint8_t *out, uint32_t client_id, uint64_t ts_ms,
                              uint64_t nonce)
{
    size_t n = 0;
    memcpy(out + n, "NOFRP-KNOCK-v1", 14); n += 14;
    PUT32(out + n, client_id); n += 4;
    PUT64(out + n, ts_ms); n += 8;
    PUT64(out + n, nonce); n += 8;
    return n;
}

int nofrp_build_knock(uint8_t out[NOFRP_KNOCK_PAYLOAD_LEN], uint32_t client_id,
                      uint64_t ts_ms, uint64_t nonce, const uint8_t token[32])
{
    if (!out || !token)
        return -1;
    PUT32(out + 0, client_id);
    PUT64(out + 4, ts_ms);
    PUT64(out + 12, nonce);
    uint8_t canon[64];
    size_t clen = knock_canonical(canon, client_id, ts_ms, nonce);
    uint8_t mac[32];
    if (nofrp_hmac_sha256(token, 32, canon, clen, mac) < 0)
        return -1;
    memcpy(out + 20, mac, NOFRP_KNOCK_TAG_LEN);
    return 0;
}

int nofrp_parse_knock(const uint8_t *p, size_t len, uint32_t *client_id,
                      uint64_t *ts_ms, uint64_t *nonce,
                      uint8_t tag[NOFRP_KNOCK_TAG_LEN])
{
    if (!p || len != NOFRP_KNOCK_PAYLOAD_LEN)
        return -1;
    if (client_id) *client_id = get32(p + 0);
    if (ts_ms) *ts_ms = get64(p + 4);
    if (nonce) *nonce = get64(p + 12);
    if (tag) memcpy(tag, p + 20, NOFRP_KNOCK_TAG_LEN);
    return 0;
}

int nofrp_knock_verify(const uint8_t *p, size_t len, uint32_t expect_id,
                       const uint8_t token[32], uint64_t now, int64_t window_ms,
                       uint32_t *client_id, uint64_t *nonce)
{
    uint32_t cid;
    uint64_t ts, nc;
    uint8_t tag[NOFRP_KNOCK_TAG_LEN];
    if (nofrp_parse_knock(p, len, &cid, &ts, &nc, tag) < 0)
        return -1;
    if (cid != expect_id)
        return -1;
    int64_t delta = (int64_t)ts - (int64_t)now;
    if (delta > window_ms || delta < -window_ms)
        return -1;
    uint8_t canon[64];
    size_t clen = knock_canonical(canon, cid, ts, nc);
    uint8_t mac[32];
    if (nofrp_hmac_sha256(token, 32, canon, clen, mac) < 0)
        return -1;
    if (!ct_equal(mac, tag, NOFRP_KNOCK_TAG_LEN))
        return -1;
    if (client_id) *client_id = cid;
    if (nonce) *nonce = nc;
    return 0;
}

static uint32_t csum_add(uint32_t sum, const uint8_t *p, size_t len)
{
    while (len > 1) {
        sum += ((uint32_t)p[0] << 8) | p[1];
        p += 2;
        len -= 2;
    }
    if (len)
        sum += (uint32_t)p[0] << 8;
    return sum;
}

static uint16_t csum_fold(uint32_t sum)
{
    while (sum >> 16)
        sum = (sum & 0xffff) + (sum >> 16);
    return (uint16_t)~sum;
}

uint16_t nofrp_ipv4_hdr_checksum(const uint8_t *pkt, size_t len)
{
    if (!pkt || len < 20)
        return 0;
    size_t ihl = (size_t)(pkt[0] & 0x0f) * 4;
    if (ihl < 20 || ihl > len)
        return 0;
    return csum_fold(csum_add(0, pkt, ihl));
}

static uint16_t l4_checksum(const uint8_t *pkt, size_t len, uint8_t proto,
                            size_t l4_off, size_t l4_len)
{
    uint32_t sum = 0;
    /* pseudo header: src, dst, zero, proto, l4 length */
    sum = csum_add(sum, pkt + 12, 8);
    sum += proto;
    sum += (uint32_t)l4_len;
    sum = csum_add(sum, pkt + l4_off, l4_len);
    return csum_fold(sum);
}

int nofrp_ipv4_fix_packet(uint8_t *pkt, size_t len)
{
    if (!pkt || len < 20)
        return -1;
    size_t ihl = (size_t)(pkt[0] & 0x0f) * 4;
    if (ihl < 20 || ihl > len)
        return -1;
    pkt[10] = pkt[11] = 0;
    uint16_t c = htons(nofrp_ipv4_hdr_checksum(pkt, len));
    memcpy(pkt + 10, &c, 2);

    uint16_t frag = (uint16_t)((pkt[6] << 8) | pkt[7]);
    bool first = (frag & 0x1fff) == 0;
    bool more = (frag & 0x2000) != 0;
    if (!first || more)
        return 0; /* transport checksum cannot be computed from a fragment */

    uint8_t proto = pkt[9];
    size_t l4_len = len - ihl;
    if (proto != 6 && proto != 17 && proto != 1)
        return 0;
    if (proto == 1) {
        if (l4_len < 8)
            return 0;
        pkt[ihl + 2] = pkt[ihl + 3] = 0;
        uint16_t ic = htons(csum_fold(csum_add(0, pkt + ihl, l4_len)));
        memcpy(pkt + ihl + 2, &ic, 2);
        return 0;
    }
    if (proto == 6) {
        if (l4_len < 20)
            return 0;
    } else {
        if (l4_len < 8)
            return 0;
        uint16_t udpc = (uint16_t)((pkt[ihl + 6] << 8) | pkt[ihl + 7]);
        if (udpc == 0)
            return 0; /* checksum disabled */
    }
    size_t csum_off = ihl + (proto == 6 ? 16 : 6);
    pkt[csum_off] = pkt[csum_off + 1] = 0;
    uint16_t c2 = l4_checksum(pkt, len, proto, ihl, l4_len);
    if (c2 == 0)
        c2 = 0xffff;
    c2 = htons(c2);
    memcpy(pkt + csum_off, &c2, 2);
    return 0;
}

int nofrp_ipv4_validate(const uint8_t *pkt, size_t len)
{
    if (!pkt || len < 20)
        return -1;
    if ((pkt[0] >> 4) != 4)
        return -1;
    size_t ihl = (size_t)(pkt[0] & 0x0f) * 4;
    if (ihl < 20 || ihl > len)
        return -1;
    uint16_t tot = (uint16_t)((pkt[2] << 8) | pkt[3]);
    if (tot < ihl || tot > len)
        return -1;
    if (tot != len)
        return -1;
    if (pkt[9] == 0)
        return -1;
    return 0;
}

void nofrp_ipv4_describe(const uint8_t *pkt, size_t len, char *out, size_t cap)
{
    if (!out || cap == 0)
        return;
    out[0] = '\0';
    if (!pkt || len < 20) {
        snprintf(out, cap, "invalid");
        return;
    }
    char src[INET_ADDRSTRLEN], dst[INET_ADDRSTRLEN];
    struct in_addr a, b;
    memcpy(&a, pkt + 12, 4);
    memcpy(&b, pkt + 16, 4);
    inet_ntop(AF_INET, &a, src, sizeof(src));
    inet_ntop(AF_INET, &b, dst, sizeof(dst));
    size_t ihl = (size_t)(pkt[0] & 0x0f) * 4;
    uint8_t proto = pkt[9];
    uint16_t frag = (uint16_t)((pkt[6] << 8) | pkt[7]);
    if (proto == 6 && len >= ihl + 14) {
        unsigned sp = (unsigned)((pkt[ihl] << 8) | pkt[ihl + 1]);
        unsigned dp = (unsigned)((pkt[ihl + 2] << 8) | pkt[ihl + 3]);
        snprintf(out, cap, "%s:%u>%s:%u tcp len=%zu", src, sp, dst, dp, len);
    } else if (proto == 17 && len >= ihl + 8) {
        unsigned sp = (unsigned)((pkt[ihl] << 8) | pkt[ihl + 1]);
        unsigned dp = (unsigned)((pkt[ihl + 2] << 8) | pkt[ihl + 3]);
        snprintf(out, cap, "%s:%u>%s:%u udp len=%zu", src, sp, dst, dp, len);
    } else if (proto == 1 && len >= ihl + 2) {
        snprintf(out, cap, "%s>%s icmp type=%u len=%zu", src, dst,
                 (unsigned)pkt[ihl], len);
    } else {
        snprintf(out, cap, "%s>%s proto=%u len=%zu", src, dst, (unsigned)proto, len);
    }
    if (frag & 0x3fff) {
        size_t l = strlen(out);
        snprintf(out + l, cap > l ? cap - l : 0, " frag=0x%04x", frag);
    }
}
