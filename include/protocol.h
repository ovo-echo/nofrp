/* protocol.h - NoFRP tunnel framing and control messages (wire format v1)
 *
 * All integers are big endian ("network byte order").  One frame carries at
 * most one payload.  An IPv4 data frame carries the complete original IPv4
 * packet verbatim (header + payload, total_length bytes), never a transport
 * payload and never a rewritten packet.
 */
#ifndef NOFRP_PROTOCOL_H
#define NOFRP_PROTOCOL_H

#include "nofrp.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

#define NOFRP_MAGIC 0x4E4F4652u /* "NOFR" */

enum nofrp_frame_type {
    NOFRP_T_HELLO       = 1,
    NOFRP_T_CHALLENGE   = 2,
    NOFRP_T_AUTH        = 3,
    NOFRP_T_AUTH_OK     = 4,
    NOFRP_T_AUTH_FAIL   = 5,
    NOFRP_T_IPV4        = 6,
    NOFRP_T_PING        = 7,
    NOFRP_T_PONG        = 8,
    NOFRP_T_CLOSE       = 9,
    NOFRP_T_ERROR       = 10,
    NOFRP_T_KNOCK       = 11,
    NOFRP_T_KNOCK_ACK   = 12,
    NOFRP_T__MAX
};

enum nofrp_close_code {
    NOFRP_CLOSE_NORMAL     = 0,
    NOFRP_CLOSE_ERROR      = 1,
    NOFRP_CLOSE_AUTH       = 2,
    NOFRP_CLOSE_PROTOCOL   = 3,
    NOFRP_CLOSE_REPLACED   = 4,
    NOFRP_CLOSE_TIMEOUT    = 5,
    NOFRP_CLOSE_SHUTDOWN   = 6,
    NOFRP_CLOSE_BACKPRESSURE = 7,
};

enum nofrp_auth_fail_code {
    NOFRP_AUTH_UNKNOWN_CLIENT = 1,
    NOFRP_AUTH_BAD_HMAC       = 2,
    NOFRP_AUTH_REPLAY         = 3,
    NOFRP_AUTH_RATE_LIMITED   = 4,
    NOFRP_AUTH_PROTO          = 5,
};

#define NOFRP_HELLO_NONCE_LEN      16
#define NOFRP_CHALLENGE_LEN        32
#define NOFRP_HMAC_LEN             32
#define NOFRP_KNOCK_TAG_LEN        16
#define NOFRP_KNOCK_PAYLOAD_LEN    (4 + 8 + 8 + NOFRP_KNOCK_TAG_LEN)
#define NOFRP_HELLO_PAYLOAD_LEN    (4 + 2 + 2 + 2 + 2 + NOFRP_HELLO_NONCE_LEN)
#define NOFRP_CHALLENGE_PAYLOAD_LEN (8 + NOFRP_CHALLENGE_LEN)
#define NOFRP_AUTH_PAYLOAD_LEN     (4 + NOFRP_HMAC_LEN)
#define NOFRP_AUTH_OK_PAYLOAD_LEN  (2 + 2 + 4 + 4 + 4)
#define NOFRP_AUTH_FAIL_PAYLOAD_LEN (1 + 1)
#define NOFRP_PING_PAYLOAD_LEN     (8 + 8)
#define NOFRP_CLOSE_PAYLOAD_LEN    (1 + 1)

/* On the wire header layout (24 bytes):
 *   0  u32 magic
 *   4  u8  version
 *   5  u8  type
 *   6  u8  flags
 *   7  u8  reserved (must be 0)
 *   8  u16 length        payload length
 *   10 u16 reserved      must be 0
 *   12 u32 seq           data/control sequence number
 *   16 u64 session       session id (0 before authentication)
 */
struct nofrp_frame_hdr {
    uint32_t magic;
    uint8_t  version;
    uint8_t  type;
    uint8_t  flags;
    uint8_t  reserved;
    uint16_t length;
    uint16_t reserved2;
    uint32_t seq;
    uint64_t session;
};

_Static_assert(sizeof(struct nofrp_frame_hdr) == NOFRP_HDR_LEN, "frame header size");

/* Encode a frame into out (capacity >= NOFRP_HDR_LEN + plen).  Returns the
 * number of bytes written or -1 if the arguments are invalid. */
ssize_t nofrp_frame_encode(uint8_t *out, size_t cap, uint8_t type,
                           uint64_t session, uint32_t seq,
                           const void *payload, size_t plen);

/* Encode only the 24 byte header (used when the payload is copied separately). */
int nofrp_frame_encode_hdr(uint8_t out[NOFRP_HDR_LEN], uint8_t type,
                           uint64_t session, uint32_t seq, size_t plen);

/* Decode key header fields, validating magic/version/length.  Returns 0 on
 * success; payload length is stored in *plen. */
int nofrp_frame_decode_hdr(const uint8_t *buf, size_t len,
                           struct nofrp_frame_hdr *hdr, uint16_t *plen);

bool nofrp_type_valid(uint8_t type);
bool nofrp_type_is_control(uint8_t type);
const char *nofrp_type_name(uint8_t type);

/* Incremental stream parser.  The carrier is a byte stream: a read may return
 * a partial header, several frames, or one frame split in many pieces. */
struct nofrp_reader {
    uint8_t hdr[NOFRP_HDR_LEN];
    size_t  hdr_have;
    uint8_t *payload;
    size_t  payload_cap;
    size_t  payload_have;
    size_t  payload_len;
    bool    in_payload;
    uint8_t  type;
    uint32_t seq;
    uint64_t session;
    size_t  max_payload;
};

typedef int (*nofrp_frame_cb)(void *ctx, uint8_t type, uint64_t session,
                              uint32_t seq, const uint8_t *payload, size_t plen);

void nofrp_reader_init(struct nofrp_reader *r, size_t max_payload);
void nofrp_reader_reset(struct nofrp_reader *r);
void nofrp_reader_free(struct nofrp_reader *r);

/* Feed bytes.  Returns 0 while more data is needed, 1 when at least one frame
 * was fully processed, -1 on protocol violation (connection must be closed).
 * The callback return value < 0 aborts parsing with -2. */
int nofrp_reader_feed(struct nofrp_reader *r, const uint8_t *data, size_t len,
                      nofrp_frame_cb cb, void *ctx);

/* Payload builders - all return 0 on success, -1 on error. */
int nofrp_build_hello(uint8_t out[NOFRP_HELLO_PAYLOAD_LEN], uint32_t client_id,
                      uint16_t mtu, const uint8_t nonce[NOFRP_HELLO_NONCE_LEN]);
int nofrp_parse_hello(const uint8_t *p, size_t len, uint32_t *client_id,
                      uint16_t *mtu, uint8_t nonce[NOFRP_HELLO_NONCE_LEN]);
int nofrp_build_challenge(uint8_t out[NOFRP_CHALLENGE_PAYLOAD_LEN], uint64_t ts_ms,
                          const uint8_t challenge[NOFRP_CHALLENGE_LEN]);
int nofrp_parse_challenge(const uint8_t *p, size_t len, uint64_t *ts_ms,
                          uint8_t challenge[NOFRP_CHALLENGE_LEN]);
int nofrp_build_auth(uint8_t out[NOFRP_AUTH_PAYLOAD_LEN], uint32_t client_id,
                     const uint8_t hmac[NOFRP_HMAC_LEN]);
int nofrp_parse_auth(const uint8_t *p, size_t len, uint32_t *client_id,
                     uint8_t hmac[NOFRP_HMAC_LEN]);
int nofrp_build_auth_ok(uint8_t out[NOFRP_AUTH_OK_PAYLOAD_LEN], uint16_t mtu,
                        uint16_t flags, uint32_t heartbeat_ms, uint32_t timeout_ms,
                        uint32_t max_frame);
int nofrp_parse_auth_ok(const uint8_t *p, size_t len, uint16_t *mtu,
                        uint16_t *flags, uint32_t *heartbeat_ms,
                        uint32_t *timeout_ms, uint32_t *max_frame);
int nofrp_build_auth_fail(uint8_t out[NOFRP_AUTH_FAIL_PAYLOAD_LEN], uint8_t code,
                          uint8_t retry_after_s);
int nofrp_parse_auth_fail(const uint8_t *p, size_t len, uint8_t *code,
                          uint8_t *retry_after_s);
int nofrp_build_close(uint8_t out[NOFRP_CLOSE_PAYLOAD_LEN], uint8_t code, uint8_t reserved);
int nofrp_parse_close(const uint8_t *p, size_t len, uint8_t *code);
int nofrp_build_ping(uint8_t out[NOFRP_PING_PAYLOAD_LEN], uint64_t ts_ms, uint64_t nonce);
int nofrp_parse_ping(const uint8_t *p, size_t len, uint64_t *ts_ms, uint64_t *nonce);

/* Knock (datagram based): the 16 byte HMAC tag is appended to the 20 byte
 * canonical body.  The tag covers a domain separator and the body. */
int nofrp_build_knock(uint8_t out[NOFRP_KNOCK_PAYLOAD_LEN], uint32_t client_id,
                      uint64_t ts_ms, uint64_t nonce, const uint8_t token[32]);
int nofrp_parse_knock(const uint8_t *p, size_t len, uint32_t *client_id,
                      uint64_t *ts_ms, uint64_t *nonce,
                      uint8_t tag[NOFRP_KNOCK_TAG_LEN]);

/* Verify a knock datagram: client id, HMAC over the canonical body including
 * and a timestamp freshness window.  now is wall_ms(). */
int nofrp_knock_verify(const uint8_t *p, size_t len, uint32_t expect_id,
                       const uint8_t token[32], uint64_t now, int64_t window_ms,
                       uint32_t *client_id, uint64_t *nonce);

uint64_t nofrp_hton64(uint64_t v);

/* Compute the AUTH frame HMAC: HMAC-SHA256(token, "NOFRP-AUTH-v1" ||
 * client_id_be || session_be || challenge). */
int nofrp_auth_hmac(uint32_t client_id, uint64_t session,
                    const uint8_t challenge[NOFRP_CHALLENGE_LEN],
                    const uint8_t token[32], uint8_t out[NOFRP_HMAC_LEN]);

/* KNOCK_ACK payload (server -> client, advisory): observed public endpoint. */
#define NOFRP_KNOCK_ACK_MAGIC 0x4E4B4131u
#define NOFRP_KNOCK_ACK_LEN   16
int nofrp_build_knock_ack(uint8_t out[NOFRP_KNOCK_ACK_LEN], uint32_t client_id,
                          uint32_t observed_ip_be, uint16_t observed_port);
int nofrp_parse_knock_ack(const uint8_t *p, size_t len, uint32_t *client_id,
                          uint32_t *observed_ip_be, uint16_t *observed_port);

/* IPv4 packet validation.  Returns 0 if the buffer is a structurally valid
 * IPv4 packet, -1 otherwise.  The checksum itself is not required to be valid
 * here (hardware offload may leave it incomplete); use nofrp_ipv4_fix_packet()
 * before injecting. */
int nofrp_ipv4_validate(const uint8_t *pkt, size_t len);
uint16_t nofrp_ipv4_hdr_checksum(const uint8_t *pkt, size_t len);

/* Recompute the IPv4 header checksum and, when the packet is not a fragment,
 * the TCP/UDP/ICMP checksum.  Returns 0 on success. */
int nofrp_ipv4_fix_packet(uint8_t *pkt, size_t len);

/* Print a compact one-line description of a packet (debug logging). */
void nofrp_ipv4_describe(const uint8_t *pkt, size_t len, char *out, size_t cap);

#endif
