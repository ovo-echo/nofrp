/* transport.h - carrier byte stream over TCP, optionally inside TLS 1.2/1.3
 *
 * The tunnel framing layer only sees a reliable, ordered byte stream.  This
 * keeps the carrier replaceable (e.g. QUIC later) without touching the
 * forwarding logic.
 */
#ifndef NOFRP_TRANSPORT_H
#define NOFRP_TRANSPORT_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

struct tr_tls_config {
    bool server_side;
    const char *cert_file;   /* server certificate (PEM) */
    const char *key_file;    /* server private key (PEM) */
    const char *ca_file;     /* client: trusted CA bundle (optional) */
    const char *fingerprint; /* client: pinned SHA-256 of server cert (hex) */
    const char *sni;         /* client: TLS server name */
    bool insecure;           /* client: disable verification (explicit!) */
    bool plaintext;          /* explicit experimental plaintext carrier */
};

struct tr_ctx {
    void *ssl_ctx;           /* SSL_CTX * */
    bool tls;
    bool server_side;
    bool verify_enabled;
    char fingerprint[65];
    char sni[256];
    char err[256];
};

struct transport {
    int fd;
    void *ssl;               /* SSL * */
    struct tr_ctx *ctx;
    bool want_write;
    bool eof;
    char peer[64];
    char cipher[64];
    bool server_side;
};

int tr_ctx_init(struct tr_ctx *ctx, const struct tr_tls_config *cfg);
void tr_ctx_free(struct tr_ctx *ctx);

/* Listen on addr:port.  freebind allows binding a non local address.
 * Returns the listening fd (non-blocking, CLOEXEC) or -1. */
int tcp_listen(const char *addr, uint16_t port, bool freebind, int backlog);

/* Non blocking UDP socket bound to addr:port (used for the knock protocol). */
int udp_bind(const char *addr, uint16_t port, bool freebind);

/* Accept one connection (non blocking).  Returns fd or -1 (errno EAGAIN). */
int tcp_accept(int lfd, char *peerbuf, size_t cap);

/* Client: connect with a timeout, optionally performing the TLS handshake. */
int tr_connect(struct tr_ctx *ctx, const char *host, uint16_t port, int timeout_ms,
               struct transport *out);

/* Server: wrap an accepted fd and perform the TLS handshake (deadline). */
int tr_accept(struct tr_ctx *ctx, int fd, int timeout_ms, struct transport *out);

/* I/O.  Return >0 bytes, 0 on EOF, -1 with *err set (EAGAIN == would block). */
ssize_t tr_read(struct transport *t, void *buf, size_t len, int *err);
ssize_t tr_write(struct transport *t, const void *buf, size_t len, int *err);
int tr_fd(const struct transport *t);
bool tr_wants_write(const struct transport *t);
size_t tr_pending(const struct transport *t);
void tr_close(struct transport *t);

const char *tr_peer(const struct transport *t);
const char *tr_cipher(const struct transport *t);

#endif
