/* transport.c - TCP and TLS carrier transport (OpenSSL) */
#include "transport.h"
#include "log.h"
#include "util.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <openssl/err.h>
#include <openssl/ssl.h>
#include <openssl/x509v3.h>
#include <poll.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#if OPENSSL_VERSION_NUMBER < 0x30000000L
#define SSL_get1_peer_certificate SSL_get_peer_certificate
#endif

static void tr_err_clear(struct tr_ctx *ctx) { ctx->err[0] = '\0'; }

static void tr_errf(struct tr_ctx *ctx, const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(ctx->err, sizeof(ctx->err), fmt, ap);
    va_end(ap);
}

static void ssl_drain_errors(struct tr_ctx *ctx, const char *what)
{
    unsigned long e;
    char buf[256];
    bool first = true;
    while ((e = ERR_get_error()) != 0) {
        ERR_error_string_n(e, buf, sizeof(buf));
        if (!ctx->err[0])
            snprintf(ctx->err, sizeof(ctx->err), "%.200s", buf);
        LOGD("%s: %s", what, buf);
        first = false;
    }
    if (first && !ctx->err[0])
        snprintf(ctx->err, sizeof(ctx->err), "%s", what);
}

static int set_nonblock(int fd)
{
    int flags = fcntl(fd, F_GETFL, 0);
    if (flags < 0)
        return -1;
    return fcntl(fd, F_SETFL, flags | O_NONBLOCK);
}

static void socket_tune(int fd)
{
    int one = 1;
    setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
    setsockopt(fd, SOL_SOCKET, SO_KEEPALIVE, &one, sizeof(one));
#ifdef TCP_KEEPIDLE
    int idle = 30, intvl = 10, cnt = 3;
    setsockopt(fd, IPPROTO_TCP, TCP_KEEPIDLE, &idle, sizeof(idle));
    setsockopt(fd, IPPROTO_TCP, TCP_KEEPINTVL, &intvl, sizeof(intvl));
    setsockopt(fd, IPPROTO_TCP, TCP_KEEPCNT, &cnt, sizeof(cnt));
#endif
}

int tr_ctx_init(struct tr_ctx *ctx, const struct tr_tls_config *cfg)
{
    memset(ctx, 0, sizeof(*ctx));
    ctx->tls = !cfg->plaintext;
    ctx->server_side = cfg->server_side;
    if (cfg->sni && *cfg->sni)
        snprintf(ctx->sni, sizeof(ctx->sni), "%s", cfg->sni);

    if (!ctx->tls)
        return 0; /* explicit plaintext mode */

    if (!cfg->server_side && cfg->insecure && !cfg->fingerprint && !cfg->ca_file)
        LOGW("TLS peer verification disabled (--tls-insecure); do not use on the public internet");

    SSL_library_init();
    SSL_load_error_strings();

    const SSL_METHOD *method = cfg->server_side ? TLS_server_method() : TLS_client_method();
    SSL_CTX *s = SSL_CTX_new(method);
    if (!s) {
        tr_errf(ctx, "SSL_CTX_new failed");
        ssl_drain_errors(ctx, "SSL_CTX_new");
        return -1;
    }
    SSL_CTX_set_min_proto_version(s, TLS1_2_VERSION);
    SSL_CTX_set_options(s, SSL_OP_NO_COMPRESSION | SSL_OP_NO_RENEGOTIATION);
    SSL_CTX_set_mode(s, SSL_MODE_ENABLE_PARTIAL_WRITE |
                        SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER |
                        SSL_MODE_RELEASE_BUFFERS);
    SSL_CTX_set_session_cache_mode(s, SSL_SESS_CACHE_OFF);

    if (cfg->server_side) {
        if (!cfg->cert_file || !cfg->key_file) {
            tr_errf(ctx, "TLS server requires tls_cert and tls_key");
            SSL_CTX_free(s);
            return -1;
        }
        if (SSL_CTX_use_certificate_chain_file(s, cfg->cert_file) != 1) {
            tr_errf(ctx, "cannot load certificate '%s'", cfg->cert_file);
            ssl_drain_errors(ctx, "load certificate");
            SSL_CTX_free(s);
            return -1;
        }
        if (SSL_CTX_use_PrivateKey_file(s, cfg->key_file, SSL_FILETYPE_PEM) != 1) {
            tr_errf(ctx, "cannot load private key '%s'", cfg->key_file);
            ssl_drain_errors(ctx, "load private key");
            SSL_CTX_free(s);
            return -1;
        }
        if (SSL_CTX_check_private_key(s) != 1) {
            tr_errf(ctx, "certificate and private key do not match");
            SSL_CTX_free(s);
            return -1;
        }
        SSL_CTX_set_verify(s, SSL_VERIFY_NONE, NULL);
    } else {
        ctx->verify_enabled = true;
        if (cfg->fingerprint && *cfg->fingerprint) {
            char hex[65];
            size_t j = 0;
            for (const char *p = cfg->fingerprint; *p && j < 64; p++) {
                if (*p == ':' || *p == ' ')
                    continue;
                if (!((*p >= '0' && *p <= '9') || (*p >= 'a' && *p <= 'f') ||
                      (*p >= 'A' && *p <= 'F'))) {
                    tr_errf(ctx, "invalid TLS fingerprint");
                    SSL_CTX_free(s);
                    return -1;
                }
                hex[j++] = (char)*p;
            }
            if (j != 64) {
                tr_errf(ctx, "TLS fingerprint must be 64 hex characters");
                SSL_CTX_free(s);
                return -1;
            }
            hex[64] = '\0';
            for (int i = 0; i < 64; i++)
                ctx->fingerprint[i] = (char)((hex[i] >= 'A' && hex[i] <= 'F') ? hex[i] + 32 : hex[i]);
            ctx->fingerprint[64] = '\0';
            /* We verify the pinned public key digest ourselves. */
            SSL_CTX_set_verify(s, SSL_VERIFY_NONE, NULL);
        } else if (cfg->ca_file) {
            if (SSL_CTX_load_verify_locations(s, cfg->ca_file, NULL) != 1) {
                tr_errf(ctx, "cannot load CA file '%s'", cfg->ca_file);
                ssl_drain_errors(ctx, "load CA");
                SSL_CTX_free(s);
                return -1;
            }
            SSL_CTX_set_verify(s, SSL_VERIFY_PEER, NULL);
        } else if (cfg->insecure) {
            SSL_CTX_set_verify(s, SSL_VERIFY_NONE, NULL);
            ctx->verify_enabled = false;
        } else {
            tr_errf(ctx, "no tls_ca or tls_fingerprint configured; refusing insecure TLS");
            SSL_CTX_free(s);
            return -1;
        }
    }
    ctx->ssl_ctx = s;
    return 0;
}

void tr_ctx_free(struct tr_ctx *ctx)
{
    if (ctx && ctx->ssl_ctx)
        SSL_CTX_free((SSL_CTX *)ctx->ssl_ctx);
    if (ctx)
        ctx->ssl_ctx = NULL;
}

int tcp_listen(const char *addr, uint16_t port, bool freebind, int backlog)
{
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_port = htons(port);
    if (!addr || !strcmp(addr, "0.0.0.0")) {
        sa.sin_addr.s_addr = INADDR_ANY;
    } else if (inet_pton(AF_INET, addr, &sa.sin_addr) != 1) {
        LOGE("invalid listen address '%s'", addr);
        return -1;
    }
    int fd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) {
        LOGE("socket: %s", strerror(errno));
        return -1;
    }
    int one = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    if (freebind) {
#ifdef IP_FREEBIND
        if (setsockopt(fd, IPPROTO_IP, IP_FREEBIND, &one, sizeof(one)) < 0)
            LOGW("IP_FREEBIND: %s", strerror(errno));
#endif
    }
    if (bind(fd, (struct sockaddr *)&sa, sizeof(sa)) < 0) {
        LOGE("bind %s:%u: %s", addr ? addr : "0.0.0.0", port, strerror(errno));
        close(fd);
        return -1;
    }
    if (listen(fd, backlog) < 0) {
        LOGE("listen: %s", strerror(errno));
        close(fd);
        return -1;
    }
    if (set_nonblock(fd) < 0) {
        close(fd);
        return -1;
    }
    LOGI("listening on %s:%u", addr ? addr : "0.0.0.0", port);
    return fd;
}

int udp_bind(const char *addr, uint16_t port, bool freebind)
{
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_port = htons(port);
    if (!addr || !strcmp(addr, "0.0.0.0")) {
        sa.sin_addr.s_addr = INADDR_ANY;
    } else if (inet_pton(AF_INET, addr, &sa.sin_addr) != 1) {
        LOGE("invalid address '%s'", addr);
        return -1;
    }
    int fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (fd < 0)
        return -1;
    int one = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    if (freebind) {
#ifdef IP_FREEBIND
        setsockopt(fd, IPPROTO_IP, IP_FREEBIND, &one, sizeof(one));
#endif
    }
    if (bind(fd, (struct sockaddr *)&sa, sizeof(sa)) < 0) {
        LOGW("bind udp %s:%u: %s", addr ? addr : "0.0.0.0", port, strerror(errno));
        close(fd);
        return -1;
    }
    if (set_nonblock(fd) < 0) {
        close(fd);
        return -1;
    }
    return fd;
}

int tcp_accept(int lfd, char *peerbuf, size_t cap)
{
    struct sockaddr_in sa;
    socklen_t sl = sizeof(sa);
    int fd = accept4(lfd, (struct sockaddr *)&sa, &sl, SOCK_NONBLOCK | SOCK_CLOEXEC);
    if (fd < 0)
        return -1;
    socket_tune(fd);
    if (peerbuf && cap) {
        char ip[INET_ADDRSTRLEN] = "?";
        inet_ntop(AF_INET, &sa.sin_addr, ip, sizeof(ip));
        snprintf(peerbuf, cap, "%s:%u", ip, ntohs(sa.sin_port));
    }
    return fd;
}

static int poll_wait(int fd, short events, int timeout_ms)
{
    struct pollfd pfd = { .fd = fd, .events = events };
    for (;;) {
        int rc = poll(&pfd, 1, timeout_ms);
        if (rc < 0 && errno == EINTR)
            continue;
        return rc;
    }
}

static int connect_fd(const char *host, uint16_t port, int timeout_ms, char *peer,
                      size_t peercap, struct tr_ctx *ctx)
{
    struct addrinfo hints, *res = NULL;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;
    char portstr[8];
    snprintf(portstr, sizeof(portstr), "%u", port);
    int gai = getaddrinfo(host, portstr, &hints, &res);
    if (gai != 0) {
        tr_errf(ctx, "cannot resolve '%s': %s", host, gai_strerror(gai));
        return -1;
    }
    int fd = -1;
    for (struct addrinfo *ai = res; ai; ai = ai->ai_next) {
        fd = socket(ai->ai_family, ai->ai_socktype | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
        if (fd < 0)
            continue;
        int rc = connect(fd, ai->ai_addr, ai->ai_addrlen);
        if (rc == 0)
            break;
        if (errno != EINPROGRESS) {
            close(fd);
            fd = -1;
            continue;
        }
        rc = poll_wait(fd, POLLOUT, timeout_ms);
        if (rc == 0) {
            tr_errf(ctx, "connect to %s:%u timed out", host, port);
            close(fd);
            fd = -1;
            continue;
        }
        int soerr = 0;
        socklen_t sl = sizeof(soerr);
        getsockopt(fd, SOL_SOCKET, SO_ERROR, &soerr, &sl);
        if (soerr != 0) {
            errno = soerr;
            close(fd);
            fd = -1;
            continue;
        }
        break;
    }
    freeaddrinfo(res);
    if (fd < 0) {
        if (!ctx->err[0])
            tr_errf(ctx, "cannot connect to %s:%u: %s", host, port, strerror(errno));
        return -1;
    }
    socket_tune(fd);
    if (peer && peercap)
        snprintf(peer, peercap, "%s:%u", host, port);
    return fd;
}

static int verify_pinned(struct tr_ctx *ctx, SSL *ssl)
{
    X509 *cert = SSL_get1_peer_certificate(ssl);
    if (!cert) {
        tr_errf(ctx, "server presented no certificate");
        return -1;
    }
    uint8_t digest[32];
    unsigned int dlen = 0;
    int rc = X509_digest(cert, EVP_sha256(), digest, &dlen);
    X509_free(cert);
    if (rc != 1 || dlen != 32) {
        tr_errf(ctx, "cannot compute certificate digest");
        return -1;
    }
    char hex[65];
    hex_encode(digest, 32, hex, sizeof(hex));
    if (!ct_equal(hex, ctx->fingerprint, 64)) {
        tr_errf(ctx, "TLS certificate fingerprint mismatch (got %s)", hex);
        return -1;
    }
    return 0;
}

static int tls_handshake(struct tr_ctx *ctx, int fd, int timeout_ms, bool server,
                         const char *sni, const char *peer, struct transport *out)
{
    SSL *ssl = SSL_new((SSL_CTX *)ctx->ssl_ctx);
    if (!ssl) {
        tr_errf(ctx, "SSL_new failed");
        return -1;
    }
    SSL_set_fd(ssl, fd);
    if (server) {
        SSL_set_accept_state(ssl);
    } else {
        SSL_set_connect_state(ssl);
        if (sni && *sni)
            SSL_set_tlsext_host_name(ssl, sni);

    }

    uint64_t deadline = now_ms() + (uint64_t)timeout_ms;
    for (;;) {
        int rc = server ? SSL_accept(ssl) : SSL_connect(ssl);
        if (rc == 1)
            break;
        int e = SSL_get_error(ssl, rc);
        if (e == SSL_ERROR_WANT_READ || e == SSL_ERROR_WANT_WRITE) {
            if (now_ms() >= deadline) {
                tr_errf(ctx, "TLS handshake timed out");
                SSL_free(ssl);
                return -1;
            }
            int prc = poll_wait(fd, e == SSL_ERROR_WANT_READ ? POLLIN : POLLOUT, 200);
            if (prc < 0) {
                tr_errf(ctx, "poll: %s", strerror(errno));
                SSL_free(ssl);
                return -1;
            }
            continue;
        }
        if (e == SSL_ERROR_ZERO_RETURN) {
            tr_errf(ctx, "TLS handshake: peer closed");
        } else if (e == SSL_ERROR_SYSCALL) {
            tr_errf(ctx, "TLS handshake: %s", errno ? strerror(errno) : "unexpected EOF");
        } else {
            tr_errf(ctx, "TLS handshake failed");
            ssl_drain_errors(ctx, "TLS handshake");
        }
        SSL_free(ssl);
        return -1;
    }

    out->ctx = ctx;
    out->fd = fd;
    out->ssl = ssl;
    out->server_side = server;
    out->want_write = false;
    out->eof = false;
    if (peer)
        snprintf(out->peer, sizeof(out->peer), "%s", peer);
    const char *cname = SSL_get_cipher_name(ssl);
    snprintf(out->cipher, sizeof(out->cipher), "%s", cname ? cname : "?");
    if (!server) {
        if (ctx->fingerprint[0]) {
            if (verify_pinned(ctx, ssl) < 0) {
                SSL_free(ssl);
                out->ssl = NULL;
                return -1;
            }
        } else if (ctx->verify_enabled && sni && *sni) {
            X509 *cert = SSL_get1_peer_certificate(ssl);
            int ok = cert ? X509_check_host(cert, sni, 0, 0, NULL) : 0;
            X509_free(cert);
            if (ok != 1) {
                tr_errf(ctx, "TLS certificate does not match host '%s'", sni);
                SSL_free(ssl);
                out->ssl = NULL;
                return -1;
            }
        }
    }
    LOGD("TLS established (%s, %s)", SSL_get_version(ssl), out->cipher);
    return 0;
}

int tr_connect(struct tr_ctx *ctx, const char *host, uint16_t port, int timeout_ms,
               struct transport *out)
{
    memset(out, 0, sizeof(*out));
    out->fd = -1;
    tr_err_clear(ctx);
    char peer[64];
    int fd = connect_fd(host, port, timeout_ms, peer, sizeof(peer), ctx);
    if (fd < 0)
        return -1;
    if (!ctx->tls) {
        out->ctx = ctx;
        out->fd = fd;
        out->ssl = NULL;
        out->want_write = false;
        snprintf(out->peer, sizeof(out->peer), "%s", peer);
        snprintf(out->cipher, sizeof(out->cipher), "plaintext");
        LOGW("carrier is PLAINTEXT - experimental mode only");
        return 0;
    }
    return tls_handshake(ctx, fd, timeout_ms, false, ctx->sni[0] ? ctx->sni : NULL,
                         peer, out);
}

int tr_accept(struct tr_ctx *ctx, int fd, int timeout_ms, struct transport *out)
{
    memset(out, 0, sizeof(*out));
    out->fd = fd;
    out->ctx = ctx;
    if (!ctx->tls) {
        out->ssl = NULL;
        out->want_write = false;
        snprintf(out->cipher, sizeof(out->cipher), "plaintext");
        return 0;
    }
    char peer[64] = "";
    struct sockaddr_in sa;
    socklen_t sl = sizeof(sa);
    if (getpeername(fd, (struct sockaddr *)&sa, &sl) == 0) {
        char ip[INET_ADDRSTRLEN] = "?";
        inet_ntop(AF_INET, &sa.sin_addr, ip, sizeof(ip));
        snprintf(peer, sizeof(peer), "%s:%u", ip, ntohs(sa.sin_port));
    }
    return tls_handshake(ctx, fd, timeout_ms, true, NULL, peer, out);
}

ssize_t tr_read(struct transport *t, void *buf, size_t len, int *err)
{
    if (err)
        *err = 0;
    if (!t || t->fd < 0)
        return -1;
    if (!t->ssl) {
        for (;;) {
            ssize_t n = recv(t->fd, buf, len, 0);
            if (n < 0 && errno == EINTR)
                continue;
            if (n < 0) {
                if (err) *err = errno;
                return -1;
            }
            if (n == 0)
                t->eof = true;
            return n;
        }
    }
    for (;;) {
        int n = SSL_read((SSL *)t->ssl, buf, (int)(len > INT32_MAX ? INT32_MAX : len));
        if (n > 0)
            return n;
        int e = SSL_get_error((SSL *)t->ssl, n);
        if (e == SSL_ERROR_WANT_READ) {
            if (err) *err = EAGAIN;
            return -1;
        }
        if (e == SSL_ERROR_WANT_WRITE) {
            t->want_write = true;
            if (err) *err = EAGAIN;
            return -1;
        }
        if (e == SSL_ERROR_ZERO_RETURN) {
            t->eof = true;
            return 0;
        }
        if (e == SSL_ERROR_SYSCALL && errno == EINTR)
            continue;
        if (e == SSL_ERROR_SYSCALL && errno == 0) {
            t->eof = true;
            return 0;
        }
        ssl_drain_errors(t->ctx, "SSL_read");
        if (err) *err = EPROTO;
        return -1;
    }
}

ssize_t tr_write(struct transport *t, const void *buf, size_t len, int *err)
{
    if (err)
        *err = 0;
    if (!t || t->fd < 0)
        return -1;
    if (!t->ssl) {
        for (;;) {
            ssize_t n = send(t->fd, buf, len, MSG_NOSIGNAL);
            if (n < 0 && errno == EINTR)
                continue;
            if (n < 0 && err) *err = errno;
            return n;
        }
    }
    int n = SSL_write((SSL *)t->ssl, buf, (int)(len > INT32_MAX ? INT32_MAX : len));
    if (n > 0)
        return n;
    int e = SSL_get_error((SSL *)t->ssl, n);
    if (e == SSL_ERROR_WANT_WRITE) {
        t->want_write = true;
        if (err) *err = EAGAIN;
        return -1;
    }
    if (e == SSL_ERROR_WANT_READ) {
        if (err) *err = EAGAIN;
        return -1;
    }
    if (e == SSL_ERROR_ZERO_RETURN) {
        t->eof = true;
        if (err) *err = EPIPE;
        return -1;
    }
    ssl_drain_errors(t->ctx, "SSL_write");
    if (err) *err = EPROTO;
    return -1;
}

int tr_fd(const struct transport *t) { return t ? t->fd : -1; }
bool tr_wants_write(const struct transport *t) { return t && t->want_write; }

size_t tr_pending(const struct transport *t)
{
    if (!t || !t->ssl)
        return 0;
    return (size_t)SSL_pending((SSL *)t->ssl);
}

void tr_close(struct transport *t)
{
    if (!t)
        return;
    if (t->ssl) {
        SSL_shutdown((SSL *)t->ssl);
        SSL_free((SSL *)t->ssl);
        t->ssl = NULL;
    }
    if (t->fd >= 0) {
        close(t->fd);
        t->fd = -1;
    }
}

const char *tr_peer(const struct transport *t) { return t ? t->peer : "?"; }
const char *tr_cipher(const struct transport *t) { return t ? t->cipher : "?"; }
