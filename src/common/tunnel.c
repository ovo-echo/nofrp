/* tunnel.c - framed tunnel over a reliable byte stream */
#include "tunnel.h"
#include "log.h"
#include "util.h"

#include <errno.h>
#include <stdlib.h>
#include <string.h>

static void ring_consume(struct nofrp_tunnel *t, size_t n)
{
    t->txhead = (t->txhead + n) % t->txcap;
    t->txlen -= n;
}

int tunnel_init(struct nofrp_tunnel *t, const struct transport *tr,
                size_t max_payload, size_t txcap)
{
    if (!t || !tr || txcap == 0)
        return -1;
    memset(t, 0, sizeof(*t));
    t->tr = *tr;
    t->max_payload = max_payload;
    t->max_frame = NOFRP_HDR_LEN + max_payload;
    t->txcap = txcap;
    t->txbuf = malloc(txcap);
    if (!t->txbuf)
        return -1;
    nofrp_reader_init(&t->rx, max_payload);
    return 0;
}

void tunnel_close(struct nofrp_tunnel *t)
{
    if (!t)
        return;
    nofrp_reader_free(&t->rx);
    free(t->txbuf);
    t->txbuf = NULL;
    tr_close(&t->tr);
    t->txlen = 0;
    t->broken = true;
}

bool tunnel_active(const struct nofrp_tunnel *t)
{
    return t && !t->broken && t->tr.fd >= 0;
}

bool tunnel_has_pending(const struct nofrp_tunnel *t)
{
    return t && t->txlen > 0;
}

size_t tunnel_tx_pending_bytes(const struct nofrp_tunnel *t)
{
    return t ? t->txlen : 0;
}

static int ring_reserve_copy(struct nofrp_tunnel *t, const uint8_t *src, size_t n)
{
    if (t->txlen + n > t->txcap)
        return -1;
    size_t first = t->txcap - t->txtail;
    if (first > n)
        first = n;
    memcpy(t->txbuf + t->txtail, src, first);
    if (n > first)
        memcpy(t->txbuf, src + first, n - first);
    t->txtail = (t->txtail + n) % t->txcap;
    t->txlen += n;
    return 0;
}

int tunnel_send(struct nofrp_tunnel *t, uint8_t type, const void *payload, size_t plen)
{
    if (!t || t->broken || t->tr.fd < 0)
        return -1;
    if (plen > t->max_payload)
        return -1;
    if (t->txlen + NOFRP_HDR_LEN + plen > t->txcap) {
        t->tx_dropped++;
        return -1;
    }
    uint8_t hdr[NOFRP_HDR_LEN];
    if (nofrp_frame_encode_hdr(hdr, type, t->session, t->tx_seq++, plen) < 0)
        return -1;
    if (ring_reserve_copy(t, hdr, NOFRP_HDR_LEN) < 0)
        return -1;
    if (plen && ring_reserve_copy(t, payload, plen) < 0)
        return -1;
    return 0;
}

int tunnel_flush(struct nofrp_tunnel *t)
{
    if (!t || t->broken)
        return -1;
    while (t->txlen > 0) {
        size_t chunk = t->txcap - t->txhead;
        if (chunk > t->txlen)
            chunk = t->txlen;
        int err = 0;
        ssize_t n = tr_write(&t->tr, t->txbuf + t->txhead, chunk, &err);
        if (n > 0) {
            ring_consume(t, (size_t)n);
            t->tr.want_write = false;
            continue;
        }
        if (n < 0 && err == EAGAIN) {
            t->tr.want_write = true;
            return 1;
        }
        t->broken = true;
        LOGD("tunnel write failed: %s", strerror(err ? err : EPIPE));
        return -1;
    }
    t->tr.want_write = false;
    return 0;
}

int tunnel_read(struct nofrp_tunnel *t, nofrp_frame_cb cb, void *ctx)
{
    if (!t || t->broken)
        return -1;
    uint8_t buf[65536];
    int total = 0;
    for (;;) {
        int err = 0;
        ssize_t n = tr_read(&t->tr, buf, sizeof(buf), &err);
        if (n > 0) {
            total += (int)n;
            int rc = nofrp_reader_feed(&t->rx, buf, (size_t)n, cb, ctx);
            if (rc == -1) {
                LOGW("protocol violation from peer %s", tr_peer(&t->tr));
                return -2;
            }
            if (rc == -2)
                return -2;
            continue;
        }
        if (n == 0) {
            return total; /* EOF */
        }
        if (err == EAGAIN) {
            t->tr.want_write = false;
            return total;
        }
        return -1;
    }
}
