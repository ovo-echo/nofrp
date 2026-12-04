/* tunnel.h - framed tunnel on top of a byte stream transport.
 *
 * The stream may deliver partial frames, several frames per read, or one
 * frame byte by byte.  Outbound frames are queued in a bounded ring buffer,
 * so a slow peer applies backpressure instead of growing memory.
 */
#ifndef NOFRP_TUNNEL_H
#define NOFRP_TUNNEL_H

#include "protocol.h"
#include "transport.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

struct nofrp_tunnel {
    struct transport tr;
    struct nofrp_reader rx;

    uint8_t *txbuf;
    size_t txcap;
    size_t txhead;
    size_t txtail;
    size_t txlen;

    uint64_t session;
    uint32_t tx_seq;
    size_t max_payload;
    size_t max_frame;

    uint64_t tx_dropped;
    uint64_t rx_frames;
    uint64_t rx_bytes;
    bool broken;
};

int tunnel_init(struct nofrp_tunnel *t, const struct transport *tr,
                size_t max_payload, size_t txcap);
void tunnel_close(struct nofrp_tunnel *t);

bool tunnel_active(const struct nofrp_tunnel *t);

/* Enqueue a frame.  Returns 0 on success, -1 if the queue is full (caller
 * decides whether to drop the packet) or the tunnel is closed. */
int tunnel_send(struct nofrp_tunnel *t, uint8_t type, const void *payload, size_t plen);

/* Write as much queued data as the socket accepts.
 * Returns 0 (ok, maybe more pending), 1 (would block), -1 (fatal). */
int tunnel_flush(struct nofrp_tunnel *t);

bool tunnel_has_pending(const struct nofrp_tunnel *t);

/* Read available bytes and dispatch complete frames to cb.
 * Returns bytes read (>=0), -1 on fatal error, -2 on protocol violation. */
int tunnel_read(struct nofrp_tunnel *t, nofrp_frame_cb cb, void *ctx);

size_t tunnel_tx_pending_bytes(const struct nofrp_tunnel *t);

#endif
