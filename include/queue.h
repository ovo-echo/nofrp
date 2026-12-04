/* queue.h - NFQUEUE binding used by the server datapath */
#ifndef NOFRP_QUEUE_H
#define NOFRP_QUEUE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

struct nofrp_nfq;

/* Callback: inspect one packet.  Set *accept to true to deliver it to the
 * kernel (used for the carrier connection), false to consume it (forwarded to
 * the client / knocked).  Return 0 on success, -1 to force a drop. */
typedef int (*nofrp_nfq_cb)(void *user, const uint8_t *pkt, size_t len, bool *accept);

struct nofrp_nfq *nofrp_nfq_open(uint16_t qnum, uint32_t maxlen,
                                 nofrp_nfq_cb cb, void *user);
int nofrp_nfq_fd(const struct nofrp_nfq *q);
/* Drain all pending packets; returns packets processed, -1 on fatal error. */
int nofrp_nfq_drain(struct nofrp_nfq *q);
void nofrp_nfq_close(struct nofrp_nfq *q);

#endif
