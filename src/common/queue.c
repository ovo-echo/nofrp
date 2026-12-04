/* queue.c - NFQUEUE binding used by the server datapath */
#include "queue.h"
#include "log.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/netfilter.h>
#include <linux/netfilter/nfnetlink_queue.h>
#include <libnetfilter_queue/libnetfilter_queue.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

struct nofrp_nfq {
    struct nfq_handle *h;
    struct nfq_q_handle *qh;
    int fd;
    nofrp_nfq_cb cb;
    void *user;
    uint16_t qnum;
};

static int nofrp_nfq_callback(struct nfq_q_handle *qh, struct nfgenmsg *nfmsg,
                        struct nfq_data *nfa, void *data)
{
    (void)nfmsg;
    struct nofrp_nfq *q = data;
    struct nfqnl_msg_packet_hdr *ph = nfq_get_msg_packet_hdr(nfa);
    if (!ph) {
        LOGE("nfqueue: packet without header");
        return -1;
    }
    uint32_t id = ntohl(ph->packet_id);
    unsigned char *pkt = NULL;
    int len = nfq_get_payload(nfa, &pkt);
    if (len < 0) {
        LOGW("nfqueue: packet without payload");
        return nfq_set_verdict(qh, id, NF_DROP, 0, NULL);
    }
    bool accept = false;
    if (q->cb(q->user, pkt, (size_t)len, &accept) < 0)
        accept = false;
    return nfq_set_verdict(qh, id, accept ? NF_ACCEPT : NF_DROP, 0, NULL);
}

struct nofrp_nfq *nofrp_nfq_open(uint16_t qnum, uint32_t maxlen, nofrp_nfq_cb cb, void *user)
{
    struct nofrp_nfq *q = calloc(1, sizeof(*q));
    if (!q)
        return NULL;
    q->fd = -1;
    q->cb = cb;
    q->user = user;
    q->qnum = qnum;
    q->h = nfq_open();
    if (!q->h) {
        LOGE("nfq_open: %s", strerror(errno));
        free(q);
        return NULL;
    }
    nfq_unbind_pf(q->h, AF_INET);
    if (nfq_bind_pf(q->h, AF_INET) < 0) {
        LOGE("nfq_bind_pf: %s", strerror(errno));
        goto fail;
    }
    q->qh = nfq_create_queue(q->h, qnum, nofrp_nfq_callback, q);
    if (!q->qh) {
        LOGE("nfq_create_queue(%u): %s (nfnetlink_queue module loaded?)", qnum,
             strerror(errno));
        goto fail;
    }
    if (nfq_set_mode(q->qh, NFQNL_COPY_PACKET, 0xffff) < 0) {
        LOGE("nfq_set_mode: %s", strerror(errno));
        goto fail;
    }
    if (nfq_set_queue_maxlen(q->qh, maxlen) < 0)
        LOGW("nfq_set_queue_maxlen(%u): %s", maxlen, strerror(errno));
    q->fd = nfq_fd(q->h);
#ifdef F_GETFL
    {
        int fl = fcntl(q->fd, F_GETFL, 0);
        if (fl >= 0)
            fcntl(q->fd, F_SETFL, fl | O_NONBLOCK);
    }
#endif
    LOGI("NFQUEUE %u bound (maxlen %u)", qnum, maxlen);
    return q;

fail:
    if (q->qh)
        nfq_destroy_queue(q->qh);
    nfq_close(q->h);
    free(q);
    return NULL;
}

int nofrp_nfq_fd(const struct nofrp_nfq *q) { return q ? q->fd : -1; }

int nofrp_nfq_drain(struct nofrp_nfq *q)
{
    if (!q || q->fd < 0)
        return -1;
    uint8_t buf[262144];
    int processed = 0;
    for (;;) {
        ssize_t n = recv(q->fd, buf, sizeof(buf), 0);
        if (n < 0) {
            if (errno == EAGAIN || errno == EWOULDBLOCK)
                break;
            if (errno == EINTR)
                continue;
            LOGE("nfqueue recv: %s", strerror(errno));
            return -1;
        }
        if (n == 0)
            break;
        int rc = nfq_handle_packet(q->h, (char *)buf, (int)n);
        if (rc < 0) {
            LOGE("nfqueue: cannot handle packet: %s", strerror(errno));
            return -1;
        }
        processed++;
    }
    return processed;
}

void nofrp_nfq_close(struct nofrp_nfq *q)
{
    if (!q)
        return;
    if (q->qh)
        nfq_destroy_queue(q->qh);
    if (q->h)
        nfq_close(q->h);
    free(q);
}
