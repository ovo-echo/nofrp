/* client.c - NoFRP client engine
 *
 * The client keeps the carrier connection in the host network namespace and
 * creates the TUN device inside a dedicated business namespace.  Assigning
 * the public address to the TUN would otherwise make the carrier's own
 * destination look like a local address (the classic address conflict of
 * transparent tunnels), which is why the separation is mandatory.
 */
#include "client.h"
#include "ipcmd.h"
#include "netns.h"
#include "protocol.h"
#include "sysctl.h"
#include "transport.h"
#include "tun.h"
#include "tunnel.h"
#include "util.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <poll.h>
#include <sched.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/signalfd.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/timerfd.h>
#include <unistd.h>

#define C_IDLE 0
#define C_RUN  1
#define CONNECT_TIMEOUT_MS 5000
#define AUTH_TIMEOUT_MS    8000
#define MAX_TUN_BURST      64

struct client {
    const struct client_opts *o;
    int epfd;
    int timerfd;
    int sigfd;
    int tun_fd;
    int host_ns_fd;
    int carrier_fd;
    bool created_ns;
    bool stopped;
    struct tr_ctx trctx;
    struct nofrp_tunnel tun;
    int state;
    uint64_t next_attempt_ms;
    uint64_t backoff_ms;
    uint64_t last_rx_ms;
    uint64_t last_ping_ms;
    uint64_t session;
    uint16_t peer_mtu;
    uint32_t hb_ms;
    uint32_t to_ms;
    uint32_t peer_max_frame;
    uint8_t token[32];
    uint32_t public_ip;
    uint64_t rx_pkts;
    uint64_t tx_pkts;
    uint64_t bad_pkts;
    uint64_t dropped_idle;
    uint64_t dropped_tun;
    uint64_t conn_attempts;
    uint64_t reconnects;
    bool server_closed;
    bool state_created;
};

static void mkdir_parent(const char *path)
{
    char dir[256];
    snprintf(dir, sizeof(dir), "%s", path);
    char *slash = strrchr(dir, '/');
    if (!slash || slash == dir)
        return;
    *slash = '\0';
    for (char *p = dir + 1; *p; p++) {
        if (*p == '/') {
            *p = '\0';
            mkdir(dir, 0755);
            *p = '/';
        }
    }
    mkdir(dir, 0755);
}

static void state_write(struct client *c, int all_rp_orig, int tun_rp_orig)
{
    if (!c->o->state_file[0])
        return;
    mkdir_parent(c->o->state_file);
    FILE *fp = fopen(c->o->state_file, "we");
    if (!fp) {
        LOGW("cannot write state file %s: %s", c->o->state_file, strerror(errno));
        return;
    }
    fprintf(fp, "version=1\n");
    fprintf(fp, "netns=%s\n", c->o->netns);
    fprintf(fp, "netns_dir=%s\n", c->o->netns_dir);
    fprintf(fp, "tun=%s\n", c->o->tun_name);
    fprintf(fp, "created=%d\n", c->created_ns ? 1 : 0);
    fprintf(fp, "all_rp_orig=%d\n", all_rp_orig);
    fprintf(fp, "tun_rp_orig=%d\n", tun_rp_orig);
    fprintf(fp, "public_ip=%s\n", c->o->public_ip);
    fclose(fp);
}

static int read_file_all(const char *path, char *buf, size_t cap)
{
    FILE *fp = fopen(path, "re");
    if (!fp)
        return -1;
    size_t n = fread(buf, 1, cap - 1, fp);
    fclose(fp);
    buf[n] = '\0';
    return 0;
}

static int state_lookup(const char *text, const char *key, char *out, size_t cap)
{
    size_t klen = strlen(key);
    const char *p = text;
    while (p && *p) {
        const char *eol = strchr(p, '\n');
        size_t l = eol ? (size_t)(eol - p) : strlen(p);
        if (l > klen && p[klen] == '=' && !strncmp(p, key, klen)) {
            size_t vlen = l - klen - 1;
            if (vlen >= cap)
                vlen = cap - 1;
            memcpy(out, p + klen + 1, vlen);
            out[vlen] = '\0';
            return 0;
        }
        p = eol ? eol + 1 : NULL;
    }
    return -1;
}

/* Configure P/32 on the TUN and policy route traffic sourced from P into it.
 * Must be called while the process is inside the business namespace. */
static int configure_business_ns(struct client *c, int *all_rp_orig, int *tun_rp_orig)
{
    const struct client_opts *o = c->o;
    char cidr[64];
    snprintf(cidr, sizeof(cidr), "%s/32", o->public_ip);

    /* iproute2 may report a harmless ENOENT for a /32 on a point-to-point
     * TUN while still installing the address, so verify the result. */
    cmd_run_silent(false, "ip", "-4", "addr", "add", cidr, "dev", o->tun_name,
                   (char *)NULL);
    {
        char out[4096];
        char needle[64];
        snprintf(needle, sizeof(needle), "inet %s/", o->public_ip);
        char *argv[] = { (char *)"ip", (char *)"-o", (char *)"-4", (char *)"addr",
                         (char *)"show", (char *)"dev", (char *)o->tun_name, NULL };
        if (cmd_capture("ip", argv, out, sizeof(out)) != 0 ||
            !strstr(out, needle)) {
            LOGE("cannot assign %s to %s", cidr, o->tun_name);
            return -1;
        }
        LOGD("address %s present on %s", cidr, o->tun_name);
    }
    cmd_run_quiet(false, "ip", "rule", "del", "from", o->public_ip, "lookup", "100",
                  (char *)NULL);
    if (cmd_runv(false, "ip", "rule", "add", "from", o->public_ip, "lookup", "100",
                 "pref", "100", (char *)NULL) != 0) {
        LOGE("cannot install policy rule from %s", o->public_ip);
        return -1;
    }
    if (cmd_runv(false, "ip", "route", "replace", "default", "dev", o->tun_name,
                 "table", "100", (char *)NULL) != 0) {
        LOGE("cannot install default route in table 100");
        return -1;
    }
    /* All egress from the business namespace uses the public source address. */
    if (cmd_runv(false, "ip", "route", "replace", "default", "dev", o->tun_name,
                 (char *)NULL) != 0) {
        LOGE("cannot install default route via %s", o->tun_name);
        return -1;
    }
    cmd_run_quiet(false, "ip", "link", "set", "lo", "up", (char *)NULL);

    char key[128];
    *all_rp_orig = -1;
    *tun_rp_orig = -1;
    int v = -1;
    if (sysctl_get("net.ipv4.conf.all.rp_filter", &v) == 0) {
        *all_rp_orig = v;
        if (v != 0 && sysctl_set("net.ipv4.conf.all.rp_filter", 0) < 0)
            LOGW("cannot disable net.ipv4.conf.all.rp_filter in the business netns");
    }
    snprintf(key, sizeof(key), "net.ipv4.conf.%s.rp_filter", o->tun_name);
    if (sysctl_get(key, &v) == 0) {
        *tun_rp_orig = v;
        if (v != 0 && sysctl_set(key, 0) < 0)
            LOGW("cannot disable %s", key);
    }
    return 0;
}

static int setup_business_ns(struct client *c)
{
    const struct client_opts *o = c->o;
    if (o->create_netns) {
        bool existed = netns_exists(o->netns_dir, o->netns);
        if (!existed) {
            if (netns_create(o->netns_dir, o->netns, false) < 0)
                return -1;
            c->created_ns = true;
        } else if (c->state_created) {
            /* a previous run created it; keep ownership for cleanup */
            c->created_ns = true;
        }
    }
    if (!netns_exists(o->netns_dir, o->netns)) {
        LOGE("business network namespace '%s' does not exist in %s", o->netns,
             o->netns_dir);
        return -1;
    }
    int nsfd = netns_open(o->netns_dir, o->netns);
    if (nsfd < 0) {
        LOGE("cannot open netns '%s'", o->netns);
        return -1;
    }
    c->host_ns_fd = open("/proc/self/ns/net", O_RDONLY | O_CLOEXEC);
    if (c->host_ns_fd < 0) {
        close(nsfd);
        return -1;
    }
    if (netns_enter(nsfd) < 0) {
        close(nsfd);
        return -1;
    }
    close(nsfd);

    /* Idempotent start: a previous crashed instance may have left the TUN
     * behind in this namespace.  Remove only the interface we own. */
    {
        char out[512];
        char *argv[] = { (char *)"ip", (char *)"link", (char *)"show",
                         (char *)o->tun_name, NULL };
        if (cmd_capture("ip", argv, out, sizeof(out)) == 0) {
            LOGW("removing stale TUN %s left by a previous run", o->tun_name);
            cmd_run_silent(false, "ip", "link", "del", o->tun_name, (char *)NULL);
        }
        cmd_run_silent(false, "ip", "rule", "del", "from", o->public_ip, "lookup",
                       "100", (char *)NULL);
    }
    struct nofrp_tun t;
    if (tun_open(&t, o->tun_dev, o->tun_name, o->mtu, false) < 0) {
        setns(c->host_ns_fd, CLONE_NEWNET);
        return -1;
    }
    c->tun_fd = t.fd;
    LOGD("TUN %s visible in current namespace with ifindex %d", t.name,
         iface_index(t.name));
    {
        char out[512];
        char *argv[] = { "ip", "link", "show", t.name, NULL };
        int crc = cmd_capture("ip", argv, out, sizeof(out));
        LOGT("ip link show %s -> rc=%d: %s", t.name, crc, out);
    }
    int all_rp = -1, tun_rp = -1;
    int rc = configure_business_ns(c, &all_rp, &tun_rp);

    if (rc == 0) {
        state_write(c, all_rp, tun_rp);
        LOGI("business namespace %s ready: %s/%u via %s", o->netns, o->public_ip, o->mtu,
             o->tun_name);
    }
    if (setns(c->host_ns_fd, CLONE_NEWNET) < 0) {
        LOGE("cannot return to the host network namespace: %s", strerror(errno));
        return -1;
    }
    return rc;
}

static void teardown_business_ns(struct client *c, bool remove)
{
    const struct client_opts *o = c->o;
    if (c->tun_fd >= 0) {
        close(c->tun_fd);
        c->tun_fd = -1;
    }
    if (c->host_ns_fd < 0)
        return;
    if (remove) {
        if (c->created_ns && !o->keep_netns) {
            netns_delete(o->netns_dir, o->netns, false);
        } else {
            int nsfd = netns_open(o->netns_dir, o->netns);
            if (nsfd >= 0 && netns_enter(nsfd) == 0) {
                cmd_run_silent(false, "ip", "link", "del", o->tun_name, (char *)NULL);
                cmd_run_quiet(false, "ip", "rule", "del", "from", o->public_ip,
                              "lookup", "100", (char *)NULL);
                close(nsfd);
                setns(c->host_ns_fd, CLONE_NEWNET);
            }
        }
    }
    close(c->host_ns_fd);
    c->host_ns_fd = -1;
}

/* ------------------------------------------------------------------ */
/* knock                                                              */

static int resolve_server(const char *host, uint16_t port, struct sockaddr_in *out)
{
    struct addrinfo hints, *res = NULL;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_DGRAM;
    char p[8];
    snprintf(p, sizeof(p), "%u", port);
    if (getaddrinfo(host, p, &hints, &res) != 0 || !res)
        return -1;
    memcpy(out, res->ai_addr, sizeof(*out));
    freeaddrinfo(res);
    return 0;
}

static void send_knock(struct client *c)
{
    if (!c->o->knock)
        return;
    struct sockaddr_in sa;
    if (resolve_server(c->o->server_host, c->o->server_port, &sa) < 0) {
        LOGW("cannot resolve %s for the knock", c->o->server_host);
        return;
    }
    int fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (fd < 0)
        return;
    uint64_t nonce = rand_u64();
    if (nonce == 0)
        nonce = 1;
    uint8_t payload[NOFRP_KNOCK_PAYLOAD_LEN];
    if (nofrp_build_knock(payload, c->o->client_id, wall_ms(), nonce, c->token) < 0) {
        close(fd);
        return;
    }
    if (sendto(fd, payload, sizeof(payload), 0, (struct sockaddr *)&sa, sizeof(sa)) < 0) {
        LOGD("knock sendto: %s", strerror(errno));
        close(fd);
        return;
    }
    struct pollfd pfd = { .fd = fd, .events = POLLIN };
    if (poll(&pfd, 1, 300) > 0) {
        uint8_t ack[64];
        struct sockaddr_in from;
        socklen_t fl = sizeof(from);
        ssize_t n = recvfrom(fd, ack, sizeof(ack), 0, (struct sockaddr *)&from, &fl);
        if (n == NOFRP_KNOCK_ACK_LEN) {
            uint32_t cid = 0, ip = 0;
            uint16_t port = 0;
            if (nofrp_parse_knock_ack(ack, (size_t)n, &cid, &ip, &port) == 0) {
                char sip[INET_ADDRSTRLEN] = "?";
                struct in_addr a = { .s_addr = ip };
                inet_ntop(AF_INET, &a, sip, sizeof(sip));
                LOGD("knock acknowledged, observed public endpoint %s:%u", sip, port);
            }
        }
    }
    close(fd);
}

/* ------------------------------------------------------------------ */
/* connection & authentication                                        */

struct hs_frame {
    int type;
    uint64_t session;
    uint8_t payload[1024];
    size_t len;
};

static int hs_cb(void *ctx, uint8_t type, uint64_t session, uint32_t seq,
                 const uint8_t *p, size_t len)
{
    struct hs_frame *h = ctx;
    (void)seq;
    if (type == NOFRP_T_IPV4) {
        LOGW("unexpected data frame during authentication");
        return -1;
    }
    h->type = type;
    h->session = session;
    h->len = len < sizeof(h->payload) ? len : sizeof(h->payload);
    if (p && len)
        memcpy(h->payload, p, h->len);
    return 0;
}

static int wait_hs_frame(struct client *c, struct hs_frame *h, uint64_t deadline)
{
    memset(h, 0, sizeof(*h));
    for (;;) {
        uint64_t now = now_ms();
        if (now >= deadline)
            return -1;
        struct pollfd pfd = { .fd = c->carrier_fd, .events = POLLIN };
        int prc = poll(&pfd, 1, (int)(deadline - now));
        if (prc <= 0) {
            if (prc < 0 && errno == EINTR)
                continue;
            return -1;
        }
        int rc = tunnel_read(&c->tun, hs_cb, h);
        if (rc < 0)
            return -1;
        if (h->type != 0)
            return 0;
    }
}

static void client_carrier_down(struct client *c, const char *why)
{
    if (c->state == C_RUN)
        c->reconnects++;
    if (c->carrier_fd >= 0) {
        epoll_ctl(c->epfd, EPOLL_CTL_DEL, c->carrier_fd, NULL);
        c->carrier_fd = -1;
    }
    if (c->tun.txbuf) {
        tunnel_close(&c->tun);
    }
    c->state = C_IDLE;
    c->session = 0;
    uint64_t now = now_ms();
    c->next_attempt_ms = now + c->backoff_ms;
    uint64_t next = c->backoff_ms * 2;
    if (next > c->o->reconnect_max_ms)
        next = c->o->reconnect_max_ms;
    uint64_t jitter = next / 5;
    if (jitter)
        next = next - jitter + (rand_u64() % (2 * jitter + 1));
    if (next > c->o->reconnect_max_ms)
        next = c->o->reconnect_max_ms;
    c->backoff_ms = next;
    LOGW("carrier %s, reconnecting in %llu ms", why ? why : "lost",
         (unsigned long long)(c->next_attempt_ms - now));
}

static int attempt_connect(struct client *c)
{
    const struct client_opts *o = c->o;
    c->conn_attempts++;
    send_knock(c);
    if (o->knock)
        usleep(80 * 1000);

    struct transport tr;
    uint64_t t0 = now_ms();
    if (tr_connect(&c->trctx, o->server_host, o->server_port, CONNECT_TIMEOUT_MS, &tr) < 0) {
        LOGW("connect to %s:%u failed: %s", o->server_host, o->server_port, c->trctx.err);
        return -1;
    }
    c->carrier_fd = tr.fd;
    if (tunnel_init(&c->tun, &tr, o->max_frame - NOFRP_HDR_LEN, o->tx_queue_bytes) < 0) {
        LOGW("out of memory");
        tr_close(&tr);
        c->carrier_fd = -1;
        return -1;
    }
    LOGI("carrier connected to %s (%s, %llu ms)", tr.peer, tr.cipher,
         (unsigned long long)(now_ms() - t0));

    uint8_t hello[NOFRP_HELLO_PAYLOAD_LEN];
    uint8_t nonce[NOFRP_HELLO_NONCE_LEN];
    if (rand_bytes(nonce, sizeof(nonce)) < 0) {
        LOGW("getrandom failed");
        goto fail;
    }
    nofrp_build_hello(hello, o->client_id, o->mtu, nonce);
    if (tunnel_send(&c->tun, NOFRP_T_HELLO, hello, sizeof(hello)) < 0) {
        LOGW("cannot queue HELLO (fd %d broken %d txlen %zu cap %zu)", c->tun.tr.fd,
             c->tun.broken, c->tun.txlen, c->tun.txcap);
        goto fail;
    }
    int frc = tunnel_flush(&c->tun);
    if (frc < 0) {
        LOGW("cannot send HELLO (flush rc %d broken %d)", frc, c->tun.broken);
        goto fail;
    }

    struct hs_frame h;
    if (wait_hs_frame(c, &h, now_ms() + AUTH_TIMEOUT_MS) < 0) {
        LOGW("no CHALLENGE from the server");
        goto fail;
    }
    if (h.type != NOFRP_T_CHALLENGE) {
        LOGW("expected CHALLENGE, got %s", nofrp_type_name((uint8_t)h.type));
        goto fail;
    }
    uint64_t ts = 0;
    uint8_t challenge[NOFRP_CHALLENGE_LEN];
    if (nofrp_parse_challenge(h.payload, h.len, &ts, challenge) < 0) {
        LOGW("malformed CHALLENGE");
        goto fail;
    }
    uint64_t sid = h.session;
    uint8_t hmac[NOFRP_HMAC_LEN];
    if (nofrp_auth_hmac(o->client_id, sid, challenge, c->token, hmac) < 0)
        goto fail;
    uint8_t auth[NOFRP_AUTH_PAYLOAD_LEN];
    nofrp_build_auth(auth, o->client_id, hmac);
    c->tun.session = sid;
    if (tunnel_send(&c->tun, NOFRP_T_AUTH, auth, sizeof(auth)) < 0)
        goto fail;
    if (tunnel_flush(&c->tun) < 0)
        goto fail;

    if (wait_hs_frame(c, &h, now_ms() + AUTH_TIMEOUT_MS) < 0) {
        LOGW("no AUTH_OK from the server");
        goto fail;
    }
    if (h.type == NOFRP_T_AUTH_FAIL) {
        uint8_t code = 0, retry = 0;
        nofrp_parse_auth_fail(h.payload, h.len, &code, &retry);
        LOGW("authentication rejected (code %u, retry %us)", code, retry);
        goto fail;
    }
    if (h.type != NOFRP_T_AUTH_OK) {
        LOGW("expected AUTH_OK, got %s", nofrp_type_name((uint8_t)h.type));
        goto fail;
    }
    uint16_t pmtu = 0, flags = 0;
    uint32_t hb = 0, to = 0, mf = 0;
    if (nofrp_parse_auth_ok(h.payload, h.len, &pmtu, &flags, &hb, &to, &mf) < 0) {
        LOGW("malformed AUTH_OK");
        goto fail;
    }
    c->session = sid;
    c->tun.session = sid;
    c->peer_mtu = pmtu;
    c->hb_ms = hb ? hb : o->heartbeat_ms;
    c->to_ms = to ? to : o->timeout_ms;
    if (c->to_ms < c->hb_ms * 2)
        c->to_ms = c->hb_ms * 2;
    c->peer_max_frame = mf ? mf : o->max_frame;
    if (c->peer_max_frame > o->max_frame)
        c->peer_max_frame = o->max_frame;
    c->state = C_RUN;
    c->last_rx_ms = now_ms();
    c->last_ping_ms = now_ms();
    c->backoff_ms = o->reconnect_min_ms;

    struct epoll_event ev;
    memset(&ev, 0, sizeof(ev));
    ev.events = EPOLLIN;
    ev.data.u64 = 2;
    if (epoll_ctl(c->epfd, EPOLL_CTL_ADD, c->carrier_fd, &ev) < 0) {
        LOGE("epoll_ctl ADD carrier: %s", strerror(errno));
        goto fail;
    }
    LOGI("tunnel up: session %016llx, server mtu %u, heartbeat %u ms",
         (unsigned long long)sid, pmtu, c->hb_ms);
    return 0;

fail:
    LOGW("carrier attempt failed (tls error: %s)", c->trctx.err[0] ? c->trctx.err : "none");
    if (c->carrier_fd >= 0) {
        epoll_ctl(c->epfd, EPOLL_CTL_DEL, c->carrier_fd, NULL);
        c->carrier_fd = -1;
    }
    tunnel_close(&c->tun);
    c->state = C_IDLE;
    return -1;
}

/* ------------------------------------------------------------------ */
/* data path                                                          */

static int run_cb(void *ctx, uint8_t type, uint64_t session, uint32_t seq,
                  const uint8_t *p, size_t len)
{
    struct client *c = ctx;
    (void)seq;
    if (session != c->session) {
        LOGW("frame for session %016llx (expected %016llx)",
             (unsigned long long)session, (unsigned long long)c->session);
        return -1;
    }
    c->last_rx_ms = now_ms();
    switch (type) {
    case NOFRP_T_IPV4: {
        if (len < 20 || len > c->peer_max_frame) {
            c->bad_pkts++;
            return 0;
        }
        if (nofrp_ipv4_validate(p, len) < 0) {
            c->bad_pkts++;
            return 0;
        }
        uint32_t dst;
        memcpy(&dst, p + 16, 4);
        if (dst != c->public_ip) {
            c->bad_pkts++;
            LOGD("dropping frame for foreign destination");
            return 0;
        }
        ssize_t n = tun_write_packet(c->tun_fd, p, len);
        if (n < 0) {
            c->dropped_tun++;
            return 0;
        }
        c->rx_pkts++;
        return 0;
    }
    case NOFRP_T_PING: {
        uint64_t ts = 0, nonce = 0;
        if (nofrp_parse_ping(p, len, &ts, &nonce) < 0)
            return 0;
        uint8_t pong[NOFRP_PING_PAYLOAD_LEN];
        nofrp_build_ping(pong, ts, nonce);
        tunnel_send(&c->tun, NOFRP_T_PONG, pong, sizeof(pong));
        return 0;
    }
    case NOFRP_T_PONG:
        return 0;
    case NOFRP_T_CLOSE:
        c->server_closed = true;
        return -1;
    default:
        LOGW("unexpected frame %s from server", nofrp_type_name(type));
        return -1;
    }
}

static void handle_tun(struct client *c)
{
    uint8_t buf[65536];
    for (int i = 0; i < MAX_TUN_BURST; i++) {
        ssize_t n = tun_read_packet(c->tun_fd, buf, sizeof(buf));
        if (n < 0) {
            if (errno == EAGAIN || errno == EWOULDBLOCK)
                return;
            LOGW("TUN read: %s", strerror(errno));
            return;
        }
        if (n == 0)
            return;
        if (c->state != C_RUN) {
            c->dropped_idle++;
            continue;
        }
        if (nofrp_ipv4_validate(buf, (size_t)n) < 0) {
            c->bad_pkts++;
            continue;
        }
        if ((size_t)n > c->peer_max_frame) {
            c->bad_pkts++;
            continue;
        }
        if (tunnel_send(&c->tun, NOFRP_T_IPV4, buf, (size_t)n) < 0) {
            c->dropped_tun++;
            continue;
        }
        c->tx_pkts++;
    }
}

static int client_flush(struct client *c)
{
    int rc = tunnel_flush(&c->tun);
    if (rc < 0) {
        client_carrier_down(c, "write failed");
        return -1;
    }
    struct epoll_event ev;
    memset(&ev, 0, sizeof(ev));
    ev.events = EPOLLIN;
    if (tunnel_has_pending(&c->tun))
        ev.events |= EPOLLOUT;
    ev.data.u64 = 2;
    epoll_ctl(c->epfd, EPOLL_CTL_MOD, c->carrier_fd, &ev);
    return 0;
}

static void handle_carrier(struct client *c)
{
    int rc = tunnel_read(&c->tun, run_cb, c);
    if (rc == -2) {
        client_carrier_down(c, c->server_closed ? "server closed the session"
                                                : "protocol violation");
        c->server_closed = false;
        return;
    }
    if (rc < 0 || c->tun.tr.eof) {
        client_carrier_down(c, "connection closed");
        return;
    }
    client_flush(c);
}

/* ------------------------------------------------------------------ */
/* lifecycle                                                          */

static int setup_signals(struct client *c)
{
    sigset_t mask;
    sigemptyset(&mask);
    sigaddset(&mask, SIGINT);
    sigaddset(&mask, SIGTERM);
    sigaddset(&mask, SIGHUP);
    if (sigprocmask(SIG_BLOCK, &mask, NULL) < 0)
        return -1;
    signal(SIGPIPE, SIG_IGN);
    c->sigfd = signalfd(-1, &mask, SFD_NONBLOCK | SFD_CLOEXEC);
    return c->sigfd < 0 ? -1 : 0;
}

static void drain_signal(struct client *c)
{
    struct signalfd_siginfo si;
    while (read(c->sigfd, &si, sizeof(si)) == sizeof(si)) {
        if (si.ssi_signo == SIGINT || si.ssi_signo == SIGTERM) {
            LOGI("received signal %u, shutting down", si.ssi_signo);
            c->stopped = true;
        }
    }
}

static void timer_tick(struct client *c)
{
    uint64_t now = now_ms();
    if (c->state == C_IDLE) {
        if (now >= c->next_attempt_ms) {
            if (attempt_connect(c) < 0)
                client_carrier_down(c, "connect failed");
        }
        return;
    }
    if (now - c->last_rx_ms > c->to_ms) {
        client_carrier_down(c, "heartbeat timeout");
        return;
    }
    if (now - c->last_ping_ms >= c->hb_ms) {
        uint8_t ping[NOFRP_PING_PAYLOAD_LEN];
        nofrp_build_ping(ping, now, rand_u64());
        if (tunnel_send(&c->tun, NOFRP_T_PING, ping, sizeof(ping)) == 0) {
            c->last_ping_ms = now;
            tunnel_flush(&c->tun);
        } else {
            client_carrier_down(c, "send queue full");
        }
    }
}

int client_cleanup(const struct client_opts *o, bool dry_run)
{
    log_init("client", o->log_level, o->log_color);
    char text[4096] = "";
    if (read_file_all(o->state_file, text, sizeof(text)) < 0) {
        LOGI("no state file at %s, nothing to clean up", o->state_file);
        return 0;
    }
    char netns[64] = "", dir[256] = "", tun[64] = "", ip[64] = "";
    int created = 0, all_rp = -1, tun_rp = -1;
    char v[64];
    if (state_lookup(text, "netns", netns, sizeof(netns)) < 0)
        snprintf(netns, sizeof(netns), "%s", o->netns);
    if (state_lookup(text, "netns_dir", dir, sizeof(dir)) < 0)
        snprintf(dir, sizeof(dir), "%s", o->netns_dir);
    if (state_lookup(text, "tun", tun, sizeof(tun)) < 0)
        snprintf(tun, sizeof(tun), "%s", o->tun_name);
    if (state_lookup(text, "public_ip", ip, sizeof(ip)) < 0)
        snprintf(ip, sizeof(ip), "%s", o->public_ip);
    if (state_lookup(text, "created", v, sizeof(v)) == 0)
        parse_int(v, &created);
    if (state_lookup(text, "all_rp_orig", v, sizeof(v)) == 0)
        parse_int(v, &all_rp);
    if (state_lookup(text, "tun_rp_orig", v, sizeof(v)) == 0)
        parse_int(v, &tun_rp);

    if (created && !o->keep_netns) {
        if (dry_run) {
            LOGI("[dry-run] delete netns %s/%s", dir, netns);
        } else {
            netns_delete(dir, netns, false);
        }
    } else {
        int nsfd = netns_open(dir, netns);
        if (nsfd >= 0) {
            int hostfd = open("/proc/self/ns/net", O_RDONLY | O_CLOEXEC);
            if (netns_enter(nsfd) == 0) {
                cmd_run_quiet(dry_run, "ip", "link", "del", tun, (char *)NULL);
                cmd_run_quiet(dry_run, "ip", "rule", "del", "from", ip, "lookup", "100",
                              (char *)NULL);
                char key[128];
                snprintf(key, sizeof(key), "net.ipv4.conf.%s.rp_filter", tun);
                if (tun_rp >= 0)
                    sysctl_set(key, tun_rp);
                if (all_rp >= 0)
                    sysctl_set("net.ipv4.conf.all.rp_filter", all_rp);
                if (hostfd >= 0)
                    setns(hostfd, CLONE_NEWNET);
            }
            if (hostfd >= 0)
                close(hostfd);
            close(nsfd);
        }
    }
    if (!dry_run)
        unlink(o->state_file);
    return 0;
}

int client_run(const struct client_opts *o)
{
    struct client c;
    memset(&c, 0, sizeof(c));
    c.o = o;
    c.epfd = c.timerfd = c.sigfd = c.tun_fd = c.host_ns_fd = c.carrier_fd = -1;
    c.tun.tr.fd = -1;
    c.state = C_IDLE;
    c.backoff_ms = o->reconnect_min_ms;
    c.next_attempt_ms = now_ms();

    {
        char prev[4096];
        char v[32];
        if (read_file_all(o->state_file, prev, sizeof(prev)) == 0 &&
            state_lookup(prev, "created", v, sizeof(v)) == 0 && atoi(v) == 1) {
            c.state_created = true;
            LOGD("existing state file marks the business namespace as NoFRP owned");
        }
    }
    if (geteuid() != 0)
        LOGW("not running as root; TUN and netns setup require CAP_NET_ADMIN/CAP_SYS_ADMIN");
    if (o->dry_run) {
        printf("[dry-run] NoFRP client plan\n");
        printf("  server         : %s:%u (TLS: %s)\n", o->server_host,
               o->server_port, o->plaintext ? "no" : "yes");
        printf("  public address : %s/32 on %s (mtu %u) in netns %s (%s)\n",
               o->public_ip, o->tun_name, o->mtu, o->netns, o->netns_dir);
        printf("  netns create   : %s\n", o->create_netns ? "yes" : "no");
        printf("  tun device     : %s\n", o->tun_dev);
        printf("  policy route   : from %s lookup 100 -> default dev %s\n",
               o->public_ip, o->tun_name);
        printf("  default route  : dev %s (inside the business namespace)\n",
               o->tun_name);
        printf("  knock          : %s\n", o->knock ? "signed UDP knock" : "disabled");
        printf("  state file     : %s\n", o->state_file);
        return NOFRP_EXIT_OK;
    }
    if (!path_exists(o->tun_dev))
        LOGE("%s does not exist (load the tun module and create /dev/net/tun)", o->tun_dev);
    size_t token_len = 0;
    if (hex_decode(o->token, c.token, sizeof(c.token), &token_len) < 0 ||
        token_len != 32) {
        LOGE("invalid token");
        return NOFRP_EXIT_CONFIG;
    }
    if (parse_ipv4(o->public_ip, &c.public_ip) < 0) {
        LOGE("invalid public_ip");
        return NOFRP_EXIT_CONFIG;
    }

    struct tr_tls_config tcfg;
    memset(&tcfg, 0, sizeof(tcfg));
    tcfg.server_side = false;
    tcfg.ca_file = o->tls_ca[0] ? o->tls_ca : NULL;
    tcfg.fingerprint = o->tls_fingerprint[0] ? o->tls_fingerprint : NULL;
    tcfg.sni = o->server_host;
    tcfg.insecure = o->tls_insecure;
    tcfg.plaintext = o->plaintext;
    if (tr_ctx_init(&c.trctx, &tcfg) < 0) {
        LOGE("TLS initialisation failed: %s", c.trctx.err);
        return NOFRP_EXIT_CONFIG;
    }
    if (o->plaintext)
        LOGW("PLAINTEXT carrier mode enabled: tunnel traffic is NOT encrypted");

    if (setup_business_ns(&c) < 0) {
        LOGE("business namespace setup failed");
        teardown_business_ns(&c, true);
        tr_ctx_free(&c.trctx);
        return NOFRP_EXIT_ERROR;
    }

    c.epfd = epoll_create1(EPOLL_CLOEXEC);
    if (c.epfd < 0) {
        LOGE("epoll_create1: %s", strerror(errno));
        goto fail;
    }
    if (setup_signals(&c) < 0) {
        LOGE("signalfd: %s", strerror(errno));
        goto fail;
    }
    c.timerfd = timerfd_create(CLOCK_MONOTONIC, TFD_NONBLOCK | TFD_CLOEXEC);
    if (c.timerfd < 0) {
        LOGE("timerfd: %s", strerror(errno));
        goto fail;
    }
    struct itimerspec its;
    memset(&its, 0, sizeof(its));
    its.it_value.tv_nsec = 100 * 1000 * 1000;
    its.it_interval.tv_nsec = 100 * 1000 * 1000;
    timerfd_settime(c.timerfd, 0, &its, NULL);

    struct epoll_event ev;
    memset(&ev, 0, sizeof(ev));
    ev.events = EPOLLIN;
    ev.data.u64 = 1;
    epoll_ctl(c.epfd, EPOLL_CTL_ADD, c.tun_fd, &ev);
    ev.data.u64 = 3;
    epoll_ctl(c.epfd, EPOLL_CTL_ADD, c.timerfd, &ev);
    ev.data.u64 = 4;
    epoll_ctl(c.epfd, EPOLL_CTL_ADD, c.sigfd, &ev);

    LOGI("%s %s starting: server %s:%u, public %s, client id %u", NOFRP_NAME,
         NOFRP_VERSION_STRING, o->server_host, o->server_port, o->public_ip,
         o->client_id);

    while (!c.stopped) {
        struct epoll_event events[16];
        int n = epoll_wait(c.epfd, events, 16, 200);
        if (n < 0) {
            if (errno == EINTR)
                continue;
            LOGE("epoll_wait: %s", strerror(errno));
            break;
        }
        for (int i = 0; i < n; i++) {
            uint64_t tag = events[i].data.u64;
            if (tag == 1) {
                handle_tun(&c);
                if (c.state == C_RUN && client_flush(&c) < 0)
                    LOGD("carrier lost while flushing TUN data");
            } else if (tag == 2) {
                handle_carrier(&c);
            } else if (tag == 3) {
                uint64_t expirations;
                while (read(c.timerfd, &expirations, sizeof(expirations)) ==
                       sizeof(expirations))
                    ;
                timer_tick(&c);
            } else if (tag == 4) {
                drain_signal(&c);
            }
        }
    }

    LOGI("shutting down");
    if (c.carrier_fd >= 0) {
        epoll_ctl(c.epfd, EPOLL_CTL_DEL, c.carrier_fd, NULL);
        c.carrier_fd = -1;
    }
    if (c.tun.txbuf)
        tunnel_close(&c.tun);
    teardown_business_ns(&c, true);
    if (o->state_file[0])
        unlink(o->state_file);
    if (c.timerfd >= 0) close(c.timerfd);
    if (c.sigfd >= 0) close(c.sigfd);
    if (c.epfd >= 0) close(c.epfd);
    tr_ctx_free(&c.trctx);
    return NOFRP_EXIT_OK;

fail:
    if (c.carrier_fd >= 0)
        close(c.carrier_fd);
    teardown_business_ns(&c, true);
    if (c.timerfd >= 0) close(c.timerfd);
    if (c.sigfd >= 0) close(c.sigfd);
    if (c.epfd >= 0) close(c.epfd);
    tr_ctx_free(&c.trctx);
    return NOFRP_EXIT_ERROR;
}

