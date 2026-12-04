/* server.c - NoFRP public server engine
 *
 * Packet path (see docs/architecture.md):
 *
 *   visitor -> eth0 -> nft prerouting -> NFQUEUE -> userspace
 *           -> tunnel (TLS/TCP) -> client -> client TUN
 *
 *   client -> tunnel -> userspace -> server TUN (or raw socket)
 *           -> kernel routing -> eth0 -> internet
 *
 * The carrier connection itself is a normal TCP socket bound to the public
 * address.  Its first SYN is recognised by a signed UDP knock that installs a
 * short lived nftables pinhole for the client's observed public address; all
 * other packets addressed to the public IP (including the carrier port from
 * ordinary visitors) are forwarded to the client, which is what makes a
 * single public IP usable for every port, including the carrier port.
 */
#include "server.h"
#include "crypto.h"
#include "ipcmd.h"
#include "netns.h"
#include "protocol.h"
#include "queue.h"
#include "sysctl.h"
#include "transport.h"
#include "tun.h"
#include "tunnel.h"
#include "util.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/if_tun.h>
#include <netinet/in.h>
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
#include <sys/wait.h>
#include <unistd.h>

#define MAX_CLIENT_CFG  64
#define MAX_ALLOWED     16
#define MAX_PINHOLE     64
#define MAX_AUTHFAIL    64
#define HANDSHAKE_TIMEOUT_MS 15000
#define AUTH_CHALLENGE_TTL_MS 30000
#define MAX_ACCEPTS_PER_TICK 4

enum sess_state {
    S_FREE = 0,
    S_WAIT_HELLO,
    S_WAIT_AUTH,
    S_RUN,
};

struct client_cfg {
    uint32_t id;
    char name[64];
    uint8_t token[32];
    uint64_t knock_nonces[64];
    int knock_pos;
};

struct cidr {
    uint32_t net;
    uint32_t mask;
};

struct pinhole {
    uint32_t ip;
    uint64_t expires_ms;
};

struct authfail {
    uint32_t ip;
    int count;
    uint64_t since_ms;
};

struct session {
    struct srv *owner;
    bool used;
    int slot;
    int state;
    struct nofrp_tunnel tun;
    uint64_t sid;
    uint32_t client_id;
    uint32_t peer_ip;
    uint16_t peer_port;
    uint16_t client_mtu;
    uint64_t created_ms;
    uint64_t last_rx_ms;
    uint64_t last_ping_ms;
    uint8_t challenge[NOFRP_CHALLENGE_LEN];
    uint64_t challenge_ms;
    uint64_t pkts_in;
    uint64_t pkts_out;
    char peer[64];
};

struct srv {
    const struct server_opts *o;
    int epfd;
    int lfd;
    int udp_fd;
    int timerfd;
    int sigfd;
    int tun_fd;
    int raw_fd;
    uint8_t *scratch;
    size_t scratch_cap;
    struct tr_ctx trctx;
    struct nofrp_nfq *qin;
    struct nofrp_nfq *qout;
    struct session *sessions;
    uint32_t max_conns;
    struct client_cfg clients[MAX_CLIENT_CFG];
    int nclients;
    struct cidr allowed[MAX_ALLOWED];
    int nallowed;
    struct pinhole pinholes[MAX_PINHOLE];
    int npinholes;
    struct authfail fails[MAX_AUTHFAIL];
    int nfails;
    uint32_t public_ip;
    bool nft_installed;
    bool stopping;
    bool need_flush;
    int orig_ip_forward;
    int orig_rp_filter_all;
    int orig_rp_filter_tun;
    int orig_accept_local_tun;
    bool changed_ip_forward;
    bool changed_rp_filter;
    bool changed_accept_local;
    uint64_t pkts_in;
    uint64_t pkts_out;
    uint64_t drops_no_session;
    uint64_t drops_bad;
    uint64_t drops_backpressure;
    uint64_t last_stats_ms;
    char nft_path[256];
};

/* ------------------------------------------------------------------ */
/* small helpers                                                       */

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

static void ip_str(uint32_t ip_be, char *out, size_t cap)
{
    struct in_addr a = { .s_addr = ip_be };
    inet_ntop(AF_INET, &a, out, cap);
}

/* ------------------------------------------------------------------ */
/* state file for crash recovery                                      */

static void state_write(struct srv *s)
{
    if (!s->o->state_file[0])
        return;
    mkdir_parent(s->o->state_file);
    FILE *fp = fopen(s->o->state_file, "we");
    if (!fp) {
        LOGW("cannot write state file %s: %s", s->o->state_file, strerror(errno));
        return;
    }
    fprintf(fp, "version=1\n");
    fprintf(fp, "table=%s\n", s->o->table_name);
    fprintf(fp, "tun=%s\n", s->o->tun_name);
    fprintf(fp, "inject=%s\n", s->o->inject_mode);
    fprintf(fp, "ip_forward_orig=%d\n", s->orig_ip_forward);
    fprintf(fp, "rp_filter_all_orig=%d\n", s->orig_rp_filter_all);
    fprintf(fp, "rp_filter_tun_orig=%d\n", s->orig_rp_filter_tun);
    fprintf(fp, "accept_local_tun_orig=%d\n", s->orig_accept_local_tun);
    fclose(fp);
    LOGD("state written to %s", s->o->state_file);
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

/* ------------------------------------------------------------------ */
/* nftables                                                           */

static bool ident_ok(const char *s, size_t maxlen)
{
    size_t n = 0;
    for (const char *p = s; *p; p++, n++) {
        if (!(('a' <= *p && *p <= 'z') || ('A' <= *p && *p <= 'Z') ||
              ('0' <= *p && *p <= '9') || *p == '_' || *p == '-' || *p == '.'))
            return false;
    }
    return n > 0 && n < maxlen;
}

static int nft_element(struct srv *s, bool add, const char *set, uint32_t ip_be,
                       int timeout_s, bool dry)
{
    char ip[INET_ADDRSTRLEN];
    ip_str(ip_be, ip, sizeof(ip));
    char tbuf[16];
    snprintf(tbuf, sizeof(tbuf), "%ds", timeout_s);
    char table[64];
    snprintf(table, sizeof(table), "%s", s->o->table_name);

    if (!add) {
        return cmd_run_quiet(dry, "nft", "delete", "element", "ip", table, (char *)set,
                             "{", ip, "}", NULL) == 0 ? 0 : -1;
    }
    /* delete first so that refreshing an existing element cannot fail */
    cmd_run_silent(dry, "nft", "delete", "element", "ip", table, (char *)set, "{", ip,
                  "}", NULL);
    int rc = cmd_run_quiet(dry, "nft", "add", "element", "ip", table, (char *)set, "{",
                           ip, "timeout", tbuf, "}", NULL);
    return rc == 0 ? 0 : -1;
}

static int nft_install(struct srv *s, bool dry)
{
    char rules[16384];
    size_t off = 0;
    const struct server_opts *o = s->o;
    char table[64];
    snprintf(table, sizeof(table), "%s", o->table_name);

    off += (size_t)snprintf(rules + off, sizeof(rules) - off,
        "table ip %s {\n"
        "  set pinhole4 { type ipv4_addr; flags timeout; }\n"
        "  set carrier4 { type ipv4_addr; flags timeout; }\n"
        "  chain prerouting {\n"
        "    type filter hook prerouting priority mangle; policy accept;\n",
        table);
    /* carrier fast path: established/handshaking TCP from the client's address */
    off += (size_t)snprintf(rules + off, sizeof(rules) - off,
        "    iifname \"%s\" ip daddr %s tcp dport %u ip saddr @carrier4 accept\n"
        "    iifname \"%s\" ip daddr %s tcp dport %u ip saddr @pinhole4 accept\n",
        o->iface, o->public_ip, o->listen_port,
        o->iface, o->public_ip, o->listen_port);

    char ports[256];
    snprintf(ports, sizeof(ports), "%s", o->manage_ports);
    char *items[64];
    int n = split_csv(ports, items, 64);
    for (int i = 0; i < n && off < sizeof(rules) - 200; i++) {
        uint16_t port;
        if (parse_u16(items[i], &port) < 0 || port == 0) {
            LOGE("invalid manage port '%s'", items[i]);
            return -1;
        }
        if (port == o->listen_port)
            continue;
        off += (size_t)snprintf(rules + off, sizeof(rules) - off,
            "    iifname \"%s\" ip daddr %s tcp dport %u accept\n"
            "    iifname \"%s\" ip daddr %s udp dport %u accept\n",
            o->iface, o->public_ip, port, o->iface, o->public_ip, port);
    }
    off += (size_t)snprintf(rules + off, sizeof(rules) - off,
        "    iifname \"%s\" ip daddr %s queue num %u\n"
        "  }\n"
        "  chain icmpout {\n"
        "    type filter hook output priority mangle; policy accept;\n"
        "    ip daddr %s icmp type { destination-unreachable, time-exceeded, "
        "parameter-problem } queue num %u\n"
        "  }\n"
        "}\n",
        o->iface, o->public_ip, o->queue_num, o->public_ip,
        (unsigned)o->queue_num + 1);

    if (off >= sizeof(rules)) {
        LOGE("nft ruleset too large");
        return -1;
    }

    if (dry) {
        printf("[dry-run] nftables ruleset:\n%s", rules);
        return 0;
    }

    mkdir_parent(o->runtime_dir);
    mkdir(o->runtime_dir, 0755);
    snprintf(s->nft_path, sizeof(s->nft_path), "%s/%s.nft.XXXXXX", o->runtime_dir,
             table);
    int fd = mkstemp(s->nft_path);
    if (fd < 0) {
        snprintf(s->nft_path, sizeof(s->nft_path), "/tmp/nofrp-%d.nft", (int)getpid());
        fd = open(s->nft_path, O_CREAT | O_TRUNC | O_WRONLY, 0600);
    }
    if (fd < 0) {
        LOGE("cannot create temporary nft file: %s", strerror(errno));
        return -1;
    }
    size_t total = strlen(rules);
    size_t written = 0;
    while (written < total) {
        ssize_t w = write(fd, rules + written, total - written);
        if (w < 0) {
            if (errno == EINTR)
                continue;
            LOGE("cannot write nft rules: %s", strerror(errno));
            close(fd);
            unlink(s->nft_path);
            return -1;
        }
        written += (size_t)w;
    }
    close(fd);

    cmd_run_silent(false, "nft", "delete", "table", "ip", table, NULL);
    int rc = cmd_runv(false, "nft", "-f", s->nft_path, (char *)NULL);
    if (rc != 0) {
        LOGE("nft -f %s failed with status %d", s->nft_path, rc);
        unlink(s->nft_path);
        return -1;
    }
    unlink(s->nft_path);
    s->nft_installed = true;
    LOGI("nftables ruleset installed (table ip %s)", table);
    return 0;
}

static void nft_remove(struct srv *s, bool dry)
{
    if (!s->nft_installed && !dry)
        return;
    cmd_run_quiet(dry, "nft", "delete", "table", "ip", s->o->table_name, NULL);
    s->nft_installed = false;
}

/* ------------------------------------------------------------------ */
/* clients, pinholes, rate limiting                                    */

static struct client_cfg *find_client(struct srv *s, uint32_t id)
{
    for (int i = 0; i < s->nclients; i++)
        if (s->clients[i].id == id)
            return &s->clients[i];
    return NULL;
}

static int load_clients(struct srv *s)
{
    FILE *fp = fopen(s->o->client_file, "re");
    if (!fp) {
        LOGE("cannot open client file '%s': %s", s->o->client_file, strerror(errno));
        return -1;
    }
    char line[1024];
    int lineno = 0;
    int rc = 0;
    while (fgets(line, sizeof(line), fp)) {
        lineno++;
        char *l = str_trim(line);
        if (!*l || *l == '#')
            continue;
        char *save = NULL;
        char *id_s = strtok_r(l, " \t", &save);
        if (!id_s) {
            rc = -1;
            snprintf(line, sizeof(line), "line %d: missing client id", lineno);
            break;
        }
        uint32_t id = 0;
        if (parse_u32(id_s, &id) < 0 || id == 0) {
            LOGE("%s:%d: invalid client id '%s'", s->o->client_file, lineno, id_s);
            rc = -1;
            break;
        }
        char *tok_s = strtok_r(NULL, " \t", &save);
        if (!tok_s) {
            LOGE("%s:%d: missing token", s->o->client_file, lineno);
            rc = -1;
            break;
        }
        char *name_s = strtok_r(NULL, " \t", &save);
        uint8_t token[32];
        size_t tlen = 0;
        if (strlen(tok_s) != 64 ||
            hex_decode(tok_s, token, sizeof(token), &tlen) < 0 || tlen != 32) {
            LOGE("%s:%d: token must be 64 hex characters", s->o->client_file, lineno);
            rc = -1;
            break;
        }
        if (s->nclients >= MAX_CLIENT_CFG) {
            LOGE("too many clients in %s", s->o->client_file);
            rc = -1;
            break;
        }
        if (find_client(s, id)) {
            LOGE("%s:%d: duplicate client id %u", s->o->client_file, lineno, id);
            rc = -1;
            break;
        }
        struct client_cfg *c = &s->clients[s->nclients++];
        memset(c, 0, sizeof(*c));
        c->id = id;
        snprintf(c->name, sizeof(c->name), "%s", name_s ? name_s : "client");
        memcpy(c->token, token, 32);
    }
    fclose(fp);
    if (rc == 0 && s->nclients == 0) {
        LOGE("no clients configured in %s", s->o->client_file);
        rc = -1;
    }
    LOGI("loaded %d authorised client(s)", s->nclients);
    return rc;
}

static bool client_knock_seen(struct client_cfg *c, uint64_t nonce)
{
    for (int i = 0; i < 64; i++)
        if (c->knock_nonces[i] == nonce && nonce != 0)
            return true;
    return false;
}

static void client_knock_record(struct client_cfg *c, uint64_t nonce)
{
    c->knock_nonces[c->knock_pos] = nonce;
    c->knock_pos = (c->knock_pos + 1) % 64;
}

static void pinhole_add(struct srv *s, uint32_t ip, bool dry)
{
    uint64_t exp = now_ms() + s->o->pinhole_ms;
    for (int i = 0; i < s->npinholes; i++) {
        if (s->pinholes[i].ip == ip) {
            s->pinholes[i].expires_ms = exp;
            nft_element(s, true, "pinhole4", ip, (int)(s->o->pinhole_ms / 1000 + 5), dry);
            return;
        }
    }
    if (s->npinholes >= MAX_PINHOLE) {
        LOGW("pinhole table full, dropping oldest");
        memmove(&s->pinholes[0], &s->pinholes[1],
                sizeof(s->pinholes[0]) * (MAX_PINHOLE - 1));
        s->npinholes = MAX_PINHOLE - 1;
    }
    s->pinholes[s->npinholes].ip = ip;
    s->pinholes[s->npinholes].expires_ms = exp;
    s->npinholes++;
    nft_element(s, true, "pinhole4", ip, (int)(s->o->pinhole_ms / 1000 + 5), dry);
}

static bool pinhole_match(struct srv *s, uint32_t ip)
{
    uint64_t now = now_ms();
    for (int i = 0; i < s->npinholes; i++) {
        if (s->pinholes[i].ip == ip && s->pinholes[i].expires_ms > now)
            return true;
    }
    return false;
}

static int auth_fail_count(struct srv *s, uint32_t ip)
{
    uint64_t now = now_ms();
    for (int i = 0; i < s->nfails; i++) {
        if (s->fails[i].ip == ip) {
            if (now - s->fails[i].since_ms > NOFRP_AUTH_FAIL_WINDOW_MS) {
                s->fails[i].count = 0;
                s->fails[i].since_ms = now;
            }
            return s->fails[i].count;
        }
    }
    return 0;
}

static void auth_fail_add(struct srv *s, uint32_t ip)
{
    uint64_t now = now_ms();
    for (int i = 0; i < s->nfails; i++) {
        if (s->fails[i].ip == ip) {
            s->fails[i].count++;
            return;
        }
    }
    if (s->nfails >= MAX_AUTHFAIL) {
        memmove(&s->fails[0], &s->fails[1], sizeof(s->fails[0]) * (MAX_AUTHFAIL - 1));
        s->nfails = MAX_AUTHFAIL - 1;
    }
    s->fails[s->nfails].ip = ip;
    s->fails[s->nfails].count = 1;
    s->fails[s->nfails].since_ms = now;
    s->nfails++;
}

/* ------------------------------------------------------------------ */
/* sessions                                                           */

static struct session *active_session(struct srv *s)
{
    for (uint32_t i = 0; i < s->max_conns; i++)
        if (s->sessions[i].used && s->sessions[i].state == S_RUN)
            return &s->sessions[i];
    return NULL;
}

static void session_unregister(struct srv *s, struct session *sess)
{
    if (sess->tun.tr.fd >= 0) {
        epoll_ctl(s->epfd, EPOLL_CTL_DEL, sess->tun.tr.fd, NULL);
    }
}

static void session_close(struct srv *s, struct session *sess, uint8_t code,
                          bool send_close)
{
    if (!sess->used)
        return;
    if (send_close && sess->tun.tr.fd >= 0 && !sess->tun.broken) {
        uint8_t payload[NOFRP_CLOSE_PAYLOAD_LEN];
        nofrp_build_close(payload, code, 0);
        sess->tun.session = sess->sid;
        tunnel_send(&sess->tun, NOFRP_T_CLOSE, payload, sizeof(payload));
        tunnel_flush(&sess->tun);
    }
    if (sess->state == S_RUN && sess->peer_ip) {
        nft_element(s, false, "carrier4", sess->peer_ip, 0, false);
    }
    LOGI("session %u closed (client %u, peer %s, state %d, in %llu, out %llu)",
         sess->slot, sess->client_id, sess->peer, sess->state,
         (unsigned long long)sess->pkts_in, (unsigned long long)sess->pkts_out);
    session_unregister(s, sess);
    tunnel_close(&sess->tun);
    memset(sess, 0, sizeof(*sess));
        sess->tun.tr.fd = -1;
}

static int update_events(struct srv *s, struct session *sess)
{
    struct epoll_event ev;
    memset(&ev, 0, sizeof(ev));
    ev.events = EPOLLIN;
    if (tunnel_has_pending(&sess->tun))
        ev.events |= EPOLLOUT;
    ev.data.u64 = (uint64_t)(uintptr_t)sess;
    if (epoll_ctl(s->epfd, EPOLL_CTL_MOD, sess->tun.tr.fd, &ev) < 0) {
        LOGD("epoll_ctl MOD: %s", strerror(errno));
        return -1;
    }
    return 0;
}

static int send_frame(struct session *sess, uint8_t type, const void *payload,
                      size_t len)
{
    if (tunnel_send(&sess->tun, type, payload, len) < 0)
        return -1;
    return 0;
}

static void protocol_error(struct srv *s, struct session *sess, const char *why)
{
    LOGW("protocol error from %s (state %d): %s", sess->peer, sess->state, why);
    session_close(s, sess, NOFRP_CLOSE_PROTOCOL, true);
}

/* ------------------------------------------------------------------ */
/* packet injection                                                   */

static int srv_inject(struct srv *s, uint8_t *pkt, size_t len)
{
    if (s->tun_fd >= 0) {
        ssize_t n = write(s->tun_fd, pkt, len);
        if (n < 0) {
            if (errno == EAGAIN || errno == ENOBUFS) {
                s->drops_backpressure++;
                return -1;
            }
            LOGW("TUN write: %s", strerror(errno));
            return -1;
        }
        if ((size_t)n != len) {
            LOGW("short TUN write (%zd/%zu)", n, len);
            return -1;
        }
        return 0;
    }
    if (s->raw_fd >= 0) {
        struct sockaddr_in dst;
        memset(&dst, 0, sizeof(dst));
        dst.sin_family = AF_INET;
        memcpy(&dst.sin_addr, pkt + 16, 4);
        ssize_t n = sendto(s->raw_fd, pkt, len, MSG_DONTWAIT | MSG_NOSIGNAL,
                           (struct sockaddr *)&dst, sizeof(dst));
        if (n < 0) {
            if (errno == EAGAIN || errno == ENOBUFS) {
                s->drops_backpressure++;
                return -1;
            }
            LOGD("raw sendto: %s", strerror(errno));
            return -1;
        }
        return 0;
    }
    return -1;
}

static bool src_allowed(struct srv *s, uint32_t src_be)
{
    if (src_be == s->public_ip)
        return true;
    for (int i = 0; i < s->nallowed; i++)
        if ((src_be & s->allowed[i].mask) == s->allowed[i].net)
            return true;
    return false;
}

/* ------------------------------------------------------------------ */
/* frame handling                                                     */

static void send_auth_fail(struct session *sess, uint8_t code, uint8_t retry)
{
    uint8_t payload[NOFRP_AUTH_FAIL_PAYLOAD_LEN];
    nofrp_build_auth_fail(payload, code, retry);
    send_frame(sess, NOFRP_T_AUTH_FAIL, payload, sizeof(payload));
    tunnel_flush(&sess->tun);
}

static void session_run(struct srv *s, struct session *sess)
{
    /* only one active tunnel can own the public address */
    for (uint32_t i = 0; i < s->max_conns; i++) {
        struct session *other = &s->sessions[i];
        if (other != sess && other->used && other->state == S_RUN) {
            LOGI("replacing existing tunnel of client %u with new session",
                 other->client_id);
            session_close(s, other, NOFRP_CLOSE_REPLACED, true);
        }
    }
    sess->state = S_RUN;
    sess->last_rx_ms = now_ms();
    sess->last_ping_ms = now_ms();
    uint8_t payload[NOFRP_AUTH_OK_PAYLOAD_LEN];
    nofrp_build_auth_ok(payload, s->o->mtu, 0, s->o->heartbeat_ms, s->o->timeout_ms,
                        s->o->max_frame);
    send_frame(sess, NOFRP_T_AUTH_OK, payload, sizeof(payload));
    char ip[INET_ADDRSTRLEN];
    ip_str(sess->peer_ip, ip, sizeof(ip));
    nft_element(s, true, "carrier4", sess->peer_ip, 86400, false);
    LOGI("client %u authenticated from %s (session %016llx), tunnel up",
         sess->client_id, sess->peer, (unsigned long long)sess->sid);
    ip_str(sess->peer_ip, ip, sizeof(ip));
    (void)ip;
}

static int server_frame_cb(void *ctx, uint8_t type, uint64_t session, uint32_t seq,
                           const uint8_t *p, size_t len)
{
    struct session *sess = ctx;
    struct srv *s = sess->owner;
    (void)seq;
    sess->last_rx_ms = now_ms();
    if (session != sess->sid && type != NOFRP_T_HELLO) {
        LOGW("frame %s with session %016llx (expected %016llx) from %s",
             nofrp_type_name(type), (unsigned long long)session,
             (unsigned long long)sess->sid, sess->peer);
        return -1;
    }
    switch (type) {
    case NOFRP_T_HELLO: {
        if (sess->state != S_WAIT_HELLO) {
            LOGW("unexpected HELLO from %s", sess->peer);
            return -1;
        }
        uint32_t cid = 0;
        uint16_t mtu = 0;
        uint8_t nonce[NOFRP_HELLO_NONCE_LEN];
        if (nofrp_parse_hello(p, len, &cid, &mtu, nonce) < 0) {
            LOGW("malformed HELLO from %s", sess->peer);
            return -1;
        }
        struct client_cfg *c = find_client(s, cid);
        if (!c) {
            LOGW("HELLO for unknown client id %u from %s", cid, sess->peer);
            send_auth_fail(sess, NOFRP_AUTH_UNKNOWN_CLIENT, 0);
            return -1;
        }
        if (mtu < 576 || mtu > 9000) {
            LOGW("HELLO with invalid mtu %u from %s", mtu, sess->peer);
            return -1;
        }
        if (auth_fail_count(s, sess->peer_ip) >= NOFRP_AUTH_FAIL_THRESHOLD) {
            LOGW("too many authentication failures from %s", sess->peer);
            send_auth_fail(sess, NOFRP_AUTH_RATE_LIMITED, 30);
            return -1;
        }
        sess->client_id = cid;
        sess->client_mtu = mtu;
        sess->sid = rand_u64();
        if (sess->sid == 0)
            sess->sid = 1;
        sess->tun.session = sess->sid;
        sess->challenge_ms = now_ms();
        if (rand_bytes(sess->challenge, sizeof(sess->challenge)) < 0) {
            LOGE("cannot generate challenge");
            return -1;
        }
        uint8_t payload[NOFRP_CHALLENGE_PAYLOAD_LEN];
        nofrp_build_challenge(payload, wall_ms(), sess->challenge);
        if (send_frame(sess, NOFRP_T_CHALLENGE, payload, sizeof(payload)) < 0)
            return -1;
        sess->state = S_WAIT_AUTH;
        LOGD("client %u from %s: challenge issued", cid, sess->peer);
        return 0;
    }
    case NOFRP_T_AUTH: {
        if (sess->state != S_WAIT_AUTH) {
            LOGW("unexpected AUTH from %s", sess->peer);
            return -1;
        }
        uint32_t cid = 0;
        uint8_t hmac[NOFRP_HMAC_LEN];
        if (nofrp_parse_auth(p, len, &cid, hmac) < 0 || cid != sess->client_id) {
            LOGW("malformed AUTH from %s", sess->peer);
            return -1;
        }
        if (now_ms() - sess->challenge_ms > AUTH_CHALLENGE_TTL_MS) {
            LOGW("AUTH challenge expired for client %u from %s", cid, sess->peer);
            send_auth_fail(sess, NOFRP_AUTH_PROTO, 0);
            return -1;
        }
        struct client_cfg *c = find_client(s, cid);
        if (!c) {
            send_auth_fail(sess, NOFRP_AUTH_UNKNOWN_CLIENT, 0);
            return -1;
        }
        uint8_t expect[NOFRP_HMAC_LEN];
        if (nofrp_auth_hmac(cid, sess->sid, sess->challenge, c->token, expect) < 0 ||
            !ct_equal(expect, hmac, sizeof(expect))) {
            auth_fail_add(s, sess->peer_ip);
            LOGW("authentication failure for client %u from %s", cid, sess->peer);
            send_auth_fail(sess, NOFRP_AUTH_BAD_HMAC, 0);
            return -1;
        }
        session_run(s, sess);
        return 0;
    }
    case NOFRP_T_IPV4: {
        if (sess->state != S_RUN) {
            LOGW("data before authentication from %s", sess->peer);
            return -1;
        }
        if (len < 20 || len > sess->tun.max_payload) {
            s->drops_bad++;
            return 0;
        }
        if (nofrp_ipv4_validate(p, len) < 0) {
            s->drops_bad++;
            LOGD("invalid IPv4 frame from client %u", sess->client_id);
            return 0;
        }
        uint32_t src;
        memcpy(&src, p + 12, 4);
        if (!src_allowed(s, src)) {
            char a[INET_ADDRSTRLEN], b[INET_ADDRSTRLEN];
            ip_str(src, a, sizeof(a));
            ip_str(s->public_ip, b, sizeof(b));
            LOGW("client %u tried to inject source %s (allowed: %s)",
                 sess->client_id, a, b);
            s->drops_bad++;
            return 0;
        }
        s->pkts_out++;
        sess->pkts_out++;
        if (srv_inject(s, (uint8_t *)p, len) < 0)
            s->drops_bad++;
        return 0;
    }
    case NOFRP_T_PING: {
        uint64_t ts = 0, nonce = 0;
        if (sess->state != S_RUN || nofrp_parse_ping(p, len, &ts, &nonce) < 0)
            return sess->state == S_RUN ? 0 : -1;
        uint8_t payload[NOFRP_PING_PAYLOAD_LEN];
        nofrp_build_ping(payload, ts, nonce);
        send_frame(sess, NOFRP_T_PONG, payload, sizeof(payload));
        return 0;
    }
    case NOFRP_T_PONG:
        return 0;
    case NOFRP_T_CLOSE:
        LOGI("client %u closed the tunnel", sess->client_id);
        return -1;
    default:
        LOGW("unexpected frame type %s from %s", nofrp_type_name(type), sess->peer);
        return -1;
    }
}

/* ------------------------------------------------------------------ */
/* knock and nfqueue                                                  */

static void send_knock_ack(struct srv *s, uint32_t cid, uint32_t ip, uint16_t port,
                           uint32_t observed_ip, uint16_t observed_port)
{
    (void)cid; (void)ip; (void)port;
    if (s->udp_fd < 0)
        return;
    uint8_t ack[NOFRP_KNOCK_ACK_LEN];
    nofrp_build_knock_ack(ack, cid, observed_ip, observed_port);
    struct sockaddr_in dst;
    memset(&dst, 0, sizeof(dst));
    dst.sin_family = AF_INET;
    dst.sin_addr.s_addr = ip;
    dst.sin_port = htons(port);
    if (sendto(s->udp_fd, ack, sizeof(ack), MSG_DONTWAIT | MSG_NOSIGNAL,
               (struct sockaddr *)&dst, sizeof(dst)) < 0)
        LOGD("knock ack sendto: %s", strerror(errno));
}

/* returns 0 if the datagram was a valid knock and has been consumed */
static int handle_knock(struct srv *s, const uint8_t *p, size_t len, uint32_t src_ip,
                        uint16_t src_port)
{
    uint32_t cid = 0;
    uint64_t ts = 0, nonce = 0;
    if (nofrp_parse_knock(p, len, &cid, &ts, &nonce, NULL) < 0)
        return -1;
    struct client_cfg *c = find_client(s, cid);
    if (!c)
        return -1;
    if (nofrp_knock_verify(p, len, cid, c->token, wall_ms(), 60000, &cid, &nonce) < 0) {
        LOGD("invalid knock for client %u", cid);
        auth_fail_add(s, src_ip);
        return -1;
    }
    if (client_knock_seen(c, nonce))
        return 0;
    client_knock_record(c, nonce);
    char ip[INET_ADDRSTRLEN];
    ip_str(src_ip, ip, sizeof(ip));
    LOGI("knock from client %u at %s:%u: carrier pinhole opened", cid, ip, src_port);
    pinhole_add(s, src_ip, false);
    send_knock_ack(s, cid, src_ip, src_port, src_ip, src_port);
    return 0;
}

static int inbound_cb(void *user, const uint8_t *pkt, size_t len, bool *accept)
{
    struct srv *s = user;
    *accept = false;
    if (len < 20)
        return 0;
    const uint8_t *p = pkt;
    if ((p[0] >> 4) != 4)
        return 0;
    size_t ihl = (size_t)(p[0] & 0x0f) * 4;
    if (ihl < 20 || ihl > len)
        return 0;
    uint8_t proto = p[9];
    uint16_t frag = (uint16_t)((p[6] << 8) | p[7]);
    uint32_t src;
    memcpy(&src, p + 12, 4);

    if ((frag & 0x1fff) == 0 && proto == IPPROTO_TCP && len >= ihl + 4) {
        uint16_t dport;
        memcpy(&dport, p + ihl + 2, 2);
        dport = ntohs(dport);
        if (dport == s->o->listen_port) {
            if (pinhole_match(s, src)) {
                s->pkts_in++;
                *accept = true;
                return 0;
            }
            struct session *a = active_session(s);
            if (a && a->peer_ip == src) {
                s->pkts_in++;
                *accept = true;
                return 0;
            }
        }
    }
    if ((frag & 0x1fff) == 0 && proto == IPPROTO_UDP && s->o->knock &&
        len >= ihl + 8) {
        uint16_t dport, sport;
        memcpy(&dport, p + ihl + 2, 2);
        memcpy(&sport, p + ihl, 2);
        dport = ntohs(dport);
        sport = ntohs(sport);
        if (dport == s->o->listen_port) {
            const uint8_t *udp = p + ihl;
            size_t ulen = (size_t)((udp[4] << 8) | udp[5]);
            if (ulen >= 8 && ulen <= len - ihl) {
                if (handle_knock(s, udp + 8, ulen - 8, src, sport) == 0) {
                    s->pkts_in++;
                    return 0;
                }
            }
        }
    }

    /* business traffic: forward the complete IP packet */
    struct session *sess = active_session(s);
    if (!sess) {
        s->drops_no_session++;
        return 0;
    }
    if (len > sess->tun.max_payload) {
        s->drops_bad++;
        return 0;
    }
    if (nofrp_ipv4_validate(pkt, len) < 0) {
        s->drops_bad++;
        return 0;
    }
    if (s->o->fix_checksums) {
        if (len > s->scratch_cap) {
            s->drops_bad++;
            return 0;
        }
        memcpy(s->scratch, pkt, len);
        nofrp_ipv4_fix_packet(s->scratch, len);
        pkt = s->scratch;
    }
    if (tunnel_send(&sess->tun, NOFRP_T_IPV4, pkt, len) < 0) {
        s->drops_backpressure++;
        return 0;
    }
    sess->pkts_in++;
    s->pkts_in++;
    s->need_flush = true;
    return 0;
}

static int outbound_cb(void *user, const uint8_t *pkt, size_t len, bool *accept)
{
    struct srv *s = user;
    *accept = false;
    struct session *sess = active_session(s);
    if (!sess)
        return 0;
    if (len < 20 || len > sess->tun.max_payload)
        return 0;
    if (nofrp_ipv4_validate(pkt, len) < 0)
        return 0;
    if (s->o->fix_checksums) {
        if (len > s->scratch_cap)
            return 0;
        memcpy(s->scratch, pkt, len);
        nofrp_ipv4_fix_packet(s->scratch, len);
        pkt = s->scratch;
    }
    if (tunnel_send(&sess->tun, NOFRP_T_IPV4, pkt, len) < 0) {
        s->drops_backpressure++;
        return 0;
    }
    sess->pkts_in++;
    s->pkts_in++;
    s->need_flush = true;
    return 0;
}

/* ------------------------------------------------------------------ */
/* setup / teardown                                                   */

static void close_cleanup(struct srv *s)
{
    if (s->nft_installed)
        nft_remove(s, false);
    if (s->qin)
        nofrp_nfq_close(s->qin);
    if (s->qout)
        nofrp_nfq_close(s->qout);
    s->qin = s->qout = NULL;
    if (s->lfd >= 0) { close(s->lfd); s->lfd = -1; }
    if (s->udp_fd >= 0) { close(s->udp_fd); s->udp_fd = -1; }
    if (s->tun_fd >= 0) { close(s->tun_fd); s->tun_fd = -1; }
    if (s->raw_fd >= 0) { close(s->raw_fd); s->raw_fd = -1; }
    if (s->timerfd >= 0) { close(s->timerfd); s->timerfd = -1; }
    if (s->sigfd >= 0) { close(s->sigfd); s->sigfd = -1; }
    free(s->scratch);
    s->scratch = NULL;
    if (s->epfd >= 0) { close(s->epfd); s->epfd = -1; }
    tr_ctx_free(&s->trctx);
    if (s->o->state_file[0])
        unlink(s->o->state_file);
}

static void restore_sysctls(struct srv *s)
{
    if (s->changed_ip_forward && s->orig_ip_forward >= 0)
        sysctl_set("net.ipv4.ip_forward", s->orig_ip_forward);
    if (s->changed_rp_filter) {
        if (s->orig_rp_filter_all >= 0)
            sysctl_set("net.ipv4.conf.all.rp_filter", s->orig_rp_filter_all);
        char key[128];
        snprintf(key, sizeof(key), "net.ipv4.conf.%s.rp_filter", s->o->tun_name);
        if (s->orig_rp_filter_tun >= 0)
            sysctl_set(key, s->orig_rp_filter_tun);
    }
    if (s->changed_accept_local) {
        char key[128];
        snprintf(key, sizeof(key), "net.ipv4.conf.%s.accept_local", s->o->tun_name);
        if (s->orig_accept_local_tun >= 0)
            sysctl_set(key, s->orig_accept_local_tun);
    }
}

static int setup_sysctls(struct srv *s, bool dry)
{
    if (strcmp(s->o->inject_mode, "tun") != 0)
        return 0;

    s->orig_ip_forward = -1;
    s->orig_rp_filter_all = -1;
    s->orig_rp_filter_tun = -1;
    s->orig_accept_local_tun = -1;

    int v = -1;
    if (sysctl_get("net.ipv4.ip_forward", &v) == 0) {
        s->orig_ip_forward = v;
        if (v == 0) {
            if (!s->o->sysctl_auto) {
                LOGE("IPv4 forwarding is disabled and sysctl_auto=no");
                return -1;
            }
            if (!dry) {
                if (sysctl_set("net.ipv4.ip_forward", 1) < 0) {
                    LOGE("cannot enable net.ipv4.ip_forward (need CAP_NET_ADMIN)");
                    return -1;
                }
                s->changed_ip_forward = true;
            }
            LOGI("enabled IPv4 forwarding");
        }
    }

    int all_rp = -1;
    if (sysctl_get("net.ipv4.conf.all.rp_filter", &all_rp) == 0) {
        s->orig_rp_filter_all = all_rp;
        if (all_rp != 0) {
            if (!dry) {
                if (sysctl_set("net.ipv4.conf.all.rp_filter", 0) == 0)
                    s->changed_rp_filter = true;
                else
                    LOGW("cannot disable net.ipv4.conf.all.rp_filter");
            }
        }
    }

    char key[128];
    snprintf(key, sizeof(key), "net.ipv4.conf.%s.rp_filter", s->o->tun_name);
    int rp = -1;
    if (sysctl_get(key, &rp) == 0) {
        s->orig_rp_filter_tun = rp;
        if (rp != 0) {
            if (!dry) {
                if (sysctl_set(key, 0) == 0)
                    s->changed_rp_filter = true;
                else
                    LOGW("cannot disable %s", key);
            }
        }
    }

    snprintf(key, sizeof(key), "net.ipv4.conf.%s.accept_local", s->o->tun_name);
    int al = -1;
    if (sysctl_get(key, &al) == 0) {
        s->orig_accept_local_tun = al;
        if (!dry) {
            if (sysctl_set(key, 1) == 0)
                s->changed_accept_local = true;
            else
                LOGW("cannot enable %s (packets with local source may be dropped)", key);
        }
    }
    return 0;
}

static int setup_tun(struct srv *s, bool dry)
{
    if (strcmp(s->o->inject_mode, "tun") == 0) {
        struct nofrp_tun t;
        if (tun_open(&t, s->o->tun_dev, s->o->tun_name, s->o->mtu, dry) < 0)
            return -1;
        s->tun_fd = t.fd;
        LOGI("server injection TUN %s (fd %d)", t.name, t.fd);
        return 0;
    }
    if (dry) {
        LOGI("[dry-run] create raw injection socket (IP_HDRINCL)");
        return 0;
    }
    int fd = socket(AF_INET, SOCK_RAW | SOCK_CLOEXEC, IPPROTO_RAW);
    if (fd < 0) {
        LOGE("raw socket: %s", strerror(errno));
        return -1;
    }
    int one = 1;
    if (setsockopt(fd, IPPROTO_IP, IP_HDRINCL, &one, sizeof(one)) < 0)
        LOGW("IP_HDRINCL: %s", strerror(errno));
#ifdef IP_MTU_DISCOVER
    int pmtu = IP_PMTUDISC_DONT;
    if (setsockopt(fd, IPPROTO_IP, IP_MTU_DISCOVER, &pmtu, sizeof(pmtu)) < 0)
        LOGD("IP_MTU_DISCOVER: %s", strerror(errno));
#endif
    s->raw_fd = fd;
    LOGI("raw injection socket ready");
    return 0;
}

int server_cleanup(const struct server_opts *o, bool dry_run)
{
    log_init("server", o->log_level, o->log_color);
    if (o->netns[0]) {
        int fd = netns_open(NOFRP_DEFAULT_NETNS_DIR, o->netns);
        if (fd < 0) {
            LOGE("cannot open netns '%s'", o->netns);
            return -1;
        }
        if (netns_enter(fd) < 0) {
            close(fd);
            return -1;
        }
        close(fd);
    }
    char text[4096] = "";
    bool have_state = read_file_all(o->state_file, text, sizeof(text)) == 0;
    char table[64];
    snprintf(table, sizeof(table), "%s", o->table_name);
    char tun[64];
    snprintf(tun, sizeof(tun), "%s", o->tun_name);
    char v[64];

    if (have_state) {
        if (state_lookup(text, "table", v, sizeof(v)) == 0)
            snprintf(table, sizeof(table), "%s", v);
        if (state_lookup(text, "tun", v, sizeof(v)) == 0)
            snprintf(tun, sizeof(tun), "%s", v);
    }
    LOGI("cleanup: removing nft table ip %s%s", table, dry_run ? " (dry-run)" : "");
    cmd_run_quiet(dry_run, "nft", "delete", "table", "ip", table, NULL);

    if (have_state) {
        int orig = -1;
        if (state_lookup(text, "ip_forward_orig", v, sizeof(v)) == 0 &&
            parse_int(v, &orig) == 0 && orig >= 0 && orig != 1) {
            LOGI("cleanup: restoring net.ipv4.ip_forward=%d", orig);
            sysctl_set("net.ipv4.ip_forward", orig);
        }
        char key[128];
        if (state_lookup(text, "rp_filter_all_orig", v, sizeof(v)) == 0 &&
            parse_int(v, &orig) == 0 && orig >= 0) {
            sysctl_set("net.ipv4.conf.all.rp_filter", orig);
        }
        if (state_lookup(text, "rp_filter_tun_orig", v, sizeof(v)) == 0 &&
            parse_int(v, &orig) == 0 && orig >= 0) {
            snprintf(key, sizeof(key), "net.ipv4.conf.%s.rp_filter", tun);
            sysctl_set(key, orig);
        }
        if (state_lookup(text, "accept_local_tun_orig", v, sizeof(v)) == 0 &&
            parse_int(v, &orig) == 0 && orig >= 0) {
            snprintf(key, sizeof(key), "net.ipv4.conf.%s.accept_local", tun);
            sysctl_set(key, orig);
        }
    }
    LOGI("cleanup: removing TUN %s if present", tun);
    cmd_run_quiet(dry_run, "ip", "link", "del", tun, NULL);
    if (!dry_run && o->state_file[0])
        unlink(o->state_file);
    return 0;
}

static int setup_signals(struct srv *s)
{
    sigset_t mask;
    sigemptyset(&mask);
    sigaddset(&mask, SIGINT);
    sigaddset(&mask, SIGTERM);
    sigaddset(&mask, SIGHUP);
    if (sigprocmask(SIG_BLOCK, &mask, NULL) < 0)
        return -1;
    signal(SIGPIPE, SIG_IGN);
    s->sigfd = signalfd(-1, &mask, SFD_NONBLOCK | SFD_CLOEXEC);
    return s->sigfd < 0 ? -1 : 0;
}

static void drain_signal(struct srv *s)
{
    struct signalfd_siginfo si;
    while (read(s->sigfd, &si, sizeof(si)) == sizeof(si)) {
        if (si.ssi_signo == SIGINT || si.ssi_signo == SIGTERM) {
            LOGI("received signal %u, shutting down", si.ssi_signo);
            s->stopping = true;
        } else if (si.ssi_signo == SIGHUP) {
            LOGI("SIGHUP ignored (configuration is not reloaded)");
        }
    }
}

static void session_tick(struct srv *s)
{
    uint64_t now = now_ms();
    for (uint32_t i = 0; i < s->max_conns; i++) {
        struct session *sess = &s->sessions[i];
        if (!sess->used)
            continue;
        if (sess->state != S_RUN) {
            if (now - sess->created_ms > HANDSHAKE_TIMEOUT_MS) {
                LOGW("handshake timeout for %s", sess->peer);
                session_close(s, sess, NOFRP_CLOSE_TIMEOUT, true);
            }
            continue;
        }
        if (now - sess->last_rx_ms > s->o->timeout_ms) {
            LOGW("carrier timeout for client %u (%s), closing", sess->client_id,
                 sess->peer);
            session_close(s, sess, NOFRP_CLOSE_TIMEOUT, true);
            continue;
        }
        if (now - sess->last_ping_ms >= s->o->heartbeat_ms) {
            uint8_t payload[NOFRP_PING_PAYLOAD_LEN];
            nofrp_build_ping(payload, now, rand_u64());
            if (send_frame(sess, NOFRP_T_PING, payload, sizeof(payload)) == 0) {
                sess->last_ping_ms = now;
                s->need_flush = true;
            }
        }
    }
    /* expire user space pinholes */
    for (int i = 0; i < s->npinholes;) {
        if (s->pinholes[i].expires_ms <= now) {
            nft_element(s, false, "pinhole4", s->pinholes[i].ip, 0, false);
            s->pinholes[i] = s->pinholes[--s->npinholes];
        } else {
            i++;
        }
    }
}

static void flush_all(struct srv *s)
{
    for (uint32_t i = 0; i < s->max_conns; i++) {
        struct session *sess = &s->sessions[i];
        if (!sess->used)
            continue;
        int rc = tunnel_flush(&sess->tun);
        if (rc < 0) {
            session_close(s, sess, NOFRP_CLOSE_ERROR, false);
            continue;
        }
        update_events(s, sess);
    }
}

static void accept_new(struct srv *s)
{
    for (int i = 0; i < MAX_ACCEPTS_PER_TICK; i++) {
        char peer[64];
        int fd = tcp_accept(s->lfd, peer, sizeof(peer));
        if (fd < 0)
            return;
        LOGD("accepted carrier fd %d from %s, starting TLS handshake", fd, peer);
        struct sockaddr_in sa;
        socklen_t sl = sizeof(sa);
        uint32_t peer_ip = 0;
        uint16_t peer_port = 0;
        if (getpeername(fd, (struct sockaddr *)&sa, &sl) == 0) {
            peer_ip = sa.sin_addr.s_addr;
            peer_port = ntohs(sa.sin_port);
        }
        if (auth_fail_count(s, peer_ip) >= NOFRP_AUTH_FAIL_THRESHOLD) {
            LOGW("rejecting connection from blocked address %s", peer);
            close(fd);
            continue;
        }
        struct session *sess = NULL;
        for (uint32_t k = 0; k < s->max_conns; k++) {
            if (!s->sessions[k].used) {
                sess = &s->sessions[k];
                break;
            }
        }
        if (!sess) {
            LOGW("connection limit reached, rejecting %s", peer);
            close(fd);
            continue;
        }
        memset(sess, 0, sizeof(*sess));
        sess->used = true;
        sess->slot = -1;
                sess->tun.tr.fd = -1;
        struct transport tr;
        if (tr_accept(&s->trctx, fd, 5000, &tr) < 0) {
            LOGW("TLS handshake with %s failed: %s", peer, s->trctx.err);
            close(fd);
            sess->used = false;
            continue;
        }
        snprintf(tr.peer, sizeof(tr.peer), "%s", peer);
        if (tunnel_init(&sess->tun, &tr, s->o->max_frame - NOFRP_HDR_LEN,
                        s->o->tx_queue_bytes) < 0) {
            LOGE("out of memory creating session");
            tr_close(&tr);
            sess->used = false;
            continue;
        }
        sess->owner = s;
        sess->slot = (int)(sess - s->sessions);
        sess->state = S_WAIT_HELLO;
        sess->created_ms = now_ms();
        sess->last_rx_ms = sess->created_ms;
        sess->peer_ip = peer_ip;
        sess->peer_port = peer_port;
        snprintf(sess->peer, sizeof(sess->peer), "%s", peer);
        struct epoll_event ev;
        memset(&ev, 0, sizeof(ev));
        ev.events = EPOLLIN;
        ev.data.u64 = (uint64_t)(uintptr_t)sess;
        if (epoll_ctl(s->epfd, EPOLL_CTL_ADD, sess->tun.tr.fd, &ev) < 0) {
            LOGE("epoll_ctl ADD: %s", strerror(errno));
            session_close(s, sess, NOFRP_CLOSE_ERROR, false);
            continue;
        }
        LOGI("carrier connection from %s accepted (tls=%s), waiting for HELLO", peer,
             tr.cipher);
    }
}

static void handle_session_event(struct srv *s, struct session *sess, uint32_t ev)
{
    if ((ev & EPOLLIN) && sess->used) {
        int rc = tunnel_read(&sess->tun, server_frame_cb, sess);
        LOGT("session %d read rc=%d eof=%d state=%d", sess->slot, rc,
             sess->tun.tr.eof, sess->state);
        if (rc == -2) {
            protocol_error(s, sess, "invalid frame");
            return;
        }
        if (rc == -1 || sess->tun.tr.eof) {
            LOGI("carrier connection from %s closed", sess->peer);
            session_close(s, sess, NOFRP_CLOSE_ERROR, false);
            return;
        }
    }
    if (!sess->used)
        return;
    if ((ev & (EPOLLOUT | EPOLLIN)) != 0) {
        int frc = tunnel_flush(&sess->tun);
        if (frc < 0) {
            session_close(s, sess, NOFRP_CLOSE_ERROR, false);
            return;
        }
        update_events(s, sess);
    }
}

/* ------------------------------------------------------------------ */
/* main loop                                                          */

int server_run(const struct server_opts *o)
{
    struct srv s;
    memset(&s, 0, sizeof(s));
    s.o = o;
    s.epfd = s.lfd = s.udp_fd = s.timerfd = s.sigfd = s.tun_fd = s.raw_fd = -1;
    s.max_conns = o->max_conns;
    s.orig_ip_forward = s.orig_rp_filter_all = s.orig_rp_filter_tun =
        s.orig_accept_local_tun = -1;
    s.last_stats_ms = now_ms();

    if (o->netns[0]) {
        int fd = netns_open(NOFRP_DEFAULT_NETNS_DIR, o->netns);
        if (fd < 0) {
            LOGE("cannot open netns '%s'", o->netns);
            return NOFRP_EXIT_ERROR;
        }
        if (netns_enter(fd) < 0) {
            close(fd);
            return NOFRP_EXIT_ERROR;
        }
        close(fd);
        LOGI("running inside network namespace %s", o->netns);
    }

    if (geteuid() != 0)
        LOGW("not running as root; TUN, NFQUEUE and nftables require CAP_NET_ADMIN");

    if (!ident_ok(o->iface, 16)) {
        LOGE("invalid interface name '%s'", o->iface);
        return NOFRP_EXIT_CONFIG;
    }

    if (parse_ipv4(o->public_ip, &s.public_ip) < 0) {
        LOGE("invalid public_ip");
        return NOFRP_EXIT_CONFIG;
    }
    if (iface_index(o->iface) < 0)
        LOGW("interface '%s' does not exist (yet)", o->iface);
    if (o->gro_off && !o->dry_run) {
        if (cmd_available("ethtool")) {
            if (cmd_run_silent(false, "ethtool", "-K", o->iface, "gro", "off",
                               (char *)NULL) != 0)
                LOGW("cannot disable GRO on %s (large aggregated packets may be dropped)",
                     o->iface);
            else
                LOGI("disabled GRO on %s", o->iface);
            cmd_run_silent(false, "ethtool", "-K", o->iface, "lro", "off", (char *)NULL);
        } else {
            LOGW("ethtool not found; make sure GRO/LRO is disabled on %s", o->iface);
        }
    }

    char extra[256];
    snprintf(extra, sizeof(extra), "%s", o->allowed_srcs);
    if (*extra) {
        char *items[MAX_ALLOWED];
        int n = split_csv(extra, items, MAX_ALLOWED);
        for (int i = 0; i < n; i++) {
            char *slash = strchr(items[i], '/');
            int bits = 32;
            if (slash) {
                *slash = '\0';
                if (parse_int(slash + 1, &bits) < 0 || bits < 0 || bits > 32) {
                    LOGE("invalid allowed_srcs prefix '%s'", items[i]);
                    return NOFRP_EXIT_CONFIG;
                }
            }
            uint32_t ip;
            if (parse_ipv4(items[i], &ip) < 0) {
                LOGE("invalid allowed_srcs address '%s'", items[i]);
                return NOFRP_EXIT_CONFIG;
            }
            uint32_t mask = bits == 0 ? 0 : htonl(0xffffffffu << (32 - bits));
            s.allowed[s.nallowed].net = ip & mask;
            s.allowed[s.nallowed].mask = mask;
            s.nallowed++;
        }
    }

    if (load_clients(&s) < 0)
        return NOFRP_EXIT_CONFIG;

    if (o->plaintext)
        LOGW("PLAINTEXT carrier mode enabled: tunnel traffic and tokens are NOT encrypted");

    if (o->dry_run) {
        printf("[dry-run] NoFRP server plan\n");
        printf("  public address : %s on %s\n", o->public_ip, o->iface);
        printf("  carrier        : tcp/%u (TLS: %s)\n", o->listen_port,
               o->plaintext ? "no" : "yes");
        printf("  injection      : %s", o->inject_mode);
        if (!strcmp(o->inject_mode, "tun"))
            printf(" (TUN %s at %s, mtu %u)", o->tun_name, o->tun_dev, o->mtu);
        printf("\n");
        printf("  nfqueue        : %u (data) and %u (local ICMP errors)\n",
               o->queue_num, (unsigned)o->queue_num + 1);
        printf("  sysctls        : ip_forward=1, rp_filter=0, accept_local=1 on %s\n",
               o->tun_name);
        printf("  state file     : %s\n", o->state_file);
        nft_install(&s, true);
        return NOFRP_EXIT_OK;
    }

    struct tr_tls_config tcfg;
    memset(&tcfg, 0, sizeof(tcfg));
    tcfg.server_side = true;
    tcfg.cert_file = o->cert_file[0] ? o->cert_file : NULL;
    tcfg.key_file = o->key_file[0] ? o->key_file : NULL;
    tcfg.plaintext = o->plaintext;
    if (tr_ctx_init(&s.trctx, &tcfg) < 0) {
        LOGE("TLS initialisation failed: %s", s.trctx.err);
        return NOFRP_EXIT_ERROR;
    }

    if (o->mtu > 65000) {
        LOGE("invalid mtu");
        return NOFRP_EXIT_CONFIG;
    }

    s.epfd = epoll_create1(EPOLL_CLOEXEC);
    if (s.epfd < 0) {
        LOGE("epoll_create1: %s", strerror(errno));
        goto fail;
    }
    s.scratch_cap = o->max_frame;
    s.scratch = malloc(s.scratch_cap);
    if (!s.scratch) {
        LOGE("out of memory");
        goto fail;
    }
    s.sessions = calloc(s.max_conns, sizeof(*s.sessions));
    if (!s.sessions) {
        LOGE("out of memory");
        goto fail;
    }
    for (uint32_t i = 0; i < s.max_conns; i++) {
        s.sessions[i].tun.tr.fd = -1;
        s.sessions[i].tun.tr.fd = -1;
    }

    if (setup_signals(&s) < 0) {
        LOGE("signalfd: %s", strerror(errno));
        goto fail;
    }

    s.timerfd = timerfd_create(CLOCK_MONOTONIC, TFD_NONBLOCK | TFD_CLOEXEC);
    if (s.timerfd < 0) {
        LOGE("timerfd: %s", strerror(errno));
        goto fail;
    }
    struct itimerspec its;
    memset(&its, 0, sizeof(its));
    its.it_value.tv_nsec = 100 * 1000 * 1000;
    its.it_interval.tv_nsec = 100 * 1000 * 1000;
    if (timerfd_settime(s.timerfd, 0, &its, NULL) < 0) {
        LOGE("timerfd_settime: %s", strerror(errno));
        goto fail;
    }

    s.qin = nofrp_nfq_open(o->queue_num, 8192, inbound_cb, &s);
    if (!s.qin) {
        LOGE("cannot open NFQUEUE %u", o->queue_num);
        goto fail;
    }
    s.qout = nofrp_nfq_open((uint16_t)(o->queue_num + 1), 1024, outbound_cb, &s);
    if (!s.qout) {
        LOGE("cannot open NFQUEUE %u (ICMP output)", (unsigned)o->queue_num + 1);
        goto fail;
    }

    if (setup_tun(&s, false) < 0)
        goto fail;

    s.lfd = tcp_listen(o->listen_addr, o->listen_port, o->freebind, 64);
    if (s.lfd < 0) {
        LOGE("cannot listen on the carrier port %u", o->listen_port);
        goto fail;
    }
    s.udp_fd = udp_bind(o->listen_addr, o->listen_port, o->freebind);
    if (s.udp_fd < 0)
        LOGW("carrier port %u is not available for UDP knock acknowledgements",
             o->listen_port);

    if (nft_install(&s, false) < 0)
        goto fail;
    if (setup_sysctls(&s, false) < 0)
        goto fail;
    state_write(&s);

    struct epoll_event ev;
    memset(&ev, 0, sizeof(ev));
    ev.events = EPOLLIN;
    ev.data.u64 = 1; /* listener */
    epoll_ctl(s.epfd, EPOLL_CTL_ADD, s.lfd, &ev);
    ev.data.u64 = 2; /* knock ack socket */
    if (s.udp_fd >= 0)
        epoll_ctl(s.epfd, EPOLL_CTL_ADD, s.udp_fd, &ev);
    ev.data.u64 = 3; /* inbound queue */
    epoll_ctl(s.epfd, EPOLL_CTL_ADD, nofrp_nfq_fd(s.qin), &ev);
    ev.data.u64 = 4; /* outbound/icmp queue */
    epoll_ctl(s.epfd, EPOLL_CTL_ADD, nofrp_nfq_fd(s.qout), &ev);
    ev.data.u64 = 5; /* timer */
    epoll_ctl(s.epfd, EPOLL_CTL_ADD, s.timerfd, &ev);
    ev.data.u64 = 6; /* signals */
    epoll_ctl(s.epfd, EPOLL_CTL_ADD, s.sigfd, &ev);

    LOGI("%s %s ready: public %s on %s, carrier port %u, %s injection, %u max sessions",
         NOFRP_NAME, NOFRP_VERSION_STRING, o->public_ip, o->iface, o->listen_port,
         o->inject_mode, s.max_conns);

    while (!s.stopping) {
        struct epoll_event events[32];
        int n = epoll_wait(s.epfd, events, 32, 200);
        if (n < 0) {
            if (errno == EINTR)
                continue;
            LOGE("epoll_wait: %s", strerror(errno));
            break;
        }
        for (int i = 0; i < n; i++) {
            uint64_t tag = events[i].data.u64;
            uint32_t evs = events[i].events;
            LOGT("epoll event tag=%llu events=0x%x", (unsigned long long)tag, evs);
            if (tag == 1) {
                accept_new(&s);
            } else if (tag == 2) {
                uint8_t buf[512];
                struct sockaddr_in from;
                socklen_t fl = sizeof(from);
                while (recvfrom(s.udp_fd, buf, sizeof(buf), MSG_DONTWAIT,
                                (struct sockaddr *)&from, &fl) >= 0)
                    ;
            } else if (tag == 3) {
                if (nofrp_nfq_drain(s.qin) < 0)
                    LOGW("inbound NFQUEUE drain failed");
                s.need_flush = true;
            } else if (tag == 4) {
                if (nofrp_nfq_drain(s.qout) < 0)
                    LOGW("output NFQUEUE drain failed");
                s.need_flush = true;
            } else if (tag == 5) {
                uint64_t expirations;
                while (read(s.timerfd, &expirations, sizeof(expirations)) ==
                       sizeof(expirations))
                    ;
                session_tick(&s);
            } else if (tag == 6) {
                drain_signal(&s);
            } else {
                struct session *sess = (struct session *)(uintptr_t)tag;
                handle_session_event(&s, sess, evs);
            }
        }
        if (s.need_flush) {
            s.need_flush = false;
            flush_all(&s);
        }
        uint64_t now = now_ms();
        if (now - s.last_stats_ms >= 30000) {
            s.last_stats_ms = now;
            struct session *a = active_session(&s);
            LOGI("stats: in=%llu out=%llu drop(no-session)=%llu drop(bad)=%llu "
                 "drop(backpressure)=%llu active=%u",
                 (unsigned long long)s.pkts_in, (unsigned long long)s.pkts_out,
                 (unsigned long long)s.drops_no_session,
                 (unsigned long long)s.drops_bad,
                 (unsigned long long)s.drops_backpressure,
                 a ? a->client_id : 0);
        }
    }

    LOGI("shutting down");
    for (uint32_t i = 0; i < s.max_conns; i++)
        if (s.sessions[i].used)
            session_close(&s, &s.sessions[i], NOFRP_CLOSE_SHUTDOWN, true);
    if (s.nft_installed)
        nft_remove(&s, false);
    restore_sysctls(&s);
    if (o->state_file[0])
        unlink(o->state_file);
    free(s.sessions);
    close_cleanup(&s);
    return NOFRP_EXIT_OK;

fail:
    if (s.nft_installed)
        nft_remove(&s, false);
    restore_sysctls(&s);
    if (o->state_file[0])
        unlink(o->state_file);
    if (s.sessions) {
        for (uint32_t i = 0; i < s.max_conns; i++)
            if (s.sessions[i].used)
                session_close(&s, &s.sessions[i], NOFRP_CLOSE_SHUTDOWN, false);
        free(s.sessions);
    }
    close_cleanup(&s);
    return NOFRP_EXIT_ERROR;
}
