/* envcheck.c - runtime environment checks (--check-env) */
#include "envcheck.h"
#include "ipcmd.h"
#include "log.h"
#include "netns.h"
#include "sysctl.h"
#include "util.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <stdarg.h>
#include <netinet/in.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

static int g_bad;

static void ok(const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    printf("  ok:   ");
    vprintf(fmt, ap);
    printf("\n");
    va_end(ap);
}

static void warn(const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    printf("  warn: ");
    vprintf(fmt, ap);
    printf("\n");
    va_end(ap);
}

static void bad(const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    printf("  FAIL: ");
    vprintf(fmt, ap);
    printf("\n");
    va_end(ap);
    g_bad = 1;
}

static int mkdir_p(const char *dir)
{
    char tmp[512];
    snprintf(tmp, sizeof(tmp), "%s", dir);
    size_t len = strlen(tmp);
    if (len == 0 || len >= sizeof(tmp))
        return -1;
    if (tmp[len - 1] == '/')
        tmp[len - 1] = '\0';
    for (char *p = tmp + 1; *p; p++) {
        if (*p == '/') {
            *p = '\0';
            if (mkdir(tmp, 0755) < 0 && errno != EEXIST)
                return -1;
            *p = '/';
        }
    }
    if (mkdir(tmp, 0755) < 0 && errno != EEXIST)
        return -1;
    return 0;
}

static int tcp_port_free(const char *addr, uint16_t port)
{
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_port = htons(port);
    if (!addr || !strcmp(addr, "0.0.0.0")) {
        sa.sin_addr.s_addr = INADDR_ANY;
    } else if (inet_pton(AF_INET, addr, &sa.sin_addr) != 1) {
        return -1;
    }
    int fd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0)
        return -1;
    int one = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    int rc = bind(fd, (struct sockaddr *)&sa, sizeof(sa));
    int err = errno;
    close(fd);
    return rc == 0 ? 0 : -err;
}

int server_check_env(const struct server_opts *o)
{
    g_bad = 0;
    printf("NoFRP server environment check\n");
    if (geteuid() == 0)
        ok("running as root");
    else
        warn("not root: TUN/NFQUEUE/nftables/sysctl require CAP_NET_ADMIN");
    if (iface_index(o->iface) >= 0) {
        ok("interface %s exists", o->iface);
        char addr[1024];
        char *argv[] = { (char *)"ip", (char *)"-4", (char *)"addr", (char *)"show",
                         (char *)"dev", (char *)o->iface, NULL };
        if (cmd_capture("ip", argv, addr, sizeof(addr)) == 0) {
            char needle[64];
            snprintf(needle, sizeof(needle), "inet %s/", o->public_ip);
            if (strstr(addr, needle))
                ok("%s is configured on %s", o->public_ip, o->iface);
            else
                warn("%s is not configured on %s (1:1 NAT needs additional DNAT)",
                     o->public_ip, o->iface);
        }
    } else {
        bad("interface %s does not exist", o->iface);
    }
    if (!strcmp(o->inject_mode, "raw")) {
        ok("injection mode raw (no TUN required)");
    } else if (path_exists(o->tun_dev)) {
        ok("TUN device node %s exists", o->tun_dev);
    } else {
        bad("TUN device node %s is missing (load the tun module)", o->tun_dev);
    }
    if (cmd_available("ip")) ok("iproute2 found"); else bad("iproute2 (ip) not found");
    if (cmd_available("nft")) ok("nftables (nft) found"); else bad("nftables (nft) not found");
    if (cmd_available("ethtool")) ok("ethtool found"); else warn("ethtool not found (GRO cannot be disabled automatically)");
    if (path_exists(o->cert_file) && path_exists(o->key_file))
        ok("TLS certificate and key are present");
    else if (!o->plaintext)
        bad("TLS certificate/key missing (or use plaintext=yes in a lab)");
    if (path_exists(o->client_file)) {
        struct stat st;
        if (stat(o->client_file, &st) == 0 && (st.st_mode & 077))
            warn("client file %s is group/other accessible", o->client_file);
        else
            ok("client file %s is present and private", o->client_file);
    } else {
        bad("client file %s is missing", o->client_file);
    }
    int r = tcp_port_free(o->listen_addr, o->listen_port);
    if (r == 0)
        ok("carrier port %u is free to bind", o->listen_port);
    else
        bad("cannot bind %s:%u (%s)", o->listen_addr, o->listen_port, strerror(-r));
    int fwd = -1;
    if (sysctl_get("net.ipv4.ip_forward", &fwd) == 0) {
        if (strcmp(o->inject_mode, "tun") != 0)
            ok("inject_mode=raw, IPv4 forwarding not required (currently %d)", fwd);
        else if (fwd == 1)
            ok("IPv4 forwarding is enabled");
        else if (o->sysctl_auto)
            warn("IPv4 forwarding is disabled; it will be enabled at startup");
        else
            bad("IPv4 forwarding is disabled and sysctl_auto=no");
    }
    char cap[512];
    char *argv[] = { (char *)"nft", (char *)"list", (char *)"tables", NULL };
    if (cmd_capture("nft", argv, cap, sizeof(cap)) == 0 &&
        strstr(cap, "table ip nofrp"))
        warn("an nftables table 'nofrp' already exists (leftover?)");
    printf("%s\n", g_bad ? "environment check FAILED" : "environment check OK");
    return g_bad;
}

int client_check_env(const struct client_opts *o)
{
    g_bad = 0;
    printf("NoFRP client environment check\n");
    if (geteuid() == 0)
        ok("running as root");
    else
        warn("not root: netns/TUN require CAP_SYS_ADMIN/CAP_NET_ADMIN");
    if (path_exists(o->tun_dev))
        ok("TUN device node %s exists", o->tun_dev);
    else
        bad("TUN device node %s is missing", o->tun_dev);
    if (netns_exists(o->netns_dir, o->netns)) {
        ok("business namespace %s already exists", o->netns);
    } else if (o->create_netns) {
        ok("business namespace %s will be created", o->netns);
    } else {
        bad("business namespace %s does not exist and create_netns=no", o->netns);
    }
    if (access(o->netns_dir, W_OK) == 0) {
        ok("namespace directory %s is writable", o->netns_dir);
    } else if (o->create_netns && mkdir_p(o->netns_dir) == 0 &&
               access(o->netns_dir, W_OK) == 0) {
        ok("namespace directory %s created", o->netns_dir);
    } else {
        bad("namespace directory %s is not writable", o->netns_dir);
    }

    struct addrinfo hints, *res = NULL;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;
    char port[8];
    snprintf(port, sizeof(port), "%u", o->server_port);
    if (getaddrinfo(o->server_host, port, &hints, &res) == 0 && res) {
        char ip[INET_ADDRSTRLEN] = "?";
        struct sockaddr_in *sa = (struct sockaddr_in *)res->ai_addr;
        inet_ntop(AF_INET, &sa->sin_addr, ip, sizeof(ip));
        ok("server %s resolves to %s", o->server_host, ip);
        freeaddrinfo(res);
    } else {
        bad("cannot resolve server %s", o->server_host);
    }
    char out[512];
    char *argv[] = { (char *)"ip", (char *)"route", (char *)"get", (char *)o->server_host,
                     NULL };
    if (cmd_capture("ip", argv, out, sizeof(out)) == 0)
        printf("  ok:   route to the server: %s\n", out);
    else
        warn("no route to %s in the current namespace", o->server_host);
    if (!o->plaintext && !o->tls_ca[0] && !o->tls_fingerprint[0])
        bad("no TLS pinning configured (tls_fingerprint or tls_ca)");
    printf("%s\n", g_bad ? "environment check FAILED" : "environment check OK");
    return g_bad;
}
