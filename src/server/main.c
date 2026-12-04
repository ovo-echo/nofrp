/* main.c - nofrp_server command line and startup */
#include "config.h"
#include "envcheck.h"
#include "log.h"
#include "nofrp.h"
#include "server.h"
#include "util.h"

#include <errno.h>
#include <arpa/inet.h>
#include <getopt.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define F(name, type, member, cap, min, max, def, help) \
    { name, type, offsetof(struct server_opts, member), cap, min, max, def, help }

static const struct cfg_field fields[] = {
    F("listen_addr", CFG_STR, listen_addr, 64, 0, 0, "0.0.0.0", "tunnel listen address"),
    F("listen_port", CFG_U16, listen_port, 0, 1, 65535, "7000", "tunnel (carrier) TCP/UDP port"),
    F("public_ip", CFG_STR, public_ip, 32, 0, 0, NULL, "mapped public IPv4 address"),
    F("iface", CFG_STR, iface, 32, 0, 0, NULL, "physical interface receiving business traffic"),
    F("tun_name", CFG_STR, tun_name, 32, 0, 0, "nofrp-srv0", "server TUN interface name (inject_mode=tun)"),
    F("tun_dev", CFG_STR, tun_dev, 128, 0, 0, "/dev/net/tun", "TUN device path"),
    F("inject_mode", CFG_STR, inject_mode, 8, 0, 0, "tun", "inject mode: tun or raw"),
    F("mtu", CFG_U16, mtu, 0, 576, 9000, "1500", "server TUN MTU"),
    F("max_frame", CFG_U32, max_frame, 0, 64, 65559, "1600", "maximum accepted frame payload"),
    F("queue_num", CFG_U16, queue_num, 0, 0, 65530, "0", "NFQUEUE number (uses +1 for ICMP output)"),
    F("table_name", CFG_STR, table_name, 32, 0, 0, "nofrp", "nftables table name"),
    F("manage_ports", CFG_STR, manage_ports, 256, 0, 0, "22", "ports delivered locally (management), comma list"),
    F("client_file", CFG_STR, client_file, 256, 0, 0, "/etc/nofrp/clients.conf", "client id/token file"),
    F("cert_file", CFG_STR, cert_file, 256, 0, 0, NULL, "TLS certificate (PEM)"),
    F("key_file", CFG_STR, key_file, 256, 0, 0, NULL, "TLS private key (PEM)"),
    F("plaintext", CFG_BOOL, plaintext, 0, 0, 0, "no", "EXPERIMENTAL: disable TLS on the carrier"),
    F("freebind", CFG_BOOL, freebind, 0, 0, 0, "no", "bind non local addresses (IP_FREEBIND)"),
    F("heartbeat_ms", CFG_U32, heartbeat_ms, 0, 100, 3600000, "5000", "heartbeat interval"),
    F("timeout_ms", CFG_U32, timeout_ms, 0, 500, 7200000, "20000", "carrier dead timeout"),
    F("max_conns", CFG_U32, max_conns, 0, 1, 1024, "16", "maximum concurrent sessions"),
    F("tx_queue_bytes", CFG_U32, tx_queue_bytes, 0, 65536, 268435456, "4194304", "per session send queue limit"),
    F("netns", CFG_STR, netns, 64, 0, 0, "", "enter this network namespace at startup"),
    F("sysctl_auto", CFG_BOOL, sysctl_auto, 0, 0, 0, "yes", "adjust forwarding sysctls for inject_mode=tun"),
    F("allowed_srcs", CFG_STR, allowed_srcs, 256, 0, 0, "", "extra allowed source prefixes for client packets"),
    F("knock", CFG_BOOL, knock, 0, 0, 0, "yes", "enable UDP knock + pinhole carrier identification"),
    F("fix_checksums", CFG_BOOL, fix_checksums, 0, 0, 0, "yes", "recompute IP/TCP/UDP checksums before injecting"),
    F("gro_off", CFG_BOOL, gro_off, 0, 0, 0, "yes", "disable GRO/LRO on the capture interface"),
    F("pinhole_ms", CFG_U32, pinhole_ms, 0, 1000, 600000, "30000", "carrier SYN pinhole lifetime"),
    F("state_file", CFG_STR, state_file, 256, 0, 0, "/run/nofrp/server.state", "state file for crash recovery"),
    F("runtime_dir", CFG_STR, runtime_dir, 256, 0, 0, "/run/nofrp", "directory for temporary nft files"),
    F("log_level", CFG_LEVEL, log_level, 0, 0, 0, "info", "log level: error|warn|info|debug|trace"),
    F("log_color", CFG_BOOL, log_color, 0, 0, 0, "yes", "colored log output on a tty"),
};

const struct cfg_spec server_cfg_spec = {
    .app = "nofrp_server",
    .usage = "nofrp_server [options] [--config FILE]",
    .description = "NoFRP public server: transparent IPv4 tunnel endpoint",
    .fields = fields,
    .nfields = sizeof(fields) / sizeof(fields[0]),
    .struct_size = sizeof(struct server_opts),
};

static int validate(const struct server_opts *o, char *err, size_t cap)
{
    if (!o->public_ip[0]) {
        snprintf(err, cap, "public_ip is required");
        return -1;
    }
    uint32_t ip;
    if (parse_ipv4(o->public_ip, &ip) < 0) {
        snprintf(err, cap, "invalid public_ip '%s'", o->public_ip);
        return -1;
    }
    uint32_t host = ntohl(ip);
    if ((host >> 24) == 127 || (host >> 24) == 0) {
        snprintf(err, cap, "public_ip must be a routable IPv4 address");
        return -1;
    }
    if (!o->iface[0]) {
        snprintf(err, cap, "iface is required");
        return -1;
    }
    if (strcmp(o->inject_mode, "tun") && strcmp(o->inject_mode, "raw")) {
        snprintf(err, cap, "inject_mode must be 'tun' or 'raw'");
        return -1;
    }
    if (!o->plaintext && (!o->cert_file[0] || !o->key_file[0])) {
        snprintf(err, cap, "TLS requires cert_file and key_file (or --plaintext in a lab only)");
        return -1;
    }
    if (o->max_frame > NOFRP_MAX_FRAME) {
        snprintf(err, cap, "max_frame is too large");
        return -1;
    }
    if (o->mtu + 40 > o->max_frame) {
        snprintf(err, cap, "max_frame (%u) must be at least mtu (%u) + 40", o->max_frame, o->mtu);
        return -1;
    }
    if (o->timeout_ms < o->heartbeat_ms * 2) {
        snprintf(err, cap, "timeout_ms must be at least twice heartbeat_ms");
        return -1;
    }
    for (const char *p = o->table_name; *p; p++) {
        if (!(('a' <= *p && *p <= 'z') || ('A' <= *p && *p <= 'Z') ||
              ('0' <= *p && *p <= '9') || *p == '_')) {
            snprintf(err, cap, "table_name may only contain letters, digits and '_'");
            return -1;
        }
    }
    return 0;
}

int main(int argc, char **argv)
{
    struct server_opts opts;
    struct cfg_meta meta;
    char err[512] = "";

    if (cfg_load(&server_cfg_spec, &opts, argc, argv, &meta, err, sizeof(err)) < 0) {
        fprintf(stderr, "%s: %s\n", server_cfg_spec.app, err);
        return NOFRP_EXIT_CONFIG;
    }
    if (meta.want_help) {
        cfg_print_help(&server_cfg_spec, fields, sizeof(fields) / sizeof(fields[0]), stdout);
        return NOFRP_EXIT_OK;
    }
    if (meta.want_version) {
        printf("%s %s (protocol %u)\n", NOFRP_NAME, NOFRP_VERSION_STRING, NOFRP_PROTO_VERSION);
        return NOFRP_EXIT_OK;
    }
    log_init("server", opts.log_level, opts.log_color);
    if (opts.client_file[0]) {
        struct stat st;
        if (stat(opts.client_file, &st) == 0 && (st.st_mode & 077))
            LOGW("client file %s is accessible by group/others (mode %03o)",
                 opts.client_file, st.st_mode & 0777);
    }
    if (validate(&opts, err, sizeof(err)) < 0) {
        LOGE("%s", err);
        return NOFRP_EXIT_CONFIG;
    }
    opts.dry_run = meta.dry_run;
    if (meta.want_print) {
        cfg_print_values(&server_cfg_spec, &opts, stdout);
        return NOFRP_EXIT_OK;
    }
    if (meta.want_env_check) {
        int rc = server_check_env(&opts);
        return rc == 0 ? NOFRP_EXIT_OK : NOFRP_EXIT_NET;
    }
    if (meta.want_cleanup)
        return server_cleanup(&opts, meta.dry_run) == 0 ? NOFRP_EXIT_OK : NOFRP_EXIT_ERROR;
    if (meta.want_check) {
        char path[256];
        snprintf(path, sizeof(path), "%s", opts.state_file);
        printf("configuration OK\n");
        printf("  public_ip   = %s\n", opts.public_ip);
        printf("  iface       = %s\n", opts.iface);
        printf("  carrier     = %s:%u\n", opts.listen_addr, opts.listen_port);
        printf("  inject_mode = %s\n", opts.inject_mode);
        printf("  tls         = %s\n", opts.plaintext ? "plaintext (unsafe)" : "enabled");
        printf("  state_file  = %s\n", path);
        return NOFRP_EXIT_OK;
    }
    return server_run(&opts);
}
