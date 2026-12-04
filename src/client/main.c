/* main.c - nofrp_client command line and startup */
#include "client.h"
#include "config.h"
#include "envcheck.h"
#include "log.h"
#include "netns.h"
#include "nofrp.h"
#include "util.h"

#include <arpa/inet.h>
#include <getopt.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

#define F(name, type, member, cap, min, max, def, help) \
    { name, type, offsetof(struct client_opts, member), cap, min, max, def, help }

static const struct cfg_field fields[] = {
    F("server_host", CFG_STR, server_host, 256, 0, 0, NULL, "public server address"),
    F("server_port", CFG_U16, server_port, 0, 1, 65535, "7000", "public server carrier port"),
    F("public_ip", CFG_STR, public_ip, 32, 0, 0, NULL, "public IPv4 address mapped to this client"),
    F("client_id", CFG_U32, client_id, 0, 1, UINT32_MAX, NULL, "numeric client identity"),
    F("token", CFG_STR, token, 80, 0, 0, NULL, "pre shared token (64 hex characters)"),
    F("tun_name", CFG_STR, tun_name, 32, 0, 0, "nofrp0", "TUN interface name inside the business namespace"),
    F("tun_dev", CFG_STR, tun_dev, 128, 0, 0, "/dev/net/tun", "TUN device path"),
    F("netns", CFG_STR, netns, 64, 0, 0, "nofrp-biz", "business network namespace name"),
    F("netns_dir", CFG_STR, netns_dir, 256, 0, 0, "/run/netns", "network namespace mount directory"),
    F("create_netns", CFG_BOOL, create_netns, 0, 0, 0, "yes", "create the business namespace if missing"),
    F("keep_netns", CFG_BOOL, keep_netns, 0, 0, 0, "no", "keep the business namespace on exit"),
    F("mtu", CFG_U16, mtu, 0, 576, 9000, "1400", "TUN MTU (must fit inside the carrier path MTU)"),
    F("max_frame", CFG_U32, max_frame, 0, 64, 65559, "1600", "maximum frame payload"),
    F("heartbeat_ms", CFG_U32, heartbeat_ms, 0, 100, 3600000, "5000", "heartbeat interval"),
    F("timeout_ms", CFG_U32, timeout_ms, 0, 500, 7200000, "20000", "carrier dead timeout"),
    F("reconnect_min_ms", CFG_U32, reconnect_min_ms, 0, 100, 600000, "1000", "initial reconnect delay"),
    F("reconnect_max_ms", CFG_U32, reconnect_max_ms, 0, 100, 3600000, "30000", "maximum reconnect delay"),
    F("tx_queue_bytes", CFG_U32, tx_queue_bytes, 0, 65536, 268435456, "4194304", "send queue limit"),
    F("tls_ca", CFG_STR, tls_ca, 256, 0, 0, "", "CA bundle used to verify the server certificate"),
    F("tls_fingerprint", CFG_STR, tls_fingerprint, 128, 0, 0, "", "pinned SHA-256 certificate fingerprint (hex)"),
    F("tls_insecure", CFG_BOOL, tls_insecure, 0, 0, 0, "no", "EXPERIMENTAL: disable TLS peer verification"),
    F("plaintext", CFG_BOOL, plaintext, 0, 0, 0, "no", "EXPERIMENTAL: disable TLS on the carrier"),
    F("knock", CFG_BOOL, knock, 0, 0, 0, "yes", "send the signed UDP knock before connecting"),
    F("state_file", CFG_STR, state_file, 256, 0, 0, "/run/nofrp/client.state", "state file for crash recovery"),
    F("log_level", CFG_LEVEL, log_level, 0, 0, 0, "info", "log level: error|warn|info|debug|trace"),
    F("log_color", CFG_BOOL, log_color, 0, 0, 0, "yes", "colored log output on a tty"),
};

const struct cfg_spec client_cfg_spec = {
    .app = "nofrp_client",
    .usage = "nofrp_client [options] [--config FILE]\n"
             "       nofrp_client exec [options] -- COMMAND [ARGS...]",
    .description = "NoFRP client: transparent IPv4 tunnel for a private network",
    .fields = fields,
    .nfields = sizeof(fields) / sizeof(fields[0]),
    .struct_size = sizeof(struct client_opts),
};

static int validate(const struct client_opts *o, char *err, size_t cap)
{
    uint32_t ip;
    if (!o->server_host[0]) {
        snprintf(err, cap, "server_host is required");
        return -1;
    }
    if (parse_ipv4(o->public_ip, &ip) < 0) {
        snprintf(err, cap, "public_ip is required and must be a valid IPv4 address");
        return -1;
    }
    if (o->client_id == 0) {
        snprintf(err, cap, "client_id is required");
        return -1;
    }
    uint8_t tok[32];
    size_t tlen = 0;
    if (hex_decode(o->token, tok, sizeof(tok), &tlen) < 0 || tlen != 32) {
        snprintf(err, cap, "token must be 64 hex characters");
        return -1;
    }
    if (!netns_name_valid(o->netns)) {
        snprintf(err, cap, "invalid netns name '%s'", o->netns);
        return -1;
    }
    if (!strcmp(o->tun_name, "lo") || !strcmp(o->tun_name, "eth0")) {
        snprintf(err, cap, "refusing dangerous tun_name '%s'", o->tun_name);
        return -1;
    }
    if (o->timeout_ms < o->heartbeat_ms * 2) {
        snprintf(err, cap, "timeout_ms must be at least twice heartbeat_ms");
        return -1;
    }
    if (o->reconnect_max_ms < o->reconnect_min_ms) {
        snprintf(err, cap, "reconnect_max_ms must be >= reconnect_min_ms");
        return -1;
    }
    if (!o->plaintext) {
        if (!o->tls_ca[0] && !o->tls_fingerprint[0] && !o->tls_insecure) {
            snprintf(err, cap,
                     "configure tls_ca or tls_fingerprint (or explicitly --tls-insecure)");
            return -1;
        }
    }
    if (o->mtu + 40 > o->max_frame) {
        snprintf(err, cap, "max_frame must be at least mtu + 40");
        return -1;
    }
    return 0;
}

static int run_exec(int argc, char **argv)
{
    /* nofrp_client exec [options] -- command... */
    char **cfg_argv = calloc((size_t)argc + 1, sizeof(char *));
    if (!cfg_argv)
        return NOFRP_EXIT_ERROR;
    int n = 0;
    cfg_argv[n++] = argv[0];
    int sep = -1;
    for (int i = 2; i < argc; i++) {
        if (!strcmp(argv[i], "--")) {
            sep = i;
            break;
        }
        cfg_argv[n++] = argv[i];
    }
    if (sep < 0 || sep + 1 >= argc) {
        fprintf(stderr, "usage: %s exec [options] -- command [args...]\n", argv[0]);
        free(cfg_argv);
        return NOFRP_EXIT_USAGE;
    }
    struct client_opts opts;
    struct cfg_meta meta;
    char err[512];
    if (cfg_load(&client_cfg_spec, &opts, n, cfg_argv, &meta, err, sizeof(err)) < 0) {
        fprintf(stderr, "%s: %s\n", argv[0], err);
        free(cfg_argv);
        return NOFRP_EXIT_CONFIG;
    }
    free(cfg_argv);
    log_init("client", NOFRP_LOG_INFO, true);
    char **cmd = &argv[sep + 1];
    return netns_exec(opts.netns_dir, opts.netns, cmd) == 0 ? NOFRP_EXIT_OK
                                                           : NOFRP_EXIT_ERROR;
}

int main(int argc, char **argv)
{
    if (argc > 1 && !strcmp(argv[1], "exec"))
        return run_exec(argc, argv);

    struct client_opts opts;
    struct cfg_meta meta;
    char err[512] = "";
    if (cfg_load(&client_cfg_spec, &opts, argc, argv, &meta, err, sizeof(err)) < 0) {
        fprintf(stderr, "%s: %s\n", client_cfg_spec.app, err);
        return NOFRP_EXIT_CONFIG;
    }
    if (meta.want_help) {
        cfg_print_help(&client_cfg_spec, fields, sizeof(fields) / sizeof(fields[0]), stdout);
        return NOFRP_EXIT_OK;
    }
    if (meta.want_version) {
        printf("%s %s (protocol %u)\n", NOFRP_NAME, NOFRP_VERSION_STRING, NOFRP_PROTO_VERSION);
        return NOFRP_EXIT_OK;
    }
    log_init("client", opts.log_level, opts.log_color);
    if (meta.config_path) {
        struct stat st;
        if (stat(meta.config_path, &st) == 0 && (st.st_mode & 077))
            LOGW("configuration file %s is accessible by group/others (mode %03o)",
                 meta.config_path, st.st_mode & 0777);
    }
    if (validate(&opts, err, sizeof(err)) < 0) {
        LOGE("%s", err);
        return NOFRP_EXIT_CONFIG;
    }
    opts.dry_run = meta.dry_run;
    if (meta.want_print) {
        cfg_print_values(&client_cfg_spec, &opts, stdout);
        return NOFRP_EXIT_OK;
    }
    if (meta.want_env_check) {
        int rc = client_check_env(&opts);
        return rc == 0 ? NOFRP_EXIT_OK : NOFRP_EXIT_NET;
    }
    if (meta.want_cleanup)
        return client_cleanup(&opts, meta.dry_run) == 0 ? NOFRP_EXIT_OK : NOFRP_EXIT_ERROR;
    if (meta.want_check) {
        printf("configuration OK\n");
        printf("  server      = %s:%u\n", opts.server_host, opts.server_port);
        printf("  public_ip   = %s\n", opts.public_ip);
        printf("  client_id   = %u\n", opts.client_id);
        printf("  netns       = %s (%s)\n", opts.netns, opts.netns_dir);
        printf("  tun         = %s mtu %u\n", opts.tun_name, opts.mtu);
        printf("  tls         = %s\n", opts.plaintext ? "plaintext (unsafe)" : "enabled");
        return NOFRP_EXIT_OK;
    }
    return client_run(&opts);
}
