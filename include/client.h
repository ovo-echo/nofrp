/* client.h - NoFRP private-side client */
#ifndef NOFRP_CLIENT_H
#define NOFRP_CLIENT_H

#include "config.h"
#include "log.h"
#include "nofrp.h"

#include <stdbool.h>
#include <stdint.h>

struct client_opts {
    char server_host[256];
    uint16_t server_port;
    char public_ip[32];
    uint32_t client_id;
    char token[80];
    char tun_name[32];
    char tun_dev[128];
    char netns[64];
    char netns_dir[256];
    bool create_netns;
    bool keep_netns;
    uint16_t mtu;
    uint32_t max_frame;
    uint32_t heartbeat_ms;
    uint32_t timeout_ms;
    uint32_t reconnect_min_ms;
    uint32_t reconnect_max_ms;
    uint32_t tx_queue_bytes;
    char tls_ca[256];
    char tls_fingerprint[128];
    bool tls_insecure;
    bool plaintext;
    bool knock;
    char state_file[256];
    enum nofrp_log_level log_level;
    bool log_color;
    bool dry_run;
};

extern const struct cfg_spec client_cfg_spec;

int client_run(const struct client_opts *opts);
int client_cleanup(const struct client_opts *opts, bool dry_run);

#endif
