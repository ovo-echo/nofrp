/* server.h - NoFRP public server */
#ifndef NOFRP_SERVER_H
#define NOFRP_SERVER_H

#include "config.h"
#include "log.h"
#include "nofrp.h"

#include <stdbool.h>
#include <stdint.h>

struct server_opts {
    char listen_addr[64];
    uint16_t listen_port;
    char public_ip[32];
    char iface[32];
    char tun_name[32];
    char tun_dev[128];
    char inject_mode[8];
    uint16_t mtu;
    uint32_t max_frame;
    uint16_t queue_num;
    char table_name[32];
    char manage_ports[256];
    char client_file[256];
    char cert_file[256];
    char key_file[256];
    bool plaintext;
    bool freebind;
    uint32_t heartbeat_ms;
    uint32_t timeout_ms;
    uint32_t max_conns;
    uint32_t tx_queue_bytes;
    char netns[64];
    bool sysctl_auto;
    char allowed_srcs[256];
    bool knock;
    bool fix_checksums;
    bool gro_off;
    uint32_t pinhole_ms;
    char state_file[256];
    char runtime_dir[256];
    enum nofrp_log_level log_level;
    bool log_color;
    bool dry_run;
};

extern const struct cfg_spec server_cfg_spec;

int server_run(const struct server_opts *opts);
int server_cleanup(const struct server_opts *opts, bool dry_run);

#endif
