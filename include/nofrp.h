/* nofrp.h - global definitions shared by all NoFRP components */
#ifndef NOFRP_NOFRP_H
#define NOFRP_NOFRP_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define NOFRP_NAME            "NoFRP"
#define NOFRP_VERSION_STRING  "1.0.0"
#define NOFRP_PROTO_VERSION   1u

/* A tunnel frame carries at most one IPv4 packet.  The IPv4 total length
 * field is 16 bit, therefore 65535 is the hard protocol limit. */
#define NOFRP_MAX_PAYLOAD     65535u
#define NOFRP_HDR_LEN         24u
#define NOFRP_MAX_FRAME       (NOFRP_HDR_LEN + NOFRP_MAX_PAYLOAD)

/* Defaults used when neither the configuration file nor the command line
 * provides a value. */
#define NOFRP_DEFAULT_MTU          1400
#define NOFRP_DEFAULT_CARRIER_PORT 7000
#define NOFRP_DEFAULT_HEARTBEAT_MS 5000
#define NOFRP_DEFAULT_TIMEOUT_MS   20000
#define NOFRP_DEFAULT_TUN_NAME     "nofrp0"
#define NOFRP_DEFAULT_SRV_TUN_NAME "nofrp-srv0"
#define NOFRP_DEFAULT_TABLE_NAME   "nofrp"
#define NOFRP_DEFAULT_QUEUE_NUM    0
#define NOFRP_DEFAULT_NETNS        "nofrp-biz"
#define NOFRP_DEFAULT_NETNS_DIR    "/run/netns"
#define NOFRP_DEFAULT_TUN_DEV      "/dev/net/tun"

/* Exit codes. */
#define NOFRP_EXIT_OK        0
#define NOFRP_EXIT_ERROR     1
#define NOFRP_EXIT_USAGE     2
#define NOFRP_EXIT_CONFIG    3
#define NOFRP_EXIT_PERM      4
#define NOFRP_EXIT_NET       5

/* Resource limits (all bounded on purpose). */
#define NOFRP_MAX_CONNS_DEFAULT    16
#define NOFRP_MAX_FRAME_DEFAULT    1600u   /* runtime frame limit, >= MTU+40 */
#define NOFRP_TXQ_MAX_DEFAULT      (4u * 1024u * 1024u)
#define NOFRP_RX_BUF_MAX           NOFRP_MAX_FRAME
#define NOFRP_KNOCK_HISTORY        64
#define NOFRP_PINHOLE_MAX          64
#define NOFRP_AUTH_FAIL_THRESHOLD  8
#define NOFRP_AUTH_FAIL_WINDOW_MS  60000

#endif /* NOFRP_NOFRP_H */
