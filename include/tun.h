/* tun.h - Linux TUN device handling (IFF_TUN | IFF_NO_PI) */
#ifndef NOFRP_TUN_H
#define NOFRP_TUN_H

#include <stdbool.h>
#include <stddef.h>
#include <sys/types.h>

#define NOFRP_TUN_NAME_MAX 16

struct nofrp_tun {
    int fd;
    char name[NOFRP_TUN_NAME_MAX];
    int mtu;
};

/* Open dev_path (normally /dev/net/tun), attach interface `name` and configure
 * MTU and IFF_UP.  The fd is non-blocking.  Returns 0 on success. */
int tun_open(struct nofrp_tun *tun, const char *dev_path, const char *name,
             int mtu, bool dry_run);

int tun_set_mtu(const char *name, int mtu);
int tun_set_up(const char *name);
void tun_close(struct nofrp_tun *tun);

/* One packet per call; returns bytes, 0 on EAGAIN, -1 on error. */
ssize_t tun_read_packet(int fd, void *buf, size_t cap);
ssize_t tun_write_packet(int fd, const void *buf, size_t len);

#endif
