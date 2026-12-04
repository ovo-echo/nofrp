/* tun.c - Linux TUN device handling */
#include "tun.h"
#include "log.h"
#include "util.h"

#include <errno.h>
#include <fcntl.h>
#include <linux/if.h>
#include <linux/if_tun.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <unistd.h>

int tun_set_mtu(const char *name, int mtu)
{
    int fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (fd < 0)
        return -1;
    struct ifreq ifr;
    memset(&ifr, 0, sizeof(ifr));
    snprintf(ifr.ifr_name, sizeof(ifr.ifr_name), "%s", name);
    ifr.ifr_mtu = mtu;
    int rc = ioctl(fd, SIOCSIFMTU, &ifr);
    close(fd);
    if (rc < 0)
        LOGE("SIOCSIFMTU(%s, %d): %s", name, mtu, strerror(errno));
    return rc < 0 ? -1 : 0;
}

int tun_set_up(const char *name)
{
    int fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (fd < 0)
        return -1;
    struct ifreq ifr;
    memset(&ifr, 0, sizeof(ifr));
    snprintf(ifr.ifr_name, sizeof(ifr.ifr_name), "%s", name);
    if (ioctl(fd, SIOCGIFFLAGS, &ifr) < 0) {
        close(fd);
        return -1;
    }
    ifr.ifr_flags |= IFF_UP | IFF_RUNNING;
    int rc = ioctl(fd, SIOCSIFFLAGS, &ifr);
    close(fd);
    return rc < 0 ? -1 : 0;
}

int tun_open(struct nofrp_tun *tun, const char *dev_path, const char *name,
             int mtu, bool dry_run)
{
    if (!tun || !dev_path || !name)
        return -1;
    memset(tun, 0, sizeof(*tun));
    tun->fd = -1;
    tun->mtu = mtu;
    snprintf(tun->name, sizeof(tun->name), "%s", name);

    if (dry_run) {
        LOGI("[dry-run] open TUN %s on %s, mtu %d, set up", name, dev_path, mtu);
        return 0;
    }

    int fd = open(dev_path, O_RDWR | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0) {
        LOGE("open %s: %s (is the tun module loaded and are you root?)", dev_path,
             strerror(errno));
        return -1;
    }
    struct ifreq ifr;
    memset(&ifr, 0, sizeof(ifr));
    ifr.ifr_flags = IFF_TUN | IFF_NO_PI;
    snprintf(ifr.ifr_name, sizeof(ifr.ifr_name), "%s", name);
    if (ioctl(fd, TUNSETIFF, &ifr) < 0) {
        LOGE("TUNSETIFF(%s): %s", name, strerror(errno));
        close(fd);
        return -1;
    }
    snprintf(tun->name, sizeof(tun->name), "%s", ifr.ifr_name);

    if (mtu > 0 && tun_set_mtu(tun->name, mtu) < 0) {
        close(fd);
        return -1;
    }
    if (tun_set_up(tun->name) < 0) {
        LOGE("cannot bring %s up: %s", tun->name, strerror(errno));
        close(fd);
        return -1;
    }
    tun->fd = fd;
    LOGI("TUN %s ready (mtu %d)", tun->name, mtu);
    return 0;
}

void tun_close(struct nofrp_tun *tun)
{
    if (tun && tun->fd >= 0) {
        close(tun->fd);
        tun->fd = -1;
    }
}

ssize_t tun_read_packet(int fd, void *buf, size_t cap)
{
    if (fd < 0)
        return -1;
    return read(fd, buf, cap);
}

ssize_t tun_write_packet(int fd, const void *buf, size_t len)
{
    if (fd < 0)
        return -1;
    return write(fd, buf, len);
}
