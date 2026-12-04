/* util.c - small, dependency free helpers */
#include "util.h"
#include "log.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <net/if.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/random.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <time.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <unistd.h>

uint64_t now_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000ull + (uint64_t)ts.tv_nsec / 1000000ull;
}

uint64_t now_us(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000ull + (uint64_t)ts.tv_nsec / 1000ull;
}

uint64_t wall_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    return (uint64_t)ts.tv_sec * 1000ull + (uint64_t)ts.tv_nsec / 1000000ull;
}

int rand_bytes(void *buf, size_t len)
{
    uint8_t *p = buf;
    size_t done = 0;
    while (done < len) {
        ssize_t n = getrandom(p + done, len - done, 0);
        if (n < 0) {
            if (errno == EINTR)
                continue;
            return -1;
        }
        if (n == 0)
            return -1;
        done += (size_t)n;
    }
    return 0;
}

uint64_t rand_u64(void)
{
    uint64_t v = 0;
    if (rand_bytes(&v, sizeof(v)) < 0)
        v = now_us() ^ ((uint64_t)getpid() << 32);
    return v;
}

static int parse_uint_str(const char *s, unsigned long long max, uint64_t *out)
{
    if (!s || !*s)
        return -1;
    errno = 0;
    char *end = NULL;
    unsigned long long v = strtoull(s, &end, 0);
    if (errno != 0 || !end || *end != '\0' || end == s)
        return -1;
    if (v > max)
        return -1;
    *out = (uint64_t)v;
    return 0;
}

int parse_u16(const char *s, uint16_t *out)
{
    uint64_t v;
    if (parse_uint_str(s, UINT16_MAX, &v) < 0)
        return -1;
    *out = (uint16_t)v;
    return 0;
}

int parse_u32(const char *s, uint32_t *out)
{
    uint64_t v;
    if (parse_uint_str(s, UINT32_MAX, &v) < 0)
        return -1;
    *out = (uint32_t)v;
    return 0;
}

int parse_u64(const char *s, uint64_t *out)
{
    return parse_uint_str(s, UINT64_MAX, out);
}

int parse_int(const char *s, int *out)
{
    uint64_t v;
    if (!s || !*s)
        return -1;
    errno = 0;
    char *end = NULL;
    long l = strtol(s, &end, 0);
    if (errno != 0 || !end || *end != '\0' || end == s || l < INT32_MIN || l > INT32_MAX)
        return -1;
    v = (uint64_t)l;
    *out = (int)v;
    return 0;
}

int parse_bool(const char *s, bool *out)
{
    if (!s)
        return -1;
    if (!strcasecmp(s, "1") || !strcasecmp(s, "yes") || !strcasecmp(s, "true") ||
        !strcasecmp(s, "on")) {
        *out = true;
        return 0;
    }
    if (!strcasecmp(s, "0") || !strcasecmp(s, "no") || !strcasecmp(s, "false") ||
        !strcasecmp(s, "off")) {
        *out = false;
        return 0;
    }
    return -1;
}

int parse_size(const char *s, uint64_t *out)
{
    if (!s || !*s)
        return -1;
    errno = 0;
    char *end = NULL;
    unsigned long long v = strtoull(s, &end, 0);
    if (errno != 0 || end == s)
        return -1;
    uint64_t mult = 1;
    if (*end) {
        switch (tolower((unsigned char)*end)) {
        case 'k': mult = 1024ull; break;
        case 'm': mult = 1024ull * 1024ull; break;
        case 'g': mult = 1024ull * 1024ull * 1024ull; break;
        default: return -1;
        }
        end++;
        if (*end)
            return -1;
    }
    if (v > UINT64_MAX / mult)
        return -1;
    *out = (uint64_t)v * mult;
    return 0;
}

int parse_ipv4(const char *s, uint32_t *out_be)
{
    struct in_addr a;
    if (!s || inet_pton(AF_INET, s, &a) != 1)
        return -1;
    *out_be = a.s_addr;
    return 0;
}

static int hexval(int c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

int hex_encode(const uint8_t *in, size_t len, char *out, size_t out_cap)
{
    static const char d[] = "0123456789abcdef";
    if (out_cap < len * 2 + 1)
        return -1;
    for (size_t i = 0; i < len; i++) {
        out[i * 2] = d[in[i] >> 4];
        out[i * 2 + 1] = d[in[i] & 0x0f];
    }
    out[len * 2] = '\0';
    return 0;
}

int hex_decode(const char *in, uint8_t *out, size_t out_cap, size_t *out_len)
{
    if (!in || !out || !out_len)
        return -1;
    size_t n = strlen(in);
    if ((n & 1) || n / 2 > out_cap)
        return -1;
    for (size_t i = 0; i < n / 2; i++) {
        int hi = hexval((unsigned char)in[i * 2]);
        int lo = hexval((unsigned char)in[i * 2 + 1]);
        if (hi < 0 || lo < 0)
            return -1;
        out[i] = (uint8_t)((hi << 4) | lo);
    }
    *out_len = n / 2;
    return 0;
}

bool ct_equal(const void *a, const void *b, size_t len)
{
    const volatile uint8_t *x = a, *y = b;
    uint8_t diff = 0;
    for (size_t i = 0; i < len; i++)
        diff |= (uint8_t)(x[i] ^ y[i]);
    return diff == 0;
}

char *str_trim(char *s)
{
    if (!s)
        return NULL;
    while (*s && isspace((unsigned char)*s))
        s++;
    char *end = s + strlen(s);
    while (end > s && isspace((unsigned char)end[-1]))
        end--;
    *end = '\0';
    return s;
}

int str_starts_with(const char *s, const char *prefix)
{
    return strncmp(s, prefix, strlen(prefix)) == 0;
}

const char *fmt_bytes(uint64_t n)
{
    static char buf[32];
    const char *unit[] = { "B", "KiB", "MiB", "GiB", "TiB" };
    double v = (double)n;
    int u = 0;
    while (v >= 1024.0 && u < 4) {
        v /= 1024.0;
        u++;
    }
    if (u == 0)
        snprintf(buf, sizeof(buf), "%llu B", (unsigned long long)n);
    else
        snprintf(buf, sizeof(buf), "%.1f %s", v, unit[u]);
    return buf;
}

int iface_index(const char *name)
{
    unsigned int idx = if_nametoindex(name);
    return idx ? (int)idx : -1;
}

int iface_mtu(const char *name)
{
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0)
        return -1;
    struct ifreq ifr;
    memset(&ifr, 0, sizeof(ifr));
    snprintf(ifr.ifr_name, sizeof(ifr.ifr_name), "%s", name);
    int mtu = -1;
    if (ioctl(fd, SIOCGIFMTU, &ifr) == 0)
        mtu = ifr.ifr_mtu;
    close(fd);
    return mtu;
}

bool path_exists(const char *path)
{
    struct stat st;
    return path && stat(path, &st) == 0;
}

int split_csv(char *s, char **items, int max_items)
{
    if (!s || !items || max_items <= 0)
        return 0;
    int n = 0;
    char *p = s;
    while (p && *p && n < max_items) {
        char *comma = strchr(p, ',');
        if (comma)
            *comma = '\0';
        char *t = str_trim(p);
        if (*t)
            items[n++] = t;
        p = comma ? comma + 1 : NULL;
    }
    return n;
}
