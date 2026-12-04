/* bench.c - minimal TCP/UDP throughput and latency tool for NoFRP tests.
 *
 *   bench tcp_sink PORT
 *   bench tcp_source HOST PORT BYTES
 *   bench tcp_rr HOST PORT COUNT
 *   bench udp_sink PORT [EXPECTED_COUNT]
 *   bench udp_blast HOST PORT COUNT SIZE
 */
#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

static double now_s(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec + (double)ts.tv_nsec / 1e9;
}

static int parse_haddr(const char *host, uint16_t port, struct sockaddr_in *sa)
{
    memset(sa, 0, sizeof(*sa));
    sa->sin_family = AF_INET;
    sa->sin_port = htons(port);
    return inet_pton(AF_INET, host, &sa->sin_addr) == 1 ? 0 : -1;
}

static int tcp_sink(int port)
{
    int lfd = socket(AF_INET, SOCK_STREAM, 0);
    int one = 1;
    setsockopt(lfd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    struct sockaddr_in sa;
    parse_haddr("0.0.0.0", (uint16_t)port, &sa);
    if (bind(lfd, (struct sockaddr *)&sa, sizeof(sa)) < 0 || listen(lfd, 4) < 0) {
        perror("bind/listen");
        return 1;
    }
    printf("READY\n");
    fflush(stdout);
    int fd = accept(lfd, NULL, NULL);
    if (fd < 0) {
        perror("accept");
        return 1;
    }
    char *buf = malloc(262144);
    double t0 = now_s();
    unsigned long long total = 0;
    for (;;) {
        ssize_t n = read(fd, buf, 262144);
        if (n < 0) {
            if (errno == EINTR)
                continue;
            break;
        }
        if (n == 0)
            break;
        total += (unsigned long long)n;
    }
    double dt = now_s() - t0;
    close(fd);
    close(lfd);
    printf("RESULT bytes=%llu seconds=%.6f mbps=%.3f\n", total, dt,
           dt > 0 ? (double)total * 8.0 / dt / 1e6 : 0.0);
    free(buf);
    return 0;
}

static int tcp_source(const char *host, int port, unsigned long long bytes)
{
    struct sockaddr_in sa;
    parse_haddr(host, (uint16_t)port, &sa);
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (connect(fd, (struct sockaddr *)&sa, sizeof(sa)) < 0) {
        perror("connect");
        return 1;
    }
    size_t chunk = 65536;
    char *buf = malloc(chunk);
    memset(buf, 0x5a, chunk);
    double t0 = now_s();
    unsigned long long sent = 0;
    while (sent < bytes) {
        size_t want = bytes - sent < chunk ? (size_t)(bytes - sent) : chunk;
        ssize_t n = send(fd, buf, want, MSG_NOSIGNAL);
        if (n < 0) {
            if (errno == EINTR)
                continue;
            perror("send");
            break;
        }
        sent += (unsigned long long)n;
    }
    shutdown(fd, SHUT_WR);
    char drain[4096];
    while (read(fd, drain, sizeof(drain)) > 0)
        ;
    double dt = now_s() - t0;
    close(fd);
    printf("RESULT bytes=%llu seconds=%.6f mbps=%.3f\n", sent, dt,
           dt > 0 ? (double)sent * 8.0 / dt / 1e6 : 0.0);
    free(buf);
    return 0;
}

static int tcp_rr(const char *host, int port, int count)
{
    struct sockaddr_in sa;
    parse_haddr(host, (uint16_t)port, &sa);
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    int one = 1;
    setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
    if (connect(fd, (struct sockaddr *)&sa, sizeof(sa)) < 0) {
        perror("connect");
        return 1;
    }
    char msg[64] = "nofrp-rr";
    char reply[64];
    double total = 0;
    int ok = 0;
    for (int i = 0; i < count; i++) {
        double t0 = now_s();
        if (send(fd, msg, sizeof(msg), MSG_NOSIGNAL) != (ssize_t)sizeof(msg))
            break;
        size_t got = 0;
        while (got < sizeof(msg)) {
            ssize_t n = recv(fd, reply + got, sizeof(msg) - got, 0);
            if (n <= 0)
                goto done;
            got += (size_t)n;
        }
        total += now_s() - t0;
        ok++;
    }
done:
    close(fd);
    printf("RESULT samples=%d avg_rtt_ms=%.3f pps=%.1f\n", ok,
           ok ? total / ok * 1000.0 : 0.0, ok ? ok / total : 0.0);
    return ok == count ? 0 : 1;
}

static int udp_sink(int port, int expected)
{
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    struct sockaddr_in sa;
    parse_haddr("0.0.0.0", (uint16_t)port, &sa);
    if (bind(fd, (struct sockaddr *)&sa, sizeof(sa)) < 0) {
        perror("bind");
        return 1;
    }
    struct timeval tv = { .tv_sec = 3, .tv_usec = 0 };
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    printf("READY\n");
    fflush(stdout);
    char buf[65536];
    unsigned long long packets = 0, bytes = 0;
    for (;;) {
        ssize_t n = recv(fd, buf, sizeof(buf), 0);
        if (n < 0)
            break;
        if (n >= 8 && !memcmp(buf, "NOFRPEND", 8))
            break;
        packets++;
        bytes += (unsigned long long)n;
        if (expected > 0 && packets >= (unsigned long long)expected)
            break;
    }
    printf("RESULT packets=%llu bytes=%llu\n", packets, bytes);
    close(fd);
    return 0;
}

static int udp_blast(const char *host, int port, int count, int size)
{
    struct sockaddr_in sa;
    parse_haddr(host, (uint16_t)port, &sa);
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    char *buf = malloc((size_t)size);
    memset(buf, 0x33, (size_t)size);
    double t0 = now_s();
    for (int i = 0; i < count; i++) {
        if (sendto(fd, buf, (size_t)size, 0, (struct sockaddr *)&sa, sizeof(sa)) < 0) {
            if (errno == EINTR)
                continue;
            perror("sendto");
            break;
        }
    }
    usleep(100000);
    sendto(fd, "NOFRPEND", 8, 0, (struct sockaddr *)&sa, sizeof(sa));
    double dt = now_s() - t0;
    printf("RESULT sent_packets=%d seconds=%.6f pps=%.1f mbps=%.3f\n", count, dt,
           dt > 0 ? count / dt : 0.0,
           dt > 0 ? (double)count * size * 8.0 / dt / 1e6 : 0.0);
    close(fd);
    free(buf);
    return 0;
}

int main(int argc, char **argv)
{
    if (argc < 3) {
        fprintf(stderr, "usage: %s MODE ...\n", argv[0]);
        return 2;
    }
    if (!strcmp(argv[1], "tcp_sink"))
        return tcp_sink(atoi(argv[2]));
    if (!strcmp(argv[1], "tcp_source") && argc >= 5)
        return tcp_source(argv[2], atoi(argv[3]), strtoull(argv[4], NULL, 0));
    if (!strcmp(argv[1], "tcp_rr") && argc >= 5)
        return tcp_rr(argv[2], atoi(argv[3]), atoi(argv[4]));
    if (!strcmp(argv[1], "udp_sink"))
        return udp_sink(atoi(argv[2]), argc >= 4 ? atoi(argv[3]) : 0);
    if (!strcmp(argv[1], "udp_blast") && argc >= 6)
        return udp_blast(argv[2], atoi(argv[3]), atoi(argv[4]), atoi(argv[5]));
    fprintf(stderr, "invalid mode\n");
    return 2;
}
