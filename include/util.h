/* util.h - small, dependency free helpers */
#ifndef NOFRP_UTIL_H
#define NOFRP_UTIL_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

/* Monotonic milliseconds, never jumps backwards. */
uint64_t now_ms(void);
uint64_t now_us(void);
/* Wall clock milliseconds (for cross host timestamps, e.g. knocks). */
uint64_t wall_ms(void);

/* Random bytes from getrandom(2); returns 0 on success. */
int rand_bytes(void *buf, size_t len);
uint64_t rand_u64(void);

/* Parse helpers: return 0 on success, -1 on error. */
int parse_u16(const char *s, uint16_t *out);
int parse_u32(const char *s, uint32_t *out);
int parse_u64(const char *s, uint64_t *out);
int parse_int(const char *s, int *out);
int parse_bool(const char *s, bool *out);
int parse_size(const char *s, uint64_t *out);   /* accepts 1024, 8k, 2M */
int parse_ipv4(const char *s, uint32_t *out_be); /* in_addr_t network order */

/* Bounds checked hex. */
int hex_encode(const uint8_t *in, size_t len, char *out, size_t out_cap);
int hex_decode(const char *in, uint8_t *out, size_t out_cap, size_t *out_len);

/* Constant time comparison. */
bool ct_equal(const void *a, const void *b, size_t len);

/* Trim in place, returns pointer into s. */
char *str_trim(char *s);
int str_starts_with(const char *s, const char *prefix);

/* Format bytes into a human readable string (static buffer, not thread safe). */
const char *fmt_bytes(uint64_t n);

/* mac/interface helpers - no shell, no parsing surprises. */
int iface_index(const char *name);
int iface_mtu(const char *name);
bool path_exists(const char *path);

/* Split a comma separated list in place (destroys s), returns count. */
int split_csv(char *s, char **items, int max_items);

#endif
