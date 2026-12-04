/* sysctl.h - read/modify /proc/sys entries (namespaced, explicit keys) */
#ifndef NOFRP_SYSCTL_H
#define NOFRP_SYSCTL_H

#include <stdbool.h>

/* key uses dot notation, e.g. "net.ipv4.ip_forward". */
int sysctl_get(const char *key, int *out);
int sysctl_set(const char *key, int value);
bool sysctl_exists(const char *key);

#endif
