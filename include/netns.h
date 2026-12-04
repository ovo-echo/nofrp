/* netns.h - network namespace lifecycle without shelling out to `ip netns`.
 *
 * NoFRP creates a named network namespace by unsharing CLONE_NEWNET in a
 * short-lived child and bind-mounting its /proc/<pid>/ns/net into a directory
 * (default /run/netns), which is exactly what `ip netns add` does.  Doing it
 * in-process avoids a shell, avoids parsing tool output and lets tests use a
 * private directory that does not require /run to be writable.
 */
#ifndef NOFRP_NETNS_H
#define NOFRP_NETNS_H

#include <stdbool.h>
#include <stddef.h>

/* Valid names: 1..63 characters of [A-Za-z0-9_.-], not "." or "..". */
bool netns_name_valid(const char *name);

/* Build "<dir>/<name>" into out. Returns 0 or -1 if the name/dir is invalid. */
int netns_path(char *out, size_t cap, const char *dir, const char *name);

bool netns_exists(const char *dir, const char *name);

/* Create the namespace if it does not exist.  Requires CAP_SYS_ADMIN and a
 * writable directory.  dry_run only prints the actions. */
int netns_create(const char *dir, const char *name, bool dry_run);

/* Open the namespace file (for setns) or -1. */
int netns_open(const char *dir, const char *name);

/* Enter a namespace described by an open fd. */
int netns_enter(int fd);

/* Delete (umount + unlink) a namespace created by us.  Idempotent. */
int netns_delete(const char *dir, const char *name, bool dry_run);

/* setns into dir/name and exec argv (used by `nofrp_client exec`). */
int netns_exec(const char *dir, const char *name, char *const argv[]);

#endif
