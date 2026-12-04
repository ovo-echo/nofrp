/* netns.c - network namespace lifecycle */
#include "netns.h"
#include "log.h"
#include "util.h"

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <stdio.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

bool netns_name_valid(const char *name)
{
    if (!name)
        return false;
    size_t n = strlen(name);
    if (n == 0 || n > 63 || !strcmp(name, ".") || !strcmp(name, ".."))
        return false;
    for (size_t i = 0; i < n; i++) {
        char c = name[i];
        if (!(isalnum((unsigned char)c) || c == '_' || c == '-' || c == '.'))
            return false;
    }
    return true;
}

int netns_path(char *out, size_t cap, const char *dir, const char *name)
{
    if (!out || !cap || !dir || !name || !netns_name_valid(name))
        return -1;
    int n = snprintf(out, cap, "%s/%s", dir, name);
    if (n < 0 || (size_t)n >= cap)
        return -1;
    return 0;
}

bool netns_exists(const char *dir, const char *name)
{
    char path[256];
    if (netns_path(path, sizeof(path), dir, name) < 0)
        return false;
    return path_exists(path);
}

static int mkdir_p(const char *dir)
{
    char tmp[256];
    snprintf(tmp, sizeof(tmp), "%s", dir);
    size_t len = strlen(tmp);
    if (len == 0 || len >= sizeof(tmp))
        return -1;
    if (tmp[len - 1] == '/')
        tmp[len - 1] = '\0';
    for (char *p = tmp + 1; *p; p++) {
        if (*p == '/') {
            *p = '\0';
            if (mkdir(tmp, 0755) < 0 && errno != EEXIST)
                return -1;
            *p = '/';
        }
    }
    if (mkdir(tmp, 0755) < 0 && errno != EEXIST)
        return -1;
    return 0;
}

int netns_create(const char *dir, const char *name, bool dry_run)
{
    char path[256];
    if (netns_path(path, sizeof(path), dir, name) < 0) {
        LOGE("invalid netns name '%s'", name);
        return -1;
    }
    if (path_exists(path))
        return 0;
    if (dry_run) {
        LOGI("[dry-run] create network namespace %s (unshare + bind mount %s)", name, path);
        return 0;
    }
    if (mkdir_p(dir) < 0) {
        LOGE("cannot create netns directory '%s': %s", dir, strerror(errno));
        return -1;
    }
    int fd = open(path, O_RDWR | O_CREAT | O_EXCL | O_CLOEXEC, 0644);
    if (fd < 0) {
        if (errno == EEXIST)
            return 0;
        LOGE("cannot create netns mount point '%s': %s", path, strerror(errno));
        return -1;
    }
    close(fd);

    pid_t pid = fork();
    if (pid < 0) {
        LOGE("fork: %s", strerror(errno));
        unlink(path);
        return -1;
    }
    if (pid == 0) {
        if (unshare(CLONE_NEWNET) < 0) {
            fprintf(stderr, "unshare(CLONE_NEWNET): %s\n", strerror(errno));
            _exit(126);
        }
        if (mount("/proc/self/ns/net", path, NULL, MS_BIND, NULL) < 0) {
            fprintf(stderr, "bind mount of netns: %s\n", strerror(errno));
            _exit(127);
        }
        _exit(0);
    }
    int status = 0;
    while (waitpid(pid, &status, 0) < 0) {
        if (errno != EINTR) {
            unlink(path);
            return -1;
        }
    }
    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        LOGE("cannot create network namespace '%s' (need CAP_SYS_ADMIN and a writable %s)",
             name, dir);
        unlink(path);
        return -1;
    }
    LOGI("created network namespace %s", name);
    return 0;
}

int netns_open(const char *dir, const char *name)
{
    char path[256];
    if (netns_path(path, sizeof(path), dir, name) < 0)
        return -1;
    return open(path, O_RDONLY | O_CLOEXEC);
}

int netns_enter(int fd)
{
    if (fd < 0)
        return -1;
    if (setns(fd, CLONE_NEWNET) < 0) {
        LOGE("setns: %s", strerror(errno));
        return -1;
    }
    return 0;
}

int netns_delete(const char *dir, const char *name, bool dry_run)
{
    char path[256];
    if (netns_path(path, sizeof(path), dir, name) < 0)
        return -1;
    if (!path_exists(path))
        return 0;
    if (dry_run) {
        LOGI("[dry-run] delete network namespace %s", path);
        return 0;
    }
    if (umount2(path, MNT_DETACH) < 0 && errno != EINVAL && errno != ENOENT) {
        LOGW("umount %s: %s", path, strerror(errno));
        return -1;
    }
    unlink(path);
    LOGI("deleted network namespace %s", name);
    return 0;
}

int netns_exec(const char *dir, const char *name, char *const argv[])
{
    int fd = netns_open(dir, name);
    if (fd < 0) {
        LOGE("network namespace '%s' does not exist in %s", name, dir);
        return -1;
    }
    if (netns_enter(fd) < 0)
        return -1;
    close(fd);
    execvp(argv[0], argv);
    LOGE("exec %s: %s", argv[0], strerror(errno));
    return -1;
}
