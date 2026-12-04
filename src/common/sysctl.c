/* sysctl.c - read/modify /proc/sys entries */
#include "sysctl.h"
#include "log.h"

#include <errno.h>
#include <stdio.h>
#include <string.h>

static int key_to_path(const char *key, char *path, size_t cap)
{
    if (!key || !*key)
        return -1;
    int n = snprintf(path, cap, "/proc/sys/");
    if (n < 0 || (size_t)n >= cap)
        return -1;
    size_t pos = (size_t)n;
    for (const char *p = key; *p; p++) {
        if (pos + 2 >= cap)
            return -1;
        path[pos++] = (*p == '.') ? '/' : *p;
    }
    path[pos] = '\0';
    return 0;
}

bool sysctl_exists(const char *key)
{
    char path[256];
    if (key_to_path(key, path, sizeof(path)) < 0)
        return false;
    FILE *fp = fopen(path, "re");
    if (!fp)
        return false;
    fclose(fp);
    return true;
}

int sysctl_get(const char *key, int *out)
{
    char path[256];
    if (!out || key_to_path(key, path, sizeof(path)) < 0)
        return -1;
    FILE *fp = fopen(path, "re");
    if (!fp) {
        LOGD("sysctl %s: %s", key, strerror(errno));
        return -1;
    }
    int v = -1;
    int rc = fscanf(fp, "%d", &v);
    fclose(fp);
    if (rc != 1)
        return -1;
    *out = v;
    return 0;
}

int sysctl_set(const char *key, int value)
{
    char path[256];
    if (key_to_path(key, path, sizeof(path)) < 0)
        return -1;
    FILE *fp = fopen(path, "we");
    if (!fp) {
        LOGE("cannot write %s: %s", path, strerror(errno));
        return -1;
    }
    int rc = fprintf(fp, "%d\n", value);
    if (fclose(fp) != 0 || rc < 0) {
        LOGE("cannot write %s", path);
        return -1;
    }
    return 0;
}
