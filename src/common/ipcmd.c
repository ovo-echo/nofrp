/* ipcmd.c - fork/exec helpers, never a shell */
#include "ipcmd.h"
#include "log.h"
#include "util.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

static void print_quoted(const char *s)
{
    if (!s) return;
    bool need = false;
    for (const char *p = s; *p; p++)
        if (!(('a' <= *p && *p <= 'z') || ('A' <= *p && *p <= 'Z') ||
              ('0' <= *p && *p <= '9') || strchr("_-./:=,@%+", *p))) {
            need = true;
            break;
        }
    if (!need) {
        fputs(s, stderr);
        return;
    }
    fputc('\'', stderr);
    for (const char *p = s; *p; p++) {
        if (*p == '\'')
            fputs("'\\''", stderr);
        else
            fputc(*p, stderr);
    }
    fputc('\'', stderr);
}

static void log_cmd(char *const argv[], bool dry)
{
    fprintf(stderr, dry ? "[dry-run] " : "[exec] ");
    for (int i = 0; argv[i]; i++) {
        if (i) fputc(' ', stderr);
        print_quoted(argv[i]);
    }
    fputc('\n', stderr);
}

int cmd_run(char *const argv[], bool dry_run, bool quiet)
{
    if (!argv || !argv[0])
        return -1;
    if (dry_run) {
        log_cmd(argv, true);
        return 0;
    }
    if (!quiet)
        log_cmd(argv, false);

    pid_t pid = fork();
    if (pid < 0) {
        LOGE("fork: %s", strerror(errno));
        return -1;
    }
    if (pid == 0) {
        execvp(argv[0], argv);
        fprintf(stderr, "exec %s: %s\n", argv[0], strerror(errno));
        _exit(127);
    }
    int status = 0;
    while (waitpid(pid, &status, 0) < 0) {
        if (errno != EINTR) {
            LOGE("waitpid: %s", strerror(errno));
            return -1;
        }
    }
    if (WIFEXITED(status))
        return WEXITSTATUS(status);
    if (WIFSIGNALED(status))
        return 128 + WTERMSIG(status);
    return -1;
}

static int cmd_run_va(bool dry_run, bool quiet, const char *prog, va_list ap);

static int run_va_silent(bool dry_run, const char *prog, va_list ap)
{
    char *argv[64];
    int n = 0;
    argv[n++] = (char *)prog;
    for (;;) {
        const char *a = va_arg(ap, const char *);
        if (!a || n >= (int)(sizeof(argv) / sizeof(argv[0])) - 1)
            break;
        argv[n++] = (char *)a;
    }
    argv[n] = NULL;
    if (dry_run)
        return 0;
    pid_t pid = fork();
    if (pid < 0)
        return -1;
    if (pid == 0) {
        int devnull = open("/dev/null", O_WRONLY);
        if (devnull >= 0) {
            dup2(devnull, STDERR_FILENO);
            dup2(devnull, STDOUT_FILENO);
            close(devnull);
        }
        execvp(prog, argv);
        _exit(127);
    }
    int status = 0;
    while (waitpid(pid, &status, 0) < 0) {
        if (errno != EINTR)
            return -1;
    }
    return WIFEXITED(status) ? WEXITSTATUS(status) : -1;
}

int cmd_run_silent(bool dry_run, const char *prog, ...)
{
    va_list ap;
    va_start(ap, prog);
    int rc = run_va_silent(dry_run, prog, ap);
    va_end(ap);
    return rc;
}

static int cmd_run_va(bool dry_run, bool quiet, const char *prog, va_list ap)
{
    char *argv[64];
    int n = 0;
    argv[n++] = (char *)prog;
    for (;;) {
        const char *a = va_arg(ap, const char *);
        if (!a || n >= (int)(sizeof(argv) / sizeof(argv[0])) - 1)
            break;
        argv[n++] = (char *)a;
    }
    argv[n] = NULL;
    return cmd_run(argv, dry_run, quiet);
}

int cmd_runv(bool dry_run, const char *prog, ...)
{
    va_list ap;
    va_start(ap, prog);
    int rc = cmd_run_va(dry_run, false, prog, ap);
    va_end(ap);
    return rc;
}

int cmd_run_quiet(bool dry_run, const char *prog, ...)
{
    va_list ap;
    va_start(ap, prog);
    int rc = cmd_run_va(dry_run, true, prog, ap);
    va_end(ap);
    if (rc != 0 && !dry_run)
        LOGW("command '%s' failed with status %d", prog, rc);
    return rc;
}

bool cmd_available(const char *prog)
{
    if (!prog || !*prog || strchr(prog, '/'))
        return false;
    const char *path = getenv("PATH");
    if (!path)
        path = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";
    char *copy = strdup(path);
    if (!copy)
        return false;
    bool found = false;
    char *save = NULL;
    for (char *dir = strtok_r(copy, ":", &save); dir; dir = strtok_r(NULL, ":", &save)) {
        char full[PATH_MAX];
        snprintf(full, sizeof(full), "%s/%s", dir, prog);
        if (access(full, X_OK) == 0) {
            found = true;
            break;
        }
    }
    free(copy);
    return found;
}

int cmd_capture(const char *prog, char *const argv[], char *out, size_t cap)
{
    if (!out || cap == 0)
        return -1;
    out[0] = '\0';
    int pipefd[2];
    if (pipe(pipefd) < 0)
        return -1;
    pid_t pid = fork();
    if (pid < 0) {
        close(pipefd[0]);
        close(pipefd[1]);
        return -1;
    }
    if (pid == 0) {
        close(pipefd[0]);
        dup2(pipefd[1], STDOUT_FILENO);
        close(pipefd[1]);
        int devnull = open("/dev/null", O_WRONLY);
        if (devnull >= 0) {
            dup2(devnull, STDERR_FILENO);
            close(devnull);
        }
        execvp(prog, argv);
        _exit(127);
    }
    close(pipefd[1]);
    size_t used = 0;
    for (;;) {
        ssize_t n = read(pipefd[0], out + used, cap - 1 - used);
        if (n < 0) {
            if (errno == EINTR)
                continue;
            break;
        }
        if (n == 0)
            break;
        used += (size_t)n;
        if (used >= cap - 1)
            break;
    }
    close(pipefd[0]);
    out[used] = '\0';
    char *t = str_trim(out);
    if (t != out)
        memmove(out, t, strlen(t) + 1);
    int status = 0;
    while (waitpid(pid, &status, 0) < 0 && errno == EINTR)
        ;
    return (WIFEXITED(status) && WEXITSTATUS(status) == 0) ? 0 : -1;
}
