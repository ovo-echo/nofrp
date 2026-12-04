/* log.c - leveled, timestamped logging to stderr */
#include "log.h"

#include <stdarg.h>
#include <stdio.h>
#include <string.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

static const char *g_ident = "nofrp";
static enum nofrp_log_level g_level = NOFRP_LOG_INFO;
static bool g_color;
static bool g_tty;

static const char *level_tag(enum nofrp_log_level lvl)
{
    switch (lvl) {
    case NOFRP_LOG_ERROR: return "ERR";
    case NOFRP_LOG_WARN:  return "WRN";
    case NOFRP_LOG_INFO:  return "INF";
    case NOFRP_LOG_DEBUG: return "DBG";
    case NOFRP_LOG_TRACE: return "TRC";
    }
    return "???";
}

static const char *level_color(enum nofrp_log_level lvl)
{
    switch (lvl) {
    case NOFRP_LOG_ERROR: return "\033[31m";
    case NOFRP_LOG_WARN:  return "\033[33m";
    case NOFRP_LOG_INFO:  return "\033[36m";
    case NOFRP_LOG_DEBUG: return "\033[90m";
    case NOFRP_LOG_TRACE: return "\033[90m";
    }
    return "";
}

const char *log_level_name(enum nofrp_log_level lvl)
{
    switch (lvl) {
    case NOFRP_LOG_ERROR: return "error";
    case NOFRP_LOG_WARN:  return "warn";
    case NOFRP_LOG_INFO:  return "info";
    case NOFRP_LOG_DEBUG: return "debug";
    case NOFRP_LOG_TRACE: return "trace";
    }
    return "unknown";
}

bool log_level_parse(const char *s, enum nofrp_log_level *out)
{
    if (!s || !out)
        return false;
    if (!strcasecmp(s, "error") || !strcmp(s, "0")) { *out = NOFRP_LOG_ERROR; return true; }
    if (!strcasecmp(s, "warn")  || !strcasecmp(s, "warning") ||
        !strcmp(s, "1")) { *out = NOFRP_LOG_WARN; return true; }
    if (!strcasecmp(s, "info")  || !strcmp(s, "2")) { *out = NOFRP_LOG_INFO; return true; }
    if (!strcasecmp(s, "debug") || !strcmp(s, "3")) { *out = NOFRP_LOG_DEBUG; return true; }
    if (!strcasecmp(s, "trace") || !strcmp(s, "4")) { *out = NOFRP_LOG_TRACE; return true; }
    return false;
}

void log_init(const char *ident, enum nofrp_log_level level, bool color)
{
    g_ident = ident ? ident : "nofrp";
    g_level = level;
    g_tty = isatty(STDERR_FILENO) == 1;
    g_color = color && g_tty;
}

void log_set_level(enum nofrp_log_level level) { g_level = level; }
enum nofrp_log_level log_get_level(void) { return g_level; }

void log_emit(enum nofrp_log_level level, const char *file, int line,
              const char *fmt, ...)
{
    if (level > g_level)
        return;

    struct timeval tv;
    gettimeofday(&tv, NULL);
    struct tm tm;
    localtime_r(&tv.tv_sec, &tm);

    char ts[32];
    size_t n = strftime(ts, sizeof(ts), "%Y-%m-%d %H:%M:%S", &tm);
    snprintf(ts + n, sizeof(ts) - n, ".%03ld", (long)(tv.tv_usec / 1000));

    const char *base = file ? strrchr(file, '/') : NULL;
    base = base ? base + 1 : (file ? file : "?");

    if (g_color)
        fprintf(stderr, "%s [%s] %s%-5s\033[0m %s:%d: ", ts, g_ident,
                level_color(level), level_tag(level), base, line);
    else
        fprintf(stderr, "%s [%s] %-5s %s:%d: ", ts, g_ident, level_tag(level),
                base, line);

    va_list ap;
    va_start(ap, fmt);
    vfprintf(stderr, fmt, ap);
    va_end(ap);
    fputc('\n', stderr);
    fflush(stderr);
}
