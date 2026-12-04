/* log.h - leveled, timestamped logging */
#ifndef NOFRP_LOG_H
#define NOFRP_LOG_H

#include <stdbool.h>

enum nofrp_log_level {
    NOFRP_LOG_ERROR = 0,
    NOFRP_LOG_WARN  = 1,
    NOFRP_LOG_INFO  = 2,
    NOFRP_LOG_DEBUG = 3,
    NOFRP_LOG_TRACE = 4,
};

/* ident: short program name shown in every line ("server", "client", ...). */
void log_init(const char *ident, enum nofrp_log_level level, bool color);
void log_set_level(enum nofrp_log_level level);
enum nofrp_log_level log_get_level(void);
bool log_level_parse(const char *s, enum nofrp_log_level *out);
const char *log_level_name(enum nofrp_log_level lvl);

void log_emit(enum nofrp_log_level level, const char *file, int line,
              const char *fmt, ...) __attribute__((format(printf, 4, 5)));

#define LOGE(...) log_emit(NOFRP_LOG_ERROR, __FILE__, __LINE__, __VA_ARGS__)
#define LOGW(...) log_emit(NOFRP_LOG_WARN,  __FILE__, __LINE__, __VA_ARGS__)
#define LOGI(...) log_emit(NOFRP_LOG_INFO,  __FILE__, __LINE__, __VA_ARGS__)
#define LOGD(...) log_emit(NOFRP_LOG_DEBUG, __FILE__, __LINE__, __VA_ARGS__)
#define LOGT(...) log_emit(NOFRP_LOG_TRACE, __FILE__, __LINE__, __VA_ARGS__)

#endif
