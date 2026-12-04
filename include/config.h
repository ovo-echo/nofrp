/* config.h - typed key/value configuration shared by client and server */
#ifndef NOFRP_CONFIG_H
#define NOFRP_CONFIG_H

#include "log.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

enum cfg_type {
    CFG_STR,
    CFG_INT,
    CFG_U16,
    CFG_U32,
    CFG_U64,
    CFG_BOOL,
    CFG_LEVEL,
};

struct cfg_field {
    const char *name;   /* config file key, also --name on the command line */
    enum cfg_type type;
    size_t offset;      /* offsetof(struct, field) */
    size_t str_cap;     /* for CFG_STR */
    long long min;      /* numeric limits (inclusive) */
    long long max;
    const char *def;    /* default value, NULL means "required" */
    const char *help;
};

struct cfg_spec {
    const char *app;          /* "nofrp_server" */
    const char *usage;        /* one line usage */
    const char *description;
    const struct cfg_field *fields;
    size_t nfields;
    size_t struct_size;
};

struct cfg_meta {
    bool want_help;
    bool want_version;
    bool want_check;
    bool want_cleanup;
    bool want_print;
    bool want_env_check;
    bool dry_run;
    const char *config_path;
};

/* Load defaults, then the configuration file (if any), then command line
 * overrides.  base must point to the caller's option struct.  Returns 0 on
 * success.  On error a human readable message is written to err. */
int cfg_load(const struct cfg_spec *spec, void *base, int argc, char **argv,
             struct cfg_meta *meta, char *err, size_t errcap);

void cfg_print_help(const struct cfg_spec *spec, const struct cfg_field *fields,
                    size_t n, FILE *out);
void cfg_print_values(const struct cfg_spec *spec, const void *base, FILE *out);

/* Look up a string field value (may be empty). */
const char *cfg_str(const struct cfg_field *f, const void *base);

#endif
