/* config.c - typed key/value configuration shared by client and server */
#include "config.h"
#include "nofrp.h"
#include "util.h"

#include <errno.h>
#include <getopt.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static const struct cfg_field *find_field(const struct cfg_spec *spec, const char *name,
                                          char *dashed, size_t cap)
{
    for (size_t i = 0; i < spec->nfields; i++) {
        if (!strcmp(spec->fields[i].name, name))
            return &spec->fields[i];
    }
    /* also accept dashes in the configuration file for user convenience */
    if (dashed && cap) {
        snprintf(dashed, cap, "%s", name);
        for (char *p = dashed; *p; p++)
            if (*p == '-')
                *p = '_';
        for (size_t i = 0; i < spec->nfields; i++)
            if (!strcmp(spec->fields[i].name, dashed))
                return &spec->fields[i];
    }
    return NULL;
}

const char *cfg_str(const struct cfg_field *f, const void *base)
{
    return (const char *)base + f->offset;
}

static int set_field(const struct cfg_field *f, void *base, const char *value,
                     const char *source, char *err, size_t errcap)
{
    char *dst = (char *)base + f->offset;
    switch (f->type) {
    case CFG_STR: {
        size_t cap = f->str_cap;
        size_t n = strlen(value);
        if (cap == 0 || n >= cap) {
            snprintf(err, errcap, "%s: value for '%s' is too long (max %zu)",
                     source, f->name, cap ? cap - 1 : 0);
            return -1;
        }
        memcpy(dst, value, n + 1);
        return 0;
    }
    case CFG_INT: {
        int v;
        if (parse_int(value, &v) < 0 || v < f->min || v > f->max) {
            snprintf(err, errcap, "%s: invalid integer for '%s': '%s' (range %lld..%lld)",
                     source, f->name, value, f->min, f->max);
            return -1;
        }
        *(int *)dst = v;
        return 0;
    }
    case CFG_U16: {
        uint16_t v;
        if (parse_u16(value, &v) < 0 || (long long)v < f->min || (long long)v > f->max) {
            snprintf(err, errcap, "%s: invalid value for '%s': '%s' (range %lld..%lld)",
                     source, f->name, value, f->min, f->max);
            return -1;
        }
        *(uint16_t *)dst = v;
        return 0;
    }
    case CFG_U32: {
        uint32_t v;
        if (parse_u32(value, &v) < 0 || (long long)v < f->min || (long long)v > f->max) {
            snprintf(err, errcap, "%s: invalid value for '%s': '%s' (range %lld..%lld)",
                     source, f->name, value, f->min, f->max);
            return -1;
        }
        *(uint32_t *)dst = v;
        return 0;
    }
    case CFG_U64: {
        uint64_t v;
        if (parse_u64(value, &v) < 0 || (long long)v < f->min) {
            snprintf(err, errcap, "%s: invalid value for '%s': '%s'", source, f->name, value);
            return -1;
        }
        *(uint64_t *)dst = v;
        return 0;
    }
    case CFG_BOOL: {
        bool v;
        if (parse_bool(value, &v) < 0) {
            snprintf(err, errcap, "%s: invalid boolean for '%s': '%s' (yes/no)",
                     source, f->name, value);
            return -1;
        }
        *(bool *)dst = v;
        return 0;
    }
    case CFG_LEVEL: {
        enum nofrp_log_level lvl;
        if (!log_level_parse(value, &lvl)) {
            snprintf(err, errcap, "%s: invalid log level for '%s': '%s'",
                     source, f->name, value);
            return -1;
        }
        *(enum nofrp_log_level *)dst = lvl;
        return 0;
    }
    }
    snprintf(err, errcap, "%s: internal error for '%s'", source, f->name);
    return -1;
}

static int load_defaults(const struct cfg_spec *spec, void *base, char *err, size_t errcap)
{
    for (size_t i = 0; i < spec->nfields; i++) {
        const struct cfg_field *f = &spec->fields[i];
        if (!f->def)
            continue;
        if (set_field(f, base, f->def, "default", err, errcap) < 0)
            return -1;
    }
    return 0;
}

static int load_file(const struct cfg_spec *spec, void *base, const char *path,
                     char *err, size_t errcap)
{
    FILE *fp = fopen(path, "re");
    if (!fp) {
        snprintf(err, errcap, "cannot open configuration file '%s': %s", path, strerror(errno));
        return -1;
    }
    char line[4096];
    int lineno = 0;
    int rc = 0;
    while (fgets(line, sizeof(line), fp)) {
        lineno++;
        if (!strchr(line, '\n') && !feof(fp)) {
            snprintf(err, errcap, "%s:%d: line too long", path, lineno);
            rc = -1;
            break;
        }
        char *s = str_trim(line);
        if (*s == '\0' || *s == '#')
            continue;
        /* strip trailing comments introduced by whitespace + '#' */
        for (char *p = s; *p; p++) {
            if (*p == '#' && (p == s || p[-1] == ' ' || p[-1] == '\t')) {
                *p = '\0';
                break;
            }
        }
        s = str_trim(s);
        char *eq = strchr(s, '=');
        if (!eq) {
            snprintf(err, errcap, "%s:%d: expected 'key = value'", path, lineno);
            rc = -1;
            break;
        }
        *eq = '\0';
        char *key = str_trim(s);
        char *val = str_trim(eq + 1);
        char tmp[128];
        const struct cfg_field *f = find_field(spec, key, tmp, sizeof(tmp));
        if (!f) {
            snprintf(err, errcap, "%s:%d: unknown option '%s'", path, lineno, key);
            rc = -1;
            break;
        }
        char src[128];
        snprintf(src, sizeof(src), "%s:%d", path, lineno);
        if (set_field(f, base, val, src, err, errcap) < 0) {
            rc = -1;
            break;
        }
    }
    fclose(fp);
    return rc;
}

static void dashed_name(const char *name, char *out, size_t cap)
{
    snprintf(out, cap, "%s", name);
    for (char *p = out; *p; p++)
        if (*p == '_')
            *p = '-';
}

static int validate_spec(const struct cfg_spec *spec, char *err, size_t errcap)
{
    if (!spec || !spec->fields || spec->nfields == 0 ||
        spec->nfields > 200) {
        snprintf(err, errcap, "invalid option specification");
        return -1;
    }
    for (size_t i = 0; i < spec->nfields; i++) {
        const struct cfg_field *f = &spec->fields[i];
        size_t need;
        switch (f->type) {
        case CFG_STR:   need = f->str_cap; break;
        case CFG_BOOL:  need = 1; break;
        case CFG_U16:   need = 2; break;
        case CFG_U32:   need = 4; break;
        case CFG_INT:
        case CFG_LEVEL: need = 4; break;
        case CFG_U64:   need = 8; break;
        default:        need = 8; break;
        }
        if (need == 0 || f->offset + need > spec->struct_size) {
            snprintf(err, errcap, "option '%s' out of bounds", f->name);
            return -1;
        }
    }
    return 0;
}

int cfg_load(const struct cfg_spec *spec, void *base, int argc, char **argv,
             struct cfg_meta *meta, char *err, size_t errcap)
{
    memset(meta, 0, sizeof(*meta));
    if (validate_spec(spec, err, errcap) < 0)
        return -1;
    if (load_defaults(spec, base, err, errcap) < 0)
        return -1;

    /* Pre-scan for --config so that CLI overrides always win. */
    for (int i = 1; i < argc; i++) {
        const char *a = argv[i];
        if (!strcmp(a, "--config") && i + 1 < argc)
            meta->config_path = argv[i + 1];
        else if (str_starts_with(a, "--config="))
            meta->config_path = a + strlen("--config=");
    }
    if (meta->config_path) {
        if (load_file(spec, base, meta->config_path, err, errcap) < 0)
            return -1;
    }

    struct option *longopts = calloc(spec->nfields + 8, sizeof(*longopts));
    char **names = calloc(spec->nfields, sizeof(char *));
    if (!longopts || !names) {
        free(longopts);
        free(names);
        snprintf(err, errcap, "out of memory");
        return -1;
    }
    int n = 0;
    static const struct option fixed[] = {
        { "config", required_argument, NULL, 'c' },
        { "help", no_argument, NULL, 'h' },
        { "version", no_argument, NULL, 'V' },
        { "check", no_argument, NULL, 'C' },
        { "dry-run", no_argument, NULL, 'D' },
        { "cleanup", no_argument, NULL, 'K' },
        { "print-config", no_argument, NULL, 'P' },
        { "check-env", no_argument, NULL, 'E' },
        { NULL, 0, NULL, 0 },
    };
    for (int i = 0; fixed[i].name; i++)
        longopts[n++] = fixed[i];
    int base_opt = 1000;
    for (size_t i = 0; i < spec->nfields; i++) {
        char *dn = malloc(128);
        if (!dn) {
            snprintf(err, errcap, "out of memory");
            goto fail;
        }
        dashed_name(spec->fields[i].name, dn, 128);
        names[i] = dn;
        longopts[n].name = dn;
        longopts[n].has_arg = required_argument;
        longopts[n].flag = NULL;
        longopts[n].val = base_opt + (int)i;
        n++;
    }

    optind = 1;
    opterr = 0;
    for (;;) {
        int idx = 0;
        int c = getopt_long(argc, argv, "c:hVCDKPE", longopts, &idx);
        if (c == -1)
            break;
        if (c == 'c') {
            meta->config_path = optarg;
            if (load_file(spec, base, optarg, err, errcap) < 0)
                goto fail;
        } else if (c == 'h') {
            meta->want_help = true;
        } else if (c == 'V') {
            meta->want_version = true;
        } else if (c == 'C') {
            meta->want_check = true;
        } else if (c == 'D') {
            meta->dry_run = true;
        } else if (c == 'K') {
            meta->want_cleanup = true;
        } else if (c == 'P') {
            meta->want_print = true;
        } else if (c == 'E') {
            meta->want_env_check = true;
        } else if (c == '?') {
            if (optopt)
                snprintf(err, errcap, "option requires an argument: -%c", optopt);
            else
                snprintf(err, errcap, "unknown option: %s", argv[optind - 1]);
            goto fail;
        } else if (c >= base_opt) {
            const struct cfg_field *f = &spec->fields[c - base_opt];
            if (set_field(f, base, optarg, "command line", err, errcap) < 0)
                goto fail;
        } else {
            snprintf(err, errcap, "unhandled option");
            goto fail;
        }
    }
    if (optind < argc) {
        snprintf(err, errcap, "unexpected argument: '%s'", argv[optind]);
        goto fail;
    }
    free(longopts);
    for (size_t i = 0; i < spec->nfields; i++)
        free(names[i]);
    free(names);
    return 0;

fail:
    free(longopts);
    if (names) {
        for (size_t i = 0; i < spec->nfields; i++)
            free(names[i]);
        free(names);
    }
    return -1;
}

static const char *type_name(enum cfg_type t)
{
    switch (t) {
    case CFG_STR:   return "string";
    case CFG_INT:   return "integer";
    case CFG_U16:   return "u16";
    case CFG_U32:   return "u32";
    case CFG_U64:   return "u64";
    case CFG_BOOL:  return "bool";
    case CFG_LEVEL: return "level";
    }
    return "?";
}

void cfg_print_help(const struct cfg_spec *spec, const struct cfg_field *fields,
                    size_t n, FILE *out)
{
    fprintf(out, "%s %s - %s\n\n", spec->app, NOFRP_VERSION_STRING, spec->description);
    fprintf(out, "Usage: %s\n\n", spec->usage);
    fprintf(out, "Options:\n");
    fprintf(out, "  -c, --config FILE     configuration file\n");
    fprintf(out, "  -C, --check           validate configuration and exit\n");
    fprintf(out, "  -D, --dry-run         print the network changes that would be made\n");
    fprintf(out, "  -K, --cleanup         remove state left by a previous run and exit\n");
    fprintf(out, "  -P, --print-config    print the effective configuration and exit\n");
    fprintf(out, "  -E, --check-env       check the runtime network environment and exit\n");
    fprintf(out, "  -h, --help            show this help\n");
    fprintf(out, "  -V, --version         show version\n\n");
    fprintf(out, "Boolean options take an explicit value, e.g. --knock no.\n\n");
    fprintf(out, "Configuration options (file key / --command-line option):\n");
    for (size_t i = 0; i < n; i++) {
        const struct cfg_field *f = &fields[i];
        char dn[128];
        dashed_name(f->name, dn, sizeof(dn));
        char defbuf[96] = "";
        if (f->def)
            snprintf(defbuf, sizeof(defbuf), " [default: %s]", f->def);
        fprintf(out, "  %-22s %-8s %s%s\n", dn, type_name(f->type), f->help, defbuf);
    }
}

void cfg_print_values(const struct cfg_spec *spec, const void *base, FILE *out)
{
    for (size_t i = 0; i < spec->nfields; i++) {
        const struct cfg_field *f = &spec->fields[i];
        const char *p = (const char *)base + f->offset;
        switch (f->type) {
        case CFG_STR:
            fprintf(out, "%s = %s\n", f->name, *(const char *const *)p);
            break;
        case CFG_INT:
            fprintf(out, "%s = %d\n", f->name, *(const int *)p);
            break;
        case CFG_U16:
            fprintf(out, "%s = %u\n", f->name, (unsigned)*(const uint16_t *)p);
            break;
        case CFG_U32:
            fprintf(out, "%s = %u\n", f->name, *(const uint32_t *)p);
            break;
        case CFG_U64:
            fprintf(out, "%s = %llu\n", f->name, (unsigned long long)*(const uint64_t *)p);
            break;
        case CFG_BOOL:
            fprintf(out, "%s = %s\n", f->name, *(const bool *)p ? "yes" : "no");
            break;
        case CFG_LEVEL:
            fprintf(out, "%s = %s\n", f->name,
                    log_level_name(*(const enum nofrp_log_level *)p));
            break;
        }
    }
}
