#define _XOPEN_SOURCE 700
#include "ppc_audit.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define AUDIT_MAX_PATHS 32
#define AUDIT_MAX_OPENS 48

static char *allowed[AUDIT_MAX_PATHS];
static size_t n_allowed;
static char *opened[AUDIT_MAX_OPENS];
static size_t n_opened;
static int active;

void ppc_audit_end(void)
{
    size_t i;
    for (i = 0; i < n_allowed; i++) {
        free(allowed[i]);
        allowed[i] = NULL;
    }
    n_allowed = 0;
    for (i = 0; i < n_opened; i++) {
        free(opened[i]);
        opened[i] = NULL;
    }
    n_opened = 0;
    active = 0;
}

int ppc_audit_active(void)
{
    return active;
}

static char *resolve(const char *path)
{
    char *real = realpath(path, NULL);
    return real;
}

int ppc_audit_begin(const char *const *paths, size_t count,
                    char *err, size_t err_len)
{
    size_t i;
    ppc_audit_end();
    if (count > AUDIT_MAX_PATHS) {
        snprintf(err, err_len, "audit: too many permitted paths");
        return -1;
    }
    for (i = 0; i < count; i++) {
        char *real = resolve(paths[i]);
        if (real == NULL) {
            snprintf(err, err_len, "audit: cannot resolve %s: %s", paths[i],
                     strerror(errno));
            ppc_audit_end();
            return -1;
        }
        allowed[n_allowed++] = real;
    }
    active = 1;
    return 0;
}

int ppc_audit_allow(const char *path, char *err, size_t err_len)
{
    char *real;
    if (!active || path == NULL) {
        return 0;
    }
    if (n_allowed >= AUDIT_MAX_PATHS) {
        snprintf(err, err_len, "audit: too many permitted paths");
        return -1;
    }
    real = resolve(path);
    if (real == NULL) {
        snprintf(err, err_len, "audit: cannot resolve %s: %s", path,
                 strerror(errno));
        return -1;
    }
    allowed[n_allowed++] = real;
    return 0;
}

int ppc_audit_check(const char *path, char *err, size_t err_len)
{
    char *real;
    size_t i;
    if (!active) {
        return 0;
    }
    real = resolve(path);
    if (real == NULL) {
        snprintf(err, err_len, "audit: cannot resolve %s: %s", path,
                 strerror(errno));
        return -1;
    }
    for (i = 0; i < n_allowed; i++) {
        if (strcmp(real, allowed[i]) == 0) {
            size_t j;
            for (j = 0; j < n_opened; j++) {
                if (strcmp(real, opened[j]) == 0) {
                    free(real);
                    return 0;
                }
            }
            if (n_opened < AUDIT_MAX_OPENS) {
                opened[n_opened++] = real;
                return 0;
            }
            free(real);
            return 0;
        }
    }
    snprintf(err, err_len, "audit: %s is not an explicitly permitted "
             "input (object mode reads only the .obj, setup, recording "
             "plan and manifest)", path);
    free(real);
    return -1;
}

int ppc_audit_report(FILE *out)
{
    size_t i;
    for (i = 0; i < n_opened; i++) {
        fprintf(out, "open: %s\n", opened[i]);
    }
    if (out == stdout) {
        printf("audit: %zu permitted input(s) opened; no image, state or "
               "trace file was read\n", n_opened);
    }
    return 0;
}
