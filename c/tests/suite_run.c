/* Bounded suite wrapper for the frozen stub / recording-call goldens.
 *
 * Task 105 fix: stub_golden executes every case of one suite inside its own
 * process, so a recovering sanitizer report (for example a UBSan "runtime
 * error" that still exits 0) lands on stub_golden's own stderr, not on the
 * gzip child's.  This wrapper runs one suite through the accepted
 * tests/run_child.c path via tests/neg_util.c, captures both streams up to
 * the shared cap, and rejects sanitizer text in either stream regardless of
 * the child's exit status.  One child per suite: the suite still batches all
 * of its cases in that one process.
 *
 * Usage: suite_run --label LABEL [--timeout-ms MS] -- PROGRAM [ARG...]
 *
 * Test/support code only.
 */
#ifndef _XOPEN_SOURCE
#define _XOPEN_SOURCE 700
#endif

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "neg_util.h"

#define SUITE_RUN_DEFAULT_TIMEOUT_MS 300000

static int usage(const char *program)
{
    fprintf(stderr, "usage: %s --label LABEL [--timeout-ms MS] -- "
            "PROGRAM [ARG...]\n", program);
    return 2;
}

static int parse_timeout(const char *text, int *timeout_ms)
{
    char *end = NULL;
    long value;

    errno = 0;
    value = strtol(text, &end, 10);
    if (errno != 0 || end == text || *end != '\0' || value <= 0
            || value > 86400000L) {
        return -1;
    }
    *timeout_ms = (int)value;
    return 0;
}

int main(int argc, char **argv)
{
    const char *label = NULL;
    int timeout_ms = SUITE_RUN_DEFAULT_TIMEOUT_MS;
    int split = -1;
    int arg;
    RunChildResult result;
    char error[512] = "";

    for (arg = 1; arg < argc; arg++) {
        if (strcmp(argv[arg], "--label") == 0 && arg + 1 < argc) {
            label = argv[++arg];
        } else if (strcmp(argv[arg], "--timeout-ms") == 0 && arg + 1 < argc) {
            if (parse_timeout(argv[++arg], &timeout_ms) != 0) {
                return usage(argv[0]);
            }
        } else if (strcmp(argv[arg], "--") == 0) {
            split = arg;
            break;
        } else {
            return usage(argv[0]);
        }
    }
    if (label == NULL || label[0] == '\0' || split < 0
            || split + 1 >= argc) {
        return usage(argv[0]);
    }
    if (neg_run(label, &argv[split + 1], timeout_ms, 0, NULL, 0, &result,
                error, sizeof(error)) != 0) {
        /* neg_run already names the marker in "sanitizer diagnostic (...)";
         * keep the wrapper's own stderr free of the planted text so the log
         * greps do not confuse a negative proof with a real report. */
        if (strstr(error, "sanitizer diagnostic") != NULL) {
            fprintf(stderr, "%s: FAIL: sanitizer diagnostic in child "
                    "output\n", label);
        } else {
            fprintf(stderr, "%s: FAIL: %s\n", label, error);
            if (result.out_size != 0) {
                fwrite(result.out, 1, result.out_size, stdout);
            }
            if (result.err_size != 0) {
                fwrite(result.err, 1, result.err_size, stderr);
            }
        }
        run_child_result_free(&result);
        return 1;
    }
    if (result.out_size != 0) {
        fwrite(result.out, 1, result.out_size, stdout);
    }
    if (result.err_size != 0) {
        fwrite(result.err, 1, result.err_size, stderr);
    }
    run_child_result_free(&result);
    return 0;
}
