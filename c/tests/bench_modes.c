/* Fresh-process timing and peak RSS for ppcrun --obj vs --fixture.
 *
 * C replacement for tests/bench_modes.py (task 96).  Every sample runs in a
 * new process through tests/bench_launch.c, which forks+execs ppcrun from a
 * tiny parent; the launcher reports wall time and the child's peak RSS, and
 * ppcrun --bench reports load and execution time.  The driver validates
 * every row (mode, entry, steps, finite timings, no signals/timeouts) so a
 * crashed or truncated child can never be summarized as a result.
 *
 * Usage: bench_modes --ppcrun RUN --launcher LAUNCH --obj OBJ \
 *                     --setup SETUP --recording REF --fixture REF \
 *                     [--entries PEP,ADDART] [--repeat 5] [--timeout 120]
 */
#include <errno.h>
#include <math.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "run_child.h"

#define MAX_ENTRIES 8
#define MAX_REPEAT 50
#define MAX_KEYS 16

typedef struct {
    double load;
    double run;
    double total;
    double wall;
    double rss;
    unsigned long long steps;
} Sample;

typedef struct {
    const char *mode;
    char entry[64];
    Sample samples[MAX_REPEAT];
    size_t count;
} Series;

typedef struct {
    const char *value[MAX_KEYS];
} Row;

static RunChildResult pending;

static void __attribute__((noreturn, format(printf, 1, 2)))
fail(const char *fmt, ...)
{
    va_list args;

    fprintf(stderr, "bench_modes: ");
    va_start(args, fmt);
    vfprintf(stderr, fmt, args);
    va_end(args);
    fputc('\n', stderr);
    run_child_result_free(&pending);
    exit(1);
}

static double now_seconds(void)
{
    struct timespec ts;

    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec + (double)ts.tv_nsec / 1e9;
}

static const char *const bench_keys[] = {
    "mode", "entry", "steps", "load_seconds", "run_seconds",
    "total_seconds", "steps_per_second", "peak_rss_kb", "support", "trace",
    "comparison", "cpu_seconds",
};

static const char *const launch_keys[] = {
    "wall_seconds", "child_maxrss_kb",
};

static int key_index(const char *const *keys, size_t count, const char *key,
                     size_t length)
{
    size_t i;

    for (i = 0; i < count; i++) {
        if (strlen(keys[i]) == length
                && memcmp(keys[i], key, length) == 0) {
            return (int)i;
        }
    }
    return -1;
}

/* Parse exactly one tagged row and require every key once, no extras. */
static int parse_row(char *line, const char *tag, const char *const *keys,
                     size_t key_count, Row *row, char *error,
                     size_t error_size)
{
    size_t tag_length = strlen(tag);
    char *save = NULL;
    char *token;
    size_t seen = 0;
    size_t i;

    if (strncmp(line, tag, tag_length) != 0 || line[tag_length] != ' ') {
        snprintf(error, error_size, "not a %s row", tag);
        return -1;
    }
    for (i = 0; i < MAX_KEYS; i++) {
        row->value[i] = NULL;
    }
    token = strtok_r(line + tag_length + 1, " ", &save);
    while (token != NULL) {
        char *equals = strchr(token, '=');
        int index;
        if (equals == NULL || equals == token) {
            snprintf(error, error_size, "malformed token in %s row", tag);
            return -1;
        }
        index = key_index(keys, key_count, token,
                          (size_t)(equals - token));
        if (index < 0) {
            snprintf(error, error_size, "unknown %s key %.*s", tag,
                     (int)(equals - token), token);
            return -1;
        }
        if (row->value[index] != NULL) {
            snprintf(error, error_size, "duplicate %s key %.*s", tag,
                     (int)(equals - token), token);
            return -1;
        }
        row->value[index] = equals + 1;
        seen++;
        token = strtok_r(NULL, " ", &save);
    }
    if (seen != key_count) {
        for (i = 0; i < key_count; i++) {
            if (row->value[i] == NULL) {
                snprintf(error, error_size, "missing %s key %s", tag,
                         keys[i]);
                return -1;
            }
        }
        snprintf(error, error_size, "missing %s row", tag);
        return -1;
    }
    return 0;
}

static int parse_uint(const char *text, unsigned long long *value)
{
    char *end;
    unsigned long long parsed;

    if (text == NULL || *text == '\0' || *text == '-') {
        return -1;
    }
    errno = 0;
    parsed = strtoull(text, &end, 10);
    if (errno != 0 || *end != '\0') {
        return -1;
    }
    *value = parsed;
    return 0;
}

static int parse_seconds(const char *text, double *value)
{
    char *end;
    double parsed;

    if (text == NULL || *text == '\0') {
        return -1;
    }
    errno = 0;
    parsed = strtod(text, &end);
    if (errno != 0 || *end != '\0' || !isfinite(parsed) || parsed < 0.0) {
        return -1;
    }
    *value = parsed;
    return 0;
}

static void validate_sample(const Row *bench, const Row *launch,
                            const char *mode, const char *entry,
                            const char *support, Sample *sample)
{
    unsigned long long steps;
    unsigned long long rss;
    unsigned long long child_rss;
    double seconds;

    if (strcmp(bench->value[0], mode) != 0) {
        fail("%s/%s: row mode %s, wanted %s", mode, entry, bench->value[0],
             mode);
    }
    if (strcmp(bench->value[1], entry) != 0) {
        fail("%s/%s: row entry %s", mode, entry, bench->value[1]);
    }
    if (parse_uint(bench->value[2], &steps) != 0 || steps == 0) {
        fail("%s/%s: bad steps %s", mode, entry, bench->value[2]);
    }
    if (parse_seconds(bench->value[3], &sample->load) != 0
            || parse_seconds(bench->value[4], &sample->run) != 0
            || parse_seconds(bench->value[5], &sample->total) != 0) {
        fail("%s/%s: non-finite or invalid timing", mode, entry);
    }
    if (parse_seconds(bench->value[6], &seconds) != 0) {
        fail("%s/%s: bad steps_per_second %s", mode, entry,
             bench->value[6]);
    }
    if (parse_uint(bench->value[7], &rss) != 0 || rss == 0) {
        fail("%s/%s: bad peak_rss_kb %s", mode, entry, bench->value[7]);
    }
    if (strcmp(bench->value[8], support) != 0) {
        fail("%s/%s: support %s, wanted %s", mode, entry, bench->value[8],
             support);
    }
    if (strcmp(bench->value[9], "off") != 0
            || strcmp(bench->value[10], "off") != 0) {
        fail("%s/%s: trace/comparison flags are not off", mode, entry);
    }
    if (parse_seconds(launch->value[0], &sample->wall) != 0) {
        fail("%s/%s: bad launch wall_seconds %s", mode, entry,
             launch->value[0]);
    }
    if (parse_uint(launch->value[1], &child_rss) != 0 || child_rss == 0) {
        fail("%s/%s: bad child_maxrss_kb %s", mode, entry,
             launch->value[1]);
    }
    sample->steps = steps;
    sample->rss = (double)child_rss;
}

static void sample_series(const char *ppcrun, const char *launcher,
                          const char *obj, const char *setup,
                          const char *recording, const char *fixture,
                          const char *mode, const char *entry,
                          size_t repeat, int timeout_seconds, Series *series)
{
    size_t i;

    snprintf(series->entry, sizeof(series->entry), "%s", entry);
    series->mode = mode;
    series->count = repeat;
    for (i = 0; i < repeat; i++) {
        char *argv[16];
        size_t argc = 0;
        char *save = NULL;
        char *line;
        Row bench;
        Row launch;
        int bench_rows = 0;
        int launch_rows = 0;
        char error[256];
        RunChildOptions options;
        Sample *sample = &series->samples[i];
        const char *support = strcmp(mode, "obj") == 0
                            ? "ADDART-obj-execution"
                            : "ADDART-fixture-execution";

        argv[argc++] = (char *)launcher;
        argv[argc++] = (char *)ppcrun;
        if (strcmp(mode, "obj") == 0) {
            argv[argc++] = "--obj";
            argv[argc++] = (char *)obj;
            argv[argc++] = "--setup";
            argv[argc++] = (char *)setup;
            argv[argc++] = "--recording";
            argv[argc++] = (char *)recording;
        } else {
            argv[argc++] = "--fixture";
            argv[argc++] = (char *)fixture;
        }
        argv[argc++] = "--entry";
        argv[argc++] = (char *)entry;
        argv[argc++] = "--bench";
        argv[argc] = NULL;

        run_child_result_free(&pending);
        memset(&options, 0, sizeof(options));
        options.argv = (const char *const *)argv;
        options.timeout_ms = timeout_seconds * 1000;
        if (run_child(&options, &pending, error, sizeof(error)) != 0) {
            fail("%s/%s: cannot run launcher: %s", mode, entry, error);
        }
        if (pending.timed_out) {
            fail("%s/%s: timed out after %d s", mode, entry,
                 timeout_seconds);
        }
        if (pending.launch_stage != RUN_CHILD_LAUNCH_NONE) {
            char status[160];
            run_child_describe(&pending, status, sizeof(status));
            fail("%s/%s: cannot start launcher: %s", mode, entry, status);
        }
        if (pending.output_overflow) {
            fail("%s/%s: launcher output exceeded the %zu-byte capture cap",
                 mode, entry, pending.output_cap);
        }
        if (pending.read_error) {
            fail("%s/%s: cannot read launcher output: %s", mode, entry,
                 strerror(pending.read_errno));
        }
        if (pending.signaled) {
            fail("%s/%s: launcher died by signal %d", mode, entry,
                 pending.term_signal);
        }
        if (!pending.exited || pending.exit_code != 0) {
            fail("%s/%s: launcher exit %d: %s", mode, entry,
                 pending.exited ? pending.exit_code : -1, pending.err);
        }
        line = strtok_r(pending.out, "\n", &save);
        while (line != NULL) {
            if (strncmp(line, "bench ", 6) == 0) {
                if (parse_row(line, "bench", bench_keys,
                              sizeof(bench_keys) / sizeof(bench_keys[0]),
                              &bench, error, sizeof(error)) != 0) {
                    fail("%s/%s: %s", mode, entry, error);
                }
                bench_rows++;
            }
            line = strtok_r(NULL, "\n", &save);
        }
        save = NULL;
        line = strtok_r(pending.err, "\n", &save);
        while (line != NULL) {
            if (strncmp(line, "launch ", 7) == 0) {
                if (parse_row(line, "launch", launch_keys,
                              sizeof(launch_keys) / sizeof(launch_keys[0]),
                              &launch, error, sizeof(error)) != 0) {
                    fail("%s/%s: %s", mode, entry, error);
                }
                launch_rows++;
            } else if (line[0] != '\0') {
                fail("%s/%s: unexpected stderr: %s", mode, entry, line);
            }
            line = strtok_r(NULL, "\n", &save);
        }
        if (bench_rows == 0) {
            fail("%s/%s: bench row missing", mode, entry);
        }
        if (bench_rows > 1) {
            fail("%s/%s: duplicate bench row", mode, entry);
        }
        if (launch_rows == 0) {
            fail("%s/%s: launch row missing", mode, entry);
        }
        if (launch_rows > 1) {
            fail("%s/%s: duplicate launch row", mode, entry);
        }
        validate_sample(&bench, &launch, mode, entry, support, sample);
        run_child_result_free(&pending);
    }
}

typedef struct {
    double mean;
    double min;
    double max;
    double median;
} Stats;

static int compare_double(const void *left, const void *right)
{
    double a = *(const double *)left;
    double b = *(const double *)right;
    return (a > b) - (a < b);
}

static Stats stats_of(const double *values, size_t count)
{
    double *sorted = malloc(count * sizeof(double));
    Stats result;
    double sum = 0.0;
    size_t i;

    if (sorted == NULL) {
        fail("out of memory");
    }
    memcpy(sorted, values, count * sizeof(double));
    qsort(sorted, count, sizeof(double), compare_double);
    for (i = 0; i < count; i++) {
        sum += values[i];
    }
    result.mean = sum / (double)count;
    result.min = sorted[0];
    result.max = sorted[count - 1];
    if ((count & 1) != 0) {
        result.median = sorted[count / 2];
    } else {
        result.median = (sorted[count / 2 - 1] + sorted[count / 2]) / 2.0;
    }
    free(sorted);
    return result;
}

static size_t split_entries(const char *text, char entries[][64])
{
    char copy[512];
    char *save = NULL;
    char *token;
    size_t count = 0;

    if (strlen(text) >= sizeof(copy)) {
        fail("--entries is too long");
    }
    snprintf(copy, sizeof(copy), "%s", text);
    token = strtok_r(copy, ",", &save);
    while (token != NULL) {
        size_t i;
        if (count == MAX_ENTRIES) {
            fail("too many entries (max %d)", MAX_ENTRIES);
        }
        if (*token == '\0' || strlen(token) >= 64) {
            fail("bad entry name");
        }
        for (i = 0; i < count; i++) {
            if (strcmp(entries[i], token) == 0) {
                fail("duplicate entry %s", token);
            }
        }
        snprintf(entries[count], 64, "%s", token);
        count++;
        token = strtok_r(NULL, ",", &save);
    }
    if (count == 0) {
        fail("no entries");
    }
    return count;
}

int main(int argc, char **argv)
{
    const char *ppcrun = NULL;
    const char *launcher = NULL;
    const char *obj = NULL;
    const char *setup = NULL;
    const char *recording = NULL;
    const char *fixture = NULL;
    const char *entries_arg = "PEP,ADDART";
    int repeat = 5;
    int timeout_seconds = 120;
    char entries[MAX_ENTRIES][64];
    size_t entry_count;
    const char *modes[] = {"obj", "fixture"};
    Series series[2][MAX_ENTRIES];
    unsigned long long steps[2][MAX_ENTRIES];
    double child_wall = 0.0;
    double started = now_seconds();
    int arg;
    size_t mode_index;
    size_t entry_index;
    size_t i;

    memset(series, 0, sizeof(series));
    for (arg = 1; arg < argc; arg++) {
        if (strcmp(argv[arg], "--ppcrun") == 0 && arg + 1 < argc) {
            ppcrun = argv[++arg];
        } else if (strcmp(argv[arg], "--launcher") == 0 && arg + 1 < argc) {
            launcher = argv[++arg];
        } else if (strcmp(argv[arg], "--obj") == 0 && arg + 1 < argc) {
            obj = argv[++arg];
        } else if (strcmp(argv[arg], "--setup") == 0 && arg + 1 < argc) {
            setup = argv[++arg];
        } else if (strcmp(argv[arg], "--recording") == 0 && arg + 1 < argc) {
            recording = argv[++arg];
        } else if (strcmp(argv[arg], "--fixture") == 0 && arg + 1 < argc) {
            fixture = argv[++arg];
        } else if (strcmp(argv[arg], "--entries") == 0 && arg + 1 < argc) {
            entries_arg = argv[++arg];
        } else if (strcmp(argv[arg], "--repeat") == 0 && arg + 1 < argc) {
            repeat = atoi(argv[++arg]);
            if (repeat < 1 || repeat > MAX_REPEAT) {
                fail("--repeat must be 1..%d", MAX_REPEAT);
            }
        } else if (strcmp(argv[arg], "--timeout") == 0 && arg + 1 < argc) {
            timeout_seconds = atoi(argv[++arg]);
            if (timeout_seconds < 1 || timeout_seconds > 3600) {
                fail("--timeout must be 1..3600");
            }
        } else {
            fail("usage: %s --ppcrun RUN --launcher LAUNCH --obj OBJ "
                 "--setup SETUP --recording REF --fixture REF "
                 "[--entries PEP,ADDART] [--repeat 5] [--timeout 120]",
                 argv[0]);
        }
    }
    if (ppcrun == NULL || launcher == NULL || obj == NULL || setup == NULL
            || recording == NULL || fixture == NULL) {
        fail("missing required argument");
    }
    entry_count = split_entries(entries_arg, entries);
    for (mode_index = 0; mode_index < 2; mode_index++) {
        for (entry_index = 0; entry_index < entry_count; entry_index++) {
            Series *current = &series[mode_index][entry_index];
            sample_series(ppcrun, launcher, obj, setup, recording, fixture,
                          modes[mode_index], entries[entry_index],
                          (size_t)repeat, timeout_seconds, current);
            for (i = 0; i < current->count; i++) {
                child_wall += current->samples[i].wall;
            }
            steps[mode_index][entry_index] = current->samples[0].steps;
            for (i = 1; i < current->count; i++) {
                if (current->samples[i].steps
                        != steps[mode_index][entry_index]) {
                    fail("%s/%s: steps differ between samples", modes[mode_index],
                         entries[entry_index]);
                }
            }
        }
    }

    printf("repeat=%d trace=off comparison=off fresh_process=yes "
           "launcher=fork+exec\n", repeat);
    printf("mode    entry   steps  load_s(mean/min/max/median)          "
           "run_s(mean/min/max/median)          "
           "wall_s(mean/min/max/median)          "
           "rss_kb(mean/min/max/median)\n");
    for (mode_index = 0; mode_index < 2; mode_index++) {
        for (entry_index = 0; entry_index < entry_count; entry_index++) {
            Series *current = &series[mode_index][entry_index];
            double load[MAX_REPEAT];
            double run[MAX_REPEAT];
            double wall[MAX_REPEAT];
            double rss[MAX_REPEAT];
            Stats load_stats;
            Stats run_stats;
            Stats wall_stats;
            Stats rss_stats;
            for (i = 0; i < current->count; i++) {
                load[i] = current->samples[i].load;
                run[i] = current->samples[i].run;
                wall[i] = current->samples[i].wall;
                rss[i] = current->samples[i].rss;
            }
            load_stats = stats_of(load, current->count);
            run_stats = stats_of(run, current->count);
            wall_stats = stats_of(wall, current->count);
            rss_stats = stats_of(rss, current->count);
            printf("%-7s %-7s %5llu  "
                   "%.6f/%.6f/%.6f/%.6f  "
                   "%.6f/%.6f/%.6f/%.6f  "
                   "%.6f/%.6f/%.6f/%.6f  "
                   "%.0f/%.0f/%.0f/%.0f\n",
                   modes[mode_index], entries[entry_index],
                   steps[mode_index][entry_index], load_stats.mean,
                   load_stats.min, load_stats.max, load_stats.median,
                   run_stats.mean, run_stats.min, run_stats.max,
                   run_stats.median, wall_stats.mean, wall_stats.min,
                   wall_stats.max, wall_stats.median, rss_stats.mean,
                   rss_stats.min, rss_stats.max, rss_stats.median);
        }
    }
    {
        int ok = 1;
        for (entry_index = 0; entry_index < entry_count; entry_index++) {
            if (steps[0][entry_index] != steps[1][entry_index]) {
                ok = 0;
                printf("bench: FAIL: %s steps differ: %llu vs %llu\n",
                       entries[entry_index], steps[0][entry_index],
                       steps[1][entry_index]);
            }
        }
        printf("bench: %s (load = in-memory load, run = execution only, "
               "wall = fork+exec+load+run)\n", ok ? "PASS" : "FAIL");
        if (!ok) {
            return 1;
        }
    }
    {
        double total = now_seconds() - started;
        double overhead = total - child_wall;
        if (overhead < 0.0) {
            overhead = 0.0;
        }
        printf("driver overhead_seconds=%.9f total_seconds=%.9f "
               "child_wall_seconds=%.9f\n", overhead, total, child_wall);
    }
    return 0;
}
