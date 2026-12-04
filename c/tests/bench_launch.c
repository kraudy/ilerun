/* Tiny fork+exec launcher for the task-89 benchmark.
 *
 * Python's posix_spawn/vfork inherits the interpreter's high-water RSS, so
 * ru_maxrss reported from a process spawned directly by Python is inflated
 * (and identical for both modes).  Forking from this small launcher and
 * reading wait4() gives the child's own peak RSS.  Test/support code only.
 */
#define _DEFAULT_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <sys/resource.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

int main(int argc, char **argv)
{
    struct timespec start;
    struct timespec end;
    struct rusage usage;
    pid_t child;
    int status;
    double wall;
    if (argc < 2) {
        fprintf(stderr, "usage: %s PROGRAM [ARGS...]\n", argv[0]);
        return 2;
    }
    clock_gettime(CLOCK_MONOTONIC, &start);
    child = fork();
    if (child == 0) {
        execv(argv[1], &argv[1]);
        _exit(127);
    }
    if (child < 0) {
        perror("bench_launch: fork");
        return 2;
    }
    if (wait4(child, &status, 0, &usage) < 0) {
        perror("bench_launch: wait4");
        return 2;
    }
    clock_gettime(CLOCK_MONOTONIC, &end);
    wall = (double)(end.tv_sec - start.tv_sec)
         + (double)(end.tv_nsec - start.tv_nsec) / 1e9;
    /* The task-107 measurement harness asks for CPU and fault counters;
     * leave the established two-key line unchanged for other callers. */
    if (getenv("BENCH_LAUNCH_EXTRA") != NULL) {
        fprintf(stderr,
                "launch wall_seconds=%.9f child_maxrss_kb=%ld "
                "cpu_user_seconds=%.9f cpu_system_seconds=%.9f "
                "minflt=%ld majflt=%ld nvcsw=%ld nivcsw=%ld\n",
                wall, usage.ru_maxrss,
                (double)usage.ru_utime.tv_sec
                    + (double)usage.ru_utime.tv_usec / 1e6,
                (double)usage.ru_stime.tv_sec
                    + (double)usage.ru_stime.tv_usec / 1e6,
                usage.ru_minflt, usage.ru_majflt,
                usage.ru_nvcsw, usage.ru_nivcsw);
    } else {
        fprintf(stderr, "launch wall_seconds=%.9f child_maxrss_kb=%ld\n",
                wall, usage.ru_maxrss);
    }
    if (WIFEXITED(status)) {
        return WEXITSTATUS(status);
    }
    return 1;
}
