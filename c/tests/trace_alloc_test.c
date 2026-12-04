/* Focused trace allocation-failure coverage (task 112 fix).
 *
 * Built with -DPPC_TRACE_TESTING against trace.c and machine.c objects that
 * carry the test hooks.  A dry run counts every allocation made by trace
 * init, 220 warmed step deltas and the final write; then each allocation in
 * turn is made to fail in a fresh child.  Every failure must exit through
 * the established "ppcrun: out of memory" path with status 1, leave no
 * output trace, and produce no sanitizer/leak text.  A final unfailed child
 * must write bytes identical to the dry run.
 *
 * The hook categories prove the sweep reached tracking maps, snapshot and
 * delta scratch, entry buffer, chunk array/data and the write header/footer
 * buffers.  The shared unknown-delta emitter's two lists must not allocate
 * again after the first warmed step.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#include "ppc_machine.h"
#include "ppc_trace.h"
#include "../src/trace_alloc_hooks.h"

#ifndef PPC_TRACE_TESTING
#error "trace_alloc_test must be built with -DPPC_TRACE_TESTING"
#endif

#define MEM_SIZE 0x10000u
#define CODE 0x100u
#define STEPS 220
#define REASON_LENGTH 3000

static int checks;
static int failures;

static void check(int condition, const char *label)
{
    checks++;
    if (!condition) {
        fprintf(stderr, "trace_alloc_test: FAIL: %s\n", label);
        failures++;
    }
}

static void put_word(PpcMachine *machine, uint64_t addr, uint32_t word)
{
    machine->mem[addr] = (uint8_t)(word >> 24);
    machine->mem[addr + 1] = (uint8_t)(word >> 16);
    machine->mem[addr + 2] = (uint8_t)(word >> 8);
    machine->mem[addr + 3] = (uint8_t)word;
}

static void prepare_machine(PpcMachine *machine)
{
    ppc_machine_init(machine, MEM_SIZE);
    snprintf(machine->config, sizeof(machine->config), "alloc-test");
    snprintf(machine->entry, sizeof(machine->entry), "TEST");
    snprintf(machine->program_name, sizeof(machine->program_name), "TEST");
    snprintf(machine->program_kind, sizeof(machine->program_kind),
             "program");
    machine->pc = CODE;
    machine->lr = PPC_SENTINEL;
    put_word(machine, CODE, 0x60000000u); /* nop */
}

static void reset_hooks(void)
{
    ppc_trace_test_alloc_calls = 0;
    ppc_trace_test_alloc_fail_after = -1;
    memset(ppc_trace_test_alloc_sites, 0,
           sizeof(ppc_trace_test_alloc_sites));
}

static size_t site_count(int site)
{
    size_t i;
    size_t count = 0;
    for (i = 0; i < (size_t)ppc_trace_test_alloc_calls
                    && i < PPC_TRACE_ALLOC_SITES; i++) {
        if (ppc_trace_test_alloc_sites[i] == (unsigned char)site) {
            count++;
        }
    }
    return count;
}

static int has_buffer_site_at_or_after(long index)
{
    long i;
    for (i = index; i < ppc_trace_test_alloc_calls
                    && i < PPC_TRACE_ALLOC_SITES; i++) {
        if (ppc_trace_test_alloc_sites[i] == PPC_TRACE_ALLOC_BUFFER) {
            return 1;
        }
    }
    return 0;
}

/* One traced step: a large memory write produces entry/chunk growth, a
 * fresh unknown byte grows the history/delta lists, and a tagged block with
 * an address grows the tag and protection snapshots. */
static void run_step(PpcTrace *trace, int step)
{
    PpcMachine *machine = trace->machine;
    static uint8_t data[4096];
    uint64_t write_at = 0x1000u + (uint64_t)(step % 4) * 0x1000u;
    uint64_t block = 0xA000u + (uint64_t)(step % 256) * 16u;
    size_t i;

    for (i = 0; i < sizeof(data); i++) {
        data[i] = (uint8_t)(step + (int)i);
    }
    ppc_trace_step_begin(trace);
    trace->mem_may_change = 1;
    ppc_write_bytes(machine, write_at, data, sizeof(data));
    ppc_mem_unknown_add(machine, 0x8000u + (uint64_t)step);
    if (step != 0) {
        /* A nonzero address in the block's second quad makes ppc_set_tag
         * mark all 16 bytes protected; the direct byte is outside the
         * traced write.  Step 0 leaves only the unknown delta so the shared
         * scratch list's first allocation is attributable to it. */
        machine->mem[block + 8] = 1;
        machine->guest_store = 1;
        ppc_set_tag(machine, block, (uint64_t)step + 1);
        machine->guest_store = 0;
    }
    ppc_trace_step_end(trace);
}

static void run_steps(PpcTrace *trace, int first, int count)
{
    int step;
    for (step = first; step < first + count; step++) {
        run_step(trace, step);
    }
}

static void set_reason(PpcMachine *machine)
{
    memset(machine->halt_reason, 'r', REASON_LENGTH);
    machine->halt_reason[REASON_LENGTH] = '\0';
}

/* Full scenario used by both the dry parent and each failure child.  The
 * hook counters must be reset after prepare_machine() and before
 * ppc_trace_init(). */
static int run_scenario(PpcTrace *trace, PpcMachine *machine,
                        const char *path)
{
    char error[256];

    ppc_trace_init(trace, machine);
    if (ppc_trace_set_schema(trace, 1) != 0) {
        return -2;
    }
    run_steps(trace, 0, STEPS);
    set_reason(machine);
    error[0] = '\0';
    if (ppc_trace_write(trace, path, "state-TEST.json", error,
                        sizeof(error)) != 0) {
        return -3;
    }
    ppc_trace_free(trace);
    ppc_machine_free(machine);
    return 0;
}

static int files_equal(const char *left, const char *right)
{
    FILE *a = fopen(left, "rb");
    FILE *b = fopen(right, "rb");
    int equal = 1;

    if (a == NULL || b == NULL) {
        if (a != NULL) fclose(a);
        if (b != NULL) fclose(b);
        return 0;
    }
    for (;;) {
        int ca = fgetc(a);
        int cb = fgetc(b);
        if (ca != cb) {
            equal = 0;
            break;
        }
        if (ca == EOF) {
            break;
        }
    }
    fclose(a);
    fclose(b);
    return equal;
}

static int read_all(int fd, char *buffer, size_t size)
{
    size_t used = 0;
    while (used + 1 < size) {
        ssize_t got = read(fd, buffer + used, size - used - 1);
        if (got < 0) {
            if (errno == EINTR) {
                continue;
            }
            break;
        }
        if (got == 0) {
            break;
        }
        used += (size_t)got;
    }
    buffer[used] = '\0';
    return 0;
}

static int run_child(const char *path, int fail_after, char *stderr_text,
                     size_t stderr_size, int *status)
{
    int pipefd[2];
    pid_t child;
    int waited;

    if (pipe(pipefd) != 0) {
        return -1;
    }
    child = fork();
    if (child < 0) {
        close(pipefd[0]);
        close(pipefd[1]);
        return -1;
    }
    if (child == 0) {
        PpcMachine machine;
        PpcTrace trace;
        int result;
        close(pipefd[0]);
        if (dup2(pipefd[1], STDERR_FILENO) < 0) {
            _exit(3);
        }
        close(pipefd[1]);
        prepare_machine(&machine);
        reset_hooks();
        ppc_trace_test_alloc_fail_after = fail_after;
        result = run_scenario(&trace, &machine, path);
        _exit(result == 0 ? 0 : 1);
    }
    close(pipefd[1]);
    read_all(pipefd[0], stderr_text, stderr_size);
    close(pipefd[0]);
    waited = 0;
    while (waitpid(child, &waited, 0) < 0) {
        if (errno != EINTR) {
            return -1;
        }
    }
    *status = waited;
    return 0;
}

static int stderr_is_clean(const char *text)
{
    return strstr(text, "LeakSanitizer") == NULL
        && strstr(text, "AddressSanitizer") == NULL
        && strstr(text, "UndefinedBehaviorSanitizer") == NULL
        && strstr(text, "runtime error") == NULL;
}

int main(void)
{
    char directory[4096];
    const char *tmpdir = getenv("TMPDIR");
    char baseline[4160];
    char success[4160];
    PpcMachine machine;
    PpcTrace trace;
    long calls_after_steps;
    long total_allocations;
    long warm_delta;
    size_t delta_sites;
    long n;
    int status;

    if (tmpdir == NULL || tmpdir[0] == '\0') {
        tmpdir = "/tmp";
    }
    if (snprintf(directory, sizeof(directory),
                 "%s/trace_alloc_test.XXXXXX", tmpdir)
            >= (int)sizeof(directory)) {
        fputs("trace_alloc_test: TMPDIR path is too long\n", stderr);
        return 2;
    }
    if (mkdtemp(directory) == NULL) {
        perror("trace_alloc_test: mkdtemp");
        return 2;
    }
    snprintf(baseline, sizeof(baseline), "%s/baseline.json", directory);
    snprintf(success, sizeof(success), "%s/success.json", directory);

    prepare_machine(&machine);
    reset_hooks();
    ppc_trace_init(&trace, &machine);
    if (ppc_trace_set_schema(&trace, 1) != 0) {
        fprintf(stderr, "trace_alloc_test: bad schema\n");
        return 2;
    }
    run_steps(&trace, 0, 5);
    warm_delta = (long)site_count(PPC_TRACE_ALLOC_DELTA_LIST);
    run_steps(&trace, 5, 1);
    check((long)site_count(PPC_TRACE_ALLOC_DELTA_LIST) == warm_delta,
          "warmed unknown-delta lists do not allocate again");
    run_steps(&trace, 6, STEPS - 6);
    calls_after_steps = ppc_trace_test_alloc_calls;
    set_reason(&machine);
    check(ppc_trace_write(&trace, baseline, "state-TEST.json", NULL, 0) == 0,
          "dry run writes the baseline");
    delta_sites = site_count(PPC_TRACE_ALLOC_DELTA_LIST);
    check(delta_sites >= 1 && delta_sites <= 2,
          "shared unknown-delta lists allocate once each at most");
    check(site_count(PPC_TRACE_ALLOC_PREV_MEM) == 1, "prev_mem allocation");
    check(site_count(PPC_TRACE_ALLOC_TRACK_MAP) == 2,
          "two tracking maps allocated");
    check(site_count(PPC_TRACE_ALLOC_MACHINE_LIST) >= 1,
          "machine dirty/history list growth covered");
    check(site_count(PPC_TRACE_ALLOC_U64_LIST) >= 1,
          "snapshot/scratch u64 growth covered");
    check(site_count(PPC_TRACE_ALLOC_TAG_LIST) >= 1,
          "snapshot tag growth covered");
    check(has_buffer_site_at_or_after(calls_after_steps),
          "write header/footer buffer allocation covered");
    check(site_count(PPC_TRACE_ALLOC_CHUNK_ARRAY) >= 1,
          "chunk array growth covered");
    check(site_count(PPC_TRACE_ALLOC_CHUNK_DATA) >= 16,
          "chunk data allocations covered");
    total_allocations = ppc_trace_test_alloc_calls;
    ppc_trace_free(&trace);
    ppc_machine_free(&machine);

    for (n = 1; n <= total_allocations; n++) {
        char path[4160];
        char text[4096];
        int result;
        snprintf(path, sizeof(path), "%s/fail-%ld.json", directory, n);
        unlink(path);
        text[0] = '\0';
        result = run_child(path, (int)n, text, sizeof(text), &status);
        if (result != 0) {
            check(0, "fork/wait failure");
            break;
        }
        if (!(WIFEXITED(status) && WEXITSTATUS(status) == 1)) {
            check(0, "allocation failure exits 1");
            fprintf(stderr, "trace_alloc_test: child %ld status 0x%x %s\n",
                    n, (unsigned)status, text);
            continue;
        }
        if (strstr(text, "ppcrun: out of memory") == NULL) {
            check(0, "allocation failure uses the OOM diagnostic");
            fprintf(stderr, "trace_alloc_test: child %ld: %s\n", n, text);
        }
        if (!stderr_is_clean(text)) {
            check(0, "allocation failure leaves no sanitizer report");
            fprintf(stderr, "trace_alloc_test: child %ld: %s\n", n, text);
        }
        if (access(path, F_OK) == 0) {
            check(0, "allocation failure writes no trace");
        }
    }

    {
        char text[4096];
        text[0] = '\0';
        unlink(success);
        if (run_child(success, -1, text, sizeof(text), &status) != 0
                || !(WIFEXITED(status) && WEXITSTATUS(status) == 0)) {
            check(0, "unfailed child succeeds");
            fprintf(stderr, "trace_alloc_test: success child: %s\n", text);
        } else {
            check(files_equal(baseline, success),
                  "unfailed child writes identical bytes");
        }
    }

    unlink(baseline);
    unlink(success);
    rmdir(directory);
    if (failures != 0) {
        fprintf(stderr, "trace_alloc_test: FAIL (%d/%d checks)\n",
                failures, checks);
        return 1;
    }
    printf("trace_alloc_test: PASS (%d checks, %ld allocation failures)\n",
           checks, n - 1);
    return 0;
}
