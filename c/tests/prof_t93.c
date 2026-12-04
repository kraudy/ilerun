/* Stage profiler for ppcrun --obj and --fixture (task 93).
 *
 * Test/support code only.  ppcrun's stages live partly in fixture.c, which
 * another task owns, so this harness calls the same public functions in the
 * same order as ppcrun and reports exclusive wall time per stage.  Build it
 * through tests/prof_wrap.c (-Wl,--wrap) to get allocation marks and
 * sha256_hex/json_parse call, byte and time totals without touching the
 * production objects.
 *
 * Usage:
 *   prof_t93 --obj OBJ --setup SETUP --recording DIR --entry PEP
 *            [--trace FILE] [--repeat N]
 *   prof_t93 --fixture DIR --entry PEP [--trace FILE] [--repeat N]
 *
 * --repeat N replays the whole sequence in one process (used only for
 * gprof attribution; headline numbers come from fresh release processes).
 */
#define _POSIX_C_SOURCE 200809L
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "ibmi_adapter.h"
#include "ibmi_image.h"
#include "ibmi_obj.h"
#include "ppc_audit.h"
#include "ppc_fixture.h"
#include "ppc_machine.h"
#include "ppc_run_obj.h"
#include "ppc_sha256.h"
#include "ppc_trace.h"

#define ADDART_SETUP_SHA256 \
    "e101d7b19ea3af92c1df52fb13cc12960d1500387c3eb7e24ff7ba614bcd08f7"

void prof_mark(const char *label);
void prof_aux_dump(void);

static double now_seconds(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec + (double)ts.tv_nsec / 1e9;
}

typedef struct {
    const char *mode;
    const char *entry;
    double start;
} Run;

static void stage(Run *run, const char *name)
{
    double now = now_seconds();
    printf("stage mode=%s entry=%s name=%s seconds=%.9f\n",
           run->mode, run->entry, name, now - run->start);
    prof_mark(name);
    run->start = now;
}

static void fail(const char *what, const char *error)
{
    fprintf(stderr, "prof_t93: %s: %s\n", what, error);
    exit(1);
}

static char *join_path(const char *dir, const char *name)
{
    size_t dl = strlen(dir);
    size_t nl = strlen(name);
    char *path = malloc(dl + nl + 2);
    if (path == NULL) {
        fail("join_path", "out of memory");
    }
    sprintf(path, "%s/%s", dir, name);
    return path;
}

static int read_whole(const char *path, uint8_t **data, size_t *size,
                      char *err, size_t err_len)
{
    FILE *file = fopen(path, "rb");
    long end;
    uint8_t *buffer;
    if (file == NULL) {
        snprintf(err, err_len, "%s: %s", path, strerror(errno));
        return -1;
    }
    if (fseek(file, 0, SEEK_END) != 0 || (end = ftell(file)) < 0
            || fseek(file, 0, SEEK_SET) != 0) {
        fclose(file);
        snprintf(err, err_len, "%s: cannot size", path);
        return -1;
    }
    buffer = malloc((size_t)end == 0 ? 1 : (size_t)end);
    if (buffer == NULL) {
        fclose(file);
        snprintf(err, err_len, "out of memory");
        return -1;
    }
    if (end != 0 && fread(buffer, 1, (size_t)end, file) != (size_t)end) {
        free(buffer);
        fclose(file);
        snprintf(err, err_len, "%s: short read", path);
        return -1;
    }
    fclose(file);
    *data = buffer;
    *size = (size_t)end;
    return 0;
}

typedef struct {
    int is_pep;
    uint64_t pc;
} EntryInfo;

static int resolve_entry(const IbmiObj *obj, const char *entry, EntryInfo *out,
                         char *err, size_t err_len)
{
    IbmiEntry entries[2];
    size_t count = ibmi_image_entries(obj, entries);
    size_t i;
    for (i = 0; i < count; i++) {
        if ((entries[i].is_pep && strcmp(entry, "PEP") == 0)
                || (!entries[i].is_pep
                    && strcmp(entries[i].name, entry) == 0)) {
            out->is_pep = entries[i].is_pep;
            out->pc = entries[i].pc;
            return 0;
        }
    }
    snprintf(err, err_len, "no %s entry", entry);
    return -1;
}

typedef struct {
    PpcMachine machine;
    IbmiMachineOwner owner;
    int has_owner;
} LoadedMachine;

static void free_loaded(LoadedMachine *loaded, const char *mode)
{
    (void)mode;
    ppc_machine_free(&loaded->machine);
}

/* Object mode: one stage per step of ppc_obj_prepare(). */
static void load_obj(const char *obj_path, const char *setup_path,
                     const char *recording, const char *entry,
                     LoadedMachine *loaded, Run *run)
{
    uint8_t *obj_data = NULL;
    size_t obj_size = 0;
    uint8_t *setup_data = NULL;
    size_t setup_size = 0;
    IbmiObj obj;
    IbmiSetup *setup = NULL;
    void *image = NULL;
    const IbmiImageView *view;
    PpcPlanInfo plan;
    char digest[65];
    char error[1024];
    char *manifest_path = join_path(recording, "manifest.json");
    char *recording_path = join_path(recording, "recording.json");
    char *entry_path = malloc(strlen(recording) + strlen(entry) + 16);
    EntryInfo entry_info;
    int result = -1;

    if (entry_path == NULL) {
        fail("load_obj", "out of memory");
    }
    sprintf(entry_path, "%s/entry-%s.json", recording, entry);
    memset(&obj, 0, sizeof(obj));
    memset(&loaded->machine, 0, sizeof(loaded->machine));
    memset(&loaded->owner, 0, sizeof(loaded->owner));
    prof_mark("start");
    stage(run, "begin");
    {
        const char *const allowed[] = {obj_path, setup_path, manifest_path,
                                       recording_path, entry_path};
        if (ppc_audit_begin(allowed, 5, error, sizeof(error)) != 0) {
            fail("audit", error);
        }
    }
    stage(run, "audit_begin");
    if (read_whole(obj_path, &obj_data, &obj_size, error,
                   sizeof(error)) != 0) {
        fail("read obj", error);
    }
    stage(run, "read_obj");
    if (ibmi_obj_parse(obj_data, obj_size, &obj, error, sizeof(error)) != 0) {
        fail("parse obj", error);
    }
    stage(run, "parse_obj");
    if (resolve_entry(&obj, entry, &entry_info, error, sizeof(error)) != 0) {
        fail("entry", error);
    }
    stage(run, "resolve_entry");
    if (read_whole(setup_path, &setup_data, &setup_size, error,
                   sizeof(error)) != 0) {
        fail("read setup", error);
    }
    stage(run, "read_setup");
    sha256_hex(setup_data, setup_size, digest);
    if (strcmp(digest, ADDART_SETUP_SHA256) != 0) {
        fail("setup hash", digest);
    }
    stage(run, "sha_setup");
    if (ibmi_setup_parse((const char *)setup_data, setup_size, &setup, error,
                         sizeof(error)) != 0) {
        fail("parse setup", error);
    }
    stage(run, "parse_setup");
    if (ibmi_image_build(&obj, setup, entry_info.is_pep, &image, error,
                         sizeof(error)) != 0) {
        fail("image build", error);
    }
    stage(run, "image_build");
    view = ibmi_image_view(image);
    if (view == NULL) {
        fail("image view", "null");
    }
#ifdef PROF_T93_BASELINE
    if (ibmi_machine_from_image(&loaded->owner, view, error,
                                sizeof(error)) != 0) {
        fail("adapter", error);
    }
#else
    if (ibmi_machine_from_image_deferred(&loaded->owner, view, error,
                                         sizeof(error)) != 0) {
        fail("adapter", error);
    }
#endif
    loaded->has_owner = 1;
    stage(run, "adapter_from_image");
    if (ppc_plan_load(recording, entry, &loaded->owner.machine, &plan, error,
                      sizeof(error)) != 0) {
        fail("plan", error);
    }
    stage(run, "plan_load");
    if (ibmi_machine_matches_image(&loaded->owner, view, error,
                                   sizeof(error)) != 0) {
        fail("post-plan verify", error);
    }
    stage(run, "post_plan_verify");
    {
        size_t i;
        size_t unknown = 0;
        for (i = 0; i < view->mem_size; i++) {
            if (view->unknown[i]) {
                unknown++;
            }
        }
        (void)unknown;
    }
    stage(run, "stats_scan");
    ibmi_image_free(image);
    ibmi_setup_free(setup);
    ibmi_obj_free(&obj);
    free(obj_data);
    free(setup_data);
    free(manifest_path);
    free(recording_path);
    free(entry_path);
    ppc_audit_end();
    loaded->machine = loaded->owner.machine;
    memset(&loaded->owner, 0, sizeof(loaded->owner));
    loaded->has_owner = 0;
    stage(run, "cleanup");
    result = 0;
    (void)result;
}

static void load_fixture(const char *dir, const char *entry,
                         LoadedMachine *loaded, Run *run)
{
    char error[1024];
    int schema_minor = 0;
    memset(&loaded->machine, 0, sizeof(loaded->machine));
    memset(&loaded->owner, 0, sizeof(loaded->owner));
    loaded->has_owner = 0;
    prof_mark("start");
    stage(run, "begin");
    if (ppc_fixture_load(dir, entry, &loaded->machine, &schema_minor, error,
                         sizeof(error)) != 0) {
        fail("fixture load", error);
    }
    /* prof_t93's trace output is the 1.0 writer; the fixture profile runs
     * against ADDART, whose validated manifest minor is 0. */
    if (schema_minor != 0) {
        fail("fixture load", "prof_t93 only profiles schema 1.0 fixtures");
    }
    stage(run, "fixture_load");
}

static double run_plain(PpcMachine *machine)
{
    double start = now_seconds();
    int stop = ppc_run(machine, 10000000);
    double elapsed = now_seconds() - start;
    if (stop != 0) {
        fprintf(stderr, "prof_t93: run stopped: %s\n", machine->stop_msg);
        exit(1);
    }
    return elapsed;
}

static void trace_begin_cb(void *context)
{
    ppc_trace_step_begin((PpcTrace *)context);
}

static void trace_end_cb(void *context)
{
    ppc_trace_step_end((PpcTrace *)context);
}

static void run_trace(PpcMachine *machine, const char *path, Run *run)
{
    PpcTrace trace;
    char error[1024];
    char initial[64];

    snprintf(initial, sizeof(initial), "state-%s.json", run->entry);
    ppc_trace_init(&trace, machine);
    machine->trace_begin = trace_begin_cb;
    machine->trace_end = trace_end_cb;
    machine->trace_context = &trace;
    stage(run, "trace_init");
    {
        double start = now_seconds();
        int stop = ppc_run(machine, 10000000);
        printf("stage mode=%s entry=%s name=run_trace seconds=%.9f\n",
               run->mode, run->entry, now_seconds() - start);
        prof_mark("run_trace");
        if (stop != 0) {
            fail("trace run", machine->stop_msg);
        }
    }
    run->start = now_seconds();
    {
        double start = now_seconds();
        if (ppc_trace_write(&trace, path, initial, error,
                            sizeof(error)) != 0) {
            fail("trace write", error);
        }
        printf("stage mode=%s entry=%s name=trace_write seconds=%.9f\n",
               run->mode, run->entry, now_seconds() - start);
        prof_mark("trace_write");
    }
    run->start = now_seconds();
    ppc_trace_free(&trace);
    stage(run, "trace_free");
}

int main(int argc, char **argv)
{
    const char *obj = NULL;
    const char *setup = NULL;
    const char *recording = NULL;
    const char *fixture = NULL;
    const char *entry = NULL;
    const char *trace_path = NULL;
    int repeat = 1;
    int i;
    int obj_mode;

    for (i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--obj") == 0 && i + 1 < argc) {
            obj = argv[++i];
        } else if (strcmp(argv[i], "--setup") == 0 && i + 1 < argc) {
            setup = argv[++i];
        } else if (strcmp(argv[i], "--recording") == 0 && i + 1 < argc) {
            recording = argv[++i];
        } else if (strcmp(argv[i], "--fixture") == 0 && i + 1 < argc) {
            fixture = argv[++i];
        } else if (strcmp(argv[i], "--entry") == 0 && i + 1 < argc) {
            entry = argv[++i];
        } else if (strcmp(argv[i], "--trace") == 0 && i + 1 < argc) {
            trace_path = argv[++i];
        } else if (strcmp(argv[i], "--repeat") == 0 && i + 1 < argc) {
            repeat = atoi(argv[++i]);
        } else {
            fprintf(stderr, "prof_t93: bad argument %s\n", argv[i]);
            return 2;
        }
    }
    obj_mode = obj != NULL;
    if (entry == NULL || (obj_mode
            ? (setup == NULL || recording == NULL)
            : fixture == NULL)) {
        fprintf(stderr, "prof_t93: missing mode arguments\n");
        return 2;
    }

    for (i = 0; i < repeat; i++) {
        Run run = {obj_mode ? "obj" : "fixture", entry, now_seconds()};
        LoadedMachine loaded;
        LoadedMachine traced;
        double elapsed;
        char trace_name[128];

        if (obj_mode) {
            load_obj(obj, setup, recording, entry, &loaded, &run);
        } else {
            load_fixture(fixture, entry, &loaded, &run);
        }
        elapsed = run_plain(&loaded.machine);
        printf("stage mode=%s entry=%s name=run_plain seconds=%.9f\n",
               run.mode, entry, elapsed);
        prof_mark("run_plain");
        free_loaded(&loaded, run.mode);
        stage(&run, "free");

        if (trace_path != NULL) {
            snprintf(trace_name, sizeof(trace_name), "%s.%d", trace_path, i);
            run.start = now_seconds();
            if (obj_mode) {
                load_obj(obj, setup, recording, entry, &traced, &run);
            } else {
                load_fixture(fixture, entry, &traced, &run);
            }
            run_trace(&traced.machine, trace_name, &run);
            free_loaded(&traced, run.mode);
            stage(&run, "free_traced");
        }
    }
    prof_aux_dump();
    return 0;
}
