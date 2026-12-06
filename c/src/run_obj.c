#define _POSIX_C_SOURCE 200809L
#include "ppc_run_obj.h"

#include <errno.h>
#include <inttypes.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "ibmi_adapter.h"
#include "ibmi_image.h"
#include "ibmi_lib.h"
#include "ibmi_obj.h"
#include "ppc_audit.h"
#include "ppc_fixture.h"
#include "ppc_ile_init.h"
#include "ppc_json.h"
#include "ppc_sha256.h"

/* reference/ADDART/setup.sha256: the setup fixture is whitelisted here
 * because manifest.json predates it (task-87 amendment).  A caller may
 * override the expected digest only for a deliberately rehashed setup
 * (the semantic negative tests); production never disables the check. */
#define ADDART_SETUP_SHA256 \
    "e101d7b19ea3af92c1df52fb13cc12960d1500387c3eb7e24ff7ba614bcd08f7"

static int fail(char *err, size_t err_len, const char *fmt, ...)
{
    if (err != NULL && err_len > 0) {
        va_list ap;
        va_start(ap, fmt);
        vsnprintf(err, err_len, fmt, ap);
        va_end(ap);
    }
    return -1;
}

int ppc_obj_prepare_image(const IbmiObj *obj, const char *setup_json,
                          size_t setup_length, int pep_entry,
                          PpcMachine *machine, char *err, size_t err_len)
{
    IbmiSetup *setup = NULL;
    void *image = NULL;
    const IbmiImageView *view;
    IbmiMachineOwner owner;
    int owner_ready = 0;
    int result = -1;

    memset(&owner, 0, sizeof(owner));
    if (obj == NULL || setup_json == NULL || machine == NULL) {
        return fail(err, err_len, "object image preparation needs object, "
                    "setup and machine");
    }
    memset(machine, 0, sizeof(*machine));
    if (ibmi_setup_parse(setup_json, setup_length, &setup,
                         err, err_len) != 0
            || ibmi_image_build(obj, setup, pep_entry, &image,
                                err, err_len) != 0) {
        goto done;
    }
    view = ibmi_image_view(image);
    if (view == NULL) {
        fail(err, err_len, "image builder returned no view");
        goto done;
    }
    if (ibmi_machine_from_image_deferred(&owner, view,
                                         err, err_len) != 0) {
        goto done;
    }
    owner_ready = 1;
    if (ibmi_machine_matches_image(&owner, view, err, err_len) != 0) {
        goto done;
    }
    *machine = owner.machine;
    memset(&owner, 0, sizeof(owner));
    owner_ready = 0;
    result = 0;

done:
    if (owner_ready) {
        ibmi_machine_cleanup(&owner);
    }
    ibmi_image_free(image);
    ibmi_setup_free(setup);
    if (result != 0) {
        ppc_machine_free(machine);
        memset(machine, 0, sizeof(*machine));
    }
    return result;
}

int ppc_obj_prepare_multi_image(const PpcObjImageMember *members,
                                size_t n_members, size_t entry_member,
                                int pep_entry,
                                const IbmiImageBinding *bindings,
                                size_t n_bindings, PpcMachine *machine,
                                char *err, size_t err_len)
{
    IbmiSetup **setups = NULL;
    IbmiImageMember *image_members = NULL;
    void *image = NULL;
    const IbmiImageView *view;
    IbmiMachineOwner owner;
    size_t i;
    int owner_ready = 0;
    int result = -1;

    memset(&owner, 0, sizeof(owner));
    if (members == NULL || n_members < 2 || machine == NULL) {
        return fail(err, err_len, "multi-object preparation needs at least "
                    "two members and a machine");
    }
    memset(machine, 0, sizeof(*machine));
    setups = calloc(n_members, sizeof(*setups));
    image_members = calloc(n_members, sizeof(*image_members));
    if (setups == NULL || image_members == NULL) {
        fail(err, err_len, "out of memory for multi-object setup");
        goto done;
    }
    for (i = 0; i < n_members; i++) {
        if (members[i].obj == NULL || members[i].setup_json == NULL
                || members[i].role == NULL) {
            fail(err, err_len, "activation %zu needs object, setup and "
                 "role", i);
            goto done;
        }
        if (ibmi_setup_parse(members[i].setup_json,
                             members[i].setup_length, &setups[i],
                             err, err_len) != 0) {
            goto done;
        }
        image_members[i].obj = members[i].obj;
        image_members[i].setup = setups[i];
        image_members[i].role = members[i].role;
        image_members[i].object_base = members[i].object_base;
    }
    if (ibmi_image_build_multi(image_members, n_members, entry_member,
                               pep_entry, bindings, n_bindings, &image,
                               err, err_len) != 0) {
        goto done;
    }
    view = ibmi_image_view(image);
    if (view == NULL) {
        fail(err, err_len, "multi-image builder returned no view");
        goto done;
    }
    if (ibmi_machine_from_image_deferred(&owner, view,
                                         err, err_len) != 0) {
        goto done;
    }
    owner_ready = 1;
    if (ibmi_machine_matches_image(&owner, view, err, err_len) != 0) {
        goto done;
    }
    *machine = owner.machine;
    memset(&owner, 0, sizeof(owner));
    owner_ready = 0;
    result = 0;

done:
    if (owner_ready) {
        ibmi_machine_cleanup(&owner);
    }
    ibmi_image_free(image);
    if (setups != NULL) {
        for (i = 0; i < n_members; i++) {
            ibmi_setup_free(setups[i]);
        }
    }
    free(image_members);
    free(setups);
    if (result != 0) {
        ppc_machine_free(machine);
        memset(machine, 0, sizeof(*machine));
    }
    return result;
}

static char *join_path(const char *dir, const char *name)
{
    size_t dl = strlen(dir);
    size_t nl = strlen(name);
    size_t slash = (dl != 0 && dir[dl - 1] == '/') ? 0 : 1;
    char *path = malloc(dl + slash + nl + 1);
    if (path == NULL) {
        fprintf(stderr, "ppcrun: out of memory\n");
        exit(1);
    }
    memcpy(path, dir, dl);
    if (slash) {
        path[dl] = '/';
    }
    memcpy(path + dl + slash, name, nl + 1);
    return path;
}

static int read_whole(const char *path, uint8_t **data, size_t *size,
                      char *err, size_t err_len)
{
    FILE *file;
    long end;
    uint8_t *buffer;
    size_t length;
    if (ppc_audit_check(path, err, err_len) != 0) {
        return -1;
    }
    file = fopen(path, "rb");
    if (file == NULL) {
        return fail(err, err_len, "%s: cannot open: %s", path,
                    strerror(errno));
    }
    if (fseek(file, 0, SEEK_END) != 0 || (end = ftell(file)) < 0
            || fseek(file, 0, SEEK_SET) != 0) {
        fclose(file);
        return fail(err, err_len, "%s: cannot size", path);
    }
    length = (size_t)end;
    buffer = malloc(length == 0 ? 1 : length);
    if (buffer == NULL) {
        fclose(file);
        return fail(err, err_len, "out of memory reading %s", path);
    }
    if (length != 0 && fread(buffer, 1, length, file) != length) {
        free(buffer);
        fclose(file);
        return fail(err, err_len, "%s: short read", path);
    }
    if (fclose(file) != 0) {
        free(buffer);
        return fail(err, err_len, "%s: cannot close", path);
    }
    *data = buffer;
    *size = length;
    return 0;
}

static int resolve_entry(const IbmiObj *obj, const char *entry,
                         int *is_pep, uint64_t *pc, char *err,
                         size_t err_len)
{
    IbmiEntry entries[2];
    size_t count = ibmi_image_entries(obj, entries);
    size_t i;
    for (i = 0; i < count; i++) {
        int match = entries[i].is_pep ? strcmp(entry, "PEP") == 0
                                      : strcmp(entries[i].name, entry) == 0;
        if (match) {
            *is_pep = entries[i].is_pep;
            *pc = entries[i].pc;
            return 0;
        }
    }
    return fail(err, err_len, "the object has no %s entry", entry);
}

int ppc_obj_prepare(const char *obj_path, const char *setup_path,
                    const char *setup_sha256, const char *recording_dir,
                    const char *entry, PpcMachine *machine,
                    PpcObjStats *stats, char *err, size_t err_len)
{
    uint8_t *obj_data = NULL;
    size_t obj_size = 0;
    uint8_t *setup_data = NULL;
    size_t setup_size = 0;
    IbmiObj obj;
    IbmiSetup *setup = NULL;
    void *image = NULL;
    const IbmiImageView *view;
    IbmiMachineOwner owner;
    PpcPlanInfo plan;
    char digest[65];
    const char *expected_sha;
    char *allowed[5];
    int n_allowed = 0;
    char *plan_path = NULL;
    char *manifest_path = NULL;
    char *recording_path = NULL;
    char *entry_plan = NULL;
    int is_pep = 0;
    uint64_t entry_pc = 0;
    int machine_ready = 0;
    int result = -1;

    memset(&obj, 0, sizeof(obj));
    memset(&owner, 0, sizeof(owner));
    memset(&plan, 0, sizeof(plan));
    memset(machine, 0, sizeof(*machine));

    plan_path = join_path(recording_dir, "entry-");
    {
        size_t n = strlen(plan_path) + strlen(entry) + 6;
        entry_plan = malloc(n);
        manifest_path = join_path(recording_dir, "manifest.json");
        recording_path = join_path(recording_dir, "recording.json");
        if (entry_plan == NULL) {
            fprintf(stderr, "ppcrun: out of memory\n");
            exit(1);
        }
        snprintf(entry_plan, n, "%s%s.json", plan_path, entry);
        free(plan_path);
    }
    allowed[n_allowed++] = (char *)obj_path;
    allowed[n_allowed++] = (char *)setup_path;
    allowed[n_allowed++] = manifest_path;
    allowed[n_allowed++] = recording_path;
    allowed[n_allowed++] = entry_plan;
    if (ppc_audit_begin((const char *const *)allowed, (size_t)n_allowed,
                        err, err_len) != 0) {
        goto done;
    }

    if (read_whole(obj_path, &obj_data, &obj_size, err, err_len) != 0) {
        goto done;
    }
    if (ibmi_obj_parse(obj_data, obj_size, &obj, err, err_len) != 0) {
        goto done;
    }
    if (resolve_entry(&obj, entry, &is_pep, &entry_pc, err, err_len) != 0) {
        goto done;
    }

    if (read_whole(setup_path, &setup_data, &setup_size, err, err_len) != 0) {
        goto done;
    }
    expected_sha = setup_sha256 != NULL ? setup_sha256 : ADDART_SETUP_SHA256;
    sha256_hex(setup_data, setup_size, digest);
    if (strcmp(digest, expected_sha) != 0) {
        fail(err, err_len, "%s: sha256 %s does not match the expected %s "
             "(setup fixture integrity)", setup_path, digest, expected_sha);
        goto done;
    }
    if (ibmi_setup_parse((const char *)setup_data, setup_size, &setup, err,
                         err_len) != 0) {
        goto done;
    }
    if (ibmi_image_build(&obj, setup, is_pep, &image, err, err_len) != 0) {
        goto done;
    }
    view = ibmi_image_view(image);
    if (view == NULL) {
        fail(err, err_len, "image builder returned no view");
        goto done;
    }
    if (view->pep != is_pep || view->entry_pc != entry_pc) {
        fail(err, err_len, "image entry (0x%llx, pep=%d) does not match the "
             "object entry (0x%llx, pep=%d)",
             (unsigned long long)view->entry_pc, view->pep,
             (unsigned long long)entry_pc, is_pep);
        goto done;
    }

    if (ibmi_machine_from_image_deferred(&owner, view, err, err_len) != 0) {
        goto done;
    }
    machine_ready = 1;
    if (ppc_plan_load(recording_dir, entry, &owner.machine, &plan, err,
                      err_len) != 0) {
        goto done;
    }

    /* Object-derived state is authoritative; the plan may only agree. */
    if (plan.plan_pc != view->entry_pc
            || plan.config_pc != view->entry_pc) {
        fail(err, err_len, "recording entry pc 0x%llx/0x%llx does not match "
             "the object-derived entry 0x%llx",
             (unsigned long long)plan.plan_pc,
             (unsigned long long)plan.config_pc,
             (unsigned long long)view->entry_pc);
        goto done;
    }
    if (plan.static_base != view->static_base
            || owner.machine.static_base != view->static_base) {
        fail(err, err_len, "recording static base 0x%llx does not match the "
             "object-derived 0x%llx",
             (unsigned long long)plan.static_base,
             (unsigned long long)view->static_base);
        goto done;
    }
    if (strcmp(plan.program, view->program_name) != 0) {
        fail(err, err_len, "recording program %s does not match the object %s",
             plan.program, view->program_name);
        goto done;
    }
    if (owner.machine.pc != view->entry_pc
            || strcmp(owner.machine.entry, entry) != 0
            || strcmp(owner.machine.config, plan.config) != 0) {
        fail(err, err_len, "recording plan replaced the computed initial "
             "state");
        goto done;
    }
    if (ibmi_machine_matches_image(&owner, view, err, err_len) != 0) {
        fail(err, err_len, "initial state no longer matches the image after "
             "plan loading");
        goto done;
    }
    if (stats != NULL) {
        stats->mem_size = view->mem_size;
        /* The adapter already counted unknown bytes while transferring
         * (and ibmi_machine_matches_image just verified the count), so no
         * second 4 MiB scan is needed here. */
        stats->unknown_bytes = owner.machine.unknown_mem_count;
        stats->n_tags = view->n_tags;
        stats->n_constants = view->n_constants;
        stats->schema_minor = plan.schema_minor;
    }
    *machine = owner.machine;
    memset(&owner, 0, sizeof(owner));
    machine_ready = 0;
    if (ppc_ile_init_apply(machine, &obj, err, err_len) != 0) {
        ppc_machine_free(machine);
        memset(machine, 0, sizeof(*machine));
        goto done;
    }
    result = 0;
done:
    if (machine_ready) {
        ibmi_machine_cleanup(&owner);
    }
    if (result != 0) {
        ppc_machine_free(machine);
        memset(machine, 0, sizeof(*machine));
        ppc_audit_end();
    }
    ibmi_image_free(image);
    ibmi_setup_free(setup);
    ibmi_obj_free(&obj);
    free(obj_data);
    free(setup_data);
    free(manifest_path);
    free(recording_path);
    free(entry_plan);
    return result;
}

static int text_to_ascii(const IbmiText *text, char *out, size_t cap)
{
    size_t i;
    if (text == NULL || text->cp == NULL || text->len == 0
            || text->len >= cap) {
        return -1;
    }
    for (i = 0; i < text->len; i++) {
        if (text->cp[i] < 0x20 || text->cp[i] > 0x7e) {
            return -1;
        }
        out[i] = (char)text->cp[i];
    }
    out[text->len] = '\0';
    return 0;
}

static int find_exported_in_module(const IbmiBindingTable *binding_tables,
                                   size_t nbinding_tables,
                                   const IbmiProcedure *procedures,
                                   size_t nprocedures,
                                   const IbmiText *sym,
                                   uint32_t *ordinal_out)
{
    const IbmiBindingTable *exports = NULL;
    size_t i, row;
    const IbmiProcedure *proc = NULL;
    for (i = 0; i < nbinding_tables; i++) {
        if (strcmp(binding_tables[i].label, "exports") == 0) {
            exports = &binding_tables[i];
            break;
        }
    }
    if (exports == NULL || exports->entry_words < 3) {
        return 0;
    }
    for (i = 0; i < nprocedures; i++) {
        const IbmiProcedure *p = &procedures[i];
        if (p->code_file_offset >= 0 && p->name != NULL
                && p->name->len == sym->len
                && memcmp(p->name->cp, sym->cp,
                          sym->len * sizeof(p->name->cp[0])) == 0) {
            proc = p;
            break;
        }
    }
    if (proc == NULL) {
        return 0;
    }
    for (row = 0; row < exports->count; row++) {
        uint32_t ord = exports->entries[row * exports->entry_words + 2];
        if (ord == proc->index + 1) {
            *ordinal_out = ord;
            return 1;
        }
    }
    return 0;
}

static int find_exported_proc(const IbmiObj *obj, const IbmiText *sym,
                              uint32_t *ordinal_out)
{
    size_t s;
    if (find_exported_in_module(obj->binding_tables, obj->nbinding_tables,
                                obj->procedures, obj->nprocedures,
                                sym, ordinal_out)) {
        return 1;
    }
    for (s = 0; s < obj->n_submodules; s++) {
        const IbmiSubModule *sub = &obj->submodules[s];
        if (find_exported_in_module(sub->binding_tables, sub->nbinding_tables,
                                    sub->procedures, sub->nprocedures,
                                    sym, ordinal_out)) {
            return 1;
        }
    }
    return 0;
}

static int member_static_info(const IbmiObj *obj, uint64_t object_base,
                              uint64_t *static_base_out,
                              uint32_t *static_size_out, int *initialized_out)
{
    size_t i;
    if (!obj->has_activation || obj->activation.pep_static_size == 0) {
        return -1;
    }
    *static_size_out = obj->activation.pep_static_size;
    for (i = 0; i < obj->npbv_imports; i++) {
        if (strcmp(obj->pbv_imports[i].kind, "static") == 0
                && obj->pbv_imports[i].target_file >= 0) {
            *static_base_out = object_base
                             + (uint64_t)obj->pbv_imports[i].target_file;
            *initialized_out = 1;
            return 0;
        }
    }
    if (obj->static_base == 0) {
        return -1;
    }
    *static_base_out = object_base + obj->static_base;
    *initialized_out = 0;
    return 0;
}

static uint64_t member_obj_span(const IbmiObj *obj)
{
    uint64_t span = (obj != NULL && obj->size > 0u)
        ? ((uint64_t)obj->size + 0xFFFFFull) & ~0xFFFFFull
        : 0x100000ull;
    return span < 0x100000ull ? 0x100000ull : span;
}

static uint64_t member_mc_pad(const IbmiObj *obj)
{
    uint64_t mc = (obj != NULL && obj->module_constants_size > 0x10000u)
        ? (uint64_t)obj->module_constants_size : 0x10000ull;
    return ((mc - 0x10000ull) + 0xFFFFull) & ~0xFFFFull;
}

static uint64_t member_extra_static_size(const IbmiObj *obj)
{
    uint64_t max_addend = 0;
    size_t i;
    if (obj == NULL || obj->kind == NULL
            || strcmp(obj->kind, "service program") != 0) {
        return 0;
    }
    for (i = 0; i < obj->npbv_imports; i++) {
        const IbmiPbvImport *imp = &obj->pbv_imports[i];
        /* Multi-chunk (> 32 KiB) service-program static frames use 0x8000 /
         * 0x18000 / ... base-register addends with reloc_type == 0, ord == 1.
         * Submodule small data addends (< 0x8000, e.g. FARTICLE) live inside
         * the normal static / submodule-static regions. */
        if (imp->toc_offset >= 0 && strcmp(imp->kind, "data") == 0
                && imp->reloc_type == 0 && imp->ordinal == 1
                && imp->addend >= 0x8000u && imp->addend > max_addend) {
            max_addend = imp->addend;
        }
    }
    if (max_addend == 0) {
        return 0;
    }
    return ((max_addend + 0x18000ull) + 0xFFFFull) & ~0xFFFFull;
}

static uint64_t member_runtime_static_base(const IbmiObj *obj,
                                           uint64_t object_base,
                                           uint64_t fallback_static)
{
    size_t i;
    int64_t best_toc = -1;
    int64_t best_target = -1;
    if (member_extra_static_size(obj) > 0u) {
        return object_base + member_obj_span(obj) + member_mc_pad(obj)
            + 0x240000u;
    }
    for (i = 0; i < obj->npbv_imports; i++) {
        const IbmiPbvImport *imp = &obj->pbv_imports[i];
        if (strcmp(imp->kind, "static") == 0 && imp->target_file >= 0
                && (best_target < 0
                    || (imp->toc_offset >= 0
                        && (best_toc < 0 || imp->toc_offset < best_toc)))) {
            best_toc = imp->toc_offset;
            best_target = imp->target_file;
        }
    }
    if (best_target >= 0) {
        return object_base + (uint64_t)best_target;
    }
    return fallback_static;
}

static uint64_t member_data_pool_size(const IbmiObj *obj)
{
    uint64_t need = 16384u;
    size_t j;
    if (obj == NULL) return need;
    for (j = 0; j < obj->npbv_imports; j++) {
        const IbmiPbvImport *imp = &obj->pbv_imports[j];
        if (imp->toc_offset >= 0 && imp->kind != NULL
                && strcmp(imp->kind, "procedure") != 0
                && imp->reloc_type != 0x0100 && imp->ordinal > 0) {
            uint64_t end = (uint64_t)imp->ordinal * 16u + (uint64_t)imp->addend + 16u;
            if (end > need) need = end;
        }
    }
    return (need + 4095u) & ~(uint64_t)4095u;
}

static uint64_t member_pep_length(const size_t *pep_arg_lens, size_t n_pep_args)
{
    uint64_t need = 1024u;
    uint64_t extra = 0x280u;
    size_t i;
    for (i = 0; i < n_pep_args; i++) {
        if (pep_arg_lens != NULL && pep_arg_lens[i] > 16u) {
            extra += ((uint64_t)pep_arg_lens[i] + 15u) & ~(uint64_t)15u;
        }
    }
    if (extra > need) {
        need = (extra + 4095u) & ~(uint64_t)4095u;
    }
    return need;
}

static uint64_t member_tail_base(const IbmiObj *obj, uint64_t object_base)
{
    uint64_t rt_after = object_base + member_obj_span(obj) + member_mc_pad(obj);
    uint64_t extra_static = member_extra_static_size(obj);
    if (extra_static > 0u) {
        return rt_after + 0x240000ull + ((extra_static + 0xFFFFull) & ~0xFFFFull);
    }
    return rt_after + 0x240000ull;
}

static uint64_t member_submodule_const_addr(const IbmiObj *obj,
                                            uint64_t object_base,
                                            size_t s)
{
    uint64_t rt_after = object_base + member_obj_span(obj) + member_mc_pad(obj);
    if (s < 6u) {
        return rt_after + 0x140000ull + (uint64_t)s * 0x20000ull;
    }
    return member_tail_base(obj, object_base) + (uint64_t)(s - 6u) * 0x20000ull;
}

static uint64_t member_slot_size_for(const IbmiObj *obj,
                                     const size_t *pep_arg_lens,
                                     size_t n_pep_args)
{
    uint64_t extra = member_extra_static_size(obj);
    uint64_t dp_len = member_data_pool_size(obj);
    uint64_t pep_len = member_pep_length(pep_arg_lens, n_pep_args);
    uint64_t sub_extra = obj->n_submodules > 6u
        ? ((uint64_t)(obj->n_submodules - 6u) * 0x20000ull) : 0ull;
    uint64_t dp_extra = dp_len > 0x8000ull ? ((dp_len + 0xFFFFull) & ~0xFFFFull) : 0ull;
    uint64_t pep_extra = pep_len > 0x20000ull ? ((pep_len + 0xFFFFull) & ~0xFFFFull) : 0ull;
    uint64_t extra_aligned = extra > 0u ? ((extra + 0xFFFFull) & ~0xFFFFull) : 0ull;
    uint64_t tail = 0x300000ull;
    uint64_t dyn_tail = 0x240000ull + extra_aligned + sub_extra + dp_extra + pep_extra + 0x40000ull;
    if (dyn_tail > tail) tail = dyn_tail;
    return member_obj_span(obj) + member_mc_pad(obj) + tail;
}

static uint64_t member_slot_size(const IbmiObj *obj)
{
    return member_slot_size_for(obj, NULL, 0u);
}

static int make_member_setup(const IbmiObj *obj, const uint8_t *raw,
                             size_t raw_size, uint64_t object_base,
                             uint64_t total_mem_size, int is_program,
                             int allow_srvpgm_member0,
                             const size_t *pep_arg_lens, size_t n_pep_args,
                             IbmiSetup **setup_out,
                             uint64_t *static_base_out,
                             char *err, size_t err_len)
{
    static const char prog_sysconst[] =
        "\"system_constants\":{\"source\":\"ibmi-system-constants\","
        "\"constants\":["
        "{\"address\":\"0xffffffffffff8148\",\"source\":\"measured\","
        "\"unknown_mask\":\"0xfffffffffff00000\",\"value\":\"0x000000000006666a\"},"
        "{\"address\":\"0xffffffffffff8160\",\"source\":\"measured\","
        "\"unknown_mask\":\"0xffffffff00000000\",\"value\":\"0x00000000f0f0f000\"},"
        "{\"address\":\"0xffffffffffff8130\",\"source\":\"unmeasured\","
        "\"unknown_mask\":\"0xffffffffffffffff\",\"value\":\"0x0000000000000000\"},"
        "{\"address\":\"0xffffffffffff8140\",\"source\":\"unmeasured\","
        "\"unknown_mask\":\"0xffffffffffffffff\",\"value\":\"0x0000000000000000\"}"
        "]}";
    static const char srv_sysconst[] =
        "\"system_constants\":{\"source\":\"none\",\"constants\":[]}";
    int eff_is_program = is_program;
    const char *want_kind;
    char name[64], digest[65], *sub_regions = NULL, *buf = NULL;
    size_t sub_cap = 32768u;
    size_t buf_size = 65536u;
    size_t sub_pos = 0, s;
    uint64_t stat = 0;
    uint32_t stat_size = 0;
    int initialized = 0;
    int used, rc;
    uint64_t rt_base = object_base + member_obj_span(obj);
    uint64_t rt_after = rt_base + member_mc_pad(obj);
    uint64_t mc_len = obj->module_constants_size < 256
        ? 256 : obj->module_constants_size;
    uint64_t dp_len = member_data_pool_size(obj);
    uint64_t pep_len = member_pep_length(pep_arg_lens, n_pep_args);
    uint64_t tail_cursor = member_tail_base(obj, object_base);
    uint64_t dp_addr, pep_addr;

    if (is_program && allow_srvpgm_member0 && obj->kind != NULL
            && strcmp(obj->kind, "service program") == 0) {
        eff_is_program = 0;
    }
    want_kind = eff_is_program ? "program" : "service program";
    if (obj->kind == NULL || strcmp(obj->kind, want_kind) != 0) {
        return fail(err, err_len,
                    is_program ? "--obj member is not a program"
                               : "--srvpgm member is not a service program");
    }
    if (text_to_ascii(&obj->name, name, sizeof(name)) != 0
            || member_static_info(obj, object_base, &stat, &stat_size,
                                  &initialized) != 0) {
        return fail(err, err_len, "%s activation metadata is incomplete",
                    want_kind);
    }
    if (obj->n_submodules > 64u) {
        return fail(err, err_len, "too many submodules (%zu > 64)",
                    obj->n_submodules);
    }
    sub_regions = malloc(sub_cap);
    if (sub_regions == NULL) {
        return fail(err, err_len, "out of memory formatting submodule regions");
    }
    sub_regions[0] = '\0';
    for (s = 0; s < obj->n_submodules; s++) {
        uint64_t sub_const = member_submodule_const_addr(obj, object_base, s);
        uint64_t sub_const_len = obj->submodules[s].module_constants_size < 256
            ? 256 : obj->submodules[s].module_constants_size;
        uint64_t sub_static = sub_const + 0x10000u;
        uint64_t sub_static_len = 0x10000u;
        int n;
        if (s >= 6u) {
            tail_cursor = sub_static + sub_static_len;
        }
        if (sub_const_len > 0x10000u) {
            free(sub_regions);
            return fail(err, err_len, "submodule %zu constants exceed 64 KiB",
                        s);
        }
        n = snprintf(sub_regions + sub_pos, sub_cap - sub_pos,
                     ",{\"address\":\"0x%08" PRIx64 "\","
                     "\"label\":\"submodule-const-%zu\","
                     "\"length\":%" PRIu64 "}"
                     ",{\"address\":\"0x%08" PRIx64 "\","
                     "\"label\":\"submodule-static-%zu\","
                     "\"length\":%" PRIu64 "}",
                     sub_const, s, sub_const_len,
                     sub_static, s, sub_static_len);
        if (n < 0 || (size_t)n >= sub_cap - sub_pos) {
            free(sub_regions);
            return fail(err, err_len, "submodule regions JSON buffer too small");
        }
        sub_pos += (size_t)n;
    }
    {
        uint64_t extra_static = member_extra_static_size(obj);
        if (extra_static > 0u) {
            uint64_t frame_addr = rt_after + 0x240000u;
            int n = snprintf(sub_regions + sub_pos,
                             sub_cap - sub_pos,
                             ",{\"address\":\"0x%08" PRIx64 "\","
                             "\"label\":\"static-frame\","
                             "\"length\":%" PRIu64 "}",
                             frame_addr, extra_static);
            if (n < 0 || (size_t)n >= sub_cap - sub_pos) {
                free(sub_regions);
                return fail(err, err_len, "static-frame region JSON buffer too small");
            }
            sub_pos += (size_t)n;
        }
    }
    if (dp_len <= 0x8000ull) {
        dp_addr = rt_after + 0x48000u;
    } else {
        dp_addr = tail_cursor;
        tail_cursor += (dp_len + 0xFFFFull) & ~0xFFFFull;
    }
    if (pep_len <= 0x20000ull) {
        pep_addr = rt_after + 0x200000u;
    } else {
        pep_addr = tail_cursor;
        tail_cursor += (pep_len + 0xFFFFull) & ~0xFFFFull;
    }
    buf = malloc(buf_size);
    if (buf == NULL) {
        free(sub_regions);
        return fail(err, err_len, "out of memory formatting member setup");
    }
    sha256_hex(raw, raw_size, digest);
    used = snprintf(
        buf, buf_size,
        "{\"schema_version\":\"1.1\",\"kind\":\"ibmi-image-setup\","
        "\"program\":\"%s\",\"object_sha256\":\"%s\","
        "\"engine\":{\"commit\":\"multi-obj\",\"exporter\":\"ppcrun\","
        "\"exporter_sha256\":\"0000000000000000000000000000000000000000000000000000000000000000\"},"
        "\"memory\":{\"size\":%" PRIu64 ",\"runtime_regions\":["
        "{\"address\":\"0x%08" PRIx64 "\",\"label\":\"toc\",\"length\":4096},"
        "{\"address\":\"0x%08" PRIx64 "\",\"label\":\"activation-descriptor\",\"length\":%" PRIu64 "},"
        "{\"address\":\"0x%08" PRIx64 "\",\"label\":\"init-descriptor-table\",\"length\":4096},"
        "{\"address\":\"0x%08" PRIx64 "\",\"label\":\"import-descriptors\",\"length\":4096},"
        "{\"address\":\"0x%08" PRIx64 "\",\"label\":\"data-pool\",\"length\":%" PRIu64 "},"
        "{\"address\":\"0x%08" PRIx64 "\",\"label\":\"import-stubs\",\"length\":4096}%s],"
        "\"pep_argument\":{\"address\":\"0x%08" PRIx64 "\",\"length\":%" PRIu64 ","
        "\"register\":3,\"parameter_count\":0,\"parameters\":[]},"
        "\"init_space\":{\"address\":\"0x%08" PRIx64 "\",\"length\":4096}},"
        "\"runtime_layout\":{\"mem_size\":\"0x%08" PRIx64 "\","
        "\"toc_base\":\"0x%08" PRIx64 "\",\"descriptor_base\":\"0x%08" PRIx64 "\","
        "\"fd_table_base\":\"0x%08" PRIx64 "\",\"descriptor_pool_base\":\"0x%08" PRIx64 "\","
        "\"data_pool_base\":\"0x%08" PRIx64 "\",\"stub_base\":\"0x%08" PRIx64 "\","
        "\"stack_base\":\"0x%08" PRIx64 "\",\"local_base\":\"0x%08" PRIx64 "\","
        "\"local_stack_size\":131072},"
        "\"initial_state\":{\"gpr\":[{\"reg\":1,\"value\":\"0x%08" PRIx64 "\"},"
        "{\"reg\":2,\"value\":\"0x%08" PRIx64 "\"},{\"reg\":31,\"value\":\"0x%08" PRIx64 "\"}],"
        "\"lr\":\"0xfffffff0\",\"ctr\":\"0x0\",\"cr_unknown\":[0,1,2,3,4,5,6,7],"
        "\"cr_so_unknown\":[],\"xer_unknown\":[32,33,36,37,38,39,41,42,43],"
        "\"xer_unmodelled_bits\":[34,35,40],\"stack_save\":{\"register\":1,"
        "\"offset\":32,\"value\":\"0x%08" PRIx64 "\"}},"
        "\"unknown_policy\":{\"object_unmapped_header\":true,\"static_page\":true,"
        "\"stacks\":true,\"pep_argument\":false},\"activation\":{"
        "\"static_address\":\"0x%08" PRIx64 "\",\"static_size\":%u,"
        "\"known_static_writes\":[],\"init_unknown\":[],\"init_resolved\":[],"
        "\"init_space_pointers\":[],\"static_initialized\":%s},"
        "\"startup_flags\":{\"source\":\"object code only\",\"flags\":[]},"
        "%s}",
        name, digest, total_mem_size,
        rt_base + 0x00000u,
        rt_base + 0x10000u, mc_len,
        rt_after + 0x20000u,
        rt_after + 0x40000u,
        dp_addr, dp_len,
        rt_after + 0x50000u,
        sub_regions,
        pep_addr, pep_len,
        rt_after + 0x220000u,
        total_mem_size,
        rt_base + 0x00000u,
        rt_base + 0x10000u,
        rt_after + 0x20000u,
        rt_after + 0x40000u,
        dp_addr,
        rt_after + 0x50000u,
        rt_after + 0x80000u,
        rt_after + 0x100000u,
        rt_after + 0x88000u,
        rt_base + 0x00000u,
        rt_after + 0x108000u,
        rt_base + 0x00000u,
        stat, stat_size, initialized ? "true" : "false",
        eff_is_program ? prog_sysconst : srv_sysconst);
    free(sub_regions);
    if (used < 0 || (size_t)used >= buf_size) {
        free(buf);
        return fail(err, err_len, "member setup JSON buffer too small");
    }
    *static_base_out = stat;
    rc = ibmi_setup_parse(buf, (size_t)used, setup_out, err, err_len);
    free(buf);
    return rc;
}

static int read_init_object_entry(const char *fixture_dir,
                                  char **obj_path_out, char *sha_out,
                                  char *err, size_t err_len)
{
    char *init_path = join_path(fixture_dir, "init-object.json");
    uint8_t *raw = NULL;
    size_t raw_size = 0;
    Json *doc = NULL;
    Json *root;
    const char *path;
    const char *sha;
    int rc = -1;
    if (read_whole(init_path, &raw, &raw_size, err, err_len) != 0) {
        goto done;
    }
    doc = json_parse((char *)raw, raw_size, err, err_len);
    if (doc == NULL) {
        goto done;
    }
    root = json_object_get(doc, "init_object");
    if (root == NULL) {
        root = doc;
    }
    path = json_object_string(root, "path", NULL);
    sha = json_object_string(root, "sha256", NULL);
    if (path == NULL || sha == NULL || path[0] == '\0' || strlen(sha) != 64) {
        fail(err, err_len, "%s needs valid path and 64-hex sha256", init_path);
        goto done;
    }
    *obj_path_out = path[0] == '/' ? strdup(path) : join_path(fixture_dir, path);
    if (*obj_path_out == NULL) {
        fail(err, err_len, "out of memory for caller object path");
        goto done;
    }
    snprintf(sha_out, 65, "%s", sha);
    rc = 0;
done:
    json_free(doc);
    free(raw);
    free(init_path);
    return rc;
}

static int hex_eq64(const char *a, const char *b)
{
    size_t i;
    if (strlen(a) != 64 || strlen(b) != 64) {
        return 0;
    }
    for (i = 0; i < 64; i++) {
        char x = a[i], y = b[i];
        if (x >= 'a' && x <= 'f') x = (char)(x - 'a' + 'A');
        if (y >= 'a' && y <= 'f') y = (char)(y - 'a' + 'A');
        if (x != y) return 0;
    }
    return 1;
}

void ppc_obj_configure_opaque_init(PpcMachine *machine,
                                   const IbmiObj *obj,
                                   uint64_t object_base,
                                   uint64_t rt_static)
{
    uint64_t rt_after = object_base + member_obj_span(obj) + member_mc_pad(obj);
    uint64_t stub_lo = rt_after + 0x50000u;
    uint64_t stub_hi = stub_lo + 0x1000u;
    int have_slots = 0;
    uint64_t map_off = 0;
    size_t i, m;

    for (i = 0; i < obj->ninit_entries; i++) {
        const IbmiInitEntry *entry = &obj->init_entries[i];
        uint32_t dt = entry->init_type;
        if (entry->size != 18u || entry->offset != 48u
                || dt >= obj->ndictionary_records
                || obj->dictionary_records[dt].words == NULL
                || obj->dictionary_records[dt].words[4] != 288u) {
            continue;
        }
        for (m = 0; m < obj->ndictionary_mapping; m++) {
            const IbmiDictionaryMappingEntry *dm = &obj->dictionary_mapping[m];
            if (dm->dictionary_id == dt && dm->storage_frame == 2u) {
                map_off = dm->offset;
                have_slots = 1;
                break;
            }
        }
        if (have_slots) {
            break;
        }
    }
    for (i = 0; i < machine->n_stubs; i++) {
        PpcStub *stub = &machine->stubs[i];
        if (stub->site < stub_lo || stub->site >= stub_hi
                || stub->kind != PPC_STUB_BOUNDARY) {
            continue;
        }
        if (strcmp(stub->name, "_QRNX_INIT") == 0) {
            stub->kind = PPC_STUB_OPAQUE_INIT;
            stub->argument_size = 32u;
            if (have_slots) {
                stub->init_space = rt_after + 0x220000u;
                stub->init_size = 4096u;
                stub->init_ccsid_addr = rt_static + map_off + 0xB0u;
                stub->space_pointers[0].slot = rt_static + map_off + 96u;
                stub->space_pointers[0].offset = 0x00u;
                stub->space_pointers[1].slot = rt_static + map_off + 112u;
                stub->space_pointers[1].offset = 0x18u;
                stub->n_space_pointers = 2u;
            }
            machine->stub_hash_ready = 0;
        } else if (strcmp(stub->name, "Q LE leBdyEpilog2") == 0) {
            stub->kind = PPC_STUB_OPAQUE_EPILOG;
            stub->argument_size = 64u;
            machine->stub_hash_ready = 0;
        } else if (strcmp(stub->name, "_QRNX_DSPLY") == 0) {
            stub->kind = PPC_STUB_DSPLY;
            machine->stub_hash_ready = 0;
        }
    }
}

static int register_member_scvs(PpcMachine *machine, uint64_t object_base,
                                const IbmiProcedure *procs, size_t nprocs,
                                char *err, size_t err_len)
{
    static const struct {
        uint32_t word;
        const char *name;
    } scvs[] = {
        { 0x440000E1u, "qsqroute" },
        { 0x44000141u, "resolve-pointer" },
    };
    size_t p, k;
    for (p = 0; p < nprocs; p++) {
        const IbmiProcedure *proc = &procs[p];
        if (proc->code_file_offset < 0 || proc->code.len < 4) {
            continue;
        }
        for (k = 0; k < sizeof(scvs) / sizeof(scvs[0]); k++) {
            if (ppc_stub_add_code_scvs(
                    machine,
                    object_base + (uint64_t)proc->code_file_offset,
                    proc->code.p, proc->code.len,
                    scvs[k].word, scvs[k].name) != 0) {
                return fail(err, err_len, "out of memory registering SCVs");
            }
        }
    }
    return 0;
}

static int ascii_eq_ci(const char *a, const char *b)
{
    while (*a != '\0' && *b != '\0') {
        unsigned char ca = (unsigned char)*a++;
        unsigned char cb = (unsigned char)*b++;
        if (ca >= 'a' && ca <= 'z') ca = (unsigned char)(ca - 'a' + 'A');
        if (cb >= 'a' && cb <= 'z') cb = (unsigned char)(cb - 'a' + 'A');
        if (ca != cb) return 0;
    }
    return *a == '\0' && *b == '\0';
}

static int member_already_loaded(const IbmiObj *objs, size_t n_members,
                                 const char *name)
{
    size_t i;
    for (i = 0; i < n_members; i++) {
        char mname[32];
        if (text_to_ascii(&objs[i].name, mname, sizeof(mname)) == 0
                && ascii_eq_ci(mname, name)) {
            return 1;
        }
    }
    return 0;
}

int ppc_obj_prepare_spec(const PpcObjPrepareSpec *spec,
                         PpcMachine *machine, PpcObjStats *stats,
                         char *err, size_t err_len)
{
    const char *fixture_dir;
    const char *obj_path;
    const char *setup_path;
    const char *setup_sha256;
    const char *recording_dir;
    const char *entry;
    const char *const *srvpgm_paths;
    size_t n_srvpgms;
    const uint8_t *const *pep_args;
    const size_t *pep_arg_lens;
    size_t n_pep_args;
    int no_recording;
    IbmiLibList *libl;
    const char *pgm_name;
    const char *pgm_lib;
    size_t n_members = 0;
    uint8_t *obj_data[PPC_MAX_MEMBERS] = {0};
    size_t obj_size[PPC_MAX_MEMBERS] = {0};
    IbmiObj objs[PPC_MAX_MEMBERS];
    IbmiSetup *setups[PPC_MAX_MEMBERS] = {0};
    IbmiImageMember members[PPC_MAX_MEMBERS];
    uint64_t member_static[PPC_MAX_MEMBERS] = {0};
    IbmiImageBinding *bindings = NULL;
    size_t n_bindings = 0, cap_bindings = 0;
    char *binding_names[256] = {0};
    size_t n_binding_names = 0;
    char *owned_caller_obj = NULL;
    char *owned_setup = NULL;
    const char *eff_rec_dir;
    char caller_sha[65] = {0};
    uint8_t *setup_raw = NULL;
    size_t setup_len = 0;
    void *image = NULL;
    const IbmiImageView *view;
    IbmiMachineOwner owner;
    PpcPlanInfo plan;
    int is_pep = 0;
    uint64_t entry_pc = 0;
    uint64_t total_mem = 0;
    int machine_ready = 0;
    int result = -1;
    size_t i, j, k;

    memset(objs, 0, sizeof(objs));
    memset(members, 0, sizeof(members));
    memset(&owner, 0, sizeof(owner));
    memset(&plan, 0, sizeof(plan));
    if (spec == NULL || machine == NULL || spec->entry == NULL) {
        return fail(err, err_len, "multi-object preparation invalid arguments");
    }
    fixture_dir = spec->fixture_dir;
    obj_path = spec->obj_path;
    setup_path = spec->setup_path;
    setup_sha256 = spec->setup_sha256;
    recording_dir = spec->recording_dir;
    entry = spec->entry;
    srvpgm_paths = spec->srvpgm_paths;
    n_srvpgms = spec->n_srvpgms;
    pep_args = spec->pep_args;
    pep_arg_lens = spec->pep_arg_lens;
    n_pep_args = spec->n_pep_args;
    no_recording = spec->no_recording;
    libl = spec->libl;
    pgm_name = spec->pgm_name;
    pgm_lib = spec->pgm_lib;
    eff_rec_dir = recording_dir;

    if ((n_srvpgms != 0 && srvpgm_paths == NULL)
            || (1u + n_srvpgms > PPC_MAX_MEMBERS)
            || (pgm_name != NULL && (libl == NULL || obj_path != NULL
                                     || fixture_dir != NULL || setup_path != NULL
                                     || recording_dir != NULL))
            || (pgm_name == NULL && n_srvpgms == 0
                && (fixture_dir != NULL || setup_path != NULL
                    || recording_dir != NULL))) {
        return fail(err, err_len, "multi-object preparation invalid arguments "
                    "(max %u members)", PPC_MAX_MEMBERS);
    }
    memset(machine, 0, sizeof(*machine));

    if (fixture_dir != NULL) {
        char *init_path = join_path(fixture_dir, "init-object.json");
        const char *allow[2] = { init_path, NULL };
        if (ppc_audit_begin(allow, 1, err, err_len) != 0) {
            free(init_path);
            goto done;
        }
        if (read_init_object_entry(fixture_dir, &owned_caller_obj,
                                   caller_sha, err, err_len) != 0) {
            free(init_path);
            goto done;
        }
        free(init_path);
        ppc_audit_end();
        obj_path = owned_caller_obj;
        owned_setup = join_path(fixture_dir, "setup.json");
        setup_path = owned_setup;
        eff_rec_dir = fixture_dir;
    }

    if (eff_rec_dir != NULL) {
        char *plan_prefix = join_path(eff_rec_dir, "entry-");
        size_t plan_len = strlen(plan_prefix) + strlen(entry) + 6;
        char *entry_plan = malloc(plan_len);
        char *manifest_path = join_path(eff_rec_dir, "manifest.json");
        char *recording_path = join_path(eff_rec_dir, "recording.json");
        const char *allowed[4 + PPC_MAX_MEMBERS];
        size_t n_allowed = 0;
        if (entry_plan == NULL) {
            free(plan_prefix);
            free(manifest_path);
            free(recording_path);
            fail(err, err_len, "out of memory");
            goto done;
        }
        snprintf(entry_plan, plan_len, "%s%s.json", plan_prefix, entry);
        free(plan_prefix);
        allowed[n_allowed++] = obj_path;
        allowed[n_allowed++] = setup_path;
        allowed[n_allowed++] = manifest_path;
        allowed[n_allowed++] = recording_path;
        allowed[n_allowed++] = entry_plan;
        for (i = 0; i < n_srvpgms; i++) {
            allowed[n_allowed++] = srvpgm_paths[i];
        }
        if (ppc_audit_begin(allowed, n_allowed, err, err_len) != 0) {
            free(entry_plan);
            free(manifest_path);
            free(recording_path);
            goto done;
        }
        free(entry_plan);
        free(manifest_path);
        free(recording_path);
    } else if (pgm_name == NULL) {
        const char *allowed[1 + PPC_MAX_MEMBERS];
        size_t n_allowed = 0;
        allowed[n_allowed++] = obj_path;
        if (setup_path != NULL) {
            allowed[n_allowed++] = setup_path;
        }
        for (i = 0; i < n_srvpgms; i++) {
            allowed[n_allowed++] = srvpgm_paths[i];
        }
        if (ppc_audit_begin(allowed, n_allowed, err, err_len) != 0) {
            goto done;
        }
    }

    if (pgm_name != NULL) {
        int lrc = ibmi_libl_load_object(libl, pgm_lib, pgm_name,
                                        IBMI_RESOLVE_PGM,
                                        &obj_data[0], &obj_size[0],
                                        NULL, 0, NULL, 0, err, err_len);
        if (lrc > 0 && entry != NULL && strcmp(entry, "PEP") != 0) {
            lrc = ibmi_libl_load_object(libl, pgm_lib, pgm_name,
                                        IBMI_RESOLVE_SRVPGM,
                                        &obj_data[0], &obj_size[0],
                                        NULL, 0, NULL, 0, err, err_len);
        }
        if (lrc > 0) {
            fail(err, err_len, "program %s%s%s not found in *LIBL",
                 pgm_lib != NULL && pgm_lib[0] ? pgm_lib : "",
                 pgm_lib != NULL && pgm_lib[0] ? "/" : "",
                 pgm_name);
            goto done;
        }
        if (lrc != 0) {
            goto done;
        }
    } else {
        if (read_whole(obj_path, &obj_data[0], &obj_size[0], err, err_len) != 0) {
            goto done;
        }
        if (fixture_dir != NULL) {
            char actual[65];
            sha256_hex(obj_data[0], obj_size[0], actual);
            if (!hex_eq64(actual, caller_sha)) {
                fail(err, err_len, "%s sha256 %s != init-object %s", obj_path,
                     actual, caller_sha);
                goto done;
            }
        }
    }
    if (ibmi_obj_parse(obj_data[0], obj_size[0], &objs[0], err, err_len) != 0
            || resolve_entry(&objs[0], entry, &is_pep, &entry_pc,
                             err, err_len) != 0) {
        goto done;
    }
    n_members = 1u;

    for (k = 0; k < n_srvpgms; k++) {
        size_t idx = n_members;
        if (read_whole(srvpgm_paths[k], &obj_data[idx], &obj_size[idx],
                       err, err_len) != 0
                || ibmi_obj_parse(obj_data[idx], obj_size[idx], &objs[idx],
                                  err, err_len) != 0) {
            goto done;
        }
        n_members++;
    }

    if (libl != NULL && objs[0].has_activation) {
        size_t d;
        for (d = 0; d < objs[0].activation.ndeps; d++) {
            IbmiDepTarget dep;
            uint8_t *srv_data = NULL;
            size_t srv_size = 0;
            int lrc;
            if (ibmi_obj_dep_target(&objs[0], d, &dep) != 0) {
                continue;
            }
            if (dep.obj_type != 0x0203u
                    || ascii_eq_ci(dep.library, "QSYS")
                    || member_already_loaded(objs, n_members, dep.name)) {
                continue;
            }
            lrc = ibmi_libl_load_object(libl, dep.library, dep.name,
                                        IBMI_RESOLVE_SRVPGM,
                                        &srv_data, &srv_size,
                                        NULL, 0, NULL, 0, err, err_len);
            if (lrc > 0 && dep.library[0] != '\0') {
                /* Support RSTLIB into a renamed library (e.g. COMPANY_SYS):
                 * if the compile-time dep.library is not mounted, fall back to *LIBL. */
                lrc = ibmi_libl_load_object(libl, NULL, dep.name,
                                            IBMI_RESOLVE_SRVPGM,
                                            &srv_data, &srv_size,
                                            NULL, 0, NULL, 0, err, err_len);
            }
            if (lrc > 0) {
                continue;
            }
            if (lrc != 0) {
                goto done;
            }
            if (n_members >= PPC_MAX_MEMBERS) {
                free(srv_data);
                fail(err, err_len, "too many bound *SRVPGM members (max %u)",
                     PPC_MAX_MEMBERS);
                goto done;
            }
            obj_data[n_members] = srv_data;
            obj_size[n_members] = srv_size;
            if (ibmi_obj_parse(obj_data[n_members], obj_size[n_members],
                               &objs[n_members], err, err_len) != 0) {
                goto done;
            }
            n_members++;
        }
    }

    {
        uint64_t cursor = 0;
        for (i = 0; i < n_members; i++) {
            members[i].object_base = cursor;
            cursor += (i == 0u)
                ? member_slot_size_for(&objs[i], pep_arg_lens, n_pep_args)
                : member_slot_size(&objs[i]);
        }
        total_mem = cursor;
    }
    if (setup_path != NULL) {
        if (read_whole(setup_path, &setup_raw, &setup_len, err, err_len) != 0) {
            goto done;
        }
        if (setup_sha256 != NULL) {
            char digest[65];
            sha256_hex(setup_raw, setup_len, digest);
            if (strcmp(digest, setup_sha256) != 0) {
                fail(err, err_len, "%s: sha256 %s != expected %s",
                     setup_path, digest, setup_sha256);
                goto done;
            }
        }
        if (ibmi_setup_parse((const char *)setup_raw, setup_len, &setups[0],
                             err, err_len) != 0) {
            goto done;
        }
        member_static[0] = objs[0].static_base;
    } else {
        int allow_srv0 = (entry != NULL && strcmp(entry, "PEP") != 0);
        if (make_member_setup(&objs[0], obj_data[0], obj_size[0], 0u,
                              total_mem, 1, allow_srv0,
                              pep_arg_lens, n_pep_args,
                              &setups[0], &member_static[0],
                              err, err_len) != 0) {
            goto done;
        }
    }
    if (n_pep_args > 0
            && ibmi_setup_set_pep_args(setups[0], pep_args, pep_arg_lens,
                                       n_pep_args, err, err_len) != 0) {
        goto done;
    }
    if (setup_path != NULL
            && ibmi_setup_memory_size(setups[0]) > member_slot_size_for(&objs[0], pep_arg_lens, n_pep_args)) {
        fail(err, err_len, "caller setup memory size exceeds member slot");
        goto done;
    }
    if (ibmi_setup_set_memory_size(setups[0], total_mem, err, err_len) != 0) {
        goto done;
    }
    members[0] = (IbmiImageMember){
        &objs[0], setups[0],
        (objs[0].kind != NULL && strcmp(objs[0].kind, "service program") == 0)
            ? "service-program" : "program",
        0u
    };

    for (i = 1u; i < n_members; i++) {
        uint64_t base = members[i].object_base;
        if (make_member_setup(&objs[i], obj_data[i], obj_size[i],
                              base, total_mem, 0, 0, NULL, 0u, &setups[i],
                              &member_static[i], err, err_len) != 0) {
            goto done;
        }
        members[i] = (IbmiImageMember){
            &objs[i], setups[i], "service-program", base
        };
    }

    for (i = 0; i < n_members; i++) {
        for (j = 0; j < objs[i].npbv_imports; j++) {
            const IbmiPbvImport *imp = &objs[i].pbv_imports[j];
            const IbmiText *imp_name = ibmi_obj_pbv_import_name(&objs[i], j);
            uint32_t found_ord = 0;
            size_t found_callee = SIZE_MAX;
            size_t hits = 0;
            int already = 0;
            size_t dup;
            if (imp->toc_offset < 0 || strcmp(imp->kind, "procedure") != 0
                    || imp_name == NULL) {
                continue;
            }
            for (dup = 0; dup < j; dup++) {
                const IbmiPbvImport *prev = &objs[i].pbv_imports[dup];
                const IbmiText *prev_name =
                    ibmi_obj_pbv_import_name(&objs[i], dup);
                if (prev->toc_offset >= 0
                        && strcmp(prev->kind, "procedure") == 0
                        && prev_name != NULL
                        && prev_name->len == imp_name->len
                        && memcmp(prev_name->cp, imp_name->cp,
                                  imp_name->len * sizeof(imp_name->cp[0]))
                           == 0) {
                    already = 1;
                    break;
                }
            }
            if (already) {
                continue;
            }
            for (k = 1; k < n_members; k++) {
                uint32_t ord = 0;
                if (k == i) continue;
                if (find_exported_proc(&objs[k], imp_name, &ord)) {
                    found_ord = ord;
                    found_callee = k;
                    hits++;
                }
            }
            if (hits > 1) {
                char sym[128];
                if (text_to_ascii(imp_name, sym, sizeof(sym)) != 0) {
                    snprintf(sym, sizeof(sym), "ordinal-%lld",
                             (long long)imp->ordinal);
                }
                fail(err, err_len, "ambiguous *SRVPGM export %s", sym);
                goto done;
            }
            if (hits == 1) {
                char sym[128];
                if (text_to_ascii(imp_name, sym, sizeof(sym)) != 0
                        || n_binding_names >= sizeof(binding_names)
                                              / sizeof(binding_names[0])) {
                    fail(err, err_len, "too many or invalid bound import names");
                    goto done;
                }
                if (n_bindings >= cap_bindings) {
                    size_t next = cap_bindings == 0 ? 16 : cap_bindings * 2;
                    IbmiImageBinding *nb = realloc(bindings,
                                                   next * sizeof(*nb));
                    if (nb == NULL) {
                        fail(err, err_len, "out of memory for bindings");
                        goto done;
                    }
                    bindings = nb;
                    cap_bindings = next;
                }
                binding_names[n_binding_names] = strdup(sym);
                if (binding_names[n_binding_names] == NULL) {
                    fail(err, err_len, "out of memory for binding name");
                    goto done;
                }
                bindings[n_bindings++] = (IbmiImageBinding){
                    i, found_callee,
                    binding_names[n_binding_names],
                    binding_names[n_binding_names],
                    found_ord
                };
                n_binding_names++;
            }
        }
    }

    if (ibmi_image_build_multi(members, n_members, 0, is_pep, bindings,
                               n_bindings, &image, err, err_len) != 0) {
        goto done;
    }
    view = ibmi_image_view(image);
    if (view == NULL || view->pep != is_pep || view->entry_pc != entry_pc) {
        fail(err, err_len, "multi-image entry mismatch");
        goto done;
    }
    if (ibmi_machine_from_image_deferred(&owner, view, err, err_len) != 0) {
        goto done;
    }
    machine_ready = 1;
    if (eff_rec_dir != NULL) {
        if (ppc_plan_load_merge(eff_rec_dir, entry, members[1].object_base,
                                &owner.machine, &plan, err, err_len) != 0) {
            goto done;
        }
        if (plan.plan_pc != view->entry_pc || plan.config_pc != view->entry_pc
                || plan.static_base != view->static_base
                || owner.machine.static_base != view->static_base
                || strcmp(plan.program, view->program_name) != 0) {
            fail(err, err_len, "recording plan does not match caller object");
            goto done;
        }
    } else {
        plan.schema_minor = 1;
    }
    if (stats != NULL) {
        size_t pi;
        stats->mem_size = view->mem_size;
        stats->unknown_bytes = owner.machine.unknown_mem_count;
        stats->n_tags = view->n_tags;
        stats->n_constants = view->n_constants;
        stats->schema_minor = plan.schema_minor;
        stats->n_pep_args = 0;
        for (pi = 0; pi < n_pep_args && pi < 16u; pi++) {
            uint64_t pa = 0;
            size_t pl = 0;
            if (ibmi_setup_pep_arg_layout(setups[0], pi, &pa, &pl) == 0) {
                stats->pep_arg_addrs[stats->n_pep_args] = pa;
                stats->pep_arg_lens[stats->n_pep_args] = pl;
                stats->n_pep_args++;
            }
        }
    }
    for (i = 0; i < n_bindings; i++) {
        size_t r;
        size_t ilen;
        if (bindings[i].caller_member != 0 || bindings[i].import_name == NULL) {
            continue;
        }
        ilen = strlen(bindings[i].import_name);
        for (r = 0; r < owner.machine.n_rules; r++) {
            const char *rid = owner.machine.rules[r].id;
            if (strcmp(rid, bindings[i].import_name) == 0
                    || (strncmp(rid, bindings[i].import_name, ilen) == 0
                        && rid[ilen] == '@')) {
                owner.machine.rules[r].superseded = 1;
            }
        }
    }
    owner.machine.no_recording = (no_recording || eff_rec_dir == NULL) ? 1 : 0;
    member_static[0] = view->static_base;
    for (i = 0; i < n_members; i++) {
        char mname[32];
        int saved_nr = owner.machine.no_recording;
        uint64_t rt_static = i == 0
            ? view->static_base
            : member_runtime_static_base(&objs[i], members[i].object_base,
                                         member_static[i]);
        if (text_to_ascii(&objs[i].name, mname, sizeof(mname)) != 0) {
            fail(err, err_len, "member %zu has invalid name", i);
            goto done;
        }
        snprintf(owner.machine.members[i].program,
                 sizeof(owner.machine.members[i].program), "%s", mname);
        owner.machine.members[i].object_base = members[i].object_base;
        owner.machine.members[i].object_end =
            members[i].object_base + (uint64_t)objs[i].size;
        owner.machine.members[i].static_base = rt_static;
        owner.machine.n_members = i + 1;
        /* Service-program members (i > 0) have no recorded static image;
         * apply static space pointer initializers for them unconditionally. */
        if (i > 0) {
            owner.machine.no_recording = 1;
        }
        if (ppc_ile_init_apply_at(&owner.machine, &objs[i],
                                  members[i].object_base, rt_static,
                                  err, err_len) != 0) {
            owner.machine.no_recording = saved_nr;
            goto done;
        }
        {
            size_t s;
            if ((i > 0 || eff_rec_dir == NULL) && register_member_scvs(
                    &owner.machine, members[i].object_base,
                    objs[i].procedures, objs[i].nprocedures,
                    err, err_len) != 0) {
                owner.machine.no_recording = saved_nr;
                goto done;
            }
            for (s = 0; s < objs[i].n_submodules; s++) {
                const IbmiSubModule *sub = &objs[i].submodules[s];
                uint64_t sub_static = member_submodule_const_addr(
                    &objs[i], members[i].object_base, s) + 0x10000u;
                if (ppc_ile_init_apply_submodule(
                        &owner.machine, &objs[i], s, members[i].object_base,
                        sub_static, err, err_len) != 0) {
                    owner.machine.no_recording = saved_nr;
                    goto done;
                }
                if ((i > 0 || eff_rec_dir == NULL) && register_member_scvs(
                        &owner.machine, members[i].object_base,
                        sub->procedures, sub->nprocedures,
                        err, err_len) != 0) {
                    owner.machine.no_recording = saved_nr;
                    goto done;
                }
            }
        }
        owner.machine.no_recording = saved_nr;
        if (i > 0 && fixture_dir != NULL) {
            char parent[1024], *srv_dir = NULL;
            const char *slash = strrchr(fixture_dir, '/');
            if (slash != NULL && slash > fixture_dir) {
                size_t plen = (size_t)(slash - fixture_dir);
                if (plen < sizeof(parent)) {
                    memcpy(parent, fixture_dir, plen);
                    parent[plen] = '\0';
                    srv_dir = join_path(parent, mname);
                }
            } else {
                srv_dir = join_path(".", mname);
            }
            if (srv_dir != NULL) {
                int irc = ppc_plan_apply_srvpgm_opaque_init(
                    srv_dir, members[i].object_base, member_static[i],
                    rt_static, &owner.machine, err, err_len);
                free(srv_dir);
                if (irc != 0) {
                    goto done;
                }
            }
        }
        if (i == 0 ? eff_rec_dir == NULL : 1) {
            ppc_obj_configure_opaque_init(&owner.machine, &objs[i],
                                          members[i].object_base, rt_static);
        }
    }
    *machine = owner.machine;
    memset(&owner, 0, sizeof(owner));
    machine_ready = 0;
    result = 0;

done:
    if (machine_ready) {
        ibmi_machine_cleanup(&owner);
    }
    if (result != 0) {
        ppc_machine_free(machine);
        memset(machine, 0, sizeof(*machine));
        ppc_audit_end();
    }
    ibmi_image_free(image);
    for (i = 0; i < n_binding_names; i++) {
        free(binding_names[i]);
    }
    free(bindings);
    for (i = 0; i < PPC_MAX_MEMBERS; i++) {
        ibmi_setup_free(setups[i]);
        ibmi_obj_free(&objs[i]);
        free(obj_data[i]);
    }
    free(setup_raw);
    free(owned_setup);
    free(owned_caller_obj);
    return result;
}

int ppc_obj_prepare_multi_args(const char *fixture_dir,
                               const char *obj_path, const char *setup_path,
                               const char *setup_sha256,
                               const char *recording_dir, const char *entry,
                               const char *const *srvpgm_paths,
                               size_t n_srvpgms,
                               const uint8_t *const *pep_args,
                               const size_t *pep_arg_lens, size_t n_pep_args,
                               int no_recording,
                               PpcMachine *machine, PpcObjStats *stats,
                               char *err, size_t err_len)
{
    PpcObjPrepareSpec spec;
    memset(&spec, 0, sizeof(spec));
    spec.fixture_dir = fixture_dir;
    spec.obj_path = obj_path;
    spec.setup_path = setup_path;
    spec.setup_sha256 = setup_sha256;
    spec.recording_dir = recording_dir;
    spec.entry = entry;
    spec.srvpgm_paths = srvpgm_paths;
    spec.n_srvpgms = n_srvpgms;
    spec.pep_args = pep_args;
    spec.pep_arg_lens = pep_arg_lens;
    spec.n_pep_args = n_pep_args;
    spec.no_recording = no_recording;
    return ppc_obj_prepare_spec(&spec, machine, stats, err, err_len);
}

int ppc_obj_prepare_multi(const char *fixture_dir,
                          const char *obj_path, const char *setup_path,
                          const char *setup_sha256, const char *recording_dir,
                          const char *entry,
                          const char *const *srvpgm_paths, size_t n_srvpgms,
                          const uint8_t *pep_arg, size_t pep_arg_len,
                          PpcMachine *machine, PpcObjStats *stats,
                          char *err, size_t err_len)
{
    return ppc_obj_prepare_multi_args(fixture_dir, obj_path, setup_path,
                                      setup_sha256, recording_dir, entry,
                                      srvpgm_paths, n_srvpgms,
                                      pep_arg != NULL ? &pep_arg : NULL,
                                      pep_arg != NULL ? &pep_arg_len : NULL,
                                      pep_arg != NULL ? 1u : 0u,
                                      (fixture_dir == NULL
                                       && recording_dir == NULL) ? 1 : 0,
                                      machine, stats, err, err_len);
}
