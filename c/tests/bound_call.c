#define _POSIX_C_SOURCE 200809L
#include "ppc_run_obj.h"

#include <errno.h>
#include <inttypes.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "ibmi_image.h"
#include "ppc_sha256.h"

#ifdef IBMI_IMAGE_ALLOC_INJECT
extern long ibmi_image_alloc_calls;
extern int ibmi_image_alloc_fail_after;
#endif

#define IMAGE_SIZE 0x00800000u
#define CALLER_BASE 0x00000000u
#define SERVICE_BASE 0x00040000u
#define CALLER_TOC 0x00100000u
#define CALLER_DESC 0x00110000u
#define CALLER_FD 0x00120000u
#define CALLER_POOL 0x00140000u
#define CALLER_DATA 0x00148000u
#define CALLER_STUB 0x00150000u
#define CALLER_STACK 0x00180000u
#define CALLER_LOCAL 0x00200000u
#define CALLER_PEP 0x00300000u
#define CALLER_INIT 0x00320000u
#define SERVICE_TOC 0x00400000u
#define SERVICE_DESC 0x00410000u
#define SERVICE_FD 0x00420000u
#define SERVICE_POOL 0x00440000u
#define SERVICE_DATA 0x00448000u
#define SERVICE_STUB 0x00450000u
#define SERVICE_STACK 0x00480000u
#define SERVICE_LOCAL 0x00500000u
#define SERVICE_PEP 0x00600000u
#define SERVICE_INIT 0x00620000u
#define SETUP_ENGINE_SHA "0000000000000000000000000000000000000000000000000000000000000000"

typedef struct { uint8_t *bytes; size_t size; IbmiObj obj; } LoadedObject;
typedef struct {
    uint64_t toc, descriptor, fd, pool, data, stub, stack, local, pep, init;
} RuntimeBases;

static int fail(char *err, size_t n, const char *fmt, ...)
{
    va_list ap;
    if (err != NULL && n != 0) {
        va_start(ap, fmt);
        vsnprintf(err, n, fmt, ap);
        va_end(ap);
    }
    return -1;
}

static int read_file(const char *path, uint8_t **out, size_t *size,
                     char *err, size_t n)
{
    FILE *f = fopen(path, "rb");
    long end;
    uint8_t *p;
    if (f == NULL) return fail(err, n, "%s: %s", path, strerror(errno));
    if (fseek(f, 0, SEEK_END) != 0 || (end = ftell(f)) < 0
            || fseek(f, 0, SEEK_SET) != 0) {
        fclose(f); return fail(err, n, "%s: seek failed", path);
    }
    p = malloc(end == 0 ? 1 : (size_t)end);
    if (p == NULL || (end && fread(p, 1, (size_t)end, f) != (size_t)end)) {
        free(p); fclose(f); return fail(err, n, "%s: read failed", path);
    }
    if (fclose(f) != 0) { free(p); return fail(err, n, "%s: close failed", path); }
    *out = p; *size = (size_t)end; return 0;
}
static int load_object(const char *root, const char *name, LoadedObject *o,
                       char *err, size_t n)
{
    char path[1024];
    memset(o, 0, sizeof(*o));
    if (snprintf(path, sizeof(path), "%s/%s", root, name)
            >= (int)sizeof(path) || read_file(path, &o->bytes, &o->size,
                                               err, n) != 0
            || ibmi_obj_parse(o->bytes, o->size, &o->obj, err, n) != 0) {
        free(o->bytes); memset(o, 0, sizeof(*o)); return -1;
    }
    return 0;
}
static void free_object(LoadedObject *o)
{
    ibmi_obj_free(&o->obj); free(o->bytes); memset(o, 0, sizeof(*o));
}
static int name_is(const IbmiText *text, const char *name)
{
    size_t i, n = strlen(name);
    if (text == NULL || text->len != n) return 0;
    for (i = 0; i < n; i++) if (text->cp[i] != (unsigned char)name[i]) return 0;
    return 1;
}
static int name_ascii(const IbmiText *text, char *out, size_t cap)
{
    size_t i;
    if (text == NULL || text->len == 0 || text->len >= cap) return -1;
    for (i = 0; i < text->len; i++) {
        if (text->cp[i] < 0x20 || text->cp[i] > 0x7e) return -1;
        out[i] = (char)text->cp[i];
    }
    out[text->len] = 0; return 0;
}
static const IbmiProcedure *procedure(const IbmiObj *o, const char *name)
{
    size_t i;
    for (i = 0; i < o->nprocedures; i++)
        if (name_is(o->procedures[i].name, name)
                && o->procedures[i].code_file_offset >= 0)
            return &o->procedures[i];
    return NULL;
}
static int static_storage(const IbmiObj *o, uint64_t base, uint64_t *at,
                          uint32_t *size, int *initialized)
{
    size_t i;
    if (!o->has_activation) return -1;
    *size = o->activation.pep_static_size;
    for (i = 0; i < o->npbv_imports; i++)
        if (strcmp(o->pbv_imports[i].kind, "static") == 0
                && o->pbv_imports[i].target_file >= 0) {
            *at = base + (uint64_t)o->pbv_imports[i].target_file;
            *initialized = 1; return 0;
        }
    *at = base + o->static_base; *initialized = 0;
    return o->static_base == 0 ? -1 : 0;
}
static int export_ordinal(const IbmiObj *o, const char *name, uint32_t *out)
{
    const IbmiBindingTable *t = NULL;
    const IbmiProcedure *p = procedure(o, name);
    size_t i, row;
    for (i = 0; i < o->nbinding_tables; i++)
        if (strcmp(o->binding_tables[i].label, "exports") == 0) {
            t = &o->binding_tables[i]; break;
        }
    if (t == NULL || p == NULL || t->entry_words < 3) return -1;
    for (row = 0; row < t->count; row++)
        if (t->entries[row * t->entry_words + 2] == p->index + 1) {
            *out = p->index + 1; return 0;
        }
    return -1;
}
/* One setup helper keeps test layout and object-derived activation state alike. */
static int make_setup(const LoadedObject *o, uint64_t base,
                      const RuntimeBases *b, char *out, size_t cap,
                      char *err, size_t n)
{
    char name[64], digest[65];
    uint64_t stat;
    uint32_t stat_size;
    int initialized, used;
    if (name_ascii(&o->obj.name, name, sizeof(name)) != 0
            || static_storage(&o->obj, base, &stat, &stat_size,
                              &initialized) != 0)
        return fail(err, n, "object activation metadata is incomplete");
    sha256_hex(o->bytes, o->size, digest);
    used = snprintf(out, cap,
      "{\"schema_version\":\"1.1\",\"kind\":\"ibmi-image-setup\","
      "\"program\":\"%s\",\"object_sha256\":\"%s\","
      "\"engine\":{\"commit\":\"synthetic\",\"exporter\":\"test\","
      "\"exporter_sha256\":\"%s\"},"
      "\"memory\":{\"size\":%u,\"runtime_regions\":["
      "{\"address\":\"0x%08" PRIx64 "\",\"label\":\"toc\",\"length\":4096},"
      "{\"address\":\"0x%08" PRIx64 "\",\"label\":\"activation-descriptor\",\"length\":%llu},"
      "{\"address\":\"0x%08" PRIx64 "\",\"label\":\"init-descriptor-table\",\"length\":4096},"
      "{\"address\":\"0x%08" PRIx64 "\",\"label\":\"import-descriptors\",\"length\":4096},"
      "{\"address\":\"0x%08" PRIx64 "\",\"label\":\"data-pool\",\"length\":4096},"
      "{\"address\":\"0x%08" PRIx64 "\",\"label\":\"import-stubs\",\"length\":4096}],"
      "\"pep_argument\":{\"address\":\"0x%08" PRIx64 "\",\"length\":256,"
      "\"register\":3,\"parameter_count\":0,\"parameters\":[]},"
      "\"init_space\":{\"address\":\"0x%08" PRIx64 "\",\"length\":4096}},"
      "\"runtime_layout\":{\"mem_size\":\"0x%08x\","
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
      "\"system_constants\":{\"source\":\"none\",\"constants\":[]}}",
      name, digest, SETUP_ENGINE_SHA, IMAGE_SIZE, b->toc, b->descriptor,
      (unsigned long long)(o->obj.module_constants_size < 256 ? 256 : o->obj.module_constants_size),
      b->fd, b->pool, b->data, b->stub, b->pep, b->init,
      IMAGE_SIZE, b->toc, b->descriptor, b->fd, b->pool, b->data, b->stub,
      b->stack, b->local, b->stack + 0x8000, b->toc, b->local + 0x8000,
      b->toc, stat, stat_size, initialized ? "true" : "false");
    if (used < 0 || (size_t)used >= cap) return fail(err, n, "setup buffer too small");
    return 0;
}

static const RuntimeBases caller_bases = {
    CALLER_TOC, CALLER_DESC, CALLER_FD, CALLER_POOL, CALLER_DATA,
    CALLER_STUB, CALLER_STACK, CALLER_LOCAL, CALLER_PEP, CALLER_INIT
};
static const RuntimeBases service_bases = {
    SERVICE_TOC, SERVICE_DESC, SERVICE_FD, SERVICE_POOL, SERVICE_DATA,
    SERVICE_STUB, SERVICE_STACK, SERVICE_LOCAL, SERVICE_PEP, SERVICE_INIT
};
static int make_members(const LoadedObject *caller, const LoadedObject *svc,
                        char *cs, char *ss, PpcObjImageMember m[2],
                        char *err, size_t n)
{
    if (make_setup(caller, CALLER_BASE, &caller_bases, cs, 8192, err, n) != 0
            || make_setup(svc, SERVICE_BASE, &service_bases, ss, 8192,
                          err, n) != 0) return -1;
    m[0] = (PpcObjImageMember){&caller->obj, cs, strlen(cs), "program", CALLER_BASE};
    m[1] = (PpcObjImageMember){&svc->obj, ss, strlen(ss), "service-program", SERVICE_BASE};
    return 0;
}
static uint64_t be64(const uint8_t *p)
{
    uint64_t v = 0; size_t i;
    for (i = 0; i < 8; i++) v = (v << 8) | p[i];
    return v;
}
static int transfer_check(const PpcMachine *m, const IbmiObj *caller,
                          const IbmiObj *svc, char *err, size_t n)
{
    const IbmiProcedure *p = procedure(svc, "BASE36ADD");
    uint64_t desc = be64(m->mem + CALLER_TOC + 96);
    uint64_t expected_static; uint32_t size; int initialized;
    size_t i;
    if (p == NULL || static_storage(svc, SERVICE_BASE, &expected_static,
                                    &size, &initialized) != 0
            || be64(m->mem + desc) != SERVICE_TOC
            || be64(m->mem + desc + 8) != SERVICE_BASE + (uint64_t)p->code_file_offset
            || !m->tag_known[desc >> 4])
        return fail(err, n, "bound descriptor lacks callee TOC, entry or tag");
    if (be64(m->mem + SERVICE_TOC + 40) != expected_static
            || be64(m->mem + SERVICE_TOC + 32) != SERVICE_DESC
            || be64(m->mem + SERVICE_TOC + 48) != SERVICE_DESC)
        return fail(err, n, "service activation TOC slots differ");
    for (i = 0; i < svc->npointer_relocs; i++) {
        uint64_t at = SERVICE_BASE + svc->pointer_relocs[i].file_offset;
        if (be64(m->mem + at) != SERVICE_BASE + svc->pointer_relocs[i].new)
            return fail(err, n, "service relocation +0x%x differs",
                        svc->pointer_relocs[i].file_offset);
    }
    for (i = 0; i < caller->npointer_relocs; i++)
        if (be64(m->mem + caller->pointer_relocs[i].file_offset)
                != caller->pointer_relocs[i].new)
            return fail(err, n, "caller relocation +0x%x differs",
                        caller->pointer_relocs[i].file_offset);
    (void)size; (void)initialized;
    return 0;
}
static int run_to_stop(PpcMachine *m, const IbmiObj *caller,
                       const IbmiObj *svc, size_t *caller_steps,
                       size_t *callee_steps, size_t *hooks, size_t *helpers,
                       uint64_t *first_callee, char *reason, size_t n)
{
    size_t total = 0;
    *caller_steps = *callee_steps = *hooks = *helpers = 0;
    *first_callee = 0;
    while (!m->halted && !m->stop_kind && total++ < 1000000) {
        size_t i; uint64_t pc = m->pc;
        for (i = 0; i < m->n_stubs; i++) if (m->stubs[i].site == pc) {
            if (m->stubs[i].kind == PPC_STUB_TRANSPARENT) (*hooks)++;
            if (m->stubs[i].kind == PPC_STUB_UNKNOWN_RESULT_HELPER) (*helpers)++;
        }
        if (pc >= SERVICE_BASE && pc < SERVICE_BASE + svc->size) {
            if (*first_callee == 0) *first_callee = pc;
            (*callee_steps)++;
        } else if (pc < caller->size) (*caller_steps)++;
        if (ppc_run(m, m->steps + 1) != 0) break;
    }
    snprintf(reason, n, "%s", m->stop_msg[0] ? m->stop_msg : m->halt_reason);
    return total >= 1000000 ? -1 : 0;
}
static void put32(uint8_t *p, uint32_t v)
{
    p[0] = v >> 24; p[1] = v >> 16; p[2] = v >> 8; p[3] = v;
}
static void put64(uint8_t *p, uint64_t v)
{ size_t i; for (i = 0; i < 8; i++) p[i] = v >> (56 - i * 8); }
static int synthetic_linkage(void)
{
    PpcMachine m = {0};
    const uint64_t caller = 0x100, callee = 0x200, desc = 0x600;
    uint32_t code[] = {
        (62u<<26)|(2u<<21)|(1u<<16), (58u<<26)|(12u<<21)|(3u<<16),
        (58u<<26)|(2u<<21)|(12u<<16), (58u<<26)|(12u<<21)|(12u<<16)|8,
        (31u<<26)|(12u<<21)|(9u<<16)|(467u<<1),
        (19u<<26)|(20u<<21)|(528u<<1)|1,
        (58u<<26)|(2u<<21)|(1u<<16), 0
    };
    size_t i;
    ppc_machine_init(&m, 0x1000);
    for (i = 0; i < sizeof(code)/sizeof(code[0]); i++) put32(m.mem+caller+4*i, code[i]);
    put32(m.mem+callee, (14u<<26)|(4u<<21)|(2u<<16));
    put32(m.mem+callee+4, (19u<<26)|(16u<<1));
    put64(m.mem+0x580, desc); put64(m.mem+desc, 0x900); put64(m.mem+desc+8, callee);
    m.pc=caller; m.lr=PPC_SENTINEL; m.gpr[1]=0x700; m.gpr[2]=0x500; m.gpr[3]=0x580;
    if (ppc_run(&m, 9) != 0 || m.pc != caller+28 || m.gpr[2] != 0x500
            || m.gpr[4] != 0x900 || m.lr != caller+24) {
        ppc_machine_free(&m); return -1;
    }
    ppc_machine_free(&m);
    puts("synthetic linkage: descriptor, callee TOC, return restore PASS");
    return 0;
}
typedef enum { REAL_STOP, MISSING_CALLEE, CONFLICT, AMBIGUOUS_SLOT,
               OVERLAP, UNRESOLVED, BAD_SLOT, DISTINCT_SLOTS,
               UNRESOLVED_BOUNDARY, FOREIGN_SLOT, UNRESOLVED_DATA } CaseKind;
static const IbmiImageBinding valid_binding = {0,1,"BASE36ADD","BASE36ADD",1};
static const IbmiImageBinding missing_binding = {0,2,"BASE36ADD","BASE36ADD",1};
static const IbmiImageBinding conflict_bindings[] = {
    {0,1,"BASE36ADD","BASE36ADD",1}, {0,1,"BASE36ADD","OTHER",1}
};
static const IbmiImageBinding unresolved_binding = {0,1,"NO_SUCH_IMPORT","BASE36ADD",1};
static const IbmiImageBinding no_bindings[] = {{0,0,NULL,NULL,0}};
typedef struct {
    const char *caller_object, *callee_object, *label;
    CaseKind kind; const IbmiImageBinding *bindings; size_t n_bindings;
    uint64_t expected_stop, expected_gpr30, expected_partial12, expected_unknown;
    const char *expected;
} RunnerCase;
static const RunnerCase cases[] = {
    {"btir.obj","srv_base36.obj","real BTIR stop",REAL_STOP,&valid_binding,1,
     0x35dc,0x9200,0xff,0x92ea,"reads r12, which holds unknown constant bits"},
    {"btir.obj","srv_base36.obj","missing callee",MISSING_CALLEE,&missing_binding,1,0,
     0,0,0,"binding activation is outside the table"},
    {"btir.obj","srv_base36.obj","conflicting binding",CONFLICT,conflict_bindings,2,0,
     0,0,0,"duplicate binding"},
    {"btir.obj","srv_base36.obj","ambiguous slot",AMBIGUOUS_SLOT,&valid_binding,1,0,
     0,0,0,"ambiguous procedure TOC slot"},
    {"btir.obj","srv_base36.obj","overlap",OVERLAP,&valid_binding,1,0,
     0,0,0,"overlapping load addresses"},
    {"btir.obj","srv_base36.obj","unresolved import",UNRESOLVED,&unresolved_binding,1,0,
     0,0,0,"imports no procedure named NO_SUCH_IMPORT"},
    {"btir.obj","srv_base36.obj","foreign import TOC slot",FOREIGN_SLOT,&valid_binding,1,0,
     0,0,0,"outside activation 0 spans"},
    {"btir.obj","srv_base36.obj","bad activation slot",BAD_SLOT,&valid_binding,1,0,
     0,0,0,"outside activation 1 spans"},
    {"btir.obj","srv_base36.obj","two same-name slots",DISTINCT_SLOTS,&valid_binding,1,0,
     0,0,0,"both distinct PBV slots bound"},
    {"btir.obj","srv_base36.obj","unresolved callee boundary",UNRESOLVED_BOUNDARY,no_bindings,0,0,
     0,0,0,"BASE36ADD"},
    {"btir.obj","srv_base36.obj","unresolved data extent",UNRESOLVED_DATA,&valid_binding,1,0,
     0,0,0,"unproven data pool is fully unknown"}
};

static int duplicate_pbv(PpcObjImageMember m[2], IbmiObj *copy,
                         IbmiPbvImport **owned, int mode,
                         char *err, size_t n)
{
    size_t i, count=m[0].obj->npbv_imports, found=SIZE_MAX;
    IbmiPbvImport *p = calloc(count+1, sizeof(*p));
    if (!p) return fail(err,n,"PBV test allocation failed");
    memcpy(p,m[0].obj->pbv_imports,count*sizeof(*p));
    for(i=0;i<count;i++) if(strcmp(p[i].kind,"procedure")==0
            && name_is(p[i].name,"BASE36ADD")) { found=i; break; }
    if(found==SIZE_MAX) { free(p); return fail(err,n,"PBV procedure import missing"); }
    if (mode == 1) { p[count]=p[found]; p[count].toc_offset+=8; }
    else if (mode == 2) p[found].toc_offset=SERVICE_TOC-CALLER_TOC;
    else p[count]=p[found];
    *copy=*m[0].obj; copy->pbv_imports=p;
    copy->npbv_imports=mode == 2 ? count : count+1;
    m[0].obj=copy; *owned=p; return 0;
}
static int prepare(PpcObjImageMember m[2], const IbmiImageBinding *b,
                   size_t nb, PpcMachine *machine, uint64_t *elapsed,
                   char *err, size_t n)
{
    struct timespec a,z;
    clock_gettime(CLOCK_MONOTONIC,&a);
    if (ppc_obj_prepare_multi_image(m,2,0,1,b,nb,machine,err,n)!=0) return -1;
    clock_gettime(CLOCK_MONOTONIC,&z);
    if(elapsed) *elapsed=(uint64_t)(z.tv_sec-a.tv_sec)*1000000000ull
                    +(uint64_t)(z.tv_nsec-a.tv_nsec);
    machine->lr=PPC_SENTINEL; return 0;
}
static int run_cases(const LoadedObject *caller,const LoadedObject *svc,
                     PpcObjImageMember base[2],char *caller_setup,
                     char *service_setup,char *err,size_t n)
{
    size_t c;
    for(c=0;c<sizeof(cases)/sizeof(cases[0]);c++) {
        const RunnerCase *t=&cases[c]; PpcObjImageMember m[2]={base[0],base[1]};
        IbmiImageBinding bind[2]; size_t nb=t->n_bindings; PpcMachine machine={0};
        char short_setup[8192],reason[8192]; uint64_t load_ns=0,first=0;
        size_t cs=0,ss=0,hooks=0,helpers=0; int rc;
        memcpy(bind,t->bindings,nb*sizeof(*bind));
        if(strcmp(t->caller_object,"btir.obj")||strcmp(t->callee_object,"srv_base36.obj"))
            return fail(err,n,"case table object names changed");
        if(t->kind==OVERLAP) m[1].object_base=CALLER_BASE;
        if(t->kind==BAD_SLOT) {
            memcpy(short_setup,service_setup,strlen(service_setup)+1);
            char *q=strstr(short_setup,"\"label\":\"toc\",\"length\":4096");
            if(!q) return fail(err,n,"short TOC setup pattern missing");
            q+=strlen("\"label\":\"toc\",\"length\":"); memcpy(q,"  16",4);
            m[1].setup_json=short_setup; m[1].setup_length=strlen(short_setup);
        }
        IbmiObj caller_copy; IbmiPbvImport *owned=NULL;
        if(t->kind==AMBIGUOUS_SLOT || t->kind==DISTINCT_SLOTS
                || t->kind==FOREIGN_SLOT) {
            int mode = t->kind==DISTINCT_SLOTS ? 1
                     : t->kind==FOREIGN_SLOT ? 2 : 0;
            if(duplicate_pbv(m,&caller_copy,&owned,mode,err,n)!=0) return -1;
        }
        err[0]='\0';
        rc=prepare(m,bind,nb,&machine,&load_ns,err,n);
        if(t->kind==MISSING_CALLEE || t->kind==CONFLICT || t->kind==AMBIGUOUS_SLOT
                || t->kind==OVERLAP || t->kind==UNRESOLVED || t->kind==BAD_SLOT
                || t->kind==FOREIGN_SLOT) {
            int ok=rc!=0 && strstr(err,t->expected)!=NULL;
            char actual[1024]; snprintf(actual,sizeof(actual),"%s",err);
            ppc_machine_free(&machine); free(owned);
            if(!ok) return fail(err,n,"case %s expected rejection %s; rc=%d diagnostic=%s",t->label,t->expected,rc,actual);
            printf("loader case %-24s PASS\n",t->label); continue;
        }
        if(rc!=0) { char actual[1024]; snprintf(actual,sizeof(actual),"%s",err); free(owned); return fail(err,n,"case %s: %s",t->label,actual); }
        if(t->kind==DISTINCT_SLOTS) {
            size_t i, found=0; uint64_t d[2]={0,0};
            for(i=0;i<caller_copy.npbv_imports;i++)
                if(!strcmp(caller_copy.pbv_imports[i].kind,"procedure")
                        && name_is(caller_copy.pbv_imports[i].name,"BASE36ADD"))
                    d[found++]=be64(machine.mem+CALLER_TOC+(uint64_t)caller_copy.pbv_imports[i].toc_offset);
            if(found!=2 || d[0]==d[1] || be64(machine.mem+d[0])!=SERVICE_TOC
                    || be64(machine.mem+d[1])!=SERVICE_TOC) {
                ppc_machine_free(&machine); free(owned); return fail(err,n,"distinct same-name PBV slots were not both bound");
            }
            printf("loader case %-24s PASS\n",t->label); ppc_machine_free(&machine); free(owned); continue;
        }
        if(t->kind==UNRESOLVED_BOUNDARY) {
            size_t i; int found=0;
            for(i=0;i<machine.n_stubs;i++)
                if(machine.stubs[i].kind==PPC_STUB_BOUNDARY && !strcmp(machine.stubs[i].name,t->expected)) found=1;
            if(!found) { ppc_machine_free(&machine); return fail(err,n,"unresolved callee boundary was not installed"); }
            printf("loader case %-24s PASS\n",t->label); ppc_machine_free(&machine); continue;
        }
        if(t->kind==UNRESOLVED_DATA) {
            size_t i;
            for(i=0;i<4096;i++) if(!ppc_mem_unknown(&machine,CALLER_DATA+i)) {
                ppc_machine_free(&machine); free(owned);
                return fail(err,n,"unproven data pool byte 0x%llx is readable",
                            (unsigned long long)(CALLER_DATA+i));
            }
            printf("loader case %-24s PASS\n",t->label);
            ppc_machine_free(&machine); free(owned); continue;
        }
        if(transfer_check(&machine,&caller->obj,&svc->obj,err,n)!=0
                    ||run_to_stop(&machine,&caller->obj,&svc->obj,&cs,&ss,&hooks,&helpers,&first,reason,sizeof(reason))!=0) {
                ppc_machine_free(&machine); free(owned); return fail(err,n,"real stop run failed: %s",err);
        }
        printf("load-stage %.3f ms; %zu allocations; peak buffers %zu bytes\n",
                   (double)load_ns/1e6,machine.image_build_allocations,machine.image_build_peak_storage_bytes);
        printf("BTIR stop 0x%llx: binding not demonstrated; %zu caller steps, %zu callee steps; %s\n",
                   (unsigned long long)machine.pc,cs,ss,reason);
        if(machine.pc!=t->expected_stop||first||cs!=82||ss||hooks!=2||helpers!=2
                    ||machine.gpr[30]!=t->expected_gpr30||machine.partial[30]
                    ||machine.partial[12]!=t->expected_partial12
                    ||!ppc_mem_unknown(&machine,t->expected_unknown)||!strstr(reason,t->expected)) {
                ppc_machine_free(&machine); free(owned); return fail(err,n,"real BTIR expected stop/result differs");
        }
        ppc_machine_free(&machine); free(owned);
    }
    (void)caller_setup; return 0;
}

#ifdef IBMI_IMAGE_ALLOC_INJECT
static int same_image_and_boundaries(const PpcMachine *a,const PpcMachine *b)
{
    size_t words=ppc_bitset_words(a->unknown_mem.nbits);
    return a->mem_size==b->mem_size && a->n_blocks==b->n_blocks
        && a->unknown_mem.nbits==b->unknown_mem.nbits && a->n_stubs==b->n_stubs
        && !memcmp(a->mem,b->mem,a->mem_size)
        && !memcmp(a->unknown_mem.words,b->unknown_mem.words,words*sizeof(*a->unknown_mem.words))
        && !memcmp(a->mem_tags,b->mem_tags,a->n_blocks*sizeof(*a->mem_tags))
        && !memcmp(a->tag_known,b->tag_known,a->n_blocks)
        && !memcmp(a->unknown_tags,b->unknown_tags,a->n_blocks)
        && !memcmp(a->stubs,b->stubs,a->n_stubs*sizeof(*a->stubs));
}
static int allocation_failures(PpcObjImageMember m[2],char *err,size_t n)
{
    PpcMachine machine={0},baseline={0}; long total,k; size_t rejected=0,tolerated=0;
    const IbmiImageBinding *b=&valid_binding;
    ibmi_image_alloc_fail_after=-1; ibmi_image_alloc_calls=0;
    if(ppc_obj_prepare_multi_image(m,2,0,1,b,1,&baseline,err,n)!=0)
        return fail(err,n,"allocation baseline: %s",err);
    total=ibmi_image_alloc_calls;
    for(k=1;k<=total;k++) {
        ibmi_image_alloc_fail_after=(int)k; ibmi_image_alloc_calls=0; memset(&machine,0,sizeof(machine));
        if(ppc_obj_prepare_multi_image(m,2,0,1,b,1,&machine,err,n)==0) {
            if(!same_image_and_boundaries(&baseline,&machine)) {
                ppc_machine_free(&machine); ppc_machine_free(&baseline);
                return fail(err,n,"allocation %ld changed image or boundaries",k);
            }
            tolerated++; ppc_machine_free(&machine);
        }
        else { rejected++; if(machine.mem||machine.stubs||machine.sysconst) { ppc_machine_free(&machine); return fail(err,n,"allocation %ld left partial machine",k); } }
        ibmi_image_alloc_fail_after=-1;
    }
    ppc_machine_free(&baseline);
    printf("allocation cleanup: %ld requests, %zu rejected, %zu tolerated PASS\n",total,rejected,tolerated);
    return 0;
}
#endif

static int srvpgm_multi_image_slots(const char *root,char *err,size_t n)
{
    char fix[1024],fa[1024],fp[1024]; const char *sv[2]; PpcMachine m={0};
    PpcObjStats st={0}; size_t i,helpers=0,procs=0;
    if(snprintf(fix,sizeof(fix),"%s/reference-raw/ART201",root)>=(int)sizeof(fix)
            ||snprintf(fa,sizeof(fa),"%s/objects/mcontobi/FARTICLE.obj",root)>=(int)sizeof(fa)
            ||snprintf(fp,sizeof(fp),"%s/objects/mcontobi/FPROVIDER.obj",root)>=(int)sizeof(fp))
        return fail(err,n,"srvpgm path overflow");
    sv[0]=fa; sv[1]=fp;
    if(ppc_obj_prepare_multi(fix,NULL,NULL,NULL,NULL,"PEP",sv,2,NULL,0,
                             &m,&st,err,n)!=0)
        return -1;
    if(m.n_members!=3||strcmp(m.members[1].program,"FARTICLE")!=0
            ||strcmp(m.members[2].program,"FPROVIDER")!=0) {
        ppc_machine_free(&m); return fail(err,n,"unexpected multi members");
    }
    for(i=0;i<m.n_stubs;i++) {
        if(m.stubs[i].kind==PPC_STUB_COMPILER_HELPER
                &&(m.stubs[i].word==0x4B800C43u||m.stubs[i].word==0x4B800C33u
                   ||m.stubs[i].word==0x4B800C23u)
                &&m.stubs[i].site>=0x00400000ull) helpers++;
    }
    if(helpers==0) {
        ppc_machine_free(&m);
        return fail(err,n,"missing srvpgm compiler helpers");
    }
    for(i=0;i<m.n_rules;i++) {
        if((strcmp(m.rules[i].id,"GETARTDESC")==0
                ||strcmp(m.rules[i].id,"GETPRONAME@0x60f8")==0)) {
            if(!m.rules[i].superseded) {
                ppc_machine_free(&m);
                return fail(err,n,"bound srvpgm rule %s not superseded",m.rules[i].id);
            }
            procs++;
        }
    }
    if(procs!=2) {
        ppc_machine_free(&m);
        return fail(err,n,"expected 2 superseded proc rules, got %zu",procs);
    }
    ppc_machine_free(&m);
    printf("multi-image srvpgm ART201 -> FARTICLE + FPROVIDER PASS (%zu helpers)\n",helpers);
    return 0;
}

static int srvpgm_ord100_multi_module(const char *root,char *err,size_t n)
{
    char fix[1024],fc[1024],fa[1024],fv[1024];
    const char *sv[3];
    static const uint8_t pep_zero[3] = {0x00, 0x00, 0x0f};
    PpcMachine m={0};
    PpcObjStats st={0};
    size_t i, e1=0, p141=0;
    if(snprintf(fix,sizeof(fix),"%s/reference-raw/ORD100",root)>=(int)sizeof(fix)
            ||snprintf(fc,sizeof(fc),"%s/objects/mcontobi/FCUSTOMER.obj",root)>=(int)sizeof(fc)
            ||snprintf(fa,sizeof(fa),"%s/objects/mcontobi/FARTICLE.obj",root)>=(int)sizeof(fa)
            ||snprintf(fv,sizeof(fv),"%s/objects/mcontobi/FVAT.obj",root)>=(int)sizeof(fv))
        return fail(err,n,"ord100 path overflow");
    sv[0]=fc; sv[1]=fa; sv[2]=fv;
    if(ppc_obj_prepare_multi(fix,NULL,NULL,NULL,NULL,"PEP",sv,3,
                             pep_zero,sizeof(pep_zero),&m,&st,err,n)!=0)
        return -1;
    if(m.n_members!=4||strcmp(m.members[1].program,"FCUSTOMER")!=0
            ||strcmp(m.members[2].program,"FARTICLE")!=0
            ||strcmp(m.members[3].program,"FVAT")!=0) {
        ppc_machine_free(&m); return fail(err,n,"unexpected ord100 members");
    }
    for(i=0;i<m.n_stubs;i++) {
        if(m.stubs[i].site<0x00400000ull) continue;
        if(m.stubs[i].kind==PPC_STUB_UNKNOWN_RESULT_SCV) {
            if(m.stubs[i].word==0x440000E1u) e1++;
            else if(m.stubs[i].word==0x44000141u) p141++;
        }
    }
    if(e1<8||p141<16) {
        ppc_machine_free(&m);
        return fail(err,n,"missing submodule SQL SCVs in FCUSTOMER/FARTICLE (e1=%zu p141=%zu)",e1,p141);
    }
    ppc_machine_free(&m);
    printf("multi-module srvpgm ORD100 -> FCUSTOMER + FARTICLE + FVAT PASS (e1=%zu p141=%zu)\n",e1,p141);
    return 0;
}

static int srvpgm_ffamilly_multi_module(const char *root,char *err,size_t n)
{
    char fix[1024],ff[1024];
    const char *sv[1];
    PpcMachine m={0};
    PpcObjStats st={0};
    size_t i, helpers=0, db_stubs=0;
    if(snprintf(fix,sizeof(fix),"%s/objects/mcontobi/ADDNUM.obj",root)>=(int)sizeof(fix)
            ||snprintf(ff,sizeof(ff),"%s/objects/mcontobi/FFAMILLY.obj",root)>=(int)sizeof(ff))
        return fail(err,n,"ffamilly path overflow");
    sv[0]=ff;
    if(ppc_obj_prepare_multi(NULL,fix,NULL,NULL,NULL,"PEP",sv,1,
                             NULL,0,&m,&st,err,n)!=0)
        return -1;
    if(m.n_members!=2||strcmp(m.members[1].program,"FFAMILLY")!=0) {
        ppc_machine_free(&m); return fail(err,n,"unexpected ffamilly members");
    }
    for(i=0;i<m.n_stubs;i++) {
        if(m.stubs[i].site<m.members[1].object_base) continue;
        if(m.stubs[i].kind==PPC_STUB_COMPILER_HELPER) helpers++;
        else if(m.stubs[i].kind==PPC_STUB_BOUNDARY
                && strncmp(m.stubs[i].name,"_QRNX_DB_",9)==0) db_stubs++;
    }
    if(helpers==0||db_stubs==0) {
        ppc_machine_free(&m);
        return fail(err,n,"missing stubs in FFAMILLY (helpers=%zu db=%zu)",helpers,db_stubs);
    }
    ppc_machine_free(&m);
    printf("multi-module srvpgm FFAMILLY (data-pool PBV submodule) PASS (helpers=%zu db=%zu)\n",helpers,db_stubs);
    return 0;
}

static int suite(const char *root)
{
    LoadedObject caller={0},svc={0}; PpcObjImageMember m[2];
    char cs[8192],ss[8192],err[1024]; int rc=1;
    if(synthetic_linkage()!=0) { fputs("synthetic linkage failed\n",stderr); goto done; }
    if(load_object(root,"btir.obj",&caller,err,sizeof(err))!=0
            ||load_object(root,"srv_base36.obj",&svc,err,sizeof(err))!=0
            ||make_members(&caller,&svc,cs,ss,m,err,sizeof(err))!=0) {
        fprintf(stderr,"bound-call: %s\n",err); goto done;
    }
    if(export_ordinal(&svc.obj,"BASE36ADD",&(uint32_t){0})!=0) {
        fputs("BTIR/SRV_BASE36 object-table binding missing\n",stderr); goto done;
    }
    printf("objects BTIR -> SRV_BASE36; binding BASE36ADD -> BASE36ADD (PBV ordinal 8, export ordinal 1)\n");
    if(run_cases(&caller,&svc,m,cs,ss,err,sizeof(err))!=0) { fprintf(stderr,"bound-call: %s\n",err); goto done; }
    if(srvpgm_multi_image_slots(root,err,sizeof(err))!=0) { fprintf(stderr,"bound-call: %s\n",err); goto done; }
    if(srvpgm_ord100_multi_module(root,err,sizeof(err))!=0) { fprintf(stderr,"bound-call: %s\n",err); goto done; }
    if(srvpgm_ffamilly_multi_module(root,err,sizeof(err))!=0) { fprintf(stderr,"bound-call: %s\n",err); goto done; }
#ifdef IBMI_IMAGE_ALLOC_INJECT
    if(allocation_failures(m,err,sizeof(err))!=0) { fprintf(stderr,"bound-call: %s\n",err); goto done; }
#endif
    rc=0;
done:
    free_object(&svc); free_object(&caller); return rc;
}

int main(int argc,char **argv)
{
    const char *root=".."; int i;
    for(i=1;i<argc;i++) if(!strcmp(argv[i],"--root")&&i+1<argc) root=argv[++i];
        else if(strcmp(argv[i],"--suite")) { fprintf(stderr,"usage: %s [--suite] [--root DIR]\n",argv[0]); return 2; }
    return suite(root);
}
