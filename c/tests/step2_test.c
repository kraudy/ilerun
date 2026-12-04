/* Step 2 Standalone Integration, Isolation, Interop & Protocol Test Suite.
 *
 * Links ONLY against build/libibmi.a + -ldl (ZERO PowerPC-AS headers or
 * symbols).  Exercises every Step 2 domain:
 *   1. Stateless concurrent IbmiJob isolation (two independent jobs, separate
 *      libraries, tables, and message queues, zero cross-talk, zero leaks).
 *   2. IbmiStoreOps local & PostgreSQL backend contracts (full CRUD + keyed
 *      navigation with hot_allocs == 0 on local read/chain paths; PG key-hex
 *      collation ordering, layout JSON round-trip, SQL DDL & identifier safety,
 *      graceful unavailable-libpq / bad-conninfo error handling).
 *   3. Real Linux-compiled .so interop: compiles <tmp_lib>/DEMO.pgm.so with
 *      cc -shared -fPIC against libibmi headers, invokes via
 *      ibmi_job_call_native(), verifies persisted DB row mutation, 128-bit
 *      decimal + date math, job message, and updated call arguments.
 *   4. Headless NDJSON 5250 automation: drives real PUB400-compiled
 *      COMPANY_SYS (DEPTS -> NEWEMP -> EMPLOYEES) and INVOICE (ITMINQR) via
 *      ppcrun --dspf-headless over POSIX pipes (zero .script files), asserting
 *      NDJSON screens/fields/keys/OIA, snapshot re-emit, clean exit, and
 *      persisted rows on disk; also exercises ibmitermd --headless.
 *   5. TN5250 codec & loopback over AF_UNIX socketpair (zero external network):
 *      WTD encoding, RFC 1205 IAC-doubling framing, and live WTD <-> inbound
 *      AID/SBA CP037 field edit round-trip.
 *   6. Speed / RSS / hot-alloc benchmark (ops/s, ns/op, rss_kib, hot_allocs=0).
 */
#include <dirent.h>
#include <errno.h>
#include <inttypes.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include "../src/ebcdic_tables.h"
#include "ibmi_dec.h"
#include "ibmi_dsp.h"
#include "ibmi_dt.h"
#include "ibmi_job.h"
#include "ibmi_lib.h"
#include "ibmi_msgq.h"
#include "ibmi_sql.h"
#include "ibmi_store.h"
#include "ibmi_store_ops.h"
#include "ibmi_term.h"
#include "ppc_json.h"

/* ------------------------------------------------------------------ */
/* Linker-wrapped allocation counter for zero-hot-alloc verification  */
/* ------------------------------------------------------------------ */

static size_t g_alloc_calls;

void *__real_malloc(size_t size);
void *__real_calloc(size_t count, size_t size);
void *__real_realloc(void *ptr, size_t size);

void *__wrap_malloc(size_t size)
{
    g_alloc_calls++;
    return __real_malloc(size);
}

void *__wrap_calloc(size_t count, size_t size)
{
    g_alloc_calls++;
    return __real_calloc(count, size);
}

void *__wrap_realloc(void *ptr, size_t size)
{
    g_alloc_calls++;
    return __real_realloc(ptr, size);
}

/* ------------------------------------------------------------------ */
/* Test harness helpers                                               */
/* ------------------------------------------------------------------ */

static int g_checks;
static int g_failures;

#define CHECK(cond, ...) do { \
    g_checks++; \
    if (!(cond)) { \
        g_failures++; \
        fprintf(stderr, "FAIL [%s:%d]: ", __func__, __LINE__); \
        fprintf(stderr, __VA_ARGS__); \
        fprintf(stderr, "\n"); \
        return -1; \
    } \
} while (0)

static void ascii_to_ebcdic(const char *src, uint8_t *dst, size_t len)
{
    size_t i, j;
    size_t slen = strlen(src);
    for (i = 0; i < len; i++) {
        uint8_t ch = (i < slen) ? (uint8_t)src[i] : (uint8_t)' ';
        uint8_t eb = 0x40u;
        for (j = 0; j < 256u; j++) {
            if (ibmi_cp037[j] == ch) {
                eb = (uint8_t)j;
                break;
            }
        }
        dst[i] = eb;
    }
}

static void ebcdic_to_ascii(const uint8_t *src, size_t len, char *dst,
                            size_t cap)
{
    size_t i;
    size_t n = (len + 1u < cap) ? len : (cap - 1u);
    for (i = 0; i < n; i++) {
        uint32_t cp = ibmi_cp037[src[i]];
        dst[i] = (cp >= 0x20u && cp <= 0x7Eu) ? (char)cp : '?';
    }
    dst[n] = '\0';
}

static uint32_t read_be32(const uint8_t *p)
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16)
         | ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

static void write_be32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)((v >> 24) & 0xFFu);
    p[1] = (uint8_t)((v >> 16) & 0xFFu);
    p[2] = (uint8_t)((v >> 8) & 0xFFu);
    p[3] = (uint8_t)(v & 0xFFu);
}

static int rm_rf(const char *path)
{
    struct stat st;
    if (lstat(path, &st) != 0) {
        return errno == ENOENT ? 0 : -1;
    }
    if (S_ISDIR(st.st_mode)) {
        DIR *dir = opendir(path);
        struct dirent *de;
        if (dir == NULL) {
            return -1;
        }
        while ((de = readdir(dir)) != NULL) {
            char child[1024];
            if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) {
                continue;
            }
            if (snprintf(child, sizeof(child), "%s/%s", path, de->d_name)
                    >= (int)sizeof(child)) {
                closedir(dir);
                return -1;
            }
            if (rm_rf(child) != 0) {
                closedir(dir);
                return -1;
            }
        }
        closedir(dir);
        return rmdir(path);
    }
    return unlink(path);
}

static int fd_write_all(int fd, const void *buf, size_t len)
{
    const uint8_t *p = (const uint8_t *)buf;
    size_t off = 0;
    while (off < len) {
        ssize_t n = write(fd, p + off, len - off);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            return -1;
        }
        off += (size_t)n;
    }
    return 0;
}

static ssize_t fd_read_line(int fd, char *buf, size_t cap)
{
    size_t len = 0;
    if (cap < 2u) {
        return -1;
    }
    for (;;) {
        char ch = 0;
        ssize_t n = read(fd, &ch, 1u);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            return -1;
        }
        if (n == 0) {
            buf[len] = '\0';
            return (ssize_t)len;
        }
        if (ch == '\n') {
            buf[len] = '\0';
            return (ssize_t)len;
        }
        if (len + 1u >= cap) {
            return -1;
        }
        buf[len++] = ch;
    }
}

static int run_execvp_quiet(char *const argv[], int *exit_code_out)
{
    pid_t pid = fork();
    int status = 0;
    if (pid < 0) {
        return -1;
    }
    if (pid == 0) {
        execvp(argv[0], argv);
        _exit(127);
    }
    while (waitpid(pid, &status, 0) < 0) {
        if (errno != EINTR) {
            return -1;
        }
    }
    if (!WIFEXITED(status)) {
        return -1;
    }
    if (exit_code_out != NULL) {
        *exit_code_out = WEXITSTATUS(status);
    }
    return 0;
}

static double monotonic_ns(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec * 1e9 + (double)ts.tv_nsec;
}

/* ------------------------------------------------------------------ */
/* 1. Stateless concurrent IbmiJob isolation                          */
/* ------------------------------------------------------------------ */

static int test_job_isolation(const char *tmp_root)
{
    char dir_a[512], dir_b[512], spec_a[544], spec_b[544];
    char err[256];
    size_t stmts = 0;
    IbmiJob job_a, job_b;
    IbmiStoreHandle *ha = NULL, *hb = NULL;
    uint8_t key[6], rec_a[64], rec_b[64];
    char asc_a[32], asc_b[32];
    uint32_t key_a = 0, key_b = 0;
    uint8_t msg_buf[128];
    int found = 0;

    snprintf(dir_a, sizeof(dir_a), "%s/iso_lib_a", tmp_root);
    snprintf(dir_b, sizeof(dir_b), "%s/iso_lib_b", tmp_root);
    CHECK(mkdir(dir_a, 0755) == 0 && mkdir(dir_b, 0755) == 0,
          "mkdir isolation libs failed");

    CHECK(ibmi_sql_exec_script(
              dir_a,
              "CREATE TABLE ITEMS (ID CHAR(6), LABEL CHAR(12), PRIMARY KEY (ID));"
              "INSERT INTO ITEMS VALUES ('A00001', 'ALPHA_ITEM  ');",
              &stmts, err, sizeof(err)) == 0,
          "seed lib_a failed: %s", err);
    CHECK(ibmi_sql_exec_script(
              dir_b,
              "CREATE TABLE ITEMS (ID CHAR(6), LABEL CHAR(12), PRIMARY KEY (ID));"
              "INSERT INTO ITEMS VALUES ('A00001', 'BETA_ITEM   ');",
              &stmts, err, sizeof(err)) == 0,
          "seed lib_b failed: %s", err);

    ibmi_job_init(&job_a);
    ibmi_job_init(&job_b);
    ibmi_job_set_user(&job_a, "USERA");
    ibmi_job_set_user(&job_b, "USERB");
    ibmi_job_set_curlib(&job_a, "LIBA");
    ibmi_job_set_curlib(&job_b, "LIBB");

    snprintf(spec_a, sizeof(spec_a), "LIBA=%s", dir_a);
    snprintf(spec_b, sizeof(spec_b), "LIBB=%s", dir_b);
    CHECK(ibmi_job_add_lib(&job_a, spec_a, err, sizeof(err)) == 0,
          "add_lib a failed: %s", err);
    CHECK(ibmi_job_add_lib(&job_b, spec_b, err, sizeof(err)) == 0,
          "add_lib b failed: %s", err);

    CHECK(ibmi_job_open_file(&job_a, NULL, "ITEMS", IBMI_STORE_UPDATE,
                             &ha, err, sizeof(err)) == 0,
          "job_a open ITEMS failed: %s", err);
    CHECK(ibmi_job_open_file(&job_b, NULL, "ITEMS", IBMI_STORE_UPDATE,
                             &hb, err, sizeof(err)) == 0,
          "job_b open ITEMS failed: %s", err);
    CHECK(ha != NULL && hb != NULL && ha != hb,
          "jobs must have distinct store handles");
    CHECK(ibmi_job_find_open_file(&job_a, "items") == ha,
          "find_open_file job_a mismatch");
    CHECK(ibmi_job_find_open_file(&job_b, "ITEMS") == hb,
          "find_open_file job_b mismatch");

    ascii_to_ebcdic("A00001", key, 6u);
    CHECK(ibmi_store_h_chain(ha, key, 6u, rec_a, sizeof(rec_a), NULL)
              == IBMI_STORE_OK,
          "chain job_a failed");
    CHECK(ibmi_store_h_chain(hb, key, 6u, rec_b, sizeof(rec_b), NULL)
              == IBMI_STORE_OK,
          "chain job_b failed");
    ebcdic_to_ascii(rec_a + 6, 12u, asc_a, sizeof(asc_a));
    ebcdic_to_ascii(rec_b + 6, 12u, asc_b, sizeof(asc_b));
    CHECK(strncmp(asc_a, "ALPHA_ITEM", 10u) == 0, "job_a label='%s'", asc_a);
    CHECK(strncmp(asc_b, "BETA_ITEM", 9u) == 0, "job_b label='%s'", asc_b);

    /* Mutate job_a row and verify job_b sees zero cross-talk. */
    ascii_to_ebcdic("ALPHA_MUTATE", rec_a + 6, 12u);
    CHECK(ibmi_store_h_update(ha, rec_a, 18u) == IBMI_STORE_OK,
          "update job_a failed");
    CHECK(ibmi_store_h_chain(hb, key, 6u, rec_b, sizeof(rec_b), NULL)
              == IBMI_STORE_OK,
          "re-chain job_b failed");
    ebcdic_to_ascii(rec_b + 6, 12u, asc_b, sizeof(asc_b));
    CHECK(strncmp(asc_b, "BETA_ITEM", 9u) == 0,
          "job_b cross-talk detected: '%s'", asc_b);

    /* Independent program message queues. */
    CHECK(ibmi_msgq_send(&job_a.msgq, "CPF9898", "QCPFMSG", "*LIBL",
                         "*INFO", "*", 0, (const uint8_t *)"MSG_FROM_A", 10u,
                         &key_a) == 0,
          "msgq_send job_a failed");
    CHECK(ibmi_msgq_send(&job_b.msgq, "USR0042", "QCPFMSG", "*LIBL",
                         "*DIAG", "*", 0, (const uint8_t *)"MSG_FROM_B", 10u,
                         &key_b) == 0,
          "msgq_send job_b failed");

    memset(msg_buf, 0, sizeof(msg_buf));
    CHECK(ibmi_msgq_receive(&job_a.msgq, IBMI_MSG_FMT_RCVM0100,
                            IBMI_MSG_TYPE_FIRST, 0, IBMI_MSG_ACT_REMOVE,
                            msg_buf, sizeof(msg_buf), &found) == 0
              && found == 1,
          "msgq_receive job_a failed");
    ebcdic_to_ascii(msg_buf + 12, 7u, asc_a, sizeof(asc_a));
    CHECK(strcmp(asc_a, "CPF9898") == 0, "job_a msgid='%s'", asc_a);
    CHECK(read_be32(msg_buf + 40) == 10u
              && memcmp(msg_buf + 48, "MSG_FROM_A", 10u) == 0,
          "job_a msg payload mismatch");

    /* job_b still has its untouched message; job_a is now empty. */
    CHECK(ibmi_msgq_receive(&job_a.msgq, IBMI_MSG_FMT_RCVM0100,
                            IBMI_MSG_TYPE_ANY, 0, IBMI_MSG_ACT_SAME,
                            msg_buf, sizeof(msg_buf), &found) == 0
              && found == 0,
          "job_a msgq should be empty");
    CHECK(ibmi_msgq_receive(&job_b.msgq, IBMI_MSG_FMT_RCVM0100,
                            IBMI_MSG_TYPE_FIRST, 0, IBMI_MSG_ACT_REMOVE,
                            msg_buf, sizeof(msg_buf), &found) == 0
              && found == 1,
          "msgq_receive job_b failed");
    ebcdic_to_ascii(msg_buf + 12, 7u, asc_b, sizeof(asc_b));
    CHECK(strcmp(asc_b, "USR0042") == 0, "job_b msgid='%s'", asc_b);
    CHECK(read_be32(msg_buf + 40) == 10u
              && memcmp(msg_buf + 48, "MSG_FROM_B", 10u) == 0,
          "job_b msg payload mismatch");

    CHECK(ibmi_job_close_file(&job_a, ha) == 0, "close_file job_a failed");
    CHECK(ibmi_job_find_open_file(&job_a, "ITEMS") == NULL,
          "closed file still found in job_a");

    /* job_b closes hb automatically inside ibmi_job_free(). */
    ibmi_job_free(&job_a);
    ibmi_job_free(&job_b);
    return 0;
}

/* ------------------------------------------------------------------ */
/* 2. IbmiStoreOps local + PostgreSQL backend contracts               */
/* ------------------------------------------------------------------ */

static void build_test_layout(IbmiStoreLayout *lay, int descending, int unique)
{
    memset(lay, 0, sizeof(*lay));
    snprintf(lay->name, sizeof(lay->name), "LEDGER");
    snprintf(lay->format, sizeof(lay->format), "LEDGERF");
    memset(lay->dds_sha256, '0', 64u);
    lay->dds_sha256[64] = '\0';
    snprintf(lay->provenance, sizeof(lay->provenance), "step2-test");
    lay->unique = unique;
    lay->field_count = 4u;
    lay->record_length = 20u;

    /* Field 0: CODE CHAR(4) @ 0 */
    snprintf(lay->fields[0].name, sizeof(lay->fields[0].name), "CODE");
    lay->fields[0].type = IBMI_FIELD_CHAR;
    lay->fields[0].length = 4u;
    lay->fields[0].offset = 0u;

    /* Field 1: SEQ BIN(4) @ 4 */
    snprintf(lay->fields[1].name, sizeof(lay->fields[1].name), "SEQ");
    lay->fields[1].type = IBMI_FIELD_BIN;
    lay->fields[1].digits = 9u;
    lay->fields[1].length = 4u;
    lay->fields[1].offset = 4u;

    /* Field 2: AMT PACKED(7,2) (4 bytes) @ 8 */
    snprintf(lay->fields[2].name, sizeof(lay->fields[2].name), "AMT");
    lay->fields[2].type = IBMI_FIELD_PACKED;
    lay->fields[2].digits = 7u;
    lay->fields[2].decimals = 2u;
    lay->fields[2].length = 4u;
    lay->fields[2].offset = 8u;

    /* Field 3: NOTE CHAR(8) @ 12 */
    snprintf(lay->fields[3].name, sizeof(lay->fields[3].name), "NOTE");
    lay->fields[3].type = IBMI_FIELD_CHAR;
    lay->fields[3].length = 8u;
    lay->fields[3].offset = 12u;

    lay->key_count = 2u;
    lay->keys[0].field_index = 0u;
    lay->keys[0].descending = 0;
    lay->keys[1].field_index = 1u;
    lay->keys[1].descending = descending;
}

static void make_ledger_rec(uint8_t rec[20], const char *code, int32_t seq,
                            int64_t amt_cents, const char *note)
{
    ascii_to_ebcdic(code, rec + 0, 4u);
    write_be32(rec + 4, (uint32_t)seq);
    (void)ibmi_dec_packed_encode_i64(amt_cents, 7u, rec + 8, 4u);
    ascii_to_ebcdic(note, rec + 12, 8u);
}

static int test_store_ops_local_and_pg(const char *tmp_root)
{
    char store_dir[512], err[256];
    IbmiStoreLayout lay, lay_desc, lay_rt;
    IbmiStoreHandle *h = NULL;
    uint8_t rec[20], out[20], key[8];
    uint64_t ord = 0;
    size_t allocs_before, allocs_after;
    char asc[16];

    /* ---- Part A: Local Backend full CRUD + zero hot-path allocs ---- */
    build_test_layout(&lay, 0, 1);
    snprintf(store_dir, sizeof(store_dir), "%s/LEDGER", tmp_root);
    CHECK(ibmi_store_create(&lay, store_dir, err, sizeof(err)) == 0,
          "ibmi_store_create failed: %s", err);
    CHECK(ibmi_store_open_local_handle(store_dir, IBMI_STORE_UPDATE, &h,
                                       err, sizeof(err)) == IBMI_STORE_OK,
          "open_local_handle failed: %s", err);
    CHECK(h->kind == IBMI_BACKEND_LOCAL
              && strcmp(ibmi_store_backend_name(h->kind), "local") == 0,
          "unexpected local backend kind");
    CHECK(ibmi_store_h_layout(h) != NULL
              && ibmi_store_h_layout(h)->record_length == 20u,
          "layout mismatch");

    CHECK(ibmi_store_h_begin_tx(h) == IBMI_STORE_OK, "begin_tx failed");
    make_ledger_rec(rec, "A001", 10, 1500, "FIRST   ");
    CHECK(ibmi_store_h_write(h, rec, 20u, &ord) == IBMI_STORE_OK, "write 1");
    make_ledger_rec(rec, "A001", 20, 2500, "SECOND  ");
    CHECK(ibmi_store_h_write(h, rec, 20u, &ord) == IBMI_STORE_OK, "write 2");
    make_ledger_rec(rec, "B001", 5, -500, "THIRD   ");
    CHECK(ibmi_store_h_write(h, rec, 20u, &ord) == IBMI_STORE_OK, "write 3");
    CHECK(ibmi_store_h_commit_tx(h) == IBMI_STORE_OK, "commit_tx failed");
    CHECK(ibmi_store_h_rollback_tx(h) == IBMI_STORE_OK, "rollback_tx failed");
    CHECK(ibmi_store_h_record_count(h) == 3u, "record_count != 3");

    /* Duplicate unique key must fail cleanly. */
    make_ledger_rec(rec, "A001", 10, 9999, "DUP     ");
    CHECK(ibmi_store_h_write(h, rec, 20u, NULL) == IBMI_STORE_DUPLICATE_KEY,
          "duplicate key should fail");

    /* Hot-path zero-allocation check across rewind/read/setgt_high/readp/
     * setll/reade/setgt/readpe/chain/unlock. */
    allocs_before = g_alloc_calls;

    CHECK(ibmi_store_h_rewind(h) == IBMI_STORE_OK, "rewind failed");
    CHECK(ibmi_store_h_read(h, out, sizeof(out), &ord) == IBMI_STORE_OK,
          "read 1 failed");
    ebcdic_to_ascii(out + 12, 8u, asc, sizeof(asc));
    CHECK(strncmp(asc, "FIRST", 5u) == 0, "read 1 note='%s'", asc);

    CHECK(ibmi_store_h_setgt_high(h) == IBMI_STORE_OK, "setgt_high failed");
    CHECK(ibmi_store_h_readp(h, out, sizeof(out), &ord) == IBMI_STORE_OK,
          "readp failed");
    ebcdic_to_ascii(out + 12, 8u, asc, sizeof(asc));
    CHECK(strncmp(asc, "THIRD", 5u) == 0, "readp note='%s'", asc);

    /* Partial key SETLL + READE on CODE="A001". */
    ascii_to_ebcdic("A001", key, 4u);
    CHECK(ibmi_store_h_setll(h, key, 4u) == IBMI_STORE_OK, "setll failed");
    CHECK(ibmi_store_h_reade(h, key, 4u, out, sizeof(out), &ord)
              == IBMI_STORE_OK,
          "reade 1 failed");
    CHECK(read_be32(out + 4) == 10u, "reade 1 seq mismatch");
    CHECK(ibmi_store_h_reade(h, key, 4u, out, sizeof(out), &ord)
              == IBMI_STORE_OK,
          "reade 2 failed");
    CHECK(read_be32(out + 4) == 20u, "reade 2 seq mismatch");
    CHECK(ibmi_store_h_reade(h, key, 4u, out, sizeof(out), &ord)
              == IBMI_STORE_EOF,
          "reade 3 should be EOF");

    /* Partial key SETGT + READPE on CODE="A001". */
    CHECK(ibmi_store_h_setgt(h, key, 4u) == IBMI_STORE_OK, "setgt failed");
    CHECK(ibmi_store_h_readpe(h, key, 4u, out, sizeof(out), &ord)
              == IBMI_STORE_OK,
          "readpe 1 failed");
    CHECK(read_be32(out + 4) == 20u, "readpe 1 seq mismatch");

    /* Exact CHAIN + UNLOCK. */
    write_be32(key + 4, 20u);
    CHECK(ibmi_store_h_chain(h, key, 8u, out, sizeof(out), &ord)
              == IBMI_STORE_OK,
          "chain failed");
    CHECK(ibmi_store_h_unlock(h) == IBMI_STORE_OK, "unlock failed");

    allocs_after = g_alloc_calls;
    CHECK(allocs_after == allocs_before,
          "local hot-path allocated %zu times (expected 0)",
          allocs_after - allocs_before);

    /* UPDATE + DELETE_REC + reopen persistence check. */
    CHECK(ibmi_store_h_chain(h, key, 8u, out, sizeof(out), &ord)
              == IBMI_STORE_OK,
          "chain for update failed");
    ascii_to_ebcdic("UPDATED ", out + 12, 8u);
    CHECK(ibmi_store_h_update(h, out, 20u) == IBMI_STORE_OK, "update failed");

    ascii_to_ebcdic("B001", key, 4u);
    write_be32(key + 4, 5u);
    CHECK(ibmi_store_h_chain(h, key, 8u, out, sizeof(out), &ord)
              == IBMI_STORE_OK,
          "chain for delete failed");
    CHECK(ibmi_store_h_delete_rec(h) == IBMI_STORE_OK, "delete_rec failed");
    CHECK(ibmi_store_h_chain(h, key, 8u, out, sizeof(out), NULL)
              == IBMI_STORE_NOT_FOUND,
          "deleted record still found");
    CHECK(ibmi_store_h_close(h) == IBMI_STORE_OK, "close local handle failed");
    h = NULL;

    /* Reopen via ibmi_store_wrap_local to verify persistence + wrapper. */
    {
        IbmiStore *raw = NULL;
        CHECK(ibmi_store_open(store_dir, IBMI_STORE_INPUT, &raw,
                              err, sizeof(err)) == IBMI_STORE_OK,
              "reopen raw store failed: %s", err);
        CHECK(ibmi_store_wrap_local(raw, 1, &h, err, sizeof(err))
                  == IBMI_STORE_OK,
              "wrap_local failed: %s", err);
        ascii_to_ebcdic("A001", key, 4u);
        write_be32(key + 4, 20u);
        CHECK(ibmi_store_h_chain(h, key, 8u, out, sizeof(out), NULL)
                  == IBMI_STORE_OK,
              "reopened chain failed");
        ebcdic_to_ascii(out + 12, 8u, asc, sizeof(asc));
        CHECK(strncmp(asc, "UPDATED", 7u) == 0, "persisted note='%s'", asc);
        CHECK(ibmi_store_h_close(h) == IBMI_STORE_OK, "close wrapped failed");
        h = NULL;
    }

    /* ---- Part B: PostgreSQL Backend Pure Contracts & Error Handling ---- */
    {
        char hex1[128], hex2[128], hex3[128];
        size_t hlen1 = 0, hlen2 = 0, hlen3 = 0;
        uint8_t r1[20], r2[20], r3[20];
        char json_buf[4096], sql_buf[4096];

        /* ASC key ordering: negative BIN < 0 < positive BIN. */
        make_ledger_rec(r1, "A001", -10, 0, "NEG");
        make_ledger_rec(r2, "A001", 0, 0, "ZERO");
        make_ledger_rec(r3, "A001", 42, 0, "POS");
        CHECK(ibmi_pg_encode_record_key_hex(&lay, r1, 20u, hex1, sizeof(hex1),
                                            &hlen1) == 0,
              "encode_record_key_hex r1");
        CHECK(ibmi_pg_encode_record_key_hex(&lay, r2, 20u, hex2, sizeof(hex2),
                                            &hlen2) == 0,
              "encode_record_key_hex r2");
        CHECK(ibmi_pg_encode_record_key_hex(&lay, r3, 20u, hex3, sizeof(hex3),
                                            &hlen3) == 0,
              "encode_record_key_hex r3");
        CHECK(hlen1 == 16u && strcmp(hex1, hex2) < 0 && strcmp(hex2, hex3) < 0,
              "ASC key_hex order broken: %s vs %s vs %s", hex1, hex2, hex3);

        /* DESC key ordering on SEQ reverses the order! */
        build_test_layout(&lay_desc, 1, 0);
        CHECK(ibmi_pg_encode_record_key_hex(&lay_desc, r1, 20u, hex1,
                                            sizeof(hex1), NULL) == 0
                  && ibmi_pg_encode_record_key_hex(&lay_desc, r3, 20u, hex3,
                                                   sizeof(hex3), NULL) == 0,
              "encode DESC key_hex failed");
        CHECK(strcmp(hex3, hex1) < 0,
              "DESC key_hex order broken: %s vs %s", hex3, hex1);

        /* Packed decimal key ordering (negative < positive). */
        {
            IbmiStoreLayout play;
            uint8_t pk_neg[4], pk_pos[4];
            memset(&play, 0, sizeof(play));
            snprintf(play.name, sizeof(play.name), "PKTEST");
            play.record_length = 4u;
            play.field_count = 1u;
            snprintf(play.fields[0].name, sizeof(play.fields[0].name), "VAL");
            play.fields[0].type = IBMI_FIELD_PACKED;
            play.fields[0].digits = 7u;
            play.fields[0].decimals = 2u;
            play.fields[0].length = 4u;
            play.fields[0].offset = 0u;
            play.key_count = 1u;
            play.keys[0].field_index = 0u;
            CHECK(ibmi_dec_packed_encode_i64(-12345, 7u, pk_neg, 4u) == 0
                      && ibmi_dec_packed_encode_i64(12345, 7u, pk_pos, 4u) == 0,
                  "packed encode failed");
            CHECK(ibmi_pg_encode_key_hex(&play, pk_neg, 4u, hex1, sizeof(hex1),
                                         NULL) == 0
                      && ibmi_pg_encode_key_hex(&play, pk_pos, 4u, hex2,
                                                sizeof(hex2), NULL) == 0,
                  "packed key_hex failed");
            CHECK(strcmp(hex1, hex2) < 0,
                  "packed key_hex negative must sort < positive: %s vs %s",
                  hex1, hex2);
        }

        /* Layout JSON round-trip. */
        CHECK(ibmi_pg_layout_to_json(&lay, json_buf, sizeof(json_buf)) == 0,
              "layout_to_json failed");
        CHECK(ibmi_pg_layout_from_json(json_buf, &lay_rt, err, sizeof(err))
                  == 0,
              "layout_from_json failed: %s", err);
        CHECK(strcmp(lay_rt.name, lay.name) == 0
                  && lay_rt.record_length == lay.record_length
                  && lay_rt.unique == lay.unique
                  && lay_rt.field_count == lay.field_count
                  && lay_rt.key_count == lay.key_count
                  && strcmp(lay_rt.fields[2].name, "AMT") == 0
                  && lay_rt.fields[2].decimals == 2u,
              "layout JSON round-trip mismatch");

        /* SQL DDL builder & SQL-injection guard. */
        CHECK(ibmi_pg_build_create_sql("COMPANY", "LEDGER", &lay,
                                       sql_buf, sizeof(sql_buf)) == 0,
              "build_create_sql failed");
        CHECK(strstr(sql_buf, "CREATE SCHEMA IF NOT EXISTS \"company\"") != NULL
                  && strstr(sql_buf, "\"company\".\"_ibmi_meta\"") != NULL
                  && strstr(sql_buf, "\"company\".\"ledger\"") != NULL
                  && strstr(sql_buf, "rrn BIGSERIAL PRIMARY KEY") != NULL
                  && strstr(sql_buf, "raw_rec") == NULL
                  && strstr(sql_buf, "key_hex") == NULL
                  && strstr(sql_buf, "UNIQUE INDEX") != NULL
                  && strstr(sql_buf, "COLLATE \"C\"") != NULL,
              "DDL missing expected canonical clauses: %s", sql_buf);
        CHECK(ibmi_pg_build_create_sql("bad;drop", "ledger", &lay,
                                       sql_buf, sizeof(sql_buf)) != 0,
              "SQL injection identifier was not rejected");

        /* Graceful unavailable-libpq / bad-conninfo handling (zero leaks). */
        {
            int avail = ibmi_pg_available();
            IbmiPgClient *pg = NULL;
            CHECK(avail == 0 || avail == 1, "ibmi_pg_available invalid");
            err[0] = '\0';
            CHECK(ibmi_pg_connect(
                      "host=127.0.0.1 port=1 connect_timeout=1 dbname=no_such_db",
                      &pg, err, sizeof(err)) == -1,
                  "bad conninfo unexpectedly succeeded");
            CHECK(pg == NULL && err[0] != '\0',
                  "failed connect must leave pg=NULL and populate err");
            ibmi_pg_disconnect(NULL);
            CHECK(ibmi_store_open_pg_handle(NULL, "company", "ledger",
                                            IBMI_STORE_INPUT, &h,
                                            err, sizeof(err))
                      != IBMI_STORE_OK,
                  "open_pg_handle(NULL) must fail closed");
            printf("  pg_contract: libpq_available=%d bad_conninfo_err=\"%s\"\n",
                   avail, err);
        }
    }
    return 0;
}

/* ------------------------------------------------------------------ */
/* 3. Real Linux-compiled .so interop test                            */
/* ------------------------------------------------------------------ */

static int test_native_so_interop(const char *repo_root, const char *tmp_root,
                                  const char *cc_bin)
{
    char lib_dir[512], src_path[544], so_path[544], inc_flag[544];
    char lib_spec[544], resolved[512], err[256];
    size_t stmts = 0, obj_count = 0;
    IbmiObjInfo objs[16];
    int found_so = 0;
    FILE *fp;
    int exit_code = -1;
    IbmiJob job;
    uint8_t key_eb[6];
    int64_t dec_out = 0;
    uint8_t usa_date_eb[10];
    char usa_date_asc[16], label_asc[16], msgid_asc[16];
    IbmiCallArg args[3];
    uint8_t msg_buf[128];
    int found = 0;
    size_t i;

    snprintf(lib_dir, sizeof(lib_dir), "%s/so_testlib", tmp_root);
    CHECK(mkdir(lib_dir, 0755) == 0, "mkdir so_testlib failed");

    CHECK(ibmi_sql_exec_script(
              lib_dir,
              "CREATE TABLE ACCTS (ID CHAR(6), BAL DEC(9,2), TAG CHAR(10), "
              "PRIMARY KEY (ID));"
              "INSERT INTO ACCTS VALUES ('ACC001', 100.25, 'INITIAL   ');",
              &stmts, err, sizeof(err)) == 0,
          "seed ACCTS failed: %s", err);

    snprintf(src_path, sizeof(src_path), "%s/demo_pgm.c", tmp_root);
    snprintf(so_path, sizeof(so_path), "%s/DEMO.pgm.so", lib_dir);
    fp = fopen(src_path, "w");
    CHECK(fp != NULL, "fopen demo_pgm.c failed");
    fprintf(fp,
        "#include \"ibmi_job.h\"\n"
        "#include \"ibmi_dec.h\"\n"
        "#include \"ibmi_dt.h\"\n"
        "#include \"ibmi_store_ops.h\"\n"
        "#include <string.h>\n"
        "\n"
        "int ibmi_pgm_main(IbmiJob *job, IbmiCallArg *args, size_t n_args,\n"
        "                  char *err, size_t err_size)\n"
        "{\n"
        "    IbmiStoreHandle *h = NULL;\n"
        "    uint8_t rec[32];\n"
        "    int64_t bal_cents = 0, next_cents = 0;\n"
        "    IbmiDec128 d_bal, d_bonus, d_sum, d_mult, d_prod;\n"
        "    uint8_t iso_in[10] = {0xF2,0xF0,0xF2,0xF6,0x60,0xF0,0xF1,0x60,0xF1,0xF5};\n"
        "    uint8_t iso_plus[10];\n"
        "    IbmiDtFormat fmt_iso = {1, 3u, 10u, 0x60u};\n"
        "    IbmiDtFormat fmt_usa = {1, 1u, 10u, 0x61u};\n"
        "    uint32_t mkey = 0;\n"
        "    /* EBCDIC 'UPDATED_SO' */\n"
        "    static const uint8_t tag_eb[10] = {\n"
        "        0xE4,0xD7,0xC4,0xC1,0xE3,0xC5,0xC4,0x6D,0xE2,0xD6\n"
        "    };\n"
        "    if (job == NULL || n_args < 3u) return -1;\n"
        "    h = ibmi_job_find_open_file(job, \"ACCTS\");\n"
        "    if (h == NULL) {\n"
        "        if (ibmi_job_open_file(job, NULL, \"ACCTS\", IBMI_STORE_UPDATE,\n"
        "                               &h, err, err_size) != 0) return -1;\n"
        "    }\n"
        "    if (ibmi_store_h_chain(h, (const uint8_t *)args[0].ptr,\n"
        "                           args[0].size, rec, sizeof(rec), NULL)\n"
        "            != IBMI_STORE_OK) return -2;\n"
        "    if (ibmi_dec_packed_decode_i64(rec + 6, 5u, 9u, &bal_cents) != 0)\n"
        "        return -3;\n"
        "    ibmi_dec128_from_i64(bal_cents, &d_bal);\n"
        "    ibmi_dec128_from_i64(2500, &d_bonus);\n"
        "    if (ibmi_dec128_arith(IBMI_DEC_OP_ADD, d_bal, d_bonus, &d_sum)\n"
        "            != IBMI_DEC_OK) return -4;\n"
        "    ibmi_dec128_from_i64(2, &d_mult);\n"
        "    if (ibmi_dec128_arith(IBMI_DEC_OP_MUL, d_sum, d_mult, &d_prod)\n"
        "            != IBMI_DEC_OK) return -5;\n"
        "    if (ibmi_dec128_to_i64(d_prod, &next_cents) != IBMI_DEC_OK)\n"
        "        return -6;\n"
        "    if (ibmi_dec_packed_encode_i64(next_cents, 9u, rec + 6, 5u) != 0)\n"
        "        return -7;\n"
        "    memcpy(rec + 11, tag_eb, 10u);\n"
        "    if (ibmi_store_h_update(h, rec, 21u) != IBMI_STORE_OK) return -8;\n"
        "    if (ibmi_dt_add_iso10(iso_in, IBMI_DT_UNIT_DAYS, 30, iso_plus,\n"
        "                          err, err_size) != 0) return -9;\n"
        "    if (ibmi_dt_convert(&fmt_iso, iso_plus, &fmt_usa,\n"
        "                        (uint8_t *)args[2].ptr, err, err_size) != 0)\n"
        "        return -10;\n"
        "    *(int64_t *)args[1].ptr = next_cents;\n"
        "    if (ibmi_msgq_send(&job->msgq, \"USR0001\", \"QCPFMSG\", \"*LIBL\",\n"
        "                       \"*INFO\", \"*\", 0,\n"
        "                       (const uint8_t *)\"DEMO_SO_OK\", 10u,\n"
        "                       &mkey) != 0) return -11;\n"
        "    return 0;\n"
        "}\n");
    fclose(fp);

    snprintf(inc_flag, sizeof(inc_flag), "-I%s/c/include", repo_root);
    {
        char *argv[] = {
            (char *)cc_bin, "-O2", "-std=c11", "-Wall", "-Wextra", "-Werror",
            "-shared", "-fPIC", inc_flag, "-D_POSIX_C_SOURCE=200809L",
            "-o", so_path, src_path, NULL
        };
        CHECK(run_execvp_quiet(argv, &exit_code) == 0 && exit_code == 0,
              "compile DEMO.pgm.so failed (rc=%d)", exit_code);
    }

    /* WRKOBJ must recognize DEMO.pgm.so as IBMI_OBJ_PGM_SO (*PGM(SO)). */
    CHECK(ibmi_lib_list_objects(lib_dir, objs, 16u, &obj_count,
                                err, sizeof(err)) == 0,
          "list_objects failed: %s", err);
    for (i = 0; i < obj_count && i < 16u; i++) {
        if (strcmp(objs[i].name, "DEMO") == 0
                && objs[i].kind == IBMI_OBJ_PGM_SO) {
            found_so = 1;
        }
    }
    CHECK(found_so == 1, "DEMO.pgm.so not listed as IBMI_OBJ_PGM_SO");

    ibmi_job_init(&job);
    snprintf(lib_spec, sizeof(lib_spec), "TESTLIB=%s", lib_dir);
    CHECK(ibmi_job_add_lib(&job, lib_spec, err, sizeof(err)) == 0,
          "job_add_lib failed: %s", err);
    CHECK(ibmi_job_resolve_native(&job, "TESTLIB", "DEMO", resolved,
                                  sizeof(resolved), err, sizeof(err)) == 0,
          "resolve_native DEMO failed: %s", err);

    ascii_to_ebcdic("ACC001", key_eb, 6u);
    memset(usa_date_eb, 0, sizeof(usa_date_eb));
    args[0].ptr = key_eb;
    args[0].size = 6u;
    args[0].flags = IBMI_ARG_IN;
    args[1].ptr = &dec_out;
    args[1].size = sizeof(dec_out);
    args[1].flags = IBMI_ARG_OUT;
    args[2].ptr = usa_date_eb;
    args[2].size = sizeof(usa_date_eb);
    args[2].flags = IBMI_ARG_OUT;

    /* Call 1: (10025 + 2500) * 2 = 25050 cents; 2026-01-15 + 30d = 02/14/2026 */
    CHECK(ibmi_job_call_native(&job, "TESTLIB", "DEMO", args, 3u,
                               err, sizeof(err)) == 0,
          "call_native #1 failed: %s", err);
    CHECK(dec_out == 25050, "call #1 dec_out=%" PRId64 " != 25050", dec_out);
    ebcdic_to_ascii(usa_date_eb, 10u, usa_date_asc, sizeof(usa_date_asc));
    CHECK(strcmp(usa_date_asc, "02/14/2026") == 0,
          "call #1 usa_date='%s' != 02/14/2026", usa_date_asc);

    /* Call 2 (cached dlopen handle): (25050 + 2500) * 2 = 55100 cents */
    CHECK(ibmi_job_call_native(&job, "TESTLIB", "DEMO", args, 3u,
                               err, sizeof(err)) == 0,
          "call_native #2 failed: %s", err);
    CHECK(dec_out == 55100, "call #2 dec_out=%" PRId64 " != 55100", dec_out);
    CHECK(job.loaded_so_count == 1u, "expected 1 cached .so handle");

    /* Verify job message sent by DEMO.pgm.so. */
    CHECK(ibmi_msgq_receive(&job.msgq, IBMI_MSG_FMT_RCVM0100,
                            IBMI_MSG_TYPE_FIRST, 0, IBMI_MSG_ACT_REMOVE,
                            msg_buf, sizeof(msg_buf), &found) == 0
              && found == 1,
          "missing message from DEMO.pgm.so");
    ebcdic_to_ascii(msg_buf + 12, 7u, msgid_asc, sizeof(msgid_asc));
    CHECK(strcmp(msgid_asc, "USR0001") == 0
              && read_be32(msg_buf + 40) == 10u
              && memcmp(msg_buf + 48, "DEMO_SO_OK", 10u) == 0,
          "DEMO.pgm.so message mismatch: id='%s'", msgid_asc);

    ibmi_job_free(&job);

    /* Reopen ACCTS from disk and confirm persisted mutation. */
    {
        char accts_dir[544];
        IbmiStoreHandle *h = NULL;
        uint8_t rec[32];
        int64_t bal = 0;
        snprintf(accts_dir, sizeof(accts_dir), "%s/ACCTS", lib_dir);
        CHECK(ibmi_store_open_local_handle(accts_dir, IBMI_STORE_INPUT, &h,
                                           err, sizeof(err)) == IBMI_STORE_OK,
              "reopen ACCTS failed: %s", err);
        CHECK(ibmi_store_h_chain(h, key_eb, 6u, rec, sizeof(rec), NULL)
                  == IBMI_STORE_OK,
              "reopen chain ACC001 failed");
        CHECK(ibmi_dec_packed_decode_i64(rec + 6, 5u, 9u, &bal) == 0
                  && bal == 55100,
              "persisted balance=%" PRId64 " != 55100", bal);
        ebcdic_to_ascii(rec + 11, 10u, label_asc, sizeof(label_asc));
        CHECK(strcmp(label_asc, "UPDATED_SO") == 0,
              "persisted tag='%s' != UPDATED_SO", label_asc);
        (void)ibmi_store_h_close(h);
    }
    return 0;
}

/* ------------------------------------------------------------------ */
/* 4. Headless NDJSON 5250 automation (ppcrun --dspf-headless & termd)*/
/* ------------------------------------------------------------------ */

static int json_screen_has_field(const Json *screen, const char *name,
                                 int want_rrn)
{
    const Json *fields = json_object_get(screen, "fields");
    size_t i, n;
    if (fields == NULL || json_type(fields) != JSON_ARRAY) {
        return 0;
    }
    n = json_array_size(fields);
    for (i = 0; i < n; i++) {
        const Json *f = json_array_get(fields, i);
        const char *fname = json_object_string(f, "name", "");
        int64_t rrn = json_object_number(f, "sfl_rrn", -1);
        if (strcmp(fname, name) == 0
                && (want_rrn < 0 || rrn == (int64_t)want_rrn)) {
            return 1;
        }
    }
    return 0;
}

static int json_screen_has_key(const Json *screen, const char *key_name)
{
    const Json *keys = json_object_get(screen, "keys");
    size_t i, n;
    if (keys == NULL || json_type(keys) != JSON_ARRAY) {
        return 0;
    }
    n = json_array_size(keys);
    for (i = 0; i < n; i++) {
        const Json *k = json_array_get(keys, i);
        const Json *active = json_object_get(k, "active");
        if (strcmp(json_object_string(k, "name", ""), key_name) == 0
                && active != NULL && json_bool(active)) {
            return 1;
        }
    }
    return 0;
}

static int json_screen_contains_text(const Json *screen, const char *needle)
{
    const Json *lines = json_object_get(screen, "lines");
    size_t i, n;
    if (lines == NULL || json_type(lines) != JSON_ARRAY) {
        return 0;
    }
    n = json_array_size(lines);
    for (i = 0; i < n; i++) {
        const char *line = json_string(json_array_get(lines, i));
        if (line != NULL && strstr(line, needle) != NULL) {
            return 1;
        }
    }
    return 0;
}

static int spawn_piped_child(char *const argv[], pid_t *pid_out,
                             int *to_child_fd, int *from_child_fd)
{
    int in_pipe[2], out_pipe[2];
    pid_t pid;
    if (pipe(in_pipe) != 0) {
        return -1;
    }
    if (pipe(out_pipe) != 0) {
        close(in_pipe[0]);
        close(in_pipe[1]);
        return -1;
    }
    pid = fork();
    if (pid < 0) {
        close(in_pipe[0]);
        close(in_pipe[1]);
        close(out_pipe[0]);
        close(out_pipe[1]);
        return -1;
    }
    if (pid == 0) {
        close(in_pipe[1]);
        close(out_pipe[0]);
        (void)dup2(in_pipe[0], STDIN_FILENO);
        (void)dup2(out_pipe[1], STDOUT_FILENO);
        close(in_pipe[0]);
        close(out_pipe[1]);
        execv(argv[0], argv);
        _exit(127);
    }
    close(in_pipe[0]);
    close(out_pipe[1]);
    *pid_out = pid;
    *to_child_fd = in_pipe[1];
    *from_child_fd = out_pipe[0];
    return 0;
}

static int wait_child_clean(pid_t pid, int to_fd, int from_fd, int *rc_out)
{
    int status = 0;
    if (to_fd >= 0) close(to_fd);
    if (from_fd >= 0) close(from_fd);
    while (waitpid(pid, &status, 0) < 0) {
        if (errno != EINTR) {
            return -1;
        }
    }
    if (!WIFEXITED(status)) {
        return -1;
    }
    if (rc_out != NULL) {
        *rc_out = WEXITSTATUS(status);
    }
    return 0;
}

static Json *read_next_ndjson(int fd, char *line_buf, size_t line_cap,
                              char *err, size_t err_size)
{
    ssize_t n = fd_read_line(fd, line_buf, line_cap);
    if (n <= 0) {
        snprintf(err, err_size, "EOF/error reading NDJSON line (n=%zd)", n);
        return NULL;
    }
    return json_parse(line_buf, (size_t)n, err, err_size);
}

static int test_headless_ndjson_dspf(const char *repo_root,
                                     const char *ppcrun_bin,
                                     const char *ibmitermd_bin,
                                     const char *tmp_root)
{
    char csys_savf[512], csys_dir[512], inv_savf[512], err[256];
    char line[65536];
    IbmiRestoreReport rep;
    uint64_t emp_before = 0, emp_after = 0;

    /* ---- (A) COMPANY_SYS: DEPTS -> NEWEMP -> EMPLOYEES over pipes ---- */
    snprintf(csys_savf, sizeof(csys_savf),
             "%s/objects/company_system/COMPANY_SYS.savf", repo_root);
    snprintf(csys_dir, sizeof(csys_dir), "%s/csys_headless", tmp_root);
    CHECK(ibmi_lib_restore_savf(csys_savf, csys_dir, &rep,
                                err, sizeof(err)) == 0,
          "restore COMPANY_SYS failed: %s", err);

    {
        char emp_dir[544];
        IbmiStoreHandle *h = NULL;
        snprintf(emp_dir, sizeof(emp_dir), "%s/EMPLOYEE", csys_dir);
        CHECK(ibmi_store_open_local_handle(emp_dir, IBMI_STORE_INPUT, &h,
                                           err, sizeof(err)) == IBMI_STORE_OK,
              "open EMPLOYEE before failed: %s", err);
        emp_before = ibmi_store_h_record_count(h);
        (void)ibmi_store_h_close(h);
        CHECK(emp_before > 0u, "expected seeded EMPLOYEE rows");
    }

    {
        pid_t pid = -1;
        int to_fd = -1, from_fd = -1, rc = -1;
        Json *msg = NULL;
        const Json *oia = NULL;
        char *argv[] = {
            (char *)ppcrun_bin, "--lib", csys_dir,
            "--pgm", "DEPTS", "--dspf-headless", NULL
        };

        CHECK(spawn_piped_child(argv, &pid, &to_fd, &from_fd) == 0,
              "spawn ppcrun DEPTS failed");

        /* Screen 1: DEPTS SFLCTL */
        msg = read_next_ndjson(from_fd, line, sizeof(line), err, sizeof(err));
        CHECK(msg != NULL, "DEPTS screen 1 parse failed: %s", err);
        CHECK(strcmp(json_object_string(msg, "schema", ""),
                     IBMI_TERM_NDJSON_SCHEMA) == 0
                  && strcmp(json_object_string(msg, "type", ""), "screen") == 0
                  && strcmp(json_object_string(msg, "format", ""),
                            "SFLCTL") == 0
                  && json_object_number(msg, "rows", 0) == 24
                  && json_object_number(msg, "cols", 0) == 80,
              "DEPTS screen 1 metadata mismatch");
        oia = json_object_get(msg, "oia");
        CHECK(oia != NULL
                  && strcmp(json_object_string(oia, "status", ""),
                            "INPUT_READY") == 0,
              "DEPTS screen 1 OIA mismatch");
        CHECK(json_screen_has_field(msg, "XSEL", 1),
              "DEPTS screen 1 missing subfile field XSEL rrn=1");
        CHECK(json_screen_has_key(msg, "F3"),
              "DEPTS screen 1 missing active F3 key");
        json_free(msg);

        /* Test {"type":"snapshot"} re-emits without advancing. */
        {
            const char *cmd = "{\"type\":\"snapshot\"}\n";
            CHECK(fd_write_all(to_fd, cmd, strlen(cmd)) == 0,
                  "write snapshot failed");
            msg = read_next_ndjson(from_fd, line, sizeof(line),
                                   err, sizeof(err));
            CHECK(msg != NULL
                      && strcmp(json_object_string(msg, "type", ""),
                                "screen") == 0
                      && strcmp(json_object_string(msg, "format", ""),
                                "SFLCTL") == 0,
                  "snapshot re-emit failed");
            json_free(msg);
        }

        /* Option 8 on dept RRN 1 -> launches NEWEMP! */
        {
            const char *cmd =
                "{\"type\":\"input\",\"aid\":\"Enter\","
                "\"sfl\":[{\"rrn\":1,\"fields\":{\"XSEL\":\"8\"}}]}\n";
            CHECK(fd_write_all(to_fd, cmd, strlen(cmd)) == 0,
                  "write opt 8 failed");
        }

        /* Screen 2: NEWEMP DETAIL */
        msg = read_next_ndjson(from_fd, line, sizeof(line), err, sizeof(err));
        CHECK(msg != NULL, "NEWEMP screen parse failed: %s", err);
        CHECK(strcmp(json_object_string(msg, "type", ""), "screen") == 0
                  && strcmp(json_object_string(msg, "format", ""),
                            "DETAIL") == 0
                  && json_screen_has_field(msg, "XFIRST", 0)
                  && json_screen_has_field(msg, "XLAST", 0)
                  && json_screen_has_field(msg, "XSAL", 0),
              "NEWEMP DETAIL screen mismatch");
        json_free(msg);

        /* Submit new employee ADA LOVELACE -> inserts into EMPLOYEE. */
        {
            const char *cmd =
                "{\"type\":\"input\",\"aid\":\"Enter\",\"fields\":{"
                "\"XFIRST\":\"ADA\",\"XINIT\":\"L\",\"XLAST\":\"LOVELACE\","
                "\"XJOB\":\"ENGINEER\",\"XSAL\":\"95000.50\",\"XTEL\":\"4321\""
                "}}\n";
            CHECK(fd_write_all(to_fd, cmd, strlen(cmd)) == 0,
                  "write NEWEMP fields failed");
        }

        /* Screen 3: back in DEPTS SFLCTL -> select option 5 -> EMPLOYEES. */
        msg = read_next_ndjson(from_fd, line, sizeof(line), err, sizeof(err));
        CHECK(msg != NULL
                  && strcmp(json_object_string(msg, "type", ""), "screen") == 0
                  && strcmp(json_object_string(msg, "format", ""),
                            "SFLCTL") == 0,
              "DEPTS return screen mismatch");
        json_free(msg);
        {
            const char *cmd =
                "{\"type\":\"input\",\"aid\":\"Enter\","
                "\"sfl\":[{\"rrn\":1,\"fields\":{\"XSEL\":\"5\"}}]}\n";
            CHECK(fd_write_all(to_fd, cmd, strlen(cmd)) == 0,
                  "write opt 5 failed");
        }

        /* Screen 4: EMPLOYEES SFLCTL — must display newly inserted LOVELACE! */
        msg = read_next_ndjson(from_fd, line, sizeof(line), err, sizeof(err));
        CHECK(msg != NULL
                  && strcmp(json_object_string(msg, "type", ""), "screen") == 0
                  && strcmp(json_object_string(msg, "format", ""),
                            "SFLCTL") == 0,
              "EMPLOYEES screen 1 mismatch");
        CHECK(json_screen_contains_text(msg, "LOVELACE"),
              "EMPLOYEES screen missing newly inserted LOVELACE");
        json_free(msg);

        /* Select RRN 2 with 5=DSPLY (invokes *SRVPGM EMPDET). */
        {
            const char *cmd =
                "{\"type\":\"input\",\"aid\":\"Enter\","
                "\"sfl\":[{\"rrn\":2,\"fields\":{\"XSEL\":\"5\"}}]}\n";
            CHECK(fd_write_all(to_fd, cmd, strlen(cmd)) == 0,
                  "write EMPLOYEES opt 5 failed");
        }

        /* Screen 5: EMPLOYEES SFLCTL again -> press F12 to return to DEPTS. */
        msg = read_next_ndjson(from_fd, line, sizeof(line), err, sizeof(err));
        CHECK(msg != NULL
                  && strcmp(json_object_string(msg, "type", ""), "screen") == 0,
              "EMPLOYEES screen 2 mismatch");
        json_free(msg);
        {
            const char *cmd = "{\"type\":\"input\",\"aid\":\"F12\"}\n";
            CHECK(fd_write_all(to_fd, cmd, strlen(cmd)) == 0,
                  "write EMPLOYEES F12 failed");
        }

        /* Screen 6: DEPTS SFLCTL -> press F3 to exit cleanly. */
        msg = read_next_ndjson(from_fd, line, sizeof(line), err, sizeof(err));
        CHECK(msg != NULL
                  && strcmp(json_object_string(msg, "type", ""), "screen") == 0
                  && strcmp(json_object_string(msg, "format", ""),
                            "SFLCTL") == 0,
              "DEPTS final screen mismatch");
        json_free(msg);
        {
            const char *cmd = "{\"type\":\"input\",\"aid\":\"F3\"}\n";
            CHECK(fd_write_all(to_fd, cmd, strlen(cmd)) == 0,
                  "write DEPTS F3 failed");
        }

        /* Expect clean NDJSON exit event. */
        msg = read_next_ndjson(from_fd, line, sizeof(line), err, sizeof(err));
        CHECK(msg != NULL
                  && strcmp(json_object_string(msg, "type", ""), "exit") == 0
                  && json_object_number(msg, "status", -1) == 0,
              "DEPTS NDJSON exit event mismatch: %s", line);
        json_free(msg);

        CHECK(wait_child_clean(pid, to_fd, from_fd, &rc) == 0 && rc == 0,
              "ppcrun DEPTS exited rc=%d", rc);
    }

    /* Verify persisted EMPLOYEE row on disk after ppcrun exited. */
    {
        char emp_dir[544];
        IbmiStoreHandle *h = NULL;
        uint8_t rec[256];
        char asc[256];
        int saw_lovelace = 0;
        snprintf(emp_dir, sizeof(emp_dir), "%s/EMPLOYEE", csys_dir);
        CHECK(ibmi_store_open_local_handle(emp_dir, IBMI_STORE_INPUT, &h,
                                           err, sizeof(err)) == IBMI_STORE_OK,
              "open EMPLOYEE after failed: %s", err);
        emp_after = ibmi_store_h_record_count(h);
        CHECK(emp_after == emp_before + 1u,
              "EMPLOYEE count before=%" PRIu64 " after=%" PRIu64,
              emp_before, emp_after);
        CHECK(ibmi_store_h_rewind(h) == IBMI_STORE_OK, "rewind EMPLOYEE");
        while (ibmi_store_h_read(h, rec, sizeof(rec), NULL) == IBMI_STORE_OK) {
            size_t rlen = ibmi_store_h_layout(h)->record_length;
            ebcdic_to_ascii(rec, rlen, asc, sizeof(asc));
            if (strstr(asc, "LOVELACE") != NULL && strstr(asc, "ADA") != NULL) {
                saw_lovelace = 1;
                break;
            }
        }
        (void)ibmi_store_h_close(h);
        CHECK(saw_lovelace == 1,
              "ADA LOVELACE row did not persist in EMPLOYEE table");
    }

    /* ---- (B) INVOICE: ITMINQR over pipes ---- */
    snprintf(inv_savf, sizeof(inv_savf),
             "%s/objects/invoice/INVOICE.savf", repo_root);
    {
        pid_t pid = -1;
        int to_fd = -1, from_fd = -1, rc = -1;
        Json *msg = NULL;
        char *argv[] = {
            (char *)ppcrun_bin, "--lib", inv_savf,
            "--pgm", "ITMINQR", "--dspf-headless", NULL
        };

        CHECK(spawn_piped_child(argv, &pid, &to_fd, &from_fd) == 0,
              "spawn ppcrun ITMINQR failed");

        msg = read_next_ndjson(from_fd, line, sizeof(line), err, sizeof(err));
        CHECK(msg != NULL, "ITMINQR screen parse failed: %s", err);
        CHECK(strcmp(json_object_string(msg, "type", ""), "screen") == 0
                  && strcmp(json_object_string(msg, "format", ""),
                            "ITMINQ1C") == 0
                  && json_object_number(msg, "rows", 0) == 24
                  && json_screen_has_key(msg, "F3"),
              "ITMINQR screen mismatch");
        json_free(msg);

        {
            const char *cmd = "{\"type\":\"input\",\"aid\":\"F3\"}\n";
            CHECK(fd_write_all(to_fd, cmd, strlen(cmd)) == 0,
                  "write ITMINQR F3 failed");
        }

        msg = read_next_ndjson(from_fd, line, sizeof(line), err, sizeof(err));
        CHECK(msg != NULL
                  && strcmp(json_object_string(msg, "type", ""), "exit") == 0
                  && json_object_number(msg, "status", -1) == 0,
              "ITMINQR exit mismatch: %s", line);
        json_free(msg);

        CHECK(wait_child_clean(pid, to_fd, from_fd, &rc) == 0 && rc == 0,
              "ppcrun ITMINQR exited rc=%d", rc);
    }

    /* ---- (C) ibmitermd --headless PUB400-style screen stack E2E test ---- */
    if (ibmitermd_bin != NULL && ibmitermd_bin[0] != '\0') {
        pid_t pid = -1;
        int to_fd = -1, from_fd = -1, rc = -1;
        Json *msg = NULL;
        const Json *oia = NULL;
        const Json *line_attrs = NULL;
        char lib_spec[544];
        snprintf(lib_spec, sizeof(lib_spec), "COMPANY=%s", csys_dir);
        {
            char *argv[] = {
                (char *)ibmitermd_bin, "--headless",
                "--lib", lib_spec, "--ppcrun", (char *)ppcrun_bin, NULL
            };
            CHECK(spawn_piped_child(argv, &pid, &to_fd, &from_fd) == 0,
                  "spawn ibmitermd failed");
        }

        /* 1. Initial screen must be MAIN with additive visual metadata. */
        msg = read_next_ndjson(from_fd, line, sizeof(line), err, sizeof(err));
        CHECK(msg != NULL
                  && strcmp(json_object_string(msg, "type", ""), "screen") == 0
                  && strcmp(json_object_string(msg, "format", ""), "MAIN") == 0,
              "ibmitermd initial MAIN screen mismatch");
        oia = json_object_get(msg, "oia");
        line_attrs = json_object_get(msg, "line_attrs");
        CHECK(oia != NULL
                  && strcmp(json_object_string(oia, "system", ""),
                            "LINUXIBMI") == 0,
              "ibmitermd MAIN missing oia.system=LINUXIBMI");
        CHECK(line_attrs != NULL && json_type(line_attrs) == JSON_ARRAY
                  && json_array_size(line_attrs) == 24u,
              "ibmitermd MAIN missing 24-element line_attrs");
        json_free(msg);

        /* 2. F3 on MAIN must stay on MAIN (NEVER disconnect!) and hint SIGNOFF. */
        {
            const char *cmd = "{\"type\":\"input\",\"aid\":\"F3\"}\n";
            CHECK(fd_write_all(to_fd, cmd, strlen(cmd)) == 0,
                  "write F3 on MAIN failed");
        }
        msg = read_next_ndjson(from_fd, line, sizeof(line), err, sizeof(err));
        CHECK(msg != NULL
                  && strcmp(json_object_string(msg, "type", ""), "screen") == 0
                  && strcmp(json_object_string(msg, "format", ""), "MAIN") == 0
                  && json_screen_contains_text(msg, "SIGNOFF"),
              "F3 on MAIN must stay on MAIN with SIGNOFF message");
        json_free(msg);

        /* 3. WRKLIBPDM -> opt 12 -> WRKOBJPDM -> opt 5 -> DSPOBJ -> F3 -> F3. */
        {
            const char *cmd =
                "{\"type\":\"input\",\"aid\":\"Enter\","
                "\"fields\":{\"CMD\":\"WRKLIBPDM\"}}\n";
            CHECK(fd_write_all(to_fd, cmd, strlen(cmd)) == 0,
                  "write WRKLIBPDM failed");
        }
        msg = read_next_ndjson(from_fd, line, sizeof(line), err, sizeof(err));
        CHECK(msg != NULL
                  && strcmp(json_object_string(msg, "format", ""),
                            "WRKLIBPDM") == 0
                  && json_screen_contains_text(msg, "COMPANY"),
              "WRKLIBPDM screen mismatch or missing COMPANY");
        json_free(msg);

        /* Option 12 on RRN 1 (COMPANY) -> WRKOBJPDM. */
        {
            const char *cmd =
                "{\"type\":\"input\",\"aid\":\"Enter\","
                "\"sfl\":[{\"rrn\":1,\"fields\":{\"OPT\":\"12\"}}]}\n";
            CHECK(fd_write_all(to_fd, cmd, strlen(cmd)) == 0,
                  "write WRKLIBPDM opt 12 failed");
        }
        msg = read_next_ndjson(from_fd, line, sizeof(line), err, sizeof(err));
        CHECK(msg != NULL
                  && strcmp(json_object_string(msg, "format", ""),
                            "WRKOBJPDM") == 0
                  && json_screen_contains_text(msg, "EMPLOYEE"),
              "WRKOBJPDM screen mismatch or missing EMPLOYEE");
        json_free(msg);

        /* Option 5 on RRN 1 -> DSPOBJ object viewer. */
        {
            const char *cmd =
                "{\"type\":\"input\",\"aid\":\"Enter\","
                "\"sfl\":[{\"rrn\":1,\"fields\":{\"OPT\":\"5\"}}]}\n";
            CHECK(fd_write_all(to_fd, cmd, strlen(cmd)) == 0,
                  "write WRKOBJPDM opt 5 failed");
        }
        msg = read_next_ndjson(from_fd, line, sizeof(line), err, sizeof(err));
        CHECK(msg != NULL
                  && strcmp(json_object_string(msg, "format", ""),
                            "DSPOBJ") == 0,
              "DSPOBJ screen mismatch");
        json_free(msg);

        /* F3 pops DSPOBJ -> WRKOBJPDM. */
        {
            const char *cmd = "{\"type\":\"input\",\"aid\":\"F3\"}\n";
            CHECK(fd_write_all(to_fd, cmd, strlen(cmd)) == 0,
                  "write F3 from DSPOBJ failed");
        }
        msg = read_next_ndjson(from_fd, line, sizeof(line), err, sizeof(err));
        CHECK(msg != NULL
                  && strcmp(json_object_string(msg, "format", ""),
                            "WRKOBJPDM") == 0,
              "F3 from DSPOBJ did not return to WRKOBJPDM");
        json_free(msg);

        /* F3 pops WRKOBJPDM -> WRKLIBPDM. */
        {
            const char *cmd = "{\"type\":\"input\",\"aid\":\"F3\"}\n";
            CHECK(fd_write_all(to_fd, cmd, strlen(cmd)) == 0,
                  "write F3 from WRKOBJPDM failed");
        }
        msg = read_next_ndjson(from_fd, line, sizeof(line), err, sizeof(err));
        CHECK(msg != NULL
                  && strcmp(json_object_string(msg, "format", ""),
                            "WRKLIBPDM") == 0,
              "F3 from WRKOBJPDM did not return to WRKLIBPDM");
        json_free(msg);

        /* 4. WRKACTJOB -> opt 5 -> DSPJOBLOG -> F3 -> WRKACTJOB. */
        {
            const char *cmd =
                "{\"type\":\"input\",\"aid\":\"Enter\","
                "\"fields\":{\"CMD\":\"WRKACTJOB\"}}\n";
            CHECK(fd_write_all(to_fd, cmd, strlen(cmd)) == 0,
                  "write WRKACTJOB failed");
        }
        msg = read_next_ndjson(from_fd, line, sizeof(line), err, sizeof(err));
        CHECK(msg != NULL
                  && strcmp(json_object_string(msg, "format", ""),
                            "WRKACTJOB") == 0
                  && json_screen_contains_text(msg, "QPADEV0001"),
              "WRKACTJOB screen mismatch");
        json_free(msg);

        {
            const char *cmd =
                "{\"type\":\"input\",\"aid\":\"Enter\","
                "\"sfl\":[{\"rrn\":1,\"fields\":{\"OPT\":\"5\"}}]}\n";
            CHECK(fd_write_all(to_fd, cmd, strlen(cmd)) == 0,
                  "write WRKACTJOB opt 5 failed");
        }
        msg = read_next_ndjson(from_fd, line, sizeof(line), err, sizeof(err));
        CHECK(msg != NULL
                  && strcmp(json_object_string(msg, "format", ""),
                            "DSPJOBLOG") == 0,
              "DSPJOBLOG screen mismatch");
        json_free(msg);

        {
            const char *cmd = "{\"type\":\"input\",\"aid\":\"F3\"}\n";
            CHECK(fd_write_all(to_fd, cmd, strlen(cmd)) == 0,
                  "write F3 from DSPJOBLOG failed");
        }
        msg = read_next_ndjson(from_fd, line, sizeof(line), err, sizeof(err));
        CHECK(msg != NULL
                  && strcmp(json_object_string(msg, "format", ""),
                            "WRKACTJOB") == 0,
              "F3 from DSPJOBLOG did not return to WRKACTJOB");
        json_free(msg);

        /* 5. STRSQL -> SELECT * FROM EMPLOYEE -> verify LOVELACE -> F3 back. */
        {
            const char *cmd =
                "{\"type\":\"input\",\"aid\":\"Enter\","
                "\"fields\":{\"CMD\":\"STRSQL\"}}\n";
            CHECK(fd_write_all(to_fd, cmd, strlen(cmd)) == 0,
                  "write STRSQL failed");
        }
        msg = read_next_ndjson(from_fd, line, sizeof(line), err, sizeof(err));
        CHECK(msg != NULL
                  && strcmp(json_object_string(msg, "format", ""),
                            "STRSQL") == 0,
              "STRSQL initial screen mismatch");
        json_free(msg);

        {
            const char *cmd =
                "{\"type\":\"input\",\"aid\":\"Enter\","
                "\"fields\":{\"SQL1\":\"SELECT * FROM COMPANY.EMPLOYEE "
                "FETCH FIRST 10 ROWS\"}}\n";
            CHECK(fd_write_all(to_fd, cmd, strlen(cmd)) == 0,
                  "write STRSQL SELECT failed");
        }
        msg = read_next_ndjson(from_fd, line, sizeof(line), err, sizeof(err));
        CHECK(msg != NULL
                  && strcmp(json_object_string(msg, "format", ""),
                            "STRSQL") == 0
                  && json_screen_contains_text(msg, "LOVELACE"),
              "STRSQL SELECT missing persisted LOVELACE row");
        json_free(msg);

        {
            const char *cmd = "{\"type\":\"input\",\"aid\":\"F3\"}\n";
            CHECK(fd_write_all(to_fd, cmd, strlen(cmd)) == 0,
                  "write F3 from STRSQL failed");
        }
        msg = read_next_ndjson(from_fd, line, sizeof(line), err, sizeof(err));
        CHECK(msg != NULL
                  && strcmp(json_object_string(msg, "format", ""),
                            "WRKACTJOB") == 0,
              "F3 from STRSQL did not return to WRKACTJOB");
        json_free(msg);

        /* 6. F4 Command Prompt on CALL -> PROMPT screen -> F12 cancel back. */
        {
            const char *cmd =
                "{\"type\":\"input\",\"aid\":\"F4\","
                "\"fields\":{\"CMD\":\"CALL\"}}\n";
            CHECK(fd_write_all(to_fd, cmd, strlen(cmd)) == 0,
                  "write F4 CALL failed");
        }
        msg = read_next_ndjson(from_fd, line, sizeof(line), err, sizeof(err));
        CHECK(msg != NULL
                  && strcmp(json_object_string(msg, "format", ""),
                            "PROMPT") == 0
                  && json_screen_contains_text(msg, "Program"),
              "F4 CALL PROMPT screen mismatch");
        json_free(msg);

        {
            const char *cmd = "{\"type\":\"input\",\"aid\":\"F12\"}\n";
            CHECK(fd_write_all(to_fd, cmd, strlen(cmd)) == 0,
                  "write F12 from PROMPT failed");
        }
        msg = read_next_ndjson(from_fd, line, sizeof(line), err, sizeof(err));
        CHECK(msg != NULL
                  && strcmp(json_object_string(msg, "format", ""),
                            "WRKACTJOB") == 0,
              "F12 from PROMPT did not cancel back");
        json_free(msg);

        /* 7. SIGNOFF cleanly exits the session. */
        {
            const char *cmd =
                "{\"type\":\"input\",\"aid\":\"Enter\","
                "\"fields\":{\"CMD\":\"SIGNOFF\"}}\n";
            CHECK(fd_write_all(to_fd, cmd, strlen(cmd)) == 0,
                  "write SIGNOFF failed");
        }
        msg = read_next_ndjson(from_fd, line, sizeof(line), err, sizeof(err));
        CHECK(msg != NULL
                  && strcmp(json_object_string(msg, "type", ""), "exit") == 0
                  && json_object_number(msg, "status", -1) == 0,
              "ibmitermd SIGNOFF exit mismatch");
        json_free(msg);

        CHECK(wait_child_clean(pid, to_fd, from_fd, &rc) == 0 && rc == 0,
              "ibmitermd exited rc=%d", rc);
    }

    return 0;
}

/* ------------------------------------------------------------------ */
/* 5. TN5250 codec & loopback test over AF_UNIX socketpair            */
/* ------------------------------------------------------------------ */

static int test_tn5250_loopback(const char *repo_root)
{
    char dspf_path[512], ref_path[512], samref_path[512], err[256];
    const char *refs[2];
    IbmiDspFile *file = NULL;
    IbmiDspSession *sess = NULL;
    uint8_t wtd[8192];
    size_t wtd_len = 0;
    int sv[2] = {-1, -1};
    pid_t pid = -1;
    int rc = -1;
    char field_val[64];

    snprintf(dspf_path, sizeof(dspf_path),
             "%s/c/tests/dspf/COU200D.DSPF.dds", repo_root);
    snprintf(ref_path, sizeof(ref_path),
             "%s/c/tests/dspf/COUNTRY.PF.dds", repo_root);
    snprintf(samref_path, sizeof(samref_path),
             "%s/c/tests/dspf/SAMREF.PF.dds", repo_root);
    refs[0] = ref_path;
    refs[1] = samref_path;

    file = ibmi_dsp_file_new();
    CHECK(file != NULL, "ibmi_dsp_file_new failed");
    CHECK(ibmi_dsp_parse_file(file, dspf_path, refs, 2u, err, sizeof(err)) == 0,
          "parse COU200D failed: %s", err);

    sess = ibmi_dsp_session_create(file, err, sizeof(err));
    CHECK(sess != NULL, "session_create failed: %s", err);

    CHECK(ibmi_dsp_set_field(sess, "FMT02", "COID", "FR", err, sizeof(err)) == 0
              && ibmi_dsp_set_field(sess, "FMT02", "COUNTR", "FRANCE",
                                    err, sizeof(err)) == 0
              && ibmi_dsp_set_field(sess, "FMT02", "COISO", "FRA",
                                    err, sizeof(err)) == 0,
          "set FMT02 fields failed: %s", err);
    CHECK(ibmi_dsp_write(sess, "FMT02", 0u, err, sizeof(err)) == 0,
          "write FMT02 failed: %s", err);

    /* (A) Pure WTD encoder verification: GDS + Clear + WTD + SBA/SF + Read MDT. */
    CHECK(ibmi_term_tn5250_encode_wtd(sess, file, "FMT02", wtd, sizeof(wtd),
                                      &wtd_len, err, sizeof(err)) == 0,
          "tn5250_encode_wtd failed: %s", err);
    CHECK(wtd_len > 16u, "WTD record too short: %zu", wtd_len);
    CHECK(((size_t)wtd[0] << 8) + wtd[1] == wtd_len,
          "GDS length header mismatch");
    CHECK(wtd[2] == 0x12u && wtd[3] == 0xA0u, "GDS record type != 0x12A0");
    /* After 10-byte GDS: ESC(0x04) Clear(0x40), ESC(0x04) WTD(0x11) ... ESC(0x04) ReadMDT(0x52) 0x00 0x00 */
    CHECK(wtd[10] == 0x04u && wtd[11] == 0x40u, "missing Clear Unit");
    CHECK(wtd[12] == 0x04u && wtd[13] == 0x11u, "missing WTD");
    CHECK(wtd[wtd_len - 4u] == 0x04u && wtd[wtd_len - 3u] == 0x52u
              && wtd[wtd_len - 2u] == 0x00u && wtd[wtd_len - 1u] == 0x00u,
          "missing Read-MDT-Fields trailer");

    /* (B) RFC 1205 Telnet IAC-doubling + IAC EOR framing over socketpair. */
    CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0, "socketpair failed");
    {
        static const uint8_t raw_payload[8] = {
            0x00, 0x08, 0x12, 0xA0, 0xFF, 0x04, 0xFF, 0x52
        };
        uint8_t rx[32];
        size_t rx_len = 0;
        CHECK(ibmi_term_telnet_write_record(sv[0], raw_payload,
                                            sizeof(raw_payload),
                                            err, sizeof(err)) == 0,
              "telnet_write_record failed: %s", err);
        CHECK(ibmi_term_telnet_read_record(sv[1], rx, sizeof(rx), &rx_len,
                                           err, sizeof(err)) == 0,
              "telnet_read_record failed: %s", err);
        CHECK(rx_len == sizeof(raw_payload)
                  && memcmp(rx, raw_payload, sizeof(raw_payload)) == 0,
              "telnet IAC-doubling round-trip mismatch");
    }
    close(sv[0]);
    close(sv[1]);

    /* (C) Live TN5250 loopback via ibmi_term_attach_tn5250_fd over socketpair! */
    CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0, "socketpair #2 failed");
    pid = fork();
    CHECK(pid >= 0, "fork tn5250 peer failed");
    if (pid == 0) {
        /* Simulated TN5250 client peer on sv[1]. */
        uint8_t srv_rec[8192];
        size_t srv_len = 0;
        uint8_t reply[64];
        size_t pos = 0;
        uint8_t eb_val[6];
        char cerr[128];

        close(sv[0]);
        if (ibmi_term_telnet_read_record(sv[1], srv_rec, sizeof(srv_rec),
                                         &srv_len, cerr, sizeof(cerr)) != 0) {
            _exit(10);
        }
        if (srv_len < 16u || srv_rec[2] != 0x12u || srv_rec[3] != 0xA0u) {
            _exit(11);
        }
        /* Build inbound 5250 record: 10-byte GDS + cursor(6,24) + AID Enter(0xF1)
         * + SBA(0x11, 6, 24) + CP037 "BELG  " + SBA(0x11, 7, 24) + CP037 "BEL" */
        memset(reply, 0, sizeof(reply));
        reply[2] = 0x12u;
        reply[3] = 0xA0u;
        reply[6] = 0x04u;
        pos = 10u;
        reply[pos++] = 6u;    /* cursor row */
        reply[pos++] = 24u;   /* cursor col */
        reply[pos++] = 0xF1u; /* AID Enter */
        reply[pos++] = 0x11u; /* SBA */
        reply[pos++] = 6u;    /* COUNTR row */
        reply[pos++] = 24u;   /* COUNTR col */
        ascii_to_ebcdic("BELG  ", eb_val, 6u);
        memcpy(reply + pos, eb_val, 6u);
        pos += 6u;
        reply[pos++] = 0x11u; /* SBA */
        reply[pos++] = 7u;    /* COISO row */
        reply[pos++] = 24u;   /* COISO col */
        ascii_to_ebcdic("BEL", eb_val, 3u);
        memcpy(reply + pos, eb_val, 3u);
        pos += 3u;
        reply[0] = (uint8_t)((pos >> 8) & 0xFFu);
        reply[1] = (uint8_t)(pos & 0xFFu);

        if (ibmi_term_telnet_write_record(sv[1], reply, pos,
                                          cerr, sizeof(cerr)) != 0) {
            _exit(12);
        }
        close(sv[1]);
        _exit(0);
    }

    close(sv[1]);
    {
        IbmiTermConfig cfg;
        uint8_t out_aid = 0;
        uint8_t in_buf[256];
        int kaky = -1;
        memset(&cfg, 0, sizeof(cfg));
        cfg.file = file;
        cfg.skip_telnet_handshake = 1;
        CHECK(ibmi_term_attach_tn5250_fd(sess, sv[0], sv[0], &cfg,
                                         err, sizeof(err)) == 0,
              "attach_tn5250_fd failed: %s", err);
        CHECK(ibmi_ws_exfmt_buf(sess, "FMT02", NULL, NULL, 0u,
                                &out_aid, NULL, in_buf, sizeof(in_buf),
                                &kaky, err, sizeof(err)) == 0,
              "ws_exfmt_buf over tn5250 loopback failed: %s", err);
        CHECK(out_aid == 0xF1u, "expected Enter AID 0xF1, got 0x%02X", out_aid);
        CHECK(ibmi_dsp_get_field(sess, "FMT02", "COUNTR", field_val,
                                 sizeof(field_val)) == 0
                  && strncmp(field_val, "BELG", 4u) == 0,
              "COUNTR field='%s' != BELG", field_val);
        CHECK(ibmi_dsp_get_field(sess, "FMT02", "COISO", field_val,
                                 sizeof(field_val)) == 0
                  && strncmp(field_val, "BEL", 3u) == 0,
              "COISO field='%s' != BEL", field_val);
    }
    CHECK(wait_child_clean(pid, sv[0], -1, &rc) == 0 && rc == 0,
          "tn5250 peer exited rc=%d", rc);

    ibmi_dsp_session_destroy(sess);
    ibmi_dsp_file_free(file);
    return 0;
}

/* ------------------------------------------------------------------ */
/* 5b. RFC 6455 WebSocket accept-key, framing & IbmiTerminalOps test  */
/* ------------------------------------------------------------------ */

static int ws_send_masked_frame(int fd, uint8_t opcode,
                                const uint8_t *payload, size_t len)
{
    static const uint8_t mask[4] = {0x37u, 0xFAu, 0x21u, 0x3Du};
    uint8_t hdr[14];
    size_t hlen = 0, i;
    uint8_t masked[1024];

    if (len > sizeof(masked)) {
        return -1;
    }
    hdr[hlen++] = (uint8_t)(0x80u | (opcode & 0x0Fu));
    if (len < 126u) {
        hdr[hlen++] = (uint8_t)(0x80u | len);
    } else {
        hdr[hlen++] = (uint8_t)(0x80u | 126u);
        hdr[hlen++] = (uint8_t)((len >> 8) & 0xFFu);
        hdr[hlen++] = (uint8_t)(len & 0xFFu);
    }
    memcpy(hdr + hlen, mask, 4u);
    hlen += 4u;
    for (i = 0; i < len; i++) {
        masked[i] = payload[i] ^ mask[i & 3u];
    }
    if (fd_write_all(fd, hdr, hlen) != 0) {
        return -1;
    }
    if (len > 0u && fd_write_all(fd, masked, len) != 0) {
        return -1;
    }
    return 0;
}

static int test_ws_rfc6455_and_loopback(const char *repo_root)
{
    char accept[64], err[256];
    int sv[2] = {-1, -1};
    char rx[1024];
    size_t rx_len = 0;

    /* (A) Official RFC 6455 Section 1.3 Sec-WebSocket-Accept test vector. */
    CHECK(ibmi_term_ws_accept_key("dGhlIHNhbXBsZSBub25jZQ==",
                                  accept, sizeof(accept)) == 0,
          "ws_accept_key failed");
    CHECK(strcmp(accept, "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=") == 0,
          "ws_accept_key='%s' != RFC 6455 vector", accept);
    CHECK(ibmi_term_ws_accept_key("dGhlIHNhbXBsZSBub25jZQ==", accept, 10u) != 0,
          "ws_accept_key must reject undersized buffer");
    CHECK(ibmi_term_ws_accept_key(NULL, accept, sizeof(accept)) != 0,
          "ws_accept_key must reject NULL key");

    /* (B) Unmasked 7-bit & 16-bit (126) text frame round-trip + masked client
     *     Ping->Pong + masked Text + Close handshake over socketpair. */
    CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0,
          "ws socketpair failed");
    {
        const char *short_msg = "{\"type\":\"ping_check\"}";
        char long_msg[301];
        memset(long_msg, 'X', 300u);
        long_msg[300] = '\0';

        CHECK(ibmi_term_ws_write_text(sv[0], short_msg, strlen(short_msg),
                                      err, sizeof(err)) == 0,
              "ws_write_text short failed: %s", err);
        CHECK(ibmi_term_ws_read_text(sv[1], rx, sizeof(rx), &rx_len,
                                     err, sizeof(err)) == 0,
              "ws_read_text short failed: %s", err);
        CHECK(rx_len == strlen(short_msg) && strcmp(rx, short_msg) == 0,
              "ws short round-trip mismatch");

        CHECK(ibmi_term_ws_write_text(sv[0], long_msg, 300u,
                                      err, sizeof(err)) == 0,
              "ws_write_text 126-ext failed: %s", err);
        CHECK(ibmi_term_ws_read_text(sv[1], rx, sizeof(rx), &rx_len,
                                     err, sizeof(err)) == 0,
              "ws_read_text 126-ext failed: %s", err);
        CHECK(rx_len == 300u && memcmp(rx, long_msg, 300u) == 0,
              "ws 126-ext round-trip mismatch");

        /* Masked client Ping ("hi") followed by masked client Text + Close. */
        CHECK(ws_send_masked_frame(sv[1], 0x9u, (const uint8_t *)"hi", 2u) == 0,
              "send masked ping failed");
        CHECK(ws_send_masked_frame(sv[1], 0x1u,
                                   (const uint8_t *)"{\"type\":\"input\"}",
                                   16u) == 0,
              "send masked text failed");
        CHECK(ibmi_term_ws_read_text(sv[0], rx, sizeof(rx), &rx_len,
                                     err, sizeof(err)) == 0,
              "read masked text after ping failed: %s", err);
        CHECK(rx_len == 16u && strcmp(rx, "{\"type\":\"input\"}") == 0,
              "masked text mismatch: '%s'", rx);
        /* Verify automatic Pong frame (0x8A 0x02 'h' 'i') arrived on sv[1]. */
        {
            uint8_t pong[4];
            ssize_t pn = read(sv[1], pong, sizeof(pong));
            CHECK(pn == 4 && pong[0] == 0x8Au && pong[1] == 0x02u
                      && pong[2] == 'h' && pong[3] == 'i',
                  "auto-pong frame mismatch (n=%zd)", pn);
        }
        CHECK(ws_send_masked_frame(sv[1], 0x8u, NULL, 0u) == 0,
              "send masked close failed");
        CHECK(ibmi_term_ws_read_text(sv[0], rx, sizeof(rx), &rx_len,
                                     err, sizeof(err)) == 1,
              "ws_read_text close should return 1");
    }
    close(sv[0]);
    close(sv[1]);

    /* (C) Live ibmi_term_attach_ws_fd() round-trip with IbmiDspSession. */
    {
        char dspf_path[512], ref_path[512], samref_path[512], field_val[64];
        const char *refs[2];
        IbmiDspFile *file = NULL;
        IbmiDspSession *sess = NULL;
        pid_t pid = -1;
        int rc = -1;

        snprintf(dspf_path, sizeof(dspf_path),
                 "%s/c/tests/dspf/COU200D.DSPF.dds", repo_root);
        snprintf(ref_path, sizeof(ref_path),
                 "%s/c/tests/dspf/COUNTRY.PF.dds", repo_root);
        snprintf(samref_path, sizeof(samref_path),
                 "%s/c/tests/dspf/SAMREF.PF.dds", repo_root);
        refs[0] = ref_path;
        refs[1] = samref_path;

        file = ibmi_dsp_file_new();
        CHECK(file != NULL, "ws ibmi_dsp_file_new failed");
        CHECK(ibmi_dsp_parse_file(file, dspf_path, refs, 2u,
                                  err, sizeof(err)) == 0,
              "ws parse COU200D failed: %s", err);
        sess = ibmi_dsp_session_create(file, err, sizeof(err));
        CHECK(sess != NULL, "ws session_create failed: %s", err);
        CHECK(ibmi_dsp_set_field(sess, "FMT02", "COID", "CA",
                                 err, sizeof(err)) == 0
                  && ibmi_dsp_set_field(sess, "FMT02", "COUNTR", "CANADA",
                                        err, sizeof(err)) == 0
                  && ibmi_dsp_set_field(sess, "FMT02", "COISO", "CAN",
                                        err, sizeof(err)) == 0,
              "ws set FMT02 fields failed: %s", err);

        CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0,
              "ws live socketpair failed");
        pid = fork();
        CHECK(pid >= 0, "fork ws peer failed");
        if (pid == 0) {
            char msg_buf[32768];
            size_t mlen = 0;
            char cerr[128];
            const char *reply =
                "{\"type\":\"input\",\"aid\":\"Enter\","
                "\"fields\":{\"COUNTR\":\"MEXICO\",\"COISO\":\"MEX\"}}";
            close(sv[0]);
            if (ibmi_term_ws_read_text(sv[1], msg_buf, sizeof(msg_buf),
                                       &mlen, cerr, sizeof(cerr)) != 0) {
                _exit(20);
            }
            if (strstr(msg_buf, "\"ibmi-5250-ndjson/1\"") == NULL
                    || strstr(msg_buf, "\"FMT02\"") == NULL) {
                _exit(21);
            }
            if (ws_send_masked_frame(sv[1], 0x1u, (const uint8_t *)reply,
                                     strlen(reply)) != 0) {
                _exit(22);
            }
            close(sv[1]);
            _exit(0);
        }
        close(sv[1]);
        {
            IbmiTermConfig cfg;
            uint8_t out_aid = 0;
            uint8_t in_buf[256];
            int kaky = -1;
            memset(&cfg, 0, sizeof(cfg));
            cfg.file = file;
            CHECK(ibmi_term_attach_ws_fd(sess, sv[0], &cfg,
                                         err, sizeof(err)) == 0,
                  "attach_ws_fd failed: %s", err);
            CHECK(ibmi_ws_exfmt_buf(sess, "FMT02", NULL, NULL, 0u,
                                    &out_aid, NULL, in_buf, sizeof(in_buf),
                                    &kaky, err, sizeof(err)) == 0,
                  "ws_exfmt_buf over WebSocket failed: %s", err);
            CHECK(out_aid == 0xF1u, "ws expected Enter AID 0xF1");
            CHECK(ibmi_dsp_get_field(sess, "FMT02", "COUNTR", field_val,
                                     sizeof(field_val)) == 0
                      && strncmp(field_val, "MEXICO", 6u) == 0,
                  "ws COUNTR='%s' != MEXICO", field_val);
            CHECK(ibmi_dsp_get_field(sess, "FMT02", "COISO", field_val,
                                     sizeof(field_val)) == 0
                      && strncmp(field_val, "MEX", 3u) == 0,
                  "ws COISO='%s' != MEX", field_val);
        }
        CHECK(wait_child_clean(pid, sv[0], -1, &rc) == 0 && rc == 0,
              "ws peer exited rc=%d", rc);
        ibmi_dsp_session_destroy(sess);
        ibmi_dsp_file_free(file);
    }

    return 0;
}

/* ------------------------------------------------------------------ */
/* 6. Speed / RSS / hot-alloc benchmark                               */
/* ------------------------------------------------------------------ */

static int bench_step2(const char *tmp_root)
{
    enum { ITERS = 50000 };
    char store_dir[512], err[256];
    IbmiStoreLayout lay;
    IbmiStoreHandle *h = NULL;
    uint8_t rec[20], out[20], key[8];
    char hex_buf[64];
    int i;
    size_t allocs_before, allocs_after;
    double t0, t1, ns_op, ops_s;
    uint64_t sink = 0;
    struct rusage ru;

    build_test_layout(&lay, 0, 1);
    snprintf(store_dir, sizeof(store_dir), "%s/BENCH_STORE", tmp_root);
    CHECK(ibmi_store_create(&lay, store_dir, err, sizeof(err)) == 0,
          "bench store create failed: %s", err);
    CHECK(ibmi_store_open_local_handle(store_dir, IBMI_STORE_UPDATE, &h,
                                       err, sizeof(err)) == IBMI_STORE_OK,
          "bench store open failed: %s", err);
    for (i = 0; i < 64; i++) {
        make_ledger_rec(rec, "B001", i, (int64_t)i * 100, "BENCH   ");
        CHECK(ibmi_store_h_write(h, rec, 20u, NULL) == IBMI_STORE_OK,
              "bench write %d failed", i);
    }

    ascii_to_ebcdic("B001", key, 4u);
    allocs_before = g_alloc_calls;
    t0 = monotonic_ns();
    for (i = 0; i < ITERS; i++) {
        write_be32(key + 4, (uint32_t)(i & 63));
        if (ibmi_store_h_chain(h, key, 8u, out, sizeof(out), NULL)
                != IBMI_STORE_OK) {
            (void)ibmi_store_h_close(h);
            return -1;
        }
        sink ^= out[7];
    }
    t1 = monotonic_ns();
    allocs_after = g_alloc_calls;
    CHECK(allocs_after == allocs_before,
          "bench chain hot_allocs=%zu != 0", allocs_after - allocs_before);

    ns_op = (t1 - t0) / (double)ITERS;
    ops_s = 1e9 / (ns_op > 0.0 ? ns_op : 1.0);
    getrusage(RUSAGE_SELF, &ru);
    printf("  bench[store_h_chain]: iters=%d ns/op=%.1f ops/s=%.0f "
           "rss_kib=%ld hot_allocs=%zu (sink=%" PRIu64 ")\n",
           ITERS, ns_op, ops_s, ru.ru_maxrss,
           allocs_after - allocs_before, sink);

    allocs_before = g_alloc_calls;
    t0 = monotonic_ns();
    for (i = 0; i < ITERS; i++) {
        write_be32(key + 4, (uint32_t)i);
        if (ibmi_pg_encode_key_hex(&lay, key, 8u, hex_buf, sizeof(hex_buf),
                                   NULL) != 0) {
            (void)ibmi_store_h_close(h);
            return -1;
        }
        sink ^= (uint8_t)hex_buf[15];
    }
    t1 = monotonic_ns();
    allocs_after = g_alloc_calls;
    CHECK(allocs_after == allocs_before,
          "bench pg_encode_key_hex hot_allocs=%zu != 0",
          allocs_after - allocs_before);
    ns_op = (t1 - t0) / (double)ITERS;
    ops_s = 1e9 / (ns_op > 0.0 ? ns_op : 1.0);
    getrusage(RUSAGE_SELF, &ru);
    printf("  bench[pg_key_hex]:    iters=%d ns/op=%.1f ops/s=%.0f "
           "rss_kib=%ld hot_allocs=%zu (sink=%" PRIu64 ")\n",
           ITERS, ns_op, ops_s, ru.ru_maxrss,
           allocs_after - allocs_before, sink);

    (void)ibmi_store_h_close(h);
    return 0;
}

int main(int argc, char **argv)
{
    const char *repo_root = "..";
    const char *ppcrun_bin = "build/ppcrun";
    const char *ibmitermd_bin = "build/ibmitermd";
    const char *cc_bin = "cc";
    char tmp_root[128];
    int i, rc = 0;

    signal(SIGPIPE, SIG_IGN);

    for (i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--root") == 0 && i + 1 < argc) {
            repo_root = argv[++i];
        } else if (strcmp(argv[i], "--ppcrun") == 0 && i + 1 < argc) {
            ppcrun_bin = argv[++i];
        } else if (strcmp(argv[i], "--ibmitermd") == 0 && i + 1 < argc) {
            ibmitermd_bin = argv[++i];
        } else if (strcmp(argv[i], "--cc") == 0 && i + 1 < argc) {
            cc_bin = argv[++i];
        } else {
            fprintf(stderr,
                    "usage: %s [--root DIR] [--ppcrun BIN] [--ibmitermd BIN] "
                    "[--cc CC]\n", argv[0]);
            return 2;
        }
    }

    snprintf(tmp_root, sizeof(tmp_root), "/tmp/step2_test_XXXXXX");
    if (mkdtemp(tmp_root) == NULL) {
        fprintf(stderr, "step2_test: mkdtemp failed: %s\n", strerror(errno));
        return 1;
    }

    {
        const char *corpus_root = getenv("IBMI_CORPUS_DIR");
        char probe[512];
        int has_corpus;
        if (corpus_root == NULL || corpus_root[0] == '\0') {
            corpus_root = repo_root;
        }
        snprintf(probe, sizeof(probe), "%s/objects/company_system/COMPANY_SYS.savf", corpus_root);
        has_corpus = (access(probe, R_OK) == 0);

        printf("step2_test: running Step 2 integration & protocol suite...\n");
        if (test_job_isolation(tmp_root) != 0) rc = 1;
        if (rc == 0 && test_store_ops_local_and_pg(tmp_root) != 0) rc = 1;
        if (rc == 0 && test_native_so_interop(repo_root, tmp_root, cc_bin) != 0)
            rc = 1;
        if (has_corpus) {
            if (rc == 0 && test_headless_ndjson_dspf(corpus_root, ppcrun_bin,
                                                     ibmitermd_bin, tmp_root) != 0)
                rc = 1;
            if (rc == 0 && test_tn5250_loopback(corpus_root) != 0) rc = 1;
            if (rc == 0 && test_ws_rfc6455_and_loopback(corpus_root) != 0) rc = 1;
        } else {
            printf("  [skip: external PUB400 corpus tests; set IBMI_CORPUS_DIR]\n");
        }
        if (rc == 0 && bench_step2(tmp_root) != 0) rc = 1;
    }

    (void)rm_rf(tmp_root);

    if (rc != 0 || g_failures != 0) {
        fprintf(stderr, "step2_test: FAILED (%d failures, %d checks)\n",
                g_failures, g_checks);
        return 1;
    }
    printf("step2_test: PASS (%d checks, 0 failures, hot_allocs=0)\n", g_checks);
    return 0;
}
