/* Standalone IBM i 5250 Interactive Runtime Shell & Terminal Daemon (`ibmitermd`).
 *
 * Links ONLY against CPU-agnostic `libibmi.a` + `-ldl` (ZERO PowerPC-AS
 * headers or symbols, ZERO hidden process-global mutable state).
 *
 * Interactive IBM i / PUB400 Screen Stack (IbmiScreenId):
 *   - MAIN      : IBM i Main Menu (1..8, 90=Sign off, ===> command line)
 *   - QCMD      : Command Entry (scrollable output/history, F3/F4/F5/F9/F10/F12)
 *   - WRKLIBPDM : Work with Libraries Using PDM (Opt 5=Display, 12=Objects)
 *   - WRKOBJPDM : Work with Objects Using PDM (Opt 5=Display, 8=Desc, 12/C=Call)
 *   - WRKMBRPDM : Work with Members Using PDM (Opt 5=Display, 14=Compile, F4=Prompt)
 *   - DSPOBJ    : Object/Source Viewer (PF/LF, DSPF, DTAARA, PGM, source files)
 *   - WRKACTJOB : Work with Active Jobs (real getrusage CPU ms + RSS KiB, Opt 5)
 *   - DSPJOBLOG : Display Job Log (job.msgq + build diags + audit, F10=Detailed)
 *   - STRSQL    : Interactive SQL (SELECT tabular results + DDL/DML, F9 history)
 *   - PROMPT    : Data-driven F4 Command & Parameter Prompter (incl. all 21 CL build cmds)
 *
 * Transports (all share one screen stack & ibmi-5250-ndjson/1 visual metadata):
 *   - Default / --tty : interactive local ANSI/POSIX-termios 5250 TUI
 *   - --headless      : NDJSON over stdin/stdout
 *   - --tcp <port>    : persistent NDJSON TCP server
 *   - --tn5250 <port> : persistent RFC 1205 TN5250 TCP server
 *   - --http <port>   : built-in HTTP/1.1 (/, /health) + RFC 6455 /ws server
 */
#ifndef _XOPEN_SOURCE
#define _XOPEN_SOURCE 700
#endif
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#include "ibmi_build.h"
#include "ibmi_dsp.h"
#include "ibmi_job.h"
#include "ibmi_lib.h"
#include "ibmi_msgq.h"
#include "ibmi_rpc.h"
#include "ibmi_sql.h"
#include "ibmi_store.h"
#include "ibmi_store_ops.h"
#include "ibmi_term.h"
#include "ppc_json.h"

#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define TERMD_MAX_LIBS            16u
#define TERMD_STACK_MAX           16u
#define TERMD_OUT_MAX             128u
#define TERMD_HIST_MAX            32u
#define TERMD_VIEW_MAX            512u
#define TERMD_SQL_ROWS_MAX        128u
#define TERMD_JOBLOG_MAX          256u
#define TERMD_SFL_PAGE            11u
#define TERMD_SFL_MAX_ITEMS       128u
#define TERMD_LINE_WIDTH          76u
#define TERMD_CMD_WIDTH           70u
#define TERMD_MAX_SQL_FILE        (4u * 1024u * 1024u)
#define TERMD_MAX_SPANS           32u
#define TERMD_SYSTEM_NAME         "LINUXIBMI"
#define TERMD_DEFAULT_MAX_CONNS   64u
#define TERMD_LIMIT_MAX_CONNS     512u
#define TERMD_DEFAULT_PG_POOL_MAX 16u
#define TERMD_LIMIT_PG_POOL_MAX   128u
#define TERMD_DEFAULT_DRAIN_MS    5000u
#define TERMD_WORKER_STACK_BYTES  (4u * 1024u * 1024u)

/* Async-signal-safe daemon shutdown flag + self-pipe fd (daemon binary only;
 * libibmi.a carries zero mutable globals). */
static volatile sig_atomic_t g_termd_stop = 0;
static int g_termd_sigpipe_w = -1;

static void termd_signal_handler(int sig)
{
    int saved = errno;
    (void)sig;
    g_termd_stop = 1;
    if (g_termd_sigpipe_w >= 0) {
        char b = 's';
        ssize_t n = write(g_termd_sigpipe_w, &b, 1u);
        (void)n;
    }
    errno = saved;
}

static void termd_install_signals(int sigpipe_w)
{
    struct sigaction sa_ign;
    struct sigaction sa_stop;

    g_termd_stop = 0;
    g_termd_sigpipe_w = sigpipe_w;

    memset(&sa_ign, 0, sizeof(sa_ign));
    sa_ign.sa_handler = SIG_IGN;
    (void)sigemptyset(&sa_ign.sa_mask);
    (void)sigaction(SIGPIPE, &sa_ign, NULL);

    if (sigpipe_w >= 0) {
        memset(&sa_stop, 0, sizeof(sa_stop));
        sa_stop.sa_handler = termd_signal_handler;
        (void)sigemptyset(&sa_stop.sa_mask);
        (void)sigaction(SIGTERM, &sa_stop, NULL);
        (void)sigaction(SIGINT, &sa_stop, NULL);
    }
}

typedef enum {
    SCREEN_MAIN = 0,
    SCREEN_QCMD,
    SCREEN_WRKLIBPDM,
    SCREEN_WRKOBJPDM,
    SCREEN_WRKMBRPDM,
    SCREEN_OBJ_VIEW,
    SCREEN_WRKACTJOB,
    SCREEN_DSPJOBLOG,
    SCREEN_STRSQL,
    SCREEN_PROMPT
} IbmiScreenId;

typedef struct {
    IbmiScreenId id;
    char arg1[128];
    char arg2[128];
    size_t scroll_top;
    int detail_mode;
    int prompt_select;
    int prompt_is_build;
    int prompt_cmd_idx;
} TermdNavFrame;

typedef struct {
    const char *label;
    const char *default_val;
    const char *hint;
    uint16_t width;
    int required;
} IbmiCmdPromptParam;

typedef struct {
    const char *cmd;
    const char *title;
    size_t param_count;
    IbmiCmdPromptParam params[4];
} IbmiCmdPromptSpec;

typedef struct {
    char name[32];
    char kind[8];
    char path[256];
    size_t obj_count;
    int is_pg_schema;
} TermdLibRow;

typedef struct {
    char member[32];
    char type[16];
    char compile_cmd[16];
    char rel_path[256];
    char full_path[512];
} TermdMbrRow;

typedef struct {
    char job_name[16];
    char user[16];
    char type[8];
    long cpu_ms;
    long rss_kib;
    char status[8];
} TermdJobRow;

typedef struct {
    const char *libs[TERMD_MAX_LIBS];
    size_t n_libs;
    const char *curlib;
    const char *user;
    const char *pg_conninfo;
    const char *pg_schema;
    const char *ppcrun_path;
    const char *src_dir;
    const char *spool_dir;
    const char *jobq_dir;
    const char *bind_host;
    const char *web_file;
    const char *api_token;
    int allow_unauthenticated_dev;
    int enable_cl_build;
    int sql_readonly;
    int headless;
    int force_tty;
    int has_tcp;
    uint16_t tcp_port;
    int has_tn5250;
    uint16_t tn5250_port;
    int has_http;
    uint16_t http_port;
    int once;
    size_t max_conns;
    size_t pg_pool_max;
    unsigned drain_ms;
    unsigned pg_connect_timeout_s;
    unsigned pg_stmt_timeout_ms;
} TermdConfig;

typedef struct {
    const TermdConfig *cfg;
    IbmiJob job;
    IbmiPgClient *pg;
    IbmiDspFile *screen_file;
    IbmiDspSession *cur_dsp;
    IbmiTermMode mode;
    int client_in_fd;
    int client_out_fd;

    TermdNavFrame stack[TERMD_STACK_MAX];
    size_t stack_depth;

    char qcmd_lines[TERMD_OUT_MAX][TERMD_LINE_WIDTH + 1u];
    size_t qcmd_count;

    char cmd_hist[TERMD_HIST_MAX][TERMD_CMD_WIDTH + 1u];
    size_t cmd_hist_count;
    int cmd_hist_cursor;

    char sql_hist[TERMD_HIST_MAX][256];
    size_t sql_hist_count;
    int sql_hist_cursor;
    char sql_lines[TERMD_SQL_ROWS_MAX][TERMD_LINE_WIDTH + 1u];
    size_t sql_line_count;

    char joblog[TERMD_JOBLOG_MAX][TERMD_LINE_WIDTH + 1u];
    size_t joblog_count;

    char view_title[TERMD_LINE_WIDTH + 1u];
    char view_lines[TERMD_VIEW_MAX][TERMD_LINE_WIDTH + 1u];
    size_t view_line_count;

    /* Cached subfile rows for currently rendered list screen */
    TermdLibRow lib_rows[TERMD_MAX_LIBS + 4u];
    size_t lib_row_count;
    IbmiObjInfo obj_rows[TERMD_SFL_MAX_ITEMS];
    size_t obj_row_count;
    char obj_lib_path[512];
    char obj_lib_name[32];
    TermdMbrRow mbr_rows[TERMD_SFL_MAX_ITEMS];
    size_t mbr_row_count;
    char mbr_dir_path[512];
    TermdJobRow job_rows[8];
    size_t job_row_count;

    /* Prefilled values for active F4 prompt screen */
    char prompt_vals[IBMI_BUILD_MAX_SPEC_PARAMS][256];
    int prompt_has_vals;

    char prefill_cmd[256];
    char status_msg[TERMD_LINE_WIDTH + 1u];
    int status_is_error;
    int quit_requested;
} TermdSession;

typedef struct {
    uint16_t rrn;
    char opt[8];
} TermdSflChoice;

typedef struct {
    char aid[16];
    char cmd[256];
    char sql[3][80];
    char params[IBMI_BUILD_MAX_SPEC_PARAMS][256];
    TermdSflChoice sfl[16];
    size_t sfl_count;
} TermdScreenInput;

typedef int (*TermdCmdFn)(TermdSession *sess, int argc, char **argv,
                          const char *raw_rest);

typedef struct {
    const char *name;
    const char *help;
    TermdCmdFn fn;
} TermdCmdSpec;

/* ---- Data-Driven F4 Command Prompter Table (Non-Build Commands) ---- */

static const IbmiCmdPromptSpec ibmi_cmd_prompts[] = {
    {
        "CALL", "Call Program (CALL)", 3u,
        {
            { "Program",    "",      "Name",             16, 1 },
            { "Library",    "*LIBL", "Name, *LIBL",      16, 0 },
            { "Parameters", "",      "Optional args",    36, 0 }
        }
    },
    {
        "WRKLIBPDM", "Work with Libraries Using PDM (WRKLIBPDM)", 1u,
        {
            { "Library",    "*ALL",  "*ALL, Name",       16, 0 }
        }
    },
    {
        "WRKOBJPDM", "Work with Objects Using PDM (WRKOBJPDM)", 1u,
        {
            { "Library",    "*LIBL", "Name, *LIBL",      24, 0 }
        }
    },
    {
        "WRKMBRPDM", "Work with Members Using PDM (WRKMBRPDM)", 1u,
        {
            { "Source dir", "*SRC",  "*SRC, Path",       36, 0 }
        }
    },
    {
        "WRKACTJOB", "Work with Active Jobs (WRKACTJOB)", 0u,
        { { NULL, NULL, NULL, 0, 0 } }
    },
    {
        "DSPJOBLOG", "Display Job Log (DSPJOBLOG)", 0u,
        { { NULL, NULL, NULL, 0, 0 } }
    },
    {
        "STRSQL", "Start SQL Interactive Session (STRSQL)", 0u,
        { { NULL, NULL, NULL, 0, 0 } }
    },
    {
        "RSTLIB", "Restore Library from SAVF (RSTLIB)", 2u,
        {
            { "SAVF path",  "",      "Path to .savf",    44, 1 },
            { "Dest dir",   "",      "Target directory", 44, 1 }
        }
    },
    {
        "PGLOAD", "Load Library PF Tables into PostgreSQL (PGLOAD)", 3u,
        {
            { "Conninfo",   "",      "PG conninfo",      44, 1 },
            { "Schema",     "company","Lowercase schema",20, 1 },
            { "Source",     "",      "Lib dir or .savf", 44, 1 }
        }
    },
    {
        "ADDLIBLE", "Add Library List Entry (ADDLIBLE)", 1u,
        {
            { "Library",    "",      "[LIB=]DIR|SAVF",   44, 1 }
        }
    },
    {
        "DSPLIBL", "Display Library List (DSPLIBL)", 0u,
        { { NULL, NULL, NULL, 0, 0 } }
    },
    {
        "CHGCURLIB", "Change Current Library (CHGCURLIB)", 1u,
        {
            { "Current lib","",      "Library name",     16, 1 }
        }
    },
    {
        "SIGNOFF", "Sign Off Workstation (SIGNOFF)", 0u,
        { { NULL, NULL, NULL, 0, 0 } }
    }
};

static const size_t ibmi_cmd_prompt_count =
    sizeof(ibmi_cmd_prompts) / sizeof(ibmi_cmd_prompts[0]);

/* ---- Forward Declarations ---- */

static int termd_write_all_fd(int fd, const char *data, size_t len);
static int termd_read_line_fd(int fd, char *buf, size_t cap, size_t *out_len);
static int termd_execute_command(TermdSession *sess, const char *cmdline);
static int termd_strsql_exec(TermdSession *sess, const char *sql_text);

/* ---- Utility & Log Helpers ---- */

static int termd_should_log_stderr(const TermdConfig *cfg)
{
    if (cfg != NULL && !cfg->headless && !cfg->has_tcp
            && !cfg->has_tn5250 && !cfg->has_http
            && (cfg->force_tty || isatty(STDIN_FILENO))
            && isatty(STDERR_FILENO)) {
        return 0;
    }
    return 1;
}

static void termd_sanitize_log_text(const char *src, char *dst, size_t cap)
{
    size_t i = 0;
    if (dst == NULL || cap == 0) {
        return;
    }
    if (src == NULL) {
        dst[0] = '\0';
        return;
    }
    while (src[i] != '\0' && i + 1u < cap) {
        unsigned char c = (unsigned char)src[i];
        if (c == '\r' || c == '\n' || c == '\t') {
            dst[i] = ' ';
        } else if (c == '"') {
            dst[i] = '\'';
        } else if (c < 0x20u || c == 0x7Fu) {
            dst[i] = ' ';
        } else {
            dst[i] = (char)c;
        }
        i++;
    }
    dst[i] = '\0';
}

static void termd_log(const TermdConfig *cfg, const char *level,
                      const char *component, const char *kv,
                      const char *fmt, ...)
{
    char raw_msg[512];
    char clean_msg[512];
    char line[1024];
    int n;
    va_list ap;

    if (!termd_should_log_stderr(cfg)) {
        return;
    }
    va_start(ap, fmt);
    (void)vsnprintf(raw_msg, sizeof(raw_msg), fmt, ap);
    va_end(ap);
    termd_sanitize_log_text(raw_msg, clean_msg, sizeof(clean_msg));

    if (kv != NULL && kv[0] != '\0') {
        n = snprintf(line, sizeof(line), "level=%s component=%s %s msg=\"%s\"\n",
                     level != NULL ? level : "INFO",
                     component != NULL ? component : "daemon",
                     kv, clean_msg);
    } else {
        n = snprintf(line, sizeof(line), "level=%s component=%s msg=\"%s\"\n",
                     level != NULL ? level : "INFO",
                     component != NULL ? component : "daemon",
                     clean_msg);
    }
    if (n > 0) {
        size_t len = (size_t)n < sizeof(line) ? (size_t)n : (sizeof(line) - 1u);
        (void)fwrite(line, 1u, len, stderr);
        (void)fflush(stderr);
    }
}

static const char *termd_mode_name(IbmiTermMode mode)
{
    switch (mode) {
    case IBMI_TERM_HEADLESS_NDJSON: return "headless";
    case IBMI_TERM_TTY_ANSI:        return "tty";
    case IBMI_TERM_TCP_NDJSON:      return "tcp_ndjson";
    case IBMI_TERM_TCP_TN5250:      return "tn5250";
    case IBMI_TERM_WEBSOCKET:       return "ws";
    default:                        return "unknown";
    }
}

static long monotonic_ms(void)
{
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        return 0;
    }
    return (long)(ts.tv_sec * 1000L + ts.tv_nsec / 1000000L);
}

static int parse_u16_port(const char *text, uint16_t *out)
{
    const char *p = text;
    unsigned long v = 0;
    if (text == NULL || *text == '\0') {
        return -1;
    }
    for (; *p != '\0'; p++) {
        if (*p < '0' || *p > '9') {
            return -1;
        }
        v = v * 10u + (unsigned long)(*p - '0');
        if (v > 65535u) {
            return -1;
        }
    }
    *out = (uint16_t)v;
    return 0;
}

static void trim_inplace(char *s)
{
    size_t len, start = 0;
    if (s == NULL) {
        return;
    }
    len = strlen(s);
    while (start < len && isspace((unsigned char)s[start])) {
        start++;
    }
    while (len > start && isspace((unsigned char)s[len - 1u])) {
        len--;
    }
    if (start > 0 && len > start) {
        memmove(s, s + start, len - start);
    }
    s[len - start] = '\0';
}

static void termd_log_job(TermdSession *sess, const char *fmt, ...)
{
    char msg[128];
    char line[TERMD_LINE_WIDTH + 1u];
    time_t now = time(NULL);
    struct tm tm_buf;
    va_list ap;
    size_t i;

    va_start(ap, fmt);
    (void)vsnprintf(msg, sizeof(msg), fmt, ap);
    va_end(ap);

    if (localtime_r(&now, &tm_buf) != NULL) {
        snprintf(line, sizeof(line), "%02d:%02d:%02d  %.66s",
                 tm_buf.tm_hour, tm_buf.tm_min, tm_buf.tm_sec, msg);
    } else {
        snprintf(line, sizeof(line), "00:00:00  %.66s", msg);
    }
    if (sess->joblog_count >= TERMD_JOBLOG_MAX) {
        for (i = 1u; i < TERMD_JOBLOG_MAX; i++) {
            memcpy(sess->joblog[i - 1u], sess->joblog[i],
                   sizeof(sess->joblog[0]));
        }
        sess->joblog_count = TERMD_JOBLOG_MAX - 1u;
    }
    snprintf(sess->joblog[sess->joblog_count++], sizeof(sess->joblog[0]),
             "%s", line);
}

static void termd_append_qcmd(TermdSession *sess, const char *line)
{
    size_t i;
    if (sess == NULL || line == NULL) {
        return;
    }
    if (sess->qcmd_count >= TERMD_OUT_MAX) {
        for (i = 1u; i < TERMD_OUT_MAX; i++) {
            memcpy(sess->qcmd_lines[i - 1u], sess->qcmd_lines[i],
                   sizeof(sess->qcmd_lines[0]));
        }
        sess->qcmd_count = TERMD_OUT_MAX - 1u;
    }
    snprintf(sess->qcmd_lines[sess->qcmd_count++],
             sizeof(sess->qcmd_lines[0]), "%s", line);
}

static void termd_printf_qcmd(TermdSession *sess, const char *fmt, ...)
{
    char buf[256];
    va_list ap;
    va_start(ap, fmt);
    (void)vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    termd_append_qcmd(sess, buf);
}

static void copy_trunc(char *dst, size_t cap, const char *src)
{
    size_t n;
    if (dst == NULL || cap == 0) {
        return;
    }
    if (src == NULL) {
        dst[0] = '\0';
        return;
    }
    n = strlen(src);
    if (n >= cap) {
        n = cap - 1u;
    }
    memmove(dst, src, n);
    dst[n] = '\0';
}

static void termd_append_view(TermdSession *sess, const char *fmt, ...)
{
    va_list ap;
    if (sess->view_line_count >= TERMD_VIEW_MAX) {
        return;
    }
    va_start(ap, fmt);
    (void)vsnprintf(sess->view_lines[sess->view_line_count++],
                    sizeof(sess->view_lines[0]), fmt, ap);
    va_end(ap);
}

static void termd_append_sql(TermdSession *sess, const char *fmt, ...)
{
    va_list ap;
    size_t i;
    if (sess->sql_line_count >= TERMD_SQL_ROWS_MAX) {
        for (i = 1u; i < TERMD_SQL_ROWS_MAX; i++) {
            memcpy(sess->sql_lines[i - 1u], sess->sql_lines[i],
                   sizeof(sess->sql_lines[0]));
        }
        sess->sql_line_count = TERMD_SQL_ROWS_MAX - 1u;
    }
    va_start(ap, fmt);
    (void)vsnprintf(sess->sql_lines[sess->sql_line_count++],
                    sizeof(sess->sql_lines[0]), fmt, ap);
    va_end(ap);
}

static void termd_set_status(TermdSession *sess, int is_err,
                             const char *fmt, ...)
{
    va_list ap;
    sess->status_is_error = is_err;
    va_start(ap, fmt);
    (void)vsnprintf(sess->status_msg, sizeof(sess->status_msg), fmt, ap);
    va_end(ap);
}

static void termd_record_cmd_hist(TermdSession *sess, const char *cmd)
{
    size_t i;
    if (cmd == NULL || cmd[0] == '\0') {
        return;
    }
    if (sess->cmd_hist_count > 0
            && strcmp(sess->cmd_hist[sess->cmd_hist_count - 1u], cmd) == 0) {
        sess->cmd_hist_cursor = (int)sess->cmd_hist_count;
        return;
    }
    if (sess->cmd_hist_count >= TERMD_HIST_MAX) {
        for (i = 1u; i < TERMD_HIST_MAX; i++) {
            memcpy(sess->cmd_hist[i - 1u], sess->cmd_hist[i],
                   sizeof(sess->cmd_hist[0]));
        }
        sess->cmd_hist_count = TERMD_HIST_MAX - 1u;
    }
    snprintf(sess->cmd_hist[sess->cmd_hist_count++],
             sizeof(sess->cmd_hist[0]), "%s", cmd);
    sess->cmd_hist_cursor = (int)sess->cmd_hist_count;
}

static void termd_record_sql_hist(TermdSession *sess, const char *sql)
{
    size_t i;
    if (sql == NULL || sql[0] == '\0') {
        return;
    }
    if (sess->sql_hist_count >= TERMD_HIST_MAX) {
        for (i = 1u; i < TERMD_HIST_MAX; i++) {
            memcpy(sess->sql_hist[i - 1u], sess->sql_hist[i],
                   sizeof(sess->sql_hist[0]));
        }
        sess->sql_hist_count = TERMD_HIST_MAX - 1u;
    }
    snprintf(sess->sql_hist[sess->sql_hist_count++],
             sizeof(sess->sql_hist[0]), "%s", sql);
    sess->sql_hist_cursor = (int)sess->sql_hist_count;
}

static TermdNavFrame *termd_top(TermdSession *sess)
{
    if (sess->stack_depth == 0) {
        sess->stack_depth = 1u;
        memset(&sess->stack[0], 0, sizeof(sess->stack[0]));
        sess->stack[0].id = SCREEN_MAIN;
    }
    return &sess->stack[sess->stack_depth - 1u];
}

static void termd_push_screen(TermdSession *sess, IbmiScreenId id,
                              const char *arg1, const char *arg2)
{
    TermdNavFrame *f;
    if (sess->stack_depth >= TERMD_STACK_MAX) {
        sess->stack_depth = TERMD_STACK_MAX - 1u;
    }
    f = &sess->stack[sess->stack_depth++];
    memset(f, 0, sizeof(*f));
    f->id = id;
    if (arg1 != NULL) {
        copy_trunc(f->arg1, sizeof(f->arg1), arg1);
    }
    if (arg2 != NULL) {
        copy_trunc(f->arg2, sizeof(f->arg2), arg2);
    }
}

static void termd_pop_screen(TermdSession *sess)
{
    if (sess->stack_depth > 1u) {
        sess->stack_depth--;
        sess->status_msg[0] = '\0';
        sess->status_is_error = 0;
    } else {
        termd_set_status(sess, 0,
                         "Use option 90 or type SIGNOFF to sign off.");
    }
}

static void resolve_default_ppcrun(const char *argv0, char *out, size_t cap)
{
    const char *env_p = getenv("IBMI_PPCRUN");
    if (env_p != NULL && env_p[0] != '\0') {
        snprintf(out, cap, "%s", env_p);
        return;
    }
    if (argv0 != NULL) {
        const char *slash = strrchr(argv0, '/');
        if (slash != NULL) {
            size_t dlen = (size_t)(slash - argv0);
            char cand[512];
            if (dlen + 8u < sizeof(cand)) {
                memcpy(cand, argv0, dlen);
                snprintf(cand + dlen, sizeof(cand) - dlen, "/ppcrun");
                if (access(cand, X_OK) == 0) {
                    snprintf(out, cap, "%s", cand);
                    return;
                }
            }
        }
    }
    snprintf(out, cap, "ppcrun");
}

static long current_cpu_ms(void)
{
    struct rusage ru;
    if (getrusage(RUSAGE_SELF, &ru) != 0) {
        return 0;
    }
    return (long)(ru.ru_utime.tv_sec * 1000L + ru.ru_utime.tv_usec / 1000L
                  + ru.ru_stime.tv_sec * 1000L + ru.ru_stime.tv_usec / 1000L);
}

static long current_rss_kib(void)
{
    FILE *f = fopen("/proc/self/statm", "rb");
    long total_pages = 0, rss_pages = 0;
    if (f != NULL) {
        if (fscanf(f, "%ld %ld", &total_pages, &rss_pages) == 2 && rss_pages > 0) {
            long page_sz = sysconf(_SC_PAGESIZE);
            fclose(f);
            if (page_sz > 0) {
                return (rss_pages * page_sz) / 1024L;
            }
        }
        fclose(f);
    }
    {
        struct rusage ru;
        if (getrusage(RUSAGE_SELF, &ru) == 0) {
            return ru.ru_maxrss;
        }
    }
    return 0;
}

/* ---- Library & Object Inspection Helpers ---- */

static const char *resolve_lib_entry(const TermdSession *sess,
                                     const char *name,
                                     char *lib_name_out, size_t lib_name_cap)
{
    size_t i;
    if (name == NULL || name[0] == '\0'
            || strcasecmp(name, "*LIBL") == 0
            || strcasecmp(name, "*ALL") == 0) {
        if (sess->job.curlib[0] != '\0') {
            for (i = 0; i < sess->job.libl.count; i++) {
                const IbmiLibEntry *e = &sess->job.libl.entries[i];
                if (e->name[0] != '\0'
                        && strcasecmp(e->name, sess->job.curlib) == 0) {
                    if (lib_name_out != NULL) {
                        snprintf(lib_name_out, lib_name_cap, "%s", e->name);
                    }
                    return e->path;
                }
            }
        }
        if (sess->job.libl.count > 0) {
            const IbmiLibEntry *e = &sess->job.libl.entries[0];
            if (lib_name_out != NULL) {
                snprintf(lib_name_out, lib_name_cap, "%s",
                         e->name[0] ? e->name : "*LIBL");
            }
            return e->path;
        }
        return NULL;
    }
    for (i = 0; i < sess->job.libl.count; i++) {
        const IbmiLibEntry *e = &sess->job.libl.entries[i];
        if (e->name[0] != '\0' && strcasecmp(e->name, name) == 0) {
            if (lib_name_out != NULL) {
                snprintf(lib_name_out, lib_name_cap, "%s", e->name);
            }
            return e->path;
        }
    }
    if (lib_name_out != NULL) {
        snprintf(lib_name_out, lib_name_cap, "%.31s", name);
    }
    return name;
}

static void format_store_field_val(const uint8_t *rec, uint32_t rec_len,
                                   const IbmiStoreField *fld,
                                   char *out, size_t out_cap)
{
    if (fld->type == IBMI_FIELD_PACKED || fld->type == IBMI_FIELD_ZONED
            || fld->type == IBMI_FIELD_BIN) {
        int64_t val = 0;
        if (ibmi_sql_decode_store_field_num(rec, rec_len, fld, &val) != 0) {
            snprintf(out, out_cap, "?");
            return;
        }
        if (fld->decimals > 0) {
            int64_t div = 1;
            unsigned d;
            int neg = (val < 0);
            uint64_t mag = neg ? (uint64_t)(-(val + 1)) + 1u : (uint64_t)val;
            for (d = 0; d < fld->decimals && d < 12u; d++) {
                div *= 10;
            }
            snprintf(out, out_cap, "%s%" PRIu64 ".%0*" PRIu64,
                     neg ? "-" : "",
                     mag / (uint64_t)div,
                     (int)fld->decimals,
                     mag % (uint64_t)div);
        } else {
            snprintf(out, out_cap, "%" PRId64, val);
        }
        return;
    }
    if (ibmi_sql_decode_store_field_str(rec, rec_len, fld,
                                        out, out_cap) != 0) {
        snprintf(out, out_cap, "?");
    }
}

static void populate_object_view(TermdSession *sess, const char *lib_name,
                                 const IbmiObjInfo *obj)
{
    char err[256];
    sess->view_line_count = 0;
    snprintf(sess->view_title, sizeof(sess->view_title),
             "Object: %s/%s  Type: %s  Size: %" PRIu64 " B",
             lib_name[0] ? lib_name : "*LIBL", obj->name,
             ibmi_obj_kind_name(obj->kind), obj->size_bytes);

    if (obj->kind == IBMI_OBJ_FILE_PF || obj->kind == IBMI_OBJ_FILE_LF) {
        IbmiStore *store = NULL;
        uint8_t *def_row = NULL;
        int is_native = 0;
        char path[512];
        int rc;

        err[0] = '\0';
        rc = ibmi_libl_load_db_file(&sess->job.libl,
                                    (lib_name[0] && lib_name[0] != '*')
                                    ? lib_name : NULL,
                                    obj->name, IBMI_STORE_INPUT,
                                    &store, &def_row, &is_native,
                                    NULL, 0, path, sizeof(path),
                                    err, sizeof(err));
        free(def_row);
        if (rc == 0 && !is_native) {
            if (ibmi_store_open(path, IBMI_STORE_INPUT, &store,
                                err, sizeof(err)) != IBMI_STORE_OK) {
                store = NULL;
            }
        }
        if (store == NULL) {
            termd_append_view(sess, "Cannot open file %s: %s",
                              obj->name, err[0] ? err : "not found");
            return;
        }
        {
            const IbmiStoreLayout *lay = ibmi_store_layout(store);
            uint8_t *rec = NULL;
            uint64_t rrn = 0;
            size_t fi, shown = 0;

            termd_append_view(sess,
                "Format: %-12s RecLen: %u  Fields: %zu  Keys: %zu  Rows: %" PRIu64,
                lay->format, (unsigned)lay->record_length,
                lay->field_count, lay->key_count,
                (uint64_t)ibmi_store_record_count(store));
            termd_append_view(sess, "Fields:");
            for (fi = 0; fi < lay->field_count && fi < 24u; fi++) {
                const IbmiStoreField *f = &lay->fields[fi];
                termd_append_view(sess, "  %-12s type=%c off=%-4u len=%-4u dec=%u,%u",
                                  f->name, (char)f->type,
                                  (unsigned)f->offset, (unsigned)f->length,
                                  (unsigned)f->digits, (unsigned)f->decimals);
            }
            termd_append_view(sess, "--- Sample Rows (up to 15) ---");
            if (lay->record_length > 0) {
                rec = (uint8_t *)malloc(lay->record_length);
            }
            if (rec != NULL) {
                (void)ibmi_store_rewind(store);
                while (shown < 15u
                        && ibmi_store_read(store, rec, lay->record_length,
                                           &rrn) == IBMI_STORE_OK) {
                    char row_txt[TERMD_LINE_WIDTH + 1u];
                    size_t pos = 0;
                    int w = snprintf(row_txt, sizeof(row_txt), "#%-3" PRIu64 " ",
                                     rrn);
                    if (w > 0) {
                        pos = (size_t)w;
                    }
                    for (fi = 0; fi < lay->field_count && pos + 4u < sizeof(row_txt);
                         fi++) {
                        char fval[48];
                        format_store_field_val(rec, lay->record_length,
                                               &lay->fields[fi],
                                               fval, sizeof(fval));
                        w = snprintf(row_txt + pos, sizeof(row_txt) - pos,
                                     "%s%s=%.18s", fi == 0 ? "" : " | ",
                                     lay->fields[fi].name, fval);
                        if (w > 0) {
                            pos += (size_t)w;
                            if (pos >= sizeof(row_txt)) {
                                pos = sizeof(row_txt) - 1u;
                            }
                        }
                    }
                    termd_append_view(sess, "%s", row_txt);
                    shown++;
                }
                free(rec);
            }
            if (shown == 0) {
                termd_append_view(sess, "(0 active rows)");
            }
        }
        (void)ibmi_store_close(store);
        return;
    }

    if (obj->kind == IBMI_OBJ_FILE_DSPF) {
        IbmiDspFile *dspf = NULL;
        int is_native = 0;
        char path[512];
        int rc;
        err[0] = '\0';
        rc = ibmi_libl_load_dspf(&sess->job.libl,
                                 (lib_name[0] && lib_name[0] != '*')
                                 ? lib_name : NULL,
                                 obj->name, &dspf, &is_native,
                                 NULL, 0, path, sizeof(path),
                                 err, sizeof(err));
        if (rc == 0 && !is_native) {
            dspf = ibmi_dsp_file_new();
            if (dspf != NULL
                    && ibmi_dsp_parse_file(dspf, path, NULL, 0,
                                           err, sizeof(err)) != 0) {
                ibmi_dsp_file_free(dspf);
                dspf = NULL;
            }
        }
        if (dspf == NULL) {
            termd_append_view(sess, "Cannot load DSPF %s: %s",
                              obj->name, err[0] ? err : "not found");
            return;
        }
        termd_append_view(sess, "Display File: %s  Screen: %ux%u  Formats: %u  INDARA: %s",
                          dspf->name, (unsigned)dspf->rows, (unsigned)dspf->cols,
                          (unsigned)dspf->format_count,
                          dspf->indara ? "YES" : "NO");
        {
            size_t fi, j;
            for (fi = 0; fi < dspf->format_count; fi++) {
                const IbmiDspFormat *fmt = &dspf->formats[fi];
                termd_append_view(sess, "Format %-10s buf=%-4u fields=%-2u keys=%-2u %s%s",
                                  fmt->name, (unsigned)fmt->buffer_length,
                                  (unsigned)fmt->field_count,
                                  (unsigned)fmt->key_count,
                                  fmt->is_sfl ? "[SFL] " : "",
                                  fmt->is_sflctl ? "[SFLCTL]" : "");
                for (j = 0; j < fmt->field_count; j++) {
                    const IbmiDspField *f = &fmt->fields[j];
                    if (f->entry_kind != IBMI_DSP_ENTRY_FIELD) {
                        continue;
                    }
                    termd_append_view(sess, "    %-12s (%2u,%2u) len=%-3u use=%c type=%c",
                                      f->name, (unsigned)f->row,
                                      (unsigned)f->col, (unsigned)f->length,
                                      (char)f->usage,
                                      f->buffer_type ? f->buffer_type : 'A');
                }
            }
        }
        ibmi_dsp_file_free(dspf);
        return;
    }

    if (obj->kind == IBMI_OBJ_DTAARA) {
        IbmiDtaara da;
        int is_native = 0;
        char path[512];
        int rc;
        memset(&da, 0, sizeof(da));
        err[0] = '\0';
        rc = ibmi_libl_load_dtaara(&sess->job.libl,
                                   (lib_name[0] && lib_name[0] != '*')
                                   ? lib_name : NULL,
                                   obj->name, &da, &is_native,
                                   NULL, 0, path, sizeof(path),
                                   err, sizeof(err));
        if (rc != 0) {
            termd_append_view(sess, "Cannot load *DTAARA %s: %s",
                              obj->name, err[0] ? err : "not found");
            return;
        }
        if (is_native) {
            char txt[64];
            size_t k, n = da.length < sizeof(txt) - 1u
                          ? da.length : sizeof(txt) - 1u;
            for (k = 0; k < n; k++) {
                uint8_t b = da.value[k];
                txt[k] = (b >= 0x20u && b <= 0x7Eu) ? (char)b : '.';
            }
            txt[n] = '\0';
            termd_append_view(sess, "Native *DTAARA: type=0x%02X len=%u dec=%u,%u",
                              (unsigned)da.type, (unsigned)da.length,
                              (unsigned)da.digits, (unsigned)da.decimals);
            termd_append_view(sess, "Raw preview: %s", txt);
        } else {
            FILE *f = fopen(path, "rb");
            char buf[256];
            termd_append_view(sess, "Sidecar *DTAARA path: %s", path);
            if (f != NULL) {
                size_t n = fread(buf, 1u, sizeof(buf) - 1u, f);
                buf[n] = '\0';
                trim_inplace(buf);
                fclose(f);
                termd_append_view(sess, "Value: %s", buf);
            }
        }
        return;
    }

    termd_append_view(sess, "Object Name : %s", obj->name);
    termd_append_view(sess, "Library     : %s", lib_name);
    termd_append_view(sess, "Object Type : %s", ibmi_obj_kind_name(obj->kind));
    termd_append_view(sess, "Size (bytes): %" PRIu64, obj->size_bytes);
    if (obj->kind == IBMI_OBJ_PGM || obj->kind == IBMI_OBJ_PGM_SO) {
        termd_append_view(sess, "Execution   : %s",
                          obj->kind == IBMI_OBJ_PGM_SO
                          ? "Native Linux .pgm.so (ibmi_job_call_native)"
                          : "PowerPC-AS *PGM via ppcrun");
        termd_append_view(sess, "Tip: Use option 12 (or C) in WRKOBJPDM to CALL this program.");
    }
}

/* ---- Interactive STRSQL Engine (SELECT + DDL/DML) ---- */

static int strsql_run_select(TermdSession *sess, const char *sql_text)
{
    const char *p = sql_text;
    char sel_cols[16][32];
    size_t n_sel_cols = 0;
    int select_star = 0;
    char tbl_part1[64] = {0}, tbl_part2[64] = {0};
    const char *lib_hint = NULL;
    const char *tbl_name = NULL;
    int has_where = 0;
    char where_col[32] = {0};
    IbmiSqlCmpOp where_op = IBMI_SQL_CMP_EQ;
    int where_is_num = 0;
    int64_t where_num = 0;
    unsigned where_scale = 0;
    char where_str[128] = {0};
    size_t row_limit = 64u;
    IbmiStoreHandle *pg_h = NULL;
    IbmiStore *local_store = NULL;
    const IbmiStoreLayout *lay = NULL;
    char err[256];

    if (ibmi_sql_expect_kw(&p, "SELECT") != 0) {
        return -1;
    }
    ibmi_sql_skip_ws(&p);
    if (*p == '*') {
        select_star = 1;
        p++;
    } else {
        while (n_sel_cols < 16u) {
            if (ibmi_sql_read_ident(&p, sel_cols[n_sel_cols],
                                    sizeof(sel_cols[0])) != 0) {
                termd_append_sql(sess, "SQL ERROR: expected column name in SELECT list");
                termd_set_status(sess, 1, "SQL syntax error in SELECT list.");
                return -1;
            }
            n_sel_cols++;
            ibmi_sql_skip_ws(&p);
            if (*p == ',') {
                p++;
                continue;
            }
            break;
        }
    }
    if (ibmi_sql_expect_kw(&p, "FROM") != 0) {
        termd_append_sql(sess, "SQL ERROR: expected FROM clause");
        termd_set_status(sess, 1, "SQL syntax error: missing FROM.");
        return -1;
    }
    if (ibmi_sql_read_ident(&p, tbl_part1, sizeof(tbl_part1)) != 0) {
        termd_append_sql(sess, "SQL ERROR: expected table name after FROM");
        termd_set_status(sess, 1, "SQL syntax error: missing table.");
        return -1;
    }
    ibmi_sql_skip_ws(&p);
    if (*p == '.' || *p == '/') {
        p++;
        if (ibmi_sql_read_ident(&p, tbl_part2, sizeof(tbl_part2)) != 0) {
            termd_append_sql(sess, "SQL ERROR: expected table after qualifier");
            termd_set_status(sess, 1, "SQL syntax error after qualifier.");
            return -1;
        }
        lib_hint = tbl_part1;
        tbl_name = tbl_part2;
    } else {
        tbl_name = tbl_part1;
    }

    if (ibmi_sql_peek_kw(p, "WHERE")) {
        (void)ibmi_sql_expect_kw(&p, "WHERE");
        has_where = 1;
        if (ibmi_sql_read_ident(&p, where_col, sizeof(where_col)) != 0
                || ibmi_sql_read_cmp_op(&p, &where_op) != 0) {
            termd_append_sql(sess, "SQL ERROR: invalid WHERE predicate");
            termd_set_status(sess, 1, "Invalid WHERE predicate.");
            return -1;
        }
        ibmi_sql_skip_ws(&p);
        if (*p == '\'') {
            if (ibmi_sql_read_string_lit(&p, where_str, sizeof(where_str)) != 0) {
                termd_append_sql(sess, "SQL ERROR: invalid string literal");
                termd_set_status(sess, 1, "Invalid WHERE string literal.");
                return -1;
            }
            where_is_num = 0;
        } else if (ibmi_sql_read_decimal_lit(&p, &where_num, &where_scale) == 0) {
            where_is_num = 1;
        } else {
            termd_append_sql(sess, "SQL ERROR: expected literal in WHERE");
            termd_set_status(sess, 1, "Expected literal in WHERE.");
            return -1;
        }
    }

    if (ibmi_sql_peek_kw(p, "FETCH")) {
        int64_t nlim = 0;
        unsigned sc = 0;
        (void)ibmi_sql_expect_kw(&p, "FETCH");
        if (ibmi_sql_peek_kw(p, "FIRST")) {
            (void)ibmi_sql_expect_kw(&p, "FIRST");
        }
        if (ibmi_sql_read_decimal_lit(&p, &nlim, &sc) == 0 && nlim > 0) {
            row_limit = (size_t)nlim;
            if (row_limit > 100u) {
                row_limit = 100u;
            }
        }
    } else if (ibmi_sql_peek_kw(p, "LIMIT")) {
        int64_t nlim = 0;
        unsigned sc = 0;
        (void)ibmi_sql_expect_kw(&p, "LIMIT");
        if (ibmi_sql_read_decimal_lit(&p, &nlim, &sc) == 0 && nlim > 0) {
            row_limit = (size_t)nlim;
            if (row_limit > 100u) {
                row_limit = 100u;
            }
        }
    }

    /* Try PostgreSQL backend first if connected, then local *LIBL / .savf. */
    err[0] = '\0';
    if (sess->pg != NULL) {
        const char *schema = ibmi_job_resolve_pg_schema(&sess->job, lib_hint, 0,
                                                        NULL, 0u);
        if (schema == NULL || schema[0] == '\0') {
            schema = "company";
        }
        if (ibmi_store_open_pg_handle(sess->pg, schema, tbl_name,
                                      IBMI_STORE_INPUT, &pg_h,
                                      err, sizeof(err)) == IBMI_STORE_OK) {
            lay = ibmi_store_h_layout(pg_h);
        }
    }
    if (lay == NULL) {
        uint8_t *def_row = NULL;
        int is_native = 0;
        char path[512];
        int rc = ibmi_libl_load_db_file(&sess->job.libl, lib_hint, tbl_name,
                                        IBMI_STORE_INPUT, &local_store,
                                        &def_row, &is_native,
                                        NULL, 0, path, sizeof(path),
                                        err, sizeof(err));
        free(def_row);
        if (rc == 0 && !is_native) {
            if (ibmi_store_open(path, IBMI_STORE_INPUT, &local_store,
                                err, sizeof(err)) != IBMI_STORE_OK) {
                local_store = NULL;
            }
        }
        if (local_store != NULL) {
            lay = ibmi_store_layout(local_store);
        }
    }
    if (lay == NULL) {
        termd_append_sql(sess, "SQL0204: Table %s%s%s not found in *LIBL%s.",
                         lib_hint ? lib_hint : "", lib_hint ? "/" : "",
                         tbl_name, sess->pg ? " or PostgreSQL" : "");
        termd_set_status(sess, 1, "SQL0204: %s not found.", tbl_name);
        termd_log(sess->cfg, "ERROR", "sql", "op=SELECT msgid=SQL0204",
                  "Table %s%s%s not found in *LIBL%s",
                  lib_hint ? lib_hint : "", lib_hint ? "/" : "",
                  tbl_name, sess->pg ? " or PostgreSQL" : "");
        return -1;
    }

    /* Resolve projected columns */
    {
        size_t col_idx[16];
        size_t n_cols = 0;
        int where_idx = -1;
        size_t i, matched = 0;
        char hdr[TERMD_LINE_WIDTH + 1u];
        char sep[TERMD_LINE_WIDTH + 1u];
        size_t pos = 0;
        uint8_t *rec = NULL;
        uint64_t rrn = 0;

        if (select_star) {
            for (i = 0; i < lay->field_count && n_cols < 6u; i++) {
                col_idx[n_cols++] = i;
            }
        } else {
            for (i = 0; i < n_sel_cols; i++) {
                size_t j;
                int found = -1;
                for (j = 0; j < lay->field_count; j++) {
                    if (strcasecmp(lay->fields[j].name, sel_cols[i]) == 0) {
                        found = (int)j;
                        break;
                    }
                }
                if (found < 0) {
                    termd_append_sql(sess, "SQL0206: Column %s not in %s.",
                                     sel_cols[i], tbl_name);
                    termd_set_status(sess, 1, "SQL0206: column %s not found.",
                                     sel_cols[i]);
                    if (pg_h) (void)ibmi_store_h_close(pg_h);
                    if (local_store) (void)ibmi_store_close(local_store);
                    return -1;
                }
                col_idx[n_cols++] = (size_t)found;
            }
        }
        if (has_where) {
            for (i = 0; i < lay->field_count; i++) {
                if (strcasecmp(lay->fields[i].name, where_col) == 0) {
                    where_idx = (int)i;
                    break;
                }
            }
            if (where_idx < 0) {
                termd_append_sql(sess, "SQL0206: WHERE column %s not found.",
                                 where_col);
                termd_set_status(sess, 1, "SQL0206: WHERE column not found.");
                if (pg_h) (void)ibmi_store_h_close(pg_h);
                if (local_store) (void)ibmi_store_close(local_store);
                return -1;
            }
        }

        sess->sql_line_count = 0;
        {
            size_t col_w = n_cols > 0 ? (TERMD_LINE_WIDTH - (n_cols - 1u)) / n_cols : 12u;
            if (col_w < 8u) {
                col_w = 8u;
            }
            if (col_w > 24u) {
                col_w = 24u;
            }
            hdr[0] = '\0';
            sep[0] = '\0';
            for (i = 0; i < n_cols && pos < TERMD_LINE_WIDTH; i++) {
                int w = snprintf(hdr + pos, sizeof(hdr) - pos,
                                 "%s%-*.*s", i == 0 ? "" : " ",
                                 (int)col_w, (int)col_w,
                                 lay->fields[col_idx[i]].name);
                if (w > 0) {
                    size_t k;
                    for (k = 0; k < (size_t)w && pos + k < TERMD_LINE_WIDTH; k++) {
                        sep[pos + k] = (i > 0 && k == 0) ? ' ' : '-';
                    }
                    pos += (size_t)w;
                    if (pos > TERMD_LINE_WIDTH) {
                        pos = TERMD_LINE_WIDTH;
                    }
                    sep[pos] = '\0';
                }
            }
            termd_append_sql(sess, "%s", hdr);
            termd_append_sql(sess, "%s", sep);

            rec = (uint8_t *)malloc(lay->record_length > 0 ? lay->record_length : 1u);
            if (rec != NULL) {
                if (pg_h != NULL) {
                    (void)ibmi_store_h_rewind(pg_h);
                } else {
                    (void)ibmi_store_rewind(local_store);
                }
                while (matched < row_limit) {
                    IbmiStoreStatus st = pg_h != NULL
                        ? ibmi_store_h_read(pg_h, rec, lay->record_length, &rrn)
                        : ibmi_store_read(local_store, rec, lay->record_length, &rrn);
                    if (st != IBMI_STORE_OK) {
                        break;
                    }
                    if (has_where) {
                        const IbmiStoreField *wf = &lay->fields[where_idx];
                        int pass = 0;
                        if (where_is_num) {
                            int64_t lv = 0, rv = 0;
                            if (ibmi_sql_decode_store_field_num(rec, lay->record_length,
                                                                wf, &lv) == 0
                                    && ibmi_sql_rescale_int64(where_num, where_scale,
                                                              wf->decimals, &rv) == 0) {
                                int cmp = (lv < rv) ? -1 : (lv > rv ? 1 : 0);
                                pass = ibmi_sql_eval_cmp_int(cmp, where_op);
                            }
                        } else {
                            char ls[128];
                            if (ibmi_sql_decode_store_field_str(rec, lay->record_length,
                                                                wf, ls, sizeof(ls)) == 0) {
                                if (where_op == IBMI_SQL_CMP_LIKE) {
                                    pass = ibmi_sql_like_match(ls, where_str, 1);
                                } else {
                                    pass = ibmi_sql_eval_cmp_int(
                                        strcasecmp(ls, where_str), where_op);
                                }
                            }
                        }
                        if (!pass) {
                            continue;
                        }
                    }
                    {
                        char rline[TERMD_LINE_WIDTH + 1u];
                        size_t rpos = 0;
                        rline[0] = '\0';
                        for (i = 0; i < n_cols && rpos < TERMD_LINE_WIDTH; i++) {
                            char cell[64];
                            int w;
                            format_store_field_val(rec, lay->record_length,
                                                   &lay->fields[col_idx[i]],
                                                   cell, sizeof(cell));
                            w = snprintf(rline + rpos, sizeof(rline) - rpos,
                                         "%s%-*.*s", i == 0 ? "" : " ",
                                         (int)col_w, (int)col_w, cell);
                            if (w > 0) {
                                rpos += (size_t)w;
                                if (rpos > TERMD_LINE_WIDTH) {
                                    rpos = TERMD_LINE_WIDTH;
                                }
                            }
                        }
                        termd_append_sql(sess, "%s", rline);
                        matched++;
                    }
                }
                free(rec);
            }
            termd_append_sql(sess, "********  End of data (%zu row(s) returned from %s)  ********",
                             matched, tbl_name);
            termd_set_status(sess, 0, "SELECT returned %zu row(s).", matched);
        }
    }

    if (pg_h != NULL) {
        (void)ibmi_store_h_close(pg_h);
    }
    if (local_store != NULL) {
        (void)ibmi_store_close(local_store);
    }
    return 0;
}

static int termd_strsql_exec(TermdSession *sess, const char *sql_text)
{
    const char *p = sql_text;
    char err[256];
    size_t stmts = 0;
    const char *lib_dir;

    if (sql_text == NULL) {
        return 0;
    }
    ibmi_sql_skip_ws(&p);
    if (*p == '\0') {
        return 0;
    }
    termd_record_sql_hist(sess, p);
    termd_log_job(sess, "STRSQL: %.55s", p);

    if (ibmi_sql_peek_kw(p, "SELECT")) {
        return strsql_run_select(sess, p);
    }

    lib_dir = resolve_lib_entry(sess, NULL, NULL, 0);
    if (lib_dir == NULL) {
        termd_append_sql(sess, "SQL ERROR: no writable library directory in *LIBL.");
        termd_set_status(sess, 1, "No library directory in *LIBL.");
        termd_log(sess->cfg, "ERROR", "sql", "op=STRSQL",
                  "no writable library directory in *LIBL");
        return -1;
    }
    err[0] = '\0';
    if (ibmi_sql_exec_script(lib_dir, p, &stmts, err, sizeof(err)) != 0) {
        termd_append_sql(sess, "SQL ERROR: %s", err);
        termd_set_status(sess, 1, "SQL failed: %.56s", err);
        termd_log(sess->cfg, "ERROR", "sql", "op=STRSQL", "%s", err);
        return -1;
    }
    termd_append_sql(sess, "Statement executed (%zu statement(s)) in %s.",
                     stmts, lib_dir);
    termd_set_status(sess, 0, "SQL statement complete (%zu).", stmts);
    return 0;
}

/* ---- Built-in Commands ---- */

static int read_entire_file(const char *path, char **out,
                            char *err, size_t err_size)
{
    FILE *f = fopen(path, "rb");
    char *buf;
    size_t len = 0, cap = 4096u;
    if (f == NULL) {
        snprintf(err, err_size, "cannot open %s: %s", path, strerror(errno));
        return -1;
    }
    buf = (char *)malloc(cap);
    if (buf == NULL) {
        fclose(f);
        snprintf(err, err_size, "out of memory");
        return -1;
    }
    for (;;) {
        size_t avail = cap - len - 1u;
        size_t n;
        if (avail == 0) {
            size_t ncap = cap * 2u;
            char *grown;
            if (ncap > TERMD_MAX_SQL_FILE + 1u) {
                free(buf);
                fclose(f);
                snprintf(err, err_size, "file exceeds 4 MiB");
                return -1;
            }
            grown = (char *)realloc(buf, ncap);
            if (grown == NULL) {
                free(buf);
                fclose(f);
                snprintf(err, err_size, "out of memory");
                return -1;
            }
            buf = grown;
            cap = ncap;
            avail = cap - len - 1u;
        }
        n = fread(buf + len, 1u, avail, f);
        len += n;
        if (n < avail) {
            if (ferror(f)) {
                free(buf);
                fclose(f);
                snprintf(err, err_size, "read error on %s", path);
                return -1;
            }
            break;
        }
    }
    fclose(f);
    buf[len] = '\0';
    *out = buf;
    return 0;
}

static int termd_is_networked_mode(IbmiTermMode mode)
{
    return mode == IBMI_TERM_WEBSOCKET
        || mode == IBMI_TERM_TCP_NDJSON
        || mode == IBMI_TERM_TCP_TN5250;
}

static int termd_is_safe_ident(const char *s)
{
    size_t i;
    if (s == NULL || s[0] == '\0' || strlen(s) > 10u) return 0;
    if (strcmp(s, ".") == 0 || strcmp(s, "..") == 0) return 0;
    for (i = 0u; s[i] != '\0'; i++) {
        unsigned char c = (unsigned char)s[i];
        if (!(isalnum(c) || c == '_' || c == '@' || c == '#' || c == '$' || c == '*')) {
            return 0;
        }
    }
    return 1;
}

static int termd_path_within_root(const char *root, const char *cand)
{
    char real_root[4096], real_cand[4096];
    size_t rlen;
    if (root == NULL || root[0] == '\0' || cand == NULL || cand[0] == '\0') return 0;
    if (realpath(root, real_root) == NULL || realpath(cand, real_cand) == NULL) return 0;
    rlen = strlen(real_root);
    if (strcmp(real_cand, real_root) == 0) return 1;
    if (rlen == 1u && real_root[0] == '/') return real_cand[0] == '/';
    return strncmp(real_cand, real_root, rlen) == 0 && real_cand[rlen] == '/';
}

static void termd_reap_child_bounded(pid_t pid, int force_terminate)
{
    int status = 0;
    int tries;
    if (pid <= 0) return;
    if (force_terminate) {
        (void)kill(-pid, SIGTERM);
        (void)kill(pid, SIGTERM);
        for (tries = 0; tries < 20; tries++) {
            pid_t w = waitpid(pid, &status, WNOHANG);
            if (w == pid || (w < 0 && errno == ECHILD)) return;
            {
                struct timespec ts;
                ts.tv_sec = 0;
                ts.tv_nsec = 50000000L;
                (void)nanosleep(&ts, NULL);
            }
        }
        (void)kill(-pid, SIGKILL);
        (void)kill(pid, SIGKILL);
    }
    while (waitpid(pid, &status, 0) < 0 && errno == EINTR) {}
}

static int bridge_ws_to_ppcrun(int ws_in_fd, int ws_out_fd,
                               int child_in_fd, int child_out_fd)
{
    char *child_buf = (char *)malloc(65536u);
    char *ws_buf = (char *)malloc(16384u);
    int child_eof = 0;
    int ws_closed = 0;
    char werr[128];

    if (child_buf == NULL || ws_buf == NULL) {
        free(child_buf);
        free(ws_buf);
        return -1;
    }
    while (!child_eof && !ws_closed && !g_termd_stop) {
        struct pollfd pfds[2];
        nfds_t nfds = 0;
        int idx_child = -1, idx_ws = -1;
        int prc;

        pfds[nfds].fd = child_out_fd;
        pfds[nfds].events = POLLIN;
        pfds[nfds].revents = 0;
        idx_child = (int)nfds++;

        if (!ws_closed && ws_in_fd >= 0) {
            pfds[nfds].fd = ws_in_fd;
            pfds[nfds].events = POLLIN;
            pfds[nfds].revents = 0;
            idx_ws = (int)nfds++;
        }
        prc = poll(pfds, nfds, 1000);
        if (prc < 0) {
            if (errno == EINTR) {
                continue;
            }
            break;
        }
        if (prc == 0) {
            continue;
        }
        if (idx_child >= 0 && (pfds[idx_child].revents & (POLLIN | POLLHUP)) != 0) {
            size_t len = 0;
            int rrc = termd_read_line_fd(child_out_fd, child_buf, 65536u, &len);
            if (rrc != 0) {
                child_eof = 1;
            } else if (len > 0 && strstr(child_buf, "\"type\":\"exit\"") == NULL) {
                if (ibmi_term_ws_write_text(ws_out_fd, child_buf, len,
                                            werr, sizeof(werr)) != 0) {
                    ws_closed = 1;
                    break;
                }
            }
        }
        if (idx_ws >= 0 && (pfds[idx_ws].revents & (POLLIN | POLLHUP)) != 0) {
            size_t wlen = 0;
            int rrc = ibmi_term_ws_read_text(ws_in_fd, ws_buf, 16383u,
                                             &wlen, werr, sizeof(werr));
            if (rrc != 0) {
                static const char quit_cmd[] = "{\"type\":\"quit\"}\n";
                (void)termd_write_all_fd(child_in_fd, quit_cmd,
                                         sizeof(quit_cmd) - 1u);
                ws_closed = 1;
            } else if (wlen > 0) {
                if (ws_buf[wlen - 1u] != '\n') {
                    ws_buf[wlen++] = '\n';
                }
                if (termd_write_all_fd(child_in_fd, ws_buf, wlen) != 0) {
                    child_eof = 1;
                }
            }
        }
    }
    free(child_buf);
    free(ws_buf);
    return (ws_closed || g_termd_stop) ? 1 : 0;
}

static void termd_set_cloexec(int fd)
{
    int fl;
    if (fd < 0) return;
    fl = fcntl(fd, F_GETFD);
    if (fl >= 0) {
        (void)fcntl(fd, F_SETFD, fl | FD_CLOEXEC);
    }
}

static int spawn_ppcrun_for_call(TermdSession *sess, const char *target_spec,
                                 const char *const *pep_args, size_t n_pep_args)
{
    const char *argv[128];
    char lib_specs[TERMD_MAX_LIBS][600];
    char pep_arg_bufs[16][300];
    size_t argc = 0;
    size_t i;
    pid_t pid;
    int status = 0;
    int use_ws_bridge = (sess->mode == IBMI_TERM_WEBSOCKET);
    int to_child[2] = { -1, -1 };
    int from_child[2] = { -1, -1 };
    int pg_pipe[2] = { -1, -1 };
    int pass_pg_fd = (sess->cfg->pg_conninfo != NULL && sess->cfg->pg_conninfo[0] != '\0');
    IbmiSafeSpawn sp;
    long t0 = monotonic_ms();
    long elapsed_ms = 0;
    char kv[256];

    if (sess->mode == IBMI_TERM_TCP_TN5250) {
        termd_set_status(sess, 1,
                         "CALL %s: interactive TN5250 ppcrun bridge not supported; use Web5250/NDJSON or compile with ibmic",
                         target_spec);
        return -1;
    }

    argv[argc++] = sess->cfg->ppcrun_path;
    for (i = 0; i < sess->job.libl.count && i < TERMD_MAX_LIBS; i++) {
        const IbmiLibEntry *e = &sess->job.libl.entries[i];
        if (e->name[0] != '\0') {
            snprintf(lib_specs[i], sizeof(lib_specs[i]), "%s=%s",
                     e->name, e->path);
        } else {
            snprintf(lib_specs[i], sizeof(lib_specs[i]), "%s", e->path);
        }
        argv[argc++] = "--lib";
        argv[argc++] = lib_specs[i];
    }
    argv[argc++] = "--pgm";
    argv[argc++] = target_spec;
    for (i = 0u; i < n_pep_args && i < 16u; i++) {
        if (pep_args != NULL && pep_args[i] != NULL && pep_args[i][0] != '\0') {
            snprintf(pep_arg_bufs[i], sizeof(pep_arg_bufs[i]), "str:%s", pep_args[i]);
            argv[argc++] = "--pep-arg";
            argv[argc++] = pep_arg_bufs[i];
        }
    }
    if (sess->job.user[0] != '\0') {
        argv[argc++] = "--job-user";
        argv[argc++] = sess->job.user;
    }
    if (sess->job.curlib[0] != '\0') {
        argv[argc++] = "--curlib";
        argv[argc++] = sess->job.curlib;
    }
    if (sess->job.timestamp_explicit && sess->job.iso_timestamp[0] != '\0') {
        argv[argc++] = "--job-timestamp";
        argv[argc++] = sess->job.iso_timestamp;
    }
    if (pass_pg_fd) {
        /* Deliver PG conninfo via one-shot pipe on fd 3 (never in argv/cmdline
         * or child environment!). */
        argv[argc++] = "--pg-fd";
        argv[argc++] = "3";
        if (sess->job.pg_schema[0] != '\0') {
            argv[argc++] = "--pg-schema";
            argv[argc++] = sess->job.pg_schema;
        } else if (sess->cfg->pg_schema != NULL
                   && sess->cfg->pg_schema[0] != '\0') {
            argv[argc++] = "--pg-schema";
            argv[argc++] = sess->cfg->pg_schema;
        }
        if (sess->job.qtemp_pg_schema[0] != '\0') {
            argv[argc++] = "--qtemp-pg-schema";
            argv[argc++] = sess->job.qtemp_pg_schema;
        }
    }
    if (sess->mode == IBMI_TERM_HEADLESS_NDJSON
            || sess->mode == IBMI_TERM_TCP_NDJSON
            || sess->mode == IBMI_TERM_WEBSOCKET) {
        argv[argc++] = "--dspf-headless";
    } else if (sess->mode == IBMI_TERM_TTY_ANSI && isatty(sess->client_in_fd)) {
        argv[argc++] = "--dspf-tty";
    }
    argv[argc] = NULL;

    if (pass_pg_fd) {
        size_t clen = strlen(sess->cfg->pg_conninfo);
        if (clen >= 2048u || pipe(pg_pipe) != 0) {
            termd_set_status(sess, 1, "CALL pg_pipe() failed");
            return -1;
        }
        termd_set_cloexec(pg_pipe[0]);
        termd_set_cloexec(pg_pipe[1]);
        if (termd_write_all_fd(pg_pipe[1], sess->cfg->pg_conninfo, clen) != 0) {
            close(pg_pipe[0]);
            close(pg_pipe[1]);
            termd_set_status(sess, 1, "CALL pg_pipe write failed");
            return -1;
        }
        close(pg_pipe[1]);
        pg_pipe[1] = -1;
    }

    if (use_ws_bridge) {
        if (pipe(to_child) != 0 || pipe(from_child) != 0) {
            if (to_child[0] >= 0) { close(to_child[0]); close(to_child[1]); }
            if (from_child[0] >= 0) { close(from_child[0]); close(from_child[1]); }
            if (pg_pipe[0] >= 0) { close(pg_pipe[0]); }
            termd_set_status(sess, 1, "CALL pipe() failed: %s", strerror(errno));
            snprintf(kv, sizeof(kv), "kind=ppcrun_obj target=%.80s rc=-1 elapsed_ms=0",
                     target_spec);
            termd_log(sess->cfg, "ERROR", "runtime", kv,
                      "CALL pipe() failed: %s", strerror(errno));
            return -1;
        }
        termd_set_cloexec(to_child[0]);
        termd_set_cloexec(to_child[1]);
        termd_set_cloexec(from_child[0]);
        termd_set_cloexec(from_child[1]);
    }

    if (ibmi_safe_spawn_prepare(argv[0], &sp) != 0) {
        if (use_ws_bridge) {
            close(to_child[0]); close(to_child[1]);
            close(from_child[0]); close(from_child[1]);
        }
        if (pg_pipe[0] >= 0) { close(pg_pipe[0]); }
        termd_set_status(sess, 1, "CALL spawn prepare failed");
        return -1;
    }
    /* Scrub daemon-level IBMI_LIBL/IBMI_PG_SCHEMA/IBMI_USER from child env so
     * ppcrun never resurrects stale daemon env when the session changed *LIBL. */
    if (sp.envp != NULL) {
        size_t r = 0u, w = 0u;
        while (sp.envp[r] != NULL) {
            const char *ev = sp.envp[r];
            if (strncmp(ev, "IBMI_LIBL=", 10u) == 0
                    || strncmp(ev, "IBMI_PG_SCHEMA=", 15u) == 0
                    || strncmp(ev, "IBMI_USER=", 10u) == 0) {
                r++;
                continue;
            }
            sp.envp[w++] = sp.envp[r++];
        }
        sp.envp[w] = NULL;
    }

    ibmi_job_suspend_local_files(&sess->job);
    pid = fork();
    if (pid < 0) {
        ibmi_job_resume_local_files(&sess->job);
        ibmi_safe_spawn_free(&sp);
        if (use_ws_bridge) {
            close(to_child[0]); close(to_child[1]);
            close(from_child[0]); close(from_child[1]);
        }
        if (pg_pipe[0] >= 0) { close(pg_pipe[0]); }
        termd_set_status(sess, 1, "CALL fork() failed: %s", strerror(errno));
        snprintf(kv, sizeof(kv), "kind=ppcrun_obj target=%.80s rc=-1 elapsed_ms=0",
                 target_spec);
        termd_log(sess->cfg, "ERROR", "runtime", kv,
                  "CALL fork() failed: %s", strerror(errno));
        return -1;
    }
    if (pid == 0) {
        int close_from = 3;
        if (use_ws_bridge) {
            if (dup2(to_child[0], STDIN_FILENO) < 0
                    || dup2(from_child[1], STDOUT_FILENO) < 0) {
                _exit(127);
            }
            if (to_child[0] > STDERR_FILENO) close(to_child[0]);
            if (to_child[1] > STDERR_FILENO) close(to_child[1]);
            if (from_child[0] > STDERR_FILENO) close(from_child[0]);
            if (from_child[1] > STDERR_FILENO) close(from_child[1]);
        } else {
            if (sess->client_in_fd >= 0 && sess->client_in_fd != STDIN_FILENO) {
                if (dup2(sess->client_in_fd, STDIN_FILENO) < 0) {
                    _exit(127);
                }
            }
            if (sess->client_out_fd >= 0 && sess->client_out_fd != STDOUT_FILENO) {
                if (dup2(sess->client_out_fd, STDOUT_FILENO) < 0) {
                    _exit(127);
                }
            }
        }
        if (pg_pipe[0] >= 0) {
            if (pg_pipe[0] != 3) {
                if (dup2(pg_pipe[0], 3) < 0) {
                    _exit(127);
                }
            } else {
                int fl = fcntl(3, F_GETFD);
                if (fl < 0 || fcntl(3, F_SETFD, fl & ~FD_CLOEXEC) < 0) {
                    _exit(127);
                }
            }
            close_from = 4;
        }
        ibmi_safe_spawn_close_fds_from(close_from, sp.max_fd);
        (void)setpgid(0, 0);
        execve(sp.exe_path, (char *const *)argv, sp.envp);
        _exit(127);
    }
    ibmi_safe_spawn_free(&sp);
    if (pg_pipe[0] >= 0) {
        close(pg_pipe[0]);
    }
    if (use_ws_bridge) {
        int brc;
        close(to_child[0]);
        close(from_child[1]);
        brc = bridge_ws_to_ppcrun(sess->client_in_fd, sess->client_out_fd,
                                  to_child[1], from_child[0]);
        close(to_child[1]);
        close(from_child[0]);
        if (brc > 0) {
            sess->quit_requested = 1;
            termd_reap_child_bounded(pid, 1);
            ibmi_job_resume_local_files(&sess->job);
            return -1;
        }
    }
    while (waitpid(pid, &status, 0) < 0) {
        if (errno == EINTR) {
            if (g_termd_stop) {
                termd_reap_child_bounded(pid, 1);
                ibmi_job_resume_local_files(&sess->job);
                return -1;
            }
            continue;
        }
        ibmi_job_resume_local_files(&sess->job);
        termd_set_status(sess, 1, "CALL waitpid failed: %s", strerror(errno));
        snprintf(kv, sizeof(kv), "kind=ppcrun_obj target=%.80s rc=-1 elapsed_ms=%ld",
                 target_spec, monotonic_ms() - t0);
        termd_log(sess->cfg, "ERROR", "runtime", kv,
                  "CALL waitpid failed: %s", strerror(errno));
        return -1;
    }
    ibmi_job_resume_local_files(&sess->job);
    elapsed_ms = monotonic_ms() - t0;
    if (elapsed_ms < 0) {
        elapsed_ms = 0;
    }
    if (WIFEXITED(status) && WEXITSTATUS(status) == 0) {
        termd_printf_qcmd(sess, "CALL %s (ppcrun) completed normally.",
                          target_spec);
        termd_log_job(sess, "CALL %s (ppcrun) rc=0 (%ld ms)",
                      target_spec, elapsed_ms);
        termd_set_status(sess, 0, "CALL %s completed (rc=0).", target_spec);
        snprintf(kv, sizeof(kv), "kind=ppcrun_obj target=%.80s rc=0 elapsed_ms=%ld",
                 target_spec, elapsed_ms);
        termd_log(sess->cfg, "INFO", "runtime", kv,
                  "CALL %s completed normally", target_spec);
        return 0;
    }
    {
        int rc = WIFEXITED(status) ? WEXITSTATUS(status) : -1;
        termd_printf_qcmd(sess, "CALL %s (ppcrun) exited rc=%d.",
                          target_spec, rc);
        termd_log_job(sess, "CALL %s (ppcrun) FAILED rc=%d (%ld ms)",
                      target_spec, rc, elapsed_ms);
        termd_set_status(sess, 1, "CALL %s failed (rc=%d).",
                         target_spec, rc);
        snprintf(kv, sizeof(kv), "kind=ppcrun_obj target=%.80s rc=%d elapsed_ms=%ld",
                 target_spec, rc, elapsed_ms);
        termd_log(sess->cfg, "ERROR", "runtime", kv,
                  "CALL %s (ppcrun) failed rc=%d", target_spec, rc);
        return -1;
    }
}

static int termd_exec_build_cmd(TermdSession *sess, const char *cmdline)
{
    IbmiBuildCtx ctx;
    IbmiBuildResult *res;
    int rc;
    size_t i;
    char target[80];
    char kv[384];

    res = (IbmiBuildResult *)calloc(1u, sizeof(*res));
    if (res == NULL) {
        termd_set_status(sess, 1, "Build failed: out of memory.");
        termd_log(sess->cfg, "ERROR", "compile", "rc=-1",
                  "out of memory allocating IbmiBuildResult");
        return -1;
    }

    ibmi_build_ctx_init(&ctx, &sess->job);
    if (sess->mode == IBMI_TERM_WEBSOCKET
            || sess->mode == IBMI_TERM_TCP_NDJSON
            || sess->mode == IBMI_TERM_TCP_TN5250) {
        ctx.confine_paths = 1;
        ctx.disallow_host_build = !sess->cfg->enable_cl_build;
    }
    if (sess->cfg->src_dir != NULL && sess->cfg->src_dir[0] != '\0') {
        ctx.src_root = sess->cfg->src_dir;
    }
    if (sess->cfg->spool_dir != NULL && sess->cfg->spool_dir[0] != '\0') {
        ctx.tostmf_root = sess->cfg->spool_dir;
    }

    rc = ibmi_build_exec_cl(&ctx, cmdline, res);

    if (res->target_lib[0] != '\0' && res->target_obj[0] != '\0') {
        snprintf(target, sizeof(target), "%s/%s",
                 res->target_lib, res->target_obj);
    } else if (res->target_obj[0] != '\0') {
        snprintf(target, sizeof(target), "%s", res->target_obj);
    } else if (res->target_lib[0] != '\0') {
        snprintf(target, sizeof(target), "%s", res->target_lib);
    } else {
        snprintf(target, sizeof(target), "*NONE");
    }

    if (res->summary[0] != '\0') {
        termd_printf_qcmd(sess, "%s", res->summary);
        termd_log_job(sess, "%s: %s",
                      res->command[0] ? res->command : "BUILD",
                      res->summary);
    } else {
        termd_printf_qcmd(sess, "%s %s (rc=%d).",
                          res->command[0] ? res->command : "BUILD",
                          rc == 0 ? "completed" : "failed",
                          res->rc);
        termd_log_job(sess, "%s %s rc=%d",
                      res->command[0] ? res->command : "BUILD",
                      target, res->rc);
    }

    snprintf(kv, sizeof(kv), "cmd=%.31s target=%.64s rc=%d diags=%zu",
             res->command[0] ? res->command : "BUILD",
             target, res->rc, res->diag_count);
    termd_log(sess->cfg, rc == 0 ? "INFO" : "ERROR", "compile", kv,
              "%s", res->summary[0] ? res->summary
                    : (rc == 0 ? "Build completed" : "Build failed"));

    for (i = 0; i < res->diag_count; i++) {
        const IbmiBuildDiag *d = &res->diags[i];
        const char *base_file = d->file;
        const char *slash = strrchr(d->file, '/');
        const char *dlevel = (rc != 0 || d->severity >= 30) ? "ERROR"
                           : (d->severity >= 20 ? "WARN" : "INFO");
        if (slash != NULL && slash[1] != '\0') {
            base_file = slash + 1;
        }
        if (d->file[0] != '\0' && d->line > 0) {
            termd_printf_qcmd(sess, "  [%s sev=%d] %s:%u: %s",
                              d->msgid[0] ? d->msgid : "DIAG",
                              d->severity, base_file, d->line, d->text);
            termd_log_job(sess, "[%s s%d] %s:%u %s",
                          d->msgid[0] ? d->msgid : "DIAG",
                          d->severity, base_file, d->line, d->text);
        } else if (d->line > 0) {
            termd_printf_qcmd(sess, "  [%s sev=%d] line %u: %s",
                              d->msgid[0] ? d->msgid : "DIAG",
                              d->severity, d->line, d->text);
            termd_log_job(sess, "[%s s%d] line %u: %s",
                          d->msgid[0] ? d->msgid : "DIAG",
                          d->severity, d->line, d->text);
        } else {
            termd_printf_qcmd(sess, "  [%s sev=%d] %s",
                              d->msgid[0] ? d->msgid : "DIAG",
                              d->severity, d->text);
            termd_log_job(sess, "[%s s%d] %s",
                          d->msgid[0] ? d->msgid : "DIAG",
                          d->severity, d->text);
        }
        snprintf(kv, sizeof(kv),
                 "cmd=%.31s msgid=%.15s severity=%d file=%.96s line=%u",
                 res->command[0] ? res->command : "BUILD",
                 d->msgid[0] ? d->msgid : "DIAG",
                 d->severity,
                 d->file[0] ? d->file : "-",
                 d->line);
        termd_log(sess->cfg, dlevel, "compile", kv, "%s", d->text);
    }

    if (rc == 0) {
        termd_set_status(sess, 0, "%s",
                         res->summary[0] ? res->summary
                                         : "Compile completed normally.");
    } else {
        termd_set_status(sess, 1, "%s",
                         res->summary[0] ? res->summary
                                         : "Compile failed (DSPJOBLOG for details).");
    }

    free(res);
    return rc == 0 ? 0 : -1;
}

static int cmd_help(TermdSession *sess, int argc, char **argv,
                    const char *raw_rest);

static int cmd_go_main(TermdSession *sess, int argc, char **argv,
                       const char *raw_rest)
{
    (void)argc;
    (void)argv;
    (void)raw_rest;
    sess->stack_depth = 1u;
    memset(&sess->stack[0], 0, sizeof(sess->stack[0]));
    sess->stack[0].id = SCREEN_MAIN;
    termd_set_status(sess, 0, "IBM i Main Menu.");
    return 0;
}

static int cmd_qcmd(TermdSession *sess, int argc, char **argv,
                    const char *raw_rest)
{
    (void)argc;
    (void)argv;
    (void)raw_rest;
    if (termd_top(sess)->id != SCREEN_QCMD) {
        termd_push_screen(sess, SCREEN_QCMD, NULL, NULL);
    }
    termd_set_status(sess, 0, "Command Entry.");
    return 0;
}

static int cmd_wrklibpdm(TermdSession *sess, int argc, char **argv,
                         const char *raw_rest)
{
    (void)raw_rest;
    termd_push_screen(sess, SCREEN_WRKLIBPDM,
                      argc > 0 ? argv[0] : "*ALL", NULL);
    termd_set_status(sess, 0, "Work with Libraries Using PDM.");
    return 0;
}

static int cmd_wrkobjpdm(TermdSession *sess, int argc, char **argv,
                         const char *raw_rest)
{
    (void)raw_rest;
    termd_push_screen(sess, SCREEN_WRKOBJPDM,
                      argc > 0 ? argv[0] : "*LIBL", NULL);
    termd_set_status(sess, 0, "Work with Objects Using PDM.");
    return 0;
}

static int cmd_wrkmbrpdm(TermdSession *sess, int argc, char **argv,
                         const char *raw_rest)
{
    (void)raw_rest;
    termd_push_screen(sess, SCREEN_WRKMBRPDM,
                      argc > 0 ? argv[0] : "*SRC", NULL);
    termd_set_status(sess, 0, "Work with Members Using PDM.");
    return 0;
}

static int cmd_wrkactjob(TermdSession *sess, int argc, char **argv,
                         const char *raw_rest)
{
    (void)argc;
    (void)argv;
    (void)raw_rest;
    termd_push_screen(sess, SCREEN_WRKACTJOB, NULL, NULL);
    termd_set_status(sess, 0, "Work with Active Jobs.");
    return 0;
}

static int cmd_dspjoblog(TermdSession *sess, int argc, char **argv,
                         const char *raw_rest)
{
    (void)argc;
    (void)argv;
    (void)raw_rest;
    termd_push_screen(sess, SCREEN_DSPJOBLOG, NULL, NULL);
    termd_set_status(sess, 0, "Display Job Log.");
    return 0;
}

static int cmd_strsql(TermdSession *sess, int argc, char **argv,
                      const char *raw_rest)
{
    (void)argc;
    (void)argv;
    (void)raw_rest;
    if (sess->sql_line_count == 0) {
        termd_append_sql(sess,
            "Interactive SQL ready. Example: SELECT * FROM EMPLOYEE FETCH FIRST 10 ROWS");
    }
    termd_push_screen(sess, SCREEN_STRSQL, NULL, NULL);
    termd_set_status(sess, 0, "Interactive SQL session started.");
    return 0;
}

static int cmd_dsplibl(TermdSession *sess, int argc, char **argv,
                       const char *raw_rest)
{
    size_t i;
    (void)argc;
    (void)argv;
    (void)raw_rest;
    if (termd_top(sess)->id != SCREEN_QCMD) {
        termd_push_screen(sess, SCREEN_QCMD, NULL, NULL);
    }
    if (sess->job.libl.count == 0) {
        termd_append_qcmd(sess, "Library list (*LIBL) is empty.");
        termd_set_status(sess, 0, "DSPLIBL: 0 libraries.");
        return 0;
    }
    termd_append_qcmd(sess, "SEQ  LIBRARY     KIND  PATH");
    for (i = 0; i < sess->job.libl.count; i++) {
        const IbmiLibEntry *e = &sess->job.libl.entries[i];
        termd_printf_qcmd(sess, "%3zu  %-10.10s  %-4s  %.50s",
                          i + 1u,
                          e->name[0] ? e->name : "*LIBL",
                          e->kind == IBMI_LIB_SAVF ? "SAVF" : "DIR",
                          e->path);
    }
    termd_set_status(sess, 0, "DSPLIBL: %zu library(ies).",
                     sess->job.libl.count);
    return 0;
}

static int cmd_addlible(TermdSession *sess, int argc, char **argv,
                        const char *raw_rest)
{
    char err[256];
    (void)raw_rest;
    if (argc != 1) {
        termd_set_status(sess, 1, "Usage: ADDLIBLE [LIB=]DIR|SAVF");
        return -1;
    }
    if (termd_is_networked_mode(sess->mode) && !sess->cfg->enable_cl_build
            && (strchr(argv[0], '/') != NULL || strchr(argv[0], '=') != NULL
                || strcmp(argv[0], ".") == 0 || strcmp(argv[0], "..") == 0
                || strstr(argv[0], "..") != NULL)) {
        termd_set_status(sess, 1, "ADDLIBLE with host paths is disabled in networked mode");
        return -1;
    }
    err[0] = '\0';
    if (ibmi_job_add_lib(&sess->job, argv[0], err, sizeof(err)) != 0) {
        termd_set_status(sess, 1, "ADDLIBLE failed: %s", err);
        return -1;
    }
    termd_printf_qcmd(sess, "Added library %s (total %zu).",
                      argv[0], sess->job.libl.count);
    termd_set_status(sess, 0, "Library added to *LIBL.");
    return 0;
}

static int cmd_chgcurlib(TermdSession *sess, int argc, char **argv,
                         const char *raw_rest)
{
    (void)raw_rest;
    if (argc != 1) {
        termd_set_status(sess, 1, "Usage: CHGCURLIB <LIB>");
        return -1;
    }
    ibmi_job_set_curlib(&sess->job, argv[0]);
    termd_printf_qcmd(sess, "Current library changed to %s.", sess->job.curlib);
    termd_set_status(sess, 0, "Current library changed to %s.",
                     sess->job.curlib);
    return 0;
}

static int cmd_rstlib(TermdSession *sess, int argc, char **argv,
                      const char *raw_rest)
{
    IbmiRestoreReport rep;
    char err[256];
    (void)raw_rest;
    if (argc != 2) {
        termd_set_status(sess, 1, "Usage: RSTLIB <SAVF> <DEST_DIR>");
        return -1;
    }
    if (termd_is_networked_mode(sess->mode) && !sess->cfg->enable_cl_build) {
        termd_set_status(sess, 1, "RSTLIB is disabled in networked mode");
        return -1;
    }
    memset(&rep, 0, sizeof(rep));
    err[0] = '\0';
    if (ibmi_lib_restore_savf(argv[0], argv[1], &rep, err, sizeof(err)) != 0) {
        termd_set_status(sess, 1, "RSTLIB failed: %s", err);
        return -1;
    }
    termd_printf_qcmd(sess,
        "RSTLIB %s -> %s: PGM=%zu SRV=%zu PF=%zu LF=%zu DSPF=%zu DA=%zu rows=%" PRIu64,
        argv[0], argv[1], rep.pgms, rep.srvpgms, rep.pfs, rep.lfs,
        rep.dspfs, rep.dtaaras, rep.total_rows);
    termd_set_status(sess, 0, "RSTLIB complete (%" PRIu64 " rows).",
                     rep.total_rows);
    return 0;
}

static int cmd_pgload(TermdSession *sess, int argc, char **argv,
                      const char *raw_rest)
{
    IbmiPgClient *pg = NULL;
    int owns_pg = 0;
    const char *schema;
    const char *src;
    IbmiObjInfo objs[128];
    size_t total = 0, i, tables_loaded = 0;
    uint64_t total_rows = 0;
    char err[256];
    (void)raw_rest;

    if (argc < 2 || argc > 3) {
        termd_set_status(sess, 1, "Usage: PGLOAD [CONNINFO] <SCHEMA> <LIB_OR_SAVF>");
        return -1;
    }
    if (argc == 3) {
        if (termd_is_networked_mode(sess->mode) && !sess->cfg->enable_cl_build) {
            termd_set_status(sess, 1, "PGLOAD with custom CONNINFO is disabled in networked mode");
            return -1;
        }
        if (ibmi_pg_connect(argv[0], &pg, err, sizeof(err)) != 0) {
            termd_set_status(sess, 1, "PGLOAD connect failed: %s", err);
            termd_log(sess->cfg, "ERROR", "pg", "op=PGLOAD",
                      "connect failed: %s", err);
            return -1;
        }
        owns_pg = 1;
        schema = argv[1];
        src = argv[2];
    } else {
        if (sess->pg == NULL) {
            termd_set_status(sess, 1, "PGLOAD: no PG connected; pass CONNINFO");
            termd_log(sess->cfg, "ERROR", "pg", "op=PGLOAD",
                      "no PostgreSQL connection configured");
            return -1;
        }
        pg = sess->pg;
        schema = argv[0];
        src = argv[1];
    }
    {
        const char *resolved = resolve_lib_entry(sess, src, NULL, 0);
        if (resolved != NULL) {
            src = resolved;
        } else if (termd_is_networked_mode(sess->mode) && !sess->cfg->enable_cl_build) {
            termd_set_status(sess, 1, "PGLOAD requires a library in *LIBL in networked mode");
            if (owns_pg) ibmi_pg_disconnect(pg);
            return -1;
        }
    }
    if (ibmi_lib_list_objects(src, objs, 128u, &total, err, sizeof(err)) != 0) {
        termd_set_status(sess, 1, "PGLOAD list failed: %s", err);
        termd_log(sess->cfg, "ERROR", "pg", "op=PGLOAD",
                  "list objects failed: %s", err);
        if (owns_pg) ibmi_pg_disconnect(pg);
        return -1;
    }
    for (i = 0; i < total && i < 128u; i++) {
        char st_path[600];
        IbmiStore *st = NULL;
        uint64_t rows = 0;
        if (objs[i].kind != IBMI_OBJ_FILE_PF) {
            continue;
        }
        if (snprintf(st_path, sizeof(st_path), "%s/%s", src, objs[i].name)
                >= (int)sizeof(st_path)) {
            continue;
        }
        if (ibmi_store_open(st_path, IBMI_STORE_INPUT, &st,
                            err, sizeof(err)) != IBMI_STORE_OK) {
            continue;
        }
        if (ibmi_pg_import_store(pg, schema, objs[i].name, st, &rows,
                                 err, sizeof(err)) == IBMI_STORE_OK) {
            tables_loaded++;
            total_rows += rows;
        } else {
            termd_log(sess->cfg, "ERROR", "pg", "op=PGLOAD",
                      "import %s.%s failed: %s", schema, objs[i].name, err);
        }
        (void)ibmi_store_close(st);
    }
    if (owns_pg) {
        ibmi_pg_disconnect(pg);
    }
    termd_printf_qcmd(sess, "PGLOAD -> %s: %zu PF table(s), %" PRIu64 " rows.",
                      schema, tables_loaded, total_rows);
    termd_set_status(sess, 0, "PGLOAD: %zu tables, %" PRIu64 " rows.",
                     tables_loaded, total_rows);
    termd_log(sess->cfg, "INFO", "pg", "op=PGLOAD",
              "loaded %zu tables (%" PRIu64 " rows) into schema %s",
              tables_loaded, total_rows, schema);
    return 0;
}

static int cmd_runsqlstm(TermdSession *sess, int argc, char **argv,
                         const char *raw_rest)
{
    const char *lib_dir;
    char *sql = NULL;
    size_t stmts = 0;
    char err[256];
    (void)raw_rest;

    if (argc != 2) {
        termd_set_status(sess, 1, "Usage: RUNSQLSTM SRCSTMF('file') | RUNSQLSTM <LIB> <FILE>");
        return -1;
    }
    lib_dir = resolve_lib_entry(sess, argv[0], NULL, 0);
    if (termd_is_networked_mode(sess->mode)
            && !termd_path_within_root(sess->cfg->src_dir, argv[1])) {
        termd_set_status(sess, 1, "RUNSQLSTM: file outside configured src_dir");
        return -1;
    }
    err[0] = '\0';
    if (read_entire_file(argv[1], &sql, err, sizeof(err)) != 0) {
        termd_set_status(sess, 1, "RUNSQLSTM: %s", err);
        termd_log(sess->cfg, "ERROR", "sql", "op=RUNSQLSTM", "%s", err);
        return -1;
    }
    if (ibmi_sql_exec_script(lib_dir, sql, &stmts, err, sizeof(err)) != 0) {
        termd_set_status(sess, 1, "RUNSQLSTM failed: %s", err);
        termd_log(sess->cfg, "ERROR", "sql", "op=RUNSQLSTM", "%s", err);
        free(sql);
        return -1;
    }
    free(sql);
    termd_printf_qcmd(sess, "RUNSQLSTM: %zu statement(s) executed in %s.",
                      stmts, lib_dir);
    termd_set_status(sess, 0, "RUNSQLSTM complete (%zu stmts).", stmts);
    return 0;
}

static int cmd_runsql(TermdSession *sess, int argc, char **argv,
                      const char *raw_rest)
{
    const char *lib_dir;
    const char *sql_start;
    size_t stmts = 0;
    char err[256];

    if (argc < 2 || raw_rest == NULL) {
        termd_set_status(sess, 1, "Usage: RUNSQL SQL('...') | RUNSQL <LIB> <SQL...>");
        return -1;
    }
    lib_dir = resolve_lib_entry(sess, argv[0], NULL, 0);
    sql_start = raw_rest;
    while (*sql_start != '\0' && isspace((unsigned char)*sql_start)) {
        sql_start++;
    }
    while (*sql_start != '\0' && !isspace((unsigned char)*sql_start)) {
        sql_start++;
    }
    while (*sql_start != '\0' && isspace((unsigned char)*sql_start)) {
        sql_start++;
    }
    err[0] = '\0';
    if (ibmi_sql_exec_script(lib_dir, sql_start, &stmts,
                             err, sizeof(err)) != 0) {
        termd_set_status(sess, 1, "RUNSQL failed: %s", err);
        termd_log(sess->cfg, "ERROR", "sql", "op=RUNSQL", "%s", err);
        return -1;
    }
    termd_printf_qcmd(sess, "RUNSQL: %zu statement(s) executed in %s.",
                      stmts, lib_dir);
    termd_set_status(sess, 0, "RUNSQL complete (%zu stmts).", stmts);
    return 0;
}

static int cmd_call(TermdSession *sess, int argc, char **argv,
                    const char *raw_rest)
{
    char target_arg[128] = {0};
    char lib_buf[32] = {0};
    char pgm_buf[64] = {0};
    const char *lib_hint = NULL;
    const char *pgm_name = NULL;
    const char *slash;
    char so_path[512];
    char err[256];
    char kv[256];
    int nrc;
    (void)raw_rest;

    if (argc < 1) {
        termd_set_status(sess, 1, "Usage: CALL [LIB/]PGM [ARGS...]");
        return -1;
    }
    /* Accept optional CL keyword form CALL PGM(LIB/PGM) */
    if (strncasecmp(argv[0], "PGM(", 4u) == 0) {
        size_t alen = strlen(argv[0]);
        if (alen > 5u && argv[0][alen - 1u] == ')') {
            size_t inner = alen - 5u;
            if (inner >= sizeof(target_arg)) {
                inner = sizeof(target_arg) - 1u;
            }
            memcpy(target_arg, argv[0] + 4u, inner);
            target_arg[inner] = '\0';
        } else {
            copy_trunc(target_arg, sizeof(target_arg), argv[0]);
        }
    } else {
        copy_trunc(target_arg, sizeof(target_arg), argv[0]);
    }

    slash = strchr(target_arg, '/');
    if (slash != NULL) {
        size_t llen = (size_t)(slash - target_arg);
        if (llen == 0 || llen >= sizeof(lib_buf) || slash[1] == '\0'
                || strchr(slash + 1, '/') != NULL) {
            termd_set_status(sess, 1, "CALL: malformed target '%s'", target_arg);
            snprintf(kv, sizeof(kv), "target=%.80s rc=-1 elapsed_ms=0",
                     target_arg);
            termd_log(sess->cfg, "ERROR", "runtime", kv,
                      "CALL malformed target '%s'", target_arg);
            return -1;
        }
        memcpy(lib_buf, target_arg, llen);
        lib_buf[llen] = '\0';
        copy_trunc(pgm_buf, sizeof(pgm_buf), slash + 1);
        if (!termd_is_safe_ident(lib_buf) || !termd_is_safe_ident(pgm_buf)) {
            termd_set_status(sess, 1, "CALL: invalid target identifier '%s'", target_arg);
            return -1;
        }
        if (strcasecmp(lib_buf, "*LIBL") != 0
                && strcasecmp(lib_buf, "*CURLIB") != 0) {
            lib_hint = lib_buf;
        } else if (strcasecmp(lib_buf, "*CURLIB") == 0
                   && sess->job.curlib[0] != '\0') {
            lib_hint = sess->job.curlib;
        }
        pgm_name = pgm_buf;
    } else {
        copy_trunc(pgm_buf, sizeof(pgm_buf), target_arg);
        if (!termd_is_safe_ident(pgm_buf)) {
            termd_set_status(sess, 1, "CALL: invalid program identifier '%s'", target_arg);
            return -1;
        }
        pgm_name = pgm_buf;
    }

    /* Resolve per *LIBL slot in strict library order so a .pgm.so in a lower
     * library never shadows a *PGM in a higher library (and vice-versa). */
    {
        int winner_kind = 0; /* 1 = native .pgm.so, 2 = PowerPC *PGM */
        char winner_lib[32] = {0};
        char expanded_target[128];
        size_t li;
        for (li = 0u; li < sess->job.libl.count && winner_kind == 0; li++) {
            const IbmiLibEntry *e = &sess->job.libl.entries[li];
            IbmiLibList one;
            if (lib_hint != NULL && lib_hint[0] != '\0'
                    && e->name[0] != '\0' && strcasecmp(e->name, lib_hint) != 0) {
                continue;
            }
            ibmi_libl_init(&one);
            one.entries[0] = *e;
            one.entries[0].savf = NULL;
            one.count = 1u;
            err[0] = '\0';
            so_path[0] = '\0';
            if (ibmi_libl_resolve_path(&one, lib_hint, pgm_name,
                                       IBMI_RESOLVE_PGM_SO,
                                       winner_lib, sizeof(winner_lib),
                                       so_path, sizeof(so_path),
                                       err, sizeof(err)) == 0) {
                winner_kind = 1;
                if (winner_lib[0] == '\0' && e->name[0] != '\0') {
                    copy_trunc(winner_lib, sizeof(winner_lib), e->name);
                }
            } else {
                uint8_t *obj_bytes = NULL;
                size_t obj_size = 0u;
                if (ibmi_libl_load_object(&one, lib_hint, pgm_name,
                                          IBMI_RESOLVE_PGM,
                                          &obj_bytes, &obj_size,
                                          winner_lib, sizeof(winner_lib),
                                          NULL, 0u, err, sizeof(err)) == 0) {
                    winner_kind = 2;
                    if (winner_lib[0] == '\0' && e->name[0] != '\0') {
                        copy_trunc(winner_lib, sizeof(winner_lib), e->name);
                    }
                }
                free(obj_bytes);
            }
            ibmi_libl_free(&one);
        }

        if (winner_kind == 1) {
            IbmiCallArg call_args[16];
            char arg_bufs[16][256];
            size_t n_args = 0;
            size_t msg_before = sess->job.msgq.count;
            long t0 = monotonic_ms();
            long elapsed_ms = 0;
            int i, crc;
            const char *eff_lib = winner_lib[0] ? winner_lib : lib_hint;

            for (i = 1; i < argc && n_args < 16u; i++) {
                const char *av = argv[i];
                size_t alen;
                if (strncasecmp(av, "PARM(", 5u) == 0) av += 5;
                memset(arg_bufs[n_args], 0, sizeof(arg_bufs[n_args]));
                snprintf(arg_bufs[n_args], sizeof(arg_bufs[n_args]), "%s", av);
                alen = strlen(arg_bufs[n_args]);
                if (alen > 0u && arg_bufs[n_args][alen - 1u] == ')') {
                    arg_bufs[n_args][--alen] = '\0';
                }
                if (alen >= 2u && arg_bufs[n_args][0] == '\''
                        && arg_bufs[n_args][alen - 1u] == '\'') {
                    memmove(arg_bufs[n_args], arg_bufs[n_args] + 1, alen - 2u);
                    arg_bufs[n_args][alen - 2u] = '\0';
                }
                call_args[n_args].ptr = arg_bufs[n_args];
                call_args[n_args].size = sizeof(arg_bufs[n_args]);
                call_args[n_args].flags = IBMI_ARG_INOUT;
                n_args++;
            }
            crc = ibmi_job_call_native(&sess->job, eff_lib, pgm_name,
                                       n_args ? call_args : NULL, n_args,
                                       err, sizeof(err));
            elapsed_ms = monotonic_ms() - t0;
            if (elapsed_ms < 0) {
                elapsed_ms = 0;
            }
            {
                size_t mi;
                for (mi = msg_before; mi < sess->job.msgq.count; mi++) {
                    const IbmiMsg *m = &sess->job.msgq.entries[mi];
                    char mtext[64];
                    size_t k, n;
                    if (!m->active) {
                        continue;
                    }
                    n = m->data_len < sizeof(mtext) - 1u
                        ? m->data_len : sizeof(mtext) - 1u;
                    for (k = 0; k < n; k++) {
                        uint8_t b = m->data[k];
                        mtext[k] = (b >= 0x20u && b <= 0x7Eu) ? (char)b : ' ';
                    }
                    mtext[n] = '\0';
                    termd_printf_qcmd(sess, "  [%s] %s", m->msg_id, mtext);
                    termd_log_job(sess, "MSG [%s] %s", m->msg_id, mtext);
                }
            }
            if (crc != 0) {
                termd_printf_qcmd(sess, "CALL %s (.so) failed (rc=%d): %s",
                                  target_arg, crc, err);
                termd_log_job(sess, "CALL %s (.so) FAILED rc=%d: %.40s",
                              target_arg, crc, err);
                termd_set_status(sess, 1, "Native CALL %s failed (rc=%d).",
                                 target_arg, crc);
                snprintf(kv, sizeof(kv), "kind=native_so target=%.80s rc=%d elapsed_ms=%ld",
                         target_arg, crc, elapsed_ms);
                termd_log(sess->cfg, "ERROR", "runtime", kv,
                          "CALL %s (.so) failed: %s",
                          target_arg, err[0] ? err : "non-zero return");
                return -1;
            }
            termd_printf_qcmd(sess, "CALL %s (native .so) completed normally.",
                              target_arg);
            termd_log_job(sess, "CALL %s (.so) rc=0 (%ld ms)",
                          target_arg, elapsed_ms);
            termd_set_status(sess, 0, "Native CALL %s completed (rc=0).", target_arg);
            snprintf(kv, sizeof(kv), "kind=native_so target=%.80s rc=0 elapsed_ms=%ld",
                     target_arg, elapsed_ms);
            termd_log(sess->cfg, "INFO", "runtime", kv,
                      "CALL %s (native .so) completed normally", target_arg);
            return 0;
        }
        if (winner_kind == 2) {
            const char *pep_ptrs[16];
            char pep_clean[16][256];
            size_t n_pep = 0u;
            int i;
            for (i = 1; i < argc && n_pep < 16u; i++) {
                const char *av = argv[i];
                size_t alen;
                if (strncasecmp(av, "PARM(", 5u) == 0) av += 5;
                snprintf(pep_clean[n_pep], sizeof(pep_clean[n_pep]), "%s", av);
                alen = strlen(pep_clean[n_pep]);
                if (alen > 0u && pep_clean[n_pep][alen - 1u] == ')') {
                    pep_clean[n_pep][--alen] = '\0';
                }
                if (alen >= 2u && pep_clean[n_pep][0] == '\''
                        && pep_clean[n_pep][alen - 1u] == '\'') {
                    memmove(pep_clean[n_pep], pep_clean[n_pep] + 1, alen - 2u);
                    pep_clean[n_pep][alen - 2u] = '\0';
                }
                pep_ptrs[n_pep] = pep_clean[n_pep];
                n_pep++;
            }
            if (winner_lib[0] != '\0') {
                snprintf(expanded_target, sizeof(expanded_target), "%s/%s",
                         winner_lib, pgm_name);
            } else if (lib_hint != NULL && lib_hint[0] != '\0') {
                snprintf(expanded_target, sizeof(expanded_target), "%s/%s",
                         lib_hint, pgm_name);
            } else {
                copy_trunc(expanded_target, sizeof(expanded_target), pgm_name);
            }
            return spawn_ppcrun_for_call(sess, expanded_target,
                                         n_pep > 0u ? pep_ptrs : NULL, n_pep);
        }
        (void)nrc;
    }

    termd_printf_qcmd(sess, "CPF2105: Program %s not found in *LIBL.",
                      target_arg);
    termd_log_job(sess, "CPF2105: Program %s not found in *LIBL.", target_arg);
    termd_set_status(sess, 1, "CPF2105: Program %s not found.", target_arg);
    snprintf(kv, sizeof(kv), "target=%.80s rc=-1 elapsed_ms=0 msgid=CPF2105",
             target_arg);
    termd_log(sess->cfg, "ERROR", "runtime", kv,
              "CPF2105: Program %s not found in *LIBL", target_arg);
    return -1;
}

static int cmd_signoff(TermdSession *sess, int argc, char **argv,
                       const char *raw_rest)
{
    (void)argc;
    (void)argv;
    (void)raw_rest;
    sess->quit_requested = 1;
    termd_set_status(sess, 0, "Signing off.");
    return 0;
}

static const TermdCmdSpec termd_commands[] = {
    { "MAIN",      "MAIN / GO MAIN            - IBM i Main Menu",             cmd_go_main },
    { "QCMD",      "QCMD                      - Command Entry",               cmd_qcmd },
    { "WRKLIBPDM", "WRKLIBPDM                 - Work with Libraries (PDM)",   cmd_wrklibpdm },
    { "WRKLIB",    NULL,                                                      cmd_wrklibpdm },
    { "WRKOBJPDM", "WRKOBJPDM [LIB]           - Work with Objects (PDM)",     cmd_wrkobjpdm },
    { "WRKOBJ",    NULL,                                                      cmd_wrkobjpdm },
    { "WRKMBRPDM", "WRKMBRPDM [DIR]           - Work with Members (PDM)",     cmd_wrkmbrpdm },
    { "WRKMBR",    NULL,                                                      cmd_wrkmbrpdm },
    { "WRKACTJOB", "WRKACTJOB                 - Work with Active Jobs",       cmd_wrkactjob },
    { "DSPJOBLOG", "DSPJOBLOG                 - Display Job Log",             cmd_dspjoblog },
    { "STRSQL",    "STRSQL                    - Start Interactive SQL",       cmd_strsql },
    { "DSPLIBL",   "DSPLIBL                   - Display Library List",        cmd_dsplibl },
    { "ADDLIBLE",  "ADDLIBLE [LIB=]DIR|SAVF   - Add Library List Entry",      cmd_addlible },
    { "CHGCURLIB", "CHGCURLIB <LIB>           - Change Current Library",      cmd_chgcurlib },
    { "RSTLIB",    "RSTLIB <SAVF> <DEST_DIR>  - Restore .savf to dir",        cmd_rstlib },
    { "PGLOAD",    "PGLOAD [CONN] <SCH> <LIB> - Load PF tables to Postgres",  cmd_pgload },
    { "RUNSQLSTM", "RUNSQLSTM SRCSTMF('...')  - Execute SQL script file",     cmd_runsqlstm },
    { "RUNSQL",    "RUNSQL SQL('...')         - Execute inline SQL",          cmd_runsql },
    { "CALL",      "CALL [LIB/]PGM [ARGS...]  - Call .so or .obj program",    cmd_call },
    { "HELP",      "HELP                      - Show command reference",      cmd_help },
    { "?",         NULL,                                                      cmd_help },
    { "SIGNOFF",   "SIGNOFF | QUIT            - End workstation session",     cmd_signoff },
    { "QUIT",      NULL,                                                      cmd_signoff },
    { "EXIT",      NULL,                                                      cmd_signoff }
};

static int cmd_help(TermdSession *sess, int argc, char **argv,
                    const char *raw_rest)
{
    size_t i;
    size_t bcount = 0;
    const IbmiClCmdSpec *bspecs = ibmi_build_all_specs(&bcount);
    (void)argc;
    (void)argv;
    (void)raw_rest;
    if (termd_top(sess)->id != SCREEN_QCMD) {
        termd_push_screen(sess, SCREEN_QCMD, NULL, NULL);
    }
    for (i = 0; i < sizeof(termd_commands) / sizeof(termd_commands[0]); i++) {
        if (termd_commands[i].help != NULL) {
            termd_append_qcmd(sess, termd_commands[i].help);
        }
    }
    if (bspecs != NULL && bcount > 0) {
        termd_append_qcmd(sess, "--- CL Build / Compile Commands (press F4 to prompt) ---");
        for (i = 0; i < bcount; i++) {
            termd_printf_qcmd(sess, "%-11.11s - %.60s",
                              bspecs[i].name, bspecs[i].title);
        }
    }
    termd_set_status(sess, 0, "Command help displayed.");
    return 0;
}

static int split_command(char *line, char **argv, int max_argv,
                         const char **rest_after_cmd)
{
    char *p = line;
    int argc = 0;
    *rest_after_cmd = NULL;
    while (*p != '\0') {
        char quote = 0;
        char *dst;
        while (*p != '\0' && isspace((unsigned char)*p)) {
            p++;
        }
        if (*p == '\0') {
            break;
        }
        if (argc >= max_argv) {
            break;
        }
        argv[argc++] = p;
        dst = p;
        while (*p != '\0') {
            if (quote == 0 && isspace((unsigned char)*p)) {
                p++;
                break;
            }
            if (quote == 0 && (*p == '\'' || *p == '"')) {
                quote = *p++;
                continue;
            }
            if (quote != 0 && *p == quote) {
                quote = 0;
                p++;
                continue;
            }
            *dst++ = *p++;
        }
        *dst = '\0';
        if (argc == 1) {
            *rest_after_cmd = p;
        }
    }
    return argc;
}

static int termd_execute_command(TermdSession *sess, const char *cmdline)
{
    char work[2048];
    char raw_copy[2048];
    char *argv[32];
    const char *rest_ptr = NULL;
    int argc;
    size_t i;

    if (cmdline == NULL) {
        return 0;
    }
    while (*cmdline != '\0' && isspace((unsigned char)*cmdline)) {
        cmdline++;
    }
    if (*cmdline == '\0') {
        return 0;
    }
    termd_record_cmd_hist(sess, cmdline);
    termd_log_job(sess, "CMD: %.60s", cmdline);
    termd_printf_qcmd(sess, "> %s", cmdline);

    snprintf(work, sizeof(work), "%s", cmdline);
    snprintf(raw_copy, sizeof(raw_copy), "%s", cmdline);
    argc = split_command(work, argv, 32, &rest_ptr);
    if (argc == 0) {
        return 0;
    }
    if (rest_ptr != NULL && rest_ptr >= work) {
        size_t off = (size_t)(rest_ptr - work);
        rest_ptr = off < strlen(raw_copy) ? raw_copy + off : "";
    }
    if (strcasecmp(argv[0], "GO") == 0 && argc >= 2
            && strcasecmp(argv[1], "MAIN") == 0) {
        return cmd_go_main(sess, 0, NULL, NULL);
    }

    /* Route CL build/compile commands registered in ibmi_build first.
     * Preserve legacy positional `RUNSQLSTM <LIB> <FILE>`,
     * `RUNSQL <LIB> <SQL...>` (when no CL keyword '(' syntax is present),
     * and bare interactive `WRKACTJOB` (pushes SCREEN_WRKACTJOB). */
    if (ibmi_build_is_command(argv[0])) {
        int use_termd_native = 0;
        if ((strcasecmp(argv[0], "RUNSQLSTM") == 0
                || strcasecmp(argv[0], "RUNSQL") == 0)
                && argc >= 3
                && (rest_ptr == NULL || strchr(rest_ptr, '(') == NULL)) {
            use_termd_native = 1;
        } else if (strcasecmp(argv[0], "WRKACTJOB") == 0 && argc == 1) {
            use_termd_native = 1;
        }
        if (!use_termd_native) {
            return termd_exec_build_cmd(sess, cmdline);
        }
    }

    for (i = 0; i < sizeof(termd_commands) / sizeof(termd_commands[0]); i++) {
        if (strcasecmp(argv[0], termd_commands[i].name) == 0) {
            return termd_commands[i].fn(sess, argc - 1, argv + 1, rest_ptr);
        }
    }
    termd_set_status(sess, 1, "CPD0030: Command '%s' not found (F4=Prompt).",
                     argv[0]);
    return -1;
}

static int find_prompt_spec_index(const char *cmd)
{
    size_t i;
    if (cmd == NULL || cmd[0] == '\0') {
        return -1;
    }
    for (i = 0; i < ibmi_cmd_prompt_count; i++) {
        if (strcasecmp(ibmi_cmd_prompts[i].cmd, cmd) == 0) {
            return (int)i;
        }
    }
    return -1;
}

static void init_build_prompt_vals(TermdSession *sess,
                                   const IbmiClCmdSpec *bs,
                                   const char *typed_cmd)
{
    size_t i;
    memset(sess->prompt_vals, 0, sizeof(sess->prompt_vals));
    sess->prompt_has_vals = 1;
    for (i = 0; i < bs->n_params && i < IBMI_BUILD_MAX_SPEC_PARAMS; i++) {
        if (bs->params[i].dft != NULL) {
            copy_trunc(sess->prompt_vals[i], sizeof(sess->prompt_vals[i]),
                       bs->params[i].dft);
        }
    }
    if (typed_cmd != NULL && typed_cmd[0] != '\0') {
        IbmiBuildClParsed *parsed =
            (IbmiBuildClParsed *)calloc(1u, sizeof(*parsed));
        if (parsed != NULL) {
            char perr[128];
            if (ibmi_build_parse_cl(typed_cmd, parsed, perr, sizeof(perr)) == 0) {
                size_t pos_idx = 0;
                for (i = 0; i < parsed->param_count; i++) {
                    const IbmiBuildClParam *pp = &parsed->params[i];
                    if (pp->keyword[0] != '\0') {
                        size_t k;
                        for (k = 0; k < bs->n_params && k < IBMI_BUILD_MAX_SPEC_PARAMS;
                             k++) {
                            if (strcasecmp(bs->params[k].keyword, pp->keyword) == 0) {
                                copy_trunc(sess->prompt_vals[k],
                                           sizeof(sess->prompt_vals[k]),
                                           pp->value);
                                break;
                            }
                        }
                    } else if (pos_idx < bs->n_params
                               && pos_idx < IBMI_BUILD_MAX_SPEC_PARAMS) {
                        copy_trunc(sess->prompt_vals[pos_idx],
                                   sizeof(sess->prompt_vals[pos_idx]),
                                   pp->value);
                        pos_idx++;
                    }
                }
            }
            free(parsed);
        }
    }
}

static void open_f4_prompt(TermdSession *sess, const char *typed_cmd)
{
    char tok[64];
    size_t n = 0;
    const char *p = typed_cmd != NULL ? typed_cmd : "";

    while (*p != '\0' && isspace((unsigned char)*p)) {
        p++;
    }
    while (*p != '\0' && !isspace((unsigned char)*p) && n + 1u < sizeof(tok)) {
        tok[n++] = *p++;
    }
    tok[n] = '\0';

    if (n == 0) {
        sess->prompt_has_vals = 0;
        termd_push_screen(sess, SCREEN_PROMPT, "", NULL);
        termd_top(sess)->prompt_select = 1;
        termd_top(sess)->prompt_is_build = 0;
        termd_top(sess)->prompt_cmd_idx = -1;
        termd_set_status(sess, 0, "Select command (Opt 1) or press F12 to cancel.");
        return;
    }
    {
        const IbmiClCmdSpec *bs = ibmi_build_find_spec(tok);
        if (bs != NULL) {
            init_build_prompt_vals(sess, bs, typed_cmd);
            termd_push_screen(sess, SCREEN_PROMPT, bs->name, NULL);
            termd_top(sess)->prompt_select = 0;
            termd_top(sess)->prompt_is_build = 1;
            termd_top(sess)->prompt_cmd_idx = -1;
            termd_set_status(sess, 0, "Prompting %s (Enter=Run, F12=Cancel).",
                             bs->name);
            return;
        }
    }
    {
        int idx = find_prompt_spec_index(tok);
        if (idx < 0) {
            termd_set_status(sess, 1,
                             "Prompt not available for '%s' (press F4 on blank line).",
                             tok);
            return;
        }
        sess->prompt_has_vals = 0;
        termd_push_screen(sess, SCREEN_PROMPT, ibmi_cmd_prompts[idx].cmd, NULL);
        termd_top(sess)->prompt_select = 0;
        termd_top(sess)->prompt_is_build = 0;
        termd_top(sess)->prompt_cmd_idx = idx;
        termd_set_status(sess, 0, "Prompting %s (Enter=Run, F12=Cancel).",
                         ibmi_cmd_prompts[idx].cmd);
    }
}

/* ---- In-Memory 5250 Screen & Visual Metadata Builder ---- */

static void dsp_add_lit(IbmiDspFormat *fmt, uint16_t row, uint16_t col,
                        const char *text)
{
    IbmiDspField *f;
    if (fmt->field_count >= IBMI_DSP_MAX_FIELDS) {
        return;
    }
    f = &fmt->fields[fmt->field_count++];
    memset(f, 0, sizeof(*f));
    f->entry_kind = IBMI_DSP_ENTRY_LITERAL;
    f->usage = IBMI_DSP_USAGE_OUTPUT;
    f->row = row;
    f->col = col;
    f->length = (uint16_t)strlen(text);
    f->buffer_offset = -1;
    f->layout_status = IBMI_DSP_PROVEN;
    snprintf(f->text, sizeof(f->text), "%s", text);
}

static void dsp_add_fld(IbmiDspFormat *fmt, const char *name,
                        uint16_t row, uint16_t col, uint16_t len,
                        IbmiDspUsage usage)
{
    IbmiDspField *f;
    if (fmt->field_count >= IBMI_DSP_MAX_FIELDS) {
        return;
    }
    f = &fmt->fields[fmt->field_count++];
    memset(f, 0, sizeof(*f));
    f->entry_kind = IBMI_DSP_ENTRY_FIELD;
    f->usage = (uint8_t)usage;
    f->type = 'A';
    f->buffer_type = 'A';
    f->row = row;
    f->col = col;
    f->length = len;
    f->buffer_length = len;
    f->buffer_offset = (int32_t)fmt->buffer_length;
    f->layout_status = IBMI_DSP_PROVEN;
    snprintf(f->name, sizeof(f->name), "%s", name);
    fmt->buffer_length = (uint16_t)(fmt->buffer_length + len);
}

static void dsp_add_key(IbmiDspFormat *fmt, char kind, uint8_t fn,
                        uint8_t aid, uint8_t resp_ind, const char *text)
{
    IbmiDspCommandKey *ck;
    if (fmt->key_count >= IBMI_DSP_MAX_KEYS) {
        return;
    }
    ck = &fmt->keys[fmt->key_count++];
    memset(ck, 0, sizeof(*ck));
    ck->kind = kind;
    ck->key = fn;
    ck->aid = aid;
    ck->aid_status = IBMI_DSP_PROVEN;
    ck->response_indicator = resp_ind;
    snprintf(ck->text, sizeof(ck->text), "%s", text);
}

static void dsp_add_sfl_effects(IbmiDspFormat *ctl)
{
    static const uint8_t kinds[3] = {
        IBMI_DSP_EFFECT_SFLDSP,
        IBMI_DSP_EFFECT_SFLDSPCTL,
        IBMI_DSP_EFFECT_SFLEND
    };
    static const uint8_t inds[3] = { 31, 32, 33 };
    size_t i;
    for (i = 0; i < 3u; i++) {
        IbmiDspEffect *e = &ctl->effects[ctl->effect_count++];
        memset(e, 0, sizeof(*e));
        e->kind = kinds[i];
        e->status = IBMI_DSP_PROVEN;
        e->field_index = -1;
        e->condition.count = 1;
        e->condition.indicators[0].number = inds[i];
    }
    if (ctl->field_count < IBMI_DSP_MAX_FIELDS) {
        IbmiDspField *f = &ctl->fields[ctl->field_count++];
        memset(f, 0, sizeof(*f));
        f->entry_kind = IBMI_DSP_ENTRY_FIELD;
        f->usage = IBMI_DSP_USAGE_HIDDEN;
        f->type = 'S';
        f->buffer_type = 'S';
        f->length = 4;
        f->digits = 4;
        f->buffer_length = 4;
        f->buffer_offset = (int32_t)ctl->buffer_length;
        f->sflrcdnbr = 1;
        f->layout_status = IBMI_DSP_PROVEN;
        snprintf(f->name, sizeof(f->name), "SFLTOP");
        ctl->buffer_length = (uint16_t)(ctl->buffer_length + 4u);
    }
}

static void dsp_set_sfl_top(IbmiDspSession *dsp, const char *ctl_fmt,
                            size_t *scroll_top, size_t total_rows)
{
    char top_str[32];
    char err[64];
    if (total_rows == 0) {
        *scroll_top = 0;
        return;
    }
    if (*scroll_top >= total_rows) {
        *scroll_top = total_rows > TERMD_SFL_PAGE
                      ? total_rows - TERMD_SFL_PAGE : 0;
    }
    snprintf(top_str, sizeof(top_str), "%zu", *scroll_top + 1u);
    (void)ibmi_dsp_set_field(dsp, ctl_fmt, "SFLTOP", top_str,
                             err, sizeof(err));
}

static void vis_init_default(IbmiTermVisualMeta *vis, Ibmi5250Span *spans,
                             const TermdSession *sess)
{
    unsigned r;
    memset(vis, 0, sizeof(*vis));
    vis->system_name = TERMD_SYSTEM_NAME;
    vis->message = sess->status_msg;
    vis->has_line_colors = 1;
    vis->spans = spans;
    vis->span_count = 0;
    for (r = 0; r < IBMI_DSP_SCREEN_ROWS; r++) {
        vis->line_colors[r] = IBMI_5250_COLOR_GREEN;
    }
    vis->line_colors[0] = IBMI_5250_COLOR_WHITE;
    vis->line_colors[1] = IBMI_5250_COLOR_TURQUOISE;
    vis->line_colors[21] = IBMI_5250_COLOR_BLUE;
    vis->line_colors[22] = IBMI_5250_COLOR_BLUE;
    vis->line_colors[23] = sess->status_is_error ? IBMI_5250_COLOR_RED
                                                 : IBMI_5250_COLOR_YELLOW;
}

static void vis_add_span(IbmiTermVisualMeta *vis, Ibmi5250Span *spans,
                         uint8_t row, uint8_t col, uint8_t len,
                         uint8_t color, uint8_t style)
{
    if (vis->span_count >= TERMD_MAX_SPANS) {
        return;
    }
    spans[vis->span_count].row = row;
    spans[vis->span_count].col = col;
    spans[vis->span_count].len = len;
    spans[vis->span_count].color = color;
    spans[vis->span_count].style = style;
    vis->span_count++;
}

static void refresh_lib_rows(TermdSession *sess)
{
    size_t i;
    sess->lib_row_count = 0;
    for (i = 0; i < sess->job.libl.count && sess->lib_row_count < TERMD_MAX_LIBS;
         i++) {
        const IbmiLibEntry *e = &sess->job.libl.entries[i];
        TermdLibRow *row = &sess->lib_rows[sess->lib_row_count++];
        size_t cnt = 0;
        char err[128];
        memset(row, 0, sizeof(*row));
        snprintf(row->name, sizeof(row->name), "%s",
                 e->name[0] ? e->name : "*LIBL");
        snprintf(row->kind, sizeof(row->kind), "%s",
                 e->kind == IBMI_LIB_SAVF ? "SAVF" : "DIR");
        snprintf(row->path, sizeof(row->path), "%s", e->path);
        if (ibmi_lib_list_objects(e->path, NULL, 0, &cnt,
                                  err, sizeof(err)) == 0) {
            row->obj_count = cnt;
        }
    }
    if (sess->pg != NULL && sess->lib_row_count < TERMD_MAX_LIBS + 4u) {
        TermdLibRow *row = &sess->lib_rows[sess->lib_row_count++];
        memset(row, 0, sizeof(*row));
        copy_trunc(row->name, sizeof(row->name),
                   sess->job.pg_schema[0] ? sess->job.pg_schema : "public");
        snprintf(row->kind, sizeof(row->kind), "PG");
        snprintf(row->path, sizeof(row->path), "PostgreSQL schema");
        row->is_pg_schema = 1;
    }
}

static void refresh_obj_rows(TermdSession *sess, const char *lib_arg)
{
    char lib_name[32] = {0};
    const char *path = resolve_lib_entry(sess, lib_arg,
                                         lib_name, sizeof(lib_name));
    char err[256];
    size_t total = 0;

    sess->obj_row_count = 0;
    sess->obj_lib_path[0] = '\0';
    copy_trunc(sess->obj_lib_name, sizeof(sess->obj_lib_name),
               lib_name[0] ? lib_name : (lib_arg != NULL ? lib_arg : "*LIBL"));
    if (path == NULL) {
        return;
    }
    copy_trunc(sess->obj_lib_path, sizeof(sess->obj_lib_path), path);
    if (ibmi_lib_list_objects(path, sess->obj_rows, TERMD_SFL_MAX_ITEMS,
                              &total, err, sizeof(err)) == 0) {
        sess->obj_row_count = total < TERMD_SFL_MAX_ITEMS
                              ? total : TERMD_SFL_MAX_ITEMS;
    }
}

/* ---- WRKMBRPDM Source Discovery, Viewer & Compile Dispatch ---- */

static int ends_with_ci(const char *s, const char *suffix)
{
    size_t slen = strlen(s);
    size_t flen = strlen(suffix);
    if (slen < flen) {
        return 0;
    }
    return strcasecmp(s + slen - flen, suffix) == 0;
}

static void upper_member_from_stem(const char *fname, size_t stem_len,
                                   char *out, size_t out_cap)
{
    size_t i, n = 0;
    /* Strip optional .pgm / .srvpgm / .mod middle suffix */
    if (stem_len > 4u && strncasecmp(fname + stem_len - 4u, ".pgm", 4u) == 0) {
        stem_len -= 4u;
    } else if (stem_len > 7u
               && strncasecmp(fname + stem_len - 7u, ".srvpgm", 7u) == 0) {
        stem_len -= 7u;
    } else if (stem_len > 4u
               && strncasecmp(fname + stem_len - 4u, ".mod", 4u) == 0) {
        stem_len -= 4u;
    }
    for (i = 0; i < stem_len && n + 1u < out_cap; i++) {
        unsigned char c = (unsigned char)fname[i];
        if (isalnum(c) || c == '_' || c == '$' || c == '#' || c == '@') {
            out[n++] = (char)toupper(c);
        }
    }
    out[n] = '\0';
}

static int classify_dds_content(const char *full_path)
{
    /* Returns 0=PF, 1=LF, 2=DSPF */
    FILE *f = fopen(full_path, "rb");
    char buf[2048];
    size_t n;
    if (f == NULL) {
        return 0;
    }
    n = fread(buf, 1u, sizeof(buf) - 1u, f);
    fclose(f);
    buf[n] = '\0';
    if (strstr(buf, "PFILE(") != NULL || strstr(buf, "pfile(") != NULL) {
        return 1;
    }
    if (strstr(buf, "DSPSIZ(") != NULL || strstr(buf, "SFLCTL(") != NULL
            || strstr(buf, "CA03(") != NULL || strstr(buf, "CF03(") != NULL) {
        return 2;
    }
    return 0;
}

static int classify_source_file(const char *fname, const char *full_path,
                                char *member_out, size_t member_cap,
                                char *type_out, size_t type_cap,
                                char *cmd_out, size_t cmd_cap)
{
    static const struct {
        const char *ext;
        const char *type;
        const char *cmd;
    } exts[] = {
        { ".dspf.dds", "DSPF",     "CRTDSPF"    },
        { ".pf.dds",   "PF",       "CRTPF"      },
        { ".lf.dds",   "LF",       "CRTLF"      },
        { ".sqlrpgle", "SQLRPGLE", "CRTSQLRPGI" },
        { ".rpgle",    "RPGLE",    "CRTBNDRPG"  },
        { ".clle",     "CLLE",     "CRTBNDCL"   },
        { ".clp",      "CLLE",     "CRTBNDCL"   },
        { ".dspf",     "DSPF",     "CRTDSPF"    },
        { ".pf",       "PF",       "CRTPF"      },
        { ".lf",       "LF",       "CRTLF"      },
        { ".sql",      "SQL",      "RUNSQLSTM"  },
        { ".bnd",      "BND",      "CRTSRVPGM"  },
        { ".c",        "C",        "CRTBNDC"    }
    };
    size_t i;
    size_t flen = strlen(fname);

    for (i = 0; i < sizeof(exts) / sizeof(exts[0]); i++) {
        if (ends_with_ci(fname, exts[i].ext)) {
            size_t elen = strlen(exts[i].ext);
            if (flen <= elen) {
                return 0;
            }
            upper_member_from_stem(fname, flen - elen, member_out, member_cap);
            copy_trunc(type_out, type_cap, exts[i].type);
            copy_trunc(cmd_out, cmd_cap, exts[i].cmd);
            return member_out[0] != '\0';
        }
    }
    if (ends_with_ci(fname, ".dds") && flen > 4u) {
        int kind = classify_dds_content(full_path);
        upper_member_from_stem(fname, flen - 4u, member_out, member_cap);
        if (kind == 1) {
            copy_trunc(type_out, type_cap, "LF");
            copy_trunc(cmd_out, cmd_cap, "CRTLF");
        } else if (kind == 2) {
            copy_trunc(type_out, type_cap, "DSPF");
            copy_trunc(cmd_out, cmd_cap, "CRTDSPF");
        } else {
            copy_trunc(type_out, type_cap, "PF");
            copy_trunc(cmd_out, cmd_cap, "CRTPF");
        }
        return member_out[0] != '\0';
    }
    return 0;
}

static int cmp_mbr_rows(const void *a, const void *b)
{
    const TermdMbrRow *ma = (const TermdMbrRow *)a;
    const TermdMbrRow *mb = (const TermdMbrRow *)b;
    int c = strcmp(ma->member, mb->member);
    if (c != 0) {
        return c;
    }
    c = strcmp(ma->type, mb->type);
    if (c != 0) {
        return c;
    }
    return strcmp(ma->rel_path, mb->rel_path);
}

static void scan_mbr_dir_rec(TermdSession *sess, const char *root_dir,
                             const char *rel_prefix, int depth)
{
    char dir_path[512];
    DIR *d;
    struct dirent *de;

    if (depth > 4 || sess->mbr_row_count >= TERMD_SFL_MAX_ITEMS) {
        return;
    }
    if (rel_prefix[0] != '\0') {
        if (snprintf(dir_path, sizeof(dir_path), "%s/%s",
                     root_dir, rel_prefix) >= (int)sizeof(dir_path)) {
            return;
        }
    } else {
        copy_trunc(dir_path, sizeof(dir_path), root_dir);
    }

    d = opendir(dir_path);
    if (d == NULL) {
        return;
    }
    while ((de = readdir(d)) != NULL
            && sess->mbr_row_count < TERMD_SFL_MAX_ITEMS) {
        char child_full[512];
        char child_rel[256];
        struct stat st;

        if (de->d_name[0] == '.') {
            continue;
        }
        if (strcmp(de->d_name, "build") == 0
                || strcmp(de->d_name, "node_modules") == 0
                || strcmp(de->d_name, "__pycache__") == 0) {
            continue;
        }
        if (snprintf(child_full, sizeof(child_full), "%s/%s",
                     dir_path, de->d_name) >= (int)sizeof(child_full)) {
            continue;
        }
        if (rel_prefix[0] != '\0') {
            if (snprintf(child_rel, sizeof(child_rel), "%s/%s",
                         rel_prefix, de->d_name) >= (int)sizeof(child_rel)) {
                continue;
            }
        } else {
            copy_trunc(child_rel, sizeof(child_rel), de->d_name);
        }
        if (stat(child_full, &st) != 0) {
            continue;
        }
        if (S_ISDIR(st.st_mode)) {
            scan_mbr_dir_rec(sess, root_dir, child_rel, depth + 1);
        } else if (S_ISREG(st.st_mode)) {
            TermdMbrRow row;
            memset(&row, 0, sizeof(row));
            if (classify_source_file(de->d_name, child_full,
                                     row.member, sizeof(row.member),
                                     row.type, sizeof(row.type),
                                     row.compile_cmd, sizeof(row.compile_cmd))) {
                copy_trunc(row.rel_path, sizeof(row.rel_path), child_rel);
                copy_trunc(row.full_path, sizeof(row.full_path), child_full);
                sess->mbr_rows[sess->mbr_row_count++] = row;
            }
        }
    }
    closedir(d);
}

static void refresh_mbr_rows(TermdSession *sess, const char *dir_arg)
{
    const char *base = (sess->cfg->src_dir != NULL && sess->cfg->src_dir[0] != '\0')
                       ? sess->cfg->src_dir : ".";
    char resolved[512];

    sess->mbr_row_count = 0;
    if (dir_arg == NULL || dir_arg[0] == '\0'
            || strcasecmp(dir_arg, "*SRC") == 0
            || strcasecmp(dir_arg, "*ALL") == 0
            || strcasecmp(dir_arg, "*LIBL") == 0) {
        copy_trunc(resolved, sizeof(resolved), base);
    } else if (dir_arg[0] == '/') {
        if (termd_is_networked_mode(sess->mode)
                && !termd_path_within_root(base, dir_arg)) {
            copy_trunc(resolved, sizeof(resolved), base);
        } else {
            copy_trunc(resolved, sizeof(resolved), dir_arg);
        }
    } else {
        struct stat st;
        if (!termd_is_networked_mode(sess->mode)
                && stat(dir_arg, &st) == 0 && S_ISDIR(st.st_mode)) {
            copy_trunc(resolved, sizeof(resolved), dir_arg);
        } else {
            snprintf(resolved, sizeof(resolved), "%.250s/%.250s", base, dir_arg);
            if (termd_is_networked_mode(sess->mode)
                    && !termd_path_within_root(base, resolved)) {
                copy_trunc(resolved, sizeof(resolved), base);
            }
        }
    }

    copy_trunc(sess->mbr_dir_path, sizeof(sess->mbr_dir_path), resolved);
    scan_mbr_dir_rec(sess, resolved, "", 0);
    if (sess->mbr_row_count > 1u) {
        qsort(sess->mbr_rows, sess->mbr_row_count, sizeof(sess->mbr_rows[0]),
              cmp_mbr_rows);
    }
}

static void populate_source_view(TermdSession *sess, const TermdMbrRow *mbr)
{
    FILE *f;
    char line[512];
    size_t lineno = 0;

    sess->view_line_count = 0;
    snprintf(sess->view_title, sizeof(sess->view_title),
             "Source: %-10.10s  Type: %-8.8s  %.40s",
             mbr->member, mbr->type, mbr->rel_path);

    f = fopen(mbr->full_path, "rb");
    if (f == NULL) {
        termd_append_view(sess, "Cannot open source file %s: %s",
                          mbr->full_path, strerror(errno));
        return;
    }
    while (fgets(line, sizeof(line), f) != NULL
            && sess->view_line_count < TERMD_VIEW_MAX) {
        size_t len = strlen(line);
        while (len > 0 && (line[len - 1u] == '\n' || line[len - 1u] == '\r')) {
            line[--len] = '\0';
        }
        lineno++;
        termd_append_view(sess, "%4zu  %.69s", lineno, line);
    }
    fclose(f);
    if (lineno == 0) {
        termd_append_view(sess, "(empty source file)");
    }
}

static void build_pdm_compile_cmd(const TermdSession *sess,
                                  const TermdMbrRow *mbr,
                                  char *out, size_t out_cap)
{
    const char *lib = "*CURLIB";
    const char *src_path = mbr->full_path;
    size_t i;

    if (sess->job.curlib[0] != '\0') {
        lib = sess->job.curlib;
    } else {
        for (i = 0; i < sess->job.libl.count; i++) {
            const IbmiLibEntry *e = &sess->job.libl.entries[i];
            if (e->kind == IBMI_LIB_DIR && e->name[0] != '\0') {
                lib = e->name;
                break;
            }
        }
    }

    if (sess->cfg->src_dir != NULL
            && strcmp(sess->mbr_dir_path, sess->cfg->src_dir) == 0) {
        src_path = mbr->rel_path;
    }

    if (strcmp(mbr->compile_cmd, "CRTPF") == 0
            || strcmp(mbr->compile_cmd, "CRTLF") == 0
            || strcmp(mbr->compile_cmd, "CRTDSPF") == 0) {
        snprintf(out, out_cap, "%.15s FILE(%.31s/%.31s) SRCSTMF('%.384s')",
                 mbr->compile_cmd, lib, mbr->member, src_path);
    } else if (strcmp(mbr->compile_cmd, "RUNSQLSTM") == 0) {
        snprintf(out, out_cap, "RUNSQLSTM SRCSTMF('%.384s') DFTRDBCOL(%.31s)",
                 src_path, lib);
    } else if (strcmp(mbr->compile_cmd, "CRTSQLRPGI") == 0) {
        snprintf(out, out_cap, "CRTSQLRPGI OBJ(%.31s/%.31s) SRCSTMF('%.384s')",
                 lib, mbr->member, src_path);
    } else if (strcmp(mbr->compile_cmd, "CRTSRVPGM") == 0) {
        snprintf(out, out_cap,
                 "CRTSRVPGM SRVPGM(%.31s/%.31s) EXPORT(*SRCFILE) SRCSTMF('%.384s')",
                 lib, mbr->member, src_path);
    } else {
        snprintf(out, out_cap, "%.15s PGM(%.31s/%.31s) SRCSTMF('%.384s')",
                 mbr->compile_cmd[0] ? mbr->compile_cmd : "CRTBNDC",
                 lib, mbr->member, src_path);
    }
}

static int cl_keyword_needs_quotes(const char *kw, const char *val)
{
    size_t len;
    if (kw == NULL || val == NULL || val[0] == '\0') {
        return 0;
    }
    len = strlen(val);
    if (len >= 2u && val[0] == '\'' && val[len - 1u] == '\'') {
        return 0;
    }
    if (val[0] == '*') {
        return 0;
    }
    if (strcasecmp(kw, "SRCSTMF") == 0
            || strcasecmp(kw, "FROMSTMF") == 0
            || strcasecmp(kw, "TOSTMF") == 0
            || strcasecmp(kw, "TOMBR") == 0
            || strcasecmp(kw, "STMF") == 0
            || strcasecmp(kw, "SQL") == 0
            || strcasecmp(kw, "TEXT") == 0
            || strcasecmp(kw, "VALUE") == 0
            || strcasecmp(kw, "COMPILEOPT") == 0
            || strcasecmp(kw, "INCDIR") == 0) {
        return 1;
    }
    return 0;
}

static void append_cl_quoted(char *dst, size_t cap, size_t *pos,
                             const char *val)
{
    const char *p = val;
    size_t idx = *pos;
    if (cap < 3u || idx + 2u >= cap) {
        return;
    }
    dst[idx++] = '\'';
    while (*p != '\0' && idx + 3u < cap) {
        if (*p == '\'') {
            dst[idx++] = '\'';
            dst[idx++] = '\'';
        } else {
            dst[idx++] = *p;
        }
        p++;
    }
    if (idx + 1u < cap) {
        dst[idx++] = '\'';
    }
    if (idx < cap) {
        dst[idx] = '\0';
    }
    *pos = idx;
}

static void assemble_build_prompt_cmd(const IbmiClCmdSpec *bs,
                                      const TermdScreenInput *in,
                                      char *out, size_t out_cap)
{
    size_t pos = 0;
    size_t k;
    int w = snprintf(out, out_cap, "%s", bs->name);
    if (w > 0) {
        pos = (size_t)w < out_cap ? (size_t)w : out_cap - 1u;
    }
    for (k = 0; k < bs->n_params && k < IBMI_BUILD_MAX_SPEC_PARAMS; k++) {
        char val[256];
        copy_trunc(val, sizeof(val), in->params[k]);
        trim_inplace(val);
        if (val[0] == '\0') {
            continue;
        }
        if (!bs->params[k].required && bs->params[k].dft != NULL
                && strcasecmp(val, "*NONE") == 0
                && (bs->params[k].dft[0] == '\0'
                    || strcasecmp(bs->params[k].dft, "*NONE") == 0)) {
            continue;
        }
        if (pos + strlen(bs->params[k].keyword) + 4u >= out_cap) {
            break;
        }
        w = snprintf(out + pos, out_cap - pos, " %s(", bs->params[k].keyword);
        if (w > 0) {
            pos += (size_t)w;
            if (pos >= out_cap) {
                pos = out_cap - 1u;
            }
        }
        if (cl_keyword_needs_quotes(bs->params[k].keyword, val)) {
            append_cl_quoted(out, out_cap, &pos, val);
        } else {
            w = snprintf(out + pos, out_cap - pos, "%s", val);
            if (w > 0) {
                pos += (size_t)w;
                if (pos >= out_cap) {
                    pos = out_cap - 1u;
                }
            }
        }
        if (pos + 2u < out_cap) {
            out[pos++] = ')';
            out[pos] = '\0';
        }
    }
}

static void refresh_actjob_rows(TermdSession *sess)
{
    TermdJobRow *r;
    sess->job_row_count = 0;

    r = &sess->job_rows[sess->job_row_count++];
    snprintf(r->job_name, sizeof(r->job_name), "QINTER");
    snprintf(r->user, sizeof(r->user), "QSYS");
    snprintf(r->type, sizeof(r->type), "SBS");
    r->cpu_ms = 0;
    r->rss_kib = 0;
    snprintf(r->status, sizeof(r->status), "DEQW");

    r = &sess->job_rows[sess->job_row_count++];
    snprintf(r->job_name, sizeof(r->job_name), "QPADEV0001");
    snprintf(r->user, sizeof(r->user), "%s",
             sess->job.user[0] ? sess->job.user : "QUSER");
    snprintf(r->type, sizeof(r->type), "INT");
    r->cpu_ms = current_cpu_ms();
    r->rss_kib = current_rss_kib();
    snprintf(r->status, sizeof(r->status), "RUN");

    r = &sess->job_rows[sess->job_row_count++];
    snprintf(r->job_name, sizeof(r->job_name), "QUSRWRK");
    snprintf(r->user, sizeof(r->user), "QSYS");
    snprintf(r->type, sizeof(r->type), "SBS");
    r->cpu_ms = 0;
    r->rss_kib = 0;
    snprintf(r->status, sizeof(r->status), "DEQW");

    if (sess->pg != NULL) {
        r = &sess->job_rows[sess->job_row_count++];
        snprintf(r->job_name, sizeof(r->job_name), "QZDASOINIT");
        snprintf(r->user, sizeof(r->user), "QUSER");
        snprintf(r->type, sizeof(r->type), "PJ");
        r->cpu_ms = 0;
        r->rss_kib = 0;
        snprintf(r->status, sizeof(r->status), "TIMW");
    }
}

static int termd_build_current_screen(TermdSession *sess,
                                      IbmiTermVisualMeta *vis,
                                      Ibmi5250Span *spans,
                                      char *fmt_out, size_t fmt_cap)
{
    TermdNavFrame *frame = termd_top(sess);
    IbmiDspFile *file = sess->screen_file;
    IbmiDspFormat *ctl = &file->formats[0];
    char err[256];
    unsigned i;

    ibmi_dsp_file_clear(file);
    file->rows = IBMI_DSP_SCREEN_ROWS;
    file->cols = IBMI_DSP_SCREEN_COLS;
    file->indara = 1;
    file->layout_status = IBMI_DSP_PROVEN;
    snprintf(file->name, sizeof(file->name), "QCMD");

    vis_init_default(vis, spans, sess);

    switch (frame->id) {
    case SCREEN_MAIN: {
        char sysline[80];
        file->format_count = 1;
        ctl = &file->formats[0];
        snprintf(ctl->name, sizeof(ctl->name), "MAIN");
        ctl->layout_status = IBMI_DSP_PROVEN;

        dsp_add_lit(ctl, 1, 2,  "MAIN");
        dsp_add_lit(ctl, 1, 31, "IBM i Main Menu");
        snprintf(sysline, sizeof(sysline),
                 "User: %-10.10s  CurLib: %-10.10s  Backend: %-8s  System: %s",
                 sess->job.user[0] ? sess->job.user : "QUSER",
                 sess->job.curlib[0] ? sess->job.curlib : "*NONE",
                 sess->pg ? "POSTGRES" : "LOCAL",
                 TERMD_SYSTEM_NAME);
        dsp_add_lit(ctl, 2, 2, sysline);
        dsp_add_lit(ctl, 4, 2, "Select one of the following:");
        dsp_add_lit(ctl, 6,  6, "1. Command Entry (QCMD)");
        dsp_add_lit(ctl, 7,  6, "2. Work with Libraries Using PDM (WRKLIBPDM)");
        dsp_add_lit(ctl, 8,  6, "3. Work with Objects Using PDM (WRKOBJPDM)");
        dsp_add_lit(ctl, 9,  6, "4. Work with Active Jobs (WRKACTJOB)");
        dsp_add_lit(ctl, 10, 6, "5. Display Job Log (DSPJOBLOG)");
        dsp_add_lit(ctl, 11, 6, "6. Start SQL Interactive Session (STRSQL)");
        dsp_add_lit(ctl, 12, 6, "7. Display Library List (DSPLIBL)");
        dsp_add_lit(ctl, 13, 6, "8. Work with Members Using PDM (WRKMBRPDM)");
        dsp_add_lit(ctl, 15, 5, "90. Sign off");
        dsp_add_lit(ctl, 18, 2, "Selection or command");
        dsp_add_lit(ctl, 19, 2, "===>");
        dsp_add_fld(ctl, "CMD", 19, 7, TERMD_CMD_WIDTH, IBMI_DSP_USAGE_BOTH);
        dsp_add_lit(ctl, 22, 2, "F3=Exit   F4=Prompt   F9=Retrieve   F12=Cancel");
        dsp_add_fld(ctl, "MSG", 24, 2, TERMD_LINE_WIDTH, IBMI_DSP_USAGE_OUTPUT);

        dsp_add_key(ctl, 'A', 3,  0x33u, 3,  "Exit");
        dsp_add_key(ctl, 'F', 4,  0x34u, 4,  "Prompt");
        dsp_add_key(ctl, 'F', 9,  0x39u, 9,  "Retrieve");
        dsp_add_key(ctl, 'A', 12, 0x3Cu, 12, "Cancel");

        vis->line_colors[3] = IBMI_5250_COLOR_TURQUOISE;
        vis->line_colors[17] = IBMI_5250_COLOR_TURQUOISE;
        vis_add_span(vis, spans, 19, 2, 4, IBMI_5250_COLOR_TURQUOISE, 0);
        break;
    }

    case SCREEN_QCMD: {
        char hdr[80];
        file->format_count = 1;
        ctl = &file->formats[0];
        snprintf(ctl->name, sizeof(ctl->name), "CMDENTRY");
        ctl->layout_status = IBMI_DSP_PROVEN;

        dsp_add_lit(ctl, 1, 2,  "QCMD");
        dsp_add_lit(ctl, 1, 32, "Command Entry");
        snprintf(hdr, sizeof(hdr),
                 "Request level:   1   User: %-10.10s   Libs: %-2zu   System: %s",
                 sess->job.user[0] ? sess->job.user : "QUSER",
                 sess->job.libl.count, TERMD_SYSTEM_NAME);
        dsp_add_lit(ctl, 2, 2, hdr);
        dsp_add_lit(ctl, 3, 2, "Previous commands and messages:");
        for (i = 0; i < 15u; i++) {
            char fn[12];
            snprintf(fn, sizeof(fn), "OUT%02u", i + 1u);
            dsp_add_fld(ctl, fn, (uint16_t)(4u + i), 2, TERMD_LINE_WIDTH,
                        IBMI_DSP_USAGE_OUTPUT);
        }
        dsp_add_lit(ctl, 19, 2, "Type command, press Enter.");
        dsp_add_lit(ctl, 20, 2, "===>");
        dsp_add_fld(ctl, "CMD", 20, 7, TERMD_CMD_WIDTH, IBMI_DSP_USAGE_BOTH);
        dsp_add_lit(ctl, 22, 2,
            "F3=Exit   F4=Prompt   F5=Refresh   F9=Retrieve   F10=Job log   F12=Cancel");
        dsp_add_fld(ctl, "MSG", 24, 2, TERMD_LINE_WIDTH, IBMI_DSP_USAGE_OUTPUT);

        dsp_add_key(ctl, 'A', 3,  0x33u, 3,  "Exit");
        dsp_add_key(ctl, 'F', 4,  0x34u, 4,  "Prompt");
        dsp_add_key(ctl, 'F', 5,  0x35u, 5,  "Refresh");
        dsp_add_key(ctl, 'F', 9,  0x39u, 9,  "Retrieve");
        dsp_add_key(ctl, 'F', 10, 0x3Au, 10, "Job log");
        dsp_add_key(ctl, 'A', 12, 0x3Cu, 12, "Cancel");

        vis->line_colors[2] = IBMI_5250_COLOR_TURQUOISE;
        vis->line_colors[18] = IBMI_5250_COLOR_TURQUOISE;
        vis_add_span(vis, spans, 20, 2, 4, IBMI_5250_COLOR_TURQUOISE, 0);
        break;
    }

    case SCREEN_WRKLIBPDM: {
        IbmiDspFormat *sfl;
        refresh_lib_rows(sess);
        file->format_count = 2;
        sfl = &file->formats[0];
        ctl = &file->formats[1];

        snprintf(sfl->name, sizeof(sfl->name), "SFL01");
        sfl->is_sfl = 1;
        sfl->sflsiz = 64;
        snprintf(sfl->sflctl_name, sizeof(sfl->sflctl_name), "WRKLIBPDM");
        sfl->layout_status = IBMI_DSP_PROVEN;
        dsp_add_fld(sfl, "OPT",     7, 2,  2,  IBMI_DSP_USAGE_BOTH);
        dsp_add_fld(sfl, "LIBNAME", 7, 7,  12, IBMI_DSP_USAGE_OUTPUT);
        dsp_add_fld(sfl, "LIBKIND", 7, 20, 5,  IBMI_DSP_USAGE_OUTPUT);
        dsp_add_fld(sfl, "LIBCNT",  7, 26, 7,  IBMI_DSP_USAGE_OUTPUT);
        dsp_add_fld(sfl, "LIBPATH", 7, 35, 43, IBMI_DSP_USAGE_OUTPUT);

        snprintf(ctl->name, sizeof(ctl->name), "WRKLIBPDM");
        ctl->is_sflctl = 1;
        ctl->sflpag = TERMD_SFL_PAGE;
        ctl->sflsiz = 64;
        snprintf(ctl->sfl_name, sizeof(ctl->sfl_name), "SFL01");
        ctl->layout_status = IBMI_DSP_PROVEN;
        dsp_add_sfl_effects(ctl);

        dsp_add_lit(ctl, 1, 2,  "WRKLIBPDM");
        dsp_add_lit(ctl, 1, 24, "Work with Libraries Using PDM");
        dsp_add_lit(ctl, 1, 69, TERMD_SYSTEM_NAME);
        dsp_add_lit(ctl, 3, 2,  "Type options, press Enter.");
        dsp_add_lit(ctl, 4, 4,  "5=Display   12=Work with objects");
        dsp_add_lit(ctl, 6, 2,  "Opt  Library      Type  Objects  Path / Schema");
        dsp_add_lit(ctl, 19, 2, "Parameters or command");
        dsp_add_lit(ctl, 20, 2, "===>");
        dsp_add_fld(ctl, "CMD", 20, 7, TERMD_CMD_WIDTH, IBMI_DSP_USAGE_BOTH);
        dsp_add_lit(ctl, 22, 2, "F3=Exit   F4=Prompt   F5=Refresh   F9=Retrieve   F12=Cancel");
        dsp_add_fld(ctl, "MSG", 24, 2, TERMD_LINE_WIDTH, IBMI_DSP_USAGE_OUTPUT);

        dsp_add_key(ctl, 'A', 3,  0x33u, 3,  "Exit");
        dsp_add_key(ctl, 'F', 4,  0x34u, 4,  "Prompt");
        dsp_add_key(ctl, 'F', 5,  0x35u, 5,  "Refresh");
        dsp_add_key(ctl, 'F', 9,  0x39u, 9,  "Retrieve");
        dsp_add_key(ctl, 'A', 12, 0x3Cu, 12, "Cancel");

        vis->line_colors[2] = IBMI_5250_COLOR_TURQUOISE;
        vis->line_colors[3] = IBMI_5250_COLOR_BLUE;
        vis->line_colors[5] = IBMI_5250_COLOR_WHITE;
        vis->line_colors[18] = IBMI_5250_COLOR_TURQUOISE;
        vis_add_span(vis, spans, 6, 2, 76, IBMI_5250_COLOR_WHITE,
                     IBMI_5250_STYLE_UNDERLINE);
        vis_add_span(vis, spans, 20, 2, 4, IBMI_5250_COLOR_TURQUOISE, 0);
        break;
    }

    case SCREEN_WRKOBJPDM: {
        IbmiDspFormat *sfl;
        char hdr[80];
        refresh_obj_rows(sess, frame->arg1);
        file->format_count = 2;
        sfl = &file->formats[0];
        ctl = &file->formats[1];

        snprintf(sfl->name, sizeof(sfl->name), "SFL01");
        sfl->is_sfl = 1;
        sfl->sflsiz = TERMD_SFL_MAX_ITEMS;
        snprintf(sfl->sflctl_name, sizeof(sfl->sflctl_name), "WRKOBJPDM");
        sfl->layout_status = IBMI_DSP_PROVEN;
        dsp_add_fld(sfl, "OPT",     7, 2,  2,  IBMI_DSP_USAGE_BOTH);
        dsp_add_fld(sfl, "OBJNAME", 7, 7,  14, IBMI_DSP_USAGE_OUTPUT);
        dsp_add_fld(sfl, "OBJTYPE", 7, 23, 13, IBMI_DSP_USAGE_OUTPUT);
        dsp_add_fld(sfl, "OBJSIZE", 7, 38, 12, IBMI_DSP_USAGE_OUTPUT);
        dsp_add_fld(sfl, "OBJINFO", 7, 52, 26, IBMI_DSP_USAGE_OUTPUT);

        snprintf(ctl->name, sizeof(ctl->name), "WRKOBJPDM");
        ctl->is_sflctl = 1;
        ctl->sflpag = TERMD_SFL_PAGE;
        ctl->sflsiz = TERMD_SFL_MAX_ITEMS;
        snprintf(ctl->sfl_name, sizeof(ctl->sfl_name), "SFL01");
        ctl->layout_status = IBMI_DSP_PROVEN;
        dsp_add_sfl_effects(ctl);

        dsp_add_lit(ctl, 1, 2,  "WRKOBJPDM");
        dsp_add_lit(ctl, 1, 25, "Work with Objects Using PDM");
        dsp_add_lit(ctl, 1, 69, TERMD_SYSTEM_NAME);
        snprintf(hdr, sizeof(hdr), "Library . . . . .   %-12.12s  Objects: %zu",
                 sess->obj_lib_name, sess->obj_row_count);
        dsp_add_lit(ctl, 2, 2,  hdr);
        dsp_add_lit(ctl, 3, 2,  "Type options, press Enter.");
        dsp_add_lit(ctl, 4, 4,  "5=Display   8=Display description   12=Call program (or C)");
        dsp_add_lit(ctl, 6, 2,  "Opt  Object          Type           Size          Info / Rows");
        dsp_add_lit(ctl, 19, 2, "Parameters or command");
        dsp_add_lit(ctl, 20, 2, "===>");
        dsp_add_fld(ctl, "CMD", 20, 7, TERMD_CMD_WIDTH, IBMI_DSP_USAGE_BOTH);
        dsp_add_lit(ctl, 22, 2, "F3=Exit   F4=Prompt   F5=Refresh   F9=Retrieve   F12=Cancel");
        dsp_add_fld(ctl, "MSG", 24, 2, TERMD_LINE_WIDTH, IBMI_DSP_USAGE_OUTPUT);

        dsp_add_key(ctl, 'A', 3,  0x33u, 3,  "Exit");
        dsp_add_key(ctl, 'F', 4,  0x34u, 4,  "Prompt");
        dsp_add_key(ctl, 'F', 5,  0x35u, 5,  "Refresh");
        dsp_add_key(ctl, 'F', 9,  0x39u, 9,  "Retrieve");
        dsp_add_key(ctl, 'A', 12, 0x3Cu, 12, "Cancel");

        vis->line_colors[2] = IBMI_5250_COLOR_TURQUOISE;
        vis->line_colors[3] = IBMI_5250_COLOR_BLUE;
        vis->line_colors[5] = IBMI_5250_COLOR_WHITE;
        vis->line_colors[18] = IBMI_5250_COLOR_TURQUOISE;
        vis_add_span(vis, spans, 6, 2, 76, IBMI_5250_COLOR_WHITE,
                     IBMI_5250_STYLE_UNDERLINE);
        vis_add_span(vis, spans, 20, 2, 4, IBMI_5250_COLOR_TURQUOISE, 0);
        break;
    }

    case SCREEN_WRKMBRPDM: {
        IbmiDspFormat *sfl;
        char hdr[80];
        refresh_mbr_rows(sess, frame->arg1);
        file->format_count = 2;
        sfl = &file->formats[0];
        ctl = &file->formats[1];

        snprintf(sfl->name, sizeof(sfl->name), "SFL01");
        sfl->is_sfl = 1;
        sfl->sflsiz = TERMD_SFL_MAX_ITEMS;
        snprintf(sfl->sflctl_name, sizeof(sfl->sflctl_name), "WRKMBRPDM");
        sfl->layout_status = IBMI_DSP_PROVEN;
        dsp_add_fld(sfl, "OPT",     7, 2,  2,  IBMI_DSP_USAGE_BOTH);
        dsp_add_fld(sfl, "MBRNAME", 7, 7,  12, IBMI_DSP_USAGE_OUTPUT);
        dsp_add_fld(sfl, "MBRTYPE", 7, 21, 8,  IBMI_DSP_USAGE_OUTPUT);
        dsp_add_fld(sfl, "MBRPATH", 7, 31, 47, IBMI_DSP_USAGE_OUTPUT);

        snprintf(ctl->name, sizeof(ctl->name), "WRKMBRPDM");
        ctl->is_sflctl = 1;
        ctl->sflpag = TERMD_SFL_PAGE;
        ctl->sflsiz = TERMD_SFL_MAX_ITEMS;
        snprintf(ctl->sfl_name, sizeof(ctl->sfl_name), "SFL01");
        ctl->layout_status = IBMI_DSP_PROVEN;
        dsp_add_sfl_effects(ctl);

        dsp_add_lit(ctl, 1, 2,  "WRKMBRPDM");
        dsp_add_lit(ctl, 1, 25, "Work with Members Using PDM");
        dsp_add_lit(ctl, 1, 69, TERMD_SYSTEM_NAME);
        snprintf(hdr, sizeof(hdr), "Source dir . . . : %-44.44s  Members: %zu",
                 sess->mbr_dir_path, sess->mbr_row_count);
        dsp_add_lit(ctl, 2, 2,  hdr);
        dsp_add_lit(ctl, 3, 2,  "Type options, press Enter.");
        dsp_add_lit(ctl, 4, 4,  "5=Display   14=Compile (F4=Prompt compile)");
        dsp_add_lit(ctl, 6, 2,  "Opt  Member        Type      Path / Text");
        dsp_add_lit(ctl, 19, 2, "Parameters or command");
        dsp_add_lit(ctl, 20, 2, "===>");
        dsp_add_fld(ctl, "CMD", 20, 7, TERMD_CMD_WIDTH, IBMI_DSP_USAGE_BOTH);
        dsp_add_lit(ctl, 22, 2, "F3=Exit   F4=Prompt   F5=Refresh   F9=Retrieve   F12=Cancel");
        dsp_add_fld(ctl, "MSG", 24, 2, TERMD_LINE_WIDTH, IBMI_DSP_USAGE_OUTPUT);

        dsp_add_key(ctl, 'A', 3,  0x33u, 3,  "Exit");
        dsp_add_key(ctl, 'F', 4,  0x34u, 4,  "Prompt");
        dsp_add_key(ctl, 'F', 5,  0x35u, 5,  "Refresh");
        dsp_add_key(ctl, 'F', 9,  0x39u, 9,  "Retrieve");
        dsp_add_key(ctl, 'A', 12, 0x3Cu, 12, "Cancel");

        vis->line_colors[2] = IBMI_5250_COLOR_TURQUOISE;
        vis->line_colors[3] = IBMI_5250_COLOR_BLUE;
        vis->line_colors[5] = IBMI_5250_COLOR_WHITE;
        vis->line_colors[18] = IBMI_5250_COLOR_TURQUOISE;
        vis_add_span(vis, spans, 6, 2, 76, IBMI_5250_COLOR_WHITE,
                     IBMI_5250_STYLE_UNDERLINE);
        vis_add_span(vis, spans, 20, 2, 4, IBMI_5250_COLOR_TURQUOISE, 0);
        break;
    }

    case SCREEN_OBJ_VIEW: {
        file->format_count = 1;
        ctl = &file->formats[0];
        snprintf(ctl->name, sizeof(ctl->name), "DSPOBJ");
        ctl->layout_status = IBMI_DSP_PROVEN;

        dsp_add_lit(ctl, 1, 2,  "DSPOBJ");
        dsp_add_lit(ctl, 1, 31, "Display Object");
        dsp_add_lit(ctl, 1, 69, TERMD_SYSTEM_NAME);
        dsp_add_lit(ctl, 2, 2,  sess->view_title);
        for (i = 0; i < 17u; i++) {
            char fn[12];
            snprintf(fn, sizeof(fn), "LN%02u", i + 1u);
            dsp_add_fld(ctl, fn, (uint16_t)(4u + i), 2, TERMD_LINE_WIDTH,
                        IBMI_DSP_USAGE_OUTPUT);
        }
        dsp_add_lit(ctl, 22, 2, "F3=Exit   F12=Cancel   PageUp/PageDown=Scroll");
        dsp_add_fld(ctl, "MSG", 24, 2, TERMD_LINE_WIDTH, IBMI_DSP_USAGE_OUTPUT);

        dsp_add_key(ctl, 'A', 3,  0x33u, 3,  "Exit");
        dsp_add_key(ctl, 'A', 12, 0x3Cu, 12, "Cancel");
        break;
    }

    case SCREEN_WRKACTJOB: {
        IbmiDspFormat *sfl;
        char hdr[80];
        refresh_actjob_rows(sess);
        file->format_count = 2;
        sfl = &file->formats[0];
        ctl = &file->formats[1];

        snprintf(sfl->name, sizeof(sfl->name), "SFL01");
        sfl->is_sfl = 1;
        sfl->sflsiz = 16;
        snprintf(sfl->sflctl_name, sizeof(sfl->sflctl_name), "WRKACTJOB");
        sfl->layout_status = IBMI_DSP_PROVEN;
        dsp_add_fld(sfl, "OPT",    7, 2,  2,  IBMI_DSP_USAGE_BOTH);
        dsp_add_fld(sfl, "JOBNAM", 7, 7,  14, IBMI_DSP_USAGE_OUTPUT);
        dsp_add_fld(sfl, "JOBUSR", 7, 23, 12, IBMI_DSP_USAGE_OUTPUT);
        dsp_add_fld(sfl, "JOBTYP", 7, 36, 5,  IBMI_DSP_USAGE_OUTPUT);
        dsp_add_fld(sfl, "JOBCPU", 7, 43, 9,  IBMI_DSP_USAGE_OUTPUT);
        dsp_add_fld(sfl, "JOBRSS", 7, 54, 10, IBMI_DSP_USAGE_OUTPUT);
        dsp_add_fld(sfl, "JOBSTS", 7, 66, 8,  IBMI_DSP_USAGE_OUTPUT);

        snprintf(ctl->name, sizeof(ctl->name), "WRKACTJOB");
        ctl->is_sflctl = 1;
        ctl->sflpag = TERMD_SFL_PAGE;
        ctl->sflsiz = 16;
        snprintf(ctl->sfl_name, sizeof(ctl->sfl_name), "SFL01");
        ctl->layout_status = IBMI_DSP_PROVEN;
        dsp_add_sfl_effects(ctl);

        dsp_add_lit(ctl, 1, 2,  "WRKACTJOB");
        dsp_add_lit(ctl, 1, 28, "Work with Active Jobs");
        dsp_add_lit(ctl, 1, 69, TERMD_SYSTEM_NAME);
        snprintf(hdr, sizeof(hdr),
                 "CPU ms: %-6ld  RSS KiB: %-7ld  Active jobs: %-2zu  Backend: %s",
                 current_cpu_ms(), current_rss_kib(), sess->job_row_count,
                 sess->pg ? "POSTGRES" : "LOCAL");
        dsp_add_lit(ctl, 2, 2,  hdr);
        dsp_add_lit(ctl, 3, 2,  "Type options, press Enter.");
        dsp_add_lit(ctl, 4, 4,  "5=Work with (Display Job Log)");
        dsp_add_lit(ctl, 6, 2,  "Opt  Subsystem/Job   User         Type  CPU ms     RSS KiB     Status");
        dsp_add_lit(ctl, 19, 2, "Parameters or command");
        dsp_add_lit(ctl, 20, 2, "===>");
        dsp_add_fld(ctl, "CMD", 20, 7, TERMD_CMD_WIDTH, IBMI_DSP_USAGE_BOTH);
        dsp_add_lit(ctl, 22, 2, "F3=Exit   F4=Prompt   F5=Refresh   F9=Retrieve   F12=Cancel");
        dsp_add_fld(ctl, "MSG", 24, 2, TERMD_LINE_WIDTH, IBMI_DSP_USAGE_OUTPUT);

        dsp_add_key(ctl, 'A', 3,  0x33u, 3,  "Exit");
        dsp_add_key(ctl, 'F', 4,  0x34u, 4,  "Prompt");
        dsp_add_key(ctl, 'F', 5,  0x35u, 5,  "Refresh");
        dsp_add_key(ctl, 'F', 9,  0x39u, 9,  "Retrieve");
        dsp_add_key(ctl, 'A', 12, 0x3Cu, 12, "Cancel");

        vis->line_colors[2] = IBMI_5250_COLOR_TURQUOISE;
        vis->line_colors[3] = IBMI_5250_COLOR_BLUE;
        vis->line_colors[5] = IBMI_5250_COLOR_WHITE;
        vis->line_colors[18] = IBMI_5250_COLOR_TURQUOISE;
        vis_add_span(vis, spans, 6, 2, 76, IBMI_5250_COLOR_WHITE,
                     IBMI_5250_STYLE_UNDERLINE);
        vis_add_span(vis, spans, 20, 2, 4, IBMI_5250_COLOR_TURQUOISE, 0);
        break;
    }

    case SCREEN_DSPJOBLOG: {
        char hdr[80];
        file->format_count = 1;
        ctl = &file->formats[0];
        snprintf(ctl->name, sizeof(ctl->name), "DSPJOBLOG");
        ctl->layout_status = IBMI_DSP_PROVEN;

        dsp_add_lit(ctl, 1, 2,  "DSPJOBLOG");
        dsp_add_lit(ctl, 1, 30, "Display Job Log");
        dsp_add_lit(ctl, 1, 69, TERMD_SYSTEM_NAME);
        snprintf(hdr, sizeof(hdr),
                 "Job: QPADEV0001/%-10.10s  Entries: %-3zu  Detail: %s",
                 sess->job.user[0] ? sess->job.user : "QUSER",
                 sess->joblog_count + sess->job.msgq.count,
                 frame->detail_mode ? "ALL" : "SUMMARY");
        dsp_add_lit(ctl, 2, 2, hdr);
        for (i = 0; i < 15u; i++) {
            char fn[12];
            snprintf(fn, sizeof(fn), "LOG%02u", i + 1u);
            dsp_add_fld(ctl, fn, (uint16_t)(4u + i), 2, TERMD_LINE_WIDTH,
                        IBMI_DSP_USAGE_OUTPUT);
        }
        dsp_add_lit(ctl, 19, 2, "Command");
        dsp_add_lit(ctl, 20, 2, "===>");
        dsp_add_fld(ctl, "CMD", 20, 7, TERMD_CMD_WIDTH, IBMI_DSP_USAGE_BOTH);
        dsp_add_lit(ctl, 22, 2,
            "F3=Exit   F5=Refresh   F10=Display detailed messages   F12=Cancel");
        dsp_add_fld(ctl, "MSG", 24, 2, TERMD_LINE_WIDTH, IBMI_DSP_USAGE_OUTPUT);

        dsp_add_key(ctl, 'A', 3,  0x33u, 3,  "Exit");
        dsp_add_key(ctl, 'F', 5,  0x35u, 5,  "Refresh");
        dsp_add_key(ctl, 'F', 10, 0x3Au, 10, "Detailed");
        dsp_add_key(ctl, 'A', 12, 0x3Cu, 12, "Cancel");

        vis->line_colors[18] = IBMI_5250_COLOR_TURQUOISE;
        vis_add_span(vis, spans, 20, 2, 4, IBMI_5250_COLOR_TURQUOISE, 0);
        break;
    }

    case SCREEN_STRSQL: {
        char hdr[80];
        file->format_count = 1;
        ctl = &file->formats[0];
        snprintf(ctl->name, sizeof(ctl->name), "STRSQL");
        ctl->layout_status = IBMI_DSP_PROVEN;

        dsp_add_lit(ctl, 1, 2,  "STRSQL");
        dsp_add_lit(ctl, 1, 28, "Enter SQL Statements");
        dsp_add_lit(ctl, 1, 69, TERMD_SYSTEM_NAME);
        snprintf(hdr, sizeof(hdr),
                 "Schema/Lib: %-12.12s   Backend: %-8s   Rows: %zu",
                 sess->job.curlib[0] ? sess->job.curlib
                 : (sess->job.libl.count > 0 && sess->job.libl.entries[0].name[0]
                    ? sess->job.libl.entries[0].name : "*LIBL"),
                 sess->pg ? "POSTGRES" : "LOCAL",
                 sess->sql_line_count);
        dsp_add_lit(ctl, 2, 2, hdr);
        for (i = 0; i < 12u; i++) {
            char fn[12];
            snprintf(fn, sizeof(fn), "ROW%02u", i + 1u);
            dsp_add_fld(ctl, fn, (uint16_t)(4u + i), 2, TERMD_LINE_WIDTH,
                        IBMI_DSP_USAGE_OUTPUT);
        }
        dsp_add_lit(ctl, 17, 2,
            "Enter SQL statement (SELECT / CREATE TABLE / INSERT / UPDATE / DELETE):");
        dsp_add_fld(ctl, "SQL1", 18, 2, TERMD_LINE_WIDTH, IBMI_DSP_USAGE_BOTH);
        dsp_add_fld(ctl, "SQL2", 19, 2, TERMD_LINE_WIDTH, IBMI_DSP_USAGE_BOTH);
        dsp_add_fld(ctl, "SQL3", 20, 2, TERMD_LINE_WIDTH, IBMI_DSP_USAGE_BOTH);
        dsp_add_lit(ctl, 22, 2,
            "F3=Exit SQL   F5=Refresh   F9=Retrieve   F12=Cancel   PageUp/Down=Scroll");
        dsp_add_fld(ctl, "MSG", 24, 2, TERMD_LINE_WIDTH, IBMI_DSP_USAGE_OUTPUT);

        dsp_add_key(ctl, 'A', 3,  0x33u, 3,  "Exit");
        dsp_add_key(ctl, 'F', 5,  0x35u, 5,  "Refresh");
        dsp_add_key(ctl, 'F', 9,  0x39u, 9,  "Retrieve");
        dsp_add_key(ctl, 'A', 12, 0x3Cu, 12, "Cancel");

        vis->line_colors[3] = IBMI_5250_COLOR_TURQUOISE;
        vis->line_colors[16] = IBMI_5250_COLOR_TURQUOISE;
        break;
    }

    case SCREEN_PROMPT: {
        const IbmiClCmdSpec *bs = frame->prompt_is_build
                                  ? ibmi_build_find_spec(frame->arg1)
                                  : NULL;
        if (frame->prompt_select
                || (frame->prompt_is_build && bs == NULL)
                || (!frame->prompt_is_build
                    && (frame->prompt_cmd_idx < 0
                        || (size_t)frame->prompt_cmd_idx >= ibmi_cmd_prompt_count))) {
            IbmiDspFormat *sfl;
            file->format_count = 2;
            sfl = &file->formats[0];
            ctl = &file->formats[1];

            snprintf(sfl->name, sizeof(sfl->name), "SFL01");
            sfl->is_sfl = 1;
            sfl->sflsiz = 64;
            snprintf(sfl->sflctl_name, sizeof(sfl->sflctl_name), "PROMPT");
            sfl->layout_status = IBMI_DSP_PROVEN;
            dsp_add_fld(sfl, "OPT",   7, 2,  2,  IBMI_DSP_USAGE_BOTH);
            dsp_add_fld(sfl, "PCMD",  7, 7,  12, IBMI_DSP_USAGE_OUTPUT);
            dsp_add_fld(sfl, "PDESC", 7, 21, 56, IBMI_DSP_USAGE_OUTPUT);

            snprintf(ctl->name, sizeof(ctl->name), "PROMPT");
            ctl->is_sflctl = 1;
            ctl->sflpag = TERMD_SFL_PAGE;
            ctl->sflsiz = 64;
            snprintf(ctl->sfl_name, sizeof(ctl->sfl_name), "SFL01");
            ctl->layout_status = IBMI_DSP_PROVEN;
            dsp_add_sfl_effects(ctl);

            dsp_add_lit(ctl, 1, 2,  "PROMPT");
            dsp_add_lit(ctl, 1, 26, "Select Command to Prompt (F4)");
            dsp_add_lit(ctl, 1, 69, TERMD_SYSTEM_NAME);
            dsp_add_lit(ctl, 3, 2,  "Type option 1 to prompt command, press Enter.");
            dsp_add_lit(ctl, 6, 2,  "Opt  Command       Description");
            dsp_add_lit(ctl, 22, 2, "F3=Exit   F12=Cancel   PageUp/PageDown=Scroll");
            dsp_add_fld(ctl, "MSG", 24, 2, TERMD_LINE_WIDTH, IBMI_DSP_USAGE_OUTPUT);

            dsp_add_key(ctl, 'A', 3,  0x33u, 3,  "Exit");
            dsp_add_key(ctl, 'A', 12, 0x3Cu, 12, "Cancel");

            vis->line_colors[2] = IBMI_5250_COLOR_TURQUOISE;
            vis->line_colors[5] = IBMI_5250_COLOR_WHITE;
            vis_add_span(vis, spans, 6, 2, 76, IBMI_5250_COLOR_WHITE,
                         IBMI_5250_STYLE_UNDERLINE);
        } else if (frame->prompt_is_build && bs != NULL) {
            uint16_t step = (bs->n_params <= 7u) ? 2u : 1u;
            file->format_count = 1;
            ctl = &file->formats[0];
            snprintf(ctl->name, sizeof(ctl->name), "PROMPT");
            ctl->layout_status = IBMI_DSP_PROVEN;

            dsp_add_lit(ctl, 1, 2,  bs->name);
            dsp_add_lit(ctl, 1, 16, bs->title);
            if (bs->usage != NULL && bs->usage[0] != '\0') {
                char uline[TERMD_LINE_WIDTH + 1u];
                copy_trunc(uline, sizeof(uline), bs->usage);
                dsp_add_lit(ctl, 2, 2, uline);
            }
            dsp_add_lit(ctl, 3, 2,  "Type choices, press Enter.");
            if (bs->n_params == 0) {
                dsp_add_lit(ctl, 5, 4,
                            "No parameters required. Press Enter to execute.");
            }
            for (i = 0; i < bs->n_params && i < IBMI_BUILD_MAX_SPEC_PARAMS; i++) {
                char lbl[32];
                char pname[8];
                char kwhint[16];
                uint16_t row = (uint16_t)(5u + i * step);
                if (row > 20u) {
                    break;
                }
                snprintf(lbl, sizeof(lbl), "%-20.20s :", bs->params[i].label);
                snprintf(pname, sizeof(pname), "P%u", i + 1u);
                snprintf(kwhint, sizeof(kwhint), "%-11.11s", bs->params[i].keyword);
                dsp_add_lit(ctl, row, 2, lbl);
                dsp_add_fld(ctl, pname, row, 25, 42, IBMI_DSP_USAGE_BOTH);
                dsp_add_lit(ctl, row, 68, kwhint);
                vis_add_span(vis, spans, (uint8_t)row, 2, 22,
                             IBMI_5250_COLOR_TURQUOISE, 0);
                vis_add_span(vis, spans, (uint8_t)row, 68, 11,
                             IBMI_5250_COLOR_BLUE, 0);
            }
            dsp_add_lit(ctl, 22, 2, "F3=Exit   F12=Cancel");
            dsp_add_fld(ctl, "MSG", 24, 2, TERMD_LINE_WIDTH, IBMI_DSP_USAGE_OUTPUT);

            dsp_add_key(ctl, 'A', 3,  0x33u, 3,  "Exit");
            dsp_add_key(ctl, 'A', 12, 0x3Cu, 12, "Cancel");
            vis->line_colors[2] = IBMI_5250_COLOR_TURQUOISE;
        } else {
            const IbmiCmdPromptSpec *ps =
                &ibmi_cmd_prompts[frame->prompt_cmd_idx];
            file->format_count = 1;
            ctl = &file->formats[0];
            snprintf(ctl->name, sizeof(ctl->name), "PROMPT");
            ctl->layout_status = IBMI_DSP_PROVEN;

            dsp_add_lit(ctl, 1, 2,  ps->cmd);
            dsp_add_lit(ctl, 1, 22, ps->title);
            dsp_add_lit(ctl, 3, 2,  "Type choices, press Enter.");
            if (ps->param_count == 0) {
                dsp_add_lit(ctl, 6, 4,
                            "No parameters required. Press Enter to execute.");
            }
            for (i = 0; i < ps->param_count && i < 4u; i++) {
                char lbl[36];
                char pname[8];
                uint16_t row = (uint16_t)(6u + i * 2u);
                snprintf(lbl, sizeof(lbl), "%-14.14s . . . . . . . :",
                         ps->params[i].label);
                snprintf(pname, sizeof(pname), "P%u", i + 1u);
                dsp_add_lit(ctl, row, 2, lbl);
                dsp_add_fld(ctl, pname, row, 32, ps->params[i].width,
                            IBMI_DSP_USAGE_BOTH);
                vis_add_span(vis, spans, (uint8_t)row, 2, 28,
                             IBMI_5250_COLOR_TURQUOISE, 0);
            }
            dsp_add_lit(ctl, 22, 2, "F3=Exit   F12=Cancel");
            dsp_add_fld(ctl, "MSG", 24, 2, TERMD_LINE_WIDTH, IBMI_DSP_USAGE_OUTPUT);

            dsp_add_key(ctl, 'A', 3,  0x33u, 3,  "Exit");
            dsp_add_key(ctl, 'A', 12, 0x3Cu, 12, "Cancel");
            vis->line_colors[2] = IBMI_5250_COLOR_TURQUOISE;
        }
        break;
    }
    }

    snprintf(fmt_out, fmt_cap, "%s", ctl->name);

    /* Recreate clean IbmiDspSession for this screen frame */
    if (sess->cur_dsp != NULL) {
        ibmi_dsp_session_destroy(sess->cur_dsp);
        sess->cur_dsp = NULL;
    }
    sess->cur_dsp = ibmi_dsp_session_create(file, err, sizeof(err));
    if (sess->cur_dsp == NULL) {
        return -1;
    }

    /* Populate subfile rows or scrollable output fields */
    if (frame->id == SCREEN_MAIN) {
        (void)ibmi_dsp_set_field(sess->cur_dsp, "MAIN", "CMD",
                                 sess->prefill_cmd, err, sizeof(err));
        (void)ibmi_dsp_set_field(sess->cur_dsp, "MAIN", "MSG",
                                 sess->status_msg, err, sizeof(err));
    } else if (frame->id == SCREEN_QCMD) {
        size_t total = sess->qcmd_count;
        size_t start = 0;
        if (total > 15u) {
            if (frame->scroll_top > total - 15u) {
                frame->scroll_top = total - 15u;
            }
            start = frame->scroll_top;
        } else {
            frame->scroll_top = 0;
        }
        for (i = 0; i < 15u; i++) {
            char fn[12];
            const char *txt = (start + i < total)
                              ? sess->qcmd_lines[start + i] : "";
            snprintf(fn, sizeof(fn), "OUT%02u", i + 1u);
            (void)ibmi_dsp_set_field(sess->cur_dsp, "CMDENTRY", fn,
                                     txt, err, sizeof(err));
        }
        (void)ibmi_dsp_set_field(sess->cur_dsp, "CMDENTRY", "CMD",
                                 sess->prefill_cmd, err, sizeof(err));
        (void)ibmi_dsp_set_field(sess->cur_dsp, "CMDENTRY", "MSG",
                                 sess->status_msg, err, sizeof(err));
    } else if (frame->id == SCREEN_WRKLIBPDM) {
        size_t r;
        ibmi_dsp_set_indicator(sess->cur_dsp, 31, sess->lib_row_count > 0);
        ibmi_dsp_set_indicator(sess->cur_dsp, 32, 1);
        ibmi_dsp_set_indicator(sess->cur_dsp, 33, 1);
        for (r = 0; r < sess->lib_row_count; r++) {
            char cnt[16];
            snprintf(cnt, sizeof(cnt), "%zu", sess->lib_rows[r].obj_count);
            (void)ibmi_dsp_set_field(sess->cur_dsp, "SFL01", "OPT", "", err, sizeof(err));
            (void)ibmi_dsp_set_field(sess->cur_dsp, "SFL01", "LIBNAME",
                                     sess->lib_rows[r].name, err, sizeof(err));
            (void)ibmi_dsp_set_field(sess->cur_dsp, "SFL01", "LIBKIND",
                                     sess->lib_rows[r].kind, err, sizeof(err));
            (void)ibmi_dsp_set_field(sess->cur_dsp, "SFL01", "LIBCNT",
                                     sess->lib_rows[r].is_pg_schema ? "-" : cnt,
                                     err, sizeof(err));
            (void)ibmi_dsp_set_field(sess->cur_dsp, "SFL01", "LIBPATH",
                                     sess->lib_rows[r].path, err, sizeof(err));
            (void)ibmi_dsp_write(sess->cur_dsp, "SFL01", (uint16_t)(r + 1u),
                                 err, sizeof(err));
        }
        dsp_set_sfl_top(sess->cur_dsp, "WRKLIBPDM", &frame->scroll_top,
                        sess->lib_row_count);
        (void)ibmi_dsp_set_field(sess->cur_dsp, "WRKLIBPDM", "CMD",
                                 sess->prefill_cmd, err, sizeof(err));
        (void)ibmi_dsp_set_field(sess->cur_dsp, "WRKLIBPDM", "MSG",
                                 sess->status_msg, err, sizeof(err));
    } else if (frame->id == SCREEN_WRKOBJPDM) {
        size_t r;
        ibmi_dsp_set_indicator(sess->cur_dsp, 31, sess->obj_row_count > 0);
        ibmi_dsp_set_indicator(sess->cur_dsp, 32, 1);
        ibmi_dsp_set_indicator(sess->cur_dsp, 33, 1);
        for (r = 0; r < sess->obj_row_count; r++) {
            const IbmiObjInfo *o = &sess->obj_rows[r];
            char sz[16], info[32];
            snprintf(sz, sizeof(sz), "%" PRIu64 " B", o->size_bytes);
            if (o->kind == IBMI_OBJ_FILE_PF || o->kind == IBMI_OBJ_FILE_LF) {
                snprintf(info, sizeof(info), "%" PRIu64 " rows", o->record_count);
            } else if (o->kind == IBMI_OBJ_PGM_SO) {
                snprintf(info, sizeof(info), "Native Linux .so");
            } else if (o->kind == IBMI_OBJ_PGM) {
                snprintf(info, sizeof(info), "PowerPC-AS *PGM");
            } else {
                snprintf(info, sizeof(info), "-");
            }
            (void)ibmi_dsp_set_field(sess->cur_dsp, "SFL01", "OPT", "", err, sizeof(err));
            (void)ibmi_dsp_set_field(sess->cur_dsp, "SFL01", "OBJNAME",
                                     o->name, err, sizeof(err));
            (void)ibmi_dsp_set_field(sess->cur_dsp, "SFL01", "OBJTYPE",
                                     ibmi_obj_kind_name(o->kind), err, sizeof(err));
            (void)ibmi_dsp_set_field(sess->cur_dsp, "SFL01", "OBJSIZE",
                                     sz, err, sizeof(err));
            (void)ibmi_dsp_set_field(sess->cur_dsp, "SFL01", "OBJINFO",
                                     info, err, sizeof(err));
            (void)ibmi_dsp_write(sess->cur_dsp, "SFL01", (uint16_t)(r + 1u),
                                 err, sizeof(err));
        }
        dsp_set_sfl_top(sess->cur_dsp, "WRKOBJPDM", &frame->scroll_top,
                        sess->obj_row_count);
        (void)ibmi_dsp_set_field(sess->cur_dsp, "WRKOBJPDM", "CMD",
                                 sess->prefill_cmd, err, sizeof(err));
        (void)ibmi_dsp_set_field(sess->cur_dsp, "WRKOBJPDM", "MSG",
                                 sess->status_msg, err, sizeof(err));
    } else if (frame->id == SCREEN_WRKMBRPDM) {
        size_t r;
        ibmi_dsp_set_indicator(sess->cur_dsp, 31, sess->mbr_row_count > 0);
        ibmi_dsp_set_indicator(sess->cur_dsp, 32, 1);
        ibmi_dsp_set_indicator(sess->cur_dsp, 33, 1);
        for (r = 0; r < sess->mbr_row_count; r++) {
            const TermdMbrRow *m = &sess->mbr_rows[r];
            (void)ibmi_dsp_set_field(sess->cur_dsp, "SFL01", "OPT", "", err, sizeof(err));
            (void)ibmi_dsp_set_field(sess->cur_dsp, "SFL01", "MBRNAME",
                                     m->member, err, sizeof(err));
            (void)ibmi_dsp_set_field(sess->cur_dsp, "SFL01", "MBRTYPE",
                                     m->type, err, sizeof(err));
            (void)ibmi_dsp_set_field(sess->cur_dsp, "SFL01", "MBRPATH",
                                     m->rel_path, err, sizeof(err));
            (void)ibmi_dsp_write(sess->cur_dsp, "SFL01", (uint16_t)(r + 1u),
                                 err, sizeof(err));
        }
        dsp_set_sfl_top(sess->cur_dsp, "WRKMBRPDM", &frame->scroll_top,
                        sess->mbr_row_count);
        (void)ibmi_dsp_set_field(sess->cur_dsp, "WRKMBRPDM", "CMD",
                                 sess->prefill_cmd, err, sizeof(err));
        (void)ibmi_dsp_set_field(sess->cur_dsp, "WRKMBRPDM", "MSG",
                                 sess->status_msg, err, sizeof(err));
    } else if (frame->id == SCREEN_OBJ_VIEW) {
        size_t start = frame->scroll_top;
        if (start >= sess->view_line_count) {
            start = 0;
            frame->scroll_top = 0;
        }
        for (i = 0; i < 17u; i++) {
            char fn[12];
            const char *txt = (start + i < sess->view_line_count)
                              ? sess->view_lines[start + i] : "";
            snprintf(fn, sizeof(fn), "LN%02u", i + 1u);
            (void)ibmi_dsp_set_field(sess->cur_dsp, "DSPOBJ", fn,
                                     txt, err, sizeof(err));
        }
        (void)ibmi_dsp_set_field(sess->cur_dsp, "DSPOBJ", "MSG",
                                 sess->status_msg, err, sizeof(err));
    } else if (frame->id == SCREEN_WRKACTJOB) {
        size_t r;
        ibmi_dsp_set_indicator(sess->cur_dsp, 31, sess->job_row_count > 0);
        ibmi_dsp_set_indicator(sess->cur_dsp, 32, 1);
        ibmi_dsp_set_indicator(sess->cur_dsp, 33, 1);
        for (r = 0; r < sess->job_row_count; r++) {
            const TermdJobRow *jr = &sess->job_rows[r];
            char cpu[24], rss[24];
            snprintf(cpu, sizeof(cpu), "%ld", jr->cpu_ms);
            if (jr->rss_kib > 0) {
                snprintf(rss, sizeof(rss), "%ld", jr->rss_kib);
            } else {
                snprintf(rss, sizeof(rss), "-");
            }
            (void)ibmi_dsp_set_field(sess->cur_dsp, "SFL01", "OPT", "", err, sizeof(err));
            (void)ibmi_dsp_set_field(sess->cur_dsp, "SFL01", "JOBNAM",
                                     jr->job_name, err, sizeof(err));
            (void)ibmi_dsp_set_field(sess->cur_dsp, "SFL01", "JOBUSR",
                                     jr->user, err, sizeof(err));
            (void)ibmi_dsp_set_field(sess->cur_dsp, "SFL01", "JOBTYP",
                                     jr->type, err, sizeof(err));
            (void)ibmi_dsp_set_field(sess->cur_dsp, "SFL01", "JOBCPU",
                                     cpu, err, sizeof(err));
            (void)ibmi_dsp_set_field(sess->cur_dsp, "SFL01", "JOBRSS",
                                     rss, err, sizeof(err));
            (void)ibmi_dsp_set_field(sess->cur_dsp, "SFL01", "JOBSTS",
                                     jr->status, err, sizeof(err));
            (void)ibmi_dsp_write(sess->cur_dsp, "SFL01", (uint16_t)(r + 1u),
                                 err, sizeof(err));
        }
        dsp_set_sfl_top(sess->cur_dsp, "WRKACTJOB", &frame->scroll_top,
                        sess->job_row_count);
        (void)ibmi_dsp_set_field(sess->cur_dsp, "WRKACTJOB", "CMD",
                                 sess->prefill_cmd, err, sizeof(err));
        (void)ibmi_dsp_set_field(sess->cur_dsp, "WRKACTJOB", "MSG",
                                 sess->status_msg, err, sizeof(err));
    } else if (frame->id == SCREEN_DSPJOBLOG) {
        char merged[TERMD_JOBLOG_MAX + IBMI_MSGQ_MAX_MSGS][TERMD_LINE_WIDTH + 1u];
        size_t total = 0, start = frame->scroll_top;
        size_t k;
        for (k = 0; k < sess->joblog_count; k++) {
            snprintf(merged[total++], sizeof(merged[0]), "%s", sess->joblog[k]);
        }
        for (k = 0; k < sess->job.msgq.count; k++) {
            const IbmiMsg *m = &sess->job.msgq.entries[k];
            char mt[48];
            size_t j, n;
            if (!m->active) {
                continue;
            }
            n = m->data_len < sizeof(mt) - 1u ? m->data_len : sizeof(mt) - 1u;
            for (j = 0; j < n; j++) {
                uint8_t b = m->data[j];
                mt[j] = (b >= 0x20u && b <= 0x7Eu) ? (char)b : ' ';
            }
            mt[n] = '\0';
            if (frame->detail_mode) {
                snprintf(merged[total++], sizeof(merged[0]),
                         "MSGQ [%s] %s (%s): %s", m->msg_id, m->msg_type,
                         m->msg_file, mt);
            } else {
                snprintf(merged[total++], sizeof(merged[0]),
                         "MSGQ [%s] %s", m->msg_id, mt);
            }
        }
        if (start >= total) {
            start = 0;
            frame->scroll_top = 0;
        }
        for (i = 0; i < 15u; i++) {
            char fn[12];
            const char *txt = (start + i < total) ? merged[start + i] : "";
            snprintf(fn, sizeof(fn), "LOG%02u", i + 1u);
            (void)ibmi_dsp_set_field(sess->cur_dsp, "DSPJOBLOG", fn,
                                     txt, err, sizeof(err));
        }
        (void)ibmi_dsp_set_field(sess->cur_dsp, "DSPJOBLOG", "CMD",
                                 sess->prefill_cmd, err, sizeof(err));
        (void)ibmi_dsp_set_field(sess->cur_dsp, "DSPJOBLOG", "MSG",
                                 sess->status_msg, err, sizeof(err));
    } else if (frame->id == SCREEN_STRSQL) {
        size_t start = frame->scroll_top;
        if (start >= sess->sql_line_count) {
            start = 0;
            frame->scroll_top = 0;
        }
        for (i = 0; i < 12u; i++) {
            char fn[12];
            const char *txt = (start + i < sess->sql_line_count)
                              ? sess->sql_lines[start + i] : "";
            snprintf(fn, sizeof(fn), "ROW%02u", i + 1u);
            (void)ibmi_dsp_set_field(sess->cur_dsp, "STRSQL", fn,
                                     txt, err, sizeof(err));
        }
        (void)ibmi_dsp_set_field(sess->cur_dsp, "STRSQL", "SQL1",
                                 sess->prefill_cmd, err, sizeof(err));
        (void)ibmi_dsp_set_field(sess->cur_dsp, "STRSQL", "SQL2", "",
                                 err, sizeof(err));
        (void)ibmi_dsp_set_field(sess->cur_dsp, "STRSQL", "SQL3", "",
                                 err, sizeof(err));
        (void)ibmi_dsp_set_field(sess->cur_dsp, "STRSQL", "MSG",
                                 sess->status_msg, err, sizeof(err));
    } else if (frame->id == SCREEN_PROMPT) {
        const IbmiClCmdSpec *bs = frame->prompt_is_build
                                  ? ibmi_build_find_spec(frame->arg1)
                                  : NULL;
        if (frame->prompt_select
                || (frame->prompt_is_build && bs == NULL)
                || (!frame->prompt_is_build
                    && (frame->prompt_cmd_idx < 0
                        || (size_t)frame->prompt_cmd_idx >= ibmi_cmd_prompt_count))) {
            size_t r;
            size_t bcount = 0;
            const IbmiClCmdSpec *bspecs = ibmi_build_all_specs(&bcount);
            size_t total = ibmi_cmd_prompt_count + bcount;
            ibmi_dsp_set_indicator(sess->cur_dsp, 31, total > 0);
            ibmi_dsp_set_indicator(sess->cur_dsp, 32, 1);
            ibmi_dsp_set_indicator(sess->cur_dsp, 33, 1);
            for (r = 0; r < ibmi_cmd_prompt_count; r++) {
                (void)ibmi_dsp_set_field(sess->cur_dsp, "SFL01", "OPT", "",
                                         err, sizeof(err));
                (void)ibmi_dsp_set_field(sess->cur_dsp, "SFL01", "PCMD",
                                         ibmi_cmd_prompts[r].cmd,
                                         err, sizeof(err));
                (void)ibmi_dsp_set_field(sess->cur_dsp, "SFL01", "PDESC",
                                         ibmi_cmd_prompts[r].title,
                                         err, sizeof(err));
                (void)ibmi_dsp_write(sess->cur_dsp, "SFL01", (uint16_t)(r + 1u),
                                     err, sizeof(err));
            }
            for (r = 0; r < bcount && ibmi_cmd_prompt_count + r < 64u; r++) {
                (void)ibmi_dsp_set_field(sess->cur_dsp, "SFL01", "OPT", "",
                                         err, sizeof(err));
                (void)ibmi_dsp_set_field(sess->cur_dsp, "SFL01", "PCMD",
                                         bspecs[r].name,
                                         err, sizeof(err));
                (void)ibmi_dsp_set_field(sess->cur_dsp, "SFL01", "PDESC",
                                         bspecs[r].title,
                                         err, sizeof(err));
                (void)ibmi_dsp_write(sess->cur_dsp, "SFL01",
                                     (uint16_t)(ibmi_cmd_prompt_count + r + 1u),
                                     err, sizeof(err));
            }
            dsp_set_sfl_top(sess->cur_dsp, "PROMPT", &frame->scroll_top,
                            total < 64u ? total : 64u);
            (void)ibmi_dsp_set_field(sess->cur_dsp, "PROMPT", "MSG",
                                     sess->status_msg, err, sizeof(err));
        } else if (frame->prompt_is_build && bs != NULL) {
            for (i = 0; i < bs->n_params && i < IBMI_BUILD_MAX_SPEC_PARAMS; i++) {
                char pname[8];
                const char *val = sess->prompt_has_vals
                                  ? sess->prompt_vals[i]
                                  : (bs->params[i].dft ? bs->params[i].dft : "");
                snprintf(pname, sizeof(pname), "P%u", i + 1u);
                (void)ibmi_dsp_set_field(sess->cur_dsp, "PROMPT", pname,
                                         val, err, sizeof(err));
            }
            (void)ibmi_dsp_set_field(sess->cur_dsp, "PROMPT", "MSG",
                                     sess->status_msg, err, sizeof(err));
        } else {
            const IbmiCmdPromptSpec *ps =
                &ibmi_cmd_prompts[frame->prompt_cmd_idx];
            for (i = 0; i < ps->param_count && i < 4u; i++) {
                char pname[8];
                snprintf(pname, sizeof(pname), "P%u", i + 1u);
                (void)ibmi_dsp_set_field(sess->cur_dsp, "PROMPT", pname,
                                         ps->params[i].default_val,
                                         err, sizeof(err));
            }
            (void)ibmi_dsp_set_field(sess->cur_dsp, "PROMPT", "MSG",
                                     sess->status_msg, err, sizeof(err));
        }
    }

    sess->prefill_cmd[0] = '\0';
    return ibmi_dsp_write(sess->cur_dsp, fmt_out, 0, err, sizeof(err));
}

/* ---- Unified Screen Event Dispatcher (All 5 Transports) ---- */

static void termd_handle_screen_event(TermdSession *sess,
                                      const TermdScreenInput *in)
{
    TermdNavFrame *frame = termd_top(sess);
    const char *aid = in->aid[0] ? in->aid : "Enter";
    size_t i;

    /* Global navigation keys */
    if (strcasecmp(aid, "F3") == 0 || strcasecmp(aid, "F12") == 0) {
        termd_pop_screen(sess);
        return;
    }
    if (strcasecmp(aid, "F5") == 0) {
        termd_set_status(sess, 0, "Screen refreshed.");
        return;
    }
    if (strcasecmp(aid, "F4") == 0 && frame->id != SCREEN_PROMPT) {
        if (frame->id == SCREEN_WRKMBRPDM) {
            for (i = 0; i < in->sfl_count; i++) {
                uint16_t rrn = in->sfl[i].rrn;
                char opt[8];
                snprintf(opt, sizeof(opt), "%s", in->sfl[i].opt);
                trim_inplace(opt);
                if (strcmp(opt, "14") == 0 && rrn >= 1u
                        && rrn <= sess->mbr_row_count) {
                    char compile_cmd[512];
                    build_pdm_compile_cmd(sess, &sess->mbr_rows[rrn - 1u],
                                          compile_cmd, sizeof(compile_cmd));
                    open_f4_prompt(sess, compile_cmd);
                    return;
                }
            }
        }
        open_f4_prompt(sess, in->cmd);
        return;
    }
    if (strcasecmp(aid, "F9") == 0) {
        if (frame->id == SCREEN_STRSQL) {
            if (sess->sql_hist_count > 0) {
                if (sess->sql_hist_cursor <= 0) {
                    sess->sql_hist_cursor = (int)sess->sql_hist_count;
                }
                sess->sql_hist_cursor--;
                snprintf(sess->prefill_cmd, sizeof(sess->prefill_cmd), "%s",
                         sess->sql_hist[sess->sql_hist_cursor]);
                termd_set_status(sess, 0, "Retrieved SQL statement.");
            } else {
                termd_set_status(sess, 0, "No previous SQL statement.");
            }
        } else if (sess->cmd_hist_count > 0) {
            if (sess->cmd_hist_cursor <= 0) {
                sess->cmd_hist_cursor = (int)sess->cmd_hist_count;
            }
            sess->cmd_hist_cursor--;
            snprintf(sess->prefill_cmd, sizeof(sess->prefill_cmd), "%s",
                     sess->cmd_hist[sess->cmd_hist_cursor]);
            termd_set_status(sess, 0, "Retrieved previous command.");
        } else {
            termd_set_status(sess, 0, "No previous command to retrieve.");
        }
        return;
    }
    if (strcasecmp(aid, "F10") == 0) {
        if (frame->id == SCREEN_DSPJOBLOG) {
            frame->detail_mode = !frame->detail_mode;
            termd_set_status(sess, 0,
                             frame->detail_mode ? "Showing detailed messages."
                                                : "Showing summary messages.");
            return;
        }
        if (frame->id == SCREEN_QCMD) {
            termd_push_screen(sess, SCREEN_DSPJOBLOG, NULL, NULL);
            return;
        }
    }
    if (strcasecmp(aid, "PageDown") == 0 || strcasecmp(aid, "Rollup") == 0) {
        frame->scroll_top += 10u;
        return;
    }
    if (strcasecmp(aid, "PageUp") == 0 || strcasecmp(aid, "Rolldown") == 0) {
        frame->scroll_top = frame->scroll_top > 10u ? frame->scroll_top - 10u : 0;
        return;
    }

    /* Per-screen Enter handling */
    switch (frame->id) {
    case SCREEN_MAIN: {
        char cmd[256];
        snprintf(cmd, sizeof(cmd), "%s", in->cmd);
        trim_inplace(cmd);
        if (cmd[0] == '\0') {
            return;
        }
        if (strcmp(cmd, "1") == 0) {
            termd_push_screen(sess, SCREEN_QCMD, NULL, NULL);
        } else if (strcmp(cmd, "2") == 0) {
            termd_push_screen(sess, SCREEN_WRKLIBPDM, "*ALL", NULL);
        } else if (strcmp(cmd, "3") == 0) {
            termd_push_screen(sess, SCREEN_WRKOBJPDM, "*LIBL", NULL);
        } else if (strcmp(cmd, "4") == 0) {
            termd_push_screen(sess, SCREEN_WRKACTJOB, NULL, NULL);
        } else if (strcmp(cmd, "5") == 0) {
            termd_push_screen(sess, SCREEN_DSPJOBLOG, NULL, NULL);
        } else if (strcmp(cmd, "6") == 0) {
            (void)cmd_strsql(sess, 0, NULL, NULL);
        } else if (strcmp(cmd, "7") == 0) {
            (void)cmd_dsplibl(sess, 0, NULL, NULL);
        } else if (strcmp(cmd, "8") == 0) {
            termd_push_screen(sess, SCREEN_WRKMBRPDM, "*SRC", NULL);
            termd_set_status(sess, 0, "Work with Members Using PDM.");
        } else if (strcmp(cmd, "90") == 0) {
            sess->quit_requested = 1;
        } else {
            (void)termd_execute_command(sess, cmd);
        }
        return;
    }

    case SCREEN_QCMD: {
        char cmd[256];
        snprintf(cmd, sizeof(cmd), "%s", in->cmd);
        trim_inplace(cmd);
        if (cmd[0] != '\0') {
            (void)termd_execute_command(sess, cmd);
            if (sess->qcmd_count > 15u) {
                frame->scroll_top = sess->qcmd_count - 15u;
            }
        }
        return;
    }

    case SCREEN_WRKLIBPDM: {
        for (i = 0; i < in->sfl_count; i++) {
            uint16_t rrn = in->sfl[i].rrn;
            char opt[8];
            snprintf(opt, sizeof(opt), "%s", in->sfl[i].opt);
            trim_inplace(opt);
            if (opt[0] == '\0' || rrn == 0 || rrn > sess->lib_row_count) {
                continue;
            }
            {
                const TermdLibRow *lr = &sess->lib_rows[rrn - 1u];
                if (strcmp(opt, "12") == 0) {
                    termd_push_screen(sess, SCREEN_WRKOBJPDM, lr->name, NULL);
                    termd_set_status(sess, 0, "Work with Objects in %s.",
                                     lr->name);
                    return;
                }
                if (strcmp(opt, "5") == 0) {
                    termd_set_status(sess, 0, "Lib %s (%s): %zu objs @ %.36s",
                                     lr->name, lr->kind, lr->obj_count,
                                     lr->path);
                    return;
                }
                termd_set_status(sess, 1, "Option '%s' not valid (use 5 or 12).",
                                 opt);
                return;
            }
        }
        if (in->cmd[0] != '\0') {
            (void)termd_execute_command(sess, in->cmd);
        }
        return;
    }

    case SCREEN_WRKOBJPDM: {
        for (i = 0; i < in->sfl_count; i++) {
            uint16_t rrn = in->sfl[i].rrn;
            char opt[8];
            snprintf(opt, sizeof(opt), "%s", in->sfl[i].opt);
            trim_inplace(opt);
            if (opt[0] == '\0' || rrn == 0 || rrn > sess->obj_row_count) {
                continue;
            }
            {
                const IbmiObjInfo *o = &sess->obj_rows[rrn - 1u];
                if (strcmp(opt, "5") == 0) {
                    populate_object_view(sess, sess->obj_lib_name, o);
                    termd_push_screen(sess, SCREEN_OBJ_VIEW, o->name,
                                      sess->obj_lib_name);
                    termd_set_status(sess, 0, "Displaying %s/%s.",
                                     sess->obj_lib_name, o->name);
                    return;
                }
                if (strcmp(opt, "8") == 0) {
                    termd_set_status(sess, 0,
                                     "%s/%s %s size=%" PRIu64 " rows=%" PRIu64,
                                     sess->obj_lib_name, o->name,
                                     ibmi_obj_kind_name(o->kind),
                                     o->size_bytes, o->record_count);
                    termd_log_job(sess, "DSPOBJD %s/%s %s",
                                  sess->obj_lib_name, o->name,
                                  ibmi_obj_kind_name(o->kind));
                    return;
                }
                if (strcmp(opt, "12") == 0 || strcasecmp(opt, "C") == 0) {
                    if (o->kind != IBMI_OBJ_PGM && o->kind != IBMI_OBJ_PGM_SO) {
                        termd_set_status(sess, 1,
                                         "Object %s is not a callable *PGM.",
                                         o->name);
                        return;
                    }
                    {
                        char call_cmd[128];
                        if (sess->obj_lib_name[0] != '\0'
                                && sess->obj_lib_name[0] != '*') {
                            snprintf(call_cmd, sizeof(call_cmd), "CALL %s/%s",
                                     sess->obj_lib_name, o->name);
                        } else {
                            snprintf(call_cmd, sizeof(call_cmd), "CALL %s",
                                     o->name);
                        }
                        (void)termd_execute_command(sess, call_cmd);
                    }
                    return;
                }
                termd_set_status(sess, 1,
                                 "Option '%s' not valid (use 5, 8, or 12/C).",
                                 opt);
                return;
            }
        }
        if (in->cmd[0] != '\0') {
            (void)termd_execute_command(sess, in->cmd);
        }
        return;
    }

    case SCREEN_WRKMBRPDM: {
        for (i = 0; i < in->sfl_count; i++) {
            uint16_t rrn = in->sfl[i].rrn;
            char opt[8];
            snprintf(opt, sizeof(opt), "%s", in->sfl[i].opt);
            trim_inplace(opt);
            if (opt[0] == '\0' || rrn == 0 || rrn > sess->mbr_row_count) {
                continue;
            }
            {
                const TermdMbrRow *m = &sess->mbr_rows[rrn - 1u];
                if (strcmp(opt, "5") == 0) {
                    populate_source_view(sess, m);
                    termd_push_screen(sess, SCREEN_OBJ_VIEW, m->member,
                                      m->type);
                    termd_set_status(sess, 0, "Displaying %s (%s).",
                                     m->member, m->type);
                    return;
                }
                if (strcmp(opt, "14") == 0) {
                    char compile_cmd[512];
                    build_pdm_compile_cmd(sess, m, compile_cmd,
                                          sizeof(compile_cmd));
                    (void)termd_execute_command(sess, compile_cmd);
                    return;
                }
                termd_set_status(sess, 1,
                                 "Option '%s' not valid (use 5=Display or 14=Compile).",
                                 opt);
                return;
            }
        }
        if (in->cmd[0] != '\0') {
            (void)termd_execute_command(sess, in->cmd);
        }
        return;
    }

    case SCREEN_OBJ_VIEW:
        return;

    case SCREEN_WRKACTJOB: {
        for (i = 0; i < in->sfl_count; i++) {
            char opt[8];
            snprintf(opt, sizeof(opt), "%s", in->sfl[i].opt);
            trim_inplace(opt);
            if (strcmp(opt, "5") == 0) {
                termd_push_screen(sess, SCREEN_DSPJOBLOG, NULL, NULL);
                termd_set_status(sess, 0, "Job log for QPADEV0001.");
                return;
            }
        }
        if (in->cmd[0] != '\0') {
            (void)termd_execute_command(sess, in->cmd);
        }
        return;
    }

    case SCREEN_DSPJOBLOG:
        if (in->cmd[0] != '\0') {
            (void)termd_execute_command(sess, in->cmd);
        }
        return;

    case SCREEN_STRSQL: {
        char combined[256];
        size_t pos = 0;
        size_t k;
        combined[0] = '\0';
        for (k = 0; k < 3u; k++) {
            char part[80];
            snprintf(part, sizeof(part), "%s", in->sql[k]);
            trim_inplace(part);
            if (part[0] != '\0') {
                int w = snprintf(combined + pos, sizeof(combined) - pos,
                                 "%s%s", pos > 0 ? " " : "", part);
                if (w > 0) {
                    pos += (size_t)w;
                    if (pos >= sizeof(combined)) {
                        pos = sizeof(combined) - 1u;
                    }
                }
            }
        }
        if (combined[0] == '\0' && in->cmd[0] != '\0') {
            snprintf(combined, sizeof(combined), "%s", in->cmd);
            trim_inplace(combined);
        }
        if (combined[0] != '\0') {
            if (strcasecmp(combined, "EXIT") == 0
                    || strcasecmp(combined, "QUIT") == 0) {
                termd_pop_screen(sess);
            } else {
                frame->scroll_top = 0;
                (void)termd_strsql_exec(sess, combined);
            }
        }
        return;
    }

    case SCREEN_PROMPT: {
        if (frame->prompt_select) {
            size_t bcount = 0;
            const IbmiClCmdSpec *bspecs = ibmi_build_all_specs(&bcount);
            for (i = 0; i < in->sfl_count; i++) {
                uint16_t rrn = in->sfl[i].rrn;
                char opt[8];
                snprintf(opt, sizeof(opt), "%s", in->sfl[i].opt);
                trim_inplace(opt);
                if (strcmp(opt, "1") != 0 || rrn == 0) {
                    continue;
                }
                if (rrn <= ibmi_cmd_prompt_count) {
                    sess->prompt_has_vals = 0;
                    frame->prompt_select = 0;
                    frame->prompt_is_build = 0;
                    frame->prompt_cmd_idx = (int)(rrn - 1u);
                    copy_trunc(frame->arg1, sizeof(frame->arg1),
                               ibmi_cmd_prompts[frame->prompt_cmd_idx].cmd);
                    termd_set_status(sess, 0, "Prompting %s (Enter=Run, F12=Cancel).",
                                     ibmi_cmd_prompts[frame->prompt_cmd_idx].cmd);
                    return;
                }
                if (bspecs != NULL
                        && (size_t)(rrn - 1u) < ibmi_cmd_prompt_count + bcount) {
                    const IbmiClCmdSpec *bs =
                        &bspecs[(size_t)(rrn - 1u) - ibmi_cmd_prompt_count];
                    init_build_prompt_vals(sess, bs, NULL);
                    frame->prompt_select = 0;
                    frame->prompt_is_build = 1;
                    frame->prompt_cmd_idx = -1;
                    copy_trunc(frame->arg1, sizeof(frame->arg1), bs->name);
                    termd_set_status(sess, 0, "Prompting %s (Enter=Run, F12=Cancel).",
                                     bs->name);
                    return;
                }
            }
            termd_set_status(sess, 0, "Type 1 next to a command or F12 to cancel.");
            return;
        }
        if (frame->prompt_is_build) {
            const IbmiClCmdSpec *bs = ibmi_build_find_spec(frame->arg1);
            char assembled[2048];
            size_t k;
            if (bs == NULL) {
                termd_pop_screen(sess);
                return;
            }
            for (k = 0; k < bs->n_params && k < IBMI_BUILD_MAX_SPEC_PARAMS; k++) {
                char v[256];
                copy_trunc(v, sizeof(v), in->params[k]);
                trim_inplace(v);
                copy_trunc(sess->prompt_vals[k], sizeof(sess->prompt_vals[k]), v);
                if (bs->params[k].required && v[0] == '\0') {
                    termd_set_status(sess, 1, "%s (%s) is required.",
                                     bs->params[k].label, bs->params[k].keyword);
                    return;
                }
            }
            assemble_build_prompt_cmd(bs, in, assembled, sizeof(assembled));
            sess->prompt_has_vals = 0;
            termd_pop_screen(sess);
            (void)termd_execute_command(sess, assembled);
            return;
        }
        if (frame->prompt_cmd_idx >= 0
                && (size_t)frame->prompt_cmd_idx < ibmi_cmd_prompt_count) {
            const IbmiCmdPromptSpec *ps =
                &ibmi_cmd_prompts[frame->prompt_cmd_idx];
            char assembled[256];
            char p0[80], p1[80], p2[80];
            copy_trunc(p0, sizeof(p0), in->params[0]);
            copy_trunc(p1, sizeof(p1), in->params[1]);
            copy_trunc(p2, sizeof(p2), in->params[2]);
            trim_inplace(p0);
            trim_inplace(p1);
            trim_inplace(p2);

            if (ps->param_count > 0 && ps->params[0].required && p0[0] == '\0') {
                termd_set_status(sess, 1, "%s is required.",
                                 ps->params[0].label);
                return;
            }
            if (strcmp(ps->cmd, "CALL") == 0) {
                if (p1[0] != '\0' && strcasecmp(p1, "*LIBL") != 0) {
                    snprintf(assembled, sizeof(assembled), "CALL %s/%s%s%s",
                             p1, p0, p2[0] ? " " : "", p2);
                } else {
                    snprintf(assembled, sizeof(assembled), "CALL %s%s%s",
                             p0, p2[0] ? " " : "", p2);
                }
            } else {
                size_t pos = 0;
                int w = snprintf(assembled, sizeof(assembled), "%s", ps->cmd);
                if (w > 0) pos = (size_t)w;
                if (p0[0] != '\0') {
                    w = snprintf(assembled + pos, sizeof(assembled) - pos,
                                 " %s", p0);
                    if (w > 0) pos += (size_t)w;
                }
                if (p1[0] != '\0' && pos < sizeof(assembled)) {
                    w = snprintf(assembled + pos, sizeof(assembled) - pos,
                                 " %s", p1);
                    if (w > 0) pos += (size_t)w;
                }
                if (p2[0] != '\0' && pos < sizeof(assembled)) {
                    (void)snprintf(assembled + pos, sizeof(assembled) - pos,
                                   " %s", p2);
                }
            }
            termd_pop_screen(sess);
            (void)termd_execute_command(sess, assembled);
        }
        return;
    }
    }
}

/* ---- Session Lifecycle & Transport Loops ---- */

static int termd_session_init(TermdSession *sess, const TermdConfig *cfg,
                              IbmiTermMode mode, int in_fd, int out_fd,
                              char *err, size_t err_size)
{
    size_t i;
    memset(sess, 0, sizeof(*sess));
    sess->cfg = cfg;
    sess->mode = mode;
    sess->client_in_fd = in_fd;
    sess->client_out_fd = out_fd;
    ibmi_job_init(&sess->job);
    if (termd_is_networked_mode(mode)) {
        sess->job.disallow_raw_paths = 1;
    }

    if (cfg->user != NULL && cfg->user[0] != '\0') {
        ibmi_job_set_user(&sess->job, cfg->user);
    }
    if (cfg->curlib != NULL && cfg->curlib[0] != '\0') {
        ibmi_job_set_curlib(&sess->job, cfg->curlib);
    }
    if (cfg->spool_dir != NULL && cfg->spool_dir[0] != '\0') {
        ibmi_job_set_spool_dir(&sess->job, cfg->spool_dir);
    }
    if (cfg->jobq_dir != NULL && cfg->jobq_dir[0] != '\0') {
        ibmi_job_set_jobq_dir(&sess->job, cfg->jobq_dir);
    }
    for (i = 0; i < cfg->n_libs; i++) {
        if (ibmi_job_add_lib(&sess->job, cfg->libs[i], err, err_size) != 0) {
            ibmi_job_free(&sess->job);
            return -1;
        }
    }
    if (cfg->pg_conninfo != NULL && cfg->pg_conninfo[0] != '\0') {
        if (ibmi_pg_connect(cfg->pg_conninfo, &sess->pg, err, err_size) != 0) {
            termd_log(cfg, "ERROR", "pg", "op=connect",
                      "PostgreSQL connect failed: %s", err);
            ibmi_job_free(&sess->job);
            return -1;
        }
        ibmi_job_set_pg(&sess->job, sess->pg, cfg->pg_schema);
    }

    sess->screen_file = ibmi_dsp_file_new();
    if (sess->screen_file == NULL) {
        snprintf(err, err_size, "ibmitermd: out of memory");
        ibmi_job_free(&sess->job);
        if (sess->pg != NULL) {
            ibmi_pg_disconnect(sess->pg);
            sess->pg = NULL;
        }
        return -1;
    }

    /* Start on authentic IBM i Main Menu (MAIN). */
    sess->stack_depth = 1u;
    sess->stack[0].id = SCREEN_MAIN;
    termd_append_qcmd(sess,
        "IBM i Stateless Runtime (libibmi) ready. Type HELP or press F4.");
    termd_log_job(sess, "CPC1123: Job QPADEV0001/%s started on %s.",
                  sess->job.user[0] ? sess->job.user : "QUSER",
                  TERMD_SYSTEM_NAME);
    termd_set_status(sess, 0, "Sign-on complete. Select option or type command.");
    return 0;
}

static void termd_session_free(TermdSession *sess)
{
    if (sess == NULL) {
        return;
    }
    ibmi_dsp_session_destroy(sess->cur_dsp);
    sess->cur_dsp = NULL;
    ibmi_dsp_file_free(sess->screen_file);
    sess->screen_file = NULL;
    /* Reclaim activation groups, roll back active commitment control, and
     * close open PostgreSQL file handles BEFORE disconnecting sess->pg. */
    ibmi_job_free(&sess->job);
    if (sess->pg != NULL) {
        ibmi_pg_disconnect(sess->pg);
        sess->pg = NULL;
    }
}

static int termd_write_all_fd(int fd, const char *data, size_t len)
{
    size_t off = 0;
    int try_sock = 1;
    while (off < len) {
        ssize_t n;
#ifdef MSG_NOSIGNAL
        if (try_sock) {
            n = send(fd, data + off, len - off, MSG_NOSIGNAL);
            if (n < 0 && errno == ENOTSOCK) {
                try_sock = 0;
                n = write(fd, data + off, len - off);
            }
        } else {
            n = write(fd, data + off, len - off);
        }
#else
        (void)try_sock;
        n = write(fd, data + off, len - off);
#endif
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            return -1;
        }
        if (n == 0) {
            return -1;
        }
        off += (size_t)n;
    }
    return 0;
}

static int termd_read_line_fd(int fd, char *buf, size_t cap, size_t *out_len)
{
    size_t len = 0;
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
            if (len == 0) {
                return 1;
            }
            break;
        }
        if (ch == '\n') {
            break;
        }
        if (ch == '\r') {
            continue;
        }
        if (len + 1u >= cap) {
            return -1;
        }
        buf[len++] = ch;
    }
    buf[len] = '\0';
    if (out_len != NULL) {
        *out_len = len;
    }
    return 0;
}

static int termd_send_json_msg(const TermdSession *sess, const char *json,
                               size_t len)
{
    char werr[128];
    if (sess->mode == IBMI_TERM_WEBSOCKET) {
        return ibmi_term_ws_write_text(sess->client_out_fd, json, len,
                                       werr, sizeof(werr));
    }
    if (termd_write_all_fd(sess->client_out_fd, json, len) != 0) {
        return -1;
    }
    return termd_write_all_fd(sess->client_out_fd, "\n", 1u);
}

static int termd_run_line_repl(TermdSession *sess)
{
    char line[512];
    size_t i;
    printf("IBM i Stateless Runtime (%s). Type HELP or SIGNOFF.\n",
           TERMD_SYSTEM_NAME);
    fflush(stdout);
    while (!sess->quit_requested) {
        size_t before = sess->qcmd_count;
        if (fgets(line, sizeof(line), stdin) == NULL) {
            break;
        }
        trim_inplace(line);
        (void)termd_execute_command(sess, line);
        for (i = before; i < sess->qcmd_count; i++) {
            printf("%s\n", sess->qcmd_lines[i]);
        }
        if (sess->status_msg[0] != '\0') {
            printf("STATUS: %s\n", sess->status_msg);
        }
        fflush(stdout);
    }
    return 0;
}

static int termd_run_ndjson_loop(TermdSession *sess)
{
    char *json_buf = (char *)malloc(65536u);
    char *line = (char *)malloc(16384u);
    char err[256];
    int use_ws = (sess->mode == IBMI_TERM_WEBSOCKET);

    if (json_buf == NULL || line == NULL) {
        free(json_buf);
        free(line);
        return -1;
    }

    while (!sess->quit_requested) {
        IbmiTermVisualMeta vis;
        Ibmi5250Span spans[TERMD_MAX_SPANS];
        char fmt_name[32];
        size_t jlen = 0;

        if (termd_build_current_screen(sess, &vis, spans,
                                       fmt_name, sizeof(fmt_name)) != 0) {
            break;
        }
        if (ibmi_term_format_screen_json_ex(sess->cur_dsp, sess->screen_file,
                                            fmt_name, "exfmt", TERMD_SYSTEM_NAME,
                                            &vis, json_buf, 65535u, &jlen,
                                            err, sizeof(err)) != 0) {
            break;
        }
        if (termd_send_json_msg(sess, json_buf, jlen) != 0) {
            break;
        }

        for (;;) {
            size_t llen = 0;
            int rrc = use_ws
                ? ibmi_term_ws_read_text(sess->client_in_fd, line, 16384u,
                                         &llen, err, sizeof(err))
                : termd_read_line_fd(sess->client_in_fd, line, 16384u, &llen);
            Json *doc;
            char jerr[128];
            const char *type;
            if (rrc != 0) {
                sess->quit_requested = 1;
                break;
            }
            if (llen == 0) {
                continue;
            }
            doc = json_parse(line, llen, jerr, sizeof(jerr));
            if (doc == NULL || json_type(doc) != JSON_OBJECT) {
                json_free(doc);
                continue;
            }
            type = json_object_string(doc, "type", "");
            if (strcmp(type, "quit") == 0) {
                json_free(doc);
                sess->quit_requested = 1;
                break;
            }
            if (strcmp(type, "snapshot") == 0) {
                json_free(doc);
                if (termd_send_json_msg(sess, json_buf, jlen) != 0) {
                    sess->quit_requested = 1;
                    break;
                }
                continue;
            }
            if (strcmp(type, "cmd") == 0) {
                const char *cmd = json_object_string(doc, "command", "");
                if (termd_top(sess)->id == SCREEN_STRSQL) {
                    (void)termd_strsql_exec(sess, cmd);
                } else {
                    (void)termd_execute_command(sess, cmd);
                }
                json_free(doc);
                break;
            }
            if (strcmp(type, "input") == 0) {
                TermdScreenInput in;
                const Json *fields = json_object_get(doc, "fields");
                const Json *sfl = json_object_get(doc, "sfl");
                size_t k;

                memset(&in, 0, sizeof(in));
                snprintf(in.aid, sizeof(in.aid), "%s",
                         json_object_string(doc, "aid", "Enter"));

                /* Seed prompt params with current screen field values so
                 * pressing Enter or editing a subset preserves prefilled defaults. */
                if (termd_top(sess)->id == SCREEN_PROMPT
                        && !termd_top(sess)->prompt_select
                        && sess->cur_dsp != NULL) {
                    for (k = 0; k < IBMI_BUILD_MAX_SPEC_PARAMS; k++) {
                        char pname[8];
                        snprintf(pname, sizeof(pname), "P%zu", k + 1u);
                        (void)ibmi_dsp_get_field(sess->cur_dsp, "PROMPT", pname,
                                                 in.params[k],
                                                 sizeof(in.params[k]));
                    }
                }

                if (fields != NULL && json_type(fields) == JSON_OBJECT) {
                    const char *v;
                    const IbmiClCmdSpec *active_bs =
                        (termd_top(sess)->id == SCREEN_PROMPT
                         && !termd_top(sess)->prompt_select
                         && termd_top(sess)->prompt_is_build)
                        ? ibmi_build_find_spec(termd_top(sess)->arg1)
                        : NULL;
                    v = json_object_string(fields, "CMD", "");
                    snprintf(in.cmd, sizeof(in.cmd), "%s", v);
                    snprintf(in.sql[0], sizeof(in.sql[0]), "%s",
                             json_object_string(fields, "SQL1", ""));
                    snprintf(in.sql[1], sizeof(in.sql[1]), "%s",
                             json_object_string(fields, "SQL2", ""));
                    snprintf(in.sql[2], sizeof(in.sql[2]), "%s",
                             json_object_string(fields, "SQL3", ""));
                    for (k = 0; k < IBMI_BUILD_MAX_SPEC_PARAMS; k++) {
                        char pname[8];
                        snprintf(pname, sizeof(pname), "P%zu", k + 1u);
                        if (json_object_get(fields, pname) != NULL) {
                            copy_trunc(in.params[k], sizeof(in.params[k]),
                                       json_object_string(fields, pname, ""));
                        } else if (active_bs != NULL && k < active_bs->n_params
                                   && json_object_get(fields,
                                                      active_bs->params[k].keyword)
                                      != NULL) {
                            copy_trunc(in.params[k], sizeof(in.params[k]),
                                       json_object_string(
                                           fields,
                                           active_bs->params[k].keyword, ""));
                        }
                    }
                    /* Also accept convenience OPT01..OPT11 field keys. */
                    for (k = 1u; k <= TERMD_SFL_PAGE && in.sfl_count < 16u; k++) {
                        char oname[12];
                        const char *ov;
                        snprintf(oname, sizeof(oname), "OPT%02zu", k);
                        ov = json_object_string(fields, oname, "");
                        if (ov[0] != '\0') {
                            in.sfl[in.sfl_count].rrn =
                                (uint16_t)(termd_top(sess)->scroll_top + k);
                            snprintf(in.sfl[in.sfl_count].opt,
                                     sizeof(in.sfl[0].opt), "%s", ov);
                            in.sfl_count++;
                        }
                    }
                }
                if (sfl != NULL && json_type(sfl) == JSON_ARRAY) {
                    size_t n = json_array_size(sfl);
                    for (k = 0; k < n && in.sfl_count < 16u; k++) {
                        const Json *row = json_array_get(sfl, k);
                        int64_t rrn;
                        const Json *rf;
                        const char *ov;
                        if (row == NULL || json_type(row) != JSON_OBJECT) {
                            continue;
                        }
                        rrn = json_object_number(row, "rrn", 0);
                        rf = json_object_get(row, "fields");
                        if (rrn <= 0 || rf == NULL
                                || json_type(rf) != JSON_OBJECT) {
                            continue;
                        }
                        ov = json_object_string(rf, "OPT", "");
                        if (ov[0] != '\0') {
                            in.sfl[in.sfl_count].rrn = (uint16_t)rrn;
                            snprintf(in.sfl[in.sfl_count].opt,
                                     sizeof(in.sfl[0].opt), "%s", ov);
                            in.sfl_count++;
                        }
                    }
                }
                json_free(doc);
                termd_handle_screen_event(sess, &in);
                break;
            }
            json_free(doc);
        }
    }

    if (use_ws) {
        static const char ws_exit[] =
            "{\"schema\":\"" IBMI_TERM_NDJSON_SCHEMA
            "\",\"type\":\"exit\",\"program\":\"MAIN\","
            "\"status\":0,\"steps\":0,\"reason\":\"signoff\"}";
        (void)ibmi_term_ws_write_text(sess->client_out_fd, ws_exit,
                                      sizeof(ws_exit) - 1u, err, sizeof(err));
    } else {
        (void)ibmi_term_emit_exit_json(sess->client_out_fd, "MAIN", 0, 0,
                                       "signoff");
    }
    free(json_buf);
    free(line);
    return 0;
}

static int termd_run_5250_loop(TermdSession *sess, IbmiTermServer *srv)
{
    char err[256];

    while (!sess->quit_requested) {
        IbmiTermVisualMeta vis;
        Ibmi5250Span spans[TERMD_MAX_SPANS];
        char fmt_name[32];
        IbmiTermConfig tcfg;
        uint8_t aid = 0;
        TermdScreenInput in;
        int rc;

        if (termd_build_current_screen(sess, &vis, spans,
                                       fmt_name, sizeof(fmt_name)) != 0) {
            break;
        }
        memset(&tcfg, 0, sizeof(tcfg));
        tcfg.file = sess->screen_file;
        tcfg.session_title = fmt_name;

        if (sess->mode == IBMI_TERM_TCP_TN5250) {
            if (srv != NULL) {
                rc = ibmi_term_attach_server(sess->cur_dsp, srv, &tcfg,
                                             err, sizeof(err));
            } else {
                rc = ibmi_term_attach_tn5250_fd(sess->cur_dsp,
                                                sess->client_in_fd,
                                                sess->client_out_fd,
                                                &tcfg, err, sizeof(err));
            }
        } else {
            rc = ibmi_term_attach_tty(sess->cur_dsp, &tcfg, err, sizeof(err));
        }
        if (rc != 0) {
            break;
        }
        if (ibmi_ws_exfmt_buf(sess->cur_dsp, fmt_name, NULL, NULL, 0,
                              &aid, NULL, NULL, 0, NULL,
                              err, sizeof(err)) != IBMI_DSP_OK) {
            break;
        }

        memset(&in, 0, sizeof(in));
        snprintf(in.aid, sizeof(in.aid), "%s", ibmi_dsp_aid_name(aid));
        (void)ibmi_dsp_get_field(sess->cur_dsp, fmt_name, "CMD",
                                 in.cmd, sizeof(in.cmd));
        (void)ibmi_dsp_get_field(sess->cur_dsp, fmt_name, "SQL1",
                                 in.sql[0], sizeof(in.sql[0]));
        (void)ibmi_dsp_get_field(sess->cur_dsp, fmt_name, "SQL2",
                                 in.sql[1], sizeof(in.sql[1]));
        (void)ibmi_dsp_get_field(sess->cur_dsp, fmt_name, "SQL3",
                                 in.sql[2], sizeof(in.sql[2]));
        {
            size_t pk;
            for (pk = 0; pk < IBMI_BUILD_MAX_SPEC_PARAMS; pk++) {
                char pname[8];
                snprintf(pname, sizeof(pname), "P%zu", pk + 1u);
                (void)ibmi_dsp_get_field(sess->cur_dsp, fmt_name, pname,
                                         in.params[pk], sizeof(in.params[pk]));
            }
        }
        if (ibmi_dsp_find_format(sess->screen_file, "SFL01") != NULL) {
            uint16_t rrn = 0;
            while (in.sfl_count < 16u
                    && ibmi_dsp_readc(sess->cur_dsp, "SFL01", &rrn,
                                      err, sizeof(err)) == IBMI_DSP_OK) {
                char ov[8] = {0};
                if (ibmi_dsp_get_field(sess->cur_dsp, "SFL01", "OPT",
                                       ov, sizeof(ov)) == 0 && ov[0] != '\0') {
                    in.sfl[in.sfl_count].rrn = rrn;
                    snprintf(in.sfl[in.sfl_count].opt,
                             sizeof(in.sfl[0].opt), "%s", ov);
                    in.sfl_count++;
                }
            }
        }
        termd_handle_screen_event(sess, &in);
    }
    return 0;
}

static int termd_handle_client(const TermdConfig *cfg, IbmiTermMode mode,
                               int in_fd, int out_fd, IbmiTermServer *srv)
{
    TermdSession *sess;
    char err[256];
    char kv[128];
    int rc;

    sess = (TermdSession *)calloc(1u, sizeof(*sess));
    if (sess == NULL) {
        termd_log(cfg, "ERROR", "5250", "op=alloc",
                  "out of memory allocating session");
        return 1;
    }

    err[0] = '\0';
    if (termd_session_init(sess, cfg, mode, in_fd, out_fd,
                           err, sizeof(err)) != 0) {
        snprintf(kv, sizeof(kv), "mode=%s user=%.16s",
                 termd_mode_name(mode), cfg->user ? cfg->user : "QUSER");
        termd_log(cfg, "ERROR", "5250", kv, "session init failed: %s", err);
        free(sess);
        return 1;
    }

    snprintf(kv, sizeof(kv), "mode=%s user=%.16s curlib=%.16s",
             termd_mode_name(mode),
             sess->job.user[0] ? sess->job.user : "QUSER",
             sess->job.curlib[0] ? sess->job.curlib : "*NONE");
    termd_log(cfg, "INFO", "5250", kv, "client session connected");

    if (mode == IBMI_TERM_HEADLESS_NDJSON || mode == IBMI_TERM_TCP_NDJSON
            || mode == IBMI_TERM_WEBSOCKET) {
        rc = termd_run_ndjson_loop(sess);
    } else if (mode == IBMI_TERM_TCP_TN5250) {
        rc = termd_run_5250_loop(sess, srv);
    } else {
        if (cfg->force_tty || (isatty(in_fd) && isatty(out_fd))) {
            rc = termd_run_5250_loop(sess, NULL);
        } else {
            rc = termd_run_line_repl(sess);
        }
    }

    snprintf(kv, sizeof(kv), "mode=%s user=%.16s rc=%d",
             termd_mode_name(mode),
             sess->job.user[0] ? sess->job.user : "QUSER", rc);
    termd_log(cfg, rc == 0 ? "INFO" : "WARN", "5250", kv,
              "client session disconnected");

    termd_session_free(sess);
    free(sess);
    return rc == 0 ? 0 : 1;
}

/* ---- Built-in HTTP/1.1 + RFC 6455 WebSocket Handler ---- */

static void http_send_simple(int fd, const char *status,
                             const char *content_type,
                             const char *body, size_t body_len)
{
    char hdr[512];
    int n = snprintf(hdr, sizeof(hdr),
                     "HTTP/1.1 %s\r\n"
                     "Content-Type: %s\r\n"
                     "Content-Length: %zu\r\n"
                     "Cache-Control: no-cache\r\n"
                     "Connection: close\r\n\r\n",
                     status, content_type, body_len);
    if (n > 0 && (size_t)n < sizeof(hdr)) {
        (void)termd_write_all_fd(fd, hdr, (size_t)n);
        if (body != NULL && body_len > 0) {
            (void)termd_write_all_fd(fd, body, body_len);
        }
    }
}

typedef enum {
    HTTP_READ_OK = 0,
    HTTP_READ_ERR = -1,
    HTTP_READ_BAD_LENGTH = -2,
    HTTP_READ_TOO_LARGE = -3
} HttpReadStatus;

static int http_extract_header(const char *req, const char *name,
                               char *out, size_t out_cap)
{
    size_t nlen = strlen(name);
    const char *line = strstr(req, "\r\n");
    if (out_cap == 0) {
        return -1;
    }
    out[0] = '\0';
    if (line == NULL) {
        return -1;
    }
    line += 2;
    while (*line != '\0' && !(line[0] == '\r' && line[1] == '\n')) {
        const char *eol = strstr(line, "\r\n");
        size_t llen = eol != NULL ? (size_t)(eol - line) : strlen(line);
        if (llen > nlen && strncasecmp(line, name, nlen) == 0
                && line[nlen] == ':') {
            const char *val = line + nlen + 1u;
            size_t vlen = llen - nlen - 1u;
            while (vlen > 0 && (*val == ' ' || *val == '\t')) {
                val++;
                vlen--;
            }
            while (vlen > 0 && (val[vlen - 1u] == ' '
                                || val[vlen - 1u] == '\t')) {
                vlen--;
            }
            if (vlen >= out_cap) {
                return -2;
            }
            memcpy(out, val, vlen);
            out[vlen] = '\0';
            return 0;
        }
        if (eol == NULL) {
            break;
        }
        line = eol + 2;
    }
    return -1;
}

static int termd_origin_matches_prefix(const char *origin, const char *prefix)
{
    size_t plen = strlen(prefix);
    if (strncmp(origin, prefix, plen) != 0) return 0;
    return (origin[plen] == '\0' || origin[plen] == ':') ? 1 : 0;
}

static int termd_is_local_origin(const char *origin)
{
    if (origin == NULL || origin[0] == '\0') return 0;
    return termd_origin_matches_prefix(origin, "http://127.0.0.1")
        || termd_origin_matches_prefix(origin, "http://localhost")
        || termd_origin_matches_prefix(origin, "https://127.0.0.1")
        || termd_origin_matches_prefix(origin, "https://localhost")
        || termd_origin_matches_prefix(origin, "http://[::1]")
        || termd_origin_matches_prefix(origin, "https://[::1]");
}

static int http_parse_content_length(const char *val, size_t *out)
{
    const char *p = val;
    size_t v = 0u;
    if (val == NULL || *val == '\0') {
        return -1;
    }
    for (; *p != '\0'; p++) {
        size_t d;
        if (*p < '0' || *p > '9') {
            return -1;
        }
        d = (size_t)(*p - '0');
        if (v > (SIZE_MAX - d) / 10u) {
            return -1;
        }
        v = v * 10u + d;
    }
    *out = v;
    return 0;
}

static int http_count_header(const char *hdr_buf, const char *name)
{
    size_t nlen = strlen(name);
    const char *p = hdr_buf;
    int count = 0;
    while (p != NULL && *p != '\0') {
        const char *nl = strstr(p, "\r\n");
        if (nl == NULL || nl == p) break;
        if (strncasecmp(p, name, nlen) == 0 && p[nlen] == ':') {
            count++;
        }
        p = nl + 2;
    }
    return count;
}

static HttpReadStatus http_read_request(int fd, char *hdr_buf, size_t hdr_cap,
                                        char **body_out, size_t *body_len_out)
{
    size_t total = 0u;
    char *hdr_end = NULL;
    size_t hdr_len = 0u;
    size_t leftover = 0u;
    char cl_str[64];
    char te_str[64];
    size_t content_len = 0u;
    char *body = NULL;
    long hdr_deadline = monotonic_ms() + 5000L;

    *body_out = NULL;
    *body_len_out = 0u;

    while (total + 1u < hdr_cap) {
        struct pollfd pfd;
        ssize_t n;
        long rem = hdr_deadline - monotonic_ms();
        if (rem <= 0L) {
            return HTTP_READ_ERR;
        }
        pfd.fd = fd;
        pfd.events = POLLIN;
        pfd.revents = 0;
        if (poll(&pfd, 1, (int)rem) <= 0) {
            return HTTP_READ_ERR;
        }
        n = read(fd, hdr_buf + total, hdr_cap - 1u - total);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            return HTTP_READ_ERR;
        }
        if (n == 0) {
            return HTTP_READ_ERR;
        }
        total += (size_t)n;
        hdr_buf[total] = '\0';
        hdr_end = strstr(hdr_buf, "\r\n\r\n");
        if (hdr_end != NULL) {
            hdr_len = (size_t)(hdr_end - hdr_buf) + 4u;
            leftover = total - hdr_len;
            break;
        }
    }
    if (hdr_end == NULL) {
        return HTTP_READ_ERR;
    }
    /* Reject Transfer-Encoding and duplicate Content-Length to avoid framing ambiguity. */
    if (http_extract_header(hdr_buf, "Transfer-Encoding", te_str, sizeof(te_str)) == 0
            || http_count_header(hdr_buf, "Content-Length") > 1) {
        return HTTP_READ_BAD_LENGTH;
    }

    if (http_extract_header(hdr_buf, "Content-Length",
                            cl_str, sizeof(cl_str)) == 0) {
        if (http_parse_content_length(cl_str, &content_len) != 0) {
            return HTTP_READ_BAD_LENGTH;
        }
        if (content_len > IBMI_RPC_MAX_BODY) {
            return HTTP_READ_TOO_LARGE;
        }
        if (content_len > 0u) {
            size_t got = leftover < content_len ? leftover : content_len;
            long body_deadline = monotonic_ms() + 15000L;
            body = (char *)malloc(content_len + 1u);
            if (body == NULL) {
                return HTTP_READ_ERR;
            }
            if (got > 0u) {
                memcpy(body, hdr_buf + hdr_len, got);
            }
            while (got < content_len) {
                struct pollfd pfd;
                ssize_t n;
                long rem = body_deadline - monotonic_ms();
                if (rem <= 0L) {
                    free(body);
                    return HTTP_READ_ERR;
                }
                pfd.fd = fd;
                pfd.events = POLLIN;
                pfd.revents = 0;
                if (poll(&pfd, 1, (int)rem) <= 0) {
                    free(body);
                    return HTTP_READ_ERR;
                }
                n = read(fd, body + got, content_len - got);
                if (n < 0) {
                    if (errno == EINTR) {
                        continue;
                    }
                    free(body);
                    return HTTP_READ_ERR;
                }
                if (n == 0) {
                    free(body);
                    return HTTP_READ_ERR;
                }
                got += (size_t)n;
            }
            body[content_len] = '\0';
        }
    }

    hdr_buf[hdr_len] = '\0';
    *body_out = body;
    *body_len_out = content_len;
    return HTTP_READ_OK;
}

static uint64_t monotonic_us_diff(const struct timespec *a,
                                  const struct timespec *b)
{
    int64_t ds = (int64_t)(b->tv_sec - a->tv_sec);
    int64_t dns = (int64_t)(b->tv_nsec - a->tv_nsec);
    int64_t total_us = ds * 1000000LL + dns / 1000LL;
    return total_us > 0 ? (uint64_t)total_us : 0u;
}

typedef enum {
    TERMD_SLOT_FREE = 0,
    TERMD_SLOT_RUNNING = 1,
    TERMD_SLOT_DONE = 2,
    TERMD_SLOT_JOINING = 3
} TermdSlotState;

typedef struct TermdWorkerPool TermdWorkerPool;

typedef struct {
    TermdWorkerPool *pool;
    pthread_t tid;
    TermdSlotState state;
    IbmiTermMode mode;
    int client_fd;
    int is_long_lived;
} TermdWorkerSlot;

struct TermdWorkerPool {
    const TermdConfig *cfg;
    IbmiRpcMetrics *rpc_metrics;
    IbmiPgPool *pg_pool;
    int wake_pipe_w;
    pthread_mutex_t mu;
    pthread_cond_t cond;
    clockid_t cond_clock;
    TermdWorkerSlot *slots;
    size_t capacity;
    size_t running_count;
    int shutting_down;
};

static int termd_ct_eq(const char *a, const char *b)
{
    size_t la, lb, n, i;
    size_t diff;
    if (a == NULL || b == NULL) return 0;
    la = strlen(a);
    lb = strlen(b);
    n = la > lb ? la : lb;
    diff = la ^ lb;
    for (i = 0u; i < n; i++) {
        unsigned char ca = (i < la) ? (unsigned char)a[i] : 0u;
        unsigned char cb = (i < lb) ? (unsigned char)b[i] : 0u;
        diff |= (size_t)(ca ^ cb);
    }
    return (la > 0u && diff == 0u) ? 1 : 0;
}

static int termd_b64u_val(unsigned char c)
{
    if (c >= 'A' && c <= 'Z') return (int)(c - 'A');
    if (c >= 'a' && c <= 'z') return (int)(c - 'a' + 26);
    if (c >= '0' && c <= '9') return (int)(c - '0' + 52);
    if (c == '-') return 62;
    if (c == '_') return 63;
    return -1;
}

/* Decode RFC 4648 base64url (unpadded) into a NUL-terminated string. */
static int termd_b64u_decode(const char *in, size_t in_len, char *out, size_t out_cap)
{
    size_t i = 0u, oi = 0u;
    if (in == NULL || out == NULL || out_cap == 0u || in_len == 0u) return -1;
    while (i < in_len) {
        int v0, v1, v2 = 0, v3 = 0;
        size_t rem = in_len - i;
        if (rem == 1u) return -1;
        v0 = termd_b64u_val((unsigned char)in[i]);
        v1 = termd_b64u_val((unsigned char)in[i + 1u]);
        if (v0 < 0 || v1 < 0) return -1;
        if (oi + 1u >= out_cap) return -1;
        out[oi++] = (char)((v0 << 2) | (v1 >> 4));
        if (rem >= 3u) {
            v2 = termd_b64u_val((unsigned char)in[i + 2u]);
            if (v2 < 0) return -1;
            if (oi + 1u >= out_cap) return -1;
            out[oi++] = (char)(((v1 & 0x0F) << 4) | (v2 >> 2));
        }
        if (rem >= 4u) {
            v3 = termd_b64u_val((unsigned char)in[i + 3u]);
            if (v3 < 0) return -1;
            if (oi + 1u >= out_cap) return -1;
            out[oi++] = (char)(((v2 & 0x03) << 6) | v3);
            i += 4u;
        } else {
            break;
        }
    }
    out[oi] = '\0';
    return 0;
}

/* Strip any query string (?...) from target before writing to logs. */
static void termd_strip_query(const char *target, char *out, size_t out_cap)
{
    const char *q;
    size_t len;
    if (out == NULL || out_cap == 0u) return;
    if (target == NULL) {
        out[0] = '\0';
        return;
    }
    q = strchr(target, '?');
    len = q != NULL ? (size_t)(q - target) : strlen(target);
    if (len >= out_cap) len = out_cap - 1u;
    if (len > 0u) memcpy(out, target, len);
    out[len] = '\0';
}

/* Parse ALL Sec-WebSocket-Protocol header lines (RFC 6455 §4.1 allows multiple
 * header lines in addition to comma-separated tokens):
 *   Sec-WebSocket-Protocol: ibmi5250, ibmi-auth.<token>
 *   Sec-WebSocket-Protocol: ibmi5250, ibmi-auth-b64u.<base64url(token)>
 * Never echoes auth subprotocols back in 101; sets *has_ibmi5250_out=1 if
 * client requested the "ibmi5250" subprotocol. Returns 1 if token matches. */
static int termd_ws_subprotocol_check(const char *req, const char *expected_token,
                                      int *has_ibmi5250_out)
{
    const char *line = req;
    const char *hdr_name = "Sec-WebSocket-Protocol";
    size_t hlen = strlen(hdr_name);
    int matched = 0;

    if (has_ibmi5250_out != NULL) *has_ibmi5250_out = 0;
    if (req == NULL) return 0;

    while (*line != '\0') {
        const char *eol = strstr(line, "\r\n");
        const char *next = (eol != NULL) ? (eol + 2) : (line + strlen(line));
        size_t llen = (eol != NULL) ? (size_t)(eol - line) : strlen(line);
        if (llen == 0u) break; /* end of HTTP headers */
        if (llen > hlen && strncasecmp(line, hdr_name, hlen) == 0
                && line[hlen] == ':') {
            const char *p = line + hlen + 1u;
            const char *line_end = line + llen;
            while (p < line_end) {
                const char *comma = (const char *)memchr(p, ',', (size_t)(line_end - p));
                const char *end = (comma != NULL) ? comma : line_end;
                size_t len;
                while (p < end && (*p == ' ' || *p == '\t')) p++;
                while (end > p && (end[-1] == ' ' || end[-1] == '\t')) end--;
                len = (size_t)(end - p);
                if (len == 8u && strncasecmp(p, "ibmi5250", 8u) == 0) {
                    if (has_ibmi5250_out != NULL) *has_ibmi5250_out = 1;
                } else if (expected_token != NULL && expected_token[0] != '\0') {
                    if (len > 10u && strncmp(p, "ibmi-auth.", 10u) == 0) {
                        char cand[256];
                        size_t tlen = len - 10u;
                        if (tlen < sizeof(cand)) {
                            memcpy(cand, p + 10u, tlen);
                            cand[tlen] = '\0';
                            if (termd_ct_eq(cand, expected_token)) matched = 1;
                            memset(cand, 0, sizeof(cand));
                        }
                    } else if (len > 15u && strncmp(p, "ibmi-auth-b64u.", 15u) == 0) {
                        char cand[256];
                        if (termd_b64u_decode(p + 15u, len - 15u, cand, sizeof(cand)) == 0) {
                            if (termd_ct_eq(cand, expected_token)) matched = 1;
                            memset(cand, 0, sizeof(cand));
                        }
                    }
                }
                if (comma == NULL) break;
                p = comma + 1;
            }
        }
        line = next;
    }
    return matched;
}

/* Verify HTTP/WebSocket authentication against cfg->api_token.
 * URL query-string ?token= is deliberately NOT accepted (prevents secret leakage
 * into reverse-proxy access logs, browser history, and journald).
 * Returns 1 if authorized, 0 if rejected (caller responds 401 Unauthorized). */
static int termd_check_http_auth(const TermdConfig *cfg, const char *req,
                                 const char *target, int require_when_unconfigured)
{
    char hdr[512];
    if (cfg->api_token != NULL && cfg->api_token[0] != '\0') {
        if (http_extract_header(req, "Authorization", hdr, sizeof(hdr)) == 0) {
            if (strncasecmp(hdr, "Bearer ", 7u) == 0) {
                const char *tok = hdr + 7;
                while (*tok == ' ' || *tok == '\t') tok++;
                if (termd_ct_eq(tok, cfg->api_token)) return 1;
            }
        }
        if (http_extract_header(req, "X-IBMI-Token", hdr, sizeof(hdr)) == 0) {
            if (termd_ct_eq(hdr, cfg->api_token)) return 1;
        }
        if (target != NULL && (strcmp(target, "/ws") == 0 || strncmp(target, "/ws?", 4u) == 0)) {
            if (termd_ws_subprotocol_check(req, cfg->api_token, NULL)) {
                return 1;
            }
        }
        return 0;
    }
    if (require_when_unconfigured && !cfg->allow_unauthenticated_dev) {
        return 0;
    }
    return 1;
}

static int termd_handle_http_client(const TermdConfig *cfg,
                                    IbmiRpcMetrics *rpc_metrics,
                                    IbmiPgPool *pg_pool,
                                    int client_fd,
                                    TermdWorkerSlot *slot)
{
    char req[16384];
    char *body = NULL;
    size_t body_len = 0u;
    HttpReadStatus rstat;
    char method[16];
    char target[512];
    char upgrade[64];
    char ws_key[128];
    struct timespec ts_start, ts_end;
    IbmiRpcConfig rcfg;
    IbmiRpcResponse rpc_resp;
    IbmiPgClient *leased_pg = NULL;
    int need_pg = 0;

    (void)clock_gettime(CLOCK_MONOTONIC, &ts_start);

    rstat = http_read_request(client_fd, req, sizeof(req), &body, &body_len);
    if (rstat == HTTP_READ_TOO_LARGE) {
        static const char too_large[] =
            "{\"ok\":false,\"error\":\"request body too large\"}";
        http_send_simple(client_fd, "413 Payload Too Large", "application/json",
                         too_large, sizeof(too_large) - 1u);
        termd_log(cfg, "WARN", "rpc", "status=413", "request body too large");
        return 0;
    }
    if (rstat == HTTP_READ_BAD_LENGTH) {
        static const char bad_cl[] =
            "{\"ok\":false,\"error\":\"invalid Content-Length\"}";
        http_send_simple(client_fd, "400 Bad Request", "application/json",
                         bad_cl, sizeof(bad_cl) - 1u);
        termd_log(cfg, "WARN", "rpc", "status=400", "invalid Content-Length");
        return 1;
    }
    if (rstat != HTTP_READ_OK) {
        free(body);
        return 1;
    }
    method[0] = '\0';
    target[0] = '\0';
    if (sscanf(req, "%15s %511s", method, target) != 2) {
        free(body);
        http_send_simple(client_fd, "400 Bad Request", "text/plain",
                         "Bad Request\n", 12u);
        return 1;
    }

    /* Enforce authentication on /api/ routes (fail-closed unless IBMI_API_TOKEN is
     * satisfied or --allow-unauthenticated-dev is explicitly opted in). */
    if (strncmp(target, "/api/", 5u) == 0) {
        char origin_hdr[256];
        char ctype_hdr[128];
        if (!termd_check_http_auth(cfg, req, target, 1)) {
            static const char unauth_tok[] =
                "{\"ok\":false,\"error\":\"unauthorized: valid Bearer token required\"}";
            static const char unauth_cfg[] =
                "{\"ok\":false,\"error\":\"api authentication required: set IBMI_API_TOKEN or --allow-unauthenticated-dev\"}";
            const char *msg = (cfg->api_token != NULL && cfg->api_token[0] != '\0')
                            ? unauth_tok : unauth_cfg;
            char log_path[128];
            termd_strip_query(target, log_path, sizeof(log_path));
            free(body);
            http_send_simple(client_fd, "401 Unauthorized", "application/json",
                             msg, strlen(msg));
            termd_log(cfg, "WARN", "rpc", "status=401",
                      "rejected unauthenticated request to %.96s", log_path);
            return 0;
        }
        /* Block cross-site browser CSRF in unauthenticated dev mode: if an Origin
         * header is present (including overlong values), require application/json Content-Type. */
        if (cfg->allow_unauthenticated_dev
                && (cfg->api_token == NULL || cfg->api_token[0] == '\0')
                && strcmp(method, "POST") == 0) {
            int orig_rc = http_extract_header(req, "Origin", origin_hdr, sizeof(origin_hdr));
            if (orig_rc == -2
                    || (orig_rc == 0
                        && (http_extract_header(req, "Content-Type", ctype_hdr, sizeof(ctype_hdr)) != 0
                            || strncasecmp(ctype_hdr, "application/json", 16u) != 0))) {
                static const char csrf_msg[] =
                    "{\"ok\":false,\"error\":\"cross-origin POST requires Content-Type: application/json\"}";
                free(body);
                http_send_simple(client_fd, "403 Forbidden", "application/json",
                                 csrf_msg, sizeof(csrf_msg) - 1u);
                return 0;
            }
        }
    }

    /* Fail closed on /api/ routes when PostgreSQL is configured but pool is down. */
    if (strncmp(target, "/api/", 5u) == 0
            && cfg->pg_conninfo != NULL && cfg->pg_conninfo[0] != '\0'
            && pg_pool == NULL) {
        static const char pg_down_msg[] =
            "{\"ok\":false,\"error\":\"PostgreSQL pool unavailable\"}";
        free(body);
        http_send_simple(client_fd, "503 Service Unavailable", "application/json",
                         pg_down_msg, sizeof(pg_down_msg) - 1u);
        return 0;
    }

    /* Lease an exclusive pooled PG connection on /readyz or /api/ routes so
     * concurrent HTTP workers never share a PGconn and /healthz stays instant. */
    need_pg = (pg_pool != NULL
               && (strcmp(target, "/readyz") == 0
                   || strncmp(target, "/readyz?", 8u) == 0
                   || strncmp(target, "/api/", 5u) == 0));
    if (need_pg) {
        char pg_err[256];
        int reconn = 0;
        pg_err[0] = '\0';
        if (ibmi_pg_pool_acquire(pg_pool, &leased_pg, &reconn,
                                 pg_err, sizeof(pg_err)) != 0) {
            termd_log(cfg, "WARN", "rpc", "pg=acquire_failed",
                      "postgresql pool acquire failed: %s", pg_err);
            if (strncmp(target, "/api/", 5u) == 0) {
                static const char pg_busy_msg[] =
                    "{\"ok\":false,\"error\":\"PostgreSQL pool acquire failed\"}";
                free(body);
                http_send_simple(client_fd, "503 Service Unavailable", "application/json",
                                 pg_busy_msg, sizeof(pg_busy_msg) - 1u);
                return 0;
            }
        } else if (reconn) {
            ibmi_rpc_metrics_inc_pg_reconnect(rpc_metrics);
            termd_log(cfg, "INFO", "rpc", "pg=reconnected",
                      "postgresql connection automatically re-established");
        }
    }

    memset(&rcfg, 0, sizeof(rcfg));
    rcfg.libs = cfg->libs;
    rcfg.n_libs = cfg->n_libs;
    rcfg.src_dir = cfg->src_dir;
    rcfg.default_user = cfg->user;
    rcfg.default_curlib = cfg->curlib;
    rcfg.pg_conninfo = cfg->pg_conninfo;
    rcfg.pg_schema = cfg->pg_schema;
    rcfg.pg = leased_pg;
    rcfg.spool_dir = cfg->spool_dir;
    rcfg.jobq_dir = cfg->jobq_dir;
    rcfg.ppcrun_path = cfg->ppcrun_path;
    rcfg.confine_paths = 1;
    rcfg.enable_cl_build = cfg->enable_cl_build;
    rcfg.sql_readonly = cfg->sql_readonly;

    if (ibmi_rpc_handle_http(&rcfg, rpc_metrics, method, target,
                             body, body_len, &rpc_resp) == 1) {
        char status_line[64];
        char kv[256];
        uint64_t dur_us;
        if (leased_pg != NULL) {
            ibmi_pg_pool_release(pg_pool, leased_pg);
            leased_pg = NULL;
        }
        (void)clock_gettime(CLOCK_MONOTONIC, &ts_end);
        dur_us = monotonic_us_diff(&ts_start, &ts_end);
        snprintf(status_line, sizeof(status_line), "%d %s",
                 rpc_resp.status_code, rpc_resp.status_text);
        http_send_simple(client_fd, status_line, rpc_resp.content_type,
                         rpc_resp.body, rpc_resp.body_len);
        {
            char log_path[128];
            termd_strip_query(target, log_path, sizeof(log_path));
            snprintf(kv, sizeof(kv), "method=%.15s path=%.96s status=%d duration_us=%" PRIu64,
                     method, log_path, rpc_resp.status_code, dur_us);
        }
        termd_log(cfg, rpc_resp.status_code >= 500 ? "ERROR" : "INFO",
                  "rpc", kv, "http rpc handled");
        ibmi_rpc_response_free(&rpc_resp);
        free(body);
        return 0;
    }
    if (leased_pg != NULL) {
        ibmi_pg_pool_release(pg_pool, leased_pg);
        leased_pg = NULL;
    }
    free(body);

    if (strcmp(method, "GET") != 0) {
        http_send_simple(client_fd, "405 Method Not Allowed", "text/plain",
                         "Method Not Allowed\n", 19u);
        return 0;
    }
    if (strcmp(target, "/") == 0 || strcmp(target, "/index.html") == 0) {
        const char *path = (cfg->web_file != NULL && cfg->web_file[0] != '\0')
                           ? cfg->web_file : "ui/web/acs5250.html";
        char *html = NULL;
        char err[256];
        if (read_entire_file(path, &html, err, sizeof(err)) != 0) {
            http_send_simple(client_fd, "404 Not Found", "text/plain",
                             "Web UI file not found\n", 22u);
            return 0;
        }
        http_send_simple(client_fd, "200 OK", "text/html; charset=utf-8",
                         html, strlen(html));
        free(html);
        return 0;
    }
    if (strcmp(target, "/ws") == 0 || strncmp(target, "/ws?", 4u) == 0) {
        char accept_key[64];
        char resp[512];
        int has_ibmi5250 = 0;
        int n;
        if (!termd_check_http_auth(cfg, req, target, 1)) {
            static const char unauth_ws[] = "Unauthorized\n";
            http_send_simple(client_fd, "401 Unauthorized", "text/plain",
                             unauth_ws, sizeof(unauth_ws) - 1u);
            termd_log(cfg, "WARN", "5250", "mode=ws status=401",
                      "rejected unauthenticated WebSocket upgrade");
            return 1;
        }
        /* Block cross-site WebSocket hijacking (CSWSH) in unauthenticated dev mode. */
        if (cfg->allow_unauthenticated_dev
                && (cfg->api_token == NULL || cfg->api_token[0] == '\0')) {
            char origin_hdr[256];
            int orig_rc = http_extract_header(req, "Origin", origin_hdr, sizeof(origin_hdr));
            if (orig_rc == -2 || (orig_rc == 0 && !termd_is_local_origin(origin_hdr))) {
                static const char bad_orig[] = "Forbidden Origin\n";
                http_send_simple(client_fd, "403 Forbidden", "text/plain",
                                 bad_orig, sizeof(bad_orig) - 1u);
                return 1;
            }
        }
        (void)termd_ws_subprotocol_check(req, NULL, &has_ibmi5250);
        if (http_extract_header(req, "Upgrade", upgrade, sizeof(upgrade)) != 0
                || strcasecmp(upgrade, "websocket") != 0
                || http_extract_header(req, "Sec-WebSocket-Key",
                                       ws_key, sizeof(ws_key)) != 0
                || ibmi_term_ws_accept_key(ws_key, accept_key,
                                           sizeof(accept_key)) != 0) {
            char log_path[128];
            termd_strip_query(target, log_path, sizeof(log_path));
            termd_log(cfg, "WARN", "5250", "mode=ws",
                      "invalid WebSocket upgrade request on %s", log_path);
            http_send_simple(client_fd, "400 Bad Request", "text/plain",
                             "Expected WebSocket Upgrade\n", 27u);
            return 1;
        }
        if (slot != NULL && slot->pool != NULL) {
            int stop_now;
            (void)pthread_mutex_lock(&slot->pool->mu);
            slot->is_long_lived = 1;
            stop_now = slot->pool->shutting_down;
            (void)pthread_mutex_unlock(&slot->pool->mu);
            if (stop_now) {
                http_send_simple(client_fd, "503 Service Unavailable",
                                 "text/plain", "Server shutting down\n", 21u);
                return 0;
            }
        }
        n = snprintf(resp, sizeof(resp),
                     "HTTP/1.1 101 Switching Protocols\r\n"
                     "Upgrade: websocket\r\n"
                     "Connection: Upgrade\r\n"
                     "Sec-WebSocket-Accept: %s\r\n"
                     "%s\r\n",
                     accept_key,
                     has_ibmi5250 ? "Sec-WebSocket-Protocol: ibmi5250\r\n" : "");
        if (n <= 0 || (size_t)n >= sizeof(resp)
                || termd_write_all_fd(client_fd, resp, (size_t)n) != 0) {
            return 1;
        }
        return termd_handle_client(cfg, IBMI_TERM_WEBSOCKET,
                                   client_fd, client_fd, NULL);
    }
    http_send_simple(client_fd, "404 Not Found", "text/plain",
                     "Not Found\n", 10u);
    return 0;
}

/* ---- Bounded Concurrent Worker Pool & Graceful Drain ---- */

static int termd_parse_pos_size(const char *text, size_t min_v, size_t max_v,
                                size_t *out)
{
    const char *p = text;
    size_t v = 0u;
    if (text == NULL || *text == '\0' || out == NULL) {
        return -1;
    }
    for (; *p != '\0'; p++) {
        size_t d;
        if (*p < '0' || *p > '9') {
            return -1;
        }
        d = (size_t)(*p - '0');
        if (v > (SIZE_MAX - d) / 10u) {
            return -1;
        }
        v = v * 10u + d;
    }
    if (v < min_v || v > max_v) {
        return -1;
    }
    *out = v;
    return 0;
}

static int termd_make_nonblock_pipe(int fds[2])
{
    int i;
    fds[0] = -1;
    fds[1] = -1;
    if (pipe(fds) != 0) {
        return -1;
    }
    for (i = 0; i < 2; i++) {
        int fl = fcntl(fds[i], F_GETFL, 0);
        if (fl >= 0) {
            (void)fcntl(fds[i], F_SETFL, fl | O_NONBLOCK);
        }
        fl = fcntl(fds[i], F_GETFD, 0);
        if (fl >= 0) {
            (void)fcntl(fds[i], F_SETFD, fl | FD_CLOEXEC);
        }
    }
    return 0;
}

static void termd_drain_pipe(int fd)
{
    char buf[64];
    while (read(fd, buf, sizeof(buf)) > 0) {
        /* drain */
    }
}

static int termd_pool_init(TermdWorkerPool *pool, const TermdConfig *cfg,
                           IbmiRpcMetrics *rpc_metrics, IbmiPgPool *pg_pool,
                           int wake_pipe_w, size_t capacity)
{
    pthread_condattr_t cattr;
    size_t i;

    memset(pool, 0, sizeof(*pool));
    pool->cfg = cfg;
    pool->rpc_metrics = rpc_metrics;
    pool->pg_pool = pg_pool;
    pool->wake_pipe_w = wake_pipe_w;
    pool->capacity = capacity;
    pool->slots = (TermdWorkerSlot *)calloc(capacity, sizeof(*pool->slots));
    if (pool->slots == NULL) {
        return -1;
    }
    for (i = 0u; i < capacity; i++) {
        pool->slots[i].pool = pool;
        pool->slots[i].state = TERMD_SLOT_FREE;
        pool->slots[i].client_fd = -1;
    }
    if (pthread_mutex_init(&pool->mu, NULL) != 0) {
        free(pool->slots);
        pool->slots = NULL;
        return -1;
    }
    (void)pthread_condattr_init(&cattr);
    if (pthread_condattr_setclock(&cattr, CLOCK_MONOTONIC) == 0) {
        pool->cond_clock = CLOCK_MONOTONIC;
    } else {
        pool->cond_clock = CLOCK_REALTIME;
    }
    if (pthread_cond_init(&pool->cond, &cattr) != 0) {
        (void)pthread_condattr_destroy(&cattr);
        (void)pthread_mutex_destroy(&pool->mu);
        free(pool->slots);
        pool->slots = NULL;
        return -1;
    }
    (void)pthread_condattr_destroy(&cattr);
    return 0;
}

static void termd_pool_destroy(TermdWorkerPool *pool)
{
    if (pool == NULL) {
        return;
    }
    (void)pthread_cond_destroy(&pool->cond);
    (void)pthread_mutex_destroy(&pool->mu);
    free(pool->slots);
    pool->slots = NULL;
}

static void termd_pool_reap_done(TermdWorkerPool *pool)
{
    size_t i;
    for (i = 0u; i < pool->capacity; i++) {
        pthread_t tid;
        int need_join = 0;

        (void)pthread_mutex_lock(&pool->mu);
        if (pool->slots[i].state == TERMD_SLOT_DONE) {
            pool->slots[i].state = TERMD_SLOT_JOINING;
            tid = pool->slots[i].tid;
            need_join = 1;
        }
        (void)pthread_mutex_unlock(&pool->mu);

        if (need_join) {
            (void)pthread_join(tid, NULL);
            (void)pthread_mutex_lock(&pool->mu);
            pool->slots[i].state = TERMD_SLOT_FREE;
            pool->slots[i].client_fd = -1;
            pool->slots[i].is_long_lived = 0;
            (void)pthread_mutex_unlock(&pool->mu);
        }
    }
}

static void *termd_worker_main(void *arg)
{
    TermdWorkerSlot *slot = (TermdWorkerSlot *)arg;
    TermdWorkerPool *pool = slot->pool;
    IbmiTermMode mode = slot->mode;
    int client_fd = slot->client_fd;

    if (mode == IBMI_TERM_WEBSOCKET) {
        (void)termd_handle_http_client(pool->cfg, pool->rpc_metrics,
                                       pool->pg_pool, client_fd, slot);
    } else if (mode == IBMI_TERM_TCP_TN5250) {
        char err[256];
        IbmiTermServer local_srv;
        memset(&local_srv, 0, sizeof(local_srv));
        local_srv.listen_fd = -1;
        local_srv.client_fd = client_fd;
        local_srv.mode = IBMI_TERM_TCP_TN5250;
        if (ibmi_term_tn5250_negotiate(client_fd, err, sizeof(err)) == 0) {
            local_srv.negotiated = 1;
            (void)termd_handle_client(pool->cfg, mode,
                                      client_fd, client_fd, &local_srv);
        } else {
            termd_log(pool->cfg, "WARN", "5250", "mode=tn5250",
                      "negotiation failed: %s", err);
        }
    } else {
        (void)termd_handle_client(pool->cfg, mode,
                                  client_fd, client_fd, NULL);
    }

    /* Clear client_fd under pool->mu before closing so graceful shutdown
     * cannot call shutdown() on a closed/reused descriptor. */
    (void)pthread_mutex_lock(&pool->mu);
    slot->client_fd = -1;
    (void)pthread_mutex_unlock(&pool->mu);

    if (client_fd >= 0) {
        (void)close(client_fd);
    }

    (void)pthread_mutex_lock(&pool->mu);
    slot->state = TERMD_SLOT_DONE;
    if (pool->running_count > 0u) {
        pool->running_count--;
    }
    ibmi_rpc_metrics_dec_active(pool->rpc_metrics);
    (void)pthread_cond_broadcast(&pool->cond);
    (void)pthread_mutex_unlock(&pool->mu);

    if (pool->wake_pipe_w >= 0) {
        char b = 'w';
        ssize_t n = write(pool->wake_pipe_w, &b, 1u);
        (void)n;
    }
    return NULL;
}

static int termd_pool_dispatch(TermdWorkerPool *pool, IbmiTermMode mode,
                               int client_fd)
{
    TermdWorkerSlot *slot = NULL;
    pthread_attr_t attr;
    size_t i;
    int rc;

    termd_pool_reap_done(pool);

    (void)pthread_mutex_lock(&pool->mu);
    for (i = 0u; i < pool->capacity; i++) {
        if (pool->slots[i].state == TERMD_SLOT_FREE) {
            slot = &pool->slots[i];
            slot->state = TERMD_SLOT_RUNNING;
            slot->mode = mode;
            slot->client_fd = client_fd;
            slot->is_long_lived = (mode != IBMI_TERM_WEBSOCKET) ? 1 : 0;
            pool->running_count++;
            ibmi_rpc_metrics_inc_active(pool->rpc_metrics);
            break;
        }
    }
    (void)pthread_mutex_unlock(&pool->mu);

    if (slot == NULL) {
        ibmi_rpc_metrics_inc_rejected(pool->rpc_metrics);
        termd_log(pool->cfg, "WARN", "daemon", "op=backpressure",
                  "max connections (%zu) reached; rejecting client",
                  pool->capacity);
        if (mode == IBMI_TERM_WEBSOCKET) {
            static const char busy_json[] =
                "{\"ok\":false,\"error\":\"server busy: max connections reached\"}";
            http_send_simple(client_fd, "503 Service Unavailable",
                             "application/json", busy_json,
                             sizeof(busy_json) - 1u);
        }
        (void)close(client_fd);
        return -1;
    }

    (void)pthread_attr_init(&attr);
    (void)pthread_attr_setstacksize(&attr, TERMD_WORKER_STACK_BYTES);
    rc = pthread_create(&slot->tid, &attr, termd_worker_main, slot);
    (void)pthread_attr_destroy(&attr);
    if (rc != 0) {
        termd_log(pool->cfg, "ERROR", "daemon", "op=pthread_create",
                  "failed to spawn worker thread (rc=%d)", rc);
        (void)close(client_fd);
        (void)pthread_mutex_lock(&pool->mu);
        slot->state = TERMD_SLOT_FREE;
        slot->client_fd = -1;
        slot->is_long_lived = 0;
        if (pool->running_count > 0u) {
            pool->running_count--;
        }
        ibmi_rpc_metrics_dec_active(pool->rpc_metrics);
        (void)pthread_mutex_unlock(&pool->mu);
        return -1;
    }
    return 0;
}

static void termd_pool_drain(TermdWorkerPool *pool, unsigned drain_ms,
                             int interrupt_long_lived)
{
    size_t i;
    struct timespec deadline;

    (void)pthread_mutex_lock(&pool->mu);
    pool->shutting_down = 1;
    if (interrupt_long_lived) {
        for (i = 0u; i < pool->capacity; i++) {
            if (pool->slots[i].state == TERMD_SLOT_RUNNING
                    && pool->slots[i].is_long_lived
                    && pool->slots[i].client_fd >= 0) {
                (void)shutdown(pool->slots[i].client_fd, SHUT_RD);
            }
        }
    }

    if (drain_ms == 0u) {
        while (pool->running_count > 0u) {
            (void)pthread_cond_wait(&pool->cond, &pool->mu);
        }
    } else {
        (void)clock_gettime(pool->cond_clock, &deadline);
        deadline.tv_sec += (time_t)(drain_ms / 1000u);
        deadline.tv_nsec += (long)(drain_ms % 1000u) * 1000000L;
        if (deadline.tv_nsec >= 1000000000L) {
            deadline.tv_sec += 1;
            deadline.tv_nsec -= 1000000000L;
        }
        while (pool->running_count > 0u) {
            if (pthread_cond_timedwait(&pool->cond, &pool->mu, &deadline)
                    == ETIMEDOUT) {
                break;
            }
        }
        if (pool->running_count > 0u) {
            /* Force-interrupt any remaining wedged sockets so threads unwind. */
            for (i = 0u; i < pool->capacity; i++) {
                if (pool->slots[i].state == TERMD_SLOT_RUNNING
                        && pool->slots[i].client_fd >= 0) {
                    (void)shutdown(pool->slots[i].client_fd, SHUT_RDWR);
                }
            }
            while (pool->running_count > 0u) {
                (void)pthread_cond_wait(&pool->cond, &pool->mu);
            }
        }
    }
    (void)pthread_mutex_unlock(&pool->mu);

    termd_pool_reap_done(pool);
}

/* ---- CLI Parsing & Daemon Entry ---- */

static void usage(FILE *f)
{
    fputs("usage: ibmitermd [--lib [LIB=]DIR|SAVF]... [--curlib LIB] "
          "[--user NAME]\n"
          "                 [--pg CONNINFO] [--pg-schema SCHEMA] "
          "[--pg-pool-max N]\n"
          "                 [--ppcrun PATH] [--src-dir PATH]\n"
          "                 [--spool-dir PATH] [--jobq-dir PATH]\n"
          "                 [--bind HOST] [--web-file PATH]\n"
          "                 [--api-token TOKEN | --allow-unauthenticated-dev]\n"
          "                 [--max-conns N] [--drain-ms MS]\n"
          "                 [--tty | --headless | [--tcp PORT] [--tn5250 PORT] "
          "[--http PORT]] [--once]\n",
          f);
}

int main(int argc, char **argv)
{
    TermdConfig cfg;
    char ppcrun_buf[512];
    char env_libl_copy[4096];
    int i;

    int bind_set = 0;
    int max_conns_set = 0;
    int pg_pool_max_set = 0;
    int drain_ms_set = 0;
    int web_file_set = 0;

    memset(&cfg, 0, sizeof(cfg));
    cfg.bind_host = "0.0.0.0";
    cfg.web_file = "ui/web/acs5250.html";
    cfg.max_conns = TERMD_DEFAULT_MAX_CONNS;
    cfg.pg_pool_max = TERMD_DEFAULT_PG_POOL_MAX;
    cfg.drain_ms = TERMD_DEFAULT_DRAIN_MS;
    cfg.pg_connect_timeout_s = 5u;
    cfg.pg_stmt_timeout_ms = 30000u;
    resolve_default_ppcrun(argc > 0 ? argv[0] : NULL,
                           ppcrun_buf, sizeof(ppcrun_buf));
    cfg.ppcrun_path = ppcrun_buf;

    for (i = 1; i < argc; i++) {
        if (strcmp(argv[i], "-h") == 0 || strcmp(argv[i], "--help") == 0) {
            usage(stdout);
            return 0;
        }
        if (strcmp(argv[i], "--lib") == 0 && i + 1 < argc) {
            if (cfg.n_libs >= TERMD_MAX_LIBS) {
                fprintf(stderr, "ibmitermd: too many --lib entries\n");
                return 2;
            }
            cfg.libs[cfg.n_libs++] = argv[++i];
        } else if (strcmp(argv[i], "--curlib") == 0 && i + 1 < argc) {
            cfg.curlib = argv[++i];
        } else if (strcmp(argv[i], "--user") == 0 && i + 1 < argc) {
            cfg.user = argv[++i];
        } else if (strcmp(argv[i], "--pg") == 0 && i + 1 < argc) {
            cfg.pg_conninfo = argv[++i];
        } else if (strcmp(argv[i], "--pg-schema") == 0 && i + 1 < argc) {
            cfg.pg_schema = argv[++i];
        } else if (strcmp(argv[i], "--pg-pool-max") == 0 && i + 1 < argc) {
            if (termd_parse_pos_size(argv[++i], 1u, TERMD_LIMIT_PG_POOL_MAX,
                                     &cfg.pg_pool_max) != 0) {
                fprintf(stderr, "ibmitermd: invalid --pg-pool-max (1..%u)\n",
                        TERMD_LIMIT_PG_POOL_MAX);
                return 2;
            }
            pg_pool_max_set = 1;
        } else if ((strcmp(argv[i], "--max-conns") == 0
                    || strcmp(argv[i], "--max-workers") == 0) && i + 1 < argc) {
            if (termd_parse_pos_size(argv[++i], 1u, TERMD_LIMIT_MAX_CONNS,
                                     &cfg.max_conns) != 0) {
                fprintf(stderr, "ibmitermd: invalid --max-conns (1..%u)\n",
                        TERMD_LIMIT_MAX_CONNS);
                return 2;
            }
            max_conns_set = 1;
        } else if (strcmp(argv[i], "--drain-ms") == 0 && i + 1 < argc) {
            size_t dms = 0u;
            if (termd_parse_pos_size(argv[++i], 50u, 120000u, &dms) != 0) {
                fprintf(stderr, "ibmitermd: invalid --drain-ms (50..120000)\n");
                return 2;
            }
            cfg.drain_ms = (unsigned)dms;
            drain_ms_set = 1;
        } else if (strcmp(argv[i], "--ppcrun") == 0 && i + 1 < argc) {
            cfg.ppcrun_path = argv[++i];
        } else if (strcmp(argv[i], "--src-dir") == 0 && i + 1 < argc) {
            cfg.src_dir = argv[++i];
        } else if (strcmp(argv[i], "--spool-dir") == 0 && i + 1 < argc) {
            cfg.spool_dir = argv[++i];
        } else if (strcmp(argv[i], "--jobq-dir") == 0 && i + 1 < argc) {
            cfg.jobq_dir = argv[++i];
        } else if (strcmp(argv[i], "--bind") == 0 && i + 1 < argc) {
            cfg.bind_host = argv[++i];
            bind_set = 1;
        } else if (strcmp(argv[i], "--web-file") == 0 && i + 1 < argc) {
            cfg.web_file = argv[++i];
            web_file_set = 1;
        } else if (strcmp(argv[i], "--headless") == 0) {
            cfg.headless = 1;
        } else if (strcmp(argv[i], "--tty") == 0) {
            cfg.force_tty = 1;
        } else if (strcmp(argv[i], "--once") == 0) {
            cfg.once = 1;
        } else if (strcmp(argv[i], "--tcp") == 0 && i + 1 < argc) {
            if (parse_u16_port(argv[++i], &cfg.tcp_port) != 0) {
                fprintf(stderr, "ibmitermd: invalid --tcp port\n");
                return 2;
            }
            cfg.has_tcp = 1;
        } else if (strcmp(argv[i], "--tn5250") == 0 && i + 1 < argc) {
            if (parse_u16_port(argv[++i], &cfg.tn5250_port) != 0) {
                fprintf(stderr, "ibmitermd: invalid --tn5250 port\n");
                return 2;
            }
            cfg.has_tn5250 = 1;
        } else if (strcmp(argv[i], "--http") == 0 && i + 1 < argc) {
            if (parse_u16_port(argv[++i], &cfg.http_port) != 0) {
                fprintf(stderr, "ibmitermd: invalid --http port\n");
                return 2;
            }
            cfg.has_http = 1;
        } else if (strcmp(argv[i], "--api-token") == 0 && i + 1 < argc) {
            cfg.api_token = argv[++i];
        } else if (strcmp(argv[i], "--allow-unauthenticated-dev") == 0) {
            cfg.allow_unauthenticated_dev = 1;
        } else if (strcmp(argv[i], "--enable-cl-build") == 0) {
            cfg.enable_cl_build = 1;
        } else if (strcmp(argv[i], "--sql-readonly") == 0) {
            cfg.sql_readonly = 1;
        } else {
            fprintf(stderr, "ibmitermd: unknown option '%s'\n", argv[i]);
            usage(stderr);
            return 2;
        }
    }

    if ((cfg.headless && cfg.force_tty)
            || ((cfg.headless || cfg.force_tty)
                && (cfg.has_tcp || cfg.has_tn5250 || cfg.has_http))) {
        fprintf(stderr,
                "ibmitermd: --tty and --headless are mutually exclusive and "
                "cannot be combined with --tcp/--tn5250/--http\n");
        return 2;
    }

    if (cfg.api_token == NULL) {
        const char *eat = getenv("IBMI_API_TOKEN");
        if (eat != NULL && eat[0] != '\0') {
            cfg.api_token = eat;
        }
    }
    if (!cfg.allow_unauthenticated_dev) {
        const char *eau = getenv("IBMI_ALLOW_UNAUTHENTICATED_DEV");
        if (eau != NULL && strcmp(eau, "1") == 0) {
            cfg.allow_unauthenticated_dev = 1;
        }
    }
    if (cfg.allow_unauthenticated_dev && !bind_set) {
        cfg.bind_host = "127.0.0.1";
    }
    if (!cfg.enable_cl_build) {
        const char *ecb = getenv("IBMI_ENABLE_CL_BUILD");
        if (ecb != NULL && strcmp(ecb, "1") == 0) {
            cfg.enable_cl_build = 1;
        }
    }
    if (!cfg.sql_readonly) {
        const char *esr = getenv("IBMI_SQL_READONLY");
        if (esr != NULL && strcmp(esr, "1") == 0) {
            cfg.sql_readonly = 1;
        }
    }
    if (cfg.user == NULL) {
        const char *eu = getenv("IBMI_USER");
        cfg.user = (eu != NULL && eu[0] != '\0') ? eu : "QUSER";
    }
    if (cfg.curlib == NULL) {
        const char *ec = getenv("IBMI_CURLIB");
        if (ec != NULL && ec[0] != '\0') {
            cfg.curlib = ec;
        }
    }
    if (cfg.pg_conninfo == NULL) {
        const char *epg = getenv("IBMI_PG_CONNINFO");
        if (epg != NULL && epg[0] != '\0') {
            cfg.pg_conninfo = epg;
        }
    }
    if (cfg.pg_schema == NULL) {
        const char *eps = getenv("IBMI_PG_SCHEMA");
        if (eps != NULL && eps[0] != '\0') {
            cfg.pg_schema = eps;
        }
    }
    if (cfg.spool_dir == NULL || cfg.spool_dir[0] == '\0') {
        const char *esp = getenv("IBMI_SPOOL_DIR");
        if (esp != NULL && esp[0] != '\0') {
            cfg.spool_dir = esp;
        }
    }
    if (cfg.jobq_dir == NULL || cfg.jobq_dir[0] == '\0') {
        const char *ejq = getenv("IBMI_JOBQ_DIR");
        if (ejq != NULL && ejq[0] != '\0') {
            cfg.jobq_dir = ejq;
        }
    }
    {
        const char *emc = getenv("IBMI_MAX_CONNS");
        size_t v = 0u;
        if (emc != NULL && emc[0] != '\0' && !max_conns_set
                && termd_parse_pos_size(emc, 1u, TERMD_LIMIT_MAX_CONNS, &v) == 0) {
            cfg.max_conns = v;
        }
    }
    {
        const char *epm = getenv("IBMI_PG_POOL_MAX");
        size_t v = 0u;
        if (epm != NULL && epm[0] != '\0' && !pg_pool_max_set
                && termd_parse_pos_size(epm, 1u, TERMD_LIMIT_PG_POOL_MAX, &v) == 0) {
            cfg.pg_pool_max = v;
        }
    }
    {
        const char *edm = getenv("IBMI_DRAIN_MS");
        size_t v = 0u;
        if (edm != NULL && edm[0] != '\0' && !drain_ms_set
                && termd_parse_pos_size(edm, 50u, 120000u, &v) == 0) {
            cfg.drain_ms = (unsigned)v;
        }
    }
    {
        const char *ect = getenv("IBMI_PG_CONNECT_TIMEOUT_S");
        size_t v = 0u;
        if (ect != NULL && ect[0] != '\0'
                && termd_parse_pos_size(ect, 1u, 120u, &v) == 0) {
            cfg.pg_connect_timeout_s = (unsigned)v;
        }
    }
    {
        const char *est = getenv("IBMI_PG_STATEMENT_TIMEOUT_MS");
        size_t v = 0u;
        if (est != NULL && est[0] != '\0'
                && termd_parse_pos_size(est, 0u, 3600000u, &v) == 0) {
            cfg.pg_stmt_timeout_ms = (unsigned)v;
        }
    }
    if (cfg.src_dir == NULL || cfg.src_dir[0] == '\0') {
        const char *es = getenv("IBMI_SRC_DIR");
        if (es != NULL && es[0] != '\0') {
            cfg.src_dir = es;
        } else {
            struct stat st;
            if (stat("/opt/ibmi/src", &st) == 0 && S_ISDIR(st.st_mode)) {
                cfg.src_dir = "/opt/ibmi/src";
            } else {
                cfg.src_dir = ".";
            }
        }
    }
    {
        const char *ew = getenv("IBMI_WEB_FILE");
        if (ew != NULL && ew[0] != '\0' && !web_file_set) {
            cfg.web_file = ew;
        }
    }
    if (cfg.n_libs == 0) {
        const char *el = getenv("IBMI_LIBL");
        if (el != NULL && el[0] != '\0' && strlen(el) < sizeof(env_libl_copy)) {
            char *p;
            snprintf(env_libl_copy, sizeof(env_libl_copy), "%s", el);
            p = env_libl_copy;
            while (*p != '\0' && cfg.n_libs < TERMD_MAX_LIBS) {
                char *colon = strchr(p, ':');
                if (colon != NULL) {
                    *colon = '\0';
                }
                if (*p != '\0') {
                    cfg.libs[cfg.n_libs++] = p;
                }
                if (colon == NULL) {
                    break;
                }
                p = colon + 1;
            }
        }
    }

    if (!cfg.has_tcp && !cfg.has_tn5250 && !cfg.has_http) {
        char kv[256];
        termd_install_signals(-1);
        snprintf(kv, sizeof(kv),
                 "mode=%s src_dir=%.96s libs=%zu pg=%s",
                 cfg.headless ? "headless" : "tty",
                 cfg.src_dir, cfg.n_libs,
                 (cfg.pg_conninfo && cfg.pg_conninfo[0]) ? "enabled" : "disabled");
        termd_log(&cfg, "INFO", "daemon", kv, "ibmitermd single-session start");
        return termd_handle_client(
            &cfg,
            cfg.headless ? IBMI_TERM_HEADLESS_NDJSON : IBMI_TERM_TTY_ANSI,
            STDIN_FILENO, STDOUT_FILENO, NULL);
    }

    {
        IbmiTermServer servers[3];
        size_t n_servers = 0;
        char err[256];
        char kv[384];
        size_t s;
        uint16_t bound_tcp = 0, bound_tn = 0, bound_http = 0;
        IbmiRpcMetrics rpc_metrics;
        IbmiPgPool *pg_pool = NULL;
        TermdWorkerPool worker_pool;
        int sig_pipe[2] = { -1, -1 };
        int wake_pipe[2] = { -1, -1 };
        int accepted_once = 0;

        ibmi_rpc_metrics_init(&rpc_metrics);

        if (termd_make_nonblock_pipe(sig_pipe) != 0
                || termd_make_nonblock_pipe(wake_pipe) != 0) {
            termd_log(&cfg, "ERROR", "daemon", "op=pipe",
                      "failed creating daemon control pipes");
            if (sig_pipe[0] >= 0) close(sig_pipe[0]);
            if (sig_pipe[1] >= 0) close(sig_pipe[1]);
            if (wake_pipe[0] >= 0) close(wake_pipe[0]);
            if (wake_pipe[1] >= 0) close(wake_pipe[1]);
            return 1;
        }
        termd_install_signals(sig_pipe[1]);

        if (cfg.pg_conninfo != NULL && cfg.pg_conninfo[0] != '\0') {
            IbmiPgPoolConfig pcfg;
            memset(&pcfg, 0, sizeof(pcfg));
            pcfg.max_conns = cfg.pg_pool_max;
            pcfg.connect_timeout_s = cfg.pg_connect_timeout_s;
            pcfg.stmt_timeout_ms = cfg.pg_stmt_timeout_ms;
            pcfg.acquire_timeout_ms = 5000u;
            if (ibmi_pg_pool_create(cfg.pg_conninfo, &pcfg, &pg_pool,
                                    err, sizeof(err)) != 0) {
                termd_log(&cfg, "WARN", "daemon", "pg=pool_init_failed",
                          "postgresql pool init failed: %s", err);
            }
        }

        if (termd_pool_init(&worker_pool, &cfg, &rpc_metrics, pg_pool,
                            wake_pipe[1], cfg.max_conns) != 0) {
            termd_log(&cfg, "ERROR", "daemon", "op=pool_init",
                      "failed initializing worker pool (max_conns=%zu)",
                      cfg.max_conns);
            ibmi_pg_pool_destroy(pg_pool);
            close(sig_pipe[0]);
            close(sig_pipe[1]);
            close(wake_pipe[0]);
            close(wake_pipe[1]);
            return 1;
        }

        if (cfg.has_tcp) {
            if (ibmi_term_server_open(&servers[n_servers], IBMI_TERM_TCP_NDJSON,
                                      cfg.bind_host, cfg.tcp_port,
                                      err, sizeof(err)) != 0) {
                termd_log(&cfg, "ERROR", "daemon", "transport=tcp_ndjson",
                          "bind failed: %s", err);
                goto daemon_fail;
            }
            bound_tcp = servers[n_servers].bound_port;
            n_servers++;
        }
        if (cfg.has_tn5250) {
            if (ibmi_term_server_open(&servers[n_servers], IBMI_TERM_TCP_TN5250,
                                      cfg.bind_host, cfg.tn5250_port,
                                      err, sizeof(err)) != 0) {
                termd_log(&cfg, "ERROR", "daemon", "transport=tn5250",
                          "bind failed: %s", err);
                goto daemon_fail;
            }
            bound_tn = servers[n_servers].bound_port;
            n_servers++;
        }
        if (cfg.has_http) {
            if (ibmi_term_server_open(&servers[n_servers], IBMI_TERM_WEBSOCKET,
                                      cfg.bind_host, cfg.http_port,
                                      err, sizeof(err)) != 0) {
                termd_log(&cfg, "ERROR", "daemon", "transport=http_ws",
                          "bind failed: %s", err);
                goto daemon_fail;
            }
            bound_http = servers[n_servers].bound_port;
            n_servers++;
        }
        snprintf(kv, sizeof(kv),
                 "bind=%.48s tcp=%u tn5250=%u http=%u max_conns=%zu "
                 "pg_pool=%zu libs=%zu src_dir=%.64s pg=%s",
                 cfg.bind_host, (unsigned)bound_tcp, (unsigned)bound_tn,
                 (unsigned)bound_http, cfg.max_conns,
                 pg_pool != NULL ? cfg.pg_pool_max : 0u,
                 cfg.n_libs, cfg.src_dir,
                 (cfg.pg_conninfo && cfg.pg_conninfo[0]) ? "enabled" : "disabled");
        termd_log(&cfg, "INFO", "daemon", kv, "ibmitermd listening");

        while (!g_termd_stop && !accepted_once) {
            struct pollfd pfds[5];
            nfds_t nfds = 0;
            int prc;

            for (s = 0; s < n_servers; s++) {
                pfds[nfds].fd = servers[s].listen_fd;
                pfds[nfds].events = POLLIN;
                pfds[nfds].revents = 0;
                nfds++;
            }
            pfds[nfds].fd = sig_pipe[0];
            pfds[nfds].events = POLLIN;
            pfds[nfds].revents = 0;
            nfds++;
            pfds[nfds].fd = wake_pipe[0];
            pfds[nfds].events = POLLIN;
            pfds[nfds].revents = 0;
            nfds++;

            prc = poll(pfds, nfds, -1);
            if (prc < 0) {
                if (errno == EINTR) {
                    termd_pool_reap_done(&worker_pool);
                    continue;
                }
                break;
            }
            if ((pfds[n_servers].revents & POLLIN) != 0) {
                termd_drain_pipe(sig_pipe[0]);
            }
            if ((pfds[n_servers + 1u].revents & POLLIN) != 0) {
                termd_drain_pipe(wake_pipe[0]);
                termd_pool_reap_done(&worker_pool);
            }
            if (g_termd_stop) {
                break;
            }
            for (s = 0; s < n_servers; s++) {
                int cfd = -1;
                if ((pfds[s].revents & POLLIN) == 0) {
                    continue;
                }
                if (ibmi_term_server_accept_raw(&servers[s], &cfd,
                                                err, sizeof(err)) != 0) {
                    termd_log(&cfg, "ERROR", "5250", "op=accept",
                              "accept error: %s", err);
                    continue;
                }
                if ((servers[s].mode == IBMI_TERM_TCP_NDJSON
                        || servers[s].mode == IBMI_TERM_TCP_TN5250)
                        && !cfg.allow_unauthenticated_dev) {
                    if (servers[s].mode == IBMI_TERM_TCP_NDJSON) {
                        static const char rej[] =
                            "{\"type\":\"error\",\"error\":\"unauthenticated raw 5250 TCP disabled; use /ws with IBMI_API_TOKEN or --allow-unauthenticated-dev\"}\n";
                        if (write(cfd, rej, sizeof(rej) - 1u) < 0) {
                            /* best-effort rejection notice before closing */
                        }
                    }
                    termd_log(&cfg, "WARN", "5250", "status=401",
                              "rejected unauthenticated raw TCP/TN5250 client (mode=%d)",
                              (int)servers[s].mode);
                    close(cfd);
                    continue;
                }
                (void)termd_pool_dispatch(&worker_pool, servers[s].mode, cfd);
                if (cfg.once) {
                    accepted_once = 1;
                    break;
                }
            }
        }

        for (s = 0; s < n_servers; s++) {
            ibmi_term_server_close(&servers[s]);
        }
        if (g_termd_stop) {
            termd_log(&cfg, "INFO", "daemon", "op=shutdown",
                      "signal received; draining active connections");
            termd_pool_drain(&worker_pool, cfg.drain_ms, 1);
            termd_log(&cfg, "INFO", "daemon", "op=shutdown",
                      "ibmitermd graceful shutdown complete");
        } else {
            /* --once mode: let the single accepted worker run to completion. */
            termd_pool_drain(&worker_pool, 0u, 0);
        }
        termd_pool_destroy(&worker_pool);
        ibmi_pg_pool_destroy(pg_pool);
        g_termd_sigpipe_w = -1;
        close(sig_pipe[0]);
        close(sig_pipe[1]);
        close(wake_pipe[0]);
        close(wake_pipe[1]);
        return 0;

daemon_fail:
        for (s = 0; s < n_servers; s++) {
            ibmi_term_server_close(&servers[s]);
        }
        termd_pool_destroy(&worker_pool);
        ibmi_pg_pool_destroy(pg_pool);
        g_termd_sigpipe_w = -1;
        close(sig_pipe[0]);
        close(sig_pipe[1]);
        close(wake_pipe[0]);
        close(wake_pipe[1]);
        return 1;
    }
}
