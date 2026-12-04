/* Protocol-first, stateless 5250 Terminal Engine for IbmiDspSession.
 *
 * Plugs directly into IbmiTerminalOps (ibmi_dsp.h) with zero PowerPC-AS
 * dependency and zero hidden process-global mutable state.
 *
 * Supported transports / modes (IbmiTermMode):
 *   - IBMI_TERM_HEADLESS_NDJSON : newline-delimited JSON over stdin/stdout or fd
 *   - IBMI_TERM_TTY_ANSI        : local interactive 24x80 ANSI/POSIX termios TUI
 *   - IBMI_TERM_TCP_NDJSON      : newline-delimited JSON over a TCP socket
 *   - IBMI_TERM_TCP_TN5250      : RFC 1205 Telnet + 5250 WTD / Read-MDT TCP server
 *
 * NDJSON Wire Schema ("ibmi-5250-ndjson/1"):
 *
 *   Server -> Client (one JSON object per '\n'-terminated line):
 *     Screen snapshot:
 *       {"schema":"ibmi-5250-ndjson/1","type":"screen","op":"exfmt"|"write",
 *        "format":"...","rows":24,"cols":80,
 *        "lines":["...80 chars...", ... (24 rows)],
 *        "line_attrs":["white","turquoise","green",...],  (optional, 24 entries)
 *        "spans":[{"row":1,"col":1,"len":12,"attr":"white",
 *                  "underline":false,"reverse":false}],   (optional)
 *        "fields":[{"name":"...","row":r,"col":c,"len":l,
 *                   "usage":"B"|"I"|"O"|"H","type":"A"|"S"|...,
 *                   "value":"...","hidden":false,"sfl_rrn":0,
 *                   "attr":"green","underline":true,"reverse":false}],
 *        "keys":[{"name":"F3","kind":"CF"|"CA","aid":"0x33","active":true,
 *                 "text":"Exit"}],
 *        "oia":{"system":"LINUXIBMI","format":"...",
 *               "status":"INPUT_READY"|"DISPLAY",
 *               "cursor_row":r,"cursor_col":c,"message":"","ind_on":[...]}}
 *     Recoverable input error:
 *       {"schema":"ibmi-5250-ndjson/1","type":"error","message":"..."}
 *     Session/program exit:
 *       {"schema":"ibmi-5250-ndjson/1","type":"exit","program":"...",
 *        "status":0,"steps":1234,"reason":"..."}
 *
 *   Client -> Server (one JSON object per '\n'-terminated line):
 *     Submit input / AID:
 *       {"type":"input","aid":"Enter"|"F3"|...,
 *        "fields":{"FIELD":"val",...},
 *        "sfl":[{"rrn":1,"fields":{"OPT":"5"}}]}
 *     Re-emit current screen without advancing:
 *       {"type":"snapshot"}
 *     Clean cancel / disconnect:
 *       {"type":"quit"}
 */
#ifndef IBMI_TERM_H
#define IBMI_TERM_H

#include "ibmi_dsp.h"

#include <stddef.h>
#include <stdint.h>

#define IBMI_TERM_NDJSON_SCHEMA "ibmi-5250-ndjson/1"

typedef enum {
    IBMI_TERM_HEADLESS_NDJSON = 0,
    IBMI_TERM_TTY_ANSI = 1,
    IBMI_TERM_TCP_NDJSON = 2,
    IBMI_TERM_TCP_TN5250 = 3,
    IBMI_TERM_WEBSOCKET = 4
} IbmiTermMode;

typedef struct {
    const IbmiDspFile *file;   /* optional: enables full fields/keys/SFL metadata */
    int emit_on_write;         /* non-zero: also emit snapshot on non-SFL WRITE */
    int close_fds_on_destroy;  /* non-zero: close in_fd/out_fd on terminal destroy */
    int skip_telnet_handshake; /* non-zero: skip RFC 1205 negotiation on raw fd */
    const char *session_title; /* optional: title shown in TTY header / OIA */
} IbmiTermConfig;

/* Explicit caller-owned TCP listener / active client socket shared across
 * one or more IbmiDspSession instances (including parent->child CALL chains)
 * without any process-global mutable state. */
typedef struct IbmiTermServer {
    int listen_fd;
    int client_fd;
    uint16_t bound_port;
    IbmiTermMode mode;
    int negotiated;
    int accept_closed;
} IbmiTermServer;

/* Open a listening TCP socket on bind_host:port (bind_host NULL/"" -> 0.0.0.0;
 * port 0 picks an ephemeral port recorded in srv->bound_port). */
int ibmi_term_server_open(IbmiTermServer *srv, IbmiTermMode mode,
                          const char *bind_host, uint16_t port,
                          char *err, size_t err_size);
/* Ensure srv->client_fd is connected (accepting lazily if needed, and running
 * RFC 1205 negotiation for IBMI_TERM_TCP_TN5250). */
int ibmi_term_server_accept(IbmiTermServer *srv, char *err, size_t err_size);
/* Accept a single client socket from srv->listen_fd without mutating
 * srv->client_fd or running blocking TN5250 negotiation (safe for
 * multi-threaded accept loops). Caller owns *client_fd_out and must close(). */
int ibmi_term_server_accept_raw(const IbmiTermServer *srv, int *client_fd_out,
                                char *err, size_t err_size);
/* Run RFC 1205 Telnet / TN5250 negotiation on an already-accepted client fd. */
int ibmi_term_tn5250_negotiate(int fd, char *err, size_t err_size);
void ibmi_term_server_close_client(IbmiTermServer *srv);
void ibmi_term_server_close(IbmiTermServer *srv);

/* Attach an NDJSON terminal over an existing fd pair (e.g. stdin/stdout,
 * pipes, or socketpair). */
int ibmi_term_attach_ndjson_fd(IbmiDspSession *session, int in_fd, int out_fd,
                               const IbmiTermConfig *cfg,
                               char *err, size_t err_size);

/* Attach a standalone TCP NDJSON server owned by the session. */
int ibmi_term_attach_tcp_ndjson(IbmiDspSession *session,
                                const char *bind_host, uint16_t port,
                                const IbmiTermConfig *cfg,
                                char *err, size_t err_size);

/* Attach a local interactive 24x80 ANSI/POSIX-termios 5250 terminal. */
int ibmi_term_attach_tty(IbmiDspSession *session,
                         const IbmiTermConfig *cfg,
                         char *err, size_t err_size);

/* Attach a standalone RFC 1205 / TN5250 TCP server owned by the session. */
int ibmi_term_attach_tn5250(IbmiDspSession *session,
                            const char *bind_host, uint16_t port,
                            const IbmiTermConfig *cfg,
                            char *err, size_t err_size);

/* Attach a TN5250 terminal directly over an existing fd pair (e.g. socketpair). */
int ibmi_term_attach_tn5250_fd(IbmiDspSession *session, int in_fd, int out_fd,
                               const IbmiTermConfig *cfg,
                               char *err, size_t err_size);

/* Attach a session to a caller-owned IbmiTermServer (shared across DSPFs). */
int ibmi_term_attach_server(IbmiDspSession *session, IbmiTermServer *srv,
                            const IbmiTermConfig *cfg,
                            char *err, size_t err_size);

/* Attach an RFC 6455 WebSocket 5250 terminal over an already-upgraded fd,
 * speaking ibmi-5250-ndjson/1 JSON payloads inside WebSocket text frames. */
int ibmi_term_attach_ws_fd(IbmiDspSession *session, int fd,
                           const IbmiTermConfig *cfg,
                           char *err, size_t err_size);

/* ---- RFC 6455 WebSocket Helpers (Self-Contained SHA-1 + Base64) ---- */

/* Compute RFC 6455 Sec-WebSocket-Accept header value (28-char Base64 + NUL)
 * from client Sec-WebSocket-Key.  out_cap must be >= 29. */
int ibmi_term_ws_accept_key(const char *client_key,
                            char *out, size_t out_cap);

/* Write one server->client unmasked RFC 6455 text frame (supports 7-bit,
 * 16-bit (126), and 64-bit (127) payload lengths). */
int ibmi_term_ws_write_text(int fd, const char *text, size_t len,
                            char *err, size_t err_size);

/* Read one RFC 6455 text message (unmasks client frames, handles 126/127
 * extended lengths, continuation frames, automatic Ping->Pong, and Close).
 * Returns: 0 = message read, 1 = clean Close/EOF, -1 = error. */
int ibmi_term_ws_read_text(int fd, char *out, size_t out_cap,
                           size_t *out_len, char *err, size_t err_size);

typedef enum {
    IBMI_5250_COLOR_GREEN     = 0,
    IBMI_5250_COLOR_WHITE     = 1,
    IBMI_5250_COLOR_TURQUOISE = 2,
    IBMI_5250_COLOR_BLUE      = 3,
    IBMI_5250_COLOR_YELLOW    = 4,
    IBMI_5250_COLOR_RED       = 5,
    IBMI_5250_COLOR_PINK      = 6
} Ibmi5250Color;

#define IBMI_5250_STYLE_UNDERLINE 0x01u
#define IBMI_5250_STYLE_REVERSE   0x02u
#define IBMI_5250_STYLE_BOLD      0x04u

typedef struct {
    uint8_t row;   /* 1..24 */
    uint8_t col;   /* 1..80 */
    uint8_t len;   /* 1..80 */
    uint8_t color; /* Ibmi5250Color */
    uint8_t style; /* IBMI_5250_STYLE_* bitmask */
} Ibmi5250Span;

typedef struct {
    const char *system_name;                   /* default "LINUXIBMI" */
    const char *message;                       /* optional OIA status message */
    uint8_t line_colors[IBMI_DSP_SCREEN_ROWS]; /* per-row Ibmi5250Color */
    uint8_t has_line_colors;                   /* non-zero: emit line_attrs[24] */
    const Ibmi5250Span *spans;                 /* optional fine-grained spans */
    size_t span_count;
} IbmiTermVisualMeta;

const char *ibmi_5250_color_name(uint8_t color);

/* ---- Stateless NDJSON & TN5250 Codec Helpers ---- */

/* Format complete 5250 screen state into a single NDJSON object (without
 * trailing '\n'), with optional authentic 5250 visual color/attribute metadata. */
int ibmi_term_format_screen_json_ex(IbmiDspSession *session,
                                    const IbmiDspFile *file,
                                    const char *format, const char *op,
                                    const char *title,
                                    const IbmiTermVisualMeta *vis,
                                    char *out, size_t out_cap, size_t *out_len,
                                    char *err, size_t err_size);

/* Format complete 5250 screen state into a single NDJSON object (without
 * trailing '\n').  Restores any subfile cursor buffer read while inspecting
 * displayed subfile rows. */
int ibmi_term_format_screen_json(IbmiDspSession *session,
                                 const IbmiDspFile *file,
                                 const char *format, const char *op,
                                 const char *title,
                                 char *out, size_t out_cap, size_t *out_len,
                                 char *err, size_t err_size);

/* Emit a single NDJSON {"type":"exit",...}\n event line to out_fd. */
int ibmi_term_emit_exit_json(int out_fd, const char *program, int status,
                             uint64_t steps, const char *reason);

/* Encode current 5250 screen + visible input fields + IC + Read-MDT-Fields
 * (0x04 0x40 + 0x04 0x11 WTD + 0x04 0x52) inside a 10-byte RFC 1205 GDS
 * record (un-escaped binary record). */
int ibmi_term_tn5250_encode_wtd(IbmiDspSession *session,
                                const IbmiDspFile *file,
                                const char *format,
                                uint8_t *out, size_t out_cap, size_t *out_len,
                                char *err, size_t err_size);

/* Decode a 5250 inbound AID + SBA-modified-fields record (with or without
 * 10-byte GDS header), apply non-CA field/subfile edits to session, and
 * complete ibmi_dsp_exfmt(). */
int ibmi_term_tn5250_apply_input(IbmiDspSession *session,
                                 const IbmiDspFile *file,
                                 const char *format,
                                 const uint8_t *record, size_t record_len,
                                 uint8_t *aid_out,
                                 char *err, size_t err_size);

/* RFC 1205 Telnet IAC-doubling + IAC EOR framing over a file descriptor. */
int ibmi_term_telnet_write_record(int fd, const uint8_t *record,
                                  size_t record_len,
                                  char *err, size_t err_size);
int ibmi_term_telnet_read_record(int fd, uint8_t *out, size_t out_cap,
                                 size_t *out_len,
                                 char *err, size_t err_size);

#endif /* IBMI_TERM_H */
