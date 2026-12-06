/* Typed IBM i Mid-IR & Compiler Pipeline Interface (CPU-agnostic, stateless).
 *
 * 3-stage compiler architecture (ARCHITECTURE.md Section 4):
 *   1. RPGLE / SQLRPGLE Frontend (`ibmi_rpg_fe.c`) -> Typed IBM i Mid-IR
 *   2. Typed IBM i Mid-IR (`ibmi_ir.h`, `ibmi_ir.c`)
 *   3. Structured C11 Backend Emitter (`ibmi_c_emit.c`) -> native Linux .so
 *
 * ZERO PowerPC-AS headers or symbols.
 * ZERO hidden process-global mutable state.
 */
#ifndef IBMI_IR_H
#define IBMI_IR_H

#include "ibmi_job.h"

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

#define IBMI_IR_MAX_NAME       64u
#define IBMI_IR_MAX_DIAGS      64u
#define IBMI_IR_MAX_SFILES     4u
#define IBMI_IR_MAX_FILES      32u
#define IBMI_IR_MAX_STRUCTS    128u
#define IBMI_IR_MAX_PROTOS     256u
#define IBMI_IR_MAX_PROCS      128u
#define IBMI_IR_MAX_CURSORS    32u
#define IBMI_IR_MAX_COPY_DEPTH 8u

/* =========================================================================
 * Canonical IR Types
 * ========================================================================= */

typedef enum {
    IBMI_IR_TY_VOID = 0,
    IBMI_IR_TY_INT,         /* INT(3/5/10/20) or UNS(3/5/10/20) */
    IBMI_IR_TY_PACKED,      /* PACKED(digits:scale) */
    IBMI_IR_TY_ZONED,       /* ZONED(digits:scale) */
    IBMI_IR_TY_CHAR,        /* CHAR(len) */
    IBMI_IR_TY_VARCHAR,     /* VARCHAR(len) */
    IBMI_IR_TY_IND,         /* IND (*ON or *OFF) */
    IBMI_IR_TY_DATE,        /* DATE (*ISO, *USA, *EUR, ...) */
    IBMI_IR_TY_TIME,        /* TIME (*ISO, *HMS, ...) */
    IBMI_IR_TY_TIMESTAMP,   /* TIMESTAMP */
    IBMI_IR_TY_DS,          /* Data Structure (refers to ds_name / ds_index) */
    IBMI_IR_TY_FILE,        /* DISK / WORKSTN file */
    IBMI_IR_TY_SQL_CURSOR   /* Embedded SQL cursor */
} IbmiIrTypeKind;

typedef struct {
    IbmiIrTypeKind kind;
    uint32_t length;        /* byte/char length for CHAR/VARCHAR, or INT digits 3/5/10/20 */
    uint32_t digits;        /* numeric digit count for INT/PACKED/ZONED */
    uint32_t scale;         /* decimal places for PACKED/ZONED */
    uint8_t is_unsigned;    /* 1 for UNS(...) */
    char fmt[16];           /* date/time format e.g. "*ISO" */
    char ds_name[IBMI_IR_MAX_NAME]; /* target DS name for IBMI_IR_TY_DS */
    char like_ref[IBMI_IR_MAX_NAME]; /* deferred forward LIKE(x) reference */
    int32_t like_delta;             /* optional LIKE(x : +/-delta) length/digits delta */
} IbmiIrType;

/* =========================================================================
 * Structured Diagnostics
 * ========================================================================= */

typedef struct {
    char msgid[16];         /* e.g. RNF5001, RNF7030, RNF3308, SQL0104 */
    int severity;           /* 0=info, 10=warn, 20=error, 30=severe, 40=fatal */
    unsigned line;          /* 1-based source line */
    char file[256];         /* source file path */
    char text[256];         /* diagnostic message */
} IbmiIrDiag;

/* =========================================================================
 * Compile Options
 * ========================================================================= */

typedef struct {
    const char *src_path;   /* primary source file path */
    const char *src_root;   /* optional base directory for /copy, /include */
    IbmiJob *job;           /* optional job for *LIBL PF/LF/DSPF/EXTNAME lookup */
    int allow_sql;          /* 1 for CRTSQLRPGI / --sql, 0 for CRTBNDRPG/CRTRPGMOD */
    int is_module;          /* 1 for CRTRPGMOD / *MODULE */
    int is_srvpgm;          /* 1 for *SRVPGM */
    int allow_unsupported;  /* 1 to permit legacy stubs with warning instead of sev-30 error */
    int confine_paths;      /* 1 to confine /COPY & /INCLUDE resolution under src_root */
} IbmiRpgCompileOpts;

/* =========================================================================
 * IR Expressions
 * ========================================================================= */

typedef enum {
    IBMI_IR_EXPR_INT_LIT = 0,
    IBMI_IR_EXPR_STR_LIT,
    IBMI_IR_EXPR_BOOL_LIT,
    IBMI_IR_EXPR_FIG_CONST,
    IBMI_IR_EXPR_VAR,
    IBMI_IR_EXPR_IND,
    IBMI_IR_EXPR_UNARY,
    IBMI_IR_EXPR_BINARY,
    IBMI_IR_EXPR_BIF,
    IBMI_IR_EXPR_CALL,
    IBMI_IR_EXPR_KEYLIST
} IbmiIrExprKind;

typedef enum {
    IBMI_IR_FIG_NONE = 0,
    IBMI_IR_FIG_BLANK,
    IBMI_IR_FIG_ZERO,
    IBMI_IR_FIG_LOVAL,
    IBMI_IR_FIG_HIVAL,
    IBMI_IR_FIG_START,
    IBMI_IR_FIG_END,
    IBMI_IR_FIG_ALL,
    IBMI_IR_FIG_USER,
    IBMI_IR_FIG_YEAR,
    IBMI_IR_FIG_MONTH,
    IBMI_IR_FIG_DAY,
    IBMI_IR_FIG_NULL,
    IBMI_IR_FIG_NEXT,
    IBMI_IR_FIG_UDATE,
    IBMI_IR_FIG_DATE8,
    IBMI_IR_FIG_TIME6,
    IBMI_IR_FIG_TIME12,
    IBMI_IR_FIG_TIME14
} IbmiIrFigKind;

typedef enum {
    IBMI_IR_UOP_NEG = 0,
    IBMI_IR_UOP_POS,
    IBMI_IR_UOP_NOT
} IbmiIrUnaryOp;

typedef enum {
    IBMI_IR_BOP_ADD = 0,
    IBMI_IR_BOP_SUB,
    IBMI_IR_BOP_MUL,
    IBMI_IR_BOP_DIV,
    IBMI_IR_BOP_EQ,
    IBMI_IR_BOP_NE,
    IBMI_IR_BOP_LT,
    IBMI_IR_BOP_LE,
    IBMI_IR_BOP_GT,
    IBMI_IR_BOP_GE,
    IBMI_IR_BOP_AND,
    IBMI_IR_BOP_OR
} IbmiIrBinaryOp;

typedef enum {
    IBMI_IR_BIF_UNKNOWN = 0,
    /* File / status */
    IBMI_IR_BIF_FOUND,
    IBMI_IR_BIF_EOF,
    IBMI_IR_BIF_EQUAL,
    IBMI_IR_BIF_ERROR,
    IBMI_IR_BIF_STATUS,
    IBMI_IR_BIF_OPEN,
    /* Conversion / numeric */
    IBMI_IR_BIF_CHAR,
    IBMI_IR_BIF_INT,
    IBMI_IR_BIF_INTH,
    IBMI_IR_BIF_DEC,
    IBMI_IR_BIF_DECH,
    IBMI_IR_BIF_UNS,
    IBMI_IR_BIF_ABS,
    IBMI_IR_BIF_REM,
    IBMI_IR_BIF_DIV,
    IBMI_IR_BIF_EDITC,
    /* String */
    IBMI_IR_BIF_TRIM,
    IBMI_IR_BIF_TRIMR,
    IBMI_IR_BIF_TRIML,
    IBMI_IR_BIF_LEN,
    IBMI_IR_BIF_SIZE,
    IBMI_IR_BIF_SUBST,
    IBMI_IR_BIF_SCAN,
    IBMI_IR_BIF_SCANR,
    IBMI_IR_BIF_SCANRPL,
    IBMI_IR_BIF_XLATE,
    IBMI_IR_BIF_CHECK,
    IBMI_IR_BIF_CHECKR,
    IBMI_IR_BIF_REPLACE,
    IBMI_IR_BIF_SPLIT,
    IBMI_IR_BIF_LOWER,
    IBMI_IR_BIF_UPPER,
    /* Array / params / pointers */
    IBMI_IR_BIF_ELEM,
    IBMI_IR_BIF_PARMS,
    IBMI_IR_BIF_ADDR,
    IBMI_IR_BIF_LOOKUP,
    /* Date / time / duration */
    IBMI_IR_BIF_DATE,
    IBMI_IR_BIF_TIME,
    IBMI_IR_BIF_TIMESTAMP,
    IBMI_IR_BIF_DAYS,
    IBMI_IR_BIF_MONTHS,
    IBMI_IR_BIF_YEARS,
    IBMI_IR_BIF_DIFF,
    IBMI_IR_BIF_SUBDT,
    /* Bitwise */
    IBMI_IR_BIF_BITAND,
    IBMI_IR_BIF_BITOR,
    IBMI_IR_BIF_BITXOR,
    IBMI_IR_BIF_BITNOT,
    /* String left/right (IBM i 7.5 TR1 / 7.4 TR7) */
    IBMI_IR_BIF_LEFT,
    IBMI_IR_BIF_RIGHT,
    /* Edit word & math (BCBS Step 18) */
    IBMI_IR_BIF_EDITW,
    IBMI_IR_BIF_MIN,
    IBMI_IR_BIF_MAX,
    IBMI_IR_BIF_SQRT
} IbmiIrBifKind;

typedef struct IbmiIrExpr IbmiIrExpr;

struct IbmiIrExpr {
    IbmiIrExprKind kind;
    IbmiIrType type;
    unsigned line;
    const char *file;

    union {
        struct {
            int64_t val;
            uint32_t scale;
            const char *raw_text; /* non-NULL for >18-digit exact decimal literals */
        } int_lit;
        struct {
            const char *data;
            size_t len;
        } str_lit;
        struct {
            int val;
        } bool_lit;
        struct {
            IbmiIrFigKind kind;
            const char *all_str;
        } fig;
        struct {
            char name[IBMI_IR_MAX_NAME];
            char field[IBMI_IR_MAX_NAME];        /* 1st .subfield (ds.subfield) */
            IbmiIrExpr *index;                   /* non-NULL for arr(i) or ds(i).f */
            IbmiIrExpr *field_index;             /* non-NULL for ds.arr(i) */
            char sub_fields[4][IBMI_IR_MAX_NAME];/* 2nd..5th nested .subfield */
            IbmiIrExpr *sub_indices[4];          /* subscripts on 2nd..5th subfields */
            size_t n_sub_fields;
        } var;
        struct {
            int ind_num;                  /* 0=*INLR, 1..99=*IN01..*IN99, -1=dynamic */
            IbmiIrExpr *index;            /* non-NULL for *IN(expr) */
        } ind;
        struct {
            IbmiIrUnaryOp op;
            IbmiIrExpr *operand;
        } unary;
        struct {
            IbmiIrBinaryOp op;
            IbmiIrExpr *lhs;
            IbmiIrExpr *rhs;
        } binary;
        struct {
            IbmiIrBifKind kind;
            char name[32];
            char special_arg[32];         /* e.g. *DAYS, *ISO, file name */
            IbmiIrExpr **args;
            size_t n_args;
        } bif;
        struct {
            char callee[IBMI_IR_MAX_NAME];
            IbmiIrExpr **args;
            size_t n_args;
        } call;
        struct {
            IbmiIrExpr **items;
            size_t n_items;
        } keylist;
    } u;
};

/* =========================================================================
 * IR Statements
 * ========================================================================= */

typedef enum {
    IBMI_IR_STMT_NOP = 0,
    IBMI_IR_STMT_ASSIGN,
    IBMI_IR_STMT_IF,
    IBMI_IR_STMT_SELECT,
    IBMI_IR_STMT_DOW,
    IBMI_IR_STMT_DOU,
    IBMI_IR_STMT_FOR,
    IBMI_IR_STMT_LEAVE,
    IBMI_IR_STMT_ITER,
    IBMI_IR_STMT_EXSR,
    IBMI_IR_STMT_LEAVESR,
    IBMI_IR_STMT_MONITOR,
    IBMI_IR_STMT_CALL,
    IBMI_IR_STMT_DSPLY,
    IBMI_IR_STMT_RETURN,
    IBMI_IR_STMT_CLEAR,
    IBMI_IR_STMT_RESET,
    IBMI_IR_STMT_FILE_IO,
    IBMI_IR_STMT_DTAARA,
    IBMI_IR_STMT_SQL,
    IBMI_IR_STMT_COMMIT,
    IBMI_IR_STMT_ROLBK,
    IBMI_IR_STMT_SND_MSG,
    IBMI_IR_STMT_GOTO,
    IBMI_IR_STMT_LABEL,
    IBMI_IR_STMT_TEST,
    IBMI_IR_STMT_MOVEA
} IbmiIrStmtKind;

typedef enum {
    IBMI_IR_ASSIGN_EQ = 0,
    IBMI_IR_ASSIGN_ADD,
    IBMI_IR_ASSIGN_SUB,
    IBMI_IR_ASSIGN_MUL,
    IBMI_IR_ASSIGN_DIV
} IbmiIrAssignOp;

typedef enum {
    IBMI_IR_IO_OPEN = 0,
    IBMI_IR_IO_CLOSE,
    IBMI_IR_IO_SETLL,
    IBMI_IR_IO_SETGT,
    IBMI_IR_IO_CHAIN,
    IBMI_IR_IO_READ,
    IBMI_IR_IO_READE,
    IBMI_IR_IO_READP,
    IBMI_IR_IO_READPE,
    IBMI_IR_IO_WRITE,
    IBMI_IR_IO_UPDATE,
    IBMI_IR_IO_DELETE,
    IBMI_IR_IO_UNLOCK,
    IBMI_IR_IO_EXFMT,
    IBMI_IR_IO_READC
} IbmiIrFileIoOp;

typedef enum {
    IBMI_IR_SQL_SET_OPTION = 0,
    IBMI_IR_SQL_EXEC_DML,
    IBMI_IR_SQL_SELECT_INTO,
    IBMI_IR_SQL_DECLARE_CURSOR,
    IBMI_IR_SQL_OPEN_CURSOR,
    IBMI_IR_SQL_FETCH_CURSOR,
    IBMI_IR_SQL_CLOSE_CURSOR,
    IBMI_IR_SQL_GET_DIAG,
    IBMI_IR_SQL_EXEC_IMMEDIATE,
    IBMI_IR_SQL_PREPARE
} IbmiIrSqlKind;

typedef struct IbmiIrStmt IbmiIrStmt;

typedef struct {
    IbmiIrStmt **items;
    size_t count;
    size_t cap;
} IbmiIrStmtList;

typedef struct {
    IbmiIrExpr *cond;
    IbmiIrStmtList body;
    unsigned line;
} IbmiIrBranch;

typedef struct {
    int codes[8];
    size_t n_codes; /* 0 = catch-all (*ALL / empty) */
    IbmiIrStmtList body;
    unsigned line;
} IbmiIrOnError;

struct IbmiIrStmt {
    IbmiIrStmtKind kind;
    unsigned line;
    const char *file;

    union {
        struct {
            IbmiIrExpr *lhs;
            IbmiIrAssignOp op;
            IbmiIrExpr *rhs;
            uint8_t half_adjust;    /* EVAL(H) */
            uint8_t right_adjust;   /* EVALR / MOVE */
            uint8_t move_no_pad;    /* fixed MOVE/MOVEL without (P): preserve untouched bytes */
            uint8_t err_ext;        /* (E) */
        } assign;
        struct {
            IbmiIrExpr *cond;
            IbmiIrStmtList then_body;
            IbmiIrBranch *elseifs;
            size_t n_elseifs;
            IbmiIrStmtList else_body;
        } if_s;
        struct {
            IbmiIrBranch *whens;
            size_t n_whens;
            IbmiIrStmtList other_body;
        } select_s;
        struct {
            IbmiIrExpr *cond;
            IbmiIrStmtList body;
        } loop_s;
        struct {
            IbmiIrExpr *var;
            IbmiIrExpr *start;
            IbmiIrExpr *step;       /* NULL -> 1 */
            IbmiIrExpr *end;
            uint8_t is_downto;
            IbmiIrStmtList body;
        } for_s;
        struct {
            char subr_name[IBMI_IR_MAX_NAME];
        } exsr;
        struct {
            IbmiIrStmtList try_body;
            IbmiIrOnError *handlers;
            size_t n_handlers;
        } monitor;
        struct {
            char callee[IBMI_IR_MAX_NAME];
            IbmiIrExpr *pgm_expr;   /* non-NULL for dynamic CALL VARPGM */
            IbmiIrExpr **args;
            size_t n_args;
            uint8_t err_ext;
            uint8_t is_dynamic_pgm; /* explicit fixed-format CALL 'PGM' or CALL VAR */
        } call;
        struct {
            IbmiIrExpr *expr;
            IbmiIrExpr *reply_var;  /* optional */
        } dsply;
        struct {
            IbmiIrExpr *expr;       /* NULL for void return */
        } ret;
        struct {
            char target[IBMI_IR_MAX_NAME];
            IbmiIrExpr *target_expr; /* optional qualified/indexed target */
        } clear_reset;
        struct {
            IbmiIrFileIoOp op;
            char target[IBMI_IR_MAX_NAME]; /* file or record format name */
            IbmiIrExpr *key;               /* key, RRN, keylist, or figurative */
            IbmiIrExpr *ds_target;         /* optional result DS */
            uint8_t err_ext;               /* (E) */
            uint8_t no_lock;               /* (N) */
            uint8_t no_pos;                /* (E)/(N) modifiers */
        } file_io;
        struct {
            int is_out;                    /* 0 = IN, 1 = OUT */
            int lock_flag;                 /* *LOCK */
            char var_name[IBMI_IR_MAX_NAME];
        } dtaara;
        struct {
            IbmiIrSqlKind kind;
            char cursor_name[IBMI_IR_MAX_NAME];
            const char *sql_text;          /* '?' parameterized SQL */
            IbmiIrExpr **in_params;
            IbmiIrExpr **in_inds;          /* optional parallel NULL indicator exprs */
            size_t n_in_params;
            IbmiIrExpr **into_vars;
            IbmiIrExpr **into_inds;        /* optional parallel NULL indicator exprs */
            size_t n_into_vars;
            uint8_t with_hold;             /* DECLARE ... CURSOR WITH HOLD */
        } sql;
        struct {
            uint8_t err_ext;               /* (E) */
        } cmt;
        struct {
            char msg_type[16];             /* *INFO, *DIAG, *ESCAPE, etc. */
            IbmiIrExpr *expr;
        } snd_msg;
        struct {
            char name[IBMI_IR_MAX_NAME];   /* GOTO / TAG label name */
        } lbl;
        struct {
            char test_kind;                /* 'D', 'T', 'Z', or 'N' */
            char fmt[16];                  /* e.g. "*ISO", "*USA", "*HMS", or "" */
            IbmiIrExpr *expr;
            uint8_t err_ext;               /* 1 for TEST(DE)/(TE)/(ZE)/(E) */
        } test_op;
        struct {
            IbmiIrExpr *src;
            IbmiIrExpr *dst;
            uint8_t pad_p;                 /* 1 for MOVEA(P) */
        } movea;
    } u;
};

/* =========================================================================
 * Declarations: Control Options, Files, Data Structures, Variables, Procs
 * ========================================================================= */

typedef struct {
    uint8_t dftactgrp_no;
    uint8_t nomain;
    char actgrp[32];
    char bnddir[64];
    char main_proc[IBMI_IR_MAX_NAME];
    char datedit[16];
    char datfmt[16];
    char option_text[128];
} IbmiIrCtlOpt;

typedef enum {
    IBMI_IR_FILE_DISK = 0,
    IBMI_IR_FILE_WORKSTN,
    IBMI_IR_FILE_PRINTER
} IbmiIrFileKind;

#define IBMI_IR_USAGE_INPUT  0x01u
#define IBMI_IR_USAGE_OUTPUT 0x02u
#define IBMI_IR_USAGE_UPDATE 0x04u
#define IBMI_IR_USAGE_DELETE 0x08u

typedef struct {
    char sfl_fmt[IBMI_IR_MAX_NAME];
    char rrn_var[IBMI_IR_MAX_NAME];
} IbmiIrSfileSpec;

typedef struct {
    char name[IBMI_IR_MAX_NAME];
    char ext_name[IBMI_IR_MAX_NAME]; /* external PF/LF/DSPF field name (before PREFIX) */
    char fmt_name[IBMI_IR_MAX_NAME];
    IbmiIrType type;
    uint32_t byte_offset;   /* exact 0-based DDS record offset (PF/LF) */
    uint32_t byte_len;      /* exact DDS storage byte length (PF/LF) */
    uint8_t dsp_usage;      /* 'I','O','B','H' for DSPF; 0 for PF/LF */
    uint8_t is_key;
    uint16_t key_pos;
} IbmiIrFileField;

typedef struct {
    char name[IBMI_IR_MAX_NAME];
    uint8_t is_sfl;
    uint8_t is_sflctl;
    char sfl_name[IBMI_IR_MAX_NAME];
} IbmiIrFileFormat;

typedef struct {
    char name[IBMI_IR_MAX_NAME];       /* RPG file name */
    char extfile[64];                  /* optional EXTFILE('LIB/FILE') */
    char lib_hint[16];
    char record_fmt[IBMI_IR_MAX_NAME]; /* primary record format name */
    char renamed_fmt[IBMI_IR_MAX_NAME];
    char indds_name[IBMI_IR_MAX_NAME]; /* INDDS(ds) */
    char prefix[32];                   /* PREFIX(pfx[:nbr]) */
    uint8_t prefix_strip;              /* optional :nbr chars stripped before prefix */
    IbmiIrFileKind kind;
    uint32_t usage;
    uint32_t rec_len;                  /* exact DDS record length (PF/LF) */
    uint8_t keyed;
    uint8_t usropn;
    uint8_t commit_ctl;                /* COMMIT keyword on DCL-F */
    uint8_t schema_loaded;
    uint8_t is_logical;
    uint16_t page_cols;                /* PRINTER(132) column width (0 = default/DDS) */
    char oflind[IBMI_IR_MAX_NAME];     /* OFLIND(inof) / OFLIND(*INOF) / OFLIND(*IN99) */
    char physical_file[IBMI_IR_MAX_NAME];
    unsigned line;
    IbmiIrSfileSpec sfiles[IBMI_IR_MAX_SFILES];
    size_t n_sfiles;
    IbmiIrFileFormat *formats;
    size_t n_formats;
    IbmiIrFileField *fields;
    size_t n_fields;
} IbmiIrFile;

#define IBMI_IR_OVERLAY_NEXT UINT32_MAX

typedef struct {
    char name[IBMI_IR_MAX_NAME];
    IbmiIrType type;
    uint32_t dim;           /* 0 = scalar, >0 = array */
    uint32_t pos_start;     /* 1-based POS(n) or 0 */
    uint8_t ind_num;        /* 1..99 when INDDS indicator */
    uint32_t byte_offset;   /* 0-based byte offset in DS buffer */
    uint32_t byte_len;      /* exact IBM i byte length of 1 element */
    uint32_t array_stride;  /* element stride in bytes (equals overlaid array elem len when OVERLAY(arr:pos)) */
    uint8_t has_byte_offset;/* 1 if offset came from DDS / explicit POS / OVERLAY */
    char overlay_target[IBMI_IR_MAX_NAME];
    uint32_t overlay_pos;   /* 0 = start of target, >0 = 1-based offset, UINT32_MAX = *NEXT */
    uint8_t is_ctdata;
    uint8_t is_untyped_default;
    uint16_t perrcd;
    IbmiIrExpr *init_expr;
    unsigned line;
} IbmiIrDsField;

typedef struct {
    char name[IBMI_IR_MAX_NAME];
    char extname[IBMI_IR_MAX_NAME];
    char likeds[IBMI_IR_MAX_NAME];
    char likerec_fmt[IBMI_IR_MAX_NAME];
    char likerec_file[IBMI_IR_MAX_NAME];
    char dtaara[IBMI_IR_MAX_NAME];
    uint8_t is_qualified;
    uint8_t is_template;
    uint8_t is_indds;
    uint8_t is_dtaara;
    uint8_t is_byte_backed;
    uint8_t is_auto_dim;
    uint8_t is_based;
    uint32_t dim;
    uint32_t byte_size;
    unsigned line;
    IbmiIrDsField *fields;
    size_t n_fields;
} IbmiIrDs;

typedef struct {
    char name[IBMI_IR_MAX_NAME];
    IbmiIrType type;
    uint32_t dim;
    uint8_t is_auto_dim;
    uint8_t is_ctdata;
    uint8_t is_untyped_default;
    uint16_t perrcd;
    uint8_t is_const;
    uint8_t is_param;
    int param_idx;          /* >= 0 if dcl-pi param, else -1 */
    uint8_t is_value;
    uint8_t is_nopass;
    uint8_t is_file_field;
    uint8_t is_dtaara;
    uint8_t is_based;
    uint8_t is_ds_alias;    /* unqualified DS subfield or INDDS alias */
    uint8_t indds_pos;      /* 1..99 when mapped to an INDDS indicator */
    char dtaara_name[IBMI_IR_MAX_NAME];
    char parent_ds[IBMI_IR_MAX_NAME];
    IbmiIrExpr *init_expr;
    unsigned line;
} IbmiIrVar;

typedef enum {
    IBMI_IR_EXT_BOUND = 0,  /* default or EXTPROC */
    IBMI_IR_EXT_PGM         /* EXTPGM */
} IbmiIrExtKind;

typedef struct {
    char name[IBMI_IR_MAX_NAME];
    IbmiIrType type;
    uint32_t dim;
    uint8_t is_auto_dim;
    uint8_t is_ctdata;
    uint8_t is_untyped_default;
    uint16_t perrcd;
    uint8_t is_const;
    uint8_t is_value;
    uint8_t is_nopass;
} IbmiIrParam;

typedef struct {
    char name[IBMI_IR_MAX_NAME];
    char ext_name[64];
    char ext_lib[16];
    IbmiIrExtKind ext_kind;
    IbmiIrType ret_type;
    IbmiIrParam *params;
    size_t n_params;
    unsigned line;
} IbmiIrProto;

typedef struct {
    char name[IBMI_IR_MAX_NAME];
    IbmiIrStmtList body;
    unsigned line;
} IbmiIrSubr;

typedef struct {
    char name[IBMI_IR_MAX_NAME];
    uint8_t is_main;
    uint8_t is_export;
    IbmiIrType ret_type;
    IbmiIrVar *vars;        /* includes params (param_idx >= 0) & locals */
    size_t n_vars;
    size_t cap_vars;
    IbmiIrDs *structs;      /* procedure-local data structures */
    size_t n_structs;
    size_t cap_structs;
    IbmiIrSubr *subrs;
    size_t n_subrs;
    size_t cap_subrs;
    IbmiIrStmtList body;
    unsigned line;
} IbmiIrProc;

typedef struct {
    char name[IBMI_IR_MAX_NAME];
    const char *sql_text;
    IbmiIrExpr **params;
    IbmiIrExpr **param_inds;
    size_t n_params;
    uint8_t with_hold;
    unsigned line;
} IbmiIrSqlCursor;

typedef struct {
    char arr_name[IBMI_IR_MAX_NAME]; /* empty if bare "**" */
    const char **lines;
    size_t n_lines;
} IbmiIrCtData;

/* =========================================================================
 * Complete IR Module
 * ========================================================================= */

typedef struct {
    char source_file[256];
    int allow_sql;
    int uses_sql;
    int has_main;
    int allow_unsupported;

    IbmiIrCtlOpt ctl_opt;

    IbmiIrFile files[IBMI_IR_MAX_FILES];
    size_t n_files;

    IbmiIrDs structs[IBMI_IR_MAX_STRUCTS];
    size_t n_structs;

    IbmiIrVar *globals;
    size_t n_globals;
    size_t cap_globals;

    IbmiIrCtData *ctdata;
    size_t n_ctdata;

    IbmiIrProto protos[IBMI_IR_MAX_PROTOS];
    size_t n_protos;

    IbmiIrSubr *main_subrs;
    size_t n_main_subrs;
    size_t cap_main_subrs;

    IbmiIrProc procs[IBMI_IR_MAX_PROCS];
    size_t n_procs;

    IbmiIrSqlCursor cursors[IBMI_IR_MAX_CURSORS];
    size_t n_cursors;

    IbmiIrDiag diags[IBMI_IR_MAX_DIAGS];
    size_t diag_count;
    size_t error_count;

    /* Owned allocation pool for AST nodes, strings, and dynamic arrays. */
    void **arena_ptrs;
    size_t arena_count;
    size_t arena_cap;
} IbmiIrModule;

/* =========================================================================
 * Public Mid-IR, Frontend, and C11 Emitter APIs
 * ========================================================================= */

void ibmi_ir_module_init(IbmiIrModule *m);
void ibmi_ir_module_free(IbmiIrModule *m);

/* Arena helpers owned by IbmiIrModule (freed automatically in module_free). */
void *ibmi_ir_alloc(IbmiIrModule *m, size_t size);
char *ibmi_ir_strdup(IbmiIrModule *m, const char *s);
char *ibmi_ir_strndup(IbmiIrModule *m, const char *s, size_t n);

/* Diagnostic helper; returns -1 for convenience in error returns. */
int ibmi_ir_add_diag(IbmiIrModule *m, const char *msgid, int severity,
                     unsigned line, const char *file, const char *fmt, ...);

/* Type & lookup helpers. */
const char *ibmi_ir_type_kind_name(IbmiIrTypeKind kind);
const char *ibmi_ir_bif_kind_name(IbmiIrBifKind kind);
const char *ibmi_ir_file_io_name(IbmiIrFileIoOp op);
int ibmi_ir_type_is_numeric(const IbmiIrType *t);
int ibmi_ir_type_is_string(const IbmiIrType *t);
size_t ibmi_ir_type_byte_size(const IbmiIrType *t);

/* Compute exact byte offsets, field byte lengths, and total byte_size for a
 * Data Structure (handling DDS offsets, POS(n), OVERLAY(target[:pos|*NEXT]),
 * and sequential layout). Emits RNF3732 (sev 30) and returns -1 on unknown
 * OVERLAY target. */
int ibmi_ir_compute_ds_layout(IbmiIrModule *m, IbmiIrDs *ds,
                              const char *file, unsigned line);

const IbmiIrFile *ibmi_ir_find_file(const IbmiIrModule *m, const char *name);
const IbmiIrFile *ibmi_ir_find_file_by_target(const IbmiIrModule *m,
                                              const char *target,
                                              int *is_fmt_out);
const IbmiIrDs *ibmi_ir_find_ds(const IbmiIrModule *m, const IbmiIrProc *proc,
                                const char *name);
const IbmiIrVar *ibmi_ir_find_var(const IbmiIrModule *m, const IbmiIrProc *proc,
                                  const char *name);
const IbmiIrProto *ibmi_ir_find_proto(const IbmiIrModule *m, const char *name);
const IbmiIrProc *ibmi_ir_find_proc(const IbmiIrModule *m, const char *name);
const IbmiIrSqlCursor *ibmi_ir_find_cursor(const IbmiIrModule *m,
                                           const char *name);

/* Statement list helper. */
int ibmi_ir_stmt_list_push(IbmiIrModule *m, IbmiIrStmtList *list,
                           IbmiIrStmt *stmt);

/* Human-readable IR dumper (used by `ibmic --emit-ir`). */
void ibmi_ir_dump(const IbmiIrModule *m, FILE *out);

/* Stage 1: Parse RPGLE / SQLRPGLE (free + fixed format) into Typed Mid-IR.
 * Returns 0 on success, -1 on diagnostic error (module->diags populated). */
int ibmi_rpg_parse(const char *src_text, const IbmiRpgCompileOpts *opts,
                   IbmiIrModule *out_mod);

/* Stage 3: Emit clean, warning-free C11 with #line directives from Mid-IR.
 * Caller owns *c_out (must free()). Returns 0 on success, -1 on error. */
int ibmi_c_emit_module(const IbmiIrModule *m, char **c_out, size_t *c_len_out,
                       char *err, size_t err_size);

#endif /* IBMI_IR_H */
