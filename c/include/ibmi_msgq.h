/* CPU-agnostic, stateless IBM i Program Message Queue (QMHSNDPM/QMHRMVPM/QMHRCVPM).
 *
 * All state lives inside caller-owned IbmiMsgQueue (zero global state, zero
 * hot-path heap allocations).  Driven by enums and static descriptor tables.
 */
#ifndef IBMI_MSGQ_H
#define IBMI_MSGQ_H

#include <stddef.h>
#include <stdint.h>

#define IBMI_MSGQ_MAX_MSGS 32u

typedef enum {
    IBMI_MSG_TYPE_NONE = 0,
    IBMI_MSG_TYPE_COMP,
    IBMI_MSG_TYPE_DIAG,
    IBMI_MSG_TYPE_INFO,
    IBMI_MSG_TYPE_INQ,
    IBMI_MSG_TYPE_RQS,
    IBMI_MSG_TYPE_NOTIFY,
    IBMI_MSG_TYPE_ESCAPE,
    IBMI_MSG_TYPE_STATUS,
    IBMI_MSG_TYPE_ANY,
    IBMI_MSG_TYPE_FIRST,
    IBMI_MSG_TYPE_LAST,
    IBMI_MSG_TYPE_EXCP,
    IBMI_MSG_TYPE_NEXT,
    IBMI_MSG_TYPE_PRV
} IbmiMsgType;

typedef enum {
    IBMI_MSG_RMV_NONE = 0,
    IBMI_MSG_RMV_ALL,
    IBMI_MSG_RMV_NEW,
    IBMI_MSG_RMV_OLD,
    IBMI_MSG_RMV_BYKEY,
    IBMI_MSG_RMV_KEEPUNANS
} IbmiMsgRmvScope;

typedef enum {
    IBMI_MSG_ACT_NONE = 0,
    IBMI_MSG_ACT_REMOVE,
    IBMI_MSG_ACT_OLD,
    IBMI_MSG_ACT_SAME
} IbmiMsgRcvAction;

typedef enum {
    IBMI_MSG_FMT_NONE = 0,
    IBMI_MSG_FMT_RCVM0100,
    IBMI_MSG_FMT_RCVM0200
} IbmiMsgRcvFmt;

typedef struct {
    const char *name;
    IbmiMsgType kind;
    const char *rcvm_code;
    uint32_t severity;
} IbmiMsgTypeDesc;

typedef struct {
    uint32_t key;
    char msg_id[8];
    char msg_file[11];
    char msg_lib[11];
    char msg_type[11];
    char call_stack[11];
    int32_t stack_cnt;
    uint8_t data[256];
    uint32_t data_len;
    uint8_t active;
    uint8_t old;
} IbmiMsg;

typedef struct {
    IbmiMsg entries[IBMI_MSGQ_MAX_MSGS];
    size_t count;
    uint32_t next_key;
} IbmiMsgQueue;

void ibmi_msgq_init(IbmiMsgQueue *q);

const IbmiMsgTypeDesc *ibmi_msgq_find_send_type(const char *name);
IbmiMsgType ibmi_msgq_parse_rcv_type(const char *name);
IbmiMsgRmvScope ibmi_msgq_parse_rmv_scope(const char *name);
IbmiMsgRcvAction ibmi_msgq_parse_rcv_action(const char *name);
IbmiMsgRcvFmt ibmi_msgq_parse_rcv_fmt(const char *name);

/* QMHSNDPM core: enqueue a message into q and write assigned key to key_out.
 * Returns 0 on success, -1 on unsupported msg_type or NULL q. */
int ibmi_msgq_send(IbmiMsgQueue *q, const char *msg_id,
                   const char *msg_file, const char *msg_lib,
                   const char *msg_type, const char *call_stack,
                   int32_t stack_cnt, const uint8_t *data, uint32_t data_len,
                   uint32_t *key_out);

/* QMHRMVPM core: deactivate messages matching scope/target_key.
 * Returns 0 on success, -1 on invalid scope. */
int ibmi_msgq_remove(IbmiMsgQueue *q, IbmiMsgRmvScope scope,
                     uint32_t target_key);

/* QMHRCVPM core: find message matching rcv_type/req_key, format RCVM0100 or
 * RCVM0200 into out_buf[0..out_len-1] (out_len must be 8..512), and apply
 * rcv_act.  Returns 0 on success (found or empty header), -1 on invalid args. */
int ibmi_msgq_receive(IbmiMsgQueue *q, IbmiMsgRcvFmt fmt, IbmiMsgType rcv_type,
                      uint32_t req_key, IbmiMsgRcvAction rcv_act,
                      uint8_t *out_buf, uint32_t out_len, int *found_out);

#endif /* IBMI_MSGQ_H */
