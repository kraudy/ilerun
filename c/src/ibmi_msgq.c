/* CPU-agnostic, stateless IBM i Program Message Queue (QMHSNDPM/QMHRMVPM/QMHRCVPM). */
#include "ibmi_msgq.h"
#include "ebcdic_tables.h"

#include <stdio.h>
#include <string.h>

typedef struct {
    const char *name;
    int value;
} MsgEnumEntry;

static const IbmiMsgTypeDesc msg_send_types[] = {
    {"*COMP",   IBMI_MSG_TYPE_COMP,   "01", 0u},
    {"*DIAG",   IBMI_MSG_TYPE_DIAG,   "02", 20u},
    {"*INFO",   IBMI_MSG_TYPE_INFO,   "04", 0u},
    {"*INQ",    IBMI_MSG_TYPE_INQ,    "05", 0u},
    {"*RQS",    IBMI_MSG_TYPE_RQS,    "08", 0u},
    {"*NOTIFY", IBMI_MSG_TYPE_NOTIFY, "14", 30u},
    {"*ESCAPE", IBMI_MSG_TYPE_ESCAPE, "15", 40u},
    {"*STATUS", IBMI_MSG_TYPE_STATUS, "17", 0u}
};

static const MsgEnumEntry msg_rcv_types[] = {
    {"*ANY",    IBMI_MSG_TYPE_ANY},
    {"*FIRST",  IBMI_MSG_TYPE_FIRST},
    {"*LAST",   IBMI_MSG_TYPE_LAST},
    {"*EXCP",   IBMI_MSG_TYPE_EXCP},
    {"*NEXT",   IBMI_MSG_TYPE_NEXT},
    {"*PRV",    IBMI_MSG_TYPE_PRV},
    {"*COMP",   IBMI_MSG_TYPE_COMP},
    {"*DIAG",   IBMI_MSG_TYPE_DIAG},
    {"*INFO",   IBMI_MSG_TYPE_INFO},
    {"*INQ",    IBMI_MSG_TYPE_INQ},
    {"*RQS",    IBMI_MSG_TYPE_RQS},
    {"*NOTIFY", IBMI_MSG_TYPE_NOTIFY},
    {"*ESCAPE", IBMI_MSG_TYPE_ESCAPE},
    {"*STATUS", IBMI_MSG_TYPE_STATUS}
};

static const MsgEnumEntry msg_rmv_scopes[] = {
    {"*ALL",       IBMI_MSG_RMV_ALL},
    {"*NEW",       IBMI_MSG_RMV_NEW},
    {"*OLD",       IBMI_MSG_RMV_OLD},
    {"*BYKEY",     IBMI_MSG_RMV_BYKEY},
    {"*KEEPUNANS", IBMI_MSG_RMV_KEEPUNANS}
};

static const MsgEnumEntry msg_rcv_actions[] = {
    {"*REMOVE", IBMI_MSG_ACT_REMOVE},
    {"*OLD",    IBMI_MSG_ACT_OLD},
    {"*SAME",   IBMI_MSG_ACT_SAME}
};

static const MsgEnumEntry msg_rcv_fmts[] = {
    {"RCVM0100", IBMI_MSG_FMT_RCVM0100},
    {"RCVM0200", IBMI_MSG_FMT_RCVM0200}
};

static int lookup_enum(const MsgEnumEntry *table, size_t n, const char *name)
{
    size_t i;
    if (name == NULL) {
        return 0;
    }
    for (i = 0; i < n; i++) {
        if (strcmp(table[i].name, name) == 0) {
            return table[i].value;
        }
    }
    return 0;
}

static void put_be32(uint8_t *out, uint32_t value)
{
    out[0] = (uint8_t)((value >> 24) & 0xFFu);
    out[1] = (uint8_t)((value >> 16) & 0xFFu);
    out[2] = (uint8_t)((value >> 8) & 0xFFu);
    out[3] = (uint8_t)(value & 0xFFu);
}

static void encode_ebcdic_pad(const char *ascii, uint8_t *dst, size_t len)
{
    size_t i = 0;
    memset(dst, 0x40u, len);
    if (ascii == NULL) {
        return;
    }
    while (i < len && ascii[i] != '\0') {
        unsigned c = (unsigned char)ascii[i];
        uint8_t eb = 0x40u;
        unsigned k;
        for (k = 0; k < 256u; k++) {
            if (ibmi_cp037[k] == c) {
                eb = (uint8_t)k;
                break;
            }
        }
        dst[i++] = eb;
    }
}

void ibmi_msgq_init(IbmiMsgQueue *q)
{
    if (q == NULL) {
        return;
    }
    memset(q, 0, sizeof(*q));
    q->next_key = 1u;
}

const IbmiMsgTypeDesc *ibmi_msgq_find_send_type(const char *name)
{
    size_t i;
    if (name == NULL) {
        return NULL;
    }
    for (i = 0; i < sizeof(msg_send_types) / sizeof(msg_send_types[0]); i++) {
        if (strcmp(msg_send_types[i].name, name) == 0) {
            return &msg_send_types[i];
        }
    }
    return NULL;
}

IbmiMsgType ibmi_msgq_parse_rcv_type(const char *name)
{
    return (IbmiMsgType)lookup_enum(
        msg_rcv_types, sizeof(msg_rcv_types) / sizeof(msg_rcv_types[0]), name);
}

IbmiMsgRmvScope ibmi_msgq_parse_rmv_scope(const char *name)
{
    return (IbmiMsgRmvScope)lookup_enum(
        msg_rmv_scopes, sizeof(msg_rmv_scopes) / sizeof(msg_rmv_scopes[0]),
        name);
}

IbmiMsgRcvAction ibmi_msgq_parse_rcv_action(const char *name)
{
    return (IbmiMsgRcvAction)lookup_enum(
        msg_rcv_actions, sizeof(msg_rcv_actions) / sizeof(msg_rcv_actions[0]),
        name);
}

IbmiMsgRcvFmt ibmi_msgq_parse_rcv_fmt(const char *name)
{
    return (IbmiMsgRcvFmt)lookup_enum(
        msg_rcv_fmts, sizeof(msg_rcv_fmts) / sizeof(msg_rcv_fmts[0]), name);
}

int ibmi_msgq_send(IbmiMsgQueue *q, const char *msg_id,
                   const char *msg_file, const char *msg_lib,
                   const char *msg_type, const char *call_stack,
                   int32_t stack_cnt, const uint8_t *data, uint32_t data_len,
                   uint32_t *key_out)
{
    IbmiMsg *slot = NULL;
    size_t i;

    if (q == NULL || ibmi_msgq_find_send_type(msg_type) == NULL) {
        return -1;
    }
    if (q->next_key == 0u) {
        q->next_key = 1u;
    }
    for (i = 0; i < q->count; i++) {
        if (!q->entries[i].active) {
            slot = &q->entries[i];
            break;
        }
    }
    if (slot == NULL) {
        if (q->count < IBMI_MSGQ_MAX_MSGS) {
            slot = &q->entries[q->count++];
        } else {
            memmove(&q->entries[0], &q->entries[1],
                    (IBMI_MSGQ_MAX_MSGS - 1u) * sizeof(q->entries[0]));
            slot = &q->entries[IBMI_MSGQ_MAX_MSGS - 1u];
        }
    }
    memset(slot, 0, sizeof(*slot));
    slot->key = q->next_key++;
    snprintf(slot->msg_id, sizeof(slot->msg_id), "%s",
             msg_id != NULL ? msg_id : "");
    snprintf(slot->msg_file, sizeof(slot->msg_file), "%s",
             msg_file != NULL ? msg_file : "");
    snprintf(slot->msg_lib, sizeof(slot->msg_lib), "%s",
             msg_lib != NULL ? msg_lib : "");
    snprintf(slot->msg_type, sizeof(slot->msg_type), "%s", msg_type);
    snprintf(slot->call_stack, sizeof(slot->call_stack), "%s",
             call_stack != NULL ? call_stack : "");
    slot->stack_cnt = stack_cnt;
    slot->data_len = data_len <= sizeof(slot->data)
        ? data_len : (uint32_t)sizeof(slot->data);
    if (slot->data_len > 0u && data != NULL) {
        memcpy(slot->data, data, slot->data_len);
    }
    slot->active = 1u;
    slot->old = 0u;
    if (key_out != NULL) {
        *key_out = slot->key;
    }
    return 0;
}

int ibmi_msgq_remove(IbmiMsgQueue *q, IbmiMsgRmvScope scope,
                     uint32_t target_key)
{
    size_t i;
    if (scope == IBMI_MSG_RMV_NONE) {
        return -1;
    }
    if (q == NULL) {
        return 0;
    }
    for (i = 0; i < q->count; i++) {
        IbmiMsg *m = &q->entries[i];
        int drop = 0;
        if (!m->active) {
            continue;
        }
        switch (scope) {
        case IBMI_MSG_RMV_ALL:       drop = 1; break;
        case IBMI_MSG_RMV_NEW:       drop = !m->old; break;
        case IBMI_MSG_RMV_OLD:       drop = m->old != 0u; break;
        case IBMI_MSG_RMV_BYKEY:     drop = (m->key == target_key); break;
        case IBMI_MSG_RMV_KEEPUNANS: drop = (strcmp(m->msg_type, "*INQ") != 0); break;
        default:                     break;
        }
        if (drop) {
            m->active = 0u;
        }
    }
    return 0;
}

int ibmi_msgq_receive(IbmiMsgQueue *q, IbmiMsgRcvFmt fmt, IbmiMsgType rcv_type,
                      uint32_t req_key, IbmiMsgRcvAction rcv_act,
                      uint8_t *out_buf, uint32_t out_len, int *found_out)
{
    IbmiMsg *found = NULL;

    if (fmt == IBMI_MSG_FMT_NONE || rcv_type == IBMI_MSG_TYPE_NONE
            || rcv_act == IBMI_MSG_ACT_NONE || out_buf == NULL
            || out_len < 8u || out_len > 512u) {
        return -1;
    }
    if (q != NULL) {
        size_t i;
        int want_max = (rcv_type == IBMI_MSG_TYPE_LAST
                        || rcv_type == IBMI_MSG_TYPE_PRV);
        for (i = 0; i < q->count; i++) {
            IbmiMsg *m = &q->entries[i];
            const IbmiMsgTypeDesc *mtd;
            int match = 0;
            if (!m->active) {
                continue;
            }
            mtd = ibmi_msgq_find_send_type(m->msg_type);
            switch (rcv_type) {
            case IBMI_MSG_TYPE_ANY:
            case IBMI_MSG_TYPE_FIRST:
            case IBMI_MSG_TYPE_LAST:
                match = 1;
                break;
            case IBMI_MSG_TYPE_EXCP:
                match = (mtd != NULL && (mtd->kind == IBMI_MSG_TYPE_ESCAPE
                                         || mtd->kind == IBMI_MSG_TYPE_NOTIFY));
                break;
            case IBMI_MSG_TYPE_NEXT:
                match = (m->key > req_key);
                break;
            case IBMI_MSG_TYPE_PRV:
                match = (m->key < req_key);
                break;
            default:
                match = (mtd != NULL && mtd->kind == rcv_type);
                break;
            }
            if (match && (found == NULL
                    || (want_max ? (m->key > found->key)
                                 : (m->key < found->key)))) {
                found = m;
            }
        }
    }

    memset(out_buf, 0, out_len);
    if (found == NULL) {
        put_be32(out_buf + 0u, 8u);
        put_be32(out_buf + 4u, 0u);
        if (found_out != NULL) {
            *found_out = 0;
        }
        return 0;
    }
    {
        const IbmiMsgTypeDesc *td = ibmi_msgq_find_send_type(found->msg_type);
        uint32_t hdr_len = (fmt == IBMI_MSG_FMT_RCVM0200) ? 176u : 48u;
        uint32_t total_avail = hdr_len + found->data_len;
        uint32_t bytes_ret = total_avail < out_len ? total_avail : out_len;
        uint32_t data_ret = (out_len > hdr_len)
                            ? ((out_len - hdr_len) < found->data_len
                               ? (out_len - hdr_len) : found->data_len)
                            : 0u;
        uint8_t tmp[512];
        memset(tmp, 0, sizeof(tmp));
        put_be32(tmp + 0u, bytes_ret);
        put_be32(tmp + 4u, total_avail);
        put_be32(tmp + 8u, td != NULL ? td->severity : 0u);
        encode_ebcdic_pad(found->msg_id, tmp + 12u, 7u);
        encode_ebcdic_pad(td != NULL ? td->rcvm_code : "04", tmp + 19u, 2u);
        put_be32(tmp + 21u, found->key);
        if (fmt == IBMI_MSG_FMT_RCVM0100) {
            put_be32(tmp + 40u, data_ret);
            put_be32(tmp + 44u, found->data_len);
        } else {
            encode_ebcdic_pad(found->msg_file, tmp + 25u, 10u);
            encode_ebcdic_pad(found->msg_lib, tmp + 45u, 10u);
            put_be32(tmp + 152u, data_ret);
            put_be32(tmp + 156u, found->data_len);
        }
        if (data_ret > 0u) {
            memcpy(tmp + hdr_len, found->data, data_ret);
        }
        memcpy(out_buf, tmp, bytes_ret);
        switch (rcv_act) {
        case IBMI_MSG_ACT_REMOVE: found->active = 0u; break;
        case IBMI_MSG_ACT_OLD:    found->old = 1u; break;
        case IBMI_MSG_ACT_SAME:   break;
        default:                  break;
        }
    }
    if (found_out != NULL) {
        *found_out = 1;
    }
    return 0;
}
