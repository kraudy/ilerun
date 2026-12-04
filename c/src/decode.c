/* C11 port of ppc_as.decode_word (ppc_as.py:63-491, main 320edfa).
 *
 * The Python code is the frozen reference.  The branch order below follows
 * it exactly, including the quirks that matter for byte-identical text:
 *
 *   - op 31's TX-form test ((word >> 1) & 63) == 36 runs before mfspr,
 *     the indexed forms and the later dtcs/tcheck tests, so words with
 *     XO 100/548 are txer or unknown, never check/tcheck;
 *   - op 63's low two bits all have a meaning (0 std, 1 stdu, 2 stq,
 *     3 stmd), so its ".long" branch is unreachable;
 *   - "and" with rS == rB is printed as "mr", like "or";
 *   - "clr" is the sh=0,mb=0,me=31 rlwinm form.
 */
#include "ppc_decode.h"

#include <stdio.h>
#include <string.h>

static int32_t sext32(uint32_t value, unsigned bits)
{
    uint32_t sign = 1u << (bits - 1);
    int64_t v = value;

    if (v & sign) {
        v -= (int64_t)sign << 1;
    }
    return (int32_t)v;
}

static int64_t sext64(uint32_t value, unsigned bits)
{
    uint32_t sign = 1u << (bits - 1);
    int64_t v = value;

    if (v & sign) {
        v -= (int64_t)sign << 1;
    }
    return v;
}

/* Python formats a negative target as 0x-<magnitude> (f"0x{v:x}") and a
 * positive target above UINT64_MAX as 0x1<16 hex digits>. */
static void format_target(char *buf, size_t size, uint64_t magnitude,
                          bool negative, bool high)
{
    if (negative) {
        snprintf(buf, size, "0x-%llx", (unsigned long long)magnitude);
    } else if (high) {
        snprintf(buf, size, "0x1%016llx", (unsigned long long)magnitude);
    } else {
        snprintf(buf, size, "0x%llx", (unsigned long long)magnitude);
    }
}

/* Set a branch target exactly as Python's unbounded addr+displacement.
 * All arithmetic that can wrap is unsigned; the only signed value is the
 * decoder's already sign-extended 16/26-bit displacement. */
static void set_target(PpcInsn *out, uint64_t addr, int64_t displacement,
                       bool absolute)
{
    out->has_target = true;
    if (absolute) {
        if (displacement < 0) {
            out->target = (uint64_t)(-(displacement + 1)) + 1ull;
            out->target_negative = true;
        } else {
            out->target = (uint64_t)displacement;
        }
        return;
    }
    if (displacement >= 0) {
        uint64_t d = (uint64_t)displacement;
        out->target = addr + d;
        out->target_high = out->target < addr;   /* carried past 64 bits */
        return;
    }
    {
        uint64_t d = (uint64_t)(-(displacement + 1)) + 1ull;
        if (addr >= d) {
            out->target = addr - d;
        } else {
            out->target = d - addr;
            out->target_negative = true;
        }
    }
}

static uint32_t regbit(unsigned reg)
{
    return 1u << reg;
}

/* Bits reg..31 (the lmd/stmd register list).  reg is 0..31. */
static uint32_t regrange(unsigned reg)
{
    if (reg == 0) {
        return 0xffffffffu;
    }
    return 0xffffffffu << reg;
}

static void unknown_word(PpcInsn *out, bool want_text)
{
    out->mnemonic = "unknown";
    if (want_text) {
        snprintf(out->text, sizeof out->text,
                 ".long 0x%08x", (unsigned)out->word);
    }
}

static void decode_word_inner(uint64_t addr, uint32_t word, PpcInsn *out,
                              bool want_text)
{
    const unsigned op = (word >> 26) & 0x3fu;
    const unsigned rt = (word >> 21) & 0x1fu;
    const unsigned ra = (word >> 16) & 0x1fu;
    const unsigned rb = (word >> 11) & 0x1fu;
    const unsigned xo = (word >> 1) & 0x3ffu;
    const unsigned rc = word & 1u;
    const int32_t ds = sext32(word & 0xfffcu, 16);
    const int32_t simm = sext32(word & 0xffffu, 16);
    const unsigned uimm = word & 0xffffu;
    const int32_t dq = sext32(word & 0xfff0u, 16);

    memset(out, 0, offsetof(PpcInsn, text));
    out->text[0] = '\0';
    out->addr = addr;
    out->word = word;
    out->op = op;

    /* Integer D-form / immediate. */
    if (op == 2) {
        out->mnemonic = "tdi";
        out->reads = regbit(ra);
        if (want_text) snprintf(out->text, sizeof out->text,
                 "tdi %u,r%u,%d", rt, ra, (int)simm);
        return;
    }
    if (op == 7) {
        out->mnemonic = "mulli";
        out->reads = regbit(ra);
        out->writes = regbit(rt);
        if (want_text) snprintf(out->text, sizeof out->text,
                 "mulli r%u,r%u,%d", rt, ra, (int)simm);
        return;
    }
    if (op == 14) {
        if (ra == 0) {
            out->mnemonic = "li";
            out->writes = regbit(rt);
            if (want_text) snprintf(out->text, sizeof out->text, "li r%u,%d", rt, (int)simm);
        } else {
            out->mnemonic = "addi";
            out->reads = regbit(ra);
            out->writes = regbit(rt);
            if (want_text) snprintf(out->text, sizeof out->text,
                     "addi r%u,r%u,%d", rt, ra, (int)simm);
        }
        return;
    }
    if (op == 15) {
        if (ra == 0) {
            out->mnemonic = "lis";
            out->writes = regbit(rt);
            if (want_text) snprintf(out->text, sizeof out->text, "lis r%u,%d", rt, (int)simm);
        } else {
            out->mnemonic = "addis";
            out->reads = regbit(ra);
            out->writes = regbit(rt);
            if (want_text) snprintf(out->text, sizeof out->text,
                     "addis r%u,r%u,%d", rt, ra, (int)simm);
        }
        return;
    }
    if (op == 12) {
        out->mnemonic = "addic";
        out->reads = regbit(ra);
        out->writes = regbit(rt);
        if (want_text) snprintf(out->text, sizeof out->text,
                 "addic r%u,r%u,%d", rt, ra, (int)simm);
        return;
    }
    if (op == 13) {
        out->mnemonic = "addic.";
        out->reads = regbit(ra);
        out->writes = regbit(rt);
        if (want_text) snprintf(out->text, sizeof out->text,
                 "addic. r%u,r%u,%d", rt, ra, (int)simm);
        return;
    }
    if (op == 24) {
        if (rt == 0 && ra == 0 && uimm == 0) {
            out->mnemonic = "nop";
            if (want_text) snprintf(out->text, sizeof out->text, "nop");
        } else {
            out->mnemonic = "ori";
            out->reads = regbit(rt);
            out->writes = regbit(ra);
            if (want_text) snprintf(out->text, sizeof out->text,
                     "ori r%u,r%u,%u", ra, rt, uimm);
        }
        return;
    }
    if (op == 25) {
        out->mnemonic = "oris";
        out->reads = regbit(rt);
        out->writes = regbit(ra);
        if (want_text) snprintf(out->text, sizeof out->text,
                 "oris r%u,r%u,%u", ra, rt, uimm);
        return;
    }
    if (op == 26) {
        out->mnemonic = "xori";
        out->reads = regbit(rt);
        out->writes = regbit(ra);
        if (want_text) snprintf(out->text, sizeof out->text,
                 "xori r%u,r%u,%u", ra, rt, uimm);
        return;
    }
    if (op == 27) {
        out->mnemonic = "xoris";
        out->reads = regbit(rt);
        out->writes = regbit(ra);
        if (want_text) snprintf(out->text, sizeof out->text,
                 "xoris r%u,r%u,%u", ra, rt, uimm);
        return;
    }
    if (op == 28) {
        out->mnemonic = "andi.";
        out->reads = regbit(rt);
        out->writes = regbit(ra);
        if (want_text) snprintf(out->text, sizeof out->text,
                 "andi. r%u,r%u,%u", ra, rt, uimm);
        return;
    }
    if (op == 29) {
        out->mnemonic = "andis.";
        out->reads = regbit(rt);
        out->writes = regbit(ra);
        if (want_text) snprintf(out->text, sizeof out->text,
                 "andis. r%u,r%u,%u", ra, rt, uimm);
        return;
    }

    /* Loads and stores. */
    if (op == 32) {
        out->mnemonic = "lwz";
        out->reads = regbit(ra);
        out->writes = regbit(rt);
        if (want_text) snprintf(out->text, sizeof out->text,
                 "lwz r%u,%d(r%u)", rt, (int)simm, ra);
        return;
    }
    if (op == 33) {
        out->mnemonic = "lwzu";
        out->reads = regbit(ra);
        out->writes = regbit(rt) | regbit(ra);
        if (want_text) snprintf(out->text, sizeof out->text,
                 "lwzu r%u,%d(r%u)", rt, (int)simm, ra);
        return;
    }
    if (op == 34) {
        out->mnemonic = "lbz";
        out->reads = regbit(ra);
        out->writes = regbit(rt);
        if (want_text) snprintf(out->text, sizeof out->text,
                 "lbz r%u,%d(r%u)", rt, (int)simm, ra);
        return;
    }
    if (op == 35) {
        out->mnemonic = "lbzu";
        out->reads = regbit(ra);
        out->writes = regbit(rt) | regbit(ra);
        if (want_text) snprintf(out->text, sizeof out->text,
                 "lbzu r%u,%d(r%u)", rt, (int)simm, ra);
        return;
    }
    if (op == 36) {
        out->mnemonic = "stw";
        out->reads = regbit(rt) | regbit(ra);
        if (want_text) snprintf(out->text, sizeof out->text,
                 "stw r%u,%d(r%u)", rt, (int)simm, ra);
        return;
    }
    if (op == 37) {
        out->mnemonic = "stwu";
        out->reads = regbit(rt) | regbit(ra);
        out->writes = regbit(ra);
        if (want_text) snprintf(out->text, sizeof out->text,
                 "stwu r%u,%d(r%u)", rt, (int)simm, ra);
        return;
    }
    if (op == 38) {
        out->mnemonic = "stb";
        out->reads = regbit(rt) | regbit(ra);
        if (want_text) snprintf(out->text, sizeof out->text,
                 "stb r%u,%d(r%u)", rt, (int)simm, ra);
        return;
    }
    if (op == 39) {
        out->mnemonic = "stbu";
        out->reads = regbit(rt) | regbit(ra);
        out->writes = regbit(ra);
        if (want_text) snprintf(out->text, sizeof out->text,
                 "stbu r%u,%d(r%u)", rt, (int)simm, ra);
        return;
    }
    if (op == 40) {
        out->mnemonic = "lhz";
        out->reads = regbit(ra);
        out->writes = regbit(rt);
        if (want_text) snprintf(out->text, sizeof out->text,
                 "lhz r%u,%d(r%u)", rt, (int)simm, ra);
        return;
    }
    if (op == 41) {
        out->mnemonic = "lhzu";
        out->reads = regbit(ra);
        out->writes = regbit(rt) | regbit(ra);
        if (want_text) snprintf(out->text, sizeof out->text,
                 "lhzu r%u,%d(r%u)", rt, (int)simm, ra);
        return;
    }
    if (op == 42) {
        out->mnemonic = "lha";
        out->reads = regbit(ra);
        out->writes = regbit(rt);
        if (want_text) snprintf(out->text, sizeof out->text,
                 "lha r%u,%d(r%u)", rt, (int)simm, ra);
        return;
    }
    if (op == 43) {
        out->mnemonic = "lhau";
        out->reads = regbit(ra);
        out->writes = regbit(rt) | regbit(ra);
        if (want_text) snprintf(out->text, sizeof out->text,
                 "lhau r%u,%d(r%u)", rt, (int)simm, ra);
        return;
    }
    if (op == 44) {
        out->mnemonic = "sth";
        out->reads = regbit(rt) | regbit(ra);
        if (want_text) snprintf(out->text, sizeof out->text,
                 "sth r%u,%d(r%u)", rt, (int)simm, ra);
        return;
    }
    if (op == 45) {
        out->mnemonic = "sthu";
        out->reads = regbit(rt) | regbit(ra);
        out->writes = regbit(ra);
        if (want_text) snprintf(out->text, sizeof out->text,
                 "sthu r%u,%d(r%u)", rt, (int)simm, ra);
        return;
    }

    if (op == 56) {
        out->mnemonic = "lq";
        out->reads = regbit(ra);
        out->writes = regbit(rt) | regbit((rt + 1) & 31);
        if (want_text) snprintf(out->text, sizeof out->text,
                 "lq r%u,%d(r%u)", rt, (int)dq, ra);
        return;
    }
    if (op == 57 && (word & 1u)) {
        const unsigned ept = (word >> 2) & 3u;
        out->mnemonic = "ltptr";
        out->reads = regbit(ra);
        out->writes = regbit(rt);
        if (want_text) snprintf(out->text, sizeof out->text,
                 "ltptr r%u,%d(r%u),%u", rt, (int)dq, ra, ept);
        return;
    }
    if (op == 58) {
        const unsigned low2 = word & 3u;
        if (low2 == 0) {
            out->mnemonic = "ld";
            out->reads = regbit(ra);
            out->writes = regbit(rt);
            if (want_text) snprintf(out->text, sizeof out->text,
                     "ld r%u,%d(r%u)", rt, (int)ds, ra);
            return;
        }
        if (low2 == 1) {
            out->mnemonic = "ldu";
            out->reads = regbit(ra);
            out->writes = regbit(rt) | regbit(ra);
            if (want_text) snprintf(out->text, sizeof out->text,
                     "ldu r%u,%d(r%u)", rt, (int)ds, ra);
            return;
        }
        if (low2 == 2) {
            out->mnemonic = "lwa";
            out->reads = regbit(ra);
            out->writes = regbit(rt);
            if (want_text) snprintf(out->text, sizeof out->text,
                     "lwa r%u,%d(r%u)", rt, (int)ds, ra);
            return;
        }
        if (low2 == 3) {
            out->mnemonic = "lmd";
            out->reads = regbit(ra);
            out->writes = regrange(rt);
            if (want_text) snprintf(out->text, sizeof out->text,
                     "lmd r%u,%d(r%u)", rt, (int)ds, ra);
            return;
        }
        unknown_word(out, want_text);
        return;
    }
    if (op == 62) {
        const unsigned low2 = word & 3u;
        if (low2 == 0) {
            out->mnemonic = "std";
            out->reads = regbit(rt) | regbit(ra);
            if (want_text) snprintf(out->text, sizeof out->text,
                     "std r%u,%d(r%u)", rt, (int)ds, ra);
            return;
        }
        if (low2 == 1) {
            out->mnemonic = "stdu";
            out->reads = regbit(rt) | regbit(ra);
            out->writes = regbit(ra);
            if (want_text) snprintf(out->text, sizeof out->text,
                     "stdu r%u,%d(r%u)", rt, (int)ds, ra);
            return;
        }
        if (low2 == 2) {
            out->mnemonic = "stq";
            out->reads = regbit(rt) | regbit((rt + 1) & 31) | regbit(ra);
            if (want_text) snprintf(out->text, sizeof out->text,
                     "stq r%u,%d(r%u)", rt, (int)ds, ra);
            return;
        }
        /* low2 == 3 */
        out->mnemonic = "stmd";
        out->reads = regrange(rt) | regbit(ra);
        if (want_text) snprintf(out->text, sizeof out->text,
                 "stmd r%u,%d(r%u)", rt, (int)ds, ra);
        return;
    }

    /* Compare immediate. */
    if (op == 10) {
        const unsigned crfd = (word >> 23) & 7u;
        out->mnemonic = "cmplwi";
        out->reads = regbit(ra);
        if (want_text) snprintf(out->text, sizeof out->text,
                 "cmplwi cr%u,r%u,%u", crfd, ra, uimm);
        return;
    }
    if (op == 11) {
        const unsigned crfd = (word >> 23) & 7u;
        out->mnemonic = "cmpwi";
        out->reads = regbit(ra);
        if (want_text) snprintf(out->text, sizeof out->text,
                 "cmpwi cr%u,r%u,%d", crfd, ra, (int)simm);
        return;
    }

    /* Rotates. */
    if (op == 20) {
        const unsigned sh = (word >> 11) & 31u;
        const unsigned mb = (word >> 6) & 31u;
        const unsigned me = (word >> 1) & 31u;
        out->mnemonic = "rlwimi";
        out->reads = regbit(rt) | regbit(ra);
        out->writes = regbit(ra);
        if (want_text) snprintf(out->text, sizeof out->text,
                 "rlwimi r%u,r%u,%u,%u,%u", ra, rt, sh, mb, me);
        return;
    }
    if (op == 21) {
        const unsigned sh = (word >> 11) & 31u;
        const unsigned mb = (word >> 6) & 31u;
        const unsigned me = (word >> 1) & 31u;
        if (sh == 0 && mb == 0 && me == 31) {
            out->mnemonic = "clr";
            out->reads = regbit(rt);
            out->writes = regbit(ra);
            if (want_text) snprintf(out->text, sizeof out->text, "clr r%u,r%u", ra, rt);
        } else {
            out->mnemonic = "rlwinm";
            out->reads = regbit(rt);
            out->writes = regbit(ra);
            if (want_text) snprintf(out->text, sizeof out->text,
                     "rlwinm r%u,r%u,%u,%u,%u", ra, rt, sh, mb, me);
        }
        return;
    }

    /* PowerPC-AS MDS selects (MDS XO 12..15). */
    if (op == 30 && ((word >> 1) & 31u) >= 12u && ((word >> 1) & 31u) <= 15u) {
        const unsigned mds = (word >> 1) & 31u;
        const unsigned xbi = (word >> 7) & 15u;
        const char *name = mds == 12 ? "selii"
                         : mds == 13 ? "selir"
                         : mds == 14 ? "selri" : "selrr";
        const int simm_rt = (int)sext32(rt, 5);
        const int simm_rb = (int)sext32(rb, 5);
        out->mnemonic = name;
        if (mds == 12) {
            out->reads = 0;
            if (want_text) snprintf(out->text, sizeof out->text,
                     "%s r%u,%d,%d,xer%u", name, ra, simm_rt, simm_rb,
                     32u + xbi);
        } else if (mds == 13) {
            out->reads = regbit(rb);
            if (want_text) snprintf(out->text, sizeof out->text,
                     "%s r%u,%d,r%u,xer%u", name, ra, simm_rt, rb,
                     32u + xbi);
        } else if (mds == 14) {
            out->reads = regbit(rt);
            if (want_text) snprintf(out->text, sizeof out->text,
                     "%s r%u,r%u,%d,xer%u", name, ra, rt, simm_rb,
                     32u + xbi);
        } else {
            out->reads = regbit(rt) | regbit(rb);
            if (want_text) snprintf(out->text, sizeof out->text,
                     "%s r%u,r%u,r%u,xer%u", name, ra, rt, rb,
                     32u + xbi);
        }
        out->writes = regbit(ra);
        return;
    }

    /* 64-bit rotates / sldi. */
    if (op == 30) {
        const unsigned sh = (((word >> 1) & 1u) << 5) | ((word >> 11) & 31u);
        const unsigned mb = (((word >> 5) & 1u) << 5) | ((word >> 6) & 31u);
        const unsigned xop = (word >> 2) & 7u;
        if (xop == 1 && mb == 63u - sh) {
            out->mnemonic = "sldi";
            out->reads = regbit(rt);
            out->writes = regbit(ra);
            if (want_text) snprintf(out->text, sizeof out->text,
                     "sldi r%u,r%u,%u", ra, rt, sh);
            return;
        }
        if (xop == 0) {
            out->mnemonic = "rldicl";
            out->reads = regbit(rt);
            out->writes = regbit(ra);
            if (want_text) snprintf(out->text, sizeof out->text,
                     "rldicl r%u,r%u,%u,%u", ra, rt, sh, mb);
            return;
        }
        if (xop == 1) {
            out->mnemonic = "rldicr";
            out->reads = regbit(rt);
            out->writes = regbit(ra);
            if (want_text) snprintf(out->text, sizeof out->text,
                     "rldicr r%u,r%u,%u,%u", ra, rt, sh, mb);
            return;
        }
        if (xop == 3) {
            out->mnemonic = "rldimi";
            out->reads = regbit(rt) | regbit(ra);
            out->writes = regbit(ra);
            if (want_text) snprintf(out->text, sizeof out->text,
                     "rldimi r%u,r%u,%u,%u", ra, rt, sh, mb);
            return;
        }
        if (xop == 2) {
            out->mnemonic = "rldic";
            out->reads = regbit(rt);
            out->writes = regbit(ra);
            if (want_text) snprintf(out->text, sizeof out->text,
                     "rldic r%u,r%u,%u,%u", ra, rt, sh, mb);
            return;
        }
        unknown_word(out, want_text);
        return;
    }

    /* Branches. */
    if (op == 16) {
        const unsigned bo = (word >> 21) & 31u;
        const unsigned bi = (word >> 16) & 31u;
        const int64_t bd = sext64(word & 0xfffcu, 16);
        const unsigned aa = (word >> 1) & 1u;
        const unsigned lk = word & 1u;
        char tbuf[32];
        tbuf[0] = '\0';
        set_target(out, addr, bd, aa != 0);
        if (want_text) {
            format_target(tbuf, sizeof tbuf, out->target,
                          out->target_negative, out->target_high);
        }
        out->is_branch = true;
        out->is_call = lk != 0;
        if (bo == 20) {
            out->mnemonic = lk ? "bl" : "b";
            if (want_text) snprintf(out->text, sizeof out->text, "%s %s",
                     out->mnemonic, tbuf);
            return;
        }
        out->is_cond = true;
        if (bo == 12) {
            out->mnemonic = lk ? "btl" : "bt";
            if (want_text) snprintf(out->text, sizeof out->text, "%s %u,%s",
                     out->mnemonic, bi, tbuf);
        } else if (bo == 4) {
            out->mnemonic = lk ? "bfl" : "bf";
            if (want_text) snprintf(out->text, sizeof out->text, "%s %u,%s",
                     out->mnemonic, bi, tbuf);
        } else if (bo == 16) {
            out->mnemonic = lk ? "bdnzl" : "bdnz";
            if (want_text) snprintf(out->text, sizeof out->text, "%s %s",
                     out->mnemonic, tbuf);
        } else if (bo == 18) {
            out->mnemonic = lk ? "bdzl" : "bdz";
            if (want_text) snprintf(out->text, sizeof out->text, "%s %s",
                     out->mnemonic, tbuf);
        } else {
            out->mnemonic = lk ? "bcl" : "bc";
            if (want_text) snprintf(out->text, sizeof out->text, "%s %u,%u,%s",
                     out->mnemonic, bo, bi, tbuf);
        }
        return;
    }
    if (op == 18) {
        const int64_t li = sext64(word & 0x03fffffcu, 26);
        const unsigned aa = (word >> 1) & 1u;
        const unsigned lk = word & 1u;
        char tbuf[32];
        tbuf[0] = '\0';
        set_target(out, addr, li, aa != 0);
        if (want_text) {
            format_target(tbuf, sizeof tbuf, out->target,
                          out->target_negative, out->target_high);
        }
        out->mnemonic = lk ? "bl" : "b";
        out->is_branch = true;
        out->is_call = lk != 0;
        if (want_text) snprintf(out->text, sizeof out->text, "%s %s", out->mnemonic, tbuf);
        return;
    }
    if (op == 19) {
        if (xo == 16) {
            out->mnemonic = (word & 1u) ? "blrl" : "blr";
            out->is_branch = true;
            out->is_return = true;
            if (want_text) snprintf(out->text, sizeof out->text, "%s", out->mnemonic);
            return;
        }
        if (xo == 528) {
            out->mnemonic = (word & 1u) ? "bcctrl" : "bcctr";
            out->is_branch = true;
            out->is_call = (word & 1u) != 0;
            if (want_text) snprintf(out->text, sizeof out->text, "%s", out->mnemonic);
            return;
        }
        if (xo == 0) {
            const unsigned bf = (word >> 23) & 7u;
            const unsigned bfa = (word >> 18) & 7u;
            out->mnemonic = "mcrf";
            if (want_text) snprintf(out->text, sizeof out->text,
                     "mcrf cr%u,cr%u", bf, bfa);
            return;
        }
        unknown_word(out, want_text);
        return;
    }

    /* X-form / XO-form. */
    if (op == 31) {
        if (xo == 0x1f3) {
            out->mnemonic = "settag";
            if (want_text) snprintf(out->text, sizeof out->text, "settag");
            return;
        }
        if (xo == 68) {
            const unsigned to = (word >> 21) & 31u;
            out->mnemonic = "td";
            out->reads = regbit(ra) | regbit(rb);
            if (want_text) snprintf(out->text, sizeof out->text,
                     "td %u,r%u,r%u", to, ra, rb);
            return;
        }
        if (xo == 4) {
            const unsigned to = (word >> 21) & 31u;
            out->mnemonic = "tw";
            out->reads = regbit(ra) | regbit(rb);
            if (want_text) snprintf(out->text, sizeof out->text,
                     "tw %u,r%u,r%u", to, ra, rb);
            return;
        }
        /* TX-form.  This test must stay before mfspr and everything else:
         * its (word>>1)&63 window catches XO 100/548 too. */
        if (((word >> 1) & 63u) == 36u) {
            const unsigned to = (word >> 21) & 31u;
            const unsigned ui = (word >> 11) & 1023u;
            const unsigned xer_bit = 32u + ((word >> 7) & 15u);
            if (to > 1) {
                unknown_word(out, want_text);
                return;
            }
            out->mnemonic = "txer";
            if (want_text) snprintf(out->text, sizeof out->text,
                     "txer %u,%u,%u", to, ui, xer_bit);
            return;
        }
        /* sradi is an X-form with the SH high bit at bit 1, so match the
         * ten XO bits at bit 2 and keep Rc separate. */
        if (((word >> 2) & 0x1ffu) == 413u) {
            const unsigned sh = (((word >> 1) & 1u) << 5)
                              | ((word >> 11) & 31u);
            out->mnemonic = rc ? "sradi." : "sradi";
            out->reads = regbit(rt);
            out->writes = regbit(ra);
            if (want_text) snprintf(out->text, sizeof out->text,
                     "%s r%u,r%u,%u", out->mnemonic, ra, rt, sh);
            return;
        }
        if (xo == 339) {
            const unsigned spr = ((word >> 16) & 0x1fu)
                               | ((word >> 6) & 0x3e0u);
            out->writes = regbit(rt);
            if (spr == 8) {
                out->mnemonic = "mflr";
                if (want_text) snprintf(out->text, sizeof out->text, "mflr r%u", rt);
            } else if (spr == 9) {
                out->mnemonic = "mfctr";
                if (want_text) snprintf(out->text, sizeof out->text, "mfctr r%u", rt);
            } else {
                out->mnemonic = "mfspr";
                if (want_text) snprintf(out->text, sizeof out->text,
                         "mfspr r%u,%u", rt, spr);
            }
            return;
        }
        if (xo == 467) {
            const unsigned spr = ((word >> 16) & 0x1fu)
                               | ((word >> 6) & 0x3e0u);
            out->reads = regbit(rt);
            if (spr == 8) {
                out->mnemonic = "mtlr";
                if (want_text) snprintf(out->text, sizeof out->text, "mtlr r%u", rt);
            } else if (spr == 9) {
                out->mnemonic = "mtctr";
                if (want_text) snprintf(out->text, sizeof out->text, "mtctr r%u", rt);
            } else {
                out->mnemonic = "mtspr";
                if (want_text) snprintf(out->text, sizeof out->text,
                         "mtspr %u,r%u", spr, rt);
            }
            return;
        }
        if (xo == 21) {
            out->mnemonic = "ldx";
            out->reads = regbit(ra) | regbit(rb);
            out->writes = regbit(rt);
            if (want_text) snprintf(out->text, sizeof out->text,
                     "ldx r%u,r%u,r%u", rt, ra, rb);
            return;
        }
        if (xo == 149) {
            out->mnemonic = "stdx";
            out->reads = regbit(rt) | regbit(ra) | regbit(rb);
            if (want_text) snprintf(out->text, sizeof out->text,
                     "stdx r%u,r%u,r%u", rt, ra, rb);
            return;
        }
        if (xo == 23) {
            out->mnemonic = "lwzx";
            out->reads = regbit(ra) | regbit(rb);
            out->writes = regbit(rt);
            if (want_text) snprintf(out->text, sizeof out->text,
                     "lwzx r%u,r%u,r%u", rt, ra, rb);
            return;
        }
        if (xo == 341) {
            out->mnemonic = "lwax";
            out->reads = regbit(ra) | regbit(rb);
            out->writes = regbit(rt);
            if (want_text) snprintf(out->text, sizeof out->text,
                     "lwax r%u,r%u,r%u", rt, ra, rb);
            return;
        }
        if (xo == 151) {
            out->mnemonic = "stwx";
            out->reads = regbit(rt) | regbit(ra) | regbit(rb);
            if (want_text) snprintf(out->text, sizeof out->text,
                     "stwx r%u,r%u,r%u", rt, ra, rb);
            return;
        }
        if (xo == 87) {
            out->mnemonic = "lbzx";
            out->reads = regbit(ra) | regbit(rb);
            out->writes = regbit(rt);
            if (want_text) snprintf(out->text, sizeof out->text,
                     "lbzx r%u,r%u,r%u", rt, ra, rb);
            return;
        }
        if (xo == 215) {
            out->mnemonic = "stbx";
            out->reads = regbit(rt) | regbit(ra) | regbit(rb);
            if (want_text) snprintf(out->text, sizeof out->text,
                     "stbx r%u,r%u,r%u", rt, ra, rb);
            return;
        }
        if (xo == 279) {
            out->mnemonic = "lhzx";
            out->reads = regbit(ra) | regbit(rb);
            out->writes = regbit(rt);
            if (want_text) snprintf(out->text, sizeof out->text,
                     "lhzx r%u,r%u,r%u", rt, ra, rb);
            return;
        }
        if (xo == 407) {
            out->mnemonic = "sthx";
            out->reads = regbit(rt) | regbit(ra) | regbit(rb);
            if (want_text) snprintf(out->text, sizeof out->text,
                     "sthx r%u,r%u,r%u", rt, ra, rb);
            return;
        }
        if (xo == 27) {
            out->mnemonic = "sld";
            out->reads = regbit(rt) | regbit(rb);
            out->writes = regbit(ra);
            if (want_text) snprintf(out->text, sizeof out->text,
                     "sld r%u,r%u,r%u", ra, rt, rb);
            return;
        }
        if (xo == 539) {
            out->mnemonic = "srd";
            out->reads = regbit(rt) | regbit(rb);
            out->writes = regbit(ra);
            if (want_text) snprintf(out->text, sizeof out->text,
                     "srd r%u,r%u,r%u", ra, rt, rb);
            return;
        }
        if (xo == 444) {
            if (rt == rb) {
                out->mnemonic = "mr";
                out->reads = regbit(rt);
                out->writes = regbit(ra);
                if (want_text) snprintf(out->text, sizeof out->text,
                         "mr r%u,r%u", ra, rt);
            } else {
                out->mnemonic = "or";
                out->reads = regbit(rt) | regbit(rb);
                out->writes = regbit(ra);
                if (want_text) snprintf(out->text, sizeof out->text,
                         "or r%u,r%u,r%u", ra, rt, rb);
            }
            return;
        }
        if (xo == 28) {
            if (rt == rb) {
                /* The reference prints "and rA,rS,rS" as "mr" too. */
                out->mnemonic = "mr";
                out->reads = regbit(rt);
                out->writes = regbit(ra);
                if (want_text) snprintf(out->text, sizeof out->text,
                         "mr r%u,r%u", ra, rt);
            } else {
                out->mnemonic = "and";
                out->reads = regbit(rt) | regbit(rb);
                out->writes = regbit(ra);
                if (want_text) snprintf(out->text, sizeof out->text,
                         "and r%u,r%u,r%u", ra, rt, rb);
            }
            return;
        }
        if (xo == 316) {
            out->mnemonic = "xor";
            out->reads = regbit(rt) | regbit(rb);
            out->writes = regbit(ra);
            if (want_text) snprintf(out->text, sizeof out->text,
                     "xor r%u,r%u,r%u", ra, rt, rb);
            return;
        }
        if (xo == 266 || xo == 778) {
            out->mnemonic = xo == 266 ? "add" : "addo";
            out->reads = regbit(ra) | regbit(rb);
            out->writes = regbit(rt);
            if (want_text) snprintf(out->text, sizeof out->text,
                     "%s r%u,r%u,r%u", out->mnemonic, rt, ra, rb);
            return;
        }
        if (xo == 233 || xo == 745) {
            out->mnemonic = xo == 233 ? "mulld" : "mulldo";
            out->reads = regbit(ra) | regbit(rb);
            out->writes = regbit(rt);
            if (want_text) snprintf(out->text, sizeof out->text,
                     "%s r%u,r%u,r%u", out->mnemonic, rt, ra, rb);
            return;
        }
        if (xo == 1001) {
            out->mnemonic = rc ? "divdo." : "divdo";
            out->reads = regbit(ra) | regbit(rb);
            out->writes = regbit(rt);
            if (want_text) snprintf(out->text, sizeof out->text,
                     "%s r%u,r%u,r%u", out->mnemonic, rt, ra, rb);
            return;
        }
        if (xo == 64) {
            const unsigned crfd = (word >> 23) & 7u;
            out->mnemonic = "cmpptr";
            out->reads = regbit(ra) | regbit(rb);
            if (want_text) snprintf(out->text, sizeof out->text,
                     "cmpptr cr%u,r%u,r%u", crfd, ra, rb);
            return;
        }
        if (xo == 100) {
            /* Unreachable in the reference: XO 100 has (word>>1)&63 == 36,
             * so the TX-form test above answered txer/unknown first.  Kept
             * for source symmetry; the test can never run. */
            out->mnemonic = "check";
            out->reads = regbit(ra) | regbit(rb);
            if (want_text) snprintf(out->text, sizeof out->text,
                     "check r%u,r%u,r%u", rt, ra, rb);
            return;
        }
        if (xo == 10) {
            out->mnemonic = "addc";
            out->reads = regbit(ra) | regbit(rb);
            out->writes = regbit(rt);
            if (want_text) snprintf(out->text, sizeof out->text,
                     "addc r%u,r%u,r%u", rt, ra, rb);
            return;
        }
        if (xo == 73 || xo == 9 || xo == 75 || xo == 11) {
            out->mnemonic = (xo == 73) ? "mulhd"
                          : (xo == 9)  ? "mulhdu"
                          : (xo == 75) ? "mulhw" : "mulhwu";
            out->reads = regbit(ra) | regbit(rb);
            out->writes = regbit(rt);
            if (want_text) snprintf(out->text, sizeof out->text,
                     "%s%s r%u,r%u,r%u", out->mnemonic, rc ? "." : "",
                     rt, ra, rb);
            return;
        }
        if (xo == 202) {
            out->mnemonic = rc ? "addze." : "addze";
            out->reads = regbit(ra);
            out->writes = regbit(rt);
            if (want_text) snprintf(out->text, sizeof out->text,
                     "%s r%u,r%u", out->mnemonic, rt, ra);
            return;
        }
        if (xo == 8 || xo == 520) {
            out->mnemonic = xo == 8
                ? (rc ? "subfc." : "subfc")
                : (rc ? "subfco." : "subfco");
            out->reads = regbit(ra) | regbit(rb);
            out->writes = regbit(rt);
            if (want_text) snprintf(out->text, sizeof out->text,
                     "%s r%u,r%u,r%u", out->mnemonic, rt, ra, rb);
            return;
        }
        if (xo == 40 || xo == 552) {
            out->mnemonic = xo == 40 ? "subf" : "subfo";
            out->reads = regbit(ra) | regbit(rb);
            out->writes = regbit(rt);
            if (want_text) snprintf(out->text, sizeof out->text,
                     "%s r%u,r%u,r%u", out->mnemonic, rt, ra, rb);
            return;
        }
        if (xo == 24) {
            out->mnemonic = "slw";
            out->reads = regbit(rt) | regbit(rb);
            out->writes = regbit(ra);
            if (want_text) snprintf(out->text, sizeof out->text,
                     "slw r%u,r%u,r%u", ra, rt, rb);
            return;
        }
        if (xo == 536) {
            out->mnemonic = "srw";
            out->reads = regbit(rt) | regbit(rb);
            out->writes = regbit(ra);
            if (want_text) snprintf(out->text, sizeof out->text,
                     "srw r%u,r%u,r%u", ra, rt, rb);
            return;
        }
        if (xo == 0) {
            const unsigned crfd = (word >> 23) & 7u;
            out->mnemonic = "cmp";
            out->reads = regbit(ra) | regbit(rb);
            if (want_text) snprintf(out->text, sizeof out->text,
                     "cmp cr%u,r%u,r%u", crfd, ra, rb);
            return;
        }
        if (xo == 32) {
            const unsigned crfd = (word >> 23) & 7u;
            out->mnemonic = "cmpl";
            out->reads = regbit(ra) | regbit(rb);
            if (want_text) snprintf(out->text, sizeof out->text,
                     "cmpl cr%u,r%u,r%u", crfd, ra, rb);
            return;
        }
        if (xo == 986) {
            out->mnemonic = "extsw";
            out->reads = regbit(rt);
            out->writes = regbit(ra);
            if (want_text) snprintf(out->text, sizeof out->text,
                     "extsw r%u,r%u", ra, rt);
            return;
        }
        if (xo == 954) {
            out->mnemonic = "extsb";
            out->reads = regbit(rt);
            out->writes = regbit(ra);
            if (want_text) snprintf(out->text, sizeof out->text,
                     "extsb r%u,r%u", ra, rt);
            return;
        }
        if (xo == 922) {
            out->mnemonic = "extsh";
            out->reads = regbit(rt);
            out->writes = regbit(ra);
            if (want_text) snprintf(out->text, sizeof out->text,
                     "extsh r%u,r%u", ra, rt);
            return;
        }
    }

    /* System call. */
    if (op == 17) {
        if (word == 0x44000002u) {
            out->mnemonic = "sc";
            if (want_text) snprintf(out->text, sizeof out->text, "sc");
        } else {
            out->mnemonic = "scv";
            if (want_text) snprintf(out->text, sizeof out->text, "scv");
        }
        return;
    }

    /* MFDC (Move From Decimal Carries): XO 61 (0x7c00007a | RA<<16). */
    if (op == 31 && ((word >> 1) & 0x3ffu) == 61u
            && rt == 0 && rb == 0 && !rc) {
        out->mnemonic = "mfdc";
        out->reads = 0;
        out->writes = regbit(ra);
        if (want_text) snprintf(out->text, sizeof out->text, "mfdc r%u", ra);
        return;
    }

    /* MCRXRT (Copy XER tag/status bits 40..43 to CR[bf]): XO 544. */
    if (op == 31 && ((word >> 1) & 0x3ffu) == 544u
            && (word & 0x007ff801u) == 0u) {
        const unsigned bf = (word >> 23) & 7u;
        out->mnemonic = "mcrxrt";
        out->reads = 0;
        out->writes = 0;
        if (want_text) snprintf(out->text, sizeof out->text, "mcrxrt cr%u", bf);
        return;
    }

    /* DTCS: XO 93 (reachable; (word>>1)&63 is 29). */
    if (op == 31 && ((word >> 1) & 0x3ffu) == 93u) {
        out->mnemonic = "dtcs";
        out->reads = regbit(rt);
        out->writes = regbit(ra);
        if (want_text) snprintf(out->text, sizeof out->text, "dtcs r%u,r%u", ra, rt);
        return;
    }
    /* tcheck: XO 548 is caught by the TX-form test above (548 & 63 == 36),
     * so this test can never run.  Kept for source symmetry. */
    if (op == 31 && ((word >> 1) & 0x3ffu) == 548u) {
        out->mnemonic = "tcheck";
        if (want_text) snprintf(out->text, sizeof out->text,
                 "tcheck  # tag/transaction barrier");
        return;
    }

    unknown_word(out, want_text);
    (void)rc;
}

static void classify_insn(PpcInsn *out)
{
    const char *m = out->mnemonic;
#define M_CASE(s, id, fl) \
    do { if (strcmp(m, (s)) == 0) { out->mnem_id = (id); out->step_flags = (fl); return; } } while (0)
    switch (m[0]) {
    case 'a':
        M_CASE("addi", PPC_OP_ADDI, 0);
        M_CASE("addis", PPC_OP_ADDIS, 0);
        M_CASE("addc", PPC_OP_ADDC, 0);
        M_CASE("addic", PPC_OP_ADDIC, 0);
        M_CASE("addic.", PPC_OP_ADDIC_DOT, 0);
        M_CASE("add", PPC_OP_ADD, 0);
        M_CASE("addo", PPC_OP_ADDO, 0);
        M_CASE("addze", PPC_OP_ADDZE, 0);
        M_CASE("addze.", PPC_OP_ADDZE_DOT, 0);
        M_CASE("andi.", PPC_OP_ANDI_DOT, 0);
        M_CASE("andis.", PPC_OP_ANDIS_DOT, 0);
        M_CASE("and", PPC_OP_AND, 0);
        break;
    case 'b':
        M_CASE("b", PPC_OP_B, PPC_STEP_BRANCH);
        M_CASE("bl", PPC_OP_BL, PPC_STEP_BRANCH);
        M_CASE("blr", PPC_OP_BLR, PPC_STEP_BRANCH);
        M_CASE("bt", PPC_OP_BT, PPC_STEP_BRANCH);
        M_CASE("bf", PPC_OP_BF, PPC_STEP_BRANCH);
        M_CASE("bcctr", PPC_OP_BCCTR, PPC_STEP_BRANCH);
        M_CASE("bcctrl", PPC_OP_BCCTRL, PPC_STEP_BRANCH);
        M_CASE("bcl", PPC_OP_BCL, PPC_STEP_BRANCH);
        M_CASE("bc", PPC_OP_BC, PPC_STEP_BRANCH);
        M_CASE("bdnz", PPC_OP_BDNZ, PPC_STEP_BRANCH);
        M_CASE("bdnzl", PPC_OP_BDNZL, PPC_STEP_BRANCH);
        M_CASE("bdz", PPC_OP_BDZ, PPC_STEP_BRANCH);
        M_CASE("bdzl", PPC_OP_BDZL, PPC_STEP_BRANCH);
        M_CASE("bfl", PPC_OP_BFL, PPC_STEP_BRANCH);
        M_CASE("blrl", PPC_OP_BLRL, PPC_STEP_BRANCH);
        M_CASE("btl", PPC_OP_BTL, PPC_STEP_BRANCH);
        break;
    case 'c':
        M_CASE("cmpwi", PPC_OP_CMPWI, 0);
        M_CASE("cmplwi", PPC_OP_CMPLWI, 0);
        M_CASE("cmpptr", PPC_OP_CMPPTR, 0);
        M_CASE("cmp", PPC_OP_CMP, 0);
        M_CASE("cmpl", PPC_OP_CMPL, 0);
        M_CASE("clr", PPC_OP_CLR, 0);
        M_CASE("check", PPC_OP_CHECK, 0);
        break;
    case 'd':
        M_CASE("dtcs", PPC_OP_DTCS, 0);
        M_CASE("divdo", PPC_OP_DIVDO, 0);
        M_CASE("divdo.", PPC_OP_DIVDO_DOT, 0);
        break;
    case 'e':
        M_CASE("extsw", PPC_OP_EXTSW, 0);
        M_CASE("extsb", PPC_OP_EXTSB, 0);
        M_CASE("extsh", PPC_OP_EXTSH, 0);
        break;
    case 'l':
        M_CASE("ld", PPC_OP_LD, PPC_STEP_LOAD);
        M_CASE("ldu", PPC_OP_LDU, PPC_STEP_LOAD);
        M_CASE("li", PPC_OP_LI, 0);
        M_CASE("lis", PPC_OP_LIS, 0);
        M_CASE("lwz", PPC_OP_LWZ, PPC_STEP_LOAD);
        M_CASE("lbz", PPC_OP_LBZ, PPC_STEP_LOAD);
        M_CASE("lhz", PPC_OP_LHZ, PPC_STEP_LOAD);
        M_CASE("lwa", PPC_OP_LWA, PPC_STEP_LOAD);
        M_CASE("lq", PPC_OP_LQ, PPC_STEP_LOAD);
        M_CASE("lha", PPC_OP_LHA, PPC_STEP_LOAD);
        M_CASE("lwzu", PPC_OP_LWZU, PPC_STEP_LOAD);
        M_CASE("lbzu", PPC_OP_LBZU, PPC_STEP_LOAD);
        M_CASE("lhzu", PPC_OP_LHZU, PPC_STEP_LOAD);
        M_CASE("lhau", PPC_OP_LHAU, PPC_STEP_LOAD);
        M_CASE("ldx", PPC_OP_LDX, PPC_STEP_LOAD);
        M_CASE("lwzx", PPC_OP_LWZX, PPC_STEP_LOAD);
        M_CASE("lwax", PPC_OP_LWAX, PPC_STEP_LOAD);
        M_CASE("lbzx", PPC_OP_LBZX, PPC_STEP_LOAD);
        M_CASE("lhzx", PPC_OP_LHZX, PPC_STEP_LOAD);
        M_CASE("ltptr", PPC_OP_LTPTR, PPC_STEP_LOAD);
        M_CASE("lmd", PPC_OP_LMD, PPC_STEP_LOAD);
        break;
    case 'm':
        M_CASE("mr", PPC_OP_MR, 0);
        M_CASE("mflr", PPC_OP_MFLR, 0);
        M_CASE("mfdc", PPC_OP_MFDC, 0);
        M_CASE("mtlr", PPC_OP_MTLR, 0);
        M_CASE("mtctr", PPC_OP_MTCTR, 0);
        M_CASE("mfctr", PPC_OP_MFCTR, 0);
        M_CASE("mfspr", PPC_OP_MFSPR, 0);
        M_CASE("mtspr", PPC_OP_MTSPR, 0);
        M_CASE("mcrf", PPC_OP_MCRF, 0);
        M_CASE("mcrxrt", PPC_OP_MCRXRT, 0);
        M_CASE("mulhd", PPC_OP_MULHD, 0);
        M_CASE("mulhdu", PPC_OP_MULHDU, 0);
        M_CASE("mulhw", PPC_OP_MULHW, 0);
        M_CASE("mulhwu", PPC_OP_MULHWU, 0);
        M_CASE("mulld", PPC_OP_MULLD, 0);
        M_CASE("mulldo", PPC_OP_MULLDO, 0);
        M_CASE("mulli", PPC_OP_MULLI, 0);
        break;
    case 'n':
        M_CASE("nop", PPC_OP_NOP, 0);
        break;
    case 'o':
        M_CASE("ori", PPC_OP_ORI, 0);
        M_CASE("oris", PPC_OP_ORIS, 0);
        M_CASE("or", PPC_OP_OR, 0);
        break;
    case 'r':
        M_CASE("rldicl", PPC_OP_RLDICL, 0);
        M_CASE("rlwinm", PPC_OP_RLWINM, 0);
        M_CASE("rlwimi", PPC_OP_RLWIMI, 0);
        M_CASE("rldimi", PPC_OP_RLDIMI, 0);
        M_CASE("rldicr", PPC_OP_RLDICR, 0);
        M_CASE("rldic", PPC_OP_RLDIC, 0);
        break;
    case 's':
        M_CASE("std", PPC_OP_STD, PPC_STEP_STORE);
        M_CASE("stdu", PPC_OP_STDU, PPC_STEP_STORE);
        M_CASE("stw", PPC_OP_STW, PPC_STEP_STORE);
        M_CASE("stwu", PPC_OP_STWU, PPC_STEP_STORE);
        M_CASE("stb", PPC_OP_STB, PPC_STEP_STORE);
        M_CASE("stbu", PPC_OP_STBU, PPC_STEP_STORE);
        M_CASE("sth", PPC_OP_STH, PPC_STEP_STORE);
        M_CASE("sthu", PPC_OP_STHU, PPC_STEP_STORE);
        M_CASE("stq", PPC_OP_STQ, PPC_STEP_STORE);
        M_CASE("stmd", PPC_OP_STMD, PPC_STEP_STORE);
        M_CASE("stdx", PPC_OP_STDX, PPC_STEP_STORE);
        M_CASE("stwx", PPC_OP_STWX, PPC_STEP_STORE);
        M_CASE("stbx", PPC_OP_STBX, PPC_STEP_STORE);
        M_CASE("sthx", PPC_OP_STHX, PPC_STEP_STORE);
        M_CASE("sldi", PPC_OP_SLDI, 0);
        M_CASE("subf", PPC_OP_SUBF, 0);
        M_CASE("subfc", PPC_OP_SUBFC, 0);
        M_CASE("subfc.", PPC_OP_SUBFC_DOT, 0);
        M_CASE("subfco", PPC_OP_SUBFCO, 0);
        M_CASE("subfco.", PPC_OP_SUBFCO_DOT, 0);
        M_CASE("subfo", PPC_OP_SUBFO, 0);
        M_CASE("sradi", PPC_OP_SRADI, 0);
        M_CASE("sradi.", PPC_OP_SRADI_DOT, 0);
        M_CASE("selri", PPC_OP_SELRI, 0);
        M_CASE("selir", PPC_OP_SELIR, 0);
        M_CASE("selii", PPC_OP_SELII, 0);
        M_CASE("selrr", PPC_OP_SELRR, 0);
        M_CASE("settag", PPC_OP_SETTAG, 0);
        M_CASE("slw", PPC_OP_SLW, 0);
        M_CASE("srw", PPC_OP_SRW, 0);
        M_CASE("sld", PPC_OP_SLD, 0);
        M_CASE("srd", PPC_OP_SRD, 0);
        M_CASE("sc", PPC_OP_SC, 0);
        M_CASE("scv", PPC_OP_SCV, 0);
        break;
    case 't':
        M_CASE("td", PPC_OP_TD, 0);
        M_CASE("tdi", PPC_OP_TDI, 0);
        M_CASE("tw", PPC_OP_TW, 0);
        M_CASE("txer", PPC_OP_TXER, 0);
        M_CASE("tcheck", PPC_OP_TCHECK, 0);
        break;
    case 'u':
        M_CASE("unknown", PPC_OP_UNKNOWN, PPC_STEP_UNKNOWN);
        break;
    case 'x':
        M_CASE("xor", PPC_OP_XOR, 0);
        M_CASE("xori", PPC_OP_XORI, 0);
        M_CASE("xoris", PPC_OP_XORIS, 0);
        break;
    default:
        break;
    }
#undef M_CASE
    out->mnem_id = PPC_OP_UNKNOWN;
    out->step_flags = PPC_STEP_UNKNOWN;
}

void ppc_decode(uint64_t addr, uint32_t word, PpcInsn *out)
{
    decode_word_inner(addr, word, out, true);
    classify_insn(out);
}

void ppc_decode_exec(uint64_t addr, uint32_t word, PpcInsn *out)
{
    decode_word_inner(addr, word, out, false);
    classify_insn(out);
}

size_t ppc_disassemble(const uint8_t *code, size_t len, uint64_t base,
                       PpcInsn *out, size_t cap)
{
    size_t count = 0;
    size_t off;
    size_t words = len / 4;

    if (words > 1) {
        size_t span_words = words - 1;
        if (span_words > UINT64_MAX / 4u) {
            return 0;
        }
        if (base > UINT64_MAX - (uint64_t)span_words * 4u) {
            return 0;
        }
    }
    for (off = 0; len >= 4 && off <= len - 4; off += 4) {
        uint32_t word;
        if (count >= cap) {
            break;
        }
        word = ((uint32_t)code[off] << 24)
             | ((uint32_t)code[off + 1] << 16)
             | ((uint32_t)code[off + 2] << 8)
             | (uint32_t)code[off + 3];
        ppc_decode(base + (uint64_t)off, word, &out[count]);
        count++;
        if (off > SIZE_MAX - 4) {
            break;
        }
    }
    return count;
}
