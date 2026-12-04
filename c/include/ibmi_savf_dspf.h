/* Native IBM i *FILE DSPF (item_type 0x1901) binary parser from SAVFs. */
#ifndef IBMI_SAVF_DSPF_H
#define IBMI_SAVF_DSPF_H

#include <stddef.h>
#include <stdint.h>

#include "ibmi_dsp.h"
#include "ibmi_savf.h"

/* Parse a raw native IBM i display file (*FILE DSPF, 0x1901 binary object)
 * directly from memory into *out (zero SAVF overhead; used for both SAVF
 * items and restored <dir>/<NAME>.dspf.obj files).
 *
 * Returns:
 *   0  parsed (*out populated; layout_status = IBMI_DSP_PROVEN)
 *  -1  malformed/unsupported DSPF (err populated) */
int ibmi_savf_parse_dspf_bytes(const char *dspf_name,
                               const uint8_t *raw, size_t raw_len,
                               IbmiDspFile *out, char *err, size_t errlen);

/* Parse a native IBM i display file (*FILE DSPF, SAVF item_type 0x1901) from
 * a parsed SAVF into *out.  Populates formats, SFL/SFLCTL pairing, fields in
 * native FDT (DDS declaration / RPG buffer) order, command keys (CA/CF),
 * SFL/field effects, and option/response indicator tables.
 *
 * Returns:
 *   0  found and parsed (*out populated; layout_status = IBMI_DSP_PROVEN)
 *   1  not found (or non-DSPF item)
 *  -1  malformed/unsupported DSPF (err populated) */
int ibmi_savf_parse_dspf(const IbmiSavf *savf, const char *dspf_name,
                         IbmiDspFile *out, char *err, size_t errlen);

#endif /* IBMI_SAVF_DSPF_H */
