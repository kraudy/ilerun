.DEFAULT_GOAL := all

CC ?= cc
WERROR ?= -Werror
CFLAGS ?= -O2 -std=c11 -Wall -Wextra $(WERROR)
CPPFLAGS += -Iinclude -D_POSIX_C_SOURCE=200809L
AR ?= ar
ARFLAGS = rcs

BUILD ?= build
OBJ = $(BUILD)/decode.o
OBJ_OBJS = $(BUILD)/obj.o $(BUILD)/savf.o
AUDIT_OBJ = $(BUILD)/audit.o
IMAGE_OBJS = $(BUILD)/image.o $(AUDIT_OBJ) $(BUILD)/sha256.o $(OBJ)
IMAGE_RUN_OBJS = $(BUILD)/adapter.o $(BUILD)/run_obj.o
STUBS_OBJ = $(BUILD)/stubs.o $(BUILD)/ppc_sql.o \
	$(BUILD)/ibmi_dec.o $(BUILD)/ibmi_dt.o $(BUILD)/ibmi_msgq.o \
	$(BUILD)/ibmi_sql.o $(BUILD)/ibmi_store_ops.o
# Static library archive contract:
#   libibmi.a is a self-contained superset of libibmstore.a and libibmidsp.a
#   (it includes ibmi_dds.o, ibmi_store.o, ibmi_dsp.o, json.o, and sha256.o).
#   Host C programs should link EITHER libibmi.a alone OR the standalone
#   libibmstore.a / libibmidsp.a archives — do not combine libibmi.a with
#   libibmstore.a or libibmidsp.a under -Wl,--whole-archive.
LIBIBMI_OBJ = $(BUILD)/ibmi_dec.o $(BUILD)/ibmi_dt.o $(BUILD)/ibmi_msgq.o \
	$(BUILD)/ibmi_name.o $(BUILD)/ibmi_dds.o $(BUILD)/ibmi_store.o \
	$(BUILD)/ibmi_store_ops.o $(BUILD)/ibmi_dsp.o $(BUILD)/ibmi_term.o \
	$(BUILD)/savf.o $(BUILD)/ibmi_savf_dspf.o \
	$(BUILD)/ibmi_lib.o $(BUILD)/ibmi_job.o $(BUILD)/ibmi_sql.o \
	$(BUILD)/ibmi_ile_rt.o $(BUILD)/ibmi_ir.o $(BUILD)/ibmi_rpg_fe.o \
	$(BUILD)/ibmi_c_emit.o $(BUILD)/ibmi_splf.o $(BUILD)/ibmi_batch.o \
	$(BUILD)/ibmi_build.o $(BUILD)/ibmi_rpc.o \
	$(BUILD)/json.o $(BUILD)/sha256.o
LIBIBMI = $(BUILD)/libibmi.a
IBMILIB = $(BUILD)/ibmilib
IBMITERMD = $(BUILD)/ibmitermd
IBMIC = $(BUILD)/ibmic
LIBIBMI_TEST = $(BUILD)/libibmi_test
STEP2_TEST = $(BUILD)/step2_test
STEP3A_TEST = $(BUILD)/step3a_test
STEP3B_TEST = $(BUILD)/step3b_test
STEP3C_TEST = $(BUILD)/step3c_test
STEP4_TEST = $(BUILD)/step4_test
STEP5_TEST = $(BUILD)/step5_test
STEP6_TEST = $(BUILD)/step6_test
STEP8_TEST = $(BUILD)/step8_test
STEP9_TEST = $(BUILD)/step9_test
STEP10_TEST = $(BUILD)/step10_test
STEP11_TEST = $(BUILD)/step11_test
STEP12_TEST = $(BUILD)/step12_test
STEP13_TEST = $(BUILD)/step13_test
STEP14_TEST = $(BUILD)/step14_test
STEP15_TEST = $(BUILD)/step15_test
STEP16_TEST = $(BUILD)/step16_test
STEP17_TEST = $(BUILD)/step17_test
STEP18_TEST = $(BUILD)/step18_test
STEP19_TEST = $(BUILD)/step19_test
STEP20_TEST = $(BUILD)/step20_test
STEP21_TEST = $(BUILD)/step21_test
STEP22_TEST = $(BUILD)/step22_test
STEP23_TEST = $(BUILD)/step23_test
RPG_FIXES_TEST = $(BUILD)/rpg_fixes_test
FUZZ_CLEANROOM = $(BUILD)/fuzz_cleanroom
BENCH_RUNTIME = $(BUILD)/bench_runtime
TSAN_BUILD = $(BUILD)/tsan
EXEC_OBJ = $(BUILD)/json.o $(BUILD)/sha256.o $(BUILD)/fixture.o \
	$(BUILD)/bitset.o $(BUILD)/machine.o $(STUBS_OBJ) \
	$(CL_OBJ) $(BUILD)/trace.o $(AUDIT_OBJ)
CL_OBJ = $(BUILD)/ibmi_cl.o $(BUILD)/ibmi_name.o $(BUILD)/ibmi_store.o
RUN_OBJ = $(EXEC_OBJ) $(BUILD)/image.o $(IMAGE_RUN_OBJS) $(BUILD)/obj.o \
	$(BUILD)/savf.o $(BUILD)/ibmi_savf_dspf.o $(BUILD)/ibmi_lib.o \
	$(BUILD)/ibmi_dds.o $(BUILD)/ibmi_dsp.o $(BUILD)/ibmi_term.o \
	$(BUILD)/ile_init.o
BIN = $(BUILD)
LIB = $(BUILD)/libppcdecode.a
TEST = $(BUILD)/ppcdec_test
DIS = $(BUILD)/ppcdis
OBJDUMP = $(BUILD)/objdump-json
MKIMAGE ?= bin/mkimage
RUN = $(BUILD)/ppcrun
CMP = $(BUILD)/tracecmp
EXEC_CASE = $(BUILD)/exec_case
EXEC_STATE_OBJ = $(BUILD)/exec_state.o
DIFF_INPUT_OBJ = $(BUILD)/diff_input.o
DIFF_GOLDEN = $(BUILD)/diff_golden
STUB_CASE = $(BUILD)/stub_case
STUB_GOLDEN = $(BUILD)/stub_golden
ILE_INIT_TEST = $(BUILD)/ile_init_test
ILE_INIT_NEG = $(BUILD)/ile_init_negative
SUITE_RUN = $(BUILD)/suite_run
STUB_BENCH = $(BUILD)/stub_bench
REC_BENCH = $(BUILD)/recording_bench
BENCH_LAUNCH = $(BUILD)/bench_launch
PROVENANCE = $(BUILD)/provenance_report
BEYOND_EOF = $(BUILD)/beyond_eof
BENCH_MODES = $(BUILD)/bench_modes
RUN_CHILD_OBJ = $(BUILD)/run_child.o
RUN_CHILD_TEST = $(BUILD)/run_child_test
NEG_UTIL_OBJ = $(BUILD)/neg_util.o
NEG_OBJ = $(BUILD)/negative_obj
ADDNUM_NEG = $(BUILD)/addnum_negative
ALLOC_TEST = $(BUILD)/obj_alloc_fail
IMAGE_ALLOC_TEST = $(BUILD)/image_alloc_fail
ADAPTER_SETS = $(BUILD)/adapter_sets
OBJ_AUDIT = $(BUILD)/obj_audit
IMAGE_COMPARE = $(BUILD)/image_compare
IMAGE_SUITE = $(BUILD)/image_suite
JSON_EDIT_OBJ = $(BUILD)/json_edit.o
SHA_TEST = $(BUILD)/sha256_test
OBJ_GOLDEN = $(BUILD)/obj_golden
JSON_TEST = $(BUILD)/json_test
DIS_GOLDEN = $(BUILD)/dis_golden
GZ_CHILD_OBJ = $(BUILD)/gz_child.o
DIS_GOLDENS = tests/golden/dis
FIXTURE_RECORD_ALLOC_OBJ = $(BUILD)/fixture_record_alloc.o
FIXTURE_RECORD_ALLOC = $(BUILD)/fixture_record_alloc
RETURNS_REPARSE = $(BUILD)/returns_reparse
RECORD_STORE_SOURCES = src/ibmi_dds.c src/ibmi_store.c src/json.c src/sha256.c
RECORD_STORE_OBJECTS = $(BUILD)/ibmi_dds.o $(BUILD)/ibmi_store.o \
	$(BUILD)/json.o $(BUILD)/sha256.o
RECORD_STORE_LIB = $(BUILD)/libibmstore.a
RECORD_STORE_TEST = $(BUILD)/record_store_test
RECORD_STORE_CLI = $(BUILD)/ibmistore
KNOWN_EQ = $(BUILD)/known_eq
RECORD_STORE_BENCH = $(BUILD)/record_store_bench
RECORD_STORE_LEAK = $(LEAK)/record_store_test
IBMI_DSP_SOURCES = src/ibmi_dds.c src/ibmi_dsp.c src/sha256.c
IBMI_DSP_OBJECTS = $(BUILD)/ibmi_dds.o $(BUILD)/ibmi_dsp.o $(BUILD)/sha256.o
IBMI_DSP_LIB = $(BUILD)/libibmidsp.a
IBMIDSP = $(BUILD)/ibmidsp
DSPF_TEST = $(BUILD)/dspf_test
DSPF_NATIVE = $(BUILD)/dspf_native
MCONSJLENNON_TEST = $(BUILD)/mconsjlennon_test
MCONSJLENNON_LEAK = $(LEAK)/mconsjlennon_test
ORD900_CASE = $(BUILD)/ord900_case
ORD900_STORE_TEST = $(BUILD)/ord900_store_test
ORD900_CHECKPOINTS = $(BUILD)/ord900_checkpoints
SRVPGM_CALL = $(BUILD)/srvpgm_call
BOUND_CALL = $(BUILD)/bound_call
BOUND_CALL_ALLOC = $(BUILD)/bound_call_alloc
PROF = $(BUILD)/prof_t93
REFMAT = $(BUILD)/refmat
REFMAT_CASE = $(BUILD)/refmat_case
GZ_CHILD_TEST_OBJ = $(BUILD)/gz_child_test.o
GZ_CHILD_TEST = $(BUILD)/gz_child_test
TPROF_TRACE = $(BUILD)/trace-prof.o
TPROF_ALLOC_TRACE = $(BUILD)/trace-prof-alloc.o
TPROF_RUN = $(BUILD)/ppcrun-prof
TPROF_RUN_ALLOC = $(BUILD)/ppcrun-prof-alloc
LEAK ?= $(BUILD)/leak
ASAN_BUILD = $(BUILD)/asan
UBSAN_BUILD = $(BUILD)/ubsan
LEAK_ONLY ?=
LEAK_ONLY_FILE ?=
SANITIZER_LEAKCHECK ?= 1
LEAK_RUN_OBJ = $(patsubst $(BUILD)/%,$(LEAK)/%,$(RUN_OBJ))
LEAK_DECODE_OBJ = $(patsubst $(BUILD)/%,$(LEAK)/%,$(OBJ))

CORPUS_ROOT := $(if $(IBMI_CORPUS_DIR),$(abspath $(IBMI_CORPUS_DIR)),$(abspath ..))

REF ?= $(CORPUS_ROOT)/reference/ADDART

# task 91: ADDNUM runs from the one raw tree that `make reference-raw`
# materializes for the accepted T86 corpus, shared by every build variant.
REFERENCE ?= $(CORPUS_ROOT)/reference
REF_RAW ?= $(CORPUS_ROOT)/reference-raw
REF_NUM ?= $(REF_RAW)/ADDNUM
# The stamp has every committed reference source as a prerequisite, so a
# changed fixture forces a fresh, manifest-verified materialization.
REF_STAMP = $(REF_RAW)/.reference-stamp
REFERENCE_FILES := $(wildcard $(REFERENCE)/* $(REFERENCE)/*/*)
# The native C reference materializer.
REFMAT_SOURCES = src/refmat.c src/json.c src/sha256.c include/ppc_json.h \
	include/ppc_sha256.h include/ppc_gz_child.h
ADDNUM_OUT = $(BUILD)/addnum
ADDNUM_MANIFEST_SHA ?= 897f0bb4eddeffa11b8a634ef7b07555247cac56ce3c8e742400af6a6f290b38
ADDNUM_PEP_SHA ?= 1d2848f237352b9ca5d9d6706631213d74612d95888486d48aa7f4b6aeca3971
ADDNUM_ADDNUM_SHA ?= 234d57b71367894af4f0ed13f1cfde5f9322c79bf2089da83b779238d9b56007

# task 94: LOG100's recording-call/SCV rules run from the same raw tree.
REF_LOG ?= $(REF_RAW)/LOG100
LOG100_OUT = $(BUILD)/log100
LOG100_MANIFEST_SHA ?= df62a791e7ec76d0eee3a0b62161080292b4c98107dcd825816ffed13283b321
LOG100_PEP_SHA ?= 0993c9f65b15b9763073529a06c2830ba1fc3a4b9b520aa5bc9505d696fc6371
LOG100_LOG100_SHA ?= 7af82d6e6bf18703dad3ccd07647b00e348fa27483970654868fdd0c42ca29c7

# task 102: ORD900's opaque-mi-scv stub and six recording rules.
REF_ORD ?= $(REF_RAW)/ORD900
ORD900_OUT = $(BUILD)/ord900
ORD900_MANIFEST_SHA ?= 8e9f143f7956fa7dc437a45597fe3ff0b1ab0a99c53eca423361454b13b522ca
ORD900_PEP_SHA ?= 9f07d654693bf9e048a13d0f836b05b2061d4ab413aa3e95bfd5ad03a3e2760d
ORD900_ORD900_SHA ?= 0abd33de474ef02c9ea821a6e0cb22d78f1f783fb4527d65e833574b591e7b52
ORD900_ALLOC_SHIM = $(BUILD)/liballoc_count.so

# task 115: object-mode 1.1 traces for the three proven program objects.
# The setup digests are pinned independently of the image suite's pins.
ADDNUM_SETUP_SHA ?= b8503865a80018b19c292147bd9e44d0e0a35499d496b381f5efa41f82fa4de9
LOG100_SETUP_SHA ?= 3d7496ef846c104f74f080f471376221a794c1faf3452d7a04e98328b9e28f22
ORD900_SETUP_SHA ?= 5a925c119c7bada7276cf80934763628f67197db4987148961b7556a35287ab1
ADDNUM_OBJ_OUT = $(BUILD)/addnum-obj
LOG100_OBJ_OUT = $(BUILD)/log100-obj
ORD900_OBJ_OUT = $(BUILD)/ord900-obj

# task 119: object-mode terminal stops for the phase-A entries and the three
# T117 entries.  Every row is one explicit entry with its expected exit
# status, committed setup pin, reference manifest pin, reference trace pin and
# output file name; there is no implicit entry list and no optional row.
# Task 151 retired ART202, ART201 and ORD100's direct user entries: each one
# reads the PEP-supplied parameter block at r3 while the harness starts it
# with r3 = 0, and the matching PEP row already executes that main procedure
# from the native bl.
OBJ_STOPS_OUT = $(BUILD)/obj-stops
OBJ_STOPS_ACCEPT = $(OBJ_STOPS_OUT)/accept
OBJ_STOPS_BENCH = $(OBJ_STOPS_OUT)/bench
CL_WORK = $(BUILD)/cl-commands
CL_JOBS = $(CL_WORK)/jobs
CL_UNIT = $(BUILD)/cl_commands_unit
INSN_FOCUS = $(BUILD)/instruction_focus
CL_SANITIZE = $(BUILD)/cl_commands_sanitize
OBJ_STOPS_A_OUT = $(BUILD)/obj-stops-a
OBJ_RULES_OUT = $(BUILD)/obj-rules
OBJ_RULES_BENCH = $(OBJ_RULES_OUT)/bench
OBJ_STOPS_A_ACCEPT = $(OBJ_STOPS_A_OUT)/accept
CURRUSER_OUT = $(BUILD)/curruser-accept
USER_SPACE_OUT = $(BUILD)/user-space-accept

ORD100C_SETUP_SHA ?= d242fa124bb4506c684ff7f975361c06aa0f66bc5b118b8800ce51f2629bf83c
ORD100C2_SETUP_SHA ?= 17f2179604a7e8bd93bceb985988b945a15df0ae70a8c51fc3c72ef086dbe5ee
ORD500C_SETUP_SHA ?= 9be46590814c8969374553903cdc0916b507eb957ba6aa3970be0bc03a3aa8cc
COU200_SETUP_SHA ?= 88f4d04793269ddf0554ddafd5ceb5e525e9471b8a8506b681ca328598ddd1ad
ART202_SETUP_SHA ?= af0de877cf2ab95446656a9646458ebea47034b7523db715e70c916b6ce870cc
# Job user profile of the PUB400 runs that produced the native dumps.  The
# McOnTobi runs are all in job/user space ROBKRAUDY; `_QRNX_GET_CURRUSER`
# copies exactly the 10 RPG positions documented in
# runtime_dumps/2026-11-09/ord202y/README.md (static +0x200) and
# runtime_dumps/2026-11-09/art201y/README.md (static +0x120).
MCONTOBI_JOB_USER ?= ROBKRAUDY
CURRUSER_PEP_PREFIX ?= 1132
CURRUSER_PEP_STOP_PC ?= 0x00000000001500b0
CURRUSER_PEP_STOP_STEPS ?= 1199
CURRUSER_STOP_REASON ?= runtime import _QRNX_OPEN (from 0x4248)
ORD201_SETUP_SHA ?= bb925f31a348848543c501f31bfa005def586573722f66de7a93d3346192a304
ART801_SETUP_SHA ?= 4b7bf83051d82cdf972268ce60979baf65290f27e52f1b09de34b519a0999bdf
OPM_SETUP_SHA ?= aac21cd55f80d2571d350e10979e86e7dd1bb65f2972d821ff075ccee1bcef3e
# --cl-job installs an emulator-owned Qcl_CHKBI origin.  The reference
# prefix ends at the ld of TOC+40; the following lq reads the installed
# 0x80 space pointer.  Native bytes at origin+0x13b0 are unmeasured, so
# each PEP stops at its first scv 0x440000E1.
ORD100C_CALL_PC ?= 0x0000000000002d60
ORD100C_CALL_STEPS ?= 186
ORD100C_CALL_REASON ?= cl-command site 0x2d60: Qcl_CHKBI slot +0x13b0 unmeasured
ORD100C_CALL_PREFIX ?= 164
ORD100C2_CALL_PC ?= 0x0000000000002d24
ORD100C2_CALL_STEPS ?= 183
ORD100C2_CALL_REASON ?= cl-command site 0x2d24: Qcl_CHKBI slot +0x13b0 unmeasured
ORD100C2_CALL_PREFIX ?= 161
ORD500C_CVT_PC ?= 0x0000000000002da0
ORD500C_CVT_STEPS ?= 222
ORD500C_CVT_REASON ?= cl-command site 0x2da0: Qcl_CHKBI slot +0x13b0 unmeasured
ORD500C_CVT_PREFIX ?= 200

ORD100C_MANIFEST_SHA ?= 7a564a726459e3ee19ef2dfc9c2fee934ec79bfb1dd9bb2d3e74a1120a066153
ORD100C2_MANIFEST_SHA ?= ace50c2672d02e098b677b256b1880dd602b09308a5c0105c9b8d794c8fff5c6
ORD500C_MANIFEST_SHA ?= 084837e52615066d02159c775dabe1b6bc01d22081cf83e82a419cbe44dc8c5f
COU200_MANIFEST_SHA ?= cc0d1e61f92e7467d068ef050729e3ef64ccbb000b1a575702801e992c8c7790
ART202_MANIFEST_SHA ?= 5edc46bbf5075eb2ce31e9d6a62c52a7640bb41cf5193f872a04eac905cddd10
ORD201_MANIFEST_SHA ?= 54559bfea42d3ef61d2390e0d2939820629728023a38dbdfc29b2eff5c11a30a
ART801_MANIFEST_SHA ?= 1856c92874265e9947d9fe15a05d1b61e6d4ea3fa18457f9158d373d296b361f
OPM_MANIFEST_SHA ?= fdefdf746e5ba5e279e9955f75bfa4a125727de5805294187355dd8a5054de85

ORD100C_PEP_SHA ?= c19d9c8d51fff9268b88d0b34abb616adebf974f2b9cf162009ada71c45d68d5
ORD100C_ORD100C_SHA ?= e61271fbd7d094e9f269ae9399d96d9676bd149c53125376e4419760de64f505
ORD100C2_PEP_SHA ?= 327368a8acaa52f8aa1c7da6dcf6ea24986b47aade77d68c88a501f50bb1596f
ORD100C2_ORD100C2_SHA ?= 32b1b48f578b4a4f7b4beeb5053bfd7a6f16572f66daa05881b9bd6995f93809
ORD500C_PEP_SHA ?= 24d2cdbf448a0249e8dd7aac41c4e5bde4a23d16f6f5c677f774a614fec763e7
ORD500C_ORD500C_SHA ?= 5d731a17f496fd79106a9e4bbf93d391e9fac8ee88bd20e856ac4b9821eb8ee0
COU200_PEP_SHA ?= 69dc25ea10ac9c2b257d4a386c60bc82a18bb3e862e73dc9466643fb0c8354aa
ART202_PEP_SHA ?= 4a36d5c85db69a3e262857bfd7d87fb8274b8731a8ca55afa777b98fb4410e84
ORD201_PEP_SHA ?= 7813ea7ce02a1dccfc3d197b967ad1e3efe54f74a6e3457ebc4c4a2e2fab7d15
ORD201_ORD201_SHA ?= d0d5bd0aaa3e00568203113c98d880dc4a09136ba74205a3bfe8f6164cd690b2
ART801_PEP_SHA ?= 6a5483f941fe400d805ed52253ee36728d826f0eda47e5d7153c9f3031ffd2b8
ART801_MAIN_SHA ?= ed52a5f7d5543df33e226c7c5af681a9f12bba6b47f7a262f2b7291907fd8495
OPM_PEP_SHA ?= 4148ae09f3c3ce191447415f4615bad55a5d5754236c4a3b06b6497d67415c51

# task 125: structured returns and call-site recording rules.  ART201/ORD100
# add four more explicit stop entries; every row stays exit 1 with its own
# committed setup pin, reference manifest pin, trace pin and output file.
ART201_SETUP_SHA ?= fce600d1686aa391d9c5b2003cb31c8adbf9249405d990830044ee693b3fad51
ORD100_SETUP_SHA ?= b45313829e8013ccc42f46dc3237535f6f3f661de193a19c726b51d3fd84256a
ART201_MANIFEST_SHA ?= e825f913875f9b86654c5ec1e63d8747d82a0d27072cc3be27bd2c3e5eb7dad1
ORD100_MANIFEST_SHA ?= 202fb71c8f66c27e45be5f0082c3ade472e1bfd6afed40676b8b72a391aed441
ART201_PEP_SHA ?= 5095a3db087e2ad1b31420386fb74e7457981dc0ec8926bd80882b9876467691
ORD100_PEP_SHA ?= 085d1c980b079ad179e978da705e643a1f6473ee4b93473da4cf5f44d884bc61

# task 109: terminal fault step and unknown-result-scv fallback message.
SCV_OUT = $(BUILD)/scv-boundary
SCV_ACCEPT = $(SCV_OUT)/accept
SCV_NEG = $(SCV_OUT)/negative
SCV_BENCH = $(SCV_OUT)/bench
SCV_ORD100C_MANIFEST_SHA ?= 7a564a726459e3ee19ef2dfc9c2fee934ec79bfb1dd9bb2d3e74a1120a066153
SCV_ORD100C2_MANIFEST_SHA ?= ace50c2672d02e098b677b256b1880dd602b09308a5c0105c9b8d794c8fff5c6
SCV_ORD500C_MANIFEST_SHA ?= 084837e52615066d02159c775dabe1b6bc01d22081cf83e82a419cbe44dc8c5f
SCV_ORD100C_PEP_SHA ?= c19d9c8d51fff9268b88d0b34abb616adebf974f2b9cf162009ada71c45d68d5
SCV_ORD100C_ORD100C_SHA ?= e61271fbd7d094e9f269ae9399d96d9676bd149c53125376e4419760de64f505
SCV_ORD100C2_PEP_SHA ?= 327368a8acaa52f8aa1c7da6dcf6ea24986b47aade77d68c88a501f50bb1596f
SCV_ORD100C2_ORD100C2_SHA ?= 32b1b48f578b4a4f7b4beeb5053bfd7a6f16572f66daa05881b9bd6995f93809
SCV_ORD500C_PEP_SHA ?= 24d2cdbf448a0249e8dd7aac41c4e5bde4a23d16f6f5c677f774a614fec763e7
SCV_ORD500C_ORD500C_SHA ?= 5d731a17f496fd79106a9e4bbf93d391e9fac8ee88bd20e856ac4b9821eb8ee0
TRACE_FAULT = $(BUILD)/trace_fault
FAULT_GOLDEN = tests/golden/fault-trace
TRACE_SETS = $(BUILD)/trace_sets
TRACE_SETS_SMALL = $(BUILD)/trace_sets_small
TRACE_SMALL_OBJ = $(BUILD)/trace-small.o
SET_GOLDEN = tests/golden/trace-sets
TRACE_ALLOC_TEST = $(BUILD)/trace_alloc_test
TRACE_ALLOC_TRACE_OBJ = $(BUILD)/trace-alloc.o
TRACE_ALLOC_MACHINE_OBJ = $(BUILD)/machine-alloc.o
TRACE_ALLOC_HOOKS = src/trace_alloc_hooks.h
BITSET_OBJ = $(BUILD)/bitset.o
BITSET_TEST = $(BUILD)/bitset_test
BITSET_ALLOC_TEST = $(BUILD)/bitset_alloc_test
BITSET_MMAP_TEST = $(BUILD)/bitset_mmap_test
MACHINE_BITS_TEST = $(BUILD)/machine_bits_test
MACHINE_MEM = $(BUILD)/machine_mem

# task 110: boundary-helper, opaque-file-call and the boundary import text.
STUB_KINDS_OUT = $(BUILD)/stub-kinds
STUB_KINDS_ACCEPT = $(STUB_KINDS_OUT)/accept
STUB_KINDS_NEG = $(STUB_KINDS_OUT)/negative
STUB_KINDS_BENCH_OUT = $(STUB_KINDS_OUT)/bench
STUB_KINDS = $(BUILD)/stub_kinds
STUB_KINDS_GOLDEN = tests/golden/stub-kinds
STUB_KINDS_BENCH = $(BUILD)/stub_kinds_bench
SERVICE_DISPATCH_TEST = $(BUILD)/service_dispatch
ABI_RUNTIME_TEST = $(BUILD)/abi_runtime_test
# task 168: the _QRNX_DT_CVT service unit rows and native-evidence/acceptance
# scripts.
DT_CVT_TEST = $(BUILD)/dt_cvt
DT_CVT_ROWS = tests/dt_cvt/rows.tsv
DT_CVT_PROBE = $(CORPUS_ROOT)/runtime_dumps/2026-11-09/ord202y/README.md
STUBK_ART801_MANIFEST_SHA ?= 1856c92874265e9947d9fe15a05d1b61e6d4ea3fa18457f9158d373d296b361f
STUBK_COU200_MANIFEST_SHA ?= cc0d1e61f92e7467d068ef050729e3ef64ccbb000b1a575702801e992c8c7790
STUBK_OPM_MANIFEST_SHA ?= fdefdf746e5ba5e279e9955f75bfa4a125727de5805294187355dd8a5054de85
STUBK_ART202_MANIFEST_SHA ?= 5edc46bbf5075eb2ce31e9d6a62c52a7640bb41cf5193f872a04eac905cddd10
STUBK_ORD201_MANIFEST_SHA ?= 54559bfea42d3ef61d2390e0d2939820629728023a38dbdfc29b2eff5c11a30a
STUBK_ART801_PEP_SHA ?= 6a5483f941fe400d805ed52253ee36728d826f0eda47e5d7153c9f3031ffd2b8
STUBK_ART801_MAIN_SHA ?= ed52a5f7d5543df33e226c7c5af681a9f12bba6b47f7a262f2b7291907fd8495
STUBK_COU200_PEP_SHA ?= 69dc25ea10ac9c2b257d4a386c60bc82a18bb3e862e73dc9466643fb0c8354aa
STUBK_OPM_PEP_SHA ?= 4148ae09f3c3ce191447415f4615bad55a5d5754236c4a3b06b6497d67415c51
STUBK_ART202_PEP_SHA ?= 4a36d5c85db69a3e262857bfd7d87fb8274b8731a8ca55afa777b98fb4410e84
STUBK_ORD201_PEP_SHA ?= 7813ea7ce02a1dccfc3d197b967ad1e3efe54f74a6e3457ebc4c4a2e2fab7d15
STUBK_ORD201_ORD201_SHA ?= d0d5bd0aaa3e00568203113c98d880dc4a09136ba74205a3bfe8f6164cd690b2

# task 121: structured returns and call-site recording rules.
STRUCTURED_OUT = $(BUILD)/structured-rules
STRUCTURED_ACCEPT = $(STRUCTURED_OUT)/accept
STRUCTURED_NEG = $(STRUCTURED_OUT)/negative
STRUCTURED_BENCH_OUT = $(STRUCTURED_OUT)/bench
STRUCTURED_BENCH = $(BUILD)/structured_rules_bench
STRUCTURED_ART201_MANIFEST_SHA ?= e825f913875f9b86654c5ec1e63d8747d82a0d27072cc3be27bd2c3e5eb7dad1
STRUCTURED_ORD100_MANIFEST_SHA ?= 202fb71c8f66c27e45be5f0082c3ade472e1bfd6afed40676b8b72a391aed441
STRUCTURED_ART201_PEP_SHA ?= 5095a3db087e2ad1b31420386fb74e7457981dc0ec8926bd80882b9876467691
STRUCTURED_ORD100_PEP_SHA ?= 085d1c980b079ad179e978da705e643a1f6473ee4b93473da4cf5f44d884bc61

# task 124: record_buffers recording rules.
RECBUF_OUT = $(BUILD)/record-buffers
RECBUF_ACCEPT = $(RECBUF_OUT)/accept
RECBUF_NEG = $(RECBUF_OUT)/negative
RECBUF_BENCH_OUT = $(RECBUF_OUT)/bench
RECBUF_BENCH = $(BUILD)/record_buffers_bench
RECBUF_ORD101_MANIFEST_SHA ?= 9c96a79d6d1d4b93747890a548e11f2566a3946e15a67a07f4b7fc232f5061ee
RECBUF_ORD202_MANIFEST_SHA ?= 3812920b8dbdeb66b7fff27bbea67646a6596f030ab41a943dc4a9a8f30b7cea
RECBUF_ORD101_PEP_SHA ?= 7f07c69e9fd09f4f1b8d758f1be0affecad9adb4da5ca8d4624e41de6444a5b7
RECBUF_ORD101_ORD101_SHA ?= 0ae86ed886422f06a53031ed329115aa360ef6225a021a2155fb23f29c49bde5
RECBUF_ORD202_PEP_SHA ?= a3f4dc51f77303422537e6d83f06185954970a91414906d359a995aceef5e63d
RECBUF_ORD202_ORD202_SHA ?= fe34f85eae379b411a39c47e962b9d98ad83262df5f3072e888851815429e7c4

# task 87: the ADDART reference and its setup-input fixture
IMAGE_OBJ ?= $(CORPUS_ROOT)/objects/mcontobi/ADDART.obj
IMAGE_SETUP ?= $(CORPUS_ROOT)/reference/ADDART/setup.json
IMAGE_SETUP_SHA ?= $(CORPUS_ROOT)/reference/ADDART/setup.sha256
IMAGE_REF ?= $(CORPUS_ROOT)/reference/ADDART
IMAGE_OUT = $(BUILD)/image-addart
IMAGE_NEG = $(BUILD)/image-negative

# task 92: every image-builder program and its pinned setup fixture
IMAGE_ALL = $(BUILD)/image-all
IMAGE_NEG_ALL = $(BUILD)/image-negative-all

NEGATIVE = tests/negative/wrong-text.bin tests/negative/wrong-mnemonic.bin \
	tests/negative/wrong-reads.bin tests/negative/wrong-writes.bin \
	tests/negative/wrong-op.bin tests/negative/wrong-target.bin \
	tests/negative/wrong-flags.bin
MALFORMED = tests/malformed/truncated.bin \
	tests/malformed/oversized-sections.bin \
	tests/malformed/oversized-count.bin tests/malformed/bad-length.bin

.PHONY: all test test-negative conformance truncate fuzz alloc-fail \
	check-fast check-full check-fast-leak dt-cvt-test dt-cvt-evidence \
	dt-cvt-accept \
	harness-negative fuzz-negative fixtures addart addart-obj addart-bench \
	ile-init-test ile-init-negative addnum \
	addnum-negative addnum-bench log100 log100-negative log100-bench ord900 \
	ord900-negative ord900-bench addnum-obj log100-obj ord900-obj \
	obj11-negative obj11-bench obj-stops-a obj-stops obj-stops-bench \
	obj-rules-bench curruser-accept user-space-accept tracecmp-negative \
	cl-jobs cl-commands cl-commands-unit instruction-focus \
	cl-commands-sanitize cl-commands-asan cl-commands-bench \
	ord900-store ord900-store-test jobargs-negative \
	obj-negative obj-audit adapter-sets exec_case \
	stub-case stub-golden stub-diff stub-suite-negative stub-bench \
	recording-call-diff recording-call-bench diff asan ubsan clean image-addart \
	image-negative setup-export image-all image-negative-all comparator-negative \
	bench-coverage leak-check profile-t93 leakcheck sha-test scalar-check \
	reference-raw reference-raw-check image-compare image-suite \
	bench-modes-c provenance-negative beyond-eof-negative bench-modes-negative \
	run-child-test stderr-negative corpus-negative obj-goldens \
	provenance-c beyond-eof-c diff-negative golden-negative json-test \
	fixture-record-alloc returns-reparse record-store record-store-parse-all \
	record-store-bench ibmistore libibmstore libibmi ibmilib ibmitermd ibmic \
	libibmi-test libibmi-leak step2-test step2-leak step3a-test step3a-leak \
	step3b-test step3b-leak step3c-test step3c-leak step4-test step4-leak \
	step5-test step5-leak step6-test step6-leak step6-tsan step8-test step8-leak step9-test step9-leak step10-test step10-leak step11-test step11-leak step12-test step12-leak step13-test step13-leak step14-test step14-leak step15-test step15-leak step16-test step16-leak step17-test step17-leak step18-test step18-leak step19-test step19-leak step20-test step20-leak step21-test step21-leak step21-tsan step21-pg-live step22-test step22-leak step22-pg-live step23-test step23-leak step23-tsan step23-pg-live rpg-fixes-test rpg-fixes-leak fuzz-cleanroom fuzz-cleanroom-leak bench-runtime enterprise-corpus-test \
	dspf-test dspf-native ibmidsp \
	srvpgm-call \
	scv-boundary scv-boundary-negative scv-boundary-bench fault-trace stub-kinds \
	stub-kinds-negative stub-kinds-bench clean-ref refmat \
	refmat-negative gz-child-test trace-sets trace-alloc-test dis-golden \
	dis-golden-manifest-negative bitset-test machine-mem structured-rules \
	structured-rules-negative structured-rules-bench record-buffers \
	record-buffers-negative record-buffers-bench image-alloc-fail known-eq-test

# Gate inventories are kept as data so the POSIX runner can report and run
# the same member sets without duplicating target recipes.
CHECK_ONLY_STAGE ?=
CHECK_FAST_BUILD_TARGETS = all
CHECK_FAST_UNIT_TARGETS = json-test sha-test bitset-test machine-mem \
	dt-cvt-test \
	no-python fixture-record-alloc returns-reparse trace-alloc-test run-child-test \
	record-store service-dispatch-test service-dispatch-negative \
	abi-runtime-test libibmi-test step2-test step3a-test step3b-test \
	step3c-test step4-test step5-test step6-test step8-test step9-test step10-test step11-test step12-test step13-test step14-test step15-test step16-test step17-test step18-test step19-test step20-test step21-test step22-test step23-test rpg-fixes-test fuzz-cleanroom \
	tracecmp-negative native-layout-check cl-commands-unit instruction-focus \
	ord900-store-test sysconst-t159 dspf-test ile-init-negative known-eq-test
CHECK_FAST_GOLDEN_TARGETS = dis-golden diff stub-diff recording-call-diff \
	fault-trace trace-sets
CHECK_FAST_PROGRAM_TARGETS = reference-raw dt-cvt-evidence dt-cvt-accept \
	addart addart-obj addnum \
	addnum-obj log100 log100-obj ord900 ord900-obj obj-stops service-dispatch \
	setup-export curruser-accept user-space-accept cl-commands \
	ord900-store jobargs-negative progress ile-init-test
CHECK_FAST_LEAK_TARGETS = check-fast-leak cl-commands-asan
CHECK_FAST_TARGETS = $(CHECK_FAST_BUILD_TARGETS) $(CHECK_FAST_UNIT_TARGETS) \
	$(CHECK_FAST_GOLDEN_TARGETS) $(CHECK_FAST_PROGRAM_TARGETS) \
	$(CHECK_FAST_LEAK_TARGETS)

# Exact target inventory from the former gates18.sh hand-run gate.
CHECK_GATE18_TARGETS = reference-raw test json-test obj-goldens diff \
	diff-negative golden-negative addart addart-obj addnum addnum-negative \
	log100 log100-negative ord900 ord900-negative obj-negative stub-diff \
	recording-call-diff image-addart image-negative image-all \
	image-negative-all comparator-negative obj-audit sha-test scalar-check scv-boundary fault-trace \
	scv-boundary-negative stub-kinds stub-kinds-negative stub-suite-negative \
	refmat-negative addnum-bench gz-child-test run-child-test trace-sets \
	trace-alloc-test dis-golden dis-golden-manifest-negative bitset-test \
	machine-mem fuzz structured-rules structured-rules-negative \
	structured-rules-bench record-buffers record-buffers-negative \
	record-buffers-bench fixture-record-alloc returns-reparse addnum-obj \
	service-dispatch \
	log100-obj ord900-obj obj11-negative obj11-bench obj-stops obj-stops-a \
	obj-stops-bench obj-rules-bench image-alloc-fail leakcheck asan ubsan

CHECK_FULL_EXTRA_TARGETS = test-negative exec_case obj-stops-a leak-check \
	service-dispatch
CHECK_FULL_ACCEPT_TARGETS = \
	$(filter-out $(CHECK_FAST_TARGETS) leakcheck asan ubsan,$(CHECK_GATE18_TARGETS)) \
	$(CHECK_FULL_EXTRA_TARGETS)
CHECK_FULL_BENCH_TARGETS = addnum-bench obj-rules-bench obj-stops-bench \
	structured-rules-bench record-buffers-bench obj11-bench \
	service-dispatch-bench
CHECK_FULL_FAST_UNIT_TARGETS = $(filter-out $(CHECK_FULL_SANITIZER_TARGETS),$(CHECK_FAST_UNIT_TARGETS))
CHECK_FULL_FAST_GOLDEN_TARGETS = $(filter-out $(CHECK_FULL_SANITIZER_TARGETS),$(CHECK_FAST_GOLDEN_TARGETS))
CHECK_FULL_FAST_PROGRAM_TARGETS = $(filter-out $(CHECK_FULL_SANITIZER_TARGETS),$(CHECK_FAST_PROGRAM_TARGETS))
CHECK_FULL_FAST_LEAK_TARGETS =
CHECK_FULL_FAST_TARGETS = $(CHECK_FAST_BUILD_TARGETS) $(CHECK_FULL_FAST_UNIT_TARGETS) \
	$(CHECK_FULL_FAST_GOLDEN_TARGETS) $(CHECK_FULL_FAST_PROGRAM_TARGETS) \
	$(CHECK_FULL_FAST_LEAK_TARGETS)
CHECK_FULL_ACCEPT_RUN_TARGETS = $(sort $(filter-out \
	$(CHECK_FULL_BENCH_TARGETS) $(CHECK_FULL_FAST_TARGETS) \
	$(CHECK_FULL_SANITIZER_TARGETS),$(CHECK_FULL_ACCEPT_TARGETS)) \
	$(CHECK_FULL_BENCH_TARGETS))
CHECK_FULL_SANITIZER_TARGETS = test test-negative addart addart-obj addnum-obj \
	log100-obj ord900-obj obj11-negative obj-stops-a obj-stops obj-negative \
	obj-audit addnum addnum-negative log100 log100-negative ord900 leak-check \
	ord900-negative exec_case stub-diff recording-call-diff diff image-addart \
	image-negative image-all image-negative-all comparator-negative sha-test \
	provenance-c beyond-eof-c bench-modes-c provenance-negative \
	beyond-eof-negative bench-modes-negative run-child-test fuzz-sanitizer \
	diff-negative golden-negative structured-rules structured-rules-negative \
	record-buffers record-buffers-negative leakcheck-binaries check-fast-leak \
	json-test sha-test bitset-test machine-mem fixture-record-alloc \
	returns-reparse trace-alloc-test run-child-test service-dispatch-test \
	dis-golden diff stub-diff recording-call-diff fault-trace trace-sets \
	addnum log100 ord900 obj-stops service-dispatch cl-commands-sanitize \
	ord900-store-test ord900-store jobargs-negative dspf-test
GATE_CPU_CAP ?= 4
GATE_JOB_RSS_KIB ?= 1572864
GATE_MEMORY_RESERVE_KIB ?= 8388608
GATE_STAGE_JOBS ?= fast:1,full-normal:1,full-sanitizer:1
BENCH_RUNS ?= 14
BENCH_ADDNUM_RUNS ?= 5
BENCH_TARGETS = $(CHECK_FULL_BENCH_TARGETS)
CHECK_FULL_TARGETS = $(CHECK_FULL_FAST_TARGETS) $(CHECK_FULL_ACCEPT_RUN_TARGETS) \
	$(CHECK_FULL_SANITIZER_TARGETS)

.PHONY: bench
bench:
	$(MAKE) -j1 BENCH_RUNS=$(BENCH_RUNS) \
		BENCH_ADDNUM_RUNS=$(BENCH_ADDNUM_RUNS) $(BENCH_TARGETS)

ifneq ($(filter n,$(MAKEFLAGS)),)
check-fast check-full:
	@:
else
check-fast:
	GATE_CPU_CAP=$(GATE_CPU_CAP) GATE_JOB_RSS_KIB=$(GATE_JOB_RSS_KIB) \
	GATE_MEMORY_RESERVE_KIB=$(GATE_MEMORY_RESERVE_KIB) GATE_STAGE_JOBS='$(GATE_STAGE_JOBS)' \
	sh tests/check_gates.sh fast "$(abspath $(BUILD))" "$(MAKE)" \
		"$(CHECK_FAST_BUILD_TARGETS)" "$(CHECK_FAST_UNIT_TARGETS)" \
		"$(CHECK_FAST_GOLDEN_TARGETS)" "$(CHECK_FAST_PROGRAM_TARGETS)" \
		"$(CHECK_FAST_LEAK_TARGETS)" "$(CHECK_ONLY_STAGE)"

check-full:
	GATE_CPU_CAP=$(GATE_CPU_CAP) GATE_JOB_RSS_KIB=$(GATE_JOB_RSS_KIB) \
	GATE_MEMORY_RESERVE_KIB=$(GATE_MEMORY_RESERVE_KIB) GATE_STAGE_JOBS='$(GATE_STAGE_JOBS)' \
	sh tests/check_gates.sh full "$(abspath $(BUILD))" "$(MAKE)" \
		"$(CHECK_FAST_BUILD_TARGETS)" "$(CHECK_FULL_FAST_UNIT_TARGETS)" \
		"$(CHECK_FULL_FAST_GOLDEN_TARGETS)" "$(CHECK_FULL_FAST_PROGRAM_TARGETS)" \
		"$(CHECK_FULL_FAST_LEAK_TARGETS)" "$(CHECK_FULL_ACCEPT_RUN_TARGETS)" \
		"$(CHECK_FULL_SANITIZER_TARGETS)" \
		"$(CHECK_ONLY_STAGE)"
endif

check-fast-leak: $(RECORD_STORE_LEAK) materialize-objs
	@mkdir -p $(LEAK)
	$(MAKE) BUILD=$(LEAK) MKIMAGE=$(LEAK)/mkimage \
		CFLAGS="-O2 -g -std=c11 -Wall -Wextra -Werror -fsanitize=address,undefined -fno-omit-frame-pointer" \
		LDFLAGS="-fsanitize=address,undefined" \
		$(LEAK)/ppcrun $(LEAK)/service_dispatch $(LEAK)/dt_cvt
	@set -eu; \
	ASAN_OPTIONS=detect_leaks=1 $(LEAK)/ppcrun --fixture "$(REF)" \
		--entry PEP --trace $(LEAK)/check-fixture-PEP.json; \
	ASAN_OPTIONS=detect_leaks=1 $(LEAK)/ppcrun --fixture "$(REF)" \
		--entry ADDART --trace $(LEAK)/check-fixture-ADDART.json; \
	ASAN_OPTIONS=detect_leaks=1 $(LEAK)/ppcrun --obj "$(IMAGE_OBJ)" \
		--setup "$(IMAGE_SETUP)" --recording "$(REF)" --entry PEP \
		--trace $(LEAK)/check-obj-PEP.json; \
	ASAN_OPTIONS=detect_leaks=1 $(LEAK)/ppcrun --obj "$(IMAGE_OBJ)" \
		--setup "$(IMAGE_SETUP)" --recording "$(REF)" --entry ADDART \
		--trace $(LEAK)/check-obj-ADDART.json; \
	if ASAN_OPTIONS=detect_leaks=1 $(LEAK)/ppcrun --fixture "$(REF)" \
		--entry NO_SUCH_ENTRY >$(LEAK)/check-error.out 2>&1; then \
		echo "fast leak check accepted an invalid entry"; exit 1; \
	else rc=$$?; cat $(LEAK)/check-error.out; test $$rc -eq 1; fi; \
	ASAN_OPTIONS=detect_leaks=1 $(LEAK)/service_dispatch; \
	ASAN_OPTIONS=detect_leaks=1 $(LEAK)/service_dispatch --negative; \
	ASAN_OPTIONS=detect_leaks=1 $(LEAK)/dt_cvt $(DT_CVT_ROWS); \
	ASAN_OPTIONS=detect_leaks=1 $(MAKE) BUILD=$(LEAK) MKIMAGE=$(LEAK)/mkimage \
		CFLAGS="-O2 -g -std=c11 -Wall -Wextra -Werror -fsanitize=address,undefined -fno-omit-frame-pointer" \
		LDFLAGS="-fsanitize=address,undefined" user-space-accept; \
	ASAN_OPTIONS=detect_leaks=1 $(RECORD_STORE_LEAK)

# The real command path (r4 read, name resolution, named stop) under the
# same ASan binary the fast leak stage builds.
cl-commands-asan: check-fast-leak tests/cl_jobs.sh
	sh tests/cl_jobs.sh --work $(abspath $(LEAK)/cl-asan) >/dev/null
	@set -eu; rc=0; \
	ASAN_OPTIONS=detect_leaks=1 $(LEAK)/ppcrun \
		--obj ../objects/mcontobi/ORD100C2.obj \
		--setup "$(REFERENCE)/ORD100C2/setup.json" \
		--setup-sha256 "$$(cut -d' ' -f1 $(REFERENCE)/ORD100C2/setup.sha256)" \
		--recording "$(REF_RAW)/ORD100C2" --entry PEP \
		--cl-job "$(LEAK)/cl-asan/jobs/ORD100C2.job" \
		--trace "$(LEAK)/cl-asan/ORD100C2.json" \
		>"$(LEAK)/cl-asan/ORD100C2.out" 2>"$(LEAK)/cl-asan/ORD100C2.err" \
		|| rc=$$?; \
	test $$rc -eq 1; \
	if grep -E 'LeakSanitizer|AddressSanitizer|UndefinedBehaviorSanitizer|runtime error' \
		"$(LEAK)/cl-asan/ORD100C2.err"; then \
		echo "cl-commands-asan: sanitizer diagnostic"; exit 1; fi

all: $(DIS) $(LIB) $(LIBIBMI) $(IBMILIB) $(IBMITERMD) $(IBMIC) $(RUN) $(CMP) $(OBJDUMP) $(MKIMAGE) $(RECORD_STORE_LIB) \
	$(RECORD_STORE_CLI) $(IBMI_DSP_LIB) $(IBMIDSP) materialize-objs

$(BUILD):
	mkdir -p $(BUILD)

$(OBJ): src/decode.c include/ppc_decode.h | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) -c -o $@ src/decode.c

$(BUILD)/json.o: src/json.c include/ppc_json.h | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) -c -o $@ src/json.c

$(BUILD)/sha256.o: src/sha256.c include/ppc_sha256.h | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) -c -o $@ src/sha256.c

$(BUILD)/ibmi_dds.o: src/ibmi_dds.c include/ibmi_store.h include/ibmi_dsp.h \
		include/ppc_sha256.h | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) -c -o $@ src/ibmi_dds.c

$(BUILD)/ibmi_store.o: src/ibmi_store.c include/ibmi_store.h \
		include/ppc_json.h include/ppc_sha256.h | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) -c -o $@ src/ibmi_store.c

$(RECORD_STORE_LIB): $(RECORD_STORE_OBJECTS)
	$(AR) $(ARFLAGS) $@ $(RECORD_STORE_OBJECTS)

$(GZ_CHILD_OBJ): src/gz_child.c include/ppc_gz_child.h | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) -c -o $@ src/gz_child.c

$(SHA_TEST): tests/sha256_test.c $(BUILD)/sha256.o include/ppc_sha256.h \
		| $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) -o $@ tests/sha256_test.c \
		$(BUILD)/sha256.o $(LDFLAGS)

sha-test: $(SHA_TEST)
	$(SHA_TEST)

$(RECORD_STORE_TEST): tests/record_store_test.c $(RECORD_STORE_SOURCES) \
		include/ibmi_store.h include/ppc_json.h include/ppc_sha256.h | $(BUILD)
	$(CC) $(CPPFLAGS) -DIBMI_STORE_TESTING $(CFLAGS) -o $@ \
		tests/record_store_test.c $(RECORD_STORE_SOURCES) $(LDFLAGS)


$(RECORD_STORE_CLI): src/ibmistore.c $(RECORD_STORE_LIB) \
		include/ibmi_store.h include/ppc_json.h include/ppc_sha256.h | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) -o $@ src/ibmistore.c \
		$(RECORD_STORE_LIB) $(LDFLAGS)

$(BUILD)/dds_layout_tsv: tests/dds_layout_tsv.c $(RECORD_STORE_SOURCES) \
		include/ibmi_store.h include/ppc_json.h include/ppc_sha256.h | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) -o $@ tests/dds_layout_tsv.c \
		$(RECORD_STORE_SOURCES) $(LDFLAGS)

# The full McOnTobi DDS set lives in the repository's ignored .work tree.
# Resolve it from this Makefile's own directory, not from the caller's working
# directory, so the same value is correct in c/ and once merged into main.
# A linked worktree has no .work of its own; pass MCONTOBI_DIR to point at the
# checkout that keeps the ignored sources.
MCONTOBI_BASE := $(dir $(lastword $(MAKEFILE_LIST)))
MCONTOBI_DIR ?= $(firstword $(wildcard \
	$(abspath $(MCONTOBI_BASE)../.work/McOnTobi) \
	$(abspath $(MCONTOBI_BASE)../../../.work/McOnTobi) \
	$(abspath $(MCONTOBI_BASE)../../.work/McOnTobi)))

.PHONY: native-layout-check
native-layout-check: $(BUILD)/dds_layout_tsv
	sh tests/native_layout_gate.sh ../runtime_dumps/2026-11-15/sql-catalog \
		../reference/native/layouts.tsv ../reference/native/keys.tsv \
		$(BUILD)/dds_layout_tsv tests/native_layout $(MCONTOBI_DIR)

$(RECORD_STORE_BENCH): tests/record_store_bench.c $(RECORD_STORE_LIB) \
		include/ibmi_store.h include/ppc_sha256.h | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) -o $@ tests/record_store_bench.c \
		$(RECORD_STORE_LIB) $(LDFLAGS)

# When LEAK and BUILD resolve to the same path, RECORD_STORE_LEAK aliases
# RECORD_STORE_TEST. Let the ordinary BUILD rule own the combined sanitizer
# target; retain this ASan-only binary for check-fast.
ifneq ($(abspath $(LEAK)),$(abspath $(BUILD)))
$(RECORD_STORE_LEAK): tests/record_store_test.c $(RECORD_STORE_SOURCES) \
		include/ibmi_store.h include/ppc_json.h include/ppc_sha256.h
	@mkdir -p $(dir $@)
	$(CC) $(CPPFLAGS) -DIBMI_STORE_TESTING \
		-O1 -g -std=c11 -Wall -Wextra -Werror -fsanitize=address \
		-fno-omit-frame-pointer -o $@ tests/record_store_test.c \
		$(RECORD_STORE_SOURCES) -fsanitize=address
endif

$(BUILD)/ibmi_dsp.o: src/ibmi_dsp.c include/ibmi_dsp.h include/ibmi_store.h \
		src/ebcdic_tables.h | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) -c -o $@ src/ibmi_dsp.c

$(IBMI_DSP_LIB): $(IBMI_DSP_OBJECTS)
	$(AR) $(ARFLAGS) $@ $(IBMI_DSP_OBJECTS)

$(IBMIDSP): src/ibmidsp.c $(IBMI_DSP_LIB) include/ibmi_dsp.h \
		include/ibmi_store.h | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) -o $@ src/ibmidsp.c \
		$(IBMI_DSP_LIB) $(LDFLAGS)

$(DSPF_TEST): tests/dspf_test.c $(IBMI_DSP_SOURCES) include/ibmi_dsp.h \
		include/ibmi_store.h | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) -o $@ tests/dspf_test.c \
		$(IBMI_DSP_SOURCES) $(LDFLAGS)

$(DSPF_NATIVE): tests/dspf_native.c $(IBMI_DSP_SOURCES) \
		include/ibmi_dsp.h include/ibmi_store.h include/ppc_sha256.h | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) -o $@ tests/dspf_native.c \
		$(IBMI_DSP_SOURCES) $(LDFLAGS)

dspf-native: $(DSPF_NATIVE)
	$(DSPF_NATIVE) --check

$(MCONSJLENNON_TEST): tests/mconsjlennon_test.c $(RUN_OBJ) $(OBJ) \
		include/ibmi_dsp.h include/ibmi_savf.h include/ppc_run_obj.h | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) -o $@ tests/mconsjlennon_test.c \
		$(RUN_OBJ) $(OBJ) $(LDFLAGS) -ldl

mconsjlennon-test: $(MCONSJLENNON_TEST)
	$(MCONSJLENNON_TEST)

mconsjlennon-leak:
	@mkdir -p $(LEAK)
	$(MAKE) BUILD=$(LEAK) MKIMAGE=$(LEAK)/mkimage \
		CFLAGS="-O2 -g -std=c11 -Wall -Wextra -Werror -fsanitize=address,undefined -fno-omit-frame-pointer" \
		LDFLAGS="-fsanitize=address,undefined" \
		$(LEAK)/mconsjlennon_test
	ASAN_OPTIONS=detect_leaks=1 $(LEAK)/mconsjlennon_test

LIB_RUN_UNIT = $(BUILD)/lib_run_unit

$(LIB_RUN_UNIT): tests/lib_run_unit.c $(RUN_OBJ) $(OBJ) \
		include/ibmi_lib.h include/ibmi_obj.h include/ppc_machine.h \
		include/ppc_run_obj.h | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) -o $@ tests/lib_run_unit.c \
		$(RUN_OBJ) $(OBJ) $(LDFLAGS) -ldl

.PHONY: lib-run-test lib-run-leak
lib-run-test: $(LIB_RUN_UNIT) $(RUN) $(RECORD_STORE_CLI) progress-files
	$(LIB_RUN_UNIT)
	sh tests/lib_run_accept.sh --ppcrun $(RUN) --work $(BUILD)/lib-run-accept \
		--ibmistore $(RECORD_STORE_CLI)

lib-run-leak: $(RECORD_STORE_CLI) progress-files
	@mkdir -p $(LEAK)
	$(MAKE) BUILD=$(LEAK) MKIMAGE=$(LEAK)/mkimage \
		CFLAGS="-O2 -g -std=c11 -Wall -Wextra -Werror -fsanitize=address,undefined -fno-omit-frame-pointer" \
		LDFLAGS="-fsanitize=address,undefined" \
		$(LEAK)/lib_run_unit $(LEAK)/ppcrun
	ASAN_OPTIONS=detect_leaks=1 UBSAN_OPTIONS=halt_on_error=1 $(LEAK)/lib_run_unit
	ASAN_OPTIONS=detect_leaks=1 UBSAN_OPTIONS=halt_on_error=1 \
		sh tests/lib_run_accept.sh --ppcrun $(LEAK)/ppcrun \
		--work $(LEAK)/lib-run-accept --ibmistore $(RECORD_STORE_CLI)

dspf-test: $(DSPF_TEST) $(DSPF_NATIVE) $(IBMIDSP)
	@if [ ! -f "$(CORPUS_ROOT)/c/tests/dspf/ORD100D.DSPF.dds" ]; then \
		echo "dspf-test: [skip: external PUB400 DSPF fixtures not mounted; set IBMI_CORPUS_DIR]"; \
		exit 0; \
	fi; \
	set -eu; \
	DSPF_FIXTURE_DIR="$(CORPUS_ROOT)/c/tests/dspf" $(DSPF_TEST); \
	sh tests/dspf_cli_test.sh $(IBMIDSP) "$(CORPUS_ROOT)/c/tests/dspf"; \
	$(DSPF_NATIVE) --dir "$(CORPUS_ROOT)/c/tests/dspf" \
		--recording "$(CORPUS_ROOT)/runtime_dumps/2026-11-16/session3/screens-5250.jsonl" \
		--check; \
	sh tests/dspf_native_render.sh $(IBMIDSP) "$(CORPUS_ROOT)/c/tests/dspf"; \
	sh tests/dspf_feedback_check.sh \
		"$(CORPUS_ROOT)/runtime_dumps/2026-11-16/session3/dumps" \
		"$(CORPUS_ROOT)/c/tests/dspf/native-feedback.tsv"

ibmidsp: $(IBMIDSP)

record-store: $(RECORD_STORE_TEST) $(RECORD_STORE_CLI)
	$(RECORD_STORE_TEST)
	sh tests/record_store_cli_test.sh $(RECORD_STORE_CLI) $(BUILD)

record-store-bench: $(RECORD_STORE_BENCH)
	sh tests/record_store_bench.sh $(RECORD_STORE_BENCH) \
		$(BUILD)/record-store-bench.tsv

record-store-parse-all: $(RECORD_STORE_TEST)
	@if [ ! -d ../.work/McOnTobi ]; then \
		echo "SKIPPED: all-McOnTobi DDS parse (ignored sources absent: ../.work/McOnTobi)"; \
	else $(RECORD_STORE_TEST) --parse-all; fi

ibmistore: $(RECORD_STORE_CLI)

libibmstore: $(RECORD_STORE_LIB)

# task 97: C-only runner for the frozen object-parser goldens.
$(OBJ_GOLDEN): tests/obj_golden.c $(BUILD)/json.o $(BUILD)/sha256.o \
		$(RUN_CHILD_OBJ) tests/run_child.h include/ppc_json.h \
		include/ppc_sha256.h | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) -o $@ tests/obj_golden.c \
		$(BUILD)/json.o $(BUILD)/sha256.o $(RUN_CHILD_OBJ) $(LDFLAGS)

# Focused parser check with no Python in the recipe.  Goldens are frozen from
# the Python reference archived at tag python-reference; new expectations come
# from native evidence.
obj-goldens: $(OBJ_GOLDEN) $(OBJDUMP)
	$(OBJ_GOLDEN) valid --objdump $(OBJDUMP) --root .. \
		--work $(BUILD)/obj-golden
	$(OBJ_GOLDEN) truncate --objdump $(OBJDUMP) --root .. \
		--work $(BUILD)/obj-golden

# task 101: JSON parser behavior, arena statistics and the allocation-failure
# sweep.  The test-only macro adds the counters and injection hook; the
# production json.o is never built with it.
$(JSON_TEST): tests/json_test.c src/json.c include/ppc_json.h | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) -DPPC_JSON_TEST_ALLOC -o $@ \
		tests/json_test.c src/json.c $(LDFLAGS)

json-test: $(JSON_TEST)
	$(JSON_TEST)

# task 124 fix: record-buffer parser ownership under allocation failure.
# The test-only macro makes the record-buffer allocator return NULL so the
# sweep exercises every partial-parse destructor path; every other fixture
# allocation keeps the fatal xcalloc policy.
$(FIXTURE_RECORD_ALLOC_OBJ): src/fixture.c include/ppc_machine.h \
		include/ppc_json.h | $(BUILD)
	$(CC) $(CPPFLAGS) -DPPC_FIXTURE_TEST_ALLOC $(CFLAGS) -c -o $@ \
		src/fixture.c

$(FIXTURE_RECORD_ALLOC): tests/fixture_record_alloc.c \
		$(FIXTURE_RECORD_ALLOC_OBJ) $(BUILD)/json.o $(BUILD)/sha256.o \
		$(BUILD)/machine.o $(BUILD)/bitset.o $(STUBS_OBJ) $(CL_OBJ) $(BUILD)/trace.o \
		$(BUILD)/audit.o $(BUILD)/decode.o include/ppc_machine.h \
		include/ppc_json.h | $(BUILD)
	$(CC) $(CPPFLAGS) -DPPC_FIXTURE_TEST_ALLOC $(CFLAGS) -o $@ \
		tests/fixture_record_alloc.c $(FIXTURE_RECORD_ALLOC_OBJ) \
		$(BUILD)/json.o $(BUILD)/sha256.o $(BUILD)/machine.o $(BUILD)/bitset.o \
		$(STUBS_OBJ) $(CL_OBJ) $(BUILD)/trace.o $(BUILD)/audit.o \
		$(BUILD)/decode.o $(LDFLAGS) -ldl

fixture-record-alloc: $(FIXTURE_RECORD_ALLOC)
	$(FIXTURE_RECORD_ALLOC)

# task 124 fix 2: replacing a nonempty return with a valid zero-length one
# must free the old buffers; the sequence is checked under LSan.
$(RETURNS_REPARSE): tests/returns_reparse.c $(BUILD)/json.o \
		$(BUILD)/sha256.o $(BUILD)/fixture.o $(BUILD)/machine.o $(BUILD)/bitset.o \
		$(STUBS_OBJ) $(CL_OBJ) $(BUILD)/trace.o $(BUILD)/audit.o \
		$(BUILD)/decode.o include/ppc_machine.h include/ppc_json.h \
		| $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) -o $@ tests/returns_reparse.c \
		$(BUILD)/json.o $(BUILD)/sha256.o $(BUILD)/fixture.o \
		$(BUILD)/machine.o $(BUILD)/bitset.o $(STUBS_OBJ) $(CL_OBJ) $(BUILD)/trace.o \
		$(BUILD)/audit.o $(BUILD)/decode.o $(LDFLAGS) -ldl

returns-reparse: $(RETURNS_REPARSE)
	$(RETURNS_REPARSE)

# Scalar-only build switch: compile out the SHA-NI dispatch entirely and
# check the vectors, ADDART traces and image comparisons with the fallback.
scalar-check:
	$(MAKE) BUILD=$(BUILD)/scalar MKIMAGE=$(BUILD)/scalar/mkimage \
		CFLAGS="$(CFLAGS) -DPPC_SHA256_SCALAR_ONLY" \
		sha-test addnum addart addart-obj image-addart image-all \
		image-negative-all comparator-negative

$(BUILD)/fixture.o: src/fixture.c include/ppc_fixture.h include/ppc_machine.h \
		include/ppc_decode.h include/ppc_json.h include/ppc_sha256.h include/ppc_audit.h | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) -c -o $@ src/fixture.c

$(BUILD)/audit.o: src/audit.c include/ppc_audit.h include/ppc_decode.h | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) -c -o $@ src/audit.c

$(BUILD)/bitset.o: src/bitset.c include/ppc_machine.h | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) -c -o $@ src/bitset.c

$(BUILD)/machine.o: src/machine.c include/ppc_machine.h \
		include/ppc_decode.h $(TRACE_ALLOC_HOOKS) | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) -c -o $@ src/machine.c

$(TRACE_ALLOC_MACHINE_OBJ): src/machine.c include/ppc_machine.h \
		include/ppc_decode.h $(TRACE_ALLOC_HOOKS) | $(BUILD)
	$(CC) $(CPPFLAGS) -DPPC_TRACE_TESTING $(CFLAGS) -c -o $@ src/machine.c

$(BUILD)/stubs.o: src/stubs.c include/ppc_machine.h include/ppc_stubs_internal.h \
		include/ppc_json.h include/ibmi_cl.h include/ibmi_dec.h \
		include/ibmi_dt.h include/ibmi_msgq.h include/ibmi_name.h \
		include/ibmi_store_ops.h src/ebcdic_tables.h | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) -c -o $@ src/stubs.c

$(BUILD)/ppc_sql.o: src/ppc_sql.c include/ppc_stubs_internal.h \
		include/ppc_machine.h include/ibmi_dec.h include/ibmi_dt.h \
		include/ibmi_sql.h include/ibmi_store.h | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) -c -o $@ src/ppc_sql.c

$(BUILD)/ibmi_dec.o: src/ibmi_dec.c include/ibmi_dec.h | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) -c -o $@ src/ibmi_dec.c

$(BUILD)/ibmi_dt.o: src/ibmi_dt.c include/ibmi_dt.h src/ebcdic_tables.h \
		| $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) -c -o $@ src/ibmi_dt.c

$(BUILD)/ibmi_msgq.o: src/ibmi_msgq.c include/ibmi_msgq.h src/ebcdic_tables.h \
		| $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) -c -o $@ src/ibmi_msgq.c

$(BUILD)/ibmi_sql.o: src/ibmi_sql.c include/ibmi_sql.h include/ibmi_store.h \
		include/ibmi_store_ops.h include/ibmi_dec.h include/ibmi_dt.h \
		src/ebcdic_tables.h | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) -c -o $@ src/ibmi_sql.c

$(BUILD)/ibmi_store_ops.o: src/ibmi_store_ops.c include/ibmi_store_ops.h \
		include/ibmi_store.h include/ppc_json.h src/ebcdic_tables.h | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) -c -o $@ src/ibmi_store_ops.c

$(BUILD)/ibmi_job.o: src/ibmi_job.c include/ibmi_job.h include/ibmi_dsp.h \
		include/ibmi_lib.h include/ibmi_msgq.h include/ibmi_store_ops.h \
		include/ibmi_store.h | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) -c -o $@ src/ibmi_job.c

$(BUILD)/ibmi_term.o: src/ibmi_term.c include/ibmi_term.h include/ibmi_dsp.h \
		include/ibmi_store.h include/ppc_json.h src/ebcdic_tables.h | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) -c -o $@ src/ibmi_term.c

$(BUILD)/ibmi_ile_rt.o: src/ibmi_ile_rt.c include/ibmi_ile_rt.h \
		include/ibmi_dec.h include/ibmi_dt.h include/ibmi_job.h \
		include/ibmi_dsp.h include/ibmi_savf_dspf.h include/ibmi_sql.h \
		include/ibmi_store.h include/ibmi_store_ops.h include/ibmi_lib.h \
		include/ibmi_msgq.h include/ibmi_splf.h include/ibmi_build.h \
		src/ebcdic_tables.h | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) -c -o $@ src/ibmi_ile_rt.c

$(BUILD)/ibmi_ir.o: src/ibmi_ir.c include/ibmi_ir.h include/ibmi_job.h \
		| $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) -c -o $@ src/ibmi_ir.c

$(BUILD)/ibmi_rpg_fe.o: src/ibmi_rpg_fe.c include/ibmi_ir.h include/ibmi_job.h \
		include/ibmi_lib.h include/ibmi_store.h include/ibmi_dsp.h \
		include/ibmi_savf_dspf.h include/ibmi_splf.h | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) -c -o $@ src/ibmi_rpg_fe.c

$(BUILD)/ibmi_c_emit.o: src/ibmi_c_emit.c include/ibmi_ir.h \
		include/ibmi_ile_rt.h include/ibmi_dec.h include/ibmi_splf.h | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) -c -o $@ src/ibmi_c_emit.c

$(BUILD)/ibmi_splf.o: src/ibmi_splf.c include/ibmi_splf.h \
		include/ibmi_store_ops.h include/ibmi_store.h | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) -c -o $@ src/ibmi_splf.c

$(BUILD)/ibmi_batch.o: src/ibmi_batch.c include/ibmi_batch.h \
		include/ibmi_store_ops.h include/ibmi_store.h | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) -c -o $@ src/ibmi_batch.c

$(BUILD)/ibmi_build.o: src/ibmi_build.c include/ibmi_build.h include/ibmi_ir.h \
		include/ibmi_job.h include/ibmi_dec.h include/ibmi_dsp.h \
		include/ibmi_lib.h include/ibmi_msgq.h include/ibmi_sql.h \
		include/ibmi_store.h include/ibmi_store_ops.h \
		include/ibmi_splf.h include/ibmi_batch.h | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) -c -o $@ src/ibmi_build.c

$(BUILD)/ibmi_rpc.o: src/ibmi_rpc.c include/ibmi_rpc.h include/ibmi_build.h \
		include/ibmi_ile_rt.h include/ibmi_job.h include/ibmi_dec.h \
		include/ibmi_sql.h include/ibmi_store.h include/ibmi_store_ops.h \
		include/ibmi_splf.h include/ibmi_batch.h | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) -c -o $@ src/ibmi_rpc.c

$(LIBIBMI): $(LIBIBMI_OBJ)
	$(AR) $(ARFLAGS) $@ $(LIBIBMI_OBJ)

libibmi: $(LIBIBMI)

$(IBMILIB): src/ibmilib.c $(LIBIBMI) include/ibmi_lib.h include/ibmi_sql.h \
		include/ibmi_store_ops.h include/ibmi_build.h | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) -o $@ src/ibmilib.c \
		-Wl,--export-dynamic -Wl,--whole-archive $(LIBIBMI) \
		-Wl,--no-whole-archive $(LDFLAGS) -ldl -pthread

ibmilib: $(IBMILIB)

$(IBMITERMD): src/ibmitermd.c $(LIBIBMI) include/ibmi_dsp.h include/ibmi_job.h \
		include/ibmi_lib.h include/ibmi_msgq.h include/ibmi_sql.h \
		include/ibmi_store_ops.h include/ibmi_term.h include/ibmi_build.h \
		include/ibmi_rpc.h include/ppc_json.h | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) -o $@ src/ibmitermd.c \
		-Wl,--export-dynamic -Wl,--whole-archive $(LIBIBMI) \
		-Wl,--no-whole-archive $(LDFLAGS) -ldl -pthread

ibmitermd: $(IBMITERMD)

$(IBMIC): src/ibmic.c $(LIBIBMI) include/ibmi_ir.h include/ibmi_ile_rt.h \
		include/ibmi_job.h include/ibmi_lib.h | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) -o $@ src/ibmic.c \
		-Wl,--export-dynamic -Wl,--whole-archive $(LIBIBMI) \
		-Wl,--no-whole-archive $(LDFLAGS) -ldl -pthread

ibmic: $(IBMIC)

$(LIBIBMI_TEST): tests/libibmi_test.c $(LIBIBMI) include/ibmi_dec.h \
		include/ibmi_dt.h include/ibmi_msgq.h include/ibmi_dsp.h \
		include/ibmi_sql.h include/ibmi_lib.h include/ibmi_store.h \
		src/ebcdic_tables.h | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) -o $@ tests/libibmi_test.c $(LIBIBMI) \
		-Wl,--wrap=malloc -Wl,--wrap=calloc -Wl,--wrap=realloc $(LDFLAGS) -ldl

libibmi-test: $(LIBIBMI_TEST) $(RUN)
	$(LIBIBMI_TEST) --root $(CORPUS_ROOT) --ppcrun $(RUN)

libibmi-leak:
	@mkdir -p $(LEAK)
	$(MAKE) BUILD=$(LEAK) MKIMAGE=$(LEAK)/mkimage \
		CFLAGS="-O2 -g -std=c11 -Wall -Wextra -Werror -fsanitize=address,undefined -fno-omit-frame-pointer" \
		LDFLAGS="-fsanitize=address,undefined" \
		$(LEAK)/libibmi_test $(LEAK)/ppcrun
	ASAN_OPTIONS=detect_leaks=1 UBSAN_OPTIONS=halt_on_error=1 \
		$(LEAK)/libibmi_test --root $(CORPUS_ROOT) --ppcrun $(LEAK)/ppcrun

$(STEP2_TEST): tests/step2_test.c $(LIBIBMI) include/ibmi_dec.h \
		include/ibmi_dt.h include/ibmi_msgq.h include/ibmi_dsp.h \
		include/ibmi_sql.h include/ibmi_lib.h include/ibmi_store.h \
		include/ibmi_store_ops.h include/ibmi_job.h include/ibmi_term.h \
		include/ppc_json.h src/ebcdic_tables.h | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) -o $@ tests/step2_test.c \
		-Wl,--export-dynamic -Wl,--whole-archive $(LIBIBMI) \
		-Wl,--no-whole-archive -Wl,--wrap=malloc -Wl,--wrap=calloc \
		-Wl,--wrap=realloc $(LDFLAGS) -ldl

step2-test: $(STEP2_TEST) $(RUN) $(IBMITERMD)
	$(STEP2_TEST) --root .. --ppcrun $(RUN) --ibmitermd $(IBMITERMD) --cc "$(CC)"

step2-leak:
	@mkdir -p $(LEAK)
	$(MAKE) BUILD=$(LEAK) MKIMAGE=$(LEAK)/mkimage \
		CFLAGS="-O2 -g -std=c11 -Wall -Wextra -Werror -fsanitize=address,undefined -fno-omit-frame-pointer" \
		LDFLAGS="-fsanitize=address,undefined" \
		$(LEAK)/step2_test $(LEAK)/ppcrun $(LEAK)/ibmitermd
	ASAN_OPTIONS=detect_leaks=1 UBSAN_OPTIONS=halt_on_error=1 \
		$(LEAK)/step2_test --root .. --ppcrun $(LEAK)/ppcrun \
		--ibmitermd $(LEAK)/ibmitermd --cc "$(CC)"

$(STEP3A_TEST): tests/step3a_test.c $(LIBIBMI) include/ibmi_build.h \
		include/ibmi_dec.h include/ibmi_dt.h include/ibmi_msgq.h \
		include/ibmi_dsp.h include/ibmi_sql.h include/ibmi_lib.h \
		include/ibmi_store.h include/ibmi_store_ops.h include/ibmi_job.h \
		include/ibmi_term.h include/ppc_json.h src/ebcdic_tables.h | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) -o $@ tests/step3a_test.c \
		-Wl,--export-dynamic -Wl,--whole-archive $(LIBIBMI) \
		-Wl,--no-whole-archive $(LDFLAGS) -ldl

step3a-test: $(STEP3A_TEST) $(RUN) $(IBMITERMD) $(IBMILIB)
	$(STEP3A_TEST) --root .. --ppcrun $(RUN) --ibmitermd $(IBMITERMD) \
		--ibmilib $(IBMILIB) --cc "$(CC)"

step3a-leak:
	@mkdir -p $(LEAK)
	$(MAKE) BUILD=$(LEAK) MKIMAGE=$(LEAK)/mkimage \
		CFLAGS="-O2 -g -std=c11 -Wall -Wextra -Werror -fsanitize=address,undefined -fno-omit-frame-pointer" \
		LDFLAGS="-fsanitize=address,undefined" \
		$(LEAK)/step3a_test $(LEAK)/ppcrun $(LEAK)/ibmitermd $(LEAK)/ibmilib
	ASAN_OPTIONS=detect_leaks=1 UBSAN_OPTIONS=halt_on_error=1 \
		$(LEAK)/step3a_test --root .. --ppcrun $(LEAK)/ppcrun \
		--ibmitermd $(LEAK)/ibmitermd --ibmilib $(LEAK)/ibmilib --cc "$(CC)"

$(STEP3B_TEST): tests/step3b_test.c $(LIBIBMI) include/ibmi_build.h \
		include/ibmi_ile_rt.h include/ibmi_ir.h include/ibmi_dec.h \
		include/ibmi_dt.h include/ibmi_msgq.h include/ibmi_dsp.h \
		include/ibmi_savf_dspf.h include/ibmi_sql.h include/ibmi_lib.h \
		include/ibmi_store.h include/ibmi_store_ops.h include/ibmi_job.h \
		include/ibmi_term.h include/ppc_json.h src/ebcdic_tables.h | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) -o $@ tests/step3b_test.c \
		-Wl,--export-dynamic -Wl,--whole-archive $(LIBIBMI) \
		-Wl,--no-whole-archive -Wl,--wrap=malloc -Wl,--wrap=calloc \
		-Wl,--wrap=realloc $(LDFLAGS) -ldl

step3b-test: $(STEP3B_TEST) $(RUN) $(IBMIC)
	$(STEP3B_TEST) --root .. --ppcrun $(RUN) --ibmic $(IBMIC) --cc "$(CC)"

step3b-leak:
	@mkdir -p $(LEAK)
	$(MAKE) BUILD=$(LEAK) MKIMAGE=$(LEAK)/mkimage \
		CFLAGS="-O2 -g -std=c11 -Wall -Wextra -Werror -fsanitize=address,undefined -fno-omit-frame-pointer" \
		LDFLAGS="-fsanitize=address,undefined" \
		$(LEAK)/step3b_test $(LEAK)/ppcrun $(LEAK)/ibmic
	ASAN_OPTIONS=detect_leaks=1 UBSAN_OPTIONS=halt_on_error=1 \
		$(LEAK)/step3b_test --root .. --ppcrun $(LEAK)/ppcrun \
		--ibmic $(LEAK)/ibmic --cc "$(CC)"

$(STEP3C_TEST): tests/step3c_test.c $(LIBIBMI) include/ibmi_build.h \
		include/ibmi_ile_rt.h include/ibmi_ir.h include/ibmi_dec.h \
		include/ibmi_dt.h include/ibmi_msgq.h include/ibmi_dsp.h \
		include/ibmi_savf_dspf.h include/ibmi_sql.h include/ibmi_lib.h \
		include/ibmi_store.h include/ibmi_store_ops.h include/ibmi_job.h \
		include/ibmi_term.h include/ppc_json.h src/ebcdic_tables.h | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) -o $@ tests/step3c_test.c \
		-Wl,--export-dynamic -Wl,--whole-archive $(LIBIBMI) \
		-Wl,--no-whole-archive -Wl,--wrap=malloc -Wl,--wrap=calloc \
		-Wl,--wrap=realloc $(LDFLAGS) -ldl

step3c-test: $(STEP3C_TEST) $(IBMIC)
	$(STEP3C_TEST) --root .. --ibmic $(IBMIC) --cc "$(CC)"

step3c-leak:
	@mkdir -p $(LEAK)
	$(MAKE) BUILD=$(LEAK) MKIMAGE=$(LEAK)/mkimage \
		CFLAGS="-O2 -g -std=c11 -Wall -Wextra -Werror -fsanitize=address,undefined -fno-omit-frame-pointer" \
		LDFLAGS="-fsanitize=address,undefined" \
		$(LEAK)/step3c_test $(LEAK)/ibmic
	ASAN_OPTIONS=detect_leaks=1 UBSAN_OPTIONS=halt_on_error=1 \
		$(LEAK)/step3c_test --root .. --ibmic $(LEAK)/ibmic --cc "$(CC)"

$(STEP4_TEST): tests/step4_test.c $(LIBIBMI) include/ibmi_rpc.h \
		include/ibmi_build.h include/ibmi_ile_rt.h include/ibmi_dec.h \
		include/ibmi_msgq.h include/ibmi_sql.h include/ibmi_lib.h \
		include/ibmi_store.h include/ibmi_store_ops.h include/ibmi_job.h \
		include/ppc_json.h | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) -o $@ tests/step4_test.c \
		-Wl,--export-dynamic -Wl,--whole-archive $(LIBIBMI) \
		-Wl,--no-whole-archive $(LDFLAGS) -ldl

step4-test: $(STEP4_TEST) $(IBMITERMD)
	$(STEP4_TEST) --root .. --ibmitermd $(IBMITERMD) --cc "$(CC)"

step4-leak:
	@mkdir -p $(LEAK)
	$(MAKE) BUILD=$(LEAK) MKIMAGE=$(LEAK)/mkimage \
		CFLAGS="-O2 -g -std=c11 -Wall -Wextra -Werror -fsanitize=address,undefined -fno-omit-frame-pointer" \
		LDFLAGS="-fsanitize=address,undefined" \
		$(LEAK)/step4_test $(LEAK)/ibmitermd
	ASAN_OPTIONS=detect_leaks=1 UBSAN_OPTIONS=halt_on_error=1 \
		$(LEAK)/step4_test --root .. --ibmitermd $(LEAK)/ibmitermd --cc "$(CC)"

$(STEP5_TEST): tests/step5_test.c $(LIBIBMI) include/ibmi_rpc.h \
		include/ibmi_build.h include/ibmi_ile_rt.h include/ibmi_dec.h \
		include/ibmi_msgq.h include/ibmi_sql.h include/ibmi_lib.h \
		include/ibmi_store.h include/ibmi_store_ops.h include/ibmi_job.h \
		include/ibmi_splf.h include/ibmi_batch.h | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) -o $@ tests/step5_test.c \
		-Wl,--export-dynamic -Wl,--whole-archive $(LIBIBMI) \
		-Wl,--no-whole-archive $(LDFLAGS) -ldl

step5-test: $(STEP5_TEST) $(IBMITERMD) $(IBMIC)
	$(STEP5_TEST) --root .. --ibmitermd $(IBMITERMD) --ibmic $(IBMIC) --cc "$(CC)"

step5-leak:
	@mkdir -p $(LEAK)
	$(MAKE) BUILD=$(LEAK) MKIMAGE=$(LEAK)/mkimage \
		CFLAGS="-O2 -g -std=c11 -Wall -Wextra -Werror -fsanitize=address,undefined -fno-omit-frame-pointer" \
		LDFLAGS="-fsanitize=address,undefined" \
		$(LEAK)/step5_test $(LEAK)/ibmitermd $(LEAK)/ibmic
	ASAN_OPTIONS=detect_leaks=1 UBSAN_OPTIONS=halt_on_error=1 \
		$(LEAK)/step5_test --root .. --ibmitermd $(LEAK)/ibmitermd \
		--ibmic $(LEAK)/ibmic --cc "$(CC)"

$(STEP6_TEST): tests/step6_test.c $(LIBIBMI) include/ibmi_rpc.h \
		include/ibmi_build.h include/ibmi_ile_rt.h include/ibmi_dec.h \
		include/ibmi_msgq.h include/ibmi_sql.h include/ibmi_lib.h \
		include/ibmi_store.h include/ibmi_store_ops.h include/ibmi_job.h \
		include/ibmi_splf.h include/ibmi_batch.h include/ibmi_term.h | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) -o $@ tests/step6_test.c \
		-Wl,--export-dynamic -Wl,--whole-archive $(LIBIBMI) \
		-Wl,--no-whole-archive $(LDFLAGS) -ldl -pthread

step6-test: $(STEP6_TEST) $(IBMITERMD)
	$(STEP6_TEST) --root .. --ibmitermd $(IBMITERMD)

step6-leak:
	@mkdir -p $(LEAK)
	$(MAKE) BUILD=$(LEAK) MKIMAGE=$(LEAK)/mkimage \
		CFLAGS="-O2 -g -std=c11 -Wall -Wextra -Werror -fsanitize=address,undefined -fno-omit-frame-pointer" \
		LDFLAGS="-fsanitize=address,undefined" \
		$(LEAK)/step6_test $(LEAK)/ibmitermd
	ASAN_OPTIONS=detect_leaks=1 UBSAN_OPTIONS=halt_on_error=1 \
		$(LEAK)/step6_test --root .. --ibmitermd $(LEAK)/ibmitermd

step6-tsan:
	@mkdir -p $(TSAN_BUILD)
	$(MAKE) BUILD=$(TSAN_BUILD) MKIMAGE=$(TSAN_BUILD)/mkimage \
		CFLAGS="-O1 -g -std=c11 -Wall -Wextra -Werror -fsanitize=thread -fno-omit-frame-pointer" \
		LDFLAGS="-fsanitize=thread" \
		$(TSAN_BUILD)/step6_test $(TSAN_BUILD)/ibmitermd
	TSAN_OPTIONS="halt_on_error=1:second_deadlock_stack=1" \
		$(TSAN_BUILD)/step6_test --root .. --ibmitermd $(TSAN_BUILD)/ibmitermd

$(STEP8_TEST): tests/step8_test.c $(LIBIBMI) include/ibmi_ir.h \
		include/ibmi_build.h include/ibmi_ile_rt.h include/ibmi_dec.h \
		include/ibmi_dsp.h include/ibmi_msgq.h include/ibmi_lib.h \
		include/ibmi_store.h include/ibmi_job.h | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) -o $@ $< \
		-Wl,--export-dynamic -Wl,--whole-archive $(LIBIBMI) \
		-Wl,--no-whole-archive $(LDFLAGS) -ldl -pthread

step8-test: $(STEP8_TEST) $(IBMIC)
	$(STEP8_TEST) --ibmic $(IBMIC) --include-dir include --cc "$(CC)"

step8-leak:
	@mkdir -p $(LEAK)
	$(MAKE) BUILD=$(LEAK) MKIMAGE=$(LEAK)/mkimage \
		CFLAGS="-O2 -g -std=c11 -Wall -Wextra -Werror -fsanitize=address,undefined -fno-omit-frame-pointer" \
		LDFLAGS="-fsanitize=address,undefined" \
		$(LEAK)/step8_test $(LEAK)/ibmic
	ASAN_OPTIONS=detect_leaks=1 UBSAN_OPTIONS=halt_on_error=1 \
		$(LEAK)/step8_test --ibmic $(LEAK)/ibmic --include-dir include --cc "$(CC)"

$(STEP9_TEST): tests/step9_test.c $(LIBIBMI) include/ibmi_store.h \
		include/ibmi_store_ops.h include/ibmi_ile_rt.h include/ibmi_job.h | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) -o $@ $< \
		-Wl,--export-dynamic -Wl,--whole-archive $(LIBIBMI) \
		-Wl,--no-whole-archive $(LDFLAGS) -ldl -pthread

step9-test: $(STEP9_TEST) $(IBMIC)
	$(STEP9_TEST) --ibmic $(IBMIC) --include-dir include --cc "$(CC)"

step9-leak:
	@mkdir -p $(LEAK)
	$(MAKE) BUILD=$(LEAK) MKIMAGE=$(LEAK)/mkimage \
		CFLAGS="-O2 -g -std=c11 -Wall -Wextra -Werror -fsanitize=address,undefined -fno-omit-frame-pointer" \
		LDFLAGS="-fsanitize=address,undefined" \
		$(LEAK)/step9_test $(LEAK)/ibmic
	ASAN_OPTIONS=detect_leaks=1 UBSAN_OPTIONS=halt_on_error=1 \
		$(LEAK)/step9_test --ibmic $(LEAK)/ibmic --include-dir include --cc "$(CC)"

$(STEP10_TEST): tests/step10_test.c $(LIBIBMI) include/ibmi_store.h \
		include/ibmi_store_ops.h include/ibmi_ile_rt.h include/ibmi_job.h \
		include/ibmi_splf.h include/ibmi_build.h | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) -o $@ $< \
		-Wl,--export-dynamic -Wl,--whole-archive $(LIBIBMI) \
		-Wl,--no-whole-archive $(LDFLAGS) -ldl -pthread

step10-test: $(STEP10_TEST) $(IBMIC)
	$(STEP10_TEST) --ibmic $(IBMIC) --include-dir include --cc "$(CC)"

step10-leak:
	@mkdir -p $(LEAK)
	$(MAKE) BUILD=$(LEAK) MKIMAGE=$(LEAK)/mkimage \
		CFLAGS="-O2 -g -std=c11 -Wall -Wextra -Werror -fsanitize=address,undefined -fno-omit-frame-pointer" \
		LDFLAGS="-fsanitize=address,undefined" \
		$(LEAK)/step10_test $(LEAK)/ibmic
	ASAN_OPTIONS=detect_leaks=1 UBSAN_OPTIONS=halt_on_error=1 \
		$(LEAK)/step10_test --ibmic $(LEAK)/ibmic --include-dir include --cc "$(CC)"

$(STEP11_TEST): tests/step11_test.c $(LIBIBMI) include/ibmi_store.h \
		include/ibmi_store_ops.h include/ibmi_ile_rt.h include/ibmi_job.h \
		include/ibmi_build.h | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) $(STEP11_WRAP_FLAGS) -o $@ $< \
		-Wl,--export-dynamic -Wl,--whole-archive $(LIBIBMI) \
		-Wl,--no-whole-archive $(STEP11_WRAP_LDFLAGS) $(LDFLAGS) -ldl -pthread

STEP11_WRAP_FLAGS ?= -DIBMI_STEP11_WRAP_ALLOC
STEP11_WRAP_LDFLAGS ?= -Wl,--wrap=malloc -Wl,--wrap=calloc -Wl,--wrap=realloc

step11-test: $(STEP11_TEST) $(IBMIC)
	$(STEP11_TEST) --ibmic $(IBMIC) --include-dir include --cc "$(CC)"

step11-leak:
	@mkdir -p $(LEAK)
	$(MAKE) BUILD=$(LEAK) MKIMAGE=$(LEAK)/mkimage \
		STEP11_WRAP_FLAGS="" STEP11_WRAP_LDFLAGS="" \
		CFLAGS="-O2 -g -std=c11 -Wall -Wextra -Werror -fsanitize=address,undefined -fno-omit-frame-pointer" \
		LDFLAGS="-fsanitize=address,undefined" \
		$(LEAK)/step11_test $(LEAK)/ibmic
	ASAN_OPTIONS=detect_leaks=1 UBSAN_OPTIONS=halt_on_error=1 \
		$(LEAK)/step11_test --ibmic $(LEAK)/ibmic --include-dir include --cc "$(CC)"

$(STEP12_TEST): tests/step12_test.c $(LIBIBMI) include/ibmi_store.h \
		include/ibmi_store_ops.h include/ibmi_ile_rt.h include/ibmi_job.h \
		include/ibmi_build.h | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) -o $@ $< \
		-Wl,--export-dynamic -Wl,--whole-archive $(LIBIBMI) \
		-Wl,--no-whole-archive $(LDFLAGS) -ldl -pthread

step12-test: $(STEP12_TEST) $(IBMIC)
	$(STEP12_TEST) --ibmic $(IBMIC) --include-dir include --cc "$(CC)"

step12-leak:
	@mkdir -p $(LEAK)
	$(MAKE) BUILD=$(LEAK) MKIMAGE=$(LEAK)/mkimage \
		CFLAGS="-O2 -g -std=c11 -Wall -Wextra -Werror -fsanitize=address,undefined -fno-omit-frame-pointer" \
		LDFLAGS="-fsanitize=address,undefined" \
		$(LEAK)/step12_test $(LEAK)/ibmic
	ASAN_OPTIONS=detect_leaks=1 UBSAN_OPTIONS=halt_on_error=1 \
		$(LEAK)/step12_test --ibmic $(LEAK)/ibmic --include-dir include --cc "$(CC)"

$(STEP13_TEST): tests/step13_test.c $(LIBIBMI) include/ibmi_store.h \
		include/ibmi_store_ops.h include/ibmi_ile_rt.h include/ibmi_job.h \
		include/ibmi_build.h include/ibmi_msgq.h | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) -o $@ $< \
		-Wl,--export-dynamic -Wl,--whole-archive $(LIBIBMI) \
		-Wl,--no-whole-archive $(LDFLAGS) -ldl -pthread

step13-test: $(STEP13_TEST) $(IBMIC)
	$(STEP13_TEST) --ibmic $(IBMIC) --include-dir include --cc "$(CC)"

step13-leak:
	@mkdir -p $(LEAK)
	$(MAKE) BUILD=$(LEAK) MKIMAGE=$(LEAK)/mkimage \
		CFLAGS="-O2 -g -std=c11 -Wall -Wextra -Werror -fsanitize=address,undefined -fno-omit-frame-pointer" \
		LDFLAGS="-fsanitize=address,undefined" \
		$(LEAK)/step13_test $(LEAK)/ibmic
	ASAN_OPTIONS=detect_leaks=1 UBSAN_OPTIONS=halt_on_error=1 \
		$(LEAK)/step13_test --ibmic $(LEAK)/ibmic --include-dir include --cc "$(CC)"

$(STEP14_TEST): tests/step14_test.c $(LIBIBMI) include/ibmi_store.h \
		include/ibmi_store_ops.h include/ibmi_ile_rt.h include/ibmi_job.h \
		include/ibmi_build.h include/ibmi_msgq.h include/ibmi_splf.h | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) -o $@ $< \
		-Wl,--export-dynamic -Wl,--whole-archive $(LIBIBMI) \
		-Wl,--no-whole-archive $(LDFLAGS) -ldl -pthread

step14-test: $(STEP14_TEST) $(IBMIC) $(RUN) $(OBJDUMP) materialize-objs
	$(STEP14_TEST) --ibmic $(IBMIC) --ppcrun $(RUN) --objdump $(OBJDUMP) --include-dir include --cc "$(CC)"

step14-leak: materialize-objs
	@mkdir -p $(LEAK)
	$(MAKE) BUILD=$(LEAK) MKIMAGE=$(LEAK)/mkimage \
		CFLAGS="-O2 -g -std=c11 -Wall -Wextra -Werror -fsanitize=address,undefined -fno-omit-frame-pointer" \
		LDFLAGS="-fsanitize=address,undefined" \
		$(LEAK)/step14_test $(LEAK)/ibmic $(LEAK)/ppcrun $(LEAK)/objdump-json
	ASAN_OPTIONS=detect_leaks=1 UBSAN_OPTIONS=halt_on_error=1 \
		$(LEAK)/step14_test --ibmic $(LEAK)/ibmic --ppcrun $(LEAK)/ppcrun --objdump $(LEAK)/objdump-json --include-dir include --cc "$(CC)"

$(STEP15_TEST): tests/step15_test.c $(LIBIBMI) include/ibmi_store.h \
		include/ibmi_dsp.h include/ibmi_dt.h \
		include/ibmi_ile_rt.h include/ibmi_job.h include/ibmi_build.h | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) -o $@ $< \
		-Wl,--export-dynamic -Wl,--whole-archive $(LIBIBMI) \
		-Wl,--no-whole-archive $(LDFLAGS) -ldl -pthread

step15-test: $(STEP15_TEST) $(IBMIC) $(RUN)
	$(STEP15_TEST) --ibmic $(IBMIC) --ppcrun $(RUN) --include-dir include --cc "$(CC)"

step15-leak:
	@mkdir -p $(LEAK)
	$(MAKE) BUILD=$(LEAK) MKIMAGE=$(LEAK)/mkimage \
		CFLAGS="-O2 -g -std=c11 -Wall -Wextra -Werror -fsanitize=address,undefined -fno-omit-frame-pointer" \
		LDFLAGS="-fsanitize=address,undefined" \
		$(LEAK)/step15_test $(LEAK)/ibmic $(LEAK)/ppcrun
	ASAN_OPTIONS=detect_leaks=1 UBSAN_OPTIONS=halt_on_error=1 \
		$(LEAK)/step15_test --ibmic $(LEAK)/ibmic --ppcrun $(LEAK)/ppcrun --include-dir include --cc "$(CC)"

$(STEP16_TEST): tests/step16_test.c $(LIBIBMI) include/ibmi_store.h \
		include/ibmi_dec.h \
		include/ibmi_ile_rt.h include/ibmi_job.h include/ibmi_build.h | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) -o $@ $< \
		-Wl,--export-dynamic -Wl,--whole-archive $(LIBIBMI) \
		-Wl,--no-whole-archive $(LDFLAGS) -ldl -pthread

step16-test: $(STEP16_TEST) $(IBMIC) $(RUN)
	$(STEP16_TEST) --ibmic $(IBMIC) --ppcrun $(RUN) --include-dir include --cc "$(CC)"

step16-leak:
	@mkdir -p $(LEAK)
	$(MAKE) BUILD=$(LEAK) MKIMAGE=$(LEAK)/mkimage \
		CFLAGS="-O2 -g -std=c11 -Wall -Wextra -Werror -fsanitize=address,undefined -fno-omit-frame-pointer" \
		LDFLAGS="-fsanitize=address,undefined" \
		$(LEAK)/step16_test $(LEAK)/ibmic $(LEAK)/ppcrun
	ASAN_OPTIONS=detect_leaks=1 UBSAN_OPTIONS=halt_on_error=1 \
		$(LEAK)/step16_test --ibmic $(LEAK)/ibmic --ppcrun $(LEAK)/ppcrun --include-dir include --cc "$(CC)"

$(STEP17_TEST): tests/step17_test.c $(LIBIBMI) include/ibmi_store.h \
		include/ibmi_dsp.h include/ibmi_splf.h \
		include/ibmi_ile_rt.h include/ibmi_job.h include/ibmi_build.h | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) -o $@ $< \
		-Wl,--export-dynamic -Wl,--whole-archive $(LIBIBMI) \
		-Wl,--no-whole-archive $(LDFLAGS) -ldl -pthread

step17-test: $(STEP17_TEST) $(IBMIC) $(RUN)
	$(STEP17_TEST) --ibmic $(IBMIC) --ppcrun $(RUN) --include-dir include --cc "$(CC)"

step17-leak:
	@mkdir -p $(LEAK)
	$(MAKE) BUILD=$(LEAK) MKIMAGE=$(LEAK)/mkimage \
		CFLAGS="-O2 -g -std=c11 -Wall -Wextra -Werror -fsanitize=address,undefined -fno-omit-frame-pointer" \
		LDFLAGS="-fsanitize=address,undefined" \
		$(LEAK)/step17_test $(LEAK)/ibmic $(LEAK)/ppcrun
	ASAN_OPTIONS=detect_leaks=1 UBSAN_OPTIONS=halt_on_error=1 \
		$(LEAK)/step17_test --ibmic $(LEAK)/ibmic --ppcrun $(LEAK)/ppcrun --include-dir include --cc "$(CC)"

$(STEP18_TEST): tests/step18_test.c $(LIBIBMI) include/ibmi_store.h \
		include/ibmi_dsp.h include/ibmi_splf.h \
		include/ibmi_ile_rt.h include/ibmi_job.h include/ibmi_build.h | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) -o $@ $< \
		-Wl,--export-dynamic -Wl,--whole-archive $(LIBIBMI) \
		-Wl,--no-whole-archive $(LDFLAGS) -ldl -pthread

step18-test: $(STEP18_TEST) $(IBMIC) $(RUN)
	$(STEP18_TEST) --ibmic $(IBMIC) --ppcrun $(RUN) --include-dir include --cc "$(CC)"

step18-leak:
	@mkdir -p $(LEAK)
	$(MAKE) BUILD=$(LEAK) MKIMAGE=$(LEAK)/mkimage \
		CFLAGS="-O2 -g -std=c11 -Wall -Wextra -Werror -fsanitize=address,undefined -fno-omit-frame-pointer" \
		LDFLAGS="-fsanitize=address,undefined" \
		$(LEAK)/step18_test $(LEAK)/ibmic $(LEAK)/ppcrun
	ASAN_OPTIONS=detect_leaks=1 UBSAN_OPTIONS=halt_on_error=1 \
		$(LEAK)/step18_test --ibmic $(LEAK)/ibmic --ppcrun $(LEAK)/ppcrun --include-dir include --cc "$(CC)"

$(STEP19_TEST): tests/step19_test.c $(LIBIBMI) include/ibmi_store.h \
		include/ibmi_store_ops.h \
		include/ibmi_ile_rt.h include/ibmi_job.h include/ibmi_build.h | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) -o $@ $< \
		-Wl,--export-dynamic -Wl,--whole-archive $(LIBIBMI) \
		-Wl,--no-whole-archive $(LDFLAGS) -ldl -pthread

step19-test: $(STEP19_TEST) $(IBMIC) $(RUN)
	$(STEP19_TEST) --ibmic $(IBMIC) --ppcrun $(RUN) --include-dir include --cc "$(CC)"

step19-leak:
	@mkdir -p $(LEAK)
	$(MAKE) BUILD=$(LEAK) MKIMAGE=$(LEAK)/mkimage \
		CFLAGS="-O2 -g -std=c11 -Wall -Wextra -Werror -fsanitize=address,undefined -fno-omit-frame-pointer" \
		LDFLAGS="-fsanitize=address,undefined" \
		$(LEAK)/step19_test $(LEAK)/ibmic $(LEAK)/ppcrun
	ASAN_OPTIONS=detect_leaks=1 UBSAN_OPTIONS=halt_on_error=1 \
		$(LEAK)/step19_test --ibmic $(LEAK)/ibmic --ppcrun $(LEAK)/ppcrun --include-dir include --cc "$(CC)"

$(STEP20_TEST): tests/step20_test.c $(LIBIBMI) include/ibmi_store.h \
		include/ibmi_store_ops.h \
		include/ibmi_ile_rt.h include/ibmi_job.h include/ibmi_build.h | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) -o $@ $< \
		-Wl,--export-dynamic -Wl,--whole-archive $(LIBIBMI) \
		-Wl,--no-whole-archive $(LDFLAGS) -ldl -pthread

step20-test: $(STEP20_TEST) $(IBMIC) $(IBMITERMD) $(RUN)
	$(STEP20_TEST) --ibmic $(IBMIC) --ibmitermd $(IBMITERMD) --ppcrun $(RUN) --include-dir include --cc "$(CC)"

step20-leak:
	@mkdir -p $(LEAK)
	$(MAKE) BUILD=$(LEAK) MKIMAGE=$(LEAK)/mkimage \
		CFLAGS="-O2 -g -std=c11 -Wall -Wextra -Werror -fsanitize=address,undefined -fno-omit-frame-pointer" \
		LDFLAGS="-fsanitize=address,undefined" \
		$(LEAK)/step20_test $(LEAK)/ibmic $(LEAK)/ibmitermd $(LEAK)/ppcrun
	ASAN_OPTIONS=detect_leaks=1 UBSAN_OPTIONS=halt_on_error=1 \
		$(LEAK)/step20_test --ibmic $(LEAK)/ibmic --ibmitermd $(LEAK)/ibmitermd --ppcrun $(LEAK)/ppcrun --include-dir include --cc "$(CC)"

$(STEP21_TEST): tests/step21_test.c $(LIBIBMI) include/ibmi_store.h \
		include/ibmi_store_ops.h include/ibmi_ile_rt.h \
		include/ibmi_job.h include/ibmi_build.h | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) -o $@ $< \
		-Wl,--export-dynamic -Wl,--whole-archive $(LIBIBMI) \
		-Wl,--no-whole-archive $(LDFLAGS) -ldl -pthread

step21-test: $(STEP21_TEST) $(IBMIC)
	$(STEP21_TEST) --ibmic $(IBMIC) --include-dir include --cc "$(CC)"

step21-leak:
	@mkdir -p $(LEAK)
	$(MAKE) BUILD=$(LEAK) MKIMAGE=$(LEAK)/mkimage \
		CFLAGS="-O2 -g -std=c11 -Wall -Wextra -Werror -fsanitize=address,undefined -fno-omit-frame-pointer" \
		LDFLAGS="-fsanitize=address,undefined" \
		$(LEAK)/step21_test $(LEAK)/ibmic
	env -u IBMI_PG_CONNINFO -u MAKEFLAGS -u MFLAGS -u GNUMAKEFLAGS \
		ASAN_OPTIONS=detect_leaks=1 UBSAN_OPTIONS=halt_on_error=1 \
		$(LEAK)/step21_test --ibmic $(LEAK)/ibmic --include-dir include --cc "$(CC)" \
		$(if $(IBMI_PG_CONNINFO),--pg-conninfo "$(IBMI_PG_CONNINFO)")

step21-tsan: $(IBMIC)
	@mkdir -p $(TSAN_BUILD)
	$(MAKE) BUILD=$(TSAN_BUILD) MKIMAGE=$(TSAN_BUILD)/mkimage \
		CFLAGS="-O1 -g -std=c11 -Wall -Wextra -Werror -fsanitize=thread -fno-omit-frame-pointer" \
		LDFLAGS="-fsanitize=thread" \
		$(TSAN_BUILD)/step21_test
	TSAN_OPTIONS="halt_on_error=1:second_deadlock_stack=1" \
		$(TSAN_BUILD)/step21_test --ibmic $(IBMIC) --include-dir include --cc "$(CC)"

step21-pg-live: $(STEP21_TEST) $(IBMIC) $(IBMILIB) $(RUN)
	@if [ -z "$(IBMI_PG_CONNINFO)" ]; then \
		echo "step21-pg-live: IBMI_PG_CONNINFO must be set"; exit 1; \
	fi
	env -u IBMI_PG_CONNINFO -u MAKEFLAGS -u MFLAGS -u GNUMAKEFLAGS \
		$(STEP21_TEST) --ibmic $(IBMIC) --include-dir include --cc "$(CC)" --pg-conninfo "$(IBMI_PG_CONNINFO)"
	@set -eu; \
	if [ -f "$(CORPUS_ROOT)/objects/company_system/COMPANY_SYS.savf" ]; then \
		echo "step21-pg-live: verifying live ibmilib pgload on COMPANY_SYS.savf..."; \
		psql "$(IBMI_PG_CONNINFO)" -v ON_ERROR_STOP=1 -c "DROP SCHEMA IF EXISTS step21_pgload CASCADE;"; \
		$(IBMILIB) pgload "$(IBMI_PG_CONNINFO)" step21_pgload "$(CORPUS_ROOT)/objects/company_system/COMPANY_SYS.savf"; \
		meta_cnt=$$(psql "$(IBMI_PG_CONNINFO)" -Atq -v ON_ERROR_STOP=1 -c "SELECT count(*) FROM step21_pgload._ibmi_meta;"); \
		dept_cnt=$$(psql "$(IBMI_PG_CONNINFO)" -Atq -v ON_ERROR_STOP=1 -c "SELECT count(*) FROM step21_pgload.department;"); \
		emp_cnt=$$(psql "$(IBMI_PG_CONNINFO)" -Atq -v ON_ERROR_STOP=1 -c "SELECT count(*) FROM step21_pgload.employee;"); \
		echo "step21-pg-live: pgload verified meta=$$meta_cnt department=$$dept_cnt employee=$$emp_cnt"; \
		test "$$meta_cnt" -eq 2; \
		test "$$dept_cnt" -eq 3; \
		test "$$emp_cnt" -eq 4; \
		psql "$(IBMI_PG_CONNINFO)" -v ON_ERROR_STOP=1 -c "DROP SCHEMA step21_pgload CASCADE;"; \
	else \
		echo "step21-pg-live: [skip: COMPANY_SYS.savf pgload; set IBMI_CORPUS_DIR]"; \
	fi

$(STEP22_TEST): tests/step22_test.c $(LIBIBMI) include/ibmi_store_ops.h \
		include/ibmi_ile_rt.h include/ibmi_job.h | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) -o $@ $< \
		-Wl,--export-dynamic -Wl,--whole-archive $(LIBIBMI) \
		-Wl,--no-whole-archive $(LDFLAGS) -ldl -pthread

step22-test: $(STEP22_TEST) $(IBMIC) $(IBMITERMD) $(RUN)
	$(STEP22_TEST) --ibmic $(IBMIC) --ibmitermd $(IBMITERMD) --ppcrun $(RUN) --include-dir include --cc "$(CC)"

step22-leak:
	@mkdir -p $(LEAK)
	$(MAKE) BUILD=$(LEAK) MKIMAGE=$(LEAK)/mkimage \
		CFLAGS="-O2 -g -std=c11 -Wall -Wextra -Werror -fsanitize=address,undefined -fno-omit-frame-pointer" \
		LDFLAGS="-fsanitize=address,undefined" \
		$(LEAK)/step22_test $(LEAK)/ibmic $(LEAK)/ibmitermd $(LEAK)/ppcrun
	env -u IBMI_PG_CONNINFO -u MAKEFLAGS -u MFLAGS -u GNUMAKEFLAGS \
		ASAN_OPTIONS=detect_leaks=1 UBSAN_OPTIONS=halt_on_error=1 \
		$(LEAK)/step22_test --ibmic $(LEAK)/ibmic --ibmitermd $(LEAK)/ibmitermd --ppcrun $(LEAK)/ppcrun --include-dir include --cc "$(CC)" $(if $(IBMI_PG_CONNINFO),--pg-conninfo "$(IBMI_PG_CONNINFO)",)

step22-pg-live: $(STEP22_TEST) $(IBMIC) $(IBMITERMD) $(RUN)
	@if [ -z "$(IBMI_PG_CONNINFO)" ]; then \
		echo "step22-pg-live: IBMI_PG_CONNINFO must be set"; exit 1; \
	fi
	env -u IBMI_PG_CONNINFO -u MAKEFLAGS -u MFLAGS -u GNUMAKEFLAGS \
		$(STEP22_TEST) --ibmic $(IBMIC) --ibmitermd $(IBMITERMD) --ppcrun $(RUN) --include-dir include --cc "$(CC)" --pg-conninfo "$(IBMI_PG_CONNINFO)"

$(STEP23_TEST): tests/step23_test.c $(LIBIBMI) include/ibmi_store_ops.h \
		include/ibmi_ile_rt.h include/ibmi_job.h include/ibmi_build.h | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) -o $@ $< \
		-Wl,--export-dynamic -Wl,--whole-archive $(LIBIBMI) \
		-Wl,--no-whole-archive $(LDFLAGS) -ldl -pthread

step23-test: $(STEP23_TEST) $(IBMIC) $(RUN)
	$(STEP23_TEST) --ibmic $(IBMIC) --ppcrun $(RUN) --include-dir include --cc "$(CC)"

step23-leak:
	@mkdir -p $(LEAK)
	$(MAKE) BUILD=$(LEAK) MKIMAGE=$(LEAK)/mkimage \
		CFLAGS="-O2 -g -std=c11 -Wall -Wextra -Werror -fsanitize=address,undefined -fno-omit-frame-pointer" \
		LDFLAGS="-fsanitize=address,undefined" \
		$(LEAK)/step23_test $(LEAK)/ibmic $(LEAK)/ppcrun
	env -u IBMI_PG_CONNINFO -u MAKEFLAGS -u MFLAGS -u GNUMAKEFLAGS \
		ASAN_OPTIONS=detect_leaks=1 UBSAN_OPTIONS=halt_on_error=1 \
		$(LEAK)/step23_test --ibmic $(LEAK)/ibmic --ppcrun $(LEAK)/ppcrun --include-dir include --cc "$(CC)" $(if $(IBMI_PG_CONNINFO),--pg-conninfo "$(IBMI_PG_CONNINFO)",)

step23-tsan: $(IBMIC) $(RUN)
	@mkdir -p $(TSAN_BUILD)
	$(MAKE) BUILD=$(TSAN_BUILD) MKIMAGE=$(TSAN_BUILD)/mkimage \
		CFLAGS="-O1 -g -std=c11 -Wall -Wextra -Werror -fsanitize=thread -fno-omit-frame-pointer" \
		LDFLAGS="-fsanitize=thread" \
		$(TSAN_BUILD)/step23_test
	TSAN_OPTIONS="halt_on_error=1:second_deadlock_stack=1" \
		$(TSAN_BUILD)/step23_test --ibmic $(IBMIC) --ppcrun $(RUN) --include-dir include --cc "$(CC)"

step23-pg-live: $(STEP23_TEST) $(IBMIC) $(RUN)
	@if [ -z "$(IBMI_PG_CONNINFO)" ]; then \
		echo "step23-pg-live: IBMI_PG_CONNINFO must be set"; exit 1; \
	fi
	env -u IBMI_PG_CONNINFO -u MAKEFLAGS -u MFLAGS -u GNUMAKEFLAGS \
		$(STEP23_TEST) --ibmic $(IBMIC) --ppcrun $(RUN) --include-dir include --cc "$(CC)" --pg-conninfo "$(IBMI_PG_CONNINFO)"

$(RPG_FIXES_TEST): tests/rpg_fixes_test.c $(LIBIBMI) \
		$(BUILD)/image.o $(BUILD)/audit.o $(BUILD)/decode.o $(BUILD)/obj.o \
		include/ibmi_store.h include/ibmi_store_ops.h include/ibmi_ile_rt.h \
		include/ibmi_job.h include/ibmi_build.h include/ibmi_lib.h \
		include/ibmi_image.h include/ibmi_savf.h | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) -o $@ $< \
		$(BUILD)/image.o $(BUILD)/audit.o $(BUILD)/decode.o $(BUILD)/obj.o \
		-Wl,--export-dynamic -Wl,--whole-archive $(LIBIBMI) \
		-Wl,--no-whole-archive $(LDFLAGS) -ldl -pthread

rpg-fixes-test: $(RPG_FIXES_TEST) $(IBMIC) $(IBMILIB) $(RUN)
	$(RPG_FIXES_TEST) --ibmic $(IBMIC) --ibmilib $(IBMILIB) --ppcrun $(RUN) --include-dir include --cc "$(CC)"

rpg-fixes-leak:
	@mkdir -p $(LEAK)
	$(MAKE) BUILD=$(LEAK) MKIMAGE=$(LEAK)/mkimage \
		CFLAGS="-O2 -g -std=c11 -Wall -Wextra -Werror -fsanitize=address,undefined -fno-omit-frame-pointer" \
		LDFLAGS="-fsanitize=address,undefined" \
		$(LEAK)/rpg_fixes_test $(LEAK)/ibmic $(LEAK)/ibmilib $(LEAK)/ppcrun
	ASAN_OPTIONS=detect_leaks=1 UBSAN_OPTIONS=halt_on_error=1 \
		$(LEAK)/rpg_fixes_test --ibmic $(LEAK)/ibmic --ibmilib $(LEAK)/ibmilib --ppcrun $(LEAK)/ppcrun --include-dir include --cc "$(CC)"

$(FUZZ_CLEANROOM): tests/fuzz_cleanroom.c $(BUILD)/obj.o $(LIBIBMI) \
		include/ibmi_obj.h include/ibmi_savf.h include/ibmi_savf_dspf.h \
		include/ibmi_store.h include/ibmi_store_ops.h | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) -o $@ $< $(BUILD)/obj.o $(LIBIBMI) $(LDFLAGS) -ldl

fuzz-cleanroom: $(FUZZ_CLEANROOM)
	$(FUZZ_CLEANROOM)

fuzz-cleanroom-leak:
	@mkdir -p $(LEAK)
	$(MAKE) BUILD=$(LEAK) MKIMAGE=$(LEAK)/mkimage \
		CFLAGS="-O2 -g -std=c11 -Wall -Wextra -Werror -fsanitize=address,undefined -fno-omit-frame-pointer" \
		LDFLAGS="-fsanitize=address,undefined" \
		$(LEAK)/fuzz_cleanroom
	ASAN_OPTIONS=detect_leaks=1 UBSAN_OPTIONS=halt_on_error=1 $(LEAK)/fuzz_cleanroom

$(BENCH_RUNTIME): tests/bench_runtime.c $(LIBIBMI) include/ibmi_job.h \
		include/ibmi_build.h include/ibmi_store.h | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) -o $@ $< \
		-Wl,--export-dynamic -Wl,--whole-archive $(LIBIBMI) \
		-Wl,--no-whole-archive $(LDFLAGS) -ldl -pthread

bench-runtime: $(BENCH_RUNTIME) $(IBMIC)
	$(BENCH_RUNTIME) --include-dir include --cc "$(CC)"

enterprise-corpus-test: $(IBMILIB) $(IBMIC) $(IBMITERMD) tests/enterprise_corpus_test.sh
	sh tests/enterprise_corpus_test.sh --root .. --build $(abspath $(BUILD)) --cc "$(CC)"

$(BUILD)/ibmi_cl.o: src/ibmi_cl.c include/ibmi_cl.h include/ppc_machine.h \
		include/ppc_decode.h include/ibmi_name.h include/ibmi_store.h src/ebcdic_tables.h | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) -c -o $@ src/ibmi_cl.c

$(BUILD)/ibmi_name.o: src/ibmi_name.c include/ibmi_name.h | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) -c -o $@ src/ibmi_name.c

$(BUILD)/trace.o: src/trace.c include/ppc_trace.h include/ppc_machine.h \
		include/ppc_decode.h $(TRACE_ALLOC_HOOKS) | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) -c -o $@ src/trace.c

$(TRACE_ALLOC_TRACE_OBJ): src/trace.c include/ppc_trace.h \
		include/ppc_machine.h include/ppc_decode.h $(TRACE_ALLOC_HOOKS) \
		| $(BUILD)
	$(CC) $(CPPFLAGS) -DPPC_TRACE_TESTING $(CFLAGS) -c -o $@ src/trace.c

$(TRACE_ALLOC_TEST): tests/trace_alloc_test.c $(TRACE_ALLOC_TRACE_OBJ) \
		$(TRACE_ALLOC_MACHINE_OBJ) \
		$(filter-out $(BUILD)/trace.o $(BUILD)/machine.o,$(EXEC_OBJ)) \
		$(OBJ) include/ppc_machine.h include/ppc_trace.h \
		$(TRACE_ALLOC_HOOKS) | $(BUILD)
	$(CC) $(CPPFLAGS) -DPPC_TRACE_TESTING $(CFLAGS) -o $@ \
		tests/trace_alloc_test.c $(TRACE_ALLOC_TRACE_OBJ) \
		$(TRACE_ALLOC_MACHINE_OBJ) \
		$(filter-out $(BUILD)/trace.o $(BUILD)/machine.o,$(EXEC_OBJ)) \
		$(OBJ) $(LDFLAGS) -ldl

trace-alloc-test: $(TRACE_ALLOC_TEST)
	$(TRACE_ALLOC_TEST)

# task 122: raw bitset units plus an injected calloc failure (LSan checks the
# failed-init cleanup in leakcheck).
$(BITSET_TEST): tests/bitset_test.c $(BITSET_OBJ) include/ppc_machine.h \
		| $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) -o $@ tests/bitset_test.c \
		$(BITSET_OBJ) $(LDFLAGS)

$(BITSET_ALLOC_TEST): tests/bitset_test.c $(BITSET_OBJ) include/ppc_machine.h \
		| $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) -DBITSET_TEST_WRAP_CALLOC -o $@ \
		tests/bitset_test.c $(BITSET_OBJ) $(LDFLAGS) \
		-Wl,--wrap=calloc

$(BITSET_MMAP_TEST): tests/bitset_test.c $(BITSET_OBJ) include/ppc_machine.h \
		| $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) -DBITSET_TEST_WRAP_MMAP -o $@ \
		tests/bitset_test.c $(BITSET_OBJ) $(LDFLAGS) \
		-Wl,--wrap=mmap -Wl,--wrap=munmap

$(MACHINE_BITS_TEST): tests/machine_bits_test.c $(EXEC_OBJ) $(OBJ) \
		include/ppc_machine.h include/ppc_trace.h | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) -o $@ tests/machine_bits_test.c \
		$(EXEC_OBJ) $(OBJ) $(LDFLAGS) -ldl

$(MACHINE_MEM): tests/machine_mem.c $(EXEC_OBJ) $(OBJ) \
		include/ppc_machine.h | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) -o $@ tests/machine_mem.c \
		$(EXEC_OBJ) $(OBJ) $(LDFLAGS) -ldl

machine-mem: $(MACHINE_MEM)

bitset-test: $(BITSET_TEST) $(BITSET_ALLOC_TEST) $(BITSET_MMAP_TEST) \
		$(MACHINE_BITS_TEST)
	$(BITSET_TEST)
	$(BITSET_ALLOC_TEST)
	$(BITSET_MMAP_TEST)
	$(MACHINE_BITS_TEST)

$(RUN): src/ppcrun.c $(RUN_OBJ) $(OBJ) include/ppc_fixture.h \
		include/ppc_machine.h include/ppc_trace.h include/ppc_run_obj.h \
		include/ppc_audit.h include/ibmi_store.h include/ibmi_store_ops.h \
		include/ibmi_dsp.h include/ibmi_term.h include/ibmi_lib.h \
		include/ppc_ile_init.h | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) -o $@ src/ppcrun.c $(RUN_OBJ) $(OBJ) $(LDFLAGS) -ldl -pthread

$(SRVPGM_CALL): tests/srvpgm_call.c $(RUN_OBJ) $(OBJ) \
		include/ppc_run_obj.h include/ibmi_image.h include/ibmi_obj.h \
		include/ppc_machine.h | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) -o $@ tests/srvpgm_call.c \
		$(RUN_OBJ) $(OBJ) $(LDFLAGS) -ldl

srvpgm-call: $(SRVPGM_CALL)
	$(SRVPGM_CALL) --suite --root ..
	sh tests/srvpgm_call_negative.sh --bin $(abspath $(SRVPGM_CALL)) \
		--root $(abspath ..)

$(BOUND_CALL): tests/bound_call.c $(RUN_OBJ) $(OBJ) \
		include/ppc_run_obj.h include/ibmi_image.h include/ibmi_obj.h \
		include/ppc_machine.h include/ppc_decode.h include/ppc_sha256.h | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) -o $@ tests/bound_call.c \
		$(RUN_OBJ) $(OBJ) $(LDFLAGS) -ldl

$(BOUND_CALL_ALLOC): tests/bound_call.c src/image.c \
		$(filter-out $(BUILD)/image.o,$(RUN_OBJ)) $(OBJ) \
		include/ppc_run_obj.h include/ibmi_image.h include/ibmi_obj.h \
		include/ppc_machine.h include/ppc_decode.h include/ppc_sha256.h | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) -DIBMI_IMAGE_ALLOC_INJECT -o $@ \
		tests/bound_call.c src/image.c \
		$(filter-out $(BUILD)/image.o,$(RUN_OBJ)) $(OBJ) $(LDFLAGS) -ldl

bound-call: $(BOUND_CALL) $(BOUND_CALL_ALLOC) materialize-objs
	$(BOUND_CALL) --suite --root ..
	$(BOUND_CALL_ALLOC) --suite --root ..

$(CMP): src/tracecmp.c $(BUILD)/json.o $(BUILD)/sha256.o include/ppc_json.h \
		include/ppc_sha256.h | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) -o $@ src/tracecmp.c $(BUILD)/json.o \
		$(BUILD)/sha256.o $(LDFLAGS)

$(BUILD)/exec_state.o: tests/exec_state.c tests/exec_state.h \
		include/ppc_machine.h | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) -c -o $@ tests/exec_state.c

$(BUILD)/diff_input.o: tests/diff_input.c tests/diff_input.h \
		include/ppc_machine.h | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) -c -o $@ tests/diff_input.c

$(EXEC_CASE): tests/exec_case.c $(EXEC_STATE_OBJ) $(DIFF_INPUT_OBJ) \
		$(EXEC_OBJ) $(OBJ) include/ppc_json.h include/ppc_machine.h \
		tests/exec_state.h tests/diff_input.h | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) -o $@ tests/exec_case.c $(EXEC_STATE_OBJ) \
		$(DIFF_INPUT_OBJ) $(EXEC_OBJ) $(OBJ) $(LDFLAGS) -ldl

exec_case: $(EXEC_CASE)

$(STUB_CASE): tests/stub_case.c $(EXEC_OBJ) $(OBJ) include/ppc_json.h \
		include/ppc_machine.h | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) -o $@ tests/stub_case.c $(EXEC_OBJ) \
		$(OBJ) $(LDFLAGS) -ldl

stub-case: $(STUB_CASE)

$(TRACE_FAULT): tests/trace_fault.c $(EXEC_OBJ) $(OBJ) \
		include/ppc_machine.h include/ppc_trace.h | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) -o $@ tests/trace_fault.c $(EXEC_OBJ) \
		$(OBJ) $(LDFLAGS) -ldl

$(STUB_KINDS): tests/stub_kinds.c $(EXEC_OBJ) $(OBJ) \
		include/ppc_json.h include/ppc_machine.h include/ppc_trace.h \
		| $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) -o $@ tests/stub_kinds.c $(EXEC_OBJ) \
		$(OBJ) $(LDFLAGS) -ldl

$(STUB_KINDS_BENCH): tests/stub_kinds_bench.c $(BUILD)/bitset.o \
		$(BUILD)/machine.o $(STUBS_OBJ) $(CL_OBJ) $(BUILD)/json.o \
		$(BUILD)/sha256.o $(BUILD)/decode.o include/ppc_machine.h | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) -o $@ tests/stub_kinds_bench.c \
		$(BUILD)/bitset.o $(BUILD)/machine.o $(STUBS_OBJ) $(CL_OBJ) \
		$(BUILD)/json.o $(BUILD)/sha256.o $(BUILD)/decode.o -Wl,--wrap=malloc \
		-Wl,--wrap=calloc -Wl,--wrap=realloc $(LDFLAGS) -ldl

$(SERVICE_DISPATCH_TEST): tests/service_dispatch.c $(EXEC_OBJ) $(OBJ) \
		include/ppc_machine.h | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) -o $@ tests/service_dispatch.c $(EXEC_OBJ) \
		$(OBJ) -Wl,--wrap=malloc -Wl,--wrap=calloc -Wl,--wrap=realloc \
		$(LDFLAGS) -ldl

service-dispatch-test: $(SERVICE_DISPATCH_TEST)
	$(SERVICE_DISPATCH_TEST)

service-dispatch-negative: $(SERVICE_DISPATCH_TEST)
	$(SERVICE_DISPATCH_TEST) --negative

$(ABI_RUNTIME_TEST): tests/abi_runtime_test.c $(EXEC_OBJ) $(BUILD)/ibmi_dds.o \
		$(BUILD)/ibmi_dsp.o $(OBJ) include/ppc_machine.h \
		include/ibmi_store.h include/ibmi_dsp.h include/ibmi_name.h | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) -o $@ tests/abi_runtime_test.c \
		$(EXEC_OBJ) $(BUILD)/ibmi_dds.o $(BUILD)/ibmi_dsp.o $(OBJ) \
		-Wl,--wrap=malloc -Wl,--wrap=calloc -Wl,--wrap=realloc $(LDFLAGS) -ldl

.PHONY: abi-runtime-test abi-runtime-leak
abi-runtime-test: $(ABI_RUNTIME_TEST)
	$(ABI_RUNTIME_TEST)

abi-runtime-leak:
	@mkdir -p $(LEAK)
	$(MAKE) BUILD=$(LEAK) MKIMAGE=$(LEAK)/mkimage \
		CFLAGS="-O2 -g -std=c11 -Wall -Wextra -Werror -fsanitize=address,undefined -fno-omit-frame-pointer" \
		LDFLAGS="-fsanitize=address,undefined" \
		$(LEAK)/abi_runtime_test
	ASAN_OPTIONS=detect_leaks=1 UBSAN_OPTIONS=halt_on_error=1 $(LEAK)/abi_runtime_test

# task 168: _QRNX_DT_CVT unit rows.  The binary reads the committed rows; the
# evidence target checks those rows against the recording, the object module
# constants and the archived probe README.
$(DT_CVT_TEST): tests/dt_cvt.c $(EXEC_OBJ) $(OBJ) include/ppc_machine.h \
		| $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) -o $@ tests/dt_cvt.c $(EXEC_OBJ) $(OBJ) \
		-Wl,--wrap=malloc -Wl,--wrap=calloc -Wl,--wrap=realloc $(LDFLAGS) -ldl

dt-cvt-test: $(DT_CVT_TEST)
	$(DT_CVT_TEST) $(DT_CVT_ROWS)

dt-cvt-evidence: $(REF_STAMP) $(OBJDUMP) tests/dt_cvt_evidence.sh \
		tests/dt_cvt/rows.tsv $(DT_CVT_PROBE)
	@$(OBJDUMP) ../objects/mcontobi/ORD202.obj \
		>$(BUILD)/dt-cvt-object.json
	sh tests/dt_cvt_evidence.sh --reference-root $(abspath $(REF_RAW)) \
		--object ../objects/mcontobi/ORD202.obj \
		--image $(REF_RAW)/ORD202/image-PEP.json \
		--object-json $(abspath $(BUILD)/dt-cvt-object.json) \
		--rows tests/dt_cvt/rows.tsv --probe $(DT_CVT_PROBE) \
		--work $(abspath $(BUILD))/dt-cvt-evidence

dt-cvt-accept: $(RUN) $(REF_STAMP) tests/dt_cvt_accept.sh
	sh tests/dt_cvt_accept.sh --ppcrun $(abspath $(RUN)) \
		--reference $(abspath $(REF_RAW)) \
		--work $(abspath $(BUILD))/dt-cvt-accept

tracecmp-negative: $(CMP)
	sh tests/tracecmp_negative.sh --tracecmp $(abspath $(CMP)) \
		--work $(abspath $(BUILD)/tracecmp-negative)

service-dispatch: $(RUN) $(CMP) $(SERVICE_DISPATCH_TEST) $(REF_STAMP)
	sh tests/service_dispatch_accept.sh --ppcrun $(abspath $(RUN)) \
		--tracecmp $(abspath $(CMP)) \
		--service-test $(abspath $(SERVICE_DISPATCH_TEST)) \
		--reference $(abspath $(REF_RAW)) \
		--work $(abspath $(BUILD)/service-dispatch-accept)

service-dispatch-bench: $(RUN) $(REF_STAMP)
	sh tests/service_dispatch_bench.sh --ppcrun $(abspath $(RUN)) \
		--reference $(abspath $(REF_RAW)) \
		--out $(abspath $(BUILD)/service-dispatch-bench) --runs $(BENCH_RUNS)
$(TRACE_SETS): tests/trace_sets.c $(EXEC_OBJ) $(OBJ) \
		include/ppc_machine.h include/ppc_trace.h | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) -o $@ tests/trace_sets.c $(EXEC_OBJ) \
		$(OBJ) $(LDFLAGS) -ldl

# The same units with 64-byte chunks, so every step spans several chunks and
# the comma/order logic is exercised across chunk boundaries.
$(TRACE_SMALL_OBJ): src/trace.c include/ppc_trace.h include/ppc_machine.h \
		| $(BUILD)
	$(CC) $(CPPFLAGS) -DTRACE_CHUNK_SIZE=64 $(CFLAGS) -c -o $@ src/trace.c

$(TRACE_SETS_SMALL): tests/trace_sets.c $(TRACE_SMALL_OBJ) $(BUILD)/json.o \
		$(BUILD)/sha256.o $(BUILD)/fixture.o $(BUILD)/bitset.o \
		$(BUILD)/machine.o $(STUBS_OBJ) $(CL_OBJ) $(AUDIT_OBJ) $(OBJ) \
		include/ppc_machine.h include/ppc_trace.h | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) -o $@ tests/trace_sets.c \
		$(BUILD)/json.o $(BUILD)/sha256.o $(BUILD)/fixture.o \
		$(BUILD)/bitset.o $(BUILD)/machine.o $(STUBS_OBJ) $(CL_OBJ) \
		$(TRACE_SMALL_OBJ) $(AUDIT_OBJ) $(OBJ) $(LDFLAGS) -ldl

$(STRUCTURED_BENCH): tests/structured_rules_bench.c $(BUILD)/machine.o $(BUILD)/bitset.o \
		$(STUBS_OBJ) $(CL_OBJ) $(BUILD)/json.o $(BUILD)/sha256.o $(BUILD)/decode.o \
		include/ppc_machine.h | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) -o $@ tests/structured_rules_bench.c \
		$(BUILD)/machine.o $(BUILD)/bitset.o $(STUBS_OBJ) $(CL_OBJ) $(BUILD)/json.o \
		$(BUILD)/sha256.o $(BUILD)/decode.o -Wl,--wrap=malloc -Wl,--wrap=calloc \
		-Wl,--wrap=realloc $(LDFLAGS) -ldl

$(RECBUF_BENCH): tests/record_buffers_bench.c $(BUILD)/machine.o $(BUILD)/bitset.o \
		$(STUBS_OBJ) $(CL_OBJ) $(BUILD)/json.o $(BUILD)/sha256.o $(BUILD)/decode.o \
		include/ppc_machine.h | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) -o $@ tests/record_buffers_bench.c \
		$(BUILD)/machine.o $(BUILD)/bitset.o $(STUBS_OBJ) $(CL_OBJ) $(BUILD)/json.o \
		$(BUILD)/sha256.o $(BUILD)/decode.o -Wl,--wrap=malloc -Wl,--wrap=calloc \
		-Wl,--wrap=realloc $(LDFLAGS) -ldl

# task 105: frozen goldens and one in-process C runner; the one gzip child
# goes through the accepted tests/run_child.c.
$(STUB_GOLDEN): tests/stub_golden.c tests/stub_case.c tests/stub_case.h \
		$(EXEC_OBJ) $(OBJ) $(RUN_CHILD_OBJ) include/ppc_json.h \
		include/ppc_sha256.h tests/run_child.h | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) -DSTUB_CASE_NO_MAIN -o $@ \
		tests/stub_golden.c tests/stub_case.c $(EXEC_OBJ) $(OBJ) \
		$(RUN_CHILD_OBJ) $(LDFLAGS) -ldl

stub-golden: $(STUB_GOLDEN)

# One bounded child per suite: the wrapper checks the suite's own stdout and
# stderr for sanitizer text even when stub_golden exits 0.
$(SUITE_RUN): tests/suite_run.c $(NEG_UTIL_OBJ) $(RUN_CHILD_OBJ) \
		$(BUILD)/json.o $(BUILD)/sha256.o tests/neg_util.h \
		tests/run_child.h | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) -o $@ tests/suite_run.c \
		$(NEG_UTIL_OBJ) $(RUN_CHILD_OBJ) $(BUILD)/json.o \
		$(BUILD)/sha256.o $(LDFLAGS)

stub-suite-negative: $(SUITE_RUN)
	sh tests/stub_suite_negative.sh $(SUITE_RUN) \
		$(BUILD)/stub-suite-negative

stub-diff: $(STUB_GOLDEN) $(SUITE_RUN)
	$(SUITE_RUN) --label stub-diff -- $(STUB_GOLDEN) \
		--golden tests/golden/stub --work $(BUILD)/stub-diff \
		--suite stub

$(STUB_BENCH): tests/stub_bench.c $(BUILD)/bitset.o $(BUILD)/machine.o \
		$(STUBS_OBJ) $(CL_OBJ) $(BUILD)/json.o $(BUILD)/sha256.o $(BUILD)/decode.o \
		include/ppc_machine.h | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) -o $@ tests/stub_bench.c \
		$(BUILD)/bitset.o $(BUILD)/machine.o $(STUBS_OBJ) $(CL_OBJ) \
		$(BUILD)/json.o $(BUILD)/sha256.o $(BUILD)/decode.o $(LDFLAGS) -ldl

stub-bench: $(STUB_BENCH)
	$(STUB_BENCH)

recording-call-diff: $(STUB_GOLDEN) $(SUITE_RUN)
	$(SUITE_RUN) --label recording-call-diff -- $(STUB_GOLDEN) \
		--golden tests/golden/stub \
		--work $(BUILD)/recording-call-diff --suite recording

$(REC_BENCH): tests/recording_bench.c $(BUILD)/bitset.o $(BUILD)/machine.o \
		$(STUBS_OBJ) $(CL_OBJ) $(BUILD)/json.o $(BUILD)/sha256.o $(BUILD)/decode.o \
		include/ppc_machine.h | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) -o $@ tests/recording_bench.c \
		$(BUILD)/bitset.o $(BUILD)/machine.o $(STUBS_OBJ) $(CL_OBJ) \
		$(BUILD)/json.o $(BUILD)/sha256.o $(BUILD)/decode.o $(LDFLAGS) \
		-Wl,--wrap=malloc -Wl,--wrap=calloc -Wl,--wrap=realloc -ldl

$(ORD900_ALLOC_SHIM): tests/alloc_count.c | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) -shared -fPIC -o $@ tests/alloc_count.c

recording-call-bench: $(REC_BENCH)
	$(REC_BENCH) import-open
	$(REC_BENCH) import-close
	$(REC_BENCH) scv-431c
	$(REC_BENCH) scv-445c

$(BENCH_LAUNCH): tests/bench_launch.c | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) -o $@ tests/bench_launch.c $(LDFLAGS)

$(RUN_CHILD_OBJ): tests/run_child.c tests/run_child.h | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) -c -o $@ tests/run_child.c

$(RUN_CHILD_TEST): tests/run_child_test.c tests/run_child.c tests/run_child.h \
		| $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) -DRUN_CHILD_TESTING -o $@ \
		tests/run_child_test.c tests/run_child.c $(LDFLAGS)

run-child-test: $(RUN_CHILD_TEST)
	$(RUN_CHILD_TEST)

$(NEG_UTIL_OBJ): tests/neg_util.c tests/neg_util.h include/ppc_json.h \
		include/ppc_sha256.h tests/run_child.h | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) -c -o $@ tests/neg_util.c

$(NEG_OBJ): tests/negative_obj.c $(NEG_UTIL_OBJ) $(RUN_CHILD_OBJ) \
		$(BUILD)/json.o $(BUILD)/sha256.o \
		tests/neg_util.h tests/run_child.h | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) -o $@ tests/negative_obj.c \
		$(NEG_UTIL_OBJ) $(RUN_CHILD_OBJ) $(BUILD)/json.o \
		$(BUILD)/sha256.o $(LDFLAGS)

$(ADDNUM_NEG): tests/addnum_negative.c $(NEG_UTIL_OBJ) $(RUN_CHILD_OBJ) \
		$(BUILD)/json.o $(BUILD)/sha256.o \
		tests/neg_util.h tests/run_child.h | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) -o $@ tests/addnum_negative.c \
		$(NEG_UTIL_OBJ) $(RUN_CHILD_OBJ) $(BUILD)/json.o \
		$(BUILD)/sha256.o $(LDFLAGS)

$(PROVENANCE): tests/provenance_report.c $(RUN_CHILD_OBJ) $(BUILD)/json.o \
		$(BUILD)/sha256.o $(BUILD)/obj.o include/ibmi_obj.h \
		include/ppc_json.h include/ppc_sha256.h tests/run_child.h | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) -o $@ tests/provenance_report.c \
		$(RUN_CHILD_OBJ) $(BUILD)/json.o $(BUILD)/sha256.o $(BUILD)/obj.o \
		$(LDFLAGS)

$(BEYOND_EOF): tests/beyond_eof.c $(RUN_CHILD_OBJ) $(BUILD)/json.o \
		$(BUILD)/sha256.o include/ppc_json.h include/ppc_sha256.h \
		tests/run_child.h | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) -o $@ tests/beyond_eof.c \
		$(RUN_CHILD_OBJ) $(BUILD)/json.o $(BUILD)/sha256.o $(LDFLAGS)

$(BENCH_MODES): tests/bench_modes.c $(RUN_CHILD_OBJ) tests/run_child.h \
		| $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) -o $@ tests/bench_modes.c \
		$(RUN_CHILD_OBJ) $(LDFLAGS)

$(DIFF_GOLDEN): tests/diff_golden.c \
		$(EXEC_STATE_OBJ) $(DIFF_INPUT_OBJ) $(RUN_CHILD_OBJ) \
		$(EXEC_OBJ) $(OBJ) include/ppc_machine.h include/ppc_json.h \
		include/ppc_sha256.h tests/diff_input.h tests/exec_state.h \
		tests/run_child.h | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) -o $@ tests/diff_golden.c \
		$(EXEC_STATE_OBJ) $(DIFF_INPUT_OBJ) $(RUN_CHILD_OBJ) \
		$(EXEC_OBJ) $(OBJ) $(LDFLAGS) -ldl

diff: $(DIFF_GOLDEN) $(EXEC_CASE)
	$(DIFF_GOLDEN) --exe $(EXEC_CASE) --root .. \
		--work $(BUILD)/diff-golden
	$(DIFF_GOLDEN) --exe $(EXEC_CASE) --branch-policy --root .. \
		--work $(BUILD)/diff-golden

# Planted defects in the child stream: missing/extra/reordered cases,
# malformed markers, a SIGKILL, sanitizer stderr, a closed-pipe hang and an
# output-cap overflow must all fail the runner.
diff-negative: $(DIFF_GOLDEN) $(EXEC_CASE)
	@for mode in missing extra reorder malformed; do \
		if DIFF_REAL_EXE=$(EXEC_CASE) DIFF_FAKE_MODE=$$mode \
			$(DIFF_GOLDEN) --exe tests/fake_diff_exe.sh --limit 3 \
			--timeout-ms 1000 --output-cap 100000 \
			--work $(BUILD)/diff-negative-$$mode \
			> $(BUILD)/diff-negative-$$mode.txt 2>&1; then \
			echo "diff harness accepted $$mode"; \
			cat $(BUILD)/diff-negative-$$mode.txt; exit 1; \
		fi; \
	done
	@grep -q "missing batch block" $(BUILD)/diff-negative-missing.txt
	@grep -q "extra output" $(BUILD)/diff-negative-extra.txt
	@grep -q "bad batch marker" $(BUILD)/diff-negative-reorder.txt
	@grep -q "bad batch marker" $(BUILD)/diff-negative-malformed.txt
	@if DIFF_REAL_EXE=$(EXEC_CASE) DIFF_FAKE_MODE=signal \
		$(DIFF_GOLDEN) --exe tests/fake_diff_exe.sh --limit 1 \
		--work $(BUILD)/diff-negative-signal \
		> $(BUILD)/diff-negative-signal.txt 2>&1; then \
		echo "diff harness accepted a signaled child"; exit 1; \
	fi
	@grep -q "terminated by signal 9" $(BUILD)/diff-negative-signal.txt
	@if DIFF_REAL_EXE=$(EXEC_CASE) DIFF_FAKE_MODE=sanitizer \
		$(DIFF_GOLDEN) --exe tests/fake_diff_exe.sh --limit 1 \
		--work $(BUILD)/diff-negative-sanitizer \
		> $(BUILD)/diff-negative-sanitizer.txt 2>&1; then \
		echo "diff harness accepted sanitizer stderr"; exit 1; \
	fi
	@grep -q "AddressSanitizer" $(BUILD)/diff-negative-sanitizer.txt
	@if DIFF_REAL_EXE=$(EXEC_CASE) DIFF_FAKE_MODE=hang \
		$(DIFF_GOLDEN) --exe tests/fake_diff_exe.sh --limit 1 \
		--timeout-ms 300 --work $(BUILD)/diff-negative-hang \
		> $(BUILD)/diff-negative-hang.txt 2>&1; then \
		echo "diff harness accepted a closed-pipe hang"; exit 1; \
	fi
	@grep -q "timed out" $(BUILD)/diff-negative-hang.txt
	@if DIFF_REAL_EXE=$(EXEC_CASE) DIFF_FAKE_MODE=overflow \
		$(DIFF_GOLDEN) --exe tests/fake_diff_exe.sh --limit 1 \
		--output-cap 2000 --work $(BUILD)/diff-negative-overflow \
		> $(BUILD)/diff-negative-overflow.txt 2>&1; then \
		echo "diff harness accepted an output overflow"; exit 1; \
	fi
	@grep -q "exceeded" $(BUILD)/diff-negative-overflow.txt
	@echo "diff harness planted defects: OK"

# A deleted golden file must fail before any case runs.
golden-negative: $(DIFF_GOLDEN) $(EXEC_CASE)
	@rm -rf $(BUILD)/diff-golden-missing
	@cp -r tests/golden/diff $(BUILD)/diff-golden-missing
	@rm -f $(BUILD)/diff-golden-missing/inputs.bin
	@if $(DIFF_GOLDEN) --exe $(EXEC_CASE) \
		--manifest $(BUILD)/diff-golden-missing/MANIFEST \
		--work $(BUILD)/diff-golden-missing-work \
		> $(BUILD)/diff-golden-missing.txt 2>&1; then \
		echo "diff harness accepted a missing golden"; exit 1; \
	fi
	@grep -q "missing golden" $(BUILD)/diff-golden-missing.txt
	@echo "diff harness rejects a missing golden: OK"

$(LIB): $(OBJ)
	$(AR) $(ARFLAGS) $@ $(OBJ)

$(DIS): ../decompile/ppcdis.c $(OBJ) include/ppc_decode.h | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) -o $@ ../decompile/ppcdis.c $(OBJ) $(LDFLAGS)

$(BUILD)/obj.o: src/obj.c include/ibmi_obj.h include/ibmi_savf.h include/ibmi_store.h src/ebcdic_tables.h | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) -c -o $@ src/obj.c

$(BUILD)/savf.o: src/savf.c include/ibmi_savf.h include/ibmi_store.h include/ibmi_obj.h src/ebcdic_tables.h | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) -c -o $@ src/savf.c

$(BUILD)/ibmi_savf_dspf.o: src/ibmi_savf_dspf.c include/ibmi_savf_dspf.h \
		include/ibmi_savf.h include/ibmi_store.h include/ibmi_dsp.h include/ibmi_obj.h \
		src/ebcdic_tables.h | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) -c -o $@ src/ibmi_savf_dspf.c

$(BUILD)/ibmi_lib.o: src/ibmi_lib.c include/ibmi_lib.h include/ibmi_savf.h \
		include/ibmi_store.h include/ibmi_savf_dspf.h include/ibmi_dsp.h include/ibmi_obj.h \
		include/ppc_sha256.h src/ebcdic_tables.h | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) -c -o $@ src/ibmi_lib.c

$(OBJDUMP): ../decompile/objdump_json.c $(OBJ_OBJS) include/ibmi_obj.h include/ibmi_savf.h | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) -DIBMI_LEGACY_JSON -o $@ ../decompile/objdump_json.c $(OBJ_OBJS) $(LDFLAGS)

$(BUILD)/image.o: src/image.c include/ibmi_image.h include/ibmi_obj.h \
		include/ppc_audit.h include/ppc_decode.h include/ppc_sha256.h | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) -c -o $@ src/image.c

$(BUILD)/adapter.o: src/adapter.c include/ibmi_adapter.h \
		include/ibmi_image.h include/ppc_machine.h include/ppc_decode.h include/ppc_sha256.h \
		| $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) -c -o $@ src/adapter.c

$(ADAPTER_SETS): tests/adapter_sets.c $(BUILD)/adapter.o \
		$(BUILD)/bitset.o $(BUILD)/machine.o $(STUBS_OBJ) $(CL_OBJ) \
		$(BUILD)/sha256.o $(BUILD)/json.o $(OBJ) \
		include/ibmi_adapter.h include/ibmi_image.h include/ppc_machine.h \
		include/ppc_sha256.h | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) -o $@ tests/adapter_sets.c \
		$(BUILD)/adapter.o $(BUILD)/bitset.o $(BUILD)/machine.o \
		$(STUBS_OBJ) $(CL_OBJ) $(BUILD)/sha256.o $(BUILD)/json.o $(OBJ) \
		$(LDFLAGS) -ldl

adapter-sets: $(ADAPTER_SETS)

# task 93: stage/allocation profiler (test-only, -Wl,--wrap instrumentation)
$(PROF): tests/prof_t93.c tests/prof_wrap.c $(RUN_OBJ) $(OBJ) \
		include/ibmi_image.h include/ibmi_adapter.h include/ibmi_obj.h \
		include/ppc_fixture.h include/ppc_trace.h include/ppc_sha256.h \
		| $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) -o $@ tests/prof_t93.c tests/prof_wrap.c \
		$(RUN_OBJ) $(OBJ) $(LDFLAGS) -ldl \
		-Wl,--wrap=malloc -Wl,--wrap=calloc -Wl,--wrap=realloc \
		-Wl,--wrap=free -Wl,--wrap=sha256_hex -Wl,--wrap=json_parse

profile-t93: $(PROF)

# task 107: test-only trace stage timers, compiled into a separate trace.o
# and linked into a profiling ppcrun.  The normal build never sees the macro.
$(TPROF_TRACE): src/trace.c include/ppc_trace.h include/ppc_machine.h | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) -DPPC_TRACE_PROFILE -c -o $@ src/trace.c

$(TPROF_ALLOC_TRACE): src/trace.c include/ppc_trace.h include/ppc_machine.h | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) -DPPC_TRACE_PROFILE \
		-DPPC_TRACE_PROFILE_ALLOC -c -o $@ src/trace.c

$(TPROF_RUN): src/ppcrun.c $(TPROF_TRACE) $(filter-out $(BUILD)/trace.o,$(RUN_OBJ)) \
		include/ppc_trace.h include/ppc_machine.h include/ibmi_store_ops.h | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) -DPPC_TRACE_PROFILE -o $@ src/ppcrun.c \
		$(filter-out $(BUILD)/trace.o,$(RUN_OBJ)) $(TPROF_TRACE) \
		$(OBJ) $(LDFLAGS) -ldl

$(TPROF_RUN_ALLOC): src/ppcrun.c tests/prof_wrap.c $(TPROF_ALLOC_TRACE) \
		$(filter-out $(BUILD)/trace.o,$(RUN_OBJ)) \
		include/ppc_trace.h include/ppc_machine.h include/ibmi_store_ops.h | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) -DPPC_TRACE_PROFILE \
		-DPPC_TRACE_PROFILE_ALLOC -o $@ src/ppcrun.c tests/prof_wrap.c \
		$(filter-out $(BUILD)/trace.o,$(RUN_OBJ)) $(TPROF_ALLOC_TRACE) \
		$(OBJ) $(LDFLAGS) -ldl -Wl,--wrap=malloc -Wl,--wrap=calloc \
		-Wl,--wrap=realloc -Wl,--wrap=free \
		-Wl,--wrap=sha256_hex -Wl,--wrap=json_parse

trace-prof: $(TPROF_RUN)
trace-prof-alloc: $(TPROF_RUN_ALLOC)

$(BUILD)/run_obj.o: src/run_obj.c include/ppc_run_obj.h \
		include/ibmi_adapter.h include/ibmi_image.h include/ibmi_lib.h \
		include/ibmi_obj.h include/ppc_audit.h include/ppc_decode.h include/ppc_fixture.h \
		include/ppc_ile_init.h include/ppc_sha256.h include/ppc_machine.h | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) -c -o $@ src/run_obj.c

$(BUILD)/ile_init.o: src/ile_init.c include/ppc_ile_init.h \
		include/ibmi_obj.h include/ibmi_name.h \
		include/ppc_machine.h src/ebcdic_tables.h \
		| $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) -c -o $@ src/ile_init.c

$(MKIMAGE): src/mkimage.c $(IMAGE_OBJS) $(BUILD)/obj.o include/ibmi_image.h include/ibmi_obj.h | $(BUILD)
	@mkdir -p $(dir $@)
	$(CC) $(CPPFLAGS) $(CFLAGS) -o $@ src/mkimage.c $(IMAGE_OBJS) $(BUILD)/obj.o $(LDFLAGS)

image-addart: provenance-c $(IMAGE_COMPARE)
	$(IMAGE_COMPARE) --expected $(IMAGE_REF) --actual $(IMAGE_OUT) \
		--entries PEP,ADDART

image-negative: $(MKIMAGE) $(IMAGE_COMPARE) $(IMAGE_SUITE)
	$(IMAGE_SUITE) image-negative --mkimage $(MKIMAGE) \
		--comparator $(IMAGE_COMPARE) --obj $(IMAGE_OBJ) \
		--setup $(IMAGE_SETUP) --expected $(IMAGE_REF) --work $(IMAGE_NEG)

setup-export: $(MKIMAGE) $(IMAGE_COMPARE) $(IMAGE_SUITE) $(REF_STAMP)
	$(IMAGE_SUITE) image-all --mkimage $(MKIMAGE) --comparator $(IMAGE_COMPARE) \
		--root .. --reference-raw $(REF_RAW) --out $(BUILD)/setup-export
	$(IMAGE_SUITE) image-negative --mkimage $(MKIMAGE) \
		--comparator $(IMAGE_COMPARE) --obj $(IMAGE_OBJ) \
		--setup $(IMAGE_SETUP) --expected $(IMAGE_REF) \
		--work $(BUILD)/setup-export-negative

image-all: $(MKIMAGE) $(IMAGE_COMPARE) $(IMAGE_SUITE) $(REF_STAMP)
	$(IMAGE_SUITE) image-all --mkimage $(MKIMAGE) \
		--comparator $(IMAGE_COMPARE) --root .. \
		--reference-raw $(REF_RAW) --out $(IMAGE_ALL)

image-negative-all: $(MKIMAGE) $(IMAGE_COMPARE) $(IMAGE_SUITE) $(REF_STAMP)
	$(IMAGE_SUITE) image-negative-all --mkimage $(MKIMAGE) \
		--comparator $(IMAGE_COMPARE) --root .. \
		--reference-raw $(REF_RAW) --work $(IMAGE_NEG_ALL)

comparator-negative: $(IMAGE_COMPARE) $(REF_STAMP)
	$(IMAGE_COMPARE) --self-test --root .. --reference-raw $(REF_RAW) \
		--work $(BUILD)/comparator-negative

leak-check: $(MKIMAGE)
	ASAN_OPTIONS=detect_leaks=1 sh tests/leak_paths.sh --root .. \
		--mkimage $(MKIMAGE) --work $(BUILD)/leak-check

# Paired baseline/candidate benchmark for the coverage storage.  The
# baseline is the same source built with the historical byte-per-byte
# coverage; normal builds never define IBMI_COVERAGE_BYTE_ARRAY.
BENCH_BASELINE = $(BUILD)/bench-baseline/mkimage
BENCH_COVERAGE = $(BUILD)/bench-coverage

$(BENCH_BASELINE): src/mkimage.c src/image.c src/audit.c src/obj.c \
		include/ibmi_image.h include/ibmi_obj.h | $(BUILD)
	$(MAKE) BUILD=$(BUILD)/bench-baseline MKIMAGE=$(BENCH_BASELINE) \
		CPPFLAGS="$(CPPFLAGS) -DIBMI_COVERAGE_BYTE_ARRAY" \
		$(BENCH_BASELINE)

bench-coverage: $(MKIMAGE) $(BENCH_BASELINE) $(BENCH_LAUNCH)
	sh tests/bench_coverage.sh --root .. \
		--candidate $(MKIMAGE) --baseline $(BENCH_BASELINE) \
		--launcher $(BENCH_LAUNCH) --runs 25 --work $(BENCH_COVERAGE)

$(ALLOC_TEST): tests/obj_alloc_fail.c src/obj.c include/ibmi_obj.h \
		src/ebcdic_tables.h | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) -DIBMI_ALLOC_INJECT -o $@ \
		tests/obj_alloc_fail.c src/obj.c $(LDFLAGS)

# The image builder's private JSON arena and setup parser share one
# allocation-failure sweep: every allocation index in parse -> build ->
# write fails once, and each partially built tree must clean up.
$(IMAGE_ALLOC_TEST): tests/image_alloc_fail.c src/image.c src/obj.c \
		src/sha256.c src/audit.c $(OBJ) include/ibmi_image.h include/ibmi_obj.h \
		include/ppc_decode.h include/ppc_sha256.h include/ppc_audit.h \
		src/ebcdic_tables.h | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) -DIBMI_IMAGE_ALLOC_INJECT -o $@ \
		tests/image_alloc_fail.c src/image.c src/obj.c src/sha256.c \
		src/audit.c $(OBJ) $(LDFLAGS)

image-alloc-fail: $(IMAGE_ALLOC_TEST)
	rm -rf $(BUILD)/image-alloc-fail
	mkdir -p $(BUILD)/image-alloc-fail
	$(IMAGE_ALLOC_TEST) --obj ../objects/mcontobi/ADDART.obj \
		--setup ../reference/ADDART/setup.json \
		--out $(BUILD)/image-alloc-fail/ADDART
	$(IMAGE_ALLOC_TEST) --obj ../objects/mcontobi/ORD101.obj \
		--setup ../reference/ORD101/setup.json \
		--out $(BUILD)/image-alloc-fail/ORD101


$(TEST): tests/test_decode.c $(OBJ) include/ppc_decode.h | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) -o $@ tests/test_decode.c $(OBJ) $(LDFLAGS)

# task 113: committed PPCG goldens expand to exact PPCD-v3 bytes through one
# bounded streaming gzip child. Goldens are frozen from python-reference;
# new expectations come from native evidence.
$(DIS_GOLDEN): tests/dis_golden.c $(OBJ) $(BUILD)/sha256.o $(GZ_CHILD_OBJ) \
		include/ppc_gz_child.h include/ppc_sha256.h \
		include/ppc_decode.h | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) -o $@ tests/dis_golden.c $(OBJ) \
		$(BUILD)/sha256.o $(GZ_CHILD_OBJ) $(LDFLAGS)

dis-golden: $(DIS_GOLDEN)
	$(DIS_GOLDEN) --golden $(DIS_GOLDENS) --suite all

# Focused manifest-validation regressions (task 113 fix): duplicate metadata
# records, unknown oracle script/module names and a malformed object
# inventory must all fail before any suite is decoded.
dis-golden-manifest-negative: $(DIS_GOLDEN)
	sh tests/dis_golden_manifest_negative.sh --dis-golden $(DIS_GOLDEN) \
		--golden $(DIS_GOLDENS) \
		--work $(BUILD)/dis-golden-manifest-negative --timeout 240

# Materialize the verified goldens for manual inspection or regeneration.
# The Python producer is documented above but never runs from make.
fixtures: $(DIS_GOLDEN)
	mkdir -p tests/fixtures
	$(DIS_GOLDEN) --golden $(DIS_GOLDENS) --materialize tests/fixtures

# task 111 fix 2: launch-protocol regressions.  The test object carries the
# test-only fault injection; the production object has no hooks.
$(GZ_CHILD_TEST_OBJ): src/gz_child.c include/ppc_gz_child.h | $(BUILD)
	$(CC) $(CPPFLAGS) -DPPC_GZ_TESTING $(CFLAGS) -c -o $@ src/gz_child.c

$(GZ_CHILD_TEST): tests/gz_child_test.c $(GZ_CHILD_TEST_OBJ) \
		include/ppc_gz_child.h | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) -DPPC_GZ_TESTING -o $@ \
		tests/gz_child_test.c $(GZ_CHILD_TEST_OBJ) $(LDFLAGS)

gz-child-test: $(GZ_CHILD_TEST)
	$(GZ_CHILD_TEST)

$(REFMAT): $(REFMAT_SOURCES) $(GZ_CHILD_OBJ) | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) -o $@ src/refmat.c $(GZ_CHILD_OBJ) \
		src/json.c src/sha256.c $(LDFLAGS)

refmat: $(REFMAT)

$(REFMAT_CASE): tests/refmat_case.c tests/json_edit.c tests/json_edit.h \
		$(BUILD)/json.o $(BUILD)/sha256.o include/ppc_json.h \
		include/ppc_sha256.h | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) -o $@ tests/refmat_case.c \
		tests/json_edit.c $(BUILD)/json.o $(BUILD)/sha256.o $(LDFLAGS)

materialize-objs: $(OBJDUMP)
	sh tests/materialize_mcontobi_objs.sh $(OBJDUMP)

$(REF_STAMP): $(REFERENCE_FILES) $(REFMAT) materialize-objs
	$(REFMAT) --reference $(REFERENCE) --out $(REF_RAW)
	@touch $@

reference-raw: $(REF_STAMP)

clean-ref:
	rm -rf $(REF_RAW)

reference-raw-check: $(REFMAT)
	sh tests/reference_raw_check.sh --root .. \
		--work $(BUILD)/reference-raw-check --build $(BUILD)

refmat-negative: $(REFMAT) $(REFMAT_CASE)
	sh tests/refmat_negative.sh --refmat $(abspath $(REFMAT)) \
		--editor $(abspath $(REFMAT_CASE)) \
		--reference $(abspath $(REFERENCE)) \
		--work $(abspath $(BUILD)/refmat-negative) --timeout 240

test: $(TEST) $(DIS) $(OBJDUMP) $(ALLOC_TEST) $(OBJ_GOLDEN) $(JSON_TEST) \
		$(BEYOND_EOF) harness-negative stderr-negative corpus-negative \
		fuzz-negative reference-raw-check image-all profile-t93 \
		stub-suite-negative scv-boundary fault-trace scv-boundary-negative \
		stub-kinds stub-kinds-negative gz-child-test run-child-test trace-sets \
		trace-alloc-test $(DIS_GOLDEN) dis-golden-manifest-negative bitset-test \
		fixture-record-alloc returns-reparse image-alloc-fail srvpgm-call \
		bound-call $(SERVICE_DISPATCH_TEST)
	$(SERVICE_DISPATCH_TEST)
	$(JSON_TEST)
	$(DIS_GOLDEN) --golden $(DIS_GOLDENS) --suite all
	@for f in $(MALFORMED); do $(TEST) --expect-reject $$f || exit 1; done
	@$(DIS) tests/tiny.bin --base 0x1000 > $(BUILD)/tiny.out
	@cmp $(BUILD)/tiny.out tests/tiny.expected
	@echo "ppcdis tiny fixture: OK"
	$(OBJ_GOLDEN) valid --objdump $(OBJDUMP) --root .. \
		--work $(BUILD)/obj-golden
	$(OBJ_GOLDEN) truncate --objdump $(OBJDUMP) --root .. \
		--work $(BUILD)/obj-golden
	$(ALLOC_TEST) ../objects/mcontobi/ADDART.obj
	$(BEYOND_EOF) --objdump $(OBJDUMP) --obj $(IMAGE_OBJ) \
		--golden tests/golden/beyond_eof-761d344a8409/meta.json

truncate: $(OBJ_GOLDEN) $(OBJDUMP)
	$(OBJ_GOLDEN) truncate --objdump $(OBJDUMP) --root .. \
		--work $(BUILD)/obj-golden

alloc-fail: $(ALLOC_TEST)
	$(ALLOC_TEST) ../objects/mcontobi/ADDART.obj

harness-negative: $(OBJ_GOLDEN)
	@if $(OBJ_GOLDEN) truncate --objdump tests/fake_crash_objdump.sh \
			--root .. --work $(BUILD)/obj-golden-crash \
			> $(BUILD)/truncate-crash.txt 2>&1; then \
		echo "truncate harness accepted a crashing binary"; \
		cat $(BUILD)/truncate-crash.txt; exit 1; \
	fi
	@grep -q "killed by signal" $(BUILD)/truncate-crash.txt
	@echo "truncate harness rejects a crashing binary: OK"

# A correct golden stdout plus a stderr larger than MAX_ERR_SCAN must fail:
# the runner may not confuse "stderr unreadable" with "stderr clean".
stderr-negative: $(OBJ_GOLDEN) $(OBJDUMP)
	@if OBJ_GOLDEN_REAL=$(OBJDUMP) $(OBJ_GOLDEN) truncate \
			--objdump tests/fake_stderr_objdump.sh \
			--root .. --work $(BUILD)/obj-golden-stderr \
			> $(BUILD)/stderr-negative.txt 2>&1; then \
		echo "golden runner accepted an oversized stderr"; \
		cat $(BUILD)/stderr-negative.txt; exit 1; \
	fi
	@grep -q "cannot inspect child stderr" $(BUILD)/stderr-negative.txt
	@echo "golden runner rejects unreadable child stderr: OK"

# Any corpus change (not only a changed entry) must force regeneration.
corpus-negative: $(OBJ_GOLDEN) $(OBJDUMP)
	@rm -rf $(BUILD)/corpus-negative
	@mkdir -p $(BUILD)/corpus-negative/c/tests
	@cp tests/corpus.json $(BUILD)/corpus-negative/c/tests/corpus.json
	@printf '\n' >> $(BUILD)/corpus-negative/c/tests/corpus.json
	@if $(OBJ_GOLDEN) truncate --objdump $(OBJDUMP) \
			--root $(BUILD)/corpus-negative \
			--work $(BUILD)/obj-golden-corpus \
			> $(BUILD)/corpus-negative.txt 2>&1; then \
		echo "golden runner accepted a changed corpus"; \
		cat $(BUILD)/corpus-negative.txt; exit 1; \
	fi
	@grep -q "corpus .* changed" $(BUILD)/corpus-negative.txt
	@grep -q "requires explicit golden" $(BUILD)/corpus-negative.txt
	@echo "golden runner rejects a changed corpus: OK"

fuzz-negative: $(OBJ_GOLDEN) $(OBJDUMP)
	@if $(OBJ_GOLDEN) fuzz --objdump $(OBJDUMP) --root .. \
			--limit 0 --invariant 0 --disable-class vlics \
			--work $(BUILD)/obj-golden-disabled \
			> $(BUILD)/fuzz-disabled.txt 2>&1; then \
		echo "fuzz harness accepted a disabled class"; \
		cat $(BUILD)/fuzz-disabled.txt; exit 1; \
	fi
	@grep -q "TARGETED CLASS MISSING: vlics" $(BUILD)/fuzz-disabled.txt
	@echo "fuzz harness rejects a disabled class: OK"

fuzz: $(OBJ_GOLDEN) $(OBJDUMP)
	$(OBJ_GOLDEN) fuzz --objdump $(OBJDUMP) --root .. \
		--work $(BUILD)/obj-golden

# The full frozen corpus runs without sanitizers; these evenly spaced cases
# plus every targeted class keep sanitizer coverage representative and bounded.
SANITIZER_FUZZ_ARGS = --limit 1024 --stride 12 --invariant 32

fuzz-sanitizer: $(OBJ_GOLDEN) $(OBJDUMP)
	$(OBJ_GOLDEN) fuzz --objdump $(OBJDUMP) --root .. \
		--work $(BUILD)/obj-golden $(SANITIZER_FUZZ_ARGS)

test-negative: $(TEST)
	@status=0; for f in $(NEGATIVE); do \
		tmp=$$(mktemp); \
		if $(TEST) $$f >$$tmp 2>&1; then \
			echo "NEGATIVE $$f unexpectedly passed"; status=1; \
		elif grep -q "^MISMATCH" $$tmp; then \
			echo "negative $$f failed with a mismatch, as expected"; \
		else \
			echo "NEGATIVE $$f failed without a MISMATCH diagnostic"; \
			status=1; \
		fi; \
		rm -f $$tmp; \
	done; exit $$status

$(ILE_INIT_TEST): tests/ile_init_test.c $(RUN_OBJ) $(OBJ) \
		include/ppc_fixture.h include/ppc_ile_init.h include/ppc_machine.h \
		| $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) -o $@ tests/ile_init_test.c \
		$(RUN_OBJ) $(OBJ) $(LDFLAGS) -ldl

$(ILE_INIT_NEG): tests/ile_init_negative.c $(RUN_OBJ) $(OBJ) \
		include/ibmi_obj.h include/ppc_ile_init.h include/ppc_machine.h \
		| $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) -o $@ tests/ile_init_negative.c \
		$(RUN_OBJ) $(OBJ) $(LDFLAGS) -ldl

ile-init-negative: $(ILE_INIT_NEG) materialize-objs
	$(ILE_INIT_NEG) ../objects/mcontobi/ADDART.obj

ile-init-test: $(ILE_INIT_TEST) $(OBJDUMP) $(REF_STAMP) tests/ile_init_check.sh
	sh tests/ile_init_check.sh --test $(abspath $(ILE_INIT_TEST)) \
		--reference $(abspath $(REF_RAW)) \
		--object-root $(abspath ../objects/mcontobi) \
		--dump-root $(abspath ../runtime_dumps) \
		--work $(abspath $(BUILD))/ile-init-check

addart: $(RUN) $(CMP)
	@$(RUN) --fixture "$(REF)" --entry PEP --trace $(BUILD)/trace-PEP.c.json
	@$(RUN) --fixture "$(REF)" --entry ADDART --trace $(BUILD)/trace-ADDART.c.json
	@$(CMP) "$(REF)/trace-PEP.json" $(BUILD)/trace-PEP.c.json
	@$(CMP) "$(REF)/trace-ADDART.json" $(BUILD)/trace-ADDART.c.json
	@echo "addart: PASS (both entries, traces identical)"

addart-obj: $(RUN) $(CMP)
	@$(RUN) --obj "$(IMAGE_OBJ)" --setup "$(IMAGE_SETUP)" \
		--recording "$(REF)" --entry PEP \
		--trace $(BUILD)/trace-obj-PEP.c.json
	@$(RUN) --obj "$(IMAGE_OBJ)" --setup "$(IMAGE_SETUP)" \
		--recording "$(REF)" --entry ADDART \
		--trace $(BUILD)/trace-obj-ADDART.c.json
	@$(CMP) "$(REF)/trace-PEP.json" $(BUILD)/trace-obj-PEP.c.json
	@$(CMP) "$(REF)/trace-ADDART.json" $(BUILD)/trace-obj-ADDART.c.json
	@echo "addart-obj: PASS (both entries from the .obj, traces identical)"

# task 115/119: one per-entry descriptor table.  Each row is
# program|entry|expected exit|setup pin|manifest pin|trace pin|output file.
# The macro runs exactly the listed entries; it never infers an entry list
# and never assumes an exit status.
OBJ11_ADDNUM = \
	'ADDNUM|PEP|0|$(ADDNUM_SETUP_SHA)|$(ADDNUM_MANIFEST_SHA)|$(ADDNUM_PEP_SHA)|ADDNUM-PEP.c.json' \
	'ADDNUM|ADDNUM|0|$(ADDNUM_SETUP_SHA)|$(ADDNUM_MANIFEST_SHA)|$(ADDNUM_ADDNUM_SHA)|ADDNUM-ADDNUM.c.json'
OBJ11_LOG100 = \
	'LOG100|PEP|0|$(LOG100_SETUP_SHA)|$(LOG100_MANIFEST_SHA)|$(LOG100_PEP_SHA)|LOG100-PEP.c.json' \
	'LOG100|LOG100|0|$(LOG100_SETUP_SHA)|$(LOG100_MANIFEST_SHA)|$(LOG100_LOG100_SHA)|LOG100-LOG100.c.json'
OBJ11_ORD900 = \
	'ORD900|PEP|0|$(ORD900_SETUP_SHA)|$(ORD900_MANIFEST_SHA)|$(ORD900_PEP_SHA)|ORD900-PEP.c.json' \
	'ORD900|ORD900|0|$(ORD900_SETUP_SHA)|$(ORD900_MANIFEST_SHA)|$(ORD900_ORD900_SHA)|ORD900-ORD900.c.json'

OBJ_STOPS_A = \
	'ORD100C|PEP|1|$(ORD100C_SETUP_SHA)|$(ORD100C_MANIFEST_SHA)|-|ORD100C-PEP.c.json|||$(ORD100C_CALL_PREFIX)|$(ORD100C_CALL_PC)|$(ORD100C_CALL_STEPS)|$(ORD100C_CALL_REASON)|$(abspath $(CL_JOBS))/ORD100C.job' \
	'ORD100C|ORD100C|1|$(ORD100C_SETUP_SHA)|$(ORD100C_MANIFEST_SHA)|$(ORD100C_ORD100C_SHA)|ORD100C-ORD100C.c.json' \
	'ORD100C2|PEP|1|$(ORD100C2_SETUP_SHA)|$(ORD100C2_MANIFEST_SHA)|-|ORD100C2-PEP.c.json|||$(ORD100C2_CALL_PREFIX)|$(ORD100C2_CALL_PC)|$(ORD100C2_CALL_STEPS)|$(ORD100C2_CALL_REASON)|$(abspath $(CL_JOBS))/ORD100C2.job' \
	'ORD100C2|ORD100C2|1|$(ORD100C2_SETUP_SHA)|$(ORD100C2_MANIFEST_SHA)|$(ORD100C2_ORD100C2_SHA)|ORD100C2-ORD100C2.c.json' \
	'ORD500C|PEP|1|$(ORD500C_SETUP_SHA)|$(ORD500C_MANIFEST_SHA)|-|ORD500C-PEP.c.json|||$(ORD500C_CVT_PREFIX)|$(ORD500C_CVT_PC)|$(ORD500C_CVT_STEPS)|$(ORD500C_CVT_REASON)|$(abspath $(CL_JOBS))/ORD500C.job' \
	'ORD500C|ORD500C|1|$(ORD500C_SETUP_SHA)|$(ORD500C_MANIFEST_SHA)|$(ORD500C_ORD500C_SHA)|ORD500C-ORD500C.c.json' \
	'COU200|PEP|1|$(COU200_SETUP_SHA)|$(COU200_MANIFEST_SHA)|$(COU200_PEP_SHA)|COU200-PEP.c.json' \
	'ART202|PEP|1|$(ART202_SETUP_SHA)|$(ART202_MANIFEST_SHA)||ART202-PEP.c.json|$(MCONTOBI_JOB_USER)|curruser@descriptor-plus32-output-10-v1|$(CURRUSER_PEP_PREFIX)|$(CURRUSER_PEP_STOP_PC)|$(CURRUSER_PEP_STOP_STEPS)|$(CURRUSER_STOP_REASON)' \
	'ORD201|PEP|1|$(ORD201_SETUP_SHA)|$(ORD201_MANIFEST_SHA)|$(ORD201_PEP_SHA)|ORD201-PEP.c.json' \
	'ORD201|ORD201|1|$(ORD201_SETUP_SHA)|$(ORD201_MANIFEST_SHA)|$(ORD201_ORD201_SHA)|ORD201-ORD201.c.json'
OBJ_STOPS_B = \
	'ART801|PEP|1|$(ART801_SETUP_SHA)|$(ART801_MANIFEST_SHA)|$(ART801_PEP_SHA)|ART801-PEP.c.json' \
	'ART801|main|1|$(ART801_SETUP_SHA)|$(ART801_MANIFEST_SHA)|$(ART801_MAIN_SHA)|ART801-main.c.json' \
	'OPM|PEP|1|$(OPM_SETUP_SHA)|$(OPM_MANIFEST_SHA)|$(OPM_PEP_SHA)|OPM-PEP.c.json'
OBJ_STOPS_C = \
	'ART201|PEP|1|$(ART201_SETUP_SHA)|$(ART201_MANIFEST_SHA)|$(ART201_PEP_SHA)|ART201-PEP.c.json' \
	'ORD100|PEP|1|$(ORD100_SETUP_SHA)|$(ORD100_MANIFEST_SHA)|$(ORD100_PEP_SHA)|ORD100-PEP.c.json'
OBJ_STOPS = $(OBJ_STOPS_A) $(OBJ_STOPS_B) $(OBJ_STOPS_C)

# Rows may carry five extra fields after the output name: the run's job
# user, a service spec, a trace prefix length, and the expected new stop
# (pc, steps, reason).  Empty fields keep the old exact-trace behavior.
define obj_entry_run
	@out=$(1); count=0; \
	for row in $(2); do \
		old_ifs=$$IFS; IFS='|'; set -- $$row; IFS=$$old_ifs; \
		p=$$1; entry=$$2; want=$$3; setup=$$4; manifest=$$5; \
		trace=$$6; name=$$7; jobuser=$$8; service=$$9; \
		prefix=$${10}; stop_pc=$${11}; stop_steps=$${12}; \
		stop_reason=$${13}; cljob=$${14}; \
		dir=$(REF_RAW)/$$p; \
		sha=$$(sha256sum "$$dir/manifest.json" | cut -d' ' -f1); \
		if [ "$$sha" != "$$manifest" ]; then \
			echo "$(3): $$p manifest $$sha != pinned $$manifest"; \
			exit 1; \
		fi; \
		sha=$$(sha256sum "$(REFERENCE)/$$p/setup.json" | cut -d' ' -f1); \
		if [ "$$sha" != "$$setup" ]; then \
			echo "$(3): $$p setup $$sha != pinned $$setup"; \
			exit 1; \
		fi; \
		mkdir -p "$$out"; \
		rm -f "$$out/$$name"; \
		extra=; \
		if [ -n "$$service" ]; then \
			extra="--service $$service --service-log $$out/$$name.service.jsonl"; \
		fi; \
		if [ -n "$$jobuser" ]; then extra="$$extra --job-user $$jobuser"; fi; \
		if [ -n "$$cljob" ]; then extra="$$extra --cl-job $$cljob"; fi; \
		rc=0; \
		$(RUN) --obj "../objects/mcontobi/$$p.obj" \
			--setup "$(REFERENCE)/$$p/setup.json" \
			--setup-sha256 "$$setup" --recording "$$dir" \
			--entry $$entry --trace "$$out/$$name" $$extra || rc=$$?; \
		if [ "$$rc" -ne "$$want" ]; then \
			echo "$(3): $$p/$$entry exit $$rc != $$want"; \
			exit 1; \
		fi; \
		if [ ! -f "$$out/$$name" ]; then \
			echo "$(3): $$p/$$entry wrote no trace"; \
			exit 1; \
		fi; \
		if [ -n "$$prefix" ]; then \
			$(CMP) --prefix-steps "$$prefix" \
				"$$dir/trace-$$entry.json" "$$out/$$name" || exit 1; \
		else \
			$(CMP) "$$dir/trace-$$entry.json" "$$out/$$name" || exit 1; \
		fi; \
		if [ -n "$$stop_pc" ]; then \
			jq -e --arg pc "$$stop_pc" --argjson steps "$$stop_steps" \
				--arg reason "$$stop_reason" \
				'.stop.pc.value == $$pc and .stop.steps == $$steps and .stop.reason == $$reason' \
				"$$out/$$name" >/dev/null || { \
				echo "$(3): $$p/$$entry new stop does not match the pinned row"; \
				jq -c '.stop' "$$out/$$name"; exit 1; }; \
		fi; \
		if [ -n "$$trace" ] && [ "$$trace" != "-" ]; then \
			sha=$$(sha256sum "$$out/$$name" | cut -d' ' -f1); \
			if [ "$$sha" != "$$trace" ]; then \
				echo "$(3): $$p/$$entry trace $$sha != pinned $$trace"; \
				exit 1; \
			fi; \
		fi; \
		count=$$((count + 1)); \
	done; \
	echo "$(3): PASS ($$count entries from the .obj)"

endef

addnum-obj: $(RUN) $(CMP) $(REF_STAMP)
	$(call obj_entry_run,$(ADDNUM_OBJ_OUT),$(OBJ11_ADDNUM),addnum-obj)

log100-obj: $(RUN) $(CMP) $(REF_STAMP)
	$(call obj_entry_run,$(LOG100_OBJ_OUT),$(OBJ11_LOG100),log100-obj)

ord900-obj: $(RUN) $(CMP) $(REF_STAMP)
	$(call obj_entry_run,$(ORD900_OBJ_OUT),$(OBJ11_ORD900),ord900-obj)

obj-stops-a: $(RUN) $(CMP) $(REF_STAMP) cl-jobs
	$(call obj_entry_run,$(OBJ_STOPS_A_ACCEPT),$(OBJ_STOPS_A),obj-stops-a)

obj-stops: $(RUN) $(CMP) $(REF_STAMP) cl-jobs
	$(call obj_entry_run,$(OBJ_STOPS_ACCEPT),$(OBJ_STOPS),obj-stops)

# task 155 fix: run-supplied CL job state (library list, QTEMP, variables,
# explicit variable field bindings) for the stopped CL programs.  The
# command block is read from the caller's r4; the job file names no site or
# block address.  The job files are regenerated on every gate run so QTEMP is
# fresh.
cl-jobs: tests/cl_jobs.sh $(RECORD_STORE_CLI)
	sh tests/cl_jobs.sh --work $(abspath $(BUILD)/cl-commands)
	sh tests/cl_jobs.sh --work $(abspath $(BUILD)/cl-commands-a)

# The A entry table and the full 15-row table can run concurrently in the
# full gate; give them separate QTEMP/job directories.
obj-stops-a: CL_WORK = $(BUILD)/cl-commands-a
obj-stops: CL_WORK = $(BUILD)/cl-commands

cl-commands: $(RUN) $(CMP) $(RECORD_STORE_CLI) materialize-objs tests/cl_jobs.sh \
		tests/cl_commands_accept.sh
	sh tests/cl_commands_accept.sh --ppcrun $(abspath $(RUN)) \
		--tracecmp $(abspath $(CMP)) \
		--reference $(abspath $(REFERENCE)) \
		--reference-root $(abspath $(REF_RAW)) \
		--object-root $(abspath ../objects/mcontobi) \
		--work $(abspath $(CL_WORK)/accept)

cl-commands-bench: $(RUN) $(ORD900_ALLOC_SHIM) tests/cl_jobs.sh \
		tests/cl_commands_bench.sh cl-jobs
	sh tests/cl_commands_bench.sh --ppcrun $(abspath $(RUN)) \
		--alloc-shim $(abspath $(ORD900_ALLOC_SHIM)) \
		--reference $(abspath $(REFERENCE)) \
		--reference-root $(abspath $(REF_RAW)) \
		--object-root $(abspath ../objects/mcontobi) \
		--jobs $(abspath $(CL_JOBS)) \
		--work $(abspath $(CL_WORK)/bench) --runs $(BENCH_RUNS)

# task 155 fix: focused handler rows.  Every input is an object block (or a
# marked negative/test block) and every assertion is guest pc/steps or a
# store/job effect, never a report string.
$(CL_UNIT): tests/cl_commands_unit.c $(EXEC_OBJ) $(BUILD)/ibmi_dds.o $(OBJ) \
		include/ibmi_cl.h include/ibmi_name.h include/ibmi_store.h \
		include/ppc_machine.h | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) -o $@ tests/cl_commands_unit.c \
		$(EXEC_OBJ) $(BUILD)/ibmi_dds.o $(OBJ) $(LDFLAGS) -ldl

cl-commands-unit: $(CL_UNIT) materialize-objs
	$(CL_UNIT) --root .. --object-root ../objects/mcontobi

$(INSN_FOCUS): tests/instruction_focus.c $(EXEC_OBJ) $(OBJ) \
		include/ppc_decode.h include/ppc_machine.h | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) -o $@ tests/instruction_focus.c \
		$(EXEC_OBJ) $(OBJ) $(LDFLAGS) -ldl

instruction-focus: $(INSN_FOCUS)
	$(INSN_FOCUS)

# Combined ASan/UBSan/LSan stage for the handler success and error paths.
$(CL_SANITIZE): tests/cl_commands_unit.c src/ibmi_cl.c src/ibmi_name.c \
		src/ibmi_store.c src/ibmi_store_ops.c src/ibmi_dds.c src/machine.c src/stubs.c \
		src/ppc_sql.c src/ibmi_dec.c src/ibmi_dt.c src/ibmi_msgq.c \
		src/ibmi_sql.c src/bitset.c src/json.c src/sha256.c src/fixture.c \
		src/trace.c src/audit.c src/decode.c include/ibmi_cl.h \
		include/ibmi_name.h include/ibmi_store.h include/ibmi_store_ops.h \
		include/ibmi_dec.h include/ibmi_dt.h include/ibmi_msgq.h include/ibmi_sql.h \
		include/ppc_stubs_internal.h include/ppc_machine.h include/ppc_decode.h \
		include/ppc_json.h include/ppc_sha256.h | $(BUILD)
	$(CC) $(CPPFLAGS) -O1 -g -std=c11 -Wall -Wextra -Werror \
		-fsanitize=address,undefined -fno-omit-frame-pointer -o $@ \
		tests/cl_commands_unit.c src/ibmi_cl.c src/ibmi_name.c \
		src/ibmi_store.c src/ibmi_store_ops.c src/ibmi_dds.c src/machine.c src/stubs.c \
		src/ppc_sql.c src/ibmi_dec.c src/ibmi_dt.c src/ibmi_msgq.c \
		src/ibmi_sql.c src/bitset.c src/json.c src/sha256.c src/fixture.c \
		src/trace.c src/audit.c src/decode.c -fsanitize=address,undefined -ldl

cl-commands-sanitize: $(CL_SANITIZE)
	ASAN_OPTIONS=detect_leaks=1 UBSAN_OPTIONS=halt_on_error=1 \
		$(CL_SANITIZE) --root .. --object-root ../objects/mcontobi

# task 147: the runtime-import service, its new ART202 stops and the ART201
# native-value equivalence (jq is the only extra tool).
curruser-accept: $(RUN) $(CMP) $(REF_STAMP)
	sh tests/curruser_accept.sh --ppcrun $(abspath $(RUN)) \
		--tracecmp $(abspath $(CMP)) \
		--reference $(abspath $(REFERENCE)) \
		--reference-root $(abspath $(REF_RAW)) \
		--object-root ../objects/mcontobi \
		--work $(abspath $(CURRUSER_OUT))

# task 154: LOG100's QUSCRTUS/QUSPTRUS calls run on the user-space table.
user-space-accept: $(RUN) $(REF_STAMP)
	sh tests/user_space_accept.sh --ppcrun $(abspath $(RUN)) \
		--reference $(abspath $(REF_LOG)) \
		--work $(abspath $(USER_SPACE_OUT))

obj-stops-bench: $(RUN) $(ORD900_ALLOC_SHIM) $(REF_STAMP)
	@rm -rf $(OBJ_STOPS_BENCH) && mkdir -p $(OBJ_STOPS_BENCH)
	@: >$(OBJ_STOPS_OUT)/bench-entries
	@for row in $(OBJ_STOPS); do \
		old_ifs=$$IFS; IFS='|'; set -- $$row; IFS=$$old_ifs; \
		printf '%s %s %s\n' "$$1" "$$2" "$$3" \
			>>$(OBJ_STOPS_OUT)/bench-entries; \
	done
	sh tests/obj_stops_bench.sh --ppcrun $(RUN) \
		--alloc-shim $(ORD900_ALLOC_SHIM) \
		--reference-root "$(REF_RAW)" --reference "$(REFERENCE)" \
		--object-root ../objects/mcontobi \
		--entries $(OBJ_STOPS_OUT)/bench-entries \
		--out $(OBJ_STOPS_BENCH) --runs $(BENCH_RUNS) --timeout 240

# task 125: the ART201/ORD100 PEP entries in matching trace modes.  Each
# mode runs both object and fixture playback; wall/RSS are measured without
# LD_PRELOAD and allocations in the separate shim pass.
obj-rules-bench: $(RUN) $(ORD900_ALLOC_SHIM) $(REF_STAMP)
	@rm -rf $(OBJ_RULES_OUT) && mkdir -p $(OBJ_RULES_OUT)
	@: >$(OBJ_RULES_OUT)/entries
	@for row in $(OBJ_STOPS_C); do \
		old_ifs=$$IFS; IFS='|'; set -- $$row; IFS=$$old_ifs; \
		printf '%s %s %s\n' "$$1" "$$2" "$$3" \
			>>$(OBJ_RULES_OUT)/entries; \
	done
	sh tests/obj_stops_bench.sh --ppcrun $(RUN) \
		--alloc-shim $(ORD900_ALLOC_SHIM) --tracecmp $(CMP) \
		--reference-root "$(REF_RAW)" --reference "$(REFERENCE)" \
		--object-root ../objects/mcontobi \
		--entries $(OBJ_RULES_OUT)/entries \
		--modes untraced,trace-null,trace-file \
		--out $(OBJ_RULES_BENCH) --runs $(BENCH_RUNS) --timeout 240

addnum: $(RUN) $(CMP) $(REF_STAMP)
	@sha=$$(sha256sum "$(REF_NUM)/manifest.json" | cut -d' ' -f1); \
	if [ "$$sha" != "$(ADDNUM_MANIFEST_SHA)" ]; then \
		echo "addnum: fixture manifest $$sha != pinned $(ADDNUM_MANIFEST_SHA)"; \
		exit 1; \
	fi
	@rm -rf $(ADDNUM_OUT) && mkdir -p $(ADDNUM_OUT)
	@$(RUN) --fixture "$(REF_NUM)" --entry PEP \
		--trace $(ADDNUM_OUT)/trace-PEP.c.json
	@$(RUN) --fixture "$(REF_NUM)" --entry ADDNUM \
		--trace $(ADDNUM_OUT)/trace-ADDNUM.c.json
	@$(CMP) "$(REF_NUM)/trace-PEP.json" \
		$(ADDNUM_OUT)/trace-PEP.c.json
	@$(CMP) "$(REF_NUM)/trace-ADDNUM.json" \
		$(ADDNUM_OUT)/trace-ADDNUM.c.json
	@test "$$(sha256sum $(ADDNUM_OUT)/trace-PEP.c.json | cut -d' ' -f1)" \
		= "$(ADDNUM_PEP_SHA)"
	@test "$$(sha256sum $(ADDNUM_OUT)/trace-ADDNUM.c.json | cut -d' ' -f1)" \
		= "$(ADDNUM_ADDNUM_SHA)"
	@echo "addnum: PASS (both entries, traces identical)"

addnum-negative: $(RUN) $(CMP) $(REF_STAMP) $(ADDNUM_NEG)
	$(ADDNUM_NEG) --ppcrun $(RUN) --tracecmp $(CMP) \
		--reference "$(REF_NUM)" --work $(ADDNUM_OUT)/negative

addnum-bench: $(RUN) $(CMP) $(BENCH_LAUNCH) $(REF_STAMP)
	sh tests/addnum_bench_negative.sh --ppcrun $(RUN) --tracecmp $(CMP) \
		--launcher $(BENCH_LAUNCH) --reference "$(REF_NUM)" \
		--work $(ADDNUM_OUT)/bench-negative --timeout 20
	sh tests/addnum_bench.sh --ppcrun $(RUN) --tracecmp $(CMP) \
		--launcher $(BENCH_LAUNCH) --reference "$(REF_NUM)" \
		--out $(ADDNUM_OUT)/bench --repeat $(BENCH_ADDNUM_RUNS)

log100: $(RUN) $(CMP) $(REF_STAMP)
	@sha=$$(sha256sum "$(REF_LOG)/manifest.json" | cut -d' ' -f1); \
	if [ "$$sha" != "$(LOG100_MANIFEST_SHA)" ]; then \
		echo "log100: fixture manifest $$sha != pinned $(LOG100_MANIFEST_SHA)"; \
		exit 1; \
	fi
	@rm -rf $(LOG100_OUT) && mkdir -p $(LOG100_OUT)
	@$(RUN) --fixture "$(REF_LOG)" --entry PEP \
		--trace $(LOG100_OUT)/trace-PEP.c.json
	@$(RUN) --fixture "$(REF_LOG)" --entry LOG100 \
		--trace $(LOG100_OUT)/trace-LOG100.c.json
	@$(CMP) "$(REF_LOG)/trace-PEP.json" \
		$(LOG100_OUT)/trace-PEP.c.json
	@$(CMP) "$(REF_LOG)/trace-LOG100.json" \
		$(LOG100_OUT)/trace-LOG100.c.json
	@test "$$(sha256sum $(LOG100_OUT)/trace-PEP.c.json | cut -d' ' -f1)" \
		= "$(LOG100_PEP_SHA)"
	@test "$$(sha256sum $(LOG100_OUT)/trace-LOG100.c.json | cut -d' ' -f1)" \
		= "$(LOG100_LOG100_SHA)"
	@echo "log100: PASS (both entries, traces identical)"

log100-negative: $(RUN) $(CMP) $(REF_STAMP)
	sh tests/log100_negative.sh --ppcrun $(RUN) --tracecmp $(CMP) \
		--reference "$(REF_LOG)" --work $(LOG100_OUT)/negative

log100-bench: $(RUN) $(REF_STAMP)
	@for entry in PEP LOG100; do \
		$(RUN) --fixture "$(REF_LOG)" --entry $$entry --bench; \
	done

ord900: $(RUN) $(CMP) $(REF_STAMP)
	@sha=$$(sha256sum "$(REF_ORD)/manifest.json" | cut -d' ' -f1); \
	if [ "$$sha" != "$(ORD900_MANIFEST_SHA)" ]; then \
		echo "ord900: fixture manifest $$sha != pinned $(ORD900_MANIFEST_SHA)"; \
		exit 1; \
	fi
	@rm -rf $(ORD900_OUT) && mkdir -p $(ORD900_OUT)
	@$(RUN) --fixture "$(REF_ORD)" --entry PEP \
		--trace $(ORD900_OUT)/trace-PEP.c.json
	@$(RUN) --fixture "$(REF_ORD)" --entry ORD900 \
		--trace $(ORD900_OUT)/trace-ORD900.c.json
	@$(CMP) "$(REF_ORD)/trace-PEP.json" \
		$(ORD900_OUT)/trace-PEP.c.json
	@$(CMP) "$(REF_ORD)/trace-ORD900.json" \
		$(ORD900_OUT)/trace-ORD900.c.json
	@test "$$(sha256sum $(ORD900_OUT)/trace-PEP.c.json | cut -d' ' -f1)" \
		= "$(ORD900_PEP_SHA)"
	@test "$$(sha256sum $(ORD900_OUT)/trace-ORD900.c.json | cut -d' ' -f1)" \
		= "$(ORD900_ORD900_SHA)"
	@echo "ord900: PASS (both entries, traces identical)"

ord900-negative: $(RUN) $(CMP) $(STUB_CASE) $(REF_STAMP)
	sh tests/ord900_negative.sh --ppcrun $(RUN) --tracecmp $(CMP) \
		--stub-case $(STUB_CASE) --reference "$(REF_ORD)" \
		--work $(ORD900_OUT)/negative --timeout 240 --self-test

ord900-bench: $(RUN) $(CMP) $(REC_BENCH) $(ORD900_ALLOC_SHIM) $(REF_STAMP)
	sh tests/ord900_bench.sh --ppcrun $(RUN) \
		--handler-bench $(REC_BENCH) --alloc-shim $(ORD900_ALLOC_SHIM) \
		--tracecmp $(CMP) --reference "$(REF_ORD)" \
		--out $(ORD900_OUT)/bench --runs 14 --timeout 240

# task 150: ORD900 on the C record store and the run-supplied data areas.
$(ORD900_CASE): tests/ord900_case.c | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) -o $@ tests/ord900_case.c $(LDFLAGS)

$(ORD900_STORE_TEST): tests/ord900_store_test.c $(RUN_OBJ) $(OBJ) \
		include/ibmi_store.h include/ppc_machine.h \
		tests/ord900/ORDER.pf.dds tests/ord900/ORDER1.lf.dds | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) -o $@ tests/ord900_store_test.c \
		$(RUN_OBJ) $(OBJ) $(LDFLAGS) -ldl -Wl,--wrap=malloc \
		-Wl,--wrap=calloc -Wl,--wrap=realloc

ord900-store-test: $(ORD900_STORE_TEST)
	$(ORD900_STORE_TEST)

$(ORD900_CHECKPOINTS): tests/ord900_checkpoints.c $(BUILD)/json.o \
		include/ppc_json.h | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) -o $@ tests/ord900_checkpoints.c \
		$(BUILD)/json.o $(LDFLAGS)

# task 164: the T159BOUND session-3 evidence table (17 conversions) must
# reproduce byte for byte from the PUB400 dumps, including every SHA-256.
.PHONY: sysconst-t159
sysconst-t159: tests/sysconst/t159-session3.sh tests/sysconst/t159-session3.tsv
	sh tests/sysconst/t159-session3.sh --check

# Programs that end normally on C services alone (--no-recording).  Raise
# PROGRESS_EXPECT when a program starts to count; the gate fails below it.
PROGRESS_EXPECT ?= 32
PROGRESS_FILES_DIR = $(BUILD)/progress-files
PROGRESS_FILES = $(PROGRESS_FILES_DIR)/.stamp
$(PROGRESS_FILES): $(RECORD_STORE_CLI) tests/progress_files.sh \
		$(CORPUS_ROOT)/c/tests/native_layout/PARAMETER.pf.dds \
		$(CORPUS_ROOT)/c/tests/native_layout/DETORD.pf.dds \
		$(CORPUS_ROOT)/c/tests/native_layout/DETORD1.lf.dds \
		$(CORPUS_ROOT)/c/tests/native_layout/ARTICLE.pf.dds \
		$(CORPUS_ROOT)/c/tests/native_layout/ARTICLE1.lf.dds \
		$(CORPUS_ROOT)/c/tests/native_layout/ARTIPROV.pf.dds \
		$(CORPUS_ROOT)/c/tests/native_layout/ARTIPRO1.lf.dds \
		$(CORPUS_ROOT)/c/tests/native_layout/CUSTOMER.pf.dds \
		$(CORPUS_ROOT)/c/tests/native_layout/CUSTOME1.lf.dds \
		$(CORPUS_ROOT)/c/tests/native_layout/PROVIDER.pf.dds \
		$(CORPUS_ROOT)/c/tests/native_layout/PROVIDE1.lf.dds \
		$(CORPUS_ROOT)/c/tests/dspf/vatdef.pf.dds $(CORPUS_ROOT)/c/tests/dspf/SAMREF.PF.dds \
		$(CORPUS_ROOT)/c/tests/ord900/ORDER.pf.dds $(CORPUS_ROOT)/c/tests/ord900/ORDER1.lf.dds \
		$(CORPUS_ROOT)/reference/native/layouts.tsv $(CORPUS_ROOT)/reference/native/keys.tsv
	IBMI_CORPUS_DIR=$(CORPUS_ROOT) sh tests/progress_files.sh --ibmistore $(RECORD_STORE_CLI) \
		--out $(PROGRESS_FILES_DIR) \
		--native-layouts $(CORPUS_ROOT)/reference/native/layouts.tsv \
		--native-keys $(CORPUS_ROOT)/reference/native/keys.tsv
	touch $(PROGRESS_FILES)

# ORD900's progress inputs are the captured case C contents, not the
# DDS-built empty stores above; keep them in their own folder.
ORD900_PROGRESS_STORE = $(PROGRESS_FILES_DIR)/ord900/ORDER1
ORD900_PROGRESS_DUMP = $(CORPUS_ROOT)/runtime_dumps/2026-11-16/ord900-cases
$(ORD900_PROGRESS_STORE): $(RECORD_STORE_CLI) $(ORD900_CASE) \
		$(CORPUS_ROOT)/c/tests/ord900/ORDER.pf.dds $(CORPUS_ROOT)/c/tests/ord900/ORDER1.lf.dds \
		$(ORD900_PROGRESS_DUMP)/order-C-before-S20261115B.bin \
		$(ORD900_PROGRESS_DUMP)/lastordno-C-before-S20261115B.bin \
		$(ORD900_PROGRESS_DUMP)/lastordno-C-after-S20261115B.bin \
		$(ORD900_PROGRESS_DUMP)/order-C-after-S20261115B.bin \
		$(PROGRESS_FILES) | $(BUILD)
	@# After the shared stamp: progress_files.sh empties $(PROGRESS_FILES_DIR).
	rm -rf $(PROGRESS_FILES_DIR)/ord900
	mkdir -p $(PROGRESS_FILES_DIR)/ord900
	$(RECORD_STORE_CLI) create --dds $(CORPUS_ROOT)/c/tests/ord900/ORDER.pf.dds \
		--native-layouts $(CORPUS_ROOT)/reference/native/layouts.tsv \
		--native-keys $(CORPUS_ROOT)/reference/native/keys.tsv \
		--out $(PROGRESS_FILES_DIR)/ord900/ORDER
	$(ORD900_CASE) records \
		$(ORD900_PROGRESS_DUMP)/order-C-before-S20261115B.bin \
		> $(PROGRESS_FILES_DIR)/ord900/order.before.hex
	$(RECORD_STORE_CLI) import \
		--store $(PROGRESS_FILES_DIR)/ord900/ORDER \
		--hex $(PROGRESS_FILES_DIR)/ord900/order.before.hex
	@test "$$($(ORD900_CASE) dataarea \
		$(ORD900_PROGRESS_DUMP)/lastordno-C-before-S20261115B.bin \
		| cut -f2)" = 60719 || \
		{ echo "progress: case C LASTORDNO is not 60719" >&2; exit 1; }
	$(RECORD_STORE_CLI) create --dds $(CORPUS_ROOT)/c/tests/ord900/ORDER1.lf.dds \
		--ref $(CORPUS_ROOT)/c/tests/ord900/ORDER.pf.dds \
		--native-layouts $(CORPUS_ROOT)/reference/native/layouts.tsv \
		--native-keys $(CORPUS_ROOT)/reference/native/keys.tsv \
		--out $(ORD900_PROGRESS_STORE)

.PHONY: progress progress-files
progress-files: $(PROGRESS_FILES) $(ORD900_PROGRESS_STORE)

$(KNOWN_EQ): tests/known_eq.c $(BUILD)/json.o include/ppc_json.h | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) -o $@ tests/known_eq.c $(BUILD)/json.o \
		$(LDFLAGS)

.PHONY: known-eq-test
known-eq-test: $(KNOWN_EQ)
	$(KNOWN_EQ) --self-test

.PHONY: progress
progress: $(RUN) $(OBJDUMP) $(RECORD_STORE_CLI) $(ORD900_CASE) materialize-objs \
		$(ORD900_PROGRESS_STORE) $(KNOWN_EQ) tests/progress.sh \
		tests/progress.tsv tests/progress_addnum.sh tests/progress_known_eq.sh \
		tests/progress_addart.sh \
		tests/progress_art801.sh tests/progress_cou200.sh \
		tests/progress_log100.sh tests/progress_opm.sh \
		tests/progress_ord100.sh tests/progress_ord100c.sh \
		tests/progress_ord900.sh \
		tests/progress_ord201.sh $(CORPUS_ROOT)/c/tests/dspf/ord201-f3.script \
		tests/progress_ord202.sh $(CORPUS_ROOT)/c/tests/dspf/ord202-f3.script \
		tests/progress_mconsjlennon.sh \
		tests/progress_samco.sh \
		$(CORPUS_ROOT)/c/tests/mconsjlennon/BTID.DSPF.dds \
		$(CORPUS_ROOT)/c/tests/mconsjlennon/btir-roll.script \
		$(CORPUS_ROOT)/c/tests/mconsjlennon/BOOTH.DSPF.dds \
		$(CORPUS_ROOT)/c/tests/mconsjlennon/booth-flow.script \
		tests/cl_jobs.sh \
		$(CORPUS_ROOT)/c/tests/baseline/log100-us.json.gz \
		$(CORPUS_ROOT)/c/tests/baseline/log100-us-post-init.json.gz \
		$(CORPUS_ROOT)/c/tests/baseline/log100-us-post-init.bin.gz \
		$(CORPUS_ROOT)/c/tests/dspf/ART201D.dspf.dds $(CORPUS_ROOT)/c/tests/dspf/ART202D.dspf.dds \
		$(CORPUS_ROOT)/c/tests/dspf/ORD100D.DSPF.dds $(CORPUS_ROOT)/c/tests/dspf/ORD101D.DSPF.dds \
		$(CORPUS_ROOT)/c/tests/dspf/ORD202D.DSPF.dds $(wildcard $(CORPUS_ROOT)/c/tests/dspf/*.dds) \
		$(REF_STAMP) $(PROGRESS_FILES) $(IBMILIB)
	IBMI_CORPUS_DIR=$(CORPUS_ROOT) \
	IBMILIB=$(abspath $(IBMILIB)) \
	ORD900_PROGRESS_STORE=$(abspath $(ORD900_PROGRESS_STORE)) \
	sh tests/progress.sh --ppcrun $(abspath $(RUN)) \
		--reference $(abspath $(REF_RAW)) --table tests/progress.tsv \
		--work $(abspath $(BUILD))/progress --expect $(PROGRESS_EXPECT) \
		--ibmistore $(abspath $(RECORD_STORE_CLI)) \
		--case-tool $(abspath $(ORD900_CASE)) \
		--known-eq $(abspath $(KNOWN_EQ)) \
		--objdump $(abspath $(OBJDUMP))

ord900-store: $(RUN) $(RECORD_STORE_CLI) $(ORD900_CASE) \
		$(ORD900_CHECKPOINTS) tests/ord900_store.sh $(REF_STAMP)
	sh tests/ord900_store.sh --ppcrun $(RUN) \
		--ibmistore $(RECORD_STORE_CLI) --case-tool $(ORD900_CASE) \
		--checkpoint-tool $(ORD900_CHECKPOINTS)

# task 150 fix: job-state argument validation (empty VALUE/metadata).
jobargs-negative: $(RUN) tests/ppcrun_jobargs_negative.sh $(REF_STAMP)
	sh tests/ppcrun_jobargs_negative.sh --ppcrun $(RUN)

# task 115: object-mode 1.1 negatives, including the unused-occurrence proof
# that ppc_rules_complete() runs only after the manifest minor is propagated.
obj11-negative: $(RUN) $(CMP) $(REF_STAMP)
	sh tests/obj11_negative.sh --ppcrun $(RUN) --tracecmp $(CMP) \
		--reference-root "$(REF_RAW)" --reference "$(REFERENCE)" \
		--object-root "../objects/mcontobi" \
		--work $(BUILD)/obj11-negative --timeout 240 --self-test

obj11-bench: $(RUN) $(ORD900_ALLOC_SHIM) $(REF_STAMP)
	sh tests/obj11_bench.sh --ppcrun $(RUN) \
		--alloc-shim $(ORD900_ALLOC_SHIM) \
		--reference-root "$(REF_RAW)" --reference "$(REFERENCE)" \
		--object-root "../objects/mcontobi" \
		--out $(BUILD)/obj11-bench --runs $(BENCH_RUNS) --timeout 240

# task 109: the three unknown-result-scv terminal boundaries and their
# fallback text; every trace is compared and hash-pinned.
scv-boundary: $(RUN) $(CMP) $(REF_STAMP)
	@for spec in \
		"ORD100C $(SCV_ORD100C_MANIFEST_SHA)" \
		"ORD100C2 $(SCV_ORD100C2_MANIFEST_SHA)" \
		"ORD500C $(SCV_ORD500C_MANIFEST_SHA)"; do \
		set -- $$spec; p=$$1; want=$$2; \
		sha=$$(sha256sum "$(REF_RAW)/$$p/manifest.json" | cut -d' ' -f1); \
		if [ "$$sha" != "$$want" ]; then \
			echo "scv-boundary: $$p manifest $$sha != pinned $$want"; \
			exit 1; \
		fi; \
	done
	@rm -rf $(SCV_ACCEPT) && mkdir -p $(SCV_ACCEPT)
	@for p in ORD100C ORD100C2 ORD500C; do \
		for e in PEP $$p; do \
			rc=0; \
			$(RUN) --fixture "$(REF_RAW)/$$p" --entry $$e \
				--trace $(SCV_ACCEPT)/trace-$$p-$$e.c.json || rc=$$?; \
			if [ $$rc -ne 1 ]; then \
				echo "scv-boundary: $$p/$$e exit $$rc != 1"; exit 1; \
			fi; \
			$(CMP) "$(REF_RAW)/$$p/trace-$$e.json" \
				$(SCV_ACCEPT)/trace-$$p-$$e.c.json || exit 1; \
		done; \
	done
	@test "$$(sha256sum $(SCV_ACCEPT)/trace-ORD100C-PEP.c.json | cut -d' ' -f1)" = "$(SCV_ORD100C_PEP_SHA)"
	@test "$$(sha256sum $(SCV_ACCEPT)/trace-ORD100C-ORD100C.c.json | cut -d' ' -f1)" = "$(SCV_ORD100C_ORD100C_SHA)"
	@test "$$(sha256sum $(SCV_ACCEPT)/trace-ORD100C2-PEP.c.json | cut -d' ' -f1)" = "$(SCV_ORD100C2_PEP_SHA)"
	@test "$$(sha256sum $(SCV_ACCEPT)/trace-ORD100C2-ORD100C2.c.json | cut -d' ' -f1)" = "$(SCV_ORD100C2_ORD100C2_SHA)"
	@test "$$(sha256sum $(SCV_ACCEPT)/trace-ORD500C-PEP.c.json | cut -d' ' -f1)" = "$(SCV_ORD500C_PEP_SHA)"
	@test "$$(sha256sum $(SCV_ACCEPT)/trace-ORD500C-ORD500C.c.json | cut -d' ' -f1)" = "$(SCV_ORD500C_ORD500C_SHA)"
	@echo "scv-boundary: PASS (6 entries, traces byte-identical)"

# frozen terminal-fault units: instruction trap, boundary fault, a stub that
# appends a call and changes state before trapping, and the no-fault stops.
fault-trace: $(TRACE_FAULT) $(CMP)
	@rm -rf $(BUILD)/fault-trace && mkdir -p $(BUILD)/fault-trace
	@set -e; $(TRACE_FAULT) --list | cut -f1 >$(BUILD)/fault-trace/cases; \
	while IFS= read -r name; do \
		golden=$(FAULT_GOLDEN)/$$name.json; \
		if [ ! -f "$$golden" ]; then \
			echo "fault-trace: missing frozen unit $$golden" >&2; \
			exit 1; \
		fi; \
		$(TRACE_FAULT) $$name $(BUILD)/fault-trace/$$name.c.json \
			>$(BUILD)/fault-trace/$$name.out; \
		$(CMP) "$$golden" $(BUILD)/fault-trace/$$name.c.json; \
		cmp "$$golden" $(BUILD)/fault-trace/$$name.c.json; \
	done <$(BUILD)/fault-trace/cases
	@test "$$(wc -l <$(BUILD)/fault-trace/cases)" -eq 8
	@test "$$(ls $(FAULT_GOLDEN)/*.json | wc -l)" -eq 8
	@echo "fault-trace: PASS (8 frozen terminal-fault units byte-identical)"

# task 112: focused set-delta units.  The goldens are the pre-task-112
# writer's bytes on integ-t109-t107; the incremental and chunked writers must
# reproduce them exactly.
trace-sets: $(TRACE_SETS) $(TRACE_SETS_SMALL) $(CMP)
	@rm -rf $(BUILD)/trace-sets && mkdir -p $(BUILD)/trace-sets
	@set -e; $(TRACE_SETS) --list >$(BUILD)/trace-sets/cases; \
	while IFS= read -r name; do \
		golden=$(SET_GOLDEN)/$$name.json; \
		if [ ! -f "$$golden" ]; then \
			echo "trace-sets: missing frozen unit $$golden" >&2; \
			exit 1; \
		fi; \
		$(TRACE_SETS) $$name $(BUILD)/trace-sets/$$name.c.json; \
		$(CMP) "$$golden" $(BUILD)/trace-sets/$$name.c.json; \
	done <$(BUILD)/trace-sets/cases
	@set -e; $(TRACE_SETS_SMALL) --list >$(BUILD)/trace-sets/small-cases; \
	while IFS= read -r name; do \
		golden=$(SET_GOLDEN)/$$name.json; \
		$(TRACE_SETS_SMALL) $$name \
			$(BUILD)/trace-sets/$$name.small.json; \
		$(CMP) "$$golden" $(BUILD)/trace-sets/$$name.small.json; \
	done <$(BUILD)/trace-sets/small-cases
	@test "$$(wc -l <$(BUILD)/trace-sets/cases)" -eq 13
	@test "$$(wc -l <$(BUILD)/trace-sets/small-cases)" -eq 13
	@test "$$(ls $(SET_GOLDEN)/*.json | wc -l)" -eq 13
	@echo "trace-sets: PASS (13 frozen set-delta units, 64 KiB and 64-byte chunks)"

scv-boundary-negative: $(RUN) $(CMP) $(TRACE_FAULT) $(REF_STAMP)
	sh tests/scv_boundary_negative.sh --ppcrun $(RUN) \
		--tracecmp $(CMP) --trace-fault $(TRACE_FAULT) \
		--scv-root $(REF_RAW) --check-reference $(REF_ORD) \
		--golden $(FAULT_GOLDEN) --work $(SCV_NEG) \
		--timeout 240 --self-test

scv-boundary-bench: $(RUN) $(CMP) $(TRACE_FAULT) $(ORD900_ALLOC_SHIM) $(REF_STAMP)
	sh tests/scv_boundary_bench.sh --ppcrun $(RUN) \
		--alloc-shim $(ORD900_ALLOC_SHIM) --tracecmp $(CMP) \
		--scv-root $(REF_RAW) --out $(SCV_BENCH) \
		--runs 14 --timeout 240

# task 110: boundary-helper and opaque-file-call acceptance.  The five
# manifests and seven traces are pinned; ppcrun must exit exactly 1 because
# every entry ends at a trap or boundary.  The frozen units add handler
# semantics the acceptance entries never execute.  Task 151 retired the
# ART202 direct entry (it reads the missing PEP parameter block; the ART202
# PEP row covers the same procedure).
stub-kinds: $(RUN) $(CMP) $(STUB_KINDS) $(REF_STAMP)
	@for spec in \
		"ART801 $(STUBK_ART801_MANIFEST_SHA)" \
		"COU200 $(STUBK_COU200_MANIFEST_SHA)" \
		"OPM $(STUBK_OPM_MANIFEST_SHA)" \
		"ART202 $(STUBK_ART202_MANIFEST_SHA)" \
		"ORD201 $(STUBK_ORD201_MANIFEST_SHA)"; do \
		set -- $$spec; p=$$1; want=$$2; \
		sha=$$(sha256sum "$(REF_RAW)/$$p/manifest.json" | cut -d' ' -f1); \
		if [ "$$sha" != "$$want" ]; then \
			echo "stub-kinds: $$p manifest $$sha != pinned $$want"; \
			exit 1; \
		fi; \
	done
	@rm -rf $(STUB_KINDS_ACCEPT) && mkdir -p $(STUB_KINDS_ACCEPT)
	@for spec in \
		"ART801 PEP $(STUBK_ART801_PEP_SHA)" \
		"ART801 main $(STUBK_ART801_MAIN_SHA)" \
		"COU200 PEP $(STUBK_COU200_PEP_SHA)" \
		"OPM PEP $(STUBK_OPM_PEP_SHA)" \
		"ART202 PEP $(STUBK_ART202_PEP_SHA)" \
		"ORD201 PEP $(STUBK_ORD201_PEP_SHA)" \
		"ORD201 ORD201 $(STUBK_ORD201_ORD201_SHA)"; do \
		set -- $$spec; p=$$1; e=$$2; want=$$3; \
		rc=0; \
		$(RUN) --fixture "$(REF_RAW)/$$p" --entry $$e \
			--trace $(STUB_KINDS_ACCEPT)/trace-$$p-$$e.c.json || rc=$$?; \
		if [ $$rc -ne 1 ]; then \
			echo "stub-kinds: $$p/$$e exit $$rc != 1"; exit 1; \
		fi; \
		$(CMP) "$(REF_RAW)/$$p/trace-$$e.json" \
			$(STUB_KINDS_ACCEPT)/trace-$$p-$$e.c.json || exit 1; \
		sha=$$(sha256sum $(STUB_KINDS_ACCEPT)/trace-$$p-$$e.c.json \
			| cut -d' ' -f1); \
		if [ "$$sha" != "$$want" ]; then \
			echo "stub-kinds: $$p/$$e trace $$sha != pinned $$want"; \
			exit 1; \
		fi; \
	done
	@$(STUB_KINDS) --list >$(STUB_KINDS_ACCEPT)/cases
	@test "$$(wc -l <$(STUB_KINDS_ACCEPT)/cases)" -eq 19
	@test "$$(ls $(STUB_KINDS_GOLDEN)/*.json | wc -l)" -eq 19
	@while IFS= read -r name; do \
		golden=$(STUB_KINDS_GOLDEN)/$$name.json; \
		if [ ! -f "$$golden" ]; then \
			echo "stub-kinds: missing frozen unit $$golden"; \
			exit 1; \
		fi; \
		$(STUB_KINDS) $$name $(STUB_KINDS_ACCEPT)/unit-$$name.json \
			>$(STUB_KINDS_ACCEPT)/unit-$$name.out || exit 1; \
		$(CMP) $$golden $(STUB_KINDS_ACCEPT)/unit-$$name.json || exit 1; \
		cmp $$golden $(STUB_KINDS_ACCEPT)/unit-$$name.json || exit 1; \
	done <$(STUB_KINDS_ACCEPT)/cases
	@$(STUB_KINDS) field-table $(STUB_KINDS_ACCEPT)/fields-field-table.out \
		>$(STUB_KINDS_ACCEPT)/fields-field-table.txt
	@cmp $(STUB_KINDS_GOLDEN)/fields-field-table.txt \
		$(STUB_KINDS_ACCEPT)/fields-field-table.txt
	@echo "stub-kinds: PASS (7 entries byte-identical, 19 frozen units exact)"

stub-kinds-negative: $(RUN) $(CMP) $(STUB_KINDS) $(REF_STAMP)
	sh tests/stub_kinds_negative.sh --ppcrun $(RUN) \
		--tracecmp $(CMP) --stub-kinds $(STUB_KINDS) \
		--reference-root $(REF_RAW) --work $(STUB_KINDS_NEG) \
		--timeout 240 --self-test

stub-kinds-bench: $(RUN) $(CMP) $(STUB_KINDS_BENCH) $(ORD900_ALLOC_SHIM) $(REF_STAMP)
	sh tests/stub_kinds_bench.sh --ppcrun $(RUN) \
		--handler-bench $(STUB_KINDS_BENCH) \
		--alloc-shim $(ORD900_ALLOC_SHIM) --tracecmp $(CMP) \
		--reference-root $(REF_RAW) --out $(STUB_KINDS_BENCH_OUT) \
		--runs 14 --timeout 240

# task 121: ART201/ORD100 publish the structured returns and call-site
# recording rules.  Both PEP traces must be byte-identical, exit exactly 1
# and match the pinned SHA-256; a load failure alone also exits 1, so the
# pins and traces are what distinguish acceptance.  Task 151 retired the
# ART201 and ORD100 direct entries (each reads the missing PEP parameter
# block; the PEP row covers the same procedure).
structured-rules: $(RUN) $(CMP) $(REF_STAMP)
	@for spec in \
		"ART201 $(STRUCTURED_ART201_MANIFEST_SHA)" \
		"ORD100 $(STRUCTURED_ORD100_MANIFEST_SHA)"; do \
		set -- $$spec; p=$$1; want=$$2; \
		sha=$$(sha256sum "$(REF_RAW)/$$p/manifest.json" | cut -d' ' -f1); \
		if [ "$$sha" != "$$want" ]; then \
			echo "structured-rules: $$p manifest $$sha != pinned $$want"; \
			exit 1; \
		fi; \
	done
	@rm -rf $(STRUCTURED_ACCEPT) && mkdir -p $(STRUCTURED_ACCEPT)
	@for spec in \
		"ART201 PEP $(STRUCTURED_ART201_PEP_SHA)" \
		"ORD100 PEP $(STRUCTURED_ORD100_PEP_SHA)"; do \
		set -- $$spec; p=$$1; e=$$2; want=$$3; \
		rc=0; \
		$(RUN) --fixture "$(REF_RAW)/$$p" --entry $$e \
			--trace $(STRUCTURED_ACCEPT)/trace-$$p-$$e.c.json || rc=$$?; \
		if [ $$rc -ne 1 ]; then \
			echo "structured-rules: $$p/$$e exit $$rc != 1"; exit 1; \
		fi; \
		$(CMP) "$(REF_RAW)/$$p/trace-$$e.json" \
			$(STRUCTURED_ACCEPT)/trace-$$p-$$e.c.json || exit 1; \
		sha=$$(sha256sum $(STRUCTURED_ACCEPT)/trace-$$p-$$e.c.json \
			| cut -d' ' -f1); \
		if [ "$$sha" != "$$want" ]; then \
			echo "structured-rules: $$p/$$e trace $$sha != pinned $$want"; \
			exit 1; \
		fi; \
	done
	@echo "structured-rules: PASS (2 entries, traces byte-identical)"

structured-rules-negative: $(RUN) $(CMP) $(REF_STAMP)
	sh tests/structured_rules_negative.sh --ppcrun $(RUN) \
		--tracecmp $(CMP) \
		--reference-root $(REF_RAW) --work $(STRUCTURED_NEG) \
		--timeout 240 --self-test

structured-rules-bench: $(RUN) $(CMP) $(STRUCTURED_BENCH) \
		$(ORD900_ALLOC_SHIM) $(REF_STAMP)
	sh tests/structured_rules_bench.sh --ppcrun $(RUN) \
		--handler-bench $(STRUCTURED_BENCH) \
		--alloc-shim $(ORD900_ALLOC_SHIM) --tracecmp $(CMP) \
		--reference-root $(REF_RAW) --out $(STRUCTURED_BENCH_OUT) \
		--runs $(BENCH_RUNS) --timeout 240

# task 124: ORD101/ORD202 publish the record_buffers recording rules.
# All four traces must be byte-identical, exit exactly 1 and match the
# pinned SHA-256; a load failure alone also exits 1, so the pins and traces
# are what distinguish acceptance.
record-buffers: $(RUN) $(CMP) $(REF_STAMP)
	@for spec in \
		"ORD101 $(RECBUF_ORD101_MANIFEST_SHA)" \
		"ORD202 $(RECBUF_ORD202_MANIFEST_SHA)"; do \
		set -- $$spec; p=$$1; want=$$2; \
		sha=$$(sha256sum "$(REF_RAW)/$$p/manifest.json" | cut -d' ' -f1); \
		if [ "$$sha" != "$$want" ]; then \
			echo "record-buffers: $$p manifest $$sha != pinned $$want"; \
			exit 1; \
		fi; \
	done
	@rm -rf $(RECBUF_ACCEPT) && mkdir -p $(RECBUF_ACCEPT)
	@for spec in \
		"ORD101 PEP $(RECBUF_ORD101_PEP_SHA)" \
		"ORD101 ORD101 $(RECBUF_ORD101_ORD101_SHA)" \
		"ORD202 ORD202 $(RECBUF_ORD202_ORD202_SHA)"; do \
		set -- $$spec; p=$$1; e=$$2; want=$$3; \
		rc=0; \
		$(RUN) --fixture "$(REF_RAW)/$$p" --entry $$e \
			--trace $(RECBUF_ACCEPT)/trace-$$p-$$e.c.json || rc=$$?; \
		if [ $$rc -ne 1 ]; then \
			echo "record-buffers: $$p/$$e exit $$rc != 1"; exit 1; \
		fi; \
		$(CMP) "$(REF_RAW)/$$p/trace-$$e.json" \
			$(RECBUF_ACCEPT)/trace-$$p-$$e.c.json || exit 1; \
		sha=$$(sha256sum $(RECBUF_ACCEPT)/trace-$$p-$$e.c.json \
			| cut -d' ' -f1); \
		if [ "$$sha" != "$$want" ]; then \
			echo "record-buffers: $$p/$$e trace $$sha != pinned $$want"; \
			exit 1; \
		fi; \
	done; \
	rc=0; \
	$(RUN) --fixture "$(REF_RAW)/ORD202" --entry PEP \
		>$(RECBUF_ACCEPT)/ord202-pep.out 2>$(RECBUF_ACCEPT)/ord202-pep.err || rc=$$?; \
	if [ $$rc -ne 1 ] || ! grep -q '3131  0x62bc: _QRNX_DT_CVT@0x62bc: no exported input occurrence 0' $(RECBUF_ACCEPT)/ord202-pep.out; then \
		echo "record-buffers: ORD202/PEP expected Task 159/168 stop at 3131/0x62bc"; exit 1; \
	fi
	@echo "record-buffers: PASS (3 trace-identical + ORD202/PEP 3131/0x62bc stop)"

record-buffers-negative: $(RUN) $(CMP) $(REF_STAMP)
	sh tests/record_buffers_negative.sh --ppcrun $(RUN) \
		--tracecmp $(CMP) \
		--reference-root $(REF_RAW) --work $(RECBUF_NEG) \
		--timeout 240 --self-test

record-buffers-bench: $(RUN) $(CMP) $(RECBUF_BENCH) \
		$(ORD900_ALLOC_SHIM) $(REF_STAMP)
	sh tests/record_buffers_bench.sh --ppcrun $(RUN) \
		--handler-bench $(RECBUF_BENCH) \
		--alloc-shim $(ORD900_ALLOC_SHIM) --tracecmp $(CMP) \
		--reference-root $(REF_RAW) --out $(RECBUF_BENCH_OUT) \
		--runs $(BENCH_RUNS) --timeout 240

obj-negative: $(RUN) $(ADAPTER_SETS) $(NEG_OBJ)
	$(ADAPTER_SETS)
	$(NEG_OBJ) --ppcrun $(RUN) --obj $(IMAGE_OBJ) \
		--setup $(IMAGE_SETUP) --recording $(REF) --work $(BUILD)/obj-negative

$(OBJ_AUDIT): tests/obj_audit.c $(RUN_CHILD_OBJ) tests/run_child.h \
		| $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) -o $@ tests/obj_audit.c \
		$(RUN_CHILD_OBJ) $(LDFLAGS)

# task 103: one C comparator for exact 1.0 trees and 1.1 projections.
$(JSON_EDIT_OBJ): tests/json_edit.c tests/json_edit.h include/ppc_json.h \
		| $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) -c -o $@ tests/json_edit.c

$(IMAGE_COMPARE): tests/image_compare.c $(JSON_EDIT_OBJ) $(BUILD)/json.o \
		$(BUILD)/sha256.o include/ppc_json.h include/ppc_sha256.h \
		tests/json_edit.h | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) -o $@ tests/image_compare.c \
		$(JSON_EDIT_OBJ) $(BUILD)/json.o $(BUILD)/sha256.o $(LDFLAGS)

image-compare: $(IMAGE_COMPARE)

# task 103 Phase B: the suite driver replaces the former Python image
# harnesses; every child runs through run_child.c.
$(IMAGE_SUITE): tests/image_suite.c $(JSON_EDIT_OBJ) $(RUN_CHILD_OBJ) \
		$(BUILD)/json.o $(BUILD)/sha256.o $(OBJ_OBJS) \
		include/ibmi_obj.h include/ppc_json.h include/ppc_sha256.h \
		tests/json_edit.h tests/run_child.h | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) -o $@ tests/image_suite.c \
		$(JSON_EDIT_OBJ) $(RUN_CHILD_OBJ) $(BUILD)/json.o \
		$(BUILD)/sha256.o $(OBJ_OBJS) $(LDFLAGS)

image-suite: $(IMAGE_SUITE)

obj-audit: $(RUN) $(OBJ_AUDIT)
	$(OBJ_AUDIT) --ppcrun $(RUN) --obj $(IMAGE_OBJ) \
		--setup $(IMAGE_SETUP) --recording $(REF) --cc "$(CC)" \
		--openlog tests/openlog.c --work $(BUILD)/obj-audit
	$(OBJ_AUDIT) --self-test --ppcrun $(RUN) --obj $(IMAGE_OBJ) \
		--setup $(IMAGE_SETUP) --recording $(REF) --cc "$(CC)" \
		--openlog tests/openlog.c --work $(BUILD)/obj-audit/self-test

addart-bench: $(RUN) $(BENCH_LAUNCH) $(BENCH_MODES)
	$(BENCH_MODES) --ppcrun $(RUN) \
		--launcher $(BENCH_LAUNCH) --obj $(IMAGE_OBJ) \
		--setup $(IMAGE_SETUP) --recording $(REF) --fixture $(REF) \
		--repeat 5

provenance-c: $(MKIMAGE) $(PROVENANCE)
	@cd .. && sha256sum -c $(shell realpath --relative-to=.. $(IMAGE_SETUP_SHA))
	@rm -rf $(IMAGE_OUT) && mkdir -p $(IMAGE_OUT)
	$(PROVENANCE) --mkimage $(MKIMAGE) --obj $(IMAGE_OBJ) --dir $(IMAGE_OUT) \
		--setup $(IMAGE_SETUP) --out $(BUILD)/PROVENANCE.txt
	diff -u PROVENANCE.txt $(BUILD)/PROVENANCE.txt
	@echo "provenance-c: PASS (C only)"

beyond-eof-c: $(BEYOND_EOF) $(OBJDUMP)
	$(BEYOND_EOF) --objdump $(OBJDUMP) --obj $(IMAGE_OBJ) \
		--golden tests/golden/beyond_eof-761d344a8409/meta.json

bench-modes-c: $(BENCH_MODES) $(BENCH_LAUNCH) $(RUN)
	$(BENCH_MODES) --ppcrun $(RUN) \
		--launcher $(BENCH_LAUNCH) --obj $(IMAGE_OBJ) \
		--setup $(IMAGE_SETUP) --recording $(REF) --fixture $(REF) \
		--repeat 5

provenance-negative: provenance-c
	sh tests/provenance_negative.sh $(PROVENANCE) $(IMAGE_OUT) \
		$(IMAGE_SETUP) PROVENANCE.txt $(BUILD)/provenance-negative \
		$(IMAGE_OBJ)

beyond-eof-negative: $(BEYOND_EOF)
	sh tests/beyond_eof_negative.sh $(BEYOND_EOF) \
		tests/golden/beyond_eof-761d344a8409/meta.json \
		tests/golden/beyond_eof-761d344a8409/expected.json \
		$(BUILD)/beyond-eof-negative $(IMAGE_OBJ)

bench-modes-negative: $(BENCH_MODES) $(BENCH_LAUNCH) $(RUN)
	sh tests/bench_modes_negative.sh $(BENCH_MODES) $(BENCH_LAUNCH) \
		$(BUILD)/bench-modes-negative

no-python:
	@sh tests/no_python.sh ..

conformance: $(TEST) $(DIS) $(DIS_GOLDEN)
	$(DIS_GOLDEN) --golden $(DIS_GOLDENS) --suite all
	@$(DIS) tests/tiny.bin --base 0x1000 > $(BUILD)/conformance-tiny.out
	@cmp $(BUILD)/conformance-tiny.out tests/tiny.expected
	@echo "conformance: all fixtures present and exact"

LEAKCHECK_ARGS = --build $(LEAK) --obj $(IMAGE_OBJ) \
	--setup $(IMAGE_SETUP) --recording $(REF) --work $(if $(LEAK_WORK),$(LEAK_WORK),$(LEAK)/leakcheck) \
	--reference $(REFERENCE) --addnum $(REF_NUM) --log100 $(REF_LOG) \
	--ord900 $(REF_ORD) --scv-root $(REF_RAW) --check-reference $(REF_ORD) \
	--fault-trace $(LEAK)/trace_fault --stub-kinds-root $(REF_RAW) \
	--stub-kinds-bin $(LEAK)/stub_kinds --stub-kinds-bench $(LEAK)/stub_kinds_bench \
	--gz-child-test $(LEAK)/gz_child_test --trace-sets $(LEAK)/trace_sets \
	--trace-alloc-test $(LEAK)/trace_alloc_test --bitset-test $(LEAK)/bitset_test \
	--bitset-alloc-test $(LEAK)/bitset_alloc_test --bitset-mmap-test $(LEAK)/bitset_mmap_test \
	--machine-bits-test $(LEAK)/machine_bits_test --structured-root $(REF_RAW) \
	--structured-bench $(LEAK)/structured_rules_bench --recbuf-root $(REF_RAW) \
	--recbuf-bench $(LEAK)/record_buffers_bench --service-dispatch $(LEAK)/service_dispatch \
	--srvpgm-call $(LEAK)/srvpgm_call --bound-call $(LEAK)/bound_call \
	--bound-call-alloc $(LEAK)/bound_call_alloc --service-root .. \
	--ord900-store-test $(LEAK)/ord900_store_test \
	--cc "$(CC)" --link-objs "$(LEAK_RUN_OBJ) $(LEAK_DECODE_OBJ) -ldl" \
	$(if $(LEAK_ONLY_FILE),--only-file "$(LEAK_ONLY_FILE)")

.PHONY: leakcheck-binaries leakcheck-case leakcheck-run-case leakcheck-run-cases leakcheck-selftest leakcheck-run-selftest
LEAKCHECK_CFLAGS ?= -O2 -g -std=c11 -Wall -Wextra -Werror -fsanitize=address -fno-omit-frame-pointer
LEAKCHECK_LDFLAGS ?= -fsanitize=address
leakcheck-binaries: $(REF_STAMP)
	$(MAKE) BUILD=$(LEAK) MKIMAGE=$(LEAK)/mkimage \
		CFLAGS="$(LEAKCHECK_CFLAGS)" LDFLAGS="$(LEAKCHECK_LDFLAGS)" \
		all $(LEAK)/ppcdec_test $(LEAK)/exec_case $(LEAK)/adapter_sets \
		$(LEAK)/obj_alloc_fail $(LEAK)/image_alloc_fail \
		$(LEAK)/sha256_test $(LEAK)/bench_launch \
		$(LEAK)/stub_case $(LEAK)/obj_audit $(LEAK)/image_compare \
		$(LEAK)/image_suite $(LEAK)/beyond_eof $(LEAK)/run_child_test \
		$(LEAK)/negative_obj $(LEAK)/obj_golden $(LEAK)/diff_golden \
		$(LEAK)/stub_golden $(LEAK)/suite_run $(LEAK)/json_test $(LEAK)/trace_fault \
		$(LEAK)/stub_kinds $(LEAK)/stub_kinds_bench $(LEAK)/refmat \
		$(LEAK)/gz_child_test $(LEAK)/trace_sets $(LEAK)/trace_alloc_test \
		$(LEAK)/dis_golden $(LEAK)/bitset_test $(LEAK)/bitset_alloc_test \
		$(LEAK)/bitset_mmap_test $(LEAK)/machine_bits_test \
		$(LEAK)/structured_rules_bench $(LEAK)/record_buffers_bench \
		$(LEAK)/fixture_record_alloc $(LEAK)/returns_reparse \
		$(LEAK)/srvpgm_call $(LEAK)/bound_call \
		$(LEAK)/bound_call_alloc $(LEAK)/service_dispatch \
		$(LEAK)/ord900_store_test

leakcheck-case: leakcheck-binaries
	sh tests/leakcheck.sh $(LEAKCHECK_ARGS) --only "$(LEAK_ONLY)"

leakcheck-run-case:
	sh tests/leakcheck.sh $(LEAKCHECK_ARGS) --only "$(LEAK_ONLY)"

leakcheck-run-cases:
	sh tests/leakcheck.sh $(LEAKCHECK_ARGS) --only-file "$(LEAK_ONLY_FILE)"

leakcheck-selftest: leakcheck-binaries
	sh tests/leakcheck.sh $(LEAKCHECK_ARGS) --self-test-only

leakcheck-run-selftest:
	sh tests/leakcheck.sh $(LEAKCHECK_ARGS) --self-test-only

leakcheck: leakcheck-binaries
	sh tests/leakcheck.sh $(LEAKCHECK_ARGS) --self-test

asan:
	ASAN_OPTIONS=detect_leaks=1 $(MAKE) BUILD=$(ASAN_BUILD) \
		MKIMAGE=$(ASAN_BUILD)/mkimage \
		CFLAGS="-O2 -g -std=c11 -Wall -Wextra -Werror -fsanitize=address,undefined -fno-omit-frame-pointer" \
		LDFLAGS="-fsanitize=address,undefined" dt-cvt-test test test-negative addart \
		addart-obj addnum-obj log100-obj ord900-obj obj11-negative \
		obj-stops-a obj-stops obj-negative obj-audit \
		addnum addnum-negative log100 \
		log100-negative ord900 ord900-negative exec_case stub-diff \
		recording-call-diff diff image-addart image-negative image-all \
		image-negative-all comparator-negative leak-check sha-test provenance-c \
		beyond-eof-c bench-modes-c provenance-negative beyond-eof-negative \
		bench-modes-negative run-child-test fuzz-sanitizer diff-negative golden-negative \
		structured-rules structured-rules-negative \
		record-buffers record-buffers-negative \
		ord900-store-test ord900-store jobargs-negative dspf-test
	if [ "$(SANITIZER_LEAKCHECK)" = 1 ]; then $(MAKE) leakcheck; fi

ubsan:
	$(MAKE) BUILD=$(UBSAN_BUILD) MKIMAGE=$(UBSAN_BUILD)/mkimage \
		CFLAGS="-O2 -g -std=c11 -Wall -Wextra -Werror -fsanitize=signed-integer-overflow,undefined -fno-sanitize-recover=all" \
		LDFLAGS="-fsanitize=signed-integer-overflow,undefined -fno-sanitize-recover=all" \
		dt-cvt-test test test-negative addart addart-obj addnum-obj \
		log100-obj ord900-obj obj11-negative obj-stops-a obj-stops \
		obj-negative obj-audit addnum addnum-negative log100 log100-negative \
		ord900 ord900-negative \
		exec_case stub-diff recording-call-diff diff image-addart image-negative \
		image-all image-negative-all comparator-negative sha-test provenance-c \
		beyond-eof-c bench-modes-c provenance-negative beyond-eof-negative \
		bench-modes-negative run-child-test fuzz-sanitizer diff-negative golden-negative \
		structured-rules structured-rules-negative \
		record-buffers record-buffers-negative \
		ord900-store-test ord900-store jobargs-negative dspf-test
	if [ "$(SANITIZER_LEAKCHECK)" = 1 ]; then $(MAKE) leakcheck; fi

clean:
	rm -rf build
	rm -f bin/mkimage
