CC ?= cc
CFLAGS ?= -O2 -std=c11 -Wall -Wextra -Werror
CPPFLAGS += -I../c/include -D_POSIX_C_SOURCE=200809L
BUILD ?= build

OBJ = $(BUILD)/objdump-json
DIS = $(BUILD)/ppcdis
CALLS = $(BUILD)/ibmi-callsites
EXTRACT = $(BUILD)/savf-extract
TOOLS = $(OBJ) $(DIS) $(CALLS) $(EXTRACT)
OBJ_SOURCES = ../c/src/obj.c ../c/src/savf.c

.PHONY: all check check-sanitize clean
all: $(TOOLS)

$(BUILD):
	mkdir -p $@

$(OBJ): objdump_json.c $(OBJ_SOURCES) ../c/include/ibmi_obj.h \
		../c/include/ibmi_savf.h ../c/src/ebcdic_tables.h | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) -o $@ objdump_json.c $(OBJ_SOURCES)

$(DIS): ppcdis.c ../c/src/decode.c ../c/include/ppc_decode.h | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) -o $@ ppcdis.c ../c/src/decode.c

$(CALLS): ibmi_callsites.c $(OBJ_SOURCES) ../c/src/decode.c \
		../c/include/ibmi_obj.h ../c/include/ibmi_savf.h \
		../c/include/ppc_decode.h ../c/src/ebcdic_tables.h | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) -o $@ ibmi_callsites.c $(OBJ_SOURCES) \
		../c/src/decode.c

$(EXTRACT): savf_extract.c ../c/src/savf.c ../c/include/ibmi_savf.h \
		../c/include/ibmi_obj.h ../c/src/ebcdic_tables.h | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) -o $@ savf_extract.c ../c/src/savf.c

check: all
	sh tests/check.sh $(abspath $(BUILD))

check-sanitize:
	ASAN_OPTIONS=detect_leaks=1 $(MAKE) BUILD=build-asan CFLAGS="$(CFLAGS) -fsanitize=address,undefined -fno-omit-frame-pointer" check

clean:
	rm -rf $(BUILD) build-asan
