#!/bin/sh
# Correct stdout plus a stderr larger than the golden runner's 1 MiB scan
# limit.  Used by `make stderr-negative`: the runner must fail closed instead
# of treating an unreadable stderr as clean.  OBJ_GOLDEN_REAL is the real
# objdump-json under test.
real=${OBJ_GOLDEN_REAL:?OBJ_GOLDEN_REAL must name objdump-json}
"$real" "$@"
rc=$?
if [ "$rc" -eq 0 ]; then
    yes 'AddressSanitizer: planted oversized stderr' | head -c 1200000 >&2
fi
exit "$rc"
