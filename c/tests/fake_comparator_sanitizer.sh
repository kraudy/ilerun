#!/bin/sh
# Test/support: image_compare stand-in for image-suite child-failure proofs.
# Default mode exits 0 but prints a sanitizer diagnostic: the suite must
# reject it regardless of the exit status.  FAKE_CHILD_MODE=kill substitutes
# a SIGKILL (never SIGSEGV) so signal statuses are not collapsed either.
set -u

case "${FAKE_CHILD_MODE:-sanitizer}" in
    sanitizer)
        echo "AddressSanitizer: planted test diagnostic" >&2
        exit 0
        ;;
    kill)
        kill -KILL $$
        ;;
    *)
        echo "fake_comparator_sanitizer: bad mode ${FAKE_CHILD_MODE:-}" >&2
        exit 2
        ;;
esac
