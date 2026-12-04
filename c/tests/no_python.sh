#!/bin/sh
set -eu
root=${1:-..}
if [ -n "$(git -C "$root" ls-files -- '*.py')" ]; then
    echo 'no-python: tracked Python source remains' >&2
    exit 1
fi
if git -C "$root" ls-files -z -- '*Makefile' '*.sh' '*.mk' | \
    xargs -0 grep -nE '(^|[[:space:]])python([0-9.]*)[[:space:]]' \
        2>/dev/null | grep -v 'tests/no_python.sh:'; then
    echo 'no-python: Python invocation remains' >&2
    exit 1
fi
echo 'no-python: PASS'
