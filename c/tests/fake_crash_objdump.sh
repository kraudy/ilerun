#!/bin/sh
# Deliberately killed substitute for objdump-json, used to prove that
# truncate_tables.py does not treat a signal as a clean rejection.
# SIGKILL, not SIGSEGV: same proof, but no systemd-coredump entry or crash
# notification on every make test run.
kill -KILL $$
