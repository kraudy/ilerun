#!/bin/sh
# Test/support: simulate defective objdump-json behaviours for the
# beyond-EOF mutation proof.  Never used by a production make target.
#
# BEYOND_FAKE_MODE selects the planted defect; BEYOND_EXPECTED names the
# golden expected.json.  A crash is a SIGKILL so the driver sees a signal,
# never a segfault.
set -u

mode=${BEYOND_FAKE_MODE:-ok}
expected=${BEYOND_EXPECTED:?BEYOND_EXPECTED is required}

case "$mode" in
    ok)
        cat "$expected"
        ;;
    reject)
        echo "objdump-json: entry descriptor table beyond EOF" >&2
        exit 1
        ;;
    underflow)
        echo "objdump-json: allocation size underflow" >&2
        exit 1
        ;;
    fabricated)
        sed 's/"entry_descriptors":\[\]/"entry_descriptors":[[0,[0,0,0,false],0,0,0,0,null]]/' "$expected"
        ;;
    wrong-json)
        sed 's/"file_size":135168/"file_size":135169/' "$expected"
        ;;
    wrong-status)
        cat "$expected"
        exit 7
        ;;
    crash)
        kill -KILL $$
        ;;
    timeout)
        sleep 30
        ;;
    *)
        echo "fake_beyond_objdump: bad mode $mode" >&2
        exit 2
        ;;
esac
