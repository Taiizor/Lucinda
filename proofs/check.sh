#!/usr/bin/env bash
# Runs all models and compares the results with the ones in the directory "expected".
# Usage: check.sh [path of proverif]
set -u
cd "$(dirname "$0")"
export PROVERIF="${1:-proverif}"
export RESULTS="$(mktemp -d)"
trap 'rm -rf "$RESULTS"' EXIT

check() {
    local name="$1"
    shift
    if ! timeout 1200 "$PROVERIF" -lib primitives.pvl "$@" > "$RESULTS/$name.log" 2>&1; then
        echo "FAILED  $name: ProVerif stopped with an error"
        tail -n 5 "$RESULTS/$name.log"
        return 1
    fi

    grep '^RESULT' "$RESULTS/$name.log" > "$RESULTS/$name.txt"
    if ! diff "expected/$name.txt" "$RESULTS/$name.txt"; then
        echo "FAILED  $name: other results than expected"
        return 1
    fi

    echo "passed  $name"
}
export -f check

xargs -P "$(nproc)" -I{} bash -c 'check {}' <<'RUNS'
devices -lib scenarios/devices.pvl -lib devices.pvl devices.pv
group -lib scenarios/group.pvl group.pv
accounts-bound -lib scenarios/bound.pvl accounts.pv
accounts-unbound -lib scenarios/unbound.pvl accounts.pv
handshake-recorded -lib scenarios/recorded.pvl -lib handshake.pvl handshake.pv
handshake-lattice -lib scenarios/lattice.pvl -lib handshake.pvl handshake.pv
handshake-stolen -lib scenarios/stolen.pvl -lib handshake.pvl handshake.pv
handshake-quantum -lib scenarios/quantum.pvl -lib handshake.pvl handshake.pv
handshake-network -lib scenarios/network.pvl -lib handshake.pvl handshake.pv
RUNS
