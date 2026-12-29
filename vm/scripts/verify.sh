#!/usr/bin/env bash
# verify.sh — proves all 10 flags are reachable, run from the host but
# exercising the guest's own loopback (via SSH) for every step, so any
# NAT/port quirks of this particular qemu test rig never matter --
# what's tested is the same thing a real player would reach once this
# is exported and imported with real (bridged/host-only) networking.
#
# Unlike fieldlinkd's verify.sh, flags 1/3/4 here require a REAL stack
# buffer overflow + shellcode execution, not a protocol decode -- the
# guest-side python script below is the same exploit logic as this
# repo's own docker/exploit_test.py, run from inside the guest against
# its own loopback. If this box's buffer-to-return-address offset
# ever needs re-measuring (a different libc/kernel/gcc can shift
# -O0 stack layout), do it the same way the Docker build's offsets
# were measured: trigger the leak and the real crash on the SAME
# connection and read the true address from a debug instrument placed
# in a function that doesn't share code with the leak path (e.g. a
# temporary print in the SIGSEGV handler) -- never from comparing two
# functions' declared-local offsets by inspection, that assumption
# has already been proven wrong once on this box.
set -euo pipefail
cd "$(dirname "$0")/.."

KEY="keys/ctfbuilder_ed25519"
PORT=2601
HOST="ctfbuilder@127.0.0.1"
SSH_OPTS=(-i "$KEY" -p "$PORT" -o StrictHostKeyChecking=accept-new -o UserKnownHostsFile=/dev/null -o ConnectTimeout=10)
RELEASE_SECRET=$(cat ../organizer/release-secret.txt)
FLAG_PREFIX="${FLAG_PREFIX:-HLC}"

SSH() { ssh "${SSH_OPTS[@]}" "$HOST" "$@"; }

check() {
    local n="$1" got="$2"
    local want
    want=$(python3 -c "
import hmac, hashlib
d = hmac.new('$RELEASE_SECRET'.encode(), f'coreburn-noob-shellcode:$n'.encode(), hashlib.sha256).hexdigest()
print(f'{FLAG_PREFIX}{{{d[:10]}}}')")
    if [ "$got" = "$want" ]; then
        echo "flag $n: OK ($got)"
    else
        echo "flag $n: MISMATCH got='$got' want='$want'" >&2
        exit 1
    fi
}

echo "== Copying the guest-side exploit runner =="
scp -i "$KEY" -P "$PORT" -o StrictHostKeyChecking=accept-new -o UserKnownHostsFile=/dev/null \
  scripts/guest-exploit.py "$HOST:/tmp/"

echo "== Running the full exploit chain against 127.0.0.1:7601 from inside the guest =="
OUT=$(SSH "FLAG_PREFIX='$FLAG_PREFIX' python3 /tmp/guest-exploit.py 7601")
echo "$OUT"

F1=$(echo "$OUT" | grep -oE "^FLAG1=${FLAG_PREFIX}\{[a-f0-9]{10}\}" | cut -d= -f2)
F3=$(echo "$OUT" | grep -oE "^FLAG3=${FLAG_PREFIX}\{[a-f0-9]{10}\}" | cut -d= -f2)
F4=$(echo "$OUT" | grep -oE "^FLAG4=${FLAG_PREFIX}\{[a-f0-9]{10}\}" | cut -d= -f2)
F5=$(echo "$OUT" | grep -oE "^FLAG5=${FLAG_PREFIX}\{[a-f0-9]{10}\}" | cut -d= -f2)
F6=$(echo "$OUT" | grep -oE "^FLAG6=${FLAG_PREFIX}\{[a-f0-9]{10}\}" | cut -d= -f2)
F7=$(echo "$OUT" | grep -oE "^FLAG7=${FLAG_PREFIX}\{[a-f0-9]{10}\}" | cut -d= -f2)
F8=$(echo "$OUT" | grep -oE "^FLAG8=${FLAG_PREFIX}\{[a-f0-9]{10}\}" | cut -d= -f2)
F9=$(echo "$OUT" | grep -oE "^FLAG9=${FLAG_PREFIX}\{[a-f0-9]{10}\}" | cut -d= -f2)
F10=$(echo "$OUT" | grep -oE "^FLAG10=${FLAG_PREFIX}\{[a-f0-9]{10}\}" | cut -d= -f2)

check 1 "$F1"
check 3 "$F3"
check 4 "$F4"
check 5 "$F5"
check 6 "$F6"
check 7 "$F7"
check 8 "$F8"
check 9 "$F9"
check 10 "$F10"

echo "== Flag 2: strings on the compiled binary, no exploit needed =="
F2=$(SSH "strings /opt/coreburnd" | grep -oE "${FLAG_PREFIX}\{[a-f0-9]{10}\}")
check 2 "$F2"

echo
echo "All 10 flags verified end-to-end."
