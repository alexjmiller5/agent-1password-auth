#!/usr/bin/env bash
# Behavioral test for the op-unlock body (scripts/op-unlock.sh) with op-broker,
# and the request route stubbed: both unlock paths hand the password to the
# broker's sign-in (never a file), a failed sign-in fails the unlock, request
# stays quiet while a window is open.
set -euo pipefail
cd "$(dirname "$0")/.."

fail() { echo "FAIL: $1"; exit 1; }

stub=$(mktemp -d)
trap 'rm -r "$stub"' EXIT
bashbin=$(command -v bash)   # /bin/bash 3.2 chokes on an empty "$@" under set -u
home="$stub/home"

mkstub() { printf '#!/bin/sh\n%s\n' "$2" > "$stub/$1"; chmod +x "$stub/$1"; }
mkstub op-broker 'case "$1" in
  signin) IFS= read -r pw; IFS= read -r key || true; echo "signin $2 ${key:-nokey}" >> "$STUB_LOG"; [ "$pw" = right ] ;;
  status) cat "$STUB_STATUS" ;;
  *) echo "broker $1" >> "$STUB_LOG" ;; esac'
mkstub ssh 'echo ssh >> "$STUB_LOG"'

reset() { # reset <broker status line>
  rm -r "$home" 2>/dev/null || true
  mkdir -p "$home/.config/op" "$home/.local/state/op"
  echo '{"accounts":[]}' > "$home/.config/op/config"
  echo "$1" > "$stub/status"; : > "$stub/log"
}
run() {
  env -i PATH="$stub:/usr/bin:/bin" HOME="$home" STUB_LOG="$stub/log" STUB_STATUS="$stub/status" \
    ${SA:+OP_SERVICE_ACCOUNT_TOKEN=sa-token} OP_UNLOCK_REQUEST='cat > "$STUB_LOG.reason"; ssh' \
    "$bashbin" --norc --noprofile -euo pipefail -c '. ./scripts/op-unlock.sh' op-unlock "$@"
}
calls() { grep -c "^$1" "$stub/log" || true; }

reset "unlocked until x"
SA=1 run request "need Personal" >/dev/null
[ "$(calls ssh)" = 0 ] || fail "request: prompted the laptop while a window is open"
reset locked
SA=1 run request "need Personal" >/dev/null
[ "$(calls ssh)" = 1 ] || fail "request: locked mini did not ask the laptop"
[ "$(cat "$stub/log.reason")" = "need Personal" ] || fail "request: reason not on the request command's stdin"

reset locked
echo wrong | run --stdin 24 >/dev/null 2>&1 && fail "--stdin: wrong password reported success"
echo right | run --stdin 24 >/dev/null || fail "--stdin: right password failed"
grep -q "^signin 24 nokey$" "$stub/log" || fail "--stdin: password not handed to the broker sign-in"
reset locked
printf 'right\nPUBKEY\n' | run --stdin 24 >/dev/null || fail "--stdin with approver key failed"
grep -q "^signin 24 PUBKEY$" "$stub/log" || fail "--stdin: approver key not handed to the broker sign-in"

reset locked
echo right | run 6 >/dev/null 2>&1 || fail "tty unlock failed"
grep -q "^signin 6 nokey$" "$stub/log" || fail "tty unlock: password not handed to the broker sign-in"
! grep -rq right "$home" || fail "the password reached disk"

echo "op-unlock: all checks passed"
