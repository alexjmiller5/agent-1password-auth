# Body of op-unlock, wrapped by modules/op-unlock.nix; run by tests/op-unlock.sh
# with stubs. Expects op-broker on PATH. The password goes to op-broker, which
# signs in inside its own launchd process tree (a sign-in typed here would
# leave op's session daemon in this ssh session, which macOS kills with it)
# and keeps the session in memory only. `request` runs OP_UNLOCK_REQUEST, a
# shell command that gets the reason on stdin and asks the owner for a window.
# Only the user session counts here: op lets an inherited service-account or
# Connect credential answer every call, which made a dead window look open.
unset OP_SERVICE_ACCOUNT_TOKEN OP_CONNECT_HOST OP_CONNECT_TOKEN

alive() { op-broker status 2>/dev/null | grep -q '^unlocked'; }

case "${1:-}" in
  lock) op-broker lock ;;
  status) op-broker status ;;
  --stdin) # password on stdin (a prompt on another machine), then optionally the approver key; hours as $2
    hours="${2:-24}"
    IFS= read -r pw || true
    IFS= read -r approver || true  # optional: the approver key's public half (op-approve-key pubkey)
    printf '%s\n%s\n' "$pw" "${approver:-}" | op-broker signin "$hours" || { unset pw; exit 1; }
    unset pw
    echo "unlocked for ${hours}h"
    ;;
  request) # ask the owner, wherever OP_UNLOCK_REQUEST reaches them, to open a window
    if alive; then echo "already unlocked"; exit 0; fi
    reason=$(printf '%s' "${2:-an agent needs a vault outside the operator vault}" | tr -c 'A-Za-z0-9 ._:/()-' ' ' | cut -c1-160)
    if [ -n "${OP_UNLOCK_REQUEST:-}" ] && printf '%s' "$reason" | sh -c "$OP_UNLOCK_REQUEST" >/dev/null 2>&1; then
      echo "asked the owner; run op-unlock status when the vault is next needed"
    else
      echo "could not ask the owner: ask them to run op-unlock in any ssh shell (a phone works)"
    fi
    ;;
  ""|[0-9]*)
    hours="${1:-24}"
    IFS= read -rs -p "1Password account password: " pw || true
    echo
    printf '%s\n' "$pw" | op-broker signin "$hours" || { unset pw; exit 1; }
    unset pw
    echo "unlocked for ${hours}h - agents can read every vault you can via op-personal; each write or op run waits for your approval (op-approve); op-unlock lock to end early"
    ;;
  *)
    echo "usage: op-unlock [hours=24] | --stdin [hours] | request \"<reason>\" | lock | status" >&2
    exit 1
    ;;
esac
