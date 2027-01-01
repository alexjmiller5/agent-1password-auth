# agent-1password-auth

Home-manager modules and scripts for agent 1Password auth. See README.md.

- `scripts/` holds every body; `modules/` wrap them with settings. Modules
  run scripts from the `package.nix` store path, so a script that imports a
  sibling (`op_args.py`) finds it there.
- `scripts/op_args.py` is the one parser of op command lines (global flags,
  read-only commands). op-auth, op-broker and op-connect all use it; never
  add another.
- op-broker approvals need a proof agents cannot produce (they run as the
  same user, reach the socket, and can ssh to the approving Mac): the
  account password, or a signature by the approver key registered at
  sign-in (`approvalPublicKey` pins it and overrides the sent one). That key
  (`op-approve-key`, Swift) lives in the Secure Enclave and signs only after
  Touch ID; the signature covers each request's id, nonce, request hash and
  summary (`Broker.message`, printed by `op-approve --show`, which the popup
  displays and signs), so a doctored popup cannot approve something else. Denying needs none. Five bad proofs close the window.
- `op-broker call` waits up to 60 s (`OP_BROKER_STDIN_WAIT`) for the first
  byte of piped input, then refuses: a write never runs with its input
  missing. A flags-only `item create` or `item edit` from an idle agent shell
  (stdin a silent socket, not a pipe) still goes ahead, and says so.
- No vault IDs, item IDs, hostnames or people in this repo; consumers set
  them through options.
- `just test` runs everything; `just check` adds `nix flake check`.
