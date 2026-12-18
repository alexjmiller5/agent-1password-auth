# agent-1password-auth

Home-manager modules and scripts for agent 1Password auth. See README.md.

- `scripts/` holds every body; `modules/` wrap them with settings. Modules
  run scripts from the `package.nix` store path, so a script that imports a
  sibling (`op_args.py`) finds it there.
- `scripts/op_args.py` is the one parser of op command lines (global flags,
  read-only commands). op-auth, op-broker and op-connect all use it; never
  add another.
- op-broker approvals need the account password: agents run as the same
  user and can reach the socket, so the password is the only proof they
  cannot produce. Denying needs none. Five wrong passwords close the window.
- No vault IDs, item IDs, hostnames or people in this repo; consumers set
  them through options.
- `just test` runs everything; `just check` adds `nix flake check`.
