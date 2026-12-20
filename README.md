# agent-1password-auth

1Password CLI auth for coding agents on macOS, as a Nix flake with
home-manager modules. Agents get the operator vault automatically, every
other vault goes through the owner, and nothing writes a session to disk.

| Module | What it installs |
|---|---|
| `op-auth` | `op` (routes agent shells to the operator service account, other vaults to user auth, fails over to user auth on a quota error), `op-personal`, `op-auth`, and `opAuth.envWrappers` for CLIs that read their credentials with op at call time |
| `agent-env` | the shell initializer that marks agent shells (`AGENT_SHELL`) and arms the operator token |
| `op-broker` | a launchd job that holds an unlocked user session in memory; reads run at once, writes and `op run` wait for approval: a Touch ID signature from `op-approve-key`, or `op-approve` with the account password |
| `op-approve-key` | on the approving Mac: a Secure Enclave key that signs an approval only after Touch ID; its public key goes along with each `op-unlock --stdin` sign-in, or `programs.op-broker.approvalPublicKey` pins it on the broker |
| `op-unlock` | the owner's command to open, check and close that window, and the agents' `op-unlock request` |
| `op-connect` | official local 1Password Connect containers on colima, for operator-vault reads that spend no service-account quota |
| `op-ssh-sign` | git SSH signing with the agent key in agent shells, the 1Password app elsewhere |

```nix
inputs.agent-1password-auth.url = "github:alexjmiller5/agent-1password-auth";
# home-manager
imports = [ inputs.agent-1password-auth.homeManagerModules.default ];
opAuth.vaultId = "<operator-vault-id>";
programs.op-unlock.enable = true;            # headless Macs
programs.op-ssh-sign = { enable = true; keyRef = "op://<vault-id>/<item-id>/private key?ssh-format=openssh"; };
```

## Setup by hand

- Put the operator service-account token in `~/.local/state/op/agent-sa-token`
  (raw token, mode 0600). Nix never creates or refreshes it.
- On a headless Mac, register the account once: `op account add --address <sign-in-address> --email <email>`.
- For Connect, run `op-connect-bootstrap` once ([docs/op-connect.md](docs/op-connect.md)).

Details: [docs/op-auth.md](docs/op-auth.md), [docs/op-connect.md](docs/op-connect.md).
