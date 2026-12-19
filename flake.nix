{
  description = "1Password CLI auth for coding agents: routing, approval-gated user sessions, local Connect";
  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixpkgs-unstable";

  outputs =
    { nixpkgs, ... }:
    let
      systems = [
        "aarch64-darwin"
        "x86_64-darwin"
      ];
      eachSystem = nixpkgs.lib.genAttrs systems;
    in
    {
      packages = eachSystem (system: {
        default = nixpkgs.legacyPackages.${system}.callPackage ./package.nix { };
        op-approve-key = nixpkgs.legacyPackages.${system}.callPackage ./op-approve-key.nix { };
      });
      homeManagerModules = {
        default = import ./home-manager.nix;
        op-auth = import ./modules/op-auth.nix;
        agent-env = import ./modules/agent-env.nix;
        op-broker = import ./modules/op-broker.nix;
        op-unlock = import ./modules/op-unlock.nix;
        op-connect = import ./modules/op-connect.nix;
        op-ssh-sign = import ./modules/op-ssh-sign.nix;
        op-approve-key = import ./modules/op-approve-key.nix;
      };
      checks = eachSystem (
        system:
        let
          pkgs = nixpkgs.legacyPackages.${system};
        in
        {
          tests =
            pkgs.runCommand "agent-1password-auth-tests"
              {
                nativeBuildInputs = [
                  (pkgs.python3.withPackages (ps: [ ps.cryptography ]))
                  pkgs.bash
                  pkgs.expect
                  pkgs.git
                  pkgs.openssh
                ];
              }
              ''
                export PYTHONDONTWRITEBYTECODE=1 HOME=$TMPDIR
                cp -r ${./scripts} scripts; cp -r ${./tests} tests; chmod -R u+w .
                for t in tests/*.py; do python3 "$t"; done
                for t in tests/*.sh; do bash "$t"; done
                touch "$out"
              '';
        }
      );
    };
}
