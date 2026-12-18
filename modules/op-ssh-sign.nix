# Git commit signing that follows the op auth mode: agent shells sign with
# the agent key read through op into an ephemeral ssh-agent; other shells use
# the 1Password app's op-ssh-sign, or ssh-keygen with a forwarded agent on a
# headless machine. Body in scripts/op-ssh-sign-auto, test tests/op-ssh-sign-auto.py.
{
  config,
  lib,
  pkgs,
  ...
}:
let
  cfg = config.programs.op-ssh-sign;
  signer = pkgs.writeShellScriptBin "op-ssh-sign-auto" ''
    export OP_SSH_SIGN_KEY_REF="''${OP_SSH_SIGN_KEY_REF:-${cfg.keyRef}}"
    export OP_SSH_SIGN_PUBKEY="''${OP_SSH_SIGN_PUBKEY:-${cfg.publicKeyFile}}"
    exec ${pkgs.bash}/bin/bash ${config.opAuth.scripts}/libexec/agent-1password-auth/op-ssh-sign-auto "$@"
  '';
in
{
  imports = [ ./op-auth.nix ];
  options.programs.op-ssh-sign = {
    enable = lib.mkEnableOption "op-ssh-sign-auto as git's SSH signing program";
    keyRef = lib.mkOption {
      type = lib.types.str;
      example = "op://<vault-id>/<item-id>/private key?ssh-format=openssh";
      description = "ID-based reference to the agent signing key's private half.";
    };
    publicKeyFile = lib.mkOption {
      type = lib.types.str;
      default = "${config.home.homeDirectory}/.ssh/agent-signing.pub";
      description = "The agent signing key's public half, which agent shells sign with.";
    };
    package = lib.mkOption {
      type = lib.types.package;
      readOnly = true;
      default = signer;
      description = "The configured op-ssh-sign-auto.";
    };
  };

  config = lib.mkIf cfg.enable {
    programs.git.settings = {
      gpg.format = lib.mkDefault "ssh";
      gpg.ssh.program = "${signer}/bin/op-ssh-sign-auto";
    };
  };
}
