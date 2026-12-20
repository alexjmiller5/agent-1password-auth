# op-broker: the headless replacement for desktop-app user auth. It holds the
# unlocked session (from op-unlock) in memory only, runs reads at once and
# holds every other op command, `op run` included, until the owner approves
# it with op-approve and the account password, or with a Touch ID signature
# from the approver key (modules/op-approve-key.nix), pinned by
# approvalPublicKey or else registered at sign-in. Body in scripts/op-broker.py,
# test tests/op-broker.py.
{
  config,
  lib,
  pkgs,
  ...
}:
let
  cfg = config.programs.op-broker;
  broker = pkgs.writeShellScriptBin "op-broker" ''
    export OP_BROKER_OP="''${OP_BROKER_OP:-${pkgs._1password-cli}/bin/op}"
    export OP_BROKER_SIGNIN_EXP="''${OP_BROKER_SIGNIN_EXP:-${config.opAuth.scripts}/libexec/agent-1password-auth/op-signin-pty.exp}"
    export PATH="${pkgs.expect}/bin:$PATH"
    export OP_BROKER_LABEL="''${OP_BROKER_LABEL:-${cfg.label}}"
    export OP_BROKER_OWNER="''${OP_BROKER_OWNER:-${cfg.ownerName}}"
    ${lib.optionalString (cfg.approvalPublicKey != null) ''
      export OP_BROKER_APPROVER=${lib.escapeShellArg cfg.approvalPublicKey}
    ''}
    ${lib.optionalString (cfg.notifyCommand != null) ''
      export OP_BROKER_NOTIFY="''${OP_BROKER_NOTIFY:-${cfg.notifyCommand}}"
    ''}
    exec ${pkgs.python3.withPackages (ps: [ ps.cryptography ])}/bin/python3 ${config.opAuth.scripts}/libexec/agent-1password-auth/op-broker.py "$@"
  '';
  approve = pkgs.writeShellScriptBin "op-approve" ''exec ${broker}/bin/op-broker approve "$@"'';
in
{
  imports = [ ./op-auth.nix ];
  options.programs.op-broker = {
    enable = lib.mkEnableOption "op-broker, approval-gated 1Password user auth for agents";
    label = lib.mkOption {
      type = lib.types.str;
      default = "org.nix-community.op-broker";
      description = "launchd label of the broker job; its messages name it for a manual restart.";
    };
    ownerName = lib.mkOption {
      type = lib.types.str;
      default = "the owner";
      description = "How the broker's messages name the person who unlocks and approves.";
    };
    approvalPublicKey = lib.mkOption {
      type = lib.types.nullOr lib.types.str;
      default = null;
      description = "The approver key's public half (`op-approve-key pubkey` on the approving Mac). Set, it is the only key whose signature approves, whatever key a sign-in sends; null trusts the key sent with each sign-in.";
    };
    notifyCommand = lib.mkOption {
      type = lib.types.nullOr lib.types.str;
      default = null;
      description = "Shell command run with the pending requests on stdin (first line: ids) whenever an agent asks for approval.";
    };
  };

  config = lib.mkIf cfg.enable {
    home.packages = [
      broker
      approve
    ];
    opAuth.broker = "${broker}/bin/op-broker";
    launchd.agents.op-broker = {
      enable = true;
      config = {
        Label = cfg.label;
        ProgramArguments = [
          "${broker}/bin/op-broker"
          "serve"
        ];
        RunAtLoad = true;
        KeepAlive = true;
        StandardErrorPath = "${config.home.homeDirectory}/Library/Logs/op-broker.log";
      };
    };
  };
}
