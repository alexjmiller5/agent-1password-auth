# op-unlock: the owner's entry point to op-broker. `op-unlock [hours]` takes
# the account password from the terminal, `--stdin [hours]` from a pipe (a
# prompt on another machine), `request "<why>"` asks the owner, `lock` and
# `status`. Body in scripts/op-unlock.sh, test tests/op-unlock.sh.
{
  config,
  lib,
  pkgs,
  ...
}:
let
  cfg = config.programs.op-unlock;
in
{
  imports = [ ./op-broker.nix ];
  options.programs.op-unlock = {
    enable = lib.mkEnableOption "op-unlock, which opens and closes op-broker's user-session window";
    requestCommand = lib.mkOption {
      type = lib.types.nullOr lib.types.str;
      default = null;
      example = "ssh owner-laptop 'cat > ~/.local/state/op-unlock/request'";
      description = "Shell command that gets the reason on stdin and asks the owner to unlock. Null: `request` tells the agent to ask the owner itself.";
    };
  };

  config = lib.mkIf cfg.enable {
    programs.op-broker.enable = true;
    home.packages = [
      (pkgs.writeShellApplication {
        name = "op-unlock";
        runtimeInputs = [ pkgs.coreutils ];
        text = ''
          ${lib.optionalString (cfg.requestCommand != null) ''
            # shellcheck disable=SC2016 # expanded later by `sh -c`, in the caller's environment
            [ -n "''${OP_UNLOCK_REQUEST:-}" ] || export OP_UNLOCK_REQUEST=${lib.escapeShellArg cfg.requestCommand}
          ''}
          ${builtins.readFile ../scripts/op-unlock.sh}
        '';
      })
    ];
  };
}
