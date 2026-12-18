{
  config,
  lib,
  pkgs,
  ...
}:
let
  cfg = config.opAuth;
  settings = (pkgs.formats.json { }).generate "op-auth.json" {
    op = "${pkgs._1password-cli}/bin/op";
    inherit (cfg) vaultId serviceAccountTokenFile connect broker;
  };
  runner = "${pkgs.python3}/bin/python3 ${config.opAuth.scripts}/libexec/agent-1password-auth/op-auth.py ${settings}";
  command =
    name: action:
    pkgs.writeShellScriptBin name ''
      ${builtins.readFile ../scripts/agent-detect.sh}
      export AGENT_OP_TOKEN_FILE="''${AGENT_OP_TOKEN_FILE:-${cfg.serviceAccountTokenFile}}"
      exec ${runner} ${action} "$@"
    '';
  envWrapper =
    name: w:
    let
      vars = builtins.attrNames w.env;
    in
    pkgs.writeShellApplication {
      inherit name;
      runtimeInputs = [ cfg.package ] ++ w.runtimeInputs;
      text = ''
        if [ -z "${lib.concatMapStrings (v: "\${${v}:-}") w.unlessSet}" ]; then
          ${cfg.shellSeams}
          if op_has_auth; then
            ${lib.concatMapStringsSep "\n" (v: "${v}=\"$(op read '${w.env.${v}}')\"") vars}
            if ${lib.concatMapStringsSep " && " (v: "[ -n \"\$${v}\" ]") vars}; then export ${toString vars}; fi
          fi
        fi
        ${w.run}
      '';
    };
in
{
  config.home.packages = lib.mapAttrsToList envWrapper cfg.envWrappers;
  options.opAuth = {
    scripts = lib.mkOption {
      type = lib.types.package;
      default = pkgs.callPackage ../package.nix { };
      description = "The scripts package every command here runs.";
    };
    shellSeams = lib.mkOption {
      type = lib.types.lines;
      readOnly = true;
      default = builtins.readFile ../scripts/agent-detect.sh + "\n" + builtins.readFile ../scripts/agent-op-env.sh;
      description = "Shell text for wrappers to interpolate: maps agent CLIs to AGENT_SHELL, arms the operator token in agent contexts and defines op_has_auth. Gate every op call on op_has_auth: with no auth source op prompts on /dev/tty and hangs headless callers.";
    };
    envWrappers = lib.mkOption {
      default = { };
      description = "CLI wrappers that read credentials with op at call time and exec the real program. When any `unlessSet` variable is set the caller's credentials win; otherwise every `env` variable is read from its op:// reference and exported only if all came back non-empty. `run` is the shell tail that execs the program.";
      example = lib.literalExpression ''
        { gh = { unlessSet = [ "GH_TOKEN" ]; env.GH_TOKEN = "op://<vault>/<item>/token"; run = "exec ''${pkgs.gh}/bin/gh \"$@\""; }; }
      '';
      type = lib.types.attrsOf (
        lib.types.submodule {
          options = {
            env = lib.mkOption { type = lib.types.attrsOf lib.types.str; description = "Variable name to op:// reference."; };
            unlessSet = lib.mkOption { type = lib.types.listOf lib.types.str; description = "Variables whose presence skips the op reads."; };
            run = lib.mkOption { type = lib.types.lines; description = "Shell that execs the wrapped program."; };
            runtimeInputs = lib.mkOption { type = lib.types.listOf lib.types.package; default = [ ]; };
          };
        }
      );
    };
    vaultId = lib.mkOption {
      type = lib.types.str;
      default = "";
      description = "Operator SA vault ID; explicit requests for other vaults use user authentication.";
    };
    items = lib.mkOption {
      type = lib.types.attrsOf lib.types.str;
      default = { };
      example = {
        github = "<item-id>";
      };
      description = "Item IDs in the operator vault, keyed by the consumer that reads them. Each wrapper module names the keys it needs; the owner's config supplies the values.";
    };
    serviceAccountTokenFile = lib.mkOption {
      type = lib.types.str;
      default = "${config.xdg.stateHome}/op/agent-sa-token";
      description = "Existing independently enrolled operator credential; never created by this module.";
    };
    connect = lib.mkOption {
      type = lib.types.nullOr lib.types.attrs;
      default = null;
      description = "Optional Connect routing configuration supplied by op-connect.";
    };
    broker = lib.mkOption {
      type = lib.types.nullOr lib.types.str;
      default = null;
      description = "op-broker executable that takes every user-auth call (set by programs.op-broker).";
    };
    package = lib.mkOption {
      type = lib.types.package;
      readOnly = true;
      default = pkgs.symlinkJoin {
        name = "op-auth";
        paths = [
          (command "op" "exec")
          (command "op-personal" "personal")
          (command "op-auth" "")
        ];
      };
      description = "op with automatic operator auth, plus op-personal and op-auth.";
    };
  };
}
