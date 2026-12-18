{ lib, stdenvNoCC }:

# The scripts the modules run, by store path. The modules build the commands
# around them, since every command needs its configured settings.
stdenvNoCC.mkDerivation {
  pname = "agent-1password-auth";
  version = "0";
  src = lib.fileset.toSource {
    root = ./.;
    fileset = ./scripts;
  };
  installPhase = ''
    runHook preInstall
    mkdir -p $out/libexec
    cp -r scripts $out/libexec/agent-1password-auth
    runHook postInstall
  '';
  meta = {
    description = "1Password CLI auth for coding agents: routing, approval-gated user sessions, local Connect";
    platforms = lib.platforms.darwin;
  };
}
