# op-approve-key on the machine where the owner approves op-broker requests:
# its public key goes along with each op-unlock sign-in, and its Touch ID
# signature then approves a batch instead of the account password.
{
  config,
  lib,
  pkgs,
  ...
}:
{
  options.programs.op-approve-key.enable =
    lib.mkEnableOption "op-approve-key, Touch ID approvals for op-broker";
  config = lib.mkIf config.programs.op-approve-key.enable {
    home.packages = [ (pkgs.callPackage ../op-approve-key.nix { }) ];
  };
}
