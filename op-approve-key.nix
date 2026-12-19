{ lib, stdenv, swift }:

# The approver side of op-broker: a Secure Enclave key that signs approvals
# only after Touch ID. Body in scripts/op-approve-key.swift.
stdenv.mkDerivation {
  pname = "op-approve-key";
  version = "0";
  src = lib.fileset.toSource {
    root = ./scripts;
    fileset = ./scripts/op-approve-key.swift;
  };
  nativeBuildInputs = [ swift ];
  buildPhase = "swiftc -O op-approve-key.swift -o op-approve-key";
  installPhase = "install -Dm755 op-approve-key $out/bin/op-approve-key";
  meta = {
    description = "Touch ID-gated Secure Enclave signer for op-broker approvals";
    platforms = lib.platforms.darwin;
    mainProgram = "op-approve-key";
  };
}
