// op-approve-key: the approver's Secure Enclave key for op-broker approvals.
// The private key never leaves the Secure Enclave and signs only after Touch
// ID (biometryCurrentSet), so a process that merely runs as this user (an
// agent over ssh, say) cannot produce an approval.
//
//   op-approve-key pubkey     print the public key (base64 X9.63), creating the key once
//   op-approve-key sign       sign stdin after Touch ID; print the base64 DER signature
//
// The key's Secure-Enclave-wrapped blob lives at
// $XDG_STATE_HOME/op-approve/key (default ~/.local/state); it is useless off
// this Mac's Secure Enclave. Re-enrolling fingers invalidates it: delete the
// file and unlock again to register the new public key.
import CryptoKit
import Foundation
import LocalAuthentication

func fail(_ message: String) -> Never {
    FileHandle.standardError.write(("op-approve-key: " + message + "\n").data(using: .utf8)!)
    exit(1)
}

let env = ProcessInfo.processInfo.environment
let stateDir = URL(fileURLWithPath: env["XDG_STATE_HOME"] ?? (NSHomeDirectory() + "/.local/state"))
    .appendingPathComponent("op-approve")
let keyFile = stateDir.appendingPathComponent("key")

func loadOrCreate(context: LAContext? = nil) -> SecureEnclave.P256.Signing.PrivateKey {
    if let blob = try? Data(contentsOf: keyFile) {
        do { return try SecureEnclave.P256.Signing.PrivateKey(dataRepresentation: blob, authenticationContext: context) }
        catch { fail("cannot load \(keyFile.path) (\(error)); delete it to make a new key") }
    }
    guard SecureEnclave.isAvailable else { fail("no Secure Enclave on this Mac") }
    var err: Unmanaged<CFError>?
    guard let access = SecAccessControlCreateWithFlags(nil, kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
                                                       [.privateKeyUsage, .biometryCurrentSet], &err)
    else { fail("access control: \(String(describing: err))") }
    do {
        let key = try SecureEnclave.P256.Signing.PrivateKey(accessControl: access)
        try FileManager.default.createDirectory(at: stateDir, withIntermediateDirectories: true,
                                                attributes: [.posixPermissions: 0o700])
        try key.dataRepresentation.write(to: keyFile, options: .atomic)
        return key
    } catch { fail("cannot create the key (Touch ID enrolled?): \(error)") }
}

switch CommandLine.arguments.dropFirst().first {
case "pubkey":
    print(loadOrCreate().publicKey.x963Representation.base64EncodedString())
case "sign":
    let message = FileHandle.standardInput.readDataToEndOfFile()
    let context = LAContext()
    context.localizedReason = "approve 1Password changes on the mini"
    do {
        let signature = try loadOrCreate(context: context).signature(for: message)
        print(signature.derRepresentation.base64EncodedString())
    } catch { fail("not signed: \(error)") }
default:
    fail("usage: op-approve-key pubkey | sign < message")
}
