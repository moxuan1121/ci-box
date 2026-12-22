// seal <in> <out> <recipient public key, base64>...
// Layout: "SEAL1" | ephemeral key (32) | count (1) | count * wrapped file key (60) | AES-GCM body
import CryptoKit
import Foundation

let args = CommandLine.arguments
guard args.count >= 4 else { fatalError("usage") }
let magic = Data("SEAL1".utf8)
let ephemeral = Curve25519.KeyAgreement.PrivateKey()
let ephemeralKey = ephemeral.publicKey.rawRepresentation
let fileKey = SymmetricKey(size: .bits256)
let recipients = Array(args[3...])

var output = magic + ephemeralKey + Data([UInt8(recipients.count)])
for text in recipients {
    let recipient = try Curve25519.KeyAgreement.PublicKey(rawRepresentation: Data(base64Encoded: text)!)
    let wrapKey = try ephemeral.sharedSecretFromKeyAgreement(with: recipient)
        .hkdfDerivedSymmetricKey(using: SHA256.self, salt: ephemeralKey + recipient.rawRepresentation, sharedInfo: magic, outputByteCount: 32)
    output += try AES.GCM.seal(fileKey.withUnsafeBytes { Data($0) }, using: wrapKey).combined!
}
output += try AES.GCM.seal(Data(contentsOf: URL(fileURLWithPath: args[1])), using: fileKey).combined!
try output.write(to: URL(fileURLWithPath: args[2]))
