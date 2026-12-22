// Dedicated local signer. The only key material exported is the public key.
import Foundation
import Security

let keyID = "grai-2026"
let tag = Data("com.gaterook.grai.updates.\(keyID)".utf8)
func fail(_ message: String) -> Never {
    FileHandle.standardError.write(Data("GRAI release signer: \(message)\n".utf8))
    exit(1)
}

func privateKey(create: Bool) -> SecKey {
    let query: [CFString: Any] = [
        kSecClass: kSecClassKey, kSecAttrKeyClass: kSecAttrKeyClassPrivate,
        kSecAttrKeyType: kSecAttrKeyTypeRSA, kSecAttrApplicationTag: tag, kSecReturnRef: true,
    ]
    var item: CFTypeRef?
    let status = SecItemCopyMatching(query as CFDictionary, &item)
    if status == errSecSuccess {
        guard !create else { fail("\(keyID) already exists. Use public to read its public key.") }
        return item as! SecKey
    }
    guard status == errSecItemNotFound else { fail("Keychain lookup returned \(status)") }
    guard create else { fail("\(keyID) is missing from this Mac's Keychain") }
    let attributes: [CFString: Any] = [
        kSecAttrKeyType: kSecAttrKeyTypeRSA, kSecAttrKeySizeInBits: 4096,
        // The macOS Keychain reads extractability from the top-level dictionary.
        kSecAttrIsExtractable: false,
        kSecPrivateKeyAttrs: [
            kSecAttrApplicationTag: tag, kSecAttrLabel: "GRAI release signing (\(keyID))",
            kSecAttrIsPermanent: true,
        ] as [CFString: Any],
    ]
    var error: Unmanaged<CFError>?
    guard let key = SecKeyCreateRandomKey(attributes as CFDictionary, &error) else {
        fail("Keychain creation failed: \(String(describing: error?.takeRetainedValue()))")
    }
    return key
}

func checksums(_ path: String) throws -> Data {
    let file = try FileHandle(forReadingFrom: URL(fileURLWithPath: path))
    defer { try? file.close() }
    let limit = 1 << 20
    let data = try file.read(upToCount: limit + 1) ?? Data()
    guard data.count <= limit, let text = String(data: data, encoding: .ascii),
          text.hasSuffix("  manifest.json\n") else { fail("expected the merged checksums.txt") }
    let lines = text.dropLast().split(separator: "\n", omittingEmptySubsequences: false)
    let pattern = #"^[a-f0-9]{64}  (grai-[a-zA-Z0-9._+-]+|manifest\.json)$"#
    guard lines.count > 1, lines.allSatisfy({ $0.range(of: pattern, options: .regularExpression) != nil })
    else { fail("invalid GRAI checksum list") }
    return data
}

let args = CommandLine.arguments
guard (args.count == 2 && ["create", "public"].contains(args[1])) ||
      (args.count == 3 && args[1] == "sign") else { fail("use create, public, or sign checksums.txt") }
let key = privateKey(create: args[1] == "create")
guard let attrs = SecKeyCopyAttributes(key) as? [CFString: Any],
      attrs[kSecAttrIsExtractable] as? Bool == false else {
    fail("expected a non-exportable Keychain private key")
}
guard SecKeyGetBlockSize(key) == 512, let pub = SecKeyCopyPublicKey(key) else {
    fail("expected a 4096-bit RSA key")
}
var error: Unmanaged<CFError>?
if args[1] == "sign" {
    let data = try checksums(args[2]) as CFData
    let algorithm = SecKeyAlgorithm.rsaSignatureMessagePKCS1v15SHA256
    guard let sig = SecKeyCreateSignature(key, algorithm, data, &error),
          SecKeyVerifySignature(pub, algorithm, data, sig, &error) else {
        fail("signing failed: \(String(describing: error?.takeRetainedValue()))")
    }
    print("grai-signature v1\n\(keyID) rsa-pkcs1v15-sha256 \((sig as Data).base64EncodedString())")
} else {
    guard let der = SecKeyCopyExternalRepresentation(pub, &error) else { fail("cannot read public key") }
    FileHandle.standardOutput.write(der as Data)
}
