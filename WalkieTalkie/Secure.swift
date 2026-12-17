import CryptoKit
import Foundation

/// End-to-end encryption for clips. The relay only ever sees ciphertext.
///
/// Post-quantum hybrid, so it holds if *either* the classical or the post-quantum half does:
///  - confidentiality: X-Wing (ML-KEM-768 + X25519) key encapsulation, then ChaCha20-Poly1305
///  - authenticity:    ML-DSA-65 signatures, so a malicious relay can't forge a clip "from" a friend
///
/// Each clip is encapsulated to the recipient's key afresh, so there is no handshake and
/// nothing to wait for: sealing or opening a clip takes a few milliseconds.
enum Secure {
    enum Failure: Error { case malformed, badSignature }

    private static let version: UInt8 = 2
    private static let context = Data("chirp-clip-v2".utf8)

    /// This watch's long-term keys. Never leaves the Keychain.
    struct Identity {
        let kem: XWingMLKEM768X25519.PrivateKey
        let signing: MLDSA65.PrivateKey

        init() throws {
            kem = try XWingMLKEM768X25519.PrivateKey.generate()
            signing = try MLDSA65.PrivateKey()
        }

        /// Restores an identity saved by `stored`.
        init(stored: String) throws {
            let parts = stored.split(separator: ".").compactMap { Data(base64Encoded: String($0)) }
            guard parts.count == 2 else { throw Failure.malformed }
            kem = try XWingMLKEM768X25519.PrivateKey(integrityCheckedRepresentation: parts[0])
            signing = try MLDSA65.PrivateKey(integrityCheckedRepresentation: parts[1])
        }

        var stored: String {
            kem.integrityCheckedRepresentation.base64EncodedString() + "." + signing.integrityCheckedRepresentation.base64EncodedString()
        }

        /// What friends need to talk to us: KEM public key followed by signing public key.
        var publicBundle: Data { kem.publicKey.rawRepresentation + signing.publicKey.rawRepresentation }
    }

    /// A friend's public keys.
    struct PublicIdentity {
        let kem: XWingMLKEM768X25519.PublicKey
        let signing: MLDSA65.PublicKey
        let bundle: Data

        init(bundle: Data) throws {
            let kemSize = try XWingMLKEM768X25519.PrivateKey.generate().publicKey.rawRepresentation.count
            guard bundle.count > kemSize else { throw Failure.malformed }
            let bytes = Data(bundle) // re-base indices at 0
            kem = try XWingMLKEM768X25519.PublicKey(rawRepresentation: bytes.prefix(kemSize))
            signing = try MLDSA65.PublicKey(rawRepresentation: bytes.dropFirst(kemSize))
            self.bundle = bytes
        }
    }

    // MARK: Seal / open

    static func seal(_ audio: Data, from: String, to: String, me: Identity, recipient: PublicIdentity) throws -> Data {
        let encapsulation = try recipient.kem.encapsulate()
        let key = derive(encapsulation.sharedSecret, from: from, to: to)
        let box = try ChaChaPoly.seal(audio, using: key, authenticating: aad(from, to, encapsulation.encapsulated))

        var body = Data([version])
        body += be16(encapsulation.encapsulated.count)
        body += encapsulation.encapsulated
        body += box.combined
        let signature = try me.signing.signature(for: digest(from, to, body), context: context)
        return be16(signature.count) + signature + body
    }

    static func open(_ blob: Data, from: String, to: String, me: Identity, sender: PublicIdentity) throws -> Data {
        let blob = Data(blob)
        guard blob.count > 2 else { throw Failure.malformed }
        let sigLength = Int(blob[0]) << 8 | Int(blob[1])
        guard blob.count > 2 + sigLength else { throw Failure.malformed }
        let signature = blob[2 ..< 2 + sigLength]
        let body = blob[(2 + sigLength)...]
        guard sender.signing.isValidSignature(signature, for: digest(from, to, Data(body)), context: context) else {
            throw Failure.badSignature
        }

        let b = Data(body)
        guard b.count > 3, b[0] == version else { throw Failure.malformed }
        let ctLength = Int(b[1]) << 8 | Int(b[2])
        guard b.count > 3 + ctLength else { throw Failure.malformed }
        let ciphertext = b[3 ..< 3 + ctLength]
        let sealed = b[(3 + ctLength)...]
        let key = derive(try me.kem.decapsulate(Data(ciphertext)), from: from, to: to)
        return try ChaChaPoly.open(ChaChaPoly.SealedBox(combined: sealed), using: key, authenticating: aad(from, to, Data(ciphertext)))
    }

    // MARK: Safety code

    /// 15 digits both friends can read aloud to confirm nobody swapped a key in between.
    static func safetyCode(_ a: Data, _ b: Data) -> String {
        let sorted = [a, b].sorted { $0.lexicographicallyPrecedes($1) }
        let hash = SHA256.hash(data: sorted[0] + sorted[1])
        let value = hash.prefix(8).reduce(UInt64(0)) { $0 << 8 | UInt64($1) } % 1_000_000_000_000_000
        let digits = String(format: "%015llu", value)
        return stride(from: 0, to: 15, by: 5).map { i in
            String(digits.dropFirst(i).prefix(5))
        }.joined(separator: " ")
    }

    /// Short fingerprint used to notice when a friend's keys change.
    static func fingerprint(_ bundle: Data) -> String {
        SHA256.hash(data: bundle).map { String(format: "%02x", $0) }.joined()
    }

    // MARK: Helpers

    private static func derive(_ secret: SymmetricKey, from: String, to: String) -> SymmetricKey {
        HKDF<SHA256>.deriveKey(inputKeyMaterial: secret, salt: Data("chirp-v2".utf8),
                               info: Data("\(from)>\(to)".utf8), outputByteCount: 32)
    }
    private static func aad(_ from: String, _ to: String, _ ciphertext: Data) -> Data {
        Data("\(from)>\(to)".utf8) + ciphertext
    }
    private static func digest(_ from: String, _ to: String, _ body: Data) -> Data {
        Data(SHA512.hash(data: Data("\(from)>\(to)".utf8) + body))
    }
    private static func be16(_ n: Int) -> Data { Data([UInt8(n >> 8 & 0xff), UInt8(n & 0xff)]) }
}
