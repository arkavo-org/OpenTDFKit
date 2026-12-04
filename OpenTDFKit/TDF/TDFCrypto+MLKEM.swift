@preconcurrency import CryptoKit
import Foundation

// MARK: - ML-KEM-1024 key wrapping (`mlkem-wrapped`)

/// The OpenTDF platform's direct ML-KEM wrap (TDF-JSON draft-01 §3.3.2), the
/// CNSA 2.0 path for new content. The ML-KEM shared secret is the AES-256-GCM
/// key itself (no KDF, empty AAD), and the wrapped key is
///
///     MLKEMWrappedKey ::= SEQUENCE {
///         mlkemCiphertext [0] IMPLICIT OCTET STRING,  -- 1,568 bytes
///         encryptedDEK    [1] IMPLICIT OCTET STRING   -- nonce (12) ‖ ciphertext ‖ tag (16)
///     }
///
/// DER has one encoding for each value, and every length here is fixed for a
/// 32-byte key, so the envelope and the public key are matched byte for byte
/// against their headers instead of being parsed.
public extension TDFCrypto {
    /// Wraps a 256-bit key to an ML-KEM-1024 public key.
    /// - Returns: The 1,638-byte DER envelope; a key access object's
    ///   `wrappedKey` is its base64.
    /// - Throws: `TDFCryptoError.keyWrapFailed` for a key that is not 256 bits.
    static func wrapSymmetricKeyWithMLKEM1024(
        publicKey: MLKEM1024.PublicKey,
        symmetricKey: SymmetricKey,
    ) throws -> Data {
        guard symmetricKey.bitCount == 256 else {
            throw TDFCryptoError.keyWrapFailed(nil)
        }
        let kem = try publicKey.encapsulate()
        // Seal straight from the key's own storage, so no copy of it is left behind.
        let sealed = try symmetricKey.withUnsafeBytes { try AES.GCM.seal($0, using: kem.sharedSecret) }
        guard let encryptedDEK = sealed.combined else {
            throw TDFCryptoError.keyWrapFailed(nil)
        }
        return MLKEMEncoding.envelopeHeader + kem.encapsulated + MLKEMEncoding.encryptedDEKHeader + encryptedDEK
    }

    /// Opens a DER envelope with an ML-KEM-1024 private key, in memory
    /// (`MLKEM1024.PrivateKey`) or in the Secure Enclave
    /// (`SecureEnclave.MLKEM1024.PrivateKey`).
    /// - Throws: `TDFCryptoError.invalidWrappedKey` for anything but the exact
    ///   envelope; a CryptoKit error when it does not open (a wrong key or a
    ///   tampered envelope fails only at the AES-GCM tag).
    static func unwrapSymmetricKeyWithMLKEM1024(
        privateKey: some KEMPrivateKey,
        wrappedKey: Data,
    ) throws -> SymmetricKey {
        let der = Data(wrappedKey) // zero-based indices
        let ciphertextEnd = MLKEMEncoding.envelopeHeader.count + MLKEMEncoding.ciphertextByteCount
        let encryptedDEKStart = ciphertextEnd + MLKEMEncoding.encryptedDEKHeader.count
        guard der.count == encryptedDEKStart + MLKEMEncoding.encryptedDEKByteCount,
              der.starts(with: MLKEMEncoding.envelopeHeader),
              der[ciphertextEnd ..< encryptedDEKStart] == MLKEMEncoding.encryptedDEKHeader
        else {
            throw TDFCryptoError.invalidWrappedKey
        }
        let ciphertext = Data(der[MLKEMEncoding.envelopeHeader.count ..< ciphertextEnd])
        let secret = try privateKey.decapsulate(ciphertext)
        var key = try AES.GCM.open(AES.GCM.SealedBox(combined: der[encryptedDEKStart...]), using: secret)
        defer { key.secureZero() }
        return SymmetricKey(data: key)
    }

    /// Loads an ML-KEM-1024 public key from one PEM `PUBLIC KEY` block holding a
    /// SubjectPublicKeyInfo with OID 2.16.840.1.101.3.4.4.3 and no parameters.
    /// - Throws: `TDFCryptoError.invalidPEM`, or `.invalidMLKEMPublicKey` for any
    ///   other key, including ML-KEM-768.
    static func loadMLKEM1024PublicKey(fromPEM pem: String) throws -> MLKEM1024.PublicKey {
        guard let der = MLKEMEncoding.publicKeyDER(fromPEM: pem) else {
            throw TDFCryptoError.invalidPEM
        }
        let header = MLKEMEncoding.publicKeyHeader
        guard der.starts(with: header),
              let key = try? MLKEM1024.PublicKey(rawRepresentation: der.dropFirst(header.count))
        else {
            throw TDFCryptoError.invalidMLKEMPublicKey
        }
        return key
    }

    /// An ML-KEM-1024 public key as PEM SubjectPublicKeyInfo, the form a KAS
    /// publishes and a client sends as `clientPublicKey`.
    static func mlkem1024PublicKeyPEM(_ publicKey: MLKEM1024.PublicKey) -> String {
        let der = MLKEMEncoding.publicKeyHeader + publicKey.rawRepresentation
        let body = der.base64EncodedString(options: [.lineLength64Characters, .endLineWithLineFeed])
        return "\(MLKEMEncoding.pemBegin)\n\(body)\n\(MLKEMEncoding.pemEnd)\n"
    }
}

extension TDFCrypto {
    /// Whether `pem` names an ML-KEM key (any parameter set), well formed or not,
    /// so such a key is refused as ML-KEM and never tried as EC or RSA.
    static func namesMLKEM(pem: String) -> Bool {
        MLKEMEncoding.publicKeyDER(fromPEM: pem)?.prefix(24).range(of: MLKEMEncoding.algorithmOIDPrefix) != nil
    }

    /// The payload bytes of a TDF-JSON or TDF-CBOR container. With an ML-KEM KAS
    /// key they are `ciphertext ‖ tag`, the IV being in `method.iv` only (the draft
    /// and opentdf-rs). The legacy EC containers keep the IV in front, where
    /// released OpenTDFKit readers expect it.
    static func inlinePayload(iv: Data, ciphertext: Data, tag: Data, kasPublicKeyPEM: String) -> Data {
        (namesMLKEM(pem: kasPublicKeyPEM) ? Data() : iv) + ciphertext + tag
    }

    /// A TDF-JSON or TDF-CBOR payload in either layout `inlinePayload` writes, as
    /// `IV ‖ ciphertext ‖ tag` with matching segment sizes. Anything else is
    /// returned unchanged, to be refused by the decryptor.
    static func normalizedInlinePayload(
        _ payload: Data,
        encryptionInformation: TDFEncryptionInformation,
    ) -> (TDFEncryptionInformation, Data) {
        // One segment only: a second one would reuse the IV.
        guard let integrity = encryptionInformation.integrityInformation,
              integrity.segments.count == 1,
              integrity.segmentHashAlg.uppercased() == "GMAC",
              Int64(payload.count) - 16 == integrity.segments[0].segmentSize,
              let iv = Data(base64Encoded: encryptionInformation.method.iv)?.prefix(12),
              iv.count == 12
        else {
            return (encryptionInformation, payload)
        }
        var information = encryptionInformation
        information.integrityInformation?.segments[0].encryptedSegmentSize = Int64(payload.count + iv.count)
        return (information, iv + payload)
    }

    /// The key access object of a TDF-JSON or TDF-CBOR container. The KAS key
    /// picks the wrap, as in opentdf-rs: ML-KEM-1024 gives `mlkem-wrapped`, EC
    /// P-256 the legacy draft-00 EC wrap.
    static func inlineContainerKeyAccessObject(
        kasURL: URL,
        kasPublicKeyPEM: String,
        kid: String?,
        policy: TDFPolicy,
        symmetricKey: SymmetricKey,
    ) throws -> TDFKeyAccessObject {
        let type: TDFKeyAccessObject.AccessType
        let wrappedKey: String
        let ephemeralPublicKey: String?
        if namesMLKEM(pem: kasPublicKeyPEM) {
            try TDFEncryptError.requireMLKEMKeyID(kid)
            type = .mlkemWrapped
            wrappedKey = try wrapSymmetricKeyWithMLKEM1024(
                publicKey: loadMLKEM1024PublicKey(fromPEM: kasPublicKeyPEM),
                symmetricKey: symmetricKey,
            ).base64EncodedString()
            ephemeralPublicKey = nil
        } else {
            let wrapped = try wrapSymmetricKeyWithEC(publicKeyPEM: kasPublicKeyPEM, symmetricKey: symmetricKey)
            type = .ecWrapped
            wrappedKey = wrapped.wrappedKey
            ephemeralPublicKey = wrapped.ephemeralPublicKey
        }
        return TDFKeyAccessObject(
            type: type,
            url: kasURL.absoluteString,
            protocolValue: .kas,
            wrappedKey: wrappedKey,
            policyBinding: policyBinding(policy: policy.json, symmetricKey: symmetricKey),
            kid: kid,
            schemaVersion: "1.0",
            ephemeralPublicKey: ephemeralPublicKey,
        )
    }
}

/// The fixed bytes around an ML-KEM-1024 key and a 32-byte wrapped key.
private enum MLKEMEncoding {
    static let ciphertextByteCount = 1568
    /// nonce (12) ‖ 32-byte key ‖ tag (16)
    static let encryptedDEKByteCount = 60

    /// SEQUENCE (1,634 bytes), then `[0]` (1,568 bytes).
    static let envelopeHeader = Data([0x30, 0x82, 0x06, 0x62, 0x80, 0x82, 0x06, 0x20])
    /// `[1]` (60 bytes).
    static let encryptedDEKHeader = Data([0x81, 0x3C])

    /// OID 2.16.840.1.101.3.4.4 (NIST KEMs), without its last arc.
    static let algorithmOIDPrefix = Data([0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x04])
    /// SEQUENCE { SEQUENCE { OID id-alg-ml-kem-1024 }, BIT STRING (no unused bits) … }
    static let publicKeyHeader = Data([0x30, 0x82, 0x06, 0x32, 0x30, 0x0B, 0x06, 0x09])
        + algorithmOIDPrefix + Data([0x03, 0x03, 0x82, 0x06, 0x21, 0x00])

    static let pemBegin = "-----BEGIN PUBLIC KEY-----"
    static let pemEnd = "-----END PUBLIC KEY-----"

    /// The body of a single PEM `PUBLIC KEY` block, or `nil`.
    static func publicKeyDER(fromPEM pem: String) -> Data? {
        let text = pem.trimmingCharacters(in: .whitespacesAndNewlines)
        guard text.count >= pemBegin.count + pemEnd.count, text.hasPrefix(pemBegin), text.hasSuffix(pemEnd) else {
            return nil
        }
        // A second block would leave its markers, which are not base64, in the body.
        let body = text.dropFirst(pemBegin.count).dropLast(pemEnd.count).filter { !$0.isWhitespace }
        return Data(base64Encoded: String(body))
    }
}
