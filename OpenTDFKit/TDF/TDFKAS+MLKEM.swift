@preconcurrency import CryptoKit
import Foundation

// MARK: - ML-KEM-1024 rewrap (`mlkem-wrapped`)

/// The KAS side of an `mlkem-wrapped` rewrap and the matching client unwrap
/// (TDF-JSON draft-01 §3.3.2 and §3.4). The share goes back to the receiver in
/// the same envelope, so there is no session key. The notes on `rewrap` about
/// what a passing binding proves, and about not forwarding which step failed,
/// apply here too.
public extension TDFKAS {
    /// Opens the key share in an `mlkem-wrapped` key access object, verifies the
    /// policy binding, and wraps the share to the receiver's ML-KEM-1024 key.
    /// - Parameters:
    ///   - keyAccessObject: An `mlkem-wrapped` key access object.
    ///   - policyBase64: The manifest's `encryptionInformation.policy` string, unchanged.
    ///   - kasPrivateKey: The KAS's ML-KEM-1024 private key, in memory or in the
    ///     Secure Enclave (`SecureEnclave.MLKEM1024.PrivateKey`).
    ///   - receiverPublicKey: The receiver's ML-KEM-1024 public key. There is no
    ///     P-256 form: an ML-KEM share must not travel under a classical key.
    /// - Returns: The envelope to send as `kasWrappedKey`.
    /// - Throws: `TDFKASError`; a CryptoKit error only if wrapping itself fails.
    static func rewrap(
        keyAccessObject: TDFKeyAccessObject,
        policyBase64: String,
        kasPrivateKey: some KEMPrivateKey,
        receiverPublicKey: MLKEM1024.PublicKey,
    ) throws -> Data {
        guard keyAccessObject.type == .mlkemWrapped else {
            throw TDFKASError.unsupportedKeyAccessType(keyAccessObject.type.rawValue)
        }
        guard let wrappedKey = Data(base64Encoded: keyAccessObject.wrappedKey) else {
            throw TDFKASError.invalidWrappedKeyEncoding
        }
        let share = try unwrap(wrappedKey: wrappedKey, receiverPrivateKey: kasPrivateKey)
        try verifyPolicyBinding(keyAccessObject.policyBinding, policyBase64: policyBase64, share: share)
        return try TDFCrypto.wrapSymmetricKeyWithMLKEM1024(publicKey: receiverPublicKey, symmetricKey: share)
    }

    /// Opens a key share wrapped to an ML-KEM-1024 key: a rewrap response's
    /// `kasWrappedKey` with the client's session key, or a key access object's
    /// `wrappedKey` with the KAS key.
    /// - Throws: `TDFKASError.keyUnwrapFailed` for any failure.
    static func unwrap(wrappedKey: Data, receiverPrivateKey: some KEMPrivateKey) throws -> SymmetricKey {
        do {
            return try TDFCrypto.unwrapSymmetricKeyWithMLKEM1024(privateKey: receiverPrivateKey, wrappedKey: wrappedKey)
        } catch {
            throw TDFKASError.keyUnwrapFailed
        }
    }

    /// SHA-256 of an `mlkem-wrapped` key access object's decoded `wrappedKey`:
    /// the `chain_header_hash` (sent in hex) that arks's chain validation checks.
    /// Only the hash is made here; this library does not sign or send the chain
    /// fields.
    /// - Throws: `TDFKASError.unsupportedKeyAccessType` for any other type,
    ///   `.invalidWrappedKeyEncoding` if `wrappedKey` is not base64.
    static func chainHeaderHash(_ keyAccessObject: TDFKeyAccessObject) throws -> Data {
        guard keyAccessObject.type == .mlkemWrapped else {
            throw TDFKASError.unsupportedKeyAccessType(keyAccessObject.type.rawValue)
        }
        guard let wrappedKey = Data(base64Encoded: keyAccessObject.wrappedKey) else {
            throw TDFKASError.invalidWrappedKeyEncoding
        }
        return Data(SHA256.hash(data: wrappedKey))
    }

    /// SHA-256 of an ML-KEM-1024 public key's 1,568 raw bytes.
    static func publicKeyFingerprint(_ key: MLKEM1024.PublicKey) -> Data {
        Data(SHA256.hash(data: key.rawRepresentation))
    }

    /// Builds the Rewrap response body for an ML-KEM-1024 client: as
    /// `rewrapResponseBody(sessionPublicKey:responses:)`, with an empty
    /// `sessionPublicKey`, since each permit's envelope needs none.
    /// - Throws: `TDFKASError.invalidResult` for a permit without a wrapped key
    ///   or a fail with one.
    static func mlkemRewrapResponseBody(responses: [PolicyResponse]) throws -> Data {
        try responseBody(sessionPublicKeyPEM: "", responses: responses)
    }
}
