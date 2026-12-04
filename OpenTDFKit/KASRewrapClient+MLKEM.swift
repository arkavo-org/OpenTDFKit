@preconcurrency import CryptoKit
import Foundation

// MARK: - ML-KEM-1024 session keys

/// Rewraps of `mlkem-wrapped` key access objects (TDF-JSON draft-01 §3.4). The
/// client sends its ML-KEM-1024 public key as `clientPublicKey`, the KAS returns
/// each share in an `mlkem-wrapped` envelope with no session public key, and the
/// request is signed with the client's init `signingKey`, since an ML-KEM key
/// cannot sign.
public extension KASRewrapClient {
    /// Rewraps this KAS's `mlkem-wrapped` key access objects in `manifest`.
    /// Open each result with `TDFKAS.unwrap(wrappedKey:receiverPrivateKey:)`, or
    /// call `rewrapAndUnwrapTDF`, which does both.
    /// - Returns: The wrapped keys by id, `kao-<i>` being element `i` of this KAS's
    ///   `mlkem-wrapped` objects; `sessionPublicKeyPEM` is `nil` or empty.
    func rewrapTDF(
        manifest: TDFManifest,
        clientPrivateKey: MLKEM1024.PrivateKey,
    ) async throws -> TDFKASRewrapResult {
        try await rewrapTDF(
            manifest: manifest,
            keyAccessEntries: mlkemKeyAccessObjects(in: manifest),
            clientPublicKeyPEM: TDFCrypto.mlkem1024PublicKeyPEM(clientPrivateKey.publicKey),
            signingKey: signingKey,
        )
    }

    /// `prepareRewrap` for this KAS's `mlkem-wrapped` key access objects.
    func prepareRewrap(
        manifest: TDFManifest,
        clientPrivateKey: MLKEM1024.PrivateKey,
        options: RewrapOptions = .init(),
    ) throws -> PreparedRewrap {
        try prepareRewrap(
            manifest: manifest,
            entries: mlkemKeyAccessObjects(in: manifest),
            clientPublicKeyPEM: TDFCrypto.mlkem1024PublicKeyPEM(clientPrivateKey.publicKey),
            options: options,
        )
    }

    /// `rewrap` for this KAS's `mlkem-wrapped` key access objects.
    func rewrap(
        manifest: TDFManifest,
        clientPrivateKey: MLKEM1024.PrivateKey,
        options: RewrapOptions = .init(),
        deadline: Date? = nil,
    ) async throws -> RewrapOutcome {
        let prepared = try prepareRewrap(manifest: manifest, clientPrivateKey: clientPrivateKey, options: options)
        return try await rewrap(prepared, deadline: deadline) { answer, result in
            try answer.share(for: result, clientPrivateKey: clientPrivateKey)
        }
    }

    /// Fetches the KAS's ML-KEM-1024 public key (`mlkem:1024`) and `kid`, for
    /// `TDFKasInfo(keyType: .mlkem1024)`. A KAS that answers with any other key
    /// is refused, so it cannot downgrade the wrap.
    func fetchKasMLKEM1024PublicKey() async throws -> KasMLKEM1024PublicKeyResult {
        let response = try await fetchKasPublicKey(algorithm: .mlkem1024)
        guard let key = try? TDFCrypto.loadMLKEM1024PublicKey(fromPEM: response.publicKey) else {
            throw KASRewrapError.keyFetchFailed("KAS did not return an ML-KEM-1024 public key")
        }
        return KasMLKEM1024PublicKeyResult(key: key, pem: response.publicKey, kid: response.kid)
    }

    /// A KAS's ML-KEM-1024 public key.
    struct KasMLKEM1024PublicKeyResult: Sendable {
        public let key: MLKEM1024.PublicKey
        /// The PEM as the KAS sent it.
        public let pem: String
        public let kid: String?
    }
}

public extension KASRewrapClient.RewrapAnswer {
    /// Unwraps one permitted result with the ML-KEM-1024 client key.
    /// - Throws: As the P-256 form, which also needs a session public key.
    func share(for result: KeyAccessResult, clientPrivateKey: MLKEM1024.PrivateKey) throws -> TDFKeyShare {
        let wrappedKey = try permittedKey(result)
        let key = try TDFKAS.unwrap(wrappedKey: wrappedKey, receiverPrivateKey: clientPrivateKey)
        return TDFKeyShare(sid: result.sid, key: key)
    }
}

extension KASRewrapClient {
    /// Splits one KAS's key access objects by the session key that rewraps them. A
    /// split with an `mlkem-wrapped` object drops its classical alternatives.
    static func partitionBySessionKey(
        _ entries: [TDFKeyAccessObject],
    ) -> (mlkem: [TDFKeyAccessObject], classical: [TDFKeyAccessObject]) {
        let mlkem = entries.filter { $0.type == .mlkemWrapped }
        let mlkemSplits = Set(mlkem.map { $0.sid ?? "" })
        let classical = entries.filter { $0.type != .mlkemWrapped && !mlkemSplits.contains($0.sid ?? "") }
        return (mlkem, classical)
    }

    /// Refuses `entries` that a P-256 client key must not be used for.
    static func requireClassical(_ entries: [TDFKeyAccessObject]) throws {
        guard !entries.contains(where: { $0.type == .mlkemWrapped }) else {
            throw KASRewrapError.mlkemSessionKeyRequired
        }
    }

    func rewrapAndUnwrapMLKEMShares(
        manifest: TDFManifest,
        entries: [TDFKeyAccessObject],
    ) async throws -> [TDFKeyShare] {
        let clientPrivateKey = try MLKEM1024.PrivateKey()
        let result = try await rewrapTDF(
            manifest: manifest,
            keyAccessEntries: entries,
            clientPublicKeyPEM: TDFCrypto.mlkem1024PublicKeyPEM(clientPrivateKey.publicKey),
            signingKey: signingKey,
        )
        return try Self.shares(in: result, entries: entries) { wrappedKey in
            do {
                return try TDFKAS.unwrap(wrappedKey: wrappedKey, receiverPrivateKey: clientPrivateKey)
            } catch {
                throw KASRewrapError.keyUnwrapFailed(String(describing: error))
            }
        }
    }

    private func mlkemKeyAccessObjects(in manifest: TDFManifest) -> [TDFKeyAccessObject] {
        keyAccessObjects(in: manifest).filter { $0.type == .mlkemWrapped }
    }
}
