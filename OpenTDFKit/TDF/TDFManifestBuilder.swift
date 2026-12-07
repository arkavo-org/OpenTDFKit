import Foundation

/// Builder for the manifest of a new TDF, with less boilerplate.
///
/// For writing only: it holds the policy to the writer rules of
/// `TDFPolicy(json:)`, which a TDF made by another writer may not meet. To
/// change a manifest you have read, copy it and set its fields instead.
public struct TDFManifestBuilder {
    public init() {}

    /// Build a standard TDF manifest with common defaults.
    /// - Parameter policy: Base64 of the policy JSON, held to the same rules as
    ///   `TDFPolicy(json:)`, including a lowercase hyphenated UUID `uuid`.
    /// - Throws: `TDFPolicyError` for a policy `TDFPolicy(json:)` refuses
    ///   (`.invalidJSON` when `policy` is not base64).
    public func buildStandardManifest(
        wrappedKey: String,
        kasURL: URL,
        policy: String,
        iv: String,
        mimeType: String = "application/octet-stream",
        policyBinding: TDFPolicyBinding,
        integrityInformation: TDFIntegrityInformation? = nil,
        algorithm: String = "AES-256-GCM",
    ) throws -> TDFManifest {
        try Self.validatePolicy(policy)
        let keyAccessObject = TDFKeyAccessObject(
            type: .wrapped,
            url: kasURL.absoluteString,
            protocolValue: .kas,
            wrappedKey: wrappedKey,
            policyBinding: policyBinding,
            encryptedMetadata: nil,
            kid: nil,
            sid: nil,
            schemaVersion: "1.0",
            ephemeralPublicKey: nil,
        )

        let method = TDFMethodDescriptor(
            algorithm: algorithm,
            iv: iv,
            isStreamable: true,
        )

        let encryptionInformation = TDFEncryptionInformation(
            type: .split,
            keyAccess: [keyAccessObject],
            method: method,
            integrityInformation: integrityInformation,
            policy: policy,
        )

        let payloadDescriptor = TDFPayloadDescriptor(
            type: .reference,
            url: TDFArchiveEntryNames.payload,
            protocolValue: .zip,
            isEncrypted: true,
            mimeType: mimeType,
        )

        return TDFManifest(
            schemaVersion: TDFEncryptionConfiguration.specVersion,
            payload: payloadDescriptor,
            encryptionInformation: encryptionInformation,
            assertions: nil,
        )
    }

    /// Build a manifest with multiple KAS objects (split key scenario).
    /// - Parameter policy: Base64 of the policy JSON, held to the same rules as
    ///   `TDFPolicy(json:)`, including a lowercase hyphenated UUID `uuid`.
    /// - Throws: `TDFPolicyError` for a policy `TDFPolicy(json:)` refuses
    ///   (`.invalidJSON` when `policy` is not base64).
    public func buildMultiKASManifest(
        keyAccessObjects: [TDFKeyAccessObject],
        policy: String,
        iv: String,
        mimeType: String = "application/octet-stream",
        integrityInformation: TDFIntegrityInformation? = nil,
        algorithm: String = "AES-256-GCM",
    ) throws -> TDFManifest {
        try Self.validatePolicy(policy)
        let method = TDFMethodDescriptor(
            algorithm: algorithm,
            iv: iv,
            isStreamable: true,
        )

        let encryptionInformation = TDFEncryptionInformation(
            type: .split,
            keyAccess: keyAccessObjects,
            method: method,
            integrityInformation: integrityInformation,
            policy: policy,
        )

        let payloadDescriptor = TDFPayloadDescriptor(
            type: .reference,
            url: TDFArchiveEntryNames.payload,
            protocolValue: .zip,
            isEncrypted: true,
            mimeType: mimeType,
        )

        return TDFManifest(
            schemaVersion: TDFEncryptionConfiguration.specVersion,
            payload: payloadDescriptor,
            encryptionInformation: encryptionInformation,
            assertions: nil,
        )
    }

    /// The writer's rules for a policy given as base64 text.
    private static func validatePolicy(_ policyBase64: String) throws {
        guard let json = Data(base64Encoded: policyBase64) else {
            throw TDFPolicyError.invalidJSON
        }
        _ = try TDFPolicy(json: json)
    }
}
