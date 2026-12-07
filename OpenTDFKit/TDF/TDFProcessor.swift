import CryptoKit
import Foundation

public struct TDFKasInfo: Sendable {
    /// The kind of key the KAS holds, which decides how the DEK is wrapped. New
    /// TDFs use ML-KEM-1024 unless the caller names a classical kind, for a KAS
    /// with no ML-KEM key.
    public enum KeyType: Sendable, Equatable {
        /// RSA (2048 bits or more): a `wrapped` key access object, RSA-OAEP.
        case rsa
        /// EC P-256: an `ec-wrapped` key access object in the go SDK /
        /// opentdf-platform scheme. Needs a `kid` and AES-256.
        case ecP256
        /// ML-KEM-1024 (`mlkem:1024`, CNSA 2.0): an `mlkem-wrapped` key access
        /// object. Needs a `kid` and AES-256.
        case mlkem1024
    }

    public let url: URL
    /// The KAS public key, PEM SubjectPublicKeyInfo, of the kind `keyType` names.
    public let publicKeyPEM: String
    public let kid: String?
    public let schemaVersion: String?
    public let keyType: KeyType

    public init(
        url: URL,
        publicKeyPEM: String,
        kid: String? = nil,
        schemaVersion: String? = nil,
        keyType: KeyType = .mlkem1024,
    ) {
        self.url = url
        self.publicKeyPEM = publicKeyPEM
        self.kid = kid
        self.schemaVersion = schemaVersion
        self.keyType = keyType
    }
}

/// A policy to write into a TDF. The JSON bytes are kept exactly as given:
/// they are what the policy binding covers.
public struct TDFPolicy: Sendable {
    public let json: Data
    /// The policy's `uuid`, which `init(json:)` requires in lowercase.
    public let policyID: TDFPolicyID

    /// - Throws: `TDFPolicyError.invalidJSON` when `json` is not a JSON object,
    ///   repeats a member name in any object, or spells `uuid` in another case
    ///   as well, `.missingUUID` when it has no
    ///   `uuid`, `.invalidUUID` when `uuid` is not a string holding a lowercase
    ///   hyphenated 8-4-4-4-12 UUID (an uppercase one is refused, not
    ///   lowercased, since that would change the bytes), `.missingBody` or
    ///   `.emptyPolicy`.
    public init(json: Data) throws {
        policyID = try Self.validate(json)
        self.json = json
    }

    public var base64String: String {
        json.base64EncodedString()
    }

    private static func validate(_ policyJSON: Data) throws -> TDFPolicyID {
        let uuid = try TDFPolicyID.uuidMember(of: policyJSON)
        guard TDFPolicyID.isCanonical(uuid), let policyID = TDFPolicyID(uuid) else {
            throw TDFPolicyError.invalidUUID
        }
        guard let policyObject = try? JSONSerialization.jsonObject(with: policyJSON) as? [String: Any],
              let body = policyObject["body"] as? [String: Any]
        else {
            throw TDFPolicyError.missingBody
        }

        if body["dataAttributes"] == nil, body["dissem"] == nil {
            throw TDFPolicyError.emptyPolicy
        }
        return policyID
    }
}

public enum TDFPolicyError: Error, CustomStringConvertible, Equatable {
    case invalidJSON
    case missingUUID
    /// `uuid` is not a string holding a hyphenated 8-4-4-4-12 UUID, or, when
    /// writing, is not in lowercase.
    case invalidUUID
    case missingBody
    case emptyPolicy

    public var description: String {
        switch self {
        case .invalidJSON:
            "Policy must be a JSON object with no repeated member names and no other spelling of 'uuid'"
        case .missingUUID:
            "Policy must contain 'uuid' field"
        case .invalidUUID:
            "Policy 'uuid' must be a hyphenated UUID (8-4-4-4-12 hex digits), written in lowercase"
        case .missingBody:
            "Policy must contain 'body' field"
        case .emptyPolicy:
            "Policy body must contain 'dataAttributes' or 'dissem' fields"
        }
    }
}

public struct TDFEncryptionConfiguration: Sendable {
    /// The only TDF spec version OpenTDFKit writes (manifest `schemaVersion`).
    public static let specVersion = "4.3.0"

    public let kas: TDFKasInfo
    public let policy: TDFPolicy
    public let mimeType: String?
    public let keySize: TDFKeySize

    /// Always `TDFEncryptionConfiguration.specVersion`.
    public var tdfSpecVersion: String {
        Self.specVersion
    }

    public init(kas: TDFKasInfo, policy: TDFPolicy, mimeType: String? = nil, keySize: TDFKeySize = .bits256) {
        self.kas = kas
        self.policy = policy
        self.mimeType = mimeType
        self.keySize = keySize
    }
}

public struct TDFEncryptor {
    public init() {}

    public func encryptFile(
        inputURL: URL,
        outputURL: URL,
        configuration: TDFEncryptionConfiguration,
        chunkSize: Int = StreamingTDFCrypto.defaultChunkSize,
    ) throws -> TDFEncryptionResult {
        try validate(configuration)
        guard chunkSize > 0, Int64(chunkSize) <= Int64.max - 28 else {
            throw StreamingCryptoError.invalidChunkSize
        }
        let symmetricKey = try TDFCrypto.generateSymmetricKey(size: configuration.keySize)
        let payloadData: Data
        let streamingResult: StreamingTDFCrypto.StreamingEncryptionResult

        do {
            let inputHandle = try FileHandle(forReadingFrom: inputURL)
            defer { try? inputHandle.close() }

            (payloadData, streamingResult) = try StreamingTDFCrypto.encryptPayloadStreamingToMemory(
                inputHandle: inputHandle,
                symmetricKey: symmetricKey,
                chunkSize: chunkSize,
            )
        }

        let segments = streamingResult.segments.map { seg in
            TDFSegment(
                hash: seg.hash,
                segmentSize: seg.plaintextSize,
                encryptedSegmentSize: seg.encryptedSize,
            )
        }
        let rawSegmentSigs = segments.compactMap { Data(base64Encoded: $0.hash) }
        let result = try makeResult(
            payloadData: payloadData,
            segments: segments,
            rawSegmentSignatures: rawSegmentSigs,
            segmentSizeDefault: Int64(chunkSize),
            symmetricKey: symmetricKey,
            configuration: configuration,
            iv: streamingResult.iv,
            tag: streamingResult.tag,
        )

        try TDFArchiveWriter(compressionMethod: result.container.compression)
            .buildArchiveToFile(manifest: result.container.manifest, payload: result.container.payload, outputURL: outputURL)

        return result
    }

    public func encryptFileMultiSegment(
        inputURL: URL,
        outputURL: URL,
        configuration: TDFEncryptionConfiguration,
        segmentSizes: [Int],
    ) throws -> TDFEncryptionResult {
        try validate(configuration)
        guard !segmentSizes.isEmpty else {
            throw StreamingCryptoError.invalidSegmentSize
        }
        let defaultSegmentSize = segmentSizes.first ?? StreamingTDFCrypto.defaultChunkSize
        guard defaultSegmentSize > 0, Int64(defaultSegmentSize) <= Int64.max - 28 else {
            throw StreamingCryptoError.invalidSegmentSize
        }

        let symmetricKey = try TDFCrypto.generateSymmetricKey(size: configuration.keySize)
        let payloadData: Data
        let streamingResult: StreamingTDFCrypto.StreamingEncryptionResult

        do {
            let inputHandle = try FileHandle(forReadingFrom: inputURL)
            defer { try? inputHandle.close() }

            (payloadData, streamingResult) = try StreamingTDFCrypto.encryptPayloadStreamingMultiSegmentToMemory(
                inputHandle: inputHandle,
                symmetricKey: symmetricKey,
                segmentSizes: segmentSizes,
            )
        }

        let segments = streamingResult.segments.map { seg in
            TDFSegment(
                hash: seg.hash,
                segmentSize: seg.plaintextSize,
                encryptedSegmentSize: seg.encryptedSize,
            )
        }
        let rawSegmentSigs = segments.compactMap { Data(base64Encoded: $0.hash) }
        let result = try makeResult(
            payloadData: payloadData,
            segments: segments,
            rawSegmentSignatures: rawSegmentSigs,
            segmentSizeDefault: Int64(defaultSegmentSize),
            symmetricKey: symmetricKey,
            configuration: configuration,
            iv: streamingResult.iv,
            tag: streamingResult.tag,
        )

        try TDFArchiveWriter(compressionMethod: result.container.compression)
            .buildArchiveToFile(manifest: result.container.manifest, payload: result.container.payload, outputURL: outputURL)

        return result
    }

    /// Encrypts `inputURL` directly to a TDF archive at `outputURL` using bounded O(segmentSize)
    /// memory without holding the full encrypted payload in RAM.
    ///
    /// To decrypt archives whose encrypted payload exceeds `TDFArchiveReader.defaultPayloadMaxSize`
    /// (512 MiB), pass an explicit `maxPayloadSize` (or `nil`) to `TDFDecryptor.decryptFile`.
    public func encryptFileStreaming(
        inputURL: URL,
        outputURL: URL,
        configuration: TDFEncryptionConfiguration,
        segmentSize: Int = StreamingTDFCrypto.defaultChunkSize,
    ) throws -> TDFStreamingFileEncryptionResult {
        try validate(configuration)
        guard segmentSize > 0, Int64(segmentSize) <= Int64.max - 28 else {
            throw StreamingCryptoError.invalidSegmentSize
        }

        let symmetricKey = try TDFCrypto.generateSymmetricKey(size: configuration.keySize)
        let tempPayloadURL = outputURL.deletingLastPathComponent()
            .appendingPathComponent(".\(outputURL.lastPathComponent).\(UUID().uuidString).payload.tmp")
        let fd = open(tempPayloadURL.path, O_CREAT | O_EXCL | O_WRONLY, 0o600)
        guard fd >= 0 else {
            throw TDFArchiveError.creationFailed
        }
        let tempHandle = FileHandle(fileDescriptor: fd, closeOnDealloc: false)
        var tempHandleClosed = false
        defer {
            if !tempHandleClosed {
                try? tempHandle.close()
            }
            try? FileManager.default.removeItem(at: tempPayloadURL)
        }

        let inputHandle = try FileHandle(forReadingFrom: inputURL)
        defer { try? inputHandle.close() }

        let inputSize = try inputHandle.seekToEnd()
        try inputHandle.seek(toOffset: 0)

        let segments: [TDFSegment]
        let rawSegmentSigs: [Data]
        let firstIV: Data
        let lastTag: Data

        if inputSize == 0 {
            // Emit one authenticated empty segment so zero-byte files round-trip identically
            // to `encryptFile` and in-memory segmented encryption.
            let (iv, ciphertext, tag) = try TDFCrypto.encryptPayload(plaintext: Data(), symmetricKey: symmetricKey)
            var emptySegmentPayload = Data(capacity: iv.count + ciphertext.count + tag.count)
            emptySegmentPayload.append(iv)
            emptySegmentPayload.append(ciphertext)
            emptySegmentPayload.append(tag)
            try tempHandle.write(contentsOf: emptySegmentPayload)
            try tempHandle.synchronize()
            firstIV = iv
            lastTag = tag
            rawSegmentSigs = [tag]
            segments = [
                TDFSegment(
                    hash: tag.base64EncodedString(),
                    segmentSize: 0,
                    encryptedSegmentSize: Int64(emptySegmentPayload.count),
                ),
            ]
        } else {
            let streamingResult = try StreamingTDFCrypto.encryptPayloadStreamingMultiSegment(
                inputHandle: inputHandle,
                outputHandle: tempHandle,
                symmetricKey: symmetricKey,
                segmentSizes: [segmentSize],
            )
            firstIV = streamingResult.iv
            lastTag = streamingResult.tag
            segments = streamingResult.segments.map { seg in
                TDFSegment(
                    hash: seg.hash,
                    segmentSize: seg.plaintextSize,
                    encryptedSegmentSize: seg.encryptedSize,
                )
            }
            rawSegmentSigs = segments.compactMap { Data(base64Encoded: $0.hash) }
        }

        try tempHandle.close()
        tempHandleClosed = true

        let manifest = try makeManifest(
            segments: segments,
            rawSegmentSignatures: rawSegmentSigs,
            segmentSizeDefault: Int64(segmentSize),
            symmetricKey: symmetricKey,
            configuration: configuration,
            iv: firstIV,
        )

        try TDFArchiveWriter(compressionMethod: .none)
            .buildArchiveToFile(manifest: manifest, payloadURL: tempPayloadURL, outputURL: outputURL)

        return TDFStreamingFileEncryptionResult(
            manifest: manifest,
            symmetricKey: symmetricKey,
            iv: firstIV,
            tag: lastTag,
        )
    }

    public func encrypt(plaintext: Data, configuration: TDFEncryptionConfiguration) throws -> TDFEncryptionResult {
        try validate(configuration)
        let symmetricKey = try TDFCrypto.generateSymmetricKey(size: configuration.keySize)
        let (iv, ciphertext, tag) = try TDFCrypto.encryptPayload(plaintext: plaintext, symmetricKey: symmetricKey)

        var payloadData = Data(capacity: iv.count + ciphertext.count + tag.count)
        payloadData.append(iv)
        payloadData.append(ciphertext)
        payloadData.append(tag)

        let segmentSignature = try TDFCrypto.segmentSignatureGMAC(encryptedSegment: payloadData)
        let segment = TDFSegment(
            hash: segmentSignature.base64EncodedString(),
            segmentSize: Int64(plaintext.count),
            encryptedSegmentSize: Int64(payloadData.count),
        )

        return try makeResult(
            payloadData: payloadData,
            segments: [segment],
            rawSegmentSignatures: [segmentSignature],
            segmentSizeDefault: 2_097_152,
            symmetricKey: symmetricKey,
            configuration: configuration,
            iv: iv,
            tag: tag,
        )
    }

    /// Encrypt in memory into `segmentSize`-byte segments (the last may be shorter),
    /// each sealed with its own AES-GCM nonce and recorded in the manifest with its
    /// GMAC. This is the layout other OpenTDF SDKs produce by default (2 MiB segments).
    /// - Parameters:
    ///   - plaintext: Data to protect.
    ///   - configuration: KAS, policy and format settings.
    ///   - segmentSize: Plaintext bytes per segment; must be positive.
    /// - Returns: The container plus the generated DEK, first segment IV and last segment tag.
    public func encrypt(
        plaintext: Data,
        configuration: TDFEncryptionConfiguration,
        segmentSize: Int,
    ) throws -> TDFEncryptionResult {
        try validate(configuration)
        guard segmentSize > 0, Int64(segmentSize) <= Int64.max - 28 else {
            throw StreamingCryptoError.invalidSegmentSize
        }

        let symmetricKey = try TDFCrypto.generateSymmetricKey(size: configuration.keySize)
        // Overflow-safe ceiling division for any segmentSize > 0
        let segmentCount = plaintext.isEmpty ? 1 : ((plaintext.count - 1) / segmentSize) + 1

        var payloadData = Data()
        let (overhead, mulOverflow) = segmentCount.multipliedReportingOverflow(by: 28)
        if !mulOverflow {
            let (totalCap, addOverflow) = plaintext.count.addingReportingOverflow(overhead)
            if !addOverflow {
                payloadData.reserveCapacity(totalCap)
            }
        }
        var segments: [TDFSegment] = []
        segments.reserveCapacity(segmentCount)
        var tags: [Data] = []
        tags.reserveCapacity(segmentCount)
        var firstIV = Data()

        var offset = plaintext.startIndex
        repeat {
            let remaining = plaintext.endIndex - offset
            let end = offset + min(remaining, segmentSize)
            let nonce = AES.GCM.Nonce()
            let sealed = try AES.GCM.seal(plaintext[offset ..< end], using: symmetricKey, nonce: nonce)
            let segmentStart = payloadData.count
            payloadData.append(contentsOf: nonce)
            payloadData.append(sealed.ciphertext)
            payloadData.append(sealed.tag)

            if firstIV.isEmpty {
                firstIV = Data(nonce)
            }
            tags.append(sealed.tag)
            segments.append(TDFSegment(
                hash: sealed.tag.base64EncodedString(),
                segmentSize: Int64(end - offset),
                encryptedSegmentSize: Int64(payloadData.count - segmentStart),
            ))
            offset = end
        } while offset < plaintext.endIndex

        return try makeResult(
            payloadData: payloadData,
            segments: segments,
            rawSegmentSignatures: tags,
            segmentSizeDefault: Int64(segmentSize),
            symmetricKey: symmetricKey,
            configuration: configuration,
            iv: firstIV,
            tag: tags[tags.count - 1],
        )
    }

    /// Refuses a configuration no KAS could rewrap, before the input is read or
    /// anything is written: the KAS public key must load as its declared
    /// `keyType` (a `TDFCryptoError` otherwise), and an `.ecP256` or `.mlkem1024`
    /// KAS needs a `kid` (the platform finds these keys by `kid` alone) and
    /// AES-256 (the go SDK only reconstructs a 32-byte key, and `TDFKAS.rewrap`
    /// only accepts 32-byte shares).
    private func validate(_ configuration: TDFEncryptionConfiguration) throws {
        let kas = configuration.kas
        switch kas.keyType {
        case .rsa:
            _ = try TDFCrypto.loadRSAPublicKey(fromPEM: kas.publicKeyPEM)
        case .ecP256:
            _ = try TDFCrypto.loadECPublicKeyP256(fromPEM: kas.publicKeyPEM)
            guard let kid = kas.kid, !kid.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
                throw TDFEncryptError.ecKasRequiresKeyID
            }
            guard configuration.keySize == .bits256 else {
                throw TDFEncryptError.ecKasRequiresAES256
            }
        case .mlkem1024:
            _ = try TDFCrypto.loadMLKEM1024PublicKey(fromPEM: kas.publicKeyPEM)
            try TDFEncryptError.requireMLKEMKeyID(kas.kid)
            guard configuration.keySize == .bits256 else {
                throw TDFEncryptError.mlkemKasRequiresAES256
            }
        }
    }

    /// Wraps the DEK to the KAS and binds the policy (spec form) into one key
    /// access object: `wrapped` (RSA-OAEP), `ec-wrapped` (the go SDK scheme, PEM
    /// ephemeral key) or `mlkem-wrapped` by `kas.keyType`.
    private func makeKeyAccessObject(
        kas: TDFKasInfo,
        policy: TDFPolicy,
        symmetricKey: SymmetricKey,
    ) throws -> TDFKeyAccessObject {
        let policyBinding = TDFCrypto.policyBinding(policy: policy.json, symmetricKey: symmetricKey)
        let type: TDFKeyAccessObject.AccessType
        let wrappedKey: String
        let ephemeralPublicKey: String?
        switch kas.keyType {
        case .rsa:
            type = .wrapped
            wrappedKey = try TDFCrypto.wrapSymmetricKeyWithRSA(publicKeyPEM: kas.publicKeyPEM, symmetricKey: symmetricKey)
            ephemeralPublicKey = nil
        case .ecP256:
            let wrapped = try TDFCrypto.wrapSymmetricKeyWithECForKAS(publicKeyPEM: kas.publicKeyPEM, symmetricKey: symmetricKey)
            type = .ecWrapped
            wrappedKey = wrapped.wrappedKey
            ephemeralPublicKey = wrapped.ephemeralPublicKeyPEM
        case .mlkem1024:
            type = .mlkemWrapped
            wrappedKey = try TDFCrypto.wrapSymmetricKeyWithMLKEM1024(
                publicKey: TDFCrypto.loadMLKEM1024PublicKey(fromPEM: kas.publicKeyPEM),
                symmetricKey: symmetricKey,
            ).base64EncodedString()
            ephemeralPublicKey = nil
        }
        return TDFKeyAccessObject(
            type: type,
            url: kas.url.absoluteString,
            protocolValue: .kas,
            wrappedKey: wrappedKey,
            policyBinding: policyBinding,
            encryptedMetadata: nil,
            kid: kas.kid,
            sid: nil,
            schemaVersion: kas.schemaVersion ?? "1.0",
            ephemeralPublicKey: ephemeralPublicKey,
        )
    }

    /// Wrap the DEK, bind the policy and assemble the manifest.
    private func makeManifest(
        segments: [TDFSegment],
        rawSegmentSignatures: [Data],
        segmentSizeDefault: Int64,
        symmetricKey: SymmetricKey,
        configuration: TDFEncryptionConfiguration,
        iv: Data,
    ) throws -> TDFManifest {
        let kasObject = try makeKeyAccessObject(kas: configuration.kas, policy: configuration.policy, symmetricKey: symmetricKey)

        let rootSignature = TDFCrypto.rootSignatureBase64(
            rawSegmentSignatures: rawSegmentSignatures,
            symmetricKey: symmetricKey,
        )

        // Spec method.md: `iv` is required; record the first segment's nonce
        // (each segment carries its own nonce inline, which is what readers use).
        let method = TDFMethodDescriptor(
            algorithm: configuration.keySize.algorithm,
            iv: iv.base64EncodedString(),
            isStreamable: true,
        )

        let encryptedDefault: Int64? = segmentSizeDefault <= Int64.max - 28 ? segmentSizeDefault + 28 : nil
        let integrity = TDFIntegrityInformation(
            rootSignature: TDFRootSignature(alg: "HS256", sig: rootSignature),
            segmentHashAlg: "GMAC",
            segmentSizeDefault: segmentSizeDefault,
            encryptedSegmentSizeDefault: encryptedDefault,
            segments: segments,
        )

        let encryptionInformation = TDFEncryptionInformation(
            type: .split,
            keyAccess: [kasObject],
            method: method,
            integrityInformation: integrity,
            policy: configuration.policy.base64String,
        )

        let payloadDescriptor = TDFPayloadDescriptor(
            type: .reference,
            url: TDFArchiveEntryNames.payload,
            protocolValue: .zip,
            isEncrypted: true,
            mimeType: configuration.mimeType,
        )

        return TDFManifest(
            schemaVersion: configuration.tdfSpecVersion,
            payload: payloadDescriptor,
            encryptionInformation: encryptionInformation,
            assertions: nil,
        )
    }

    /// Wrap the DEK, bind the policy and assemble the manifest around an encrypted payload.
    private func makeResult(
        payloadData: Data,
        segments: [TDFSegment],
        rawSegmentSignatures: [Data],
        segmentSizeDefault: Int64,
        symmetricKey: SymmetricKey,
        configuration: TDFEncryptionConfiguration,
        iv: Data,
        tag: Data,
    ) throws -> TDFEncryptionResult {
        let manifest = try makeManifest(
            segments: segments,
            rawSegmentSignatures: rawSegmentSignatures,
            segmentSizeDefault: segmentSizeDefault,
            symmetricKey: symmetricKey,
            configuration: configuration,
            iv: iv,
        )

        let container = TDFContainer(
            manifest: manifest,
            payload: payloadData,
        )

        return TDFEncryptionResult(container: container, symmetricKey: symmetricKey, iv: iv, tag: tag)
    }
}

public struct TDFEncryptionResult: Sendable {
    public let container: TDFContainer
    public let symmetricKey: SymmetricKey
    public let iv: Data
    public let tag: Data

    public init(container: TDFContainer, symmetricKey: SymmetricKey, iv: Data, tag: Data) {
        self.container = container
        self.symmetricKey = symmetricKey
        self.iv = iv
        self.tag = tag
    }
}

/// Result of `TDFEncryptor.encryptFileStreaming`: returns the manifest and key material
/// without holding the encrypted payload in memory.
public struct TDFStreamingFileEncryptionResult: Sendable {
    public let manifest: TDFManifest
    public let symmetricKey: SymmetricKey
    public let iv: Data
    public let tag: Data

    public init(manifest: TDFManifest, symmetricKey: SymmetricKey, iv: Data, tag: Data) {
        self.manifest = manifest
        self.symmetricKey = symmetricKey
        self.iv = iv
        self.tag = tag
    }
}

public struct TDFDecryptor {
    public init() {}

    /// Streams a TDF archive from `inputURL` to `outputURL`, authenticating every segment and
    /// the root signature before atomically publishing `outputURL` (peak memory is O(largest
    /// segment)). Staging uses a private (`0600`) temporary file in `outputURL`'s parent
    /// directory, which must be writable; existing directories at `outputURL` are rejected.
    /// - Parameter maxPayloadSize: Upper bound on extracted encrypted payload bytes; defaults to
    ///   `TDFArchiveReader.defaultPayloadMaxSize` (512 MiB) to guard against zip bombs. Pass a
    ///   higher value or `nil` when decrypting trusted archives over 512 MiB.
    public func decryptFile(
        inputURL: URL,
        outputURL: URL,
        symmetricKey: SymmetricKey,
        chunkSize: Int = StreamingTDFCrypto.defaultChunkSize,
        maxPayloadSize: Int? = TDFArchiveReader.defaultPayloadMaxSize,
    ) throws {
        try decryptFileStreaming(
            inputURL: inputURL,
            outputURL: outputURL,
            chunkSize: chunkSize,
            maxPayloadSize: maxPayloadSize,
            resolveKey: { _ in (symmetricKey, false) },
        )
    }

    public func decryptFile(
        inputURL: URL,
        outputURL: URL,
        privateKeyPEM: String,
        chunkSize: Int = StreamingTDFCrypto.defaultChunkSize,
        maxPayloadSize: Int? = TDFArchiveReader.defaultPayloadMaxSize,
    ) throws {
        try decryptFileStreaming(
            inputURL: inputURL,
            outputURL: outputURL,
            chunkSize: chunkSize,
            maxPayloadSize: maxPayloadSize,
            resolveKey: { encryptionInfo in
                let dek = try unwrapDEK(encryptionInformation: encryptionInfo, privateKeyPEM: privateKeyPEM)
                return (dek, true)
            },
        )
    }

    public func decryptFileMultiSegment(
        inputURL: URL,
        outputURL: URL,
        symmetricKey: SymmetricKey,
        chunkSize: Int = StreamingTDFCrypto.defaultChunkSize,
        maxPayloadSize: Int? = TDFArchiveReader.defaultPayloadMaxSize,
    ) throws {
        try decryptFile(
            inputURL: inputURL,
            outputURL: outputURL,
            symmetricKey: symmetricKey,
            chunkSize: chunkSize,
            maxPayloadSize: maxPayloadSize,
        )
    }

    private func decryptFileStreaming(
        inputURL: URL,
        outputURL: URL,
        chunkSize: Int,
        maxPayloadSize: Int?,
        resolveKey: (TDFEncryptionInformation) throws -> (SymmetricKey, Bool),
    ) throws {
        guard chunkSize > 0 else {
            throw StreamingCryptoError.invalidChunkSize
        }
        if let maxPayloadSize, maxPayloadSize < 0 {
            throw TDFArchiveError.payloadTooLarge
        }
        let reader = try TDFArchiveReader(url: inputURL)
        let manifest = try reader.manifest()
        let encryptionInfo = manifest.encryptionInformation
        try Self.checkPolicyID(encryptionInfo)

        let (symmetricKey, policyBindingAlreadyVerified) = try resolveKey(encryptionInfo)

        let expectedBits = try Self.expectedKeyBitCount(for: encryptionInfo.method.algorithm)
        guard symmetricKey.bitCount == expectedBits else {
            throw TDFDecryptError.keySizeMismatch(expected: expectedBits, actual: symmetricKey.bitCount)
        }
        guard let integrity = encryptionInfo.integrityInformation, !integrity.segments.isEmpty else {
            throw TDFDecryptError.missingIntegrityInformation
        }
        let rootAlgorithm = integrity.rootSignature.alg
        guard rootAlgorithm.isEmpty || rootAlgorithm.uppercased() == "HS256" else {
            throw TDFDecryptError.unsupportedIntegrityAlgorithm(integrity.rootSignature.alg)
        }
        let segAlg = integrity.segmentHashAlg.uppercased()
        guard segAlg == "GMAC" || segAlg == "HS256" else {
            throw TDFDecryptError.unsupportedIntegrityAlgorithm(integrity.segmentHashAlg)
        }
        if !policyBindingAlreadyVerified {
            let keyAccess = encryptionInfo.keyAccess
            let distinctSplits = Set(keyAccess.map { $0.sid ?? "" })
            guard !keyAccess.isEmpty, distinctSplits.count == 1 else {
                throw TDFDecryptError.policyBindingFailed
            }
            let bindingValid = keyAccess.contains { kao in
                TDFCrypto.verifyPolicyBinding(
                    kao.policyBinding,
                    policyBase64: encryptionInfo.policy,
                    symmetricKey: symmetricKey,
                )
            }
            guard bindingValid else {
                throw TDFDecryptError.policyBindingFailed
            }
        }

        // Compute an exact upper bound from the manifest when every segment declares an
        // encrypted size (or default for non-last segments), using overflow-checked arithmetic.
        // This allows streaming payloads larger than `TDFArchiveReader.defaultPayloadMaxSize`
        // (512 MiB) while still stopping zip-bomb extraction past the manifest's declared total.
        let manifestDeclaredSize = try Self.declaredPayloadSize(for: integrity)
        let extractionCap: Int?
        switch (maxPayloadSize, manifestDeclaredSize) {
        case let (callerCap?, manifestSize?):
            guard manifestSize <= callerCap else {
                throw TDFArchiveError.payloadTooLarge
            }
            extractionCap = manifestSize
        case let (callerCap?, nil):
            extractionCap = callerCap
        case let (nil, manifestSize?):
            extractionCap = manifestSize
        case (nil, nil):
            extractionCap = nil
        }

        var isDir: ObjCBool = false
        if FileManager.default.fileExists(atPath: outputURL.path, isDirectory: &isDir), isDir.boolValue {
            throw CocoaError(.fileWriteUnknown)
        }

        // Stream encrypted payload out of ZIP into a private temp file, then decrypt in a single pass.
        let tempEncryptedURL = outputURL.deletingLastPathComponent()
            .appendingPathComponent(".\(outputURL.lastPathComponent).\(UUID().uuidString).enc.tmp")
        let fd = open(tempEncryptedURL.path, O_CREAT | O_EXCL | O_RDWR, 0o600)
        guard fd >= 0 else {
            throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EACCES)
        }
        let tempHandle = FileHandle(fileDescriptor: fd, closeOnDealloc: false)
        defer {
            try? tempHandle.close()
            try? FileManager.default.removeItem(at: tempEncryptedURL)
        }

        try reader.writePayload(to: tempHandle, maxSize: extractionCap)
        let payloadSize = try tempHandle.seekToEnd()
        try tempHandle.seek(toOffset: 0)

        var streamingSegments: [StreamingTDFCrypto.EncryptedSegment] = []
        streamingSegments.reserveCapacity(integrity.segments.count)
        var offset: UInt64 = 0
        for (index, segment) in integrity.segments.enumerated() {
            let remaining = payloadSize - offset
            let isLast = index == integrity.segments.count - 1
            guard let encryptedSize = segment.encryptedSegmentSize
                ?? (isLast ? Int64(exactly: remaining) : integrity.encryptedSegmentSizeDefault),
                encryptedSize >= 28,
                UInt64(encryptedSize) <= remaining
            else {
                throw TDFDecryptError.malformedPayload
            }
            streamingSegments.append(StreamingTDFCrypto.EncryptedSegment(
                segmentIndex: index,
                plaintextSize: segment.segmentSize,
                encryptedSize: encryptedSize,
                hash: segment.hash,
            ))
            offset += UInt64(encryptedSize)
        }
        guard offset == payloadSize else {
            throw TDFDecryptError.malformedPayload
        }

        do {
            try StreamingTDFCrypto.decryptPayloadStreamingMultiSegment(
                inputHandle: tempHandle,
                outputURL: outputURL,
                segments: streamingSegments,
                symmetricKey: symmetricKey,
                chunkSize: chunkSize,
                rootSignature: integrity.rootSignature.sig,
                segmentHashAlg: integrity.segmentHashAlg,
            )
        } catch StreamingCryptoError.integrityCheckFailed {
            throw TDFDecryptError.integrityCheckFailed
        } catch StreamingCryptoError.malformedSegment, StreamingCryptoError.segmentReadFailed {
            throw TDFDecryptError.malformedPayload
        }
    }

    /// Sums the manifest's declared encrypted segment sizes with overflow checking.
    /// Returns `nil` only when the final segment omits `encryptedSegmentSize` (whose size
    /// defaults to the remaining payload bytes).
    private static func declaredPayloadSize(for integrity: TDFIntegrityInformation) throws -> Int? {
        var total: Int64 = 0
        for (index, segment) in integrity.segments.enumerated() {
            let isLast = index == integrity.segments.count - 1
            let resolvedSize = segment.encryptedSegmentSize ?? (isLast ? nil : integrity.encryptedSegmentSizeDefault)
            guard let segmentSize = resolvedSize else {
                if isLast {
                    return nil
                }
                throw TDFDecryptError.malformedPayload
            }
            guard segmentSize >= 28 else {
                throw TDFDecryptError.malformedPayload
            }
            let (nextTotal, overflow) = total.addingReportingOverflow(segmentSize)
            guard !overflow else {
                throw TDFDecryptError.malformedPayload
            }
            total = nextTotal
        }
        guard let exact = Int(exactly: total) else {
            throw TDFDecryptError.malformedPayload
        }
        return exact
    }

    public func decrypt(container: TDFContainer, privateKeyPEM: String) throws -> Data {
        try Self.checkPolicyID(container.manifest.encryptionInformation)
        let symmetricKey = try unwrapDEK(
            encryptionInformation: container.manifest.encryptionInformation,
            privateKeyPEM: privateKeyPEM,
        )
        return try decryptEncryptionInfo(
            container.manifest.encryptionInformation,
            payload: container.payload,
            symmetricKey: symmetricKey,
            policyBindingAlreadyVerified: true,
        )
    }

    /// Decrypts a Standard TDF (single- or multi-split) using unwrapped per-split key shares.
    /// Verifies each split's `policyBinding` against its matching key access object(s) in the
    /// manifest, requires every manifest split to be satisfied, XOR-combines the verified shares
    /// into the DEK, and verifies payload integrity before returning plaintext.
    public func decrypt(container: TDFContainer, keyShares: [TDFKeyShare]) throws -> Data {
        let encryptionInfo = container.manifest.encryptionInformation
        try Self.checkPolicyID(encryptionInfo)
        let keyAccess = encryptionInfo.keyAccess
        guard !keyAccess.isEmpty else {
            throw TDFDecryptError.policyBindingFailed
        }

        let policyBase64 = encryptionInfo.policy
        var kaBySplit: [String: [TDFKeyAccessObject]] = [:]
        var splitOrder: [String] = []
        for kao in keyAccess {
            let sid = kao.sid ?? ""
            if kaBySplit[sid] == nil {
                splitOrder.append(sid)
            }
            kaBySplit[sid, default: []].append(kao)
        }

        var verifiedShares: [String: Data] = [:]
        defer {
            for sid in verifiedShares.keys {
                verifiedShares[sid]?.secureZero()
            }
        }

        for share in keyShares {
            let sid = share.sid ?? ""
            guard verifiedShares[sid] == nil, let candidates = kaBySplit[sid] else {
                continue
            }
            let bindingValid = candidates.contains { kao in
                TDFCrypto.verifyPolicyBinding(
                    kao.policyBinding,
                    policyBase64: policyBase64,
                    symmetricKey: share.key,
                )
            }
            // Skip a bad replica share so another valid replica for the same split can still succeed.
            guard bindingValid else {
                continue
            }
            verifiedShares[sid] = TDFCrypto.data(from: share.key)
        }

        guard verifiedShares.count == splitOrder.count else {
            throw TDFDecryptError.policyBindingFailed
        }

        var dek = try Self.combineKeyShares(splitOrder.map { sid in
            (sid: sid, unwrap: {
                guard let share = verifiedShares[sid] else {
                    throw TDFDecryptError.missingKeyAccess
                }
                return share
            })
        })
        defer { dek.secureZero() }

        return try decryptEncryptionInfo(
            encryptionInfo,
            payload: container.payload,
            symmetricKey: SymmetricKey(data: dek),
            policyBindingAlreadyVerified: true,
        )
    }

    /// Refuses a manifest whose policy has no readable Policy ID, before any
    /// key is used: what a KAS would refuse does not open offline either.
    static func checkPolicyID(_ encryptionInformation: TDFEncryptionInformation) throws {
        guard (try? encryptionInformation.policyID) != nil else {
            throw TDFDecryptError.invalidPolicyID
        }
    }

    /// Payload algorithms `decrypt` accepts. AES-128-GCM is only written by
    /// OpenTDFKit (`TDFKeySize.bits128`); other SDKs write AES-256-GCM.
    static let supportedPayloadAlgorithms: Set<String> = ["AES-256-GCM", "AES-128-GCM"]

    static func expectedKeyBitCount(for algorithm: String) throws -> Int {
        switch algorithm.uppercased() {
        case "AES-256-GCM": 256
        case "AES-128-GCM": 128
        default: throw TDFDecryptError.unsupportedPayloadAlgorithm(algorithm)
        }
    }

    /// Reconstructs a DEK from key access objects per OpenTDF split semantics
    /// (spec concepts/security.md; Go SDK): objects that share a split ID (`sid`,
    /// absent treated as "") are alternatives for one share and the first that
    /// unwraps is used; the shares of distinct splits are XORed together. Every
    /// split must yield a share.
    /// - Parameter candidates: Each key access object's split ID and a closure
    ///   that unwraps its share; closures are only called until their split has a share.
    /// - Returns: The combined key bytes.
    /// - Throws: The last unwrap error of a split with no share, or
    ///   `TDFDecryptError.keyShareSizeMismatch` / `.missingKeyAccess`.
    public static func combineKeyShares(_ candidates: [(sid: String?, unwrap: () throws -> Data)]) throws -> Data {
        var shares: [String: Data] = [:]
        defer {
            for key in shares.keys {
                shares[key]?.secureZero()
            }
        }
        var failures: [String: Error] = [:]
        var splitOrder: [String] = []
        for candidate in candidates {
            let sid = candidate.sid ?? ""
            if !splitOrder.contains(sid) {
                splitOrder.append(sid)
            }
            guard shares[sid] == nil else { continue }
            do {
                shares[sid] = try candidate.unwrap()
            } catch {
                failures[sid] = error
            }
        }

        var combined: Data?
        for sid in splitOrder {
            guard let share = shares[sid] else {
                combined?.secureZero()
                throw failures[sid] ?? TDFDecryptError.missingKeyAccess
            }
            if var current = combined {
                guard current.count == share.count else {
                    current.secureZero()
                    throw TDFDecryptError.keyShareSizeMismatch
                }
                let next = Data(zip(current, share).map { $0 ^ $1 })
                current.secureZero()
                combined = next
            } else {
                combined = share
            }
        }
        guard let combined else {
            throw TDFDecryptError.missingKeyAccess
        }
        return combined
    }

    /// Unwraps every key access object with the RSA private key, verifies each
    /// KAO's `policyBinding` against its unwrapped share, and combines shares per split ID.
    private func unwrapDEK(
        encryptionInformation: TDFEncryptionInformation,
        privateKeyPEM: String,
    ) throws -> SymmetricKey {
        let policyBase64 = encryptionInformation.policy
        var dek = try Self.combineKeyShares(encryptionInformation.keyAccess.map { kasObject in
            (sid: kasObject.sid, unwrap: {
                let shareKey = try TDFCrypto.unwrapSymmetricKeyWithRSA(
                    privateKeyPEM: privateKeyPEM,
                    wrappedKey: kasObject.wrappedKey,
                )
                guard TDFCrypto.verifyPolicyBinding(
                    kasObject.policyBinding,
                    policyBase64: policyBase64,
                    symmetricKey: shareKey,
                ) else {
                    throw TDFDecryptError.policyBindingFailed
                }
                return TDFCrypto.data(from: shareKey)
            })
        })
        defer { dek.secureZero() }
        return SymmetricKey(data: dek)
    }

    /// Unwraps and decrypts a single-split EC-wrapped container, trying each same-split
    /// EC key access object through policy-binding and payload decryption before falling back
    /// to subsequent candidates. Shared by `TDFCBORDecryptor` and `TDFJSONDecryptor`.
    static func decryptSingleSplitEC(
        encryptionInfo: TDFEncryptionInformation,
        privateKeyPEM: String,
        formatLabel: String,
        makeError: (String) -> Error,
        decryptWithKey: (SymmetricKey) throws -> Data,
    ) throws -> Data {
        try checkPolicyID(encryptionInfo)
        let keyAccess = encryptionInfo.keyAccess
        guard !keyAccess.isEmpty else {
            throw makeError("No key access objects found")
        }

        let distinctSplits = Set(keyAccess.map { $0.sid ?? "" })
        guard distinctSplits.count == 1 else {
            throw makeError("Split-key \(formatLabel) containers with multiple split IDs are not supported by single-key decrypt")
        }

        let ecObjects = keyAccess.filter { $0.type == .ecWrapped }
        guard !ecObjects.isEmpty else {
            throw makeError("No ec-wrapped key access object found")
        }

        var lastError: Error?
        for kao in ecObjects {
            guard let ephemeralPublicKey = kao.ephemeralPublicKey else {
                lastError = makeError("EC-wrapped key missing ephemeral public key")
                continue
            }
            do {
                let symmetricKey = try TDFCrypto.unwrapSymmetricKeyWithEC(
                    privateKeyPEM: privateKeyPEM,
                    wrappedKey: kao.wrappedKey,
                    ephemeralPublicKey: ephemeralPublicKey,
                )
                guard TDFCrypto.verifyPolicyBinding(
                    kao.policyBinding,
                    policyBase64: encryptionInfo.policy,
                    symmetricKey: symmetricKey,
                ) else {
                    lastError = TDFDecryptError.policyBindingFailed
                    continue
                }
                return try decryptWithKey(symmetricKey)
            } catch {
                lastError = error
            }
        }
        throw lastError ?? makeError("Failed to unwrap EC key access object")
    }

    /// Decrypt a single-split Standard TDF payload with its DEK.
    ///
    /// Checks payload algorithm and key size, verifies segment/root integrity and
    /// policy binding, and opens every AES-GCM segment. For multi-split manifests,
    /// use `decrypt(container:keyShares:)` or `decrypt(container:privateKeyPEM:)`
    /// so every split's share binding is verified before XOR combination.
    public func decrypt(container: TDFContainer, symmetricKey: SymmetricKey) throws -> Data {
        try decryptEncryptionInfo(
            container.manifest.encryptionInformation,
            payload: container.payload,
            symmetricKey: symmetricKey,
        )
    }

    /// Shared decryption + integrity + policy-binding verification used by ZIP, JSON, and CBOR decryptors.
    func decryptEncryptionInfo(
        _ encryptionInformation: TDFEncryptionInformation,
        payload: Data,
        symmetricKey: SymmetricKey,
        policyBindingAlreadyVerified: Bool = false,
    ) throws -> Data {
        try Self.checkPolicyID(encryptionInformation)
        let expectedBits = try Self.expectedKeyBitCount(for: encryptionInformation.method.algorithm)
        guard symmetricKey.bitCount == expectedBits else {
            throw TDFDecryptError.keySizeMismatch(expected: expectedBits, actual: symmetricKey.bitCount)
        }
        guard let integrity = encryptionInformation.integrityInformation,
              !integrity.segments.isEmpty
        else {
            throw TDFDecryptError.missingIntegrityInformation
        }

        // Decrypt and verify all segments + root signature before verifying policy binding and returning
        var plaintext = try decryptSegments(payload: payload, integrity: integrity, symmetricKey: symmetricKey)

        if !policyBindingAlreadyVerified {
            // Bare-DEK decryption must fail closed if KAOs are absent or multi-split
            // (in multi-split manifests each KAO binds its own share, so callers must
            // use `decrypt(container:privateKeyPEM:)` or `decrypt(container:keyShares:)`).
            let keyAccess = encryptionInformation.keyAccess
            let distinctSplits = Set(keyAccess.map { $0.sid ?? "" })
            guard !keyAccess.isEmpty, distinctSplits.count == 1 else {
                plaintext.secureZero()
                throw TDFDecryptError.policyBindingFailed
            }
            let bindingValid = keyAccess.contains { kao in
                TDFCrypto.verifyPolicyBinding(
                    kao.policyBinding,
                    policyBase64: encryptionInformation.policy,
                    symmetricKey: symmetricKey,
                )
            }
            guard bindingValid else {
                plaintext.secureZero()
                throw TDFDecryptError.policyBindingFailed
            }
        }

        return plaintext
    }

    /// Open each `IV || ciphertext || tag` segment laid out back to back in `payload`,
    /// using the manifest's per-segment encrypted sizes (the last segment defaults to
    /// the remaining bytes). The segments must cover the payload exactly.
    private func decryptSegments(
        payload: Data,
        integrity: TDFIntegrityInformation,
        symmetricKey: SymmetricKey,
    ) throws -> Data {
        let ivSize = 12
        let tagSize = 16

        var plaintext = Data()
        plaintext.reserveCapacity(payload.count)
        var signatures: [Data] = []
        signatures.reserveCapacity(integrity.segments.count)
        var offset = payload.startIndex

        for (index, segment) in integrity.segments.enumerated() {
            let remaining = payload.endIndex - offset
            let isLast = index == integrity.segments.count - 1
            guard let encryptedSize = segment.encryptedSegmentSize
                ?? (isLast ? Int64(remaining) : integrity.encryptedSegmentSizeDefault),
                encryptedSize >= ivSize + tagSize,
                encryptedSize <= remaining
            else {
                throw TDFDecryptError.malformedPayload
            }
            let segmentEnd = offset + Int(encryptedSize)
            let encryptedSegment = payload[offset ..< segmentEnd]
            try signatures.append(segmentSignature(
                encryptedSegment,
                algorithm: integrity.segmentHashAlg,
                symmetricKey: symmetricKey,
            ))

            let nonce = try AES.GCM.Nonce(data: payload[offset ..< offset + ivSize])
            let sealed = try AES.GCM.SealedBox(
                nonce: nonce,
                ciphertext: payload[offset + ivSize ..< segmentEnd - tagSize],
                tag: payload[segmentEnd - tagSize ..< segmentEnd],
            )
            try plaintext.append(AES.GCM.open(sealed, using: symmetricKey))
            offset = segmentEnd
        }

        guard offset == payload.endIndex else {
            throw TDFDecryptError.malformedPayload
        }
        try verifyIntegrity(signatures: signatures, integrity: integrity, symmetricKey: symmetricKey)
        return plaintext
    }

    // MARK: - Integrity verification

    /// Check the manifest's per-segment hashes and root signature against the
    /// signatures recomputed from the payload, in the hexless TDF 4.3.0+ encoding
    /// (`base64(raw signature)`).
    ///
    /// The root must be HS256: HMAC-SHA256 with the DEK over the segment signatures
    /// in order, which binds segment order and count. A keyless root (e.g. GMAC,
    /// which is just the last segment's tag) is rejected so a manifest cannot
    /// downgrade the check.
    private func verifyIntegrity(
        signatures: [Data],
        integrity: TDFIntegrityInformation,
        symmetricKey: SymmetricKey,
    ) throws {
        let rootAlgorithm = integrity.rootSignature.alg
        guard rootAlgorithm.isEmpty || rootAlgorithm.uppercased() == "HS256" else {
            throw TDFDecryptError.unsupportedIntegrityAlgorithm(integrity.rootSignature.alg)
        }
        let root = Data(HMAC<SHA256>.authenticationCode(for: Data(signatures.joined()), using: symmetricKey))
        guard let manifestRoot = Data(base64Encoded: integrity.rootSignature.sig),
              CryptoHelper.constantTimeEquals(manifestRoot, root)
        else {
            throw TDFDecryptError.integrityCheckFailed
        }

        for (segment, signature) in zip(integrity.segments, signatures) {
            guard let manifestHash = Data(base64Encoded: segment.hash),
                  CryptoHelper.constantTimeEquals(manifestHash, signature)
            else {
                throw TDFDecryptError.integrityCheckFailed
            }
        }
    }

    /// Segment signature per OpenTDF: GMAC is the segment's AES-GCM tag (its last
    /// 16 bytes); HS256 is HMAC-SHA256 over the encrypted segment with the DEK.
    private func segmentSignature(_ encryptedSegment: Data, algorithm: String, symmetricKey: SymmetricKey) throws -> Data {
        switch algorithm.uppercased() {
        case "GMAC":
            Data(encryptedSegment.suffix(16))
        case "HS256":
            Data(HMAC<SHA256>.authenticationCode(for: encryptedSegment, using: symmetricKey))
        default:
            throw TDFDecryptError.unsupportedIntegrityAlgorithm(algorithm)
        }
    }
}

/// A configuration `TDFEncryptor` refuses before encrypting.
public enum TDFEncryptError: Error, CustomStringConvertible, Equatable {
    /// An `.ecP256` KAS has no `kid`; no platform KAS could find its key.
    case ecKasRequiresKeyID
    /// An `.ecP256` KAS with a key size other than AES-256.
    case ecKasRequiresAES256
    /// An ML-KEM-1024 KAS key has no `kid`; a KAS refuses `mlkem-wrapped` without one.
    case mlkemKasRequiresKeyID
    /// An ML-KEM-1024 KAS key with a key size other than AES-256.
    case mlkemKasRequiresAES256

    static func requireMLKEMKeyID(_ kid: String?) throws {
        guard let kid, !kid.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
            throw TDFEncryptError.mlkemKasRequiresKeyID
        }
    }

    public var description: String {
        switch self {
        case .ecKasRequiresKeyID:
            "An EC P-256 KAS needs a key ID (kid); a KAS finds EC keys by kid"
        case .ecKasRequiresAES256:
            "An EC P-256 KAS needs AES-256; other OpenTDF SDKs only read a 32-byte key"
        case .mlkemKasRequiresKeyID:
            "An ML-KEM-1024 KAS needs a key ID (kid); a KAS finds ML-KEM keys by kid"
        case .mlkemKasRequiresAES256:
            "An ML-KEM-1024 KAS needs AES-256"
        }
    }
}

public enum TDFDecryptError: Error, CustomStringConvertible, Equatable {
    case missingKeyAccess
    case malformedPayload
    case keyShareSizeMismatch
    case missingIntegrityInformation
    case integrityCheckFailed
    case policyBindingFailed
    case keySizeMismatch(expected: Int, actual: Int)
    case unsupportedIntegrityAlgorithm(String)
    case unsupportedPayloadAlgorithm(String)
    /// The manifest's policy is not base64 of a JSON object whose `uuid` is a
    /// hyphenated 8-4-4-4-12 UUID (see `TDFPolicyID`); nothing was decrypted.
    case invalidPolicyID

    public var description: String {
        switch self {
        case .missingKeyAccess:
            "No key access objects found in manifest"
        case .malformedPayload:
            "Malformed encrypted payload: insufficient data for IV and authentication tag"
        case .keyShareSizeMismatch:
            "Key share size mismatch: all key shares must have the same length for XOR reconstruction"
        case .missingIntegrityInformation:
            "Decryption requires integrity information with segment metadata"
        case .integrityCheckFailed:
            "Integrity check failed: segment hashes or root signature do not match the payload"
        case .policyBindingFailed:
            "Policy binding verification failed: manifest policy does not match key access binding"
        case let .keySizeMismatch(expected, actual):
            "Symmetric key size \(actual) bits does not match manifest algorithm requirement (\(expected) bits)"
        case let .unsupportedIntegrityAlgorithm(algorithm):
            "Unsupported integrity algorithm: \(algorithm)"
        case let .unsupportedPayloadAlgorithm(algorithm):
            "Unsupported payload encryption algorithm: \(algorithm)"
        case .invalidPolicyID:
            "Policy 'uuid' is not a hyphenated UUID (8-4-4-4-12 hex digits)"
        }
    }
}
