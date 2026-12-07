import CryptoKit
import Darwin
import Foundation

/// Sends the HTTP requests a `KASRewrapClient` makes (rewrap and public-key
/// fetch). Inject one to apply an app's own destination or TLS policy.
///
/// Requests carry the bearer token, so an implementation must not follow
/// redirects: return the 3xx response instead. Return any HTTP status as a
/// response; throw only when no response was received.
public protocol KASRewrapTransport: Sendable {
    func send(_ request: URLRequest) async throws -> (Data, HTTPURLResponse)
}

/// The default `KASRewrapTransport`: a `URLSession` task that refuses redirects
/// and bounds response size to prevent unbounded buffering.
public struct URLSessionKASTransport: KASRewrapTransport {
    public static let defaultMaxResponseBytes = 16 * 1024 * 1024
    private let session: URLSession
    private let maxResponseBytes: Int

    public init(session: URLSession = .shared, maxResponseBytes: Int = URLSessionKASTransport.defaultMaxResponseBytes) {
        self.session = session
        self.maxResponseBytes = maxResponseBytes
    }

    public func send(_ request: URLRequest) async throws -> (Data, HTTPURLResponse) {
        do {
            return try await BoundedHTTPClient.send(
                request,
                on: session,
                maxBytes: maxResponseBytes,
            )
        } catch BoundedHTTPError.nonHTTPResponse, BoundedHTTPError.responseTooLarge {
            throw KASRewrapError.invalidResponse
        }
    }
}

/// Protocol for KAS rewrap client operations, enabling testability through dependency injection
public protocol KASRewrapClientProtocol {
    /// Perform NanoTDF rewrap request to KAS
    /// - Parameters:
    ///   - header: Raw NanoTDF header bytes
    ///   - parsedHeader: Parsed header structure to extract policy
    ///   - clientKeyPair: Client's ephemeral key pair for this request
    /// - Returns: Tuple containing the wrapped key data and session public key
    func rewrapNanoTDF(header: Data, parsedHeader: Header, clientKeyPair: EphemeralKeyPair) async throws -> (wrappedKey: Data, sessionPublicKey: Data)
}

/// One key share returned by a KAS rewrap, with the split ID (`sid`) of the key
/// access object it came from.
public struct TDFKeyShare: Sendable {
    public let sid: String?
    public let key: SymmetricKey

    public init(sid: String?, key: SymmetricKey) {
        self.sid = sid
        self.key = key
    }
}

/// Client for interacting with KAS rewrap endpoint for NanoTDF
public final class KASRewrapClient: KASRewrapClientProtocol, Sendable {
    // MARK: - Request/Response Structures

    /// Key Access Object for NanoTDF rewrap
    public struct KeyAccessObject: Codable {
        let header: String // Base64-encoded raw NanoTDF header bytes
        let type: String
        let url: String
        let `protocol`: String

        init(header: String, url: String) {
            self.header = header
            type = "remote"
            self.url = url
            self.protocol = "kas"
        }

        private enum CodingKeys: String, CodingKey {
            case header, type, url, `protocol`
        }

        public init(from decoder: Decoder) throws {
            let container = try decoder.container(keyedBy: CodingKeys.self)
            header = try container.decode(String.self, forKey: .header)
            type = try container.decodeIfPresent(String.self, forKey: .type) ?? "remote"
            url = try container.decode(String.self, forKey: .url)
            `protocol` = try container.decodeIfPresent(String.self, forKey: .protocol) ?? "kas"
        }
    }

    /// Key Access Object wrapper for v2 API
    public struct KeyAccessObjectWrapper: Codable {
        let keyAccessObjectId: String
        let keyAccessObject: KeyAccessObject
    }

    // MARK: - Standard TDF Request Types

    public struct StandardPolicyBinding: Codable {
        let hash: String
        let alg: String?

        enum CodingKeys: String, CodingKey {
            case hash
            case alg
        }
    }

    public struct StandardKeyAccessObject: Codable {
        let keyType: String?
        let kasUrl: String
        let `protocol`: String
        let wrappedKey: String // Base64-encoded RSA-wrapped DEK for Standard TDF
        let policyBinding: StandardPolicyBinding?
        let encryptedMetadata: String?
        let kid: String?
        let splitId: String?
        let ephemeralPublicKey: String?

        enum CodingKeys: String, CodingKey {
            case keyType = "type"
            case kasUrl = "url"
            case `protocol`
            case wrappedKey
            case policyBinding
            case encryptedMetadata
            case kid
            case splitId = "sid"
            case ephemeralPublicKey
        }
    }

    public struct StandardKeyAccessObjectWrapper: Codable {
        let keyAccessObjectId: String
        let keyAccessObject: StandardKeyAccessObject
    }

    /// Algorithm type for KAS rewrap requests
    public enum RewrapAlgorithm: String, Sendable {
        case rsa2048 = "rsa:2048"
        case ecP256 = "ec:secp256r1"
        case ecP384 = "ec:secp384r1"
        case ecP521 = "ec:secp521r1"
        case mlkem1024 = "mlkem:1024"

        /// Detect algorithm from key access type
        public static func from(accessType: TDFKeyAccessObject.AccessType) -> RewrapAlgorithm {
            switch accessType {
            case .ecWrapped:
                .ecP256 // Default to P-256 for EC
            case .wrapped, .remote, .remoteWrapped:
                .rsa2048
            case .mlkemWrapped:
                .mlkem1024
            case .hybridWrapped:
                // The Go SDK sends no algorithm hint for KEM-wrapped keys; send the
                // KAS's default and leave key selection to the key access type and kid.
                .rsa2048
            }
        }
    }

    public struct StandardPolicyRequest: Codable {
        let keyAccessObjects: [StandardKeyAccessObjectWrapper]
        let policy: Policy
        let algorithm: String?

        init(
            keyAccessObjects: [StandardKeyAccessObjectWrapper],
            policy: Policy,
            algorithm: String?,
        ) {
            self.keyAccessObjects = keyAccessObjects
            self.policy = policy
            self.algorithm = algorithm
        }
    }

    public struct StandardUnsignedRewrapRequest: Codable {
        let clientPublicKey: String
        let requests: [StandardPolicyRequest]
    }

    /// Policy structure
    public struct Policy: Codable {
        let id: String
        let body: String // Base64-encoded policy

        init(id: String = "policy", body: String) {
            self.id = id
            self.body = body
        }

        private enum CodingKeys: String, CodingKey {
            case id, body
        }

        public init(from decoder: Decoder) throws {
            let container = try decoder.container(keyedBy: CodingKeys.self)
            id = try container.decodeIfPresent(String.self, forKey: .id) ?? "policy"
            body = try container.decode(String.self, forKey: .body)
        }
    }

    /// Individual rewrap request entry
    public struct RewrapRequestEntry: Codable {
        let algorithm: String
        let policy: Policy
        let keyAccessObjects: [KeyAccessObjectWrapper]

        init(policy: Policy, keyAccessObjects: [KeyAccessObjectWrapper], algorithm: String = "ec:secp256r1") {
            self.algorithm = algorithm
            self.policy = policy
            self.keyAccessObjects = keyAccessObjects
        }

        private enum CodingKeys: String, CodingKey {
            case algorithm, policy, keyAccessObjects
        }

        public init(from decoder: Decoder) throws {
            let container = try decoder.container(keyedBy: CodingKeys.self)
            algorithm = try container.decodeIfPresent(String.self, forKey: .algorithm) ?? "ec:secp256r1"
            policy = try container.decode(Policy.self, forKey: .policy)
            keyAccessObjects = try container.decode([KeyAccessObjectWrapper].self, forKey: .keyAccessObjects)
        }
    }

    /// Unsigned rewrap request structure
    public struct UnsignedRewrapRequest: Codable {
        let clientPublicKey: String // Top-level field as per proto
        let requests: [RewrapRequestEntry]
    }

    /// Signed request wrapper
    public struct SignedRewrapRequest: Codable {
        let signed_request_token: String
    }

    /// Individual KAS result
    public struct KASResult: Codable {
        let keyAccessObjectId: String
        let status: String // "permit" or "fail"
        let kasWrappedKey: String?
        let entityWrappedKey: String? // Legacy field
        /// Per-result failure detail (e.g. "invalid_argument: … wrapped key is empty")
        /// that the platform sets alongside `status: "fail"`.
        let error: String?
        /// Platform may return string, array, or object metadata values
        /// (e.g. `X-Required-Obligations` is a string array).
        let metadata: [String: RewrapMetadataValue]?
    }

    /// Response policy entry
    public struct ResponsePolicyEntry: Codable {
        let policyId: String
        let results: [KASResult]
    }

    /// Rewrap response structure
    public struct RewrapResponse: Codable {
        let responses: [ResponsePolicyEntry]
        let sessionPublicKey: String?
        let entityWrappedKey: String? // Legacy field at top level
        let metadata: [String: RewrapMetadataValue]?
        let schemaVersion: String?
    }

    /// Heterogeneous JSON value in KAS rewrap `metadata` maps.
    public enum RewrapMetadataValue: Codable, Equatable, Sendable {
        case string(String)
        case number(Double)
        case bool(Bool)
        case array([RewrapMetadataValue])
        case object([String: RewrapMetadataValue])
        case null

        public init(from decoder: Decoder) throws {
            let container = try decoder.singleValueContainer()
            if container.decodeNil() {
                self = .null
                return
            }
            if let s = try? container.decode(String.self) {
                self = .string(s)
                return
            }
            if let b = try? container.decode(Bool.self) {
                self = .bool(b)
                return
            }
            if let n = try? container.decode(Double.self) {
                self = .number(n)
                return
            }
            if let a = try? container.decode([RewrapMetadataValue].self) {
                self = .array(a)
                return
            }
            if let o = try? container.decode([String: RewrapMetadataValue].self) {
                self = .object(o)
                return
            }
            throw DecodingError.dataCorruptedError(
                in: container,
                debugDescription: "Unsupported rewrap metadata JSON value",
            )
        }

        public func encode(to encoder: Encoder) throws {
            var container = encoder.singleValueContainer()
            switch self {
            case let .string(s): try container.encode(s)
            case let .number(n): try container.encode(n)
            case let .bool(b): try container.encode(b)
            case let .array(a): try container.encode(a)
            case let .object(o): try container.encode(o)
            case .null: try container.encodeNil()
            }
        }

        /// Scalar string form for error messages; nil for arrays/objects/null.
        /// Integral doubles render without a trailing `.0` (JSON integers decode as Double).
        public var stringValue: String? {
            switch self {
            case let .string(s): s
            case let .number(n):
                if n == n.rounded(), abs(n) < 1e15 {
                    String(Int64(n))
                } else {
                    String(n)
                }
            case let .bool(b): String(b)
            case .array, .object, .null: nil
            }
        }
    }

    /// HKDF salt for Standard TDF EC session unwrap — matches go SDK `tdfSalt()`:
    /// `SHA256("TDF")`.
    public static let standardTDFSessionSalt: Data = {
        var hasher = SHA256()
        hasher.update(data: Data("TDF".utf8))
        return Data(hasher.finalize())
    }()

    /// Flatten rewrap metadata for deny/fail diagnostics when no `error` string is present.
    private static func rewrapDenyReason(_ metadata: [String: RewrapMetadataValue]?) -> String? {
        guard let metadata, !metadata.isEmpty else { return nil }
        let parts = metadata.keys.sorted().compactMap { key -> String? in
            guard let value = metadata[key] else { return nil }
            switch value {
            case let .string(s): return "\(key)=\(s)"
            case let .number(n):
                if n == n.rounded(), abs(n) < 1e15 {
                    return "\(key)=\(Int64(n))"
                }
                return "\(key)=\(n)"
            case let .bool(b): return "\(key)=\(b)"
            case let .array(a): return "\(key)=[\(a.count)]"
            case .object: return "\(key)={…}"
            case .null: return "\(key)=null"
            }
        }
        return parts.isEmpty ? nil : parts.joined(separator: "; ")
    }

    // MARK: - KAS Public Key Response

    /// Response structure for KAS EC public key endpoint
    /// Handles both snake_case (public_key) and camelCase (publicKey) field names
    public struct KasEcPublicKeyResponse: Decodable {
        /// The PEM-encoded EC public key
        public let publicKey: String

        /// Key ID (optional, may be returned by some KAS implementations)
        public let kid: String?

        private enum CodingKeys: String, CodingKey {
            case publicKey
            case publicKeySnake = "public_key"
            case kid
        }

        public init(from decoder: Decoder) throws {
            let container = try decoder.container(keyedBy: CodingKeys.self)

            // Try camelCase first, then snake_case
            if let key = try container.decodeIfPresent(String.self, forKey: .publicKey) {
                publicKey = key
            } else if let key = try container.decodeIfPresent(String.self, forKey: .publicKeySnake) {
                publicKey = key
            } else {
                throw DecodingError.keyNotFound(
                    CodingKeys.publicKey,
                    DecodingError.Context(
                        codingPath: container.codingPath,
                        debugDescription: "Neither 'publicKey' nor 'public_key' found in response",
                    ),
                )
            }

            kid = try container.decodeIfPresent(String.self, forKey: .kid)
        }

        /// Initialize directly (for testing)
        public init(publicKey: String, kid: String? = nil) {
            self.publicKey = publicKey
            self.kid = kid
        }
    }

    /// A validated KAS EC public key, typed by curve.
    public enum KasEcPublicKey: Sendable {
        case p256(P256.KeyAgreement.PublicKey)
        case p384(P384.KeyAgreement.PublicKey)
        case p521(P521.KeyAgreement.PublicKey)
    }

    /// Result of fetching and validating a KAS EC public key
    public struct KasEcPublicKeyResult {
        /// Compressed public key bytes (33, 49, or 67 bytes depending on curve).
        public let compressedKey: Data

        /// The original PEM string from the KAS
        public let pem: String

        /// Key ID if provided by the KAS
        public let kid: String?

        /// The parsed CryptoKit public key, typed by curve.
        public let key: KasEcPublicKey
    }

    // MARK: - Properties

    /// Pre-parsed components of `kasIdentityURL` so `matchesKasURL` does not re-parse
    /// and re-normalize the client's own URL on every KAO in bulk rewrap calls.
    private struct ParsedKasIdentity: Sendable {
        let scheme: String
        let host: String
        let port: Int
        let normalizedPath: String
    }

    let endpoints: KasEndpoints
    /// KAS identity url for the request-body KeyAccessObject when the NanoTDF
    /// header locator is unavailable (fallback only).
    private let kasIdentityURL: String
    private let parsedKasIdentity: ParsedKasIdentity?
    let oauthToken: String
    let transport: any KASRewrapTransport
    let signingKey: P256.Signing.PrivateKey
    /// Waits between polls of a pending Rewrap; injectable for tests.
    let sleeper: @Sendable (TimeInterval) async throws -> Void
    /// The clock for Rewrap deadlines; injectable for tests.
    let now: @Sendable () -> Date

    // MARK: - Initialization

    /// Initialize from a resolved configuration document (preferred).
    /// - Parameters:
    ///   - configuration: Resolved config; obtain via `fetchWellKnown(...)` or
    ///     `OpenTDFConfiguration.forKasConnect(_:)`. Both resolved KAS URLs are
    ///     validated (HTTPS / scheme / SSRF) here.
    ///   - oauthToken: Bearer token (opaque: a JWT or base64url-encoded CWT).
    public convenience init(configuration: OpenTDFConfiguration, oauthToken: String,
                            urlSession: URLSession = .shared,
                            signingKey: P256.Signing.PrivateKey? = nil) throws
    {
        try self.init(configuration: configuration, oauthToken: oauthToken,
                      transport: URLSessionKASTransport(session: urlSession), signingKey: signingKey)
    }

    /// Initialize with an app-supplied transport for every KAS request.
    /// - Parameters:
    ///   - configuration: Resolved config, validated as in `init(configuration:oauthToken:urlSession:signingKey:)`.
    ///   - oauthToken: Bearer token (opaque: a JWT or base64url-encoded CWT).
    ///   - transport: Sends each request; it must not follow redirects.
    public convenience init(configuration: OpenTDFConfiguration, oauthToken: String,
                            transport: any KASRewrapTransport,
                            signingKey: P256.Signing.PrivateKey? = nil) throws
    {
        try self.init(
            configuration: configuration,
            oauthToken: oauthToken,
            transport: transport,
            signingKey: signingKey,
            sleeper: { try await Task.sleep(nanoseconds: UInt64($0 * 1_000_000_000)) },
            now: { Date() },
        )
    }

    /// The designated initializer, with the poll sleeper and clock injectable.
    init(configuration: OpenTDFConfiguration, oauthToken: String,
         transport: any KASRewrapTransport,
         signingKey: P256.Signing.PrivateKey?,
         sleeper: @escaping @Sendable (TimeInterval) async throws -> Void,
         now: @escaping @Sendable () -> Date) throws
    {
        endpoints = try KasEndpoints.from(configuration)
        let identity = configuration.kas?.uri ?? ""
        kasIdentityURL = identity
        if let url = URL(string: identity),
           let scheme = url.scheme?.lowercased(),
           let host = url.host?.lowercased()
        {
            parsedKasIdentity = ParsedKasIdentity(
                scheme: scheme,
                host: host,
                port: Self.effectivePort(for: url),
                normalizedPath: Self.normalizedKasPath(url),
            )
        } else {
            parsedKasIdentity = nil
        }
        self.oauthToken = oauthToken
        self.transport = transport
        self.signingKey = signingKey ?? P256.Signing.PrivateKey()
        self.sleeper = sleeper
        self.now = now
    }

    // MARK: - Public Methods

    /// Perform NanoTDF rewrap request to KAS
    /// - Parameters:
    ///   - header: Raw NanoTDF header bytes
    ///   - parsedHeader: Parsed header structure to extract policy
    ///   - clientKeyPair: Client's ephemeral key pair for this request
    /// - Returns: Tuple containing the wrapped key data and session public key
    public func rewrapNanoTDF(header: Data, parsedHeader: Header, clientKeyPair: EphemeralKeyPair) async throws -> (wrappedKey: Data, sessionPublicKey: Data) {
        // Build the Key Access Object
        let keyAccess = KeyAccessObject(
            header: header.base64EncodedString(),
            url: resolveNanoKasURL(parsedHeader),
        )

        // Build the Key Access Object wrapper for v2 API
        let keyAccessWrapper = KeyAccessObjectWrapper(
            keyAccessObjectId: "kao-0",
            keyAccessObject: keyAccess,
        )

        // Build the policy from the parsed header
        let policyBody: String
        if let policyBodyData = parsedHeader.policy.body?.body {
            // All embedded policy types are base64-encoded for KAS
            policyBody = policyBodyData.base64EncodedString()
        } else if parsedHeader.policy.type == .remote, let remote = parsedHeader.policy.remote {
            // Encode the remote policy locator instead of a bogus empty JSON object
            policyBody = remote.toData().base64EncodedString()
        } else {
            let emptyJSON = "{}".data(using: .utf8)!
            policyBody = emptyJSON.base64EncodedString()
        }
        let policy = Policy(body: policyBody)

        // Match algorithm and signing key to the client's ephemeral key curve
        let rewrapAlgorithm: RewrapAlgorithm = switch clientKeyPair.curve {
        case .secp256r1: .ecP256
        case .secp384r1: .ecP384
        case .secp521r1: .ecP521
        }

        // Build the rewrap request entry
        let requestEntry = RewrapRequestEntry(
            policy: policy,
            keyAccessObjects: [keyAccessWrapper],
            algorithm: rewrapAlgorithm.rawValue,
        )

        // Build the unsigned request with clientPublicKey at top level
        let clientPublicKeyPEM = try Self.pemRepresentation(compressedPublicKey: clientKeyPair.publicKey)
        let unsignedRequest = UnsignedRewrapRequest(
            clientPublicKey: clientPublicKeyPEM,
            requests: [requestEntry],
        )

        // Encode to JSON; sign the JWT with the client's ephemeral private key
        // corresponding to `clientPublicKey` in the request body
        let requestBodyJSON = try JSONEncoder().encode(unsignedRequest)
        let request = try rewrapURLRequest(
            body: signedRewrapBody(
                requestBody: requestBodyJSON,
                privateKeyData: clientKeyPair.privateKey,
                curve: clientKeyPair.curve,
            ),
        )

        let (data, httpResponse) = try await transport.send(request)

        switch httpResponse.statusCode {
        case 200:
            // Parse response
            let rewrapResponse = try JSONDecoder().decode(RewrapResponse.self, from: data)

            guard let firstPolicy = rewrapResponse.responses.first,
                  let firstResult = firstPolicy.results.first
            else {
                throw KASRewrapError.emptyResponse
            }

            guard firstResult.status == "permit" else {
                let reason = firstResult.error
                    ?? firstResult.metadata?["error"]?.stringValue
                    ?? Self.rewrapDenyReason(firstResult.metadata)
                    ?? "status=\(firstResult.status)"
                throw KASRewrapError.accessDenied(reason)
            }

            // Extract wrapped key (try kasWrappedKey first, then entityWrappedKey for legacy)
            guard let wrappedKeyBase64 = firstResult.kasWrappedKey ?? firstResult.entityWrappedKey,
                  let wrappedKey = Data(base64Encoded: wrappedKeyBase64)
            else {
                throw KASRewrapError.missingWrappedKey
            }

            // Extract session public key from PEM format matching the client's curve
            guard let sessionKeyPEM = rewrapResponse.sessionPublicKey else {
                throw KASRewrapError.missingSessionKey
            }

            let sessionKey = try extractCompressedKeyFromPEM(sessionKeyPEM, expectedAlgorithm: rewrapAlgorithm)

            return (wrappedKey, sessionKey)
        default:
            throw mapRewrapHTTPError(status: httpResponse.statusCode, data: data)
        }
    }

    /// Perform Standard TDF rewrap request to KAS.
    /// - Parameters:
    ///   - manifest: The parsed TDF manifest containing key access entries.
    ///   - clientPrivateKey: Client's P-256 private key for ECDH. Its public key is sent in the request
    ///                       and the same key is used to sign the JWT (converted to signing key).
    /// - Returns: Mapping of KeyAccessObjectId to wrapped key data and optional session public key when EC wrapping is used.
    ///   Id `kao-<i>` is element `i` of `keyAccessObjects(in:)`.
    /// - Throws: `KASRewrapError.mlkemSessionKeyRequired`, before sending, when this
    ///   KAS holds an `mlkem-wrapped` object. `rewrapAndUnwrapTDFShares` handles those.
    public func rewrapTDF(
        manifest: TDFManifest,
        clientPrivateKey: P256.KeyAgreement.PrivateKey,
    ) async throws -> TDFKASRewrapResult {
        let entries = keyAccessObjects(in: manifest)
        // Leaving objects out would shift the ids callers match to `keyAccessObjects(in:)`.
        guard !entries.contains(where: { $0.type == .mlkemWrapped }) else {
            throw KASRewrapError.mlkemSessionKeyRequired
        }
        return try await rewrapTDF(manifest: manifest, keyAccessEntries: entries, clientPrivateKey: clientPrivateKey)
    }

    /// `rewrapTDF` for `entries`, none of which is `mlkem-wrapped`.
    private func rewrapTDF(
        manifest: TDFManifest,
        keyAccessEntries: [TDFKeyAccessObject],
        clientPrivateKey: P256.KeyAgreement.PrivateKey,
    ) async throws -> TDFKASRewrapResult {
        try await rewrapTDF(
            manifest: manifest,
            keyAccessEntries: keyAccessEntries,
            clientPublicKeyPEM: clientPrivateKey.publicKey.pemRepresentation,
            // Same underlying P-256 key
            signingKey: P256.Signing.PrivateKey(rawRepresentation: clientPrivateKey.rawRepresentation),
        )
    }

    /// Sends one Rewrap for `keyAccessEntries`; result id `kao-<i>` is element `i`.
    func rewrapTDF(
        manifest: TDFManifest,
        keyAccessEntries: [TDFKeyAccessObject],
        clientPublicKeyPEM: String,
        signingKey: P256.Signing.PrivateKey,
    ) async throws -> TDFKASRewrapResult {
        guard !keyAccessEntries.isEmpty else {
            throw KASRewrapError.invalidTDFRequest("No key access entries for KAS \(kasIdentityURL)")
        }
        let policyRequest = try standardPolicyRequest(manifest: manifest, keyAccessEntries: keyAccessEntries)

        let unsignedRequest = StandardUnsignedRewrapRequest(
            clientPublicKey: clientPublicKeyPEM,
            requests: [policyRequest],
        )

        let requestBodyJSON = try JSONEncoder().encode(unsignedRequest)
        let request = try rewrapURLRequest(
            body: signedRewrapBody(requestBody: requestBodyJSON, signingKey: signingKey),
        )

        let (data, httpResponse) = try await transport.send(request)

        switch httpResponse.statusCode {
        case 200:
            let rewrapResponse = try JSONDecoder().decode(RewrapResponse.self, from: data)
            let sentIDs = Set(policyRequest.keyAccessObjects.map(\.keyAccessObjectId))
            var wrappedKeys: [String: Data] = [:]

            for policyEntry in rewrapResponse.responses {
                for result in policyEntry.results {
                    guard sentIDs.contains(result.keyAccessObjectId) else {
                        throw KASRewrapError.invalidResponse
                    }
                    guard result.status == "permit" else {
                        let reason = result.error
                            ?? result.metadata?["error"]?.stringValue
                            ?? Self.rewrapDenyReason(result.metadata)
                            ?? "status=\(result.status)"
                        throw KASRewrapError.accessDenied(reason)
                    }

                    guard let wrappedKeyBase64 = result.kasWrappedKey ?? result.entityWrappedKey,
                          let wrappedKeyData = Data(base64Encoded: wrappedKeyBase64)
                    else {
                        throw KASRewrapError.missingWrappedKey
                    }

                    guard wrappedKeys[result.keyAccessObjectId] == nil else {
                        throw KASRewrapError.invalidResponse
                    }
                    wrappedKeys[result.keyAccessObjectId] = wrappedKeyData
                }
            }

            guard !wrappedKeys.isEmpty else {
                throw KASRewrapError.emptyResponse
            }

            return TDFKASRewrapResult(
                wrappedKeys: wrappedKeys,
                sessionPublicKeyPEM: rewrapResponse.sessionPublicKey,
            )
        default:
            throw mapRewrapHTTPError(status: httpResponse.statusCode, data: data)
        }
    }

    /// One manifest's rewrap entry: its key access objects for this KAS
    /// (`keyAccessEntries`, ids `kao-<i>`) under its policy, sent with the
    /// request id `requestID`. That id only pairs the response with the
    /// request; it is not the Policy ID, which stays in the policy body.
    /// - Throws: `KASRewrapError.invalidPolicyID` for a policy without a
    ///   hyphenated UUID `uuid`, which a KAS refuses.
    func standardPolicyRequest(
        manifest: TDFManifest,
        keyAccessEntries: [TDFKeyAccessObject],
        requestID: String = "policy",
    ) throws -> StandardPolicyRequest {
        let policyBody = manifest.encryptionInformation.policy
        guard !policyBody.isEmpty, Data(base64Encoded: policyBody) != nil else {
            throw KASRewrapError.invalidTDFRequest("Policy must be non-empty base64")
        }
        guard (try? manifest.encryptionInformation.policyID) != nil else {
            throw KASRewrapError.invalidPolicyID
        }

        var wrappers: [StandardKeyAccessObjectWrapper] = []
        wrappers.reserveCapacity(keyAccessEntries.count)

        for (index, kao) in keyAccessEntries.enumerated() {
            // Validate the wrapped key is valid base64
            guard Data(base64Encoded: kao.wrappedKey) != nil else {
                throw KASRewrapError.invalidWrappedKeyFormat
            }

            let binding = StandardPolicyBinding(
                hash: kao.policyBinding.hash,
                alg: kao.policyBinding.alg,
            )

            // Standard TDF uses wrappedKey field with base64-encoded RSA-wrapped DEK
            let accessObject = StandardKeyAccessObject(
                keyType: kao.type.rawValue,
                kasUrl: kao.url,
                protocol: kao.protocolValue.rawValue,
                wrappedKey: kao.wrappedKey, // Base64-encoded DEK encrypted with KAS public key
                policyBinding: binding,
                encryptedMetadata: kao.encryptedMetadata,
                kid: kao.kid,
                splitId: kao.sid,
                ephemeralPublicKey: kao.ephemeralPublicKey,
            )

            let wrapper = StandardKeyAccessObjectWrapper(
                keyAccessObjectId: "kao-\(index)",
                keyAccessObject: accessObject,
            )
            wrappers.append(wrapper)
        }

        // Detect algorithm from first key access entry (all should use same algorithm)
        let algorithm: RewrapAlgorithm = keyAccessEntries.first
            .map { RewrapAlgorithm.from(accessType: $0.type) } ?? .rsa2048

        return StandardPolicyRequest(
            keyAccessObjects: wrappers,
            policy: Policy(id: requestID, body: policyBody),
            algorithm: algorithm.rawValue,
        )
    }

    /// Rewraps a standard TDF's key access object(s) at the KAS and unwraps the
    /// returned session-wrapped DEK locally, with an ephemeral client key of the
    /// kind the key access object needs: ML-KEM-1024 for `mlkem-wrapped`, else
    /// P-256, whose KEK uses the standard-TDF HKDF salt (`standardTDFSessionSalt`),
    /// not the NanoTDF salt `unwrapKey` defaults to.
    ///
    /// The manifest must hold a single key split: every key access object shares
    /// one split ID (`sid`, absent counts as one ID), so any of them yields the
    /// whole DEK and the first returned is used. A split-key manifest throws
    /// `KASRewrapError.invalidTDFRequest` before any request is sent — call
    /// `rewrapAndUnwrapTDFShares` at each KAS and pass the shares to
    /// `TDFDecryptor.decrypt(container:keyShares:)`. With no key access object for this KAS,
    /// `rewrapTDF` throws `KASRewrapError.invalidTDFRequest`. A permit to a P-256
    /// client key without a session public key throws `KASRewrapError.missingSessionKey`; a wrapped
    /// key that fails to open (wrong salt, wrong client key, corrupt bytes)
    /// throws `KASRewrapError.keyUnwrapFailed`.
    /// - Parameter manifest: The parsed TDF manifest containing key access entries.
    /// - Returns: The data encryption key for the TDF payload.
    public func rewrapAndUnwrapTDF(manifest: TDFManifest) async throws -> SymmetricKey {
        let splitIDs = Set(manifest.encryptionInformation.keyAccess.map { $0.sid ?? "" })
        guard splitIDs.count <= 1 else {
            throw KASRewrapError.invalidTDFRequest(
                "Split-key manifest (\(splitIDs.count) splits): use rewrapAndUnwrapTDFShares at each KAS and TDFDecryptor.decrypt(container:keyShares:)",
            )
        }
        let shares = try await rewrapAndUnwrapTDFShares(manifest: manifest)
        guard let first = shares.first else {
            throw KASRewrapError.emptyResponse
        }
        return first.key
    }

    /// The manifest's key access objects held by this client's KAS (matched by
    /// scheme, host, effective port and normalized path, with `/kas` the same
    /// as no path), in manifest order. `keyAccessObjects(in:for:)` gives the ones
    /// one Rewrap sends.
    /// - Parameter manifest: The parsed TDF manifest containing key access entries.
    public func keyAccessObjects(in manifest: TDFManifest) -> [TDFKeyAccessObject] {
        manifest.encryptionInformation.keyAccess.filter { matchesKasURL($0.url) }
    }

    /// Rewraps every key access object this KAS holds and unwraps each returned
    /// key with the session key, tagged with its object's split ID. For a
    /// split-key manifest, collect shares from every KAS and pass them to
    /// `TDFDecryptor.decrypt(container:keyShares:)`.
    ///
    /// `mlkem-wrapped` objects are rewrapped with an ML-KEM-1024 session key and
    /// the rest with a P-256 one, so a manifest with both makes two requests. A
    /// split with an `mlkem-wrapped` object at this KAS is only rewrapped through it.
    /// - Parameter manifest: The parsed TDF manifest containing key access entries.
    /// - Returns: One share per key access object sent to this KAS.
    public func rewrapAndUnwrapTDFShares(manifest: TDFManifest) async throws -> [TDFKeyShare] {
        let (mlkem, classical) = Self.partitionBySessionKey(keyAccessObjects(in: manifest))
        var shares: [TDFKeyShare] = []
        if !mlkem.isEmpty {
            shares = try await rewrapAndUnwrapMLKEMShares(manifest: manifest, entries: mlkem)
        }
        if !classical.isEmpty || mlkem.isEmpty {
            shares += try await rewrapAndUnwrapClassicalShares(manifest: manifest, entries: classical)
        }
        return shares
    }

    private func rewrapAndUnwrapClassicalShares(
        manifest: TDFManifest,
        entries: [TDFKeyAccessObject],
    ) async throws -> [TDFKeyShare] {
        let clientPrivateKey = P256.KeyAgreement.PrivateKey()
        let result = try await rewrapTDF(
            manifest: manifest, keyAccessEntries: entries, clientPrivateKey: clientPrivateKey,
        )

        guard let sessionPEM = result.sessionPublicKeyPEM, !sessionPEM.isEmpty else {
            throw KASRewrapError.missingSessionKey
        }

        do {
            let sessionPublicKey = try Self.validateEcPublicKeyPEM(sessionPEM).key
            guard case let .p256(p256SessionKey) = sessionPublicKey else {
                throw KASRewrapError.invalidEcPublicKey("Expected P-256 session public key")
            }
            // Derive the session KEK once for the entire response instead of per share.
            let sessionKEK = try clientPrivateKey
                .sharedSecretFromKeyAgreement(with: p256SessionKey)
                .hkdfDerivedSymmetricKey(
                    using: SHA256.self,
                    salt: Self.standardTDFSessionSalt,
                    sharedInfo: Data(),
                    outputByteCount: 32,
                )
            return try Self.shares(in: result, entries: entries) {
                try Self.unwrapKey(wrappedKey: $0, sessionKEK: sessionKEK)
            }
        } catch let error as KASRewrapError {
            throw error
        } catch {
            throw KASRewrapError.keyUnwrapFailed(String(describing: error))
        }
    }

    /// The shares in a rewrap result, opened with `unwrap` and tagged with their
    /// entry's split ID, in entry order.
    static func shares(
        in result: TDFKASRewrapResult,
        entries: [TDFKeyAccessObject],
        unwrap: (Data) throws -> SymmetricKey,
    ) throws -> [TDFKeyShare] {
        // Validate `kao-<index>` prefix, bounds, and sort numerically (not lexicographically).
        let indexedResults: [(index: Int, wrappedKey: Data)] = try result.wrappedKeys.map { objectID, wrappedKey in
            guard objectID.hasPrefix("kao-"),
                  let index = Int(objectID.dropFirst("kao-".count)),
                  entries.indices.contains(index)
            else {
                throw KASRewrapError.invalidResponse
            }
            return (index: index, wrappedKey: wrappedKey)
        }
        return try indexedResults.sorted { $0.index < $1.index }.map { entry in
            try TDFKeyShare(sid: entries[entry.index].sid, key: unwrap(entry.wrappedKey))
        }
    }

    // MARK: - KAS Public Key Fetching

    /// Fetch the KAS EC public key for NanoTDF encryption
    /// - Parameter algorithm: The EC algorithm to request (defaults to P-256/secp256r1)
    /// - Returns: KasEcPublicKeyResult containing the validated compressed key and metadata
    /// - Throws: KASRewrapError if fetching or validation fails
    public func fetchKasEcPublicKey(
        algorithm: RewrapAlgorithm = .ecP256,
    ) async throws -> KasEcPublicKeyResult {
        // Validate algorithm is EC-based
        guard algorithm == .ecP256 || algorithm == .ecP384 || algorithm == .ecP521 else {
            throw KASRewrapError.unsupportedKeyAlgorithm(algorithm.rawValue)
        }
        let keyResponse = try await fetchKasPublicKey(algorithm: algorithm)

        // Validate and parse the PEM
        let result = try Self.validateEcPublicKeyPEM(keyResponse.publicKey, expectedAlgorithm: algorithm)

        return KasEcPublicKeyResult(
            compressedKey: result.compressedKey,
            pem: keyResponse.publicKey,
            kid: keyResponse.kid,
            key: result.key,
        )
    }

    /// Fetches the KAS's public key for `algorithm` without checking its kind.
    func fetchKasPublicKey(algorithm: RewrapAlgorithm) async throws -> KasEcPublicKeyResponse {
        var request: URLRequest
        switch endpoints.transport {
        case .connect:
            // ConnectRPC PublicKey RPC: POST the PublicKeyRequest message as JSON.
            // `algorithm` is a request-message field (Go opentdf/platform proto).
            guard let url = URL(string: endpoints.publicKeyURL) else {
                throw KASRewrapError.keyFetchFailed("Invalid public key URL: \(endpoints.publicKeyURL)")
            }
            request = URLRequest(url: url)
            request.httpMethod = "POST"
            request.timeoutInterval = 30
            request.addValue("Bearer \(oauthToken)", forHTTPHeaderField: "Authorization")
            request.addValue("application/json", forHTTPHeaderField: "Content-Type")
            request.addValue("application/json", forHTTPHeaderField: "Accept")
            request.addValue("1", forHTTPHeaderField: "Connect-Protocol-Version")
            request.httpBody = try JSONEncoder().encode(["algorithm": algorithm.rawValue])
        case .legacyRest:
            guard var components = URLComponents(string: endpoints.publicKeyURL) else {
                throw KASRewrapError.keyFetchFailed("Invalid public key URL: \(endpoints.publicKeyURL)")
            }
            components.queryItems = [URLQueryItem(name: "algorithm", value: algorithm.rawValue)]
            guard let requestURL = components.url else {
                throw KASRewrapError.keyFetchFailed("Failed to construct KAS public key URL")
            }
            request = URLRequest(url: requestURL)
            request.httpMethod = "GET"
            request.timeoutInterval = 30
            request.addValue("Bearer \(oauthToken)", forHTTPHeaderField: "Authorization")
            request.addValue("application/json", forHTTPHeaderField: "Accept")
        }
        request.assumesHTTP3Capable = true // KAS advertises alt-svc: h3; falls back to HTTP/2

        let (data, httpResponse) = try await transport.send(request)

        switch httpResponse.statusCode {
        case 200:
            do {
                return try JSONDecoder().decode(KasEcPublicKeyResponse.self, from: data)
            } catch {
                throw KASRewrapError.keyFetchFailed("Failed to parse response: \(error.localizedDescription)")
            }
        case 401:
            let message = String(data: data, encoding: .utf8)
            throw KASRewrapError.authenticationFailed(message)
        case 403:
            let message = String(data: data, encoding: .utf8)
            throw KASRewrapError.accessDenied(message ?? "Forbidden")
        case 404:
            throw KASRewrapError.keyFetchFailed("KAS public key endpoint not found")
        default:
            let message = String(data: data, encoding: .utf8)
            throw KASRewrapError.httpError(httpResponse.statusCode, message)
        }
    }

    /// Validate a PEM-encoded EC public key and extract the compressed representation.
    /// - Parameters:
    ///   - pem: PEM-encoded public key string
    ///   - expectedAlgorithm: The expected EC algorithm (P-256, P-384, or P-521)
    /// - Returns: Tuple containing compressed key data and a typed CryptoKit public key
    /// - Throws: KASRewrapError if validation or parsing fails
    public static func validateEcPublicKeyPEM(
        _ pem: String,
        expectedAlgorithm: RewrapAlgorithm = .ecP256,
    ) throws -> (compressedKey: Data, key: KasEcPublicKey) {
        // Validate algorithm is EC-based
        guard expectedAlgorithm == .ecP256 || expectedAlgorithm == .ecP384 || expectedAlgorithm == .ecP521 else {
            throw KASRewrapError.unsupportedKeyAlgorithm(expectedAlgorithm.rawValue)
        }

        // Normalize line endings and trim whitespace
        let normalizedPEM = pem
            .replacingOccurrences(of: "\r\n", with: "\n")
            .replacingOccurrences(of: "\r", with: "\n")
            .trimmingCharacters(in: .whitespacesAndNewlines)

        // Support multiple PEM header formats
        let beginMarkers = [
            "-----BEGIN PUBLIC KEY-----",
            "-----BEGIN EC PUBLIC KEY-----",
            "-----BEGIN ECDSA PUBLIC KEY-----",
        ]
        let endMarkers = [
            "-----END PUBLIC KEY-----",
            "-----END EC PUBLIC KEY-----",
            "-----END ECDSA PUBLIC KEY-----",
        ]

        // Extract base64 content by removing all markers
        var base64Content = normalizedPEM
        for marker in beginMarkers + endMarkers {
            base64Content = base64Content.replacingOccurrences(of: marker, with: "")
        }

        // Remove all whitespace and newlines
        base64Content = base64Content.components(separatedBy: .whitespacesAndNewlines).joined()

        // Validate we have content
        guard !base64Content.isEmpty else {
            throw KASRewrapError.invalidEcPublicKey("Empty PEM content")
        }

        // Decode base64
        guard let keyData = Data(base64Encoded: base64Content) else {
            throw KASRewrapError.invalidEcPublicKey("Invalid base64 encoding")
        }

        // Parse the key according to the expected curve and format.
        do {
            switch expectedAlgorithm {
            case .ecP256:
                let publicKey = try parseP256PublicKey(keyData: keyData)
                let compressedKey = publicKey.compressedRepresentation
                try validateCompressedPoint(compressedKey, expectedSize: 33)
                return (compressedKey, .p256(publicKey))
            case .ecP384:
                let publicKey = try parseP384PublicKey(keyData: keyData)
                let compressedKey = publicKey.compressedRepresentation
                try validateCompressedPoint(compressedKey, expectedSize: 49)
                return (compressedKey, .p384(publicKey))
            case .ecP521:
                let publicKey = try parseP521PublicKey(keyData: keyData)
                let compressedKey = publicKey.compressedRepresentation
                try validateCompressedPoint(compressedKey, expectedSize: 67)
                return (compressedKey, .p521(publicKey))
            default:
                throw KASRewrapError.unsupportedKeyAlgorithm(expectedAlgorithm.rawValue)
            }
        } catch let error as KASRewrapError {
            throw error
        } catch {
            throw KASRewrapError.invalidEcPublicKey("Failed to parse key: \(error.localizedDescription)")
        }
    }

    /// Parse a P-256 public key from raw SEC1 (compressed/uncompressed) or SPKI DER data.
    private static func parseP256PublicKey(keyData: Data) throws -> P256.KeyAgreement.PublicKey {
        if keyData.count == 65, keyData[0] == 0x04 {
            try P256.KeyAgreement.PublicKey(x963Representation: keyData)
        } else if keyData.count == 33, keyData[0] == 0x02 || keyData[0] == 0x03 {
            try P256.KeyAgreement.PublicKey(compressedRepresentation: keyData)
        } else {
            try P256.KeyAgreement.PublicKey(derRepresentation: keyData)
        }
    }

    /// Parse a P-384 public key from raw SEC1 (compressed/uncompressed) or SPKI DER data.
    private static func parseP384PublicKey(keyData: Data) throws -> P384.KeyAgreement.PublicKey {
        if keyData.count == 97, keyData[0] == 0x04 {
            try P384.KeyAgreement.PublicKey(x963Representation: keyData)
        } else if keyData.count == 49, keyData[0] == 0x02 || keyData[0] == 0x03 {
            try P384.KeyAgreement.PublicKey(compressedRepresentation: keyData)
        } else {
            try P384.KeyAgreement.PublicKey(derRepresentation: keyData)
        }
    }

    /// Parse a P-521 public key from raw SEC1 (compressed/uncompressed) or SPKI DER data.
    private static func parseP521PublicKey(keyData: Data) throws -> P521.KeyAgreement.PublicKey {
        if keyData.count == 133, keyData[0] == 0x04 {
            try P521.KeyAgreement.PublicKey(x963Representation: keyData)
        } else if keyData.count == 67, keyData[0] == 0x02 || keyData[0] == 0x03 {
            try P521.KeyAgreement.PublicKey(compressedRepresentation: keyData)
        } else {
            try P521.KeyAgreement.PublicKey(derRepresentation: keyData)
        }
    }

    /// Validate that compressed key bytes start with a valid point prefix and have the expected size.
    private static func validateCompressedPoint(_ compressedKey: Data, expectedSize: Int) throws {
        guard compressedKey.count == expectedSize else {
            throw KASRewrapError.invalidEcPublicKey(
                "Invalid compressed key size: \(compressedKey.count), expected \(expectedSize)",
            )
        }
        guard compressedKey[0] == 0x02 || compressedKey[0] == 0x03 else {
            throw KASRewrapError.invalidEcPublicKey(
                "Invalid compressed point prefix: 0x\(String(format: "%02x", compressedKey[0]))",
            )
        }
    }

    // MARK: - Private Helpers

    /// The HTTP body of a Rewrap call: `{"signed_request_token": <ES256 JWT over requestBody>}`.
    func signedRewrapBody(requestBody: Data, signingKey: P256.Signing.PrivateKey) throws -> Data {
        let now = Int(now().timeIntervalSince1970)
        let signedToken = try createSignedJWT(
            requestBody: requestBody, signingKey: signingKey, issuedAt: now, expiresAt: now + 60,
        )
        return try JSONEncoder().encode(SignedRewrapRequest(signed_request_token: signedToken))
    }

    /// Curve-aware signed Rewrap HTTP body (ES256/ES384/ES512 matching `curve`).
    func signedRewrapBody(requestBody: Data, privateKeyData: Data, curve: Curve) throws -> Data {
        let now = Int(Date().timeIntervalSince1970)
        let signedToken = try createSignedJWT(
            requestBody: requestBody,
            privateKeyData: privateKeyData,
            curve: curve,
            issuedAt: now,
            expiresAt: now + 60,
        )
        return try JSONEncoder().encode(SignedRewrapRequest(signed_request_token: signedToken))
    }

    /// A bearer-authenticated POST of `body` to the resolved rewrap endpoint.
    func rewrapURLRequest(body: Data) throws -> URLRequest {
        guard let rewrapEndpoint = URL(string: endpoints.rewrapURL) else {
            throw KASRewrapError.invalidTDFRequest("Invalid rewrap URL: \(endpoints.rewrapURL)")
        }
        var request = URLRequest(url: rewrapEndpoint)
        request.httpMethod = "POST"
        request.timeoutInterval = 30
        request.assumesHTTP3Capable = true // KAS advertises alt-svc: h3; falls back to HTTP/2
        request.addValue("Bearer \(oauthToken)", forHTTPHeaderField: "Authorization")
        request.addValue("application/json", forHTTPHeaderField: "Content-Type")
        if endpoints.transport == .connect {
            request.addValue("1", forHTTPHeaderField: "Connect-Protocol-Version")
        }
        request.httpBody = body
        return request
    }

    /// Resolve the request-body KAS url for a NanoTDF rewrap from the parsed
    /// header's resource locator, falling back to the configured identity.
    private func resolveNanoKasURL(_ parsedHeader: Header) -> String {
        let locator = parsedHeader.kas
        let scheme: String? = switch locator.protocolEnum {
        case .http: "http"
        case .https: "https"
        default: nil
        }
        if let scheme, !locator.body.isEmpty {
            return "\(scheme)://\(locator.body)"
        }
        return kasIdentityURL
    }

    /// Map a non-2xx rewrap response to a KASRewrapError, enriching the message
    /// from a Connect error envelope when present.
    func mapRewrapHTTPError(status: Int, data: Data) -> KASRewrapError {
        let body = String(data: data, encoding: .utf8) ?? ""
        let detail = parseConnectError(body).map { "\($0.code): \($0.message)" }
            ?? (body.isEmpty ? "HTTP \(status)" : body)
        switch status {
        case 401: return .authenticationFailed(detail)
        case 403: return .accessDenied(detail)
        default: return .httpError(status, detail)
        }
    }

    /// Whether a key access object's URL names this client's KAS: scheme and host
    /// (case-insensitive), effective port, and normalized path. A platform KAS and
    /// owner KASs share one host, so the path decides.
    private func matchesKasURL(_ otherURLString: String) -> Bool {
        guard let base = parsedKasIdentity,
              let otherURL = URL(string: otherURLString),
              let otherScheme = otherURL.scheme?.lowercased(),
              let otherHost = otherURL.host?.lowercased(),
              base.scheme == otherScheme, base.host == otherHost
        else {
            return false
        }
        return base.port == Self.effectivePort(for: otherURL)
            && base.normalizedPath == Self.normalizedKasPath(otherURL)
    }

    /// A KAS URL's path for matching: percent-encoded unreserved characters
    /// decoded and other escapes upper-cased (RFC 3986 §6.2.2), trailing `/`
    /// trimmed (case kept), and `/kas` the same as no path, because a platform
    /// KAS is served at `<platform>/kas` for REST and at the root for Connect,
    /// and discovery reports it without one.
    static func normalizedKasPath(_ url: URL) -> String {
        var path = normalizedPercentEncoding(url.path(percentEncoded: true))
        while path.hasSuffix("/") {
            path.removeLast()
        }
        return path == "/kas" ? "" : path
    }

    /// Decodes `%XX` escapes of unreserved characters (`A–Z a–z 0–9 - . _ ~`)
    /// and upper-cases the hex of the rest, which stay encoded (an encoded `/`
    /// is not a path separator).
    static func normalizedPercentEncoding(_ path: String) -> String {
        let hexUpper: [UInt8] = [
            0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37,
            0x38, 0x39, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46,
        ]
        @inline(__always)
        func hexNibble(_ byte: UInt8) -> UInt8? {
            switch byte {
            case 0x30 ... 0x39: byte - 0x30
            case 0x41 ... 0x46: byte - 0x41 + 10
            case 0x61 ... 0x66: byte - 0x61 + 10
            default: nil
            }
        }
        @inline(__always)
        func isUnreserved(_ byte: UInt8) -> Bool {
            switch byte {
            case 0x41 ... 0x5A, 0x61 ... 0x7A, 0x30 ... 0x39, 0x2D, 0x2E, 0x5F, 0x7E:
                true
            default:
                false
            }
        }

        let utf8 = Array(path.utf8)
        var out = [UInt8]()
        out.reserveCapacity(utf8.count)
        var i = 0
        while i < utf8.count {
            let byte = utf8[i]
            if byte == 0x25, i + 2 < utf8.count,
               let hi = hexNibble(utf8[i + 1]),
               let lo = hexNibble(utf8[i + 2])
            {
                let decoded = (hi << 4) | lo
                if isUnreserved(decoded) {
                    out.append(decoded)
                } else {
                    out.append(0x25)
                    out.append(hexUpper[Int(hi)])
                    out.append(hexUpper[Int(lo)])
                }
                i += 3
            } else {
                out.append(byte)
                i += 1
            }
        }
        return String(decoding: out, as: UTF8.self)
    }

    func effectivePort(for url: URL) -> Int {
        Self.effectivePort(for: url)
    }

    static func effectivePort(for url: URL) -> Int {
        if let explicitPort = url.port {
            return explicitPort
        }
        switch url.scheme?.lowercased() {
        case "https":
            return 443
        case "http":
            return 80
        default:
            return 0
        }
    }

    /// Decrypt the wrapped key using ECDH and the session key
    /// - Parameters:
    ///   - wrappedKey: The wrapped key from KAS response
    ///   - sessionPublicKey: The session public key from KAS response
    ///   - clientPrivateKey: The client's ephemeral private key
    ///   - salt: HKDF salt for session key derivation. Pass `nil` to use the default
    ///           NanoTDF v12 salt (matching KAS behavior). For Standard TDF pass
    ///           `standardTDFSessionSalt` (`SHA256("TDF")`), or use `rewrapAndUnwrapTDF`
    ///           which does so for you.
    /// - Returns: The decrypted symmetric key
    public static func unwrapKey(
        wrappedKey: Data,
        sessionPublicKey: Data,
        clientPrivateKey: Data,
        salt: Data? = nil,
    ) throws -> SymmetricKey {
        let sharedSecret: SharedSecret
        switch (sessionPublicKey.count, clientPrivateKey.count) {
        case (33, 32):
            let pub = try P256.KeyAgreement.PublicKey(compressedRepresentation: sessionPublicKey)
            let priv = try P256.KeyAgreement.PrivateKey(rawRepresentation: clientPrivateKey)
            sharedSecret = try priv.sharedSecretFromKeyAgreement(with: pub)
        case (49, 48):
            let pub = try P384.KeyAgreement.PublicKey(compressedRepresentation: sessionPublicKey)
            let priv = try P384.KeyAgreement.PrivateKey(rawRepresentation: clientPrivateKey)
            sharedSecret = try priv.sharedSecretFromKeyAgreement(with: pub)
        case (67, 66):
            let pub = try P521.KeyAgreement.PublicKey(compressedRepresentation: sessionPublicKey)
            let priv = try P521.KeyAgreement.PrivateKey(rawRepresentation: clientPrivateKey)
            sharedSecret = try priv.sharedSecretFromKeyAgreement(with: pub)
        default:
            // Fall through to P-256 so invalid key lengths surface CryptoKitError as existing tests expect
            let pub = try P256.KeyAgreement.PublicKey(compressedRepresentation: sessionPublicKey)
            let priv = try P256.KeyAgreement.PrivateKey(rawRepresentation: clientPrivateKey)
            sharedSecret = try priv.sharedSecretFromKeyAgreement(with: pub)
        }
        return try unwrapKey(wrappedKey: wrappedKey, sharedSecret: sharedSecret, salt: salt)
    }

    /// `unwrapKey` with the keys as CryptoKit values, so no caller has to make a
    /// raw copy of the private key to call it.
    static func unwrapKey(
        wrappedKey: Data,
        sessionPublicKey publicKey: P256.KeyAgreement.PublicKey,
        clientPrivateKey privateKey: P256.KeyAgreement.PrivateKey,
        salt: Data?,
    ) throws -> SymmetricKey {
        let sharedSecret = try privateKey.sharedSecretFromKeyAgreement(with: publicKey)
        return try unwrapKey(wrappedKey: wrappedKey, sharedSecret: sharedSecret, salt: salt)
    }

    private static func unwrapKey(
        wrappedKey: Data,
        sharedSecret: SharedSecret,
        salt: Data?,
    ) throws -> SymmetricKey {
        // Derive symmetric key using HKDF
        // Default to NanoTDF v12 salt (matches KAS rewrap_dek session key derivation)
        let hkdfSalt = salt ?? CryptoConstants.hkdfSalt
        let symmetricKey = sharedSecret.hkdfDerivedSymmetricKey(
            using: SHA256.self,
            salt: hkdfSalt,
            sharedInfo: Data(),
            outputByteCount: 32,
        )
        return try unwrapKey(wrappedKey: wrappedKey, sessionKEK: symmetricKey)
    }

    static func unwrapKey(
        wrappedKey: Data,
        sessionKEK: SymmetricKey,
    ) throws -> SymmetricKey {
        // Decrypt the wrapped key
        // The wrapped key format from platform is: nonce (12 bytes) + ciphertext + tag (16 bytes)
        // The platform KAS always uses 128-bit (16-byte) tags, so CryptoKit works here
        guard wrappedKey.count > 28 else { // 12 nonce + at least 16 tag
            throw KASRewrapError.invalidWrappedKeyFormat
        }

        // Use the SealedBox combined initializer which expects nonce+ciphertext+tag
        let sealedBox = try AES.GCM.SealedBox(combined: wrappedKey)
        var decryptedKey = try AES.GCM.open(sealedBox, using: sessionKEK)
        defer {
            decryptedKey.secureZero()
        }
        return SymmetricKey(data: decryptedKey)
    }

    /// Convert a compressed EC public key (33 bytes P-256, 49 bytes P-384, or 67 bytes P-521)
    /// to PEM (SubjectPublicKeyInfo) format.
    public static func pemRepresentation(compressedPublicKey: Data) throws -> String {
        let derData: Data
        switch compressedPublicKey.count {
        case 33:
            derData = try P256.KeyAgreement.PublicKey(compressedRepresentation: compressedPublicKey).derRepresentation
        case 49:
            derData = try P384.KeyAgreement.PublicKey(compressedRepresentation: compressedPublicKey).derRepresentation
        case 67:
            derData = try P521.KeyAgreement.PublicKey(compressedRepresentation: compressedPublicKey).derRepresentation
        default:
            throw KASRewrapError.invalidEcPublicKey("Expected compressed EC key (33, 49, or 67 bytes), got \(compressedPublicKey.count)")
        }

        let base64String = derData.base64EncodedString(options: [
            .lineLength64Characters,
            .endLineWithLineFeed,
        ])

        return """
        -----BEGIN PUBLIC KEY-----
        \(base64String)
        -----END PUBLIC KEY-----
        """
    }

    /// Extract compressed EC public key from PEM format for the expected curve.
    private func extractCompressedKeyFromPEM(
        _ pem: String,
        expectedAlgorithm: RewrapAlgorithm = .ecP256,
    ) throws -> Data {
        do {
            return try Self.validateEcPublicKeyPEM(pem, expectedAlgorithm: expectedAlgorithm).compressedKey
        } catch let KASRewrapError.invalidEcPublicKey(reason) {
            throw KASRewrapError.pemParsingFailed(reason)
        }
    }

    /// Create a signed JWT using ES256/ES384/ES512 matching `curve`.
    func createSignedJWT(
        requestBody: Data,
        privateKeyData: Data,
        curve: Curve,
        issuedAt: Int,
        expiresAt: Int,
    ) throws -> String {
        let alg = switch curve {
        case .secp256r1: "ES256"
        case .secp384r1: "ES384"
        case .secp521r1: "ES512"
        }
        return try createSignedJWT(alg: alg, requestBody: requestBody, issuedAt: issuedAt, expiresAt: expiresAt) { signingInput in
            switch curve {
            case .secp256r1:
                try P256.Signing.PrivateKey(rawRepresentation: privateKeyData).signature(for: signingInput).rawRepresentation
            case .secp384r1:
                try P384.Signing.PrivateKey(rawRepresentation: privateKeyData).signature(for: signingInput).rawRepresentation
            case .secp521r1:
                try P521.Signing.PrivateKey(rawRepresentation: privateKeyData).signature(for: signingInput).rawRepresentation
            }
        }
    }

    /// Create a signed JWT using ES256 algorithm
    /// - Parameters:
    ///   - requestBody: The request body data to include in claims
    ///   - signingKey: P256 private key for signing
    ///   - issuedAt: The `iat` claim, Unix seconds
    ///   - expiresAt: The `exp` claim, Unix seconds
    /// - Returns: Signed JWT string in format header.payload.signature
    func createSignedJWT(
        requestBody: Data,
        signingKey: P256.Signing.PrivateKey,
        issuedAt: Int,
        expiresAt: Int,
    ) throws -> String {
        try createSignedJWT(alg: "ES256", requestBody: requestBody, issuedAt: issuedAt, expiresAt: expiresAt) { signingInput in
            try signingKey.signature(for: signingInput).rawRepresentation
        }
    }

    private func createSignedJWT(
        alg: String,
        requestBody: Data,
        issuedAt: Int,
        expiresAt: Int,
        sign: (Data) throws -> Data,
    ) throws -> String {
        let headerJSON = try JSONSerialization.data(withJSONObject: ["alg": alg, "typ": "JWT"])
        let headerBase64 = headerJSON.base64URLEncodedString()

        let requestBodyString = String(data: requestBody, encoding: .utf8) ?? ""
        let claims: [String: Any] = [
            "requestBody": requestBodyString,
            "iat": issuedAt,
            "exp": expiresAt,
        ]
        let claimsJSON = try JSONSerialization.data(withJSONObject: claims)
        let claimsBase64 = claimsJSON.base64URLEncodedString()

        let signingInput = Data("\(headerBase64).\(claimsBase64)".utf8)
        let signatureBase64 = try sign(signingInput).base64URLEncodedString()
        return "\(headerBase64).\(claimsBase64).\(signatureBase64)"
    }
}

public struct TDFKASRewrapResult {
    public let wrappedKeys: [String: Data]
    public let sessionPublicKeyPEM: String?
}

/// Errors specific to KAS rewrap operations
public enum KASRewrapError: Error, CustomStringConvertible {
    case invalidResponse
    case emptyResponse
    case accessDenied(String)
    case authenticationFailed(String?)
    case missingWrappedKey
    case missingSessionKey
    case invalidWrappedKeyFormat
    case pemParsingFailed(String)
    case jwtSigningFailed(Error)
    case httpError(Int, String?)
    case invalidTDFRequest(String)
    case keyFetchFailed(String)
    case invalidEcPublicKey(String)
    case unsupportedKeyAlgorithm(String)
    /// `rewrapAndUnwrapTDF` needs exactly one wrapped key; carries the count returned.
    case multipleWrappedKeys(Int)
    /// Local unwrap of the session-wrapped key failed (wrong salt/key, corrupt bytes).
    case keyUnwrapFailed(String)
    /// `prepareRewrap` options are unusable (a past `expiresAt`, an extension
    /// that is not JSON or that reuses a standard `requestBody` member name).
    case invalidRewrapOptions(String)
    /// A P-256 client key was given for an `mlkem-wrapped` key access object, whose
    /// key must not travel under a classical key; nothing was sent.
    case mlkemSessionKeyRequired
    /// A KAS answered `202` without a `Location` to poll.
    case pendingWithoutLocation
    /// A `202`'s `Location` is not on the KAS's origin; the bearer token is not
    /// sent there.
    case unsafeLocation(String)
    /// The manifest's policy is not base64 of a JSON object whose `uuid` is a
    /// hyphenated 8-4-4-4-12 UUID (see `TDFPolicyID`), which a KAS refuses;
    /// nothing was sent.
    case invalidPolicyID

    public var description: String {
        switch self {
        case .invalidResponse:
            "Invalid response from KAS server"
        case .emptyResponse:
            "Empty response from KAS server"
        case let .accessDenied(reason):
            "Access denied: \(reason)"
        case let .authenticationFailed(reason):
            "Authentication failed - check OAuth token" + (reason.map { ": \($0)" } ?? "")
        case .missingWrappedKey:
            "KAS response missing wrapped key"
        case .missingSessionKey:
            "KAS response missing session public key"
        case .invalidWrappedKeyFormat:
            "Invalid wrapped key format"
        case let .pemParsingFailed(reason):
            "PEM parsing failed: \(reason)"
        case let .jwtSigningFailed(error):
            "JWT signing failed: \(error.localizedDescription)"
        case let .httpError(code, message):
            "HTTP error \(code)" + (message.map { ": \($0)" } ?? "")
        case let .invalidTDFRequest(reason):
            "Invalid standard TDF rewrap request: \(reason)"
        case let .keyFetchFailed(reason):
            "Failed to fetch KAS public key: \(reason)"
        case let .invalidEcPublicKey(reason):
            "Invalid EC public key: \(reason)"
        case let .unsupportedKeyAlgorithm(algorithm):
            "Unsupported key algorithm: \(algorithm)"
        case let .multipleWrappedKeys(count):
            "Expected exactly one wrapped key from KAS, got \(count); split-key manifests need rewrapTDF and reconstruction"
        case let .keyUnwrapFailed(reason):
            "Failed to unwrap KAS session-wrapped key: \(reason)"
        case let .invalidRewrapOptions(reason):
            "Invalid rewrap options: \(reason)"
        case .mlkemSessionKeyRequired:
            "An mlkem-wrapped key access object needs an ML-KEM-1024 client key"
        case .pendingWithoutLocation:
            "KAS answered 202 without a Location to poll"
        case let .unsafeLocation(location):
            "Refusing to poll \(location.prefix(200)): not the KAS's origin"
        case .invalidPolicyID:
            "Policy 'uuid' is not a hyphenated UUID (8-4-4-4-12 hex digits); nothing was sent"
        }
    }
}

// Use the existing EphemeralKeyPair from KeyStore

/// Extension for base64URL encoding
extension Data {
    /// Decodes base64url, unpadded or padded; `nil` for anything else, including
    /// the standard alphabet's `+` and `/`.
    init?(base64URLEncoded text: some StringProtocol) {
        guard !text.contains("+"), !text.contains("/") else {
            return nil
        }
        var base64 = String(text).replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
        if base64.count % 4 != 0 {
            base64 += String(repeating: "=", count: 4 - base64.count % 4)
        }
        self.init(base64Encoded: base64)
    }

    func base64URLEncodedString() -> String {
        base64EncodedString()
            .replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
    }

    func hexEncodedString() -> String {
        hexString
    }
}
