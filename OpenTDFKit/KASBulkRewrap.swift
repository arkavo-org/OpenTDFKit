import CryptoKit
import Foundation

// MARK: - Public Types

/// The result of rewrapping one standard TDF in a bulk call.
public enum BulkRewrapOutcome: Sendable {
    /// The KAS permitted access; the value is the TDF's data encryption key.
    case permitted(SymmetricKey)
    /// The access decision denied this TDF's policy.
    case denied
    /// This TDF could not be rewrapped.
    case failed(BulkRewrapFailure)
    /// The call sent more than one request, and the one holding this TDF failed
    /// as a whole. The error is what the call throws when all its TDFs go in one
    /// request: a `BulkRewrapError`, or the transport's error.
    case requestFailed(any Error)
}

/// Why one TDF in a bulk rewrap failed. Carries no server text.
public enum BulkRewrapFailure: String, Sendable, Equatable, CustomStringConvertible {
    /// The manifest has no key access object for this client's KAS.
    case noKeyAccess
    /// The manifest splits its key across more than one split ID, so this KAS
    /// alone cannot yield the DEK. Use `rewrapAndUnwrapTDFShares` at each KAS.
    case splitKey
    /// The manifest's policy `uuid` is not a hyphenated 8-4-4-4-12 UUID (see
    /// `TDFPolicyID`), which a KAS refuses.
    case invalidPolicyID
    /// The manifest's policy or a wrapped key is not valid base64, or it has
    /// more `mlkem-wrapped` key access objects for this KAS than one request may
    /// carry (`BulkRewrapOptions.maxMLKEMKeyAccessObjectsPerRequest`).
    case invalidManifest
    /// The KAS returned no result for this TDF.
    case noResult
    /// The KAS answered with its generic "bad request": a policy binding or
    /// wrapped key that does not verify, which may indicate tampering.
    case tamperSuspected
    /// The KAS rejected the key access object for a stated, non-tamper reason
    /// (for example an unsupported key type or a malformed ephemeral key).
    case rejected
    /// The KAS permitted access but the returned key did not open with the
    /// session key.
    case unwrapFailed

    public var description: String {
        rawValue
    }
}

/// Limits for each Rewrap request a bulk rewrap sends.
public struct BulkRewrapOptions: Sendable {
    /// The KAS evaluates one request's policies in a single access decision
    /// capped at 1,000 resources; going over fails every key access object.
    public static let policyLimit = 1000
    /// Below the KAS's 4 MiB default request limit, with headroom.
    public static let defaultMaxRequestBodyBytes = 3 * 1024 * 1024
    /// The KAS refuses a request with more `mlkem-wrapped` key access objects
    /// than this, because each one costs it a KMS call.
    public static let defaultMaxMLKEMKeyAccessObjectsPerRequest = 8

    /// Largest signed HTTP body to send, in bytes. Lower it when a front
    /// proxy limits request size more tightly than the KAS.
    public let maxRequestBodyBytes: Int
    /// Most `mlkem-wrapped` key access objects to send in one request, counted
    /// across its policies as the KAS counts them. ML-KEM TDFs are split into
    /// as many requests as it takes to stay within it; a TDF that alone has
    /// more fails with `.invalidManifest` and is not sent. Change it only to
    /// match a KAS with another cap.
    public let maxMLKEMKeyAccessObjectsPerRequest: Int

    /// - Parameters:
    ///   - maxRequestBodyBytes: Measured on the signed body that would be sent.
    ///   - maxMLKEMKeyAccessObjectsPerRequest: The KAS's per-request cap on
    ///     `mlkem-wrapped` key access objects. A value below 1 is taken as 1.
    public init(
        maxRequestBodyBytes: Int = BulkRewrapOptions.defaultMaxRequestBodyBytes,
        maxMLKEMKeyAccessObjectsPerRequest: Int = BulkRewrapOptions.defaultMaxMLKEMKeyAccessObjectsPerRequest,
    ) {
        self.maxRequestBodyBytes = maxRequestBodyBytes
        self.maxMLKEMKeyAccessObjectsPerRequest = max(1, maxMLKEMKeyAccessObjectsPerRequest)
    }
}

/// Why a bulk rewrap, or one of its requests, failed as a whole. Thrown when
/// the call fails as a whole, so no TDF has an outcome and the call can be
/// retried; carried by `BulkRewrapOutcome.requestFailed` when only some of its
/// requests fail. Carries no server text, so it is safe to log.
public enum BulkRewrapError: Error, Sendable, Equatable, CustomStringConvertible, LocalizedError {
    /// The KAS rejected the bearer token (HTTP 401).
    case authenticationFailed
    /// The KAS refused the call before evaluating any policy (HTTP 403).
    case forbidden
    /// Any other non-200 status, such as an unverifiable signed request (400)
    /// or a proxy's size limit (413).
    case httpError(Int)
    /// Every key access object failed with "could not perform access": the
    /// KAS could not reach its access decision service.
    case accessCheckUnavailable
    /// Every key access object failed with "invalid request": the KAS has EC
    /// rewrap disabled or could not use the client key.
    case requestRejected
    /// The KAS permitted keys but sent no session public key to open them.
    case missingSessionKey
    /// The response is not a rewrap response this client can read, or holds
    /// no result at all.
    case malformedResponse
    /// The configured rewrap URL is not a valid URL.
    case invalidEndpoint
    /// More P-256 TDFs to send than `BulkRewrapOptions.policyLimit`, which all
    /// go in one request (ML-KEM TDFs go in requests of their own and do not
    /// count); nothing was sent. Split the list and call once per part.
    case tooManyPolicies(Int)
    /// A signed request (its size in bytes) exceeds
    /// `BulkRewrapOptions.maxRequestBodyBytes`; nothing was sent. Split the
    /// list and call once per part.
    case requestTooLarge(Int)

    public var description: String {
        switch self {
        case .authenticationFailed: "Bulk rewrap: authentication failed (HTTP 401)"
        case .forbidden: "Bulk rewrap: call refused (HTTP 403)"
        case let .httpError(status): "Bulk rewrap: HTTP \(status)"
        case .accessCheckUnavailable: "Bulk rewrap: KAS could not perform the access check"
        case .requestRejected: "Bulk rewrap: KAS rejected the request for every key access object"
        case .missingSessionKey: "Bulk rewrap: KAS response missing session public key"
        case .malformedResponse: "Bulk rewrap: unreadable or empty KAS response"
        case .invalidEndpoint: "Bulk rewrap: invalid rewrap URL"
        case let .tooManyPolicies(count): "Bulk rewrap: \(count) TDFs exceed the \(BulkRewrapOptions.policyLimit)-policy limit"
        case let .requestTooLarge(bytes): "Bulk rewrap: \(bytes)-byte request exceeds the size limit"
        }
    }

    public var errorDescription: String? {
        description
    }
}

// MARK: - Bulk Rewrap

public extension KASRewrapClient {
    /// Rewraps many standard TDFs at this client's KAS, in as few Rewrap
    /// requests as the KAS's limits allow, and unwraps each permitted DEK.
    ///
    /// Each manifest is one policy request with its own id; its key access
    /// objects for this KAS are alternatives for one DEK (a split-key manifest
    /// fails with `.splitKey`). Manifests this KAS cannot answer fail locally
    /// and are not sent, as does one with more `mlkem-wrapped` key access
    /// objects than `options.maxMLKEMKeyAccessObjectsPerRequest`
    /// (`.invalidManifest`), which the KAS would refuse even alone.
    ///
    /// A TDF with an `mlkem-wrapped` key access object is rewrapped through it
    /// with an ML-KEM-1024 client key, the rest with a P-256 one. The P-256
    /// TDFs go in one request. The ML-KEM TDFs go in as many requests as it
    /// takes, filled in input order, to keep each within
    /// `options.maxMLKEMKeyAccessObjectsPerRequest` `mlkem-wrapped` key access
    /// objects: the KAS refuses more, as each costs it a KMS call. Requests go
    /// one at a time, the ML-KEM ones first, each with its own client key and
    /// freshly signed. Every request is built and checked before any is sent:
    /// more than `BulkRewrapOptions.policyLimit` P-256 TDFs, or a signed body
    /// over `options.maxRequestBodyBytes`, is refused with nothing sent, and
    /// the caller splits the list.
    ///
    /// Results are matched by policy and key access object id, not position.
    /// Each response's one session key is derived once and opens its results.
    /// The client keys exist only for the duration of the call.
    ///
    /// With one request, the outcome is all-or-nothing. With more, a request
    /// that fails as a whole gives its TDFs `.requestFailed` and the others'
    /// outcomes stand; the call throws only if every request fails with the
    /// same error.
    ///
    /// - Parameters:
    ///   - manifests: The TDFs to rewrap.
    ///   - options: Per-request limits.
    /// - Returns: One outcome per manifest, in input order.
    /// - Throws: `BulkRewrapError` when a request is over a limit, or when
    ///   the call fails as a whole (HTTP error, access check unavailable,
    ///   unreadable response), so the caller can retry rather than read it as
    ///   denials; errors from the transport propagate unchanged. With more
    ///   than one request, the call throws only when every one fails with the
    ///   same error (equal `BulkRewrapError`s, or transport errors with the
    ///   same domain and code), or when the task is cancelled, which sends no
    ///   further request.
    func rewrapAndUnwrapTDFs(
        _ manifests: [TDFManifest],
        options: BulkRewrapOptions = BulkRewrapOptions(),
    ) async throws -> [BulkRewrapOutcome] {
        var outcomes = [BulkRewrapOutcome?](repeating: nil, count: manifests.count)
        var mlkemEntries: [BulkEntry] = []
        var classicalEntries: [BulkEntry] = []
        for (index, manifest) in manifests.enumerated() {
            switch bulkEntry(for: manifest, index: index) {
            case let .ready(entry) where entry.mlkemKeyAccessObjectCount > options.maxMLKEMKeyAccessObjectsPerRequest:
                // The KAS would refuse even a request holding only this TDF.
                outcomes[index] = .failed(.invalidManifest)
            case let .ready(entry) where entry.usesMLKEM: mlkemEntries.append(entry)
            case let .ready(entry): classicalEntries.append(entry)
            case let .unsendable(reason): outcomes[index] = .failed(reason)
            }
        }
        guard classicalEntries.count <= BulkRewrapOptions.policyLimit else {
            throw BulkRewrapError.tooManyPolicies(classicalEntries.count)
        }

        // The ML-KEM requests, then the P-256 one.
        let groups = Self.mlkemRequestGroups(mlkemEntries, maxKeyAccessObjects: options.maxMLKEMKeyAccessObjectsPerRequest)
            + (classicalEntries.isEmpty ? [] : [classicalEntries])
        if !groups.isEmpty {
            // Every request is built and checked before any is sent.
            var batches: [(entries: [BulkEntry], clientKey: BulkClientKey)] = []
            var firstBody = Data()
            for group in groups {
                let clientKey: BulkClientKey = try group[0].usesMLKEM
                    ? .mlkem1024(MLKEM1024.PrivateKey()) : .p256(P256.KeyAgreement.PrivateKey())
                let body = try bulkRewrapBody(for: group, clientKey: clientKey)
                guard body.count <= options.maxRequestBodyBytes else {
                    throw BulkRewrapError.requestTooLarge(body.count)
                }
                if batches.isEmpty {
                    firstBody = body
                }
                batches.append((group, clientKey))
            }
            var failures: [any Error] = []
            for (position, batch) in batches.enumerated() {
                do {
                    let body: Data
                    if position == 0 {
                        body = firstBody
                    } else {
                        // Once the caller has cancelled, send no more: each ML-KEM
                        // request costs the KAS KMS calls.
                        try Task.checkCancellation()
                        // A signed request lives 60 s, which earlier ones may have used up.
                        body = try bulkRewrapBody(for: batch.entries, clientKey: batch.clientKey)
                    }
                    for (index, outcome) in try await sendBulkRewrap(
                        body: body, batch: batch.entries, clientKey: batch.clientKey,
                    ) {
                        outcomes[index] = outcome
                    }
                } catch {
                    if Task.isCancelled {
                        throw error
                    }
                    failures.append(error)
                    for entry in batch.entries {
                        outcomes[entry.index] = .requestFailed(error)
                    }
                }
            }
            if let first = failures.first, failures.count == batches.count,
               failures.allSatisfy({ isSameFailure($0, first) })
            {
                throw first
            }
        }
        return outcomes.map { $0 ?? .failed(.noResult) }
    }
}

/// Whether two requests failed alike: equal `BulkRewrapError`s, or transport errors
/// with the same domain and code. The call throws when every request fails alike.
private func isSameFailure(_ lhs: any Error, _ rhs: any Error) -> Bool {
    if let lhs = lhs as? BulkRewrapError {
        return lhs == rhs as? BulkRewrapError
    }
    let (lhs, rhs) = (lhs as NSError, rhs as NSError)
    return lhs.domain == rhs.domain && lhs.code == rhs.code
}

/// A manifest's policy request, or why it cannot be sent.
enum BulkEntryPreparation {
    case ready(BulkEntry)
    case unsendable(BulkRewrapFailure)
}

/// One manifest's policy request, ready to send.
struct BulkEntry {
    /// Position in the caller's input.
    let index: Int
    let request: KASRewrapClient.StandardPolicyRequest
    /// Whether it needs an ML-KEM-1024 client key; otherwise P-256.
    let usesMLKEM: Bool

    /// The request id (`policy-<index>`) that pairs this entry's results with
    /// it; not the Policy ID.
    var requestID: String {
        request.policy.id
    }

    /// Its `mlkem-wrapped` key access objects, as the KAS counts them against
    /// its per-request cap.
    var mlkemKeyAccessObjectCount: Int {
        request.keyAccessObjects.count { $0.keyAccessObject.keyType == TDFKeyAccessObject.AccessType.mlkemWrapped.rawValue }
    }
}

/// The client key of one bulk request.
private enum BulkClientKey {
    case p256(P256.KeyAgreement.PrivateKey)
    case mlkem1024(MLKEM1024.PrivateKey)
}

private let bulkEncoder: JSONEncoder = {
    let encoder = JSONEncoder()
    encoder.outputFormatting = [.withoutEscapingSlashes]
    return encoder
}()

/// The Rewrap response shape, tolerating the empty fields Connect JSON omits.
private struct BulkRewrapResponse: Decodable {
    struct PolicyResults: Decodable {
        let policyId: String
        let results: [KASRewrapClient.KASResult]

        private enum CodingKeys: String, CodingKey {
            case policyId, results
        }

        init(from decoder: Decoder) throws {
            let container = try decoder.container(keyedBy: CodingKeys.self)
            policyId = try container.decodeIfPresent(String.self, forKey: .policyId) ?? ""
            results = try container.decodeIfPresent([KASRewrapClient.KASResult].self, forKey: .results) ?? []
        }
    }

    let responses: [PolicyResults]
    let sessionPublicKey: String?

    private enum CodingKeys: String, CodingKey {
        case responses, sessionPublicKey
    }

    init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        responses = try container.decodeIfPresent([PolicyResults].self, forKey: .responses) ?? []
        sessionPublicKey = try container.decodeIfPresent(String.self, forKey: .sessionPublicKey)
    }
}

/// Substrings of the platform's serialized per-KAO errors
/// (`connect.NewError(code, status.Error(code, desc)).Error()`), anchored on
/// the gRPC code or description as the Go SDK does.
private enum KASResultError {
    static let permissionDenied = "PermissionDenied"
    static let genericBadRequest = "desc = bad request"
    static let accessCheckFailed = "desc = could not perform access"
    static let invalidRequest = "desc = invalid request"
}

extension KASRewrapClient {
    /// One bulk request's signed body. A P-256 client key also signs it; an ML-KEM
    /// key cannot, so the client's `signingKey` does.
    private func bulkRewrapBody(for entries: [BulkEntry], clientKey: BulkClientKey) throws -> Data {
        let clientPublicKeyPEM: String
        let requestSigningKey: P256.Signing.PrivateKey
        switch clientKey {
        case let .p256(key):
            clientPublicKeyPEM = key.publicKey.pemRepresentation
            requestSigningKey = try P256.Signing.PrivateKey(rawRepresentation: key.rawRepresentation)
        case let .mlkem1024(key):
            clientPublicKeyPEM = TDFCrypto.mlkem1024PublicKeyPEM(key.publicKey)
            requestSigningKey = signingKey
        }
        let unsigned = StandardUnsignedRewrapRequest(
            clientPublicKey: clientPublicKeyPEM,
            requests: entries.map(\.request),
        )
        return try signedRewrapBody(requestBody: bulkEncoder.encode(unsigned), signingKey: requestSigningKey)
    }

    /// Builds a manifest's policy request (id `policy-<index>`), or the reason
    /// it cannot be sent to this KAS.
    func bulkEntry(for manifest: TDFManifest, index: Int) -> BulkEntryPreparation {
        let (mlkem, classical) = Self.partitionBySessionKey(keyAccessObjects(in: manifest))
        let keyAccessEntries = mlkem.isEmpty ? classical : mlkem
        guard !keyAccessEntries.isEmpty else {
            return .unsendable(.noKeyAccess)
        }
        guard Set(manifest.encryptionInformation.keyAccess.map { $0.sid ?? "" }).count <= 1 else {
            return .unsendable(.splitKey)
        }
        let request: KASRewrapClient.StandardPolicyRequest
        do {
            request = try standardPolicyRequest(
                manifest: manifest,
                keyAccessEntries: keyAccessEntries,
                requestID: "policy-\(index)",
            )
        } catch KASRewrapError.invalidPolicyID {
            return .unsendable(.invalidPolicyID)
        } catch {
            return .unsendable(.invalidManifest)
        }
        return .ready(BulkEntry(index: index, request: request, usesMLKEM: !mlkem.isEmpty))
    }

    /// ML-KEM entries in input order, filled into requests of at most
    /// `maxKeyAccessObjects` `mlkem-wrapped` key access objects and
    /// `BulkRewrapOptions.policyLimit` policies. No entry may be over the first
    /// limit alone; none is split across requests.
    static func mlkemRequestGroups(_ entries: [BulkEntry], maxKeyAccessObjects: Int) -> [[BulkEntry]] {
        var groups: [[BulkEntry]] = []
        var group: [BulkEntry] = []
        var keyAccessObjects = 0
        for entry in entries {
            let count = entry.mlkemKeyAccessObjectCount
            if !group.isEmpty,
               keyAccessObjects + count > maxKeyAccessObjects || group.count == BulkRewrapOptions.policyLimit
            {
                groups.append(group)
                group = []
                keyAccessObjects = 0
            }
            group.append(entry)
            keyAccessObjects += count
        }
        if !group.isEmpty {
            groups.append(group)
        }
        return groups
    }

    /// Sends the Rewrap call and maps its results to input positions.
    private func sendBulkRewrap(
        body: Data,
        batch: [BulkEntry],
        clientKey: BulkClientKey,
    ) async throws -> [(Int, BulkRewrapOutcome)] {
        let request: URLRequest
        do {
            request = try rewrapURLRequest(body: body)
        } catch {
            throw BulkRewrapError.invalidEndpoint
        }
        let (data, httpResponse) = try await transport.send(request)
        switch httpResponse.statusCode {
        case 200: break
        case 401: throw BulkRewrapError.authenticationFailed
        case 403: throw BulkRewrapError.forbidden
        default: throw BulkRewrapError.httpError(httpResponse.statusCode)
        }
        guard let response = try? JSONDecoder().decode(BulkRewrapResponse.self, from: data) else {
            throw BulkRewrapError.malformedResponse
        }

        let allResults = response.responses.flatMap(\.results)
        guard !allResults.isEmpty else {
            throw BulkRewrapError.malformedResponse
        }
        // The KAS fails every KAO alike (`failAllKaos`) when the call as a whole cannot proceed.
        if allResults.allSatisfy({ $0.status != "permit" && $0.error?.contains(KASResultError.accessCheckFailed) == true }) {
            throw BulkRewrapError.accessCheckUnavailable
        }
        if allResults.allSatisfy({ $0.status != "permit" && $0.error?.contains(KASResultError.invalidRequest) == true }) {
            throw BulkRewrapError.requestRejected
        }

        var open: (Data) -> SymmetricKey? = { _ in nil }
        switch clientKey {
        case let .mlkem1024(clientKey):
            open = { try? TDFKAS.unwrap(wrappedKey: $0, receiverPrivateKey: clientKey) }
        case let .p256(clientKey) where allResults.contains(where: { $0.status == "permit" }):
            guard let pem = response.sessionPublicKey, !pem.isEmpty else {
                throw BulkRewrapError.missingSessionKey
            }
            guard case let .p256(sessionPublicKey)? = try? Self.validateEcPublicKeyPEM(pem).key,
                  let shared = try? clientKey.sharedSecretFromKeyAgreement(with: sessionPublicKey)
            else {
                throw BulkRewrapError.malformedResponse
            }
            let sessionKEK = shared.hkdfDerivedSymmetricKey(
                using: SHA256.self,
                salt: Self.standardTDFSessionSalt,
                sharedInfo: Data(),
                outputByteCount: 32,
            )
            open = { try? Self.unwrapKey(wrappedKey: $0, sessionKEK: sessionKEK) }
        case .p256:
            break
        }

        var resultsByPolicy: [String: [KASResult]] = [:]
        for policy in response.responses {
            resultsByPolicy[policy.policyId, default: []].append(contentsOf: policy.results)
        }
        return batch.map { entry in
            let sentIDs = Set(entry.request.keyAccessObjects.map(\.keyAccessObjectId))
            let results = (resultsByPolicy[entry.requestID] ?? []).filter { sentIDs.contains($0.keyAccessObjectId) }
            return (entry.index, Self.bulkOutcome(results, open: open))
        }
    }

    /// One TDF's outcome from its KAOs' results, which are alternatives for
    /// one DEK: any that opens is the DEK; tamper outranks a denial.
    private static func bulkOutcome(_ results: [KASResult], open: (Data) -> SymmetricKey?) -> BulkRewrapOutcome {
        guard !results.isEmpty else {
            return .failed(.noResult)
        }
        var tamper = false
        var denied = false
        var unwrapFailed = false
        for result in results {
            if result.status == "permit" {
                if let wrappedBase64 = result.kasWrappedKey ?? result.entityWrappedKey,
                   let wrapped = Data(base64Encoded: wrappedBase64),
                   let dek = open(wrapped)
                {
                    return .permitted(dek)
                }
                unwrapFailed = true
                continue
            }
            let error = result.error ?? ""
            if error.contains(KASResultError.genericBadRequest) {
                tamper = true
            } else if error.contains(KASResultError.permissionDenied) {
                denied = true
            }
        }
        if tamper {
            return .failed(.tamperSuspected)
        }
        if denied {
            return .denied
        }
        return .failed(unwrapFailed ? .unwrapFailed : .rejected)
    }
}
