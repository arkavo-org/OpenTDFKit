@preconcurrency import CryptoKit
import Foundation

// MARK: - Rewrap at a KAS that may answer later

/// A Rewrap path for a KAS that may answer with `202` and a `Location` to poll,
/// such as an owner KAS behind a relay, as well as a platform KAS that answers
/// at once. Unlike `rewrapTDF`, it signs with the client's init `signingKey`,
/// lets the caller set the signed request token's `exp` and add one extension
/// member, and returns every result (a denial is a result, not an error).
public extension KASRewrapClient {
    /// Options for `prepareRewrap`.
    struct RewrapOptions: Sendable {
        /// The signed request token's `exp`; `nil` means 60 seconds from now. An
        /// owner KAS needs it equal to the bearer token's `exp`.
        public var expiresAt: Date?
        /// One extra top-level `requestBody` member, covered by the signature.
        public var requestBodyExtension: RequestBodyExtension?

        public init(expiresAt: Date? = nil, requestBodyExtension: RequestBodyExtension? = nil) {
            self.expiresAt = expiresAt
            self.requestBodyExtension = requestBodyExtension
        }
    }

    /// A top-level `requestBody` member: its name, which must not be a standard
    /// member's, and its JSON value.
    struct RequestBodyExtension: Sendable {
        public let name: String
        public let json: Data

        public init(name: String, json: Data) {
            self.name = name
            self.json = json
        }
    }

    /// A signed Rewrap request as bytes. Submitting the same value again sends
    /// identical bytes, so a resend after a network failure is the same request.
    struct PreparedRewrap: Sendable {
        /// The HTTP body, `{"signed_request_token": "<JWT>"}`.
        public let body: Data
        public let requestToken: String
        /// `TDFKAS.requestTokenDigest(requestToken)`.
        public let requestTokenDigest: Data
        public let expiresAt: Date
        /// The key access objects sent, in `kao-<i>` order.
        let keyAccessObjects: [TDFKeyAccessObject]
    }

    /// Builds and signs a Rewrap request for this KAS's key access objects in
    /// `manifest`, without sending it. The policy is sent as the manifest's
    /// `encryptionInformation.policy` string, unchanged. Sends
    /// `keyAccessObjects(in:for: .p256)`; `mlkem-wrapped` objects need the
    /// ML-KEM-1024 form.
    /// - Parameters:
    ///   - manifest: The TDF's manifest.
    ///   - clientPrivateKey: The key the KAS rewraps to; its public key is sent.
    ///   - options: The token's `exp` and an optional extension member.
    /// - Throws: `KASRewrapError.invalidTDFRequest` when no key access object is
    ///   this KAS's, `.mlkemSessionKeyRequired` when all of them need the
    ///   ML-KEM-1024 form, `.invalidRewrapOptions` for a past `exp` or a bad
    ///   extension.
    func prepareRewrap(
        manifest: TDFManifest,
        clientPrivateKey: P256.KeyAgreement.PrivateKey,
        options: RewrapOptions = .init(),
    ) throws -> PreparedRewrap {
        try prepareRewrap(
            manifest: manifest,
            entries: classicalKeyAccessObjects(in: manifest),
            clientPublicKeyPEM: clientPrivateKey.publicKey.pemRepresentation,
            options: options,
        )
    }

    internal func prepareRewrap(
        manifest: TDFManifest,
        entries: [TDFKeyAccessObject],
        clientPublicKeyPEM: String,
        options: RewrapOptions,
    ) throws -> PreparedRewrap {
        guard !entries.isEmpty else {
            throw KASRewrapError.invalidTDFRequest("No key access entries for this KAS")
        }
        let unsigned = try StandardUnsignedRewrapRequest(
            clientPublicKey: clientPublicKeyPEM,
            requests: [standardPolicyRequest(manifest: manifest, keyAccessEntries: entries)],
        )
        var requestBody = try JSONEncoder().encode(unsigned)

        if let member = options.requestBodyExtension {
            guard !TDFKAS.standardRequestBodyMembers.contains(member.name) else {
                throw KASRewrapError.invalidRewrapOptions("extension name '\(member.name)' is a standard member")
            }
            guard let value = try? JSONSerialization.jsonObject(with: member.json, options: [.fragmentsAllowed]),
                  var object = try JSONSerialization.jsonObject(with: requestBody) as? [String: Any]
            else {
                throw KASRewrapError.invalidRewrapOptions("extension '\(member.name)' is not JSON")
            }
            object[member.name] = value
            requestBody = try JSONSerialization.data(withJSONObject: object)
        }

        let issuedAt = Int(now().timeIntervalSince1970)
        let expiresAt: Int
        if let requested = options.expiresAt?.timeIntervalSince1970 {
            // NumericDate up to 9999-12-31; also keeps Int(_:) from trapping.
            guard requested.isFinite, requested >= 0, requested <= 253_402_300_799 else {
                throw KASRewrapError.invalidRewrapOptions("expiresAt is out of range")
            }
            expiresAt = Int(requested)
        } else {
            expiresAt = issuedAt + 60
        }
        guard expiresAt > issuedAt else {
            throw KASRewrapError.invalidRewrapOptions("expiresAt must be in the future")
        }
        let token = try createSignedJWT(
            requestBody: requestBody, signingKey: signingKey, issuedAt: issuedAt, expiresAt: expiresAt,
        )
        return try PreparedRewrap(
            body: JSONEncoder().encode(SignedRewrapRequest(signed_request_token: token)),
            requestToken: token,
            requestTokenDigest: TDFKAS.requestTokenDigest(token),
            expiresAt: Date(timeIntervalSince1970: TimeInterval(expiresAt)),
            keyAccessObjects: entries,
        )
    }
}

// MARK: - Submit and poll

public extension KASRewrapClient {
    /// A Rewrap the KAS accepted but has not answered yet: poll `location` after
    /// `retryAfter` seconds. Holds no key; keep it to resume after an interruption.
    struct PendingRewrap: Sendable {
        /// Where to poll; always on the KAS's origin.
        public let location: URL
        public let retryAfter: TimeInterval
        public let requestTokenDigest: Data
        /// The signed request token's `exp`, which is the KAS's deadline.
        public let expiresAt: Date
        let keyAccessObjects: [TDFKeyAccessObject]
    }

    /// What `submitRewrap` got back.
    enum RewrapSubmission: Sendable {
        case answered(RewrapAnswer)
        case pending(PendingRewrap)
    }

    /// What `pollRewrap` ended with. `expired` and `deadlineReached` are never a
    /// denial: the KAS gave no answer.
    enum RewrapPollOutcome: Sendable {
        case answered(RewrapAnswer)
        /// The KAS's deadline passed (`410`, or `404` after `expiresAt`).
        case expired
        /// The caller's deadline came first; poll the handle again to resume.
        case deadlineReached(PendingRewrap)
    }

    /// `rewrap`'s outcome. `answered` carries the unwrapped share of every
    /// permitted result.
    enum RewrapOutcome: Sendable {
        case answered(RewrapAnswer, shares: [TDFKeyShare])
        case expired
        case deadlineReached(PendingRewrap)
    }

    /// A KAS's Rewrap response, every result kept: a denial is a result here,
    /// so the caller can verify what the KAS sent (for example an owner KAS's
    /// signed decision in `metadata`) before using any key.
    struct RewrapAnswer: Sendable {
        /// The digest of the signed request token this answers.
        public let requestTokenDigest: Data
        /// `nil` when the KAS permitted nothing.
        public let sessionPublicKey: P256.KeyAgreement.PublicKey?
        public let results: [KeyAccessResult]

        public struct KeyAccessResult: Sendable {
            public let keyAccessObjectId: String
            /// The split ID of the key access object `kao-<i>` this answers.
            public let sid: String?
            /// `permit`, `fail`, or whatever the KAS sent.
            public let status: String
            /// The share wrapped to the client's key, decoded from base64.
            public let kasWrappedKey: Data?
            public let error: String?
            public let metadata: [String: RewrapMetadataValue]
        }

        /// Unwraps one permitted result with `TDFKAS.unwrap` (TDF session salt).
        /// - Throws: `KASRewrapError.accessDenied` for a result that is not
        ///   `permit`, `.missingWrappedKey` / `.missingSessionKey` when the KAS
        ///   left them out, or `TDFKASError.keyUnwrapFailed`.
        public func share(
            for result: KeyAccessResult,
            clientPrivateKey: P256.KeyAgreement.PrivateKey,
        ) throws -> TDFKeyShare {
            let wrappedKey = try permittedKey(result)
            guard let sessionPublicKey else {
                throw KASRewrapError.missingSessionKey
            }
            let key = try TDFKAS.unwrap(
                wrappedKey: wrappedKey,
                sessionPublicKey: sessionPublicKey,
                receiverPrivateKey: clientPrivateKey,
            )
            return TDFKeyShare(sid: result.sid, key: key)
        }

        /// The wrapped key of a permitted result.
        func permittedKey(_ result: KeyAccessResult) throws -> Data {
            guard result.status == "permit" else {
                throw KASRewrapError.accessDenied(result.error ?? "status=\(result.status)")
            }
            guard let wrappedKey = result.kasWrappedKey else {
                throw KASRewrapError.missingWrappedKey
            }
            return wrappedKey
        }
    }

    /// Sends a prepared Rewrap once. `200` is answered; `202` is pending, with
    /// its `Location` resolved against the Rewrap URL and refused unless it is
    /// on the same scheme, host and port. Never retries; resending the same
    /// `PreparedRewrap` is safe.
    /// - Throws: `KASRewrapError.pendingWithoutLocation`, `.unsafeLocation`, or
    ///   the error for any other HTTP status. A `403` is `.httpError(403, …)`,
    ///   never `.accessDenied`: on this path a denial is always a result.
    func submitRewrap(_ prepared: PreparedRewrap) async throws -> RewrapSubmission {
        let (data, response) = try await transport.send(rewrapURLRequest(body: prepared.body))
        switch response.statusCode {
        case 200:
            return try .answered(answer(from: data, digest: prepared.requestTokenDigest,
                                        keyAccessObjects: prepared.keyAccessObjects))
        case 202:
            guard let location = response.value(forHTTPHeaderField: "Location"), !location.isEmpty else {
                throw KASRewrapError.pendingWithoutLocation
            }
            return try .pending(PendingRewrap(
                location: sameOriginLocation(location),
                retryAfter: Self.retryAfterSeconds(response.value(forHTTPHeaderField: "Retry-After")),
                requestTokenDigest: prepared.requestTokenDigest,
                expiresAt: prepared.expiresAt,
                keyAccessObjects: prepared.keyAccessObjects,
            ))
        default:
            throw pendingPathError(status: response.statusCode, data: data)
        }
    }

    /// Polls a pending Rewrap with the same bearer, waiting `Retry-After` between
    /// polls, until it is answered (`200`) or expires (`410`, or `404` at or after
    /// `expiresAt`). When the next wait would pass `deadline`, it waits only until
    /// `deadline`, polls once more, and returns `.deadlineReached` if that poll is
    /// still pending. It never polls after `deadline` (a suspended app that wakes
    /// late returns at once), and each poll's timeout ends at `deadline`.
    /// - Throws: `KASRewrapError.unsafeLocation` for a handle that isn't on this
    ///   client's KAS origin (nothing is sent), and `.httpError` for any other
    ///   status, including a `404` before `expiresAt` (an unknown request: show
    ///   the KAS as unavailable) and a `403`.
    func pollRewrap(_ pending: PendingRewrap, until deadline: Date) async throws -> RewrapPollOutcome {
        // The handle may come from another client: this client's bearer only goes
        // to this client's KAS origin.
        let location = try sameOriginLocation(pending.location.absoluteString)
        var current = pending
        while true {
            let remaining = deadline.timeIntervalSince(now())
            guard remaining > 0 else {
                return .deadlineReached(current)
            }
            try await sleeper(min(current.retryAfter, remaining))
            guard now() <= deadline else {
                return .deadlineReached(current)
            }

            var request = URLRequest(url: location)
            request.httpMethod = "GET"
            request.timeoutInterval = min(30, max(1, deadline.timeIntervalSince(now())))
            request.addValue("Bearer \(oauthToken)", forHTTPHeaderField: "Authorization")
            let (data, response) = try await transport.send(request)

            switch response.statusCode {
            case 200:
                return try .answered(answer(from: data, digest: current.requestTokenDigest,
                                            keyAccessObjects: current.keyAccessObjects))
            case 202:
                current = PendingRewrap(
                    location: current.location,
                    retryAfter: Self.retryAfterSeconds(response.value(forHTTPHeaderField: "Retry-After")),
                    requestTokenDigest: current.requestTokenDigest,
                    expiresAt: current.expiresAt,
                    keyAccessObjects: current.keyAccessObjects,
                )
            case 410:
                return .expired
            case 404 where now() >= current.expiresAt:
                return .expired
            default:
                throw pendingPathError(status: response.statusCode, data: data)
            }
        }
    }

    /// Prepares, submits and polls a Rewrap, and unwraps every permitted share.
    /// `deadline` defaults to the request token's `exp`; reaching that default
    /// deadline is `.expired`, because the KAS's own deadline has then passed. A
    /// cancelled task throws and loses the pending handle; a caller that must
    /// resume after an interruption calls the three steps itself.
    func rewrap(
        manifest: TDFManifest,
        clientPrivateKey: P256.KeyAgreement.PrivateKey,
        options: RewrapOptions = .init(),
        deadline: Date? = nil,
    ) async throws -> RewrapOutcome {
        let prepared = try prepareRewrap(manifest: manifest, clientPrivateKey: clientPrivateKey, options: options)
        return try await rewrap(prepared, deadline: deadline) { answer, result in
            try answer.share(for: result, clientPrivateKey: clientPrivateKey)
        }
    }

    internal func rewrap(
        _ prepared: PreparedRewrap,
        deadline: Date?,
        share: (RewrapAnswer, RewrapAnswer.KeyAccessResult) throws -> TDFKeyShare,
    ) async throws -> RewrapOutcome {
        let answer: RewrapAnswer
        switch try await submitRewrap(prepared) {
        case let .answered(immediate):
            answer = immediate
        case let .pending(pending):
            switch try await pollRewrap(pending, until: deadline ?? prepared.expiresAt) {
            case let .answered(polled):
                answer = polled
            case .expired:
                return .expired
            case let .deadlineReached(handle):
                return deadline == nil ? .expired : .deadlineReached(handle)
            }
        }
        let shares = try answer.results.filter { $0.status == "permit" }.map { try share(answer, $0) }
        return .answered(answer, shares: shares)
    }

    /// `Retry-After` as delta-seconds (ASCII digits only), clamped to 1–60, with
    /// a value too large for `Int` taken as 60; anything else (an HTTP-date, a
    /// sign, nothing) is the default of 2 seconds.
    internal static func retryAfterSeconds(_ value: String?) -> TimeInterval {
        guard let text = value?.trimmingCharacters(in: .whitespaces), !text.isEmpty,
              text.utf8.allSatisfy({ (UInt8(ascii: "0") ... UInt8(ascii: "9")).contains($0) })
        else {
            return 2
        }
        guard let seconds = Int(text) else {
            return 60
        }
        return TimeInterval(min(max(seconds, 1), 60))
    }
}

// MARK: - Helpers

extension KASRewrapClient {
    /// `location` resolved against the Rewrap URL, refused unless it keeps the
    /// Rewrap URL's scheme, host and effective port and carries no user info: the
    /// bearer token goes there.
    func sameOriginLocation(_ location: String) throws -> URL {
        guard let rewrapURL = URL(string: endpoints.rewrapURL),
              let resolved = URL(string: location, relativeTo: rewrapURL)?.absoluteURL,
              resolved.user == nil, resolved.password == nil,
              resolved.scheme?.lowercased() == rewrapURL.scheme?.lowercased(),
              resolved.host?.lowercased() == rewrapURL.host?.lowercased(),
              effectivePort(for: resolved) == effectivePort(for: rewrapURL)
        else {
            throw KASRewrapError.unsafeLocation(location)
        }
        return resolved
    }

    /// The error for a non-answer status on the pending path: as for `rewrapTDF`,
    /// except that a `403` is `.httpError(403, …)` and never `.accessDenied`, so
    /// a middlebox's refusal can't read as the KAS's decision.
    func pendingPathError(status: Int, data: Data) -> KASRewrapError {
        let error = mapRewrapHTTPError(status: status, data: data)
        if case let .accessDenied(detail) = error {
            return .httpError(status, detail)
        }
        return error
    }

    /// Maps a `200` Rewrap response body to a `RewrapAnswer`, keeping every
    /// result. Result `kao-<i>` takes the split ID of `keyAccessObjects[i]`. A
    /// result whose `kasWrappedKey` is not base64 is kept with no key (`share`
    /// then throws), so the other results and its metadata survive.
    /// - Throws: `KASRewrapError.emptyResponse` when no result answers a key
    ///   access object that was sent.
    func answer(from data: Data, digest: Data, keyAccessObjects: [TDFKeyAccessObject]) throws -> RewrapAnswer {
        let response = try JSONDecoder().decode(RewrapResponse.self, from: data)
        let sessionPublicKey: P256.KeyAgreement.PublicKey?
        if let pem = response.sessionPublicKey, !pem.isEmpty {
            do {
                sessionPublicKey = try TDFKAS.parseEphemeralPublicKey(pem)
            } catch {
                throw KASRewrapError.invalidEcPublicKey("session public key is not a PEM P-256 key")
            }
        } else {
            sessionPublicKey = nil
        }
        let results = try response.responses.flatMap { policy in
            try policy.results.map { result in
                let wrapped = (result.kasWrappedKey ?? result.entityWrappedKey).flatMap { Data(base64Encoded: $0) }
                let index = result.keyAccessObjectId.hasPrefix("kao-")
                    ? Int(result.keyAccessObjectId.dropFirst("kao-".count)) : nil
                let sid = index.flatMap { keyAccessObjects.indices.contains($0) ? keyAccessObjects[$0].sid : nil }
                return RewrapAnswer.KeyAccessResult(
                    keyAccessObjectId: result.keyAccessObjectId,
                    sid: sid,
                    status: result.status,
                    kasWrappedKey: wrapped,
                    error: result.error,
                    metadata: result.metadata ?? [:],
                )
            }
        }
        let answersSentObject = results.contains { result in
            result.keyAccessObjectId.hasPrefix("kao-")
                && Int(result.keyAccessObjectId.dropFirst("kao-".count)).map(keyAccessObjects.indices.contains) == true
        }
        guard answersSentObject else {
            throw KASRewrapError.emptyResponse
        }
        return RewrapAnswer(requestTokenDigest: digest, sessionPublicKey: sessionPublicKey, results: results)
    }
}
