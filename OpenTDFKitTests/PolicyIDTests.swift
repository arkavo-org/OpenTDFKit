import CryptoKit
import Foundation
@testable import OpenTDFKit
import XCTest

/// The Policy ID: a policy's `uuid`, a hyphenated 8-4-4-4-12 UUID. Writers
/// emit lowercase only; `TDFPolicyID` reads either case and hands out the
/// lowercase form, on request. Readers open any TDF whose binding verifies,
/// whatever its Policy ID. The policy bytes are never rewritten.
final class PolicyIDTests: XCTestCase {
    static let lower = "0f8fad5b-d9cb-469f-a165-70867728950e"
    static let upper = "0F8FAD5B-D9CB-469F-A165-70867728950E"
    static let mixed = "0f8FAD5b-d9cb-469F-a165-70867728950E"

    /// Strings that are not a Policy ID in any case.
    static let malformed: [String] = [
        "",
        "u",
        "0f8fad5bd9cb469fa16570867728950e", // 32 bare hex digits
        "{0f8fad5b-d9cb-469f-a165-70867728950e}",
        "urn:uuid:0f8fad5b-d9cb-469f-a165-70867728950e",
        " 0f8fad5b-d9cb-469f-a165-70867728950e",
        "0f8fad5b-d9cb-469f-a165-70867728950e ",
        "0f8fad5b-d9cb-469f-a165-70867728950e\n",
        "0f8fad5b-d9cb-469f-a165-70867728950", // 35
        "0f8fad5b-d9cb-469f-a165-70867728950e0", // 37
        "0f8fad5bd-9cb-469f-a165-70867728950e", // hyphen moved
        "0f8fad5b-d9cb-469f-a165-7086772895-0e", // extra hyphen
        "0g8fad5b-d9cb-469f-a165-70867728950e", // not hex
        "0f8fad5b_d9cb-469f-a165-70867728950e",
        "\u{0660}8fad5b-d9cb-469f-a165-70867728950e", // Arabic-Indic zero: 36 bytes, hyphens in place
        "\u{FF10}f8fad5b-d9cb-469f-a165-70867728950e", // fullwidth zero
        "0f8fad5b-d9cb-469f-a165-70867728950\u{0}",
    ]

    static func policyJSON(uuid: String) -> Data {
        Data(#"{"uuid":"\#(uuid)","body":{"dataAttributes":[],"dissem":[]}}"#.utf8)
    }

    // MARK: - TDFPolicyID

    func testReadAcceptsEitherCaseAndLowercases() {
        for text in [Self.lower, Self.upper, Self.mixed] {
            XCTAssertEqual(TDFPolicyID(text)?.rawValue, Self.lower, text)
            XCTAssertEqual(TDFPolicyID(text)?.description, Self.lower, text)
        }
        XCTAssertEqual(TDFPolicyID(Self.upper), TDFPolicyID(Self.lower))
    }

    func testOnlyLowercaseIsCanonical() {
        XCTAssertTrue(TDFPolicyID.isCanonical(Self.lower))
        XCTAssertFalse(TDFPolicyID.isCanonical(Self.upper))
        XCTAssertFalse(TDFPolicyID.isCanonical(Self.mixed))
    }

    func testOtherFormsAreRefused() {
        for text in Self.malformed {
            XCTAssertNil(TDFPolicyID(text), text.debugDescription)
            XCTAssertFalse(TDFPolicyID.isCanonical(text), text.debugDescription)
        }
    }

    func testNewPolicyIDIsLowercaseVersion4() {
        let ids = (0 ..< 32).map { _ in TDFPolicyID() }
        for id in ids {
            XCTAssertTrue(TDFPolicyID.isCanonical(id.rawValue), id.rawValue)
            XCTAssertEqual(Array(id.rawValue)[14], "4")
        }
        XCTAssertEqual(Set(ids).count, ids.count)
    }

    func testPolicyJSONReading() throws {
        XCTAssertEqual(try TDFPolicyID(policyJSON: Self.policyJSON(uuid: Self.lower)).rawValue, Self.lower)
        XCTAssertEqual(try TDFPolicyID(policyJSON: Self.policyJSON(uuid: Self.upper)).rawValue, Self.lower)
        // JSON escapes are decoded first, as every JSON reader does.
        XCTAssertEqual(try TDFPolicyID(policyJSON: Data(#"{"uuid":"0f8fad5b-d9cb-469f-a165-70867728950e"}"#.utf8)).rawValue, Self.lower)
        XCTAssertEqual(
            try TDFPolicyID(policyBase64: Self.policyJSON(uuid: Self.upper).base64EncodedString()).rawValue,
            Self.lower,
        )

        let cases: [(String, TDFPolicyError)] = [
            (#"{"body":{}}"#, .missingUUID),
            (#"{"uuid":null}"#, .invalidUUID),
            (#"{"uuid":5}"#, .invalidUUID),
            (#"{"uuid":""}"#, .invalidUUID),
            (#"{"uuid":{}}"#, .invalidUUID),
            (#"{"uuid":["0f8fad5b-d9cb-469f-a165-70867728950e"]}"#, .invalidUUID),
            (#"{"uuid":"0f8fad5bd9cb469fa16570867728950e"}"#, .invalidUUID),
            (#"{"uuid":"0f8fad5b-d9cb-469f-a165-70867728950e","uuid":"1b4e28ba-2fa1-41d2-883f-0016d3cca427"}"#, .invalidJSON),
            (#"{"uuid":"0f8fad5b-d9cb-469f-a165-70867728950e","body":{"dissem":[],"dissem":[]}}"#, .invalidJSON),
            (#"{"uuid":"0f8fad5b-d9cb-469f-a165-70867728950e","UUID":"1b4e28ba-2fa1-41d2-883f-0016d3cca427"}"#, .invalidJSON),
            (#"{"Uuid":"1b4e28ba-2fa1-41d2-883f-0016d3cca427","uuid":"0f8fad5b-d9cb-469f-a165-70867728950e"}"#, .invalidJSON),
            (#"{"UUID":"0f8fad5b-d9cb-469f-a165-70867728950e"}"#, .invalidJSON),
            (#"["0f8fad5b-d9cb-469f-a165-70867728950e"]"#, .invalidJSON),
            ("not json", .invalidJSON),
        ]
        for (json, expected) in cases {
            XCTAssertThrowsError(try TDFPolicyID(policyJSON: Data(json.utf8)), json) {
                XCTAssertEqual($0 as? TDFPolicyError, expected, json)
            }
        }
        for uuid in Self.malformed where !uuid.contains("\u{0}") && !uuid.contains("\n") {
            XCTAssertThrowsError(try TDFPolicyID(policyJSON: Self.policyJSON(uuid: uuid)), uuid.debugDescription) {
                XCTAssertEqual($0 as? TDFPolicyError, .invalidUUID, uuid.debugDescription)
            }
        }
        XCTAssertThrowsError(try TDFPolicyID(policyBase64: "not base64!")) {
            XCTAssertEqual($0 as? TDFPolicyError, .invalidJSON)
        }
    }

    // MARK: - Writing

    func testWriterRefusesAnythingButLowercase() throws {
        let policy = try TDFPolicy(json: Self.policyJSON(uuid: Self.lower))
        XCTAssertEqual(policy.policyID.rawValue, Self.lower)
        for uuid in [Self.upper, Self.mixed] + Self.malformed where !uuid.contains("\u{0}") && !uuid.contains("\n") {
            XCTAssertThrowsError(try TDFPolicy(json: Self.policyJSON(uuid: uuid)), uuid.debugDescription) {
                XCTAssertEqual($0 as? TDFPolicyError, .invalidUUID, uuid.debugDescription)
            }
        }
        for json in [#"{"uuid":null,"body":{"dissem":[]}}"#, #"{"uuid":5,"body":{"dissem":[]}}"#] {
            XCTAssertThrowsError(try TDFPolicy(json: Data(json.utf8)), json) {
                XCTAssertEqual($0 as? TDFPolicyError, .invalidUUID, json)
            }
        }
        let repeated = #"{"uuid":"0f8fad5b-d9cb-469f-a165-70867728950e","uuid":"0f8fad5b-d9cb-469f-a165-70867728950e","body":{"dissem":[]}}"#
        XCTAssertThrowsError(try TDFPolicy(json: Data(repeated.utf8))) {
            XCTAssertEqual($0 as? TDFPolicyError, .invalidJSON)
        }
    }

    /// A lowercase policy goes into the TDF byte for byte: the manifest text is
    /// base64 of exactly the caller's bytes (spacing and member order kept), and
    /// the binding is over that text, so TDFs written before this rule read the
    /// same way after it.
    func testLowercasePolicyIsWrittenAndReadByteForByte() throws {
        let json = Data("""
        { "body" : { "dissem" : [ "a@example.com" ], "dataAttributes" : [ ] },
          "uuid" : "\(Self.lower)" }
        """.utf8)
        let policy = try TDFPolicy(json: json)
        XCTAssertEqual(policy.json, json)

        let encryption = try Self.encrypt(policy: policy)
        let manifest = encryption.container.manifest
        XCTAssertEqual(manifest.encryptionInformation.policy, json.base64EncodedString())
        XCTAssertEqual(
            manifest.encryptionInformation.keyAccess.map(\.policyBinding.hash),
            [TDFCrypto.policyBinding(policy: json, symmetricKey: encryption.symmetricKey).hash],
        )
        XCTAssertEqual(try manifest.encryptionInformation.policyID.rawValue, Self.lower)

        // Through an archive and back.
        let archive = try TDFArchiveWriter().buildArchive(manifest: manifest, payload: encryption.container.payload)
        let loaded = try TDFLoader().load(from: archive)
        XCTAssertEqual(loaded.manifest.encryptionInformation.policy, json.base64EncodedString())
        XCTAssertEqual(
            try TDFDecryptor().decrypt(container: loaded, symmetricKey: encryption.symmetricKey),
            Self.plaintext,
        )
    }

    // MARK: - Reading

    /// A TDF another writer made with an uppercase uuid still opens; its
    /// Policy ID reads lowercase and its policy text is left as it was.
    func testUppercaseUUIDStillOpens() throws {
        let encryption = try Self.encrypt()
        let container = Self.rebind(encryption, policyJSON: Self.policyJSON(uuid: Self.upper))
        XCTAssertEqual(
            try TDFDecryptor().decrypt(container: container, symmetricKey: encryption.symmetricKey),
            Self.plaintext,
        )
        XCTAssertEqual(try container.manifest.encryptionInformation.policyID.rawValue, Self.lower)
        XCTAssertEqual(
            container.manifest.encryptionInformation.policy,
            Self.policyJSON(uuid: Self.upper).base64EncodedString(),
        )
    }

    /// Policies another writer could produce: no hyphenated UUID, no `uuid`,
    /// a repeated member. Readers do not read the Policy ID, so each one opens
    /// as it did in 6.0.1.
    static let otherPolicies: [Data] = [
        policyJSON(uuid: "u"),
        policyJSON(uuid: "0f8fad5bd9cb469fa16570867728950e"),
        policyJSON(uuid: ""),
        Data(#"{"body":{"dataAttributes":[],"dissem":[]}}"#.utf8),
        Data(#"{"uuid":"a","uuid":"b","body":{"dataAttributes":[],"dissem":[]}}"#.utf8),
        Data("{}".utf8),
    ]

    /// Every archive entry point opens a TDF whatever its Policy ID, as long
    /// as the binding verifies.
    func testArchiveDecryptorsOpenAnyBoundPolicy() throws {
        let encryption = try Self.encrypt()
        for policy in Self.otherPolicies {
            let label = String(decoding: policy, as: UTF8.self)
            let container = Self.rebind(encryption, policyJSON: policy)
            XCTAssertThrowsError(try container.manifest.encryptionInformation.policyID, label)
            let decryptor = TDFDecryptor()
            XCTAssertEqual(try decryptor.decrypt(container: container, symmetricKey: encryption.symmetricKey),
                           Self.plaintext, label)
            XCTAssertEqual(try decryptor.decrypt(
                container: container,
                keyShares: [TDFKeyShare(sid: nil, key: encryption.symmetricKey)],
            ), Self.plaintext, label)

            let directory = FileManager.default.temporaryDirectory
                .appendingPathComponent("PolicyIDTests-\(UUID().uuidString)")
            try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
            defer { try? FileManager.default.removeItem(at: directory) }
            let input = directory.appendingPathComponent("in.tdf")
            let output = directory.appendingPathComponent("out.txt")
            try TDFArchiveWriter().buildArchiveToFile(
                manifest: container.manifest, payload: container.payload, outputURL: input,
            )
            try decryptor.decryptFile(inputURL: input, outputURL: output, symmetricKey: encryption.symmetricKey)
            XCTAssertEqual(try Data(contentsOf: output), Self.plaintext, label)
        }
    }

    func testTDFJSONAndCBORDecryptorsOpenAnyBoundPolicy() throws {
        let ecKey = P256.KeyAgreement.PrivateKey()
        let policy = try TDFPolicy(json: Self.policyJSON(uuid: Self.lower))
        let json = try TDFJSONBuilder()
            .kasURL(URL(string: "https://kas.example.com")!)
            .kasECPublicKey(ecKey.publicKey.pemRepresentation)
            .policy(policy)
            .encrypt(plaintext: Self.plaintext)
        let cbor = try TDFCBORBuilder()
            .kasURL(URL(string: "https://kas.example.com")!)
            .kasECPublicKey(ecKey.publicKey.pemRepresentation)
            .policy(policy)
            .encrypt(plaintext: Self.plaintext)

        for other in Self.otherPolicies + [Self.policyJSON(uuid: Self.upper)] {
            let label = String(decoding: other, as: UTF8.self)
            let otherJSON = TDFJSONContainer(
                envelope: TDFJSONEnvelope(
                    tdf: "json",
                    version: json.container.envelope.version,
                    manifest: TDFJSONManifest(encryptionInformation: Self.rebind(
                        json.container.encryptionInformation, policyJSON: other, key: json.symmetricKey,
                    )),
                    payload: json.container.envelope.payload,
                ),
                payloadData: json.container.payloadData,
            )
            XCTAssertEqual(try TDFJSONDecryptor().decrypt(container: otherJSON, symmetricKey: json.symmetricKey),
                           Self.plaintext, label)
            XCTAssertEqual(try TDFJSONDecryptor().decrypt(container: otherJSON, privateKeyPEM: ecKey.pemRepresentation),
                           Self.plaintext, label)

            let otherCBOR = TDFCBORContainer(envelope: TDFCBOREnvelope(
                manifest: TDFCBORManifest(encryptionInformation: Self.rebind(
                    cbor.container.encryptionInformation, policyJSON: other, key: cbor.symmetricKey,
                )),
                payload: cbor.container.envelope.payload,
            ))
            XCTAssertEqual(try TDFCBORDecryptor().decrypt(container: otherCBOR, symmetricKey: cbor.symmetricKey),
                           Self.plaintext, label)
            XCTAssertEqual(try TDFCBORDecryptor().decrypt(container: otherCBOR, privateKeyPEM: ecKey.pemRepresentation),
                           Self.plaintext, label)
        }
    }

    // MARK: - TDFManifestBuilder

    func testManifestBuilderHoldsPolicyToWriterRules() throws {
        let builder = TDFManifestBuilder()
        let binding = TDFPolicyBinding(alg: "HS256", hash: "unused")
        func standard(_ policy: String) throws -> TDFManifest {
            try builder.buildStandardManifest(
                wrappedKey: "k", kasURL: URL(string: "https://kas.example.com")!, policy: policy,
                iv: "", policyBinding: binding,
            )
        }
        func multi(_ policy: String) throws -> TDFManifest {
            try builder.buildMultiKASManifest(keyAccessObjects: [], policy: policy, iv: "")
        }
        let good = Self.policyJSON(uuid: Self.lower).base64EncodedString()
        XCTAssertEqual(try standard(good).encryptionInformation.policy, good)
        XCTAssertEqual(try multi(good).encryptionInformation.policy, good)

        let cases: [(String, TDFPolicyError)] = [
            (Self.policyJSON(uuid: Self.upper).base64EncodedString(), .invalidUUID),
            (Self.policyJSON(uuid: "u").base64EncodedString(), .invalidUUID),
            (Data("{}".utf8).base64EncodedString(), .missingUUID),
            ("test-policy", .invalidJSON),
        ]
        for (policy, expected) in cases {
            XCTAssertThrowsError(try standard(policy), policy) { XCTAssertEqual($0 as? TDFPolicyError, expected, policy) }
            XCTAssertThrowsError(try multi(policy), policy) { XCTAssertEqual($0 as? TDFPolicyError, expected, policy) }
        }
    }

    // MARK: - KAS rewrap client

    static let kasURL = "https://kas.example.com/kas"

    /// Every client path sends the manifest's policy as it is, whatever its
    /// Policy ID; the KAS decides. The request's `policy.id` is the request
    /// id, not the Policy ID, and the KAS side reads the Policy ID only when
    /// asked (`policyID`, lowercase, or `nil`).
    func testRewrapClientSendsAnyPolicyUnchanged() async throws {
        let kasKey = P256.KeyAgreement.PrivateKey()
        let signingKey = P256.Signing.PrivateKey()
        let encryption = try Self.encrypt(kasURL: Self.kasURL, ecKey: kasKey)
        let cases = [(Self.policyJSON(uuid: Self.upper), Self.lower)] + Self.otherPolicies.map { ($0, nil as String?) }
        for (policy, expectedID) in cases {
            let label = String(decoding: policy, as: UTF8.self)
            let manifest = Self.rebind(encryption, policyJSON: policy).manifest
            let transport = ScriptedTransport([])
            let client = try KASRewrapClient(
                configuration: .forKasConnect(Self.kasURL), oauthToken: "t", transport: transport,
                signingKey: signingKey,
            )
            let prepared = try client.prepareRewrap(manifest: manifest, clientPrivateKey: P256.KeyAgreement.PrivateKey())
            // No replies are scripted, so each call fails after sending.
            _ = try? await client.rewrapAndUnwrapTDF(manifest: manifest)
            _ = try? await client.rewrapAndUnwrapTDFShares(manifest: manifest)
            _ = try? await client.rewrapTDF(manifest: manifest, clientPrivateKey: P256.KeyAgreement.PrivateKey())
            _ = try? await client.rewrap(manifest: manifest, clientPrivateKey: P256.KeyAgreement.PrivateKey())
            _ = try? await client.rewrapAndUnwrapTDFs([manifest])

            let request = try TDFKAS.verifyRewrapRequest(body: prepared.body, signingPublicKey: signingKey.publicKey)
            let sent = try XCTUnwrap(request.policies.first, label)
            XCTAssertEqual(sent.requestID, "policy", label)
            XCTAssertEqual(sent.policyBase64, manifest.encryptionInformation.policy, label)
            XCTAssertEqual(sent.policyID?.rawValue, expectedID, label)

            // The other paths sign with their own request key; read the policy
            // each one sent.
            let bodies = await transport.requests.compactMap(\.body)
            XCTAssertEqual(bodies.count, 5, label)
            for body in bodies {
                XCTAssertEqual(try Self.sentPolicyBodies(body), [manifest.encryptionInformation.policy], label)
            }
        }
    }

    // MARK: - Helpers

    /// The `policy.body` of each request in a signed Rewrap body, read without
    /// checking the signature.
    static func sentPolicyBodies(_ body: Data) throws -> [String] {
        let outer = try XCTUnwrap(JSONSerialization.jsonObject(with: body) as? [String: Any])
        let token = try XCTUnwrap(outer["signed_request_token"] as? String)
        var payload = String(token.split(separator: ".")[1])
            .replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
        payload += String(repeating: "=", count: (4 - payload.count % 4) % 4)
        let claims = try XCTUnwrap(JSONSerialization.jsonObject(with: XCTUnwrap(Data(base64Encoded: payload))) as? [String: Any])
        let requestBody = try XCTUnwrap(claims["requestBody"] as? String)
        let parsed = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(requestBody.utf8)) as? [String: Any])
        let requests = try XCTUnwrap(parsed["requests"] as? [[String: Any]])
        return try requests.map { try XCTUnwrap(($0["policy"] as? [String: Any])?["body"] as? String) }
    }

    static let plaintext = Data("policy id".utf8)

    static func encrypt(
        policy: TDFPolicy? = nil,
        kasURL: String = "https://kas.example.com/kas",
        ecKey: P256.KeyAgreement.PrivateKey = P256.KeyAgreement.PrivateKey(),
    ) throws -> TDFEncryptionResult {
        let kas = try TDFKasInfo(
            url: XCTUnwrap(URL(string: kasURL)),
            publicKeyPEM: ecKey.publicKey.pemRepresentation,
            kid: "e1",
            keyType: .ecP256,
        )
        let policy = try policy ?? TDFPolicy(json: policyJSON(uuid: lower))
        return try TDFEncryptor().encrypt(plaintext: plaintext, configuration: TDFEncryptionConfiguration(kas: kas, policy: policy))
    }

    /// `encryption`'s container with its policy replaced by `policyJSON`, and
    /// every binding recomputed so it verifies, as another writer could
    /// produce it.
    static func rebind(_ encryption: TDFEncryptionResult, policyJSON: Data) -> TDFContainer {
        var manifest = encryption.container.manifest
        manifest.encryptionInformation = rebind(
            manifest.encryptionInformation, policyJSON: policyJSON, key: encryption.symmetricKey,
        )
        return TDFContainer(manifest: manifest, payload: encryption.container.payload)
    }

    static func rebind(
        _ encryptionInformation: TDFEncryptionInformation,
        policyJSON: Data,
        key: SymmetricKey,
    ) -> TDFEncryptionInformation {
        var info = encryptionInformation
        info.policy = policyJSON.base64EncodedString()
        let binding = TDFCrypto.policyBinding(policy: policyJSON, symmetricKey: key)
        info.keyAccess = info.keyAccess.map { kao in
            var kao = kao
            kao.policyBinding = binding
            return kao
        }
        return info
    }
}
