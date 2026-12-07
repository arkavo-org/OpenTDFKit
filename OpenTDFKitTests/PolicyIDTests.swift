import CryptoKit
import Foundation
@testable import OpenTDFKit
import XCTest

/// The Policy ID rule: a policy's `uuid` is a hyphenated 8-4-4-4-12 UUID.
/// Writers emit lowercase only; readers accept either case, hand out the
/// lowercase form, and refuse anything else on every path, before any key is
/// used. The policy bytes are never rewritten.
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
        let container = Self.rebind(encryption, uuid: Self.upper)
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

    /// Each archive entry point refuses a malformed Policy ID even when the
    /// binding verifies, and before any key is used: an unusable private key
    /// or no key shares still give `.invalidPolicyID`.
    func testArchiveDecryptorsRefuseMalformedPolicyID() throws {
        let encryption = try Self.encrypt()
        for uuid in ["u", "0f8fad5bd9cb469fa16570867728950e", ""] {
            let container = Self.rebind(encryption, uuid: uuid)
            let decryptor = TDFDecryptor()
            Self.assertInvalidPolicyID(try decryptor.decrypt(container: container, symmetricKey: encryption.symmetricKey))
            Self.assertInvalidPolicyID(try decryptor.decrypt(container: container, privateKeyPEM: "unused"))
            Self.assertInvalidPolicyID(try decryptor.decrypt(container: container, keyShares: []))
            Self.assertInvalidPolicyID(try decryptor.decrypt(
                container: container,
                keyShares: [TDFKeyShare(sid: nil, key: encryption.symmetricKey)],
            ))

            let directory = FileManager.default.temporaryDirectory
                .appendingPathComponent("PolicyIDTests-\(UUID().uuidString)")
            try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
            defer { try? FileManager.default.removeItem(at: directory) }
            let input = directory.appendingPathComponent("in.tdf")
            let output = directory.appendingPathComponent("out.txt")
            try TDFArchiveWriter().buildArchiveToFile(
                manifest: container.manifest, payload: container.payload, outputURL: input,
            )
            Self.assertInvalidPolicyID(try decryptor.decryptFile(
                inputURL: input, outputURL: output, symmetricKey: encryption.symmetricKey,
            ))
            Self.assertInvalidPolicyID(try decryptor.decryptFile(
                inputURL: input, outputURL: output, privateKeyPEM: "unused",
            ))
            XCTAssertFalse(FileManager.default.fileExists(atPath: output.path))
        }
    }

    func testTDFJSONAndCBORDecryptorsRefuseMalformedPolicyID() throws {
        let ecKey = P256.KeyAgreement.PrivateKey()
        let policy = try TDFPolicy(json: Self.policyJSON(uuid: Self.lower))
        let badPolicy = Self.policyJSON(uuid: "u")

        let json = try TDFJSONBuilder()
            .kasURL(URL(string: "https://kas.example.com")!)
            .kasECPublicKey(ecKey.publicKey.pemRepresentation)
            .policy(policy)
            .encrypt(plaintext: Self.plaintext)
        let badJSON = TDFJSONContainer(
            envelope: TDFJSONEnvelope(
                tdf: "json",
                version: json.container.envelope.version,
                manifest: TDFJSONManifest(encryptionInformation: Self.rebind(
                    json.container.encryptionInformation, policyJSON: badPolicy, key: json.symmetricKey,
                )),
                payload: json.container.envelope.payload,
            ),
            payloadData: json.container.payloadData,
        )
        Self.assertInvalidPolicyID(try TDFJSONDecryptor().decrypt(container: badJSON, symmetricKey: json.symmetricKey))
        Self.assertInvalidPolicyID(try TDFJSONDecryptor().decrypt(container: badJSON, privateKeyPEM: ecKey.pemRepresentation))

        let cbor = try TDFCBORBuilder()
            .kasURL(URL(string: "https://kas.example.com")!)
            .kasECPublicKey(ecKey.publicKey.pemRepresentation)
            .policy(policy)
            .encrypt(plaintext: Self.plaintext)
        let badCBOR = TDFCBORContainer(envelope: TDFCBOREnvelope(
            manifest: TDFCBORManifest(encryptionInformation: Self.rebind(
                cbor.container.encryptionInformation, policyJSON: badPolicy, key: cbor.symmetricKey,
            )),
            payload: cbor.container.envelope.payload,
        ))
        Self.assertInvalidPolicyID(try TDFCBORDecryptor().decrypt(container: badCBOR, symmetricKey: cbor.symmetricKey))
        Self.assertInvalidPolicyID(try TDFCBORDecryptor().decrypt(container: badCBOR, privateKeyPEM: ecKey.pemRepresentation))

        // The same containers with an uppercase uuid open.
        let upperPolicy = Self.policyJSON(uuid: Self.upper)
        let upperCBOR = TDFCBORContainer(envelope: TDFCBOREnvelope(
            manifest: TDFCBORManifest(encryptionInformation: Self.rebind(
                cbor.container.encryptionInformation, policyJSON: upperPolicy, key: cbor.symmetricKey,
            )),
            payload: cbor.container.envelope.payload,
        ))
        XCTAssertEqual(try TDFCBORDecryptor().decrypt(container: upperCBOR, privateKeyPEM: ecKey.pemRepresentation), Self.plaintext)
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

    /// Nothing is sent for a manifest whose Policy ID a KAS would refuse.
    func testRewrapClientRefusesMalformedPolicyIDUnsent() async throws {
        let kasKey = P256.KeyAgreement.PrivateKey()
        let encryption = try Self.encrypt(kasURL: Self.kasURL, ecKey: kasKey)
        let manifest = Self.rebind(encryption, uuid: "u").manifest
        let transport = ScriptedTransport([])
        let client = try KASRewrapClient(
            configuration: .forKasConnect(Self.kasURL), oauthToken: "t", transport: transport,
            signingKey: P256.Signing.PrivateKey(),
        )

        await Self.assertInvalidPolicyIDAsync { _ = try await client.rewrapAndUnwrapTDF(manifest: manifest) }
        await Self.assertInvalidPolicyIDAsync { _ = try await client.rewrapAndUnwrapTDFShares(manifest: manifest) }
        await Self.assertInvalidPolicyIDAsync {
            _ = try await client.rewrapTDF(manifest: manifest, clientPrivateKey: P256.KeyAgreement.PrivateKey())
        }
        await Self.assertInvalidPolicyIDAsync {
            _ = try client.prepareRewrap(manifest: manifest, clientPrivateKey: P256.KeyAgreement.PrivateKey())
        }
        await Self.assertInvalidPolicyIDAsync {
            _ = try await client.rewrap(manifest: manifest, clientPrivateKey: P256.KeyAgreement.PrivateKey())
        }
        let sent = await transport.requests.count
        XCTAssertEqual(sent, 0)
    }

    /// An uppercase uuid is sent, with the policy text unchanged; the KAS side
    /// reads its Policy ID in lowercase. The request's `policy.id` is the
    /// request id, not the Policy ID.
    func testRewrapClientSendsUppercasePolicyUnchanged() throws {
        let kasKey = P256.KeyAgreement.PrivateKey()
        let signingKey = P256.Signing.PrivateKey()
        let encryption = try Self.encrypt(kasURL: Self.kasURL, ecKey: kasKey)
        let manifest = Self.rebind(encryption, uuid: Self.upper).manifest
        let client = try KASRewrapClient(
            configuration: .forKasConnect(Self.kasURL), oauthToken: "t", transport: ScriptedTransport([]),
            signingKey: signingKey,
        )
        let prepared = try client.prepareRewrap(manifest: manifest, clientPrivateKey: P256.KeyAgreement.PrivateKey())
        let request = try TDFKAS.verifyRewrapRequest(body: prepared.body, signingPublicKey: signingKey.publicKey)
        let policy = try XCTUnwrap(request.policies.first)
        XCTAssertEqual(policy.requestID, "policy")
        XCTAssertEqual(policy.policyBase64, manifest.encryptionInformation.policy)
        XCTAssertEqual(policy.policyID?.rawValue, Self.lower)
    }

    // MARK: - Helpers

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

    /// `encryption`'s container with its policy replaced by one carrying
    /// `uuid`, and every binding recomputed so it verifies: only the Policy ID
    /// rule can refuse it. This is how another writer could produce it.
    static func rebind(_ encryption: TDFEncryptionResult, uuid: String) -> TDFContainer {
        var manifest = encryption.container.manifest
        manifest.encryptionInformation = rebind(
            manifest.encryptionInformation, policyJSON: policyJSON(uuid: uuid), key: encryption.symmetricKey,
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

    static func assertInvalidPolicyID(
        _ expression: @autoclosure () throws -> some Any,
        file: StaticString = #filePath,
        line: UInt = #line,
    ) {
        XCTAssertThrowsError(try expression(), file: file, line: line) {
            XCTAssertEqual($0 as? TDFDecryptError, .invalidPolicyID, "\($0)", file: file, line: line)
        }
    }

    static func assertInvalidPolicyIDAsync(
        file: StaticString = #filePath,
        line: UInt = #line,
        _ body: () async throws -> Void,
    ) async {
        do {
            try await body()
            XCTFail("expected KASRewrapError.invalidPolicyID", file: file, line: line)
        } catch KASRewrapError.invalidPolicyID {
        } catch {
            XCTFail("expected KASRewrapError.invalidPolicyID, got \(error)", file: file, line: line)
        }
    }
}
