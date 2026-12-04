#if os(macOS)
    @preconcurrency import CryptoKit
    @testable import OpenTDFKit
    import XCTest

    /// ML-KEM-1024 interop with opentdf-rs (`scripts/interop/mlkem`), in both
    /// directions: opentdf-rs opens the containers OpenTDFKit writes and rewraps
    /// their keys to it, and OpenTDFKit opens the containers opentdf-rs writes.
    /// Skipped unless `OPENTDFKIT_MLKEM_INTEROP_BIN` names the built harness.
    final class MLKEMOpentdfRsInteropTests: XCTestCase {
        private let plaintext = Data("opened by way of opentdf-rs".utf8)
        private var directory: URL!

        override func setUpWithError() throws {
            directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
            try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        }

        override func tearDownWithError() throws {
            try FileManager.default.removeItem(at: directory)
        }

        /// opentdf-rs opens the containers OpenTDFKit writes.
        func testOpentdfRsOpensOpenTDFKitContainers() throws {
            let kas = try makeKAS()
            for (format, container) in try containers(kas) {
                let opened = try kas.run("open", format, input: container)
                XCTAssertEqual(opened, plaintext, format)
            }
        }

        /// An opentdf-rs KAS rewraps each container's key to OpenTDFKit, which then decrypts.
        func testOpenTDFKitDecryptsThroughAnOpentdfRsKAS() async throws {
            let kas = try makeKAS()
            let client = try KASRewrapClient(
                configuration: OpenTDFConfiguration.forKasConnect("https://kas.example.com"),
                oauthToken: "token", transport: kas,
            )
            for (format, data) in try containers(kas) {
                let opened: Data
                switch format {
                case "tdf":
                    let container = try TDFLoader().load(from: data)
                    let key = try await client.rewrapAndUnwrapTDF(manifest: container.manifest)
                    opened = try TDFDecryptor().decrypt(container: container, symmetricKey: key)
                case "json":
                    let container = try TDFJSONLoader().load(from: data)
                    let key = try await client.rewrapAndUnwrapTDF(manifest: manifest(container.encryptionInformation))
                    opened = try TDFJSONDecryptor().decrypt(container: container, symmetricKey: key)
                default:
                    let container = try TDFCBORLoader().load(from: data)
                    let key = try await client.rewrapAndUnwrapTDF(manifest: manifest(container.encryptionInformation))
                    opened = try TDFCBORDecryptor().decrypt(container: container, symmetricKey: key)
                }
                XCTAssertEqual(opened, plaintext, format)
            }
        }

        /// OpenTDFKit opens containers opentdf-rs encrypted to a key made here.
        func testOpenTDFKitOpensOpentdfRsContainers() throws {
            let kas = try makeKAS()
            let ownKey = try MLKEM1024.PrivateKey()
            let pemFile = directory.appendingPathComponent("own.pem")
            try Data(TDFCrypto.mlkem1024PublicKeyPEM(ownKey.publicKey).utf8).write(to: pemFile)
            let sealer = OpentdfRsKAS(binary: kas.binary, keyFile: pemFile)

            let json = try TDFJSONLoader().load(from: sealer.run("seal", "json", input: plaintext))
            let jsonKey = try open(json.encryptionInformation, with: ownKey)
            let openedJSON = try TDFJSONDecryptor().decrypt(container: json, symmetricKey: jsonKey)
            XCTAssertEqual(openedJSON, plaintext)

            let cbor = try TDFCBORLoader().load(from: sealer.run("seal", "cbor", input: plaintext))
            let cborKey = try open(cbor.encryptionInformation, with: ownKey)
            let openedCBOR = try TDFCBORDecryptor().decrypt(container: cbor, symmetricKey: cborKey)
            XCTAssertEqual(openedCBOR, plaintext)
        }

        private func makeKAS() throws -> OpentdfRsKAS {
            guard let path = ProcessInfo.processInfo.environment["OPENTDFKIT_MLKEM_INTEROP_BIN"] else {
                throw XCTSkip("Set OPENTDFKIT_MLKEM_INTEROP_BIN; see scripts/interop/mlkem/README.md")
            }
            return OpentdfRsKAS(binary: URL(fileURLWithPath: path), keyFile: directory.appendingPathComponent("kas.key"))
        }

        /// The plaintext encrypted to the KAS's key in each format; the archive is written to a file.
        private func containers(_ kas: OpentdfRsKAS) throws -> [(format: String, data: Data)] {
            let pem = try String(decoding: kas.run("keygen"), as: UTF8.self)
            let kasURL = try XCTUnwrap(URL(string: "https://kas.example.com/kas"))
            let policy = try TDFPolicy(json: MLKEMRewrapTests.policyJSON)
            let input = directory.appendingPathComponent("in.txt")
            let output = directory.appendingPathComponent("out.tdf")
            try plaintext.write(to: input)
            _ = try TDFEncryptor().encryptFile(
                inputURL: input, outputURL: output,
                configuration: TDFEncryptionConfiguration(
                    kas: TDFKasInfo(url: kasURL, publicKeyPEM: pem, kid: "m1", keyType: .mlkem1024), policy: policy,
                ),
            )
            return try [
                ("tdf", Data(contentsOf: output)),
                ("json", TDFJSONBuilder().kasURL(kasURL).kasPublicKey(pem).kasKid("m1").policy(policy)
                    .encrypt(plaintext: plaintext).container.serializedData()),
                ("cbor", TDFCBORBuilder().kasURL(kasURL).kasPublicKey(pem).kasKid("m1").policy(policy)
                    .encrypt(plaintext: plaintext).container.serializedData()),
            ]
        }

        private func open(_ info: TDFEncryptionInformation, with key: MLKEM1024.PrivateKey) throws -> SymmetricKey {
            let kao = try XCTUnwrap(info.keyAccess.first)
            XCTAssertEqual(kao.type, .mlkemWrapped)
            return try TDFCrypto.unwrapSymmetricKeyWithMLKEM1024(
                privateKey: key, wrappedKey: XCTUnwrap(Data(base64Encoded: kao.wrappedKey)),
            )
        }

        private func manifest(_ info: TDFEncryptionInformation) -> TDFManifest {
            TDFManifest(
                schemaVersion: "4.3.0",
                payload: TDFPayloadDescriptor(type: .reference, url: "0.payload", protocolValue: .zip, isEncrypted: true),
                encryptionInformation: info,
            )
        }
    }

    /// A KAS whose cryptography is the opentdf-rs harness.
    private struct OpentdfRsKAS: KASRewrapTransport {
        struct Failure: Error {
            let output: String
        }

        let binary: URL
        let keyFile: URL

        /// Runs `command <key file> [format]` with `input` on stdin.
        func run(_ command: String, _ format: String? = nil, input: Data = Data()) throws -> Data {
            let process = Process()
            process.executableURL = binary
            process.arguments = [command, keyFile.path] + (format.map { [$0] } ?? [])
            let stdin = Pipe(), stdout = Pipe(), stderr = Pipe()
            process.standardInput = stdin
            process.standardOutput = stdout
            process.standardError = stderr
            try process.run()
            try stdin.fileHandleForWriting.write(contentsOf: input)
            try stdin.fileHandleForWriting.close()
            let output = try stdout.fileHandleForReading.readToEnd() ?? Data()
            let errors = try stderr.fileHandleForReading.readToEnd() ?? Data()
            process.waitUntilExit()
            guard process.terminationStatus == 0 else {
                throw Failure(output: String(decoding: errors, as: UTF8.self))
            }
            return output
        }

        func send(_ request: URLRequest) async throws -> (Data, HTTPURLResponse) {
            let envelope = try JSONDecoder().decode([String: String].self, from: request.httpBody ?? Data())
            let token = try XCTUnwrap(envelope["signed_request_token"]).split(separator: ".")
            let claims = try XCTUnwrap(JSONSerialization.jsonObject(with: XCTUnwrap(Data(base64URLEncoded: token[1]))) as? [String: Any])
            let body = try JSONDecoder().decode(
                KASRewrapClient.StandardUnsignedRewrapRequest.self, from: Data(XCTUnwrap(claims["requestBody"] as? String).utf8),
            )
            let responses: [[String: Any]] = try body.requests.map { request in
                let results: [[String: Any]] = try request.keyAccessObjects.map { wrapper in
                    let input = try JSONSerialization.data(withJSONObject: [
                        "wrappedKey": wrapper.keyAccessObject.wrappedKey,
                        "policy": request.policy.body,
                        "binding": XCTUnwrap(wrapper.keyAccessObject.policyBinding).hash,
                        "clientPublicKey": body.clientPublicKey,
                    ])
                    return try [
                        "keyAccessObjectId": wrapper.keyAccessObjectId, "status": "permit",
                        "kasWrappedKey": String(decoding: run("rewrap", input: input), as: UTF8.self),
                    ]
                }
                return ["policyId": request.policy.id, "results": results]
            }
            let response = try XCTUnwrap(HTTPURLResponse(
                url: XCTUnwrap(request.url), statusCode: 200, httpVersion: nil, headerFields: nil,
            ))
            return try (JSONSerialization.data(withJSONObject: ["sessionPublicKey": "", "responses": responses]), response)
        }
    }
#endif
