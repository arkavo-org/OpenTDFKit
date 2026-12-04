#if os(macOS)
    @preconcurrency import CryptoKit
    @testable import OpenTDFKit
    import XCTest

    /// ML-KEM-1024 interop with a KAS built on opentdf-rs (`scripts/interop/mlkem`):
    /// OpenTDFKit encrypts, opentdf-rs opens the key access object, checks the policy
    /// binding and rewraps to the client's key, and OpenTDFKit decrypts. Skipped
    /// unless `OPENTDFKIT_MLKEM_INTEROP_BIN` names the built harness.
    final class MLKEMOpentdfRsInteropTests: XCTestCase {
        func testOpentdfRsKASRewrapsOpenTDFKitContent() async throws {
            guard let path = ProcessInfo.processInfo.environment["OPENTDFKIT_MLKEM_INTEROP_BIN"] else {
                throw XCTSkip("Set OPENTDFKIT_MLKEM_INTEROP_BIN; see scripts/interop/mlkem/README.md")
            }
            let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
            try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
            defer { try? FileManager.default.removeItem(at: directory) }
            let kas = OpentdfRsKAS(binary: URL(fileURLWithPath: path), keyFile: directory.appendingPathComponent("kas.key"))
            let publicKeyPEM = try kas.run("keygen")
            let kasURL = try XCTUnwrap(URL(string: "https://kas.example.com/kas"))
            let policy = try TDFPolicy(json: MLKEMRewrapTests.policyJSON)
            let plaintext = Data("opened by way of opentdf-rs".utf8)
            let client = try KASRewrapClient(
                configuration: OpenTDFConfiguration.forKasConnect("https://kas.example.com"),
                oauthToken: "token", transport: kas,
            )

            // Archive: read the manifest back from the written file.
            let input = directory.appendingPathComponent("in.txt")
            let output = directory.appendingPathComponent("out.tdf")
            try plaintext.write(to: input)
            _ = try TDFEncryptor().encryptFile(
                inputURL: input, outputURL: output,
                configuration: TDFEncryptionConfiguration(
                    kas: TDFKasInfo(url: kasURL, publicKeyPEM: publicKeyPEM, kid: "m1", keyType: .mlkem1024), policy: policy,
                ),
            )
            let archive = try TDFLoader().load(from: Data(contentsOf: output))
            let archiveKey = try await client.rewrapAndUnwrapTDF(manifest: archive.manifest)
            XCTAssertEqual(try TDFDecryptor().decrypt(container: archive, symmetricKey: archiveKey), plaintext)

            // TDF-JSON and TDF-CBOR share the key access object, after a trip through their encodings.
            let json = try TDFJSONLoader().load(from: TDFJSONBuilder().kasURL(kasURL).kasPublicKey(publicKeyPEM).kasKid("m1")
                .policy(policy).encrypt(plaintext: plaintext).container.serializedData())
            let jsonKey = try await client.rewrapAndUnwrapTDF(manifest: manifest(json.encryptionInformation))
            XCTAssertEqual(try TDFJSONDecryptor().decrypt(container: json, symmetricKey: jsonKey), plaintext)

            let cbor = try TDFCBORLoader().load(from: TDFCBORBuilder().kasURL(kasURL).kasPublicKey(publicKeyPEM).kasKid("m1")
                .policy(policy).encrypt(plaintext: plaintext).container.serializedData())
            let cborKey = try await client.rewrapAndUnwrapTDF(manifest: manifest(cbor.encryptionInformation))
            XCTAssertEqual(try TDFCBORDecryptor().decrypt(container: cbor, symmetricKey: cborKey), plaintext)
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

        func run(_ command: String, input: Data = Data()) throws -> String {
            let process = Process()
            process.executableURL = binary
            process.arguments = [command, keyFile.path]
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
            return String(decoding: output, as: UTF8.self)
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
                        "kasWrappedKey": run("rewrap", input: input),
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
