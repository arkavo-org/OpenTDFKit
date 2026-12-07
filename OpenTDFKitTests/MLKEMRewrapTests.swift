import CryptoKit
@testable import OpenTDFKit
import SwiftCBOR
import XCTest

/// ML-KEM-1024 content keys end to end: encrypt, rewrap through a fake KAS built
/// from the wire definition (TDF-JSON draft-01 §3.3.2 and §3.4), decrypt.
final class MLKEMRewrapTests: XCTestCase {
    private let plaintext = Data("post-quantum payload".utf8)
    private let kasURL = URL(string: "https://kas.example.com/kas")!

    // MARK: - Encrypt

    func testEncryptWritesAnMLKEMWrappedKeyAccessObject() throws {
        let kas = try FakeMLKEMKAS()
        let container = try TDFEncryptor().encrypt(plaintext: plaintext, configuration: configuration(kas)).container
        let kao = try XCTUnwrap(container.manifest.encryptionInformation.keyAccess.first)
        XCTAssertEqual(kao.type.rawValue, "mlkem-wrapped")
        XCTAssertEqual(kao.kid, "m1")
        XCTAssertNil(kao.ephemeralPublicKey)
        XCTAssertEqual(Data(base64Encoded: kao.wrappedKey)?.count, 1638)
        XCTAssertEqual(kao.wrappedKey.count, 2184)
    }

    func testEncryptRefusesAnUnusableMLKEMConfiguration() throws {
        let pem = try TDFCrypto.mlkem1024PublicKeyPEM(MLKEM1024.PrivateKey().publicKey)
        let policy = try Self.policy()
        func encrypt(_ pem: String, kid: String?, keySize: TDFKeySize = .bits256) throws {
            _ = try TDFEncryptor().encrypt(plaintext: plaintext, configuration: TDFEncryptionConfiguration(
                kas: TDFKasInfo(url: kasURL, publicKeyPEM: pem, kid: kid, keyType: .mlkem1024),
                policy: policy, keySize: keySize,
            ))
        }
        for kid in [nil, "", "  "] {
            XCTAssertThrowsError(try encrypt(pem, kid: kid)) {
                XCTAssertEqual($0 as? TDFEncryptError, .mlkemKasRequiresKeyID)
            }
        }
        XCTAssertThrowsError(try encrypt(pem, kid: "m1", keySize: .bits128)) {
            XCTAssertEqual($0 as? TDFEncryptError, .mlkemKasRequiresAES256)
        }
        XCTAssertThrowsError(try encrypt(MLKEMKeyWrapTests.mlkem768PEM(), kid: "m1"))
        XCTAssertThrowsError(try encrypt(P256.KeyAgreement.PrivateKey().publicKey.pemRepresentation, kid: "m1"))
    }

    // MARK: - Rewrap

    func testRewrapAndDecrypt() async throws {
        for reply in [FakeMLKEMKAS.Reply.kasWrappedKey, .entityWrappedKeyWithoutSessionKey] {
            let kas = try FakeMLKEMKAS(reply: reply)
            let container = try TDFEncryptor().encrypt(plaintext: plaintext, configuration: configuration(kas)).container
            let key = try await makeClient(kas).rewrapAndUnwrapTDF(manifest: container.manifest)
            XCTAssertEqual(try TDFDecryptor().decrypt(container: container, symmetricKey: key), plaintext, "\(reply)")
            let requests = await kas.requests
            XCTAssertEqual(requests.map(\.clientKey), [.mlkem1024])
            XCTAssertEqual(requests.first?.algorithm, "mlkem:1024")
        }
    }

    /// A manifest whose splits need different session keys makes one request per
    /// kind, and the shares still combine.
    func testSplitAcrossMLKEMAndECUsesOneRequestPerSessionKey() async throws {
        let kas = try FakeMLKEMKAS()
        let shares = [SymmetricKey(size: .bits256), SymmetricKey(size: .bits256)]
        let manifest = try makeManifest([
            kas.mlkemObject(shares[0], sid: "a"),
            kas.ecObject(shares[1], sid: "b"),
        ])
        let rewrapped = try await makeClient(kas).rewrapAndUnwrapTDFShares(manifest: manifest)
        XCTAssertEqual(rewrapped.map(\.sid), ["a", "b"])
        XCTAssertEqual(rewrapped.map { Self.bytes($0.key) }, shares.map(Self.bytes))
        let requests = await kas.requests
        XCTAssertEqual(requests.map(\.clientKey), [.mlkem1024, .p256])
        XCTAssertEqual(requests.map(\.types), [["mlkem-wrapped"], ["ec-wrapped"]])
    }

    /// A classical alternative for a share that is also ML-KEM-wrapped is not
    /// rewrapped: that would send the share under a classical key.
    func testClassicalAlternativeOfAnMLKEMSplitIsNotSent() async throws {
        let kas = try FakeMLKEMKAS()
        let dek = SymmetricKey(size: .bits256)
        let manifest = try makeManifest([kas.ecObject(dek, sid: "s"), kas.mlkemObject(dek, sid: "s")])
        let key = try await makeClient(kas).rewrapAndUnwrapTDF(manifest: manifest)
        XCTAssertEqual(Self.bytes(key), Self.bytes(dek))

        guard case .permitted = try await makeClient(kas).rewrapAndUnwrapTDFs([manifest])[0] else {
            return XCTFail("expected a key")
        }
        let p256 = P256.KeyAgreement.PrivateKey()
        XCTAssertThrowsError(try makeClient(kas).prepareRewrap(manifest: manifest, clientPrivateKey: p256)) {
            XCTAssertTrue(Self.isMLKEMSessionKeyRequired($0), "\($0)")
        }
        do {
            _ = try await makeClient(kas).rewrap(manifest: manifest, clientPrivateKey: p256)
            XCTFail("expected mlkemSessionKeyRequired")
        } catch KASRewrapError.mlkemSessionKeyRequired {}
        let requests = await kas.requests
        XCTAssertEqual(requests.map(\.types), [["mlkem-wrapped"], ["mlkem-wrapped"]])
    }

    /// The other way round: an ML-KEM client key never carries a classical object.
    func testMLKEMClientKeyIsRefusedForClassicalObjectsBeforeSending() async throws {
        let kas = try FakeMLKEMKAS()
        let client = try makeClient(kas)
        let manifest = try makeManifest([kas.ecObject(SymmetricKey(size: .bits256), sid: nil)])
        let key = try MLKEM1024.PrivateKey()
        XCTAssertThrowsError(try client.prepareRewrap(manifest: manifest, clientPrivateKey: key))
        do {
            _ = try await client.rewrapTDF(manifest: manifest, clientPrivateKey: key)
            XCTFail("expected an error")
        } catch {}
        let requests = await kas.requests
        XCTAssertTrue(requests.isEmpty)
    }

    /// An envelope the KAS damaged fails each way of reading it.
    func testDamagedEnvelopeFromTheKASIsRefused() async throws {
        let kas = try FakeMLKEMKAS(reply: .damagedEnvelope)
        let client = try makeClient(kas)
        let manifest = try makeManifest([kas.mlkemObject(SymmetricKey(size: .bits256), sid: nil)])
        do {
            _ = try await client.rewrapAndUnwrapTDF(manifest: manifest)
            XCTFail("expected an unwrap error")
        } catch {}
        guard case .failed(.unwrapFailed) = try await client.rewrapAndUnwrapTDFs([manifest])[0] else {
            return XCTFail("expected unwrapFailed")
        }
        let key = try MLKEM1024.PrivateKey()
        let answers: [KASRewrapClient.RewrapAnswer] = try [
            answer(.permit, Data(count: 1638)), answer(.fail, nil),
        ]
        for answer in answers {
            XCTAssertThrowsError(try answer.share(for: XCTUnwrap(answer.results.first), clientPrivateKey: key))
        }
    }

    func testP256ClientKeyIsRefusedForMLKEMObjectsBeforeSending() async throws {
        let kas = try FakeMLKEMKAS()
        let client = try makeClient(kas)
        let manifest = try makeManifest([kas.mlkemObject(SymmetricKey(size: .bits256), sid: nil)])
        do {
            _ = try await client.rewrapTDF(manifest: manifest, clientPrivateKey: P256.KeyAgreement.PrivateKey())
            XCTFail("expected mlkemSessionKeyRequired")
        } catch KASRewrapError.mlkemSessionKeyRequired {}
        XCTAssertThrowsError(try client.prepareRewrap(manifest: manifest, clientPrivateKey: P256.KeyAgreement.PrivateKey())) {
            guard case KASRewrapError.mlkemSessionKeyRequired = $0 else {
                return XCTFail("\($0)")
            }
        }
        let requests = await kas.requests
        XCTAssertTrue(requests.isEmpty)
    }

    func testBulkRewrapSplitsTheRequestBySessionKey() async throws {
        let kas = try FakeMLKEMKAS()
        let deks = (0 ..< 3).map { _ in SymmetricKey(size: .bits256) }
        let outcomes = try await makeClient(kas).rewrapAndUnwrapTDFs([
            makeManifest([kas.ecObject(deks[0], sid: nil)]),
            makeManifest([kas.mlkemObject(deks[1], sid: nil)]),
            makeManifest([kas.ecObject(deks[2], sid: nil)]),
        ])
        let opened = outcomes.map { outcome -> Data? in
            guard case let .permitted(key) = outcome else { return nil }
            return Self.bytes(key)
        }
        XCTAssertEqual(opened, deks.map(Self.bytes))
        let requests = await kas.requests
        XCTAssertEqual(requests.map(\.clientKey), [.mlkem1024, .p256])
    }

    /// A KAS that refuses ML-KEM client keys fails only the ML-KEM TDFs of a mixed
    /// list; with nothing else in the list, the call itself fails.
    func testBulkRewrapKeepsTheOtherRequestWhenOneFails() async throws {
        let kas = try FakeMLKEMKAS(refusesMLKEMClients: true)
        let client = try makeClient(kas)
        let dek = SymmetricKey(size: .bits256)
        let mlkem = try makeManifest([kas.mlkemObject(SymmetricKey(size: .bits256), sid: nil)])
        let outcomes = try await client.rewrapAndUnwrapTDFs([mlkem, makeManifest([kas.ecObject(dek, sid: nil)])])
        guard case let .requestFailed(error) = outcomes[0], case let .permitted(key) = outcomes[1] else {
            return XCTFail("\(outcomes)")
        }
        XCTAssertEqual(error as? BulkRewrapError, .httpError(400))
        XCTAssertEqual(Self.bytes(key), Self.bytes(dek))
        do {
            _ = try await client.rewrapAndUnwrapTDFs([mlkem])
            XCTFail("expected httpError")
        } catch BulkRewrapError.httpError(400) {}
    }

    /// Two requests that fail for different reasons keep their own errors.
    func testBulkRewrapReportsEachRequestsOwnError() async throws {
        let kas = try FakeMLKEMKAS()
        let client = try KASRewrapClient(
            configuration: .forKasConnect("https://kas.example.com"), oauthToken: "token",
            transport: ScriptedTransport([.init(400), .init(503), .init(401), .init(401)]),
        )
        let manifests = try [
            makeManifest([kas.ecObject(SymmetricKey(size: .bits256), sid: nil)]),
            makeManifest([kas.mlkemObject(SymmetricKey(size: .bits256), sid: nil)]),
        ]
        let errors = try await client.rewrapAndUnwrapTDFs(manifests).map { outcome -> BulkRewrapError? in
            guard case let .requestFailed(error) = outcome else { return nil }
            return error as? BulkRewrapError
        }
        XCTAssertEqual(errors, [.httpError(503), .httpError(400)])
        do {
            _ = try await client.rewrapAndUnwrapTDFs(manifests)
            XCTFail("expected authenticationFailed")
        } catch BulkRewrapError.authenticationFailed {}
    }

    /// Transport errors: thrown when both requests fail alike, as with one request,
    /// and kept apart when they differ.
    func testBulkRewrapWithTransportErrors() async throws {
        let kas = try FakeMLKEMKAS()
        let manifests = try [
            makeManifest([kas.ecObject(SymmetricKey(size: .bits256), sid: nil)]),
            makeManifest([kas.mlkemObject(SymmetricKey(size: .bits256), sid: nil)]),
        ]
        func outcomes(_ first: URLError.Code, _ second: URLError.Code) async throws -> [BulkRewrapOutcome] {
            try await KASRewrapClient(
                configuration: .forKasConnect("https://kas.example.com"), oauthToken: "token",
                transport: FailingTransport([first, second]),
            ).rewrapAndUnwrapTDFs(manifests)
        }
        do {
            _ = try await outcomes(.notConnectedToInternet, .notConnectedToInternet)
            XCTFail("expected notConnectedToInternet")
        } catch let error as URLError {
            XCTAssertEqual(error.code, .notConnectedToInternet)
        }
        let codes = try await outcomes(.timedOut, .secureConnectionFailed).map { outcome -> URLError.Code? in
            guard case let .requestFailed(error) = outcome else { return nil }
            return (error as? URLError)?.code
        }
        XCTAssertEqual(codes, [.secureConnectionFailed, .timedOut])
    }

    /// A slow first request does not leave the second with an expired token.
    func testBulkRewrapSignsTheSecondRequestAfterTheFirst() async throws {
        let kas = try FakeMLKEMKAS()
        let clock = TestClock()
        let transport = SlowTransport(clock)
        let client = try KASRewrapClient(
            configuration: .forKasConnect("https://kas.example.com"), oauthToken: "token", transport: transport,
            signingKey: P256.Signing.PrivateKey(), sleeper: { clock.sleep($0) }, now: { clock.now },
        )
        _ = try? await client.rewrapAndUnwrapTDFs([
            makeManifest([kas.ecObject(SymmetricKey(size: .bits256), sid: nil)]),
            makeManifest([kas.mlkemObject(SymmetricKey(size: .bits256), sid: nil)]),
        ])
        let lifetimes = await transport.lifetimes
        XCTAssertEqual(lifetimes.count, 2)
        XCTAssertTrue(lifetimes.allSatisfy { $0 > 50 }, "\(lifetimes)")
    }

    /// Both requests are checked against the size limit before either is sent.
    func testBulkRewrapSendsNothingWhenOneRequestIsTooLarge() async throws {
        let kas = try FakeMLKEMKAS()
        let mlkem = try makeManifest([kas.mlkemObject(SymmetricKey(size: .bits256), sid: nil)])
        let classical = try (0 ..< 40).map { _ in try makeManifest([kas.ecObject(SymmetricKey(size: .bits256), sid: nil)]) }
        do {
            _ = try await makeClient(kas).rewrapAndUnwrapTDFs(
                [mlkem] + classical, options: BulkRewrapOptions(maxRequestBodyBytes: 16000),
            )
            XCTFail("expected requestTooLarge")
        } catch BulkRewrapError.requestTooLarge {}
        let requests = await kas.requests
        XCTAssertTrue(requests.isEmpty)
    }

    /// On a mixed manifest the ML-KEM form and `prepareRewrap` send their own
    /// objects. The P-256 `rewrapTDF` refuses, since its result ids index the KAS's
    /// full list.
    func testEachClientKeySendsItsOwnObjectsOfAMixedManifest() async throws {
        let kas = try FakeMLKEMKAS()
        let client = try makeClient(kas)
        let shares = [SymmetricKey(size: .bits256), SymmetricKey(size: .bits256)]
        let manifest = try makeManifest([kas.ecObject(shares[0], sid: "b"), kas.mlkemObject(shares[1], sid: "a")])
        XCTAssertEqual(client.keyAccessObjects(in: manifest, for: .p256).map(\.sid), ["b"])
        XCTAssertEqual(client.keyAccessObjects(in: manifest, for: .mlkem1024).map(\.sid), ["a"])

        let mlkemKey = try MLKEM1024.PrivateKey()
        let mlkem = try await client.rewrapTDF(manifest: manifest, clientPrivateKey: mlkemKey)
        let wrapped = try XCTUnwrap(mlkem.wrappedKeys["kao-0"])
        XCTAssertEqual(
            try Self.bytes(TDFKAS.unwrap(wrappedKey: wrapped, receiverPrivateKey: mlkemKey)), Self.bytes(shares[1]),
        )
        do {
            _ = try await client.rewrapTDF(manifest: manifest, clientPrivateKey: P256.KeyAgreement.PrivateKey())
            XCTFail("expected mlkemSessionKeyRequired")
        } catch KASRewrapError.mlkemSessionKeyRequired {}
        let prepared = try client.prepareRewrap(manifest: manifest, clientPrivateKey: P256.KeyAgreement.PrivateKey())
        XCTAssertEqual(prepared.keyAccessObjects.map(\.sid), ["b"])
        let requests = await kas.requests
        XCTAssertEqual(requests.map(\.types), [["mlkem-wrapped"]])
    }

    // MARK: - Bulk rewrap within the KAS's ML-KEM cap

    /// The KAS refuses more than 8 `mlkem-wrapped` objects in one request, so 9
    /// ML-KEM TDFs go in two, and the outcomes stay in input order.
    func testBulkRewrapSplitsMLKEMTDFsAtTheKASCap() async throws {
        let kas = try FakeMLKEMKAS()
        let deks = Self.keys(9)
        let outcomes = try await makeClient(kas).rewrapAndUnwrapTDFs(deks.map { try mlkemTDF(kas, $0) })
        XCTAssertEqual(Self.opened(outcomes), deks.map(Self.bytes))
        let requests = await kas.requests
        XCTAssertEqual(requests.map(\.mlkemObjects), [8, 1])
        XCTAssertEqual(requests.map(\.clientKey), [.mlkem1024, .mlkem1024])
    }

    func testBulkRewrapSendsEightMLKEMTDFsInOneRequest() async throws {
        let kas = try FakeMLKEMKAS()
        let deks = Self.keys(8)
        let outcomes = try await makeClient(kas).rewrapAndUnwrapTDFs(deks.map { try mlkemTDF(kas, $0) })
        XCTAssertEqual(Self.opened(outcomes), deks.map(Self.bytes))
        let requests = await kas.requests
        XCTAssertEqual(requests.map(\.mlkemObjects), [8])
    }

    /// The cap counts key access objects, as the KAS does, not TDFs: five TDFs
    /// with two alternatives each are ten objects.
    func testBulkRewrapCountsMLKEMKeyAccessObjectsNotTDFs() async throws {
        let kas = try FakeMLKEMKAS()
        let deks = Self.keys(5)
        let outcomes = try await makeClient(kas).rewrapAndUnwrapTDFs(deks.map { try mlkemTDF(kas, $0, objects: 2) })
        XCTAssertEqual(Self.opened(outcomes), deks.map(Self.bytes))
        let requests = await kas.requests
        XCTAssertEqual(requests.map(\.mlkemObjects), [8, 2])
    }

    /// The client does not read the Policy ID: an ML-KEM TDF whose policy
    /// `uuid` is not a hyphenated UUID is sent like any other, and the KAS
    /// decides.
    func testBulkRewrapSendsMLKEMTDFWhateverItsPolicyID() async throws {
        let kas = try FakeMLKEMKAS()
        let deks = Self.keys(3)
        var unhyphenated = try mlkemTDF(kas, deks[1])
        let policy = Data(#"{"uuid":"0f8fad5bd9cb469fa16570867728950e","body":{"dataAttributes":[],"dissem":[]}}"#.utf8)
        unhyphenated.encryptionInformation.policy = policy.base64EncodedString()
        unhyphenated.encryptionInformation.keyAccess[0].policyBinding = TDFCrypto.policyBinding(
            policy: policy, symmetricKey: deks[1],
        )
        let outcomes = try await makeClient(kas).rewrapAndUnwrapTDFs([
            mlkemTDF(kas, deks[0]), unhyphenated, ecTDF(kas, deks[2]),
        ])
        XCTAssertEqual(Self.opened(outcomes), deks.map(Self.bytes))
        let requests = await kas.requests
        XCTAssertEqual(requests.map(\.clientKey), [.mlkem1024, .p256])
        XCTAssertEqual(requests.map(\.mlkemObjects), [2, 0])
    }

    /// The ML-KEM requests go first, then the one P-256 request; the outcomes
    /// of an interleaved list stay in input order.
    func testBulkRewrapMixedListAcrossSeveralRequests() async throws {
        let kas = try FakeMLKEMKAS()
        let deks = Self.keys(12)
        // Every fourth TDF is P-256: 9 ML-KEM and 3 P-256.
        let manifests = try deks.enumerated().map { index, dek in
            try index % 4 == 3 ? ecTDF(kas, dek) : mlkemTDF(kas, dek)
        }
        let outcomes = try await makeClient(kas).rewrapAndUnwrapTDFs(manifests)
        XCTAssertEqual(Self.opened(outcomes), deks.map(Self.bytes))
        let requests = await kas.requests
        XCTAssertEqual(requests.map(\.clientKey), [.mlkem1024, .mlkem1024, .p256])
        XCTAssertEqual(requests.map(\.mlkemObjects), [8, 1, 0])
        XCTAssertEqual(requests.map(\.types.count), [8, 1, 3])
    }

    /// A request that fails as a whole fails only its own TDFs.
    func testBulkRewrapKeepsTheOtherRequestsWhenOneFails() async throws {
        let kas = try FakeMLKEMKAS(failedRequests: [1])
        let deks = Self.keys(18)
        // 17 ML-KEM TDFs in requests 0, 1 and 2, then a P-256 one in request 3.
        let manifests = try deks.dropLast().map { try mlkemTDF(kas, $0) } + [ecTDF(kas, deks[17])]
        let outcomes = try await makeClient(kas).rewrapAndUnwrapTDFs(manifests)
        let inFailedRequest = 8 ..< 16
        XCTAssertEqual(Self.opened(outcomes), deks.indices.map { inFailedRequest.contains($0) ? nil : Self.bytes(deks[$0]) })
        XCTAssertEqual(Self.requestErrors(outcomes), deks.indices.map { inFailedRequest.contains($0) ? .httpError(503) : nil })
        let requests = await kas.requests
        XCTAssertEqual(requests.map(\.mlkemObjects), [8, 8, 1, 0])
    }

    /// Every request failing with the same error fails the call, as one request
    /// would; different errors stay with their TDFs.
    func testBulkRewrapThrowsOnlyWhenEveryRequestFailsAlike() async throws {
        let kas = try FakeMLKEMKAS(failedRequests: [0, 1, 2])
        let manifests = try Self.keys(17).map { try mlkemTDF(kas, $0) }
        do {
            _ = try await makeClient(kas).rewrapAndUnwrapTDFs(manifests)
            XCTFail("expected httpError(503)")
        } catch BulkRewrapError.httpError(503) {}
        let sent = await kas.requests.count
        XCTAssertEqual(sent, 3)

        let client = try KASRewrapClient(
            configuration: .forKasConnect("https://kas.example.com"), oauthToken: "token",
            transport: ScriptedTransport([.init(503), .init(503), .init(401)]),
        )
        let outcomes = try await client.rewrapAndUnwrapTDFs(manifests)
        XCTAssertEqual(Self.requestErrors(outcomes), Array(repeating: .httpError(503), count: 16) + [.authenticationFailed])
    }

    /// A KAS with a lower cap gets smaller requests.
    func testBulkRewrapHonoursACustomMLKEMCap() async throws {
        let kas = try FakeMLKEMKAS()
        let deks = Self.keys(7)
        let outcomes = try await makeClient(kas).rewrapAndUnwrapTDFs(
            deks.map { try mlkemTDF(kas, $0) }, options: BulkRewrapOptions(maxMLKEMKeyAccessObjectsPerRequest: 3),
        )
        XCTAssertEqual(Self.opened(outcomes), deks.map(Self.bytes))
        let requests = await kas.requests
        XCTAssertEqual(requests.map(\.mlkemObjects), [3, 3, 1])
        XCTAssertEqual(BulkRewrapOptions().maxMLKEMKeyAccessObjectsPerRequest, 8)
        XCTAssertEqual(BulkRewrapOptions(maxMLKEMKeyAccessObjectsPerRequest: 0).maxMLKEMKeyAccessObjectsPerRequest, 1)
    }

    /// A TDF whose own `mlkem-wrapped` objects exceed the cap can never be sent:
    /// it fails locally and the rest still open. Alone, it sends nothing and the
    /// call does not throw.
    func testBulkRewrapRefusesATDFOverTheMLKEMCapUnsent() async throws {
        let kas = try FakeMLKEMKAS()
        let deks = Self.keys(3)
        let manifests = try [mlkemTDF(kas, deks[0]), mlkemTDF(kas, deks[1], objects: 9), ecTDF(kas, deks[2])]
        let outcomes = try await makeClient(kas).rewrapAndUnwrapTDFs(manifests)
        XCTAssertEqual(Self.opened(outcomes), [Self.bytes(deks[0]), nil, Self.bytes(deks[2])])
        guard case .failed(.invalidManifest) = outcomes[1] else {
            return XCTFail("\(outcomes[1])")
        }
        let requests = await kas.requests
        XCTAssertEqual(requests.map(\.mlkemObjects), [1, 0])

        let alone = try await makeClient(kas).rewrapAndUnwrapTDFs([manifests[1]])
        guard case .failed(.invalidManifest) = alone[0] else {
            return XCTFail("\(alone)")
        }
        let sent = await kas.requests.count
        XCTAssertEqual(sent, 2)
    }

    /// ML-KEM TDFs go in requests of their own, so only P-256 TDFs count toward
    /// the policy limit of the one P-256 request.
    func testBulkRewrapPolicyLimitCountsOnlyTheP256Request() async throws {
        let kas = try FakeMLKEMKAS()
        let dek = SymmetricKey(size: .bits256)
        let manifests = try [mlkemTDF(kas, dek)] + (0 ..< BulkRewrapOptions.policyLimit).map { _ in try ecTDF(kas, dek) }
        let outcomes = try await makeClient(kas).rewrapAndUnwrapTDFs(manifests)
        XCTAssertEqual(Self.opened(outcomes), Array(repeating: Self.bytes(dek), count: manifests.count))
        let requests = await kas.requests
        XCTAssertEqual(requests.map(\.types.count), [1, BulkRewrapOptions.policyLimit])
    }

    /// Cancelling stops the call before its next request, each of which costs
    /// the KAS KMS calls.
    func testBulkRewrapSendsNoFurtherRequestOnceCancelled() async throws {
        let kas = try FakeMLKEMKAS()
        let client = try KASRewrapClient(
            configuration: .forKasConnect("https://kas.example.com"), oauthToken: "token",
            transport: CancellingTransport(kas),
        )
        let manifests = try Self.keys(9).map { try mlkemTDF(kas, $0) }
        do {
            _ = try await Task { try await client.rewrapAndUnwrapTDFs(manifests) }.value
            XCTFail("expected cancellation")
        } catch is CancellationError {}
        let sent = await kas.requests.count
        XCTAssertEqual(sent, 1)
    }

    // MARK: - On-device KAS

    /// The whole pending path with an ML-KEM client key: 202, poll, 200, unwrap.
    func testPendingRewrapWithAnMLKEMClientKey() async throws {
        let kas = try FakeMLKEMKAS()
        let dek = SymmetricKey(size: .bits256)
        let manifest = try makeManifest([kas.mlkemObject(dek, sid: "s")])
        let clientKey = try MLKEM1024.PrivateKey()
        let wrapped = try TDFKAS.rewrap(
            keyAccessObject: manifest.encryptionInformation.keyAccess[0], policyBase64: Self.policyBase64,
            kasPrivateKey: kas.mlkemKey, receiverPublicKey: clientKey.publicKey,
        )
        let body = try TDFKAS.mlkemRewrapResponseBody(responses: [.init(requestID: "policy", results: [
            .init(keyAccessObjectId: "kao-0", status: .permit, kasWrappedKey: wrapped, error: nil, metadata: [:]),
        ])])
        let clock = TestClock()
        let client = try KASRewrapClient(
            configuration: .forKasConnect("https://kas.example.com"), oauthToken: "token",
            transport: ScriptedTransport([
                .init(202, headers: ["Location": "/requests/abc", "Retry-After": "2"]), .init(200, body: body),
            ]),
            signingKey: P256.Signing.PrivateKey(), sleeper: { clock.sleep($0) }, now: { clock.now },
        )
        guard case let .answered(_, shares) = try await client.rewrap(manifest: manifest, clientPrivateKey: clientKey) else {
            return XCTFail("expected an answer")
        }
        XCTAssertEqual(shares.map(\.sid), ["s"])
        XCTAssertEqual(shares.map { Self.bytes($0.key) }, [Self.bytes(dek)])
    }

    /// The owner-KAS path: prepare, verify, `TDFKAS.rewrap`, answer, share.
    func testOnDeviceKASRewrapsForAnMLKEMClient() throws {
        let kas = try FakeMLKEMKAS()
        let signingKey = P256.Signing.PrivateKey()
        let client = try KASRewrapClient(
            configuration: OpenTDFConfiguration.forKasConnect("https://kas.example.com"),
            oauthToken: "token", transport: kas, signingKey: signingKey,
        )
        let dek = SymmetricKey(size: .bits256)
        let manifest = try makeManifest([kas.mlkemObject(dek, sid: "s")])
        let clientKey = try MLKEM1024.PrivateKey()
        let prepared = try client.prepareRewrap(manifest: manifest, clientPrivateKey: clientKey)

        let request = try TDFKAS.verifyRewrapRequest(body: prepared.body, signingPublicKey: signingKey.publicKey)
        guard case let .mlkem1024(receiver) = request.clientPublicKey else {
            return XCTFail("expected an ML-KEM-1024 client key")
        }
        XCTAssertEqual(TDFKAS.publicKeyFingerprint(receiver), TDFKAS.publicKeyFingerprint(clientKey.publicKey))
        let policy = try XCTUnwrap(request.policies.first)
        let entry = try XCTUnwrap(policy.keyAccessObjects.first)
        let wrapped = try TDFKAS.rewrap(
            keyAccessObject: entry.keyAccessObject, policyBase64: policy.policyBase64,
            kasPrivateKey: kas.mlkemKey, receiverPublicKey: receiver,
        )
        let body = try TDFKAS.mlkemRewrapResponseBody(responses: [.init(requestID: policy.requestID, results: [
            .init(keyAccessObjectId: entry.id, status: .permit, kasWrappedKey: wrapped, error: nil, metadata: [:]),
        ])])
        let answer = try client.answer(
            from: body, digest: prepared.requestTokenDigest, keyAccessObjects: prepared.keyAccessObjects,
        )
        let share = try answer.share(for: XCTUnwrap(answer.results.first), clientPrivateKey: clientKey)
        XCTAssertEqual(share.sid, "s")
        XCTAssertEqual(Self.bytes(share.key), Self.bytes(dek))
    }

    func testOnDeviceKASRefusesWhatItShouldNotRewrap() throws {
        let kas = try FakeMLKEMKAS()
        let receiver = try MLKEM1024.PrivateKey().publicKey
        let dek = SymmetricKey(size: .bits256)
        let object = try kas.mlkemObject(dek, sid: nil)
        func rewrap(_ kao: TDFKeyAccessObject, policy: String) throws {
            _ = try TDFKAS.rewrap(
                keyAccessObject: kao, policyBase64: policy, kasPrivateKey: kas.mlkemKey, receiverPublicKey: receiver,
            )
        }
        XCTAssertNoThrow(try rewrap(object, policy: Self.policyBase64))
        let otherPolicy = Data(#"{"uuid":"1b4e28ba-2fa1-41d2-883f-0016d3cca427","body":{"dataAttributes":[],"dissem":[]}}"#.utf8)
        XCTAssertThrowsError(try rewrap(object, policy: otherPolicy.base64EncodedString())) {
            XCTAssertEqual($0 as? TDFKASError, .policyBindingRefused)
        }
        XCTAssertThrowsError(try rewrap(object, policy: Data("{}".utf8).base64EncodedString())) {
            XCTAssertEqual($0 as? TDFKASError, .policyBindingRefused)
        }
        XCTAssertThrowsError(try rewrap(kas.ecObject(dek, sid: nil), policy: Self.policyBase64)) {
            XCTAssertEqual($0 as? TDFKASError, .unsupportedKeyAccessType("ec-wrapped"))
        }
        var notWrapped = object
        notWrapped.wrappedKey = Data(count: 1638).base64EncodedString()
        XCTAssertThrowsError(try rewrap(notWrapped, policy: Self.policyBase64)) {
            XCTAssertEqual($0 as? TDFKASError, .keyUnwrapFailed)
        }
        notWrapped.wrappedKey = "not base64!"
        XCTAssertThrowsError(try rewrap(notWrapped, policy: Self.policyBase64)) {
            XCTAssertEqual($0 as? TDFKASError, .invalidWrappedKeyEncoding)
        }
        // go's legacy hex binding, and another algorithm.
        let raw = try XCTUnwrap(Data(base64Encoded: object.policyBinding.hash))
        let hex = Data(raw.map { String(format: "%02x", $0) }.joined().utf8).base64EncodedString()
        for binding in [
            TDFPolicyBinding(alg: "HS256", hash: hex), TDFPolicyBinding(alg: "GMAC", hash: object.policyBinding.hash),
        ] {
            var rebound = object
            rebound.policyBinding = binding
            XCTAssertThrowsError(try rewrap(rebound, policy: Self.policyBase64), binding.alg)
        }
        // An ML-KEM-768 key compiles here, and opens nothing.
        XCTAssertThrowsError(try TDFKAS.rewrap(
            keyAccessObject: object, policyBase64: Self.policyBase64,
            kasPrivateKey: MLKEM768.PrivateKey(), receiverPublicKey: receiver,
        )) {
            XCTAssertEqual($0 as? TDFKASError, .keyUnwrapFailed)
        }
        // The P-256 KAS path never serves an ML-KEM object.
        XCTAssertThrowsError(try TDFKAS.rewrap(
            keyAccessObject: object, policyBase64: Self.policyBase64,
            kasPrivateKey: kas.ecKey, receiverPublicKey: P256.KeyAgreement.PrivateKey().publicKey,
        )) {
            XCTAssertEqual($0 as? TDFKASError, .unsupportedKeyAccessType("mlkem-wrapped"))
        }
    }

    func testMLKEMResponseBodyRefusesInconsistentResults() throws {
        XCTAssertThrowsError(try answer(.permit, nil))
        XCTAssertThrowsError(try answer(.fail, Data(count: 1638)))
    }

    // MARK: - TDF-JSON and TDF-CBOR

    /// The decryptors read what the draft allows and refuse the rest.
    func testInlinePayloadChecks() throws {
        let pem = try TDFCrypto.mlkem1024PublicKeyPEM(MLKEM1024.PrivateKey().publicKey)
        func decrypt(_ plaintext: Data, _ edit: (inout [String: Any]) -> Void = { _ in }) throws -> Data {
            let result = try TDFJSONBuilder().kasURL(kasURL).kasPublicKey(pem).kasKid("m1").policy(Self.policy())
                .encrypt(plaintext: plaintext)
            var json = try XCTUnwrap(
                JSONSerialization.jsonObject(with: result.container.serializedData()) as? [String: Any],
            )
            edit(&json)
            let container = try TDFJSONLoader().load(from: JSONSerialization.data(withJSONObject: json))
            return try TDFJSONDecryptor().decrypt(container: container, symmetricKey: result.symmetricKey)
        }
        func editSegment(_ json: inout [String: Any], _ edit: (inout [String: Any]) -> Void) {
            Self.edit(&json, ["manifest", "encryptionInformation", "integrityInformation"]) { integrity in
                var segments = integrity["segments"] as? [[String: Any]] ?? []
                XCTAssertEqual(segments.count, 1)
                edit(&segments[0])
                integrity["segments"] = segments
                integrity["segmentSizeDefault"] = 2_097_152
            }
        }
        XCTAssertEqual(try decrypt(plaintext), plaintext)
        XCTAssertEqual(try decrypt(Data()), Data())
        XCTAssertEqual(try decrypt(plaintext) { editSegment(&$0) { $0["segmentSize"] = nil } }, plaintext)
        XCTAssertEqual(try decrypt(plaintext) { editSegment(&$0) { $0["encryptedSegmentSize"] = nil } }, plaintext)

        XCTAssertThrowsError(try decrypt(plaintext) { editSegment(&$0) { $0["encryptedSegmentSize"] = 999 } })
        func editIV(_ json: inout [String: Any], _ change: (Data) -> Data) {
            Self.edit(&json, ["manifest", "encryptionInformation", "method"]) { method in
                let iv = Data(base64Encoded: method["iv"] as? String ?? "") ?? Data()
                XCTAssertEqual(iv.count, 12)
                method["iv"] = change(iv).base64EncodedString()
            }
        }
        for change in [{ $0.dropLast() }, { $0 + Data(count: 12) }] as [(Data) -> Data] {
            XCTAssertThrowsError(try decrypt(plaintext) { editIV(&$0, change) })
        }
        XCTAssertThrowsError(try decrypt(plaintext) { json in
            Self.edit(&json, ["payload"]) { payload in
                var value = Data(base64Encoded: payload["value"] as? String ?? "") ?? Data()
                XCTAssertFalse(value.isEmpty)
                value[0] ^= 1
                payload["value"] = value.base64EncodedString()
            }
        })
    }

    /// `remoteWrapped` lost its TDF-CBOR number to `mlkem-wrapped`.
    func testTDFCBORRefusesToWriteRemoteWrapped() throws {
        let pem = try TDFCrypto.mlkem1024PublicKeyPEM(MLKEM1024.PrivateKey().publicKey)
        let envelope = try TDFCBORBuilder().kasURL(kasURL).kasPublicKey(pem).kasKid("m1").policy(Self.policy())
            .encrypt(plaintext: plaintext).container.envelope
        var information = envelope.manifest.encryptionInformation
        information.keyAccess[0].type = .remoteWrapped
        let rewritten = TDFCBOREnvelope(
            manifest: TDFCBORManifest(encryptionInformation: information), payload: envelope.payload,
        )
        XCTAssertNoThrow(try envelope.toCBORData())
        XCTAssertThrowsError(try rewritten.toCBORData())
    }

    func testTDFJSONAndTDFCBORRoundTrip() throws {
        let kas = try FakeMLKEMKAS()
        let pem = TDFCrypto.mlkem1024PublicKeyPEM(kas.mlkemKey.publicKey)
        let json = try TDFJSONBuilder().kasURL(kasURL).kasPublicKey(pem).kasKid("m1").policy(Self.policy())
            .encrypt(plaintext: plaintext)
        let loadedJSON = try TDFJSONLoader().load(from: json.container.serializedData())
        let jsonKey = try openKey(loadedJSON.encryptionInformation, kas: kas)
        try assertIVOpensPayload(loadedJSON.encryptionInformation, loadedJSON.payloadData, key: jsonKey)
        XCTAssertEqual(try TDFJSONDecryptor().decrypt(container: loadedJSON, symmetricKey: jsonKey), plaintext)

        let cbor = try TDFCBORBuilder().kasURL(kasURL).kasPublicKey(pem).kasKid("m1").policy(Self.policy())
            .encrypt(plaintext: plaintext)
        let loadedCBOR = try TDFCBORLoader().load(from: cbor.container.serializedData())
        let cborKey = try openKey(loadedCBOR.encryptionInformation, kas: kas)
        try assertIVOpensPayload(loadedCBOR.encryptionInformation, loadedCBOR.payloadData, key: cborKey)
        XCTAssertEqual(try TDFCBORDecryptor().decrypt(container: loadedCBOR, symmetricKey: cborKey), plaintext)
    }

    /// Key access type 2 on the wire, per TDF-CBOR draft-01.
    func testTDFCBORWritesTheDraft01EnumValue() throws {
        let kas = try FakeMLKEMKAS()
        let data = try TDFCBORBuilder().kasURL(kasURL).kasPublicKey(TDFCrypto.mlkem1024PublicKeyPEM(kas.mlkemKey.publicKey))
            .kasKid("m1").policy(Self.policy()).encrypt(plaintext: plaintext).container.serializedData()
        func member(_ map: CBOR?, _ key: Int) -> CBOR? {
            guard case let .map(members)? = map else { return nil }
            return members[.unsignedInt(UInt64(key))]
        }
        var root = try CBOR.decode([UInt8](data))
        if case let .tagged(_, inner)? = root {
            root = inner
        }
        let info = member(member(root, TDFCBORKey.manifest.rawValue), TDFCBORManifestKey.encryptionInformation.rawValue)
        guard case let .array(objects)? = member(info, TDFCBOREncInfoKey.keyAccess.rawValue) else {
            return XCTFail("no keyAccess array")
        }
        XCTAssertEqual(member(objects.first, TDFCBORKeyAccessKey.type.rawValue), .unsignedInt(2))
    }

    /// An EC key is wrapped to only when the caller says it is one.
    func testInlineBuildersRefuseAnUnnamedECKey() throws {
        let pem = P256.KeyAgreement.PrivateKey().publicKey.pemRepresentation
        let policy = try Self.policy()
        let json = TDFJSONBuilder().kasURL(kasURL).policy(policy)
        let cbor = TDFCBORBuilder().kasURL(kasURL).policy(policy)
        for encrypt in [
            { _ = try json.kasPublicKey(pem).encrypt(plaintext: self.plaintext) },
            { _ = try cbor.kasPublicKey(pem).encrypt(plaintext: self.plaintext) },
        ] {
            XCTAssertThrowsError(try encrypt()) {
                guard case TDFCryptoError.invalidMLKEMPublicKey = $0 else {
                    return XCTFail("\($0)")
                }
            }
        }
        let named = try json.kasECPublicKey(pem).encrypt(plaintext: plaintext)
        XCTAssertEqual(named.container.encryptionInformation.keyAccess.map(\.type), [.ecWrapped])
    }

    func testInlineBuildersRefuseAMissingKidAndMLKEM768() throws {
        let pem = try TDFCrypto.mlkem1024PublicKeyPEM(MLKEM1024.PrivateKey().publicKey)
        let policy = try Self.policy()
        XCTAssertThrowsError(try TDFJSONBuilder().kasURL(kasURL).kasPublicKey(pem).policy(policy).encrypt(plaintext: plaintext)) {
            XCTAssertEqual($0 as? TDFEncryptError, .mlkemKasRequiresKeyID)
        }
        XCTAssertThrowsError(
            try TDFCBORBuilder().kasURL(kasURL).kasPublicKey(MLKEMKeyWrapTests.mlkem768PEM()).kasKid("m1").policy(policy)
                .encrypt(plaintext: plaintext),
        ) {
            guard case TDFCryptoError.invalidMLKEMPublicKey = $0 else {
                return XCTFail("\($0)")
            }
        }
    }

    // MARK: - Public key fetch

    func testFetchRefusesAKASThatAnswersWithAnotherKey() async throws {
        let kas = try FakeMLKEMKAS()
        let fetched = try await makeClient(kas).fetchKasMLKEM1024PublicKey()
        XCTAssertEqual(fetched.kid, "m1")
        XCTAssertEqual(fetched.key.rawRepresentation, kas.mlkemKey.publicKey.rawRepresentation)

        for pem in try [P256.KeyAgreement.PrivateKey().publicKey.pemRepresentation, MLKEMKeyWrapTests.mlkem768PEM()] {
            do {
                _ = try await makeClient(FakeMLKEMKAS(publicKeyPEM: pem)).fetchKasMLKEM1024PublicKey()
                XCTFail("expected keyFetchFailed")
            } catch KASRewrapError.keyFetchFailed {}
        }
    }

    func testFetchOverLegacyREST() async throws {
        let configuration = try JSONDecoder().decode(OpenTDFConfiguration.self, from: Data("""
        {"kas":{"uri":"https://kas.example.com","algorithms":[],
        "rewrap_url":"https://kas.example.com/kas/v2/rewrap",
        "public_key_url":"https://kas.example.com/kas/v2/kas_public_key"}}
        """.utf8))
        let key = try MLKEM1024.PrivateKey().publicKey
        let body = try JSONSerialization.data(withJSONObject: ["publicKey": TDFCrypto.mlkem1024PublicKeyPEM(key), "kid": "m1"])
        let transport = ScriptedTransport([.init(200, body: body)])
        let fetched = try await KASRewrapClient(configuration: configuration, oauthToken: "token", transport: transport)
            .fetchKasMLKEM1024PublicKey()
        XCTAssertEqual(fetched.key.rawRepresentation, key.rawRepresentation)
        let urls = await transport.requests.map(\.url)
        XCTAssertEqual(urls, ["https://kas.example.com/kas/v2/kas_public_key?algorithm=mlkem:1024"])
    }

    // MARK: - Helpers

    static let policyJSON = Data(#"{"uuid":"0f8fad5b-d9cb-469f-a165-70867728950e","body":{"dataAttributes":[],"dissem":[]}}"#.utf8)
    static let policyBase64 = policyJSON.base64EncodedString()

    private static func policy() throws -> TDFPolicy {
        try TDFPolicy(json: policyJSON)
    }

    static func bytes(_ key: SymmetricKey) -> Data {
        key.withUnsafeBytes { Data($0) }
    }

    private static func keys(_ count: Int) -> [SymmetricKey] {
        (0 ..< count).map { _ in SymmetricKey(size: .bits256) }
    }

    /// Each outcome's key, nil unless permitted.
    private static func opened(_ outcomes: [BulkRewrapOutcome]) -> [Data?] {
        outcomes.map { outcome in
            guard case let .permitted(key) = outcome else { return nil }
            return bytes(key)
        }
    }

    /// Each outcome's `.requestFailed` error, nil otherwise.
    private static func requestErrors(_ outcomes: [BulkRewrapOutcome]) -> [BulkRewrapError?] {
        outcomes.map { outcome in
            guard case let .requestFailed(error) = outcome else { return nil }
            return error as? BulkRewrapError
        }
    }

    /// A TDF with `objects` alternative `mlkem-wrapped` objects for `dek`.
    private func mlkemTDF(_ kas: FakeMLKEMKAS, _ dek: SymmetricKey, objects: Int = 1) throws -> TDFManifest {
        try makeManifest((0 ..< objects).map { _ in try kas.mlkemObject(dek, sid: nil) })
    }

    private func ecTDF(_ kas: FakeMLKEMKAS, _ dek: SymmetricKey) throws -> TDFManifest {
        try makeManifest([kas.ecObject(dek, sid: nil)])
    }

    private func configuration(_ kas: FakeMLKEMKAS) throws -> TDFEncryptionConfiguration {
        try TDFEncryptionConfiguration(
            kas: TDFKasInfo(
                url: kasURL, publicKeyPEM: TDFCrypto.mlkem1024PublicKeyPEM(kas.mlkemKey.publicKey),
                kid: "m1", keyType: .mlkem1024,
            ),
            policy: Self.policy(),
        )
    }

    private func makeClient(_ kas: FakeMLKEMKAS) throws -> KASRewrapClient {
        try KASRewrapClient(
            configuration: OpenTDFConfiguration.forKasConnect("https://kas.example.com"),
            oauthToken: "token", transport: kas,
        )
    }

    private static func isMLKEMSessionKeyRequired(_ error: any Error) -> Bool {
        if case KASRewrapError.mlkemSessionKeyRequired = error {
            true
        } else {
            false
        }
    }

    /// Edits the JSON object at `path` in place.
    private static func edit(_ json: inout [String: Any], _ path: [String], _ change: (inout [String: Any]) -> Void) {
        guard let key = path.first else { return change(&json) }
        guard var child = json[key] as? [String: Any] else { return XCTFail("no \(key)") }
        edit(&child, Array(path.dropFirst()), change)
        json[key] = child
    }

    /// A client's reading of an on-device KAS's answer with one result.
    private func answer(_ status: TDFKAS.ResultStatus, _ wrappedKey: Data?) throws -> KASRewrapClient.RewrapAnswer {
        let kas = try FakeMLKEMKAS()
        let body = try TDFKAS.mlkemRewrapResponseBody(responses: [.init(requestID: "policy", results: [
            .init(keyAccessObjectId: "kao-0", status: status, kasWrappedKey: wrappedKey, error: nil, metadata: [:]),
        ])])
        return try makeClient(kas).answer(
            from: body, digest: Data(), keyAccessObjects: [kas.mlkemObject(SymmetricKey(size: .bits256), sid: nil)],
        )
    }

    /// As the drafts have it: `method.iv` is the 12-byte IV of `ciphertext ‖ tag`.
    private func assertIVOpensPayload(_ info: TDFEncryptionInformation, _ payload: Data, key: SymmetricKey) throws {
        let iv = try XCTUnwrap(Data(base64Encoded: info.method.iv))
        XCTAssertEqual(iv.count, 12)
        XCTAssertEqual(try AES.GCM.open(AES.GCM.SealedBox(combined: iv + payload), using: key), plaintext)
    }

    private func openKey(_ info: TDFEncryptionInformation, kas: FakeMLKEMKAS) throws -> SymmetricKey {
        let kao = try XCTUnwrap(info.keyAccess.first)
        XCTAssertEqual(kao.type, .mlkemWrapped)
        XCTAssertEqual(kao.kid, "m1")
        XCTAssertNil(kao.ephemeralPublicKey)
        return try TDFCrypto.unwrapSymmetricKeyWithMLKEM1024(
            privateKey: kas.mlkemKey, wrappedKey: XCTUnwrap(Data(base64Encoded: kao.wrappedKey)),
        )
    }

    private func makeManifest(_ keyAccess: [TDFKeyAccessObject]) -> TDFManifest {
        TDFManifest(
            schemaVersion: "4.3.0",
            payload: TDFPayloadDescriptor(type: .reference, url: "0.payload", protocolValue: .zip, isEncrypted: true),
            encryptionInformation: TDFEncryptionInformation(
                type: .split, keyAccess: keyAccess,
                method: TDFMethodDescriptor(algorithm: "AES-256-GCM", iv: "", isStreamable: true),
                policy: Self.policyBase64,
            ),
        )
    }
}

/// Takes 90 s over each request, then refuses it; records how long its token had left.
private actor SlowTransport: KASRewrapTransport {
    private let clock: TestClock
    private(set) var lifetimes: [TimeInterval] = []

    init(_ clock: TestClock) {
        self.clock = clock
    }

    func send(_ request: URLRequest) async throws -> (Data, HTTPURLResponse) {
        let envelope = try XCTUnwrap(JSONSerialization.jsonObject(with: request.httpBody ?? Data()) as? [String: String])
        let token = try XCTUnwrap(envelope["signed_request_token"]).split(separator: ".")
        let claims = try JSONSerialization.jsonObject(with: XCTUnwrap(Data(base64URLEncoded: token[1]))) as? [String: Any]
        let expiry = try XCTUnwrap(claims?["exp"] as? TimeInterval)
        lifetimes.append(expiry - clock.now.timeIntervalSince1970)
        clock.sleep(90)
        return (Data(), HTTPURLResponse(url: request.url!, statusCode: 503, httpVersion: nil, headerFields: nil)!)
    }
}

/// Passes each request to `kas`, then cancels the task that sent it.
private struct CancellingTransport: KASRewrapTransport {
    let kas: FakeMLKEMKAS

    init(_ kas: FakeMLKEMKAS) {
        self.kas = kas
    }

    func send(_ request: URLRequest) async throws -> (Data, HTTPURLResponse) {
        let answer = try await kas.send(request)
        withUnsafeCurrentTask { $0?.cancel() }
        return answer
    }
}

/// Fails each request with the next error.
private actor FailingTransport: KASRewrapTransport {
    private var codes: [URLError.Code]

    init(_ codes: [URLError.Code]) {
        self.codes = codes
    }

    func send(_: URLRequest) async throws -> (Data, HTTPURLResponse) {
        throw URLError(codes.removeFirst())
    }
}

/// A KAS with an ML-KEM-1024 and a P-256 key, refusing what arks refuses: an
/// object under the wrong kind of client key. Its ML-KEM side is written from
/// the definition, not with the library's envelope code. Like the platform's
/// `tdf3Rewrap`, it answers 400 to a request with more than
/// `maxMLKEMKeyAccessObjects` `mlkem-wrapped` objects across its policies.
actor FakeMLKEMKAS: KASRewrapTransport {
    /// The answer shapes a client must read.
    enum Reply {
        /// arks and opentdf-platform: `kasWrappedKey`, empty `sessionPublicKey`.
        case kasWrappedKey
        /// The draft's field name, with `sessionPublicKey` left out.
        case entityWrappedKeyWithoutSessionKey
        /// `kasWrappedKey` with its last byte changed.
        case damagedEnvelope
    }

    enum ClientKey: Equatable {
        case mlkem1024
        case p256
    }

    struct Request {
        let clientKey: ClientKey
        let types: [String]
        let algorithm: String?

        /// What the platform's `countMLKEMKAOs` counts.
        var mlkemObjects: Int {
            types.count { $0 == "mlkem-wrapped" }
        }
    }

    /// The platform's `maxMLKEMKeyAccessObjectsPerRequest`.
    static let platformMLKEMCap = 8

    nonisolated let mlkemKey: MLKEM1024.PrivateKey
    nonisolated let ecKey = P256.KeyAgreement.PrivateKey()
    private let reply: Reply
    private let publicKeyPEM: String
    private let refusesMLKEMClients: Bool
    private let maxMLKEMKeyAccessObjects: Int
    private let failedRequests: Set<Int>
    private(set) var requests: [Request] = []

    /// - Parameter failedRequests: Rewrap calls, counted from 0, to answer 503.
    init(
        reply: Reply = .kasWrappedKey, publicKeyPEM: String? = nil, refusesMLKEMClients: Bool = false,
        maxMLKEMKeyAccessObjects: Int = FakeMLKEMKAS.platformMLKEMCap, failedRequests: Set<Int> = [],
    ) throws {
        self.refusesMLKEMClients = refusesMLKEMClients
        self.maxMLKEMKeyAccessObjects = maxMLKEMKeyAccessObjects
        self.failedRequests = failedRequests
        mlkemKey = try MLKEM1024.PrivateKey()
        self.reply = reply
        self.publicKeyPEM = publicKeyPEM ?? TDFCrypto.mlkem1024PublicKeyPEM(mlkemKey.publicKey)
    }

    nonisolated func mlkemObject(_ key: SymmetricKey, sid: String?) throws -> TDFKeyAccessObject {
        try TDFKeyAccessObject(
            type: .mlkemWrapped, url: "https://kas.example.com/kas", protocolValue: .kas,
            wrappedKey: Self.seal(MLKEMRewrapTests.bytes(key), to: mlkemKey.publicKey).base64EncodedString(),
            policyBinding: TDFCrypto.policyBinding(policy: MLKEMRewrapTests.policyJSON, symmetricKey: key),
            kid: "m1", sid: sid,
        )
    }

    nonisolated func ecObject(_ key: SymmetricKey, sid: String?) throws -> TDFKeyAccessObject {
        let wrapped = try TDFCrypto.wrapSymmetricKeyWithECForKAS(
            publicKeyPEM: ecKey.publicKey.pemRepresentation, symmetricKey: key,
        )
        return TDFKeyAccessObject(
            type: .ecWrapped, url: "https://kas.example.com/kas", protocolValue: .kas, wrappedKey: wrapped.wrappedKey,
            policyBinding: TDFCrypto.policyBinding(policy: MLKEMRewrapTests.policyJSON, symmetricKey: key),
            kid: "e1", sid: sid, ephemeralPublicKey: wrapped.ephemeralPublicKeyPEM,
        )
    }

    func send(_ request: URLRequest) async throws -> (Data, HTTPURLResponse) {
        let response = HTTPURLResponse(url: request.url!, statusCode: 200, httpVersion: nil, headerFields: nil)!
        if request.url!.path.hasSuffix("/PublicKey") {
            let body = try JSONSerialization.jsonObject(with: request.httpBody ?? Data()) as? [String: String]
            XCTAssertEqual(body?["algorithm"], "mlkem:1024")
            return try (JSONSerialization.data(withJSONObject: ["publicKey": publicKeyPEM, "kid": "m1"]), response)
        }
        let body = try rewrap(request.httpBody ?? Data())
        let failure = { (status: Int, body: String) in
            (Data(body.utf8), HTTPURLResponse(url: request.url!, statusCode: status, httpVersion: nil, headerFields: nil)!)
        }
        if let last = requests.last, last.mlkemObjects > maxMLKEMKeyAccessObjects {
            return failure(400, #"{"code":"invalid_argument","message":"too many mlkem-wrapped key access objects"}"#)
        }
        if failedRequests.contains(requests.count - 1) {
            return failure(503, "")
        }
        if refusesMLKEMClients, requests.last?.clientKey == .mlkem1024 {
            return failure(400, "")
        }
        return (body, response)
    }

    private func rewrap(_ httpBody: Data) throws -> Data {
        let envelope = try XCTUnwrap(JSONSerialization.jsonObject(with: httpBody) as? [String: String])
        let token = try XCTUnwrap(envelope["signed_request_token"]).split(separator: ".")
        let claims = try XCTUnwrap(JSONSerialization.jsonObject(with: XCTUnwrap(Data(base64URLEncoded: token[1]))) as? [String: Any])
        let body = try JSONDecoder().decode(
            KASRewrapClient.StandardUnsignedRewrapRequest.self, from: Data(XCTUnwrap(claims["requestBody"] as? String).utf8),
        )
        let mlkemClient = try? TDFCrypto.loadMLKEM1024PublicKey(fromPEM: body.clientPublicKey)
        let ecClient = try? P256.KeyAgreement.PublicKey(pemRepresentation: body.clientPublicKey)
        requests.append(Request(
            clientKey: mlkemClient != nil ? .mlkem1024 : .p256,
            types: body.requests.flatMap { $0.keyAccessObjects.compactMap(\.keyAccessObject.keyType) },
            algorithm: body.requests.first?.algorithm,
        ))

        let sessionKey = P256.KeyAgreement.PrivateKey()
        let responses: [[String: Any]] = try body.requests.map { request in
            let results: [[String: Any]] = try request.keyAccessObjects.map { wrapper in
                let object = wrapper.keyAccessObject
                let wrapped = try XCTUnwrap(Data(base64Encoded: object.wrappedKey))
                var rewrapped: Data
                if let mlkemClient {
                    XCTAssertEqual(object.keyType, "mlkem-wrapped", "an ML-KEM client key only serves ML-KEM objects")
                    XCTAssertEqual(object.kid, "m1")
                    rewrapped = try Self.seal(open(wrapped), to: mlkemClient)
                } else {
                    XCTAssertEqual(object.keyType, "ec-wrapped", "a P-256 client key never gets an ML-KEM object")
                    let ephemeral = try P256.KeyAgreement.PublicKey(pemRepresentation: XCTUnwrap(object.ephemeralPublicKey))
                    let share = try AES.GCM.open(
                        AES.GCM.SealedBox(combined: wrapped), using: TDFCrypto.deriveKASWrapKey(ecKey, ephemeral),
                    )
                    rewrapped = try XCTUnwrap(AES.GCM.seal(
                        share, using: TDFCrypto.deriveKASWrapKey(sessionKey, XCTUnwrap(ecClient)),
                    ).combined)
                }
                if reply == .damagedEnvelope {
                    rewrapped[rewrapped.count - 1] ^= 1
                }
                let field = reply == .entityWrappedKeyWithoutSessionKey ? "entityWrappedKey" : "kasWrappedKey"
                return ["keyAccessObjectId": wrapper.keyAccessObjectId, "status": "permit", field: rewrapped.base64EncodedString()]
            }
            return ["policyId": request.policy.id, "results": results]
        }
        var answer: [String: Any] = ["responses": responses]
        if mlkemClient == nil {
            answer["sessionPublicKey"] = sessionKey.publicKey.pemRepresentation
        } else if reply != .entityWrappedKeyWithoutSessionKey {
            answer["sessionPublicKey"] = ""
        }
        return try JSONSerialization.data(withJSONObject: answer)
    }

    /// `SEQUENCE { [0] c, [1] nonce ‖ AES-256-GCM(K, key) ‖ tag }` with K used as is.
    private static func seal(_ key: Data, to publicKey: MLKEM1024.PublicKey) throws -> Data {
        let kem = try publicKey.encapsulate()
        let sealed = try XCTUnwrap(AES.GCM.seal(key, using: kem.sharedSecret).combined)
        return Data([0x30, 0x82, 0x06, 0x62, 0x80, 0x82, 0x06, 0x20]) + kem.encapsulated + Data([0x81, 0x3C]) + sealed
    }

    private func open(_ envelope: Data) throws -> Data {
        XCTAssertEqual(envelope.count, 1638)
        let secret = try mlkemKey.decapsulate(envelope[8 ..< 1576])
        return try AES.GCM.open(AES.GCM.SealedBox(combined: envelope[1578...]), using: secret)
    }
}
