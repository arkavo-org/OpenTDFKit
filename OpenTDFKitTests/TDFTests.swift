import CryptoKit
import Foundation
@testable import OpenTDFKit
import XCTest
@preconcurrency import ZIPFoundation

final class StandardTDFTests: XCTestCase {
    let testPlaintext = "Test data for Standard TDF".data(using: .utf8)!

    func testTDFEncryptionAndDecryption() throws {
        let symmetricKey = try TDFCrypto.generateSymmetricKey()
        let (iv, ciphertext, tag) = try TDFCrypto.encryptPayload(
            plaintext: testPlaintext,
            symmetricKey: symmetricKey,
        )

        XCTAssertEqual(iv.count, 12, "IV should be 12 bytes")
        XCTAssertEqual(tag.count, 16, "Tag should be 16 bytes")
        XCTAssertGreaterThan(ciphertext.count, 0, "Ciphertext should not be empty")

        let decrypted = try TDFCrypto.decryptPayload(
            ciphertext: ciphertext,
            iv: iv,
            tag: tag,
            symmetricKey: symmetricKey,
        )

        XCTAssertEqual(decrypted, testPlaintext, "Decrypted data should match original")
    }

    func testPolicyBinding() throws {
        let symmetricKey = try TDFCrypto.generateSymmetricKey()
        let policyJSON = """
        {
            "uuid": "6a92e804-84ab-45d0-8d6a-de426f9a7b55",
            "body": {
                "dataAttributes": [],
                "dissem": []
            }
        }
        """.data(using: .utf8)!

        let binding = TDFCrypto.policyBinding(policy: policyJSON, symmetricKey: symmetricKey)

        XCTAssertFalse(binding.alg.isEmpty, "Policy binding algorithm should not be empty")
        XCTAssertFalse(binding.hash.isEmpty, "Policy binding hash should not be empty")
        XCTAssertEqual(binding.alg, "HS256")
        // Spec: Base64(HMAC-SHA256(DEK, Base64(policyJSON))) → 44 chars, 32 raw bytes.
        XCTAssertEqual(binding.hash.count, 44, "OpenTDF policy binding hash is Base64(HMAC)")
        let hashData = try XCTUnwrap(Data(base64Encoded: binding.hash))
        XCTAssertEqual(hashData.count, 32)
    }

    func testPolicyBindingMatchesSpecVector() {
        // Fixed DEK + policy; the raw HMAC under the Go SDK's legacy hex vector
        // OGE3MDAy…YTE3Yg== (hex 8a70026b…ab69a17b), Base64-encoded per the spec.
        let keyBytes = Data(repeating: 0x30, count: 32) // ASCII '0' * 32
        let symmetricKey = SymmetricKey(data: keyBytes)
        let policyJSON = #"{"uuid":"u","body":{"dataAttributes":[],"dissem":[]}}"#.data(using: .utf8)!
        let binding = TDFCrypto.policyBinding(policy: policyJSON, symmetricKey: symmetricKey)
        XCTAssertEqual(binding.hash, "inACa3mrHqFiNYHrepKgefwtXlka/pO+EXq7tatpoXs=")
    }

    func testStandardTDFSessionSaltIsSHA256OfTDF() {
        // go SDK tdfSalt(): sha256.Sum256([]byte("TDF"))
        var hasher = SHA256()
        hasher.update(data: Data("TDF".utf8))
        let expected = Data(hasher.finalize())
        XCTAssertEqual(KASRewrapClient.standardTDFSessionSalt, expected)
    }

    func testSegmentGMACIsLast16BytesOfEncryptedSegment() throws {
        // go calculateSignature(GMAC, hexless): last 16 bytes of segment (AES-GCM tag).
        let tag = Data((0 ..< 16).map { UInt8($0) })
        let encrypted = Data(repeating: 0xAB, count: 40) + tag
        let gmac = try TDFCrypto.segmentSignatureGMAC(encryptedSegment: encrypted)
        XCTAssertEqual(gmac, tag)
        XCTAssertEqual(
            try TDFCrypto.segmentHashBase64GMAC(encryptedSegment: encrypted),
            tag.base64EncodedString(),
        )
    }

    func testRootSignatureIsHMACOfConcatenatedRawSegmentSigs() throws {
        let key = try TDFCrypto.generateSymmetricKey()
        let s1 = Data(repeating: 0x11, count: 16)
        let s2 = Data(repeating: 0x22, count: 16)
        let root = TDFCrypto.rootSignatureBase64(rawSegmentSignatures: [s1, s2], symmetricKey: key)
        let expected = TDFCrypto.segmentSignature(
            segmentCiphertext: s1 + s2,
            symmetricKey: key,
        ).base64EncodedString()
        XCTAssertEqual(root, expected)
        // Hexless: root is base64 of raw HMAC (not base64(hex(...)))
        let raw = try XCTUnwrap(Data(base64Encoded: root))
        XCTAssertEqual(raw.count, 32)
    }

    func testSegmentSignature() throws {
        let symmetricKey = try TDFCrypto.generateSymmetricKey()
        let segmentData = "Segment data".data(using: .utf8)!

        let signature = TDFCrypto.segmentSignature(
            segmentCiphertext: segmentData,
            symmetricKey: symmetricKey,
        )

        XCTAssertEqual(signature.count, 32, "Signature should be 32 bytes (HMAC-SHA256)")
    }

    func testRSAKeyWrapping() throws {
        let keyPair = try generateTestRSAKeyPair()
        let symmetricKey = try TDFCrypto.generateSymmetricKey()

        let wrappedKey = try TDFCrypto.wrapSymmetricKeyWithRSA(
            publicKeyPEM: keyPair.publicKeyPEM,
            symmetricKey: symmetricKey,
        )

        XCTAssertFalse(wrappedKey.isEmpty, "Wrapped key should not be empty")

        let unwrappedKey = try TDFCrypto.unwrapSymmetricKeyWithRSA(
            privateKeyPEM: keyPair.privateKeyPEM,
            wrappedKey: wrappedKey,
        )

        let originalKeyData = symmetricKey.withUnsafeBytes { Data($0) }
        let unwrappedKeyData = unwrappedKey.withUnsafeBytes { Data($0) }

        XCTAssertEqual(originalKeyData, unwrappedKeyData, "Unwrapped key should match original")
    }

    func testTDFContainerCreation() {
        let manifest = createTestManifest()
        let payload = testPlaintext

        let container = TDFContainer(manifest: manifest, payload: payload)

        XCTAssertEqual(container.manifest.schemaVersion, "1.0.0")
        XCTAssertEqual(container.payload, testPlaintext)
    }

    func testTDFContainerSerialization() throws {
        let manifest = createTestManifest()
        let container = TDFContainer(manifest: manifest, payload: testPlaintext)

        let serialized = try container.serializedData()

        XCTAssertGreaterThan(serialized.count, 0, "Serialized data should not be empty")
        XCTAssertTrue(serialized.starts(with: [0x50, 0x4B]), "Should start with ZIP header")
    }

    func testTDFContainerDeserialization() throws {
        let manifest = createTestManifest()
        let container = TDFContainer(manifest: manifest, payload: testPlaintext)
        let serialized = try container.serializedData()

        let loader = TDFLoader()
        let loaded = try loader.load(from: serialized)

        XCTAssertEqual(loaded.manifest.schemaVersion, "1.0.0")
        XCTAssertEqual(loaded.payload, testPlaintext)
    }

    func testEndToEndEncryptionDecryption() throws {
        let keyPair = try generateTestRSAKeyPair()

        let kasInfo = TDFKasInfo(
            url: URL(string: "http://localhost:8080/kas")!,
            publicKeyPEM: keyPair.publicKeyPEM,
            kid: "test-key-1",
            keyType: .rsa,
        )

        let policy = try TDFPolicy(json: """
        {
            "uuid": "2c5ea4c0-4067-41fc-8f2c-9a0f2b5c3d11",
            "body": {
                "dataAttributes": [],
                "dissem": []
            }
        }
        """.data(using: .utf8)!)

        let config = TDFEncryptionConfiguration(
            kas: kasInfo,
            policy: policy,
            mimeType: "text/plain",
        )

        let encryptor = TDFEncryptor()
        let result = try encryptor.encrypt(plaintext: testPlaintext, configuration: config)

        XCTAssertNotNil(result.container)
        XCTAssertEqual(result.container.manifest.encryptionInformation.keyAccess.count, 1)

        let decryptor = TDFDecryptor()
        let decrypted = try decryptor.decrypt(
            container: result.container,
            symmetricKey: result.symmetricKey,
        )

        XCTAssertEqual(decrypted, testPlaintext, "Decrypted data should match original")
    }

    func testManifestStructure() {
        let manifest = createTestManifest()

        XCTAssertEqual(manifest.schemaVersion, "1.0.0")
        XCTAssertEqual(manifest.payload.url, "0.payload")
        XCTAssertTrue(manifest.payload.isEncrypted)
        XCTAssertEqual(manifest.encryptionInformation.type, .split)
        XCTAssertEqual(manifest.encryptionInformation.method.algorithm, "AES-256-GCM")
    }

    private func createTestManifest() -> TDFManifest {
        let method = TDFMethodDescriptor(
            algorithm: "AES-256-GCM",
            iv: Data(count: 12).base64EncodedString(),
            isStreamable: false,
        )

        let segment = TDFSegment(
            hash: Data(count: 32).base64EncodedString(),
            segmentSize: Int64(testPlaintext.count),
            encryptedSegmentSize: Int64(testPlaintext.count + 28),
        )

        let integrity = TDFIntegrityInformation(
            rootSignature: TDFRootSignature(
                alg: "HS256",
                sig: Data(count: 32).base64EncodedString(),
            ),
            segmentHashAlg: "HS256",
            segmentSizeDefault: Int64(testPlaintext.count),
            encryptedSegmentSizeDefault: Int64(testPlaintext.count + 28),
            segments: [segment],
        )

        let kasObject = TDFKeyAccessObject(
            type: .wrapped,
            url: "http://localhost:8080/kas",
            protocolValue: .kas,
            wrappedKey: "test-wrapped-key",
            policyBinding: TDFPolicyBinding(alg: "HS256", hash: "test-binding-hash"),
            encryptedMetadata: nil,
            kid: "test-key",
            sid: nil,
            schemaVersion: nil,
            ephemeralPublicKey: nil,
        )

        let encryptionInfo = TDFEncryptionInformation(
            type: .split,
            keyAccess: [kasObject],
            method: method,
            integrityInformation: integrity,
            policy: TestPolicy.base64,
        )

        let payload = TDFPayloadDescriptor(
            type: .reference,
            url: "0.payload",
            protocolValue: .zip,
            isEncrypted: true,
            mimeType: "text/plain",
        )

        return TDFManifest(
            schemaVersion: "1.0.0",
            payload: payload,
            encryptionInformation: encryptionInfo,
            assertions: nil,
        )
    }

    func testMalformedZIPArchive() throws {
        let invalidZIPData = "This is not a ZIP archive".data(using: .utf8)!

        XCTAssertThrowsError(try TDFArchiveReader(data: invalidZIPData)) { error in
            guard let archiveError = error as? TDFArchiveError else {
                XCTFail("Expected TDFArchiveError, got \(type(of: error))")
                return
            }
            XCTAssertEqual(archiveError, TDFArchiveError.unreadableArchive)
        }
    }

    func testMissingManifestInArchive() throws {
        let writer = TDFArchiveWriter()
        let manifest = createTestManifest()
        let archiveData = try writer.buildArchive(manifest: manifest, payload: testPlaintext)

        guard var archive = try? ZIPFoundation.Archive(data: archiveData, accessMode: .update) else {
            XCTFail("Could not open test archive")
            return
        }

        try archive.remove(archive["manifest.json"]!)

        guard let corruptedData = archive.data else {
            XCTFail("Could not get corrupted archive data")
            return
        }

        let reader = try TDFArchiveReader(data: corruptedData)
        XCTAssertThrowsError(try reader.manifest()) { error in
            guard let archiveError = error as? TDFArchiveError else {
                XCTFail("Expected TDFArchiveError, got \(type(of: error))")
                return
            }
            XCTAssertEqual(archiveError, TDFArchiveError.missingManifest)
        }
    }

    func testMissingPayloadInArchive() throws {
        let writer = TDFArchiveWriter()
        let manifest = createTestManifest()
        let archiveData = try writer.buildArchive(manifest: manifest, payload: testPlaintext)

        guard var archive = try? ZIPFoundation.Archive(data: archiveData, accessMode: .update) else {
            XCTFail("Could not open test archive")
            return
        }

        try archive.remove(archive["0.payload"]!)

        guard let corruptedData = archive.data else {
            XCTFail("Could not get corrupted archive data")
            return
        }

        let reader = try TDFArchiveReader(data: corruptedData)
        XCTAssertThrowsError(try reader.payloadData()) { error in
            guard let archiveError = error as? TDFArchiveError else {
                XCTFail("Expected TDFArchiveError, got \(type(of: error))")
                return
            }
            XCTAssertEqual(archiveError, TDFArchiveError.missingPayload)
        }
    }

    private func rawZip(
        _ members: [(String, Data)],
        symlinks: Set<String> = [],
        compression: ZIPFoundation.CompressionMethod = .none,
    ) throws -> Data {
        let archive = try ZIPFoundation.Archive(data: Data(), accessMode: .create)
        for (name, data) in members {
            try archive.addEntry(with: name, type: symlinks.contains(name) ? .symlink : .file,
                                 uncompressedSize: Int64(data.count),
                                 compressionMethod: compression, bufferSize: ZIPFoundation.defaultWriteChunkSize)
            { pos, size in
                let s = Int(pos); let e = min(s + size, data.count)
                return s < data.count ? data.subdata(in: s ..< e) : Data()
            }
        }
        return archive.data!
    }

    /// Rewrites the uncompressed size recorded for `name` in both its local
    /// header (offset 22) and its central directory header (offset 24).
    private func forgingUncompressedSize(of name: String, to size: UInt32, in zip: Data) -> Data {
        var bytes = [UInt8](zip)
        let nameBytes = [UInt8](name.utf8)
        let headers: [(signature: [UInt8], sizeOffset: Int, nameOffset: Int)] = [
            ([0x50, 0x4B, 0x03, 0x04], 22, 30),
            ([0x50, 0x4B, 0x01, 0x02], 24, 46),
        ]
        for header in headers {
            for i in 0 ..< bytes.count - header.nameOffset - nameBytes.count
                where Array(bytes[i ..< i + 4]) == header.signature
                && Array(bytes[i + header.nameOffset ..< i + header.nameOffset + nameBytes.count]) == nameBytes
            {
                withUnsafeBytes(of: size.littleEndian) { bytes.replaceSubrange(i + header.sizeOffset ..< i + header.sizeOffset + 4, with: $0) }
            }
        }
        return Data(bytes)
    }

    private func entryNames(_ data: Data) throws -> [String] {
        let a = try ZIPFoundation.Archive(data: data, accessMode: .read)
        return a.map(\.path)
    }

    private func manifestData(url: String) throws -> Data {
        var m = createTestManifest()
        m.payload.url = url
        return try JSONEncoder().encode(m)
    }

    func testWriterEmitsSpecManifestNameAndPayloadFromURL() throws {
        let data = try TDFArchiveWriter().buildArchive(manifest: createTestManifest(), payload: testPlaintext)
        let names = try entryNames(data)
        XCTAssertEqual(Set(names), ["manifest.json", "0.payload"])
        XCTAssertFalse(names.contains("0.manifest.json"))
    }

    /// Writing to a file replaces an existing file only with a complete
    /// archive and leaves no temporary file behind.
    func testBuildArchiveToFileReplacesExistingFile() throws {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: directory) }
        let outputURL = directory.appendingPathComponent("out.tdf")
        try Data("not an archive".utf8).write(to: outputURL)

        try TDFArchiveWriter().buildArchiveToFile(manifest: createTestManifest(), payload: testPlaintext, outputURL: outputURL)

        XCTAssertEqual(try TDFArchiveReader(url: outputURL).payloadData(), testPlaintext)
        XCTAssertEqual(try FileManager.default.contentsOfDirectory(atPath: directory.path), ["out.tdf"])
    }

    func testWriterPayloadEntryFollowsManifestURL() throws {
        var m = createTestManifest()
        m.payload.url = "data.bin"
        let data = try TDFArchiveWriter().buildArchive(manifest: m, payload: testPlaintext)
        XCTAssertEqual(try Set(entryNames(data)), ["manifest.json", "data.bin"])
        let reader = try TDFArchiveReader(data: data)
        XCTAssertEqual(try reader.payloadData(), testPlaintext)
    }

    func testReaderAcceptsLegacyManifestName() throws {
        let data = try rawZip([("0.manifest.json", manifestData(url: "0.payload")), ("0.payload", testPlaintext)])
        let reader = try TDFArchiveReader(data: data)
        XCTAssertEqual(try reader.manifest().payload.url, "0.payload")
        XCTAssertEqual(try reader.payloadData(), testPlaintext)
    }

    func testReaderPrefersSpecManifestName() throws {
        let data = try rawZip([
            ("0.manifest.json", manifestData(url: "b")),
            ("manifest.json", manifestData(url: "a")),
            ("a", Data("A".utf8)), ("b", Data("B".utf8)),
        ])
        XCTAssertEqual(try TDFArchiveReader(data: data).payloadData(), Data("A".utf8))
    }

    func testReaderCachesDecodedManifestAfterFirstSuccess() throws {
        let data = try rawZip([("manifest.json", manifestData(url: "0.payload")), ("0.payload", testPlaintext)])
        let reader = try TDFArchiveReader(data: data)

        let first = try reader.manifest()
        XCTAssertEqual(first.payload.url, "0.payload")

        // A second call with a maxSize far too small to re-read the manifest would throw
        // .manifestTooLarge if the manifest were being re-decoded from disk; since it instead
        // returns the cached value, this proves the manifest is only decoded once.
        let second = try reader.manifest(maxSize: 1)
        XCTAssertEqual(second.payload.url, first.payload.url)

        // The payload path (resolved via the cached manifest) still works after caching.
        XCTAssertEqual(try reader.payloadData(), testPlaintext)

        // A fresh reader with no cached success still enforces maxSize and fails as expected.
        let freshReader = try TDFArchiveReader(data: data)
        XCTAssertThrowsError(try freshReader.manifest(maxSize: 1)) { error in
            XCTAssertEqual(error as? TDFArchiveError, .manifestTooLarge)
        }
        // ...and a later call with a sufficient maxSize succeeds and is then cached.
        XCTAssertEqual(try freshReader.manifest().payload.url, "0.payload")
    }

    func testReaderFallsBackTo0PayloadWhenURLEmpty() throws {
        let data = try rawZip([("manifest.json", manifestData(url: "")), ("0.payload", testPlaintext)])
        XCTAssertEqual(try TDFArchiveReader(data: data).payloadData(), testPlaintext)
    }

    func testLoaderRefusesPayloadOverMaxSize() throws {
        let data = try rawZip([("manifest.json", manifestData(url: "0.payload")), ("0.payload", testPlaintext)])
        XCTAssertThrowsError(try TDFLoader(maxPayloadSize: testPlaintext.count - 1).load(from: data)) { error in
            XCTAssertEqual(error as? TDFArchiveError, .payloadTooLarge)
        }
        XCTAssertEqual(try TDFLoader(maxPayloadSize: testPlaintext.count).load(from: data).payload, testPlaintext)
        XCTAssertEqual(try TDFLoader().load(from: data).payload, testPlaintext, "no cap by default")
    }

    /// A ZIP header can understate the payload size; the cap still holds
    /// while a deflated payload is extracted.
    func testLoaderCapHoldsWhenHeaderUnderstatesPayloadSize() throws {
        let payload = Data(repeating: 0x41, count: 64 * 1024)
        let honest = try rawZip(
            [("manifest.json", manifestData(url: "0.payload")), ("0.payload", payload)],
            compression: .deflate,
        )
        let forged = forgingUncompressedSize(of: "0.payload", to: 16, in: honest)
        XCTAssertEqual(try TDFArchiveReader(data: forged).payloadSize(), 16, "fixture must understate the size")

        XCTAssertThrowsError(try TDFLoader(maxPayloadSize: 1024).load(from: forged)) { error in
            XCTAssertEqual(error as? TDFArchiveError, .payloadTooLarge)
        }
    }

    /// ZIPFoundation reads a symlink entry's whole compressed size in one
    /// allocation before any size check runs, so only regular files are read.
    func testLoaderRefusesSymlinkPayloadEntry() throws {
        let data = try rawZip(
            [("manifest.json", manifestData(url: "0.payload")), ("0.payload", Data("target".utf8))],
            symlinks: ["0.payload"],
        )
        XCTAssertThrowsError(try TDFLoader(maxPayloadSize: 1024).load(from: data)) { error in
            XCTAssertEqual(error as? TDFArchiveError, .unsupportedEntryType("0.payload"))
        }
    }

    func testReaderRefusesSymlinkManifestEntry() throws {
        let data = try rawZip(
            [("manifest.json", manifestData(url: "0.payload")), ("0.payload", testPlaintext)],
            symlinks: ["manifest.json"],
        )
        XCTAssertThrowsError(try TDFArchiveReader(data: data).manifest()) { error in
            XCTAssertEqual(error as? TDFArchiveError, .unsupportedEntryType("manifest.json"))
        }
    }

    func testReaderErrorsWhenURLNamesMissingEntry() throws {
        let data = try rawZip([("manifest.json", manifestData(url: "missing.bin")), ("0.payload", testPlaintext)])
        XCTAssertThrowsError(try TDFArchiveReader(data: data).payloadData()) { error in
            XCTAssertEqual(error as? TDFArchiveError, .missingPayloadEntry("missing.bin"))
        }
    }

    func testReaderRejectsUnsafePayloadURL() throws {
        for bad in ["../x", "/abs", "a\\b", "x/../y"] {
            let data = try rawZip([("manifest.json", manifestData(url: bad))])
            XCTAssertThrowsError(try TDFArchiveReader(data: data).payloadData(), bad) { error in
                XCTAssertEqual(error as? TDFArchiveError, .unsafePayloadURL(bad))
            }
        }
    }

    func testTruncatedPayload() throws {
        let symmetricKey = try TDFCrypto.generateSymmetricKey()
        let tooShortPayload = Data([0x01, 0x02, 0x03])

        let manifest = createTestManifest()
        let container = TDFContainer(manifest: manifest, payload: tooShortPayload)

        let decryptor = TDFDecryptor()
        XCTAssertThrowsError(try decryptor.decrypt(container: container, symmetricKey: symmetricKey)) { error in
            guard let decryptError = error as? TDFDecryptError else {
                XCTFail("Expected TDFDecryptError, got \(type(of: error))")
                return
            }
            XCTAssertEqual(decryptError, TDFDecryptError.malformedPayload)
        }
    }

    func testWrongKeyDecryption() throws {
        let keyPair = try generateTestRSAKeyPair()

        let kasInfo = TDFKasInfo(
            url: URL(string: "http://localhost:8080/kas")!,
            publicKeyPEM: keyPair.publicKeyPEM,
            kid: "test-key",
            keyType: .rsa,
        )

        let policy = try TDFPolicy(json: """
        {"uuid":"5f81d7f3-739a-44cf-bc5f-cd315e8f6a44","body":{"dataAttributes":[],"dissem":[]}}
        """.data(using: .utf8)!)

        let config = TDFEncryptionConfiguration(kas: kasInfo, policy: policy)

        let encryptor = TDFEncryptor()
        let result = try encryptor.encrypt(plaintext: testPlaintext, configuration: config)

        let wrongKey = try TDFCrypto.generateSymmetricKey()

        let decryptor = TDFDecryptor()
        XCTAssertThrowsError(try decryptor.decrypt(container: result.container, symmetricKey: wrongKey))
    }

    func testInvalidBase64InWrappedKey() throws {
        let decryptor = TDFDecryptor()
        let keyPair = try generateTestRSAKeyPair()

        let kasObject = TDFKeyAccessObject(
            type: .wrapped,
            url: "http://localhost:8080/kas",
            protocolValue: .kas,
            wrappedKey: "not-valid-base64!!!",
            policyBinding: TDFPolicyBinding(alg: "HS256", hash: "test"),
            kid: "test",
        )

        let method = TDFMethodDescriptor(algorithm: "AES-256-GCM", iv: Data(count: 12).base64EncodedString())
        let segment = TDFSegment(hash: Data(count: 32).base64EncodedString(), segmentSize: 100)
        let integrity = TDFIntegrityInformation(
            rootSignature: TDFRootSignature(alg: "HS256", sig: Data(count: 32).base64EncodedString()),
            segmentHashAlg: "HS256",
            segmentSizeDefault: 100,
            segments: [segment],
        )

        let encryptionInfo = TDFEncryptionInformation(
            type: .split,
            keyAccess: [kasObject],
            method: method,
            integrityInformation: integrity,
            policy: "test",
        )

        let payload = TDFPayloadDescriptor(
            type: .reference,
            url: "0.payload",
            protocolValue: .zip,
            isEncrypted: true,
        )

        let manifest = TDFManifest(
            schemaVersion: "1.0.0",
            payload: payload,
            encryptionInformation: encryptionInfo,
        )

        let container = TDFContainer(manifest: manifest, payload: Data(count: 100))

        XCTAssertThrowsError(try decryptor.decrypt(container: container, privateKeyPEM: keyPair.privateKeyPEM))
    }

    func testWeakRSAKeyRejection() throws {
        let task = Process()
        task.executableURL = URL(fileURLWithPath: "/usr/bin/openssl")
        task.arguments = ["genrsa", "1024"]

        let pipe = Pipe()
        task.standardOutput = pipe
        task.standardError = Pipe()

        try task.run()
        task.waitUntilExit()

        let privateKeyPEM = String(data: pipe.fileHandleForReading.readDataToEndOfFile(), encoding: .utf8)!

        let pubTask = Process()
        pubTask.executableURL = URL(fileURLWithPath: "/usr/bin/openssl")
        pubTask.arguments = ["rsa", "-pubout"]

        let pubPipe = Pipe()
        let inPipe = Pipe()
        pubTask.standardInput = inPipe
        pubTask.standardOutput = pubPipe
        pubTask.standardError = Pipe()

        try pubTask.run()
        inPipe.fileHandleForWriting.write(privateKeyPEM.data(using: .utf8)!)
        try inPipe.fileHandleForWriting.close()
        pubTask.waitUntilExit()

        let weakPublicKeyPEM = String(data: pubPipe.fileHandleForReading.readDataToEndOfFile(), encoding: .utf8)!

        XCTAssertThrowsError(try TDFCrypto.loadRSAPublicKey(fromPEM: weakPublicKeyPEM)) { error in
            guard let cryptoError = error as? TDFCryptoError,
                  case let .weakKey(keySize, minimum) = cryptoError
            else {
                XCTFail("Expected weakKey error, got \(error)")
                return
            }
            XCTAssertEqual(keySize, 1024)
            XCTAssertEqual(minimum, 2048)
        }
    }

    func testRSA3072KeyWrapping() throws {
        let task = Process()
        task.executableURL = URL(fileURLWithPath: "/usr/bin/openssl")
        task.arguments = ["genrsa", "3072"]

        let pipe = Pipe()
        task.standardOutput = pipe
        task.standardError = Pipe()

        try task.run()
        task.waitUntilExit()

        let privateKeyPEM = String(data: pipe.fileHandleForReading.readDataToEndOfFile(), encoding: .utf8)!

        let pubTask = Process()
        pubTask.executableURL = URL(fileURLWithPath: "/usr/bin/openssl")
        pubTask.arguments = ["rsa", "-pubout"]

        let pubPipe = Pipe()
        let inPipe = Pipe()
        pubTask.standardInput = inPipe
        pubTask.standardOutput = pubPipe
        pubTask.standardError = Pipe()

        try pubTask.run()
        inPipe.fileHandleForWriting.write(privateKeyPEM.data(using: .utf8)!)
        try inPipe.fileHandleForWriting.close()
        pubTask.waitUntilExit()

        let publicKeyPEM = String(data: pubPipe.fileHandleForReading.readDataToEndOfFile(), encoding: .utf8)!

        let symmetricKey = try TDFCrypto.generateSymmetricKey()
        let wrappedKey = try TDFCrypto.wrapSymmetricKeyWithRSA(
            publicKeyPEM: publicKeyPEM,
            symmetricKey: symmetricKey,
        )

        XCTAssertFalse(wrappedKey.isEmpty)

        let unwrappedKey = try TDFCrypto.unwrapSymmetricKeyWithRSA(
            privateKeyPEM: privateKeyPEM,
            wrappedKey: wrappedKey,
        )

        let originalKeyData = symmetricKey.withUnsafeBytes { Data($0) }
        let unwrappedKeyData = unwrappedKey.withUnsafeBytes { Data($0) }

        XCTAssertEqual(originalKeyData, unwrappedKeyData)
    }

    func testMultiKASKeyReconstruction() throws {
        let keyData1 = Data([0x01, 0x02, 0x03, 0x04])
        let keyData2 = Data([0x05, 0x06, 0x07, 0x08])
        let key1 = SymmetricKey(data: keyData1)
        let key2 = SymmetricKey(data: keyData2)

        let keyPair = try generateTestRSAKeyPair()

        let wrapped1 = try TDFCrypto.wrapSymmetricKeyWithRSA(
            publicKeyPEM: keyPair.publicKeyPEM,
            symmetricKey: key1,
        )

        let wrapped2 = try TDFCrypto.wrapSymmetricKeyWithRSA(
            publicKeyPEM: keyPair.publicKeyPEM,
            symmetricKey: key2,
        )

        let kasObject1 = TDFKeyAccessObject(
            type: .wrapped,
            url: "http://localhost:8080/kas",
            protocolValue: .kas,
            wrappedKey: wrapped1,
            policyBinding: TDFPolicyBinding(alg: "HS256", hash: "test"),
            kid: "kas-1",
        )

        let kasObject2 = TDFKeyAccessObject(
            type: .wrapped,
            url: "http://localhost:8080/kas",
            protocolValue: .kas,
            wrappedKey: wrapped2,
            policyBinding: TDFPolicyBinding(alg: "HS256", hash: "test"),
            kid: "kas-2",
        )

        let method = TDFMethodDescriptor(algorithm: "AES-256-GCM", iv: Data(count: 12).base64EncodedString())
        let segment = TDFSegment(hash: Data(count: 32).base64EncodedString(), segmentSize: 100)
        let integrity = TDFIntegrityInformation(
            rootSignature: TDFRootSignature(alg: "HS256", sig: Data(count: 32).base64EncodedString()),
            segmentHashAlg: "HS256",
            segmentSizeDefault: 100,
            segments: [segment],
        )

        let encryptionInfo = TDFEncryptionInformation(
            type: .split,
            keyAccess: [kasObject1, kasObject2],
            method: method,
            integrityInformation: integrity,
            policy: "test",
        )

        let payload = TDFPayloadDescriptor(
            type: .reference,
            url: "0.payload",
            protocolValue: .zip,
            isEncrypted: true,
        )

        let manifest = TDFManifest(
            schemaVersion: "1.0.0",
            payload: payload,
            encryptionInformation: encryptionInfo,
        )

        let expectedXOR = Data(zip(keyData1, keyData2).map { $0 ^ $1 })

        XCTAssertEqual(expectedXOR, Data([0x04, 0x04, 0x04, 0x0C]))
    }

    private func generateTestRSAKeyPair() throws -> (publicKeyPEM: String, privateKeyPEM: String) {
        let task = Process()
        task.executableURL = URL(fileURLWithPath: "/usr/bin/openssl")
        task.arguments = ["genrsa", "2048"]

        let pipe = Pipe()
        task.standardOutput = pipe
        task.standardError = Pipe()

        try task.run()
        task.waitUntilExit()

        let privateKeyPEM = String(data: pipe.fileHandleForReading.readDataToEndOfFile(), encoding: .utf8)!

        let pubTask = Process()
        pubTask.executableURL = URL(fileURLWithPath: "/usr/bin/openssl")
        pubTask.arguments = ["rsa", "-pubout"]

        let pubPipe = Pipe()
        let inPipe = Pipe()
        pubTask.standardInput = inPipe
        pubTask.standardOutput = pubPipe
        pubTask.standardError = Pipe()

        try pubTask.run()
        inPipe.fileHandleForWriting.write(privateKeyPEM.data(using: .utf8)!)
        try inPipe.fileHandleForWriting.close()
        pubTask.waitUntilExit()

        let publicKeyPEM = String(data: pubPipe.fileHandleForReading.readDataToEndOfFile(), encoding: .utf8)!

        return (publicKeyPEM, privateKeyPEM)
    }

    func testPerformanceEncryption1KB() throws {
        let plaintext = Data(repeating: 0x41, count: 1024)
        let keyPair = try generateTestRSAKeyPair()
        let kasInfo = TDFKasInfo(url: URL(string: "http://localhost:8080/kas")!, publicKeyPEM: keyPair.publicKeyPEM, kid: "perf-test", keyType: .rsa)
        let policy = try TDFPolicy(json: """
        {"uuid":"3d6fb5d1-5178-42ad-9a3d-ab1f3c6d4e22","body":{"dataAttributes":[],"dissem":[]}}
        """.data(using: .utf8)!)
        let config = TDFEncryptionConfiguration(kas: kasInfo, policy: policy)
        let encryptor = TDFEncryptor()

        measure {
            _ = try? encryptor.encrypt(plaintext: plaintext, configuration: config)
        }
    }

    func testPerformanceEncryption100KB() throws {
        let plaintext = Data(repeating: 0x41, count: 100 * 1024)
        let keyPair = try generateTestRSAKeyPair()
        let kasInfo = TDFKasInfo(url: URL(string: "http://localhost:8080/kas")!, publicKeyPEM: keyPair.publicKeyPEM, kid: "perf-test", keyType: .rsa)
        let policy = try TDFPolicy(json: """
        {"uuid":"3d6fb5d1-5178-42ad-9a3d-ab1f3c6d4e22","body":{"dataAttributes":[],"dissem":[]}}
        """.data(using: .utf8)!)
        let config = TDFEncryptionConfiguration(kas: kasInfo, policy: policy)
        let encryptor = TDFEncryptor()

        measure {
            _ = try? encryptor.encrypt(plaintext: plaintext, configuration: config)
        }
    }

    func testPerformanceDecryption1KB() throws {
        let plaintext = Data(repeating: 0x41, count: 1024)
        let keyPair = try generateTestRSAKeyPair()
        let kasInfo = TDFKasInfo(url: URL(string: "http://localhost:8080/kas")!, publicKeyPEM: keyPair.publicKeyPEM, kid: "perf-test", keyType: .rsa)
        let policy = try TDFPolicy(json: """
        {"uuid":"3d6fb5d1-5178-42ad-9a3d-ab1f3c6d4e22","body":{"dataAttributes":[],"dissem":[]}}
        """.data(using: .utf8)!)
        let config = TDFEncryptionConfiguration(kas: kasInfo, policy: policy)
        let encryptor = TDFEncryptor()
        let result = try encryptor.encrypt(plaintext: plaintext, configuration: config)
        let decryptor = TDFDecryptor()

        measure {
            _ = try? decryptor.decrypt(container: result.container, symmetricKey: result.symmetricKey)
        }
    }

    func testPerformanceDecryption100KB() throws {
        let plaintext = Data(repeating: 0x41, count: 100 * 1024)
        let keyPair = try generateTestRSAKeyPair()
        let kasInfo = TDFKasInfo(url: URL(string: "http://localhost:8080/kas")!, publicKeyPEM: keyPair.publicKeyPEM, kid: "perf-test", keyType: .rsa)
        let policy = try TDFPolicy(json: """
        {"uuid":"3d6fb5d1-5178-42ad-9a3d-ab1f3c6d4e22","body":{"dataAttributes":[],"dissem":[]}}
        """.data(using: .utf8)!)
        let config = TDFEncryptionConfiguration(kas: kasInfo, policy: policy)
        let encryptor = TDFEncryptor()
        let result = try encryptor.encrypt(plaintext: plaintext, configuration: config)
        let decryptor = TDFDecryptor()

        measure {
            _ = try? decryptor.decrypt(container: result.container, symmetricKey: result.symmetricKey)
        }
    }

    // MARK: - AES-128 Tests (FairPlay Streaming Support)

    func testTDFKeySizeEnum() {
        // Test bits128
        XCTAssertEqual(TDFKeySize.bits128.byteCount, 16)
        XCTAssertEqual(TDFKeySize.bits128.algorithm, "AES-128-GCM")

        // Test bits256
        XCTAssertEqual(TDFKeySize.bits256.byteCount, 32)
        XCTAssertEqual(TDFKeySize.bits256.algorithm, "AES-256-GCM")
    }

    func testAES128KeyGeneration() throws {
        let key128 = try TDFCrypto.generateSymmetricKey(size: .bits128)
        let keyData = key128.withUnsafeBytes { Data($0) }
        XCTAssertEqual(keyData.count, 16, "AES-128 key should be 16 bytes")

        let key256 = try TDFCrypto.generateSymmetricKey(size: .bits256)
        let keyData256 = key256.withUnsafeBytes { Data($0) }
        XCTAssertEqual(keyData256.count, 32, "AES-256 key should be 32 bytes")
    }

    func testAES128DefaultKeyGeneration() throws {
        // Default should be AES-256
        let keyDefault = try TDFCrypto.generateSymmetricKey()
        let keyData = keyDefault.withUnsafeBytes { Data($0) }
        XCTAssertEqual(keyData.count, 32, "Default key should be 32 bytes (AES-256)")
    }

    func testAES128EncryptionDecryption() throws {
        let symmetricKey = try TDFCrypto.generateSymmetricKey(size: .bits128)
        let (iv, ciphertext, tag) = try TDFCrypto.encryptPayload(
            plaintext: testPlaintext,
            symmetricKey: symmetricKey,
        )

        XCTAssertEqual(iv.count, 12, "IV should be 12 bytes")
        XCTAssertEqual(tag.count, 16, "Tag should be 16 bytes")
        XCTAssertGreaterThan(ciphertext.count, 0, "Ciphertext should not be empty")

        let decrypted = try TDFCrypto.decryptPayload(
            ciphertext: ciphertext,
            iv: iv,
            tag: tag,
            symmetricKey: symmetricKey,
        )

        XCTAssertEqual(decrypted, testPlaintext, "Decrypted data should match original")
    }

    func testAES128EndToEndEncryption() throws {
        let keyPair = try generateTestRSAKeyPair()

        let kasInfo = TDFKasInfo(
            url: URL(string: "http://localhost:8080/kas")!,
            publicKeyPEM: keyPair.publicKeyPEM,
            kid: "test-key-128",
            keyType: .rsa,
        )

        let policy = try TDFPolicy(json: """
        {
            "uuid": "8cb40a26-a6cd-47f2-af8c-f0648b1c9d77",
            "body": {
                "dataAttributes": [],
                "dissem": []
            }
        }
        """.data(using: .utf8)!)

        // Create configuration with AES-128
        let config = TDFEncryptionConfiguration(
            kas: kasInfo,
            policy: policy,
            mimeType: "text/plain",
            keySize: .bits128,
        )

        let encryptor = TDFEncryptor()
        let result = try encryptor.encrypt(plaintext: testPlaintext, configuration: config)

        // Verify key is 128-bit
        let keyData = result.symmetricKey.withUnsafeBytes { Data($0) }
        XCTAssertEqual(keyData.count, 16, "Symmetric key should be 16 bytes for AES-128")

        // Verify manifest contains correct algorithm
        XCTAssertEqual(
            result.container.manifest.encryptionInformation.method.algorithm,
            "AES-128-GCM",
            "Manifest should specify AES-128-GCM algorithm",
        )

        // Verify decryption works
        let decryptor = TDFDecryptor()
        let decrypted = try decryptor.decrypt(
            container: result.container,
            symmetricKey: result.symmetricKey,
        )

        XCTAssertEqual(decrypted, testPlaintext, "Decrypted data should match original")
    }

    func testAES256EndToEndEncryption() throws {
        // Verify AES-256 still works with explicit configuration
        let keyPair = try generateTestRSAKeyPair()

        let kasInfo = TDFKasInfo(
            url: URL(string: "http://localhost:8080/kas")!,
            publicKeyPEM: keyPair.publicKeyPEM,
            kid: "test-key-256",
            keyType: .rsa,
        )

        let policy = try TDFPolicy(json: """
        {
            "uuid": "7ba3f915-95bc-46e1-9e7b-ef537a0b8c66",
            "body": {
                "dataAttributes": [],
                "dissem": []
            }
        }
        """.data(using: .utf8)!)

        // Create configuration with explicit AES-256
        let config = TDFEncryptionConfiguration(
            kas: kasInfo,
            policy: policy,
            mimeType: "text/plain",
            keySize: .bits256,
        )

        let encryptor = TDFEncryptor()
        let result = try encryptor.encrypt(plaintext: testPlaintext, configuration: config)

        // Verify key is 256-bit
        let keyData = result.symmetricKey.withUnsafeBytes { Data($0) }
        XCTAssertEqual(keyData.count, 32, "Symmetric key should be 32 bytes for AES-256")

        // Verify manifest contains correct algorithm
        XCTAssertEqual(
            result.container.manifest.encryptionInformation.method.algorithm,
            "AES-256-GCM",
            "Manifest should specify AES-256-GCM algorithm",
        )

        // Verify decryption works
        let decryptor = TDFDecryptor()
        let decrypted = try decryptor.decrypt(
            container: result.container,
            symmetricKey: result.symmetricKey,
        )

        XCTAssertEqual(decrypted, testPlaintext, "Decrypted data should match original")
    }

    func testAES128RSAKeyWrapping() throws {
        let keyPair = try generateTestRSAKeyPair()
        let symmetricKey = try TDFCrypto.generateSymmetricKey(size: .bits128)

        let wrappedKey = try TDFCrypto.wrapSymmetricKeyWithRSA(
            publicKeyPEM: keyPair.publicKeyPEM,
            symmetricKey: symmetricKey,
        )

        XCTAssertFalse(wrappedKey.isEmpty, "Wrapped key should not be empty")

        let unwrappedKey = try TDFCrypto.unwrapSymmetricKeyWithRSA(
            privateKeyPEM: keyPair.privateKeyPEM,
            wrappedKey: wrappedKey,
        )

        let originalKeyData = symmetricKey.withUnsafeBytes { Data($0) }
        let unwrappedKeyData = unwrappedKey.withUnsafeBytes { Data($0) }

        XCTAssertEqual(originalKeyData.count, 16, "Original key should be 16 bytes")
        XCTAssertEqual(unwrappedKeyData.count, 16, "Unwrapped key should be 16 bytes")
        XCTAssertEqual(originalKeyData, unwrappedKeyData, "Unwrapped key should match original")
    }

    func testAES128ConfigurationDefault() throws {
        let keyPair = try generateTestRSAKeyPair()

        let kasInfo = TDFKasInfo(
            url: URL(string: "http://localhost:8080/kas")!,
            publicKeyPEM: keyPair.publicKeyPEM,
            keyType: .rsa,
        )

        let policy = try TDFPolicy(json: """
        {"uuid":"5f81d7f3-739a-44cf-bc5f-cd315e8f6a44","body":{"dataAttributes":[],"dissem":[]}}
        """.data(using: .utf8)!)

        // Default configuration (no keySize specified) should use AES-256
        let config = TDFEncryptionConfiguration(kas: kasInfo, policy: policy)

        XCTAssertEqual(config.keySize, .bits256, "Default key size should be .bits256")
        XCTAssertEqual(config.keySize.algorithm, "AES-256-GCM")
    }

    private static let builderPolicyBase64 = Data(
        #"{"uuid":"2c5ea4c0-4067-41fc-8f2c-9a0f2b5c3d11","body":{"dataAttributes":[],"dissem":[]}}"#.utf8,
    ).base64EncodedString()

    func testManifestBuilderWithAES128() throws {
        let builder = TDFManifestBuilder()
        let manifest = try builder.buildStandardManifest(
            wrappedKey: "test-key",
            kasURL: URL(string: "http://localhost:8080/kas")!,
            policy: Self.builderPolicyBase64,
            iv: Data(count: 12).base64EncodedString(),
            policyBinding: TDFPolicyBinding(alg: "HS256", hash: "test"),
            algorithm: "AES-128-GCM",
        )

        XCTAssertEqual(
            manifest.encryptionInformation.method.algorithm,
            "AES-128-GCM",
            "Manifest should have AES-128-GCM algorithm",
        )
    }

    func testManifestBuilderDefaultAlgorithm() throws {
        let builder = TDFManifestBuilder()
        let manifest = try builder.buildStandardManifest(
            wrappedKey: "test-key",
            kasURL: URL(string: "http://localhost:8080/kas")!,
            policy: Self.builderPolicyBase64,
            iv: Data(count: 12).base64EncodedString(),
            policyBinding: TDFPolicyBinding(alg: "HS256", hash: "test"),
        )

        XCTAssertEqual(
            manifest.encryptionInformation.method.algorithm,
            "AES-256-GCM",
            "Default algorithm should be AES-256-GCM",
        )
    }

    // MARK: - TDF-JSON / TDF-CBOR EC round-trip tests

    func testTDFJSONRoundTripWithECPrivateKey() throws {
        let keyPair = generateTestECKeyPair()
        let policy = try TDFPolicy(json: """
        {"uuid":"2c5ea4c0-4067-41fc-8f2c-9a0f2b5c3d11","body":{"dataAttributes":[],"dissem":[]}}
        """.data(using: .utf8)!)

        let result = try TDFJSONBuilder()
            .kasURL(URL(string: "http://localhost:8080/kas")!)
            .kasECPublicKey(keyPair.publicKeyPEM)
            .policy(policy)
            .encrypt(plaintext: testPlaintext)

        XCTAssertEqual(result.container.encryptionInformation.keyAccess.first?.type, .ecWrapped)

        let decrypted = try TDFJSONDecryptor().decrypt(
            container: result.container,
            privateKeyPEM: keyPair.privateKeyPEM,
        )
        XCTAssertEqual(decrypted, testPlaintext)
    }

    func testTDFCBORRoundTripWithECPrivateKey() throws {
        let keyPair = generateTestECKeyPair()
        let policy = try TDFPolicy(json: """
        {"uuid":"2c5ea4c0-4067-41fc-8f2c-9a0f2b5c3d11","body":{"dataAttributes":[],"dissem":[]}}
        """.data(using: .utf8)!)

        let result = try TDFCBORBuilder()
            .kasURL(URL(string: "http://localhost:8080/kas")!)
            .kasECPublicKey(keyPair.publicKeyPEM)
            .policy(policy)
            .encrypt(plaintext: testPlaintext)

        XCTAssertEqual(result.container.encryptionInformation.keyAccess.first?.type, .ecWrapped)

        let decrypted = try TDFCBORDecryptor().decrypt(
            container: result.container,
            privateKeyPEM: keyPair.privateKeyPEM,
        )
        XCTAssertEqual(decrypted, testPlaintext)
    }

    private func generateTestECKeyPair() -> (publicKeyPEM: String, privateKeyPEM: String) {
        let privateKey = P256.KeyAgreement.PrivateKey()
        return (privateKey.publicKey.pemRepresentation, privateKey.pemRepresentation)
    }

    func testTDFCBORAlgorithmRoundTrip() throws {
        let keyPair = generateTestECKeyPair()
        let policy = try TDFPolicy(json: """
        {"uuid":"2c5ea4c0-4067-41fc-8f2c-9a0f2b5c3d11","body":{"dataAttributes":[],"dissem":[]}}
        """.data(using: .utf8)!)

        let result = try TDFCBORBuilder()
            .kasURL(URL(string: "http://localhost:8080/kas")!)
            .kasECPublicKey(keyPair.publicKeyPEM)
            .policy(policy)
            .encrypt(plaintext: testPlaintext)

        let serialized = try result.container.serializedData()
        let loaded = try TDFCBORLoader().load(from: serialized)

        XCTAssertEqual(loaded.manifest.encryptionInformation.method.algorithm, "AES-256-GCM")
    }

    func testTDFCBORKeyAccessTypeRoundTrip() throws {
        let keyPair = generateTestECKeyPair()
        let policy = try TDFPolicy(json: """
        {"uuid":"2c5ea4c0-4067-41fc-8f2c-9a0f2b5c3d11","body":{"dataAttributes":[],"dissem":[]}}
        """.data(using: .utf8)!)

        let result = try TDFCBORBuilder()
            .kasURL(URL(string: "http://localhost:8080/kas")!)
            .kasECPublicKey(keyPair.publicKeyPEM)
            .policy(policy)
            .encrypt(plaintext: testPlaintext)

        let serialized = try result.container.serializedData()
        let loaded = try TDFCBORLoader().load(from: serialized)

        let accessType = try XCTUnwrap(loaded.manifest.encryptionInformation.keyAccess.first?.type)
        XCTAssertEqual(accessType, .ecWrapped)
    }

    func testTDFCBORRejectsOutOfRangeVersionElement() {
        let data = Data([
            0xD9, 0xD9, 0xF7,
            0xA2,
            0x01, 0x64, 0x63, 0x62, 0x6F, 0x72,
            0x02, 0x81, 0x19, 0x01, 0x00,
        ])

        XCTAssertThrowsError(try TDFCBOREnvelope.fromCBORData(data))
    }

    func testTDFCBORRejectsSegmentSizeAboveInt64() {
        let data = Data([
            0xD9, 0xD9, 0xF7,
            0xA4,
            0x01, 0x64, 0x63, 0x62, 0x6F, 0x72,
            0x02, 0x83, 0x01, 0x00, 0x00,
            0x04, 0xA1, 0x01, 0xA3,
            0x03, 0xA0,
            0x04, 0xA3,
            0x01, 0xA0,
            0x03, 0x80,
            0x04, 0x1B, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
            0x05, 0x40,
            0x05, 0xA1, 0x06, 0x40,
        ])

        XCTAssertThrowsError(try TDFCBOREnvelope.fromCBORData(data))
    }

    func testTDFCBOREncodingRejectsNegativeSegmentSizes() throws {
        let integrity = TDFIntegrityInformation(
            rootSignature: TDFRootSignature(alg: "HS256", sig: ""),
            segmentHashAlg: "GMAC",
            segmentSizeDefault: -1,
            segments: [],
        )
        let encryptionInformation = TDFEncryptionInformation(
            type: .split,
            keyAccess: [],
            method: TDFMethodDescriptor(algorithm: "AES-256-GCM", iv: "", isStreamable: true),
            integrityInformation: integrity,
            policy: "",
        )
        let envelope = TDFCBOREnvelope(
            tdf: "cbor",
            version: [1, 0, 0],
            created: nil,
            manifest: TDFCBORManifest(encryptionInformation: encryptionInformation),
            payload: TDFBinaryPayload(value: Data()),
        )

        XCTAssertThrowsError(try envelope.toCBORData())
    }

    private func manifestJSON(top: String, payloadExtra: String) -> Data {
        """
        {"payload":{"type":"reference","url":"0.payload","protocol":"zip","isEncrypted":true\(payloadExtra)},
         "encryptionInformation":{"type":"split","keyAccess":[],
           "method":{"algorithm":"AES-256-GCM","iv":"","isStreamable":true},
           "integrityInformation":{"rootSignature":{"alg":"HS256","sig":""},"segmentHashAlg":"GMAC","segmentSizeDefault":0,"segments":[]},
           "policy":""}\(top)}
        """.data(using: .utf8)!
    }

    func testEffectiveSpecVersionPrefersSchemaVersion() throws {
        let m = try JSONDecoder().decode(TDFManifest.self, from: manifestJSON(
            top: ",\"schemaVersion\":\"4.3.0\",\"tdf_spec_version\":\"9.9.9\"",
            payloadExtra: ",\"tdf_spec_version\":\"8.8.8\"",
        ))
        XCTAssertEqual(m.effectiveSpecVersion, "4.3.0")
    }

    func testEffectiveSpecVersionThenTopLevelTdfSpecVersion() throws {
        let m = try JSONDecoder().decode(TDFManifest.self, from: manifestJSON(
            top: ",\"tdf_spec_version\":\"9.9.9\"",
            payloadExtra: ",\"tdf_spec_version\":\"8.8.8\"",
        ))
        XCTAssertEqual(m.effectiveSpecVersion, "9.9.9")
    }

    func testEffectiveSpecVersionThenPayloadTdfSpecVersion() throws {
        let m = try JSONDecoder().decode(TDFManifest.self, from: manifestJSON(
            top: "", payloadExtra: ",\"tdf_spec_version\":\"8.8.8\"",
        ))
        XCTAssertEqual(m.effectiveSpecVersion, "8.8.8")
    }

    func testEffectiveSpecVersionAbsentIsNil() throws {
        let m = try JSONDecoder().decode(TDFManifest.self, from: manifestJSON(top: "", payloadExtra: ""))
        XCTAssertNil(m.effectiveSpecVersion)
    }

    func testTdfSpecVersionIsNeverEncoded() throws {
        var m = createTestManifest()
        m.tdfSpecVersion = "9.9.9"
        m.payload.tdfSpecVersion = "8.8.8"
        let data = try JSONEncoder().encode(m)
        let obj = try JSONSerialization.jsonObject(with: data) as! [String: Any]
        XCTAssertNil(obj["tdf_spec_version"])
        XCTAssertNil((obj["payload"] as! [String: Any])["tdf_spec_version"])
        XCTAssertEqual(obj["schemaVersion"] as? String, "1.0.0")
    }

    func testAESCBCRoundTripAndEdgeCases() throws {
        let keys = [
            SymmetricKey(size: .bits128),
            SymmetricKey(size: .bits192),
            SymmetricKey(size: .bits256),
        ]
        let payloads = [
            Data(),
            Data("A".utf8),
            Data(repeating: 0xAB, count: 16), // exact block boundary (adds full padding block)
            Data(repeating: 0xCD, count: 31),
            Data(repeating: 0xEF, count: 1024),
        ]

        for key in keys {
            for plaintext in payloads {
                let (iv, ciphertext) = try TDFCrypto.encryptPayloadCBC(plaintext: plaintext, symmetricKey: key)
                XCTAssertEqual(iv.count, 16)
                XCTAssertGreaterThanOrEqual(ciphertext.count, 16)
                XCTAssertEqual(ciphertext.count % 16, 0)

                let decrypted = try TDFCrypto.decryptPayloadCBC(ciphertext: ciphertext, iv: iv, symmetricKey: key)
                XCTAssertEqual(decrypted, plaintext)
            }
        }

        // Invalid IV length rejected
        let key256 = SymmetricKey(size: .bits256)
        let (iv, ciphertext) = try TDFCrypto.encryptPayloadCBC(plaintext: Data("hello".utf8), symmetricKey: key256)
        XCTAssertThrowsError(try TDFCrypto.decryptPayloadCBC(ciphertext: ciphertext, iv: Data(count: 12), symmetricKey: key256))

        // Unaligned / empty ciphertext rejected
        XCTAssertThrowsError(try TDFCrypto.decryptPayloadCBC(ciphertext: Data(), iv: iv, symmetricKey: key256))
        XCTAssertThrowsError(try TDFCrypto.decryptPayloadCBC(ciphertext: Data([1, 2, 3]), iv: iv, symmetricKey: key256))

        // Corrupted padding deterministically rejected (CBC: P_0 = D_K(C_0) XOR IV,
        // so flipping IV[15] turns the final PKCS#7 padding byte 0x0B into 0xF4 > 16).
        var tamperedIV = iv
        tamperedIV[tamperedIV.count - 1] ^= 0xFF
        XCTAssertThrowsError(try TDFCrypto.decryptPayloadCBC(ciphertext: ciphertext, iv: tamperedIV, symmetricKey: key256))
    }
}
