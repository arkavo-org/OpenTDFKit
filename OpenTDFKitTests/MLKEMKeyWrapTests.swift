@preconcurrency import CryptoKit
@testable import OpenTDFKit
import XCTest

/// The `mlkem-wrapped` envelope and ML-KEM-1024 public key encoding, against
/// opentdf-rs and opentdf-platform vectors.
final class MLKEMKeyWrapTests: XCTestCase {
    private let dek = SymmetricKey(size: .bits256)

    private func bytes(_ key: SymmetricKey) -> Data {
        key.withUnsafeBytes { Data($0) }
    }

    // MARK: - Interop

    func testOpensEnvelopeMadeByOpentdfRs() throws {
        let fixture = try MLKEMInteropFixture.load()
        let wrapped = try XCTUnwrap(Data(base64Encoded: fixture.rustWrappedKeyB64))
        let opened = try TDFCrypto.unwrapSymmetricKeyWithMLKEM1024(
            privateKey: fixture.goPrivateKey(), wrappedKey: wrapped,
        )
        XCTAssertEqual(bytes(opened).hexEncodedString(), fixture.dekHex)
    }

    func testPublicKeyPEMMatchesGoAndRust() throws {
        let fixture = try MLKEMInteropFixture.load()
        for pem in [fixture.goPublicKeyPEM, fixture.rustPublicKeyPEM] {
            let key = try TDFCrypto.loadMLKEM1024PublicKey(fromPEM: pem)
            XCTAssertEqual(TDFCrypto.mlkem1024PublicKeyPEM(key), pem, "re-encodes byte for byte")
        }
        XCTAssertEqual(
            try TDFCrypto.mlkem1024PublicKeyPEM(fixture.goPrivateKey().publicKey), fixture.goPublicKeyPEM,
        )
    }

    // MARK: - Envelope

    func testEnvelopeLayoutAndRoundTrip() throws {
        let privateKey = try MLKEM1024.PrivateKey()
        let wrapped = try TDFCrypto.wrapSymmetricKeyWithMLKEM1024(publicKey: privateKey.publicKey, symmetricKey: dek)
        XCTAssertEqual(wrapped.count, 1638)
        XCTAssertEqual(wrapped.prefix(8), Data([0x30, 0x82, 0x06, 0x62, 0x80, 0x82, 0x06, 0x20]))
        XCTAssertEqual(wrapped[1576 ..< 1578], Data([0x81, 0x3C]))

        // From the definition: K is the AES key itself, with no KDF and no AAD.
        let secret = try privateKey.decapsulate(wrapped[8 ..< 1576])
        let box = try AES.GCM.SealedBox(combined: wrapped[1578...])
        XCTAssertEqual(try AES.GCM.open(box, using: secret), bytes(dek))

        let opened = try TDFCrypto.unwrapSymmetricKeyWithMLKEM1024(privateKey: privateKey, wrappedKey: wrapped)
        XCTAssertEqual(bytes(opened), bytes(dek))
    }

    func testUnwrapReadsASliceOfALargerBuffer() throws {
        let privateKey = try MLKEM1024.PrivateKey()
        let wrapped = try TDFCrypto.wrapSymmetricKeyWithMLKEM1024(publicKey: privateKey.publicKey, symmetricKey: dek)
        let slice = (Data([1, 2, 3]) + wrapped).dropFirst(3)
        let opened = try TDFCrypto.unwrapSymmetricKeyWithMLKEM1024(privateKey: privateKey, wrappedKey: slice)
        XCTAssertEqual(bytes(opened), bytes(dek))
    }

    func testUnwrapRefusesMalformedEnvelopes() throws {
        let privateKey = try MLKEM1024.PrivateKey()
        let wrapped = try TDFCrypto.wrapSymmetricKeyWithMLKEM1024(publicKey: privateKey.publicKey, symmetricKey: dek)
        var swappedTag = wrapped
        swappedTag[4] = 0x81
        var wrongInnerLength = wrapped
        wrongInnerLength[1577] = 0x3B
        for (name, bad) in [
            ("empty", Data()),
            ("truncated", wrapped.dropLast()),
            ("trailing byte", wrapped + [0]),
            ("swapped tag", swappedTag),
            ("wrong inner length", wrongInnerLength),
        ] {
            XCTAssertThrowsError(
                try TDFCrypto.unwrapSymmetricKeyWithMLKEM1024(privateKey: privateKey, wrappedKey: bad), name,
            ) { error in
                guard case TDFCryptoError.invalidWrappedKey = error else {
                    return XCTFail("\(name): \(error)")
                }
            }
        }
    }

    /// ML-KEM rejects implicitly, so only the AES-GCM tag catches these.
    func testUnwrapFailsForWrongKeyAndTamperedCiphertext() throws {
        let privateKey = try MLKEM1024.PrivateKey()
        let wrapped = try TDFCrypto.wrapSymmetricKeyWithMLKEM1024(publicKey: privateKey.publicKey, symmetricKey: dek)
        XCTAssertThrowsError(
            try TDFCrypto.unwrapSymmetricKeyWithMLKEM1024(privateKey: MLKEM1024.PrivateKey(), wrappedKey: wrapped),
        )
        for offset in [100, 1600] {
            var tampered = wrapped
            tampered[offset] ^= 1
            XCTAssertThrowsError(
                try TDFCrypto.unwrapSymmetricKeyWithMLKEM1024(privateKey: privateKey, wrappedKey: tampered),
            )
        }
    }

    func testWrapRefusesAKeyThatIsNot256Bits() throws {
        let publicKey = try MLKEM1024.PrivateKey().publicKey
        XCTAssertThrowsError(
            try TDFCrypto.wrapSymmetricKeyWithMLKEM1024(publicKey: publicKey, symmetricKey: SymmetricKey(size: .bits128)),
        )
    }

    // MARK: - Public key

    func testLoadRefusesOtherKeysAndMalformedPEM() throws {
        let pem = try TDFCrypto.mlkem1024PublicKeyPEM(MLKEM1024.PrivateKey().publicKey)
        let mlkem768 = try Self.mlkem768PEM()
        for (name, bad) in [
            ("P-256", P256.KeyAgreement.PrivateKey().publicKey.pemRepresentation),
            ("ML-KEM-768", mlkem768),
            ("two blocks", pem + pem),
            ("no markers", pem.replacingOccurrences(of: "-----BEGIN PUBLIC KEY-----", with: "")),
            ("not base64", "-----BEGIN PUBLIC KEY-----\n!!!!\n-----END PUBLIC KEY-----"),
            ("overlapping markers", "-----BEGIN PUBLIC KEY-----END PUBLIC KEY-----"),
            ("empty", ""),
        ] {
            XCTAssertThrowsError(try TDFCrypto.loadMLKEM1024PublicKey(fromPEM: bad), name)
        }
    }

    func testNamesMLKEMTellsMLKEMKeysFromOthers() throws {
        XCTAssertTrue(try TDFCrypto.namesMLKEM(pem: TDFCrypto.mlkem1024PublicKeyPEM(MLKEM1024.PrivateKey().publicKey)))
        XCTAssertTrue(try TDFCrypto.namesMLKEM(pem: Self.mlkem768PEM()), "so it is refused as ML-KEM, not tried as EC")
        XCTAssertFalse(TDFCrypto.namesMLKEM(pem: P256.KeyAgreement.PrivateKey().publicKey.pemRepresentation))
        XCTAssertFalse(TDFCrypto.namesMLKEM(pem: "nonsense"))
    }

    /// SubjectPublicKeyInfo with `id-alg-ml-kem-768`.
    static func mlkem768PEM() throws -> String {
        let header = Data([
            0x30, 0x82, 0x04, 0xB2, 0x30, 0x0B, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x04, 0x02,
            0x03, 0x82, 0x04, 0xA1, 0x00,
        ])
        let der = try header + MLKEM768.PrivateKey().publicKey.rawRepresentation
        return "-----BEGIN PUBLIC KEY-----\n\(der.base64EncodedString())\n-----END PUBLIC KEY-----\n"
    }
}
