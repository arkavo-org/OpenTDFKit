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
        let raw = try MLKEM1024.PrivateKey().publicKey.rawRepresentation
        // SEQUENCE { SEQUENCE { OID [, NULL] }, BIT STRING { 0, key } } with ML-KEM OID arc `arc`.
        func spki(arc: UInt8 = 3, null: Bool = false, key: Data) -> String {
            func header(_ tag: UInt8, _ count: Int) -> Data {
                Data([tag, 0x82, UInt8(count >> 8), UInt8(count & 0xFF)])
            }
            let oid = Data([0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x04, arc]) + (null ? Data([0x05, 0x00]) : Data())
            let body = Data([0x30, UInt8(oid.count)]) + oid + header(0x03, key.count + 1) + Data([0x00]) + key
            let der = header(0x30, body.count) + body
            return "-----BEGIN PUBLIC KEY-----\n\(der.base64EncodedString())\n-----END PUBLIC KEY-----\n"
        }
        XCTAssertNoThrow(try TDFCrypto.loadMLKEM1024PublicKey(fromPEM: spki(key: raw)))
        for (name, bad) in [
            ("ML-KEM-512", spki(arc: 1, key: raw.prefix(800))),
            ("NULL parameters", spki(null: true, key: raw)),
            ("short key", spki(key: raw.dropLast())),
            ("long key", spki(key: raw + [0])),
            ("P-256", P256.KeyAgreement.PrivateKey().publicKey.pemRepresentation),
            ("ML-KEM-768", mlkem768),
        ] {
            XCTAssertThrowsError(try TDFCrypto.loadMLKEM1024PublicKey(fromPEM: bad), name) { error in
                guard case TDFCryptoError.invalidMLKEMPublicKey = error else {
                    return XCTFail("\(name): \(error)")
                }
            }
        }
        for (name, bad) in [
            ("two blocks", pem + pem),
            ("no markers", pem.replacingOccurrences(of: "-----BEGIN PUBLIC KEY-----", with: "")),
            ("not base64", "-----BEGIN PUBLIC KEY-----\n!!!!\n-----END PUBLIC KEY-----"),
            ("no body", "-----BEGIN PUBLIC KEY-----\n-----END PUBLIC KEY-----"),
            ("overlapping markers", "-----BEGIN PUBLIC KEY-----END PUBLIC KEY-----"),
            ("empty", ""),
        ] {
            XCTAssertThrowsError(try TDFCrypto.loadMLKEM1024PublicKey(fromPEM: bad), name) { error in
                guard case TDFCryptoError.invalidPEM = error else {
                    return XCTFail("\(name): \(error)")
                }
            }
        }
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
