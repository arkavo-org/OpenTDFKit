import Foundation
@testable import OpenTDFKit

/// A TDF `ec-wrapped` fixture produced by go, for interop tests.
///
/// Generated with `scripts/interop/ec-wrapped` (`go run . generate`) using
/// `github.com/opentdf/platform/lib/ocrypto` v0.14.0. The key access object is
/// written the way the go SDK's `generateWrapKeyWithEC` writes it, with a
/// spec-form policy binding; the response is sealed the way the platform KAS
/// seals a rewrap response (`FromPublicPEMWithSalt(…, TDFSalt(), nil)`).
/// The keys are test-only. Paste regenerated output verbatim.
enum TDFKASGoFixture {
    static let json = #"""
    {
      "kasPrivateKeyPEM": "-----BEGIN PRIVATE KEY-----\nMIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgBkrNcC7XBerisejg\nOR6sL3fW/XfJ30pPuQh2nI2HAV6hRANCAATKOwZB9UnLHC5rLr8p0Oi0gheBKeyi\n+ERFr3tbFkcTnvK69OlU/FM1x2ZqncvHmgS+Zee9Vz72+TBfVx8JA80i\n-----END PRIVATE KEY-----\n",
      "policyBase64": "eyJ1dWlkIjoiZTg1MTYxZjQtMjA1My00NjNiLWI3NWUtYmNmYWE5ZGZhOGY2IiwiYm9keSI6eyJkYXRhQXR0cmlidXRlcyI6W10sImRpc3NlbSI6WyJpbnRlcm9wQGV4YW1wbGUuY29tIl19fQ==",
      "kao": {
        "type": "ec-wrapped",
        "url": "https://kas.example.com",
        "protocol": "kas",
        "wrappedKey": "joBCrrGH/W0LUCTJFQGO2sDQpQMAgOlaCGxyjVk+nW/HMNA/FF7LmVl72TMq+FLkqbB6jJkQrmjR39xg",
        "policyBinding": {
          "alg": "HS256",
          "hash": "LeIzzyhbZrua+r4Zo9It7EEE9KwRoZ214RrMCb8uecs="
        },
        "kid": "e1",
        "schemaVersion": "1.0",
        "ephemeralPublicKey": "-----BEGIN PUBLIC KEY-----\nMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEu4z2lsd0jBysIehEhgnuvNeQYwWa\nV12Z/8G1dc7V0zieMvnO8hM6MXO+ZCkD1ln74tNLMcSjpI69saG9046T8Q==\n-----END PUBLIC KEY-----\n"
      },
      "dekBase64": "LYgvh390eopagYLAlO1Pvsr2E+kiiyazHEqVJi164mc=",
      "receiverPrivateKeyPEM": "-----BEGIN PRIVATE KEY-----\nMIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgT2qEHw9Oy+ByO70q\no/oebjyh7TNgTI1i6Pcu4i6wpnyhRANCAARPZK78GN7rBBlLNuWW4CF5xsm0Z2Zw\njgU7VPumtTD+5JGuT8f+9I/7bRBX1Gf9Q8sJ8A05ryQWcKMyG+/qM6FF\n-----END PRIVATE KEY-----\n",
      "response": {
        "wrappedKeyBase64": "jSONBVVB+zpOvhuWopDWSq4l7yziXl+zaq78qfZDIBeA1aIFmYnC8OZFMg9/yoq2Vh7HfCFcZ7drmQri",
        "sessionPublicKeyPEM": "-----BEGIN PUBLIC KEY-----\nMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEijTLkZn24jRedHjfAhd4/zX0CqVh\nB4L1l1kPQXc87DJrkKJfifvb3cy3Zjx9keOl1qXXyqVJxHRdYK/jx89l1A==\n-----END PUBLIC KEY-----\n"
      }
    }
    """#
}

/// The decoded form of `TDFKASGoFixture.json`. The Swift → go check
/// (`TDFKASEncryptorTests.testWriteSwiftFixtureForGo`) writes the same shape.
struct GoFixture: Decodable {
    struct Response: Decodable {
        let wrappedKeyBase64: String
        let sessionPublicKeyPEM: String
    }

    let kasPrivateKeyPEM: String
    let policyBase64: String
    let kao: TDFKeyAccessObject
    let dekBase64: String
    let receiverPrivateKeyPEM: String
    let response: Response

    static func load() throws -> GoFixture {
        try JSONDecoder().decode(GoFixture.self, from: Data(TDFKASGoFixture.json.utf8))
    }
}
