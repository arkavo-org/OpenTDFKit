# OpenTDFKit Guide for Claude

OpenTDFKit is a Swift implementation of the OpenTDF (Trusted Data Format) specification, supporting both **NanoTDF** (compact binary format) and **TDF (Archive Envelope)** (ZIP-based format). It provides a secure framework for encrypting, decrypting, and managing protected data with policy-based access controls in Apple ecosystems.

## Prerequisites

- Swift 6.0 or later
- Xcode 26.0 or later
- macOS 26.0+ for development

## Installation

### Swift Package Manager

Add OpenTDFKit to your `Package.swift`:

```swift
dependencies: [
    .package(url: "https://github.com/arkavo-org/OpenTDFKit.git", from: "6.0.0")
]
```

## Authentication

### Getting an OAuth Token

The OpenTDF test environment uses a mock OIDC provider for authentication. To get an access token:

```bash
# Get token from mock OIDC provider (port 8888, not the main platform port 8080)
# Set OIDC_ENDPOINT environment variable, defaults to http://localhost:8888
curl -s -X POST "${OIDC_ENDPOINT:-http://localhost:8888}/token" \
  -H "Content-Type: application/x-www-form-urlencoded" \
  -d "grant_type=client_credentials&client_id=opentdf-client&client_secret=secret" \
  | python3 -c "import sys, json; print(json.load(sys.stdin)['access_token'])" > fresh_token.txt

# The token will be saved to fresh_token.txt for use by the CLI tools
```

### Getting KAS Public Keys

The KAS endpoint returns different key types based on the algorithm parameter:

```bash
# Get EC key for NanoTDF (secp256r1/P-256)
# Set PLATFORMURL environment variable, defaults to http://localhost:8080
curl -H "Authorization: Bearer $(cat fresh_token.txt)" \
  "${PLATFORMURL:-http://localhost:8080}/kas/v2/kas_public_key?algorithm=ec:secp256r1"

# Get RSA key (default, for archive TDF)
curl -H "Authorization: Bearer $(cat fresh_token.txt)" \
  "${PLATFORMURL:-http://localhost:8080}/kas/v2/kas_public_key"
```

## Commands

```bash
# Basic build
swift build

# Build with optimizations
swift build -c release

# Format code (required before submitting PRs)
swiftformat --swiftversion 6.2 .

# Build for profiling
swift build -c release
swift run -c release OpenTDFKitProfiler

# Build CLI tool
swift build -c release --product OpenTDFKitCLI

# Run all tests
swift test

# Run a specific test suite
swift test --filter KASServiceTests

# Run performance benchmarks
swift test --configuration release --filter "BenchmarkTests"

# Generate documentation
swift package generate-documentation

# Update dependencies
swift package update
```

## CLI Tool

OpenTDFKit includes a command-line interface for encrypting and decrypting NanoTDF files, designed for cross-SDK testing with xtest.

### Building the CLI

```bash
# Build the CLI in release mode
swift build -c release --product OpenTDFKitCLI

# The binary will be at: .build/release/OpenTDFKitCLI
```

### CLI Usage

```bash
# Encrypt a file to NanoTDF
.build/release/OpenTDFKitCLI encrypt input.txt output.ntdf nano

# Encrypt with ECDSA binding
.build/release/OpenTDFKitCLI encrypt input.txt output.ntdf nano-with-ecdsa

# Decrypt a NanoTDF file
.build/release/OpenTDFKitCLI decrypt output.ntdf recovered.txt nano

# Encrypt to TDF (Archive Envelope)
.build/release/OpenTDFKitCLI encrypt input.txt output.tdf tdf

# Decrypt TDF (Archive Envelope)
.build/release/OpenTDFKitCLI decrypt output.tdf recovered.txt tdf

# Verify TDF structure
.build/release/OpenTDFKitCLI verify output.tdf

# Check supported features
.build/release/OpenTDFKitCLI supports nano          # exit 0 (supported)
.build/release/OpenTDFKitCLI supports nano_ecdsa    # exit 0 (supported)
.build/release/OpenTDFKitCLI supports tdf           # exit 0 (supported)
.build/release/OpenTDFKitCLI supports ecwrap        # exit 0 (supported)
.build/release/OpenTDFKitCLI supports mlkem1024-wrap # exit 0 (tdf ML-KEM-1024 wrap; not mechanism-mlkem)
```

### Environment Configuration

The CLI reads configuration from environment variables (compatible with xtest):

#### NanoTDF Configuration
```bash
# Required for KAS integration
export CLIENTID=opentdf-client
export CLIENTSECRET=secret
export KASURL=http://localhost:8080/kas
export PLATFORMURL=http://localhost:8080

# Optional xtest parameters
export XT_WITH_ECDSA_BINDING=true
export XT_WITH_ECWRAP=true          # tdf: wrap to the KAS EC P-256 key (ec-wrapped)
export XT_WITH_MLKEM=true           # tdf: wrap to the KAS ML-KEM-1024 key (mlkem-wrapped); not with ECWRAP
export XT_WITH_PLAINTEXT_POLICY=true
export XT_WITH_ATTRIBUTES="attr1,attr2"
export XT_WITH_MIME_TYPE="application/pdf"
```

#### TDF (Archive Envelope) Configuration
```bash
# Required for encryption
export TDF_KAS_URL=http://localhost:8080/kas
export TDF_KAS_PUBLIC_KEY_PATH=/path/to/kas-rsa-public.pem  # RSA public key (min 2048-bit)
export TDF_OUTPUT_SYMMETRIC_KEY_PATH=/path/to/save-key.txt  # Where to save generated key

# Required for decryption (choose one method)
# Method 1: Offline decryption with symmetric key
export TDF_SYMMETRIC_KEY_PATH=/path/to/symmetric-key.txt    # Symmetric key from encryption

# Method 2: KAS rewrap decryption (recommended for production)
export TDF_CLIENT_PRIVATE_KEY_PATH=/path/to/client-private.pem  # RSA private key for unwrapping
export TDF_CLIENT_PUBLIC_KEY_PATH=/path/to/client-public.pem    # RSA public key for rewrap request
# Also requires OAuth token (via fresh_token.txt or inline)

# Optional configuration
export TDF_MIME_TYPE=application/pdf                         # Content MIME type
export TDF_POLICY_JSON='{"uuid":"...","body":{...}}'         # Custom policy JSON
export TDF_POLICY_PATH=/path/to/policy.json                  # Or load from file
```

### Integration Testing

For cross-SDK testing with otdfctl:

```bash
# Create a NanoTDF with otdfctl (if working)
otdfctl encrypt --tdf-type nano test.txt --out test.ntdf

# Parse it with OpenTDFKit CLI
.build/release/OpenTDFKitCLI decrypt test.ntdf recovered.txt nano

# Or create with OpenTDFKit and decrypt with otdfctl
.build/release/OpenTDFKitCLI encrypt test.txt test.ntdf nano
otdfctl decrypt test.ntdf --out recovered.txt
```

## Code Style

- **Imports**: Place Foundation first, use @preconcurrency when needed
- **Types**: Use Swift's value types (structs), ensure Sendable conformance for thread safety
- **Naming**: camelCase for properties/functions, PascalCase for types
- **Formatting**: 4-space indentation, logical section breaks with MARK comments
- **Error Handling**: Define custom Error types, properly propagate errors with meaningful messages
- **Documentation**: Comment complex logic, document all public APIs with DocC-compatible format
- **Testing**: Use descriptive test names, separate benchmarks from unit tests
- **Concurrency**: Use modern async/await pattern and actors, ensure thread safety with Sendable compliance

## Project Structure

OpenTDFKit is composed of several key components that work together to implement both NanoTDF and TDF (Archive Envelope) specifications:

### NanoTDF Components

- **KeyStore**: Manages cryptographic keys with support for various elliptic curves. Provides efficient key generation, storage, and retrieval in a thread-safe manner. Supports serialization for key data persistence.

- **NanoTDF**: Core implementation of the NanoTDF format according to the OpenTDF specification. Handles the creation, serialization, and parsing of NanoTDF containers, including policy binding and payload encryption/decryption.

- **CryptoHelper**: Provides cryptographic primitives for OpenTDF operations. Supports various elliptic curves (secp256r1, secp384r1, secp521r1) and implements secure key derivation and symmetric encryption methods.

- **KASService**: Enables key access services for policy-based decryption. Implements secure key exchange protocols and policy binding verification.

- **PublicKeyStore**: Manages only public keys for sharing with peers. Allows secure distribution of one-time use TDF keys.

- **KASRewrapClient**: Client for interacting with KAS rewrap endpoints. Implements JWT signing (ES256), PEM parsing, and key unwrapping protocols. Supports both NanoTDF (EC key wrapping) and TDF (Archive Envelope) (RSA key wrapping) rewrap requests. Designed with protocol-based architecture for testability. Resolves transport endpoints from an `OpenTDFConfiguration` (well-known discovery via `fetchWellKnown`, or `OpenTDFConfiguration.forKasConnect`), preferring ConnectRPC `/kas.AccessService/*` and falling back to legacy REST `/kas/v2/*`; the rewrap client follows no redirects and parses Connect error envelopes. Bearer tokens are opaque (a JWT or a base64url-encoded CWT — the platform decides validation). `rewrapAndUnwrapTDF(manifest:)` is the one-call Standard TDF path: it generates the ephemeral client key (ML-KEM-1024 for an `mlkem-wrapped` object, else P-256), calls `rewrapTDF`, and unwraps the session-wrapped DEK, for P-256 with the Standard TDF HKDF salt (`standardTDFSessionSalt` = `SHA256("TDF")`, not the NanoTDF salt `unwrapKey` defaults to); it requires exactly one key access object at the KAS. `rewrapAndUnwrapTDFs(_:options:)` is the bulk path: one policy request per manifest (ids `policy-<i>`) in a single Rewrap call (two when the list mixes ML-KEM and other TDFs; one failing leaves the other's outcomes), results matched by policy/KAO id, one session KEK; it returns a `BulkRewrapOutcome` per manifest in input order (`.permitted(DEK)`, `.denied`, `.failed(BulkRewrapFailure)`, or `.requestFailed(error)` when one of two requests fails as a whole) and throws `BulkRewrapError` (no server text) when the call fails as a whole, e.g. every KAO failing with "could not perform access". More than 1,000 sendable TDFs (`.tooManyPolicies`) or a signed body over `BulkRewrapOptions.maxRequestBodyBytes` (3 MiB default, `.requestTooLarge`) is refused before sending; callers split the list. Every request goes through a `KASRewrapTransport` (default `URLSessionKASTransport`, which refuses redirects); pass one to `init(configuration:oauthToken:transport:)` to apply an app's own destination/TLS policy. Key access objects match the configured KAS by scheme, host, port **and normalized path** (trailing `/` trimmed, `/kas` ≡ no path), because a platform KAS and owner KASs share platform.arkavo.net; a KAS mounted under another prefix needs it in `kas.uri`. For a KAS that may answer later (an owner KAS behind a relay), `prepareRewrap(manifest:clientPrivateKey:options:)` signs with the init `signingKey` (the bearer token's `cnf` key), the caller's `exp` and one `requestBody` extension member, and returns the bytes (resend the same `PreparedRewrap` after a network failure); `submitRewrap` gives `.answered` on 200 or `.pending` on 202 (same-origin `Location` only, `Retry-After` delta-seconds clamped to 1–60 s, default 2); `pollRewrap(_:until:)` rechecks the handle's origin, gives `.answered`, `.expired` (410, or 404 at or after the token's `exp`) or `.deadlineReached(handle)`, sleeps no later than the deadline (polling once more at it), never polls after it, and clamps each poll's timeout to it; a 403 on this path is `.httpError`, never `.accessDenied`; `rewrap(...)` runs all three, unwraps permitted shares, and reports its default deadline (the token's `exp`) as `.expired`. A `RewrapAnswer` keeps every result (status, error, metadata, `kasWrappedKey`), the session key and the request-token digest: a denial is a result, not an error; a result for a key access object that was not sent, or a repeat, is `.invalidResponse`. The client sends a manifest's policy as it is, whatever its `uuid`; the KAS decides.

- **KASDiscovery**: ConnectRPC/well-known discovery support. Provides `OpenTDFConfiguration`/`KasConfig`/`IdpConfig` Codable types, `KasEndpoints` resolution (Connect-preferred, REST-fallback) with HTTPS/SSRF URL validation, Connect error-envelope parsing, and `fetchWellKnown` for `/.well-known/opentdf-configuration`.

- **ML-KEM-1024 (`mlkem-wrapped`, CNSA 2.0)**: `TDFCrypto+MLKEM` is the wrap (the KEM secret is the AES-256-GCM key, no KDF; a fixed 1,638-byte DER envelope), `KASRewrapClient+MLKEM` the client and `TDFKAS+MLKEM` the on-device KAS. An `mlkem-wrapped` object is only ever rewrapped to an ML-KEM-1024 client key, never P-256 or RSA; `partitionBySessionKey` splits requests and drops classical alternatives of an ML-KEM split. ML-KEM-768 is refused. `scripts/interop/mlkem` is an opentdf-rs KAS for the interop test.

### TDF (Archive Envelope) Components

- **TDFPolicyID**: The Policy ID, a policy's `uuid`: a hyphenated 8-4-4-4-12 UUID (bytes checked against ASCII ranges; 32-digit, braced and `urn:uuid:` forms refused). Writers are strict: `TDFPolicy(json:)` and `TDFManifestBuilder` refuse a policy that is not a JSON object, repeats a member name, has another top-level spelling of `uuid` (ASCII case ignored), or whose `uuid` is not a lowercase hyphenated UUID (`TDFPolicyError.invalidUUID`; the bytes are never lowercased, since the binding covers them). Readers are not: no decryptor, client rewrap path or `TDFKAS.rewrap` reads the Policy ID, so any TDF 6.x opened still opens. Validation is opt-in: `TDFPolicyID(policyBase64:)`, `TDFEncryptionInformation.policyID` and `TDFKAS.RewrapRequest.Policy.policyID` read it in either case and hand out lowercase, for servers and apps that require one. The rewrap request's `policy.id` (`policy`, `policy-<i>`) is a request id, not the Policy ID.

- **TDFManifest**: Complete OpenTDF schema data structures for TDF (Archive Envelope) v1.0.0. Includes manifest, payload descriptor, encryption information, key access objects, and integrity information with proper Codable conformance.

- **TDFCrypto**: RSA and AES cryptographic operations for TDF (Archive Envelope). Implements RSA-2048+ key wrapping with OAEP padding, AES-256-GCM encryption, HMAC-SHA256 for integrity and policy binding. Includes key size validation (minimum 2048 bits). Two EC wraps: `wrapSymmetricKeyWithECForKAS` is the go SDK / platform `ec-wrapped` scheme (HKDF salt `SHA256("TDF")`, PEM ephemeral key) that a KAS rewraps; `wrapSymmetricKeyWithEC` is the TDF-JSON / TDF-CBOR draft scheme (empty salt, compressed SEC1) and is not interchangeable.

- **TDFProcessor**: High-level encryption and decryption operations. Handles symmetric key generation, key wrapping, policy binding, segment signatures, and multi-KAS key reconstruction via XOR. Supports both offline decryption (with symmetric key) and KAS rewrap decryption (with RSA key pair). `TDFKasInfo.keyType` picks the key access object: `.mlkem1024` (default) writes `mlkem-wrapped`, `.ecP256` writes `ec-wrapped`, `.rsa` writes `wrapped`; the first two need a non-blank `kid` and AES-256 (`TDFEncryptError` otherwise). Every entry point first loads the KAS public key as its declared type (`TDFCryptoError` on a mismatch), so a bad configuration fails before the input is read or anything is written.

- **TDFKAS**: Pure KAS-side rewrap of a TDF `ec-wrapped` key access object and the matching client unwrap, for an on-device KAS (no network, no storage, keys as CryptoKit values). `rewrap(keyAccessObject:policyBase64:kasPrivateKey:receiverPublicKey:)` opens the key share with the KAS key, verifies the spec-form policy binding (HS256 over the manifest's base64 policy text, raw HMAC; go's legacy hex form is refused), and seals the share to the receiver under a fresh session key; `unwrap(wrappedKey:sessionPublicKey:receiverPrivateKey:)` opens it. PEM ephemeral keys only, 32-byte shares only, share wiped on every exit. A passing binding does not prove who made the key access object (anyone with the KAS public key can make one), so callers match it against their own records first and send requesters one failure code. On the KAS side, `verifyRewrapRequest(body:signingPublicKey:)` verifies a received Rewrap (≤ 64 KiB, ES256 only, no `crit`, canonical base64url, no duplicate JSON members, `exp` returned not enforced) and returns `clientPublicKey`, the policies (each with its `requestID` and an on-request lowercase `policyID`, or `nil`; the deprecated `policyId` is the request id) with their key access objects and extension members; `rewrapResponseBody(sessionPublicKey:responses:)` builds the answer. Shared digests both sides must agree on: `requestTokenDigest` (SHA-256 of the JWT string), `keyAccessObjectDigest` (fixed field encoding, `schemaVersion` excluded, so the manifest's object and the forwarded one digest the same) and `publicKeyFingerprint` (SHA-256 of the uncompressed SEC1 point). `scripts/interop/ec-wrapped` (go) generates the test fixture and verifies Swift output; run its `verify` before tagging a release that touches this path.

- **TDFArchive**: ZIP archive I/O using ZIPFoundation. Reads and writes TDF (Archive Envelope) containers with spec `manifest.json` and `0.payload` structure (reads legacy `0.manifest.json` too). `TDFLoader(maxPayloadSize:)` bounds the payload read (`TDFArchiveError.payloadTooLarge`). Supports both camelCase (archive) JSON encoding.

- **TrustedDataFormat**: Format abstraction protocol enabling polymorphic handling of both NanoTDF and TDF (Archive Envelope) containers.

- **TDFBuilder/Loader**: Builder pattern for container creation and loader for parsing existing TDF files.

## Architecture

### Component Interactions

```
┌─────────────┐
│   Client    │
└──────┬──────┘
       │
       ├─ Create NanoTDF ────────────────────────────────────┐
       │                                                      │
       ▼                                                      ▼
┌─────────────┐      ┌──────────────┐      ┌──────────────────────┐
│  KeyStore   │◄─────│  KASService  │◄─────│   CryptoHelper       │
└─────────────┘      └──────┬───────┘      └──────────────────────┘
                            │                         │
                            │                         │ ECDH + HKDF
                            │                         │ AES-GCM Encrypt
                            │                         │
       ┌────────────────────┴────────┐                │
       │                             │                │
       ▼                             ▼                ▼
┌─────────────┐              ┌─────────────┐   ┌──────────┐
│  NanoTDF    │              │   Policy    │   │ Payload  │
│   Header    │              │   Binding   │   │ Encrypted│
└─────────────┘              └─────────────┘   └──────────┘

       │
       ├─ Decrypt NanoTDF ────────────────────────────────────┐
       │                                                      │
       ▼                                                      ▼
┌─────────────────┐                            ┌──────────────────────┐
│ KASRewrapClient │──── JWT + HTTPS ──────────►│   KAS Server         │
└─────────┬───────┘                            └──────────┬───────────┘
          │                                               │
          │ 1. Send signed JWT with policy                │
          │ 2. KAS validates policy                       │
          │ 3. KAS rewraps key                            │
          │◄──────── Wrapped Key + Session PubKey ────────┤
          │                                               │
          ▼                                               ▼
┌─────────────────┐                            ┌──────────────────────┐
│  ECDH Unwrap    │                            │  Policy Enforcement  │
└─────────┬───────┘                            └──────────────────────┘
          │
          ▼
┌─────────────────┐
│ AES-GCM Decrypt │
└─────────────────┘
```

### KAS Rewrap Flow

The KAS rewrap protocol enables secure key distribution with policy enforcement:

1. **Request Preparation**
   - Client creates ephemeral key pair (P-256)
   - Constructs rewrap request with NanoTDF header and policy
   - Signs request with ES256 JWT (60-second expiration)

2. **KAS Processing**
   - Validates OAuth bearer token
   - Verifies JWT signature
   - Evaluates policy against client attributes
   - Performs ECDH with client's ephemeral public key
   - Derives symmetric key using HKDF-SHA256 with NanoTDF salt
   - Encrypts payload key with AES-GCM-128 (platform uses 16-byte tags)

3. **Key Unwrapping**
   - Client receives wrapped key (nonce + ciphertext + tag format)
   - Performs ECDH with KAS session public key
   - Derives same symmetric key using HKDF-SHA256
   - Decrypts wrapped key with AES-GCM
   - Uses unwrapped key to decrypt NanoTDF payload

### Cryptographic Operations

#### Key Agreement
- **Algorithm**: ECDH with P-256 curve (secp256r1)
- **Key Derivation**: HKDF-SHA256
  - Salt: SHA256(magicNumber + version) for version compatibility
  - Info: Empty (per NanoTDF spec section 4)
  - Output: 32 bytes (AES-256)

#### Symmetric Encryption
- **Algorithm**: AES-256-GCM
- **Supported Tag Sizes**: 64, 96, 104, 112, 120, 128 bits
  - 128-bit tags use CryptoKit (optimized)
  - Other tag sizes use CommonCrypto AES-CTR + CryptoKit GCM tag verification
- **IV Size**: 12 bytes (96 bits)
- **Nonce Handling**: 3-byte NanoTDF nonce + 9-byte zero padding

#### Policy Binding
- **Algorithm**: GMAC (GCM with empty plaintext)
- **Tag Size**: 64 bits (8 bytes, truncated per spec 3.3.1.3)
- **Purpose**: Cryptographic binding between payload key and policy

#### JWT Signing
- **Algorithm**: ES256 (ECDSA with P-256 and SHA-256)
- **Key Type**: Ephemeral P256.Signing.PrivateKey per client instance
- **Claims**: requestBody, iat, exp (60-second lifetime)

### Error Handling

OpenTDFKit implements comprehensive error handling:

- **KASRewrapError**: HTTP errors (400/401/403/404/500/502/503/504), authentication failures, PEM parsing errors
- **CryptoHelperError**: Unsupported curves, key derivation failures, invalid states
- **NanoTDFError**: (component-specific errors defined in NanoTDF.swift)

All errors implement CustomStringConvertible with actionable messages.

## Testing Strategy

### Unit Tests
- **KASRewrapClientTests**: JWT signing, PEM parsing, HTTP error handling, key unwrapping
- **GCMEncryptionTests**: All tag sizes (64-128 bits), validation, CryptoKit vs CryptoSwift
- **CryptoHelperTests**: ECDH, HKDF, encryption/decryption, policy binding
- **KeyStoreTests**: Key generation, storage, retrieval, serialization
- **NanoTDFTests**: Header parsing, payload encryption, version compatibility

### Integration Tests
- **Environment-based**: Uses KASURL, PLATFORMURL, CLIENTID, CLIENTSECRET environment variables
- **No hardcoded credentials**: All secrets from environment or test fixtures
- **Graceful skipping**: Tests skip with clear instructions if environment not configured
- **End-to-end**: Full NanoTDF creation, KAS rewrap, and decryption flow

### Benchmark Tests
- **Performance metrics**: Encryption/decryption throughput, key generation speed
- **Memory profiling**: Allocation counts, contiguous memory usage
- **Comparison baselines**: Track performance across changes

### Running Tests
```bash
# Run all tests
swift test

# Run specific test suite
swift test --filter KASRewrapClientTests
swift test --filter GCMEncryptionTests
swift test --filter IntegrationTests

# Run with environment for integration tests
export KASURL=http://localhost:8080/kas
export PLATFORMURL=http://localhost:8080
export CLIENTID=opentdf-client
export CLIENTSECRET=secret
swift test --filter IntegrationTests

# Run benchmarks
swift test --configuration release --filter "BenchmarkTests"
```

## Format Selection Guide

### When to Use NanoTDF

**Advantages:**
- Compact binary format (~240-260 bytes overhead)
- Optimized for small payloads (<10KB)
- Full KAS integration with rewrap support
- ECDSA binding available
- Lower bandwidth requirements

**Use Cases:**
- IoT device communications
- Real-time messaging
- Small file transfers
- Bandwidth-constrained environments

### When to Use TDF (Archive Envelope)

**Advantages:**
- Industry.archive ZIP-based format
- Better for large files (>1KB)
- Cross-SDK compatibility (with caveats)
- Extensible with assertions (future)
- Human-readable manifest (JSON)

**Use Cases:**
- Document encryption
- Large file storage
- Multi-segment files (2 MiB segments, interoperable with the Go SDK)
- Cross-platform workflows

**File Size Overhead:**
| Input Size | NanoTDF Overhead | TDF (Archive Envelope) Overhead | Recommendation |
|-----------|------------------|----------------------|----------------|
| 10 bytes  | ~250 bytes (2500%) | ~1,110 bytes (11,060%) | NanoTDF |
| 100 bytes | ~250 bytes (250%) | ~1,110 bytes (1,108%) | NanoTDF |
| 1 KB      | ~250 bytes (25%) | ~1,110 bytes (111%) | Either |
| 10 KB     | ~250 bytes (2.5%) | ~1,115 bytes (11%) | TDF (Archive Envelope) |
| 100 KB    | ~250 bytes (0.25%) | ~1,141 bytes (1.1%) | TDF (Archive Envelope) |

## Performance Considerations

OpenTDFKit is designed for high-performance cryptographic operations. When implementing features, keep in mind:

- Minimize memory allocations, especially in cryptographic hot paths
- Use contiguous memory where possible for better performance
- Leverage Swift's value semantics for thread safety without excessive locking
- Consider the documented performance benchmarks when making changes

### TDF (Archive Envelope) Specific Notes

- **Memory Usage**: Current implementation loads entire payload into memory
- **Large Files**: For files >100MB, consider external chunking before encryption
- **Segments**: `TDFEncryptor.encrypt(plaintext:configuration:segmentSize:)` writes multi-segment payloads; `TDFDecryptor.decrypt(container:symmetricKey:)` opens any segment count and verifies segment hashes and the root signature (hexless TDF 4.3.0+ encoding only)
- **End-to-end benchmark**: `OpenTDFKitCLI benchmark e2e [--sizes 1m,10m,50m] [--samples 5] [--warmups 5] [--segment-size 2m] [--offline] [--json path] [--keep dir]` times encrypt → KAS rewrap → decrypt in-process (needs `TDF_KAS_URL`/`KASURL`, `PLATFORMURL` and a bearer token via `TDF_OAUTH_TOKEN`/`OAUTH_TOKEN`)
- **RSA Operations**: Key wrapping/unwrapping is computationally intensive

## Version Compatibility

- Swift 6.0+: Fully supported with all features
- Apple Platforms: Supports macOS 26.0+, iOS 26.0+, watchOS 26.0+, tvOS 26.0+, visionOS 26.0+
- GitHub Actions CI: Runs on macos-latest (macOS 26)

## Contribution Guidelines

1. Ensure code follows the style guidelines above
2. Run `swiftformat` before submitting PRs
3. Write tests for all new functionality
4. Update documentation for public API changes
5. Run performance tests to ensure changes don't negatively impact performance
6. For significant changes, consider adding benchmark comparisons
