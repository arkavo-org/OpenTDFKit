# OpenTDFKit Migration Guide

This guide covers breaking changes across all OpenTDFKit versions.

## v7.0.0 - The Policy ID is a hyphenated UUID

**What changed:** breaking. A TDF's Policy ID is its policy's `uuid`. It must be a hyphenated UUID: 36 characters, `-` at offsets 8, 13, 18 and 23, hex digits elsewhere. Readers accept either case and use the lowercase form; writers emit lowercase only. The 32-digit, braced and `urn:uuid:` forms are refused. This is the rule the platform KAS applies at rewrap.

**A TDF whose policy has no hyphenated UUID `uuid` no longer opens with 7.x; 6.x still opens it.** That includes a policy that is not a JSON object, repeats a member name, or also spells `uuid` in another case. One with an uppercase uuid opens.

- **Writing.** `TDFPolicy(json:)` requires `uuid` to be a string holding a lowercase hyphenated UUID, and throws `TDFPolicyError.invalidUUID` otherwise. An uppercase uuid is refused, not lowercased: the policy bytes are what the policy binding covers, so they are never rewritten. A policy that repeats a member name in any object, or also spells `uuid` in another case, is refused with `.invalidJSON`. `TDFPolicy.policyID` gives the Policy ID.
- `TDFManifestBuilder.buildStandardManifest` and `buildMultiKASManifest` now throw, and hold their base64 `policy` to the same rules as `TDFPolicy(json:)`.
- **Reading.** `TDFPolicyID` is the Policy ID: `rawValue` is lowercase, `init?(_:)` reads either case, `isCanonical(_:)` tells whether a string is in the written form, `init()` makes a random one, and `init(policyJSON:)` and `init(policyBase64:)` read one from a policy. `TDFEncryptionInformation.policyID` reads a manifest's.
- Every decrypt entry point of `TDFDecryptor` (in memory and file; symmetric key, private key or key shares), `TDFJSONDecryptor` and `TDFCBORDecryptor` checks the Policy ID first and throws `TDFDecryptError.invalidPolicyID` before any key is used. That includes the policies described above.
- `KASRewrapClient`: `rewrapTDF`, `rewrapAndUnwrapTDF`, `rewrapAndUnwrapTDFShares`, `prepareRewrap` and `rewrap` throw `KASRewrapError.invalidPolicyID` and send nothing. `rewrapAndUnwrapTDFs` gives such a TDF `.failed(.invalidPolicyID)` and sends the rest. The request's `policy.id` (`policy`, `policy-<i>`) is unchanged: it pairs results with requests and is not the Policy ID.
- On-device KAS: `TDFKAS.rewrap`, P-256 and ML-KEM-1024, throws `TDFKASError.invalidPolicyID` before any key is used. `TDFKAS.RewrapRequest.Policy.policyID` gives each received policy's Policy ID in lowercase, or `nil` when it has none, for matching against your records. The request id beside it, which a host copies into its answer, is renamed from `policyId` to `requestID`, and so is `TDFKAS.PolicyResponse`'s (`init(requestID:results:)`), so it is not mistaken for the Policy ID. The wire field is still `policyId`.
- `submitRewrap`, `pollRewrap` and `rewrap` now throw `KASRewrapError.invalidResponse` for a result naming a key access object that was not sent, or one already answered, as `rewrapTDF` does. They used to keep such results.
- `TDFPolicyError` is now `Equatable`. NanoTDF is unchanged.

### Migration Steps

- Write policy uuids in lowercase, for example with `TDFPolicyID().rawValue`. Foundation's `UUID().uuidString` is uppercase; use `UUID().uuidString.lowercased()`.
- Compare Policy IDs as `TDFPolicyID` values or lowercase strings, never as the raw `uuid` text.
- Add `try` to `TDFManifestBuilder` calls.
- On-device KAS hosts: read `policy.requestID` (was `policyId`) and build `TDFKAS.PolicyResponse(requestID:results:)` (was `policyId:`). Match records on `policy.policyID`.
- If you match exhaustively, add `TDFPolicyError.invalidUUID`, `TDFDecryptError.invalidPolicyID`, `KASRewrapError.invalidPolicyID`, `TDFKASError.invalidPolicyID` and `BulkRewrapFailure.invalidPolicyID`.
- To read a TDF whose policy `uuid` is not a hyphenated UUID, use 6.x.

## v6.0.1 - Bulk rewrap within the KAS's ML-KEM cap

**What changed:** additive. The KAS refuses a Rewrap request with more than 8 `mlkem-wrapped` key access objects, because each one costs it a KMS call. 6.0.0 sent every ML-KEM TDF of a bulk call in one request, so a call with more than 8 failed as a whole with `BulkRewrapError.httpError(400)`.

- `rewrapAndUnwrapTDFs` splits ML-KEM TDFs into as many requests as it takes, filled in input order, each with at most `BulkRewrapOptions.maxMLKEMKeyAccessObjectsPerRequest` `mlkem-wrapped` key access objects (default `BulkRewrapOptions.defaultMaxMLKEMKeyAccessObjectsPerRequest`, 8). It counts key access objects as the KAS does, not TDFs. P-256 TDFs still go in one request, and outcomes stay in input order.
- The rule for mixed lists now covers any number of requests: a request that fails as a whole gives its TDFs `.requestFailed`, and the call throws only if every request fails with the same error. A call that sends one request behaves as before. Once the task is cancelled, no further request is sent.
- A TDF that alone has more `mlkem-wrapped` key access objects for this KAS than the cap fails with `.failed(.invalidManifest)` and is not sent.
- `BulkRewrapOptions.policyLimit` now applies to the P-256 request only. 6.0.0 refused a list of more than 1,000 sendable TDFs with `tooManyPolicies`; it is now sent if at most 1,000 of them are P-256.

### Migration Steps

No migration is required. A bulk call with many ML-KEM TDFs now makes several requests, one after another. A caller that treats every outcome other than `.permitted` as final should note that one failed request now gives `.requestFailed` to the TDFs it carried, while the rest of the call succeeds. For a KAS with another cap, pass `BulkRewrapOptions(maxMLKEMKeyAccessObjectsPerRequest:)`.

## v6.0.0 - ML-KEM-1024 content keys and OS 26

**What changed:** OpenTDFKit can wrap content keys to a KAS's ML-KEM-1024 key (`mlkem:1024`, CNSA 2.0) and rewrap them with an ML-KEM-1024 session key, in the opentdf-platform and opentdf-rs `mlkem-wrapped` format. There is no hybrid mode, and NanoTDF is unchanged.

- **Minimum OS is now macOS 26, iOS 26, tvOS 26, watchOS 26 and visionOS 26**, for CryptoKit's ML-KEM-1024.
- **New TDFs use ML-KEM-1024.** `TDFKasInfo` defaults to `keyType: .mlkem1024` (it was `.rsa`) and writes an `mlkem-wrapped` key access object, which needs a `kid` and AES-256. `KASRewrapClient.fetchKasMLKEM1024PublicKey()` gets the KAS's key.
- `TDFJSONBuilder.kasPublicKey` and `TDFCBORBuilder.kasPublicKey` take an ML-KEM-1024 key, with `kasKid`. In these containers the IV is only in `method.iv` (the opentdf-rs layout), not also in front of the payload; the decryptors read both layouts. TDF-JSON and TDF-CBOR files from opentdf-rs need opentdf-rs 0.25.0 or later, because earlier versions wrote a 24-byte `method.iv`.
- `rewrapAndUnwrapTDF`, `rewrapAndUnwrapTDFShares` and `rewrapAndUnwrapTDFs` pick the session key from the key access objects. A mix of ML-KEM and other objects makes two requests. An `mlkem-wrapped` object is never sent with a P-256 key, and neither is another copy of its share at the same KAS. In a mixed bulk call, if one request fails as a whole, only its TDFs fail, with the new outcome `BulkRewrapOutcome.requestFailed(error)`. The call throws if both fail with the same error; if their errors differ, every TDF gets `.requestFailed` with its own.
- `rewrapTDF`, `prepareRewrap`, `rewrap` and `RewrapAnswer.share` have forms that take an `MLKEM1024.PrivateKey`. They sign with the client's init `signingKey`.
- On-device KAS: `TDFKAS.rewrap`, `unwrap` and `publicKeyFingerprint` have ML-KEM-1024 forms, and `TDFKAS.mlkemRewrapResponseBody(responses:)` builds the answer.
- `OpenTDFKitCLI`: `XT_WITH_MLKEM=true` makes `tdf` encrypt write `mlkem-wrapped`; without it `tdf` still writes RSA, which xtest expects. The TDF-JSON and TDF-CBOR formats use ML-KEM-1024, or EC with `XT_WITH_ECWRAP=true`.

### Migration Steps

- Raise your deployment targets to the 26 releases.
- Encrypt to the KAS's ML-KEM-1024 key. If a KAS has none, name its key's kind: `TDFKasInfo(..., keyType: .rsa)` or `.ecP256`, and `kasECPublicKey(_:)` on the TDF-JSON and TDF-CBOR builders. Otherwise encryption throws `TDFCryptoError.invalidMLKEMPublicKey`.
- `TDFKAS.RewrapRequest.clientPublicKey` is now the enum `TDFKAS.ClientPublicKey`: switch on `.p256(key)` and `.mlkem1024(key)`.
- The P-256 `rewrapTDF` throws `KASRewrapError.mlkemSessionKeyRequired` if this KAS holds an `mlkem-wrapped` object; use `rewrapAndUnwrapTDFShares`. The P-256 `prepareRewrap` and `rewrap` leave those objects out, and throw the same error if nothing is left.
- TDF-CBOR key access type 2 is now `mlkem-wrapped` (draft-01); it was `remoteWrapped`, which no OpenTDFKit builder wrote and which can no longer be encoded. `TDFCBOREnums.keyAccessTypeRemoteWrapped` is now `keyAccessTypeMLKEMWrapped`.
- `TDFJSONBuilder.encrypt` and `TDFCBORBuilder.encrypt` can throw `TDFEncryptError.mlkemKasRequiresKeyID`.
- `KASRewrapClient.RewrapAlgorithm.from(accessType: .mlkemWrapped)` is `.mlkem1024`.
- `OpenTDFKitCLI` encrypt to `json` or `cbor` now needs an ML-KEM-1024 key and `TDF_KAS_KID`, or `XT_WITH_ECWRAP=true` for an EC key.
- `rewrapTDF`, `prepareRewrap`, `rewrap` and `RewrapAnswer.share` are overloaded on the client key's type, so write it out where you passed `clientPrivateKey: .init()`.
- If you match exhaustively on `TDFKasInfo.KeyType`, `KASRewrapClient.RewrapAlgorithm`, `TDFEncryptError`, `TDFCryptoError`, `KASRewrapError` or `BulkRewrapOutcome`, add the new cases.

## v5.2.0 - KAS-side EC rewrap and `ec-wrapped` encryption

**What changed:** additive, except that key access object matching is now path-aware (see below) and `KASRewrapError` has new cases.

- `TDFKAS.rewrap(keyAccessObject:policyBase64:kasPrivateKey:receiverPublicKey:)` is the KAS side of a TDF `ec-wrapped` rewrap, and `TDFKAS.unwrap(wrappedKey:sessionPublicKey:receiverPrivateKey:)` the matching client unwrap, as pure functions for an on-device KAS. Failures are `TDFKASError`. The policy binding must be the spec form (Base64 of the raw HMAC-SHA256); go's legacy hex form is refused.
- `TDFKasInfo` gains `keyType` (`.rsa` by default, `.ecP256`). With `.ecP256`, `TDFEncryptor` writes an `ec-wrapped` key access object in the go SDK / opentdf-platform scheme, which needs a `kid` and AES-256; otherwise it throws `TDFEncryptError` before writing anything.
- `TDFCrypto.wrapSymmetricKeyWithECForKAS(publicKeyPEM:symmetricKey:)` returns `KASECWrappedKey`. The existing `wrapSymmetricKeyWithEC` / `unwrapSymmetricKeyWithEC` are the TDF-JSON / TDF-CBOR draft scheme (empty salt, compressed SEC1 ephemeral key), now documented as such; their behaviour is unchanged.
- `KASRewrapClient.unwrapKey` wipes the opened key bytes before returning.
- Owner KAS, KAS side: `TDFKAS.verifyRewrapRequest(body:signingPublicKey:)`, `TDFKAS.rewrapResponseBody(sessionPublicKey:responses:)`, and the shared digests `TDFKAS.requestTokenDigest`, `TDFKAS.keyAccessObjectDigest` and `TDFKAS.publicKeyFingerprint`.
- Owner KAS, client side: `KASRewrapClient.prepareRewrap`, `submitRewrap`, `pollRewrap` and `rewrap`, for a KAS that answers `202` and is polled; they sign with the init `signingKey`, take the token's `exp` and one extension member from the caller, and return denials as results. The existing `rewrapTDF` and friends are unchanged.
- **Matching is path-aware.** A key access object now matches the configured KAS only if its normalized path does too (`/kas` is the same as no path). A KAS mounted under another prefix (for example `https://host/api/kas`) needs that prefix in the configured `kas.uri`.
- `OpenTDFKitCLI` supports `ecwrap`: with `XT_WITH_ECWRAP=true`, `tdf` encrypt fetches the KAS's EC P-256 key and its `kid` and writes an `ec-wrapped` key access object.
- Every `TDFEncryptor` entry point now loads the KAS public key before reading the input, so an unreadable or mismatched key (RSA as well as EC) throws its `TDFCryptoError` before any encryption work instead of after. The error is the same.

### Migration Steps

No migration is required for most callers. Existing `TDFKasInfo` callers default to `.rsa` and write the same output as before. If you match on `KASRewrapError` exhaustively, add `.invalidRewrapOptions`, `.pendingWithoutLocation` and `.unsafeLocation`. If your KAS is mounted under a prefix other than `/kas`, put that prefix in the configured KAS URL.

## v5.1.0 - Bulk rewrap and payload cap

**What changed:** `KASRewrapClient.rewrapAndUnwrapTDFs(_:options:)` rewraps up to 1,000 standard TDFs in one Rewrap call; more TDFs, or a signed request over `BulkRewrapOptions.maxRequestBodyBytes`, is refused before sending, so split the list. Every `KASRewrapClient` request now goes through a `KASRewrapTransport`; the existing `urlSession:` initializer wraps it in `URLSessionKASTransport`, so behaviour is unchanged. `TDFLoader(maxPayloadSize:)` bounds the payload read. `encryptFile` and `buildArchiveToFile` write through a temporary `.partial` file beside the output, so its directory must be writable. The archive reader now accepts only regular-file manifest and payload entries; a symlink or directory entry throws `TDFArchiveError.unsupportedEntryType(String)`.

### Migration Steps

No migration is required. If you match on `TDFArchiveError` exhaustively, add cases for `.payloadTooLarge` and `.unsupportedEntryType`.

## v5.0.0 - Spec-compliant TDF container

**What changed:** `TDFArchive` now writes the TDF manifest zip entry as `manifest.json` (per opentdf/spec) instead of `0.manifest.json`. Readers accept both names — `0.manifest.json` is recognized forever, so files written by older OpenTDFKit versions still load. The payload zip entry is now resolved from `manifest.payload.url` (falling back to `0.payload` when unset) instead of being assumed. New `TDFArchiveEntryNames` enum centralizes the entry-name constants (`manifest`, `legacyManifest`, `payload`). Two new `TDFArchiveError` cases surface payload-resolution failures: `.missingPayloadEntry(String)` when `payload.url` names an entry that isn't in the archive, and `.unsafePayloadURL(String)` when `payload.url` is an absolute path, contains a backslash, or has a `..` path segment.

`schemaVersion` is unchanged (still `4.3.0`). `tdf_spec_version` is now read at either its legacy or spec-conformant placement in the manifest, but never written.

**Interop impact:** archives written by this version cannot be opened by released otdfctl, or by the upstream opentdf/platform Go, Java, or JS SDKs, until they add a `manifest.json` read fallback (an upstream reader-fallback PR is planned). If you interoperate with those tools today, hold off upgrading until that fallback ships.

### Migration Steps

No API migration is required for the common path — `TDFArchive` read/write and `TDFBuilder`/`TDFLoader` are unaffected. If you match on `TDFArchiveError` exhaustively, add cases for `.missingPayloadEntry` and `.unsafePayloadURL`.

## v4.0.0 - StandardTDF → TDF Rename

**Release Date:** October 2025

### Breaking Changes

**What changed:** Renamed all "StandardTDF" types to "TDF" to reflect the architectural reality that TDF is the parent format with multiple envelope types (archive, future JSON), with NanoTDF as a binary subset.

### Type Renames

| Old Name (v3.x) | New Name (v4.0) |
|----------------|-----------------|
| `StandardTDFContainer` | `TDFContainer` |
| `StandardTDFEncryptor` | `TDFEncryptor` |
| `StandardTDFDecryptor` | `TDFDecryptor` |
| `StandardTDFEncryptionResult` | `TDFEncryptionResult` |
| `StandardTDFEncryptionConfiguration` | `TDFEncryptionConfiguration` |
| `StandardTDFKasInfo` | `TDFKasInfo` |
| `StandardTDFPolicy` | `TDFPolicy` |
| `StandardTDFPolicyError` | `TDFPolicyError` |
| `StandardTDFCrypto` | `TDFCrypto` |
| `StandardTDFCryptoError` | `TDFCryptoError` |
| `StreamingStandardTDFCrypto` | `StreamingTDFCrypto` |
| `TDFDecryptError` | `TDFDecryptError` |
| `StandardTDFBuilder` | `TDFBuilder` |
| `StandardTDFLoader` | `TDFLoader` |
| `StandardTDFKASRewrapResult` | `TDFKASRewrapResult` |
| `TrustedDataFormatKind.standard` | `TrustedDataFormatKind.archive` |

### Method Renames

| Old Name | New Name |
|----------|----------|
| `KASRewrapClient.rewrapStandardTDF()` | `KASRewrapClient.rewrapTDF()` |
| `KASRewrapError.invalidStandardTDFRequest` | `KASRewrapError.invalidTDFRequest` |

### Migration Steps

1. **Global Find & Replace** - Use your editor's find-and-replace to update all references:
   ```
   StandardTDFContainer → TDFContainer
   TDFEncryptor → TDFEncryptor
   StandardTDFDecryptor → TDFDecryptor
   StandardTDFCrypto → TDFCrypto
   StreamingStandardTDFCrypto → StreamingTDFCrypto
   rewrapStandardTDF → rewrapTDF
   .standard → .archive (for TrustedDataFormatKind only)
   ```

2. **Update Imports** - No import changes needed; all types remain in OpenTDFKit module

3. **Environment Variables** - No changes to environment variables (already use `TDF_` prefix)

### Example: Before and After

**Before (v3.x):**
```swift
import OpenTDFKit

let kasInfo = StandardTDFKasInfo(
    url: kasURL,
    publicKeyPEM: publicKey
)

let policy = try StandardTDFPolicy(json: policyJSON)

let configuration = StandardTDFEncryptionConfiguration(
    kas: kasInfo,
    policy: policy
)

let encryptor = TDFEncryptor()
let result = try encryptor.encryptFile(
    inputURL: inputURL,
    outputURL: outputURL,
    configuration: configuration
)

let container: StandardTDFContainer = result.container
print("Format: \(container.formatKind)") // .standard
```

**After (v4.0):**
```swift
import OpenTDFKit

let kasInfo = TDFKasInfo(
    url: kasURL,
    publicKeyPEM: publicKey
)

let policy = try TDFPolicy(json: policyJSON)

let configuration = TDFEncryptionConfiguration(
    kas: kasInfo,
    policy: policy
)

let encryptor = TDFEncryptor()
let result = try encryptor.encryptFile(
    inputURL: inputURL,
    outputURL: outputURL,
    configuration: configuration
)

let container: TDFContainer = result.container
print("Format: \(container.formatKind)") // .archive
```

### Rationale

The rename clarifies the architectural hierarchy:
- **TDF** is the parent format supporting multiple envelope types
  - **Archive envelope** (current "StandardTDF") - ZIP-based
  - **JSON envelope** (future) - JSON-based
  - **NanoTDF** - Binary envelope (compact subset)

This naming better reflects the OpenTDF specification and positions the codebase for future JSON envelope support.

---

## v3.0.0 - Developer Ergonomics Updates

This section covers breaking changes and new features introduced in the developer ergonomics update.

## Breaking Changes

### Optional TDFIntegrityInformation

**What changed:** `TDFIntegrityInformation` is now optional in `TDFEncryptionInformation`.

**Before:**
```swift
let encryptionInfo = TDFEncryptionInformation(
    type: .split,
    keyAccess: [kasObject],
    method: method,
    integrityInformation: TDFIntegrityInformation(...), // Required
    policy: policyBase64
)
```

**After:**
```swift
// Option 1: Omit integrity information for simple cases
let encryptionInfo = TDFEncryptionInformation(
    type: .split,
    keyAccess: [kasObject],
    method: method,
    policy: policyBase64
)

// Option 2: Use minimal integrity info
let encryptionInfo = TDFEncryptionInformation(
    type: .split,
    keyAccess: [kasObject],
    method: method,
    integrityInformation: .minimal,
    policy: policyBase64
)

// Option 3: Provide full integrity information (as before)
let encryptionInfo = TDFEncryptionInformation(
    type: .split,
    keyAccess: [kasObject],
    method: method,
    integrityInformation: TDFIntegrityInformation(...),
    policy: policyBase64
)
```

**Migration steps:**
1. If you're creating TDF manifests without segment integrity, you can now omit the `integrityInformation` parameter entirely
2. If you need placeholder integrity info, use `.minimal` static factory
3. Code that provides explicit integrity information continues to work unchanged

### Decryption with Multi-Segment TDFs

**What changed:** Multi-segment decryption now requires integrity information.

**Before:**
```swift
// Would fail silently or produce undefined behavior if integrityInformation was missing
```

**After:**
```swift
// Throws TDFDecryptError.missingIntegrityInformation if integrity info is nil
try decryptor.decryptFileMultiSegment(
    inputURL: inputURL,
    outputURL: outputURL,
    symmetricKey: symmetricKey
)
```

**Migration steps:**
- Multi-segment TDFs created by `TDFEncryptor` always include integrity information, so no changes needed for normal workflows
- If manually constructing manifests for multi-segment decryption, ensure `integrityInformation` is provided

## New Features

### 1. TDFManifestBuilder - Reduce Boilerplate

**Purpose:** Simplify manifest creation for common use cases.

**Example - Single KAS:**
```swift
let builder = TDFManifestBuilder()

// Before: ~50 lines of manual construction
let manifest = builder.buildStandardManifest(
    wrappedKey: wrappedDEK,
    kasURL: URL(string: "https://platform.arkavo.net")!,
    policy: policyBase64,
    iv: ivBase64,
    mimeType: "video/mp2t",
    policyBinding: policyBinding
)
// After: ~8 lines
```

**Example - Multi-KAS (Split Key):**
```swift
let kasObjects = [
    TDFKeyAccessObject(...), // KAS 1
    TDFKeyAccessObject(...), // KAS 2
]

let manifest = builder.buildMultiKASManifest(
    keyAccessObjects: kasObjects,
    policy: policyBase64,
    iv: ivBase64
)
```

**Parameters:**
- `wrappedKey`: Base64-encoded wrapped symmetric key
- `kasURL`: KAS endpoint URL
- `policy`: Base64-encoded policy JSON
- `iv`: Base64-encoded initialization vector
- `mimeType`: Content MIME type (default: `"application/octet-stream"`)
- `tdfSpecVersion`: TDF spec version (default: `"4.3.0"`)
- `policyBinding`: Policy binding hash
- `integrityInformation`: Optional integrity info (default: `nil`)

### 2. TDFArchiveWriter.buildArchiveToFile - Memory Efficiency

**Purpose:** Write archives directly to disk, avoiding in-memory overhead.

**Example - From Data:**
```swift
let writer = TDFArchiveWriter()
try writer.buildArchiveToFile(
    manifest: manifest,
    payload: encryptedPayload,
    outputURL: URL(fileURLWithPath: "/path/to/output.tdf")
)
```

**Example - From File:**
```swift
try writer.buildArchiveToFile(
    manifest: manifest,
    payloadURL: URL(fileURLWithPath: "/path/to/payload.bin"),
    outputURL: URL(fileURLWithPath: "/path/to/output.tdf")
)
```

**Benefits:**
- Avoids double-buffering large payloads
- Better memory usage for large files
- Cleaner API - no need to capture intermediate `Data` result

### 3. TDFIntegrityInformation.minimal - Placeholder Helper

**Purpose:** Quick placeholder for simple use cases without segment integrity.

**Example:**
```swift
// Instead of:
let integrity = TDFIntegrityInformation(
    rootSignature: TDFRootSignature(alg: "HS256", sig: ""),
    segmentHashAlg: "GMAC",
    segmentSizeDefault: 0,
    segments: []
)

// Use:
let integrity = TDFIntegrityInformation.minimal
```

**Properties:**
- `rootSignature.alg`: `"HS256"`
- `rootSignature.sig`: `""`
- `segmentHashAlg`: `"GMAC"`
- `segmentSizeDefault`: `0`
- `encryptedSegmentSizeDefault`: `nil`
- `segments`: `[]`

## Platform Compatibility

All new features work on:
- macOS 26.0+
- iOS 26.0+
- watchOS 26.0+
- tvOS 26.0+
- visionOS 26.0+

File operations (`buildArchiveToFile`) use standard `FileHandle` and `FileManager` APIs available on all platforms.

## Example: Before and After

### Creating a Simple TDF Manifest

**Before:**
```swift
// 55 lines of boilerplate
let kasObject = TDFKeyAccessObject(
    type: .wrapped,
    url: "https://kas.example.com",
    protocolValue: .kas,
    wrappedKey: wrappedKey,
    policyBinding: policyBinding,
    encryptedMetadata: nil,
    kid: nil,
    sid: nil,
    schemaVersion: "1.0",
    ephemeralPublicKey: nil
)

let method = TDFMethodDescriptor(
    algorithm: "AES-256-GCM",
    iv: ivBase64,
    isStreamable: true
)

let rootSig = TDFRootSignature(alg: "HS256", sig: "")
let integrity = TDFIntegrityInformation(
    rootSignature: rootSig,
    segmentHashAlg: "GMAC",
    segmentSizeDefault: 0,
    encryptedSegmentSizeDefault: nil,
    segments: []
)

let encryptionInfo = TDFEncryptionInformation(
    type: .split,
    keyAccess: [kasObject],
    method: method,
    integrityInformation: integrity,
    policy: policyBase64
)

let payloadDescriptor = TDFPayloadDescriptor(
    type: .reference,
    url: "0.payload",
    protocolValue: .zip,
    isEncrypted: true,
    mimeType: "video/mp2t"
)

let manifest = TDFManifest(
    schemaVersion: "4.3.0",
    payload: payloadDescriptor,
    encryptionInformation: encryptionInfo,
    assertions: nil
)
```

**After:**
```swift
// 9 lines, same result
let builder = TDFManifestBuilder()
let manifest = builder.buildStandardManifest(
    wrappedKey: wrappedKey,
    kasURL: URL(string: "https://kas.example.com")!,
    policy: policyBase64,
    iv: ivBase64,
    mimeType: "video/mp2t",
    policyBinding: policyBinding
)
```

## Questions?

See [OPENTDFKIT_API_RECOMMENDATIONS.md](./OPENTDFKIT_API_RECOMMENDATIONS.md) for the original API feedback and design rationale.
