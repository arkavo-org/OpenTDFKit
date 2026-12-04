# ML-KEM-1024 interop check

A small KAS built on the published opentdf-rs crates (`opentdf-kas`,
`opentdf-crypto`). OpenTDFKit encrypts an archive TDF, a TDF-JSON and a TDF-CBOR
to its ML-KEM-1024 key; opentdf-rs opens each `mlkem-wrapped` key access object,
checks the policy binding and rewraps the key to OpenTDFKit's session key; and
OpenTDFKit decrypts.

```bash
cargo build --locked --manifest-path scripts/interop/mlkem/Cargo.toml
OPENTDFKIT_MLKEM_INTEROP_BIN="$PWD/scripts/interop/mlkem/target/debug/mlkem-interop" \
  swift test --filter MLKEMOpentdfRsInteropTests
```

The test is skipped without the variable. The `interop-mlkem` CI job runs it.
