# ML-KEM-1024 interop check

A small program built on the published opentdf-rs crates. It checks, for
ML-KEM-1024:

- opentdf-rs opens the archive TDF, TDF-JSON and TDF-CBOR that OpenTDFKit writes.
- An opentdf-rs KAS rewraps their keys to OpenTDFKit's session key, and
  OpenTDFKit decrypts.
- OpenTDFKit opens the TDF-JSON and TDF-CBOR that opentdf-rs writes.

```bash
cargo build --locked --manifest-path scripts/interop/mlkem/Cargo.toml
OPENTDFKIT_MLKEM_INTEROP_BIN="$PWD/scripts/interop/mlkem/target/debug/mlkem-interop" \
  swift test --filter MLKEMOpentdfRsInteropTests
```

The test is skipped without the variable. The `interop-mlkem` CI job runs it.
