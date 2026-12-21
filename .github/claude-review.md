<!-- Guidance for .github/workflows/claude-code-review.yml, read from the base branch. -->

# Review guidance: OpenTDFKit

Read AGENTS.md and CLAUDE.md. This is a public cryptography library that must interoperate with
OpenTDF.

- Decryption verifies the policy binding and integrity before it returns plaintext. Failures are
  thrown, never empty or partial output.
- An `mlkem-wrapped` key is rewrapped only to an ML-KEM-1024 client key; there is no fallback to a
  classical one.
- The two EC wrapping schemes are not interchangeable. Check salts, key encodings and which one a KAS
  expects.
- Writers are strict about the policy and its UUID and never rewrite the bound bytes; readers do not
  reject what earlier versions wrote.
- KAS clients follow no redirects and validate discovered URLs.
- Archives, manifests and NanoTDF headers are untrusted. Check slice indices, integer overflow and
  size limits, including `Data` slices whose start index is not zero.
- Public API breaks need a major version.
