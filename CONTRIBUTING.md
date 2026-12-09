# Contributing to Nabox Offline Signing Protocol (NOSP)

Thank you for your interest in contributing to the **Nabox Offline Signing Protocol (NOSP)** specification, conformance test vectors, and reference SDKs.

## Scope of Contributions

We welcome contributions in four areas:

1. **Specification Clarifications & New Chain Profiles (`spec/`)**
   - Clarifications MUST keep `spec/en/` and `spec/zh-CN/` synchronized.
   - Normative wire changes MUST NOT silently alter `version: 1` canonical encoding, digest calculation, or existing chain scheme semantics. Breaking wire changes require a new `scheme` identifier or a new envelope `version`.
   - New chain profiles MUST define: network identity (`chain`, `family`, `networkId`, `decimals`), address canonicalization, unsigned transaction/message fields, independent offline verification rules, signing preimage & signature encoding, transaction hash/ID rules, broadcast/preflight expectations, and negative test cases.

2. **JSON Schemas (`spec/schemas/`)**
   - Any new packet kind or scheme payload MUST include a strict JSON Schema (`additionalProperties: false` wherever the spec enforces closed field sets).

3. **Cross-Language Test Vectors (`vectors/`)**
   - Every protocol rule or chain profile MUST include deterministic positive and negative test vectors using **public synthetic keys only** (e.g., `0x...0001`). Never commit keys that control real funds.
   - Vector generation MUST be reproducible via `dart run tool/generate_vectors.dart` inside `packages/dart/`.

4. **SDK Implementations (`packages/<language>/`)**
   - New language SDKs (TypeScript, Rust, Swift, Kotlin, Go, etc.) are strongly encouraged!
   - Every SDK MUST pass 100% of the conformance suite in `vectors/` (including all negative vectors) and maintain a strict **zero-network offline boundary** for review, signing, and verification APIs.

## Development Workflow (Dart Reference SDK)

```bash
cd packages/dart
dart pub get
dart analyze
dart test
```

To regenerate or check conformance vectors:

```bash
cd packages/dart
dart run tool/generate_vectors.dart --check
```

## Security-Sensitive Changes

Protocol changes touching canonical serialization, CBOR/UR decoding, sighash calculation, ABI/Safe decoding, UTXO previous-transaction verification, or fee ceilings require explicit security review and dedicated negative unit tests. See [SECURITY.md](SECURITY.md) for reporting vulnerabilities.
