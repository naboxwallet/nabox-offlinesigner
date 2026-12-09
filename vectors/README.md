# NOSP-1 Cross-Language Conformance Test Vectors

This directory contains deterministic, language-neutral JSON test vectors for validating any implementation of the **Nabox Offline Signing Protocol (NOSP-1)** (Dart, TypeScript, Rust, Swift, Kotlin, Go, Python, or hardware firmware).

> **WARNING — PUBLIC SYNTHETIC KEYS ONLY:** Every private key in this directory (such as `0x...0001`, `0x...0002`, and RFC/BIP synthetic keys) is publicly known. **NEVER send real funds to any address derived from these keys.**

## Vector Suites

| File | Description |
| --- | --- |
| [`envelope_and_codec.json`](envelope_and_codec.json) | Canonical UTF-8 JSON, `requestId`, `digest`, deterministic CBOR hex, single-part & multi-part `ur:nabox-signing` frames, and map key-order invariance. |
| [`invalid_packets.json`](invalid_packets.json) | Mandatory negative test cases: digest mismatch, injected `network.rpcUrl`, non-canonical CBOR, trailing bytes, duplicate keys, prototype-pollution keys (`__proto__`, `constructor`, `prototype`), non-canonical `createdAt`, unsafe integers, excessive nesting, and corrupted UR frames. |
| [`evm_vectors.json`](evm_vectors.json) | EVM Legacy (EIP-155) & Type-2 (EIP-1559) transaction requests/results, ERC-20 transfer, ERC-721 transfer, SafeTx EIP-712, `eip191`, `eip191-hex`, and `eip712`. |
| [`tron_vectors.json`](tron_vectors.json) | TRON `TransferContract` and `TriggerSmartContract` requests/results, protobuf bytes, and `tron-v2` / `tron-v2-hex` / `tron-v1-hex` message signing. |
| [`utxo_vectors.json`](utxo_vectors.json) | Native UTXO (`utxo-transaction-v1`) requests & signed results for BTC (P2PKH, P2SH-P2WPKH, P2WPKH, P2TR), LTC, DOGE, BCH, FCH, TBC, and DASH; BIP-125 replacement candidate & fee floor; BTC PSBT (`btc-psbt`); `btc-bip137`, `btc-bip322-simple`, and chain message signatures. |
| [`nerve_vectors.json`](nerve_vectors.json) | NERVE mainnet (`nerve:mainnet`) native NVT and custom chain asset transfers (`nerve-transaction`), binary bodies, DER signatures, and verified results. |
| [`ed25519_message_vectors.json`](ed25519_message_vectors.json) | Ed25519 offline message signing vectors for `solana-message`, `sui-personal-message`, and `aptos-sign-message`. |

## Reproducibility

All vectors are deterministically generated and verified by the Dart reference SDK:

```bash
cd packages/dart
dart run tool/generate_vectors.dart --check
dart test test/conformance_vectors_test.dart
```
