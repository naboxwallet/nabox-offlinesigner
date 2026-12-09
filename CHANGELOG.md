# Changelog

All notable changes to the Nabox Offline Signing Protocol (NOSP) specification and SDKs are documented in this file.

## [1.0.0] - 2026-12-09

### Specification (NOSP-1)
- Published the open bilingual specification (`spec/en/` and `spec/zh-CN/`) aligned with RFC 2119 conventions.
- Formalized JSON Schema (Draft 2020-12) definitions under `spec/schemas/` for envelope v1, EVM, TRON, UTXO, NERVE, message signing, and status reports.
- Documented complete wire formats and chain profiles for:
  - **EVM** (`eip155:<chainId>`): Legacy (EIP-155) and Type-2 (EIP-1559), ERC-20/721/1155, strict ABI & SafeTx review, EIP-191 & EIP-712.
  - **TRON** (`tron:<genesisHash>`): `TransferContract` & `TriggerSmartContract`, protobuf verification, DApp expiration extension, `tron-v2` / `tron-v2-hex` / `tron-v1-hex`.
  - **UTXO** (`utxo-transaction-v1`): BTC, LTC, DOGE, BCH, FCH, TBC, and DASH; BIP-125 full replacement & conflict-only replacement; BTC PSBT (`btc-psbt`), BIP-137 & BIP-322 simple, and chain message signing.
  - **NERVE** (`nerve:mainnet`): native NVT and custom chain assets, binary serialization & double-SHA256 DER verification.
  - **Ed25519 / Aptos Messages**: `solana-message`, `sui-personal-message`, and `aptos-sign-message`.
  - **Status Reports & Public Account packets**: `statusReport` (`nabox-status-v1`) and `publicAccount`.
- Added cross-language deterministic conformance test vectors under `vectors/`.

### Dart Reference SDK (`nabox_offline_signer` 1.0.0)
- Released the standalone, zero-Flutter pure-Dart reference SDK package at `packages/dart/`.
- Exposed dual entrypoints: `nabox_offline_signer.dart` (full online + offline) and `offline.dart` (strictly air-gapped, zero-HTTP surface), plus high-level signer-app helpers (`OfflineSignerApp`, `SignerAddresses`).
- Enforced spec-mandated rejection of prototype-pollution keys (`__proto__`, `constructor`, `prototype`) in packet and CBOR decoding.
- Decoupled core signing engines from UI, persistence, and network-registry state via clean callback parameters (`chainConfirmations`, `WalletToolNetwork`).
- Added comprehensive unit tests and cross-language conformance vector verification.
