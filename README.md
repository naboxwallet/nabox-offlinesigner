# Nabox Offline Signing Protocol (NOSP-1)

[![Protocol](https://img.shields.io/badge/Protocol-NOSP--1-blue.svg)](spec/en/README.md)
[![License](https://img.shields.io/badge/License-Apache--2.0-green.svg)](LICENSE)
[![Dart SDK](https://img.shields.io/badge/Dart%20SDK-v1.0.0-0175C2.svg)](packages/dart/README.md)

[English](README.md) | [简体中文](README.zh-CN.md)

An open, vendor-neutral, air-gapped signing protocol for watch-only wallets, cold-storage devices, and multi-chain offline signers — together with formal JSON Schemas, cross-language conformance test vectors, and the pure-Dart reference SDK.

---

## Architecture Overview

NOSP-1 defines a deterministic, fail-closed handoff between an **Online Coordinator** (watch-only wallet) and an **Offline Signer** (air-gapped phone, hardware companion, or HSM). Both sides exchange identical canonical CBOR payloads either as `.nbsign` files or as single-part / multi-part animated QR codes using Uniform Resources (`ur:nabox-signing/...`).

```mermaid
sequenceDiagram
    participant Online as Online Coordinator (Watch-Only)
    participant Wire as Air-Gap Transport (UR QR / .nbsign CBOR)
    participant Offline as Offline Signer (Air-Gapped Keys)

    Online->>Online: 1. Fetch chain state via local trusted RPC<br/>2. Assemble & freeze unsigned request<br/>3. Compute canonical JSON requestId & digest
    Online->>Wire: 4. Encode deterministic CBOR (.nbsign or ur:nabox-signing frames)
    Wire->>Offline: 5. Scan animated QR or import .nbsign file
    Offline->>Offline: 6. Verify canonical CBOR, digest, networkId, sender<br/>7. Re-derive amounts/fees/actions from raw bytes<br/>8. User review & local signing + self-verify
    Offline->>Wire: 9. Encode signed transactionResult / messageResult (same requestId)
    Wire->>Online: 10. Import & re-verify against original request
    Online->>Online: 11. Preflight chain state & broadcast or return to DApp
```

### Core Design Principles

- **Fail-closed independent verification:** Offline signers never trust display hints from the online device. Every UTXO value is recovered from `previousRaw`, every TRON transaction is re-encoded to protobuf and matched byte-for-byte against `rawDataHex`, every EVM call is decoded strictly via canonical ABI / RLP rules, and every NERVE transfer is parsed from raw `unsignedHex`.
- **Zero RPC routing on the wire:** Packets carry public chain identity (`eip155:<chainId>`, `tron:<genesisHash>`, `btc:mainnet`, etc.) and NEVER carry RPC URLs, API keys, or private key material.
- **Byte-exact cross-transport equivalence:** A `.nbsign` file and the reassembled `ur:nabox-signing` QR stream contain byte-identical deterministic CBOR (RFC 8949 Section 4.2).
- **Strict bounds & hostile-input defense:** Hard caps on payload size (256 KiB), nesting depth (20), map entries (128), array elements (4096), safe integers (`±(2^53 - 1)`), and explicit rejection of non-canonical CBOR, trailing bytes, duplicate keys, and prototype-pollution keys (`__proto__`, `constructor`, `prototype`).

---

## Supported Chains & Capabilities

| Family | Network Identity | Transactions | Messages | Replacement / Special | Spec |
| --- | --- | --- | --- | --- | --- |
| **EVM** | `eip155:<chainId>` | Legacy (EIP-155), Type-2 (EIP-1559), ERC-20, ERC-721, ERC-1155, Contract calls, Safe `execTransaction`, batch (≤ 20) | `eip191`, `eip191-hex`, `eip712` (incl. SafeTx) | Same-nonce fee replacement | [EN](spec/en/chains/evm.md) / [ZH](spec/zh-CN/chains/evm.md) |
| **TRON** | `tron:<64-hex-genesis>` | TRX (`TransferContract`), TRC-20 & supported `TriggerSmartContract` | `tron-v2`, `tron-v2-hex`, `tron-v1-hex` | DApp deadline extension & return | [EN](spec/en/chains/tron.md) / [ZH](spec/zh-CN/chains/tron.md) |
| **Bitcoin** | `btc:mainnet` | Native UTXO (`utxo-transaction-v1`): P2PKH, P2SH-P2WPKH, P2WPKH, P2TR | `btc-bip137`, `btc-bip322-simple` | Full BIP-125 RBF, `btc-psbt` (≤ 20 PSBTs) | [EN](spec/en/chains/btc.md) / [ZH](spec/zh-CN/chains/btc.md) |
| **Litecoin** | `ltc:mainnet` | Native UTXO: P2PKH, P2SH-P2WPKH, P2WPKH | `ltc-message` (BIP-137 Base64) | Conflict-only same-input candidate | [EN](spec/en/chains/ltc.md) / [ZH](spec/zh-CN/chains/ltc.md) |
| **Dogecoin** | `doge:mainnet` | Native UTXO: P2PKH (`0x1e`) | `doge-message` (BIP-137 Base64) | Opt-in BIP-125 RBF / conflict-only | [EN](spec/en/chains/doge.md) / [ZH](spec/zh-CN/chains/doge.md) |
| **Bitcoin Cash** | `bch:mainnet` | Native UTXO: P2PKH (CashAddr / Legacy), ForkID `0x41`, CashTokens excluded | `bch-message` (BIP-137 Base64) | No same-input replacement | [EN](spec/en/chains/bch.md) / [ZH](spec/zh-CN/chains/bch.md) |
| **FreeCash** | `fch:mainnet` | Native UTXO: P2PKH (`0x23`), ForkID `0x41`, Schnorr | `fch-message` (BIP-137 hex) | No same-input replacement | [EN](spec/en/chains/fch.md) / [ZH](spec/zh-CN/chains/fch.md) |
| **TuringBitChain** | `tbc:mainnet` | Native UTXO: P2PKH, v10 header txid, ForkID `0x41` | `tbc-message` (BIP-137 Base64) | No same-input replacement | [EN](spec/en/chains/tbc.md) / [ZH](spec/zh-CN/chains/tbc.md) |
| **Dash** | `dash:mainnet` | Native UTXO: P2PKH sender, P2PKH/P2SH recipient | — | No same-input replacement | [EN](spec/en/chains/dash.md) / [ZH](spec/zh-CN/chains/dash.md) |
| **NERVE** | `nerve:mainnet` | Native NVT `(9,1)` & NERVE chain assets (`nerve-transaction`), 0 fee | — | Binary body + double-SHA256 DER | [EN](spec/en/chains/nerve.md) / [ZH](spec/zh-CN/chains/nerve.md) |
| **Solana / Sui / Aptos** | `sol:mainnet`, `sui:mainnet`, `aptos:mainnet` | — | `solana-message`, `sui-personal-message`, `aptos-sign-message` | Ed25519 offline message signing | [EN](spec/en/chains/ed25519-messages.md) / [ZH](spec/zh-CN/chains/ed25519-messages.md) |

---

## Repository Layout

```text
nabox-offlinesigner/
├── spec/
│   ├── en/                    # Normative English specification (RFC 2119)
│   ├── zh-CN/                 # Synchronized Chinese specification
│   └── schemas/               # Formal JSON Schemas (Draft 2020-12)
├── vectors/                   # Deterministic cross-language conformance test vectors
└── packages/
    └── dart/                  # Pure-Dart Reference SDK (`nabox_offline_signer`, zero Flutter)
```

---

## Quick Start (Dart SDK)

The pure-Dart reference SDK lives in [`packages/dart/`](packages/dart/README.md). It has **zero Flutter dependencies** and offers two library entrypoints:

- `package:nabox_offline_signer/offline.dart` — strictly air-gapped, zero-HTTP surface (packet codec, UR framing, review, signing, verification, ABI/Safe/PSBT decoders, and high-level `OfflineSignerApp` / `SignerAddresses` facades).
- `package:nabox_offline_signer/nabox_offline_signer.dart` — full SDK including online transaction preparation, preflight checks, broadcasting, and finality tracking.

### Build a Simple Offline Signer App in Minutes

Use `OfflineSignerApp` and `SignerAddresses` from `package:nabox_offline_signer/offline.dart` to wire a QR scanner + review screen + animated QR display with no chain-specific boilerplate:

```dart
import 'package:nabox_offline_signer/offline.dart';

final app = OfflineSignerApp();

// 1. Feed scanned QR frames (or load `.nbsign` bytes via app.importFileBytes)
final progress = app.scanQrFrame(scannedQrText);
if (progress.isComplete) {
  final request = progress.packet!;

  // 2. Match the request against keys stored in your local vault
  final keyHex = SignerAddresses.findMatchingAccount(
    request,
    localPrivateKeysHex,
    privateKeyOf: (key) => key,
  );
  if (keyHex == null) {
    throw StateError('No local key matches ${request.sender}');
  }

  // 3. Independently decode and verify raw transaction/message bytes for UI review
  final summary = app.inspect(request);
  // Render summary.fields, summary.warnings, summary.requiresBlindSigning

  // 4. After explicit user approval, sign, self-verify, and export QR + .nbsign
  final signed = app.signAndExport(
    packet: request,
    privateKeyHex: keyHex,
    allowBlindSigning: summary.requiresBlindSigning, // only after explicit opt-in
  );
  // Display signed.qrFrames in a QR widget or save signed.cborBytes (signed.suggestedFilename)
  app.resetScanner();
}
```

- Minimal 3-screen Flutter App blueprint: [`packages/dart/example/FLUTTER_SIGNER_APP_GUIDE.md`](packages/dart/example/FLUTTER_SIGNER_APP_GUIDE.md)
- Runnable CLI offline signer demo: [`packages/dart/example/simple_offline_signer_cli.dart`](packages/dart/example/simple_offline_signer_cli.dart) (`dart run example/simple_offline_signer_cli.dart --demo`)
- Low-level engine example: [`packages/dart/example/offline_signing_example.dart`](packages/dart/example/offline_signing_example.dart)

Run analysis and tests locally:

```bash
cd packages/dart
dart pub get
dart analyze
dart test
```

---

## Specification & Conformance

- English Normative Specification: [`spec/en/README.md`](spec/en/README.md)
- Chinese Specification: [`spec/zh-CN/README.md`](spec/zh-CN/README.md)
- Conformance Requirements: [`spec/en/conformance.md`](spec/en/conformance.md)
- Formal JSON Schemas: [`spec/schemas/`](spec/schemas/)
- Cross-Language Test Vectors: [`vectors/README.md`](vectors/README.md)

## Security & License

- Threat model & responsible disclosure: [`SECURITY.md`](SECURITY.md)
- Contributions & new language SDKs: [`CONTRIBUTING.md`](CONTRIBUTING.md)
- Licensed under the [Apache License 2.0](LICENSE).
