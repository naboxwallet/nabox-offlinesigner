# nabox_offline_signer

Pure-Dart reference SDK for the **Nabox Offline Signing Protocol (NOSP-1)**, with **zero Flutter dependencies**.

Works seamlessly in Flutter mobile/desktop apps, Dart CLI tools, backend coordinators, and air-gapped signing companions.

## Two Entrypoints

| Import | Network I/O | Use Case |
| --- | --- | --- |
| `package:nabox_offline_signer/offline.dart` | **None (strictly zero HTTP)** | Air-gapped signers, cold wallets, hardware companions, pure codec/review/sign/verify tools |
| `package:nabox_offline_signer/nabox_offline_signer.dart` | Includes `package:http` RPC/REST | Watch-only online coordinators (prepare, preflight, broadcast, finality tracking) and full wallets |

## Features

- **Envelope & Transport:** Version 1 signing packet (`WalletSigningPacket` / `SigningPacket`), canonical UTF-8 JSON (`canonicalSigningJson`), RFC 8949 deterministic CBOR (`SigningPacketCodec`), `.nbsign` raw bytes, single-part & multi-part `ur:nabox-signing` Bytewords minimal QR framing (`UrCodec`, `SigningPacketCollector`), and QR handoff budget estimator (`SigningHandoffBudget`).
- **EVM (`eip155:<chainId>`):** Legacy (EIP-155) & Type-2 (EIP-1559) signing & verification, ERC-20/721/1155, strict Solidity ABI decoder (`WalletAbi`), offline contract call verifier & blind-signing policy (`WalletContractCall`), offline SafeTx verifier (`WalletSafeTx`), EIP-191 (`eip191`, `eip191-hex`), EIP-712 (`eip712`), and same-nonce replacement.
- **TRON (`tron:<genesisHash>`):** Protobuf re-encoding verification, `TransferContract` & `TriggerSmartContract`, DApp deadline extension & signed return helper (`walletTronDappSignedTransaction`), `tron-v2`, `tron-v2-hex`, and `tron-v1-hex`.
- **UTXO (`utxo-transaction-v1`):** BTC (P2PKH, P2SH-P2WPKH, P2WPKH, P2TR), LTC, DOGE, BCH, FCH (Schnorr), TBC (v10 header txid), and DASH; full BIP-125 RBF & conflict-only replacement with exact virtual-size bounds; Bitcoin PSBT offline review & signing (`WalletBtcPsbt`); BIP-137, BIP-322 simple, and chain message signing.
- **NERVE (`nerve:mainnet`):** Binary transfer serialization, double-SHA256 low-S DER signing/verification, native NVT & custom chain assets.
- **Ed25519 / Aptos Messages:** `solana-message`, `sui-personal-message`, and `aptos-sign-message`.
- **Status Reports:** `createStatusReport` & `extractSignedPacketFromStatusReport` (`nabox-status-v1`).

## Building a Simple Offline Signer App

The zero-network `offline.dart` library ships high-level primitives built specifically for rapid cold-wallet / offline signer App development:

- **`OfflineSignerApp`**: single stateful facade handling animated QR scanning (`scanQrFrame`), `.nbsign` file decoding (`importFileBytes`), UI-ready offline review (`inspect` returning `OfflineReviewSummary` with flat `fields`, structured `warnings`, `requiresBlindSigning`, and QR/file `estimatedResultBudget`), key matching (`canSign`), and one-call sign + self-verify + QR/file export (`signAndExport`).
- **`SignerAddresses`**: pure-Dart canonical address derivation and `findMatchingAccount` across all 13 NOSP-1 chains (EVM, TRON, BTC P2PKH/P2SH-P2WPKH/P2WPKH/P2TR, LTC, DOGE, BCH, FCH, TBC, DASH, NERVE, Solana, Sui, Aptos).

### Examples & Guides

- Minimal end-to-end example: [`example/offline_signing_example.dart`](example/offline_signing_example.dart)
- Runnable multi-chain CLI signer: [`example/simple_offline_signer_cli.dart`](example/simple_offline_signer_cli.dart) (`dart run example/simple_offline_signer_cli.dart --demo`)
- Flutter 3-screen Air-Gapped Signer App quickstart: [`example/FLUTTER_SIGNER_APP_GUIDE.md`](example/FLUTTER_SIGNER_APP_GUIDE.md)
- Full NOSP-1 Specification: [`../../spec/en/README.md`](../../spec/en/README.md) / [`../../spec/zh-CN/README.md`](../../spec/zh-CN/README.md)

## Testing

```bash
dart pub get
dart analyze
dart test
dart run tool/generate_vectors.dart --check
```
