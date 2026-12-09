# NOSP-1 Conformance & Interoperability Requirements

Any implementation (wallet app, air-gapped mobile signer, hardware firmware, or multi-language SDK) claiming conformance with **NOSP-1** MUST satisfy every applicable requirement below and pass the cross-language test vectors in [`../../vectors/`](../../vectors/).

## 1. Mandatory Conformance Matrix

| Area | Conformance Criteria |
| --- | --- |
| **Envelope & Transport** | A packet encoded to `.nbsign` CBOR, single-part `ur:nabox-signing`, and multi-part `ur:nabox-signing/<seq>-<total>` MUST decode to identical fields, `requestId`, and `digest`. Collectors MUST handle out-of-order and duplicate identical frames, and MUST reject corrupted Bytewords CRC-32, mixed totals, mixed message checksums, conflicting duplicate frames, and oversized payloads (> 256 KiB or > 1024 frames). |
| **Canonicalization & Bounds** | Encoders MUST emit deterministic CBOR (definite-length, shortest integers/lengths, bytewise length-first key order) and canonical JSON (UTF-16 key order). Decoders MUST reject non-canonical CBOR, trailing bytes, duplicate keys, non-string keys, floats, unsafe integers (`\|n\| > 2^53 - 1`), depth > 20, map > 128 entries, array > 4096 items, non-canonical `createdAt` (e.g., leading zeros or ISO-8601), injected `network.rpcUrl`, and prototype-pollution keys (`__proto__`, `constructor`, `prototype`). |
| **Transaction Binding** | Offline signers MUST independently re-derive recipient, amount, change, fee/cap, and contract action from raw bytes (`previousRaw`, `rawDataHex`, `unsignedHex`, RLP/ABI calldata, or PSBT prevouts) and reject any mismatch. Online verifiers MUST confirm returned `kind`, `requestId`, `createdAt`, `scheme`, `networkId`, `sender`, and unsigned fields match the original request before broadcasting or delivering results. |
| **Cryptographic Strictness** | Reject high-S signatures (enforce low-S `s <= n / 2`), non-canonical DER encodings, unprotected pre-EIP-155 legacy EVM transactions (`v < 35`), unsupported sighash flags, wrong chain IDs, mismatched public keys, and unverified contract calls without explicit blind-signing consent. |
| **On-Chain Execution & Recovery** | Online coordinators MUST verify node chain identity (`eth_chainId`, TRON genesis block, UTXO chain/genesis, NERVE chain 9) via local trusted RPC only—never from wire data. Persist signed bytes and expected `transactionHash` before broadcast. On ambiguity, query the same `transactionHash` first. Never release an exposed/signed nonce or UTXO reservation without verifiable on-chain finality or confirmed foreign-spend evidence. |
| **Sign-Only & DApp Isolation** | `messageResult` packets MUST NEVER be broadcast as transactions. Signed messages, typed data, TRON signed transactions, and BTC PSBTs MUST be bound to the original request and delivered only to the originating caller in its expected return shape. |
| **Zero-Network Offline Boundary** | Offline review, signing, and signature verification APIs MUST be synchronous and MUST perform zero network I/O. |

## 2. Conformance Test Vectors

The [`../../vectors/`](../../vectors/) directory provides deterministic, language-neutral JSON test suites generated using public synthetic keys only:

| File | Coverage |
| --- | --- |
| `envelope_and_codec.json` | Canonical JSON strings, `requestId`, `digest`, deterministic CBOR hex, single-part & multi-part `ur:nabox-signing` frames, and key-ordering equivalence. |
| `invalid_packets.json` | Mandatory negative test cases: digest tampering, `network.rpcUrl` injection, non-canonical CBOR, trailing bytes, duplicate keys, prototype-pollution keys (`__proto__`, `constructor`, `prototype`), non-canonical `createdAt`, unsafe integers, oversized nesting, and corrupted UR frames. |
| `evm_vectors.json` | EVM legacy & EIP-1559 transaction requests/results, ERC-20/721/1155, SafeTx EIP-712 & `execTransaction`, ABI verification vs blind signing, `eip191`, `eip191-hex`, and `eip712`. |
| `tron_vectors.json` | TRON `TransferContract` and `TriggerSmartContract` requests/results, protobuf byte check, fee ceiling, and `tron-v2` / `tron-v2-hex` / `tron-v1-hex` message signing. |
| `utxo_vectors.json` | BTC (P2PKH, P2SH-P2WPKH, P2WPKH, P2TR), LTC, DOGE, BCH, FCH, TBC, DASH native transactions, BIP-125 replacement candidate & fee floor, BTC PSBT (`btc-psbt`), `btc-bip137`, `btc-bip322-simple`, and chain message signatures. |
| `nerve_vectors.json` | NERVE native NVT and custom asset transfer binary bodies, requests, DER signatures, and verified results. |
| `ed25519_message_vectors.json` | `solana-message`, `sui-personal-message`, and `aptos-sign-message` requests, digests, and verified results. |

## 3. Verifying an Implementation

1. Parse every valid vector's envelope JSON, recompute `requestId`, `digest`, canonical CBOR bytes, and UR frames; assert byte-for-byte equality.
2. Decode every vector's CBOR hex and UR frames back into packets and run offline review & signature verification; assert expected actions and `verify == true`.
3. Re-sign deterministic request vectors (where signature algorithms are deterministic, such as RFC 6979 ECDSA, Ed25519, or canonical preimages) and verify signature validity against the public address.
4. Feed every entry in `invalid_packets.json` into your decoder/validator; assert **every single case is rejected**.
