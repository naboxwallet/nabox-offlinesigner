# Security Policy

## Protocol Threat Model

The Nabox Offline Signing Protocol (NOSP-1) is designed around a **fail-closed, mutually-untrusted air-gap boundary**:

- **Untrusted transport & coordinator hints:** The offline signer MUST NOT trust display labels, symbols, amounts, fees, or UTXO values supplied by the online coordinator. Every reviewed amount, recipient, fee, contract action, and UTXO input value MUST be independently re-derived from raw transaction bytes (`previousRaw`, `rawDataHex`, `unsignedHex`, RLP/ABI calldata, or PSBT prevouts).
- **Zero network routing in packets:** Wire packets MUST NOT carry RPC URLs, API credentials, or node routing hints. Online verification and broadcast MUST strictly use locally configured, trusted endpoints whose chain identity (`eth_chainId`, TRON genesis block hash, UTXO genesis hash / chain flag, NERVE chain ID `9`) is actively verified.
- **No secrets on the wire:** Private keys, mnemonics, seeds, passwords, and node tokens MUST NEVER enter any packet, QR frame, or `.nbsign` file.
- **Digest is integrity, not provenance:** The packet `digest` / `id` detects transport corruption and binds request/result correlation (`requestId`); it NEVER authenticates authorization. Authorization is enforced via cryptographic signature verification, original request matching, and local session/account state.
- **Canonical encoding & strict bounds:** Non-canonical CBOR, trailing bytes, duplicate keys, prototype-pollution keys (`__proto__`, `constructor`, `prototype`), unsafe floats/integers (`|n| > 2^53 - 1`), and oversized payloads (> 256 KiB, depth > 20) MUST be rejected before processing.
- **Zero-network offline SDK surface:** In `packages/dart`, importing `package:nabox_offline_signer/offline.dart` exposes only synchronous, zero-network codec, review, signing, and verification APIs.

## Supported Versions

| Component | Version | Supported |
| --- | --- | --- |
| Protocol Specification (NOSP-1) | `v1` | Yes |
| Dart Reference SDK (`nabox_offline_signer`) | `1.x` | Yes |

## Reporting a Vulnerability

If you discover a security vulnerability in the protocol specification or any SDK implementation, **please do not open a public GitHub issue**.

Instead, report it privately to the Nabox security team:

- Email: `support@nabox.io`
- Please include: affected component/file, reproduction steps or failing test vector, and potential impact.

We aim to acknowledge reports within 48 hours and provide an initial remediation assessment within 5 business days.
