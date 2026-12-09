# Nabox Offline Signing Protocol Specification (NOSP-1)

- **Version:** `1` (`NOSP-1`)
- **Status:** Final Standard (v1.0.0)
- **Languages:** [English (Normative)](README.md) | [简体中文](../zh-CN/README.md)
- **JSON Schemas:** [`../schemas/`](../schemas/)
- **Conformance Vectors:** [`../../vectors/`](../../vectors/)

## 1. Abstract

The **Nabox Offline Signing Protocol (NOSP-1)** specifies the wire format, cryptographic binding, air-gap transport (`.nbsign` files and `ur:nabox-signing` QR frames), independent verification rules, and transaction lifecycle between an online **Watch-Only Coordinator** and an air-gapped **Offline Signer**.

An online coordinator prepares an unsigned request from public addresses and locally configured trusted chain data. The offline signer independently parses and validates raw transaction/message bytes, obtains explicit user approval, signs locally, and self-verifies the output. The online coordinator then imports the signed result, verifies every field against the original request and chain state, and broadcasts the transaction or returns the signed artifact to the originating DApp.

## 2. Normative Conventions

The key words **"MUST"**, **"MUST NOT"**, **"REQUIRED"**, **"SHALL"**, **"SHALL NOT"**, **"SHOULD"**, **"SHOULD NOT"**, **"RECOMMENDED"**, **"MAY"**, and **"OPTIONAL"** in this specification are to be interpreted as described in [RFC 2119](https://www.rfc-editor.org/rfc/rfc2119) and [RFC 8174](https://www.rfc-editor.org/rfc/rfc8174).

Both communicating peers MUST support the target network profile and signing `scheme`. Optional capabilities—such as transaction batches, BTC PSBT signing, message signing, and same-input or same-nonce transaction replacement—MAY only be enabled when both peers support the corresponding profile.

## 3. Specification Structure

### Core Specifications

| Document | Scope |
| --- | --- |
| [Common Protocol](common.md) | Roles, threat model, v1 packet envelope, canonical JSON, deterministic CBOR, UR QR & `.nbsign` handoff, hard limits, processing stages, status reports, and lifecycle/recovery rules. |
| [UTXO Native Transaction Format](utxo.md) | Shared `utxo-transaction-v1` wire format, coin selection, conservative virtual size, fee bounds, BIP-125 full RBF & conflict-only replacement, outpoint reservation, and compact ECDSA message signing. |
| [Conformance & Interoperability](conformance.md) | Mandatory verification checklist, negative-input requirements, and cross-language test vector instructions. |

### Chain Profiles

| Chain Profile | `family` | `networkId` | Transaction Schemes | Message / Special Schemes |
| --- | --- | --- | --- | --- |
| [EVM Chains](chains/evm.md) | `evm` | `eip155:<chainId>` | `evm-transaction` (Legacy, Type-2, ERC-20/721/1155, contracts, Safe `execTransaction`) | `eip191`, `eip191-hex`, `eip712` (incl. SafeTx) |
| [TRON](chains/tron.md) | `tron` | `tron:<64-hex-genesis>` | `tron-transaction` (`TransferContract`, `TriggerSmartContract`) | `tron-v2`, `tron-v2-hex`, `tron-v1-hex` |
| [Bitcoin](chains/btc.md) | `btc` | `btc:mainnet` | `utxo-transaction-v1` (P2PKH, P2SH-P2WPKH, P2WPKH, P2TR) | `btc-bip137`, `btc-bip322-simple`, `btc-psbt` |
| [Litecoin](chains/ltc.md) | `ltc` | `ltc:mainnet` | `utxo-transaction-v1` (P2PKH, P2SH-P2WPKH, P2WPKH) | `ltc-message` |
| [Dogecoin](chains/doge.md) | `doge` | `doge:mainnet` | `utxo-transaction-v1` (P2PKH `0x1e`) | `doge-message` |
| [Bitcoin Cash](chains/bch.md) | `bch` | `bch:mainnet` | `utxo-transaction-v1` (P2PKH CashAddr/Legacy, ForkID `0x41`) | `bch-message` |
| [FreeCash](chains/fch.md) | `fch` | `fch:mainnet` | `utxo-transaction-v1` (P2PKH `0x23`, ForkID `0x41`, Schnorr) | `fch-message` |
| [TuringBitChain](chains/tbc.md) | `tbc` | `tbc:mainnet` | `utxo-transaction-v1` (P2PKH, v10 txid, ForkID `0x41`) | `tbc-message` |
| [Dash](chains/dash.md) | `dash` | `dash:mainnet` | `utxo-transaction-v1` (P2PKH sender; P2PKH/P2SH recipient) | — |
| [NERVE](chains/nerve.md) | `nerve` | `nerve:mainnet` | `nerve-transaction` (NVT & NERVE chain assets, 0 fee) | — |
| [Solana, Sui & Aptos Messages](chains/ed25519-messages.md) | `sol`, `sui`, `aptos` | `sol:mainnet`, `sui:mainnet`, `aptos:mainnet` | — | `solana-message`, `sui-personal-message`, `aptos-sign-message` |

Seven UTXO chains (BTC, LTC, DOGE, BCH, FCH, TBC, DASH) share the [UTXO Native Transaction Format](utxo.md). Standard EVM chains share [EVM Chains](chains/evm.md) and are distinguished solely by `eip155:<chainId>`.

## 4. Versioning & Extension Policy

1. Envelope `version` is fixed at integer `1` for NOSP-1. Decoders MUST reject any envelope whose `version` is not `1`.
2. Adding a new chain profile or signing scheme within v1 MUST use a distinct `scheme` identifier and MUST NOT alter the canonical JSON, deterministic CBOR, or digest rules of existing packets.
3. Unknown top-level fields, unknown `network` fields, and unknown scheme-specific fields (where closed sets are defined) MUST be rejected (**fail-closed**).
