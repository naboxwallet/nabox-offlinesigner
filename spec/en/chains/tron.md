# TRON Mainnet Profile (NOSP-1)

- **Network Identity:** `chain = "TRON"`, `family = "tron"`, `networkId = "tron:00000000000000001ebf88508a03865c71d452e25f4d51194196a1d22b6653dc"` (TRON mainnet genesis block hash).
- **Native Asset:** `TRX`, `decimals = 6`, base unit `sun`.
- **Address Encoding:** Envelope `sender` uses TRON Base58Check (`T...`, 21-byte payload starting with `0x41` + 4-byte double-SHA256 checksum). Native protobuf/JSON contract fields MAY use 21-byte hex (`41...`); all comparisons MUST normalize to the 21-byte address payload.
- **Schema:** [`tron-transaction.schema.json`](../../schemas/tron-transaction.schema.json).

---

## 1. Assembly and Transaction Fields (`scheme = "tron-transaction"`)

1. **Node & Account Checks (Online Coordinator):**
   - Verify `/wallet/getblockbynum` (`num: 0`) `blockID` matches `networkId`.
   - Query `/wallet/getchainparameters` (`getTransactionFee`, `getEnergyFee`, `getCreateNewAccountFeeInSystemContract`).
   - Query `/wallet/getaccount` for `sender` and verify default **single-signature Owner permission** (`id == 0`, `threshold == 1`, single key matching `sender` with `weight >= 1`). Multisig or active permissions are rejected in v1.
2. **Supported Contracts (Single Contract per Transaction):**
   - `TransferContract` (type ID `1`, `type.googleapis.com/protocol.TransferContract`): native TRX transfer (`amount > 0`). If recipient account does not exist yet, query `accountActivationFee`.
   - `TriggerSmartContract` (type ID `31`, `type.googleapis.com/protocol.TriggerSmartContract`): TRC-20 `transfer(address,uint256)`, revocations, or supported smart-contract calls. `fee_limit` MUST be `> 0` and `<= 15,000,000,000` sun (15,000 TRX). TRC-10 attached values (`call_token_value`, `token_id`) MUST be zero/absent.
3. **Wire Fields per Transaction:**
   - `rawData`: map with closed keys `{ref_block_bytes, ref_block_hash, expiration, contract, timestamp, fee_limit?, data?, ref_block_num?}` where integers are serialized as base-10 strings.
     - `ref_block_bytes`: 2-byte hex (4 chars).
     - `ref_block_hash`: 8-byte hex (16 chars).
     - `expiration`, `timestamp`: UTC Unix milliseconds as decimal strings.
     - `data` (optional memo): hex bytes, `<= 256` raw bytes.
     - `contract`: single-element array with `Permission_id` / `permission_id` absent or `"0"`.
   - `rawDataHex`: lowercase hex (no `0x`) of exact TRON protobuf serialization of `rawData`.
   - `bandwidthPrice`: sun per byte as decimal string (`> 0`).
   - `accountActivationFee`: sun as decimal string (`>= 0`).
4. **Air-Gap Expiration Policy:**
   - Node-built TRON transactions default to ~60s expiration, which is too short for air-gap handoff.
   - For wallet-built transactions, coordinators SHOULD set `expiration = timestamp + 15 minutes` and recompute `rawDataHex` before display/handoff.
   - For DApp-built transactions (`tron_signTransaction`) with `< 10 minutes` remaining, coordinators MAY extend `expiration = max(now, timestamp) + 15 minutes`, re-serialize `rawDataHex`, disclose both old and new expiration (noting that `txID` changes), and require fresh user confirmation.

---

## 2. Independent Offline Verification, Signing, and Result Verification

1. **Protobuf Re-encoding Check:** Re-encode `rawData` to TRON protobuf bytes locally and assert **byte-exact equality** with `rawDataHex`. Reject unknown keys, non-zero `Permission_id`, unsupported contracts, or TRC-10 value fields.
2. **Timestamp & Expiration Bounds:**
   - `expiration > timestamp`
   - `expiration - timestamp <= 24 hours` (`86,400,000` ms)
   - `timestamp <= now + 5 minutes` (`300,000` ms clock-skew ceiling)
   - Before signing (`requireFresh = true`), `expiration > now`.
3. **Fee Ceiling Calculation:**
   ```text
   maximumFee = fee_limit + (rawDataBytes.length + 70) * bandwidthPrice + accountActivationFee
   ```
   Decode contract calldata (using the same strict ABI / blind-signing rules as EVM, rendering addresses in TRON Base58Check).
4. **Signing & Result:**
   - Compute `txID = SHA-256(rawDataHex bytes)` (32 bytes, lowercase hex without `0x`).
   - Sign `txID` using secp256k1 ECDSA (low-S).
   - Format transaction signature as 65-byte lowercase hex (no `0x`): `r (32) || s (32) || recoveryId (1 byte: 00 or 01)`.
   - `transactionResult` preserves all request fields and adds `transactionHash = txID` and `signature = [<130-char-hex>]`.
5. **Result Verification:** Re-verify `rawData` ↔ `rawDataHex`, recompute `SHA-256(rawDataHex)`, verify `transactionHash`, recover signer address from `signature[0]`, and confirm `recovered == sender`.

---

## 3. Preflight, Broadcast, and DApp Return

- **Preflight:** Re-verify genesis hash, owner permission, chain `expiration` against chain time, `bandwidthPrice` and `accountActivationFee` increases, TAPOS reference block (`ref_block_bytes` / `ref_block_hash` against `getblockbynum`), `triggerconstantcontract` simulation (for smart contracts), and TRX balance `>= sum(amount + call_value + maximumFee)`.
- **Broadcast:** Submit exact `{raw_data (with int64 numeric fields), raw_data_hex, txID, signature, visible: false}` to `/wallet/broadcasttransaction`, verify `result == true` and returned `txID == expected`.
- **Finality:** Check `/wallet/gettransactioninfobyid`, verify `txID` inclusion in `getblockbynum(blockNumber)`, and check `/walletsolidity/gettransactioninfobyid` + `/walletsolidity/getblockbynum` for `finalized`.
- **DApp `tron_signTransaction` Return:** Return the DApp's transaction object updated with the verified signed `raw_data.expiration`, `raw_data_hex`, `txID`, and `signature`.

---

## 4. Message Signing (`kind = "messageResult"`)

TRON message signatures return `0x` + 65-byte `r || s || v` with `v ∈ {27, 28}` (matching TronWeb `signMessageV2` / `trx.sign`), plus `messageDigest` (`0x`-prefixed hex).

| `scheme` | Input Format (`payload.text`) | Digest Formula |
| --- | --- | --- |
| `tron-v2` | UTF-8 text (`<= 64 KiB`) | `Keccak256(0x19 || UTF8("TRON Signed Message:\n" + byteLen) || utf8Bytes)` |
| `tron-v2-hex` | `0x`-prefixed hex bytes (`<= 64 KiB`) | `Keccak256(0x19 || UTF8("TRON Signed Message:\n" + byteLen) || rawBytes)` |
| `tron-v1-hex` | Non-empty `0x`-prefixed hex bytes (`<= 64 KiB`, DApp compat only) | `Keccak256(0x19 || UTF8("TRON Signed Message:\n32") || rawBytes)` |

Because TRON messages use `Keccak256` with the `\x19TRON Signed Message:\n` prefix while TRON transactions sign `SHA-256(raw_data)`, message signing is cryptographically domain-separated from transaction signing.
