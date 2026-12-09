# NERVE Mainnet Profile (NOSP-1)

- **Network Identity:** `chain = "NERVE"`, `family = "nerve"`, `networkId = "nerve:mainnet"`, `nativeSymbol = "NVT"`, `decimals = 8`.
- **Chain ID:** Fixed `9`. Native NVT asset tuple is `(assetChainId = 9, assetId = 1)` with 8 decimals. Other NERVE on-chain assets are identified by `(assetChainId, assetId)` (`uint16`, `1..65535`) and formatted using local trusted asset configuration.
- **Scope:** Covers standard single-input, single-output NERVE mainnet asset transfers (`chainId = 9`, `type = 2`, fee = `0`). Other chains and legacy formats MUST NOT be signed under this profile.
- **Schema:** [`nerve-transaction.schema.json`](../../schemas/nerve-transaction.schema.json).

---

## 1. Address Format

A NERVE mainnet address is `"NERVEe" + Base58(payload (23 bytes) || xorChecksum (1 byte))`, where:
- `payload[0..1]` = chain ID `9` as `uint16` little-endian (`0x09 0x00`).
- `payload[2]` = address type: `0x01` (ordinary account, REQUIRED for `sender`) or `0x03` (multisig address, ALLOWED for `to` recipient only).
- `payload[3..22]` = 20-byte address hash (`RIPEMD160(SHA256(compressedPubKey))` for type `1`).
- `xorChecksum` = XOR fold of all 23 payload bytes (`payload[0] ^ payload[1] ^ ... ^ payload[22]`).
- Re-encoding `payload` MUST match the input address string verbatim.

---

## 2. Wire Format (`scheme = "nerve-transaction"`)

Each packet carries **exactly one** transaction (`transactions.length == 1`, `transactionCount == 1`).
- **Request transaction object** (closed key set): `{"unsignedHex": "<lowercase hex>"}` (`<= 4096` raw bytes).
- **Result transaction object** (closed key set): `{"unsignedHex": ..., "rawSigned": "<lowercase hex, <= 8192 raw bytes>", "transactionHash": "<64-char lowercase hex>"}`.

### Unsigned Binary Body (`unsignedHex`)
Serialized using little-endian integers and canonical Bitcoin-style CompactSize varints (rejecting non-canonical varints and `0xff`):
1. `type`: `uint16` LE = `2` (transfer).
2. `time`: `uint32` LE (UTC Unix seconds).
3. `remark`: `varBytes` of valid UTF-8 text (`0..200` bytes).
4. `txData`: `varBytes` = empty (`0x00`).
5. `coinData`: `varBytes` containing:
   - `fromCount`: varint = `1`
   - `fromAddress`: `varBytes` (23 bytes, type `1`, MUST match `sender`)
   - `fromAssetChainId`: `uint16` LE (`>= 1`)
   - `fromAssetId`: `uint16` LE (`>= 1`)
   - `fromAmount`: 32-byte little-endian unsigned integer (`> 0`)
   - `nonce`: `varBytes` (exactly 8 bytes; fetched via `getAccountBalance([9, assetChainId, assetId, sender])` and left-padded with zeros to 8 bytes)
   - `locked`: 1 byte = `0x00`
   - `toCount`: varint = `1`
   - `toAddress`: `varBytes` (23 bytes, type `1` or `3`)
   - `toAssetChainId`: `uint16` LE (MUST equal `fromAssetChainId`)
   - `toAssetId`: `uint16` LE (MUST equal `fromAssetId`)
   - `toAmount`: 32-byte little-endian unsigned integer (MUST equal `fromAmount`, i.e., **zero fee**)
   - `lockTime`: `int64` LE = `0` (8 zero bytes)

Offline parsers MUST reject any trailing bytes, multiple inputs/outputs, non-empty `txData`, mismatched asset IDs or amounts, or non-zero lock flags/lock times.

---

## 3. Signing, Verification, and Broadcast

1. **Hash & Signature:**
   - `transactionHash = doubleSHA256(unsignedBytes)` (32 bytes, lowercase hex).
   - Sign `transactionHash` with secp256k1 ECDSA producing strict canonical **low-S DER** (`s <= n/2`).
   - Build signature structure: `sigStruct = varBytes(33-byte compressedPubKey) || varBytes(derSignature)`.
   - `rawSigned = unsignedBytes || varBytes(sigStruct)`.
2. **Verification (Both Peers):**
   - Confirm `rawSigned` starts with exact `unsignedBytes` and parse the trailing `varBytes(sigStruct)` with no trailing bytes.
   - Verify `publicKey.length == 33`, derive NERVE address from `publicKey`, and assert `derivedAddress == sender`.
   - Verify strict canonical low-S DER signature over `doubleSHA256(unsignedBytes)` against `publicKey`.
   - Assert `transactionHash == hex(doubleSHA256(unsignedBytes))`.
3. **Online Preflight, Broadcast, and Finality:**
   - Check node identity via `getBestBlockHeader([9])` (`height > 0`).
   - Query `getTx([9, transactionHash])` first; if unknown, re-check `getAccountBalance([9, assetChainId, assetId, sender])` to ensure asset `nonce` is unchanged and `balance >= amount`.
   - Broadcast via `broadcastTx([9, rawSigned])`; verify `result.value == true` and returned `hash` (if present) equals `transactionHash`.
   - Finality: Mark `succeeded` when `status == 1` and `blockHeight >= 0`; mark `finalized` when `bestHeight - blockHeight >= 20`.
