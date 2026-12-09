# TuringBitChain Mainnet Profile (NOSP-1)

- **Network Identity:** `chain = "TBC"`, `family = "tbc"`, `networkId = "tbc:mainnet"`, `nativeSymbol = "TBC"`, `decimals = 6`.
- **Supported Address Types:** Mainnet `P2PKH` only. Watch-only offline transfers under `utxo-transaction-v1` cover native TBC only; TBC FT/NFT transfers require dedicated asset-aware signing flows.

## Parameters & Rules

| Parameter | Value |
| --- | --- |
| Transaction scheme | `utxo-transaction-v1` (see [UTXO Format](../utxo.md)) |
| Transaction version | `10` (`0a000000` LE) |
| Lock time | `0` |
| Input sequence | `0xffffffff` (`replaceable = false`) |
| Dust threshold | `42` base units |
| Sighash | `SIGHASH_ALL \| SIGHASH_FORKID` (`0x41` / decimal `"65"`) |
| Signing algorithm | ForkID digest committing prevout `amount` and P2PKH script + secp256k1 ECDSA (strict canonical low-S DER + `0x41` + compressed pubkey in `scriptSig`) |
| Data source | TBC REST API (`utxo/address/<addr>`, `txraw/txid/<txid>`, `history/address/<addr>/start/<s>/end/<e>`, `broadcasttx`) |
| Replacement mode | `unsupported` (out of scope) |
| Archival confirmation depth | `6` confirmations with block height evidence. If a TBC endpoint reports confirmations without block height, the task MAY display as confirmed while retaining outpoint reservations until height evidence is available. |
| Message scheme (optional) | `tbc-message` — UTF-8 message with Bitcoin prefix (`0x18 || "Bitcoin Signed Message:\n"`), BIP-137 compact ECDSA signature encoded as **Base64** |

## TBC Transaction ID (`txid`) Calculation

Both `previousRaw` inputs and signed `rawSigned` outputs compute `txid` based on transaction `version`:

- **`version >= 10` (TBC v10 Header Commitment):**
  Compute `txid = reverseBytes(doubleSHA256(txHeader))` as 64-char lowercase hex, where `txHeader` is the concatenation of:
  1. `version` (`uint32` LE, 4 bytes)
  2. `lockTime` (`uint32` LE, 4 bytes)
  3. `inputCount` (`int32` LE, 4 bytes)
  4. `outputCount` (`int32` LE, 4 bytes)
  5. `SHA256(concat_over_inputs(wireOrderPrevTxid (32) || vout (u32 LE) || sequence (u32 LE)))` (32 bytes)
  6. `SHA256(concat_over_inputs(SHA256(scriptSigBytes)))` (32 bytes)
  7. `SHA256(concat_over_outputs(amount (u64 LE) || SHA256(scriptPubKeyBytes)))` (32 bytes)
- **`version < 10` (Legacy):**
  `txid = reverseBytes(doubleSHA256(fullRawTxBytes))` as 64-char lowercase hex.
