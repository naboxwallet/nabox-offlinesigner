# Bitcoin Cash Mainnet Profile (NOSP-1)

- **Network Identity:** `chain = "BCH"`, `family = "bch"`, `networkId = "bch:mainnet"`, `nativeSymbol = "BCH"`, `decimals = 8` (base unit: satoshi).
- **Supported Address Types:** Mainnet `P2PKH` only. Importers accept `bitcoincash:` CashAddr (with or without prefix; mixed case MUST be rejected) or legacy mainnet `1...` P2PKH. Address equality is checked by locking script (`scriptPubKey`); canonical wire form uses CashAddr.

## Parameters & Rules

| Parameter | Value |
| --- | --- |
| Transaction scheme | `utxo-transaction-v1` (see [UTXO Format](../utxo.md)) |
| Transaction version | `2` |
| Lock time | `0` |
| Input sequence | `0xffffffff` (`replaceable = false`) |
| Dust threshold | `546` satoshis |
| Maximum amount | `2,100,000,000,000,000` satoshis (21M BCH) |
| Sighash | `SIGHASH_ALL \| SIGHASH_FORKID` (`0x41` / decimal `"65"`) |
| Signing algorithm | BIP-143-style BCH ForkID digest committing real prevout `amount` and P2PKH `scriptCode`, secp256k1 ECDSA (strict canonical low-S DER + `0x41` + compressed pubkey in `scriptSig`) |
| txid | `reverseBytes(doubleSHA256(serialized transaction))` |
| Asset exclusion | Outputs carrying CashTokens (`0xef` token prefix or protected metadata) MUST be rejected during both assembly and offline review |
| Data source & preflight | Mainnet BCH REST v2 (`getTxOut(..., include_mempool=true)` per input before broadcast verifying script, exact amount, confirmation, coinbase maturity, and absence of CashTokens) or configured BCH JSON-RPC (`getblockchaininfo.chain == "main"`) |
| Replacement mode | `unsupported` (out of scope; BCH nodes follow first-seen + double-spend proofs) |
| Archival confirmation depth | `6` confirmations with canonical block header evidence |
| Message scheme (optional) | `bch-message` — UTF-8 message with Bitcoin prefix (`0x18 || "Bitcoin Signed Message:\n"`), BIP-137 compact ECDSA signature encoded as **Base64** |
