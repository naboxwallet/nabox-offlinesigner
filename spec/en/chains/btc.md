# Bitcoin Mainnet Profile (NOSP-1)

- **Network Identity:** `chain = "BTC"`, `family = "btc"`, `networkId = "btc:mainnet"`, `nativeSymbol = "BTC"`, `decimals = 8` (base unit: satoshi).
- **Supported Address & Script Types:** `P2PKH` (`1...`), `P2SH-P2WPKH` (`3...`), `P2WPKH` (`bc1q...`), and `P2TR` key-path (`bc1p...`). Mixed-case Bech32/Bech32m MUST be rejected. Script-to-address mapping MUST be independently recomputed from the address and key.
- **Genesis Block Hash (for replacement evidence):** `000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f`.

---

## 1. Native Coin Transfers (`scheme = "utxo-transaction-v1"`)

Follows the [UTXO Native Coin Transaction Format](../utxo.md) with Bitcoin mainnet parameters:

| Parameter | Value |
| --- | --- |
| Transaction version | `2` (`02000000` LE) |
| Lock time | `0` |
| New request sequence | `0xfffffffd` (`replaceable = true`, BIP-125 opt-in) |
| Legacy exposed request sequence | `0xffffffff` (`replaceable = false`, preserved verbatim) |
| Dust threshold | `546` satoshis |
| Maximum amount | `2,100,000,000,000,000` satoshis (21M BTC) |
| Required acknowledgement | `nativeOnlyAcknowledged = true` (MUST disclose Ordinals/inscriptions/runes are unverified) |
| Replacement mode | `full` (BIP-125, incremental relay rate `1` sat/vB; Esplora evidence or external configured Esplora URL) |
| Archival confirmation depth | `6` confirmations with canonical block evidence |

### Signing Rules by Script Type
- **P2PKH:** Legacy ECDSA with `SIGHASH_ALL` (`1`); `scriptSig = <DER || 0x01> <compressedPubKey>`; empty witness.
- **P2WPKH:** BIP-143 SegWit v0 ECDSA with `SIGHASH_ALL` (`1`); empty `scriptSig`; `witness = [<DER || 0x01>, <compressedPubKey>]`.
- **P2SH-P2WPKH:** BIP-143 SegWit v0 ECDSA with `SIGHASH_ALL` (`1`); `scriptSig = <push(0x0014 || hash160(pubKey))>`; `witness = [<DER || 0x01>, <compressedPubKey>]`.
- **P2TR (Key Path):** BIP-341 Taproot digest with `SIGHASH_DEFAULT` (`0`) and BIP-340 Schnorr signature using BIP-86 tweaked key; empty `scriptSig`; `witness = [<64-byte Schnorr signature>]`.
- **txid:** `reverseBytes(doubleSHA256(non-witness serialized transaction))` as 64-char lowercase hex.

---

## 2. DApp Message Signing (`kind = "messageResult"`)

| `scheme` | Supported Address Types | Algorithm & Return Encoding |
| --- | --- | --- |
| `btc-bip137` | P2PKH, P2SH-P2WPKH, P2WPKH (**rejects P2TR**) | Double-SHA256 of `\x18Bitcoin Signed Message:\n` + CompactSize(len) + UTF-8 bytes; 65-byte compact recoverable ECDSA signature encoded as **Base64**. |
| `btc-bip322-simple` | P2WPKH, P2TR | BIP-322 tagged hash constructing virtual `to_spend` and `to_sign` transactions; serialized witness stack encoded as **Base64**. |

Payload structure:
- Request: `{"text": "<exact UTF-8 message>"}` (`1..65536` UTF-8 bytes).
- Result: `{"text": ..., "signature": "<Base64>", "messageDigest": sha256(CanonicalJSON({"network": "btc:mainnet", "scheme": scheme, "text": text}))}`.

---

## 3. DApp PSBT Signing (`kind = "messageResult"`, `scheme = "btc-psbt"`)

Supports single (`signPsbt`) and batch (`signPsbts`) Bitcoin PSBT signing for DApp interactions without exposing private keys online.

1. **Request Payload (`payload.text`):** A UTF-8 JSON object string (closed keys `{"psbts", "options", "previous"}`, max `2 MiB` text, subject to overall `256 KiB` packet limit for `.nbsign` / QR):
   - `psbts`: non-empty ordered array (`1..20`) of lowercase hex PSBT strings.
   - `options`: array of same length as `psbts`, each containing `BtcPsbtSignOptions` (`autoFinalized`, `toSignInputs`, etc.). MUST NOT contain `reviewDigest` or `trustedPrevouts` (the offline signer derives its own trusted review).
   - `previous`: map `{ "<64-char-lowercase-txid>": "<lowercase raw previous tx hex>" }` containing **exactly** the unique previous transactions referenced by all inputs across all PSBTs in `psbts` (recommended ≤ 32 distinct prev txs for practical handoff).
2. **Independent Offline Verification:**
   - For every PSBT input, verify its previous transaction hash equals the referenced `txid`, read the true `satoshis` and `scriptPubKey` from `previous[txid].outputs[vout]`, and cross-check against PSBT `nonWitnessUtxo` / `witnessUtxo`.
   - Select wallet-owned inputs per `toSignInputs` (or all wallet-owned unsigned inputs by default). Refuse any PSBT in which zero inputs belong to `sender`.
   - Restrict sighash flags strictly to `SIGHASH_ALL` (non-Taproot) or `SIGHASH_DEFAULT` / `SIGHASH_ALL` (Taproot key path). Script-path spends and `disableTweakSigner` options MUST be rejected.
   - Verify `sum(inputs) >= sum(outputs)` (non-negative fee) and disclose PSBT order, owned vs foreign ("mixed") inputs, all outputs, change, fee, and asset risks.
3. **Result Payload (`payload.signature`):**
   - `payload.signature` is a JSON array string of lowercase hex signed PSBTs in exact request order (`["<signedPsbt0>", ...]`).
   - `payload.messageDigest = sha256(CanonicalJSON({"network": "btc:mainnet", "scheme": "btc-psbt", "text": text}))`.
   - Online coordinators verify every signed PSBT matches the exact unsigned transaction skeleton of its original request PSBT before returning either a single hex string (`signPsbt`) or ordered hex array (`signPsbts`) to the DApp.
   - Signed PSBTs are returned to the originating DApp only; wallet sends use `utxo-transaction-v1`.
