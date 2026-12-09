# NOSP-1 UTXO Native Coin Transaction Format

Bitcoin (`btc`), Litecoin (`ltc`), Dogecoin (`doge`), Bitcoin Cash (`bch`), FreeCash (`fch`), TuringBitChain (`tbc`), and Dash (`dash`) share this transaction wire format (`scheme = "utxo-transaction-v1"`). Per-chain network identity, address encodings, signature algorithms, txid rules, replacement policies, and archival confirmation depths are defined in each [Chain Profile](README.md#chain-profiles). Bitcoin DApp PSBT signing uses a separate scheme (`btc-psbt`) defined in [Bitcoin](chains/btc.md).

---

## 1. Assembly and Wire Structure

### 1.1 Input Discovery & Verification (Online Coordinator)
1. Validate and canonicalize `sender` and `to` addresses per chain rules.
2. Fetch candidate unspent outputs for `sender` from a locally configured HTTPS data source. Exclude:
   - spent or unconfirmed outputs (when confirmation status is reported),
   - coinbase outputs (or immature coinbase per chain rules),
   - outputs carrying protected/colored assets (inscriptions, runes, ordinals, CashTokens, FT/NFT markers),
   - outpoints reserved by active tasks or unsettled tombstones (`networkId|txid|vout`).
3. Sort available candidates deterministically by: `amountHint` descending (absent treated as `0`), then `txid` ascending (lexicographical lowercase hex), then `vout` ascending.
4. Fetch each selected input's complete `previousRaw` transaction bytes, independently compute its chain-specific `txid`, read `outputs[vout]`'s actual `amount` and `scriptPubKey`, verify no CashToken/protected prefix exists, and confirm `scriptPubKey` belongs to `sender`. Never trust candidate `amountHint` for transaction math.

### 1.2 Coin Selection, Outputs, and Conservative Sizing
- **Inputs:** `1..16` inputs per transaction. No duplicate outpoints within a transaction or across transactions in a batch.
- **Outputs:** `1..2` outputs per transaction:
  - `outputs[0]`: payment to `to` (`amount >= chainDust`).
  - `outputs[1]` (optional): change returned to `sender`'s exact `scriptPubKey` (`change >= chainDust`). Change strictly below `chainDust` MUST be folded into `fee`.
- **Conservative virtual size (`virtualSize`):**
  ```text
  virtualSize = 12 + (inputCount * perInputBytes) + (2 * 43)
              = 98 + inputCount * perInputBytes
  ```
  where `perInputBytes` is:
  - `p2pkh`: `149`
  - `p2sh-p2wpkh`: `92`
  - `p2wpkh`: `69`
  - `p2tr`: `58`
- **Fee & bounds:**
  - `feeRate` is a positive integer in `[1, 1_000_000]` base units per virtual byte.
  - `minimumFee = virtualSize * feeRate`.
  - Actual `fee = sum(inputs.amount) - sum(outputs.amount)` MUST satisfy:
    `minimumFee <= fee <= minimumFee + chainDust`.
  - Maximum `previousRaw` size per input: `96 KiB` (`98,304` bytes).
  - Amount bounds: positive integer `<= 2,100,000,000,000,000` (21M × 10⁸) for BTC/BCH, `<= 9,007,199,254,740,991` for other UTXO chains.
  - Send-all (`MAX`) is supported ONLY for single-transaction requests (`transactions.length == 1`).

### 1.3 Transaction Payload Schema (`scheme = "utxo-transaction-v1"`)
Formal schema: [`utxo-transaction.schema.json`](../schemas/utxo-transaction.schema.json). All hex fields MUST be lowercase without `0x` prefix. `payload` keys MUST be a subset of `{transactions, transactionCount, btcReplacementOf}` and `transactionCount` MUST equal `transactions.length`.

| Field | Wire Type | Normative Rule |
| --- | --- | --- |
| `inputs` | array (1..16) | Ordered list of `{txid, vout, amount, scriptPubKey, previousRaw}` (closed key set). |
| `outputs` | array (1..2) | Ordered list of `{amount, scriptPubKey}` (closed key set). Index `0` is payment; index `1` (if present) is change to `sender`. |
| `to` | string | Canonical recipient address. |
| `amount` | decimal string | Payment output amount in smallest base unit. |
| `fee` | decimal string | Exact fee (`sum(inputs) - sum(outputs)`). |
| `feeRate` | decimal string | Declared integer fee rate in `[1, 1000000]`. |
| `virtualSize` | decimal string | Conservative virtual size (`98 + inputs.length * perInputBytes`). |
| `lockTime` | string | MUST be `"0"`. |
| `replaceable` | boolean | `true` for newly created BTC/DOGE requests (nSequence `0xfffffffd`); `false` for LTC/BCH/FCH/TBC/DASH (`0xffffffff`). Legacy exposed BTC/DOGE requests with `replaceable = false` and `0xffffffff` remain verifiable. |
| `sighash` | decimal string | `"0"` for BTC P2TR (`SIGHASH_DEFAULT`), `"1"` for BTC/LTC/DOGE/DASH non-Taproot (`SIGHASH_ALL`), `"65"` (`0x41`) for BCH/FCH/TBC (`SIGHASH_ALL \| FORKID`). |
| `unsignedRaw` | lowercase hex | Canonical serialized unsigned transaction (empty scriptSigs, no witness) matching frozen `version`, `inputs` (outpoints + `sequence`), `outputs`, and `lockTime = 0`. |
| `assetProtection` | string | MUST be `"unverified"`. |
| `nativeOnlyAcknowledged` | boolean (optional; REQUIRED on BTC) | MUST be `true` on `btc:mainnet`, recording explicit user acknowledgement that Ordinals/inscriptions/runes are not verified. |
| `publicKeyHex` | string (optional) | 33-byte compressed secp256k1 public key (`^(02\|03)[0-9a-fA-F]{64}$`). When present, MUST derive to `sender`'s exact scriptPubKey. |
| `rawSigned` | lowercase hex | **Result only.** Canonical signed transaction bytes. MUST be absent in `transactionRequest`. |
| `transactionHash` | 64-char hex | **Result only.** Chain-specific txid recomputed from `rawSigned`. MUST be absent in `transactionRequest`. |

---

## 2. Independent Offline Verification, Signing, and Result Verification

1. **Offline Review & Re-derivation:**
   - Parse every input's `previousRaw` strictly (canonical serialization round-trip, `<= 96 KiB`), recompute its chain txid, verify `txid` and `vout` bounds, reject any CashToken output, confirm `output.scriptPubKey == senderScript`, and verify `wire.amount` and `wire.scriptPubKey` match the recovered output.
   - Verify no duplicate outpoints within the transaction or across the batch.
   - Verify `outputs[0]` matches `to` and `amount`, `outputs[1]` (if present) returns to `senderScript`, all output amounts `>= chainDust`, `fee == sum(inputs) - sum(outputs)`, and `minimumFee <= fee <= minimumFee + chainDust`.
   - Rebuild the unsigned transaction from the verified inputs, outputs, chain `version`, `sequence` (`0xfffffffd` if `replaceable`, else `0xffffffff`), and `lockTime = 0`; require byte-exact equality with `unsignedRaw`.
   - If `payload.btcReplacementOf` is present, verify it is a valid root `transactionRequest` (non-nested) on a replaceable chain with the exact same ordered inputs (`inputs` array identical) and a different `unsignedRaw`.
2. **Offline Signing:**
   - Confirm the private key derives `sender`'s exact `scriptPubKey`.
   - Sign every input using the chain's mandatory sighash and algorithm, populating ONLY the allowed `scriptSig` / `witness` stack.
   - Emit `transactionResult` keeping all original request fields and adding `rawSigned` and `transactionHash`.
   - Immediately self-verify the result.
3. **Result Verification (Both Peers):**
   - Strip all `scriptSig` and `witness` data from `rawSigned` and verify byte-exact equality with `unsignedRaw`.
   - Enforce canonical strict DER with **low-S** (`s <= n / 2`) for ECDSA chains, 64-byte BIP-340 Schnorr for BTC P2TR, and 64-byte Schnorr + `0x41` sighash byte for FCH.
   - Verify every input's signature against the chain sighash digest and `sender`'s public key / tweaked Taproot output key.
   - Recompute chain txid from `rawSigned` and require equality with `transactionHash` (and uniqueness within a batch).

---

## 3. Outpoint Reservation and Same-Input Replacement (RBF / Conflict-Only)

### 3.1 Outpoint Reservations
- Outpoints are reserved globally by key `networkId|txid|vout` (independent of address spelling or local wallet label).
- Both active tasks and unsettled tombstones (from deleted exposed/signed tasks) exclude their outpoints from new coin selection.
- Drafts never signed and never exposed MAY be deleted and released locally. Exposed or signed tasks MUST remain reserved until verifiable on-chain evidence proves either confirmation at archival depth or a confirmed foreign spend backed by hash-verified spender bytes.

### 3.2 Per-Chain Replacement Modes
The replacement mode is determined by chain policy AND the original transaction's actual `unsignedRaw` bytes:

| Chain | Original Sequence | Mode | Incremental Relay Rate | Evidence Source | Archival Depth |
| --- | --- | --- | --- | --- | --- |
| `btc` | Any (full RBF) | `full` | `1` sat/vB | Esplora-compatible endpoint (local or configured external evidence URL) | `6` |
| `doge` | `<= 0xfffffffd` (opt-in) | `full` | `10` koinu/B | `/v1/doge/main` UTXO REST | `60` |
| `doge` | `>= 0xfffffffe` (final) | `conflictOnly` | — | `/v1/doge/main` UTXO REST | `60` |
| `ltc` | Any | `conflictOnly` | — | `/v1/ltc/main` UTXO REST | `24` |
| `bch`, `fch`, `tbc`, `dash` | Any | `unsupported` | — | — | `6` (`dash`: `24`) |

### 3.3 Exact BIP-125 Fee Floor (`full` mode)
Because declared fee rates multiply a conservative two-output size, nodes compare actual fees and actual virtual sizes (`CFeeRate` in base units per kvB, truncated down). A replacement candidate MUST satisfy:
- **BIP-125 Rules 3 & 4:** `candidateFee >= max(member.fee) + incrementalRelayRate * candidateVsizeUpperBound`
- **BIP-125 Rule 6:** For every member in the replacement family:
  `floor(candidateFee * 1000 / candidateVsizeUpperBound) > floor(member.fee * 1000 / memberVsizeLowerBound)`

where:
- Signed family members use their exact `ceil(weight / 4)` virtual size.
- Unsigned family members use their unsigned plan with `ecdsaSignatureShortest = 67` bytes (DER + sighash; `64` bytes for P2TR Schnorr).
- The new candidate uses its own outputs with `ecdsaSignatureLongest = 72` bytes (low-S DER + sighash; `64` bytes for P2TR Schnorr).

### 3.4 Replacement Wire Link (`btcReplacementOf`)
- A replacement candidate is a single-transaction `transactionRequest` (`transactions.length == 1`) with the exact same ordered `inputs` as the original, a new `requestId`, and `payload.btcReplacementOf` holding the unsigned root `transactionRequest` packet JSON (never nested).
- To guarantee the signed result fits within the 128 KiB interactive QR scanner budget, replacement candidate requests SHOULD NOT exceed `120 KiB` canonical CBOR.
- In `conflictOnly` mode, preflight MUST refuse broadcast if the original or any sibling transaction is observable on the chain data source.

---

## 4. Compact ECDSA Message Signing (UTXO Chains)

For UTXO chains supporting compact ECDSA message signing (`btc-bip137`, `ltc-message`, `doge-message`, `bch-message`, `fch-message`, `tbc-message`):
- Packet uses `kind = "messageResult"`.
- Unsigned request payload: `{"text": "<exact UTF-8 message>"}` (non-empty, `<= 64 KiB` UTF-8, valid UTF-8 round-trip).
- Signed result payload: `{"text": ..., "signature": ..., "messageDigest": sha256(CanonicalJSON({"network": networkId, "scheme": scheme, "text": text}))}` (closed key set `{text, signature, messageDigest}`).
- Cryptographic preimage: `doubleSHA256(chainMessagePrefix || CompactSize(utf8Bytes.length) || utf8Bytes)`.
  - Default Bitcoin prefix (used by BTC, BCH, FCH, TBC): `0x18 || "Bitcoin Signed Message:\n"`.
  - Litecoin prefix: `0x19 || "Litecoin Signed Message:\n"`.
  - Dogecoin prefix: `0x19 || "Dogecoin Signed Message:\n"`.
- Signature is 65 bytes (`header (1) || r (32 BE) || s (32 BE)`) using BIP-137 recovery headers matching the address script type (P2PKH compressed, P2SH-P2WPKH, or P2WPKH; P2TR MUST be rejected for BIP-137).
- String encoding: Base64 for BTC/LTC/DOGE/BCH/TBC; lowercase hex without `0x` prefix for FCH.
- Offline signers display network, address, scheme, and exact UTF-8 text. Online verifiers recover the public key from the signature and confirm it matches `sender`'s script type and address.
