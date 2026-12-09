# NOSP-1 Common Protocol Specification

## 1. Roles, Trust Boundaries, and Authorization

### 1.1 Online Coordinator (Watch-Only Wallet)
- Manages watch-only accounts bound by `(localAccountId, networkId, canonicalAddress)`. Authorizations for the same address on different networks MUST be managed independently.
- Interprets user or DApp transaction intent, fetches chain state exclusively from locally configured trusted endpoints, assembles and freezes unsigned signing requests, verifies imported signed results, and executes the original action (on-chain broadcast or DApp response delivery).
- NEVER requires access to private signing keys.

### 1.2 Offline Signer (Air-Gapped Device)
- Operates without network access during review, signing, and verification.
- Independently decodes and verifies the packet envelope, network identity, key ownership for `sender`, and raw transaction/message preimage bytes using local chain rules.
- MUST NOT trust unverified display hints (amounts, fees, recipients, symbols, decimals, or UTXO amounts) asserted by the online coordinator when raw preimage or previous-transaction bytes are available.
- After explicit user approval, signs locally and immediately self-verifies the signature before exporting the result.
- Handoff packets MUST contain ONLY data strictly required for review, signing, and verification. Private keys, seeds, mnemonics, passphrases, and RPC authentication credentials MUST NEVER appear in any packet.

### 1.3 Result Recipient
- Determined by the originating operation:
  - In-wallet sends and DApp send methods (e.g., `eth_sendTransaction`, `sendBitcoin`) are broadcast by the Online Coordinator after verification and preflight.
  - Sign-only methods (e.g., `personal_sign`, `eth_signTypedData_v4`, `tron_signTransaction`, `tron_signMessage`, `signMessage`, `signPsbt`, `signPsbts`) are verified by the Online Coordinator and returned strictly to the originating caller in the original method's expected return shape.
- For DApp requests, the Online Coordinator MUST persist and re-verify the DApp request ID, origin/session, authorized address, and original parameters before broadcasting or returning results.

---

## 2. Version 1 Signing Packet Envelope

A Version 1 Signing Packet is a deterministic CBOR map containing **all and only** the ten top-level fields defined below (formal schema: [`packet-v1.schema.json`](../schemas/packet-v1.schema.json)).

| Field | Wire Type | Normative Requirements |
| --- | --- | --- |
| `version` | integer | MUST be `1`. |
| `kind` | string | MUST be one of `transactionRequest`, `transactionResult`, `messageResult`, `publicAccount`, or `statusReport`. |
| `network` | map | Network descriptor containing `chain`, `name`, `family`, `networkId`, `nativeSymbol` (strings) and `decimals` (integer). Closed field set. |
| `sender` | string | Non-empty public signing address accepted by the chain profile. Maximum length: `160` UTF-16 code units. |
| `scheme` | string | Non-empty chain-defined scheme identifier. Maximum length: `64` UTF-16 code units. |
| `createdAt` | string | Canonical base-10 UTC Unix timestamp in milliseconds, in range `[0, 8640000000000000]` (`"0"` or `[1-9][0-9]*`, no leading zeros, no `+` sign, max 20 chars). Results MUST inherit the original request's exact `createdAt`. |
| `payload` | map | Scheme- and kind-specific map. |
| `requestId` | string | 64 lowercase hexadecimal characters (`^[0-9a-f]{64}$`). Generated via Section 3.1 for new requests; results MUST inherit the original request's `requestId`. |
| `id` | string | 64 lowercase hexadecimal characters. MUST equal `digest`. |
| `digest` | string | 64 lowercase hexadecimal characters. Packet SHA-256 integrity digest computed per Section 3.2. |

### 2.1 Packet Kinds

#### `transactionRequest` and `transactionResult`
- `payload.transactions` MUST be a non-empty ordered array of transaction maps, with length in `[1, 20]`.
- `payload.transactionCount` is an integer. In a `transactionRequest`, `transactionCount` (when present, and REQUIRED by UTXO/EVM/TRON/NERVE preparers) MUST equal `transactions.length`.
- A full `transactionResult` MUST preserve the original transaction order and `transactionCount` (`transactionCount == transactions.length`). If peers explicitly negotiate partial-batch results, `transactionCount` represents the original batch size and the receiver MUST uniquely match each returned entry to the original request list.
- General handoffs carry 1 transaction. Batch-capable schemes (EVM, TRON, UTXO) support at most **20 transactions** per packet.

#### `messageResult`
- Used for off-chain message signatures, EIP-712 typed data, and Bitcoin PSBTs (`btc-psbt`).
- **Unsigned request:** `payload` MUST contain string `text` and MUST NOT contain `signature`.
- **Signed result:** `payload` MUST preserve the exact `text` string, add non-empty string `signature`, and include any scheme-required cross-check fields (`messageDigest` for EVM/TRON/Sui/UTXO, `publicKey` for Aptos).
- Result importers MUST reject unsigned requests (`signature == null`) and packet kinds unrelated to the active operation.

#### `statusReport` (`scheme = "nabox-status-v1"`)
- Optional advisory handoff transferring an embedded signed packet and externally observed chain statuses between devices.
- `payload` contains `signedPacket` (a complete valid v1 packet map), `observedAt` (ISO-8601 UTC string), and `statuses` (map of observed transaction status records).
- The `network` and `sender` of the outer `statusReport` MUST match the embedded `signedPacket`.
- **Security rule:** Reported status or success fields are strictly informational and MUST NOT be trusted as chain evidence. Receiving coordinators MUST independently query their own local trusted node before treating any transaction as broadcast, confirmed, or finalized.

#### `publicAccount`
- Reserved packet kind for public account export/handoff. MUST NEVER be accepted as a signing request or signed result.

### 2.2 Network Object (`network`)

The `network` map MUST contain **exact** keys `{chain, name, family, networkId, nativeSymbol, decimals}` and MUST NOT contain `rpcUrl` or any other routing or extra field.

| Field | Type | Bounds | Validation |
| --- | --- | --- | --- |
| `chain` | string | `1..64` UTF-16 units | Non-empty chain code (e.g., `ETH`, `TRON`, `BTC`, `NERVE`, `DASH`, `SOL`, `SUI`, `Aptos`). |
| `name` | string | `1..128` UTF-16 units | Non-empty display hint. Untrusted; UI MUST display locally configured chain metadata after network validation. |
| `family` | string | `1..32` UTF-16 units | Chain family (`evm`, `tron`, `btc`, `ltc`, `doge`, `bch`, `fch`, `tbc`, `dash`, `nerve`, `sol`, `sui`, `aptos`). |
| `networkId` | string | `1..160` UTF-16 units | Normative identity validated per family (see table below). |
| `nativeSymbol` | string | `1..32` UTF-16 units | Non-empty symbol hint. Untrusted for display; MUST be cross-checked against local config. |
| `decimals` | integer | `0..36` | Asset decimal precision. Cross-checked against local configuration on review. |

Family-specific `network` invariants enforced at envelope decode time:
- `family == "evm"`: `networkId` MUST match `^eip155:[1-9][0-9]{0,18}$`.
- `family == "tron"`: `networkId` MUST match `^tron:[0-9a-f]{64}$` (64-char lowercase genesis block hash; mainnet is `00000000000000001ebf88508a03865c71d452e25f4d51194196a1d22b6653dc`).
- `family ∈ {"btc", "ltc", "doge", "bch", "fch", "tbc", "dash"}`: `chain` MUST equal `family.toUpperCase()`, `networkId` MUST equal `"<family>:mainnet"`, and `decimals` MUST be `6` for `tbc` and `8` for all others.
- `family == "nerve"`: `chain == "NERVE"`, `networkId == "nerve:mainnet"`, `nativeSymbol == "NVT"`, `decimals == 8`.

---

## 3. Digest, Canonical Encoding, and Transport

### 3.1 Request ID (`requestId`)
For a newly constructed request:
1. Build map `M0 = {version, kind, network, sender, scheme, createdAt, payload}`.
2. Encode `M0` as Canonical JSON (Section 3.3) and convert to UTF-8 bytes.
3. Compute `requestId = lowercase_hex(SHA-256(UTF8(CanonicalJSON(M0))))`.

For a signed result (or status report referencing a request), `requestId` MUST be inherited verbatim from the original request.

### 3.2 Packet Integrity Digest (`id` and `digest`)
1. Build map `M1 = M0 ∪ {requestId}`.
2. Compute `digest = lowercase_hex(SHA-256(UTF8(CanonicalJSON(M1))))`.
3. Set `id = digest` and `digest = digest`.
4. Receivers MUST recompute `SHA-256(UTF8(CanonicalJSON(packet without id and digest)))` and verify both `id == computed` and `digest == computed`.

> **Security Note:** `digest` detects corruption and binds envelope integrity only; it does NOT establish provenance or signing authorization. Authorization is established exclusively by cryptographic signatures, original request matching, and local session state.

### 3.3 Canonical JSON
Canonical JSON is used solely for `requestId` and `digest` derivation:
1. **Maps (Objects):** Keys MUST be strings, recursively sorted in ascending lexicographical order by **UTF-16 code units** (equivalent to Dart `String.compareTo` / JavaScript UTF-16 code-unit order). No whitespace around `:` or `,`.
2. **Arrays:** Element order MUST be preserved verbatim. No whitespace around `,`.
3. **Strings:** UTF-8 encoded, preserving non-ASCII Unicode characters unescaped, escaping `"`, `\`, and control characters (`U+0000..U+001F`) per RFC 8259 (`\b`, `\f`, `\n`, `\r`, `\t`, or lowercase `\u00xx`).
4. **Numbers:** Only exact base-10 integers with `|n| <= 9,007,199,254,740,991` (`2^53 - 1`). Leading zeros (except `"0"`), fractional parts, exponents, `NaN`, and `Infinity` are forbidden. Larger integers (wei, satoshis, chain IDs, amounts, nonces, timestamps) MUST be encoded as canonical base-10 strings.
5. **Booleans & Null:** `true`, `false`, `null`.

### 3.4 Deterministic CBOR (Wire Encoding)
Every packet is serialized on the wire using deterministic CBOR ([RFC 8949 Section 4.2](https://www.rfc-editor.org/rfc/rfc8949#section-4.2)):
- Definite-length encoding ONLY; indefinite-length items (additional info `31`) MUST be rejected.
- Shortest-form integer and length encoding ONLY (additional info `< 24`, `24` for 1-byte, `25` for 2-byte, `26` for 4-byte, `27` for 8-byte).
- **Map key ordering:** Keys MUST be sorted by **encoded CBOR byte length ascending**, and when equal in byte length, by **lexicographical unsigned byte order ascending** (RFC 8949 Section 4.2.1 bytewise canonical order, matching `SigningPacketCodec`).
- **Allowed CBOR major types:**
  - Major 0 (unsigned integer, value ≤ `9007199254740991`)
  - Major 1 (negative integer, `-1 - n` with `n <= 9007199254740991`)
  - Major 3 (valid UTF-8 text string)
  - Major 4 (definite-length array)
  - Major 5 (definite-length map with unique string keys)
  - Major 7 simple values ONLY: `0xf4` (`false`), `0xf5` (`true`), `0xf6` (`null`). Floats, tags, and byte strings inside the packet map are rejected.
- **Mandatory rejections:** Duplicate map keys, non-string map keys, non-canonical CBOR encodings (decoders MUST verify byte-exact round-trip equality against re-encoded canonical CBOR), invalid UTF-8 sequences, trailing bytes after the root map, and prototype-pollution map keys (`"__proto__"`, `"constructor"`, `"prototype"`).

### 3.5 Protocol Resource Limits

| Limit | Maximum Value |
| --- | --- |
| Encoded CBOR packet size | `256 KiB` (`262,144` bytes) |
| Decoded UTF-8 JSON size | `256 KiB` (`262,144` bytes) |
| Nesting depth (root map = depth `0`) | `20` |
| Entries per map | `128` |
| Map key length | `128` UTF-16 code units |
| Elements per array | `4,096` |
| Safe integer magnitude (`|n|`) | `9,007,199,254,740,991` (`2^53 - 1`) |
| Transactions per batch | `20` |

Individual chain profiles and transport carriers MAY enforce stricter limits (e.g., QR handoff budget below).

### 3.6 File Transport (`.nbsign`)
- File extension: `.nbsign` (MIME type hint: `application/cbor` or `application/octet-stream`).
- File content is the **exact raw deterministic CBOR bytes** of the packet—no wrapper header, no base64, no trailing whitespace.
- Receivers MUST NOT trust the filename or extension and MUST run full CBOR + envelope + digest validation on the file bytes.

### 3.7 QR Code Transport (`ur:nabox-signing`)
QR handoff uses Blockchain Commons Uniform Resources ([BCR-2020-005](https://github.com/BlockchainCommons/Research/blob/master/papers/bcr-2020-005-ur.md)) with lowercase UR type `nabox-signing` and **Bytewords minimal** encoding ([BCR-2020-012](https://github.com/BlockchainCommons/Research/blob/master/papers/bcr-2020-012-bytewords.md), 2 lowercase letters per byte, trailing 4-byte big-endian IEEE CRC-32 checksum).

1. **Single-part UR:** When raw CBOR length `<= fragmentBytes`:
   ```text
   ur:nabox-signing/<bytewords_minimal(cbor_bytes)>
   ```
2. **Multi-part UR:** When raw CBOR length `> fragmentBytes`:
   ```text
   ur:nabox-signing/<seq>-<total>/<bytewords_minimal(fragment_cbor)>
   ```
   - `seq` is 1-based (`1 <= seq <= total`); `total <= 1024`.
   - Default sender `fragmentBytes` is `300` (allowed range `[100, 1000]`). If `ceil(cbor.length / fragmentBytes) > 1024`, the sender MUST increase `fragmentBytes` to `ceil(cbor.length / 1024)` so every valid ≤ 256 KiB packet fits within 1024 frames.
   - `fragment_cbor` is a 5-element definite-length CBOR array (`0x85`):
     ```text
     [ seqNum (uint), seqLen (uint), messageLen (uint), crc32 (uint), data (bstr) ]
     ```
     where `messageLen` is the total original CBOR byte length, `crc32` is the unsigned 32-bit IEEE CRC-32 of the original CBOR bytes, and `data` is the raw byte slice (`slice` of original CBOR; final fragment MAY be shorter).
3. **Collector (Receiver) Rules:**
   - Trim whitespace and normalize UR prefix/body to lowercase.
   - Validate Bytewords minimal CRC-32 and fragment CBOR metadata **before** committing collector state, so a corrupted first QR scan cannot pin a bad `total` or checksum.
   - Ignore frames of different UR types (return `false`).
   - Accept out-of-order frames and byte-identical duplicate frames (duplicates return `false`).
   - Reject (`FormatException`) conflicting totals, mixed single-part/multi-part frames, conflicting `messageLen` or `crc32`, conflicting duplicate sequence data, or payloads exceeding `256 KiB` / `1024` frames.
   - Upon receiving all `1..total` fragments, concatenate in sequence order, verify exact `messageLen` and IEEE `crc32`, and decode via deterministic CBOR.
4. **QR Handoff Budget (Recommended UI Policy):**
   - Recommended interactive QR scanner budget: `<= 128 KiB` CBOR and `<= 512` frames (`comfortable` threshold: `<= 64` frames at `300` bytes/frame).
   - When a request or its worst-case estimated signed result exceeds the interactive QR budget, implementations SHOULD automatically offer `.nbsign` file handoff.

---

## 4. End-to-End Processing Stages & Display Requirements

| Stage | Normative Execution Rules | Display Requirements |
| --- | --- | --- |
| **1. Account & Intent Selection** | Confirm network, watch-only address, asset, method, and DApp authorization. Freeze the intended action on the Online Coordinator. | Show watch-only badge, network, and account. For DApp calls, display origin and requested method. |
| **2. Assembly & Confirmation** | Query live state from locally configured trusted node(s). Freeze sender, recipient, asset, amount, fee/cap, and chain-specific fields. Any change affecting the signing preimage MUST require re-confirmation. | Show actual recipient, amount, fee or maximum fee cap, plus chain-specific fields (nonce, expiration, contract/spender, or change). |
| **3. Handoff** | Persist recoverable local task record, verify session/account is still active, then expose the frozen packet. | Show short `requestId`, signing address, QR/file switcher, frame progress (`received/total`), and remaining deadline when applicable. |
| **4. Offline Review & Signing** | Independently validate CBOR, envelope, network identity, key ownership, and raw signing preimage. Sign synchronously and self-verify only after explicit user consent. | Render values derived solely from re-parsed raw bytes. Clearly disclose snapshot nature of chain state. Unverified/blind contract calls MUST ONLY be signed when allowed by the chain profile and explicitly consented to by the user, displaying target and raw payload. |
| **5. Import & Verification** | Verify result kind, `requestId`, `createdAt`, `scheme`, `networkId`, `sender`, and unsigned body match the original request; recompute tx hash/digest and verify cryptographic signatures. | Distinguish mis-scanned requests, mismatched `requestId`, decode errors, invalid signatures, expired deadlines, and account/network switches. Show specific preflight blocker reasons when signature is valid but chain state changed. |
| **6. Broadcast or Return** | Re-check network identity, transaction validity/executability, and active authorization immediately before network write. Broadcast exact verified raw bytes, or return verified result in original DApp format. | Distinguish states: signed, broadcasting, submitted, unknown/pending verification, confirmed, finalized, execution failed, and signature returned. Always display tx hash when present. |

---

## 5. State, Timeouts, Reservations, and Recovery

1. **Durable Correlation & Deduplication:** Coordinators MUST persist the original request, confirmed intent, account/network binding, reserved resources (nonces or outpoints), signed result, and locally computed transaction ID before initiating broadcast. Handoffs correlate by `requestId`; submissions deduplicate by `(networkId, transactionHash)`.
2. **Unknown Submission Recovery:** Save signed bytes and expected `transactionHash` *before* sending to the network. On timeout or transport ambiguity, query the exact `transactionHash` first before retrying the identical signed bytes. Modifying payment fields, fees, or coin selection MUST produce a new `requestId` and fresh user confirmation.
3. **Deadlines:** Applications MAY impose local handoff timeouts. Where a chain enforces on-chain expiration (e.g., TRON `expiration`), the earlier deadline governs coordinator execution. Resumed tasks MUST re-verify the transaction, live chain state, and current authorization.
4. **Session Invalidation:** Task cancellation, DApp session close, authorization revocation, account/network switch, or deadline expiry MUST revoke automatic execution permission for the prior session. If broadcast has already started, retain the `transactionHash` for tracking. Each request executes at most once.
5. **Releasing Reserved Nonces & Outpoints:** Once a request or signed result has been exposed to another device, it might still be signed or broadcast externally. Releasing an exposed/signed task's nonce or UTXO outpoint reservation MUST require verifiable on-chain evidence (e.g., finalized nonce advancement, confirmed foreign spend backed by hash-verified spender bytes, or chain time past TRON expiration with transaction absent). Advisory `statusReport` packets and local UI timeouts are NEVER sufficient evidence to release a reservation.
