# Solana, Sui, and Aptos Offline Message Signing Profile (NOSP-1)

NOSP-1 supports air-gapped Ed25519 off-chain message signing for **Solana**, **Sui**, and **Aptos** using `kind = "messageResult"`. Transaction signing for these chains is outside NOSP-1.

---

## 1. Solana (`scheme = "solana-message"`)

- **Network Identity:** `chain = "SOL"`, `family = "sol"`, `networkId = "sol:mainnet"`.
- **Address Validation:** Canonical 32-byte Ed25519 public key encoded in Base58 (`base58Encode(base58Decode(sender)) == sender` and decoded length `== 32`).
- **Request Payload:** `{"text": "<exact UTF-8 message>"}` (`1..65536` UTF-8 bytes, valid UTF-8 round-trip).
- **Signing & Encoding:**
  - Sign the raw UTF-8 bytes of `text` directly with Ed25519.
  - `signature`: Base58-encoded 64-byte Ed25519 signature (canonical Base58 round-trip).
- **Result Payload:** `{"text": ..., "signature": "<Base58>"}` (no `messageDigest` field).
- **Verification:** Decode `sender` (32-byte public key) and `signature` (64 bytes), and verify `Ed25519.verify(pubKey, utf8Bytes, sig)`.

---

## 2. Sui (`scheme = "sui-personal-message"`)

- **Network Identity:** `chain = "SUI"`, `family = "sui"`, `networkId = "sui:mainnet"`.
- **Address Validation:** `^0x[0-9a-fA-F]{1,64}$`, canonicalized to lowercase `0x` + 64 zero-padded hex chars. Address derivation from 32-byte Ed25519 public key is `0x || hex(Blake2b-256(0x00 || pubKey))`.
- **Request Payload:** `{"text": "<exact UTF-8 message>"}` (`1..65536` UTF-8 bytes).
- **Preimage & Digest:**
  ```text
  intentBytes = 0x03 || 0x00 || 0x00 || ULEB128(utf8Bytes.length) || utf8Bytes
  digest      = Blake2b-256(intentBytes)    // 32 bytes
  ```
- **Signing & Encoding:**
  - Sign `digest` with Ed25519 to obtain 64-byte `sig`.
  - `signature`: Base64 of the standard 97-byte Sui serialized signature envelope `0x00 (Ed25519 flag) || sig (64) || pubKey (32)`.
- **Result Payload:** `{"text": ..., "signature": "<Base64>", "messageDigest": "0x<64-char-hex-digest>"}`.
- **Verification:** Base64-decode `signature` (exact 97 bytes, canonical Base64 round-trip, byte `0 == 0x00`), verify `suiAddress(pubKey) == canonicalAddress(sender)`, verify `messageDigest == "0x" + hex(digest)`, and verify `Ed25519.verify(pubKey, digest, sig)`.

---

## 3. Aptos (`scheme = "aptos-sign-message"`)

- **Network Identity:** `chain = "Aptos"`, `family = "aptos"`, `networkId = "aptos:mainnet"`.
- **Address Validation:** `^0x[0-9a-fA-F]{1,64}$`, canonicalized to lowercase `0x` + 64 zero-padded hex chars. Address derivation from 32-byte Ed25519 public key is `0x || hex(SHA3-256(pubKey || 0x00))`.
- **Request Payload (`payload.text`):** A UTF-8 JSON object string (`<= 64 KiB`) with closed scalar keys `{"message", "nonce", "address"?, "application"?, "chainId"?}` (duplicate JSON keys and nested objects/arrays MUST be rejected):
  - `message` (required): non-empty string (`<= 16 KiB` UTF-8).
  - `nonce` (required): non-empty single-line string (`<= 256` UTF-8 bytes, no `\r`, `\n`, `U+0085`, `U+2028`, `U+2029`).
  - `address` (optional): non-empty single-line string (`<= 66` bytes); if present, MUST canonicalize to `sender`.
  - `application` (optional): non-empty single-line string (`<= 2048` bytes).
  - `chainId` (optional): integer, MUST be `1` (Aptos mainnet) if present.
  - Note: If `address` or `chainId` is omitted, offline review MUST disclose that omission to the user.
- **Full Message Construction (Aptos Wallet Standard):**
  ```text
  APTOS
  [address: <address>]
  [application: <application>]
  [chainId: <chainId>]
  message: <message>
  nonce: <nonce>
  ```
  (Optional lines are included ONLY when the corresponding field is present in `payload.text`, separated by `\n`.)
- **Signing & Result Payload:**
  - Sign `UTF8(fullMessage)` with Ed25519.
  - Because an Aptos address is a one-way SHA3-256 hash and cannot be recovered from an Ed25519 signature, the result MUST include the signer's 32-byte public key:
    ```json
    {
      "text": "<exact original JSON string>",
      "signature": "<128-char lowercase hex (64 bytes)>",
      "publicKey": "<64-char lowercase hex (32 bytes)>"
    }
    ```
- **Verification:** Parse `text` strictly (rejecting duplicate keys), verify `SHA3-256(publicKey || 0x00) == canonicalAddress(sender)`, rebuild `fullMessage`, and verify `Ed25519.verify(publicKey, UTF8(fullMessage), signature)`.
