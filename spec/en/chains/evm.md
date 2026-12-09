# EVM Chains Profile (NOSP-1)

Applies to Ethereum, BNB Chain, Polygon, Arbitrum, Optimism, Base, and all configured EVM networks using standard Legacy (Type 0, EIP-155) or EIP-1559 (Type 2) transactions.

- **Network Identity:** `family = "evm"`, `networkId = "eip155:<chainId>"` (`^eip155:[1-9][0-9]{0,18}$`).
- **Node Verification:** Online coordinators MUST verify `eth_chainId` against `chainId` via locally configured RPC. Offline signers MUST verify `network.networkId` matches every transaction's `chainId` field.
- **Address Isolation:** Permissions, nonces, balances, and task records for the same EVM address across different `chainId`s MUST be stored and enforced separately.
- **Schema:** [`evm-transaction.schema.json`](../../schemas/evm-transaction.schema.json).

---

## 1. Assembly and Transaction Fields (`scheme = "evm-transaction"`)

1. Validate and normalize `sender` and target addresses as `0x` + 40 lowercase hex characters. Query `pending` nonce (`eth_getTransactionCount`), `eth_estimateGas`, and fee quotes from the local trusted RPC. Any DApp-supplied `chainId` and `nonce` MUST match the authorized network and live chain state.
2. **Action Encoding:**
   - **Native transfer:** `to = recipient`, `value = baseUnits`, `data = "0x"`.
   - **ERC-20 transfer:** `to = tokenContract`, `value = "0"`, `data = 0xa9059cbb || pad32(recipient) || pad32(amount)`. Token decimals MUST be read from a trusted local/on-chain source (`decimals()` on exact chain + contract).
   - **ERC-20 / NFT revocations:** `approve(spender, 0)` (`0x095ea7b3`), `approve(0x00..00, tokenId)`, or `setApprovalForAll(operator, false)` (`0xa22cb465`).
   - **ERC-721 / ERC-1155 transfers:** `safeTransferFrom(from, to, tokenId)` (`0x42842e0e`, 100 bytes) or `safeTransferFrom(from, to, tokenId, amount, "")` (`0xf242432a`, 196 bytes with empty receiver data). `from` MUST equal `sender`; `to` MUST NOT be the zero address.
   - **Safe `execTransaction`:** `0x6a761202` with canonical ABI layout, zero gas refund fields (`safeTxGas = baseGas = gasPrice = 0`, `gasToken = refundReceiver = 0x00..00`), and packed 65-byte owner signatures.
   - **General contract calls:** Preserve exact confirmed `to`, `value`, and `data` (cannot be both `data == "0x"` and `value == "0"`).
3. **Wire Fields per Transaction:**
   - Required: `transactionType` (`"legacy"` or `"type2"`), `chainId`, `nonce` (`uint64`), `gasLimit` (`uint64`, `> 0`), `to` (20-byte `0x` hex), `value` (`uint256`), `data` (`0x` hex, `<= 64 KiB` hex string / `<= 32 KiB` raw calldata). All integer quantities use canonical base-10 strings.
   - For `"legacy"`: `gasPrice` (`uint256`, `> 0`).
   - For `"type2"`: `maxFeePerGas` (`uint256`, `> 0`) and `maxPriorityFeePerGas` (`uint256`, `<= maxFeePerGas`). Access list is fixed to empty `[]` in NOSP-1.
   - Contract creation (`to == "0x"`) and non-0/2 transaction types are out of scope for NOSP-1 handoff.
4. **Batching & Same-Nonce Replacement:**
   - Batches (`1..20` transactions) MUST share one network and one `sender` with strictly consecutive nonces (`nonce[i] == nonce[i-1] + 1`).
   - Same-nonce replacements MUST use `actions.length == 1`, verify `latestNonce <= nonce <= pendingNonce`, freeze explicit `gasPrice` or `(maxFeePerGas, maxPriorityFeePerGas)` meeting the current block `baseFeePerGas`, and retain sibling transaction hashes for preflight verification.

---

## 2. Independent Offline Verification, Signing, and Result Verification

1. **Offline Review & ABI Verification:**
   - Re-verify `chainId`, gas ceiling (`gasLimit * gasPrice` or `gasLimit * maxFeePerGas`), `value`, and calldata. L2 data/L1 fees (if applicable) are not separate v1 fields and SHOULD be estimated/disclosed separately by the coordinator.
   - **Strict ABI & Blind-Signing Policy:**
     - Native transfers, canonical ERC-20 transfers/revocations, ERC-721/1155 `safeTransferFrom`, verified Safe `execTransaction` calls, and canonical standard calls (`approve`, `increaseAllowance`, `setApprovalForAll`, `transferFrom`, `safeTransferFrom(..., bytes)`, `safeBatchTransferFrom`) decoded with canonical ABI round-trip equality are classified as `verified`.
     - Calls matching only a 4-byte selector hint (`selectorOnly`) or unrecognized calldata (`unknown`) MUST require explicit per-request **blind-signing consent** (`allowUnverifiedCalls = true`) and display the target contract, native `value`, and raw calldata.
     - Note: Raw unsigned RLP imports (`importUnsignedEvmTransaction`) and standalone raw signed imports (`importSignedTransaction`) refuse generic `contractCall` actions to prevent blind signing outside a bound `requestId`.
2. **Signing Preimage & Encoding:**
   - **Legacy (EIP-155):**
     - Preimage: `RLP([nonce, gasPrice, gasLimit, to, value, data, chainId, 0, 0])`
     - Digest: `Keccak256(preimage)`
     - Signed raw tx: `RLP([nonce, gasPrice, gasLimit, to, value, data, 2*chainId + 35 + yParity, r, s])`
   - **Type-2 (EIP-1559):**
     - Preimage: `0x02 || RLP([chainId, nonce, maxPriorityFeePerGas, maxFeePerGas, gasLimit, to, value, data, []])`
     - Digest: `Keccak256(preimage)`
     - Signed raw tx: `0x02 || RLP([chainId, nonce, maxPriorityFeePerGas, maxFeePerGas, gasLimit, to, value, data, [], yParity, r, s])`
   - Sign with secp256k1 ECDSA producing canonical **low-S** (`0 < s <= n/2`).
3. **Result Fields & Verification:**
   - Each transaction in `transactionResult` preserves all request fields and adds `rawSigned` (`0x`-prefixed lowercase hex) and `transactionHash = 0x || hex(Keccak256(rawSigned bytes))`.
   - Both sides MUST decode `rawSigned` with canonical RLP verification, reject unprotected legacy `v < 35`, reject high-S signatures, confirm decoded unsigned fields match the request verbatim, recover sender via `ecRecover`, and verify `recovered == sender` and `transactionHash == Keccak256(rawSigned)`.

---

## 3. Preflight, Broadcast, and Finality

- **Preflight:** Verify `eth_chainId`, check whether `transactionHash` is already known on-chain, confirm `pending` nonce matches (or an explicit replacement sibling is pending at `latest == nonce`), verify `eth_getBalance(sender, "pending") >= sum(value + maximumFee)`, check `feeCap >= latest.baseFeePerGas`, and simulate execution via `eth_call` (flagging reverts or ERC-20/Safe `false` return values).
- **Broadcast:** Send exact `rawSigned` via `eth_sendRawTransaction` and assert the returned hash equals `transactionHash`.
- **Finality:** Query `eth_getTransactionReceipt`, confirm block hash against `eth_getBlockByNumber(blockNumber)` (flagging reorgs), and determine `finalized` using the node's `finalized` block tag. Only when the node explicitly rejects the `finalized` block tag (never on timeout/rate-limit/syncing errors) MAY the coordinator fall back to `latest - finalityDepth` (`min 64` blocks), recording the depth basis in status metadata.

---

## 4. DApp Messages, Typed Data, and Safe Owner Signing

All message requests use `kind = "messageResult"`. Results return `0x` + 65-byte `r || s || v` (`v ∈ {27, 28}`) and `messageDigest` (`0x`-prefixed 32-byte hex).

| Method | `scheme` | `payload.text` | Digest Formula |
| --- | --- | --- | --- |
| `personal_sign` (UTF-8 text) | `eip191` | Exact UTF-8 string (`<= 64 KiB`) | `Keccak256(0x19 || UTF8("Ethereum Signed Message:\n" + byteLen) || utf8Bytes)` |
| `personal_sign` (raw bytes) | `eip191-hex` | `0x`-prefixed hex bytes (`<= 64 KiB`) | `Keccak256(0x19 || UTF8("Ethereum Signed Message:\n" + byteLen) || rawBytes)` |
| `eth_signTypedData_v4` / Safe owner | `eip712` | JSON string of `{types, domain, primaryType, message}` (`<= 128 KiB`) | `Keccak256(0x19 || 0x01 || hashStruct(EIP712Domain, domain) || hashStruct(primaryType, message))` |

- **EIP-712 Rules:** Strictly validate all types, bounds, integer bit-widths, and array dimensions. If `domain.chainId` is present, it MUST equal the packet's `chainId`. If `domain.chainId` is absent, review UI MUST explicitly warn the user.
- **Safe Owner Signing (`SafeTx`):** Offline signers decode `primaryType == "SafeTx"` strictly (requiring exact Safe >= 1.3 schema, zero gas-refund fields, and only verified single calls or audited `MultiSendCallOnly` batch calls). Online coordinators verify the owner signature and hand it back to the Safe multisig workflow; execution obeys Safe's own threshold rules.
- **Bare Hash Prohibition:** Legacy `eth_sign` over arbitrary 32-byte digests is strictly **out of scope** and MUST NOT be supported.
