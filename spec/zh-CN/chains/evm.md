# EVM 系链离线签名规范 (NOSP-1)

适用 Ethereum、BNB Chain、Polygon、Arbitrum、Optimism、Base 等采用标准 Legacy（Type 0，EIP-155）或 Type-2（EIP-1559）交易的已配置 EVM 网络。

- **网络身份：** `family = "evm"`，`networkId = "eip155:<chainId>"`（`^eip155:[1-9][0-9]{0,18}$`）。
- **节点核验：** 在线端必须通过本机可信 RPC 核对 `eth_chainId`；离线端必须核对包内 `networkId` 与每笔交易字段 `chainId` 一致。
- **地址隔离：** 同一 EVM 地址在不同网络上的授权、nonce、余额与任务记录必须分别管理。
- **Schema：** [`evm-transaction.schema.json`](../../schemas/evm-transaction.schema.json)。

---

## 1. 组装与交易字段（`scheme = "evm-transaction"`）

1. 验证并规范化付款人与目标地址为 `0x` + 40 位小写十六进制；取 `pending` nonce、`eth_estimateGas` 与费用报价。DApp 提供的 chainId 与 nonce 必须符合已授权网络和链上状态。
2. **动作编码：**
   - **原生币转账：** `to = 收款人`，`value = 最小单位数量`，`data = "0x"`。
   - **ERC-20 转账：** `to = 代币合约`，`value = "0"`，`data = 0xa9059cbb || pad32(收款人) || pad32(数量)`；代币精度按确切链和合约从可信来源读取。
   - **授权撤销：** `approve(spender, 0)`（`0x095ea7b3`）、`approve(0x00..00, tokenId)` 或 `setApprovalForAll(operator, false)`（`0xa22cb465`）。
   - **ERC-721 / ERC-1155 转账：** `safeTransferFrom(from, to, tokenId)`（`0x42842e0e`，100 字节）或 `safeTransferFrom(from, to, tokenId, amount, "")`（`0xf242432a`，196 字节且接收数据为空）；`from` 必须等于 `sender`，`to` 不得为零地址。
   - **Safe `execTransaction`：** `0x6a761202` 规范 ABI 编码，禁止气费退款（`safeTxGas = baseGas = gasPrice = 0`、`gasToken = refundReceiver = 0x00..00`），附 65 字节倍数的 owner 签名。
   - **一般合约调用：** 保留确认后的完整 `to`、`value` 与 `data`（禁止同时 `data == "0x"` 且 `value == "0"`）。
3. **每笔线缆字段：** `transactionType`（`legacy` / `type2`）、`chainId`、`nonce`（uint64）、`gasLimit`（uint64，>0）、`to`、`value`（uint256）、`data`（`0x` 十六进制，长度 ≤ 64 KiB 字符）。数值字段均为规范十进制字符串。`legacy` 另含 `gasPrice`（>0）；`type2` 另含 `maxFeePerGas`（>0）与 `maxPriorityFeePerGas`（`<= maxFeePerGas`），v1 的 access list 固定为空 `[]`。合约部署（`to == "0x"`）与其他交易类型超出 NOSP-1 交接范围。
4. **批次与同 nonce 替换：** 批次（1..20 笔）必须同网络、同 `sender` 且 nonce 严格连续。同 nonce 替换仅限单笔，须校验 `latest <= nonce <= pending` 及当前块 `baseFeePerGas`，并保留兄弟交易哈希供预检核验。

---

## 2. 离线核验、签名与验回

1. **审阅与严格 ABI / 盲签策略：**
   - 核验 `chainId`、最大费用上限（`gasLimit × gasPrice` 或 `gasLimit × maxFeePerGas`）、`value` 与 calldata。L2 数据费由协调端另行估算标明。
   - 原生转账、标准 ERC-20 转账/撤销、ERC-721/1155 `safeTransferFrom`、经核验的 Safe `execTransaction` 及规范 ABI 往返一致的标准合约调用（`approve`、`increaseAllowance`、`setApprovalForAll`、`transferFrom`、`safeTransferFrom(..., bytes)`、`safeBatchTransferFrom`）归类为 `verified`。
   - 仅命中 4 字节选择器提示（`selectorOnly`）或未知调用（`unknown`）必须要求单次明确**盲签同意**（`allowUnverifiedCalls = true`），并展示目标合约、主币 `value` 与原始 calldata。独立原始 RLP 导入拒绝通用 `contractCall`。
2. **签名原文与序列化：**
   - **Legacy (EIP-155)：** 原文 `RLP([nonce, gasPrice, gasLimit, to, value, data, chainId, 0, 0])`；已签交易将后缀替换为 `[2*chainId + 35 + yParity, r, s]`。
   - **Type-2 (EIP-1559)：** 原文 `0x02 || RLP([chainId, nonce, maxPriorityFeePerGas, maxFeePerGas, gasLimit, to, value, data, []])`；已签交易在空 `[]` 后附加 `yParity, r, s`。
   - 对原文求 Keccak-256 并以 secp256k1 ECDSA 签出规范低 S（`0 < s <= n/2`）。
3. **结果与验签：** 结果保留原字段并增加 `rawSigned` 与 `transactionHash`（`0x` + `Keccak256(rawSigned)`）。双方必须按规范 RLP 解码 `rawSigned`，拒绝 `v < 35` 与高 S，核对未签字段完全一致，恢复发送者地址并比对 `sender` 及哈希。

---

## 3. 预检、广播与终局性

- **预检：** 核对 `eth_chainId`、先查 `transactionHash` 是否已知、核验 `pending` nonce（或存在已验证同 nonce 待打包兄弟交易）、`pending` 余额覆盖总额、费用上限不低于最新块 `baseFeePerGas`，并经 `eth_call` 模拟（检测回滚及 ERC-20/Safe 返回 `false`）。
- **广播与终局：** 发送 `eth_sendRawTransaction` 并核对返回哈希；查询回执并对照区块哈希检测重组；优先使用节点 `finalized` 块标签，仅在节点显式不支持 `finalized` 标签（绝非超时/限流/同步中）时退回 `latest - finalityDepth`（至少 `64` 块）并在状态中记录依据。

---

## 4. 消息、结构化数据与 Safe Owner 签名

均使用 `kind = "messageResult"`，结果回传 `0x` + 65 字节 `r‖s‖v`（`v ∈ {27, 28}`）及 `messageDigest`：
- `eip191`（UTF-8 文本，≤ 64 KiB）与 `eip191-hex`（`0x` 十六进制字节，≤ 64 KiB）：摘要为 `Keccak256(0x19 || UTF8("Ethereum Signed Message:\n" + 字节长) || 消息字节)`。
- `eip712`（结构化 JSON 字符串，≤ 128 KiB）：严格校验类型、整数位宽与数组维度；若含 `domain.chainId` 必须等于当前链 ID，不含时须在审阅页提示。Safe owner 签名（`SafeTx`）须严格解码并拒绝气费退款与未审计 delegate call。
- 裸摘要签名 `eth_sign` 超出本协议范围，禁止支持。
