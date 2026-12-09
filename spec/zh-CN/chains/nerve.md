# NERVE 主网离线签名规范 (NOSP-1)

- **网络身份：** `chain = "NERVE"`、`family = "nerve"`、`networkId = "nerve:mainnet"`、`nativeSymbol = "NVT"`、`decimals = 8`。
- **链号与资产：** 固定链号 `9`；原生 NVT 资产编号为 `(9, 1)`（精度 8）；其他链上资产以 `(assetChainId, assetId)`（各 `uint16`，`1..65535`）标识并按本地可信配置展示。本规范覆盖 NERVE 主网单输入单输出普通资产转账（`type = 2`，零手续费）；其他链与历史格式禁止在此规范下签署。
- **Schema：** [`nerve-transaction.schema.json`](../../schemas/nerve-transaction.schema.json)。

---

## 1. 地址格式

地址为 `"NERVEe" + Base58(23 字节地址载荷 || 1 字节异或校验)`：
- 载荷：`09 00`（小端 uint16 链号 9）+ 1 字节类型（`0x01` 普通账户，付款人必须为 `1`；`0x03` 多签地址，仅允许收款人）+ 20 字节地址哈希（普通账户为压缩公钥 `HASH160`）。
- 校验字节：前 23 字节逐字节异或。重编码必须与原地址串完全一致。

---

## 2. 线缆格式与二进制结构（`scheme = "nerve-transaction"`）

每包仅含一笔（`transactions.length == 1`、`transactionCount == 1`）：
- 请求条目（闭合键）：`{"unsignedHex": "<小写十六进制，≤ 4096 字节>"}`。
- 结果条目（闭合键）：`{"unsignedHex": ..., "rawSigned": "<≤ 8192 字节>", "transactionHash": "<64 位小写十六进制>"}`。

`unsignedHex` 按小端序与规范 CompactSize varint 依次编码：
1. `type`（u16 LE = `2`）、`time`（u32 LE Unix 秒）、`remark`（带长度有效 UTF-8，0..200 字节）、`txData`（空 `0x00`）。
2. `coinData`（带长度字节串）：输入数 `1`、长度前缀 23 字节付款地址、u16 LE `assetChainId`、`assetId`、32 字节小端正金额、长度前缀 8 字节 `nonce`（来自 `getAccountBalance([9, assetChainId, assetId, sender])` 左补零至 8 字节）、锁标志 `0x00`；输出数 `1`、长度前缀 23 字节收款地址、相同资产编号与等额金额、8 字节小端锁时间 `0`。离线端必须拒绝任何尾部字节、隐藏输出或修改资产/金额/锁条件。

---

## 3. 签名、验回与广播

- 摘要与哈希：`transactionHash = doubleSHA256(unsignedBytes)`。
- 签名体：`sigStruct = varBytes(33 字节压缩公钥) || varBytes(规范低 S DER 签名)`；`rawSigned = unsignedBytes || varBytes(sigStruct)`。
- 验回：核对 `rawSigned` 前缀等于 `unsignedBytes`、无尾部字节、公钥导出地址等于 `sender`、规范低 S DER 验签通过且 `transactionHash` 匹配。
- 在线预检与广播：经 `getBestBlockHeader([9])` 核验主网节点；先查 `getTx([9, hash])`，再复查 `getAccountBalance` 核对 nonce 与余额；发送 `broadcastTx([9, rawSigned])` 并核对 `value == true` 及返回哈希；当 `bestHeight - blockHeight >= 20` 时标记 `finalized`。
