# TuringBitChain 主网离线签名规范 (NOSP-1)

- **网络身份：** `chain = "TBC"`、`family = "tbc"`、`networkId = "tbc:mainnet"`、`nativeSymbol = "TBC"`、`decimals = 6`。
- **支持地址：** 仅主网 `P2PKH`。`utxo-transaction-v1` 覆盖原生 TBC 转账，TBC FT/NFT 资产需各自的专用签名能力。

## 链参数与规则

- **交易参数（`utxo-transaction-v1`）：** `version = 10`（`0a000000` 小端）、`lockTime = 0`、`sequence = 0xffffffff`（`replaceable = false`）、`dust = 42`。
- **签名算法：** ForkID `0x41`（十进制 `"65"`）+ secp256k1 ECDSA（规范低 S DER + `0x41` + 压缩公钥置于 `scriptSig`）。
- **TBC `txid` 计算：** 前序交易与签名结果均按版本区分：
  - **`version >= 10`：** 对交易头 `txHeader` 求双 SHA-256 并反转字节得到小写 64 位 txid。`txHeader` 依次拼接：4 字节小端 `version`、4 字节小端 `lockTime`、4 字节小端输入数、4 字节小端输出数，以及三项 32 字节 SHA-256：① 按输入序拼接 `prevTxid(线序) || vout(u32 LE) || sequence(u32 LE)` 的 SHA-256；② 按输入序拼接各 `SHA256(scriptSig)` 的 SHA-256；③ 按输出序拼接 `amount(u64 LE) || SHA256(scriptPubKey)` 的 SHA-256。
  - **`version < 10`：** 完整原始交易字节双 SHA-256 后反转字节。
- **数据源与归档：** TBC REST（`utxo/address`、`txraw/txid`、`history/address`、`broadcasttx`）。不支持同输入替换；建议归档深度 `6` 次确认且须具备区块高度证据（缺失高度证据时可显示已确认但保留输入占用）。
- **消息签名（可选）：** `tbc-message` 使用 Bitcoin 消息前缀，产出 Base64 BIP-137 签名。
