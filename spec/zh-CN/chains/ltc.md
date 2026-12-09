# Litecoin 主网离线签名规范 (NOSP-1)

- **网络身份：** `chain = "LTC"`、`family = "ltc"`、`networkId = "ltc:mainnet"`、`nativeSymbol = "LTC"`、`decimals = 8`。
- **支持地址：** Litecoin 主网 `P2PKH`、`P2SH-P2WPKH`、`P2WPKH`（`ltc1...`，禁止大小写混用）；不支持 Taproot。
- **创世块哈希：** `12a765e31ffd4059bada1e25190f6e98c99d9714d334efa41a195a7e7e04bfe2`。

## 链参数与规则

- **交易参数（`utxo-transaction-v1`）：** `version = 2`、`lockTime = 0`、`sequence = 0xffffffff`（`replaceable = false`）、`dust = 546`、仅 `SIGHASH_ALL = 1`。
- **签名与 txid：** P2PKH 使用传统 ECDSA/scriptSig；原生与嵌套 SegWit 使用 BIP-143 摘要及 ECDSA witness（强制规范低 S DER）。txid 为去 witness 交易字节双 SHA-256 反字节显示。
- **替换与归档：** 同输入替换采用**仅冲突模式（`conflictOnly`）**（Litecoin Core 默认关闭替换），经本地配置的 `/v1/ltc/main` REST 数据源核验创世块与花费状态，原交易或任一兄弟交易可见时拒绝广播。建议归档深度 `24` 次确认。
- **消息签名（可选）：** `ltc-message` 使用前缀 `0x19 || "Litecoin Signed Message:\n"`，按 [UTXO 消息格式](../utxo.md#4-紧凑-ecdsa-消息签名)产出 Base64 BIP-137 签名。
