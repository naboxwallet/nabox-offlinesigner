# Dogecoin 主网离线签名规范 (NOSP-1)

- **网络身份：** `chain = "DOGE"`、`family = "doge"`、`networkId = "doge:mainnet"`、`nativeSymbol = "DOGE"`、`decimals = 8`（最小单位 koinu）。
- **支持地址：** 仅 Dogecoin 主网 `P2PKH`（Base58Check 版本字节 `0x1e`，`D...`）。
- **创世块哈希：** `1a91e3dace36e2be3bf030a65679fe821aa1d6ef92e7c9902eb318182c355691`。

## 链参数与规则

- **交易参数（`utxo-transaction-v1`）：** `version = 2`、`lockTime = 0`、新请求 `sequence = 0xfffffffd`（`replaceable = true`）、旧最终序列 `0xffffffff` 保持原字节、`dust = 1,000,000`（`0.01 DOGE`）、建议费率 `>= 10` koinu/byte。
- **签名与 txid：** 传统 P2PKH ECDSA `SIGHASH_ALL = 1`（规范低 S DER + 压缩公钥）；txid 为交易字节双 SHA-256 反字节显示。
- **替换与归档：** 原交易带 BIP-125 信号（`sequence <= 0xfffffffd`）时支持**完整替换（`full`）**，增量中继费 `10` koinu/byte；不带信号时采用**仅冲突模式（`conflictOnly`）**。经本地配置的 `/v1/doge/main` REST 数据源取证，建议归档深度 `60` 次确认。
- **消息签名（可选）：** `doge-message` 使用前缀 `0x19 || "Dogecoin Signed Message:\n"`，产出 Base64 BIP-137 签名。
