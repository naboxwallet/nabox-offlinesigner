# Bitcoin Cash 主网离线签名规范 (NOSP-1)

- **网络身份：** `chain = "BCH"`、`family = "bch"`、`networkId = "bch:mainnet"`、`nativeSymbol = "BCH"`、`decimals = 8`。
- **支持地址：** 仅主网 `P2PKH`。导入可接收 `bitcoincash:` CashAddr（禁止大小写混用）或旧版 `1...` 格式，按锁定脚本比对，规范形式输出 CashAddr。

## 链参数与规则

- **交易参数（`utxo-transaction-v1`）：** `version = 2`、`lockTime = 0`、`sequence = 0xffffffff`（`replaceable = false`）、`dust = 546`、最大金额 `21,000,000 BCH`。组装与离线核验均必须排除携带 CashTokens 的输出。
- **签名与 txid：** BCH ForkID `SIGHASH_ALL | FORKID = 0x41`（十进制 `"65"`），按 BIP-143 风格摘要绑定真实 prevout 金额与 P2PKH scriptCode，以 secp256k1 ECDSA（规范低 S DER + `0x41` + 压缩公钥）填充 `scriptSig`。txid 为双 SHA-256 反字节显示。
- **广播预检与归档：** 主网 BCH REST v2 广播前逐输入查 `getTxOut(include_mempool=true)` 复核金额、脚本、确认数、coinbase 成熟度与非 CashToken 标记（或使用配置的主网 BCH RPC）。不支持同输入替换；建议归档深度 `6` 次确认。
- **消息签名（可选）：** `bch-message` 使用 Bitcoin 消息前缀，产出 Base64 BIP-137 签名。
