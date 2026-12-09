# FreeCash 主网离线签名规范 (NOSP-1)

- **网络身份：** `chain = "FCH"`、`family = "fch"`、`networkId = "fch:mainnet"`、`nativeSymbol = "FCH"`、`decimals = 8`。
- **支持地址：** 仅 FCH 主网 `P2PKH`（Base58Check 公钥哈希版本字节 `0x23`，`F...`）。

## 链参数与规则

- **交易参数（`utxo-transaction-v1`）：** `version = 2`、`lockTime = 0`、`sequence = 0xffffffff`（`replaceable = false`）、`dust = 546`。
- **签名与 txid：** ForkID `0x41`（十进制 `"65"`），BCH 风格摘要绑定 prevout 金额，使用 **FCH 交易 Schnorr 算法**（64 字节 `r‖s` 附加 `0x41` sighash 字节；挑战值 `SHA256(r‖compressedPubKey‖digest)` 及二次剩余 `y` 约束），`scriptSig` 放入 65 字节签名及 33 字节压缩公钥。txid 为双 SHA-256 反字节显示。
- **数据源与归档：** APIP `sn18/v1/cashValid`（校验 `valid=true`、`owner=sender`、`type=P2PKH`、`birthHeight>0` 及 coinbase 成熟度 `bestHeight > birthHeight + 14400`）、`sn2/v1/txByIds` 与 `sn18/v1/broadcastTx`。不支持同输入替换；建议归档深度 `6` 次确认。
- **消息签名（可选）：** `fch-message` 使用 Bitcoin 消息前缀，产出 BIP-137 紧凑 ECDSA 签名的**小写无 `0x` 前缀十六进制**（130 位）。
