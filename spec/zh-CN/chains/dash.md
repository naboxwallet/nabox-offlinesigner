# Dash 主网离线签名规范 (NOSP-1)

- **网络身份：** `chain = "DASH"`、`family = "dash"`、`networkId = "dash:mainnet"`、`nativeSymbol = "DASH"`、`decimals = 8`（最小单位 duff）。
- **支持地址：**
  - **付款地址（`sender`）：** 仅限 Dash 主网 `P2PKH`（`X...`，Base58Check 版本字节 `0x4c`）。Dash `P2SH`（`7...`）禁止作为付款人（单钥观察签名不支持任意 P2SH 脚本且 Dash 无 SegWit 封装）。
  - **收款地址（`to`）：** 支持 Dash 主网 `P2PKH`（`X...`）或 `P2SH`（`7...`）。

## 链参数与规则

- **交易参数（`utxo-transaction-v1`）：** `version = 2`、`lockTime = 0`、`sequence = 0xffffffff`（`replaceable = false`）、`dust = 546` duff。
- **签名与 txid：** 传统 P2PKH ECDSA `SIGHASH_ALL = 1`（规范低 S DER + 压缩公钥）；txid 为交易字节双 SHA-256 反字节显示。
- **数据源、替换与归档：** `/v1/dash/main` UTXO REST（校验 `name == "DASH.main"`）或本机配置的 Dash JSON-RPC HTTPS 数据源。不支持同输入替换（Dash Core 无 RBF 且未接入花费者查询）。建议归档深度 `24` 次确认（2.5 分钟出块，约 1 小时）。
- **消息签名：** NOSP-1 暂未启用 Dash 消息签名方案。
