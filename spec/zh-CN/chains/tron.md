# TRON 主网离线签名规范 (NOSP-1)

- **网络身份：** `chain = "TRON"`、`family = "tron"`、`networkId = "tron:00000000000000001ebf88508a03865c71d452e25f4d51194196a1d22b6653dc"`（TRON 主网创世块哈希）。
- **原生资产：** `TRX`，精度 `6`，最小单位 `sun`。
- **地址编码：** 包内 `sender` 使用 TRON Base58Check（`T...`）；原生合约字段可使用 `41` 开头的 21 字节十六进制，比对时统一按 21 字节地址载荷比较。
- **Schema：** [`tron-transaction.schema.json`](../../schemas/tron-transaction.schema.json)。

---

## 1. 组装与交易字段（`scheme = "tron-transaction"`）

1. 经本机可信节点核验创世块（`getblockbynum(0)`）、链参数（带宽费、能量费、新账户激活费）及付款人默认单签 Owner 权限（`id == 0`、`threshold == 1`、单键等于 `sender`）。拒绝多签与 Active 权限。
2. 仅支持单合约的 `TransferContract`（原生 TRX 转账）与 `TriggerSmartContract`（TRC-20 转账/撤销及受支持合约调用，`0 < fee_limit <= 15,000,000,000` sun，禁止附带 TRC-10 `call_token_value`/`token_id`）。
3. 每笔包含：`rawData`（闭合键 `ref_block_bytes`、`ref_block_hash`、`expiration`、`timestamp`、`contract` 及可选 `fee_limit`、`data`（≤ 256 字节 memo）、`ref_block_num`，整数统一转规范十进制字符串）、小写无前缀 `rawDataHex`、`bandwidthPrice`（>0）与 `accountActivationFee`（≥0）。
4. **交接有效期策略：** 钱包内组装交易应设为 `timestamp + 15 分钟` 并重算 `rawDataHex`；DApp 交易剩余不足 `10 分钟` 时，可在签名前延长至 `max(now, timestamp) + 15 分钟`，重新序列化、展示新旧到期时间并提示 `txID` 将改变，经用户确认后交接。

---

## 2. 离线核验、签名与验回

1. 本地按 TRON protobuf 重新编码 `rawData` 并与 `rawDataHex` 逐字节比对；校验 `expiration > timestamp`、`expiration - timestamp <= 24 小时`、`timestamp <= now + 5 分钟`，签名前须满足 `expiration > now`。
2. 费用上限：`maximumFee = fee_limit + (rawDataBytes.length + 70) × bandwidthPrice + accountActivationFee`。合约调用按统一严格 ABI / 盲签策略解码并以 TRON Base58Check 展示地址。
3. 交易哈希 `txID = SHA256(rawDataHex 字节)`（小写无前缀 64 位十六进制），以 secp256k1 ECDSA 签出 65 字节 `r‖s‖recoveryId`（尾字节 `00` 或 `01`），结果增加 `transactionHash` 与单元素 `signature` 数组。验回须重算 `txID` 并恢复比对 `sender`。

---

## 3. 预检、广播与 DApp 回传

- 广播前重查创世块、Owner 权限、链上时间有效期、带宽/激活费上涨、TAPOS 引用块（`ref_block_bytes`/`ref_block_hash`）、合约常量模拟与 TRX 余额；经 `/wallet/broadcasttransaction` 提交原 `raw_data`、`raw_data_hex`、`txID`、`signature`；经 `/walletsolidity/*` 判定 `finalized`。
- DApp `tron_signTransaction` 返回原 DApp 交易对象并更新 `raw_data.expiration`、`raw_data_hex`、`txID`、`signature`。

---

## 4. 消息签名（`kind = "messageResult"`）

结果回传 `0x` + 65 字节 `r‖s‖v`（`v ∈ {27, 28}`）与 `messageDigest`：
- `tron-v2`（UTF-8 文本，≤ 64 KiB）与 `tron-v2-hex`（`0x` 十六进制，≤ 64 KiB）：`Keccak256(0x19 || UTF8("TRON Signed Message:\n" + 字节长) || 消息字节)`。
- `tron-v1-hex`（非空 `0x` 十六进制，仅 DApp 兼容）：`Keccak256(0x19 || UTF8("TRON Signed Message:\n32") || 消息字节)`。
