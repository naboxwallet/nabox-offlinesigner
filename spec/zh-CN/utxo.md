# NOSP-1 UTXO 原生币离线交易格式

BTC、LTC、DOGE、BCH、FCH、TBC、DASH 七条 UTXO 链的原生币转账共用此格式（`scheme = "utxo-transaction-v1"`）。各链网络身份、地址规则、签名算法、txid、替换策略与归档深度见[逐链规范](README.md#逐链规范)。BTC DApp 的 PSBT 另走 `btc-psbt` 方案（见 [Bitcoin](chains/btc.md)）。

---

## 1. 组装与线缆结构

1. **输入发现与验证：** 规范化付款与收款地址；从本机 HTTPS 数据源查询未花费候选，排除已花、未确认、coinbase（或未成熟 coinbase）、已知携带其他资产（铭文、符文、Ordinals、CashTokens、FT/NFT）及被本地活动任务/墓碑占用的 outpoint（键 `networkId|txid|vout`）。候选按 `amountHint` 降序、`txid` 升序、`vout` 升序确定性排序。查询每笔候选输入的前序交易原文 `previousRaw`，按链规则重算 txid，按 `vout` 读取真实金额与 `scriptPubKey`，拒绝 CashToken 输出并核对脚本归属 `sender`。
2. **选币、输出与保守尺寸：**
   - 单笔 `1..16` 个输入，批内不得重复花费同一 outpoint。
   - 单笔 `1..2` 个输出：`outputs[0]` 为收款（`>= chainDust`），`outputs[1]` 若存在为返回 `sender` 脚本的找零（`>= chainDust`）；低于 `chainDust` 的找零并入 `fee`。
   - 保守虚拟尺寸：`virtualSize = 12 + 输入数 × 每输入尺寸 + 2 × 43 = 98 + 输入数 × 每输入尺寸`，其中 `p2pkh=149`、`p2sh-p2wpkh=92`、`p2wpkh=69`、`p2tr=58`。
   - `feeRate` 取 `1..1,000,000`；最低费 `minimumFee = virtualSize × feeRate`；实际费用 `fee = sum(inputs) - sum(outputs)` 必须满足 `minimumFee <= fee <= minimumFee + chainDust`。
   - 单份 `previousRaw` 不得超过 `96 KiB`；全额发送（`sendAll` / MAX）仅限单笔请求。
3. **交易字段（`scheme = "utxo-transaction-v1"`）：** 十六进制字段均小写无 `0x` 前缀，`payload` 仅允许 `{transactions, transactionCount, btcReplacementOf}` 且 `transactionCount == transactions.length`。

| 字段 | 规则 |
| --- | --- |
| `inputs[]` | 闭合键 `{txid, vout, amount, scriptPubKey, previousRaw}` |
| `outputs[]` | 闭合键 `{amount, scriptPubKey}`；首项为收款，第二项若存在为找零 |
| `to`、`amount`、`fee` | 规范收款地址、最小单位收款量与实际手续费（均为十进制字符串） |
| `feeRate`、`virtualSize` | 费率与保守估算虚拟尺寸（十进制字符串） |
| `lockTime`、`replaceable`、`sighash` | `lockTime="0"`；`replaceable` 为布尔值（新 BTC/DOGE 为 `true` / `0xfffffffd`，其余为 `false` / `0xffffffff`，旧已暴露 BTC/DOGE 最终序列按原字节核验）；`sighash` 为 `"0"`（BTC P2TR）、`"1"`（BTC/LTC/DOGE/DASH 非 Taproot）或 `"65"`（`0x41`，BCH/FCH/TBC） |
| `unsignedRaw` | 无 scriptSig 与 witness 的规范未签名序列化字节 |
| `assetProtection`、`nativeOnlyAcknowledged`、`publicKeyHex` | `assetProtection="unverified"`；BTC 必须包含 `nativeOnlyAcknowledged=true`；可选 `publicKeyHex` 须为 33 字节压缩公钥且与 `sender` 匹配 |
| `rawSigned`、`transactionHash` | **仅结果包存在**。已签原文与按链重算的 txid |

---

## 2. 离线核验、签名与验回

- **离线复核：** 严格反序列化每份 `previousRaw` 并按链重算 txid，检查 `vout`、金额、原锁定脚本、地址归属、重复输入、收款、找零及准确费用范围，重建未签名交易并与 `unsignedRaw` 逐字节比对。若含 `btcReplacementOf`，须校验其为同链非嵌套的根请求且有序输入完全一致、交易体不同。
- **本地签名与自验：** 校验私钥归属 `sender`，按链规定算法与 sighash 逐输入签名，仅写入允许的 `scriptSig` 或 `witness`，生成 `transactionResult` 并立即自验。
- **结果验签：** 去除 `rawSigned` 的解锁脚本与 witness 后必须与 `unsignedRaw` 逐字节一致；ECDSA 强制规范低 S DER（`s <= n/2`），BTC P2TR 强制 64 字节 BIP-340 Schnorr，FCH 强制 64 字节 Schnorr + `0x41`；逐输入验签并按链重算 `transactionHash`。

---

## 3. 输入占用与同输入替换（RBF / 仅冲突）

| 链 | 原交易序列 | 替换模式 | 增量中继费率 | 取证来源 | 归档深度 |
| --- | --- | --- | --- | --- | --- |
| `btc` | 任意（全量 RBF） | `full` | `1` sat/vB | Esplora 兼容端点（本机端点或外部注入的取证 URL） | `6` |
| `doge` | `<= 0xfffffffd` | `full` | `10` koinu/B | `/v1/doge/main` UTXO REST | `60` |
| `doge` | `>= 0xfffffffe` | `conflictOnly` | — | `/v1/doge/main` UTXO REST | `60` |
| `ltc` | 任意 | `conflictOnly` | — | `/v1/ltc/main` UTXO REST | `24` |
| `bch`、`fch`、`tbc`、`dash` | 任意 | `unsupported` | — | — | `6`（`dash` 为 `24`） |

- **精确 BIP-125 最低加价（`full` 模式）：** 候选必须同时满足总费用不低于家族最高总费用加 `增量费率 × 候选虚拟大小上限`（规则 3、4），且 `floor(候选费 × 1000 / 候选大小上限) > floor(成员费 × 1000 / 成员大小下限)`（规则 6）。已签成员取精确 `ceil(weight / 4)`；未签成员按 ECDSA 最短 `67` 字节（P2TR `64`）估算下界；候选按 ECDSA 最长 `72` 字节（P2TR `64`）估算上界。
- **候选包限制：** 携带 `btcReplacementOf` 的候选请求必须为单笔且 CBOR 建议不超过 `120 KiB`（为已签结果留出 8 KiB 以适配 128 KiB 扫码上限）。`conflictOnly` 模式下若在线源已能观察到原交易或任何兄弟交易，预检必须拒绝广播。

---

## 4. 紧凑 ECDSA 消息签名

支持紧凑 ECDSA 消息签名的 UTXO 链（`btc-bip137`、`ltc-message`、`doge-message`、`bch-message`、`fch-message`、`tbc-message`）使用 `kind = "messageResult"`：
- 请求载荷：`{"text": "<精确 UTF-8 原文>"}`（非空，≤ 64 KiB）。
- 结果载荷（闭合键）：`{"text": ..., "signature": ..., "messageDigest": sha256(CanonicalJSON({"network": networkId, "scheme": scheme, "text": text}))}`。
- 签名摘要：`doubleSHA256(链消息前缀 || CompactSize(字节长) || UTF8字节)`，其中 BTC/BCH/FCH/TBC 前缀为 `0x18 || "Bitcoin Signed Message:\n"`，LTC 为 `0x19 || "Litecoin Signed Message:\n"`，DOGE 为 `0x19 || "Dogecoin Signed Message:\n"`。
- 产出 65 字节 BIP-137 紧凑签名（禁止 P2TR 使用 BIP-137），BTC/LTC/DOGE/BCH/TBC 编码为 Base64，FCH 编码为小写无前缀十六进制。
