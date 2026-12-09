# Bitcoin 主网离线签名规范 (NOSP-1)

- **网络身份：** `chain = "BTC"`、`family = "btc"`、`networkId = "btc:mainnet"`、`nativeSymbol = "BTC"`、`decimals = 8`（最小单位 satoshi）。
- **支持地址类型：** `P2PKH`（`1...`）、`P2SH-P2WPKH`（`3...`）、`P2WPKH`（`bc1q...`）与 `P2TR` 密钥路径（`bc1p...`）。禁止大小写混用 Bech32/Bech32m。脚本映射必须由地址和密钥独立重算。
- **创世块哈希（替换取证校验）：** `000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f`。

---

## 1. 原生币转账（`scheme = "utxo-transaction-v1"`）

遵循 [UTXO 原生币交易格式](../utxo.md)：
- **参数：** `version = 2`、`lockTime = 0`、新请求 `sequence = 0xfffffffd`（`replaceable = true`）、旧已暴露最终序列 `0xffffffff` 保持原字节、`dust = 546` sat、最大金额 `21,000,000 BTC`。
- **资产风险确认：** 必须包含 `nativeOnlyAcknowledged = true`，在线与离线界面均需明确提示普通 BTC 交易不验证铭文/符文归属。
- **签名算法：**
  - `P2PKH`：传统 ECDSA `SIGHASH_ALL=1`，`scriptSig = <DER||0x01> <compressedPubKey>`。
  - `P2WPKH`：BIP-143 ECDSA `SIGHASH_ALL=1`，`witness = [<DER||0x01>, <compressedPubKey>]`。
  - `P2SH-P2WPKH`：BIP-143 ECDSA `SIGHASH_ALL=1`，`scriptSig = <push(witnessProgram)>`，`witness = [<DER||0x01>, <compressedPubKey>]`。
  - `P2TR`：BIP-341 密钥路径 + BIP-340 Schnorr + `SIGHASH_DEFAULT=0`（BIP-86 tweaked key），`witness = [<64字节签名>]`。
- **txid：** 去除 witness 后交易序列化双 SHA-256 并反字节显示。
- **同输入替换与归档：** 完整 BIP-125 替换（增量费率 `1` sat/vB，Esplora 取证或通过配置注入的外部 Esplora 地址），建议归档深度 `6` 次确认。

---

## 2. DApp 消息签名（`kind = "messageResult"`）

| `scheme` | 支持地址 | 算法与编码 |
| --- | --- | --- |
| `btc-bip137` | P2PKH、P2SH-P2WPKH、P2WPKH（**拒绝 P2TR**） | `\x18Bitcoin Signed Message:\n` + CompactSize + UTF-8 双 SHA-256，65 字节 BIP-137 紧凑签名 **Base64** |
| `btc-bip322-simple` | P2WPKH、P2TR | BIP-322 tagged hash 构造虚拟 `to_spend`/`to_sign`，序列化 witness 栈 **Base64** |

---

## 3. DApp PSBT 签名（`kind = "messageResult"`，`scheme = "btc-psbt"`）

1. **请求载荷（`payload.text`）：** UTF-8 JSON 字符串（闭合键 `psbts`、`options`、`previous`）：
   - `psbts`：1..20 个小写十六进制 PSBT 字符串的有序数组。
   - `options`：与 `psbts` 等长的签名选项数组，禁止传入 `reviewDigest` 或 `trustedPrevouts`。
   - `previous`：键为 64 位小写 txid、值为完整前序交易小写十六进制的映射，必须**精确覆盖**全部 PSBT 输入引用的唯一前序交易。
2. **离线核验：** 为每个输入校验前序交易 txid、vout、真实金额与脚本并交叉比对 PSBT UTXO；拒绝无本账户需签输入的 PSBT；仅允许非 Taproot `SIGHASH_ALL` 与 Taproot 密钥路径 `DEFAULT/ALL`，禁止脚本路径和禁用 tweak；检验 `输入总额 >= 输出总额` 并展示混合输入、全部输出、找零与费用。
3. **结果载荷：** `payload.signature` 为有序已签 PSBT 十六进制数组的 JSON 字符串；`payload.messageDigest = sha256(CanonicalJSON({"network": "btc:mainnet", "scheme": "btc-psbt", "text": text}))`。在线端核验每笔未签交易骨架完全一致后，按原调用返回单个字符串或数组给 DApp。
