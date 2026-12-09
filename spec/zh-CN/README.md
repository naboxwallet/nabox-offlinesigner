# Nabox 观察钱包离线签名协议规范 (NOSP-1)

- **协议版本：** `1`（`NOSP-1`）
- **当前状态：** 正式标准（v1.0.0）
- **规范语言：** [English (Normative)](../en/README.md) | [简体中文](README.md)
- **JSON Schema：** [`../schemas/`](../schemas/)
- **一致性测试向量：** [`../../vectors/`](../../vectors/)

## 1. 概述

**Nabox 观察钱包离线签名协议（NOSP-1）**定义在线协调端（观察钱包）与离线签名端（物理断网设备/冷钱包）之间的交接包格式、密码学绑定规则、离线传输载体（`.nbsign` 本地文件与 `ur:nabox-signing` 二维码）、独立核验规则及交易生命周期管理。

在线协调端仅凭公开地址和本机配置的可信链数据准备未签名请求；离线签名端在不联网的前提下独立解析并校验原始交易/消息字节，经用户明确授权后本地签名并自验；在线协调端导入结果后逐项核验原请求与链上状态，随后按原操作广播交易或将已签产物回传给发起方 DApp。

## 2. 规范用语

本文档中的**“必须（MUST）”**、**“禁止（MUST NOT）”**、**“应（SHOULD）”**、**“不应（SHOULD NOT）”**及**“可以（MAY）”**按 [RFC 2119](https://www.rfc-editor.org/rfc/rfc2119) 解释。

通信双方必须支持所用网络身份及签名方案（`scheme`）。批次交易、BTC PSBT、消息签名、同 nonce 或同输入替换交易等可选能力仅在通信双方均支持对应规范时启用。

## 3. 规范索引

### 核心规范

| 文档 | 内容范围 |
| --- | --- |
| [公共协议](common.md) | 角色与信任边界、v1 签名包信封、规范 JSON、确定性 CBOR、UR 二维码与 `.nbsign` 文件交接、资源上限、处理阶段、`statusReport`/`publicAccount` 及状态恢复规则。 |
| [UTXO 原生币交易格式](utxo.md) | 通用 `utxo-transaction-v1` 格式、选币与保守虚拟尺寸、手续费上下限、BIP-125 完整替换与仅冲突替换、输入占用及紧凑 ECDSA 消息签名。 |
| [一致性与互操作要求](conformance.md) | 强制合规检查矩阵、负向输入拒绝清单与跨语言测试向量验证流程。 |

### 逐链规范

| 链协议 | `family` | 网络身份 (`networkId`) | 交易方案 | 消息 / 专项方案 |
| --- | --- | --- | --- | --- |
| [EVM 系](chains/evm.md) | `evm` | `eip155:<chainId>` | `evm-transaction`（Legacy、Type-2、ERC-20/721/1155、合约调用、Safe `execTransaction`） | `eip191`、`eip191-hex`、`eip712`（含 SafeTx） |
| [TRON](chains/tron.md) | `tron` | `tron:<64位创世块哈希>` | `tron-transaction`（`TransferContract`、`TriggerSmartContract`） | `tron-v2`、`tron-v2-hex`、`tron-v1-hex` |
| [Bitcoin](chains/btc.md) | `btc` | `btc:mainnet` | `utxo-transaction-v1`（P2PKH、P2SH-P2WPKH、P2WPKH、P2TR） | `btc-bip137`、`btc-bip322-simple`、`btc-psbt` |
| [Litecoin](chains/ltc.md) | `ltc` | `ltc:mainnet` | `utxo-transaction-v1`（P2PKH、P2SH-P2WPKH、P2WPKH） | `ltc-message` |
| [Dogecoin](chains/doge.md) | `doge` | `doge:mainnet` | `utxo-transaction-v1`（P2PKH `0x1e`） | `doge-message` |
| [Bitcoin Cash](chains/bch.md) | `bch` | `bch:mainnet` | `utxo-transaction-v1`（P2PKH CashAddr/旧格式，ForkID `0x41`） | `bch-message` |
| [FreeCash](chains/fch.md) | `fch` | `fch:mainnet` | `utxo-transaction-v1`（P2PKH `0x23`，ForkID `0x41`，Schnorr） | `fch-message` |
| [TuringBitChain](chains/tbc.md) | `tbc` | `tbc:mainnet` | `utxo-transaction-v1`（P2PKH，v10 交易头 txid，ForkID `0x41`） | `tbc-message` |
| [Dash](chains/dash.md) | `dash` | `dash:mainnet` | `utxo-transaction-v1`（P2PKH 付款；P2PKH/P2SH 收款） | — |
| [NERVE](chains/nerve.md) | `nerve` | `nerve:mainnet` | `nerve-transaction`（NVT 及 NERVE 链上资产，零手续费） | — |
| [Solana / Sui / Aptos 消息](chains/ed25519-messages.md) | `sol`、`sui`、`aptos` | `sol:mainnet`、`sui:mainnet`、`aptos:mainnet` | — | `solana-message`、`sui-personal-message`、`aptos-sign-message` |

七条 UTXO 链（BTC、LTC、DOGE、BCH、FCH、TBC、DASH）共用 [UTXO 原生币交易格式](utxo.md)。标准 EVM 网络通过 `eip155:<chainId>` 区分并共用 [EVM 系协议](chains/evm.md)。

## 4. 版本演进与扩展原则

1. NOSP-1 信封顶层 `version` 固定为整数 `1`。解码器必须拒绝任何 `version != 1` 的数据包。
2. 在 v1 内新增链或签名类型必须使用独立 `scheme` 标识，禁止破坏现有方案的规范 JSON、确定性 CBOR 或摘要算法。
3. 未定义的顶层字段、`network` 字段或闭合字段集内的未知字段必须以**失败关闭（fail-closed）**原则拒绝。
