# Nabox 观察钱包离线签名协议标准 (NOSP-1)

[![协议版本](https://img.shields.io/badge/Protocol-NOSP--1-blue.svg)](spec/zh-CN/README.md)
[![开源协议](https://img.shields.io/badge/License-Apache--2.0-green.svg)](LICENSE)
[![Dart SDK](https://img.shields.io/badge/Dart%20SDK-v1.0.0-0175C2.svg)](packages/dart/README.md)

[English](README.md) | [简体中文](README.zh-CN.md)

面向观察钱包、冷钱包设备及多链离线签名器的开放、厂商中立离线签名标准（**Nabox Offline Signing Protocol v1 / NOSP-1**），配套正式 JSON Schema、跨语言一致性测试向量，以及零 Flutter 依赖的独立纯 Dart 参考 SDK。

---

## 协议架构

NOSP-1 定义了**在线协调端（观察钱包）**与**离线签名端（物理断网设备/冷钱包）**之间的确定性、失败关闭（fail-closed）交接规范。两端经由 `.nbsign` 本地文件或 `ur:nabox-signing` 单帧/分帧动态二维码传输完全一致的确定性 CBOR 字节流。

```mermaid
sequenceDiagram
    participant Online as 在线协调端（观察钱包）
    participant Wire as 离线交接载体（UR 二维码 / .nbsign CBOR）
    participant Offline as 离线签名端（断网持钥设备）

    Online->>Online: 1. 经本机可信节点查询链上状态<br/>2. 组装并冻结未签名请求<br/>3. 计算规范 JSON 的 requestId 与 digest
    Online->>Wire: 4. 编码为确定性 CBOR（.nbsign 或 ur:nabox-signing 分片）
    Wire->>Offline: 5. 扫码收集分帧或导入 .nbsign 文件
    Offline->>Offline: 6. 校验确定性 CBOR、摘要、网络身份与签名人<br/>7. 从原始交易字节独立还原金额/费用/动作<br/>8. 用户审阅后本地同步签名并自验
    Offline->>Wire: 9. 封装为已签 transactionResult / messageResult（继承 requestId）
    Wire->>Online: 10. 导回并对照原请求逐项验签
    Online->>Online: 11. 广播前预检链上状态，随后广播或回传给 DApp
```

### 核心安全原则

- **失败关闭的独立核验**：离线端绝不轻信在线端提供的显示标签、金额、手续费或 UTXO 金额提示。UTXO 金额和脚本必须从 `previousRaw` 重算；TRON 必须重新按 protobuf 序列化并与 `rawDataHex` 逐字节比对；EVM 必须按规范 RLP 与严格 ABI 重新解码；NERVE 必须从 `unsignedHex` 二进制体完整反解析。
- **包内严禁携带 RPC 路由与秘密**：网络对象只描述公开链身份（如 `eip155:1`、`tron:<genesisHash>`、`btc:mainnet`），禁止携带 RPC URL、认证令牌、私钥或助记词。
- **文件与二维码字节等价**：`.nbsign` 文件内容与 `ur:nabox-signing` 分帧重组后的载荷必须是完全一致的确定性 CBOR（RFC 8949 Section 4.2）。
- **严格边界与畸形输入防御**：强制限制单包 ≤ 256 KiB、嵌套深度 ≤ 20、map ≤ 128 项、数组 ≤ 4096 项、整数绝对值 ≤ `2^53 - 1`，并拒绝非规范 CBOR、尾部多余字节、重复键以及原型污染键（`__proto__`、`constructor`、`prototype`）。

---

## 支持的链与能力矩阵

| 链族 | 网络身份 (`networkId`) | 交易签名 | 消息签名 | 替换 / 专项能力 | 规范文档 |
| --- | --- | --- | --- | --- | --- |
| **EVM** | `eip155:<chainId>` | Legacy (EIP-155)、Type-2 (EIP-1559)、ERC-20/721/1155、合约调用、Safe `execTransaction`、批次（≤ 20） | `eip191`、`eip191-hex`、`eip712`（含 SafeTx） | 同 nonce 费用替换 | [中文](spec/zh-CN/chains/evm.md) / [EN](spec/en/chains/evm.md) |
| **TRON** | `tron:<64位创世块哈希>` | TRX (`TransferContract`)、TRC-20 及受支持的 `TriggerSmartContract` | `tron-v2`、`tron-v2-hex`、`tron-v1-hex` | DApp 有效期延长与原格式回传 | [中文](spec/zh-CN/chains/tron.md) / [EN](spec/en/chains/tron.md) |
| **Bitcoin** | `btc:mainnet` | 原生 UTXO (`utxo-transaction-v1`)：P2PKH、P2SH-P2WPKH、P2WPKH、P2TR | `btc-bip137`、`btc-bip322-simple` | BIP-125 完整 RBF、`btc-psbt`（≤ 20） | [中文](spec/zh-CN/chains/btc.md) / [EN](spec/en/chains/btc.md) |
| **Litecoin** | `ltc:mainnet` | 原生 UTXO：P2PKH、P2SH-P2WPKH、P2WPKH | `ltc-message`（BIP-137 Base64） | 仅冲突模式同输入候选 | [中文](spec/zh-CN/chains/ltc.md) / [EN](spec/en/chains/ltc.md) |
| **Dogecoin** | `doge:mainnet` | 原生 UTXO：P2PKH (`0x1e`) | `doge-message`（BIP-137 Base64） | 带信号完整 RBF / 无信号仅冲突 | [中文](spec/zh-CN/chains/doge.md) / [EN](spec/en/chains/doge.md) |
| **Bitcoin Cash** | `bch:mainnet` | 原生 UTXO：P2PKH（CashAddr/旧格式）、ForkID `0x41`、排除 CashTokens | `bch-message`（BIP-137 Base64） | 不支持同输入替换 | [中文](spec/zh-CN/chains/bch.md) / [EN](spec/en/chains/bch.md) |
| **FreeCash** | `fch:mainnet` | 原生 UTXO：P2PKH (`0x23`)、ForkID `0x41`、Schnorr 签名 | `fch-message`（BIP-137 十六进制） | 不支持同输入替换 | [中文](spec/zh-CN/chains/fch.md) / [EN](spec/en/chains/fch.md) |
| **TuringBitChain** | `tbc:mainnet` | 原生 UTXO：P2PKH、v10 交易头 txid、ForkID `0x41` | `tbc-message`（BIP-137 Base64） | 不支持同输入替换 | [中文](spec/zh-CN/chains/tbc.md) / [EN](spec/en/chains/tbc.md) |
| **Dash** | `dash:mainnet` | 原生 UTXO：P2PKH 付款、P2PKH/P2SH 收款 | — | 不支持同输入替换 | [中文](spec/zh-CN/chains/dash.md) / [EN](spec/en/chains/dash.md) |
| **NERVE** | `nerve:mainnet` | 原生 NVT `(9,1)` 及 NERVE 链上资产（`nerve-transaction`），零手续费 | — | 链原生二进制体 + 双 SHA-256 DER | [中文](spec/zh-CN/chains/nerve.md) / [EN](spec/en/chains/nerve.md) |
| **Solana / Sui / Aptos** | `sol:mainnet`、`sui:mainnet`、`aptos:mainnet` | — | `solana-message`、`sui-personal-message`、`aptos-sign-message` | Ed25519 离线消息签名 | [中文](spec/zh-CN/chains/ed25519-messages.md) / [EN](spec/en/chains/ed25519-messages.md) |

---

## 仓库目录结构

```text
nabox-offlinesigner/
├── spec/
│   ├── en/                    # 英文权威标准规范（RFC 2119）
│   ├── zh-CN/                 # 完整同步中文标准规范
│   └── schemas/               # 正式 JSON Schema（Draft 2020-12）
├── vectors/                   # 跨语言确定性一致性测试向量
└── packages/
    └── dart/                  # 纯 Dart 参考 SDK（`nabox_offline_signer`，零 Flutter 依赖）
```

---

## 快速开始（Dart SDK）

纯 Dart SDK 位于 [`packages/dart/`](packages/dart/README.md)，零 Flutter 依赖，提供两个库入口：

- `package:nabox_offline_signer/offline.dart` — **纯离线零网络入口**（不含任何 `package:http` 或 `dart:io` 依赖，提供包编解码、UR 分帧、离线审阅、同步签名、验签、ABI/Safe/PSBT 解码，以及面向 App 构建的高层门面 `OfflineSignerApp` 和 `SignerAddresses`）。
- `package:nabox_offline_signer/nabox_offline_signer.dart` — **完整入口**（在离线能力之上额外提供在线组包、链上预检、广播与终局性跟踪）。

### 快速构建简易离线签名器 App

直接使用 `OfflineSignerApp` 与 `SignerAddresses`，无需编写各链底层解析与签名胶水代码，即可串起「扫码 → 离线核验展示 → 本地签名 → 动态二维码回传」完整闭环：

```dart
import 'package:nabox_offline_signer/offline.dart';

final app = OfflineSignerApp();

// 1. Collect scanned UR QR frames (or call app.importFileBytes for `.nbsign` files)
final progress = app.scanQrFrame(scannedQrText);
if (progress.isComplete) {
  final request = progress.packet!;

  // 2. Match request.sender against local private keys (covers all 13 chains & BTC/LTC formats)
  final keyHex = SignerAddresses.findMatchingAccount(
    request,
    localPrivateKeysHex,
    privateKeyOf: (key) => key,
  );
  if (keyHex == null) {
    throw StateError('No local key matches ${request.sender}');
  }

  // 3. Re-derive and inspect raw transaction/message bytes offline for UI confirmation
  final summary = app.inspect(request);
  // Render summary.fields, summary.warnings, summary.requiresBlindSigning

  // 4. Sign synchronously offline, self-verify, and export UR QR frames + .nbsign bytes
  final signed = app.signAndExport(
    packet: request,
    privateKeyHex: keyHex,
    allowBlindSigning: summary.requiresBlindSigning, // only after explicit user consent
  );
  // Display signed.qrFrames in a QR carousel or save signed.cborBytes (signed.suggestedFilename)
  app.resetScanner();
}
```

- 3 页面最小 Flutter 离线签名器 App 开发指南：[`packages/dart/example/FLUTTER_SIGNER_APP_GUIDE.md`](packages/dart/example/FLUTTER_SIGNER_APP_GUIDE.md)
- 可运行的命令行离线签名器示例：[`packages/dart/example/simple_offline_signer_cli.dart`](packages/dart/example/simple_offline_signer_cli.dart)（执行 `dart run example/simple_offline_signer_cli.dart --demo`）
- 底层引擎调用示例：[`packages/dart/example/offline_signing_example.dart`](packages/dart/example/offline_signing_example.dart)

运行静态分析与全量测试：

```bash
cd packages/dart
dart pub get
dart analyze
dart test
```

---

## 规范文档与一致性验证

- 中文协议总览：[`spec/zh-CN/README.md`](spec/zh-CN/README.md)
- 英文权威规范：[`spec/en/README.md`](spec/en/README.md)
- 一致性测试要求：[`spec/zh-CN/conformance.md`](spec/zh-CN/conformance.md)
- JSON Schema 定义：[`spec/schemas/`](spec/schemas/)
- 跨语言测试向量：[`vectors/README.md`](vectors/README.md)

## 安全与开源协议

- 威胁模型与漏洞披露：[`SECURITY.md`](SECURITY.md)
- 贡献指南（新链提案 / 新语言 SDK）：[`CONTRIBUTING.md`](CONTRIBUTING.md)
- 采用 [Apache License 2.0](LICENSE) 开源协议。
