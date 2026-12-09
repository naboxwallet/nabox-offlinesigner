# NOSP-1 一致性与互操作测试规范

任何宣称兼容 **NOSP-1** 的钱包、冷签名设备、硬件固件或跨语言 SDK，均须满足下表全部强制要求，并通过 [`../../vectors/`](../../vectors/) 中的全部正负向一致性测试向量。

## 1. 强制检查矩阵

| 检查领域 | 通过条件 |
| --- | --- |
| **编码与交接** | 同一签名包经 `.nbsign` 文件、单帧 `ur:nabox-signing` 或分帧 `ur:nabox-signing/<序号>-<总数>` 传输后，字段、`requestId` 与 `digest` 必须完全一致。接收端必须支持乱序及相同重复帧，并能识别损坏 CRC-32、总数冲突、消息摘要冲突、超限与混合帧。 |
| **规范化与资源边界** | 编码器必须产出确定性 CBOR（定长、最短整数/长度、按编码字节长优先排序的 map 键）与规范 JSON（UTF-16 键序）。解码器必须拒绝非规范 CBOR、尾部字节、重复键、非字符串键、浮点数、超安全整数（`\|n\| > 2^53 - 1`）、深度 > 20、map > 128 项、数组 > 4096 项、非规范 `createdAt`、注入 `network.rpcUrl` 以及原型污染键（`__proto__`、`constructor`、`prototype`）。 |
| **交易绑定与独立核验** | 离线端必须从原始字节（`previousRaw`、`rawDataHex`、`unsignedHex`、RLP/ABI calldata 或 PSBT prevouts）独立还原收款人、金额、找零、费用与合约动作；发现篡改、串单或账户不匹配时必须中止。在线端验回须比对原请求的 `kind`、`requestId`、`createdAt`、`scheme`、`networkId`、`sender` 与未签内容。 |
| **密码学严格性** | 拒绝高 S 签名（强制 `s <= n / 2`）、非规范 DER、无 EIP-155 保护的旧版 EVM 交易（`v < 35`）、不安全 sighash、错误链 ID、公钥不匹配以及未经明确同意的未核验合约盲签。 |
| **链上执行与恢复** | 在线协调端仅经本机可信节点核验链身份（`eth_chainId`、TRON 创世块、UTXO 链/创世块、NERVE 链号 9），绝不信任包内字段。广播前持久化签名与本地计算的交易 ID；提交状态未知时优先查同一交易 ID；禁止在无链上终局或经字节证实的外花证据前释放已暴露任务的 nonce 或 outpoint 占用。 |
| **仅签名与 DApp 隔离** | `messageResult` 禁止被当作交易广播。签名结果仅交付给原发起方并保持原方法返回形状。 |
| **离线零网络边界** | 离线审阅、签名与验签接口必须为纯本地同步计算，禁止任何网络 I/O。 |

## 2. 跨语言测试向量清单

[`../../vectors/`](../../vectors/) 仅使用公开合成测试私钥生成，涵盖：
- `envelope_and_codec.json`：规范 JSON、`requestId`、`digest`、确定性 CBOR 十六进制、单帧与多帧 UR。
- `invalid_packets.json`：负向用例（篡改摘要、`rpcUrl` 注入、非规范 CBOR、尾部字节、重复键、`__proto__`/`constructor`/`prototype` 键、非规范时间、超限整数/嵌套、损坏 UR）。
- `evm_vectors.json`：EVM Legacy 与 Type-2 交易、ERC-20/721/1155、SafeTx、ABI 核验与盲签、`eip191` / `eip191-hex` / `eip712`。
- `tron_vectors.json`：TRX 与 TRC-20 交易、protobuf 校验、`tron-v2` / `tron-v2-hex` / `tron-v1-hex`。
- `utxo_vectors.json`：BTC（四类地址）、LTC、DOGE、BCH、FCH、TBC、DASH 交易、BIP-125 同输入替换与费率下限、BTC PSBT、`btc-bip137`、`btc-bip322-simple` 及各链消息签名。
- `nerve_vectors.json`：NERVE 原生 NVT 与自定义资产转账请求/结果。
- `ed25519_message_vectors.json`：`solana-message`、`sui-personal-message` 与 `aptos-sign-message`。
