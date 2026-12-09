# Solana、Sui 与 Aptos 离线消息签名规范 (NOSP-1)

NOSP-1 为 **Solana**、**Sui** 与 **Aptos** 现有 Ed25519 账户提供断网消息签名与独立验签能力，统一使用 `kind = "messageResult"`。三条链的链上交易签名不在 NOSP-1 范围内。

---

## 1. Solana（`scheme = "solana-message"`）

- **网络身份：** `chain = "SOL"`、`family = "sol"`、`networkId = "sol:mainnet"`。
- **地址校验：** 规范 Base58 编码的 32 字节 Ed25519 公钥（解码 32 字节且重编码与原串一致）。
- **请求与结果：** 请求载荷 `{"text": "<精确 UTF-8 消息，1..65536 字节>"}`；直接对 UTF-8 原始字节做 Ed25519 签名；结果载荷 `{"text": ..., "signature": "<规范 Base58 64 字节签名>"}`（无 `messageDigest`）。

---

## 2. Sui（`scheme = "sui-personal-message"`）

- **网络身份：** `chain = "SUI"`、`family = "sui"`、`networkId = "sui:mainnet"`。
- **地址校验：** `^0x[0-9a-fA-F]{1,64}$`，规范化为小写 `0x` + 64 位前补零十六进制；由 32 字节 Ed25519 公钥导出规则为 `0x || hex(Blake2b-256(0x00 || pubKey))`。
- **摘要与签名：**
  ```text
  intentBytes = 0x03 || 0x00 || 0x00 || ULEB128(utf8Bytes.length) || utf8Bytes
  digest      = Blake2b-256(intentBytes)
  ```
  对 `digest` 做 Ed25519 签名，并将标准 97 字节信封 `0x00 || sig(64) || pubKey(32)` 编码为规范 Base64。
- **结果载荷：** `{"text": ..., "signature": "<Base64>", "messageDigest": "0x<64位小写摘要>"}`。验签须核对 97 字节格式、首字节 `0x00`、公钥导出地址等于 `sender`、`messageDigest` 一致及 Ed25519 验签通过。

---

## 3. Aptos（`scheme = "aptos-sign-message"`）

- **网络身份：** `chain = "Aptos"`、`family = "aptos"`、`networkId = "aptos:mainnet"`。
- **地址校验：** `^0x[0-9a-fA-F]{1,64}$`，规范化为小写 `0x` + 64 位前补零十六进制；由公钥导出规则为 `0x || hex(SHA3-256(pubKey || 0x00))`。
- **请求载荷（`payload.text`）：** ≤ 64 KiB 的 UTF-8 JSON 对象字符串，闭合标量键 `{"message", "nonce", "address"?, "application"?, "chainId"?}`（**必须拒绝重复键与嵌套容器**）：
  - `message`（必填）：非空字符串，≤ 16 KiB UTF-8。
  - `nonce`（必填）：非空单行字符串，≤ 256 字节（禁止 `\r`、`\n`、`U+0085`、`U+2028`、`U+2029`）。
  - `address`（可选）：非空单行字符串，≤ 66 字节；提供时必须与 `sender` 一致。
  - `application`（可选）：非空单行字符串，≤ 2048 字节。
  - `chainId`（可选）：整数，提供时必须为 `1`（Aptos 主网）。省略 `address` 或 `chainId` 时审阅页须向用户披露。
- **签名原文构造：**
  ```text
  APTOS
  [address: <address>]
  [application: <application>]
  [chainId: <chainId>]
  message: <message>
  nonce: <nonce>
  ```
- **结果载荷与验签：** 对 `UTF8(fullMessage)` 做 Ed25519 签名。由于 Aptos 地址为单向 SHA3-256 哈希无法从签名恢复公钥，结果必须附带公钥：
  ```json
  {
    "text": "<原 JSON 字符串>",
    "signature": "<128 位小写十六进制（64 字节）>",
    "publicKey": "<64 位小写十六进制（32 字节）>"
  }
  ```
  验签端须重新解析 `text`（拒绝重复键）、核对 `SHA3-256(publicKey || 0x00) == canonicalAddress(sender)`、重建 `fullMessage` 并通过 Ed25519 验签。
