# Dogecoin Mainnet Profile (NOSP-1)

- **Network Identity:** `chain = "DOGE"`, `family = "doge"`, `networkId = "doge:mainnet"`, `nativeSymbol = "DOGE"`, `decimals = 8` (base unit: koinu).
- **Supported Address Types:** Dogecoin mainnet `P2PKH` only (Base58Check version byte `0x1e`, `D...`).
- **Genesis Block Hash:** `1a91e3dace36e2be3bf030a65679fe821aa1d6ef92e7c9902eb318182c355691`.

## Parameters & Rules

| Parameter | Value |
| --- | --- |
| Transaction scheme | `utxo-transaction-v1` (see [UTXO Format](../utxo.md)) |
| Transaction version | `2` |
| Lock time | `0` |
| New request sequence | `0xfffffffd` (`replaceable = true`, BIP-125 opt-in) |
| Legacy request sequence | `0xffffffff` (`replaceable = false`, preserved verbatim) |
| Dust threshold | `1,000,000` koinu (`0.01 DOGE`) |
| Recommended min fee rate | `>= 10` koinu/byte |
| Sighash | `SIGHASH_ALL` (`1`) — legacy P2PKH ECDSA (`<DER || 0x01> <compressedPubKey>`) |
| txid | `reverseBytes(doubleSHA256(serialized transaction))` |
| Replacement mode | `full` when original `unsignedRaw` signals (`sequence <= 0xfffffffd`, incremental relay rate `10` koinu/byte); `conflictOnly` when original is final (`0xffffffff`) |
| Evidence source | `/v1/doge/main` UTXO REST endpoint (verified against genesis block `blocks/0`) |
| Archival confirmation depth | `60` confirmations with canonical block evidence |
| Message scheme (optional) | `doge-message` — UTF-8 message with prefix `0x19 || "Dogecoin Signed Message:\n"`, BIP-137 compact ECDSA signature encoded as **Base64** |
