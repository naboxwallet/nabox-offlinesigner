# FreeCash Mainnet Profile (NOSP-1)

- **Network Identity:** `chain = "FCH"`, `family = "fch"`, `networkId = "fch:mainnet"`, `nativeSymbol = "FCH"`, `decimals = 8`.
- **Supported Address Types:** FreeCash mainnet `P2PKH` only, Base58Check version byte `0x23` (`F...`, 21-byte payload + 4-byte double-SHA256 checksum).

## Parameters & Rules

| Parameter | Value |
| --- | --- |
| Transaction scheme | `utxo-transaction-v1` (see [UTXO Format](../utxo.md)) |
| Transaction version | `2` |
| Lock time | `0` |
| Input sequence | `0xffffffff` (`replaceable = false`) |
| Dust threshold | `546` base units |
| Sighash | `SIGHASH_ALL \| SIGHASH_FORKID` (`0x41` / decimal `"65"`) |
| Signing algorithm | BCH-style ForkID digest committing prevout `amount` + **FCH transaction Schnorr** (`64-byte r \|\| s` + `0x41` sighash byte = `65` bytes; challenge `SHA256(r \|\| compressedPubKey \|\| digest)` with quadratic-residue `y` constraint). `scriptSig = <65-byte sig> <33-byte compressedPubKey>` |
| txid | `reverseBytes(doubleSHA256(serialized transaction))` |
| Data source | FreeCash APIP (`sn18/v1/cashValid` with `valid == true`, `owner == sender`, `type == "P2PKH"`, `birthHeight > 0`, coinbase maturity `bestHeight > birthHeight + 14400`; `sn2/v1/txByIds` for `previousRaw` & status; `sn18/v1/broadcastTx`) |
| Replacement mode | `unsupported` (out of scope) |
| Archival confirmation depth | `6` confirmations with canonical block height evidence |
| Message scheme (optional) | `fch-message` — UTF-8 message with Bitcoin prefix (`0x18 || "Bitcoin Signed Message:\n"`), BIP-137 compact ECDSA signature encoded as **lowercase hex without `0x`** (130 hex chars) |
