# Litecoin Mainnet Profile (NOSP-1)

- **Network Identity:** `chain = "LTC"`, `family = "ltc"`, `networkId = "ltc:mainnet"`, `nativeSymbol = "LTC"`, `decimals = 8` (base unit: litoshi).
- **Supported Address Types:** Litecoin mainnet `P2PKH`, `P2SH-P2WPKH`, and `P2WPKH` (`ltc1...`, mixed-case rejected). Taproot (`P2TR`) is NOT enabled in NOSP-1 for Litecoin.
- **Genesis Block Hash:** `12a765e31ffd4059bada1e25190f6e98c99d9714d334efa41a195a7e7e04bfe2`.

## Parameters & Rules

| Parameter | Value |
| --- | --- |
| Transaction scheme | `utxo-transaction-v1` (see [UTXO Format](../utxo.md)) |
| Transaction version | `2` |
| Lock time | `0` |
| Input sequence | `0xffffffff` (`replaceable = false`) |
| Dust threshold | `546` base units |
| Sighash | `SIGHASH_ALL` (`1`) only |
| txid | `reverseBytes(doubleSHA256(non-witness serialized transaction))` |
| Replacement mode | `conflictOnly` (Litecoin Core defaults `DEFAULT_ENABLE_REPLACEMENT = false`; candidate is refused if original or any sibling is visible on the configured UTXO endpoint) |
| Evidence source | `/v1/ltc/main` UTXO REST endpoint (verified against genesis block `blocks/0`) |
| Archival confirmation depth | `24` confirmations with canonical block evidence |
| Message scheme (optional) | `ltc-message` — UTF-8 message with prefix `0x19 || "Litecoin Signed Message:\n"`, BIP-137 compact ECDSA signature encoded as **Base64** |

- **Signing:** P2PKH uses legacy ECDSA in `scriptSig`; native and nested SegWit use BIP-143 digest and ECDSA witness (with redeem program push in `scriptSig` for `P2SH-P2WPKH`). Strict canonical low-S DER is mandatory.
