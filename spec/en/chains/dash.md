# Dash Mainnet Profile (NOSP-1)

- **Network Identity:** `chain = "DASH"`, `family = "dash"`, `networkId = "dash:mainnet"`, `nativeSymbol = "DASH"`, `decimals = 8` (base unit: duff).
- **Supported Address Types:**
  - **Sender (`sender`):** Dash mainnet `P2PKH` only (`X...`, Base58Check version byte `0x4c`). Dash `P2SH` (`7...`) MUST be rejected as a sender because single-key watch-only signing does not sign arbitrary P2SH scripts and Dash has no SegWit wrapper.
  - **Recipient (`to`):** Dash mainnet `P2PKH` (`X...`) or `P2SH` (`7...`).

## Parameters & Rules

| Parameter | Value |
| --- | --- |
| Transaction scheme | `utxo-transaction-v1` (see [UTXO Format](../utxo.md)) |
| Transaction version | `2` |
| Lock time | `0` |
| Input sequence | `0xffffffff` (`replaceable = false`) |
| Dust threshold | `546` duffs (`(34 + 148) * 3000 duff/kB`) |
| Sighash | `SIGHASH_ALL` (`1`) — legacy P2PKH ECDSA (`<DER || 0x01> <compressedPubKey>`) |
| txid | `reverseBytes(doubleSHA256(serialized transaction))` |
| Data source | `/v1/dash/main` UTXO REST endpoint (`name == "DASH.main"`) or configured Dash JSON-RPC HTTPS endpoint |
| Replacement mode | `unsupported` (Dash Core has no RBF and no spender lookup is wired) |
| Archival confirmation depth | `24` confirmations (~1 hour at 2.5-minute target block interval) with canonical block evidence |
| Message signing | Not enabled in NOSP-1 (`messageSchemes` is empty) |
