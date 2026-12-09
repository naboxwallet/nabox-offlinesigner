# Changelog

## 1.0.0

- Initial standalone pure-Dart reference SDK release for the Nabox Offline Signing Protocol (NOSP-1).
- Dual entrypoints: `nabox_offline_signer.dart` (full) and `offline.dart` (strictly zero-HTTP air-gapped API).
- Full support for EVM, TRON, UTXO (BTC, LTC, DOGE, BCH, FCH, TBC, DASH), NERVE, BTC PSBT, Solana/Sui/Aptos message signing, and `statusReport`.
- Spec-compliant rejection of prototype-pollution map keys (`__proto__`, `constructor`, `prototype`) in packet and CBOR decoding.
