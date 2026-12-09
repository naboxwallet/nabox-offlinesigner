/// Strictly zero-network, air-gapped entrypoint for the Nabox Offline Signing
/// Protocol (NOSP-1) Dart SDK.
///
/// Importing this library guarantees zero `package:http` and zero `dart:io`
/// dependencies — ideal for cold wallets, air-gapped mobile signers, and
/// offline verification utilities.
library nabox_offline_signer.offline;

// High-level air-gap signer app facade & multi-chain address helpers
export 'src/app/offline_signer_app.dart';
export 'src/app/signer_addresses.dart';

// Core NOSP-1 envelope & models
export 'src/models/finality.dart';
export 'src/models/signing_network.dart';
export 'src/models/signing_packet.dart';

// Canonical CBOR, UR Bytewords QR framing, and handoff budget
export 'src/codec/handoff_budget.dart';
export 'src/codec/signing_packet_codec.dart';
export 'src/codec/ur_codec.dart';

// Pure-Dart crypto primitives
export 'src/crypto/base58.dart';
export 'src/crypto/btc_dapp_signer.dart';
export 'src/crypto/eip712_signer.dart';
export 'src/crypto/fch_address.dart';
export 'src/crypto/nerve_codec.dart';
export 'src/crypto/tbc_txid.dart';

// EVM strict ABI, contract call review, and SafeTx decoders
export 'src/evm/safe_abi.dart';
export 'src/evm/safe_multisend_deployments.dart';
export 'src/evm/wallet_abi.dart';
export 'src/evm/wallet_contract_call.dart';
export 'src/evm/wallet_safe_tx.dart';

// Pure-offline chain engines, PSBT, Ed25519/Aptos messages, and status reports
export 'src/engines/aptos_message.dart';
export 'src/engines/btc_psbt.dart';
export 'src/engines/ed25519_message.dart';
export 'src/engines/nerve_offline.dart';
export 'src/engines/offline_signing_engine.dart'
    show
        EvmReplacementFee,
        LegacyEvmTransactionReview,
        OfflineSigningEngine,
        reviewTronDappTransfer,
        walletActionNeedsBlindSigning,
        walletSigningTransactionHash,
        walletTronDappSignedTransaction,
        walletTronMessageDigest,
        walletTronMessageSignature,
        walletTronV1MessageScheme;
export 'src/engines/status_report.dart';
export 'src/engines/utxo_codec.dart';
export 'src/engines/utxo_offline.dart'
    show
        WalletReplacementFeeTooLow,
        WalletReplacementUnaffordable,
        WalletUtxoOffline;
