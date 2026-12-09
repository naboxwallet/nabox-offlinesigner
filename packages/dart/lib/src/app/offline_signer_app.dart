import 'dart:convert';
import 'dart:typed_data';

import '../codec/handoff_budget.dart';
import '../codec/signing_packet_codec.dart';
import '../evm/wallet_safe_tx.dart';
import '../models/signing_network.dart';
import '../models/signing_packet.dart';
import '../engines/aptos_message.dart';
import '../engines/btc_psbt.dart';
import '../engines/offline_signing_engine.dart';
import 'signer_addresses.dart';

/// Structured error raised by [OfflineSignerApp] with machine-readable [code]
/// values suitable for localized UI error messages.
class OfflineSignerException implements Exception {
  const OfflineSignerException(this.code, this.message);

  final String code;
  final String message;

  @override
  String toString() => 'OfflineSignerException($code: $message)';
}

/// Progress snapshot emitted when scanning animated `ur:nabox-signing` QR codes.
class OfflineScanProgress {
  const OfflineScanProgress({
    required this.accepted,
    required this.receivedCount,
    required this.totalCount,
    required this.isComplete,
    this.packet,
  });

  /// `true` if this scanned frame contributed a new fragment.
  final bool accepted;
  final int receivedCount;
  final int? totalCount;
  final bool isComplete;

  /// Populated when [isComplete] is `true`.
  final WalletSigningPacket? packet;

  double get progress =>
      totalCount == null || totalCount == 0 ? 0.0 : receivedCount / totalCount!;
}

/// One UI-ready key/value row for an offline confirmation screen.
class OfflineReviewField {
  const OfflineReviewField({
    required this.key,
    required this.label,
    required this.value,
    this.sensitive = false,
  });

  final String key;
  final String label;
  final String value;
  final bool sensitive;
}

/// Complete, UI-ready offline review summary produced without network access.
class OfflineReviewSummary {
  const OfflineReviewSummary({
    required this.packet,
    required this.actions,
    required this.psbtSummaries,
    required this.safeTx,
    required this.aptosPlan,
    required this.messageText,
    required this.messageDigest,
    required this.requiresBlindSigning,
    required this.isReplacementCandidate,
    required this.warnings,
    required this.fields,
    required this.estimatedResultBudget,
  });

  final WalletSigningPacket packet;
  final List<WalletSigningAction> actions;
  final List<WalletBtcPsbtSummary> psbtSummaries;
  final WalletSafeTx? safeTx;
  final AptosMessagePlan? aptosPlan;
  final String? messageText;
  final String? messageDigest;

  /// `true` when signing requires explicit user blind-signing opt-in.
  final bool requiresBlindSigning;

  /// `true` when this UTXO request is a same-input replacement candidate.
  final bool isReplacementCandidate;

  /// Machine-readable warning codes for UI banners:
  /// - `blind_signing_required`
  /// - `btc_native_only_unverified`
  /// - `eip712_missing_chain_id`
  /// - `aptos_missing_address`
  /// - `aptos_missing_chain_id`
  /// - `psbt_mixed_inputs`
  /// - `utxo_replacement_candidate`
  final List<String> warnings;

  /// Ordered, human-readable rows ready to display in a review screen.
  final List<OfflineReviewField> fields;

  /// Conservative size & frame estimate for the signed result BEFORE signing.
  final SigningHandoffEstimate estimatedResultBudget;

  WalletToolNetwork get network => packet.network;
  String get sender => packet.sender;
  String get scheme => packet.scheme;
  String get requestId => packet.requestId;
  String get shortId => packet.shortId;
  bool get isTransaction => packet.isTransactionRequest;
  bool get isMessage => packet.kind == WalletSigningPacketKind.messageResult;
  bool get isPsbt => packet.scheme == WalletBtcPsbt.scheme;
  bool get isSafeTx => safeTx != null;
}

/// Signed output bundle ready to display as animated QR codes or save as `.nbsign`.
class OfflineSignedBundle {
  const OfflineSignedBundle({
    required this.packet,
    required this.cborBytes,
    required this.qrFrames,
    required this.handoffEstimate,
    required this.transactionHashes,
    required this.signature,
  });

  final WalletSigningPacket packet;

  /// Raw deterministic CBOR bytes suitable for writing directly to a `.nbsign` file.
  final Uint8List cborBytes;

  /// Single-part or multi-part `ur:nabox-signing` frames ready for QR rendering.
  final List<String> qrFrames;

  /// Exact CBOR size, frame count, and QR budget assessment.
  final SigningHandoffEstimate handoffEstimate;

  /// Non-empty for signed `transactionResult` packets.
  final List<String> transactionHashes;

  /// Non-null for signed `messageResult` packets.
  final String? signature;

  bool get recommendFileExport => !handoffEstimate.comfortable;
  String get suggestedFilename => 'nabox-signed-${packet.shortId}.nbsign';
}

/// High-level, zero-network facade designed to build a complete air-gapped
/// offline signer App (Flutter, CLI, desktop, or hardware companion) in
/// minimal code.
///
/// Typical app flow:
/// 1. Feed QR camera strings via [scanQrFrame] (or load `.nbsign` via [importFileBytes]).
/// 2. Call [inspect] to obtain an [OfflineReviewSummary] and render its [fields] & [warnings].
/// 3. Check key ownership with [canSign] (or auto-select a key with [SignerAddresses.findMatchingAccount]).
/// 4. After explicit user approval, call [signAndExport] to obtain an [OfflineSignedBundle]
///    with `.nbsign` bytes and animated `ur:nabox-signing` QR frames.
class OfflineSignerApp {
  OfflineSignerApp({DateTime Function()? now})
      : _engine = OfflineSigningEngine(now: now);

  final OfflineSigningEngine _engine;
  final SigningPacketCollector _collector = SigningPacketCollector();

  OfflineSigningEngine get engine => _engine;

  /// Feeds one scanned QR string into the multi-part UR collector.
  ///
  /// Returns progress immediately; once `isComplete` is `true`, `packet` holds
  /// the validated [WalletSigningPacket] and the collector can be reset via
  /// [resetScanner].
  OfflineScanProgress scanQrFrame(String qrText) {
    final accepted = _collector.add(qrText);
    final complete = _collector.isComplete;
    return OfflineScanProgress(
      accepted: accepted,
      receivedCount: _collector.receivedCount,
      totalCount: _collector.totalCount,
      isComplete: complete,
      packet: complete ? _collector.packet : null,
    );
  }

  /// Resets the animated QR collector to start scanning a new packet.
  void resetScanner() => _collector.reset();

  /// Decodes raw bytes from a `.nbsign` file.
  WalletSigningPacket importFileBytes(Uint8List bytes) =>
      SigningPacketCodec.decode(bytes);

  /// Returns `true` if [privateKeyHex] controls `packet.sender` on `packet.network`.
  bool canSign(WalletSigningPacket packet, String privateKeyHex) =>
      SignerAddresses.canSignPacket(packet, privateKeyHex);

  /// Independently parses and verifies an incoming signable request packet,
  /// returning a complete UI-ready [OfflineReviewSummary].
  ///
  /// Throws [OfflineSignerException] if the packet is not a signable request
  /// (e.g., already signed, status report, or public account packet) or
  /// [FormatException] if any cryptographic/wire invariant fails.
  OfflineReviewSummary inspect(
    WalletSigningPacket packet, {
    WalletToolNetwork? expectedNetwork,
  }) {
    if (packet.kind == WalletSigningPacketKind.transactionResult) {
      throw const OfflineSignerException(
        'already_signed',
        'Packet is already a signed transaction result.',
      );
    }
    if (packet.kind == WalletSigningPacketKind.publicAccount ||
        packet.kind == WalletSigningPacketKind.statusReport) {
      throw OfflineSignerException(
        'unsupported_kind',
        'Packet kind "${packet.kind.name}" is not a signing request.',
      );
    }
    if (expectedNetwork != null && !packet.network.sameNetwork(expectedNetwork)) {
      throw const OfflineSignerException(
        'network_mismatch',
        'Packet network does not match expected network.',
      );
    }

    final warnings = <String>[];
    final fields = <OfflineReviewField>[
      OfflineReviewField(
        key: 'network',
        label: 'Network',
        value: '${packet.network.name} (${packet.network.networkId})',
      ),
      OfflineReviewField(
        key: 'sender',
        label: 'Signing Address',
        value: packet.sender,
      ),
      OfflineReviewField(
        key: 'scheme',
        label: 'Scheme',
        value: packet.scheme,
      ),
      OfflineReviewField(
        key: 'requestId',
        label: 'Request ID',
        value: packet.shortId,
      ),
    ];

    if (packet.isTransactionRequest) {
      final actions = _engine.reviewTransactions(
        packet,
        expectedNetwork: expectedNetwork ?? packet.network,
      );
      final needsBlind = actions.any(walletActionNeedsBlindSigning);
      final isReplacement = packet.payload.containsKey('btcReplacementOf');
      if (needsBlind) warnings.add('blind_signing_required');
      if (packet.network.family == 'btc') {
        warnings.add('btc_native_only_unverified');
      }
      if (isReplacement) warnings.add('utxo_replacement_candidate');

      WalletSafeTx? safeTx;
      for (var i = 0; i < actions.length; i++) {
        final a = actions[i];
        final prefix = actions.length > 1 ? '[#${i + 1}] ' : '';
        fields.add(OfflineReviewField(
          key: 'action_$i',
          label: '${prefix}Action',
          value: a.type,
        ));
        fields.add(OfflineReviewField(
          key: 'to_$i',
          label: '${prefix}To',
          value: a.to,
        ));
        if (a.contract != null && a.contract != a.to) {
          fields.add(OfflineReviewField(
            key: 'contract_$i',
            label: '${prefix}Contract',
            value: a.contract!,
          ));
        }
        if (a.spender != null) {
          fields.add(OfflineReviewField(
            key: 'spender_$i',
            label: '${prefix}Spender',
            value: a.spender!,
            sensitive: true,
          ));
        }
        fields.add(OfflineReviewField(
          key: 'amount_$i',
          label: '${prefix}Amount (base units)',
          value: a.amount,
        ));
        fields.add(OfflineReviewField(
          key: 'maxFee_$i',
          label: '${prefix}Max Fee (base units)',
          value: a.maximumFee,
        ));
        if (a.nonce != null) {
          fields.add(OfflineReviewField(
            key: 'nonce_$i',
            label: '${prefix}Nonce',
            value: a.nonce!,
          ));
        }
        if (a.details['safeTx'] is WalletSafeTx) {
          safeTx = a.details['safeTx'] as WalletSafeTx;
        }
      }

      return OfflineReviewSummary(
        packet: packet,
        actions: actions,
        psbtSummaries: const [],
        safeTx: safeTx,
        aptosPlan: null,
        messageText: null,
        messageDigest: null,
        requiresBlindSigning: needsBlind,
        isReplacementCandidate: isReplacement,
        warnings: List.unmodifiable(warnings),
        fields: List.unmodifiable(fields),
        estimatedResultBudget: SigningHandoffBudget.estimateSignedResult(packet),
      );
    }

    // Message or PSBT signing request (`kind == messageResult`).
    if (packet.payload['signature'] != null) {
      throw const OfflineSignerException(
        'already_signed',
        'Message packet already contains a signature.',
      );
    }
    final text = packet.payload['text'];
    if (text is! String) {
      throw const FormatException('Missing message text');
    }

    if (packet.scheme == WalletBtcPsbt.scheme &&
        WalletBtcPsbt.supports(packet.network)) {
      final psbtBundle = WalletBtcPsbt.decode(text);
      final summaries =
          psbtBundle.summaries(packet.network, sender: packet.sender);
      warnings.add('btc_native_only_unverified');
      if (summaries.any((s) => s.mixed)) warnings.add('psbt_mixed_inputs');
      for (var i = 0; i < summaries.length; i++) {
        final s = summaries[i];
        final prefix = summaries.length > 1 ? '[PSBT #${i + 1}] ' : '';
        fields.add(OfflineReviewField(
          key: 'psbt_spent_$i',
          label: '${prefix}Owned Inputs Spent (sat)',
          value: s.spent.toString(),
        ));
        fields.add(OfflineReviewField(
          key: 'psbt_returned_$i',
          label: '${prefix}Change Returned (sat)',
          value: s.returned.toString(),
        ));
        fields.add(OfflineReviewField(
          key: 'psbt_fee_$i',
          label: '${prefix}Fee (sat)',
          value: s.fee.toString(),
        ));
      }
      return OfflineReviewSummary(
        packet: packet,
        actions: const [],
        psbtSummaries: List.unmodifiable(summaries),
        safeTx: null,
        aptosPlan: null,
        messageText: text,
        messageDigest: null,
        requiresBlindSigning: false,
        isReplacementCandidate: false,
        warnings: List.unmodifiable(warnings),
        fields: List.unmodifiable(fields),
        estimatedResultBudget: SigningHandoffBudget.estimateSignedResult(packet),
      );
    }

    // Validate message & extract scheme-specific structured review details.
    if (!_engine.signsMessageScheme(packet.network, packet.scheme)) {
      throw OfflineSignerException(
        'unsupported_scheme',
        'Scheme "${packet.scheme}" is not supported on ${packet.network.networkId}.',
      );
    }

    final digest = _engine.messageSigningDigestForReview(packet);
    WalletSafeTx? safeTx;
    AptosMessagePlan? aptosPlan;

    if (packet.network.family == 'evm' && packet.scheme == 'eip712') {
      final decoded = jsonDecode(text);
      if (decoded is Map && decoded['domain'] is Map) {
        if ((decoded['domain'] as Map)['chainId'] == null) {
          warnings.add('eip712_missing_chain_id');
        }
      }
      if (WalletSafeTx.isSafeTx(text)) {
        safeTx = WalletSafeTx.decode(
          text,
          chainId: packet.network.evmChainId.toInt(),
        );
        fields.add(OfflineReviewField(
          key: 'safe',
          label: 'Safe Address',
          value: safeTx.safe,
        ));
        fields.add(OfflineReviewField(
          key: 'safe_calls',
          label: 'Safe Calls',
          value: '${safeTx.calls.length}',
        ));
      }
    } else if (WalletAptosMessage.supports(packet.network, packet.scheme)) {
      aptosPlan = WalletAptosMessage.parse(packet.network, packet.sender, text);
      if (aptosPlan.address == null) warnings.add('aptos_missing_address');
      if (aptosPlan.chainId == null) warnings.add('aptos_missing_chain_id');
      fields.add(OfflineReviewField(
        key: 'aptos_full_message',
        label: 'Aptos Full Message',
        value: aptosPlan.fullMessage,
      ));
    }

    if (aptosPlan == null) {
      fields.add(OfflineReviewField(
        key: 'message',
        label: 'Message',
        value: text,
      ));
    }
    if (digest != null) {
      fields.add(OfflineReviewField(
        key: 'digest',
        label: 'Signing Digest',
        value: digest,
      ));
    }

    return OfflineReviewSummary(
      packet: packet,
      actions: const [],
      psbtSummaries: const [],
      safeTx: safeTx,
      aptosPlan: aptosPlan,
      messageText: text,
      messageDigest: digest,
      requiresBlindSigning: false,
      isReplacementCandidate: false,
      warnings: List.unmodifiable(warnings),
      fields: List.unmodifiable(fields),
      estimatedResultBudget: SigningHandoffBudget.estimateSignedResult(packet),
    );
  }

  /// Signs a reviewed [packet] locally, immediately self-verifies the output,
  /// and encodes both `.nbsign` CBOR bytes and `ur:nabox-signing` QR frames.
  OfflineSignedBundle signAndExport({
    required WalletSigningPacket packet,
    required String privateKeyHex,
    WalletToolNetwork? expectedNetwork,
    bool allowBlindSigning = false,
    int fragmentBytes = SigningHandoffBudget.fragmentBytes,
  }) {
    final summary = inspect(packet, expectedNetwork: expectedNetwork);
    if (summary.requiresBlindSigning && !allowBlindSigning) {
      throw const OfflineSignerException(
        'blind_signing_required',
        'Unverified contract call requires explicit blind-signing consent.',
      );
    }
    final targetNetwork = expectedNetwork ?? packet.network;
    final WalletSigningPacket signed;
    if (packet.isTransactionRequest) {
      signed = _engine.signTransactions(
        request: packet,
        privateKeyHex: privateKeyHex,
        expectedNetwork: targetNetwork,
        allowUnverifiedCalls: allowBlindSigning,
      );
    } else {
      signed = _engine.signMessage(
        message: packet,
        privateKeyHex: privateKeyHex,
      );
    }
    final cborBytes = SigningPacketCodec.encode(signed);
    final qrFrames =
        SigningPacketCodec.encodeFrames(signed, fragmentBytes: fragmentBytes);
    final estimate = SigningHandoffEstimate(cborBytes.length);
    final hashes = signed.isTransactionResult
        ? [
            for (final tx in signed.transactions)
              walletSigningTransactionHash(tx),
          ]
        : const <String>[];
    final sig = signed.kind == WalletSigningPacketKind.messageResult
        ? signed.payload['signature'] as String?
        : null;
    return OfflineSignedBundle(
      packet: signed,
      cborBytes: cborBytes,
      qrFrames: List.unmodifiable(qrFrames),
      handoffEstimate: estimate,
      transactionHashes: List.unmodifiable(hashes),
      signature: sig,
    );
  }

  /// Verifies any signed result packet (`transactionResult` or `messageResult`)
  /// offline against [expectedNetwork] and optional [originalRequest].
  bool verifySignedPacket(
    WalletSigningPacket result, {
    WalletToolNetwork? expectedNetwork,
    WalletSigningPacket? originalRequest,
  }) {
    try {
      final target = expectedNetwork ?? result.network;
      if (originalRequest != null) {
        if (result.requestId != originalRequest.requestId ||
            result.createdAt != originalRequest.createdAt ||
            result.scheme != originalRequest.scheme ||
            !result.network.sameNetwork(originalRequest.network) ||
            result.sender.toLowerCase() !=
                originalRequest.sender.toLowerCase()) {
          return false;
        }
      }
      if (result.isTransactionResult) {
        _engine.verifyTransactions(result, expectedNetwork: target);
        if (originalRequest != null) {
          if (!originalRequest.isTransactionRequest ||
              result.transactions.length !=
                  originalRequest.transactions.length) {
            return false;
          }
          for (var i = 0; i < result.transactions.length; i++) {
            final stripped = Map<String, dynamic>.from(result.transactions[i])
              ..remove('rawSigned')
              ..remove('signature')
              ..remove('transactionHash');
            if (canonicalSigningJson(stripped) !=
                canonicalSigningJson(originalRequest.transactions[i])) {
              return false;
            }
          }
        }
        return true;
      }
      if (result.kind == WalletSigningPacketKind.messageResult) {
        if (originalRequest != null &&
            result.payload['text'] != originalRequest.payload['text']) {
          return false;
        }
        return _engine.verifyMessage(result);
      }
      return false;
    } catch (_) {
      return false;
    }
  }
}
