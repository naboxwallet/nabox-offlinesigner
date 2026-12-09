import '../models/signing_network.dart';
import '../models/signing_packet.dart';

/// Helpers for NOSP-1 `statusReport` packets (`scheme = 'nabox-status-v1'`).
///
/// Status reports are strictly advisory handoffs carrying an embedded signed
/// packet and externally observed statuses. Receiving coordinators MUST
/// independently query their own local trusted RPC before updating chain state.
class StatusReportCodec {
  StatusReportCodec._();

  static const String scheme = 'nabox-status-v1';

  /// Creates an advisory `statusReport` packet wrapping [signedPacket].
  static WalletSigningPacket create({
    required WalletSigningPacket signedPacket,
    required Map<String, WalletTransactionStatus> statuses,
    DateTime? observedAt,
    DateTime? createdAt,
  }) {
    final observed = (observedAt ?? DateTime.now()).toUtc();
    return WalletSigningPacket.create(
      kind: WalletSigningPacketKind.statusReport,
      network: signedPacket.network,
      sender: signedPacket.sender,
      scheme: scheme,
      requestId: signedPacket.requestId,
      createdAt: createdAt ?? observed,
      payload: {
        'signedPacket': signedPacket.toJson(),
        'observedAt': observed.toIso8601String(),
        'statuses': {
          for (final entry in statuses.entries)
            entry.key: {
              'transactionHash': entry.value.transactionHash,
              'execution': entry.value.execution,
              'finality': entry.value.finality,
              if (entry.value.blockNumber != null)
                'blockNumber': entry.value.blockNumber,
              if (entry.value.feePaid != null) 'feePaid': entry.value.feePaid,
              if (entry.value.details.isNotEmpty) 'details': entry.value.details,
            },
        },
      },
    );
  }

  /// Validates the envelope binding of [report] and extracts its embedded
  /// signed packet. Reported status flags are NOT verified and MUST be ignored
  /// as chain proof.
  static WalletSigningPacket extractSignedPacket(
    WalletSigningPacket report, {
    bool Function(String a, String b, WalletToolNetwork network)? sameSender,
  }) {
    if (report.kind != WalletSigningPacketKind.statusReport ||
        report.scheme != scheme ||
        report.payload['signedPacket'] is! Map) {
      throw const FormatException('Incomplete external status report');
    }
    final signed = WalletSigningPacket.fromJson(
      Map<String, dynamic>.from(report.payload['signedPacket'] as Map),
    );
    final senderMatches = sameSender != null
        ? sameSender(signed.sender, report.sender, report.network)
        : signed.sender.toLowerCase() == report.sender.toLowerCase();
    if (!signed.network.sameNetwork(report.network) || !senderMatches) {
      throw const FormatException('Status report identity mismatch');
    }
    return signed;
  }
}
