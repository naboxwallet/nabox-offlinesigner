import '../models/signing_network.dart';
import '../models/signing_packet.dart';
import 'signing_packet_codec.dart';

/// What one handoff costs as animated QR codes, and a conservative estimate of
/// that cost for a signed result before anything is signed.
class SigningHandoffEstimate {
  const SigningHandoffEstimate(this.bytes);

  /// Canonical CBOR bytes of the whole handoff.
  final int bytes;
  int get frames => SigningHandoffBudget.frames(bytes);
  bool get fitsQr => SigningHandoffBudget.fitsQr(bytes);

  /// Fits, and scans in a reasonable time.
  bool get comfortable => SigningHandoffBudget.isComfortable(bytes);

  /// Time to show every frame once at the display's frame interval.
  Duration get oneLoop =>
      Duration(seconds: frames * SigningHandoffBudget.secondsPerFrame);
}

class SigningHandoffBudget {
  const SigningHandoffBudget._();

  /// The scanner collects at most this much payload and this many frames.
  static const int maximumQrBytes = 128 * 1024;
  static const int maximumQrFrames = 512;

  /// Bytes carried by one frame, and seconds each frame stays on screen.
  static const int fragmentBytes = 300;
  static const int secondsPerFrame = 2;

  /// Above this many frames a file is far quicker than scanning.
  static const int comfortableFrames = 64;

  static int frames(int bytes) =>
      bytes <= fragmentBytes ? 1 : (bytes / fragmentBytes).ceil();

  static bool fitsQr(int bytes) =>
      bytes <= maximumQrBytes && frames(bytes) <= maximumQrFrames;

  static bool isComfortable(int bytes) =>
      fitsQr(bytes) && frames(bytes) <= comfortableFrames;

  /// The exact cost of a packet that already exists.
  static SigningHandoffEstimate measure(WalletSigningPacket packet) {
    try {
      return SigningHandoffEstimate(SigningPacketCodec.encode(packet).length);
    } on FormatException {
      // Even the file format refuses a packet this large.
      return const SigningHandoffEstimate(maximumQrBytes * 4);
    }
  }

  /// An upper bound for the signed result of [request], computed from its own
  /// bytes and the fixed size of each signature. It never signs and never
  /// reads a key.
  static SigningHandoffEstimate estimateSignedResult(
    WalletSigningPacket request,
  ) {
    final extra = switch (request.kind) {
      WalletSigningPacketKind.messageResult => 1024,
      _ => 0,
    };
    if (!request.isTransactionRequest) {
      final base = measure(request);
      return SigningHandoffEstimate(base.bytes + extra);
    }
    try {
      final signed = WalletSigningPacket.create(
        kind: WalletSigningPacketKind.transactionResult,
        network: request.network,
        sender: request.sender,
        scheme: request.scheme,
        payload: {
          ...request.payload,
          'transactions': [
            for (final tx in request.transactions)
              {...tx, ..._signatureFields(request.network, tx)},
          ],
          'transactionCount':
              request.payload['transactionCount'] ?? request.transactions.length,
        },
        requestId: request.requestId,
        createdAt: request.createdAt,
      );
      return measure(signed);
    } on FormatException {
      return const SigningHandoffEstimate(maximumQrBytes * 4);
    }
  }

  static Map<String, dynamic> _signatureFields(
    WalletToolNetwork network,
    Map<String, dynamic> tx,
  ) {
    String filled(int bytes) => 'f' * (bytes * 2);
    if (network.family == 'evm') {
      final data = tx['data'];
      final dataBytes =
          data is String && data.length >= 2 ? (data.length - 2) ~/ 2 : 0;
      return {
        'rawSigned': '0x${filled(dataBytes + 320)}',
        'transactionHash': '0x${filled(32)}',
      };
    }
    if (network.family == 'tron') {
      return {
        'signature': [filled(65)],
        'transactionHash': filled(32),
      };
    }
    if (network.isUtxo) {
      final unsigned = tx['unsignedRaw'];
      final inputs = tx['inputs'];
      final base = unsigned is String ? unsigned.length ~/ 2 : 0;
      final count = inputs is List ? inputs.length : 16;
      return {
        'rawSigned': filled(base + count * 150 + 16),
        'transactionHash': filled(32),
      };
    }
    if (network.isNerve) {
      final unsigned = tx['unsignedHex'];
      final base = unsigned is String ? unsigned.length ~/ 2 : 0;
      return {'rawSigned': filled(base + 112), 'transactionHash': filled(32)};
    }
    return {'rawSigned': filled(4096), 'transactionHash': filled(32)};
  }
}
