import 'dart:convert';
import 'dart:typed_data';

import 'package:hex/hex.dart';
import 'package:pointycastle/export.dart' as pc;

import '../crypto/nerve_codec.dart';
import '../models/signing_network.dart';
import '../models/signing_packet.dart';

/// Pure-offline NERVE mainnet (`chainId = 9`) transfer review, signing, and
/// verification engine. Performs zero network I/O.
class WalletNerveOffline {
  WalletNerveOffline({DateTime Function()? now}) : _now = now ?? DateTime.now;

  // ignore: unused_field
  final DateTime Function() _now;

  static const String scheme = 'nerve-transaction';
  static const int chainId = NerveCodec.chainId;
  static const int nativeAssetChainId = 9;
  static const int nativeAssetId = 1;
  static const int finalityDepth = 20;
  static const int maximumRemarkBytes = 200;

  static bool supports(WalletToolNetwork n) => n.isNerveMainnet;

  static String canonicalAddress(String address) {
    addressBytes(address);
    return address;
  }

  static Uint8List addressBytes(String address, {bool recipient = false}) =>
      NerveCodec.decodeAddress(address, recipient: recipient);

  static String encodeAddress(List<int> payload) =>
      NerveCodec.encodeAddress(payload);

  List<WalletSigningAction> reviewTransactions(
    WalletSigningPacket packet, {
    WalletToolNetwork? expectedNetwork,
  }) {
    if (!packet.isTransactionRequest && !packet.isTransactionResult) {
      throw const FormatException('Expected transaction packet');
    }
    requireNetwork(packet.network);
    if (expectedNetwork != null &&
        (!packet.network.sameNetwork(expectedNetwork) ||
            packet.network.decimals != expectedNetwork.decimals)) {
      throw const FormatException(
        'Transaction network does not match selected network',
      );
    }
    if (packet.scheme != scheme) {
      throw const FormatException('Wrong transaction scheme');
    }
    final sender = addressBytes(packet.sender);
    final count = packet.payload['transactionCount'];
    if (packet.transactions.length != 1 || (count != null && count != 1)) {
      throw const FormatException('A Nerve request carries one transfer');
    }
    final t = packet.transactions.single;
    final allowed = packet.isTransactionResult
        ? const {'unsignedHex', 'rawSigned', 'transactionHash'}
        : const {'unsignedHex'};
    if (t.keys.any((k) => !allowed.contains(k))) {
      throw const FormatException('Unknown Nerve transaction field');
    }
    final transfer = decodeTransferBody(hexBytes(t['unsignedHex']));
    if (!_equal(transfer.from, sender)) {
      throw const FormatException('Transfer is not from the signing account');
    }
    return [
      WalletSigningAction(
        type: transfer.native ? 'nativeTransfer' : 'tokenTransfer',
        to: encodeAddress(transfer.to),
        amount: transfer.amount.toString(),
        maximumFee: '0',
        details: {
          'asset': '${transfer.assetChainId}-${transfer.assetId}',
          if (transfer.remark.isNotEmpty) 'remark': transfer.remark,
          'nonce': HEX.encode(transfer.nonce),
          'transactionTime': '${transfer.time * 1000}',
        },
      ),
    ];
  }

  WalletSigningPacket signTransactions({
    required WalletSigningPacket request,
    required String privateKeyHex,
    required WalletToolNetwork expectedNetwork,
  }) {
    if (!request.isTransactionRequest) {
      throw const FormatException('Expected signing request');
    }
    reviewTransactions(request, expectedNetwork: expectedNetwork);
    final key = privateKeyHex.toLowerCase().replaceFirst('0x', '');
    if (!RegExp(r'^[0-9a-f]{64}$').hasMatch(key) ||
        NerveCodec.addressFromPrivateKey(key) != request.sender) {
      throw const FormatException('Selected key cannot sign this request');
    }
    final t = request.transactions.single;
    final body = hexBytes(t['unsignedHex']);
    final result = WalletSigningPacket.create(
      kind: WalletSigningPacketKind.transactionResult,
      network: request.network,
      sender: request.sender,
      scheme: scheme,
      payload: {
        ...request.payload,
        'transactions': [
          {
            ...t,
            'rawSigned': HEX.encode(NerveCodec.signedTransfer(body, key)),
            'transactionHash': HEX.encode(NerveCodec.doubleSha256(body)),
          },
        ],
        'transactionCount': 1,
      },
      requestId: request.requestId,
      createdAt: request.createdAt,
    );
    return verifyTransactions(result, expectedNetwork: expectedNetwork);
  }

  WalletSigningPacket verifyTransactions(
    WalletSigningPacket result, {
    WalletToolNetwork? expectedNetwork,
  }) {
    if (!result.isTransactionResult) {
      throw const FormatException('Expected signed transaction result');
    }
    reviewTransactions(result, expectedNetwork: expectedNetwork);
    final t = result.transactions.single;
    final body = hexBytes(t['unsignedHex']);
    final raw = hexBytes(t['rawSigned'], maximum: 8 * 1024);
    if (raw.length <= body.length ||
        !_equal(Uint8List.sublistView(raw, 0, body.length), body)) {
      throw const FormatException('Signed transaction differs from request');
    }
    final hash = NerveCodec.doubleSha256(body);
    if (t['transactionHash'] != HEX.encode(hash)) {
      throw const FormatException('Transaction hash mismatch');
    }
    final tail = _Reader(Uint8List.sublistView(raw, body.length));
    final signature = _Reader(tail.variableBytes());
    final publicKey = signature.variableBytes();
    final der = signature.variableBytes();
    if (!tail.atEnd || !signature.atEnd || publicKey.length != 33) {
      throw const FormatException('Unsupported Nerve signature');
    }
    String signer;
    try {
      signer = NerveCodec.addressFromPublicKey(HEX.encode(publicKey));
    } catch (_) {
      throw const FormatException('Invalid Nerve public key');
    }
    if (signer != result.sender || !_verifyDer(hash, der, publicKey)) {
      throw const FormatException('Signature is not from the signing account');
    }
    return result;
  }

  static void requireNetwork(WalletToolNetwork n) {
    if (!supports(n)) {
      throw const FormatException('Unsupported Nerve network identity');
    }
  }

  static NerveTransferDecoded decodeTransferBody(Uint8List body) {
    final r = _Reader(body);
    if (r.integer(2) != BigInt.two) {
      throw const FormatException('Unsupported Nerve transaction type');
    }
    final time = r.integer(4).toInt();
    final remarkBytes = r.variableBytes();
    final String remark;
    try {
      remark = utf8.decode(remarkBytes);
    } on FormatException {
      throw const FormatException('Nerve remark is not text');
    }
    if (remarkBytes.length > maximumRemarkBytes ||
        r.variableBytes().isNotEmpty) {
      throw const FormatException('Unsupported Nerve transfer data');
    }
    final coins = _Reader(r.variableBytes());
    if (!r.atEnd || coins.varint() != 1) {
      throw const FormatException('A Nerve transfer has one input');
    }
    final from = coins.variableBytes();
    final fromAsset = (coins.integer(2).toInt(), coins.integer(2).toInt());
    final fromAmount = coins.integer(32);
    final nonce = coins.variableBytes();
    if (nonce.length != 8 || coins.byte() != 0) {
      throw const FormatException('Unsupported Nerve input nonce or lock');
    }
    if (coins.varint() != 1) {
      throw const FormatException('A Nerve transfer has one output');
    }
    final to = coins.variableBytes();
    final toAsset = (coins.integer(2).toInt(), coins.integer(2).toInt());
    final toAmount = coins.integer(32);
    if (coins.integer(8) != BigInt.zero || !coins.atEnd) {
      throw const FormatException('Unsupported Nerve output lock');
    }
    if (!NerveCodec.isValidPayload(from) ||
        !NerveCodec.isValidPayload(to, recipient: true)) {
      throw const FormatException('Invalid Nerve transfer address');
    }
    if (fromAsset != toAsset ||
        fromAsset.$1 == 0 ||
        fromAsset.$2 == 0 ||
        fromAmount != toAmount ||
        toAmount <= BigInt.zero) {
      throw const FormatException('Invalid Nerve transfer amount');
    }
    return NerveTransferDecoded(
      time: time,
      remark: remark,
      from: Uint8List.fromList(from),
      to: Uint8List.fromList(to),
      assetChainId: fromAsset.$1,
      assetId: fromAsset.$2,
      amount: toAmount,
      nonce: Uint8List.fromList(nonce),
    );
  }

  static Uint8List hexBytes(Object? value, {int maximum = 4096}) {
    if (value is! String ||
        value.isEmpty ||
        value.length.isOdd ||
        value.length > maximum * 2 ||
        !RegExp(r'^[0-9a-f]+$').hasMatch(value)) {
      throw const FormatException('Invalid Nerve transaction bytes');
    }
    return Uint8List.fromList(HEX.decode(value));
  }

  static bool _verifyDer(Uint8List hash, Uint8List der, Uint8List publicKey) {
    final domain = pc.ECDomainParameters('secp256k1');
    BigInt? integer(_Reader r) {
      if (r.byte() != 0x02) return null;
      final length = r.byte();
      if (length == 0 || length > 33) return null;
      final bytes = r.take(length);
      if ((bytes[0] & 0x80) != 0 ||
          (length > 1 && bytes[0] == 0 && (bytes[1] & 0x80) == 0)) {
        return null;
      }
      return bytes.fold<BigInt>(
        BigInt.zero,
        (v, b) => (v << 8) | BigInt.from(b),
      );
    }

    try {
      final r = _Reader(der);
      if (r.byte() != 0x30 || r.byte() != der.length - 2) return false;
      final rr = integer(r), ss = integer(r);
      if (!r.atEnd ||
          rr == null ||
          ss == null ||
          rr <= BigInt.zero ||
          ss <= BigInt.zero ||
          rr >= domain.n ||
          ss > domain.n >> 1) {
        return false;
      }
      final point = domain.curve.decodePoint(publicKey);
      if (point == null) return false;
      final verifier = pc.ECDSASigner()
        ..init(false, pc.PublicKeyParameter(pc.ECPublicKey(point, domain)));
      return verifier.verifySignature(hash, pc.ECSignature(rr, ss));
    } catch (_) {
      return false;
    }
  }

  static bool _equal(List<int> a, List<int> b) {
    if (a.length != b.length) return false;
    for (var i = 0; i < a.length; i++) {
      if (a[i] != b[i]) return false;
    }
    return true;
  }
}

/// Strictly decoded NERVE type-2 transfer body fields.
class NerveTransferDecoded {
  const NerveTransferDecoded({
    required this.time,
    required this.remark,
    required this.from,
    required this.to,
    required this.assetChainId,
    required this.assetId,
    required this.amount,
    required this.nonce,
  });

  final int time;
  final int assetChainId;
  final int assetId;
  final String remark;
  final Uint8List from;
  final Uint8List to;
  final Uint8List nonce;
  final BigInt amount;

  bool get native =>
      assetChainId == WalletNerveOffline.nativeAssetChainId &&
      assetId == WalletNerveOffline.nativeAssetId;
}

class _Reader {
  _Reader(this.bytes);
  final Uint8List bytes;
  int offset = 0;
  bool get atEnd => offset == bytes.length;

  int byte() {
    if (offset >= bytes.length) {
      throw const FormatException('Truncated Nerve transaction');
    }
    return bytes[offset++];
  }

  Uint8List take(int length) {
    if (length > bytes.length - offset) {
      throw const FormatException('Truncated Nerve transaction');
    }
    final result = Uint8List.sublistView(bytes, offset, offset + length);
    offset += length;
    return result;
  }

  BigInt integer(int length) {
    var result = BigInt.zero;
    for (var i = 0; i < length; i++) {
      result |= BigInt.from(byte()) << (8 * i);
    }
    return result;
  }

  int varint() {
    final marker = byte();
    if (marker < 0xfd) return marker;
    if (marker == 0xff) throw const FormatException('Unsupported varint');
    final value = integer(marker == 0xfd ? 2 : 4).toInt();
    if (value < (marker == 0xfd ? 0xfd : 0x10000)) {
      throw const FormatException('Non-canonical varint');
    }
    return value;
  }

  Uint8List variableBytes() => take(varint());
}
