import 'dart:convert';
import 'dart:typed_data';

import 'package:crypto/crypto.dart' as hashes;
import 'package:hex/hex.dart';
import 'package:pointycastle/export.dart' as pc;

import 'base58.dart';

/// Pure-Dart NERVE mainnet (`chainId = 9`) address derivation, binary transfer
/// serialization, and low-S DER signing helpers.
class NerveCodec {
  NerveCodec._();

  static const int chainId = 9;
  static const String prefix = 'NERVEe';

  static String addressFromPublicKey(String compressedPubKeyHex) {
    final pubKey = Uint8List.fromList(HEX.decode(compressedPubKeyHex));
    if (pubKey.length != 33) {
      throw const FormatException('Invalid compressed public key');
    }
    final sha = hashes.sha256.convert(pubKey).bytes;
    final hash160 = pc.RIPEMD160Digest().process(Uint8List.fromList(sha));
    final payload = Uint8List.fromList(<int>[
      chainId & 0xff,
      (chainId >> 8) & 0xff,
      0x01,
      ...hash160,
    ]);
    return encodeAddress(payload);
  }

  static String addressFromPrivateKey(String privateKeyHex) {
    final norm = privateKeyHex.toLowerCase().replaceFirst('0x', '');
    if (!RegExp(r'^[0-9a-f]{64}$').hasMatch(norm)) {
      throw const FormatException('Invalid private key');
    }
    final domain = pc.ECDomainParameters('secp256k1');
    final d = BigInt.parse(norm, radix: 16);
    if (d <= BigInt.zero || d >= domain.n) {
      throw const FormatException('Invalid private key');
    }
    final q = domain.G * d;
    if (q == null) throw StateError('Failed to derive public key');
    return addressFromPublicKey(HEX.encode(q.getEncoded(true)));
  }

  static String encodeAddress(List<int> payload) {
    final checksum = payload.fold<int>(0, (sum, b) => sum ^ b) & 0xff;
    return '$prefix${Base58.encode(Uint8List.fromList([...payload, checksum]))}';
  }

  static Uint8List decodeAddress(String address, {bool recipient = false}) {
    if (!address.startsWith(prefix) || address.length > 64) {
      throw const FormatException('Invalid Nerve address');
    }
    final decoded = Base58.decode(address.substring(prefix.length));
    if (decoded == null || decoded.length != 24) {
      throw const FormatException('Invalid Nerve address');
    }
    final payload = Uint8List.fromList(decoded.sublist(0, 23));
    if (!isValidPayload(payload, recipient: recipient) ||
        checksum(payload) != decoded[23] ||
        encodeAddress(payload) != address) {
      throw const FormatException('Invalid Nerve address');
    }
    return payload;
  }

  static bool isValidPayload(List<int> p, {bool recipient = false}) =>
      p.length == 23 &&
      p[0] == chainId &&
      p[1] == 0 &&
      (p[2] == 1 || (recipient && p[2] == 3));

  static int checksum(List<int> payload) =>
      payload.fold<int>(0, (sum, b) => sum ^ b);

  /// Serializes the unsigned type-2 NERVE transfer body (fields 1..5).
  static Uint8List transferBody({
    required String fromAddress,
    required String toAddress,
    required int assetChainId,
    required int assetId,
    required BigInt amount,
    required Uint8List nonce,
    required int time,
    String remark = '',
  }) {
    final fromBytes = decodeAddress(fromAddress);
    final toBytes = decodeAddress(toAddress, recipient: true);
    final coinData = _buildCoinData(
      fromAddrBytes: fromBytes,
      toAddrBytes: toBytes,
      assetChainId: assetChainId,
      assetId: assetId,
      amount: amount,
      nonce: nonce,
    );
    final buf = <int>[
      // type = 2 (uint16 LE)
      2, 0,
      // time (uint32 LE)
      time & 0xff,
      (time >> 8) & 0xff,
      (time >> 16) & 0xff,
      (time >> 24) & 0xff,
    ];
    if (remark.isEmpty) {
      buf.add(0x00);
    } else {
      final remarkBytes = utf8.encode(remark);
      buf.addAll(_encodeVarInt(remarkBytes.length));
      buf.addAll(remarkBytes);
    }
    // empty txData
    buf.add(0x00);
    // coinData
    buf.addAll(_encodeVarInt(coinData.length));
    buf.addAll(coinData);
    return Uint8List.fromList(buf);
  }

  /// Signs [body] using double-SHA256 + RFC 6979 low-S secp256k1 ECDSA DER
  /// and appends `varBytes(varBytes(pubKey33) || varBytes(derSig))`.
  static Uint8List signedTransfer(Uint8List body, String privateKeyHex) {
    final norm = privateKeyHex.toLowerCase().replaceFirst('0x', '');
    final domain = pc.ECDomainParameters('secp256k1');
    final d = BigInt.parse(norm, radix: 16);
    final q = domain.G * d;
    if (q == null) throw StateError('Failed to derive public key');
    final pubKey = Uint8List.fromList(q.getEncoded(true));
    final der = _signDer(doubleSha256(body), norm);
    final sigStruct = Uint8List.fromList([
      ..._encodeVarInt(pubKey.length),
      ...pubKey,
      ..._encodeVarInt(der.length),
      ...der,
    ]);
    return Uint8List.fromList([
      ...body,
      ..._encodeVarInt(sigStruct.length),
      ...sigStruct,
    ]);
  }

  static Uint8List doubleSha256(List<int> data) => Uint8List.fromList(
        hashes.sha256.convert(hashes.sha256.convert(data).bytes).bytes,
      );

  static Uint8List _buildCoinData({
    required Uint8List fromAddrBytes,
    required Uint8List toAddrBytes,
    required int assetChainId,
    required int assetId,
    required BigInt amount,
    required Uint8List nonce,
  }) {
    final amountLe = _bigIntTo32BytesLE(amount);
    return Uint8List.fromList(<int>[
      ..._encodeVarInt(1),
      ..._encodeVarInt(fromAddrBytes.length),
      ...fromAddrBytes,
      assetChainId & 0xff,
      (assetChainId >> 8) & 0xff,
      assetId & 0xff,
      (assetId >> 8) & 0xff,
      ...amountLe,
      ..._encodeVarInt(nonce.length),
      ...nonce,
      ..._encodeVarInt(0),
      ..._encodeVarInt(1),
      ..._encodeVarInt(toAddrBytes.length),
      ...toAddrBytes,
      assetChainId & 0xff,
      (assetChainId >> 8) & 0xff,
      assetId & 0xff,
      (assetId >> 8) & 0xff,
      ...amountLe,
      0, 0, 0, 0, 0, 0, 0, 0,
    ]);
  }

  static Uint8List _signDer(Uint8List hash, String privateKeyHex) {
    final domain = pc.ECDomainParameters('secp256k1');
    final privKey =
        pc.ECPrivateKey(BigInt.parse(privateKeyHex, radix: 16), domain);
    final signer = pc.ECDSASigner(null, pc.HMac(pc.SHA256Digest(), 64))
      ..init(true, pc.PrivateKeyParameter<pc.ECPrivateKey>(privKey));
    final sig = signer.generateSignature(hash) as pc.ECSignature;
    final halfN = domain.n >> 1;
    final s = sig.s > halfN ? domain.n - sig.s : sig.s;
    return _derEncode(sig.r, s);
  }

  static Uint8List _derEncode(BigInt r, BigInt s) {
    final rBytes = _unsignedBytes(r);
    final sBytes = _unsignedBytes(s);
    final seq = <int>[
      0x02,
      rBytes.length,
      ...rBytes,
      0x02,
      sBytes.length,
      ...sBytes,
    ];
    return Uint8List.fromList([0x30, seq.length, ...seq]);
  }

  static List<int> _unsignedBytes(BigInt value) {
    final hex = value.toRadixString(16);
    final padded = hex.length.isOdd ? '0$hex' : hex;
    final bytes = HEX.decode(padded);
    if (bytes.isNotEmpty && (bytes[0] & 0x80) != 0) {
      return [0x00, ...bytes];
    }
    return bytes;
  }

  static List<int> _encodeVarInt(int value) {
    if (value < 0xfd) {
      return [value];
    } else if (value <= 0xffff) {
      return [0xfd, value & 0xff, (value >> 8) & 0xff];
    } else {
      return [
        0xfe,
        value & 0xff,
        (value >> 8) & 0xff,
        (value >> 16) & 0xff,
        (value >> 24) & 0xff,
      ];
    }
  }

  static Uint8List _bigIntTo32BytesLE(BigInt value) {
    final hex = value.toRadixString(16).padLeft(64, '0');
    final be = HEX.decode(hex);
    return Uint8List.fromList(be.reversed.toList(growable: false));
  }
}
