import 'dart:convert';
import 'dart:typed_data';

import 'package:web3dart/crypto.dart' as web3crypto;

class SafeAbi {
  SafeAbi._();

  static const zeroAddress = '0x0000000000000000000000000000000000000000';

  /// Safe stores owners as a singly linked list rooted at this sentinel.
  /// It is the required `prevOwner` when removing the first owner returned by
  /// `getOwners()`.
  static const ownerSentinelAddress =
      '0x0000000000000000000000000000000000000001';

  static String selector(String signature) {
    final hash =
        web3crypto.keccak256(Uint8List.fromList(utf8.encode(signature)));
    return _hex(hash.sublist(0, 4));
  }

  static String eventTopic(String signature) =>
      _hex(web3crypto.keccak256(Uint8List.fromList(utf8.encode(signature))));

  static String wordUint(BigInt value) {
    if (value.isNegative || value >= (BigInt.one << 256)) {
      throw ArgumentError.value(value, 'value', 'uint256 out of range');
    }
    return value.toRadixString(16).padLeft(64, '0');
  }

  static String wordAddress(String value) {
    final normalized = normalizeAddress(value);
    return normalized.substring(2).padLeft(64, '0');
  }

  static String normalizeAddress(String value) {
    final trimmed = value.trim();
    if (!RegExp(r'^0x[0-9a-fA-F]{40}$').hasMatch(trimmed)) {
      throw const FormatException('Invalid EVM address');
    }
    return '0x${trimmed.substring(2).toLowerCase()}';
  }

  static String normalizeHex(String value) {
    var normalized = value.trim();
    if (normalized.startsWith('0x') || normalized.startsWith('0X')) {
      normalized = normalized.substring(2);
    }
    if (normalized.isEmpty) return '0x';
    if (normalized.length.isOdd ||
        !RegExp(r'^[0-9a-fA-F]+$').hasMatch(normalized)) {
      throw const FormatException('Invalid hexadecimal data');
    }
    return '0x${normalized.toLowerCase()}';
  }

  static String encodeCall(
    String signature, {
    required List<String> staticWords,
    List<String> dynamicBytes = const [],
  }) {
    final headLength = 32 * (staticWords.length + dynamicBytes.length);
    final head = <String>[...staticWords];
    final tail = StringBuffer();
    var offset = headLength;
    for (final bytes in dynamicBytes) {
      final normalized = normalizeHex(bytes).substring(2);
      final size = normalized.length ~/ 2;
      head.add(wordUint(BigInt.from(offset)));
      final paddedLength = ((size + 31) ~/ 32) * 64;
      tail.write(wordUint(BigInt.from(size)));
      tail.write(normalized.padRight(paddedLength, '0'));
      offset += 32 + paddedLength ~/ 2;
    }
    return '0x${selector(signature)}${head.join()}${tail.toString()}';
  }

  /// Decodes a single dynamic bytes argument only in its canonical ABI shape:
  /// offset 32, exact length, zero padding, and no appended calldata.
  /// Returns the bytes as hex without a prefix.
  static String decodeCanonicalBytesCall(
    String signature,
    String calldata, {
    required int maxCalldataBytes,
  }) {
    if (calldata.length > 2 + maxCalldataBytes * 2) {
      throw const FormatException('safe_dapp_calldata_too_large');
    }
    final raw = normalizeHex(calldata).substring(2);
    if (raw.length < 136 ||
        raw.substring(0, 8) != selector(signature) ||
        BigInt.parse(raw.substring(8, 72), radix: 16) != BigInt.from(32)) {
      throw const FormatException('Invalid canonical bytes call');
    }
    final length = BigInt.parse(raw.substring(72, 136), radix: 16);
    if (length > BigInt.from(maxCalldataBytes)) {
      throw const FormatException('safe_dapp_calldata_too_large');
    }
    final bytes = length.toInt();
    final end = 136 + bytes * 2;
    final paddedEnd = 136 + ((bytes + 31) ~/ 32) * 64;
    if (raw.length != paddedEnd ||
        !RegExp(r'^0*$').hasMatch(raw.substring(end))) {
      throw const FormatException('Noncanonical bytes call');
    }
    return raw.substring(136, end);
  }

  /// ABI encodes Safe.getTransactionHash where the dynamic `bytes data`
  /// argument is the third parameter rather than the last one.
  static String encodeSafeTransactionHashCall({
    required String to,
    required BigInt value,
    required String data,
    required int operation,
    required BigInt safeTxGas,
    required BigInt baseGas,
    required BigInt gasPrice,
    required String gasToken,
    required String refundReceiver,
    required BigInt nonce,
  }) {
    final normalized = normalizeHex(data).substring(2);
    final byteLength = normalized.length ~/ 2;
    final padded = ((byteLength + 31) ~/ 32) * 64;
    final head = <String>[
      wordAddress(to),
      wordUint(value),
      wordUint(BigInt.from(32 * 10)),
      wordUint(BigInt.from(operation)),
      wordUint(safeTxGas),
      wordUint(baseGas),
      wordUint(gasPrice),
      wordAddress(gasToken),
      wordAddress(refundReceiver),
      wordUint(nonce),
    ];
    return '0x${selector('getTransactionHash(address,uint256,bytes,uint8,uint256,uint256,uint256,address,address,uint256)')}'
        '${head.join()}${wordUint(BigInt.from(byteLength))}${normalized.padRight(padded, '0')}';
  }

  static BigInt decodeUint(String result, {int word = 0}) {
    final bytes = _cleanResult(result);
    final start = word * 64;
    if (bytes.length < start + 64) {
      throw const FormatException('Missing ABI word');
    }
    return BigInt.parse(bytes.substring(start, start + 64), radix: 16);
  }

  static String decodeAddress(String result, {int word = 0}) {
    final bytes = _cleanResult(result);
    final start = word * 64;
    if (bytes.length < start + 64) {
      throw const FormatException('Missing ABI address');
    }
    return '0x${bytes.substring(start + 24, start + 64).toLowerCase()}';
  }

  static List<String> decodeAddressArray(String result) {
    final bytes = _cleanResult(result);
    final offset = decodeUint(result).toInt() * 2;
    if (offset < 0 || bytes.length < offset + 64) {
      throw const FormatException('Invalid ABI address array offset');
    }
    final count =
        BigInt.parse(bytes.substring(offset, offset + 64), radix: 16).toInt();
    if (count < 0 || count > 1000 || bytes.length < offset + 64 + count * 64) {
      throw const FormatException('Invalid ABI address array length');
    }
    return List<String>.generate(
      count,
      (index) =>
          '0x${bytes.substring(offset + 64 + index * 64 + 24, offset + 64 + (index + 1) * 64).toLowerCase()}',
      growable: false,
    );
  }

  static String decodeString(String result) {
    final bytes = _cleanResult(result);
    final offset = decodeUint(result).toInt() * 2;
    if (offset < 0 || bytes.length < offset + 64) {
      throw const FormatException('Invalid ABI string offset');
    }
    final length =
        BigInt.parse(bytes.substring(offset, offset + 64), radix: 16).toInt();
    final start = offset + 64;
    if (length < 0 || length > 4096 || bytes.length < start + length * 2) {
      throw const FormatException('Invalid ABI string length');
    }
    return utf8.decode(web3crypto
        .hexToBytes('0x${bytes.substring(start, start + length * 2)}'));
  }

  static String _cleanResult(String result) {
    var bytes = result.trim();
    if (bytes.startsWith('0x') || bytes.startsWith('0X')) {
      bytes = bytes.substring(2);
    }
    if (bytes.isEmpty ||
        bytes.length.isOdd ||
        !RegExp(r'^[0-9a-fA-F]+$').hasMatch(bytes)) {
      throw const FormatException('Invalid ABI result');
    }
    return bytes;
  }

  static String _hex(List<int> bytes) =>
      bytes.map((value) => value.toRadixString(16).padLeft(2, '0')).join();
}
