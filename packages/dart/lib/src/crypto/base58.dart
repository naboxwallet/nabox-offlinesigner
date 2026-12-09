import 'dart:typed_data';

/// Pure-Dart Base58 codec (Bitcoin alphabet).
class Base58 {
  Base58._();

  static const String _alphabet =
      '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';

  static String encode(Uint8List bytes) {
    if (bytes.isEmpty) return '';
    var value = BigInt.zero;
    for (final byte in bytes) {
      value = (value << 8) | BigInt.from(byte);
    }
    final buffer = StringBuffer();
    final base = BigInt.from(58);
    while (value > BigInt.zero) {
      final mod = (value % base).toInt();
      buffer.write(_alphabet[mod]);
      value = value ~/ base;
    }
    for (final byte in bytes) {
      if (byte == 0) {
        buffer.write(_alphabet[0]);
      } else {
        break;
      }
    }
    return buffer.toString().split('').reversed.join();
  }

  /// Decodes Base58 or returns `null` if any character lies outside the
  /// Bitcoin Base58 alphabet.
  static Uint8List? decode(String input) {
    var value = BigInt.zero;
    final base = BigInt.from(58);
    for (final unit in input.codeUnits) {
      final digit = _alphabet.indexOf(String.fromCharCode(unit));
      if (digit < 0) return null;
      value = value * base + BigInt.from(digit);
    }
    final bytes = <int>[];
    final radix = BigInt.from(256);
    while (value > BigInt.zero) {
      bytes.add((value % radix).toInt());
      value = value ~/ radix;
    }
    var leadingZeros = 0;
    for (var i = 0; i < input.length && input[i] == _alphabet[0]; i++) {
      leadingZeros++;
    }
    return Uint8List.fromList([
      ...List.filled(leadingZeros, 0),
      ...bytes.reversed,
    ]);
  }

  /// Decodes Base58 or throws [FormatException] on invalid characters.
  static Uint8List decodeStrict(String input) {
    final decoded = decode(input);
    if (decoded == null) {
      throw const FormatException('Invalid Base58 string');
    }
    return decoded;
  }
}
