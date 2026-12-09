import 'dart:convert';
import 'dart:typed_data';

import 'package:web3dart/crypto.dart' as crypto;

/// A strict Solidity ABI codec for offline contract call review.
///
/// [decodeCall] re-encodes what it decoded and compares the bytes, so a call
/// with trailing, overlapping or non-canonical data is never reported as
/// decoded. Values are BigInt (integers), lower-case `0x` strings (addresses
/// and bytes), bool, String, or lists (arrays and tuples).
abstract class WalletAbiType {
  const WalletAbiType();

  static WalletAbiType parse(String type) {
    final parser = _TypeParser(type);
    final result = parser.type();
    if (!parser.done) throw FormatException('Invalid ABI type $type');
    return result;
  }

  bool get isDynamic;

  /// Bytes this type takes in a head: 32 for a dynamic type.
  int get headSize => 32;

  /// The canonical type string, as used in a function signature.
  String get canonical;
}

class WalletAbiUint extends WalletAbiType {
  const WalletAbiUint(this.bits);
  final int bits;
  @override
  bool get isDynamic => false;
  @override
  String get canonical => 'uint$bits';
}

class WalletAbiInt extends WalletAbiType {
  const WalletAbiInt(this.bits);
  final int bits;
  @override
  bool get isDynamic => false;
  @override
  String get canonical => 'int$bits';
}

class WalletAbiAddress extends WalletAbiType {
  const WalletAbiAddress();
  @override
  bool get isDynamic => false;
  @override
  String get canonical => 'address';
}

class WalletAbiBool extends WalletAbiType {
  const WalletAbiBool();
  @override
  bool get isDynamic => false;
  @override
  String get canonical => 'bool';
}

class WalletAbiFixedBytes extends WalletAbiType {
  const WalletAbiFixedBytes(this.length);
  final int length;
  @override
  bool get isDynamic => false;
  @override
  String get canonical => 'bytes$length';
}

class WalletAbiBytes extends WalletAbiType {
  const WalletAbiBytes();
  @override
  bool get isDynamic => true;
  @override
  String get canonical => 'bytes';
}

class WalletAbiString extends WalletAbiType {
  const WalletAbiString();
  @override
  bool get isDynamic => true;
  @override
  String get canonical => 'string';
}

class WalletAbiArray extends WalletAbiType {
  const WalletAbiArray(this.element, [this.length]);
  final WalletAbiType element;

  /// Null for a dynamic-length array.
  final int? length;
  @override
  bool get isDynamic => length == null || element.isDynamic;
  @override
  int get headSize => isDynamic ? 32 : element.headSize * length!;
  @override
  String get canonical => '${element.canonical}[${length ?? ''}]';
}

class WalletAbiTuple extends WalletAbiType {
  const WalletAbiTuple(this.components);
  final List<WalletAbiType> components;
  @override
  bool get isDynamic => components.any((c) => c.isDynamic);
  @override
  int get headSize => isDynamic
      ? 32
      : components.fold(0, (sum, c) => sum + c.headSize);
  @override
  String get canonical => '(${components.map((c) => c.canonical).join(',')})';
}

/// A function signature such as `approve(address,uint256)`.
class WalletAbiFunction {
  WalletAbiFunction(this.signature) {
    final open = signature.indexOf('(');
    if (open <= 0 || !signature.endsWith(')')) {
      throw FormatException('Invalid function signature $signature');
    }
    name = signature.substring(0, open);
    final tuple = WalletAbiType.parse(signature.substring(open));
    if (tuple is! WalletAbiTuple || '$name${tuple.canonical}' != signature) {
      throw FormatException('Non-canonical function signature $signature');
    }
    inputs = tuple.components;
    selector = _hex(crypto
        .keccak256(Uint8List.fromList(utf8.encode(signature)))
        .sublist(0, 4));
  }

  final String signature;
  late final String name;
  late final List<WalletAbiType> inputs;

  /// Lower-case hex, no `0x`.
  late final String selector;
}

/// Values of [function]'s arguments in [calldata] (selector included), or
/// null when the bytes are not exactly the canonical encoding of such a call.
List<Object>? walletAbiDecodeCall(WalletAbiFunction function, Uint8List calldata) {
  if (calldata.length < 4 || _hex(calldata.sublist(0, 4)) != function.selector) {
    return null;
  }
  final body = Uint8List.sublistView(calldata, 4);
  try {
    final values = _Decoder(body).tuple(function.inputs, 0, 0);
    final again = walletAbiEncode(function.inputs, values);
    if (!_sameBytes(again, body)) return null;
    return values;
  } on FormatException {
    return null;
  } on RangeError {
    return null;
  }
}

/// The canonical ABI encoding of [values] as [types] (no selector).
Uint8List walletAbiEncode(List<WalletAbiType> types, List<Object> values) {
  if (types.length != values.length) {
    throw const FormatException('ABI value count mismatch');
  }
  final heads = <Uint8List>[], tails = <Uint8List>[];
  var headLength = 0;
  for (final type in types) {
    headLength += type.headSize;
  }
  var tailLength = 0;
  for (var i = 0; i < types.length; i++) {
    final encoded = _encode(types[i], values[i]);
    if (types[i].isDynamic) {
      heads.add(_word(BigInt.from(headLength + tailLength)));
      tails.add(encoded);
      tailLength += encoded.length;
    } else {
      heads.add(encoded);
    }
  }
  final out = BytesBuilder(copy: false);
  for (final head in heads) {
    out.add(head);
  }
  for (final tail in tails) {
    out.add(tail);
  }
  return out.toBytes();
}

Uint8List _encode(WalletAbiType type, Object value) {
  if (type is WalletAbiUint) {
    final v = value as BigInt;
    if (v.isNegative || v.bitLength > type.bits) {
      throw const FormatException('ABI uint out of range');
    }
    return _word(v);
  }
  if (type is WalletAbiInt) {
    final v = value as BigInt;
    final limit = BigInt.one << (type.bits - 1);
    if (v >= limit || v < -limit) {
      throw const FormatException('ABI int out of range');
    }
    return _word(v.isNegative ? (BigInt.one << 256) + v : v);
  }
  if (type is WalletAbiAddress) {
    final bytes = _bytes(value as String);
    if (bytes.length != 20) throw const FormatException('ABI address length');
    return Uint8List(32)..setRange(12, 32, bytes);
  }
  if (type is WalletAbiBool) {
    return _word((value as bool) ? BigInt.one : BigInt.zero);
  }
  if (type is WalletAbiFixedBytes) {
    final bytes = _bytes(value as String);
    if (bytes.length != type.length) {
      throw const FormatException('ABI fixed bytes length');
    }
    return Uint8List(32)..setRange(0, bytes.length, bytes);
  }
  if (type is WalletAbiBytes || type is WalletAbiString) {
    final bytes = type is WalletAbiString
        ? Uint8List.fromList(utf8.encode(value as String))
        : _bytes(value as String);
    final padded = Uint8List(32 + (bytes.length + 31) ~/ 32 * 32);
    padded.setRange(0, 32, _word(BigInt.from(bytes.length)));
    padded.setRange(32, 32 + bytes.length, bytes);
    return padded;
  }
  if (type is WalletAbiArray) {
    final items = (value as List).cast<Object>();
    if (type.length != null && items.length != type.length) {
      throw const FormatException('ABI fixed array length');
    }
    final body =
        walletAbiEncode(List.filled(items.length, type.element), items);
    if (type.length != null) return body;
    return Uint8List.fromList([..._word(BigInt.from(items.length)), ...body]);
  }
  if (type is WalletAbiTuple) {
    return walletAbiEncode(type.components, (value as List).cast<Object>());
  }
  throw const FormatException('Unsupported ABI type');
}

/// Decodes one call body, counting every value so overlapping offsets in
/// hostile calldata cannot make decoding expensive.
class _Decoder {
  _Decoder(this.data);
  final Uint8List data;
  int _budget = 4096;

  void _spend() {
    if (--_budget < 0) throw const FormatException('ABI value limit');
  }

  List<Object> tuple(List<WalletAbiType> types, int base, int depth) {
    if (depth > 8) throw const FormatException('ABI nesting too deep');
    final values = <Object>[];
    var head = base;
    for (final type in types) {
      _spend();
      if (type.isDynamic) {
        final start = base + _readLength(data, head);
        if (start > data.length) throw const FormatException('ABI offset');
        values.add(dynamicValue(type, start, depth + 1));
      } else {
        values.add(staticValue(type, head, depth + 1));
      }
      head += type.headSize;
    }
    return values;
  }

  Object staticValue(WalletAbiType type, int at, int depth) {
    if (type is WalletAbiArray) {
      return tuple(List.filled(type.length!, type.element), at, depth);
    }
    if (type is WalletAbiTuple) return tuple(type.components, at, depth);
    final word = _readWord(data, at);
    if (type is WalletAbiUint) return _uint(word);
    if (type is WalletAbiInt) {
      final raw = _uint(word);
      return raw >= BigInt.one << 255 ? raw - (BigInt.one << 256) : raw;
    }
    if (type is WalletAbiAddress) return _hex(word.sublist(12), prefix: true);
    if (type is WalletAbiBool) return _uint(word) != BigInt.zero;
    if (type is WalletAbiFixedBytes) {
      return _hex(word.sublist(0, type.length), prefix: true);
    }
    throw const FormatException('Unsupported ABI type');
  }

  Object dynamicValue(WalletAbiType type, int at, int depth) {
    if (type is WalletAbiBytes || type is WalletAbiString) {
      final length = _readLength(data, at);
      final start = at + 32;
      if (start + length > data.length) {
        throw const FormatException('ABI bytes length');
      }
      final bytes = data.sublist(start, start + length);
      return type is WalletAbiString
          ? utf8.decode(bytes)
          : _hex(bytes, prefix: true);
    }
    if (type is WalletAbiArray) {
      var count = type.length;
      var start = at;
      if (count == null) {
        count = _readLength(data, at);
        start = at + 32;
      }
      // Every element takes at least one word of head.
      if (count * 32 > data.length - start) {
        throw const FormatException('ABI array length');
      }
      return tuple(List.filled(count, type.element), start, depth);
    }
    if (type is WalletAbiTuple) return tuple(type.components, at, depth);
    throw const FormatException('Unsupported ABI type');
  }
}

Uint8List _readWord(Uint8List data, int at) {
  if (at < 0 || at + 32 > data.length) {
    throw const FormatException('ABI data too short');
  }
  return data.sublist(at, at + 32);
}

/// A length or offset word; anything past the data is malformed.
int _readLength(Uint8List data, int at) {
  final value = _uint(_readWord(data, at));
  if (value > BigInt.from(data.length)) {
    throw const FormatException('ABI length out of range');
  }
  return value.toInt();
}

class _TypeParser {
  _TypeParser(this.text);
  final String text;
  int position = 0;
  bool get done => position == text.length;

  WalletAbiType type() {
    WalletAbiType base;
    if (position < text.length && text[position] == '(') {
      position++;
      final components = <WalletAbiType>[];
      if (position < text.length && text[position] == ')') {
        position++;
      } else {
        while (true) {
          components.add(type());
          if (position >= text.length) {
            throw FormatException('Invalid ABI type $text');
          }
          final c = text[position++];
          if (c == ')') break;
          if (c != ',') throw FormatException('Invalid ABI type $text');
        }
      }
      base = WalletAbiTuple(components);
    } else {
      final match =
          RegExp(r'[a-z]+[0-9]*').matchAsPrefix(text, position);
      if (match == null) throw FormatException('Invalid ABI type $text');
      position = match.end;
      base = _elementary(match.group(0)!);
    }
    while (position < text.length && text[position] == '[') {
      final close = text.indexOf(']', position);
      if (close < 0) throw FormatException('Invalid ABI type $text');
      final size = text.substring(position + 1, close);
      position = close + 1;
      if (size.isEmpty) {
        base = WalletAbiArray(base);
      } else {
        final n = int.tryParse(size);
        if (n == null || n <= 0 || n > 64 || '$n' != size) {
          throw FormatException('Invalid ABI array size $text');
        }
        base = WalletAbiArray(base, n);
      }
    }
    return base;
  }

  WalletAbiType _elementary(String name) {
    if (name == 'address') return const WalletAbiAddress();
    if (name == 'bool') return const WalletAbiBool();
    if (name == 'bytes') return const WalletAbiBytes();
    if (name == 'string') return const WalletAbiString();
    final sized = RegExp(r'^(uint|int|bytes)([0-9]+)$').firstMatch(name);
    if (sized != null) {
      final n = int.parse(sized.group(2)!);
      if ('$n' != sized.group(2)) {
        throw FormatException('Invalid ABI type $name');
      }
      if (sized.group(1) == 'bytes') {
        if (n >= 1 && n <= 32) return WalletAbiFixedBytes(n);
      } else if (n >= 8 && n <= 256 && n % 8 == 0) {
        return sized.group(1) == 'uint' ? WalletAbiUint(n) : WalletAbiInt(n);
      }
    }
    throw FormatException('Unsupported ABI type $name');
  }
}

Uint8List _word(BigInt value) {
  final out = Uint8List(32);
  var v = value;
  for (var i = 31; i >= 0 && v > BigInt.zero; i--) {
    out[i] = (v & BigInt.from(0xff)).toInt();
    v = v >> 8;
  }
  if (v > BigInt.zero) throw const FormatException('ABI word overflow');
  return out;
}

BigInt _uint(List<int> bytes) {
  var v = BigInt.zero;
  for (final b in bytes) {
    v = (v << 8) | BigInt.from(b);
  }
  return v;
}

bool _sameBytes(List<int> a, List<int> b) {
  if (a.length != b.length) return false;
  for (var i = 0; i < a.length; i++) {
    if (a[i] != b[i]) return false;
  }
  return true;
}

Uint8List _bytes(String hex) {
  final text = hex.startsWith('0x') || hex.startsWith('0X')
      ? hex.substring(2)
      : hex;
  if (text.length.isOdd || !RegExp(r'^[0-9a-fA-F]*$').hasMatch(text)) {
    throw const FormatException('Invalid hex');
  }
  return Uint8List.fromList([
    for (var i = 0; i < text.length; i += 2)
      int.parse(text.substring(i, i + 2), radix: 16)
  ]);
}

String _hex(List<int> bytes, {bool prefix = false}) =>
    '${prefix ? '0x' : ''}${bytes.map((b) => b.toRadixString(16).padLeft(2, '0')).join()}';
