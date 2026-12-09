import 'dart:collection';
import 'dart:convert';
import 'dart:typed_data';

import 'package:web3dart/crypto.dart' as crypto;

import '../evm/safe_abi.dart';

/// Strict EIP-712 & Safe message hashing, failing closed on integer widths,
/// array dimensions, required fields, nesting depth, and byte lengths.
class SafeMessageSigner {
  SafeMessageSigner._();

  static const int maxPayloadBytes = 128 * 1024;
  static const int maxDepth = 32;

  static String normalizeMessage(String message) {
    if (utf8.encode(message).length > maxPayloadBytes) {
      throw const FormatException('safe_message_too_large');
    }
    if (RegExp(r'^0x(?:[0-9a-fA-F]{2})*$').hasMatch(message)) {
      try {
        return utf8.decode(crypto.hexToBytes(message));
      } on FormatException {
        // Opaque hex remains a string, shown in full.
      }
    }
    return message;
  }

  static String originalMessageHash(Object message) {
    if (message is String) {
      final bytes = utf8.encode(message);
      if (bytes.length > maxPayloadBytes) {
        throw const FormatException('safe_message_too_large');
      }
      return _hex(personalHash(bytes));
    }
    return _hex(hashTypedData(normalizeTypedData(message)));
  }

  static Uint8List personalHash(List<int> message) =>
      crypto.keccak256(Uint8List.fromList([
        ...utf8.encode('\u0019Ethereum Signed Message:\n${message.length}'),
        ...message,
      ]));

  static String safeMessageHash({
    required String safeAddress,
    required int chainId,
    required Object message,
  }) {
    if (chainId <= 0) throw const FormatException('Invalid chain id');
    return _hex(hashTypedData(normalizeTypedData({
      'types': {
        'EIP712Domain': [
          {'name': 'chainId', 'type': 'uint256'},
          {'name': 'verifyingContract', 'type': 'address'},
        ],
        'SafeMessage': [
          {'name': 'message', 'type': 'bytes'},
        ],
      },
      'domain': {
        'chainId': chainId,
        'verifyingContract': SafeAbi.normalizeAddress(safeAddress),
      },
      'primaryType': 'SafeMessage',
      'message': {'message': originalMessageHash(message)},
    })));
  }

  static String sign({
    required String safeMessageHash,
    required String privateKeyHex,
  }) =>
      signDigestHex(crypto.hexToBytes(_hash(safeMessageHash)), privateKeyHex);

  static String signDigestHex(Uint8List digest, String privateKeyHex) {
    final normalized =
        privateKeyHex.startsWith('0x') ? privateKeyHex : '0x$privateKeyHex';
    final pkBytes = crypto.hexToBytes(normalized);
    final sig = crypto.sign(digest, pkBytes);
    var v = sig.v;
    if (v < 27) v += 27;
    final r = sig.r.toRadixString(16).padLeft(64, '0');
    final s = sig.s.toRadixString(16).padLeft(64, '0');
    return '0x$r$s${v.toRadixString(16).padLeft(2, '0')}';
  }

  static String recoverOwner(String hash, String signature) {
    final bytes = crypto.hexToBytes(SafeAbi.normalizeHex(signature));
    if (bytes.length != 65) throw const FormatException('Invalid signature');
    final v = bytes[64];
    if (v != 27 && v != 28 && v != 31 && v != 32) {
      throw const FormatException('Unsupported EOA signature');
    }
    var digest = crypto.hexToBytes(_hash(hash));
    if (v > 30) digest = personalHash(digest);
    final r = BigInt.parse(_hex(bytes.sublist(0, 32)).substring(2), radix: 16);
    final s = BigInt.parse(_hex(bytes.sublist(32, 64)).substring(2), radix: 16);
    final pub =
        crypto.ecRecover(digest, crypto.MsgSignature(r, s, v > 30 ? v - 4 : v));
    return _hex(crypto.publicKeyToAddress(pub));
  }

  static Map<String, dynamic> normalizeTypedData(Object data) {
    if (data is! Map) throw const FormatException('Invalid typed data');
    var nodes = 0;
    void validateJson(Object? value, int depth) {
      _depth(depth);
      if (++nodes > 16384) throw const FormatException('Typed data size limit');
      if (value is Map) {
        if (value.keys.any((key) => key is! String)) {
          throw const FormatException('Invalid JSON key');
        }
        for (final entry in value.values) {
          validateJson(entry, depth + 1);
        }
      } else if (value is List) {
        if (value.length > 4096) {
          throw const FormatException('Array size limit');
        }
        for (final entry in value) {
          validateJson(entry, depth + 1);
        }
      } else if (value != null &&
          value is! String &&
          value is! bool &&
          value is! int) {
        throw const FormatException('Invalid JSON value');
      }
    }

    validateJson(data, 0);
    final encoded = jsonEncode(data);
    if (utf8.encode(encoded).length > maxPayloadBytes) {
      throw const FormatException('safe_message_too_large');
    }
    final typed = (jsonDecode(encoded) as Map).cast<String, dynamic>();
    final rawTypes = typed['types'];
    final domain = typed['domain'];
    if (rawTypes is! Map ||
        domain is! Map ||
        typed['message'] is! Map ||
        rawTypes.isEmpty ||
        rawTypes.length > 128) {
      throw const FormatException('Invalid typed data');
    }
    final types = <String, dynamic>{};
    for (final entry in rawTypes.entries) {
      if (entry.key is! String ||
          !RegExp(r'^[A-Za-z_][A-Za-z0-9_]*$').hasMatch(entry.key) ||
          RegExp(r'^(?:u?int[0-9]*|bytes[0-9]*|address|bool|string)$')
              .hasMatch(entry.key) ||
          entry.value is! List ||
          (entry.value as List).length > 128) {
        throw const FormatException('Invalid typed data types');
      }
      final names = <String>{};
      types[entry.key] = (entry.value as List).map((field) {
        if (field is! Map ||
            field.length != 2 ||
            field['name'] is! String ||
            field['type'] is! String ||
            !RegExp(r'^[A-Za-z_][A-Za-z0-9_]*$').hasMatch(field['name']) ||
            !names.add(field['name'])) {
          throw const FormatException('Invalid typed data field');
        }
        return <String, dynamic>{'name': field['name'], 'type': field['type']};
      }).toList();
    }
    if (!types.containsKey('EIP712Domain')) {
      const fields = {
        'name': 'string',
        'version': 'string',
        'chainId': 'uint256',
        'verifyingContract': 'address',
        'salt': 'bytes32',
      };
      if (domain.keys.any((name) => !fields.containsKey(name))) {
        throw const FormatException('Unknown domain field');
      }
      types['EIP712Domain'] = [
        for (final entry in fields.entries)
          if (domain.containsKey(entry.key))
            {'name': entry.key, 'type': entry.value},
      ];
    }
    for (final fields in types.values) {
      for (final field in fields as List) {
        _validateType(field['type'] as String, types);
      }
    }
    var primary = typed['primaryType'];
    if (primary == null) {
      final referenced = <String>{};
      for (final fields in types.values) {
        for (final field in fields as List) {
          referenced.add(_base(field['type']));
        }
      }
      final roots = types.keys
          .where((name) => name != 'EIP712Domain' && !referenced.contains(name))
          .toList();
      if (roots.length != 1) {
        throw const FormatException('Ambiguous primary type');
      }
      primary = roots.single;
    }
    if (primary is! String ||
        !types.containsKey(primary) ||
        primary == 'EIP712Domain') {
      throw const FormatException('Invalid primary type');
    }
    final result = <String, dynamic>{
      'types': types,
      'domain': domain,
      'primaryType': primary,
      'message': typed['message'],
    };
    hashTypedData(result);
    return _freeze(result) as Map<String, dynamic>;
  }

  static Uint8List hashTypedData(Map<String, dynamic> typed) {
    final types = (typed['types'] as Map).cast<String, dynamic>();
    return crypto.keccak256(Uint8List.fromList([
      0x19,
      0x01,
      ..._struct('EIP712Domain', typed['domain'], types, 0),
      ..._struct(typed['primaryType'] as String, typed['message'], types, 0),
    ]));
  }

  static Uint8List _struct(
    String type,
    Object? value,
    Map<String, dynamic> types,
    int depth,
  ) {
    _depth(depth);
    if (value is! Map || !types.containsKey(type)) {
      throw const FormatException('Invalid struct');
    }
    final fields = types[type] as List;
    if (value.length != fields.length ||
        fields.any((field) => !value.containsKey(field['name']))) {
      throw const FormatException('Missing or unexpected struct field');
    }
    final dependencies = <String>{};
    void visit(String name) {
      if (!dependencies.add(name)) return;
      for (final field in types[name] as List) {
        final dependency = _base(field['type']);
        if (types.containsKey(dependency)) visit(dependency);
      }
    }

    visit(type);
    dependencies.remove(type);
    final sorted = dependencies.toList()..sort();
    String describe(String name) =>
        '$name(${(types[name] as List).map((field) => '${field['type']} ${field['name']}').join(',')})';
    final typeHash = crypto.keccak256(Uint8List.fromList(
      utf8.encode([type, ...sorted].map(describe).join()),
    ));
    return crypto.keccak256(Uint8List.fromList([
      ...typeHash,
      for (final field in fields)
        ..._value(field['type'], value[field['name']], types, depth + 1),
    ]));
  }

  static Uint8List _value(
    String type,
    Object? value,
    Map<String, dynamic> types,
    int depth,
  ) {
    _depth(depth);
    final array = RegExp(r'^(.*)\[([0-9]*)\]$').firstMatch(type);
    if (array != null) {
      if (value is! List ||
          value.length > 4096 ||
          (array[2]!.isNotEmpty && value.length != int.parse(array[2]!))) {
        throw const FormatException('Invalid typed array');
      }
      return crypto.keccak256(Uint8List.fromList([
        for (final item in value) ..._value(array[1]!, item, types, depth + 1),
      ]));
    }
    if (types.containsKey(type)) return _struct(type, value, types, depth + 1);
    if (type == 'string') {
      if (value is! String) throw const FormatException('Invalid string');
      return crypto.keccak256(Uint8List.fromList(utf8.encode(value)));
    }
    if (type == 'bytes' || type.startsWith('bytes')) {
      if (value is! String ||
          !RegExp(r'^0x(?:[0-9a-fA-F]{2})*$').hasMatch(value)) {
        throw const FormatException('Invalid bytes');
      }
      final bytes = crypto.hexToBytes(value);
      if (type == 'bytes') return crypto.keccak256(bytes);
      if (bytes.length != int.parse(type.substring(5))) {
        throw const FormatException('Invalid fixed bytes');
      }
      return Uint8List(32)..setRange(0, bytes.length, bytes);
    }
    if (type == 'address') {
      if (value is! String) throw const FormatException('Invalid address');
      return crypto.hexToBytes('0x${SafeAbi.wordAddress(value)}');
    }
    if (type == 'bool') {
      if (value is! bool) throw const FormatException('Invalid bool');
      return _uint(value ? BigInt.one : BigInt.zero);
    }
    final integer = RegExp(r'^(u?int)([0-9]*)$').firstMatch(type)!;
    final bits = integer[2]!.isEmpty ? 256 : int.parse(integer[2]!);
    BigInt parsed;
    if (value is int && value.abs() <= 9007199254740991) {
      parsed = BigInt.from(value);
    } else if (value is String &&
        RegExp(r'^(?:-?[0-9]+|0x[0-9a-fA-F]+)$').hasMatch(value)) {
      parsed = value.startsWith('0x')
          ? BigInt.parse(value.substring(2), radix: 16)
          : BigInt.parse(value);
    } else {
      throw const FormatException('Invalid integer');
    }
    final signed = integer[1] == 'int';
    final bound = BigInt.one << (signed ? bits - 1 : bits);
    if (parsed >= bound || parsed < (signed ? -bound : BigInt.zero)) {
      throw const FormatException('Integer out of range');
    }
    return _uint(parsed.isNegative ? (BigInt.one << 256) + parsed : parsed);
  }

  static void _validateType(String type, Map<String, dynamic> types) {
    final array = RegExp(r'^(.*)\[([0-9]*)\]$').firstMatch(type);
    if (array != null) {
      if (array[2]!.isNotEmpty &&
          (!RegExp(r'^[1-9][0-9]*$').hasMatch(array[2]!) ||
              int.tryParse(array[2]!) == null ||
              int.parse(array[2]!) <= 0 ||
              int.parse(array[2]!) > 4096)) {
        throw const FormatException('Invalid array dimension');
      }
      _validateType(array[1]!, types);
      return;
    }
    if (types.containsKey(type) ||
        const {'string', 'bytes', 'address', 'bool'}.contains(type)) {
      return;
    }
    final bytes = RegExp(r'^bytes([1-9][0-9]?)$').firstMatch(type);
    if (bytes != null &&
        int.parse(bytes[1]!) >= 1 &&
        int.parse(bytes[1]!) <= 32) {
      return;
    }
    final integer = RegExp(r'^(?:uint|int)([1-9][0-9]*)$').firstMatch(type);
    if (integer != null) {
      final bits = integer[1]!.isEmpty ? 256 : int.tryParse(integer[1]!);
      if (bits != null && bits >= 8 && bits <= 256 && bits % 8 == 0) return;
    }
    throw const FormatException('Unknown typed data type');
  }

  static String _base(String type) =>
      type.replaceAll(RegExp(r'\[[0-9]*\]'), '');

  static void _depth(int depth) {
    if (depth > maxDepth) {
      throw const FormatException('Typed data nesting limit');
    }
  }

  static Object? _freeze(Object? value) => value is Map
      ? UnmodifiableMapView<String, dynamic>({
          for (final entry in value.entries)
            entry.key as String: _freeze(entry.value),
        })
      : value is List
          ? List<Object?>.unmodifiable(value.map(_freeze))
          : value;

  static Uint8List _uint(BigInt value) =>
      crypto.hexToBytes('0x${SafeAbi.wordUint(value)}');

  static String _hash(String value) {
    if (!RegExp(r'^0x[0-9a-fA-F]{64}$').hasMatch(value)) {
      throw const FormatException('Invalid message hash');
    }
    return value.toLowerCase();
  }

  static String _hex(List<int> bytes) =>
      '0x${bytes.map((byte) => byte.toRadixString(16).padLeft(2, '0')).join()}';
}
