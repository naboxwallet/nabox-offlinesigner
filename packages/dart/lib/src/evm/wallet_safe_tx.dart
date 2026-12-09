import 'dart:convert';
import 'dart:typed_data';

import 'package:web3dart/crypto.dart' as crypto;

import 'safe_multisend_deployments.dart';

/// One call of a Safe transaction, as decoded offline.
class WalletSafeTxCall {
  const WalletSafeTxCall({
    required this.kind,
    required this.to,
    required this.value,
    this.fields = const {},
  });

  /// nativeTransfer, tokenTransfer, addOwner, removeOwner, swapOwner,
  /// changeThreshold, tokenRevoke, nftRevoke or nftOperatorRevoke.
  final String kind;

  /// The call's target: the recipient of a native transfer, the token or
  /// collection contract otherwise, or the Safe itself for owner changes.
  final String to;
  final BigInt value;

  /// recipient, amount, owner, oldOwner, newOwner, threshold, spender or
  /// tokenId: decimal numbers and lower-case addresses.
  final Map<String, String> fields;
}

/// A Safe transaction an offline Owner is asked to sign, decoded from its
/// EIP-712 typed data alone, with no network.
///
/// Only verified transfers, owner/threshold changes, and approval revocations
/// (single or batched via audited `MultiSendCallOnly`) are accepted. Gas
/// refunds, arbitrary delegate calls, and unknown calls are refused.
class WalletSafeTx {
  const WalletSafeTx._({
    required this.safe,
    required this.chainId,
    required this.nonce,
    required this.calls,
    required this.batch,
  });

  final String safe;
  final int chainId;

  /// Null for an execution call: the Safe runs it at its current nonce.
  final BigInt? nonce;
  final List<WalletSafeTxCall> calls;

  /// The calls run through MultiSendCallOnly, all or none.
  final bool batch;

  static const String _zero = '0x0000000000000000000000000000000000000000';

  /// Safe >= 1.3 EIP-712 schema, field for field in order.
  static const Map<String, List<Map<String, String>>> _types = {
    'EIP712Domain': [
      {'name': 'chainId', 'type': 'uint256'},
      {'name': 'verifyingContract', 'type': 'address'},
    ],
    'SafeTx': [
      {'name': 'to', 'type': 'address'},
      {'name': 'value', 'type': 'uint256'},
      {'name': 'data', 'type': 'bytes'},
      {'name': 'operation', 'type': 'uint8'},
      {'name': 'safeTxGas', 'type': 'uint256'},
      {'name': 'baseGas', 'type': 'uint256'},
      {'name': 'gasPrice', 'type': 'uint256'},
      {'name': 'gasToken', 'type': 'address'},
      {'name': 'refundReceiver', 'type': 'address'},
      {'name': 'nonce', 'type': 'uint256'},
    ],
  };

  static final String _transfer = _selector('transfer(address,uint256)'),
      _approve = _selector('approve(address,uint256)'),
      _approveAll = _selector('setApprovalForAll(address,bool)'),
      _addOwner = _selector('addOwnerWithThreshold(address,uint256)'),
      _removeOwner = _selector('removeOwner(address,address,uint256)'),
      _swapOwner = _selector('swapOwner(address,address,address)'),
      _changeThreshold = _selector('changeThreshold(uint256)'),
      _multiSend = _selector('multiSend(bytes)');

  static String _selector(String signature) => crypto
      .keccak256(Uint8List.fromList(utf8.encode(signature)))
      .sublist(0, 4)
      .map((b) => b.toRadixString(16).padLeft(2, '0'))
      .join();

  /// Whether [text] is typed data for a Safe transaction at all.
  static bool isSafeTx(String text) {
    try {
      final value = jsonDecode(text);
      return value is Map && value['primaryType'] == 'SafeTx';
    } on FormatException {
      return false;
    }
  }

  /// Throws [FormatException] for anything this verifier refuses.
  static WalletSafeTx decode(String text, {required int chainId}) {
    final Object? json;
    try {
      json = jsonDecode(text);
    } on FormatException {
      throw const FormatException('safe_tx_malformed');
    }
    if (json is! Map ||
        !_exactKeys(
            json, const {'types', 'domain', 'primaryType', 'message'}) ||
        json['primaryType'] != 'SafeTx' ||
        jsonEncode(json['types']) != jsonEncode(_types)) {
      throw const FormatException('safe_tx_malformed');
    }
    final domain = json['domain'], m = json['message'];
    if (domain is! Map ||
        !_exactKeys(domain, const {'chainId', 'verifyingContract'}) ||
        domain['chainId'] != chainId ||
        m is! Map ||
        !_exactKeys(m, {for (final f in _types['SafeTx']!) f['name']!})) {
      throw const FormatException('safe_tx_malformed');
    }
    final operation = m['operation'];
    return fromCall(
      safe: _address(domain['verifyingContract']),
      chainId: chainId,
      to: _address(m['to']),
      value: _uint(m['value']),
      data: _bytes(m['data']),
      operation: operation is int ? operation : -1,
      safeTxGas: _uint(m['safeTxGas']),
      baseGas: _uint(m['baseGas']),
      gasPrice: _uint(m['gasPrice']),
      gasToken: _address(m['gasToken']),
      refundReceiver: _address(m['refundReceiver']),
      nonce: _uint(m['nonce']),
    );
  }

  /// The same rules for the fields of an `execTransaction` call.
  static WalletSafeTx fromCall({
    required String safe,
    required int chainId,
    required String to,
    required BigInt value,
    required Uint8List data,
    required int operation,
    required BigInt safeTxGas,
    required BigInt baseGas,
    required BigInt gasPrice,
    required String gasToken,
    required String refundReceiver,
    BigInt? nonce,
  }) {
    safe = _address(safe);
    to = _address(to);
    if (safeTxGas != BigInt.zero ||
        baseGas != BigInt.zero ||
        gasPrice != BigInt.zero ||
        _address(gasToken) != _zero ||
        _address(refundReceiver) != _zero) {
      throw const FormatException('safe_tx_refund');
    }
    final List<WalletSafeTxCall> calls;
    var batch = false;
    if (operation == 0) {
      calls = [_call(safe, to, value, data)];
    } else if (operation == 1) {
      if (to != SafeMultiSendDeployments.forChain(chainId)?.address ||
          value != BigInt.zero) {
        throw const FormatException('safe_tx_delegate');
      }
      calls = _multiSendCalls(safe, data);
      batch = true;
    } else {
      throw const FormatException('safe_tx_malformed');
    }
    return WalletSafeTx._(
      safe: safe,
      chainId: chainId,
      nonce: nonce,
      calls: List.unmodifiable(calls),
      batch: batch,
    );
  }

  static List<WalletSafeTxCall> _multiSendCalls(String safe, Uint8List data) {
    if (data.length < 68 ||
        _hexOf(data.sublist(0, 4)) != _multiSend ||
        _number(data.sublist(4, 36)) != BigInt.from(32)) {
      throw const FormatException('safe_tx_delegate');
    }
    final declared = _number(data.sublist(36, 68));
    if (declared > BigInt.from(data.length)) {
      throw const FormatException('safe_tx_delegate');
    }
    final length = declared.toInt();
    final padded = (length + 31) ~/ 32 * 32;
    if (length <= 0 ||
        data.length != 68 + padded ||
        data.sublist(68 + length).any((b) => b != 0)) {
      throw const FormatException('safe_tx_delegate');
    }
    final packed = data.sublist(68, 68 + length);
    final calls = <WalletSafeTxCall>[];
    var offset = 0;
    while (offset < packed.length) {
      if (packed.length - offset < 85 || packed[offset] != 0) {
        throw const FormatException('safe_tx_delegate');
      }
      final to = _hexOf(packed.sublist(offset + 1, offset + 21), prefix: true);
      final value = _number(packed.sublist(offset + 21, offset + 53));
      final declaredSize = _number(packed.sublist(offset + 53, offset + 85));
      offset += 85;
      if (declaredSize > BigInt.from(packed.length - offset) ||
          calls.length >= 50) {
        throw const FormatException('safe_tx_delegate');
      }
      final size = declaredSize.toInt();
      calls.add(_call(
        safe,
        to,
        value,
        Uint8List.fromList(packed.sublist(offset, offset + size)),
      ));
      offset += size;
    }
    return calls;
  }

  static WalletSafeTxCall _call(
    String safe,
    String to,
    BigInt value,
    Uint8List data,
  ) {
    if (data.isEmpty) {
      if (value <= BigInt.zero) {
        throw const FormatException('safe_tx_unknown_call');
      }
      return WalletSafeTxCall(
        kind: 'nativeTransfer',
        to: to,
        value: value,
        fields: {'recipient': to, 'amount': '$value'},
      );
    }
    if (value != BigInt.zero || data.length < 4) {
      throw const FormatException('safe_tx_unknown_call');
    }
    final selector = _hexOf(data.sublist(0, 4));
    final words = data.length - 4;
    String address(int i) {
      final word = data.sublist(4 + 32 * i, 36 + 32 * i);
      if (word.take(12).any((b) => b != 0)) {
        throw const FormatException('safe_tx_malformed');
      }
      return _hexOf(word.sublist(12), prefix: true);
    }

    BigInt number(int i) => _number(data.sublist(4 + 32 * i, 36 + 32 * i));
    WalletSafeTxCall call(String kind, Map<String, String> fields) =>
        WalletSafeTxCall(kind: kind, to: to, value: value, fields: fields);

    if (selector == _transfer && words == 64 && number(1) > BigInt.zero) {
      return call(
        'tokenTransfer',
        {'recipient': address(0), 'amount': '${number(1)}'},
      );
    }
    if (selector == _approve && words == 64) {
      final spender = address(0);
      if (spender == _zero) {
        return call('nftRevoke', {'tokenId': '${number(1)}'});
      }
      if (number(1) == BigInt.zero) {
        return call('tokenRevoke', {'spender': spender});
      }
    }
    if (selector == _approveAll && words == 64 && number(1) == BigInt.zero) {
      return call('nftOperatorRevoke', {'spender': address(0)});
    }
    if (to == safe) {
      BigInt threshold(int i) => number(i) > BigInt.zero
          ? number(i)
          : throw const FormatException('safe_tx_malformed');
      if (selector == _addOwner && words == 64) {
        return call(
          'addOwner',
          {'owner': address(0), 'threshold': '${threshold(1)}'},
        );
      }
      if (selector == _removeOwner && words == 96) {
        address(0);
        return call(
          'removeOwner',
          {'owner': address(1), 'threshold': '${threshold(2)}'},
        );
      }
      if (selector == _swapOwner && words == 96) {
        address(0);
        return call(
          'swapOwner',
          {'oldOwner': address(1), 'newOwner': address(2)},
        );
      }
      if (selector == _changeThreshold && words == 32) {
        return call('changeThreshold', {'threshold': '${threshold(0)}'});
      }
    }
    throw const FormatException('safe_tx_unknown_call');
  }

  static bool _exactKeys(Map value, Set<String> keys) =>
      value.length == keys.length && value.keys.every(keys.contains);

  static String _address(Object? value) {
    if (value is! String || !RegExp(r'^0x[0-9a-fA-F]{40}$').hasMatch(value)) {
      throw const FormatException('safe_tx_malformed');
    }
    return value.toLowerCase();
  }

  static BigInt _uint(Object? value) {
    final text = value is int && value >= 0 ? '$value' : value;
    if (text is! String || !RegExp(r'^(0|[1-9][0-9]{0,76})$').hasMatch(text)) {
      throw const FormatException('safe_tx_malformed');
    }
    final number = BigInt.parse(text);
    if (number >= BigInt.one << 256) {
      throw const FormatException('safe_tx_malformed');
    }
    return number;
  }

  static Uint8List _bytes(Object? value) {
    if (value is! String ||
        !RegExp(r'^0x([0-9a-fA-F]{2})*$').hasMatch(value) ||
        value.length > 2 + 128 * 1024) {
      throw const FormatException('safe_tx_malformed');
    }
    final hex = value.substring(2);
    return Uint8List.fromList([
      for (var i = 0; i < hex.length; i += 2)
        int.parse(hex.substring(i, i + 2), radix: 16),
    ]);
  }

  static BigInt _number(List<int> bytes) =>
      bytes.fold(BigInt.zero, (v, b) => (v << 8) | BigInt.from(b));

  static String _hexOf(List<int> bytes, {bool prefix = false}) =>
      '${prefix ? '0x' : ''}${bytes.map((b) => b.toRadixString(16).padLeft(2, '0')).join()}';
}
