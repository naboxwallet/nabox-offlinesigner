import 'dart:convert';
import 'dart:typed_data';

import 'package:ed25519_edwards/ed25519_edwards.dart' as ed;
import 'package:hex/hex.dart';
import 'package:pointycastle/digests/sha3.dart';

import '../models/signing_network.dart';

/// An Aptos wallet-standard signMessage payload. [fullMessage] is the exact
/// UTF-8 string signed by Ed25519; JSON formatting itself is never signed.
final class AptosMessagePlan {
  const AptosMessagePlan._({
    required this.message,
    required this.nonce,
    required this.fullMessage,
    this.address,
    this.application,
    this.chainId,
  });

  final String message;
  final String nonce;
  final String fullMessage;
  final String? address;
  final String? application;
  final int? chainId;
}

/// Offline signing and independent verification for Aptos Ed25519 accounts.
/// The public key is required for verification because an Aptos address is a
/// one-way SHA3-256 hash and cannot be recovered from an Ed25519 signature.
class WalletAptosMessage {
  WalletAptosMessage._();

  static const String scheme = 'aptos-sign-message';

  static bool supports(WalletToolNetwork network, String selectedScheme) =>
      network.chain == 'Aptos' &&
      network.family == 'aptos' &&
      network.networkId == 'aptos:mainnet' &&
      selectedScheme == scheme;

  static String canonicalAddress(String address) {
    final normalized = address.toLowerCase();
    if (!RegExp(r'^0x[0-9a-f]{1,64}$').hasMatch(normalized)) {
      throw const FormatException('Invalid Aptos address');
    }
    return '0x${normalized.substring(2).padLeft(64, '0')}';
  }

  static String buildFullMessage({
    required String message,
    required String nonce,
    String? address,
    String? application,
    int? chainId,
  }) {
    final fullMessage = StringBuffer('APTOS');
    if (address != null) fullMessage.write('\naddress: $address');
    if (application != null) {
      fullMessage.write('\napplication: $application');
    }
    if (chainId != null) fullMessage.write('\nchainId: $chainId');
    fullMessage
      ..write('\nmessage: $message')
      ..write('\nnonce: $nonce');
    return fullMessage.toString();
  }

  static AptosMessagePlan parse(
    WalletToolNetwork network,
    String sender,
    String jsonText,
  ) {
    if (!supports(network, scheme)) {
      throw const FormatException('Unsupported Aptos message network');
    }
    final expected = canonicalAddress(sender);
    final rawBytes = utf8.encode(jsonText);
    if (rawBytes.length > 64 * 1024 || utf8.decode(rawBytes) != jsonText) {
      throw const FormatException('Invalid or oversized Aptos message');
    }
    final dynamic decoded = jsonDecode(jsonText);
    if (decoded is! Map<String, dynamic> ||
        decoded.keys.any((k) => !const {
              'message',
              'nonce',
              'address',
              'application',
              'chainId',
            }.contains(k))) {
      throw const FormatException('Invalid Aptos message fields');
    }
    _rejectDuplicateFields(jsonText);
    final message = _field(decoded['message'], 'message', 16 * 1024);
    final nonce = _field(decoded['nonce'], 'nonce', 256, singleLine: true);
    String? address;
    if (decoded.containsKey('address')) {
      address = _field(decoded['address'], 'address', 66, singleLine: true);
      if (canonicalAddress(address) != expected) {
        throw const FormatException('Aptos message address mismatch');
      }
    }
    String? application;
    if (decoded.containsKey('application')) {
      application =
          _field(decoded['application'], 'application', 2048, singleLine: true);
    }
    int? chainId;
    if (decoded.containsKey('chainId')) {
      if (decoded['chainId'] is! int || decoded['chainId'] != 1) {
        throw const FormatException('Aptos chainId does not match mainnet');
      }
      chainId = 1;
    }
    final fullMessage = buildFullMessage(
      message: message,
      nonce: nonce,
      address: address,
      application: application,
      chainId: chainId,
    );
    return AptosMessagePlan._(
      message: message,
      nonce: nonce,
      address: address,
      application: application,
      chainId: chainId,
      fullMessage: fullMessage,
    );
  }

  static void _rejectDuplicateFields(String source) {
    var offset = 0;
    bool whitespace(int value) =>
        value == 0x20 || value == 0x09 || value == 0x0a || value == 0x0d;
    void skipWhitespace() {
      while (offset < source.length && whitespace(source.codeUnitAt(offset))) {
        offset++;
      }
    }

    String readString() {
      final start = offset++;
      while (offset < source.length) {
        final char = source.codeUnitAt(offset++);
        if (char == 0x5c) {
          offset++;
        } else if (char == 0x22) {
          return jsonDecode(source.substring(start, offset)) as String;
        }
      }
      throw const FormatException('Unterminated Aptos message string');
    }

    skipWhitespace();
    offset++;
    final names = <String>{};
    while (true) {
      skipWhitespace();
      if (source.codeUnitAt(offset) == 0x7d) return;
      final name = readString();
      if (!names.add(name)) {
        throw const FormatException('Duplicate Aptos message field');
      }
      skipWhitespace();
      offset++;
      skipWhitespace();
      final first = source.codeUnitAt(offset);
      if (first == 0x22) {
        readString();
      } else {
        if (first == 0x7b || first == 0x5b) {
          throw const FormatException('Aptos message fields must be scalar');
        }
        while (offset < source.length &&
            source.codeUnitAt(offset) != 0x2c &&
            source.codeUnitAt(offset) != 0x7d) {
          offset++;
        }
      }
      skipWhitespace();
      if (source.codeUnitAt(offset) == 0x7d) return;
      offset++;
    }
  }

  static String _field(
    Object? value,
    String name,
    int maximum, {
    bool singleLine = false,
  }) {
    if (value is! String || value.isEmpty) {
      throw FormatException('Aptos $name is required');
    }
    final bytes = utf8.encode(value);
    if (bytes.length > maximum ||
        utf8.decode(bytes) != value ||
        (singleLine && RegExp(r'[\r\n\u0085\u2028\u2029]').hasMatch(value))) {
      throw FormatException('Invalid Aptos $name');
    }
    return value;
  }

  static ({String signature, String publicKey}) sign(
    WalletToolNetwork network,
    String sender,
    String jsonText,
    String privateKeyHex,
  ) {
    final plan = parse(network, sender, jsonText);
    var hex = privateKeyHex;
    if (hex.startsWith('0x')) hex = hex.substring(2);
    if (!RegExp(r'^[0-9a-fA-F]{64}$').hasMatch(hex)) {
      throw const FormatException('Invalid signing key');
    }
    final seed = Uint8List.fromList(HEX.decode(hex));
    try {
      final key = ed.newKeyFromSeed(seed);
      final publicKey = HEX.encode(ed.public(key).bytes);
      if (addressFromPublicKey(publicKey) != canonicalAddress(sender)) {
        throw const FormatException('Aptos signing key does not match sender');
      }
      final signature = HEX.encode(ed.sign(key, utf8.encode(plan.fullMessage)));
      if (!verify(
        network,
        sender,
        jsonText,
        signature: signature,
        publicKey: publicKey,
      )) {
        throw StateError('Aptos message verification failed');
      }
      return (signature: signature, publicKey: publicKey);
    } finally {
      seed.fillRange(0, seed.length, 0);
    }
  }

  static bool verify(
    WalletToolNetwork network,
    String sender,
    String jsonText, {
    required String signature,
    required String publicKey,
  }) {
    try {
      final plan = parse(network, sender, jsonText);
      final sig = _hexBytes(signature, 64);
      final key = _hexBytes(publicKey, 32);
      if (addressFromPublicKey(HEX.encode(key)) != canonicalAddress(sender)) {
        return false;
      }
      return ed.verify(
        ed.PublicKey(key),
        Uint8List.fromList(utf8.encode(plan.fullMessage)),
        sig,
      );
    } catch (_) {
      return false;
    }
  }

  static String addressFromPublicKey(String publicKey) {
    final key = _hexBytes(publicKey, 32);
    final hash = SHA3Digest(256).process(Uint8List.fromList([...key, 0]));
    return '0x${HEX.encode(hash)}';
  }

  static Uint8List _hexBytes(String value, int bytes) {
    final hex = value.startsWith('0x') ? value.substring(2) : value;
    if (hex.length != bytes * 2 || !RegExp(r'^[0-9a-fA-F]+$').hasMatch(hex)) {
      throw const FormatException('Invalid Aptos signature or public key');
    }
    return Uint8List.fromList(HEX.decode(hex));
  }
}
