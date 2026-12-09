import 'dart:convert';
import 'dart:typed_data';

import 'package:ed25519_edwards/ed25519_edwards.dart' as ed;
import 'package:hex/hex.dart';
import 'package:pointycastle/digests/blake2b.dart';

import '../crypto/base58.dart';
import '../models/signing_network.dart';

/// Chain-native offline message signing for Solana and Sui Ed25519 accounts.
///
/// Solana signs the original UTF-8 bytes. Sui signs its personal-message
/// intent digest (`Blake2b-256([3, 0, 0] || ULEB128(len) || utf8Bytes)`) and
/// returns the standard 97-byte Base64 flag/signature/public-key envelope.
class WalletEd25519Message {
  WalletEd25519Message._();

  static bool supports(WalletToolNetwork network, String scheme) =>
      (network.family == 'sol' &&
          network.chain == 'SOL' &&
          network.networkId == 'sol:mainnet' &&
          scheme == 'solana-message') ||
      (network.family == 'sui' &&
          network.chain == 'SUI' &&
          network.networkId == 'sui:mainnet' &&
          scheme == 'sui-personal-message');

  static Uint8List _message(
    WalletToolNetwork network,
    String scheme,
    String text,
  ) {
    if (!supports(network, scheme)) {
      throw const FormatException('Unsupported Ed25519 message network');
    }
    final bytes = Uint8List.fromList(utf8.encode(text));
    if (bytes.isEmpty ||
        bytes.length > 64 * 1024 ||
        utf8.decode(bytes) != text) {
      throw const FormatException('Invalid message length or Unicode');
    }
    return bytes;
  }

  /// Sui personal-message intent digest (`Blake2b-256`), or `null` for Solana.
  static Uint8List? digest(
    WalletToolNetwork network,
    String scheme,
    String text,
  ) {
    final bytes = _message(network, scheme, text);
    return network.family == 'sui' ? suiPersonalMessageDigest(bytes) : null;
  }

  /// Exact Sui personal-message intent bytes (`[3, 0, 0] || ULEB128(len) || msg`).
  static Uint8List suiPersonalMessageIntentBytes(Uint8List messageBytes) {
    if (messageBytes.isEmpty || messageBytes.length > 64 * 1024) {
      throw ArgumentError('SUI message has an invalid length');
    }
    return Uint8List.fromList(<int>[
      3,
      0,
      0,
      ..._uleb128(messageBytes.length),
      ...messageBytes,
    ]);
  }

  /// Blake2b-256 digest over Sui personal-message intent bytes.
  static Uint8List suiPersonalMessageDigest(Uint8List messageBytes) =>
      Blake2bDigest(digestSize: 32)
          .process(suiPersonalMessageIntentBytes(messageBytes));

  static String canonicalAddress(
    WalletToolNetwork network,
    String scheme,
    String sender,
  ) {
    if (!supports(network, scheme)) {
      throw const FormatException('Unsupported Ed25519 message network');
    }
    if (network.family == 'sol') {
      final bytes = Base58.decode(sender);
      if (bytes == null || bytes.length != 32 || Base58.encode(bytes) != sender) {
        throw const FormatException('Invalid Solana address');
      }
      return sender;
    }
    final lower = sender.toLowerCase();
    if (!RegExp(r'^0x[0-9a-f]{1,64}$').hasMatch(lower)) {
      throw const FormatException('Invalid Sui address');
    }
    return '0x${lower.substring(2).padLeft(64, '0')}';
  }

  static String sign(
    WalletToolNetwork network,
    String scheme,
    String sender,
    String text,
    String privateKeyHex,
  ) {
    final bytes = _message(network, scheme, text);
    final expected = canonicalAddress(network, scheme, sender);
    var hex = privateKeyHex;
    if (hex.startsWith('0x')) hex = hex.substring(2);
    if (!RegExp(r'^[0-9a-fA-F]{64}$').hasMatch(hex)) {
      throw const FormatException('Invalid signing key');
    }
    final seed = Uint8List.fromList(HEX.decode(hex));
    try {
      final key = ed.newKeyFromSeed(seed);
      final publicKey = Uint8List.fromList(ed.public(key).bytes);
      final address = network.family == 'sol'
          ? Base58.encode(publicKey)
          : suiAddressFromPublicKey(publicKey);
      if (address != expected) {
        throw const FormatException('Signing key does not match address');
      }
      if (network.family == 'sol') {
        return Base58.encode(Uint8List.fromList(ed.sign(key, bytes)));
      }
      final signed = ed.sign(key, suiPersonalMessageDigest(bytes));
      return base64Encode([0, ...signed, ...publicKey]);
    } finally {
      seed.fillRange(0, seed.length, 0);
    }
  }

  static bool verify(
    WalletToolNetwork network,
    String scheme,
    String sender,
    String text,
    String signature,
  ) {
    try {
      final bytes = _message(network, scheme, text);
      final expected = canonicalAddress(network, scheme, sender);
      late final List<int> key;
      late final List<int> sig;
      late final List<int> payload;
      if (network.family == 'sol') {
        final decodedKey = Base58.decode(expected);
        final decodedSig = Base58.decode(signature);
        if (decodedKey == null ||
            decodedSig == null ||
            decodedSig.length != 64 ||
            Base58.encode(decodedSig) != signature) {
          return false;
        }
        key = decodedKey;
        sig = decodedSig;
        payload = bytes;
      } else {
        final wire = base64Decode(signature);
        if (wire.length != 97 ||
            wire[0] != 0 ||
            base64Encode(wire) != signature) {
          return false;
        }
        sig = wire.sublist(1, 65);
        key = wire.sublist(65);
        if (suiAddressFromPublicKey(key) != expected) return false;
        payload = suiPersonalMessageDigest(bytes);
      }
      return ed.verify(
        ed.PublicKey(key),
        Uint8List.fromList(payload),
        Uint8List.fromList(sig),
      );
    } catch (_) {
      return false;
    }
  }

  static String suiAddressFromPublicKey(List<int> key) =>
      '0x${HEX.encode(Blake2bDigest(digestSize: 32).process(Uint8List.fromList([0, ...key])))}';

  static List<int> _uleb128(int value) {
    final out = <int>[];
    var v = value;
    do {
      var b = v & 0x7f;
      v >>= 7;
      if (v != 0) b |= 0x80;
      out.add(b);
    } while (v != 0);
    return out;
  }
}
