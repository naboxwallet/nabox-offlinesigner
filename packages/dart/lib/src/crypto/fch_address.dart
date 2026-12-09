import 'package:bitcoin_base/bitcoin_base.dart';
import 'package:crypto/crypto.dart';
import 'package:hex/hex.dart';

import 'base58.dart';

/// FreeCash (FCH) mainnet P2PKH address parsing and script derivation.
class FchAddress {
  FchAddress._();

  static const int p2pkhVersion = 0x23;

  static P2pkhAddress parseP2pkh(String address) {
    final decoded = Base58.decodeStrict(address);
    if (decoded.length != 25 || decoded.first != p2pkhVersion) {
      throw const FormatException('Unsupported FCH address');
    }
    final payload = decoded.sublist(0, 21);
    final checksum =
        sha256.convert(sha256.convert(payload).bytes).bytes.sublist(0, 4);
    if (!_bytesEqual(checksum, decoded.sublist(21)) ||
        Base58.encode(decoded) != address) {
      throw const FormatException('Invalid FCH address checksum');
    }
    return P2pkhAddress.fromHash160(addrHash: HEX.encode(payload.sublist(1)));
  }

  static String lockingScriptHex(String address) =>
      parseP2pkh(address).toScriptPubKey().toHex().toLowerCase();

  static bool _bytesEqual(List<int> a, List<int> b) {
    if (a.length != b.length) return false;
    for (var i = 0; i < a.length; i++) {
      if (a[i] != b[i]) return false;
    }
    return true;
  }
}
