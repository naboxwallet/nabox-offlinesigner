import 'dart:typed_data';

import 'package:bitcoin_base/bitcoin_base.dart';
import 'package:crypto/crypto.dart' as hashes;
import 'package:ed25519_edwards/ed25519_edwards.dart' as ed;
import 'package:hex/hex.dart';
import 'package:web3dart/crypto.dart' as web3;

import '../crypto/base58.dart';
import '../crypto/fch_address.dart';
import '../crypto/nerve_codec.dart';
import '../engines/aptos_message.dart';
import '../engines/ed25519_message.dart';
import '../engines/offline_signing_engine.dart';
import '../engines/utxo_codec.dart';
import '../models/signing_network.dart';
import '../models/signing_packet.dart';

/// Address script format for UTXO chains that support multiple formats (BTC, LTC).
enum UtxoAddressFormat {
  p2pkh,
  p2shP2wpkh,
  p2wpkh,
  p2tr,
}

/// Pure-Dart multi-chain address derivation and key-to-packet ownership matching
/// across every NOSP-1 chain profile. Performs zero network I/O.
class SignerAddresses {
  SignerAddresses._();

  /// Derives the lowercase `0x` EVM address from a 32-byte secp256k1 private key.
  static String evm(String privateKeyHex) {
    final key = nospPrivateKey(privateKeyHex);
    try {
      final addr = web3.publicKeyToAddress(web3.privateKeyBytesToPublic(key));
      return nospHex(addr);
    } finally {
      key.fillRange(0, key.length, 0);
    }
  }

  /// Derives the TRON Base58Check (`T...`) address from a 32-byte secp256k1 key.
  static String tron(String privateKeyHex) {
    final key = nospPrivateKey(privateKeyHex);
    try {
      final addr = web3.publicKeyToAddress(web3.privateKeyBytesToPublic(key));
      return nospTronFromPayload(Uint8List.fromList([0x41, ...addr]));
    } finally {
      key.fillRange(0, key.length, 0);
    }
  }

  /// Derives a Bitcoin mainnet address for the chosen [format] (default P2WPKH).
  static String btc(
    String privateKeyHex, {
    UtxoAddressFormat format = UtxoAddressFormat.p2wpkh,
  }) {
    final pub = WalletUtxoCodec.privateKey(privateKeyHex).getPublic();
    final addr = switch (format) {
      UtxoAddressFormat.p2pkh => pub.toAddress(),
      UtxoAddressFormat.p2shP2wpkh => pub.toP2wpkhInP2sh(),
      UtxoAddressFormat.p2wpkh => pub.toSegwitAddress(),
      UtxoAddressFormat.p2tr => pub.toTaprootAddress(),
    };
    return addr.toAddress(BitcoinNetwork.mainnet);
  }

  /// Derives a Litecoin mainnet address (`p2pkh`, `p2shP2wpkh`, or `p2wpkh`).
  static String ltc(
    String privateKeyHex, {
    UtxoAddressFormat format = UtxoAddressFormat.p2wpkh,
  }) {
    final pub = WalletUtxoCodec.privateKey(privateKeyHex).getPublic();
    final addr = switch (format) {
      UtxoAddressFormat.p2pkh => pub.toAddress(),
      UtxoAddressFormat.p2shP2wpkh => pub.toP2wpkhInP2sh(),
      UtxoAddressFormat.p2wpkh => pub.toSegwitAddress(),
      UtxoAddressFormat.p2tr =>
        throw const FormatException('Taproot is unsupported on Litecoin'),
    };
    return addr.toAddress(LitecoinNetwork.mainnet);
  }

  /// Derives a Dogecoin mainnet P2PKH address (`D...`).
  static String doge(String privateKeyHex) =>
      WalletUtxoCodec.privateKey(privateKeyHex)
          .getPublic()
          .toAddress()
          .toAddress(DogecoinNetwork.mainnet);

  /// Derives a Bitcoin Cash mainnet CashAddr P2PKH address (`bitcoincash:q...`).
  static String bch(String privateKeyHex) =>
      WalletUtxoCodec.privateKey(privateKeyHex)
          .getPublic()
          .toAddress()
          .toAddress(BitcoinCashNetwork.mainnet);

  /// Derives a FreeCash mainnet P2PKH address (`F...`, version `0x23`).
  static String fch(String privateKeyHex) {
    final hash160 = HEX.decode(
      WalletUtxoCodec.privateKey(privateKeyHex)
          .getPublic()
          .toAddress()
          .addressProgram,
    );
    final payload = Uint8List.fromList([FchAddress.p2pkhVersion, ...hash160]);
    final checksum = hashes.sha256
        .convert(hashes.sha256.convert(payload).bytes)
        .bytes
        .sublist(0, 4);
    return Base58.encode(Uint8List.fromList([...payload, ...checksum]));
  }

  /// Derives a TuringBitChain mainnet P2PKH address (`1...`).
  static String tbc(String privateKeyHex) =>
      WalletUtxoCodec.privateKey(privateKeyHex)
          .getPublic()
          .toAddress()
          .toAddress(BitcoinNetwork.mainnet);

  /// Derives a Dash mainnet P2PKH address (`X...`).
  static String dash(String privateKeyHex) =>
      WalletUtxoCodec.privateKey(privateKeyHex)
          .getPublic()
          .toAddress()
          .toAddress(DashNetwork.mainnet);

  /// Derives a NERVE mainnet address (`NERVEe...`).
  static String nerve(String privateKeyHex) =>
      NerveCodec.addressFromPrivateKey(privateKeyHex);

  /// Derives a Solana mainnet Base58 address from a 32-byte Ed25519 seed hex.
  static String solana(String ed25519SeedHex) {
    final seed = _ed25519Seed(ed25519SeedHex);
    try {
      final pub = Uint8List.fromList(ed.public(ed.newKeyFromSeed(seed)).bytes);
      return Base58.encode(pub);
    } finally {
      seed.fillRange(0, seed.length, 0);
    }
  }

  /// Derives a Sui mainnet `0x` address from a 32-byte Ed25519 seed hex.
  static String sui(String ed25519SeedHex) {
    final seed = _ed25519Seed(ed25519SeedHex);
    try {
      final pub = ed.public(ed.newKeyFromSeed(seed)).bytes;
      return WalletEd25519Message.suiAddressFromPublicKey(pub);
    } finally {
      seed.fillRange(0, seed.length, 0);
    }
  }

  /// Derives an Aptos mainnet `0x` address from a 32-byte Ed25519 seed hex.
  static String aptos(String ed25519SeedHex) {
    final seed = _ed25519Seed(ed25519SeedHex);
    try {
      final pub = HEX.encode(ed.public(ed.newKeyFromSeed(seed)).bytes);
      return WalletAptosMessage.addressFromPublicKey(pub);
    } finally {
      seed.fillRange(0, seed.length, 0);
    }
  }

  /// Derives the canonical signing address for [network] from [privateKeyHex].
  static String forNetwork(
    WalletToolNetwork network,
    String privateKeyHex, {
    UtxoAddressFormat utxoFormat = UtxoAddressFormat.p2wpkh,
  }) =>
      switch (network.family) {
        'evm' => evm(privateKeyHex),
        'tron' => tron(privateKeyHex),
        'btc' => btc(privateKeyHex, format: utxoFormat),
        'ltc' => ltc(privateKeyHex, format: utxoFormat),
        'doge' => doge(privateKeyHex),
        'bch' => bch(privateKeyHex),
        'fch' => fch(privateKeyHex),
        'tbc' => tbc(privateKeyHex),
        'dash' => dash(privateKeyHex),
        'nerve' => nerve(privateKeyHex),
        'sol' => solana(privateKeyHex),
        'sui' => sui(privateKeyHex),
        'aptos' => aptos(privateKeyHex),
        _ => throw FormatException('Unsupported network family: ${network.family}'),
      };

  /// Returns `true` if [privateKeyHex] controls `packet.sender` on `packet.network`.
  ///
  /// Automatically checks all supported script formats for BTC/LTC and script
  /// equivalence for BCH. Never throws on wrong key formats.
  static bool canSignPacket(WalletSigningPacket packet, String privateKeyHex) {
    try {
      final n = packet.network;
      if (n.family == 'evm') {
        return nospSameAddress(n, packet.sender, evm(privateKeyHex));
      }
      if (n.family == 'tron') {
        return nospSameAddress(n, packet.sender, tron(privateKeyHex));
      }
      if (n.isUtxo) {
        final pub = WalletUtxoCodec.privateKey(privateKeyHex).getPublic();
        WalletUtxoCodec.owned(n, packet.sender, pub);
        return true;
      }
      if (n.isNerve) {
        return nerve(privateKeyHex) == packet.sender;
      }
      if (n.family == 'sol') {
        return solana(privateKeyHex) == packet.sender;
      }
      if (n.family == 'sui') {
        return sui(privateKeyHex) ==
            WalletEd25519Message.canonicalAddress(
              n,
              'sui-personal-message',
              packet.sender,
            );
      }
      if (n.family == 'aptos') {
        return aptos(privateKeyHex) ==
            WalletAptosMessage.canonicalAddress(packet.sender);
      }
      return false;
    } catch (_) {
      return false;
    }
  }

  /// Finds the first account in [accounts] whose private key controls
  /// `packet.sender` on `packet.network`, or returns `null`.
  static T? findMatchingAccount<T>(
    WalletSigningPacket packet,
    Iterable<T> accounts, {
    required String Function(T account) privateKeyOf,
  }) {
    for (final account in accounts) {
      if (canSignPacket(packet, privateKeyOf(account))) {
        return account;
      }
    }
    return null;
  }

  static Uint8List _ed25519Seed(String privateKeyHex) {
    final hex = privateKeyHex.startsWith('0x')
        ? privateKeyHex.substring(2)
        : privateKeyHex;
    if (!RegExp(r'^[0-9a-fA-F]{64}$').hasMatch(hex)) {
      throw const FormatException('Invalid Ed25519 32-byte seed');
    }
    return Uint8List.fromList(HEX.decode(hex));
  }
}
