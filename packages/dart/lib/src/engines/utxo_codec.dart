import 'dart:convert';
import 'dart:typed_data';

import 'package:bitcoin_base/bitcoin_base.dart';
import 'package:crypto/crypto.dart';
import 'package:hex/hex.dart';

import '../crypto/btc_dapp_signer.dart';
import '../crypto/fch_address.dart';
import '../crypto/tbc_txid.dart';
import '../models/signing_network.dart';
import '../models/signing_packet.dart';

/// Public, immutable native UTXO data. Values are recovered from [previousRaw],
/// never trusted merely because an online device put them in a QR packet.
class WalletUtxoInput {
  const WalletUtxoInput({
    required this.txid,
    required this.vout,
    required this.amount,
    required this.scriptPubKey,
    required this.previousRaw,
  });

  final String txid;
  final String scriptPubKey;
  final String previousRaw;
  final int vout;
  final BigInt amount;

  String get outpoint => '$txid:$vout';

  Map<String, dynamic> toJson() => {
        'txid': txid,
        'vout': vout,
        'amount': amount.toString(),
        'scriptPubKey': scriptPubKey,
        'previousRaw': previousRaw,
      };
}

class WalletUtxoAddress {
  const WalletUtxoAddress(this.address, this.script, this.kind);
  final String address;
  final String kind;
  final Script script;
}

/// What a same-input replacement family can honestly promise on a chain.
enum WalletReplacementMode { full, conflictOnly, unsupported }

/// Pure-Dart UTXO transaction & message codec covering BTC, LTC, DOGE, BCH,
/// FCH, TBC, and DASH under `utxo-transaction-v1`.
class WalletUtxoCodec {
  WalletUtxoCodec._();

  static const int maximumInputs = 16;
  static const int maximumRawBytes = 96 * 1024;
  static const Set<String> _families = {
    'btc',
    'ltc',
    'doge',
    'bch',
    'fch',
    'tbc',
    'dash',
  };

  /// Controls whether Dash (`dash:mainnet`) is enabled. Enabled by default in
  /// the open-source SDK; host apps may toggle it for staged rollouts.
  static bool dashEnabled = true;

  /// BIP-125 signalling sequence (`0xfffffffd`) and final sequence (`0xffffffff`).
  static const List<int> replaceableSequence = [253, 255, 255, 255];
  static const List<int> finalSequence = [255, 255, 255, 255];
  static const int _lastSignallingSequence = 0xfffffffd;

  /// Chains whose NEW offline transactions opt into replacement.
  static bool signalsReplacement(WalletToolNetwork n) =>
      n.family == 'btc' || n.family == 'doge';

  static int sequenceOf(TxInput input) {
    final s = input.sequence;
    return s[0] | (s[1] << 8) | (s[2] << 16) | (s[3] << 24);
  }

  static bool transactionSignals(BtcTransaction tx) =>
      tx.inputs.any((input) => sequenceOf(input) <= _lastSignallingSequence);

  static WalletReplacementMode replacementMode(
    WalletToolNetwork n, {
    String? unsignedRaw,
  }) {
    switch (n.family) {
      case 'btc':
        return WalletReplacementMode.full;
      case 'doge':
        if (unsignedRaw == null) return WalletReplacementMode.conflictOnly;
        try {
          return transactionSignals(parse(unsignedRaw))
              ? WalletReplacementMode.full
              : WalletReplacementMode.conflictOnly;
        } catch (_) {
          return WalletReplacementMode.conflictOnly;
        }
      case 'ltc':
        return WalletReplacementMode.conflictOnly;
      default:
        return WalletReplacementMode.unsupported;
    }
  }

  static String? unsupportedReason(WalletToolNetwork n) =>
      replacementMode(n) == WalletReplacementMode.unsupported ? n.family : null;

  static bool hasSpendEvidence(WalletToolNetwork n) =>
      genesisHashes.containsKey(n.family);

  static int finalityDepth(WalletToolNetwork n) => switch (n.family) {
        'ltc' || 'dash' => 24,
        'doge' => 60,
        _ => 6,
      };

  static int incrementalRelayRate(WalletToolNetwork n) => switch (n.family) {
        'doge' => 10,
        _ => 1,
      };

  static const Map<String, String> genesisHashes = {
    'btc': '000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f',
    'ltc': '12a765e31ffd4059bada1e25190f6e98c99d9714d334efa41a195a7e7e04bfe2',
    'doge': '1a91e3dace36e2be3bf030a65679fe821aa1d6ef92e7c9902eb318182c355691',
  };

  static bool supports(WalletToolNetwork n) =>
      _families.contains(n.family) &&
      n.chain.toLowerCase() == n.family &&
      n.networkId == '${n.family}:mainnet' &&
      n.decimals == (n.family == 'tbc' ? 6 : 8) &&
      n.nativeSymbol == n.family.toUpperCase() &&
      (n.family != 'dash' || (dashEnabled && n.chain == 'DASH'));

  static void network(WalletToolNetwork n) {
    if (!supports(n)) {
      throw const FormatException('Unsupported UTXO network identity');
    }
  }

  static BasedUtxoNetwork baseNetwork(WalletToolNetwork n) =>
      switch (n.family) {
        'ltc' => LitecoinNetwork.mainnet,
        'doge' => DogecoinNetwork.mainnet,
        'bch' => BitcoinCashNetwork.mainnet,
        'dash' => DashNetwork.mainnet,
        _ => BitcoinNetwork.mainnet,
      };

  static WalletUtxoAddress address(WalletToolNetwork n, String value) {
    network(n);
    if (value.isEmpty || value.length > 128 || value.trim() != value) {
      throw const FormatException('Invalid native UTXO address');
    }
    if (n.family == 'fch') {
      final script = FchAddress.lockingScriptHex(value);
      return WalletUtxoAddress(
        value,
        Script.deserialize(bytes: bytes(script)),
        'p2pkh',
      );
    }
    var encoded = value;
    final bech32 =
        (n.family == 'btc' && value.toLowerCase().startsWith('bc1')) ||
            (n.family == 'ltc' && value.toLowerCase().startsWith('ltc1'));
    final cash = n.family == 'bch' && !value.startsWith('1');
    if (bech32 || cash) {
      if (value != value.toLowerCase() && value != value.toUpperCase()) {
        throw const FormatException('Mixed-case Bech32 or CashAddr is invalid');
      }
      encoded = value.toLowerCase();
    }
    BitcoinBaseAddress parsed;
    try {
      parsed = n.family == 'bch'
          ? encoded.startsWith('1')
              ? P2pkhAddress.fromAddress(
                  address: encoded,
                  network: BitcoinNetwork.mainnet,
                )
              : BitcoinCashAddress(
                  encoded.contains(':') ? encoded : 'bitcoincash:$encoded',
                  network: BitcoinCashNetwork.mainnet,
                  validateNetworkPrefix: true,
                ).baseAddress
          : BitcoinNetworkAddress.parse(
              address: encoded,
              network: baseNetwork(n),
            ).baseAddress;
    } catch (_) {
      throw const FormatException(
          'Address does not match the selected network');
    }
    final kind = switch (parsed) {
      P2pkhAddress() => 'p2pkh',
      P2wpkhAddress() => 'p2wpkh',
      P2shAddress() => n.family == 'dash' ? 'p2sh' : 'p2sh-p2wpkh',
      P2trAddress() => 'p2tr',
      _ => '',
    };
    if (kind.isEmpty ||
        (const {'doge', 'bch', 'tbc'}.contains(n.family) && kind != 'p2pkh') ||
        (n.family == 'dash' && kind != 'p2pkh' && kind != 'p2sh') ||
        (n.family == 'ltc' && kind == 'p2tr')) {
      throw const FormatException('Unsupported native UTXO address type');
    }
    final canonical = parsed.toAddress(baseNetwork(n));
    return WalletUtxoAddress(canonical, parsed.toScriptPubKey(), kind);
  }

  static WalletUtxoAddress owned(
    WalletToolNetwork n,
    String sender,
    ECPublic key,
  ) {
    final parsed = address(n, sender);
    final expected = switch (parsed.kind) {
      'p2pkh' => key.toAddress().toScriptPubKey(),
      'p2wpkh' => key.toSegwitAddress().toScriptPubKey(),
      'p2sh-p2wpkh' => key.toP2wpkhInP2sh().toScriptPubKey(),
      'p2tr' => key.toTaprootAddress().toScriptPubKey(),
      _ => throw const FormatException('Unsupported UTXO signer'),
    };
    if (expected != parsed.script) {
      throw const FormatException(
          'Signing key does not control sender address');
    }
    return parsed;
  }

  static BtcTransaction parse(String raw) {
    if (raw.isEmpty ||
        raw.length.isOdd ||
        raw.length > maximumRawBytes * 2 ||
        !RegExp(r'^[0-9a-f]+$').hasMatch(raw)) {
      throw const FormatException('Invalid or oversized native transaction');
    }
    try {
      final tx = BtcTransaction.deserialize(bytes(raw));
      if (tx.serialize() != raw ||
          tx.inputs.isEmpty ||
          tx.outputs.isEmpty ||
          tx.inputs.length > 256 ||
          tx.outputs.length > 1024) {
        throw const FormatException('Non-canonical transaction serialization');
      }
      return tx;
    } catch (_) {
      throw const FormatException('Invalid native transaction serialization');
    }
  }

  static String transactionId(WalletToolNetwork n, String raw) {
    final parsed = parse(raw);
    return n.family == 'tbc' ? TbcTxId.fromRawHex(raw) : parsed.txId();
  }

  static WalletUtxoInput input(
    WalletToolNetwork n, {
    required String raw,
    required String txid,
    required int vout,
    required Script senderScript,
  }) {
    final tx = parse(raw);
    if (!RegExp(r'^[0-9a-f]{64}$').hasMatch(txid) ||
        transactionId(n, raw) != txid ||
        vout < 0 ||
        vout >= tx.outputs.length) {
      throw const FormatException(
        'Previous transaction id or output index mismatch',
      );
    }
    final output = tx.outputs[vout];
    if (output.cashToken != null || output.scriptPubKey != senderScript) {
      throw const FormatException(
        'UTXO is a protected asset or is not sender-owned',
      );
    }
    money(n, output.amount, positive: true);
    return WalletUtxoInput(
      txid: txid,
      vout: vout,
      amount: output.amount,
      scriptPubKey: output.scriptPubKey.toHex(),
      previousRaw: raw,
    );
  }

  static BigInt integer(Object? value) {
    if (value is! String ||
        !RegExp(r'^(0|[1-9][0-9]{0,19})$').hasMatch(value)) {
      throw const FormatException('Expected canonical unsigned integer');
    }
    return BigInt.parse(value);
  }

  static void money(
    WalletToolNetwork n,
    BigInt value, {
    bool positive = false,
  }) {
    final max = n.family == 'btc' || n.family == 'bch'
        ? BigInt.from(2100000000000000)
        : BigInt.from(9007199254740991);
    if (value < (positive ? BigInt.one : BigInt.zero) || value > max) {
      throw const FormatException('Native amount exceeds allowed range');
    }
  }

  static BigInt dust(WalletToolNetwork n) => BigInt.from(
        n.family == 'tbc'
            ? 42
            : n.family == 'doge'
                ? 1000000
                : 546,
      );

  static int conservativeSize(String kind, int inputs, int outputs) =>
      12 +
      inputs *
          switch (kind) {
            'p2wpkh' => 69,
            'p2sh-p2wpkh' => 92,
            'p2tr' => 58,
            _ => 149,
          } +
      outputs * 43;

  static const int maximumFeeRate = 1000000;

  static bool sameSpend(BtcTransaction signed, BtcTransaction plan) {
    final clean = signed.copyWith(
      inputs: signed.inputs
          .map((i) => TxInput(
                txId: i.txId,
                txIndex: i.txIndex,
                sequance: i.sequence,
                scriptSig: Script(script: []),
              ))
          .toList(),
      witnesses: [],
    );
    return clean.serialize() == plan.serialize();
  }

  static const int ecdsaSignatureShortest = 67;
  static const int ecdsaSignatureLongest = 72;
  static const int schnorrSignature = 64;

  static int virtualSizeWith(
    BtcTransaction unsigned,
    String kind, {
    required int ecdsa,
  }) {
    final inputs = unsigned.inputs.length;
    final (scriptSig, witness) = switch (kind) {
      'p2pkh' => (ecdsa + 35, 0),
      'p2sh-p2wpkh' => (23, ecdsa + 36),
      'p2wpkh' => (0, ecdsa + 36),
      'p2tr' => (0, schnorrSignature + 2),
      _ => throw const FormatException('Unsupported input kind'),
    };
    final base = unsigned.getSize(allowWitness: false) + inputs * scriptSig;
    final weight = 4 * base + (witness == 0 ? 0 : 2 + inputs * witness);
    return (weight + 3) ~/ 4;
  }

  static int virtualSizeLowerBound(BtcTransaction unsigned, String kind) =>
      virtualSizeWith(unsigned, kind, ecdsa: ecdsaSignatureShortest);

  static int virtualSizeUpperBound(BtcTransaction unsigned, String kind) =>
      virtualSizeWith(unsigned, kind, ecdsa: ecdsaSignatureLongest);

  static int signedVirtualSize(BtcTransaction signed) {
    final base = signed.getSize(allowWitness: false);
    final weight = base * 3 + signed.getSize();
    return (weight + 3) ~/ 4;
  }

  static BtcTransaction unsigned(
    WalletToolNetwork n,
    List<WalletUtxoInput> inputs,
    List<TxOutput> outputs, {
    bool replaceable = false,
  }) =>
      BtcTransaction(
        version: n.family == 'tbc' ? const [10, 0, 0, 0] : const [2, 0, 0, 0],
        inputs: inputs
            .map((i) => TxInput(
                  txId: i.txid,
                  txIndex: i.vout,
                  sequance: replaceable ? replaceableSequence : finalSequence,
                ))
            .toList(),
        outputs: outputs,
      );

  static int sighash(WalletToolNetwork n, String kind) =>
      const {'bch', 'fch', 'tbc'}.contains(n.family)
          ? 0x41
          : kind == 'p2tr'
              ? 0
              : 1;

  static List<int> digest(
    WalletToolNetwork n,
    BtcTransaction tx,
    List<WalletUtxoInput> inputs,
    int index,
    WalletUtxoAddress from,
    ECPublic key,
  ) {
    final hash = sighash(n, from.kind);
    if (from.kind == 'p2tr') {
      return tx.getTransactionTaprootDigset(
        txIndex: index,
        scriptPubKeys: inputs
            .map((i) => Script.deserialize(bytes: bytes(i.scriptPubKey)))
            .toList(),
        amounts: inputs.map((i) => i.amount).toList(),
        sighash: hash,
      );
    }
    if (from.kind == 'p2wpkh' || from.kind == 'p2sh-p2wpkh' || hash == 0x41) {
      return tx.getTransactionSegwitDigit(
        txInIndex: index,
        script: key.toAddress().toScriptPubKey(),
        amount: inputs[index].amount,
        sighash: hash,
      );
    }
    return tx.getTransactionDigest(
      txInIndex: index,
      script: from.script,
      sighash: hash,
    );
  }

  static String sign(
    WalletToolNetwork n,
    String sender,
    BtcTransaction unsigned,
    List<WalletUtxoInput> inputs,
    ECPrivate key,
  ) {
    final public = key.getPublic();
    final from = owned(n, sender, public);
    final signedInputs = <TxInput>[];
    final witnesses = <TxWitnessInput>[];
    for (var index = 0; index < inputs.length; index++) {
      final d = digest(n, unsigned, inputs, index, from, public);
      final hash = sighash(n, from.kind);
      final signature = from.kind == 'p2tr'
          ? key.signBip340(d, sighash: hash)
          : n.family == 'fch'
              ? key.signSchnorr(d, sighash: hash)
              : key.signECDSA(d, sighash: hash);
      var unlocking = Script(script: []);
      if (from.kind == 'p2pkh') {
        unlocking = Script(script: [signature, public.toHex()]);
      }
      if (from.kind == 'p2sh-p2wpkh') {
        unlocking =
            Script(script: [public.toSegwitAddress().toScriptPubKey().toHex()]);
      }
      signedInputs.add(TxInput(
        txId: inputs[index].txid,
        txIndex: inputs[index].vout,
        sequance: unsigned.inputs[index].sequence,
        scriptSig: unlocking,
      ));
      if (from.kind != 'p2pkh') {
        witnesses.add(TxWitnessInput(
          stack: [signature, if (from.kind != 'p2tr') public.toHex()],
        ));
      }
    }
    return unsigned
        .copyWith(inputs: signedInputs, witnesses: witnesses)
        .serialize();
  }

  static void verify(
    WalletToolNetwork n,
    String sender,
    BtcTransaction plan,
    List<WalletUtxoInput> inputs,
    String raw,
    String? publicKeyHex,
  ) {
    final tx = parse(raw);
    final parsed = address(n, sender);
    final outputKeyOnly = publicKeyHex == null && parsed.kind == 'p2tr';
    final derivedHex = publicKeyHex ??
        (parsed.kind == 'p2tr'
            ? '02${parsed.script.toHex().substring(4)}'
            : parsed.kind == 'p2pkh'
                ? (tx.inputs.first.scriptSig.script.length == 2
                    ? tx.inputs.first.scriptSig.script[1].toString()
                    : '')
                : (tx.witnesses.isNotEmpty &&
                        tx.witnesses.first.stack.length == 2
                    ? tx.witnesses.first.stack[1]
                    : ''));
    final public = publicKey(derivedHex);
    final from = outputKeyOnly ? parsed : owned(n, sender, public);
    final clean = tx.copyWith(
      inputs: tx.inputs
          .map((i) => TxInput(
                txId: i.txId,
                txIndex: i.txIndex,
                sequance: i.sequence,
                scriptSig: Script(script: []),
              ))
          .toList(),
      witnesses: [],
    );
    if (clean.serialize() != plan.serialize() ||
        (from.kind == 'p2pkh'
            ? tx.witnesses.isNotEmpty
            : tx.witnesses.length != inputs.length)) {
      throw const FormatException(
        'Signed transaction differs from reviewed plan',
      );
    }
    for (var index = 0; index < inputs.length; index++) {
      final sigScript = tx.inputs[index].scriptSig.toHex();
      String signature;
      if (from.kind == 'p2pkh') {
        final parts = tx.inputs[index].scriptSig.script;
        if (parts.length != 2 ||
            parts[0] is! String ||
            parts[1] != public.toHex() ||
            Script(script: parts).toHex() != sigScript) {
          throw const FormatException('Invalid native unlocking script');
        }
        signature = parts[0] as String;
      } else {
        final expected = from.kind == 'p2sh-p2wpkh'
            ? Script(
                script: [public.toSegwitAddress().toScriptPubKey().toHex()],
              ).toHex()
            : '';
        final stack = tx.witnesses[index].stack;
        if (sigScript != expected ||
            stack.length != (from.kind == 'p2tr' ? 1 : 2) ||
            (from.kind != 'p2tr' && stack[1] != public.toHex())) {
          throw const FormatException('Invalid native witness');
        }
        signature = stack[0];
      }
      final sig = bytes(signature), hash = sighash(n, from.kind);
      if (from.kind == 'p2tr'
          ? sig.length != 64
          : sig.isEmpty || sig.last != hash) {
        throw const FormatException('Unsafe or malformed signature hash mode');
      }
      final d = digest(n, tx, inputs, index, from, public);
      final payload =
          from.kind == 'p2tr' ? sig : sig.sublist(0, sig.length - 1);
      if (from.kind != 'p2tr' && n.family != 'fch') {
        _requireCanonicalDer(payload);
      }
      final valid = from.kind == 'p2tr'
          ? public.verifyBip340Signature(
              digest: d,
              signature: payload,
              tweak: !outputKeyOnly,
            )
          : n.family == 'fch'
              ? public.verifySchnorrSignature(digest: d, signature: payload)
              : public.verifyDerSignature(digest: d, signature: payload);
      if (!valid) {
        throw const FormatException(
          'Native transaction signature verification failed',
        );
      }
    }
  }

  static ECPublic publicKey(String hex) {
    if (!RegExp(r'^(02|03)[0-9a-fA-F]{64}$').hasMatch(hex)) {
      throw const FormatException('Invalid compressed public key');
    }
    try {
      return ECPublic.fromBytes(bytes(hex));
    } catch (_) {
      throw const FormatException('Invalid public key');
    }
  }

  static void _requireCanonicalDer(List<int> signature) {
    if (signature.length < 8 ||
        signature.length > 72 ||
        signature[0] != 0x30 ||
        signature[1] != signature.length - 2 ||
        signature[2] != 2) {
      throw const FormatException('Non-canonical ECDSA signature');
    }
    final rLength = signature[3], sTag = 4 + signature[3];
    if (rLength < 1 ||
        rLength > 33 ||
        sTag + 2 >= signature.length ||
        signature[sTag] != 2) {
      throw const FormatException('Non-canonical ECDSA integer');
    }
    final sLength = signature[sTag + 1];
    if (sLength < 1 || sLength > 33 || sTag + 2 + sLength != signature.length) {
      throw const FormatException('Non-canonical ECDSA integer');
    }
    for (final part in [
      signature.sublist(4, sTag),
      signature.sublist(sTag + 2),
    ]) {
      if ((part.first & 0x80) != 0 ||
          (part.length > 1 && part.first == 0 && (part[1] & 0x80) == 0)) {
        throw const FormatException('Non-canonical ECDSA integer');
      }
    }
    final s = BigInt.parse(HEX.encode(signature.sublist(sTag + 2)), radix: 16);
    final order = BigInt.parse(
      'fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141',
      radix: 16,
    );
    if (s <= BigInt.zero || s > (order >> 1)) {
      throw const FormatException(
        'Native transactions require a low-S signature',
      );
    }
  }

  static ECPrivate privateKey(String hex) {
    final h = hex.startsWith('0x') ? hex.substring(2) : hex;
    if (!RegExp(r'^[0-9a-fA-F]{64}$').hasMatch(h)) {
      throw const FormatException('Invalid private key');
    }
    return ECPrivate.fromHex(h);
  }

  static Uint8List bytes(String hex) => Uint8List.fromList(HEX.decode(hex));

  static String hash(Object value) =>
      sha256.convert(utf8.encode(canonicalSigningJson(value))).toString();

  static List<String> messageSchemes(WalletToolNetwork n) =>
      !supports(n) || n.family == 'dash'
          ? const []
          : n.family == 'btc'
              ? const ['btc-bip137', 'btc-bip322-simple']
              : ['${n.family}-message'];

  static String messagePrefix(WalletToolNetwork n) => switch (n.family) {
        'ltc' => '\x19Litecoin Signed Message:\n',
        'doge' => '\x19Dogecoin Signed Message:\n',
        _ => '\x18Bitcoin Signed Message:\n',
      };

  static String signMessage(
    WalletToolNetwork n,
    String sender,
    String scheme,
    String text,
    ECPrivate key,
  ) {
    final from = owned(n, sender, key.getPublic());
    if (n.family == 'btc') {
      return BtcDappSigner.signMessage(
        privateKeyHex: key.toHex(),
        message: text,
        expectedAddress: sender,
        network: BtcDappNetwork.mainnet,
        kind: scheme == 'btc-bip322-simple'
            ? BtcMessageKind.bip322Simple
            : BtcMessageKind.legacy,
      );
    }
    final mode = switch (from.kind) {
      'p2pkh' => BIP137Mode.p2pkhCompressed,
      'p2wpkh' => BIP137Mode.p2wpkh,
      'p2sh-p2wpkh' => BIP137Mode.p2shP2wpkh,
      _ => throw const FormatException('Unsupported message address type'),
    };
    final compact = key.signBip137(
      utf8.encode(text),
      mode: mode,
      messagePrefix: messagePrefix(n),
    );
    return n.family == 'fch' ? HEX.encode(base64Decode(compact)) : compact;
  }

  static bool verifyMessage(
    WalletToolNetwork n,
    String sender,
    String scheme,
    String text,
    String signature,
  ) {
    if (n.family == 'btc') {
      return BtcDappSigner.verifyMessage(
        message: text,
        signature: signature,
        expectedAddress: sender,
        network: BtcDappNetwork.mainnet,
        kind: scheme == 'btc-bip322-simple'
            ? BtcMessageKind.bip322Simple
            : BtcMessageKind.legacy,
      );
    }
    final from = address(n, sender);
    final a = BitcoinScriptUtils.generateAddressFromScriptPubKey(from.script);
    final verifier = publicKey(
      '0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798',
    );
    final compact =
        n.family == 'fch' ? base64Encode(bytes(signature)) : signature;
    return verifier.verifyBip137Address(
      message: utf8.encode(text),
      signature: compact,
      address: a,
      messagePrefix: messagePrefix(n),
    );
  }
}
