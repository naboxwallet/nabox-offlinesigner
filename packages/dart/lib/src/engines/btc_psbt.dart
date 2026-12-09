import 'dart:convert';

import '../crypto/btc_dapp_signer.dart';
import '../models/signing_network.dart';
import 'utxo_codec.dart';

/// One PSBT input as decoded offline from verified previous transactions.
class WalletBtcPsbtInput {
  const WalletBtcPsbtInput({
    required this.txid,
    required this.vout,
    required this.satoshis,
    required this.owned,
  });

  final String txid;
  final int vout;
  final BigInt satoshis;

  /// Paid to the signing address: a coin of this account.
  final bool owned;
}

/// One PSBT output as decoded offline.
class WalletBtcPsbtOutput {
  const WalletBtcPsbtOutput({
    required this.address,
    required this.satoshis,
    required this.change,
  });

  /// Null for a script with no standard address, such as OP_RETURN data.
  final String? address;
  final BigInt satoshis;

  /// Paid back to the signing address.
  final bool change;
}

/// Summary of one PSBT with every input value verified against its raw
/// previous transaction.
class WalletBtcPsbtSummary {
  const WalletBtcPsbtSummary({
    required this.inputs,
    required this.outputs,
    required this.fee,
  });

  final List<WalletBtcPsbtInput> inputs;
  final List<WalletBtcPsbtOutput> outputs;
  final BigInt fee;

  BigInt get spent => inputs
      .where((input) => input.owned)
      .fold(BigInt.zero, (sum, input) => sum + input.satoshis);

  BigInt get returned => outputs
      .where((output) => output.change)
      .fold(BigInt.zero, (sum, output) => sum + output.satoshis);

  bool get mixed => inputs.any((input) => !input.owned);
}

/// Bitcoin DApp PSBT bundle (`scheme = 'btc-psbt'`) carried inside a
/// `messageResult` packet.
class WalletBtcPsbt {
  WalletBtcPsbt._(this.psbts, this.options, this.previous);

  static const String scheme = 'btc-psbt';
  static const int maxTextBytes = 2 * 1024 * 1024;
  static const int maxPsbts = 20;

  final List<String> psbts;
  final List<BtcPsbtSignOptions> options;

  /// Raw previous transactions keyed by lowercase txid.
  final Map<String, String> previous;

  static bool supports(WalletToolNetwork network) => network.family == 'btc';

  static String encode({
    required List<String> psbts,
    required List<BtcPsbtSignOptions> options,
    required Map<String, String> previous,
  }) =>
      jsonEncode({
        'psbts': [for (final psbt in psbts) psbt.toLowerCase()],
        'options': [for (final option in options) option.toJson()],
        'previous': {
          for (final txid in previous.keys.toList()..sort())
            txid.toLowerCase(): previous[txid]!.toLowerCase(),
        },
      });

  static WalletBtcPsbt decode(String text) {
    if (text.isEmpty || utf8.encode(text).length > maxTextBytes) {
      throw const FormatException('Invalid PSBT request size');
    }
    final json = jsonDecode(text);
    if (json is! Map ||
        json.length != 3 ||
        json.keys
            .any((k) => !const {'psbts', 'options', 'previous'}.contains(k))) {
      throw const FormatException('Invalid PSBT request');
    }
    final psbts = json['psbts'], options = json['options'];
    final previous = json['previous'];
    if (psbts is! List ||
        psbts.isEmpty ||
        psbts.length > maxPsbts ||
        psbts.any((psbt) =>
            psbt is! String || !RegExp(r'^(?:[0-9a-f]{2})+$').hasMatch(psbt)) ||
        options is! List ||
        options.length != psbts.length ||
        previous is! Map ||
        previous.isEmpty) {
      throw const FormatException('Invalid PSBT request');
    }
    final parsed = <BtcPsbtSignOptions>[];
    for (final option in options) {
      if (option is! Map ||
          option.containsKey(btcReviewDigestOptionKey) ||
          option.containsKey(btcTrustedPrevoutsOptionKey)) {
        throw const FormatException('Invalid PSBT options');
      }
      parsed
          .add(BtcPsbtSignOptions.fromJson(Map<String, dynamic>.from(option)));
    }
    final raws = <String, String>{};
    for (final entry in previous.entries) {
      final txid = entry.key, raw = entry.value;
      if (txid is! String ||
          !RegExp(r'^[0-9a-f]{64}$').hasMatch(txid) ||
          raw is! String) {
        throw const FormatException('Invalid previous transaction');
      }
      raws[txid] = raw;
    }
    final request = WalletBtcPsbt._(
      List.unmodifiable(psbts.cast<String>()),
      List.unmodifiable(parsed),
      raws,
    );
    final named = {
      for (final psbt in request.psbts)
        for (final outpoint in BtcDappSigner.psbtOutpoints(psbt))
          outpoint.txId.toLowerCase(),
    };
    if (named.length != raws.length || !named.every(raws.containsKey)) {
      throw const FormatException('Previous transactions do not match inputs');
    }
    return request;
  }

  BtcTrustedPrevout _prevout(WalletToolNetwork network, BtcOutpoint outpoint) {
    final txid = outpoint.txId.toLowerCase();
    final raw = previous[txid];
    if (raw == null || WalletUtxoCodec.transactionId(network, raw) != txid) {
      throw const FormatException('Previous transaction does not match input');
    }
    final outputs = WalletUtxoCodec.parse(raw).outputs;
    if (outpoint.outputIndex < 0 || outpoint.outputIndex >= outputs.length) {
      throw const FormatException('Previous output index out of range');
    }
    final output = outputs[outpoint.outputIndex];
    WalletUtxoCodec.money(network, output.amount, positive: true);
    return BtcTrustedPrevout(
      txId: txid,
      outputIndex: outpoint.outputIndex,
      satoshis: output.amount.toInt(),
      scriptPubKeyHex: output.scriptPubKey.toHex().toLowerCase(),
    );
  }

  List<BtcTrustedPrevout> _prevouts(WalletToolNetwork network, String psbt) => [
        for (final outpoint in BtcDappSigner.psbtOutpoints(psbt))
          _prevout(network, outpoint),
      ];

  List<WalletBtcPsbtSummary> summaries(
    WalletToolNetwork network, {
    required String sender,
  }) {
    final own = WalletUtxoCodec.address(network, sender).script.toHex();
    return [
      for (final psbt in psbts)
        () {
          final prevouts = _prevouts(network, psbt);
          final unsigned = WalletUtxoCodec.parse(
            BtcDappSigner.psbtUnsignedTransaction(psbt),
          );
          final inputs = [
            for (final prevout in prevouts)
              WalletBtcPsbtInput(
                txid: prevout.txId,
                vout: prevout.outputIndex,
                satoshis: BigInt.from(prevout.satoshis),
                owned: prevout.scriptPubKeyHex == own,
              ),
          ];
          final outputs = [
            for (final output in unsigned.outputs)
              WalletBtcPsbtOutput(
                address: _address(output.scriptPubKey.toHex()),
                satoshis: output.amount,
                change: output.scriptPubKey.toHex() == own,
              ),
          ];
          final fee = inputs.fold(BigInt.zero, (sum, i) => sum + i.satoshis) -
              outputs.fold(BigInt.zero, (sum, o) => sum + o.satoshis);
          if (fee < BigInt.zero) {
            throw const FormatException('PSBT outputs exceed its inputs');
          }
          return WalletBtcPsbtSummary(
            inputs: inputs,
            outputs: outputs,
            fee: fee,
          );
        }(),
    ];
  }

  static String? _address(String scriptHex) {
    try {
      return BtcDappSigner.addressForScriptHex(scriptHex);
    } catch (_) {
      return null;
    }
  }

  List<BtcTransactionReview> reviews(
    WalletToolNetwork network, {
    required String sender,
    required String publicKeyHex,
  }) {
    final reviews = [
      for (var i = 0; i < psbts.length; i++)
        BtcDappSigner.reviewPsbt(
          publicKeyHex: publicKeyHex,
          psbt: psbts[i],
          expectedAddress: sender,
          network: BtcDappNetwork.mainnet,
          trustedPrevouts: _prevouts(network, psbts[i]),
          options: options[i],
        ),
    ];
    if (reviews.any((review) => !review.inputs.any((i) => i.walletOwned))) {
      throw const FormatException('No input of this account is signed');
    }
    return reviews;
  }

  String sign(
    WalletToolNetwork network, {
    required String sender,
    required String privateKeyHex,
    required String publicKeyHex,
  }) {
    final checked =
        reviews(network, sender: sender, publicKeyHex: publicKeyHex);
    return jsonEncode([
      for (var i = 0; i < psbts.length; i++)
        BtcDappSigner.signPsbt(
          privateKeyHex: privateKeyHex,
          psbt: psbts[i],
          expectedAddress: sender,
          network: BtcDappNetwork.mainnet,
          options: options[i].copyWith(
            trustedPrevouts: _prevouts(network, psbts[i]),
            reviewDigest: checked[i].digest,
          ),
        ),
    ]);
  }

  List<String>? signed(String signature) {
    try {
      final list = jsonDecode(signature);
      if (list is! List ||
          list.length != psbts.length ||
          list.any((psbt) => psbt is! String)) {
        return null;
      }
      final result = list.cast<String>();
      for (var i = 0; i < psbts.length; i++) {
        if (BtcDappSigner.psbtUnsignedTransaction(result[i]) !=
            BtcDappSigner.psbtUnsignedTransaction(psbts[i])) {
          return null;
        }
      }
      return result;
    } catch (_) {
      return null;
    }
  }
}
