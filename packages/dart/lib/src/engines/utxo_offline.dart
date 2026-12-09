import 'dart:convert';

import 'package:bitcoin_base/bitcoin_base.dart';

import '../codec/signing_packet_codec.dart';
import '../models/signing_network.dart';
import '../models/signing_packet.dart';
import 'btc_psbt.dart';
import 'utxo_codec.dart';

/// A same-input candidate that nodes would not accept in place of what it
/// replaces: it must pay more in total and at a higher feerate than everything
/// it could replace.
class WalletReplacementFeeTooLow extends FormatException {
  const WalletReplacementFeeTooLow({
    required this.minimumFee,
    required this.minimumRate,
  }) : super('Replacement fee is too low');

  final BigInt minimumFee;
  final int minimumRate;
}

/// The original inputs cannot pay this amount and also the higher fee a
/// replacement needs, whatever rate is chosen.
class WalletReplacementUnaffordable extends FormatException {
  const WalletReplacementUnaffordable()
      : super(
          'Original inputs cannot pay this amount and a valid replacement fee',
        );
}

/// Internal reviewed UTXO representation shared with [WalletUtxoSigningEngine].
class ReviewedUtxo {
  const ReviewedUtxo(this.transaction, this.inputs, this.action);
  final BtcTransaction transaction;
  final List<WalletUtxoInput> inputs;
  final WalletSigningAction action;
}

/// Strictly synchronous, zero-network UTXO review, signing, verification,
/// message signing, and same-input replacement engine.
class WalletUtxoOffline {
  WalletUtxoOffline({DateTime Function()? now}) : _now = now ?? DateTime.now;

  final DateTime Function() _now;

  static const String scheme = 'utxo-transaction-v1';

  static bool isSupportedNetwork(WalletToolNetwork n) =>
      WalletUtxoCodec.supports(n);

  static String canonicalAddress(WalletToolNetwork n, String address) =>
      WalletUtxoCodec.address(n, address).address;

  static void validatePublicKey(
    WalletToolNetwork n,
    String sender,
    String hex,
  ) {
    WalletUtxoCodec.owned(n, sender, WalletUtxoCodec.publicKey(hex));
  }

  static bool sameAddress(WalletToolNetwork n, String a, String b) {
    try {
      return WalletUtxoCodec.address(n, a).script ==
          WalletUtxoCodec.address(n, b).script;
    } catch (_) {
      return false;
    }
  }

  List<String> messageSchemes(WalletToolNetwork network) =>
      WalletUtxoCodec.messageSchemes(network);

  void _validateMessage(
    WalletToolNetwork n,
    String sender,
    String scheme,
    String text,
  ) {
    WalletUtxoCodec.address(n, sender);
    if (scheme == WalletBtcPsbt.scheme && WalletBtcPsbt.supports(n)) {
      WalletBtcPsbt.decode(text);
      return;
    }
    if (!messageSchemes(n).contains(scheme) ||
        text.isEmpty ||
        utf8.encode(text).length > 64 * 1024 ||
        utf8.decode(utf8.encode(text)) != text) {
      throw const FormatException('Invalid native message or signing scheme');
    }
  }

  WalletSigningPacket prepareMessage({
    required WalletToolNetwork network,
    required String sender,
    required String scheme,
    required String text,
  }) {
    _validateMessage(network, sender, scheme, text);
    return WalletSigningPacket.create(
      kind: WalletSigningPacketKind.messageResult,
      network: network,
      sender: canonicalAddress(network, sender),
      scheme: scheme,
      payload: {'text': text},
      createdAt: _now(),
    );
  }

  WalletSigningPacket signMessage({
    required WalletSigningPacket message,
    required String privateKeyHex,
  }) {
    if (message.kind != WalletSigningPacketKind.messageResult ||
        message.payload.keys.any((k) => k != 'text')) {
      throw const FormatException('Expected unsigned native message');
    }
    final text = message.payload['text'];
    if (text is! String) throw const FormatException('Missing message text');
    _validateMessage(message.network, message.sender, message.scheme, text);
    final key = WalletUtxoCodec.privateKey(privateKeyHex);
    final signature = message.scheme == WalletBtcPsbt.scheme
        ? WalletBtcPsbt.decode(text).sign(
            message.network,
            sender: message.sender,
            privateKeyHex: key.toHex(),
            publicKeyHex: key.getPublic().toHex(),
          )
        : WalletUtxoCodec.signMessage(
            message.network,
            message.sender,
            message.scheme,
            text,
            key,
          );
    final result = WalletSigningPacket.create(
      kind: message.kind,
      network: message.network,
      sender: message.sender,
      scheme: message.scheme,
      payload: {
        'text': text,
        'signature': signature,
        'messageDigest': WalletUtxoCodec.hash({
          'network': message.network.networkId,
          'scheme': message.scheme,
          'text': text,
        }),
      },
      requestId: message.requestId,
      createdAt: message.createdAt,
    );
    if (!verifyMessage(result)) {
      throw const FormatException(
        'Native message signature failed verification',
      );
    }
    return result;
  }

  WalletSigningPacket importMessageSignature({
    required WalletToolNetwork network,
    required String sender,
    required String scheme,
    required String text,
    required String signature,
  }) {
    _validateMessage(network, sender, scheme, text);
    final result = WalletSigningPacket.create(
      kind: WalletSigningPacketKind.messageResult,
      network: network,
      sender: canonicalAddress(network, sender),
      scheme: scheme,
      payload: {
        'text': text,
        'signature': signature,
        'messageDigest': WalletUtxoCodec.hash({
          'network': network.networkId,
          'scheme': scheme,
          'text': text,
        }),
      },
      createdAt: _now(),
    );
    if (!verifyMessage(result)) {
      throw const FormatException('Message signature does not match address');
    }
    return result;
  }

  bool verifyMessage(WalletSigningPacket result) {
    try {
      if (result.kind != WalletSigningPacketKind.messageResult ||
          result.payload.keys.any(
            (k) => !const {'text', 'signature', 'messageDigest'}.contains(k),
          )) {
        return false;
      }
      final text = result.payload['text'];
      final signature = result.payload['signature'];
      final psbt = result.scheme == WalletBtcPsbt.scheme;
      if (text is! String ||
          signature is! String ||
          signature.length > (psbt ? WalletBtcPsbt.maxTextBytes : 4096)) {
        return false;
      }
      _validateMessage(result.network, result.sender, result.scheme, text);
      if (result.payload['messageDigest'] !=
          WalletUtxoCodec.hash({
            'network': result.network.networkId,
            'scheme': result.scheme,
            'text': text,
          })) {
        return false;
      }
      if (psbt) return WalletBtcPsbt.decode(text).signed(signature) != null;
      return WalletUtxoCodec.verifyMessage(
        result.network,
        result.sender,
        result.scheme,
        text,
        signature,
      );
    } catch (_) {
      return false;
    }
  }

  ({BigInt minimumFee, int minimumRate, int highestRate})? replacementFeeFloor(
    WalletSigningPacket replaced, {
    required String destination,
    required BigInt amount,
    List<WalletSigningPacket> family = const [],
  }) {
    _checkBtcReplacementPacket(replaced);
    final baseline = _replacementBaseline(replaced, family);
    if (baseline == null) return null;
    final least = _leastPassingRate(
      baseline,
      _candidateContext(replaced, destination, amount),
    );
    return (
      minimumFee: least.fee,
      minimumRate: least.rate,
      highestRate: baseline.highestRate,
    );
  }

  WalletSigningPacket prepareBtcReplacementCandidate({
    required WalletSigningPacket original,
    required String destination,
    required BigInt amount,
    required int feeRate,
    List<WalletSigningPacket> family = const [],
  }) {
    _checkBtcReplacementPacket(original);
    final network = original.network;
    if (feeRate <= 0 || feeRate > WalletUtxoCodec.maximumFeeRate) {
      throw const FormatException('Invalid replacement amount or fee rate');
    }
    final context = _candidateContext(original, destination, amount);
    final from = context.from, to = context.to;
    final shape = context.shape(feeRate);
    if (shape == null) {
      throw const FormatException(
        'Original inputs do not cover amount and fee',
      );
    }
    final size = shape.declaredSize, fee = shape.fee, outputs = shape.outputs;
    final baseline = _replacementBaseline(original, family);
    if (baseline != null && !baseline.accepts(shape.fee, shape.upper)) {
      final least = _leastPassingRate(baseline, context);
      throw WalletReplacementFeeTooLow(
        minimumFee: least.fee,
        minimumRate: least.rate,
      );
    }
    final originalTransaction = original.transactions.single;
    final link = original.payload['btcReplacementOf'];
    final root = link == null
        ? WalletSigningPacket.create(
            kind: WalletSigningPacketKind.transactionRequest,
            network: original.network,
            sender: original.sender,
            scheme: original.scheme,
            requestId: original.requestId,
            createdAt: original.createdAt,
            payload: {
              'transactions': [
                Map<String, dynamic>.from(originalTransaction)
                  ..remove('rawSigned')
                  ..remove('signature')
                  ..remove('transactionHash'),
              ],
              'transactionCount': 1,
            },
          )
        : WalletSigningPacket.fromJson(Map<String, dynamic>.from(link as Map));
    final replaceable = WalletUtxoCodec.signalsReplacement(network);
    final unsigned = shape.unsigned;
    final candidate = WalletSigningPacket.create(
      kind: WalletSigningPacketKind.transactionRequest,
      network: network,
      sender: from.address,
      scheme: scheme,
      payload: {
        'transactions': [
          {
            'inputs': context.inputs.map((input) => input.toJson()).toList(),
            'outputs': outputs
                .map((output) => {
                      'amount': output.amount.toString(),
                      'scriptPubKey': output.scriptPubKey.toHex(),
                    })
                .toList(),
            'to': to.address,
            'amount': amount.toString(),
            'fee': fee.toString(),
            'feeRate': feeRate.toString(),
            'virtualSize': size.toString(),
            'lockTime': '0',
            'replaceable': replaceable,
            'sighash': WalletUtxoCodec.sighash(network, from.kind).toString(),
            'unsignedRaw': unsigned.serialize(),
            if (originalTransaction['publicKeyHex'] != null)
              'publicKeyHex': originalTransaction['publicKeyHex'],
            'assetProtection': 'unverified',
            'nativeOnlyAcknowledged': true,
          },
        ],
        'transactionCount': 1,
        'btcReplacementOf': root.toJson(),
      },
      createdAt: _now(),
    );
    verifyBtcReplacementPair(original: original, candidate: candidate);
    if (SigningPacketCodec.encode(candidate).length > 120 * 1024) {
      throw const FormatException('Replacement handoff exceeds scan budget');
    }
    return candidate;
  }

  void verifyBtcReplacementPair({
    required WalletSigningPacket original,
    required WalletSigningPacket candidate,
  }) {
    _checkBtcReplacementPacket(original);
    _checkBtcReplacementPacket(candidate);
    verifyBtcReplacementInputs(original, candidate);
  }

  void verifyBtcReplacementInputs(
    WalletSigningPacket original,
    WalletSigningPacket candidate,
  ) {
    if (!original.network.sameNetwork(candidate.network) ||
        !sameAddress(original.network, original.sender, candidate.sender)) {
      throw const FormatException('Replacement network or sender differs');
    }
    final old = reviewSingle(
      original.network,
      original.sender,
      original.transactions.single,
    );
    final next = reviewSingle(
      candidate.network,
      candidate.sender,
      candidate.transactions.single,
    );
    if (old.inputs.length != next.inputs.length ||
        old.transaction.serialize() == next.transaction.serialize()) {
      throw const FormatException('Invalid replacement candidate');
    }
    for (var i = 0; i < old.inputs.length; i++) {
      if (jsonEncode(old.inputs[i].toJson()) !=
          jsonEncode(next.inputs[i].toJson())) {
        throw const FormatException('Replacement inputs differ from original');
      }
    }
  }

  void _checkBtcReplacementPacket(WalletSigningPacket packet) {
    if (WalletUtxoCodec.replacementMode(packet.network) ==
            WalletReplacementMode.unsupported ||
        packet.transactions.length != 1) {
      throw const FormatException(
        'Only one transaction of a replaceable chain is supported',
      );
    }
    reviewTransactions(packet, expectedNetwork: packet.network);
    if (packet.isTransactionResult) {
      verifyTransactions(packet, expectedNetwork: packet.network);
    }
  }

  List<WalletSigningAction> reviewTransactions(
    WalletSigningPacket packet, {
    WalletToolNetwork? expectedNetwork,
  }) {
    WalletUtxoCodec.network(packet.network);
    if (expectedNetwork != null &&
        (!isSupportedNetwork(expectedNetwork) ||
            !packet.network.sameNetwork(expectedNetwork) ||
            packet.network.decimals != expectedNetwork.decimals ||
            packet.network.chain != expectedNetwork.chain ||
            packet.network.nativeSymbol != expectedNetwork.nativeSymbol)) {
      throw const FormatException('Native transaction network mismatch');
    }
    if ((!packet.isTransactionRequest && !packet.isTransactionResult) ||
        packet.scheme != scheme ||
        packet.payload.keys.any((k) => !const {
              'transactions',
              'transactionCount',
              'btcReplacementOf',
            }.contains(k)) ||
        packet.payload['transactionCount'] is! int ||
        packet.payload['transactionCount'] != packet.transactions.length) {
      throw const FormatException('Invalid native transaction packet');
    }
    final seen = <String>{};
    final actions = <WalletSigningAction>[];
    for (final t in packet.transactions) {
      final parsed = reviewSingle(packet.network, packet.sender, t);
      for (final i in parsed.inputs) {
        if (!seen.add(i.outpoint)) {
          throw const FormatException(
            'Native batch spends the same UTXO twice',
          );
        }
      }
      if (packet.isTransactionRequest &&
          (t.containsKey('rawSigned') || t.containsKey('transactionHash'))) {
        throw const FormatException(
          'Unsigned request already contains signed data',
        );
      }
      actions.add(parsed.action);
    }
    final link = packet.payload['btcReplacementOf'];
    if (link != null) {
      if (WalletUtxoCodec.replacementMode(packet.network) ==
              WalletReplacementMode.unsupported ||
          packet.transactions.length != 1 ||
          link is! Map) {
        throw const FormatException('Invalid BTC replacement link');
      }
      final original =
          WalletSigningPacket.fromJson(Map<String, dynamic>.from(link));
      if (!original.isTransactionRequest ||
          original.payload.containsKey('btcReplacementOf')) {
        throw const FormatException('Nested BTC replacement is not supported');
      }
      _checkBtcReplacementPacket(original);
      verifyBtcReplacementInputs(original, packet);
    }
    return List.unmodifiable(actions);
  }

  ReviewedUtxo reviewSingle(
    WalletToolNetwork n,
    String sender,
    Map<String, dynamic> t,
  ) {
    if (n.family == 'btc' && t['nativeOnlyAcknowledged'] != true) {
      throw const FormatException(
        'Native BTC asset acknowledgement is missing',
      );
    }
    if (t.keys.any((k) => !const {
          'inputs',
          'outputs',
          'to',
          'amount',
          'fee',
          'feeRate',
          'virtualSize',
          'lockTime',
          'replaceable',
          'sighash',
          'unsignedRaw',
          'publicKeyHex',
          'assetProtection',
          'rawSigned',
          'transactionHash',
          'nativeOnlyAcknowledged',
        }.contains(k))) {
      throw const FormatException('Unknown native transaction field');
    }
    final from = WalletUtxoCodec.address(n, sender);
    final to = WalletUtxoCodec.address(n, t['to'] as String);
    final public = t['publicKeyHex'];
    if (public != null) {
      if (public is! String) {
        throw const FormatException('Invalid public key metadata');
      }
      WalletUtxoCodec.owned(n, sender, WalletUtxoCodec.publicKey(public));
    }
    final wireInputs = t['inputs'], wireOutputs = t['outputs'];
    if (wireInputs is! List ||
        wireInputs.isEmpty ||
        wireInputs.length > WalletUtxoCodec.maximumInputs ||
        wireOutputs is! List ||
        wireOutputs.isEmpty ||
        wireOutputs.length > 2) {
      throw const FormatException('Invalid native input/output count');
    }
    final inputs = <WalletUtxoInput>[], seen = <String>{};
    var total = BigInt.zero;
    for (final wire in wireInputs) {
      if (wire is! Map ||
          wire.keys.any((k) => !const {
                'txid',
                'vout',
                'amount',
                'scriptPubKey',
                'previousRaw',
              }.contains(k)) ||
          wire['txid'] is! String ||
          wire['vout'] is! int ||
          wire['previousRaw'] is! String) {
        throw const FormatException('Invalid native prevout');
      }
      final i = WalletUtxoCodec.input(
        n,
        raw: wire['previousRaw'] as String,
        txid: wire['txid'] as String,
        vout: wire['vout'] as int,
        senderScript: from.script,
      );
      if (!seen.add(i.outpoint) ||
          wire['amount'] != i.amount.toString() ||
          wire['scriptPubKey'] != i.scriptPubKey) {
        throw const FormatException('Native prevout metadata was changed');
      }
      inputs.add(i);
      total += i.amount;
      WalletUtxoCodec.money(n, total);
    }
    final amount = WalletUtxoCodec.integer(t['amount']);
    final fee = WalletUtxoCodec.integer(t['fee']);
    WalletUtxoCodec.money(n, amount, positive: true);
    WalletUtxoCodec.money(n, fee, positive: true);
    if (amount < WalletUtxoCodec.dust(n)) {
      throw const FormatException('Native payment is below dust');
    }
    final feeRate = WalletUtxoCodec.integer(t['feeRate']);
    if (feeRate <= BigInt.zero || feeRate > BigInt.from(1000000)) {
      throw const FormatException('Invalid native fee rate');
    }
    final outputs = <TxOutput>[], details = <Map<String, dynamic>>[];
    var outTotal = BigInt.zero, change = BigInt.zero;
    for (var index = 0; index < wireOutputs.length; index++) {
      final o = wireOutputs[index];
      if (o is! Map ||
          o.keys.any((k) => !const {'amount', 'scriptPubKey'}.contains(k)) ||
          o['scriptPubKey'] is! String) {
        throw const FormatException('Invalid native output');
      }
      final v = WalletUtxoCodec.integer(o['amount']);
      WalletUtxoCodec.money(n, v, positive: true);
      final expected = index == 0 ? to : from;
      if (o['scriptPubKey'] != expected.script.toHex() ||
          (index == 0 && v != amount) ||
          v < WalletUtxoCodec.dust(n)) {
        throw const FormatException('Unrecognized payment or change output');
      }
      outputs.add(TxOutput(amount: v, scriptPubKey: expected.script));
      outTotal += v;
      final isChange = index == 1;
      if (index == 1) change += v;
      details.add({
        'address': expected.address,
        'amount': v.toString(),
        'scriptPubKey': expected.script.toHex(),
        'isChange': isChange,
        if (index == 0 && expected.script == from.script)
          'isSelfTransfer': true,
      });
    }
    if (total - outTotal != fee || fee > total || outTotal > total) {
      throw const FormatException('Native transaction fee mismatch');
    }
    final virtualSize =
        WalletUtxoCodec.conservativeSize(from.kind, inputs.length, 2);
    final replaceable = t['replaceable'];
    if (replaceable is! bool ||
        (replaceable && !WalletUtxoCodec.signalsReplacement(n))) {
      throw const FormatException('Invalid native signing policy');
    }
    if (t['virtualSize'] != virtualSize.toString() ||
        t['lockTime'] != '0' ||
        t['sighash'] != WalletUtxoCodec.sighash(n, from.kind).toString() ||
        t['assetProtection'] != 'unverified') {
      throw const FormatException('Invalid native signing policy');
    }
    if (fee > BigInt.from(virtualSize) * feeRate + WalletUtxoCodec.dust(n) ||
        fee < BigInt.from(virtualSize) * feeRate) {
      throw const FormatException(
        'Native fee does not match reviewed fee rate',
      );
    }
    final unsigned = WalletUtxoCodec.unsigned(
      n,
      inputs,
      outputs,
      replaceable: replaceable,
    );
    if (t['unsignedRaw'] != unsigned.serialize()) {
      throw const FormatException(
        'Native unsigned bytes differ from reviewed plan',
      );
    }
    return ReviewedUtxo(
      unsigned,
      inputs,
      WalletSigningAction(
        type: 'utxoTransfer',
        to: to.address,
        amount: amount.toString(),
        maximumFee: fee.toString(),
        details: {
          'inputs': inputs
              .map((i) => {
                    'txid': i.txid,
                    'vout': i.vout,
                    'amount': i.amount.toString(),
                    'address': from.address,
                    'scriptPubKey': i.scriptPubKey,
                  })
              .toList(),
          'outputs': details,
          'inputTotal': total.toString(),
          'paymentTotal': amount.toString(),
          'changeTotal': change.toString(),
          'fee': fee.toString(),
          'feeRate': feeRate.toString(),
          'virtualSize': virtualSize.toString(),
          'lockTime': '0',
          'replaceable': replaceable,
          'sighash': WalletUtxoCodec.sighash(n, from.kind).toString(),
          'assetProtection': 'unverified',
        },
      ),
    );
  }

  WalletSigningPacket signTransactions({
    required WalletSigningPacket request,
    required String privateKeyHex,
    required WalletToolNetwork expectedNetwork,
  }) {
    if (!request.isTransactionRequest) {
      throw const FormatException('Expected native transaction request');
    }
    reviewTransactions(request, expectedNetwork: expectedNetwork);
    final key = WalletUtxoCodec.privateKey(privateKeyHex);
    WalletUtxoCodec.owned(expectedNetwork, request.sender, key.getPublic());
    final signed = <Map<String, dynamic>>[];
    for (final t in request.transactions) {
      final p = reviewSingle(expectedNetwork, request.sender, t);
      final raw = WalletUtxoCodec.sign(
        expectedNetwork,
        request.sender,
        p.transaction,
        p.inputs,
        key,
      );
      signed.add({
        ...t,
        'rawSigned': raw,
        'transactionHash': WalletUtxoCodec.transactionId(expectedNetwork, raw),
      });
    }
    return verifyTransactions(
      WalletSigningPacket.create(
        kind: WalletSigningPacketKind.transactionResult,
        network: request.network,
        sender: request.sender,
        scheme: request.scheme,
        payload: {...request.payload, 'transactions': signed},
        requestId: request.requestId,
        createdAt: request.createdAt,
      ),
      expectedNetwork: expectedNetwork,
    );
  }

  WalletSigningPacket verifyTransactions(
    WalletSigningPacket result, {
    required WalletToolNetwork expectedNetwork,
  }) {
    if (!result.isTransactionResult) {
      throw const FormatException('Expected native transaction result');
    }
    reviewTransactions(result, expectedNetwork: expectedNetwork);
    final hashes = <String>{};
    for (final t in result.transactions) {
      final raw = t['rawSigned'], hash = t['transactionHash'];
      if (raw is! String ||
          hash is! String ||
          !hashes.add(hash) ||
          WalletUtxoCodec.transactionId(expectedNetwork, raw) != hash) {
        throw const FormatException('Signed native transaction id mismatch');
      }
      final p = reviewSingle(expectedNetwork, result.sender, t);
      WalletUtxoCodec.verify(
        expectedNetwork,
        result.sender,
        p.transaction,
        p.inputs,
        raw,
        t['publicKeyHex'] as String?,
      );
    }
    return result;
  }

  _ReplacementBaseline? _replacementBaseline(
    WalletSigningPacket replaced,
    List<WalletSigningPacket> family,
  ) {
    final raw = replaced.transactions.single['unsignedRaw'];
    if (WalletUtxoCodec.replacementMode(
          replaced.network,
          unsignedRaw: raw is String ? raw : null,
        ) !=
        WalletReplacementMode.full) {
      return null;
    }
    bool signed(WalletSigningPacket p) =>
        p.transactions.single['rawSigned'] is String;
    final byRequest = <String, WalletSigningPacket>{};
    for (final packet in [replaced, ...family]) {
      if (!packet.network.sameNetwork(replaced.network)) {
        throw const FormatException('Replacement family network differs');
      }
      final known = byRequest[packet.requestId];
      if (known == null || !signed(known) && signed(packet)) {
        byRequest[packet.requestId] = packet;
      }
    }
    return _ReplacementBaseline(
      replaced.network,
      [for (final packet in byRequest.values) _replacementMember(packet)],
    );
  }

  _ReplacementMember _replacementMember(WalletSigningPacket packet) {
    final t = packet.transactions.single;
    final reviewed = reviewSingle(packet.network, packet.sender, t);
    final kind = WalletUtxoCodec.address(packet.network, packet.sender).kind;
    final rawSigned = t['rawSigned'];
    final int lower;
    if (rawSigned is String) {
      final tx = WalletUtxoCodec.parse(rawSigned);
      if (!WalletUtxoCodec.sameSpend(tx, reviewed.transaction)) {
        throw const FormatException(
          'Signed bytes differ from the reviewed plan',
        );
      }
      lower = WalletUtxoCodec.signedVirtualSize(tx);
    } else {
      lower = WalletUtxoCodec.virtualSizeLowerBound(reviewed.transaction, kind);
    }
    return _ReplacementMember(
      BigInt.parse(reviewed.action.maximumFee),
      lower,
      int.parse(t['feeRate'] as String),
    );
  }

  _CandidateContext _candidateContext(
    WalletSigningPacket original,
    String destination,
    BigInt amount,
  ) {
    final network = original.network;
    final old = reviewSingle(
      network,
      original.sender,
      original.transactions.single,
    );
    final from = WalletUtxoCodec.address(network, original.sender);
    final to = WalletUtxoCodec.address(network, destination);
    WalletUtxoCodec.money(network, amount, positive: true);
    if (amount < WalletUtxoCodec.dust(network)) {
      throw const FormatException('Invalid replacement amount or fee rate');
    }
    final inputTotal = old.inputs
        .fold<BigInt>(BigInt.zero, (total, input) => total + input.amount);
    WalletUtxoCodec.money(network, inputTotal);
    return _CandidateContext(network, old.inputs, from, to, amount, inputTotal);
  }

  ({int rate, BigInt fee}) _leastPassingRate(
    _ReplacementBaseline baseline,
    _CandidateContext c,
  ) {
    final headroom = c.inputTotal - c.amount;
    var high = headroom < BigInt.one
        ? 0
        : (headroom ~/ BigInt.from(c.declaredSize)).toInt();
    if (high > WalletUtxoCodec.maximumFeeRate) {
      high = WalletUtxoCodec.maximumFeeRate;
    }
    bool passes(int rate) {
      final shape = c.shape(rate);
      return shape != null && baseline.accepts(shape.fee, shape.upper);
    }

    if (high < 1 || !passes(high)) throw const WalletReplacementUnaffordable();
    var low = 1;
    while (low < high) {
      final middle = (low + high) ~/ 2;
      if (passes(middle)) {
        high = middle;
      } else {
        low = middle + 1;
      }
    }
    return (rate: low, fee: c.shape(low)!.fee);
  }
}

class _ReplacementMember {
  const _ReplacementMember(this.paid, this.lower, this.rate);
  final BigInt paid;
  final int lower;
  final int rate;
}

class _ReplacementBaseline {
  const _ReplacementBaseline(this.network, this.members);
  final WalletToolNetwork network;
  final List<_ReplacementMember> members;

  BigInt get highestPaid => members.fold<BigInt>(
        BigInt.zero,
        (top, member) => member.paid > top ? member.paid : top,
      );

  int get highestRate => members.fold<int>(
        0,
        (top, member) => member.rate > top ? member.rate : top,
      );

  bool accepts(BigInt fee, int upper) {
    final size = BigInt.from(upper);
    final bump = BigInt.from(WalletUtxoCodec.incrementalRelayRate(network));
    if (fee < highestPaid + bump * size) return false;
    final kilo = BigInt.from(1000);
    final candidate = fee * kilo ~/ size;
    for (final member in members) {
      if (candidate <= member.paid * kilo ~/ BigInt.from(member.lower)) {
        return false;
      }
    }
    return true;
  }
}

class _CandidateContext {
  const _CandidateContext(
    this.network,
    this.inputs,
    this.from,
    this.to,
    this.amount,
    this.inputTotal,
  );
  final WalletToolNetwork network;
  final List<WalletUtxoInput> inputs;
  final WalletUtxoAddress from;
  final WalletUtxoAddress to;
  final BigInt amount;
  final BigInt inputTotal;

  int get declaredSize =>
      WalletUtxoCodec.conservativeSize(from.kind, inputs.length, 2);

  _CandidateShape? shape(int feeRate) {
    final size = declaredSize;
    var fee = BigInt.from(size * feeRate);
    if (inputTotal < amount + fee) return null;
    final outputs = <TxOutput>[
      TxOutput(amount: amount, scriptPubKey: to.script),
    ];
    final change = inputTotal - amount - fee;
    if (change >= WalletUtxoCodec.dust(network)) {
      outputs.add(TxOutput(amount: change, scriptPubKey: from.script));
    } else {
      fee += change;
    }
    final unsigned = WalletUtxoCodec.unsigned(
      network,
      inputs,
      outputs,
      replaceable: WalletUtxoCodec.signalsReplacement(network),
    );
    return _CandidateShape(
      fee,
      outputs,
      size,
      unsigned,
      WalletUtxoCodec.virtualSizeUpperBound(unsigned, from.kind),
    );
  }
}

class _CandidateShape {
  const _CandidateShape(
    this.fee,
    this.outputs,
    this.declaredSize,
    this.unsigned,
    this.upper,
  );
  final BigInt fee;
  final List<TxOutput> outputs;
  final int declaredSize;
  final BtcTransaction unsigned;
  final int upper;
}
