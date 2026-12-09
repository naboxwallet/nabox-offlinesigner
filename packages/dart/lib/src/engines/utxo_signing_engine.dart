import 'package:bitcoin_base/bitcoin_base.dart';
import 'package:http/http.dart' as http;

import '../models/signing_network.dart';
import '../models/signing_packet.dart';
import 'utxo_codec.dart';
import 'utxo_data_source.dart';
import 'utxo_offline.dart';

export 'utxo_offline.dart'
    show WalletReplacementFeeTooLow, WalletReplacementUnaffordable;

/// The service that should prove a chain's state could not: it is unreachable,
/// or is not this chain. A busy service is [WalletUtxoRateLimited] instead.
class WalletReplacementEvidenceUnavailable implements Exception {
  const WalletReplacementEvidenceUnavailable(this.cause);
  final Object cause;
  @override
  String toString() => 'WalletReplacementEvidenceUnavailable($cause)';
}

/// Seven native UTXO chains (BTC, LTC, DOGE, BCH, FCH, TBC, DASH) sharing the
/// `utxo-transaction-v1` protocol. All review, signing, and verification
/// methods delegate to [WalletUtxoOffline] and perform zero network I/O.
class WalletUtxoSigningEngine {
  WalletUtxoSigningEngine({
    required http.Client client,
    DateTime Function()? now,
    String? btcEvidenceUrl,
    Set<String> bchRestHosts = const {},
  })  : _source = WalletUtxoDataSource(
          client: client,
          btcEvidenceUrl: btcEvidenceUrl,
          bchRestHosts: bchRestHosts,
        ),
        _now = now ?? DateTime.now,
        _offline = WalletUtxoOffline(now: now);

  final WalletUtxoDataSource _source;
  final DateTime Function() _now;
  final WalletUtxoOffline _offline;

  static const String scheme = WalletUtxoOffline.scheme;

  static bool isSupportedNetwork(WalletToolNetwork n) =>
      WalletUtxoOffline.isSupportedNetwork(n);

  static String canonicalAddress(WalletToolNetwork n, String address) =>
      WalletUtxoOffline.canonicalAddress(n, address);

  static void validatePublicKey(
    WalletToolNetwork n,
    String sender,
    String hex,
  ) =>
      WalletUtxoOffline.validatePublicKey(n, sender, hex);

  static bool sameAddress(WalletToolNetwork n, String a, String b) =>
      WalletUtxoOffline.sameAddress(n, a, b);

  List<String> messageSchemes(WalletToolNetwork network) =>
      _offline.messageSchemes(network);

  Future<String> previousTransaction(
    WalletToolNetwork network,
    String txid,
  ) async {
    final raw = (await _source.previousRaw(network, txid)).toLowerCase();
    if (WalletUtxoCodec.transactionId(network, raw) != txid) {
      throw const FormatException('Previous transaction id mismatch');
    }
    return raw;
  }

  WalletSigningPacket prepareMessage({
    required WalletToolNetwork network,
    required String sender,
    required String scheme,
    required String text,
  }) =>
      _offline.prepareMessage(
        network: network,
        sender: sender,
        scheme: scheme,
        text: text,
      );

  WalletSigningPacket signMessage({
    required WalletSigningPacket message,
    required String privateKeyHex,
  }) =>
      _offline.signMessage(message: message, privateKeyHex: privateKeyHex);

  WalletSigningPacket importMessageSignature({
    required WalletToolNetwork network,
    required String sender,
    required String scheme,
    required String text,
    required String signature,
  }) =>
      _offline.importMessageSignature(
        network: network,
        sender: sender,
        scheme: scheme,
        text: text,
        signature: signature,
      );

  bool verifyMessage(WalletSigningPacket result) =>
      _offline.verifyMessage(result);

  Future<void> checkNetwork(WalletToolNetwork network) =>
      _source.checkNetwork(network);

  ({BigInt minimumFee, int minimumRate, int highestRate})? replacementFeeFloor(
    WalletSigningPacket replaced, {
    required String destination,
    required BigInt amount,
    List<WalletSigningPacket> family = const [],
  }) =>
      _offline.replacementFeeFloor(
        replaced,
        destination: destination,
        amount: amount,
        family: family,
      );

  WalletSigningPacket prepareBtcReplacementCandidate({
    required WalletSigningPacket original,
    required String destination,
    required BigInt amount,
    required int feeRate,
    List<WalletSigningPacket> family = const [],
  }) =>
      _offline.prepareBtcReplacementCandidate(
        original: original,
        destination: destination,
        amount: amount,
        feeRate: feeRate,
        family: family,
      );

  void verifyBtcReplacementPair({
    required WalletSigningPacket original,
    required WalletSigningPacket candidate,
  }) =>
      _offline.verifyBtcReplacementPair(
        original: original,
        candidate: candidate,
      );

  Future<WalletSigningPacket> prepareTransactions({
    required WalletToolNetwork network,
    required String sender,
    required List<Map<String, dynamic>> actions,
    String? publicKeyHex,
    Set<String> excludedOutpoints = const {},
  }) async {
    WalletUtxoCodec.network(network);
    if (actions.isEmpty ||
        actions.length > WalletSigningPacket.maximumTransactions) {
      throw const FormatException('Batch must contain 1–20 transactions');
    }
    final from = WalletUtxoCodec.address(network, sender);
    if (from.kind == 'p2sh') {
      throw const FormatException('Unsupported native UTXO sender');
    }
    if (publicKeyHex != null) {
      WalletUtxoCodec.owned(
        network,
        sender,
        WalletUtxoCodec.publicKey(publicKeyHex),
      );
    }
    await checkNetwork(network);
    final candidates = await _source.unspent(network, from.address);
    final available = candidates
        .where((c) =>
            !c.protectedAsset &&
            !excludedOutpoints
                .contains('${network.networkId}|${c.txid}|${c.vout}') &&
            !excludedOutpoints.contains(c.outpoint))
        .toList();
    available.sort((a, b) {
      final value =
          (b.amountHint ?? BigInt.zero).compareTo(a.amountHint ?? BigInt.zero);
      if (value != 0) return value;
      final hash = a.txid.compareTo(b.txid);
      return hash == 0 ? a.vout.compareTo(b.vout) : hash;
    });
    if (available.isEmpty) {
      throw const FormatException('No available native UTXOs');
    }
    final feeRate = await _source.feeRate(network);
    final used = <String>{};
    final rawCache = <String, String>{};
    final txs = <Map<String, dynamic>>[];
    for (final a in actions) {
      if (a.keys.any((k) => !const {
                'type',
                'to',
                'amount',
                'sendAll',
                'nativeOnlyAcknowledged',
              }.contains(k)) ||
          a['type'] != 'nativeTransfer' ||
          a['to'] is! String ||
          (a['sendAll'] != null && a['sendAll'] is! bool)) {
        throw const FormatException('Only native UTXO transfers are supported');
      }
      if (network.family == 'btc' && a['nativeOnlyAcknowledged'] != true) {
        throw const FormatException(
          'Confirm that this address holds native BTC only; inscription and rune ownership is not verified',
        );
      }
      final to = WalletUtxoCodec.address(network, a['to'] as String);
      final sendAll = a['sendAll'] == true;
      if (sendAll && (actions.length != 1)) {
        throw const FormatException('Send all cannot be batched');
      }
      var amount = WalletUtxoCodec.integer(a['amount']);
      if (!sendAll) WalletUtxoCodec.money(network, amount, positive: true);
      final inputs = <WalletUtxoInput>[];
      var total = BigInt.zero, fee = BigInt.zero;
      for (final candidate in available) {
        if (used.contains(candidate.outpoint)) continue;
        if (inputs.length >= WalletUtxoCodec.maximumInputs) {
          if (sendAll) {
            throw const FormatException('Too many native inputs for send all');
          }
          break;
        }
        final raw = rawCache[candidate.txid] ??
            await _source.previousRaw(network, candidate.txid);
        rawCache[candidate.txid] = raw;
        final input = WalletUtxoCodec.input(
          network,
          raw: raw,
          txid: candidate.txid,
          vout: candidate.vout,
          senderScript: from.script,
        );
        inputs.add(input);
        total += input.amount;
        WalletUtxoCodec.money(network, total);
        final size =
            WalletUtxoCodec.conservativeSize(from.kind, inputs.length, 2);
        fee = BigInt.from(size * feeRate);
        if (!sendAll && total >= amount + fee) break;
      }
      if (inputs.isEmpty) {
        throw const FormatException('No unreserved native UTXOs');
      }
      if (sendAll) amount = total - fee;
      if (amount < WalletUtxoCodec.dust(network) || total < amount + fee) {
        throw const FormatException('Insufficient native balance after fee');
      }
      final outputs = <TxOutput>[
        TxOutput(amount: amount, scriptPubKey: to.script),
      ];
      var change = total - amount - fee;
      if (change >= WalletUtxoCodec.dust(network)) {
        outputs.add(TxOutput(amount: change, scriptPubKey: from.script));
      } else {
        fee += change;
        change = BigInt.zero;
      }
      final replaceable = WalletUtxoCodec.signalsReplacement(network);
      final unsigned = WalletUtxoCodec.unsigned(
        network,
        inputs,
        outputs,
        replaceable: replaceable,
      );
      txs.add({
        'inputs': inputs.map((i) => i.toJson()).toList(),
        'outputs': outputs
            .map((o) => {
                  'amount': o.amount.toString(),
                  'scriptPubKey': o.scriptPubKey.toHex(),
                })
            .toList(),
        'to': to.address,
        'amount': amount.toString(),
        'fee': fee.toString(),
        'feeRate': feeRate.toString(),
        'virtualSize':
            WalletUtxoCodec.conservativeSize(from.kind, inputs.length, 2)
                .toString(),
        'lockTime': '0',
        'replaceable': replaceable,
        'sighash': WalletUtxoCodec.sighash(network, from.kind).toString(),
        'unsignedRaw': unsigned.serialize(),
        if (publicKeyHex != null) 'publicKeyHex': publicKeyHex.toLowerCase(),
        'assetProtection': 'unverified',
        if (network.family == 'btc') 'nativeOnlyAcknowledged': true,
      });
      used.addAll(inputs.map((i) => i.outpoint));
    }
    final packet = WalletSigningPacket.create(
      kind: WalletSigningPacketKind.transactionRequest,
      network: network,
      sender: from.address,
      scheme: scheme,
      payload: {'transactions': txs, 'transactionCount': txs.length},
      createdAt: _now(),
    );
    reviewTransactions(packet, expectedNetwork: network);
    return packet;
  }

  List<WalletSigningAction> reviewTransactions(
    WalletSigningPacket packet, {
    WalletToolNetwork? expectedNetwork,
  }) =>
      _offline.reviewTransactions(packet, expectedNetwork: expectedNetwork);

  WalletSigningPacket signTransactions({
    required WalletSigningPacket request,
    required String privateKeyHex,
    required WalletToolNetwork expectedNetwork,
  }) =>
      _offline.signTransactions(
        request: request,
        privateKeyHex: privateKeyHex,
        expectedNetwork: expectedNetwork,
      );

  WalletSigningPacket verifyTransactions(
    WalletSigningPacket result, {
    required WalletToolNetwork expectedNetwork,
  }) =>
      _offline.verifyTransactions(result, expectedNetwork: expectedNetwork);

  Future<WalletSigningPreflight> preflight({
    required WalletSigningPacket result,
    required WalletToolNetwork network,
    bool btcCompetingFamily = false,
    List<WalletSigningPacket> btcSiblingPackets = const [],
  }) async {
    verifyTransactions(result, expectedNetwork: network);
    if (btcCompetingFamily) {
      return _preflightFamily(result, network, btcSiblingPackets);
    }
    await checkNetwork(network);
    final available = (await _source.unspent(
            network, canonicalAddress(network, result.sender)))
        .where((i) => !i.protectedAsset)
        .map((i) => i.outpoint)
        .toSet();
    var ready = true;
    for (final t in result.transactions) {
      final p = _offline.reviewSingle(network, result.sender, t);
      if (p.inputs.any((i) => !available.contains(i.outpoint))) {
        try {
          final raw = await _source.previousRaw(
            network,
            t['transactionHash'] as String,
          );
          if (raw == t['rawSigned']) continue;
        } catch (_) {
          // Unknown is not permission to sign replacement inputs.
        }
        ready = false;
      } else {
        await _source.verifyUnspentInputs(network, p.inputs);
      }
    }
    return WalletSigningPreflight(
      packet: result,
      actions: reviewTransactions(result, expectedNetwork: network),
      canBroadcast: ready,
      warnings: [
        if (network.family == 'btc')
          'Inscription and rune ownership has not been verified. Use only an address known to hold native coins only.',
        if (!ready)
          'One or more UTXOs are already spent or reserved. Do not sign a replacement until its transaction status is known.',
      ],
    );
  }

  WalletToolNetwork evidenceNetwork(WalletToolNetwork network) =>
      _source.evidenceNetwork(network);

  bool usesExternalEvidence(WalletToolNetwork network) =>
      _source.usesExternalEvidence(network);

  Future<void> checkReplacementEvidence(WalletToolNetwork network) async {
    if (WalletUtxoCodec.replacementMode(network) ==
        WalletReplacementMode.unsupported) {
      throw const FormatException('Replacement evidence is unavailable');
    }
    final evidence = _source.evidenceNetwork(network);
    try {
      await _source.checkNetwork(evidence);
      await _source.checkReplacementNetwork(evidence);
    } on WalletUtxoRateLimited {
      rethrow;
    } catch (error) {
      throw WalletReplacementEvidenceUnavailable(error);
    }
  }

  bool _siblingReplaceable(
    WalletToolNetwork network,
    WalletSigningPacket sibling,
  ) =>
      WalletUtxoCodec.replacementMode(
        network,
        unsignedRaw: sibling.transactions.single['unsignedRaw'] as String?,
      ) ==
      WalletReplacementMode.full;

  Future<WalletSigningPreflight> _preflightFamily(
    WalletSigningPacket result,
    WalletToolNetwork selected,
    List<WalletSigningPacket> siblings,
  ) async {
    if (WalletUtxoCodec.replacementMode(selected) ==
            WalletReplacementMode.unsupported ||
        result.transactions.length != 1 ||
        siblings.length > 7) {
      throw const FormatException('Unsupported BTC replacement family');
    }
    final network = _source.evidenceNetwork(selected);
    await _source.checkNetwork(network);
    await _source.checkReplacementNetwork(network);
    final transaction = result.transactions.single;
    final hash = transaction['transactionHash'] as String;
    final raw = transaction['rawSigned'] as String;
    try {
      if (await _source.previousRaw(network, hash) == raw) {
        return WalletSigningPreflight(
          packet: result,
          actions: reviewTransactions(result, expectedNetwork: selected),
          canBroadcast: true,
        );
      }
    } on WalletUtxoRateLimited {
      rethrow;
    } catch (_) {
      // Missing hash is not proof it was never broadcast. Verify inputs.
    }
    final signedSiblings = <String, WalletSigningPacket>{};
    for (final sibling in siblings) {
      if (!sibling.isTransactionResult || sibling.transactions.length != 1) {
        throw const FormatException('Unverified BTC competing transaction');
      }
      verifyTransactions(sibling, expectedNetwork: selected);
      _offline.verifyBtcReplacementInputs(result, sibling);
      final siblingHash =
          sibling.transactions.single['transactionHash'] as String;
      if (siblingHash == hash || signedSiblings.containsKey(siblingHash)) {
        throw const FormatException('Duplicate BTC competing transaction');
      }
      signedSiblings[siblingHash] = sibling;
    }
    for (final entry in signedSiblings.entries) {
      if (_siblingReplaceable(selected, entry.value)) continue;
      final seen = await _source.previousRawOrNull(network, entry.key);
      if (seen == null) continue;
      if (seen != entry.value.transactions.single['rawSigned']) {
        throw const FormatException('BTC competing bytes do not match');
      }
      return WalletSigningPreflight(
        packet: result,
        actions: reviewTransactions(result, expectedNetwork: selected),
        canBroadcast: false,
        warnings: const ['first_seen_original_visible'],
      );
    }
    final available = (await _source.unspent(
            network, canonicalAddress(selected, result.sender)))
        .where((item) => !item.protectedAsset)
        .map((item) => item.outpoint)
        .toSet();
    final inputs =
        _offline.reviewSingle(selected, result.sender, transaction).inputs;
    String? consumingHash;
    var sawUnspent = false;
    for (final input in inputs) {
      await _source.confirmInputBlock(network, input);
      final spend = await _source.btcOutspend(network, input);
      if (!spend.spent) {
        if (!available.contains(input.outpoint)) {
          throw const FormatException('BTC input is unavailable');
        }
        sawUnspent = true;
        continue;
      }
      final sibling = signedSiblings[spend.transactionHash];
      if (sibling == null ||
          (consumingHash != null && consumingHash != spend.transactionHash)) {
        throw const FormatException('BTC input consumption is not verified');
      }
      final confirmed = spend.confirmed ??
          await _spenderConfirmed(network, spend.transactionHash!);
      if (confirmed != false) {
        throw const FormatException('BTC input consumption is not verified');
      }
      final siblingRaw = sibling.transactions.single['rawSigned'] as String;
      if (await _source.previousRaw(network, spend.transactionHash!) !=
          siblingRaw) {
        throw const FormatException('BTC competing bytes do not match');
      }
      final parsed = WalletUtxoCodec.parse(siblingRaw);
      final index = spend.inputIndex ??
          parsed.inputs.indexWhere(
            (i) => i.txId == input.txid && i.txIndex == input.vout,
          );
      if (index < 0 ||
          index >= parsed.inputs.length ||
          parsed.inputs[index].txId != input.txid ||
          parsed.inputs[index].txIndex != input.vout) {
        throw const FormatException('BTC competing input does not match');
      }
      if (!_siblingReplaceable(selected, sibling)) {
        return WalletSigningPreflight(
          packet: result,
          actions: reviewTransactions(result, expectedNetwork: selected),
          canBroadcast: false,
          warnings: const ['first_seen_original_visible'],
        );
      }
      consumingHash = spend.transactionHash;
    }
    if (sawUnspent && consumingHash != null) {
      throw const FormatException('BTC input observations are inconsistent');
    }
    final link = result.payload['btcReplacementOf'];
    final root = link is Map
        ? WalletSigningPacket.fromJson(Map<String, dynamic>.from(link))
            .transactions
            .single
        : transaction;
    final mode = WalletUtxoCodec.replacementMode(
      selected,
      unsignedRaw: root['unsignedRaw'] as String?,
    );
    return WalletSigningPreflight(
      packet: result,
      actions: reviewTransactions(result, expectedNetwork: selected),
      canBroadcast: true,
      warnings: [
        if (_source.usesExternalEvidence(selected)) 'external_replacement_evidence',
        if (selected.family == 'btc')
          'BTC competing transactions may still confirm. Node acceptance is not guaranteed.'
        else if (mode == WalletReplacementMode.conflictOnly &&
            consumingHash == null)
          'first_seen_conflict'
        else
          'replacement_not_guaranteed',
      ],
    );
  }

  Future<bool?> _spenderConfirmed(
    WalletToolNetwork network,
    String hash,
  ) async {
    final status = await _source.status(network, hash);
    if (status.execution == 'unknown') return null;
    return status.execution == 'succeeded';
  }

  Future<String> broadcastTransaction({
    required WalletSigningPacket result,
    required WalletToolNetwork network,
    int index = 0,
    bool btcCompetingFamily = false,
    List<WalletSigningPacket> btcSiblingPackets = const [],
    void Function()? beforeBroadcast,
  }) async {
    verifyTransactions(result, expectedNetwork: network);
    if (index < 0 || index >= result.transactions.length) {
      throw const FormatException('Invalid transaction index');
    }
    final target =
        btcCompetingFamily ? _source.evidenceNetwork(network) : network;
    final t = result.transactions[index];
    final hash = t['transactionHash'] as String;
    try {
      if (await _source.previousRaw(target, hash) == t['rawSigned']) {
        return hash;
      }
    } on WalletUtxoRateLimited {
      rethrow;
    } catch (_) {}
    final check = await preflight(
      result: result,
      network: network,
      btcCompetingFamily: btcCompetingFamily,
      btcSiblingPackets: btcSiblingPackets,
    );
    if (!check.canBroadcast) {
      throw const FormatException(
        'UTXOs are unavailable; check the original transaction status',
      );
    }
    final actual = await _source.broadcast(
      target,
      t['rawSigned'] as String,
      beforeBroadcast: beforeBroadcast,
    );
    if (actual != hash) {
      throw const FormatException(
        'Broadcast node returned a different transaction hash',
      );
    }
    return hash;
  }

  Future<WalletTransactionStatus> transactionStatus({
    required WalletToolNetwork network,
    required String transactionHash,
  }) async {
    WalletUtxoCodec.network(network);
    return _source.status(network, transactionHash);
  }

  Future<Map<int, ({String txid, int confirmations})>>
      btcConfirmedForeignSpends({
    required WalletSigningPacket result,
    required WalletToolNetwork network,
    required Set<int> indices,
  }) async {
    verifyTransactions(result, expectedNetwork: network);
    final evidence = _source.evidenceNetwork(network);
    await _source.checkReplacementNetwork(evidence);
    final spends = <int, ({String txid, int confirmations})>{};
    for (final index in indices) {
      final transaction = result.transactions[index];
      final own = transaction['transactionHash'] as String;
      for (final input
          in _offline.reviewSingle(network, result.sender, transaction).inputs) {
        final spend = await _source.btcOutspend(evidence, input);
        final spender = spend.transactionHash;
        if (!spend.spent ||
            spender == null ||
            spender == own ||
            spend.confirmed == false) {
          continue;
        }
        final proven = await _provenSpend(
          evidence,
          input.txid,
          input.vout,
          spend,
          network,
        );
        if (proven == null) continue;
        spends[index] = proven;
        break;
      }
    }
    return spends;
  }

  Future<({String txid, int confirmations})?> btcFinalSpend({
    required WalletToolNetwork network,
    required String txid,
    required int vout,
  }) async {
    final evidence = _source.evidenceNetwork(network);
    await _source.checkReplacementNetwork(evidence);
    final spend = await _source.btcOutspendAt(evidence, txid, vout);
    if (!spend.spent ||
        spend.transactionHash == null ||
        spend.confirmed == false) {
      return null;
    }
    return _provenSpend(evidence, txid, vout, spend, network);
  }

  Future<({String txid, int confirmations})?> _provenSpend(
    WalletToolNetwork evidence,
    String txid,
    int vout,
    WalletBtcOutspend spend,
    WalletToolNetwork chain,
  ) async {
    final spender = spend.transactionHash!;
    final parsed =
        WalletUtxoCodec.parse(await _source.previousRaw(evidence, spender));
    final at = spend.inputIndex ??
        parsed.inputs.indexWhere((i) => i.txId == txid && i.txIndex == vout);
    if (at < 0 ||
        at >= parsed.inputs.length ||
        parsed.inputs[at].txId != txid ||
        parsed.inputs[at].txIndex != vout) {
      return null;
    }
    final status = await _source.status(evidence, spender);
    final depth = int.tryParse('${status.details['confirmations']}');
    if (status.execution != 'succeeded' ||
        status.finality != 'finalized' ||
        status.details['reorg'] == true ||
        depth == null ||
        depth < WalletUtxoCodec.finalityDepth(chain)) {
      return null;
    }
    return (txid: spender, confirmations: depth);
  }
}
