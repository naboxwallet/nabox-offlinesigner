import 'dart:convert';

import 'package:http/http.dart' as http;

import '../models/finality.dart';
import '../models/signing_network.dart';
import '../models/signing_packet.dart';
import 'nerve_signing_engine.dart';
import 'offline_signing_engine.dart';
import 'utxo_signing_engine.dart';

export 'offline_signing_engine.dart'
    show
        EvmReplacementFee,
        LegacyEvmTransactionReview,
        OfflineSigningEngine,
        reviewTronDappTransfer,
        walletActionNeedsBlindSigning,
        walletSigningTransactionHash,
        walletTronDappSignedTransaction,
        walletTronMessageDigest,
        walletTronMessageSignature,
        walletTronV1MessageScheme;

/// Unified online + offline signing engine for NOSP-1.
///
/// All methods accepting a private key or performing packet review/verification
/// delegate to [OfflineSigningEngine], are synchronous, and never use HTTP.
/// Online methods strictly use the caller's local configured endpoint on
/// [WalletToolNetwork.rpcUrl].
class WalletSigningEngine {
  WalletSigningEngine({
    http.Client? client,
    DateTime Function()? now,
    int? Function(WalletToolNetwork network)? chainConfirmations,
    String? btcEvidenceUrl,
    Set<String> bchRestHosts = const {},
  })  : _client = client ?? http.Client(),
        _now = now ?? DateTime.now,
        _ownsClient = client == null,
        _chainConfirmations = chainConfirmations,
        _btcEvidenceUrl = btcEvidenceUrl,
        _bchRestHosts = bchRestHosts;

  final http.Client _client;
  final bool _ownsClient;
  final DateTime Function() _now;
  final int? Function(WalletToolNetwork network)? _chainConfirmations;
  final String? _btcEvidenceUrl;
  final Set<String> _bchRestHosts;

  late final OfflineSigningEngine _offline = OfflineSigningEngine(now: _now);
  late final WalletUtxoSigningEngine _utxo = WalletUtxoSigningEngine(
    client: _client,
    now: _now,
    btcEvidenceUrl: _btcEvidenceUrl,
    bchRestHosts: _bchRestHosts,
  );
  late final WalletNerveSigningEngine _nerve =
      WalletNerveSigningEngine(client: _client, now: _now);

  void dispose() {
    if (_ownsClient) _client.close();
  }

  // ── Pure-offline delegations ───────────────────────────────────────────────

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

  String canonicalSigningAddress(WalletToolNetwork network, String address) =>
      _offline.canonicalSigningAddress(network, address);

  bool signsMessageScheme(WalletToolNetwork network, String scheme) =>
      _offline.signsMessageScheme(network, scheme);

  List<String> messageSchemes(WalletToolNetwork network) =>
      _offline.messageSchemes(network);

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
    String? publicKey,
  }) =>
      _offline.importMessageSignature(
        network: network,
        sender: sender,
        scheme: scheme,
        text: text,
        signature: signature,
        publicKey: publicKey,
      );

  bool verifyMessage(WalletSigningPacket result) =>
      _offline.verifyMessage(result);

  String? messageSigningDigestForReview(WalletSigningPacket message) =>
      _offline.messageSigningDigestForReview(message);

  List<WalletSigningAction> reviewTransactions(
    WalletSigningPacket packet, {
    WalletToolNetwork? expectedNetwork,
  }) =>
      _offline.reviewTransactions(packet, expectedNetwork: expectedNetwork);

  WalletSigningPacket signTransactions({
    required WalletSigningPacket request,
    required String privateKeyHex,
    required WalletToolNetwork expectedNetwork,
    bool allowUnverifiedCalls = false,
  }) =>
      _offline.signTransactions(
        request: request,
        privateKeyHex: privateKeyHex,
        expectedNetwork: expectedNetwork,
        allowUnverifiedCalls: allowUnverifiedCalls,
      );

  WalletSigningPacket importUnsignedEvmTransaction({
    required WalletToolNetwork network,
    required String sender,
    required String rawUnsigned,
  }) =>
      _offline.importUnsignedEvmTransaction(
        network: network,
        sender: sender,
        rawUnsigned: rawUnsigned,
      );

  WalletSigningPacket importSignedTransaction({
    required WalletToolNetwork network,
    required String rawSigned,
  }) =>
      _offline.importSignedTransaction(network: network, rawSigned: rawSigned);

  LegacyEvmTransactionReview inspectLegacySignedEvm({
    required WalletToolNetwork network,
    required String rawSigned,
  }) =>
      _offline.inspectLegacySignedEvm(network: network, rawSigned: rawSigned);

  WalletSigningPacket verifyTransactions(
    WalletSigningPacket result, {
    required WalletToolNetwork expectedNetwork,
  }) =>
      _offline.verifyTransactions(result, expectedNetwork: expectedNetwork);

  // ── Online coordinator methods ─────────────────────────────────────────────

  WalletToolNetwork replacementEvidenceNetwork(WalletToolNetwork network) =>
      _utxo.evidenceNetwork(network);

  bool usesExternalEvidence(WalletToolNetwork network) =>
      _utxo.usesExternalEvidence(network);

  Future<void> checkReplacementEvidence(WalletToolNetwork network) =>
      _utxo.checkReplacementEvidence(network);

  Future<String> previousTransaction({
    required WalletToolNetwork network,
    required String txid,
  }) =>
      _utxo.previousTransaction(network, txid);

  Future<Map<String, dynamic>> _tronDappTransaction(
    WalletToolNetwork network,
    String sender,
    Map<String, dynamic> a,
    BigInt bandwidthPrice,
    List<dynamic> parameters,
  ) async {
    final dappRaw = a['rawData'], dappHex = a['rawDataHex'];
    if (dappRaw is! Map || dappHex is! String) {
      throw const FormatException('Invalid TRON transaction');
    }
    final raw = Map<String, dynamic>.from(nospTronWire(dappRaw) as Map);
    if (!nospBytesEqual(nospTronRaw(raw), nospBytes(dappHex))) {
      throw const FormatException('TRON bytes and displayed fields differ');
    }
    final now = BigInt.from(_now().millisecondsSinceEpoch);
    if (nospDecimal(raw['expiration']) - now <
        BigInt.from(const Duration(minutes: 10).inMilliseconds)) {
      final timestamp = nospDecimal(raw['timestamp']);
      raw['expiration'] = ((timestamp > now ? timestamp : now) +
              BigInt.from(const Duration(minutes: 15).inMilliseconds))
          .toString();
    }
    var activationFee = BigInt.zero;
    final contract = (raw['contract'] as List).single as Map;
    if (contract['type'] == 'TransferContract') {
      final to = (contract['parameter'] as Map)['value']['to_address'];
      final receiver = await _tron(
        network,
        '/wallet/getaccount',
        {'address': nospTronHex(nospTronAddress(to)), 'visible': false},
      );
      if (receiver['address'] == null) {
        final fee = parameters
            .where((p) =>
                p is Map &&
                p['key'] == 'getCreateNewAccountFeeInSystemContract')
            .firstOrNull;
        if (fee is! Map) {
          throw const FormatException(
            'TRON account activation fee unavailable',
          );
        }
        activationFee = nospDecimal(fee['value']);
      }
    }
    final tx = <String, dynamic>{
      'rawData': raw,
      'rawDataHex': nospHex(nospTronRaw(raw), prefix: false),
      'bandwidthPrice': bandwidthPrice.toString(),
      'accountActivationFee': activationFee.toString(),
    };
    nospTronReview(network, sender, tx, _now(), requireFresh: true);
    return tx;
  }

  Future<int> tokenDecimals({
    required WalletToolNetwork network,
    required String contract,
  }) async {
    await _checkNetwork(network);
    Object? raw;
    if (network.family == 'evm') {
      raw = await _rpc(network, 'eth_call', [
        {'to': nospEvmAddress(contract), 'data': '0x313ce567'},
        'latest',
      ]);
    } else if (network.family == 'tron') {
      final response = await _tron(network, '/wallet/triggerconstantcontract', {
        'owner_address': nospTronHex(contract),
        'contract_address': nospTronHex(contract),
        'function_selector': 'decimals()',
        'visible': false,
      });
      if (response['result'] is! Map ||
          response['result']['result'] != true ||
          response['constant_result'] is! List ||
          (response['constant_result'] as List).length != 1) {
        throw const FormatException('Token decimals unavailable');
      }
      raw = (response['constant_result'] as List).single;
    } else {
      throw const FormatException('Token metadata is unsupported');
    }
    if (raw is! String) {
      throw const FormatException('Token decimals unavailable');
    }
    final bytes = nospBytes(raw);
    if (bytes.length != 32) {
      throw const FormatException('Invalid token decimals response');
    }
    final decimals = nospUint(bytes);
    if (decimals > BigInt.from(36)) {
      throw const FormatException('Unsupported token decimals');
    }
    return decimals.toInt();
  }

  Future<WalletSigningPacket> prepareNativeTransfer({
    required WalletToolNetwork network,
    required String sender,
    required String to,
    required BigInt amount,
    bool nativeOnlyAcknowledged = false,
    String? publicKeyHex,
    Set<String> excludedOutpoints = const {},
  }) =>
      prepareTransactions(
        network: network,
        sender: sender,
        publicKeyHex: publicKeyHex,
        excludedOutpoints: excludedOutpoints,
        actions: [
          {
            'type': 'nativeTransfer',
            'to': to,
            'amount': amount.toString(),
            if (network.isUtxo && nativeOnlyAcknowledged)
              'nativeOnlyAcknowledged': true,
          },
        ],
      );

  Future<WalletSigningPacket> prepareTransactions({
    required WalletToolNetwork network,
    required String sender,
    required List<Map<String, dynamic>> actions,
    String? publicKeyHex,
    Set<String> excludedOutpoints = const {},
    BigInt? evmReplacementNonce,
    EvmReplacementFee? evmReplacementFee,
  }) async {
    if (evmReplacementFee != null && evmReplacementNonce == null) {
      throw const FormatException(
        'Replacement fee requires a replacement nonce',
      );
    }
    if (evmReplacementNonce != null &&
        (network.family != 'evm' ||
            actions.length != 1 ||
            evmReplacementNonce < BigInt.zero)) {
      throw const FormatException('Unsupported replacement transaction');
    }
    if (network.isUtxo) {
      return _utxo.prepareTransactions(
        network: network,
        sender: sender,
        actions: actions,
        publicKeyHex: publicKeyHex,
        excludedOutpoints: excludedOutpoints,
      );
    }
    if (network.isNerve) {
      return _nerve.prepareTransactions(
        network: network,
        sender: sender,
        actions: actions,
      );
    }
    if (actions.isEmpty || actions.length > 20) {
      throw const FormatException('Batch must contain 1–20 transactions');
    }
    nospValidateAccountAddress(network, sender);
    await _checkNetwork(network);
    final txs = <Map<String, dynamic>>[];
    if (network.family == 'evm') {
      final pendingNonce = _quantity(
        await _rpc(network, 'eth_getTransactionCount', [sender, 'pending']),
      );
      var nonce = evmReplacementNonce ?? pendingNonce;
      if (evmReplacementNonce != null) {
        final latestNonce = _quantity(
          await _rpc(network, 'eth_getTransactionCount', [sender, 'latest']),
        );
        if (latestNonce > nonce || pendingNonce < nonce) {
          throw const FormatException('Original nonce is no longer available');
        }
      }
      final gasPrice = evmReplacementFee == null
          ? _quantity(await _rpc(network, 'eth_gasPrice', []))
          : evmReplacementFee.gasPrice;
      if (evmReplacementFee == null &&
          (gasPrice == null || gasPrice <= BigInt.zero)) {
        throw const FormatException('Node returned invalid gas price');
      }
      if (evmReplacementFee != null) {
        final block =
            await _rpc(network, 'eth_getBlockByNumber', ['latest', false]);
        if (block is! Map) {
          throw const FormatException('Current network base fee unavailable');
        }
        final rawBase = block['baseFeePerGas'];
        if (rawBase == null && evmReplacementFee.transactionType == 'type2') {
          throw const FormatException('EIP-1559 base fee unavailable');
        }
        if (rawBase != null && evmReplacementFee.feeCap < _quantity(rawBase)) {
          throw const FormatException('Replacement fee below current base fee');
        }
      }
      for (final a in actions) {
        final fields = nospEvmAction(a, sender: sender);
        final chosenGas =
            evmReplacementFee == null ? _actionGas(a, 'gasLimit') : null;
        final chosenPrice =
            evmReplacementFee == null ? _actionGas(a, 'gasPrice') : null;
        final estimate = {
          'from': sender,
          'to': fields['to'],
          'value': _quantityHex(nospDecimal(fields['value'])),
          'data': fields['data'],
        };
        final gas = chosenGas ??
            _quantity(await _rpc(network, 'eth_estimateGas', [estimate]));
        if (gas <= BigInt.zero) {
          throw const FormatException('Node returned invalid gas estimate');
        }
        txs.add({
          'transactionType': evmReplacementFee?.transactionType ?? 'legacy',
          'chainId': network.evmChainId.toString(),
          'nonce': nonce.toString(),
          'gasLimit': gas.toString(),
          if (evmReplacementFee == null ||
              evmReplacementFee.transactionType == 'legacy')
            'gasPrice': (chosenPrice ?? gasPrice).toString(),
          if (evmReplacementFee?.transactionType == 'type2') ...{
            'maxFeePerGas': evmReplacementFee!.maxFeePerGas.toString(),
            'maxPriorityFeePerGas':
                evmReplacementFee.maxPriorityFeePerGas.toString(),
          },
          ...fields,
        });
        nonce += BigInt.one;
      }
    } else if (network.family == 'tron') {
      final chainParameters =
          await _tron(network, '/wallet/getchainparameters', {});
      final parameters = chainParameters['chainParameter'];
      if (parameters is! List) {
        throw const FormatException('TRON network fees unavailable');
      }
      final bandwidthFee = parameters
          .where((p) => p is Map && p['key'] == 'getTransactionFee')
          .firstOrNull;
      if (bandwidthFee is! Map ||
          nospDecimal(bandwidthFee['value']) <= BigInt.zero) {
        throw const FormatException('TRON bandwidth fee unavailable');
      }
      final bandwidthPrice = nospDecimal(bandwidthFee['value']);
      final permission = await _tron(
        network,
        '/wallet/getaccount',
        {'address': nospTronHex(sender), 'visible': false},
      );
      _requireTronOwner(permission, sender);
      for (final a in actions) {
        final type = a['type'];
        if (type == 'tronDappTransaction') {
          txs.add(await _tronDappTransaction(
            network,
            sender,
            a,
            bandwidthPrice,
            parameters,
          ));
          continue;
        }
        Map<String, dynamic> body;
        var activationFee = BigInt.zero;
        if (type == 'nativeTransfer') {
          final amount = nospDecimal(a['amount']);
          if (amount <= BigInt.zero ||
              amount > BigInt.from(0x7fffffffffffffff)) {
            throw const FormatException('Invalid TRX amount');
          }
          final receiver = await _tron(
            network,
            '/wallet/getaccount',
            {'address': nospTronHex(a['to'] as String), 'visible': false},
          );
          if (receiver['address'] == null) {
            final fee = parameters
                .where((p) =>
                    p is Map &&
                    p['key'] == 'getCreateNewAccountFeeInSystemContract')
                .firstOrNull;
            if (fee is! Map) {
              throw const FormatException(
                'TRON account activation fee unavailable',
              );
            }
            activationFee = nospDecimal(fee['value']);
          }
          body = await _tron(network, '/wallet/createtransaction', {
            'owner_address': nospTronHex(sender),
            'to_address': nospTronHex(a['to'] as String),
            'amount': amount.toInt(),
            'visible': false,
          });
        } else {
          final fields = nospEvmAction({
            ...a,
            if (a['to'] != null) 'to': nospTronEvm(a['to'] as String),
            if (a['spender'] != null)
              'spender': nospTronEvm(a['spender'] as String),
            if (a['contract'] != null)
              'contract': nospTronEvm(a['contract'] as String),
          });
          final contract = a['contract'] as String;
          final data = (fields['data'] as String).substring(2);
          final fee = await _tronFee(network, sender, contract, data);
          body = await _tron(network, '/wallet/triggersmartcontract', {
            'owner_address': nospTronHex(sender),
            'contract_address': nospTronHex(contract),
            'data': data,
            'fee_limit': fee.toInt(),
            'call_value': 0,
            'visible': false,
          });
        }
        if (body['result'] is Map &&
            (body['result'] as Map)['result'] != true) {
          throw const FormatException('TRON transaction construction failed');
        }
        final t = body['transaction'] ?? body;
        if (t is! Map ||
            t['raw_data'] is! Map ||
            t['raw_data_hex'] is! String) {
          throw const FormatException('Invalid TRON transaction response');
        }
        final raw = Map<String, dynamic>.from(t['raw_data'] as Map);
        final tx = {
          'rawData': nospTronWire(raw),
          'rawDataHex': (t['raw_data_hex'] as String).toLowerCase(),
          'bandwidthPrice': bandwidthPrice.toString(),
          'accountActivationFee': activationFee.toString(),
        };
        final reviewed =
            nospTronReview(network, sender, tx, _now(), requireFresh: true);
        if (type == 'nativeTransfer') {
          if (reviewed.type != type ||
              reviewed.to != nospTronAddress(a['to']) ||
              reviewed.amount != nospDecimal(a['amount']).toString()) {
            throw const FormatException(
              'TRON node changed requested transaction',
            );
          }
        } else {
          final expectedFields = nospEvmAction({
            ...a,
            if (a['to'] != null) 'to': nospTronEvm(a['to'] as String),
            if (a['spender'] != null)
              'spender': nospTronEvm(a['spender'] as String),
            if (a['contract'] != null)
              'contract': nospTronEvm(a['contract'] as String),
          });
          final v = (raw['contract'] as List).single['parameter']['value'];
          if (v['contract_address'] != nospTronHex(a['contract'] as String) ||
              '0x${v['data']}' != expectedFields['data']) {
            throw const FormatException(
              'TRON node changed requested contract call',
            );
          }
        }
        final preparedRaw = Map<String, dynamic>.from(tx['rawData'] as Map);
        final timestamp = nospDecimal(preparedRaw['timestamp']);
        preparedRaw['expiration'] = (timestamp +
                BigInt.from(const Duration(minutes: 15).inMilliseconds))
            .toString();
        tx['rawData'] = preparedRaw;
        tx['rawDataHex'] = nospHex(nospTronRaw(preparedRaw), prefix: false);
        nospTronReview(network, sender, tx, _now(), requireFresh: true);
        if (txs.any((previous) => previous['rawDataHex'] == tx['rawDataHex'])) {
          throw const FormatException(
            'TRON batch contains duplicate transactions',
          );
        }
        txs.add(tx);
      }
    } else {
      throw const FormatException(
        'Transactions are not supported on this network',
      );
    }
    final packet = WalletSigningPacket.create(
      kind: WalletSigningPacketKind.transactionRequest,
      network: network,
      sender: sender,
      scheme:
          network.family == 'evm' ? 'evm-transaction' : 'tron-transaction',
      payload: {'transactions': txs, 'transactionCount': txs.length},
      createdAt: _now(),
    );
    reviewTransactions(packet, expectedNetwork: network);
    return packet;
  }

  Future<String> broadcastLegacySignedEvm({
    required LegacyEvmTransactionReview review,
    required WalletToolNetwork network,
    required Future<void> Function() beforeBroadcast,
    required void Function() assertActive,
  }) async {
    final verified =
        inspectLegacySignedEvm(network: network, rawSigned: review.rawSigned);
    if (verified.transactionHash != review.transactionHash ||
        !network.sameNetwork(review.network)) {
      throw const FormatException('Saved transaction review mismatch');
    }
    await _checkNetwork(network);
    assertActive();
    final status = await transactionStatus(
      network: network,
      transactionHash: review.transactionHash,
    );
    assertActive();
    if (status.execution != 'unknown') {
      await beforeBroadcast();
      assertActive();
      return review.transactionHash;
    }
    final nonce =
        await readSenderNonce(network: network, sender: review.sender);
    assertActive();
    if (nonce != review.nonce) {
      throw StateError('Saved transaction nonce changed');
    }
    final balance = _quantity(
      await _rpc(network, 'eth_getBalance', [review.sender, 'pending']),
    );
    assertActive();
    if (balance < review.value + review.maximumFee) {
      throw StateError('Insufficient balance for saved transaction');
    }
    await beforeBroadcast();
    assertActive();
    final returned =
        await _rpc(network, 'eth_sendRawTransaction', [review.rawSigned]);
    if (returned is! String ||
        returned.toLowerCase() != review.transactionHash) {
      throw const FormatException(
        'Broadcast returned a different transaction hash',
      );
    }
    return review.transactionHash;
  }

  Future<BigInt> readSenderNonce({
    required WalletToolNetwork network,
    required String sender,
    bool finalized = false,
  }) async {
    if (network.family != 'evm') {
      throw const FormatException('This network does not use an EVM nonce');
    }
    nospValidateAccountAddress(network, sender);
    await _checkNetwork(network);
    if (!finalized) {
      return _quantity(
        await _rpc(network, 'eth_getTransactionCount', [sender, 'pending']),
      );
    }
    final answer = await _rpcResponse(
      network,
      'eth_getTransactionCount',
      [sender, 'finalized'],
    );
    if (answer['error'] != null) {
      throw _rejectsBlockTag(answer['error'])
          ? WalletFinalityUnsupported(
              'RPC eth_getTransactionCount has no finalized tag',
            )
          : StateError('RPC eth_getTransactionCount failed');
    }
    if (!answer.containsKey('result')) {
      throw StateError('RPC eth_getTransactionCount failed');
    }
    return _quantity(answer['result']);
  }

  Future<BigInt> suggestedEvmReplacementGasPrice(
    WalletToolNetwork network,
  ) async {
    if (network.family != 'evm') {
      throw const FormatException('EVM network required');
    }
    await _checkNetwork(network);
    final price = _quantity(await _rpc(network, 'eth_gasPrice', []));
    if (price <= BigInt.zero || price >= (BigInt.one << 256)) {
      throw const FormatException('Node returned invalid gas price');
    }
    return price;
  }

  Future<BigInt> readLatestEvmNonce(
    WalletToolNetwork network,
    String sender,
  ) async {
    if (network.family != 'evm') {
      throw const FormatException('EVM network required');
    }
    nospValidateAccountAddress(network, sender);
    await _checkNetwork(network);
    return _quantity(
      await _rpc(network, 'eth_getTransactionCount', [sender, 'latest']),
    );
  }

  static const int fallbackFinalityDepth = 64;

  int finalityDepth(WalletToolNetwork network) {
    final configured = _chainConfirmations?.call(network);
    return configured == null || configured < fallbackFinalityDepth
        ? fallbackFinalityDepth
        : configured;
  }

  Future<WalletFinalizedNonce> readFinalizedNonce({
    required WalletToolNetwork network,
    required String sender,
  }) async {
    try {
      return (
        nonce: await readSenderNonce(
          network: network,
          sender: sender,
          finalized: true,
        ),
        basis: const WalletFinalityBasis.tag(),
      );
    } on WalletFinalityUnsupported {
      final reference = await _depthReference(network);
      final nonce = _quantity(await _rpc(network, 'eth_getTransactionCount', [
        sender,
        '0x${reference.block.toRadixString(16)}',
      ]));
      return (nonce: nonce, basis: reference.basis);
    }
  }

  Future<({BigInt block, WalletFinalityBasis basis})> _finalReference(
    WalletToolNetwork network,
  ) async {
    final answer = await _rpcResponse(
      network,
      'eth_getBlockByNumber',
      ['finalized', false],
    );
    final error = answer['error'];
    if (error == null && answer.containsKey('result')) {
      final result = answer['result'];
      if (result is Map) {
        return (
          block: _quantity(result['number']),
          basis: const WalletFinalityBasis.tag(),
        );
      }
      if (result != null) throw StateError('RPC eth_getBlockByNumber failed');
    } else if (!_rejectsBlockTag(error)) {
      throw StateError('RPC eth_getBlockByNumber failed');
    }
    return _depthReference(network);
  }

  Future<({BigInt block, WalletFinalityBasis basis})> _depthReference(
    WalletToolNetwork network,
  ) async {
    final head = await _rpc(network, 'eth_getBlockByNumber', ['latest', false]);
    if (head is! Map) throw StateError('RPC eth_getBlockByNumber failed');
    final depth = finalityDepth(network);
    final block = _quantity(head['number']) - BigInt.from(depth);
    if (block < BigInt.zero) throw StateError('Chain is shallower than depth');
    return (
      block: block,
      basis: WalletFinalityBasis.depth(block: block, depth: depth),
    );
  }

  Future<WalletSigningPreflight> preflight({
    required WalletSigningPacket result,
    required WalletToolNetwork network,
    List<String> replacementSiblingHashes = const [],
    bool btcCompetingFamily = false,
    List<WalletSigningPacket> btcSiblingPackets = const [],
  }) async {
    if (network.isUtxo || result.network.isUtxo) {
      return _utxo.preflight(
        result: result,
        network: network,
        btcCompetingFamily: btcCompetingFamily,
        btcSiblingPackets: btcSiblingPackets,
      );
    }
    if (network.isNerve || result.network.isNerve) {
      return _nerve.preflight(result: result, network: network);
    }
    verifyTransactions(result, expectedNetwork: network);
    await _checkNetwork(network);
    final actions = reviewTransactions(result, expectedNetwork: network);
    final remaining = <int>[];
    for (var start = 0; start < result.transactions.length; start += 4) {
      final end = (start + 4).clamp(0, result.transactions.length);
      final statuses = await Future.wait([
        for (var i = start; i < end; i++)
          transactionStatus(
            network: network,
            transactionHash:
                walletSigningTransactionHash(result.transactions[i]),
          ),
      ]);
      for (var j = 0; j < statuses.length; j++) {
        if (statuses[j].execution == 'unknown' ||
            statuses[j].details['reorg'] == true) {
          remaining.add(start + j);
        }
      }
    }
    if (remaining.isEmpty) {
      return WalletSigningPreflight(
        packet: result,
        actions: actions,
        canBroadcast: true,
      );
    }
    final warnings = await _chainStateWarnings(
      result,
      network,
      actions,
      remaining,
      replacementSiblingHashes,
    );
    return WalletSigningPreflight(
      packet: result,
      actions: actions,
      canBroadcast: warnings.isEmpty,
      warnings: List.unmodifiable(warnings.toSet()),
    );
  }

  Future<List<String>> checkRequest({
    required WalletSigningPacket request,
    required WalletToolNetwork network,
    List<String> replacementSiblingHashes = const [],
  }) async {
    if (!request.isTransactionRequest) {
      throw const FormatException('Expected transaction request');
    }
    if (network.isUtxo || request.network.isUtxo) return const [];
    if (network.isNerve || request.network.isNerve) {
      return _nerve.checkRequest(request: request, network: network);
    }
    await _checkNetwork(network);
    final actions = reviewTransactions(request, expectedNetwork: network);
    final warnings = await _chainStateWarnings(
      request,
      network,
      actions,
      [for (var i = 0; i < request.transactions.length; i++) i],
      replacementSiblingHashes,
    );
    return List.unmodifiable(warnings.toSet());
  }

  Future<List<String>> _chainStateWarnings(
    WalletSigningPacket result,
    WalletToolNetwork network,
    List<WalletSigningAction> actions,
    List<int> remaining,
    List<String> replacementSiblingHashes,
  ) async {
    final warnings = <String>[];
    if (network.family == 'evm') {
      final nonce = _quantity(await _rpc(
        network,
        'eth_getTransactionCount',
        [result.sender, 'pending'],
      ));
      final first = nospDecimal(result.transactions[remaining.first]['nonce']);
      if (nonce != first) {
        var verifiedSiblingPending = false;
        if (nonce > first &&
            result.transactions.length == 1 &&
            replacementSiblingHashes.isNotEmpty) {
          final latest = _quantity(await _rpc(
            network,
            'eth_getTransactionCount',
            [result.sender, 'latest'],
          ));
          if (latest == first) {
            for (final hash in replacementSiblingHashes) {
              if (!RegExp(r'^0x[0-9a-fA-F]{64}$').hasMatch(hash)) {
                throw const FormatException('Invalid replacement hash');
              }
              final sibling =
                  await _rpc(network, 'eth_getTransactionByHash', [hash]);
              if (sibling is Map &&
                  sibling['hash']?.toString().toLowerCase() ==
                      hash.toLowerCase() &&
                  sibling['from']?.toString().toLowerCase() ==
                      result.sender.toLowerCase() &&
                  sibling['nonce'] != null &&
                  _quantity(sibling['nonce']) == first &&
                  sibling['blockNumber'] == null &&
                  sibling['blockHash'] == null) {
                verifiedSiblingPending = true;
                break;
              }
            }
          }
        }
        if (!verifiedSiblingPending) {
          warnings.add(
            nonce > first ? 'submission_unknown_nonce_advanced' : 'nonce_changed',
          );
        }
      }
      final balance = _quantity(
        await _rpc(network, 'eth_getBalance', [result.sender, 'pending']),
      );
      final block =
          await _rpc(network, 'eth_getBlockByNumber', ['latest', false]);
      final base = block is Map && block['baseFeePerGas'] != null
          ? _quantity(block['baseFeePerGas'])
          : null;
      var total = BigInt.zero;
      for (final index in remaining) {
        final tx = result.transactions[index];
        try {
          final simulated = await _rpc(network, 'eth_call', [
            {
              'from': result.sender,
              'to': tx['to'],
              'value': _quantityHex(nospDecimal(tx['value'])),
              'data': tx['data'],
              'gas': _quantityHex(nospDecimal(tx['gasLimit'])),
            },
            'pending',
          ]);
          if (const {'approvalCall', 'erc20Transfer', 'safeExecute'}
                  .contains(actions[index].type) &&
              _returnedFalse(simulated)) {
            warnings.add('simulation_returned_false');
          }
        } catch (_) {
          warnings.add('simulation_failed');
        }
        total += nospDecimal(tx['value']) +
            BigInt.parse(actions[index].maximumFee);
        if (base != null &&
            nospDecimal(tx[tx['transactionType'] == 'type2'
                    ? 'maxFeePerGas'
                    : 'gasPrice']) <
                base) {
          warnings.add('fee_below_base');
        }
      }
      if (balance < total) warnings.add('insufficient_balance');
    } else {
      final account = await _tron(
        network,
        '/wallet/getaccount',
        {'address': nospTronHex(result.sender), 'visible': false},
      );
      _requireTronOwner(account, result.sender);
      final params = await _tron(network, '/wallet/getchainparameters', {});
      final list = params['chainParameter'];
      if (list is! List) {
        throw const FormatException('TRON network fees unavailable');
      }
      final bandwidth = list
          .where((p) => p is Map && p['key'] == 'getTransactionFee')
          .firstOrNull;
      if (bandwidth is! Map) {
        throw const FormatException('TRON bandwidth fee unavailable');
      }
      final latest = await _tron(network, '/wallet/getnowblock', {});
      final height =
          nospDecimal((latest['block_header'] as Map)['raw_data']['number']);
      var amount = BigInt.zero;
      for (final index in remaining) {
        final tx = result.transactions[index];
        final action = actions[index];
        final raw = tx['rawData'] as Map;
        if (nospDecimal(raw['expiration']) <=
            BigInt.from(_now().millisecondsSinceEpoch)) {
          warnings.add('transaction_expired');
        }
        if (nospDecimal(bandwidth['value']) >
            nospDecimal(tx['bandwidthPrice'])) {
          warnings.add('bandwidth_fee_changed');
        }
        amount += BigInt.parse(action.maximumFee);
        if (action.type == 'nativeTransfer') {
          amount += BigInt.parse(action.amount);
          final receiver = await _tron(
            network,
            '/wallet/getaccount',
            {'address': nospTronHex(action.to), 'visible': false},
          );
          if (receiver['address'] == null) {
            final activation = list
                .where((p) =>
                    p is Map &&
                    p['key'] == 'getCreateNewAccountFeeInSystemContract')
                .firstOrNull;
            if (activation is! Map) {
              throw const FormatException('TRON activation fee unavailable');
            }
            if (nospDecimal(activation['value']) >
                nospDecimal(tx['accountActivationFee'])) {
              warnings.add('activation_fee_changed');
            }
          }
        } else {
          final contract =
              (raw['contract'] as List).single['parameter']['value'];
          final callValue = nospDecimal(contract['call_value'] ?? 0);
          amount += callValue;
          final simulation =
              await _tron(network, '/wallet/triggerconstantcontract', {
            'owner_address': nospTronHex(result.sender),
            'contract_address': contract['contract_address'],
            'data': contract['data'],
            if (callValue != BigInt.zero) 'call_value': callValue.toInt(),
            'visible': false,
          });
          if (simulation['result'] is! Map ||
              simulation['result']['result'] != true) {
            warnings.add('simulation_failed');
          }
          final outputs = simulation['constant_result'];
          if (const {'approvalCall', 'erc20Transfer'}.contains(action.type) &&
              outputs is List &&
              outputs.length == 1 &&
              _returnedFalse(outputs.single)) {
            warnings.add('simulation_returned_false');
          }
        }
        final refLow = BigInt.parse(raw['ref_block_bytes'] as String, radix: 16);
        var candidate = (height & ~BigInt.from(65535)) | refLow;
        if (candidate > height) candidate -= BigInt.from(65536);
        if (candidate < BigInt.zero ||
            height - candidate > BigInt.from(65535)) {
          warnings.add('reference_block_expired');
          continue;
        }
        final block = await _tron(
          network,
          '/wallet/getblockbynum',
          {'num': candidate.toInt()},
        );
        final id = block['blockID'];
        if (id is! String ||
            id.length != 64 ||
            id.substring(16, 32).toLowerCase() !=
                (raw['ref_block_hash'] as String).toLowerCase()) {
          warnings.add('reference_block_mismatch');
        }
      }
      if (nospDecimal(account['balance'] ?? 0) < amount) {
        warnings.add('insufficient_balance');
      }
    }
    return warnings;
  }

  Future<String> broadcastTransaction({
    required WalletSigningPacket result,
    required WalletToolNetwork network,
    int index = 0,
    List<String> replacementSiblingHashes = const [],
    bool btcCompetingFamily = false,
    List<WalletSigningPacket> btcSiblingPackets = const [],
    void Function()? beforeBroadcast,
  }) async {
    if (network.isUtxo || result.network.isUtxo) {
      return _utxo.broadcastTransaction(
        result: result,
        network: network,
        index: index,
        btcCompetingFamily: btcCompetingFamily,
        btcSiblingPackets: btcSiblingPackets,
        beforeBroadcast: beforeBroadcast,
      );
    }
    if (network.isNerve || result.network.isNerve) {
      return _nerve.broadcastTransaction(
        result: result,
        network: network,
        index: index,
        beforeBroadcast: beforeBroadcast,
      );
    }
    verifyTransactions(result, expectedNetwork: network);
    if (index < 0 || index >= result.transactions.length) {
      throw RangeError.index(index, result.transactions);
    }
    await _checkNetwork(network);
    final t = result.transactions[index];
    final expected = t['transactionHash'] as String;
    final existing =
        await transactionStatus(network: network, transactionHash: expected);
    if (existing.execution != 'unknown' && existing.details['reorg'] != true) {
      return expected;
    }
    final one = WalletSigningPacket.create(
      kind: WalletSigningPacketKind.transactionResult,
      network: result.network,
      sender: result.sender,
      scheme: result.scheme,
      payload: {
        ...result.payload,
        'transactions': [t],
        'transactionCount': 1,
      },
      requestId: result.requestId,
      createdAt: result.createdAt,
    );
    final ready = await preflight(
      result: one,
      network: network,
      replacementSiblingHashes: replacementSiblingHashes,
    );
    if (!ready.canBroadcast) throw StateError(ready.warnings.join(', '));
    beforeBroadcast?.call();
    if (network.family == 'evm') {
      final returned =
          await _rpc(network, 'eth_sendRawTransaction', [t['rawSigned']]);
      if (returned is! String ||
          returned.toLowerCase() != expected.toLowerCase()) {
        throw const FormatException(
          'Broadcast returned a different transaction hash',
        );
      }
    } else {
      final response = await _tron(network, '/wallet/broadcasttransaction', {
        'raw_data': nospTronNative(t['rawData']),
        'raw_data_hex': t['rawDataHex'],
        'txID': expected,
        'signature': t['signature'],
        'visible': false,
      });
      if (response['result'] != true) {
        throw StateError(
          'TRON broadcast rejected: ${response['code'] ?? 'unknown'}',
        );
      }
      final id = response['txid'] ?? response['txID'];
      if (id != null && id != expected) {
        throw const FormatException('Broadcast transaction hash mismatch');
      }
    }
    return expected;
  }

  Future<WalletTransactionStatus> transactionStatus({
    required WalletToolNetwork network,
    required String transactionHash,
  }) async {
    if (network.isUtxo) {
      return _utxo.transactionStatus(
        network: network,
        transactionHash: transactionHash,
      );
    }
    if (network.isNerve) {
      return _nerve.transactionStatus(
        network: network,
        transactionHash: transactionHash,
      );
    }
    await _checkNetwork(network);
    if (network.family == 'evm') {
      if (!RegExp(r'^0x[0-9a-fA-F]{64}$').hasMatch(transactionHash)) {
        throw const FormatException('Invalid transaction hash');
      }
      final receipt =
          await _rpc(network, 'eth_getTransactionReceipt', [transactionHash]);
      if (receipt == null) {
        final tx =
            await _rpc(network, 'eth_getTransactionByHash', [transactionHash]);
        if (tx != null &&
            (tx is! Map ||
                tx['hash']?.toString().toLowerCase() !=
                    transactionHash.toLowerCase())) {
          throw const FormatException('Pending transaction identity mismatch');
        }
        return WalletTransactionStatus(
          transactionHash: transactionHash,
          execution: tx == null ? 'unknown' : 'pending',
          finality: 'pending',
        );
      }
      if (receipt is! Map ||
          receipt['transactionHash']?.toString().toLowerCase() !=
              transactionHash.toLowerCase() ||
          receipt['blockNumber'] == null ||
          receipt['blockHash'] == null) {
        throw const FormatException('Invalid transaction receipt');
      }
      final block = await _rpc(
        network,
        'eth_getBlockByNumber',
        [receipt['blockNumber'], false],
      );
      if (block is! Map || block['hash'] != receipt['blockHash']) {
        return WalletTransactionStatus(
          transactionHash: transactionHash,
          execution: 'pending',
          finality: 'pending',
          details: {'reorg': true},
        );
      }
      final status = _quantity(receipt['status']);
      if (status != BigInt.zero && status != BigInt.one) {
        throw const FormatException('Invalid receipt status');
      }
      var finality = 'confirmed';
      var finalityDetails = const <String, dynamic>{};
      try {
        final reference = await _finalReference(network);
        if (reference.block >= _quantity(receipt['blockNumber'])) {
          finality = 'finalized';
          finalityDetails = reference.basis.statusDetails;
        }
      } catch (_) {}
      return WalletTransactionStatus(
        transactionHash: transactionHash,
        execution: status == BigInt.one ? 'succeeded' : 'failed',
        finality: finality,
        blockNumber: _quantity(receipt['blockNumber']).toString(),
        feePaid: receipt['effectiveGasPrice'] == null
            ? null
            : (_quantity(receipt['gasUsed']) *
                    _quantity(receipt['effectiveGasPrice']))
                .toString(),
        details: {'blockHash': receipt['blockHash'], ...finalityDetails},
      );
    }
    if (!RegExp(r'^[0-9a-fA-F]{64}$').hasMatch(transactionHash)) {
      throw const FormatException('Invalid transaction hash');
    }
    final info = await _tron(
      network,
      '/wallet/gettransactioninfobyid',
      {'value': transactionHash},
    );
    if (info.isEmpty) {
      final tx = await _tron(
        network,
        '/wallet/gettransactionbyid',
        {'value': transactionHash},
      );
      if (tx.isNotEmpty && tx['txID'] != transactionHash) {
        throw const FormatException(
          'Pending TRON transaction identity mismatch',
        );
      }
      return WalletTransactionStatus(
        transactionHash: transactionHash,
        execution: tx.isEmpty ? 'unknown' : 'pending',
        finality: 'pending',
      );
    }
    if (info['id'] != transactionHash || info['blockNumber'] == null) {
      throw const FormatException('Invalid TRON transaction receipt');
    }
    final receiptBlock = await _tron(
      network,
      '/wallet/getblockbynum',
      {'num': nospDecimal(info['blockNumber']).toInt()},
    );
    if (receiptBlock['blockID'] is! String ||
        !RegExp(r'^[0-9a-fA-F]{64}$')
            .hasMatch(receiptBlock['blockID'] as String)) {
      throw const FormatException('Invalid TRON receipt block identity');
    }
    final transactions = receiptBlock['transactions'];
    if (transactions is! List ||
        !transactions.any((t) => t is Map && t['txID'] == transactionHash)) {
      return WalletTransactionStatus(
        transactionHash: transactionHash,
        execution: 'pending',
        finality: 'pending',
        details: {'reorg': true},
      );
    }
    final receipt = info['receipt'] as Map?;
    final execution = info['result'] == 'FAILED' ||
            (receipt?['result'] != null && receipt?['result'] != 'SUCCESS')
        ? 'failed'
        : 'succeeded';
    var finalized = false;
    try {
      final solid = await _tron(
        network,
        '/walletsolidity/gettransactioninfobyid',
        {'value': transactionHash},
      );
      if (solid['id'] == transactionHash &&
          nospDecimal(solid['blockNumber']) ==
              nospDecimal(info['blockNumber'])) {
        final solidBlock = await _tron(
          network,
          '/walletsolidity/getblockbynum',
          {'num': nospDecimal(info['blockNumber']).toInt()},
        );
        finalized = solidBlock['blockID'] != null &&
            solidBlock['blockID'] == receiptBlock['blockID'];
      }
    } catch (_) {}
    return WalletTransactionStatus(
      transactionHash: transactionHash,
      execution: execution,
      finality: finalized ? 'finalized' : 'confirmed',
      blockNumber: nospDecimal(info['blockNumber']).toString(),
      feePaid: info['fee'] == null ? '0' : nospDecimal(info['fee']).toString(),
      details: {
        'receipt': receipt ?? const {},
        'blockHash': receiptBlock['blockID'],
      },
    );
  }

  Future<DateTime> latestChainTime(WalletToolNetwork network) async {
    if (network.family != 'tron') {
      throw const FormatException('Chain time is only read for TRON');
    }
    await _checkNetwork(network);
    final latest = await _tron(network, '/wallet/getnowblock', {});
    final header = latest['block_header'];
    final raw = header is Map ? header['raw_data'] : null;
    final millis = raw is Map ? BigInt.tryParse('${raw['timestamp']}') : null;
    final ceiling = BigInt.from(
      _now().add(const Duration(minutes: 5)).millisecondsSinceEpoch,
    );
    if (millis == null || millis <= BigInt.zero || millis > ceiling) {
      throw const FormatException('TRON latest block time is unavailable');
    }
    return DateTime.fromMillisecondsSinceEpoch(millis.toInt(), isUtc: true);
  }

  Future<Map<int, ({String txid, int confirmations})>>
      btcConfirmedForeignSpends({
    required WalletSigningPacket result,
    required WalletToolNetwork network,
    required Set<int> indices,
  }) =>
          _utxo.btcConfirmedForeignSpends(
            result: result,
            network: network,
            indices: indices,
          );

  Future<({String txid, int confirmations})?> btcFinalSpend({
    required WalletToolNetwork network,
    required String txid,
    required int vout,
  }) =>
      _utxo.btcFinalSpend(network: network, txid: txid, vout: vout);

  Future<void> _checkNetwork(WalletToolNetwork n) async {
    if (n.isUtxo) return _utxo.checkNetwork(n);
    if (n.isNerve) return _nerve.checkNetwork(n);
    if (n.family == 'evm') {
      if (_quantity(await _rpc(n, 'eth_chainId', [])) != n.evmChainId) {
        throw const FormatException('Selected RPC network does not match');
      }
    } else if (n.family == 'tron') {
      final genesis = await _tron(n, '/wallet/getblockbynum', {'num': 0});
      if (n.networkId != 'tron:${genesis['blockID']}') {
        throw const FormatException(
          'Selected TRON node genesis does not match',
        );
      }
    } else {
      throw const FormatException('Unsupported transaction network');
    }
  }

  Uri _endpoint(WalletToolNetwork n, [String? path]) {
    final raw = n.rpcUrl;
    if (raw == null || raw.isEmpty) {
      throw StateError('Selected network has no local RPC');
    }
    final u = Uri.tryParse(raw);
    if (u == null ||
        !const ['https', 'http'].contains(u.scheme) ||
        u.host.isEmpty ||
        u.userInfo.isNotEmpty) {
      throw const FormatException('Invalid local RPC URL');
    }
    return path == null
        ? u
        : Uri.parse('${raw.replaceFirst(RegExp(r'/+$'), '')}$path');
  }

  Future<Map<String, dynamic>> _rpcResponse(
    WalletToolNetwork n,
    String method,
    List<Object?> params,
  ) async {
    final r = await _client
        .post(
          _endpoint(n),
          headers: {'Content-Type': 'application/json'},
          body: jsonEncode({
            'jsonrpc': '2.0',
            'id': 1,
            'method': method,
            'params': params,
          }),
        )
        .timeout(const Duration(seconds: 20));
    return _response(r);
  }

  Future<Object?> _rpc(
    WalletToolNetwork n,
    String method,
    List<Object?> params,
  ) async {
    final m = await _rpcResponse(n, method, params);
    if (m['error'] != null || !m.containsKey('result')) {
      throw StateError('RPC $method failed');
    }
    return m['result'];
  }

  Future<Map<String, dynamic>> _tron(
    WalletToolNetwork n,
    String path,
    Map<String, dynamic> body,
  ) async =>
      _response(await _client
          .post(
            _endpoint(n, path),
            headers: {'Content-Type': 'application/json'},
            body: jsonEncode(body),
          )
          .timeout(const Duration(seconds: 20)));

  Map<String, dynamic> _response(http.Response response) {
    if (response.statusCode != 200 ||
        response.bodyBytes.length > 2 * 1024 * 1024) {
      throw StateError('RPC response unavailable');
    }
    final m = jsonDecode(response.body);
    if (m is! Map<String, dynamic> || m['Error'] != null) {
      throw const FormatException('Invalid RPC response');
    }
    return m;
  }

  Future<BigInt> _tronFee(
    WalletToolNetwork n,
    String sender,
    String contract,
    String data,
  ) async {
    final energy = await _tron(n, '/wallet/estimateenergy', {
      'owner_address': nospTronHex(sender),
      'contract_address': nospTronHex(contract),
      'data': data,
      'visible': false,
    });
    if (energy['result'] is! Map || energy['result']['result'] != true) {
      throw const FormatException('TRON energy estimate unavailable');
    }
    final units = nospDecimal(energy['energy_required']);
    final params = await _tron(networkOr(n), '/wallet/getchainparameters', {});
    final list = params['chainParameter'];
    if (list is! List) {
      throw const FormatException('TRON fee parameters unavailable');
    }
    final price =
        list.where((e) => e is Map && e['key'] == 'getEnergyFee').firstOrNull;
    if (price is! Map) {
      throw const FormatException('TRON energy fee unavailable');
    }
    final fee = units * nospDecimal(price['value']) * BigInt.from(2);
    if (fee <= BigInt.zero || fee > BigInt.from(15000000000)) {
      throw const FormatException('TRON fee limit exceeds network maximum');
    }
    return fee;
  }

  WalletToolNetwork networkOr(WalletToolNetwork n) => n;

  static void _requireTronOwner(Map<String, dynamic> account, String sender) {
    if (account['address'] == null) {
      throw const FormatException('TRON source account is unavailable');
    }
    if (nospTronAddress(account['address']) != nospTronAddress(sender)) {
      throw const FormatException('RPC returned a different TRON account');
    }
    final permission = account['owner_permission'];
    if (permission == null) return;
    if (permission is! Map ||
        nospDecimal(permission['id'] ?? 0) != BigInt.zero ||
        (permission['type'] != null &&
            permission['type'] != 'Owner' &&
            permission['type'] != 0) ||
        nospDecimal(permission['threshold']) != BigInt.one ||
        permission['keys'] is! List ||
        (permission['keys'] as List).length != 1) {
      throw const FormatException('TRON multisignature owner is not supported');
    }
    final key = (permission['keys'] as List).single;
    if (key is! Map ||
        nospDecimal(key['weight']) < BigInt.one ||
        nospTronAddress(key['address']) != nospTronAddress(sender)) {
      throw const FormatException('Current TRON owner key is different');
    }
  }

  static BigInt? _actionGas(Map<String, dynamic> a, String key) {
    final raw = a[key];
    if (raw == null) return null;
    final value = nospDecimal(raw);
    final limit = key == 'gasLimit'
        ? BigInt.from(30000000)
        : (BigInt.one << 64) - BigInt.one;
    if (value <= BigInt.zero ||
        value > limit ||
        (key == 'gasLimit' && value < BigInt.from(21000))) {
      throw FormatException('Invalid $key');
    }
    return value;
  }

  static BigInt _quantity(Object? value) {
    if (value is! String ||
        !RegExp(r'^0x(?:0|[1-9a-fA-F][0-9a-fA-F]*)$').hasMatch(value) ||
        value.length > 66) {
      throw const FormatException('Invalid RPC quantity');
    }
    return BigInt.parse(value.substring(2), radix: 16);
  }

  static String _quantityHex(BigInt n) => '0x${n.toRadixString(16)}';

  static bool _returnedFalse(Object? value) {
    if (value is! String) return false;
    final b = nospBytes(value);
    return b.length == 32 && nospUint(b) == BigInt.zero;
  }

  static bool _rejectsBlockTag(Object? error) {
    if (error is! Map) return false;
    final code = error['code'];
    if (code != -32602 && code != -32000) return false;
    final message = '${error['message'] ?? ''}'.toLowerCase();
    if (RegExp(
      r'rate|limit|quota|timeout|timed out|too many|busy|unavailable|'
      r'overload|try again|retry|syncing|not synced|catching up|'
      r'capacity|forbidden|unauthori[sz]ed|api key|credits|plan',
    ).hasMatch(message)) {
      return false;
    }
    return RegExp(
      r'finalized|block tag|invalid (block|argument|params|tag)|'
      r'unknown (block|tag)|unsupported|not supported|hex string|'
      r'cannot unmarshal',
    ).hasMatch(message);
  }
}
