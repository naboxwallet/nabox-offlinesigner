import 'dart:convert';
import 'dart:typed_data';

import 'package:hex/hex.dart';
import 'package:http/http.dart' as http;

import '../crypto/nerve_codec.dart';
import '../models/signing_network.dart';
import '../models/signing_packet.dart';
import 'nerve_offline.dart';

/// Full NERVE mainnet signing engine combining [WalletNerveOffline] with online
/// JSON-RPC preparation, preflight, broadcasting, and finality tracking.
class WalletNerveSigningEngine {
  WalletNerveSigningEngine({http.Client? client, DateTime Function()? now})
      : _client = client ?? http.Client(),
        _now = now ?? DateTime.now,
        _offline = WalletNerveOffline(now: now);

  final http.Client _client;
  final DateTime Function() _now;
  final WalletNerveOffline _offline;

  static const String scheme = WalletNerveOffline.scheme;
  static const int chainId = WalletNerveOffline.chainId;
  static const int nativeAssetChainId = WalletNerveOffline.nativeAssetChainId;
  static const int nativeAssetId = WalletNerveOffline.nativeAssetId;
  static const int finalityDepth = WalletNerveOffline.finalityDepth;
  static const int maximumRemarkBytes = WalletNerveOffline.maximumRemarkBytes;

  static bool supports(WalletToolNetwork n) => WalletNerveOffline.supports(n);

  static String canonicalAddress(String address) =>
      WalletNerveOffline.canonicalAddress(address);

  static Uint8List addressBytes(String address, {bool recipient = false}) =>
      WalletNerveOffline.addressBytes(address, recipient: recipient);

  static String encodeAddress(List<int> payload) =>
      WalletNerveOffline.encodeAddress(payload);

  Future<WalletSigningPacket> prepareTransactions({
    required WalletToolNetwork network,
    required String sender,
    required List<Map<String, dynamic>> actions,
  }) async {
    WalletNerveOffline.requireNetwork(network);
    if (actions.length != 1) {
      throw const FormatException('A Nerve request carries one transfer');
    }
    final a = actions.single;
    final native = a['type'] == 'nativeTransfer';
    if (!native && a['type'] != 'tokenTransfer') {
      throw const FormatException('Unsupported transaction action');
    }
    final assetChainId = native ? nativeAssetChainId : _u16(a['assetChainId']);
    final assetId = native ? nativeAssetId : _u16(a['assetId']);
    final amount = _decimal(a['amount']);
    final to = a['to'];
    final remark = a['remark'] ?? '';
    if (amount <= BigInt.zero ||
        to is! String ||
        remark is! String ||
        utf8.encode(remark).length > maximumRemarkBytes) {
      throw const FormatException('Invalid Nerve transfer');
    }
    addressBytes(sender);
    addressBytes(to, recipient: true);
    await checkNetwork(network);
    final account = await _account(network, sender, assetChainId, assetId);
    if (account.balance < amount) {
      throw const FormatException('Insufficient Nerve balance');
    }
    final body = NerveCodec.transferBody(
      fromAddress: sender,
      toAddress: to,
      assetChainId: assetChainId,
      assetId: assetId,
      amount: amount,
      nonce: account.nonce,
      time: _now().toUtc().millisecondsSinceEpoch ~/ 1000,
      remark: remark,
    );
    final packet = WalletSigningPacket.create(
      kind: WalletSigningPacketKind.transactionRequest,
      network: network,
      sender: sender,
      scheme: scheme,
      payload: {
        'transactions': [
          {'unsignedHex': HEX.encode(body)},
        ],
        'transactionCount': 1,
      },
      createdAt: _now(),
    );
    final reviewed =
        reviewTransactions(packet, expectedNetwork: network).single;
    if (reviewed.to != to ||
        reviewed.amount != amount.toString() ||
        reviewed.details['asset'] != '$assetChainId-$assetId' ||
        (reviewed.details['remark'] ?? '') != remark) {
      throw const FormatException('Prepared transfer differs from request');
    }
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
    WalletToolNetwork? expectedNetwork,
  }) =>
      _offline.verifyTransactions(result, expectedNetwork: expectedNetwork);

  Future<List<String>> checkRequest({
    required WalletSigningPacket request,
    required WalletToolNetwork network,
  }) async {
    if (!request.isTransactionRequest) {
      throw const FormatException('Expected transaction request');
    }
    final transfer = _transfer(request, network);
    await checkNetwork(network);
    return _chainStateWarnings(request.sender, transfer, network);
  }

  Future<WalletSigningPreflight> preflight({
    required WalletSigningPacket result,
    required WalletToolNetwork network,
  }) async {
    verifyTransactions(result, expectedNetwork: network);
    final actions = reviewTransactions(result, expectedNetwork: network);
    final status = await transactionStatus(
      network: network,
      transactionHash: result.transactions.single['transactionHash'] as String,
    );
    if (status.execution != 'unknown') {
      return WalletSigningPreflight(
        packet: result,
        actions: actions,
        canBroadcast: true,
      );
    }
    final warnings = await _chainStateWarnings(
      result.sender,
      _transfer(result, network),
      network,
    );
    return WalletSigningPreflight(
      packet: result,
      actions: actions,
      canBroadcast: warnings.isEmpty,
      warnings: List.unmodifiable(warnings),
    );
  }

  Future<String> broadcastTransaction({
    required WalletSigningPacket result,
    required WalletToolNetwork network,
    int index = 0,
    void Function()? beforeBroadcast,
  }) async {
    verifyTransactions(result, expectedNetwork: network);
    if (index != 0) throw RangeError.index(index, result.transactions);
    final t = result.transactions.single;
    final expected = t['transactionHash'] as String;
    final existing =
        await transactionStatus(network: network, transactionHash: expected);
    if (existing.execution != 'unknown') return expected;
    final ready = await preflight(result: result, network: network);
    if (!ready.canBroadcast) throw StateError(ready.warnings.join(', '));
    beforeBroadcast?.call();
    final answer =
        await _rpc(network, 'broadcastTx', [chainId, t['rawSigned']]);
    if (answer is! Map || answer['value'] != true) {
      throw StateError('Nerve broadcast rejected');
    }
    final returned = answer['hash'];
    if (returned != null && '$returned'.toLowerCase() != expected) {
      throw const FormatException('Broadcast returned a different hash');
    }
    return expected;
  }

  Future<WalletTransactionStatus> transactionStatus({
    required WalletToolNetwork network,
    required String transactionHash,
  }) async {
    WalletNerveOffline.requireNetwork(network);
    if (!RegExp(r'^[0-9a-f]{64}$').hasMatch(transactionHash)) {
      throw const FormatException('Invalid transaction hash');
    }
    final best = await _bestHeight(network);
    final tx = await _rpc(
      network,
      'getTx',
      [chainId, transactionHash],
      missingAsNull: true,
    );
    if (tx == null) {
      return WalletTransactionStatus(
        transactionHash: transactionHash,
        execution: 'unknown',
        finality: 'pending',
      );
    }
    final returned = tx is Map ? tx['hash'] ?? tx['txHash'] : null;
    if (tx is! Map ||
        (returned != null && '$returned'.toLowerCase() != transactionHash)) {
      throw const FormatException('Nerve transaction identity mismatch');
    }
    final height = int.tryParse('${tx['blockHeight'] ?? tx['height']}');
    if (height == null || height < 0 || '${tx['status']}' != '1') {
      return WalletTransactionStatus(
        transactionHash: transactionHash,
        execution: 'pending',
        finality: 'pending',
      );
    }
    return WalletTransactionStatus(
      transactionHash: transactionHash,
      execution: 'succeeded',
      finality: best - height >= finalityDepth ? 'finalized' : 'confirmed',
      blockNumber: '$height',
      feePaid: '0',
    );
  }

  Future<void> checkNetwork(WalletToolNetwork network) async {
    WalletNerveOffline.requireNetwork(network);
    await _bestHeight(network);
  }

  Future<List<String>> _chainStateWarnings(
    String sender,
    NerveTransferDecoded transfer,
    WalletToolNetwork network,
  ) async {
    final account = await _account(
      network,
      sender,
      transfer.assetChainId,
      transfer.assetId,
    );
    return [
      if (!_equal(account.nonce, transfer.nonce)) 'nonce_changed',
      if (account.balance < transfer.amount)
        transfer.native ? 'insufficient_balance' : 'asset_balance_low',
    ];
  }

  NerveTransferDecoded _transfer(
    WalletSigningPacket packet,
    WalletToolNetwork n,
  ) {
    reviewTransactions(packet, expectedNetwork: n);
    return WalletNerveOffline.decodeTransferBody(
      WalletNerveOffline.hexBytes(packet.transactions.single['unsignedHex']),
    );
  }

  Future<({Uint8List nonce, BigInt balance})> _account(
    WalletToolNetwork n,
    String address,
    int assetChainId,
    int assetId,
  ) async {
    final result = await _rpc(
      n,
      'getAccountBalance',
      [chainId, assetChainId, assetId, address],
    );
    final nonce = result is Map ? '${result['nonce'] ?? ''}' : '';
    final balance =
        result is Map ? BigInt.tryParse('${result['balance']}') : null;
    if (!RegExp(r'^[0-9a-fA-F]{0,16}$').hasMatch(nonce) ||
        nonce.length.isOdd ||
        balance == null ||
        balance < BigInt.zero) {
      throw const FormatException('Nerve account state unavailable');
    }
    return (
      nonce: Uint8List.fromList(HEX.decode(nonce.padLeft(16, '0'))),
      balance: balance,
    );
  }

  Future<int> _bestHeight(WalletToolNetwork n) async {
    final header = await _rpc(n, 'getBestBlockHeader', [chainId]);
    final height = header is Map ? int.tryParse('${header['height']}') : null;
    if (height == null || height <= 0) {
      throw const FormatException('Selected Nerve node is unavailable');
    }
    return height;
  }

  Future<Object?> _rpc(
    WalletToolNetwork n,
    String method,
    List<Object?> params, {
    bool missingAsNull = false,
  }) async {
    final raw = n.rpcUrl;
    final uri = raw == null ? null : Uri.tryParse(raw);
    if (uri == null ||
        !const ['https', 'http'].contains(uri.scheme) ||
        uri.host.isEmpty ||
        uri.userInfo.isNotEmpty) {
      throw StateError('Selected network has no local RPC');
    }
    final response = await _client
        .post(
          uri,
          headers: {'Content-Type': 'application/json'},
          body: jsonEncode({
            'jsonrpc': '2.0',
            'id': 1,
            'method': method,
            'params': params,
          }),
        )
        .timeout(const Duration(seconds: 20));
    if (response.statusCode != 200 ||
        response.bodyBytes.length > 2 * 1024 * 1024) {
      throw StateError('RPC $method failed');
    }
    final decoded = jsonDecode(response.body);
    if (decoded is! Map) throw StateError('RPC $method failed');
    if (decoded['error'] != null) {
      if (missingAsNull) return null;
      throw StateError('RPC $method failed');
    }
    return decoded['result'];
  }

  static int _u16(Object? value) {
    if (value is! int || value < 1 || value > 0xffff) {
      throw const FormatException('Invalid Nerve asset');
    }
    return value;
  }

  static BigInt _decimal(Object? value) {
    if (value is String && RegExp(r'^(0|[1-9][0-9]{0,76})$').hasMatch(value)) {
      return BigInt.parse(value);
    }
    throw const FormatException('Expected exact nonnegative decimal integer');
  }

  static bool _equal(List<int> a, List<int> b) {
    if (a.length != b.length) return false;
    for (var i = 0; i < a.length; i++) {
      if (a[i] != b[i]) return false;
    }
    return true;
  }
}
