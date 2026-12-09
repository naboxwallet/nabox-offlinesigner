import 'dart:convert';
import 'dart:typed_data';

import 'package:crypto/crypto.dart' as hashes;
import 'package:test/test.dart';
import 'package:hex/hex.dart';
import 'package:http/http.dart' as http;
import 'package:http/testing.dart';
import 'package:nabox_offline_signer/nabox_offline_signer.dart';

const _key = '4c0883a69102937d6231471b5dbb6204fe5129617082792ae468d01a3f362318';
const _otherKey =
    '0000000000000000000000000000000000000000000000000000000000000002';
final _sender = SignerAddresses.nerve(_key);
final _recipient = SignerAddresses.nerve(_otherKey);
final _now = DateTime.utc(2026, 11, 16, 8);
const _nonce = 'ab12cd34ef567890';

final _nerve = WalletToolNetwork.nerveMainnet(
    rpcUrl: 'https://nerve.fixture.invalid');

/// A Nerve node: account state per asset, transactions it knows and the
/// broadcasts it received.
class _Node {
  String nonce = _nonce;
  String balance = '5000000000';
  Map<String, Object?>? tx;
  final broadcasts = <String>[];
  String? broadcastHash;

  late final engine = WalletSigningEngine(
      client: MockClient((request) async {
        final body = jsonDecode(request.body) as Map<String, dynamic>;
        final params = body['params'] as List;
        Object? result;
        Object? error;
        switch (body['method']) {
          case 'getBestBlockHeader':
            result = {'height': 1000};
          case 'getAccountBalance':
            result = {'balance': balance, 'nonce': nonce};
          case 'getTx':
            if (tx == null) {
              error = {'code': 'tx_not_exist'};
            } else {
              result = tx;
            }
          case 'broadcastTx':
            broadcasts.add(params[1] as String);
            result = {'value': true, 'hash': broadcastHash};
          default:
            throw StateError('Unexpected ${body['method']}');
        }
        return http.Response(
            jsonEncode({
              'jsonrpc': '2.0',
              'id': 1,
              if (error != null) 'error': error else 'result': result
            }),
            200);
      }),
      now: () => _now);
}

final _offline = WalletSigningEngine(
    client: MockClient(
        (_) => throw StateError('Offline signing must never access network')),
    now: () => _now);

Map<String, dynamic> _transfer(
        {String type = 'nativeTransfer',
        String amount = '1234500000',
        String? to,
        String remark = 'memo 备注',
        int? assetChainId,
        int? assetId}) =>
    {
      'type': type,
      'to': to ?? _recipient,
      'amount': amount,
      if (remark.isNotEmpty) 'remark': remark,
      if (assetChainId != null) 'assetChainId': assetChainId,
      if (assetId != null) 'assetId': assetId,
    };

/// A request carrying [body] as-is, for bytes the online engine never builds.
WalletSigningPacket _request(Uint8List body, {String? sender}) =>
    WalletSigningPacket.create(
        kind: WalletSigningPacketKind.transactionRequest,
        network: _nerve,
        sender: sender ?? _sender,
        scheme: WalletNerveSigningEngine.scheme,
        payload: {
          'transactions': [
            {'unsignedHex': HEX.encode(body)}
          ],
          'transactionCount': 1
        },
        createdAt: _now);

Uint8List _body(
        {String? from,
        String? to,
        int assetChainId = 9,
        int assetId = 1,
        BigInt? amount,
        String remark = ''}) =>
    NerveCodec.transferBody(
        fromAddress: from ?? _sender,
        toAddress: to ?? _recipient,
        assetChainId: assetChainId,
        assetId: assetId,
        amount: amount ?? BigInt.from(100),
        nonce: Uint8List.fromList(HEX.decode(_nonce)),
        time: _now.millisecondsSinceEpoch ~/ 1000,
        remark: remark);

void main() {
  test('the network identity is Nerve mainnet only', () {
    expect(_nerve.isNerveMainnet, isTrue);
    expect(WalletToolNetwork.fromJson(_nerve.toJson()).isNerveMainnet, isTrue);
    for (final change in <String, Object>{
      'networkId': 'nerve:testnet',
      'decimals': 6,
      'nativeSymbol': 'SYNTH',
      'chain': 'SYNTH',
    }.entries) {
      expect(
          () => WalletToolNetwork.fromJson(
              {..._nerve.toJson(), change.key: change.value}),
          throwsFormatException,
          reason: change.key);
    }
  });

  test('an NVT request signs offline into canonical NERVE bytes', () async {
    final node = _Node();
    final request = await node.engine.prepareTransactions(
        network: _nerve, sender: _sender, actions: [_transfer()]);
    final action = _offline.reviewTransactions(request).single;
    expect(action.type, 'nativeTransfer');
    expect(action.to, _recipient);
    expect(action.amount, '1234500000');
    expect(action.maximumFee, '0');
    expect(action.details, {
      'asset': '9-1',
      'remark': 'memo 备注',
      'nonce': _nonce,
      'transactionTime': '${_now.millisecondsSinceEpoch}',
    });

    final result = _offline.signTransactions(
        request: request, privateKeyHex: _key, expectedNetwork: _nerve);
    final body =
        HEX.decode(request.transactions.single['unsignedHex'] as String);
    // Exactly the canonical serialized NERVE body + signature structure.
    expect(
        result.transactions.single['rawSigned'],
        HEX.encode(
            NerveCodec.signedTransfer(Uint8List.fromList(body), _key)));
    expect(result.transactions.single['transactionHash'],
        hashes.sha256.convert(hashes.sha256.convert(body).bytes).toString());
    expect(_offline.verifyTransactions(result, expectedNetwork: _nerve),
        same(result));

    final hash =
        await node.engine.broadcastTransaction(result: result, network: _nerve);
    expect(hash, result.transactions.single['transactionHash']);
    expect(node.broadcasts, [result.transactions.single['rawSigned']]);
  });

  test('a Nerve token request names its asset', () async {
    final request = await _Node()
        .engine
        .prepareTransactions(network: _nerve, sender: _sender, actions: [
      _transfer(type: 'tokenTransfer', assetChainId: 5, assetId: 74, remark: '')
    ]);
    final action = _offline.reviewTransactions(request).single;
    expect(action.type, 'tokenTransfer');
    expect(action.details['asset'], '5-74');
    expect(action.details.containsKey('remark'), isFalse);
  });

  test('the online coordinator refuses a transfer it cannot make', () async {
    final node = _Node()..balance = '99';
    await expectLater(
        node.engine.prepareTransactions(
            network: _nerve,
            sender: _sender,
            actions: [_transfer(amount: '100')]),
        throwsA(isA<FormatException>().having(
            (e) => e.message, 'message', 'Insufficient Nerve balance')));
    for (final action in [
      _transfer(to: 'SYNTHd6HgXY7JVQUmeEGWEMoXmhuDxyFaRHbG6'),
      // One character changed: the checksum no longer matches.
      _transfer(
          to: '${_recipient.substring(0, _recipient.length - 1)}'
              '${_recipient.endsWith('x') ? 'y' : 'x'}'),
      _transfer(remark: 'x' * 201),
      _transfer(amount: '0'),
      _transfer(type: 'tokenTransfer', assetChainId: 0, assetId: 1),
      _transfer(type: 'erc20Transfer'),
    ]) {
      await expectLater(
          _Node().engine.prepareTransactions(
              network: _nerve, sender: _sender, actions: [action]),
          throwsFormatException,
          reason: '$action');
    }
  });

  test('the offline signer refuses non-canonical unsigned bytes', () {
    final good = _body();
    Uint8List edited(void Function(List<int> bytes) change) {
      final bytes = List<int>.of(good);
      change(bytes);
      return Uint8List.fromList(bytes);
    }

    // Offsets in an empty-remark body: type 2, time 4, remark 1, txData 1,
    // coinData length 1, then the coins.
    const coins = 9;
    final refused = <String, WalletSigningPacket>{
      "another account's coins": _request(_body(from: _recipient)),
      'another transaction type': _request(edited((b) => b[0] = 3)),
      'transaction data': _request(Uint8List.fromList([
        ...good.sublist(0, 7),
        1,
        0xaa,
        ...good.sublist(8),
      ])),
      'a locked input':
          _request(edited((b) => b[coins + 1 + 1 + 23 + 4 + 32 + 1 + 8] = 1)),
      'trailing bytes': _request(Uint8List.fromList([...good, 0])),
      'a sender that is not the input': _request(good, sender: _recipient),
      'a remark that is not text': _request(_withRemark(good, [0xff, 0xfe])),
    };
    for (final MapEntry(key: name, value: request) in refused.entries) {
      expect(() => _offline.reviewTransactions(request), throwsFormatException,
          reason: name);
      expect(
          () => _offline.signTransactions(
              request: request, privateKeyHex: _key, expectedNetwork: _nerve),
          throwsFormatException,
          reason: name);
    }
    // An amount that differs between input and output is a fee or a theft.
    final fee = edited((b) => b[coins + 1 + 1 + 23 + 4] = 0x65);
    expect(() => _offline.reviewTransactions(_request(fee)),
        throwsFormatException);
    // A key of another account never signs.
    expect(
        () => _offline.signTransactions(
            request: _request(good),
            privateKeyHex: _otherKey,
            expectedNetwork: _nerve),
        throwsFormatException);
  });

  test('a result must carry the request body signed by the sender', () {
    final request = _request(_body());
    final result = _offline.signTransactions(
        request: request, privateKeyHex: _key, expectedNetwork: _nerve);
    final tx = result.transactions.single;
    WalletSigningPacket withTx(Map<String, dynamic> t) =>
        WalletSigningPacket.create(
            kind: WalletSigningPacketKind.transactionResult,
            network: _nerve,
            sender: _sender,
            scheme: WalletNerveSigningEngine.scheme,
            payload: {
              'transactions': [t],
              'transactionCount': 1
            },
            requestId: result.requestId,
            createdAt: result.createdAt);
    final otherSignature = HEX.encode(NerveCodec.signedTransfer(
        Uint8List.fromList(HEX.decode(tx['unsignedHex'] as String)),
        _otherKey));
    for (final t in <Map<String, dynamic>>[
      {...tx, 'rawSigned': otherSignature},
      {...tx, 'rawSigned': '${tx['rawSigned']}00'},
      {...tx, 'transactionHash': 'ab' * 32},
      {...tx, 'unsignedHex': HEX.encode(_body(remark: 'x'))},
    ]) {
      expect(
          () => _offline.verifyTransactions(withTx(t), expectedNetwork: _nerve),
          throwsFormatException);
    }
  });

  test('before sending, a changed nonce or a low balance holds the transfer',
      () async {
    final node = _Node();
    final request = await node.engine.prepareTransactions(
        network: _nerve, sender: _sender, actions: [_transfer()]);
    final result = _offline.signTransactions(
        request: request, privateKeyHex: _key, expectedNetwork: _nerve);
    node.nonce = '1111111111111111';
    var ready = await node.engine.preflight(result: result, network: _nerve);
    expect(ready.canBroadcast, isFalse);
    expect(ready.warnings, ['nonce_changed']);
    await expectLater(
        node.engine.broadcastTransaction(result: result, network: _nerve),
        throwsStateError);
    expect(node.broadcasts, isEmpty);

    node
      ..nonce = _nonce
      ..balance = '1';
    ready = await node.engine.preflight(result: result, network: _nerve);
    expect(ready.warnings, ['insufficient_balance']);

    // Already on the chain: nothing to hold, nothing to send again.
    node.tx = {
      'hash': result.transactions.single['transactionHash'],
      'blockHeight': 990,
      'status': 1
    };
    ready = await node.engine.preflight(result: result, network: _nerve);
    expect(ready.canBroadcast, isTrue);
    await node.engine.broadcastTransaction(result: result, network: _nerve);
    expect(node.broadcasts, isEmpty);
  });

  test('status follows the chain to finality', () async {
    final node = _Node();
    final hash = 'cd' * 32;
    var status = await node.engine
        .transactionStatus(network: _nerve, transactionHash: hash);
    expect(status.execution, 'unknown');
    node.tx = {'hash': hash, 'blockHeight': -1, 'status': 0};
    status = await node.engine
        .transactionStatus(network: _nerve, transactionHash: hash);
    expect(status.execution, 'pending');
    node.tx = {'hash': hash, 'blockHeight': 995, 'status': 1};
    status = await node.engine
        .transactionStatus(network: _nerve, transactionHash: hash);
    expect((status.execution, status.finality), ('succeeded', 'confirmed'));
    node.tx = {'hash': hash, 'blockHeight': 980, 'status': 1};
    status = await node.engine
        .transactionStatus(network: _nerve, transactionHash: hash);
    expect(status.finality, 'finalized');
    node.tx = {'hash': 'ef' * 32, 'blockHeight': 980, 'status': 1};
    await expectLater(
        node.engine.transactionStatus(network: _nerve, transactionHash: hash),
        throwsFormatException);
  });
}

/// [body] with its empty remark replaced by [remark] bytes.
Uint8List _withRemark(Uint8List body, List<int> remark) => Uint8List.fromList([
      ...body.sublist(0, 6),
      remark.length,
      ...remark,
      ...body.sublist(7),
    ]);
