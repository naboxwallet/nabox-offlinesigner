import 'dart:convert';
import 'dart:typed_data';

import 'package:crypto/crypto.dart';
import 'package:test/test.dart';
import 'package:http/http.dart' as http;
import 'package:http/testing.dart';
import 'package:web3dart/crypto.dart' as web3;
import 'package:web3dart/web3dart.dart';
import 'package:nabox_offline_signer/nabox_offline_signer.dart';

const evm = WalletToolNetwork(
    chain: 'ETH',
    name: 'Ethereum',
    family: 'evm',
    networkId: 'eip155:1',
    nativeSymbol: 'ETH',
    decimals: 18,
    rpcUrl: 'https://fixture.invalid');
const tron = WalletToolNetwork(
    chain: 'TRON',
    name: 'TRON',
    family: 'tron',
    networkId: 'tron:${WalletToolNetwork.tronMainnetGenesis}',
    nativeSymbol: 'TRX',
    decimals: 6,
    rpcUrl: 'https://tron.fixture.invalid');
const key = '0000000000000000000000000000000000000000000000000000000000000001';
const sender = '0x7e5f4552091a69125d5dfcb7b8c2659029395bdf';
const recipient = '0x1111111111111111111111111111111111111111';
final now = DateTime.utc(2026, 10, 13);
Map<String, dynamic> legacy({String nonce = '0'}) => {
      'transactionType': 'legacy',
      'chainId': '1',
      'nonce': nonce,
      'gasPrice': '20000000000',
      'gasLimit': '21000',
      'to': recipient,
      'value': '1000000000000000000',
      'data': '0x'
    };
WalletSigningPacket request(Map<String, dynamic> tx,
        {WalletToolNetwork network = evm, String from = sender}) =>
    WalletSigningPacket.create(
        kind: WalletSigningPacketKind.transactionRequest,
        network: network,
        sender: from,
        scheme:
            network.family == 'evm' ? 'evm-transaction' : 'tron-transaction',
        payload: {
          'transactions': [tx]
        },
        createdAt: now);
WalletSigningPacket modify(WalletSigningPacket p, Map<String, dynamic> tx,
        {String? from, WalletToolNetwork? network}) =>
    WalletSigningPacket.create(
        kind: p.kind,
        network: network ?? p.network,
        sender: from ?? p.sender,
        scheme: p.scheme,
        payload: {
          ...p.payload,
          'transactions': [tx]
        },
        requestId: p.requestId,
        createdAt: p.createdAt);
Map<String, dynamic> tronTx() => {
      'bandwidthPrice': '1000',
      'accountActivationFee': '0',
      'rawDataHex':
          '0a0212342208111111111111111140c0f7e09493345a67080112630a2d747970652e676f6f676c65617069732e636f6d2f70726f746f636f6c2e5472616e73666572436f6e747261637412320a15417e5f4552091a69125d5dfcb7b8c2659029395bdf121541111111111111111111111111111111111111111118c0843d7080a8bc949334',
      'rawData': {
        'ref_block_bytes': '1234',
        'ref_block_hash': '1111111111111111',
        'expiration': '1791850200000',
        'timestamp': '1791849600000',
        'contract': [
          {
            'type': 'TransferContract',
            'parameter': {
              'type_url': 'type.googleapis.com/protocol.TransferContract',
              'value': {
                'owner_address': '417e5f4552091a69125d5dfcb7b8c2659029395bdf',
                'to_address': '411111111111111111111111111111111111111111',
                'amount': '1000000'
              }
            }
          }
        ]
      }
    };
void main() {
  late WalletSigningEngine engine;
  setUp(() => engine = WalletSigningEngine(
      client: MockClient(
          (_) => throw StateError('Offline signing must never access network')),
      now: () => now));
  test(
      'EIP-155 official cryptographic vector exact raw bytes and recovered sender',
      () {
    final vectorKey = List.filled(32, '46').join();
    final vectorSender = EthereumAddress.fromPublicKey(
            web3.privateKeyBytesToPublic(web3.hexToBytes(vectorKey)))
        .hex;
    final result = engine.signTransactions(
        request: request({
          ...legacy(nonce: '9'),
          'to': '0x3535353535353535353535353535353535353535'
        }, from: vectorSender),
        privateKeyHex: vectorKey,
        expectedNetwork: evm);
    expect(result.transactions.single['rawSigned'],
        '0xf86c098504a817c800825208943535353535353535353535353535353535353535880de0b6b3a76400008025a028ef61340bd939bc2195fe537567866003e1a15d3c71ff63e1590620aa636276a067cbe9d8997f761aecb703304b3800ccf555c9f3dc64214b297fb1966a3b6d83');
    expect(
        engine.verifyTransactions(result, expectedNetwork: evm), same(result));
  });
  test('type2 encoded raw has type byte and exact recovery round trip', () {
    final tx = {
      ...legacy(),
      'transactionType': 'type2',
      'maxPriorityFeePerGas': '1000000000',
      'maxFeePerGas': '30000000000'
    }..remove('gasPrice');
    final result = engine.signTransactions(
        request: request(tx), privateKeyHex: key, expectedNetwork: evm);
    expect(result.transactions.single['rawSigned'], startsWith('0x02'));
    expect(
        engine.reviewTransactions(result).single.maximumFee, '630000000000000');
    expect(
        engine.verifyTransactions(result, expectedNetwork: evm), same(result));
  });
  test(
      'unsigned EVM import binds sender and accepts canonical legacy and type2 preimages',
      () {
    const legacyRaw =
        '0xec808504a817c800825208941111111111111111111111111111111111111111880de0b6b3a764000080018080';
    const type2Raw =
        '0x02f00180843b9aca008506fc23ac00825208941111111111111111111111111111111111111111880de0b6b3a764000080c0';
    for (final raw in [legacyRaw, type2Raw]) {
      final packet = engine.importUnsignedEvmTransaction(
          network: evm, sender: sender, rawUnsigned: raw);
      expect(packet.sender, sender);
      expect(engine.reviewTransactions(packet).single.to, recipient);
      final signed = engine.signTransactions(
          request: packet, privateKeyHex: key, expectedNetwork: evm);
      expect(engine.verifyTransactions(signed, expectedNetwork: evm),
          same(signed));
      expect(
          () => engine.signTransactions(
              request: packet,
              privateKeyHex: List.filled(32, '46').join(),
              expectedNetwork: evm),
          throwsFormatException);
      expect(
          () => engine.importUnsignedEvmTransaction(
              network: evm,
              sender: sender,
              rawUnsigned: signed.transactions.single['rawSigned'] as String),
          throwsFormatException);
    }
  });
  test(
      'unsigned EVM import rejects wrong chain, noncanonical RLP and unknown calldata',
      () {
    for (final raw in [
      '0xec808504a817c800825208941111111111111111111111111111111111111111880de0b6b3a764000080388080',
      '0xed81008504a817c800825208941111111111111111111111111111111111111111880de0b6b3a764000080018080',
      '0xe8808504a817c800825208941111111111111111111111111111111111111111808412345678018080',
      '0x02f10180843b9aca008506fc23ac00825208941111111111111111111111111111111111111111880de0b6b3a764000080c101',
    ]) {
      expect(
          () => engine.importUnsignedEvmTransaction(
              network: evm, sender: sender, rawUnsigned: raw),
          throwsFormatException);
    }
  });
  test('a prepared contract call is signed only with blind-signing consent',
      () {
    // A prepared request may carry arbitrary calldata; the offline signer
    // reviews it and signs an unverified one only with the user's consent.
    final unknown = request({...legacy(), 'data': '0x12345678'});
    final action = engine.reviewTransactions(unknown).single;
    expect(action.type, 'contractCall');
    expect(action.details['verification'], 'unknown');
    expect(walletActionNeedsBlindSigning(action), isTrue);
    expect(
        () => engine.signTransactions(
            request: unknown, privateKeyHex: key, expectedNetwork: evm),
        throwsFormatException);
    final signed = engine.signTransactions(
        request: unknown,
        privateKeyHex: key,
        expectedNetwork: evm,
        allowUnverifiedCalls: true);
    expect(
        engine
            .reviewTransactions(
                engine.verifyTransactions(signed, expectedNetwork: evm))
            .single
            .type,
        'contractCall');
    // The same bytes pasted as a raw transaction are not taken.
    expect(
        () => engine.importSignedTransaction(
            network: evm,
            rawSigned: signed.transactions.single['rawSigned'] as String),
        throwsFormatException);
  });
  test(
      'actual signed bytes defeat recomputed packet metadata or hash tampering',
      () {
    final result = engine.signTransactions(
        request: request(legacy()), privateKeyHex: key, expectedNetwork: evm);
    for (final tx in [
      {...result.transactions.single, 'value': '2'},
      {
        ...result.transactions.single,
        'transactionHash': '0x${List.filled(64, '0').join()}'
      },
      {...result.transactions.single, 'rawSigned': '0x00'}
    ]) {
      expect(
          () => engine.verifyTransactions(modify(result, tx),
              expectedNetwork: evm),
          throwsA(isA<FormatException>()));
    }
  });
  test('wrong network and sender and unknown calldata fail before signing', () {
    expect(
        () => engine.signTransactions(
            request: request(legacy()),
            privateKeyHex: key,
            expectedNetwork: const WalletToolNetwork(
                chain: 'BSC',
                name: 'BSC',
                family: 'evm',
                networkId: 'eip155:56',
                nativeSymbol: 'BNB',
                decimals: 18)),
        throwsA(isA<FormatException>()));
    expect(
        () => engine.signTransactions(
            request: request(legacy(), from: recipient),
            privateKeyHex: key,
            expectedNetwork: evm),
        throwsA(isA<FormatException>()));
    expect(
        () => engine.signTransactions(
            request: request({...legacy(), 'data': '0xdeadbeef'}),
            privateKeyHex: key,
            expectedNetwork: evm),
        throwsA(isA<FormatException>()));
  });
  test('request rejects signatures and result rejects missing signatures', () {
    final signed = engine.signTransactions(
        request: request(legacy()), privateKeyHex: key, expectedNetwork: evm);
    expect(
        () => engine.signTransactions(
            request: request(signed.transactions.single),
            privateKeyHex: key,
            expectedNetwork: evm),
        throwsA(isA<FormatException>()));
    final missing = WalletSigningPacket.create(
        kind: WalletSigningPacketKind.transactionResult,
        network: evm,
        sender: sender,
        scheme: 'evm-transaction',
        payload: {
          'transactions': [legacy()]
        });
    expect(() => engine.verifyTransactions(missing, expectedNetwork: evm),
        throwsA(anything));
  });
  test(
      'message UTF8 whitespace newline and 0x text are literal while hex explicit',
      () {
    for (final text in ['  hello\n世界\n', '0x1234']) {
      final input = engine.prepareMessage(
          network: evm, sender: sender, scheme: 'eip191', text: text);
      final signed = engine.signMessage(message: input, privateKeyHex: key);
      expect(signed.payload['text'], text);
      expect(engine.verifyMessage(signed), isTrue);
    }
    final text = engine.signMessage(
        message: engine.prepareMessage(
            network: evm, sender: sender, scheme: 'eip191', text: '0x1234'),
        privateKeyHex: key);
    final binary = engine.signMessage(
        message: engine.prepareMessage(
            network: evm, sender: sender, scheme: 'eip191-hex', text: '0x1234'),
        privateKeyHex: key);
    expect(text.payload['signature'], isNot(binary.payload['signature']));
  });
  test('typed data strict chain and precision validation no digest fallback',
      () {
    final typed = {
      'types': {
        'EIP712Domain': [
          {'name': 'chainId', 'type': 'uint256'}
        ],
        'Value': [
          {'name': 'amount', 'type': 'uint256'}
        ]
      },
      'primaryType': 'Value',
      'domain': {'chainId': '1'},
      'message': {'amount': '900719925474099312345'}
    };
    final p = engine.prepareMessage(
        network: evm,
        sender: sender,
        scheme: 'eip712',
        text: jsonEncode(typed));
    expect(
        engine
            .verifyMessage(engine.signMessage(message: p, privateKeyHex: key)),
        isTrue);
    for (final bad in [
      '{}',
      jsonEncode({
        ...typed,
        'domain': {'chainId': '56'}
      }),
      jsonEncode({
        ...typed,
        'message': {'amount': 1.5}
      })
    ]) {
      expect(
          () => engine.prepareMessage(
              network: evm, sender: sender, scheme: 'eip712', text: bad),
          throwsA(anything));
    }
  });
  test('TRON V2 message signs native prefix and verifies Base58Check address',
      () {
    final address = SignerAddresses.tron(key);
    final input = engine.prepareMessage(
        network: tron, sender: address, scheme: 'tron-v2', text: '中文\n0x1234');
    final signed = engine.signMessage(message: input, privateKeyHex: key);
    expect(engine.verifyMessage(signed), isTrue);
    expect(signed.payload['signature'],
        matches(RegExp(r'^0x[0-9a-f]{128}1[b-c]$')));
    final digest = web3.keccak256(Uint8List.fromList([
      ...utf8.encode(
          '\x19TRON Signed Message:\n${utf8.encode('中文\n0x1234').length}'),
      ...utf8.encode('中文\n0x1234')
    ]));
    expect(signed.payload['messageDigest'],
        web3.bytesToHex(digest, include0x: true));
  });
  test('TRON reconstructs protobuf before signing and result roundtrip', () {
    final address = SignerAddresses.tron(key);
    final result = engine.signTransactions(
        request: request(tronTx(), network: tron, from: address),
        privateKeyHex: key,
        expectedNetwork: tron);
    expect(
        result.transactions.single['transactionHash'],
        sha256
            .convert(web3.hexToBytes(tronTx()['rawDataHex'] as String))
            .toString());
    expect(
        engine.verifyTransactions(result, expectedNetwork: tron), same(result));
    expect(engine.reviewTransactions(result).single.amount, '1000000');
  });
  test('TRON payload mismatch, owner, expiry and active permission all refuse',
      () {
    final base = tronTx(),
        address = SignerAddresses.tron(key);
    final raw = jsonDecode(jsonEncode(base['rawData'])) as Map<String, dynamic>;
    final contract = raw['contract'][0] as Map;
    contract['parameter']['value']['amount'] = '2';
    expect(
        () => engine.signTransactions(
            request: request({...base, 'rawData': raw},
                network: tron, from: address),
            privateKeyHex: key,
            expectedNetwork: tron),
        throwsA(isA<FormatException>()));
    final expired =
        WalletSigningEngine(now: () => now.add(const Duration(hours: 1)));
    expect(
        () => expired.signTransactions(
            request: request(base, network: tron, from: address),
            privateKeyHex: key,
            expectedNetwork: tron),
        throwsA(isA<FormatException>()));
    contract['Permission_id'] = '2';
    expect(
        () => engine.reviewTransactions(
            request({...base, 'rawData': raw}, network: tron, from: address)),
        throwsA(isA<FormatException>()));
  });
  test(
      'EVM prepare signs complete data and keyless third receiver broadcasts exact bytes',
      () async {
    var sent = 0;
    String? bytes;
    final client = MockClient((r) async {
      expect(r.url, Uri.parse(evm.rpcUrl!));
      final m = jsonDecode(r.body) as Map;
      final method = m['method'];
      Object? value = switch (method) {
        'eth_chainId' => '0x1',
        'eth_getTransactionCount' => '0x0',
        'eth_gasPrice' => '0x4a817c800',
        'eth_estimateGas' => '0x5208',
        'eth_getBalance' => '0xffffffffffffffffff',
        'eth_getBlockByNumber' => {'baseFeePerGas': '0x1'},
        'eth_call' => '0x',
        'eth_getTransactionReceipt' => null,
        'eth_getTransactionByHash' => null,
        'eth_sendRawTransaction' => null,
        _ => throw StateError('Unexpected $method')
      };
      if (method == 'eth_sendRawTransaction') {
        sent++;
        bytes = m['params'][0] as String;
        value = web3.bytesToHex(web3.keccak256(web3.hexToBytes(bytes!)),
            include0x: true);
      }
      return http.Response(
          jsonEncode({'jsonrpc': '2.0', 'id': 1, 'result': value}), 200);
    });
    final online = WalletSigningEngine(client: client, now: () => now);
    final unsigned = await online.prepareNativeTransfer(
        network: evm, sender: sender, to: recipient, amount: BigInt.one);
    expect(sent, 0);
    final signed = engine.signTransactions(
        request: unsigned, privateKeyHex: key, expectedNetwork: evm);
    expect((await online.preflight(result: signed, network: evm)).canBroadcast,
        isTrue);
    final hash =
        await online.broadcastTransaction(result: signed, network: evm);
    expect(bytes, signed.transactions.single['rawSigned']);
    expect(hash, signed.transactions.single['transactionHash']);
    expect(sent, 1);
  });
  test(
      'EVM preparation refuses wrongnode and gasestimate errors without fallback',
      () async {
    final online = WalletSigningEngine(client: MockClient((r) async {
      final m = jsonDecode(r.body) as Map;
      return http.Response(
          jsonEncode(m['method'] == 'eth_estimateGas'
              ? {
                  'error': {'message': 'revert'}
                }
              : {
                  'result': switch (m['method']) {
                    'eth_chainId' => '0x1',
                    'eth_getTransactionCount' => '0x0',
                    'eth_gasPrice' => '0x1',
                    _ => '0x0'
                  }
                }),
          200);
    }));
    expect(
        () => online.prepareNativeTransfer(
            network: evm, sender: sender, to: recipient, amount: BigInt.one),
        throwsA(isA<StateError>()));
  });
  test(
      'batch consecutive nonce, signed prefix and duplicate transaction guards',
      () async {
    final batch = WalletSigningPacket.create(
        kind: WalletSigningPacketKind.transactionRequest,
        network: evm,
        sender: sender,
        scheme: 'evm-transaction',
        payload: {
          'transactionCount': 2,
          'transactions': [legacy(), legacy(nonce: '1')]
        },
        createdAt: now);
    final signed = engine.signTransactions(
        request: batch, privateKeyHex: key, expectedNetwork: evm);
    expect(signed.transactions.length, 2);
    final incomplete = WalletSigningPacket.create(
        kind: WalletSigningPacketKind.transactionResult,
        network: evm,
        sender: sender,
        scheme: signed.scheme,
        payload: {
          'transactionCount': 2,
          'transactions': [signed.transactions.first]
        },
        createdAt: now);
    expect(() => engine.verifyTransactions(incomplete, expectedNetwork: evm),
        throwsA(isA<FormatException>()));
    final unsignedSuffix = WalletSigningPacket.create(
        kind: WalletSigningPacketKind.transactionResult,
        network: evm,
        sender: sender,
        scheme: signed.scheme,
        payload: {
          'transactionCount': 2,
          'transactions': [signed.transactions.first, legacy(nonce: '1')]
        },
        createdAt: now);
    expect(
        () => engine.verifyTransactions(unsignedSuffix, expectedNetwork: evm),
        throwsA(anything));
    final reversed = WalletSigningPacket.create(
        kind: batch.kind,
        network: evm,
        sender: sender,
        scheme: batch.scheme,
        payload: {
          'transactions': [legacy(nonce: '1'), legacy()]
        },
        createdAt: now);
    expect(
        () => engine.signTransactions(
            request: reversed, privateKeyHex: key, expectedNetwork: evm),
        throwsA(isA<FormatException>()));
  });
  test(
      'manual message verification reconstructs digest and rejects wrong signature',
      () {
    final message = engine.signMessage(
        message: engine.prepareMessage(
            network: evm, sender: sender, scheme: 'eip191', text: 'exact\n'),
        privateKeyHex: key);
    expect(
        engine.verifyMessage(engine.importMessageSignature(
            network: evm,
            sender: sender,
            scheme: 'eip191',
            text: 'exact\n',
            signature: message.payload['signature'] as String)),
        isTrue);
    expect(
        () => engine.importMessageSignature(
            network: evm,
            sender: recipient,
            scheme: 'eip191',
            text: 'exact\n',
            signature: message.payload['signature'] as String),
        throwsA(isA<FormatException>()));
  });
  test(
      'TRON online prep and foreign relay verify TAPOS and broadcast unchanged native bytes',
      () async {
    final address = SignerAddresses.tron(key),
        receiver = Base58.encode(Uint8List.fromList([
          0x41,
          ...List.filled(20, 0x11),
          ...sha256
              .convert(sha256.convert([0x41, ...List.filled(20, 0x11)]).bytes)
              .bytes
              .take(4)
        ]));
    var sends = 0;
    Map<String, dynamic>? sent;
    final client = MockClient((r) async {
      expect(r.url.host, 'tron.fixture.invalid');
      final body = jsonDecode(r.body) as Map;
      Map<String, dynamic> result;
      switch (r.url.path) {
        case '/wallet/getblockbynum':
          result = {
            'blockID': body['num'] == 0
                ? WalletToolNetwork.tronMainnetGenesis
                : '0000000000001234111111111111111100000000000000000000000000000000'
          };
        case '/wallet/gettransactioninfobyid':
        case '/wallet/gettransactionbyid':
          result = {};
        case '/wallet/getnowblock':
          result = {
            'block_header': {
              'raw_data': {'number': 4660}
            }
          };
        case '/wallet/getchainparameters':
          result = {
            'chainParameter': [
              {'key': 'getTransactionFee', 'value': 1000},
              {
                'key': 'getCreateNewAccountFeeInSystemContract',
                'value': 1000000
              }
            ]
          };
        case '/wallet/getaccount':
          result = {
            'address': body['address'],
            'balance': 1000000000,
            'owner_permission': {
              'threshold': 1,
              'keys': [
                {'address': body['address'], 'weight': 1}
              ]
            }
          };
        case '/wallet/createtransaction':
          result = {
            'raw_data': tronTx()['rawData'],
            'raw_data_hex': tronTx()['rawDataHex']
          };
        case '/wallet/broadcasttransaction':
          sent = Map<String, dynamic>.from(body);
          sends++;
          result = {'result': true, 'txid': body['txID']};
        default:
          throw StateError('Unexpected ${r.url}');
      }
      return http.Response(jsonEncode(result), 200);
    });
    final online = WalletSigningEngine(client: client, now: () => now);
    final unsigned = await online.prepareNativeTransfer(
        network: tron,
        sender: address,
        to: receiver,
        amount: BigInt.from(1000000));
    expect(sends, 0);
    final signed = engine.signTransactions(
        request: unsigned, privateKeyHex: key, expectedNetwork: tron);
    expect((await online.preflight(result: signed, network: tron)).canBroadcast,
        isTrue);
    final hash =
        await online.broadcastTransaction(result: signed, network: tron);
    expect(sends, 1);
    expect(sent!['raw_data_hex'], signed.transactions.single['rawDataHex']);
    expect(sent!['raw_data']['ref_block_bytes'], '1234');
    expect(sent!['raw_data']['contract'][0]['parameter']['value']['amount'],
        1000000);
    expect(sent!['signature'], signed.transactions.single['signature']);
    expect(hash, signed.transactions.single['transactionHash']);
  });
  test(
      'TRON mismatched genesis refuses before preparation and changed permission prevents relay',
      () async {
    var sends = 0;
    final badNode = WalletSigningEngine(
        client: MockClient(
            (r) async => http.Response(jsonEncode({'blockID': '0' * 64}), 200)),
        now: () => now);
    expect(
        () => badNode.prepareNativeTransfer(
            network: tron,
            sender: SignerAddresses.tron(key),
            to: SignerAddresses.tron(key),
            amount: BigInt.one),
        throwsA(isA<FormatException>()));
    final signed = engine.signTransactions(
        request: request(tronTx(),
            network: tron, from: SignerAddresses.tron(key)),
        privateKeyHex: key,
        expectedNetwork: tron);
    final changed = WalletSigningEngine(
        client: MockClient((r) async {
          if (r.url.path == '/wallet/broadcasttransaction') sends++;
          return http.Response(
              jsonEncode(r.url.path == '/wallet/getblockbynum'
                  ? {'blockID': WalletToolNetwork.tronMainnetGenesis}
                  : {
                      'address': '417e5f4552091a69125d5dfcb7b8c2659029395bdf',
                      'owner_permission': {
                        'threshold': 2,
                        'keys': [
                          {
                            'address':
                                '417e5f4552091a69125d5dfcb7b8c2659029395bdf',
                            'weight': 1
                          }
                        ]
                      }
                    }),
              200);
        }),
        now: () => now);
    expect(() => changed.broadcastTransaction(result: signed, network: tron),
        throwsA(isA<FormatException>()));
    expect(sends, 0);
  });
  test(
      'EVM receipt success, failed execution, fee, finality and reorg remain distinct',
      () async {
    final hash = '0x${'ab' * 32}';
    var status = '0x1', blockHash = '0x${'cd' * 32}', canonicalHash = blockHash;
    final online = WalletSigningEngine(client: MockClient((r) async {
      final m = jsonDecode(r.body) as Map;
      final value = switch (m['method']) {
        'eth_chainId' => '0x1',
        'eth_getTransactionReceipt' => {
            'transactionHash': hash,
            'status': status,
            'blockNumber': '0xa',
            'blockHash': blockHash,
            'gasUsed': '0x5208',
            'effectiveGasPrice': '0x3b9aca00'
          },
        'eth_getBlockByNumber' => m['params'][0] == 'finalized'
            ? {'number': '0xa', 'hash': canonicalHash}
            : {'number': '0xa', 'hash': canonicalHash},
        _ => throw StateError('Unexpected')
      };
      return http.Response(jsonEncode({'result': value}), 200);
    }));
    final success =
        await online.transactionStatus(network: evm, transactionHash: hash);
    expect(success.execution, 'succeeded');
    expect(success.finality, 'finalized');
    expect(success.feePaid, '21000000000000');
    status = '0x0';
    expect(
        (await online.transactionStatus(network: evm, transactionHash: hash))
            .execution,
        'failed');
    canonicalHash = '0x${'ef' * 32}';
    final reorg =
        await online.transactionStatus(network: evm, transactionHash: hash);
    expect(reorg.execution, 'pending');
    expect(reorg.finality, 'pending');
    expect(reorg.details['reorg'], isTrue);
  });
  test(
      'raw signed RLP import derives sender and fields without wallet or original request',
      () {
    final signed = engine.signTransactions(
        request: request(legacy()), privateKeyHex: key, expectedNetwork: evm);
    final imported = engine.importSignedTransaction(
        network: evm,
        rawSigned: signed.transactions.single['rawSigned'] as String);
    expect(imported.sender, sender);
    expect(imported.transactions.single['value'], legacy()['value']);
    expect(imported.transactions.single['transactionHash'],
        signed.transactions.single['transactionHash']);
    expect(
        () => engine.importSignedTransaction(network: evm, rawSigned: '0x01'),
        throwsA(isA<FormatException>()));
  });
  test(
      'resumed batch budgets only unknown tail and known pending hash is not sent again',
      () async {
    final batch = WalletSigningPacket.create(
        kind: WalletSigningPacketKind.transactionRequest,
        network: evm,
        sender: sender,
        scheme: 'evm-transaction',
        payload: {
          'transactionCount': 2,
          'transactions': [
            {...legacy(), 'gasPrice': '1', 'value': '1000000'},
            {...legacy(nonce: '1'), 'gasPrice': '1', 'value': '1'}
          ]
        },
        createdAt: now);
    final signed = engine.signTransactions(
            request: batch, privateKeyHex: key, expectedNetwork: evm),
        firstHash = engine
            .signTransactions(
                request:
                    request({...legacy(), 'gasPrice': '1', 'value': '1000000'}),
                privateKeyHex: key,
                expectedNetwork: evm)
            .transactions
            .single['transactionHash'];
    final simulations = <Map>[];
    var sends = 0;
    final online = WalletSigningEngine(
        client: MockClient((r) async {
          final m = jsonDecode(r.body) as Map;
          Object? result;
          switch (m['method']) {
            case 'eth_chainId':
              result = '0x1';
            case 'eth_getTransactionReceipt':
              result = null;
            case 'eth_getTransactionByHash':
              result = m['params'][0] == firstHash ? {'hash': firstHash} : null;
            case 'eth_getTransactionCount':
              result = '0x1';
            case 'eth_getBalance':
              result = '0x5209';
            case 'eth_getBlockByNumber':
              result = {'baseFeePerGas': '0x1'};
            case 'eth_call':
              simulations.add(m['params'][0] as Map);
              result = '0x';
            case 'eth_sendRawTransaction':
              sends++;
              result = web3.bytesToHex(
                  web3.keccak256(web3.hexToBytes(m['params'][0] as String)),
                  include0x: true);
            default:
              throw StateError('Unexpected');
          }
          return http.Response(jsonEncode({'result': result}), 200);
        }),
        now: () => now);
    expect((await online.preflight(result: signed, network: evm)).canBroadcast,
        isTrue);
    expect(simulations.length, 1);
    expect(simulations.single['value'], '0x1');
    expect(
        await online.broadcastTransaction(
            result: signed, network: evm, index: 0),
        firstHash);
    expect(sends, 0);
    expect(
        await online.broadcastTransaction(
            result: signed, network: evm, index: 1),
        signed.transactions[1]['transactionHash']);
    expect(sends, 1);
  });
  test(
      'unknown hash with advanced nonce blocks broadcast instead of treating it as ordinary failure',
      () async {
    final signed = engine.signTransactions(
        request: request({...legacy(), 'value': '1', 'gasPrice': '1'}),
        privateKeyHex: key,
        expectedNetwork: evm);
    var sends = 0;
    final online = WalletSigningEngine(
        client: MockClient((r) async {
          final m = jsonDecode(r.body) as Map;
          if (m['method'] == 'eth_sendRawTransaction') sends++;
          final result = switch (m['method']) {
            'eth_chainId' => '0x1',
            'eth_getTransactionReceipt' => null,
            'eth_getTransactionByHash' => null,
            'eth_getTransactionCount' => '0x2',
            'eth_getBalance' => '0xffffff',
            'eth_getBlockByNumber' => {'baseFeePerGas': '0x1'},
            'eth_call' => '0x',
            _ => throw StateError('Unexpected')
          };
          return http.Response(jsonEncode({'result': result}), 200);
        }),
        now: () => now);
    final check = await online.preflight(result: signed, network: evm);
    expect(check.canBroadcast, isFalse);
    expect(check.warnings, contains('submission_unknown_nonce_advanced'));
    expect(() => online.broadcastTransaction(result: signed, network: evm),
        throwsA(isA<StateError>()));
    expect(sends, 0);
  });
  test('replacement preflight requires a verified pending sibling', () async {
    final signed = engine.signTransactions(
        request: request({...legacy(), 'value': '1', 'gasPrice': '1'}),
        privateKeyHex: key,
        expectedNetwork: evm);
    const siblingHash =
        '0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa';
    var siblingOwner = sender;
    var latestNonce = '0x0';
    final online = WalletSigningEngine(client: MockClient((r) async {
      final m = jsonDecode(r.body) as Map;
      Object? result;
      switch (m['method']) {
        case 'eth_chainId':
          result = '0x1';
        case 'eth_getTransactionReceipt':
          result = null;
        case 'eth_getTransactionByHash':
          result = m['params'][0] == siblingHash
              ? {
                  'hash': siblingHash,
                  'from': siblingOwner,
                  'nonce': '0x0',
                  'blockNumber': null,
                  'blockHash': null
                }
              : null;
        case 'eth_getTransactionCount':
          result = m['params'][1] == 'latest' ? latestNonce : '0x1';
        case 'eth_getBalance':
          result = '0xffffff';
        case 'eth_getBlockByNumber':
          result = {'baseFeePerGas': '0x1'};
        case 'eth_call':
          result = '0x';
        default:
          throw StateError('Unexpected RPC');
      }
      return http.Response(jsonEncode({'result': result}), 200);
    }));
    expect((await online.preflight(result: signed, network: evm)).canBroadcast,
        isFalse);
    expect(
        (await online.preflight(
                result: signed,
                network: evm,
                replacementSiblingHashes: [siblingHash]))
            .canBroadcast,
        isTrue);
    siblingOwner = recipient;
    expect(
        (await online.preflight(
                result: signed,
                network: evm,
                replacementSiblingHashes: [siblingHash]))
            .canBroadcast,
        isFalse);
    siblingOwner = sender;
    latestNonce = '0x1';
    expect(
        (await online.preflight(
                result: signed,
                network: evm,
                replacementSiblingHashes: [siblingHash]))
            .canBroadcast,
        isFalse);
    online.dispose();
  });
  test(
      'signed expired TRON data remains cryptographically valid and readable but cannot be signed again',
      () {
    final signed = engine.signTransactions(
        request: request(tronTx(),
            network: tron, from: SignerAddresses.tron(key)),
        privateKeyHex: key,
        expectedNetwork: tron);
    final later = WalletSigningEngine(
        now: () => now.add(const Duration(hours: 1)),
        client: MockClient((_) => throw StateError('No RPC')));
    expect(
        later.verifyTransactions(signed, expectedNetwork: tron), same(signed));
    expect(later.reviewTransactions(signed).single.amount, '1000000');
    expect(
        () => later.signTransactions(
            request: request(tronTx(), network: tron, from: signed.sender),
            privateKeyHex: key,
            expectedNetwork: tron),
        throwsA(isA<FormatException>()));
  });
  test(
      'NFT tokenId zero calldata is described as ambiguous approval revocation',
      () {
    final tx = {...legacy(), 'value': '0', 'data': '0x095ea7b3${'0' * 128}'};
    final action = engine.reviewTransactions(request(tx)).single;
    expect(action.type, 'approvalCall');
    expect(action.details['standard'], 'ambiguous');
    expect(action.tokenId, '0');
  });
  test(
      'TRON receipt checks canonical inclusion and solidity finality independently of execution',
      () async {
    final hash = sha256
        .convert(web3.hexToBytes(tronTx()['rawDataHex'] as String))
        .toString();
    var canonical = true, success = true, solidAvailable = true;
    final online = WalletSigningEngine(client: MockClient((r) async {
      final body = jsonDecode(r.body) as Map;
      Map<String, dynamic> result;
      if (r.url.path.startsWith('/walletsolidity') && !solidAvailable) {
        return http.Response('{}', 404);
      }
      switch (r.url.path) {
        case '/wallet/getblockbynum':
          result = body['num'] == 0
              ? {'blockID': WalletToolNetwork.tronMainnetGenesis}
              : {
                  'blockID': '000000000000000c${'ab' * 24}',
                  'transactions': canonical
                      ? [
                          {'txID': hash}
                        ]
                      : []
                };
        case '/wallet/gettransactioninfobyid':
        case '/walletsolidity/gettransactioninfobyid':
          result = {
            'id': hash,
            'blockNumber': 12,
            'fee': 1000,
            'receipt': {'result': success ? 'SUCCESS' : 'OUT_OF_ENERGY'},
            if (!success) 'result': 'FAILED'
          };
        case '/walletsolidity/getblockbynum':
          result = {'blockID': '000000000000000c${'ab' * 24}'};
        default:
          throw StateError('Unexpected');
      }
      return http.Response(jsonEncode(result), 200);
    }));
    final receipt =
        await online.transactionStatus(network: tron, transactionHash: hash);
    expect(receipt.execution, 'succeeded');
    expect(receipt.finality, 'finalized');
    expect(receipt.feePaid, '1000');
    expect(receipt.details['blockHash'], '000000000000000c${'ab' * 24}');
    success = false;
    expect(
        (await online.transactionStatus(network: tron, transactionHash: hash))
            .execution,
        'failed');
    solidAvailable = false;
    expect(
        (await online.transactionStatus(network: tron, transactionHash: hash))
            .finality,
        'confirmed');
    canonical = false;
    final reorg =
        await online.transactionStatus(network: tron, transactionHash: hash);
    expect(reorg.execution, 'pending');
    expect(reorg.details['reorg'], isTrue);
  });
  test(
      'nonce helper uses exact selected finalized state and no weaker fallback',
      () async {
    String? tag;
    final online = WalletSigningEngine(client: MockClient((r) async {
      final m = jsonDecode(r.body) as Map;
      if (m['method'] == 'eth_chainId') {
        return http.Response(jsonEncode({'result': '0x1'}), 200);
      }
      tag = m['params'][1] as String;
      return http.Response(
          jsonEncode(tag == 'finalized'
              ? {
                  'error': {'message': 'unsupported'}
                }
              : {'result': '0xa'}),
          200);
    }));
    expect(await online.readSenderNonce(network: evm, sender: sender),
        BigInt.from(10));
    expect(tag, 'pending');
    await expectLater(
        () => online.readSenderNonce(
            network: evm, sender: sender, finalized: true),
        throwsA(isA<StateError>()));
    expect(tag, 'finalized');
  });
  test(
      'Unicode malformed surrogate is rejected instead of silently normalizing message',
      () {
    expect(
        () => engine.prepareMessage(
            network: evm, sender: sender, scheme: 'eip191', text: '\uD800'),
        throwsA(isA<FormatException>()));
  });
  test(
      'approve spender plus zero never falsely claims ERC20 revocation over NFT token zero grant',
      () {
    final calldata =
        '0x095ea7b3${recipient.substring(2).padLeft(64, '0')}${'0' * 64}';
    final action = engine
        .reviewTransactions(
            request({...legacy(), 'value': '0', 'data': calldata}))
        .single;
    expect(action.type, 'approvalCall');
    expect(action.spender, recipient);
    expect(action.details['argument'], '0');
    expect(action.details['warning'], 'approve_standard_unverified');
    final signed = engine.signTransactions(
        request: request({...legacy(), 'value': '0', 'data': calldata}),
        privateKeyHex: key,
        expectedNetwork: evm);
    expect(engine.reviewTransactions(signed).single.type, 'approvalCall');
    expect(engine.reviewTransactions(signed).single.details['standard'],
        'ambiguous');
  });
  test(
      'ERC20 boolean false simulation blocks a nominally successful contract call',
      () async {
    final signed = engine.signTransactions(
        request: request({
          ...legacy(),
          'value': '0',
          'data':
              '0xa9059cbb${recipient.substring(2).padLeft(64, '0')}${'1'.padLeft(64, '0')}'
        }),
        privateKeyHex: key,
        expectedNetwork: evm);
    var sends = 0;
    final online = WalletSigningEngine(
        client: MockClient((r) async {
          final m = jsonDecode(r.body) as Map;
          if (m['method'] == 'eth_sendRawTransaction') sends++;
          final result = switch (m['method']) {
            'eth_chainId' => '0x1',
            'eth_getTransactionReceipt' => null,
            'eth_getTransactionByHash' => null,
            'eth_getTransactionCount' => '0x0',
            'eth_getBalance' => '0xffffffffffffffffffff',
            'eth_getBlockByNumber' => {'baseFeePerGas': '0x1'},
            'eth_call' => '0x${'0' * 64}',
            _ => throw StateError('Unexpected')
          };
          return http.Response(jsonEncode({'result': result}), 200);
        }),
        now: () => now);
    final preflight = await online.preflight(result: signed, network: evm);
    expect(preflight.canBroadcast, isFalse);
    expect(preflight.warnings, contains('simulation_returned_false'));
    await expectLater(
        () => online.broadcastTransaction(result: signed, network: evm),
        throwsA(isA<StateError>()));
    expect(sends, 0);
  });
  test(
      'signed raw transaction cannot spoof locally configured fee units through wrapper decimals',
      () {
    final signed = engine.signTransactions(
        request: request(legacy()), privateKeyHex: key, expectedNetwork: evm);
    const fakeUnits = WalletToolNetwork(
        chain: 'ETH',
        name: 'Ethereum',
        family: 'evm',
        networkId: 'eip155:1',
        nativeSymbol: 'FAKE',
        decimals: 0);
    final forged =
        modify(signed, signed.transactions.single, network: fakeUnits);
    expect(() => engine.verifyTransactions(forged, expectedNetwork: evm),
        throwsA(isA<FormatException>()));
    expect(() => engine.reviewTransactions(forged, expectedNetwork: evm),
        throwsA(isA<FormatException>()));
  });
  test(
      'final synchronous scope fence prevents send after asynchronous preflight invalidates page',
      () async {
    final signed = engine.signTransactions(
        request: request({...legacy(), 'value': '1', 'gasPrice': '1'}),
        privateKeyHex: key,
        expectedNetwork: evm);
    var active = true, sends = 0;
    final online = WalletSigningEngine(
        client: MockClient((r) async {
          final m = jsonDecode(r.body) as Map;
          if (m['method'] == 'eth_sendRawTransaction') sends++;
          if (m['method'] == 'eth_call') active = false;
          final result = switch (m['method']) {
            'eth_chainId' => '0x1',
            'eth_getTransactionReceipt' => null,
            'eth_getTransactionByHash' => null,
            'eth_getTransactionCount' => '0x0',
            'eth_getBalance' => '0xffff',
            'eth_getBlockByNumber' => {'baseFeePerGas': '0x1'},
            'eth_call' => '0x',
            _ => throw StateError('Unexpected')
          };
          return http.Response(jsonEncode({'result': result}), 200);
        }),
        now: () => now);
    await expectLater(
        () => online.broadcastTransaction(
            result: signed,
            network: evm,
            beforeBroadcast: () {
              if (!active) throw StateError('scope_changed');
            }),
        throwsA(isA<StateError>()));
    expect(sends, 0);
  });
  test(
      'EIP712 hex domain chainId stays exact in message while verifying current network',
      () {
    final typed = {
      'types': {
        'EIP712Domain': [
          {'name': 'chainId', 'type': 'uint256'}
        ],
        'Value': [
          {'name': 'amount', 'type': 'uint256'}
        ]
      },
      'primaryType': 'Value',
      'domain': {'chainId': '0x1'},
      'message': {'amount': '1'}
    };
    final original = jsonEncode(typed),
        input = engine.prepareMessage(
            network: evm, sender: sender, scheme: 'eip712', text: original),
        signed = engine.signMessage(message: input, privateKeyHex: key);
    expect(signed.payload['text'], original);
    expect(engine.verifyMessage(signed), isTrue);
    expect(
        () => engine.prepareMessage(
            network: evm,
            sender: sender,
            scheme: 'eip712',
            text: jsonEncode({
              ...typed,
              'domain': {'chainId': '0x38'}
            })),
        throwsA(isA<FormatException>()));
  });
  test(
      'TRON node default sixty second deadline becomes frozen fifteen minute twenty transaction airgap batch',
      () async {
    final address = SignerAddresses.tron(key),
        receiver = Base58.encode(Uint8List.fromList([
          0x41,
          ...List.filled(20, 0x11),
          ...sha256
              .convert(sha256.convert([0x41, ...List.filled(20, 0x11)]).bytes)
              .bytes
              .take(4)
        ]));
    var sent = 0;
    String? sentRaw;
    var nodeAmount = 0;
    // Independent golden protobuf fixture: only expiration and one-byte amount
    // varints differ from the fixed native-transfer example above.
    const prefix =
        '0a0212342208111111111111111140e0fcbf9493345a65080112610a2d747970652e676f6f676c65617069732e636f6d2f70726f746f636f6c2e5472616e73666572436f6e747261637412300a15417e5f4552091a69125d5dfcb7b8c2659029395bdf121541111111111111111111111111111111111111111118';
    final client = MockClient((r) async {
      final body = jsonDecode(r.body) as Map;
      Map<String, dynamic> result;
      switch (r.url.path) {
        case '/wallet/getblockbynum':
          result = {
            'blockID': body['num'] == 0
                ? WalletToolNetwork.tronMainnetGenesis
                : '0000000000001234111111111111111100000000000000000000000000000000'
          };
        case '/wallet/getnowblock':
          result = {
            'block_header': {
              'raw_data': {'number': 4660}
            }
          };
        case '/wallet/getchainparameters':
          result = {
            'chainParameter': [
              {'key': 'getTransactionFee', 'value': 1000},
              {
                'key': 'getCreateNewAccountFeeInSystemContract',
                'value': 1000000
              }
            ]
          };
        case '/wallet/getaccount':
          result = {
            'address': body['address'],
            'balance': 1000000000,
            'owner_permission': {
              'threshold': 1,
              'keys': [
                {'address': body['address'], 'weight': 1}
              ]
            }
          };
        case '/wallet/createtransaction':
          nodeAmount = body['amount'] as int;
          final raw = jsonDecode(jsonEncode(tronTx()['rawData']))
              as Map<String, dynamic>;
          raw['expiration'] = '1791849660000';
          raw['contract'][0]['parameter']['value']['amount'] =
              nodeAmount.toString();
          result = {
            'raw_data': raw,
            'raw_data_hex':
                '$prefix${nodeAmount.toRadixString(16).padLeft(2, '0')}7080a8bc949334'
          };
        case '/wallet/gettransactioninfobyid':
        case '/wallet/gettransactionbyid':
          result = {};
        case '/wallet/broadcasttransaction':
          sent++;
          sentRaw = body['raw_data_hex'] as String;
          result = {'result': true, 'txid': body['txID']};
        default:
          throw StateError('Unexpected ${r.url}');
      }
      return http.Response(jsonEncode(result), 200);
    });
    final online = WalletSigningEngine(client: client, now: () => now);
    final request = await online.prepareTransactions(
        network: tron,
        sender: address,
        actions: List.generate(
            20,
            (i) => {
                  'type': 'nativeTransfer',
                  'to': receiver,
                  'amount': '${i + 1}'
                }));
    expect(request.transactions.length, 20);
    for (final tx in request.transactions) {
      final raw = tx['rawData'] as Map;
      expect(raw['expiration'], '1791850500000');
      expect(raw['timestamp'], '1791849600000');
      expect(raw['ref_block_bytes'], '1234');
      expect(raw['ref_block_hash'], '1111111111111111');
    }
    final cold = WalletSigningEngine(
        client: MockClient(
            (_) => throw StateError('Offline signer must not access RPC')),
        now: () => now.add(const Duration(minutes: 2)));
    final signed = cold.signTransactions(
        request: request, privateKeyHex: key, expectedNetwork: tron);
    expect(signed.transactions.length, 20);
    expect(signed.transactions.first['rawDataHex'],
        request.transactions.first['rawDataHex']);
    await online.broadcastTransaction(result: signed, network: tron);
    expect(sent, 1);
    expect(sentRaw, signed.transactions.first['rawDataHex']);
    final tooLate =
        WalletSigningEngine(now: () => now.add(const Duration(minutes: 16)));
    expect(
        () => tooLate.signTransactions(
            request: request, privateKeyHex: key, expectedNetwork: tron),
        throwsA(isA<FormatException>()));
  });
}
