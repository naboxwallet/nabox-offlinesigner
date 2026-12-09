import 'dart:convert';

import 'package:bitcoin_base/bitcoin_base.dart';
import 'package:test/test.dart';
import 'package:http/http.dart' as http;
import 'package:http/testing.dart';
import 'package:nabox_offline_signer/nabox_offline_signer.dart';

// Public synthetic test vectors, never a wallet read from a device or storage.
const fixtureKey =
    '0000000000000000000000000000000000000000000000000000000000000001';
final fixturePublic = WalletUtxoCodec.privateKey(fixtureKey).getPublic();
WalletToolNetwork network(String family) => WalletToolNetwork(
    chain: family.toUpperCase(),
    name: family,
    family: family,
    networkId: '$family:mainnet',
    nativeSymbol: family.toUpperCase(),
    decimals: family == 'tbc' ? 6 : 8,
    rpcUrl: const {'btc', 'ltc', 'doge'}.contains(family)
        ? 'https://fixture.invalid/v1/$family/main'
        : 'https://fixture.invalid');
String owner(WalletToolNetwork n, {String kind = 'p2pkh'}) {
  if (n.family == 'fch') {
    return SignerAddresses.fch(fixtureKey);
  }
  final address = switch (kind) {
    'p2wpkh' => fixturePublic.toSegwitAddress(),
    'p2sh-p2wpkh' => fixturePublic.toP2wpkhInP2sh(),
    'p2tr' => fixturePublic.toTaprootAddress(),
    _ => fixturePublic.toAddress()
  };
  return address.toAddress(WalletUtxoCodec.baseNetwork(n));
}

String funding(WalletToolNetwork n, String sender,
        {int amount = 100000000, int salt = 1}) =>
    BtcTransaction(
        version: n.family == 'tbc' ? const [10, 0, 0, 0] : const [2, 0, 0, 0],
        inputs: [
          TxInput(
              txId: salt.toRadixString(16).padLeft(64, '0'),
              txIndex: 0,
              scriptSig: Script(script: ['01']))
        ],
        outputs: [
          TxOutput(
              amount: BigInt.from(amount),
              scriptPubKey: WalletUtxoCodec.address(n, sender).script)
        ]).serialize();

class Fixture {
  Fixture(this.n, this.sender, {int value = 100000000}) {
    raw = funding(n, sender, amount: value);
    txid = WalletUtxoCodec.transactionId(n, raw);
    client = MockClient(reply);
    engine = WalletUtxoSigningEngine(
        client: client, now: () => DateTime.utc(2026, 10, 18));
  }
  final WalletToolNetwork n;
  final String sender;
  late String raw, txid;
  late MockClient client;
  late WalletUtxoSigningEngine engine;
  int writes = 0, reads = 0;

  /// The node's reported medium fee rate, base units per kilobyte.
  int feePerKb = 1000;
  bool spent = false, protected = false, foreignPrevious = false;
  final Map<String, String> published = {};
  Future<http.Response> reply(http.Request r) async {
    final p = r.url.path;
    if (r.method == 'GET') {
      reads++;
      if (p.endsWith('/main/') || p.endsWith('/main')) {
        return json({
          'name': '${n.family.toUpperCase()}.main',
          'medium_fee_per_kb': feePerKb
        });
      }
      if (p.contains('/addrs/')) {
        return json({
          'txrefs': spent
              ? []
              : [
                  {
                    'tx_hash': txid,
                    'tx_output_n': 0,
                    'confirmations': 10,
                    'hasInscriptions': protected
                  }
                ]
        });
      }
      if (p.contains('/txs/')) {
        final id = p.split('/').last;
        if (id == txid) {
          return json(
              {'hex': foreignPrevious ? funding(n, sender, salt: 2) : raw});
        }
        if (published.containsKey(id)) {
          return json({'hex': published[id], 'hash': id, 'confirmations': 0});
        }
        return http.Response('missing', 404);
      }
      if (p.endsWith('/cashValid')) {
        return json({
          'code': 0,
          'got': spent ? 0 : 1,
          'total': spent ? 0 : 1,
          'bestHeight': 20000,
          'data': spent
              ? []
              : [
                  {
                    'birthTxId': txid,
                    'birthIndex': 0,
                    'birthHeight': 100,
                    'owner': sender,
                    'type': 'P2PKH',
                    'valid': true
                  }
                ]
        });
      }
      if (p.endsWith('/txByIds')) {
        final id = r.url.queryParameters['ids'];
        return id == txid
            ? json({
                'code': 0,
                'data': {
                  txid: {'rawTx': raw, 'height': 100}
                }
              })
            : published[id] != null
                ? json({
                    'code': 0,
                    'data': {
                      id: {'rawTx': published[id], 'height': 0}
                    }
                  })
                : json({'code': 0, 'data': {}});
      }
      if (p.contains('/utxo/address/')) {
        return json({
          'data': {
            'utxos': spent
                ? []
                : [
                    {'txid': txid, 'index': 0}
                  ]
          }
        });
      }
      if (p.contains('/txraw/txid/')) {
        final id = p.split('/').last;
        return id == txid
            ? json({
                'data': {'txraw': raw}
              })
            : published[id] != null
                ? json({
                    'data': {'txraw': published[id]}
                  })
                : http.Response('missing', 404);
      }
      if (p.contains('/history/address/')) {
        return json({
          'data': {
            'history_list': published.keys
                .map((id) => {'txid': id, 'confirmations': 3, 'height': 1234})
                .toList()
          }
        });
      }
    }
    if (r.method == 'POST' && n.family == 'bch') {
      final body = jsonDecode(r.body) as Map;
      final method = body['method'];
      if (method == 'getblockchaininfo') return rpc({'chain': 'main'});
      if (method == 'getaddressutxos') {
        return rpc(spent
            ? []
            : [
                {'txid': txid, 'outputIndex': 0}
              ]);
      }
      if (method == 'getrawtransaction') {
        final id = body['params'][0];
        final known = id == txid ? raw : published[id];
        return known == null
            ? http.Response('missing', 404)
            : body['params'][1] == true
                ? rpc({'txid': id, 'hex': known, 'confirmations': 0})
                : rpc(known);
      }
    }
    writes++;
    final body = jsonDecode(r.body) as Map;
    final signed = (body['tx'] ??
        body['txraw'] ??
        body['params']?[0] ??
        body['fcdsl']?['other']?['rawTx']) as String;
    final hash = WalletUtxoCodec.transactionId(n, signed);
    published[hash] = signed;
    spent = true;
    if (n.family == 'bch') return rpc(hash);
    if (n.family == 'fch') return json({'code': 0, 'data': hash});
    if (n.family == 'tbc') {
      return json({
        'data': {'txid': hash}
      });
    }
    return json({
      'tx': {'hash': hash}
    });
  }

  http.Response json(Object body) => http.Response(jsonEncode(body), 200,
      headers: {'content-type': 'application/json'});
  http.Response rpc(Object? value) =>
      json({'jsonrpc': '2.0', 'id': 1, 'result': value});
  Future<WalletSigningPacket> prepare(
          {bool sendAll = false,
          String? publicKeyHex,
          Set<String> excluded = const {}}) =>
      engine.prepareTransactions(
          network: n,
          sender: sender,
          publicKeyHex: publicKeyHex,
          excludedOutpoints: excluded,
          actions: [
            {
              'type': 'nativeTransfer',
              'to': sender,
              'amount': sendAll ? '0' : '1000000',
              if (sendAll) 'sendAll': true,
              if (n.family == 'btc') 'nativeOnlyAcknowledged': true
            }
          ]);
}

WalletSigningPacket mutate(WalletSigningPacket p, Map<String, dynamic> tx) =>
    WalletSigningPacket.create(
        kind: p.kind,
        network: p.network,
        sender: p.sender,
        scheme: p.scheme,
        payload: {
          ...p.payload,
          'transactions': [tx]
        },
        requestId: p.requestId,
        createdAt: p.createdAt);

/// A request as builds before replacement signalling made it: every sequence
/// is final and `replaceable` is false. Such originals still exist in saved
/// tasks and must keep reviewing and signing exactly as before.
WalletSigningPacket legacyRequest(WalletSigningPacket p) {
  final n = p.network, t = Map<String, dynamic>.from(p.transactions.single);
  final script = WalletUtxoCodec.address(n, p.sender).script;
  final inputs = [
    for (final i in t['inputs'] as List)
      WalletUtxoCodec.input(n,
          raw: (i as Map)['previousRaw'] as String,
          txid: i['txid'] as String,
          vout: i['vout'] as int,
          senderScript: script)
  ];
  final outputs = [
    for (final o in t['outputs'] as List)
      TxOutput(
          amount: BigInt.parse((o as Map)['amount'] as String),
          scriptPubKey: Script.deserialize(
              bytes: WalletUtxoCodec.bytes(o['scriptPubKey'] as String)))
  ];
  return mutate(p, {
    ...t,
    'replaceable': false,
    'unsignedRaw': WalletUtxoCodec.unsigned(n, inputs, outputs).serialize()
  });
}

void main() {
  test(
      'new BTC and DOGE requests signal replacement; LTC and the other chains stay final; older final requests still review and sign',
      () async {
    for (final family in ['btc', 'ltc', 'doge', 'bch', 'fch', 'tbc']) {
      final n = network(family),
          f = Fixture(n, owner(n)),
          p = await f.prepare(),
          t = p.transactions.single;
      final signals = family == 'btc' || family == 'doge';
      expect(t['replaceable'], signals, reason: family);
      final tx = WalletUtxoCodec.parse(t['unsignedRaw'] as String);
      expect(WalletUtxoCodec.transactionSignals(tx), signals, reason: family);
      expect(tx.inputs.map(WalletUtxoCodec.sequenceOf).toSet(),
          {signals ? 0xfffffffd : 0xffffffff},
          reason: family);
      // A request that claims to signal on a chain that never does is refused.
      if (!signals) {
        expect(
            () => f.engine.reviewTransactions(
                mutate(p, {...t, 'replaceable': true}),
                expectedNetwork: n),
            throwsFormatException,
            reason: family);
      }
      // Older requests (final sequences) remain valid on every chain.
      final old = legacyRequest(p);
      expect(old.transactions.single['replaceable'], isFalse);
      final signed = f.engine.signTransactions(
          request: old, privateKeyHex: fixtureKey, expectedNetwork: n);
      expect(f.engine.verifyTransactions(signed, expectedNetwork: n), signed);
      if (signals) {
        // The signalling and final plans have different bytes and hashes.
        expect(old.transactions.single['unsignedRaw'],
            isNot(t['unsignedRaw']));
      }
    }
  });
  test('the signalling BTC request signs, verifies and rebuilds exactly',
      () async {
    final n = network('btc'),
        f = Fixture(n, owner(n)),
        p = await f.prepare();
    final signed = f.engine.signTransactions(
        request: p, privateKeyHex: fixtureKey, expectedNetwork: n);
    final raw = signed.transactions.single['rawSigned'] as String;
    expect(
        WalletUtxoCodec.parse(raw).inputs.map(WalletUtxoCodec.sequenceOf),
        everyElement(0xfffffffd));
    // A signature over the final plan cannot be passed off for the signalling one.
    final old = f.engine.signTransactions(
        request: legacyRequest(p), privateKeyHex: fixtureKey, expectedNetwork: n);
    expect(
        () => f.engine.verifyTransactions(
            mutate(signed, {
              ...signed.transactions.single,
              'rawSigned': old.transactions.single['rawSigned'],
              'transactionHash': old.transactions.single['transactionHash']
            }),
            expectedNetwork: n),
        throwsFormatException);
  });
  test(
      'replacement mode is decided per chain and, on DOGE, from the original\'s own bytes',
      () async {
    final btc = network('btc'),
        doge = network('doge'),
        ltc = network('ltc');
    expect(WalletUtxoCodec.replacementMode(btc), WalletReplacementMode.full);
    expect(WalletUtxoCodec.replacementMode(ltc),
        WalletReplacementMode.conflictOnly);
    final signalling = await Fixture(doge, owner(doge)).prepare();
    final final_ = legacyRequest(signalling);
    expect(
        WalletUtxoCodec.replacementMode(doge,
            unsignedRaw: signalling.transactions.single['unsignedRaw'] as String),
        WalletReplacementMode.full);
    expect(
        WalletUtxoCodec.replacementMode(doge,
            unsignedRaw: final_.transactions.single['unsignedRaw'] as String),
        WalletReplacementMode.conflictOnly);
    expect(WalletUtxoCodec.replacementMode(doge),
        WalletReplacementMode.conflictOnly);
    // LTC is conflict-only whatever the bytes say.
    expect(
        WalletUtxoCodec.replacementMode(ltc,
            unsignedRaw: signalling.transactions.single['unsignedRaw'] as String),
        WalletReplacementMode.conflictOnly);
  });
  test('BCH, FCH and TBC are pinned unsupported, each with a reason key',
      () {
    for (final family in ['bch', 'fch', 'tbc']) {
      final n = network(family);
      expect(WalletUtxoCodec.replacementMode(n), WalletReplacementMode.unsupported,
          reason: family);
      expect(
          WalletUtxoCodec.replacementMode(n,
              unsignedRaw: '02000000000000000000'),
          WalletReplacementMode.unsupported,
          reason: family);
      expect(WalletUtxoCodec.unsupportedReason(n), family);
      expect(WalletUtxoCodec.hasSpendEvidence(n), isFalse, reason: family);
    }
    for (final family in ['btc', 'ltc', 'doge']) {
      expect(WalletUtxoCodec.unsupportedReason(network(family)), isNull);
      expect(WalletUtxoCodec.hasSpendEvidence(network(family)), isTrue);
    }
  });
  test('finality depth is about an hour: LTC 24, DOGE 60, the rest six', () {
    expect({
      for (final f in ['btc', 'ltc', 'doge', 'bch', 'fch', 'tbc'])
        f: WalletUtxoCodec.finalityDepth(network(f))
    }, {'btc': 6, 'ltc': 24, 'doge': 60, 'bch': 6, 'fch': 6, 'tbc': 6});
  });
  test(
      'canonicalization accepts all-upper Bech32/CashAddr aliases and rejects mixed case without changing Base58',
      () {
    final btc = network('btc'), ltc = network('ltc'), bch = network('bch');
    for (final n in [btc, ltc]) {
      final lower = owner(n, kind: 'p2wpkh');
      expect(WalletUtxoSigningEngine.canonicalAddress(n, lower.toUpperCase()),
          lower);
      expect(
          () => WalletUtxoSigningEngine.canonicalAddress(
              n, '${lower.substring(0, 2).toUpperCase()}${lower.substring(2)}'),
          throwsFormatException);
    }
    final cash = owner(bch), prefixless = cash.split(':').last;
    expect(WalletUtxoSigningEngine.canonicalAddress(bch, cash.toUpperCase()),
        cash);
    expect(
        WalletUtxoSigningEngine.canonicalAddress(bch, prefixless.toUpperCase()),
        cash);
    expect(
        () => WalletUtxoSigningEngine.canonicalAddress(
            bch, 'bitcoincash:${prefixless.toUpperCase()}'),
        throwsFormatException);
    final base58 = owner(btc);
    expect(WalletUtxoSigningEngine.canonicalAddress(btc, base58), base58);
    expect(
        () =>
            WalletUtxoSigningEngine.canonicalAddress(btc, base58.toLowerCase()),
        throwsFormatException);
  });
  test(
      'FCH and BCH offline message signatures match BIP-137 reference vectors',
      () {
    const secret =
        '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef';
    for (final family in ['fch', 'bch']) {
      final n = network(family),
          sender = family == 'fch'
              ? 'FRxXCrXKHBcWs4PN376PRTu1JgDkzwab7J'
              : 'bitcoincash:qrwvj0ce256tfs05m8yznf4xcm4au4djaq4p46rlnq';
      final engine = WalletUtxoSigningEngine(
          client: MockClient((_) => throw StateError('offline')));
      final m = engine.prepareMessage(
          network: n,
          sender: sender,
          scheme: '$family-message',
          text: 'NOSP-1 ${family.toUpperCase()} vector');
      final signature = engine
          .signMessage(message: m, privateKeyHex: secret)
          .payload['signature'];
      expect(
          signature,
          family == 'fch'
              ? '20afbb28e7c3b2b2d40e8c8bc83f02023f49057200b35a11267504e7b193faa7516306ff9c0261a4312afb48a97bc16c38c89bd317300d6bd51425b54617047826'
              : 'H3189IeTtBT7eqOVGoqw4IL643FwKlhGlkxlecOPfYgTRLHgJn7gG2wbTvMhRcdXvZJLhgraIY8j/GXs/rFxo+U=');
    }
  });
  for (final kind in ['p2wpkh', 'p2tr']) {
    test(
        'BTC BIP322-simple $kind validates through independent offline verifier',
        () {
      final n = network('btc'), sender = owner(network('btc'), kind: kind);
      final engine = WalletUtxoSigningEngine(
          client: MockClient((_) => throw StateError('offline')));
      final m = engine.prepareMessage(
          network: n,
          sender: sender,
          scheme: 'btc-bip322-simple',
          text: 'public BIP322 fixture');
      final result = engine.signMessage(message: m, privateKeyHex: fixtureKey);
      expect(engine.verifyMessage(result), isTrue);
    });
  }
  test(
      'TBC v10 codec verifies reference signature and exact unsigned bytes',
      () async {
    final n = network('tbc'), sender = owner(n);
    const recipient = '1CUNEBjYrCn2y1SdiUMohaKUi4wpP326Lb';
    const id =
        '000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f';
    final inputs = [
      WalletUtxoInput(
          txid: id,
          vout: 1,
          amount: BigInt.from(100000),
          scriptPubKey: WalletUtxoCodec.address(n, sender).script.toHex(),
          previousRaw: '')
    ];
    final unsigned = WalletUtxoCodec.unsigned(n, inputs, [
      TxOutput(
          amount: BigInt.from(25000),
          scriptPubKey: WalletUtxoCodec.address(n, recipient).script),
      TxOutput(
          amount: BigInt.from(74200),
          scriptPubKey: WalletUtxoCodec.address(n, sender).script)
    ]);
    const reference =
        '0a000000011f1e1d1c1b1a191817161514131211100f0e0d0c0b0a09080706050403020100010000006a473044022010f4c65b56a556c8bae8425ff39921154e4780e0407f4551306d6f0a0006a00102206e8fdd4e2d149279ca0d0ecd9cdaf21baef6afc524edd4575aafdff1ba534b6141210279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798ffffffff02a8610000000000001976a9147dd65592d0ab2fe0d0257d571abf032cd9db93dc88acd8210100000000001976a914751e76e8199196d454941c45d1b3a323f1433bd688ac00000000';
    WalletUtxoCodec.verify(
        n, sender, unsigned, inputs, reference, fixturePublic.toHex());
    final signed = WalletUtxoCodec.sign(
        n, sender, unsigned, inputs, WalletUtxoCodec.privateKey(fixtureKey));
    // Different deterministic low-R nonce strategies are permitted by consensus;
    // the reference signature must verify against the same frozen preimage.
    WalletUtxoCodec.verify(
        n, sender, unsigned, inputs, signed, fixturePublic.toHex());
    expect(WalletUtxoCodec.transactionId(n, signed),
        isNot(WalletUtxoCodec.parse(signed).txId()),
        reason: 'TBC v10 hashes newTxHeader, not complete raw transaction');
  });
  for (final family in ['bch', 'fch']) {
    test('$family codec accepts independent reference signer signature', () {
      final n = network(family);
      const secret =
          '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef';
      final sender = family == 'fch'
          ? 'FRxXCrXKHBcWs4PN376PRTu1JgDkzwab7J'
          : 'bitcoincash:qrwvj0ce256tfs05m8yznf4xcm4au4djaq4p46rlnq';
      final script = WalletUtxoCodec.address(n, sender).script;
      final fee = family == 'fch' ? 219 : 1000;
      final inputs = [
        WalletUtxoInput(
            txid: 'aa' * 32,
            vout: 1,
            amount: BigInt.from(100000),
            scriptPubKey: script.toHex(),
            previousRaw: '')
      ];
      final unsigned = WalletUtxoCodec.unsigned(n, inputs, [
        TxOutput(amount: BigInt.from(50000), scriptPubKey: script),
        TxOutput(amount: BigInt.from(50000 - fee), scriptPubKey: script)
      ]);
      final signed = WalletUtxoCodec.sign(
          n, sender, unsigned, inputs, WalletUtxoCodec.privateKey(secret));
      WalletUtxoCodec.verify(n, sender, unsigned, inputs, signed,
          WalletUtxoCodec.privateKey(secret).getPublic().toHex());
    });
  }
  for (final family in ['btc', 'ltc', 'doge', 'bch', 'fch', 'tbc']) {
    test('$family native prepare, offline sign, review, verify and broadcast',
        () async {
      final n = network(family),
          f = Fixture(network(family), owner(network(family)));
      final request = await f.prepare();
      final before = f.reads;
      final result = f.engine.signTransactions(
          request: request, privateKeyHex: fixtureKey, expectedNetwork: n);
      expect(f.reads, before,
          reason: 'offline signing and verify must not access HTTP');
      expect(f.writes, 0);
      expect(f.engine.verifyTransactions(result, expectedNetwork: n),
          same(result));
      final a = f.engine.reviewTransactions(result, expectedNetwork: n).single;
      expect(a.type, 'utxoTransfer');
      expect(a.amount, '1000000');
      expect(a.nonce, isNull);
      expect(a.details['assetProtection'], 'unverified');
      var beforeBroadcast = 0;
      final hash = await f.engine.broadcastTransaction(
          result: result, network: n, beforeBroadcast: () => beforeBroadcast++);
      expect(hash, result.transactions.single['transactionHash']);
      expect(f.writes, 1);
      expect(beforeBroadcast, 1);
      // Exact bytes already published are recognized without another write.
      if (const {'btc', 'ltc', 'doge', 'bch'}.contains(family)) {
        expect(await f.engine.broadcastTransaction(result: result, network: n),
            hash);
        expect(f.writes, 1);
      }
    });
    test('$family message sign and verify offline', () {
      final n = network(family),
          f = Fixture(network(family), owner(network(family)));
      final scheme = f.engine.messageSchemes(n).first;
      final m = f.engine.prepareMessage(
          network: n,
          sender: f.sender,
          scheme: scheme,
          text: 'Offline signer synthetic vector');
      final signed =
          f.engine.signMessage(message: m, privateKeyHex: fixtureKey);
      expect(f.engine.verifyMessage(signed), isTrue);
      expect(f.reads, 0);
      expect(f.writes, 0);
      expect(
          f.engine
              .importMessageSignature(
                  network: n,
                  sender: f.sender,
                  scheme: scheme,
                  text: 'Offline signer synthetic vector',
                  signature: signed.payload['signature'] as String)
              .payload['signature'],
          signed.payload['signature']);
    });
  }
  for (final family in ['btc', 'ltc']) {
    for (final kind in ['p2wpkh', 'p2sh-p2wpkh', if (family == 'btc') 'p2tr']) {
      test('$family $kind observed address prepares without public key',
          () async {
        final n = network(family),
            f = Fixture(network(family), owner(network(family), kind: kind));
        final request = await f.prepare();
        expect(
            request.transactions.single.containsKey('publicKeyHex'), isFalse);
        final result = f.engine.signTransactions(
            request: request, privateKeyHex: fixtureKey, expectedNetwork: n);
        expect(f.engine.verifyTransactions(result, expectedNetwork: n),
            same(result));
      });
    }
  }
  test('BTC requires explicit native-only acknowledgement before preparation',
      () async {
    final n = network('btc'),
        f = Fixture(network('btc'), owner(network('btc')));
    await expectLater(
        f.engine.prepareTransactions(network: n, sender: f.sender, actions: [
          {'type': 'nativeTransfer', 'to': f.sender, 'amount': '1000'}
        ]),
        throwsFormatException);
    expect(f.writes, 0);
  });
  test(
      'offline BTC review refuses a packet with its native-asset acknowledgement removed',
      () async {
    final n = network('btc'),
        f = Fixture(network('btc'), owner(network('btc'))),
        p = await f.prepare();
    final tx = Map<String, dynamic>.from(p.transactions.single)
      ..remove('nativeOnlyAcknowledged');
    expect(() => f.engine.reviewTransactions(mutate(p, tx), expectedNetwork: n),
        throwsFormatException);
  });
  test(
      'BCH CashToken prevouts and TBC contract scripts cannot be spent as native coins',
      () async {
    for (final family in ['bch', 'tbc']) {
      final n = network(family),
          f = Fixture(network(family), owner(network(family)));
      final original = WalletUtxoCodec.parse(f.raw);
      f.raw = original.copyWith(outputs: [
        TxOutput(
            amount: BigInt.from(100000000),
            scriptPubKey: family == 'bch'
                ? WalletUtxoCodec.address(n, f.sender).script
                : Script(script: ['OP_RETURN', '01']),
            cashToken: family == 'bch'
                ? CashToken(
                    category: 'ab' * 32, amount: BigInt.one, bitfield: 0x10)
                : null)
      ]).serialize();
      f.txid = WalletUtxoCodec.transactionId(n, f.raw);
      await expectLater(f.prepare(), throwsFormatException);
      expect(f.writes, 0);
    }
  });
  test('native batches refuse duplicate spends even with a fresh outer digest',
      () async {
    final n = network('btc'),
        f = Fixture(network('btc'), owner(network('btc'))),
        p = await f.prepare();
    final tx = p.transactions.single;
    final doubleSpend = WalletSigningPacket.create(
        kind: p.kind,
        network: p.network,
        sender: p.sender,
        scheme: p.scheme,
        payload: {
          'transactions': [tx, tx],
          'transactionCount': 2
        });
    expect(() => f.engine.reviewTransactions(doubleSpend, expectedNetwork: n),
        throwsFormatException);
  });
  test(
      'high-S ECDSA malleation is rejected even when mathematical verification would pass',
      () async {
    final n = network('btc'),
        f = Fixture(network('btc'), owner(network('btc'))),
        p = await f.prepare();
    final result = f.engine.signTransactions(
        request: p, privateKeyHex: fixtureKey, expectedNetwork: n);
    final t = result.transactions.single,
        tx = WalletUtxoCodec.parse(t['rawSigned'] as String);
    final sig =
        WalletUtxoCodec.bytes(tx.inputs.single.scriptSig.script[0] as String);
    final sTag = 4 + sig[3],
        s = BigInt.parse(
            sig
                .sublist(sTag + 2, sig.length - 1)
                .map((b) => b.toRadixString(16).padLeft(2, '0'))
                .join(),
            radix: 16);
    final order = BigInt.parse(
        'fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141',
        radix: 16);
    var sHex = (order - s).toRadixString(16);
    if (sHex.length.isOdd) sHex = '0$sHex';
    var sBytes = WalletUtxoCodec.bytes(sHex).toList();
    if (sBytes.first & 128 != 0) sBytes = [0, ...sBytes];
    final r = sig.sublist(4, sTag),
        der = [
          0x30,
          4 + r.length + sBytes.length,
          2,
          r.length,
          ...r,
          2,
          sBytes.length,
          ...sBytes,
          1
        ];
    final signature =
        der.map((b) => b.toRadixString(16).padLeft(2, '0')).join();
    tx.inputs.single.scriptSig =
        Script(script: [signature, fixturePublic.toHex()]);
    final input = WalletUtxoCodec.input(n,
        raw: f.raw,
        txid: f.txid,
        vout: 0,
        senderScript: WalletUtxoCodec.address(n, f.sender).script);
    final digest = WalletUtxoCodec.digest(n, tx, [input], 0,
        WalletUtxoCodec.owned(n, f.sender, fixturePublic), fixturePublic);
    expect(
        fixturePublic.verifyDerSignature(
            digest: digest, signature: der.sublist(0, der.length - 1)),
        isTrue,
        reason:
            'ECDSA math accepts high-S; the transaction boundary must enforce low-S separately');
    final raw = tx.serialize();
    expect(
        () => f.engine.verifyTransactions(
            mutate(result, {
              ...t,
              'rawSigned': raw,
              'transactionHash': WalletUtxoCodec.transactionId(n, raw)
            }),
            expectedNetwork: n),
        throwsFormatException);
  });
  test(
      'fails closed on false raw previous tx, protected assets and reserved outpoints',
      () async {
    final n = network('btc'),
        f = Fixture(network('btc'), owner(network('btc')));
    f.foreignPrevious = true;
    await expectLater(f.prepare(), throwsFormatException);
    f.foreignPrevious = false;
    f.protected = true;
    await expectLater(f.prepare(), throwsFormatException);
    f.protected = false;
    await expectLater(f.prepare(excluded: {'${n.networkId}|${f.txid}|0'}),
        throwsFormatException);
    expect(f.writes, 0);
  });
  test('MAX is the exact selected input total less its displayed fee',
      () async {
    final f = Fixture(network('btc'), owner(network('btc')));
    final p = await f.prepare(sendAll: true),
        a = f.engine.reviewTransactions(await f.prepare(sendAll: true)).single;
    expect(p.transactions.single['outputs'], hasLength(1));
    expect(BigInt.parse(a.amount) + BigInt.parse(a.maximumFee),
        BigInt.from(100000000));
  });
  test(
      'offline review rejects modified amount, script, raw prevtx, fee or signing policy',
      () async {
    final n = network('btc'),
        f = Fixture(network('btc'), owner(network('btc'))),
        p = await f.prepare();
    final t = p.transactions.single;
    for (final patch in <Map<String, dynamic>>[
      {'amount': '99999'},
      {'fee': '99999'},
      {'sighash': '129'},
      // A BTC request signals; claiming otherwise no longer matches its bytes.
      {'replaceable': false},
      {'unsignedRaw': '00'},
      {'lockTime': '1'},
      {
        'inputs': [
          {...(t['inputs'] as List).single as Map, 'amount': '200000000'}
        ]
      },
      {
        'inputs': [
          {
            ...(t['inputs'] as List).single as Map,
            'previousRaw': funding(n, f.sender, salt: 3)
          }
        ]
      },
      {
        'outputs': [
          {...(t['outputs'] as List).first as Map, 'scriptPubKey': '51'}
        ]
      },
    ]) {
      expect(
          () => f.engine.reviewTransactions(mutate(p, {...t, ...patch}),
              expectedNetwork: n),
          throwsA(anything));
    }
  });
  test('signed byte/hash tampering is rejected before any write', () async {
    final n = network('btc'),
        f = Fixture(network('btc'), owner(network('btc'))),
        p = await f.prepare();
    final r = f.engine.signTransactions(
            request: p, privateKeyHex: fixtureKey, expectedNetwork: n),
        t = r.transactions.single;
    expect(
        () => f.engine.verifyTransactions(
            mutate(r, {...t, 'transactionHash': '00' * 32}),
            expectedNetwork: n),
        throwsFormatException);
    final raw = t['rawSigned'] as String;
    final changed = raw.replaceRange(raw.length - 2, raw.length, '01');
    expect(
        () => f.engine.verifyTransactions(
            mutate(r, {
              ...t,
              'rawSigned': changed,
              'transactionHash': WalletUtxoCodec.transactionId(n, changed)
            }),
            expectedNetwork: n),
        throwsFormatException);
    f.spent = true;
    expect((await f.engine.preflight(result: r, network: n)).canBroadcast,
        isFalse);
    expect(f.writes, 0);
  });
  test('packet chain units and wrong private key cannot be substituted',
      () async {
    final n = network('btc'),
        f = Fixture(network('btc'), owner(network('btc'))),
        p = await f.prepare();
    expect(
        () => f.engine.signTransactions(
            request: p,
            privateKeyHex: '02'.padLeft(64, '0'),
            expectedNetwork: n),
        throwsFormatException);
    expect(
        () => f.engine.reviewTransactions(p, expectedNetwork: network('ltc')),
        throwsFormatException);
  });

  test(
      'BTC replacement evidence requires configured external URL when primary endpoint lacks Esplora',
      () async {
    final v1Btc = network('btc'); // uses /v1/btc/main
    final noFallback = WalletUtxoSigningEngine(
      client: MockClient((_) async => throw StateError('unexpected network call')),
    );
    expect(noFallback.usesExternalEvidence(v1Btc), isFalse);
    await expectLater(
      noFallback.checkReplacementEvidence(v1Btc),
      throwsA(isA<WalletReplacementEvidenceUnavailable>()),
    );

    const customEvidence = 'https://esplora.fixture.invalid/api';
    final requestedUrls = <String>[];
    final withFallback = WalletUtxoSigningEngine(
      btcEvidenceUrl: customEvidence,
      client: MockClient((r) async {
        requestedUrls.add(r.url.toString());
        if (r.url.path == '/api/block-height/0') {
          return http.Response(WalletUtxoCodec.genesisHashes['btc']!, 200);
        }
        return http.Response('unexpected', 404);
      }),
    );
    expect(withFallback.usesExternalEvidence(v1Btc), isTrue);
    expect(withFallback.evidenceNetwork(v1Btc).rpcUrl, customEvidence);
    await withFallback.checkReplacementEvidence(v1Btc);
    expect(requestedUrls, ['https://esplora.fixture.invalid/api/block-height/0']);
  });

  test('BCH REST v2 routes through configured host or /v2 path without hardcoded vendors',
      () async {
    final seenPaths = <String>[];
    final client = MockClient((r) async {
      seenPaths.add('${r.method} ${r.url.host}${r.url.path}');
      if (r.url.path.endsWith('/blockchain/getBlockchainInfo')) {
        return http.Response(jsonEncode({'chain': 'main'}), 200);
      }
      if (r.url.path.endsWith('/rawtransactions/getRawTransaction')) {
        return http.Response(
          jsonEncode({
            'error':
                'No such mempool or blockchain transaction. Use gettransaction for wallet transactions.',
          }),
          400,
        );
      }
      return http.Response('not found', 404);
    });
    const bchCustom = WalletToolNetwork(
      chain: 'BCH',
      name: 'Bitcoin Cash',
      family: 'bch',
      networkId: 'bch:mainnet',
      nativeSymbol: 'BCH',
      decimals: 8,
      rpcUrl: 'https://bch-node.fixture.invalid/rest',
    );
    final ds = WalletUtxoDataSource(
      client: client,
      bchRestHosts: const {'bch-node.fixture.invalid'},
    );
    await ds.checkNetwork(bchCustom);
    expect(await ds.previousRawOrNull(bchCustom, '11' * 32), isNull);
    expect(seenPaths, [
      'GET bch-node.fixture.invalid/rest/blockchain/getBlockchainInfo',
      'POST bch-node.fixture.invalid/rest/rawtransactions/getRawTransaction',
    ]);
  });
}
