import 'package:bitcoin_base/bitcoin_base.dart';
import 'package:test/test.dart';

import 'wallet_utxo_signing_engine_test.dart' as fixture;
import 'package:nabox_offline_signer/nabox_offline_signer.dart';

/// Nodes do not compare declared fee rates. They compare what each transaction
/// pays with its real virtual size (BIP125 rules 3, 4 and 6), so the minimum a
/// replacement must pay is judged on real fees and sizes, with a size that the
/// replaced transactions cannot be smaller than and the candidate cannot exceed.
///
/// The numbers asserted here were first computed by an independent model of
/// the same rules written separately from the SDK codec.
void main() {

  String address(String key, String kind, [WalletToolNetwork? net]) {
    final pub = ECPrivate.fromHex(key).getPublic();
    final network = net == null
        ? BitcoinNetwork.mainnet
        : WalletUtxoCodec.baseNetwork(net);
    return switch (kind) {
      'p2wpkh' => pub.toSegwitAddress().toAddress(network),
      'p2tr' => pub.toTaprootAddress().toAddress(network),
      _ => pub.toAddress().toAddress(network),
    };
  }

  const otherKey =
      '0000000000000000000000000000000000000000000000000000000000000007';

  /// Satoshis per kvB, rounded down: how a node's CFeeRate compares.
  int perKilo(BigInt fee, int vsize) => (fee * BigInt.from(1000) ~/ BigInt.from(vsize)).toInt();

  int paid(WalletSigningPacket p) =>
      int.parse(p.transactions.single['fee'] as String);

  /// The exact virtual size of signed bytes, from the bytes alone.
  int actualVsize(WalletSigningPacket signed) => WalletUtxoCodec.signedVirtualSize(
      WalletUtxoCodec.parse(signed.transactions.single['rawSigned'] as String));

  /// What a node would decide, on the real signed bytes of both sides.
  void expectNodeAccepts(WalletSigningPacket originalSigned,
      WalletSigningPacket candidateSigned, int incrementalPerByte,
      {String? reason}) {
    final oldFee = paid(originalSigned), newFee = paid(candidateSigned);
    final oldSize = actualVsize(originalSigned),
        newSize = actualVsize(candidateSigned);
    expect(newFee, greaterThanOrEqualTo(oldFee),
        reason: 'rule 3 ${reason ?? ''}');
    expect(newFee - oldFee, greaterThanOrEqualTo(incrementalPerByte * newSize),
        reason: 'rule 4 ${reason ?? ''}');
    expect(perKilo(BigInt.from(newFee), newSize),
        greaterThan(perKilo(BigInt.from(oldFee), oldSize)),
        reason: 'rule 6 ${reason ?? ''}');
  }

  WalletSigningPacket sign(fixture.Fixture f, WalletSigningPacket request) =>
      f.engine.signTransactions(
          request: request,
          privateKeyHex: fixture.fixtureKey,
          expectedNetwork: request.network);

  Future<WalletSigningPacket> originalWith(fixture.Fixture f, String to,
      {BigInt? amount, bool sendAll = false}) {
    return f.engine.prepareTransactions(
        network: f.n,
        sender: f.sender,
        actions: [
          {
            'type': 'nativeTransfer',
            'to': to,
            'amount': sendAll ? '0' : '${amount ?? BigInt.from(1000000)}',
            if (sendAll) 'sendAll': true,
            if (f.n.family == 'btc') 'nativeOnlyAcknowledged': true
          }
        ]);
  }

  WalletSigningPacket candidateAt(fixture.Fixture f, WalletSigningPacket original,
          String destination, BigInt amount, int rate,
          {List<WalletSigningPacket> family = const []}) =>
      f.engine.prepareBtcReplacementCandidate(
          original: original,
          destination: destination,
          amount: amount,
          feeRate: rate,
          family: family);

  group('the review\'s send-max example', () {
    // One P2WPKH coin of 100,000 sat sent in full at 20 sat/vB: fee 3,340, one
    // output, really 110 vB, so 30.4 sat/vB. A candidate that pays 50,000 has a
    // change output and weighs 141 vB. 21 sat/vB (fee 3,507) is only 24.9 sat/vB
    // by its real size and nodes refuse it; the real minimum is 26.
    late fixture.Fixture f;
    late WalletSigningPacket original;
    late String recipient;
    final partial = BigInt.from(50000);

    setUp(() async {
      final n = fixture.network('btc');
      final sender = fixture.owner(n, kind: 'p2wpkh');
      f = fixture.Fixture(n, sender, value: 100000)..feePerKb = 20000;
      addTearDown(f.client.close);
      recipient = address(otherKey, 'p2wpkh');
      original = await originalWith(f, recipient, sendAll: true);
    });

    test('the original is what the example says', () {
      final tx = original.transactions.single;
      expect(tx['fee'], '3340');
      expect(tx['feeRate'], '20');
      expect(tx['outputs'], hasLength(1));
    });

    test('the minimum for a partial payment is 26, not 21', () {
      final floor = f.engine.replacementFeeFloor(original,
          destination: recipient, amount: partial)!;
      expect(floor.minimumRate, 26);
      expect(floor.minimumFee, BigInt.from(4342));
      expect(floor.highestRate, 20);
      for (final rate in [20, 21, 25]) {
        expect(
            () => candidateAt(f, original, recipient, partial, rate),
            throwsA(isA<WalletReplacementFeeTooLow>()
                .having((e) => e.minimumRate, 'minimumRate', 26)
                .having((e) => e.minimumFee, 'minimumFee', BigInt.from(4342))),
            reason: 'declared rate $rate');
      }
    });

    test('26 is accepted by the real bytes and 21 would not have been', () {
      final candidate = candidateAt(f, original, recipient, partial, 26);
      final signedOriginal = sign(f, original), signedCandidate = sign(f, candidate);
      expectNodeAccepts(signedOriginal, signedCandidate, 1);
      // The old rule's pick: the same shape paying 21 x 167 sat.
      final naive = BigInt.from(21 * 167);
      expect(
          perKilo(naive, actualVsize(signedCandidate)),
          lessThan(perKilo(BigInt.from(paid(signedOriginal)),
              actualVsize(signedOriginal))),
          reason: 'a node compares real sizes: 24.9 sat/vB against 30.4');
    });

    test('a signed copy of the original gives the same minimum', () {
      final signedOriginal = sign(f, original);
      final floor = f.engine.replacementFeeFloor(original,
          destination: recipient, amount: partial, family: [signedOriginal])!;
      expect(floor.minimumRate, 26);
    });

    test('the same amount cannot be paid at all: nothing is left for the bump',
        () {
      final sent = BigInt.parse(original.transactions.single['amount'] as String);
      expect(
          () => f.engine.replacementFeeFloor(original,
              destination: recipient, amount: sent),
          throwsA(isA<WalletReplacementUnaffordable>()));
      expect(
          () => candidateAt(f, original, recipient, sent, 20),
          throwsA(isA<WalletReplacementUnaffordable>()));
      // Higher than the coins can pay is still the plain shortage.
      expect(() => candidateAt(f, original, recipient, sent, 30),
          throwsA(isNot(isA<WalletReplacementUnaffordable>())));
    });

    test('a candidate that sends in full is smaller and needs less', () {
      // 1 output: 110 vB at most; the original was 110 vB at 3,340 sat.
      final floor = f.engine.replacementFeeFloor(original,
          destination: recipient, amount: BigInt.from(96000))!;
      expect(floor.minimumRate, greaterThanOrEqualTo(21));
      final candidate =
          candidateAt(f, original, recipient, BigInt.from(96000), floor.minimumRate);
      expectNodeAccepts(sign(f, original), sign(f, candidate), 1);
    });
  });

  group('a destination script larger than the original\'s', () {
    // P2WPKH to P2WPKH replaced by a payment to P2TR: the output is 12 bytes
    // larger, so adding 1 sat/vB to the declared rate is no longer enough.
    final n = fixture.network('btc');
    final sender = fixture.owner(n, kind: 'p2wpkh');
    final toWitness = address(otherKey, 'p2wpkh');
    final toTaproot = address(otherKey, 'p2tr');
    final amount = BigInt.from(1000000);

    for (final entry in {3: 4, 12: 14, 50: 55, 100: 110, 400: 438}.entries) {
      final rate = entry.key, expected = entry.value;
      test('original at $rate sat/vB: least rate $expected (the old rule said ${rate + 1})',
          () async {
        final f = fixture.Fixture(n, sender)..feePerKb = rate * 1000;
        addTearDown(f.client.close);
        final original = await originalWith(f, toWitness, amount: amount);
        expect(original.transactions.single['feeRate'], '$rate');
        final floor = f.engine.replacementFeeFloor(original,
            destination: toTaproot, amount: amount)!;
        expect(floor.minimumRate, expected);
        if (expected > rate + 1) {
          expect(
              () => candidateAt(f, original, toTaproot, amount, rate + 1),
              throwsA(isA<WalletReplacementFeeTooLow>()
                  .having((e) => e.minimumRate, 'minimumRate', expected)));
        }
        expect(() => candidateAt(f, original, toTaproot, amount, expected - 1),
            throwsA(isA<WalletReplacementFeeTooLow>()));
        final candidate = candidateAt(f, original, toTaproot, amount, expected);
        expectNodeAccepts(sign(f, original), sign(f, candidate), 1,
            reason: 'at $rate');
      });
    }

    test('a signed original that is exactly as large as assumed needs less',
        () async {
      final f = fixture.Fixture(n, sender)..feePerKb = 100000;
      addTearDown(f.client.close);
      final original = await originalWith(f, toWitness, amount: amount);
      final signed = sign(f, original);
      final unsigned = f.engine.replacementFeeFloor(original,
          destination: toTaproot, amount: amount)!;
      final exact = f.engine.replacementFeeFloor(original,
          destination: toTaproot, amount: amount, family: [signed])!;
      expect(unsigned.minimumRate, 110);
      expect(exact.minimumRate, lessThanOrEqualTo(unsigned.minimumRate));
      expect(exact.minimumRate, greaterThan(100));
      final candidate =
          candidateAt(f, original, toTaproot, amount, exact.minimumRate,
              family: [signed]);
      expectNodeAccepts(signed, sign(f, candidate), 1);
    });
  });

  group('DOGE pays to P2PKH at a high rate', () {
    // ECDSA signatures differ by a byte or two, so a P2PKH transaction's size
    // is not fixed: a bump of 10 koinu/B can fall below the original's real rate.
    final n = fixture.network('doge');
    final sender = fixture.owner(n);
    final amount = BigInt.from(50000000);
    const total = 5000000000;

    for (final entry in {1000: 1023, 100000: 102263}.entries) {
      final rate = entry.key, expected = entry.value;
      test('original at $rate koinu/B: least rate $expected', () async {
        final f = fixture.Fixture(n, sender, value: total)..feePerKb = rate * 1000;
        addTearDown(f.client.close);
        final original = await originalWith(f, sender, amount: amount);
        expect(original.transactions.single['feeRate'], '$rate');
        final floor = f.engine.replacementFeeFloor(original,
            destination: sender, amount: amount)!;
        expect(floor.minimumRate, expected);
        expect(() => candidateAt(f, original, sender, amount, rate + 10),
            throwsA(isA<WalletReplacementFeeTooLow>()));
        final candidate = candidateAt(f, original, sender, amount, expected);
        expectNodeAccepts(sign(f, original), sign(f, candidate), 10,
            reason: 'at $rate');
      });
    }

    test('the real signed bytes lower the minimum but never below the node\'s rule',
        () async {
      final f = fixture.Fixture(n, sender, value: total)..feePerKb = 100000000;
      addTearDown(f.client.close);
      final original = await originalWith(f, sender, amount: amount);
      final signed = sign(f, original);
      final exact = f.engine.replacementFeeFloor(original,
          destination: sender, amount: amount, family: [signed])!;
      expect(exact.minimumRate, lessThan(102263));
      expect(exact.minimumRate, greaterThan(100010));
      final candidate = candidateAt(f, original, sender, amount, exact.minimumRate,
          family: [signed]);
      expectNodeAccepts(signed, sign(f, candidate), 10);
      expect(
          () => candidateAt(f, original, sender, amount, exact.minimumRate - 1,
              family: [signed]),
          throwsA(isA<WalletReplacementFeeTooLow>()));
    });

    test('a one-byte shorter signature on the original defeats +10 koinu/B on real bytes',
        () async {
      // About one signature in 130 is 70 bytes rather than 71. The digest
      // depends on the payment amount, so searching amounts finds an original of
      // 224 vB and a candidate of 225 vB. At 100,000 koinu/B the old rule (the
      // original rate plus 10) then pays a lower feerate than the original
      // really did; the minimum is computed for the worst case and passes.
      final f = fixture.Fixture(n, sender, value: total)..feePerKb = 100000000;
      addTearDown(f.client.close);
      WalletSigningPacket? original, signedOriginal;
      for (var extra = 0; extra < 2000 && original == null; extra++) {
        final probe =
            await originalWith(f, sender, amount: amount + BigInt.from(extra));
        final signed = sign(f, probe);
        if (actualVsize(signed) == 224) {
          original = probe;
          signedOriginal = signed;
        }
      }
      expect(original, isNotNull);
      final replaced = original!, signedReplaced = signedOriginal!;
      WalletSigningPacket? signedCandidate;
      var candidateAmount = amount;
      for (var extra = 0; extra < 2000 && signedCandidate == null; extra++) {
        candidateAmount = amount + BigInt.from(extra);
        final floor = f.engine.replacementFeeFloor(replaced,
            destination: sender, amount: candidateAmount)!;
        final signed = sign(
            f, candidateAt(f, replaced, sender, candidateAmount, floor.minimumRate));
        if (actualVsize(signed) == 225) signedCandidate = signed;
      }
      expect(signedCandidate, isNotNull);
      expectNodeAccepts(signedReplaced, signedCandidate!, 10);
      const oldRulePick = 100010;
      final naiveFee = BigInt.from(oldRulePick * 247);
      expect(perKilo(naiveFee, 225),
          lessThanOrEqualTo(perKilo(BigInt.from(paid(signedReplaced)), 224)),
          reason: 'the declared-rate rule would be refused on these bytes');
      // The same original, known by its signed bytes (224 vB), also passes.
      final exact = f.engine.replacementFeeFloor(replaced,
          destination: sender,
          amount: candidateAmount,
          family: [signedReplaced])!;
      final candidate = candidateAt(
          f, replaced, sender, candidateAmount, exact.minimumRate,
          family: [signedReplaced]);
      expectNodeAccepts(signedReplaced, sign(f, candidate), 10);
    });

    test('a rate above what the coins can pay is unaffordable, not a bad rate',
        () async {
      final f = fixture.Fixture(n, sender, value: total)..feePerKb = 1000000000;
      addTearDown(f.client.close);
      final original = await originalWith(f, sender, amount: amount);
      expect(
          () => f.engine.replacementFeeFloor(original,
              destination: sender, amount: amount),
          throwsA(isA<WalletReplacementUnaffordable>()));
    });
  });

  group('the same shape that was enough before is still enough', () {
    final n = fixture.network('btc');
    final sender = fixture.owner(n, kind: 'p2wpkh');
    final amount = BigInt.from(1000000);

    // Where the minimum changed, the reason: the original was judged without
    // its signature, so its size is the smallest it could be (a P2WPKH
    // transaction of two outputs is 140 vB at the shortest signature, 141 at the
    // longest), and the candidate at the largest. A one-byte margin is 0.7%, so
    // it only moves the minimum once 0.7% of the rate is a whole unit.
    for (final entry in {3: 4, 100: 101, 1000: 1008}.entries) {
      final rate = entry.key, expected = entry.value;
      test('rate $rate: least ${expected == rate + 1 ? '$expected, as before' : '$expected (was ${rate + 1})'}',
          () async {
        final f = fixture.Fixture(n, sender)..feePerKb = rate * 1000;
        addTearDown(f.client.close);
        final original = await originalWith(f, address(otherKey, 'p2wpkh'), amount: amount);
        final floor = f.engine.replacementFeeFloor(original,
            destination: address(otherKey, 'p2wpkh'), amount: amount)!;
        expect(floor.minimumRate, expected);
        final candidate = candidateAt(
            f, original, address(otherKey, 'p2wpkh'), amount, expected);
        expectNodeAccepts(sign(f, original), sign(f, candidate), 1);
      });
    }

    test('with the signed original the minimum is exactly one more at any rate',
        () async {
      for (final rate in [3, 100, 1000]) {
        final f = fixture.Fixture(n, sender)..feePerKb = rate * 1000;
        addTearDown(f.client.close);
        final destination = address(otherKey, 'p2wpkh');
        final original = await originalWith(f, destination, amount: amount);
        final signed = sign(f, original);
        final floor = f.engine.replacementFeeFloor(original,
            destination: destination, amount: amount, family: [signed])!;
        // 71-byte signatures: 141 vB for both sides, so only the bump counts.
        expect(actualVsize(signed), 141);
        expect(floor.minimumRate, rate + 1, reason: 'rate $rate');
      }
    });
  });

  group('the bounds themselves', () {
    test('every real ECDSA signature is low-S and within 67 to 72 bytes',
        () {
      final order = BigInt.parse(
          'fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141',
          radix: 16);
      var longest = 0, shortest = 1000;
      for (var i = 1; i <= 300; i++) {
        final key = ECPrivate.fromHex(BigInt.from(i * 7919 + 13)
            .toRadixString(16)
            .padLeft(64, '0'));
        final digest = List<int>.generate(32, (j) => (i * 31 + j * 17) & 0xff);
        final hex = key.signECDSA(digest, sighash: 1);
        final bytes = List<int>.generate(
            hex.length ~/ 2, (j) => int.parse(hex.substring(j * 2, j * 2 + 2), radix: 16));
        // 0x30 len 0x02 lr R 0x02 ls S sighash
        final lr = bytes[3], ls = bytes[5 + lr];
        final s = BigInt.parse(
            bytes.sublist(6 + lr, 6 + lr + ls).map((b) => b.toRadixString(16).padLeft(2, '0')).join(),
            radix: 16);
        expect(s <= order >> 1, isTrue, reason: 'low-S, key $i');
        expect(lr, lessThanOrEqualTo(32), reason: 'the signer grinds r below 2^255');
        if (bytes.length > longest) longest = bytes.length;
        if (bytes.length < shortest) shortest = bytes.length;
      }
      expect(longest, lessThanOrEqualTo(WalletUtxoCodec.ecdsaSignatureLongest));
      expect(longest, 71, reason: 'with r ground low, 71 is the real maximum');
      expect(shortest, greaterThanOrEqualTo(WalletUtxoCodec.ecdsaSignatureShortest));
    });

    for (final family in ['btc', 'doge']) {
      for (final kind in family == 'btc'
          ? ['p2pkh', 'p2wpkh', 'p2sh-p2wpkh', 'p2tr']
          : ['p2pkh']) {
        test('$family $kind: the signed size lies between the bounds for 1 to 3 inputs and 1 or 2 outputs',
            () {
          final n = fixture.network(family);
          final sender = fixture.owner(n, kind: kind);
          final from = WalletUtxoCodec.address(n, sender);
          final key = WalletUtxoCodec.privateKey(fixture.fixtureKey);
          for (var count = 1; count <= 3; count++) {
            final inputs = <WalletUtxoInput>[
              for (var i = 0; i < count; i++)
                () {
                  final raw = fixture.funding(n, sender, salt: i + 1);
                  return WalletUtxoCodec.input(n,
                      raw: raw,
                      txid: WalletUtxoCodec.transactionId(n, raw),
                      vout: 0,
                      senderScript: from.script);
                }()
            ];
            for (final outputs in [1, 2]) {
              final plan = WalletUtxoCodec.unsigned(
                  n,
                  inputs,
                  [
                    for (var o = 0; o < outputs; o++)
                      TxOutput(amount: BigInt.from(1000000), scriptPubKey: from.script)
                  ],
                  replaceable: true);
              final signed = WalletUtxoCodec.parse(
                  WalletUtxoCodec.sign(n, sender, plan, inputs, key));
              final actual = WalletUtxoCodec.signedVirtualSize(signed);
              final lower = WalletUtxoCodec.virtualSizeLowerBound(plan, kind),
                  upper = WalletUtxoCodec.virtualSizeUpperBound(plan, kind);
              expect(actual, inInclusiveRange(lower, upper),
                  reason: '$kind $count in $outputs out');
              if (kind == 'p2tr') {
                expect(lower, upper, reason: 'a Schnorr signature is fixed');
                expect(actual, upper);
              }
              expect(actual, signed.getVSize(),
                  reason: 'matches the library\'s own virtual size');
            }
          }
        });
      }
    }

    test('signed bytes that do not belong to the plan are refused', () async {
      final n = fixture.network('btc');
      final sender = fixture.owner(n, kind: 'p2wpkh');
      final f = fixture.Fixture(n, sender)..feePerKb = 5000;
      addTearDown(f.client.close);
      final destination = address(otherKey, 'p2wpkh');
      final original = await originalWith(f, destination);
      final other = candidateAt(f, original, destination, BigInt.from(2000000), 9);
      final foreign = sign(f, other).transactions.single['rawSigned'];
      final tampered = fixture.mutate(sign(f, original), {
        ...sign(f, original).transactions.single,
        'rawSigned': foreign,
      });
      expect(
          () => f.engine.replacementFeeFloor(original,
              destination: destination,
              amount: BigInt.from(1000000),
              family: [tampered]),
          throwsFormatException);
    });
  });
}
