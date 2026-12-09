import 'dart:convert';

import 'package:bitcoin_base/bitcoin_base.dart';
import 'package:test/test.dart';
import 'package:http/testing.dart';
import 'package:nabox_offline_signer/nabox_offline_signer.dart';

const _keyHex =
    '0000000000000000000000000000000000000000000000000000000000000001';
const _otherKeyHex =
    '0000000000000000000000000000000000000000000000000000000000000002';
const _btc = WalletToolNetwork(
    chain: 'BTC',
    name: 'Bitcoin',
    family: 'btc',
    networkId: 'btc:mainnet',
    nativeSymbol: 'BTC',
    decimals: 8);

final _key = ECPrivate.fromHex(_keyHex);
final _address = _key.getPublic().toSegwitAddress();
final _sender = _address.toAddress(BitcoinNetwork.mainnet);
final _other = ECPrivate.fromHex(_otherKeyHex).getPublic().toAddress();

/// A coin of 50,000 sats paid to [_sender], and a PSBT that spends it:
/// 30,000 to another address, 19,000 back, 1,000 fee.
({BtcTransaction previous, String psbt}) _fixture({String marker = '21'}) {
  final previous = BtcTransaction(
    inputs: [TxInput(txId: marker * 32, txIndex: 0)],
    outputs: [
      TxOutput(
          amount: BigInt.from(50000), scriptPubKey: _address.toScriptPubKey())
    ],
  );
  final builder = PsbtBuilderV0.create()
    ..addInput(PsbtTransactionInput.witnessV0(
        outIndex: 0,
        txId: previous.txId(),
        amount: BigInt.from(50000),
        scriptPubKey: _address.toScriptPubKey()))
    ..addOutput(
        PsbtTransactionOutput(amount: BigInt.from(30000), address: _other))
    ..addOutput(
        PsbtTransactionOutput(amount: BigInt.from(19000), address: _address));
  return (previous: previous, psbt: builder.toHex());
}

String _request(({BtcTransaction previous, String psbt}) f,
        {Map<String, String>? previous,
        BtcPsbtSignOptions options = const BtcPsbtSignOptions()}) =>
    WalletBtcPsbt.encode(
        psbts: [f.psbt],
        options: [options],
        previous: previous ?? {f.previous.txId(): f.previous.serialize()});

void main() {
  test('both peers read what the PSBT spends from verified previous coins', () {
    final f = _fixture();
    final request = WalletBtcPsbt.decode(_request(f));
    final summary = request.summaries(_btc, sender: _sender).single;
    expect(summary.spent, BigInt.from(50000));
    expect(summary.fee, BigInt.from(1000));
    expect(summary.mixed, isFalse);
    expect(summary.outputs.map((o) => (o.change, o.satoshis)), [
      (false, BigInt.from(30000)),
      (true, BigInt.from(19000)),
    ]);
    expect(summary.outputs.first.address,
        _other.toAddress(BitcoinNetwork.mainnet));

    final review = request
        .reviews(_btc, sender: _sender, publicKeyHex: _key.getPublic().toHex())
        .single;
    expect(review.fee, 1000);
    expect(review.inputs.single.walletOwned, isTrue);
  });

  test('a PSBT in which this account signs nothing is refused at review', () {
    final theirs = BtcTransaction(
      inputs: [TxInput(txId: '55' * 32, txIndex: 0)],
      outputs: [
        TxOutput(
            amount: BigInt.from(50000),
            scriptPubKey: _other.toScriptPubKey())
      ],
    );
    final psbt = (PsbtBuilderV0.create()
          ..addInput(PsbtTransactionInput.legacy(
              outIndex: 0, txId: theirs.txId(), nonWitnessUtxo: theirs))
          ..addOutput(PsbtTransactionOutput(
              amount: BigInt.from(49000), address: _address)))
        .toHex();
    final request = WalletBtcPsbt.decode(WalletBtcPsbt.encode(
        psbts: [psbt],
        options: [const BtcPsbtSignOptions()],
        previous: {theirs.txId(): theirs.serialize()}));
    // Readable, so both peers can inspect what it is...
    expect(request.summaries(_btc, sender: _sender).single.mixed, isTrue);
    // ...but there is nothing here for this account to sign.
    expect(
        () => request.reviews(_btc,
            sender: _sender, publicKeyHex: _key.getPublic().toHex()),
        throwsA(isA<FormatException>()));
  });

  test('a previous transaction that is not the input\'s is refused', () {
    final f = _fixture();
    final forged = _fixture(marker: '33').previous;
    // The forged coin claims the real input's ID.
    final request = WalletBtcPsbt.decode(
        _request(f, previous: {f.previous.txId(): forged.serialize()}));
    expect(() => request.summaries(_btc, sender: _sender),
        throwsA(isA<FormatException>()));
    // Exactly the previous transactions the inputs name.
    expect(
        () => WalletBtcPsbt.decode(_request(f, previous: {
              f.previous.txId(): f.previous.serialize(),
              forged.txId(): forged.serialize(),
            })),
        throwsA(isA<FormatException>()));
  });

  test('a request cannot carry its own review binding', () {
    final f = _fixture();
    final text = jsonDecode(_request(f)) as Map<String, dynamic>;
    (text['options'] as List).first[btcReviewDigestOptionKey] = 'aa' * 32;
    expect(() => WalletBtcPsbt.decode(jsonEncode(text)),
        throwsA(isA<FormatException>()));
  });

  test('offline signer signs; online coordinator accepts only matching PSBT',
      () {
    final engine =
        WalletSigningEngine(client: MockClient((_) => throw StateError('net')));
    final f = _fixture();
    final text = _request(f);
    expect(engine.signsMessageScheme(_btc, WalletBtcPsbt.scheme), isTrue);
    // Not a scheme a person picks for a message of their own.
    expect(engine.messageSchemes(_btc), isNot(contains(WalletBtcPsbt.scheme)));
    final request = engine.prepareMessage(
        network: _btc,
        sender: _sender,
        scheme: WalletBtcPsbt.scheme,
        text: text);
    final result = engine.signMessage(message: request, privateKeyHex: _keyHex);
    expect(engine.verifyMessage(result), isTrue);
    final signed = WalletBtcPsbt.decode(text)
        .signed(result.payload['signature'] as String)!;
    expect(PsbtBuilder.fromHex(signed.single).indexFinalized(0), isTrue);
    expect(BtcDappSigner.psbtUnsignedTransaction(signed.single),
        BtcDappSigner.psbtUnsignedTransaction(f.psbt));

    // A signed PSBT for another transaction is not this request's result.
    final other = _fixture(marker: '44').psbt;
    final forged = WalletSigningPacket.create(
        kind: WalletSigningPacketKind.messageResult,
        network: _btc,
        sender: result.sender,
        scheme: result.scheme,
        payload: {
          ...result.payload,
          'signature': jsonEncode([other])
        },
        requestId: result.requestId,
        createdAt: result.createdAt);
    expect(engine.verifyMessage(forged), isFalse);
  });

  test('another account\'s key signs nothing', () {
    final engine =
        WalletSigningEngine(client: MockClient((_) => throw StateError('net')));
    final request = engine.prepareMessage(
        network: _btc,
        sender: _sender,
        scheme: WalletBtcPsbt.scheme,
        text: _request(_fixture()));
    expect(
        () => engine.signMessage(message: request, privateKeyHex: _otherKeyHex),
        throwsA(anything));
  });
}
