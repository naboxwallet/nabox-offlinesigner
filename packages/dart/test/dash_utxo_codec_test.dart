import 'package:bitcoin_base/bitcoin_base.dart';
import 'package:crypto/crypto.dart';
import 'package:test/test.dart';
import 'package:nabox_offline_signer/nabox_offline_signer.dart';

/// The Dash family of the native coin codec: identity, `X`/`7` addresses, the
/// transaction bytes it plans and signs, and what it deliberately does not do.
///
/// Public synthetic vectors only. The addresses were computed independently
/// with Base58Check (version 0x4c for P2PKH, 0x10 for P2SH) from the HASH160 of
/// the compressed secp256k1 generator, the public key of private key 1.
void main() {
  const keyOne =
      '0000000000000000000000000000000000000000000000000000000000000001';
  const keyTwo =
      '0000000000000000000000000000000000000000000000000000000000000002';
  const hash160OfKeyOne = '751e76e8199196d454941c45d1b3a323f1433bd6';
  const dashP2pkh = 'XmN7PQYWKn5MJFna5fRYgP6mxT2F7xpekE';
  const dashP2sh = '7SR1HCdG2m92eNGnUMUJrEJs4dSNyNWx1f';
  const p2shHash = '00112233445566778899aabbccddeeff00112233';

  WalletToolNetwork network({
    String chain = 'DASH',
    String? networkId,
    int decimals = 8,
    String? symbol,
  }) =>
      WalletToolNetwork(
        chain: chain,
        name: chain,
        family: chain.toLowerCase(),
        networkId: networkId ?? '${chain.toLowerCase()}:mainnet',
        nativeSymbol: symbol ?? chain.toUpperCase(),
        decimals: decimals,
        rpcUrl: 'https://fixture.invalid/v1/${chain.toLowerCase()}/main',
      );

  /// An output amount as the 8 little-endian bytes of a transaction.
  List<int> le64(int value) =>
      List.generate(8, (i) => (value >> (8 * i)) & 0xff);

  final dash = network();
  final keyOnePrivate = WalletUtxoCodec.privateKey(keyOne);

  setUp(() => WalletUtxoCodec.dashEnabled = true);
  tearDown(() => WalletUtxoCodec.dashEnabled = true);

  group('identity', () {
    test('dash is a UTXO family; its wire form needs the exact chain DASH', () {
      expect(WalletToolNetwork.utxoFamilies, contains('dash'));
      expect(dash.isUtxo, isTrue);

      final parsed = WalletToolNetwork.fromJson(dash.toJson());
      expect(parsed.isUtxo, isTrue);
      expect(parsed.sameNetwork(dash), isTrue);
      expect(parsed.rpcUrl, isNull);

      // `Dash` and `dash` read as the family, but the wire refuses them: a
      // request prepared under another spelling could not be read back.
      for (final chain in ['Dash', 'dash']) {
        expect(
            () =>
                WalletToolNetwork.fromJson({...dash.toJson(), 'chain': chain}),
            throwsFormatException,
            reason: chain);
      }
      expect(
          () => WalletToolNetwork.fromJson(
              {...dash.toJson(), 'networkId': 'dash:testnet'}),
          throwsFormatException);
      expect(
          () => WalletToolNetwork.fromJson({...dash.toJson(), 'decimals': 6}),
          throwsFormatException);
      // Never the same network as another UTXO chain.
      expect(dash.sameNetwork(network(chain: 'LTC')), isFalse);
    });

    test('the codec supports exactly the mainnet identity, flag on', () {
      expect(WalletUtxoCodec.supports(dash), isTrue);
      WalletUtxoCodec.network(dash);

      expect(WalletUtxoCodec.supports(network(chain: 'Dash')), isFalse);
      expect(WalletUtxoCodec.supports(network(networkId: 'dash:testnet')),
          isFalse);
      expect(WalletUtxoCodec.supports(network(decimals: 6)), isFalse);
      expect(WalletUtxoCodec.supports(network(symbol: 'DSH')), isFalse);
    });

    test('flag off: the codec supports nothing of Dash', () {
      WalletUtxoCodec.dashEnabled = false;

      expect(WalletUtxoCodec.supports(dash), isFalse);
      expect(() => WalletUtxoCodec.network(dash), throwsFormatException);
      expect(() => WalletUtxoCodec.address(dash, dashP2pkh),
          throwsFormatException);
      // The other UTXO chains are untouched by the Dash flag.
      expect(WalletUtxoCodec.supports(network(chain: 'LTC')), isTrue);
    });

    test('policy: dust, finality, replacement, spend evidence, messages', () {
      expect(WalletUtxoCodec.dust(dash), BigInt.from(546));
      expect(WalletUtxoCodec.finalityDepth(dash), 24);
      expect(WalletUtxoCodec.replacementMode(dash),
          WalletReplacementMode.unsupported);
      expect(WalletUtxoCodec.signalsReplacement(dash), isFalse);
      // No spender lookup exists for Dash, so no genesis is pinned (the map
      // doubles as the list of chains that have one).
      expect(WalletUtxoCodec.genesisHashes, isNot(contains('dash')));
      expect(WalletUtxoCodec.hasSpendEvidence(dash), isFalse);
      // Dash's message magic is not wired: no scheme, so no signature.
      expect(WalletUtxoCodec.messageSchemes(dash), isEmpty);
      expect(WalletUtxoCodec.messageSchemes(network(chain: 'LTC')), isNotEmpty);
    });
  });

  group('addresses', () {
    test('X is P2PKH, with the script of the key hash', () {
      final parsed = WalletUtxoCodec.address(dash, dashP2pkh);

      expect(parsed.kind, 'p2pkh');
      expect(parsed.address, dashP2pkh);
      expect(parsed.script.toHex(), '76a914${hash160OfKeyOne}88ac');
    });

    test('7 is P2SH: payable, with the script of the script hash', () {
      final parsed = WalletUtxoCodec.address(dash, dashP2sh);

      expect(parsed.kind, 'p2sh');
      expect(parsed.address, dashP2sh);
      expect(parsed.script.toHex(), 'a914${p2shHash}87');
    });

    test('a P2SH address is never one the wallet signs for', () {
      // Dash has no segwit: a 7 address must not be read as a wrapped key.
      expect(
          () =>
              WalletUtxoCodec.owned(dash, dashP2sh, keyOnePrivate.getPublic()),
          throwsFormatException);
    });

    test('the key must control a P2PKH sender', () {
      final owned =
          WalletUtxoCodec.owned(dash, dashP2pkh, keyOnePrivate.getPublic());
      expect(owned.address, dashP2pkh);

      final other = WalletUtxoCodec.privateKey(keyTwo).getPublic();
      expect(() => WalletUtxoCodec.owned(dash, dashP2pkh, other),
          throwsFormatException);
    });

    test('anything that is not a mainnet Dash address is refused', () {
      for (final address in [
        '1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH', // BTC P2PKH, same key hash
        '31hNT1M6Dn3PebjqCjooWrKD95c187fi2j', // BTC P2SH
        'LVuDpNCSSj6pQ7t9Pv6d6sUkLKoqDEVUnJ', // LTC
        'DFpN6QqFfUm3gKNaxN6tNcab1FArL9cZLE', // DOGE
        'yWziQMcwmKjRdzi7eWjwiQX8EjWcd6dSg6', // Dash testnet / regtest P2PKH
        '8eRpEXX8AJXf6fh3YcUGJc8Dx9DD57r8ys', // Dash testnet P2SH
        'bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4', // BTC bech32
        'XmN7PQYWKn5MJFna5fRYgP6mxT2F7xpekF', // checksum off by one
        ' $dashP2pkh',
        '$dashP2pkh ',
        '${dashP2pkh.substring(0, 33)}O', // 0/O/I/l are not Base58
        dashP2pkh.toLowerCase(),
        '',
        'X',
        '$dashP2pkh$dashP2pkh',
      ]) {
        expect(
            () => WalletUtxoCodec.address(dash, address), throwsFormatException,
            reason: address);
      }
    });

    test('the other UTXO chains refuse Dash addresses', () {
      for (final family in ['BTC', 'LTC', 'DOGE']) {
        final n = network(chain: family);
        for (final address in [dashP2pkh, dashP2sh]) {
          expect(
              () => WalletUtxoCodec.address(n, address), throwsFormatException,
              reason: '$family $address');
        }
      }
    });
  });

  group('the transaction it plans and signs', () {
    late WalletUtxoInput input;
    late BtcTransaction plan;
    late WalletUtxoAddress from;

    setUp(() {
      from = WalletUtxoCodec.address(dash, dashP2pkh);
      // A funding transaction paying 1 DASH to the sender.
      final funding = BtcTransaction(
        version: const [2, 0, 0, 0],
        inputs: [
          TxInput(
              txId: '01'.padLeft(64, '0'),
              txIndex: 0,
              scriptSig: Script(script: ['01']))
        ],
        outputs: [
          TxOutput(amount: BigInt.from(100000000), scriptPubKey: from.script)
        ],
      );
      final raw = funding.serialize();
      input = WalletUtxoCodec.input(dash,
          raw: raw,
          txid: WalletUtxoCodec.transactionId(dash, raw),
          vout: 0,
          senderScript: from.script);
      plan = WalletUtxoCodec.unsigned(dash, [
        input
      ], [
        TxOutput(
            amount: BigInt.from(25000000),
            scriptPubKey: WalletUtxoCodec.address(dash, dashP2sh).script),
        TxOutput(amount: BigInt.from(74990000), scriptPubKey: from.script),
      ]);
    });

    test('version 2, type 0, final sequence, no locktime, no segwit', () {
      final raw = plan.serialize();

      // nVersion is 32 bits: version in the low 16, type in the high 16.
      expect(raw.substring(0, 8), '02000000');
      expect(raw.substring(raw.length - 8), '00000000');
      expect(plan.inputs.single.sequence, WalletUtxoCodec.finalSequence);
      expect(plan.witnesses, isEmpty);
      expect(WalletUtxoCodec.sighash(dash, 'p2pkh'), 1);
      expect(WalletUtxoCodec.sequenceOf(plan.inputs.single), 0xffffffff);
    });

    test('the digest is the legacy SIGHASH_ALL one, as written out by hand',
        () {
      // Serialization with the signed input's script replaced by the output
      // script it spends, every other script empty, then the hash type, twice
      // SHA-256: no segwit commitment, no fork id.
      final hand = [
        ...WalletUtxoCodec.bytes('02000000'),
        0x01, // one input
        ...WalletUtxoCodec.bytes(input.txid).reversed, // txid, little endian
        ...[0, 0, 0, 0], // vout
        0x19, // script length 25
        ...WalletUtxoCodec.bytes(input.scriptPubKey),
        ...WalletUtxoCodec.bytes('ffffffff'),
        0x02, // two outputs
        ...le64(25000000),
        0x17, // P2SH script length 23
        ...WalletUtxoCodec.bytes('a914${p2shHash}87'),
        ...le64(74990000),
        0x19,
        ...WalletUtxoCodec.bytes(from.script.toHex()),
        ...WalletUtxoCodec.bytes('00000000'), // locktime
        ...[1, 0, 0, 0], // SIGHASH_ALL
      ];
      final expected = sha256.convert(sha256.convert(hand).bytes).bytes;

      final digest = WalletUtxoCodec.digest(
          dash, plan, [input], 0, from, keyOnePrivate.getPublic());

      expect(digest, expected);
    });

    test('it signs as P2PKH and verifies; a changed output does not', () {
      final raw =
          WalletUtxoCodec.sign(dash, dashP2pkh, plan, [input], keyOnePrivate);

      final signed = WalletUtxoCodec.parse(raw);
      final script = signed.inputs.single.scriptSig.script;
      expect(script, hasLength(2));
      expect((script[0] as String).endsWith('01'), isTrue,
          reason: 'DER signature plus SIGHASH_ALL');
      expect(script[1], keyOnePrivate.getPublic().toHex());
      expect(signed.witnesses, isEmpty);
      // The same plan, signed again, gives the same bytes: no randomness.
      expect(
          WalletUtxoCodec.sign(dash, dashP2pkh, plan, [input], keyOnePrivate),
          raw);

      WalletUtxoCodec.verify(dash, dashP2pkh, plan, [input], raw, null);

      final altered = WalletUtxoCodec.unsigned(dash, [
        input
      ], [
        TxOutput(
            amount: BigInt.from(25000001),
            scriptPubKey: WalletUtxoCodec.address(dash, dashP2sh).script),
        TxOutput(amount: BigInt.from(74989999), scriptPubKey: from.script),
      ]);
      expect(
          () => WalletUtxoCodec.verify(
              dash, dashP2pkh, altered, [input], raw, null),
          throwsFormatException);
    });

    test('a funding transaction that does not pay the sender is refused', () {
      final foreign = BtcTransaction(
        version: const [2, 0, 0, 0],
        inputs: [
          TxInput(
              txId: '02'.padLeft(64, '0'),
              txIndex: 0,
              scriptSig: Script(script: ['01']))
        ],
        outputs: [
          TxOutput(
              amount: BigInt.from(1000000),
              scriptPubKey: WalletUtxoCodec.address(dash, dashP2sh).script)
        ],
      ).serialize();
      expect(
          () => WalletUtxoCodec.input(dash,
              raw: foreign,
              txid: WalletUtxoCodec.transactionId(dash, foreign),
              vout: 0,
              senderScript: from.script),
          throwsFormatException);
    });
  });
  group('address derivation and script parsing', () {
    // Matches Dash mainnet P2PKH/P2SH rules using bitcoin_base's DashNetwork.
    test('derives canonical Dash P2PKH address and rejects segwit/taproot forms',
        () {
      final public = keyOnePrivate.getPublic();

      expect(public.toAddress().toAddress(DashNetwork.mainnet), dashP2pkh);
      expect(
          SignerAddresses.dash(keyOne), dashP2pkh);
      for (final form in [
        public.toSegwitAddress(),
        public.toP2wpkhInP2sh(),
        public.toTaprootAddress(),
      ]) {
        expect(() => form.toAddress(DashNetwork.mainnet), throwsA(anything),
            reason: '${form.runtimeType}');
      }
    });

    test('X is read as P2PKH and 7 as P2SH, and nothing else is accepted', () {
      expect(
          P2pkhAddress.fromAddress(
                  address: dashP2pkh, network: DashNetwork.mainnet)
              .toAddress(DashNetwork.mainnet),
          dashP2pkh);
      expect(
          P2shAddress.fromAddress(
                  address: dashP2sh, network: DashNetwork.mainnet)
              .toAddress(DashNetwork.mainnet),
          dashP2sh);

      for (final other in [
        '1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH',
        'LVuDpNCSSj6pQ7t9Pv6d6sUkLKoqDEVUnJ',
        'DFpN6QqFfUm3gKNaxN6tNcab1FArL9cZLE',
        'yWziQMcwmKjRdzi7eWjwiQX8EjWcd6dSg6',
        dashP2sh,
      ]) {
        expect(
            () => P2pkhAddress.fromAddress(
                address: other, network: DashNetwork.mainnet),
            throwsA(anything),
            reason: 'as P2PKH: $other');
      }
      for (final other in [
        '31hNT1M6Dn3PebjqCjooWrKD95c187fi2j',
        '8eRpEXX8AJXf6fh3YcUGJc8Dx9DD57r8ys',
        dashP2pkh,
      ]) {
        expect(
            () => P2shAddress.fromAddress(
                address: other, network: DashNetwork.mainnet),
            throwsA(anything),
            reason: 'as P2SH: $other');
      }
    });
  });
}
