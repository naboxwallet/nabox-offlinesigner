import 'dart:convert';
import 'dart:typed_data';

import 'package:test/test.dart';
import 'package:crypto/crypto.dart';
import 'package:nabox_offline_signer/nabox_offline_signer.dart';

const network = WalletToolNetwork(
    chain: 'ETH',
    name: 'Ethereum',
    family: 'evm',
    networkId: 'eip155:1',
    nativeSymbol: 'ETH',
    decimals: 18,
    rpcUrl: 'https://private-local-node.invalid');
WalletSigningPacket message([String text = 'hello']) =>
    WalletSigningPacket.create(
        kind: WalletSigningPacketKind.messageResult,
        network: network,
        sender: '0x1111111111111111111111111111111111111111',
        scheme: 'eip191',
        payload: {'text': text},
        createdAt: DateTime.utc(2026, 10, 13));
void main() {
  test('canonical CBOR byteexact roundtrip for sharedfile and single UR', () {
    final p = message();
    final bytes = SigningPacketCodec.encode(p);
    final decoded = SigningPacketCodec.decode(bytes);
    expect(decoded.toJson(), p.toJson());
    expect(SigningPacketCodec.encode(decoded), bytes);
    final frames = SigningPacketCodec.encodeFrames(p, fragmentBytes: 1000);
    expect(frames.length, 1);
    final collector = SigningPacketCollector();
    expect(collector.add(frames.single), isTrue);
    expect(collector.isComplete, isTrue);
    expect(collector.packet.digest, p.digest);
    expect(decoded.network.rpcUrl, isNull);
    expect(utf8.decode(bytes, allowMalformed: true),
        isNot(contains('private-local-node')));
  });
  test('canonical ordering independent of insertion and immutable deep values',
      () {
    final first = WalletSigningPacket.create(
        kind: WalletSigningPacketKind.messageResult,
        network: network,
        sender: 'owner',
        scheme: 'scheme',
        payload: {
          'a': {'x': '1', 'y': '2'},
          'b': ['3']
        },
        createdAt: DateTime.utc(2026));
    final second = WalletSigningPacket.create(
        kind: first.kind,
        network: network,
        sender: first.sender,
        scheme: first.scheme,
        payload: {
          'b': ['3'],
          'a': {'y': '2', 'x': '1'}
        },
        createdAt: first.createdAt);
    expect(first.digest, second.digest);
    expect(SigningPacketCodec.encode(first), SigningPacketCodec.encode(second));
    expect(
        () => first.payload['a']['x'] = '9', throwsA(isA<UnsupportedError>()));
    expect(() => first.payload['b'].add('9'), throwsA(isA<UnsupportedError>()));
  });
  test('animated pure fragments out of order repeated scan keeps progress', () {
    final p = message(List.filled(2000, '界').join());
    final frames = SigningPacketCodec.encodeFrames(p, fragmentBytes: 200);
    expect(frames.length, greaterThan(1));
    final collector = SigningPacketCollector();
    expect(collector.add(frames.last), isTrue);
    expect(collector.add(frames.last), isFalse);
    expect(collector.receivedCount, 1);
    for (final frame in frames.reversed.skip(1)) {
      expect(collector.add(frame), isTrue);
    }
    expect(collector.packet.toJson(), p.toJson());
    collector.reset();
    expect(collector.receivedCount, 0);
    expect(collector.isComplete, isFalse);
  });
  test(
      'mixed fragment messages are rejected without accepting swapped transaction contents',
      () {
    final a = SigningPacketCodec.encodeFrames(
            message(List.filled(2000, 'A').join()),
            fragmentBytes: 200),
        b = SigningPacketCodec.encodeFrames(
            message(List.filled(2000, 'B').join()),
            fragmentBytes: 200);
    final collector = SigningPacketCollector();
    collector.add(a.first);
    expect(() => collector.add(b[1]), throwsA(isA<FormatException>()));
    expect(collector.receivedCount, 1);
    for (final frame in a.skip(1)) {
      collector.add(frame);
    }
    expect(collector.packet.payload['text'], List.filled(2000, 'A').join());
  });
  test(
      'CBOR trailing bytes indefinite duplicatefields or noncanonical integer rejected',
      () {
    final canonical = SigningPacketCodec.encode(message());
    expect(
        () => SigningPacketCodec.decode(Uint8List.fromList([...canonical, 0])),
        throwsA(isA<FormatException>()));
    for (final bytes in [
      [0xbf, 0xff],
      [0xa2, 0x61, 0x61, 0x01, 0x61, 0x61, 0x02],
      [0x9f, 0xff]
    ]) {
      expect(() => SigningPacketCodec.decode(Uint8List.fromList(bytes)),
          throwsA(isA<FormatException>()));
    }
    final noncanonical = Uint8List.fromList(canonical);
    noncanonical[0] = 0xbf;
    expect(() => SigningPacketCodec.decode(noncanonical),
        throwsA(isA<FormatException>()));
  });
  test('wire tamper digest and RPC injection are rejected', () {
    final p = message();
    expect(
        () => WalletSigningPacket.fromJson({
              ...p.toJson(),
              'payload': {'text': 'tampered'}
            }),
        throwsA(isA<FormatException>()));
    expect(
        () => WalletSigningPacket.fromJson({
              ...p.toJson(),
              'network': {
                ...p.network.toJson(),
                'rpcUrl': 'https://attacker.invalid'
              }
            }),
        throwsA(isA<FormatException>()));
    expect(
        () => WalletToolNetwork.fromJson(
            {...network.toJson(), 'rpcUrl': 'https://attacker.invalid'}),
        throwsA(isA<FormatException>()));
  });
  test('protocol limits txcount text nesting numeric precision encodedfiles',
      () {
    expect(
        () => SigningPacketCodec.decode(
            Uint8List(WalletSigningPacket.maximumBytes + 1)),
        throwsA(isA<FormatException>()));
    expect(
        () =>
            message(List.filled(WalletSigningPacket.maximumBytes, 'x').join()),
        throwsA(isA<FormatException>()));
    expect(
        () => WalletSigningPacket.create(
                kind: WalletSigningPacketKind.transactionRequest,
                network: network,
                sender: 'owner',
                scheme: 'evm-transaction',
                payload: {
                  'transactions': List.generate(21, (_) => {'value': '0'})
                }),
        throwsA(isA<FormatException>()));
    expect(
        () => WalletSigningPacket.create(
            kind: WalletSigningPacketKind.messageResult,
            network: network,
            sender: 'owner',
            scheme: 'eip191',
            payload: {'numeric': 9007199254740992}),
        throwsA(isA<FormatException>()));
    expect(
        () => WalletSigningPacket.create(
            kind: WalletSigningPacketKind.messageResult,
            network: network,
            sender: 'owner',
            scheme: 'eip191',
            payload: {'numeric': 1.5}),
        throwsA(isA<FormatException>()));
    Object node = 'text';
    for (var i = 0; i < 21; i++) {
      node = {'nested': node};
    }
    expect(
        () => WalletSigningPacket.create(
            kind: WalletSigningPacketKind.messageResult,
            network: network,
            sender: 'owner',
            scheme: 'eip191',
            payload: {'text': node}),
        throwsA(isA<FormatException>()));
  });
  test('bad QR CRC does not pin collector and can be rescanned', () {
    final p = message(),
        frame = SigningPacketCodec.encodeFrames(p, fragmentBytes: 1000).single;
    final collector = SigningPacketCollector();
    expect(() => collector.add('${frame.substring(0, frame.length - 2)}ae'),
        throwsA(isA<FormatException>()));
    expect(collector.receivedCount, 0);
    collector.add(frame);
    expect(collector.packet.id, p.id);
  });
  test(
      'small requested fragments adapt so largest valid packet remains collectable',
      () {
    final packet = message(List.filled(160000, 'x').join());
    final frames = SigningPacketCodec.encodeFrames(packet, fragmentBytes: 100);
    expect(frames.length, lessThanOrEqualTo(1024));
    final collector = SigningPacketCollector();
    for (final frame in frames) {
      collector.add(frame);
    }
    expect(collector.packet.digest, packet.digest);
  });
  test(
      'valid digest cannot admit noncanonical createdAt that changes when reserialized',
      () {
    final p = message();
    for (final time in [
      '0${p.toJson()['createdAt']}',
      '+${p.toJson()['createdAt']}',
      '2026-10-13T08:00:00+08:00',
      '8640000000000001'
    ]) {
      final body = Map<String, dynamic>.from(p.toJson())
        ..remove('id')
        ..remove('digest')
        ..['createdAt'] = time;
      final digest = sha256
              .convert(utf8.encode(canonicalSigningJson(body)))
              .toString(),
          wire = {...body, 'id': digest, 'digest': digest};
      expect(() => WalletSigningPacket.fromJson(wire),
          throwsA(isA<FormatException>()));
    }
    final roundtrip = WalletSigningPacket.fromJson(p.toJson());
    expect(roundtrip.toJson(), p.toJson());
  });
}
