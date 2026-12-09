import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:hex/hex.dart';
import 'package:nabox_offline_signer/offline.dart';
import 'package:test/test.dart';

void main() {
  final vectorsDir = Directory('../../vectors');

  Map<String, dynamic> loadVector(String name) {
    final file = File('${vectorsDir.path}/$name');
    expect(file.existsSync(), isTrue, reason: 'Missing vector file: ${file.path}');
    return jsonDecode(file.readAsStringSync()) as Map<String, dynamic>;
  }

  void verifyEncodedBundle(Map<String, dynamic> bundle) {
    final json = Map<String, dynamic>.from(bundle['json'] as Map);
    final packet = WalletSigningPacket.fromJson(json);
    expect(packet.toJson(), json);
    if (bundle.containsKey('canonicalJson')) {
      expect(canonicalSigningJson(packet.toJson()), bundle['canonicalJson']);
    }
    final cbor = SigningPacketCodec.encode(packet);
    expect(HEX.encode(cbor), bundle['cborHex']);
    expect(SigningPacketCodec.decode(cbor).toJson(), json);

    final frames = (bundle['urFrames'] as List).cast<String>();
    final collector = SigningPacketCollector();
    for (final frame in frames) {
      expect(collector.add(frame), isTrue);
    }
    expect(collector.isComplete, isTrue);
    expect(collector.packet.toJson(), json);
  }

  test('offline.dart strictly enforces zero HTTP and zero dart:io imports', () {
    final offlineFiles = <File>[
      File('lib/offline.dart'),
      ...Directory('lib/src/app').listSync().whereType<File>(),
      ...Directory('lib/src/models').listSync().whereType<File>(),
      ...Directory('lib/src/codec').listSync().whereType<File>(),
      ...Directory('lib/src/crypto').listSync().whereType<File>(),
      ...Directory('lib/src/evm').listSync().whereType<File>(),
      File('lib/src/engines/aptos_message.dart'),
      File('lib/src/engines/btc_psbt.dart'),
      File('lib/src/engines/ed25519_message.dart'),
      File('lib/src/engines/nerve_offline.dart'),
      File('lib/src/engines/offline_signing_engine.dart'),
      File('lib/src/engines/status_report.dart'),
      File('lib/src/engines/utxo_codec.dart'),
      File('lib/src/engines/utxo_offline.dart'),
    ];
    for (final file in offlineFiles) {
      final source = file.readAsStringSync();
      expect(
        source,
        isNot(contains("package:http/")),
        reason: '${file.path} must not import package:http',
      );
      expect(
        source,
        isNot(contains("import 'dart:io'")),
        reason: '${file.path} must not import dart:io',
      );
    }
  });

  test('envelope_and_codec.json conforms byte-for-byte', () {
    final v = loadVector('envelope_and_codec.json');
    final single = v['singlePartEnvelope'] as Map<String, dynamic>;
    final packet = WalletSigningPacket.fromJson(
      Map<String, dynamic>.from(single['json'] as Map),
    );
    expect(HEX.encode(SigningPacketCodec.encode(packet)), single['cborHex']);
    final collector = SigningPacketCollector();
    expect(collector.add(single['urSingleFrame'] as String), isTrue);
    expect(collector.packet.digest, packet.digest);

    final multi = v['multiPartEnvelope'] as Map<String, dynamic>;
    final multiPacket = WalletSigningPacket.fromJson(
      Map<String, dynamic>.from(multi['json'] as Map),
    );
    final reencodedFrames = SigningPacketCodec.encodeFrames(
      multiPacket,
      fragmentBytes: multi['fragmentBytes'] as int,
    );
    expect(reencodedFrames, multi['urFrames']);

    final multiCollector = SigningPacketCollector();
    for (final frame in (multi['urFrames'] as List).cast<String>().reversed) {
      expect(multiCollector.add(frame), isTrue);
    }
    expect(multiCollector.packet.toJson(), multi['json']);

    final reportBundle = v['statusReportEnvelope'] as Map<String, dynamic>;
    verifyEncodedBundle(reportBundle);
    final report = WalletSigningPacket.fromJson(
      Map<String, dynamic>.from(reportBundle['json'] as Map),
    );
    final extracted = StatusReportCodec.extractSignedPacket(report);
    expect(extracted.requestId, report.requestId);
    expect(OfflineSigningEngine().verifyMessage(extracted), isTrue);
  });

  test('invalid_packets.json rejects every negative vector', () {
    final v = loadVector('invalid_packets.json');

    for (final item in (v['invalidJsonPackets'] as List).cast<Map>()) {
      expect(
        () => WalletSigningPacket.fromJson(
          Map<String, dynamic>.from(item['packet'] as Map),
        ),
        throwsA(isA<FormatException>()),
        reason: 'Must reject invalid JSON packet: ${item['name']}',
      );
    }

    for (final item in (v['invalidCborHex'] as List).cast<Map>()) {
      final bytes = Uint8List.fromList(HEX.decode(item['cborHex'] as String));
      expect(
        () => SigningPacketCodec.decode(bytes),
        throwsA(isA<FormatException>()),
        reason: 'Must reject invalid CBOR: ${item['name']}',
      );
    }

    for (final item in (v['invalidUrFrames'] as List).cast<Map>()) {
      final collector = SigningPacketCollector();
      expect(
        () => collector.add(item['ur'] as String),
        throwsA(isA<FormatException>()),
        reason: 'Must reject invalid UR frame: ${item['name']}',
      );
    }
  });

  test('evm_vectors.json verifies all EVM tx & message vectors', () {
    final v = loadVector('evm_vectors.json');
    final app = OfflineSignerApp(now: () => DateTime.utc(2026, 12, 9));

    for (final name in ['legacyNativeTransfer', 'type2Erc20Transfer']) {
      final pair = v[name] as Map<String, dynamic>;
      verifyEncodedBundle(pair['request'] as Map<String, dynamic>);
      verifyEncodedBundle(pair['result'] as Map<String, dynamic>);
      final req = WalletSigningPacket.fromJson(
        Map<String, dynamic>.from((pair['request'] as Map)['json'] as Map),
      );
      final res = WalletSigningPacket.fromJson(
        Map<String, dynamic>.from((pair['result'] as Map)['json'] as Map),
      );
      expect(app.verifySignedPacket(res, originalRequest: req), isTrue);
    }

    for (final name in ['eip191Message', 'eip191HexMessage', 'eip712TypedData']) {
      final pair = v[name] as Map<String, dynamic>;
      verifyEncodedBundle(pair['request'] as Map<String, dynamic>);
      verifyEncodedBundle(pair['result'] as Map<String, dynamic>);
      final req = WalletSigningPacket.fromJson(
        Map<String, dynamic>.from((pair['request'] as Map)['json'] as Map),
      );
      final res = WalletSigningPacket.fromJson(
        Map<String, dynamic>.from((pair['result'] as Map)['json'] as Map),
      );
      expect(app.verifySignedPacket(res, originalRequest: req), isTrue);
    }
  });

  test('tron_vectors.json verifies TRON tx & message vectors', () {
    final v = loadVector('tron_vectors.json');
    final app = OfflineSignerApp(now: () => DateTime.utc(2026, 12, 9));

    final txPair = v['trxTransfer'] as Map<String, dynamic>;
    verifyEncodedBundle(txPair['request'] as Map<String, dynamic>);
    verifyEncodedBundle(txPair['result'] as Map<String, dynamic>);
    final req = WalletSigningPacket.fromJson(
      Map<String, dynamic>.from((txPair['request'] as Map)['json'] as Map),
    );
    final res = WalletSigningPacket.fromJson(
      Map<String, dynamic>.from((txPair['result'] as Map)['json'] as Map),
    );
    expect(app.verifySignedPacket(res, originalRequest: req), isTrue);

    for (final name in ['tronV2Message', 'tronV2HexMessage']) {
      final pair = v[name] as Map<String, dynamic>;
      verifyEncodedBundle(pair['request'] as Map<String, dynamic>);
      verifyEncodedBundle(pair['result'] as Map<String, dynamic>);
      final mReq = WalletSigningPacket.fromJson(
        Map<String, dynamic>.from((pair['request'] as Map)['json'] as Map),
      );
      final mRes = WalletSigningPacket.fromJson(
        Map<String, dynamic>.from((pair['result'] as Map)['json'] as Map),
      );
      expect(app.verifySignedPacket(mRes, originalRequest: mReq), isTrue);
    }
  });

  test('utxo_vectors.json verifies all 7 UTXO chains, RBF, PSBT & messages', () {
    final v = loadVector('utxo_vectors.json');
    final app = OfflineSignerApp(now: () => DateTime.utc(2026, 12, 9));
    final txs = v['transactions'] as Map<String, dynamic>;

    for (final entry in txs.entries) {
      final item = entry.value as Map<String, dynamic>;
      verifyEncodedBundle(item['request'] as Map<String, dynamic>);
      verifyEncodedBundle(item['result'] as Map<String, dynamic>);
      final req = WalletSigningPacket.fromJson(
        Map<String, dynamic>.from((item['request'] as Map)['json'] as Map),
      );
      final res = WalletSigningPacket.fromJson(
        Map<String, dynamic>.from((item['result'] as Map)['json'] as Map),
      );
      expect(
        app.verifySignedPacket(res, originalRequest: req),
        isTrue,
        reason: 'UTXO vector failed: ${entry.key}',
      );
      if (item.containsKey('rbfCandidateRequest')) {
        verifyEncodedBundle(item['rbfCandidateRequest'] as Map<String, dynamic>);
        verifyEncodedBundle(item['rbfCandidateResult'] as Map<String, dynamic>);
        final rbfReq = WalletSigningPacket.fromJson(
          Map<String, dynamic>.from(
            (item['rbfCandidateRequest'] as Map)['json'] as Map,
          ),
        );
        final rbfRes = WalletSigningPacket.fromJson(
          Map<String, dynamic>.from(
            (item['rbfCandidateResult'] as Map)['json'] as Map,
          ),
        );
        expect(app.verifySignedPacket(rbfRes, originalRequest: rbfReq), isTrue);
      }
    }

    final msgs = v['messages'] as Map<String, dynamic>;
    for (final entry in msgs.entries) {
      final pair = entry.value as Map<String, dynamic>;
      verifyEncodedBundle(pair['request'] as Map<String, dynamic>);
      verifyEncodedBundle(pair['result'] as Map<String, dynamic>);
      final req = WalletSigningPacket.fromJson(
        Map<String, dynamic>.from((pair['request'] as Map)['json'] as Map),
      );
      final res = WalletSigningPacket.fromJson(
        Map<String, dynamic>.from((pair['result'] as Map)['json'] as Map),
      );
      expect(
        app.verifySignedPacket(res, originalRequest: req),
        isTrue,
        reason: 'UTXO message vector failed: ${entry.key}',
      );
    }
  });

  test('nerve_vectors.json verifies NERVE mainnet transfer vector', () {
    final v = loadVector('nerve_vectors.json');
    final app = OfflineSignerApp(now: () => DateTime.utc(2026, 12, 9));
    final pair = v['nativeNvtTransfer'] as Map<String, dynamic>;
    verifyEncodedBundle(pair['request'] as Map<String, dynamic>);
    verifyEncodedBundle(pair['result'] as Map<String, dynamic>);
    final req = WalletSigningPacket.fromJson(
      Map<String, dynamic>.from((pair['request'] as Map)['json'] as Map),
    );
    final res = WalletSigningPacket.fromJson(
      Map<String, dynamic>.from((pair['result'] as Map)['json'] as Map),
    );
    expect(app.verifySignedPacket(res, originalRequest: req), isTrue);
  });

  test('ed25519_message_vectors.json verifies Solana, Sui & Aptos vectors', () {
    final v = loadVector('ed25519_message_vectors.json');
    final app = OfflineSignerApp(now: () => DateTime.utc(2026, 12, 9));

    for (final name in ['solana', 'sui', 'aptos']) {
      final entry = v[name] as Map<String, dynamic>;
      verifyEncodedBundle(entry['request'] as Map<String, dynamic>);
      verifyEncodedBundle(entry['result'] as Map<String, dynamic>);
      final req = WalletSigningPacket.fromJson(
        Map<String, dynamic>.from((entry['request'] as Map)['json'] as Map),
      );
      final res = WalletSigningPacket.fromJson(
        Map<String, dynamic>.from((entry['result'] as Map)['json'] as Map),
      );
      expect(
        app.verifySignedPacket(res, originalRequest: req),
        isTrue,
        reason: 'Ed25519 message vector failed: $name',
      );
    }
  });
}
