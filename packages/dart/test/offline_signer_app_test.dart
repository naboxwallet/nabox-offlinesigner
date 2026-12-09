import 'dart:convert';

import 'package:nabox_offline_signer/offline.dart';
import 'package:test/test.dart';

void main() {
  const key1 =
      '0000000000000000000000000000000000000000000000000000000000000001';
  const key2 =
      '0000000000000000000000000000000000000000000000000000000000000002';
  final fixedTime = DateTime.utc(2026, 12, 9);

  group('SignerAddresses', () {
    test('derives valid canonical addresses across all 13 NOSP-1 chains', () {
      expect(SignerAddresses.evm(key1),
          '0x7e5f4552091a69125d5dfcb7b8c2659029395bdf');
      expect(SignerAddresses.tron(key1), startsWith('T'));
      expect(SignerAddresses.btc(key1, format: UtxoAddressFormat.p2pkh),
          startsWith('1'));
      expect(SignerAddresses.btc(key1, format: UtxoAddressFormat.p2shP2wpkh),
          startsWith('3'));
      expect(SignerAddresses.btc(key1, format: UtxoAddressFormat.p2wpkh),
          startsWith('bc1q'));
      expect(SignerAddresses.btc(key1, format: UtxoAddressFormat.p2tr),
          startsWith('bc1p'));
      expect(SignerAddresses.ltc(key1, format: UtxoAddressFormat.p2wpkh),
          startsWith('ltc1'));
      expect(SignerAddresses.doge(key1), startsWith('D'));
      expect(SignerAddresses.bch(key1), startsWith('bitcoincash:'));
      expect(SignerAddresses.fch(key1), startsWith('F'));
      expect(SignerAddresses.tbc(key1), startsWith('1'));
      expect(SignerAddresses.dash(key1), 'XmN7PQYWKn5MJFna5fRYgP6mxT2F7xpekE');
      expect(SignerAddresses.nerve(key1), startsWith('NERVEe'));
      expect(SignerAddresses.solana(key1), isNotEmpty);
      expect(SignerAddresses.sui(key1), startsWith('0x'));
      expect(SignerAddresses.aptos(key1), startsWith('0x'));
    });

    test('findMatchingAccount matches the right key across multiple accounts',
        () {
      final eth = WalletToolNetwork.evm(
        chainId: BigInt.one,
        chain: 'ETH',
        name: 'Ethereum',
        nativeSymbol: 'ETH',
      );
      final req = OfflineSigningEngine(now: () => fixedTime).prepareMessage(
        network: eth,
        sender: SignerAddresses.evm(key2),
        scheme: 'eip191',
        text: 'match account',
      );
      final accounts = [
        (name: 'cold-1', key: key1),
        (name: 'cold-2', key: key2),
      ];
      final matched = SignerAddresses.findMatchingAccount(
        req,
        accounts,
        privateKeyOf: (a) => a.key,
      );
      expect(matched?.name, 'cold-2');
    });
  });

  group('OfflineSignerApp end-to-end app workflow', () {
    test('QR scan -> inspect -> blind-signing gate -> signAndExport -> verify',
        () {
      final app = OfflineSignerApp(now: () => fixedTime);
      final eth = WalletToolNetwork.evm(
        chainId: BigInt.one,
        chain: 'ETH',
        name: 'Ethereum',
        nativeSymbol: 'ETH',
      );

      // Unknown contract selector requires explicit blind-signing consent.
      final unknownCall = WalletSigningPacket.create(
        kind: WalletSigningPacketKind.transactionRequest,
        network: eth,
        sender: SignerAddresses.evm(key1),
        scheme: 'evm-transaction',
        createdAt: fixedTime,
        payload: {
          'transactionCount': 1,
          'transactions': [
            {
              'transactionType': 'type2',
              'chainId': '1',
              'nonce': '0',
              'gasLimit': '100000',
              'maxFeePerGas': '20000000000',
              'maxPriorityFeePerGas': '1000000000',
              'to': SignerAddresses.evm(key2),
              'value': '0',
              'data': '0xdeadbeef00000000000000000000000000000000',
            },
          ],
        },
      );

      final frames =
          SigningPacketCodec.encodeFrames(unknownCall, fragmentBytes: 150);
      expect(frames.length, greaterThan(1));

      OfflineScanProgress? progress;
      for (final frame in frames) {
        progress = app.scanQrFrame(frame);
      }
      expect(progress!.isComplete, isTrue);
      final scanned = progress.packet!;
      app.resetScanner();

      final review = app.inspect(scanned);
      expect(review.isTransaction, isTrue);
      expect(review.requiresBlindSigning, isTrue);
      expect(review.warnings, contains('blind_signing_required'));
      expect(app.canSign(scanned, key1), isTrue);
      expect(app.canSign(scanned, key2), isFalse);

      // Refused without explicit blind-signing consent
      expect(
        () => app.signAndExport(packet: scanned, privateKeyHex: key1),
        throwsA(isA<OfflineSignerException>()
            .having((e) => e.code, 'code', 'blind_signing_required')),
      );

      // Succeeds when user grants explicit blind-signing consent
      final bundle = app.signAndExport(
        packet: scanned,
        privateKeyHex: key1,
        allowBlindSigning: true,
      );
      expect(bundle.transactionHashes.length, 1);
      expect(bundle.cborBytes, isNotEmpty);
      expect(bundle.qrFrames, isNotEmpty);
      expect(bundle.suggestedFilename, endsWith('.nbsign'));
      expect(
        app.verifySignedPacket(
          app.importFileBytes(bundle.cborBytes),
          originalRequest: unknownCall,
        ),
        isTrue,
      );
    });

    test('inspects SafeTx EIP-712, Aptos warnings, and refuses non-requests',
        () {
      final app = OfflineSignerApp(now: () => fixedTime);
      final eth = WalletToolNetwork.evm(
        chainId: BigInt.one,
        chain: 'ETH',
        name: 'Ethereum',
        nativeSymbol: 'ETH',
      );
      final safe = SignerAddresses.evm(key2);
      final safeTyped = jsonEncode({
        'types': {
          'EIP712Domain': [
            {'name': 'chainId', 'type': 'uint256'},
            {'name': 'verifyingContract', 'type': 'address'},
          ],
          'SafeTx': [
            {'name': 'to', 'type': 'address'},
            {'name': 'value', 'type': 'uint256'},
            {'name': 'data', 'type': 'bytes'},
            {'name': 'operation', 'type': 'uint8'},
            {'name': 'safeTxGas', 'type': 'uint256'},
            {'name': 'baseGas', 'type': 'uint256'},
            {'name': 'gasPrice', 'type': 'uint256'},
            {'name': 'gasToken', 'type': 'address'},
            {'name': 'refundReceiver', 'type': 'address'},
            {'name': 'nonce', 'type': 'uint256'},
          ],
        },
        'domain': {'chainId': 1, 'verifyingContract': safe},
        'primaryType': 'SafeTx',
        'message': {
          'to': SignerAddresses.evm(key1),
          'value': '1000000000000000',
          'data': '0x',
          'operation': 0,
          'safeTxGas': '0',
          'baseGas': '0',
          'gasPrice': '0',
          'gasToken': '0x0000000000000000000000000000000000000000',
          'refundReceiver': '0x0000000000000000000000000000000000000000',
          'nonce': '0',
        },
      });
      final safeReq = app.engine.prepareMessage(
        network: eth,
        sender: SignerAddresses.evm(key1),
        scheme: 'eip712',
        text: safeTyped,
      );
      final safeReview = app.inspect(safeReq);
      expect(safeReview.isSafeTx, isTrue);
      expect(safeReview.safeTx!.calls.single.kind, 'nativeTransfer');

      final safeBundle =
          app.signAndExport(packet: safeReq, privateKeyHex: key1);
      // Already-signed messageResult is refused by inspect()
      expect(
        () => app.inspect(safeBundle.packet),
        throwsA(isA<OfflineSignerException>()
            .having((e) => e.code, 'code', 'already_signed')),
      );

      // Aptos omission warnings
      const aptos = WalletToolNetwork(
        chain: 'Aptos',
        name: 'Aptos',
        family: 'aptos',
        networkId: 'aptos:mainnet',
        nativeSymbol: 'APT',
        decimals: 8,
      );
      final aptosReq = app.engine.prepareMessage(
        network: aptos,
        sender: SignerAddresses.aptos(key1),
        scheme: WalletAptosMessage.scheme,
        text: jsonEncode({'message': 'hi', 'nonce': 'n1'}),
      );
      final aptosReview = app.inspect(aptosReq);
      expect(
        aptosReview.warnings,
        containsAll(['aptos_missing_address', 'aptos_missing_chain_id']),
      );
      final aptosBundle =
          app.signAndExport(packet: aptosReq, privateKeyHex: key1);
      expect(
        app.verifySignedPacket(aptosBundle.packet, originalRequest: aptosReq),
        isTrue,
      );
    });

    test('StatusReportCodec wraps and extracts signed packets strictly', () {
      final app = OfflineSignerApp(now: () => fixedTime);
      final eth = WalletToolNetwork.evm(
        chainId: BigInt.one,
        chain: 'ETH',
        name: 'Ethereum',
        nativeSymbol: 'ETH',
      );
      final req = app.engine.prepareMessage(
        network: eth,
        sender: SignerAddresses.evm(key1),
        scheme: 'eip191',
        text: 'report me',
      );
      final signed = app.signAndExport(packet: req, privateKeyHex: key1).packet;
      final report = StatusReportCodec.create(
        signedPacket: signed,
        observedAt: fixedTime,
        createdAt: fixedTime,
        statuses: const {},
      );
      expect(report.kind, WalletSigningPacketKind.statusReport);
      expect(
        () => app.inspect(report),
        throwsA(isA<OfflineSignerException>()
            .having((e) => e.code, 'code', 'unsupported_kind')),
      );
      final extracted = StatusReportCodec.extractSignedPacket(report);
      expect(extracted.digest, signed.digest);
    });
  });
}
