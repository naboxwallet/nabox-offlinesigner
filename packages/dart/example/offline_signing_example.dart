import 'package:nabox_offline_signer/offline.dart';

/// Minimal end-to-end NOSP-1 air-gapped signing example (zero network I/O).
///
/// Uses a public synthetic private key (`0x...0001`). NEVER use this key with
/// real funds.
void main() {
  const privateKey =
      '0000000000000000000000000000000000000000000000000000000000000001';
  final eth = WalletToolNetwork.evm(
    chainId: BigInt.one,
    chain: 'ETH',
    name: 'Ethereum',
    nativeSymbol: 'ETH',
  );
  final sender = SignerAddresses.evm(privateKey);

  // ── 1. Online watch-only wallet creates an unsigned request ────────────────
  final request = WalletSigningPacket.create(
    kind: WalletSigningPacketKind.transactionRequest,
    network: eth,
    sender: sender,
    scheme: 'evm-transaction',
    createdAt: DateTime.utc(2026, 12, 9),
    payload: {
      'transactionCount': 1,
      'transactions': [
        {
          'transactionType': 'type2',
          'chainId': '1',
          'nonce': '0',
          'gasLimit': '21000',
          'maxFeePerGas': '30000000000',
          'maxPriorityFeePerGas': '2000000000',
          'to': '0x2222222222222222222222222222222222222222',
          'value': '100000000000000000', // 0.1 ETH
          'data': '0x',
        },
      ],
    },
  );

  // Encode for QR (`ur:nabox-signing/...`) or `.nbsign` file transfer.
  final requestQrFrames = SigningPacketCodec.encodeFrames(request);
  final requestFileBytes = SigningPacketCodec.encode(request);
  assert(SigningPacketCodec.decode(requestFileBytes).digest == request.digest);

  // ── 2. Air-gapped offline signer App scans QR frames & reviews ─────────────
  final signerApp = OfflineSignerApp();
  OfflineScanProgress? scan;
  for (final frame in requestQrFrames) {
    scan = signerApp.scanQrFrame(frame);
  }
  final imported = scan!.packet!;
  final review = signerApp.inspect(imported);

  assert(signerApp.canSign(imported, privateKey));
  assert(!review.requiresBlindSigning);

  // ── 3. Offline device signs & exports signed QR frames / .nbsign bytes ─────
  final signedBundle = signerApp.signAndExport(
    packet: imported,
    privateKeyHex: privateKey,
  );

  // ── 4. Online coordinator imports & verifies result against original ───────
  final onlineCollector = SigningPacketCollector();
  for (final frame in signedBundle.qrFrames) {
    onlineCollector.add(frame);
  }
  final verified = signerApp.verifySignedPacket(
    onlineCollector.packet,
    expectedNetwork: eth,
    originalRequest: request,
  );
  assert(verified);

  // ignore: avoid_print
  print('Signed EVM tx hash: ${signedBundle.transactionHashes.single}');
  // ignore: avoid_print
  print('QR frames: ${signedBundle.qrFrames.length} '
      '(${signedBundle.cborBytes.length} CBOR bytes)');
}
