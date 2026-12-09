import 'dart:convert';
import 'dart:io';

import 'package:nabox_offline_signer/offline.dart';

/// Runnable reference CLI demonstrating how a simple air-gapped offline signer
/// App imports a `.nbsign` file or `ur:nabox-signing` QR frame, displays all
/// verified review fields & warnings, matches the local key, signs locally, and
/// exports both `.nbsign` bytes and animated QR frames.
///
/// Usage:
///   dart run example/simple_offline_signer_cli.dart --demo
///   dart run example/simple_offline_signer_cli.dart --input request.nbsign --key <hex> --output signed.nbsign
///   dart run example/simple_offline_signer_cli.dart --ur "ur:nabox-signing/..." --key <hex>
void main(List<String> args) {
  if (args.isEmpty || args.contains('--demo')) {
    _runDemo();
    return;
  }

  String? inputPath;
  String? outputPath;
  String? urFrame;
  String? keyHex;
  var allowBlind = false;

  for (var i = 0; i < args.length; i++) {
    switch (args[i]) {
      case '--input':
        inputPath = args[++i];
      case '--output':
        outputPath = args[++i];
      case '--ur':
        urFrame = args[++i];
      case '--key':
        keyHex = args[++i];
      case '--allow-blind-signing':
        allowBlind = true;
    }
  }

  if ((inputPath == null && urFrame == null) || keyHex == null) {
    stderr.writeln(
      'Usage: dart run example/simple_offline_signer_cli.dart '
      '(--input <file.nbsign> | --ur <ur:nabox-signing/...>) '
      '--key <64-hex-private-key> [--output <signed.nbsign>] [--allow-blind-signing]',
    );
    exitCode = 64;
    return;
  }

  final app = OfflineSignerApp();
  final WalletSigningPacket packet;
  if (inputPath != null) {
    packet = app.importFileBytes(File(inputPath).readAsBytesSync());
  } else {
    final progress = app.scanQrFrame(urFrame!);
    if (!progress.isComplete || progress.packet == null) {
      stderr.writeln(
        'Incomplete multi-part UR (${progress.receivedCount}/${progress.totalCount}).',
      );
      exitCode = 1;
      return;
    }
    packet = progress.packet!;
  }

  _reviewAndSign(
    app: app,
    packet: packet,
    privateKeyHex: keyHex,
    allowBlindSigning: allowBlind,
    outputPath: outputPath,
  );
}

void _runDemo() {
  // Public synthetic key for demonstration only. NEVER send real funds to it.
  const demoKey =
      '0000000000000000000000000000000000000000000000000000000000000001';
  final app = OfflineSignerApp(now: () => DateTime.utc(2026, 12, 9));

  stdout.writeln('=== NOSP-1 Simple Offline Signer Demo ===');
  stdout.writeln('Derived public addresses for synthetic demo key:');
  stdout.writeln('  ETH   : ${SignerAddresses.evm(demoKey)}');
  stdout.writeln('  TRON  : ${SignerAddresses.tron(demoKey)}');
  stdout.writeln('  BTC   : ${SignerAddresses.btc(demoKey)} (P2WPKH)');
  stdout.writeln('  BTC   : ${SignerAddresses.btc(demoKey, format: UtxoAddressFormat.p2tr)} (P2TR)');
  stdout.writeln('  NERVE : ${SignerAddresses.nerve(demoKey)}');
  stdout.writeln('  SOL   : ${SignerAddresses.solana(demoKey)}');
  stdout.writeln('  SUI   : ${SignerAddresses.sui(demoKey)}');
  stdout.writeln('  Aptos : ${SignerAddresses.aptos(demoKey)}');
  stdout.writeln('');

  // Demonstrate signing an EVM ERC-20 transfer request & a Solana message.
  final eth = WalletToolNetwork.evm(
    chainId: BigInt.one,
    chain: 'ETH',
    name: 'Ethereum',
    nativeSymbol: 'ETH',
  );
  final erc20Request = WalletSigningPacket.create(
    kind: WalletSigningPacketKind.transactionRequest,
    network: eth,
    sender: SignerAddresses.evm(demoKey),
    scheme: 'evm-transaction',
    createdAt: DateTime.utc(2026, 12, 9),
    payload: {
      'transactionCount': 1,
      'transactions': [
        {
          'transactionType': 'type2',
          'chainId': '1',
          'nonce': '7',
          'gasLimit': '65000',
          'maxFeePerGas': '25000000000',
          'maxPriorityFeePerGas': '1500000000',
          'to': '0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48',
          'value': '0',
          'data':
              '0xa9059cbb000000000000000000000000222222222222222222222222222222222222222200000000000000000000000000000000000000000000000000000000000f4240',
        },
      ],
    },
  );
  _reviewAndSign(app: app, packet: erc20Request, privateKeyHex: demoKey);

  const sol = WalletToolNetwork(
    chain: 'SOL',
    name: 'Solana',
    family: 'sol',
    networkId: 'sol:mainnet',
    nativeSymbol: 'SOL',
    decimals: 9,
  );
  final solMessage = app.engine.prepareMessage(
    network: sol,
    sender: SignerAddresses.solana(demoKey),
    scheme: 'solana-message',
    text: 'Authenticate watch-only session #42',
  );
  _reviewAndSign(app: app, packet: solMessage, privateKeyHex: demoKey);
}

void _reviewAndSign({
  required OfflineSignerApp app,
  required WalletSigningPacket packet,
  required String privateKeyHex,
  bool allowBlindSigning = false,
  String? outputPath,
}) {
  final summary = app.inspect(packet);
  stdout.writeln('--- Offline Review (${summary.shortId}) ---');
  for (final field in summary.fields) {
    stdout.writeln('  ${field.label}: ${field.value}');
  }
  if (summary.warnings.isNotEmpty) {
    stdout.writeln('  WARNINGS: ${summary.warnings.join(', ')}');
  }
  stdout.writeln(
    '  Key controls sender: ${app.canSign(packet, privateKeyHex)}',
  );
  stdout.writeln(
    '  Estimated result QR frames: ${summary.estimatedResultBudget.frames} '
    '(fits QR: ${summary.estimatedResultBudget.fitsQr})',
  );

  final bundle = app.signAndExport(
    packet: packet,
    privateKeyHex: privateKeyHex,
    allowBlindSigning: allowBlindSigning,
  );
  final verified = app.verifySignedPacket(
    bundle.packet,
    originalRequest: packet,
  );
  stdout.writeln('  Self-verified: $verified');
  if (bundle.transactionHashes.isNotEmpty) {
    stdout.writeln('  Tx hash(es): ${bundle.transactionHashes.join(', ')}');
  }
  if (bundle.signature != null) {
    stdout.writeln('  Signature: ${bundle.signature}');
  }
  stdout.writeln('  UR QR frame[0]: ${bundle.qrFrames.first}');
  if (outputPath != null) {
    File(outputPath).writeAsBytesSync(bundle.cborBytes);
    stdout.writeln('  Wrote .nbsign (${bundle.cborBytes.length} bytes) to $outputPath');
  }
  stdout.writeln(
    '  Envelope digest: ${bundle.packet.digest} '
    '(JSON bytes: ${utf8.encode(jsonEncode(bundle.packet.toJson())).length})',
  );
  stdout.writeln('');
}
