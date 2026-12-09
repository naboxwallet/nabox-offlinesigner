# Quickstart: Building a Simple Air-Gapped Offline Signer App (Flutter)

Because `package:nabox_offline_signer/offline.dart` has **zero Flutter dependencies and zero HTTP/network code**, you can build a complete multi-chain air-gapped offline signer Flutter app (supporting EVM, TRON, BTC/LTC/DOGE/BCH/FCH/TBC/DASH, NERVE, BTC PSBT, Solana, Sui, and Aptos) in ~120 lines of UI code.

## 1. Dependencies (`pubspec.yaml`)

```yaml
dependencies:
  flutter:
    sdk: flutter
  nabox_offline_signer:
    path: ../packages/dart   # or pub.dev version
  mobile_scanner: ^7.0.0     # Camera QR scanning
  qr_flutter: ^4.1.0         # Animated UR QR rendering
  file_picker: ^8.0.0        # Optional .nbsign file import
```

> **Air-gap tip:** Do NOT add `INTERNET` permission in `AndroidManifest.xml` on a dedicated cold-wallet build, and import ONLY `package:nabox_offline_signer/offline.dart`.

## 2. Minimal 3-Screen Signer Flow

### Step A — Scan Animated `ur:nabox-signing` QR Frames (or Pick `.nbsign`)

```dart
import 'dart:typed_data';
import 'package:flutter/material.dart';
import 'package:mobile_scanner/mobile_scanner.dart';
import 'package:nabox_offline_signer/offline.dart';

class ScanRequestScreen extends StatefulWidget {
  const ScanRequestScreen({super.key, required this.privateKeyHex});
  final String privateKeyHex;

  @override
  State<ScanRequestScreen> createState() => _ScanRequestScreenState();
}

class _ScanRequestScreenState extends State<ScanRequestScreen> {
  final _signer = OfflineSignerApp();
  OfflineScanProgress? _progress;
  String? _error;

  void _onBarcode(BarcodeCapture capture) {
    for (final barcode in capture.barcodes) {
      final raw = barcode.rawValue;
      if (raw == null) continue;
      try {
        final next = _signer.scanQrFrame(raw);
        setState(() {
          _progress = next;
          _error = null;
        });
        if (next.isComplete && next.packet != null) {
          final packet = next.packet!;
          _signer.resetScanner();
          Navigator.of(context).pushReplacement(MaterialPageRoute(
            builder: (_) => ReviewAndSignScreen(
              signer: _signer,
              packet: packet,
              privateKeyHex: widget.privateKeyHex,
            ),
          ));
          return;
        }
      } on FormatException catch (e) {
        setState(() => _error = e.message);
      }
    }
  }

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      appBar: AppBar(title: const Text('Scan Signing Request')),
      body: Stack(
        children: [
          MobileScanner(onDetect: _onBarcode),
          if (_progress != null)
            Align(
              alignment: Alignment.bottomCenter,
              child: Padding(
                padding: const EdgeInsets.all(24),
                child: Text(
                  'Frames: ${_progress!.receivedCount}/${_progress!.totalCount ?? "?"}',
                  style: const TextStyle(color: Colors.white, fontSize: 18),
                ),
              ),
            ),
          if (_error != null)
            Align(
              alignment: Alignment.topCenter,
              child: MaterialBanner(
                content: Text(_error!),
                actions: [
                  TextButton(
                    onPressed: () {
                      _signer.resetScanner();
                      setState(() {
                        _error = null;
                        _progress = null;
                      });
                    },
                    child: const Text('Reset'),
                  ),
                ],
              ),
            ),
        ],
      ),
    );
  }
}
```

### Step B — Independent Offline Review & Explicit Approval

```dart
class ReviewAndSignScreen extends StatefulWidget {
  const ReviewAndSignScreen({
    super.key,
    required this.signer,
    required this.packet,
    required this.privateKeyHex,
  });
  final OfflineSignerApp signer;
  final WalletSigningPacket packet;
  final String privateKeyHex;

  @override
  State<ReviewAndSignScreen> createState() => _ReviewAndSignScreenState();
}

class _ReviewAndSignScreenState extends State<ReviewAndSignScreen> {
  late final OfflineReviewSummary _summary =
      widget.signer.inspect(widget.packet);
  bool _blindConsent = false;

  void _sign() {
    final bundle = widget.signer.signAndExport(
      packet: widget.packet,
      privateKeyHex: widget.privateKeyHex,
      allowBlindSigning: _blindConsent,
    );
    Navigator.of(context).pushReplacement(MaterialPageRoute(
      builder: (_) => ExportSignedQrScreen(bundle: bundle),
    ));
  }

  @override
  Widget build(BuildContext context) {
    final ownsKey = widget.signer.canSign(widget.packet, widget.privateKeyHex);
    return Scaffold(
      appBar: AppBar(title: Text('Review #${_summary.shortId}')),
      body: ListView(
        padding: const EdgeInsets.all(16),
        children: [
          for (final w in _summary.warnings)
            Card(
              color: Colors.amber.shade100,
              child: ListTile(leading: const Icon(Icons.warning), title: Text(w)),
            ),
          for (final f in _summary.fields)
            ListTile(title: Text(f.label), subtitle: SelectableText(f.value)),
          if (_summary.requiresBlindSigning)
            CheckboxListTile(
              value: _blindConsent,
              onChanged: (v) => setState(() => _blindConsent = v ?? false),
              title: const Text('I explicitly consent to sign this unverified call'),
            ),
          const SizedBox(height: 16),
          FilledButton(
            onPressed: ownsKey && (!_summary.requiresBlindSigning || _blindConsent)
                ? _sign
                : null,
            child: Text(ownsKey ? 'Approve & Sign Offline' : 'Key Does Not Match Sender'),
          ),
        ],
      ),
    );
  }
}
```

### Step C — Display Animated Signed `ur:nabox-signing` QR (or Save `.nbsign`)

```dart
import 'dart:async';
import 'package:qr_flutter/qr_flutter.dart';

class ExportSignedQrScreen extends StatefulWidget {
  const ExportSignedQrScreen({super.key, required this.bundle});
  final OfflineSignedBundle bundle;

  @override
  State<ExportSignedQrScreen> createState() => _ExportSignedQrScreenState();
}

class _ExportSignedQrScreenState extends State<ExportSignedQrScreen> {
  int _index = 0;
  Timer? _timer;

  @override
  void initState() {
    super.initState();
    if (widget.bundle.qrFrames.length > 1) {
      _timer = Timer.periodic(
        const Duration(milliseconds: 500),
        (_) => setState(() => _index = (_index + 1) % widget.bundle.qrFrames.length),
      );
    }
  }

  @override
  void dispose() {
    _timer?.cancel();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    final frames = widget.bundle.qrFrames;
    return Scaffold(
      appBar: AppBar(title: Text('Signed #${widget.bundle.packet.shortId}')),
      body: Center(
        child: Column(
          mainAxisSize: MainAxisSize.min,
          children: [
            QrImageView(data: frames[_index], size: 280),
            const SizedBox(height: 12),
            Text('Frame ${_index + 1} / ${frames.length}'),
            if (widget.bundle.recommendFileExport)
              const Padding(
                padding: EdgeInsets.only(top: 8),
                child: Text('Tip: Export .nbsign file for faster handoff.'),
              ),
          ],
        ),
      ),
    );
  }
}
```
