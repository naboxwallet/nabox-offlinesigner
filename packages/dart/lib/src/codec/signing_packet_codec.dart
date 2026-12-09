import 'dart:convert';
import 'dart:typed_data';

import '../models/signing_packet.dart';
import 'ur_codec.dart';

/// Canonical, definite-length CBOR (RFC 8949 §4.2) and UR transport codec for
/// NOSP-1 packets. File (`.nbsign`) and QR (`ur:nabox-signing`) carry
/// byte-identical CBOR contents.
class SigningPacketCodec {
  SigningPacketCodec._();

  static const String urType = 'nabox-signing';
  static const String fileExtension = '.nbsign';

  static Uint8List encode(WalletSigningPacket packet) {
    final b = BytesBuilder();
    _write(b, packet.toJson());
    final out = b.toBytes();
    if (out.length > WalletSigningPacket.maximumBytes) {
      throw const FormatException('Packet exceeds limit');
    }
    return out;
  }

  static WalletSigningPacket decode(Uint8List bytes) {
    if (bytes.isEmpty || bytes.length > WalletSigningPacket.maximumBytes) {
      throw const FormatException('Packet exceeds limit');
    }
    final reader = _Reader(bytes);
    final value = reader.read(0);
    if (reader.offset != bytes.length || value is! Map<String, dynamic>) {
      throw const FormatException('Invalid packet CBOR');
    }
    final packet = WalletSigningPacket.fromJson(value);
    final canonical = encode(packet);
    if (!_equal(canonical, bytes)) {
      throw const FormatException('Noncanonical signing CBOR');
    }
    return packet;
  }

  static List<String> encodeFrames(
    WalletSigningPacket packet, {
    int fragmentBytes = 300,
  }) {
    if (fragmentBytes < 100 || fragmentBytes > 1000) {
      throw ArgumentError.value(fragmentBytes);
    }
    final cbor = encode(packet);
    final actualFragmentBytes = fragmentBytes < (cbor.length / 1024).ceil()
        ? (cbor.length / 1024).ceil()
        : fragmentBytes;
    return UrCodec.encodeMultiPart(
      type: urType,
      cbor: cbor,
      maxFragmentBytes: actualFragmentBytes,
    );
  }

  static void _head(BytesBuilder b, int major, int n) {
    if (n < 24) {
      b.addByte(major | n);
    } else if (n < 256) {
      b.add([major | 24, n]);
    } else if (n < 65536) {
      b.add([major | 25, n >> 8, n & 255]);
    } else if (n <= 0xffffffff) {
      b.addByte(major | 26);
      for (var i = 24; i >= 0; i -= 8) {
        b.addByte((n >> i) & 255);
      }
    } else {
      b.addByte(major | 27);
      for (var i = 56; i >= 0; i -= 8) {
        b.addByte((n >> i) & 255);
      }
    }
  }

  static void _write(BytesBuilder b, Object? v) {
    if (v == null) {
      b.addByte(0xf6);
    } else if (v is bool) {
      b.addByte(v ? 0xf5 : 0xf4);
    } else if (v is int) {
      _head(b, v >= 0 ? 0 : 0x20, v >= 0 ? v : -1 - v);
    } else if (v is String) {
      final s = utf8.encode(v);
      _head(b, 0x60, s.length);
      b.add(s);
    } else if (v is List) {
      _head(b, 0x80, v.length);
      for (final e in v) {
        _write(b, e);
      }
    } else if (v is Map) {
      final entries = v.entries.map((e) {
        final kb = BytesBuilder();
        _write(kb, e.key);
        return (kb.toBytes(), e.value);
      }).toList()
        ..sort((a, c) {
          final len = a.$1.length.compareTo(c.$1.length);
          if (len != 0) return len;
          for (var i = 0; i < a.$1.length; i++) {
            final x = a.$1[i].compareTo(c.$1[i]);
            if (x != 0) return x;
          }
          return 0;
        });
      _head(b, 0xa0, entries.length);
      for (final e in entries) {
        b.add(e.$1);
        _write(b, e.$2);
      }
    } else {
      throw const FormatException('Unsupported CBOR value');
    }
  }
}

/// Stateful collector for single-part or multi-part `ur:nabox-signing` QR
/// frames.
class SigningPacketCollector {
  final UrPartsCollector _collector = UrCodec.multiPartCollector(
    SigningPacketCodec.urType,
    maximumFrames: 1024,
    maximumMessageBytes: WalletSigningPacket.maximumBytes,
  );

  bool add(String frame) {
    if (frame.length > WalletSigningPacket.maximumBytes * 2 + 256) {
      throw const FormatException('QR exceeds limit');
    }
    return _collector.add(frame);
  }

  int get receivedCount => _collector.receivedCount;
  int? get totalCount => _collector.totalCount;
  bool get isComplete => _collector.isComplete;

  WalletSigningPacket get packet =>
      SigningPacketCodec.decode(_collector.decoded);

  void reset() => _collector.clear();
}

class _Reader {
  _Reader(this.bytes);
  final Uint8List bytes;
  int offset = 0;

  int byte() {
    if (offset >= bytes.length) throw const FormatException('Truncated CBOR');
    return bytes[offset++];
  }

  Object? read(int depth) {
    if (depth > WalletSigningPacket.maximumDepth) {
      throw const FormatException('CBOR nesting exceeds limit');
    }
    final h = byte();
    final major = h >> 5;
    final ai = h & 31;
    if (major == 7) {
      if (h == 0xf4) return false;
      if (h == 0xf5) return true;
      if (h == 0xf6) return null;
      throw const FormatException('Unsupported CBOR simple value');
    }
    int n;
    if (ai < 24) {
      n = ai;
    } else {
      final width = switch (ai) {
        24 => 1,
        25 => 2,
        26 => 4,
        27 => 8,
        _ => throw const FormatException('Indefinite CBOR rejected'),
      };
      var value = BigInt.zero;
      for (var i = 0; i < width; i++) {
        value = (value << 8) | BigInt.from(byte());
      }
      if (value > BigInt.from(WalletSigningPacket.maximumSafeInteger)) {
        throw const FormatException('CBOR integer exceeds limit');
      }
      n = value.toInt();
    }
    if (major == 0) return n;
    if (major == 1) return -1 - n;
    if (major == 3) {
      if (n > WalletSigningPacket.maximumBytes || offset + n > bytes.length) {
        throw const FormatException('Invalid text length');
      }
      final s = utf8.decode(bytes.sublist(offset, offset + n));
      offset += n;
      return s;
    }
    if (major == 4) {
      if (n > WalletSigningPacket.maximumArrayLength) {
        throw const FormatException('Array exceeds limit');
      }
      return List.generate(n, (_) => read(depth + 1));
    }
    if (major == 5) {
      if (n > WalletSigningPacket.maximumMapEntries) {
        throw const FormatException('Map exceeds limit');
      }
      final m = <String, dynamic>{};
      for (var i = 0; i < n; i++) {
        final k = read(depth + 1);
        if (k is! String ||
            m.containsKey(k) ||
            forbiddenPacketKeys.contains(k)) {
          throw const FormatException('Invalid or repeated CBOR key');
        }
        m[k] = read(depth + 1);
      }
      return m;
    }
    throw const FormatException('Unsupported CBOR type');
  }
}

bool _equal(List<int> a, List<int> b) {
  if (a.length != b.length) return false;
  for (var i = 0; i < a.length; i++) {
    if (a[i] != b[i]) return false;
  }
  return true;
}
