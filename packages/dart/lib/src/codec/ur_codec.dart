import 'dart:typed_data';

import 'package:pointycastle/digests/sha256.dart';

/// Minimal pure-Dart Uniform Resource (UR) codec.
///
/// UR is the air-gapped serialization format used by Keystone (and
/// other QR-based hardware wallets). The full spec covers fountain
/// codes for very large payloads; we ship the **single-part** path
/// that fits in one QR — enough for `crypto-account`, `crypto-hdkey`,
/// `eth-sign-request`, and `eth-signature` payloads on EVM chains.
///
/// Wire format (single-part):
///   ur:<type>/<bytewords-of-cbor>
///
/// References:
///   - https://github.com/BlockchainCommons/Research/blob/master/papers/bcr-2020-005-ur.md
///   - https://github.com/KeystoneHQ/Keystone-developer-hub
class UrCodec {
  UrCodec._();

  // ── Public API ─────────────────────────────────────────────────────────────

  /// Encode a CBOR payload into a single-part UR string.
  static String encodeSinglePart({
    required String type,
    required Uint8List cbor,
  }) {
    final bw = _bytewordsEncodeMinimal(cbor);
    return 'ur:$type/$bw';
  }

  /// Encode a CBOR payload into one or more sequenced UR parts.
  ///
  /// Wire format: `ur:<type>/<seq>-<total>/<bytewords-of-fragment>`,
  /// where each fragment is a BCR-2020-009 fountain CBOR envelope
  /// `[seqNum, seqLen, messageLen, checksum, data]`. We emit only
  /// the non-redundant pure-fragment range (`seqNum ∈ [1, seqLen]`)
  /// — the LT-fountain XOR-redundant range is left out of v1 since
  /// it costs encoding complexity for benefit only when QR scans
  /// drop frames, which is rare for short-lived sign requests.
  ///
  /// Real Keystone devices accept the spec-compliant pure-fragment
  /// range as a degenerate fountain.
  ///
  /// [maxFragmentBytes] caps the raw source-segment bytes per QR
  /// (default 200 — keeps bytewords-encoded payload under ~600 chars,
  /// well inside QR-version-20 capacity at error level M).
  static List<String> encodeMultiPart({
    required String type,
    required Uint8List cbor,
    int maxFragmentBytes = 200,
  }) {
    if (cbor.isEmpty) {
      return [encodeSinglePart(type: type, cbor: cbor)];
    }
    if (cbor.length <= maxFragmentBytes) {
      return [encodeSinglePart(type: type, cbor: cbor)];
    }
    final total = (cbor.length / maxFragmentBytes).ceil();
    final messageLen = cbor.length;
    final checksum = _crc32(cbor);
    final out = <String>[];
    for (var i = 0; i < total; i++) {
      final start = i * maxFragmentBytes;
      final end = (start + maxFragmentBytes) > cbor.length
          ? cbor.length
          : start + maxFragmentBytes;
      final slice = Uint8List.sublistView(cbor, start, end);
      final fragment = _encodeFountainFragment(
        seqNum: i + 1,
        seqLen: total,
        messageLen: messageLen,
        checksum: checksum,
        data: slice,
      );
      final bw = _bytewordsEncodeMinimal(fragment);
      out.add('ur:$type/${i + 1}-$total/$bw');
    }
    return out;
  }

  /// CBOR-encode the BCR-2020-009 fountain envelope for one fragment.
  /// Spec: 5-element CBOR array
  ///   [ seqNum (uint),
  ///     seqLen (uint),
  ///     messageLen (uint),
  ///     checksum (uint, CRC-32 of original message),
  ///     data (bytes) ]
  static Uint8List _encodeFountainFragment({
    required int seqNum,
    required int seqLen,
    required int messageLen,
    required int checksum,
    required Uint8List data,
  }) {
    final out = BytesBuilder();
    out.addByte(0x85); // CBOR array, length 5 (major type 4 | 0x05)
    _writeCborUint(out, seqNum);
    _writeCborUint(out, seqLen);
    _writeCborUint(out, messageLen);
    _writeCborUint(out, checksum);
    _writeCborBytes(out, data);
    return out.toBytes();
  }

  static _UrFountainFragment? _decodeFountainFragment(Uint8List cbor) {
    if (cbor.isEmpty) return null;
    if (cbor[0] != 0x85) return null; // not an array of length 5
    var i = 1;
    int? readUint() {
      final result = _readCborUint(cbor, i);
      if (result == null) return null;
      i = result.$2;
      return result.$1;
    }

    final sequence = readUint();
    final total = readUint();
    final messageLength = readUint();
    final checksum = readUint();
    if (sequence == null ||
        total == null ||
        messageLength == null ||
        checksum == null) {
      return null;
    }
    final bytesResult = _readCborBytes(cbor, i);
    if (bytesResult == null || bytesResult.$2 != cbor.length) return null;
    return _UrFountainFragment(
      sequence: sequence,
      total: total,
      messageLength: messageLength,
      checksum: checksum,
      data: bytesResult.$1,
    );
  }

  static void _writeCborUint(BytesBuilder out, int v) {
    if (v < 24) {
      out.addByte(v);
    } else if (v < 0x100) {
      out.addByte(0x18);
      out.addByte(v);
    } else if (v < 0x10000) {
      out.addByte(0x19);
      out.addByte((v >> 8) & 0xFF);
      out.addByte(v & 0xFF);
    } else if (v < 0x100000000) {
      out.addByte(0x1A);
      out.addByte((v >> 24) & 0xFF);
      out.addByte((v >> 16) & 0xFF);
      out.addByte((v >> 8) & 0xFF);
      out.addByte(v & 0xFF);
    } else {
      out.addByte(0x1B);
      // Dart ints are 64-bit; emit as big-endian 8 bytes.
      for (var s = 56; s >= 0; s -= 8) {
        out.addByte((v >> s) & 0xFF);
      }
    }
  }

  static void _writeCborBytes(BytesBuilder out, Uint8List bytes) {
    final len = bytes.length;
    if (len < 24) {
      out.addByte(0x40 | len);
    } else if (len < 0x100) {
      out.addByte(0x58);
      out.addByte(len);
    } else if (len < 0x10000) {
      out.addByte(0x59);
      out.addByte((len >> 8) & 0xFF);
      out.addByte(len & 0xFF);
    } else if (len < 0x100000000) {
      out.addByte(0x5A);
      out.addByte((len >> 24) & 0xFF);
      out.addByte((len >> 16) & 0xFF);
      out.addByte((len >> 8) & 0xFF);
      out.addByte(len & 0xFF);
    } else {
      out.addByte(0x5B);
      for (var s = 56; s >= 0; s -= 8) {
        out.addByte((len >> s) & 0xFF);
      }
    }
    out.add(bytes);
  }

  /// Read a CBOR positive uint starting at [offset]. Returns
  /// `(value, nextOffset)` or `null` on parse error.
  static (int, int)? _readCborUint(Uint8List bytes, int offset) {
    if (offset >= bytes.length) return null;
    final b = bytes[offset];
    final majorType = (b >> 5) & 0x07;
    if (majorType != 0) return null; // not a positive uint
    final low = b & 0x1F;
    if (low < 24) return (low, offset + 1);
    if (low == 24) {
      if (offset + 1 >= bytes.length) return null;
      return (bytes[offset + 1], offset + 2);
    }
    if (low == 25) {
      if (offset + 2 >= bytes.length) return null;
      return ((bytes[offset + 1] << 8) | bytes[offset + 2], offset + 3);
    }
    if (low == 26) {
      if (offset + 4 >= bytes.length) return null;
      final v = (bytes[offset + 1] << 24) |
          (bytes[offset + 2] << 16) |
          (bytes[offset + 3] << 8) |
          bytes[offset + 4];
      return (v, offset + 5);
    }
    if (low == 27) {
      if (offset + 8 >= bytes.length) return null;
      var v = 0;
      for (var s = 0; s < 8; s++) {
        v = (v << 8) | bytes[offset + 1 + s];
      }
      return (v, offset + 9);
    }
    return null;
  }

  /// Read a CBOR byte string starting at [offset].
  static (Uint8List, int)? _readCborBytes(Uint8List bytes, int offset) {
    if (offset >= bytes.length) return null;
    final b = bytes[offset];
    final majorType = (b >> 5) & 0x07;
    if (majorType != 2) return null; // not a byte string
    final low = b & 0x1F;
    int len;
    int dataStart;
    if (low < 24) {
      len = low;
      dataStart = offset + 1;
    } else if (low == 24) {
      if (offset + 1 >= bytes.length) return null;
      len = bytes[offset + 1];
      dataStart = offset + 2;
    } else if (low == 25) {
      if (offset + 2 >= bytes.length) return null;
      len = (bytes[offset + 1] << 8) | bytes[offset + 2];
      dataStart = offset + 3;
    } else if (low == 26) {
      if (offset + 4 >= bytes.length) return null;
      len = (bytes[offset + 1] << 24) |
          (bytes[offset + 2] << 16) |
          (bytes[offset + 3] << 8) |
          bytes[offset + 4];
      dataStart = offset + 5;
    } else if (low == 27) {
      if (offset + 8 >= bytes.length) return null;
      var v = 0;
      for (var s = 0; s < 8; s++) {
        v = (v << 8) | bytes[offset + 1 + s];
      }
      len = v;
      dataStart = offset + 9;
    } else {
      return null;
    }
    if (dataStart + len > bytes.length) return null;
    return (
      Uint8List.sublistView(bytes, dataStart, dataStart + len),
      dataStart + len,
    );
  }

  /// Decode a single-part UR string. Throws [FormatException] on
  /// malformed input or checksum mismatch.
  static UrParts decodeSinglePart(String ur) {
    final lower = ur.trim().toLowerCase();
    if (!lower.startsWith('ur:')) {
      throw const FormatException('Not a UR string (missing ur: prefix)');
    }
    final rest = lower.substring(3);
    final slash = rest.indexOf('/');
    if (slash < 0) {
      throw const FormatException('Missing / between type and payload');
    }
    final type = rest.substring(0, slash);
    final bw = rest.substring(slash + 1);
    if (type.isEmpty) {
      throw const FormatException('Empty UR type');
    }
    if (bw.contains('/')) {
      throw const FormatException(
          'Multi-part UR sequences not supported by single-part decoder');
    }
    final cbor = _bytewordsDecodeMinimal(bw);
    return UrParts(type: type, cbor: cbor);
  }

  /// Stateful collector for multi-part UR fragments emitted by
  /// [encodeMultiPart]. Call [add] for each scanned QR; once
  /// [isComplete], read [decoded].
  ///
  /// Tolerates duplicates (rescans of the same fragment) and
  /// out-of-order arrival — useful when the user pans across an
  /// animated QR that loops.
  static UrPartsCollector multiPartCollector(
    String type, {
    int maximumFrames = 4096,
    int maximumMessageBytes = 16 * 1024 * 1024,
  }) {
    if (type.trim().isEmpty || maximumFrames < 1 || maximumMessageBytes < 1) {
      throw ArgumentError('Invalid multipart UR collector bounds.');
    }
    return UrPartsCollector._(
      type.trim().toLowerCase(),
      maximumFrames,
      maximumMessageBytes,
    );
  }

  // ── Bytewords (minimal style: lowercase pairs) ─────────────────────────────
  //
  // Each byte is represented by a 2-character bytewords pair drawn from
  // the official 256-word table. The "minimal" style concatenates only
  // the first and last letters of each word, so each byte → 2 chars.
  // After all data bytes a 4-byte CRC32 (big-endian) is appended for
  // integrity, also encoded as 4 minimal-style chars (2 chars × 2 bytes
  // → wait: 4 bytes × 2 chars = 8 chars).

  /// Encode [bytes] as minimal-style Bytewords (lowercase, no
  /// separators), with a CRC32 checksum appended.
  static String _bytewordsEncodeMinimal(Uint8List bytes) {
    final crc = _crc32(bytes);
    final all = Uint8List(bytes.length + 4)
      ..setRange(0, bytes.length, bytes)
      ..setRange(bytes.length, bytes.length + 4, [
        (crc >> 24) & 0xFF,
        (crc >> 16) & 0xFF,
        (crc >> 8) & 0xFF,
        crc & 0xFF,
      ]);
    final sb = StringBuffer();
    for (final b in all) {
      final word = _bytewordsTable[b];
      sb.write(word[0]);
      sb.write(word[word.length - 1]);
    }
    return sb.toString();
  }

  /// Decode minimal-style Bytewords back into the original bytes,
  /// stripping and verifying the trailing CRC32.
  static Uint8List _bytewordsDecodeMinimal(String bw) {
    if (bw.length.isOdd || bw.length < 8) {
      throw const FormatException('Bytewords payload too short');
    }
    final out = Uint8List(bw.length ~/ 2);
    for (var i = 0; i < out.length; i++) {
      final pair = bw.substring(i * 2, i * 2 + 2);
      final byte = _bytewordsLookup[pair];
      if (byte == null) {
        throw FormatException('Unknown bytewords pair: $pair');
      }
      out[i] = byte;
    }
    if (out.length < 4) {
      throw const FormatException('Decoded payload missing CRC32');
    }
    final dataLen = out.length - 4;
    final data = Uint8List.sublistView(out, 0, dataLen);
    final crc = (out[dataLen] << 24) |
        (out[dataLen + 1] << 16) |
        (out[dataLen + 2] << 8) |
        out[dataLen + 3];
    final expected = _crc32(data);
    if (crc != expected & 0xFFFFFFFF) {
      throw const FormatException('Bytewords CRC32 mismatch');
    }
    return data;
  }

  // ── CRC32 (IEEE polynomial, used by UR) ────────────────────────────────────

  static int _crc32(Uint8List bytes) {
    var crc = 0xFFFFFFFF;
    for (final b in bytes) {
      crc = crc ^ b;
      for (var i = 0; i < 8; i++) {
        final mask = -(crc & 1);
        crc = (crc >> 1) ^ (0xEDB88320 & mask);
      }
    }
    return ~crc & 0xFFFFFFFF;
  }

  // ── Bytewords table ────────────────────────────────────────────────────────
  //
  // The full table is 256 entries of 4 lowercase letters each, drawn
  // from the BCR-2020-012 spec. We only need the minimal-style
  // first/last pair lookup, but keep the full word so future callers
  // can pretty-print "standard"-style payloads.
  static const List<String> _bytewordsTable = <String>[
    'able',
    'acid',
    'also',
    'apex',
    'aqua',
    'arch',
    'atom',
    'aunt',
    'away',
    'axis',
    'back',
    'bald',
    'barn',
    'belt',
    'beta',
    'bias',
    'blue',
    'body',
    'brag',
    'brew',
    'bulb',
    'buzz',
    'calm',
    'cash',
    'cats',
    'chef',
    'city',
    'claw',
    'code',
    'cola',
    'cook',
    'cost',
    'crux',
    'curl',
    'cusp',
    'cyan',
    'dark',
    'data',
    'days',
    'deli',
    'dice',
    'diet',
    'door',
    'down',
    'draw',
    'drop',
    'drum',
    'dull',
    'duty',
    'each',
    'easy',
    'echo',
    'edge',
    'epic',
    'even',
    'exam',
    'exit',
    'eyes',
    'fact',
    'fair',
    'fern',
    'figs',
    'film',
    'fish',
    'fizz',
    'flap',
    'flew',
    'flux',
    'foxy',
    'free',
    'frog',
    'fuel',
    'fund',
    'gala',
    'game',
    'gear',
    'gems',
    'gift',
    'girl',
    'glow',
    'good',
    'gray',
    'grim',
    'guru',
    'gush',
    'gyro',
    'half',
    'hang',
    'hard',
    'hawk',
    'heat',
    'help',
    'high',
    'hill',
    'holy',
    'hope',
    'horn',
    'huts',
    'iced',
    'idea',
    'idle',
    'inch',
    'inky',
    'into',
    'iris',
    'iron',
    'item',
    'jade',
    'jazz',
    'join',
    'jolt',
    'jowl',
    'judo',
    'jugs',
    'jump',
    'junk',
    'jury',
    'keep',
    'keno',
    'kept',
    'keys',
    'kick',
    'kiln',
    'king',
    'kite',
    'kiwi',
    'knob',
    'lamb',
    'lava',
    'lazy',
    'leaf',
    'legs',
    'liar',
    'limp',
    'lion',
    'list',
    'logo',
    'loud',
    'love',
    'luau',
    'luck',
    'lung',
    'main',
    'many',
    'math',
    'maze',
    'memo',
    'menu',
    'meow',
    'mild',
    'mint',
    'miss',
    'monk',
    'nail',
    'navy',
    'need',
    'news',
    'next',
    'noon',
    'note',
    'numb',
    'obey',
    'oboe',
    'omit',
    'onyx',
    'open',
    'oval',
    'owls',
    'paid',
    'part',
    'peck',
    'play',
    'plus',
    'poem',
    'pool',
    'pose',
    'puff',
    'puma',
    'purr',
    'quad',
    'quiz',
    'race',
    'ramp',
    'real',
    'redo',
    'rich',
    'road',
    'rock',
    'roof',
    'ruby',
    'ruin',
    'runs',
    'rust',
    'safe',
    'saga',
    'scar',
    'sets',
    'silk',
    'skew',
    'slot',
    'soap',
    'solo',
    'song',
    'stub',
    'surf',
    'swan',
    'taco',
    'task',
    'taxi',
    'tent',
    'tied',
    'time',
    'tiny',
    'toil',
    'tomb',
    'toys',
    'trip',
    'tuna',
    'twin',
    'ugly',
    'undo',
    'unit',
    'urge',
    'user',
    'vast',
    'very',
    'veto',
    'vial',
    'vibe',
    'view',
    'visa',
    'void',
    'vows',
    'wall',
    'wand',
    'warm',
    'wasp',
    'wave',
    'waxy',
    'webs',
    'what',
    'when',
    'whiz',
    'wolf',
    'work',
    'yank',
    'yawn',
    'yell',
    'yoga',
    'yurt',
    'zaps',
    'zero',
    'zest',
    'zinc',
    'zone',
    'zoom',
  ];

  static final Map<String, int> _bytewordsLookup = _buildLookup();

  static Map<String, int> _buildLookup() {
    final m = <String, int>{};
    for (var i = 0; i < _bytewordsTable.length; i++) {
      final w = _bytewordsTable[i];
      m['${w[0]}${w[w.length - 1]}'] = i;
    }
    return m;
  }
}

class UrParts {
  final String type;
  final Uint8List cbor;
  const UrParts({required this.type, required this.cbor});
}

/// Stateful re-assembly of multi-part URs emitted by
/// [UrCodec.encodeMultiPart]. Construct via
/// `UrCodec.multiPartCollector(type)`, feed scanned strings via
/// [add], then read [decoded] when [isComplete] is true.
class UrPartsCollector {
  final String _expectedType;
  final int _maximumFrames;
  final int _maximumMessageBytes;
  final Map<int, Uint8List> _parts = {};
  int? _expectedTotal;
  bool? _fountainMode;
  int? _messageLength;
  int? _messageChecksum;
  int _bufferedByteCount = 0;

  UrPartsCollector._(
    this._expectedType,
    this._maximumFrames,
    this._maximumMessageBytes,
  );

  bool get isComplete =>
      _expectedTotal != null && _parts.length == _expectedTotal;

  /// Number of distinct fragments collected so far.
  int get receivedCount => _parts.length;

  /// Total fragments needed (null until the first part is added).
  int? get totalCount => _expectedTotal;

  /// Sum of accepted fragment bytes, before any final reassembly copy.
  int get bufferedByteCount => _bufferedByteCount;

  /// Add a scanned UR string. Returns `true` if the fragment was
  /// recognized, `false` if it was for a different type / malformed /
  /// duplicate. Throws [FormatException] only on truly inconsistent
  /// input (different total than the first part claimed).
  bool add(String urString) {
    final lower = urString.trim().toLowerCase();
    if (!lower.startsWith('ur:')) return false;
    final rest = lower.substring(3);
    final firstSlash = rest.indexOf('/');
    if (firstSlash < 0) return false;
    final type = rest.substring(0, firstSlash);
    if (type != _expectedType) return false;
    final body = rest.substring(firstSlash + 1);
    final secondSlash = body.indexOf('/');
    if (secondSlash < 0) {
      return _addSinglePart(body);
    }
    final seqHeader = body.substring(0, secondSlash);
    final payload = body.substring(secondSlash + 1);
    final dash = seqHeader.indexOf('-');
    if (dash < 0) return false;
    final seq = int.tryParse(seqHeader.substring(0, dash));
    final total = int.tryParse(seqHeader.substring(dash + 1));
    if (seq == null ||
        total == null ||
        seq < 1 ||
        total < 1 ||
        seq > total ||
        total > _maximumFrames) {
      return false;
    }

    // Bytewords CRC and the inner fragment are checked before the first total
    // or message identity becomes collector state. A damaged first QR can
    // therefore never pin an unusable total/progress value.
    final raw = UrCodec._bytewordsDecodeMinimal(payload);
    final fountain = UrCodec._decodeFountainFragment(raw);
    if (raw.isNotEmpty && raw.first == 0x85 && fountain == null) {
      throw const FormatException('Malformed fountain UR fragment');
    }
    final isFountain = fountain != null;
    final fragmentData = fountain?.data ?? raw;
    if (fragmentData.isEmpty || fragmentData.length > _maximumMessageBytes) {
      throw const FormatException('UR fragment exceeds the payload bound');
    }
    if (isFountain &&
        (fountain.sequence != seq ||
            fountain.total != total ||
            fountain.messageLength < total ||
            fountain.messageLength > _maximumMessageBytes ||
            fountain.checksum > 0xffffffff)) {
      throw const FormatException('Fountain UR metadata mismatch');
    }

    if (_expectedTotal != null && _expectedTotal != total) {
      throw FormatException(
        'Mixed totals across multi-part UR fragments '
        '(saw $total, expected $_expectedTotal)',
      );
    }
    if (_fountainMode != null && _fountainMode != isFountain) {
      throw const FormatException('Mixed UR fragment formats');
    }
    if (isFountain &&
        ((_messageLength != null && _messageLength != fountain.messageLength) ||
            (_messageChecksum != null &&
                _messageChecksum != fountain.checksum))) {
      throw const FormatException('Mixed fountain UR messages');
    }

    final existing = _parts[seq];
    if (existing != null) {
      if (_bytesEqual(existing, fragmentData)) return false;
      throw const FormatException('Conflicting duplicate UR sequence');
    }
    final nextBufferedBytes = _bufferedByteCount + fragmentData.length;
    if (nextBufferedBytes > _maximumMessageBytes ||
        (isFountain && nextBufferedBytes > fountain.messageLength)) {
      throw const FormatException('UR message exceeds the payload bound');
    }

    _expectedTotal ??= total;
    _fountainMode ??= isFountain;
    if (isFountain) {
      _messageLength ??= fountain.messageLength;
      _messageChecksum ??= fountain.checksum;
    }
    final acceptedBytes = Uint8List.fromList(fragmentData);
    _parts[seq] = acceptedBytes;
    _bufferedByteCount = nextBufferedBytes;
    return true;
  }

  bool _addSinglePart(String payload) {
    final raw = UrCodec._bytewordsDecodeMinimal(payload);
    final fountain = UrCodec._decodeFountainFragment(raw);
    final data = fountain?.data ?? raw;
    if (data.length > _maximumMessageBytes) {
      throw const FormatException('UR message exceeds the payload bound');
    }
    if (_expectedTotal != null) {
      if (_expectedTotal != 1 || _fountainMode == true) {
        throw const FormatException('Mixed single-part and multipart UR');
      }
      final previous = _parts[1];
      if (previous != null && _bytesEqual(previous, data)) return false;
      throw const FormatException('Conflicting duplicate UR sequence');
    }
    _expectedTotal = 1;
    _fountainMode = false;
    final acceptedBytes = Uint8List.fromList(data);
    _parts[1] = acceptedBytes;
    _bufferedByteCount = acceptedBytes.length;
    return true;
  }

  /// Concatenated CBOR payload — only valid when [isComplete].
  Uint8List get decoded {
    final total = _expectedTotal;
    if (total == null || _parts.length != total) {
      throw StateError('Collector incomplete: ${_parts.length}/$total');
    }
    final ordered = <Uint8List>[];
    for (var i = 1; i <= total; i++) {
      final part = _parts[i];
      if (part == null) {
        throw StateError('Missing fragment $i of $total');
      }
      ordered.add(part);
    }
    final size = ordered.fold<int>(0, (a, b) => a + b.length);
    final out = Uint8List(size);
    var off = 0;
    for (final p in ordered) {
      out.setRange(off, off + p.length, p);
      off += p.length;
    }
    if (_fountainMode == true &&
        (out.length != _messageLength ||
            _messageChecksum == null ||
            UrCodec._crc32(out) != _messageChecksum)) {
      out.fillRange(0, out.length, 0);
      clear();
      throw const FormatException('Reassembled fountain UR checksum mismatch');
    }
    return out;
  }

  /// Convenience reset — drop accumulated state and start over with
  /// the same expected type.
  void clear() {
    for (final part in _parts.values) {
      part.fillRange(0, part.length, 0);
    }
    _parts.clear();
    _expectedTotal = null;
    _fountainMode = null;
    _messageLength = null;
    _messageChecksum = null;
    _bufferedByteCount = 0;
  }

  static bool _bytesEqual(List<int> left, List<int> right) {
    if (left.length != right.length) return false;
    var difference = 0;
    for (var index = 0; index < left.length; index++) {
      difference |= left[index] ^ right[index];
    }
    return difference == 0;
  }
}

class _UrFountainFragment {
  const _UrFountainFragment({
    required this.sequence,
    required this.total,
    required this.messageLength,
    required this.checksum,
    required this.data,
  });

  final int sequence;
  final int total;
  final int messageLength;
  final int checksum;
  final Uint8List data;
}

/// Helpers for the small set of UR types we need on EVM chains.
class UrEthHelpers {
  UrEthHelpers._();

  /// Hash a `eth-sign-request` request_id (UUIDv4 → 16-byte buffer).
  /// The Keystone spec maps `request_id` to a CBOR tag-37 UUID; we
  /// produce a deterministic id from a SHA-256 of the message bytes
  /// when no explicit UUID is available.
  static Uint8List requestIdFromBytes(Uint8List bytes) {
    final digest = SHA256Digest().process(bytes);
    return digest.sublist(0, 16);
  }
}

/// CBOR-style sign-request types (RFC 8949 + Blockchain Commons UR):
///   eth-sign-request: 401
///   crypto-account:   311
///   crypto-hdkey:     303
///   eth-signature:    402
class UrTypeIds {
  UrTypeIds._();
  static const String ethSignRequest = 'eth-sign-request';
  static const String cryptoAccount = 'crypto-account';
  static const String cryptoHdkey = 'crypto-hdkey';
  static const String ethSignature = 'eth-signature';
}
