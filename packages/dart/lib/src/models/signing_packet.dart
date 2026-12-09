import 'dart:convert';

import 'package:crypto/crypto.dart';

import 'signing_network.dart';

/// Top-level NOSP-1 packet kinds.
enum WalletSigningPacketKind {
  transactionRequest,
  transactionResult,
  messageResult,
  publicAccount,
  statusReport,
}

/// Keys forbidden anywhere inside a NOSP-1 wire map to prevent prototype
/// pollution across multi-language decoders (NOSP-1 Common §3.4).
const Set<String> forbiddenPacketKeys = {
  '__proto__',
  'constructor',
  'prototype',
};

/// Bounded immutable NOSP-1 v1 handoff packet.
///
/// The `digest` detects transport corruption and correlates envelopes; it
/// NEVER authenticates signing or broadcast provenance.
class WalletSigningPacket {
  WalletSigningPacket._({
    required this.kind,
    required this.network,
    required this.sender,
    required this.scheme,
    required this.payload,
    required this.id,
    required this.requestId,
    required this.digest,
    required this.createdAt,
  });

  static const int protocolVersion = 1;
  static const int maximumBytes = 256 * 1024;
  static const int maximumTransactions = 20;
  static const int maximumDepth = 20;
  static const int maximumMapEntries = 128;
  static const int maximumKeyLength = 128;
  static const int maximumArrayLength = 4096;
  static const int maximumSafeInteger = 9007199254740991;
  static const int maximumCreatedAtMillis = 8640000000000000;

  final WalletSigningPacketKind kind;
  final WalletToolNetwork network;
  final String sender;
  final String scheme;
  final String id;
  final String requestId;
  final String digest;
  final DateTime createdAt;
  final Map<String, dynamic> payload;

  bool get isTransactionRequest =>
      kind == WalletSigningPacketKind.transactionRequest;
  bool get isTransactionResult =>
      kind == WalletSigningPacketKind.transactionResult;
  String get shortId => requestId.substring(0, 8);

  List<Map<String, dynamic>> get transactions => (payload['transactions']
              as List? ??
          const [])
      .map((e) => Map<String, dynamic>.unmodifiable(e as Map<String, dynamic>))
      .toList(growable: false);

  factory WalletSigningPacket.create({
    required WalletSigningPacketKind kind,
    required WalletToolNetwork network,
    required String sender,
    required String scheme,
    required Map<String, dynamic> payload,
    String? requestId,
    DateTime? createdAt,
  }) {
    final time = (createdAt ?? DateTime.now()).toUtc();
    final wire = <String, dynamic>{
      'version': protocolVersion,
      'kind': kind.name,
      'network': network.toJson(),
      'sender': sender,
      'scheme': scheme,
      'createdAt': time.millisecondsSinceEpoch.toString(),
      'payload': payload,
    };
    final seed =
        sha256.convert(utf8.encode(canonicalSigningJson(wire))).toString();
    wire['requestId'] = requestId ?? seed;
    final digest =
        sha256.convert(utf8.encode(canonicalSigningJson(wire))).toString();
    return WalletSigningPacket.fromJson(
      {...wire, 'id': digest, 'digest': digest},
    );
  }

  factory WalletSigningPacket.fromJson(Map<String, dynamic> json) {
    final bytes = utf8.encode(jsonEncode(json));
    if (bytes.length > maximumBytes ||
        json.keys.any((k) => !const {
              'version',
              'kind',
              'network',
              'sender',
              'scheme',
              'createdAt',
              'payload',
              'requestId',
              'id',
              'digest',
            }.contains(k)) ||
        json['version'] != protocolVersion) {
      throw const FormatException('Unsupported or oversized signing packet');
    }
    _validateWire(json, 0);
    WalletSigningPacketKind? kind;
    for (final k in WalletSigningPacketKind.values) {
      if (k.name == json['kind']) {
        kind = k;
        break;
      }
    }
    if (kind == null || json['network'] is! Map || json['payload'] is! Map) {
      throw const FormatException('Invalid packet structure');
    }
    final digest = _string(json, 'digest', 64);
    final id = _string(json, 'id', 64);
    final rid = _string(json, 'requestId', 64);
    if (!RegExp(r'^[0-9a-f]{64}$').hasMatch(digest) ||
        id != digest ||
        !RegExp(r'^[0-9a-f]{64}$').hasMatch(rid)) {
      throw const FormatException('Invalid packet identifier');
    }
    final body = Map<String, dynamic>.from(json)
      ..remove('id')
      ..remove('digest');
    if (sha256.convert(utf8.encode(canonicalSigningJson(body))).toString() !=
        digest) {
      throw const FormatException('Packet digest mismatch');
    }
    final p = _freeze(json['payload']) as Map<String, dynamic>;
    final tx = p['transactions'];
    if (tx != null &&
        (tx is! List ||
            tx.isEmpty ||
            tx.length > maximumTransactions ||
            tx.any((e) => e is! Map))) {
      throw const FormatException('Invalid transaction batch');
    }
    if ((kind == WalletSigningPacketKind.transactionRequest ||
            kind == WalletSigningPacketKind.transactionResult) &&
        tx == null) {
      throw const FormatException('Missing transaction batch');
    }
    final timeWire = _string(json, 'createdAt', 20);
    final millis = int.tryParse(timeWire);
    if (millis == null ||
        millis < 0 ||
        millis > maximumCreatedAtMillis ||
        millis.toString() != timeWire) {
      throw const FormatException('Invalid creation time');
    }
    return WalletSigningPacket._(
      kind: kind,
      network: WalletToolNetwork.fromJson(
        Map<String, dynamic>.from(json['network'] as Map),
      ),
      sender: _string(json, 'sender', 160),
      scheme: _string(json, 'scheme', 64),
      payload: p,
      id: id,
      requestId: rid,
      digest: digest,
      createdAt: DateTime.fromMillisecondsSinceEpoch(millis, isUtc: true),
    );
  }

  Map<String, dynamic> toJson() => {
        'version': protocolVersion,
        'kind': kind.name,
        'network': network.toJson(),
        'sender': sender,
        'scheme': scheme,
        'createdAt': createdAt.millisecondsSinceEpoch.toString(),
        'payload': payload,
        'requestId': requestId,
        'id': id,
        'digest': digest,
      };
}

/// Decoded action summary returned by independent offline/online review.
class WalletSigningAction {
  const WalletSigningAction({
    required this.type,
    required this.to,
    required this.amount,
    required this.maximumFee,
    this.contract,
    this.spender,
    this.tokenId,
    this.nonce,
    this.details = const {},
  });

  final String type;
  final String to;
  final String amount;
  final String maximumFee;
  final String? contract;
  final String? spender;
  final String? tokenId;
  final String? nonce;
  final Map<String, dynamic> details;
}

/// Result of pre-broadcast live chain validation.
class WalletSigningPreflight {
  const WalletSigningPreflight({
    required this.packet,
    required this.actions,
    required this.canBroadcast,
    this.warnings = const [],
  });

  final WalletSigningPacket packet;
  final List<WalletSigningAction> actions;
  final bool canBroadcast;
  final List<String> warnings;
}

/// On-chain execution and finality observation for a single transaction hash.
class WalletTransactionStatus {
  const WalletTransactionStatus({
    required this.transactionHash,
    required this.execution,
    required this.finality,
    this.blockNumber,
    this.feePaid,
    this.details = const {},
  });

  final String transactionHash;
  final String execution;
  final String finality;
  final String? blockNumber;
  final String? feePaid;
  final Map<String, dynamic> details;
}

/// Canonical JSON encoder defined by NOSP-1 Common §3.3.
///
/// Recursively sorts map keys by UTF-16 code units, preserves array order,
/// emits no insignificant whitespace, and uses standard RFC 8259 escaping.
String canonicalSigningJson(Object? value) {
  if (value is Map) {
    final keys = value.keys.cast<String>().toList()..sort();
    return '{${keys.map((k) => '${jsonEncode(k)}:${canonicalSigningJson(value[k])}').join(',')}}';
  }
  if (value is List) return '[${value.map(canonicalSigningJson).join(',')}]';
  return jsonEncode(value);
}

String _string(Map<String, dynamic> m, String k, int max) {
  final v = m[k];
  if (v is! String || v.isEmpty || v.length > max) {
    throw FormatException('Invalid $k');
  }
  return v;
}

void _validateWire(Object? v, int depth) {
  if (depth > WalletSigningPacket.maximumDepth) {
    throw const FormatException('Packet nesting exceeds limit');
  }
  if (v is Map) {
    if (v.length > WalletSigningPacket.maximumMapEntries) {
      throw const FormatException('Too many packet fields');
    }
    for (final e in v.entries) {
      final k = e.key;
      if (k is! String ||
          k.length > WalletSigningPacket.maximumKeyLength ||
          forbiddenPacketKeys.contains(k)) {
        throw const FormatException('Invalid packet key');
      }
      _validateWire(e.value, depth + 1);
    }
  } else if (v is List) {
    if (v.length > WalletSigningPacket.maximumArrayLength) {
      throw const FormatException('Array exceeds limit');
    }
    for (final e in v) {
      _validateWire(e, depth + 1);
    }
  } else if (v is num) {
    if (v is! int || v.abs() > WalletSigningPacket.maximumSafeInteger) {
      throw const FormatException('Use decimal strings for large integers');
    }
  } else if (v != null && v is! String && v is! bool) {
    throw const FormatException('Unsupported packet value');
  }
}

Object? _freeze(Object? v) {
  if (v is Map) {
    return Map<String, dynamic>.unmodifiable(
      v.map((k, e) => MapEntry(k as String, _freeze(e))),
    );
  }
  if (v is List) return List<Object?>.unmodifiable(v.map(_freeze));
  return v;
}

/// Idiomatic open-standard aliases.
typedef SigningPacketKind = WalletSigningPacketKind;
typedef SigningPacket = WalletSigningPacket;
typedef SigningAction = WalletSigningAction;
typedef SigningPreflight = WalletSigningPreflight;
typedef TransactionStatus = WalletTransactionStatus;
