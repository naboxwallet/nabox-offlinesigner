/// How the block that counts as final was chosen on an EVM node.
abstract final class WalletFinalitySource {
  /// The node's own `finalized` block tag.
  static const String tag = 'finalizedTag';

  /// The node has no `finalized` tag, so the head minus a fixed depth stands in.
  static const String depth = 'latestMinusDepth';
}

/// The basis of one finality reading, kept with whatever it released so the
/// weaker source stays visible afterwards. The node's own tag is the default
/// and is not written anywhere: only a depth reading is recorded.
class WalletFinalityBasis {
  const WalletFinalityBasis.tag()
      : source = WalletFinalitySource.tag,
        block = null,
        depth = null;

  /// [block] is the head minus [depth]: the block treated as final.
  WalletFinalityBasis.depth({
    required BigInt this.block,
    required int this.depth,
  }) : source = WalletFinalitySource.depth;

  final String source;
  final BigInt? block;
  final int? depth;

  bool get isDepth => source == WalletFinalitySource.depth;

  /// Fields added to a transaction status that was settled on this basis.
  Map<String, dynamic> get statusDetails => isDepth
      ? {
          'finalitySource': source,
          'finalityDepth': '$depth',
          'finalityBlock': '$block',
        }
      : const {};

  Map<String, dynamic> toJson() => {
        'source': source,
        if (isDepth) 'depth': depth,
        if (isDepth) 'block': '$block',
      };

  /// Throws [FormatException] for anything but a well-formed depth reading.
  factory WalletFinalityBasis.fromJson(Object? json) {
    if (json is! Map || json['source'] != WalletFinalitySource.depth) {
      throw const FormatException('Unknown finality basis');
    }
    final depth = json['depth'];
    final block = BigInt.tryParse('${json['block']}');
    if (depth is! int ||
        depth < 1 ||
        depth > 100000 ||
        block == null ||
        block < BigInt.zero) {
      throw const FormatException('Invalid finality depth');
    }
    return WalletFinalityBasis.depth(block: block, depth: depth);
  }

  /// The basis recorded in transaction status [details], or null for the
  /// node's own tag (which records nothing).
  static WalletFinalityBasis? fromStatusDetails(Map<String, dynamic> details) {
    if (details['finalitySource'] != WalletFinalitySource.depth) return null;
    final depth = int.tryParse('${details['finalityDepth']}');
    final block = BigInt.tryParse('${details['finalityBlock']}');
    if (depth == null || block == null) return null;
    return WalletFinalityBasis.depth(block: block, depth: depth);
  }

  @override
  bool operator ==(Object other) =>
      other is WalletFinalityBasis &&
      other.source == source &&
      other.block == block &&
      other.depth == depth;

  @override
  int get hashCode => Object.hash(source, block, depth);
}

/// An account's finalized sequence number and the basis it was read on.
typedef WalletFinalizedNonce = ({BigInt nonce, WalletFinalityBasis basis});

/// The node answered, explicitly, that it has no `finalized` block to read:
/// it rejects the tag, or has no block behind it. A timeout, a transport
/// failure or any other error is NOT this: it says nothing about finality and
/// never leads to a weaker source.
class WalletFinalityUnsupported extends StateError {
  WalletFinalityUnsupported(super.message);
}
