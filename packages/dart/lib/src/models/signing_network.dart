/// Network identity on the wire is public and contains no remote RPC routing.
/// Imported labels, symbols and decimals are untrusted display hints. Render
/// monetary values with locally configured units only after network validation.
class WalletToolNetwork {
  const WalletToolNetwork({
    required this.chain,
    required this.name,
    required this.family,
    required this.networkId,
    required this.nativeSymbol,
    required this.decimals,
    this.rpcUrl,
  });

  final String chain;
  final String name;
  final String family;
  final String networkId;
  final String nativeSymbol;
  final int decimals;

  /// Local trusted endpoint URL used ONLY by online coordinator methods.
  /// Never serialized into wire packets.
  final String? rpcUrl;

  /// Native coin (UTXO) families supported by `utxo-transaction-v1`.
  static const Set<String> utxoFamilies = {
    'btc',
    'ltc',
    'doge',
    'bch',
    'fch',
    'tbc',
    'dash',
  };

  /// TRON mainnet genesis block hash (block 0), identifying the TAPOS chain.
  static const String tronMainnetGenesis =
      '00000000000000001ebf88508a03865c71d452e25f4d51194196a1d22b6653dc';

  /// Convenience constructor for a standard EVM network (`eip155:<chainId>`).
  factory WalletToolNetwork.evm({
    required BigInt chainId,
    required String chain,
    required String name,
    required String nativeSymbol,
    int decimals = 18,
    String? rpcUrl,
  }) {
    if (chainId <= BigInt.zero) {
      throw ArgumentError.value(chainId, 'chainId', 'Must be positive');
    }
    return WalletToolNetwork(
      chain: chain,
      name: name,
      family: 'evm',
      networkId: 'eip155:$chainId',
      nativeSymbol: nativeSymbol,
      decimals: decimals,
      rpcUrl: rpcUrl,
    );
  }

  /// Convenience constructor for TRON mainnet.
  factory WalletToolNetwork.tronMainnet({String? rpcUrl}) => WalletToolNetwork(
        chain: 'TRON',
        name: 'TRON',
        family: 'tron',
        networkId: 'tron:$tronMainnetGenesis',
        nativeSymbol: 'TRX',
        decimals: 6,
        rpcUrl: rpcUrl,
      );

  /// Convenience constructor for a supported UTXO mainnet (`btc`, `ltc`,
  /// `doge`, `bch`, `fch`, `tbc`, `dash`).
  factory WalletToolNetwork.utxoMainnet(
    String family, {
    String? name,
    String? rpcUrl,
  }) {
    final normalized = family.toLowerCase();
    if (!utxoFamilies.contains(normalized)) {
      throw ArgumentError.value(family, 'family', 'Unsupported UTXO family');
    }
    final code = normalized.toUpperCase();
    return WalletToolNetwork(
      chain: code,
      name: name ?? code,
      family: normalized,
      networkId: '$normalized:mainnet',
      nativeSymbol: code,
      decimals: normalized == 'tbc' ? 6 : 8,
      rpcUrl: rpcUrl,
    );
  }

  /// Convenience constructor for NERVE mainnet (`chainId = 9`).
  factory WalletToolNetwork.nerveMainnet({String? rpcUrl}) => WalletToolNetwork(
        chain: 'NERVE',
        name: 'NERVE Network',
        family: 'nerve',
        networkId: 'nerve:mainnet',
        nativeSymbol: 'NVT',
        decimals: 8,
        rpcUrl: rpcUrl,
      );

  bool get isUtxo => utxoFamilies.contains(family);

  /// NERVE mainnet account/asset network (chainId 9), using NERVE binary
  /// transaction format.
  bool get isNerve => family == 'nerve';

  bool get isNerveMainnet =>
      isNerve &&
      chain == 'NERVE' &&
      networkId == 'nerve:mainnet' &&
      nativeSymbol == 'NVT' &&
      decimals == 8;

  WalletToolNetwork withRpcUrl(String url) => WalletToolNetwork(
        chain: chain,
        name: name,
        family: family,
        networkId: networkId,
        nativeSymbol: nativeSymbol,
        decimals: decimals,
        rpcUrl: url,
      );

  Map<String, dynamic> toJson() => {
        'chain': chain,
        'name': name,
        'family': family,
        'networkId': networkId,
        'nativeSymbol': nativeSymbol,
        'decimals': decimals,
      };

  factory WalletToolNetwork.fromJson(Map<String, dynamic> json) {
    if (json.keys.any((k) => !const {
          'chain',
          'name',
          'family',
          'networkId',
          'nativeSymbol',
          'decimals',
        }.contains(k))) {
      throw const FormatException('Unknown network field');
    }
    final n = WalletToolNetwork(
      chain: _readString(json, 'chain', 64),
      name: _readString(json, 'name', 128),
      family: _readString(json, 'family', 32),
      networkId: _readString(json, 'networkId', 160),
      nativeSymbol: _readString(json, 'nativeSymbol', 32),
      decimals: json['decimals'] is int ? json['decimals'] as int : -1,
    );
    if (n.decimals < 0 ||
        n.decimals > 36 ||
        (n.family == 'evm' &&
            !RegExp(r'^eip155:[1-9][0-9]{0,18}$').hasMatch(n.networkId)) ||
        (n.family == 'tron' &&
            !RegExp(r'^tron:[0-9a-f]{64}$').hasMatch(n.networkId)) ||
        (n.isUtxo &&
            (n.chain != n.family.toUpperCase() ||
                n.networkId != '${n.family}:mainnet' ||
                n.decimals != (n.family == 'tbc' ? 6 : 8))) ||
        (n.isNerve && !n.isNerveMainnet)) {
      throw const FormatException('Invalid network identity');
    }
    return n;
  }

  bool sameNetwork(WalletToolNetwork other) =>
      family == other.family &&
      networkId == other.networkId &&
      (!isUtxo || chain == other.chain);

  BigInt get evmChainId => family == 'evm'
      ? BigInt.parse(networkId.substring(7))
      : throw StateError('Not EVM');

  static String _readString(Map<String, dynamic> m, String k, int max) {
    final v = m[k];
    if (v is! String || v.isEmpty || v.length > max) {
      throw FormatException('Invalid $k');
    }
    return v;
  }
}

/// Idiomatic open-standard alias for [WalletToolNetwork].
typedef SigningNetwork = WalletToolNetwork;
