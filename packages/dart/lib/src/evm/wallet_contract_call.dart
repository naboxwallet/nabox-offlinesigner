import 'dart:typed_data';

import 'wallet_abi.dart';

/// How far an offline signer can verify a contract call it is asked to
/// sign. Only [verified] calls are signed without blind signing.
///
/// No contract address is hardcoded in the SDK: a call is verified only when
/// its meaning does not depend on which contract receives it (standard token
/// and NFT calls). Swaps, wrapping and any other contract's own functions are
/// signed blind, as for a DApp.
enum WalletCallVerification {
  /// A standard token or NFT call decoded exactly: what the review shows is
  /// what the call asks the contract to do.
  verified,

  /// The function is recognised by its name only; what it does depends on the
  /// contract, which an air-gapped signer cannot verify.
  selectorOnly,

  /// Nothing recognised; only the raw calldata can be shown.
  unknown,
}

/// Decoded contract call summary produced offline.
class WalletContractCall {
  const WalletContractCall(
      {required this.verification,
      required this.kind,
      required this.selector,
      this.function,
      this.arguments = const [],
      this.risks = const {},
      this.spender,
      this.allowance});

  final WalletCallVerification verification;

  /// approve, operatorApproval, transferFrom, nftTransfer, nftBatchTransfer,
  /// or call.
  final String kind;

  /// The first four bytes, lower-case hex without `0x`; empty when shorter.
  final String selector;
  final String? function;

  /// Decoded arguments as (name, type, display value).
  final List<(String, String, String)> arguments;

  /// approval, unlimitedApproval, operatorApproval, nativeValue, extraData.
  final Set<String> risks;
  final String? spender;
  final BigInt? allowance;

  bool get isVerified => verification == WalletCallVerification.verified;

  /// Allowances at or above this are shown as unlimited: more than any
  /// token's supply.
  static final unlimitedAllowance = BigInt.one << 128;

  /// Plain values for [WalletSigningAction.details].
  Map<String, dynamic> toDetails() => {
        'verification': verification.name,
        'kind': kind,
        'selector': selector,
        if (function != null) 'function': function,
        if (arguments.isNotEmpty)
          'arguments': [
            for (final (name, type, value) in arguments)
              {'name': name, 'type': type, 'value': value}
          ],
        if (risks.isNotEmpty) 'risks': (risks.toList()..sort()),
        if (spender != null) 'spender': spender,
        if (allowance != null) 'allowance': allowance.toString(),
      };

  /// Decodes [data] sent with [value] by [signer]. Never throws for
  /// unrecognised calls: they come back [WalletCallVerification.unknown].
  static WalletContractCall decode(
      {required BigInt value,
      required Uint8List data,
      required String signer}) {
    final selector = data.length >= 4 ? _hex(data.sublist(0, 4)) : '';
    final risks = <String>{if (value > BigInt.zero) 'nativeValue'};
    for (final entry in _standard) {
      if (entry.function.selector != selector) continue;
      final values = walletAbiDecodeCall(entry.function, data);
      if (values == null) break;
      final call = entry.read(values, signer: signer);
      if (call == null) break;
      return call._with(selector: selector, extraRisks: risks);
    }
    // Recognised by name only: show what a standard encoder would mean.
    for (final function in [..._standardFunctions, ..._hints]) {
      if (function.selector != selector) continue;
      final values = walletAbiDecodeCall(function, data);
      return WalletContractCall(
          verification: WalletCallVerification.selectorOnly,
          kind: 'call',
          selector: selector,
          function: function.signature,
          arguments: values == null ? const [] : _plain(function, values),
          risks: {...risks, if (values == null) 'extraData'});
    }
    return WalletContractCall(
        verification: WalletCallVerification.unknown,
        kind: 'call',
        selector: selector,
        risks: risks);
  }

  WalletContractCall _with(
          {required String selector, Set<String> extraRisks = const {}}) =>
      WalletContractCall(
          verification: verification,
          kind: kind,
          selector: selector,
          function: function,
          arguments: arguments,
          risks: {...risks, ...extraRisks},
          spender: spender,
          allowance: allowance);
}

typedef _Reader = WalletContractCall? Function(List<Object> values,
    {required String signer});

class _KnownFunction {
  _KnownFunction(String signature, this.read)
      : function = WalletAbiFunction(signature);
  final WalletAbiFunction function;
  final _Reader read;
}

String _address(Object value) => value as String;
BigInt _number(Object value) => value as BigInt;

/// Standard token and NFT calls: their meaning does not depend on who
/// deployed the contract. Transfers and revocations are decoded by the
/// signing engine itself.
final List<_KnownFunction> _standard = [
  _KnownFunction('approve(address,uint256)', (v, {required signer}) {
    final spender = _address(v[0]), amount = _number(v[1]);
    // Zero revokes; the engine decodes those as revocations.
    if (amount == BigInt.zero || spender == _zero) return null;
    return _approval('approve(address,uint256)', spender, amount, [
      ('spender', 'address', spender),
      ('amount', 'uint256', '$amount'),
    ]);
  }),
  _KnownFunction('increaseAllowance(address,uint256)', (v, {required signer}) {
    final spender = _address(v[0]), amount = _number(v[1]);
    if (amount == BigInt.zero) return null;
    return _approval('increaseAllowance(address,uint256)', spender, amount, [
      ('spender', 'address', spender),
      ('addedValue', 'uint256', '$amount'),
    ]);
  }),
  _KnownFunction('setApprovalForAll(address,bool)', (v, {required signer}) {
    if (v[1] != true) return null;
    final operator = _address(v[0]);
    return WalletContractCall(
        verification: WalletCallVerification.verified,
        kind: 'operatorApproval',
        selector: '',
        function: 'setApprovalForAll(address,bool)',
        spender: operator,
        arguments: [
          ('operator', 'address', operator),
          ('approved', 'bool', 'true')
        ],
        risks: const {'approval', 'operatorApproval'});
  }),
  _KnownFunction('transferFrom(address,address,uint256)', (v,
      {required signer}) {
    return WalletContractCall(
        verification: WalletCallVerification.verified,
        kind: 'transferFrom',
        selector: '',
        function: 'transferFrom(address,address,uint256)',
        arguments: [
          ('from', 'address', _address(v[0])),
          ('to', 'address', _address(v[1])),
          ('amountOrTokenId', 'uint256', '${_number(v[2])}'),
        ]);
  }),
  _KnownFunction('safeTransferFrom(address,address,uint256,bytes)', (v,
      {required signer}) {
    return WalletContractCall(
        verification: WalletCallVerification.verified,
        kind: 'nftTransfer',
        selector: '',
        function: 'safeTransferFrom(address,address,uint256,bytes)',
        arguments: [
          ('from', 'address', _address(v[0])),
          ('to', 'address', _address(v[1])),
          ('tokenId', 'uint256', '${_number(v[2])}'),
          ('data', 'bytes', v[3] as String),
        ]);
  }),
  _KnownFunction(
      'safeBatchTransferFrom(address,address,uint256[],uint256[],bytes)', (v,
          {required signer}) {
    final ids = (v[2] as List).cast<BigInt>(),
        amounts = (v[3] as List).cast<BigInt>();
    if (ids.length != amounts.length) return null;
    return WalletContractCall(
        verification: WalletCallVerification.verified,
        kind: 'nftBatchTransfer',
        selector: '',
        function:
            'safeBatchTransferFrom(address,address,uint256[],uint256[],bytes)',
        arguments: [
          ('from', 'address', _address(v[0])),
          ('to', 'address', _address(v[1])),
          ('ids', 'uint256[]', ids.join(', ')),
          ('amounts', 'uint256[]', amounts.join(', ')),
          ('data', 'bytes', v[4] as String),
        ]);
  }),
];

List<WalletAbiFunction> get _standardFunctions =>
    [for (final entry in _standard) entry.function];

WalletContractCall _approval(String function, String spender, BigInt amount,
        List<(String, String, String)> arguments) =>
    WalletContractCall(
        verification: WalletCallVerification.verified,
        kind: 'approve',
        selector: '',
        function: function,
        spender: spender,
        allowance: amount,
        arguments: arguments,
        risks: {
          'approval',
          if (amount >= WalletContractCall.unlimitedAllowance)
            'unlimitedApproval'
        });

/// Signatures recognised by name only, to tell the user what a call is
/// probably for. Nothing here is treated as checked.
final List<WalletAbiFunction> _hints = [
  for (final signature in const [
    'transfer(address,uint256)',
    'deposit()',
    'withdraw(uint256)',
    'deposit(uint256)',
    'deposit(uint256,address)',
    'withdraw(uint256,address,address)',
    'redeem(uint256,address,address)',
    'mint(uint256,address)',
    'mint(address,uint256)',
    'mint(uint256)',
    'stake(uint256)',
    'unstake(uint256)',
    'claim()',
    'getReward()',
    'exit()',
    'multicall(bytes[])',
    'multicall(uint256,bytes[])',
    'execute(bytes,bytes[],uint256)',
    'execute(bytes,bytes[])',
    'exactInputSingle((address,address,uint24,address,uint256,uint256,uint256,uint160))',
    'exactInputSingle((address,address,uint24,address,uint256,uint256,uint160))',
    'exactInput((bytes,address,uint256,uint256,uint256))',
    'exactInput((bytes,address,uint256,uint256))',
    'exactOutputSingle((address,address,uint24,address,uint256,uint256,uint256,uint160))',
    'exactOutput((bytes,address,uint256,uint256,uint256))',
    'swapExactTokensForTokens(uint256,uint256,address[],address,uint256)',
    'swapTokensForExactTokens(uint256,uint256,address[],address,uint256)',
    'swapExactETHForTokens(uint256,address[],address,uint256)',
    'swapExactTokensForETH(uint256,uint256,address[],address,uint256)',
    'swapETHForExactTokens(uint256,address[],address,uint256)',
    'swapTokensForExactETH(uint256,uint256,address[],address,uint256)',
    'dagSwapByOrderId(uint256,(uint256,address,uint256,uint256,uint256),(address[],address[],uint256[],bytes[],uint256)[])',
    'addLiquidity(address,address,uint256,uint256,uint256,uint256,address,uint256)',
    'addLiquidityETH(address,uint256,uint256,uint256,address,uint256)',
    'removeLiquidity(address,address,uint256,uint256,uint256,address,uint256)',
    'removeLiquidityETH(address,uint256,uint256,uint256,address,uint256)',
    'approve(address,address,uint160,uint48)',
  ])
    WalletAbiFunction(signature)
];

List<(String, String, String)> _plain(
    WalletAbiFunction function, List<Object> values) {
  String show(Object? value) =>
      value is List ? '[${value.map(show).join(', ')}]' : '$value';
  return [
    for (var i = 0; i < values.length; i++)
      ('#${i + 1}', function.inputs[i].canonical, show(values[i]))
  ];
}

const _zero = '0x0000000000000000000000000000000000000000';

String _hex(List<int> bytes) =>
    bytes.map((b) => b.toRadixString(16).padLeft(2, '0')).join();
