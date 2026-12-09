import 'dart:typed_data';

import 'package:test/test.dart';
import 'package:nabox_offline_signer/nabox_offline_signer.dart';

const _signer = '0x1111111111111111111111111111111111111111';
const _spender = '0x2222222222222222222222222222222222222222';
const _token = '0x3333333333333333333333333333333333333333';
const _other = '0x4444444444444444444444444444444444444444';
const _weth = '0xc02aaa39b223fe8d0a0e5c4f27ead9083c756cc2';
final _max = (BigInt.one << 256) - BigInt.one;

Uint8List _call(String signature, List<Object> values) {
  final f = WalletAbiFunction(signature);
  return Uint8List.fromList([
    for (var i = 0; i < 8; i += 2)
      int.parse(f.selector.substring(i, i + 2), radix: 16),
    ...walletAbiEncode(f.inputs, values),
  ]);
}

WalletContractCall _decode(Uint8List data, {BigInt? value}) =>
    WalletContractCall.decode(
        value: value ?? BigInt.zero, data: data, signer: _signer);

void main() {
  test('approvals are verified on any token and their risk is named', () {
    final unlimited =
        _decode(_call('approve(address,uint256)', [_spender, _max]));
    expect(unlimited.verification, WalletCallVerification.verified);
    expect(unlimited.kind, 'approve');
    expect(unlimited.spender, _spender);
    expect(unlimited.allowance, _max);
    expect(unlimited.risks, {'approval', 'unlimitedApproval'});

    final limited = _decode(
        _call('approve(address,uint256)', [_spender, BigInt.from(1000)]));
    expect(limited.isVerified, isTrue);
    expect(limited.risks, {'approval'});

    final increase = _decode(_call(
        'increaseAllowance(address,uint256)', [_spender, BigInt.from(5)]));
    expect(increase.kind, 'approve');
    expect(increase.isVerified, isTrue);

    final operator =
        _decode(_call('setApprovalForAll(address,bool)', [_spender, true]));
    expect(operator.kind, 'operatorApproval');
    expect(operator.risks, containsAll(['approval', 'operatorApproval']));
  });

  test('no contract address makes a call verified: swaps are signed blind',
      () {
    // Uniswap V2 style swap, DEX aggregator dagSwapByOrderId,
    // wrapping and Permit2: the function is named, never verified.
    final swaps = [
      _call('swapExactTokensForETH(uint256,uint256,address[],address,uint256)', [
        BigInt.from(1000),
        BigInt.from(990),
        [_token, _weth],
        _signer,
        BigInt.from(9)
      ]),
      _call(
          'dagSwapByOrderId(uint256,(uint256,address,uint256,uint256,uint256),(address[],address[],uint256[],bytes[],uint256)[])',
          [
            BigInt.one,
            [BigInt.parse(_token.substring(2), radix: 16), _weth,
              BigInt.from(1000), BigInt.from(990), BigInt.from(9)],
            <Object>[]
          ]),
      _call('approve(address,address,uint160,uint48)',
          [_token, _spender, BigInt.from(5), BigInt.from(9)]),
    ];
    for (final data in swaps) {
      final call = _decode(data);
      expect(call.verification, WalletCallVerification.selectorOnly,
          reason: call.function);
      expect(call.arguments, isNotEmpty);
    }
    final wrap = _decode(_call('deposit()', []), value: BigInt.from(7));
    expect(wrap.verification, WalletCallVerification.selectorOnly);
    expect(wrap.risks, {'nativeValue'});
  });

  test('NFT moves are verified with their parties', () {
    final single = _decode(_call(
        'safeTransferFrom(address,address,uint256,bytes)',
        [_signer, _other, BigInt.from(7), '0x']));
    expect(single.kind, 'nftTransfer');
    expect(single.isVerified, isTrue);
    final batch = _decode(_call(
        'safeBatchTransferFrom(address,address,uint256[],uint256[],bytes)', [
      _signer,
      _other,
      [BigInt.one, BigInt.two],
      [BigInt.one, BigInt.one],
      '0x'
    ]));
    expect(batch.kind, 'nftBatchTransfer');
    expect(batch.isVerified, isTrue);
    // Ids and amounts that do not pair up are not a standard batch.
    final uneven = _decode(_call(
        'safeBatchTransferFrom(address,address,uint256[],uint256[],bytes)', [
      _signer,
      _other,
      [BigInt.one, BigInt.two],
      [BigInt.one],
      '0x'
    ]));
    expect(uneven.verification, WalletCallVerification.selectorOnly);
  });

  test('anything else is a hint at most, never verified', () {
    final unknown = _decode(Uint8List.fromList([1, 2, 3, 4, 5]));
    expect(unknown.verification, WalletCallVerification.unknown);
    expect(unknown.selector, '01020304');

    final trailing = Uint8List.fromList([
      ..._call('approve(address,uint256)', [_spender, BigInt.one]),
      0
    ]);
    final hinted = _decode(trailing);
    expect(hinted.verification, WalletCallVerification.selectorOnly);
    expect(hinted.risks, contains('extraData'));
    expect(hinted.function, 'approve(address,uint256)');

    final stake = _decode(_call('stake(uint256)', [BigInt.from(3)]));
    expect(stake.verification, WalletCallVerification.selectorOnly);
    expect(stake.arguments.single.$3, '3');

    // Value sent with an unknown call is named.
    expect(_decode(Uint8List.fromList([9, 9, 9, 9]), value: BigInt.one).risks,
        {'nativeValue'});
  });

  test('details carry plain values for the review and the packet', () {
    final details =
        _decode(_call('approve(address,uint256)', [_spender, _max]))
            .toDetails();
    expect(details['verification'], 'verified');
    expect(details['kind'], 'approve');
    expect(details['allowance'], _max.toString());
    expect(details['risks'], ['approval', 'unlimitedApproval']);
    expect((details['arguments'] as List).first,
        {'name': 'spender', 'type': 'address', 'value': _spender});
  });
}
