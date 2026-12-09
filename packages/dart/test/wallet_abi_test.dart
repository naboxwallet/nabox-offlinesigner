import 'dart:typed_data';

import 'package:test/test.dart';
import 'package:nabox_offline_signer/nabox_offline_signer.dart';

Uint8List _hex(String text) {
  final h = text.startsWith('0x') ? text.substring(2) : text;
  return Uint8List.fromList([
    for (var i = 0; i < h.length; i += 2)
      int.parse(h.substring(i, i + 2), radix: 16)
  ]);
}

String _toHex(List<int> bytes) =>
    bytes.map((b) => b.toRadixString(16).padLeft(2, '0')).join();

Uint8List _call(WalletAbiFunction f, List<Object> values) => Uint8List.fromList(
    [..._hex(f.selector), ...walletAbiEncode(f.inputs, values)]);

void main() {
  test('selectors match the published ones', () {
    const known = {
      'transfer(address,uint256)': 'a9059cbb',
      'approve(address,uint256)': '095ea7b3',
      'increaseAllowance(address,uint256)': '39509351',
      'setApprovalForAll(address,bool)': 'a22cb465',
      'safeBatchTransferFrom(address,address,uint256[],uint256[],bytes)':
          '2eb2c2d6',
      'deposit()': 'd0e30db0',
      'withdraw(uint256)': '2e1a7d4d',
      'swapExactTokensForTokens(uint256,uint256,address[],address,uint256)':
          '38ed1739',
      'swapExactETHForTokens(uint256,address[],address,uint256)': '7ff36ab5',
      'exactInputSingle((address,address,uint24,address,uint256,uint256,uint256,uint160))':
          '414bf389',
      'exactInput((bytes,address,uint256,uint256,uint256))': 'c04b8d59',
      'multicall(uint256,bytes[])': '5ae401dc',
      'multicall(bytes[])': 'ac9650d8',
      'approve(address,address,uint160,uint48)': '87517c45',
      'execute(bytes,bytes[],uint256)': '3593564c',
    };
    for (final entry in known.entries) {
      expect(WalletAbiFunction(entry.key).selector, entry.value,
          reason: entry.key);
    }
  });

  test('decodes the bytes a standard encoder produces', () {
    final approve = WalletAbiFunction('approve(address,uint256)');
    final data = _hex('0x095ea7b3'
        '0000000000000000000000001111111254eeb25477b68fb85ed929f73a960582'
        'ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff');
    final values = walletAbiDecodeCall(approve, data)!;
    expect(values[0], '0x1111111254eeb25477b68fb85ed929f73a960582');
    expect(values[1], (BigInt.one << 256) - BigInt.one);

    // swapExactTokensForTokens(1000, 990, [A, B], C, 1700000000) as encoded
    // by ethers: path is a dynamic array after the five head words.
    final swap = WalletAbiFunction(
        'swapExactTokensForTokens(uint256,uint256,address[],address,uint256)');
    final swapData = _hex('0x38ed1739'
        '00000000000000000000000000000000000000000000000000000000000003e8'
        '00000000000000000000000000000000000000000000000000000000000003de'
        '00000000000000000000000000000000000000000000000000000000000000a0'
        '000000000000000000000000cccccccccccccccccccccccccccccccccccccccc'
        '000000000000000000000000000000000000000000000000000000006553f100'
        '0000000000000000000000000000000000000000000000000000000000000002'
        '000000000000000000000000aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'
        '000000000000000000000000bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb');
    final decoded = walletAbiDecodeCall(swap, swapData)!;
    expect(decoded[0], BigInt.from(1000));
    expect(decoded[2], [
      '0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
      '0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb'
    ]);
    expect(decoded[3], '0xcccccccccccccccccccccccccccccccccccccccc');
  });

  test('round-trips nested tuples, bytes and arrays', () {
    final f = WalletAbiFunction(
        'exactInput((bytes,address,uint256,uint256,uint256))');
    final values = <Object>[
      <Object>[
        '0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa000bb8bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb',
        '0xcccccccccccccccccccccccccccccccccccccccc',
        BigInt.from(1700000000),
        BigInt.from(5),
        BigInt.from(4),
      ]
    ];
    final data = _call(f, values);
    expect(walletAbiDecodeCall(f, data), values);

    final multicall = WalletAbiFunction('multicall(uint256,bytes[])');
    final inner = <Object>['0x${_toHex(data)}', '0x12'];
    final outer = _call(multicall, [BigInt.from(9), inner]);
    expect(walletAbiDecodeCall(multicall, outer), [BigInt.from(9), inner]);
  });

  test('anything but the canonical encoding is not decoded', () {
    final approve = WalletAbiFunction('approve(address,uint256)');
    final good = _call(approve,
        ['0x1111111111111111111111111111111111111111', BigInt.from(5)]);
    // Trailing bytes a contract might still read.
    expect(walletAbiDecodeCall(approve, Uint8List.fromList([...good, 0])),
        isNull);
    // Dirty high bytes in an address word.
    final dirty = Uint8List.fromList(good)..[4] = 1;
    expect(walletAbiDecodeCall(approve, dirty), isNull);
    // Too short, wrong selector.
    expect(walletAbiDecodeCall(approve, good.sublist(0, 40)), isNull);
    final other = Uint8List.fromList(good)..[0] = 0;
    expect(walletAbiDecodeCall(approve, other), isNull);

    // A bool must be 0 or 1.
    final operator = WalletAbiFunction('setApprovalForAll(address,bool)');
    final two = _call(
        operator, ['0x1111111111111111111111111111111111111111', true])
      ..[67] = 2;
    expect(walletAbiDecodeCall(operator, two), isNull);

    // An array offset that points somewhere else than the canonical place.
    final swap = WalletAbiFunction(
        'swapExactETHForTokens(uint256,address[],address,uint256)');
    final canonical = _call(swap, [
      BigInt.one,
      ['0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'],
      '0xcccccccccccccccccccccccccccccccccccccccc',
      BigInt.two
    ]);
    expect(walletAbiDecodeCall(swap, canonical), isNotNull);
    final moved = Uint8List.fromList([...canonical, ...Uint8List(32)]);
    // Point the array 32 bytes later and leave a gap.
    moved[4 + 32 + 31] = 0xa0;
    moved.setRange(4 + 0xa0, 4 + 0xa0 + 64, Uint8List(64));
    expect(walletAbiDecodeCall(swap, moved), isNull);

    // A length past the data is rejected without reading it.
    final huge = Uint8List.fromList(canonical)
      ..setRange(4 + 0x80, 4 + 0xa0, List.filled(32, 0xff));
    expect(walletAbiDecodeCall(swap, huge), isNull);
  });

  test('rejects malformed signatures', () {
    for (final bad in [
      'approve',
      'approve(address,uint)',
      'approve(address, uint256)',
      'f(uint7)',
      'f(bytes33)',
      'f(uint256[0])',
    ]) {
      expect(() => WalletAbiFunction(bad), throwsFormatException,
          reason: bad);
    }
  });
}
