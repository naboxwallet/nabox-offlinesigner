import 'dart:typed_data';

import 'package:crypto/crypto.dart' as crypto;
import 'package:hex/hex.dart';

/// TuringBitChain (TBC) transaction ID calculator.
///
/// For `version >= 10`, TBC computes the txid as `reverse(doubleSHA256(txHeader))`
/// matching `tbc-lib-js` `Transaction.prototype.newTxHeader`. For older versions,
/// it uses standard `reverse(doubleSHA256(rawBytes))`.
class TbcTxId {
  TbcTxId._();

  static const int _maxRawTransactionBytes = 256 * 1024;

  static String fromRawHex(String rawHex) {
    if (rawHex.isEmpty ||
        rawHex.length.isOdd ||
        rawHex.length > _maxRawTransactionBytes * 2 ||
        !RegExp(r'^[0-9a-fA-F]+$').hasMatch(rawHex)) {
      throw const FormatException('Invalid TBC raw transaction');
    }
    final rawBytes = Uint8List.fromList(HEX.decode(rawHex));
    final reader = _ByteReader(rawBytes);
    final version = reader.u32();
    final inputCount = reader.varInt(maximum: 256);
    final inputs = <_TbcInput>[];
    for (var i = 0; i < inputCount; i++) {
      inputs.add(_TbcInput(
        prevTxidWire: reader.bytes(32),
        outputIndex: reader.u32(),
        script: reader.varBytes(maximum: _maxRawTransactionBytes),
        sequence: reader.u32(),
      ));
    }
    final outputCount = reader.varInt(maximum: 256);
    final outputs = <_TbcOutput>[];
    for (var i = 0; i < outputCount; i++) {
      outputs.add(_TbcOutput(
        value: reader.u64(),
        script: reader.varBytes(maximum: _maxRawTransactionBytes),
      ));
    }
    final lockTime = reader.u32();
    if (!reader.isDone) {
      throw const FormatException('Trailing TBC transaction bytes');
    }

    final material = version >= 10
        ? _txHeader(version, lockTime, inputs, outputs)
        : rawBytes;
    final hash = _doubleSha256(material);
    return HEX.encode(hash.reversed.toList(growable: false));
  }

  static Uint8List _txHeader(
    int version,
    int lockTime,
    List<_TbcInput> inputs,
    List<_TbcOutput> outputs,
  ) {
    final outpoints = Uint8List.fromList(inputs
        .expand((input) => <int>[
              ...input.prevTxidWire,
              ..._u32(input.outputIndex),
              ..._u32(input.sequence),
            ])
        .toList(growable: false));
    final scriptHashes = Uint8List.fromList(inputs
        .expand((input) => crypto.sha256.convert(input.script).bytes)
        .toList(growable: false));
    final outputHashes = Uint8List.fromList(outputs
        .expand((output) => <int>[
              ..._u64(output.value),
              ...crypto.sha256.convert(output.script).bytes,
            ])
        .toList(growable: false));
    return Uint8List.fromList(<int>[
      ..._u32(version),
      ..._u32(lockTime),
      ..._i32(inputs.length),
      ..._i32(outputs.length),
      ...crypto.sha256.convert(outpoints).bytes,
      ...crypto.sha256.convert(scriptHashes).bytes,
      ...crypto.sha256.convert(outputHashes).bytes,
    ]);
  }

  static List<int> _doubleSha256(List<int> data) =>
      crypto.sha256.convert(crypto.sha256.convert(data).bytes).bytes;

  static Uint8List _u32(int value) =>
      (ByteData(4)..setUint32(0, value, Endian.little)).buffer.asUint8List();

  static Uint8List _i32(int value) =>
      (ByteData(4)..setInt32(0, value, Endian.little)).buffer.asUint8List();

  static Uint8List _u64(BigInt value) {
    final out = Uint8List(8);
    var v = value;
    for (var i = 0; i < 8; i++) {
      out[i] = (v & BigInt.from(0xff)).toInt();
      v >>= 8;
    }
    return out;
  }
}

class _TbcInput {
  const _TbcInput({
    required this.prevTxidWire,
    required this.outputIndex,
    required this.script,
    required this.sequence,
  });

  final Uint8List prevTxidWire;
  final int outputIndex;
  final Uint8List script;
  final int sequence;
}

class _TbcOutput {
  const _TbcOutput({required this.value, required this.script});
  final BigInt value;
  final Uint8List script;
}

class _ByteReader {
  _ByteReader(this.data);
  final Uint8List data;
  int offset = 0;

  bool get isDone => offset == data.length;

  Uint8List bytes(int length) {
    if (length < 0 || offset + length > data.length) {
      throw const FormatException('Truncated TBC transaction');
    }
    final result = Uint8List.sublistView(data, offset, offset + length);
    offset += length;
    return Uint8List.fromList(result);
  }

  int u8() => bytes(1).first;

  int u32() => ByteData.sublistView(bytes(4)).getUint32(0, Endian.little);

  BigInt u64() {
    final value = bytes(8);
    var result = BigInt.zero;
    for (var i = 7; i >= 0; i--) {
      result = (result << 8) | BigInt.from(value[i]);
    }
    return result;
  }

  int varInt({required int maximum}) {
    final marker = u8();
    final int value;
    if (marker < 0xfd) {
      value = marker;
    } else if (marker == 0xfd) {
      value = ByteData.sublistView(bytes(2)).getUint16(0, Endian.little);
      if (value < 0xfd) {
        throw const FormatException('Non-canonical TBC varint');
      }
    } else if (marker == 0xfe) {
      value = u32();
      if (value <= 0xffff) {
        throw const FormatException('Non-canonical TBC varint');
      }
    } else {
      throw const FormatException('Oversized TBC varint');
    }
    if (value > maximum) throw const FormatException('TBC count exceeds limit');
    return value;
  }

  Uint8List varBytes({required int maximum}) => bytes(varInt(maximum: maximum));
}
