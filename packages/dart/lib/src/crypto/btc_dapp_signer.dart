import 'dart:convert';

import 'package:bitcoin_base/bitcoin_base.dart';
import 'package:crypto/crypto.dart' as crypto;
import 'package:hex/hex.dart';

/// Bitcoin networks accepted by the DApp signing boundary.
enum BtcDappNetwork {
  mainnet,
  testnet;

  BitcoinNetwork get bitcoinNetwork => switch (this) {
        BtcDappNetwork.mainnet => BitcoinNetwork.mainnet,
        BtcDappNetwork.testnet => BitcoinNetwork.testnet,
      };

  static BtcDappNetwork parse(String value) => switch (value.toLowerCase()) {
        'mainnet' || 'livenet' => BtcDappNetwork.mainnet,
        'testnet' || 'beta' => BtcDappNetwork.testnet,
        _ => throw ArgumentError.value(value, 'network', 'Unsupported network'),
      };
}

enum BtcDappScriptType {
  p2pkh,
  p2wpkh,
  p2shP2wpkh,
  p2tr;

  static BtcDappScriptType parse(String value) => switch (value.toLowerCase()) {
        'p2pkh' => BtcDappScriptType.p2pkh,
        'p2wpkh' => BtcDappScriptType.p2wpkh,
        'p2sh' || 'p2sh-p2wpkh' => BtcDappScriptType.p2shP2wpkh,
        'p2tr' => BtcDappScriptType.p2tr,
        _ => throw ArgumentError.value(
            value,
            'type',
            'Unsupported Bitcoin script type',
          ),
      };
}

enum BtcMessageKind { legacy, bip322Simple }

const String btcReviewDigestOptionKey = '__nospReviewDigest';
const String btcTrustedPrevoutsOptionKey = '__nospTrustedPrevouts';

class BtcOutpoint {
  const BtcOutpoint({required this.txId, required this.outputIndex});

  final String txId;
  final int outputIndex;

  String get key => '${txId.toLowerCase()}:$outputIndex';
}

class BtcTrustedPrevout {
  const BtcTrustedPrevout({
    required this.txId,
    required this.outputIndex,
    required this.satoshis,
    required this.scriptPubKeyHex,
    this.address,
  });

  final String txId;
  final int outputIndex;
  final int satoshis;
  final String scriptPubKeyHex;
  final String? address;

  String get key => '${txId.toLowerCase()}:$outputIndex';

  Map<String, dynamic> toJson() => <String, dynamic>{
        'txId': txId.toLowerCase(),
        'outputIndex': outputIndex,
        'satoshis': satoshis,
        'scriptPubKey': scriptPubKeyHex.toLowerCase(),
        if (address != null) 'address': address,
      };

  factory BtcTrustedPrevout.fromJson(Map<String, dynamic> json) {
    _rejectUnknownKeys(
      json,
      const {'txId', 'outputIndex', 'satoshis', 'scriptPubKey', 'address'},
      'trusted prevout',
    );
    final txId = json['txId'];
    final outputIndex = json['outputIndex'];
    final satoshis = json['satoshis'];
    final script = json['scriptPubKey'];
    final address = json['address'];
    if (txId is! String || !_isHash256(txId)) {
      throw const FormatException('Invalid trusted prevout txId');
    }
    if (outputIndex is! int || outputIndex < 0 || outputIndex > 0xffffffff) {
      throw const FormatException('Invalid trusted prevout outputIndex');
    }
    if (satoshis is! int || satoshis <= 0 || satoshis > _BtcLimits.maxMoney) {
      throw const FormatException('Invalid trusted prevout amount');
    }
    if (script is! String ||
        script.length > _BtcLimits.maxScriptBytes * 2 ||
        !_isEvenHex(script)) {
      throw const FormatException('Invalid trusted prevout script');
    }
    if (address != null &&
        (address is! String || address.isEmpty || address.length > 128)) {
      throw const FormatException('Invalid trusted prevout address');
    }
    return BtcTrustedPrevout(
      txId: txId.toLowerCase(),
      outputIndex: outputIndex,
      satoshis: satoshis,
      scriptPubKeyHex: script.toLowerCase(),
      address: address as String?,
    );
  }
}

class BtcTransactionReviewInput {
  const BtcTransactionReviewInput({
    required this.index,
    required this.txId,
    required this.outputIndex,
    required this.satoshis,
    required this.scriptPubKeyHex,
    required this.address,
    required this.walletOwned,
    required this.sighash,
  });

  final int index;
  final String txId;
  final int outputIndex;
  final int satoshis;
  final String scriptPubKeyHex;
  final String? address;
  final bool walletOwned;
  final int sighash;

  String get sighashLabel => _sighashLabel(sighash);

  Map<String, dynamic> toJson() => <String, dynamic>{
        'index': index,
        'txId': txId.toLowerCase(),
        'outputIndex': outputIndex,
        'satoshis': satoshis,
        'scriptPubKey': scriptPubKeyHex.toLowerCase(),
        'address': address,
        'walletOwned': walletOwned,
        'sighash': sighash,
      };
}

class BtcTransactionReviewOutput {
  const BtcTransactionReviewOutput({
    required this.index,
    required this.satoshis,
    required this.scriptPubKeyHex,
    required this.address,
    required this.isChange,
  });

  final int index;
  final int satoshis;
  final String scriptPubKeyHex;
  final String? address;
  final bool isChange;

  Map<String, dynamic> toJson() => <String, dynamic>{
        'index': index,
        'satoshis': satoshis,
        'scriptPubKey': scriptPubKeyHex.toLowerCase(),
        'address': address,
        'isChange': isChange,
      };
}

class BtcTransactionReview {
  const BtcTransactionReview({
    required this.kind,
    required this.network,
    required this.inputs,
    required this.outputs,
    required this.fee,
    required this.digest,
  });

  final String kind;
  final BtcDappNetwork network;
  final List<BtcTransactionReviewInput> inputs;
  final List<BtcTransactionReviewOutput> outputs;
  final int fee;
  final String digest;

  Iterable<BtcTransactionReviewOutput> get externalOutputs =>
      outputs.where((output) => !output.isChange);

  Iterable<BtcTransactionReviewOutput> get changeOutputs =>
      outputs.where((output) => output.isChange);

  Set<String> get sighashes =>
      inputs.map((input) => input.sighashLabel).toSet();
}

/// A single PSBT input explicitly authorized by the DApp request.
class BtcPsbtInputToSign {
  const BtcPsbtInputToSign({
    required this.index,
    this.address,
    this.publicKey,
    this.sighashTypes,
    this.disableTweakSigner = false,
  });

  final int index;
  final String? address;
  final String? publicKey;
  final Set<int>? sighashTypes;

  /// Kept in the contract so legacy bridge options can be parsed safely.
  ///
  /// A wallet holds the BIP-341 internal private key, not an already-tweaked
  /// output private key. Accepting `true` would therefore produce an invalid or
  /// ambiguous key-path signature and is rejected by [BtcDappSigner].
  final bool disableTweakSigner;

  Map<String, dynamic> toJson() => <String, dynamic>{
        'index': index,
        if (address != null) 'address': address,
        if (publicKey != null) 'publicKey': publicKey,
        if (sighashTypes != null)
          'sighashTypes': sighashTypes!.toList()..sort(),
        if (disableTweakSigner) 'disableTweakSigner': true,
      };

  factory BtcPsbtInputToSign.fromJson(Map<String, dynamic> json) {
    const allowed = {
      'index',
      'address',
      'publicKey',
      'sighashTypes',
      'disableTweakSigner',
    };
    _rejectUnknownKeys(json, allowed, 'toSignInputs entry');

    final rawIndex = json['index'];
    if (rawIndex is! int || rawIndex < 0) {
      throw const FormatException('toSignInputs index must be non-negative');
    }
    final address = _optionalBoundedString(json['address'], 'address', 128);
    final publicKey =
        _optionalBoundedString(json['publicKey'], 'publicKey', 130);
    if (address != null && publicKey != null) {
      throw const FormatException(
        'toSignInputs must not specify both address and publicKey',
      );
    }

    Set<int>? sighashTypes;
    final rawSighashes = json['sighashTypes'];
    if (rawSighashes != null) {
      if (rawSighashes is! List || rawSighashes.isEmpty) {
        throw const FormatException('sighashTypes must be a non-empty array');
      }
      if (rawSighashes.length > _BtcLimits.maxSighashTypes) {
        throw const FormatException('Too many sighashTypes');
      }
      sighashTypes = rawSighashes.map((value) {
        if (value is! int || !_BtcLimits.allowedSighashes.contains(value)) {
          throw const FormatException('Unsupported sighash type');
        }
        return value;
      }).toSet();
      if (sighashTypes.length != rawSighashes.length) {
        throw const FormatException('Duplicate sighash type');
      }
    }

    final disableTweakSigner = json['disableTweakSigner'] ?? false;
    if (disableTweakSigner is! bool) {
      throw const FormatException('disableTweakSigner must be a boolean');
    }
    return BtcPsbtInputToSign(
      index: rawIndex,
      address: address,
      publicKey: publicKey,
      sighashTypes: sighashTypes,
      disableTweakSigner: disableTweakSigner,
    );
  }
}

class BtcPsbtSignOptions {
  const BtcPsbtSignOptions({
    this.autoFinalize = true,
    this.toSignInputs,
    this.reviewDigest,
    this.trustedPrevouts,
  });

  final bool autoFinalize;
  final List<BtcPsbtInputToSign>? toSignInputs;
  final String? reviewDigest;
  final List<BtcTrustedPrevout>? trustedPrevouts;

  BtcPsbtSignOptions copyWith({
    String? reviewDigest,
    List<BtcTrustedPrevout>? trustedPrevouts,
  }) {
    return BtcPsbtSignOptions(
      autoFinalize: autoFinalize,
      toSignInputs: toSignInputs,
      reviewDigest: reviewDigest ?? this.reviewDigest,
      trustedPrevouts: trustedPrevouts ?? this.trustedPrevouts,
    );
  }

  Map<String, dynamic> toJson() => <String, dynamic>{
        'autoFinalized': autoFinalize,
        if (toSignInputs != null)
          'toSignInputs': toSignInputs!.map((input) => input.toJson()).toList(),
        if (reviewDigest != null) btcReviewDigestOptionKey: reviewDigest,
        if (trustedPrevouts != null)
          btcTrustedPrevoutsOptionKey:
              trustedPrevouts!.map((prevout) => prevout.toJson()).toList(),
      };

  factory BtcPsbtSignOptions.fromJson(Map<String, dynamic> json) {
    _rejectUnknownKeys(
      json,
      const {
        'autoFinalized',
        'toSignInputs',
        btcReviewDigestOptionKey,
        btcTrustedPrevoutsOptionKey,
      },
      'options',
    );
    final autoFinalize = json['autoFinalized'] ?? true;
    if (autoFinalize is! bool) {
      throw const FormatException('autoFinalized must be a boolean');
    }

    List<BtcPsbtInputToSign>? inputs;
    final rawInputs = json['toSignInputs'];
    if (rawInputs != null) {
      if (rawInputs is! List || rawInputs.isEmpty) {
        throw const FormatException('toSignInputs must be a non-empty array');
      }
      if (rawInputs.length > _BtcLimits.maxInputs) {
        throw const FormatException('Too many toSignInputs entries');
      }
      inputs = rawInputs.map((value) {
        if (value is! Map) {
          throw const FormatException('toSignInputs entries must be objects');
        }
        return BtcPsbtInputToSign.fromJson(
          Map<String, dynamic>.from(value),
        );
      }).toList(growable: false);
      final indices = inputs.map((entry) => entry.index).toSet();
      if (indices.length != inputs.length) {
        throw const FormatException('Duplicate toSignInputs index');
      }
    }
    final reviewDigest = json[btcReviewDigestOptionKey];
    if (reviewDigest != null &&
        (reviewDigest is! String || !_isHash256(reviewDigest))) {
      throw const FormatException('Invalid BTC review digest');
    }
    List<BtcTrustedPrevout>? trustedPrevouts;
    final rawPrevouts = json[btcTrustedPrevoutsOptionKey];
    if (rawPrevouts != null) {
      if (rawPrevouts is! List ||
          rawPrevouts.isEmpty ||
          rawPrevouts.length > _BtcLimits.maxInputs) {
        throw const FormatException('Invalid trusted prevout array');
      }
      trustedPrevouts = rawPrevouts.map((value) {
        if (value is! Map || value.keys.any((key) => key is! String)) {
          throw const FormatException('Trusted prevouts must be objects');
        }
        return BtcTrustedPrevout.fromJson(Map<String, dynamic>.from(value));
      }).toList(growable: false);
    }
    if ((reviewDigest == null) != (trustedPrevouts == null)) {
      throw const FormatException('Incomplete BTC review binding');
    }
    return BtcPsbtSignOptions(
      autoFinalize: autoFinalize,
      toSignInputs: inputs,
      reviewDigest: reviewDigest as String?,
      trustedPrevouts: trustedPrevouts,
    );
  }
}

class BtcSpendableUtxo {
  const BtcSpendableUtxo({
    required this.txId,
    required this.outputIndex,
    required this.satoshis,
    required this.scriptPubKeyHex,
    this.address,
    this.hasInscriptions = false,
  });

  final String txId;
  final int outputIndex;
  final int satoshis;
  final String scriptPubKeyHex;
  final String? address;
  final bool hasInscriptions;

  factory BtcSpendableUtxo.fromJson(Map<String, dynamic> json) {
    _rejectUnknownKeys(
      json,
      const {
        'txId',
        'outputIndex',
        'satoshis',
        'scriptPubKey',
        'address',
        'inscriptions',
        'hasInscriptions',
      },
      'UTXO entry',
    );
    if (json.containsKey('inscriptions') &&
        json.containsKey('hasInscriptions')) {
      throw const FormatException('Ambiguous UTXO inscription fields');
    }
    final txId = json['txId'];
    final outputIndex = json['outputIndex'];
    final satoshis = json['satoshis'];
    final inscriptions = json['inscriptions'];
    final hasInscriptions = json['hasInscriptions'];
    final scriptPubKey = json['scriptPubKey'];
    final address = json['address'];
    if (txId is! String || !_isHash256(txId)) {
      throw const FormatException('Invalid UTXO txId');
    }
    if (outputIndex is! int || outputIndex < 0 || outputIndex > 0xffffffff) {
      throw const FormatException('Invalid UTXO outputIndex');
    }
    if (satoshis is! int) {
      throw const FormatException('Invalid UTXO satoshis');
    }
    if (scriptPubKey is! String ||
        scriptPubKey.length > _BtcLimits.maxScriptBytes * 2 ||
        !_isEvenHex(scriptPubKey)) {
      throw const FormatException('Invalid UTXO scriptPubKey');
    }
    if (address != null &&
        (address is! String || address.isEmpty || address.length > 128)) {
      throw const FormatException('Invalid UTXO address');
    }
    if (inscriptions != null && inscriptions is! List) {
      throw const FormatException('UTXO inscriptions must be an array');
    }
    if (hasInscriptions != null && hasInscriptions is! bool) {
      throw const FormatException('UTXO hasInscriptions must be a boolean');
    }
    return BtcSpendableUtxo(
      txId: txId,
      outputIndex: outputIndex,
      satoshis: satoshis,
      scriptPubKeyHex: scriptPubKey.toLowerCase(),
      address: address as String?,
      hasInscriptions: hasInscriptions as bool? ??
          (inscriptions as List?)?.isNotEmpty ??
          false,
    );
  }
}

class BtcCreateTransactionRequest {
  const BtcCreateTransactionRequest({
    required this.utxos,
    required this.from,
    required this.to,
    required this.value,
    required this.fee,
    required this.scriptType,
    required this.network,
    required this.publicKeyHex,
    required this.reviewDigest,
  });

  final List<BtcSpendableUtxo> utxos;
  final String from;
  final String to;
  final int value;
  final int fee;
  final BtcDappScriptType scriptType;
  final BtcDappNetwork network;
  final String publicKeyHex;
  final String reviewDigest;

  factory BtcCreateTransactionRequest.fromJson(
    Map<String, dynamic> json, {
    required BtcDappNetwork network,
    required String publicKeyHex,
  }) {
    _rejectUnknownKeys(
      json,
      const {
        'UTXO',
        'from',
        'to',
        'value',
        'fee',
        'type',
        btcReviewDigestOptionKey,
      },
      'Bitcoin send payload',
    );
    final rawUtxos = json['UTXO'];
    if (rawUtxos is! List ||
        rawUtxos.isEmpty ||
        rawUtxos.length > _BtcLimits.maxInputs) {
      throw const FormatException('Invalid UTXO array');
    }
    final utxos = rawUtxos.map((value) {
      if (value is! Map || value.keys.any((key) => key is! String)) {
        throw const FormatException('UTXO entries must be objects');
      }
      return BtcSpendableUtxo.fromJson(Map<String, dynamic>.from(value));
    }).toList(growable: false);
    final from = json['from'];
    final to = json['to'];
    final value = json['value'];
    final fee = json['fee'];
    final type = json['type'];
    final reviewDigest = json[btcReviewDigestOptionKey];
    if (from is! String || to is! String) {
      throw const FormatException('Bitcoin send addresses must be strings');
    }
    if (value is! int || fee is! int) {
      throw const FormatException('Bitcoin value and fee must be integers');
    }
    if (type is! String) {
      throw const FormatException('Bitcoin script type must be a string');
    }
    if (reviewDigest is! String || !_isHash256(reviewDigest)) {
      throw const FormatException('Missing trusted BTC review digest');
    }
    return BtcCreateTransactionRequest(
      utxos: utxos,
      from: from,
      to: to,
      value: value,
      fee: fee,
      scriptType: BtcDappScriptType.parse(type),
      network: network,
      publicKeyHex: publicKeyHex,
      reviewDigest: reviewDigest.toLowerCase(),
    );
  }
}

/// Pure-Dart Bitcoin DApp signing core.
///
/// The class deliberately accepts structured data only. It never evaluates
/// JavaScript and accepts only strongly typed Dart parameters.
class BtcDappSigner {
  BtcDappSigner._();

  static const int maxMoney = _BtcLimits.maxMoney;

  static List<BtcOutpoint> psbtOutpoints(String psbt) {
    final builder = _parsePsbt(psbt).builder;
    _validatePsbtShape(builder);
    return builder
        .txInputs()
        .map((input) => BtcOutpoint(
              txId: input.txId.toLowerCase(),
              outputIndex: input.txIndex,
            ))
        .toList(growable: false);
  }

  /// The mainnet address [scriptHex] pays, or null for a script with none,
  /// such as OP_RETURN data.
  static String? addressForScriptHex(String scriptHex) => _addressForScript(
      Script.deserialize(bytes: HEX.decode(scriptHex)),
      BtcDappNetwork.mainnet.bitcoinNetwork);

  /// The unsigned transaction [psbt] spends and creates, serialized without
  /// witnesses: equal for a PSBT before and after it is signed.
  static String psbtUnsignedTransaction(String psbt) {
    final builder = _parsePsbt(psbt).builder;
    _validatePsbtShape(builder);
    return builder.buildUnsignedTransaction().serialize().toLowerCase();
  }

  /// Reconstructs the complete PSBT review from trusted prevouts and the
  /// unsigned transaction. The returned digest binds input order/outpoints,
  /// trusted amounts/scripts, output order/amounts/scripts, wallet change,
  /// fee, selected inputs, and sighash policy.
  static BtcTransactionReview reviewPsbt({
    required String publicKeyHex,
    required String psbt,
    required String expectedAddress,
    required BtcDappNetwork network,
    required List<BtcTrustedPrevout> trustedPrevouts,
    BtcPsbtSignOptions options = const BtcPsbtSignOptions(),
  }) {
    final publicKey = _parsePublicKey(publicKeyHex);
    final builder = _parsePsbt(psbt).builder;
    _validatePsbtShape(builder);
    final expected = _parseExpectedAddress(
      expectedAddress,
      network.bitcoinNetwork,
    );
    _requirePublicKeyOwnsAddress(publicKey, expected);
    final expectedScript = expected.toScriptPubKey();
    final selected = _selectedPsbtInputs(builder, options);
    final selectedByIndex = <int, BtcPsbtInputToSign>{
      for (final selection in selected) selection.index: selection,
    };
    if (trustedPrevouts.length != builder.txInputs().length) {
      throw const FormatException('Trusted prevouts do not cover every input');
    }
    final trustedByOutpoint = <String, BtcTrustedPrevout>{};
    for (final prevout in trustedPrevouts) {
      _validateTrustedPrevout(prevout, network);
      if (trustedByOutpoint.containsKey(prevout.key)) {
        throw const FormatException('Duplicate trusted prevout');
      }
      trustedByOutpoint[prevout.key] = prevout;
    }

    final reviewInputs = <BtcTransactionReviewInput>[];
    var inputTotal = 0;
    for (var index = 0; index < builder.txInputs().length; index++) {
      final txInput = builder.txInputs()[index];
      final input = builder.psbtInput(index);
      final key = '${txInput.txId.toLowerCase()}:${txInput.txIndex}';
      final prevout = trustedByOutpoint[key];
      if (prevout == null) {
        throw const FormatException('Trusted prevout outpoint mismatch');
      }
      final inputScriptHex = HEX.encode(input.scriptPubKey.toBytes());
      if (inputScriptHex.toLowerCase() !=
          prevout.scriptPubKeyHex.toLowerCase()) {
        throw const FormatException('PSBT prevout script does not match node');
      }
      final declaredAmount = _psbtInputAmount(input);
      if (declaredAmount != prevout.satoshis) {
        throw const FormatException('PSBT prevout amount does not match node');
      }
      inputTotal = _checkedAddMoney(inputTotal, prevout.satoshis, 'input sum');

      final selection = selectedByIndex[index];
      final inputIsTaproot = BitcoinScriptUtils.isP2tr(input.scriptPubKey);
      var sighash = input.sigHashType?.sighash ??
          (inputIsTaproot
              ? BitcoinOpCodeConst.sighashDefault
              : BitcoinOpCodeConst.sighashAll);
      _requireSafeSighash(
        inputIsTaproot ? BtcDappScriptType.p2tr : BtcDappScriptType.p2wpkh,
        sighash,
      );
      if (selection != null) {
        _validatePsbtSelection(
          builder: builder,
          input: input,
          selection: selection,
          publicKey: publicKey,
          expectedAddress: expectedAddress,
          expectedScript: expectedScript,
        );
        final scriptType = _supportedScriptType(input, publicKey);
        sighash = input.sigHashType?.sighash ??
            (scriptType == BtcDappScriptType.p2tr
                ? BitcoinOpCodeConst.sighashDefault
                : BitcoinOpCodeConst.sighashAll);
        _requireSafeSighash(scriptType, sighash);
        if (selection.sighashTypes != null &&
            !selection.sighashTypes!.contains(sighash)) {
          throw const FormatException(
            'PSBT sighash is not authorized by toSignInputs',
          );
        }
      }
      reviewInputs.add(BtcTransactionReviewInput(
        index: index,
        txId: txInput.txId.toLowerCase(),
        outputIndex: txInput.txIndex,
        satoshis: prevout.satoshis,
        scriptPubKeyHex: prevout.scriptPubKeyHex.toLowerCase(),
        address: _addressForScript(
          input.scriptPubKey,
          network.bitcoinNetwork,
        ),
        walletOwned: selection != null,
        sighash: sighash,
      ));
    }

    final reviewOutputs = <BtcTransactionReviewOutput>[];
    var outputTotal = 0;
    final outputs = builder.txOutputs();
    for (var index = 0; index < outputs.length; index++) {
      final output = outputs[index];
      final amount = output.amount.toInt();
      _requireMoney(amount, 'PSBT output amount');
      outputTotal = _checkedAddMoney(outputTotal, amount, 'output sum');
      final scriptHex = HEX.encode(output.scriptPubKey.toBytes());
      reviewOutputs.add(BtcTransactionReviewOutput(
        index: index,
        satoshis: amount,
        scriptPubKeyHex: scriptHex,
        address: _addressForScript(
          output.scriptPubKey,
          network.bitcoinNetwork,
        ),
        isChange: output.scriptPubKey == expectedScript,
      ));
    }
    if (outputTotal > inputTotal) {
      throw const FormatException('PSBT outputs exceed trusted inputs');
    }
    final fee = inputTotal - outputTotal;
    final unsignedTransaction = builder.buildUnsignedTransaction().serialize();
    final canonical = <String, dynamic>{
      'kind': 'psbt',
      'network': network.name,
      'unsignedTransaction': unsignedTransaction,
      'inputs': reviewInputs.map((input) => input.toJson()).toList(),
      'outputs': reviewOutputs.map((output) => output.toJson()).toList(),
      'fee': fee,
    };
    return BtcTransactionReview(
      kind: 'psbt',
      network: network,
      inputs: List.unmodifiable(reviewInputs),
      outputs: List.unmodifiable(reviewOutputs),
      fee: fee,
      digest: _canonicalDigest(canonical),
    );
  }

  static BtcTransactionReview reviewCreateSendTransaction(
    BtcCreateTransactionRequest request,
  ) {
    return _prepareSend(request, _parsePublicKey(request.publicKeyHex)).review;
  }

  /// Validates a PSBT using only public wallet data so unsupported scripts and
  /// options can be rejected before biometric/password authentication.
  static void preflightSignPsbt({
    required String publicKeyHex,
    required String psbt,
    required String expectedAddress,
    required BtcDappNetwork network,
    BtcPsbtSignOptions options = const BtcPsbtSignOptions(),
  }) {
    final trustedPrevouts = options.trustedPrevouts;
    final expectedDigest = options.reviewDigest;
    if (trustedPrevouts == null || expectedDigest == null) {
      throw const FormatException('Missing trusted BTC review binding');
    }
    final review = reviewPsbt(
      publicKeyHex: publicKeyHex,
      psbt: psbt,
      expectedAddress: expectedAddress,
      network: network,
      trustedPrevouts: trustedPrevouts,
      options: options,
    );
    if (!_constantTimeHexEquals(review.digest, expectedDigest)) {
      throw const FormatException('BTC transaction changed after review');
    }
  }

  static void preflightSignPsbts({
    required String publicKeyHex,
    required List<String> psbts,
    required String expectedAddress,
    required BtcDappNetwork network,
    BtcPsbtSignOptions options = const BtcPsbtSignOptions(),
    List<BtcPsbtSignOptions>? optionsByPsbt,
  }) {
    _validatePsbtBatch(psbts);
    if (optionsByPsbt != null && optionsByPsbt.length != psbts.length) {
      throw const FormatException('PSBT options batch length mismatch');
    }
    for (var index = 0; index < psbts.length; index++) {
      preflightSignPsbt(
        publicKeyHex: publicKeyHex,
        psbt: psbts[index],
        expectedAddress: expectedAddress,
        network: network,
        options: optionsByPsbt?[index] ?? options,
      );
    }
  }

  static void preflightSignMessage({
    required String publicKeyHex,
    required String message,
    required String expectedAddress,
    required BtcDappNetwork network,
    required BtcMessageKind kind,
  }) {
    final messageBytes = utf8.encode(message);
    if (messageBytes.isEmpty ||
        messageBytes.length > _BtcLimits.maxMessageBytes) {
      throw const FormatException('Invalid message length');
    }
    final publicKey = _parsePublicKey(publicKeyHex);
    final address = _parseExpectedAddress(
      expectedAddress,
      network.bitcoinNetwork,
    );
    _requirePublicKeyOwnsAddress(publicKey, address);
    switch (kind) {
      case BtcMessageKind.legacy:
        if (address is P2trAddress) {
          throw const FormatException(
            'Legacy message signing does not support this address type',
          );
        }
        break;
      case BtcMessageKind.bip322Simple:
        if (address is! P2wpkhAddress && address is! P2trAddress) {
          throw const FormatException(
            'BIP322-simple is limited to P2WPKH and P2TR key-path',
          );
        }
        break;
    }
  }

  static void preflightCreateSendTransaction(
    BtcCreateTransactionRequest request,
  ) {
    final review = reviewCreateSendTransaction(request);
    if (!_constantTimeHexEquals(review.digest, request.reviewDigest)) {
      throw const FormatException('BTC transaction changed after review');
    }
  }

  /// Extracts a raw transaction from an already-finalized PSBT in pure Dart.
  static String extractRawTransaction(String psbt) {
    final builder = _parsePsbt(psbt).builder;
    _validatePsbtShape(builder);
    for (var index = 0; index < builder.txInputs().length; index++) {
      if (!builder.indexFinalized(index)) {
        throw const FormatException('PSBT input is not finalized');
      }
    }
    return builder.finalizeAll().serialize();
  }

  /// Parses and canonicalizes a raw transaction before an external broadcast.
  static String validateRawTransaction(String rawTransaction) {
    if (rawTransaction.isEmpty ||
        rawTransaction.length > _BtcLimits.maxPsbtEncodedCharacters ||
        !_isEvenHex(rawTransaction)) {
      throw const FormatException('Invalid raw Bitcoin transaction');
    }
    try {
      final transaction =
          BtcTransaction.deserialize(HEX.decode(rawTransaction));
      if (transaction.inputs.isEmpty ||
          transaction.inputs.length > _BtcLimits.maxInputs ||
          transaction.outputs.isEmpty ||
          transaction.outputs.length > _BtcLimits.maxOutputs) {
        throw const FormatException('Invalid raw Bitcoin transaction shape');
      }
      final canonical = transaction.serialize().toLowerCase();
      if (canonical != rawTransaction.toLowerCase()) {
        throw const FormatException('Non-canonical raw Bitcoin transaction');
      }
      return canonical;
    } on FormatException {
      rethrow;
    } catch (_) {
      throw const FormatException('Invalid raw Bitcoin transaction');
    }
  }

  static String signPsbt({
    required String privateKeyHex,
    required String psbt,
    required String expectedAddress,
    required BtcDappNetwork network,
    BtcPsbtSignOptions options = const BtcPsbtSignOptions(),
  }) {
    final key = _parsePrivateKey(privateKeyHex);
    final trustedPrevouts = options.trustedPrevouts;
    final expectedDigest = options.reviewDigest;
    if (trustedPrevouts == null || expectedDigest == null) {
      throw const FormatException('Missing trusted BTC review binding');
    }
    final review = reviewPsbt(
      publicKeyHex: key.getPublic().toHex(),
      psbt: psbt,
      expectedAddress: expectedAddress,
      network: network,
      trustedPrevouts: trustedPrevouts,
      options: options,
    );
    if (!_constantTimeHexEquals(review.digest, expectedDigest)) {
      throw const FormatException('BTC transaction changed after review');
    }
    final parsed = _parsePsbt(psbt);
    final builder = parsed.builder;
    _validatePsbtShape(builder);

    final expected = _parseExpectedAddress(
      expectedAddress,
      network.bitcoinNetwork,
    );
    _requireKeyOwnsAddress(key, expected);
    final expectedScript = expected.toScriptPubKey();
    final publicKeyHex = key.getPublic().toHex().toLowerCase();

    final selected = _selectedPsbtInputs(builder, options);

    var signed = 0;
    for (final selection in selected) {
      if (selection.index >= builder.txInputs().length) {
        throw const FormatException('toSignInputs index is out of range');
      }
      if (builder.indexFinalized(selection.index)) {
        throw const FormatException('Selected PSBT input is already finalized');
      }
      if (selection.disableTweakSigner) {
        throw const FormatException(
          'disableTweakSigner is not supported for wallet internal keys',
        );
      }
      if (selection.address != null && selection.address != expectedAddress) {
        throw const FormatException(
            'toSignInputs address does not match wallet');
      }
      if (selection.publicKey != null &&
          selection.publicKey!.toLowerCase() != publicKeyHex) {
        throw const FormatException(
          'toSignInputs publicKey does not match wallet',
        );
      }

      final input = builder.psbtInput(selection.index);
      if (input.scriptPubKey != expectedScript) {
        throw const FormatException(
          'Selected PSBT input does not belong to the expected address',
        );
      }
      final scriptType = _supportedScriptType(input, key.getPublic());
      final actualSighash = input.sigHashType?.sighash ??
          (scriptType == BtcDappScriptType.p2tr
              ? BitcoinOpCodeConst.sighashDefault
              : BitcoinOpCodeConst.sighashAll);
      _requireSafeSighash(scriptType, actualSighash);
      if (selection.sighashTypes != null &&
          !selection.sighashTypes!.contains(actualSighash)) {
        throw const FormatException(
          'PSBT sighash is not authorized by toSignInputs',
        );
      }

      builder.signInput(
        index: selection.index,
        signer: (_) => PsbtSignerResponse(
          signers: [_StrictPsbtSigner(key)],
          sighash: actualSighash,
        ),
      );
      if (options.autoFinalize) {
        builder.finalizeInput(selection.index);
      }
      signed++;
    }
    if (signed == 0) {
      throw const FormatException('No PSBT input was signed');
    }
    return builder.toHex();
  }

  static List<String> signPsbts({
    required String privateKeyHex,
    required List<String> psbts,
    required String expectedAddress,
    required BtcDappNetwork network,
    BtcPsbtSignOptions options = const BtcPsbtSignOptions(),
    List<BtcPsbtSignOptions>? optionsByPsbt,
  }) {
    _validatePsbtBatch(psbts);
    if (optionsByPsbt != null && optionsByPsbt.length != psbts.length) {
      throw const FormatException('PSBT options batch length mismatch');
    }
    return List<String>.generate(
      psbts.length,
      (index) => signPsbt(
        privateKeyHex: privateKeyHex,
        psbt: psbts[index],
        expectedAddress: expectedAddress,
        network: network,
        options: optionsByPsbt?[index] ?? options,
      ),
      growable: false,
    );
  }

  static String signMessage({
    required String privateKeyHex,
    required String message,
    required String expectedAddress,
    required BtcDappNetwork network,
    required BtcMessageKind kind,
  }) {
    final messageBytes = utf8.encode(message);
    if (messageBytes.isEmpty ||
        messageBytes.length > _BtcLimits.maxMessageBytes) {
      throw const FormatException('Invalid message length');
    }
    final key = _parsePrivateKey(privateKeyHex);
    final address = _parseExpectedAddress(
      expectedAddress,
      network.bitcoinNetwork,
    );
    _requireKeyOwnsAddress(key, address);
    return switch (kind) {
      BtcMessageKind.legacy => _signLegacyMessage(key, messageBytes, address),
      BtcMessageKind.bip322Simple =>
        _signBip322Simple(key, messageBytes, address),
    };
  }

  static bool verifyMessage({
    required String message,
    required String signature,
    required String expectedAddress,
    required BtcDappNetwork network,
    required BtcMessageKind kind,
  }) {
    try {
      final messageBytes = utf8.encode(message);
      if (messageBytes.isEmpty ||
          messageBytes.length > _BtcLimits.maxMessageBytes) {
        return false;
      }
      final address = _parseExpectedAddress(
        expectedAddress,
        network.bitcoinNetwork,
      );
      return switch (kind) {
        BtcMessageKind.legacy => _verifyLegacyMessage(
            messageBytes,
            signature,
            address,
          ),
        BtcMessageKind.bip322Simple => _verifyBip322Simple(
            messageBytes,
            signature,
            address,
          ),
      };
    } catch (_) {
      return false;
    }
  }

  /// Deterministic coin selection and transaction builder for single-key scripts.
  static String createSendTransactionHex({
    required String privateKeyHex,
    required BtcCreateTransactionRequest request,
  }) {
    final key = _parsePrivateKey(privateKeyHex);
    final publicKey = key.getPublic();
    final prepared = _prepareSend(request, publicKey);
    if (!_constantTimeHexEquals(
      prepared.review.digest,
      request.reviewDigest,
    )) {
      throw const FormatException('BTC transaction changed after review');
    }
    final network = request.network.bitcoinNetwork;
    final from = prepared.from;
    final to = prepared.to;
    _requireKeyOwnsAddress(key, from, expectedType: request.scriptType);

    final outputs = <BitcoinBaseOutput>[
      BitcoinOutput(address: to, value: BigInt.from(request.value)),
    ];
    final change = prepared.change;
    if (change > _BtcLimits.legacyDustThreshold) {
      outputs.add(BitcoinOutput(address: from, value: BigInt.from(change)));
    }
    final utxos = prepared.selected
        .map(
          (utxo) => UtxoWithAddress(
            utxo: BitcoinUtxo(
              txHash: utxo.txId,
              value: BigInt.from(utxo.satoshis),
              vout: utxo.outputIndex,
              // Base58 P2SH addresses do not encode the nested redeem-script
              // type. Keep the caller's already-validated structured type so
              // the transaction builder emits a P2SH-P2WPKH witness.
              scriptType: _bitcoinAddressType(request.scriptType),
            ),
            ownerDetails: UtxoAddressDetails(
              publicKey: publicKey.toHex(),
              address: from,
            ),
          ),
        )
        .toList(growable: false);

    final builder = BitcoinTransactionBuilder(
      outPuts: outputs,
      fee: BigInt.from(request.fee +
          (change > 0 && change <= _BtcLimits.legacyDustThreshold
              ? change
              : 0)),
      network: network,
      utxos: utxos,
      inputOrdering: BitcoinOrdering.none,
      outputOrdering: BitcoinOrdering.none,
    );
    final transaction = builder.buildTransaction(
      (digest, utxo, signerPublicKey, sighash) {
        if (signerPublicKey.toLowerCase() != publicKey.toHex().toLowerCase()) {
          throw const FormatException('Transaction requested another signer');
        }
        if (utxo.utxo.isP2tr) {
          return key.signBip340(digest, sighash: sighash);
        }
        return key.signECDSA(digest, sighash: sighash);
      },
    );
    return transaction.serialize();
  }

  static String _signLegacyMessage(
    ECPrivate key,
    List<int> message,
    BitcoinBaseAddress address,
  ) {
    final mode = switch (address) {
      P2pkhAddress() => BIP137Mode.p2pkhCompressed,
      P2wpkhAddress() => BIP137Mode.p2wpkh,
      P2shAddress() => BIP137Mode.p2shP2wpkh,
      _ => throw const FormatException(
          'Legacy message signing does not support this address type',
        ),
    };
    return key.signBip137(message, mode: mode);
  }

  static bool _verifyLegacyMessage(
    List<int> message,
    String signature,
    BitcoinBaseAddress address,
  ) {
    if (address is P2trAddress) return false;
    final signatureBytes = base64Decode(signature);
    if (signatureBytes.length != 65) return false;
    // Public-key recovery does not depend on the receiver instance. Use the
    // secp256k1 generator solely as the package's verification entry point.
    final verifier = ECPublic.fromBytes(const [
      2,
      121,
      190,
      102,
      126,
      249,
      220,
      187,
      172,
      85,
      160,
      98,
      149,
      206,
      135,
      11,
      7,
      2,
      155,
      252,
      219,
      45,
      206,
      40,
      217,
      89,
      242,
      129,
      91,
      22,
      248,
      23,
      152,
    ]);
    return verifier.verifyBip137Address(
      message: message,
      signature: signature,
      address: address,
    );
  }

  static String _signBip322Simple(
    ECPrivate key,
    List<int> message,
    BitcoinBaseAddress address,
  ) {
    if (address is! P2wpkhAddress && address is! P2trAddress) {
      throw const FormatException(
        'BIP322-simple is limited to P2WPKH and P2TR key-path',
      );
    }
    final builder = _buildBip322Psbt(message, address, key.getPublic());
    builder.signInput(
      index: 0,
      signer: (_) => PsbtSignerResponse(signers: [_StrictPsbtSigner(key)]),
    );
    final transaction = builder.finalizeAll();
    if (transaction.witnesses.length != 1) {
      throw const FormatException('Unexpected BIP322 witness count');
    }
    return base64Encode(transaction.witnesses.single.toBytes());
  }

  static bool _verifyBip322Simple(
    List<int> message,
    String signature,
    BitcoinBaseAddress address,
  ) {
    if (address is! P2wpkhAddress && address is! P2trAddress) return false;
    final witness = _decodeWitness(base64Decode(signature));
    final unsigned = _buildBip322UnsignedTransaction(message, address);
    if (address is P2wpkhAddress) {
      if (witness.length != 2) return false;
      final publicKey = ECPublic.fromBytes(witness[1]);
      if (publicKey.toSegwitAddress() != address) return false;
      final signed = witness[0];
      if (signed.length < 2 || signed.last != BitcoinOpCodeConst.sighashAll) {
        return false;
      }
      final digest = unsigned.getTransactionSegwitDigit(
        txInIndex: 0,
        script: publicKey.toAddress().toScriptPubKey(),
        amount: BigInt.zero,
        sighash: signed.last,
      );
      return publicKey.verifyDerSignature(
        digest: digest,
        signature: signed.sublist(0, signed.length - 1),
      );
    }

    if (witness.length != 1 ||
        (witness.single.length != 64 && witness.single.length != 65)) {
      return false;
    }
    final sighash = witness.single.length == 65
        ? witness.single.last
        : BitcoinOpCodeConst.sighashDefault;
    if (!_BtcLimits.allowedSighashes.contains(sighash)) return false;
    final signatureBytes = witness.single.length == 65
        ? witness.single.sublist(0, 64)
        : witness.single;
    final digest = unsigned.getTransactionTaprootDigset(
      txIndex: 0,
      scriptPubKeys: [address.toScriptPubKey()],
      amounts: [BigInt.zero],
      sighash: sighash,
    );
    final outputKey = ECPublic.fromBytes([
      0x02,
      ...HEX.decode((address as P2trAddress).addressProgram),
    ]);
    return outputKey.verifyBip340Signature(
      digest: digest,
      signature: signatureBytes,
      tweak: false,
    );
  }

  static PsbtBuilderV0 _buildBip322Psbt(
    List<int> message,
    BitcoinBaseAddress address,
    ECPublic publicKey,
  ) {
    final unsigned = _buildBip322UnsignedTransaction(message, address);
    final input = address is P2trAddress
        ? PsbtTransactionInput.witnessV1(
            outIndex: 0,
            txId: unsigned.inputs.single.txId,
            amount: BigInt.zero,
            scriptPubKey: address.toScriptPubKey(),
            sequence: const [0, 0, 0, 0],
            xOnlyOrInternalPubKey: publicKey.toXOnly(),
          )
        : PsbtTransactionInput.witnessV0(
            outIndex: 0,
            txId: unsigned.inputs.single.txId,
            amount: BigInt.zero,
            scriptPubKey: address.toScriptPubKey(),
            sequence: const [0, 0, 0, 0],
          );
    final builder = PsbtBuilderV0.create(
      txVersion: const [0, 0, 0, 0],
    );
    builder.addInput(input);
    builder.addOutput(
      PsbtTransactionOutput(
        amount: BigInt.zero,
        scriptPubKey: Script(script: [BitcoinOpcode.opReturn]),
      ),
    );
    return builder;
  }

  static BtcTransaction _buildBip322UnsignedTransaction(
    List<int> message,
    BitcoinBaseAddress address,
  ) {
    final toSpend = BtcTransaction(
      version: const [0, 0, 0, 0],
      inputs: [
        TxInput(
          txId: '00' * 32,
          txIndex: 0xffffffff,
          sequance: const [0, 0, 0, 0],
          scriptSig: Script(
            script: [
              BitcoinOpcode.op0,
              HEX.encode(_bip322MessageHash(message)),
            ],
          ),
        ),
      ],
      outputs: [
        TxOutput(amount: BigInt.zero, scriptPubKey: address.toScriptPubKey()),
      ],
    );
    return BtcTransaction(
      version: const [0, 0, 0, 0],
      inputs: [
        TxInput(
          txId: toSpend.txId(),
          txIndex: 0,
          sequance: const [0, 0, 0, 0],
        ),
      ],
      outputs: [
        TxOutput(
          amount: BigInt.zero,
          scriptPubKey: Script(script: [BitcoinOpcode.opReturn]),
        ),
      ],
    );
  }

  static List<int> _bip322MessageHash(List<int> message) {
    final tag =
        crypto.sha256.convert(utf8.encode('BIP0322-signed-message')).bytes;
    return crypto.sha256.convert([...tag, ...tag, ...message]).bytes;
  }

  static List<List<int>> _decodeWitness(List<int> encoded) {
    final reader = _CompactSizeReader(encoded);
    final count = reader.readCompactSize();
    if (count <= 0 || count > _BtcLimits.maxWitnessItems) {
      throw const FormatException('Invalid witness item count');
    }
    final result = <List<int>>[];
    for (var i = 0; i < count; i++) {
      final length = reader.readCompactSize();
      if (length < 0 || length > _BtcLimits.maxWitnessItemBytes) {
        throw const FormatException('Invalid witness item length');
      }
      result.add(reader.read(length));
    }
    if (!reader.isAtEnd) {
      throw const FormatException('Trailing BIP322 witness data');
    }
    return result;
  }

  static _ParsedPsbt _parsePsbt(String encoded) {
    if (encoded.isEmpty ||
        encoded.length > _BtcLimits.maxPsbtEncodedCharacters) {
      throw const FormatException('Invalid PSBT size');
    }
    try {
      if (_isEvenHex(encoded)) {
        return _ParsedPsbt(PsbtBuilder.fromHex(encoded));
      }
      final bytes = base64Decode(encoded);
      if (bytes.length > _BtcLimits.maxPsbtBytes) {
        throw const FormatException('PSBT is too large');
      }
      return _ParsedPsbt(PsbtBuilder.fromBytes(bytes));
    } catch (_) {
      throw const FormatException('Invalid PSBT encoding or structure');
    }
  }

  static void _validatePsbtShape(PsbtBuilder builder) {
    final inputs = builder.txInputs().length;
    final outputs = builder.txOutputs().length;
    if (inputs <= 0 || inputs > _BtcLimits.maxInputs) {
      throw const FormatException('Invalid PSBT input count');
    }
    if (outputs <= 0 || outputs > _BtcLimits.maxOutputs) {
      throw const FormatException('Invalid PSBT output count');
    }
    final seen = <String>{};
    for (final input in builder.txInputs()) {
      if (!seen.add('${input.txId}:${input.txIndex}')) {
        throw const FormatException('Duplicate PSBT outpoint');
      }
    }
  }

  static List<BtcPsbtInputToSign> _selectedPsbtInputs(
    PsbtBuilder builder,
    BtcPsbtSignOptions options,
  ) {
    final selected = options.toSignInputs ??
        List<BtcPsbtInputToSign>.generate(
          builder.txInputs().length,
          (index) => BtcPsbtInputToSign(index: index),
          growable: false,
        );
    if (selected.isEmpty || selected.length > _BtcLimits.maxInputs) {
      throw const FormatException('No PSBT input selected');
    }
    if (selected.any(
      (entry) => entry.index < 0 || entry.index >= builder.txInputs().length,
    )) {
      throw const FormatException('toSignInputs index is out of range');
    }
    if (selected.map((entry) => entry.index).toSet().length !=
        selected.length) {
      throw const FormatException('Duplicate toSignInputs index');
    }
    return selected;
  }

  static void _validatePsbtBatch(List<String> psbts) {
    if (psbts.isEmpty || psbts.length > _BtcLimits.maxBatchPsbts) {
      throw const FormatException('Invalid PSBT batch size');
    }
    final totalCharacters =
        psbts.fold<int>(0, (sum, item) => sum + item.length);
    if (totalCharacters > _BtcLimits.maxBatchEncodedCharacters) {
      throw const FormatException('PSBT batch is too large');
    }
  }

  static BtcDappScriptType _supportedScriptType(
    PsbtTransactionInput input,
    ECPublic publicKey,
  ) {
    final script = input.scriptPubKey;
    if (script == publicKey.toAddress().toScriptPubKey()) {
      if (input.nonWitnessUtxo == null) {
        throw const FormatException('P2PKH input requires nonWitnessUtxo');
      }
      return BtcDappScriptType.p2pkh;
    }
    if (script == publicKey.toSegwitAddress().toScriptPubKey()) {
      if (input.witnessUtxo == null) {
        throw const FormatException('P2WPKH input requires witnessUtxo');
      }
      return BtcDappScriptType.p2wpkh;
    }
    if (script == publicKey.toP2wpkhInP2sh().toScriptPubKey()) {
      if (input.witnessUtxo == null ||
          input.redeemScript?.redeemScript !=
              publicKey.toSegwitAddress().toScriptPubKey()) {
        throw const FormatException('Invalid P2SH-P2WPKH input metadata');
      }
      return BtcDappScriptType.p2shP2wpkh;
    }
    if (script == publicKey.toTaprootAddress().toScriptPubKey()) {
      if (input.witnessUtxo == null ||
          input.taprootInternalKey == null ||
          input.taprootLeafScript != null ||
          input.taprootScriptSpendSignature != null ||
          input.taprootMerkleRoot != null ||
          input.muSig2ParticipantPublicKeys != null ||
          input.muSig2PublicNonce != null ||
          input.muSig2ParticipantPartialSignature != null) {
        throw const FormatException(
            'Only Taproot key-path PSBT inputs are supported');
      }
      final internal = input.taprootInternalKey!.xOnlyPubKey;
      if (!_bytesEqual(internal, publicKey.toXOnly())) {
        throw const FormatException(
            'Taproot internal key does not match wallet');
      }
      return BtcDappScriptType.p2tr;
    }
    throw const FormatException('Unsupported or non-wallet PSBT input script');
  }

  static _PreparedSend _prepareSend(
    BtcCreateTransactionRequest request,
    ECPublic publicKey,
  ) {
    if (request.utxos.isEmpty || request.utxos.length > _BtcLimits.maxInputs) {
      throw const FormatException('Invalid UTXO count');
    }
    _requireMoney(request.value, 'value', allowZero: false);
    _requireMoney(request.fee, 'fee');
    if (request.publicKeyHex.toLowerCase() != publicKey.toHex().toLowerCase()) {
      throw const FormatException('Public key does not match wallet');
    }
    final network = request.network.bitcoinNetwork;
    final from = _parseExpectedAddress(request.from, network);
    final to = _parseExpectedAddress(request.to, network);
    _requirePublicKeyOwnsAddress(
      publicKey,
      from,
      expectedType: request.scriptType,
    );

    final expectedScriptHex = HEX.encode(from.toScriptPubKey().toBytes());
    final canonicalFrom = from.toAddress(network);
    final seen = <String>{};
    final spendable = <BtcSpendableUtxo>[];
    for (final utxo in request.utxos) {
      if (!_isHash256(utxo.txId) ||
          utxo.outputIndex < 0 ||
          utxo.outputIndex > 0xffffffff) {
        throw const FormatException('Invalid UTXO outpoint');
      }
      _requireMoney(utxo.satoshis, 'UTXO satoshis', allowZero: false);
      if (!seen.add('${utxo.txId.toLowerCase()}:${utxo.outputIndex}')) {
        throw const FormatException('Duplicate UTXO outpoint');
      }
      if (utxo.scriptPubKeyHex.toLowerCase() != expectedScriptHex ||
          (utxo.address != null && utxo.address != canonicalFrom)) {
        throw const FormatException(
          'Trusted UTXO script or address does not belong to wallet',
        );
      }
      if (!utxo.hasInscriptions) {
        spendable.add(utxo);
      }
    }
    if (spendable.isEmpty) {
      throw const FormatException('No inscription-free UTXO is available');
    }
    final required = _checkedAddMoney(request.value, request.fee, 'send total');
    spendable.sort((left, right) {
      final amountOrder = right.satoshis.compareTo(left.satoshis);
      if (amountOrder != 0) return amountOrder;
      final txidOrder =
          left.txId.toLowerCase().compareTo(right.txId.toLowerCase());
      if (txidOrder != 0) return txidOrder;
      return left.outputIndex.compareTo(right.outputIndex);
    });
    final selected = <BtcSpendableUtxo>[];
    var selectedTotal = 0;
    for (final utxo in spendable) {
      if (selectedTotal >= required) break;
      selected.add(utxo);
      selectedTotal =
          _checkedAddMoney(selectedTotal, utxo.satoshis, 'UTXO sum');
    }
    if (selectedTotal < required) {
      throw const FormatException('Insufficient UTXO value');
    }

    final change = selectedTotal - required;
    final reviewInputs = <BtcTransactionReviewInput>[
      for (var index = 0; index < selected.length; index++)
        BtcTransactionReviewInput(
          index: index,
          txId: selected[index].txId.toLowerCase(),
          outputIndex: selected[index].outputIndex,
          satoshis: selected[index].satoshis,
          scriptPubKeyHex: selected[index].scriptPubKeyHex.toLowerCase(),
          address: canonicalFrom,
          walletOwned: true,
          sighash: request.scriptType == BtcDappScriptType.p2tr
              ? BitcoinOpCodeConst.sighashDefault
              : BitcoinOpCodeConst.sighashAll,
        ),
    ];
    final recipientScript = to.toScriptPubKey();
    final reviewOutputs = <BtcTransactionReviewOutput>[
      BtcTransactionReviewOutput(
        index: 0,
        satoshis: request.value,
        scriptPubKeyHex: HEX.encode(recipientScript.toBytes()),
        address: to.toAddress(network),
        isChange: recipientScript == from.toScriptPubKey(),
      ),
      if (change > _BtcLimits.legacyDustThreshold)
        BtcTransactionReviewOutput(
          index: 1,
          satoshis: change,
          scriptPubKeyHex: expectedScriptHex,
          address: canonicalFrom,
          isChange: true,
        ),
    ];
    final actualFee = request.fee +
        (change > 0 && change <= _BtcLimits.legacyDustThreshold ? change : 0);
    final canonical = <String, dynamic>{
      'kind': 'sendBitcoin',
      'network': request.network.name,
      'scriptType': request.scriptType.name,
      'inputs': reviewInputs.map((input) => input.toJson()).toList(),
      'outputs': reviewOutputs.map((output) => output.toJson()).toList(),
      'fee': actualFee,
    };
    return _PreparedSend(
      from: from,
      to: to,
      selected: List.unmodifiable(selected),
      change: change,
      review: BtcTransactionReview(
        kind: 'sendBitcoin',
        network: request.network,
        inputs: List.unmodifiable(reviewInputs),
        outputs: List.unmodifiable(reviewOutputs),
        fee: actualFee,
        digest: _canonicalDigest(canonical),
      ),
    );
  }

  static void _validatePsbtSelection({
    required PsbtBuilder builder,
    required PsbtTransactionInput input,
    required BtcPsbtInputToSign selection,
    required ECPublic publicKey,
    required String expectedAddress,
    required Script expectedScript,
  }) {
    if (selection.index >= builder.txInputs().length) {
      throw const FormatException('toSignInputs index is out of range');
    }
    if (builder.indexFinalized(selection.index)) {
      throw const FormatException('Selected PSBT input is already finalized');
    }
    if (selection.disableTweakSigner) {
      throw const FormatException(
        'disableTweakSigner is not supported for wallet internal keys',
      );
    }
    if (selection.address != null && selection.address != expectedAddress) {
      throw const FormatException('toSignInputs address does not match wallet');
    }
    if (selection.publicKey != null &&
        selection.publicKey!.toLowerCase() != publicKey.toHex().toLowerCase()) {
      throw const FormatException(
        'toSignInputs publicKey does not match wallet',
      );
    }
    if (input.scriptPubKey != expectedScript) {
      throw const FormatException(
        'Selected PSBT input does not belong to the expected address',
      );
    }
  }

  static int _psbtInputAmount(PsbtTransactionInput input) {
    int? amount;
    final witness = input.witnessUtxo;
    if (witness != null) {
      amount = witness.amount.toInt();
      if (HEX.encode(witness.scriptPubKey.toBytes()) !=
          HEX.encode(input.scriptPubKey.toBytes())) {
        throw const FormatException('PSBT witness prevout script mismatch');
      }
    }
    final nonWitness = input.nonWitnessUtxo;
    if (nonWitness != null) {
      final outputIndex = input.txInput.txIndex;
      if (outputIndex >= nonWitness.transaction.outputs.length) {
        throw const FormatException(
            'PSBT legacy prevout index is out of range');
      }
      final output = nonWitness.transaction.outputs[outputIndex];
      final legacyAmount = output.amount.toInt();
      if (output.scriptPubKey != input.scriptPubKey ||
          (amount != null && amount != legacyAmount)) {
        throw const FormatException('PSBT prevout metadata is inconsistent');
      }
      amount = legacyAmount;
    }
    if (amount == null) {
      throw const FormatException('PSBT input is missing prevout metadata');
    }
    _requireMoney(amount, 'PSBT input amount', allowZero: false);
    return amount;
  }

  static void _validateTrustedPrevout(
    BtcTrustedPrevout prevout,
    BtcDappNetwork network,
  ) {
    if (!_isHash256(prevout.txId) ||
        prevout.outputIndex < 0 ||
        prevout.outputIndex > 0xffffffff) {
      throw const FormatException('Invalid trusted prevout outpoint');
    }
    _requireMoney(prevout.satoshis, 'trusted prevout', allowZero: false);
    if (!_isEvenHex(prevout.scriptPubKeyHex) ||
        prevout.scriptPubKeyHex.length > _BtcLimits.maxScriptBytes * 2) {
      throw const FormatException('Invalid trusted prevout script');
    }
    final Script script;
    try {
      script = Script.deserialize(bytes: HEX.decode(prevout.scriptPubKeyHex));
    } catch (_) {
      throw const FormatException('Invalid trusted prevout script');
    }
    if (prevout.address != null &&
        _addressForScript(script, network.bitcoinNetwork) != prevout.address) {
      throw const FormatException('Trusted prevout address mismatch');
    }
  }

  static String? _addressForScript(
    Script script,
    BitcoinNetwork network,
  ) {
    final address =
        BitcoinScriptUtils.tryGenerateAddressFromScriptPubKey(script);
    return address?.toAddress(network);
  }

  static void _requireSafeSighash(
    BtcDappScriptType scriptType,
    int sighash,
  ) {
    final accepted = scriptType == BtcDappScriptType.p2tr
        ? sighash == BitcoinOpCodeConst.sighashDefault ||
            sighash == BitcoinOpCodeConst.sighashAll
        : sighash == BitcoinOpCodeConst.sighashAll;
    if (!accepted) {
      throw const FormatException(
        'Only SIGHASH_ALL or Taproot SIGHASH_DEFAULT is supported',
      );
    }
  }

  static int _checkedAddMoney(int left, int right, String name) {
    _requireMoney(left, name);
    _requireMoney(right, name);
    final sum = left + right;
    if (sum > _BtcLimits.maxMoney) {
      throw FormatException('$name exceeds Bitcoin supply');
    }
    return sum;
  }

  static String _canonicalDigest(Map<String, dynamic> canonical) {
    return crypto.sha256.convert(utf8.encode(jsonEncode(canonical))).toString();
  }

  static ECPrivate _parsePrivateKey(String value) {
    final normalized = value.startsWith('0x') ? value.substring(2) : value;
    if (!_isEvenHex(normalized) || normalized.length != 64) {
      throw const FormatException('Private key must be 32-byte hex');
    }
    try {
      return ECPrivate.fromHex(normalized);
    } catch (_) {
      throw const FormatException('Invalid secp256k1 private key');
    }
  }

  static ECPublic _parsePublicKey(String value) {
    final normalized = value.startsWith('0x') ? value.substring(2) : value;
    if (!_isEvenHex(normalized) ||
        normalized.length != 66 ||
        (normalized.substring(0, 2) != '02' &&
            normalized.substring(0, 2) != '03')) {
      throw const FormatException(
          'Public key must be compressed secp256k1 hex');
    }
    try {
      return ECPublic.fromBytes(HEX.decode(normalized));
    } catch (_) {
      throw const FormatException('Invalid secp256k1 public key');
    }
  }

  static BitcoinBaseAddress _parseExpectedAddress(
    String address,
    BitcoinNetwork network,
  ) {
    if (address.isEmpty || address.length > 128) {
      throw const FormatException('Invalid Bitcoin address length');
    }
    try {
      return BitcoinAddress(address, network: network).baseAddress;
    } catch (_) {
      throw const FormatException('Invalid Bitcoin address or network');
    }
  }

  static void _requireKeyOwnsAddress(
    ECPrivate key,
    BitcoinBaseAddress address, {
    BtcDappScriptType? expectedType,
  }) {
    _requirePublicKeyOwnsAddress(
      key.getPublic(),
      address,
      expectedType: expectedType,
    );
  }

  static void _requirePublicKeyOwnsAddress(
    ECPublic publicKey,
    BitcoinBaseAddress address, {
    BtcDappScriptType? expectedType,
  }) {
    final derived = switch (address) {
      P2pkhAddress() => (publicKey.toAddress(), BtcDappScriptType.p2pkh),
      P2wpkhAddress() => (
          publicKey.toSegwitAddress(),
          BtcDappScriptType.p2wpkh
        ),
      P2shAddress() => (
          publicKey.toP2wpkhInP2sh(),
          BtcDappScriptType.p2shP2wpkh
        ),
      P2trAddress() => (publicKey.toTaprootAddress(), BtcDappScriptType.p2tr),
      _ => throw const FormatException('Unsupported Bitcoin address type'),
    };
    if (derived.$1.toScriptPubKey() != address.toScriptPubKey() ||
        (expectedType != null && derived.$2 != expectedType)) {
      throw const FormatException('Bitcoin address does not match private key');
    }
  }

  static void _requireMoney(
    int value,
    String name, {
    bool allowZero = true,
  }) {
    if (value < (allowZero ? 0 : 1) || value > _BtcLimits.maxMoney) {
      throw FormatException('Invalid $name');
    }
  }

  static BitcoinAddressType _bitcoinAddressType(BtcDappScriptType type) {
    return switch (type) {
      BtcDappScriptType.p2pkh => P2pkhAddressType.p2pkh,
      BtcDappScriptType.p2wpkh => SegwitAddressType.p2wpkh,
      BtcDappScriptType.p2shP2wpkh => P2shAddressType.p2wpkhInP2sh,
      BtcDappScriptType.p2tr => SegwitAddressType.p2tr,
    };
  }
}

class _StrictPsbtSigner
    extends PsbtBtcSigner<SignInputResponse, PsbtSigningInputDigest> {
  _StrictPsbtSigner(this.privateKey);

  final ECPrivate privateKey;

  @override
  late final ECPublic signerPublicKey = privateKey.getPublic();

  @override
  SignInputResponse btcSignInput(PsbtSigningInputDigest digest) {
    final signature = digest.isTaproot
        ? HEX.decode(
            privateKey.signBip340(
              digest.digest,
              sighash: digest.sighash,
              tapTweakHash: digest.tweak,
              tweak: true,
            ),
          )
        : HEX.decode(
            privateKey.signECDSA(digest.digest, sighash: digest.sighash),
          );
    return SignInputResponse(
      signature: signature,
      signerPublicKey: signerPublicKey,
    );
  }

  @override
  Future<SignInputResponse> btcSignInputAsync(PsbtSigningInputDigest digest) {
    return Future.value(btcSignInput(digest));
  }
}

class _ParsedPsbt {
  const _ParsedPsbt(this.builder);

  final PsbtBuilder builder;
}

class _PreparedSend {
  const _PreparedSend({
    required this.from,
    required this.to,
    required this.selected,
    required this.change,
    required this.review,
  });

  final BitcoinBaseAddress from;
  final BitcoinBaseAddress to;
  final List<BtcSpendableUtxo> selected;
  final int change;
  final BtcTransactionReview review;
}

class _CompactSizeReader {
  _CompactSizeReader(this.bytes);

  final List<int> bytes;
  var _offset = 0;

  bool get isAtEnd => _offset == bytes.length;

  int readCompactSize() {
    final prefix = read(1).single;
    if (prefix < 0xfd) return prefix;
    if (prefix == 0xfd) {
      final value = _readLittleEndian(2);
      if (value < 0xfd) throw const FormatException('Non-minimal CompactSize');
      return value;
    }
    if (prefix == 0xfe) {
      final value = _readLittleEndian(4);
      if (value <= 0xffff) {
        throw const FormatException('Non-minimal CompactSize');
      }
      return value;
    }
    throw const FormatException('64-bit CompactSize is not accepted here');
  }

  List<int> read(int length) {
    if (length < 0 || _offset + length > bytes.length) {
      throw const FormatException('Truncated byte sequence');
    }
    final result = bytes.sublist(_offset, _offset + length);
    _offset += length;
    return result;
  }

  int _readLittleEndian(int length) {
    final value = read(length);
    var result = 0;
    for (var index = value.length - 1; index >= 0; index--) {
      result = (result << 8) | value[index];
    }
    return result;
  }
}

class _BtcLimits {
  _BtcLimits._();

  static const maxMoney = 2100000000000000;
  static const legacyDustThreshold = 546;
  static const maxInputs = 100;
  static const maxOutputs = 100;
  static const maxBatchPsbts = 20;
  static const maxSighashTypes = 2;
  static const maxScriptBytes = 10000;
  static const maxPsbtBytes = 1024 * 1024;
  static const maxPsbtEncodedCharacters = maxPsbtBytes * 2;
  static const maxBatchEncodedCharacters = 4 * 1024 * 1024;
  static const maxMessageBytes = 64 * 1024;
  static const maxWitnessItems = 4;
  static const maxWitnessItemBytes = 1024;
  static const allowedSighashes = {0x00, 0x01};
}

String _sighashLabel(int sighash) => switch (sighash) {
      BitcoinOpCodeConst.sighashDefault => 'DEFAULT',
      BitcoinOpCodeConst.sighashAll => 'ALL',
      _ => '0x${sighash.toRadixString(16).padLeft(2, '0')}',
    };

bool _constantTimeHexEquals(String left, String right) {
  if (!_isEvenHex(left) || !_isEvenHex(right) || left.length != right.length) {
    return false;
  }
  return _bytesEqual(HEX.decode(left), HEX.decode(right));
}

bool _isEvenHex(String value) {
  return value.isNotEmpty &&
      value.length.isEven &&
      RegExp(r'^[0-9a-fA-F]+$').hasMatch(value);
}

bool _isHash256(String value) => value.length == 64 && _isEvenHex(value);

bool _bytesEqual(List<int> left, List<int> right) {
  if (left.length != right.length) return false;
  var difference = 0;
  for (var index = 0; index < left.length; index++) {
    difference |= left[index] ^ right[index];
  }
  return difference == 0;
}

String? _optionalBoundedString(dynamic value, String name, int maxLength) {
  if (value == null) return null;
  if (value is! String || value.isEmpty || value.length > maxLength) {
    throw FormatException('Invalid $name');
  }
  return value;
}

void _rejectUnknownKeys(
  Map<String, dynamic> json,
  Set<String> allowed,
  String context,
) {
  if (json.keys.any((key) => !allowed.contains(key))) {
    throw FormatException('Unknown $context field');
  }
}
