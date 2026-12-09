import 'dart:convert';
import 'dart:typed_data';

import 'package:crypto/crypto.dart' as hashes;
import 'package:web3dart/crypto.dart' as crypto;

import '../crypto/base58.dart';
import '../crypto/eip712_signer.dart';
import '../evm/wallet_contract_call.dart';
import '../evm/wallet_safe_tx.dart';
import '../models/signing_network.dart';
import '../models/signing_packet.dart';
import 'aptos_message.dart';
import 'btc_psbt.dart';
import 'ed25519_message.dart';
import 'nerve_offline.dart';
import 'utxo_offline.dart';

/// Explicit replacement fees in wei. Ordinary transaction preparation never
/// consumes this option; a replacement freezes the exact values before review.
class EvmReplacementFee {
  EvmReplacementFee.legacy(BigInt this.gasPrice)
      : transactionType = 'legacy',
        maxFeePerGas = null,
        maxPriorityFeePerGas = null {
    _validate();
  }

  EvmReplacementFee.type2({
    required BigInt this.maxFeePerGas,
    required BigInt this.maxPriorityFeePerGas,
  })  : transactionType = 'type2',
        gasPrice = null {
    _validate();
  }

  final String transactionType;
  final BigInt? gasPrice;
  final BigInt? maxFeePerGas;
  final BigInt? maxPriorityFeePerGas;
  BigInt get feeCap => gasPrice ?? maxFeePerGas!;
  BigInt get tipCap => gasPrice ?? maxPriorityFeePerGas!;

  void _validate() {
    final limit = BigInt.one << 256;
    if (feeCap <= BigInt.zero ||
        feeCap >= limit ||
        tipCap < BigInt.zero ||
        tipCap >= limit ||
        tipCap > feeCap) {
      throw const FormatException('Invalid replacement fee');
    }
  }

  /// Gwei decimal, at most nine fractional digits, converted exactly to wei.
  static BigInt? parseGwei(String value) {
    if (value.length > 90 ||
        !RegExp(r'^[0-9]+(?:\.[0-9]{1,9})?$').hasMatch(value)) {
      return null;
    }
    final parts = value.split('.');
    final fraction = parts.length == 1 ? '' : parts[1];
    final wei = BigInt.parse(parts[0]) * BigInt.from(1000000000) +
        BigInt.parse(fraction.padRight(9, '0'));
    return wei < (BigInt.one << 256) ? wei : null;
  }

  static String formatGwei(BigInt wei) {
    final text = wei.toString().padLeft(10, '0');
    final whole = text.substring(0, text.length - 9);
    final fractional =
        text.substring(text.length - 9).replaceFirst(RegExp(r'0+$'), '');
    return fractional.isEmpty ? whole : '$whole.$fractional';
  }
}

/// A decoded local legacy artifact, never an imported handoff permission.
class LegacyEvmTransactionReview {
  const LegacyEvmTransactionReview._({
    required this.network,
    required this.sender,
    required this.nonce,
    required this.transactionHash,
    required this.to,
    required this.value,
    required this.gasLimit,
    required this.maximumFee,
    required this.calldata,
    required this.rawSigned,
    this.approveSpender,
    this.approveAmount,
  });

  final WalletToolNetwork network;
  final String sender;
  final String transactionHash;
  final String to;
  final String calldata;
  final String rawSigned;
  final BigInt nonce;
  final BigInt value;
  final BigInt gasLimit;
  final BigInt maximumFee;
  final String? approveSpender;
  final BigInt? approveAmount;
  bool get isContractCreation => to == '0x';
}

/// Strictly synchronous, zero-network offline signing engine for all NOSP-1
/// chains (EVM, TRON, BTC/LTC/DOGE/BCH/FCH/TBC/DASH, NERVE, BTC PSBT, Solana,
/// Sui, Aptos). Never imports or touches `package:http` or `dart:io`.
class OfflineSigningEngine {
  OfflineSigningEngine({DateTime Function()? now})
      : _now = now ?? DateTime.now;

  final DateTime Function() _now;
  late final WalletUtxoOffline _utxo = WalletUtxoOffline(now: _now);
  late final WalletNerveOffline _nerve = WalletNerveOffline(now: _now);

  WalletSigningPacket prepareBtcReplacementCandidate({
    required WalletSigningPacket original,
    required String destination,
    required BigInt amount,
    required int feeRate,
    List<WalletSigningPacket> family = const [],
  }) =>
      _utxo.prepareBtcReplacementCandidate(
        original: original,
        destination: destination,
        amount: amount,
        feeRate: feeRate,
        family: family,
      );

  ({BigInt minimumFee, int minimumRate, int highestRate})? replacementFeeFloor(
    WalletSigningPacket replaced, {
    required String destination,
    required BigInt amount,
    List<WalletSigningPacket> family = const [],
  }) =>
      _utxo.replacementFeeFloor(
        replaced,
        destination: destination,
        amount: amount,
        family: family,
      );

  String canonicalSigningAddress(WalletToolNetwork network, String address) {
    if (network.isUtxo) {
      return WalletUtxoOffline.canonicalAddress(network, address);
    }
    if (network.isNerve) {
      return WalletNerveOffline.canonicalAddress(address);
    }
    if (WalletAptosMessage.supports(network, WalletAptosMessage.scheme)) {
      return WalletAptosMessage.canonicalAddress(address);
    }
    if (network.family == 'sol') {
      return WalletEd25519Message.canonicalAddress(
        network,
        'solana-message',
        address,
      );
    }
    if (network.family == 'sui') {
      return WalletEd25519Message.canonicalAddress(
        network,
        'sui-personal-message',
        address,
      );
    }
    nospValidateAccountAddress(network, address);
    return network.family == 'evm'
        ? nospEvmAddress(address)
        : nospTronAddress(address);
  }

  bool signsMessageScheme(WalletToolNetwork network, String scheme) =>
      messageSchemes(network).contains(scheme) ||
      (scheme == WalletBtcPsbt.scheme && WalletBtcPsbt.supports(network)) ||
      (scheme == walletTronV1MessageScheme && network.family == 'tron');

  List<String> messageSchemes(WalletToolNetwork network) => network.isUtxo
      ? _utxo.messageSchemes(network)
      : switch (network.family) {
          'evm' => const ['eip191', 'eip712', 'eip191-hex'],
          'tron' => const ['tron-v2', 'tron-v2-hex'],
          'sol' when WalletEd25519Message.supports(network, 'solana-message') =>
            const ['solana-message'],
          'sui'
              when WalletEd25519Message.supports(
                  network, 'sui-personal-message') =>
            const ['sui-personal-message'],
          'aptos'
              when WalletAptosMessage.supports(
                  network, WalletAptosMessage.scheme) =>
            const [WalletAptosMessage.scheme],
          _ => const [],
        };

  WalletSigningPacket prepareMessage({
    required WalletToolNetwork network,
    required String sender,
    required String scheme,
    required String text,
  }) {
    if (network.isUtxo) {
      return _utxo.prepareMessage(
        network: network,
        sender: sender,
        scheme: scheme,
        text: text,
      );
    }
    if (WalletAptosMessage.supports(network, scheme)) {
      WalletAptosMessage.parse(network, sender, text);
    } else if (WalletEd25519Message.supports(network, scheme)) {
      WalletEd25519Message.digest(network, scheme, text);
      WalletEd25519Message.canonicalAddress(network, scheme, sender);
    } else {
      nospMessageDigest(network, scheme, text);
      nospValidateAccountAddress(network, sender);
    }
    return WalletSigningPacket.create(
      kind: WalletSigningPacketKind.messageResult,
      network: network,
      sender: sender,
      scheme: scheme,
      payload: {'text': text},
      createdAt: _now(),
    );
  }

  WalletSigningPacket signMessage({
    required WalletSigningPacket message,
    required String privateKeyHex,
  }) {
    if (message.network.isUtxo) {
      return _utxo.signMessage(message: message, privateKeyHex: privateKeyHex);
    }
    if (message.kind != WalletSigningPacketKind.messageResult ||
        message.payload['signature'] != null) {
      throw const FormatException('Expected unsigned message');
    }
    final text = message.payload['text'];
    if (text is! String) throw const FormatException('Missing message text');
    if (WalletAptosMessage.supports(message.network, message.scheme)) {
      final signed = WalletAptosMessage.sign(
        message.network,
        message.sender,
        text,
        privateKeyHex,
      );
      final result = WalletSigningPacket.create(
        kind: message.kind,
        network: message.network,
        sender: message.sender,
        scheme: message.scheme,
        payload: {
          'text': text,
          'signature': signed.signature,
          'publicKey': signed.publicKey,
        },
        requestId: message.requestId,
        createdAt: message.createdAt,
      );
      if (!verifyMessage(result)) {
        throw StateError('Signature verification failed');
      }
      return result;
    }
    if (WalletEd25519Message.supports(message.network, message.scheme)) {
      final signature = WalletEd25519Message.sign(
        message.network,
        message.scheme,
        message.sender,
        text,
        privateKeyHex,
      );
      final digest =
          WalletEd25519Message.digest(message.network, message.scheme, text);
      final result = WalletSigningPacket.create(
        kind: message.kind,
        network: message.network,
        sender: message.sender,
        scheme: message.scheme,
        payload: {
          'text': text,
          'signature': signature,
          if (digest != null) 'messageDigest': nospHex(digest),
        },
        requestId: message.requestId,
        createdAt: message.createdAt,
      );
      if (!verifyMessage(result)) {
        throw StateError('Signature verification failed');
      }
      return result;
    }
    final digest = nospMessageDigest(message.network, message.scheme, text);
    final key = nospPrivateKey(privateKeyHex);
    try {
      nospAssertKey(message.network, message.sender, key);
      final signature = nospSignature(crypto.sign(digest, key));
      final result = WalletSigningPacket.create(
        kind: message.kind,
        network: message.network,
        sender: message.sender,
        scheme: message.scheme,
        payload: {
          'text': text,
          'signature': signature,
          'messageDigest': nospHex(digest),
        },
        requestId: message.requestId,
        createdAt: message.createdAt,
      );
      if (!verifyMessage(result)) {
        throw StateError('Signature verification failed');
      }
      return result;
    } finally {
      key.fillRange(0, key.length, 0);
    }
  }

  WalletSigningPacket importMessageSignature({
    required WalletToolNetwork network,
    required String sender,
    required String scheme,
    required String text,
    required String signature,
    String? publicKey,
  }) {
    if (network.isUtxo) {
      return _utxo.importMessageSignature(
        network: network,
        sender: sender,
        scheme: scheme,
        text: text,
        signature: signature,
      );
    }
    if (WalletAptosMessage.supports(network, scheme)) {
      if (publicKey == null ||
          !WalletAptosMessage.verify(
            network,
            sender,
            text,
            signature: signature,
            publicKey: publicKey,
          )) {
        throw const FormatException(
          'Aptos signature or public key does not match signing address',
        );
      }
      return WalletSigningPacket.create(
        kind: WalletSigningPacketKind.messageResult,
        network: network,
        sender: sender,
        scheme: scheme,
        payload: {
          'text': text,
          'signature': signature,
          'publicKey': publicKey,
        },
        createdAt: _now(),
      );
    }
    if (WalletEd25519Message.supports(network, scheme)) {
      WalletEd25519Message.canonicalAddress(network, scheme, sender);
      final digest = WalletEd25519Message.digest(network, scheme, text);
      final packet = WalletSigningPacket.create(
        kind: WalletSigningPacketKind.messageResult,
        network: network,
        sender: sender,
        scheme: scheme,
        payload: {
          'text': text,
          'signature': signature,
          if (digest != null) 'messageDigest': nospHex(digest),
        },
        createdAt: _now(),
      );
      if (!verifyMessage(packet)) {
        throw const FormatException(
          'Message signature does not match signing address',
        );
      }
      return packet;
    }
    nospValidateAccountAddress(network, sender);
    final digest = nospMessageDigest(network, scheme, text);
    final packet = WalletSigningPacket.create(
      kind: WalletSigningPacketKind.messageResult,
      network: network,
      sender: sender,
      scheme: scheme,
      payload: {
        'text': text,
        'signature': signature,
        'messageDigest': nospHex(digest),
      },
      createdAt: _now(),
    );
    if (!verifyMessage(packet)) {
      throw const FormatException(
        'Message signature does not match signing address',
      );
    }
    return packet;
  }

  bool verifyMessage(WalletSigningPacket result) {
    if (result.network.isUtxo) return _utxo.verifyMessage(result);
    if (result.kind != WalletSigningPacketKind.messageResult) return false;
    try {
      if (WalletAptosMessage.supports(result.network, result.scheme)) {
        return WalletAptosMessage.verify(
          result.network,
          result.sender,
          result.payload['text'] as String,
          signature: result.payload['signature'] as String,
          publicKey: result.payload['publicKey'] as String,
        );
      }
      if (WalletEd25519Message.supports(result.network, result.scheme)) {
        final text = result.payload['text'] as String;
        final digest =
            WalletEd25519Message.digest(result.network, result.scheme, text);
        if (digest != null &&
            result.payload['messageDigest'] != nospHex(digest)) {
          return false;
        }
        return WalletEd25519Message.verify(
          result.network,
          result.scheme,
          result.sender,
          text,
          result.payload['signature'] as String,
        );
      }
      final digest = nospMessageDigest(
        result.network,
        result.scheme,
        result.payload['text'] as String,
      );
      if (result.payload['messageDigest'] != nospHex(digest)) return false;
      return nospSameAddress(
        result.network,
        result.sender,
        nospRecover(
          result.network,
          digest,
          result.payload['signature'] as String,
        ),
      );
    } catch (_) {
      return false;
    }
  }

  String? messageSigningDigestForReview(WalletSigningPacket message) {
    if (message.kind != WalletSigningPacketKind.messageResult ||
        message.payload['text'] is! String) {
      throw const FormatException('Expected a message');
    }
    if (message.network.isUtxo) return null;
    if (WalletAptosMessage.supports(message.network, message.scheme)) {
      WalletAptosMessage.parse(
        message.network,
        message.sender,
        message.payload['text'] as String,
      );
      return null;
    }
    if (WalletEd25519Message.supports(message.network, message.scheme)) {
      final digest = WalletEd25519Message.digest(
        message.network,
        message.scheme,
        message.payload['text'] as String,
      );
      return digest == null ? null : nospHex(digest);
    }
    return nospHex(nospMessageDigest(
      message.network,
      message.scheme,
      message.payload['text'] as String,
    ));
  }

  List<WalletSigningAction> reviewTransactions(
    WalletSigningPacket packet, {
    WalletToolNetwork? expectedNetwork,
  }) {
    if (packet.network.isUtxo) {
      return _utxo.reviewTransactions(packet, expectedNetwork: expectedNetwork);
    }
    if (packet.network.isNerve) {
      return _nerve.reviewTransactions(packet,
          expectedNetwork: expectedNetwork);
    }
    if (!packet.isTransactionRequest && !packet.isTransactionResult) {
      throw const FormatException('Expected transaction packet');
    }
    if (expectedNetwork != null &&
        !packet.network.sameNetwork(expectedNetwork)) {
      throw const FormatException(
        'Transaction network does not match selected network',
      );
    }
    if (expectedNetwork != null &&
        packet.network.decimals != expectedNetwork.decimals) {
      throw const FormatException(
        'Network asset units do not match local configuration',
      );
    }
    nospValidateAccountAddress(packet.network, packet.sender);
    if (packet.scheme !=
        (packet.network.family == 'evm'
            ? 'evm-transaction'
            : 'tron-transaction')) {
      throw const FormatException('Wrong transaction scheme');
    }
    final count = packet.payload['transactionCount'];
    if (count != null &&
        (count is! int ||
            count < packet.transactions.length ||
            count > WalletSigningPacket.maximumTransactions)) {
      throw const FormatException('Invalid transaction batch count');
    }
    final actions = <WalletSigningAction>[];
    BigInt? previous;
    for (final t in packet.transactions) {
      final action = packet.network.family == 'evm'
          ? nospEvmReview(packet.network, t, sender: packet.sender)
          : packet.network.family == 'tron'
              ? nospTronReview(packet.network, packet.sender, t, _now())
              : throw const FormatException('Unsupported transaction network');
      if (action.nonce != null) {
        final nonce = BigInt.parse(action.nonce!);
        if (previous != null && nonce != previous + BigInt.one) {
          throw const FormatException('Batch nonces must be consecutive');
        }
        previous = nonce;
      }
      actions.add(action);
    }
    return List.unmodifiable(actions);
  }

  WalletSigningPacket signTransactions({
    required WalletSigningPacket request,
    required String privateKeyHex,
    required WalletToolNetwork expectedNetwork,
    bool allowUnverifiedCalls = false,
  }) {
    if (request.network.isUtxo || expectedNetwork.isUtxo) {
      return _utxo.signTransactions(
        request: request,
        privateKeyHex: privateKeyHex,
        expectedNetwork: expectedNetwork,
      );
    }
    if (request.network.isNerve || expectedNetwork.isNerve) {
      return _nerve.signTransactions(
        request: request,
        privateKeyHex: privateKeyHex,
        expectedNetwork: expectedNetwork,
      );
    }
    if (!request.isTransactionRequest) {
      throw const FormatException('Expected signing request');
    }
    final actions =
        reviewTransactions(request, expectedNetwork: expectedNetwork);
    if (!allowUnverifiedCalls && actions.any(walletActionNeedsBlindSigning)) {
      throw const FormatException(
        'Unverified contract call needs blind signing',
      );
    }
    final key = nospPrivateKey(privateKeyHex);
    try {
      nospAssertKey(expectedNetwork, request.sender, key);
      final signed = <Map<String, dynamic>>[];
      for (final t in request.transactions) {
        if (t.containsKey('rawSigned') || t.containsKey('signature')) {
          throw const FormatException('Request already contains signatures');
        }
        if (expectedNetwork.family == 'evm') {
          final pre = nospEvmPreimage(t);
          final signature = crypto.sign(crypto.keccak256(pre), key);
          final raw = nospEvmSigned(t, signature);
          signed.add({
            ...t,
            'rawSigned': nospHex(raw),
            'transactionHash': nospHex(crypto.keccak256(raw)),
          });
        } else {
          nospTronReview(
            expectedNetwork,
            request.sender,
            t,
            _now(),
            requireFresh: true,
          );
          final raw = nospBytes(t['rawDataHex'] as String);
          final digest = Uint8List.fromList(hashes.sha256.convert(raw).bytes);
          signed.add({
            ...t,
            'signature': [nospSignature(crypto.sign(digest, key), tron: true)],
            'transactionHash': nospHex(digest, prefix: false),
          });
        }
      }
      final result = WalletSigningPacket.create(
        kind: WalletSigningPacketKind.transactionResult,
        network: request.network,
        sender: request.sender,
        scheme: request.scheme,
        payload: {
          ...request.payload,
          'transactions': signed,
          'transactionCount':
              request.payload['transactionCount'] ?? signed.length,
        },
        requestId: request.requestId,
        createdAt: request.createdAt,
      );
      return verifyTransactions(result, expectedNetwork: expectedNetwork);
    } finally {
      key.fillRange(0, key.length, 0);
    }
  }

  WalletSigningPacket importUnsignedEvmTransaction({
    required WalletToolNetwork network,
    required String sender,
    required String rawUnsigned,
  }) {
    if (network.family != 'evm') {
      throw const FormatException(
        'Unsigned raw import requires an EVM network',
      );
    }
    nospValidateAccountAddress(network, sender);
    if (rawUnsigned.length > 128 * 1024 + 2) {
      throw const FormatException('Invalid unsigned transaction length');
    }
    final raw = nospBytes(rawUnsigned);
    if (raw.isEmpty || raw.length > 64 * 1024) {
      throw const FormatException('Invalid unsigned transaction length');
    }
    final type2 = raw.first == 2;
    if (!type2 && raw.first < 0xc0) {
      throw const FormatException('Unsupported transaction type');
    }
    final reader = _RlpReader(type2 ? Uint8List.sublistView(raw, 1) : raw);
    final fields = reader.read(0);
    if (fields is! List ||
        fields.length != 9 ||
        reader.offset != reader.bytes.length) {
      throw const FormatException('Expected an unsigned EVM preimage');
    }
    if (type2 && (fields[8] is! List || (fields[8] as List).isNotEmpty)) {
      throw const FormatException('Access lists are unsupported');
    }
    BigInt number(int i) {
      final v = fields[i];
      if (v is! Uint8List || v.length > 32 || (v.isNotEmpty && v.first == 0)) {
        throw const FormatException('Noncanonical transaction integer');
      }
      return nospUint(v);
    }

    String hex(int i) {
      final v = fields[i];
      if (v is! Uint8List) {
        throw const FormatException('Invalid transaction bytes');
      }
      return nospHex(v);
    }

    if (!type2 && (number(7) != BigInt.zero || number(8) != BigInt.zero)) {
      throw const FormatException(
        'Signed transaction cannot be imported as unsigned',
      );
    }
    final tx = <String, dynamic>{
      'transactionType': type2 ? 'type2' : 'legacy',
      'chainId': number(type2 ? 0 : 6).toString(),
      'nonce': number(type2 ? 1 : 0).toString(),
      'gasLimit': number(type2 ? 4 : 2).toString(),
      'to': hex(type2 ? 5 : 3),
      'value': number(type2 ? 6 : 4).toString(),
      'data': hex(type2 ? 7 : 5),
      if (type2) 'maxPriorityFeePerGas': number(2).toString(),
      if (type2) 'maxFeePerGas': number(3).toString(),
      if (!type2) 'gasPrice': number(1).toString(),
    };
    if (nospDecimal(tx['chainId']) != network.evmChainId ||
        !nospBytesEqual(raw, nospEvmPreimage(tx))) {
      throw const FormatException(
        'Wrong chain or noncanonical unsigned transaction',
      );
    }
    final packet = WalletSigningPacket.create(
      kind: WalletSigningPacketKind.transactionRequest,
      network: network,
      sender: sender,
      scheme: 'evm-transaction',
      payload: {
        'transactions': [tx],
        'transactionCount': 1,
      },
      createdAt: _now(),
    );
    _requireToolActions(packet, network);
    return packet;
  }

  void _requireToolActions(
    WalletSigningPacket packet,
    WalletToolNetwork network,
  ) {
    if (reviewTransactions(packet, expectedNetwork: network)
        .any((action) => action.type == 'contractCall')) {
      throw const FormatException('Unknown or unsupported transaction action');
    }
  }

  WalletSigningPacket importSignedTransaction({
    required WalletToolNetwork network,
    required String rawSigned,
  }) {
    if (network.family != 'evm') {
      throw const FormatException(
        'Raw import requires an EVM signed transaction',
      );
    }
    final raw = nospBytes(rawSigned);
    final decoded = nospDecodeEvm(nospBytes(rawSigned));
    final fields = decoded.$1;
    if (nospDecimal(fields['chainId']) != network.evmChainId) {
      throw const FormatException('Raw transaction network mismatch');
    }
    final sender = nospRecover(
      network,
      crypto.keccak256(nospEvmPreimage(fields)),
      nospSignature(decoded.$2),
    );
    final result = WalletSigningPacket.create(
      kind: WalletSigningPacketKind.transactionResult,
      network: network,
      sender: sender,
      scheme: 'evm-transaction',
      payload: {
        'transactionCount': 1,
        'transactions': [
          {
            ...fields,
            'rawSigned': nospHex(raw),
            'transactionHash': nospHex(crypto.keccak256(raw)),
          },
        ],
      },
      createdAt: _now(),
    );
    final verified = verifyTransactions(result, expectedNetwork: network);
    _requireToolActions(verified, network);
    return verified;
  }

  LegacyEvmTransactionReview inspectLegacySignedEvm({
    required WalletToolNetwork network,
    required String rawSigned,
  }) {
    if (network.family != 'evm') {
      throw const FormatException('Legacy recovery requires an EVM network');
    }
    final raw = nospBytes(rawSigned);
    final decoded = nospDecodeEvm(raw, allowCreation: true);
    final fields = decoded.$1;
    if (nospDecimal(fields['chainId']) != network.evmChainId) {
      throw const FormatException('Raw transaction network mismatch');
    }
    final gas = nospDecimal(fields['gasLimit']);
    final price = nospDecimal(
      fields[fields['transactionType'] == 'type2'
          ? 'maxFeePerGas'
          : 'gasPrice'],
    );
    if (gas <= BigInt.zero ||
        price <= BigInt.zero ||
        (fields['transactionType'] == 'type2' &&
            nospDecimal(fields['maxPriorityFeePerGas']) > price)) {
      throw const FormatException('Invalid saved transaction gas ceiling');
    }
    final data = nospBytes(fields['data'] as String);
    String? spender;
    BigInt? amount;
    if (fields['to'] != '0x' &&
        data.length == 68 &&
        nospHex(data.sublist(0, 4), prefix: false) == '095ea7b3' &&
        data.sublist(4, 16).every((b) => b == 0)) {
      spender = nospHex(data.sublist(16, 36));
      amount = nospUint(data.sublist(36, 68));
    }
    return LegacyEvmTransactionReview._(
      network: network,
      sender: nospRecover(
        network,
        crypto.keccak256(nospEvmPreimage(fields, allowCreation: true)),
        nospSignature(decoded.$2),
      ),
      nonce: nospDecimal(fields['nonce']),
      transactionHash: nospHex(crypto.keccak256(raw)),
      to: fields['to'] as String,
      value: nospDecimal(fields['value']),
      gasLimit: gas,
      maximumFee: gas * price,
      calldata: nospHex(data),
      rawSigned: nospHex(raw),
      approveSpender: spender,
      approveAmount: amount,
    );
  }

  WalletSigningPacket verifyTransactions(
    WalletSigningPacket result, {
    required WalletToolNetwork expectedNetwork,
  }) {
    if (result.network.isUtxo || expectedNetwork.isUtxo) {
      return _utxo.verifyTransactions(result, expectedNetwork: expectedNetwork);
    }
    if (result.network.isNerve || expectedNetwork.isNerve) {
      return _nerve.verifyTransactions(
        result,
        expectedNetwork: expectedNetwork,
      );
    }
    if (!result.isTransactionResult) {
      throw const FormatException('Expected fully signed transaction result');
    }
    reviewTransactions(result, expectedNetwork: expectedNetwork);
    if (result.payload['transactionCount'] != result.transactions.length) {
      throw const FormatException('Signed batch is incomplete');
    }
    final uniqueHashes = <String>{};
    for (final t in result.transactions) {
      if (t['transactionHash'] is! String ||
          !uniqueHashes.add(t['transactionHash'] as String)) {
        throw const FormatException(
          'Missing or duplicate transaction signature',
        );
      }
      if (expectedNetwork.family == 'evm') {
        final raw = nospBytes(t['rawSigned'] as String);
        final decoded = nospDecodeEvm(raw);
        if (canonicalSigningJson(decoded.$1) !=
            canonicalSigningJson(nospEvmUnsigned(t))) {
          throw const FormatException(
            'Signed EVM bytes differ from reviewed transaction',
          );
        }
        final recovered = nospRecover(
          expectedNetwork,
          crypto.keccak256(nospEvmPreimage(t)),
          nospSignature(decoded.$2),
        );
        if (!nospSameAddress(expectedNetwork, result.sender, recovered)) {
          throw const FormatException(
            'Signed transaction sender does not match',
          );
        }
        if (t['transactionHash'] != nospHex(crypto.keccak256(raw))) {
          throw const FormatException('Transaction hash mismatch');
        }
      } else {
        final signatures = t['signature'];
        if (signatures is! List ||
            signatures.length != 1 ||
            signatures.first is! String) {
          throw const FormatException('Incomplete TRON signatures');
        }
        final digest = Uint8List.fromList(
          hashes.sha256.convert(nospBytes(t['rawDataHex'] as String)).bytes,
        );
        if (!nospSameAddress(
          expectedNetwork,
          result.sender,
          nospRecover(expectedNetwork, digest, signatures.first as String),
        )) {
          throw const FormatException('TRON signer does not match owner');
        }
        if (t['transactionHash'] != nospHex(digest, prefix: false)) {
          throw const FormatException('TRON transaction hash mismatch');
        }
      }
    }
    return result;
  }
}

final BigInt _secpOrder = BigInt.parse(
  'fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141',
  radix: 16,
);

String walletSigningTransactionHash(Map<String, dynamic> transaction) =>
    transaction['transactionHash'] as String? ??
    (throw const FormatException('Missing verified transaction hash'));

const String walletTronV1MessageScheme = 'tron-v1-hex';

const Set<String> _tronMessageSchemes = {
  walletTronV1MessageScheme,
  'tron-v2',
  'tron-v2-hex',
};

const WalletToolNetwork _tronMessageNetwork = WalletToolNetwork(
  chain: 'TRON',
  name: 'TRON',
  family: 'tron',
  networkId: 'tron:${WalletToolNetwork.tronMainnetGenesis}',
  nativeSymbol: 'TRX',
  decimals: 6,
);

String walletTronMessageDigest(String scheme, String text) {
  if (!_tronMessageSchemes.contains(scheme)) {
    throw const FormatException('Not a TRON message scheme');
  }
  return nospHex(nospMessageDigest(_tronMessageNetwork, scheme, text));
}

String walletTronMessageSignature({
  required String address,
  required String scheme,
  required String text,
  required String privateKeyHex,
}) {
  if (!_tronMessageSchemes.contains(scheme)) {
    throw const FormatException('Not a TRON message scheme');
  }
  const network = _tronMessageNetwork;
  final digest = nospMessageDigest(network, scheme, text);
  final key = nospPrivateKey(privateKeyHex);
  try {
    nospAssertKey(network, address, key);
    final signature = nospSignature(crypto.sign(digest, key));
    if (!nospSameAddress(
      network,
      address,
      nospRecover(network, digest, signature),
    )) {
      throw StateError('Signature verification failed');
    }
    return signature;
  } finally {
    key.fillRange(0, key.length, 0);
  }
}

Map<String, dynamic> walletTronDappSignedTransaction(
  Map<String, dynamic> dappTransaction,
  WalletSigningPacket result,
) {
  if (result.network.family != 'tron' ||
      !result.isTransactionResult ||
      result.transactions.length != 1) {
    throw const FormatException('Not one signed TRON transaction');
  }
  final signed = result.transactions.single;
  final dappRaw = dappTransaction['raw_data'];
  final signedRaw = signed['rawData'];
  if (dappRaw is! Map || signedRaw is! Map) {
    throw const FormatException('Invalid TRON transaction');
  }
  final expiration = nospDecimal(signedRaw['expiration']);
  final raw = Map<String, dynamic>.from(nospTronWire(dappRaw) as Map)
    ..['expiration'] = expiration.toString();
  final hex = nospHex(nospTronRaw(raw), prefix: false);
  final hash = walletSigningTransactionHash(signed);
  final signatures = signed['signature'];
  if (hex != '${signed['rawDataHex']}'.toLowerCase() ||
      nospHex(hashes.sha256.convert(nospBytes(hex)).bytes, prefix: false) !=
          hash.toLowerCase() ||
      signatures is! List ||
      signatures.isEmpty) {
    throw const FormatException('Signed TRON transaction differs');
  }
  final copy =
      Map<String, dynamic>.from(jsonDecode(jsonEncode(dappTransaction)) as Map);
  final copyRaw = Map<String, dynamic>.from(copy['raw_data'] as Map);
  final original = dappRaw['expiration'];
  copyRaw['expiration'] =
      original is String ? expiration.toString() : expiration.toInt();
  return copy
    ..['raw_data'] = copyRaw
    ..['raw_data_hex'] = hex
    ..['txID'] = hash.toLowerCase()
    ..['signature'] = [...signatures];
}

Map<String, String> reviewTronDappTransfer(Map<String, dynamic> tx) {
  final rawValue = tx['raw_data'];
  final rawHex = tx['raw_data_hex'];
  final txId = tx['txID'];
  if (rawValue is! Map || rawHex is! String || txId is! String) {
    throw const FormatException('Missing TRON transaction bytes');
  }
  final raw = Map<String, dynamic>.from(rawValue);
  final bytes = nospTronRaw(raw);
  if (!nospBytesEqual(bytes, nospBytes(rawHex)) ||
      hashes.sha256.convert(bytes).toString() != txId.toLowerCase()) {
    throw const FormatException('TRON transaction bytes or ID mismatch');
  }
  final contracts = raw['contract'] as List;
  final contract = contracts.single as Map;
  if (contract['type'] != 'TransferContract') {
    throw const FormatException('Unsupported TRON transaction review');
  }
  final value = (contract['parameter'] as Map)['value'] as Map;
  final amount = nospDecimal(value['amount']);
  if (amount <= BigInt.zero) throw const FormatException('Invalid TRON amount');
  final expiration = nospDecimal(raw['expiration']);
  final timestamp = nospDecimal(raw['timestamp']);
  final now = BigInt.from(DateTime.now().millisecondsSinceEpoch);
  if (expiration <= now ||
      expiration <= timestamp ||
      expiration - timestamp > BigInt.from(86400000) ||
      timestamp > now + BigInt.from(300000)) {
    throw const FormatException(
      'TRON transaction expired or invalid timestamp',
    );
  }
  return <String, String>{
    'from': nospTronAddress(value['owner_address']),
    'to': nospTronAddress(value['to_address']),
    'amount': amount.toString(),
    'memo': raw['data']?.toString() ?? '',
    'expiration': expiration.toString(),
    'txID': txId.toLowerCase(),
  };
}

/// Whether signing [action] requires explicit user blind-signing consent.
bool walletActionNeedsBlindSigning(WalletSigningAction action) =>
    action.type == 'contractCall' &&
    action.details['verification'] != WalletCallVerification.verified.name;

// ── Shared pure-Dart protocol helpers (used by both offline and online engines)

const String _erc721SafeTransfer = '42842e0e';
const String _erc1155SafeTransfer = 'f242432a';
const String _safeExecTransaction = '6a761202';
const String _zeroEvmAddress = '0x0000000000000000000000000000000000000000';

Uint8List nospMessageDigest(WalletToolNetwork n, String scheme, String text) {
  final data = scheme.endsWith('-hex')
      ? nospBytes(text)
      : Uint8List.fromList(utf8.encode(text));
  if (!scheme.endsWith('-hex') && utf8.decode(data) != text) {
    throw const FormatException('Message contains invalid Unicode');
  }
  if (data.length > (scheme == 'eip712' ? 128 * 1024 : 64 * 1024)) {
    throw const FormatException('Message exceeds limit');
  }
  if (n.family == 'evm' && (scheme == 'eip191' || scheme == 'eip191-hex')) {
    return crypto.keccak256(Uint8List.fromList([
      ...utf8.encode('\x19Ethereum Signed Message:\n${data.length}'),
      ...data,
    ]));
  }
  if (n.family == 'tron' && (scheme == 'tron-v2' || scheme == 'tron-v2-hex')) {
    return crypto.keccak256(Uint8List.fromList([
      ...utf8.encode('\x19TRON Signed Message:\n${data.length}'),
      ...data,
    ]));
  }
  if (n.family == 'tron' && scheme == walletTronV1MessageScheme) {
    if (data.isEmpty) throw const FormatException('Empty message');
    return crypto.keccak256(
      Uint8List.fromList([...utf8.encode('\x19TRON Signed Message:\n32'), ...data]),
    );
  }
  if (n.family == 'evm' && scheme == 'eip712') {
    final typed = SafeMessageSigner.normalizeTypedData(jsonDecode(text));
    final chain = (typed['domain'] as Map)['chainId'];
    final typedChain =
        chain is String && RegExp(r'^0x[0-9a-fA-F]+$').hasMatch(chain)
            ? BigInt.parse(chain.substring(2), radix: 16)
            : chain == null
                ? null
                : nospDecimal(chain);
    if (chain != null && typedChain != n.evmChainId) {
      throw const FormatException(
        'Typed data network does not match current network',
      );
    }
    return SafeMessageSigner.hashTypedData(typed);
  }
  throw const FormatException(
    'This message scheme is not supported on the selected network',
  );
}

Map<String, dynamic> nospEvmAction(Map<String, dynamic> a, {String? sender}) {
  final type = a['type'];
  if (type == 'contractCall') {
    if (sender == null) {
      throw const FormatException('Unsupported transaction action');
    }
    final to = nospEvmAddress(a['to']);
    final value = nospDecimal(a['value'] ?? '0');
    if (value < BigInt.zero) throw const FormatException('Invalid value');
    final data = nospHex(nospBytes('${a['data'] ?? '0x'}'));
    if (data == '0x' && value == BigInt.zero) {
      throw const FormatException('Empty transaction');
    }
    return {'to': to, 'value': value.toString(), 'data': data};
  }
  String to, data = '0x';
  var value = BigInt.zero;
  if (type == 'nativeTransfer') {
    to = nospEvmAddress(a['to']);
    value = nospDecimal(a['amount']);
    if (value <= BigInt.zero) {
      throw const FormatException('Amount must be positive');
    }
  } else {
    to = nospEvmAddress(a['contract']);
    switch (type) {
      case 'erc20Transfer':
        final amount = nospDecimal(a['amount']);
        if (amount <= BigInt.zero) {
          throw const FormatException('Amount must be positive');
        }
        data = '0xa9059cbb${_wordAddress(a['to'])}${_word(amount)}';
      case 'erc20Revoke':
        data = '0x095ea7b3${_wordAddress(a['spender'])}${_word(BigInt.zero)}';
      case 'nftRevoke':
        data =
            '0x095ea7b3${_wordAddress(_zeroEvmAddress)}${_word(nospDecimal(a['tokenId']))}';
      case 'nftOperatorRevoke':
        data = '0xa22cb465${_wordAddress(a['spender'])}${_word(BigInt.zero)}';
      case 'erc721Transfer':
        data = '0x$_erc721SafeTransfer${_nftTransferHead(a, sender)}';
      case 'erc1155Transfer':
        final amount = nospDecimal(a['amount']);
        if (amount <= BigInt.zero) {
          throw const FormatException('Amount must be positive');
        }
        data = '0x$_erc1155SafeTransfer${_nftTransferHead(a, sender)}'
            '${_word(amount)}${_word(BigInt.from(160))}${_word(BigInt.zero)}';
      case 'safeExecute':
        final call = nospHex(nospBytes('${a['data']}'));
        if (sender == null || !call.startsWith('0x$_safeExecTransaction')) {
          throw const FormatException('Unsupported transaction action');
        }
        data = call;
      default:
        throw const FormatException('Unsupported transaction action');
    }
  }
  return {'to': to, 'value': value.toString(), 'data': data};
}

String _nftTransferHead(Map<String, dynamic> a, String? sender) {
  if (sender == null) {
    throw const FormatException('Unsupported transaction action');
  }
  final to = nospEvmAddress(a['to']);
  if (to == _zeroEvmAddress) throw const FormatException('Invalid recipient');
  return '${_wordAddress(sender)}${_wordAddress(to)}'
      '${_word(nospDecimal(a['tokenId']))}';
}

WalletSigningAction nospEvmReview(
  WalletToolNetwork n,
  Map<String, dynamic> t, {
  required String sender,
}) {
  final unsigned = nospEvmUnsigned(t);
  if (nospDecimal(unsigned['chainId']) != n.evmChainId) {
    throw const FormatException('Transaction chain ID mismatch');
  }
  final gas = nospDecimal(unsigned['gasLimit']);
  final price = nospDecimal(
    unsigned[t['transactionType'] == 'type2' ? 'maxFeePerGas' : 'gasPrice'],
  );
  if (gas <= BigInt.zero || price <= BigInt.zero) {
    throw const FormatException('Missing explicit gas limit or price');
  }
  if (t['transactionType'] == 'type2' &&
      nospDecimal(t['maxPriorityFeePerGas']) > price) {
    throw const FormatException('Priority fee exceeds maximum');
  }
  return _decodeCall(
    unsigned['to'] as String,
    unsigned['data'] as String,
    nospDecimal(unsigned['value']),
    gas * price,
    nonce: unsigned['nonce'] as String,
    sender: sender,
    chainId: n.evmChainId.toInt(),
  );
}

Map<String, dynamic> nospEvmUnsigned(
  Map<String, dynamic> t, {
  bool allowCreation = false,
}) {
  final type = t['transactionType'];
  if (type != 'legacy' && type != 'type2') {
    throw const FormatException('Unsupported EVM transaction type');
  }
  final fields = <String, dynamic>{
    'transactionType': type,
    'chainId': nospDecimal(t['chainId']).toString(),
    'nonce': nospDecimal(t['nonce']).toString(),
    'gasLimit': nospDecimal(t['gasLimit']).toString(),
    'to': allowCreation && t['to'] == '0x' ? '0x' : nospEvmAddress(t['to']),
    'value': nospDecimal(t['value']).toString(),
    'data': nospHex(nospBytes(t['data'] as String)),
  };
  if (type == 'legacy') {
    fields['gasPrice'] = nospDecimal(t['gasPrice']).toString();
  } else {
    fields['maxFeePerGas'] = nospDecimal(t['maxFeePerGas']).toString();
    fields['maxPriorityFeePerGas'] =
        nospDecimal(t['maxPriorityFeePerGas']).toString();
  }
  for (final name in const [
    'chainId',
    'nonce',
    'gasLimit',
    'value',
    'gasPrice',
    'maxPriorityFeePerGas',
    'maxFeePerGas',
  ]) {
    if (fields[name] != null && nospDecimal(fields[name]) >= BigInt.one << 256) {
      throw const FormatException('EVM integer exceeds uint256');
    }
  }
  if (nospDecimal(fields['nonce']) > ((BigInt.one << 64) - BigInt.one) ||
      nospDecimal(fields['gasLimit']) > ((BigInt.one << 64) - BigInt.one)) {
    throw const FormatException('EVM nonce or gas limit exceeds uint64');
  }
  if ((fields['data'] as String).length > 64 * 1024) {
    throw const FormatException('Calldata exceeds limit');
  }
  return fields;
}

WalletSigningAction _decodeCall(
  String to,
  String data,
  BigInt value,
  BigInt fee, {
  String? nonce,
  String? sender,
  int? chainId,
  bool tron = false,
}) {
  final bytes = nospBytes(data);
  if (bytes.isEmpty) {
    return WalletSigningAction(
      type: 'nativeTransfer',
      to: to,
      amount: value.toString(),
      maximumFee: fee.toString(),
      nonce: nonce,
    );
  }
  if (bytes.length >= 4) {
    final selector = nospHex(bytes.sublist(0, 4), prefix: false);
    if (selector == _erc721SafeTransfer || selector == _erc1155SafeTransfer) {
      if (tron || sender == null) {
        throw const FormatException('Unknown or unsupported transaction action');
      }
      if (value != BigInt.zero) {
        throw const FormatException('Contract call also transfers native value');
      }
      return _decodeNftTransfer(selector, bytes, to, fee, nonce, sender);
    }
    if (selector == _safeExecTransaction) {
      if (tron || chainId == null) {
        throw const FormatException('Unknown or unsupported transaction action');
      }
      if (value != BigInt.zero) {
        throw const FormatException('Contract call also transfers native value');
      }
      return _decodeSafeExecution(bytes, to, fee, nonce, chainId);
    }
  }
  final known = value == BigInt.zero && bytes.length == 68
      ? _decodeTokenCall(bytes, to, fee, nonce, tron: tron)
      : null;
  if (known != null) return known;
  if (sender != null && (tron || chainId != null)) {
    final call = WalletContractCall.decode(
      value: value,
      data: bytes,
      signer: tron ? nospTronEvm(sender) : sender,
    );
    final details = call.toDetails();
    String shown(Object? address) => tron &&
            address is String &&
            RegExp(r'^0x[0-9a-f]{40}$').hasMatch(address)
        ? nospTronFromPayload(Uint8List.fromList([0x41, ...nospBytes(address)]))
        : '$address';
    if (tron) {
      if (details['spender'] != null) {
        details['spender'] = shown(details['spender']);
      }
      if (details['arguments'] is List) {
        details['arguments'] = [
          for (final item in (details['arguments'] as List).cast<Map>())
            {
              ...item,
              if (item['type'] == 'address') 'value': shown(item['value']),
            },
        ];
      }
    }
    return WalletSigningAction(
      type: 'contractCall',
      to: to,
      contract: to,
      spender: call.spender == null ? null : shown(call.spender),
      amount: value.toString(),
      maximumFee: fee.toString(),
      nonce: nonce,
      details: details,
    );
  }
  if (value != BigInt.zero) {
    throw const FormatException('Contract call also transfers native value');
  }
  if (bytes.length != 68) {
    throw const FormatException('Unknown transaction calldata');
  }
  final selector = nospHex(bytes.sublist(0, 4), prefix: false);
  if (selector == '095ea7b3') {
    throw const FormatException('Increasing authorization is not supported');
  }
  throw const FormatException('Unknown or unsupported transaction action');
}

WalletSigningAction? _decodeTokenCall(
  Uint8List bytes,
  String to,
  BigInt fee,
  String? nonce, {
  bool tron = false,
}) {
  final selector = nospHex(bytes.sublist(0, 4), prefix: false);
  final arg1 = bytes.sublist(4, 36);
  final arg2 = bytes.sublist(36, 68);
  if (arg1.take(12).any((b) => b != 0)) {
    throw const FormatException('Malformed ABI address');
  }
  final evm = nospHex(arg1.sublist(12));
  final address = tron
      ? nospTronFromPayload(Uint8List.fromList([0x41, ...arg1.sublist(12)]))
      : evm;
  final amount = nospUint(arg2);
  if (selector == 'a9059cbb') {
    return WalletSigningAction(
      type: 'erc20Transfer',
      to: address,
      contract: to,
      amount: amount.toString(),
      maximumFee: fee.toString(),
      nonce: nonce,
    );
  }
  if (selector == '095ea7b3') {
    final zeroAddress = evm == _zeroEvmAddress;
    if (!zeroAddress && amount != BigInt.zero) return null;
    return WalletSigningAction(
      type: 'approvalCall',
      to: to,
      contract: to,
      spender: address,
      amount: '0',
      tokenId: zeroAddress ? amount.toString() : null,
      maximumFee: fee.toString(),
      nonce: nonce,
      details: {
        'standard': 'ambiguous',
        'function': 'approve(address,uint256)',
        'argument': amount.toString(),
        'warning': 'approve_standard_unverified',
      },
    );
  }
  if (selector == 'a22cb465' && amount == BigInt.zero) {
    return WalletSigningAction(
      type: 'nftOperatorRevoke',
      to: to,
      contract: to,
      spender: address,
      amount: '0',
      maximumFee: fee.toString(),
      nonce: nonce,
    );
  }
  return null;
}

WalletSigningAction _decodeSafeExecution(
  Uint8List bytes,
  String safe,
  BigInt fee,
  String? nonce,
  int chainId,
) {
  List<int> word(int offset) {
    if (bytes.length < 4 + offset + 32) {
      throw const FormatException('Unknown transaction calldata');
    }
    return bytes.sublist(4 + offset, 36 + offset);
  }

  String address(int index) {
    final value = word(32 * index);
    if (value.take(12).any((b) => b != 0)) {
      throw const FormatException('Malformed ABI address');
    }
    return nospHex(value.sublist(12));
  }

  BigInt number(int index) => nospUint(word(32 * index));

  (Uint8List, int) dynamicBytes(int index, int offset) {
    if (number(index) != BigInt.from(offset)) {
      throw const FormatException('Unknown transaction calldata');
    }
    final length = nospUint(word(offset));
    if (length > BigInt.from(bytes.length)) {
      throw const FormatException('Unknown transaction calldata');
    }
    final size = length.toInt(), padded = (size + 31) ~/ 32 * 32;
    final start = 4 + offset + 32;
    if (bytes.length < start + padded ||
        bytes.sublist(start + size, start + padded).any((b) => b != 0)) {
      throw const FormatException('Unknown transaction calldata');
    }
    return (
      Uint8List.fromList(bytes.sublist(start, start + size)),
      offset + 32 + padded,
    );
  }

  final (data, dataEnd) = dynamicBytes(2, 32 * 10);
  final (signatures, end) = dynamicBytes(9, dataEnd);
  final operation = number(3);
  if (4 + end != bytes.length || operation > BigInt.one) {
    throw const FormatException('Unknown transaction calldata');
  }
  final safeTx = WalletSafeTx.fromCall(
    safe: safe,
    chainId: chainId,
    to: address(0),
    value: number(1),
    data: data,
    operation: operation.toInt(),
    safeTxGas: number(4),
    baseGas: number(5),
    gasPrice: number(6),
    gasToken: address(7),
    refundReceiver: address(8),
  );
  if (signatures.isEmpty || signatures.length % 65 != 0) {
    throw const FormatException('Unsupported Safe signatures');
  }
  return WalletSigningAction(
    type: 'safeExecute',
    to: safe,
    contract: safe,
    amount: '0',
    maximumFee: fee.toString(),
    nonce: nonce,
    details: {
      'safeTx': safeTx,
      'signatures': '${signatures.length ~/ 65}',
      'function': 'execTransaction(address,uint256,bytes,uint8,uint256,'
          'uint256,uint256,address,address,bytes)',
    },
  );
}

WalletSigningAction _decodeNftTransfer(
  String selector,
  Uint8List bytes,
  String contract,
  BigInt fee,
  String? nonce,
  String sender,
) {
  final erc721 = selector == _erc721SafeTransfer;
  if (bytes.length != (erc721 ? 100 : 196)) {
    throw const FormatException('Unknown transaction calldata');
  }
  List<int> word(int i) => bytes.sublist(4 + 32 * i, 36 + 32 * i);
  String address(int i) {
    final value = word(i);
    if (value.take(12).any((b) => b != 0)) {
      throw const FormatException('Malformed ABI address');
    }
    return nospHex(value.sublist(12));
  }

  final recipient = address(1);
  if (address(0) != nospEvmAddress(sender)) {
    throw const FormatException('NFT is not sent from the signing account');
  }
  if (recipient == _zeroEvmAddress) {
    throw const FormatException('Invalid recipient');
  }
  var amount = BigInt.one;
  if (!erc721) {
    amount = nospUint(word(3));
    if (amount <= BigInt.zero) {
      throw const FormatException('Amount must be positive');
    }
    if (nospUint(word(4)) != BigInt.from(160) ||
        nospUint(word(5)) != BigInt.zero) {
      throw const FormatException('NFT transfer data is not supported');
    }
  }
  return WalletSigningAction(
    type: erc721 ? 'erc721Transfer' : 'erc1155Transfer',
    to: recipient,
    contract: contract,
    amount: amount.toString(),
    tokenId: nospUint(word(2)).toString(),
    maximumFee: fee.toString(),
    nonce: nonce,
    details: {
      'standard': erc721 ? 'ERC-721' : 'ERC-1155',
      'function': erc721
          ? 'safeTransferFrom(address,address,uint256)'
          : 'safeTransferFrom(address,address,uint256,uint256,bytes)',
    },
  );
}

List<Object> _evmFields(
  Map<String, dynamic> t, {
  bool allowCreation = false,
}) {
  final u = nospEvmUnsigned(t, allowCreation: allowCreation);
  return u['transactionType'] == 'legacy'
      ? [
          _integer(u['nonce']),
          _integer(u['gasPrice']),
          _integer(u['gasLimit']),
          nospBytes(u['to'] as String),
          _integer(u['value']),
          nospBytes(u['data'] as String),
        ]
      : [
          _integer(u['chainId']),
          _integer(u['nonce']),
          _integer(u['maxPriorityFeePerGas']),
          _integer(u['maxFeePerGas']),
          _integer(u['gasLimit']),
          nospBytes(u['to'] as String),
          _integer(u['value']),
          nospBytes(u['data'] as String),
          <Object>[],
        ];
}

Uint8List nospEvmPreimage(
  Map<String, dynamic> t, {
  bool allowCreation = false,
}) {
  final f = _evmFields(t, allowCreation: allowCreation);
  if (t['transactionType'] == 'legacy') {
    return _rlp([...f, _integer(t['chainId']), Uint8List(0), Uint8List(0)]);
  }
  return Uint8List.fromList([2, ..._rlp(f)]);
}

Uint8List nospEvmSigned(Map<String, dynamic> t, crypto.MsgSignature s) {
  final f = _evmFields(t);
  if (t['transactionType'] == 'legacy') {
    return _rlp([
      ...f,
      _integer(
        (nospDecimal(t['chainId']) * BigInt.from(2) + BigInt.from(35 + s.v - 27))
            .toString(),
      ),
      _integer(s.r.toString()),
      _integer(s.s.toString()),
    ]);
  }
  return Uint8List.fromList([
    2,
    ..._rlp([
      ...f,
      _integer((s.v - 27).toString()),
      _integer(s.r.toString()),
      _integer(s.s.toString()),
    ]),
  ]);
}

(Map<String, dynamic>, crypto.MsgSignature) nospDecodeEvm(
  Uint8List raw, {
  bool allowCreation = false,
}) {
  if (raw.isEmpty || raw.length > 64 * 1024) {
    throw const FormatException('Invalid signed transaction length');
  }
  final type2 = raw.first == 2;
  if (raw.first < 0xc0 && !type2) {
    throw const FormatException('Unsupported transaction type');
  }
  final reader = _RlpReader(type2 ? Uint8List.sublistView(raw, 1) : raw);
  final decoded = reader.read(0);
  if (decoded is! List ||
      reader.offset != reader.bytes.length ||
      decoded.length != (type2 ? 12 : 9)) {
    throw const FormatException('Invalid signed EVM transaction');
  }
  if (type2 && (decoded[8] is! List || (decoded[8] as List).isNotEmpty)) {
    throw const FormatException('Access lists are unsupported');
  }
  BigInt number(int i) {
    final v = decoded[i];
    if (v is! Uint8List || v.length > 32 || (v.isNotEmpty && v.first == 0)) {
      throw const FormatException('Noncanonical transaction integer');
    }
    return nospUint(v);
  }

  String hex(int i) {
    final v = decoded[i];
    if (v is! Uint8List) {
      throw const FormatException('Invalid transaction byte field');
    }
    return nospHex(v);
  }

  final BigInt chain;
  final int parity;
  final BigInt r, s;
  if (type2) {
    chain = number(0);
    parity = number(9).toInt();
    r = number(10);
    s = number(11);
  } else {
    final v = number(6);
    if (v < BigInt.from(35)) {
      throw const FormatException(
        'Unprotected legacy transactions are not allowed',
      );
    }
    chain = (v - BigInt.from(35)) ~/ BigInt.from(2);
    parity = ((v - BigInt.from(35)) % BigInt.from(2)).toInt();
    r = number(7);
    s = number(8);
  }
  if (parity < 0 ||
      parity > 1 ||
      r <= BigInt.zero ||
      r >= _secpOrder ||
      s <= BigInt.zero ||
      s > _secpOrder >> 1) {
    throw const FormatException(
      'Invalid or noncanonical transaction signature',
    );
  }
  final fields = <String, dynamic>{
    'transactionType': type2 ? 'type2' : 'legacy',
    'chainId': chain.toString(),
    'nonce': number(type2 ? 1 : 0).toString(),
    'gasLimit': number(type2 ? 4 : 2).toString(),
    'to': hex(type2 ? 5 : 3),
    'value': number(type2 ? 6 : 4).toString(),
    'data': hex(type2 ? 7 : 5),
    if (type2) 'maxPriorityFeePerGas': number(2).toString(),
    if (type2) 'maxFeePerGas': number(3).toString(),
    if (!type2) 'gasPrice': number(1).toString(),
  };
  if (!nospBytesEqual(
    raw,
    type2 ? Uint8List.fromList([2, ..._rlp(decoded)]) : _rlp(decoded),
  )) {
    throw const FormatException('Noncanonical RLP');
  }
  return (
    nospEvmUnsigned(fields, allowCreation: allowCreation),
    crypto.MsgSignature(r, s, 27 + parity),
  );
}

WalletSigningAction nospTronReview(
  WalletToolNetwork n,
  String sender,
  Map<String, dynamic> tx,
  DateTime now, {
  bool requireFresh = false,
}) {
  final raw = tx['rawData'];
  if (raw is! Map<String, dynamic> || tx['rawDataHex'] is! String) {
    throw const FormatException('Missing TRON transaction bytes');
  }
  final encoded = nospTronRaw(raw);
  if (!nospBytesEqual(encoded, nospBytes(tx['rawDataHex'] as String))) {
    throw const FormatException('TRON bytes and displayed fields differ');
  }
  final expiration = nospDecimal(raw['expiration']);
  final timestamp = nospDecimal(raw['timestamp']);
  if ((requireFresh && expiration <= BigInt.from(now.millisecondsSinceEpoch)) ||
      expiration <= timestamp ||
      expiration - timestamp > BigInt.from(24 * 60 * 60 * 1000) ||
      timestamp > BigInt.from(now.millisecondsSinceEpoch + 5 * 60 * 1000)) {
    throw const FormatException(
      'TRON transaction expired or invalid timestamp',
    );
  }
  final contract = (raw['contract'] as List).single as Map;
  final value = (contract['parameter'] as Map)['value'] as Map;
  final owner = nospTronAddress(value['owner_address']);
  if (!nospSameAddress(n, sender, owner)) {
    throw const FormatException('TRON owner differs from signing address');
  }
  final fee = nospDecimal(raw['fee_limit'] ?? '0');
  final bandwidth = nospDecimal(tx['bandwidthPrice']);
  if (bandwidth <= BigInt.zero) {
    throw const FormatException('TRON bandwidth fee is missing');
  }
  if (fee > BigInt.from(15000000000)) {
    throw const FormatException('TRON fee limit exceeds maximum');
  }
  final activation = nospDecimal(tx['accountActivationFee']);
  final max = fee + BigInt.from(encoded.length + 70) * bandwidth + activation;
  if (contract['type'] == 'TransferContract') {
    final amount = nospDecimal(value['amount']);
    if (amount <= BigInt.zero) {
      throw const FormatException('Invalid TRON amount');
    }
    return WalletSigningAction(
      type: 'nativeTransfer',
      to: nospTronAddress(value['to_address']),
      amount: amount.toString(),
      maximumFee: max.toString(),
      details: {
        'expiration': expiration.toString(),
        'feeLimit': fee.toString(),
        'bandwidthPrice': bandwidth.toString(),
      },
    );
  }
  if (fee <= BigInt.zero) {
    throw const FormatException('TRON contract fee limit is missing');
  }
  if (nospDecimal(value['call_token_value'] ?? 0) != BigInt.zero ||
      nospDecimal(value['token_id'] ?? 0) != BigInt.zero) {
    throw const FormatException(
      'TRON contract call transfers unsupported extra value',
    );
  }
  return _decodeCall(
    nospTronAddress(value['contract_address']),
    '0x${value['data']}',
    nospDecimal(value['call_value'] ?? 0),
    max,
    tron: true,
    sender: sender,
  );
}

Uint8List nospTronRaw(Map<String, dynamic> raw) {
  _keys(raw, {
    'ref_block_bytes',
    'ref_block_hash',
    'expiration',
    'contract',
    'timestamp',
    'fee_limit',
    'data',
    'ref_block_num',
  });
  final ref = nospBytes(raw['ref_block_bytes'] as String);
  final hash = nospBytes(raw['ref_block_hash'] as String);
  if (ref.length != 2 || hash.length != 8) {
    throw const FormatException('Invalid TRON reference block');
  }
  final contracts = raw['contract'];
  if (contracts is! List || contracts.length != 1 || contracts.first is! Map) {
    throw const FormatException('TRON requires one supported contract');
  }
  final b = BytesBuilder();
  b.add(_pbBytes(1, ref));
  if (raw['ref_block_num'] != null) {
    b.add(_pbInt(3, nospDecimal(raw['ref_block_num'])));
  }
  b.add(_pbBytes(4, hash));
  b.add(_pbInt(8, nospDecimal(raw['expiration'])));
  if (raw['data'] != null) {
    final data = nospBytes(raw['data'] as String);
    if (data.length > 256) {
      throw const FormatException('TRON memo exceeds limit');
    }
    b.add(_pbBytes(10, data));
  }
  b.add(_pbBytes(
    11,
    _tronContract(Map<String, dynamic>.from(contracts.first as Map)),
  ));
  b.add(_pbInt(14, nospDecimal(raw['timestamp'])));
  if (raw['fee_limit'] != null && nospDecimal(raw['fee_limit']) != BigInt.zero) {
    b.add(_pbInt(18, nospDecimal(raw['fee_limit'])));
  }
  return b.toBytes();
}

Uint8List _tronContract(Map<String, dynamic> c) {
  _keys(c, {'type', 'parameter', 'Permission_id', 'permission_id'});
  final permission = nospDecimal(c['Permission_id'] ?? c['permission_id'] ?? 0);
  if (permission != BigInt.zero) {
    throw const FormatException(
      'TRON active permissions require additional signer support',
    );
  }
  final type = c['type'], p = c['parameter'];
  if (p is! Map || p['value'] is! Map) {
    throw const FormatException('Invalid TRON parameter');
  }
  _keys(p, {'type_url', 'value'});
  final v = Map<String, dynamic>.from(p['value'] as Map);
  final body = BytesBuilder();
  final int typeId;
  if (type == 'TransferContract') {
    typeId = 1;
    _keys(v, {'owner_address', 'to_address', 'amount'});
    body.add(_pbBytes(1, nospTronPayload(v['owner_address'])));
    body.add(_pbBytes(2, nospTronPayload(v['to_address'])));
    body.add(_pbInt(3, nospDecimal(v['amount'])));
  } else if (type == 'TriggerSmartContract') {
    typeId = 31;
    _keys(v, {
      'owner_address',
      'contract_address',
      'call_value',
      'data',
      'call_token_value',
      'token_id',
    });
    body.add(_pbBytes(1, nospTronPayload(v['owner_address'])));
    body.add(_pbBytes(2, nospTronPayload(v['contract_address'])));
    if (nospDecimal(v['call_value'] ?? 0) != BigInt.zero) {
      body.add(_pbInt(3, nospDecimal(v['call_value'])));
    }
    body.add(_pbBytes(4, nospBytes(v['data'] as String)));
    if (nospDecimal(v['call_token_value'] ?? 0) != BigInt.zero) {
      body.add(_pbInt(5, nospDecimal(v['call_token_value'])));
    }
    if (nospDecimal(v['token_id'] ?? 0) != BigInt.zero) {
      body.add(_pbInt(6, nospDecimal(v['token_id'])));
    }
  } else {
    throw const FormatException('Unsupported TRON transaction contract');
  }
  final url = 'type.googleapis.com/protocol.$type';
  if (p['type_url'] != url) {
    throw const FormatException('TRON contract type URL mismatch');
  }
  final any = Uint8List.fromList([
    ..._pbBytes(1, utf8.encode(url)),
    ..._pbBytes(2, body.toBytes()),
  ]);
  return Uint8List.fromList([
    ..._pbInt(1, BigInt.from(typeId)),
    ..._pbBytes(2, any),
  ]);
}

Object? nospTronWire(Object? value) {
  if (value is Map) {
    return value.map((k, v) => MapEntry(k as String, nospTronWire(v)));
  }
  if (value is List) return value.map(nospTronWire).toList();
  if (value is int) return value.toString();
  if (value is double) {
    throw const FormatException('TRON numeric precision is unsafe');
  }
  return value;
}

Object? nospTronNative(Object? value, [String? field]) {
  if (value is Map) {
    return value.map((k, v) => MapEntry(k, nospTronNative(v, k as String)));
  }
  if (value is List) return value.map((v) => nospTronNative(v)).toList();
  if (value is String &&
      const {
        'ref_block_num',
        'expiration',
        'timestamp',
        'fee_limit',
        'amount',
        'call_value',
        'call_token_value',
        'token_id',
        'Permission_id',
        'permission_id',
      }.contains(field)) {
    final n = nospDecimal(value);
    if (n > BigInt.from(0x7fffffffffffffff)) {
      throw const FormatException('TRON numeric field exceeds int64');
    }
    return n.toInt();
  }
  return value;
}

void _keys(Map value, Set<String> allowed) {
  if (value.keys.any((k) => !allowed.contains(k))) {
    throw const FormatException('Unknown transaction fields');
  }
}

Uint8List _pbInt(int field, BigInt value) {
  if (value < BigInt.zero || value > BigInt.from(0x7fffffffffffffff)) {
    throw const FormatException('Protobuf integer outside int64');
  }
  return Uint8List.fromList([
    ..._varint(BigInt.from(field << 3)),
    ..._varint(value),
  ]);
}

Uint8List _pbBytes(int field, List<int> value) => Uint8List.fromList([
      ..._varint(BigInt.from((field << 3) | 2)),
      ..._varint(BigInt.from(value.length)),
      ...value,
    ]);

List<int> _varint(BigInt v) {
  final out = <int>[];
  do {
    var n = (v & BigInt.from(127)).toInt();
    v >>= 7;
    if (v != BigInt.zero) n |= 128;
    out.add(n);
  } while (v != BigInt.zero);
  return out;
}

Uint8List nospPrivateKey(String key) {
  final b = nospBytes(key);
  if (b.length != 32 ||
      nospUint(b) <= BigInt.zero ||
      nospUint(b) >= _secpOrder) {
    b.fillRange(0, b.length, 0);
    throw const FormatException('Invalid private key');
  }
  return b;
}

void nospAssertKey(WalletToolNetwork n, String sender, Uint8List key) {
  final addr = crypto.publicKeyToAddress(crypto.privateKeyBytesToPublic(key));
  final actual = n.family == 'tron'
      ? nospTronFromPayload(Uint8List.fromList([0x41, ...addr]))
      : nospHex(addr);
  if (!nospSameAddress(n, sender, actual)) {
    throw const FormatException('Signing key does not match selected address');
  }
}

String nospSignature(crypto.MsgSignature s, {bool tron = false}) =>
    '${tron ? '' : '0x'}${s.r.toRadixString(16).padLeft(64, '0')}${s.s.toRadixString(16).padLeft(64, '0')}${(tron ? s.v - 27 : s.v).toRadixString(16).padLeft(2, '0')}';

String nospRecover(WalletToolNetwork n, Uint8List digest, String signature) {
  final b = nospBytes(signature);
  if (b.length != 65) throw const FormatException('Invalid signature length');
  final r = nospUint(b.sublist(0, 32)), s = nospUint(b.sublist(32, 64));
  var v = b.last;
  if (v < 27) v += 27;
  if (v != 27 && v != 28 ||
      r <= BigInt.zero ||
      r >= _secpOrder ||
      s <= BigInt.zero ||
      s > _secpOrder >> 1) {
    throw const FormatException('Invalid signature');
  }
  final public = crypto.ecRecover(digest, crypto.MsgSignature(r, s, v));
  final padded = public.length == 64 ? public : Uint8List(64)
    ..setRange(64 - public.length, 64, public);
  final addr = crypto.publicKeyToAddress(padded);
  return n.family == 'tron'
      ? nospTronFromPayload(Uint8List.fromList([0x41, ...addr]))
      : nospHex(addr);
}

void nospValidateAccountAddress(WalletToolNetwork n, String address) {
  if (n.family == 'evm') {
    nospEvmAddress(address);
  } else if (n.family == 'tron') {
    nospTronPayload(address);
  } else {
    throw const FormatException('Unsupported signing network');
  }
}

bool nospSameAddress(WalletToolNetwork n, String a, String b) =>
    n.family == 'evm'
        ? nospEvmAddress(a) == nospEvmAddress(b)
        : nospTronAddress(a) == nospTronAddress(b);

String nospEvmAddress(Object? value) {
  if (value is! String || !RegExp(r'^0x[0-9a-fA-F]{40}$').hasMatch(value)) {
    throw const FormatException('Invalid EVM address');
  }
  return value.toLowerCase();
}

String _wordAddress(Object? value) =>
    nospEvmAddress(value).substring(2).padLeft(64, '0');

String _word(BigInt v) {
  if (v < BigInt.zero || v >= BigInt.one << 256) {
    throw const FormatException('ABI uint256 out of bounds');
  }
  return v.toRadixString(16).padLeft(64, '0');
}

Uint8List nospTronPayload(Object? value) {
  if (value is! String) throw const FormatException('Invalid TRON address');
  if (RegExp(r'^41[0-9a-fA-F]{40}$').hasMatch(value)) return nospBytes(value);
  final decoded = Base58.decodeStrict(value);
  if (decoded.length != 25 || decoded.first != 0x41) {
    throw const FormatException('Invalid TRON address');
  }
  final payload = Uint8List.fromList(decoded.sublist(0, 21));
  final checksum = hashes.sha256
      .convert(hashes.sha256.convert(payload).bytes)
      .bytes
      .sublist(0, 4);
  if (!nospBytesEqual(checksum, decoded.sublist(21))) {
    throw const FormatException('TRON address checksum mismatch');
  }
  return payload;
}

String nospTronAddress(Object? value) =>
    nospTronFromPayload(nospTronPayload(value));

String nospTronFromPayload(Uint8List payload) => Base58.encode(
      Uint8List.fromList([
        ...payload,
        ...hashes.sha256
            .convert(hashes.sha256.convert(payload).bytes)
            .bytes
            .sublist(0, 4),
      ]),
    );

String nospTronHex(String address) =>
    nospHex(nospTronPayload(address), prefix: false);

String nospTronEvm(String address) =>
    nospHex(nospTronPayload(address).sublist(1));

BigInt nospDecimal(Object? value) {
  if (value is int && value >= 0 && value <= 9007199254740991) {
    return BigInt.from(value);
  }
  if (value is String && RegExp(r'^(0|[1-9][0-9]{0,77})$').hasMatch(value)) {
    return BigInt.parse(value);
  }
  throw const FormatException('Expected exact nonnegative decimal integer');
}

Uint8List _integer(Object? value) {
  final v = nospDecimal(value);
  return v == BigInt.zero
      ? Uint8List(0)
      : nospBytes(v
          .toRadixString(16)
          .padLeft((v.toRadixString(16).length + 1) ~/ 2 * 2, '0'));
}

BigInt nospUint(List<int> bytes) {
  var n = BigInt.zero;
  for (final b in bytes) {
    n = (n << 8) | BigInt.from(b);
  }
  return n;
}

Uint8List nospBytes(String value) {
  final s = value.startsWith('0x') ? value.substring(2) : value;
  if (s.length.isOdd || !RegExp(r'^[0-9a-fA-F]*$').hasMatch(s)) {
    throw const FormatException('Invalid hex bytes');
  }
  return Uint8List.fromList(List.generate(
    s.length ~/ 2,
    (i) => int.parse(s.substring(2 * i, 2 * i + 2), radix: 16),
  ));
}

String nospHex(List<int> bytes, {bool prefix = true}) =>
    '${prefix ? '0x' : ''}${bytes.map((v) => v.toRadixString(16).padLeft(2, '0')).join()}';

bool nospBytesEqual(List<int> a, List<int> b) {
  if (a.length != b.length) return false;
  for (var i = 0; i < a.length; i++) {
    if (a[i] != b[i]) return false;
  }
  return true;
}

Uint8List _rlp(Object v) {
  if (v is List && v is! Uint8List) {
    final content = Uint8List.fromList(v.expand((e) => _rlp(e)).toList());
    return Uint8List.fromList(
      [..._rlpLength(content.length, 0xc0), ...content],
    );
  }
  final b = v as Uint8List;
  if (b.length == 1 && b.first < 128) return Uint8List.fromList(b);
  return Uint8List.fromList([..._rlpLength(b.length, 0x80), ...b]);
}

List<int> _rlpLength(int size, int prefix) {
  if (size < 56) return [prefix + size];
  final length = _integer(size.toString());
  return [prefix + 55 + length.length, ...length];
}

class _RlpReader {
  _RlpReader(this.bytes);
  final Uint8List bytes;
  int offset = 0;

  Object read(int depth) {
    if (depth > 4 || offset >= bytes.length) {
      throw const FormatException('Malformed RLP');
    }
    final prefix = bytes[offset++];
    if (prefix < 128) return Uint8List.fromList([prefix]);
    final list = prefix >= 192;
    final base = list ? 192 : 128;
    int length;
    if (prefix <= base + 55) {
      length = prefix - base;
    } else {
      final width = prefix - base - 55;
      if (width > 4 || offset + width > bytes.length || bytes[offset] == 0) {
        throw const FormatException('Invalid RLP length');
      }
      length = nospUint(bytes.sublist(offset, offset + width)).toInt();
      offset += width;
      if (length < 56) throw const FormatException('Noncanonical RLP length');
    }
    final end = offset + length;
    if (end > bytes.length) throw const FormatException('Truncated RLP');
    if (!list) {
      final result = Uint8List.fromList(bytes.sublist(offset, end));
      offset = end;
      return result;
    }
    final out = <Object>[];
    while (offset < end) {
      out.add(read(depth + 1));
      if (out.length > 20) {
        throw const FormatException('RLP list exceeds limit');
      }
    }
    if (offset != end) throw const FormatException('RLP boundary mismatch');
    return out;
  }
}
