import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:bitcoin_base/bitcoin_base.dart';
import 'package:crypto/crypto.dart' as hashes;
import 'package:hex/hex.dart';
import 'package:nabox_offline_signer/offline.dart';
import 'package:nabox_offline_signer/src/engines/offline_signing_engine.dart'
    show nospHex, nospTronHex, nospTronRaw;

/// Deterministically generates (or verifies with `--check`) all cross-language
/// NOSP-1 conformance test vectors in `../../vectors/`.
///
/// Uses PUBLIC SYNTHETIC KEYS ONLY. NEVER use these keys with real funds.
void main(List<String> args) {
  final checkOnly = args.contains('--check');
  final vectorsDir = Directory('../../vectors');
  if (!vectorsDir.existsSync()) {
    vectorsDir.createSync(recursive: true);
  }

  final files = <String, Map<String, dynamic>>{
    'envelope_and_codec.json': _buildEnvelopeAndCodecVectors(),
    'invalid_packets.json': _buildInvalidPacketVectors(),
    'evm_vectors.json': _buildEvmVectors(),
    'tron_vectors.json': _buildTronVectors(),
    'utxo_vectors.json': _buildUtxoVectors(),
    'nerve_vectors.json': _buildNerveVectors(),
    'ed25519_message_vectors.json': _buildEd25519MessageVectors(),
  };

  const encoder = JsonEncoder.withIndent('  ');
  var mismatches = 0;

  for (final entry in files.entries) {
    final file = File('${vectorsDir.path}/${entry.key}');
    final rendered = '${encoder.convert(entry.value)}\n';
    if (checkOnly) {
      if (!file.existsSync() || file.readAsStringSync() != rendered) {
        stderr.writeln('Vector mismatch: ${file.path}');
        mismatches++;
      }
    } else {
      file.writeAsStringSync(rendered);
      stdout.writeln('Wrote ${file.path} (${rendered.length} bytes)');
    }
  }

  if (checkOnly) {
    if (mismatches > 0) {
      stderr.writeln('$mismatches vector file(s) out of date.');
      exitCode = 1;
    } else {
      stdout.writeln('All ${files.length} vector files match deterministically.');
    }
  }
}

const _key1 =
    '0000000000000000000000000000000000000000000000000000000000000001';
const _key2 =
    '0000000000000000000000000000000000000000000000000000000000000002';
const _aptosKey =
    '000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f';
final _fixedTime = DateTime.utc(2026, 12, 9, 0, 0, 0);

Map<String, dynamic> _encodePacketBundle(WalletSigningPacket packet) {
  final cbor = SigningPacketCodec.encode(packet);
  final singleOrMultiFrames =
      SigningPacketCodec.encodeFrames(packet, fragmentBytes: 300);
  return {
    'json': packet.toJson(),
    'canonicalJson': canonicalSigningJson(packet.toJson()),
    'cborHex': HEX.encode(cbor),
    'cborByteLength': cbor.length,
    'urFrames': singleOrMultiFrames,
  };
}

Map<String, dynamic> _buildEnvelopeAndCodecVectors() {
  final eth = WalletToolNetwork.evm(
    chainId: BigInt.one,
    chain: 'ETH',
    name: 'Ethereum',
    nativeSymbol: 'ETH',
    rpcUrl: 'https://must-not-leak-to-wire.invalid',
  );
  final small = WalletSigningPacket.create(
    kind: WalletSigningPacketKind.messageResult,
    network: eth,
    sender: SignerAddresses.evm(_key1),
    scheme: 'eip191',
    createdAt: _fixedTime,
    payload: const {'text': 'Hello NOSP-1 世界'},
  );
  final smallCbor = SigningPacketCodec.encode(small);
  final singleFrame =
      SigningPacketCodec.encodeFrames(small, fragmentBytes: 1000);

  final large = WalletSigningPacket.create(
    kind: WalletSigningPacketKind.messageResult,
    network: eth,
    sender: SignerAddresses.evm(_key1),
    scheme: 'eip191',
    createdAt: _fixedTime,
    payload: {'text': List.filled(400, '界').join()},
  );
  final multiFrames =
      SigningPacketCodec.encodeFrames(large, fragmentBytes: 200);

  final statusReport = StatusReportCodec.create(
    signedPacket: OfflineSigningEngine(now: () => _fixedTime)
        .signMessage(message: small, privateKeyHex: _key1),
    observedAt: _fixedTime,
    createdAt: _fixedTime,
    statuses: const {
      '0': WalletTransactionStatus(
        transactionHash:
            '0x0000000000000000000000000000000000000000000000000000000000000000',
        execution: 'unknown',
        finality: 'pending',
      ),
    },
  );

  return {
    'protocol': 'NOSP-1',
    'warning': 'Public synthetic test keys only. Never send real funds.',
    'singlePartEnvelope': {
      'description': 'Small messageResult packet fitting in one UR frame.',
      'json': small.toJson(),
      'canonicalJsonWithoutDigest': canonicalSigningJson(
        Map<String, dynamic>.from(small.toJson())
          ..remove('id')
          ..remove('digest'),
      ),
      'cborHex': HEX.encode(smallCbor),
      'urSingleFrame': singleFrame.single,
    },
    'multiPartEnvelope': {
      'description': 'UTF-8 Unicode messageResult split across multiple 200-byte UR frames.',
      'json': large.toJson(),
      'cborHex': HEX.encode(SigningPacketCodec.encode(large)),
      'fragmentBytes': 200,
      'urFrames': multiFrames,
    },
    'statusReportEnvelope': {
      'description': 'Advisory statusReport packet (scheme: nabox-status-v1).',
      ..._encodePacketBundle(statusReport),
    },
  };
}

Map<String, dynamic> _buildInvalidPacketVectors() {
  final eth = WalletToolNetwork.evm(
    chainId: BigInt.one,
    chain: 'ETH',
    name: 'Ethereum',
    nativeSymbol: 'ETH',
  );
  final valid = WalletSigningPacket.create(
    kind: WalletSigningPacketKind.messageResult,
    network: eth,
    sender: SignerAddresses.evm(_key1),
    scheme: 'eip191',
    createdAt: _fixedTime,
    payload: const {'text': 'hello'},
  );
  final validCbor = SigningPacketCodec.encode(valid);
  final validUr = SigningPacketCodec.encodeFrames(valid, fragmentBytes: 1000).single;

  Map<String, dynamic> rehash(Map<String, dynamic> body) {
    final digest =
        hashes.sha256.convert(utf8.encode(canonicalSigningJson(body))).toString();
    return {...body, 'id': digest, 'digest': digest};
  }

  final baseBody = Map<String, dynamic>.from(valid.toJson())
    ..remove('id')
    ..remove('digest');

  return {
    'protocol': 'NOSP-1',
    'invalidJsonPackets': [
      {
        'name': 'tampered_payload_digest_mismatch',
        'reason': 'Payload modified without updating digest.',
        'packet': {
          ...valid.toJson(),
          'payload': {'text': 'tampered'},
        },
      },
      {
        'name': 'network_rpc_url_injection',
        'reason': 'network object MUST NOT contain rpcUrl.',
        'packet': rehash({
          ...baseBody,
          'network': {
            ...valid.network.toJson(),
            'rpcUrl': 'https://attacker.invalid',
          },
        }),
      },
      {
        'name': 'prototype_pollution_proto_key',
        'reason': 'Map key "__proto__" MUST be rejected.',
        'packet': rehash({
          ...baseBody,
          'payload': {'text': 'hello', '__proto__': 'polluted'},
        }),
      },
      {
        'name': 'prototype_pollution_constructor_key',
        'reason': 'Map key "constructor" MUST be rejected.',
        'packet': rehash({
          ...baseBody,
          'payload': {'text': 'hello', 'constructor': 'polluted'},
        }),
      },
      {
        'name': 'prototype_pollution_prototype_key',
        'reason': 'Map key "prototype" MUST be rejected.',
        'packet': rehash({
          ...baseBody,
          'payload': {'text': 'hello', 'prototype': 'polluted'},
        }),
      },
      {
        'name': 'noncanonical_createdAt_leading_zero',
        'reason': 'createdAt with leading zero MUST be rejected even with valid digest.',
        'packet': rehash({
          ...baseBody,
          'createdAt': '0${valid.toJson()['createdAt']}',
        }),
      },
      {
        'name': 'createdAt_exceeds_max',
        'reason': 'createdAt above 8640000000000000 MUST be rejected.',
        'packet': rehash({
          ...baseBody,
          'createdAt': '8640000000000001',
        }),
      },
      {
        'name': 'unsafe_integer_above_2_53',
        'reason': 'Integers with |n| > 9007199254740991 MUST be rejected.',
        'packet': rehash({
          ...baseBody,
          'payload': {'text': 'hello', 'amount': 9007199254740992},
        }),
      },
      {
        'name': 'unsupported_version_2',
        'reason': 'Envelope version other than 1 MUST be rejected.',
        'packet': rehash({
          ...baseBody,
          'version': 2,
        }),
      },
      {
        'name': 'invalid_evm_network_id',
        'reason': 'EVM networkId MUST match ^eip155:[1-9][0-9]{0,18}\$.',
        'packet': rehash({
          ...baseBody,
          'network': {...valid.network.toJson(), 'networkId': 'eip155:0'},
        }),
      },
    ],
    'invalidCborHex': [
      {
        'name': 'trailing_zero_byte',
        'reason': 'Trailing bytes after root CBOR map MUST be rejected.',
        'cborHex': HEX.encode(Uint8List.fromList([...validCbor, 0])),
      },
      {
        'name': 'indefinite_length_map',
        'reason': 'Indefinite-length CBOR map (0xbf ... 0xff) MUST be rejected.',
        'cborHex': 'bfff',
      },
      {
        'name': 'duplicate_cbor_map_key',
        'reason': 'Duplicate map key "a" in CBOR map MUST be rejected.',
        'cborHex': 'a2616101616102',
      },
      {
        'name': 'noncanonical_root_header',
        'reason': 'Indefinite header replacing canonical map header MUST be rejected.',
        'cborHex': HEX.encode(Uint8List.fromList([0xbf, ...validCbor.sublist(1)])),
      },
    ],
    'invalidUrFrames': [
      {
        'name': 'corrupted_bytewords_crc32',
        'reason': 'Tampered trailing Bytewords CRC-32 pair MUST be rejected.',
        'ur': '${validUr.substring(0, validUr.length - 2)}ae',
      },
    ],
  };
}

Map<String, dynamic> _buildEvmVectors() {
  final engine = OfflineSigningEngine(now: () => _fixedTime);
  final eth = WalletToolNetwork.evm(
    chainId: BigInt.one,
    chain: 'ETH',
    name: 'Ethereum',
    nativeSymbol: 'ETH',
  );
  final sender = SignerAddresses.evm(_key1);
  final recipient = SignerAddresses.evm(_key2);

  final legacyReq = WalletSigningPacket.create(
    kind: WalletSigningPacketKind.transactionRequest,
    network: eth,
    sender: sender,
    scheme: 'evm-transaction',
    createdAt: _fixedTime,
    payload: {
      'transactionCount': 1,
      'transactions': [
        {
          'transactionType': 'legacy',
          'chainId': '1',
          'nonce': '0',
          'gasLimit': '21000',
          'gasPrice': '20000000000',
          'to': recipient,
          'value': '1000000000000000000',
          'data': '0x',
        },
      ],
    },
  );
  final legacyRes = engine.signTransactions(
    request: legacyReq,
    privateKeyHex: _key1,
    expectedNetwork: eth,
  );

  final type2Req = WalletSigningPacket.create(
    kind: WalletSigningPacketKind.transactionRequest,
    network: eth,
    sender: sender,
    scheme: 'evm-transaction',
    createdAt: _fixedTime,
    payload: {
      'transactionCount': 1,
      'transactions': [
        {
          'transactionType': 'type2',
          'chainId': '1',
          'nonce': '1',
          'gasLimit': '65000',
          'maxFeePerGas': '30000000000',
          'maxPriorityFeePerGas': '2000000000',
          'to': '0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48',
          'value': '0',
          'data':
              '0xa9059cbb000000000000000000000000${recipient.substring(2)}00000000000000000000000000000000000000000000000000000000000f4240',
        },
      ],
    },
  );
  final type2Res = engine.signTransactions(
    request: type2Req,
    privateKeyHex: _key1,
    expectedNetwork: eth,
  );

  final eip191Req = engine.prepareMessage(
    network: eth,
    sender: sender,
    scheme: 'eip191',
    text: 'Sign in to Example DApp',
  );
  final eip191Res =
      engine.signMessage(message: eip191Req, privateKeyHex: _key1);

  final eip191HexReq = engine.prepareMessage(
    network: eth,
    sender: sender,
    scheme: 'eip191-hex',
    text: '0x68656c6c6f',
  );
  final eip191HexRes =
      engine.signMessage(message: eip191HexReq, privateKeyHex: _key1);

  final typedDataText = jsonEncode({
    'types': {
      'EIP712Domain': [
        {'name': 'name', 'type': 'string'},
        {'name': 'version', 'type': 'string'},
        {'name': 'chainId', 'type': 'uint256'},
      ],
      'Mail': [
        {'name': 'from', 'type': 'address'},
        {'name': 'contents', 'type': 'string'},
      ],
    },
    'primaryType': 'Mail',
    'domain': {'name': 'NOSP-1', 'version': '1', 'chainId': 1},
    'message': {'from': sender, 'contents': 'Hello EIP-712'},
  });
  final eip712Req = engine.prepareMessage(
    network: eth,
    sender: sender,
    scheme: 'eip712',
    text: typedDataText,
  );
  final eip712Res =
      engine.signMessage(message: eip712Req, privateKeyHex: _key1);

  return {
    'protocol': 'NOSP-1',
    'privateKeyHex': _key1,
    'sender': sender,
    'recipient': recipient,
    'legacyNativeTransfer': {
      'request': _encodePacketBundle(legacyReq),
      'result': _encodePacketBundle(legacyRes),
    },
    'type2Erc20Transfer': {
      'request': _encodePacketBundle(type2Req),
      'result': _encodePacketBundle(type2Res),
    },
    'eip191Message': {
      'request': _encodePacketBundle(eip191Req),
      'result': _encodePacketBundle(eip191Res),
    },
    'eip191HexMessage': {
      'request': _encodePacketBundle(eip191HexReq),
      'result': _encodePacketBundle(eip191HexRes),
    },
    'eip712TypedData': {
      'request': _encodePacketBundle(eip712Req),
      'result': _encodePacketBundle(eip712Res),
    },
  };
}

Map<String, dynamic> _buildTronVectors() {
  final engine = OfflineSigningEngine(now: () => _fixedTime);
  final tron = WalletToolNetwork.tronMainnet();
  final sender = SignerAddresses.tron(_key1);
  final recipient = SignerAddresses.tron(_key2);

  final ts = _fixedTime.millisecondsSinceEpoch;
  final exp = ts + const Duration(minutes: 15).inMilliseconds;
  final rawData = <String, dynamic>{
    'ref_block_bytes': 'abcd',
    'ref_block_hash': '0102030405060708',
    'expiration': exp.toString(),
    'timestamp': ts.toString(),
    'contract': [
      {
        'type': 'TransferContract',
        'parameter': {
          'type_url': 'type.googleapis.com/protocol.TransferContract',
          'value': {
            'owner_address': nospTronHex(sender),
            'to_address': nospTronHex(recipient),
            'amount': '1000000',
          },
        },
      },
    ],
  };
  final rawDataHex = nospHex(nospTronRaw(rawData), prefix: false);

  final txReq = WalletSigningPacket.create(
    kind: WalletSigningPacketKind.transactionRequest,
    network: tron,
    sender: sender,
    scheme: 'tron-transaction',
    createdAt: _fixedTime,
    payload: {
      'transactionCount': 1,
      'transactions': [
        {
          'rawData': rawData,
          'rawDataHex': rawDataHex,
          'bandwidthPrice': '1000',
          'accountActivationFee': '0',
        },
      ],
    },
  );
  final txRes = engine.signTransactions(
    request: txReq,
    privateKeyHex: _key1,
    expectedNetwork: tron,
  );

  final v2Req = engine.prepareMessage(
    network: tron,
    sender: sender,
    scheme: 'tron-v2',
    text: 'Hello TRON v2',
  );
  final v2Res = engine.signMessage(message: v2Req, privateKeyHex: _key1);

  final v2HexReq = engine.prepareMessage(
    network: tron,
    sender: sender,
    scheme: 'tron-v2-hex',
    text: '0xdeadbeef',
  );
  final v2HexRes = engine.signMessage(message: v2HexReq, privateKeyHex: _key1);

  return {
    'protocol': 'NOSP-1',
    'privateKeyHex': _key1,
    'sender': sender,
    'recipient': recipient,
    'trxTransfer': {
      'request': _encodePacketBundle(txReq),
      'result': _encodePacketBundle(txRes),
    },
    'tronV2Message': {
      'request': _encodePacketBundle(v2Req),
      'result': _encodePacketBundle(v2Res),
    },
    'tronV2HexMessage': {
      'request': _encodePacketBundle(v2HexReq),
      'result': _encodePacketBundle(v2HexRes),
    },
  };
}

Map<String, dynamic> _buildUtxoVectors() {
  final engine = OfflineSigningEngine(now: () => _fixedTime);
  final pub1 = WalletUtxoCodec.privateKey(_key1).getPublic();

  Map<String, dynamic> makeUtxoTxVector(
    String family, {
    UtxoAddressFormat format = UtxoAddressFormat.p2pkh,
    int feeRate = 10,
  }) {
    final net = WalletToolNetwork.utxoMainnet(family);
    final sender = SignerAddresses.forNetwork(net, _key1, utxoFormat: format);
    final recipient =
        SignerAddresses.forNetwork(net, _key2, utxoFormat: format);
    final fromAddr = WalletUtxoCodec.address(net, sender);
    final toAddr = WalletUtxoCodec.address(net, recipient);

    // Deterministic synthetic funding transaction paying 10,000,000 base units to sender.
    final fundingAmount = BigInt.from(10000000);
    final fundingTx = BtcTransaction(
      version: family == 'tbc' ? const [10, 0, 0, 0] : const [2, 0, 0, 0],
      inputs: [
        TxInput(
          txId: '11' * 32,
          txIndex: 0,
          sequance: WalletUtxoCodec.finalSequence,
        ),
      ],
      outputs: [
        TxOutput(amount: fundingAmount, scriptPubKey: fromAddr.script),
      ],
    );
    final previousRaw = fundingTx.serialize();
    final prevTxid = WalletUtxoCodec.transactionId(net, previousRaw);
    final input = WalletUtxoInput(
      txid: prevTxid,
      vout: 0,
      amount: fundingAmount,
      scriptPubKey: fromAddr.script.toHex(),
      previousRaw: previousRaw,
    );

    final amount = BigInt.from(2000000);
    final vsize = WalletUtxoCodec.conservativeSize(fromAddr.kind, 1, 2);
    final fee = BigInt.from(vsize * feeRate);
    final change = fundingAmount - amount - fee;
    final outputs = [
      TxOutput(amount: amount, scriptPubKey: toAddr.script),
      TxOutput(amount: change, scriptPubKey: fromAddr.script),
    ];
    final replaceable = WalletUtxoCodec.signalsReplacement(net);
    final unsigned = WalletUtxoCodec.unsigned(
      net,
      [input],
      outputs,
      replaceable: replaceable,
    );
    final req = WalletSigningPacket.create(
      kind: WalletSigningPacketKind.transactionRequest,
      network: net,
      sender: sender,
      scheme: 'utxo-transaction-v1',
      createdAt: _fixedTime,
      payload: {
        'transactionCount': 1,
        'transactions': [
          {
            'inputs': [input.toJson()],
            'outputs': [
              for (final o in outputs)
                {
                  'amount': o.amount.toString(),
                  'scriptPubKey': o.scriptPubKey.toHex(),
                },
            ],
            'to': recipient,
            'amount': amount.toString(),
            'fee': fee.toString(),
            'feeRate': feeRate.toString(),
            'virtualSize': vsize.toString(),
            'lockTime': '0',
            'replaceable': replaceable,
            'sighash': WalletUtxoCodec.sighash(net, fromAddr.kind).toString(),
            'unsignedRaw': unsigned.serialize(),
            'publicKeyHex': pub1.toHex(),
            'assetProtection': 'unverified',
            if (family == 'btc') 'nativeOnlyAcknowledged': true,
          },
        ],
      },
    );
    final res = engine.signTransactions(
      request: req,
      privateKeyHex: _key1,
      expectedNetwork: net,
    );

    final out = <String, dynamic>{
      'network': net.toJson(),
      'sender': sender,
      'recipient': recipient,
      'request': _encodePacketBundle(req),
      'result': _encodePacketBundle(res),
    };

    if (family == 'btc' && format == UtxoAddressFormat.p2wpkh) {
      final floor = engine.replacementFeeFloor(
        res,
        destination: recipient,
        amount: amount,
      )!;
      final rbfReq = engine.prepareBtcReplacementCandidate(
        original: res,
        destination: recipient,
        amount: amount,
        feeRate: floor.minimumRate,
      );
      final rbfRes = engine.signTransactions(
        request: rbfReq,
        privateKeyHex: _key1,
        expectedNetwork: net,
      );
      out['rbfMinimumRate'] = floor.minimumRate;
      out['rbfMinimumFee'] = floor.minimumFee.toString();
      out['rbfCandidateRequest'] = _encodePacketBundle(rbfReq);
      out['rbfCandidateResult'] = _encodePacketBundle(rbfRes);
    }

    return out;
  }

  final btcNet = WalletToolNetwork.utxoMainnet('btc');
  final btcP2wpkh = SignerAddresses.btc(_key1, format: UtxoAddressFormat.p2wpkh);
  final btcP2tr = SignerAddresses.btc(_key1, format: UtxoAddressFormat.p2tr);
  final bip137Req = engine.prepareMessage(
    network: btcNet,
    sender: btcP2wpkh,
    scheme: 'btc-bip137',
    text: 'Hello BTC BIP-137',
  );
  final bip137Res =
      engine.signMessage(message: bip137Req, privateKeyHex: _key1);

  final bip322Req = engine.prepareMessage(
    network: btcNet,
    sender: btcP2tr,
    scheme: 'btc-bip322-simple',
    text: 'Hello BTC BIP-322 Taproot',
  );
  final bip322Res =
      engine.signMessage(message: bip322Req, privateKeyHex: _key1);

  final fchNet = WalletToolNetwork.utxoMainnet('fch');
  final fchMsgReq = engine.prepareMessage(
    network: fchNet,
    sender: SignerAddresses.fch(_key1),
    scheme: 'fch-message',
    text: 'Hello FreeCash',
  );
  final fchMsgRes =
      engine.signMessage(message: fchMsgReq, privateKeyHex: _key1);

  // BTC PSBT vector (`btc-psbt`)
  final psbtFrom = pub1.toSegwitAddress();
  final psbtTo = WalletUtxoCodec.privateKey(_key2).getPublic().toAddress();
  final psbtPrevTx = BtcTransaction(
    inputs: [TxInput(txId: '21' * 32, txIndex: 0)],
    outputs: [
      TxOutput(
        amount: BigInt.from(50000),
        scriptPubKey: psbtFrom.toScriptPubKey(),
      ),
    ],
  );
  final psbtBuilder = PsbtBuilderV0.create()
    ..addInput(PsbtTransactionInput.witnessV0(
      outIndex: 0,
      txId: psbtPrevTx.txId(),
      amount: BigInt.from(50000),
      scriptPubKey: psbtFrom.toScriptPubKey(),
    ))
    ..addOutput(
      PsbtTransactionOutput(amount: BigInt.from(30000), address: psbtTo),
    )
    ..addOutput(
      PsbtTransactionOutput(amount: BigInt.from(19000), address: psbtFrom),
    );
  final psbtText = WalletBtcPsbt.encode(
    psbts: [psbtBuilder.toHex()],
    options: const [BtcPsbtSignOptions()],
    previous: {psbtPrevTx.txId(): psbtPrevTx.serialize()},
  );
  final psbtReq = engine.prepareMessage(
    network: btcNet,
    sender: btcP2wpkh,
    scheme: WalletBtcPsbt.scheme,
    text: psbtText,
  );
  final psbtRes = engine.signMessage(message: psbtReq, privateKeyHex: _key1);

  return {
    'protocol': 'NOSP-1',
    'privateKeyHex': _key1,
    'transactions': {
      'btc_p2pkh': makeUtxoTxVector('btc', format: UtxoAddressFormat.p2pkh),
      'btc_p2sh_p2wpkh':
          makeUtxoTxVector('btc', format: UtxoAddressFormat.p2shP2wpkh),
      'btc_p2wpkh': makeUtxoTxVector('btc', format: UtxoAddressFormat.p2wpkh),
      'btc_p2tr': makeUtxoTxVector('btc', format: UtxoAddressFormat.p2tr),
      'ltc_p2wpkh': makeUtxoTxVector('ltc', format: UtxoAddressFormat.p2wpkh),
      'doge_p2pkh': makeUtxoTxVector('doge', feeRate: 20),
      'bch_p2pkh': makeUtxoTxVector('bch', feeRate: 2),
      'fch_p2pkh': makeUtxoTxVector('fch', feeRate: 2),
      'tbc_p2pkh': makeUtxoTxVector('tbc', feeRate: 2),
      'dash_p2pkh': makeUtxoTxVector('dash', feeRate: 2),
    },
    'messages': {
      'btc_bip137': {
        'request': _encodePacketBundle(bip137Req),
        'result': _encodePacketBundle(bip137Res),
      },
      'btc_bip322_taproot': {
        'request': _encodePacketBundle(bip322Req),
        'result': _encodePacketBundle(bip322Res),
      },
      'btc_psbt': {
        'request': _encodePacketBundle(psbtReq),
        'result': _encodePacketBundle(psbtRes),
      },
      'fch_message_hex': {
        'request': _encodePacketBundle(fchMsgReq),
        'result': _encodePacketBundle(fchMsgRes),
      },
    },
  };
}

Map<String, dynamic> _buildNerveVectors() {
  final engine = OfflineSigningEngine(now: () => _fixedTime);
  final nerve = WalletToolNetwork.nerveMainnet();
  final sender = SignerAddresses.nerve(_key1);
  final recipient = SignerAddresses.nerve(_key2);

  final body = NerveCodec.transferBody(
    fromAddress: sender,
    toAddress: recipient,
    assetChainId: 9,
    assetId: 1,
    amount: BigInt.from(150000000),
    nonce: Uint8List.fromList(HEX.decode('ab12cd34ef567890')),
    time: _fixedTime.millisecondsSinceEpoch ~/ 1000,
    remark: 'NOSP-1 NERVE memo',
  );
  final req = WalletSigningPacket.create(
    kind: WalletSigningPacketKind.transactionRequest,
    network: nerve,
    sender: sender,
    scheme: 'nerve-transaction',
    createdAt: _fixedTime,
    payload: {
      'transactionCount': 1,
      'transactions': [
        {'unsignedHex': HEX.encode(body)},
      ],
    },
  );
  final res = engine.signTransactions(
    request: req,
    privateKeyHex: _key1,
    expectedNetwork: nerve,
  );

  return {
    'protocol': 'NOSP-1',
    'privateKeyHex': _key1,
    'sender': sender,
    'recipient': recipient,
    'nativeNvtTransfer': {
      'request': _encodePacketBundle(req),
      'result': _encodePacketBundle(res),
    },
  };
}

Map<String, dynamic> _buildEd25519MessageVectors() {
  final engine = OfflineSigningEngine(now: () => _fixedTime);

  const sol = WalletToolNetwork(
    chain: 'SOL',
    name: 'Solana',
    family: 'sol',
    networkId: 'sol:mainnet',
    nativeSymbol: 'SOL',
    decimals: 9,
  );
  final solReq = engine.prepareMessage(
    network: sol,
    sender: SignerAddresses.solana(_key1),
    scheme: 'solana-message',
    text: 'Hello Solana NOSP-1',
  );
  final solRes = engine.signMessage(message: solReq, privateKeyHex: _key1);

  const sui = WalletToolNetwork(
    chain: 'SUI',
    name: 'Sui',
    family: 'sui',
    networkId: 'sui:mainnet',
    nativeSymbol: 'SUI',
    decimals: 9,
  );
  final suiReq = engine.prepareMessage(
    network: sui,
    sender: SignerAddresses.sui(_key1),
    scheme: 'sui-personal-message',
    text: 'Hello Sui NOSP-1',
  );
  final suiRes = engine.signMessage(message: suiReq, privateKeyHex: _key1);

  const aptos = WalletToolNetwork(
    chain: 'Aptos',
    name: 'Aptos',
    family: 'aptos',
    networkId: 'aptos:mainnet',
    nativeSymbol: 'APT',
    decimals: 8,
  );
  final aptosSender = SignerAddresses.aptos(_aptosKey);
  final aptosReq = engine.prepareMessage(
    network: aptos,
    sender: aptosSender,
    scheme: 'aptos-sign-message',
    text: jsonEncode({
      'address': aptosSender,
      'application': 'https://example.org',
      'chainId': 1,
      'message': 'Sign in to Example',
      'nonce': 'nonce-12345',
    }),
  );
  final aptosRes =
      engine.signMessage(message: aptosReq, privateKeyHex: _aptosKey);

  return {
    'protocol': 'NOSP-1',
    'solana': {
      'seedHex': _key1,
      'sender': solReq.sender,
      'request': _encodePacketBundle(solReq),
      'result': _encodePacketBundle(solRes),
    },
    'sui': {
      'seedHex': _key1,
      'sender': suiReq.sender,
      'request': _encodePacketBundle(suiReq),
      'result': _encodePacketBundle(suiRes),
    },
    'aptos': {
      'seedHex': _aptosKey,
      'sender': aptosSender,
      'request': _encodePacketBundle(aptosReq),
      'result': _encodePacketBundle(aptosRes),
    },
  };
}
