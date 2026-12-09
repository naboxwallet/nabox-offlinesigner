import 'dart:async';
import 'dart:convert';

import 'package:http/http.dart' as http;

import '../models/signing_network.dart';
import '../models/signing_packet.dart';
import 'utxo_codec.dart';

class WalletUtxoCandidate {
  const WalletUtxoCandidate(this.txid, this.vout,
      {this.protectedAsset = false, this.amountHint});
  final String txid;
  final int vout;
  final bool protectedAsset;
  // Discovery ordering only; every spendable value is recovered from raw bytes.
  final BigInt? amountHint;
  String get outpoint => '$txid:$vout';
}

/// What a node says about the spender of one outpoint. Esplora also names the
/// input index and whether the spender is confirmed; `/v1/<chain>/main` UTXO
/// REST endpoints return only the spender's hash, so those two are derived from
/// the spender's own bytes and status and stay null here. Used for BTC, LTC and
/// DOGE.
class WalletBtcOutspend {
  const WalletBtcOutspend(
      {required this.spent,
      this.transactionHash,
      this.inputIndex,
      this.confirmed});
  final bool spent;
  final String? transactionHash;
  final int? inputIndex;
  final bool? confirmed;
}

/// The selected service answered 429. Kept apart from every other failure so
/// callers can surface rate-limiting distinctly from transport failures.
class WalletUtxoRateLimited extends FormatException {
  const WalletUtxoRateLimited() : super('UTXO service rate limited');
}

/// Routes only through the receiving application's configured HTTPS endpoint
/// (and optional [btcEvidenceUrl]). Imported packet metadata never changes the
/// host or authorizes a write.
class WalletUtxoDataSource {
  WalletUtxoDataSource({
    required this.client,
    this.btcEvidenceUrl,
    Set<String> bchRestHosts = const {},
  }) : _bchRestHosts = {
          for (final host in bchRestHosts) host.trim().toLowerCase(),
        };

  final http.Client client;

  /// Optional external Esplora API base URL used for BTC replacement and
  /// foreign-spend evidence when the primary BTC endpoint uses a `/v1/btc/main`
  /// dialect that lacks outspend queries.
  final String? btcEvidenceUrl;

  final Set<String> _bchRestHosts;
  static const _timeout = Duration(seconds: 20);
  static const _maximumResponseBytes = 192 * 1024;
  /// The default depth; [WalletUtxoCodec.finalityDepth] gives each chain's own.
  static const archivalConfirmations = 6;
  final Map<String, WalletTransactionStatus> _observedStatuses = {};
  Uri base(WalletToolNetwork n) {
    WalletUtxoCodec.network(n);
    final u = Uri.tryParse(n.rpcUrl ?? '');
    if (u == null ||
        u.scheme != 'https' ||
        u.host.isEmpty ||
        u.userInfo.isNotEmpty ||
        u.hasQuery ||
        u.hasFragment) {
      throw const FormatException('A local HTTPS UTXO endpoint is required');
    }
    final path = u.path.replaceAll(RegExp(r'/+$'), '');
    // Path-keyed `/v1/<family>/main` endpoints carry the coin family in the
    // route. Refuse a mismatched route or attempted endpoint injection.
    final v1ChainMatch = RegExp(r'^/v1/([a-z0-9]+)/main$').firstMatch(path);
    if (v1ChainMatch != null && v1ChainMatch.group(1) != n.family) {
      throw const FormatException(
          'UTXO endpoint does not match selected chain');
    }
    final rawEvidence = btcEvidenceUrl?.trim();
    if (rawEvidence != null && rawEvidence.isNotEmpty) {
      final evidenceUri = Uri.tryParse(rawEvidence);
      if (evidenceUri != null &&
          u.host.toLowerCase() == evidenceUri.host.toLowerCase() &&
          (n.family != 'btc' ||
              path != evidenceUri.path.replaceAll(RegExp(r'/+$'), ''))) {
        throw const FormatException(
            'UTXO endpoint does not match selected chain');
      }
    }
    return u.replace(path: path);
  }

  bool _v1Rest(WalletToolNetwork n) =>
      base(n).path.contains('/v1/${n.family}/main');
  bool _esplora(WalletToolNetwork n) => n.family == 'btc' && !_v1Rest(n);
  bool _bchRest(WalletToolNetwork n) {
    final u = base(n);
    return n.family == 'bch' &&
        (u.path == '/v2' || _bchRestHosts.contains(u.host.toLowerCase()));
  }
  Uri _uri(WalletToolNetwork n, String path, [Map<String, String>? query]) {
    final b = base(n);
    return b.replace(
        path: path.isEmpty ? b.path : '${b.path}/$path',
        queryParameters: query);
  }

  Future<String> _request(http.BaseRequest req,
      {int maximumBytes = _maximumResponseBytes}) async {
    req.followRedirects = false;
    req.maxRedirects = 0;
    final response = await client.send(req).timeout(_timeout);
    if (response.contentLength != null &&
        response.contentLength! > maximumBytes) {
      throw const FormatException('UTXO response exceeds size limit');
    }
    final data = <int>[];
    await for (final chunk in response.stream.timeout(_timeout)) {
      if (data.length + chunk.length > maximumBytes) {
        throw const FormatException('UTXO response exceeds size limit');
      }
      data.addAll(chunk);
    }
    if (response.statusCode == 429) throw const WalletUtxoRateLimited();
    if (response.statusCode < 200 || response.statusCode >= 300) {
      // Some BCH REST v2 providers report missing transactions with HTTP 400
      // and this exact JSON error message on `/rawtransactions/getRawTransaction`.
      // No other 400, route, host or transport failure may treat a tx as absent.
      if (response.statusCode == 400 &&
          req.method == 'POST' &&
          (req.url.path == '/v2/rawtransactions/getRawTransaction' ||
              (_bchRestHosts.contains(req.url.host.toLowerCase()) &&
                  req.url.path
                      .endsWith('/rawtransactions/getRawTransaction')))) {
        try {
          final error = jsonDecode(utf8.decode(data, allowMalformed: false));
          if (error is Map &&
              error['error'] ==
                  'No such mempool or blockchain transaction. Use gettransaction for wallet transactions.') {
            throw const _UtxoHttpFailure(404);
          }
        } on _UtxoHttpFailure {
          rethrow;
        } on FormatException {/* Keep actual HTTP failure. */}
      }
      throw _UtxoHttpFailure(response.statusCode);
    }
    return utf8.decode(data, allowMalformed: false);
  }

  Future<dynamic> _get(WalletToolNetwork n, String path,
          [Map<String, String>? query]) async =>
      jsonDecode(await _request(http.Request('GET', _uri(n, path, query))));
  Future<dynamic> _post(WalletToolNetwork n, String path, Object body,
      {void Function()? beforeBroadcast}) async {
    final req = http.Request('POST', _uri(n, path))
      ..headers['content-type'] = 'application/json'
      ..body = jsonEncode(body);
    beforeBroadcast?.call();
    return jsonDecode(await _request(req));
  }

  Future<dynamic> _rpc(WalletToolNetwork n, String method, List<Object?> params,
      {void Function()? beforeBroadcast}) async {
    if (_bchRest(n)) {
      if (method == 'getblockchaininfo') {
        return _get(n, 'blockchain/getBlockchainInfo');
      }
      if (method == 'getblockhash') {
        final block = await _get(n, 'block/detailsByHeight/${params.single}');
        if (block is! Map || block['hash'] is! String) {
          throw const FormatException('Invalid BCH canonical block');
        }
        return block['hash'];
      }
      if (method == 'getblockheader') {
        return _get(
            n, 'blockchain/getBlockHeader/${params[0]}', {'verbose': 'true'});
      }
      if (method == 'gettxout') {
        return _get(n, 'blockchain/getTxOut/${params[0]}/${params[1]}',
            {'include_mempool': 'true'});
      }
      if (method == 'getrawtransaction' || method == 'sendrawtransaction') {
        final read = method == 'getrawtransaction';
        final response = await _post(
            n,
            'rawtransactions/${read ? 'getRawTransaction' : 'sendRawTransaction'}',
            read
                ? {
                    'txids': [params[0]],
                    'verbose': params.length > 1 && params[1] == true
                  }
                : {
                    'hexes': [params[0]]
                  },
            beforeBroadcast: beforeBroadcast);
        final result = response is List && response.length == 1
            ? response.single
            : response;
        if (read &&
            result is Map &&
            result['error'] is Map &&
            result['error']['code'] == -5) {
          throw const _UtxoHttpFailure(404);
        }
        if (response is! List ||
            response.length != 1 ||
            (read && params.length > 1 && params[1] == true
                ? result is! Map
                : result is! String)) {
          throw const FormatException('Invalid BCH REST transaction response');
        }
        return result;
      }
      throw const FormatException('Unsupported BCH REST method');
    }
    final body = await _post(
        n, '', {'jsonrpc': '2.0', 'id': 1, 'method': method, 'params': params},
        beforeBroadcast: beforeBroadcast);
    if (body is! Map || body['error'] != null || !body.containsKey('result')) {
      if (method == 'getrawtransaction' &&
          body is Map &&
          body['error'] is Map &&
          body['error']['code'] == -5) {
        throw const _UtxoHttpFailure(404);
      }
      throw FormatException('UTXO RPC $method failed');
    }
    return body['result'];
  }

  Future<void> checkNetwork(WalletToolNetwork n) async {
    base(n);
    if (_v1Rest(n)) {
      final body = await _get(n, '');
      if (body is! Map || body['name'] != '${n.family.toUpperCase()}.main') {
        throw const FormatException('UTXO node returned another network');
      }
    } else if (n.family == 'bch') {
      final body = await _rpc(n, 'getblockchaininfo', []);
      if (body is! Map || body['chain'] != 'main') {
        throw const FormatException('BCH node is not mainnet');
      }
    }
  }

  /// Where replacement evidence for [n] is read. A BTC backend that is not
  /// Esplora (for example a `/v1/btc/main` endpoint) has no outspend data, so
  /// when [btcEvidenceUrl] is configured, evidence is queried through
  /// [btcEvidenceUrl]; every other case answers for itself. The genesis check
  /// still runs on whatever host is returned.
  WalletToolNetwork evidenceNetwork(WalletToolNetwork n) {
    final fallback = btcEvidenceUrl?.trim();
    if (n.family == 'btc' &&
        !_esploraBackend(n) &&
        fallback != null &&
        fallback.isNotEmpty) {
      return n.withRpcUrl(fallback);
    }
    return n;
  }

  /// True when the evidence for [selected] comes from an externally configured
  /// [btcEvidenceUrl] rather than [selected.rpcUrl].
  bool usesExternalEvidence(WalletToolNetwork selected) =>
      evidenceNetwork(selected).rpcUrl != selected.rpcUrl;

  bool _esploraBackend(WalletToolNetwork n) {
    try {
      return _esplora(n);
    } catch (_) {
      return false;
    }
  }

  /// Replacement evidence needs a backend whose genesis block is this chain's:
  /// Esplora for BTC, `/v1/<chain>/main` REST for LTC and DOGE. Anything else,
  /// and any other chain, has no evidence and no replacement.
  Future<void> checkReplacementNetwork(WalletToolNetwork n) async {
    final expected = WalletUtxoCodec.genesisHashes[n.family];
    if (expected == null) {
      throw const FormatException('Replacement evidence is unavailable');
    }
    if (n.family == 'btc') {
      if (!_esplora(n)) {
        throw const FormatException('BTC replacement outspend is unavailable');
      }
      final genesis =
          (await _request(http.Request('GET', _uri(n, 'block-height/0'))))
              .trim()
              .toLowerCase();
      if (genesis != expected) {
        throw const FormatException('BTC replacement network mismatch');
      }
      return;
    }
    if (!_v1Rest(n)) {
      throw const FormatException('Replacement evidence is unavailable');
    }
    final block = await _get(n, 'blocks/0', {'limit': '1'});
    if (block is! Map ||
        block['height'] != 0 ||
        (block['hash'] ?? '').toString().toLowerCase() != expected ||
        block['chain'] != '${n.family.toUpperCase()}.main') {
      throw const FormatException('UTXO replacement network mismatch');
    }
  }

  Future<WalletBtcOutspend> btcOutspend(
          WalletToolNetwork n, WalletUtxoInput input) =>
      btcOutspendAt(n, input.txid, input.vout, expect: input);

  /// The outspend of one outpoint, named without any input data: a deleted
  /// task keeps no more than the outpoint itself. [expect] additionally pins
  /// the output's value and script where the caller knows them.
  Future<WalletBtcOutspend> btcOutspendAt(
      WalletToolNetwork n, String outpointTxid, int outpointVout,
      {WalletUtxoInput? expect}) async {
    if (n.family == 'ltc' || n.family == 'doge') {
      return _v1RestOutspend(n, outpointTxid, outpointVout, expect);
    }
    if (n.family != 'btc' || !_esplora(n)) {
      throw const FormatException('BTC replacement outspend is unavailable');
    }
    final response = await _get(n, 'tx/$outpointTxid/outspend/$outpointVout');
    if (response is! Map || response['spent'] is! bool) {
      throw const FormatException('Invalid BTC outspend evidence');
    }
    if (response['spent'] == false) {
      return const WalletBtcOutspend(spent: false);
    }
    final txid = response['txid'],
        vin = response['vin'],
        status = response['status'];
    if (txid is! String ||
        !RegExp(r'^[0-9a-f]{64}$').hasMatch(txid) ||
        vin is! int ||
        vin < 0 ||
        status is! Map ||
        status['confirmed'] is! bool) {
      throw const FormatException('Invalid BTC outspend evidence');
    }
    return WalletBtcOutspend(
        spent: true,
        transactionHash: txid,
        inputIndex: vin,
        confirmed: status['confirmed'] as bool);
  }

  /// `/v1/<chain>/main` REST APIs report the spender in the funding
  /// transaction's own output (`spent_by`). Asking for the single output at
  /// `outstart` keeps the answer one output wide however many outputs the
  /// transaction has, so no page of 20 can hide the one that matters. The claim
  /// is a hint only: callers fetch the spender's bytes, hash-check them and
  /// read the input index from them.
  Future<WalletBtcOutspend> _v1RestOutspend(WalletToolNetwork n, String txid,
      int vout, WalletUtxoInput? expect) async {
    if (!_v1Rest(n) ||
        !RegExp(r'^[0-9a-f]{64}$').hasMatch(txid) ||
        vout < 0) {
      throw const FormatException('Replacement outspend is unavailable');
    }
    final body =
        await _get(n, 'txs/$txid', {'outstart': '$vout', 'limit': '1'});
    final outputs = body is Map ? body['outputs'] : null;
    final width = body is Map ? body['vout_sz'] : null;
    if (body is! Map ||
        (body['hash'] ?? '').toString().toLowerCase() != txid ||
        outputs is! List ||
        outputs.length != 1 ||
        outputs.single is! Map ||
        width is! int ||
        vout >= width) {
      throw const FormatException('Invalid outspend evidence');
    }
    final output = outputs.single as Map;
    if (expect != null &&
        (output['value'] is! int ||
            BigInt.from(output['value'] as int) != expect.amount ||
            (output['script'] ?? '').toString().toLowerCase() !=
                expect.scriptPubKey)) {
      throw const FormatException('Outspend output differs from the input');
    }
    final spender = output['spent_by'];
    if (spender == null) return const WalletBtcOutspend(spent: false);
    final hash = spender is String ? spender.toLowerCase() : '';
    if (!RegExp(r'^[0-9a-f]{64}$').hasMatch(hash)) {
      throw const FormatException('Invalid outspend evidence');
    }
    return WalletBtcOutspend(spent: true, transactionHash: hash);
  }

  /// The funding transaction of [input] must be confirmed in a block that is
  /// still the canonical one at its height.
  Future<void> confirmInputBlock(
      WalletToolNetwork n, WalletUtxoInput input) async {
    if (n.family == 'btc') return _confirmEsploraInputBlock(n, input);
    if (!_v1Rest(n) || !WalletUtxoCodec.hasSpendEvidence(n)) {
      throw const FormatException('Replacement evidence is unavailable');
    }
    final tx = await _get(n, 'txs/${input.txid}', {'limit': '1'});
    final height = tx is Map ? tx['block_height'] : null,
        hash = tx is Map ? tx['block_hash'] : null;
    if (tx is! Map ||
        (tx['hash'] ?? '').toString().toLowerCase() != input.txid ||
        tx['confirmations'] is! int ||
        (tx['confirmations'] as int) < 1 ||
        height is! int ||
        height < 0 ||
        hash is! String ||
        !RegExp(r'^[0-9a-f]{64}$').hasMatch(hash.toLowerCase())) {
      throw const FormatException('Input confirmation is unavailable');
    }
    final block = await _get(n, 'blocks/$height', {'txstart': '1', 'limit': '1'});
    if (block is! Map ||
        (block['hash'] ?? '').toString().toLowerCase() != hash.toLowerCase()) {
      throw const FormatException('Input block is not canonical');
    }
  }

  Future<void> _confirmEsploraInputBlock(
      WalletToolNetwork n, WalletUtxoInput input) async {
    final status = await _get(n, 'tx/${input.txid}/status');
    if (status is! Map ||
        status['confirmed'] != true ||
        status['block_height'] is! int ||
        (status['block_height'] as int) < 0 ||
        status['block_hash'] is! String ||
        !RegExp(r'^[0-9a-f]{64}$').hasMatch(status['block_hash'] as String)) {
      throw const FormatException('BTC input confirmation is unavailable');
    }
    final canonical = (await _request(http.Request(
            'GET', _uri(n, 'block-height/${status['block_height']}'))))
        .trim()
        .toLowerCase();
    if (canonical != status['block_hash']) {
      throw const FormatException('BTC input block is not canonical');
    }
  }

  static bool _protected(Map m) {
    const keys = [
      'inscriptions',
      'runes',
      'ordinals',
      'token',
      'tokens',
      'cashToken',
      'tokenData',
      'ft',
      'nft'
    ];
    if (m['hasInscriptions'] == true ||
        m['isInscription'] == true ||
        m['hasRunes'] == true) {
      return true;
    }
    return keys.any((k) =>
        m[k] != null &&
        m[k] != false &&
        (m[k] is! List || (m[k] as List).isNotEmpty) &&
        (m[k] is! Map || (m[k] as Map).isNotEmpty));
  }

  Future<List<WalletUtxoCandidate>> unspent(
      WalletToolNetwork n, String sender) async {
    sender = WalletUtxoCodec.address(n, sender).address;
    dynamic list;
    int? fchBestHeight;
    if (_v1Rest(n)) {
      final body = await _get(n, 'addrs/$sender',
          {'unspentOnly': 'true', 'includeScript': 'true', 'limit': '200'});
      if (body is! Map || body['hasMore'] == true || body['has_more'] == true) {
        throw const FormatException('Incomplete UTXO response');
      }
      list = body['txrefs'] ?? const [];
    } else if (_esplora(n)) {
      list = await _get(n, 'address/$sender/utxo');
    } else if (n.family == 'tbc') {
      final b = await _get(n, 'utxo/address/$sender');
      list = b is Map && b['data'] is Map ? b['data']['utxos'] : null;
    } else if (n.family == 'fch') {
      final b = await _get(n, 'sn18/v1/cashValid', {'fid': sender});
      if (b is Map && (b['code'] == 2007 || b['code'] == '2007')) {
        return const [];
      }
      if (b is! Map || (b['code'] != 0 && b['code'] != '0')) {
        throw const FormatException('FCH UTXO query failed');
      }
      list = b['data'];
      fchBestHeight = b['bestHeight'] is int ? b['bestHeight'] as int : null;
      if (list is List &&
          ((b['got'] != null && b['got'] != list.length) ||
              (b['total'] != null && b['total'] != list.length))) {
        throw const FormatException('Incomplete FCH UTXO response');
      }
    } else if (n.family == 'bch') {
      if (_bchRest(n)) {
        final body = await _get(n, 'address/utxo/$sender');
        list = body is Map ? body['utxos'] : null;
      } else {
        list = await _rpc(n, 'getaddressutxos', [
          {
            'addresses': [sender]
          }
        ]);
      }
    }
    if (list is! List || list.length > 200) {
      throw const FormatException('Invalid or excessive UTXO response');
    }
    final seen = <String>{}, result = <WalletUtxoCandidate>[];
    for (final entry in list) {
      if (entry is! Map) throw const FormatException('Invalid UTXO entry');
      if (n.family == 'fch') {
        final birth = entry['birthHeight'];
        if (entry['valid'] != true ||
            entry['owner'] != sender ||
            entry['type'] != 'P2PKH' ||
            birth is! int ||
            birth <= 0 ||
            (fchBestHeight != null && birth > fchBestHeight)) {
          throw const FormatException('Invalid or unconfirmed FCH native UTXO');
        }
        if (entry['issuer'] == 'coinbase') {
          if (fchBestHeight == null || fchBestHeight <= birth + 14400) continue;
        }
      }
      if (entry['spent'] == true || entry['valid'] == false) continue;
      // Restrict online selection to confirmed outputs whenever the source
      // provides confirmation/maturity information.
      if (entry['confirmations'] is num && entry['confirmations'] <= 0) {
        continue;
      }
      if (entry['status'] is Map && entry['status']['confirmed'] == false) {
        continue;
      }
      if (entry['coinbase'] == true || entry['isCoinbase'] == true) continue;
      final txid = (entry['txid'] ??
              entry['tx_hash'] ??
              entry['birthTxId'] ??
              entry['txId'])
          ?.toString()
          .toLowerCase();
      final vout = entry['vout'] ??
          entry['tx_output_n'] ??
          entry['birthIndex'] ??
          entry['outputIndex'] ??
          entry['index'];
      if (txid == null ||
          !RegExp(r'^[0-9a-f]{64}$').hasMatch(txid) ||
          vout is! int ||
          vout < 0 ||
          vout > 0xffffffff) {
        throw const FormatException('Invalid UTXO outpoint');
      }
      final hintWire = (entry['value'] ?? entry['satoshis'] ?? '').toString();
      final hint = RegExp(r'^(0|[1-9][0-9]{0,19})$').hasMatch(hintWire)
          ? BigInt.parse(hintWire)
          : null;
      final item = WalletUtxoCandidate(txid, vout,
          protectedAsset: _protected(entry), amountHint: hint);
      if (!seen.add(item.outpoint)) {
        throw const FormatException('Duplicate UTXO outpoint');
      }
      result.add(item);
    }
    return result;
  }

  Future<String> previousRaw(WalletToolNetwork n, String txid) async {
    if (!RegExp(r'^[0-9a-f]{64}$').hasMatch(txid)) {
      throw const FormatException('Invalid previous transaction id');
    }
    dynamic raw;
    if (_v1Rest(n)) {
      final b = await _get(n, 'txs/$txid', {'includeHex': 'true'});
      raw = b is Map ? b['hex'] : null;
    } else if (_esplora(n)) {
      raw = await _request(http.Request('GET', _uri(n, 'tx/$txid/hex')));
    } else if (n.family == 'tbc') {
      final b = await _get(n, 'txraw/txid/$txid');
      raw = b is Map && b['data'] is Map ? b['data']['txraw'] : null;
    } else if (n.family == 'fch') {
      final b = await _get(n, 'sn2/v1/txByIds', {'ids': txid});
      if (b is! Map ||
          (b['code'] != 0 && b['code'] != '0') ||
          b['data'] is! Map ||
          b['data'][txid] is! Map) {
        throw const FormatException('FCH previous transaction is unavailable');
      }
      raw = b['data'][txid]['rawTx'];
    } else {
      raw = await _rpc(n, 'getrawtransaction', [txid, false]);
    }
    if (raw is! String) {
      throw const FormatException('Raw previous transaction is unavailable');
    }
    final value = raw.trim().toLowerCase();
    if (WalletUtxoCodec.transactionId(n, value) != txid) {
      throw const FormatException('Previous transaction hash mismatch');
    }
    return value;
  }

  /// The bytes of [txid] (hash-checked), or null only when the service says
  /// no such transaction exists (404). A failure of any other kind, a 429
  /// included, throws: not being able to look is never read as "never seen".
  Future<String?> previousRawOrNull(WalletToolNetwork n, String txid) async {
    try {
      return await previousRaw(n, txid);
    } on _UtxoHttpFailure catch (error) {
      if (error.status == 404) return null;
      rethrow;
    }
  }

  Future<void> verifyUnspentInputs(
      WalletToolNetwork n, List<WalletUtxoInput> inputs) async {
    if (!_bchRest(n)) return;
    for (final input in inputs) {
      final output = await _rpc(n, 'gettxout', [input.txid, input.vout, true]);
      if (output is! Map ||
          output['scriptPubKey'] is! Map ||
          _protected(output)) {
        throw const FormatException(
            'BCH prevout is spent or contains a protected asset');
      }
      final script = output['scriptPubKey']['hex'], value = output['value'];
      if (script is! String ||
          script.toLowerCase() != input.scriptPubKey ||
          _bchAmount(value) != input.amount ||
          output['confirmations'] is! int ||
          output['confirmations'] < 1 ||
          (output['coinbase'] == true && output['confirmations'] < 100)) {
        throw const FormatException(
            'BCH live prevout differs from the reviewed raw transaction');
      }
    }
  }

  BigInt _bchAmount(Object? value) {
    // JSON-RPC expresses coin values with eight decimal places. Within BCH's
    // 21M supply, fixed-eight rounding is below half a satoshi; these numbers
    // are comparison hints only, never used to build the signed transaction.
    final text =
        value is num && value.isFinite && value >= 0 && value <= 21000000
            ? value.toStringAsFixed(8)
            : value is String
                ? value
                : '';
    final match =
        RegExp(r'^(0|[1-9][0-9]{0,7})(?:\.([0-9]{1,8}))?$').firstMatch(text);
    if (match == null) {
      throw const FormatException('Invalid BCH prevout amount');
    }
    return BigInt.parse(match.group(1)!) * BigInt.from(100000000) +
        BigInt.parse((match.group(2) ?? '').padRight(8, '0'));
  }

  /// Integer raw units per virtual byte, rounded upward. The coin/KB unit
  /// returned by a full node is parsed as a decimal string, never a double.
  /// Any positive per-kB figure rounds up to at least 1, which is also what
  /// keeps a Dash estimate at Dash Core's 1000 duff/kB minimum relay fee.
  Future<int> feeRate(WalletToolNetwork n) async {
    if (_v1Rest(n)) {
      final b = await _get(n, '');
      final fee = b is Map ? b['medium_fee_per_kb'] : null;
      if (fee is! int || fee <= 0 || fee > 1000000000) {
        throw const FormatException('Native fee estimate unavailable');
      }
      return (fee + 999) ~/ 1000;
    }
    if (_esplora(n)) {
      final b = await _get(n, 'v1/fees/recommended');
      final fee = b is Map ? b['halfHourFee'] : null;
      if (fee is! num || !fee.isFinite || fee <= 0 || fee > 10000) {
        throw const FormatException('BTC fee estimate unavailable');
      }
      return fee.ceil();
    }
    // FCH and TBC native protocols use fixed minimum byte fees;
    // BCH's normal minimum relay price is one satoshi per byte.
    return 1;
  }

  Future<String> broadcast(WalletToolNetwork n, String raw,
      {required void Function()? beforeBroadcast}) async {
    dynamic b;
    if (_v1Rest(n)) {
      b = await _post(n, 'txs/push', {'tx': raw},
          beforeBroadcast: beforeBroadcast);
      b = b is Map && b['tx'] is Map ? b['tx']['hash'] : null;
    } else if (_esplora(n)) {
      final req = http.Request('POST', _uri(n, 'tx'))..body = raw;
      beforeBroadcast?.call();
      b = await _request(req);
    } else if (n.family == 'tbc') {
      b = await _post(n, 'broadcasttx', {'txraw': raw},
          beforeBroadcast: beforeBroadcast);
      b = b is Map && b['data'] is Map ? b['data']['txid'] : null;
    } else if (n.family == 'fch') {
      b = await _post(
          n,
          'sn18/v1/broadcastTx',
          {
            'fcdsl': {
              'other': {'rawTx': raw}
            }
          },
          beforeBroadcast: beforeBroadcast);
      b = b is Map ? b['data'] : null;
      if (b is Map) b = b['txid'] ?? b['txId'] ?? b['hash'];
    } else {
      b = await _rpc(n, 'sendrawtransaction', [raw],
          beforeBroadcast: beforeBroadcast);
    }
    if (b is! String || !RegExp(r'^[0-9a-fA-F]{64}$').hasMatch(b.trim())) {
      throw const FormatException('Invalid broadcast transaction hash');
    }
    return b.trim().toLowerCase();
  }

  Future<WalletTransactionStatus> status(
      WalletToolNetwork n, String txid) async {
    if (!RegExp(r'^[0-9a-f]{64}$').hasMatch(txid)) {
      throw const FormatException('Invalid transaction hash');
    }
    dynamic b;
    try {
      if (_v1Rest(n)) {
        b = await _get(n, 'txs/$txid');
      } else if (_esplora(n)) {
        final response = await _get(n, 'tx/$txid/status');
        if (response is! Map || response['confirmed'] is! bool) {
          throw const FormatException('Invalid Esplora transaction status');
        }
        if (response['confirmed'] == true) {
          final height = response['block_height'];
          if (height is! int || height < 0) {
            throw const FormatException('Invalid Esplora confirmation height');
          }
          final tipText =
              await _request(http.Request('GET', _uri(n, 'blocks/tip/height')));
          final tip = int.tryParse(tipText.trim());
          if (tip == null || tip < height) {
            throw const FormatException('Invalid Esplora tip height');
          }
          b = {
            'confirmations': tip - height + 1,
            'block_height': height,
            'block_hash': response['block_hash'],
            'tipHeight': tip
          };
        } else {
          b = {'confirmations': 0};
        }
      } else if (n.family == 'bch') {
        b = await _rpc(n, 'getrawtransaction', [txid, true]);
        if (b is Map &&
            b['confirmations'] is int &&
            b['confirmations'] > 0 &&
            b['blockhash'] is String) {
          final header =
              await _rpc(n, 'getblockheader', [b['blockhash'], true]);
          if (header is! Map ||
              header['height'] is! int ||
              header['height'] < 0 ||
              (header['hash'] != null && header['hash'] != b['blockhash'])) {
            throw const FormatException('Invalid BCH block header evidence');
          }
          b = {...b, 'height': header['height']};
        }
      } else if (n.family == 'fch') {
        final r = await _get(n, 'sn2/v1/txByIds', {'ids': txid});
        if (r is! Map || (r['code'] != 0 && r['code'] != '0')) {
          throw const FormatException('FCH transaction status query failed');
        }
        final d = r['data'];
        if ((d is Map && !d.containsKey(txid)) || (d is List && d.isEmpty)) {
          return _unknown(n, txid);
        }
        b = d is Map
            ? d[txid]
            : d is List && d.isNotEmpty
                ? d.first
                : null;
        if (b is Map && r['bestHeight'] != null) {
          b = {...b, 'tipHeight': r['bestHeight']};
        }
      } else {
        b = await _tbcStatus(n, txid);
      }
    } on _UtxoHttpFailure catch (error) {
      if (error.status == 404) return _unknown(n, txid);
      rethrow;
    }
    if (b is Map && b['data'] is Map) b = b['data'];
    if (b is! Map) {
      throw const FormatException('Transaction status is unavailable');
    }
    if (_v1Rest(n) && b['hash'] is! String) {
      throw const FormatException('Invalid UTXO REST transaction status');
    }
    if ((b['hash'] ?? b['txid'] ?? txid).toString().toLowerCase() != txid) {
      throw const FormatException('Transaction status hash mismatch');
    }
    final c = b['confirmations'], tip = b['tipHeight'];
    var height = b['height'] ?? b['block_height'];
    if (c == 0 && height == -1) {
      height = null; // Unconfirmed sentinel returned by `/v1/<chain>/main` APIs.
    }
    if ((c == null && height == null) ||
        (c != null && c is! int) ||
        (height != null && (height is! int || height < 0)) ||
        (tip != null && (tip is! int || tip < 0))) {
      throw const FormatException('Invalid transaction confirmation metadata');
    }
    if (c is int && c < 0) {
      return _observe(
          n,
          WalletTransactionStatus(
              transactionHash: txid,
              execution: 'unknown',
              finality: 'unknown',
              details: {'reorg': true, 'conflicted': true}));
    }
    final confirmations = c is int
        ? c
        : height is int && tip is int && tip >= height
            ? tip - height + 1
            : height is int && height > 0
                ? 1
                : 0;
    if (height is int &&
        tip is int &&
        (height > tip || confirmations > tip - height + 1)) {
      throw const FormatException('Inconsistent confirmation depth evidence');
    }
    final rawBlock = b['block_hash'] ?? b['blockhash'] ?? b['blockId'];
    final blockHash = rawBlock is String && rawBlock.isNotEmpty
        ? rawBlock.toLowerCase()
        : null;
    if (blockHash != null && !RegExp(r'^[0-9a-f]{64}$').hasMatch(blockHash)) {
      throw const FormatException('Invalid confirmation block hash');
    }
    final archive =
        confirmations >= WalletUtxoCodec.finalityDepth(n) &&
            height is int &&
            height > 0;
    if (archive && blockHash != null) {
      String? canonical;
      if (_v1Rest(n)) {
        final block =
            await _get(n, 'blocks/$height', {'txstart': '1', 'limit': '1'});
        if (block is! Map || block['hash'] is! String) {
          throw const FormatException('Invalid canonical UTXO block evidence');
        }
        canonical = block['hash'];
      } else if (_esplora(n)) {
        canonical = (await _request(
                http.Request('GET', _uri(n, 'block-height/$height'))))
            .trim();
      } else if (n.family == 'bch') {
        canonical = (await _rpc(n, 'getblockhash', [height])).toString();
      }
      if (canonical != null &&
          !RegExp(r'^[0-9a-fA-F]{64}$').hasMatch(canonical)) {
        throw const FormatException(
            'Invalid canonical confirmation block hash');
      }
      if (canonical != null && canonical.toLowerCase() != blockHash) {
        return _observe(
            n,
            WalletTransactionStatus(
                transactionHash: txid,
                execution: 'unknown',
                finality: 'unknown',
                blockNumber: height.toString(),
                details: {
                  'reorg': true,
                  'blockHash': blockHash,
                  'canonicalBlockHash': canonical,
                  'confirmations': confirmations.toString()
                }));
      }
    }
    final confirmed = confirmations > 0;
    return _observe(
        n,
        WalletTransactionStatus(
            transactionHash: txid,
            execution: confirmed ? 'succeeded' : 'pending',
            finality: archive
                ? 'finalized'
                : confirmed
                    ? 'confirmed'
                    : 'pending',
            blockNumber: height?.toString(),
            feePaid: b['fees']?.toString(),
            details: Map.unmodifiable({
              'confirmations': confirmations.toString(),
              'requiredConfirmations':
                  WalletUtxoCodec.finalityDepth(n).toString(),
              'finalityPolicy': WalletUtxoCodec.finalityDepth(n) == 6
                  ? 'six-confirmation-archive'
                  : '${WalletUtxoCodec.finalityDepth(n)}-confirmation-archive',
              'probabilisticFinality': true,
              'confirmationEvidence': c is int
                  ? 'node-reported'
                  : tip is int
                      ? 'height-and-tip'
                      : 'height-only',
              'branchEvidence':
                  blockHash == null ? 'unavailable' : 'block-hash',
              if (blockHash != null) 'blockHash': blockHash,
              if (tip is int) 'tipHeight': tip.toString(),
              if (height is int && confirmations > 0)
                'confirmationTipHeight':
                    (height + confirmations - 1).toString(),
              if (height == null && confirmed) 'heightEvidence': 'unavailable'
            })));
  }

  WalletTransactionStatus _unknown(WalletToolNetwork n, String txid) =>
      _observe(
          n,
          WalletTransactionStatus(
              transactionHash: txid,
              execution: 'unknown',
              finality: 'unknown'));

  WalletTransactionStatus _observe(
      WalletToolNetwork n, WalletTransactionStatus status) {
    final key = '${n.networkId}|${status.transactionHash}',
        previous =
            _observedStatuses['${n.networkId}|${status.transactionHash}'];
    final before = int.tryParse(
                previous?.details['confirmations']?.toString() ?? '0') ??
            0,
        current =
            int.tryParse(status.details['confirmations']?.toString() ?? '0') ??
                0;
    final reorg = previous?.execution == 'succeeded' &&
        (status.execution != 'succeeded' ||
            current < before ||
            (previous?.blockNumber != null &&
                previous?.blockNumber != status.blockNumber) ||
            (previous?.details['blockHash'] != null &&
                previous?.details['blockHash'] != status.details['blockHash']));
    final observed = reorg
        ? WalletTransactionStatus(
            transactionHash: status.transactionHash,
            execution: status.execution,
            finality:
                status.finality == 'finalized' ? 'confirmed' : status.finality,
            blockNumber: status.blockNumber,
            feePaid: status.feePaid,
            details: Map.unmodifiable({...status.details, 'reorg': true}))
        : status;
    _observedStatuses[key] = observed;
    if (_observedStatuses.length > 512) {
      _observedStatuses.remove(_observedStatuses.keys.first);
    }
    return observed;
  }

  Future<Map<String, dynamic>> _tbcStatus(
      WalletToolNetwork n, String txid) async {
    // TBC has no per-txid confirmation endpoint and queries native address
    // history; derive the sender address from committed signed bytes so status
    // checks remain stateless.
    final tx = WalletUtxoCodec.parse(await previousRaw(n, txid));
    final unlocking = tx.inputs.first.scriptSig.script;
    if (unlocking.length != 2 || unlocking[1] is! String) {
      throw const FormatException(
          'TBC status requires a native P2PKH transaction');
    }
    final sender = WalletUtxoCodec.publicKey(unlocking[1] as String)
        .toAddress()
        .toAddress(WalletUtxoCodec.baseNetwork(n));
    for (var start = 0; start < 500; start += 50) {
      final body = await _get(
          n, 'history/address/$sender/start/$start/end/${start + 50}');
      final data = body is Map ? body['data'] : null;
      final list = data is Map ? data['history_list'] : null;
      if (list is! List || list.length > 50) {
        throw const FormatException('Invalid TBC native history');
      }
      for (final entry in list) {
        if (entry is! Map) {
          throw const FormatException('Invalid TBC history entry');
        }
        final id = entry['txid'] ?? entry['hash'];
        if (id is! String || !RegExp(r'^[0-9a-fA-F]{64}$').hasMatch(id)) {
          throw const FormatException('Invalid TBC history transaction id');
        }
        if (id.toLowerCase() == txid) {
          final confirmations =
              int.tryParse((entry['confirmations'] ?? 0).toString());
          if (confirmations == null || confirmations < 0) {
            throw const FormatException('Invalid TBC confirmation count');
          }
          return {
            'txid': txid,
            'confirmations': confirmations,
            if (entry['height'] != null) 'height': entry['height']
          };
        }
      }
      if (list.length < 50) break;
    }
    return {'txid': txid, 'confirmations': 0};
  }
}

class _UtxoHttpFailure extends FormatException {
  const _UtxoHttpFailure(this.status) : super('UTXO HTTP request failed');
  final int status;
}
