import 'dart:async';
import 'dart:convert';

import 'package:http/http.dart' as http;

import '../models/network_host.dart';
import '../models/ntopng_health.dart';
import '../models/paged_result.dart';
import '../models/traffic_flow.dart';
import '../models/traffic_protocol.dart';
import '../models/traffic_summary.dart';

enum TrafficApiErrorKind {
  unauthorized,
  network,
  timeout,
  server,
  invalidResponse,
}

class TrafficApiException implements Exception {
  final TrafficApiErrorKind kind;
  final String message;
  final int? statusCode;
  const TrafficApiException(this.kind, this.message, {this.statusCode});
  @override
  String toString() => message;
}

/// Calls the NetSentinel backend (never ntopng directly; no ntopng credentials live in the app).
///
/// Auth: pass [tokenProvider] (reads the app's existing JWT) and/or your own authenticated
/// [http.Client] (e.g. one with an interceptor/refresh logic). [onUnauthorized] lets the host app
/// trigger its own re-login flow on 401.
class TrafficApiService {
  late String _baseUrl;
  int _serverGeneration = 0;
  final http.Client _client;
  final Future<String?> Function()? tokenProvider;
  final void Function()? onUnauthorized;
  final Duration timeout;

  TrafficApiService({
    required String baseUrl,
    http.Client? client,
    this.tokenProvider,
    this.onUnauthorized,
    this.timeout = const Duration(seconds: 20),
  }) : _client = client ?? http.Client() {
    _baseUrl = baseUrl;
  }

  String get baseUrl => _baseUrl;

  set baseUrl(String value) {
    if (value == _baseUrl) return;
    _baseUrl = value;
    _serverGeneration++;
  }

  Future<TrafficSummary> getSummary() async =>
      TrafficSummary.fromJson(await _get('/api/traffic/summary'));

  Future<PagedResult<NetworkHost>> getHosts({
    int page = 1,
    int pageSize = 50,
  }) async => PagedResult.fromJson(
    await _get('/api/traffic/hosts', {
      'page': '$page',
      'pageSize': '$pageSize',
    }),
    NetworkHost.fromJson,
  );

  Future<PagedResult<TrafficFlow>> getFlows({
    int page = 1,
    int pageSize = 50,
  }) async => PagedResult.fromJson(
    await _get('/api/traffic/flows', {
      'page': '$page',
      'pageSize': '$pageSize',
    }),
    TrafficFlow.fromJson,
  );

  Future<List<TrafficProtocol>> getProtocols() async {
    final body = await _getRaw('/api/traffic/protocols');
    if (body is! List) {
      throw const TrafficApiException(
        TrafficApiErrorKind.invalidResponse,
        'Unexpected response from server.',
      );
    }
    return body
        .whereType<Map<String, dynamic>>()
        .map(TrafficProtocol.fromJson)
        .toList();
  }

  /// Returns health even when backend answers 503 (body carries the details).
  Future<NtopngHealth> getHealth() async {
    try {
      final body = await _getRaw('/api/traffic/health', allowErrorBody: true);
      if (body is Map<String, dynamic>) {
        return NtopngHealth.fromJson(body);
      }
      throw const TrafficApiException(
        TrafficApiErrorKind.invalidResponse,
        'Unexpected response from server.',
      );
    } on TrafficApiException catch (e) {
      if (e.kind == TrafficApiErrorKind.unauthorized) rethrow;
      return NtopngHealth(
        reachable: false,
        authenticated: false,
        status: 'error',
        message: e.message,
      );
    }
  }

  void dispose() => _client.close();

  Future<Map<String, dynamic>> _get(
    String path, [
    Map<String, String>? query,
  ]) async {
    final body = await _getRaw(path, query: query);
    if (body is! Map<String, dynamic>) {
      throw const TrafficApiException(
        TrafficApiErrorKind.invalidResponse,
        'Unexpected response from server.',
      );
    }
    return body;
  }

  Future<dynamic> _getRaw(
    String path, {
    Map<String, String>? query,
    bool allowErrorBody = false,
  }) async {
    final uri = Uri.parse('${baseUrl.replaceAll(RegExp(r'/+$'), '')}$path')
        .replace(queryParameters: query);
    final generation = _serverGeneration;
    final headers = <String, String>{'Accept': 'application/json'};
    final token = await tokenProvider?.call();
    if (token != null && token.isNotEmpty) {
      headers['Authorization'] = 'Bearer $token';
    }

    http.Response res;
    try {
      res = await _client.get(uri, headers: headers).timeout(timeout);
    } on TimeoutException {
      throw const TrafficApiException(
        TrafficApiErrorKind.timeout,
        'The request timed out.',
      );
    } on http.ClientException {
      throw const TrafficApiException(
        TrafficApiErrorKind.network,
        'Cannot reach the server.',
      );
    }

    if (generation != _serverGeneration) {
      throw const TrafficApiException(
        TrafficApiErrorKind.network,
        'The server connection changed. Retry.',
      );
    }

    if (res.statusCode == 401) {
      onUnauthorized?.call();
      throw const TrafficApiException(
        TrafficApiErrorKind.unauthorized,
        'Session expired. Please sign in again.',
        statusCode: 401,
      );
    }
    if (res.statusCode == 403) {
      throw const TrafficApiException(
        TrafficApiErrorKind.unauthorized,
        'You do not have access to traffic data.',
        statusCode: 403,
      );
    }

    dynamic decoded;
    try {
      decoded = res.body.isEmpty
          ? null
          : jsonDecode(utf8.decode(res.bodyBytes));
    } on FormatException {
      throw TrafficApiException(
        TrafficApiErrorKind.invalidResponse,
        'Server returned invalid data.',
        statusCode: res.statusCode,
      );
    }

    if (res.statusCode >= 400 && !allowErrorBody) {
      final msg = decoded is Map && decoded['message'] is String
          ? decoded['message'] as String
          : 'Server error (${res.statusCode}).';
      throw TrafficApiException(
        TrafficApiErrorKind.server,
        msg,
        statusCode: res.statusCode,
      );
    }
    return decoded;
  }
}
