import 'dart:async';
import 'dart:convert';

import 'package:http/http.dart' as http;

import '../auth/token_storage.dart';

class ApiException implements Exception {
  const ApiException(this.message, {this.statusCode, this.code});

  final String message;
  final int? statusCode;
  final String? code;

  @override
  String toString() => message;
}

class ApiClient {
  ApiClient({
    required String baseUrl,
    required this.tokenStorage,
    http.Client? client,
    this.onSessionExpired,
  }) : _client = client ?? http.Client() {
    _baseUrl = baseUrl;
  }

  late String _baseUrl;
  int _serverGeneration = 0;
  final TokenStorage tokenStorage;
  final http.Client _client;
  final Duration timeout = const Duration(seconds: 12);
  Future<bool>? _refreshTask;
  void Function()? onSessionExpired;
  Future<void> Function()? onSessionRefreshed;

  String get baseUrl => _baseUrl;

  /// Exposed so feature services built on this client can reject responses
  /// that belong to a previous backend address.
  int get serverGeneration => _serverGeneration;

  /// Changes the backend used by subsequent requests. In-flight responses
  /// from the previous server are rejected instead of being applied.
  set baseUrl(String value) {
    if (value == _baseUrl) return;
    _baseUrl = value;
    _serverGeneration++;
  }

  Future<String?> readAccessToken() => tokenStorage.read('access_token');

  /// Resolves an API path against the configured backend using the same
  /// validation and legacy `/api/v1` mapping as [get]/[post]/[put]/[delete].
  Uri resolveBackendUri(String path) {
    if (baseUrl.trim().isEmpty) {
      throw const ApiException(
        'The API server is not configured. Open Server Connection and set the backend address.',
        code: 'configuration',
      );
    }
    final uri = Uri.tryParse(
      '${baseUrl.trim().replaceFirst(RegExp(r'/$'), '')}${_backendPath(path)}',
    );
    if (uri == null || !uri.hasAuthority || !uri.hasScheme) {
      throw const ApiException(
        'The API server address is invalid. Check Server Connection.',
        code: 'configuration',
      );
    }
    return uri;
  }

  Future<Map<String, String>> authorizationHeaders({
    bool jsonBody = false,
  }) async {
    final accessToken = await readAccessToken();
    return <String, String>{
      'Accept': 'application/json',
      if (jsonBody) 'Content-Type': 'application/json',
      if (accessToken != null && accessToken.isNotEmpty)
        'Authorization': 'Bearer $accessToken',
    };
  }

  /// Reuses the single collapsed refresh rotation. When the refresh token is
  /// missing or rejected, the session is cleared and [onSessionExpired] fires
  /// unless [expireOnFailure] is false (used for an optional 403 re-check).
  Future<bool> refreshSession({bool expireOnFailure = true}) async {
    final refreshed = await _refreshSession();
    if (refreshed) {
      await onSessionRefreshed?.call();
    } else if (expireOnFailure) {
      await tokenStorage.clear();
      onSessionExpired?.call();
    }
    return refreshed;
  }

  Future<dynamic> get(String path) => _request('GET', path);
  Future<dynamic> post(String path, {Object? body}) =>
      _request('POST', path, body: body);
  Future<dynamic> put(String path, {Object? body}) =>
      _request('PUT', path, body: body);
  Future<dynamic> delete(String path) => _request('DELETE', path);

  /// Canonical IDS aggregate status (sensor heartbeat freshness, engine and
  /// capture reports, queue counters). Authenticated user JWT required.
  Future<Map<String, dynamic>> getIdsStatus() async {
    final result = await get('/api/v1/ids/status');
    if (result is Map<String, dynamic>) return result;
    throw const ApiException(
      'The IDS status response did not match the API contract.',
    );
  }

  /// Registered sensors, newest heartbeat reports included.
  Future<List<Map<String, dynamic>>> getIdsSensors() async {
    final result = await get('/api/v1/ids/sensors');
    if (result is List) {
      return result.whereType<Map<String, dynamic>>().toList(growable: false);
    }
    throw const ApiException(
      'The IDS sensors response did not match the API contract.',
    );
  }

  /// Requests a capture interface that the Agent already reported. The
  /// backend records intent only; the Agent validates and applies it.
  Future<Map<String, dynamic>> selectIdsSensorInterface({
    required String sensorId,
    required String interfaceId,
  }) async {
    final result = await put(
      '/api/v1/ids/sensors/${Uri.encodeComponent(sensorId)}/interface',
      body: {'interfaceId': interfaceId},
    );
    if (result is Map<String, dynamic>) return result;
    throw const ApiException(
      'The IDS interface selection response did not match the API contract.',
    );
  }

  Future<dynamic> _request(
    String method,
    String path, {
    Object? body,
    bool retryAfterRefresh = true,
  }) async {
    if (baseUrl.trim().isEmpty) {
      throw const ApiException(
        'The API server is not configured. Open Server Connection and set the backend address.',
        code: 'configuration',
      );
    }
    final uri = Uri.tryParse(
      '${baseUrl.trim().replaceFirst(RegExp(r'/$'), '')}${_backendPath(path)}',
    );
    if (uri == null || !uri.hasAuthority || !uri.hasScheme) {
      throw const ApiException(
        'The API server address is invalid. Check Server Connection.',
        code: 'configuration',
      );
    }

    final generation = _serverGeneration;
    final accessToken = await tokenStorage.read('access_token');
    final headers = <String, String>{
      'Accept': 'application/json',
      if (body != null) 'Content-Type': 'application/json',
      if (accessToken != null && accessToken.isNotEmpty)
        'Authorization': 'Bearer $accessToken',
    };
    http.Response response;
    try {
      final request = http.Request(method, uri)..headers.addAll(headers);
      if (body != null) request.body = jsonEncode(body);
      response = await http.Response.fromStream(
        await _client.send(request).timeout(timeout),
      ).timeout(timeout);
    } on TimeoutException {
      throw const ApiException(
        'The server took too long to respond. Check your connection and retry.',
        code: 'timeout',
      );
    } on http.ClientException {
      throw ApiException(
        'Unable to reach the API server at ${uri.origin}. Check the server address and network access.',
        code: 'network',
      );
    }

    if (generation != _serverGeneration) {
      throw const ApiException(
        'The server connection changed. Retry the request.',
        code: 'server_changed',
      );
    }

    final isLoginOrRefresh =
        path.endsWith('/auth/login') || path.endsWith('/auth/refresh');
    if (response.statusCode == 401 && retryAfterRefresh && !isLoginOrRefresh) {
      if (await _refreshSession()) {
        await onSessionRefreshed?.call();
        return _request(method, path, body: body, retryAfterRefresh: false);
      }
      await tokenStorage.clear();
      onSessionExpired?.call();
      throw const ApiException(
        'Your session has expired. Please sign in again.',
        statusCode: 401,
        code: 'unauthorized',
      );
    }

    // A role granted while the app is running is only present in a newly
    // issued access token. Try one safe refresh before surfacing a 403.
    if (response.statusCode == 403 && retryAfterRefresh && !isLoginOrRefresh) {
      if (await _refreshSession()) {
        await onSessionRefreshed?.call();
        return _request(method, path, body: body, retryAfterRefresh: false);
      }
    }

    return _decodeResponse(response);
  }

  Future<bool> _refreshSession() {
    // Collapse concurrent 401 responses onto a single refresh-token rotation.
    final existing = _refreshTask;
    if (existing != null) return existing;
    final task = _refreshSessionCore();
    _refreshTask = task;
    return task.whenComplete(() {
      if (identical(_refreshTask, task)) _refreshTask = null;
    });
  }

  Future<bool> _refreshSessionCore() async {
    final refreshToken = await tokenStorage.read('refresh_token');
    if (refreshToken == null || refreshToken.isEmpty) return false;
    try {
      final uri = Uri.parse(
        '${baseUrl.trim().replaceFirst(RegExp(r'/$'), '')}${_backendPath('/api/v1/auth/refresh')}',
      );
      final response = await _client
          .post(
            uri,
            headers: const {
              'Accept': 'application/json',
              'Content-Type': 'application/json',
            },
            body: jsonEncode({'refreshToken': refreshToken}),
          )
          .timeout(timeout);
      if (response.statusCode < 200 || response.statusCode >= 300) return false;
      final data = _decodeResponse(response);
      if (data is! Map<String, dynamic>) return false;
      final accessToken = data['accessToken'] as String?;
      if (accessToken == null || accessToken.isEmpty) return false;
      await tokenStorage.write('access_token', accessToken);
      await tokenStorage.write(
        'refresh_token',
        data['refreshToken'] as String? ?? refreshToken,
      );
      return true;
    } on Exception {
      return false;
    }
  }

  String _backendPath(String path) =>
      path.replaceFirst(RegExp(r'^/api/v1(?=/)'), '/api');

  dynamic _decodeResponse(http.Response response) {
    if (response.statusCode == 204 || response.body.isEmpty) return null;
    dynamic data;
    try {
      data = jsonDecode(response.body);
    } on FormatException {
      if (response.statusCode >= 200 && response.statusCode < 300) {
        return response.body;
      }
      throw ApiException(
        'The server returned an unreadable response (${response.statusCode}).',
        statusCode: response.statusCode,
      );
    }
    if (data is Map<String, dynamic>) {
      if (data['success'] == false ||
          response.statusCode < 200 ||
          response.statusCode >= 300) {
        throw ApiException(
          _errorMessage(data) ?? _httpErrorMessage(response.statusCode),
          statusCode: response.statusCode,
          code: data['errorCode'] as String?,
        );
      }
      return data.containsKey('data') ? data['data'] : data;
    }
    if (response.statusCode < 200 || response.statusCode >= 300) {
      throw ApiException(
        _httpErrorMessage(response.statusCode),
        statusCode: response.statusCode,
      );
    }
    return data;
  }

  String? _errorMessage(Map<String, dynamic> data) {
    final message = data['message'] ?? data['detail'] ?? data['title'];
    if (message is String && message.trim().isNotEmpty) return message;

    final errors = data['errors'];
    if (errors is Map) {
      final messages = <String>[];
      for (final value in errors.values) {
        if (value is List) {
          messages.addAll(value.whereType<String>());
        } else if (value is String) {
          messages.add(value);
        }
      }
      if (messages.isNotEmpty) return messages.join(' ');
    }
    return null;
  }

  String _httpErrorMessage(int statusCode) => switch (statusCode) {
    400 => 'The request could not be validated.',
    401 => 'Your session has expired. Please sign in again.',
    403 => 'You do not have permission to perform this action.',
    404 => 'The requested information was not found.',
    409 => 'This action conflicts with the current server state.',
    422 => 'Some submitted information is invalid.',
    429 => 'Too many requests. Please wait and retry.',
    500 => 'The server encountered an error.',
    503 => 'The security service is temporarily unavailable.',
    _ => 'The request failed (HTTP $statusCode).',
  };
}
