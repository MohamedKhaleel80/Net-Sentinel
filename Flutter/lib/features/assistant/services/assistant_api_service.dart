import 'dart:async';
import 'dart:convert';

import 'package:http/http.dart' as http;

import '../models/assistant_models.dart';

class AssistantApiException implements Exception {
  const AssistantApiException(this.message, {this.statusCode, this.code});

  final String message;
  final int? statusCode;
  final String? code;

  @override
  String toString() => message;
}

/// Calls the backend assistant. Provider credentials never reach the app; the
/// backend decides whether Gemini or Ollama is configured and answers only
/// through its allowlisted read-only tools.
class AssistantApiService {
  AssistantApiService({
    required String baseUrl,
    http.Client? client,
    this.tokenProvider,
    this.onUnauthorized,
    this.timeout = const Duration(seconds: 90),
  }) : _client = client ?? http.Client() {
    _baseUrl = baseUrl;
  }

  late String _baseUrl;
  int _serverGeneration = 0;
  final http.Client _client;
  final Future<String?> Function()? tokenProvider;
  final void Function()? onUnauthorized;
  final Duration timeout;

  String get baseUrl => _baseUrl;

  set baseUrl(String value) {
    if (value == _baseUrl) return;
    _baseUrl = value;
    _serverGeneration++;
  }

  void dispose() => _client.close();

  Future<AssistantCapabilities> getCapabilities() async {
    final decoded = await _send('GET', '/api/assistant/capabilities');
    if (decoded is! Map<String, dynamic>) {
      throw const AssistantApiException(
        'The assistant capabilities response did not match the API contract.',
      );
    }
    return AssistantCapabilities.fromJson(decoded);
  }

  Future<AssistantAnswer> ask({
    required String message,
    required List<AssistantTurn> history,
  }) async {
    final decoded = await _send(
      'POST',
      '/api/assistant/chat',
      body: {
        'message': message,
        'history': history.map((turn) => turn.toJson()).toList(),
      },
    );
    if (decoded is! Map<String, dynamic>) {
      throw const AssistantApiException(
        'The assistant response did not match the API contract.',
      );
    }
    return AssistantAnswer.fromJson(decoded);
  }

  Future<dynamic> _send(String method, String path, {Object? body}) async {
    final generation = _serverGeneration;
    final uri = Uri.parse(
      '${baseUrl.trim().replaceAll(RegExp(r'/+$'), '')}$path',
    );
    final headers = <String, String>{'Accept': 'application/json'};
    final token = await tokenProvider?.call();
    if (token != null && token.isNotEmpty) {
      headers['Authorization'] = 'Bearer $token';
    }
    if (body != null) headers['Content-Type'] = 'application/json';

    http.Response response;
    try {
      final request = http.Request(method, uri)..headers.addAll(headers);
      if (body != null) request.body = jsonEncode(body);
      response = await http.Response.fromStream(
        await _client.send(request).timeout(timeout),
      ).timeout(timeout);
    } on TimeoutException {
      throw const AssistantApiException(
        'The assistant took too long to answer. Try a shorter question.',
        code: 'timeout',
      );
    } on http.ClientException {
      throw const AssistantApiException(
        'Unable to reach the assistant endpoint. Check the API connection.',
        code: 'network',
      );
    }

    if (generation != _serverGeneration) {
      throw const AssistantApiException(
        'The server connection changed. Retry the question.',
        code: 'server_changed',
      );
    }

    dynamic decoded;
    try {
      decoded = response.bodyBytes.isEmpty
          ? null
          : jsonDecode(utf8.decode(response.bodyBytes));
    } on FormatException {
      throw AssistantApiException(
        'The assistant returned an unreadable response.',
        statusCode: response.statusCode,
      );
    }

    if (response.statusCode == 401) {
      onUnauthorized?.call();
      throw const AssistantApiException(
        'Your session expired. Please sign in again.',
        statusCode: 401,
        code: 'unauthorized',
      );
    }

    if (response.statusCode < 200 || response.statusCode >= 300) {
      final message = decoded is Map && decoded['message'] is String
          ? decoded['message'] as String
          : 'The assistant request failed (HTTP ${response.statusCode}).';
      throw AssistantApiException(
        message,
        statusCode: response.statusCode,
        code: response.statusCode == 503
            ? 'not_configured'
            : response.statusCode == 502
            ? 'provider'
            : null,
      );
    }

    return decoded;
  }
}
