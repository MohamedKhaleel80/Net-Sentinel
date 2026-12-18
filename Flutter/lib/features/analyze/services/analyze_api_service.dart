import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:http/http.dart' as http;

import '../../../core/network/api_client.dart';
import '../models/analyze_models.dart';

enum AnalyzeApiErrorKind {
  unauthorized,
  forbidden,
  network,
  timeout,
  cancelled,
  server,
  invalidResponse,
}

class AnalyzeApiException implements Exception {
  const AnalyzeApiException(this.kind, this.message, {this.statusCode});

  final AnalyzeApiErrorKind kind;
  final String message;
  final int? statusCode;

  @override
  String toString() => message;
}

class _UploadCancelled implements Exception {
  const _UploadCancelled();
}

class ArtifactUploadTask {
  ArtifactUploadTask();

  late final Future<CaptureArtifact> done;

  VoidCallback? _cancel;

  /// Aborts the HTTP request. The [done] future then completes with an
  /// [AnalyzeApiException] whose kind is
  /// [AnalyzeApiErrorKind.cancelled].
  void cancel() => _cancel?.call();
}

typedef VoidCallback = void Function();

class AnalyzeApiService {
  AnalyzeApiService({
    String? baseUrl,
    ApiClient? api,
    http.Client? client,
    this.tokenProvider,
    this.onUnauthorized,
    this.timeout = const Duration(seconds: 20),
  }) : assert(
         api != null || baseUrl != null,
         'AnalyzeApiService needs a baseUrl or a shared ApiClient.',
       ),
       _api = api,
       _baseUrl = baseUrl ?? api?.baseUrl ?? '',
       _client = client ?? http.Client() {
    if (baseUrl != null && api != null) {
      api.baseUrl = baseUrl;
    }
  }

  final ApiClient? _api;
  late String _baseUrl;
  int _serverGeneration = 0;
  final http.Client _client;
  final Future<String?> Function()? tokenProvider;
  final VoidCallback? onUnauthorized;
  final Duration timeout;

  String get baseUrl => _api?.baseUrl ?? _baseUrl;

  set baseUrl(String value) {
    final api = _api;
    if (api != null) api.baseUrl = value;
    if (value == _baseUrl) return;
    _baseUrl = value;
    _serverGeneration++;
  }

  /// True when requests use the app-wide client including its single
  /// collapsed refresh rotation and session-generation guard.
  bool get usesSharedApi => _api != null;

  void dispose() {
    if (_api == null) _client.close();
  }

  Future<CaptureInterfaceCatalog> getCaptureInterfaces() async =>
      CaptureInterfaceCatalog.fromJson(
        await _json('GET', '/api/capture/interfaces'),
      );

  Future<CaptureJob> startCapture({
    required String interfaceId,
    required int durationSeconds,
    required int maxBytes,
    String? filter,
  }) async => CaptureJob.fromJson(
    await _json(
      'POST',
      '/api/capture/jobs',
      body: {
        'interfaceId': interfaceId,
        'durationSeconds': durationSeconds,
        'maxBytes': maxBytes,
        if (filter != null && filter.trim().isNotEmpty) 'filter': filter.trim(),
      },
    ),
  );

  Future<List<CaptureJob>> getCaptureJobs() async {
    final body = await _send('GET', '/api/capture/jobs');
    return _list(body, CaptureJob.fromJson);
  }

  Future<CaptureJob> getCaptureJob(String id) async =>
      CaptureJob.fromJson(await _json('GET', '/api/capture/jobs/$id'));

  Future<CaptureJob> stopCapture(String id) async =>
      CaptureJob.fromJson(await _json('POST', '/api/capture/jobs/$id/stop'));

  Future<AnalysisCapabilities> getCapabilities() async =>
      AnalysisCapabilities.fromJson(
        await _json('GET', '/api/analysis/capabilities'),
      );

  /// Agent connectivity, heartbeat freshness, Suricata readiness and the
  /// signed-in user's queue counts, reported independently of live capture.
  Future<AnalysisAvailability> getAnalysisAvailability() async =>
      AnalysisAvailability.fromJson(
        await _json('GET', '/api/analysis/availability'),
      );

  Future<List<CaptureArtifact>> getArtifacts() async {
    final body = await _send('GET', '/api/artifacts');
    return _list(body, CaptureArtifact.fromJson);
  }

  Future<PagedResult<CaptureArtifact>> getArtifactsPaged({
    int page = 1,
    int pageSize = 25,
    String? kind,
  }) async {
    final body = await _json(
      'GET',
      _withQuery('/api/artifacts/paged', {
        'page': '$page',
        'pageSize': '$pageSize',
        if (kind != null && kind.isNotEmpty) 'kind': kind,
      }),
    );
    return PagedResult.fromJson(body, CaptureArtifact.fromJson);
  }

  Future<CaptureArtifact> getArtifact(String id) async =>
      CaptureArtifact.fromJson(await _json('GET', '/api/artifacts/$id'));

  Future<void> deleteArtifact(String id) async {
    await _send('DELETE', '/api/artifacts/$id');
  }

  Future<AnalysisJob> startAnalysis(String artifactId) async =>
      AnalysisJob.fromJson(
        await _json(
          'POST',
          '/api/analysis/jobs',
          body: {'artifactId': artifactId},
        ),
      );

  Future<List<AnalysisJob>> getAnalysisJobs() async {
    final body = await _send('GET', '/api/analysis/jobs');
    return _list(body, AnalysisJob.fromJson);
  }

  Future<PagedResult<AnalysisJob>> getAnalysisJobsPaged({
    int page = 1,
    int pageSize = 25,
    String? status,
    String? artifactId,
  }) async {
    final body = await _json(
      'GET',
      _withQuery('/api/analysis/jobs/paged', {
        'page': '$page',
        'pageSize': '$pageSize',
        if (status != null && status.isNotEmpty) 'status': status,
        if (artifactId != null && artifactId.isNotEmpty)
          'artifactId': artifactId,
      }),
    );
    return PagedResult.fromJson(body, AnalysisJob.fromJson);
  }

  Future<AnalysisJob> getAnalysisJob(String id) async =>
      AnalysisJob.fromJson(await _json('GET', '/api/analysis/jobs/$id'));

  Future<AnalysisJob> cancelAnalysis(String id) async => AnalysisJob.fromJson(
    await _json('POST', '/api/analysis/jobs/$id/cancel'),
  );

  /// Streams the selected capture to the backend with real byte progress.
  /// Cancelling closes this upload's dedicated HTTP client and aborts the
  /// multipart request without affecting other API calls.
  ///
  /// With a shared [ApiClient] the upload uses the same backend URI,
  /// authorization header and session generation as JSON calls, and performs
  /// at most one refresh-and-retry on 401/403. The upload itself has no short
  /// request timeout because a large PCAP may legitimately take minutes.
  ArtifactUploadTask uploadArtifact(
    File file, {
    void Function(int sent, int total)? onProgress,
  }) {
    final task = ArtifactUploadTask();
    final client = http.Client();
    var cancelled = false;

    task._cancel = () {
      if (cancelled) return;
      cancelled = true;
      client.close();
    };

    task.done = () async {
      try {
        final length = await file.length();
        var refreshed = false;

        while (true) {
          if (cancelled) throw const _UploadCancelled();
          final generation = _api?.serverGeneration ?? _serverGeneration;
          final uri =
              _api?.resolveBackendUri('/api/artifacts') ??
              _uri('/api/artifacts');
          final headers = _api != null
              ? await _api.authorizationHeaders()
              : await _authHeaders();
          final request = http.MultipartRequest('POST', uri)
            ..headers.addAll(headers);

          var sent = 0;
          final source = file.openRead().transform(
            StreamTransformer<List<int>, List<int>>.fromHandlers(
              handleData: (data, sink) {
                if (cancelled) {
                  sink.addError(const _UploadCancelled());
                  return;
                }
                sent += data.length;
                onProgress?.call(sent, length);
                sink.add(data);
              },
            ),
          );

          request.files.add(
            http.MultipartFile(
              'file',
              http.ByteStream(source),
              length,
              filename: file.uri.pathSegments.isEmpty
                  ? 'capture.pcap'
                  : file.uri.pathSegments.last,
            ),
          );

          final streamed = await client.send(request);
          final response = await http.Response.fromStream(streamed);

          final currentGeneration = _api?.serverGeneration ?? _serverGeneration;
          if (generation != currentGeneration) {
            throw const AnalyzeApiException(
              AnalyzeApiErrorKind.network,
              'The server connection changed. Retry the upload.',
            );
          }

          if ((response.statusCode == 401 || response.statusCode == 403) &&
              !refreshed &&
              _api != null) {
            final api = _api;
            final refreshedOk = await api.refreshSession(
              expireOnFailure: response.statusCode == 401,
            );
            if (refreshedOk) {
              refreshed = true;
              continue;
            }
            if (response.statusCode == 401) {
              throw const AnalyzeApiException(
                AnalyzeApiErrorKind.unauthorized,
                'Your session expired. Please sign in again.',
                statusCode: 401,
              );
            }
          }

          _ensureAuthorized(response);
          if (response.statusCode < 200 || response.statusCode >= 300) {
            throw _errorFrom(response);
          }
          final decoded = _decode(response);
          if (decoded is! Map<String, dynamic>) {
            throw const AnalyzeApiException(
              AnalyzeApiErrorKind.invalidResponse,
              'The upload response did not match the API contract.',
            );
          }
          return CaptureArtifact.fromJson(decoded);
        }
      } on _UploadCancelled {
        throw const AnalyzeApiException(
          AnalyzeApiErrorKind.cancelled,
          'Upload cancelled.',
        );
      } on ApiException catch (error) {
        throw _mapApiException(error);
      } on http.ClientException {
        if (cancelled) {
          throw const AnalyzeApiException(
            AnalyzeApiErrorKind.cancelled,
            'Upload cancelled.',
          );
        }
        throw const AnalyzeApiException(
          AnalyzeApiErrorKind.network,
          'The upload lost its connection to the backend.',
        );
      } finally {
        client.close();
      }
    }();

    // Handle the future when the caller does not attach a listener itself.
    unawaited(
      task.done.catchError(
        (Object _) => CaptureArtifact(
          id: '',
          kind: 'Capture',
          fileName: '',
          sizeBytes: 0,
          sha256: '',
        ),
      ),
    );

    return task;
  }

  Future<Map<String, dynamic>> _json(
    String method,
    String path, {
    Object? body,
  }) async {
    final decoded = await _send(method, path, body: body);
    if (decoded is! Map<String, dynamic>) {
      throw const AnalyzeApiException(
        AnalyzeApiErrorKind.invalidResponse,
        'The server response did not match the API contract.',
      );
    }
    return decoded;
  }

  Future<dynamic> _send(String method, String path, {Object? body}) async {
    final api = _api;
    if (api != null) {
      try {
        return switch (method) {
          'GET' => await api.get(path),
          'POST' => await api.post(path, body: body),
          'PUT' => await api.put(path, body: body),
          'DELETE' => await api.delete(path),
          _ => throw const AnalyzeApiException(
            AnalyzeApiErrorKind.server,
            'Unsupported request method.',
          ),
        };
      } on ApiException catch (error) {
        throw _mapApiException(error);
      }
    }

    final generation = _serverGeneration;
    final headers = await _authHeaders();
    if (body != null) headers['Content-Type'] = 'application/json';

    http.Response response;
    try {
      final request = http.Request(method, _uri(path))..headers.addAll(headers);
      if (body != null) request.body = jsonEncode(body);
      response = await http.Response.fromStream(
        await _client.send(request).timeout(timeout),
      ).timeout(timeout);
    } on TimeoutException {
      throw const AnalyzeApiException(
        AnalyzeApiErrorKind.timeout,
        'The backend took too long to respond.',
      );
    } on http.ClientException {
      throw const AnalyzeApiException(
        AnalyzeApiErrorKind.network,
        'Unable to reach the backend. Check the API address and connection.',
      );
    }

    if (generation != _serverGeneration) {
      throw const AnalyzeApiException(
        AnalyzeApiErrorKind.network,
        'The server connection changed. Retry the request.',
      );
    }

    _ensureAuthorized(response);
    if (response.statusCode < 200 || response.statusCode >= 300) {
      throw _errorFrom(response);
    }
    return _decode(response);
  }

  AnalyzeApiException _mapApiException(ApiException error) {
    final status = error.statusCode;
    final kind = switch (error.code) {
      'configuration' ||
      'network' ||
      'server_changed' => AnalyzeApiErrorKind.network,
      'timeout' => AnalyzeApiErrorKind.timeout,
      'unauthorized' => AnalyzeApiErrorKind.unauthorized,
      _ when status == 401 => AnalyzeApiErrorKind.unauthorized,
      _ when status == 403 => AnalyzeApiErrorKind.forbidden,
      _ => AnalyzeApiErrorKind.server,
    };
    return AnalyzeApiException(
      kind,
      error.message,
      statusCode: error.statusCode,
    );
  }

  Future<Map<String, String>> _authHeaders() async {
    final headers = <String, String>{'Accept': 'application/json'};
    final token = await tokenProvider?.call();
    if (token != null && token.isNotEmpty) {
      headers['Authorization'] = 'Bearer $token';
    }
    return headers;
  }

  void _ensureAuthorized(http.Response response) {
    if (response.statusCode == 401 && _api == null) {
      onUnauthorized?.call();
      throw const AnalyzeApiException(
        AnalyzeApiErrorKind.unauthorized,
        'Your session expired. Please sign in again.',
        statusCode: 401,
      );
    }
  }

  AnalyzeApiException _errorFrom(http.Response response) {
    final message = _messageFrom(response);
    if (response.statusCode == 403) {
      return AnalyzeApiException(
        AnalyzeApiErrorKind.forbidden,
        message ?? 'Only administrators and security analysts can change capture or analysis data.',
        statusCode: 403,
      );
    }
    if (response.statusCode == 401) {
      return AnalyzeApiException(
        AnalyzeApiErrorKind.unauthorized,
        message ?? 'Your session expired. Please sign in again.',
        statusCode: 401,
      );
    }
    return AnalyzeApiException(
      response.statusCode >= 500
          ? AnalyzeApiErrorKind.server
          : AnalyzeApiErrorKind.server,
      message ?? 'The request failed (HTTP ${response.statusCode}).',
      statusCode: response.statusCode,
    );
  }

  String? _messageFrom(http.Response response) {
    try {
      final decoded = jsonDecode(utf8.decode(response.bodyBytes));
      if (decoded is Map && decoded['message'] is String) {
        return decoded['message'] as String;
      }
    } on FormatException {
      // Fall through to the generic status message.
    }
    return null;
  }

  dynamic _decode(http.Response response) {
    if (response.statusCode == 204 || response.bodyBytes.isEmpty) return null;
    try {
      return jsonDecode(utf8.decode(response.bodyBytes));
    } on FormatException {
      throw AnalyzeApiException(
        AnalyzeApiErrorKind.invalidResponse,
        'The server returned an unreadable response.',
        statusCode: response.statusCode,
      );
    }
  }

  List<T> _list<T>(dynamic body, T Function(Map<String, dynamic>) build) {
    if (body is! List) {
      throw const AnalyzeApiException(
        AnalyzeApiErrorKind.invalidResponse,
        'The server response did not match the API contract.',
      );
    }
    return body
        .whereType<Map<String, dynamic>>()
        .map(build)
        .toList(growable: false);
  }

  String _withQuery(String path, Map<String, String> query) {
    final values = query.entries
        .where((entry) => entry.value.isNotEmpty)
        .toList(growable: false);
    if (values.isEmpty) return path;
    final encoded = values
        .map(
          (entry) =>
              '${Uri.encodeQueryComponent(entry.key)}='
              '${Uri.encodeQueryComponent(entry.value)}',
        )
        .join('&');
    return '$path?$encoded';
  }

  Uri _uri(String path) =>
      Uri.parse('${baseUrl.trim().replaceAll(RegExp(r'/+$'), '')}$path');
}
