import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:flutter/foundation.dart';
import 'package:http/http.dart' as http;
import 'package:shared_preferences/shared_preferences.dart';

import '../../app/config/app_config.dart';

/// Result of a real request to the selected backend's liveness endpoint.
class ServerTestResult {
  const ServerTestResult.success(this.message) : isSuccess = true;

  const ServerTestResult.failure(this.message) : isSuccess = false;

  final bool isSuccess;
  final String message;
}

abstract interface class ServerUrlStore {
  Future<String?> read();

  Future<void> write(String value);
}

class SharedPreferencesServerUrlStore implements ServerUrlStore {
  static const _key = 'server_connection_url';

  @override
  Future<String?> read() async {
    final preferences = await SharedPreferences.getInstance();
    return preferences.getString(_key);
  }

  @override
  Future<void> write(String value) async {
    final preferences = await SharedPreferences.getInstance();
    await preferences.setString(_key, value);
  }
}

/// One shared, persisted backend address used by REST, SignalR, the login
/// screen, and Settings.
///
/// This controller never stores credentials. When the origin changes the host
/// application signs the session out so a token issued by one server is never
/// presented to another.
class ServerConnectionController extends ChangeNotifier {
  ServerConnectionController({
    ServerUrlStore? store,
    String? initialUrl,
    http.Client? client,
    this.timeout = const Duration(seconds: 8),
  }) : _store = store ?? SharedPreferencesServerUrlStore(),
       _client = client ?? http.Client(),
       _ownsClient = client == null,
       _baseUrl = _initialBaseUrl(initialUrl ?? AppConfig.apiBaseUrl);

  final ServerUrlStore _store;
  final http.Client _client;
  final bool _ownsClient;
  final Duration timeout;

  String _baseUrl;
  bool _loaded = false;
  bool _disposed = false;

  String get baseUrl => _baseUrl;

  bool get isLoaded => _loaded;

  String get origin => originOf(_baseUrl);

  /// Loads the saved address, falling back to the compile-time development
  /// default only when it is valid for this build.
  Future<void> load() async {
    if (_disposed) return;
    try {
      final saved = await _store.read().timeout(const Duration(seconds: 3));
      final candidate = saved?.trim();
      if (candidate != null &&
          candidate.isNotEmpty &&
          validationError(candidate) == null) {
        _baseUrl = normalize(candidate);
      } else {
        final fallback = AppConfig.apiBaseUrl;
        _baseUrl = validationError(fallback) == null ? normalize(fallback) : '';
      }
    } on Exception {
      _baseUrl = validationError(AppConfig.apiBaseUrl) == null
          ? normalize(AppConfig.apiBaseUrl)
          : _baseUrl;
    } finally {
      _loaded = true;
      _notify();
    }
  }

  /// Persists a validated address. The caller is responsible for applying the
  /// new address to live services and for ending a session from another host.
  Future<void> save(String rawUrl) async {
    final error = validationError(rawUrl);
    if (error != null) throw ServerConnectionValidationException(error);

    final normalized = normalize(rawUrl);
    if (normalized == _baseUrl) return;

    await _store.write(normalized);
    if (_disposed) return;
    _baseUrl = normalized;
    _notify();
  }

  /// Calls the real anonymous liveness endpoint of the candidate backend.
  Future<ServerTestResult> test(String rawUrl) async {
    final error = validationError(rawUrl);
    if (error != null) return ServerTestResult.failure(error);

    final normalized = normalize(rawUrl);
    final uri = Uri.tryParse('$normalized/api/health');
    if (uri == null) {
      return const ServerTestResult.failure('Enter a valid server address.');
    }

    try {
      final response = await _client
          .get(uri, headers: const {'Accept': 'application/json'})
          .timeout(timeout);
      if (response.statusCode < 200 || response.statusCode >= 300) {
        return ServerTestResult.failure(
          response.statusCode == 401 || response.statusCode == 403
              ? 'The server rejected the connection test.'
              : 'The server responded with HTTP ${response.statusCode}.',
        );
      }

      dynamic decoded;
      try {
        decoded = jsonDecode(utf8.decode(response.bodyBytes));
      } on FormatException {
        return const ServerTestResult.failure(
          'The address responded, but it is not a NetSentinel backend.',
        );
      }

      if (decoded is Map &&
          decoded['status'] == 'ok' &&
          decoded['service'] == 'NetSentinel.API') {
        return const ServerTestResult.success('Connection verified.');
      }

      return const ServerTestResult.failure(
        'The address responded, but it is not a NetSentinel backend.',
      );
    } on TimeoutException {
      return const ServerTestResult.failure(
        'The server did not respond in time.',
      );
    } on HandshakeException {
      return const ServerTestResult.failure(
        'The server certificate could not be verified.',
      );
    } on SocketException {
      return const ServerTestResult.failure(
        'Unable to reach the server. Check the address and network.',
      );
    } on http.ClientException {
      return const ServerTestResult.failure(
        'Unable to reach the server. Check the address and network.',
      );
    } on Exception {
      return const ServerTestResult.failure(
        'The connection test failed. Check the address and try again.',
      );
    }
  }

  /// Returns null when [rawUrl] is an acceptable backend base URL.
  String? validationError(String rawUrl) => validateUrl(rawUrl);

  /// The single URL policy used by REST, authentication, uploads, downloads,
  /// and SignalR.
  ///
  /// HTTPS is accepted for any valid host. HTTP is accepted only for loopback,
  /// RFC1918 private IPv4, link-local IPv4/IPv6, IPv6 ULA/link-local, and
  /// `.local` names. This is deliberately host-based rather than build-based:
  /// the demo Release APK must reach a DHCP-assigned LAN backend, while an
  /// external HTTP origin is never accepted.
  static String? validateUrl(String rawUrl) {
    final text = rawUrl.trim();
    if (text.isEmpty) return 'Enter the server address.';
    if (text.contains(RegExp(r'\s'))) {
      return 'The server address cannot contain spaces.';
    }

    final uri = Uri.tryParse(text);
    if (uri == null ||
        !uri.hasScheme ||
        !uri.hasAuthority ||
        uri.host.isEmpty) {
      return 'Enter a valid server address.';
    }

    final scheme = uri.scheme.toLowerCase();
    if (scheme != 'http' && scheme != 'https') {
      return 'Use an HTTP or HTTPS address.';
    }
    if (uri.userInfo.isNotEmpty) {
      return 'The server address cannot include credentials.';
    }
    if (uri.hasQuery || uri.hasFragment) {
      return 'Remove the query string or fragment from the server address.';
    }
    if (scheme == 'http' && !isPrivateOrLocalHost(uri.host)) {
      return 'HTTP is only allowed for this device, a private LAN address, '
          'or a .local name. Use HTTPS for external servers.';
    }

    return null;
  }

  /// True only for addresses that cannot be reached as a public Internet host.
  ///
  /// The app still enforces this policy in code; Android's cleartext flag is
  /// platform plumbing for arbitrary DHCP LAN addresses, not the access rule.
  static bool isPrivateOrLocalHost(String rawHost) {
    var host = rawHost.trim().toLowerCase();
    if (host.startsWith('[') && host.endsWith(']')) {
      host = host.substring(1, host.length - 1);
    }
    if (host.isEmpty) return false;
    if (host == 'localhost' || host.endsWith('.localhost')) return true;
    if (host.endsWith('.local')) return true;

    // Uri.host may retain an IPv6 zone identifier; it is still a local link.
    final zoneIndex = host.indexOf('%');
    if (zoneIndex >= 0) host = host.substring(0, zoneIndex);

    final address = InternetAddress.tryParse(host);
    if (address == null) return false;

    final bytes = address.rawAddress;
    if (address.type == InternetAddressType.IPv4 && bytes.length == 4) {
      return _isPrivateIpv4(bytes);
    }
    if (address.type != InternetAddressType.IPv6 || bytes.length != 16) {
      return false;
    }

    // ::1 loopback.
    if (bytes.take(15).every((byte) => byte == 0) && bytes[15] == 1) {
      return true;
    }

    // IPv4-mapped IPv6 (::ffff:a.b.c.d) keeps the IPv4 policy.
    if (bytes.take(10).every((byte) => byte == 0) &&
        bytes[10] == 0xff &&
        bytes[11] == 0xff) {
      return _isPrivateIpv4(bytes.sublist(12));
    }

    // fc00::/7 unique-local and fe80::/10 link-local.
    if ((bytes[0] & 0xfe) == 0xfc) return true;
    if (bytes[0] == 0xfe && (bytes[1] & 0xc0) == 0x80) return true;

    return false;
  }

  static bool _isPrivateIpv4(List<int> bytes) {
    final first = bytes[0];
    final second = bytes[1];
    if (first == 10 || first == 127) return true;
    if (first == 172 && second >= 16 && second <= 31) return true;
    if (first == 192 && second == 168) return true;
    if (first == 169 && second == 254) return true;
    return false;
  }

  static String normalize(String rawUrl) =>
      rawUrl.trim().replaceAll(RegExp(r'/+$'), '');

  static String originOf(String rawUrl) {
    final uri = Uri.tryParse(rawUrl.trim());
    if (uri == null ||
        (uri.scheme != 'http' && uri.scheme != 'https') ||
        uri.host.isEmpty) {
      return '';
    }
    return uri.origin;
  }

  static String _initialBaseUrl(String rawUrl) {
    return validateUrl(rawUrl) == null ? normalize(rawUrl) : '';
  }

  void _notify() {
    if (!_disposed) notifyListeners();
  }

  @override
  void dispose() {
    if (_disposed) return;
    _disposed = true;
    if (_ownsClient) _client.close();
    super.dispose();
  }
}

class ServerConnectionValidationException implements Exception {
  const ServerConnectionValidationException(this.message);

  final String message;

  @override
  String toString() => message;
}
