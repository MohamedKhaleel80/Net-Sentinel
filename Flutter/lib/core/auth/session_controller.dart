import 'dart:convert';

import 'package:flutter/foundation.dart';

import '../network/api_client.dart';
import 'token_storage.dart';

class SessionController extends ChangeNotifier {
  SessionController({required this.api, required this.tokenStorage});

  final ApiClient api;
  final TokenStorage tokenStorage;
  bool isReady = false;
  Map<String, dynamic>? user;
  bool _isAuthenticated = false;
  String? _notice;

  bool get isAuthenticated => _isAuthenticated;
  bool get isApiConfigured => api.baseUrl.trim().isNotEmpty;

  /// User-facing message shown on the login route, for example after an
  /// authenticated request is rejected because the session expired.
  String? get notice => _notice;

  Future<void> initialize() async {
    try {
      final accessToken = await tokenStorage.read('access_token');
      if (accessToken != null && accessToken.isNotEmpty) {
        final currentOrigin = _originOf(api.baseUrl);
        if (currentOrigin.isEmpty) {
          // With no configured backend there is no host to bind the token to.
          // Discard it instead of restoring a cached identity that could later
          // be presented to an unrelated server once an address is selected.
          await tokenStorage.clear();
          user = null;
          _isAuthenticated = false;
          _notice =
              'No server is configured. Set the server address to sign in.';
          return;
        }
        final tokenOrigin = await tokenStorage.read('server_origin');
        if (tokenOrigin != null &&
            tokenOrigin.isNotEmpty &&
            tokenOrigin != currentOrigin) {
          // A token issued by one host must never be presented to another.
          await tokenStorage.clear();
          _notice = 'The server address changed. Sign in again on the selected server.';
          return;
        }
        if (currentOrigin.isNotEmpty &&
            (tokenOrigin == null || tokenOrigin.isEmpty)) {
          await tokenStorage.write('server_origin', currentOrigin);
        }

        final storedUser = await tokenStorage.read('user');
        Map<String, dynamic>? cachedUser;
        if (storedUser != null) {
          try {
            final decoded = jsonDecode(storedUser);
            if (decoded is Map<String, dynamic>) {
              cachedUser = _withTokenRoles(
                Map<String, dynamic>.from(decoded),
                accessToken,
              );
            }
          } on FormatException {
            cachedUser = null;
          }
        }

        try {
          // Validate the persisted token and pick up the current role set.
          final result = await api.get('/api/v1/users/me');
          if (result is Map<String, dynamic>) {
            user = _withTokenRoles({
              ...result,
              'name': result['displayName'] ?? result['name'],
            }, await tokenStorage.read('access_token') ?? accessToken);
            await tokenStorage.write('user', jsonEncode(user));
            _isAuthenticated = true;
          } else {
            throw const ApiException(
              'The current-user response is invalid.',
              code: 'invalid_response',
            );
          }
        } on ApiException catch (error) {
          if (error.statusCode == 401) {
            await tokenStorage.clear();
            user = null;
            _isAuthenticated = false;
            _notice = 'Your session expired. Please sign in again.';
          } else {
            // Keep the cached identity for transient network failures; the
            // next protected request will still enforce token validity.
            user = cachedUser;
            _isAuthenticated = cachedUser != null;
          }
        } on Exception {
          user = cachedUser;
          _isAuthenticated = cachedUser != null;
        }
      }
    } on Exception {
      // A storage or startup failure must never leave the splash gate stuck.
      user = null;
      _isAuthenticated = false;
    } finally {
      isReady = true;
      notifyListeners();
    }
  }

  Future<void> login({required String email, required String password}) async {
    final result = await api.post(
      '/api/v1/auth/login',
      body: {'email': email.trim(), 'password': password},
    );
    await _acceptAuthentication(result);
  }

  Future<void> register({
    required String displayName,
    required String email,
    required String password,
  }) async {
    final result = await api.post(
      '/api/v1/auth/register',
      body: {
        'displayName': displayName.trim(),
        'email': email.trim(),
        'password': password,
      },
    );
    await _acceptAuthentication(result);
  }

  Future<void> _acceptAuthentication(dynamic result) async {
    if (result is! Map<String, dynamic>) {
      throw const ApiException('The authentication response is invalid.');
    }
    final accessToken = result['accessToken'];
    final account = _withTokenRoles(
      result['user'] is Map<String, dynamic>
          ? Map<String, dynamic>.from(result['user'] as Map<String, dynamic>)
          : <String, dynamic>{
              'id': result['userId'],
              'name': result['displayName'],
              'email': result['email'],
            },
      accessToken,
    );
    if (accessToken is! String ||
        accessToken.isEmpty ||
        account['id'] == null ||
        account['email'] == null) {
      throw const ApiException(
        'The authentication response is missing account data.',
      );
    }
    await tokenStorage.write('access_token', accessToken);
    final refreshToken = result['refreshToken'];
    if (refreshToken is String && refreshToken.isNotEmpty) {
      await tokenStorage.write('refresh_token', refreshToken);
    } else {
      await tokenStorage.clear();
      await tokenStorage.write('access_token', accessToken);
    }
    await tokenStorage.write('user', jsonEncode(account));
    final origin = _originOf(api.baseUrl);
    if (origin.isNotEmpty) {
      await tokenStorage.write('server_origin', origin);
    }
    user = account;
    _isAuthenticated = true;
    _notice = null;
    notifyListeners();
  }

  /// Extracts the scheme/host/port used to bind stored credentials to a host.
  String _originOf(String rawUrl) {
    final uri = Uri.tryParse(rawUrl.trim());
    if (uri == null ||
        (uri.scheme != 'http' && uri.scheme != 'https') ||
        uri.host.isEmpty) {
      return '';
    }
    return uri.origin;
  }

  Map<String, dynamic> _withTokenRoles(
    Map<String, dynamic> account,
    String accessToken,
  ) {
    final parts = accessToken.split('.');
    if (parts.length != 3) return account;

    try {
      final payload = jsonDecode(
        utf8.decode(base64Url.decode(base64Url.normalize(parts[1]))),
      );
      if (payload is! Map<String, dynamic>) return account;

      final claims =
          payload['role'] ??
          payload['roles'] ??
          payload['http://schemas.microsoft.com/ws/2008/06/identity/claims/role'];
      final roles = claims is String
          ? <String>[claims]
          : claims is List
          ? claims.whereType<String>().toList()
          : <String>[];
      if (roles.isEmpty) return account;

      return {...account, 'role': roles.first, 'roles': roles};
    } on FormatException {
      return account;
    }
  }

  /// Re-reads the current access token after a silent refresh and updates the
  /// role claims used by navigation. A role change is reflected immediately
  /// without requiring the user to restart the application.
  Future<void> refreshIdentityFromToken() async {
    final current = user;
    if (current == null) return;

    final accessToken = await tokenStorage.read('access_token');
    if (accessToken == null || accessToken.isEmpty) return;

    final updated = _withTokenRoles(current, accessToken);
    final previousRoles = _rolesOf(current);
    final nextRoles = _rolesOf(updated);

    user = updated;
    await tokenStorage.write('user', jsonEncode(updated));

    if (previousRoles.length != nextRoles.length ||
        !previousRoles.every(nextRoles.contains)) {
      notifyListeners();
    }
  }

  List<String> _rolesOf(Map<String, dynamic> account) {
    final roles = account['roles'];
    if (roles is List) return roles.whereType<String>().toList(growable: false);
    final role = account['role'];
    return role is String && role.isNotEmpty ? [role] : const [];
  }

  Future<void> requestPasswordReset({required String email}) async {
    throw const ApiException(
      'Password recovery is not available in the connected backend.',
    );
  }

  /// Persists a display-name change through the authenticated profile
  /// endpoint and refreshes the cached account used by the UI.
  Future<void> updateDisplayName(String displayName) async {
    final name = displayName.trim();
    if (name.isEmpty) {
      throw const ApiException('Display name is required.');
    }
    if (name.length > 100) {
      throw const ApiException('Use 100 characters or fewer.');
    }

    final result = await api.put(
      '/api/v1/users/me',
      body: {'displayName': name},
    );
    if (result is! Map<String, dynamic>) {
      throw const ApiException(
        'The profile response did not match the API contract.',
      );
    }

    final current = user ?? <String, dynamic>{};
    final updatedName = result['displayName'] is String
        ? result['displayName'] as String
        : name;
    final updated = <String, dynamic>{
      ...current,
      ...result,
      'name': updatedName,
      'displayName': updatedName,
    };

    user = updated;
    await tokenStorage.write('user', jsonEncode(updated));
    notifyListeners();
  }

  /// Changes the password through ASP.NET Core Identity. The caller signs the
  /// session out afterwards because the backend revokes refresh tokens.
  Future<void> changePassword({
    required String currentPassword,
    required String newPassword,
  }) async {
    await api.post(
      '/api/v1/users/me/password',
      body: {'currentPassword': currentPassword, 'newPassword': newPassword},
    );
  }

  Future<void> logout() => signOut();

  Future<void> signOut({String? notice}) async {
    await tokenStorage.clear();
    _isAuthenticated = false;
    user = null;
    _notice = notice;
    notifyListeners();
  }

  Future<void> expire({bool expired = true}) => signOut(
    notice: expired ? 'Your session expired. Please sign in again.' : null,
  );
}
