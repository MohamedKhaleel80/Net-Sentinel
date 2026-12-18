import 'dart:async';

import 'package:flutter/material.dart';
import 'package:go_router/go_router.dart';

import '../core/auth/session_controller.dart';
import '../core/auth/token_storage.dart';
import '../core/network/alert_hub_service.dart';
import '../core/network/api_client.dart';
import '../core/network/server_connection.dart';
import '../core/theme/app_theme.dart';
import '../core/theme/theme_controller.dart';
import '../core/widgets/app_background.dart';
import '../features/analyze/services/analyze_api_service.dart';
import '../features/assistant/services/assistant_api_service.dart';
import '../features/auth/presentation/login_screen.dart';
import '../features/dashboard/presentation/live_monitoring_page.dart';
import '../features/home/settings/home_gauge_settings.dart';
import '../features/splash/splash_page.dart';
import '../features/traffic/pages/live_flows_page.dart';
import '../features/traffic/pages/network_hosts_page.dart';
import '../features/traffic/services/traffic_api_service.dart';
import '../features/workspace/presentation/workspace_shell.dart';

class NetSentinelApp extends StatefulWidget {
  const NetSentinelApp({
    super.key,
    this.api,
    this.tokenStorage,
    this.alertHub,
    this.trafficApi,
    this.themeController,
    this.analyzeApi,
    this.assistantApi,
    this.serverConnection,
    this.gaugeSettings,
  });

  final ApiClient? api;
  final TokenStorage? tokenStorage;
  final AlertHubService? alertHub;
  final TrafficApiService? trafficApi;
  final ThemeController? themeController;
  final AnalyzeApiService? analyzeApi;
  final AssistantApiService? assistantApi;
  final ServerConnectionController? serverConnection;
  final HomeGaugeSettings? gaugeSettings;

  @override
  State<NetSentinelApp> createState() => _NetSentinelAppState();
}

class _NetSentinelAppState extends State<NetSentinelApp> {
  late final SessionController _session;
  late final ApiClient _api;
  late final bool _ownsApi;
  late final TokenStorage _tokenStorage;
  late final AlertHubService _alertHub;
  late final TrafficApiService _trafficApi;
  late final bool _ownsTrafficApi;
  late final AnalyzeApiService _analyzeApi;
  late final bool _ownsAnalyzeApi;
  late final AssistantApiService _assistantApi;
  late final bool _ownsAssistantApi;
  late final ThemeController _theme;
  late final bool _ownsThemeController;
  late final ServerConnectionController _serverConnection;
  late final bool _ownsServerConnection;
  late final HomeGaugeSettings _gaugeSettings;
  late final bool _ownsGaugeSettings;
  late final GoRouter _router;

  bool _startupComplete = false;
  String _appliedBaseUrl = '';
  String _appliedOrigin = '';

  bool _hasRole(String role) {
    final user = _session.user;
    final roles = user?['roles'];
    return user?['role'] == role ||
        (roles is List && roles.any((value) => value == role));
  }

  bool get _canManage => _hasRole('Admin') || _hasRole('SecurityAnalyst');

  bool get _isDeveloper => _hasRole('Developer');

  @override
  void initState() {
    super.initState();

    _tokenStorage = widget.tokenStorage ?? SecureTokenStorage();

    _ownsServerConnection = widget.serverConnection == null;
    _serverConnection = widget.serverConnection ?? ServerConnectionController();
    _appliedBaseUrl = _serverConnection.baseUrl;
    _appliedOrigin = _serverConnection.origin;

    _ownsGaugeSettings = widget.gaugeSettings == null;
    _gaugeSettings = widget.gaugeSettings ?? HomeGaugeSettings();

    _ownsApi = widget.api == null;
    _api =
        widget.api ??
        ApiClient(
          baseUrl: _serverConnection.baseUrl,
          tokenStorage: _tokenStorage,
        );

    _session = SessionController(api: _api, tokenStorage: _tokenStorage);

    _alertHub =
        widget.alertHub ??
        AlertHubService(
          baseUrl: _serverConnection.baseUrl,
          tokenStorage: _tokenStorage,
        );

    _ownsTrafficApi = widget.trafficApi == null;
    _trafficApi =
        widget.trafficApi ??
        TrafficApiService(
          baseUrl: _serverConnection.baseUrl,
          tokenProvider: () => _tokenStorage.read('access_token'),
          onUnauthorized: () => unawaited(_session.expire()),
        );

    _ownsAnalyzeApi = widget.analyzeApi == null;
    _analyzeApi =
        widget.analyzeApi ??
        AnalyzeApiService(
          api: _api,
          tokenProvider: () => _tokenStorage.read('access_token'),
          onUnauthorized: () => unawaited(_session.expire()),
        );

    _ownsAssistantApi = widget.assistantApi == null;
    _assistantApi =
        widget.assistantApi ??
        AssistantApiService(
          baseUrl: _serverConnection.baseUrl,
          tokenProvider: () => _tokenStorage.read('access_token'),
          onUnauthorized: () => unawaited(_session.expire()),
        );

    _ownsThemeController = widget.themeController == null;
    _theme = widget.themeController ?? ThemeController();
    _theme.addListener(_onThemeChanged);

    _api.onSessionExpired = _session.expire;
    _api.onSessionRefreshed = _session.refreshIdentityFromToken;
    _session.addListener(_syncAlertHub);
    _serverConnection.addListener(_onServerConnectionChanged);

    _router = GoRouter(
      initialLocation: '/startup',
      refreshListenable: _session,
      redirect: (context, state) {
        final location = state.matchedLocation;

        if (!_session.isReady || !_startupComplete) {
          return location == '/startup' ? null : '/startup';
        }

        if (!_session.isAuthenticated) {
          return location == '/login' || location == '/signup'
              ? null
              : '/login';
        }

        return location == '/login' ||
                location == '/signup' ||
                location == '/startup'
            ? '/workspace'
            : null;
      },
      routes: [
        GoRoute(
          path: '/startup',
          builder: (_, _) => SplashPage(
            onComplete: () {
              if (mounted) {
                setState(() => _startupComplete = true);
                _router.refresh();
              }
            },
          ),
        ),
        GoRoute(
          path: '/login',
          builder: (context, _) => LoginScreen(
            session: _session,
            serverConnection: _serverConnection,
            onModeChanged: (registering) {
              if (registering) context.go('/signup');
            },
          ),
        ),
        GoRoute(
          path: '/signup',
          builder: (context, _) => LoginScreen(
            session: _session,
            serverConnection: _serverConnection,
            initialRegistering: true,
            onModeChanged: (registering) {
              if (!registering) context.go('/login');
            },
          ),
        ),
        GoRoute(
          path: '/workspace',
          builder: (_, _) => WorkspaceShell(
            session: _session,
            api: _api,
            alertHub: _alertHub,
            trafficApi: _trafficApi,
            analyzeApi: _analyzeApi,
            assistantApi: _assistantApi,
            themeController: _theme,
            serverConnection: _serverConnection,
            gaugeSettings: _gaugeSettings,
          ),
        ),
        GoRoute(
          path: '/live-monitoring',
          builder: (_, _) => LiveMonitoringPage(
            trafficApi: _trafficApi,
            api: _api,
            assistantApi: _assistantApi,
            canManage: _canManage,
            showDiagnostics: _isDeveloper,
          ),
        ),
        GoRoute(
          path: '/traffic/hosts',
          builder: (_, state) => NetworkHostsPage(
            service: _trafficApi,
            initialQuery: state.uri.queryParameters['q'],
          ),
        ),
        GoRoute(
          path: '/traffic/flows',
          builder: (_, state) {
            final query = state.uri.queryParameters;
            return LiveFlowsPage(
              service: _trafficApi,
              initialSourceIp: query['sourceIp'],
              initialDestinationIp: query['destinationIp'],
              initialSourcePort: int.tryParse(query['sourcePort'] ?? ''),
              initialDestinationPort: int.tryParse(
                query['destinationPort'] ?? '',
              ),
            );
          },
        ),
      ],
    );

    unawaited(_bootstrap());
  }

  /// Loads the persisted backend and gauge preferences before the first
  /// authenticated request, so a token is never sent to a different host.
  Future<void> _bootstrap() async {
    await Future.wait([_serverConnection.load(), _gaugeSettings.load()]);
    if (!mounted) return;
    _applyServerConnection();
    await _session.initialize();
  }

  void _onServerConnectionChanged() {
    _applyServerConnection();
  }

  void _applyServerConnection() {
    final next = _serverConnection.baseUrl;
    if (next == _appliedBaseUrl) {
      if (mounted) setState(() {});
      return;
    }

    final nextOrigin = _serverConnection.origin;
    // Any host transition is unsafe for stored credentials, including the
    // first assignment of an address while one was previously unconfigured.
    final originChanged = nextOrigin != _appliedOrigin;

    _appliedBaseUrl = next;
    _appliedOrigin = nextOrigin;

    if (_ownsApi) _api.baseUrl = next;
    if (_ownsTrafficApi) _trafficApi.baseUrl = next;
    if (_ownsAnalyzeApi) _analyzeApi.baseUrl = next;
    if (_ownsAssistantApi) _assistantApi.baseUrl = next;
    _alertHub.baseUrl = next;

    if (originChanged) {
      // Stop the live channel before the session (and its token) changes.
      unawaited(_alertHub.disconnect());
      if (_session.isAuthenticated) {
        unawaited(
          _session.signOut(
            notice: 'The server address changed. Sign in again on the selected server.',
          ),
        );
      }
    } else if (_session.isAuthenticated) {
      // A same-origin path change keeps the session but must move the live
      // alert connection to the newly selected base address.
      unawaited(_alertHub.reconnect());
    }

    if (mounted) setState(() {});
  }

  void _onThemeChanged() {
    if (mounted) setState(() {});
  }

  void _syncAlertHub() {
    if (!_session.isReady) return;

    if (_session.isAuthenticated) {
      unawaited(_alertHub.connect());
    } else {
      unawaited(_alertHub.disconnect());
    }
  }

  @override
  void dispose() {
    _router.dispose();

    _session.removeListener(_syncAlertHub);
    _session.dispose();

    _serverConnection.removeListener(_onServerConnectionChanged);
    if (_ownsServerConnection) _serverConnection.dispose();
    if (_ownsGaugeSettings) _gaugeSettings.dispose();

    _theme.removeListener(_onThemeChanged);
    if (_ownsThemeController) _theme.dispose();

    unawaited(_alertHub.dispose());
    if (_ownsTrafficApi) _trafficApi.dispose();
    if (_ownsAnalyzeApi) _analyzeApi.dispose();
    if (_ownsAssistantApi) _assistantApi.dispose();

    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    AppTheme.setDark(_theme.isDark);

    return MaterialApp.router(
      title: 'NetSentinel',
      debugShowCheckedModeBanner: false,
      theme: AppTheme.lightTheme,
      darkTheme: AppTheme.darkTheme,
      themeMode: _theme.isDark ? ThemeMode.dark : ThemeMode.light,
      routerConfig: _router,
      builder: (context, child) =>
          AppBackground(child: child ?? const SizedBox.shrink()),
    );
  }
}
