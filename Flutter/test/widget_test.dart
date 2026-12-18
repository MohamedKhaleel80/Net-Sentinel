import 'dart:async';
import 'dart:convert';

import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:http/http.dart' as http;
import 'package:http/testing.dart';
import 'package:netsentinel/app/net_sentinel_app.dart';
import 'package:netsentinel/core/auth/session_controller.dart';
import 'package:netsentinel/core/auth/token_storage.dart';
import 'package:netsentinel/core/network/alert_hub_service.dart';
import 'package:netsentinel/core/network/api_client.dart';
import 'package:netsentinel/core/network/server_connection.dart';
import 'package:netsentinel/core/motion/app_motion.dart';
import 'package:netsentinel/core/theme/app_theme.dart';
import 'package:netsentinel/core/theme/theme_controller.dart';
import 'package:netsentinel/core/widgets/app_background.dart';
import 'package:netsentinel/core/widgets/net_sentinel_logo.dart';
import 'package:netsentinel/core/widgets/watt_components.dart';
import 'package:netsentinel/features/alerts/presentation/snort_alerts_page.dart';
import 'package:netsentinel/features/analyze/models/analyze_models.dart';
import 'package:netsentinel/features/analyze/presentation/analyze_page.dart';
import 'package:netsentinel/features/analyze/services/analyze_api_service.dart';
import 'package:netsentinel/features/assistant/models/assistant_models.dart';
import 'package:netsentinel/features/assistant/presentation/assistant_page.dart';
import 'package:netsentinel/features/assistant/services/assistant_api_service.dart';
import 'package:netsentinel/features/assistant/widgets/assistant_mascot.dart';
import 'package:netsentinel/features/auth/presentation/login_screen.dart';
import 'package:netsentinel/features/dashboard/presentation/dashboard_screen.dart';
import 'package:netsentinel/features/dashboard/models/topology_graph.dart';
import 'package:netsentinel/features/dashboard/services/topology_evidence_service.dart';
import 'package:netsentinel/features/dashboard/widgets/live_traffic_icon.dart';
import 'package:netsentinel/features/developer/models/developer_diagnostics.dart';
import 'package:netsentinel/features/developer/presentation/developer_diagnostics_page.dart';
import 'package:netsentinel/features/home/presentation/home_screen.dart';
import 'package:netsentinel/features/home/settings/home_gauge_settings.dart';
import 'package:netsentinel/features/profile/presentation/profile_page.dart';
import 'package:netsentinel/features/shared/presentation/api_resource_screen.dart';
import 'package:netsentinel/features/traffic/pages/live_flows_page.dart';
import 'package:netsentinel/features/traffic/pages/network_hosts_page.dart';
import 'package:netsentinel/features/traffic/models/network_host.dart';
import 'package:netsentinel/features/traffic/models/ntopng_health.dart';
import 'package:netsentinel/features/traffic/models/traffic_flow.dart';
import 'package:netsentinel/features/traffic/services/traffic_api_service.dart';
import 'package:netsentinel/features/workspace/presentation/workspace_shell.dart';
import 'package:shared_preferences/shared_preferences.dart';

void main() {
  setUp(() {
    SharedPreferences.setMockInitialValues(<String, Object>{});
    // Ambient mascot/header motion is endless by design. Tests opt back in
    // only when they explicitly exercise the animation.
    AppMotion.debugDisableAnimations = true;
  });

  test('maps versioned client routes to backend controller routes', () async {
    final storage = _MemoryTokenStorage();
    final client = _RecordingHttpClient();
    final api = ApiClient(
      baseUrl: 'http://localhost:5216',
      tokenStorage: storage,
      client: client,
    );

    await api.get('/api/v1/alerts?page=1&pageSize=20');

    expect(
      client.lastRequest?.url,
      Uri.parse('http://localhost:5216/api/alerts?page=1&pageSize=20'),
    );
  });

  test('reports the API origin when the server cannot be reached', () async {
    final api = ApiClient(
      baseUrl: 'http://192.0.2.10:5216',
      tokenStorage: _MemoryTokenStorage(),
      client: _UnavailableHttpClient(),
    );

    await expectLater(
      api.get('/api/v1/dashboard'),
      throwsA(
        isA<ApiException>().having(
          (error) => error.message,
          'message',
          contains('http://192.0.2.10:5216'),
        ),
      ),
    );
  });

  test('surfaces structured validation errors from registration', () async {
    final api = ApiClient(
      baseUrl: 'http://localhost:5216',
      tokenStorage: _MemoryTokenStorage(),
      client: _JsonHttpClient(400, {
        'errors': {
          'email': ['Enter a valid email address.'],
        },
      }),
    );

    await expectLater(
      api.post(
        '/api/v1/auth/register',
        body: {
          'displayName': 'Analyst',
          'email': 'bad',
          'password': 'SecurePass1!',
        },
      ),
      throwsA(
        isA<ApiException>().having(
          (error) => error.message,
          'message',
          'Enter a valid email address.',
        ),
      ),
    );
  });

  test('restores authorized roles from the current-user endpoint', () async {
    final storage = _MemoryTokenStorage()
      ..values['access_token'] = _tokenWithClaims({'role': 'Admin'})
      ..values['user'] = jsonEncode({
        'id': 1,
        'name': 'Admin',
        'email': 'admin@example.com',
      });
    final api = _TestApiClient(storage);
    final session = SessionController(api: api, tokenStorage: storage);

    await session.initialize();

    expect(api.getPaths, contains('/api/v1/users/me'));
    expect(session.user?['role'], 'Admin');
    expect(session.user?['roles'], ['Admin']);
    session.dispose();
  });

  test('clears the session when the persisted token is rejected', () async {
    final storage = _MemoryTokenStorage()
      ..values['access_token'] = 'expired-token'
      ..values['refresh_token'] = 'expired-refresh'
      ..values['user'] = jsonEncode({
        'id': 1,
        'name': 'Admin',
        'email': 'admin@example.com',
      });
    final api = _TestApiClient(storage)
      ..usersMeError = const ApiException(
        'Your session has expired.',
        statusCode: 401,
      );
    final session = SessionController(api: api, tokenStorage: storage);

    await session.initialize();

    expect(session.isAuthenticated, isFalse);
    expect(session.user, isNull);
    expect(storage.values, isEmpty);
    session.dispose();
  });

  testWidgets('home renders only backend-provided traffic values', (
    tester,
  ) async {
    tester.view.physicalSize = const Size(1100, 900);
    tester.view.devicePixelRatio = 1;
    addTearDown(tester.view.resetPhysicalSize);
    addTearDown(tester.view.resetDevicePixelRatio);

    final traffic = _TrafficFixture();
    addTearDown(traffic.service.dispose);
    final api = _TestApiClient(_MemoryTokenStorage())
      ..alertsResponse = <String, dynamic>{
        'items': [
          {
            'id': 9,
            'message': 'Suspicious inbound scan',
            'severity': 'High',
            'sourceIp': '203.0.113.7',
            'occurredAt': '2026-10-21T09:59:00Z',
          },
        ],
        'totalCount': 3,
      };

    await tester.pumpWidget(
      _overviewHarness(
        traffic.service,
        api: api,
        showDiagnostics: true,
        pollInterval: const Duration(seconds: 5),
      ),
    );
    await tester.pumpAndSettle();

    expect(find.text('NETWORK MONITOR'), findsOneWidget);
    expect(find.text('Incoming'), findsOneWidget);
    expect(find.text('Outgoing'), findsOneWidget);
    expect(find.text('RX'), findsOneWidget);
    expect(find.text('TX'), findsOneWidget);
    expect(find.text('Received'), findsOneWidget);
    expect(find.text('Transmitted'), findsOneWidget);
    expect(find.text('1.0 KB total'), findsOneWidget);
    expect(find.text('2.0 KB total'), findsOneWidget);
    expect(find.text('1000 B/s', findRichText: true), findsWidgets);
    expect(find.text('2.0 KB/s', findRichText: true), findsWidgets);
    expect(find.text('2.9 KB/s', findRichText: true), findsWidgets);
    expect(find.text('HOSTS'), findsOneWidget);
    expect(find.text('4'), findsOneWidget);
    expect(find.text('FLOWS'), findsOneWidget);
    expect(find.text('9'), findsOneWidget);
    expect(find.text('ALERTS'), findsOneWidget);
    expect(find.text('3'), findsOneWidget);
    expect(find.text('Live'), findsOneWidget);
    expect(find.text('Peak 2.9 KB/s'), findsOneWidget);
    expect(find.text('Network Throughput'), findsOneWidget);
    expect(find.text('Suspicious inbound scan'), findsNothing);
    expect(find.textContaining('poll 5s'), findsOneWidget);
    expect(find.textContaining('This is not a geographic map'), findsNothing);

    final gauge = tester.widget<WattTrafficGauge>(
      find.byType(WattTrafficGauge),
    );
    expect(gauge.value, '2.9');
    expect(gauge.unit, 'KB/s');
    expect(gauge.fraction, 1.0);
  });

  testWidgets('home keeps the last successful snapshot and marks it stale', (
    tester,
  ) async {
    tester.view.physicalSize = const Size(900, 900);
    tester.view.devicePixelRatio = 1;
    addTearDown(tester.view.resetPhysicalSize);
    addTearDown(tester.view.resetDevicePixelRatio);

    final traffic = _TrafficFixture();
    addTearDown(traffic.service.dispose);
    final api = _TestApiClient(_MemoryTokenStorage());

    await tester.pumpWidget(_overviewHarness(traffic.service, api: api));
    await tester.pumpAndSettle();
    expect(find.text('4'), findsOneWidget);

    traffic.fail = true;
    api.failAlerts = true;
    await tester.tap(find.byTooltip('Refresh traffic now'));
    await tester.pumpAndSettle();

    expect(find.text('Stale data'), findsOneWidget);
    expect(find.textContaining('Last snapshot'), findsOneWidget);
    expect(find.text('4'), findsOneWidget);
  });

  testWidgets('home shows an explicit retry state when traffic fails', (
    tester,
  ) async {
    final traffic = _TrafficFixture()..fail = true;
    addTearDown(traffic.service.dispose);
    final api = _TestApiClient(_MemoryTokenStorage())..failAlerts = true;

    await tester.pumpWidget(_overviewHarness(traffic.service, api: api));
    await tester.pumpAndSettle();

    expect(find.text('Traffic data unavailable'), findsOneWidget);
    expect(find.text('Retry'), findsOneWidget);
    expect(find.text('Unavailable'), findsOneWidget);
    expect(find.text('HOSTS'), findsOneWidget);
    expect(find.text('0'), findsNothing);
  });

  testWidgets('home reports a real zero-rate session without inventing data', (
    tester,
  ) async {
    final traffic = _TrafficFixture()
      ..hostsOverride = <Map<String, dynamic>>[]
      ..flowsOverride = <Map<String, dynamic>>[]
      ..summaryOverride = {
        'interfaceId': 1,
        'interfaceName': 'eth0',
        'status': 'ok',
        'incomingBitsPerSecond': 0,
        'outgoingBitsPerSecond': 0,
        'activeHosts': 0,
        'activeFlows': 0,
        'measuredAtUtc': '2026-10-21T10:00:00Z',
      };
    addTearDown(traffic.service.dispose);
    final api = _TestApiClient(_MemoryTokenStorage())
      ..alertsResponse = <String, dynamic>{
        'items': <dynamic>[],
        'totalCount': 0,
      };

    await tester.pumpWidget(_overviewHarness(traffic.service, api: api));
    await tester.pumpAndSettle();

    expect(find.text('No Active Traffic'), findsOneWidget);
    expect(find.text('0'), findsWidgets);
    expect(find.text('No recent activity'), findsNothing);
    expect(find.text('RX'), findsOneWidget);
    expect(find.text('TX'), findsOneWidget);
    expect(find.text('0 B/s'), findsWidgets);
    expect(find.text('Traffic history unavailable'), findsNothing);
  });

  testWidgets('topology host inspection uses exact endpoint alert evidence', (
    tester,
  ) async {
    tester.view.physicalSize = const Size(1200, 1000);
    tester.view.devicePixelRatio = 1;
    addTearDown(tester.view.resetPhysicalSize);
    addTearDown(tester.view.resetDevicePixelRatio);

    final traffic = _TrafficFixture();
    addTearDown(traffic.service.dispose);
    final api = _TestApiClient(_MemoryTokenStorage())
      ..filterAlertQueries = true
      ..alertsResponse = <String, dynamic>{
        'items': [
          {
            'id': 9,
            'sourceIp': '192.168.1.10',
            'destinationIp': '203.0.113.20',
            'severity': 'High',
            'message': 'Suspicious inbound scan',
            'occurredAt': '2026-10-21T09:59:30Z',
          },
          {
            'id': 10,
            'sourceIp': '192.168.1.99',
            'destinationIp': '203.0.113.20',
            'severity': 'Low',
            'message': 'Unrelated source alert',
          },
        ],
        'totalCount': 2,
      };
    String? openedHost;

    await tester.pumpWidget(
      _homeHarness(
        traffic.service,
        api: api,
        onOpenHost: (ip) => openedHost = ip,
      ),
    );
    await tester.pumpAndSettle();

    final node = find.byKey(const ValueKey('topology-node-192.168.1.10'));
    await tester.ensureVisible(node);
    await tester.tap(node);
    await tester.pumpAndSettle();

    expect(find.text('Host inspection'), findsOneWidget);
    expect(find.text('In latest snapshot'), findsOneWidget);
    expect(find.text('Related alerts (1)'), findsOneWidget);
    expect(
      find.textContaining('#9 · High · Suspicious inbound scan'),
      findsOneWidget,
    );
    expect(
      find.textContaining('Direct · exact source endpoint'),
      findsOneWidget,
    );
    expect(find.textContaining('Unrelated source alert'), findsNothing);
    expect(
      find.textContaining(
        'Alert queries use exact source and destination IP filters.',
      ),
      findsOneWidget,
    );
    expect(find.textContaining('Incident'), findsNothing);

    final openHost = find.text('Open host in Hosts');
    await tester.ensureVisible(openHost);
    await tester.pumpAndSettle();
    await tester.tap(openHost);
    expect(openedHost, '192.168.1.10');
  });

  testWidgets(
    'topology alert query failure is not presented as an empty relationship',
    (tester) async {
      tester.view.physicalSize = const Size(1200, 1000);
      tester.view.devicePixelRatio = 1;
      addTearDown(tester.view.resetPhysicalSize);
      addTearDown(tester.view.resetDevicePixelRatio);

      final traffic = _TrafficFixture();
      addTearDown(traffic.service.dispose);
      final api = _TestApiClient(_MemoryTokenStorage())..failAlerts = true;

      await tester.pumpWidget(_homeHarness(traffic.service, api: api));
      await tester.pumpAndSettle();

      final node = find.byKey(const ValueKey('topology-node-192.168.1.10'));
      await tester.ensureVisible(node);
      await tester.pumpAndSettle();
      await tester.tap(node);
      await tester.pumpAndSettle();

      expect(find.text('Alert evidence unavailable'), findsOneWidget);
      expect(
        find.textContaining('An empty relationship is not claimed.'),
        findsOneWidget,
      );
      expect(find.textContaining('Related alerts'), findsNothing);
    },
  );

  testWidgets(
    'topology flow inspection requires both exact endpoints and matching ports',
    (tester) async {
      tester.view.physicalSize = const Size(1200, 1000);
      tester.view.devicePixelRatio = 1;
      addTearDown(tester.view.resetPhysicalSize);
      addTearDown(tester.view.resetDevicePixelRatio);

      final traffic = _TrafficFixture();
      addTearDown(traffic.service.dispose);
      final api = _TestApiClient(_MemoryTokenStorage())
        ..filterAlertQueries = true
        ..alertsResponse = <String, dynamic>{
          'items': [
            {
              'id': 21,
              'sourceIp': '192.168.1.10',
              'destinationIp': '203.0.113.20',
              'sourcePort': 51422,
              'destinationPort': 443,
              'severity': 'High',
              'message': 'Exact flow alert',
            },
            {
              'id': 22,
              'sourceIp': '192.168.1.10',
              'destinationIp': '203.0.113.20',
              'sourcePort': 51423,
              'destinationPort': 443,
              'severity': 'High',
              'message': 'Same endpoints wrong ports',
            },
            {
              'id': 23,
              'sourceIp': '192.168.1.10',
              'destinationIp': '203.0.113.21',
              'sourcePort': 51422,
              'destinationPort': 443,
              'severity': 'High',
              'message': 'Same source different destination',
            },
          ],
          'totalCount': 3,
        }
        ..incidentsResponse = <dynamic>[];
      TrafficFlow? openedFlow;

      await tester.pumpWidget(
        _homeHarness(
          traffic.service,
          api: api,
          onOpenFlow: (flow) => openedFlow = flow,
        ),
      );
      await tester.pumpAndSettle();

      final edge = find.byKey(
        ValueKey('topology-edge-${flowKey(_flowFixture())}'),
      );
      await tester.ensureVisible(edge);
      await tester.pumpAndSettle();
      await tester.tap(edge);
      await tester.pumpAndSettle();

      expect(find.text('Connection inspection'), findsOneWidget);
      expect(find.textContaining('Related alerts (1'), findsOneWidget);
      expect(find.textContaining('Exact flow alert'), findsOneWidget);
      expect(find.textContaining('Same endpoints wrong ports'), findsNothing);
      expect(
        find.textContaining('Same source different destination'),
        findsNothing,
      );
      expect(
        find.textContaining('Direct · exact flow endpoints'),
        findsOneWidget,
      );

      final openFlow = find.text('Open focused flow');
      await tester.ensureVisible(openFlow);
      await tester.pumpAndSettle();
      await tester.tap(openFlow);
      expect(openedFlow?.sourceIp, '192.168.1.10');
      expect(openedFlow?.destinationIp, '203.0.113.20');
      expect(openedFlow?.sourcePort, 51422);
      expect(openedFlow?.destinationPort, 443);
    },
  );

  testWidgets('topology distinguishes a failed host query from empty data', (
    tester,
  ) async {
    final traffic = _TrafficFixture()..failingPaths.add('/api/traffic/hosts');
    addTearDown(traffic.service.dispose);

    await tester.pumpWidget(_homeHarness(traffic.service));
    await tester.pumpAndSettle();

    await tester.scrollUntilVisible(
      find.text('Live Topology'),
      300,
      scrollable: find.byType(Scrollable).first,
    );
    await tester.pumpAndSettle();
    expect(
      find.textContaining('The hosts query failed. Endpoints are drawn only'),
      findsOneWidget,
    );
    expect(
      find.byKey(const ValueKey('topology-node-192.168.1.10')),
      findsOneWidget,
    );
    expect(
      find.text(
        'The latest successful query returned no active host or flow observations.',
      ),
      findsNothing,
    );
  });

  testWidgets('topology shows a successful empty response as no active data', (
    tester,
  ) async {
    final traffic = _TrafficFixture()
      ..hostsOverride = <Map<String, dynamic>>[]
      ..flowsOverride = <Map<String, dynamic>>[]
      ..summaryOverride = {
        'interfaceId': 1,
        'interfaceName': 'eth0',
        'status': 'ok',
        'activeHosts': 0,
        'activeFlows': 0,
        'measuredAtUtc': '2026-10-21T10:00:00Z',
      };
    addTearDown(traffic.service.dispose);

    await tester.pumpWidget(_homeHarness(traffic.service));
    await tester.pumpAndSettle();

    expect(find.text('No active data'), findsOneWidget);
    await tester.scrollUntilVisible(
      find.text('Live Topology'),
      300,
      scrollable: find.byType(Scrollable).first,
    );
    await tester.pumpAndSettle();
    expect(
      find.text(
        'The latest successful query returned no active host or flow observations.',
      ),
      findsOneWidget,
    );
    expect(find.text('Traffic data unavailable'), findsNothing);
  });

  testWidgets(
    'a selected host remains visible when it disappears from the snapshot',
    (tester) async {
      tester.view.physicalSize = const Size(1200, 1000);
      tester.view.devicePixelRatio = 1;
      addTearDown(tester.view.resetPhysicalSize);
      addTearDown(tester.view.resetDevicePixelRatio);

      final traffic = _TrafficFixture();
      addTearDown(traffic.service.dispose);

      await tester.pumpWidget(_homeHarness(traffic.service));
      await tester.pumpAndSettle();

      final node = find.byKey(const ValueKey('topology-node-192.168.1.10'));
      await tester.ensureVisible(node);
      await tester.tap(node);
      await tester.pumpAndSettle();
      expect(find.text('Host inspection'), findsOneWidget);
      expect(find.text('workstation-1'), findsWidgets);

      traffic
        ..hostsOverride = [
          {
            'ipAddress': '192.168.1.11',
            'hostname': 'workstation-2',
            'lastSeenUtc': '2026-10-21T10:01:00Z',
          },
        ]
        ..flowsOverride = <Map<String, dynamic>>[];
      await tester.scrollUntilVisible(
        find.byTooltip('Refresh traffic now'),
        -400,
        scrollable: find.byType(Scrollable).first,
      );
      await tester.pumpAndSettle();
      await tester.tap(find.byTooltip('Refresh traffic now'));
      await tester.pumpAndSettle();

      await tester.scrollUntilVisible(
        find.text('Host inspection'),
        300,
        scrollable: find.byType(Scrollable).first,
      );
      await tester.pumpAndSettle();
      expect(find.text('Not in latest snapshot'), findsOneWidget);
      expect(
        find.textContaining('The item disappeared from the latest successful'),
        findsOneWidget,
      );
      expect(find.text('workstation-1'), findsWidgets);
    },
  );

  testWidgets('Home polling is configurable, non-overlapping, and disposed', (
    tester,
  ) async {
    final traffic = _TrafficFixture();
    addTearDown(traffic.service.dispose);

    await tester.pumpWidget(
      _homeHarness(traffic.service, pollInterval: const Duration(seconds: 1)),
    );
    await tester.pumpAndSettle();
    final initial = traffic.requestCounts['/api/traffic/summary'] ?? 0;

    await tester.pump(const Duration(milliseconds: 1100));
    await tester.pumpAndSettle();
    expect(traffic.requestCounts['/api/traffic/summary'], initial + 1);

    final beforeDispose = traffic.requestCounts['/api/traffic/summary'] ?? 0;
    await tester.pumpWidget(const MaterialApp(home: SizedBox()));
    await tester.pump(const Duration(seconds: 5));
    expect(traffic.requestCounts['/api/traffic/summary'], beforeDispose);
  });

  testWidgets('Home polling pauses when the ticker is inactive', (
    tester,
  ) async {
    final traffic = _TrafficFixture();
    addTearDown(traffic.service.dispose);

    await tester.pumpWidget(
      _homeHarness(
        traffic.service,
        pollInterval: const Duration(seconds: 1),
        tickerEnabled: false,
      ),
    );
    await tester.pumpAndSettle();
    final before = traffic.requestCounts['/api/traffic/summary'] ?? 0;

    await tester.pump(const Duration(seconds: 4));
    expect(traffic.requestCounts['/api/traffic/summary'], before);
  });

  testWidgets(
    'Home polling pauses in the background and rechecks freshness on resume',
    (tester) async {
      final traffic = _TrafficFixture();
      addTearDown(traffic.service.dispose);
      var now = DateTime.utc(2026, 10, 21, 10);

      await tester.pumpWidget(
        _homeHarness(
          traffic.service,
          pollInterval: const Duration(seconds: 1),
          freshnessThreshold: const Duration(seconds: 1),
          now: () => now,
        ),
      );
      await tester.pumpAndSettle();
      final before = traffic.requestCounts['/api/traffic/summary'] ?? 0;

      tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.paused);
      now = now.add(const Duration(seconds: 4));
      await tester.pump(const Duration(seconds: 4));
      expect(traffic.requestCounts['/api/traffic/summary'], before);

      tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.resumed);
      await tester.pump();
      await tester.pumpAndSettle();
      expect(traffic.requestCounts['/api/traffic/summary'], before + 1);
    },
  );

  testWidgets('Home polling backs off after repeated failures', (tester) async {
    final traffic = _TrafficFixture()..fail = true;
    addTearDown(traffic.service.dispose);

    await tester.pumpWidget(
      _homeHarness(traffic.service, pollInterval: const Duration(seconds: 1)),
    );
    await tester.pumpAndSettle();
    expect(traffic.requestCounts['/api/traffic/summary'], 1);

    await tester.pump(const Duration(milliseconds: 1500));
    expect(traffic.requestCounts['/api/traffic/summary'], 1);

    await tester.pump(const Duration(milliseconds: 700));
    await tester.pump();
    expect(traffic.requestCounts['/api/traffic/summary'], 2);
  });

  testWidgets('login validates email before workspace access', (tester) async {
    final storage = _MemoryTokenStorage();
    final session = SessionController(
      api: _TestApiClient(storage),
      tokenStorage: storage,
    );
    await tester.pumpWidget(MaterialApp(home: LoginScreen(session: session)));

    await tester.enterText(find.byType(TextFormField).first, 'not-an-email');
    await tester.enterText(find.byType(TextFormField).last, 'password');
    await tester.tap(find.byType(FilledButton));
    await tester.pump();

    expect(find.text('Enter a valid email address'), findsOneWidget);
    session.dispose();
  });

  testWidgets('login verifies credentials through the configured API', (
    tester,
  ) async {
    final storage = _MemoryTokenStorage();
    final api = _TestApiClient(storage);
    final session = SessionController(api: api, tokenStorage: storage);
    await tester.pumpWidget(MaterialApp(home: LoginScreen(session: session)));

    await tester.enterText(
      find.byType(TextFormField).first,
      'admin@example.com',
    );
    await tester.enterText(find.byType(TextFormField).last, 'password');
    await tester.tap(find.byType(FilledButton));
    await tester.pumpAndSettle();

    expect(api.posts.single.$1, '/api/v1/auth/login');
    expect(api.posts.single.$2, {
      'email': 'admin@example.com',
      'password': 'password',
    });
    expect(storage.values['access_token'], isNotEmpty);
    expect(storage.values['refresh_token'], 'refresh-token');
    expect(session.isAuthenticated, isTrue);
    session.dispose();
  });

  testWidgets('registration validates and submits a new account', (
    tester,
  ) async {
    final storage = _MemoryTokenStorage();
    final api = _TestApiClient(storage);
    final session = SessionController(api: api, tokenStorage: storage);
    await tester.pumpWidget(MaterialApp(home: LoginScreen(session: session)));

    await tester.tap(find.text('New to NetSentinel? Create account'));
    await tester.pumpAndSettle();
    expect(find.text('Create account'), findsWidgets);

    final fields = find.byType(TextFormField);
    await tester.enterText(fields.at(0), 'New Analyst');
    await tester.enterText(fields.at(1), 'analyst@example.com');
    await tester.enterText(fields.at(2), 'SecurePass1!');
    await tester.enterText(fields.at(3), 'DifferentPass1!');
    await tester.ensureVisible(
      find.widgetWithText(FilledButton, 'Create account'),
    );
    await tester.pumpAndSettle();
    await tester.tap(find.widgetWithText(FilledButton, 'Create account'));
    await tester.pumpAndSettle();
    expect(find.text('Passwords do not match'), findsOneWidget);

    await tester.enterText(fields.at(3), 'SecurePass1!');
    await tester.ensureVisible(
      find.widgetWithText(FilledButton, 'Create account'),
    );
    await tester.pumpAndSettle();
    await tester.tap(find.widgetWithText(FilledButton, 'Create account'));
    await tester.pumpAndSettle();

    expect(api.posts.single.$1, '/api/v1/auth/register');
    expect(api.posts.single.$2, {
      'displayName': 'New Analyst',
      'email': 'analyst@example.com',
      'password': 'SecurePass1!',
    });
    expect(session.isAuthenticated, isTrue);
    session.dispose();
  });

  test(
    'restores the locally stored account after validating the token',
    () async {
      final storage = _MemoryTokenStorage()
        ..values['access_token'] = 'saved-access-token'
        ..values['user'] = jsonEncode({
          'id': 1,
          'name': 'Cached Admin',
          'email': 'cached@example.com',
        });
      final api = _TestApiClient(storage);
      final session = SessionController(api: api, tokenStorage: storage);

      await session.initialize();

      expect(api.getPaths, ['/api/v1/users/me']);
      expect(session.isReady, isTrue);
      expect(session.isAuthenticated, isTrue);
      expect(session.user?['email'], 'admin@example.com');
      session.dispose();
    },
  );

  test('traffic health parses the 503 body instead of hiding it', () async {
    final service = TrafficApiService(
      baseUrl: 'http://localhost:5216',
      tokenProvider: () async => 'token',
      client: MockClient((request) async {
        expect(request.url.path, '/api/traffic/health');
        expect(request.headers['Authorization'], 'Bearer token');
        return http.Response(
          jsonEncode({
            'reachable': true,
            'authenticated': false,
            'status': 'AuthenticationFailed',
            'message': 'ntopng rejected the configured credentials.',
          }),
          503,
          headers: {'content-type': 'application/json'},
        );
      }),
    );

    final health = await service.getHealth();

    expect(health.reachable, isTrue);
    expect(health.authenticated, isFalse);
    expect(health.status, 'AuthenticationFailed');
    expect(health.message, contains('rejected'));
    service.dispose();
  });

  test('traffic calls still reject an expired session', () async {
    final service = TrafficApiService(
      baseUrl: 'http://localhost:5216',
      tokenProvider: () async => 'token',
      client: MockClient((request) async => http.Response('', 401)),
    );

    await expectLater(
      service.getSummary(),
      throwsA(
        isA<TrafficApiException>().having(
          (error) => error.kind,
          'kind',
          TrafficApiErrorKind.unauthorized,
        ),
      ),
    );
    service.dispose();
  });

  test('Analyze reuses the shared ApiClient token refresh rotation', () async {
    final storage = _MemoryTokenStorage()
      ..values['access_token'] = 'expired-access'
      ..values['refresh_token'] = 'refresh-token';
    final paths = <String>[];
    final authorizations = <String?>[];
    final api = ApiClient(
      baseUrl: 'https://api.example.test',
      tokenStorage: storage,
      client: MockClient((request) async {
        paths.add(request.url.path);
        if (request.url.path == '/api/auth/refresh') {
          return http.Response(
            jsonEncode({
              'accessToken': 'fresh-access',
              'refreshToken': 'fresh-refresh',
            }),
            200,
            headers: {'content-type': 'application/json'},
          );
        }
        authorizations.add(request.headers['Authorization']);
        if (authorizations.length == 1) {
          return http.Response('', 401);
        }
        return http.Response(
          jsonEncode({
            'agentAvailable': true,
            'message': 'Agent heartbeat is current.',
            'heartbeatIsCurrent': true,
            'engine': 'suricata',
            'engineVersion': '8.0.8',
            'engineReady': true,
            'queuedJobCount': 0,
            'pendingJobCount': 0,
            'processingJobCount': 0,
          }),
          200,
          headers: {'content-type': 'application/json'},
        );
      }),
    );
    final service = AnalyzeApiService(api: api);

    final availability = await service.getAnalysisAvailability();

    expect(availability.agentLabel, 'Online');
    expect(availability.engineReady, isTrue);
    expect(paths, [
      '/api/analysis/availability',
      '/api/auth/refresh',
      '/api/analysis/availability',
    ]);
    expect(authorizations, ['Bearer expired-access', 'Bearer fresh-access']);
    expect(storage.values['access_token'], 'fresh-access');
    expect(storage.values['refresh_token'], 'fresh-refresh');
    service.dispose();
  });

  testWidgets(
    'Snort page reports watcher health without claiming engine state',
    (tester) async {
      final api = _TestApiClient(_MemoryTokenStorage());
      final alerts = StreamController<Map<String, dynamic>>.broadcast();
      addTearDown(alerts.close);

      await tester.pumpWidget(
        MaterialApp(
          home: Scaffold(
            body: SnortAlertsPage(
              api: api,
              alerts: alerts.stream,
              canManage: true,
              showDiagnostics: true,
              healthInterval: const Duration(hours: 1),
            ),
          ),
        ),
      );
      await tester.pumpAndSettle();
      await tester.tap(find.text('View checks'));
      await tester.pumpAndSettle();

      expect(
        find.textContaining('Snort engine state is not verified'),
        findsOneWidget,
      );
      expect(find.text('Watcher active'), findsOneWidget);
      expect(find.textContaining('is present'), findsOneWidget);
      expect(
        find.textContaining('No alert event has been accepted'),
        findsOneWidget,
      );
      expect(find.text('Snort engine process'), findsWidgets);
      expect(api.getPaths, contains('/api/v1/snort/health'));

      final before = api.getPaths
          .where((path) => path == '/api/v1/snort/health')
          .length;
      alerts.add({'id': 101, 'severity': 'High'});
      await tester.pump(const Duration(milliseconds: 700));
      await tester.pump();
      final after = api.getPaths
          .where((path) => path == '/api/v1/snort/health')
          .length;
      expect(after, before + 1);
    },
  );

  testWidgets(
    'Snort diagnostics keep watcher, log file, ingestion, and engine states separate',
    (tester) async {
      final api = _TestApiClient(_MemoryTokenStorage())
        ..snortHealth = {
          'enabled': true,
          'watcherActive': false,
          'ingestionState': 'Error',
          'logFileConfigured': false,
          'logFileName': null,
          'logFileExists': false,
          'startedAtUtc': '2026-10-21T09:00:00Z',
          'lastPollAtUtc': '2026-10-21T10:00:00Z',
          'lastAlertAtUtc': null,
          'lastProcessedAlertId': null,
          'processedAlertsThisRun': 0,
          'lastError': 'Log path is not configured.',
          'lastErrorAtUtc': '2026-10-21T10:00:00Z',
          'engineState': 'NotMonitored',
          'engineStateVerified': false,
          'healthy': false,
          'message': 'The Snort JSON log watcher is not active.',
          'checkedAtUtc': '2026-10-21T10:00:00Z',
        };
      final alerts = StreamController<Map<String, dynamic>>.broadcast();
      addTearDown(alerts.close);

      await tester.pumpWidget(
        MaterialApp(
          home: Scaffold(
            body: SnortAlertsPage(
              api: api,
              alerts: alerts.stream,
              canManage: false,
              showDiagnostics: true,
              healthInterval: const Duration(hours: 1),
            ),
          ),
        ),
      );
      await tester.pumpAndSettle();

      expect(find.text('Ingestion degraded'), findsOneWidget);
      expect(find.text('Log watcher'), findsOneWidget);
      expect(find.text('Log file access'), findsOneWidget);
      expect(find.text('Ingestion state'), findsOneWidget);
      expect(find.text('Snort engine process'), findsOneWidget);
      expect(find.text('Last accepted alert event'), findsOneWidget);
      expect(find.text('Degraded'), findsWidgets);
      expect(find.text('No data'), findsWidgets);
      expect(find.text('Unknown'), findsOneWidget);
      expect(
        find.textContaining('Snort engine state is not verified'),
        findsOneWidget,
      );

      await tester.tap(find.text('View checks'));
      await tester.pumpAndSettle();
      expect(
        find.textContaining('Watcher is not active · Ingestion error'),
        findsOneWidget,
      );
      expect(
        find.textContaining('No alert log file is configured.'),
        findsOneWidget,
      );
      expect(
        find.textContaining('Ingestion error · 0 alert(s) ingested this run.'),
        findsOneWidget,
      );
      expect(
        find.textContaining(
          'Not monitored. The backend observes a file watcher, not the Snort process.',
        ),
        findsOneWidget,
      );
      expect(
        find.textContaining('No engine health is claimed.'),
        findsOneWidget,
      );
      expect(find.textContaining('Log path is not configured.'), findsWidgets);
    },
  );

  testWidgets('Snort health failure is shown as stale without erasing data', (
    tester,
  ) async {
    final api = _TestApiClient(_MemoryTokenStorage());
    final alerts = StreamController<Map<String, dynamic>>.broadcast();
    addTearDown(alerts.close);

    await tester.pumpWidget(
      MaterialApp(
        home: Scaffold(
          body: SnortAlertsPage(
            api: api,
            alerts: alerts.stream,
            canManage: false,
            showDiagnostics: true,
            healthInterval: const Duration(hours: 1),
          ),
        ),
      ),
    );
    await tester.pumpAndSettle();
    expect(find.text('Watcher active'), findsOneWidget);

    api.snortHealthError = const ApiException('Snort health request failed.');
    await tester.tap(find.byTooltip('Refresh Snort ingestion diagnostics'));
    await tester.pumpAndSettle();

    expect(find.text('Health stale'), findsOneWidget);
    expect(
      find.textContaining(
        'Latest health refresh failed: Snort health request failed.',
      ),
      findsOneWidget,
    );
    expect(find.text('Watcher active'), findsNothing);
    expect(find.text('The Snort JSON log watcher is active.'), findsOneWidget);
    expect(
      find.textContaining('Snort engine state is not verified'),
      findsOneWidget,
    );
  });

  testWidgets('Snort page shows Agent-reported IDS sensor status', (
    tester,
  ) async {
    final api = _TestApiClient(_MemoryTokenStorage());
    final alerts = StreamController<Map<String, dynamic>>.broadcast();
    addTearDown(alerts.close);

    await tester.pumpWidget(
      MaterialApp(
        home: Scaffold(
          body: SnortAlertsPage(
            api: api,
            alerts: alerts.stream,
            canManage: true,
            showDiagnostics: true,
            healthInterval: const Duration(hours: 1),
          ),
        ),
      ),
    );
    await tester.pumpAndSettle();

    expect(find.text('Suricata IDS sensors'), findsOneWidget);
    expect(find.text('Sensor running'), findsOneWidget);
    expect(find.textContaining('suricata 8.0.8'), findsOneWidget);
    expect(find.textContaining('Test Wi-Fi'), findsOneWidget);
    expect(find.textContaining('Detection-only'), findsOneWidget);
    expect(api.getPaths, contains('/api/v1/ids/status'));
  });

  testWidgets('IDS interface selection sends a reported identifier', (
    tester,
  ) async {
    final api = _TestApiClient(_MemoryTokenStorage());
    final alerts = StreamController<Map<String, dynamic>>.broadcast();
    addTearDown(alerts.close);

    await tester.pumpWidget(
      MaterialApp(
        home: Scaffold(
          body: SnortAlertsPage(
            api: api,
            alerts: alerts.stream,
            canManage: true,
            showDiagnostics: true,
            healthInterval: const Duration(hours: 1),
          ),
        ),
      ),
    );
    await tester.pumpAndSettle();

    await tester.scrollUntilVisible(
      find.text('Sensor details'),
      200,
      scrollable: find.byType(Scrollable).first,
    );
    await tester.pumpAndSettle();
    await tester.tap(find.text('Sensor details'));
    await tester.pumpAndSettle();

    expect(find.text('Suricata sensor: Test Sensor'), findsOneWidget);

    await tester.scrollUntilVisible(
      find.text('Ethernet'),
      300,
      scrollable: find.byType(Scrollable).last,
    );
    await tester.pumpAndSettle();
    expect(find.text('Ethernet'), findsOneWidget);

    final select = find.widgetWithText(TextButton, 'Select');
    await tester.ensureVisible(select);
    await tester.pumpAndSettle();
    await tester.tap(select);
    await tester.pumpAndSettle();

    expect(api.puts.single.$1, '/api/v1/ids/sensors/test-sensor-01/interface');
    expect(api.puts.single.$2, {'interfaceId': r'\Device\NPF_{DEF}'});
    expect(
      find.textContaining('Interface change requested for Test Sensor'),
      findsOneWidget,
    );
  });

  testWidgets('scoped host route starts with the exact Home query', (
    tester,
  ) async {
    final traffic = _TrafficFixture();
    addTearDown(traffic.service.dispose);

    await tester.pumpWidget(
      MaterialApp(
        home: NetworkHostsPage(
          service: traffic.service,
          initialQuery: '192.168.1.10',
        ),
      ),
    );
    await tester.pumpAndSettle();

    expect(
      find.textContaining(
        'Scoped search: "192.168.1.10" (local to loaded hosts).',
      ),
      findsOneWidget,
    );
    expect(
      find.text('1 matching · 2 loaded · local filtering only'),
      findsOneWidget,
    );
    expect(find.text('192.168.1.10'), findsWidgets);
    expect(find.text('192.168.1.11'), findsNothing);
    expect(traffic.requestCounts['/api/traffic/hosts'], 1);

    await tester.enterText(find.byType(TextField), 'workstation-2');
    await tester.pumpAndSettle();
    expect(find.text('192.168.1.11'), findsWidgets);
    expect(find.text('192.168.1.10'), findsNothing);

    await tester.tap(find.byTooltip('Clear host search'));
    await tester.pumpAndSettle();
    expect(find.text('192.168.1.10'), findsWidgets);
    expect(find.text('192.168.1.11'), findsWidgets);
  });

  testWidgets('focused flow route matches all supplied fields exactly', (
    tester,
  ) async {
    final traffic = _TrafficFixture()
      ..flowsOverride = [
        {
          'sourceIp': '192.168.1.10',
          'destinationIp': '203.0.113.20',
          'sourcePort': 51422,
          'destinationPort': 443,
          'transportProtocol': 'TCP',
          'applicationProtocol': 'TLS',
          'status': 'active',
        },
        {
          'sourceIp': '192.168.1.11',
          'destinationIp': '203.0.113.20',
          'sourcePort': 50000,
          'destinationPort': 443,
          'transportProtocol': 'TCP',
          'status': 'active',
        },
      ];
    addTearDown(traffic.service.dispose);

    await tester.pumpWidget(
      MaterialApp(
        home: LiveFlowsPage(
          service: traffic.service,
          pollInterval: const Duration(hours: 1),
          initialSourceIp: '192.168.1.10',
          initialDestinationIp: '203.0.113.20',
          initialSourcePort: 51422,
          initialDestinationPort: 443,
        ),
      ),
    );
    await tester.pumpAndSettle();

    expect(
      find.textContaining(
        'Home focus: 192.168.1.10:51422 → 203.0.113.20:443 · 1 of 2 loaded flow(s) match',
      ),
      findsOneWidget,
    );
    expect(find.text('192.168.1.10:51422 → 203.0.113.20:443'), findsOneWidget);
    expect(find.text('192.168.1.11:50000 → 203.0.113.20:443'), findsNothing);

    await tester.tap(find.text('Clear focus'));
    await tester.pumpAndSettle();
    expect(find.text('192.168.1.10:51422 → 203.0.113.20:443'), findsOneWidget);
    expect(find.text('192.168.1.11:50000 → 203.0.113.20:443'), findsOneWidget);
    expect(find.textContaining('loaded flow(s) match'), findsNothing);
  });

  testWidgets('an alert stream refreshes the canonical alert list', (
    tester,
  ) async {
    final api = _TestApiClient(_MemoryTokenStorage());
    final refresh = StreamController<dynamic>.broadcast();
    addTearDown(refresh.close);

    await tester.pumpWidget(
      MaterialApp(
        home: Scaffold(
          body: ApiResourceScreen(
            api: api,
            title: 'Alerts',
            endpoint: '/api/v1/alerts',
            category: ResourceCategory.alerts,
            refreshStream: refresh.stream,
          ),
        ),
      ),
    );
    await tester.pumpAndSettle();

    int alertRequests() =>
        api.getPaths.where((path) => path.startsWith('/api/v1/alerts?')).length;

    expect(alertRequests(), 1);
    refresh.add({'id': 55});
    await tester.pump(const Duration(milliseconds: 700));
    await tester.pump();
    expect(alertRequests(), 2);
  });

  testWidgets('alert details render the deterministic risk assessment', (
    tester,
  ) async {
    final api = _TestApiClient(_MemoryTokenStorage())
      ..alertsResponse = <String, dynamic>{
        'items': [
          {
            'id': 9,
            'message': 'Suspicious inbound scan',
            'severity': 'High',
            'riskScore': 80,
            'riskLevel': 'High',
          },
        ],
        'totalPages': 1,
      }
      ..alertDetailsResponse = {
        'id': 9,
        'message': 'Suspicious inbound scan',
        'severity': 'High',
        'riskScore': 80,
        'riskLevel': 'High',
        'riskFactors': ['External source address', 'High-severity rule'],
        'sourceIp': '203.0.113.7',
        'destinationIp': '10.0.0.5',
      };

    await tester.pumpWidget(
      MaterialApp(
        home: Scaffold(
          body: ApiResourceScreen(
            api: api,
            title: 'Alerts',
            endpoint: '/api/v1/alerts',
            category: ResourceCategory.alerts,
          ),
        ),
      ),
    );
    await tester.pumpAndSettle();
    expect(find.textContaining('Risk 80'), findsOneWidget);

    await tester.tap(find.text('Suspicious inbound scan'));
    await tester.pumpAndSettle();

    expect(find.text('Risk'), findsOneWidget);
    expect(find.text('80/100'), findsOneWidget);
    expect(find.text('External source address'), findsOneWidget);
  });

  testWidgets(
    'blocked IP details separate verified enforcement from record status',
    (tester) async {
      final api = _TestApiClient(_MemoryTokenStorage());
      final record = _blockedIpRecord();
      api
        ..blockedIpsResponse = [record]
        ..blockedIpDetailsResponse = record;

      await _pumpBlockedIpDetails(tester, api);

      expect(find.byKey(const ValueKey('enforcement-card')), findsOneWidget);
      expect(find.text('OS firewall enforcement'), findsOneWidget);
      expect(find.text('Active · verified'), findsOneWidget);
      expect(find.text('Application status: Blocked'), findsOneWidget);
      expect(find.text('OS read-back verified'), findsOneWidget);
      expect(find.text('Not verified by OS read-back'), findsNothing);
      expect(find.textContaining('NetSentinel-Block-abc'), findsOneWidget);
      expect(find.byKey(const ValueKey('enforcement-retry')), findsNothing);
      expect(find.byKey(const ValueKey('enforcement-remove')), findsOneWidget);
    },
  );

  testWidgets(
    'failed removal keeps unresolved state and verifies retry removal',
    (tester) async {
      final api = _TestApiClient(_MemoryTokenStorage());
      final failedRemoval = _blockedIpRecord(
        enforcementState: 'RemovalFailed',
        enforcementVerified: false,
        message: 'Read-back still found the managed rule.',
        lastAction: 'UnblockIpFailed',
        lastOutcome: 'Failed',
      );
      final verifiedRemoval = _blockedIpRecord(
        status: 'Unblocked',
        enforcementState: 'RemovalVerified',
        message: 'Managed rule removed and absent on read-back.',
        lastAction: 'UnblockIp',
        lastOutcome: 'Removed',
      );
      api
        ..blockedIpsResponse = [failedRemoval]
        ..blockedIpDetailsResponse = failedRemoval
        ..blockedIpDetailsAfterPost = verifiedRemoval
        ..blockedIpPostResponse = verifiedRemoval;

      await _pumpBlockedIpDetails(tester, api);

      expect(find.text('Removal failed'), findsOneWidget);
      expect(find.text('Not verified by OS read-back'), findsOneWidget);
      expect(
        find.textContaining('The OS rule may still exist'),
        findsOneWidget,
      );
      final remove = find.byKey(const ValueKey('enforcement-remove'));
      expect(remove, findsOneWidget);
      expect(find.text('Retry rule removal'), findsOneWidget);

      await tester.ensureVisible(remove);
      await tester.tap(remove);
      await tester.pumpAndSettle();
      expect(find.text('Remove managed firewall rule?'), findsOneWidget);
      expect(
        find.textContaining('A failed removal will keep the unresolved state'),
        findsOneWidget,
      );
      await tester.tap(find.text('Remove rule'));
      await tester.pumpAndSettle();

      expect(api.posts.last.$1, '/api/v1/blocked-ips/12/unblock');
      expect(find.text('Removed · verified'), findsOneWidget);
      expect(
        find.textContaining('Removal outcome: removal verified'),
        findsOneWidget,
      );
    },
  );

  testWidgets(
    'failed block exposes retry and only reports verified success after reload',
    (tester) async {
      final api = _TestApiClient(_MemoryTokenStorage());
      final failedBlock = _blockedIpRecord(
        status: 'Failed',
        enforcementState: 'EnforcementFailed',
        enforcementVerified: false,
        message: 'The requested operation requires elevation.',
        lastAction: 'BlockIpFailed',
        lastOutcome: 'PrivilegeRequired',
      );
      final verifiedBlock = _blockedIpRecord();
      api
        ..blockedIpsResponse = [failedBlock]
        ..blockedIpDetailsResponse = failedBlock
        ..blockedIpDetailsAfterPost = verifiedBlock
        ..blockedIpPostResponse = verifiedBlock;

      await _pumpBlockedIpDetails(tester, api);

      expect(find.text('Block failed'), findsOneWidget);
      expect(find.text('Not verified by OS read-back'), findsOneWidget);
      expect(find.text('Application status: Failed'), findsOneWidget);
      final retry = find.byKey(const ValueKey('enforcement-retry'));
      expect(retry, findsOneWidget);

      await tester.ensureVisible(retry);
      await tester.tap(retry);
      await tester.pumpAndSettle();
      expect(find.text('Retry block enforcement?'), findsOneWidget);
      await tester.tap(find.text('Retry'));
      await tester.pumpAndSettle();

      expect(api.posts.last.$1, '/api/v1/blocked-ips/12/retry');
      expect(find.text('Active · verified'), findsOneWidget);
      expect(
        find.textContaining('Retry outcome: enforcement verified'),
        findsOneWidget,
      );
    },
  );

  testWidgets(
    'an unconfirmed success response never claims firewall verification',
    (tester) async {
      final api = _TestApiClient(_MemoryTokenStorage());
      final failedBlock = _blockedIpRecord(
        status: 'Failed',
        enforcementState: 'EnforcementFailed',
        enforcementVerified: false,
        message: 'The requested operation requires elevation.',
        lastAction: 'BlockIpFailed',
        lastOutcome: 'PrivilegeRequired',
      );
      api
        ..blockedIpsResponse = [failedBlock]
        ..blockedIpDetailsResponse = failedBlock
        ..blockedIpPostResponse = null;

      await _pumpBlockedIpDetails(tester, api);

      final retry = find.byKey(const ValueKey('enforcement-retry'));
      await tester.ensureVisible(retry);
      await tester.tap(retry);
      await tester.pumpAndSettle();
      await tester.tap(find.text('Retry'));
      await tester.pumpAndSettle();

      expect(find.textContaining('no success is claimed'), findsOneWidget);
      expect(find.text('Block failed'), findsOneWidget);
      expect(find.text('Active · verified'), findsNothing);
    },
  );

  testWidgets('viewers see enforcement evidence without mutation controls', (
    tester,
  ) async {
    final api = _TestApiClient(_MemoryTokenStorage());
    final record = _blockedIpRecord();
    api
      ..blockedIpsResponse = [record]
      ..blockedIpDetailsResponse = record;

    await _pumpBlockedIpDetails(tester, api, canManage: false);

    expect(find.text('Active · verified'), findsOneWidget);
    expect(find.byKey(const ValueKey('enforcement-remove')), findsNothing);
    expect(find.byKey(const ValueKey('enforcement-retry')), findsNothing);
    expect(
      find.textContaining('Admin or SecurityAnalyst role is required'),
      findsOneWidget,
    );
  });

  testWidgets(
    'shared background artwork is bundled and painted behind content',
    (tester) async {
      final data = await rootBundle.load(AppBackground.assetPath);
      expect(data.lengthInBytes, greaterThan(1024));

      await tester.pumpWidget(
        const MaterialApp(
          home: AppBackground(child: Text('transparent content')),
        ),
      );

      expect(find.byType(AppBackground), findsOneWidget);
      expect(find.byType(Image), findsOneWidget);
      expect(find.text('transparent content'), findsOneWidget);
    },
  );

  test('developer diagnostics service parses the secured contract', () async {
    final storage = _MemoryTokenStorage()..values['access_token'] = 'token';
    final api = ApiClient(
      baseUrl: 'https://api.example.test',
      tokenStorage: storage,
      client: _JsonHttpClient(200, {
        'checkedAtUtc': '2026-10-21T10:00:00Z',
        'backend': {'status': 'Healthy', 'version': '1.0.0'},
        'ids': {
          'status': 'Healthy',
          'sensors': [
            {
              'sensorId': 'sensor-1',
              'name': 'Test Sensor',
              'status': 'Running',
            },
          ],
        },
      }),
    );

    final diagnostics = await DeveloperDiagnosticsService(api: api).load();

    expect(diagnostics.checkedAtUtc, DateTime.utc(2026, 10, 21, 10));
    expect(diagnostics.section('backend')['status'], 'Healthy');
    expect(diagnostics.sensors.single['name'], 'Test Sensor');
  });

  testWidgets('developer diagnostics page surfaces backend failures', (
    tester,
  ) async {
    final api = _TestApiClient(_MemoryTokenStorage())
      ..developerDiagnosticsError = const ApiException(
        'Developer diagnostics were rate limited.',
        statusCode: 429,
      );

    await tester.pumpWidget(
      MaterialApp(
        home: Scaffold(
          body: DeveloperDiagnosticsPage(
            api: api,
            hubStatus: AlertHubConnectionStatus.connected,
            onReconnect: () async {},
          ),
        ),
      ),
    );
    await tester.pumpAndSettle();

    expect(find.text('Developer diagnostics unavailable'), findsOneWidget);
    expect(
      find.text('Developer diagnostics were rate limited.'),
      findsOneWidget,
    );
    expect(find.text('Retry'), findsOneWidget);
  });

  testWidgets('User Mode hides diagnostics and backend settings', (
    tester,
  ) async {
    tester.view.physicalSize = const Size(390, 844);
    tester.view.devicePixelRatio = 1;
    addTearDown(tester.view.resetPhysicalSize);
    addTearDown(tester.view.resetDevicePixelRatio);

    final storage = _MemoryTokenStorage();
    final api = _TestApiClient(storage);
    final traffic = _TrafficFixture();
    addTearDown(traffic.service.dispose);
    final session = SessionController(api: api, tokenStorage: storage)
      ..user = {
        'id': 7,
        'name': 'Viewer',
        'email': 'viewer@example.com',
        'role': 'Viewer',
        'roles': ['Viewer'],
      };
    final theme = ThemeController();
    addTearDown(theme.dispose);

    await tester.pumpWidget(
      MaterialApp(
        home: WorkspaceShell(
          session: session,
          api: api,
          alertHub: _NoopAlertHub(storage),
          trafficApi: traffic.service,
          analyzeApi: _FakeAnalyzeApi(),
          assistantApi: _FakeAssistantApi(),
          themeController: theme,
        ),
      ),
    );
    await tester.pumpAndSettle();

    expect(find.text('ntopng reachability'), findsNothing);
    expect(find.textContaining('Polling interval'), findsNothing);

    await tester.tap(find.text('More').last);
    await tester.pumpAndSettle();
    expect(find.text('Developer diagnostics'), findsNothing);

    await tester.scrollUntilVisible(
      find.text('Settings'),
      150,
      scrollable: find.byType(Scrollable).last,
    );
    await tester.pumpAndSettle();
    await tester.tap(find.text('Settings'));
    await tester.pumpAndSettle();
    expect(find.text('Backend API'), findsNothing);
    expect(find.text('Environment'), findsNothing);
    expect(find.text('Dark mode'), findsOneWidget);
    expect(find.text('Sign out'), findsOneWidget);

    await tester.tap(find.byTooltip('Profile'));
    await tester.pumpAndSettle();
    expect(find.text('Account ID'), findsNothing);
    expect(find.text('Roles'), findsOneWidget);
    expect(find.text('Viewer'), findsWidgets);

    expect(api.getPaths, isNot(contains('/api/v1/developer/diagnostics')));
    expect(api.getPaths, isNot(contains('/api/v1/snort/health')));
    session.dispose();
  });

  testWidgets('Developer role reveals diagnostics and backend settings', (
    tester,
  ) async {
    tester.view.physicalSize = const Size(390, 844);
    tester.view.devicePixelRatio = 1;
    addTearDown(tester.view.resetPhysicalSize);
    addTearDown(tester.view.resetDevicePixelRatio);

    final storage = _MemoryTokenStorage();
    final api = _TestApiClient(storage, role: 'Developer');
    final traffic = _TrafficFixture();
    addTearDown(traffic.service.dispose);

    await tester.pumpWidget(
      NetSentinelApp(
        api: api,
        tokenStorage: storage,
        alertHub: _NoopAlertHub(storage),
        trafficApi: traffic.service,
      ),
    );
    await tester.pump(const Duration(milliseconds: 200));
    await tester.pumpAndSettle();

    await tester.enterText(
      find.byType(TextFormField).first,
      'developer@example.com',
    );
    await tester.enterText(find.byType(TextFormField).last, 'test-password');
    await tester.tap(find.widgetWithText(FilledButton, 'Sign in'));
    await _pumpUntilFound(tester, find.text('HOSTS'));
    await tester.pumpAndSettle();

    expect(find.textContaining('poll 5s'), findsOneWidget);

    await tester.tap(find.text('Alerts').last);
    await _pumpUntilFound(tester, find.text('Watcher active'));
    expect(api.getPaths, contains('/api/v1/snort/health'));
    expect(api.getPaths, contains('/api/v1/ids/status'));

    await tester.tap(find.text('More').last);
    await tester.pumpAndSettle();
    await tester.scrollUntilVisible(
      find.text('Developer diagnostics'),
      150,
      scrollable: find.byType(Scrollable).last,
    );
    await tester.pumpAndSettle();
    await tester.tap(find.text('Developer diagnostics'));
    await _pumpUntilFound(tester, find.text('Backend'));
    await tester.pumpAndSettle();
    expect(find.text('Backend'), findsOneWidget);
    expect(api.getPaths, contains('/api/v1/developer/diagnostics'));
    await tester.scrollUntilVisible(
      find.text('Runtime'),
      300,
      scrollable: find.byType(Scrollable).last,
    );
    expect(find.text('Runtime'), findsOneWidget);

    await tester.tap(find.text('More').last);
    await tester.pumpAndSettle();
    await tester.scrollUntilVisible(
      find.text('Settings'),
      150,
      scrollable: find.byType(Scrollable).last,
    );
    await tester.pumpAndSettle();
    await tester.tap(find.text('Settings'));
    await tester.pumpAndSettle();
    expect(find.text('Backend API'), findsOneWidget);
    expect(find.text('Environment'), findsOneWidget);
  });

  testWidgets('alert details filter internal fields unless Developer', (
    tester,
  ) async {
    tester.view.physicalSize = const Size(800, 1600);
    tester.view.devicePixelRatio = 1;
    addTearDown(tester.view.resetPhysicalSize);
    addTearDown(tester.view.resetDevicePixelRatio);

    final api = _TestApiClient(_MemoryTokenStorage());
    final record = <String, dynamic>{
      'id': 42,
      'occurredAt': '2026-10-21T10:00:00Z',
      'sourceIp': '192.0.2.10',
      'destinationIp': '192.0.2.20',
      'message': 'Suspicious traffic',
      'packetNumber': 77,
      'eventFingerprint': 'fp-123',
      'rawPayload': 'raw-json',
      'sensorId': 'sensor-1',
      'engine': 'suricata',
    };
    api.alertDetailsResponse = record;

    await tester.pumpWidget(
      MaterialApp(
        home: ApiResourceDetailsScreen(
          api: api,
          title: 'Alerts',
          endpoint: '/api/v1/alerts',
          category: ResourceCategory.alerts,
          record: record,
        ),
      ),
    );
    await tester.pumpAndSettle();

    expect(find.text('Source Ip'), findsOneWidget);
    expect(find.text('Suspicious traffic'), findsWidgets);
    expect(find.text('Packet Number'), findsNothing);
    expect(find.text('Event Fingerprint'), findsNothing);
    expect(find.text('Raw Payload'), findsNothing);
    expect(find.text('Sensor Id'), findsNothing);

    await tester.pumpWidget(
      MaterialApp(
        home: ApiResourceDetailsScreen(
          api: api,
          title: 'Alerts',
          endpoint: '/api/v1/alerts',
          category: ResourceCategory.alerts,
          record: record,
          showTechnicalDetails: true,
        ),
      ),
    );
    await tester.pumpAndSettle();

    expect(find.text('Packet Number'), findsOneWidget);
    expect(find.text('77'), findsOneWidget);
    expect(find.text('Event Fingerprint'), findsOneWidget);
    expect(find.text('Raw Payload'), findsOneWidget);
    expect(find.text('Sensor Id'), findsOneWidget);
  });

  testWidgets('app opens the workspace and navigates to Snort and Analyze', (
    tester,
  ) async {
    tester.view.physicalSize = const Size(390, 844);
    tester.view.devicePixelRatio = 1;
    addTearDown(tester.view.resetPhysicalSize);
    addTearDown(tester.view.resetDevicePixelRatio);

    final storage = _MemoryTokenStorage();
    final api = _TestApiClient(storage);
    final traffic = _TrafficFixture();
    addTearDown(traffic.service.dispose);
    final analyze = _FakeAnalyzeApi();
    final assistant = _FakeAssistantApi();
    await tester.pumpWidget(
      NetSentinelApp(
        api: api,
        tokenStorage: storage,
        alertHub: _NoopAlertHub(storage),
        trafficApi: traffic.service,
        analyzeApi: analyze,
        assistantApi: assistant,
      ),
    );
    await tester.pump(const Duration(milliseconds: 200));
    expect(find.byType(NetSentinelLogo), findsOneWidget);
    expect(find.byType(AppBackground), findsOneWidget);
    await tester.pumpAndSettle();

    await tester.enterText(
      find.byType(TextFormField).first,
      'admin@example.com',
    );
    await tester.enterText(find.byType(TextFormField).last, 'test-password');
    await tester.tap(find.widgetWithText(FilledButton, 'Sign in'));
    await _pumpUntilFound(tester, find.text('HOSTS'));

    expect(find.text('Alerts').last, findsOneWidget);
    expect(find.text('Developer diagnostics'), findsNothing);
    expect(find.text('Dashboard'), findsNothing);
    expect(find.text('Traffic'), findsNothing);
    expect(find.text('Devices'), findsNothing);
    expect(find.text('Incidents'), findsNothing);
    expect(find.byTooltip('Notifications'), findsNothing);
    expect(find.byTooltip('Assistant'), findsNothing);
    expect(find.byType(AssistantMascotButton), findsOneWidget);
    expect(find.byTooltip('AI Assistant'), findsOneWidget);
    expect(find.byType(LiveTrafficIcon), findsOneWidget);
    expect(find.byIcon(Icons.monitor_heart_outlined), findsNothing);
    expect(find.byTooltip('Live Monitoring'), findsOneWidget);
    expect(find.byTooltip('Profile'), findsOneWidget);

    await tester.tap(find.text('Alerts').last);
    await _pumpUntilFound(tester, find.text('No alerts'));
    expect(
      find.textContaining('Snort engine state is not verified'),
      findsNothing,
    );
    expect(api.getPaths, isNot(contains('/api/v1/snort/health')));
    expect(api.getPaths, isNot(contains('/api/v1/ids/status')));

    await tester.tap(find.text('Analyze').last);
    await _pumpUntilFound(tester, find.text('Windows Agent'));
    await tester.pumpAndSettle();
    expect(find.text('Online'), findsOneWidget);
    await tester.scrollUntilVisible(
      find.text('Start capture'),
      260,
      scrollable: find.byType(Scrollable).first,
    );
    await tester.pumpAndSettle();
    expect(find.text('Start capture'), findsOneWidget);
    expect(api.getPaths, isNot(contains('/api/v1/devices')));

    await tester.pumpWidget(const SizedBox());
    await tester.pump();
  });

  testWidgets('header opens Live Monitoring and the assistant sheet', (
    tester,
  ) async {
    tester.view.physicalSize = const Size(390, 844);
    tester.view.devicePixelRatio = 1;
    addTearDown(tester.view.resetPhysicalSize);
    addTearDown(tester.view.resetDevicePixelRatio);

    final storage = _MemoryTokenStorage();
    final api = _TestApiClient(storage);
    final traffic = _TrafficFixture();
    addTearDown(traffic.service.dispose);
    await tester.pumpWidget(
      NetSentinelApp(
        api: api,
        tokenStorage: storage,
        alertHub: _NoopAlertHub(storage),
        trafficApi: traffic.service,
        analyzeApi: _FakeAnalyzeApi(),
        assistantApi: _FakeAssistantApi(),
      ),
    );
    await tester.pump(const Duration(milliseconds: 200));
    await tester.pumpAndSettle();

    await tester.enterText(
      find.byType(TextFormField).first,
      'admin@example.com',
    );
    await tester.enterText(find.byType(TextFormField).last, 'test-password');
    await tester.tap(find.widgetWithText(FilledButton, 'Sign in'));
    await _pumpUntilFound(tester, find.text('HOSTS'));

    await tester.tap(find.byTooltip('Live Monitoring'));
    await _pumpUntilFound(tester, find.text('Live Flow'));
    expect(find.text('Live Monitoring'), findsOneWidget);
    expect(find.text('Live Topology'), findsOneWidget);

    await tester.scrollUntilVisible(
      find.text('Protocol Distribution'),
      300,
      scrollable: find.byType(Scrollable).first,
    );
    await tester.pumpAndSettle();
    expect(find.text('Protocol Distribution'), findsOneWidget);

    await tester.scrollUntilVisible(
      find.text('Active Flows'),
      300,
      scrollable: find.byType(Scrollable).first,
    );
    await tester.pumpAndSettle();
    expect(find.text('Active Flows'), findsOneWidget);

    await tester.tap(find.byTooltip('Back'));
    await tester.pumpAndSettle();
    expect(find.text('HOSTS'), findsOneWidget);

    await tester.tap(find.byType(AssistantMascotButton));
    await _pumpUntilFound(tester, find.text('Assistant setup required'));
    await tester.pumpAndSettle();
    expect(find.text('AI Assistant'), findsOneWidget);
    expect(find.text('Gemini'), findsNothing);

    await tester.binding.handlePopRoute();
    await tester.pumpAndSettle();
    expect(find.text('Assistant setup required'), findsNothing);
    expect(find.text('HOSTS'), findsOneWidget);

    await tester.tap(find.byType(AssistantMascotButton));
    await _pumpUntilFound(tester, find.text('Assistant setup required'));
    await tester.pumpAndSettle();
    await tester.tap(find.byTooltip('Close'));
    await tester.pumpAndSettle();
    expect(find.text('HOSTS'), findsOneWidget);

    await tester.pumpWidget(const SizedBox());
    await tester.pump();
  });

  test('parses additive ntopng telemetry from a captured backend payload', () {
    final flow = TrafficFlow.fromJson({
      'flowKey': '2291222170',
      'sourceIp': '192.168.1.6',
      'sourceName': 'test-workstation',
      'destinationIp': '199.232.82.172',
      'destinationName': 'msedge.f.dl.delivery.mp.microsoft.com',
      'sourcePort': 58018,
      'destinationPort': 80,
      'transportProtocol': 'TCP',
      'applicationProtocol': 'HTTP.WindowsUpdate',
      'status': 'active',
      'receivedBytes': 1880403,
      'transmittedBytes': 92139741,
      'totalBytes': 94020144,
      'throughputBitsPerSecond': 2541796.5,
      'throughputPacketsPerSecond': 314.02435302734,
      'durationSeconds': 309,
      'startTimeUtc': '2026-11-27T08:19:44Z',
      'lastSeenUtc': '2026-11-27T08:23:33Z',
    });
    expect(flow.flowKeyRaw, '2291222170');
    expect(flow.sourceName, 'test-workstation');
    expect(flow.destinationName, 'msedge.f.dl.delivery.mp.microsoft.com');
    expect(flow.totalBytes, 94020144);
    expect(flow.effectiveTotalBytes, 94020144);
    expect(flow.throughputBitsPerSecond, 2541796.5);
    expect(flow.throughputPacketsPerSecond, 314.02435302734);
    expect(flow.durationSeconds, 309);
    expect(flow.lastSeenUtc, DateTime.utc(2026, 11, 27, 8, 23, 33));

    final host = NetworkHost.fromJson({
      'ipAddress': '192.168.1.6',
      'hostname': 'test-workstation',
      'receivedBytes': 100,
      'transmittedBytes': 200,
      'totalBytes': 300,
      'throughputBitsPerSecond': 4096.0,
      'throughputPacketsPerSecond': 7.5,
      'activeFlowCount': 4,
      'lastSeenUtc': '2026-11-27T08:23:03Z',
    });
    expect(host.throughputBitsPerSecond, 4096.0);
    expect(host.throughputPacketsPerSecond, 7.5);
    expect(host.activeFlowCount, 4);

    final health = NtopngHealth.fromJson({
      'reachable': true,
      'authenticated': true,
      'status': 'ok',
      'interfaceId': 9,
      'interfaceName': 'Test Wireless Adapter',
      'checkedAtUtc': '2026-11-27T08:23:32Z',
    });
    expect(health.interfaceId, 9);
    expect(health.authenticated, isTrue);
  });

  test('topology aggregates directional flows and preserves real counters', () {
    final now = DateTime.utc(2026, 11, 27, 8, 23, 33);
    final host = NetworkHost(
      ipAddress: '192.168.1.6',
      hostname: 'test-workstation',
    );
    final flows = [
      TrafficFlow(
        sourceIp: '192.168.1.6',
        destinationIp: '199.232.82.172',
        sourcePort: 58018,
        destinationPort: 80,
        transportProtocol: 'TCP',
        applicationProtocol: 'HTTP.WindowsUpdate',
        totalBytes: 100,
        throughputBitsPerSecond: 1000,
        throughputPacketsPerSecond: 2,
        startTimeUtc: now.subtract(const Duration(seconds: 10)),
        lastSeenUtc: now.subtract(const Duration(seconds: 2)),
      ),
      TrafficFlow(
        sourceIp: '192.168.1.6',
        destinationIp: '199.232.82.172',
        sourcePort: 58019,
        destinationPort: 80,
        transportProtocol: 'TCP',
        applicationProtocol: 'HTTP.WindowsUpdate',
        totalBytes: 300,
        throughputBitsPerSecond: 3000,
        throughputPacketsPerSecond: 4,
        startTimeUtc: now.subtract(const Duration(seconds: 8)),
        lastSeenUtc: now.subtract(const Duration(seconds: 1)),
      ),
      TrafficFlow(
        sourceIp: '199.232.82.172',
        destinationIp: '192.168.1.6',
        destinationPort: 58018,
        transportProtocol: 'TCP',
        totalBytes: 50,
        lastSeenUtc: now.subtract(const Duration(seconds: 20)),
      ),
    ];

    final graph = TopologyGraph.from([host], flows);

    expect(graph.nodes.map((node) => node.ip), contains('192.168.1.6'));
    expect(graph.nodes.map((node) => node.ip), contains('199.232.82.172'));
    expect(
      graph.nodes.firstWhere((node) => node.ip == '199.232.82.172').label,
      '199.232.82.172',
    );
    expect(
      graph.nodes.firstWhere((node) => node.ip == '192.168.1.6').flowCount,
      3,
    );

    final forward = graph.edges.singleWhere(
      (edge) =>
          edge.source == '192.168.1.6' && edge.destination == '199.232.82.172',
    );
    expect(forward.flowCount, 2);
    expect(forward.totalBytes, 400);
    expect(forward.throughputBitsPerSecond, 4000);
    expect(forward.throughputPacketsPerSecond, 6);
    expect(forward.protocols, ['TCP']);
    expect(forward.applicationProtocols, ['HTTP.WindowsUpdate']);
    expect(forward.flow.sourcePort, 58019);
    expect(forward.firstSeenUtc, now.subtract(const Duration(seconds: 10)));
    expect(forward.lastSeenUtc, now.subtract(const Duration(seconds: 1)));
    expect(forward.isFresh(now, const Duration(seconds: 5)), isTrue);
    expect(forward.isFresh(now, const Duration(milliseconds: 500)), isFalse);

    final reverse = graph.edges.singleWhere(
      (edge) =>
          edge.source == '199.232.82.172' && edge.destination == '192.168.1.6',
    );
    expect(reverse.flowCount, 1);
    expect(reverse.totalBytes, 50);
    expect(reverse.isFresh(now, const Duration(seconds: 30)), isTrue);

    final withoutTimestamp = TopologyGraph.from([], [
      TrafficFlow(sourceIp: '2001:db8::1', destinationIp: '2001:db8::2'),
    ]);
    expect(withoutTimestamp.edges.single.source, '2001:db8::1');
    expect(withoutTimestamp.edges.single.destination, '2001:db8::2');
    expect(
      withoutTimestamp.edges.single.isFresh(now, const Duration(hours: 1)),
      isFalse,
    );
  });

  test('topology caps nodes and edges without inventing links', () {
    final hosts = List.generate(
      20,
      (index) => NetworkHost(
        ipAddress: '10.0.0.${index + 1}',
        hostname: 'host-${index + 1}',
      ),
    );
    final hostGraph = TopologyGraph.from(hosts, [], maxNodes: 5);
    expect(hostGraph.nodes.length, 5);
    expect(hostGraph.edges, isEmpty);

    final flows = List.generate(
      20,
      (index) => TrafficFlow(
        sourceIp: '10.1.0.${index + 1}',
        destinationIp: '10.2.0.${index + 1}',
        totalBytes: index + 1,
      ),
    );
    final flowGraph = TopologyGraph.from([], flows, maxNodes: 40, maxEdges: 3);
    expect(flowGraph.edges.length, 3);
    expect(flowGraph.edges.map((edge) => edge.totalBytes).toSet(), {
      18,
      19,
      20,
    });
    expect(flowGraph.edges.map((edge) => edge.source).toList(), [
      '10.1.0.18',
      '10.1.0.19',
      '10.1.0.20',
    ]);
    expect(
      flowGraph.edges.every((edge) => edge.source != edge.destination),
      isTrue,
    );
  });

  test(
    'topology keeps flow endpoints when the host page fills the node cap',
    () {
      // Mirrors a live ntopng host page dominated by remote CDN addresses. A
      // host-first cap would draw no edges even though flows are present.
      final hosts = List.generate(
        20,
        (index) => NetworkHost(ipAddress: '104.16.$index.1'),
      );
      final now = DateTime.utc(2026, 11, 28, 10);
      final flows = [
        TrafficFlow(
          sourceIp: '192.168.1.6',
          destinationIp: '105.203.193.45',
          transportProtocol: 'UDP',
          applicationProtocol: 'QUIC.YouTube',
          totalBytes: 14262133,
          throughputBitsPerSecond: 1194476.375,
          lastSeenUtc: now.subtract(const Duration(seconds: 2)),
        ),
      ];

      final graph = TopologyGraph.from(hosts, flows);

      expect(graph.edges, hasLength(1));
      expect(graph.edges.single.source, '192.168.1.6');
      expect(graph.edges.single.destination, '105.203.193.45');
      expect(
        graph.edges.single.isFresh(now, const Duration(seconds: 5)),
        isTrue,
      );
      expect(
        graph.nodes.map((node) => node.ip),
        containsAll(['192.168.1.6', '105.203.193.45']),
      );
      expect(graph.nodes.length, 14);
    },
  );

  test('topology never selects an edge beyond the node cap', () {
    final flows = [
      TrafficFlow(sourceIp: '10.0.0.1', destinationIp: '10.0.1.1'),
      TrafficFlow(sourceIp: '10.0.0.2', destinationIp: '10.0.1.2'),
      TrafficFlow(sourceIp: '10.0.0.3', destinationIp: '10.0.1.3'),
    ];

    final graph = TopologyGraph.from([], flows, maxNodes: 2, maxEdges: 16);

    expect(graph.nodes, hasLength(2));
    expect(graph.edges, hasLength(1));
    expect(
      {graph.edges.single.source, graph.edges.single.destination},
      {'10.0.0.1', '10.0.1.1'},
    );
  });

  test('session startup always completes when secure storage fails', () async {
    final session = SessionController(
      api: _TestApiClient(_MemoryTokenStorage()),
      tokenStorage: _ThrowingTokenStorage(),
    );

    await session.initialize();

    expect(session.isReady, isTrue);
    expect(session.isAuthenticated, isFalse);
    session.dispose();
  });

  testWidgets('session expiry notice is shown and cleared after sign in', (
    tester,
  ) async {
    final storage = _MemoryTokenStorage();
    final session = SessionController(
      api: _TestApiClient(storage),
      tokenStorage: storage,
    );
    await session.expire();

    await tester.pumpWidget(MaterialApp(home: LoginScreen(session: session)));

    expect(
      find.text('Your session expired. Please sign in again.'),
      findsOneWidget,
    );

    await tester.enterText(
      find.byType(TextFormField).first,
      'admin@example.com',
    );
    await tester.enterText(find.byType(TextFormField).last, 'password');
    await tester.tap(find.widgetWithText(FilledButton, 'Sign in'));
    await tester.pumpAndSettle();

    expect(session.notice, isNull);
    expect(session.isAuthenticated, isTrue);
    session.dispose();
  });

  testWidgets('/signup route reuses the login form in registration mode', (
    tester,
  ) async {
    tester.view.physicalSize = const Size(390, 844);
    tester.view.devicePixelRatio = 1;
    addTearDown(tester.view.resetPhysicalSize);
    addTearDown(tester.view.resetDevicePixelRatio);

    final storage = _MemoryTokenStorage();
    final traffic = _TrafficFixture();
    addTearDown(traffic.service.dispose);
    await tester.pumpWidget(
      NetSentinelApp(
        api: _TestApiClient(storage),
        tokenStorage: storage,
        alertHub: _NoopAlertHub(storage),
        trafficApi: traffic.service,
      ),
    );
    await tester.pump(const Duration(milliseconds: 200));
    await tester.pumpAndSettle();

    await tester.tap(find.text('New to NetSentinel? Create account'));
    await tester.pumpAndSettle();
    expect(find.text('Create account'), findsWidgets);
    expect(find.text('Full name'), findsOneWidget);

    await tester.tap(find.text('Already have an account? Sign in'));
    await tester.pumpAndSettle();
    expect(find.text('Sign in'), findsWidgets);
  });

  testWidgets('sign out requires confirmation and clears the session', (
    tester,
  ) async {
    tester.view.physicalSize = const Size(390, 844);
    tester.view.devicePixelRatio = 1;
    addTearDown(tester.view.resetPhysicalSize);
    addTearDown(tester.view.resetDevicePixelRatio);

    final storage = _MemoryTokenStorage();
    final traffic = _TrafficFixture();
    addTearDown(traffic.service.dispose);
    await tester.pumpWidget(
      NetSentinelApp(
        api: _TestApiClient(storage),
        tokenStorage: storage,
        alertHub: _NoopAlertHub(storage),
        trafficApi: traffic.service,
      ),
    );
    await tester.pump(const Duration(milliseconds: 200));
    await tester.pumpAndSettle();
    await tester.enterText(
      find.byType(TextFormField).first,
      'admin@example.com',
    );
    await tester.enterText(find.byType(TextFormField).last, 'password');
    await tester.tap(find.widgetWithText(FilledButton, 'Sign in'));
    await _pumpUntilFound(tester, find.text('HOSTS'));

    await tester.tap(find.text('More').last);
    await tester.pumpAndSettle();
    await tester.ensureVisible(find.text('Sign out'));
    await tester.tap(find.text('Sign out'));
    await tester.pumpAndSettle();
    expect(find.text('Sign out?'), findsOneWidget);

    await tester.tap(find.text('Cancel'));
    await tester.pumpAndSettle();
    expect(storage.values['access_token'], isNotEmpty);

    await tester.tap(find.text('Sign out'));
    await tester.pumpAndSettle();
    await tester.tap(find.widgetWithText(FilledButton, 'Sign out'));
    await _pumpUntilFound(tester, find.text('Sign in'));
    expect(storage.values, isEmpty);
  });

  testWidgets('theme defaults to dark and persists the chosen appearance', (
    tester,
  ) async {
    SharedPreferences.setMockInitialValues(<String, Object>{});

    final controller = await ThemeController.load();
    addTearDown(controller.dispose);
    expect(controller.isDark, isTrue);
    expect(AppTheme.isDark, isTrue);

    await controller.setDark(false);
    expect(controller.isDark, isFalse);
    expect(AppTheme.isDark, isFalse);

    final reloadedLight = await ThemeController.load();
    addTearDown(reloadedLight.dispose);
    expect(reloadedLight.isDark, isFalse);

    await reloadedLight.setDark(true);
    final reloadedDark = await ThemeController.load();
    addTearDown(reloadedDark.dispose);
    expect(reloadedDark.isDark, isTrue);
    expect(AppTheme.isDark, isTrue);
  });

  testWidgets(
    'workspace uses Home, Analyze, Alerts, and More without removed destinations',
    (tester) async {
      tester.view.physicalSize = const Size(390, 844);
      tester.view.devicePixelRatio = 1;
      addTearDown(tester.view.resetPhysicalSize);
      addTearDown(tester.view.resetDevicePixelRatio);

      final storage = _MemoryTokenStorage();
      final api = _TestApiClient(storage);
      final traffic = _TrafficFixture();
      addTearDown(traffic.service.dispose);
      final theme = ThemeController();
      addTearDown(theme.dispose);
      final session = SessionController(api: api, tokenStorage: storage)
        ..user = {
          'id': 7,
          'name': 'Analyst',
          'email': 'analyst@example.com',
          'role': 'SecurityAnalyst',
          'roles': ['SecurityAnalyst'],
        };

      await tester.pumpWidget(
        MaterialApp(
          home: WorkspaceShell(
            session: session,
            api: api,
            alertHub: _NoopAlertHub(storage),
            trafficApi: traffic.service,
            analyzeApi: _FakeAnalyzeApi(),
            assistantApi: _FakeAssistantApi(),
            themeController: theme,
          ),
        ),
      );
      await tester.pumpAndSettle();

      final navigation = tester.widget<NavigationBar>(
        find.byType(NavigationBar),
      );
      expect(
        navigation.destinations
            .map((destination) => (destination as NavigationDestination).label)
            .toList(),
        ['Home', 'Analyze', 'Alerts', 'More'],
      );
      expect(find.text('Home'), findsOneWidget);
      expect(find.text('Analyze'), findsOneWidget);
      expect(find.text('Alerts').last, findsOneWidget);
      expect(find.text('Devices'), findsNothing);
      expect(find.text('Incidents'), findsNothing);
      expect(find.byIcon(Icons.notifications_outlined), findsNothing);
      expect(find.byTooltip('Notifications'), findsNothing);
      expect(find.textContaining('Connecting Live Alerts'), findsNothing);
      expect(find.textContaining('Reconnecting Live Alerts'), findsNothing);
      expect(find.byTooltip('Assistant'), findsNothing);
      expect(find.byType(AssistantMascotButton), findsOneWidget);
      expect(find.byType(LiveTrafficIcon), findsOneWidget);
      expect(find.byTooltip('Live Monitoring'), findsOneWidget);
      expect(find.byTooltip('Profile'), findsOneWidget);

      await tester.tap(find.text('Analyze'));
      await tester.pumpAndSettle();
      expect(find.text('Windows Agent'), findsOneWidget);

      await tester.tap(find.byTooltip('Live Monitoring'));
      await tester.pumpAndSettle();
      expect(find.text('Live Flow'), findsOneWidget);
      expect(find.text('Live Topology'), findsOneWidget);

      await tester.tap(find.byType(AssistantMascotButton));
      await tester.pumpAndSettle();
      expect(find.text('Assistant setup required'), findsOneWidget);
      await tester.tap(find.byTooltip('Close'));
      await tester.pumpAndSettle();
      expect(find.text('Assistant setup required'), findsNothing);

      await tester.pumpWidget(const SizedBox());
      await tester.pump();
      session.dispose();
    },
  );

  testWidgets(
    'connection strip appears only while the live alert hub is connecting',
    (tester) async {
      tester.view.physicalSize = const Size(390, 844);
      tester.view.devicePixelRatio = 1;
      addTearDown(tester.view.resetPhysicalSize);
      addTearDown(tester.view.resetDevicePixelRatio);

      final storage = _MemoryTokenStorage();
      final api = _TestApiClient(storage);
      final traffic = _TrafficFixture();
      addTearDown(traffic.service.dispose);
      final theme = ThemeController();
      addTearDown(theme.dispose);
      final session = SessionController(api: api, tokenStorage: storage)
        ..user = {
          'id': 7,
          'name': 'Analyst',
          'email': 'analyst@example.com',
          'role': 'Admin',
          'roles': ['Admin'],
        };

      Widget shell(AlertHubConnectionStatus status) => MaterialApp(
        home: WorkspaceShell(
          key: ValueKey(status),
          session: session,
          api: api,
          alertHub: _NoopAlertHub(storage, connectionStatus: status),
          trafficApi: traffic.service,
          analyzeApi: _FakeAnalyzeApi(),
          assistantApi: _FakeAssistantApi(),
          themeController: theme,
        ),
      );

      await tester.pumpWidget(shell(AlertHubConnectionStatus.connecting));
      await tester.pump();
      await tester.pump(const Duration(milliseconds: 300));
      expect(find.byKey(const ValueKey('connection-strip')), findsOneWidget);
      expect(find.text('Connecting Live Alerts…'), findsOneWidget);
      expect(find.text('Connected'), findsNothing);

      await tester.pumpWidget(shell(AlertHubConnectionStatus.reconnecting));
      await tester.pump();
      await tester.pump(const Duration(milliseconds: 300));
      expect(find.text('Reconnecting Live Alerts…'), findsOneWidget);

      await tester.pumpWidget(shell(AlertHubConnectionStatus.connected));
      await tester.pumpAndSettle();
      expect(find.byKey(const ValueKey('connection-strip')), findsNothing);
      expect(find.text('Connecting Live Alerts…'), findsNothing);
      expect(find.text('Reconnecting Live Alerts…'), findsNothing);
      expect(find.text('Connected'), findsNothing);

      session.dispose();
    },
  );

  testWidgets('analyze workspace reports Agent unavailability honestly', (
    tester,
  ) async {
    final service = _FakeAnalyzeApi(
      catalog: const CaptureInterfaceCatalog(
        agentAvailable: false,
        message: 'No Windows Agent has checked in recently.',
      ),
    );

    await tester.pumpWidget(
      MaterialApp(
        home: Scaffold(
          body: AnalyzePage(
            service: service,
            canManage: true,
            hubStatus: AlertHubConnectionStatus.connected,
          ),
        ),
      ),
    );
    await tester.pumpAndSettle();

    expect(find.text('System status'), findsOneWidget);
    expect(find.text('Backend API'), findsOneWidget);
    expect(find.text('Reachable'), findsOneWidget);
    expect(find.text('Live alerts (SignalR)'), findsOneWidget);
    expect(find.text('Connected'), findsOneWidget);
    expect(find.text('Windows Agent'), findsOneWidget);
    expect(find.text('Offline'), findsOneWidget);
    expect(find.text('Host heartbeat'), findsOneWidget);
    expect(find.text('Unknown'), findsNWidgets(2));
    expect(find.text('Capture support (Npcap)'), findsOneWidget);
    expect(find.text('Waiting for Agent'), findsOneWidget);
    expect(find.text('Suricata'), findsOneWidget);
    expect(
      find.text('No Windows Agent has checked in recently.'),
      findsOneWidget,
    );
    await tester.scrollUntilVisible(
      find.text('Capture adapter'),
      250,
      scrollable: find.byType(Scrollable).first,
    );
    await tester.pumpAndSettle();
    expect(find.text('Capture adapter'), findsOneWidget);
    final adapter = tester.widget<DropdownButtonFormField<String>>(
      find.byType(DropdownButtonFormField<String>),
    );
    expect(adapter.onChanged, isNull);
    await tester.scrollUntilVisible(
      find.text('Start capture'),
      250,
      scrollable: find.byType(Scrollable).first,
    );
    await tester.pumpAndSettle();
    final start = tester.widget<FilledButton>(
      find.widgetWithText(FilledButton, 'Start capture'),
    );
    expect(start.onPressed, isNull);
    expect(
      find.textContaining('Upload, History, and stored analysis results'),
      findsOneWidget,
    );

    await tester.pumpWidget(const SizedBox());
    await tester.pump();
  });

  testWidgets(
    'analyze distinguishes Agent, heartbeat, adapter, and engine data',
    (tester) async {
      tester.view.physicalSize = const Size(1100, 1400);
      tester.view.devicePixelRatio = 1;
      addTearDown(tester.view.resetPhysicalSize);
      addTearDown(tester.view.resetDevicePixelRatio);

      final service = _FakeAnalyzeApi(
        catalog: const CaptureInterfaceCatalog(
          agentAvailable: true,
          message: 'Windows Agent connected.',
          sensorId: 'dev-sensor-01',
          sensorName: 'Workstation sensor',
          agentStatus: 'Running',
          sensorStatus: 'Running',
          hostName: 'DESKTOP-IDS',
          agentVersion: '1.4.0',
          engine: 'suricata',
          engineVersion: '8.0.8',
          captureStatus: 'Capturing',
          monitoringMode: 'HostMonitoring',
          lastHeartbeatAt: null,
          heartbeatAgeSeconds: 12,
          heartbeatIsCurrent: true,
          captureCapableInterfaceCount: 2,
          interfaces: [
            CaptureInterfaceInfo(
              id: r'\Device\NPF_{TEST}',
              name: 'Test adapter',
              isUp: true,
              supportsCapture: true,
              ipv4Addresses: ['192.168.1.20'],
            ),
            CaptureInterfaceInfo(
              id: r'\Device\NPF_{TEST2}',
              name: 'Second adapter',
              isUp: true,
              supportsCapture: true,
              ipv4Addresses: ['10.0.0.5'],
            ),
            CaptureInterfaceInfo(
              id: r'\Device\NPF_{DOWN}',
              name: 'Down adapter',
              isUp: false,
              supportsCapture: true,
            ),
          ],
          checkedAt: null,
        ),
      );

      await tester.pumpWidget(
        MaterialApp(
          home: Scaffold(body: AnalyzePage(service: service, canManage: true)),
        ),
      );
      await tester.pumpAndSettle();

      expect(find.text('Online'), findsOneWidget);
      expect(find.text('Current'), findsOneWidget);
      expect(find.text('2 adapters'), findsOneWidget);
      expect(find.text('Running'), findsOneWidget);
      expect(find.text('suricata · 8.0.8 · capture Capturing'), findsOneWidget);
      expect(find.textContaining('12s ago'), findsOneWidget);
      expect(find.textContaining('Adapter selection appears'), findsNothing);
      final adapter = tester.widget<DropdownButtonFormField<String>>(
        find.byType(DropdownButtonFormField<String>),
      );
      expect(adapter.onChanged, isNotNull);

      await tester.pumpWidget(const SizedBox());
      await tester.pump();
    },
  );

  testWidgets('analyze history exposes completed offline findings', (
    tester,
  ) async {
    final artifact = CaptureArtifact(
      id: 'artifact-1',
      kind: 'Upload',
      fileName: 'evidence.pcap',
      sizeBytes: 4096,
      sha256: 'abc123',
      createdAt: DateTime.utc(2026, 12, 10, 9),
      latestAnalysisJobId: 'job-1',
      analysisStatus: 'Completed',
      alertCount: 2,
      highCount: 1,
    );
    final job = AnalysisJob(
      id: 'job-1',
      artifactId: 'artifact-1',
      status: 'Completed',
      fileName: 'evidence.pcap',
      engine: 'Suricata',
      engineVersion: '8.0.8',
      completedAt: DateTime.utc(2026, 12, 10, 9, 5),
      result: <String, dynamic>{
        'summary': <String, dynamic>{
          'alertCount': 2,
          'highCount': 1,
          'mediumCount': 1,
          'lowCount': 0,
          'flowCount': 12,
          'dnsCount': 3,
          'httpCount': 2,
          'tlsCount': 1,
        },
        'findings': <dynamic>[
          <String, dynamic>{
            'signature': 'NetSentinel Test Signature',
            'severity': 1,
            'protocol': 'TCP',
            'sourceIp': '192.0.2.10',
            'destinationIp': '198.51.100.20',
            'destinationPort': 443,
          },
        ],
        'notes': <String>['Offline results are isolated from live alerts.'],
      },
    );
    final service = _FakeAnalyzeApi(
      capabilities: const AnalysisCapabilities(maxCaptureDurationSeconds: 120),
      captures: const [],
      artifacts: [artifact],
      analyses: [job],
    );

    await tester.pumpWidget(
      MaterialApp(
        home: Scaffold(body: AnalyzePage(service: service, canManage: true)),
      ),
    );
    await tester.pumpAndSettle();

    await tester.tap(find.text('History'));
    await tester.pumpAndSettle();

    await tester.scrollUntilVisible(
      find.byTooltip('Capture actions'),
      220,
      scrollable: find.byType(Scrollable).first,
    );
    await tester.pumpAndSettle();
    expect(find.text('evidence.pcap'), findsWidgets);
    await tester.tap(find.byTooltip('Capture actions'));
    await tester.pumpAndSettle();
    await tester.tap(find.text('View results'));
    await tester.pumpAndSettle();

    expect(find.text('Security findings'), findsOneWidget);
    expect(find.text('NetSentinel Test Signature'), findsOneWidget);
    expect(find.text('Flows'), findsOneWidget);
    expect(find.textContaining('not live IDS alerts'), findsOneWidget);

    await tester.pumpWidget(const SizedBox());
    await tester.pump();
  });

  testWidgets(
    'analyze lists only up capture-capable adapters and reports transport limits',
    (tester) async {
      final service = _FakeAnalyzeApi(
        catalog: const CaptureInterfaceCatalog(
          agentAvailable: true,
          message: 'Windows Agent connected.',
          heartbeatIsCurrent: true,
          engine: 'suricata',
          engineVersion: '8.0.8',
          sensorStatus: 'Running',
          interfaces: [
            CaptureInterfaceInfo(
              id: 'eligible',
              name: 'Eligible adapter',
              isUp: true,
              supportsCapture: true,
            ),
            CaptureInterfaceInfo(
              id: 'down',
              name: 'Down adapter',
              isUp: false,
              supportsCapture: true,
            ),
            CaptureInterfaceInfo(
              id: 'no-capture',
              name: 'No capture support',
              isUp: true,
            ),
          ],
        ),
        capabilities: const AnalysisCapabilities(
          maxUploadBytes: 50 * 1024 * 1024,
          maxTransportBytes: 320 * 1024 * 1024,
          maxUserStorageBytes: 1024 * 1024 * 1024,
        ),
      );

      await _pumpAnalyze(tester, service);

      await tester.tap(find.text('Upload'));
      await tester.pumpAndSettle();
      expect(find.text('50.0 MB per file'), findsOneWidget);
      expect(find.text('320.0 MB request limit'), findsOneWidget);
      expect(find.text('1.00 GB quota'), findsOneWidget);

      await tester.tap(find.text('Capture'));
      await tester.pumpAndSettle();
      await tester.scrollUntilVisible(
        find.text('Capture adapter'),
        260,
        scrollable: find.byType(Scrollable).first,
      );
      await tester.pumpAndSettle();

      final adapter = tester.widget<DropdownButtonFormField<String>>(
        find.byType(DropdownButtonFormField<String>),
      );
      expect(adapter.onChanged, isNotNull);
      await tester.tap(find.byType(DropdownButtonFormField<String>));
      await tester.pumpAndSettle();
      expect(find.text('Eligible adapter'), findsOneWidget);
      expect(find.text('Down adapter'), findsNothing);
      expect(find.text('No capture support'), findsNothing);
      await tester.tap(find.text('Eligible adapter'));
      await tester.pumpAndSettle();
      expect(
        find.textContaining('Only adapters reported as administratively up'),
        findsOneWidget,
      );
    },
  );

  testWidgets(
    'analyze keeps offline readiness separate from a stale heartbeat',
    (tester) async {
      final service = _FakeAnalyzeApi(
        catalog: const CaptureInterfaceCatalog(
          agentAvailable: true,
          message: 'Agent process is connected.',
          heartbeatIsCurrent: false,
          interfaces: [
            CaptureInterfaceInfo(
              id: 'eligible',
              name: 'Eligible adapter',
              isUp: true,
              supportsCapture: true,
            ),
          ],
        ),
        availability: const AnalysisAvailability(
          agentAvailable: true,
          message: 'Agent process is connected.',
          heartbeatIsCurrent: false,
          heartbeatAgeSeconds: 95,
          engine: 'suricata',
          engineVersion: '8.0.8',
          engineReady: true,
          engineMessage: 'Suricata 8.0.8 is installed and validated.',
        ),
      );

      await _pumpAnalyze(tester, service);

      expect(find.text('Recovering'), findsNWidgets(2));
      expect(find.text('Ready'), findsOneWidget);
      expect(
        find.text('Suricata 8.0.8 is installed and validated.'),
        findsOneWidget,
      );

      await tester.scrollUntilVisible(
        find.text('Capture adapter'),
        260,
        scrollable: find.byType(Scrollable).first,
      );
      await tester.pumpAndSettle();
      final adapter = tester.widget<DropdownButtonFormField<String>>(
        find.byType(DropdownButtonFormField<String>),
      );
      expect(adapter.onChanged, isNull);
      expect(
        find.textContaining('heartbeat is not current (Recovering)'),
        findsOneWidget,
      );
    },
  );

  testWidgets('analyze labels cancelling attempts and cancels an active one', (
    tester,
  ) async {
    final artifact = _analyzeArtifact(fileName: 'network.pcap');
    final processing = AnalysisJob(
      id: 'job-processing',
      artifactId: artifact.id,
      status: 'Processing',
      fileName: artifact.fileName,
      progressMessage: 'Suricata is reading the capture.',
      createdAt: DateTime.utc(2026, 12, 15, 9),
    );
    final cancelling = AnalysisJob(
      id: 'job-cancelling',
      artifactId: artifact.id,
      status: 'CancelRequested',
      fileName: artifact.fileName,
      cancelRequested: true,
      createdAt: DateTime.utc(2026, 12, 15, 8),
    );
    final service = _FakeAnalyzeApi(
      artifacts: [artifact],
      analyses: [processing, cancelling],
    );

    await _pumpAnalyze(tester, service, size: const Size(1100, 1900));
    await tester.tap(find.text('History'));
    await tester.pump();
    await tester.pump(const Duration(milliseconds: 300));

    expect(find.text('Analysis in progress'), findsOneWidget);
    expect(find.text('Analyzing'), findsWidgets);
    expect(find.text('Cancelling'), findsWidgets);

    final cancel = find.widgetWithText(TextButton, 'Cancel');
    expect(cancel, findsOneWidget);
    await tester.tap(cancel);
    await tester.pump();
    await tester.pump(const Duration(milliseconds: 100));

    expect(service.cancelAnalysisCalls, 1);
    expect(find.text('Cancelling...'), findsNWidgets(2));
    expect(find.widgetWithText(TextButton, 'Cancel'), findsNothing);
  });

  testWidgets('result sheet polls until a completed job returns findings', (
    tester,
  ) async {
    final artifact = _analyzeArtifact(
      fileName: 'polling.pcap',
      latestAnalysisJobId: 'job-polling',
      analysisStatus: 'Processing',
    );
    final processing = AnalysisJob(
      id: 'job-polling',
      artifactId: artifact.id,
      status: 'Processing',
      fileName: artifact.fileName,
      progressMessage: 'Running Suricata.',
      createdAt: DateTime.utc(2026, 12, 15, 9),
    );
    final service = _FakeAnalyzeApi(
      artifacts: [artifact],
      analyses: [processing],
    );

    await _pumpAnalyze(tester, service, size: const Size(1100, 1900));
    await tester.tap(find.text('Upload'));
    await tester.pumpAndSettle();
    await tester.scrollUntilVisible(
      find.byTooltip('Open analysis'),
      240,
      scrollable: find.byType(Scrollable).first,
    );
    await tester.pumpAndSettle();
    await tester.tap(find.byTooltip('Open analysis'));
    await tester.pump();
    await tester.pump(const Duration(milliseconds: 300));

    expect(find.text('Cancel analysis'), findsOneWidget);
    expect(find.text('Job details'), findsWidgets);

    service.updateJob(
      processing.copyWith(
        status: 'Completed',
        progressMessage: 'Analysis completed.',
        completedAt: DateTime.utc(2026, 12, 15, 9, 2),
        alertCount: 1,
        highCount: 1,
        result: <String, dynamic>{
          'summary': <String, dynamic>{'alertCount': 1, 'highCount': 1},
          'findings': <dynamic>[
            <String, dynamic>{
              'signature': 'Polled finding',
              'severity': 1,
              'protocol': 'UDP',
              'sourceIp': '192.0.2.1',
              'destinationIp': '198.51.100.1',
              'destinationPort': 53,
            },
          ],
        },
      ),
    );
    await tester.pump(const Duration(seconds: 3));
    await tester.pumpAndSettle();

    expect(find.text('Polled finding'), findsOneWidget);
    expect(find.text('Security findings'), findsOneWidget);
    expect(find.text('Cancel analysis'), findsNothing);
  });

  testWidgets('action failures stay isolated from refreshed system status', (
    tester,
  ) async {
    final artifact = _analyzeArtifact(fileName: 'retry.pcap');
    final service = _FakeAnalyzeApi(
      artifacts: [artifact],
      startAnalysisHandler: (_) async => throw const AnalyzeApiException(
        AnalyzeApiErrorKind.server,
        'The backend rejected this analysis request.',
      ),
    );

    await _pumpAnalyze(tester, service, size: const Size(1100, 1900));
    await tester.tap(find.text('History'));
    await tester.pumpAndSettle();
    await tester.scrollUntilVisible(
      find.byTooltip('Capture actions'),
      240,
      scrollable: find.byType(Scrollable).first,
    );
    await tester.pumpAndSettle();
    await tester.tap(find.byTooltip('Capture actions'));
    await tester.pumpAndSettle();
    await tester.tap(find.text('Analyze offline'));
    await tester.pumpAndSettle();

    expect(
      find.text('The backend rejected this analysis request.'),
      findsOneWidget,
    );
    expect(service.startAnalysisCalls, 1);

    await tester.pump(const Duration(seconds: 4));
    await tester.pumpAndSettle();

    expect(
      find.text('The backend rejected this analysis request.'),
      findsOneWidget,
    );
    expect(find.text('System status'), findsOneWidget);
    expect(service.availabilityCalls, greaterThan(1));
  });

  testWidgets('history loads more captures without duplicating attempts', (
    tester,
  ) async {
    final artifacts = [
      for (var index = 0; index < 25; index++)
        _analyzeArtifact(
          id: 'artifact-$index',
          fileName: 'capture-$index.pcap',
          createdAt: DateTime.utc(
            2026,
            12,
            15,
            12,
          ).subtract(Duration(minutes: index)),
        ),
    ];
    final service = _FakeAnalyzeApi(artifacts: artifacts);

    await _pumpAnalyze(tester, service, size: const Size(1100, 2400));
    await tester.tap(find.text('History'));
    await tester.pumpAndSettle();

    expect(find.byTooltip('Capture actions'), findsNWidgets(20));

    await tester.scrollUntilVisible(
      find.text('Load more captures'),
      300,
      scrollable: find.byType(Scrollable).first,
    );
    await tester.pumpAndSettle();
    await tester.tap(find.text('Load more captures'));
    await tester.pumpAndSettle();

    expect(service.artifactPageCalls, greaterThanOrEqualTo(2));
    expect(find.byTooltip('Capture actions'), findsNWidgets(25));
    expect(find.text('Load more captures'), findsNothing);
  });

  testWidgets('one availability failure does not hide the workspace', (
    tester,
  ) async {
    final service = _FakeAnalyzeApi(
      availabilityError: 'Availability service is temporarily unavailable.',
    );

    await _pumpAnalyze(tester, service);

    expect(
      find.text('Availability service is temporarily unavailable.'),
      findsOneWidget,
    );
    expect(find.text('Reachable'), findsOneWidget);
    expect(find.text('System status'), findsOneWidget);
    expect(find.text('Capture adapter'), findsWidgets);
  });

  testWidgets('multiple analysis attempts remain accessible for one capture', (
    tester,
  ) async {
    final artifact = _analyzeArtifact(
      fileName: 'attempts.pcap',
      latestAnalysisJobId: 'attempt-2',
      analysisStatus: 'Failed',
    );
    final completed = AnalysisJob(
      id: 'attempt-1',
      artifactId: artifact.id,
      status: 'Completed',
      fileName: artifact.fileName,
      createdAt: DateTime.utc(2026, 12, 15, 8),
      completedAt: DateTime.utc(2026, 12, 15, 8, 1),
    );
    final failed = AnalysisJob(
      id: 'attempt-2',
      artifactId: artifact.id,
      status: 'Failed',
      fileName: artifact.fileName,
      error: 'Suricata exited with code 1.',
      createdAt: DateTime.utc(2026, 12, 15, 9),
      completedAt: DateTime.utc(2026, 12, 15, 9, 1),
    );
    final service = _FakeAnalyzeApi(
      artifacts: [artifact],
      analyses: [failed, completed],
    );

    await _pumpAnalyze(tester, service, size: const Size(1100, 1900));
    await tester.tap(find.text('History'));
    await tester.pumpAndSettle();
    await tester.scrollUntilVisible(
      find.byTooltip('Capture actions'),
      240,
      scrollable: find.byType(Scrollable).first,
    );
    await tester.pumpAndSettle();
    await tester.tap(find.byTooltip('Capture actions'));
    await tester.pumpAndSettle();
    await tester.tap(find.text('View all attempts'));
    await tester.pumpAndSettle();

    expect(find.text('Attempts · attempts.pcap'), findsOneWidget);
    expect(find.textContaining('Completed'), findsWidgets);
    expect(find.textContaining('Failed'), findsWidgets);
    expect(find.text('Suricata exited with code 1.'), findsWidgets);
    expect(
      find.descendant(
        of: find.byType(DraggableScrollableSheet),
        matching: find.text('Open'),
      ),
      findsNWidgets(2),
    );
  });

  testWidgets('assistant requires explicit backend configuration', (
    tester,
  ) async {
    final service = _FakeAssistantApi(
      capabilities: const AssistantCapabilities(
        configured: false,
        message: 'Assistant:Gemini:ApiKey is not set on the backend.',
        dataNotice: 'Only authorized, read-only monitoring data is shared.',
      ),
    );

    await tester.pumpWidget(
      MaterialApp(
        home: Scaffold(body: AssistantPage(service: service)),
      ),
    );
    await tester.pumpAndSettle();

    expect(find.text('Assistant setup required'), findsOneWidget);
    expect(
      find.text('Assistant:Gemini:ApiKey is not set on the backend.'),
      findsOneWidget,
    );
    expect(
      find.text('Only authorized, read-only monitoring data is shared.'),
      findsOneWidget,
    );
    expect(find.byType(TextField), findsNothing);
    expect(service.asks, isEmpty);
  });

  testWidgets('assistant renders a grounded answer without provider chrome', (
    tester,
  ) async {
    final service = _FakeAssistantApi(
      capabilities: const AssistantCapabilities(
        configured: true,
        message: 'Gemini is ready.',
        dataNotice: 'Only authorized, read-only monitoring data is shared.',
        provider: 'Gemini',
        model: 'gemini-2.5-flash',
      ),
      answer: AssistantAnswer(
        answer: 'The sensor is healthy. Two alerts were received in the last 24 hours.',
        provider: 'Gemini',
        model: 'gemini-2.5-flash',
        toolsUsed: const ['get_sensor_health', 'get_recent_alerts'],
        answeredAtUtc: DateTime.utc(2026, 12, 10, 10, 30),
      ),
    );

    await tester.pumpWidget(
      MaterialApp(
        home: Scaffold(body: AssistantPage(service: service)),
      ),
    );
    await tester.pumpAndSettle();

    expect(find.text('AI Assistant'), findsOneWidget);
    expect(find.text('How can I help?'), findsOneWidget);
    expect(find.text('Gemini'), findsNothing);
    expect(find.text('gemini-2.5-flash'), findsNothing);
    expect(find.textContaining('Read-only answers'), findsNothing);

    await tester.tap(find.text('Sensor and Agent health'));
    await tester.pumpAndSettle();

    expect(
      service.asks.single.$1,
      'Summarize the current sensor and Agent health.',
    );
    expect(find.textContaining('The sensor is healthy.'), findsOneWidget);
    expect(find.text('get sensor health'), findsNothing);
    expect(find.text('get recent alerts'), findsNothing);
    expect(find.text('Gemini'), findsNothing);
    expect(find.text('gemini-2.5-flash'), findsNothing);
  });

  testWidgets('assistant conversation survives sheet-style disposal', (
    tester,
  ) async {
    final conversation = AssistantConversation();
    final service = _FakeAssistantApi(
      capabilities: const AssistantCapabilities(
        configured: true,
        message: 'Ready.',
        dataNotice: 'Only authorized, read-only monitoring data is shared.',
      ),
    );

    Widget buildPage() => MaterialApp(
      home: Scaffold(
        body: AssistantPage(service: service, conversation: conversation),
      ),
    );

    await tester.pumpWidget(buildPage());
    await tester.pumpAndSettle();
    await tester.tap(find.text('Current traffic and hosts'));
    await tester.pumpAndSettle();

    expect(find.textContaining('No configured answer.'), findsOneWidget);
    expect(conversation.messages, hasLength(2));
    expect(service.capabilityCalls, 1);

    await tester.pumpWidget(const SizedBox());
    await tester.pump();
    await tester.pumpWidget(buildPage());
    await tester.pumpAndSettle();

    expect(find.text('How can I help?'), findsNothing);
    expect(find.textContaining('No configured answer.'), findsOneWidget);
    expect(service.capabilityCalls, 1);
  });

  testWidgets('mascot exposes only native vector states', (tester) async {
    await tester.pumpWidget(
      MaterialApp(
        home: Scaffold(
          body: MediaQuery(
            data: const MediaQueryData(disableAnimations: true),
            child: const Row(
              mainAxisAlignment: MainAxisAlignment.center,
              children: [
                AssistantMascot(mood: AssistantMascotMood.idle),
                AssistantMascot(mood: AssistantMascotMood.happy),
                AssistantMascot(mood: AssistantMascotMood.thinking),
              ],
            ),
          ),
        ),
      ),
    );
    await tester.pump();

    expect(find.byType(AssistantMascot), findsNWidgets(3));
    expect(find.byType(Image), findsNothing);
    expect(find.byType(RawImage), findsNothing);
  });

  test(
    'server connection validates, tests the real health endpoint, and persists',
    () async {
      final store = _MemoryServerUrlStore();
      final requests = <Uri>[];
      final client = MockClient((request) async {
        requests.add(request.url);
        return http.Response(
          jsonEncode({
            'status': 'ok',
            'service': 'NetSentinel.API',
            'utc': '2026-12-12T10:00:00Z',
          }),
          200,
          headers: {'content-type': 'application/json'},
        );
      });
      final controller = ServerConnectionController(
        store: store,
        client: client,
        initialUrl: 'https://api.example.test',
      );
      addTearDown(controller.dispose);

      expect(controller.validationError(''), isNotNull);
      expect(controller.validationError('ftp://example.test'), isNotNull);
      expect(
        controller.validationError('https://user:pass@example.test'),
        isNotNull,
      );
      expect(controller.validationError('https://example.test?x=1'), isNotNull);
      expect(controller.validationError('https://example.test/api'), isNull);
      expect(
        controller.validationError('https://external.example.test'),
        isNull,
      );
      expect(controller.validationError('http://192.168.1.5:5216'), isNull);
      expect(controller.validationError('http://10.0.2.2:5216'), isNull);
      expect(controller.validationError('http://172.20.1.9:5216'), isNull);
      expect(controller.validationError('http://127.0.0.1:5216'), isNull);
      expect(controller.validationError('http://localhost:5216'), isNull);
      expect(controller.validationError('http://sensor.local:5216'), isNull);
      expect(controller.validationError('http://[fd12:3456::1]:5216'), isNull);
      expect(
        controller.validationError('http://external.example.test'),
        contains('private LAN'),
      );
      expect(controller.validationError('http://203.0.113.9'), isNotNull);

      final verified = await controller.test('http://192.168.1.5:5216/');
      expect(verified.isSuccess, isTrue);
      expect(verified.message, 'Connection verified.');
      expect(requests.last.path, '/api/health');

      final otherService = ServerConnectionController(
        store: _MemoryServerUrlStore(),
        client: MockClient((_) async => http.Response('{"status":"ok"}', 200)),
        initialUrl: 'https://api.example.test',
      );
      addTearDown(otherService.dispose);
      final rejected = await otherService.test('https://api.example.test');
      expect(rejected.isSuccess, isFalse);
      expect(rejected.message, contains('not a NetSentinel backend'));

      await controller.save('http://192.168.1.5:5216/');
      expect(store.value, 'http://192.168.1.5:5216');
      expect(controller.baseUrl, 'http://192.168.1.5:5216');

      final reloaded = ServerConnectionController(
        store: store,
        client: client,
        initialUrl: 'https://ignored.example.test',
      );
      addTearDown(reloaded.dispose);
      await reloaded.load();
      expect(reloaded.baseUrl, 'http://192.168.1.5:5216');
    },
  );

  testWidgets(
    'login hides counters and keeps Server Connection in a collapsed section',
    (tester) async {
      final storage = _MemoryTokenStorage();
      final api = _TestApiClient(storage);
      final session = SessionController(api: api, tokenStorage: storage);
      final connection = ServerConnectionController(
        store: _MemoryServerUrlStore(),
        client: MockClient(
          (_) async => http.Response(
            jsonEncode({'status': 'ok', 'service': 'NetSentinel.API'}),
            200,
            headers: {'content-type': 'application/json'},
          ),
        ),
        initialUrl: 'https://api.example.test',
      );
      addTearDown(connection.dispose);

      await tester.pumpWidget(
        MaterialApp(
          home: LoginScreen(session: session, serverConnection: connection),
        ),
      );
      await tester.pump();

      final email = tester.widget<TextField>(_fieldByLabel('Email'));
      expect(email.maxLength, 256);
      expect(email.decoration?.counterText, '');
      expect(find.text('0/256'), findsNothing);

      final password = tester.widget<TextField>(_fieldByLabel('Password'));
      expect(password.maxLength, 128);
      expect(password.decoration?.counterText, '');

      expect(find.text('Server Connection'), findsOneWidget);
      expect(find.byKey(const ValueKey('server-url-field')), findsNothing);

      await tester.tap(find.text('Server Connection'));
      await tester.pumpAndSettle();
      expect(find.byKey(const ValueKey('server-url-field')), findsOneWidget);

      await tester.tap(find.text('New to NetSentinel? Create account'));
      await tester.pumpAndSettle();
      final name = tester.widget<TextField>(_fieldByLabel('Full name'));
      expect(name.maxLength, 100);
      expect(name.decoration?.counterText, '');
      expect(find.text('0/100'), findsNothing);

      session.dispose();
    },
  );

  testWidgets('home gauge uses the persisted metric at a compact size', (
    tester,
  ) async {
    final traffic = _TrafficFixture();
    addTearDown(traffic.service.dispose);
    final settings = HomeGaugeSettings();
    addTearDown(settings.dispose);
    await settings.load();
    await settings.setMetric(HomeGaugeMetric.incomingThroughput);

    await tester.pumpWidget(
      _overviewHarness(
        traffic.service,
        api: _TestApiClient(_MemoryTokenStorage()),
        gaugeSettings: settings,
      ),
    );
    await tester.pumpAndSettle();

    expect(find.text('Incoming Throughput'), findsOneWidget);
    final gauge = tester.widget<WattTrafficGauge>(
      find.byType(WattTrafficGauge),
    );
    expect(gauge.width, WattTrafficGauge.referenceWidth);
    expect(gauge.value, '1000');
    expect(gauge.unit, 'B/s');

    await settings.setMetric(HomeGaugeMetric.totalBytes);
    await tester.pumpAndSettle();
    expect(find.text('Total Bytes'), findsOneWidget);

    final reloaded = HomeGaugeSettings();
    addTearDown(reloaded.dispose);
    await reloaded.load();
    expect(reloaded.metric, HomeGaugeMetric.totalBytes);
  });

  testWidgets(
    'settings exposes Server Connection and the Home Gauge selector',
    (tester) async {
      tester.view.physicalSize = const Size(390, 844);
      tester.view.devicePixelRatio = 1;
      addTearDown(tester.view.resetPhysicalSize);
      addTearDown(tester.view.resetDevicePixelRatio);

      final storage = _MemoryTokenStorage();
      final api = _TestApiClient(storage);
      final traffic = _TrafficFixture();
      addTearDown(traffic.service.dispose);
      final theme = ThemeController();
      addTearDown(theme.dispose);
      final session = SessionController(api: api, tokenStorage: storage)
        ..user = {
          'id': 7,
          'name': 'Viewer',
          'email': 'viewer@example.com',
          'role': 'Viewer',
          'roles': ['Viewer'],
        };
      final connection = ServerConnectionController(
        store: _MemoryServerUrlStore(),
        client: MockClient(
          (_) async => http.Response(
            jsonEncode({'status': 'ok', 'service': 'NetSentinel.API'}),
            200,
            headers: {'content-type': 'application/json'},
          ),
        ),
        initialUrl: 'https://api.example.test',
      );
      addTearDown(connection.dispose);
      final settings = HomeGaugeSettings();
      addTearDown(settings.dispose);
      await settings.load();

      await tester.pumpWidget(
        MaterialApp(
          home: WorkspaceShell(
            session: session,
            api: api,
            alertHub: _NoopAlertHub(storage),
            trafficApi: traffic.service,
            analyzeApi: _FakeAnalyzeApi(),
            assistantApi: _FakeAssistantApi(),
            themeController: theme,
            serverConnection: connection,
            gaugeSettings: settings,
          ),
        ),
      );
      await tester.pumpAndSettle();

      await tester.tap(find.text('More').last);
      await tester.pumpAndSettle();
      await tester.scrollUntilVisible(
        find.text('Settings'),
        150,
        scrollable: find.byType(Scrollable).last,
      );
      await tester.tap(find.text('Settings'));
      await tester.pumpAndSettle();

      expect(find.text('Server Connection'), findsOneWidget);
      expect(find.text('Gauge Display'), findsOneWidget);
      expect(find.text('3.0 KB'), findsOneWidget);
      final chip = find.textContaining('Total Bytes');
      await tester.scrollUntilVisible(
        chip,
        120,
        scrollable: find.byType(Scrollable).last,
      );
      await tester.tap(chip);
      await tester.pumpAndSettle();
      expect(settings.metric, HomeGaugeMetric.totalBytes);

      session.dispose();
    },
  );

  testWidgets(
    'profile edits the name and changes the password on the backend',
    (tester) async {
      final storage = _MemoryTokenStorage();
      final api = _TestApiClient(storage);
      api.profileResponse = <String, dynamic>{
        'id': 7,
        'displayName': 'Viewer',
        'email': 'viewer@example.com',
        'roles': ['Viewer'],
        'createdAt': '2026-01-02T03:04:05Z',
      };
      final session = SessionController(api: api, tokenStorage: storage)
        ..user = {
          'id': 7,
          'name': 'Viewer',
          'displayName': 'Viewer',
          'email': 'viewer@example.com',
          'role': 'Viewer',
          'roles': ['Viewer'],
          'createdAt': '2026-01-02T03:04:05Z',
        };

      await tester.pumpWidget(
        MaterialApp(
          home: Scaffold(
            body: ProfilePage(session: session, onLogout: () {}),
          ),
        ),
      );
      await tester.pumpAndSettle();

      expect(find.text('Roles'), findsOneWidget);
      expect(find.text('Viewer'), findsWidgets);
      expect(find.text('Member since'), findsOneWidget);
      expect(find.textContaining('2026-01-02'), findsOneWidget);

      await tester.tap(find.text('Edit profile'));
      await tester.pumpAndSettle();
      await tester.enterText(
        find.descendant(
          of: find.byType(AlertDialog),
          matching: find.byType(TextFormField),
        ),
        'Network Analyst',
      );
      await tester.tap(find.widgetWithText(FilledButton, 'Save'));
      await tester.pumpAndSettle();

      expect(api.puts.last.$1, '/api/v1/users/me');
      expect(
        (api.puts.last.$2 as Map<String, dynamic>)['displayName'],
        'Network Analyst',
      );
      expect(session.user?['displayName'], 'Network Analyst');
      expect(find.text('Network Analyst'), findsOneWidget);

      await tester.tap(find.text('Change password'));
      await tester.pumpAndSettle();
      final fields = find.descendant(
        of: find.byType(AlertDialog),
        matching: find.byType(TextFormField),
      );
      expect(fields, findsNWidgets(3));
      await tester.enterText(fields.at(0), 'SecurePass1!');
      await tester.enterText(fields.at(1), 'BetterPass2!');
      await tester.enterText(fields.at(2), 'BetterPass2!');
      await tester.tap(find.widgetWithText(FilledButton, 'Change password'));
      await tester.pumpAndSettle();

      expect(
        api.posts.any((entry) => entry.$1 == '/api/v1/users/me/password'),
        isTrue,
      );
      expect(
        session.notice,
        'Password changed. Sign in with your new password.',
      );
      session.dispose();
    },
  );

  test(
    'stored credentials are not reused after the backend origin changes',
    () async {
      final storage = _MemoryTokenStorage();
      await storage.write('access_token', _tokenWithClaims({'role': 'Viewer'}));
      await storage.write('refresh_token', 'refresh-token');
      await storage.write(
        'user',
        jsonEncode({
          'id': 7,
          'name': 'Viewer',
          'email': 'viewer@example.com',
          'roles': ['Viewer'],
        }),
      );
      await storage.write('server_origin', 'https://old.example.test');

      final api = ApiClient(
        baseUrl: 'https://new.example.test',
        tokenStorage: storage,
        client: MockClient((_) async => http.Response('{}', 200)),
      );
      final session = SessionController(api: api, tokenStorage: storage);
      await session.initialize();

      expect(session.isAuthenticated, isFalse);
      expect(session.user, isNull);
      expect(session.notice, contains('server address changed'));
      expect(await storage.read('access_token'), isNull);
      expect(await storage.read('refresh_token'), isNull);
      session.dispose();
    },
  );

  test(
    'stored credentials are discarded when no backend is configured',
    () async {
      final storage = _MemoryTokenStorage();
      await storage.write('access_token', _tokenWithClaims({'role': 'Viewer'}));
      await storage.write('refresh_token', 'refresh-token');
      await storage.write(
        'user',
        jsonEncode({
          'id': 7,
          'name': 'Viewer',
          'email': 'viewer@example.com',
          'roles': ['Viewer'],
        }),
      );
      await storage.write('server_origin', 'https://old.example.test');

      var requests = 0;
      final api = ApiClient(
        baseUrl: '',
        tokenStorage: storage,
        client: MockClient((_) async {
          requests++;
          return http.Response('{}', 200);
        }),
      );
      final session = SessionController(api: api, tokenStorage: storage);
      await session.initialize();

      expect(requests, 0);
      expect(session.isAuthenticated, isFalse);
      expect(session.user, isNull);
      expect(session.notice, contains('No server is configured'));
      expect(await storage.read('access_token'), isNull);
      expect(await storage.read('refresh_token'), isNull);
      expect(await storage.read('server_origin'), isNull);
      expect(await storage.read('user'), isNull);
      session.dispose();
    },
  );

  testWidgets('same-origin server path changes reconnect the live alert hub', (
    tester,
  ) async {
    tester.view.physicalSize = const Size(390, 844);
    tester.view.devicePixelRatio = 1;
    addTearDown(tester.view.resetPhysicalSize);
    addTearDown(tester.view.resetDevicePixelRatio);

    final storage = _MemoryTokenStorage()
      ..values['access_token'] = _tokenWithClaims({'role': 'Admin'})
      ..values['user'] = jsonEncode({
        'id': 1,
        'name': 'Admin',
        'email': 'admin@example.com',
        'roles': ['Admin'],
      });
    final api = _TestApiClient(storage);
    final traffic = _TrafficFixture();
    addTearDown(traffic.service.dispose);
    final hub = _NoopAlertHub(storage);
    final store = _MemoryServerUrlStore()..value = 'https://api.example.test';
    final connection = ServerConnectionController(
      store: store,
      initialUrl: 'https://api.example.test',
    );
    addTearDown(connection.dispose);

    await tester.pumpWidget(
      NetSentinelApp(
        api: api,
        tokenStorage: storage,
        alertHub: hub,
        trafficApi: traffic.service,
        serverConnection: connection,
      ),
    );
    await tester.pump(const Duration(milliseconds: 200));
    await tester.pumpAndSettle();

    expect(api.getPaths, contains('/api/v1/users/me'));
    expect(hub.connectCalls, 1);
    expect(hub.reconnectCalls, 0);
    expect(hub.baseUrl, 'https://api.example.test');

    await connection.save('https://api.example.test/edge');
    await tester.pump();

    expect(hub.baseUrl, 'https://api.example.test/edge');
    expect(hub.reconnectCalls, 1);
    expect(storage.values['access_token'], isNotEmpty);

    await tester.pumpWidget(const SizedBox());
    await tester.pump();
  });

  testWidgets(
    'live traffic strip appears only while connecting or reconnecting',
    (tester) async {
      tester.view.physicalSize = const Size(390, 844);
      tester.view.devicePixelRatio = 1;
      addTearDown(tester.view.resetPhysicalSize);
      addTearDown(tester.view.resetDevicePixelRatio);

      final traffic = _TrafficFixture()
        ..responseDelay = const Duration(milliseconds: 50);
      addTearDown(traffic.service.dispose);

      await tester.pumpWidget(
        _homeHarness(traffic.service, pollInterval: const Duration(seconds: 1)),
      );
      await tester.pump();

      expect(find.text('Connecting Live Traffic…'), findsOneWidget);
      expect(find.byKey(const ValueKey('live-traffic-strip')), findsOneWidget);

      await tester.pump(const Duration(milliseconds: 80));
      await tester.pumpAndSettle();
      expect(find.text('Connecting Live Traffic…'), findsNothing);
      expect(find.byKey(const ValueKey('live-traffic-strip')), findsNothing);

      traffic.fail = true;
      await tester.tap(find.byTooltip('Refresh traffic now'));
      await tester.pump();
      await tester.pump(const Duration(milliseconds: 80));

      expect(find.text('Reconnecting…'), findsOneWidget);
      expect(find.text('Retry'), findsOneWidget);
      expect(find.textContaining('Last snapshot'), findsNothing);
      expect(find.text('Connected'), findsNothing);

      await tester.pumpWidget(const SizedBox());
      await tester.pump();
    },
  );
}

Future<void> _pumpUntilFound(
  WidgetTester tester,
  Finder finder, {
  int attempts = 40,
}) async {
  for (var i = 0; i < attempts; i++) {
    await tester.pump(const Duration(milliseconds: 100));
    if (finder.evaluate().isNotEmpty) return;
  }
  throw TestFailure('Timed out waiting for $finder');
}

Widget _overviewHarness(
  TrafficApiService service, {
  required ApiClient api,
  bool showDiagnostics = false,
  Duration pollInterval = const Duration(hours: 1),
  Duration freshnessThreshold = const Duration(seconds: 20),
  bool tickerEnabled = true,
  DateTime Function()? now,
  HomeGaugeSettings? gaugeSettings,
}) => MaterialApp(
  home: MediaQuery(
    data: const MediaQueryData(size: Size(1100, 900), disableAnimations: true),
    child: TickerMode(
      enabled: tickerEnabled,
      child: Scaffold(
        body: HomeScreen(
          trafficApi: service,
          api: api,
          showDiagnostics: showDiagnostics,
          pollInterval: pollInterval,
          freshnessThreshold: freshnessThreshold,
          now: now ?? () => DateTime.utc(2026, 10, 21, 10),
          gaugeSettings: gaugeSettings,
        ),
      ),
    ),
  ),
);

Widget _homeHarness(
  TrafficApiService service, {
  ApiClient? api,
  bool showDiagnostics = false,
  ValueChanged<String>? onOpenHost,
  ValueChanged<TrafficFlow>? onOpenFlow,
  Duration pollInterval = const Duration(hours: 1),
  Duration freshnessThreshold = const Duration(seconds: 20),
  bool tickerEnabled = true,
  DateTime Function()? now,
}) => MaterialApp(
  home: MediaQuery(
    data: const MediaQueryData(size: Size(1100, 900), disableAnimations: true),
    child: TickerMode(
      enabled: tickerEnabled,
      child: Scaffold(
        body: DashboardScreen(
          trafficApi: service,
          api: api,
          showDiagnostics: showDiagnostics,
          onOpenHosts: () {},
          onOpenFlows: () {},
          onOpenHost: onOpenHost,
          onOpenFlow: onOpenFlow,
          pollInterval: pollInterval,
          freshnessThreshold: freshnessThreshold,
          now: now ?? () => DateTime.utc(2026, 10, 21, 10),
        ),
      ),
    ),
  ),
);

class _TrafficFixture {
  _TrafficFixture() {
    service = TrafficApiService(
      baseUrl: 'https://api.example.test',
      tokenProvider: () async => 'token',
      client: MockClient((request) async {
        final path = request.url.path;
        requestCounts[path] = (requestCounts[path] ?? 0) + 1;
        if (responseDelay > Duration.zero) {
          await Future<void>.delayed(responseDelay);
        }
        if (fail || failingPaths.contains(path)) {
          throw http.ClientException(
            'Traffic backend unavailable',
            request.url,
          );
        }

        final Object body = switch (path) {
          '/api/traffic/summary' =>
            summaryOverride ??
                {
                  'interfaceId': 1,
                  'interfaceName': 'eth0',
                  'status': 'ok',
                  'incomingBitsPerSecond': 8000,
                  'outgoingBitsPerSecond': 16000,
                  'receivedBytes': 1024,
                  'transmittedBytes': 2048,
                  'totalBytes': 3072,
                  'activeHosts': 4,
                  'activeFlows': 9,
                  'measuredAtUtc': '2026-10-21T10:00:00Z',
                },
          '/api/traffic/hosts' => {
            'items': _hosts,
            'page': 1,
            'pageSize': 20,
            'totalCount': _hosts.length,
            'totalPages': 1,
            'hasMore': false,
          },
          '/api/traffic/flows' => {
            'items': _flows,
            'page': 1,
            'pageSize': 16,
            'totalCount': _flows.length,
            'totalPages': 1,
            'hasMore': false,
          },
          '/api/traffic/protocols' => [
            {
              'name': 'TCP',
              'volume': 12,
              'metric': 'count',
              'packets': 40,
              'percentage': 70,
            },
            {
              'name': 'UDP',
              'volume': 5,
              'metric': 'count',
              'packets': 11,
              'percentage': 30,
            },
          ],
          '/api/traffic/health' => {
            'reachable': true,
            'authenticated': true,
            'status': 'ok',
            'interfaceName': 'eth0',
            'message': 'Connected to ntopng.',
          },
          _ => <String, dynamic>{'items': <dynamic>[]},
        };

        return http.Response(
          jsonEncode(body),
          200,
          headers: {'content-type': 'application/json'},
        );
      }),
    );
  }

  bool fail = false;
  final Set<String> failingPaths = <String>{};
  final Map<String, int> requestCounts = <String, int>{};
  Duration responseDelay = Duration.zero;
  Map<String, dynamic>? summaryOverride;
  List<Map<String, dynamic>>? hostsOverride;
  List<Map<String, dynamic>>? flowsOverride;

  List<Map<String, dynamic>> get _hosts =>
      hostsOverride ??
      [
        {
          'ipAddress': '192.168.1.10',
          'macAddress': 'AA:BB:CC:DD:EE:01',
          'hostname': 'workstation-1',
          'receivedBytes': 1024,
          'transmittedBytes': 2048,
          'totalBytes': 3072,
          'lastSeenUtc': '2026-10-21T10:00:00Z',
        },
        {
          'ipAddress': '192.168.1.11',
          'hostname': 'workstation-2',
          'totalBytes': 512,
          'lastSeenUtc': '2026-10-21T09:59:00Z',
        },
      ];

  List<Map<String, dynamic>> get _flows =>
      flowsOverride ??
      [
        {
          'sourceIp': '192.168.1.10',
          'destinationIp': '203.0.113.20',
          'sourcePort': 51422,
          'destinationPort': 443,
          'transportProtocol': 'TCP',
          'applicationProtocol': 'TLS',
          'status': 'active',
          'receivedBytes': 1200,
          'transmittedBytes': 800,
          'startTimeUtc': '2026-10-21T09:58:00Z',
          'lastSeenUtc': '2026-10-21T10:00:00Z',
        },
      ];

  late final TrafficApiService service;
}

String _tokenWithClaims(Map<String, dynamic> claims) {
  final payload = base64Url.encode(utf8.encode(jsonEncode(claims)));
  return 'header.${payload.replaceAll('=', '')}.signature';
}

CaptureArtifact _analyzeArtifact({
  String id = 'artifact-1',
  String fileName = 'evidence.pcap',
  DateTime? createdAt,
  String? latestAnalysisJobId,
  String? analysisStatus,
  String kind = 'Upload',
}) => CaptureArtifact(
  id: id,
  kind: kind,
  fileName: fileName,
  sizeBytes: 4096,
  sha256: 'abc123',
  createdAt: createdAt ?? DateTime.utc(2026, 12, 10, 9),
  latestAnalysisJobId: latestAnalysisJobId,
  analysisStatus: analysisStatus,
);

Future<void> _pumpAnalyze(
  WidgetTester tester,
  AnalyzeApiService service, {
  Size size = const Size(1100, 1600),
}) async {
  tester.view.physicalSize = size;
  tester.view.devicePixelRatio = 1;
  addTearDown(tester.view.resetPhysicalSize);
  addTearDown(tester.view.resetDevicePixelRatio);
  await tester.pumpWidget(
    MaterialApp(
      home: Scaffold(
        body: AnalyzePage(
          service: service,
          canManage: true,
          hubStatus: AlertHubConnectionStatus.connected,
        ),
      ),
    ),
  );
  await tester.pumpAndSettle();
}

class _MemoryTokenStorage implements TokenStorage {
  final values = <String, String>{};

  @override
  Future<String?> read(String key) async => values[key];

  @override
  Future<void> write(String key, String value) async => values[key] = value;

  @override
  Future<void> clear() async => values.clear();
}

class _MemoryServerUrlStore implements ServerUrlStore {
  String? value;

  @override
  Future<String?> read() async => value;

  @override
  Future<void> write(String value) async => this.value = value;
}

Finder _fieldByLabel(String label) => find.byWidgetPredicate(
  (widget) => widget is TextField && widget.decoration?.labelText == label,
);

class _ThrowingTokenStorage implements TokenStorage {
  @override
  Future<String?> read(String key) async =>
      throw Exception('secure storage unavailable');

  @override
  Future<void> write(String key, String value) async =>
      throw Exception('secure storage unavailable');

  @override
  Future<void> clear() async => throw Exception('secure storage unavailable');
}

class _RecordingHttpClient extends http.BaseClient {
  http.BaseRequest? lastRequest;

  @override
  Future<http.StreamedResponse> send(http.BaseRequest request) async {
    lastRequest = request;
    return http.StreamedResponse(
      Stream.value(utf8.encode('{}')),
      200,
      request: request,
    );
  }
}

class _JsonHttpClient extends http.BaseClient {
  _JsonHttpClient(this.statusCode, this.body);

  final int statusCode;
  final Object body;

  @override
  Future<http.StreamedResponse> send(http.BaseRequest request) async {
    return http.StreamedResponse(
      Stream.value(utf8.encode(jsonEncode(body))),
      statusCode,
      request: request,
    );
  }
}

class _UnavailableHttpClient extends http.BaseClient {
  @override
  Future<http.StreamedResponse> send(http.BaseRequest request) async {
    throw http.ClientException('Connection refused', request.url);
  }
}

class _NoopAlertHub extends AlertHubService {
  _NoopAlertHub(TokenStorage storage, {this.connectionStatus})
    : super(baseUrl: 'https://api.example.test', tokenStorage: storage);

  final AlertHubConnectionStatus? connectionStatus;
  int connectCalls = 0;
  int disconnectCalls = 0;
  int reconnectCalls = 0;

  @override
  AlertHubConnectionStatus get status => connectionStatus ?? super.status;

  @override
  Future<void> connect() async {
    connectCalls++;
  }

  @override
  Future<void> disconnect() async {
    disconnectCalls++;
  }

  @override
  Future<void> reconnect() async {
    reconnectCalls++;
  }
}

class _FakeAnalyzeApi extends AnalyzeApiService {
  _FakeAnalyzeApi({
    this.catalog = const CaptureInterfaceCatalog(
      agentAvailable: true,
      message: 'Windows Agent connected.',
      sensorId: 'sensor-1',
      sensorName: 'Test Sensor',
      agentStatus: 'Running',
      interfaces: [
        CaptureInterfaceInfo(
          id: r'\Device\NPF_{TEST}',
          name: 'Test adapter',
          isUp: true,
          supportsCapture: true,
        ),
      ],
    ),
    this.availability,
    this.capabilities = const AnalysisCapabilities(),
    this.captures = const [],
    this.artifacts = const [],
    List<AnalysisJob> analyses = const [],
    this.startAnalysisHandler,
    this.availabilityError,
  }) : _analyses = List<AnalysisJob>.of(analyses),
       super(baseUrl: 'https://api.example.test');

  final CaptureInterfaceCatalog catalog;
  final AnalysisAvailability? availability;
  final AnalysisCapabilities capabilities;
  final List<CaptureJob> captures;
  final List<CaptureArtifact> artifacts;
  final List<AnalysisJob> _analyses;
  final Future<AnalysisJob> Function(String artifactId)? startAnalysisHandler;
  final String? availabilityError;

  int availabilityCalls = 0;
  int artifactPageCalls = 0;
  int jobPageCalls = 0;
  int startAnalysisCalls = 0;
  int cancelAnalysisCalls = 0;

  AnalysisAvailability get _derivedAvailability =>
      availability ??
      AnalysisAvailability(
        agentAvailable: catalog.agentAvailable,
        message: catalog.message,
        sensorId: catalog.sensorId,
        sensorName: catalog.sensorName,
        agentStatus: catalog.agentStatus,
        sensorStatus: catalog.sensorStatus,
        hostName: catalog.hostName,
        agentVersion: catalog.agentVersion,
        lastHeartbeatAt: catalog.lastHeartbeatAt,
        heartbeatAgeSeconds: catalog.heartbeatAgeSeconds,
        heartbeatIsCurrent: catalog.heartbeatIsCurrent,
        engine: catalog.engine,
        engineVersion: catalog.engineVersion,
        engineReady:
            catalog.agentAvailable &&
            (catalog.engineVersion?.isNotEmpty ?? false),
        queuedJobCount: _analyses.where((job) => job.status == 'Queued').length,
        pendingJobCount: _analyses
            .where((job) => job.status == 'Pending')
            .length,
        processingJobCount: _analyses
            .where((job) => job.status == 'Processing')
            .length,
        checkedAt: catalog.checkedAt,
      );

  @override
  Future<CaptureInterfaceCatalog> getCaptureInterfaces() async => catalog;

  @override
  Future<AnalysisAvailability> getAnalysisAvailability() async {
    availabilityCalls++;
    final message = availabilityError;
    if (message != null) {
      throw AnalyzeApiException(AnalyzeApiErrorKind.network, message);
    }
    return _derivedAvailability;
  }

  @override
  Future<AnalysisCapabilities> getCapabilities() async => capabilities;

  @override
  Future<List<CaptureJob>> getCaptureJobs() async => captures;

  @override
  Future<List<CaptureArtifact>> getArtifacts() async => artifacts;

  @override
  Future<PagedResult<CaptureArtifact>> getArtifactsPaged({
    int page = 1,
    int pageSize = 25,
    String? kind,
  }) async {
    artifactPageCalls++;
    final filtered = artifacts
        .where(
          (artifact) =>
              kind == null ||
              kind.isEmpty ||
              artifact.kind.toLowerCase() == kind.toLowerCase(),
        )
        .toList(growable: false);
    return _page(filtered, page, pageSize);
  }

  @override
  Future<List<AnalysisJob>> getAnalysisJobs() async => _analyses;

  @override
  Future<PagedResult<AnalysisJob>> getAnalysisJobsPaged({
    int page = 1,
    int pageSize = 25,
    String? status,
    String? artifactId,
  }) async {
    jobPageCalls++;
    final filtered = _analyses
        .where((job) => _matchesStatus(job, status))
        .where(
          (job) =>
              artifactId == null ||
              artifactId.isEmpty ||
              job.artifactId == artifactId,
        )
        .toList(growable: false);
    return _page(filtered, page, pageSize);
  }

  @override
  Future<AnalysisJob> startAnalysis(String artifactId) async {
    startAnalysisCalls++;
    final handler = startAnalysisHandler;
    if (handler != null) {
      final job = await handler(artifactId);
      _putJob(job);
      return job;
    }
    final job = AnalysisJob(
      id: 'job-${_analyses.length + 1}',
      artifactId: artifactId,
      status: 'Queued',
      fileName: _fileNameFor(artifactId),
      createdAt: DateTime.utc(2026, 12, 15, 10),
    );
    _putJob(job);
    return job;
  }

  String? _fileNameFor(String artifactId) {
    for (final artifact in artifacts) {
      if (artifact.id == artifactId) return artifact.fileName;
    }
    return null;
  }

  @override
  Future<AnalysisJob> cancelAnalysis(String id) async {
    cancelAnalysisCalls++;
    final job = await getAnalysisJob(id);
    final updated = job.copyWith(
      status: 'CancelRequested',
      cancelRequested: true,
      isActiveOverride: true,
      canCancelOverride: false,
    );
    _putJob(updated);
    return updated;
  }

  @override
  Future<AnalysisJob> getAnalysisJob(String id) async {
    for (final job in _analyses) {
      if (job.id == id) return job;
    }
    throw const AnalyzeApiException(
      AnalyzeApiErrorKind.invalidResponse,
      'The analysis job is not available in this test fixture.',
    );
  }

  void _putJob(AnalysisJob job) {
    final index = _analyses.indexWhere((item) => item.id == job.id);
    if (index < 0) {
      _analyses.insert(0, job);
    } else {
      _analyses[index] = job;
    }
  }

  void updateJob(AnalysisJob job) => _putJob(job);

  bool _matchesStatus(AnalysisJob job, String? filter) {
    if (filter == null || filter.isEmpty) return true;
    return switch (filter.toLowerCase()) {
      'active' => job.isActive || job.isCancelling,
      'cancelrequested' => job.isCancelling,
      _ => job.status.toLowerCase() == filter.toLowerCase(),
    };
  }

  PagedResult<T> _page<T>(List<T> items, int page, int pageSize) {
    final size = pageSize < 1 ? 25 : pageSize;
    final totalPages = items.isEmpty ? 0 : (items.length + size - 1) ~/ size;
    final current = page < 1 ? 1 : page;
    final start = (current - 1) * size;
    final end = start + size > items.length ? items.length : start + size;
    final slice = start >= items.length ? <T>[] : items.sublist(start, end);
    return PagedResult<T>(
      items: slice,
      page: current,
      pageSize: size,
      totalCount: items.length,
      totalPages: totalPages,
      hasNextPage: current < totalPages,
    );
  }
}

class _FakeAssistantApi extends AssistantApiService {
  _FakeAssistantApi({
    this.capabilities = const AssistantCapabilities(
      configured: false,
      message: 'No AI provider is configured on the backend.',
      dataNotice:
          'Only authorized monitoring data is shared with the assistant.',
    ),
    this.answer,
  }) : super(baseUrl: 'https://api.example.test');

  final AssistantCapabilities capabilities;
  final AssistantAnswer? answer;
  final asks = <(String, List<AssistantTurn>)>[];
  int capabilityCalls = 0;

  @override
  Future<AssistantCapabilities> getCapabilities() async {
    capabilityCalls += 1;
    return capabilities;
  }

  @override
  Future<AssistantAnswer> ask({
    required String message,
    required List<AssistantTurn> history,
  }) async {
    asks.add((message, history));
    return answer ??
        const AssistantAnswer(
          answer: 'No configured answer.',
          provider: 'Gemini',
          model: 'test-model',
        );
  }
}

TrafficFlow _flowFixture() => TrafficFlow.fromJson({
  'sourceIp': '192.168.1.10',
  'destinationIp': '203.0.113.20',
  'sourcePort': 51422,
  'destinationPort': 443,
  'transportProtocol': 'TCP',
  'applicationProtocol': 'TLS',
  'status': 'active',
  'receivedBytes': 1200,
  'transmittedBytes': 800,
  'startTimeUtc': '2026-10-21T09:58:00Z',
  'lastSeenUtc': '2026-10-21T10:00:00Z',
});

Map<String, dynamic> _blockedIpRecord({
  int id = 12,
  String status = 'Blocked',
  String enforcementState = 'EnforcementVerified',
  bool enforcementVerified = true,
  String message = 'Managed rule verified by read-back.',
  String lastAction = 'BlockIp',
  String lastOutcome = 'Verified',
}) => {
  'id': id,
  'ipAddress': '203.0.113.9',
  'incidentId': 3,
  'status': status,
  'reason': 'Repeated scanning',
  'blockedAt': '2026-10-21T09:00:00Z',
  'unblockedAt': null,
  'enforcementState': enforcementState,
  'enforcementVerified': enforcementVerified,
  'enforcementMessage': message,
  'enforcementRule': 'NetSentinel-Block-abc',
  'lastEnforcementAction': lastAction,
  'lastEnforcementOutcome': lastOutcome,
  'lastEnforcementAtUtc': '2026-10-21T09:00:01Z',
  'verifiedAtUtc': '2026-10-21T09:00:01Z',
};

Future<void> _pumpBlockedIpDetails(
  WidgetTester tester,
  _TestApiClient api, {
  bool canManage = true,
}) async {
  await tester.pumpWidget(
    MaterialApp(
      home: Scaffold(
        body: ApiResourceScreen(
          api: api,
          title: 'Blocked IPs',
          endpoint: '/api/v1/blocked-ips',
          category: ResourceCategory.blockedIps,
          canManage: canManage,
        ),
      ),
    ),
  );
  await tester.pumpAndSettle();
  await tester.tap(find.text('203.0.113.9'));
  await tester.pumpAndSettle();
}

class _TestApiClient extends ApiClient {
  _TestApiClient(TokenStorage tokenStorage, {String role = 'Admin'})
    : _accessToken = _tokenWithClaims({'role': role}),
      super(baseUrl: 'https://api.example.test', tokenStorage: tokenStorage);

  final posts = <(String, Object?)>[];
  final puts = <(String, Object?)>[];
  final getPaths = <String>[];
  dynamic devicesResponse = <dynamic>[];
  dynamic incidentsResponse = <dynamic>[];
  dynamic blockedIpsResponse = <dynamic>[];
  Map<String, dynamic>? blockedIpDetailsResponse;
  Map<String, dynamic>? blockedIpDetailsAfterPost;
  dynamic blockedIpPostResponse;
  ApiException? blockedIpPostError;
  dynamic alertsResponse = <String, dynamic>{
    'items': <dynamic>[],
    'totalPages': 0,
  };
  Map<String, dynamic>? alertDetailsResponse;
  Map<String, dynamic>? incidentDetailsResponse;
  Map<String, dynamic>? deviceDetailsResponse;
  Map<String, dynamic> correlationResponse = <String, dynamic>{};
  Map<String, dynamic> deviceContextResponse = <String, dynamic>{};
  dynamic scanResponse = <String, dynamic>{};
  Map<String, dynamic>? profileResponse;
  ApiException? profileUpdateError;
  ApiException? passwordChangeError;
  ApiException? usersMeError;
  bool failAlerts = false;
  bool filterAlertQueries = false;
  ApiException? snortHealthError;
  ApiException? idsStatusError;
  Map<String, dynamic> idsStatus = <String, dynamic>{
    'ingestionConfigured': true,
    'anySensorOnline': true,
    'overallStatus': 'Running',
    'monitoringMode': 'HostMonitoring',
    'activeSensorId': 'test-sensor-01',
    'lastEventAtUtc': '2026-10-21T10:00:00Z',
    'alertsLast24Hours': 4,
    'sensorCount': 1,
    'onlineSensorCount': 1,
    'message':
        'Sensor status reflects the last Agent-reported engine state and '
        'heartbeat freshness.',
    'checkedAtUtc': '2026-10-21T10:00:00Z',
    'sensors': [
      {
        'sensorId': 'test-sensor-01',
        'name': 'Test Sensor',
        'hostName': 'TESTHOST',
        'engine': 'suricata',
        'engineVersion': '8.0.8',
        'agentVersion': '1.0.0',
        'monitoringMode': 'HostMonitoring',
        'status': 'Running',
        'captureStatus': 'Capturing',
        'isOnline': true,
        'statusReason': 'Heartbeat is current.',
        'selectedInterfaceId': r'\Device\NPF_{ABC}',
        'selectedInterfaceName': 'Test Wi-Fi',
        'captureInterface': r'\Device\NPF_{ABC}',
        'pendingQueueCount': 0,
        'queueCapacity': 10000,
        'deliveredEventCount': 4,
        'alertsReceivedCount': 4,
        'eventsReceivedCount': 4,
        'packetsCaptured': 17089,
        'captureDrops': 0,
        'eventsPerMinute': 42,
        'rulesetVersion': 'netsentinel-test',
        'lastHeartbeatAtUtc': '2026-10-21T10:00:00Z',
        'lastCaptureEvidenceAtUtc': '2026-10-21T10:00:00Z',
        'interfaces': [
          {
            'id': r'\Device\NPF_{ABC}',
            'name': 'Test Wi-Fi',
            'description': 'Test wireless adapter',
            'interfaceType': 'Wireless80211',
            'status': 'Up',
            'isUp': true,
            'supportsCapture': true,
            'ipv4Addresses': ['192.168.1.20'],
            'ipv6Addresses': <String>[],
          },
          {
            'id': r'\Device\NPF_{DEF}',
            'name': 'Ethernet',
            'description': 'Test wired adapter',
            'interfaceType': 'Ethernet',
            'status': 'Up',
            'isUp': true,
            'supportsCapture': true,
            'ipv4Addresses': ['10.0.0.5'],
            'ipv6Addresses': <String>[],
          },
        ],
      },
    ],
  };
  Map<String, dynamic> snortHealth = <String, dynamic>{
    'enabled': true,
    'watcherActive': true,
    'ingestionState': 'WatchingLogFile',
    'logFileConfigured': true,
    'logFileName': 'alert_json.txt',
    'logFileExists': true,
    'startedAtUtc': '2026-10-21T09:00:00Z',
    'lastPollAtUtc': '2026-10-21T10:00:00Z',
    'lastAlertAtUtc': null,
    'lastProcessedAlertId': null,
    'processedAlertsThisRun': 0,
    'lastError': null,
    'lastErrorAtUtc': null,
    'engineState': 'NotMonitored',
    'engineStateVerified': false,
    'healthy': true,
    'message': 'The Snort JSON log watcher is active.',
    'checkedAtUtc': '2026-10-21T10:00:00Z',
  };
  Map<String, dynamic> developerDiagnostics = <String, dynamic>{
    'checkedAtUtc': '2026-10-21T10:00:00Z',
    'backend': <String, dynamic>{
      'status': 'Healthy',
      'version': '1.0.0',
      'environment': 'Test',
      'databaseConnected': true,
    },
    'database': <String, dynamic>{
      'status': 'Healthy',
      'provider': 'InMemory',
      'connected': true,
    },
    'ids': <String, dynamic>{'status': 'Healthy', 'sensors': <dynamic>[]},
    'agent': <String, dynamic>{'status': 'Connected'},
    'npcap': <String, dynamic>{'status': 'Installed'},
    'ntopng': <String, dynamic>{'status': 'Reachable'},
    'legacySnort': <String, dynamic>{'status': 'Healthy'},
    'signalR': <String, dynamic>{'status': 'Available'},
    'runtime': <String, dynamic>{'status': 'Healthy'},
  };
  ApiException? developerDiagnosticsError;

  @override
  Future<dynamic> get(String path) async {
    getPaths.add(path);
    if (path == '/api/v1/users/me') {
      if (usersMeError != null) throw usersMeError!;
      return {
        'id': 1,
        'displayName': 'Admin',
        'email': 'admin@example.com',
        'roles': ['Admin'],
      };
    }
    if (path == '/api/v1/auth/me') {
      return {
        'id': 1,
        'name': 'Admin',
        'email': 'admin@example.com',
        'role': 'Admin',
      };
    }
    if (path == '/api/v1/snort/health') {
      if (snortHealthError != null) throw snortHealthError!;
      return snortHealth;
    }
    if (path == '/api/v1/developer/diagnostics') {
      if (developerDiagnosticsError != null) throw developerDiagnosticsError!;
      return developerDiagnostics;
    }
    if (path == '/api/v1/ids/status') {
      if (idsStatusError != null) throw idsStatusError!;
      return idsStatus;
    }
    if (path == '/api/v1/ids/sensors') {
      return idsStatus['sensors'] ?? <dynamic>[];
    }
    if (path.startsWith('/api/v1/alerts/')) {
      return alertDetailsResponse ?? _firstAlert();
    }
    if (path.startsWith('/api/v1/alerts')) {
      if (failAlerts) {
        throw const ApiException('Recent alerts request failed.');
      }
      if (filterAlertQueries) return _filteredAlerts(path);
      return alertsResponse;
    }
    if (path.endsWith('/correlation')) {
      return correlationResponse;
    }
    if (RegExp(r'^/api/v1/incidents/\d+$').hasMatch(path)) {
      return incidentDetailsResponse ?? _firstById(incidentsResponse);
    }
    if (path.startsWith('/api/v1/incidents')) return incidentsResponse;
    if (path.endsWith('/context')) {
      return deviceContextResponse;
    }
    if (RegExp(r'^/api/v1/devices/\d+$').hasMatch(path)) {
      return deviceDetailsResponse ?? _firstById(devicesResponse);
    }
    if (path.startsWith('/api/v1/devices')) return devicesResponse;
    if (RegExp(r'^/api/v1/blocked-ips/\d+$').hasMatch(path)) {
      return blockedIpDetailsResponse ?? _firstById(blockedIpsResponse);
    }
    if (path.startsWith('/api/v1/blocked-ips')) return blockedIpsResponse;
    if (path.startsWith('/api/v1/auditlogs')) return <dynamic>[];
    if (path == '/api/v1/health') {
      return {
        'status': 'Healthy',
        'api': true,
        'database': true,
        'snort': true,
        'notificationService': true,
      };
    }
    return <String, dynamic>{'items': <dynamic>[]};
  }

  dynamic _firstAlert() {
    if (alertsResponse is Map<String, dynamic>) {
      final items = alertsResponse['items'];
      if (items is List && items.isNotEmpty) return items.first;
    }
    return <String, dynamic>{};
  }

  dynamic _filteredAlerts(String path) {
    final query = Uri.parse(path).queryParameters;
    final sourceIp = query['sourceIp'];
    final destinationIp = query['destinationIp'];
    final items = alertsResponse is Map<String, dynamic>
        ? (alertsResponse['items'] as List? ?? const [])
        : const [];
    final filtered = items
        .whereType<Map<String, dynamic>>()
        .where((item) {
          if (sourceIp != null && item['sourceIp'] != sourceIp) return false;
          if (destinationIp != null && item['destinationIp'] != destinationIp) {
            return false;
          }
          return true;
        })
        .toList(growable: false);
    return {'items': filtered, 'totalCount': filtered.length};
  }

  dynamic _firstById(dynamic response) {
    if (response is List && response.isNotEmpty) {
      return response.first;
    }
    return <String, dynamic>{};
  }

  @override
  Future<dynamic> post(String path, {Object? body}) async {
    posts.add((path, body));
    if (path.startsWith('/api/v1/blocked-ips')) {
      if (blockedIpPostError != null) throw blockedIpPostError!;
      if (blockedIpDetailsAfterPost != null) {
        blockedIpDetailsResponse = blockedIpDetailsAfterPost;
      }
      return blockedIpPostResponse;
    }
    if (path == '/api/v1/users/me/password') {
      if (passwordChangeError != null) throw passwordChangeError!;
      return null;
    }
    if (path == '/api/v1/devices/scan') return scanResponse;
    if (path == '/api/v1/auth/login' || path == '/api/v1/auth/register') {
      return {
        'accessToken': _accessToken,
        'refreshToken': 'refresh-token',
        'userId': 1,
        'displayName': 'Admin',
        'email': 'admin@example.com',
      };
    }
    return null;
  }

  @override
  Future<dynamic> put(String path, {Object? body}) async {
    puts.add((path, body));
    if (path == '/api/v1/users/me') {
      if (profileUpdateError != null) throw profileUpdateError!;
      if (profileResponse != null) {
        return {
          ...profileResponse!,
          if (body is Map && body['displayName'] is String)
            'displayName': body['displayName'],
        };
      }
      return null;
    }
    if (path.startsWith('/api/v1/ids/sensors/')) {
      final sensors = (idsStatus['sensors'] as List? ?? const [])
          .whereType<Map<String, dynamic>>()
          .map(Map<String, dynamic>.from)
          .toList();
      if (sensors.isNotEmpty && body is Map) {
        sensors.first['desiredInterfaceId'] = body['interfaceId'];
      }
      idsStatus = Map<String, dynamic>.from(idsStatus)..['sensors'] = sensors;
      return sensors.isEmpty ? <String, dynamic>{} : sensors.first;
    }
    return null;
  }

  final String _accessToken;
}
