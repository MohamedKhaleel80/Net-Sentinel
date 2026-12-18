import 'dart:convert';
import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:http/http.dart' as http;
import 'package:netsentinel/features/dashboard/models/topology_graph.dart';
import 'package:netsentinel/features/traffic/services/traffic_api_service.dart';

/// Opt-in end-to-end check against a running backend and real ntopng data.
///
/// Set NETSENTINEL_LIVE_BASE_URL, NETSENTINEL_LIVE_EMAIL, and
/// NETSENTINEL_LIVE_PASSWORD before running:
///   flutter test test/live_backend_integration_test.dart
///
/// Credentials are read from the environment and are never stored in the
/// repository. The test is skipped in normal CI runs.
void main() {
  final baseUrl = Platform.environment['NETSENTINEL_LIVE_BASE_URL'];
  final email = Platform.environment['NETSENTINEL_LIVE_EMAIL'];
  final password = Platform.environment['NETSENTINEL_LIVE_PASSWORD'];
  final configured =
      baseUrl != null && email != null && password != null;

  test(
    'live backend drives the traffic models and topology from real ntopng data',
    () async {
      final root = baseUrl!.replaceAll(RegExp(r'/+$'), '');
      final login = await http.post(
        Uri.parse('$root/api/auth/login'),
        headers: const {
          'Accept': 'application/json',
          'Content-Type': 'application/json',
        },
        body: jsonEncode({'email': email, 'password': password}),
      );
      expect(login.statusCode, 200, reason: 'live login must succeed');
      final auth = jsonDecode(login.body) as Map<String, dynamic>;
      final token = auth['accessToken'] as String?;
      expect(token, isNotNull);
      expect(token, isNotEmpty);

      final api = TrafficApiService(
        baseUrl: root,
        tokenProvider: () async => token,
      );
      addTearDown(api.dispose);

      final health = await api.getHealth();
      expect(health.reachable, isTrue);
      expect(health.authenticated, isTrue);
      expect(health.interfaceId, isNotNull);
      expect(health.interfaceId, greaterThan(0));

      final summary = await api.getSummary();
      expect(summary.interfaceId, health.interfaceId);
      expect(summary.measuredAtUtc, isNotNull);

      final hosts = await api.getHosts(pageSize: 20);
      expect(hosts.items, isNotEmpty);

      final flows = await api.getFlows(pageSize: 16);
      expect(flows.items, isNotEmpty);
      expect(
        flows.items.any(
          (flow) => flow.sourceIp != null && flow.destinationIp != null,
        ),
        isTrue,
      );
      expect(
        flows.items.any((flow) => flow.effectiveTotalBytes != null),
        isTrue,
      );
      expect(flows.items.any((flow) => flow.lastSeenUtc != null), isTrue);

      final protocols = await api.getProtocols();
      expect(protocols, isNotEmpty);

      final graph = TopologyGraph.from(hosts.items, flows.items);
      expect(graph.nodes, isNotEmpty);
      expect(graph.edges, isNotEmpty,
          reason: 'the live host page must not crowd out every flow link');
      expect(
        graph.nodes.any((node) => node.flowCount > 0),
        isTrue,
        reason: 'drawn nodes must participate in observed flows',
      );
      expect(
        graph.edges.every(
          (edge) => flows.items.any(
            (flow) =>
                flow.sourceIp == edge.source &&
                flow.destinationIp == edge.destination,
          ),
        ),
        isTrue,
        reason: 'every edge direction must match a real ntopng flow',
      );
      expect(
        graph.edges.any(
          (edge) => edge.totalBytes != null && edge.totalBytes! > 0,
        ),
        isTrue,
      );
      expect(
        graph.edges.any(
          (edge) => edge.isFresh(
            DateTime.now().toUtc(),
            const Duration(seconds: 30),
          ),
        ),
        isTrue,
        reason: 'at least one link must be inside the live freshness window',
      );
    },
    skip: configured
        ? false
        : 'Set NETSENTINEL_LIVE_BASE_URL, NETSENTINEL_LIVE_EMAIL, and '
              'NETSENTINEL_LIVE_PASSWORD to run the live integration check.',
  );
}
