import 'dart:async';

import '../../../core/network/api_client.dart';
import '../../traffic/models/traffic_flow.dart';
import '../../traffic/utils/format.dart';

/// Relationship labels shown with every topology evidence item.
enum EvidenceRelation { sourceEndpoint, destinationEndpoint, exactFlow }

extension EvidenceRelationLabel on EvidenceRelation {
  String get label => switch (this) {
    EvidenceRelation.sourceEndpoint => 'Direct · exact source endpoint',
    EvidenceRelation.destinationEndpoint =>
      'Direct · exact destination endpoint',
    EvidenceRelation.exactFlow => 'Direct · exact flow endpoints',
  };
}

class TopologyEvidenceAlert {
  const TopologyEvidenceAlert({
    required this.id,
    required this.sourceIp,
    required this.destinationIp,
    required this.severity,
    required this.message,
    required this.occurredAt,
    required this.relations,
    this.sourcePort,
    this.destinationPort,
    this.snortRule,
    this.status,
  });

  final int id;
  final String sourceIp;
  final String destinationIp;
  final String severity;
  final String message;
  final DateTime? occurredAt;
  final Set<EvidenceRelation> relations;
  final int? sourcePort;
  final int? destinationPort;
  final String? snortRule;
  final String? status;

  String get relationSummary => relations.isEmpty
      ? 'Endpoint association unavailable'
      : relations.map((relation) => relation.label).join(' · ');

  static TopologyEvidenceAlert? tryParse(
    Map<String, dynamic> json,
    Set<EvidenceRelation> relations,
  ) {
    final id = asInt(json['id']);
    if (id == null) return null;
    return TopologyEvidenceAlert(
      id: id,
      sourceIp: asString(json['sourceIp']) ?? 'Unknown source',
      destinationIp: asString(json['destinationIp']) ?? 'Unknown destination',
      sourcePort: asInt(json['sourcePort']),
      destinationPort: asInt(json['destinationPort']),
      severity: asString(json['severity']) ?? 'Unknown',
      message:
          asString(json['message']) ??
          asString(json['snortRule']) ??
          'Alert #$id',
      snortRule: asString(json['snortRule']),
      status: asString(json['status']),
      occurredAt: parseTime(json['occurredAt']),
      relations: relations,
    );
  }
}

/// Evidence loaded from the existing canonical alert API.
///
/// A failed request is represented as a failure, not as an empty relationship.
class TopologyEvidence {
  const TopologyEvidence({
    required this.fetchedAt,
    required this.alerts,
    this.alertsError,
    this.matchingAlertTotal,
    this.scopeNote,
  });

  final DateTime fetchedAt;
  final List<TopologyEvidenceAlert> alerts;
  final String? alertsError;
  final int? matchingAlertTotal;
  final String? scopeNote;

  bool get alertsFailed => alertsError != null && alerts.isEmpty;
  bool get hasPartialFailure => alertsError != null && alerts.isNotEmpty;
}

/// Queries only the existing authenticated APIs. It never invents an edge,
/// endpoint, or alert relationship.
///
/// Caching is applied to investigation lookups only; it is not a second live
/// data feed. A short TTL avoids three identical requests when the analyst
/// closes and immediately reopens the same panel.
class TopologyEvidenceService {
  TopologyEvidenceService(
    this.api, {
    this.cacheTtl = const Duration(seconds: 30),
    this.pageSize = 50,
  });

  final ApiClient api;
  final Duration cacheTtl;
  final int pageSize;
  final Map<String, _CachedEvidence> _cache = {};
  final Map<String, Future<TopologyEvidence>> _inFlight = {};

  Future<TopologyEvidence> forHost(String ip, {bool force = false}) =>
      _load('host:$ip', () => _loadHost(ip), force: force);

  Future<TopologyEvidence> forFlow(TrafficFlow flow, {bool force = false}) =>
      _load('flow:${flowKey(flow)}', () => _loadFlow(flow), force: force);

  Future<TopologyEvidence> _load(
    String key,
    Future<TopologyEvidence> Function() loader, {
    required bool force,
  }) {
    final cached = _cache[key];
    if (!force &&
        cached != null &&
        DateTime.now().difference(cached.loadedAt) <= cacheTtl) {
      return Future.value(cached.value);
    }

    final existing = _inFlight[key];
    if (existing != null) return existing;

    late final Future<TopologyEvidence> task;
    task = loader()
        .then((value) {
          _cache[key] = _CachedEvidence(value.fetchedAt, value);
          return value;
        })
        .whenComplete(() {
          if (identical(_inFlight[key], task)) _inFlight.remove(key);
        });
    _inFlight[key] = task;
    return task;
  }

  Future<TopologyEvidence> _loadHost(String ip) async {
    final relations = <int, Set<EvidenceRelation>>{};
    final alertsById = <int, Map<String, dynamic>>{};
    final errors = <String>[];
    var matchingTotal = 0;

    Future<void> query(String field, EvidenceRelation relation) async {
      try {
        final result = await api.get(
          '/api/v1/alerts?page=1&pageSize=$pageSize&$field=${Uri.encodeQueryComponent(ip)}',
        );
        if (result is! Map<String, dynamic>) {
          throw const ApiException(
            'The alert query returned an unexpected response.',
          );
        }
        final items = result['items'];
        if (items is! List) {
          throw const ApiException(
            'The alert query did not contain an items list.',
          );
        }
        final total = asInt(result['totalCount']);
        if (total != null) matchingTotal += total;
        for (final item in items.whereType<Map<String, dynamic>>()) {
          final id = asInt(item['id']);
          if (id == null) continue;
          alertsById[id] = item;
          relations.putIfAbsent(id, () => <EvidenceRelation>{}).add(relation);
        }
      } on Exception catch (error) {
        errors.add(
          error is ApiException
              ? error.message
              : 'The exact-IP alert query failed.',
        );
      }
    }

    await Future.wait([
      query('sourceIp', EvidenceRelation.sourceEndpoint),
      query('destinationIp', EvidenceRelation.destinationEndpoint),
    ]);

    final alerts = <TopologyEvidenceAlert>[];
    for (final entry in alertsById.entries) {
      final alert = TopologyEvidenceAlert.tryParse(
        entry.value,
        relations[entry.key] ?? const {},
      );
      if (alert != null) alerts.add(alert);
    }
    alerts.sort((a, b) {
      final at = a.occurredAt;
      final bt = b.occurredAt;
      if (at == null && bt == null) return b.id.compareTo(a.id);
      if (at == null) return 1;
      if (bt == null) return -1;
      return bt.compareTo(at);
    });

    return TopologyEvidence(
      fetchedAt: DateTime.now(),
      alerts: alerts,
      alertsError: errors.isEmpty ? null : errors.join(' '),
      matchingAlertTotal: matchingTotal == 0 ? null : matchingTotal,
      scopeNote: 'Alert queries use exact source and destination IP filters.',
    );
  }

  Future<TopologyEvidence> _loadFlow(TrafficFlow flow) async {
    final sourceIp = flow.sourceIp;
    final destinationIp = flow.destinationIp;
    if (sourceIp == null || destinationIp == null) {
      return TopologyEvidence(
        fetchedAt: DateTime.now(),
        alerts: const [],
        alertsError: 'This flow does not include both endpoint addresses.',
        scopeNote: 'No evidence lookup was attempted.',
      );
    }

    String? alertError;
    var matchingTotal = 0;
    final alerts = <TopologyEvidenceAlert>[];

    try {
      final result = await api.get(
        '/api/v1/alerts?page=1&pageSize=$pageSize&sourceIp=${Uri.encodeQueryComponent(sourceIp)}',
      );
      if (result is! Map<String, dynamic> || result['items'] is! List) {
        throw const ApiException(
          'The alert query returned an unexpected response.',
        );
      }
      final total = asInt(result['totalCount']);
      if (total != null) matchingTotal = total;

      for (final item
          in (result['items'] as List).whereType<Map<String, dynamic>>()) {
        if (asString(item['destinationIp']) != destinationIp) continue;

        final alertSourcePort = asInt(item['sourcePort']);
        final alertDestinationPort = asInt(item['destinationPort']);

        // When both sides expose ports, they must match. If the alert or the
        // flow omits ports, only the endpoint pair is claimed.
        if (flow.sourcePort != null &&
            flow.destinationPort != null &&
            alertSourcePort != null &&
            alertDestinationPort != null &&
            (flow.sourcePort != alertSourcePort ||
                flow.destinationPort != alertDestinationPort)) {
          continue;
        }

        final alert = TopologyEvidenceAlert.tryParse(item, {
          EvidenceRelation.exactFlow,
        });
        if (alert != null) alerts.add(alert);
      }
    } on Exception catch (error) {
      alertError = error is ApiException
          ? error.message
          : 'The exact-flow alert query failed.';
    }

    alerts.sort((a, b) {
      final at = a.occurredAt;
      final bt = b.occurredAt;
      if (at == null && bt == null) return b.id.compareTo(a.id);
      if (at == null) return 1;
      if (bt == null) return -1;
      return bt.compareTo(at);
    });

    return TopologyEvidence(
      fetchedAt: DateTime.now(),
      alerts: alerts,
      alertsError: alertError,
      matchingAlertTotal: matchingTotal == 0 ? null : matchingTotal,
      scopeNote: 'Only alerts matching both flow endpoints are claimed. Ports are also matched when both records provide them.',
    );
  }
}

String flowKey(TrafficFlow flow) {
  final upstreamKey = flow.flowKeyRaw;
  if (upstreamKey != null && upstreamKey.isNotEmpty) {
    return 'ntopng:$upstreamKey';
  }
  return [
    flow.sourceIp ?? '?',
    flow.sourcePort?.toString() ?? '?',
    flow.destinationIp ?? '?',
    flow.destinationPort?.toString() ?? '?',
    flow.transportProtocol ?? '?',
    flow.startTimeUtc?.toIso8601String() ?? '?',
  ].join('|');
}

class _CachedEvidence {
  const _CachedEvidence(this.loadedAt, this.value);
  final DateTime loadedAt;
  final TopologyEvidence value;
}

