import '../../traffic/models/network_host.dart';
import '../../traffic/models/traffic_flow.dart';
import '../services/topology_evidence_service.dart' show flowKey;

/// A directional link between two observed endpoints.
///
/// One edge aggregates every flow in the loaded page that shares the same
/// ordered endpoint pair (source -> destination). The direction therefore
/// matches what ntopng reported; it is never inferred from byte volume.
class TopologyEdge {
  const TopologyEdge({
    required this.source,
    required this.destination,
    required this.flow,
    required this.flows,
    required this.protocols,
    required this.applicationProtocols,
    required this.flowCount,
    required this.receivedBytes,
    required this.transmittedBytes,
    required this.totalBytes,
    required this.throughputBitsPerSecond,
    required this.throughputPacketsPerSecond,
    required this.firstSeenUtc,
    required this.lastSeenUtc,
  });

  final String source;
  final String destination;

  /// Highest-volume flow in [flows], used as the representative record for
  /// evidence lookups and focused-flow navigation.
  final TrafficFlow flow;

  /// Every real flow represented by this edge.
  final List<TrafficFlow> flows;

  /// Distinct transport protocols observed on this link, sorted.
  final List<String> protocols;

  /// Distinct application protocols observed on this link, sorted.
  final List<String> applicationProtocols;
  final int flowCount;
  final int? receivedBytes;
  final int? transmittedBytes;
  final int? totalBytes;
  final double? throughputBitsPerSecond;
  final double? throughputPacketsPerSecond;
  final DateTime? firstSeenUtc;
  final DateTime? lastSeenUtc;

  String get key => '$source\u0000$destination';

  String get protocolLabel =>
      protocols.isEmpty ? 'Unknown transport' : protocols.join(' / ');

  bool get hasMixedProtocols => protocols.length > 1;

  /// An edge is fresh only when ntopng reported a last-seen timestamp that is
  /// within [threshold] of [now]. Missing timestamps are never assumed fresh.
  bool isFresh(DateTime now, Duration threshold) {
    final lastSeen = lastSeenUtc;
    if (lastSeen == null) return false;
    return now.difference(lastSeen).abs() <= threshold;
  }

  bool isStale(DateTime now, Duration threshold) =>
      !isFresh(now, threshold);
}

/// One endpoint drawn in the topology.
class TopologyNode {
  const TopologyNode({
    required this.ip,
    required this.label,
    required this.fromHost,
    required this.host,
    required this.flowCount,
    required this.totalBytes,
    required this.throughputBitsPerSecond,
    required this.throughputPacketsPerSecond,
    required this.lastSeenUtc,
  });

  final String ip;
  final String label;
  final bool fromHost;
  final NetworkHost? host;

  /// Number of loaded flows in which this endpoint appears.
  final int flowCount;
  final int? totalBytes;
  final double? throughputBitsPerSecond;
  final double? throughputPacketsPerSecond;
  final DateTime? lastSeenUtc;
}

/// Deterministic graph derived exclusively from backend host and flow pages.
class TopologyGraph {
  const TopologyGraph({required this.nodes, required this.edges});

  final List<TopologyNode> nodes;
  final List<TopologyEdge> edges;

  factory TopologyGraph.from(
    List<NetworkHost> hosts,
    List<TrafficFlow> flows, {
    int maxNodes = 14,
    int maxEdges = 16,
  }) {
    final hostByIp = <String, NetworkHost>{};
    for (final host in hosts) {
      final ip = host.ipAddress;
      if (ip == null || ip.isEmpty) continue;
      hostByIp.putIfAbsent(ip, () => host);
    }

    // Layout order is intentionally independent of traffic volume. A rate
    // fluctuation must not reshuffle the graph while an analyst is using it.
    final orderedHosts = [...hosts]
      ..sort((a, b) => (a.ipAddress ?? '').compareTo(b.ipAddress ?? ''));

    final orderedFlows = [...flows]
      ..sort((a, b) {
        final bySource = (a.sourceIp ?? '').compareTo(b.sourceIp ?? '');
        if (bySource != 0) return bySource;
        final byDestination = (a.destinationIp ?? '').compareTo(
          b.destinationIp ?? '',
        );
        if (byDestination != 0) return byDestination;
        final byPort = (a.destinationPort ?? 0).compareTo(
          b.destinationPort ?? 0,
        );
        if (byPort != 0) return byPort;
        return flowKey(a).compareTo(flowKey(b));
      });

    // Aggregate every valid directional flow before capping nodes. If the
    // host page is dominated by unrelated addresses, a host-first node cap
    // would fill every slot and hide all live links.
    final groups = <String, List<TrafficFlow>>{};
    for (final flow in orderedFlows) {
      final source = flow.sourceIp;
      final destination = flow.destinationIp;
      if (source == null || destination == null) continue;
      if (source.isEmpty || destination.isEmpty) continue;
      if (source == destination) continue;
      groups.putIfAbsent('$source\u0000$destination', () => []).add(flow);
    }

    final aggregated = <TopologyEdge>[];
    for (final entry in groups.entries) {
      final pair = entry.key.split('\u0000');
      final edgeFlows = entry.value;
      final representative = _representativeFlow(edgeFlows);
      final protocols = <String>{
        for (final flow in edgeFlows)
          if (flow.transportProtocol != null &&
              flow.transportProtocol!.isNotEmpty)
            flow.transportProtocol!,
      }.toList()
        ..sort();
      final applicationProtocols = <String>{
        for (final flow in edgeFlows)
          if (flow.applicationProtocol != null &&
              flow.applicationProtocol!.isNotEmpty)
            flow.applicationProtocol!,
      }.toList()
        ..sort();

      aggregated.add(
        TopologyEdge(
          source: pair[0],
          destination: pair[1],
          flow: representative,
          flows: List.unmodifiable(edgeFlows),
          protocols: List.unmodifiable(protocols),
          applicationProtocols: List.unmodifiable(applicationProtocols),
          flowCount: edgeFlows.length,
          receivedBytes: _sumInts(edgeFlows.map((f) => f.receivedBytes)),
          transmittedBytes: _sumInts(edgeFlows.map((f) => f.transmittedBytes)),
          totalBytes: _sumInts(edgeFlows.map((f) => f.effectiveTotalBytes)),
          throughputBitsPerSecond: _sumDoubles(
            edgeFlows.map((f) => f.throughputBitsPerSecond),
          ),
          throughputPacketsPerSecond: _sumDoubles(
            edgeFlows.map((f) => f.throughputPacketsPerSecond),
          ),
          firstSeenUtc: _earliest(edgeFlows.map((f) => f.startTimeUtc)),
          lastSeenUtc: _latest(edgeFlows.map((f) => f.lastSeenUtc)),
        ),
      );
    }

    // Keep the busiest real links when the drawing has to be capped, then
    // restore a stable drawing order so the layout does not jitter.
    aggregated.sort((a, b) {
      final byBytes = (b.totalBytes ?? 0).compareTo(a.totalBytes ?? 0);
      if (byBytes != 0) return byBytes;
      final aLast = a.lastSeenUtc;
      final bLast = b.lastSeenUtc;
      if (aLast != null && bLast != null) {
        final byLast = bLast.compareTo(aLast);
        if (byLast != 0) return byLast;
      }
      if (aLast == null && bLast != null) return 1;
      if (aLast != null && bLast == null) return -1;
      return a.key.compareTo(b.key);
    });

    // Select links first and reserve their endpoints inside the node cap, so
    // every drawn edge can actually be painted. A later edge that would
    // overflow the cap is skipped rather than dropping an existing link.
    final selectedEdges = <TopologyEdge>[];
    final nodeIps = <String>{};
    for (final edge in aggregated) {
      if (selectedEdges.length >= maxEdges) break;
      final newEndpoints =
          (nodeIps.contains(edge.source) ? 0 : 1) +
          (nodeIps.contains(edge.destination) ? 0 : 1);
      if (nodeIps.length + newEndpoints > maxNodes) continue;
      nodeIps
        ..add(edge.source)
        ..add(edge.destination);
      selectedEdges.add(edge);
    }

    // Preserve non-flow hosts as context only when the cap leaves room.
    for (final host in orderedHosts) {
      if (nodeIps.length >= maxNodes) break;
      final ip = host.ipAddress;
      if (ip == null || ip.isEmpty) continue;
      nodeIps.add(ip);
    }

    // Endpoint names are real ntopng values. They are used only when the
    // backend did not return a hostname for the same address.
    final namesByIp = <String, String>{};
    for (final flow in orderedFlows) {
      final source = flow.sourceIp;
      final sourceName = flow.sourceName;
      if (source != null &&
          sourceName != null &&
          sourceName.isNotEmpty &&
          sourceName != source) {
        namesByIp.putIfAbsent(source, () => sourceName);
      }
      final destination = flow.destinationIp;
      final destinationName = flow.destinationName;
      if (destination != null &&
          destinationName != null &&
          destinationName.isNotEmpty &&
          destinationName != destination) {
        namesByIp.putIfAbsent(destination, () => destinationName);
      }
    }

    final nodeStats = <String, _MutableNodeStats>{
      for (final ip in nodeIps) ip: _MutableNodeStats(),
    };
    for (final flow in orderedFlows) {
      final bytes = flow.effectiveTotalBytes;
      for (final ip in [flow.sourceIp, flow.destinationIp]) {
        final stats = ip == null ? null : nodeStats[ip];
        if (stats == null) continue;
        stats.flowCount++;
        if (bytes != null) {
          stats.totalBytes = (stats.totalBytes ?? 0) + bytes;
        }
        final bps = flow.throughputBitsPerSecond;
        if (bps != null) {
          stats.throughputBitsPerSecond =
              (stats.throughputBitsPerSecond ?? 0) + bps;
        }
        final pps = flow.throughputPacketsPerSecond;
        if (pps != null) {
          stats.throughputPacketsPerSecond =
              (stats.throughputPacketsPerSecond ?? 0) + pps;
        }
        final lastSeen = flow.lastSeenUtc;
        if (lastSeen != null &&
            (stats.lastSeenUtc == null ||
                lastSeen.isAfter(stats.lastSeenUtc!))) {
          stats.lastSeenUtc = lastSeen;
        }
      }
    }

    final nodes = <TopologyNode>[];
    for (final ip in nodeIps) {
      final host = hostByIp[ip];
      final hostname = host?.hostname;
      final label = hostname != null && hostname.isNotEmpty
          ? hostname
          : namesByIp[ip] ?? ip;
      final stats = nodeStats[ip]!;
      nodes.add(
        TopologyNode(
          ip: ip,
          label: label,
          fromHost: host != null,
          host: host,
          flowCount: stats.flowCount,
          totalBytes: stats.totalBytes,
          throughputBitsPerSecond: stats.throughputBitsPerSecond,
          throughputPacketsPerSecond: stats.throughputPacketsPerSecond,
          lastSeenUtc: stats.lastSeenUtc,
        ),
      );
    }
    nodes.sort((a, b) => a.ip.compareTo(b.ip));

    final selected = selectedEdges.toList()
      ..sort((a, b) {
        final bySource = a.source.compareTo(b.source);
        if (bySource != 0) return bySource;
        return a.destination.compareTo(b.destination);
      });

    return TopologyGraph(
      nodes: List.unmodifiable(nodes),
      edges: List.unmodifiable(selected),
    );
  }
}

class _MutableNodeStats {
  int flowCount = 0;
  int? totalBytes;
  double? throughputBitsPerSecond;
  double? throughputPacketsPerSecond;
  DateTime? lastSeenUtc;
}

TrafficFlow _representativeFlow(List<TrafficFlow> flows) {
  final sorted = [...flows]
    ..sort((a, b) {
      final byBytes = (b.effectiveTotalBytes ?? -1).compareTo(
        a.effectiveTotalBytes ?? -1,
      );
      if (byBytes != 0) return byBytes;
      return flowKey(a).compareTo(flowKey(b));
    });
  return sorted.first;
}

int? _sumInts(Iterable<int?> values) {
  int? sum;
  for (final value in values) {
    if (value == null) continue;
    sum = (sum ?? 0) + value;
  }
  return sum;
}

double? _sumDoubles(Iterable<double?> values) {
  double? sum;
  for (final value in values) {
    if (value == null) continue;
    sum = (sum ?? 0) + value;
  }
  return sum;
}

DateTime? _earliest(Iterable<DateTime?> values) {
  DateTime? result;
  for (final value in values) {
    if (value == null) continue;
    if (result == null || value.isBefore(result)) result = value;
  }
  return result;
}

DateTime? _latest(Iterable<DateTime?> values) {
  DateTime? result;
  for (final value in values) {
    if (value == null) continue;
    if (result == null || value.isAfter(result)) result = value;
  }
  return result;
}
