import '../utils/format.dart';

class TrafficFlow {
  final String? flowKeyRaw;
  final String? sourceIp;
  final String? sourceName;
  final String? destinationIp;
  final String? destinationName;
  final int? sourcePort;
  final int? destinationPort;
  final String? transportProtocol;
  final String? applicationProtocol;
  final String? status;
  final int? receivedBytes;
  final int? transmittedBytes;
  final int? totalBytes;
  final double? throughputBitsPerSecond;
  final double? throughputPacketsPerSecond;
  final int? durationSeconds;
  final DateTime? startTimeUtc;
  final DateTime? lastSeenUtc;

  const TrafficFlow({
    this.flowKeyRaw,
    this.sourceIp,
    this.sourceName,
    this.destinationIp,
    this.destinationName,
    this.sourcePort,
    this.destinationPort,
    this.transportProtocol,
    this.applicationProtocol,
    this.status,
    this.receivedBytes,
    this.transmittedBytes,
    this.totalBytes,
    this.throughputBitsPerSecond,
    this.throughputPacketsPerSecond,
    this.durationSeconds,
    this.startTimeUtc,
    this.lastSeenUtc,
  });

  factory TrafficFlow.fromJson(Map<String, dynamic> j) => TrafficFlow(
    flowKeyRaw: asString(j['flowKey']),
    sourceIp: asString(j['sourceIp']),
    sourceName: asString(j['sourceName']),
    destinationIp: asString(j['destinationIp']),
    destinationName: asString(j['destinationName']),
    sourcePort: asInt(j['sourcePort']),
    destinationPort: asInt(j['destinationPort']),
    transportProtocol: asString(j['transportProtocol']),
    applicationProtocol: asString(j['applicationProtocol']),
    status: asString(j['status']),
    receivedBytes: asInt(j['receivedBytes']),
    transmittedBytes: asInt(j['transmittedBytes']),
    totalBytes: asInt(j['totalBytes']),
    throughputBitsPerSecond: asDouble(j['throughputBitsPerSecond']),
    throughputPacketsPerSecond: asDouble(j['throughputPacketsPerSecond']),
    durationSeconds: asInt(j['durationSeconds']),
    startTimeUtc: parseTime(j['startTimeUtc']),
    lastSeenUtc: parseTime(j['lastSeenUtc']),
  );

  /// Total bytes reported by ntopng, or the sum of its receive/transmit
  /// split when only those counters were supplied. Never synthesized.
  int? get effectiveTotalBytes =>
      totalBytes ??
      switch ((receivedBytes, transmittedBytes)) {
        (final int received, final int transmitted) => received + transmitted,
        (final int received, null) => received,
        (null, final int transmitted) => transmitted,
        _ => null,
      };
}
