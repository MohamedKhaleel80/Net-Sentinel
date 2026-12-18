import '../utils/format.dart';

class NetworkHost {
  final String? ipAddress;
  final String? macAddress;
  final String? hostname;
  final int? receivedBytes;
  final int? transmittedBytes;
  final int? totalBytes;
  final double? throughputBitsPerSecond;
  final double? throughputPacketsPerSecond;
  final int? activeFlowCount;
  final DateTime? lastSeenUtc;

  const NetworkHost({
    this.ipAddress,
    this.macAddress,
    this.hostname,
    this.receivedBytes,
    this.transmittedBytes,
    this.totalBytes,
    this.throughputBitsPerSecond,
    this.throughputPacketsPerSecond,
    this.activeFlowCount,
    this.lastSeenUtc,
  });

  factory NetworkHost.fromJson(Map<String, dynamic> j) => NetworkHost(
    ipAddress: asString(j['ipAddress']),
    macAddress: asString(j['macAddress']),
    hostname: asString(j['hostname']),
    receivedBytes: asInt(j['receivedBytes']),
    transmittedBytes: asInt(j['transmittedBytes']),
    totalBytes: asInt(j['totalBytes']),
    throughputBitsPerSecond: asDouble(j['throughputBitsPerSecond']),
    throughputPacketsPerSecond: asDouble(j['throughputPacketsPerSecond']),
    activeFlowCount: asInt(j['activeFlowCount']),
    lastSeenUtc: parseTime(j['lastSeenUtc']),
  );
}
