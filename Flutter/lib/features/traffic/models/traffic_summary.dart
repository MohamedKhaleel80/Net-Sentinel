import '../utils/format.dart';

class TrafficSummary {
  final int? interfaceId;
  final String? interfaceName;
  final String? status;
  final double? incomingBitsPerSecond;
  final double? outgoingBitsPerSecond;
  final int? receivedBytes;
  final int? transmittedBytes;
  final int? totalBytes;
  final int? activeHosts;
  final int? activeFlows;
  final DateTime? measuredAtUtc;

  const TrafficSummary({
    this.interfaceId,
    this.interfaceName,
    this.status,
    this.incomingBitsPerSecond,
    this.outgoingBitsPerSecond,
    this.receivedBytes,
    this.transmittedBytes,
    this.totalBytes,
    this.activeHosts,
    this.activeFlows,
    this.measuredAtUtc,
  });

  factory TrafficSummary.fromJson(Map<String, dynamic> j) => TrafficSummary(
    interfaceId: asInt(j['interfaceId']),
    interfaceName: asString(j['interfaceName']),
    status: asString(j['status']),
    incomingBitsPerSecond: asDouble(j['incomingBitsPerSecond']),
    outgoingBitsPerSecond: asDouble(j['outgoingBitsPerSecond']),
    receivedBytes: asInt(j['receivedBytes']),
    transmittedBytes: asInt(j['transmittedBytes']),
    totalBytes: asInt(j['totalBytes']),
    activeHosts: asInt(j['activeHosts']),
    activeFlows: asInt(j['activeFlows']),
    measuredAtUtc: parseTime(j['measuredAtUtc']),
  );
}
