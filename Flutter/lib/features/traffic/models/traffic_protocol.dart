import '../utils/format.dart';

class TrafficProtocol {
  final String name;
  final double? volume;

  /// "count" (flows) or "bytes"; tells the UI how to label [volume].
  final String? metric;
  final int? packets;
  final double? percentage;

  const TrafficProtocol({
    required this.name,
    this.volume,
    this.metric,
    this.packets,
    this.percentage,
  });

  factory TrafficProtocol.fromJson(Map<String, dynamic> j) => TrafficProtocol(
    name: asString(j['name']) ?? 'Unknown',
    volume: asDouble(j['volume']),
    metric: asString(j['metric']),
    packets: asInt(j['packets']),
    percentage: asDouble(j['percentage']),
  );
}
