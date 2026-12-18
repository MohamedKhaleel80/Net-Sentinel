import '../../traffic/utils/format.dart';

/// A capture interface reported by the Windows Agent in its heartbeat.
///
/// Only identifiers reported here may be selected through the API. The
/// backend rejects arbitrary identifiers, and the Agent re-validates the
/// selection before applying it.
class IdsInterface {
  const IdsInterface({
    required this.id,
    required this.name,
    this.description,
    this.macAddress,
    this.interfaceType,
    this.status,
    this.speedBitsPerSecond,
    required this.ipv4Addresses,
    required this.ipv6Addresses,
    required this.isUp,
    required this.supportsCapture,
  });

  final String id;
  final String name;
  final String? description;
  final String? macAddress;
  final String? interfaceType;
  final String? status;
  final int? speedBitsPerSecond;
  final List<String> ipv4Addresses;
  final List<String> ipv6Addresses;
  final bool isUp;
  final bool supportsCapture;

  bool get selectable => isUp && supportsCapture;

  factory IdsInterface.fromJson(Map<String, dynamic> json) => IdsInterface(
    id: asString(json['id']) ?? '',
    name: asString(json['name']) ?? 'Unnamed interface',
    description: asString(json['description']),
    macAddress: asString(json['macAddress']),
    interfaceType: asString(json['interfaceType']),
    status: asString(json['status']),
    speedBitsPerSecond: asInt(json['speedBitsPerSecond']),
    ipv4Addresses: _stringList(json['ipv4Addresses']),
    ipv6Addresses: _stringList(json['ipv6Addresses']),
    isUp: json['isUp'] == true,
    supportsCapture: json['supportsCapture'] == true,
  );

  static List<String> _stringList(dynamic value) => value is List
      ? value.whereType<String>().toList(growable: false)
      : const [];
}

/// Agent-reported sensor state enriched with backend heartbeat freshness.
///
/// Every status on this model is a report, not a guarantee. Engine and
/// capture values are what the Agent last observed; [isOnline] only says the
/// heartbeat is recent.
class IdsSensor {
  const IdsSensor({
    required this.sensorId,
    required this.name,
    this.hostName,
    required this.engine,
    this.engineVersion,
    this.agentVersion,
    required this.monitoringMode,
    required this.status,
    this.agentStatus,
    this.captureStatus,
    required this.isOnline,
    required this.statusReason,
    this.selectedInterfaceId,
    this.selectedInterfaceName,
    this.selectedInterfaceDescription,
    this.captureInterface,
    this.desiredInterfaceId,
    this.lastError,
    this.lastErrorAtUtc,
    this.lastHeartbeatAtUtc,
    this.lastEventAtUtc,
    this.lastCaptureEvidenceAtUtc,
    this.captureStartedAtUtc,
    required this.pendingQueueCount,
    required this.queueCapacity,
    required this.deliveredEventCount,
    required this.alertsReceivedCount,
    required this.eventsReceivedCount,
    this.packetsCaptured,
    this.captureDrops,
    this.eventsPerMinute,
    this.rulesetVersion,
    required this.interfaces,
  });

  final String sensorId;
  final String name;
  final String? hostName;
  final String engine;
  final String? engineVersion;
  final String? agentVersion;
  final String monitoringMode;
  final String status;
  final String? agentStatus;
  final String? captureStatus;
  final bool isOnline;
  final String statusReason;
  final String? selectedInterfaceId;
  final String? selectedInterfaceName;
  final String? selectedInterfaceDescription;
  final String? captureInterface;
  final String? desiredInterfaceId;
  final String? lastError;
  final DateTime? lastErrorAtUtc;
  final DateTime? lastHeartbeatAtUtc;
  final DateTime? lastEventAtUtc;
  final DateTime? lastCaptureEvidenceAtUtc;
  final DateTime? captureStartedAtUtc;
  final int pendingQueueCount;
  final int queueCapacity;
  final int deliveredEventCount;
  final int alertsReceivedCount;
  final int eventsReceivedCount;
  final int? packetsCaptured;
  final int? captureDrops;
  final int? eventsPerMinute;
  final String? rulesetVersion;
  final List<IdsInterface> interfaces;

  String get displayName => name.isNotEmpty ? name : sensorId;

  bool get isRunning => isOnline && status.toLowerCase() == 'running';

  bool get isCapturing =>
      isOnline && captureStatus?.toLowerCase() == 'capturing';

  IdsInterface? get selectedInterface {
    for (final interface in interfaces) {
      if (interface.id == selectedInterfaceId) return interface;
    }
    return null;
  }

  factory IdsSensor.fromJson(Map<String, dynamic> json) => IdsSensor(
    sensorId: asString(json['sensorId']) ?? 'unknown',
    name: asString(json['name']) ?? '',
    hostName: asString(json['hostName']),
    engine: asString(json['engine']) ?? 'unknown',
    engineVersion: asString(json['engineVersion']),
    agentVersion: asString(json['agentVersion']),
    monitoringMode: asString(json['monitoringMode']) ?? 'Unknown',
    status: asString(json['status']) ?? 'Unknown',
    agentStatus: asString(json['agentStatus']),
    captureStatus: asString(json['captureStatus']),
    isOnline: json['isOnline'] == true,
    statusReason: asString(json['statusReason']) ?? '',
    selectedInterfaceId: asString(json['selectedInterfaceId']),
    selectedInterfaceName: asString(json['selectedInterfaceName']),
    selectedInterfaceDescription: asString(
      json['selectedInterfaceDescription'],
    ),
    captureInterface: asString(json['captureInterface']),
    desiredInterfaceId: asString(json['desiredInterfaceId']),
    lastError: asString(json['lastError']),
    lastErrorAtUtc: parseTime(json['lastErrorAtUtc']),
    lastHeartbeatAtUtc: parseTime(json['lastHeartbeatAtUtc']),
    lastEventAtUtc: parseTime(json['lastEventAtUtc']),
    lastCaptureEvidenceAtUtc: parseTime(json['lastCaptureEvidenceAtUtc']),
    captureStartedAtUtc: parseTime(json['captureStartedAtUtc']),
    pendingQueueCount: asInt(json['pendingQueueCount']) ?? 0,
    queueCapacity: asInt(json['queueCapacity']) ?? 0,
    deliveredEventCount: asInt(json['deliveredEventCount']) ?? 0,
    alertsReceivedCount: asInt(json['alertsReceivedCount']) ?? 0,
    eventsReceivedCount: asInt(json['eventsReceivedCount']) ?? 0,
    packetsCaptured: asInt(json['packetsCaptured']),
    captureDrops: asInt(json['captureDrops']),
    eventsPerMinute: asInt(json['eventsPerMinute']),
    rulesetVersion: asString(json['rulesetVersion']),
    interfaces: (json['interfaces'] as List? ?? const [])
        .whereType<Map<String, dynamic>>()
        .map(IdsInterface.fromJson)
        .toList(growable: false),
  );
}

/// Response of GET /api/ids/status.
class IdsStatus {
  const IdsStatus({
    required this.ingestionConfigured,
    required this.anySensorOnline,
    required this.overallStatus,
    required this.monitoringMode,
    this.activeSensorId,
    this.lastEventAtUtc,
    required this.alertsLast24Hours,
    required this.sensorCount,
    required this.onlineSensorCount,
    required this.sensors,
    required this.message,
    this.checkedAtUtc,
  });

  final bool ingestionConfigured;
  final bool anySensorOnline;
  final String overallStatus;
  final String monitoringMode;
  final String? activeSensorId;
  final DateTime? lastEventAtUtc;
  final int alertsLast24Hours;
  final int sensorCount;
  final int onlineSensorCount;
  final List<IdsSensor> sensors;
  final String message;
  final DateTime? checkedAtUtc;

  factory IdsStatus.fromJson(Map<String, dynamic> json) => IdsStatus(
    ingestionConfigured: json['ingestionConfigured'] == true,
    anySensorOnline: json['anySensorOnline'] == true,
    overallStatus: asString(json['overallStatus']) ?? 'Unknown',
    monitoringMode: asString(json['monitoringMode']) ?? 'None',
    activeSensorId: asString(json['activeSensorId']),
    lastEventAtUtc: parseTime(json['lastEventAtUtc']),
    alertsLast24Hours: asInt(json['alertsLast24Hours']) ?? 0,
    sensorCount: asInt(json['sensorCount']) ?? 0,
    onlineSensorCount: asInt(json['onlineSensorCount']) ?? 0,
    sensors: (json['sensors'] as List? ?? const [])
        .whereType<Map<String, dynamic>>()
        .map(IdsSensor.fromJson)
        .toList(growable: false),
    message: asString(json['message']) ?? 'IDS status is unavailable.',
    checkedAtUtc: parseTime(json['checkedAtUtc']),
  );
}
