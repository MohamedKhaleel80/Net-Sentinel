import '../../traffic/utils/format.dart';

class SnortHealth {
  final bool enabled;
  final bool watcherActive;
  final String ingestionState;
  final bool logFileConfigured;
  final String? logFileName;
  final bool logFileExists;
  final DateTime? startedAtUtc;
  final DateTime? lastPollAtUtc;
  final DateTime? lastAlertAtUtc;
  final int? lastProcessedAlertId;
  final int processedAlertsThisRun;
  final String? lastError;
  final DateTime? lastErrorAtUtc;
  final String engineState;
  final bool engineStateVerified;
  final bool healthy;
  final String message;
  final DateTime? checkedAtUtc;

  const SnortHealth({
    required this.enabled,
    required this.watcherActive,
    required this.ingestionState,
    required this.logFileConfigured,
    this.logFileName,
    required this.logFileExists,
    this.startedAtUtc,
    this.lastPollAtUtc,
    this.lastAlertAtUtc,
    this.lastProcessedAlertId,
    required this.processedAlertsThisRun,
    this.lastError,
    this.lastErrorAtUtc,
    required this.engineState,
    required this.engineStateVerified,
    required this.healthy,
    required this.message,
    this.checkedAtUtc,
  });

  factory SnortHealth.fromJson(Map<String, dynamic> json) => SnortHealth(
    enabled: json['enabled'] == true,
    watcherActive: json['watcherActive'] == true,
    ingestionState: asString(json['ingestionState']) ?? 'Unknown',
    logFileConfigured: json['logFileConfigured'] == true,
    logFileName: asString(json['logFileName']),
    logFileExists: json['logFileExists'] == true,
    startedAtUtc: parseTime(json['startedAtUtc']),
    lastPollAtUtc: parseTime(json['lastPollAtUtc']),
    lastAlertAtUtc: parseTime(json['lastAlertAtUtc']),
    lastProcessedAlertId: asInt(json['lastProcessedAlertId']),
    processedAlertsThisRun: asInt(json['processedAlertsThisRun']) ?? 0,
    lastError: asString(json['lastError']),
    lastErrorAtUtc: parseTime(json['lastErrorAtUtc']),
    engineState: asString(json['engineState']) ?? 'NotMonitored',
    engineStateVerified: json['engineStateVerified'] == true,
    healthy: json['healthy'] == true,
    message: asString(json['message']) ?? 'No health message was returned.',
    checkedAtUtc: parseTime(json['checkedAtUtc']),
  );

  String get stateLabel => switch (ingestionState) {
    'Disabled' => 'Disabled',
    'Starting' => 'Starting',
    'WatchingLogFile' => 'Watching log file',
    'WaitingForLogFile' => 'Waiting for log file',
    'Error' => 'Ingestion error',
    'Stopped' => 'Stopped',
    _ => 'Unknown',
  };
}
