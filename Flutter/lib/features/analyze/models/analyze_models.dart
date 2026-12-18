class CaptureInterfaceInfo {
  const CaptureInterfaceInfo({
    required this.id,
    required this.name,
    this.description,
    this.isUp,
    this.supportsCapture = false,
    this.ipv4Addresses = const [],
  });

  factory CaptureInterfaceInfo.fromJson(Map<String, dynamic> json) {
    final ips = json['ipv4Addresses'];
    return CaptureInterfaceInfo(
      id: json['id'] as String? ?? '',
      name: json['name'] as String? ?? 'Unknown adapter',
      description: json['description'] as String?,
      isUp: json['isUp'] as bool?,
      supportsCapture: json['supportsCapture'] as bool? ?? false,
      ipv4Addresses: ips is List
          ? ips.whereType<String>().toList(growable: false)
          : const [],
    );
  }

  final String id;
  final String name;
  final String? description;
  final bool? isUp;
  final bool supportsCapture;
  final List<String> ipv4Addresses;

  /// Live capture is offered only for an adapter the Agent reports as both
  /// administratively up and capture-capable. A missing `isUp` is not treated
  /// as an implicit "up".
  bool get canCapture => isUp == true && supportsCapture;

  String get displayName =>
      ipv4Addresses.isEmpty ? name : '$name · ${ipv4Addresses.join(', ')}';
}

class CaptureInterfaceCatalog {
  const CaptureInterfaceCatalog({
    required this.agentAvailable,
    required this.message,
    this.sensorId,
    this.sensorName,
    this.agentStatus,
    this.sensorStatus,
    this.hostName,
    this.agentVersion,
    this.engine,
    this.engineVersion,
    this.captureStatus,
    this.monitoringMode,
    this.lastError,
    this.lastErrorAt,
    this.lastHeartbeatAt,
    this.heartbeatAgeSeconds,
    this.heartbeatIsCurrent,
    this.captureCapableInterfaceCount = 0,
    this.interfaces = const [],
    this.checkedAt,
  });

  factory CaptureInterfaceCatalog.fromJson(Map<String, dynamic> json) {
    final interfaces = json['interfaces'];
    return CaptureInterfaceCatalog(
      agentAvailable: json['agentAvailable'] as bool? ?? false,
      message: json['message'] as String? ?? '',
      sensorId: json['sensorId'] as String?,
      sensorName: json['sensorName'] as String?,
      agentStatus: json['agentStatus'] as String?,
      sensorStatus: json['sensorStatus'] as String?,
      hostName: json['hostName'] as String?,
      agentVersion: json['agentVersion'] as String?,
      engine: json['engine'] as String?,
      engineVersion: json['engineVersion'] as String?,
      captureStatus: json['captureStatus'] as String?,
      monitoringMode: json['monitoringMode'] as String?,
      lastError: json['lastError'] as String?,
      lastErrorAt: _parseDate(json['lastErrorAtUtc']),
      lastHeartbeatAt: _parseDate(json['lastHeartbeatAtUtc']),
      heartbeatAgeSeconds: (json['heartbeatAgeSeconds'] as num?)?.toDouble(),
      heartbeatIsCurrent: json['heartbeatIsCurrent'] as bool?,
      captureCapableInterfaceCount:
          (json['captureCapableInterfaceCount'] as num?)?.toInt() ?? 0,
      checkedAt: _parseDate(json['checkedAtUtc']),
      interfaces: interfaces is List
          ? interfaces
                .whereType<Map<String, dynamic>>()
                .map(CaptureInterfaceInfo.fromJson)
                .toList(growable: false)
          : const [],
    );
  }

  final bool agentAvailable;
  final String message;
  final String? sensorId;
  final String? sensorName;
  final String? agentStatus;
  final String? sensorStatus;
  final String? hostName;
  final String? agentVersion;
  final String? engine;
  final String? engineVersion;
  final String? captureStatus;
  final String? monitoringMode;
  final String? lastError;
  final DateTime? lastErrorAt;
  final DateTime? lastHeartbeatAt;
  final double? heartbeatAgeSeconds;
  final bool? heartbeatIsCurrent;
  final int captureCapableInterfaceCount;
  final List<CaptureInterfaceInfo> interfaces;
  final DateTime? checkedAt;

  /// Only adapters that can actually receive live traffic may be selected.
  List<CaptureInterfaceInfo> get eligibleInterfaces =>
      interfaces.where((item) => item.canCapture).toList(growable: false);

  /// The Agent can be online while its last heartbeat is stale; in that case
  /// live capture is not offered but offline analysis history stays visible.
  bool get agentRecovering => agentAvailable && heartbeatIsCurrent != true;
}

/// Offline-analysis readiness reported separately from live capture and live
/// monitoring. The backend owns the timing rules; the UI only displays them.
class AnalysisAvailability {
  const AnalysisAvailability({
    required this.agentAvailable,
    required this.message,
    this.sensorId,
    this.sensorName,
    this.agentStatus,
    this.sensorStatus,
    this.hostName,
    this.agentVersion,
    this.lastHeartbeatAt,
    this.heartbeatAgeSeconds,
    this.heartbeatIsCurrent,
    this.engine,
    this.engineVersion,
    this.engineReady = false,
    this.engineMessage,
    this.queuedJobCount = 0,
    this.pendingJobCount = 0,
    this.processingJobCount = 0,
    this.checkedAt,
  });

  factory AnalysisAvailability.fromJson(Map<String, dynamic> json) =>
      AnalysisAvailability(
        agentAvailable: json['agentAvailable'] as bool? ?? false,
        message: json['message'] as String? ?? '',
        sensorId: json['sensorId'] as String?,
        sensorName: json['sensorName'] as String?,
        agentStatus: json['agentStatus'] as String?,
        sensorStatus: json['sensorStatus'] as String?,
        hostName: json['hostName'] as String?,
        agentVersion: json['agentVersion'] as String?,
        lastHeartbeatAt: _parseDate(json['lastHeartbeatAtUtc']),
        heartbeatAgeSeconds: (json['heartbeatAgeSeconds'] as num?)?.toDouble(),
        heartbeatIsCurrent: json['heartbeatIsCurrent'] as bool?,
        engine: json['engine'] as String?,
        engineVersion: json['engineVersion'] as String?,
        engineReady: json['engineReady'] as bool? ?? false,
        engineMessage: json['engineMessage'] as String?,
        queuedJobCount: (json['queuedJobCount'] as num?)?.toInt() ?? 0,
        pendingJobCount: (json['pendingJobCount'] as num?)?.toInt() ?? 0,
        processingJobCount: (json['processingJobCount'] as num?)?.toInt() ?? 0,
        checkedAt: _parseDate(json['checkedAtUtc']),
      );

  final bool agentAvailable;
  final String message;
  final String? sensorId;
  final String? sensorName;
  final String? agentStatus;
  final String? sensorStatus;
  final String? hostName;
  final String? agentVersion;
  final DateTime? lastHeartbeatAt;
  final double? heartbeatAgeSeconds;
  final bool? heartbeatIsCurrent;
  final String? engine;
  final String? engineVersion;
  final bool engineReady;
  final String? engineMessage;
  final int queuedJobCount;
  final int pendingJobCount;
  final int processingJobCount;
  final DateTime? checkedAt;

  int get activeJobCount =>
      queuedJobCount + pendingJobCount + processingJobCount;

  String get agentLabel {
    if (!agentAvailable) return 'Offline';
    if (heartbeatIsCurrent == false) return 'Recovering';
    return 'Online';
  }
}

/// Backward-compatible envelope for the additive paged endpoints.
class PagedResult<T> {
  const PagedResult({
    this.items = const [],
    this.page = 1,
    this.pageSize = 0,
    this.totalCount = 0,
    this.totalPages = 0,
    this.hasNextPage = false,
  });

  factory PagedResult.fromJson(
    Map<String, dynamic> json,
    T Function(Map<String, dynamic>) build,
  ) {
    final items = json['items'];
    return PagedResult<T>(
      items: items is List
          ? items
                .whereType<Map<String, dynamic>>()
                .map(build)
                .toList(growable: false)
          : const [],
      page: (json['page'] as num?)?.toInt() ?? 1,
      pageSize: (json['pageSize'] as num?)?.toInt() ?? 0,
      totalCount: (json['totalCount'] as num?)?.toInt() ?? 0,
      totalPages: (json['totalPages'] as num?)?.toInt() ?? 0,
      hasNextPage: json['hasNextPage'] as bool? ?? false,
    );
  }

  final List<T> items;
  final int page;
  final int pageSize;
  final int totalCount;
  final int totalPages;
  final bool hasNextPage;

  bool get isEmpty => items.isEmpty;
}

class CaptureJob {
  const CaptureJob({
    required this.id,
    required this.status,
    required this.interfaceId,
    required this.interfaceName,
    this.sensorId,
    this.filter,
    this.maxDurationSeconds = 0,
    this.maxBytes = 0,
    this.bytesWritten = 0,
    this.stopRequested = false,
    this.createdAt,
    this.startedAt,
    this.completedAt,
    this.lastProgressAt,
    this.error,
    this.artifactId,
  });

  factory CaptureJob.fromJson(Map<String, dynamic> json) => CaptureJob(
    id: json['id'] as String? ?? '',
    status: json['status'] as String? ?? 'Unknown',
    sensorId: json['sensorId'] as String?,
    interfaceId: json['interfaceId'] as String? ?? '',
    interfaceName: json['interfaceName'] as String? ?? 'Unknown adapter',
    filter: json['filter'] as String?,
    maxDurationSeconds: (json['maxDurationSeconds'] as num?)?.toInt() ?? 0,
    maxBytes: (json['maxBytes'] as num?)?.toInt() ?? 0,
    bytesWritten: (json['bytesWritten'] as num?)?.toInt() ?? 0,
    stopRequested: json['stopRequested'] as bool? ?? false,
    createdAt: _parseDate(json['createdAt']),
    startedAt: _parseDate(json['startedAt']),
    completedAt: _parseDate(json['completedAt']),
    lastProgressAt: _parseDate(json['lastProgressAt']),
    error: json['error'] as String?,
    artifactId: json['artifactId'] as String?,
  );

  final String id;
  final String status;
  final String? sensorId;
  final String interfaceId;
  final String interfaceName;
  final String? filter;
  final int maxDurationSeconds;
  final int maxBytes;
  final int bytesWritten;
  final bool stopRequested;
  final DateTime? createdAt;
  final DateTime? startedAt;
  final DateTime? completedAt;
  final DateTime? lastProgressAt;
  final String? error;
  final String? artifactId;

  bool get isActive => status == 'Pending' || status == 'Running';

  bool get isTerminal => !isActive;
}

class CaptureArtifact {
  const CaptureArtifact({
    required this.id,
    required this.kind,
    required this.fileName,
    required this.sizeBytes,
    required this.sha256,
    this.createdAt,
    this.sensorId,
    this.interfaceName,
    this.captureFilter,
    this.latestAnalysisJobId,
    this.analysisStatus,
    this.analysisError,
    this.alertCount,
    this.highCount,
    this.mediumCount,
    this.lowCount,
    this.analyzedAtUtc,
  });

  factory CaptureArtifact.fromJson(Map<String, dynamic> json) =>
      CaptureArtifact(
        id: json['id'] as String? ?? '',
        kind: json['kind'] as String? ?? 'Capture',
        fileName: json['fileName'] as String? ?? 'capture',
        sizeBytes: (json['sizeBytes'] as num?)?.toInt() ?? 0,
        sha256: json['sha256'] as String? ?? '',
        createdAt: _parseDate(json['createdAt']),
        sensorId: json['sensorId'] as String?,
        interfaceName: json['interfaceName'] as String?,
        captureFilter: json['captureFilter'] as String?,
        latestAnalysisJobId: json['latestAnalysisJobId'] as String?,
        analysisStatus: json['analysisStatus'] as String?,
        analysisError: json['analysisError'] as String?,
        alertCount: (json['alertCount'] as num?)?.toInt(),
        highCount: (json['highCount'] as num?)?.toInt(),
        mediumCount: (json['mediumCount'] as num?)?.toInt(),
        lowCount: (json['lowCount'] as num?)?.toInt(),
        analyzedAtUtc: _parseDate(json['analyzedAtUtc']),
      );

  final String id;
  final String kind;
  final String fileName;
  final int sizeBytes;
  final String sha256;
  final DateTime? createdAt;
  final String? sensorId;
  final String? interfaceName;
  final String? captureFilter;
  final String? latestAnalysisJobId;
  final String? analysisStatus;
  final String? analysisError;
  final int? alertCount;
  final int? highCount;
  final int? mediumCount;
  final int? lowCount;
  final DateTime? analyzedAtUtc;

  bool get hasResult => latestAnalysisJobId != null;

  bool get hasActiveAnalysis =>
      analysisStatus == 'Queued' ||
      analysisStatus == 'Pending' ||
      analysisStatus == 'Processing' ||
      analysisStatus == 'CancelRequested';

  bool get hasCompletedAnalysis => analysisStatus == 'Completed';
}

class AnalysisCapabilities {
  const AnalysisCapabilities({
    this.maxUploadBytes = 256 * 1024 * 1024,
    this.maxUserStorageBytes = 2 * 1024 * 1024 * 1024,
    this.maxTransportBytes = 320 * 1024 * 1024,
    this.retentionDays = 30,
    this.maxCaptureDurationSeconds = 600,
    this.maxCaptureBytes = 100 * 1024 * 1024,
    this.maxConcurrentCapturesPerSensor = 1,
    this.supportedFormats = const ['pcap', 'pcapng'],
  });

  factory AnalysisCapabilities.fromJson(Map<String, dynamic> json) {
    final formats = json['supportedFormats'];
    return AnalysisCapabilities(
      maxUploadBytes:
          (json['maxUploadBytes'] as num?)?.toInt() ?? 256 * 1024 * 1024,
      maxUserStorageBytes:
          (json['maxUserStorageBytes'] as num?)?.toInt() ??
          2 * 1024 * 1024 * 1024,
      maxTransportBytes:
          (json['maxTransportBytes'] as num?)?.toInt() ?? 320 * 1024 * 1024,
      retentionDays: (json['retentionDays'] as num?)?.toInt() ?? 30,
      maxCaptureDurationSeconds:
          (json['maxCaptureDurationSeconds'] as num?)?.toInt() ?? 600,
      maxCaptureBytes:
          (json['maxCaptureBytes'] as num?)?.toInt() ?? 100 * 1024 * 1024,
      maxConcurrentCapturesPerSensor:
          (json['maxConcurrentCapturesPerSensor'] as num?)?.toInt() ?? 1,
      supportedFormats: formats is List
          ? formats.whereType<String>().toList(growable: false)
          : const ['pcap', 'pcapng'],
    );
  }

  final int maxUploadBytes;
  final int maxUserStorageBytes;
  final int maxTransportBytes;
  final int retentionDays;
  final int maxCaptureDurationSeconds;
  final int maxCaptureBytes;
  final int maxConcurrentCapturesPerSensor;
  final List<String> supportedFormats;
}

class AnalysisJob {
  const AnalysisJob({
    required this.id,
    required this.artifactId,
    required this.status,
    this.fileName,
    this.fileSizeBytes,
    this.sha256,
    this.progressMessage,
    this.error,
    this.engine,
    this.engineVersion,
    this.cancelRequested = false,
    this.isActiveOverride,
    this.canCancelOverride,
    this.createdAt,
    this.startedAt,
    this.completedAt,
    this.alertCount,
    this.highCount,
    this.mediumCount,
    this.lowCount,
    this.result,
  });

  factory AnalysisJob.fromJson(Map<String, dynamic> json) {
    final result = json['result'];
    return AnalysisJob(
      id: json['id'] as String? ?? '',
      artifactId: json['artifactId'] as String? ?? '',
      status: json['status'] as String? ?? 'Unknown',
      fileName: json['fileName'] as String?,
      fileSizeBytes: (json['fileSizeBytes'] as num?)?.toInt(),
      sha256: json['sha256'] as String?,
      progressMessage: json['progressMessage'] as String?,
      error: json['error'] as String?,
      engine: json['engine'] as String?,
      engineVersion: json['engineVersion'] as String?,
      cancelRequested: json['cancelRequested'] as bool? ?? false,
      isActiveOverride: json['isActive'] as bool?,
      canCancelOverride: json['canCancel'] as bool?,
      createdAt: _parseDate(json['createdAt']),
      startedAt: _parseDate(json['startedAt']),
      completedAt: _parseDate(json['completedAt']),
      alertCount: (json['alertCount'] as num?)?.toInt(),
      highCount: (json['highCount'] as num?)?.toInt(),
      mediumCount: (json['mediumCount'] as num?)?.toInt(),
      lowCount: (json['lowCount'] as num?)?.toInt(),
      result: result is Map<String, dynamic> ? result : null,
    );
  }

  final String id;
  final String artifactId;
  final String status;
  final String? fileName;
  final int? fileSizeBytes;
  final String? sha256;
  final String? progressMessage;
  final String? error;
  final String? engine;
  final String? engineVersion;
  final bool cancelRequested;
  final bool? isActiveOverride;
  final bool? canCancelOverride;
  final DateTime? createdAt;
  final DateTime? startedAt;
  final DateTime? completedAt;
  final int? alertCount;
  final int? highCount;
  final int? mediumCount;
  final int? lowCount;
  final Map<String, dynamic>? result;

  /// Active backend states only; `CancelRequested` is shown as a separate
  /// "Cancelling" state so the UI never implies a new job can be started.
  bool get isActive =>
      isActiveOverride ??
      (status == 'Queued' || status == 'Pending' || status == 'Processing');

  bool get isCancelling => status == 'CancelRequested' || cancelRequested;

  bool get canCancel => canCancelOverride ?? (isActive && !isCancelling);

  bool get isTerminal =>
      status == 'Completed' || status == 'Failed' || status == 'Cancelled';

  bool get isCompleted => status == 'Completed';

  bool get hasResult => result != null;

  String get statusLabel => switch (status) {
    'Queued' => 'Queued',
    'Pending' => 'Waiting for Agent',
    'Processing' => 'Analyzing',
    'CancelRequested' => 'Cancelling',
    'Completed' => 'Completed',
    'Failed' => 'Failed',
    'Cancelled' => 'Cancelled',
    _ => status,
  };

  AnalysisJob copyWith({
    String? status,
    String? progressMessage,
    String? error,
    bool? cancelRequested,
    bool? isActiveOverride,
    bool? canCancelOverride,
    DateTime? startedAt,
    DateTime? completedAt,
    int? alertCount,
    int? highCount,
    int? mediumCount,
    int? lowCount,
    Map<String, dynamic>? result,
  }) => AnalysisJob(
    id: id,
    artifactId: artifactId,
    status: status ?? this.status,
    fileName: fileName,
    fileSizeBytes: fileSizeBytes,
    sha256: sha256,
    progressMessage: progressMessage ?? this.progressMessage,
    error: error ?? this.error,
    engine: engine,
    engineVersion: engineVersion,
    cancelRequested: cancelRequested ?? this.cancelRequested,
    isActiveOverride: isActiveOverride ?? this.isActiveOverride,
    canCancelOverride: canCancelOverride ?? this.canCancelOverride,
    createdAt: createdAt,
    startedAt: startedAt ?? this.startedAt,
    completedAt: completedAt ?? this.completedAt,
    alertCount: alertCount ?? this.alertCount,
    highCount: highCount ?? this.highCount,
    mediumCount: mediumCount ?? this.mediumCount,
    lowCount: lowCount ?? this.lowCount,
    result: result ?? this.result,
  );
}

DateTime? _parseDate(Object? value) {
  if (value is! String || value.isEmpty) return null;
  return DateTime.tryParse(value)?.toLocal();
}
