import 'dart:async';

import 'package:flutter/material.dart';

import '../../../core/network/api_client.dart';
import '../../../core/status/source_status.dart';
import '../../../core/theme/app_theme.dart';
import '../../shared/presentation/api_resource_screen.dart';
import '../models/ids_status.dart';
import '../models/snort_health.dart';

/// Snort & Alerts combines the canonical alert stream with the only Snort
/// health the backend can actually verify: its log watcher and ingestion
/// counters. The Snort engine process itself is not claimed to be running.
class SnortAlertsPage extends StatefulWidget {
  const SnortAlertsPage({
    super.key,
    required this.api,
    required this.alerts,
    required this.canManage,
    this.showDiagnostics = false,
    this.healthInterval = const Duration(seconds: 20),
  });

  final ApiClient api;
  final Stream<Map<String, dynamic>> alerts;
  final bool canManage;

  /// When false (User Mode), the page renders only the alert stream and never
  /// requests Snort ingestion health or IDS sensor status.
  final bool showDiagnostics;
  final Duration healthInterval;

  @override
  State<SnortAlertsPage> createState() => _SnortAlertsPageState();
}

class _SnortAlertsPageState extends State<SnortAlertsPage>
    with WidgetsBindingObserver {
  SnortHealth? _health;
  String? _error;
  bool _loading = true;
  bool _refreshing = false;
  bool _stale = false;
  bool _pageVisible = true;
  bool _appActive = true;
  bool _disposed = false;
  int _consecutiveFailures = 0;
  DateTime? _lastAttempt;
  DateTime? _lastSuccess;
  IdsStatus? _idsStatus;
  String? _idsError;
  bool _idsStale = false;
  bool _idsRefreshing = false;
  DateTime? _idsLastSuccess;
  Timer? _timer;
  Timer? _alertDebounce;
  StreamSubscription<Map<String, dynamic>>? _alertSubscription;

  bool get _canPoll => _pageVisible && _appActive && !_disposed;

  @override
  void initState() {
    super.initState();
    if (!widget.showDiagnostics) return;
    WidgetsBinding.instance.addObserver(this);
    unawaited(_loadHealth());
    _alertSubscription = widget.alerts.listen((_) {
      if (!_canPoll) return;
      _alertDebounce?.cancel();
      _alertDebounce = Timer(
        const Duration(milliseconds: 600),
        () => unawaited(_loadHealth(silent: true)),
      );
    });
  }

  @override
  void didChangeDependencies() {
    super.didChangeDependencies();
    if (!widget.showDiagnostics) return;
    final visible = TickerMode.valuesOf(context).enabled;
    if (visible == _pageVisible) return;
    _pageVisible = visible;
    if (!visible) {
      _timer?.cancel();
      _timer = null;
    } else {
      _resumePolling();
    }
  }

  @override
  void didChangeAppLifecycleState(AppLifecycleState state) {
    if (!widget.showDiagnostics) return;
    _appActive = state == AppLifecycleState.resumed;
    if (_appActive) {
      _resumePolling();
    } else {
      _timer?.cancel();
      _timer = null;
    }
  }

  @override
  void dispose() {
    _disposed = true;
    if (widget.showDiagnostics) {
      WidgetsBinding.instance.removeObserver(this);
    }
    _timer?.cancel();
    _alertDebounce?.cancel();
    _alertSubscription?.cancel();
    super.dispose();
  }

  void _resumePolling() {
    if (!widget.showDiagnostics || !_canPoll) return;
    final last = _lastSuccess;
    if (last == null ||
        DateTime.now().difference(last) >
            Duration(milliseconds: widget.healthInterval.inMilliseconds * 3)) {
      unawaited(_loadHealth(silent: true));
    } else {
      _scheduleNext();
    }
  }

  void _scheduleNext() {
    _timer?.cancel();
    _timer = null;
    if (!widget.showDiagnostics || !_canPoll || _refreshing) return;
    final exponent = _consecutiveFailures.clamp(0, 4);
    var delay = Duration(
      milliseconds: widget.healthInterval.inMilliseconds * (1 << exponent),
    );
    const maximum = Duration(minutes: 5);
    if (delay > maximum) delay = maximum;
    _timer = Timer(delay, () {
      _timer = null;
      unawaited(_loadHealth(silent: true));
    });
  }

  Future<void> _loadHealth({bool silent = false}) async {
    if (!widget.showDiagnostics || _refreshing || _disposed) return;
    _refreshing = true;
    _timer?.cancel();
    _timer = null;
    _lastAttempt = DateTime.now();
    unawaited(_loadIdsStatus());

    if (!silent && mounted) {
      setState(() {
        _loading = _health == null;
        _error = null;
      });
    }

    try {
      final result = await widget.api.get('/api/v1/snort/health');
      if (result is! Map<String, dynamic>) {
        throw const ApiException(
          'The Snort health response did not match the API contract.',
        );
      }
      if (!mounted || _disposed) return;
      setState(() {
        _health = SnortHealth.fromJson(result);
        _error = null;
        _stale = false;
        _loading = false;
        _lastSuccess = DateTime.now();
        _consecutiveFailures = 0;
      });
    } on Exception catch (error) {
      if (!mounted || _disposed) return;
      setState(() {
        _error = error is ApiException
            ? error.message
            : 'The Snort ingestion health could not be loaded.';
        _loading = false;
        _stale = _health != null;
        _consecutiveFailures++;
      });
    } finally {
      _refreshing = false;
      if (mounted && !_disposed) _scheduleNext();
    }
  }

  Future<void> _loadIdsStatus() async {
    if (!widget.showDiagnostics || _idsRefreshing || _disposed) return;
    _idsRefreshing = true;
    try {
      final result = await widget.api.getIdsStatus();
      if (!mounted || _disposed) return;
      setState(() {
        _idsStatus = IdsStatus.fromJson(result);
        _idsError = null;
        _idsStale = false;
        _idsLastSuccess = DateTime.now();
      });
    } on Exception catch (error) {
      if (!mounted || _disposed) return;
      setState(() {
        _idsError = error is ApiException
            ? error.message
            : 'The IDS sensor status could not be loaded.';
        _idsStale = _idsStatus != null;
      });
    } finally {
      _idsRefreshing = false;
    }
  }

  Future<void> _selectInterface(
    IdsSensor sensor,
    IdsInterface interface,
  ) async {
    try {
      await widget.api.selectIdsSensorInterface(
        sensorId: sensor.sensorId,
        interfaceId: interface.id,
      );
      if (!mounted || _disposed) return;
      ScaffoldMessenger.of(context).showSnackBar(
        SnackBar(
          content: Text(
            'Interface change requested for ${sensor.displayName}. '
            'The Agent validates it on a later heartbeat.',
          ),
        ),
      );
      await _loadIdsStatus();
    } on Exception catch (error) {
      if (!mounted || _disposed) return;
      ScaffoldMessenger.of(context).showSnackBar(
        SnackBar(
          content: Text(
            error is ApiException
                ? error.message
                : 'The interface change request failed.',
          ),
        ),
      );
    }
  }

  void _showIdsDetails(IdsSensor sensor) {
    showModalBottomSheet<void>(
      context: context,
      isScrollControlled: true,
      showDragHandle: true,
      builder: (sheetContext) => FractionallySizedBox(
        heightFactor: 0.86,
        child: SafeArea(
          top: false,
          child: ListView(
            padding: const EdgeInsets.fromLTRB(20, 0, 20, 24),
            children: [
              Text(
                'Suricata sensor: ${sensor.displayName}',
                style: const TextStyle(
                  fontSize: 16,
                  fontWeight: FontWeight.w800,
                ),
              ),
              const SizedBox(height: 3),
              Text(
                sensor.hostName == null
                    ? sensor.sensorId
                    : '${sensor.sensorId} · ${sensor.hostName}',
                style: TextStyle(color: AppTheme.muted, fontSize: 10.5),
              ),
              const SizedBox(height: 12),
              Wrap(
                spacing: 6,
                runSpacing: 6,
                children: [
                  StatusPill(
                    status: sensor.isOnline
                        ? SourceStatus.healthy
                        : SourceStatus.unavailable,
                    overrideLabel: sensor.isOnline
                        ? 'Heartbeat current'
                        : 'Heartbeat stale',
                  ),
                  StatusPill(
                    status: sensor.isRunning
                        ? SourceStatus.healthy
                        : SourceStatus.degraded,
                    overrideLabel: sensor.isRunning
                        ? 'Engine running'
                        : 'Engine ${sensor.status}',
                  ),
                  StatusPill(
                    status: sensor.isCapturing
                        ? SourceStatus.healthy
                        : SourceStatus.noData,
                    overrideLabel: sensor.isCapturing
                        ? 'Capturing'
                        : 'Capture ${sensor.captureStatus ?? 'unknown'}',
                  ),
                ],
              ),
              const SizedBox(height: 10),
              _DetailRow(
                label: 'Engine',
                value: '${sensor.engine} ${sensor.engineVersion ?? ''}'.trim(),
              ),
              _DetailRow(
                label: 'Agent version',
                value: sensor.agentVersion ?? 'Not reported',
              ),
              _DetailRow(
                label: 'Monitoring mode',
                value: sensor.monitoringMode,
              ),
              _DetailRow(
                label: 'Heartbeat',
                value: formatStatusTimestamp(sensor.lastHeartbeatAtUtc),
              ),
              _DetailRow(
                label: 'Status reason',
                value: sensor.statusReason.isEmpty
                    ? 'No reason was reported.'
                    : sensor.statusReason,
              ),
              _DetailRow(
                label: 'Selected interface',
                value:
                    sensor.selectedInterfaceName ??
                    sensor.captureInterface ??
                    'None',
              ),
              _DetailRow(
                label: 'Capture interface',
                value: sensor.captureInterface ?? 'None',
              ),
              _DetailRow(
                label: 'Packets captured',
                value: sensor.packetsCaptured?.toString() ?? 'Not reported',
              ),
              _DetailRow(
                label: 'Capture drops',
                value: sensor.captureDrops?.toString() ?? 'Not reported',
              ),
              _DetailRow(
                label: 'Events per minute',
                value: sensor.eventsPerMinute?.toString() ?? 'Not reported',
              ),
              _DetailRow(
                label: 'Alerts received',
                value: sensor.alertsReceivedCount.toString(),
              ),
              _DetailRow(
                label: 'Events received',
                value: sensor.eventsReceivedCount.toString(),
              ),
              _DetailRow(
                label: 'Delivered events',
                value: sensor.deliveredEventCount.toString(),
              ),
              _DetailRow(
                label: 'Pending queue',
                value: '${sensor.pendingQueueCount} / ${sensor.queueCapacity}',
              ),
              _DetailRow(
                label: 'Ruleset',
                value: sensor.rulesetVersion ?? 'Not reported',
              ),
              _DetailRow(
                label: 'Last capture evidence',
                value: formatStatusTimestamp(sensor.lastCaptureEvidenceAtUtc),
              ),
              _DetailRow(
                label: 'Last alert event',
                value: formatStatusTimestamp(sensor.lastEventAtUtc),
              ),
              if (sensor.lastError != null)
                _DetailRow(label: 'Last error', value: sensor.lastError!),
              if (sensor.desiredInterfaceId != null &&
                  sensor.desiredInterfaceId != sensor.selectedInterfaceId) ...[
                const SizedBox(height: 8),
                Text(
                  'An interface change is pending. The Agent applies it only '
                  'after validating the identifier against its own list.',
                  style: TextStyle(
                    color: AppTheme.warning,
                    fontSize: 10,
                    height: 1.4,
                  ),
                ),
              ],
              Divider(height: 26, color: AppTheme.border),
              const Text(
                'Capture interfaces reported by the Agent',
                style: TextStyle(fontSize: 12.5, fontWeight: FontWeight.w700),
              ),
              const SizedBox(height: 3),
              Text(
                'Selection is a request. The backend stores the desired identifier; '
                'the Agent applies it on a later heartbeat and reports the result. '
                'Only interfaces currently up with capture support are selectable.',
                style: TextStyle(
                  color: AppTheme.muted,
                  fontSize: 9.5,
                  height: 1.45,
                ),
              ),
              const SizedBox(height: 6),
              if (sensor.interfaces.isEmpty)
                Text(
                  'No capture interfaces have been reported yet.',
                  style: TextStyle(color: AppTheme.muted, fontSize: 10.5),
                )
              else
                for (final interface in sensor.interfaces)
                  ListTile(
                    dense: true,
                    contentPadding: EdgeInsets.zero,
                    enabled: interface.selectable,
                    leading: Icon(
                      interface.id == sensor.selectedInterfaceId
                          ? Icons.check_circle_outline
                          : interface.selectable
                          ? Icons.lan_outlined
                          : Icons.link_off,
                      color: interface.id == sensor.selectedInterfaceId
                          ? AppTheme.success
                          : interface.selectable
                          ? AppTheme.primary
                          : AppTheme.muted,
                    ),
                    title: Text(
                      interface.name,
                      style: const TextStyle(
                        fontSize: 12,
                        fontWeight: FontWeight.w600,
                      ),
                    ),
                    subtitle: Text(
                      [
                        interface.id,
                        if (interface.interfaceType != null)
                          interface.interfaceType!,
                        if (interface.ipv4Addresses.isNotEmpty)
                          interface.ipv4Addresses.join(', '),
                        if (!interface.isUp) 'down',
                        if (!interface.supportsCapture) 'no capture support',
                      ].join(' · '),
                      style: const TextStyle(fontSize: 9.5),
                    ),
                    trailing: interface.id == sensor.selectedInterfaceId
                        ? const StatusPill(
                            status: SourceStatus.healthy,
                            overrideLabel: 'Current',
                            compact: true,
                          )
                        : interface.selectable
                        ? TextButton(
                            onPressed: widget.canManage
                                ? () {
                                    Navigator.of(sheetContext).pop();
                                    unawaited(
                                      _selectInterface(sensor, interface),
                                    );
                                  }
                                : null,
                            child: Text(
                              widget.canManage ? 'Select' : 'Admin only',
                              style: const TextStyle(fontSize: 10),
                            ),
                          )
                        : Text(
                            'Unavailable',
                            style: TextStyle(
                              color: AppTheme.muted,
                              fontSize: 9.5,
                            ),
                          ),
                  ),
              const SizedBox(height: 10),
              Text(
                'IDS is detection-only. Selecting an interface does not enable '
                'blocking, firewall rules, or inline prevention.',
                style: TextStyle(
                  color: AppTheme.subtle,
                  fontSize: 9,
                  height: 1.45,
                ),
              ),
            ],
          ),
        ),
      ),
    );
  }

  List<StatusCheck> get _checks {
    final health = _health;
    final apiStatus = _lastSuccess == null
        ? _lastAttempt == null || _loading
              ? SourceStatus.unknown
              : SourceStatus.unavailable
        : _stale
        ? SourceStatus.stale
        : SourceStatus.healthy;
    final watcherStatus = health == null
        ? SourceStatus.unknown
        : !health.enabled
        ? SourceStatus.unavailable
        : !health.watcherActive || health.ingestionState == 'Error'
        ? SourceStatus.degraded
        : SourceStatus.healthy;
    final logStatus = health == null
        ? SourceStatus.unknown
        : !health.logFileConfigured
        ? SourceStatus.noData
        : health.logFileExists
        ? SourceStatus.healthy
        : SourceStatus.noData;
    final ingestionStatus = health == null
        ? SourceStatus.unknown
        : health.ingestionState == 'WatchingLogFile'
        ? SourceStatus.healthy
        : health.ingestionState == 'WaitingForLogFile'
        ? SourceStatus.noData
        : health.ingestionState == 'Error'
        ? SourceStatus.degraded
        : health.ingestionState == 'Disabled'
        ? SourceStatus.unavailable
        : SourceStatus.unknown;
    final engineStatus = health == null
        ? SourceStatus.unknown
        : !health.engineStateVerified
        ? SourceStatus.unknown
        : health.engineState.toLowerCase().contains('running')
        ? SourceStatus.healthy
        : SourceStatus.unavailable;
    final freshness = dataFreshnessStatus(
      lastSuccess: _lastSuccess,
      threshold: Duration(
        milliseconds: widget.healthInterval.inMilliseconds * 3,
      ),
      latestRequestFailed: _stale,
    );

    return [
      StatusCheck(
        label: 'Backend health API',
        status: apiStatus,
        detail: _error ?? 'Authenticated request to /api/v1/snort/health. This only describes the backend response.',
        timestamp: _lastSuccess,
      ),
      StatusCheck(
        label: 'Log watcher',
        status: watcherStatus,
        detail: health == null
            ? 'Watcher state is not available.'
            : !health.enabled
            ? 'The configured watcher is disabled.'
            : health.watcherActive
            ? 'Watcher active · ${health.stateLabel}.'
            : 'Watcher is not active · ${health.stateLabel}.',
      ),
      StatusCheck(
        label: 'Log file access',
        status: logStatus,
        detail: health == null
            ? 'Log file access is not available.'
            : !health.logFileConfigured
            ? 'No alert log file is configured.'
            : health.logFileExists
            ? '${health.logFileName ?? 'Configured log file'} is present.'
            : '${health.logFileName ?? 'Configured log file'} was not found by the backend.',
      ),
      StatusCheck(
        label: 'Ingestion state',
        status: ingestionStatus,
        detail: health == null
            ? 'Ingestion state is not available.'
            : '${health.stateLabel} · ${health.processedAlertsThisRun} alert(s) ingested this run.',
        timestamp: health?.lastPollAtUtc,
      ),
      StatusCheck(
        label: 'Snort engine process',
        status: engineStatus,
        detail: health == null
            ? 'Engine state is not available.'
            : health.engineStateVerified
            ? 'Independently reported state: ${health.engineState}.'
            : 'Not monitored. The backend observes a file watcher, not the Snort process. No engine health is claimed.',
      ),
      StatusCheck(
        label: 'Last accepted alert event',
        status: health?.lastAlertAtUtc == null
            ? SourceStatus.noData
            : SourceStatus.connected,
        detail: health?.lastAlertAtUtc == null
            ? 'No alert event has been accepted since the watcher started. This is not proof that the engine is down.'
            : 'Event evidence only. A past alert does not prove current engine or link health.',
        timestamp: health?.lastAlertAtUtc,
      ),
      StatusCheck(
        label: 'Health-check freshness',
        status: freshness,
        detail: _lastSuccess == null
            ? 'No successful health retrieval is recorded.'
            : 'Measured from the last successful backend health request.',
        timestamp: _lastSuccess,
      ),
    ];
  }

  SourceStatus get _overallStatus {
    if (_loading && _health == null) return SourceStatus.unknown;
    if (_stale) return SourceStatus.stale;
    if (_health == null) {
      return _error == null ? SourceStatus.unknown : SourceStatus.unavailable;
    }
    if (!_health!.enabled) return SourceStatus.noData;
    if (_health!.ingestionState == 'Error' ||
        (!_health!.watcherActive && _health!.logFileConfigured)) {
      return SourceStatus.degraded;
    }
    if (_health!.watcherActive) return SourceStatus.connected;
    return SourceStatus.unknown;
  }

  String get _overallLabel => switch (_overallStatus) {
    SourceStatus.stale => 'Health stale',
    SourceStatus.unavailable => 'Backend unavailable',
    SourceStatus.noData => 'Ingestion disabled',
    SourceStatus.degraded => 'Ingestion degraded',
    SourceStatus.connected => 'Watcher active',
    SourceStatus.unknown => 'Watcher unknown',
    _ => 'Watcher active',
  };

  @override
  Widget build(BuildContext context) {
    if (!widget.showDiagnostics) {
      return ApiResourceScreen(
        api: widget.api,
        title: 'Alerts',
        endpoint: '/api/v1/alerts',
        category: ResourceCategory.alerts,
        canManage: widget.canManage,
        refreshStream: widget.alerts,
      );
    }

    return LayoutBuilder(
      builder: (context, constraints) {
        // Diagnostics can grow with every sensor or interface. Keep the
        // alert list usable by bounding and scrolling this header area.
        final diagnosticsMaxHeight = constraints.maxHeight * 0.55;
        return Column(
          children: [
            ConstrainedBox(
              constraints: BoxConstraints(maxHeight: diagnosticsMaxHeight),
              child: SingleChildScrollView(
                child: Column(
                  children: [
                    _SnortStatusCard(
                      health: _health,
                      checks: _checks,
                      error: _error,
                      loading: _loading,
                      overallStatus: _overallStatus,
                      overallLabel: _overallLabel,
                      lastSuccess: _lastSuccess,
                      onRefresh: _refreshing ? null : () => _loadHealth(),
                    ),
                    _IdsStatusCard(
                      status: _idsStatus,
                      error: _idsError,
                      stale: _idsStale,
                      lastSuccess: _idsLastSuccess,
                      onRefresh: _idsRefreshing ? null : () => _loadIdsStatus(),
                      onOpenDetails: _showIdsDetails,
                    ),
                  ],
                ),
              ),
            ),
            Expanded(
              child: ApiResourceScreen(
                api: widget.api,
                title: 'Alerts',
                endpoint: '/api/v1/alerts',
                category: ResourceCategory.alerts,
                canManage: widget.canManage,
                refreshStream: widget.alerts,
                showTechnicalDetails: true,
              ),
            ),
          ],
        );
      },
    );
  }
}

class _SnortStatusCard extends StatelessWidget {
  const _SnortStatusCard({
    required this.health,
    required this.checks,
    required this.error,
    required this.loading,
    required this.overallStatus,
    required this.overallLabel,
    required this.lastSuccess,
    required this.onRefresh,
  });

  final SnortHealth? health;
  final List<StatusCheck> checks;
  final String? error;
  final bool loading;
  final SourceStatus overallStatus;
  final String overallLabel;
  final DateTime? lastSuccess;
  final VoidCallback? onRefresh;

  @override
  Widget build(BuildContext context) {
    final color = overallStatus.color;
    return Padding(
      padding: const EdgeInsets.fromLTRB(20, 14, 20, 8),
      child: Container(
        width: double.infinity,
        padding: const EdgeInsets.all(15),
        decoration: BoxDecoration(
          color: color.withValues(alpha: 0.07),
          borderRadius: BorderRadius.circular(14),
          border: Border.all(color: color.withValues(alpha: 0.35)),
        ),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Row(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Icon(overallStatus.icon, color: color, size: 23),
                const SizedBox(width: 10),
                Expanded(
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      Row(
                        children: [
                          const Expanded(
                            child: Text(
                              'Snort ingestion diagnostics',
                              style: TextStyle(
                                fontWeight: FontWeight.w800,
                                fontSize: 15,
                              ),
                            ),
                          ),
                          StatusPill(
                            status: overallStatus,
                            overrideLabel: overallLabel,
                          ),
                          IconButton(
                            tooltip: 'Refresh Snort ingestion diagnostics',
                            visualDensity: VisualDensity.compact,
                            onPressed: onRefresh,
                            icon: onRefresh == null
                                ? const SizedBox.square(
                                    dimension: 16,
                                    child: CircularProgressIndicator(
                                      strokeWidth: 2,
                                    ),
                                  )
                                : const Icon(Icons.refresh, size: 19),
                          ),
                        ],
                      ),
                      const SizedBox(height: 3),
                      Text(
                        loading && health == null
                            ? 'Loading the backend\'s Snort ingestion health...'
                            : health?.message ??
                                  error ??
                                  'Snort ingestion health is unavailable.',
                        style: TextStyle(
                          color: AppTheme.muted,
                          fontSize: 10.5,
                          height: 1.4,
                        ),
                      ),
                    ],
                  ),
                ),
              ],
            ),
            const SizedBox(height: 7),
            Wrap(
              spacing: 5,
              runSpacing: 5,
              children: [
                for (final check in checks)
                  _MiniCheck(label: check.label, status: check.status),
              ],
            ),
            Align(
              alignment: AlignmentDirectional.centerStart,
              child: TextButton.icon(
                onPressed: () => _showChecks(context),
                icon: const Icon(Icons.fact_check_outlined, size: 15),
                label: const Text('View checks'),
                style: TextButton.styleFrom(
                  visualDensity: VisualDensity.compact,
                  textStyle: const TextStyle(fontSize: 10),
                ),
              ),
            ),
            if (error != null && health != null) ...[
              const SizedBox(height: 7),
              Text(
                'Latest health refresh failed: $error',
                style: TextStyle(
                  color: AppTheme.danger,
                  fontSize: 10,
                  height: 1.4,
                ),
              ),
            ],
            if (health?.lastError != null) ...[
              const SizedBox(height: 5),
              Text(
                'Last watcher error: ${health!.lastError}',
                style: TextStyle(
                  color: AppTheme.warning,
                  fontSize: 9.5,
                  height: 1.4,
                ),
              ),
            ],
            const SizedBox(height: 8),
            Text(
              'Snort engine state is not verified unless the backend explicitly reports '
              'an independently observed engine state. Watcher activity, a log file, and '
              'ingestion counters are shown separately and never imply sensor health.'
              '${lastSuccess == null ? '' : ' Health fetched ${formatStatusTimestamp(lastSuccess)}.'}',
              style: TextStyle(
                color: AppTheme.subtle,
                fontSize: 9,
                height: 1.45,
              ),
            ),
          ],
        ),
      ),
    );
  }

  void _showChecks(BuildContext context) {
    showModalBottomSheet<void>(
      context: context,
      isScrollControlled: true,
      showDragHandle: true,
      builder: (sheetContext) => FractionallySizedBox(
        heightFactor: 0.72,
        child: SafeArea(
          top: false,
          child: ListView(
            padding: const EdgeInsets.fromLTRB(20, 0, 20, 24),
            children: [
              const Text(
                'Snort ingestion diagnostics',
                style: TextStyle(fontSize: 16, fontWeight: FontWeight.w800),
              ),
              const SizedBox(height: 3),
              Text(
                'Each dependency is reported independently. Watcher activity, log-file access, '
                'and event counters are not evidence that the Snort engine is running.',
                style: TextStyle(
                  color: AppTheme.muted,
                  fontSize: 10,
                  height: 1.4,
                ),
              ),
              const SizedBox(height: 12),
              for (var index = 0; index < checks.length; index++) ...[
                _CheckLine(check: checks[index]),
                if (index < checks.length - 1)
                  Divider(height: 17, color: AppTheme.border),
              ],
              const SizedBox(height: 12),
              Text(
                'Health fetched ${formatStatusTimestamp(lastSuccess)}. '
                'The backend health API, ntopng reachability, and Snort engine process are separate; '
                'this sheet does not upgrade watcher activity to engine health.',
                style: TextStyle(
                  color: AppTheme.subtle,
                  fontSize: 9,
                  height: 1.45,
                ),
              ),
            ],
          ),
        ),
      ),
    );
  }
}

class _IdsStatusCard extends StatelessWidget {
  const _IdsStatusCard({
    required this.status,
    required this.error,
    required this.stale,
    required this.lastSuccess,
    required this.onRefresh,
    required this.onOpenDetails,
  });

  final IdsStatus? status;
  final String? error;
  final bool stale;
  final DateTime? lastSuccess;
  final VoidCallback? onRefresh;
  final void Function(IdsSensor sensor) onOpenDetails;

  (SourceStatus, String) get _overall {
    final current = status;
    if (current == null) {
      return error == null
          ? (SourceStatus.unknown, 'Loading IDS')
          : (SourceStatus.unavailable, 'IDS unavailable');
    }
    if (stale) return (SourceStatus.stale, 'IDS status stale');
    if (!current.ingestionConfigured) {
      return (SourceStatus.noData, 'IDS not configured');
    }
    return switch (current.overallStatus.toLowerCase()) {
      'running' => (SourceStatus.healthy, 'Sensor running'),
      'degraded' => (SourceStatus.degraded, 'Sensor degraded'),
      'offline' => (SourceStatus.unavailable, 'Sensor offline'),
      _ => (SourceStatus.unknown, 'Sensor status unknown'),
    };
  }

  @override
  Widget build(BuildContext context) {
    final overall = _overall;
    final color = overall.$1.color;
    return Padding(
      padding: const EdgeInsets.fromLTRB(20, 0, 20, 8),
      child: Container(
        width: double.infinity,
        padding: const EdgeInsets.fromLTRB(15, 12, 15, 12),
        decoration: BoxDecoration(
          color: color.withValues(alpha: 0.06),
          borderRadius: BorderRadius.circular(14),
          border: Border.all(color: color.withValues(alpha: 0.3)),
        ),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Row(
              children: [
                Icon(overall.$1.icon, color: color, size: 21),
                const SizedBox(width: 9),
                const Expanded(
                  child: Text(
                    'Suricata IDS sensors',
                    style: TextStyle(fontWeight: FontWeight.w800, fontSize: 14),
                  ),
                ),
                StatusPill(
                  status: overall.$1,
                  overrideLabel: overall.$2,
                  compact: true,
                ),
                IconButton(
                  tooltip: 'Refresh IDS sensor status',
                  visualDensity: VisualDensity.compact,
                  onPressed: onRefresh,
                  icon: onRefresh == null
                      ? const SizedBox.square(
                          dimension: 15,
                          child: CircularProgressIndicator(strokeWidth: 2),
                        )
                      : const Icon(Icons.refresh, size: 19),
                ),
              ],
            ),
            const SizedBox(height: 2),
            Text(
              status?.message ??
                  error ??
                  'Loading sensor heartbeat status from the backend...',
              maxLines: 2,
              overflow: TextOverflow.ellipsis,
              style: TextStyle(
                color: AppTheme.muted,
                fontSize: 10,
                height: 1.4,
              ),
            ),
            if (error != null && status != null) ...[
              const SizedBox(height: 4),
              Text(
                'Latest IDS status refresh failed: $error',
                style: TextStyle(
                  color: AppTheme.danger,
                  fontSize: 9.5,
                  height: 1.4,
                ),
              ),
            ],
            if (status != null && status!.sensors.isNotEmpty) ...[
              const SizedBox(height: 8),
              for (var index = 0; index < status!.sensors.length; index++) ...[
                _sensorSummary(status!.sensors[index]),
                if (index < status!.sensors.length - 1)
                  Divider(height: 16, color: AppTheme.border),
              ],
            ] else if (status != null) ...[
              const SizedBox(height: 6),
              Text(
                'No IDS sensor is registered. Start NetSentinel.WindowsAgent and '
                'verify its backend URL and API key.',
                style: TextStyle(
                  color: AppTheme.muted,
                  fontSize: 10,
                  height: 1.4,
                ),
              ),
            ],
            const SizedBox(height: 6),
            Text(
              'Detection-only: engine and capture values are Agent-reported; '
              'the backend verifies heartbeat freshness and stores alerts. '
              'No traffic is blocked.'
              '${lastSuccess == null ? '' : ' Status fetched ${formatStatusTimestamp(lastSuccess)}.'}',
              style: TextStyle(
                color: AppTheme.subtle,
                fontSize: 9,
                height: 1.45,
              ),
            ),
          ],
        ),
      ),
    );
  }

  Widget _sensorSummary(IdsSensor sensor) {
    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        Row(
          children: [
            Icon(
              sensor.isOnline ? Icons.sensors : Icons.sensors_off,
              size: 15,
              color: sensor.isOnline ? AppTheme.success : AppTheme.muted,
            ),
            const SizedBox(width: 6),
            Expanded(
              child: Text(
                sensor.displayName,
                overflow: TextOverflow.ellipsis,
                style: const TextStyle(
                  fontSize: 11.5,
                  fontWeight: FontWeight.w700,
                ),
              ),
            ),
            TextButton.icon(
              onPressed: () => onOpenDetails(sensor),
              icon: const Icon(Icons.open_in_new, size: 13),
              label: const Text('Sensor details'),
              style: TextButton.styleFrom(
                visualDensity: VisualDensity.compact,
                textStyle: const TextStyle(fontSize: 10),
              ),
            ),
          ],
        ),
        Text(
          '${sensor.engine} ${sensor.engineVersion ?? ''} · '
          '${sensor.captureStatus ?? 'Capture not reported'} · '
          '${sensor.selectedInterfaceName ?? sensor.captureInterface ?? 'No interface selected'}',
          maxLines: 1,
          overflow: TextOverflow.ellipsis,
          style: TextStyle(
            color: AppTheme.muted,
            fontSize: 9.5,
            height: 1.35,
          ),
        ),
        const SizedBox(height: 5),
        Wrap(
          spacing: 5,
          runSpacing: 5,
          children: [
            _MiniCheck(
              label: 'Heartbeat',
              status: sensor.isOnline
                  ? SourceStatus.healthy
                  : SourceStatus.unavailable,
              value: sensor.isOnline ? 'current' : 'stale',
            ),
            _MiniCheck(
              label: 'Engine',
              status: sensor.isRunning
                  ? SourceStatus.healthy
                  : sensor.isOnline
                  ? SourceStatus.degraded
                  : SourceStatus.stale,
              value: sensor.status,
            ),
            _MiniCheck(
              label: 'Capture',
              status: sensor.isCapturing
                  ? SourceStatus.healthy
                  : SourceStatus.noData,
              value: sensor.captureStatus ?? 'not reported',
            ),
            _MiniCheck(
              label: 'Queue',
              status: sensor.pendingQueueCount == 0
                  ? SourceStatus.healthy
                  : SourceStatus.degraded,
              value: '${sensor.pendingQueueCount} pending',
            ),
            _MiniCheck(
              label: 'Ruleset',
              status: sensor.rulesetVersion == null
                  ? SourceStatus.noData
                  : SourceStatus.healthy,
              value: sensor.rulesetVersion ?? 'not reported',
            ),
          ],
        ),
      ],
    );
  }
}

class _DetailRow extends StatelessWidget {
  const _DetailRow({required this.label, required this.value});

  final String label;
  final String value;

  @override
  Widget build(BuildContext context) {
    return Padding(
      padding: const EdgeInsets.symmetric(vertical: 3),
      child: Row(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          SizedBox(
            width: 132,
            child: Text(
              label,
              style: TextStyle(color: AppTheme.muted, fontSize: 10),
            ),
          ),
          Expanded(
            child: Text(
              value,
              style: const TextStyle(fontSize: 10.5, height: 1.35),
            ),
          ),
        ],
      ),
    );
  }
}

class _MiniCheck extends StatelessWidget {
  const _MiniCheck({required this.label, required this.status, this.value});

  final String label;
  final SourceStatus status;
  final String? value;

  @override
  Widget build(BuildContext context) => Container(
    padding: const EdgeInsets.symmetric(horizontal: 7, vertical: 4),
    decoration: BoxDecoration(
      color: AppTheme.backgroundRaised,
      borderRadius: BorderRadius.circular(7),
      border: Border.all(color: AppTheme.border),
    ),
    child: Row(
      mainAxisSize: MainAxisSize.min,
      children: [
        Icon(status.icon, size: 11, color: status.color),
        const SizedBox(width: 4),
        Text(
          label,
          style: TextStyle(color: AppTheme.muted, fontSize: 8.5),
        ),
        const SizedBox(width: 4),
        Text(
          value ?? status.label,
          style: TextStyle(
            color: status.color,
            fontSize: 8.5,
            fontWeight: FontWeight.w700,
          ),
        ),
      ],
    ),
  );
}

class _CheckLine extends StatelessWidget {
  const _CheckLine({required this.check});

  final StatusCheck check;

  @override
  Widget build(BuildContext context) {
    return Row(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        Icon(check.status.icon, size: 14, color: check.status.color),
        const SizedBox(width: 6),
        SizedBox(
          width: 116,
          child: Text(
            check.label,
            style: const TextStyle(fontSize: 10, fontWeight: FontWeight.w600),
          ),
        ),
        StatusPill(status: check.status, compact: true),
        const SizedBox(width: 8),
        Expanded(
          child: Text(
            check.timestamp == null
                ? check.detail
                : '${check.detail} · ${formatStatusTimestamp(check.timestamp)}',
            maxLines: 2,
            overflow: TextOverflow.ellipsis,
            style: TextStyle(
              color: AppTheme.muted,
              fontSize: 9,
              height: 1.35,
            ),
          ),
        ),
      ],
    );
  }
}
