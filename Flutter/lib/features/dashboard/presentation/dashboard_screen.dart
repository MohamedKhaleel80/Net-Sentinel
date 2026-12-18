import 'dart:async';
import 'dart:ui' show PathMetric;

import 'package:flutter/material.dart';

import '../../../core/network/api_client.dart';
import '../../../core/status/source_status.dart';
import '../../../core/theme/app_theme.dart';
import '../../../core/widgets/watt_components.dart';
import '../../traffic/models/network_host.dart';
import '../../traffic/models/ntopng_health.dart';
import '../../traffic/models/paged_result.dart';
import '../../traffic/models/traffic_flow.dart';
import '../../traffic/models/traffic_protocol.dart';
import '../../traffic/models/traffic_summary.dart';
import '../../traffic/services/traffic_api_service.dart';
import '../../traffic/utils/format.dart';
import '../../traffic/widgets/protocol_distribution_chart.dart';
import '../../traffic/widgets/traffic_rate_chart.dart';
import '../models/topology_graph.dart';
import '../services/topology_evidence_service.dart';
import 'topology_inspector.dart';

DateTime _systemNow() => DateTime.now();

/// The live Home screen. Every value is derived from the authenticated
/// backend's ntopng endpoints; the app never talks to ntopng directly and
/// never invents hosts, flows, rates, or health.
class DashboardScreen extends StatefulWidget {
  const DashboardScreen({
    super.key,
    required this.trafficApi,
    required this.onOpenHosts,
    required this.onOpenFlows,
    this.api,
    this.canManage = false,
    this.showDiagnostics = false,
    this.onOpenHost,
    this.onOpenFlow,
    this.pollInterval = const Duration(seconds: 5),
    this.freshnessThreshold = const Duration(seconds: 20),
    this.now = _systemNow,
  });

  final TrafficApiService trafficApi;
  final VoidCallback onOpenHosts;
  final VoidCallback onOpenFlows;
  final ApiClient? api;
  final bool canManage;

  /// Technical source-health, freshness, and polling details are rendered only
  /// for the Developer role. User Mode keeps the live metrics and topology.
  final bool showDiagnostics;
  final ValueChanged<String>? onOpenHost;
  final ValueChanged<TrafficFlow>? onOpenFlow;
  final Duration pollInterval;
  final Duration freshnessThreshold;

  /// Injectable clock for deterministic freshness tests. Production uses the
  /// system clock; no data timestamp is synthesized from it.
  final DateTime Function() now;

  @override
  State<DashboardScreen> createState() => _DashboardScreenState();
}

class _DashboardScreenState extends State<DashboardScreen>
    with SingleTickerProviderStateMixin, WidgetsBindingObserver {
  TrafficSummary? _summary;
  NtopngHealth? _health;
  List<NetworkHost> _hosts = const [];
  List<TrafficFlow> _flows = const [];
  List<TrafficProtocol> _protocols = const [];
  final List<RateSample> _samples = [];

  String? _error;
  String? _partialError;
  DateTime? _lastSuccess;
  DateTime? _lastAttempt;
  DateTime? _hostsSuccessAt;
  DateTime? _flowsSuccessAt;
  bool _loading = true;
  bool _refreshing = false;
  bool _stale = false;
  bool _hostsStale = false;
  bool _flowsStale = false;
  bool _live = true;
  bool _reducedMotion = false;
  bool _pageVisible = true;
  bool _appActive = true;
  bool _disposed = false;
  int _refreshCount = 0;
  int _consecutiveFailures = 0;

  bool _summarySucceeded = false;
  bool _hostsSucceeded = false;
  bool _flowsSucceeded = false;
  final Map<String, String> _queryFailures = {};

  NetworkHost? _selectedHost;
  TrafficFlow? _selectedFlow;

  Timer? _timer;
  late final AnimationController _animation;
  late final TopologyEvidenceService? _evidence;

  bool get _hasData =>
      _summary != null || _hosts.isNotEmpty || _flows.isNotEmpty;

  bool get _hasDataRecords => _hosts.isNotEmpty || _flows.isNotEmpty;

  bool get _allDataQueriesSucceeded =>
      _summarySucceeded && _hostsSucceeded && _flowsSucceeded;

  bool get _anyDataQuerySucceeded =>
      _summarySucceeded || _hostsSucceeded || _flowsSucceeded;

  bool get _canPoll => _live && _pageVisible && _appActive && !_disposed;

  Duration get _effectiveFreshnessThreshold {
    final scaled = Duration(
      milliseconds: widget.pollInterval.inMilliseconds * 3,
    );
    return scaled > widget.freshnessThreshold
        ? scaled
        : widget.freshnessThreshold;
  }

  bool get _dataIsOlderThanThreshold {
    final last = _lastSuccess;
    if (last == null) return true;
    return widget.now().difference(last) > _effectiveFreshnessThreshold;
  }

  bool get _animationAllowed =>
      !_reducedMotion &&
      _live &&
      _pageVisible &&
      _appActive &&
      !_flowsStale &&
      _hasFreshFlow;

  /// True only when at least one flow still carries a last-seen timestamp
  /// inside the freshness window. Animation follows real observations.
  bool get _hasFreshFlow {
    final now = widget.now();
    for (final flow in _flows) {
      final lastSeen = flow.lastSeenUtc;
      if (lastSeen == null) continue;
      if (now.difference(lastSeen).abs() <= _effectiveFreshnessThreshold) {
        return true;
      }
    }
    return false;
  }

  @override
  void initState() {
    super.initState();
    WidgetsBinding.instance.addObserver(this);
    _evidence = widget.api == null
        ? null
        : TopologyEvidenceService(widget.api!);

    _animation = AnimationController(
      vsync: this,
      duration: const Duration(seconds: 18),
    );

    _reducedMotion = WidgetsBinding
        .instance
        .platformDispatcher
        .accessibilityFeatures
        .disableAnimations;
    _syncAnimation();

    unawaited(_refresh());
  }

  @override
  void didChangeDependencies() {
    super.didChangeDependencies();
    final disabled =
        MediaQuery.maybeOf(context)?.disableAnimations ?? _reducedMotion;
    final visible = TickerMode.valuesOf(context).enabled;

    var changed = false;
    if (disabled != _reducedMotion) {
      _reducedMotion = disabled;
      changed = true;
    }
    if (visible != _pageVisible) {
      _pageVisible = visible;
      changed = true;
    }

    if (!changed) return;
    if (!_pageVisible) {
      _timer?.cancel();
      _timer = null;
    }
    _syncAnimation();
    if (_pageVisible) _resumePolling();
  }

  @override
  void didChangeAppLifecycleState(AppLifecycleState state) {
    _appActive = state == AppLifecycleState.resumed;
    if (_appActive) {
      _resumePolling();
    } else {
      _timer?.cancel();
      _timer = null;
      _syncAnimation();
    }
  }

  @override
  void dispose() {
    _disposed = true;
    WidgetsBinding.instance.removeObserver(this);
    _timer?.cancel();
    _timer = null;
    _animation.dispose();
    super.dispose();
  }

  void _syncAnimation() {
    if (_animationAllowed) {
      if (!_animation.isAnimating) _animation.repeat();
    } else {
      _animation.stop();
    }
  }

  void _scheduleNext() {
    _timer?.cancel();
    _timer = null;
    if (!_canPoll || _refreshing) return;

    final exponent = _consecutiveFailures.clamp(0, 4);
    final factor = 1 << exponent;
    var delay = Duration(
      milliseconds: widget.pollInterval.inMilliseconds * factor,
    );
    const maximum = Duration(seconds: 60);
    if (delay > maximum) delay = maximum;

    _timer = Timer(delay, () {
      _timer = null;
      if (_refreshing) {
        _scheduleNext();
      } else {
        unawaited(_refresh(silent: true));
      }
    });
  }

  void _resumePolling() {
    if (!_canPoll) return;
    _syncAnimation();
    if (_dataIsOlderThanThreshold) {
      unawaited(_refresh(silent: true));
    } else {
      _scheduleNext();
    }
  }

  void _toggleLive() {
    setState(() {
      _live = !_live;
      if (!_live) {
        _timer?.cancel();
        _timer = null;
      }
    });

    _syncAnimation();
    if (_live) {
      unawaited(_refresh(silent: true));
    }
  }

  Future<_QueryOutcome<T>> _capture<T>(Future<T> Function() operation) async {
    try {
      return _QueryOutcome<T>(value: await operation());
    } on Exception catch (error) {
      return _QueryOutcome<T>(error: _messageFor(error));
    }
  }

  Future<void> _refresh({bool silent = false}) async {
    if (_refreshing || _disposed) return;

    _refreshing = true;
    _lastAttempt = widget.now();
    _timer?.cancel();
    _timer = null;

    if (!silent && mounted) {
      setState(() {
        _loading = !_hasData;
        _error = null;
      });
    }

    final loadProtocols = _protocols.isEmpty || _refreshCount % 3 == 0;
    _refreshCount++;

    try {
      final futures = <Future<Object?>>[
        _capture(widget.trafficApi.getSummary),
        _capture(() => widget.trafficApi.getHosts(pageSize: 20)),
        _capture(() => widget.trafficApi.getFlows(pageSize: 16)),
        _capture(widget.trafficApi.getHealth),
        if (loadProtocols) _capture(widget.trafficApi.getProtocols),
      ];

      final results = await Future.wait<Object?>(futures);
      if (!mounted || _disposed) return;

      final summaryOutcome = results[0] as _QueryOutcome<TrafficSummary>;
      final hostsOutcome =
          results[1] as _QueryOutcome<PagedResult<NetworkHost>>;
      final flowsOutcome =
          results[2] as _QueryOutcome<PagedResult<TrafficFlow>>;
      final healthOutcome = results[3] as _QueryOutcome<NtopngHealth>;
      final protocolsOutcome = loadProtocols
          ? results[4] as _QueryOutcome<List<TrafficProtocol>>
          : null;

      final failures = <String, String>{};
      if (summaryOutcome.error != null) {
        failures['Summary query'] = summaryOutcome.error!;
      }
      if (hostsOutcome.error != null) {
        failures['Hosts query'] = hostsOutcome.error!;
      }
      if (flowsOutcome.error != null) {
        failures['Flows query'] = flowsOutcome.error!;
      }
      if (healthOutcome.error != null) {
        failures['ntopng health query'] = healthOutcome.error!;
      }
      if (protocolsOutcome?.error != null) {
        failures['Protocol query'] = protocolsOutcome!.error!;
      }

      final hadDataBefore = _hasData;
      final hadHosts = _hosts.isNotEmpty;
      final hadFlows = _flows.isNotEmpty;
      final now = widget.now();

      setState(() {
        _loading = false;
        _summarySucceeded = summaryOutcome.value != null;
        _hostsSucceeded = hostsOutcome.value != null;
        _flowsSucceeded = flowsOutcome.value != null;
        _hostsStale = hostsOutcome.value == null && hadHosts;
        _flowsStale = flowsOutcome.value == null && hadFlows;

        if (summaryOutcome.value case final summary?) {
          _summary = summary;
          if (summary.incomingBitsPerSecond != null ||
              summary.outgoingBitsPerSecond != null) {
            _samples.add(
              RateSample(
                now,
                summary.incomingBitsPerSecond,
                summary.outgoingBitsPerSecond,
              ),
            );
            if (_samples.length > 24) _samples.removeAt(0);
          }
        }
        if (hostsOutcome.value case final hosts?) {
          _hosts = hosts.items;
          _hostsSuccessAt = now;
        }
        if (flowsOutcome.value case final flows?) {
          _flows = flows.items;
          _flowsSuccessAt = now;
        }
        if (healthOutcome.value case final health?) {
          _health = health;
        }
        if (protocolsOutcome?.value case final protocols?) {
          _protocols = protocols;
        }

        _queryFailures
          ..clear()
          ..addAll(failures);

        final dataSucceeded = _anyDataQuerySucceeded;
        if (dataSucceeded) {
          _lastSuccess = now;
          _stale = false;
          _error = null;
        } else if (hadDataBefore) {
          _stale = true;
          _error = null;
        } else {
          _error = failures.values.isNotEmpty
              ? failures.values.first
              : 'Traffic data is unavailable.';
        }

        _partialError = failures.isEmpty
            ? null
            : failures.entries
                  .map((entry) => '${entry.key}: ${entry.value}')
                  .join(' ');

        _consecutiveFailures = failures.isEmpty ? 0 : _consecutiveFailures + 1;

        _syncSelectionAfterRefresh();
      });
      _syncAnimation();

      final unauthorized = failures.values.any(_isUnauthorizedFailure);
      if (unauthorized) {
        _live = false;
        _timer?.cancel();
        _timer = null;
        _syncAnimation();
        if (mounted) setState(() {});
      }
    } finally {
      _refreshing = false;
      if (mounted && !_disposed) {
        if (_loading) setState(() => _loading = false);
        _scheduleNext();
      }
    }
  }

  void _syncSelectionAfterRefresh() {
    final host = _selectedHost;
    if (host != null) {
      final latest = _firstWhereOrNull(
        _hosts,
        (candidate) => candidate.ipAddress == host.ipAddress,
      );
      if (latest != null) _selectedHost = latest;
    }

    final flow = _selectedFlow;
    if (flow != null) {
      final latest = _firstWhereOrNull(
        _flows,
        (candidate) => flowKey(candidate) == flowKey(flow),
      );
      if (latest != null) _selectedFlow = latest;
    }
  }

  String _messageFor(Object error) {
    if (error is TrafficApiException) return error.message;
    if (error is ApiException) return error.message;
    return 'Traffic data could not be loaded from the backend.';
  }

  bool _isUnauthorizedFailure(String message) =>
      message.toLowerCase().contains('sign in') ||
      message.toLowerCase().contains('session expired');

  SourceStatus get _apiStatus {
    if (_lastAttempt == null) return SourceStatus.unknown;
    if (_queryFailures.isEmpty) {
      return _summarySucceeded || _hostsSucceeded || _flowsSucceeded
          ? SourceStatus.healthy
          : SourceStatus.unknown;
    }
    return _anyDataQuerySucceeded
        ? SourceStatus.degraded
        : SourceStatus.unavailable;
  }

  SourceStatus get _trafficDataStatus {
    if (_lastAttempt == null) return SourceStatus.unknown;
    if (_allDataQueriesSucceeded) {
      return _hasDataRecords ? SourceStatus.healthy : SourceStatus.noData;
    }
    if (_hostsStale || _flowsStale) return SourceStatus.stale;
    if (_anyDataQuerySucceeded) return SourceStatus.degraded;
    return _hasData ? SourceStatus.stale : SourceStatus.unavailable;
  }

  List<StatusCheck> get _statusChecks {
    final successfulDataQueries = [
      if (_summarySucceeded) 'summary',
      if (_hostsSucceeded) 'hosts',
      if (_flowsSucceeded) 'flows',
    ];
    final ntopngStatus = _health == null
        ? SourceStatus.unknown
        : _health!.reachable
        ? SourceStatus.connected
        : SourceStatus.unavailable;
    final authenticationStatus = _health == null
        ? SourceStatus.unknown
        : !_health!.reachable
        ? SourceStatus.unknown
        : _health!.authenticated
        ? SourceStatus.healthy
        : SourceStatus.unavailable;
    final freshness = dataFreshnessStatus(
      lastSuccess: _lastSuccess,
      threshold: _effectiveFreshnessThreshold,
      latestRequestFailed: _stale,
    );

    return [
      StatusCheck(
        label: 'Backend traffic API',
        status: _apiStatus,
        detail: _lastAttempt == null
            ? 'No authenticated traffic request has completed.'
            : successfulDataQueries.isEmpty
            ? (_partialError ?? 'No data query succeeded.')
            : '${successfulDataQueries.length}/3 data queries succeeded'
                  '${_queryFailures.isEmpty ? '' : '; latest refresh was partial'}',
        timestamp: _lastAttempt,
      ),
      StatusCheck(
        label: 'ntopng reachability',
        status: ntopngStatus,
        detail: _health == null
            ? 'The health check has not returned diagnostic data.'
            : _health!.message ??
                  (_health!.reachable
                      ? 'The backend reached ntopng.'
                      : 'The backend could not reach ntopng.'),
        timestamp: _health?.checkedAtUtc,
      ),
      StatusCheck(
        label: 'ntopng authentication',
        status: authenticationStatus,
        detail: _health == null
            ? 'Not determined by the current health check.'
            : !_health!.reachable
            ? 'Unknown until ntopng is reachable.'
            : _health!.authenticated
            ? 'The backend authenticated successfully.'
            : 'ntopng rejected the configured backend credentials.',
      ),
      StatusCheck(
        label: 'Hosts and flows data',
        status: _trafficDataStatus,
        detail: _allDataQueriesSucceeded
            ? _hasDataRecords
                  ? 'Latest successful queries returned ${_hosts.length} host(s) and ${_flows.length} flow(s) in the loaded pages.'
                  : 'Requests succeeded but returned no active hosts or flows.'
            : _anyDataQuerySucceeded
            ? 'Some endpoint queries failed; available records are shown without filling gaps.'
            : _stale
            ? 'Latest queries failed. Retained records are marked stale.'
            : (_partialError ?? 'No traffic records are available.'),
        timestamp: _lastSuccess,
      ),
      StatusCheck(
        label: 'Data freshness',
        status: freshness,
        detail: _lastSuccess == null
            ? 'No successful data retrieval is recorded.'
            : 'Age is measured from the last successful query, not from the last security event. Threshold ${_effectiveFreshnessThreshold.inSeconds}s.',
        timestamp: _lastSuccess,
      ),
    ];
  }

  /// The only live-connection label shown in the dashboard. It is null while
  /// data is healthy, so no permanent "Connected" indicator is rendered.
  String? get _liveStripLabel {
    if (_loading && !_hasData) return 'Connecting Live Traffic…';
    if (_stale) return 'Reconnecting…';
    if (_partialError != null && _live) return 'Reconnecting…';
    return null;
  }

  String get _lastUpdatedText {
    if (_lastSuccess == null) return 'No successful refresh yet';
    final seconds = widget.now().difference(_lastSuccess!).inSeconds;
    if (seconds < 5) return 'Updated just now';
    if (seconds < 60) return 'Updated ${seconds}s ago';
    return 'Updated ${formatTime(_lastSuccess)}';
  }

  void _selectHost(NetworkHost host) {
    setState(() {
      _selectedHost = host;
      _selectedFlow = null;
    });
  }

  void _selectFlow(TrafficFlow flow) {
    setState(() {
      _selectedFlow = flow;
      _selectedHost = null;
    });
  }

  void _closeInspector() {
    setState(() {
      _selectedHost = null;
      _selectedFlow = null;
    });
  }

  TopologyHostContext? get _hostContext {
    final host = _selectedHost;
    if (host == null) return null;
    final ip = host.ipAddress;
    final observedFlows = ip == null
        ? const <TrafficFlow>[]
        : _flows
              .where((flow) => flow.sourceIp == ip || flow.destinationIp == ip)
              .take(8)
              .toList(growable: false);
    final present =
        ip != null &&
        (_hosts.any((candidate) => candidate.ipAddress == ip) ||
            _flows.any(
              (flow) => flow.sourceIp == ip || flow.destinationIp == ip,
            ));
    final snapshot = _latestSnapshotAt();
    return TopologyHostContext(
      ip: ip ?? 'Unknown',
      host: host,
      presentInLatestSnapshot: present,
      observedFlows: observedFlows,
      snapshotAt: snapshot,
    );
  }

  TopologyFlowContext? _flowContextFor(TopologyGraph graph) {
    final flow = _selectedFlow;
    if (flow == null) return null;
    final key = flowKey(flow);
    final present = _flows.any((candidate) => flowKey(candidate) == key);
    TopologyEdge? aggregate;
    for (final edge in graph.edges) {
      if (edge.flows.any((candidate) => flowKey(candidate) == key)) {
        aggregate = edge;
        break;
      }
    }
    return TopologyFlowContext(
      flow: flow,
      presentInLatestSnapshot: present,
      snapshotAt: _latestSnapshotAt(),
      aggregate: aggregate,
    );
  }

  DateTime? _latestSnapshotAt() {
    final hosts = _hostsSuccessAt;
    final flows = _flowsSuccessAt;
    if (hosts == null) return flows;
    if (flows == null) return hosts;
    return hosts.isAfter(flows) ? hosts : flows;
  }

  @override
  Widget build(BuildContext context) {
    final graph = TopologyGraph.from(_hosts, _flows);
    final hostContext = _hostContext;
    final flowContext = _flowContextFor(graph);
    final inspector = hostContext == null && flowContext == null
        ? null
        : TopologyInspectorPanel(
            key: ValueKey(
              hostContext != null
                  ? 'host:${hostContext.ip}'
                  : 'flow:${flowKey(flowContext!.flow)}',
            ),
            host: hostContext,
            flow: flowContext,
            evidence: _evidence,
            canManage: widget.canManage,
            showTechnicalDetails: widget.showDiagnostics,
            onClose: _closeInspector,
            onOpenHost: widget.onOpenHost,
            onOpenFlow: widget.onOpenFlow,
            onSelectFlow: _selectFlow,
          );

    final liveStripLabel = _liveStripLabel;
    final list = ListView(
      physics: const AlwaysScrollableScrollPhysics(),
      padding: const EdgeInsets.fromLTRB(20, 10, 20, 32),
      children: [
        if (_loading && !_hasData)
          const _LoadingState()
        else if (_error != null && !_hasData)
          _ErrorState(message: _error!, onRetry: () => _refresh())
        else ...[
          if (widget.showDiagnostics) ...[
            SourceStatusPanel(
              title: 'Sources',
              checks: _statusChecks,
              footer:
                  'Poll ${widget.pollInterval.inSeconds}s · '
                  'freshness ${_effectiveFreshnessThreshold.inSeconds}s',
            ),
            const SizedBox(height: 16),
          ],
          _LiveFlowSection(
            summary: _summary,
            samples: _samples,
            lastUpdated: _lastUpdatedText,
            refreshing: _refreshing,
            live: _live,
            noActiveData:
                _allDataQueriesSucceeded && !_hasDataRecords && _hasData,
            onToggleLive: _toggleLive,
            onRefresh: () => _refresh(silent: true),
          ),
          const SizedBox(height: 26),
          const WattSectionHeader(title: 'Live Topology'),
          LayoutBuilder(
            builder: (context, constraints) {
              final wide = constraints.maxWidth >= 900 && inspector != null;
              final topology = _TrafficMapCard(
                graph: graph,
                animation: _animation,
                animate: _animationAllowed,
                now: widget.now(),
                freshnessThreshold: _effectiveFreshnessThreshold,
                dataStale: _flowsStale,
                selectedHostIp: hostContext?.ip,
                selectedFlowKey: flowContext == null
                    ? null
                    : flowKey(flowContext.flow),
                onSelectNode: (node) {
                  _selectHost(
                    node.host ??
                        NetworkHost(
                          ipAddress: node.ip,
                          hostname: node.label == node.ip ? null : node.label,
                        ),
                  );
                },
                onSelectFlow: _selectFlow,
                loadedHostCount: _hosts.length,
                loadedFlowCount: _flows.length,
                hostQueryFailed:
                    _hostsSucceeded == false && _lastAttempt != null,
                flowQueryFailed:
                    _flowsSucceeded == false && _lastAttempt != null,
                snapshotAt: _latestSnapshotAt(),
              );

              if (inspector == null) return topology;
              if (!wide) {
                return Column(
                  children: [topology, const SizedBox(height: 12), inspector],
                );
              }
              return Row(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  Expanded(child: topology),
                  const SizedBox(width: 14),
                  SizedBox(width: 350, child: inspector),
                ],
              );
            },
          ),
          const SizedBox(height: 26),
          const WattSectionHeader(title: 'Protocol Distribution'),
          _ProtocolCard(protocols: _protocols),
          const SizedBox(height: 26),
          WattSectionHeader(
            title: 'Active Flows',
            trailing: TextButton(
              onPressed: widget.onOpenFlows,
              child: const Text('All'),
            ),
          ),
          _FlowsCard(
            flows: _flows,
            onSelectFlow: widget.onOpenFlow == null ? null : _selectFlow,
          ),
          const SizedBox(height: 18),
          if (widget.showDiagnostics)
            _FootNote(
              pollInterval: widget.pollInterval,
              freshnessThreshold: _effectiveFreshnessThreshold,
            ),
        ],
      ],
    );

    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        if (liveStripLabel != null)
          _LiveStatusStrip(
            label: liveStripLabel,
            showRetry: _stale || _partialError != null,
            onRetry: () => _refresh(silent: true),
          ),
        Expanded(
          child: RefreshIndicator(
            onRefresh: () => _refresh(silent: true),
            child: list,
          ),
        ),
      ],
    );
  }
}

class _QueryOutcome<T> {
  const _QueryOutcome({this.value, this.error});
  final T? value;
  final String? error;
}

T? _firstWhereOrNull<T>(Iterable<T> values, bool Function(T) test) {
  for (final value in values) {
    if (test(value)) return value;
  }
  return null;
}

class _LiveFlowSection extends StatelessWidget {
  const _LiveFlowSection({
    required this.summary,
    required this.samples,
    required this.lastUpdated,
    required this.refreshing,
    required this.live,
    required this.noActiveData,
    required this.onToggleLive,
    required this.onRefresh,
  });

  final TrafficSummary? summary;
  final List<RateSample> samples;
  final String lastUpdated;
  final bool refreshing;
  final bool live;
  final bool noActiveData;
  final VoidCallback onToggleLive;
  final VoidCallback onRefresh;

  @override
  Widget build(BuildContext context) {
    final incoming = summary?.incomingBitsPerSecond;
    final outgoing = summary?.outgoingBitsPerSecond;
    final total = incoming == null && outgoing == null
        ? null
        : (incoming ?? 0) + (outgoing ?? 0);

    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        Row(
          children: [
            Expanded(
              child: Text(
                'Live Flow',
                style: Theme.of(context).textTheme.titleMedium?.copyWith(
                  fontWeight: FontWeight.w600,
                  letterSpacing: -0.1,
                ),
              ),
            ),
            Tooltip(
              message: live ? 'Pause auto-refresh' : 'Resume auto-refresh',
              child: IconButton(
                visualDensity: VisualDensity.compact,
                onPressed: onToggleLive,
                icon: Icon(
                  live ? Icons.pause_circle_outline : Icons.play_circle_outline,
                  size: 19,
                ),
              ),
            ),
            IconButton(
              tooltip: 'Refresh traffic now',
              visualDensity: VisualDensity.compact,
              onPressed: refreshing ? null : onRefresh,
              icon: refreshing
                  ? const SizedBox.square(
                      dimension: 16,
                      child: CircularProgressIndicator(strokeWidth: 2),
                    )
                  : const Icon(Icons.refresh, size: 19),
            ),
          ],
        ),
        Text(
          lastUpdated,
          maxLines: 1,
          overflow: TextOverflow.ellipsis,
          style: TextStyle(color: AppTheme.subtle, fontSize: 9.5),
        ),
        if (noActiveData)
          Padding(
            padding: const EdgeInsets.only(top: 2),
            child: Text(
              'No active data',
              style: TextStyle(color: AppTheme.muted, fontSize: 10),
            ),
          ),
        const SizedBox(height: 14),
        Row(
          crossAxisAlignment: CrossAxisAlignment.end,
          children: [
            Expanded(
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  FittedBox(
                    fit: BoxFit.scaleDown,
                    alignment: AlignmentDirectional.centerStart,
                    child: Text(
                      formatRate(total),
                      maxLines: 1,
                      style: const TextStyle(
                        fontSize: 26,
                        fontWeight: FontWeight.w700,
                        letterSpacing: -0.8,
                        height: 1,
                      ),
                    ),
                  ),
                  const SizedBox(height: 3),
                  Text(
                    'Current throughput',
                    style: TextStyle(color: AppTheme.muted, fontSize: 10),
                  ),
                ],
              ),
            ),
            _InlineRate(
              icon: Icons.south_west,
              label: 'Incoming',
              value: formatRate(incoming),
              color: AppTheme.accent,
            ),
            const SizedBox(width: 14),
            _InlineRate(
              icon: Icons.north_east,
              label: 'Outgoing',
              value: formatRate(outgoing),
              color: AppTheme.primary,
            ),
          ],
        ),
        const SizedBox(height: 14),
        if (samples.length < 2)
          const WattStateView(
            compact: true,
            icon: Icons.show_chart,
            title: 'Waiting for live samples',
          )
        else
          TrafficRateChart(samples: List.unmodifiable(samples)),
      ],
    );
  }
}

class _InlineRate extends StatelessWidget {
  const _InlineRate({
    required this.icon,
    required this.label,
    required this.value,
    required this.color,
  });

  final IconData icon;
  final String label;
  final String value;
  final Color color;

  @override
  Widget build(BuildContext context) => Column(
    crossAxisAlignment: CrossAxisAlignment.end,
    mainAxisSize: MainAxisSize.min,
    children: [
      Row(
        mainAxisSize: MainAxisSize.min,
        children: [
          Icon(icon, size: 13, color: color),
          const SizedBox(width: 4),
          Text(label, style: TextStyle(color: AppTheme.muted, fontSize: 9.5)),
        ],
      ),
      const SizedBox(height: 2),
      Text(
        value,
        style: const TextStyle(fontSize: 12, fontWeight: FontWeight.w600),
      ),
    ],
  );
}

class _LiveStatusStrip extends StatelessWidget {
  const _LiveStatusStrip({
    required this.label,
    required this.showRetry,
    required this.onRetry,
  });

  final String label;
  final bool showRetry;
  final VoidCallback onRetry;

  @override
  Widget build(BuildContext context) {
    return Container(
      key: const ValueKey('live-traffic-strip'),
      width: double.infinity,
      padding: const EdgeInsets.symmetric(horizontal: 16, vertical: 4),
      color: AppTheme.primary.withValues(alpha: 0.08),
      child: Row(
        mainAxisAlignment: MainAxisAlignment.center,
        children: [
          Icon(Icons.sync, size: 12, color: AppTheme.primary),
          const SizedBox(width: 7),
          Flexible(
            child: Text(
              label,
              maxLines: 1,
              overflow: TextOverflow.ellipsis,
              style: TextStyle(
                color: AppTheme.primary,
                fontSize: 10,
                fontWeight: FontWeight.w600,
                letterSpacing: 0.1,
              ),
            ),
          ),
          if (showRetry) ...[
            const SizedBox(width: 6),
            TextButton(
              onPressed: onRetry,
              style: TextButton.styleFrom(
                visualDensity: VisualDensity.compact,
                minimumSize: const Size(40, 24),
                padding: const EdgeInsets.symmetric(horizontal: 8),
              ),
              child: const Text('Retry', style: TextStyle(fontSize: 10)),
            ),
          ],
        ],
      ),
    );
  }
}

class _TrafficMapCard extends StatelessWidget {
  const _TrafficMapCard({
    required this.graph,
    required this.animation,
    required this.animate,
    required this.now,
    required this.freshnessThreshold,
    required this.dataStale,
    required this.selectedHostIp,
    required this.selectedFlowKey,
    required this.onSelectNode,
    required this.onSelectFlow,
    required this.loadedHostCount,
    required this.loadedFlowCount,
    required this.hostQueryFailed,
    required this.flowQueryFailed,
    required this.snapshotAt,
  });

  final TopologyGraph graph;
  final Animation<double> animation;
  final bool animate;
  final DateTime now;
  final Duration freshnessThreshold;
  final bool dataStale;
  final String? selectedHostIp;
  final String? selectedFlowKey;
  final ValueChanged<TopologyNode> onSelectNode;
  final ValueChanged<TrafficFlow> onSelectFlow;
  final int loadedHostCount;
  final int loadedFlowCount;
  final bool hostQueryFailed;
  final bool flowQueryFailed;
  final DateTime? snapshotAt;

  @override
  Widget build(BuildContext context) {
    final bothQueriesFailed = hostQueryFailed && flowQueryFailed;
    final representedFlows = graph.edges.fold<int>(
      0,
      (sum, edge) => sum + edge.flowCount,
    );
    final capped =
        loadedHostCount > graph.nodes.length ||
        loadedFlowCount > representedFlows;

    return Container(
      decoration: BoxDecoration(
        color: AppTheme.surface.withValues(alpha: 0.22),
        borderRadius: BorderRadius.circular(16),
      ),
      child: Padding(
        padding: const EdgeInsets.fromLTRB(16, 14, 16, 16),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Align(
              alignment: AlignmentDirectional.centerEnd,
              child: Text(
                '${graph.nodes.length} nodes · ${graph.edges.length} links · '
                '$representedFlows flows',
                style: TextStyle(color: AppTheme.muted, fontSize: 10.5),
              ),
            ),
            if (hostQueryFailed || flowQueryFailed) ...[
              const SizedBox(height: 7),
              Text(
                bothQueriesFailed
                    ? 'The hosts and flows queries both failed. No topology is drawn from an empty failed response.'
                    : hostQueryFailed
                    ? 'The hosts query failed. Endpoints are drawn only from the successful flow response; no host list is fabricated.'
                    : 'The flows query failed. Host nodes are drawn without links; no connection is fabricated.',
                style: TextStyle(
                  color: AppTheme.warning,
                  fontSize: 10,
                  height: 1.4,
                ),
              ),
            ],
            const SizedBox(height: 10),
            if (graph.nodes.isEmpty)
              SizedBox(
                height: 150,
                child: Center(
                  child: Text(
                    bothQueriesFailed
                        ? 'Topology unavailable because both source queries failed.'
                        : 'The latest successful query returned no active host or flow observations.',
                    textAlign: TextAlign.center,
                    style: TextStyle(color: AppTheme.muted),
                  ),
                ),
              )
            else
              LayoutBuilder(
                builder: (context, constraints) {
                  final height = constraints.maxWidth < 520 ? 440.0 : 380.0;
                  final size = Size(constraints.maxWidth, height);
                  final layout = _TopologyLayout.calculate(graph, size);
                  return Column(
                    children: [
                      SizedBox(
                        height: height,
                        width: double.infinity,
                        child: Semantics(
                          label:
                              'Interactive schematic of ${graph.nodes.length} observed endpoints and '
                              '$representedFlows active flow observations grouped into '
                              '${graph.edges.length} directional links. This is not a geographic map. '
                              'Use the accessible node and connection controls below the drawing.',
                          child: GestureDetector(
                            behavior: HitTestBehavior.opaque,
                            onTapUp: (details) {
                              final edge = layout.hitTestEdge(
                                details.localPosition,
                              );
                              if (edge != null) onSelectFlow(edge.flow);
                            },
                            child: Stack(
                              children: [
                                Positioned.fill(
                                  child: CustomPaint(
                                    painter: _TrafficMapPainter(
                                      graph: graph,
                                      layout: layout,
                                      selectedHostIp: selectedHostIp,
                                      selectedFlowKey: selectedFlowKey,
                                    ),
                                  ),
                                ),
                                Positioned.fill(
                                  child: IgnorePointer(
                                    child: CustomPaint(
                                      painter: _TopologyPulsePainter(
                                        graph: graph,
                                        layout: layout,
                                        animation: animation,
                                        animate: animate,
                                        now: now,
                                        freshnessThreshold: freshnessThreshold,
                                        dataStale: dataStale,
                                        selectedFlowKey: selectedFlowKey,
                                      ),
                                    ),
                                  ),
                                ),
                                for (final node in graph.nodes)
                                  if (layout.positions[node.ip]
                                      case final point?)
                                    Positioned(
                                      left: point.dx - 20,
                                      top: point.dy - 20,
                                      width: 40,
                                      height: 40,
                                      child: Semantics(
                                        button: true,
                                        selected: selectedHostIp == node.ip,
                                        label:
                                            '${node.label}, address ${node.ip}. '
                                            'Select to inspect observed host evidence.',
                                        child: Tooltip(
                                          message:
                                              'Inspect ${node.label} (${node.ip})',
                                          child: Material(
                                            color: Colors.transparent,
                                            child: InkResponse(
                                              key: ValueKey(
                                                'topology-node-${node.ip}',
                                              ),
                                              onTap: () => onSelectNode(node),
                                              radius: 22,
                                              containedInkWell: true,
                                              highlightShape: BoxShape.circle,
                                              child: const SizedBox.expand(),
                                            ),
                                          ),
                                        ),
                                      ),
                                    ),
                              ],
                            ),
                          ),
                        ),
                      ),
                      if (graph.edges.isNotEmpty) ...[
                        const SizedBox(height: 8),
                        Align(
                          alignment: AlignmentDirectional.centerStart,
                          child: Text(
                            'Observed connections (select to inspect)',
                            style: TextStyle(
                              color: AppTheme.muted,
                              fontSize: 9.5,
                            ),
                          ),
                        ),
                        const SizedBox(height: 4),
                        Wrap(
                          spacing: 6,
                          runSpacing: 5,
                          children: [
                            for (final edge in graph.edges.take(8))
                              _ConnectionChip(
                                edge: edge,
                                selected: selectedFlowKey == flowKey(edge.flow),
                                onTap: () => onSelectFlow(edge.flow),
                              ),
                            if (graph.edges.length > 8)
                              Padding(
                                padding: EdgeInsets.symmetric(vertical: 5),
                                child: Text(
                                  'More links are drawn above; use the graph or the All flows route.',
                                  style: TextStyle(
                                    color: AppTheme.subtle,
                                    fontSize: 9,
                                  ),
                                ),
                              ),
                          ],
                        ),
                      ],
                    ],
                  );
                },
              ),
            const SizedBox(height: 8),
            Wrap(
              spacing: 14,
              runSpacing: 4,
              children: [
                _Legend(color: AppTheme.primary, label: 'TCP / primary'),
                _Legend(color: AppTheme.warning, label: 'UDP / secondary'),
                _Legend(color: AppTheme.accent, label: 'Other transport'),
              ],
            ),
            const SizedBox(height: 4),
            Text(
              'Node labels are hostnames/IP addresses returned by the backend. Each edge '
              'aggregates every loaded flow sharing the same directional endpoint pair and '
              'follows the source → destination stored by ntopng; no direction, identity, or '
              'relationship is inferred. Only links whose last-seen timestamp is inside the '
              'freshness window animate.'
              '${dataStale ? ' The latest flows query failed, so retained links are marked stale and do not animate.' : ''}'
              '${capped ? ' The drawing is capped to ${graph.nodes.length} endpoints and ${graph.edges.length} links from the loaded pages.' : ''}'
              '${snapshotAt == null ? '' : ' Snapshot ${formatStatusTimestamp(snapshotAt)}.'}',
              style: TextStyle(
                color: AppTheme.subtle,
                fontSize: 10,
                height: 1.4,
              ),
            ),
          ],
        ),
      ),
    );
  }
}

class _ConnectionChip extends StatelessWidget {
  const _ConnectionChip({
    required this.edge,
    required this.selected,
    required this.onTap,
  });

  final TopologyEdge edge;
  final bool selected;
  final VoidCallback onTap;

  @override
  Widget build(BuildContext context) {
    final label =
        '${edge.source} → ${edge.destination}'
        ' · ${edge.protocolLabel}';
    final counters = [
      '${edge.flowCount} ${edge.flowCount == 1 ? 'flow' : 'flows'}',
      if (edge.totalBytes != null) formatBytes(edge.totalBytes),
      if (edge.throughputBitsPerSecond != null)
        formatRate(edge.throughputBitsPerSecond),
    ].join(' · ');
    return Semantics(
      button: true,
      selected: selected,
      label: 'Inspect observed connection $label, $counters',
      child: ActionChip(
        key: ValueKey('topology-edge-${flowKey(edge.flow)}'),
        visualDensity: VisualDensity.compact,
        side: BorderSide(color: selected ? AppTheme.accent : AppTheme.border),
        backgroundColor: selected
            ? AppTheme.accent.withValues(alpha: 0.12)
            : AppTheme.backgroundRaised,
        onPressed: onTap,
        label: Column(
          mainAxisSize: MainAxisSize.min,
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Text(
              label,
              style: TextStyle(
                fontSize: 9,
                fontFamily: 'monospace',
                color: selected ? AppTheme.accent : AppTheme.muted,
              ),
            ),
            Text(
              counters,
              style: TextStyle(
                fontSize: 8.5,
                fontFamily: 'monospace',
                color: AppTheme.subtle,
              ),
            ),
          ],
        ),
      ),
    );
  }
}

class _Legend extends StatelessWidget {
  const _Legend({required this.color, required this.label});

  final Color color;
  final String label;

  @override
  Widget build(BuildContext context) {
    return Row(
      mainAxisSize: MainAxisSize.min,
      children: [
        Container(
          width: 14,
          height: 3,
          decoration: BoxDecoration(
            color: color,
            borderRadius: BorderRadius.circular(2),
          ),
        ),
        const SizedBox(width: 5),
        Text(label, style: TextStyle(color: AppTheme.muted, fontSize: 10)),
      ],
    );
  }
}

class _ProtocolCard extends StatelessWidget {
  const _ProtocolCard({required this.protocols});

  final List<TrafficProtocol> protocols;

  @override
  Widget build(BuildContext context) {
    if (protocols.isEmpty) {
      return const WattStateView(
        compact: true,
        icon: Icons.donut_large_outlined,
        title: 'No protocol distribution',
      );
    }
    final metric = protocols.first.metric;
    final unit = switch (metric) {
      'bytes' => 'Byte volume reported by ntopng',
      'count' => 'Observed flow count',
      _ => 'Metric reported by the backend',
    };

    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        Padding(
          padding: const EdgeInsets.only(bottom: 8),
          child: Text(
            unit,
            style: TextStyle(color: AppTheme.muted, fontSize: 10),
          ),
        ),
        ProtocolDistributionChart(protocols: protocols, maxRows: 7),
      ],
    );
  }
}

class _FlowsCard extends StatelessWidget {
  const _FlowsCard({required this.flows, this.onSelectFlow});

  final List<TrafficFlow> flows;
  final ValueChanged<TrafficFlow>? onSelectFlow;

  @override
  Widget build(BuildContext context) {
    final preview = flows
        .where(
          (flow) =>
              (flow.sourceIp ?? '').isNotEmpty &&
              (flow.destinationIp ?? '').isNotEmpty,
        )
        .take(7)
        .toList();

    if (preview.isEmpty) {
      return const WattStateView(
        compact: true,
        icon: Icons.swap_vert,
        title: 'No active flows',
      );
    }

    return Column(
      children: [
        for (var index = 0; index < preview.length; index++) ...[
          _FlowRow(flow: preview[index], onSelectFlow: onSelectFlow),
          if (index < preview.length - 1) const WattHairline(indent: 25),
        ],
      ],
    );
  }
}

class _FlowRow extends StatelessWidget {
  const _FlowRow({required this.flow, this.onSelectFlow});

  final TrafficFlow flow;
  final ValueChanged<TrafficFlow>? onSelectFlow;

  @override
  Widget build(BuildContext context) {
    final throughput = flow.throughputBitsPerSecond;
    final packets = flow.throughputPacketsPerSecond;
    final volume = flow.effectiveTotalBytes;
    final duration = flow.durationSeconds;

    return Padding(
      padding: const EdgeInsets.symmetric(vertical: 9),
      child: Row(
        crossAxisAlignment: CrossAxisAlignment.center,
        children: [
          Icon(
            _flowIcon(flow.transportProtocol),
            size: 16,
            color: _protocolColor(flow.transportProtocol),
          ),
          const SizedBox(width: 9),
          Expanded(
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Text(
                  '${flow.sourceIp}:${flow.sourcePort ?? '—'} → '
                  '${flow.destinationIp}:${flow.destinationPort ?? '—'}',
                  maxLines: 1,
                  overflow: TextOverflow.ellipsis,
                  style: const TextStyle(fontSize: 11, fontFamily: 'monospace'),
                ),
                const SizedBox(height: 2),
                Text(
                  '${flow.transportProtocol ?? 'Unknown protocol'}'
                  '${flow.applicationProtocol != null ? ' · ${flow.applicationProtocol}' : ''}'
                  '${flow.status != null ? ' · ${flow.status}' : ''}',
                  maxLines: 1,
                  overflow: TextOverflow.ellipsis,
                  style: TextStyle(color: AppTheme.muted, fontSize: 10),
                ),
              ],
            ),
          ),
          const SizedBox(width: 8),
          Column(
            crossAxisAlignment: CrossAxisAlignment.end,
            children: [
              Text(
                throughput != null
                    ? formatRate(throughput)
                    : formatBytes(volume),
                style: const TextStyle(
                  fontSize: 11,
                  fontWeight: FontWeight.w600,
                ),
              ),
              if (packets != null || duration != null) ...[
                const SizedBox(height: 1),
                Text(
                  packets != null
                      ? formatPacketRate(packets)
                      : formatDuration(duration),
                  style: TextStyle(color: AppTheme.subtle, fontSize: 9),
                ),
              ],
            ],
          ),
          if (onSelectFlow != null)
            IconButton(
              tooltip: 'Inspect observed connection',
              visualDensity: VisualDensity.compact,
              onPressed: () => onSelectFlow!(flow),
              icon: const Icon(Icons.manage_search, size: 17),
            ),
        ],
      ),
    );
  }
}

class _LoadingState extends StatelessWidget {
  const _LoadingState();

  @override
  Widget build(BuildContext context) => const Padding(
    padding: EdgeInsets.only(top: 70),
    child: Center(
      child: Column(
        mainAxisSize: MainAxisSize.min,
        children: [
          SizedBox.square(
            dimension: 22,
            child: CircularProgressIndicator(strokeWidth: 2),
          ),
          SizedBox(height: 14),
          WattStateView(compact: true, icon: Icons.sensors, title: 'Loading'),
        ],
      ),
    ),
  );
}

class _ErrorState extends StatelessWidget {
  const _ErrorState({required this.message, required this.onRetry});

  final String message;
  final VoidCallback onRetry;

  @override
  Widget build(BuildContext context) => WattStateView(
    icon: Icons.cloud_off_outlined,
    title: 'Traffic data unavailable',
    message: message,
    action: FilledButton.icon(
      onPressed: onRetry,
      icon: const Icon(Icons.refresh, size: 17),
      label: const Text('Retry'),
    ),
  );
}

class _FootNote extends StatelessWidget {
  const _FootNote({
    required this.pollInterval,
    required this.freshnessThreshold,
  });

  final Duration pollInterval;
  final Duration freshnessThreshold;

  @override
  Widget build(BuildContext context) => Container(
    padding: const EdgeInsets.all(12),
    decoration: BoxDecoration(
      color: AppTheme.backgroundRaised,
      borderRadius: BorderRadius.circular(10),
    ),
    child: Row(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        Icon(Icons.info_outline, size: 16, color: AppTheme.muted),
        const SizedBox(width: 8),
        Expanded(
          child: Text(
            'Home polls every ${pollInterval.inSeconds}s with one-shot scheduling, bounded '
            'backoff, and no overlapping refresh. Polling pauses when this view is inactive '
            'or backgrounded and rechecks freshness on resume. Freshness threshold '
            '${freshnessThreshold.inSeconds}s. ntopng health, authentication, query success, '
            'and freshness are separate checks; no traffic, host, flow, relationship, or uptime '
            'value is synthesized when a request fails.',
            style: TextStyle(color: AppTheme.muted, fontSize: 10, height: 1.45),
          ),
        ),
      ],
    ),
  );
}

class _TopologyLayout {
  _TopologyLayout({
    required this.size,
    required this.positions,
    required this.edgePaths,
    required this.edgeMetrics,
    required this.narrow,
    required this.edges,
  });

  final Size size;
  final Map<String, Offset> positions;
  final List<Path> edgePaths;
  final List<PathMetric?> edgeMetrics;
  final bool narrow;
  final List<TopologyEdge> edges;

  static _TopologyLayout calculate(TopologyGraph graph, Size size) {
    final positions = <String, Offset>{};
    final narrow = size.width < 560;
    final leftNodes = <TopologyNode>[];
    final rightNodes = <TopologyNode>[];
    for (var i = 0; i < graph.nodes.length; i++) {
      (i.isEven ? leftNodes : rightNodes).add(graph.nodes[i]);
    }

    void place(List<TopologyNode> nodes, double x, {bool replace = false}) {
      if (nodes.isEmpty) return;
      if (replace) positions.clear();
      final top = 34.0;
      final bottom = size.height - 34.0;
      final step = nodes.length == 1
          ? 0.0
          : (bottom - top) / (nodes.length - 1);
      for (var i = 0; i < nodes.length; i++) {
        final y = nodes.length == 1 ? size.height / 2 : top + step * i;
        positions[nodes[i].ip] = Offset(x, y);
      }
    }

    place(leftNodes, size.width * (narrow ? 0.36 : 0.21));
    place(rightNodes, size.width * (narrow ? 0.64 : 0.79));
    if (leftNodes.isEmpty && rightNodes.isNotEmpty) {
      place(rightNodes, size.width * 0.5, replace: true);
    }

    final edgePaths = <Path>[];
    final edgeMetrics = <PathMetric?>[];
    for (var i = 0; i < graph.edges.length; i++) {
      final edge = graph.edges[i];
      final start = positions[edge.source];
      final end = positions[edge.destination];
      if (start == null || end == null) {
        edgePaths.add(Path());
        edgeMetrics.add(null);
        continue;
      }
      final path = _edgePath(start, end, i, size);
      edgePaths.add(path);
      final metrics = path.computeMetrics().toList(growable: false);
      edgeMetrics.add(metrics.isEmpty ? null : metrics.last);
    }

    return _TopologyLayout(
      size: size,
      positions: positions,
      edgePaths: edgePaths,
      edgeMetrics: edgeMetrics,
      narrow: narrow,
      edges: graph.edges,
    );
  }

  TopologyEdge? hitTestEdge(Offset point) {
    var nearest = 10.0;
    TopologyEdge? result;
    for (var i = 0; i < edgePaths.length; i++) {
      final metric = edgeMetrics[i];
      if (metric == null || metric.length == 0) continue;
      const sampleStep = 5.0;
      for (
        var distance = 0.0;
        distance <= metric.length;
        distance += sampleStep
      ) {
        final tangent = metric.getTangentForOffset(distance);
        if (tangent == null) continue;
        final delta = (tangent.position - point).distance;
        if (delta < nearest) {
          nearest = delta;
          result = i < edges.length ? edges[i] : null;
        }
      }
    }
    return result;
  }

  static Path _edgePath(Offset start, Offset end, int index, Size size) {
    final path = Path()..moveTo(start.dx, start.dy);
    final sameSide = (start.dx < size.width / 2) == (end.dx < size.width / 2);

    if (sameSide) {
      final direction = start.dx < size.width / 2 ? -1.0 : 1.0;
      final bend = 44.0 + (index % 3) * 14.0;
      final control = Offset(
        (start.dx + end.dx) / 2 + direction * bend,
        (start.dy + end.dy) / 2,
      );
      path.quadraticBezierTo(control.dx, control.dy, end.dx, end.dy);
    } else {
      final middleX = (start.dx + end.dx) / 2;
      final control1 = Offset(middleX, start.dy);
      final control2 = Offset(middleX, end.dy);
      path.cubicTo(
        control1.dx,
        control1.dy,
        control2.dx,
        control2.dy,
        end.dx,
        end.dy,
      );
    }

    return path;
  }
}

class _TrafficMapPainter extends CustomPainter {
  _TrafficMapPainter({
    required this.graph,
    required this.layout,
    required this.selectedHostIp,
    required this.selectedFlowKey,
  });

  final TopologyGraph graph;
  final _TopologyLayout layout;
  final String? selectedHostIp;
  final String? selectedFlowKey;

  static const _nodeRadius = 16.0;

  @override
  void paint(Canvas canvas, Size size) {
    final background = Paint()
      ..color = AppTheme.backgroundRaised.withValues(alpha: 0.55)
      ..style = PaintingStyle.fill;
    final grid = Paint()
      ..color = AppTheme.border.withValues(alpha: 0.35)
      ..strokeWidth = 1;

    final gridRect = RRect.fromRectAndRadius(
      Offset.zero & size,
      const Radius.circular(10),
    );
    canvas.drawRRect(gridRect, background);

    for (var x = 24.0; x < size.width; x += 40) {
      canvas.drawLine(Offset(x, 0), Offset(x, size.height), grid);
    }
    for (var y = 24.0; y < size.height; y += 40) {
      canvas.drawLine(Offset(0, y), Offset(size.width, y), grid);
    }

    final edgePaint = Paint()
      ..style = PaintingStyle.stroke
      ..strokeWidth = 1.2;

    for (var i = 0; i < graph.edges.length; i++) {
      final edge = graph.edges[i];
      final path = layout.edgePaths[i];
      final selected = selectedFlowKey == flowKey(edge.flow);
      final protocol = edge.protocols.isEmpty ? null : edge.protocols.first;
      final color = _protocolColor(protocol);
      edgePaint
        ..color = color.withValues(alpha: selected ? 0.95 : 0.5)
        ..strokeWidth = selected ? 2.8 : 1.2;
      canvas.drawPath(path, edgePaint);
      _drawArrowhead(
        canvas,
        path,
        color.withValues(alpha: selected ? 1 : 0.7),
        selected: selected,
      );
    }

    for (final node in graph.nodes) {
      final position = layout.positions[node.ip];
      if (position == null) continue;
      _drawNode(
        canvas,
        position,
        node,
        isLeft: position.dx < size.width / 2,
        narrow: layout.narrow,
        selected: selectedHostIp == node.ip,
        labelWidth: layout.narrow
            ? (size.width * 0.27).clamp(70.0, 120.0).toDouble()
            : 120.0,
      );
    }
  }

  void _drawArrowhead(
    Canvas canvas,
    Path path,
    Color color, {
    required bool selected,
  }) {
    final metrics = path.computeMetrics().toList(growable: false);
    if (metrics.isEmpty) return;
    final metric = metrics.last;
    if (metric.length < 2) return;
    final tangent = metric.getTangentForOffset(metric.length - 1);
    if (tangent == null) return;

    final direction = tangent.vector;
    final normal = Offset(-direction.dy, direction.dx);
    final tip = tangent.position;
    final base = tip - direction * (selected ? 13 : 10);
    final halfWidth = selected ? 5.5 : 4.0;
    final arrow = Path()
      ..moveTo(tip.dx, tip.dy)
      ..lineTo(base.dx + normal.dx * halfWidth, base.dy + normal.dy * halfWidth)
      ..lineTo(base.dx - normal.dx * halfWidth, base.dy - normal.dy * halfWidth)
      ..close();

    canvas.drawPath(
      arrow,
      Paint()
        ..color = color
        ..style = PaintingStyle.fill,
    );
  }

  void _drawNode(
    Canvas canvas,
    Offset position,
    TopologyNode node, {
    required bool isLeft,
    required bool narrow,
    required bool selected,
    required double labelWidth,
  }) {
    if (selected) {
      canvas.drawCircle(
        position,
        _nodeRadius + 5,
        Paint()
          ..color = AppTheme.accent.withValues(alpha: 0.20)
          ..style = PaintingStyle.fill,
      );
      canvas.drawCircle(
        position,
        _nodeRadius + 5,
        Paint()
          ..color = AppTheme.accent
          ..style = PaintingStyle.stroke
          ..strokeWidth = 2,
      );
    }

    final fill = Paint()
      ..color = node.fromHost
          ? AppTheme.primary.withValues(alpha: 0.18)
          : AppTheme.surface
      ..style = PaintingStyle.fill;
    final border = Paint()
      ..color = selected
          ? AppTheme.accent
          : node.fromHost
          ? AppTheme.primary
          : AppTheme.border
      ..style = PaintingStyle.stroke
      ..strokeWidth = selected
          ? 2
          : node.fromHost
          ? 1.6
          : 1.2;

    canvas.drawCircle(position, _nodeRadius, fill);
    canvas.drawCircle(position, _nodeRadius, border);

    final labelX = narrow
        ? (isLeft
              ? position.dx - _nodeRadius - 7 - labelWidth
              : position.dx + _nodeRadius + 7)
        : (isLeft
              ? position.dx + _nodeRadius + 7
              : position.dx - _nodeRadius - 7 - labelWidth);
    final textAlign = narrow
        ? (isLeft ? TextAlign.right : TextAlign.left)
        : (isLeft ? TextAlign.left : TextAlign.right);

    _drawText(
      canvas: canvas,
      text: node.label,
      offset: Offset(labelX, position.dy - 12),
      width: labelWidth,
      style: TextStyle(
        color: selected ? AppTheme.accent : AppTheme.text,
        fontSize: 10.5,
        fontWeight: selected ? FontWeight.w800 : FontWeight.w600,
      ),
      textAlign: textAlign,
      maxLines: 1,
    );

    if (node.label != node.ip) {
      _drawText(
        canvas: canvas,
        text: node.ip,
        offset: Offset(labelX, position.dy + 9),
        width: labelWidth,
        style: TextStyle(color: AppTheme.muted, fontSize: 9),
        textAlign: textAlign,
      );
    }
  }

  void _drawText({
    required Canvas canvas,
    required String text,
    required Offset offset,
    required double width,
    required TextStyle style,
    required TextAlign textAlign,
    int maxLines = 1,
  }) {
    final painter = TextPainter(
      text: TextSpan(text: text, style: style),
      textDirection: TextDirection.ltr,
      textAlign: textAlign,
      maxLines: maxLines,
      ellipsis: '…',
    )..layout(maxWidth: width);

    painter.paint(canvas, offset);
  }

  @override
  bool shouldRepaint(covariant _TrafficMapPainter oldDelegate) =>
      oldDelegate.graph != graph ||
      oldDelegate.layout != layout ||
      oldDelegate.selectedHostIp != selectedHostIp ||
      oldDelegate.selectedFlowKey != selectedFlowKey;
}

/// Flow-freshness-driven activity marker.
///
/// Only aggregated links whose real ntopng last-seen timestamp is inside the
/// freshness window receive a moving marker. A stale or paused snapshot draws
/// no animation at all, and marker speed/size follow reported throughput.
class _TopologyPulsePainter extends CustomPainter {
  _TopologyPulsePainter({
    required this.graph,
    required this.layout,
    required this.animation,
    required this.animate,
    required this.now,
    required this.freshnessThreshold,
    required this.dataStale,
    required this.selectedFlowKey,
  }) : super(repaint: animation);

  final TopologyGraph graph;
  final _TopologyLayout layout;
  final Animation<double> animation;
  final bool animate;
  final DateTime now;
  final Duration freshnessThreshold;
  final bool dataStale;
  final String? selectedFlowKey;

  @override
  void paint(Canvas canvas, Size size) {
    if (!animate || dataStale) return;

    for (var i = 0; i < graph.edges.length; i++) {
      final edge = graph.edges[i];
      if (!edge.isFresh(now, freshnessThreshold)) continue;
      final metric = layout.edgeMetrics[i];
      if (metric == null || metric.length == 0) continue;

      final activity =
          edge.throughputBitsPerSecond ?? edge.throughputPacketsPerSecond ?? 0;
      final intensity = (activity / 1000000).clamp(0.0, 3.0).toDouble();
      final speed = 1 + intensity;
      final progress = (animation.value * speed + i * 0.17) % 1.0;
      // Keep the marker clear of both node circles.
      final tangent = metric.getTangentForOffset(
        metric.length * (0.04 + progress * 0.92),
      );
      if (tangent == null) continue;

      final selected = selectedFlowKey == flowKey(edge.flow);
      final protocol = edge.protocols.isEmpty ? null : edge.protocols.first;
      final color = _protocolColor(protocol);
      final radius = selected ? 3.6 : 2.2 + intensity * 0.45;

      canvas.drawCircle(
        tangent.position,
        radius + 2.5,
        Paint()..color = color.withValues(alpha: 0.18),
      );
      canvas.drawCircle(
        tangent.position,
        radius,
        Paint()..color = color.withValues(alpha: selected ? 1 : 0.9),
      );
    }
  }

  @override
  bool shouldRepaint(covariant _TopologyPulsePainter oldDelegate) =>
      oldDelegate.graph != graph ||
      oldDelegate.layout != layout ||
      oldDelegate.animate != animate ||
      oldDelegate.now != now ||
      oldDelegate.freshnessThreshold != freshnessThreshold ||
      oldDelegate.dataStale != dataStale ||
      oldDelegate.selectedFlowKey != selectedFlowKey;
}

IconData _flowIcon(String? protocol) => switch (protocol?.toLowerCase()) {
  'udp' => Icons.sensors,
  'icmp' => Icons.network_ping,
  _ => Icons.swap_vert,
};

Color _protocolColor(String? protocol) => switch (protocol?.toLowerCase()) {
  'tcp' => AppTheme.primary,
  'udp' => AppTheme.warning,
  'icmp' => AppTheme.accent,
  _ => AppTheme.muted,
};
