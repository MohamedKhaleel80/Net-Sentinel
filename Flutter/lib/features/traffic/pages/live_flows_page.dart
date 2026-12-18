import 'dart:async';

import 'package:flutter/material.dart';

import '../../../core/status/source_status.dart';
import '../models/traffic_flow.dart';
import '../services/traffic_api_service.dart';
import '../utils/format.dart';

class LiveFlowsPage extends StatefulWidget {
  final TrafficApiService service;
  final int pageSize;
  final Duration pollInterval;

  /// Scoped focus passed from the Home topology. Matching is exact on the
  /// fields that are supplied; no similar-looking flow is substituted.
  final String? initialSourceIp;
  final String? initialDestinationIp;
  final int? initialSourcePort;
  final int? initialDestinationPort;

  const LiveFlowsPage({
    super.key,
    required this.service,
    this.pageSize = 50,
    this.pollInterval = const Duration(seconds: 5),
    this.initialSourceIp,
    this.initialDestinationIp,
    this.initialSourcePort,
    this.initialDestinationPort,
  });

  @override
  State<LiveFlowsPage> createState() => _LiveFlowsPageState();
}

class _LiveFlowsPageState extends State<LiveFlowsPage>
    with WidgetsBindingObserver {
  final _flows = <TrafficFlow>[];
  int _page = 1;
  bool _hasMore = false;
  bool _loading = true;
  bool _inFlight = false;
  bool _live = false;
  bool _pageVisible = true;
  bool _appActive = true;
  bool _disposed = false;
  bool _stale = false;
  int _consecutiveFailures = 0;
  String? _error;
  String? _sourceFilter;
  String? _destinationFilter;
  int? _sourcePortFilter;
  int? _destinationPortFilter;
  DateTime? _lastAttempt;
  DateTime? _lastSuccess;
  Timer? _timer;

  bool get _canPoll => _live && _pageVisible && _appActive && !_disposed;

  bool get _hasFocus =>
      _sourceFilter != null ||
      _destinationFilter != null ||
      _sourcePortFilter != null ||
      _destinationPortFilter != null;

  @override
  void initState() {
    super.initState();
    WidgetsBinding.instance.addObserver(this);
    _sourceFilter = widget.initialSourceIp;
    _destinationFilter = widget.initialDestinationIp;
    _sourcePortFilter = widget.initialSourcePort;
    _destinationPortFilter = widget.initialDestinationPort;
    unawaited(_load(page: 1));
  }

  @override
  void didChangeDependencies() {
    super.didChangeDependencies();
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
    WidgetsBinding.instance.removeObserver(this);
    _timer?.cancel();
    super.dispose();
  }

  void _toggleLive(bool on) {
    setState(() => _live = on);
    _timer?.cancel();
    _timer = null;
    if (on) {
      unawaited(_load(page: _page, silent: true));
    }
  }

  void _resumePolling() {
    if (!_canPoll) return;
    final last = _lastSuccess;
    if (last == null ||
        DateTime.now().difference(last) >
            Duration(milliseconds: widget.pollInterval.inMilliseconds * 3)) {
      unawaited(_load(page: _page, silent: true));
    } else {
      _scheduleNext();
    }
  }

  void _scheduleNext() {
    _timer?.cancel();
    _timer = null;
    if (!_canPoll || _inFlight) return;
    final exponent = _consecutiveFailures.clamp(0, 4);
    var delay = Duration(
      milliseconds: widget.pollInterval.inMilliseconds * (1 << exponent),
    );
    const maximum = Duration(seconds: 60);
    if (delay > maximum) delay = maximum;
    _timer = Timer(delay, () {
      _timer = null;
      unawaited(_load(page: _page, silent: true));
    });
  }

  Future<void> _load({required int page, bool silent = false}) async {
    if (_inFlight || _disposed) return;
    _inFlight = true;
    _timer?.cancel();
    _timer = null;
    _lastAttempt = DateTime.now();
    if (!silent) setState(() => _loading = true);

    try {
      final result = await widget.service.getFlows(
        page: page,
        pageSize: widget.pageSize,
      );
      if (!mounted || _disposed) return;
      setState(() {
        _flows
          ..clear()
          ..addAll(result.items);
        _page = result.page;
        _hasMore = result.hasMore;
        _error = null;
        _stale = false;
        _lastSuccess = DateTime.now();
        _consecutiveFailures = 0;
      });
    } on TrafficApiException catch (error) {
      if (!mounted || _disposed) return;
      final unauthorized =
          error.kind == TrafficApiErrorKind.unauthorized ||
          error.message.toLowerCase().contains('sign in') ||
          error.message.toLowerCase().contains('session expired');
      setState(() {
        _error = error.message;
        _stale = _flows.isNotEmpty;
        _consecutiveFailures++;
        if (unauthorized) _live = false;
      });
      if (unauthorized) {
        _timer?.cancel();
        _timer = null;
      }
    } finally {
      _inFlight = false;
      if (mounted && !_disposed) {
        setState(() => _loading = false);
        _scheduleNext();
      }
    }
  }

  List<TrafficFlow> get _visibleFlows {
    if (!_hasFocus) return _flows;
    return _flows
        .where((flow) {
          if (_sourceFilter != null && flow.sourceIp != _sourceFilter) {
            return false;
          }
          if (_destinationFilter != null &&
              flow.destinationIp != _destinationFilter) {
            return false;
          }
          if (_sourcePortFilter != null &&
              flow.sourcePort != _sourcePortFilter) {
            return false;
          }
          if (_destinationPortFilter != null &&
              flow.destinationPort != _destinationPortFilter) {
            return false;
          }
          return true;
        })
        .toList(growable: false);
  }

  SourceStatus get _status {
    if (_lastSuccess == null && _lastAttempt != null && _error != null) {
      return SourceStatus.unavailable;
    }
    if (_stale) return SourceStatus.stale;
    if (_flows.isEmpty && _loading) return SourceStatus.unknown;
    if (_lastSuccess != null && _flows.isEmpty) return SourceStatus.noData;
    if (_lastSuccess != null) return SourceStatus.healthy;
    return SourceStatus.unknown;
  }

  String get _statusMessage {
    if (_lastSuccess == null && _loading) {
      return 'Loading flows from the authenticated backend.';
    }
    if (_lastSuccess == null && _error != null) {
      return 'The flows query failed. An empty flow list is not assumed. $_error';
    }
    if (_stale) {
      return 'The latest refresh failed. The last successful page is retained and marked stale. $_error';
    }
    if (_lastSuccess != null && _flows.isEmpty) {
      return 'The latest successful query returned no active flows. This is an empty result, not a failure.';
    }
    return _hasFocus
        ? 'Showing only loaded flows that exactly match the Home focus. Pagination still applies.'
        : 'Showing the loaded flow page. Live polling uses one-shot scheduling, bounded backoff, and no overlapping requests.';
  }

  String get _focusLabel {
    final source =
        '${_sourceFilter ?? 'any'}'
        '${_sourcePortFilter == null ? '' : ':${_sourcePortFilter!}'}';
    final destination =
        '${_destinationFilter ?? 'any'}'
        '${_destinationPortFilter == null ? '' : ':${_destinationPortFilter!}'}';
    return '$source → $destination';
  }

  @override
  Widget build(BuildContext context) {
    final visible = _visibleFlows;
    return Scaffold(
      backgroundColor: SocColors.background,
      appBar: AppBar(
        backgroundColor: SocColors.surface,
        title: const Text('Live Flows'),
        actions: [
          const Text('Live', style: TextStyle(fontSize: 13)),
          Switch(value: _live, onChanged: _toggleLive),
          IconButton(
            tooltip: 'Refresh flows',
            icon: const Icon(Icons.refresh),
            onPressed: () => _load(page: _page),
          ),
        ],
      ),
      body: Column(
        children: [
          DataSourceStatusBar(
            status: _status,
            message: _statusMessage,
            lastSuccess: _lastSuccess,
            extra: _hasFocus ? 'Focus: $_focusLabel.' : null,
            onRefresh: () => _load(page: _page),
            refreshing: _loading || _inFlight,
          ),
          if (_hasFocus)
            Container(
              width: double.infinity,
              padding: const EdgeInsets.fromLTRB(12, 7, 6, 7),
              color: SocColors.background,
              child: Row(
                children: [
                  Icon(
                    Icons.filter_alt_outlined,
                    size: 16,
                    color: SocColors.incoming,
                  ),
                  const SizedBox(width: 7),
                  Expanded(
                    child: Text(
                      'Home focus: $_focusLabel · ${visible.length} of '
                      '${_flows.length} loaded flow(s) match',
                      style: TextStyle(
                        color: SocColors.textSecondary,
                        fontSize: 10,
                        fontFamily: 'monospace',
                      ),
                    ),
                  ),
                  TextButton(
                    onPressed: () => setState(() {
                      _sourceFilter = null;
                      _destinationFilter = null;
                      _sourcePortFilter = null;
                      _destinationPortFilter = null;
                    }),
                    child: const Text('Clear focus'),
                  ),
                ],
              ),
            ),
          Expanded(child: _body(visible)),
        ],
      ),
      bottomNavigationBar: _flows.isEmpty && _error != null
          ? null
          : SafeArea(
              child: Row(
                mainAxisAlignment: MainAxisAlignment.center,
                children: [
                  IconButton(
                    tooltip: 'Previous flow page',
                    onPressed: _page > 1 && !_inFlight
                        ? () => _load(page: _page - 1)
                        : null,
                    icon: const Icon(Icons.chevron_left),
                  ),
                  Text(
                    'Page $_page · ${visible.length}/${_flows.length} shown',
                    style: TextStyle(
                      color: SocColors.textPrimary,
                      fontSize: 12,
                    ),
                  ),
                  IconButton(
                    tooltip: 'Next flow page',
                    onPressed: _hasMore && !_inFlight
                        ? () => _load(page: _page + 1)
                        : null,
                    icon: const Icon(Icons.chevron_right),
                  ),
                ],
              ),
            ),
    );
  }

  Widget _body(List<TrafficFlow> visible) {
    if (_loading && _flows.isEmpty) {
      return const Center(child: CircularProgressIndicator());
    }
    if (_error != null && _flows.isEmpty) {
      return Center(
        child: Padding(
          padding: const EdgeInsets.all(24),
          child: Column(
            mainAxisSize: MainAxisSize.min,
            children: [
              Icon(
                Icons.cloud_off_outlined,
                color: SocColors.danger,
                size: 30,
              ),
              const SizedBox(height: 10),
              Text(
                _error!,
                style: TextStyle(color: SocColors.danger),
                textAlign: TextAlign.center,
              ),
              const SizedBox(height: 4),
              Text(
                'No empty flow list is displayed for a failed request.',
                style: TextStyle(color: SocColors.textSecondary, fontSize: 11),
                textAlign: TextAlign.center,
              ),
              const SizedBox(height: 12),
              FilledButton(
                onPressed: () => _load(page: _page),
                child: const Text('Retry'),
              ),
            ],
          ),
        ),
      );
    }
    if (_flows.isEmpty) {
      return Center(
        child: Text(
          'The latest successful query returned no active flows.',
          style: TextStyle(color: SocColors.textSecondary),
          textAlign: TextAlign.center,
        ),
      );
    }
    if (visible.isEmpty) {
      return Center(
        child: Padding(
          padding: const EdgeInsets.all(24),
          child: Column(
            mainAxisSize: MainAxisSize.min,
            children: [
              Icon(
                Icons.search_off,
                color: SocColors.textSecondary,
                size: 28,
              ),
              const SizedBox(height: 10),
              Text(
                'No loaded flow exactly matches $_focusLabel. '
                'Use the page controls or clear the focus; no similar flow is substituted.',
                style: TextStyle(color: SocColors.textSecondary),
                textAlign: TextAlign.center,
              ),
            ],
          ),
        ),
      );
    }
    return RefreshIndicator(
      onRefresh: () => _load(page: _page),
      child: ListView.builder(
        itemCount: visible.length,
        itemBuilder: (_, index) => _FlowTile(flow: visible[index]),
      ),
    );
  }
}

class _FlowTile extends StatelessWidget {
  final TrafficFlow flow;
  const _FlowTile({required this.flow});

  String _ep(String? ip, int? port) =>
      '${ip ?? '?'}${port != null ? ':$port' : ''}';

  @override
  Widget build(BuildContext context) {
    final protocols = [
      flow.transportProtocol,
      flow.applicationProtocol,
    ].whereType<String>().join(' / ');
    return Container(
      margin: const EdgeInsets.symmetric(horizontal: 12, vertical: 5),
      padding: const EdgeInsets.all(14),
      decoration: BoxDecoration(
        color: SocColors.surface,
        borderRadius: BorderRadius.circular(12),
        border: Border.all(color: SocColors.border),
      ),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Text(
            '${_ep(flow.sourceIp, flow.sourcePort)} → ${_ep(flow.destinationIp, flow.destinationPort)}',
            style: TextStyle(
              color: SocColors.textPrimary,
              fontWeight: FontWeight.w600,
            ),
          ),
          if (protocols.isNotEmpty)
            Text(
              protocols,
              style: TextStyle(
                color: SocColors.textSecondary,
                fontSize: 13,
              ),
            ),
          const SizedBox(height: 6),
          Wrap(
            spacing: 16,
            runSpacing: 2,
            children: [
              Text(
                'Rx ${formatBytes(flow.receivedBytes)}',
                style: TextStyle(color: SocColors.incoming, fontSize: 13),
              ),
              Text(
                'Tx ${formatBytes(flow.transmittedBytes)}',
                style: TextStyle(color: SocColors.outgoing, fontSize: 13),
              ),
              if (flow.status != null)
                Text(
                  'Status: ${flow.status}',
                  style: TextStyle(
                    color: SocColors.textSecondary,
                    fontSize: 13,
                  ),
                ),
              if (flow.startTimeUtc != null)
                Text(
                  'Started ${formatTime(flow.startTimeUtc)}',
                  style: TextStyle(
                    color: SocColors.textSecondary,
                    fontSize: 13,
                  ),
                ),
              if (flow.lastSeenUtc != null)
                Text(
                  'Seen ${formatTime(flow.lastSeenUtc)}',
                  style: TextStyle(
                    color: SocColors.textSecondary,
                    fontSize: 13,
                  ),
                ),
            ],
          ),
        ],
      ),
    );
  }
}
