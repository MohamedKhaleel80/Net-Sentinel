import 'dart:async';

import 'package:flutter/material.dart';

import '../../../core/network/api_client.dart';
import '../../../core/status/source_status.dart';
import '../../../core/theme/app_theme.dart';
import '../../../core/widgets/watt_components.dart';
import '../../traffic/models/traffic_summary.dart';
import '../../traffic/services/traffic_api_service.dart';
import '../../traffic/utils/format.dart';
import '../settings/home_gauge_settings.dart';

DateTime _systemNow() => DateTime.now();

/// The Home overview. Every displayed value comes from the authenticated
/// backend: the live ntopng summary, the canonical alert count, and samples
/// measured by this session. Nothing is synthesized when a source is
/// unavailable.
class HomeScreen extends StatefulWidget {
  const HomeScreen({
    super.key,
    required this.trafficApi,
    required this.api,
    this.alerts,
    this.showDiagnostics = false,
    this.onOpenAlerts,
    this.pollInterval = const Duration(seconds: 5),
    this.freshnessThreshold = const Duration(seconds: 20),
    this.now = _systemNow,
    this.gaugeSettings,
  });

  final TrafficApiService trafficApi;
  final ApiClient api;
  final Stream<Map<String, dynamic>>? alerts;
  final bool showDiagnostics;
  final VoidCallback? onOpenAlerts;
  final Duration pollInterval;
  final Duration freshnessThreshold;
  final DateTime Function() now;
  final HomeGaugeSettings? gaugeSettings;

  @override
  State<HomeScreen> createState() => _HomeScreenState();
}

class _HomeScreenState extends State<HomeScreen> with WidgetsBindingObserver {
  TrafficSummary? _summary;
  int? _alertTotal;

  String? _error;
  String? _partialError;
  DateTime? _lastSuccess;
  DateTime? _lastAttempt;
  bool _loading = true;
  bool _refreshing = false;
  bool _stale = false;
  bool _live = true;
  bool _pageVisible = true;
  bool _appActive = true;
  bool _disposed = false;
  bool _summarySucceeded = false;
  bool _alertsSucceeded = false;
  int _consecutiveFailures = 0;
  final Map<HomeGaugeMetric, double> _peaks = <HomeGaugeMetric, double>{};

  Timer? _timer;
  Timer? _alertDebounce;
  StreamSubscription<Map<String, dynamic>>? _alertSubscription;

  bool get _hasData => _summary != null;

  bool get _canPoll => _live && _pageVisible && _appActive && !_disposed;

  bool get _anySucceeded => _summarySucceeded || _alertsSucceeded;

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

  @override
  void initState() {
    super.initState();
    WidgetsBinding.instance.addObserver(this);
    _alertSubscription = widget.alerts?.listen((_) {
      if (!_canPoll) return;
      _alertDebounce?.cancel();
      _alertDebounce = Timer(
        const Duration(milliseconds: 800),
        () => unawaited(_refresh(silent: true)),
      );
    });
    widget.gaugeSettings?.addListener(_onGaugeSettingsChanged);
    unawaited(_refresh());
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
    _alertDebounce?.cancel();
    _alertSubscription?.cancel();
    widget.gaugeSettings?.removeListener(_onGaugeSettingsChanged);
    super.dispose();
  }

  void _onGaugeSettingsChanged() {
    if (mounted) setState(() {});
  }

  void _scheduleNext() {
    _timer?.cancel();
    _timer = null;
    if (!_canPoll || _refreshing) return;
    final exponent = _consecutiveFailures.clamp(0, 4);
    var delay = Duration(
      milliseconds: widget.pollInterval.inMilliseconds * (1 << exponent),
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
    if (_live) {
      unawaited(_refresh(silent: true));
    } else {
      setState(() {});
    }
  }

  Future<_Outcome<T>> _capture<T>(Future<T> Function() operation) async {
    try {
      return _Outcome<T>(value: await operation());
    } on Exception catch (error) {
      return _Outcome<T>(error: _messageFor(error));
    }
  }

  String _messageFor(Object error) {
    if (error is TrafficApiException) return error.message;
    if (error is ApiException) return error.message;
    return 'The backend request failed.';
  }

  Map<String, dynamic> _alertsPage(dynamic result) {
    if (result is! Map<String, dynamic> || result['items'] is! List) {
      throw const ApiException(
        'The alert summary returned an unexpected response.',
      );
    }
    return result;
  }

  Future<void> _refresh({bool silent = false}) async {
    if (_refreshing || _disposed) return;

    _refreshing = true;
    _lastAttempt = widget.now();
    _timer?.cancel();
    _timer = null;

    if (!silent && mounted) {
      setState(() => _error = null);
    }

    try {
      final results = await Future.wait<Object?>([
        _capture(widget.trafficApi.getSummary),
        _capture(
          () async => _alertsPage(
            await widget.api.get('/api/v1/alerts?page=1&pageSize=1'),
          ),
        ),
      ]);
      if (!mounted || _disposed) return;

      final summaryOutcome = results[0] as _Outcome<TrafficSummary>;
      final alertsOutcome = results[1] as _Outcome<Map<String, dynamic>>;

      final failures = <String, String>{};
      if (summaryOutcome.error != null) {
        failures['Throughput'] = summaryOutcome.error!;
      }
      if (alertsOutcome.error != null) {
        failures['Alerts'] = alertsOutcome.error!;
      }

      final hadData = _hasData;
      final now = widget.now();

      setState(() {
        _loading = false;
        _summarySucceeded = summaryOutcome.value != null;
        _alertsSucceeded = alertsOutcome.value != null;

        if (summaryOutcome.value case final summary?) {
          _summary = summary;
          final incoming = summary.incomingBitsPerSecond;
          final outgoing = summary.outgoingBitsPerSecond;
          final total = (incoming != null || outgoing != null)
              ? (incoming ?? 0) + (outgoing ?? 0)
              : null;
          if (total != null) {
            _recordPeak(HomeGaugeMetric.totalThroughput, total);
          }
          if (incoming != null) {
            _recordPeak(HomeGaugeMetric.incomingThroughput, incoming);
          }
          if (outgoing != null) {
            _recordPeak(HomeGaugeMetric.outgoingThroughput, outgoing);
          }
          if (summary.totalBytes != null) {
            _recordPeak(
              HomeGaugeMetric.totalBytes,
              summary.totalBytes!.toDouble(),
            );
          }
        }
        if (alertsOutcome.value case final page?) {
          _alertTotal = asInt(page['totalCount']);
        }

        if (_anySucceeded) {
          _lastSuccess = now;
          _stale = false;
          _error = null;
        } else if (hadData) {
          _stale = true;
          _error = null;
        } else {
          _error = failures.values.isNotEmpty
              ? failures.values.first
              : 'Traffic data is unavailable.';
        }
        _partialError = failures.isEmpty || _error != null
            ? null
            : failures.entries
                  .map((entry) => '${entry.key}: ${entry.value}')
                  .join(' ');
        _consecutiveFailures = failures.isEmpty ? 0 : _consecutiveFailures + 1;
      });

      final unauthorized = failures.values.any(
        (message) =>
            message.toLowerCase().contains('sign in') ||
            message.toLowerCase().contains('session expired'),
      );
      if (unauthorized) {
        _live = false;
        _timer?.cancel();
        _timer = null;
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

  void _recordPeak(HomeGaugeMetric metric, double value) {
    final current = _peaks[metric] ?? 0;
    if (value > current) _peaks[metric] = value;
  }

  double? get _totalBitsPerSecond {
    final incoming = _summary?.incomingBitsPerSecond;
    final outgoing = _summary?.outgoingBitsPerSecond;
    if (incoming == null && outgoing == null) return null;
    return (incoming ?? 0) + (outgoing ?? 0);
  }

  double? _metricValue(HomeGaugeMetric metric) {
    switch (metric) {
      case HomeGaugeMetric.totalThroughput:
        return _totalBitsPerSecond;
      case HomeGaugeMetric.incomingThroughput:
        return _summary?.incomingBitsPerSecond;
      case HomeGaugeMetric.outgoingThroughput:
        return _summary?.outgoingBitsPerSecond;
      case HomeGaugeMetric.totalBytes:
        return _summary?.totalBytes?.toDouble();
    }
  }

  String _stateLabel(HomeGaugeMetric metric) {
    if (_loading && _summary == null) return 'Connecting';
    if (!_live) return 'Paused';
    if (_stale) return 'Stale data';
    if (_error != null && !_hasData) return 'Unavailable';
    final value = _metricValue(metric);
    if (value == null) return 'Unavailable';
    if (value <= 0) {
      return metric == HomeGaugeMetric.totalBytes
          ? 'No Traffic Recorded'
          : 'No Active Traffic';
    }
    return 'Live';
  }

  Color _stateColor(HomeGaugeMetric metric) {
    if (_loading && _summary == null) return AppTheme.muted;
    if (!_live || _stale) return AppTheme.warning;
    if (_error != null && !_hasData) return AppTheme.danger;
    final value = _metricValue(metric);
    if (value == null || value <= 0) return AppTheme.muted;
    return AppTheme.primary;
  }

  String get _lastUpdatedText {
    if (_lastSuccess == null) return 'No successful refresh yet';
    return 'Updated ${formatTimeFrom(_lastSuccess, widget.now())}';
  }

  _RateParts _rateParts(double? bitsPerSecond) {
    if (bitsPerSecond == null) return const _RateParts('—', 'B/s');
    final text = formatBytes(bitsPerSecond / 8);
    final split = text.lastIndexOf(' ');
    if (split < 0) return _RateParts(text, '/s');
    return _RateParts(
      text.substring(0, split),
      '${text.substring(split + 1)}/s',
    );
  }

  _RateParts _byteParts(double? bytes) {
    if (bytes == null) return const _RateParts('—', 'B');
    final text = formatBytes(bytes);
    final split = text.lastIndexOf(' ');
    if (split < 0) return _RateParts(text, 'B');
    return _RateParts(text.substring(0, split), text.substring(split + 1));
  }

  String? _peakLabel(HomeGaugeMetric metric) {
    final peak = _peaks[metric];
    if (peak == null || peak <= 0) return null;
    return metric.isRate ? formatRate(peak) : formatBytes(peak);
  }

  @override
  Widget build(BuildContext context) {
    final metric =
        widget.gaugeSettings?.metric ?? HomeGaugeMetric.totalThroughput;
    final metricValue = _metricValue(metric);
    final display = metric.isRate
        ? _rateParts(metricValue)
        : _byteParts(metricValue);
    final peak = _peaks[metric];
    final fraction = metricValue == null || peak == null || peak <= 0
        ? 0.0
        : (metricValue / peak).clamp(0.0, 1.0).toDouble();
    final peakLabel = _peakLabel(metric);
    final incoming = _rateParts(_summary?.incomingBitsPerSecond);
    final outgoing = _rateParts(_summary?.outgoingBitsPerSecond);
    final total = _rateParts(_totalBitsPerSecond);

    final content = Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        _gaugeHeader(metric),
        if (_stale)
          WattNotice(
            icon: Icons.history,
            message: 'Last snapshot · $_lastUpdatedText',
            action: TextButton(
              onPressed: () => _refresh(),
              child: const Text('Retry'),
            ),
          )
        else if (_partialError != null)
          WattNotice(
            icon: Icons.warning_amber_outlined,
            message: _partialError!,
            action: TextButton(
              onPressed: () => _refresh(),
              child: const Text('Retry'),
            ),
          ),
        const SizedBox(height: 6),
        Center(
          child: WattTrafficGauge(
            value: display.value,
            unit: display.unit,
            state: _stateLabel(metric),
            fraction: fraction,
            caption: metric.label,
            icon: metric.icon,
            color: _stateColor(metric),
          ),
        ),
        const SizedBox(height: 2),
        Center(
          child: SizedBox(
            width: 238,
            child: Row(
              mainAxisAlignment: MainAxisAlignment.spaceBetween,
              children: [
                Text(
                  '0 ${display.unit}',
                  style: TextStyle(
                    color: AppTheme.muted,
                    fontSize: 10,
                    fontWeight: FontWeight.w500,
                  ),
                ),
                Text(
                  peakLabel == null ? 'Peak —' : 'Peak $peakLabel',
                  style: TextStyle(
                    color: AppTheme.muted,
                    fontSize: 10,
                    fontWeight: FontWeight.w500,
                  ),
                ),
              ],
            ),
          ),
        ),
        const SizedBox(height: 10),
        Padding(
          padding: const EdgeInsets.symmetric(vertical: 12),
          child: Row(
            crossAxisAlignment: CrossAxisAlignment.center,
            children: [
              Expanded(
                child: WattTelemetryMetric(
                  value: incoming.value,
                  unit: incoming.unit,
                  label: 'Incoming',
                  color: AppTheme.accent,
                ),
              ),
              const WattVerticalDivider(height: 28),
              Expanded(
                child: WattTelemetryMetric(
                  value: outgoing.value,
                  unit: outgoing.unit,
                  label: 'Outgoing',
                  color: AppTheme.primary,
                ),
              ),
              const WattVerticalDivider(height: 28),
              Expanded(
                child: WattTelemetryMetric(
                  value: total.value,
                  unit: total.unit,
                  label: 'Total',
                ),
              ),
            ],
          ),
        ),
        const WattHairline(),
        Padding(
          padding: const EdgeInsets.symmetric(vertical: 14),
          child: Row(
            children: [
              Expanded(
                child: WattSummaryMetric(
                  label: 'Hosts',
                  value: _summary?.activeHosts?.toString() ?? '—',
                  color: _summary?.activeHosts == null
                      ? AppTheme.muted
                      : AppTheme.text,
                ),
              ),
              const WattVerticalDivider(height: 28),
              Expanded(
                child: WattSummaryMetric(
                  label: 'Flows',
                  value: _summary?.activeFlows?.toString() ?? '—',
                  color: _summary?.activeFlows == null
                      ? AppTheme.muted
                      : AppTheme.text,
                ),
              ),
              const WattVerticalDivider(height: 28),
              Expanded(
                child: WattSummaryMetric(
                  label: 'Alerts',
                  value: _alertTotal?.toString() ?? '—',
                  color: _alertTotal == null
                      ? AppTheme.muted
                      : (_alertTotal! > 0 ? AppTheme.high : AppTheme.success),
                ),
              ),
            ],
          ),
        ),
        const WattHairline(),
        const SizedBox(height: 14),
        _trafficSummaryPanel(),
        if (_error != null && !_hasData) ...[
          const SizedBox(height: 8),
          WattStateView(
            icon: Icons.cloud_off_outlined,
            title: 'Traffic data unavailable',
            message: _error,
            action: FilledButton.icon(
              onPressed: () => _refresh(),
              icon: const Icon(Icons.refresh, size: 17),
              label: const Text('Retry'),
            ),
          ),
        ],
        if (widget.showDiagnostics) ...[
          const SizedBox(height: 18),
          const WattHairline(),
          const SizedBox(height: 10),
          Text(
            [
              _lastUpdatedText,
              'freshness ${_effectiveFreshnessThreshold.inSeconds}s',
              'poll ${widget.pollInterval.inSeconds}s',
              if (_summary?.interfaceName != null)
                'interface ${_summary!.interfaceName}',
              if (_summary?.measuredAtUtc != null)
                'measured ${formatStatusTimestamp(_summary!.measuredAtUtc)}',
              if (_lastAttempt != null)
                'attempt ${formatStatusTimestamp(_lastAttempt)}',
            ].join(' · '),
            style: TextStyle(
              color: AppTheme.subtle,
              fontSize: 9.5,
              height: 1.45,
            ),
          ),
        ],
        const SizedBox(height: 28),
      ],
    );

    return RefreshIndicator(
      onRefresh: () => _refresh(silent: true),
      child: ListView(
        physics: const AlwaysScrollableScrollPhysics(),
        padding: EdgeInsets.fromLTRB(
          MediaQuery.sizeOf(context).width < 380 ? 16 : 20,
          8,
          MediaQuery.sizeOf(context).width < 380 ? 16 : 20,
          24,
        ),
        children: [
          Center(
            child: ConstrainedBox(
              constraints: const BoxConstraints(maxWidth: 720),
              child: content,
            ),
          ),
        ],
      ),
    );
  }

  /// Cardless RX/TX summary from the same evaluated snapshot already used by
  /// the gauge. No new polling, chart history, or synthetic values.
  Widget _trafficSummaryPanel() {
    final summary = _summary;
    if (summary == null) {
      return const WattStateView(
        compact: true,
        icon: Icons.show_chart,
        title: 'Traffic summary unavailable',
      );
    }

    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        Text(
          'TRAFFIC',
          style: TextStyle(
            color: AppTheme.subtle,
            fontSize: 9,
            fontWeight: FontWeight.w700,
            letterSpacing: 1.5,
          ),
        ),
        const SizedBox(height: 10),
        Row(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Expanded(
              child: _TrafficDirectionMetric(
                label: 'RX',
                caption: 'Received',
                rate: formatRate(summary.incomingBitsPerSecond),
                total: formatBytes(summary.receivedBytes),
                icon: Icons.south_west,
                color: AppTheme.accent,
                available:
                    summary.incomingBitsPerSecond != null ||
                    summary.receivedBytes != null,
              ),
            ),
            const SizedBox(width: 20),
            Expanded(
              child: _TrafficDirectionMetric(
                label: 'TX',
                caption: 'Transmitted',
                rate: formatRate(summary.outgoingBitsPerSecond),
                total: formatBytes(summary.transmittedBytes),
                icon: Icons.north_east,
                color: AppTheme.primary,
                available:
                    summary.outgoingBitsPerSecond != null ||
                    summary.transmittedBytes != null,
              ),
            ),
          ],
        ),
      ],
    );
  }

  Widget _gaugeHeader(HomeGaugeMetric metric) => Padding(
    padding: const EdgeInsets.only(top: 6, bottom: 2),
    child: Row(
      children: [
        Expanded(
          child: Text(
            'NETWORK MONITOR',
            maxLines: 1,
            overflow: TextOverflow.fade,
            softWrap: false,
            style: TextStyle(
              color: AppTheme.subtle,
              fontSize: 9,
              fontWeight: FontWeight.w700,
              letterSpacing: 1.5,
            ),
          ),
        ),
        const SizedBox(width: 6),
        WattStatusPill(label: _stateLabel(metric), color: _stateColor(metric)),
        const SizedBox(width: 4),
        Tooltip(
          message: _live ? 'Pause auto-refresh' : 'Resume auto-refresh',
          child: IconButton(
            visualDensity: VisualDensity.compact,
            constraints: const BoxConstraints.tightFor(width: 30, height: 30),
            padding: EdgeInsets.zero,
            onPressed: _toggleLive,
            icon: Icon(
              _live ? Icons.pause_circle_outline : Icons.play_circle_outline,
              size: 18,
            ),
          ),
        ),
        Tooltip(
          message: 'Refresh traffic now',
          child: IconButton(
            visualDensity: VisualDensity.compact,
            constraints: const BoxConstraints.tightFor(width: 30, height: 30),
            padding: EdgeInsets.zero,
            onPressed: _refreshing ? null : () => _refresh(silent: true),
            icon: _refreshing
                ? const SizedBox.square(
                    dimension: 15,
                    child: CircularProgressIndicator(strokeWidth: 2),
                  )
                : const Icon(Icons.refresh, size: 18),
          ),
        ),
      ],
    ),
  );
}

class _Outcome<T> {
  const _Outcome({this.value, this.error});

  final T? value;
  final String? error;
}

class _TrafficDirectionMetric extends StatelessWidget {
  const _TrafficDirectionMetric({
    required this.label,
    required this.caption,
    required this.rate,
    required this.total,
    required this.icon,
    required this.color,
    required this.available,
  });

  final String label;
  final String caption;
  final String rate;
  final String total;
  final IconData icon;
  final Color color;
  final bool available;

  @override
  Widget build(BuildContext context) {
    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        Row(
          children: [
            Icon(icon, size: 14, color: color),
            const SizedBox(width: 6),
            Text(
              label,
              style: TextStyle(
                color: color,
                fontSize: 11,
                fontWeight: FontWeight.w800,
                letterSpacing: 0.4,
              ),
            ),
            const SizedBox(width: 6),
            Expanded(
              child: Text(
                caption,
                maxLines: 1,
                overflow: TextOverflow.ellipsis,
                style: TextStyle(color: AppTheme.muted, fontSize: 10),
              ),
            ),
          ],
        ),
        const SizedBox(height: 4),
        Text(
          rate,
          maxLines: 1,
          overflow: TextOverflow.ellipsis,
          style: TextStyle(
            color: available ? AppTheme.text : AppTheme.muted,
            fontSize: 20,
            fontWeight: FontWeight.w700,
            letterSpacing: -0.3,
            height: 1.1,
            fontFeatures: const [FontFeature.tabularFigures()],
          ),
        ),
        const SizedBox(height: 2),
        Text(
          '$total total',
          maxLines: 1,
          overflow: TextOverflow.ellipsis,
          style: TextStyle(color: AppTheme.muted, fontSize: 10),
        ),
      ],
    );
  }
}

class _RateParts {
  const _RateParts(this.value, this.unit);

  final String value;
  final String unit;
}
