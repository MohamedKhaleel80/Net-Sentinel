import 'dart:async';

import 'package:flutter/material.dart';
import 'package:go_router/go_router.dart';

import '../models/traffic_protocol.dart';
import '../models/traffic_summary.dart';
import '../services/traffic_api_service.dart';
import '../utils/format.dart';
import '../widgets/protocol_distribution_chart.dart';
import '../widgets/traffic_rate_chart.dart';
import '../widgets/traffic_stat_card.dart';

class TrafficOverviewPage extends StatefulWidget {
  final TrafficApiService service;
  final Duration pollInterval;
  final bool embedded;
  final VoidCallback? onOpenHosts;
  final VoidCallback? onOpenFlows;

  const TrafficOverviewPage({
    super.key,
    required this.service,
    this.pollInterval = const Duration(seconds: 5),
    this.embedded = false,
    this.onOpenHosts,
    this.onOpenFlows,
  });

  @override
  State<TrafficOverviewPage> createState() => _TrafficOverviewPageState();
}

class _TrafficOverviewPageState extends State<TrafficOverviewPage> {
  TrafficSummary? _summary;
  List<TrafficProtocol> _protocols = const [];

  String? _error;
  bool _loading = true;
  bool _inFlight = false;
  bool _live = false;

  Timer? _timer;

  final List<RateSample> _history = [];
  static const _maxSamples = 60;

  @override
  void initState() {
    super.initState();
    _load();
  }

  @override
  void dispose() {
    _timer?.cancel();
    super.dispose();
  }

  void _toggleLive(bool on) {
    _timer?.cancel();
    _timer = null;

    if (on) {
      _timer = Timer.periodic(widget.pollInterval, (_) => _load(silent: true));
      unawaited(_load(silent: true));
    }

    setState(() => _live = on);
  }

  Future<void> _load({bool silent = false}) async {
    if (_inFlight) return;

    _inFlight = true;

    if (!silent && mounted) {
      setState(() => _loading = true);
    }

    try {
      final summary = await widget.service.getSummary();

      List<TrafficProtocol> protocols = _protocols;
      String? protoNote;

      try {
        protocols = await widget.service.getProtocols();
      } on TrafficApiException catch (e) {
        if (e.kind == TrafficApiErrorKind.unauthorized) {
          rethrow;
        }

        protoNote = e.message;
      }

      if (!mounted) return;

      setState(() {
        _summary = summary;
        _protocols = protocols;

        _error = protoNote == null
            ? null
            : 'Protocol statistics unavailable: $protoNote';

        if (summary.incomingBitsPerSecond != null ||
            summary.outgoingBitsPerSecond != null) {
          _history.add(
            RateSample(
              summary.measuredAtUtc ?? DateTime.now().toUtc(),
              summary.incomingBitsPerSecond,
              summary.outgoingBitsPerSecond,
            ),
          );

          if (_history.length > _maxSamples) {
            _history.removeAt(0);
          }
        }
      });
    } on TrafficApiException catch (e) {
      if (!mounted) return;

      if (e.kind == TrafficApiErrorKind.unauthorized && _live) {
        _toggleLive(false);
      }

      setState(() => _error = e.message);
    } finally {
      _inFlight = false;

      if (mounted) {
        setState(() => _loading = false);
      }
    }
  }

  void _openHosts() {
    final callback = widget.onOpenHosts;
    if (callback != null) {
      callback();
    } else {
      context.push('/traffic/hosts');
    }
  }

  void _openFlows() {
    final callback = widget.onOpenFlows;
    if (callback != null) {
      callback();
    } else {
      context.push('/traffic/flows');
    }
  }

  Widget _trafficActions() => Row(
    mainAxisSize: MainAxisSize.min,
    children: [
      IconButton(
        tooltip: 'Network Hosts',
        icon: const Icon(Icons.devices),
        onPressed: _openHosts,
      ),
      IconButton(
        tooltip: 'Live Flows',
        icon: const Icon(Icons.swap_horiz),
        onPressed: _openFlows,
      ),
      const Text('Live', style: TextStyle(fontSize: 13)),
      Switch(value: _live, onChanged: _toggleLive),
      IconButton(
        tooltip: 'Refresh',
        icon: const Icon(Icons.refresh),
        onPressed: () => _load(),
      ),
    ],
  );

  @override
  Widget build(BuildContext context) {
    if (widget.embedded) {
      return Column(
        children: [
          Padding(
            padding: const EdgeInsets.fromLTRB(20, 12, 12, 4),
            child: Row(
              children: [
                Expanded(
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      Text(
                        'Network Traffic',
                        style: Theme.of(context).textTheme.headlineSmall
                            ?.copyWith(fontWeight: FontWeight.w800),
                      ),
                      const SizedBox(height: 3),
                      Text(
                        'Live view from the ntopng capture interface',
                        style: TextStyle(
                          color: SocColors.textSecondary,
                          fontSize: 12,
                        ),
                      ),
                    ],
                  ),
                ),
                _trafficActions(),
              ],
            ),
          ),
          Expanded(child: _body()),
        ],
      );
    }

    return Scaffold(
      backgroundColor: SocColors.background,
      appBar: AppBar(
        backgroundColor: SocColors.surface,
        title: const Text('Network Traffic'),
        actions: [_trafficActions()],
      ),
      body: _body(),
    );
  }

  Widget _body() {
    if (_loading && _summary == null) {
      return const Center(child: CircularProgressIndicator());
    }

    if (_summary == null) {
      return Center(
        child: Padding(
          padding: const EdgeInsets.all(24),
          child: Column(
            mainAxisSize: MainAxisSize.min,
            children: [
              Icon(Icons.cloud_off, size: 48, color: SocColors.danger),
              const SizedBox(height: 12),
              Text(
                _error ?? 'No traffic data available.',
                textAlign: TextAlign.center,
                style: TextStyle(color: SocColors.textPrimary),
              ),
              const SizedBox(height: 16),
              FilledButton(
                onPressed: () => _load(),
                child: const Text('Retry'),
              ),
            ],
          ),
        ),
      );
    }

    final s = _summary!;

    return RefreshIndicator(
      onRefresh: () => _load(),
      child: ListView(
        padding: const EdgeInsets.all(12),
        children: [
          if (_error != null)
            Padding(
              padding: const EdgeInsets.only(bottom: 8),
              child: Text(
                _error!,
                style: TextStyle(color: SocColors.danger),
              ),
            ),
          TrafficStatCard(
            title: 'Interface',
            value: s.interfaceName ?? 'Unknown',
            subtitle: s.status != null
                ? 'Status: ${s.status}'
                : 'Status not reported by ntopng',
            icon: Icons.lan,
            color: SocColors.ok,
          ),
          const SizedBox(height: 8),
          TrafficStatCard(
            title: 'Incoming',
            value: formatRate(s.incomingBitsPerSecond),
            subtitle: 'Total ${formatBytes(s.receivedBytes)}',
            icon: Icons.arrow_downward,
            color: SocColors.incoming,
          ),
          const SizedBox(height: 8),
          TrafficStatCard(
            title: 'Outgoing',
            value: formatRate(s.outgoingBitsPerSecond),
            subtitle: 'Total ${formatBytes(s.transmittedBytes)}',
            icon: Icons.arrow_upward,
            color: SocColors.outgoing,
          ),
          const SizedBox(height: 8),
          Row(
            children: [
              Expanded(
                child: TrafficStatCard(
                  title: 'Active hosts',
                  value: s.activeHosts?.toString() ?? '—',
                  icon: Icons.devices,
                  color: SocColors.textSecondary,
                ),
              ),
              const SizedBox(width: 8),
              Expanded(
                child: TrafficStatCard(
                  title: 'Active flows',
                  value: s.activeFlows?.toString() ?? '—',
                  icon: Icons.swap_horiz,
                  color: SocColors.textSecondary,
                ),
              ),
            ],
          ),
          const SizedBox(height: 16),
          Text(
            'Traffic rate (this session)',
            style: TextStyle(
              color: SocColors.textPrimary,
              fontWeight: FontWeight.w600,
            ),
          ),
          const SizedBox(height: 8),
          TrafficRateChart(samples: _history),
          const SizedBox(height: 16),
          Text(
            'Application protocols',
            style: TextStyle(
              color: SocColors.textPrimary,
              fontWeight: FontWeight.w600,
            ),
          ),
          const SizedBox(height: 8),
          ProtocolDistributionChart(protocols: _protocols),
          const SizedBox(height: 16),
          Text(
            'Shows only traffic visible to the ntopng capture interface; '
            'this may not include every device on the network.',
            style: TextStyle(color: SocColors.textSecondary, fontSize: 12),
          ),
        ],
      ),
    );
  }
}
