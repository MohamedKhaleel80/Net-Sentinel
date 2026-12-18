import 'package:flutter/material.dart';

import '../../../core/network/api_client.dart';
import '../../../core/status/source_status.dart';
import '../../../core/theme/app_theme.dart';
import '../../shared/presentation/api_resource_screen.dart';
import '../../traffic/models/network_host.dart';
import '../../traffic/models/traffic_flow.dart';
import '../../traffic/utils/format.dart';
import '../models/topology_graph.dart';
import '../services/topology_evidence_service.dart';

class TopologyHostContext {
  const TopologyHostContext({
    required this.ip,
    required this.host,
    required this.presentInLatestSnapshot,
    required this.observedFlows,
    required this.snapshotAt,
  });

  final String ip;
  final NetworkHost host;
  final bool presentInLatestSnapshot;
  final List<TrafficFlow> observedFlows;
  final DateTime? snapshotAt;
}

class TopologyFlowContext {
  const TopologyFlowContext({
    required this.flow,
    required this.presentInLatestSnapshot,
    required this.snapshotAt,
    this.aggregate,
  });

  final TrafficFlow flow;
  final bool presentInLatestSnapshot;
  final DateTime? snapshotAt;

  /// Aggregated directional link containing [flow], when the flow is part of
  /// the current topology graph.
  final TopologyEdge? aggregate;
}

/// Side panel used by the live topology. It reuses the canonical alert and
/// resource-detail routes; it is not a second detail screen or data source.
class TopologyInspectorPanel extends StatefulWidget {
  const TopologyInspectorPanel({
    super.key,
    required this.host,
    required this.flow,
    required this.evidence,
    required this.canManage,
    required this.onClose,
    this.showTechnicalDetails = false,
    this.onOpenHost,
    this.onOpenFlow,
    this.onSelectFlow,
  });

  final TopologyHostContext? host;
  final TopologyFlowContext? flow;
  final TopologyEvidenceService? evidence;
  final bool canManage;
  final bool showTechnicalDetails;
  final VoidCallback onClose;
  final ValueChanged<String>? onOpenHost;
  final ValueChanged<TrafficFlow>? onOpenFlow;
  final ValueChanged<TrafficFlow>? onSelectFlow;

  @override
  State<TopologyInspectorPanel> createState() => _TopologyInspectorPanelState();
}

class _TopologyInspectorPanelState extends State<TopologyInspectorPanel> {
  Future<TopologyEvidence>? _future;
  int _request = 0;
  bool _forceRefresh = false;

  String get _selectionKey => widget.host != null
      ? 'host:${widget.host!.ip}'
      : 'flow:${flowKey(widget.flow!.flow)}';

  @override
  void initState() {
    super.initState();
    _loadEvidence();
  }

  @override
  void didUpdateWidget(covariant TopologyInspectorPanel oldWidget) {
    super.didUpdateWidget(oldWidget);
    final oldKey = oldWidget.host != null
        ? 'host:${oldWidget.host!.ip}'
        : oldWidget.flow == null
        ? 'none'
        : 'flow:${flowKey(oldWidget.flow!.flow)}';
    if (oldKey != _selectionKey) {
      _loadEvidence();
    }
  }

  void _loadEvidence({bool force = false}) {
    final service = widget.evidence;
    final request = ++_request;
    if (service == null) {
      setState(() => _future = null);
      return;
    }

    setState(() {
      _forceRefresh = force;
      _future = widget.host != null
          ? service.forHost(widget.host!.ip, force: force)
          : service.forFlow(widget.flow!.flow, force: force);
    });
    // Silently mark the request as settled so the retry button returns to its
    // normal state even when the panel was disposed.
    _future?.whenComplete(() {
      if (mounted && request == _request) {
        setState(() => _forceRefresh = false);
      }
    });
  }

  @override
  Widget build(BuildContext context) {
    final host = widget.host;
    final flow = widget.flow;
    if (host == null && flow == null) return const SizedBox.shrink();

    return Container(
      padding: const EdgeInsets.all(14),
      decoration: BoxDecoration(
        color: AppTheme.surface.withValues(alpha: 0.34),
        borderRadius: BorderRadius.circular(14),
      ),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
            Row(
              children: [
                Icon(
                  host != null
                      ? Icons.dns_outlined
                      : Icons.swap_vert_circle_outlined,
                  color: AppTheme.primary,
                  size: 20,
                ),
                const SizedBox(width: 8),
                Expanded(
                  child: Text(
                    host != null ? 'Host inspection' : 'Connection inspection',
                    style: const TextStyle(
                      fontWeight: FontWeight.w800,
                      fontSize: 14,
                    ),
                  ),
                ),
                IconButton(
                  tooltip: 'Close inspection panel',
                  visualDensity: VisualDensity.compact,
                  onPressed: widget.onClose,
                  icon: const Icon(Icons.close, size: 18),
                ),
              ],
            ),
            const SizedBox(height: 2),
            Wrap(
              spacing: 6,
              runSpacing: 5,
              children: [
                StatusPill(
                  status:
                      (host?.presentInLatestSnapshot ??
                          flow?.presentInLatestSnapshot ??
                          false)
                      ? SourceStatus.healthy
                      : SourceStatus.stale,
                  overrideLabel:
                      (host?.presentInLatestSnapshot ??
                          flow?.presentInLatestSnapshot ??
                          false)
                      ? 'In latest snapshot'
                      : 'Not in latest snapshot',
                  compact: true,
                ),
                if ((host?.snapshotAt ?? flow?.snapshotAt) != null)
                  Text(
                    'Observed ${formatStatusTimestamp(host?.snapshotAt ?? flow?.snapshotAt)}',
                    style: TextStyle(
                      color: AppTheme.subtle,
                      fontSize: 9.5,
                    ),
                  ),
              ],
            ),
            if (!(host?.presentInLatestSnapshot ??
                flow?.presentInLatestSnapshot ??
                false)) ...[
              const SizedBox(height: 7),
              Text(
                'The item disappeared from the latest successful traffic response. '
                'The values below are retained from the last observation and are not current.',
                style: TextStyle(
                  color: AppTheme.warning,
                  fontSize: 10,
                  height: 1.4,
                ),
              ),
            ],
            const SizedBox(height: 12),
            if (host != null)
              _HostFacts(
                host: host,
                onOpenHost: widget.onOpenHost,
                onSelectFlow: widget.onSelectFlow,
              )
            else
              _FlowFacts(
                flow: flow!,
                onOpenFlow: widget.onOpenFlow == null
                    ? null
                    : () => widget.onOpenFlow!(flow.flow),
              ),
            const SizedBox(height: 12),
            _evidenceSection(context),
          ],
        ),
      );
  }

  Widget _evidenceSection(BuildContext context) {
    if (widget.evidence == null) {
      return const _InspectorNotice(
        icon: Icons.link_off,
        title: 'Evidence lookup unavailable',
        message:
            'No authenticated API client was supplied to the live topology. '
            'No related alerts are claimed.',
      );
    }
    final future = _future;
    if (future == null) {
      return const _InspectorNotice(
        icon: Icons.search_off,
        title: 'No evidence lookup was started',
        message: 'Select an observed host or connection to inspect evidence.',
      );
    }

    return FutureBuilder<TopologyEvidence>(
      future: future,
      builder: (context, snapshot) {
        if (snapshot.connectionState != ConnectionState.done) {
          return Padding(
            padding: EdgeInsets.symmetric(vertical: 8),
            child: Row(
              children: [
                SizedBox.square(
                  dimension: 15,
                  child: CircularProgressIndicator(strokeWidth: 2),
                ),
                SizedBox(width: 9),
                Expanded(
                  child: Text(
                    'Loading exact-endpoint evidence...',
                    style: TextStyle(color: AppTheme.muted, fontSize: 10),
                  ),
                ),
              ],
            ),
          );
        }
        if (snapshot.hasError) {
          return _EvidenceFailure(
            message: snapshot.error is ApiException
                ? (snapshot.error as ApiException).message
                : 'The related evidence query failed.',
            onRetry: () => _loadEvidence(force: true),
          );
        }
        final evidence = snapshot.data;
        if (evidence == null) {
          return _EvidenceFailure(
            message: 'The related evidence response could not be displayed.',
            onRetry: () => _loadEvidence(force: true),
          );
        }
        return _EvidenceBody(
          evidence: evidence,
          refreshing: _forceRefresh,
          onRetry: () => _loadEvidence(force: true),
          onOpenAlert: (alert) => _openAlert(context, alert),
        );
      },
    );
  }

  void _openAlert(BuildContext context, TopologyEvidenceAlert alert) {
    final record = <String, dynamic>{
      'id': alert.id,
      'sourceIp': alert.sourceIp,
      'sourcePort': alert.sourcePort,
      'destinationIp': alert.destinationIp,
      'destinationPort': alert.destinationPort,
      'severity': alert.severity,
      'message': alert.message,
      'snortRule': alert.snortRule,
      'status': alert.status,
      'occurredAt': alert.occurredAt?.toIso8601String(),
    };
    Navigator.of(context).push(
      MaterialPageRoute<void>(
        builder: (_) => ApiResourceDetailsScreen(
          api: widget.evidence!.api,
          title: 'Alerts',
          endpoint: '/api/v1/alerts',
          category: ResourceCategory.alerts,
          record: record,
          canManage: widget.canManage,
          showTechnicalDetails: widget.showTechnicalDetails,
        ),
      ),
    );
  }

}

class _HostFacts extends StatelessWidget {
  const _HostFacts({required this.host, this.onOpenHost, this.onSelectFlow});

  final TopologyHostContext host;
  final ValueChanged<String>? onOpenHost;
  final ValueChanged<TrafficFlow>? onSelectFlow;

  @override
  Widget build(BuildContext context) {
    final data = host.host;
    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        SelectableText(
          data.hostname ?? host.ip,
          style: const TextStyle(
            fontWeight: FontWeight.w800,
            fontSize: 15,
            fontFamily: 'monospace',
          ),
        ),
        if (data.hostname != null)
          SelectableText(
            host.ip,
            style: TextStyle(
              color: AppTheme.muted,
              fontSize: 10,
              fontFamily: 'monospace',
            ),
          ),
        const SizedBox(height: 8),
        _Fact(label: 'MAC address', value: data.macAddress),
        _Fact(label: 'Receive total', value: formatBytes(data.receivedBytes)),
        _Fact(
          label: 'Transmit total',
          value: formatBytes(data.transmittedBytes),
        ),
        _Fact(label: 'Total traffic', value: formatBytes(data.totalBytes)),
        _Fact(
          label: 'Last observed',
          value: data.lastSeenUtc == null
              ? 'Not reported'
              : '${formatTime(data.lastSeenUtc)} · ${formatStatusTimestamp(data.lastSeenUtc)}',
        ),
        _Fact(
          label: 'Observed connections',
          value: '${host.observedFlows.length} in the loaded flow page',
        ),
        if (host.observedFlows.isNotEmpty) ...[
          const SizedBox(height: 6),
          const Text(
            'Observed connections',
            style: TextStyle(fontSize: 10, fontWeight: FontWeight.w700),
          ),
          for (final flow in host.observedFlows.take(4))
            InkWell(
              onTap: onSelectFlow == null ? null : () => onSelectFlow!(flow),
              child: Padding(
                padding: const EdgeInsets.only(top: 4),
                child: Text(
                  '${flow.sourceIp}:${flow.sourcePort ?? '—'} → '
                  '${flow.destinationIp}:${flow.destinationPort ?? '—'}'
                  '${flow.transportProtocol == null ? '' : ' · ${flow.transportProtocol}'}',
                  maxLines: 1,
                  overflow: TextOverflow.ellipsis,
                  style: TextStyle(
                    color: AppTheme.primary,
                    fontSize: 9.5,
                    fontFamily: 'monospace',
                  ),
                ),
              ),
            ),
        ],
        if (onOpenHost != null) ...[
          const SizedBox(height: 6),
          Align(
            alignment: AlignmentDirectional.centerStart,
            child: TextButton.icon(
              onPressed: () => onOpenHost!(host.ip),
              icon: const Icon(Icons.open_in_new, size: 14),
              label: const Text('Open host in Hosts'),
              style: TextButton.styleFrom(
                visualDensity: VisualDensity.compact,
                textStyle: const TextStyle(fontSize: 10),
              ),
            ),
          ),
        ],
      ],
    );
  }
}

class _FlowFacts extends StatelessWidget {
  const _FlowFacts({required this.flow, required this.onOpenFlow});

  final TopologyFlowContext flow;
  final VoidCallback? onOpenFlow;

  String _endpoint(String? ip, int? port) =>
      '${ip ?? 'Unknown'}${port == null ? '' : ':$port'}';

  @override
  Widget build(BuildContext context) {
    final data = flow.flow;
    final total = data.receivedBytes == null && data.transmittedBytes == null
        ? null
        : (data.receivedBytes ?? 0) + (data.transmittedBytes ?? 0);
    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        SelectableText(
          '${_endpoint(data.sourceIp, data.sourcePort)} → '
          '${_endpoint(data.destinationIp, data.destinationPort)}',
          style: const TextStyle(
            fontWeight: FontWeight.w700,
            fontSize: 11,
            fontFamily: 'monospace',
            height: 1.45,
          ),
        ),
        const SizedBox(height: 8),
        _Fact(label: 'Transport', value: data.transportProtocol),
        _Fact(label: 'Application', value: data.applicationProtocol),
        _Fact(label: 'Flow state', value: data.status),
        _Fact(label: 'Source port', value: data.sourcePort?.toString()),
        _Fact(
          label: 'Destination port',
          value: data.destinationPort?.toString(),
        ),
        _Fact(label: 'Received', value: formatBytes(data.receivedBytes)),
        _Fact(label: 'Transmitted', value: formatBytes(data.transmittedBytes)),
        _Fact(label: 'Combined', value: formatBytes(total)),
        _Fact(
          label: 'Started',
          value: data.startTimeUtc == null
              ? 'Not reported'
              : formatStatusTimestamp(data.startTimeUtc),
        ),
        _Fact(
          label: 'Last seen',
          value: data.lastSeenUtc == null
              ? 'Not reported'
              : '${formatTime(data.lastSeenUtc)} · ${formatStatusTimestamp(data.lastSeenUtc)}',
        ),
        if (flow.aggregate case final aggregate?) ...[
          const Divider(height: 18),
          const Text(
            'Aggregated directional link',
            style: TextStyle(fontSize: 10, fontWeight: FontWeight.w800),
          ),
          const SizedBox(height: 4),
          _Fact(
            label: 'Observed flows',
            value: '${aggregate.flowCount} in the loaded flow page',
          ),
          _Fact(label: 'Link transport', value: aggregate.protocolLabel),
          _Fact(
            label: 'Link application',
            value: aggregate.applicationProtocols.isEmpty
                ? null
                : aggregate.applicationProtocols.join(' / '),
          ),
          _Fact(
            label: 'Link received',
            value: formatBytes(aggregate.receivedBytes),
          ),
          _Fact(
            label: 'Link transmitted',
            value: formatBytes(aggregate.transmittedBytes),
          ),
          _Fact(
            label: 'Link total',
            value: formatBytes(aggregate.totalBytes),
          ),
          _Fact(
            label: 'Link throughput',
            value: formatRate(aggregate.throughputBitsPerSecond),
          ),
          _Fact(
            label: 'Packet rate',
            value: formatPacketRate(aggregate.throughputPacketsPerSecond),
          ),
          _Fact(
            label: 'Link first seen',
            value: aggregate.firstSeenUtc == null
                ? 'Not reported'
                : formatStatusTimestamp(aggregate.firstSeenUtc),
          ),
          _Fact(
            label: 'Link last seen',
            value: aggregate.lastSeenUtc == null
                ? 'Not reported'
                : formatStatusTimestamp(aggregate.lastSeenUtc),
          ),
          if (aggregate.flowCount > 1)
            Padding(
              padding: EdgeInsets.only(top: 3),
              child: Text(
                'The facts above describe the highest-volume representative flow. '
                'Link totals aggregate every loaded flow sharing this direction.',
                style: TextStyle(
                  color: AppTheme.subtle,
                  fontSize: 9,
                  height: 1.35,
                ),
              ),
            ),
        ],
        if (onOpenFlow != null) ...[
          const SizedBox(height: 6),
          Align(
            alignment: AlignmentDirectional.centerStart,
            child: TextButton.icon(
              onPressed: onOpenFlow,
              icon: const Icon(Icons.open_in_new, size: 14),
              label: const Text('Open focused flow'),
              style: TextButton.styleFrom(
                visualDensity: VisualDensity.compact,
                textStyle: const TextStyle(fontSize: 10),
              ),
            ),
          ),
        ],
      ],
    );
  }
}

class _Fact extends StatelessWidget {
  const _Fact({required this.label, required this.value});

  final String label;
  final String? value;

  @override
  Widget build(BuildContext context) {
    return Padding(
      padding: const EdgeInsets.only(bottom: 3),
      child: Row(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          SizedBox(
            width: 104,
            child: Text(
              label,
              style: TextStyle(color: AppTheme.muted, fontSize: 9.5),
            ),
          ),
          Expanded(
            child: SelectableText(
              value == null || value!.isEmpty ? 'Not reported' : value!,
              style: const TextStyle(
                fontSize: 10,
                height: 1.35,
                fontFamily: 'monospace',
              ),
            ),
          ),
        ],
      ),
    );
  }
}

class _EvidenceBody extends StatelessWidget {
  const _EvidenceBody({
    required this.evidence,
    required this.refreshing,
    required this.onRetry,
    required this.onOpenAlert,
  });

  final TopologyEvidence evidence;
  final bool refreshing;
  final VoidCallback onRetry;
  final ValueChanged<TopologyEvidenceAlert> onOpenAlert;

  @override
  Widget build(BuildContext context) {
    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        Row(
          children: [
            const Expanded(
              child: Text(
                'Related evidence',
                style: TextStyle(fontSize: 11, fontWeight: FontWeight.w800),
              ),
            ),
            IconButton(
              tooltip: 'Refresh related evidence',
              visualDensity: VisualDensity.compact,
              onPressed: refreshing ? null : onRetry,
              icon: refreshing
                  ? const SizedBox.square(
                      dimension: 14,
                      child: CircularProgressIndicator(strokeWidth: 2),
                    )
                  : const Icon(Icons.refresh, size: 16),
            ),
          ],
        ),
        if (evidence.alertsFailed)
          _InspectorNotice(
            icon: Icons.cloud_off_outlined,
            title: 'Alert evidence unavailable',
            message:
                '${evidence.alertsError} An empty relationship is not claimed.',
            color: AppTheme.warning,
          )
        else if (evidence.alerts.isEmpty)
          const _InspectorNotice(
            icon: Icons.search_off,
            title: 'No directly matching alerts',
            message: 'The exact endpoint query succeeded and returned no alert records.',
          )
        else ...[
          Text(
            'Related alerts (${evidence.alerts.length}'
            '${evidence.matchingAlertTotal != null && evidence.matchingAlertTotal! > evidence.alerts.length ? ' shown of ${evidence.matchingAlertTotal}' : ''})',
            style: const TextStyle(fontSize: 10, fontWeight: FontWeight.w700),
          ),
          for (final alert in evidence.alerts.take(5))
            InkWell(
              onTap: () => onOpenAlert(alert),
              borderRadius: BorderRadius.circular(7),
              child: Container(
                margin: const EdgeInsets.only(top: 6),
                padding: const EdgeInsets.all(7),
                decoration: BoxDecoration(
                  color: AppTheme.backgroundRaised,
                  borderRadius: BorderRadius.circular(7),
                  border: Border.all(color: AppTheme.border),
                ),
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    Text(
                      '#${alert.id} · ${alert.severity} · ${alert.message}',
                      maxLines: 2,
                      overflow: TextOverflow.ellipsis,
                      style: const TextStyle(
                        fontSize: 10,
                        fontWeight: FontWeight.w600,
                        height: 1.35,
                      ),
                    ),
                    const SizedBox(height: 2),
                    Text(
                      alert.relationSummary,
                      style: TextStyle(
                        color: AppTheme.primary,
                        fontSize: 8.5,
                      ),
                    ),
                    if (alert.occurredAt != null)
                      Text(
                        'Event ${formatStatusTimestamp(alert.occurredAt)}',
                        style: TextStyle(
                          color: AppTheme.subtle,
                          fontSize: 8.5,
                        ),
                      ),
                  ],
                ),
              ),
            ),
        ],
        if (evidence.hasPartialFailure)
          Padding(
            padding: EdgeInsets.only(top: 6),
            child: Text(
              'Only part of the evidence could be loaded. Successful records are shown; failed queries are not represented as empty.',
              style: TextStyle(
                color: AppTheme.warning,
                fontSize: 8.5,
                height: 1.4,
              ),
            ),
          ),
        const SizedBox(height: 8),
        Text(
          'Evidence fetched ${formatStatusTimestamp(evidence.fetchedAt)}. '
          '${evidence.scopeNote ?? ''}',
          style: TextStyle(
            color: AppTheme.subtle,
            fontSize: 8.5,
            height: 1.4,
          ),
        ),
      ],
    );
  }
}

class _EvidenceFailure extends StatelessWidget {
  const _EvidenceFailure({required this.message, required this.onRetry});

  final String message;
  final VoidCallback onRetry;

  @override
  Widget build(BuildContext context) {
    return _InspectorNotice(
      icon: Icons.cloud_off_outlined,
      title: 'Related evidence unavailable',
      message: message,
      color: AppTheme.warning,
      action: TextButton.icon(
        onPressed: onRetry,
        icon: const Icon(Icons.refresh, size: 14),
        label: const Text('Retry'),
      ),
    );
  }
}

class _InspectorNotice extends StatelessWidget {
  const _InspectorNotice({
    required this.icon,
    required this.title,
    required this.message,
    this.color,
    this.action,
  });

  final IconData icon;
  final String title;
  final String message;
  final Color? color;
  final Widget? action;

  @override
  Widget build(BuildContext context) {
    final color = this.color ?? AppTheme.muted;
    return Container(
    padding: const EdgeInsets.all(9),
    decoration: BoxDecoration(
      color: color.withValues(alpha: 0.06),
      borderRadius: BorderRadius.circular(8),
      border: Border.all(color: color.withValues(alpha: 0.28)),
    ),
    child: Row(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        Icon(icon, size: 15, color: color),
        const SizedBox(width: 7),
        Expanded(
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              Text(
                title,
                style: const TextStyle(
                  fontSize: 10,
                  fontWeight: FontWeight.w700,
                ),
              ),
              const SizedBox(height: 2),
              Text(
                message,
                style: TextStyle(
                  color: AppTheme.muted,
                  fontSize: 9,
                  height: 1.4,
                ),
              ),
              ?action,
            ],
          ),
        ),
      ],
    ),
  );
  }
}
