import 'dart:async';

import 'package:flutter/material.dart';

import '../../../core/network/alert_hub_service.dart';
import '../../../core/network/api_client.dart';
import '../../../core/theme/app_theme.dart';
import '../models/developer_diagnostics.dart';

/// Aggregate, read-only diagnostics for the separate Developer role.
///
/// This page is only constructed by the role-gated workspace. Regular users
/// cannot render it or trigger its network request. The backend remains the
/// authorization boundary; hiding the entry point is only a UI convenience.
class DeveloperDiagnosticsPage extends StatefulWidget {
  const DeveloperDiagnosticsPage({
    super.key,
    required this.api,
    required this.hubStatus,
    required this.onReconnect,
  });

  final ApiClient api;
  final AlertHubConnectionStatus hubStatus;
  final Future<void> Function() onReconnect;

  @override
  State<DeveloperDiagnosticsPage> createState() =>
      _DeveloperDiagnosticsPageState();
}

class _DeveloperDiagnosticsPageState extends State<DeveloperDiagnosticsPage> {
  late final DeveloperDiagnosticsService _service;
  DeveloperDiagnostics? _diagnostics;
  String? _error;
  bool _loading = true;
  bool _refreshing = false;

  @override
  void initState() {
    super.initState();
    _service = DeveloperDiagnosticsService(api: widget.api);
    unawaited(_load());
  }

  Future<void> _load({bool refresh = false}) async {
    if (_refreshing) return;
    setState(() {
      _refreshing = true;
      if (!refresh) _loading = true;
      _error = null;
    });

    try {
      final result = await _service.load();
      if (!mounted) return;
      setState(() {
        _diagnostics = result;
        _loading = false;
        _error = null;
      });
    } on Exception catch (error) {
      if (!mounted) return;
      setState(() {
        _loading = false;
        _error = error is ApiException
            ? error.message
            : 'Developer diagnostics could not be loaded from the backend.';
      });
    } finally {
      if (mounted) setState(() => _refreshing = false);
    }
  }

  @override
  Widget build(BuildContext context) {
    if (_loading) {
      return const Center(child: CircularProgressIndicator());
    }

    final diagnostics = _diagnostics;
    if (diagnostics == null) {
      return _ErrorState(
        message: _error ?? 'Developer diagnostics are unavailable.',
        onRetry: () => unawaited(_load()),
      );
    }

    final backend = diagnostics.section('backend');
    final database = diagnostics.section('database');
    final ids = diagnostics.section('ids');
    final agent = diagnostics.section('agent');
    final npcap = diagnostics.section('npcap');
    final ntopng = diagnostics.section('ntopng');
    final legacySnort = diagnostics.section('legacySnort');
    final signalR = diagnostics.section('signalR');
    final runtime = diagnostics.section('runtime');

    return RefreshIndicator(
      onRefresh: () => _load(refresh: true),
      child: ListView(
        physics: const AlwaysScrollableScrollPhysics(),
        padding: const EdgeInsets.fromLTRB(16, 14, 16, 30),
        children: [
          _Header(
            checkedAt: diagnostics.checkedAtUtc,
            refreshing: _refreshing,
            onRefresh: () => unawaited(_load(refresh: true)),
          ),
          if (_error != null) ...[
            const SizedBox(height: 10),
            _InlineNotice(
              message: 'Latest refresh failed: $_error',
              color: AppTheme.warning,
            ),
          ],
          const SizedBox(height: 12),
          _LocalSignalRCard(
            status: widget.hubStatus,
            onReconnect: () => unawaited(widget.onReconnect()),
          ),
          const SizedBox(height: 12),
          _SectionCard(
            title: 'Backend',
            icon: Icons.dns_outlined,
            status: backend['status'],
            initiallyExpanded: true,
            fields: [
              _Field('Status', backend['status']),
              _Field('Version', backend['version']),
              _Field('Environment', backend['environment']),
              _Field('Started', backend['startedAtUtc']),
              _Field(
                'Uptime',
                _formatDuration(backend['uptimeSeconds']),
              ),
              _Field('Database connected', backend['databaseConnected']),
              _Field(
                'Database migration',
                backend['databaseMigrationState'],
              ),
              _Field('Alert service', backend['alertServiceStatus']),
              _Field('SignalR hub available', backend['signalRAvailable']),
              _Field('FCM configured', backend['fcmConfigured']),
              _Field('Message', backend['message']),
            ],
          ),
          const SizedBox(height: 10),
          _SectionCard(
            title: 'Database',
            icon: Icons.storage_outlined,
            status: database['status'],
            fields: [
              _Field('Status', database['status']),
              _Field('Provider', database['provider']),
              _Field('Connected', database['connected']),
              _Field('Migration state', database['migrationState']),
              _Field('Pending migrations', database['pendingMigrationCount']),
              _Field('Applied migrations', database['appliedMigrationCount']),
              _Field('Checked', database['checkedAtUtc']),
              _Field('Error type', database['errorType']),
              _Field('Message', database['message']),
            ],
          ),
          const SizedBox(height: 10),
          _SectionCard(
            title: 'Suricata IDS',
            icon: Icons.security_outlined,
            status: ids['status'],
            fields: [
              _Field('Status', ids['status']),
              _Field('Engine', ids['engine']),
              _Field('Engine version', ids['engineVersion']),
              _Field('Process status', ids['processStatus']),
              _Field('Capture status', ids['captureStatus']),
              _Field('Interface', ids['selectedInterfaceName']),
              _Field('Capture interface', ids['captureInterface']),
              _Field('Packets captured', ids['packetsCaptured']),
              _Field('Capture drops', ids['captureDrops']),
              _Field('Ruleset version', ids['rulesetVersion']),
              _Field('Last alert', ids['lastAlertAtUtc']),
              _Field('Last heartbeat', ids['lastHeartbeatAtUtc']),
              _Field(
                'Heartbeat age',
                _formatDuration(ids['heartbeatAgeSeconds']),
              ),
              _Field('Last engine error', ids['lastEngineError']),
              _Field('Message', ids['message']),
            ],
            footer: diagnostics.sensors.isEmpty
                ? 'No IDS sensor has registered.'
                : null,
            extra: diagnostics.sensors.isEmpty
                ? null
                : Column(
                    children: [
                      for (final sensor in diagnostics.sensors)
                        _SensorTile(sensor: sensor),
                    ],
                  ),
          ),
          const SizedBox(height: 10),
          _SectionCard(
            title: 'Windows Agent',
            icon: Icons.computer_outlined,
            status: agent['status'],
            fields: [
              _Field('Status', agent['status']),
              _Field('Agent version', agent['agentVersion']),
              _Field('Host', agent['hostName']),
              _Field('Sensor', agent['sensorId']),
              _Field('Last heartbeat', agent['lastHeartbeatAtUtc']),
              _Field(
                'Heartbeat age',
                _formatDuration(agent['heartbeatAgeSeconds']),
              ),
              _Field('Pending queue', agent['pendingQueueCount']),
              _Field('Queue capacity', agent['queueCapacity']),
              _Field('Dead letters', agent['deadLetterCount']),
              _Field('Data root', agent['dataRootStatus']),
              _Field('Last delivery error', agent['lastDeliveryError']),
              _Field('Message', agent['message']),
            ],
          ),
          const SizedBox(height: 10),
          _SectionCard(
            title: 'Npcap',
            icon: Icons.lan_outlined,
            status: npcap['status'],
            fields: [
              _Field('Status', npcap['status']),
              _Field('Installed', npcap['installed']),
              _Field('Version', npcap['version']),
              _Field('Driver status', npcap['driverStatus']),
              _Field(
                'Capture provider accessible',
                npcap['captureProviderAccessible'],
              ),
              _Field('Selected adapter', npcap['selectedAdapter']),
              _Field('WinPcap compatible', npcap['winPcapCompatible']),
              _Field('Message', npcap['message']),
            ],
          ),
          const SizedBox(height: 10),
          _SectionCard(
            title: 'ntopng',
            icon: Icons.insights_outlined,
            status: ntopng['status'],
            fields: [
              _Field('Status', ntopng['status']),
              _Field('Reachable', ntopng['reachable']),
              _Field('Authenticated', ntopng['authenticated']),
              _Field('Interface', ntopng['interfaceName']),
              _Field('Active hosts', ntopng['activeHosts']),
              _Field('Active flows', ntopng['activeFlows']),
              _Field('Active protocols', ntopng['activeProtocols']),
              _Field('Last response', ntopng['lastSuccessfulResponseAtUtc']),
              _Field('Message', ntopng['message']),
            ],
          ),
          const SizedBox(height: 10),
          _SectionCard(
            title: 'Legacy Snort ingestion',
            icon: Icons.settings_input_component_outlined,
            status: legacySnort['status'],
            fields: [
              _Field('Status', legacySnort['status']),
              _Field('Enabled', legacySnort['enabled']),
              _Field('Watcher active', legacySnort['watcherActive']),
              _Field('Ingestion state', legacySnort['ingestionState']),
              _Field('Log file configured', legacySnort['logFileConfigured']),
              _Field('Log file', legacySnort['logFileName']),
              _Field('Log file exists', legacySnort['logFileExists']),
              _Field('Last alert', legacySnort['lastLegacyAlertAtUtc']),
              _Field('Last poll', legacySnort['lastPollAtUtc']),
              _Field('Engine state', legacySnort['engineState']),
              _Field('Last error', legacySnort['lastError']),
              _Field('Message', legacySnort['message']),
            ],
          ),
          const SizedBox(height: 10),
          _SectionCard(
            title: 'SignalR',
            icon: Icons.sync_alt_outlined,
            status: signalR['status'],
            fields: [
              _Field('Status', signalR['status']),
              _Field('Server available', signalR['serverAvailable']),
              _Field('Hub path', signalR['hubPath']),
              _Field('Message', signalR['message']),
            ],
          ),
          const SizedBox(height: 10),
          _SectionCard(
            title: 'Runtime',
            icon: Icons.memory_outlined,
            status: runtime['status'],
            fields: [
              _Field('Status', runtime['status']),
              _Field('Host', runtime['hostName']),
              _Field('Operating system', runtime['operatingSystem']),
              _Field('Runtime', runtime['runtimeVersion']),
              _Field('Architecture', runtime['processArchitecture']),
              _Field('Processors', runtime['processorCount']),
              _Field('Backend version', runtime['backendVersion']),
              _Field('Active interface', runtime['activeNetworkInterface']),
              _Field('Data root', runtime['dataRootStatus']),
              _Field('Last restart', runtime['lastRestartAtUtc']),
              _Field('Service health', runtime['serviceHealth']),
              _Field('Message', runtime['lastError']),
            ],
          ),
          const SizedBox(height: 14),
          Text(
            'Diagnostics are read-only and limited to the Developer role. '
            'Secrets, access tokens, connection strings, and raw logs are not returned.',
            style: TextStyle(
              color: AppTheme.subtle,
              fontSize: 10,
              height: 1.45,
            ),
          ),
        ],
      ),
    );
  }
}

class _Header extends StatelessWidget {
  const _Header({
    required this.checkedAt,
    required this.refreshing,
    required this.onRefresh,
  });

  final DateTime? checkedAt;
  final bool refreshing;
  final VoidCallback onRefresh;

  @override
  Widget build(BuildContext context) => Row(
    crossAxisAlignment: CrossAxisAlignment.start,
    children: [
      Container(
        width: 40,
        height: 40,
        alignment: Alignment.center,
        decoration: BoxDecoration(
          color: AppTheme.primary.withValues(alpha: 0.12),
          borderRadius: BorderRadius.circular(12),
        ),
        child: Icon(
          Icons.developer_mode_outlined,
          color: AppTheme.primary,
          size: 22,
        ),
      ),
      const SizedBox(width: 10),
      Expanded(
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Text(
              'Developer diagnostics',
              style: Theme.of(context).textTheme.titleLarge
                  ?.copyWith(fontWeight: FontWeight.w800),
            ),
            const SizedBox(height: 2),
            Text(
              checkedAt == null
                  ? 'Read-only aggregate status'
                  : 'Checked ${_formatDate(checkedAt!)}',
              style: TextStyle(color: AppTheme.muted, fontSize: 10.5),
            ),
          ],
        ),
      ),
      IconButton(
        tooltip: 'Refresh developer diagnostics',
        onPressed: refreshing ? null : onRefresh,
        icon: refreshing
            ? const SizedBox.square(
                dimension: 18,
                child: CircularProgressIndicator(strokeWidth: 2),
              )
            : const Icon(Icons.refresh),
      ),
    ],
  );
}

class _LocalSignalRCard extends StatelessWidget {
  const _LocalSignalRCard({required this.status, required this.onReconnect});

  final AlertHubConnectionStatus status;
  final VoidCallback onReconnect;

  @override
  Widget build(BuildContext context) {
    final label = switch (status) {
      AlertHubConnectionStatus.connected => 'Connected',
      AlertHubConnectionStatus.connecting => 'Connecting',
      AlertHubConnectionStatus.reconnecting => 'Reconnecting',
      AlertHubConnectionStatus.disconnected => 'Disconnected',
    };
    return Card(
      child: Padding(
        padding: const EdgeInsets.fromLTRB(14, 12, 10, 12),
        child: Row(
          children: [
            Icon(
              status == AlertHubConnectionStatus.connected
                  ? Icons.wifi
                  : Icons.wifi_off_outlined,
              color: status == AlertHubConnectionStatus.connected
                  ? AppTheme.success
                  : AppTheme.muted,
              size: 20,
            ),
            const SizedBox(width: 10),
            Expanded(
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  const Text(
                    'This device · live alerts',
                    style: TextStyle(fontWeight: FontWeight.w700, fontSize: 12),
                  ),
                  Text(
                    '$label. Server-side hub mapping is reported separately.',
                    style: TextStyle(
                      color: AppTheme.muted,
                      fontSize: 10.5,
                      height: 1.35,
                    ),
                  ),
                ],
              ),
            ),
            if (status != AlertHubConnectionStatus.connected)
              TextButton(
                onPressed: onReconnect,
                child: const Text('Reconnect'),
              ),
          ],
        ),
      ),
    );
  }
}

class _SectionCard extends StatelessWidget {
  const _SectionCard({
    required this.title,
    required this.icon,
    required this.fields,
    this.status,
    this.initiallyExpanded = false,
    this.footer,
    this.extra,
  });

  final String title;
  final IconData icon;
  final Object? status;
  final List<_Field> fields;
  final bool initiallyExpanded;
  final String? footer;
  final Widget? extra;

  @override
  Widget build(BuildContext context) => Card(
    clipBehavior: Clip.antiAlias,
    child: ExpansionTile(
      initiallyExpanded: initiallyExpanded,
      tilePadding: const EdgeInsets.symmetric(horizontal: 14),
      childrenPadding: const EdgeInsets.fromLTRB(14, 0, 14, 12),
      leading: Icon(icon, size: 20, color: AppTheme.primary),
      title: Text(
        title,
        style: const TextStyle(fontWeight: FontWeight.w700, fontSize: 13),
      ),
      trailing: _StatusChip(status: status),
      children: [
        for (final field in fields)
          if (field.value != null && '${field.value}'.trim().isNotEmpty)
            Padding(
              padding: const EdgeInsets.only(bottom: 6),
              child: Row(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  SizedBox(
                    width: 128,
                    child: Text(
                      field.label,
                      style: TextStyle(
                        color: AppTheme.muted,
                        fontSize: 10.5,
                        height: 1.35,
                      ),
                    ),
                  ),
                  Expanded(
                    child: SelectableText(
                      _formatValue(field.value),
                      style: TextStyle(
                        color: AppTheme.text,
                        fontSize: 11.5,
                        height: 1.35,
                      ),
                    ),
                  ),
                ],
              ),
            ),
        ?extra,
        if (footer != null)
          Padding(
            padding: const EdgeInsets.only(top: 6),
            child: Text(
              footer!,
              style: TextStyle(
                color: AppTheme.subtle,
                fontSize: 10,
                height: 1.4,
              ),
            ),
          ),
      ],
    ),
  );
}

class _SensorTile extends StatelessWidget {
  const _SensorTile({required this.sensor});

  final Map<String, dynamic> sensor;

  @override
  Widget build(BuildContext context) {
    final name =
        '${sensor['name'] ?? sensor['sensorId'] ?? 'Registered sensor'}';
    final status = sensor['status'];
    final details = [
      if (sensor['hostName'] != null) '${sensor['hostName']}',
      if (sensor['engine'] != null) '${sensor['engine']}',
      if (sensor['selectedInterfaceName'] != null)
        '${sensor['selectedInterfaceName']}',
      if (sensor['isOnline'] != null)
        sensor['isOnline'] == true ? 'online' : 'offline',
    ];
    return Padding(
      padding: const EdgeInsets.only(top: 8),
      child: Container(
        padding: const EdgeInsets.all(10),
        decoration: BoxDecoration(
          color: AppTheme.backgroundRaised.withValues(alpha: 0.7),
          borderRadius: BorderRadius.circular(9),
          border: Border.all(color: AppTheme.border),
        ),
        child: Row(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Icon(Icons.sensors, size: 17, color: AppTheme.muted),
            const SizedBox(width: 8),
            Expanded(
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  Text(
                    name,
                    style: const TextStyle(
                      fontWeight: FontWeight.w700,
                      fontSize: 11.5,
                    ),
                  ),
                  Text(
                    details.isEmpty ? 'No sensor details reported.' : details.join(' · '),
                    style: TextStyle(
                      color: AppTheme.muted,
                      fontSize: 10,
                      height: 1.35,
                    ),
                  ),
                ],
              ),
            ),
            _StatusChip(status: status),
          ],
        ),
      ),
    );
  }
}

class _StatusChip extends StatelessWidget {
  const _StatusChip({required this.status});

  final Object? status;

  @override
  Widget build(BuildContext context) {
    final label = status == null || '$status'.trim().isEmpty
        ? 'Unknown'
        : '$status';
    final color = switch (label.toLowerCase()) {
      'healthy' || 'connected' || 'running' || 'ok' => AppTheme.success,
      'degraded' || 'warning' || 'stale' || 'error' || 'offline' =>
        AppTheme.warning,
      'unavailable' || 'disabled' || 'failed' => AppTheme.danger,
      _ => AppTheme.muted,
    };
    return Container(
      padding: const EdgeInsets.symmetric(horizontal: 7, vertical: 3),
      decoration: BoxDecoration(
        color: color.withValues(alpha: 0.09),
        borderRadius: BorderRadius.circular(20),
        border: Border.all(color: color.withValues(alpha: 0.3)),
      ),
      child: Text(
        label,
        style: TextStyle(color: color, fontSize: 9.5, fontWeight: FontWeight.w600),
      ),
    );
  }
}

class _ErrorState extends StatelessWidget {
  const _ErrorState({required this.message, required this.onRetry});

  final String message;
  final VoidCallback onRetry;

  @override
  Widget build(BuildContext context) => ListView(
    padding: const EdgeInsets.all(24),
    children: [
      const SizedBox(height: 30),
      Icon(Icons.cloud_off_outlined, size: 42, color: AppTheme.muted),
      const SizedBox(height: 12),
      Text(
        'Developer diagnostics unavailable',
        textAlign: TextAlign.center,
        style: Theme.of(context).textTheme.titleLarge,
      ),
      const SizedBox(height: 8),
      Text(
        message,
        textAlign: TextAlign.center,
        style: TextStyle(color: AppTheme.muted, height: 1.45),
      ),
      const SizedBox(height: 16),
      Center(
        child: OutlinedButton.icon(
          onPressed: onRetry,
          icon: const Icon(Icons.refresh),
          label: const Text('Retry'),
        ),
      ),
    ],
  );
}

class _InlineNotice extends StatelessWidget {
  const _InlineNotice({required this.message, required this.color});

  final String message;
  final Color color;

  @override
  Widget build(BuildContext context) => Container(
    padding: const EdgeInsets.all(10),
    decoration: BoxDecoration(
      color: color.withValues(alpha: 0.08),
      borderRadius: BorderRadius.circular(9),
      border: Border.all(color: color.withValues(alpha: 0.3)),
    ),
    child: Row(
      children: [
        Icon(Icons.warning_amber_outlined, size: 16, color: color),
        const SizedBox(width: 8),
        Expanded(
          child: Text(
            message,
            style: TextStyle(color: color, fontSize: 10.5, height: 1.35),
          ),
        ),
      ],
    ),
  );
}

class _Field {
  const _Field(this.label, this.value);

  final String label;
  final Object? value;
}

String _formatValue(Object? value) {
  if (value == null) return 'Not Available';
  if (value is bool) return value ? 'Yes' : 'No';
  if (value is num) return '$value';
  final text = '$value'.trim();
  return text.isEmpty ? 'Not Available' : text;
}

String _formatDate(DateTime value) {
  final local = value.toLocal();
  String two(int number) => number.toString().padLeft(2, '0');
  return '${local.year}-${two(local.month)}-${two(local.day)} '
      '${two(local.hour)}:${two(local.minute)}';
}

String? _formatDuration(Object? value) {
  if (value is! num) return null;
  final seconds = value.toInt();
  if (seconds < 60) return '${seconds}s';
  final minutes = seconds ~/ 60;
  if (minutes < 60) return '${minutes}m ${seconds % 60}s';
  final hours = minutes ~/ 60;
  return '${hours}h ${minutes % 60}m';
}
