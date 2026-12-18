import 'dart:async';

import 'package:flutter/material.dart';
import 'package:go_router/go_router.dart';

import '../../../app/config/app_config.dart';
import '../../../core/auth/session_controller.dart';
import '../../../core/network/alert_hub_service.dart';
import '../../../core/network/api_client.dart';
import '../../../core/network/server_connection.dart';
import '../../../core/theme/app_theme.dart';
import '../../../core/theme/theme_controller.dart';
import '../../../core/widgets/net_sentinel_logo.dart';
import '../../../core/widgets/server_connection_editor.dart';
import '../../alerts/presentation/snort_alerts_page.dart';
import '../../analyze/presentation/analyze_page.dart';
import '../../analyze/services/analyze_api_service.dart';
import '../../assistant/presentation/assistant_page.dart';
import '../../assistant/presentation/assistant_sheet.dart';
import '../../assistant/services/assistant_api_service.dart';
import '../../assistant/widgets/assistant_mascot.dart';
import '../../dashboard/presentation/dashboard_screen.dart';
import '../../dashboard/widgets/live_traffic_icon.dart';
import '../../developer/presentation/developer_diagnostics_page.dart';
import '../../home/presentation/home_screen.dart';
import '../../home/settings/home_gauge_settings.dart';
import '../../profile/presentation/profile_page.dart';
import '../../shared/presentation/api_resource_screen.dart';
import '../../traffic/models/traffic_summary.dart';
import '../../traffic/services/traffic_api_service.dart';
import '../../traffic/utils/format.dart';

class WorkspaceShell extends StatefulWidget {
  const WorkspaceShell({
    super.key,
    required this.session,
    required this.api,
    required this.alertHub,
    required this.trafficApi,
    required this.analyzeApi,
    required this.assistantApi,
    required this.themeController,
    this.serverConnection,
    this.gaugeSettings,
  });

  final SessionController session;
  final ApiClient api;
  final AlertHubService alertHub;
  final TrafficApiService trafficApi;
  final AnalyzeApiService analyzeApi;
  final AssistantApiService assistantApi;
  final ThemeController themeController;
  final ServerConnectionController? serverConnection;
  final HomeGaugeSettings? gaugeSettings;

  @override
  State<WorkspaceShell> createState() => _WorkspaceShellState();
}

class _WorkspaceShellState extends State<WorkspaceShell> {
  static const _mainDestinations = ['Home', 'Analyze', 'Alerts', 'More'];
  static const _mobileDestinations = ['Home', 'Analyze', 'Alerts', 'More'];
  static const _icons = <String, IconData>{
    'Home': Icons.home_outlined,
    'Analyze': Icons.radar,
    'Alerts': Icons.warning_amber_outlined,
    'Blocked IPs': Icons.block_outlined,
    'Audit': Icons.history,
    'More': Icons.more_horiz,
    'Profile': Icons.person_outline,
    'Settings': Icons.settings_outlined,
  };

  String _active = 'Home';
  final AssistantConversation _assistantConversation = AssistantConversation();
  StreamSubscription<AlertHubConnectionStatus>? _statusSubscription;
  AlertHubConnectionStatus _hubStatus = AlertHubConnectionStatus.disconnected;

  @override
  void initState() {
    super.initState();
    _hubStatus = widget.alertHub.status;
    _statusSubscription = widget.alertHub.statuses.listen((status) {
      if (mounted && status != _hubStatus) {
        setState(() => _hubStatus = status);
      }
    });
  }

  @override
  void dispose() {
    _statusSubscription?.cancel();
    super.dispose();
  }

  void _select(String destination) => setState(() => _active = destination);

  /// Header destinations open as full-screen routes, not shell tabs. The
  /// fallback keeps the widget usable when it is embedded without a router
  /// (tests and previews).
  void _openDestination(String destination, String path) {
    final router = GoRouter.maybeOf(context);
    if (router == null) {
      _select(destination);
    } else {
      router.push(path);
    }
  }

  Widget _liveMonitoring() => DashboardScreen(
    trafficApi: widget.trafficApi,
    api: widget.api,
    canManage: _canManage,
    showDiagnostics: _isDeveloper,
    onOpenHosts: () => context.push('/traffic/hosts'),
    onOpenFlows: () => context.push('/traffic/flows'),
    onOpenHost: (ip) =>
        context.push('/traffic/hosts?q=${Uri.encodeQueryComponent(ip)}'),
    onOpenFlow: (flow) {
      final query = <String, String>{
        if (flow.sourceIp != null) 'sourceIp': flow.sourceIp!,
        if (flow.destinationIp != null) 'destinationIp': flow.destinationIp!,
        if (flow.sourcePort != null) 'sourcePort': '${flow.sourcePort}',
        if (flow.destinationPort != null)
          'destinationPort': '${flow.destinationPort}',
      };
      context.push(
        Uri(path: '/traffic/flows', queryParameters: query).toString(),
      );
    },
  );

  void _confirmLogout() => unawaited(_logoutAfterConfirmation());

  Future<void> _logoutAfterConfirmation() async {
    final confirmed = await showDialog<bool>(
      context: context,
      builder: (dialogContext) => AlertDialog(
        title: const Text('Sign out?'),
        content: const Text(
          'Locally stored session tokens will be removed from this device.',
        ),
        actions: [
          TextButton(
            onPressed: () => Navigator.pop(dialogContext, false),
            child: const Text('Cancel'),
          ),
          FilledButton(
            onPressed: () => Navigator.pop(dialogContext, true),
            child: const Text('Sign out'),
          ),
        ],
      ),
    );
    if (confirmed == true) await widget.session.logout();
  }

  bool _hasRole(String role) {
    final user = widget.session.user;
    final roles = user?['roles'];
    return user?['role'] == role ||
        (roles is List && roles.any((value) => value == role));
  }

  bool get _canManage => _hasRole('Admin') || _hasRole('SecurityAnalyst');

  bool get _isDeveloper => _hasRole('Developer');

  Widget _page() {
    return switch (_active) {
      'Home' => HomeScreen(
        trafficApi: widget.trafficApi,
        api: widget.api,
        alerts: widget.alertHub.alerts,
        showDiagnostics: _isDeveloper,
        onOpenAlerts: () => _select('Alerts'),
        gaugeSettings: widget.gaugeSettings,
      ),
      'Live monitoring' => _liveMonitoring(),
      'Alerts' => SnortAlertsPage(
        api: widget.api,
        alerts: widget.alertHub.alerts,
        canManage: _canManage,
        showDiagnostics: _isDeveloper,
      ),
      'Analyze' => AnalyzePage(
        service: widget.analyzeApi,
        canManage: _canManage,
        hubStatus: _hubStatus,
        onReconnectHub: () => unawaited(widget.alertHub.reconnect()),
        showDiagnostics: _isDeveloper,
      ),
      'Blocked IPs' => _resource(
        'Blocked IPs',
        '/api/v1/blocked-ips',
        ResourceCategory.blockedIps,
      ),
      'Audit' =>
        _canManage
            ? _resource(
                'Audit Log',
                '/api/v1/auditlogs',
                ResourceCategory.audit,
              )
            : const _AccessDenied(
                title: 'Audit Log',
                message: 'Audit history is limited to administrators and security analysts.',
              ),
      'Developer diagnostics' =>
        _isDeveloper
            ? DeveloperDiagnosticsPage(
                api: widget.api,
                hubStatus: _hubStatus,
                onReconnect: widget.alertHub.reconnect,
              )
            : const _AccessDenied(
                title: 'Developer diagnostics',
                message: 'Diagnostics are limited to accounts with the Developer role.',
              ),
      'Profile' => ProfilePage(
        session: widget.session,
        onLogout: _confirmLogout,
      ),
      'Settings' => _SettingsPage(
        onLogout: _confirmLogout,
        apiBaseUrl: widget.api.baseUrl,
        showTechnicalInfo: _isDeveloper,
        themeController: widget.themeController,
        trafficApi: widget.trafficApi,
        serverConnection: widget.serverConnection,
        gaugeSettings: widget.gaugeSettings,
      ),
      _ => _MorePage(
        canViewAudit: _canManage,
        isDeveloper: _isDeveloper,
        onSelect: _select,
        onLogout: _confirmLogout,
      ),
    };
  }

  Widget _resource(String title, String endpoint, ResourceCategory category) =>
      ApiResourceScreen(
        api: widget.api,
        title: title,
        endpoint: endpoint,
        category: category,
        canManage: _canManage,
        showTechnicalDetails: _isDeveloper,
      );

  int get _selectedMainIndex {
    final index = _mainDestinations.indexOf(_active);
    return index < 0 ? _mainDestinations.length - 1 : index;
  }

  int get _selectedMobileIndex {
    final index = _mobileDestinations.indexOf(_active);
    return index < 0 ? _mobileDestinations.length - 1 : index;
  }

  /// A slim in-flow strip, shown only while SignalR is connecting or
  /// reconnecting. It disappears completely once live alerts are connected.
  Widget _connectionStrip() {
    final label = switch (_hubStatus) {
      AlertHubConnectionStatus.connecting => 'Connecting Live Alerts…',
      AlertHubConnectionStatus.reconnecting => 'Reconnecting Live Alerts…',
      _ => null,
    };
    if (label == null) return const SizedBox.shrink();

    return Container(
      key: const ValueKey('connection-strip'),
      width: double.infinity,
      padding: const EdgeInsets.symmetric(horizontal: 16, vertical: 4),
      color: AppTheme.primary.withValues(alpha: 0.08),
      child: Row(
        mainAxisAlignment: MainAxisAlignment.center,
        children: [
          SizedBox.square(
            dimension: 10,
            child: CircularProgressIndicator(
              strokeWidth: 1.4,
              color: AppTheme.primary,
            ),
          ),
          const SizedBox(width: 7),
          Text(
            label,
            style: TextStyle(
              color: AppTheme.primary,
              fontSize: 10,
              fontWeight: FontWeight.w600,
              letterSpacing: 0.1,
            ),
          ),
        ],
      ),
    );
  }

  @override
  Widget build(BuildContext context) {
    final wide = MediaQuery.sizeOf(context).width >= 840;
    final safeBottom = MediaQuery.paddingOf(context).bottom;
    final launcherBottom = wide ? 18 + safeBottom : 78 + safeBottom;
    final content = Column(
      children: [
        Expanded(
          child: Align(
            alignment: Alignment.topCenter,
            child: ConstrainedBox(
              constraints: const BoxConstraints(maxWidth: 1240),
              child: AnimatedSwitcher(
                duration: const Duration(milliseconds: 220),
                switchInCurve: Curves.easeOutCubic,
                switchOutCurve: Curves.easeInCubic,
                child: KeyedSubtree(key: ValueKey(_active), child: _page()),
              ),
            ),
          ),
        ),
        if (!wide)
          NavigationBar(
            selectedIndex: _selectedMobileIndex,
            onDestinationSelected: (index) =>
                _select(_mobileDestinations[index]),
            destinations: [
              for (final label in _mobileDestinations)
                NavigationDestination(icon: Icon(_icons[label]), label: label),
            ],
          ),
      ],
    );

    return Scaffold(
      appBar: AppBar(
        leading: const Padding(
          padding: EdgeInsets.only(left: 16),
          child: NetSentinelLogo(width: 32),
        ),
        title: const Text('NetSentinel'),
        actions: [
          IconButton(
            tooltip: 'Live Monitoring',
            onPressed: () =>
                _openDestination('Live monitoring', '/live-monitoring'),
            icon: const LiveTrafficIcon(size: 22),
          ),
          IconButton(
            tooltip: 'Profile',
            onPressed: () => _select('Profile'),
            icon: CircleAvatar(
              radius: 17,
              backgroundColor: AppTheme.primary.withValues(alpha: 0.14),
              child: Icon(
                Icons.person_outline,
                color: AppTheme.primary,
                size: 19,
              ),
            ),
          ),
          const SizedBox(width: 8),
        ],
      ),
      body: Stack(
        children: [
          Column(
            children: [
              _connectionStrip(),
              Expanded(
                child: wide
                    ? Row(
                        children: [
                          NavigationRail(
                            selectedIndex: _selectedMainIndex,
                            onDestinationSelected: (index) =>
                                _select(_mainDestinations[index]),
                            labelType: NavigationRailLabelType.all,
                            destinations: [
                              for (final label in _mainDestinations)
                                NavigationRailDestination(
                                  icon: Icon(_icons[label]),
                                  label: Text(label),
                                ),
                            ],
                          ),
                          VerticalDivider(width: 1, color: AppTheme.border),
                          Expanded(child: content),
                        ],
                      )
                    : content,
              ),
            ],
          ),
          Positioned(
            right: 18,
            bottom: launcherBottom,
            child: AssistantMascotButton(
              onTap: () => unawaited(
                openAssistantSheet(
                  context,
                  service: widget.assistantApi,
                  conversation: _assistantConversation,
                ),
              ),
            ),
          ),
        ],
      ),
    );
  }
}

class _AccessDenied extends StatelessWidget {
  const _AccessDenied({required this.title, required this.message});

  final String title;
  final String message;

  @override
  Widget build(BuildContext context) => ListView(
    padding: const EdgeInsets.fromLTRB(20, 16, 20, 28),
    children: [
      Text(title, style: Theme.of(context).textTheme.headlineSmall),
      const SizedBox(height: 24),
      Row(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Icon(Icons.lock_outline, size: 19, color: AppTheme.muted),
          const SizedBox(width: 12),
          Expanded(
            child: Text(
              message,
              style: TextStyle(color: AppTheme.muted, fontSize: 12),
            ),
          ),
        ],
      ),
    ],
  );
}

class _MorePage extends StatelessWidget {
  const _MorePage({
    required this.canViewAudit,
    required this.isDeveloper,
    required this.onSelect,
    required this.onLogout,
  });

  final bool canViewAudit;
  final bool isDeveloper;
  final ValueChanged<String> onSelect;
  final VoidCallback onLogout;

  @override
  Widget build(BuildContext context) {
    final items = <(String, IconData)>[
      ('Blocked IPs', Icons.block_outlined),
      if (canViewAudit) ('Audit', Icons.history),
      if (isDeveloper) ('Developer diagnostics', Icons.developer_mode_outlined),
      ('Profile', Icons.person_outline),
      ('Settings', Icons.settings_outlined),
    ];

    return ListView(
      padding: const EdgeInsets.fromLTRB(20, 16, 20, 28),
      children: [
        for (var index = 0; index < items.length; index++) ...[
          ListTile(
            contentPadding: const EdgeInsets.symmetric(horizontal: 4),
            leading: Icon(items[index].$2, size: 19, color: AppTheme.muted),
            title: Text(items[index].$1),
            trailing: const Icon(Icons.chevron_right, size: 17),
            onTap: () => onSelect(items[index].$1),
          ),
          if (index < items.length - 1) const Divider(indent: 36),
        ],
        const SizedBox(height: 22),
        OutlinedButton.icon(
          onPressed: onLogout,
          icon: const Icon(Icons.logout, size: 18),
          label: const Text('Sign out'),
        ),
      ],
    );
  }
}

class _SettingsPage extends StatelessWidget {
  const _SettingsPage({
    required this.onLogout,
    required this.apiBaseUrl,
    required this.showTechnicalInfo,
    required this.themeController,
    required this.trafficApi,
    this.serverConnection,
    this.gaugeSettings,
  });

  final VoidCallback onLogout;
  final String apiBaseUrl;
  final bool showTechnicalInfo;
  final ThemeController themeController;
  final TrafficApiService trafficApi;
  final ServerConnectionController? serverConnection;
  final HomeGaugeSettings? gaugeSettings;

  @override
  Widget build(BuildContext context) => ListView(
    padding: const EdgeInsets.fromLTRB(20, 12, 20, 28),
    children: [
      if (serverConnection != null) ...[
        _sectionLabel('Server Connection'),
        AnimatedBuilder(
          animation: serverConnection!,
          builder: (context, _) => Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              Text(
                serverConnection!.baseUrl.isEmpty
                    ? 'Not configured'
                    : serverConnection!.baseUrl,
                maxLines: 1,
                overflow: TextOverflow.ellipsis,
                style: TextStyle(color: AppTheme.muted, fontSize: 12),
              ),
              const SizedBox(height: 12),
              ServerConnectionEditor(
                controller: serverConnection!,
                showCurrentAddress: false,
              ),
            ],
          ),
        ),
        const Divider(height: 28),
      ],
      if (gaugeSettings != null) ...[
        _sectionLabel('Gauge Display', subtitle: 'Main dial metric'),
        _GaugeDisplaySettings(settings: gaugeSettings!, trafficApi: trafficApi),
        const Divider(height: 28),
      ],
      _sectionLabel('Appearance'),
      AnimatedBuilder(
        animation: themeController,
        builder: (context, _) => SwitchListTile(
          contentPadding: EdgeInsets.zero,
          secondary: Icon(
            themeController.isDark
                ? Icons.dark_mode_outlined
                : Icons.light_mode_outlined,
            size: 19,
          ),
          title: const Text('Dark mode'),
          value: themeController.isDark,
          onChanged: (value) => unawaited(themeController.setDark(value)),
        ),
      ),
      if (showTechnicalInfo) ...[
        const Divider(height: 20),
        ListTile(
          contentPadding: EdgeInsets.zero,
          title: const Text('Backend API'),
          subtitle: SelectableText(
            apiBaseUrl.isEmpty ? 'Not configured' : apiBaseUrl,
          ),
          leading: const Icon(Icons.dns_outlined, size: 19),
        ),
        const Divider(height: 20),
        ListTile(
          contentPadding: EdgeInsets.zero,
          title: const Text('Environment'),
          subtitle: Text(AppConfig.environment),
          leading: const Icon(Icons.tune_outlined, size: 19),
        ),
      ],
      const Divider(height: 20),
      const ListTile(
        contentPadding: EdgeInsets.zero,
        title: Text('NetSentinel'),
        leading: Icon(Icons.shield_outlined, size: 19),
        trailing: Text('v1.0.0'),
      ),
      const SizedBox(height: 22),
      OutlinedButton.icon(
        onPressed: onLogout,
        icon: const Icon(Icons.logout, size: 18),
        label: const Text('Sign out'),
      ),
    ],
  );

  Widget _sectionLabel(String label, {String? subtitle}) => Padding(
    padding: const EdgeInsets.only(bottom: 10),
    child: Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        Text(
          label,
          style: TextStyle(
            color: AppTheme.muted,
            fontSize: 11,
            fontWeight: FontWeight.w700,
            letterSpacing: 0.6,
          ),
        ),
        if (subtitle != null) ...[
          const SizedBox(height: 2),
          Text(
            subtitle,
            style: TextStyle(color: AppTheme.subtle, fontSize: 10.5),
          ),
        ],
      ],
    ),
  );
}

/// Frameless Gauge Display rows. Each row previews the latest real summary
/// value; if that source is unavailable the preview deliberately shows a dash.
class _GaugeDisplaySettings extends StatefulWidget {
  const _GaugeDisplaySettings({
    required this.settings,
    required this.trafficApi,
  });

  final HomeGaugeSettings settings;
  final TrafficApiService trafficApi;

  @override
  State<_GaugeDisplaySettings> createState() => _GaugeDisplaySettingsState();
}

class _GaugeDisplaySettingsState extends State<_GaugeDisplaySettings> {
  TrafficSummary? _summary;
  bool _loading = true;
  bool _disposed = false;

  @override
  void initState() {
    super.initState();
    unawaited(_loadPreview());
  }

  @override
  void dispose() {
    _disposed = true;
    super.dispose();
  }

  Future<void> _loadPreview() async {
    try {
      final summary = await widget.trafficApi.getSummary();
      if (!_disposed && mounted) {
        setState(() {
          _summary = summary;
          _loading = false;
        });
      }
    } on Exception {
      if (!_disposed && mounted) setState(() => _loading = false);
    }
  }

  double? _value(HomeGaugeMetric metric) {
    final summary = _summary;
    if (summary == null) return null;
    return switch (metric) {
      HomeGaugeMetric.totalThroughput =>
        summary.incomingBitsPerSecond == null &&
                summary.outgoingBitsPerSecond == null
            ? null
            : (summary.incomingBitsPerSecond ?? 0) +
                  (summary.outgoingBitsPerSecond ?? 0),
      HomeGaugeMetric.incomingThroughput => summary.incomingBitsPerSecond,
      HomeGaugeMetric.outgoingThroughput => summary.outgoingBitsPerSecond,
      HomeGaugeMetric.totalBytes => summary.totalBytes?.toDouble(),
    };
  }

  String _preview(HomeGaugeMetric metric) {
    final value = _value(metric);
    if (value == null) return '—';
    return metric.isRate ? formatRate(value) : formatBytes(value);
  }

  @override
  Widget build(BuildContext context) {
    return AnimatedBuilder(
      animation: widget.settings,
      builder: (context, _) => Column(
        children: [
          if (_loading && _summary == null)
            Align(
              alignment: Alignment.centerLeft,
              child: Padding(
                padding: const EdgeInsets.only(bottom: 6),
                child: Text(
                  'Loading the latest live preview…',
                  style: TextStyle(color: AppTheme.subtle, fontSize: 10),
                ),
              ),
            ),
          for (final metric in HomeGaugeMetric.values)
            _GaugeDisplayRow(
              metric: metric,
              selected: widget.settings.metric == metric,
              preview: _preview(metric),
              onTap: () => unawaited(widget.settings.setMetric(metric)),
            ),
        ],
      ),
    );
  }
}

class _GaugeDisplayRow extends StatelessWidget {
  const _GaugeDisplayRow({
    required this.metric,
    required this.selected,
    required this.preview,
    required this.onTap,
  });

  final HomeGaugeMetric metric;
  final bool selected;
  final String preview;
  final VoidCallback onTap;

  @override
  Widget build(BuildContext context) {
    final accent = selected ? AppTheme.accent : AppTheme.muted;
    return InkWell(
      onTap: onTap,
      child: Container(
        padding: const EdgeInsets.symmetric(vertical: 14),
        decoration: BoxDecoration(
          border: Border(bottom: BorderSide(color: AppTheme.hairline)),
        ),
        child: Row(
          children: [
            Icon(metric.icon, size: 19, color: accent),
            const SizedBox(width: 12),
            Expanded(
              child: Text.rich(
                TextSpan(
                  text: metric.label,
                  style: TextStyle(
                    color: selected ? AppTheme.text : AppTheme.muted,
                    fontSize: 13,
                    fontWeight: FontWeight.w600,
                  ),
                  children: [
                    TextSpan(
                      text: ' (${metric.unit})',
                      style: TextStyle(
                        color: AppTheme.muted,
                        fontSize: 11,
                        fontWeight: FontWeight.w400,
                      ),
                    ),
                  ],
                ),
                maxLines: 1,
                overflow: TextOverflow.ellipsis,
              ),
            ),
            const SizedBox(width: 10),
            Text(
              preview,
              style: TextStyle(
                color: selected ? AppTheme.accent : AppTheme.muted,
                fontSize: 12.5,
                fontWeight: FontWeight.w700,
                fontFeatures: const [FontFeature.tabularFigures()],
              ),
            ),
            const SizedBox(width: 12),
            AnimatedContainer(
              duration: const Duration(milliseconds: 180),
              width: 16,
              height: 16,
              decoration: BoxDecoration(
                shape: BoxShape.circle,
                border: Border.all(
                  color: selected ? AppTheme.accent : AppTheme.borderStrong,
                  width: 1.5,
                ),
              ),
              child: selected
                  ? Center(
                      child: Container(
                        width: 8,
                        height: 8,
                        decoration: BoxDecoration(
                          color: AppTheme.accent,
                          shape: BoxShape.circle,
                        ),
                      ),
                    )
                  : null,
            ),
          ],
        ),
      ),
    );
  }
}
