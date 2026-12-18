import 'dart:async';

import 'package:flutter/material.dart';
import 'package:fl_chart/fl_chart.dart';

import '../../core/network/alert_hub_service.dart';
import '../../core/network/api_client.dart';
import '../../core/theme/app_theme.dart';

class DashboardPage extends StatefulWidget {
  const DashboardPage({super.key, this.api, this.alertHub});

  final ApiClient? api;
  final AlertHubService? alertHub;

  @override
  State<DashboardPage> createState() => _DashboardPageState();
}

class _DashboardPageState extends State<DashboardPage> {
  StreamSubscription<Map<String, dynamic>>? _alertSubscription;
  final List<Map<String, dynamic>> _liveFeed = [];

  int _totalAlerts = 1284;
  int _criticalAlerts = 37;
  int _devicesCount = 42;
  int _blockedCount = 18;
  bool _isLoading = false;

  @override
  void initState() {
    super.initState();
    _loadStats();
    _setupSignalR();
  }

  void _setupSignalR() {
    if (widget.alertHub != null) {
      _alertSubscription = widget.alertHub!.alerts.listen((alert) {
        if (!mounted) return;
        setState(() {
          _liveFeed.insert(0, {
            'sev': (alert['severity'] ?? 'HIGH').toString().toUpperCase(),
            'rule': alert['signature'] ?? alert['message'] ?? 'Network Anomaly',
            'src': alert['sourceIp'] ?? alert['srcIp'] ?? '10.0.0.x',
            'dst': alert['destinationIp'] ?? alert['destIp'] ?? '10.0.0.1',
            'time': 'Just now',
          });
          _totalAlerts++;
          if ((alert['severity'] ?? '').toString().toUpperCase() ==
              'CRITICAL') {
            _criticalAlerts++;
          }
          if (_liveFeed.length > 20) _liveFeed.removeLast();
        });
      });
    }
  }

  Future<void> _loadStats() async {
    if (widget.api == null) return;
    setState(() => _isLoading = true);
    try {
      final futures = await Future.wait([
        widget.api!
            .get('/api/v1/alerts?page=1&pageSize=1')
            .catchError((_) => null),
        widget.api!.get('/api/v1/devices').catchError((_) => null),
        widget.api!.get('/api/v1/blocked-ips').catchError((_) => null),
      ]);

      if (!mounted) return;

      final alertsRes = futures[0];
      final devicesRes = futures[1];
      final blockedRes = futures[2];

      setState(() {
        if (alertsRes is Map<String, dynamic> &&
            alertsRes.containsKey('totalCount')) {
          _totalAlerts = (alertsRes['totalCount'] as num).toInt();
        } else if (alertsRes is List) {
          _totalAlerts = alertsRes.length;
        }

        if (devicesRes is List) {
          _devicesCount = devicesRes.length;
        } else if (devicesRes is Map<String, dynamic> &&
            devicesRes['items'] is List) {
          _devicesCount = (devicesRes['items'] as List).length;
        }

        if (blockedRes is List) {
          _blockedCount = blockedRes.length;
        } else if (blockedRes is Map<String, dynamic> &&
            blockedRes['items'] is List) {
          _blockedCount = (blockedRes['items'] as List).length;
        }
      });
    } catch (_) {
      // Keep existing default counts on network error
    } finally {
      if (mounted) setState(() => _isLoading = false);
    }
  }

  @override
  void dispose() {
    _alertSubscription?.cancel();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      backgroundColor: AppColors.bg,
      appBar: AppBar(
        backgroundColor: AppColors.bg,
        elevation: 0,
        title: Row(
          children: [
            Container(
              width: 32,
              height: 32,
              decoration: BoxDecoration(
                shape: BoxShape.circle,
                gradient: LinearGradient(
                  colors: [AppColors.primary, AppColors.secondary],
                ),
              ),
              child: const Icon(Icons.shield, color: Colors.white, size: 18),
            ),
            const SizedBox(width: 10),
            Text(
              'NetSentinel',
              style: TextStyle(
                fontSize: 18,
                fontWeight: FontWeight.bold,
                color: AppColors.text,
              ),
            ),
          ],
        ),
        actions: [
          Stack(
            children: [
              IconButton(
                icon: Icon(
                  Icons.notifications_outlined,
                  color: AppColors.text,
                ),
                onPressed: () {},
              ),
              Positioned(
                top: 8,
                right: 8,
                child: Container(
                  width: 16,
                  height: 16,
                  decoration: BoxDecoration(
                    color: AppColors.critical,
                    shape: BoxShape.circle,
                  ),
                  child: const Center(
                    child: Text(
                      '3',
                      style: TextStyle(
                        fontSize: 9,
                        fontWeight: FontWeight.bold,
                        color: Colors.white,
                      ),
                    ),
                  ),
                ),
              ),
            ],
          ),
          const SizedBox(width: 8),
        ],
      ),
      body: Column(
        children: [
          if (_isLoading)
            LinearProgressIndicator(
              minHeight: 2,
              backgroundColor: AppColors.surface,
              color: AppColors.primary,
            ),
          Expanded(
            child: RefreshIndicator(
              onRefresh: _loadStats,
              color: AppColors.primary,
              backgroundColor: AppColors.surface,
              child: SingleChildScrollView(
                physics: const AlwaysScrollableScrollPhysics(),
                padding: const EdgeInsets.all(16),
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    Text(
                      'Security dashboard',
                      style: TextStyle(
                        fontSize: 22,
                        fontWeight: FontWeight.bold,
                        color: AppColors.text,
                      ),
                    ),
                    const SizedBox(height: 4),
                    Text(
                      'Real-time network security status',
                      style: TextStyle(
                        fontSize: 12,
                        color: AppColors.textMuted,
                      ),
                    ),
                    const SizedBox(height: 16),

                    // KPI Grid 2x2
                    GridView.count(
                      crossAxisCount: 2,
                      shrinkWrap: true,
                      physics: const NeverScrollableScrollPhysics(),
                      mainAxisSpacing: 12,
                      crossAxisSpacing: 12,
                      childAspectRatio: 1.4,
                      children: [
                        _KpiCard(
                          title: 'Total Alerts',
                          value: _totalAlerts.toString(),
                          icon: Icons.warning_amber,
                          color: AppColors.primary,
                        ),
                        _KpiCard(
                          title: 'Critical',
                          value: _criticalAlerts.toString(),
                          icon: Icons.dangerous,
                          color: AppColors.critical,
                        ),
                        _KpiCard(
                          title: 'Devices',
                          value: _devicesCount.toString(),
                          icon: Icons.devices,
                          color: AppColors.success,
                        ),
                        _KpiCard(
                          title: 'Blocked',
                          value: _blockedCount.toString(),
                          icon: Icons.block,
                          color: AppColors.warning,
                        ),
                      ],
                    ),
                    const SizedBox(height: 16),

                    // Trend Chart
                    _SectionCard(
                      title: 'Attack Trend (24h)',
                      child: SizedBox(height: 180, child: _TrendChart()),
                    ),
                    const SizedBox(height: 16),

                    // Donut
                    _SectionCard(
                      title: 'Severity Distribution',
                      child: SizedBox(height: 180, child: _DonutChart()),
                    ),
                    const SizedBox(height: 16),

                    // Live Feed
                    _SectionCard(
                      titleWidget: Row(
                        children: [
                          Container(
                            width: 8,
                            height: 8,
                            decoration: BoxDecoration(
                              color: AppColors.success,
                              shape: BoxShape.circle,
                              boxShadow: [
                                BoxShadow(
                                  color: AppColors.success.withValues(
                                    alpha: 0.6,
                                  ),
                                  blurRadius: 8,
                                ),
                              ],
                            ),
                          ),
                          const SizedBox(width: 8),
                          Text(
                            'Live Feed',
                            style: TextStyle(
                              fontSize: 15,
                              fontWeight: FontWeight.bold,
                              color: AppColors.text,
                            ),
                          ),
                          const Spacer(),
                          Text(
                            'SignalR',
                            style: TextStyle(
                              fontSize: 11,
                              color: AppColors.textMuted,
                            ),
                          ),
                        ],
                      ),
                      child: Column(
                        children: _liveFeed.isNotEmpty
                            ? _liveFeed
                                  .map(
                                    (f) => _FeedItem(
                                      sev: f['sev']!,
                                      rule: f['rule']!,
                                      src: f['src']!,
                                      dst: f['dst']!,
                                      time: f['time']!,
                                    ),
                                  )
                                  .toList()
                            : const [
                                _FeedItem(
                                  sev: 'CRITICAL',
                                  rule: 'ET SCAN Potential VNC Scan',
                                  src: '45.33.12.98',
                                  dst: '10.0.0.42',
                                  time: '2s ago',
                                ),
                                _FeedItem(
                                  sev: 'HIGH',
                                  rule: 'SSH Brute Force Attempt',
                                  src: '91.22.44.10',
                                  dst: '10.0.0.15',
                                  time: '8s ago',
                                ),
                                _FeedItem(
                                  sev: 'MEDIUM',
                                  rule: 'Port Scan Detected',
                                  src: '10.0.0.55',
                                  dst: '10.0.0.20',
                                  time: '15s ago',
                                ),
                              ],
                      ),
                    ),
                    const SizedBox(height: 24),
                  ],
                ),
              ),
            ),
          ),
        ],
      ),
    );
  }
}

// ===== Widgets =====

class _KpiCard extends StatelessWidget {
  final String title, value;
  final IconData icon;
  final Color color;
  const _KpiCard({
    required this.title,
    required this.value,
    required this.icon,
    required this.color,
  });

  @override
  Widget build(BuildContext context) => Container(
    padding: const EdgeInsets.all(14),
    decoration: BoxDecoration(
      borderRadius: BorderRadius.circular(14),
      border: Border.all(color: AppColors.border),
      gradient: LinearGradient(
        begin: Alignment.topLeft,
        end: Alignment.bottomRight,
        colors: [color.withValues(alpha: 0.15), AppColors.surface],
      ),
    ),
    child: Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      mainAxisAlignment: MainAxisAlignment.spaceBetween,
      children: [
        Container(
          padding: const EdgeInsets.all(8),
          decoration: BoxDecoration(
            color: color.withValues(alpha: 0.2),
            borderRadius: BorderRadius.circular(10),
          ),
          child: Icon(icon, color: color, size: 18),
        ),
        Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Text(
              value,
              style: TextStyle(
                fontSize: 24,
                fontWeight: FontWeight.bold,
                color: AppColors.text,
              ),
            ),
            Text(
              title,
              style: TextStyle(fontSize: 11, color: AppColors.textMuted),
            ),
          ],
        ),
      ],
    ),
  );
}

class _SectionCard extends StatelessWidget {
  final String? title;
  final Widget? titleWidget;
  final Widget child;
  const _SectionCard({this.title, this.titleWidget, required this.child});

  @override
  Widget build(BuildContext context) => Container(
    padding: const EdgeInsets.all(16),
    decoration: BoxDecoration(
      color: AppColors.surface,
      borderRadius: BorderRadius.circular(14),
      border: Border.all(color: AppColors.border),
    ),
    child: Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        titleWidget ??
            Text(
              title ?? '',
              style: TextStyle(
                fontSize: 15,
                fontWeight: FontWeight.bold,
                color: AppColors.text,
              ),
            ),
        const SizedBox(height: 12),
        child,
      ],
    ),
  );
}

class _TrendChart extends StatelessWidget {
  @override
  Widget build(BuildContext context) {
    final spots = [12.0, 18.0, 15.0, 25.0, 22.0, 35.0, 30.0, 45.0];
    return LineChart(
      LineChartData(
        gridData: FlGridData(
          show: true,
          drawVerticalLine: false,
          getDrawingHorizontalLine: (_) =>
              FlLine(color: AppColors.border, strokeWidth: 1),
        ),
        titlesData: FlTitlesData(
          leftTitles: const AxisTitles(
            sideTitles: SideTitles(showTitles: false),
          ),
          rightTitles: const AxisTitles(
            sideTitles: SideTitles(showTitles: false),
          ),
          topTitles: const AxisTitles(
            sideTitles: SideTitles(showTitles: false),
          ),
          bottomTitles: AxisTitles(
            sideTitles: SideTitles(
              showTitles: true,
              interval: 2,
              getTitlesWidget: (v, _) => Text(
                '${v.toInt()}h',
                style: TextStyle(color: AppColors.textMuted, fontSize: 9),
              ),
            ),
          ),
        ),
        borderData: FlBorderData(show: false),
        lineBarsData: [
          LineChartBarData(
            spots: spots
                .asMap()
                .entries
                .map((e) => FlSpot(e.key.toDouble(), e.value))
                .toList(),
            isCurved: true,
            color: AppColors.primary,
            barWidth: 3,
            dotData: const FlDotData(show: false),
            belowBarData: BarAreaData(
              show: true,
              gradient: LinearGradient(
                begin: Alignment.topCenter,
                end: Alignment.bottomCenter,
                colors: [
                  AppColors.primary.withValues(alpha: 0.3),
                  Colors.transparent,
                ],
              ),
            ),
          ),
        ],
      ),
    );
  }
}

class _DonutChart extends StatelessWidget {
  @override
  Widget build(BuildContext context) => Row(
    children: [
      Expanded(
        child: PieChart(
          PieChartData(
            sectionsSpace: 2,
            centerSpaceRadius: 35,
            sections: [
              PieChartSectionData(
                value: 37,
                color: AppColors.critical,
                title: '37%',
                radius: 25,
                titleStyle: const TextStyle(
                  fontSize: 10,
                  fontWeight: FontWeight.bold,
                  color: Colors.white,
                ),
              ),
              PieChartSectionData(
                value: 25,
                color: AppColors.warning,
                title: '25%',
                radius: 25,
                titleStyle: const TextStyle(
                  fontSize: 10,
                  fontWeight: FontWeight.bold,
                  color: Colors.white,
                ),
              ),
              PieChartSectionData(
                value: 23,
                color: AppColors.primary,
                title: '23%',
                radius: 25,
                titleStyle: const TextStyle(
                  fontSize: 10,
                  fontWeight: FontWeight.bold,
                  color: Colors.white,
                ),
              ),
              PieChartSectionData(
                value: 15,
                color: AppColors.textMuted,
                title: '15%',
                radius: 25,
                titleStyle: const TextStyle(
                  fontSize: 10,
                  fontWeight: FontWeight.bold,
                  color: Colors.white,
                ),
              ),
            ],
          ),
        ),
      ),
      const SizedBox(width: 12),
      Column(
        mainAxisAlignment: MainAxisAlignment.center,
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          _Legend(color: AppColors.critical, label: 'Critical'),
          _Legend(color: AppColors.warning, label: 'High'),
          _Legend(color: AppColors.primary, label: 'Medium'),
          _Legend(color: AppColors.textMuted, label: 'Low'),
        ],
      ),
    ],
  );
}

class _Legend extends StatelessWidget {
  final Color color;
  final String label;
  const _Legend({required this.color, required this.label});

  @override
  Widget build(BuildContext context) => Padding(
    padding: const EdgeInsets.symmetric(vertical: 3),
    child: Row(
      mainAxisSize: MainAxisSize.min,
      children: [
        Container(
          width: 8,
          height: 8,
          decoration: BoxDecoration(
            color: color,
            borderRadius: BorderRadius.circular(2),
          ),
        ),
        const SizedBox(width: 6),
        Text(
          label,
          style: TextStyle(fontSize: 11, color: AppColors.textMuted),
        ),
      ],
    ),
  );
}

class _FeedItem extends StatelessWidget {
  final String sev, rule, src, dst, time;
  const _FeedItem({
    required this.sev,
    required this.rule,
    required this.src,
    required this.dst,
    required this.time,
  });

  Color get _c => switch (sev) {
    'CRITICAL' => AppColors.critical,
    'HIGH' => AppColors.warning,
    'MEDIUM' => AppColors.primary,
    _ => AppColors.textMuted,
  };

  @override
  Widget build(BuildContext context) => Container(
    margin: const EdgeInsets.only(bottom: 8),
    padding: const EdgeInsets.all(10),
    decoration: BoxDecoration(
      color: AppColors.bg,
      borderRadius: BorderRadius.circular(10),
      border: Border(left: BorderSide(color: _c, width: 3)),
    ),
    child: Row(
      children: [
        Expanded(
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              Row(
                children: [
                  Flexible(
                    child: Text(
                      rule,
                      style: TextStyle(
                        fontWeight: FontWeight.w600,
                        fontSize: 12,
                        color: AppColors.text,
                      ),
                      overflow: TextOverflow.ellipsis,
                    ),
                  ),
                  const SizedBox(width: 6),
                  Container(
                    padding: const EdgeInsets.symmetric(
                      horizontal: 5,
                      vertical: 2,
                    ),
                    decoration: BoxDecoration(
                      color: _c.withValues(alpha: 0.15),
                      borderRadius: BorderRadius.circular(4),
                    ),
                    child: Text(
                      sev,
                      style: TextStyle(
                        color: _c,
                        fontSize: 9,
                        fontWeight: FontWeight.bold,
                      ),
                    ),
                  ),
                ],
              ),
              const SizedBox(height: 3),
              Text(
                '$src → $dst',
                style: TextStyle(
                  color: AppColors.textMuted,
                  fontSize: 10,
                ),
                overflow: TextOverflow.ellipsis,
              ),
            ],
          ),
        ),
        Text(
          time,
          style: TextStyle(color: AppColors.textMuted, fontSize: 10),
        ),
      ],
    ),
  );
}
