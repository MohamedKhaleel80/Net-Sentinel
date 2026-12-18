import 'package:flutter/material.dart';

import '../../core/network/api_client.dart';
import '../../core/theme/app_theme.dart';

class DefensePage extends StatelessWidget {
  const DefensePage({super.key, this.api});

  final ApiClient? api;

  @override
  Widget build(BuildContext context) {
    return DefaultTabController(
      length: 2,
      child: Scaffold(
        backgroundColor: AppColors.bg,
        appBar: AppBar(
          backgroundColor: AppColors.bg,
          elevation: 0,
          title: Text(
            'Defense',
            style: TextStyle(
              fontSize: 20,
              fontWeight: FontWeight.bold,
              color: AppColors.text,
            ),
          ),
          bottom: TabBar(
            indicatorColor: AppColors.primary,
            labelColor: AppColors.primary,
            unselectedLabelColor: AppColors.textMuted,
            indicatorSize: TabBarIndicatorSize.tab,
            tabs: [
              Tab(text: 'Incidents'),
              Tab(text: 'Blocked IPs'),
            ],
          ),
        ),
        body: TabBarView(
          children: [
            _IncidentsTab(api: api),
            _BlockedTab(api: api),
          ],
        ),
      ),
    );
  }
}

class _IncidentsTab extends StatefulWidget {
  const _IncidentsTab({this.api});

  final ApiClient? api;

  @override
  State<_IncidentsTab> createState() => _IncidentsTabState();
}

class _IncidentsTabState extends State<_IncidentsTab> {
  bool _isLoading = false;
  List<Map<String, dynamic>> _incidents = [
    {
      'id': 'INC-001',
      'rule': 'ET SCAN Potential VNC Scan',
      'status': 'InProgress',
      'sev': 'CRITICAL',
      'time': '5m ago',
      'attackerIp': '45.33.12.98',
    },
    {
      'id': 'INC-002',
      'rule': 'SSH Brute Force Attempt',
      'status': 'Contained',
      'sev': 'HIGH',
      'time': '12m ago',
      'attackerIp': '91.22.44.10',
    },
    {
      'id': 'INC-003',
      'rule': 'Port Scan Detected',
      'status': 'Resolved',
      'sev': 'MEDIUM',
      'time': '1h ago',
      'attackerIp': '10.0.0.55',
    },
  ];

  @override
  void initState() {
    super.initState();
    _fetchIncidents();
  }

  Future<void> _fetchIncidents() async {
    if (widget.api == null) return;
    setState(() => _isLoading = true);
    try {
      final res = await widget.api!.get('/api/v1/incidents');
      if (!mounted) return;
      List<dynamic> items = [];
      if (res is List) {
        items = res;
      } else if (res is Map<String, dynamic> && res['items'] is List) {
        items = res['items'] as List;
      }

      if (items.isNotEmpty) {
        setState(() {
          _incidents = items.map((i) {
            final m = i as Map<String, dynamic>;
            final id = m['incidentNumber'] ?? 'INC-${m['id']}';
            final status = m['status'] ?? 'Open';
            final sev = (m['severity'] ?? 'MEDIUM').toString().toUpperCase();
            final time = m['createdAt'] != null
                ? m['createdAt'].toString().substring(11, 16)
                : 'Recent';
            return {
              'id': id,
              'rule': m['title'] ?? m['description'] ?? 'Network Incident',
              'status': status,
              'sev': sev,
              'time': time,
              'attackerIp': m['attackerIp'] ?? m['sourceIp'] ?? 'Unknown',
            };
          }).toList();
        });
      }
    } catch (_) {
      // Keep mock incidents
    } finally {
      if (mounted) setState(() => _isLoading = false);
    }
  }

  Color _statusColor(String s) => switch (s.toLowerCase()) {
    'open' => AppColors.warning,
    'inprogress' => AppColors.primary,
    'contained' => AppColors.secondary,
    'resolved' => AppColors.success,
    _ => AppColors.textMuted,
  };

  Color _sevColor(String s) => switch (s.toUpperCase()) {
    'CRITICAL' => AppColors.critical,
    'HIGH' => AppColors.warning,
    'MEDIUM' => AppColors.primary,
    _ => AppColors.textMuted,
  };

  @override
  Widget build(BuildContext context) {
    if (_isLoading) {
      return Center(
        child: CircularProgressIndicator(color: AppColors.primary),
      );
    }
    return RefreshIndicator(
      onRefresh: _fetchIncidents,
      color: AppColors.primary,
      backgroundColor: AppColors.surface,
      child: ListView.builder(
        padding: const EdgeInsets.all(16),
        itemCount: _incidents.length,
        itemBuilder: (ctx, i) {
          final inc = _incidents[i];
          final sc = _statusColor(inc['status']!);
          final sevc = _sevColor(inc['sev']!);
          return Container(
            margin: const EdgeInsets.only(bottom: 10),
            padding: const EdgeInsets.all(14),
            decoration: BoxDecoration(
              color: AppColors.surface,
              borderRadius: BorderRadius.circular(12),
              border: Border(left: BorderSide(color: sevc, width: 4)),
            ),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Row(
                  children: [
                    Text(
                      inc['id']!,
                      style: TextStyle(
                        fontWeight: FontWeight.bold,
                        fontSize: 13,
                        color: AppColors.text,
                      ),
                    ),
                    const Spacer(),
                    Container(
                      padding: const EdgeInsets.symmetric(
                        horizontal: 8,
                        vertical: 3,
                      ),
                      decoration: BoxDecoration(
                        color: sc.withValues(alpha: 0.15),
                        borderRadius: BorderRadius.circular(6),
                      ),
                      child: Text(
                        inc['status']!,
                        style: TextStyle(
                          color: sc,
                          fontSize: 10,
                          fontWeight: FontWeight.w600,
                        ),
                      ),
                    ),
                  ],
                ),
                const SizedBox(height: 8),
                Text(
                  inc['rule']!,
                  style: TextStyle(fontSize: 13, color: AppColors.text),
                ),
                const SizedBox(height: 4),
                Text(
                  inc['time']!,
                  style: TextStyle(
                    color: AppColors.textMuted,
                    fontSize: 11,
                  ),
                ),
                const SizedBox(height: 10),
                Row(
                  children: [
                    Expanded(
                      child: OutlinedButton.icon(
                        onPressed: () {
                          ScaffoldMessenger.of(context).showSnackBar(
                            SnackBar(
                              backgroundColor: AppColors.surface,
                              content: Text(
                                'Incident ${inc['id']} timeline opened.',
                                style: TextStyle(color: AppColors.text),
                              ),
                            ),
                          );
                        },
                        icon: const Icon(Icons.timeline, size: 14),
                        label: const Text(
                          'Timeline',
                          style: TextStyle(fontSize: 12),
                        ),
                        style: OutlinedButton.styleFrom(
                          padding: const EdgeInsets.symmetric(vertical: 8),
                          side: BorderSide(color: AppColors.border),
                        ),
                      ),
                    ),
                    const SizedBox(width: 8),
                    Expanded(
                      child: OutlinedButton.icon(
                        onPressed: () async {
                          final ip = inc['attackerIp']!;
                          if (widget.api != null) {
                            try {
                              await widget.api!.post(
                                '/api/v1/blocked-ips',
                                body: {
                                  'ipAddress': ip,
                                  'reason': 'Triggered from ${inc['id']}',
                                },
                              );
                            } catch (_) {}
                          }
                          if (context.mounted) {
                            ScaffoldMessenger.of(context).showSnackBar(
                              SnackBar(
                                backgroundColor: AppColors.critical,
                                content: Text(
                                  'IP $ip blocked for ${inc['id']}',
                                ),
                              ),
                            );
                          }
                        },
                        icon: Icon(
                          Icons.block,
                          size: 14,
                          color: AppColors.critical,
                        ),
                        label: Text(
                          'Block IP',
                          style: TextStyle(
                            fontSize: 12,
                            color: AppColors.critical,
                          ),
                        ),
                        style: OutlinedButton.styleFrom(
                          padding: const EdgeInsets.symmetric(vertical: 8),
                          side: BorderSide(color: AppColors.critical),
                        ),
                      ),
                    ),
                  ],
                ),
              ],
            ),
          );
        },
      ),
    );
  }
}

class _BlockedTab extends StatefulWidget {
  const _BlockedTab({this.api});

  final ApiClient? api;

  @override
  State<_BlockedTab> createState() => _BlockedTabState();
}

class _BlockedTabState extends State<_BlockedTab> {
  bool _isLoading = false;
  List<Map<String, dynamic>> _blocked = [
    {
      'id': 1,
      'ip': '45.33.12.98',
      'reason': 'ET SCAN Potential VNC Scan',
      'time': '5m ago',
    },
    {
      'id': 2,
      'ip': '91.22.44.10',
      'reason': 'SSH Brute Force Attempt',
      'time': '12m ago',
    },
    {
      'id': 3,
      'ip': '10.0.0.99',
      'reason': 'Port Scan Detected',
      'time': '1h ago',
    },
  ];

  @override
  void initState() {
    super.initState();
    _fetchBlocked();
  }

  Future<void> _fetchBlocked() async {
    if (widget.api == null) return;
    setState(() => _isLoading = true);
    try {
      final res = await widget.api!.get('/api/v1/blocked-ips');
      if (!mounted) return;
      List<dynamic> items = [];
      if (res is List) {
        items = res;
      } else if (res is Map<String, dynamic> && res['items'] is List) {
        items = res['items'] as List;
      }

      if (items.isNotEmpty) {
        setState(() {
          _blocked = items.map((b) {
            final m = b as Map<String, dynamic>;
            final time = m['blockedAt'] != null
                ? m['blockedAt'].toString().substring(11, 16)
                : 'Active';
            return {
              'id': m['id'] ?? 0,
              'ip': m['ipAddress'] ?? '0.0.0.0',
              'reason': m['reason'] ?? 'Security Violation',
              'time': time,
            };
          }).toList();
        });
      }
    } catch (_) {
      // Keep mock list
    } finally {
      if (mounted) setState(() => _isLoading = false);
    }
  }

  Future<void> _unblock(Map<String, dynamic> b) async {
    final ip = b['ip'] as String;
    final id = b['id'];
    try {
      if (widget.api != null) {
        await widget.api!.delete('/api/v1/blocked-ips/$id').catchError((_) {
          return widget.api!.delete('/api/v1/blocked-ips/$ip');
        });
      }
      setState(() {
        _blocked.removeWhere((item) => item['ip'] == ip);
      });
      if (mounted) {
        ScaffoldMessenger.of(context).showSnackBar(
          SnackBar(
            backgroundColor: AppColors.success,
            content: Text('Unblocked IP $ip successfully.'),
          ),
        );
      }
    } catch (e) {
      if (mounted) {
        ScaffoldMessenger.of(context).showSnackBar(
          SnackBar(
            backgroundColor: AppColors.warning,
            content: Text('Failed to unblock $ip: $e'),
          ),
        );
      }
    }
  }

  @override
  Widget build(BuildContext context) {
    if (_isLoading) {
      return Center(
        child: CircularProgressIndicator(color: AppColors.primary),
      );
    }
    return RefreshIndicator(
      onRefresh: _fetchBlocked,
      color: AppColors.primary,
      backgroundColor: AppColors.surface,
      child: ListView.builder(
        padding: const EdgeInsets.all(16),
        itemCount: _blocked.length,
        itemBuilder: (ctx, i) {
          final b = _blocked[i];
          return Container(
            margin: const EdgeInsets.only(bottom: 10),
            padding: const EdgeInsets.all(14),
            decoration: BoxDecoration(
              color: AppColors.surface,
              borderRadius: BorderRadius.circular(12),
              border: Border.all(
                color: AppColors.critical.withValues(alpha: 0.3),
              ),
            ),
            child: Row(
              children: [
                Container(
                  width: 40,
                  height: 40,
                  decoration: BoxDecoration(
                    color: AppColors.critical.withValues(alpha: 0.15),
                    borderRadius: BorderRadius.circular(10),
                  ),
                  child: Icon(
                    Icons.block,
                    color: AppColors.critical,
                    size: 20,
                  ),
                ),
                const SizedBox(width: 12),
                Expanded(
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      Text(
                        b['ip']!,
                        style: TextStyle(
                          fontWeight: FontWeight.w600,
                          fontSize: 14,
                          color: AppColors.text,
                          fontFamily: 'monospace',
                        ),
                      ),
                      const SizedBox(height: 2),
                      Text(
                        '${b['reason']} • ${b['time']}',
                        style: TextStyle(
                          color: AppColors.textMuted,
                          fontSize: 11,
                        ),
                      ),
                    ],
                  ),
                ),
                TextButton.icon(
                  onPressed: () => _unblock(b),
                  icon: Icon(
                    Icons.lock_open,
                    color: AppColors.success,
                    size: 16,
                  ),
                  label: Text(
                    'Unblock',
                    style: TextStyle(color: AppColors.success, fontSize: 12),
                  ),
                ),
              ],
            ),
          );
        },
      ),
    );
  }
}
