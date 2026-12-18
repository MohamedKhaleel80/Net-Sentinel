import 'package:flutter/material.dart';

import '../../core/network/api_client.dart';
import '../../core/theme/app_theme.dart';

class AuditPage extends StatefulWidget {
  const AuditPage({super.key, this.api});

  final ApiClient? api;

  @override
  State<AuditPage> createState() => _AuditPageState();
}

class _AuditPageState extends State<AuditPage> {
  bool _isLoading = false;
  String _search = '';
  bool _showSearch = false;
  final TextEditingController _searchCtrl = TextEditingController();

  List<Map<String, dynamic>> _logs = [
    {
      'action': 'Login',
      'icon': Icons.login,
      'user': 'Admin',
      'time': '2m ago',
      'target': '192.168.1.5',
      'type': 'success',
    },
    {
      'action': 'Block IP',
      'icon': Icons.block,
      'user': 'Analyst',
      'time': '5m ago',
      'target': '45.33.12.98',
      'type': 'danger',
    },
    {
      'action': 'Network Scan',
      'icon': Icons.radar,
      'user': 'Analyst',
      'time': '10m ago',
      'target': '192.168.1.0/24',
      'type': 'info',
    },
    {
      'action': 'Incident Resolved',
      'icon': Icons.check_circle,
      'user': 'Admin',
      'time': '1h ago',
      'target': 'INC-003',
      'type': 'success',
    },
  ];

  @override
  void initState() {
    super.initState();
    _fetchAuditLogs();
  }

  @override
  void dispose() {
    _searchCtrl.dispose();
    super.dispose();
  }

  Future<void> _fetchAuditLogs() async {
    if (widget.api == null) return;
    setState(() => _isLoading = true);
    try {
      final res = await widget.api!.get('/api/auditlogs');
      if (!mounted) return;
      List<dynamic> items = [];
      if (res is List) {
        items = res;
      } else if (res is Map<String, dynamic> && res['items'] is List) {
        items = res['items'] as List;
      }

      if (items.isNotEmpty) {
        setState(() {
          _logs = items.map((l) {
            final m = l as Map<String, dynamic>;
            final action = m['action'] ?? m['activity'] ?? 'Audit Event';
            final user = m['username'] ?? m['user'] ?? 'System';
            final target = m['target'] ?? m['ipAddress'] ?? '127.0.0.1';
            final time = m['timestamp'] != null
                ? m['timestamp'].toString().substring(11, 16)
                : 'Just now';

            IconData icon = Icons.history;
            String type = 'info';
            final lower = action.toString().toLowerCase();
            if (lower.contains('login') || lower.contains('auth')) {
              icon = Icons.login;
              type = 'success';
            } else if (lower.contains('block') || lower.contains('delete')) {
              icon = Icons.block;
              type = 'danger';
            } else if (lower.contains('scan')) {
              icon = Icons.radar;
              type = 'info';
            } else if (lower.contains('resolve') || lower.contains('update')) {
              icon = Icons.check_circle;
              type = 'success';
            }

            return {
              'action': action,
              'icon': icon,
              'user': user,
              'time': time,
              'target': target,
              'type': type,
            };
          }).toList();
        });
      }
    } catch (_) {
      // Keep mock logs
    } finally {
      if (mounted) setState(() => _isLoading = false);
    }
  }

  Color _typeColor(String t) => switch (t) {
    'success' => AppColors.success,
    'danger' => AppColors.critical,
    'info' => AppColors.primary,
    _ => AppColors.textMuted,
  };

  @override
  Widget build(BuildContext context) {
    final filtered = _logs.where((l) {
      if (_search.isEmpty) return true;
      final q = _search.toLowerCase();
      return (l['action'] as String).toLowerCase().contains(q) ||
          (l['user'] as String).toLowerCase().contains(q) ||
          (l['target'] as String).toLowerCase().contains(q);
    }).toList();

    return Scaffold(
      backgroundColor: AppColors.bg,
      appBar: AppBar(
        backgroundColor: AppColors.bg,
        elevation: 0,
        title: _showSearch
            ? TextField(
                controller: _searchCtrl,
                autofocus: true,
                style: TextStyle(color: AppColors.text),
                decoration: const InputDecoration(
                  hintText: 'Search audit logs...',
                  border: InputBorder.none,
                ),
                onChanged: (v) => setState(() => _search = v),
              )
            : Text(
                'Audit Log',
                style: TextStyle(
                  fontSize: 20,
                  fontWeight: FontWeight.bold,
                  color: AppColors.text,
                ),
              ),
        actions: [
          IconButton(
            icon: Icon(
              _showSearch ? Icons.close : Icons.search,
              color: AppColors.text,
            ),
            onPressed: () {
              setState(() {
                _showSearch = !_showSearch;
                if (!_showSearch) {
                  _search = '';
                  _searchCtrl.clear();
                }
              });
            },
          ),
          IconButton(
            icon: Icon(Icons.refresh, color: AppColors.text),
            onPressed: _fetchAuditLogs,
          ),
        ],
      ),
      body: _isLoading
          ? Center(
              child: CircularProgressIndicator(color: AppColors.primary),
            )
          : RefreshIndicator(
              onRefresh: _fetchAuditLogs,
              color: AppColors.primary,
              backgroundColor: AppColors.surface,
              child: ListView.builder(
                padding: const EdgeInsets.all(16),
                itemCount: filtered.length,
                itemBuilder: (ctx, i) {
                  final l = filtered[i];
                  final c = _typeColor(l['type'] as String);
                  return Container(
                    margin: const EdgeInsets.only(bottom: 10),
                    padding: const EdgeInsets.all(14),
                    decoration: BoxDecoration(
                      color: AppColors.surface,
                      borderRadius: BorderRadius.circular(12),
                      border: Border.all(color: AppColors.border),
                    ),
                    child: Row(
                      children: [
                        Container(
                          width: 40,
                          height: 40,
                          decoration: BoxDecoration(
                            color: c.withValues(alpha: 0.15),
                            borderRadius: BorderRadius.circular(10),
                          ),
                          child: Icon(
                            l['icon'] as IconData,
                            color: c,
                            size: 20,
                          ),
                        ),
                        const SizedBox(width: 12),
                        Expanded(
                          child: Column(
                            crossAxisAlignment: CrossAxisAlignment.start,
                            children: [
                              Text(
                                l['action'] as String,
                                style: TextStyle(
                                  fontWeight: FontWeight.w600,
                                  fontSize: 13,
                                  color: AppColors.text,
                                ),
                              ),
                              const SizedBox(height: 2),
                              Text(
                                '${l['user']} • ${l['time']}',
                                style: TextStyle(
                                  color: AppColors.textMuted,
                                  fontSize: 11,
                                ),
                              ),
                            ],
                          ),
                        ),
                        Text(
                          l['target'] as String,
                          style: TextStyle(
                            color: AppColors.textMuted,
                            fontSize: 11,
                            fontFamily: 'monospace',
                          ),
                        ),
                      ],
                    ),
                  );
                },
              ),
            ),
    );
  }
}
