import 'package:flutter/material.dart';

import '../../core/network/api_client.dart';
import '../../core/theme/app_theme.dart';

class AlertsPage extends StatefulWidget {
  const AlertsPage({super.key, this.api});

  final ApiClient? api;

  @override
  State<AlertsPage> createState() => _AlertsPageState();
}

class _AlertsPageState extends State<AlertsPage> {
  final Set<String> _selected = {'Critical', 'High', 'Medium', 'Low'};
  bool _isLoading = false;
  String _searchQuery = '';
  bool _showSearchBar = false;
  final TextEditingController _searchController = TextEditingController();

  List<Map<String, dynamic>> _alerts = [
    {
      'id': 1,
      'sev': 'CRITICAL',
      'rule': 'ET SCAN Potential VNC Scan',
      'src': '45.33.12.98',
      'dst': '10.0.0.42',
      'time': '2s ago',
      'protocol': 'TCP',
    },
    {
      'id': 2,
      'sev': 'HIGH',
      'rule': 'SSH Brute Force Attempt',
      'src': '91.22.44.10',
      'dst': '10.0.0.15',
      'time': '8s ago',
      'protocol': 'TCP',
    },
    {
      'id': 3,
      'sev': 'MEDIUM',
      'rule': 'Port Scan Detected',
      'src': '10.0.0.55',
      'dst': '10.0.0.20',
      'time': '15s ago',
      'protocol': 'TCP',
    },
    {
      'id': 4,
      'sev': 'LOW',
      'rule': 'ICMP Ping Flood',
      'src': '10.0.0.88',
      'dst': '10.0.0.1',
      'time': '32s ago',
      'protocol': 'ICMP',
    },
  ];

  @override
  void initState() {
    super.initState();
    _fetchAlerts();
  }

  @override
  void dispose() {
    _searchController.dispose();
    super.dispose();
  }

  Future<void> _fetchAlerts() async {
    if (widget.api == null) return;
    setState(() => _isLoading = true);
    try {
      final res = await widget.api!.get('/api/v1/alerts?page=1&pageSize=50');
      if (!mounted) return;
      List<dynamic> items = [];
      if (res is Map<String, dynamic> && res['items'] is List) {
        items = res['items'] as List;
      } else if (res is List) {
        items = res;
      }

      setState(() {
        _alerts = items.map((a) {
          final m = a as Map<String, dynamic>;
          final sevRaw = (m['severity'] ?? 'LOW').toString().toUpperCase();
          final timestamp = m['timestamp'] != null
              ? m['timestamp'].toString().substring(11, 19)
              : 'Recent';
          return {
            'id': m['id'] ?? 0,
            'sev': sevRaw,
            'rule': m['signature'] ?? m['message'] ?? 'Alert #${m['id']}',
            'src': m['sourceIp'] ?? m['srcIp'] ?? 'Unknown',
            'dst': m['destinationIp'] ?? m['destIp'] ?? 'Local',
            'time': timestamp,
            'protocol': m['protocol'] ?? 'IP',
          };
        }).toList();
      });
    } catch (_) {
      // Keep initial list on error
    } finally {
      if (mounted) setState(() => _isLoading = false);
    }
  }

  Future<void> _blockIp(String ip, String rule) async {
    final confirm = await showDialog<bool>(
      context: context,
      builder: (ctx) => AlertDialog(
        backgroundColor: AppColors.surface,
        title: Text(
          'Block Attacker IP?',
          style: TextStyle(color: AppColors.text),
        ),
        content: Text(
          'Are you sure you want to block $ip immediately?',
          style: TextStyle(color: AppColors.textMuted),
        ),
        actions: [
          TextButton(
            onPressed: () => Navigator.pop(ctx, false),
            child: Text(
              'Cancel',
              style: TextStyle(color: AppColors.textMuted),
            ),
          ),
          ElevatedButton(
            style: ElevatedButton.styleFrom(
              backgroundColor: AppColors.critical,
              foregroundColor: Colors.white,
            ),
            onPressed: () => Navigator.pop(ctx, true),
            child: const Text('Block Now'),
          ),
        ],
      ),
    );

    if (confirm != true || !mounted) return;

    try {
      if (widget.api != null) {
        await widget.api!.post(
          '/api/v1/blocked-ips',
          body: {'ipAddress': ip, 'reason': rule},
        );
      }
      if (mounted) {
        ScaffoldMessenger.of(context).showSnackBar(
          SnackBar(
            backgroundColor: AppColors.critical,
            content: Text('IP $ip has been blocked successfully.'),
          ),
        );
      }
    } catch (e) {
      if (mounted) {
        ScaffoldMessenger.of(context).showSnackBar(
          SnackBar(
            backgroundColor: AppColors.warning,
            content: Text('Failed to block IP: $e'),
          ),
        );
      }
    }
  }

  void _viewDetails(Map<String, dynamic> a) {
    showModalBottomSheet(
      context: context,
      backgroundColor: AppColors.surface,
      shape: const RoundedRectangleBorder(
        borderRadius: BorderRadius.vertical(top: Radius.circular(20)),
      ),
      builder: (ctx) => Padding(
        padding: const EdgeInsets.all(24),
        child: Column(
          mainAxisSize: MainAxisSize.min,
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Row(
              children: [
                Container(
                  padding: const EdgeInsets.symmetric(
                    horizontal: 10,
                    vertical: 4,
                  ),
                  decoration: BoxDecoration(
                    color: _c(a['sev']!).withValues(alpha: 0.15),
                    borderRadius: BorderRadius.circular(6),
                  ),
                  child: Text(
                    a['sev']!,
                    style: TextStyle(
                      color: _c(a['sev']!),
                      fontWeight: FontWeight.bold,
                      fontSize: 12,
                    ),
                  ),
                ),
                const Spacer(),
                Text(
                  a['time']!,
                  style: TextStyle(
                    color: AppColors.textMuted,
                    fontSize: 12,
                  ),
                ),
              ],
            ),
            const SizedBox(height: 16),
            Text(
              a['rule']!,
              style: TextStyle(
                fontSize: 18,
                fontWeight: FontWeight.bold,
                color: AppColors.text,
              ),
            ),
            const SizedBox(height: 16),
            _infoRow('Source IP', a['src']!),
            _infoRow('Destination IP', a['dst']!),
            _infoRow('Protocol', a['protocol'] ?? 'TCP'),
            const SizedBox(height: 24),
            SizedBox(
              width: double.infinity,
              height: 48,
              child: ElevatedButton.icon(
                style: ElevatedButton.styleFrom(
                  backgroundColor: AppColors.critical,
                  foregroundColor: Colors.white,
                ),
                icon: const Icon(Icons.block, size: 18),
                label: const Text('Block Source IP'),
                onPressed: () {
                  Navigator.pop(ctx);
                  _blockIp(a['src']!, a['rule']!);
                },
              ),
            ),
          ],
        ),
      ),
    );
  }

  Widget _infoRow(String label, String value) => Padding(
    padding: const EdgeInsets.symmetric(vertical: 4),
    child: Row(
      mainAxisAlignment: MainAxisAlignment.spaceBetween,
      children: [
        Text(
          label,
          style: TextStyle(color: AppColors.textMuted, fontSize: 13),
        ),
        Text(
          value,
          style: TextStyle(
            color: AppColors.text,
            fontWeight: FontWeight.w600,
            fontFamily: 'monospace',
          ),
        ),
      ],
    ),
  );

  Color _c(String s) => switch (s) {
    'CRITICAL' => AppColors.critical,
    'HIGH' => AppColors.warning,
    'MEDIUM' => AppColors.primary,
    _ => AppColors.textMuted,
  };

  @override
  Widget build(BuildContext context) {
    final filtered = _alerts.where((a) {
      final matchesFilter =
          _selected.isEmpty ||
          _selected.any((s) => s.toUpperCase() == a['sev']);
      if (!matchesFilter) return false;
      if (_searchQuery.isEmpty) return true;
      final q = _searchQuery.toLowerCase();
      return a['rule']!.toLowerCase().contains(q) ||
          a['src']!.toLowerCase().contains(q) ||
          a['dst']!.toLowerCase().contains(q);
    }).toList();

    return Scaffold(
      backgroundColor: AppColors.bg,
      appBar: AppBar(
        backgroundColor: AppColors.bg,
        elevation: 0,
        title: _showSearchBar
            ? TextField(
                controller: _searchController,
                autofocus: true,
                style: TextStyle(color: AppColors.text),
                decoration: const InputDecoration(
                  hintText: 'Search alerts...',
                  border: InputBorder.none,
                ),
                onChanged: (v) => setState(() => _searchQuery = v),
              )
            : Text(
                'Alerts',
                style: TextStyle(
                  fontSize: 20,
                  fontWeight: FontWeight.bold,
                  color: AppColors.text,
                ),
              ),
        actions: [
          IconButton(
            icon: Icon(
              _showSearchBar ? Icons.close : Icons.search,
              color: AppColors.text,
            ),
            onPressed: () {
              setState(() {
                _showSearchBar = !_showSearchBar;
                if (!_showSearchBar) {
                  _searchQuery = '';
                  _searchController.clear();
                }
              });
            },
          ),
          IconButton(
            icon: Icon(Icons.refresh, color: AppColors.text),
            onPressed: _fetchAlerts,
          ),
        ],
      ),
      body: Column(
        children: [
          // Filters
          SizedBox(
            height: 50,
            child: ListView(
              scrollDirection: Axis.horizontal,
              padding: const EdgeInsets.symmetric(horizontal: 16),
              children: ['Critical', 'High', 'Medium', 'Low'].map((s) {
                final c = _c(s.toUpperCase());
                final sel = _selected.contains(s);
                return Padding(
                  padding: const EdgeInsets.only(right: 8),
                  child: FilterChip(
                    label: Text(s),
                    selected: sel,
                    onSelected: (v) => setState(
                      () => v ? _selected.add(s) : _selected.remove(s),
                    ),
                    selectedColor: c.withValues(alpha: 0.25),
                    checkmarkColor: c,
                    side: BorderSide(color: sel ? c : AppColors.border),
                    labelStyle: TextStyle(
                      color: sel ? c : AppColors.textMuted,
                      fontSize: 12,
                    ),
                  ),
                );
              }).toList(),
            ),
          ),
          // List
          Expanded(
            child: _isLoading
                ? Center(
                    child: CircularProgressIndicator(color: AppColors.primary),
                  )
                : filtered.isEmpty
                ? Center(
                    child: Text(
                      'No alerts',
                      style: TextStyle(color: AppColors.textMuted),
                    ),
                  )
                : RefreshIndicator(
                    onRefresh: _fetchAlerts,
                    color: AppColors.primary,
                    backgroundColor: AppColors.surface,
                    child: ListView.builder(
                      padding: const EdgeInsets.all(16),
                      itemCount: filtered.length,
                      itemBuilder: (ctx, i) {
                        final a = filtered[i];
                        final c = _c(a['sev']!);
                        return Container(
                          margin: const EdgeInsets.only(bottom: 10),
                          padding: const EdgeInsets.all(14),
                          decoration: BoxDecoration(
                            color: AppColors.surface,
                            borderRadius: BorderRadius.circular(12),
                            border: Border(
                              left: BorderSide(color: c, width: 4),
                            ),
                          ),
                          child: Column(
                            crossAxisAlignment: CrossAxisAlignment.start,
                            children: [
                              Row(
                                children: [
                                  Container(
                                    padding: const EdgeInsets.symmetric(
                                      horizontal: 8,
                                      vertical: 3,
                                    ),
                                    decoration: BoxDecoration(
                                      color: c.withValues(alpha: 0.15),
                                      borderRadius: BorderRadius.circular(6),
                                    ),
                                    child: Text(
                                      a['sev']!,
                                      style: TextStyle(
                                        color: c,
                                        fontSize: 9,
                                        fontWeight: FontWeight.bold,
                                      ),
                                    ),
                                  ),
                                  const Spacer(),
                                  Text(
                                    a['time']!,
                                    style: TextStyle(
                                      color: AppColors.textMuted,
                                      fontSize: 11,
                                    ),
                                  ),
                                ],
                              ),
                              const SizedBox(height: 8),
                              Text(
                                a['rule']!,
                                style: TextStyle(
                                  fontWeight: FontWeight.w600,
                                  fontSize: 13,
                                  color: AppColors.text,
                                ),
                              ),
                              const SizedBox(height: 6),
                              Row(
                                children: [
                                  Icon(
                                    Icons.arrow_forward,
                                    size: 12,
                                    color: AppColors.textMuted,
                                  ),
                                  const SizedBox(width: 4),
                                  Expanded(
                                    child: Text(
                                      '${a['src']}  →  ${a['dst']}',
                                      style: TextStyle(
                                        color: AppColors.textMuted,
                                        fontSize: 11,
                                      ),
                                      overflow: TextOverflow.ellipsis,
                                    ),
                                  ),
                                ],
                              ),
                              const SizedBox(height: 10),
                              Row(
                                children: [
                                  Expanded(
                                    child: OutlinedButton.icon(
                                      onPressed: () => _viewDetails(a),
                                      icon: const Icon(
                                        Icons.visibility,
                                        size: 14,
                                      ),
                                      label: const Text(
                                        'View',
                                        style: TextStyle(fontSize: 12),
                                      ),
                                      style: OutlinedButton.styleFrom(
                                        padding: const EdgeInsets.symmetric(
                                          vertical: 8,
                                        ),
                                        side: BorderSide(
                                          color: AppColors.border,
                                        ),
                                      ),
                                    ),
                                  ),
                                  const SizedBox(width: 8),
                                  Expanded(
                                    child: OutlinedButton.icon(
                                      onPressed: () =>
                                          _blockIp(a['src']!, a['rule']!),
                                      icon: Icon(
                                        Icons.block,
                                        size: 14,
                                        color: AppColors.critical,
                                      ),
                                      label: Text(
                                        'Block',
                                        style: TextStyle(
                                          fontSize: 12,
                                          color: AppColors.critical,
                                        ),
                                      ),
                                      style: OutlinedButton.styleFrom(
                                        padding: const EdgeInsets.symmetric(
                                          vertical: 8,
                                        ),
                                        side: BorderSide(
                                          color: AppColors.critical,
                                        ),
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
                  ),
          ),
        ],
      ),
    );
  }
}
