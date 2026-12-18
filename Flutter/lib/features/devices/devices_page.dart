import 'package:flutter/material.dart';

import '../../core/network/api_client.dart';
import '../../core/theme/app_theme.dart';

class DevicesPage extends StatefulWidget {
  const DevicesPage({super.key, this.api});

  final ApiClient? api;

  @override
  State<DevicesPage> createState() => _DevicesPageState();
}

class _DevicesPageState extends State<DevicesPage> {
  bool _isLoading = false;
  bool _isScanning = false;

  List<Map<String, dynamic>> _devices = [
    {
      'ip': '192.168.1.42',
      'host': 'workstation-01',
      'mac': 'AA:BB:CC:01',
      'on': true,
      'seen': '2m ago',
    },
    {
      'ip': '192.168.1.15',
      'host': 'server-db',
      'mac': 'AA:BB:CC:02',
      'on': true,
      'seen': '1m ago',
    },
    {
      'ip': '192.168.1.88',
      'host': 'printer-hp',
      'mac': 'AA:BB:CC:03',
      'on': false,
      'seen': '1h ago',
    },
  ];

  @override
  void initState() {
    super.initState();
    _fetchDevices();
  }

  Future<void> _fetchDevices() async {
    if (widget.api == null) return;
    setState(() => _isLoading = true);
    try {
      final res = await widget.api!.get('/api/v1/devices');
      if (!mounted) return;
      List<dynamic> items = [];
      if (res is List) {
        items = res;
      } else if (res is Map<String, dynamic> && res['items'] is List) {
        items = res['items'] as List;
      }

      setState(() {
        _devices = items.map((d) {
          final m = d as Map<String, dynamic>;
          final isOnline = m['isOnline'] == true || m['status'] == 'Online';
          final lastSeen = m['lastSeen'] != null
              ? m['lastSeen'].toString().substring(11, 16)
              : 'Just now';
          return {
            'ip': m['ipAddress'] ?? m['ip'] ?? '0.0.0.0',
            'host': m['hostname'] ?? m['name'] ?? 'Generic Device',
            'mac': m['macAddress'] ?? m['mac'] ?? 'Unknown MAC',
            'on': isOnline,
            'seen': lastSeen,
          };
        }).toList();
      });
    } catch (_) {
      // Keep mock devices on error
    } finally {
      if (mounted) setState(() => _isLoading = false);
    }
  }

  Future<void> _scanNetwork() async {
    setState(() => _isScanning = true);
    try {
      if (widget.api != null) {
        final result = await widget.api!.post('/api/v1/devices/scan');
        if (mounted) {
          int count = 0;
          if (result is Map<String, dynamic> &&
              result.containsKey('discoveredCount')) {
            count = (result['discoveredCount'] as num).toInt();
          }
          ScaffoldMessenger.of(context).showSnackBar(
            SnackBar(
              backgroundColor: AppColors.success,
              content: Text(
                'Network scan complete. Discovered $count devices.',
              ),
            ),
          );
        }
      } else {
        await Future.delayed(const Duration(seconds: 1));
        if (mounted) {
          ScaffoldMessenger.of(context).showSnackBar(
            SnackBar(
              backgroundColor: AppColors.success,
              content: Text('Network scan complete. 3 devices updated.'),
            ),
          );
        }
      }
      await _fetchDevices();
    } catch (e) {
      if (mounted) {
        ScaffoldMessenger.of(context).showSnackBar(
          SnackBar(
            backgroundColor: AppColors.warning,
            content: Text('Scan failed: $e'),
          ),
        );
      }
    } finally {
      if (mounted) setState(() => _isScanning = false);
    }
  }

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      backgroundColor: AppColors.bg,
      appBar: AppBar(
        backgroundColor: AppColors.bg,
        elevation: 0,
        title: Text(
          'Devices',
          style: TextStyle(
            fontSize: 20,
            fontWeight: FontWeight.bold,
            color: AppColors.text,
          ),
        ),
        actions: [
          IconButton(
            icon: Icon(Icons.refresh, color: AppColors.text),
            onPressed: _fetchDevices,
          ),
        ],
      ),
      floatingActionButton: FloatingActionButton.extended(
        onPressed: _isScanning ? null : _scanNetwork,
        backgroundColor: AppColors.primary,
        foregroundColor: const Color(0xFF0F172A),
        icon: _isScanning
            ? const SizedBox(
                width: 18,
                height: 18,
                child: CircularProgressIndicator(
                  strokeWidth: 2,
                  color: Color(0xFF0F172A),
                ),
              )
            : const Icon(Icons.radar),
        label: Text(_isScanning ? 'Scanning...' : 'Scan Network'),
      ),
      body: _isLoading
          ? Center(
              child: CircularProgressIndicator(color: AppColors.primary),
            )
          : _devices.isEmpty
          ? Center(
              child: Text(
                'No devices',
                style: TextStyle(color: AppColors.textMuted),
              ),
            )
          : RefreshIndicator(
              onRefresh: _fetchDevices,
              color: AppColors.primary,
              backgroundColor: AppColors.surface,
              child: ListView.builder(
                padding: const EdgeInsets.all(16),
                itemCount: _devices.length,
                itemBuilder: (ctx, i) {
                  final d = _devices[i];
                  final online = d['on'] as bool;
                  final c = online ? AppColors.success : AppColors.textMuted;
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
                          width: 44,
                          height: 44,
                          decoration: BoxDecoration(
                            color: AppColors.primary.withValues(alpha: 0.15),
                            borderRadius: BorderRadius.circular(10),
                          ),
                          child: Icon(
                            Icons.devices,
                            color: AppColors.primary,
                            size: 22,
                          ),
                        ),
                        const SizedBox(width: 12),
                        Expanded(
                          child: Column(
                            crossAxisAlignment: CrossAxisAlignment.start,
                            children: [
                              Text(
                                d['host']!,
                                style: TextStyle(
                                  fontWeight: FontWeight.w600,
                                  fontSize: 14,
                                  color: AppColors.text,
                                ),
                              ),
                              const SizedBox(height: 2),
                              Text(
                                d['ip']!,
                                style: TextStyle(
                                  color: AppColors.textMuted,
                                  fontSize: 12,
                                  fontFamily: 'monospace',
                                ),
                              ),
                              const SizedBox(height: 4),
                              Row(
                                children: [
                                  Container(
                                    width: 6,
                                    height: 6,
                                    decoration: BoxDecoration(
                                      color: c,
                                      shape: BoxShape.circle,
                                    ),
                                  ),
                                  const SizedBox(width: 6),
                                  Text(
                                    online ? 'Online' : 'Offline',
                                    style: TextStyle(color: c, fontSize: 11),
                                  ),
                                  const SizedBox(width: 12),
                                  Text(
                                    d['seen']!,
                                    style: TextStyle(
                                      color: AppColors.textMuted,
                                      fontSize: 11,
                                    ),
                                  ),
                                  const SizedBox(width: 12),
                                  Text(
                                    d['mac']!,
                                    style: TextStyle(
                                      color: AppColors.textMuted,
                                      fontSize: 10,
                                      fontFamily: 'monospace',
                                    ),
                                  ),
                                ],
                              ),
                            ],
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
