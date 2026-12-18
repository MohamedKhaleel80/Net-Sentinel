import 'dart:async';

import 'package:flutter/material.dart';
import 'package:go_router/go_router.dart';

import '../../../core/network/api_client.dart';
import '../../assistant/presentation/assistant_page.dart';
import '../../assistant/presentation/assistant_sheet.dart';
import '../../assistant/services/assistant_api_service.dart';
import '../../assistant/widgets/assistant_mascot.dart';
import '../../traffic/services/traffic_api_service.dart';
import 'dashboard_screen.dart';

/// Full-screen live monitoring workspace opened from the global header.
///
/// This is deliberately not a bottom-navigation destination. The widget only
/// orchestrates the existing live panels; all data still comes from
/// [DashboardScreen] and its authenticated services. The floating assistant is
/// the same native mascot used by the main workspace.
class LiveMonitoringPage extends StatefulWidget {
  const LiveMonitoringPage({
    super.key,
    required this.trafficApi,
    required this.api,
    required this.assistantApi,
    required this.canManage,
    required this.showDiagnostics,
  });

  final TrafficApiService trafficApi;
  final ApiClient api;
  final AssistantApiService assistantApi;
  final bool canManage;
  final bool showDiagnostics;

  @override
  State<LiveMonitoringPage> createState() => _LiveMonitoringPageState();
}

class _LiveMonitoringPageState extends State<LiveMonitoringPage> {
  final AssistantConversation _conversation = AssistantConversation();

  @override
  Widget build(BuildContext context) {
    final safeBottom = MediaQuery.paddingOf(context).bottom;
    return Scaffold(
      backgroundColor: Colors.transparent,
      appBar: AppBar(
        title: const Text('Live Monitoring'),
        leading: IconButton(
          tooltip: 'Back',
          onPressed: () => context.pop(),
          icon: const Icon(Icons.arrow_back, size: 20),
        ),
      ),
      body: Stack(
        children: [
          DashboardScreen(
            trafficApi: widget.trafficApi,
            api: widget.api,
            canManage: widget.canManage,
            showDiagnostics: widget.showDiagnostics,
            onOpenHosts: () => context.push('/traffic/hosts'),
            onOpenFlows: () => context.push('/traffic/flows'),
            onOpenHost: (ip) => context.push(
              '/traffic/hosts?q=${Uri.encodeQueryComponent(ip)}',
            ),
            onOpenFlow: (flow) {
              final query = <String, String>{
                if (flow.sourceIp != null) 'sourceIp': flow.sourceIp!,
                if (flow.destinationIp != null)
                  'destinationIp': flow.destinationIp!,
                if (flow.sourcePort != null) 'sourcePort': '${flow.sourcePort}',
                if (flow.destinationPort != null)
                  'destinationPort': '${flow.destinationPort}',
              };
              context.push(
                Uri(path: '/traffic/flows', queryParameters: query).toString(),
              );
            },
          ),
          Positioned(
            right: 18,
            bottom: 18 + safeBottom,
            child: AssistantMascotButton(
              onTap: () => unawaited(
                openAssistantSheet(
                  context,
                  service: widget.assistantApi,
                  conversation: _conversation,
                ),
              ),
            ),
          ),
        ],
      ),
    );
  }
}
