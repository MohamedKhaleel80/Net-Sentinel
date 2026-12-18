import 'package:flutter/material.dart';

import '../models/network_host.dart';
import '../utils/format.dart';

class NetworkHostCard extends StatelessWidget {
  final NetworkHost host;
  const NetworkHostCard({super.key, required this.host});

  @override
  Widget build(BuildContext context) {
    final sub = [
      if (host.hostname != null) host.hostname!,
      if (host.macAddress != null) host.macAddress!,
    ].join(' • ');
    return Container(
      margin: const EdgeInsets.symmetric(horizontal: 12, vertical: 5),
      padding: const EdgeInsets.all(14),
      decoration: BoxDecoration(
        color: SocColors.surface,
        borderRadius: BorderRadius.circular(12),
        border: Border.all(color: SocColors.border),
      ),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Text(
            host.ipAddress ?? 'Unknown address',
            style: TextStyle(
              color: SocColors.textPrimary,
              fontSize: 16,
              fontWeight: FontWeight.w600,
            ),
          ),
          if (sub.isNotEmpty)
            Text(
              sub,
              style: TextStyle(
                color: SocColors.textSecondary,
                fontSize: 13,
              ),
            ),
          const SizedBox(height: 8),
          Wrap(
            spacing: 16,
            runSpacing: 4,
            children: [
              _Stat(
                Icons.arrow_downward,
                'Rx ${formatBytes(host.receivedBytes)}',
                SocColors.incoming,
              ),
              _Stat(
                Icons.arrow_upward,
                'Tx ${formatBytes(host.transmittedBytes)}',
                SocColors.outgoing,
              ),
              _Stat(
                Icons.data_usage,
                'Total ${formatBytes(host.totalBytes)}',
                SocColors.textSecondary,
              ),
              if (host.lastSeenUtc != null)
                _Stat(
                  Icons.schedule,
                  formatTime(host.lastSeenUtc),
                  SocColors.textSecondary,
                ),
            ],
          ),
        ],
      ),
    );
  }
}

class _Stat extends StatelessWidget {
  final IconData icon;
  final String text;
  final Color color;
  const _Stat(this.icon, this.text, this.color);
  @override
  Widget build(BuildContext context) => Row(
    mainAxisSize: MainAxisSize.min,
    children: [
      Icon(icon, size: 14, color: color),
      const SizedBox(width: 4),
      Text(
        text,
        style: TextStyle(color: SocColors.textSecondary, fontSize: 13),
      ),
    ],
  );
}
