import 'package:flutter/material.dart';

import '../models/traffic_protocol.dart';
import '../utils/format.dart';

/// Accessible horizontal-bar distribution (text labels + bars; no color-only meaning).
class ProtocolDistributionChart extends StatelessWidget {
  final List<TrafficProtocol> protocols;
  final int maxRows;
  const ProtocolDistributionChart({
    super.key,
    required this.protocols,
    this.maxRows = 8,
  });

  @override
  Widget build(BuildContext context) {
    if (protocols.isEmpty) {
      return Padding(
        padding: EdgeInsets.all(16),
        child: Text(
          'No protocol data reported.',
          style: TextStyle(color: SocColors.textSecondary),
        ),
      );
    }
    final unit = protocols.first.metric == 'bytes' ? 'bytes' : 'flows';
    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        for (final p in protocols.take(maxRows))
          Padding(
            padding: const EdgeInsets.symmetric(vertical: 5),
            child: Semantics(
              label:
                  '${p.name}: ${p.percentage?.toStringAsFixed(1) ?? 'unknown'} percent',
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  Row(
                    children: [
                      Expanded(
                        child: Text(
                          p.name,
                          style: TextStyle(color: SocColors.textPrimary),
                        ),
                      ),
                      Text(
                        p.percentage != null
                            ? '${p.percentage!.toStringAsFixed(1)}%'
                            : '—',
                        style: TextStyle(color: SocColors.textSecondary),
                      ),
                    ],
                  ),
                  const SizedBox(height: 3),
                  ClipRRect(
                    borderRadius: BorderRadius.circular(4),
                    child: LinearProgressIndicator(
                      value: ((p.percentage ?? 0) / 100).clamp(0.0, 1.0),
                      minHeight: 8,
                      backgroundColor: SocColors.border,
                      color: SocColors.incoming,
                    ),
                  ),
                ],
              ),
            ),
          ),
        Padding(
          padding: const EdgeInsets.only(top: 6),
          child: Text(
            'Share by $unit',
            style: TextStyle(
              color: SocColors.textSecondary,
              fontSize: 12,
            ),
          ),
        ),
      ],
    );
  }
}
