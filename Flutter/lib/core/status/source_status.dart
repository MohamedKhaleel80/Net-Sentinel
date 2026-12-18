import 'package:flutter/material.dart';

import '../theme/app_theme.dart';

/// Shared status vocabulary used by traffic, Snort, and enforcement views.
///
/// A single green badge is never used to compress independent conditions.
/// Each dependency/query is represented by its own [StatusCheck].
enum SourceStatus {
  healthy,
  connected,
  noData,
  stale,
  degraded,
  unavailable,
  unknown,
}

extension SourceStatusPresentation on SourceStatus {
  String get label => switch (this) {
    SourceStatus.healthy => 'Healthy',
    SourceStatus.connected => 'Connected',
    SourceStatus.noData => 'No data',
    SourceStatus.stale => 'Stale',
    SourceStatus.degraded => 'Degraded',
    SourceStatus.unavailable => 'Unavailable',
    SourceStatus.unknown => 'Unknown',
  };

  Color get color => switch (this) {
    SourceStatus.healthy => AppTheme.success,
    SourceStatus.connected => AppTheme.primary,
    SourceStatus.noData => AppTheme.muted,
    SourceStatus.stale => AppTheme.warning,
    SourceStatus.degraded => AppTheme.high,
    SourceStatus.unavailable => AppTheme.danger,
    SourceStatus.unknown => AppTheme.muted,
  };

  IconData get icon => switch (this) {
    SourceStatus.healthy => Icons.check_circle_outline,
    SourceStatus.connected => Icons.link,
    SourceStatus.noData => Icons.inbox_outlined,
    SourceStatus.stale => Icons.history,
    SourceStatus.degraded => Icons.warning_amber_outlined,
    SourceStatus.unavailable => Icons.cloud_off_outlined,
    SourceStatus.unknown => Icons.help_outline,
  };

  bool get isPositive =>
      this == SourceStatus.healthy || this == SourceStatus.connected;
}

/// A condition with a timestamp and safe diagnostic detail.
///
/// The detail must not contain credentials, tokens, or raw exception payloads.
class StatusCheck {
  const StatusCheck({
    required this.label,
    required this.status,
    required this.detail,
    this.timestamp,
  });

  final String label;
  final SourceStatus status;
  final String detail;
  final DateTime? timestamp;
}

/// Classifies data freshness from the age of the last successful query.
///
/// This never uses the age of the last security event; no event is not the
/// same thing as stale health data.
SourceStatus dataFreshnessStatus({
  required DateTime? lastSuccess,
  required Duration threshold,
  DateTime? now,
  bool latestRequestFailed = false,
}) {
  if (lastSuccess == null) {
    return latestRequestFailed
        ? SourceStatus.unavailable
        : SourceStatus.unknown;
  }
  final age = (now ?? DateTime.now()).difference(lastSuccess);
  if (latestRequestFailed || age > threshold) return SourceStatus.stale;
  return SourceStatus.healthy;
}

String formatStatusTimestamp(DateTime? value) {
  if (value == null) return 'not available';
  final local = value.toLocal();
  String two(int number) => number.toString().padLeft(2, '0');
  return '${local.year}-${two(local.month)}-${two(local.day)} '
      '${two(local.hour)}:${two(local.minute)}:${two(local.second)}';
}

String formatStatusAge(DateTime? value, {DateTime? now}) {
  if (value == null) return 'no successful timestamp';
  final difference = (now ?? DateTime.now()).difference(value);
  if (difference.inSeconds < 5) return 'just now';
  if (difference.inSeconds < 60) return '${difference.inSeconds}s ago';
  if (difference.inMinutes < 60) return '${difference.inMinutes}m ago';
  if (difference.inHours < 24) return '${difference.inHours}h ago';
  return '${difference.inDays}d ago';
}

class StatusPill extends StatelessWidget {
  const StatusPill({
    super.key,
    required this.status,
    this.overrideLabel,
    this.compact = false,
  });

  final SourceStatus status;
  final String? overrideLabel;
  final bool compact;

  @override
  Widget build(BuildContext context) {
    final color = status.color;
    return Semantics(
      label: 'Status: ${overrideLabel ?? status.label}',
      child: Container(
        padding: EdgeInsets.symmetric(
          horizontal: compact ? 7 : 9,
          vertical: compact ? 3 : 5,
        ),
        decoration: BoxDecoration(
          color: color.withValues(alpha: 0.10),
          borderRadius: BorderRadius.circular(20),
          border: Border.all(color: color.withValues(alpha: 0.4)),
        ),
        child: Row(
          mainAxisSize: MainAxisSize.min,
          children: [
            Icon(status.icon, size: compact ? 11 : 13, color: color),
            const SizedBox(width: 5),
            Text(
              overrideLabel ?? status.label,
              style: TextStyle(
                color: color,
                fontSize: compact ? 9 : 10,
                fontWeight: FontWeight.w700,
              ),
            ),
          ],
        ),
      ),
    );
  }
}

/// Presents independent status checks. It deliberately has no aggregate
/// green light: callers can show an explicitly derived overall state if they
/// also show every contributing check.
class SourceStatusPanel extends StatelessWidget {
  const SourceStatusPanel({
    super.key,
    required this.title,
    required this.checks,
    this.subtitle,
    this.footer,
    this.padding = const EdgeInsets.all(14),
  });

  final String title;
  final String? subtitle;
  final List<StatusCheck> checks;
  final String? footer;
  final EdgeInsets padding;

  @override
  Widget build(BuildContext context) {
    return Card(
      child: Padding(
        padding: padding,
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Text(
              title,
              style: const TextStyle(fontWeight: FontWeight.w700, fontSize: 13),
            ),
            if (subtitle != null) ...[
              const SizedBox(height: 3),
              Text(
                subtitle!,
                style: TextStyle(
                  color: AppTheme.muted,
                  fontSize: 10,
                  height: 1.4,
                ),
              ),
            ],
            const SizedBox(height: 10),
            for (var index = 0; index < checks.length; index++) ...[
              _StatusCheckRow(check: checks[index]),
              if (index < checks.length - 1)
                Divider(height: 17, color: AppTheme.border),
            ],
            if (footer != null) ...[
              const SizedBox(height: 10),
              Text(
                footer!,
                style: TextStyle(
                  color: AppTheme.subtle,
                  fontSize: 9.5,
                  height: 1.45,
                ),
              ),
            ],
          ],
        ),
      ),
    );
  }
}

class _StatusCheckRow extends StatelessWidget {
  const _StatusCheckRow({required this.check});

  final StatusCheck check;

  @override
  Widget build(BuildContext context) {
    return Row(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        Icon(check.status.icon, size: 16, color: check.status.color),
        const SizedBox(width: 8),
        Expanded(
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              Row(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  Expanded(
                    child: Text(
                      check.label,
                      style: const TextStyle(
                        fontSize: 11,
                        fontWeight: FontWeight.w600,
                      ),
                    ),
                  ),
                  const SizedBox(width: 8),
                  StatusPill(status: check.status, compact: true),
                ],
              ),
              const SizedBox(height: 2),
              Text(
                check.timestamp == null
                    ? check.detail
                    : '${check.detail} · ${formatStatusTimestamp(check.timestamp)}',
                style: TextStyle(
                  color: AppTheme.muted,
                  fontSize: 10,
                  height: 1.4,
                ),
              ),
            ],
          ),
        ),
      ],
    );
  }
}

/// Compact query-status strip for list screens (Hosts and Flows).
class DataSourceStatusBar extends StatelessWidget {
  const DataSourceStatusBar({
    super.key,
    required this.status,
    required this.message,
    this.lastSuccess,
    this.extra,
    this.onRefresh,
    this.refreshing = false,
  });

  final SourceStatus status;
  final String message;
  final DateTime? lastSuccess;
  final String? extra;
  final VoidCallback? onRefresh;
  final bool refreshing;

  @override
  Widget build(BuildContext context) {
    final color = status.color;
    return Container(
      width: double.infinity,
      padding: const EdgeInsets.fromLTRB(12, 9, 6, 9),
      decoration: BoxDecoration(
        color: color.withValues(alpha: 0.06),
        border: Border(
          bottom: BorderSide(color: color.withValues(alpha: 0.28)),
        ),
      ),
      child: Row(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Icon(status.icon, size: 16, color: color),
          const SizedBox(width: 8),
          Expanded(
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Wrap(
                  spacing: 8,
                  runSpacing: 4,
                  crossAxisAlignment: WrapCrossAlignment.center,
                  children: [
                    StatusPill(status: status, compact: true),
                    if (lastSuccess != null)
                      Text(
                        'Last success ${formatStatusAge(lastSuccess)} '
                        '(${formatStatusTimestamp(lastSuccess)})',
                        style: TextStyle(
                          color: AppTheme.subtle,
                          fontSize: 9.5,
                        ),
                      ),
                  ],
                ),
                const SizedBox(height: 3),
                Text(
                  extra == null ? message : '$message $extra',
                  style: TextStyle(
                    color: AppTheme.muted,
                    fontSize: 10,
                    height: 1.4,
                  ),
                ),
              ],
            ),
          ),
          if (onRefresh != null)
            IconButton(
              tooltip: 'Refresh data',
              visualDensity: VisualDensity.compact,
              onPressed: refreshing ? null : onRefresh,
              icon: refreshing
                  ? const SizedBox.square(
                      dimension: 15,
                      child: CircularProgressIndicator(strokeWidth: 2),
                    )
                  : const Icon(Icons.refresh, size: 18),
            ),
        ],
      ),
    );
  }
}
