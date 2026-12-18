import 'package:flutter/material.dart';

import '../../../core/theme/app_theme.dart';

/// Traffic views share the application's light palette so Hosts and Flows
/// remain consistent with the rest of the workspace.
class SocColors {
  // The shared artwork is painted once by AppBackground at the app root.
  // Traffic screens stay transparent so the image is visible behind cards.
  static const background = Colors.transparent;
  static Color get surface => AppTheme.surface;
  static Color get border => AppTheme.border;
  static Color get textPrimary => AppTheme.text;
  static Color get textSecondary => AppTheme.muted;
  static Color get incoming => AppTheme.primary;
  static Color get outgoing => AppTheme.warning;
  static Color get ok => AppTheme.success;
  static Color get danger => AppTheme.danger;
}

const _byteUnits = ['B', 'KB', 'MB', 'GB', 'TB'];

String formatBytes(num? bytes) {
  if (bytes == null) return '—';
  var v = bytes.toDouble();
  var i = 0;
  while (v >= 1024 && i < _byteUnits.length - 1) {
    v /= 1024;
    i++;
  }
  return '${v.toStringAsFixed(i == 0 ? 0 : 1)} ${_byteUnits[i]}';
}

/// ntopng reports bits/s; converted to bytes/s for display.
String formatRate(double? bitsPerSecond) {
  if (bitsPerSecond == null) return '—';
  return '${formatBytes(bitsPerSecond / 8)}/s';
}

/// Packet rate text. Returns an em dash when ntopng supplied no rate.
String formatPacketRate(double? packetsPerSecond) {
  if (packetsPerSecond == null) return '—';
  final value = packetsPerSecond.abs();
  final text = value >= 100
      ? value.toStringAsFixed(0)
      : value.toStringAsFixed(value >= 10 ? 1 : 2);
  return '$text pkt/s';
}

/// Flow duration text derived only from a duration reported by ntopng.
String formatDuration(int? seconds) {
  if (seconds == null || seconds < 0) return '—';
  if (seconds < 60) return '${seconds}s';
  final minutes = seconds ~/ 60;
  if (minutes < 60) return '${minutes}m ${seconds % 60}s';
  final hours = minutes ~/ 60;
  return '${hours}h ${minutes % 60}m';
}

String formatTime(DateTime? t) => formatTimeFrom(t, DateTime.now());

/// Clock-injectable variant used by freshness-aware views and tests.
String formatTimeFrom(DateTime? t, DateTime now) {
  if (t == null) return '—';
  final d = now.difference(t.toLocal());
  if (d.inSeconds < 60) return '${d.inSeconds < 0 ? 0 : d.inSeconds}s ago';
  if (d.inMinutes < 60) return '${d.inMinutes}m ago';
  if (d.inHours < 24) return '${d.inHours}h ago';
  return '${d.inDays}d ago';
}

/// Safe parsing helpers shared by models.
///
/// Accepts ISO-8601 strings as well as Unix epoch seconds/milliseconds in
/// case an ntopng version returns numeric timestamps. No value is invented
/// when the input cannot be interpreted.
DateTime? parseTime(dynamic v) {
  if (v is String) {
    final text = v.trim();
    if (text.isEmpty) return null;
    final numeric = int.tryParse(text);
    if (numeric != null) return _fromEpoch(numeric);
    return DateTime.tryParse(text);
  }
  if (v is num) {
    final numeric = v.toInt();
    return _fromEpoch(numeric);
  }
  return null;
}

DateTime? _fromEpoch(int value) {
  if (value <= 0) return null;
  return value > 100000000000
      ? DateTime.fromMillisecondsSinceEpoch(value, isUtc: true)
      : DateTime.fromMillisecondsSinceEpoch(value * 1000, isUtc: true);
}

int? asInt(dynamic v) {
  if (v is int) return v;
  if (v is num) return v.toInt();
  if (v is String) return int.tryParse(v);
  return null;
}

double? asDouble(dynamic v) {
  if (v is num) return v.toDouble();
  if (v is String) return double.tryParse(v);
  return null;
}

String? asString(dynamic v) => v is String && v.isNotEmpty ? v : null;
