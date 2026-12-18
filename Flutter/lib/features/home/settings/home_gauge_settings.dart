import 'package:flutter/material.dart';
import 'package:shared_preferences/shared_preferences.dart';

/// Metrics that the backend summary genuinely supplies. Packet-rate and total
/// packet counters are intentionally absent because ntopng's current contract
/// in this project does not provide them.
enum HomeGaugeMetric {
  totalThroughput,
  incomingThroughput,
  outgoingThroughput,
  totalBytes;

  String get label => switch (this) {
    HomeGaugeMetric.totalThroughput => 'Network Throughput',
    HomeGaugeMetric.incomingThroughput => 'Incoming Throughput',
    HomeGaugeMetric.outgoingThroughput => 'Outgoing Throughput',
    HomeGaugeMetric.totalBytes => 'Total Bytes',
  };

  String get caption => switch (this) {
    HomeGaugeMetric.totalThroughput => 'TOTAL THROUGHPUT',
    HomeGaugeMetric.incomingThroughput => 'INCOMING THROUGHPUT',
    HomeGaugeMetric.outgoingThroughput => 'OUTGOING THROUGHPUT',
    HomeGaugeMetric.totalBytes => 'TOTAL TRANSFERRED',
  };

  /// Display unit for the Settings row. The value itself is formatted from the
  /// latest real summary; the unit names the family, not a fabricated reading.
  String get unit => isRate ? 'B/s' : 'B';

  IconData get icon => switch (this) {
    HomeGaugeMetric.totalThroughput => Icons.speed_outlined,
    HomeGaugeMetric.incomingThroughput => Icons.south_west,
    HomeGaugeMetric.outgoingThroughput => Icons.north_east,
    HomeGaugeMetric.totalBytes => Icons.data_usage_outlined,
  };

  bool get isRate => this != HomeGaugeMetric.totalBytes;
}

abstract interface class GaugeMetricStore {
  Future<String?> read();

  Future<void> write(String value);
}

class SharedPreferencesGaugeMetricStore implements GaugeMetricStore {
  static const _key = 'home_gauge_metric';

  @override
  Future<String?> read() async {
    final preferences = await SharedPreferences.getInstance();
    return preferences.getString(_key);
  }

  @override
  Future<void> write(String value) async {
    final preferences = await SharedPreferences.getInstance();
    await preferences.setString(_key, value);
  }
}

/// Persists the user's Home gauge selection without duplicating any traffic
/// data. The selection only changes presentation.
class HomeGaugeSettings extends ChangeNotifier {
  HomeGaugeSettings({GaugeMetricStore? store})
    : _store = store ?? SharedPreferencesGaugeMetricStore();

  final GaugeMetricStore _store;
  HomeGaugeMetric _metric = HomeGaugeMetric.totalThroughput;
  bool _loaded = false;
  bool _disposed = false;

  HomeGaugeMetric get metric => _metric;

  bool get isLoaded => _loaded;

  Future<void> load() async {
    if (_disposed) return;
    try {
      final saved = await _store.read().timeout(const Duration(seconds: 3));
      if (saved != null) {
        _metric = HomeGaugeMetric.values.firstWhere(
          (candidate) => candidate.name == saved,
          orElse: () => HomeGaugeMetric.totalThroughput,
        );
      }
    } on Exception {
      _metric = HomeGaugeMetric.totalThroughput;
    } finally {
      _loaded = true;
      _notify();
    }
  }

  Future<void> setMetric(HomeGaugeMetric metric) async {
    if (_metric == metric && _loaded) return;
    _metric = metric;
    _notify();
    try {
      await _store.write(metric.name);
    } on Exception {
      // The in-memory selection still applies for this session. The next
      // launch falls back to the last successfully stored value.
    }
  }

  void _notify() {
    if (!_disposed) notifyListeners();
  }

  @override
  void dispose() {
    if (_disposed) return;
    _disposed = true;
    super.dispose();
  }
}
