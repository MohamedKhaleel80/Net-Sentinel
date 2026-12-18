import 'dart:math' as math;

import 'package:fl_chart/fl_chart.dart';
import 'package:flutter/material.dart';

import '../../../core/theme/app_theme.dart';
import '../utils/format.dart';

/// One real polled measurement. History is built only from actual polling results.
class RateSample {
  final DateTime time;
  final double? incomingBps;
  final double? outgoingBps;
  const RateSample(this.time, this.incomingBps, this.outgoingBps);
}

/// Compact, real-data bar chart for Home.
///
/// Day bars are built exclusively from samples this session actually measured.
/// Week and month stay explicit about the backend contract: it exposes current
/// ntopng totals, not stored historical buckets, so no synthetic history is
/// shown.
class TrafficHighlightsChart extends StatefulWidget {
  const TrafficHighlightsChart({super.key, required this.samples});

  final List<RateSample> samples;

  @override
  State<TrafficHighlightsChart> createState() => _TrafficHighlightsChartState();
}

enum _TrafficPeriod { day, week, month }

class _TrafficHighlightsChartState extends State<TrafficHighlightsChart> {
  _TrafficPeriod _period = _TrafficPeriod.day;
  int _selected = -1;

  List<RateSample> get _daySamples {
    if (widget.samples.length <= 12) return widget.samples;
    return widget.samples.sublist(widget.samples.length - 12);
  }

  @override
  void didUpdateWidget(covariant TrafficHighlightsChart oldWidget) {
    super.didUpdateWidget(oldWidget);
    final samples = _daySamples;
    if (samples.isEmpty) {
      _selected = -1;
    } else if (_selected < 0 || _selected >= samples.length - 1) {
      _selected = samples.length - 1;
    }
  }

  double _total(RateSample sample) =>
      (sample.incomingBps ?? 0) + (sample.outgoingBps ?? 0);

  String _clock(DateTime time) =>
      '${time.hour.toString().padLeft(2, '0')}:'
      '${time.minute.toString().padLeft(2, '0')}';

  @override
  Widget build(BuildContext context) {
    final samples = _daySamples;
    final selected = samples.isEmpty
        ? -1
        : (_selected < 0
              ? samples.length - 1
              : _selected.clamp(0, samples.length - 1));
    final selectedSample = selected < 0 ? null : samples[selected];
    final selectedText = _period != _TrafficPeriod.day
        ? 'Live samples only'
        : selectedSample == null
        ? '—'
        : '${_clock(selectedSample.time)} · ${formatRate(_total(selectedSample))}';

    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        Row(
          children: [
            const Text(
              'Traffic',
              style: TextStyle(fontSize: 13, fontWeight: FontWeight.w700),
            ),
            const SizedBox(width: 10),
            Expanded(
              child: Text(
                selectedText,
                maxLines: 1,
                overflow: TextOverflow.ellipsis,
                style: TextStyle(
                  color: AppTheme.accent,
                  fontSize: 11,
                  fontWeight: FontWeight.w600,
                  fontFeatures: const [FontFeature.tabularFigures()],
                ),
              ),
            ),
            const SizedBox(width: 8),
            for (final period in _TrafficPeriod.values)
              InkWell(
                onTap: () => setState(() {
                  _period = period;
                  _selected = samples.length - 1;
                }),
                borderRadius: BorderRadius.circular(4),
                child: Padding(
                  padding: const EdgeInsets.symmetric(
                    horizontal: 5,
                    vertical: 4,
                  ),
                  child: Text(
                    switch (period) {
                      _TrafficPeriod.day => 'Day',
                      _TrafficPeriod.week => 'Week',
                      _TrafficPeriod.month => 'Month',
                    },
                    style: TextStyle(
                      color: _period == period
                          ? AppTheme.accent
                          : AppTheme.muted,
                      fontSize: 11,
                      fontWeight: FontWeight.w600,
                    ),
                  ),
                ),
              ),
          ],
        ),
        const SizedBox(height: 14),
        if (_period != _TrafficPeriod.day)
          Padding(
            padding: const EdgeInsets.only(bottom: 8),
            child: Text(
              'This backend exposes the current ntopng summary, not stored '
              'weekly or monthly totals. Only real live samples are charted.',
              style: TextStyle(
                color: AppTheme.muted,
                fontSize: 10.5,
                height: 1.45,
              ),
            ),
          )
        else if (samples.length < 2)
          Padding(
            padding: const EdgeInsets.only(bottom: 8),
            child: Text(
              'Building traffic history from live samples. At least two polls '
              'are needed for the chart.',
              style: TextStyle(
                color: AppTheme.muted,
                fontSize: 10.5,
                height: 1.45,
              ),
            ),
          )
        else
          _bars(samples, selected),
      ],
    );
  }

  Widget _bars(List<RateSample> samples, int selected) {
    var maximum = 0.0;
    for (final sample in samples) {
      maximum = math.max(maximum, _total(sample));
    }
    if (maximum <= 0) maximum = 1;

    return Column(
      children: [
        SizedBox(
          height: 112,
          child: Row(
            crossAxisAlignment: CrossAxisAlignment.end,
            children: [
              for (var index = 0; index < samples.length; index++) ...[
                if (index > 0) const SizedBox(width: 4),
                Expanded(
                  child: InkWell(
                    onTap: () => setState(() => _selected = index),
                    borderRadius: BorderRadius.circular(3),
                    child: Align(
                      alignment: Alignment.bottomCenter,
                      child: FractionallySizedBox(
                        widthFactor: 0.58,
                        heightFactor: math.max(
                          0.06,
                          _total(samples[index]) / maximum,
                        ),
                        child: Container(
                          decoration: BoxDecoration(
                            color: index == selected
                                ? AppTheme.accent
                                : AppTheme.primary.withValues(alpha: 0.22),
                            borderRadius: BorderRadius.circular(3),
                            boxShadow: index == selected
                                ? [
                                    BoxShadow(
                                      color: AppTheme.accent.withValues(
                                        alpha: 0.25,
                                      ),
                                      blurRadius: 8,
                                    ),
                                  ]
                                : null,
                          ),
                        ),
                      ),
                    ),
                  ),
                ),
              ],
            ],
          ),
        ),
        Container(height: 1, color: AppTheme.hairline),
        const SizedBox(height: 7),
        Row(
          children: [
            for (var index = 0; index < samples.length; index++) ...[
              if (index > 0) const SizedBox(width: 4),
              Expanded(
                child: Text(
                  _clock(samples[index].time),
                  maxLines: 1,
                  textAlign: TextAlign.center,
                  overflow: TextOverflow.fade,
                  softWrap: false,
                  style: TextStyle(
                    color: index == selected ? AppTheme.accent : AppTheme.muted,
                    fontSize: 10,
                    fontWeight: FontWeight.w500,
                  ),
                ),
              ),
            ],
          ],
        ),
      ],
    );
  }
}

class TrafficRateChart extends StatelessWidget {
  final List<RateSample> samples;
  const TrafficRateChart({super.key, required this.samples});

  @override
  Widget build(BuildContext context) {
    if (samples.length < 2) {
      return Padding(
        padding: EdgeInsets.all(16),
        child: Text(
          'No traffic history is available from ntopng through this API. A live chart builds as the page '
          'polls (enable Live updates); at least two samples are needed.',
          style: TextStyle(color: SocColors.textSecondary),
        ),
      );
    }
    final t0 = samples.first.time;
    List<FlSpot> spots(double? Function(RateSample) pick) => [
      for (final s in samples)
        if (pick(s) != null)
          FlSpot(
            s.time.difference(t0).inSeconds.toDouble(),
            pick(s)! / 8,
          ), // bytes/s
    ];
    LineChartBarData line(List<FlSpot> pts, Color c) => LineChartBarData(
      spots: pts,
      isCurved: false,
      color: c,
      barWidth: 2,
      dotData: const FlDotData(show: false),
    );

    return Column(
      children: [
        SizedBox(
          height: 180,
          child: LineChart(
            LineChartData(
              gridData: FlGridData(
                show: true,
                getDrawingHorizontalLine: (_) =>
                    FlLine(color: SocColors.border, strokeWidth: 1),
              ),
              borderData: FlBorderData(show: false),
              titlesData: FlTitlesData(
                topTitles: const AxisTitles(
                  sideTitles: SideTitles(showTitles: false),
                ),
                rightTitles: const AxisTitles(
                  sideTitles: SideTitles(showTitles: false),
                ),
                bottomTitles: const AxisTitles(
                  sideTitles: SideTitles(showTitles: false),
                ),
                leftTitles: AxisTitles(
                  sideTitles: SideTitles(
                    showTitles: true,
                    reservedSize: 64,
                    getTitlesWidget: (v, _) => Text(
                      formatRate(v * 8),
                      style: TextStyle(
                        color: SocColors.textSecondary,
                        fontSize: 10,
                      ),
                    ),
                  ),
                ),
              ),
              lineBarsData: [
                line(spots((s) => s.incomingBps), SocColors.incoming),
                line(spots((s) => s.outgoingBps), SocColors.outgoing),
              ],
            ),
          ),
        ),
        const SizedBox(height: 8),
        Row(
          mainAxisAlignment: MainAxisAlignment.center,
          children: [
            Icon(Icons.circle, size: 10, color: SocColors.incoming),
            SizedBox(width: 4),
            Text(
              'Incoming',
              style: TextStyle(color: SocColors.textSecondary, fontSize: 12),
            ),
            SizedBox(width: 16),
            Icon(Icons.circle, size: 10, color: SocColors.outgoing),
            SizedBox(width: 4),
            Text(
              'Outgoing',
              style: TextStyle(color: SocColors.textSecondary, fontSize: 12),
            ),
          ],
        ),
      ],
    );
  }
}
