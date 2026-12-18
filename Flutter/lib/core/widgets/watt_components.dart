import 'dart:math' as math;

import 'package:flutter/material.dart';

import '../theme/app_theme.dart';

/// A one-pixel separator that keeps content cardless while still readable.
class WattHairline extends StatelessWidget {
  const WattHairline({super.key, this.indent = 0, this.endIndent = 0});

  final double indent;
  final double endIndent;

  @override
  Widget build(BuildContext context) => Padding(
    padding: EdgeInsetsDirectional.only(start: indent, end: endIndent),
    child: Container(height: 1, color: AppTheme.hairline),
  );
}

class WattVerticalDivider extends StatelessWidget {
  const WattVerticalDivider({super.key, this.height = 36});

  final double height;

  @override
  Widget build(BuildContext context) =>
      Container(width: 1, height: height, color: AppTheme.hairline);
}

/// Small functional heading. No descriptive subtitle is required.
class WattSectionHeader extends StatelessWidget {
  const WattSectionHeader({super.key, required this.title, this.trailing});

  final String title;
  final Widget? trailing;

  @override
  Widget build(BuildContext context) => Padding(
    padding: const EdgeInsets.only(bottom: 10),
    child: Row(
      children: [
        Expanded(
          child: Text(
            title,
            style: Theme.of(context).textTheme.titleMedium
                ?.copyWith(fontWeight: FontWeight.w600, letterSpacing: -0.1),
          ),
        ),
        ?trailing,
      ],
    ),
  );
}

/// Frameless metric used in three-column strips.
class WattMetric extends StatelessWidget {
  const WattMetric({
    super.key,
    required this.value,
    required this.label,
    this.color,
    this.semanticLabel,
  });

  final String value;
  final String label;
  final Color? color;
  final String? semanticLabel;

  @override
  Widget build(BuildContext context) => Semantics(
    label: semanticLabel ?? '$label: $value',
    child: Column(
      mainAxisSize: MainAxisSize.min,
      children: [
        FittedBox(
          fit: BoxFit.scaleDown,
          child: Text(
            value,
            maxLines: 1,
            style: Theme.of(context).textTheme.titleLarge?.copyWith(
              fontSize: 22,
              fontWeight: FontWeight.w700,
              color: color,
              letterSpacing: -0.5,
            ),
          ),
        ),
        const SizedBox(height: 3),
        Text(
          label,
          maxLines: 1,
          overflow: TextOverflow.ellipsis,
          textAlign: TextAlign.center,
          style: TextStyle(color: AppTheme.muted, fontSize: 10.5),
        ),
      ],
    ),
  );
}

/// Compact status pill used beside the gauge kicker.
class WattStatusPill extends StatelessWidget {
  const WattStatusPill({
    super.key,
    required this.label,
    required this.color,
    this.showDot = true,
  });

  final String label;
  final Color color;
  final bool showDot;

  @override
  Widget build(BuildContext context) => Container(
    padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 3.5),
    decoration: BoxDecoration(
      color: color.withValues(alpha: 0.09),
      borderRadius: BorderRadius.circular(20),
      border: Border.all(color: color.withValues(alpha: 0.30)),
    ),
    child: Row(
      mainAxisSize: MainAxisSize.min,
      children: [
        if (showDot) ...[
          Container(
            width: 5,
            height: 5,
            decoration: BoxDecoration(color: color, shape: BoxShape.circle),
          ),
          const SizedBox(width: 5),
        ],
        Text(
          label,
          style: TextStyle(
            color: color,
            fontSize: 9.5,
            fontWeight: FontWeight.w700,
            letterSpacing: 0.2,
          ),
        ),
      ],
    ),
  );
}

/// Three-column telemetry value: 16px value, 11px unit, 10.5px label.
class WattTelemetryMetric extends StatelessWidget {
  const WattTelemetryMetric({
    super.key,
    required this.value,
    required this.label,
    this.unit = '',
    this.color,
    this.valueColor,
  });

  final String value;
  final String unit;
  final String label;
  final Color? color;
  final Color? valueColor;

  @override
  Widget build(BuildContext context) => Semantics(
    label: '$label: $value $unit',
    child: Column(
      mainAxisSize: MainAxisSize.min,
      children: [
        FittedBox(
          fit: BoxFit.scaleDown,
          child: Text.rich(
            TextSpan(
              text: value,
              style: TextStyle(
                color: valueColor ?? AppTheme.text,
                fontSize: 16,
                fontWeight: FontWeight.w700,
                fontFeatures: const [FontFeature.tabularFigures()],
              ),
              children: [
                if (unit.isNotEmpty)
                  TextSpan(
                    text: ' $unit',
                    style: TextStyle(
                      color: color ?? AppTheme.muted,
                      fontSize: 11,
                      fontWeight: FontWeight.w500,
                      fontFeatures: const [FontFeature.tabularFigures()],
                    ),
                  ),
              ],
            ),
            maxLines: 1,
          ),
        ),
        const SizedBox(height: 2),
        Text(
          label,
          maxLines: 1,
          overflow: TextOverflow.ellipsis,
          textAlign: TextAlign.center,
          style: TextStyle(color: AppTheme.muted, fontSize: 10.5),
        ),
      ],
    ),
  );
}

/// Uppercase two-line summary value used below a hairline.
class WattSummaryMetric extends StatelessWidget {
  const WattSummaryMetric({
    super.key,
    required this.label,
    required this.value,
    this.unit = '',
    this.color,
  });

  final String label;
  final String value;
  final String unit;
  final Color? color;

  @override
  Widget build(BuildContext context) => Semantics(
    label: '$label: $value $unit',
    child: Column(
      mainAxisSize: MainAxisSize.min,
      children: [
        Text(
          label.toUpperCase(),
          maxLines: 1,
          overflow: TextOverflow.ellipsis,
          textAlign: TextAlign.center,
          style: TextStyle(
            color: AppTheme.muted,
            fontSize: 10,
            fontWeight: FontWeight.w500,
            letterSpacing: 0.7,
          ),
        ),
        const SizedBox(height: 4),
        FittedBox(
          fit: BoxFit.scaleDown,
          child: Text.rich(
            TextSpan(
              text: value,
              style: TextStyle(
                color: color ?? AppTheme.text,
                fontSize: 14,
                fontWeight: FontWeight.w700,
                fontFeatures: const [FontFeature.tabularFigures()],
              ),
              children: [
                if (unit.isNotEmpty)
                  TextSpan(
                    text: ' $unit',
                    style: TextStyle(
                      color: AppTheme.muted,
                      fontSize: 10,
                      fontWeight: FontWeight.w500,
                    ),
                  ),
              ],
            ),
            maxLines: 1,
          ),
        ),
      ],
    ),
  );
}

/// Restrained inline notice for stale, partial, or error conditions.
class WattNotice extends StatelessWidget {
  const WattNotice({
    super.key,
    required this.icon,
    required this.message,
    this.color,
    this.action,
    this.onClose,
  });

  final IconData icon;
  final String message;
  final Color? color;
  final Widget? action;
  final VoidCallback? onClose;

  @override
  Widget build(BuildContext context) {
    final tone = color ?? AppTheme.warning;
    return Container(
      width: double.infinity,
      margin: const EdgeInsets.only(bottom: 10),
      padding: EdgeInsets.fromLTRB(11, 9, onClose == null ? 11 : 2, 9),
      decoration: BoxDecoration(
        color: tone.withValues(alpha: 0.07),
        borderRadius: BorderRadius.circular(10),
        border: Border.all(color: tone.withValues(alpha: 0.28)),
      ),
      child: Row(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Icon(icon, size: 16, color: tone),
          const SizedBox(width: 8),
          Expanded(
            child: Text(
              message,
              style: TextStyle(color: AppTheme.text, fontSize: 11, height: 1.4),
            ),
          ),
          ?action,
          if (onClose != null)
            IconButton(
              tooltip: 'Dismiss',
              visualDensity: VisualDensity.compact,
              onPressed: onClose,
              icon: const Icon(Icons.close, size: 15),
            ),
        ],
      ),
    );
  }
}

/// Honest loading, empty, error, or unavailable state.
class WattStateView extends StatelessWidget {
  const WattStateView({
    super.key,
    required this.icon,
    required this.title,
    this.message,
    this.action,
    this.compact = false,
  });

  final IconData icon;
  final String title;
  final String? message;
  final Widget? action;
  final bool compact;

  @override
  Widget build(BuildContext context) => Padding(
    padding: EdgeInsets.symmetric(vertical: compact ? 16 : 34),
    child: Center(
      child: Column(
        mainAxisSize: MainAxisSize.min,
        children: [
          Icon(icon, size: compact ? 22 : 30, color: AppTheme.muted),
          const SizedBox(height: 10),
          Text(
            title,
            textAlign: TextAlign.center,
            style: Theme.of(context).textTheme.titleMedium,
          ),
          if (message != null) ...[
            const SizedBox(height: 4),
            Text(
              message!,
              textAlign: TextAlign.center,
              style: TextStyle(
                color: AppTheme.muted,
                fontSize: 11.5,
                height: 1.4,
              ),
            ),
          ],
          if (action != null) ...[const SizedBox(height: 10), action!],
        ],
      ),
    ),
  );
}

/// Semi-circular throughput gauge based on the approved 258x146 reference.
///
/// The geometry mirrors the reference SVG (`viewBox 0 0 210 118`, radius 84,
/// 180-degree sweep, 10px stroke). [fraction] is supplied by the caller from
/// actual session samples; the widget never generates movement or values.
class WattTrafficGauge extends StatelessWidget {
  const WattTrafficGauge({
    super.key,
    required this.value,
    required this.unit,
    required this.state,
    required this.fraction,
    this.caption,
    this.icon,
    this.color,
    this.width = 258,
  });

  static const referenceWidth = 258.0;
  static const referenceHeight = 146.0;

  final String value;
  final String unit;
  final String state;
  final double fraction;
  final String? caption;
  final IconData? icon;
  final Color? color;
  final double width;

  @override
  Widget build(BuildContext context) {
    final accent = color ?? AppTheme.primary;
    final height = width * referenceHeight / referenceWidth;
    return Semantics(
      label: '${caption ?? 'Network metric'} $value $unit. $state.',
      child: SizedBox(
        width: width,
        height: height,
        child: Stack(
          alignment: Alignment.bottomCenter,
          children: [
            Positioned.fill(
              child: TweenAnimationBuilder<double>(
                tween: Tween<double>(begin: 0, end: fraction.clamp(0, 1)),
                duration: const Duration(milliseconds: 650),
                curve: Curves.easeOutCubic,
                builder: (context, animated, _) => CustomPaint(
                  painter: _SemiGaugePainter(
                    value: animated,
                    accent: accent,
                    track: AppTheme.hairline,
                  ),
                ),
              ),
            ),
            Padding(
              padding: EdgeInsets.only(bottom: width * 0.035),
              child: Column(
                mainAxisSize: MainAxisSize.min,
                children: [
                  if (icon != null) ...[
                    Icon(icon, size: 16, color: accent),
                    const SizedBox(height: 4),
                  ],
                  FittedBox(
                    fit: BoxFit.scaleDown,
                    child: Row(
                      crossAxisAlignment: CrossAxisAlignment.baseline,
                      textBaseline: TextBaseline.alphabetic,
                      mainAxisSize: MainAxisSize.min,
                      children: [
                        Text(
                          value,
                          maxLines: 1,
                          style: TextStyle(
                            color: AppTheme.text,
                            fontSize: 36,
                            fontWeight: FontWeight.w700,
                            letterSpacing: -1.4,
                            height: 1,
                          ),
                        ),
                        if (unit.isNotEmpty) ...[
                          const SizedBox(width: 5),
                          Text(
                            unit,
                            style: TextStyle(
                              color: accent,
                              fontSize: 15,
                              fontWeight: FontWeight.w600,
                            ),
                          ),
                        ],
                      ],
                    ),
                  ),
                  if (caption != null) ...[
                    const SizedBox(height: 6),
                    Text(
                      caption!,
                      textAlign: TextAlign.center,
                      style: TextStyle(
                        color: AppTheme.muted,
                        fontSize: 10.5,
                        fontWeight: FontWeight.w500,
                        letterSpacing: 0.15,
                      ),
                    ),
                  ],
                ],
              ),
            ),
          ],
        ),
      ),
    );
  }
}

class _SemiGaugePainter extends CustomPainter {
  const _SemiGaugePainter({
    required this.value,
    required this.accent,
    required this.track,
  });

  final double value;
  final Color accent;
  final Color track;

  static const _viewWidth = 210.0;
  static const _viewHeight = 118.0;
  static const _center = Offset(105, 104);
  static const _radius = 84.0;
  static const _start = math.pi;
  static const _sweep = math.pi;

  @override
  void paint(Canvas canvas, Size size) {
    final scale = math.min(size.width / _viewWidth, size.height / _viewHeight);
    final dx = (size.width - _viewWidth * scale) / 2;
    final center = Offset(
      dx + _center.dx * scale,
      _center.dy * scale + (size.height - _viewHeight * scale) / 2,
    );
    final rect = Rect.fromCircle(center: center, radius: _radius * scale);
    final stroke = 10 * scale;

    final trackPaint = Paint()
      ..style = PaintingStyle.stroke
      ..strokeWidth = stroke
      ..strokeCap = StrokeCap.round
      ..color = track;
    canvas.drawArc(rect, _start, _sweep, false, trackPaint);

    if (value <= 0) return;

    final progress = _sweep * value;

    final glow = Paint()
      ..style = PaintingStyle.stroke
      ..strokeWidth = stroke + 5 * scale
      ..strokeCap = StrokeCap.round
      ..color = accent.withValues(alpha: 0.22)
      ..maskFilter = MaskFilter.blur(BlurStyle.normal, 5 * scale);
    canvas.drawArc(rect, _start, progress, false, glow);

    final body = Paint()
      ..style = PaintingStyle.stroke
      ..strokeWidth = stroke
      ..strokeCap = StrokeCap.round
      ..shader = LinearGradient(
        begin: Alignment.centerLeft,
        end: Alignment.centerRight,
        colors: [accent.withValues(alpha: 0.48), accent],
      ).createShader(rect);
    canvas.drawArc(rect, _start, progress, false, body);

    final angle = _start + progress;
    final tip = Offset(
      center.dx + rect.width / 2 * math.cos(angle),
      center.dy + rect.height / 2 * math.sin(angle),
    );
    canvas.drawCircle(
      tip,
      8 * scale,
      Paint()
        ..color = accent.withValues(alpha: 0.30)
        ..maskFilter = MaskFilter.blur(BlurStyle.normal, 4 * scale),
    );
    canvas.drawCircle(tip, 4.5 * scale, Paint()..color = AppTheme.background);
    canvas.drawCircle(
      tip,
      4.5 * scale,
      Paint()
        ..style = PaintingStyle.stroke
        ..strokeWidth = 2 * scale
        ..color = accent,
    );
  }

  @override
  bool shouldRepaint(_SemiGaugePainter oldDelegate) =>
      oldDelegate.value != value ||
      oldDelegate.accent != accent ||
      oldDelegate.track != track;
}
