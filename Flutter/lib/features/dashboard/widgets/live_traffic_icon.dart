import 'dart:math' as math;

import 'package:flutter/material.dart';

import '../../../core/motion/app_motion.dart';
import '../../../core/theme/app_theme.dart';

/// Thin cyan live-traffic arrow with a subtle left-to-right flow.
///
/// The arrow stays fixed while short highlights travel along the shaft, which
/// keeps the header action readable and avoids a busy or heavy animation.
class LiveTrafficIcon extends StatefulWidget {
  const LiveTrafficIcon({super.key, this.size = 22, this.color});

  final double size;
  final Color? color;

  @override
  State<LiveTrafficIcon> createState() => _LiveTrafficIconState();
}

class _LiveTrafficIconState extends State<LiveTrafficIcon>
    with SingleTickerProviderStateMixin {
  late final AnimationController _flow = AnimationController(
    vsync: this,
    duration: const Duration(milliseconds: 1800),
  );
  bool _running = false;

  @override
  void didChangeDependencies() {
    super.didChangeDependencies();
    final shouldRun = AppMotion.enabled(context);
    if (shouldRun == _running) return;
    _running = shouldRun;
    if (shouldRun) {
      _flow.repeat();
    } else {
      _flow.stop();
      _flow.value = 0;
    }
  }

  @override
  void dispose() {
    _flow.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    final color = widget.color ?? AppTheme.accent;
    return AnimatedBuilder(
      animation: _flow,
      builder: (context, _) => CustomPaint(
        size: Size.square(widget.size),
        painter: _LiveTrafficPainter(
          phase: _flow.value,
          color: color,
          motion: _running,
        ),
      ),
    );
  }
}

class _LiveTrafficPainter extends CustomPainter {
  const _LiveTrafficPainter({
    required this.phase,
    required this.color,
    required this.motion,
  });

  final double phase;
  final Color color;
  final bool motion;

  @override
  void paint(Canvas canvas, Size size) {
    final scale = math.min(size.width, size.height) / 22;
    canvas.save();
    canvas.translate(
      (size.width - 22 * scale) / 2,
      (size.height - 22 * scale) / 2,
    );
    canvas.scale(scale);

    final y = 11.0;
    final arrow = Paint()
      ..color = color
      ..style = PaintingStyle.stroke
      ..strokeWidth = 1.25
      ..strokeCap = StrokeCap.round
      ..strokeJoin = StrokeJoin.round;

    final path = Path()
      ..moveTo(3.5, y)
      ..lineTo(17.6, y)
      ..moveTo(13.7, y - 4.2)
      ..lineTo(18, y)
      ..lineTo(13.7, y + 4.2);
    canvas.drawPath(path, arrow);

    final highlight = Paint()
      ..color = const Color(0xFFBAE6FD)
      ..style = PaintingStyle.stroke
      ..strokeWidth = 1.5
      ..strokeCap = StrokeCap.round;

    if (motion) {
      for (var index = 0; index < 3; index++) {
        final travel = (phase + index / 3) % 1;
        final opacity = math.sin(math.pi * travel) * 0.7;
        if (opacity <= 0.02) continue;
        final x = 4.2 + travel * 9;
        highlight.color = const Color(0xFFBAE6FD).withValues(alpha: opacity);
        canvas.drawLine(Offset(x, y), Offset(x + 2.6, y), highlight);
      }
    }

    canvas.restore();
  }

  @override
  bool shouldRepaint(_LiveTrafficPainter oldDelegate) =>
      oldDelegate.phase != phase ||
      oldDelegate.color != color ||
      oldDelegate.motion != motion;
}
