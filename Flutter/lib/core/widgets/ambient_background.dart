import 'package:flutter/material.dart';

import '../theme/app_theme.dart';

class AmbientBackground extends StatelessWidget {
  const AmbientBackground({super.key, required this.child});

  final Widget child;

  @override
  Widget build(BuildContext context) =>
      CustomPaint(painter: _AmbientBackgroundPainter(), child: child);
}

class _AmbientBackgroundPainter extends CustomPainter {
  @override
  void paint(Canvas canvas, Size size) {
    canvas.drawColor(AppTheme.background, BlendMode.src);
    final gridPaint = Paint()
      ..color = AppTheme.primary.withValues(alpha: 0.035)
      ..strokeWidth = 1;
    for (var x = 28.0; x < size.width; x += 48) {
      canvas.drawLine(Offset(x, 0), Offset(x, size.height), gridPaint);
    }
    for (var y = 28.0; y < size.height; y += 48) {
      canvas.drawLine(Offset(0, y), Offset(size.width, y), gridPaint);
    }
  }

  @override
  bool shouldRepaint(covariant _AmbientBackgroundPainter oldDelegate) => false;
}
