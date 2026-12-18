import 'package:flutter/material.dart';

import '../theme/app_theme.dart';

/// Paints the supplied NetSentinel artwork once at the application root.
///
/// Dark mode uses a deep navy scrim that preserves the artwork texture while
/// keeping text and controls readable. Light mode keeps a softer white scrim.
class AppBackground extends StatelessWidget {
  const AppBackground({super.key, required this.child});

  static const assetPath = 'assets/images/app_background.webp';

  final Widget child;

  @override
  Widget build(BuildContext context) {
    final dark = Theme.of(context).brightness == Brightness.dark;

    return ColoredBox(
      color: AppTheme.background,
      child: Stack(
        fit: StackFit.expand,
        children: [
          RepaintBoundary(
            child: Image.asset(
              assetPath,
              fit: BoxFit.cover,
              filterQuality: FilterQuality.medium,
              gaplessPlayback: true,
              excludeFromSemantics: true,
            ),
          ),
          DecoratedBox(
            decoration: BoxDecoration(
              gradient: LinearGradient(
                begin: Alignment.topCenter,
                end: Alignment.bottomCenter,
                colors: dark
                    ? const [Color(0x8A050A13), Color(0xE6050A13)]
                    : const [Color(0xB8FFFFFF), Color(0xD9FFFFFF)],
                stops: const [0.0, 0.85],
              ),
            ),
          ),
          if (dark)
            const DecoratedBox(
              decoration: BoxDecoration(
                gradient: RadialGradient(
                  center: Alignment(-0.55, -0.75),
                  radius: 1.1,
                  colors: [Color(0x2A38BDF8), Color(0x00050A13)],
                  stops: [0.0, 0.65],
                ),
              ),
            ),
          // Screens own their SafeArea handling so system bars can remain
          // translucent over the shared artwork.
          child,
        ],
      ),
    );
  }
}
