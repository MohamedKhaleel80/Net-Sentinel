import 'package:flutter/material.dart';

/// Central motion policy for small, decorative app animations.
///
/// The mascot and header flow icon are ambient. They must stop when the OS asks
/// for reduced motion, when their route ticker is disabled, or while a widget
/// test is pumping frames. [debugDisableAnimations] is a test-only switch so
/// `pumpAndSettle` is not blocked by intentionally endless ambient motion.
abstract final class AppMotion {
  /// Test harness override. Never set this from application code.
  @visibleForTesting
  static bool debugDisableAnimations = false;

  static bool enabled(BuildContext context) {
    if (debugDisableAnimations) return false;
    final media = MediaQuery.maybeOf(context);
    if (media?.disableAnimations ?? false) return false;
    return TickerMode.valuesOf(context).enabled;
  }
}
