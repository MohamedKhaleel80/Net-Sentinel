import 'package:flutter/foundation.dart';
import 'package:shared_preferences/shared_preferences.dart';

import 'app_theme.dart';

enum AppThemePreference { dark, light }

/// Persists the user's appearance choice. Dark mode is the product default.
///
/// [load] is awaited in `main` before `runApp`, so the first frame already uses
/// the stored brightness and there is no light-to-dark startup flash.
class ThemeController extends ChangeNotifier {
  ThemeController([this._preference = AppThemePreference.dark]) {
    AppTheme.setDark(isDark);
  }

  static const storageKey = 'appearance_theme_mode';

  AppThemePreference _preference;

  AppThemePreference get preference => _preference;

  bool get isDark => _preference == AppThemePreference.dark;

  static Future<ThemeController> load() async {
    var preference = AppThemePreference.dark;
    try {
      final preferences = await SharedPreferences.getInstance();
      final stored = preferences.getString(storageKey);
      if (stored == AppThemePreference.light.name) {
        preference = AppThemePreference.light;
      }
    } on Exception {
      // Storage is unavailable (for example a restricted test host). The
      // documented default still applies.
    }
    return ThemeController(preference);
  }

  Future<void> setDark(bool dark) async {
    final next = dark
        ? AppThemePreference.dark
        : AppThemePreference.light;
    if (next == _preference) return;

    _preference = next;
    AppTheme.setDark(dark);
    notifyListeners();

    try {
      final preferences = await SharedPreferences.getInstance();
      await preferences.setString(storageKey, next.name);
    } on Exception {
      // The in-memory choice still applies for this session.
    }
  }

  Future<void> toggle() => setDark(!isDark);
}
