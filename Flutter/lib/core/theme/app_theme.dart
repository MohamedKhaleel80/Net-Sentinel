import 'package:flutter/material.dart';

/// NetSentinel palettes.
///
/// Dark is the product default. Every screen reads the static [AppTheme]
/// getters, which are kept in sync with the persisted [ThemeController] before
/// the first frame. The light palette remains available from Settings.
abstract final class AppColors {
  // Light palette.
  static const lightBg = Color(0xFFFFFFFF);
  static const lightSurface = Color(0xFFFFFFFF);
  static const lightCardSurface = Color(0xF2FFFFFF);
  static const lightChromeSurface = Color(0xE8FFFFFF);
  static const lightInputSurface = Color(0xEAF8FAFC);
  static const lightSurfaceMuted = Color(0xFFF8FAFC);
  static const lightBorder = Color(0xFFE2E8F0);
  static const lightBorderStrong = Color(0xFFCBD5E1);
  static const lightPrimary = Color(0xFF0E5A8A);
  static const lightSecondary = Color(0xFF0F766E);
  static const lightCritical = Color(0xFFB91C1C);
  static const lightWarning = Color(0xFFB45309);
  static const lightSuccess = Color(0xFF15803D);
  static const lightTextMuted = Color(0xFF475569);
  static const lightText = Color(0xFF0F172A);
  static const lightSubtle = Color(0xFF64748B);

  // Dark navy design language. The app background artwork carries the organic
  // grain; surfaces stay translucent so the texture remains visible.
  static const darkBg = Color(0xFF0A121A);
  static const darkSurface = Color(0xCC132231);
  static const darkCardSurface = Color(0x99132231);
  static const darkChromeSurface = Color(0xD90A121A);
  static const darkInputSurface = Color(0x99132231);
  static const darkSurfaceMuted = Color(0xFF0F1C28);
  static const darkSurfaceRaised = Color(0xFF16293A);
  static const darkBorder = Color(0xFF243A4E);
  static const darkBorderStrong = Color(0xFF35536B);
  static const darkPrimary = Color(0xFF38BDF8);
  static const darkSecondary = Color(0xFF22D3EE);
  static const darkCritical = Color(0xFFEF6262);
  static const darkWarning = Color(0xFFE9AD4A);
  static const darkSuccess = Color(0xFF48C78E);
  static const darkTextMuted = Color(0xFF94A3B8);
  static const darkText = Color(0xFFF1F5F9);
  static const darkSubtle = Color(0xFF64748B);
  static const darkMedium = Color(0xFFE6C85C);

  // Legacy palette names. They resolve through the active [AppTheme] palette
  // so older screens follow the persisted appearance instead of pinning a
  // single brightness.
  static Color get bg => AppTheme.background;
  static Color get surface => AppTheme.surface;
  static Color get cardSurface => AppTheme.surface;
  static Color get chromeSurface => AppTheme.chrome;
  static Color get inputSurface => AppTheme.input;
  static Color get surfaceMuted => AppTheme.backgroundRaised;
  static Color get border => AppTheme.border;
  static Color get borderStrong => AppTheme.borderStrong;
  static Color get primary => AppTheme.primary;
  static Color get secondary => AppTheme.accent;
  static Color get critical => AppTheme.danger;
  static Color get warning => AppTheme.warning;
  static Color get success => AppTheme.success;
  static Color get textMuted => AppTheme.muted;
  static Color get text => AppTheme.text;
  static Color get subtle => AppTheme.subtle;
}

abstract final class AppTheme {
  static bool _dark = true;

  static bool get isDark => _dark;

  /// Called before the first frame and whenever the persisted preference
  /// changes. Legacy screens read the static getters below, so this must stay
  /// in sync with the MaterialApp brightness.
  static void setDark(bool dark) => _dark = dark;

  static Color get background =>
      _dark ? AppColors.darkBg : AppColors.lightBg;
  static Color get backgroundRaised =>
      _dark ? AppColors.darkSurfaceMuted : AppColors.lightSurfaceMuted;
  static Color get surface =>
      _dark ? AppColors.darkCardSurface : AppColors.lightCardSurface;
  static Color get chrome =>
      _dark ? AppColors.darkChromeSurface : AppColors.lightChromeSurface;
  static Color get input =>
      _dark ? AppColors.darkInputSurface : AppColors.lightInputSurface;
  static Color get surfaceRaised =>
      _dark ? AppColors.darkSurfaceRaised : const Color(0xFFF1F5F9);
  static Color get border =>
      _dark ? AppColors.darkBorder : AppColors.lightBorder;
  static Color get borderStrong =>
      _dark ? AppColors.darkBorderStrong : AppColors.lightBorderStrong;
  static Color get primary =>
      _dark ? AppColors.darkPrimary : AppColors.lightPrimary;
  static Color get accent =>
      _dark ? AppColors.darkSecondary : AppColors.lightSecondary;
  static Color get success =>
      _dark ? AppColors.darkSuccess : AppColors.lightSuccess;
  static Color get warning =>
      _dark ? AppColors.darkWarning : AppColors.lightWarning;
  static Color get high =>
      _dark ? AppColors.darkWarning : const Color(0xFFC2410C);
  static Color get mediumRisk =>
      _dark ? AppColors.darkMedium : const Color(0xFFA16207);
  static Color get danger =>
      _dark ? AppColors.darkCritical : AppColors.lightCritical;
  static Color get text => _dark ? AppColors.darkText : AppColors.lightText;
  static Color get muted =>
      _dark ? AppColors.darkTextMuted : AppColors.lightTextMuted;
  static Color get subtle =>
      _dark ? AppColors.darkSubtle : AppColors.lightSubtle;

  /// Hairline used to separate content without a card container.
  static Color get hairline =>
      (_dark ? AppColors.darkBorder : AppColors.lightBorder).withValues(
        alpha: _dark ? 0.55 : 0.9,
      );

  static ThemeData get lightTheme => _build(Brightness.light);

  static ThemeData get darkTheme => _build(Brightness.dark);

  static ThemeData _build(Brightness brightness) {
    final dark = brightness == Brightness.dark;
    final scheme = ColorScheme(
      brightness: brightness,
      primary: primary,
      onPrimary: dark ? const Color(0xFF04121D) : Colors.white,
      primaryContainer: dark
          ? const Color(0xFF0C3A52)
          : const Color(0xFFE0F2FE),
      onPrimaryContainer: dark
          ? const Color(0xFFBAE6FD)
          : const Color(0xFF082F49),
      secondary: accent,
      onSecondary: dark ? const Color(0xFF04201C) : Colors.white,
      secondaryContainer: dark
          ? const Color(0xFF0F3D38)
          : const Color(0xFFCCFBF1),
      onSecondaryContainer: dark
          ? const Color(0xFF99F6E4)
          : const Color(0xFF134E4A),
      tertiary: success,
      onTertiary: dark ? const Color(0xFF04241A) : Colors.white,
      error: danger,
      onError: dark ? const Color(0xFF2A0707) : Colors.white,
      surface: dark ? AppColors.darkSurfaceMuted : AppColors.lightSurface,
      onSurface: text,
      onSurfaceVariant: muted,
      surfaceContainerHighest: dark
          ? AppColors.darkSurfaceRaised
          : AppColors.lightSurfaceMuted,
      outline: border,
      outlineVariant: border,
    );

    final base = ThemeData(
      useMaterial3: true,
      brightness: brightness,
      colorScheme: scheme,
    );

    return base.copyWith(
      scaffoldBackgroundColor: Colors.transparent,
      textTheme: base.textTheme
          .apply(bodyColor: text, displayColor: text)
          .copyWith(
            displaySmall: TextStyle(
              color: text,
              fontSize: 34,
              height: 1.05,
              fontWeight: FontWeight.w700,
              letterSpacing: -1,
            ),
            headlineMedium: TextStyle(
              color: text,
              fontSize: 24,
              height: 1.15,
              fontWeight: FontWeight.w700,
              letterSpacing: -0.4,
            ),
            headlineSmall: TextStyle(
              color: text,
              fontSize: 20,
              height: 1.2,
              fontWeight: FontWeight.w600,
              letterSpacing: -0.2,
            ),
            titleLarge: TextStyle(
              color: text,
              fontSize: 16,
              height: 1.3,
              fontWeight: FontWeight.w600,
            ),
            titleMedium: TextStyle(
              color: text,
              fontSize: 14,
              height: 1.35,
              fontWeight: FontWeight.w600,
            ),
            bodyLarge: TextStyle(color: text, fontSize: 14.5, height: 1.45),
            bodyMedium: TextStyle(color: text, fontSize: 13, height: 1.45),
            bodySmall: TextStyle(color: muted, fontSize: 11.5, height: 1.4),
            labelLarge: TextStyle(
              color: text,
              fontSize: 13,
              fontWeight: FontWeight.w600,
            ),
            labelMedium: TextStyle(
              color: muted,
              fontSize: 11,
              fontWeight: FontWeight.w600,
              letterSpacing: 0.2,
            ),
            labelSmall: TextStyle(
              color: subtle,
              fontSize: 10,
              fontWeight: FontWeight.w600,
              letterSpacing: 0.35,
            ),
          ),
      iconTheme: IconThemeData(color: muted),
      appBarTheme: AppBarTheme(
        backgroundColor: Colors.transparent,
        foregroundColor: text,
        centerTitle: false,
        elevation: 0,
        scrolledUnderElevation: 0,
        surfaceTintColor: Colors.transparent,
        toolbarHeight: 60,
        titleTextStyle: TextStyle(
          color: text,
          fontSize: 17,
          fontWeight: FontWeight.w600,
          letterSpacing: -0.2,
        ),
      ),
      cardTheme: CardThemeData(
        color: surface,
        surfaceTintColor: Colors.transparent,
        shadowColor: dark ? const Color(0x66000000) : const Color(0x1A0F172A),
        margin: EdgeInsets.zero,
        elevation: dark ? 0 : 1,
        shape: RoundedRectangleBorder(
          borderRadius: BorderRadius.circular(14),
          side: BorderSide(color: border),
        ),
      ),
      inputDecorationTheme: InputDecorationTheme(
        filled: true,
        fillColor: input,
        contentPadding: const EdgeInsets.symmetric(
          horizontal: 16,
          vertical: 14,
        ),
        hintStyle: TextStyle(color: muted, fontSize: 13),
        labelStyle: TextStyle(color: muted, fontSize: 13),
        prefixIconColor: muted,
        suffixIconColor: muted,
        border: _inputBorder(border),
        enabledBorder: _inputBorder(border),
        focusedBorder: _inputBorder(primary, width: 1.5),
      ),
      elevatedButtonTheme: ElevatedButtonThemeData(
        style: ElevatedButton.styleFrom(
          minimumSize: const Size(double.infinity, 48),
          backgroundColor: primary,
          foregroundColor: dark ? const Color(0xFF04121D) : Colors.white,
          shape: RoundedRectangleBorder(
            borderRadius: BorderRadius.circular(10),
          ),
          textStyle: const TextStyle(fontWeight: FontWeight.bold, fontSize: 15),
        ),
      ),
      filledButtonTheme: FilledButtonThemeData(
        style: FilledButton.styleFrom(
          minimumSize: const Size(double.infinity, 48),
          foregroundColor: dark ? const Color(0xFF04121D) : Colors.white,
          backgroundColor: primary,
          shape: RoundedRectangleBorder(
            borderRadius: BorderRadius.circular(10),
          ),
          textStyle: const TextStyle(fontWeight: FontWeight.bold, fontSize: 15),
        ),
      ),
      outlinedButtonTheme: OutlinedButtonThemeData(
        style: OutlinedButton.styleFrom(
          minimumSize: const Size(44, 44),
          foregroundColor: text,
          side: BorderSide(color: borderStrong),
          shape: RoundedRectangleBorder(
            borderRadius: BorderRadius.circular(10),
          ),
        ),
      ),
      textButtonTheme: TextButtonThemeData(
        style: TextButton.styleFrom(foregroundColor: primary),
      ),
      floatingActionButtonTheme: FloatingActionButtonThemeData(
        backgroundColor: primary,
        foregroundColor: dark ? const Color(0xFF04121D) : Colors.white,
        elevation: 2,
      ),
      dividerTheme: DividerThemeData(color: border, thickness: 1, space: 1),
      navigationRailTheme: NavigationRailThemeData(
        backgroundColor: chrome,
        indicatorColor: primary.withValues(alpha: dark ? 0.16 : 0.10),
        selectedIconTheme: IconThemeData(color: primary),
        unselectedIconTheme: IconThemeData(color: muted),
        selectedLabelTextStyle: TextStyle(
          color: primary,
          fontWeight: FontWeight.w600,
          fontSize: 11,
        ),
        unselectedLabelTextStyle: TextStyle(color: muted, fontSize: 11),
        useIndicator: true,
      ),
      navigationBarTheme: NavigationBarThemeData(
        backgroundColor: Colors.transparent,
        surfaceTintColor: Colors.transparent,
        indicatorColor: primary.withValues(alpha: dark ? 0.12 : 0.12),
        elevation: 0,
        height: 62,
        labelTextStyle: WidgetStateProperty.resolveWith((states) {
          final selected = states.contains(WidgetState.selected);
          return TextStyle(
            color: selected ? primary : muted,
            fontWeight: selected ? FontWeight.w600 : FontWeight.w500,
            fontSize: 10.5,
          );
        }),
        iconTheme: WidgetStateProperty.resolveWith((states) {
          final selected = states.contains(WidgetState.selected);
          return IconThemeData(color: selected ? primary : muted);
        }),
      ),
      dialogTheme: DialogThemeData(
        backgroundColor: dark ? AppColors.darkSurfaceMuted : Colors.white,
        surfaceTintColor: Colors.transparent,
        titleTextStyle: TextStyle(
          color: text,
          fontSize: 18,
          fontWeight: FontWeight.w600,
        ),
        contentTextStyle: TextStyle(color: muted, fontSize: 14),
      ),
      bottomSheetTheme: BottomSheetThemeData(
        backgroundColor: dark ? AppColors.darkSurfaceMuted : Colors.white,
        modalBackgroundColor: dark ? AppColors.darkSurfaceMuted : Colors.white,
        surfaceTintColor: Colors.transparent,
        dragHandleColor: borderStrong,
      ),
      snackBarTheme: SnackBarThemeData(
        backgroundColor: dark ? const Color(0xFF1B2942) : AppColors.lightText,
        contentTextStyle: TextStyle(color: dark ? text : Colors.white),
        behavior: SnackBarBehavior.floating,
      ),
      popupMenuTheme: PopupMenuThemeData(
        color: dark ? AppColors.darkSurfaceMuted : Colors.white,
        surfaceTintColor: Colors.transparent,
        textStyle: TextStyle(color: text, fontSize: 14),
      ),
      chipTheme: ChipThemeData(
        backgroundColor: surfaceRaised,
        selectedColor: primary.withValues(alpha: 0.18),
        side: BorderSide(color: border),
        checkmarkColor: primary,
        labelStyle: TextStyle(color: text, fontSize: 12),
        secondaryLabelStyle: TextStyle(color: text, fontSize: 12),
      ),
      listTileTheme: ListTileThemeData(
        iconColor: muted,
        textColor: text,
        titleTextStyle: TextStyle(
          color: text,
          fontSize: 14,
          fontWeight: FontWeight.w500,
        ),
        subtitleTextStyle: TextStyle(color: muted, fontSize: 12, height: 1.4),
      ),
      progressIndicatorTheme: ProgressIndicatorThemeData(
        color: primary,
        linearTrackColor: border,
      ),
      textSelectionTheme: TextSelectionThemeData(
        cursorColor: primary,
        selectionColor: primary.withValues(alpha: 0.22),
        selectionHandleColor: primary,
      ),
      tooltipTheme: TooltipThemeData(
        decoration: BoxDecoration(
          color: dark ? const Color(0xFF1B2942) : AppColors.lightText,
          borderRadius: const BorderRadius.all(Radius.circular(6)),
        ),
        textStyle: TextStyle(color: dark ? text : Colors.white, fontSize: 12),
      ),
      switchTheme: SwitchThemeData(
        thumbColor: WidgetStateProperty.resolveWith((states) {
          return states.contains(WidgetState.selected)
              ? (dark ? const Color(0xFF04121D) : Colors.white)
              : muted;
        }),
        trackColor: WidgetStateProperty.resolveWith((states) {
          return states.contains(WidgetState.selected)
              ? primary
              : borderStrong;
        }),
      ),
    );
  }

  static OutlineInputBorder _inputBorder(Color color, {double width = 1}) =>
      OutlineInputBorder(
        borderRadius: BorderRadius.circular(10),
        borderSide: BorderSide(color: color, width: width),
      );
}
