import 'package:flutter/material.dart';

import 'app/net_sentinel_app.dart';
import 'core/theme/theme_controller.dart';

Future<void> main() async {
  WidgetsFlutterBinding.ensureInitialized();

  // Load the stored appearance before the first frame. Dark is the default.
  final themeController = await ThemeController.load();

  runApp(NetSentinelApp(themeController: themeController));
}
