import 'dart:math' as math;

import 'package:flutter/material.dart';

import '../../../core/theme/app_theme.dart';
import '../services/assistant_api_service.dart';
import 'assistant_page.dart';

/// Tracks an open sheet per [NavigatorState].
///
/// A plain global flag would stay stuck if the whole navigator were disposed
/// while the sheet route was still present (for example when a test or a
/// session change replaces the widget tree). Keying the guard to the navigator
/// keeps the "one sheet per navigator" guarantee without leaking state.
final Expando<bool> _openAssistantSheets = Expando<bool>('openAssistantSheet');

/// Opens the one floating assistant surface. Concurrent opens on the same
/// navigator are ignored so a rapid double tap cannot stack two sheets.
Future<void> openAssistantSheet(
  BuildContext context, {
  required AssistantApiService service,
  AssistantConversation? conversation,
  VoidCallback? onClosed,
}) async {
  final navigator = Navigator.of(context);
  if (_openAssistantSheets[navigator] ?? false) return;
  _openAssistantSheets[navigator] = true;
  try {
    await showModalBottomSheet<void>(
      context: context,
      isScrollControlled: true,
      useSafeArea: true,
      backgroundColor: Colors.transparent,
      barrierColor: const Color(0x99050A10),
      builder: (sheetContext) => _AssistantSheet(
        service: service,
        conversation: conversation,
        onClose: () => Navigator.of(sheetContext).pop(),
      ),
    );
  } finally {
    _openAssistantSheets[navigator] = false;
    onClosed?.call();
  }
}

class _AssistantSheet extends StatelessWidget {
  const _AssistantSheet({
    required this.service,
    required this.conversation,
    required this.onClose,
  });

  final AssistantApiService service;
  final AssistantConversation? conversation;
  final VoidCallback onClose;

  @override
  Widget build(BuildContext context) {
    final media = MediaQuery.of(context);
    final available = media.size.height - media.viewInsets.bottom;
    final height = math.min(math.max(available * 0.82, 320.0), 680.0);

    return Padding(
      padding: EdgeInsets.only(bottom: media.viewInsets.bottom),
      child: Align(
        alignment: Alignment.bottomCenter,
        child: ConstrainedBox(
          constraints: const BoxConstraints(maxWidth: 640),
          child: SizedBox(
            height: height,
            child: Material(
              color: AppTheme.backgroundRaised,
              shape: RoundedRectangleBorder(
                borderRadius: const BorderRadius.vertical(
                  top: Radius.circular(22),
                ),
                side: BorderSide(color: AppTheme.border),
              ),
              clipBehavior: Clip.antiAlias,
              child: Column(
                children: [
                  const SizedBox(height: 7),
                  Container(
                    width: 36,
                    height: 4,
                    decoration: BoxDecoration(
                      color: AppTheme.borderStrong,
                      borderRadius: BorderRadius.circular(2),
                    ),
                  ),
                  Expanded(
                    child: AssistantPage(
                      service: service,
                      conversation: conversation,
                      onClose: onClose,
                    ),
                  ),
                ],
              ),
            ),
          ),
        ),
      ),
    );
  }
}
