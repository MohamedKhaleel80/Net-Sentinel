import 'dart:async';

import 'package:flutter/material.dart';

import '../../../core/theme/app_theme.dart';
import '../models/assistant_models.dart';
import '../services/assistant_api_service.dart';
import '../widgets/assistant_mascot.dart';

/// Backend-grounded assistant workspace.
///
/// The app never holds AI provider credentials and never fabricates an answer.
/// The same widget is used by the floating sheet and by direct preview/test
/// harnesses; conversation state can be kept in an [AssistantConversation] so
/// closing and reopening the sheet does not discard history.
class AssistantPage extends StatefulWidget {
  const AssistantPage({
    super.key,
    required this.service,
    this.conversation,
    this.onClose,
  });

  final AssistantApiService service;
  final AssistantConversation? conversation;
  final VoidCallback? onClose;

  @override
  State<AssistantPage> createState() => _AssistantPageState();
}

class _AssistantPageState extends State<AssistantPage> {
  static const _suggestions = <(String, String)>[
    (
      'Sensor and Agent health',
      'Summarize the current sensor and Agent health.',
    ),
    (
      'Alerts in the last 24 hours',
      'What are the highest-severity alerts from the last 24 hours?',
    ),
    (
      'Current traffic and hosts',
      'Summarize current traffic, active hosts, and top flows.',
    ),
    (
      'Captures and analyses',
      'Are there any stored captures or completed offline analyses?',
    ),
  ];

  final _input = TextEditingController();
  final _scroll = ScrollController();

  late final AssistantConversation _conversation;

  bool _loading = false;
  bool _sending = false;
  String? _loadError;
  String? _sendError;
  String? _lastFailedQuestion;
  AssistantMascotMood _mood = AssistantMascotMood.happy;
  Timer? _moodTimer;

  List<AssistantChatMessage> get _messages => _conversation.messages;

  AssistantCapabilities? get _capabilities => _conversation.capabilities;

  @override
  void initState() {
    super.initState();
    _conversation = widget.conversation ?? AssistantConversation();
    _loadError = _conversation.loadError;
    _loading =
        _conversation.capabilities == null && _conversation.loadError == null;

    if (_loading) {
      unawaited(_loadCapabilities());
    }
    _moodTimer = Timer(const Duration(milliseconds: 950), () {
      if (mounted) setState(() => _mood = AssistantMascotMood.idle);
    });
    if (_messages.isNotEmpty) _scrollToBottom();
  }

  @override
  void dispose() {
    _moodTimer?.cancel();
    _input.dispose();
    _scroll.dispose();
    super.dispose();
  }

  Future<void> _loadCapabilities() async {
    setState(() {
      _loading = true;
      _loadError = null;
      _conversation.loadError = null;
    });
    try {
      final capabilities = await widget.service.getCapabilities();
      if (!mounted) return;
      setState(() {
        _conversation.capabilities = capabilities;
        _conversation.loadError = null;
        _loading = false;
        _mood = AssistantMascotMood.idle;
      });
    } on AssistantApiException catch (error) {
      if (!mounted) return;
      setState(() {
        _loading = false;
        _loadError = error.message;
        _conversation.loadError = error.message;
        _mood = AssistantMascotMood.idle;
      });
    }
  }

  Future<void> _send([String? preset]) async {
    if (_sending) return;
    final capabilities = _capabilities;
    if (capabilities == null || !capabilities.configured) {
      setState(() {
        _sendError =
            capabilities?.message ??
            'The assistant is not configured on the backend.';
      });
      return;
    }

    final question = (preset ?? _input.text).trim();
    if (question.isEmpty) return;
    if (question.length > capabilities.maxQuestionLength) {
      setState(() {
        _sendError =
            'Questions are limited to ${capabilities.maxQuestionLength} characters.';
      });
      return;
    }

    final history = _messages
        .map(
          (message) =>
              AssistantTurn(role: message.role, content: message.content),
        )
        .toList(growable: false);

    _moodTimer?.cancel();
    setState(() {
      _sending = true;
      _sendError = null;
      _lastFailedQuestion = null;
      _mood = AssistantMascotMood.thinking;
      _messages.add(AssistantChatMessage(role: 'user', content: question));
      _input.clear();
    });
    _scrollToBottom();

    try {
      final answer = await widget.service.ask(
        message: question,
        history: history,
      );
      if (!mounted) return;
      setState(() {
        _sending = false;
        _messages.add(
          AssistantChatMessage(
            role: 'assistant',
            content: answer.answer,
            toolsUsed: answer.toolsUsed,
            provider: answer.provider,
            model: answer.model,
            answeredAt: answer.answeredAtUtc,
          ),
        );
      });
      _showHappyFor(const Duration(milliseconds: 1150));
      _scrollToBottom();
    } on AssistantApiException catch (error) {
      if (!mounted) return;
      setState(() {
        _sending = false;
        _sendError = error.message;
        _lastFailedQuestion = question;
        _mood = AssistantMascotMood.idle;
      });
      _scrollToBottom();
    }
  }

  void _showHappyFor(Duration duration) {
    _moodTimer?.cancel();
    if (mounted) setState(() => _mood = AssistantMascotMood.happy);
    _moodTimer = Timer(duration, () {
      if (mounted) setState(() => _mood = AssistantMascotMood.idle);
    });
  }

  void _retryLastQuestion() {
    final question = _lastFailedQuestion;
    if (question == null) return;
    _messages.removeWhere(
      (message) => message.role == 'user' && message.content == question,
    );
    setState(() {
      _sendError = null;
      _lastFailedQuestion = null;
    });
    unawaited(_send(question));
  }

  void _clearConversation() {
    setState(() {
      _messages.clear();
      _sendError = null;
      _lastFailedQuestion = null;
      _conversation.loadError = null;
    });
    _showHappyFor(const Duration(milliseconds: 650));
  }

  void _scrollToBottom() {
    WidgetsBinding.instance.addPostFrameCallback((_) {
      if (!mounted || !_scroll.hasClients) return;
      _scroll.animateTo(
        _scroll.position.maxScrollExtent,
        duration: const Duration(milliseconds: 240),
        curve: Curves.easeOutCubic,
      );
    });
  }

  @override
  Widget build(BuildContext context) {
    return Column(
      children: [
        _header(),
        Expanded(child: _body()),
        if (_capabilities?.configured == true &&
            _loadError == null &&
            !_loading)
          _composer(_capabilities!),
      ],
    );
  }

  Widget _header() {
    return Padding(
      padding: const EdgeInsets.fromLTRB(16, 8, 6, 6),
      child: Row(
        children: [
          AssistantMascotBadge(size: 32, mood: _mood),
          const SizedBox(width: 10),
          Expanded(
            child: Text(
              'AI Assistant',
              maxLines: 1,
              overflow: TextOverflow.ellipsis,
              style: Theme.of(context).textTheme.titleMedium
                  ?.copyWith(fontWeight: FontWeight.w700, letterSpacing: -0.2),
            ),
          ),
          if (_messages.isNotEmpty)
            IconButton(
              tooltip: 'Clear conversation',
              visualDensity: VisualDensity.compact,
              onPressed: _sending ? null : _clearConversation,
              icon: const Icon(Icons.delete_outline, size: 19),
            ),
          if (widget.onClose != null)
            IconButton(
              tooltip: 'Close',
              visualDensity: VisualDensity.compact,
              onPressed: widget.onClose,
              icon: const Icon(Icons.close, size: 20),
            ),
        ],
      ),
    );
  }

  Widget _body() {
    if (_loading) {
      return const Center(
        child: SizedBox.square(
          dimension: 22,
          child: CircularProgressIndicator(strokeWidth: 2),
        ),
      );
    }

    final loadError = _loadError;
    if (loadError != null) {
      return ListView(
        padding: const EdgeInsets.fromLTRB(16, 8, 16, 24),
        children: [
          _ErrorPanel(
            message: loadError,
            onRetry: () => unawaited(_loadCapabilities()),
          ),
        ],
      );
    }

    final capabilities = _capabilities;
    if (capabilities == null) return const SizedBox.shrink();

    if (!capabilities.configured) {
      return ListView(
        padding: const EdgeInsets.fromLTRB(16, 4, 16, 24),
        children: [
          _SetupPanel(
            capabilities: capabilities,
            onRetry: () => unawaited(_loadCapabilities()),
          ),
        ],
      );
    }

    return Column(
      children: [
        Expanded(
          child: ListView(
            controller: _scroll,
            padding: const EdgeInsets.fromLTRB(16, 2, 16, 12),
            children: [
              if (_messages.isEmpty)
                _WelcomePanel(
                  suggestions: _suggestions,
                  onSelected: (value) => unawaited(_send(value)),
                )
              else
                for (final message in _messages)
                  _MessageBubble(message: message),
              if (_sending)
                const Padding(
                  padding: EdgeInsets.only(top: 6, bottom: 6),
                  child: _ThinkingRow(),
                ),
              if (_sendError != null)
                Padding(
                  padding: const EdgeInsets.only(top: 8),
                  child: _ErrorPanel(
                    message: _sendError!,
                    onRetry: _lastFailedQuestion == null
                        ? null
                        : _retryLastQuestion,
                  ),
                ),
            ],
          ),
        ),
      ],
    );
  }

  Widget _composer(AssistantCapabilities capabilities) {
    return Container(
      padding: const EdgeInsets.fromLTRB(14, 8, 14, 10),
      decoration: BoxDecoration(
        color: AppTheme.chrome.withValues(alpha: 0.62),
        border: Border(top: BorderSide(color: AppTheme.hairline)),
      ),
      child: SafeArea(
        top: false,
        child: Row(
          crossAxisAlignment: CrossAxisAlignment.end,
          children: [
            Expanded(
              child: TextField(
                controller: _input,
                minLines: 1,
                maxLines: 4,
                textInputAction: TextInputAction.send,
                enabled: !_sending,
                onSubmitted: (_) => unawaited(_send()),
                onChanged: (_) => setState(() {}),
                style: const TextStyle(fontSize: 13, height: 1.4),
                decoration: InputDecoration(
                  hintText: 'Ask about your network',
                  hintStyle: TextStyle(color: AppTheme.subtle, fontSize: 13),
                  isDense: true,
                  filled: true,
                  fillColor: AppTheme.input,
                  contentPadding: const EdgeInsets.symmetric(
                    horizontal: 13,
                    vertical: 11,
                  ),
                  counterText: '',
                  border: OutlineInputBorder(
                    borderRadius: BorderRadius.circular(12),
                    borderSide: BorderSide(color: AppTheme.border),
                  ),
                  enabledBorder: OutlineInputBorder(
                    borderRadius: BorderRadius.circular(12),
                    borderSide: BorderSide(color: AppTheme.border),
                  ),
                  focusedBorder: OutlineInputBorder(
                    borderRadius: BorderRadius.circular(12),
                    borderSide: BorderSide(
                      color: AppTheme.accent.withValues(alpha: 0.8),
                      width: 1.2,
                    ),
                  ),
                ),
              ),
            ),
            const SizedBox(width: 8),
            SizedBox(
              width: 42,
              height: 42,
              child: FilledButton(
                onPressed: _sending
                    ? null
                    : () {
                        if (_input.text.trim().isNotEmpty ||
                            _capabilities != null) {
                          unawaited(_send());
                        }
                      },
                style: FilledButton.styleFrom(
                  padding: EdgeInsets.zero,
                  backgroundColor: AppTheme.accent,
                  foregroundColor: const Color(0xFF0A121A),
                  disabledBackgroundColor: AppTheme.accent.withValues(
                    alpha: 0.35,
                  ),
                  shape: RoundedRectangleBorder(
                    borderRadius: BorderRadius.circular(12),
                  ),
                ),
                child: _sending
                    ? const SizedBox.square(
                        dimension: 16,
                        child: CircularProgressIndicator(
                          strokeWidth: 2,
                          color: Color(0xFF0A121A),
                        ),
                      )
                    : const Icon(Icons.arrow_upward, size: 19),
              ),
            ),
          ],
        ),
      ),
    );
  }
}

/// One rendered turn. Provider/model/tool metadata is retained for callers and
/// tests but intentionally not surfaced in the minimal chat header or bubbles.
class AssistantChatMessage {
  const AssistantChatMessage({
    required this.role,
    required this.content,
    this.toolsUsed = const [],
    this.provider,
    this.model,
    this.answeredAt,
  });

  final String role;
  final String content;
  final List<String> toolsUsed;
  final String? provider;
  final String? model;
  final DateTime? answeredAt;

  bool get isUser => role == 'user';
}

/// Conversation state that can outlive one sheet presentation.
class AssistantConversation {
  final List<AssistantChatMessage> messages = <AssistantChatMessage>[];
  AssistantCapabilities? capabilities;
  String? loadError;

  void clear() {
    messages.clear();
    loadError = null;
  }
}

class _MessageBubble extends StatelessWidget {
  const _MessageBubble({required this.message});

  final AssistantChatMessage message;

  @override
  Widget build(BuildContext context) {
    final user = message.isUser;
    final radius = BorderRadius.only(
      topLeft: const Radius.circular(14),
      topRight: const Radius.circular(14),
      bottomLeft: Radius.circular(user ? 14 : 4),
      bottomRight: Radius.circular(user ? 4 : 14),
    );
    return Align(
      alignment: user ? Alignment.centerRight : Alignment.centerLeft,
      child: Container(
        constraints: const BoxConstraints(maxWidth: 620),
        margin: const EdgeInsets.only(bottom: 8),
        padding: const EdgeInsets.fromLTRB(13, 10, 13, 10),
        decoration: BoxDecoration(
          color: user
              ? AppTheme.accent.withValues(alpha: 0.13)
              : AppTheme.surface.withValues(alpha: 0.72),
          borderRadius: radius,
          border: user
              ? Border.all(color: AppTheme.accent.withValues(alpha: 0.24))
              : null,
        ),
        child: SelectableText(
          message.content,
          style: TextStyle(
            color: AppTheme.text,
            fontSize: 13,
            height: 1.48,
            fontWeight: user ? FontWeight.w500 : FontWeight.w400,
          ),
        ),
      ),
    );
  }
}

class _WelcomePanel extends StatelessWidget {
  const _WelcomePanel({required this.suggestions, required this.onSelected});

  final List<(String, String)> suggestions;
  final ValueChanged<String> onSelected;

  @override
  Widget build(BuildContext context) {
    return Padding(
      padding: const EdgeInsets.fromLTRB(2, 12, 2, 8),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Text(
            'How can I help?',
            style: Theme.of(context).textTheme.titleMedium
                ?.copyWith(fontWeight: FontWeight.w700, letterSpacing: -0.2),
          ),
          const SizedBox(height: 4),
          Text(
            'Ask about your network.',
            style: TextStyle(color: AppTheme.muted, fontSize: 12),
          ),
          const SizedBox(height: 16),
          for (var index = 0; index < suggestions.length; index++) ...[
            InkWell(
              borderRadius: BorderRadius.circular(8),
              onTap: () => onSelected(suggestions[index].$2),
              child: Padding(
                padding: const EdgeInsets.symmetric(vertical: 11),
                child: Row(
                  children: [
                    Icon(Icons.north_east, size: 14, color: AppTheme.accent),
                    const SizedBox(width: 9),
                    Expanded(
                      child: Text(
                        suggestions[index].$1,
                        style: TextStyle(
                          color: AppTheme.text,
                          fontSize: 12.5,
                          fontWeight: FontWeight.w500,
                        ),
                      ),
                    ),
                  ],
                ),
              ),
            ),
            if (index < suggestions.length - 1)
              Divider(height: 1, color: AppTheme.hairline),
          ],
        ],
      ),
    );
  }
}

class _SetupPanel extends StatelessWidget {
  const _SetupPanel({required this.capabilities, required this.onRetry});

  final AssistantCapabilities capabilities;
  final VoidCallback onRetry;

  @override
  Widget build(BuildContext context) {
    return Padding(
      padding: const EdgeInsets.fromLTRB(2, 12, 2, 8),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Row(
            children: [
              Icon(Icons.key_off_outlined, color: AppTheme.warning, size: 22),
              const SizedBox(width: 9),
              Expanded(
                child: Text(
                  'Assistant setup required',
                  style: Theme.of(context).textTheme.titleSmall
                      ?.copyWith(fontWeight: FontWeight.w700),
                ),
              ),
            ],
          ),
          const SizedBox(height: 10),
          Text(
            capabilities.message.isEmpty
                ? 'No AI provider is configured on the backend.'
                : capabilities.message,
            style: TextStyle(color: AppTheme.muted, fontSize: 12, height: 1.5),
          ),
          if (capabilities.dataNotice.isNotEmpty) ...[
            const SizedBox(height: 10),
            Text(
              capabilities.dataNotice,
              style: TextStyle(
                color: AppTheme.subtle,
                fontSize: 10.5,
                height: 1.45,
              ),
            ),
          ],
          const SizedBox(height: 12),
          TextButton.icon(
            onPressed: onRetry,
            icon: const Icon(Icons.refresh, size: 16),
            label: const Text('Check again'),
          ),
        ],
      ),
    );
  }
}

class _ThinkingRow extends StatelessWidget {
  const _ThinkingRow();

  @override
  Widget build(BuildContext context) {
    return Row(
      children: [
        const SizedBox.square(
          dimension: 14,
          child: CircularProgressIndicator(strokeWidth: 2),
        ),
        const SizedBox(width: 9),
        Text(
          'Thinking…',
          style: TextStyle(color: AppTheme.muted, fontSize: 12),
        ),
      ],
    );
  }
}

class _ErrorPanel extends StatelessWidget {
  const _ErrorPanel({required this.message, this.onRetry});

  final String message;
  final VoidCallback? onRetry;

  @override
  Widget build(BuildContext context) {
    return Container(
      padding: const EdgeInsets.fromLTRB(11, 9, 7, 9),
      decoration: BoxDecoration(
        color: AppTheme.danger.withValues(alpha: 0.08),
        borderRadius: BorderRadius.circular(10),
        border: Border.all(color: AppTheme.danger.withValues(alpha: 0.28)),
      ),
      child: Row(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Icon(Icons.error_outline, size: 16, color: AppTheme.danger),
          const SizedBox(width: 8),
          Expanded(
            child: Text(
              message,
              style: TextStyle(
                color: AppTheme.danger,
                fontSize: 11,
                height: 1.4,
              ),
            ),
          ),
          if (onRetry != null)
            TextButton(
              onPressed: onRetry,
              style: TextButton.styleFrom(
                foregroundColor: AppTheme.danger,
                visualDensity: VisualDensity.compact,
              ),
              child: const Text('Retry'),
            ),
        ],
      ),
    );
  }
}
