import 'package:flutter/material.dart';

import '../network/server_connection.dart';
import '../theme/app_theme.dart';

/// Shared Server Connection editor used by Login and Settings. It only talks
/// to the real backend health endpoint and persists through the shared
/// [ServerConnectionController].
class ServerConnectionEditor extends StatefulWidget {
  const ServerConnectionEditor({
    super.key,
    required this.controller,
    this.onSaved,
    this.showCurrentAddress = true,
  });

  final ServerConnectionController controller;
  final VoidCallback? onSaved;
  final bool showCurrentAddress;

  @override
  State<ServerConnectionEditor> createState() => _ServerConnectionEditorState();
}

class _ServerConnectionEditorState extends State<ServerConnectionEditor> {
  late final TextEditingController _url;
  String? _fieldError;
  String? _message;
  bool _messageIsSuccess = false;
  bool _testing = false;
  bool _saving = false;
  bool _disposed = false;

  bool get _busy => _testing || _saving;

  @override
  void initState() {
    super.initState();
    _url = TextEditingController(text: widget.controller.baseUrl);
    widget.controller.addListener(_onControllerChanged);
  }

  @override
  void dispose() {
    _disposed = true;
    widget.controller.removeListener(_onControllerChanged);
    _url.dispose();
    super.dispose();
  }

  void _onControllerChanged() {
    if (!mounted) return;
    final current = widget.controller.baseUrl;
    if (current.isNotEmpty && current != _url.text && !_busy) {
      _url.text = current;
    }
    setState(() {});
  }

  bool _validateInput() {
    final error = widget.controller.validationError(_url.text);
    setState(() => _fieldError = error);
    return error == null;
  }

  Future<void> _test() async {
    if (_busy || !_validateInput()) return;
    setState(() {
      _testing = true;
      _message = null;
    });
    final result = await widget.controller.test(_url.text);
    if (!mounted || _disposed) return;
    setState(() {
      _testing = false;
      _message = result.message;
      _messageIsSuccess = result.isSuccess;
    });
  }

  Future<void> _save() async {
    if (_busy || !_validateInput()) return;
    setState(() {
      _saving = true;
      _message = null;
    });

    final result = await widget.controller.test(_url.text);
    if (!mounted || _disposed) return;
    if (!result.isSuccess) {
      setState(() {
        _saving = false;
        _message = result.message;
        _messageIsSuccess = false;
      });
      return;
    }

    try {
      await widget.controller.save(_url.text);
      if (!mounted || _disposed) return;
      setState(() {
        _saving = false;
        _message = 'Server connection saved.';
        _messageIsSuccess = true;
      });
      widget.onSaved?.call();
    } on ServerConnectionValidationException catch (error) {
      if (!mounted || _disposed) return;
      setState(() {
        _saving = false;
        _message = error.message;
        _messageIsSuccess = false;
      });
    } on Exception {
      if (!mounted || _disposed) return;
      setState(() {
        _saving = false;
        _message = 'The server connection could not be saved.';
        _messageIsSuccess = false;
      });
    }
  }

  @override
  Widget build(BuildContext context) {
    final current = widget.controller.baseUrl;
    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        if (widget.showCurrentAddress) ...[
          Text(
            current.isEmpty ? 'Not configured' : current,
            maxLines: 1,
            overflow: TextOverflow.ellipsis,
            style: TextStyle(color: AppTheme.muted, fontSize: 11),
          ),
          const SizedBox(height: 10),
        ],
        TextField(
          key: const ValueKey('server-url-field'),
          controller: _url,
          enabled: !_busy,
          keyboardType: TextInputType.url,
          autocorrect: false,
          enableSuggestions: false,
          textInputAction: TextInputAction.done,
          maxLength: 300,
          onChanged: (_) {
            if (_fieldError != null) setState(() => _fieldError = null);
          },
          onSubmitted: (_) => _test(),
          decoration: InputDecoration(
            labelText: 'Backend address',
            hintText: 'https://api.example.com or http://192.168.1.10:5216',
            prefixIcon: const Icon(Icons.dns_outlined),
            counterText: '',
            errorText: _fieldError,
          ),
        ),
        const SizedBox(height: 10),
        Row(
          children: [
            Expanded(
              child: OutlinedButton.icon(
                onPressed: _busy ? null : _test,
                icon: _testing
                    ? const SizedBox.square(
                        dimension: 15,
                        child: CircularProgressIndicator(strokeWidth: 2),
                      )
                    : const Icon(Icons.wifi_tethering, size: 17),
                label: Text(_testing ? 'Testing...' : 'Test connection'),
              ),
            ),
            const SizedBox(width: 10),
            Expanded(
              child: FilledButton.icon(
                onPressed: _busy ? null : _save,
                icon: _saving
                    ? const SizedBox.square(
                        dimension: 15,
                        child: CircularProgressIndicator(strokeWidth: 2),
                      )
                    : const Icon(Icons.save_outlined, size: 17),
                label: Text(_saving ? 'Saving...' : 'Save'),
              ),
            ),
          ],
        ),
        if (_message != null) ...[
          const SizedBox(height: 9),
          Row(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              Icon(
                _messageIsSuccess
                    ? Icons.check_circle_outline
                    : Icons.error_outline,
                size: 15,
                color: _messageIsSuccess ? AppTheme.success : AppTheme.danger,
              ),
              const SizedBox(width: 6),
              Expanded(
                child: Text(
                  _message!,
                  style: TextStyle(
                    color: _messageIsSuccess
                        ? AppTheme.success
                        : AppTheme.danger,
                    fontSize: 11,
                    height: 1.35,
                  ),
                ),
              ),
            ],
          ),
        ],
      ],
    );
  }
}
