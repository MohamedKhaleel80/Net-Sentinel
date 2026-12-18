import 'package:flutter/material.dart';

import '../../../core/auth/session_controller.dart';
import '../../../core/network/api_client.dart';
import '../../../core/network/server_connection.dart';
import '../../../core/theme/app_theme.dart';
import '../../../core/widgets/net_sentinel_logo.dart';
import '../../../core/widgets/server_connection_editor.dart';

class LoginScreen extends StatefulWidget {
  const LoginScreen({
    super.key,
    required this.session,
    this.serverConnection,
    this.initialRegistering = false,
    this.onModeChanged,
  });

  final SessionController session;

  /// Shared backend address controller. When supplied, Login offers the same
  /// collapsed Server Connection editor as Settings.
  final ServerConnectionController? serverConnection;

  /// `/signup` opens this screen directly in registration mode while reusing
  /// the same form, validation, and session controller as `/login`.
  final bool initialRegistering;

  /// Lets the router keep `/login` and `/signup` in sync with the visible mode.
  final ValueChanged<bool>? onModeChanged;

  @override
  State<LoginScreen> createState() => _LoginScreenState();
}

class _LoginScreenState extends State<LoginScreen> {
  final _formKey = GlobalKey<FormState>();
  final _displayName = TextEditingController();
  final _email = TextEditingController();
  final _password = TextEditingController();
  final _confirmPassword = TextEditingController();
  late bool _isRegistering;
  bool _isSubmitting = false;
  bool _obscurePassword = true;
  bool _obscureConfirmPassword = true;
  String? _error;

  @override
  void initState() {
    super.initState();
    _isRegistering = widget.initialRegistering;
  }

  @override
  void dispose() {
    _displayName.dispose();
    _email.dispose();
    _password.dispose();
    _confirmPassword.dispose();
    super.dispose();
  }

  Future<void> _submit() async {
    if (!_formKey.currentState!.validate()) return;
    setState(() {
      _isSubmitting = true;
      _error = null;
    });
    try {
      if (_isRegistering) {
        await widget.session.register(
          displayName: _displayName.text,
          email: _email.text,
          password: _password.text,
        );
      } else {
        await widget.session.login(
          email: _email.text,
          password: _password.text,
        );
      }
    } on Exception catch (error) {
      if (mounted) {
        setState(
          () => _error = error is ApiException
              ? error.message
              : _isRegistering
              ? 'Account creation failed. Please try again.'
              : 'Sign in failed. Please try again.',
        );
      }
    } finally {
      if (mounted) setState(() => _isSubmitting = false);
    }
  }

  void _setRegistering(bool registering) {
    setState(() {
      _isRegistering = registering;
      _error = null;
      _obscurePassword = true;
      _obscureConfirmPassword = true;
    });
    _formKey.currentState?.reset();
    widget.onModeChanged?.call(registering);
  }

  @override
  Widget build(BuildContext context) => Scaffold(
    backgroundColor: Colors.transparent,
    body: SafeArea(
      child: Center(
        child: SingleChildScrollView(
          padding: const EdgeInsets.all(24),
          child: ConstrainedBox(
            constraints: const BoxConstraints(maxWidth: 440),
            child: Container(
              padding: const EdgeInsets.all(4),
              child: Form(
                key: _formKey,
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.stretch,
                  children: [
                    const Row(
                      children: [
                        NetSentinelLogo(width: 30),
                        SizedBox(width: 10),
                        Text(
                          'NetSentinel',
                          style: TextStyle(
                            fontSize: 17,
                            fontWeight: FontWeight.w600,
                          ),
                        ),
                      ],
                    ),
                    const SizedBox(height: 42),
                    Text(
                      _isRegistering ? 'Create account' : 'Sign in',
                      style: Theme.of(context).textTheme.headlineSmall,
                    ),
                    const SizedBox(height: 24),
                    if (widget.session.notice != null) ...[
                      _SessionNotice(message: widget.session.notice!),
                      const SizedBox(height: 16),
                    ],
                    if (_isRegistering) ...[
                      TextFormField(
                        controller: _displayName,
                        maxLength: 100,
                        textCapitalization: TextCapitalization.words,
                        textInputAction: TextInputAction.next,
                        decoration: const InputDecoration(
                          labelText: 'Full name',
                          prefixIcon: Icon(Icons.badge_outlined),
                          counterText: '',
                        ),
                        validator: (value) => (value?.trim().isEmpty ?? true)
                            ? 'Enter your name'
                            : null,
                      ),
                      const SizedBox(height: 14),
                    ],
                    TextFormField(
                      controller: _email,
                      maxLength: 256,
                      keyboardType: TextInputType.emailAddress,
                      autofillHints: const [
                        AutofillHints.username,
                        AutofillHints.email,
                      ],
                      textInputAction: TextInputAction.next,
                      decoration: const InputDecoration(
                        labelText: 'Email',
                        prefixIcon: Icon(Icons.mail_outline),
                        counterText: '',
                      ),
                      validator: (value) {
                        final email = value?.trim() ?? '';
                        if (!RegExp(r'^[^@\s]+@[^@\s]+\.[^@\s]+$')
                            .hasMatch(email)) {
                          return 'Enter a valid email address';
                        }
                        return null;
                      },
                    ),
                    const SizedBox(height: 14),
                    TextFormField(
                      controller: _password,
                      maxLength: 128,
                      obscureText: _obscurePassword,
                      autofillHints: const [AutofillHints.password],
                      textInputAction: _isRegistering
                          ? TextInputAction.next
                          : TextInputAction.done,
                      onFieldSubmitted: _isRegistering
                          ? null
                          : (_) => _submit(),
                      decoration: InputDecoration(
                        labelText: 'Password',
                        prefixIcon: const Icon(Icons.lock_outline),
                        counterText: '',
                        suffixIcon: IconButton(
                          tooltip: _obscurePassword
                              ? 'Show password'
                              : 'Hide password',
                          onPressed: () => setState(
                            () => _obscurePassword = !_obscurePassword,
                          ),
                          icon: Icon(
                            _obscurePassword
                                ? Icons.visibility_outlined
                                : Icons.visibility_off_outlined,
                          ),
                        ),
                      ),
                      validator: (value) {
                        final password = value ?? '';
                        if (password.isEmpty) return 'Enter your password';
                        if (password.length > 128) {
                          return 'Use 128 characters or fewer';
                        }
                        if (_isRegistering &&
                            !RegExp(
                              r'^(?=.*[a-z])(?=.*[A-Z])(?=.*\d)(?=.*[^A-Za-z0-9]).{8,}$',
                            ).hasMatch(password)) {
                          return 'Use 8+ characters with upper/lowercase, a number and a symbol';
                        }
                        return null;
                      },
                    ),
                    if (_isRegistering) ...[
                      const SizedBox(height: 14),
                      TextFormField(
                        controller: _confirmPassword,
                        maxLength: 128,
                        obscureText: _obscureConfirmPassword,
                        textInputAction: TextInputAction.done,
                        onFieldSubmitted: (_) => _submit(),
                        decoration: InputDecoration(
                          labelText: 'Confirm password',
                          prefixIcon: const Icon(Icons.lock_reset_outlined),
                          counterText: '',
                          suffixIcon: IconButton(
                            tooltip: _obscureConfirmPassword
                                ? 'Show confirmation password'
                                : 'Hide confirmation password',
                            onPressed: () => setState(
                              () => _obscureConfirmPassword =
                                  !_obscureConfirmPassword,
                            ),
                            icon: Icon(
                              _obscureConfirmPassword
                                  ? Icons.visibility_outlined
                                  : Icons.visibility_off_outlined,
                            ),
                          ),
                        ),
                        validator: (value) => value != _password.text
                            ? 'Passwords do not match'
                            : null,
                      ),
                    ],
                    if (_error != null) ...[
                      const SizedBox(height: 16),
                      _ErrorMessage(message: _error!),
                    ],
                    const SizedBox(height: 18),
                    FilledButton.icon(
                      onPressed: _isSubmitting ? null : _submit,
                      icon: _isSubmitting
                          ? const SizedBox.square(
                              dimension: 18,
                              child: CircularProgressIndicator(strokeWidth: 2),
                            )
                          : const Icon(Icons.login),
                      label: Text(
                        _isSubmitting
                            ? (_isRegistering
                                  ? 'Creating account...'
                                  : 'Signing in...')
                            : (_isRegistering ? 'Create account' : 'Sign in'),
                      ),
                    ),
                    const SizedBox(height: 16),
                    TextButton(
                      onPressed: _isSubmitting
                          ? null
                          : () => _setRegistering(!_isRegistering),
                      child: Text(
                        _isRegistering
                            ? 'Already have an account? Sign in'
                            : 'New to NetSentinel? Create account',
                      ),
                    ),
                    if (widget.serverConnection != null) ...[
                      const SizedBox(height: 4),
                      _CollapsedServerConnection(
                        controller: widget.serverConnection!,
                      ),
                    ],
                  ],
                ),
              ),
            ),
          ),
        ),
      ),
    ),
  );
}

class _SessionNotice extends StatelessWidget {
  const _SessionNotice({required this.message});
  final String message;

  @override
  Widget build(BuildContext context) => Container(
    padding: const EdgeInsets.all(12),
    decoration: BoxDecoration(
      color: AppTheme.warning.withValues(alpha: 0.1),
      border: Border.all(color: AppTheme.warning.withValues(alpha: 0.35)),
      borderRadius: BorderRadius.circular(8),
    ),
    child: Row(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        Icon(Icons.schedule, size: 17, color: AppTheme.warning),
        const SizedBox(width: 8),
        Expanded(
          child: Text(
            message,
            style: TextStyle(color: AppTheme.text, fontSize: 12),
          ),
        ),
      ],
    ),
  );
}

class _ErrorMessage extends StatelessWidget {
  const _ErrorMessage({required this.message});
  final String message;

  @override
  Widget build(BuildContext context) => Container(
    padding: const EdgeInsets.all(12),
    decoration: BoxDecoration(
      color: AppTheme.danger.withValues(alpha: 0.1),
      border: Border.all(color: AppTheme.danger.withValues(alpha: 0.35)),
      borderRadius: BorderRadius.circular(8),
    ),
    child: Text(message, style: TextStyle(color: AppTheme.danger)),
  );
}

class _CollapsedServerConnection extends StatefulWidget {
  const _CollapsedServerConnection({required this.controller});

  final ServerConnectionController controller;

  @override
  State<_CollapsedServerConnection> createState() =>
      _CollapsedServerConnectionState();
}

class _CollapsedServerConnectionState
    extends State<_CollapsedServerConnection> {
  bool _expanded = false;

  @override
  void initState() {
    super.initState();
    widget.controller.addListener(_onControllerChanged);
  }

  @override
  void dispose() {
    widget.controller.removeListener(_onControllerChanged);
    super.dispose();
  }

  void _onControllerChanged() {
    if (mounted) setState(() {});
  }

  @override
  Widget build(BuildContext context) {
    final address = widget.controller.baseUrl;
    return Theme(
      data: Theme.of(context).copyWith(dividerColor: Colors.transparent),
      child: ExpansionTile(
        initiallyExpanded: _expanded,
        tilePadding: EdgeInsets.zero,
        childrenPadding: const EdgeInsets.only(bottom: 8),
        dense: true,
        leading: Icon(Icons.dns_outlined, size: 18, color: AppTheme.muted),
        title: Text(
          'Server Connection',
          style: TextStyle(
            color: AppTheme.muted,
            fontSize: 12.5,
            fontWeight: FontWeight.w600,
          ),
        ),
        subtitle: Text(
          address.isEmpty ? 'Not configured' : address,
          maxLines: 1,
          overflow: TextOverflow.ellipsis,
          style: TextStyle(color: AppTheme.subtle, fontSize: 11),
        ),
        onExpansionChanged: (value) => setState(() => _expanded = value),
        children: [ServerConnectionEditor(controller: widget.controller)],
      ),
    );
  }
}
