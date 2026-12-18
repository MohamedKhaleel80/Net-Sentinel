import 'package:flutter/material.dart';

import '../../../core/auth/session_controller.dart';
import '../../../core/network/api_client.dart';
import '../../../core/theme/app_theme.dart';

class ProfilePage extends StatefulWidget {
  const ProfilePage({super.key, required this.session, required this.onLogout});

  final SessionController session;
  final VoidCallback onLogout;

  @override
  State<ProfilePage> createState() => _ProfilePageState();
}

class _ProfilePageState extends State<ProfilePage> {
  bool _savingName = false;

  Map<String, dynamic> get _user => widget.session.user ?? const {};

  String get _displayName {
    final value = _user['displayName'] ?? _user['name'];
    return value is String && value.trim().isNotEmpty ? value.trim() : 'User';
  }

  String get _email {
    final value = _user['email'];
    return value is String && value.trim().isNotEmpty
        ? value.trim()
        : 'Email unavailable';
  }

  String get _roleText {
    final roles = _user['roles'];
    if (roles is List && roles.isNotEmpty) {
      return roles.whereType<String>().join(', ');
    }
    final role = _user['role'];
    return role is String && role.isNotEmpty ? role : 'User';
  }

  String get _initials {
    final source = _displayName == 'User' ? _email : _displayName;
    final parts = source
        .split(RegExp(r'[\s@._-]+'))
        .where((part) => part.isNotEmpty)
        .toList(growable: false);
    if (parts.isEmpty) return 'NS';
    if (parts.length == 1) {
      final part = parts.first;
      return part.substring(0, part.length >= 2 ? 2 : 1).toUpperCase();
    }
    return '${parts.first[0]}${parts.last[0]}'.toUpperCase();
  }

  String get _memberSince {
    final value = _user['createdAt'];
    final date = value is String ? DateTime.tryParse(value) : null;
    if (date == null) return '—';
    final local = date.toLocal();
    final month = local.month.toString().padLeft(2, '0');
    final day = local.day.toString().padLeft(2, '0');
    return '${local.year}-$month-$day';
  }

  Future<void> _editDisplayName() async {
    if (_savingName) return;
    final value = await showDialog<String>(
      context: context,
      builder: (context) => _EditDisplayNameDialog(
        initialValue: _displayName == 'User' ? '' : _displayName,
      ),
    );
    if (value == null || !mounted) return;

    setState(() => _savingName = true);
    try {
      await widget.session.updateDisplayName(value);
      if (!mounted) return;
      _showMessage('Profile updated.');
    } on ApiException catch (error) {
      if (mounted) _showMessage(error.message, isError: true);
    } on Exception {
      if (mounted) {
        _showMessage('The profile could not be updated.', isError: true);
      }
    } finally {
      if (mounted) setState(() => _savingName = false);
    }
  }

  Future<void> _changePassword() async {
    final changed = await showDialog<bool>(
      context: context,
      builder: (context) => _ChangePasswordDialog(session: widget.session),
    );
    if (changed != true || !mounted) return;

    await widget.session.signOut(
      notice: 'Password changed. Sign in with your new password.',
    );
  }

  void _showMessage(String message, {bool isError = false}) {
    ScaffoldMessenger.of(context)
      ..hideCurrentSnackBar()
      ..showSnackBar(
        SnackBar(
          content: Text(message),
          backgroundColor: isError ? AppTheme.danger : AppTheme.surface,
        ),
      );
  }

  @override
  Widget build(BuildContext context) {
    return ListView(
      padding: const EdgeInsets.fromLTRB(20, 20, 20, 32),
      children: [
        Row(
          children: [
            CircleAvatar(
              radius: 34,
              backgroundColor: AppTheme.primary.withValues(alpha: 0.14),
              child: Text(
                _initials,
                style: TextStyle(
                  color: AppTheme.primary,
                  fontSize: 20,
                  fontWeight: FontWeight.w700,
                ),
              ),
            ),
            const SizedBox(width: 16),
            Expanded(
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  Text(
                    _displayName,
                    maxLines: 1,
                    overflow: TextOverflow.ellipsis,
                    style: Theme.of(context).textTheme.titleLarge
                        ?.copyWith(fontWeight: FontWeight.w700),
                  ),
                  const SizedBox(height: 3),
                  Text(
                    _email,
                    maxLines: 1,
                    overflow: TextOverflow.ellipsis,
                    style: TextStyle(color: AppTheme.muted, fontSize: 12),
                  ),
                ],
              ),
            ),
          ],
        ),
        const SizedBox(height: 18),
        Align(
          alignment: Alignment.centerLeft,
          child: OutlinedButton.icon(
            onPressed: _savingName ? null : _editDisplayName,
            icon: _savingName
                ? const SizedBox.square(
                    dimension: 15,
                    child: CircularProgressIndicator(strokeWidth: 2),
                  )
                : const Icon(Icons.edit_outlined, size: 17),
            label: Text(_savingName ? 'Saving...' : 'Edit profile'),
          ),
        ),
        const SizedBox(height: 24),
        const Divider(height: 1),
        _ProfileRow(icon: Icons.mail_outline, label: 'Email', value: _email),
        _ProfileRow(
          icon: Icons.badge_outlined,
          label: 'Roles',
          value: _roleText,
        ),
        _ProfileRow(
          icon: Icons.calendar_today_outlined,
          label: 'Member since',
          value: _memberSince,
        ),
        const Divider(height: 1),
        const SizedBox(height: 8),
        ListTile(
          contentPadding: EdgeInsets.zero,
          leading: const Icon(Icons.lock_outline, size: 19),
          title: const Text('Change password'),
          subtitle: Text(
            'Signs out all devices after the change',
            style: TextStyle(color: AppTheme.muted, fontSize: 11),
          ),
          trailing: const Icon(Icons.chevron_right, size: 18),
          onTap: _changePassword,
        ),
        const SizedBox(height: 22),
        OutlinedButton.icon(
          onPressed: widget.onLogout,
          icon: const Icon(Icons.logout, size: 18),
          label: const Text('Sign out'),
        ),
      ],
    );
  }
}

class _ProfileRow extends StatelessWidget {
  const _ProfileRow({
    required this.icon,
    required this.label,
    required this.value,
  });

  final IconData icon;
  final String label;
  final String value;

  @override
  Widget build(BuildContext context) => ListTile(
    contentPadding: EdgeInsets.zero,
    leading: Icon(icon, size: 19),
    title: Text(label),
    subtitle: Text(
      value,
      style: TextStyle(color: AppTheme.muted, fontSize: 12),
    ),
  );
}

class _EditDisplayNameDialog extends StatefulWidget {
  const _EditDisplayNameDialog({required this.initialValue});

  final String initialValue;

  @override
  State<_EditDisplayNameDialog> createState() => _EditDisplayNameDialogState();
}

class _EditDisplayNameDialogState extends State<_EditDisplayNameDialog> {
  final _formKey = GlobalKey<FormState>();
  late final TextEditingController _name;

  @override
  void initState() {
    super.initState();
    _name = TextEditingController(text: widget.initialValue);
  }

  @override
  void dispose() {
    _name.dispose();
    super.dispose();
  }

  void _save() {
    if (!_formKey.currentState!.validate()) return;
    Navigator.pop(context, _name.text.trim());
  }

  @override
  Widget build(BuildContext context) => AlertDialog(
    title: const Text('Edit profile'),
    content: Form(
      key: _formKey,
      child: TextFormField(
        controller: _name,
        autofocus: true,
        maxLength: 100,
        textCapitalization: TextCapitalization.words,
        textInputAction: TextInputAction.done,
        onFieldSubmitted: (_) => _save(),
        decoration: const InputDecoration(
          labelText: 'Display name',
          counterText: '',
        ),
        validator: (value) {
          final name = value?.trim() ?? '';
          if (name.isEmpty) return 'Enter a display name';
          if (name.length > 100) {
            return 'Use 100 characters or fewer';
          }
          return null;
        },
      ),
    ),
    actions: [
      TextButton(
        onPressed: () => Navigator.pop(context),
        child: const Text('Cancel'),
      ),
      FilledButton(onPressed: _save, child: const Text('Save')),
    ],
  );
}

class _ChangePasswordDialog extends StatefulWidget {
  const _ChangePasswordDialog({required this.session});

  final SessionController session;

  @override
  State<_ChangePasswordDialog> createState() => _ChangePasswordDialogState();
}

class _ChangePasswordDialogState extends State<_ChangePasswordDialog> {
  final _formKey = GlobalKey<FormState>();
  final _current = TextEditingController();
  final _next = TextEditingController();
  final _confirm = TextEditingController();
  bool _obscureCurrent = true;
  bool _obscureNext = true;
  bool _obscureConfirm = true;
  bool _submitting = false;
  String? _error;

  @override
  void dispose() {
    _current.dispose();
    _next.dispose();
    _confirm.dispose();
    super.dispose();
  }

  Future<void> _submit() async {
    if (_submitting || !_formKey.currentState!.validate()) return;
    setState(() {
      _submitting = true;
      _error = null;
    });

    try {
      await widget.session.changePassword(
        currentPassword: _current.text,
        newPassword: _next.text,
      );
      if (!mounted) return;
      Navigator.pop(context, true);
    } on ApiException catch (error) {
      if (!mounted) return;
      setState(() {
        _submitting = false;
        _error = error.message;
      });
    } on Exception {
      if (!mounted) return;
      setState(() {
        _submitting = false;
        _error = 'The password could not be changed.';
      });
    }
  }

  @override
  Widget build(BuildContext context) => AlertDialog(
    title: const Text('Change password'),
    content: SingleChildScrollView(
      child: Form(
        key: _formKey,
        child: Column(
          mainAxisSize: MainAxisSize.min,
          children: [
            TextFormField(
              controller: _current,
              obscureText: _obscureCurrent,
              autofillHints: const [AutofillHints.password],
              textInputAction: TextInputAction.next,
              maxLength: 128,
              decoration: InputDecoration(
                labelText: 'Current password',
                counterText: '',
                suffixIcon: IconButton(
                  tooltip: _obscureCurrent
                      ? 'Show current password'
                      : 'Hide current password',
                  onPressed: () =>
                      setState(() => _obscureCurrent = !_obscureCurrent),
                  icon: Icon(
                    _obscureCurrent
                        ? Icons.visibility_outlined
                        : Icons.visibility_off_outlined,
                  ),
                ),
              ),
              validator: (value) =>
                  (value ?? '').isEmpty ? 'Enter your current password' : null,
            ),
            const SizedBox(height: 12),
            TextFormField(
              controller: _next,
              obscureText: _obscureNext,
              autofillHints: const [AutofillHints.newPassword],
              textInputAction: TextInputAction.next,
              maxLength: 128,
              decoration: InputDecoration(
                labelText: 'New password',
                counterText: '',
                suffixIcon: IconButton(
                  tooltip: _obscureNext
                      ? 'Show new password'
                      : 'Hide new password',
                  onPressed: () => setState(() => _obscureNext = !_obscureNext),
                  icon: Icon(
                    _obscureNext
                        ? Icons.visibility_outlined
                        : Icons.visibility_off_outlined,
                  ),
                ),
              ),
              validator: (value) {
                final password = value ?? '';
                if (password.isEmpty) return 'Enter a new password';
                if (password.length > 128) {
                  return 'Use 128 characters or fewer';
                }
                if (!RegExp(
                  r'^(?=.*[a-z])(?=.*[A-Z])(?=.*\d)(?=.*[^A-Za-z0-9]).{8,}$',
                ).hasMatch(password)) {
                  return 'Use 8+ characters with upper/lowercase, a number and a symbol';
                }
                return null;
              },
            ),
            const SizedBox(height: 12),
            TextFormField(
              controller: _confirm,
              obscureText: _obscureConfirm,
              textInputAction: TextInputAction.done,
              maxLength: 128,
              onFieldSubmitted: (_) => _submit(),
              decoration: InputDecoration(
                labelText: 'Confirm new password',
                counterText: '',
                suffixIcon: IconButton(
                  tooltip: _obscureConfirm
                      ? 'Show confirmation password'
                      : 'Hide confirmation password',
                  onPressed: () =>
                      setState(() => _obscureConfirm = !_obscureConfirm),
                  icon: Icon(
                    _obscureConfirm
                        ? Icons.visibility_outlined
                        : Icons.visibility_off_outlined,
                  ),
                ),
              ),
              validator: (value) =>
                  value != _next.text ? 'Passwords do not match' : null,
            ),
            if (_error != null) ...[
              const SizedBox(height: 10),
              Text(
                _error!,
                style: TextStyle(color: AppTheme.danger, fontSize: 11.5),
              ),
            ],
          ],
        ),
      ),
    ),
    actions: [
      TextButton(
        onPressed: _submitting ? null : () => Navigator.pop(context),
        child: const Text('Cancel'),
      ),
      FilledButton(
        onPressed: _submitting ? null : _submit,
        child: _submitting
            ? const SizedBox.square(
                dimension: 16,
                child: CircularProgressIndicator(strokeWidth: 2),
              )
            : const Text('Change password'),
      ),
    ],
  );
}
