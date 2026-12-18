import 'dart:async';

import 'package:flutter/material.dart';

import '../../../core/network/api_client.dart';
import '../../../core/theme/app_theme.dart';
import '../../traffic/utils/format.dart';

enum ResourceCategory { alerts, blockedIps, notifications, summary, audit }

class ApiResourceScreen extends StatefulWidget {
  const ApiResourceScreen({
    super.key,
    required this.api,
    required this.title,
    required this.endpoint,
    required this.category,
    this.canManage = false,
    this.showTechnicalDetails = false,
    this.refreshStream,
  });

  final ApiClient api;
  final String title;
  final String endpoint;
  final ResourceCategory category;
  final bool canManage;

  /// Developer-only detail fields such as internal identifiers, packet
  /// numbers, fingerprints, and ingestion metadata.
  final bool showTechnicalDetails;

  /// The existing broadcast stream of new SignalR alerts. Subscribing here
  /// refreshes the canonical alert list; it does not create another stream or
  /// a second alert data source.
  final Stream<dynamic>? refreshStream;

  @override
  State<ApiResourceScreen> createState() => _ApiResourceScreenState();
}

class _ApiResourceScreenState extends State<ApiResourceScreen> {
  final _search = TextEditingController();
  final _scroll = ScrollController();
  Timer? _debounce;
  StreamSubscription<dynamic>? _refreshSubscription;
  List<Map<String, dynamic>> _items = [];
  Map<String, dynamic>? _summary;
  String? _error;
  String? _loadMoreError;
  String _severity = 'All';
  int _page = 1;
  int _requestId = 0;
  bool _loading = false;
  bool _loadingMore = false;
  bool _hasMore = false;

  bool get _isSummary => widget.category == ResourceCategory.summary;

  @override
  void initState() {
    super.initState();
    _scroll.addListener(_onScroll);
    _refreshSubscription = widget.refreshStream?.listen((_) {
      _debounce?.cancel();
      _debounce = Timer(
        const Duration(milliseconds: 600),
        () => _load(reset: true),
      );
    });
    _load(reset: true);
  }

  @override
  void dispose() {
    _debounce?.cancel();
    _refreshSubscription?.cancel();
    _search.dispose();
    _scroll.dispose();
    super.dispose();
  }

  void _onScroll() {
    if (_scroll.position.extentAfter < 280 && _hasMore && !_loadingMore) {
      _loadMore();
    }
  }

  String _queryFor(int page) {
    final values = <String, String>{'page': '$page', 'pageSize': '20'};
    final search = _search.text.trim();
    if (RegExp(r'^\d{1,3}(\.\d{1,3}){3}$').hasMatch(search)) {
      values['sourceIp'] = search;
    }
    if (_severity != 'All') values['severity'] = _severity;
    return values.entries
        .map((entry) => '${entry.key}=${Uri.encodeQueryComponent(entry.value)}')
        .join('&');
  }

  String _pathFor(int page) => widget.category == ResourceCategory.alerts
      ? '${widget.endpoint}?${_queryFor(page)}'
      : widget.endpoint;

  Future<void> _load({required bool reset, int? page}) async {
    if (!reset && (_loading || _loadingMore || !_hasMore)) return;

    final targetPage = page ?? (reset ? 1 : _page + 1);
    final requestId = ++_requestId;

    if (reset) {
      setState(() {
        _loading = true;
        _error = null;
        _loadMoreError = null;
        _page = 1;
        _hasMore = false;
      });
    } else {
      setState(() {
        _loadingMore = true;
        _loadMoreError = null;
      });
    }
    try {
      final result = await widget.api.get(
        _isSummary ? widget.endpoint : _pathFor(targetPage),
      );
      if (!mounted || requestId != _requestId) return;
      if (_isSummary) {
        if (result is! Map<String, dynamic>) {
          throw const ApiException(
            'The server returned an unexpected summary.',
          );
        }
        setState(() => _summary = result);
      } else {
        final pageData = _readPage(result, targetPage);
        setState(() {
          _items = reset ? pageData.items : [..._items, ...pageData.items];
          _page = targetPage;
          _hasMore = pageData.hasMore;
          _error = null;
        });
      }
    } on Exception catch (error) {
      if (!mounted || requestId != _requestId) return;
      final message = error is ApiException
          ? error.message
          : 'Unable to load ${widget.title.toLowerCase()}.';
      setState(() {
        if (reset) {
          _error = message;
        } else {
          _loadMoreError = message;
        }
      });
    } finally {
      if (mounted && requestId == _requestId) {
        setState(() {
          _loading = false;
          _loadingMore = false;
        });
      }
    }
  }

  Future<void> _loadMore() => _load(reset: false);

  void _searchChanged(String _) {
    if (widget.category != ResourceCategory.alerts) {
      setState(() {});
      return;
    }
    setState(() {});
    _debounce?.cancel();
    _debounce = Timer(
      const Duration(milliseconds: 350),
      () => _load(reset: true),
    );
  }

  List<Map<String, dynamic>> get _visibleItems {
    if (widget.category == ResourceCategory.alerts) return _items;
    final query = _search.text.trim().toLowerCase();
    if (query.isEmpty) return _items;
    return _items.where((item) {
      final values = switch (widget.category) {
        ResourceCategory.blockedIps => [
          item['ipAddress'],
          item['reason'],
          item['status'],
          item['enforcementState'],
          item['lastEnforcementAction'],
          item['lastEnforcementOutcome'],
          item['enforcementMessage'],
        ],
        ResourceCategory.audit => [
          item['action'],
          item['entityName'],
          item['entityId'],
          item['description'],
          item['userName'],
          item['ipAddress'],
        ],
        _ => item.values.toList(),
      };
      return values.any(
        (value) => '${value ?? ''}'.toLowerCase().contains(query),
      );
    }).toList();
  }

  @override
  Widget build(BuildContext context) => Column(
    children: [
      Padding(
        padding: const EdgeInsets.fromLTRB(20, 4, 20, 10),
        child: Column(
          children: [
            TextField(
              controller: _search,
              onChanged: _searchChanged,
              decoration: InputDecoration(
                hintText: widget.category == ResourceCategory.alerts
                    ? 'Search alerts by source IP'
                    : 'Search loaded ${widget.title.toLowerCase()}',
                prefixIcon: const Icon(Icons.search),
                suffixIcon: _search.text.isEmpty
                    ? null
                    : IconButton(
                        tooltip: 'Clear search',
                        onPressed: () {
                          _search.clear();
                          _load(reset: true);
                        },
                        icon: const Icon(Icons.close),
                      ),
              ),
            ),
            if (widget.category == ResourceCategory.alerts) ...[
              const SizedBox(height: 10),
              SizedBox(
                height: 38,
                child: ListView(
                  scrollDirection: Axis.horizontal,
                  children: [
                    for (final option in const [
                      'All',
                      'Critical',
                      'High',
                      'Medium',
                      'Low',
                    ])
                      Padding(
                        padding: const EdgeInsets.only(right: 8),
                        child: ChoiceChip(
                          label: Text(option),
                          selected: _severity == option,
                          onSelected: (_) {
                            setState(() => _severity = option);
                            _load(reset: true);
                          },
                        ),
                      ),
                  ],
                ),
              ),
            ],
          ],
        ),
      ),
      Expanded(child: _body()),
    ],
  );

  Widget _body() {
    final visibleItems = _visibleItems;
    if (_loading && _items.isEmpty && _summary == null) {
      return const Center(child: CircularProgressIndicator());
    }
    if (_error != null && _items.isEmpty && _summary == null) {
      return _MessageState(
        icon: Icons.cloud_off_outlined,
        title: 'Unable to load ${widget.title.toLowerCase()}',
        message: _error!,
        action: FilledButton.icon(
          onPressed: () => _load(reset: true),
          icon: const Icon(Icons.refresh),
          label: const Text('Retry'),
        ),
      );
    }
    if (_isSummary && _summary != null) return _summaryView();
    if (_items.isEmpty || visibleItems.isEmpty) {
      return _MessageState(
        icon: Icons.inbox_outlined,
        title: _items.isEmpty
            ? 'No ${widget.title.toLowerCase()}'
            : 'No records match this search',
        message: 'The server returned no matching records.',
        action: TextButton.icon(
          onPressed: () => _load(reset: true),
          icon: const Icon(Icons.refresh),
          label: const Text('Refresh'),
        ),
      );
    }
    return RefreshIndicator(
      onRefresh: () => _load(reset: true),
      child: ListView.builder(
        controller: _scroll,
        padding: const EdgeInsets.fromLTRB(20, 0, 20, 20),
        itemCount:
            visibleItems.length +
            ((_loadingMore || _loadMoreError != null) ? 1 : 0),
        itemBuilder: (context, index) {
          if (index == visibleItems.length) {
            if (_loadMoreError != null) {
              return Padding(
                padding: const EdgeInsets.all(12),
                child: Column(
                  children: [
                    Text(
                      _loadMoreError!,
                      textAlign: TextAlign.center,
                      style: TextStyle(color: AppTheme.danger),
                    ),
                    const SizedBox(height: 8),
                    TextButton.icon(
                      onPressed: _loadMore,
                      icon: const Icon(Icons.refresh),
                      label: const Text('Retry loading more'),
                    ),
                  ],
                ),
              );
            }
            return const Padding(
              padding: EdgeInsets.all(16),
              child: Center(child: CircularProgressIndicator()),
            );
          }
          final item = visibleItems[index];
          return _ResourceTile(
            data: item,
            category: widget.category,
            onTap: () => Navigator.of(context).push(
              MaterialPageRoute<void>(
                builder: (_) => ApiResourceDetailsScreen(
                  api: widget.api,
                  title: widget.title,
                  endpoint: widget.endpoint,
                  category: widget.category,
                  record: item,
                  canManage: widget.canManage,
                  showTechnicalDetails: widget.showTechnicalDetails,
                ),
              ),
            ),
          );
        },
      ),
    );
  }

  Widget _summaryView() => RefreshIndicator(
    onRefresh: () => _load(reset: true),
    child: ListView(
      padding: const EdgeInsets.fromLTRB(20, 0, 20, 24),
      children: [
        for (final entry in _summary!.entries) ...[
          ListTile(
            contentPadding: EdgeInsets.zero,
            title: Text(
              _label(entry.key),
              style: TextStyle(color: AppTheme.muted, fontSize: 11),
            ),
            trailing: Text(
              '${entry.value}',
              style: Theme.of(context).textTheme.titleMedium,
            ),
          ),
          const Divider(height: 1),
        ],
      ],
    ),
  );

  _PageData _readPage(dynamic result, int page) {
    dynamic rawItems;
    dynamic totalPages;
    dynamic totalCount;
    dynamic hasMore;
    if (result is List) {
      rawItems = result;
    } else if (result is Map<String, dynamic>) {
      for (final key in const [
        'items',
        'results',
        'alerts',
        'blockedIps',
        'notifications',
        'auditLogs',
      ]) {
        if (result.containsKey(key)) {
          rawItems = result[key];
          break;
        }
      }
      totalPages = result['totalPages'];
      totalCount = result['totalCount'];
      hasMore = result['hasMore'];
    }
    if (rawItems is! List) {
      throw ApiException(
        'The server returned an unexpected ${widget.title.toLowerCase()} list.',
      );
    }

    final items = <Map<String, dynamic>>[];
    for (final item in rawItems) {
      if (item is! Map<String, dynamic>) {
        throw ApiException(
          'The server returned an invalid ${widget.title.toLowerCase()} record.',
        );
      }
      items.add(item);
    }

    final bool more;
    if (hasMore is bool) {
      more = hasMore;
    } else if (totalPages is num) {
      more = page < totalPages;
    } else if (totalCount is num) {
      more = page * 20 < totalCount;
    } else {
      // Endpoints that return a bare array do not support pagination. Do not
      // append the same rows again by requesting an imaginary next page.
      more = false;
    }

    return _PageData(items: items, hasMore: more);
  }
}

class _PageData {
  const _PageData({required this.items, required this.hasMore});
  final List<Map<String, dynamic>> items;
  final bool hasMore;
}

class _ResourceTile extends StatelessWidget {
  const _ResourceTile({
    required this.data,
    required this.category,
    required this.onTap,
  });
  final Map<String, dynamic> data;
  final ResourceCategory category;
  final VoidCallback onTap;

  @override
  Widget build(BuildContext context) {
    final severity =
        '${data['severity'] ?? data['priority'] ?? data['riskLevel'] ?? ''}';
    final riskScore = data['riskScore'];
    final title =
        '${data['title'] ?? data['message'] ?? data['snortRule'] ?? data['ipAddress'] ?? data['name'] ?? data['action'] ?? data['description'] ?? data['id'] ?? 'Record'}';
    final details = <String>[
      if (data['entityName'] != null) '${data['entityName']}',
      if (data['sourceIp'] != null) '${data['sourceIp']}',
      if (data['status'] != null) '${data['status']}',
      if (category == ResourceCategory.blockedIps &&
          data['enforcementState'] != null)
        _enforcementListLabel('${data['enforcementState']}'),
      if (riskScore is num) 'Risk ${riskScore.toInt()}',
      if (data['userName'] != null) '${data['userName']}',
      if (data['detectedAt'] != null) '${data['detectedAt']}',
      if (data['createdAt'] != null) '${data['createdAt']}',
      if (data['lastSeen'] != null) 'Seen ${data['lastSeen']}',
    ];
    final color = _severityColor(severity);
    return Column(
      children: [
        ListTile(
          contentPadding: const EdgeInsets.symmetric(horizontal: 4),
          onTap: onTap,
          leading: Icon(_categoryIcon(category), color: color, size: 19),
          title: Text(title, maxLines: 1, overflow: TextOverflow.ellipsis),
          subtitle: Text(
            details.isEmpty
                ? '${data['description'] ?? 'Open record details'}'
                : details.join(' · '),
            maxLines: 2,
            overflow: TextOverflow.ellipsis,
          ),
          trailing: severity.isEmpty
              ? (riskScore is num
                    ? Text(
                        'Risk ${riskScore.toInt()}',
                        style: TextStyle(color: color, fontSize: 10),
                      )
                    : const Icon(Icons.chevron_right, size: 18))
              : Column(
                  mainAxisAlignment: MainAxisAlignment.center,
                  children: [
                    Icon(Icons.circle, color: color, size: 9),
                    const SizedBox(height: 4),
                    Text(severity, style: TextStyle(color: color, fontSize: 10)),
                  ],
                ),
        ),
        const Divider(height: 1, indent: 44),
      ],
    );
  }
}

class ApiResourceDetailsScreen extends StatefulWidget {
  const ApiResourceDetailsScreen({
    super.key,
    required this.api,
    required this.title,
    required this.endpoint,
    required this.category,
    required this.record,
    this.canManage = false,
    this.showTechnicalDetails = false,
  });

  final ApiClient api;
  final String title;
  final String endpoint;
  final ResourceCategory category;
  final Map<String, dynamic> record;
  final bool canManage;
  final bool showTechnicalDetails;

  @override
  State<ApiResourceDetailsScreen> createState() =>
      _ApiResourceDetailsScreenState();
}

class _ApiResourceDetailsScreenState extends State<ApiResourceDetailsScreen> {
  late Future<dynamic> _details;
  bool _working = false;

  String get _id => '${widget.record['id'] ?? widget.record['alertId'] ?? ''}';

  bool get _hasDetailsEndpoint => switch (widget.category) {
    ResourceCategory.alerts || ResourceCategory.blockedIps => true,
    _ => false,
  };

  @override
  void initState() {
    super.initState();
    _details = _load();
  }

  Future<dynamic> _load() => !_hasDetailsEndpoint || _id.isEmpty
      ? Future<dynamic>.value(widget.record)
      : widget.api.get('${widget.endpoint}/${Uri.encodeComponent(_id)}');

  void _reloadDetails() {
    setState(() {
      _details = _load();
    });
  }

  Future<void> _runAction(String action) async {
    final confirmed = await showDialog<bool>(
      context: context,
      builder: (context) => AlertDialog(
        title: Text(switch (action) {
          'unblock' => 'Remove managed firewall rule?',
          _ => 'Retry block enforcement?',
        }),
        content: Text(switch (action) {
          'unblock' =>
            'NetSentinel will ask the operating system firewall to remove only '
                'its own managed rule for this IP, then verify that the rule is '
                'absent before marking this record removed. Other firewall rules '
                'are not touched. A failed removal will keep the unresolved state.',
          _ =>
            'NetSentinel will re-attempt the managed inbound block rule and '
                'verify it by read-back. A failed or unprivileged attempt stays '
                'failed; HTTP success is never returned for unverified enforcement.',
        }),
        actions: [
          TextButton(
            onPressed: () => Navigator.pop(context, false),
            child: const Text('Cancel'),
          ),
          FilledButton(
            onPressed: () => Navigator.pop(context, true),
            child: Text(action == 'unblock' ? 'Remove rule' : 'Retry'),
          ),
        ],
      ),
    );
    if (confirmed != true || !mounted) return;
    setState(() => _working = true);
    try {
      final result = action == 'unblock'
          ? await widget.api.post('/api/v1/blocked-ips/$_id/unblock')
          : await widget.api.post('/api/v1/blocked-ips/$_id/retry');
      if (!mounted) return;
      _reloadDetails();

      final resultMap = result is Map<String, dynamic> ? result : null;
      final state = '${resultMap?['enforcementState'] ?? ''}'.trim();
      final verified = resultMap?['enforcementVerified'] == true;
      final message = '${resultMap?['enforcementMessage'] ?? ''}'.trim();
      final label = action == 'unblock' ? 'Removal' : 'Retry';

      if (resultMap == null ||
          state.isEmpty ||
          (state == 'EnforcementVerified' && !verified) ||
          (state == 'RemovalVerified' && !verified)) {
        _showMessage(
          '$label response could not confirm OS firewall verification. '
          'Reloading the persisted record; no success is claimed.',
        );
      } else {
        _showMessage(
          '$label outcome: ${_enforcementOutcomeText(state)} · '
          '${verified ? 'verified by OS read-back' : 'not verified'}.'
          '${message.isEmpty ? '' : ' $message'}',
        );
      }
    } on Exception catch (error) {
      if (!mounted) return;
      _reloadDetails();
      _showMessage(
        'Operation failed and was not reported as success: '
        '${error is ApiException ? error.message : 'The operation could not be completed.'}',
      );
    } finally {
      if (mounted) setState(() => _working = false);
    }
  }

  void _showMessage(String message) {
    if (!mounted) return;
    ScaffoldMessenger.of(context)
        .showSnackBar(SnackBar(content: Text(message)));
  }

  @override
  Widget build(BuildContext context) => Scaffold(
    appBar: AppBar(title: Text('${widget.title} details')),
    body: FutureBuilder<dynamic>(
      future: _details,
      builder: (context, snapshot) {
        if (snapshot.connectionState != ConnectionState.done) {
          return const Center(child: CircularProgressIndicator());
        }
        if (snapshot.hasError) {
          return _MessageState(
            icon: Icons.cloud_off_outlined,
            title: 'Unable to load details',
            message: snapshot.error is ApiException
                ? (snapshot.error as ApiException).message
                : 'The server returned an error.',
            action: TextButton.icon(
              onPressed: _reloadDetails,
              icon: const Icon(Icons.refresh),
              label: const Text('Retry'),
            ),
          );
        }
        final data = snapshot.data;
        if (data is! Map<String, dynamic>) {
          return const _MessageState(
            icon: Icons.error_outline,
            title: 'Invalid details',
            message: 'The server response could not be displayed.',
          );
        }
        const riskKeys = {'riskScore', 'riskLevel', 'riskFactors'};
        const enforcementKeys = {
          'status',
          'enforcementState',
          'enforcementVerified',
          'enforcementMessage',
          'enforcementRule',
          'lastEnforcementAction',
          'lastEnforcementOutcome',
          'lastEnforcementAtUtc',
          'verifiedAtUtc',
        };
        return ListView(
          padding: const EdgeInsets.fromLTRB(20, 8, 20, 28),
          children: [
            if (widget.category == ResourceCategory.alerts) ...[
              _RiskCard(data: data),
              const SizedBox(height: 10),
            ],
            if (widget.category == ResourceCategory.blockedIps) ...[
              _EnforcementCard(
                data: data,
                canManage: widget.canManage,
                working: _working,
                onRetry: () => _runAction('retry'),
                onRemove: () => _runAction('unblock'),
              ),
              const SizedBox(height: 10),
            ],
            for (final entry in data.entries)
              if (entry.value != null &&
                  entry.value is! Map &&
                  entry.value is! List &&
                  (widget.showTechnicalDetails ||
                      !_isInternalDetailField(entry.key)) &&
                  !(widget.category == ResourceCategory.alerts &&
                      riskKeys.contains(entry.key)) &&
                  !(widget.category == ResourceCategory.blockedIps &&
                      enforcementKeys.contains(entry.key))) ...[
                ListTile(
                  contentPadding: EdgeInsets.zero,
                  title: Text(
                    _label(entry.key),
                    style: TextStyle(
                      color: AppTheme.muted,
                      fontSize: 11,
                    ),
                  ),
                  subtitle: Padding(
                    padding: const EdgeInsets.only(top: 3),
                    child: SelectableText(
                      '${entry.value}',
                      style: Theme.of(context).textTheme.bodyLarge,
                    ),
                  ),
                ),
                const Divider(height: 1),
              ],
          ],
        );
      },
    ),
  );
}

class _EnforcementCard extends StatelessWidget {
  const _EnforcementCard({
    required this.data,
    required this.canManage,
    required this.working,
    required this.onRetry,
    required this.onRemove,
  });

  final Map<String, dynamic> data;
  final bool canManage;
  final bool working;
  final VoidCallback onRetry;
  final VoidCallback onRemove;

  String get _state {
    final value = '${data['enforcementState'] ?? ''}'.trim();
    return value.isEmpty ? 'Unknown' : value;
  }

  bool get _verified {
    final stateVerified =
        _state == 'EnforcementVerified' || _state == 'RemovalVerified';
    return data['enforcementVerified'] == true && stateVerified;
  }

  String get _labelText => switch (_state) {
    'EnforcementVerified' => 'Active · verified',
    'RemovalVerified' => 'Removed · verified',
    'EnforcementFailed' => 'Block failed',
    'RemovalFailed' => 'Removal failed',
    'PendingEnforcement' => 'Pending verification',
    'Unsupported' => 'Unsupported',
    _ => 'Unknown',
  };

  Color get _color => switch (_state) {
    'EnforcementVerified' => AppTheme.accent,
    'RemovalVerified' => AppTheme.muted,
    'EnforcementFailed' || 'RemovalFailed' => AppTheme.danger,
    'PendingEnforcement' || 'Unsupported' => AppTheme.warning,
    _ => AppTheme.muted,
  };

  IconData get _icon => switch (_state) {
    'EnforcementVerified' => Icons.verified_user_outlined,
    'RemovalVerified' => Icons.verified_outlined,
    'EnforcementFailed' => Icons.gpp_bad_outlined,
    'RemovalFailed' => Icons.lock_reset,
    'PendingEnforcement' => Icons.hourglass_top,
    'Unsupported' => Icons.not_interested_outlined,
    _ => Icons.help_outline,
  };

  String get _fallbackMessage => switch (_state) {
    'EnforcementVerified' =>
      'The managed OS firewall rule was verified active by read-back.',
    'RemovalVerified' =>
      'The managed OS firewall rule was verified absent by read-back.',
    'EnforcementFailed' =>
      'The last block did not verify. No active OS enforcement is claimed.',
    'RemovalFailed' =>
      'Removal did not verify. The application record remains unresolved and '
          'the managed rule may still be active.',
    'PendingEnforcement' =>
      'The record is pending and no OS enforcement has been verified.',
    'Unsupported' => 'The host firewall is unsupported.',
    _ => 'The persisted record cannot establish current OS enforcement.',
  };

  @override
  Widget build(BuildContext context) {
    final status = '${data['status'] ?? 'Unknown'}';
    final message = '${data['enforcementMessage'] ?? ''}'.trim();
    final rule = '${data['enforcementRule'] ?? ''}'.trim();
    final lastAction = '${data['lastEnforcementAction'] ?? ''}'.trim();
    final lastOutcome = '${data['lastEnforcementOutcome'] ?? ''}'.trim();
    final lastAt = DateTime.tryParse('${data['lastEnforcementAtUtc'] ?? ''}');
    final verifiedAt = DateTime.tryParse('${data['verifiedAtUtc'] ?? ''}');
    final retryable =
        _state == 'EnforcementFailed' || _state == 'PendingEnforcement';
    final removable =
        _state == 'EnforcementVerified' ||
        _state == 'RemovalFailed' ||
        (_state == 'EnforcementFailed' && status == 'Failed');

    return Padding(
      key: const ValueKey('enforcement-card'),
      padding: const EdgeInsets.symmetric(vertical: 6),
      child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Row(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Icon(_icon, color: _color, size: 24),
                const SizedBox(width: 9),
                const Expanded(
                  child: Text(
                    'OS firewall enforcement',
                    style: TextStyle(fontWeight: FontWeight.w800, fontSize: 15),
                  ),
                ),
                Container(
                  padding: const EdgeInsets.symmetric(
                    horizontal: 9,
                    vertical: 5,
                  ),
                  decoration: BoxDecoration(
                    color: _color.withValues(alpha: 0.12),
                    borderRadius: BorderRadius.circular(20),
                    border: Border.all(color: _color.withValues(alpha: 0.45)),
                  ),
                  child: Text(
                    _labelText,
                    style: TextStyle(
                      color: _color,
                      fontSize: 10,
                      fontWeight: FontWeight.w700,
                    ),
                  ),
                ),
              ],
            ),
            const SizedBox(height: 7),
            Text(
              message.isEmpty ? _fallbackMessage : message,
              style: TextStyle(
                color: AppTheme.muted,
                fontSize: 11,
                height: 1.45,
              ),
            ),
            if (_state == 'RemovalFailed') ...[
              const SizedBox(height: 8),
              Container(
                width: double.infinity,
                padding: const EdgeInsets.all(9),
                decoration: BoxDecoration(
                  color: AppTheme.danger.withValues(alpha: 0.08),
                  borderRadius: BorderRadius.circular(8),
                  border: Border.all(
                    color: AppTheme.danger.withValues(alpha: 0.3),
                  ),
                ),
                child: Text(
                  'The application record was not marked removed. The OS rule may '
                  'still exist; retry removal and require verified absence.',
                  style: TextStyle(
                    color: AppTheme.danger,
                    fontSize: 10,
                    height: 1.4,
                  ),
                ),
              ),
            ],
            const SizedBox(height: 10),
            Wrap(
              spacing: 7,
              runSpacing: 7,
              children: [
                _ContextChip(
                  icon: Icons.data_object,
                  label: 'Application status: $status',
                ),
                _ContextChip(
                  icon: _verified ? Icons.verified : Icons.gpp_maybe_outlined,
                  label: _verified
                      ? 'OS read-back verified'
                      : 'Not verified by OS read-back',
                ),
                if (rule.isNotEmpty)
                  _ContextChip(icon: Icons.rule, label: rule),
                if (lastAction.isNotEmpty)
                  _ContextChip(
                    icon: Icons.history,
                    label: 'Last action: ${_label(lastAction)}',
                  ),
                if (lastOutcome.isNotEmpty)
                  _ContextChip(
                    icon: Icons.terminal,
                    label: 'Outcome: $lastOutcome',
                  ),
                if (lastAt != null)
                  _ContextChip(
                    icon: Icons.schedule,
                    label: 'Last action ${formatTime(lastAt)}',
                  ),
                if (verifiedAt != null)
                  _ContextChip(
                    icon: Icons.verified_outlined,
                    label: 'Verified ${formatTime(verifiedAt)}',
                  ),
              ],
            ),
            if (canManage && (retryable || removable)) ...[
              const SizedBox(height: 12),
              Wrap(
                spacing: 8,
                runSpacing: 8,
                children: [
                  if (retryable)
                    FilledButton.icon(
                      key: const ValueKey('enforcement-retry'),
                      onPressed: working ? null : onRetry,
                      icon: working
                          ? const SizedBox.square(
                              dimension: 16,
                              child: CircularProgressIndicator(strokeWidth: 2),
                            )
                          : const Icon(Icons.replay, size: 18),
                      label: const Text('Retry block'),
                    ),
                  if (removable)
                    OutlinedButton.icon(
                      key: const ValueKey('enforcement-remove'),
                      onPressed: working ? null : onRemove,
                      icon: const Icon(Icons.lock_open, size: 18),
                      label: Text(
                        _state == 'RemovalFailed' ||
                                _state == 'EnforcementFailed'
                            ? 'Retry rule removal'
                            : 'Remove managed rule',
                      ),
                    ),
                ],
              ),
            ],
            if (!canManage && (retryable || removable)) ...[
              const SizedBox(height: 8),
              Text(
                'Admin or SecurityAnalyst role is required for enforcement changes.',
                style: TextStyle(color: AppTheme.subtle, fontSize: 9.5),
              ),
            ],
            const SizedBox(height: 9),
            Text(
              'Lifecycle values are derived from the persisted block status and '
              'actual audit outcomes. Verified means the OS firewall result was '
              'read back; it is not a claim that the target is fully unreachable '
              'on every path.',
              style: TextStyle(
                color: AppTheme.subtle,
                fontSize: 9,
                height: 1.45,
              ),
            ),
          ],
        ),
      );
  }
}

class _RiskCard extends StatelessWidget {
  const _RiskCard({required this.data});

  final Map<String, dynamic> data;

  @override
  Widget build(BuildContext context) {
    final score = data['riskScore'];
    final level = '${data['riskLevel'] ?? ''}';
    final factors = (data['riskFactors'] as List?)?.whereType<String>().toList(
      growable: false,
    );

    if (score is! num) {
      return Row(
        children: [
          Icon(Icons.analytics_outlined, size: 18, color: AppTheme.muted),
          const SizedBox(width: 8),
          Expanded(
            child: Text(
              'Risk score not reported',
              style: TextStyle(color: AppTheme.muted, fontSize: 11.5),
            ),
          ),
        ],
      );
    }

    final color = _riskColor(level);

    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        Row(
          children: [
            Icon(Icons.analytics_outlined, color: color, size: 19),
            const SizedBox(width: 8),
            const Expanded(
              child: Text(
                'Risk',
                style: TextStyle(fontSize: 13, fontWeight: FontWeight.w600),
              ),
            ),
            Text(
              '${score.toInt()}/100',
              style: TextStyle(
                color: color,
                fontWeight: FontWeight.w700,
                fontSize: 17,
              ),
            ),
          ],
        ),
        if (level.isNotEmpty)
          Padding(
            padding: const EdgeInsets.only(top: 3),
            child: Text(
              '$level risk · stored alert evidence',
              style: TextStyle(color: AppTheme.muted, fontSize: 10.5),
            ),
          ),
        if (factors != null && factors.isNotEmpty) ...[
          const SizedBox(height: 8),
          for (final factor in factors)
            Padding(
              padding: const EdgeInsets.only(bottom: 3),
              child: Row(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  Text('• ', style: TextStyle(color: AppTheme.muted)),
                  Expanded(
                    child: Text(
                      factor,
                      style: TextStyle(
                        color: AppTheme.muted,
                        fontSize: 10.5,
                        height: 1.4,
                      ),
                    ),
                  ),
                ],
              ),
            ),
        ],
      ],
    );
  }
}

class _ContextChip extends StatelessWidget {
  const _ContextChip({required this.icon, required this.label});

  final IconData icon;
  final String label;

  @override
  Widget build(BuildContext context) => Container(
    padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 5),
    decoration: BoxDecoration(
      color: AppTheme.backgroundRaised,
      borderRadius: BorderRadius.circular(7),
      border: Border.all(color: AppTheme.border),
    ),
    child: Row(
      mainAxisSize: MainAxisSize.min,
      children: [
        Icon(icon, size: 12, color: AppTheme.muted),
        const SizedBox(width: 4),
        Text(
          label,
          style: TextStyle(color: AppTheme.muted, fontSize: 10),
        ),
      ],
    ),
  );
}

Color _riskColor(String level) => switch (level.toLowerCase()) {
  'critical' => AppTheme.danger,
  'high' => AppTheme.warning,
  'medium' => AppTheme.mediumRisk,
  'low' => AppTheme.accent,
  _ => AppTheme.muted,
};

class _MessageState extends StatelessWidget {
  const _MessageState({
    required this.icon,
    required this.title,
    required this.message,
    this.action,
  });
  final IconData icon;
  final String title;
  final String message;
  final Widget? action;

  @override
  Widget build(BuildContext context) => Center(
    child: SingleChildScrollView(
      padding: const EdgeInsets.all(28),
      child: Column(
        mainAxisSize: MainAxisSize.min,
        children: [
          Icon(icon, size: 36, color: AppTheme.warning),
          const SizedBox(height: 14),
          Text(
            title,
            style: Theme.of(context).textTheme.titleLarge,
            textAlign: TextAlign.center,
          ),
          const SizedBox(height: 8),
          Text(
            message,
            style: TextStyle(color: AppTheme.muted),
            textAlign: TextAlign.center,
          ),
          if (action != null) ...[const SizedBox(height: 14), action!],
        ],
      ),
    ),
  );
}

IconData _categoryIcon(ResourceCategory category) => switch (category) {
  ResourceCategory.alerts => Icons.warning_amber_outlined,
  ResourceCategory.blockedIps => Icons.block_outlined,
  ResourceCategory.notifications => Icons.notifications_none,
  ResourceCategory.summary => Icons.security_outlined,
  ResourceCategory.audit => Icons.history,
};

Color _severityColor(String severity) => switch (severity.toLowerCase()) {
  'critical' => AppTheme.danger,
  'high' => AppTheme.warning,
  'medium' => AppTheme.mediumRisk,
  'low' => AppTheme.accent,
  _ => AppTheme.muted,
};

String _enforcementListLabel(String state) => switch (state) {
  'EnforcementVerified' => 'Firewall: active · verified',
  'RemovalVerified' => 'Firewall: removed · verified',
  'EnforcementFailed' => 'Firewall: block failed',
  'RemovalFailed' => 'Firewall: removal failed',
  'PendingEnforcement' => 'Firewall: pending verification',
  'Unsupported' => 'Firewall: unsupported',
  _ => 'Firewall: unknown',
};

String _enforcementOutcomeText(String state) => switch (state) {
  'EnforcementVerified' => 'enforcement verified',
  'RemovalVerified' => 'removal verified',
  'EnforcementFailed' => 'enforcement failed',
  'RemovalFailed' => 'removal failed',
  'PendingEnforcement' => 'pending verification',
  'Unsupported' => 'unsupported',
  _ => 'unknown',
};

String _label(String key) => key
    .replaceAllMapped(RegExp(r'([A-Z])'), (match) => ' ${match.group(0)}')
    .replaceAll('_', ' ')
    .trim()
    .split(' ')
    .map(
      (word) =>
          word.isEmpty ? word : '${word[0].toUpperCase()}${word.substring(1)}',
    )
    .join(' ');

/// Internal identifiers and ingestion plumbing are shown only in Developer
/// mode. User Mode keeps the evidence needed to understand an alert, blocked
/// address, or audit entry.
bool _isInternalDetailField(String key) => const {
  'id',
  'alertId',
  'incidentId',
  'deviceId',
  'sensorId',
  'userId',
  'assignedToUserId',
  'requestedByUserId',
  'packetNumber',
  'communityId',
  'flowId',
  'signatureId',
  'signatureRevision',
  'eventFingerprint',
  'fingerprint',
  'rawPayload',
  'externalEventId',
  'ingestedAt',
}.contains(key);
