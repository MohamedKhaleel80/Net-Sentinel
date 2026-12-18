part of 'analyze_page.dart';

class _AnalysisResultSheet extends StatefulWidget {
  const _AnalysisResultSheet({
    required this.service,
    required this.jobId,
    this.artifact,
    this.canManage = false,
    this.onChanged,
  });

  final AnalyzeApiService service;
  final String jobId;
  final CaptureArtifact? artifact;
  final bool canManage;
  final ValueChanged<AnalysisJob>? onChanged;

  @override
  State<_AnalysisResultSheet> createState() => _AnalysisResultSheetState();
}

class _AnalysisResultSheetState extends State<_AnalysisResultSheet> {
  late String _jobId;
  AnalysisJob? _job;
  String? _error;
  String? _refreshError;
  bool _loading = true;
  bool _cancelling = false;
  bool _retrying = false;
  Timer? _poll;
  int _requestSerial = 0;

  @override
  void initState() {
    super.initState();
    _jobId = widget.jobId;
    unawaited(_load());
    _restartPolling();
  }

  @override
  void dispose() {
    _poll?.cancel();
    super.dispose();
  }

  void _restartPolling() {
    _poll?.cancel();
    _poll = Timer.periodic(const Duration(seconds: 3), (_) {
      final job = _job;
      if (!mounted || _loading) return;
      if (job == null || !job.isTerminal) {
        unawaited(_load(silent: true));
      }
    });
  }

  Future<void> _load({bool silent = false}) async {
    final serial = ++_requestSerial;
    try {
      final job = await widget.service.getAnalysisJob(_jobId);
      if (!mounted || serial != _requestSerial) return;
      setState(() {
        _job = job;
        _loading = false;
        _error = null;
        _refreshError = null;
      });
      widget.onChanged?.call(job);
      if (job.isTerminal) _poll?.cancel();
    } on Object catch (error) {
      if (!mounted || serial != _requestSerial) return;
      setState(() {
        _loading = false;
        if (_job == null) {
          _error = _describeError(error);
        } else {
          _refreshError = _describeError(error);
        }
      });
    }
  }

  Future<void> _cancel() async {
    final job = _job;
    if (job == null || !job.canCancel || _cancelling) return;
    setState(() {
      _cancelling = true;
      _refreshError = null;
    });
    try {
      final updated = await widget.service.cancelAnalysis(job.id);
      if (!mounted) return;
      setState(() {
        _job = updated;
        _refreshError = null;
      });
      widget.onChanged?.call(updated);
      if (!updated.isTerminal) _restartPolling();
    } on Object catch (error) {
      if (mounted) setState(() => _refreshError = _describeError(error));
    } finally {
      if (mounted) setState(() => _cancelling = false);
    }
  }

  Future<void> _retry() async {
    final artifact = widget.artifact;
    if (artifact == null || _retrying) return;
    setState(() {
      _retrying = true;
      _refreshError = null;
      _error = null;
    });
    try {
      final job = await widget.service.startAnalysis(artifact.id);
      if (!mounted) return;
      setState(() {
        _jobId = job.id;
        _job = job;
        _loading = false;
      });
      widget.onChanged?.call(job);
      _restartPolling();
    } on Object catch (error) {
      if (mounted) setState(() => _refreshError = _describeError(error));
    } finally {
      if (mounted) setState(() => _retrying = false);
    }
  }

  @override
  Widget build(BuildContext context) {
    final job = _job;
    return DraggableScrollableSheet(
      initialChildSize: 0.82,
      minChildSize: 0.45,
      maxChildSize: 0.96,
      expand: false,
      builder: (context, scrollController) => Container(
        decoration: BoxDecoration(
          color: AppTheme.isDark
              ? const Color(0xFF0A1321)
              : const Color(0xFFF8FAFC),
          borderRadius: const BorderRadius.vertical(top: Radius.circular(22)),
          border: Border.all(color: AppTheme.border),
        ),
        child: Column(
          children: [
            Container(
              width: 38,
              height: 4,
              margin: const EdgeInsets.only(top: 9),
              decoration: BoxDecoration(
                color: AppTheme.borderStrong,
                borderRadius: BorderRadius.circular(4),
              ),
            ),
            Padding(
              padding: const EdgeInsets.fromLTRB(18, 8, 8, 4),
              child: Row(
                children: [
                  Icon(Icons.analytics_outlined, color: AppTheme.primary),
                  const SizedBox(width: 9),
                  Expanded(
                    child: Text(
                      job?.fileName ??
                          widget.artifact?.fileName ??
                          'Offline analysis',
                      maxLines: 1,
                      overflow: TextOverflow.ellipsis,
                      style: const TextStyle(
                        fontWeight: FontWeight.w800,
                        fontSize: 15,
                      ),
                    ),
                  ),
                  IconButton(
                    tooltip: 'Refresh analysis status',
                    visualDensity: VisualDensity.compact,
                    onPressed: () => unawaited(_load()),
                    icon: const Icon(Icons.refresh, size: 19),
                  ),
                  IconButton(
                    tooltip: 'Close',
                    visualDensity: VisualDensity.compact,
                    onPressed: () => Navigator.of(context).maybePop(),
                    icon: const Icon(Icons.close, size: 19),
                  ),
                ],
              ),
            ),
            if (_refreshError != null)
              Padding(
                padding: const EdgeInsets.fromLTRB(14, 0, 14, 6),
                child: _Banner(
                  color: AppTheme.warning,
                  icon: Icons.sync_problem,
                  message: _refreshError!,
                  action: TextButton(
                    onPressed: () => unawaited(_load()),
                    child: const Text('Retry'),
                  ),
                ),
              ),
            Expanded(
              child: _loading && job == null
                  ? const Center(child: CircularProgressIndicator())
                  : _error != null && job == null
                  ? _SheetMessage(
                      icon: Icons.cloud_off_outlined,
                      title: 'Analysis status unavailable',
                      message: _error!,
                      action: OutlinedButton.icon(
                        onPressed: () => unawaited(_load()),
                        icon: const Icon(Icons.refresh, size: 18),
                        label: const Text('Retry'),
                      ),
                    )
                  : job == null
                  ? const Center(child: CircularProgressIndicator())
                  : job.isActive || job.isCancelling
                  ? _ActiveJobBody(
                      job: job,
                      controller: scrollController,
                      canManage: widget.canManage,
                      cancelling: _cancelling,
                      onCancel: _cancel,
                      onRefresh: () => unawaited(_load()),
                    )
                  : job.isCompleted
                  ? (job.result == null
                        ? _SheetMessage(
                            icon: Icons.hourglass_empty,
                            title: 'Result not available yet',
                            message: 'The job is completed but the sanitized result was not returned by this response. Refresh to try again.',
                            action: OutlinedButton.icon(
                              onPressed: () => unawaited(_load()),
                              icon: const Icon(Icons.refresh, size: 18),
                              label: const Text('Refresh'),
                            ),
                          )
                        : _ResultBody(job: job, controller: scrollController))
                  : _TerminalJobBody(
                      job: job,
                      controller: scrollController,
                      canManage: widget.canManage,
                      retrying: _retrying,
                      canRetry: widget.artifact != null,
                      onRetry: _retry,
                      onRefresh: () => unawaited(_load()),
                      onClose: () => Navigator.of(context).maybePop(),
                    ),
            ),
          ],
        ),
      ),
    );
  }
}

class _ActiveJobBody extends StatelessWidget {
  const _ActiveJobBody({
    required this.job,
    required this.controller,
    required this.canManage,
    required this.cancelling,
    required this.onCancel,
    required this.onRefresh,
  });

  final AnalysisJob job;
  final ScrollController controller;
  final bool canManage;
  final bool cancelling;
  final VoidCallback onCancel;
  final VoidCallback onRefresh;

  @override
  Widget build(BuildContext context) {
    final status = job.isCancelling ? 'Cancelling' : job.statusLabel;
    final isCancelling = job.isCancelling || cancelling;
    return ListView(
      controller: controller,
      padding: const EdgeInsets.fromLTRB(18, 8, 18, 32),
      children: [
        Row(
          children: [
            _StatusPill(label: status, color: _statusColor(job.status)),
            const SizedBox(width: 8),
            if (job.engine?.isNotEmpty == true)
              Text(
                '${job.engine} ${job.engineVersion ?? ''}',
                style: TextStyle(color: AppTheme.muted, fontSize: 10.5),
              ),
          ],
        ),
        const SizedBox(height: 16),
        const LinearProgressIndicator(minHeight: 6),
        const SizedBox(height: 10),
        Text(
          job.progressMessage?.trim().isNotEmpty == true
              ? job.progressMessage!
              : job.isCancelling
              ? 'Cancellation requested. The Agent is stopping the offline Suricata run.'
              : job.status == 'Queued'
              ? 'Queued on the backend. The Windows Agent claims the job when it checks in.'
              : job.status == 'Pending'
              ? 'Waiting for the Windows Agent to start the offline Suricata run.'
              : 'Suricata is analyzing the stored capture on the Windows Agent.',
          style: TextStyle(color: AppTheme.muted, fontSize: 11.5, height: 1.5),
        ),
        const SizedBox(height: 16),
        _ResultSection(
          title: 'Job details',
          children: [
            _KeyValue('Created', _formatTimestamp(job.createdAt)),
            _KeyValue('Started', _formatTimestamp(job.startedAt)),
            _KeyValue('Attempt', job.id),
          ],
        ),
        if (job.error?.isNotEmpty == true) ...[
          const SizedBox(height: 10),
          Text(
            job.error!,
            style: TextStyle(color: AppTheme.danger, fontSize: 11),
          ),
        ],
        const SizedBox(height: 18),
        Wrap(
          spacing: 8,
          runSpacing: 8,
          children: [
            OutlinedButton.icon(
              onPressed: onRefresh,
              icon: const Icon(Icons.refresh, size: 18),
              label: const Text('Refresh status'),
            ),
            if (canManage)
              FilledButton.icon(
                onPressed: isCancelling || !job.canCancel ? null : onCancel,
                icon: const Icon(Icons.cancel_outlined, size: 18),
                label: Text(isCancelling ? 'Cancelling...' : 'Cancel analysis'),
              ),
          ],
        ),
        const SizedBox(height: 14),
        const _InlineNote(
          icon: Icons.info_outline,
          message: 'You can close this sheet; the analysis continues on the Agent. Cancellation is explicit and terminal: a queued job is cancelled immediately, while a running job stops after the Agent acknowledges it.',
        ),
      ],
    );
  }
}

class _TerminalJobBody extends StatelessWidget {
  const _TerminalJobBody({
    required this.job,
    required this.controller,
    required this.canManage,
    required this.retrying,
    required this.canRetry,
    required this.onRetry,
    required this.onRefresh,
    required this.onClose,
  });

  final AnalysisJob job;
  final ScrollController controller;
  final bool canManage;
  final bool retrying;
  final bool canRetry;
  final VoidCallback onRetry;
  final VoidCallback onRefresh;
  final VoidCallback onClose;

  @override
  Widget build(BuildContext context) {
    final title = job.status == 'Cancelled'
        ? 'Analysis cancelled'
        : 'Analysis failed';
    final message = job.status == 'Cancelled'
        ? 'This attempt was cancelled. No new result was stored, and older attempts remain available.'
        : job.error?.trim().isNotEmpty == true
        ? job.error!
        : 'The Windows Agent could not complete the Suricata run. Check Agent readiness and the stored capture, then retry.';
    return ListView(
      controller: controller,
      padding: const EdgeInsets.fromLTRB(18, 8, 18, 32),
      children: [
        Row(
          children: [
            _StatusPill(
              label: job.statusLabel,
              color: _statusColor(job.status),
            ),
            const Spacer(),
            Text(
              _formatTimestamp(job.completedAt),
              style: TextStyle(color: AppTheme.subtle, fontSize: 10),
            ),
          ],
        ),
        const SizedBox(height: 16),
        _SheetMessage(
          icon: job.status == 'Cancelled'
              ? Icons.cancel_outlined
              : Icons.error_outline,
          title: title,
          message: message,
          color: job.status == 'Cancelled' ? AppTheme.warning : AppTheme.danger,
        ),
        const SizedBox(height: 12),
        _ResultSection(
          title: 'Job details',
          children: [
            _KeyValue('Created', _formatTimestamp(job.createdAt)),
            _KeyValue('Started', _formatTimestamp(job.startedAt)),
            _KeyValue('Finished', _formatTimestamp(job.completedAt)),
            _KeyValue('Attempt', job.id),
          ],
        ),
        const SizedBox(height: 18),
        Wrap(
          spacing: 8,
          runSpacing: 8,
          children: [
            if (canManage && canRetry)
              FilledButton.icon(
                onPressed: retrying ? null : onRetry,
                icon: retrying
                    ? const SizedBox.square(
                        dimension: 16,
                        child: CircularProgressIndicator(strokeWidth: 2),
                      )
                    : const Icon(Icons.replay, size: 18),
                label: Text(retrying ? 'Starting...' : 'Retry analysis'),
              ),
            OutlinedButton.icon(
              onPressed: onRefresh,
              icon: const Icon(Icons.refresh, size: 18),
              label: const Text('Refresh status'),
            ),
            TextButton(onPressed: onClose, child: const Text('Close')),
          ],
        ),
        const SizedBox(height: 14),
        const _InlineNote(
          icon: Icons.history,
          message: 'Retrying creates a new attempt. Previous attempt statuses and results remain in analysis history.',
        ),
      ],
    );
  }
}

class _SheetMessage extends StatelessWidget {
  const _SheetMessage({
    required this.icon,
    required this.title,
    required this.message,
    this.color,
    this.action,
  });

  final IconData icon;
  final String title;
  final String message;
  final Color? color;
  final Widget? action;

  @override
  Widget build(BuildContext context) {
    final effectiveColor = color ?? AppTheme.warning;
    return Padding(
      padding: const EdgeInsets.all(24),
      child: Column(
        mainAxisSize: MainAxisSize.min,
        children: [
          Icon(icon, size: 32, color: effectiveColor),
          const SizedBox(height: 10),
          Text(
            title,
            textAlign: TextAlign.center,
            style: const TextStyle(fontWeight: FontWeight.w700, fontSize: 13),
          ),
          const SizedBox(height: 6),
          Text(
            message,
            textAlign: TextAlign.center,
            style: TextStyle(color: AppTheme.muted, fontSize: 11.5),
          ),
          if (action != null) ...[const SizedBox(height: 14), action!],
        ],
      ),
    );
  }
}

class _ResultBody extends StatelessWidget {
  const _ResultBody({required this.job, required this.controller});

  final AnalysisJob job;
  final ScrollController controller;

  @override
  Widget build(BuildContext context) {
    final result = job.result ?? const <String, dynamic>{};
    final summary = _map(result['summary']);
    final capture = _map(result['capture']);
    final findings = _maps(result['findings']);
    final talkers = _maps(result['topTalkers']);
    final dns = _maps(result['dnsQueries']);
    final http = _maps(result['httpHosts']);
    final tls = _maps(result['tlsServerNames']);
    final notes =
        (result['notes'] as List?)?.whereType<String>().toList() ?? [];

    return ListView(
      controller: controller,
      padding: const EdgeInsets.fromLTRB(18, 8, 18, 32),
      children: [
        Row(
          children: [
            _StatusPill(
              label: job.statusLabel,
              color: _statusColor(job.status),
            ),
            const Spacer(),
            Text(
              _formatTimestamp(job.completedAt),
              style: TextStyle(color: AppTheme.subtle, fontSize: 10),
            ),
          ],
        ),
        const SizedBox(height: 4),
        Text(
          [
            if (job.engine != null) '${job.engine} ${job.engineVersion ?? ''}',
            if (job.fileSizeBytes != null) _formatBytes(job.fileSizeBytes),
          ].join(' · '),
          style: TextStyle(color: AppTheme.muted, fontSize: 10.5),
        ),
        const SizedBox(height: 16),
        Wrap(
          spacing: 8,
          runSpacing: 8,
          children: [
            _Stat(
              label: 'Alerts',
              value: '${summary['alertCount'] ?? job.alertCount ?? 0}',
              color: AppTheme.warning,
            ),
            _Stat(
              label: 'High',
              value: '${summary['highCount'] ?? job.highCount ?? 0}',
              color: AppTheme.danger,
            ),
            _Stat(
              label: 'Medium',
              value: '${summary['mediumCount'] ?? job.mediumCount ?? 0}',
              color: AppTheme.mediumRisk,
            ),
            _Stat(
              label: 'Low',
              value: '${summary['lowCount'] ?? job.lowCount ?? 0}',
              color: AppTheme.accent,
            ),
            _Stat(
              label: 'Flows',
              value: '${summary['flowCount'] ?? '—'}',
              color: AppTheme.primary,
            ),
            _Stat(
              label: 'DNS',
              value: '${summary['dnsCount'] ?? '—'}',
              color: AppTheme.accent,
            ),
            _Stat(
              label: 'HTTP',
              value: '${summary['httpCount'] ?? '—'}',
              color: AppTheme.primary,
            ),
            _Stat(
              label: 'TLS',
              value: '${summary['tlsCount'] ?? '—'}',
              color: AppTheme.primary,
            ),
          ],
        ),
        if (capture.isNotEmpty) ...[
          const SizedBox(height: 16),
          _ResultSection(
            title: 'Capture evidence',
            children: [
              _KeyValue(
                'Packets analyzed',
                '${capture['packetsAnalyzed'] ?? '—'}',
              ),
              _KeyValue(
                'Bytes analyzed',
                _formatBytes(_int(capture['bytesAnalyzed'])),
              ),
              _KeyValue(
                'Capture span',
                capture['durationSeconds'] == null
                    ? '—'
                    : _formatDuration(
                        (_num(capture['durationSeconds'])).round(),
                      ),
              ),
              _KeyValue(
                'First event',
                _formatTimestamp(_date(capture['firstEventAtUtc'])),
              ),
              _KeyValue(
                'Last event',
                _formatTimestamp(_date(capture['lastEventAtUtc'])),
              ),
            ],
          ),
        ],
        const SizedBox(height: 16),
        _ResultSection(
          title: 'Security findings',
          empty: findings.isEmpty
              ? 'No Suricata alerts were recorded in this capture.'
              : null,
          children: [
            for (final finding in findings)
              _FindingTile(
                signature: finding['signature'] as String? ?? 'Suricata alert',
                severity: _int(finding['severity']),
                protocol: finding['protocol'] as String? ?? '—',
                sourceIp: finding['sourceIp'] as String? ?? '—',
                sourcePort: _int(finding['sourcePort']),
                destinationIp: finding['destinationIp'] as String? ?? '—',
                destinationPort: _int(finding['destinationPort']),
                timestamp: _date(finding['timestamp']),
                category: finding['category'] as String?,
              ),
          ],
        ),
        if (talkers.isNotEmpty) ...[
          const SizedBox(height: 16),
          _ResultSection(
            title: 'Top talkers',
            children: [
              for (final talker in talkers)
                _KeyValue(
                  '${talker['ip'] ?? '—'} · ${talker['direction'] ?? 'observed'}',
                  '${_formatBytes(_int(talker['bytes']))} / ${talker['packets'] ?? 0} pkts',
                ),
            ],
          ),
        ],
        if (dns.isNotEmpty) ...[
          const SizedBox(height: 16),
          _ResultSection(
            title: 'DNS queries',
            children: [
              for (final query in dns)
                _KeyValue(
                  query['name'] as String? ?? '—',
                  '${query['count'] ?? 1}',
                ),
            ],
          ),
        ],
        if (http.isNotEmpty) ...[
          const SizedBox(height: 16),
          _ResultSection(
            title: 'HTTP hosts',
            children: [
              for (final host in http)
                _KeyValue(
                  host['name'] as String? ?? '—',
                  '${host['count'] ?? 1}',
                ),
            ],
          ),
        ],
        if (tls.isNotEmpty) ...[
          const SizedBox(height: 16),
          _ResultSection(
            title: 'TLS server names',
            children: [
              for (final host in tls)
                _KeyValue(
                  host['name'] as String? ?? '—',
                  '${host['count'] ?? 1}',
                ),
            ],
          ),
        ],
        if (notes.isNotEmpty) ...[
          const SizedBox(height: 16),
          _ResultSection(
            title: 'Analysis notes',
            children: [
              for (final note in notes)
                Padding(
                  padding: const EdgeInsets.only(bottom: 6),
                  child: Text(
                    note,
                    style: TextStyle(
                      color: AppTheme.muted,
                      fontSize: 11,
                      height: 1.45,
                    ),
                  ),
                ),
            ],
          ),
        ],
        const SizedBox(height: 16),
        const _InlineNote(
          icon: Icons.shield_outlined,
          message: 'These are offline findings from a stored capture. They are not live IDS alerts and do not alter the topology, firewall, or blocking state.',
        ),
      ],
    );
  }
}

class _ArtifactAttemptsSheet extends StatefulWidget {
  const _ArtifactAttemptsSheet({
    required this.service,
    required this.artifact,
    required this.canManage,
    this.onChanged,
  });

  final AnalyzeApiService service;
  final CaptureArtifact artifact;
  final bool canManage;
  final ValueChanged<AnalysisJob>? onChanged;

  @override
  State<_ArtifactAttemptsSheet> createState() => _ArtifactAttemptsSheetState();
}

class _ArtifactAttemptsSheetState extends State<_ArtifactAttemptsSheet> {
  static const int _pageSize = 20;

  List<AnalysisJob> _jobs = const [];
  int _page = 1;
  bool _hasMore = false;
  bool _loading = true;
  bool _loadingMore = false;
  String? _error;

  @override
  void initState() {
    super.initState();
    unawaited(_load());
  }

  Future<void> _load({bool more = false}) async {
    if (more && (_loadingMore || !_hasMore)) return;
    if (more) {
      setState(() => _loadingMore = true);
    } else {
      setState(() {
        _loading = true;
        _error = null;
      });
    }
    try {
      final page = await widget.service.getAnalysisJobsPaged(
        page: more ? _page + 1 : 1,
        pageSize: _pageSize,
        artifactId: widget.artifact.id,
      );
      if (!mounted) return;
      setState(() {
        final byId = <String, AnalysisJob>{
          for (final job in page.items) job.id: job,
        };
        if (!more) {
          _jobs = page.items;
        } else {
          for (final job in _jobs) {
            byId.putIfAbsent(job.id, () => job);
          }
          _jobs = byId.values.toList(growable: false);
        }
        _page = page.page;
        _hasMore = page.hasNextPage;
        _loading = false;
        _loadingMore = false;
        _error = null;
      });
    } on Object catch (error) {
      if (!mounted) return;
      setState(() {
        _loading = false;
        _loadingMore = false;
        _error = _describeError(error);
      });
    }
  }

  Future<void> _open(AnalysisJob job) async {
    await showModalBottomSheet<void>(
      context: context,
      isScrollControlled: true,
      useSafeArea: true,
      backgroundColor: Colors.transparent,
      builder: (_) => _AnalysisResultSheet(
        service: widget.service,
        jobId: job.id,
        artifact: widget.artifact,
        canManage: widget.canManage,
        onChanged: widget.onChanged,
      ),
    );
    if (mounted) unawaited(_load());
  }

  @override
  Widget build(BuildContext context) {
    return DraggableScrollableSheet(
      initialChildSize: 0.75,
      minChildSize: 0.4,
      maxChildSize: 0.95,
      expand: false,
      builder: (context, scrollController) => Container(
        decoration: BoxDecoration(
          color: AppTheme.isDark
              ? const Color(0xFF0A1321)
              : const Color(0xFFF8FAFC),
          borderRadius: const BorderRadius.vertical(top: Radius.circular(22)),
          border: Border.all(color: AppTheme.border),
        ),
        child: Column(
          children: [
            Container(
              width: 38,
              height: 4,
              margin: const EdgeInsets.only(top: 9),
              decoration: BoxDecoration(
                color: AppTheme.borderStrong,
                borderRadius: BorderRadius.circular(4),
              ),
            ),
            Padding(
              padding: const EdgeInsets.fromLTRB(18, 8, 8, 4),
              child: Row(
                children: [
                  Icon(Icons.history, color: AppTheme.primary),
                  const SizedBox(width: 9),
                  Expanded(
                    child: Text(
                      'Attempts · ${widget.artifact.fileName}',
                      maxLines: 1,
                      overflow: TextOverflow.ellipsis,
                      style: const TextStyle(
                        fontWeight: FontWeight.w800,
                        fontSize: 15,
                      ),
                    ),
                  ),
                  IconButton(
                    tooltip: 'Refresh attempts',
                    visualDensity: VisualDensity.compact,
                    onPressed: () => unawaited(_load()),
                    icon: const Icon(Icons.refresh, size: 19),
                  ),
                  IconButton(
                    tooltip: 'Close',
                    visualDensity: VisualDensity.compact,
                    onPressed: () => Navigator.of(context).maybePop(),
                    icon: const Icon(Icons.close, size: 19),
                  ),
                ],
              ),
            ),
            if (_error != null)
              Padding(
                padding: const EdgeInsets.fromLTRB(14, 0, 14, 4),
                child: _Banner(
                  color: AppTheme.warning,
                  icon: Icons.sync_problem,
                  message: _error!,
                  action: TextButton(
                    onPressed: () => unawaited(_load()),
                    child: const Text('Retry'),
                  ),
                ),
              ),
            Expanded(
              child: Material(
                color: Colors.transparent,
                child: _loading
                    ? const Center(child: CircularProgressIndicator())
                    : _jobs.isEmpty
                    ? const _SheetMessage(
                        icon: Icons.history,
                        title: 'No analysis attempts',
                        message: 'This stored capture has no offline analysis attempts yet.',
                      )
                    : ListView.separated(
                        controller: scrollController,
                        padding: const EdgeInsets.fromLTRB(18, 8, 18, 30),
                        itemCount: _jobs.length + (_hasMore ? 1 : 0),
                        separatorBuilder: (_, _) => const Divider(height: 1),
                        itemBuilder: (context, index) {
                          if (index >= _jobs.length) {
                            return Padding(
                              padding: const EdgeInsets.symmetric(vertical: 10),
                              child: Center(
                                child: OutlinedButton.icon(
                                  onPressed: _loadingMore
                                      ? null
                                      : () => unawaited(_load(more: true)),
                                  icon: _loadingMore
                                      ? const SizedBox.square(
                                          dimension: 15,
                                          child: CircularProgressIndicator(
                                            strokeWidth: 2,
                                          ),
                                        )
                                      : const Icon(Icons.expand_more, size: 18),
                                  label: Text(
                                    _loadingMore
                                        ? 'Loading attempts...'
                                        : 'Load more attempts',
                                  ),
                                ),
                              ),
                            );
                          }
                          final job = _jobs[index];
                          return ListTile(
                            contentPadding: const EdgeInsets.symmetric(
                              horizontal: 2,
                            ),
                            leading: Icon(
                              Icons.fact_check_outlined,
                              color: _statusColor(job.status),
                            ),
                            title: Text(
                              [
                                job.statusLabel,
                                if (job.createdAt != null)
                                  _formatTimestamp(job.createdAt),
                              ].join(' · '),
                              style: const TextStyle(
                                fontWeight: FontWeight.w600,
                                fontSize: 12,
                              ),
                            ),
                            subtitle: Text(
                              [
                                if (job.engine != null)
                                  '${job.engine} ${job.engineVersion ?? ''}',
                                if (job.progressMessage?.isNotEmpty == true)
                                  job.progressMessage!,
                                if (job.error?.isNotEmpty == true) job.error!,
                              ].join(' · '),
                              maxLines: 2,
                              overflow: TextOverflow.ellipsis,
                              style: TextStyle(
                                color: AppTheme.subtle,
                                fontSize: 10.5,
                              ),
                            ),
                            trailing: const Text('Open'),
                            onTap: () => unawaited(_open(job)),
                          );
                        },
                      ),
              ),
            ),
          ],
        ),
      ),
    );
  }
}

class _FindingTile extends StatelessWidget {
  const _FindingTile({
    required this.signature,
    required this.severity,
    required this.protocol,
    required this.sourceIp,
    required this.sourcePort,
    required this.destinationIp,
    required this.destinationPort,
    required this.timestamp,
    this.category,
  });

  final String signature;
  final int? severity;
  final String protocol;
  final String sourceIp;
  final int? sourcePort;
  final String destinationIp;
  final int? destinationPort;
  final DateTime? timestamp;
  final String? category;

  @override
  Widget build(BuildContext context) {
    final color = severity == 1
        ? AppTheme.danger
        : severity == 2
        ? AppTheme.warning
        : AppTheme.accent;
    final endpoint =
        '$sourceIp${sourcePort == null ? '' : ':$sourcePort'} → '
        '$destinationIp${destinationPort == null ? '' : ':$destinationPort'}';
    return Container(
      margin: const EdgeInsets.only(bottom: 8),
      padding: const EdgeInsets.all(10),
      decoration: BoxDecoration(
        color: AppTheme.backgroundRaised.withValues(alpha: 0.42),
        borderRadius: BorderRadius.circular(10),
        border: Border.all(color: AppTheme.border),
      ),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Row(
            children: [
              Expanded(
                child: Text(
                  signature,
                  style: const TextStyle(
                    fontWeight: FontWeight.w600,
                    fontSize: 11.5,
                  ),
                ),
              ),
              _StatusPill(
                label: severity == null ? 'alert' : 'severity $severity',
                color: color,
              ),
            ],
          ),
          const SizedBox(height: 5),
          Text(
            '$protocol · $endpoint',
            style: TextStyle(color: AppTheme.muted, fontSize: 10),
          ),
          if (category?.isNotEmpty == true || timestamp != null)
            Padding(
              padding: const EdgeInsets.only(top: 2),
              child: Text(
                [
                  if (category?.isNotEmpty == true) category!,
                  if (timestamp != null) _formatTimestamp(timestamp),
                ].join(' · '),
                style: TextStyle(color: AppTheme.subtle, fontSize: 9.5),
              ),
            ),
        ],
      ),
    );
  }
}

class _ResultSection extends StatelessWidget {
  const _ResultSection({
    required this.title,
    required this.children,
    this.empty,
  });

  final String title;
  final List<Widget> children;
  final String? empty;

  @override
  Widget build(BuildContext context) {
    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        Text(
          title,
          style: const TextStyle(fontWeight: FontWeight.w700, fontSize: 12.5),
        ),
        const SizedBox(height: 8),
        if (empty != null)
          Text(empty!, style: TextStyle(color: AppTheme.muted, fontSize: 11))
        else
          ...children,
      ],
    );
  }
}

class _KeyValue extends StatelessWidget {
  const _KeyValue(this.label, this.value);

  final String label;
  final String value;

  @override
  Widget build(BuildContext context) {
    return Padding(
      padding: const EdgeInsets.only(bottom: 5),
      child: Row(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Expanded(
            flex: 3,
            child: Text(
              label,
              style: TextStyle(color: AppTheme.muted, fontSize: 10.5),
            ),
          ),
          Expanded(
            flex: 2,
            child: Text(
              value,
              textAlign: TextAlign.right,
              style: const TextStyle(fontSize: 10.5),
            ),
          ),
        ],
      ),
    );
  }
}

class _Stat extends StatelessWidget {
  const _Stat({required this.label, required this.value, required this.color});

  final String label;
  final String value;
  final Color color;

  @override
  Widget build(BuildContext context) {
    return Container(
      width: 76,
      padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 9),
      decoration: BoxDecoration(
        color: color.withValues(alpha: 0.09),
        borderRadius: BorderRadius.circular(10),
        border: Border.all(color: color.withValues(alpha: 0.28)),
      ),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Text(
            value,
            maxLines: 1,
            overflow: TextOverflow.ellipsis,
            style: TextStyle(
              color: color,
              fontWeight: FontWeight.w800,
              fontSize: 15,
            ),
          ),
          Text(label, style: TextStyle(color: AppTheme.muted, fontSize: 9)),
        ],
      ),
    );
  }
}

String _describeError(Object error) {
  if (error is AnalyzeApiException) return error.message;
  return 'The backend request failed.';
}

Map<String, dynamic> _map(Object? value) =>
    value is Map<String, dynamic> ? value : const <String, dynamic>{};

List<Map<String, dynamic>> _maps(Object? value) => value is List
    ? value.whereType<Map<String, dynamic>>().toList(growable: false)
    : const [];

int? _int(Object? value) => value is num ? value.toInt() : null;

num _num(Object? value) => value is num ? value : 0;

DateTime? _date(Object? value) =>
    value is String ? DateTime.tryParse(value)?.toLocal() : null;
