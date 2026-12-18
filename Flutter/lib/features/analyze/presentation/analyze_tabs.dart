part of 'analyze_page.dart';

extension _AnalyzeTabBuilders on _AnalyzePageState {
  Widget _buildCaptureTab() {
    final availability = _effectiveAvailability;
    final eligible = _eligibleInterfaces;
    final active = _activeCapture;

    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        if (_catalogError != null)
          _Banner(
            color: AppTheme.warning,
            icon: Icons.lan_outlined,
            message: 'Adapter list could not be refreshed: $_catalogError',
            action: TextButton(
              onPressed: () => unawaited(_load(silent: true)),
              child: const Text('Retry'),
            ),
            onClose: () => _update(() => _catalogError = null),
          ),
        if (_captureActionError != null)
          _Banner(
            color: AppTheme.danger,
            icon: Icons.error_outline,
            message: _captureActionError!,
            onClose: () => _update(() => _captureActionError = null),
          ),
        _Panel(
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              const _SectionTitle(
                icon: Icons.tune,
                title: 'Live capture settings',
              ),
              const SizedBox(height: 6),
              Text(
                'This starts a bounded live packet capture on the Windows Agent. Offline PCAP analysis is on the Upload tab.',
                style: TextStyle(
                  color: AppTheme.muted,
                  fontSize: 11.5,
                  height: 1.45,
                ),
              ),
              const SizedBox(height: 14),
              DropdownButtonFormField<String>(
                key: ValueKey(
                  'adapter-${_interfaceId ?? 'none'}-${eligible.length}',
                ),
                initialValue: _interfaceId,
                isExpanded: true,
                hint: const Text('Select an eligible adapter'),
                decoration: const InputDecoration(
                  labelText: 'Capture adapter',
                  prefixIcon: Icon(Icons.lan_outlined),
                ),
                items: [
                  for (final item in eligible)
                    DropdownMenuItem(
                      value: item.id,
                      child: Text(
                        item.displayName,
                        maxLines: 1,
                        overflow: TextOverflow.ellipsis,
                      ),
                    ),
                ],
                onChanged: _captureReady && eligible.isNotEmpty
                    ? (value) => _update(() => _interfaceId = value)
                    : null,
              ),
              if (!_captureReady)
                Padding(
                  padding: const EdgeInsets.only(top: 8),
                  child: _InlineNote(
                    icon: Icons.info_outline,
                    message: availability?.agentAvailable == true
                        ? 'The Agent is online but its heartbeat is not current (${availability?.agentLabel ?? 'Recovering'}). Live capture resumes after the next current heartbeat.'
                        : 'Adapter selection appears when a Windows Agent heartbeat is current. Upload and History remain available without an Agent.',
                  ),
                )
              else if (eligible.isEmpty)
                Padding(
                  padding: const EdgeInsets.only(top: 8),
                  child: Text(
                    'The Agent is online but reported no adapter that is both up and capture-capable. Npcap may be missing, or adapters are down.',
                    style: TextStyle(color: AppTheme.warning, fontSize: 11),
                  ),
                )
              else
                Padding(
                  padding: const EdgeInsets.only(top: 8),
                  child: Text(
                    'Only adapters reported as administratively up and capture-capable are listed (${eligible.length}).',
                    style: TextStyle(color: AppTheme.subtle, fontSize: 10.5),
                  ),
                ),
              if (eligible.isEmpty)
                const Padding(
                  padding: EdgeInsets.only(top: 8),
                  child: _InlineNote(
                    icon: Icons.refresh,
                    message: 'Use Refresh to ask the backend for a new Agent-reported adapter catalog.',
                  ),
                ),
              const SizedBox(height: 14),
              Row(
                children: [
                  Expanded(
                    child: DropdownButtonFormField<int>(
                      initialValue: _durationSeconds,
                      isExpanded: true,
                      decoration: const InputDecoration(labelText: 'Duration'),
                      items: _durationOptions
                          .map(
                            (seconds) => DropdownMenuItem(
                              value: seconds,
                              child: Text(_formatDuration(seconds)),
                            ),
                          )
                          .toList(growable: false),
                      onChanged: _captureReady
                          ? (value) {
                              if (value != null) {
                                _update(() => _durationSeconds = value);
                              }
                            }
                          : null,
                    ),
                  ),
                  const SizedBox(width: 10),
                  Expanded(
                    child: DropdownButtonFormField<int>(
                      initialValue: _maxCaptureMb,
                      isExpanded: true,
                      decoration: const InputDecoration(labelText: 'Size cap'),
                      items: _sizeOptions
                          .map(
                            (mb) => DropdownMenuItem(
                              value: mb,
                              child: Text('$mb MB'),
                            ),
                          )
                          .toList(growable: false),
                      onChanged: _captureReady
                          ? (value) {
                              if (value != null) {
                                _update(() => _maxCaptureMb = value);
                              }
                            }
                          : null,
                    ),
                  ),
                ],
              ),
              const SizedBox(height: 12),
              TextField(
                controller: _filterController,
                enabled: _captureReady,
                textInputAction: TextInputAction.done,
                decoration: const InputDecoration(
                  labelText: 'BPF filter (optional)',
                  hintText: 'udp port 53',
                  prefixIcon: Icon(Icons.filter_alt_outlined),
                ),
              ),
              const SizedBox(height: 14),
              if (!widget.canManage)
                const _InlineNote(
                  icon: Icons.lock_outline,
                  message: 'Your role can view analysis history but cannot start a capture.',
                )
              else
                FilledButton.icon(
                  onPressed:
                      _captureReady &&
                          _interfaceId != null &&
                          !_startingCapture &&
                          active == null
                      ? _startCapture
                      : null,
                  icon: _startingCapture
                      ? const SizedBox.square(
                          dimension: 17,
                          child: CircularProgressIndicator(strokeWidth: 2),
                        )
                      : const Icon(Icons.fiber_manual_record, size: 18),
                  label: Text(
                    active != null
                        ? 'Capture already running'
                        : _startingCapture
                        ? 'Requesting capture...'
                        : 'Start capture',
                  ),
                ),
              const SizedBox(height: 12),
              const _InlineNote(
                icon: Icons.visibility_outlined,
                message: 'Only traffic visible on the selected Windows adapter is captured. Npcap and capture rights are required on the Agent host; the app cannot control services or capture packets itself.',
              ),
            ],
          ),
        ),
        const SizedBox(height: 16),
        const _SectionTitle(
          icon: Icons.radio_button_checked,
          title: 'Capture activity',
        ),
        const SizedBox(height: 8),
        if (_capturesError != null)
          _Banner(
            color: AppTheme.warning,
            icon: Icons.sync_problem,
            message: 'Capture activity could not be refreshed: $_capturesError',
            action: TextButton(
              onPressed: () => unawaited(_load(silent: true)),
              child: const Text('Retry'),
            ),
            onClose: () => _update(() => _capturesError = null),
          ),
        if (active == null)
          const _MutedLine('No capture is running.')
        else
          _ActiveCaptureCard(
            job: active,
            stopping: _stoppingCaptureId == active.id,
            canManage: widget.canManage,
            onStop: () => _stopCapture(active),
          ),
        ..._recentCaptureFailures(),
      ],
    );
  }

  List<Widget> _recentCaptureFailures() {
    final terminal = _captures
        .where((job) => job.isTerminal && job.status != 'Completed')
        .take(3)
        .toList(growable: false);
    if (terminal.isEmpty) return const [];
    return [
      const SizedBox(height: 12),
      for (final job in terminal)
        Padding(
          padding: const EdgeInsets.only(bottom: 8),
          child: _Panel(
            padding: const EdgeInsets.all(12),
            child: Row(
              children: [
                Icon(Icons.error_outline, size: 18, color: AppTheme.warning),
                const SizedBox(width: 10),
                Expanded(
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      Text(
                        job.error?.isNotEmpty == true
                            ? job.error!
                            : 'Capture ${job.status.toLowerCase()}.',
                        style: const TextStyle(fontSize: 11.5),
                      ),
                      const SizedBox(height: 2),
                      Text(
                        '${job.interfaceName} · requested ${_formatTimestamp(job.createdAt)}',
                        style: TextStyle(color: AppTheme.subtle, fontSize: 10),
                      ),
                    ],
                  ),
                ),
              ],
            ),
          ),
        ),
    ];
  }

  Widget _buildUploadTab() {
    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        if (_capabilitiesError != null)
          _Banner(
            color: AppTheme.warning,
            icon: Icons.tune,
            message:
                'Server limits could not be refreshed. Defaults are shown: $_capabilitiesError',
            action: TextButton(
              onPressed: () => unawaited(_load(silent: true)),
              child: const Text('Retry'),
            ),
            onClose: () => _update(() => _capabilitiesError = null),
          ),
        if (_uploadError != null)
          _Banner(
            color: AppTheme.danger,
            icon: Icons.cloud_off_outlined,
            message: _uploadError!,
            onClose: () => _update(() => _uploadError = null),
          ),
        _Panel(
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              const _SectionTitle(
                icon: Icons.upload_file_outlined,
                title: 'Upload a capture',
              ),
              const SizedBox(height: 6),
              Text(
                'Analyze an existing packet capture offline with Suricata on the Windows Agent. Supported: ${_capabilities.supportedFormats.map((item) => '.$item').join(', ')}.',
                style: TextStyle(
                  color: AppTheme.muted,
                  fontSize: 11.5,
                  height: 1.45,
                ),
              ),
              const SizedBox(height: 14),
              _FileDropArea(
                fileName: _selectedFile?.uri.pathSegments.isNotEmpty == true
                    ? _selectedFile!.uri.pathSegments.last
                    : null,
                sizeBytes: _selectedFileBytes,
                onPick: _uploading ? null : _pickFile,
              ),
              if (_uploading) ...[
                const SizedBox(height: 10),
                Row(
                  children: [
                    Expanded(
                      child: LinearProgressIndicator(
                        value: _uploadProgress == 0 ? null : _uploadProgress,
                        minHeight: 6,
                        borderRadius: BorderRadius.circular(6),
                      ),
                    ),
                    const SizedBox(width: 10),
                    Text(
                      '${(_uploadProgress * 100).clamp(0, 100).toStringAsFixed(0)}%',
                      style: TextStyle(color: AppTheme.muted, fontSize: 11),
                    ),
                  ],
                ),
              ],
              if (_fileValidationError != null) ...[
                const SizedBox(height: 10),
                Text(
                  _fileValidationError!,
                  style: TextStyle(color: AppTheme.danger, fontSize: 11),
                ),
              ],
              const SizedBox(height: 14),
              Row(
                children: [
                  Expanded(
                    child: OutlinedButton.icon(
                      onPressed: _uploading ? null : _pickFile,
                      icon: const Icon(Icons.folder_open, size: 18),
                      label: const Text('Choose file'),
                    ),
                  ),
                  const SizedBox(width: 10),
                  Expanded(
                    child: FilledButton.icon(
                      onPressed:
                          widget.canManage &&
                              _selectedFile != null &&
                              !_uploading &&
                              _fileValidationError == null
                          ? _upload
                          : null,
                      icon: _uploading
                          ? const SizedBox.square(
                              dimension: 16,
                              child: CircularProgressIndicator(strokeWidth: 2),
                            )
                          : const Icon(Icons.cloud_upload_outlined, size: 18),
                      label: Text(_uploading ? 'Uploading...' : 'Upload'),
                    ),
                  ),
                ],
              ),
              if (_uploading) ...[
                const SizedBox(height: 8),
                Align(
                  alignment: Alignment.centerRight,
                  child: TextButton.icon(
                    onPressed: _cancelUpload,
                    icon: const Icon(Icons.close, size: 17),
                    label: const Text('Cancel upload'),
                  ),
                ),
              ],
              if (!widget.canManage) ...[
                const SizedBox(height: 8),
                const _InlineNote(
                  icon: Icons.lock_outline,
                  message: 'Your role can view stored captures but cannot upload new ones.',
                ),
              ],
              const SizedBox(height: 12),
              const _InlineNote(
                icon: Icons.verified_outlined,
                message: 'The backend verifies the PCAP/PCAPNG signature and checks your storage quota. The entire file stays on your NetSentinel backend and Agent; it is never sent to an AI provider.',
              ),
            ],
          ),
        ),
        const SizedBox(height: 16),
        _LimitStrip(
          capabilities: _capabilities,
          effectiveUploadBytes: _maxUploadBytes,
        ),
        const SizedBox(height: 16),
        Row(
          children: [
            const Expanded(
              child: _SectionTitle(
                icon: Icons.science_outlined,
                title: 'Ready for analysis',
              ),
            ),
            if (_artifactTotal > 0)
              Text(
                '$_artifactTotal stored',
                style: TextStyle(color: AppTheme.subtle, fontSize: 10.5),
              ),
          ],
        ),
        const SizedBox(height: 8),
        if (_artifactsError != null)
          _Banner(
            color: AppTheme.danger,
            icon: Icons.inventory_2_outlined,
            message: _artifactsError!,
            action: TextButton(
              onPressed: () => unawaited(_reloadArtifacts()),
              child: const Text('Retry'),
            ),
            onClose: () => _update(() => _artifactsError = null),
          ),
        if (_artifacts.isEmpty)
          const _MutedLine('No capture has been uploaded or recorded yet.')
        else
          _ArtifactList(
            artifacts: _artifacts.take(4).toList(growable: false),
            analyses: _analyses,
            canManage: widget.canManage,
            analyzingArtifactId: _analyzingArtifactId,
            deletingArtifactId: _deletingArtifactId,
            onAnalyze: (artifact) => unawaited(_analyze(artifact)),
            onDelete: (artifact) => unawaited(_deleteArtifact(artifact)),
            onOpenResult: (artifact) => unawaited(_openResult(artifact)),
            onOpenAttempts: (artifact) => unawaited(_openAttempts(artifact)),
            compact: true,
          ),
      ],
    );
  }

  Widget _buildHistoryTab() {
    final active = _activeAnalyses;
    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        if (_analysisActionError != null)
          _Banner(
            color: AppTheme.danger,
            icon: Icons.error_outline,
            message: _analysisActionError!,
            onClose: () => _update(() => _analysisActionError = null),
          ),
        if (_deleteError != null)
          _Banner(
            color: AppTheme.danger,
            icon: Icons.delete_outline,
            message: _deleteError!,
            onClose: () => _update(() => _deleteError = null),
          ),
        if (active.isNotEmpty) ...[
          const _SectionTitle(
            icon: Icons.hourglass_top,
            title: 'Analysis in progress',
          ),
          const SizedBox(height: 8),
          for (final job in active)
            Padding(
              padding: const EdgeInsets.only(bottom: 8),
              child: _ActiveAnalysisCard(
                job: job,
                cancelling: _cancellingJobId == job.id,
                canManage: widget.canManage,
                onCancel: () => unawaited(_cancelAnalysis(job)),
                onOpen: () => unawaited(_openJob(job.id)),
              ),
            ),
          const SizedBox(height: 10),
        ],
        Row(
          children: [
            const Expanded(
              child: _SectionTitle(
                icon: Icons.inventory_2_outlined,
                title: 'Stored captures',
              ),
            ),
            Text(
              '$_artifactTotal stored',
              style: TextStyle(color: AppTheme.subtle, fontSize: 10.5),
            ),
          ],
        ),
        const SizedBox(height: 8),
        Wrap(
          spacing: 6,
          runSpacing: 6,
          children: [
            for (final entry in const <(String?, String)>[
              (null, 'All'),
              ('Capture', 'Live captures'),
              ('Upload', 'Uploads'),
            ])
              ChoiceChip(
                label: Text(entry.$2),
                selected: _artifactKindFilter == entry.$1,
                onSelected: (_) => unawaited(_setArtifactKind(entry.$1)),
                visualDensity: VisualDensity.compact,
              ),
          ],
        ),
        const SizedBox(height: 8),
        if (_artifactsError != null)
          _Banner(
            color: AppTheme.danger,
            icon: Icons.inventory_2_outlined,
            message: _artifactsError!,
            action: TextButton(
              onPressed: () => unawaited(_reloadArtifacts()),
              child: const Text('Retry'),
            ),
            onClose: () => _update(() => _artifactsError = null),
          ),
        if (_artifacts.isEmpty)
          _Panel(
            child: Column(
              children: [
                Icon(
                  Icons.inventory_2_outlined,
                  size: 34,
                  color: AppTheme.muted,
                ),
                const SizedBox(height: 10),
                const Text(
                  'No stored captures',
                  style: TextStyle(fontWeight: FontWeight.w600),
                ),
                const SizedBox(height: 4),
                Text(
                  'Run a live capture or upload a PCAP to build analysis history.',
                  textAlign: TextAlign.center,
                  style: TextStyle(color: AppTheme.muted, fontSize: 11.5),
                ),
              ],
            ),
          )
        else
          _ArtifactList(
            artifacts: _artifacts,
            analyses: _analyses,
            canManage: widget.canManage,
            analyzingArtifactId: _analyzingArtifactId,
            deletingArtifactId: _deletingArtifactId,
            onAnalyze: (artifact) => unawaited(_analyze(artifact)),
            onDelete: (artifact) => unawaited(_deleteArtifact(artifact)),
            onOpenResult: (artifact) => unawaited(_openResult(artifact)),
            onOpenAttempts: (artifact) => unawaited(_openAttempts(artifact)),
          ),
        if (_artifactHasMore || _artifactsLoadingMore) ...[
          const SizedBox(height: 8),
          Center(
            child: OutlinedButton.icon(
              onPressed: _artifactsLoadingMore ? null : _loadMoreArtifacts,
              icon: _artifactsLoadingMore
                  ? const SizedBox.square(
                      dimension: 15,
                      child: CircularProgressIndicator(strokeWidth: 2),
                    )
                  : const Icon(Icons.expand_more, size: 18),
              label: Text(
                _artifactsLoadingMore
                    ? 'Loading captures...'
                    : 'Load more captures',
              ),
            ),
          ),
        ],
        const SizedBox(height: 18),
        Row(
          children: [
            const Expanded(
              child: _SectionTitle(
                icon: Icons.fact_check_outlined,
                title: 'Analysis attempts',
              ),
            ),
            Text(
              '$_jobTotal attempt${_jobTotal == 1 ? '' : 's'}',
              style: TextStyle(color: AppTheme.subtle, fontSize: 10.5),
            ),
          ],
        ),
        const SizedBox(height: 8),
        Wrap(
          spacing: 6,
          runSpacing: 6,
          children: [
            for (final entry in const <(String?, String)>[
              (null, 'All'),
              ('Active', 'Active'),
              ('Completed', 'Completed'),
              ('Failed', 'Failed'),
              ('Cancelled', 'Cancelled'),
            ])
              ChoiceChip(
                label: Text(entry.$2),
                selected: _jobStatusFilter == entry.$1,
                onSelected: (_) => unawaited(_setJobStatus(entry.$1)),
                visualDensity: VisualDensity.compact,
              ),
          ],
        ),
        const SizedBox(height: 8),
        if (_jobsError != null)
          _Banner(
            color: AppTheme.danger,
            icon: Icons.fact_check_outlined,
            message: _jobsError!,
            action: TextButton(
              onPressed: () => unawaited(_reloadJobs()),
              child: const Text('Retry'),
            ),
            onClose: () => _update(() => _jobsError = null),
          ),
        _AttemptList(
          jobs: _analyses,
          onOpen: (job) => unawaited(_openJob(job.id)),
          emptyMessage: _jobStatusFilter == null
              ? 'No analysis attempt has been made yet.'
              : 'No attempt matches this status filter.',
        ),
        if (_jobHasMore || _jobsLoadingMore) ...[
          const SizedBox(height: 8),
          Center(
            child: OutlinedButton.icon(
              onPressed: _jobsLoadingMore ? null : _loadMoreJobs,
              icon: _jobsLoadingMore
                  ? const SizedBox.square(
                      dimension: 15,
                      child: CircularProgressIndicator(strokeWidth: 2),
                    )
                  : const Icon(Icons.expand_more, size: 18),
              label: Text(
                _jobsLoadingMore ? 'Loading attempts...' : 'Load more attempts',
              ),
            ),
          ),
        ],
        const SizedBox(height: 12),
        const _InlineNote(
          icon: Icons.shield_outlined,
          message: 'Offline findings are stored separately from live IDS alerts and are never inserted into the alert pipeline or live topology. Re-running analysis creates a new attempt; older attempts and results remain in history.',
        ),
      ],
    );
  }

  List<int> get _durationOptions {
    final maximum = _capabilities.maxCaptureDurationSeconds;
    final candidates = [15, 30, 60, 120, 300, 600, maximum];
    final values = <int>{
      for (final value in candidates)
        if (value >= 5 && value <= maximum) value,
    }.toList()..sort();
    return values;
  }

  List<int> get _sizeOptions {
    final maximum = _maxCaptureMbLimit;
    final candidates = [5, 10, 25, 50, 100, 250, maximum];
    final values = <int>{
      for (final value in candidates)
        if (value >= 1 && value <= maximum) value,
    }.toList()..sort();
    return values;
  }
}
