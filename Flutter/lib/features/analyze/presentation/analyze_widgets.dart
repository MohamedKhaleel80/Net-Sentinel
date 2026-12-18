part of 'analyze_page.dart';

class _Header extends StatelessWidget {
  const _Header({
    required this.activeCapture,
    required this.activeAnalyses,
    required this.refreshing,
    required this.onRefresh,
  });

  final bool activeCapture;
  final int activeAnalyses;
  final bool refreshing;
  final VoidCallback onRefresh;

  @override
  Widget build(BuildContext context) {
    return Row(
      children: [
        Text(
          'Analyze',
          style: Theme.of(context).textTheme.headlineSmall
              ?.copyWith(fontWeight: FontWeight.w700, letterSpacing: -0.3),
        ),
        if (activeCapture) ...[
          const SizedBox(width: 8),
          _StatusPill(label: 'Capturing', color: AppTheme.primary),
        ],
        if (activeAnalyses > 0) ...[
          const SizedBox(width: 8),
          _StatusPill(
            label: '$activeAnalyses analyzing',
            color: AppTheme.warning,
          ),
        ],
        const Spacer(),
        IconButton(
          tooltip: 'Refresh analysis data',
          visualDensity: VisualDensity.compact,
          onPressed: refreshing ? null : onRefresh,
          icon: refreshing
              ? const SizedBox.square(
                  dimension: 16,
                  child: CircularProgressIndicator(strokeWidth: 2),
                )
              : const Icon(Icons.refresh, size: 19),
        ),
      ],
    );
  }
}

/// Cardless status summary. Agent connectivity, heartbeat freshness, live
/// capture readiness and offline Suricata readiness are separate facts; no
/// row is inferred healthy from another.
class _SystemStatus extends StatelessWidget {
  const _SystemStatus({
    required this.backendAvailable,
    required this.backendError,
    required this.backendCheckedAt,
    required this.hubStatus,
    required this.onReconnectHub,
    required this.catalog,
    required this.availability,
    required this.captureReady,
    required this.eligibleInterfaceCount,
    required this.showDiagnostics,
  });

  final bool backendAvailable;
  final String? backendError;
  final DateTime? backendCheckedAt;
  final AlertHubConnectionStatus hubStatus;
  final VoidCallback? onReconnectHub;
  final CaptureInterfaceCatalog? catalog;
  final AnalysisAvailability? availability;
  final bool captureReady;
  final int eligibleInterfaceCount;
  final bool showDiagnostics;

  @override
  Widget build(BuildContext context) {
    final agentAvailable =
        availability?.agentAvailable ?? catalog?.agentAvailable ?? false;
    final heartbeatCurrent =
        availability?.heartbeatIsCurrent ?? catalog?.heartbeatIsCurrent;
    final heartbeatAge =
        availability?.heartbeatAgeSeconds ?? catalog?.heartbeatAgeSeconds;
    final engineState = catalog?.sensorStatus ?? catalog?.captureStatus;
    final engineFresh = agentAvailable && heartbeatCurrent == true;
    final offlineReady = availability?.engineReady ?? false;

    final hubLabel = switch (hubStatus) {
      AlertHubConnectionStatus.connected => 'Connected',
      AlertHubConnectionStatus.connecting => 'Connecting',
      AlertHubConnectionStatus.reconnecting => 'Reconnecting',
      AlertHubConnectionStatus.disconnected => 'Disconnected',
    };
    final hubColor = switch (hubStatus) {
      AlertHubConnectionStatus.connected => AppTheme.success,
      AlertHubConnectionStatus.connecting ||
      AlertHubConnectionStatus.reconnecting => AppTheme.warning,
      AlertHubConnectionStatus.disconnected => AppTheme.muted,
    };

    final heartbeatLabel = heartbeatCurrent == true
        ? 'Current'
        : heartbeatCurrent == false
        ? 'Stale'
        : 'Unknown';
    final heartbeatColor = heartbeatCurrent == true
        ? AppTheme.success
        : heartbeatCurrent == false
        ? AppTheme.warning
        : AppTheme.muted;
    final heartbeatDetail = <String>[
      if (catalog?.hostName != null) catalog!.hostName!,
      if (availability?.lastHeartbeatAt != null ||
          catalog?.lastHeartbeatAt != null)
        'last ${_formatTimestamp(availability?.lastHeartbeatAt ?? catalog!.lastHeartbeatAt)}',
      if (heartbeatAge != null) _formatAge(heartbeatAge),
    ];

    final captureColor = !agentAvailable
        ? AppTheme.muted
        : !captureReady
        ? AppTheme.warning
        : eligibleInterfaceCount > 0
        ? AppTheme.success
        : AppTheme.warning;
    final captureValue = !agentAvailable
        ? 'Waiting for Agent'
        : !captureReady
        ? 'Recovering'
        : eligibleInterfaceCount == 0
        ? 'No adapter'
        : '$eligibleInterfaceCount adapter${eligibleInterfaceCount == 1 ? '' : 's'}';

    final engineLabel = engineFresh && engineState != null
        ? engineState
        : engineState == null
        ? 'Unknown'
        : 'Last: $engineState';
    final engineColor = !engineFresh
        ? AppTheme.muted
        : switch (engineState) {
            'Running' => AppTheme.success,
            'Degraded' => AppTheme.warning,
            'Stopped' || 'Error' => AppTheme.danger,
            _ => AppTheme.muted,
          };
    final engineDetail = <String>[
      if (catalog?.engine != null) catalog!.engine!,
      if (catalog?.engineVersion != null) catalog!.engineVersion!,
      if (catalog?.captureStatus != null) 'capture ${catalog!.captureStatus}',
    ].join(' · ');

    final offlineColor = offlineReady
        ? AppTheme.success
        : availability == null
        ? AppTheme.muted
        : AppTheme.warning;
    final offlineValue = offlineReady
        ? 'Ready'
        : availability == null
        ? 'Unknown'
        : 'Not ready';
    final offlineDetail = availability?.engineMessage?.trim().isNotEmpty == true
        ? availability!.engineMessage!
        : availability?.engineVersion?.trim().isNotEmpty == true
        ? '${availability!.engine ?? 'Suricata'} ${availability!.engineVersion}'
        : 'The backend has not reported offline-analysis readiness yet.';

    final queueValue = availability == null
        ? 'Unknown'
        : availability!.activeJobCount == 0
        ? 'Idle'
        : '${availability!.activeJobCount} active';
    final queueDetail = availability == null
        ? 'Queue counts are unavailable.'
        : '${availability!.queuedJobCount} queued · '
              '${availability!.pendingJobCount} pending · '
              '${availability!.processingJobCount} processing (your jobs)';

    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        const _SectionTitle(
          icon: Icons.monitor_heart_outlined,
          title: 'System status',
        ),
        const SizedBox(height: 4),
        _SystemStatusRow(
          icon: Icons.dns_outlined,
          label: 'Backend API',
          value: backendAvailable ? 'Reachable' : 'Unavailable',
          color: backendAvailable ? AppTheme.success : AppTheme.danger,
          detail: backendAvailable
              ? 'REST and multipart endpoints responded'
                    '${backendCheckedAt == null ? '' : ' · ${_formatTimestamp(backendCheckedAt)}'}.'
              : backendError ?? 'No Analyze endpoint responded.',
        ),
        const Divider(height: 1),
        _SystemStatusRow(
          icon: Icons.wifi_tethering,
          label: 'Live alerts (SignalR)',
          value: hubLabel,
          color: hubColor,
          detail: hubStatus == AlertHubConnectionStatus.connected
              ? 'Authenticated stream on /hubs/alerts.'
              : 'The alert list still refreshes over REST.',
          action:
              hubStatus == AlertHubConnectionStatus.disconnected &&
                  onReconnectHub != null
              ? TextButton(
                  onPressed: onReconnectHub,
                  style: TextButton.styleFrom(
                    visualDensity: VisualDensity.compact,
                    minimumSize: Size.zero,
                    padding: const EdgeInsets.symmetric(horizontal: 6),
                    tapTargetSize: MaterialTapTargetSize.shrinkWrap,
                  ),
                  child: const Text('Reconnect'),
                )
              : null,
        ),
        const Divider(height: 1),
        _SystemStatusRow(
          icon: Icons.sensors,
          label: 'Windows Agent',
          value:
              availability?.agentLabel ??
              (agentAvailable ? 'Online' : 'Offline'),
          color: !agentAvailable
              ? AppTheme.warning
              : heartbeatCurrent == false
              ? AppTheme.warning
              : AppTheme.success,
          detail: catalog == null
              ? 'No Agent catalog response has been received.'
              : catalog!.message.isNotEmpty
              ? catalog!.message
              : 'The Agent has not reported recently.',
        ),
        const Divider(height: 1),
        _SystemStatusRow(
          icon: Icons.favorite_border,
          label: 'Host heartbeat',
          value: heartbeatLabel,
          color: heartbeatColor,
          detail: heartbeatDetail.isEmpty
              ? 'No Agent heartbeat has been recorded.'
              : heartbeatDetail.join(' · '),
        ),
        const Divider(height: 1),
        _SystemStatusRow(
          icon: Icons.lan_outlined,
          label: 'Capture support (Npcap)',
          value: captureValue,
          color: captureColor,
          detail: 'Npcap is required on the Agent host. Only adapters reported as up and capture-capable are selectable; the backend records Agent-reported capability, not the local Npcap service state.',
        ),
        const Divider(height: 1),
        _SystemStatusRow(
          icon: Icons.security_outlined,
          label: 'Suricata',
          value: engineLabel,
          color: engineColor,
          detail: engineDetail.isEmpty
              ? 'No engine state has been reported by an Agent.'
              : engineDetail,
        ),
        const Divider(height: 1),
        _SystemStatusRow(
          icon: Icons.play_circle_outline,
          label: 'Offline analysis',
          value: offlineValue,
          color: offlineColor,
          detail: offlineDetail,
        ),
        const Divider(height: 1),
        _SystemStatusRow(
          icon: Icons.queue_outlined,
          label: 'Analysis queue',
          value: queueValue,
          color: availability == null
              ? AppTheme.muted
              : availability!.activeJobCount == 0
              ? AppTheme.success
              : AppTheme.primary,
          detail: queueDetail,
        ),
        if (!agentAvailable) ...[
          const SizedBox(height: 8),
          const _InlineNote(
            icon: Icons.info_outline,
            message: 'Live capture needs a current Agent heartbeat. Upload, History, and stored analysis results remain available without one.',
          ),
        ],
        const SizedBox(height: 8),
        const _InlineNote(
          icon: Icons.alt_route,
          message: 'Live monitoring watches traffic continuously, live packet capture records a bounded PCAP on request, and offline PCAP analysis runs Suricata over a stored file. They are separate workflows; this screen starts only live capture and offline analysis.',
        ),
        if (showDiagnostics && catalog != null) ...[
          const SizedBox(height: 8),
          Text(
            [
              if (catalog!.sensorId != null) 'sensor ${catalog!.sensorId}',
              if (catalog!.hostName != null) 'host ${catalog!.hostName}',
              if (catalog!.agentVersion != null)
                'agent ${catalog!.agentVersion}',
              if (catalog!.monitoringMode != null)
                'mode ${catalog!.monitoringMode}',
              if (catalog!.lastError != null)
                'last error ${catalog!.lastError}',
              if (catalog!.lastErrorAt != null)
                'at ${_formatTimestamp(catalog!.lastErrorAt)}',
              if (catalog!.checkedAt != null)
                'checked ${_formatTimestamp(catalog!.checkedAt)}',
            ].join(' · '),
            style: TextStyle(
              color: AppTheme.subtle,
              fontSize: 9.5,
              height: 1.45,
            ),
          ),
        ],
      ],
    );
  }
}

class _SystemStatusRow extends StatelessWidget {
  const _SystemStatusRow({
    required this.icon,
    required this.label,
    required this.value,
    required this.color,
    this.detail,
    this.action,
  });

  final IconData icon;
  final String label;
  final String value;
  final Color color;
  final String? detail;
  final Widget? action;

  @override
  Widget build(BuildContext context) => Padding(
    padding: const EdgeInsets.symmetric(vertical: 9),
    child: Row(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        Padding(
          padding: const EdgeInsets.only(top: 1),
          child: Icon(icon, size: 17, color: AppTheme.muted),
        ),
        const SizedBox(width: 10),
        Expanded(
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              Row(
                children: [
                  Expanded(
                    child: Text(
                      label,
                      style: const TextStyle(
                        fontSize: 12,
                        fontWeight: FontWeight.w600,
                      ),
                    ),
                  ),
                  const SizedBox(width: 8),
                  _StatusPill(label: value, color: color),
                  ?action,
                ],
              ),
              if (detail != null) ...[
                const SizedBox(height: 3),
                Text(
                  detail!,
                  maxLines: 2,
                  overflow: TextOverflow.ellipsis,
                  style: TextStyle(
                    color: AppTheme.muted,
                    fontSize: 10.5,
                    height: 1.35,
                  ),
                ),
              ],
            ],
          ),
        ),
      ],
    ),
  );
}

class _Panel extends StatelessWidget {
  const _Panel({
    required this.child,
    this.padding = const EdgeInsets.symmetric(vertical: 2),
  });

  final Widget child;
  final EdgeInsets padding;

  @override
  Widget build(BuildContext context) {
    // Cardless by design: sections are separated by headings and hairlines.
    return Padding(padding: padding, child: child);
  }
}

class _PanelIcon extends StatelessWidget {
  const _PanelIcon({required this.icon, required this.color});

  final IconData icon;
  final Color color;

  @override
  Widget build(BuildContext context) {
    return Container(
      width: 38,
      height: 38,
      decoration: BoxDecoration(
        color: color.withValues(alpha: 0.12),
        borderRadius: BorderRadius.circular(11),
      ),
      child: Icon(icon, color: color, size: 21),
    );
  }
}

class _SectionTitle extends StatelessWidget {
  const _SectionTitle({required this.icon, required this.title});

  final IconData icon;
  final String title;

  @override
  Widget build(BuildContext context) {
    return Row(
      children: [
        Icon(icon, size: 17, color: AppTheme.primary),
        const SizedBox(width: 7),
        Expanded(
          child: Text(
            title,
            style: const TextStyle(fontWeight: FontWeight.w700, fontSize: 13.5),
          ),
        ),
      ],
    );
  }
}

class _StatusPill extends StatelessWidget {
  const _StatusPill({required this.label, required this.color});

  final String label;
  final Color color;

  @override
  Widget build(BuildContext context) {
    return Container(
      padding: const EdgeInsets.symmetric(horizontal: 9, vertical: 4),
      decoration: BoxDecoration(
        color: color.withValues(alpha: 0.12),
        borderRadius: BorderRadius.circular(20),
        border: Border.all(color: color.withValues(alpha: 0.38)),
      ),
      child: Text(
        label,
        style: TextStyle(
          color: color,
          fontSize: 9.5,
          fontWeight: FontWeight.w700,
        ),
      ),
    );
  }
}

class _Banner extends StatelessWidget {
  const _Banner({
    required this.color,
    required this.icon,
    required this.message,
    this.action,
    this.onClose,
  });

  final Color color;
  final IconData icon;
  final String message;
  final Widget? action;
  final VoidCallback? onClose;

  @override
  Widget build(BuildContext context) {
    return Container(
      margin: const EdgeInsets.only(bottom: 10),
      padding: const EdgeInsets.fromLTRB(12, 9, 6, 9),
      decoration: BoxDecoration(
        color: color.withValues(alpha: 0.09),
        borderRadius: BorderRadius.circular(12),
        border: Border.all(color: color.withValues(alpha: 0.32)),
      ),
      child: Row(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Icon(icon, size: 18, color: color),
          const SizedBox(width: 9),
          Expanded(
            child: Text(
              message,
              style: const TextStyle(fontSize: 11, height: 1.4),
            ),
          ),
          ?action,
          if (onClose != null)
            IconButton(
              visualDensity: VisualDensity.compact,
              onPressed: onClose,
              icon: const Icon(Icons.close, size: 16),
            ),
        ],
      ),
    );
  }
}

class _InlineNote extends StatelessWidget {
  const _InlineNote({required this.icon, required this.message});

  final IconData icon;
  final String message;

  @override
  Widget build(BuildContext context) {
    return Row(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        Icon(icon, size: 15, color: AppTheme.subtle),
        const SizedBox(width: 7),
        Expanded(
          child: Text(
            message,
            style: TextStyle(
              color: AppTheme.muted,
              fontSize: 10.5,
              height: 1.45,
            ),
          ),
        ),
      ],
    );
  }
}

class _MutedLine extends StatelessWidget {
  const _MutedLine(this.message);

  final String message;

  @override
  Widget build(BuildContext context) => Padding(
    padding: const EdgeInsets.symmetric(vertical: 6),
    child: Text(
      message,
      style: TextStyle(color: AppTheme.muted, fontSize: 11.5),
    ),
  );
}

class _ActiveCaptureCard extends StatelessWidget {
  const _ActiveCaptureCard({
    required this.job,
    required this.stopping,
    required this.canManage,
    required this.onStop,
  });

  final CaptureJob job;
  final bool stopping;
  final bool canManage;
  final VoidCallback onStop;

  @override
  Widget build(BuildContext context) {
    final fraction = job.maxBytes <= 0
        ? 0.0
        : (job.bytesWritten / job.maxBytes).clamp(0.0, 1.0);
    return _Panel(
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Row(
            children: [
              _PanelIcon(
                icon: Icons.fiber_manual_record,
                color: job.status == 'Running'
                    ? AppTheme.danger
                    : AppTheme.warning,
              ),
              const SizedBox(width: 12),
              Expanded(
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    Text(
                      job.interfaceName,
                      style: const TextStyle(
                        fontWeight: FontWeight.w700,
                        fontSize: 13,
                      ),
                    ),
                    const SizedBox(height: 2),
                    Text(
                      [
                        job.status,
                        if (job.filter?.isNotEmpty == true)
                          'filter ${job.filter}',
                        if (job.startedAt != null)
                          'started ${_formatTimestamp(job.startedAt)}',
                      ].join(' · '),
                      style: TextStyle(color: AppTheme.muted, fontSize: 10.5),
                    ),
                  ],
                ),
              ),
              _StatusPill(
                label: job.stopRequested ? 'Stopping' : job.status,
                color: job.stopRequested ? AppTheme.warning : AppTheme.primary,
              ),
            ],
          ),
          const SizedBox(height: 12),
          LinearProgressIndicator(
            value: fraction == 0 ? null : fraction,
            minHeight: 6,
            borderRadius: BorderRadius.circular(6),
          ),
          const SizedBox(height: 6),
          Row(
            children: [
              Expanded(
                child: Text(
                  '${_formatBytes(job.bytesWritten)} captured of ${_formatBytes(job.maxBytes)} cap',
                  style: TextStyle(color: AppTheme.subtle, fontSize: 10),
                ),
              ),
              if (canManage)
                TextButton(
                  onPressed: stopping || job.stopRequested ? null : onStop,
                  child: Text(stopping ? 'Stopping...' : 'Stop capture'),
                ),
            ],
          ),
        ],
      ),
    );
  }
}

class _ActiveAnalysisCard extends StatelessWidget {
  const _ActiveAnalysisCard({
    required this.job,
    required this.cancelling,
    required this.canManage,
    required this.onCancel,
    required this.onOpen,
  });

  final AnalysisJob job;
  final bool cancelling;
  final bool canManage;
  final VoidCallback onCancel;
  final VoidCallback onOpen;

  @override
  Widget build(BuildContext context) {
    final status = job.isCancelling ? 'Cancelling' : job.statusLabel;
    final progress = job.progressMessage?.trim();
    final isCancelling = job.isCancelling || cancelling;
    return _Panel(
      padding: const EdgeInsets.all(12),
      child: Row(
        children: [
          const SizedBox.square(
            dimension: 18,
            child: CircularProgressIndicator(strokeWidth: 2),
          ),
          const SizedBox(width: 12),
          Expanded(
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Text(
                  job.fileName ?? 'Capture analysis',
                  maxLines: 1,
                  overflow: TextOverflow.ellipsis,
                  style: const TextStyle(
                    fontWeight: FontWeight.w600,
                    fontSize: 12,
                  ),
                ),
                const SizedBox(height: 2),
                Text(
                  progress?.isNotEmpty == true
                      ? '$status · $progress'
                      : '$status · Suricata offline run',
                  maxLines: 2,
                  overflow: TextOverflow.ellipsis,
                  style: TextStyle(color: AppTheme.muted, fontSize: 10.5),
                ),
              ],
            ),
          ),
          TextButton(onPressed: onOpen, child: const Text('View status')),
          if (canManage)
            TextButton(
              onPressed: isCancelling || !job.canCancel ? null : onCancel,
              child: Text(isCancelling ? 'Cancelling...' : 'Cancel'),
            ),
        ],
      ),
    );
  }
}

class _FileDropArea extends StatelessWidget {
  const _FileDropArea({
    required this.fileName,
    required this.sizeBytes,
    required this.onPick,
  });

  final String? fileName;
  final int sizeBytes;
  final VoidCallback? onPick;

  @override
  Widget build(BuildContext context) {
    final selected = fileName != null;
    return InkWell(
      onTap: onPick,
      borderRadius: BorderRadius.circular(14),
      child: Container(
        width: double.infinity,
        padding: const EdgeInsets.symmetric(horizontal: 16, vertical: 20),
        decoration: BoxDecoration(
          color: AppTheme.backgroundRaised.withValues(alpha: 0.5),
          borderRadius: BorderRadius.circular(14),
          border: Border.all(
            color: selected
                ? AppTheme.primary.withValues(alpha: 0.5)
                : AppTheme.borderStrong,
          ),
        ),
        child: Column(
          children: [
            Icon(
              selected ? Icons.description_outlined : Icons.upload_file,
              size: 30,
              color: selected ? AppTheme.primary : AppTheme.muted,
            ),
            const SizedBox(height: 8),
            Text(
              selected ? fileName! : 'Select a .pcap or .pcapng file',
              textAlign: TextAlign.center,
              maxLines: 2,
              overflow: TextOverflow.ellipsis,
              style: TextStyle(
                fontWeight: FontWeight.w600,
                fontSize: 12.5,
                color: selected ? AppTheme.text : AppTheme.muted,
              ),
            ),
            if (selected) ...[
              const SizedBox(height: 3),
              Text(
                _formatBytes(sizeBytes),
                style: TextStyle(color: AppTheme.subtle, fontSize: 10.5),
              ),
            ] else ...[
              const SizedBox(height: 3),
              Text(
                'The file is streamed to your backend with progress and can be cancelled.',
                textAlign: TextAlign.center,
                style: TextStyle(color: AppTheme.subtle, fontSize: 10.5),
              ),
            ],
          ],
        ),
      ),
    );
  }
}

class _LimitStrip extends StatelessWidget {
  const _LimitStrip({
    required this.capabilities,
    required this.effectiveUploadBytes,
  });

  final AnalysisCapabilities capabilities;
  final int effectiveUploadBytes;

  @override
  Widget build(BuildContext context) {
    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        Wrap(
          spacing: 8,
          runSpacing: 8,
          children: [
            _LimitChip(
              icon: Icons.cloud_upload_outlined,
              label: '${_formatBytes(effectiveUploadBytes)} per file',
            ),
            _LimitChip(
              icon: Icons.swap_horiz,
              label:
                  '${_formatBytes(capabilities.maxTransportBytes)} request limit',
            ),
            _LimitChip(
              icon: Icons.storage_outlined,
              label: '${_formatBytes(capabilities.maxUserStorageBytes)} quota',
            ),
            _LimitChip(
              icon: Icons.schedule,
              label: '${capabilities.retentionDays}-day retention',
            ),
          ],
        ),
        const SizedBox(height: 6),
        const _InlineNote(
          icon: Icons.info_outline,
          message: 'The request limit is the HTTP multipart ceiling applied before storage; the per-file limit is then enforced by the backend. Both are runtime configuration values, not client defaults.',
        ),
      ],
    );
  }
}

class _LimitChip extends StatelessWidget {
  const _LimitChip({required this.icon, required this.label});

  final IconData icon;
  final String label;

  @override
  Widget build(BuildContext context) {
    return Container(
      padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 7),
      decoration: BoxDecoration(
        color: AppTheme.backgroundRaised.withValues(alpha: 0.45),
        borderRadius: BorderRadius.circular(10),
        border: Border.all(color: AppTheme.border),
      ),
      child: Row(
        mainAxisSize: MainAxisSize.min,
        children: [
          Icon(icon, size: 14, color: AppTheme.muted),
          const SizedBox(width: 6),
          Text(label, style: TextStyle(color: AppTheme.muted, fontSize: 10.5)),
        ],
      ),
    );
  }
}

class _ArtifactList extends StatelessWidget {
  const _ArtifactList({
    required this.artifacts,
    required this.analyses,
    required this.canManage,
    required this.analyzingArtifactId,
    required this.deletingArtifactId,
    required this.onAnalyze,
    required this.onDelete,
    required this.onOpenResult,
    required this.onOpenAttempts,
    this.compact = false,
  });

  final List<CaptureArtifact> artifacts;
  final List<AnalysisJob> analyses;
  final bool canManage;
  final String? analyzingArtifactId;
  final String? deletingArtifactId;
  final ValueChanged<CaptureArtifact> onAnalyze;
  final ValueChanged<CaptureArtifact> onDelete;
  final ValueChanged<CaptureArtifact> onOpenResult;
  final ValueChanged<CaptureArtifact> onOpenAttempts;
  final bool compact;

  @override
  Widget build(BuildContext context) {
    return _Panel(
      padding: EdgeInsets.zero,
      child: Column(
        children: [
          for (var index = 0; index < artifacts.length; index++) ...[
            _ArtifactTile(
              artifact: artifacts[index],
              analyses: analyses,
              canManage: canManage,
              analyzing: analyzingArtifactId == artifacts[index].id,
              deleting: deletingArtifactId == artifacts[index].id,
              compact: compact,
              onAnalyze: () => onAnalyze(artifacts[index]),
              onDelete: () => onDelete(artifacts[index]),
              onOpenResult: artifacts[index].latestAnalysisJobId == null
                  ? null
                  : () => onOpenResult(artifacts[index]),
              onOpenAttempts: artifacts[index].latestAnalysisJobId == null
                  ? null
                  : () => onOpenAttempts(artifacts[index]),
            ),
            if (index < artifacts.length - 1)
              const Divider(height: 1, indent: 56),
          ],
        ],
      ),
    );
  }
}

class _ArtifactTile extends StatelessWidget {
  const _ArtifactTile({
    required this.artifact,
    required this.analyses,
    required this.canManage,
    required this.analyzing,
    required this.deleting,
    required this.compact,
    required this.onAnalyze,
    required this.onDelete,
    required this.onOpenResult,
    required this.onOpenAttempts,
  });

  final CaptureArtifact artifact;
  final List<AnalysisJob> analyses;
  final bool canManage;
  final bool analyzing;
  final bool deleting;
  final bool compact;
  final VoidCallback onAnalyze;
  final VoidCallback onDelete;
  final VoidCallback? onOpenResult;
  final VoidCallback? onOpenAttempts;

  AnalysisJob? get _latestJob {
    for (final job in analyses) {
      if (job.id == artifact.latestAnalysisJobId) return job;
    }
    return null;
  }

  @override
  Widget build(BuildContext context) {
    final latest = _latestJob;
    final status = latest?.status ?? artifact.analysisStatus;
    final active = latest?.isActive ?? artifact.hasActiveAnalysis;
    final cancelling = latest?.isCancelling ?? false;
    final color = _statusColor(status);
    final alerts = latest?.alertCount ?? artifact.alertCount;
    final error = latest?.error ?? artifact.analysisError;
    final statusLabel = latest?.statusLabel ?? _jobStatusLabel(status);

    return Padding(
      padding: const EdgeInsets.fromLTRB(14, 12, 8, 12),
      child: Row(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Container(
            width: 34,
            height: 34,
            decoration: BoxDecoration(
              color: AppTheme.primary.withValues(alpha: 0.12),
              borderRadius: BorderRadius.circular(10),
            ),
            child: Icon(
              artifact.kind.toLowerCase() == 'upload'
                  ? Icons.upload_file_outlined
                  : Icons.radar,
              size: 18,
              color: AppTheme.primary,
            ),
          ),
          const SizedBox(width: 10),
          Expanded(
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Text(
                  artifact.fileName,
                  maxLines: 1,
                  overflow: TextOverflow.ellipsis,
                  style: const TextStyle(
                    fontWeight: FontWeight.w600,
                    fontSize: 12.5,
                  ),
                ),
                const SizedBox(height: 2),
                Text(
                  [
                    artifact.kind,
                    _formatBytes(artifact.sizeBytes),
                    _formatTimestamp(artifact.createdAt),
                  ].join(' · '),
                  maxLines: 1,
                  overflow: TextOverflow.ellipsis,
                  style: TextStyle(color: AppTheme.subtle, fontSize: 10),
                ),
                if (artifact.captureFilter?.isNotEmpty == true)
                  Padding(
                    padding: const EdgeInsets.only(top: 2),
                    child: Text(
                      'Filter ${artifact.captureFilter}',
                      maxLines: 1,
                      overflow: TextOverflow.ellipsis,
                      style: TextStyle(color: AppTheme.subtle, fontSize: 9.5),
                    ),
                  ),
                const SizedBox(height: 7),
                Wrap(
                  spacing: 6,
                  runSpacing: 5,
                  crossAxisAlignment: WrapCrossAlignment.center,
                  children: [
                    if (status != null)
                      _StatusPill(label: statusLabel, color: color)
                    else
                      _StatusPill(label: 'Not analyzed', color: AppTheme.muted),
                    if (alerts != null && alerts > 0)
                      _StatusPill(
                        label: '$alerts alert${alerts == 1 ? '' : 's'}',
                        color: AppTheme.warning,
                      ),
                    if (latest?.highCount case final high? when high > 0)
                      _StatusPill(label: '$high high', color: AppTheme.danger),
                  ],
                ),
                if (error?.isNotEmpty == true)
                  Padding(
                    padding: const EdgeInsets.only(top: 5),
                    child: Text(
                      error!,
                      maxLines: 2,
                      overflow: TextOverflow.ellipsis,
                      style: TextStyle(color: AppTheme.danger, fontSize: 10),
                    ),
                  ),
              ],
            ),
          ),
          if (!compact)
            PopupMenuButton<String>(
              enabled: !deleting,
              tooltip: 'Capture actions',
              onSelected: (value) {
                switch (value) {
                  case 'analyze':
                    onAnalyze();
                  case 'result':
                    onOpenResult?.call();
                  case 'attempts':
                    onOpenAttempts?.call();
                  case 'delete':
                    onDelete();
                }
              },
              itemBuilder: (_) => [
                if (canManage && !active && !cancelling)
                  PopupMenuItem(
                    value: 'analyze',
                    child: Text(
                      latest == null ? 'Analyze offline' : 'Retry analysis',
                    ),
                  ),
                if (onOpenResult != null)
                  PopupMenuItem(
                    value: 'result',
                    child: Text(
                      status == 'Completed' ? 'View results' : 'View status',
                    ),
                  ),
                if (onOpenAttempts != null)
                  const PopupMenuItem(
                    value: 'attempts',
                    child: Text('View all attempts'),
                  ),
                if (canManage)
                  const PopupMenuItem(
                    value: 'delete',
                    child: Text('Delete capture'),
                  ),
              ],
            )
          else if (canManage || onOpenResult != null)
            IconButton(
              tooltip: onOpenResult != null
                  ? 'Open analysis'
                  : 'Analyze offline',
              onPressed: deleting || analyzing
                  ? null
                  : (onOpenResult ?? onAnalyze),
              icon: analyzing
                  ? const SizedBox.square(
                      dimension: 16,
                      child: CircularProgressIndicator(strokeWidth: 2),
                    )
                  : Icon(
                      onOpenResult != null
                          ? Icons.analytics_outlined
                          : Icons.play_circle_outline,
                      size: 20,
                    ),
            ),
        ],
      ),
    );
  }
}

class _AttemptList extends StatelessWidget {
  const _AttemptList({
    required this.jobs,
    required this.onOpen,
    required this.emptyMessage,
  });

  final List<AnalysisJob> jobs;
  final ValueChanged<AnalysisJob> onOpen;
  final String emptyMessage;

  @override
  Widget build(BuildContext context) {
    if (jobs.isEmpty) return _MutedLine(emptyMessage);
    return _Panel(
      padding: EdgeInsets.zero,
      child: Column(
        children: [
          for (var index = 0; index < jobs.length; index++) ...[
            InkWell(
              onTap: () => onOpen(jobs[index]),
              child: Padding(
                padding: const EdgeInsets.fromLTRB(14, 11, 10, 11),
                child: Row(
                  children: [
                    Icon(
                      Icons.fact_check_outlined,
                      size: 18,
                      color: _statusColor(jobs[index].status),
                    ),
                    const SizedBox(width: 10),
                    Expanded(
                      child: Column(
                        crossAxisAlignment: CrossAxisAlignment.start,
                        children: [
                          Text(
                            jobs[index].fileName ?? 'Capture analysis',
                            maxLines: 1,
                            overflow: TextOverflow.ellipsis,
                            style: const TextStyle(
                              fontWeight: FontWeight.w600,
                              fontSize: 12,
                            ),
                          ),
                          const SizedBox(height: 2),
                          Text(
                            [
                              jobs[index].statusLabel,
                              if (jobs[index].createdAt != null)
                                _formatTimestamp(jobs[index].createdAt),
                              if (jobs[index].progressMessage?.isNotEmpty ==
                                  true)
                                jobs[index].progressMessage!,
                            ].join(' · '),
                            maxLines: 1,
                            overflow: TextOverflow.ellipsis,
                            style: TextStyle(
                              color: AppTheme.subtle,
                              fontSize: 10,
                            ),
                          ),
                        ],
                      ),
                    ),
                    const SizedBox(width: 8),
                    _StatusPill(
                      label: jobs[index].statusLabel,
                      color: _statusColor(jobs[index].status),
                    ),
                    TextButton(
                      onPressed: () => onOpen(jobs[index]),
                      child: const Text('Open'),
                    ),
                  ],
                ),
              ),
            ),
            if (index < jobs.length - 1) const Divider(height: 1, indent: 42),
          ],
        ],
      ),
    );
  }
}

Color _statusColor(String? status) => switch (status) {
  'Completed' || 'Succeeded' => AppTheme.success,
  'Processing' || 'Running' => AppTheme.primary,
  'Queued' ||
  'Pending' ||
  'CancelRequested' ||
  'Cancelling' => AppTheme.warning,
  'Failed' => AppTheme.danger,
  'Cancelled' => AppTheme.muted,
  _ => AppTheme.muted,
};

String _jobStatusLabel(String? status) => switch (status) {
  'Queued' => 'Queued',
  'Pending' => 'Waiting for Agent',
  'Processing' => 'Analyzing',
  'CancelRequested' => 'Cancelling',
  'Completed' => 'Completed',
  'Failed' => 'Failed',
  'Cancelled' => 'Cancelled',
  null => 'Not analyzed',
  _ => status,
};

String _formatBytes(int? bytes) {
  if (bytes == null || bytes < 0) return '—';
  if (bytes < 1024) return '$bytes B';
  if (bytes < 1024 * 1024) return '${(bytes / 1024).toStringAsFixed(1)} KB';
  if (bytes < 1024 * 1024 * 1024) {
    return '${(bytes / (1024 * 1024)).toStringAsFixed(1)} MB';
  }
  return '${(bytes / (1024 * 1024 * 1024)).toStringAsFixed(2)} GB';
}

String _formatDuration(int seconds) {
  if (seconds < 60) return '${seconds}s';
  if (seconds % 60 == 0) return '${seconds ~/ 60}m';
  return '${seconds ~/ 60}m ${seconds % 60}s';
}

String _formatTimestamp(DateTime? value) {
  if (value == null) return '—';
  final local = value.toLocal();
  String two(int number) => number.toString().padLeft(2, '0');
  return '${local.year}-${two(local.month)}-${two(local.day)} '
      '${two(local.hour)}:${two(local.minute)}';
}

String _formatAge(double? seconds) {
  if (seconds == null) return '—';
  final value = seconds < 0 ? 0 : seconds.round();
  if (value < 60) return '${value}s ago';
  if (value < 3600) return '${value ~/ 60}m ago';
  if (value < 86400) return '${value ~/ 3600}h ago';
  return '${value ~/ 86400}d ago';
}
