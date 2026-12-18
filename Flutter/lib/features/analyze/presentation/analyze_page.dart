import 'dart:async';
import 'dart:io';

import 'package:file_picker/file_picker.dart';
import 'package:flutter/material.dart';

import '../../../core/network/alert_hub_service.dart';
import '../../../core/theme/app_theme.dart';
import '../models/analyze_models.dart';
import '../services/analyze_api_service.dart';

part 'analyze_tabs.dart';
part 'analyze_widgets.dart';
part 'analyze_result_sheet.dart';

enum _AnalyzeTab { capture, upload, history }

/// The Analyze workspace. Live capture is executed by the Windows Agent; the
/// app only requests jobs and displays backend/Agent state. Uploaded captures
/// are analyzed offline by Suricata on the Agent and never enter live alerts.
class AnalyzePage extends StatefulWidget {
  const AnalyzePage({
    super.key,
    required this.service,
    required this.canManage,
    this.hubStatus = AlertHubConnectionStatus.disconnected,
    this.onReconnectHub,
    this.showDiagnostics = false,
  });

  final AnalyzeApiService service;
  final bool canManage;

  /// Live AlertHub state is reported by the shared client connection; the
  /// backend cannot verify an individual mobile client.
  final AlertHubConnectionStatus hubStatus;
  final VoidCallback? onReconnectHub;

  /// Developer accounts additionally see Agent identifiers and last-error
  /// fields. The ordinary status rows stay available to every role.
  final bool showDiagnostics;

  @override
  State<AnalyzePage> createState() => _AnalyzePageState();
}

class _AnalyzePageState extends State<AnalyzePage> {
  static const int _historyPageSize = 20;

  _AnalyzeTab _tab = _AnalyzeTab.capture;
  Timer? _poll;

  CaptureInterfaceCatalog? _catalog;
  AnalysisAvailability? _availability;
  AnalysisCapabilities _capabilities = const AnalysisCapabilities();
  List<CaptureJob> _captures = const [];
  List<CaptureArtifact> _artifacts = const [];
  List<AnalysisJob> _analyses = const [];

  bool _loading = true;
  bool _refreshing = false;
  bool _backendAvailable = false;
  DateTime? _lastLoadedAt;

  // Per-source load errors stay separate. A polling cycle only clears the
  // source that actually succeeded; action errors are never cleared by polls.
  String? _availabilityError;
  String? _catalogError;
  String? _capabilitiesError;
  String? _capturesError;
  String? _artifactsError;
  String? _jobsError;

  // Action errors persist until dismissed or until the action succeeds.
  String? _captureActionError;
  String? _uploadError;
  String? _fileValidationError;
  String? _analysisActionError;
  String? _deleteError;
  String? _notice;

  String? _interfaceId;
  int _durationSeconds = 60;
  int _maxCaptureMb = 25;
  final _filterController = TextEditingController();

  File? _selectedFile;
  int _selectedFileBytes = 0;
  ArtifactUploadTask? _uploadTask;
  bool _uploading = false;
  double _uploadProgress = 0;
  bool _startingCapture = false;
  String? _stoppingCaptureId;
  String? _analyzingArtifactId;
  String? _deletingArtifactId;
  String? _cancellingJobId;

  int _artifactPage = 1;
  int _artifactTotal = 0;
  bool _artifactHasMore = false;
  bool _artifactsLoadingMore = false;
  String? _artifactKindFilter;

  int _jobPage = 1;
  int _jobTotal = 0;
  bool _jobHasMore = false;
  bool _jobsLoadingMore = false;
  String? _jobStatusFilter;

  @override
  void initState() {
    super.initState();
    unawaited(_load());
    _poll = Timer.periodic(const Duration(seconds: 4), (_) {
      if (mounted && !_refreshing && TickerMode.valuesOf(context).enabled) {
        unawaited(_load(silent: true));
      }
    });
  }

  @override
  void dispose() {
    _poll?.cancel();
    _uploadTask?.cancel();
    _filterController.dispose();
    super.dispose();
  }

  /// Only adapters the Agent reports as up and capture-capable are shown.
  List<CaptureInterfaceInfo> get _eligibleInterfaces =>
      _catalog?.eligibleInterfaces ?? const <CaptureInterfaceInfo>[];

  bool get _captureReady =>
      (_availability?.agentAvailable ?? false) &&
      (_availability?.heartbeatIsCurrent != false);

  /// Allows part-file extensions to request a rebuild without calling the
  /// protected State.setState member directly.
  void _update(VoidCallback fn) => setState(fn);

  AnalysisAvailability? get _effectiveAvailability {
    final availability = _availability;
    if (availability != null) return availability;
    final catalog = _catalog;
    if (catalog == null) return null;
    return AnalysisAvailability(
      agentAvailable: catalog.agentAvailable,
      message: catalog.message,
      sensorId: catalog.sensorId,
      sensorName: catalog.sensorName,
      agentStatus: catalog.agentStatus,
      sensorStatus: catalog.sensorStatus,
      hostName: catalog.hostName,
      agentVersion: catalog.agentVersion,
      lastHeartbeatAt: catalog.lastHeartbeatAt,
      heartbeatAgeSeconds: catalog.heartbeatAgeSeconds,
      heartbeatIsCurrent: catalog.heartbeatIsCurrent,
      engine: catalog.engine,
      engineVersion: catalog.engineVersion,
      engineReady:
          catalog.agentAvailable &&
          (catalog.engineVersion?.isNotEmpty ?? false),
      queuedJobCount: _analyses.where((job) => job.status == 'Queued').length,
      pendingJobCount: _analyses.where((job) => job.status == 'Pending').length,
      processingJobCount: _analyses
          .where((job) => job.status == 'Processing')
          .length,
      checkedAt: catalog.checkedAt,
    );
  }

  CaptureJob? get _activeCapture {
    for (final job in _captures) {
      if (job.isActive) return job;
    }
    return null;
  }

  List<AnalysisJob> get _activeAnalyses => _analyses
      .where((job) => job.isActive || job.isCancelling)
      .toList(growable: false);

  int get _maxUploadBytes {
    final perFile = _capabilities.maxUploadBytes;
    final transport = _capabilities.maxTransportBytes;
    if (transport <= 0) return perFile;
    if (perFile <= 0) return transport;
    return perFile < transport ? perFile : transport;
  }

  int get _maxCaptureMbLimit {
    final mebibytes = _capabilities.maxCaptureBytes ~/ (1024 * 1024);
    return mebibytes < 1 ? 1 : mebibytes;
  }

  Future<void> _load({bool silent = false}) async {
    if (_refreshing) return;
    _refreshing = true;
    final kind = _artifactKindFilter;
    final status = _jobStatusFilter;
    if (!silent && mounted) {
      setState(() => _loading = _catalog == null);
    }

    final results = await Future.wait<Object?>([
      _guard(widget.service.getAnalysisAvailability()),
      _guard(widget.service.getCaptureInterfaces()),
      _guard(widget.service.getCapabilities()),
      _guard(widget.service.getCaptureJobs()),
      _guard(
        widget.service.getArtifactsPaged(
          page: 1,
          pageSize: _historyPageSize,
          kind: kind,
        ),
      ),
      _guard(
        widget.service.getAnalysisJobsPaged(
          page: 1,
          pageSize: _historyPageSize,
          status: status,
        ),
      ),
    ]);

    if (!mounted) {
      _refreshing = false;
      return;
    }

    final availabilityOutcome = results[0] as _Outcome<AnalysisAvailability>;
    final catalogOutcome = results[1] as _Outcome<CaptureInterfaceCatalog>;
    final capabilitiesOutcome = results[2] as _Outcome<AnalysisCapabilities>;
    final capturesOutcome = results[3] as _Outcome<List<CaptureJob>>;
    final artifactsOutcome =
        results[4] as _Outcome<PagedResult<CaptureArtifact>>;
    final jobsOutcome = results[5] as _Outcome<PagedResult<AnalysisJob>>;

    setState(() {
      _refreshing = false;
      _loading = false;
      _backendAvailable =
          availabilityOutcome.value != null ||
          catalogOutcome.value != null ||
          capabilitiesOutcome.value != null ||
          capturesOutcome.value != null ||
          artifactsOutcome.value != null ||
          jobsOutcome.value != null;
      if (_backendAvailable) _lastLoadedAt = DateTime.now();

      _availabilityError = availabilityOutcome.error;
      if (availabilityOutcome.value != null) {
        _availability = availabilityOutcome.value;
      }

      _catalogError = catalogOutcome.error;
      final catalog = catalogOutcome.value;
      if (catalog != null) {
        _catalog = catalog;
        final eligible = catalog.eligibleInterfaces;
        if (_interfaceId == null ||
            !eligible.any((item) => item.id == _interfaceId)) {
          _interfaceId = null;
        }
      }

      _capabilitiesError = capabilitiesOutcome.error;
      if (capabilitiesOutcome.value != null) {
        _capabilities = capabilitiesOutcome.value!;
      }

      _capturesError = capturesOutcome.error;
      if (capturesOutcome.value != null) {
        _captures = capturesOutcome.value!;
      }

      if (kind == _artifactKindFilter) {
        _artifactsError = artifactsOutcome.error;
        final page = artifactsOutcome.value;
        if (page != null) {
          if (silent) {
            _artifacts = _mergeNewestFirst(
              _artifacts,
              page.items,
              (item) => item.id,
              (item) => item.createdAt,
            );
          } else {
            _artifacts = page.items;
            _artifactPage = page.page;
          }
          _artifactTotal = page.totalCount;
          _artifactHasMore = _artifactPage < page.totalPages;
        }
      }

      if (status == _jobStatusFilter) {
        _jobsError = jobsOutcome.error;
        final page = jobsOutcome.value;
        if (page != null) {
          if (silent) {
            _analyses = _mergeNewestFirst(
              _analyses,
              page.items,
              (item) => item.id,
              (item) => item.createdAt,
            );
          } else {
            _analyses = page.items;
            _jobPage = page.page;
          }
          _jobTotal = page.totalCount;
          _jobHasMore = _jobPage < page.totalPages;
        }
      }

      final maxDuration = _capabilities.maxCaptureDurationSeconds;
      _durationSeconds = _durationSeconds.clamp(
        5,
        maxDuration < 5 ? 5 : maxDuration,
      );
      _maxCaptureMb = _maxCaptureMb.clamp(1, _maxCaptureMbLimit);
      if (_selectedFile != null) {
        _validateSelectedFile(notify: false);
      }
    });
  }

  Future<_Outcome<T>> _guard<T>(Future<T> future) async {
    try {
      return _Outcome(value: await future);
    } on Object catch (error) {
      return _Outcome(error: _message(error));
    }
  }

  String _message(Object error) {
    if (error is AnalyzeApiException) return error.message;
    return 'The backend request failed.';
  }

  List<T> _mergeNewestFirst<T>(
    List<T> current,
    List<T> incoming,
    String Function(T) idOf,
    DateTime? Function(T) timeOf,
  ) {
    final byId = <String, T>{for (final item in incoming) idOf(item): item};
    for (final item in current) {
      byId.putIfAbsent(idOf(item), () => item);
    }
    final merged = byId.values.toList(growable: false);
    merged.sort((a, b) {
      final at = timeOf(a);
      final bt = timeOf(b);
      if (at == null && bt == null) return 0;
      if (at == null) return 1;
      if (bt == null) return -1;
      return bt.compareTo(at);
    });
    return merged;
  }

  void _replaceJob(AnalysisJob job) {
    final index = _analyses.indexWhere((item) => item.id == job.id);
    if (index < 0) {
      _analyses = [job, ..._analyses];
      return;
    }
    _analyses = [
      for (var i = 0; i < _analyses.length; i++)
        if (i == index) job else _analyses[i],
    ];
  }

  Future<void> _startCapture() async {
    final interfaceId = _interfaceId;
    if (!_captureReady) {
      setState(() {
        _captureActionError =
            'Live capture needs a current Windows Agent heartbeat.';
      });
      return;
    }
    if (interfaceId == null ||
        !_eligibleInterfaces.any((item) => item.id == interfaceId)) {
      setState(() {
        _captureActionError = 'Select an eligible capture adapter first.';
      });
      return;
    }

    setState(() {
      _startingCapture = true;
      _captureActionError = null;
      _notice = null;
    });

    try {
      final job = await widget.service.startCapture(
        interfaceId: interfaceId,
        durationSeconds: _durationSeconds,
        maxBytes: _maxCaptureMb * 1024 * 1024,
        filter: _filterController.text,
      );
      if (!mounted) return;
      setState(() {
        _captures = [job, ..._captures];
        _notice = 'Capture requested. The Windows Agent will claim it when available.';
      });
      await _load(silent: true);
    } on Object catch (error) {
      if (mounted) setState(() => _captureActionError = _message(error));
    } finally {
      if (mounted) setState(() => _startingCapture = false);
    }
  }

  Future<void> _stopCapture(CaptureJob job) async {
    setState(() {
      _stoppingCaptureId = job.id;
      _captureActionError = null;
    });
    try {
      final updated = await widget.service.stopCapture(job.id);
      if (!mounted) return;
      setState(() {
        _captures = [
          for (final item in _captures)
            if (item.id == updated.id) updated else item,
        ];
        _notice = 'Stop requested. The Agent finishes writing the capture.';
      });
      await _load(silent: true);
    } on Object catch (error) {
      if (mounted) setState(() => _captureActionError = _message(error));
    } finally {
      if (mounted) setState(() => _stoppingCaptureId = null);
    }
  }

  Future<void> _pickFile() async {
    final selected = await FilePicker.pickFile(
      type: FileType.custom,
      allowedExtensions: const ['pcap', 'pcapng'],
    );
    if (selected == null) return;

    final path = selected.path;
    if (path == null || path.isEmpty) {
      setState(() {
        _fileValidationError = 'This platform did not provide a readable file path. Select the file from local storage.';
      });
      return;
    }

    final size = selected.lengthSync() ?? await selected.length() ?? 0;
    if (!mounted) return;
    setState(() {
      _selectedFile = File(path);
      _selectedFileBytes = size;
      _uploadError = null;
      _fileValidationError = null;
      _uploadProgress = 0;
      _notice = null;
      _validateSelectedFile(notify: false);
    });
  }

  void _validateSelectedFile({bool notify = true}) {
    final file = _selectedFile;
    if (file == null) return;
    final name = file.path.toLowerCase();
    final limit = _maxUploadBytes;
    String? error;
    if (!name.endsWith('.pcap') && !name.endsWith('.pcapng')) {
      error = 'Only .pcap and .pcapng files are supported.';
    } else if (_selectedFileBytes <= 0) {
      error = 'The selected file is empty.';
    } else if (_selectedFileBytes > limit) {
      error = 'The file exceeds the ${_formatBytes(limit)} upload limit.';
    }
    if (notify && mounted) {
      setState(() => _fileValidationError = error);
    } else {
      _fileValidationError = error;
    }
  }

  Future<void> _upload() async {
    final file = _selectedFile;
    if (file == null || _uploading) return;
    _validateSelectedFile();
    if (_fileValidationError != null) return;

    final task = widget.service.uploadArtifact(
      file,
      onProgress: (sent, total) {
        if (!mounted) return;
        final progress = total <= 0 ? 0.0 : sent / total;
        if ((progress - _uploadProgress).abs() < 0.01 && progress < 1) return;
        setState(() => _uploadProgress = progress);
      },
    );

    setState(() {
      _uploading = true;
      _uploadTask = task;
      _uploadProgress = 0;
      _uploadError = null;
      _notice = null;
    });

    try {
      final artifact = await task.done;
      if (!mounted) return;
      setState(() {
        _selectedFile = null;
        _selectedFileBytes = 0;
        _fileValidationError = null;
        _notice =
            '${artifact.fileName} uploaded. It is ready for offline analysis.';
      });
      await _load(silent: true);
      if (mounted) setState(() => _tab = _AnalyzeTab.history);
    } on AnalyzeApiException catch (error) {
      if (!mounted) return;
      if (error.kind == AnalyzeApiErrorKind.cancelled) {
        setState(() => _notice = 'Upload cancelled. No artifact was stored.');
      } else {
        setState(() => _uploadError = error.message);
      }
    } on Object catch (error) {
      if (mounted) setState(() => _uploadError = _message(error));
    } finally {
      if (mounted) {
        setState(() {
          _uploading = false;
          _uploadTask = null;
        });
      }
    }
  }

  void _cancelUpload() => _uploadTask?.cancel();

  Future<AnalysisJob?> _analyze(CaptureArtifact artifact) async {
    if (_analyzingArtifactId != null) return null;
    if (_analyses.any(
      (job) =>
          job.artifactId == artifact.id && (job.isActive || job.isCancelling),
    )) {
      setState(() {
        _analysisActionError =
            'An analysis for this capture is already in progress.';
      });
      return null;
    }
    setState(() {
      _analyzingArtifactId = artifact.id;
      _analysisActionError = null;
      _notice = null;
    });
    try {
      final job = await widget.service.startAnalysis(artifact.id);
      if (!mounted) return job;
      setState(() {
        _replaceJob(job);
        _notice = job.isActive
            ? 'Offline analysis queued. Results appear here when the Agent completes the Suricata run.'
            : 'Analysis request returned ${job.statusLabel}.';
      });
      await _load(silent: true);
      return job;
    } on Object catch (error) {
      if (mounted) setState(() => _analysisActionError = _message(error));
      return null;
    } finally {
      if (mounted) setState(() => _analyzingArtifactId = null);
    }
  }

  Future<void> _cancelAnalysis(AnalysisJob job) async {
    if (!job.canCancel || _cancellingJobId != null) return;
    setState(() {
      _cancellingJobId = job.id;
      _analysisActionError = null;
    });
    try {
      final updated = await widget.service.cancelAnalysis(job.id);
      if (!mounted) return;
      setState(() {
        _replaceJob(updated);
        _notice = updated.isTerminal ? 'Analysis cancelled.' : 'Cancellation requested. The Agent stops the offline run and reports back.';
      });
      await _load(silent: true);
    } on Object catch (error) {
      if (mounted) setState(() => _analysisActionError = _message(error));
    } finally {
      if (mounted) setState(() => _cancellingJobId = null);
    }
  }

  Future<void> _deleteArtifact(CaptureArtifact artifact) async {
    if (artifact.hasActiveAnalysis ||
        _analyses.any((job) => job.artifactId == artifact.id && job.isActive)) {
      setState(() {
        _deleteError =
            'Cancel the active analysis before deleting this capture.';
      });
      return;
    }
    final confirmed = await showDialog<bool>(
      context: context,
      builder: (dialogContext) => AlertDialog(
        title: const Text('Delete capture?'),
        content: Text(
          '${artifact.fileName} and its offline analysis results will be removed. This does not affect live alerts or topology.',
        ),
        actions: [
          TextButton(
            onPressed: () => Navigator.pop(dialogContext, false),
            child: const Text('Cancel'),
          ),
          FilledButton(
            onPressed: () => Navigator.pop(dialogContext, true),
            child: const Text('Delete'),
          ),
        ],
      ),
    );
    if (confirmed != true) return;

    setState(() {
      _deletingArtifactId = artifact.id;
      _deleteError = null;
    });
    try {
      await widget.service.deleteArtifact(artifact.id);
      if (!mounted) return;
      setState(() {
        _artifacts = _artifacts
            .where((item) => item.id != artifact.id)
            .toList(growable: false);
        _analyses = _analyses
            .where((job) => job.artifactId != artifact.id)
            .toList(growable: false);
        _notice = '${artifact.fileName} deleted.';
      });
      await _load(silent: true);
    } on Object catch (error) {
      if (mounted) setState(() => _deleteError = _message(error));
    } finally {
      if (mounted) setState(() => _deletingArtifactId = null);
    }
  }

  Future<void> _reloadArtifacts() async {
    final kind = _artifactKindFilter;
    try {
      final page = await widget.service.getArtifactsPaged(
        page: 1,
        pageSize: _historyPageSize,
        kind: kind,
      );
      if (!mounted || kind != _artifactKindFilter) return;
      setState(() {
        _artifacts = page.items;
        _artifactPage = page.page;
        _artifactTotal = page.totalCount;
        _artifactHasMore = page.hasNextPage;
        _artifactsError = null;
      });
    } on Object catch (error) {
      if (mounted && kind == _artifactKindFilter) {
        setState(() => _artifactsError = _message(error));
      }
    }
  }

  Future<void> _reloadJobs() async {
    final status = _jobStatusFilter;
    try {
      final page = await widget.service.getAnalysisJobsPaged(
        page: 1,
        pageSize: _historyPageSize,
        status: status,
      );
      if (!mounted || status != _jobStatusFilter) return;
      setState(() {
        _analyses = page.items;
        _jobPage = page.page;
        _jobTotal = page.totalCount;
        _jobHasMore = page.hasNextPage;
        _jobsError = null;
      });
    } on Object catch (error) {
      if (mounted && status == _jobStatusFilter) {
        setState(() => _jobsError = _message(error));
      }
    }
  }

  Future<void> _setArtifactKind(String? kind) async {
    if (_artifactKindFilter == kind) return;
    setState(() {
      _artifactKindFilter = kind;
      _artifacts = const [];
      _artifactPage = 1;
      _artifactTotal = 0;
      _artifactHasMore = false;
      _artifactsError = null;
    });
    await _reloadArtifacts();
  }

  Future<void> _setJobStatus(String? status) async {
    if (_jobStatusFilter == status) return;
    setState(() {
      _jobStatusFilter = status;
      _analyses = const [];
      _jobPage = 1;
      _jobTotal = 0;
      _jobHasMore = false;
      _jobsError = null;
    });
    await _reloadJobs();
  }

  Future<void> _loadMoreArtifacts() async {
    if (_artifactsLoadingMore || !_artifactHasMore) return;
    final kind = _artifactKindFilter;
    setState(() => _artifactsLoadingMore = true);
    try {
      final page = await widget.service.getArtifactsPaged(
        page: _artifactPage + 1,
        pageSize: _historyPageSize,
        kind: kind,
      );
      if (!mounted || kind != _artifactKindFilter) return;
      setState(() {
        _artifacts = _mergeNewestFirst(
          _artifacts,
          page.items,
          (item) => item.id,
          (item) => item.createdAt,
        );
        _artifactPage = page.page;
        _artifactTotal = page.totalCount;
        _artifactHasMore = page.hasNextPage;
        _artifactsError = null;
      });
    } on Object catch (error) {
      if (mounted && kind == _artifactKindFilter) {
        setState(() => _artifactsError = _message(error));
      }
    } finally {
      if (mounted) setState(() => _artifactsLoadingMore = false);
    }
  }

  Future<void> _loadMoreJobs() async {
    if (_jobsLoadingMore || !_jobHasMore) return;
    final status = _jobStatusFilter;
    setState(() => _jobsLoadingMore = true);
    try {
      final page = await widget.service.getAnalysisJobsPaged(
        page: _jobPage + 1,
        pageSize: _historyPageSize,
        status: status,
      );
      if (!mounted || status != _jobStatusFilter) return;
      setState(() {
        _analyses = _mergeNewestFirst(
          _analyses,
          page.items,
          (item) => item.id,
          (item) => item.createdAt,
        );
        _jobPage = page.page;
        _jobTotal = page.totalCount;
        _jobHasMore = page.hasNextPage;
        _jobsError = null;
      });
    } on Object catch (error) {
      if (mounted && status == _jobStatusFilter) {
        setState(() => _jobsError = _message(error));
      }
    } finally {
      if (mounted) setState(() => _jobsLoadingMore = false);
    }
  }

  void _onJobUpdated(AnalysisJob job) {
    if (!mounted) return;
    setState(() => _replaceJob(job));
    unawaited(_load(silent: true));
  }

  Future<void> _openResult(CaptureArtifact artifact) async {
    final jobId = artifact.latestAnalysisJobId;
    if (jobId == null) return;
    await _openJob(jobId, artifact: artifact);
  }

  Future<void> _openJob(String jobId, {CaptureArtifact? artifact}) async {
    await showModalBottomSheet<void>(
      context: context,
      isScrollControlled: true,
      useSafeArea: true,
      backgroundColor: Colors.transparent,
      builder: (_) => _AnalysisResultSheet(
        service: widget.service,
        jobId: jobId,
        artifact: artifact,
        canManage: widget.canManage,
        onChanged: _onJobUpdated,
      ),
    );
  }

  Future<void> _openAttempts(CaptureArtifact artifact) async {
    await showModalBottomSheet<void>(
      context: context,
      isScrollControlled: true,
      useSafeArea: true,
      backgroundColor: Colors.transparent,
      builder: (_) => _ArtifactAttemptsSheet(
        service: widget.service,
        artifact: artifact,
        canManage: widget.canManage,
        onChanged: _onJobUpdated,
      ),
    );
  }

  @override
  Widget build(BuildContext context) {
    final availabilityError = !_backendAvailable
        ? (_availabilityError ??
              _catalogError ??
              _capabilitiesError ??
              'No Analyze endpoint responded.')
        : _availabilityError;

    return RefreshIndicator(
      onRefresh: () => _load(),
      child: ListView(
        physics: const AlwaysScrollableScrollPhysics(),
        padding: const EdgeInsets.fromLTRB(18, 16, 18, 36),
        children: [
          _Header(
            activeCapture: _activeCapture != null,
            activeAnalyses: _activeAnalyses.length,
            refreshing: _refreshing,
            onRefresh: _load,
          ),
          const SizedBox(height: 14),
          if (_notice != null)
            _Banner(
              color: AppTheme.primary,
              icon: Icons.info_outline,
              message: _notice!,
              onClose: () => setState(() => _notice = null),
            ),
          if (availabilityError != null)
            _Banner(
              color: AppTheme.warning,
              icon: Icons.cloud_off_outlined,
              message: availabilityError,
              action: TextButton(onPressed: _load, child: const Text('Retry')),
              onClose: () => setState(() {
                _availabilityError = null;
                _catalogError = null;
                _capabilitiesError = null;
              }),
            ),
          const SizedBox(height: 8),
          Center(
            child: SegmentedButton<_AnalyzeTab>(
              showSelectedIcon: false,
              style: const ButtonStyle(
                visualDensity: VisualDensity.compact,
                padding: WidgetStatePropertyAll(
                  EdgeInsets.symmetric(horizontal: 8, vertical: 6),
                ),
              ),
              segments: const [
                ButtonSegment(
                  value: _AnalyzeTab.capture,
                  icon: Icon(Icons.radar, size: 18),
                  label: Text('Capture'),
                ),
                ButtonSegment(
                  value: _AnalyzeTab.upload,
                  icon: Icon(Icons.upload_file_outlined, size: 18),
                  label: Text('Upload'),
                ),
                ButtonSegment(
                  value: _AnalyzeTab.history,
                  icon: Icon(Icons.history, size: 18),
                  label: Text('History'),
                ),
              ],
              selected: {_tab},
              onSelectionChanged: (selection) =>
                  setState(() => _tab = selection.first),
            ),
          ),
          const SizedBox(height: 14),
          _SystemStatus(
            backendAvailable: _backendAvailable,
            backendError: availabilityError,
            backendCheckedAt: _lastLoadedAt,
            hubStatus: widget.hubStatus,
            onReconnectHub: widget.onReconnectHub,
            catalog: _catalog,
            availability: _effectiveAvailability,
            captureReady: _captureReady,
            eligibleInterfaceCount: _eligibleInterfaces.length,
            showDiagnostics: widget.showDiagnostics,
          ),
          const SizedBox(height: 16),
          if (_loading)
            const Padding(
              padding: EdgeInsets.only(top: 40),
              child: Center(child: CircularProgressIndicator()),
            )
          else
            AnimatedSwitcher(
              duration: const Duration(milliseconds: 220),
              switchInCurve: Curves.easeOutCubic,
              switchOutCurve: Curves.easeInCubic,
              child: KeyedSubtree(
                key: ValueKey(_tab),
                child: switch (_tab) {
                  _AnalyzeTab.capture => _buildCaptureTab(),
                  _AnalyzeTab.upload => _buildUploadTab(),
                  _AnalyzeTab.history => _buildHistoryTab(),
                },
              ),
            ),
        ],
      ),
    );
  }
}

class _Outcome<T> {
  const _Outcome({this.value, this.error});

  final T? value;
  final String? error;
}
