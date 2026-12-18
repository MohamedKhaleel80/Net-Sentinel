import 'package:flutter_test/flutter_test.dart';
import 'package:netsentinel/features/analyze/models/analyze_models.dart';

void main() {
  group('capture adapter eligibility', () {
    test('requires both an up adapter and capture support', () {
      const up = CaptureInterfaceInfo(
        id: 'up',
        name: 'Up',
        isUp: true,
        supportsCapture: true,
      );
      const down = CaptureInterfaceInfo(
        id: 'down',
        name: 'Down',
        isUp: false,
        supportsCapture: true,
      );
      const unsupported = CaptureInterfaceInfo(
        id: 'unsupported',
        name: 'Unsupported',
        isUp: true,
      );
      const unknown = CaptureInterfaceInfo(id: 'unknown', name: 'Unknown');

      expect(up.canCapture, isTrue);
      expect(down.canCapture, isFalse);
      expect(unsupported.canCapture, isFalse);
      expect(unknown.canCapture, isFalse);
    });

    test('catalog filters ineligible adapters without auto-selecting one', () {
      const catalog = CaptureInterfaceCatalog(
        agentAvailable: true,
        message: 'Agent connected.',
        heartbeatIsCurrent: true,
        interfaces: [
          CaptureInterfaceInfo(
            id: 'up',
            name: 'Up',
            isUp: true,
            supportsCapture: true,
          ),
          CaptureInterfaceInfo(
            id: 'down',
            name: 'Down',
            isUp: false,
            supportsCapture: true,
          ),
          CaptureInterfaceInfo(
            id: 'unsupported',
            name: 'Unsupported',
            isUp: true,
          ),
        ],
      );

      expect(catalog.eligibleInterfaces.map((item) => item.id), ['up']);
      expect(catalog.agentRecovering, isFalse);
    });

    test('missing capture support is never treated as eligible', () {
      final parsed = CaptureInterfaceInfo.fromJson({
        'id': 'adapter',
        'name': 'Adapter',
        'isUp': true,
      });

      expect(parsed.supportsCapture, isFalse);
      expect(parsed.canCapture, isFalse);
    });
  });

  group('analysis availability', () {
    test('keeps Agent, heartbeat, and engine readiness separate', () {
      const offline = AnalysisAvailability(
        agentAvailable: false,
        message: 'No Agent.',
        engineReady: false,
        engineMessage: 'No current heartbeat.',
      );
      const recovering = AnalysisAvailability(
        agentAvailable: true,
        message: 'Agent connected.',
        heartbeatIsCurrent: false,
        engineReady: false,
        engineMessage: 'Last run completed before the heartbeat expired.',
        queuedJobCount: 2,
        pendingJobCount: 1,
        processingJobCount: 3,
      );

      expect(offline.agentLabel, 'Offline');
      expect(offline.engineReady, isFalse);
      expect(recovering.agentLabel, 'Recovering');
      expect(recovering.engineReady, isFalse);
      expect(recovering.activeJobCount, 6);
    });

    test(
      'parses backend availability contract without inventing readiness',
      () {
        final availability = AnalysisAvailability.fromJson({
          'agentAvailable': true,
          'message': 'Agent heartbeat is current.',
          'sensorId': 'sensor-1',
          'heartbeatIsCurrent': true,
          'heartbeatAgeSeconds': 7.5,
          'engine': 'suricata',
          'engineVersion': '8.0.8',
          'engineReady': true,
          'engineMessage': 'Suricata 8.0.8 validated.',
          'queuedJobCount': 1,
          'pendingJobCount': 2,
          'processingJobCount': 3,
        });

        expect(availability.agentLabel, 'Online');
        expect(availability.heartbeatAgeSeconds, 7.5);
        expect(availability.engineReady, isTrue);
        expect(availability.engineMessage, 'Suricata 8.0.8 validated.');
        expect(availability.activeJobCount, 6);
      },
    );
  });

  group('paged responses', () {
    test('parses paging metadata and typed items', () {
      final page = PagedResult<int>.fromJson({
        'items': [
          {'value': 1},
          {'value': 2},
        ],
        'page': 2,
        'pageSize': 2,
        'totalCount': 6,
        'totalPages': 3,
        'hasNextPage': true,
      }, (item) => item['value'] as int);

      expect(page.items, [1, 2]);
      expect(page.page, 2);
      expect(page.pageSize, 2);
      expect(page.totalCount, 6);
      expect(page.totalPages, 3);
      expect(page.hasNextPage, isTrue);
      expect(page.isEmpty, isFalse);
    });

    test('uses safe defaults for an empty or sparse page', () {
      final page = PagedResult<String>.fromJson(const {}, (item) => '');
      expect(page.items, isEmpty);
      expect(page.page, 1);
      expect(page.totalPages, 0);
      expect(page.hasNextPage, isFalse);
    });
  });

  group('analysis job lifecycle', () {
    test('separates active, cancelling, completed, and terminal states', () {
      const queued = AnalysisJob(id: '1', artifactId: 'a', status: 'Queued');
      const pending = AnalysisJob(id: '2', artifactId: 'a', status: 'Pending');
      const processing = AnalysisJob(
        id: '3',
        artifactId: 'a',
        status: 'Processing',
      );
      const cancelling = AnalysisJob(
        id: '4',
        artifactId: 'a',
        status: 'CancelRequested',
        cancelRequested: true,
      );
      const completed = AnalysisJob(
        id: '5',
        artifactId: 'a',
        status: 'Completed',
        result: {'summary': <String, dynamic>{}},
      );
      const failed = AnalysisJob(id: '6', artifactId: 'a', status: 'Failed');
      const cancelled = AnalysisJob(
        id: '7',
        artifactId: 'a',
        status: 'Cancelled',
      );

      expect(queued.isActive, isTrue);
      expect(queued.canCancel, isTrue);
      expect(pending.isActive, isTrue);
      expect(processing.isActive, isTrue);
      expect(cancelling.isActive, isFalse);
      expect(cancelling.isCancelling, isTrue);
      expect(cancelling.canCancel, isFalse);
      expect(completed.isTerminal, isTrue);
      expect(completed.isCompleted, isTrue);
      expect(completed.hasResult, isTrue);
      expect(failed.isTerminal, isTrue);
      expect(cancelled.isTerminal, isTrue);
      expect(cancelled.statusLabel, 'Cancelled');
    });

    test('honours backend active and cancellation flags', () {
      final job = AnalysisJob.fromJson({
        'id': 'job-1',
        'artifactId': 'artifact-1',
        'status': 'Processing',
        'cancelRequested': false,
        'isActive': false,
        'canCancel': false,
      });

      expect(job.isActive, isFalse);
      expect(job.canCancel, isFalse);
      expect(job.isTerminal, isFalse);
    });

    test('copyWith updates status without losing immutable identity', () {
      const job = AnalysisJob(
        id: 'job-1',
        artifactId: 'artifact-1',
        status: 'Processing',
        progressMessage: 'Running Suricata.',
      );
      final updated = job.copyWith(
        status: 'Cancelled',
        progressMessage: 'Cancelled by user.',
        completedAt: DateTime.utc(2026, 12, 15),
      );

      expect(updated.id, job.id);
      expect(updated.artifactId, job.artifactId);
      expect(updated.status, 'Cancelled');
      expect(updated.progressMessage, 'Cancelled by user.');
      expect(updated.completedAt, isNotNull);
    });
  });

  group('artifact and capability contracts', () {
    test('artifact summaries distinguish active and completed analysis', () {
      const active = CaptureArtifact(
        id: 'a',
        kind: 'Upload',
        fileName: 'a.pcap',
        sizeBytes: 1,
        sha256: 'x',
        latestAnalysisJobId: 'job',
        analysisStatus: 'CancelRequested',
      );
      const completed = CaptureArtifact(
        id: 'b',
        kind: 'Upload',
        fileName: 'b.pcap',
        sizeBytes: 1,
        sha256: 'y',
        latestAnalysisJobId: 'job',
        analysisStatus: 'Completed',
      );

      expect(active.hasActiveAnalysis, isTrue);
      expect(active.hasCompletedAnalysis, isFalse);
      expect(completed.hasActiveAnalysis, isFalse);
      expect(completed.hasCompletedAnalysis, isTrue);
    });

    test('transport limit defaults and parses additively', () {
      expect(const AnalysisCapabilities().maxTransportBytes, 320 * 1024 * 1024);
      final parsed = AnalysisCapabilities.fromJson({
        'maxUploadBytes': 10,
        'maxUserStorageBytes': 20,
        'maxTransportBytes': 30,
        'supportedFormats': ['pcap'],
      });
      expect(parsed.maxUploadBytes, 10);
      expect(parsed.maxUserStorageBytes, 20);
      expect(parsed.maxTransportBytes, 30);
      expect(parsed.supportedFormats, ['pcap']);
    });
  });
}
