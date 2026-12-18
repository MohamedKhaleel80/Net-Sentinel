import 'dart:async';
import 'dart:developer' as developer;

import 'package:signalr_netcore/signalr_client.dart';

import '../auth/token_storage.dart';

enum AlertHubConnectionStatus {
  disconnected,
  connecting,
  connected,
  reconnecting,
}

class AlertHubService {
  AlertHubService({required String baseUrl, required this.tokenStorage}) {
    _baseUrl = baseUrl;
  }

  late String _baseUrl;
  final TokenStorage tokenStorage;

  String get baseUrl => _baseUrl;

  set baseUrl(String value) {
    if (value == _baseUrl) return;
    _baseUrl = value;
  }

  final StreamController<Map<String, dynamic>> _alerts =
      StreamController<Map<String, dynamic>>.broadcast();
  final StreamController<AlertHubConnectionStatus> _statuses =
      StreamController<AlertHubConnectionStatus>.broadcast();

  HubConnection? _connection;
  Future<void>? _connectTask;
  AlertHubConnectionStatus _status = AlertHubConnectionStatus.disconnected;
  bool _disposed = false;

  Stream<Map<String, dynamic>> get alerts => _alerts.stream;

  Stream<AlertHubConnectionStatus> get statuses => _statuses.stream;

  AlertHubConnectionStatus get status => _status;

  bool get isConnected => _status == AlertHubConnectionStatus.connected;

  Future<void> connect() async {
    if (_disposed) return;
    if (_status == AlertHubConnectionStatus.connected ||
        _status == AlertHubConnectionStatus.connecting) {
      return;
    }
    if (_connectTask != null) return _connectTask;

    final task = _connect();
    _connectTask = task;
    try {
      await task;
    } on Exception catch (error, stackTrace) {
      developer.log(
        'Alert hub connection failed; REST workspace remains available.',
        name: 'netsentinel.alert_hub',
        error: error.runtimeType,
        stackTrace: stackTrace,
      );
    } finally {
      if (identical(_connectTask, task)) _connectTask = null;
    }
  }

  Future<void> _connect() async {
    final address = baseUrl.trim();
    if (address.isEmpty) {
      _setStatus(AlertHubConnectionStatus.disconnected);
      return;
    }

    final accessToken = await tokenStorage.read('access_token');
    if (accessToken == null || accessToken.isEmpty || _disposed) return;

    await disconnect();
    if (_disposed) return;

    final url = '${address.replaceFirst(RegExp(r'/$'), '')}/hubs/alerts';
    final connection = HubConnectionBuilder()
        .withUrl(
          url,
          options: HttpConnectionOptions(
            accessTokenFactory: () async =>
                await tokenStorage.read('access_token') ?? '',
          ),
        )
        .withAutomaticReconnect()
        .build();

    connection.on('NewAlert', (arguments) {
      if (_disposed || _alerts.isClosed) return;
      final payload = arguments?.isNotEmpty == true ? arguments!.first : null;
      if (payload is Map) {
        _alerts.add(Map<String, dynamic>.from(payload));
      }
    });

    connection.onreconnecting(({error}) {
      if (identical(_connection, connection)) {
        _setStatus(AlertHubConnectionStatus.reconnecting);
      }
    });

    connection.onreconnected(({connectionId}) {
      if (identical(_connection, connection)) {
        _setStatus(AlertHubConnectionStatus.connected);
      }
    });

    connection.onclose(({error}) {
      if (identical(_connection, connection)) {
        _connection = null;
        _setStatus(AlertHubConnectionStatus.disconnected);
      }
    });

    _connection = connection;
    _setStatus(AlertHubConnectionStatus.connecting);

    try {
      await connection.start();
      if (identical(_connection, connection)) {
        _setStatus(AlertHubConnectionStatus.connected);
      }
    } catch (_) {
      if (identical(_connection, connection)) _connection = null;
      _setStatus(AlertHubConnectionStatus.disconnected);
      try {
        await connection.stop();
      } on Exception {
        // The connection never started; there is nothing else to release.
      }
      rethrow;
    }
  }

  /// Retries after an initial connection failure. Automatic reconnect already
  /// covers drops after a successful start, so this is only used by the UI.
  Future<void> reconnect() async {
    if (_disposed) return;
    // Let any in-flight initial connection finish before replacing it so a
    // just-changed base URL is never left talking to the previous address.
    final pending = _connectTask;
    if (pending != null) {
      try {
        await pending;
      } on Exception {
        // connect() already logged the failure and reset its status.
      }
    }
    if (_disposed) return;
    await disconnect();
    await connect();
  }

  Future<void> disconnect() async {
    final connection = _connection;
    _connection = null;
    if (connection != null) {
      try {
        await connection.stop();
      } on Exception {
        // The transport may already be closed.
      }
    }
    if (!_disposed) {
      _setStatus(AlertHubConnectionStatus.disconnected);
    }
  }

  Future<void> dispose() async {
    if (_disposed) return;
    _disposed = true;
    await disconnect();
    await _alerts.close();
    await _statuses.close();
  }

  void _setStatus(AlertHubConnectionStatus status) {
    if (_disposed || _status == status) return;
    _status = status;
    if (!_statuses.isClosed) _statuses.add(status);
  }
}
