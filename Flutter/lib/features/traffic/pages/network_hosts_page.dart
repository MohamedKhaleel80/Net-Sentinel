import 'package:flutter/material.dart';

import '../../../core/status/source_status.dart';
import '../models/network_host.dart';
import '../services/traffic_api_service.dart';
import '../utils/format.dart';
import '../widgets/network_host_card.dart';

class NetworkHostsPage extends StatefulWidget {
  final TrafficApiService service;
  final int pageSize;

  /// Exact search term supplied by the Home topology or another scoped link.
  final String? initialQuery;

  const NetworkHostsPage({
    super.key,
    required this.service,
    this.pageSize = 50,
    this.initialQuery,
  });

  @override
  State<NetworkHostsPage> createState() => _NetworkHostsPageState();
}

class _NetworkHostsPageState extends State<NetworkHostsPage> {
  final _hosts = <NetworkHost>[];
  final _scroll = ScrollController();
  late final TextEditingController _search;
  String _query = '';
  int _page = 0;
  bool _hasMore = true;
  bool _loading = false;
  bool _stale = false;
  String? _error;
  String? _lastFailure;
  DateTime? _lastAttempt;
  DateTime? _lastSuccess;
  int _generation = 0;

  @override
  void initState() {
    super.initState();
    final initial = widget.initialQuery?.trim() ?? '';
    _query = initial;
    _search = TextEditingController(text: initial);
    _search.addListener(() {
      if (_query != _search.text) {
        setState(() => _query = _search.text);
      }
    });
    _scroll.addListener(() {
      if (_scroll.position.pixels > _scroll.position.maxScrollExtent - 300) {
        _loadMore();
      }
    });
    _reload();
  }

  @override
  void dispose() {
    _scroll.dispose();
    _search.dispose();
    super.dispose();
  }

  Future<void> _reload() async {
    if (!mounted) return;
    final generation = ++_generation;
    setState(() {
      _hosts.clear();
      _page = 0;
      _hasMore = true;
      _error = null;
      _lastFailure = null;
      _stale = false;
      _loading = false;
      _lastAttempt = DateTime.now();
    });
    await _loadMore(generation: generation);
  }

  Future<void> _loadMore({int? generation}) async {
    final requestGeneration = generation ?? _generation;
    if (_loading || !_hasMore) return;
    setState(() => _loading = true);
    try {
      final result = await widget.service.getHosts(
        page: _page + 1,
        pageSize: widget.pageSize,
      );
      if (!mounted || requestGeneration != _generation) return;
      setState(() {
        _page = result.page;
        _hosts.addAll(result.items);
        _hasMore = result.hasMore;
        _error = null;
        _lastFailure = null;
        _stale = false;
        _lastSuccess = DateTime.now();
      });
    } on TrafficApiException catch (error) {
      if (!mounted || requestGeneration != _generation) return;
      setState(() {
        _lastFailure = error.message;
        _error = _hosts.isEmpty ? error.message : null;
        _stale = _hosts.isNotEmpty;
        _hasMore = false;
      });
    } finally {
      if (mounted && requestGeneration == _generation) {
        setState(() => _loading = false);
      }
    }
  }

  List<NetworkHost> get _filtered {
    final query = _query.trim().toLowerCase();
    if (query.isEmpty) return _hosts;
    return _hosts
        .where(
          (host) => [host.ipAddress, host.hostname, host.macAddress].any(
            (value) => value != null && value.toLowerCase().contains(query),
          ),
        )
        .toList(growable: false);
  }

  SourceStatus get _status {
    if (_lastSuccess == null && _lastAttempt != null && _lastFailure != null) {
      return SourceStatus.unavailable;
    }
    if (_stale) return SourceStatus.stale;
    if (_hosts.isEmpty && _loading) return SourceStatus.unknown;
    if (_lastSuccess != null && _hosts.isEmpty) return SourceStatus.noData;
    if (_lastSuccess != null) return SourceStatus.healthy;
    return SourceStatus.unknown;
  }

  String get _statusMessage {
    if (_lastSuccess == null && _loading) {
      return 'Loading hosts from the authenticated backend.';
    }
    if (_lastSuccess == null && _lastFailure != null) {
      return 'The hosts query failed. An empty result is not assumed. $_lastFailure';
    }
    if (_stale) {
      return 'The latest refresh failed. Loaded hosts are retained and marked stale; '
          'they are not presented as current. $_lastFailure';
    }
    if (_lastSuccess != null && _hosts.isEmpty) {
      return 'The latest successful query returned no hosts. This is an empty result, not a failure.';
    }
    return 'Host query succeeded. Search and counts cover only the loaded page(s), not the full ntopng database.';
  }

  @override
  Widget build(BuildContext context) {
    final items = _filtered;
    return Scaffold(
      backgroundColor: SocColors.background,
      appBar: AppBar(
        backgroundColor: SocColors.surface,
        title: const Text('Network Hosts'),
        actions: [
          IconButton(
            tooltip: 'Refresh hosts',
            icon: const Icon(Icons.refresh),
            onPressed: _reload,
          ),
        ],
      ),
      body: Column(
        children: [
          DataSourceStatusBar(
            status: _status,
            message: _statusMessage,
            lastSuccess: _lastSuccess,
            extra: _query.trim().isEmpty
                ? null
                : 'Scoped search: "${_query.trim()}" (local to loaded hosts).',
            onRefresh: _reload,
            refreshing: _loading,
          ),
          Padding(
            padding: const EdgeInsets.all(12),
            child: TextField(
              controller: _search,
              style: TextStyle(color: SocColors.textPrimary),
              decoration: InputDecoration(
                prefixIcon: const Icon(Icons.search),
                suffixIcon: _query.trim().isEmpty
                    ? null
                    : IconButton(
                        tooltip: 'Clear host search',
                        onPressed: () {
                          _search.clear();
                          setState(() => _query = '');
                        },
                        icon: const Icon(Icons.clear, size: 18),
                      ),
                hintText: 'Search loaded hosts (IP, name, MAC)',
                helperText:
                    '${items.length} matching · ${_hosts.length} loaded · local filtering only',
                border: const OutlineInputBorder(),
              ),
            ),
          ),
          Expanded(child: _content(items)),
        ],
      ),
    );
  }

  Widget _content(List<NetworkHost> items) {
    if (_hosts.isEmpty && _loading) {
      return const Center(child: CircularProgressIndicator());
    }
    if (_hosts.isEmpty && _error != null) {
      return Center(
        child: Padding(
          padding: const EdgeInsets.all(24),
          child: Column(
            mainAxisSize: MainAxisSize.min,
            children: [
              Icon(
                Icons.cloud_off_outlined,
                color: SocColors.danger,
                size: 30,
              ),
              const SizedBox(height: 10),
              Text(
                _error!,
                style: TextStyle(color: SocColors.danger),
                textAlign: TextAlign.center,
              ),
              const SizedBox(height: 4),
              Text(
                'No empty host list is displayed for a failed request.',
                style: TextStyle(color: SocColors.textSecondary, fontSize: 11),
                textAlign: TextAlign.center,
              ),
              const SizedBox(height: 12),
              FilledButton(onPressed: _reload, child: const Text('Retry')),
            ],
          ),
        ),
      );
    }
    if (items.isEmpty) {
      return Center(
        child: Padding(
          padding: const EdgeInsets.all(24),
          child: Text(
            _hosts.isEmpty
                ? 'The latest successful query returned no active hosts.'
                : 'No loaded hosts match your search.',
            style: TextStyle(color: SocColors.textSecondary),
            textAlign: TextAlign.center,
          ),
        ),
      );
    }
    return RefreshIndicator(
      onRefresh: _reload,
      child: ListView.builder(
        controller: _scroll,
        itemCount: items.length + 1,
        itemBuilder: (_, index) {
          if (index < items.length) {
            return NetworkHostCard(host: items[index]);
          }
          if (_loading) {
            return const Padding(
              padding: EdgeInsets.all(16),
              child: Center(child: CircularProgressIndicator()),
            );
          }
          if (_lastFailure != null) {
            return Padding(
              padding: const EdgeInsets.all(16),
              child: Column(
                children: [
                  Text(
                    'The next hosts page could not be loaded: $_lastFailure',
                    style: TextStyle(color: SocColors.danger),
                    textAlign: TextAlign.center,
                  ),
                  TextButton.icon(
                    onPressed: _reload,
                    icon: const Icon(Icons.refresh),
                    label: const Text('Reload from the first page'),
                  ),
                ],
              ),
            );
          }
          return const SizedBox(height: 16);
        },
      ),
    );
  }
}
