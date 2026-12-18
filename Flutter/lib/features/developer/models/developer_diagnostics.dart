import '../../../core/network/api_client.dart';

/// Read-only aggregate diagnostics returned by the backend's Developer-only
/// endpoint. The app never derives or invents a value that is absent here.
class DeveloperDiagnostics {
  const DeveloperDiagnostics({
    required this.checkedAtUtc,
    required this.raw,
  });

  final DateTime? checkedAtUtc;
  final Map<String, dynamic> raw;

  factory DeveloperDiagnostics.fromJson(Map<String, dynamic> json) {
    final checkedAt = json['checkedAtUtc'];
    return DeveloperDiagnostics(
      checkedAtUtc: checkedAt is String ? DateTime.tryParse(checkedAt) : null,
      raw: Map<String, dynamic>.from(json),
    );
  }

  Map<String, dynamic> section(String key) {
    final value = raw[key];
    return value is Map<String, dynamic>
        ? Map<String, dynamic>.from(value)
        : const <String, dynamic>{};
  }

  List<Map<String, dynamic>> get sensors {
    final values = section('ids')['sensors'];
    if (values is! List) return const [];
    return values
        .whereType<Map>()
        .map((value) => Map<String, dynamic>.from(value))
        .toList(growable: false);
  }
}

class DeveloperDiagnosticsService {
  const DeveloperDiagnosticsService({required this.api});

  final ApiClient api;

  Future<DeveloperDiagnostics> load() async {
    final result = await api.get('/api/v1/developer/diagnostics');
    if (result is! Map<String, dynamic>) {
      throw const ApiException(
        'The developer diagnostics response did not match the API contract.',
      );
    }
    return DeveloperDiagnostics.fromJson(result);
  }
}
