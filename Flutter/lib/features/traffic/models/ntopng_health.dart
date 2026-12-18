import '../utils/format.dart';

class NtopngHealth {
  final bool reachable;
  final bool authenticated;
  final String status;
  final int? interfaceId;
  final String? interfaceName;
  final String? message;
  final DateTime? checkedAtUtc;

  const NtopngHealth({
    required this.reachable,
    required this.authenticated,
    required this.status,
    this.interfaceId,
    this.interfaceName,
    this.message,
    this.checkedAtUtc,
  });

  factory NtopngHealth.fromJson(Map<String, dynamic> j) => NtopngHealth(
    reachable: j['reachable'] == true,
    authenticated: j['authenticated'] == true,
    status: asString(j['status']) ?? 'unknown',
    interfaceId: asInt(j['interfaceId']),
    interfaceName: asString(j['interfaceName']),
    message: asString(j['message']),
    checkedAtUtc: parseTime(j['checkedAtUtc']),
  );
}
