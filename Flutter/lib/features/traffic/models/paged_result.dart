import '../utils/format.dart';

class PagedResult<T> {
  final List<T> items;
  final int page;
  final int pageSize;
  final int? totalCount;
  final bool hasMore;

  const PagedResult({
    required this.items,
    required this.page,
    required this.pageSize,
    this.totalCount,
    required this.hasMore,
  });

  factory PagedResult.fromJson(
    Map<String, dynamic> j,
    T Function(Map<String, dynamic>) parse,
  ) {
    final raw = j['items'];
    final items = <T>[];
    if (raw is List) {
      for (final e in raw) {
        if (e is Map<String, dynamic>) items.add(parse(e));
      }
    }
    return PagedResult(
      items: items,
      page: asInt(j['page']) ?? 1,
      pageSize: asInt(j['pageSize']) ?? items.length,
      totalCount: asInt(j['totalCount']),
      hasMore: j['hasMore'] == true,
    );
  }
}
