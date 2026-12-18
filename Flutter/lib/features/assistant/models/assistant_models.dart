class AssistantCapabilities {
  const AssistantCapabilities({
    required this.configured,
    required this.message,
    required this.dataNotice,
    this.provider,
    this.model,
    this.tools = const [],
    this.maxQuestionLength = 2000,
  });

  factory AssistantCapabilities.fromJson(Map<String, dynamic> json) {
    final tools = json['tools'];
    return AssistantCapabilities(
      configured: json['configured'] as bool? ?? false,
      provider: json['provider'] as String?,
      model: json['model'] as String?,
      message: json['message'] as String? ?? '',
      dataNotice: json['dataNotice'] as String? ?? '',
      maxQuestionLength: (json['maxQuestionLength'] as num?)?.toInt() ?? 2000,
      tools: tools is List
          ? tools.whereType<String>().toList(growable: false)
          : const [],
    );
  }

  final bool configured;
  final String? provider;
  final String? model;
  final String message;
  final String dataNotice;
  final List<String> tools;
  final int maxQuestionLength;
}

class AssistantTurn {
  const AssistantTurn({required this.role, required this.content});

  final String role;
  final String content;

  Map<String, dynamic> toJson() => {'role': role, 'content': content};
}

class AssistantAnswer {
  const AssistantAnswer({
    required this.answer,
    required this.provider,
    required this.model,
    this.toolsUsed = const [],
    this.answeredAtUtc,
  });

  factory AssistantAnswer.fromJson(Map<String, dynamic> json) {
    final tools = json['toolsUsed'];
    return AssistantAnswer(
      answer: json['answer'] as String? ?? '',
      provider: json['provider'] as String? ?? '',
      model: json['model'] as String? ?? '',
      toolsUsed: tools is List
          ? tools.whereType<String>().toList(growable: false)
          : const [],
      answeredAtUtc: DateTime.tryParse(
        json['answeredAtUtc'] as String? ?? '',
      )?.toLocal(),
    );
  }

  final String answer;
  final String provider;
  final String model;
  final List<String> toolsUsed;
  final DateTime? answeredAtUtc;
}
