using NetSentinel.API.Models.Enums;

namespace NetSentinel.API.Services;

public sealed record AlertRiskAssessment(
    int Score,
    string Level,
    IReadOnlyList<string> Factors);

/// <summary>
/// Deterministic, explainable alert risk scoring. This is intentionally not a
/// probability and does not claim compromise. It combines evidence that is
/// already stored on the alert: severity, workflow status, observed response
/// action, destination service exposure, and recency.
/// </summary>
public static class AlertRiskScorer
{
    private static readonly HashSet<int> HighExposurePorts =
    [
        22, 23, 135, 139, 445, 1433, 3306, 3389, 5432, 5900, 6379, 9200
    ];

    public static AlertRiskAssessment Assess(
        AlertSeverity severity,
        AlertStatus status,
        string? action,
        int? destinationPort,
        DateTimeOffset occurredAt,
        DateTimeOffset? now = null)
    {
        var factors = new List<string>();
        var currentTime = now ?? DateTimeOffset.UtcNow;

        var severityPoints = severity switch
        {
            AlertSeverity.Critical => 75,
            AlertSeverity.High => 55,
            AlertSeverity.Medium => 35,
            AlertSeverity.Low => 15,
            _ => 5
        };
        factors.Add($"Severity {severity} contributes {severityPoints}");

        var statusPoints = status switch
        {
            AlertStatus.New => 10,
            AlertStatus.Acknowledged => 3,
            AlertStatus.Investigating => 8,
            AlertStatus.Resolved => -15,
            AlertStatus.FalsePositive => -35,
            _ => 0
        };
        if (statusPoints != 0)
        {
            factors.Add($"Status {status} adjusts risk by {statusPoints:+0;-0;0}");
        }

        var actionPoints = 0;
        var normalizedAction = action?.Trim().ToLowerInvariant() ?? string.Empty;
        if (normalizedAction is "block" or "drop" or "deny" or "reject")
        {
            // A defensive action was observed. Keep the observation visible but
            // do not treat it as proof that a host firewall enforced anything.
            actionPoints = 5;
            factors.Add("Snort reported a defensive action (+5)");
        }

        var portPoints = 0;
        if (destinationPort.HasValue &&
            HighExposurePorts.Contains(destinationPort.Value))
        {
            portPoints = 5;
            factors.Add(
                $"Destination port {destinationPort.Value} is a commonly exposed service (+5)");
        }

        var age = currentTime - occurredAt;
        var recencyPoints = 0;
        if (age <= TimeSpan.FromHours(1))
        {
            recencyPoints = 10;
            factors.Add("Observed within the last hour (+10)");
        }
        else if (age <= TimeSpan.FromHours(24))
        {
            recencyPoints = 5;
            factors.Add("Observed within the last 24 hours (+5)");
        }
        else if (age > TimeSpan.FromDays(7))
        {
            factors.Add("Older than seven days (no recency points)");
        }

        var score = Math.Clamp(
            severityPoints + statusPoints + actionPoints + portPoints + recencyPoints,
            0,
            100);

        var level = score switch
        {
            >= 80 => "Critical",
            >= 60 => "High",
            >= 35 => "Medium",
            >= 15 => "Low",
            _ => "Minimal"
        };

        factors.Add($"Final deterministic score {score}/100 ({level})");

        return new AlertRiskAssessment(score, level, factors);
    }
}
