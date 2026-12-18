using NetSentinel.API.Models.Enums;

namespace NetSentinel.API.Services;

public sealed record IncidentRiskAssessment(
    int Score,
    string Level,
    IReadOnlyList<string> Factors);

/// <summary>
/// Corroborates an alert risk score with the incident workflow and related
/// records. Every point is derived from stored evidence and remains
/// deterministic for the same inputs.
/// </summary>
public static class IncidentRiskScorer
{
    public static IncidentRiskAssessment Assess(
        int alertRiskScore,
        int relatedAlertCount,
        int relatedHighSeverityCount,
        IncidentStatus status,
        int verifiedActiveBlocks)
    {
        var factors = new List<string>
        {
            $"Linked alert risk contributes {Math.Clamp(alertRiskScore, 0, 100)}"
        };

        var relatedPoints = Math.Min(relatedAlertCount * 2, 10);
        if (relatedPoints > 0)
        {
            factors.Add(
                $"Correlated alerts within the time window add {relatedPoints} ({relatedAlertCount} related)");
        }

        var severityPoints = Math.Min(relatedHighSeverityCount * 3, 9);
        if (severityPoints > 0)
        {
            factors.Add(
                $"High or critical correlated alerts add {severityPoints}");
        }

        var workflowPoints = status switch
        {
            IncidentStatus.Open => 5,
            IncidentStatus.InProgress => 3,
            IncidentStatus.Contained => 0,
            IncidentStatus.Resolved => -10,
            IncidentStatus.Closed => -15,
            _ => 0
        };
        if (workflowPoints != 0)
        {
            factors.Add($"Incident status {status} adjusts risk by {workflowPoints:+0;-0;0}");
        }

        var mitigationPoints = verifiedActiveBlocks > 0 ? -5 : 0;
        if (mitigationPoints != 0)
        {
            factors.Add("A verified active block is recorded (-5)");
        }

        var score = Math.Clamp(
            alertRiskScore + relatedPoints + severityPoints + workflowPoints + mitigationPoints,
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

        factors.Add($"Final correlated score {score}/100 ({level})");

        return new IncidentRiskAssessment(score, level, factors);
    }
}
