using NetSentinel.API.Models.Enums;
using NetSentinel.API.Services;

namespace NetSentinel.API.Tests;

public sealed class AlertRiskScorerTests
{
    private static readonly DateTimeOffset Now =
        new(2026, 10, 21, 12, 0, 0, TimeSpan.Zero);

    [Fact]
    public void Critical_new_recent_alert_scores_higher_than_low_old_alert()
    {
        var critical = AlertRiskScorer.Assess(
            AlertSeverity.Critical,
            AlertStatus.New,
            "alert",
            3389,
            Now.AddMinutes(-5),
            Now);

        var low = AlertRiskScorer.Assess(
            AlertSeverity.Low,
            AlertStatus.Resolved,
            "alert",
            8080,
            Now.AddDays(-10),
            Now);

        Assert.True(critical.Score > low.Score);
        Assert.Equal("Critical", critical.Level);
        Assert.NotEmpty(critical.Factors);
    }

    [Fact]
    public void False_positive_reduces_risk_but_never_below_zero()
    {
        var newAlert = AlertRiskScorer.Assess(
            AlertSeverity.Low,
            AlertStatus.New,
            "alert",
            null,
            Now.AddDays(-30),
            Now);

        var falsePositive = AlertRiskScorer.Assess(
            AlertSeverity.Low,
            AlertStatus.FalsePositive,
            "alert",
            null,
            Now.AddDays(-30),
            Now);

        Assert.True(falsePositive.Score < newAlert.Score);
        Assert.InRange(falsePositive.Score, 0, 100);
    }

    [Fact]
    public void Result_is_deterministic_for_the_same_evidence()
    {
        var first = AlertRiskScorer.Assess(
            AlertSeverity.High,
            AlertStatus.Investigating,
            "drop",
            445,
            Now.AddHours(-2),
            Now);

        var second = AlertRiskScorer.Assess(
            AlertSeverity.High,
            AlertStatus.Investigating,
            "drop",
            445,
            Now.AddHours(-2),
            Now);

        Assert.Equal(first.Score, second.Score);
        Assert.Equal(first.Level, second.Level);
        Assert.Equal(first.Factors, second.Factors);
    }

    [Fact]
    public void Score_is_clamped_to_one_hundred()
    {
        var result = AlertRiskScorer.Assess(
            AlertSeverity.Critical,
            AlertStatus.New,
            "drop",
            3389,
            Now,
            Now);

        Assert.InRange(result.Score, 0, 100);
    }
}
