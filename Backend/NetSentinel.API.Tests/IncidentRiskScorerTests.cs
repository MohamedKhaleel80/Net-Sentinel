using NetSentinel.API.Models.Enums;
using NetSentinel.API.Services;

namespace NetSentinel.API.Tests;

public sealed class IncidentRiskScorerTests
{
    [Fact]
    public void Correlated_high_severity_alerts_raise_the_score()
    {
        var baseline = IncidentRiskScorer.Assess(
            alertRiskScore: 40,
            relatedAlertCount: 0,
            relatedHighSeverityCount: 0,
            IncidentStatus.Open,
            verifiedActiveBlocks: 0);

        var corroborated = IncidentRiskScorer.Assess(
            alertRiskScore: 40,
            relatedAlertCount: 5,
            relatedHighSeverityCount: 3,
            IncidentStatus.Open,
            verifiedActiveBlocks: 0);

        Assert.True(corroborated.Score > baseline.Score);
        Assert.Contains(
            corroborated.Factors,
            factor => factor.Contains("Correlated", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public void Verified_block_and_resolution_reduce_the_score()
    {
        var open = IncidentRiskScorer.Assess(
            60,
            2,
            1,
            IncidentStatus.Open,
            verifiedActiveBlocks: 0);

        var mitigated = IncidentRiskScorer.Assess(
            60,
            2,
            1,
            IncidentStatus.Resolved,
            verifiedActiveBlocks: 1);

        Assert.True(mitigated.Score < open.Score);
        Assert.Contains(
            mitigated.Factors,
            factor => factor.Contains("verified active block", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public void Final_score_is_bounded()
    {
        var result = IncidentRiskScorer.Assess(
            100,
            100,
            100,
            IncidentStatus.Open,
            verifiedActiveBlocks: 0);

        Assert.Equal(100, result.Score);
    }
}
