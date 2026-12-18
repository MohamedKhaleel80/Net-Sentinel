using NetSentinel.API.DTOs.Alerts;
using NetSentinel.API.Models.Entities;

namespace NetSentinel.API.Services;

public static class AlertResponseMapper
{
    public static AlertResponse Map(
        Alert alert,
        DateTimeOffset? now = null)
    {
        var risk = AlertRiskScorer.Assess(
            alert.Severity,
            alert.Status,
            alert.Action,
            alert.DestinationPort,
            alert.OccurredAt,
            now);

        return new AlertResponse
        {
            Id = alert.Id,
            OccurredAt = alert.OccurredAt,
            PacketNumber = alert.PacketNumber,
            Protocol = alert.Protocol.ToString(),
            SourceIp = alert.SourceIp,
            SourcePort = alert.SourcePort,
            DestinationIp = alert.DestinationIp,
            DestinationPort = alert.DestinationPort,
            SnortRule = alert.SnortRule,
            Action = alert.Action,
            Message = alert.Message,
            Severity = alert.Severity.ToString(),
            Status = alert.Status.ToString(),
            CreatedAt = alert.CreatedAt,
            SensorId = alert.Sensor?.SensorId,
            SensorName = alert.Sensor?.Name,
            Engine = alert.Engine,
            EngineVersion = alert.EngineVersion,
            RuleId = alert.SignatureId,
            Category = alert.Category,
            CommunityId = alert.CommunityId,
            FlowId = alert.FlowId,
            ApplicationProtocol = alert.ApplicationProtocol,
            IngestedAt = alert.IngestedAt,
            IsNew = alert.Status == NetSentinel.API.Models.Enums.AlertStatus.New,
            RiskScore = risk.Score,
            RiskLevel = risk.Level,
            RiskFactors = risk.Factors.ToList()
        };
    }
}
