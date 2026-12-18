using Microsoft.EntityFrameworkCore;
using NetSentinel.API.Data;
using NetSentinel.API.DTOs.AuditLogs;
using NetSentinel.API.Models.Entities;
using NetSentinel.API.Models.Enums;
using NetSentinel.API.Services;
using NetSentinel.API.Services.Interfaces;

namespace NetSentinel.API.Tests;

public sealed class IncidentCorrelationTests
{
    [Fact]
    public async Task Correlation_uses_exact_evidence_and_transparent_risk_factors()
    {
        var options = new DbContextOptionsBuilder<NetSentinelDbContext>()
            .UseInMemoryDatabase($"correlation-{Guid.NewGuid():N}")
            .Options;

        await using var db = new NetSentinelDbContext(options);
        var occurredAt = new DateTimeOffset(
            2026,
            10,
            21,
            10,
            0,
            0,
            TimeSpan.Zero);

        var primaryAlert = new Alert
        {
            OccurredAt = occurredAt,
            SourceIp = "192.0.2.10",
            DestinationIp = "198.51.100.20",
            DestinationPort = 445,
            Protocol = ProtocolType.TCP,
            SnortRule = "1:1000001:1",
            Action = "alert",
            Message = "Synthetic primary alert",
            Severity = AlertSeverity.High,
            Status = AlertStatus.New,
            CreatedAt = occurredAt
        };

        var relatedAlert = new Alert
        {
            OccurredAt = occurredAt.AddMinutes(5),
            SourceIp = "192.0.2.10",
            DestinationIp = "198.51.100.21",
            Protocol = ProtocolType.TCP,
            SnortRule = "1:1000001:1",
            Action = "alert",
            Message = "Synthetic related alert",
            Severity = AlertSeverity.Critical,
            Status = AlertStatus.New,
            CreatedAt = occurredAt.AddMinutes(5)
        };

        var unrelatedAlert = new Alert
        {
            OccurredAt = occurredAt.AddHours(3),
            SourceIp = "203.0.113.99",
            DestinationIp = "198.51.100.20",
            Protocol = ProtocolType.TCP,
            SnortRule = "1:1000002:1",
            Action = "alert",
            Message = "Synthetic unrelated alert",
            Severity = AlertSeverity.Low,
            Status = AlertStatus.New,
            CreatedAt = occurredAt.AddHours(3)
        };

        db.Alerts.AddRange(primaryAlert, relatedAlert, unrelatedAlert);
        db.Devices.Add(new Device
        {
            Name = "Authorized test host",
            IpAddress = "192.0.2.10",
            Hostname = "test-host",
            Status = DeviceStatus.Online,
            CreatedAt = occurredAt
        });

        var incident = new Incident
        {
            Alert = primaryAlert,
            SourceIp = "192.0.2.10",
            Status = IncidentStatus.InProgress,
            Description = "Synthetic correlation fixture",
            CreatedAt = occurredAt
        };
        db.Incidents.Add(incident);
        await db.SaveChangesAsync();

        db.BlockedIps.Add(new BlockedIp
        {
            IpAddress = "192.0.2.10",
            IncidentId = incident.Id,
            Status = BlockActionStatus.Blocked,
            Reason = "Synthetic verified block fixture",
            BlockedAt = occurredAt.AddMinutes(10),
            CreatedAt = occurredAt.AddMinutes(10)
        });
        await db.SaveChangesAsync();

        var service = new IncidentService(db, new NoopAuditLogService());
        var correlation = await service.GetCorrelationAsync(incident.Id);

        var related = Assert.Single(correlation.RelatedAlerts);
        Assert.Equal(relatedAlert.Id, related.Id);
        Assert.Contains(
            related.RelationshipReasons,
            reason => reason.Contains("source IP", StringComparison.OrdinalIgnoreCase));
        Assert.DoesNotContain(
            correlation.RelatedAlerts,
            alert => alert.Id == unrelatedAlert.Id);

        var device = Assert.Single(correlation.RelatedDevices);
        Assert.Equal("192.0.2.10", device.IpAddress);
        Assert.Contains("Exact source IP", device.MatchReason);

        var block = Assert.Single(correlation.BlockedIps);
        Assert.Equal("Blocked", block.Status);
        Assert.NotEmpty(correlation.RiskFactors);
        Assert.Contains(
            correlation.Evidence,
            item => item.Contains("related alert", StringComparison.OrdinalIgnoreCase));
    }

    private sealed class NoopAuditLogService : IAuditLogService
    {
        public Task LogAsync(
            int? userId,
            string action,
            string entityName,
            string? entityId = null,
            string? description = null,
            string? ipAddress = null) =>
            Task.CompletedTask;

        public Task<List<AuditLogResponse>> GetAllAsync() =>
            Task.FromResult(new List<AuditLogResponse>());

        public Task<List<AuditLogResponse>> GetByUserIdAsync(int userId) =>
            Task.FromResult(new List<AuditLogResponse>());
    }
}
