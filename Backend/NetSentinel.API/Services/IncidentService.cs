using Microsoft.EntityFrameworkCore;
using NetSentinel.API.Data;
using NetSentinel.API.DTOs.Incidents;
using NetSentinel.API.Models.Entities;
using NetSentinel.API.Models.Enums;
using NetSentinel.API.Services.Interfaces;

namespace NetSentinel.API.Services;

public class IncidentService : IIncidentService
{
    private readonly NetSentinelDbContext _dbContext;
    private readonly IAuditLogService _auditLogService;

    public IncidentService(
        NetSentinelDbContext dbContext,
        IAuditLogService auditLogService)
    {
        _dbContext = dbContext;
        _auditLogService = auditLogService;
    }

    public async Task<IncidentResponse> CreateAsync(
        CreateIncidentRequest request,
        int? userId)
    {
        var alert = await _dbContext.Alerts
            .FirstOrDefaultAsync(
                x => x.Id == request.AlertId);

        if (alert == null)
        {
            throw new KeyNotFoundException(
                "Alert not found.");
        }

        var existingIncident =
            await _dbContext.Incidents
                .FirstOrDefaultAsync(
                    x => x.AlertId == request.AlertId);

        if (existingIncident != null)
        {
            throw new InvalidOperationException(
                "An incident already exists for this alert.");
        }

        var incident = new Incident
        {
            AlertId = alert.Id,
            SourceIp = alert.SourceIp,
            Description = request.Description,
            Status = IncidentStatus.Open,
            CreatedAt = DateTimeOffset.UtcNow
        };

        _dbContext.Incidents.Add(incident);

        await _dbContext.SaveChangesAsync();

        await _auditLogService.LogAsync(
            userId,
            "CreateIncident",
            "Incident",
            incident.Id.ToString(),
            $"Incident created for Alert #{alert.Id}.",
            null);

        return await BuildResponseAsync(incident.Id);
    }

    public async Task<List<IncidentResponse>> GetAllAsync()
    {
        return await _dbContext.Incidents
            .AsNoTracking()
            .Include(x => x.AssignedToUser)
            .OrderByDescending(x => x.CreatedAt)
            .Select(x => new IncidentResponse
            {
                Id = x.Id,
                AlertId = x.AlertId,
                SourceIp = x.SourceIp,
                Status = x.Status.ToString(),
                Description = x.Description,
                AssignedToUserId = x.AssignedToUserId,
                AssignedToUserName =
                    x.AssignedToUser == null
                        ? null
                        : x.AssignedToUser.DisplayName
                          ?? x.AssignedToUser.Email,
                CreatedAt = x.CreatedAt,
                UpdatedAt = x.UpdatedAt,
                ResolvedAt = x.ResolvedAt
            })
            .ToListAsync();
    }

    public async Task<IncidentResponse?> GetByIdAsync(
        int id)
    {
        return await _dbContext.Incidents
            .AsNoTracking()
            .Include(x => x.AssignedToUser)
            .Where(x => x.Id == id)
            .Select(x => new IncidentResponse
            {
                Id = x.Id,
                AlertId = x.AlertId,
                SourceIp = x.SourceIp,
                Status = x.Status.ToString(),
                Description = x.Description,
                AssignedToUserId = x.AssignedToUserId,
                AssignedToUserName =
                    x.AssignedToUser == null
                        ? null
                        : x.AssignedToUser.DisplayName
                          ?? x.AssignedToUser.Email,
                CreatedAt = x.CreatedAt,
                UpdatedAt = x.UpdatedAt,
                ResolvedAt = x.ResolvedAt
            })
            .FirstOrDefaultAsync();
    }

    public async Task<IncidentCorrelationResponse> GetCorrelationAsync(
        int id)
    {
        var incident = await _dbContext.Incidents
            .AsNoTracking()
            .Include(x => x.Alert)
            .FirstOrDefaultAsync(x => x.Id == id);

        if (incident == null)
        {
            throw new KeyNotFoundException(
                "Incident not found.");
        }

        var alert = incident.Alert;
        var now = DateTimeOffset.UtcNow;
        var windowStart = alert.OccurredAt.AddMinutes(-30);
        var windowEnd = alert.OccurredAt.AddMinutes(30);

        var relatedAlerts = await _dbContext.Alerts
            .AsNoTracking()
            .Where(x =>
                x.Id != alert.Id &&
                x.OccurredAt >= windowStart &&
                x.OccurredAt <= windowEnd &&
                (x.SourceIp == incident.SourceIp ||
                 x.DestinationIp == incident.SourceIp ||
                 x.DestinationIp == alert.DestinationIp))
            .OrderByDescending(x => x.OccurredAt)
            .Take(25)
            .ToListAsync();

        var mappedRelatedAlerts = relatedAlerts
            .Select(related =>
            {
                var risk = AlertResponseMapper.Map(related, now);
                var reasons = new List<string>
                {
                    "Occurred within 30 minutes of the linked alert"
                };

                if (related.SourceIp == incident.SourceIp)
                {
                    reasons.Add("Shares the incident source IP");
                }
                else if (related.DestinationIp == incident.SourceIp)
                {
                    reasons.Add("Targets the incident source IP");
                }

                if (!string.IsNullOrWhiteSpace(alert.DestinationIp) &&
                    related.DestinationIp == alert.DestinationIp)
                {
                    reasons.Add("Shares the linked alert destination IP");
                }

                if (!string.IsNullOrWhiteSpace(alert.SnortRule) &&
                    related.SnortRule == alert.SnortRule)
                {
                    reasons.Add("Uses the same Snort rule identifier");
                }

                return new CorrelatedAlertResponse
                {
                    Id = related.Id,
                    OccurredAt = related.OccurredAt,
                    SourceIp = related.SourceIp,
                    DestinationIp = related.DestinationIp,
                    SnortRule = related.SnortRule,
                    Message = related.Message,
                    Severity = related.Severity.ToString(),
                    Status = related.Status.ToString(),
                    RiskScore = risk.RiskScore,
                    RiskLevel = risk.RiskLevel,
                    RelationshipReasons = reasons
                };
            })
            .ToList();

        var relatedIps = new[]
        {
            incident.SourceIp,
            alert.DestinationIp
        }
        .Where(ip => !string.IsNullOrWhiteSpace(ip))
        .Distinct(StringComparer.OrdinalIgnoreCase)
        .ToArray();

        var devices = relatedIps.Length == 0
            ? new List<Models.Entities.Device>()
            : await _dbContext.Devices
                .AsNoTracking()
                .Where(x => relatedIps.Contains(x.IpAddress))
                .Take(10)
                .ToListAsync();

        var mappedDevices = devices
            .Select(device =>
            {
                var matches = new List<string>();
                if (device.IpAddress == incident.SourceIp)
                {
                    matches.Add("Exact source IP match");
                }
                if (!string.IsNullOrWhiteSpace(alert.DestinationIp) &&
                    device.IpAddress == alert.DestinationIp)
                {
                    matches.Add("Exact destination IP match");
                }

                return new CorrelatedDeviceResponse
                {
                    Id = device.Id,
                    Name = device.Name,
                    IpAddress = device.IpAddress,
                    MacAddress = device.MacAddress,
                    Hostname = device.Hostname,
                    Status = device.Status.ToString(),
                    LastSeen = device.LastSeen,
                    MatchReason = string.Join("; ", matches)
                };
            })
            .ToList();

        var blocks = await _dbContext.BlockedIps
            .AsNoTracking()
            .Where(x => x.IncidentId == incident.Id)
            .OrderByDescending(x => x.CreatedAt)
            .ToListAsync();

        var mappedBlocks = blocks
            .Select(block => new CorrelatedBlockedIpResponse
            {
                Id = block.Id,
                IpAddress = block.IpAddress,
                Status = block.Status.ToString(),
                Reason = block.Reason,
                CreatedAt = block.CreatedAt,
                BlockedAt = block.BlockedAt,
                UnblockedAt = block.UnblockedAt
            })
            .ToList();

        var alertRisk = AlertRiskScorer.Assess(
            alert.Severity,
            alert.Status,
            alert.Action,
            alert.DestinationPort,
            alert.OccurredAt,
            now);

        var relatedHighSeverityCount = relatedAlerts.Count(x =>
            x.Severity is AlertSeverity.High or AlertSeverity.Critical);
        var verifiedActiveBlocks = blocks.Count(x =>
            x.Status == BlockActionStatus.Blocked);

        var incidentRisk = IncidentRiskScorer.Assess(
            alertRisk.Score,
            relatedAlerts.Count,
            relatedHighSeverityCount,
            incident.Status,
            verifiedActiveBlocks);

        var evidence = new List<string>
        {
            $"Incident #{incident.Id} is linked to Alert #{alert.Id}."
        };

        if (relatedAlerts.Count > 0)
        {
            evidence.Add(
                $"{relatedAlerts.Count} related alert(s) share an endpoint within 30 minutes of the linked alert.");
        }
        else
        {
            evidence.Add(
                "No additional alerts share an endpoint within the 30-minute correlation window.");
        }

        if (relatedHighSeverityCount > 0)
        {
            evidence.Add(
                $"{relatedHighSeverityCount} of the related alerts are High or Critical.");
        }

        if (mappedDevices.Count > 0)
        {
            evidence.Add(
                $"{mappedDevices.Count} managed device record(s) match an exact IP address.");
        }
        else
        {
            evidence.Add(
                "No managed device record matches the incident endpoints exactly.");
        }

        if (blocks.Count > 0)
        {
            evidence.Add(
                $"{blocks.Count} block record(s) exist; {verifiedActiveBlocks} are recorded as verified active blocks.");
        }
        else
        {
            evidence.Add(
                "No block action is recorded for this incident.");
        }

        return new IncidentCorrelationResponse
        {
            IncidentId = incident.Id,
            AlertId = alert.Id,
            SourceIp = incident.SourceIp,
            IncidentStatus = incident.Status.ToString(),
            RiskScore = incidentRisk.Score,
            RiskLevel = incidentRisk.Level,
            RiskFactors = incidentRisk.Factors.ToList(),
            RelatedAlerts = mappedRelatedAlerts,
            RelatedDevices = mappedDevices,
            BlockedIps = mappedBlocks,
            Evidence = evidence,
            GeneratedAtUtc = now
        };
    }

    public async Task<IncidentResponse> UpdateStatusAsync(
        int id,
        UpdateIncidentStatusRequest request,
        int? userId)
    {
        var incident =
            await _dbContext.Incidents
                .FirstOrDefaultAsync(
                    x => x.Id == id);

        if (incident == null)
        {
            throw new KeyNotFoundException(
                "Incident not found.");
        }

        ValidateStatusTransition(
            incident.Status,
            request.Status);

        var oldStatus = incident.Status;

        incident.Status = request.Status;
        incident.UpdatedAt = DateTimeOffset.UtcNow;

        if (request.Status == IncidentStatus.Resolved ||
            request.Status == IncidentStatus.Closed)
        {
            incident.ResolvedAt =
                DateTimeOffset.UtcNow;
        }

        await _dbContext.SaveChangesAsync();

        await _auditLogService.LogAsync(
            userId,
            "UpdateIncidentStatus",
            "Incident",
            incident.Id.ToString(),
            $"Status changed from {oldStatus} to {request.Status}.",
            null);

        return await BuildResponseAsync(
            incident.Id);
    }

    public async Task<IncidentResponse> AssignAsync(
        int id,
        AssignIncidentRequest request,
        int? userId)
    {
        var incident =
            await _dbContext.Incidents
                .FirstOrDefaultAsync(
                    x => x.Id == id);

        if (incident == null)
        {
            throw new KeyNotFoundException(
                "Incident not found.");
        }

        var assignedUser =
            await _dbContext.Users
                .FirstOrDefaultAsync(
                    x => x.Id == request.UserId);

        if (assignedUser == null)
        {
            throw new KeyNotFoundException(
                "User not found.");
        }

        if (!assignedUser.IsActive)
        {
            throw new InvalidOperationException(
                "The selected user is inactive.");
        }

        var previousAssignedUserId =
            incident.AssignedToUserId;

        incident.AssignedToUserId =
            assignedUser.Id;

        incident.UpdatedAt =
            DateTimeOffset.UtcNow;

        if (incident.Status == IncidentStatus.Open)
        {
            incident.Status =
                IncidentStatus.InProgress;
        }

        await _dbContext.SaveChangesAsync();

        await _auditLogService.LogAsync(
            userId,
            "AssignIncident",
            "Incident",
            incident.Id.ToString(),
            $"Incident assigned to User #{assignedUser.Id}. " +
            $"Previous assigned user: " +
            $"{previousAssignedUserId?.ToString() ?? "None"}.",
            null);

        return await BuildResponseAsync(
            incident.Id);
    }

    private async Task<IncidentResponse> BuildResponseAsync(
        int id)
    {
        var result =
            await GetByIdAsync(id);

        return result!;
    }

    private static void ValidateStatusTransition(
        IncidentStatus current,
        IncidentStatus next)
    {
        if (current == next)
        {
            return;
        }

        var valid = current switch
        {
            IncidentStatus.Open =>
                next == IncidentStatus.InProgress,

            IncidentStatus.InProgress =>
                next == IncidentStatus.Contained,

            IncidentStatus.Contained =>
                next == IncidentStatus.Resolved,

            IncidentStatus.Resolved =>
                next == IncidentStatus.Closed,

            IncidentStatus.Closed =>
                false,

            _ => false
        };

        if (!valid)
        {
            throw new InvalidOperationException(
                $"Invalid incident status transition: " +
                $"{current} -> {next}.");
        }
    }
}