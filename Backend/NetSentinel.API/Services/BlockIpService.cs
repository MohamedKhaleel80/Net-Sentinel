using System.Collections.Concurrent;
using System.Text.RegularExpressions;
using Microsoft.EntityFrameworkCore;
using NetSentinel.API.Data;
using NetSentinel.API.DTOs.BlockedIps;
using NetSentinel.API.Models.Entities;
using NetSentinel.API.Models.Enums;
using NetSentinel.API.Services.Firewall;
using NetSentinel.API.Services.Interfaces;

namespace NetSentinel.API.Services;

/// <summary>
/// Owns the application-side block lifecycle. An application record is only
/// presented as enforced when the OS firewall result was verified. Detailed
/// operation history is derived from the existing audit log so this change
/// does not require a database migration.
/// </summary>
public class BlockIpService : IBlockIpService
{
    private const string EntityName = "BlockedIp";
    private const string ActionBlock = "BlockIp";
    private const string ActionBlockFailed = "BlockIpFailed";
    private const string ActionBlockRetry = "BlockIpRetry";
    private const string ActionBlockRetryFailed = "BlockIpRetryFailed";
    private const string ActionUnblock = "UnblockIp";
    private const string ActionUnblockFailed = "UnblockIpFailed";

    private static readonly Regex FirewallOutcomePattern = new(
        @"OS firewall outcome:\s*(?<outcome>[A-Za-z]+)",
        RegexOptions.Compiled | RegexOptions.CultureInvariant);

    // Serializes block, retry, and unblock operations for the same normalized
    // IP inside this API process. The OS firewall operation is idempotent and
    // every success still requires read-back; this prevents duplicate records
    // and duplicate simultaneous OS operations from normal API requests.
    private static readonly ConcurrentDictionary<string, SemaphoreSlim>
        IpOperationLocks = new(StringComparer.Ordinal);

    private readonly NetSentinelDbContext _dbContext;
    private readonly IFirewallService _firewallService;
    private readonly IAuditLogService _auditLogService;

    public BlockIpService(
        NetSentinelDbContext dbContext,
        IFirewallService firewallService,
        IAuditLogService auditLogService)
    {
        _dbContext = dbContext;
        _firewallService = firewallService;
        _auditLogService = auditLogService;
    }

    public async Task<BlockedIpResponse> BlockAsync(
        int incidentId,
        BlockIpRequest request,
        int? requestedByUserId)
    {
        var incident = await _dbContext.Incidents
            .FirstOrDefaultAsync(x => x.Id == incidentId);

        if (incident == null)
        {
            throw new KeyNotFoundException("Incident not found.");
        }

        if (string.IsNullOrWhiteSpace(incident.SourceIp))
        {
            throw new ArgumentException(
                "The incident does not contain a valid source IP.");
        }

        if (!FirewallTarget.TryNormalize(
                incident.SourceIp,
                out var target,
                out var validationError))
        {
            throw new ArgumentException(validationError);
        }

        if (incident.Status == IncidentStatus.Closed)
        {
            throw new InvalidOperationException(
                "Cannot block an IP for a closed incident.");
        }

        var gate = LockFor(target!.Canonical);
        await gate.WaitAsync();
        try
        {
            // Re-check inside the per-IP gate so two requests cannot both
            // create a pending record before either reaches the firewall.
            var existingBlock = await _dbContext.BlockedIps
                .FirstOrDefaultAsync(
                    x => x.IpAddress == target.Canonical &&
                        (x.Status == BlockActionStatus.Pending ||
                         x.Status == BlockActionStatus.Blocked));

            if (existingBlock != null)
            {
                throw new InvalidOperationException(
                    existingBlock.IncidentId == incidentId
                        ? "This incident already has an active block action."
                        : $"IP address {target.Canonical} already has an active block action for Incident #{existingBlock.IncidentId}.");
            }

            var blockedIp = new BlockedIp
            {
                IpAddress = target.Canonical,
                IncidentId = incident.Id,
                Status = BlockActionStatus.Pending,
                Reason = request.Reason,
                RequestedByUserId = requestedByUserId,
                CreatedAt = DateTimeOffset.UtcNow
            };

            _dbContext.BlockedIps.Add(blockedIp);
            await _dbContext.SaveChangesAsync();

            FirewallEnforcementResult enforcement;
            try
            {
                enforcement = await _firewallService.BlockIpAsync(
                    blockedIp.IpAddress);
            }
            catch (Exception)
            {
                var failure = new FirewallEnforcementResult(
                    FirewallEnforcementOutcome.Failed,
                    "The OS firewall operation did not return a verified result.");
                await PersistBlockFailureAsync(blockedIp);
                await WriteAuditAsync(
                    requestedByUserId,
                    ActionBlockFailed,
                    blockedIp,
                    failure,
                    incident.Id);
                throw new FirewallEnforcementException(
                    failure.Outcome,
                    failure.Message,
                    blockedIp.Id,
                    BuildResponse(
                        blockedIp,
                        operationAction: ActionBlockFailed,
                        operationOutcome: failure.Outcome,
                        operationMessage: failure.Message,
                        operationVerified: false));
            }

            if (enforcement.IsVerified)
            {
                blockedIp.Status = BlockActionStatus.Blocked;
                blockedIp.BlockedAt = DateTimeOffset.UtcNow;
                incident.Status = IncidentStatus.Contained;
                incident.UpdatedAt = DateTimeOffset.UtcNow;
                await _dbContext.SaveChangesAsync();

                await WriteAuditAsync(
                    requestedByUserId,
                    ActionBlock,
                    blockedIp,
                    enforcement,
                    incident.Id);
            }
            else
            {
                await PersistBlockFailureAsync(blockedIp);
                await WriteAuditAsync(
                    requestedByUserId,
                    ActionBlockFailed,
                    blockedIp,
                    enforcement,
                    incident.Id);
            }

            var response = BuildResponse(
                blockedIp,
                operationAction: enforcement.IsVerified
                    ? ActionBlock
                    : ActionBlockFailed,
                operationOutcome: enforcement.Outcome,
                operationMessage: enforcement.Message,
                operationVerified: enforcement.IsVerified);

            if (!enforcement.IsVerified)
            {
                throw new FirewallEnforcementException(
                    enforcement.Outcome,
                    enforcement.Message,
                    blockedIp.Id,
                    response);
            }

            return response;
        }
        finally
        {
            gate.Release();
        }
    }

    public async Task<BlockedIpResponse> RetryBlockAsync(
        int blockedIpId,
        int? requestedByUserId)
    {
        var record = await _dbContext.BlockedIps
            .FirstOrDefaultAsync(x => x.Id == blockedIpId);

        if (record == null)
        {
            throw new KeyNotFoundException("Blocked IP record not found.");
        }

        if (!FirewallTarget.TryNormalize(
                record.IpAddress,
                out var target,
                out var validationError))
        {
            throw new ArgumentException(validationError);
        }

        var gate = LockFor(target!.Canonical);
        await gate.WaitAsync();
        try
        {
            // The record may have been resolved while this request waited.
            record = await _dbContext.BlockedIps
                .FirstOrDefaultAsync(x => x.Id == blockedIpId);

            if (record == null)
            {
                throw new KeyNotFoundException("Blocked IP record not found.");
            }

            if (record.Status == BlockActionStatus.Blocked)
            {
                throw new InvalidOperationException(
                    "This block is already recorded as active. No retry was executed.");
            }

            if (record.Status == BlockActionStatus.Unblocked)
            {
                throw new InvalidOperationException(
                    "A verified removed block cannot be retried as an active block.");
            }

            if (record.Status != BlockActionStatus.Failed &&
                record.Status != BlockActionStatus.Pending)
            {
                throw new InvalidOperationException(
                    "This block record is not in a retryable state.");
            }

            var incident = await _dbContext.Incidents
                .FirstOrDefaultAsync(x => x.Id == record.IncidentId);

            if (incident == null)
            {
                throw new KeyNotFoundException("Incident not found.");
            }

            if (incident.Status == IncidentStatus.Closed)
            {
                throw new InvalidOperationException(
                    "Cannot retry a block for a closed incident.");
            }

            FirewallEnforcementResult enforcement;
            try
            {
                enforcement = await _firewallService.BlockIpAsync(
                    record.IpAddress);
            }
            catch (Exception)
            {
                enforcement = new FirewallEnforcementResult(
                    FirewallEnforcementOutcome.Failed,
                    "The OS firewall retry did not return a verified result.");
            }

            if (enforcement.IsVerified)
            {
                record.Status = BlockActionStatus.Blocked;
                record.BlockedAt = DateTimeOffset.UtcNow;
                incident.Status = IncidentStatus.Contained;
                incident.UpdatedAt = DateTimeOffset.UtcNow;
                await _dbContext.SaveChangesAsync();

                await WriteAuditAsync(
                    requestedByUserId,
                    ActionBlockRetry,
                    record,
                    enforcement,
                    incident.Id);

                return BuildResponse(
                    record,
                    operationAction: ActionBlockRetry,
                    operationOutcome: enforcement.Outcome,
                    operationMessage: enforcement.Message,
                    operationVerified: true);
            }

            await PersistBlockFailureAsync(record);
            await WriteAuditAsync(
                requestedByUserId,
                ActionBlockRetryFailed,
                record,
                enforcement,
                incident.Id);

            throw new FirewallEnforcementException(
                enforcement.Outcome,
                enforcement.Message,
                record.Id,
                BuildResponse(
                    record,
                    operationAction: ActionBlockRetryFailed,
                    operationOutcome: enforcement.Outcome,
                    operationMessage: enforcement.Message,
                    operationVerified: false));
        }
        finally
        {
            gate.Release();
        }
    }

    public async Task<BlockedIpResponse> UnblockAsync(
        int blockedIpId,
        int? requestedByUserId)
    {
        var initialRecord = await _dbContext.BlockedIps
            .AsNoTracking()
            .FirstOrDefaultAsync(x => x.Id == blockedIpId);

        if (initialRecord == null)
        {
            throw new KeyNotFoundException("Blocked IP record not found.");
        }

        if (!FirewallTarget.TryNormalize(
                initialRecord.IpAddress,
                out var target,
                out var validationError))
        {
            throw new ArgumentException(validationError);
        }

        var gate = LockFor(target!.Canonical);
        await gate.WaitAsync();
        try
        {
            var blockedIp = await _dbContext.BlockedIps
                .FirstOrDefaultAsync(x => x.Id == blockedIpId);

            if (blockedIp == null)
            {
                throw new KeyNotFoundException("Blocked IP record not found.");
            }

            // Failed or pending records may still have left a managed rule.
            // Permit a verified removal attempt for Failed, but never for an
            // already removed record.
            if (blockedIp.Status == BlockActionStatus.Unblocked)
            {
                throw new InvalidOperationException(
                    "This block is already recorded as removed.");
            }

            if (blockedIp.Status == BlockActionStatus.Pending)
            {
                throw new InvalidOperationException(
                    "The block is still pending and cannot be removed yet.");
            }

            FirewallEnforcementResult enforcement;
            try
            {
                enforcement = await _firewallService.UnblockIpAsync(
                    blockedIp.IpAddress);
            }
            catch (Exception)
            {
                enforcement = new FirewallEnforcementResult(
                    FirewallEnforcementOutcome.Failed,
                    "The OS firewall removal did not return a verified result. The application record was not changed.");
            }

            if (!enforcement.IsSuccess)
            {
                // Keep the original status. A failed removal of an active
                // block must remain visibly active/unresolved.
                await WriteAuditAsync(
                    requestedByUserId,
                    ActionUnblockFailed,
                    blockedIp,
                    enforcement,
                    blockedIp.IncidentId);

                throw new FirewallEnforcementException(
                    enforcement.Outcome,
                    enforcement.Message,
                    blockedIp.Id,
                    BuildResponse(
                        blockedIp,
                        operationAction: ActionUnblockFailed,
                        operationOutcome: enforcement.Outcome,
                        operationMessage: enforcement.Message,
                        operationVerified: false));
            }

            blockedIp.Status = BlockActionStatus.Unblocked;
            blockedIp.UnblockedAt = DateTimeOffset.UtcNow;

            var incident = await _dbContext.Incidents
                .FirstOrDefaultAsync(x => x.Id == blockedIp.IncidentId);

            if (incident != null &&
                incident.Status == IncidentStatus.Contained)
            {
                incident.Status = IncidentStatus.InProgress;
                incident.UpdatedAt = DateTimeOffset.UtcNow;
            }

            await _dbContext.SaveChangesAsync();

            await WriteAuditAsync(
                requestedByUserId,
                ActionUnblock,
                blockedIp,
                enforcement,
                blockedIp.IncidentId);

            return BuildResponse(
                blockedIp,
                operationAction: ActionUnblock,
                operationOutcome: enforcement.Outcome,
                operationMessage: enforcement.Message,
                operationVerified: true);
        }
        finally
        {
            gate.Release();
        }
    }

    public async Task<List<BlockedIpResponse>> GetAllAsync()
    {
        var records = await _dbContext.BlockedIps
            .AsNoTracking()
            .OrderByDescending(x => x.CreatedAt)
            .ToListAsync();

        var audit = await GetLatestAuditLogsAsync(
            records.Select(record => record.Id).ToList());

        return records
            .Select(record => BuildResponse(
                record,
                latestAudit: audit.GetValueOrDefault(record.Id)))
            .ToList();
    }

    public async Task<BlockedIpResponse?> GetByIdAsync(int id)
    {
        var record = await _dbContext.BlockedIps
            .AsNoTracking()
            .FirstOrDefaultAsync(x => x.Id == id);

        if (record == null) return null;

        var audit = await GetLatestAuditLogsAsync(new[] { record.Id });
        return BuildResponse(
            record,
            latestAudit: audit.GetValueOrDefault(record.Id));
    }

    private async Task<Dictionary<int, AuditLog>> GetLatestAuditLogsAsync(
        IReadOnlyCollection<int> recordIds)
    {
        if (recordIds.Count == 0) return new Dictionary<int, AuditLog>();

        var idStrings = recordIds
            .Select(id => id.ToString())
            .ToList();

        var logs = await _dbContext.AuditLogs
            .AsNoTracking()
            .Where(log => log.EntityName == EntityName &&
                log.EntityId != null &&
                idStrings.Contains(log.EntityId))
            .OrderByDescending(log => log.CreatedAt)
            .ToListAsync();

        var result = new Dictionary<int, AuditLog>();
        foreach (var log in logs)
        {
            if (!int.TryParse(log.EntityId, out var recordId)) continue;
            if (result.ContainsKey(recordId)) continue;
            result[recordId] = log;
        }

        return result;
    }

    private async Task PersistBlockFailureAsync(BlockedIp blockedIp)
    {
        blockedIp.Status = BlockActionStatus.Failed;
        blockedIp.BlockedAt = null;
        await _dbContext.SaveChangesAsync();
    }

    private Task WriteAuditAsync(
        int? userId,
        string action,
        BlockedIp record,
        FirewallEnforcementResult enforcement,
        int incidentId)
    {
        var detail = action is ActionBlock or ActionBlockRetry
            ? $"IP address {record.IpAddress} was blocked for Incident #{incidentId}. " +
              $"OS firewall outcome: {enforcement.Outcome}. " +
              $"Rule: {enforcement.RuleName ?? "unknown"}. Verified by read-back."
            : $"Block operation for IP address {record.IpAddress} for Incident #{incidentId} did not verify. " +
              $"OS firewall outcome: {enforcement.Outcome}. " +
              $"Rule: {enforcement.RuleName ?? "unknown"}. {enforcement.Message}";

        if (action == ActionUnblock)
        {
            detail = $"IP address {record.IpAddress} was unblocked. " +
                $"OS firewall outcome: {enforcement.Outcome}. " +
                $"Rule: {enforcement.RuleName ?? "unknown"}. Removal verified by read-back.";
        }
        else if (action == ActionUnblockFailed)
        {
            detail = $"Failed to verify removal of the block for {record.IpAddress}. " +
                $"OS firewall outcome: {enforcement.Outcome}. " +
                $"Rule: {enforcement.RuleName ?? "unknown"}. " +
                $"The application record was not marked removed. {enforcement.Message}";
        }

        return _auditLogService.LogAsync(
            userId,
            action,
            EntityName,
            record.Id.ToString(),
            detail,
            null);
    }

    private static BlockedIpResponse BuildResponse(
        BlockedIp record,
        AuditLog? latestAudit = null,
        string? operationAction = null,
        FirewallEnforcementOutcome? operationOutcome = null,
        string? operationMessage = null,
        bool? operationVerified = null)
    {
        var lastAction = operationAction ?? latestAudit?.Action;
        var lastOutcome = operationOutcome ?? ParseOutcome(latestAudit?.Description);
        var state = ResolveEnforcementState(
            record,
            lastAction,
            lastOutcome,
            operationOutcome != null,
            operationVerified ?? false);
        var verified = state is "EnforcementVerified" or "RemovalVerified";
        var lastActionAt = operationOutcome != null
            ? DateTimeOffset.UtcNow
            : latestAudit?.CreatedAt ?? GetStatusTimestamp(record);
        var verifiedAt = state switch
        {
            "EnforcementVerified" => record.BlockedAt ?? lastActionAt,
            "RemovalVerified" => record.UnblockedAt ?? lastActionAt,
            _ => null
        };

        return new BlockedIpResponse
        {
            Id = record.Id,
            IpAddress = record.IpAddress,
            IncidentId = record.IncidentId,
            Status = record.Status.ToString(),
            Reason = record.Reason,
            BlockedAt = record.BlockedAt,
            UnblockedAt = record.UnblockedAt,
            RequestedByUserId = record.RequestedByUserId,
            CreatedAt = record.CreatedAt,
            EnforcementVerified = verified,
            EnforcementMessage = BuildMessage(
                state,
                operationMessage,
                record),
            EnforcementRule = GetRuleName(record.IpAddress),
            EnforcementState = state,
            LastEnforcementAction = lastAction,
            LastEnforcementOutcome = lastOutcome?.ToString(),
            LastEnforcementAtUtc = lastActionAt,
            VerifiedAtUtc = verifiedAt
        };
    }

    private static string ResolveEnforcementState(
        BlockedIp record,
        string? lastAction,
        FirewallEnforcementOutcome? lastOutcome,
        bool isCurrentOperation,
        bool operationVerified)
    {
        if (isCurrentOperation)
        {
            if (lastAction is ActionUnblock or ActionUnblockFailed)
            {
                return operationVerified ? "RemovalVerified" : "RemovalFailed";
            }

            if (operationVerified) return "EnforcementVerified";
            return lastOutcome == FirewallEnforcementOutcome.Unsupported
                ? "Unsupported"
                : "EnforcementFailed";
        }

        if (record.Status == BlockActionStatus.Blocked)
        {
            // A failed later removal leaves the record active and unresolved.
            if (lastAction == ActionUnblockFailed) return "RemovalFailed";
            return "EnforcementVerified";
        }

        if (record.Status == BlockActionStatus.Unblocked)
        {
            return "RemovalVerified";
        }

        if (record.Status == BlockActionStatus.Failed)
        {
            if (lastOutcome == FirewallEnforcementOutcome.Unsupported)
            {
                return "Unsupported";
            }

            return lastAction is ActionBlockFailed or ActionBlockRetryFailed
                ? "EnforcementFailed"
                : "Unknown";
        }

        return record.Status == BlockActionStatus.Pending
            ? "PendingEnforcement"
            : "Unknown";
    }

    private static string BuildMessage(
        string state,
        string? operationMessage,
        BlockedIp record)
    {
        if (state == "RemovalFailed")
        {
            return "The latest removal attempt did not verify. The application record remains " +
                $"{record.Status}; the managed OS firewall rule may still be active. " +
                (operationMessage ?? "Review the audit log and retry removal.");
        }

        if (state == "EnforcementFailed")
        {
            return "The latest block attempt did not verify. No active OS firewall enforcement " +
                "is claimed by this record. " +
                (operationMessage ?? "Review the audit log before retrying.");
        }

        if (state == "Unsupported")
        {
            return "The OS firewall is unsupported on this host. No enforcement is claimed. " +
                (operationMessage ?? string.Empty);
        }

        if (state == "PendingEnforcement")
        {
            return "Enforcement is pending and has not been verified by OS read-back.";
        }

        if (state == "EnforcementVerified")
        {
            return "The managed OS firewall rule was verified active by read-back.";
        }

        if (state == "RemovalVerified")
        {
            return "Removal of the managed OS firewall rule was verified by read-back.";
        }

        return "The persisted record cannot establish current OS firewall enforcement.";
    }

    private static FirewallEnforcementOutcome? ParseOutcome(string? description)
    {
        if (string.IsNullOrWhiteSpace(description)) return null;
        var match = FirewallOutcomePattern.Match(description);
        if (!match.Success) return null;
        return Enum.TryParse<FirewallEnforcementOutcome>(
            match.Groups["outcome"].Value,
            true,
            out var outcome)
            ? outcome
            : null;
    }

    private static DateTimeOffset? GetStatusTimestamp(BlockedIp record) =>
        record.UnblockedAt ?? record.BlockedAt ?? record.CreatedAt;

    private static string? GetRuleName(string ipAddress) =>
        FirewallTarget.TryNormalize(ipAddress, out var target, out _)
            ? target!.RuleName
            : null;

    private static SemaphoreSlim LockFor(string canonicalIp) =>
        IpOperationLocks.GetOrAdd(
            canonicalIp,
            _ => new SemaphoreSlim(1, 1));
}
