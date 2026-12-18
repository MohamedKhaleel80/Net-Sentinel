using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Storage;
using NetSentinel.API.Controllers;
using NetSentinel.API.Data;
using NetSentinel.API.DTOs.BlockedIps;
using NetSentinel.API.Models.Entities;
using NetSentinel.API.Models.Enums;
using NetSentinel.API.Services;
using NetSentinel.API.Services.Firewall;
using NetSentinel.API.Services.Interfaces;

namespace NetSentinel.API.Tests;

public sealed class BlockIpServiceTests
{
    [Fact]
    public async Task Verified_block_persists_active_state_and_audit_evidence()
    {
        using var database = new TestDatabase();
        var incidentId = await database.SeedIncidentAsync("192.0.2.31");
        var firewall = new FakeFirewall
        {
            BlockResult = Verified("192.0.2.31")
        };
        var (service, context) = CreateService(database, firewall);
        await using var serviceContext = context;

        var response = await service.BlockAsync(
            incidentId,
            new BlockIpRequest { Reason = "Test containment" },
            7);

        Assert.Equal("Blocked", response.Status);
        Assert.Equal("EnforcementVerified", response.EnforcementState);
        Assert.True(response.EnforcementVerified);
        Assert.Equal("BlockIp", response.LastEnforcementAction);
        Assert.Equal("Verified", response.LastEnforcementOutcome);
        Assert.True(
            FirewallTarget.TryNormalize(
                "192.0.2.31",
                out var expectedTarget,
                out _));
        Assert.Equal(expectedTarget!.RuleName, response.EnforcementRule);
        Assert.NotNull(response.VerifiedAtUtc);
        Assert.Equal(1, firewall.BlockCalls);

        await using var verification = database.CreateContext();
        var record = await verification.BlockedIps.SingleAsync();
        Assert.Equal(BlockActionStatus.Blocked, record.Status);
        Assert.NotNull(record.BlockedAt);
        var incident = await verification.Incidents.SingleAsync();
        Assert.Equal(IncidentStatus.Contained, incident.Status);
        var audit = await verification.AuditLogs.SingleAsync();
        Assert.Equal("BlockIp", audit.Action);
        Assert.Equal("BlockedIp", audit.EntityName);
        Assert.Contains("OS firewall outcome: Verified", audit.Description);

        var all = await service.GetAllAsync();
        Assert.Single(all);
        Assert.Equal("EnforcementVerified", all[0].EnforcementState);
        Assert.True(all[0].EnforcementVerified);
    }

    [Fact]
    public async Task Failed_block_is_persisted_as_failed_and_never_claimed_verified()
    {
        using var database = new TestDatabase();
        var incidentId = await database.SeedIncidentAsync("192.0.2.32");
        var firewall = new FakeFirewall
        {
            BlockResult = new FirewallEnforcementResult(
                FirewallEnforcementOutcome.PrivilegeRequired,
                "The requested operation requires elevation.",
                "NETSENTINEL_BLOCK_192.0.2.32")
        };
        var (service, context) = CreateService(database, firewall);
        await using var serviceContext = context;

        var error = await Assert.ThrowsAsync<FirewallEnforcementException>(
            () => service.BlockAsync(
                incidentId,
                new BlockIpRequest(),
                7));

        Assert.Equal(FirewallEnforcementOutcome.PrivilegeRequired, error.Outcome);
        Assert.NotNull(error.Record);
        Assert.Equal("EnforcementFailed", error.Record!.EnforcementState);
        Assert.False(error.Record.EnforcementVerified);
        Assert.Contains("did not verify", error.Record.EnforcementMessage);
        Assert.Equal("BlockIpFailed", error.Record.LastEnforcementAction);
        Assert.Equal(
            "PrivilegeRequired",
            error.Record.LastEnforcementOutcome);

        await using var verification = database.CreateContext();
        var record = await verification.BlockedIps.SingleAsync();
        Assert.Equal(BlockActionStatus.Failed, record.Status);
        Assert.Null(record.BlockedAt);
        var incident = await verification.Incidents.SingleAsync();
        Assert.Equal(IncidentStatus.Open, incident.Status);
        var audit = await verification.AuditLogs.SingleAsync();
        Assert.Equal("BlockIpFailed", audit.Action);
        Assert.Contains("PrivilegeRequired", audit.Description);

        var all = await service.GetAllAsync();
        Assert.Equal("EnforcementFailed", all.Single().EnforcementState);
        Assert.False(all.Single().EnforcementVerified);
    }

    [Fact]
    public async Task Unsupported_firewall_is_reported_as_unsupported()
    {
        using var database = new TestDatabase();
        var incidentId = await database.SeedIncidentAsync("192.0.2.33");
        var firewall = new FakeFirewall
        {
            BlockResult = new FirewallEnforcementResult(
                FirewallEnforcementOutcome.Unsupported,
                "The host firewall is not supported.",
                null)
        };
        var (service, context) = CreateService(database, firewall);
        await using var serviceContext = context;

        var error = await Assert.ThrowsAsync<FirewallEnforcementException>(
            () => service.BlockAsync(
                incidentId,
                new BlockIpRequest(),
                7));

        Assert.Equal(FirewallEnforcementOutcome.Unsupported, error.Outcome);
        Assert.Equal("Unsupported", error.Record!.EnforcementState);
        Assert.False(error.Record.EnforcementVerified);

        var all = await service.GetAllAsync();
        Assert.Equal("Unsupported", all.Single().EnforcementState);
    }

    [Fact]
    public async Task Failed_removal_keeps_blocked_record_and_exposes_removal_failed()
    {
        using var database = new TestDatabase();
        var recordId = await database.SeedBlockedRecordAsync("192.0.2.34");
        var firewall = new FakeFirewall
        {
            UnblockResult = new FirewallEnforcementResult(
                FirewallEnforcementOutcome.Failed,
                "Read-back still found the managed rule.",
                "NETSENTINEL_BLOCK_192.0.2.34")
        };
        var (service, context) = CreateService(database, firewall);
        await using var serviceContext = context;

        var error = await Assert.ThrowsAsync<FirewallEnforcementException>(
            () => service.UnblockAsync(recordId, 7));

        Assert.Equal(FirewallEnforcementOutcome.Failed, error.Outcome);
        Assert.Equal("RemovalFailed", error.Record!.EnforcementState);
        Assert.False(error.Record.EnforcementVerified);
        Assert.Equal("UnblockIpFailed", error.Record.LastEnforcementAction);

        await using (var verification = database.CreateContext())
        {
            var record = await verification.BlockedIps.SingleAsync();
            Assert.Equal(BlockActionStatus.Blocked, record.Status);
            Assert.Null(record.UnblockedAt);
            var latest = await verification.AuditLogs
                .OrderByDescending(log => log.CreatedAt)
                .FirstAsync();
            Assert.Equal("UnblockIpFailed", latest.Action);
        }

        var fetched = await service.GetByIdAsync(recordId);
        Assert.NotNull(fetched);
        Assert.Equal("Blocked", fetched!.Status);
        Assert.Equal("RemovalFailed", fetched.EnforcementState);
        Assert.False(fetched.EnforcementVerified);

        await Task.Delay(20);
        firewall.UnblockResult = new FirewallEnforcementResult(
            FirewallEnforcementOutcome.Removed,
            "Managed rule removed and absent on read-back.",
            "NETSENTINEL_BLOCK_192.0.2.34");

        var removed = await service.UnblockAsync(recordId, 7);

        Assert.Equal("Unblocked", removed.Status);
        Assert.Equal("RemovalVerified", removed.EnforcementState);
        Assert.True(removed.EnforcementVerified);
        Assert.Equal("UnblockIp", removed.LastEnforcementAction);

        await using var finalVerification = database.CreateContext();
        var finalRecord = await finalVerification.BlockedIps.SingleAsync();
        Assert.Equal(BlockActionStatus.Unblocked, finalRecord.Status);
        Assert.NotNull(finalRecord.UnblockedAt);
    }

    [Fact]
    public async Task Retry_verifies_a_failed_block_and_rejects_duplicate_retry()
    {
        using var database = new TestDatabase();
        var incidentId = await database.SeedIncidentAsync("192.0.2.35");
        var firewall = new FakeFirewall
        {
            BlockResult = new FirewallEnforcementResult(
                FirewallEnforcementOutcome.Failed,
                "The first read-back failed.",
                "NETSENTINEL_BLOCK_192.0.2.35")
        };
        var (service, context) = CreateService(database, firewall);
        await using var serviceContext = context;

        var firstError = await Assert.ThrowsAsync<FirewallEnforcementException>(
            () => service.BlockAsync(
                incidentId,
                new BlockIpRequest(),
                7));

        var recordId = Assert.IsType<int>(firstError.RecordId);
        firewall.BlockResult = Verified("192.0.2.35");

        var retried = await service.RetryBlockAsync(recordId, 7);

        Assert.Equal("Blocked", retried.Status);
        Assert.Equal("EnforcementVerified", retried.EnforcementState);
        Assert.True(retried.EnforcementVerified);
        Assert.Equal("BlockIpRetry", retried.LastEnforcementAction);
        Assert.Equal(2, firewall.BlockCalls);

        var duplicate = await Assert.ThrowsAsync<InvalidOperationException>(
            () => service.RetryBlockAsync(recordId, 7));

        Assert.Contains("already recorded as active", duplicate.Message);
        Assert.Equal(2, firewall.BlockCalls);

        await using var verification = database.CreateContext();
        Assert.Single(await verification.BlockedIps.ToListAsync());
        Assert.Equal(
            2,
            await verification.AuditLogs.CountAsync(log =>
                log.EntityName == "BlockedIp"));
    }

    [Fact]
    public async Task Concurrent_duplicate_blocks_create_one_record_and_one_os_call()
    {
        using var database = new TestDatabase();
        var incidentId = await database.SeedIncidentAsync("192.0.2.36");
        var firewall = new FakeFirewall
        {
            BlockResult = Verified("192.0.2.36"),
            BlockDelay = TimeSpan.FromMilliseconds(150)
        };

        var first = CreateService(database, firewall);
        var second = CreateService(database, firewall);
        await using var firstContext = first.Context;
        await using var secondContext = second.Context;

        var outcomes = await Task.WhenAll(
            RunBlockAsync(first.Service, incidentId),
            RunBlockAsync(second.Service, incidentId));

        Assert.Single(outcomes, error => error == null);
        var conflict = Assert.Single(
            outcomes,
            error => error is InvalidOperationException);
        Assert.Contains("already has an active block action", conflict!.Message);
        Assert.Equal(1, firewall.BlockCalls);

        await using var verification = database.CreateContext();
        Assert.Single(await verification.BlockedIps.ToListAsync());
        Assert.Equal(
            1,
            await verification.AuditLogs.CountAsync(log =>
                log.Action == "BlockIp"));
    }

    [Theory]
    [InlineData(FirewallEnforcementOutcome.Unsupported, 501)]
    [InlineData(FirewallEnforcementOutcome.NotInstalled, 503)]
    [InlineData(FirewallEnforcementOutcome.PrivilegeRequired, 503)]
    [InlineData(FirewallEnforcementOutcome.TimedOut, 504)]
    [InlineData(FirewallEnforcementOutcome.Failed, 500)]
    public async Task Controller_does_not_return_http_success_for_failed_enforcement(
        FirewallEnforcementOutcome outcome,
        int expectedStatus)
    {
        var controller = new BlockedIpsController(
            new ThrowingBlockIpService(outcome))
        {
            ControllerContext = new ControllerContext
            {
                HttpContext = new DefaultHttpContext()
            }
        };

        var result = await controller.Block(
            1,
            new BlockIpRequest());

        var objectResult = Assert.IsType<ObjectResult>(result.Result);
        Assert.Equal(expectedStatus, objectResult.StatusCode);
        Assert.NotEqual(200, objectResult.StatusCode);
    }

    [Fact]
    public async Task Controller_retry_uses_the_explicit_retry_contract()
    {
        var service = new RecordingBlockIpService();
        var controller = new BlockedIpsController(service)
        {
            ControllerContext = new ControllerContext
            {
                HttpContext = new DefaultHttpContext()
            }
        };

        var result = await controller.RetryBlock(42);

        var ok = Assert.IsType<OkObjectResult>(result.Result);
        var response = Assert.IsType<BlockedIpResponse>(ok.Value);
        Assert.Equal(42, response.Id);
        Assert.Equal(42, service.RetriedRecordId);
    }

    private static (BlockIpService Service, NetSentinelDbContext Context)
        CreateService(TestDatabase database, FakeFirewall firewall)
    {
        var context = database.CreateContext();
        return (
            new BlockIpService(
                context,
                firewall,
                new AuditLogService(context)),
            context);
    }

    private static async Task<Exception?> RunBlockAsync(
        BlockIpService service,
        int incidentId)
    {
        try
        {
            await service.BlockAsync(
                incidentId,
                new BlockIpRequest(),
                7);
            return null;
        }
        catch (Exception error)
        {
            return error;
        }
    }

    private static FirewallEnforcementResult Verified(string ipAddress)
    {
        Assert.True(
            FirewallTarget.TryNormalize(ipAddress, out var target, out _));
        return new FirewallEnforcementResult(
            FirewallEnforcementOutcome.Verified,
            "Managed rule verified by read-back.",
            target!.RuleName);
    }

    private sealed class TestDatabase : IDisposable
    {
        private readonly string _name =
            $"BlockIpTests-{Guid.NewGuid():N}";
        private readonly InMemoryDatabaseRoot _root = new();

        public void Dispose()
        {
            // The in-memory root is reclaimed when the test returns.
        }

        public NetSentinelDbContext CreateContext()
        {
            var options = new DbContextOptionsBuilder<NetSentinelDbContext>()
                .UseInMemoryDatabase(_name, _root)
                .Options;
            return new NetSentinelDbContext(options);
        }

        public async Task<int> SeedIncidentAsync(string sourceIp)
        {
            await using var context = CreateContext();
            var alert = new Alert
            {
                OccurredAt = DateTimeOffset.UtcNow,
                PacketNumber = 1,
                SourceIp = sourceIp,
                DestinationIp = "10.0.0.10",
                SnortRule = "1:1000001:1",
                Action = "alert"
            };
            context.Alerts.Add(alert);
            await context.SaveChangesAsync();

            var incident = new Incident
            {
                AlertId = alert.Id,
                SourceIp = sourceIp,
                Status = IncidentStatus.Open,
                CreatedAt = DateTimeOffset.UtcNow
            };
            context.Incidents.Add(incident);
            await context.SaveChangesAsync();
            return incident.Id;
        }

        public async Task<int> SeedBlockedRecordAsync(string ipAddress)
        {
            var incidentId = await SeedIncidentAsync(ipAddress);
            await using var context = CreateContext();
            var record = new BlockedIp
            {
                IpAddress = ipAddress,
                IncidentId = incidentId,
                Status = BlockActionStatus.Blocked,
                Reason = "Seeded verified block",
                BlockedAt = DateTimeOffset.UtcNow.AddMinutes(-3),
                CreatedAt = DateTimeOffset.UtcNow.AddMinutes(-3)
            };
            context.BlockedIps.Add(record);
            await context.SaveChangesAsync();

            context.AuditLogs.Add(new AuditLog
            {
                Action = "BlockIp",
                EntityName = "BlockedIp",
                EntityId = record.Id.ToString(),
                Description =
                    $"OS firewall outcome: Verified. Rule: NETSENTINEL_BLOCK_{ipAddress}.",
                CreatedAt = DateTimeOffset.UtcNow.AddMinutes(-3)
            });
            await context.SaveChangesAsync();
            return record.Id;
        }
    }

    private sealed class FakeFirewall : IFirewallService
    {
        public FirewallEnforcementResult BlockResult { get; set; } =
            new(
                FirewallEnforcementOutcome.Failed,
                "No fake block result configured.");

        public FirewallEnforcementResult UnblockResult { get; set; } =
            new(
                FirewallEnforcementOutcome.Failed,
                "No fake unblock result configured.");

        public TimeSpan BlockDelay { get; set; } = TimeSpan.Zero;

        public int BlockCalls { get; private set; }

        public int UnblockCalls { get; private set; }

        public async Task<FirewallEnforcementResult> BlockIpAsync(
            string ipAddress,
            CancellationToken cancellationToken = default)
        {
            BlockCalls++;
            if (BlockDelay > TimeSpan.Zero)
            {
                await Task.Delay(BlockDelay, cancellationToken);
            }

            return BlockResult;
        }

        public Task<FirewallEnforcementResult> UnblockIpAsync(
            string ipAddress,
            CancellationToken cancellationToken = default)
        {
            UnblockCalls++;
            return Task.FromResult(UnblockResult);
        }
    }

    private sealed class ThrowingBlockIpService : IBlockIpService
    {
        private readonly FirewallEnforcementOutcome _outcome;

        public ThrowingBlockIpService(FirewallEnforcementOutcome outcome)
        {
            _outcome = outcome;
        }

        public Task<BlockedIpResponse> BlockAsync(
            int incidentId,
            BlockIpRequest request,
            int? requestedByUserId) =>
            throw new FirewallEnforcementException(
                _outcome,
                "The OS firewall operation did not verify.",
                1);

        public Task<BlockedIpResponse> RetryBlockAsync(
            int blockedIpId,
            int? requestedByUserId) =>
            throw new FirewallEnforcementException(
                _outcome,
                "The OS firewall retry did not verify.",
                blockedIpId);

        public Task<BlockedIpResponse> UnblockAsync(
            int blockedIpId,
            int? requestedByUserId) =>
            throw new FirewallEnforcementException(
                _outcome,
                "The OS firewall removal did not verify.",
                blockedIpId);

        public Task<List<BlockedIpResponse>> GetAllAsync() =>
            Task.FromResult(new List<BlockedIpResponse>());

        public Task<BlockedIpResponse?> GetByIdAsync(int id) =>
            Task.FromResult<BlockedIpResponse?>(null);
    }

    private sealed class RecordingBlockIpService : IBlockIpService
    {
        public int? RetriedRecordId { get; private set; }

        public Task<BlockedIpResponse> BlockAsync(
            int incidentId,
            BlockIpRequest request,
            int? requestedByUserId) =>
            throw new NotSupportedException();

        public Task<BlockedIpResponse> RetryBlockAsync(
            int blockedIpId,
            int? requestedByUserId)
        {
            RetriedRecordId = blockedIpId;
            return Task.FromResult(new BlockedIpResponse
            {
                Id = blockedIpId,
                IpAddress = "192.0.2.37",
                IncidentId = 1,
                Status = "Blocked",
                EnforcementState = "EnforcementVerified",
                EnforcementVerified = true
            });
        }

        public Task<BlockedIpResponse> UnblockAsync(
            int blockedIpId,
            int? requestedByUserId) =>
            throw new NotSupportedException();

        public Task<List<BlockedIpResponse>> GetAllAsync() =>
            Task.FromResult(new List<BlockedIpResponse>());

        public Task<BlockedIpResponse?> GetByIdAsync(int id) =>
            Task.FromResult<BlockedIpResponse?>(null);
    }
}
