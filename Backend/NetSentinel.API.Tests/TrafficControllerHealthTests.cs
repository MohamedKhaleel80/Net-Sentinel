using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using NetSentinel.Ntopng.Controllers;
using NetSentinel.Ntopng.Models.Traffic;
using NetSentinel.Ntopng.Options;
using NetSentinel.Ntopng.Services;

namespace NetSentinel.API.Tests;

public sealed class TrafficControllerHealthTests
{
    [Fact]
    public async Task Health_returns_200_only_when_reachable_authenticated_and_ok()
    {
        var controller = CreateController(new NtopngHealthDto
        {
            Reachable = true,
            Authenticated = true,
            Status = "ok",
            InterfaceName = "eth0",
        });

        var result = await controller.GetHealth(CancellationToken.None);

        var ok = Assert.IsType<OkObjectResult>(result);
        var health = Assert.IsType<NtopngHealthDto>(ok.Value);
        Assert.True(health.Reachable);
        Assert.True(health.Authenticated);
        Assert.Equal("ok", health.Status);
    }

    [Theory]
    [InlineData(true, false, "AuthenticationFailed")]
    [InlineData(true, true, "UpstreamError")]
    [InlineData(false, false, "Unreachable")]
    [InlineData(true, true, "ok")]
    public async Task Health_returns_503_unless_all_conditions_hold(
        bool reachable,
        bool authenticated,
        string status)
    {
        var controller = CreateController(new NtopngHealthDto
        {
            Reachable = reachable,
            Authenticated = authenticated,
            Status = status,
        });

        var result = await controller.GetHealth(CancellationToken.None);

        if (reachable && authenticated &&
            string.Equals(status, "ok", StringComparison.OrdinalIgnoreCase))
        {
            Assert.IsType<OkObjectResult>(result);
            return;
        }

        var objectResult = Assert.IsType<ObjectResult>(result);
        Assert.Equal(503, objectResult.StatusCode);
        Assert.IsType<NtopngHealthDto>(objectResult.Value);
    }

    [Fact]
    public async Task Hosts_returns_400_for_invalid_pagination_before_calling_ntopng()
    {
        var controller = CreateController(new NtopngHealthDto
        {
            Reachable = true,
            Authenticated = true,
            Status = "ok",
        });

        var result = await controller.GetHosts(page: 0, pageSize: 50);

        var badRequest = Assert.IsType<BadRequestObjectResult>(result);
        var error = Assert.IsType<TrafficErrorResponse>(badRequest.Value);
        Assert.Equal("invalid_pagination", error.Code);
    }

    private static TrafficController CreateController(NtopngHealthDto health)
    {
        var options = Microsoft.Extensions.Options.Options.Create(new NtopngOptions
        {
            BaseUrl = "http://ntopng.test",
            Username = "admin",
            Password = "secret",
            InterfaceId = 1,
            DefaultPageSize = 50,
            MaxPageSize = 200,
        });

        return new TrafficController(
            new FakeNtopngClient(health),
            options,
            NullLogger<TrafficController>.Instance);
    }

    private sealed class FakeNtopngClient : INtopngClient
    {
        private readonly NtopngHealthDto _health;

        public FakeNtopngClient(NtopngHealthDto health)
        {
            _health = health;
        }

        public Task<NtopngHealthDto> CheckHealthAsync(CancellationToken ct = default) =>
            Task.FromResult(_health);

        public Task<TrafficSummaryDto> GetTrafficSummaryAsync(CancellationToken ct = default) =>
            throw new NotSupportedException();

        public Task<PagedResult<NetworkHostDto>> GetActiveHostsAsync(
            int page,
            int pageSize,
            CancellationToken ct = default) =>
            throw new NotSupportedException();

        public Task<PagedResult<TrafficFlowDto>> GetActiveFlowsAsync(
            int page,
            int pageSize,
            CancellationToken ct = default) =>
            throw new NotSupportedException();

        public Task<IReadOnlyList<TrafficProtocolDto>> GetProtocolStatsAsync(
            CancellationToken ct = default) =>
            throw new NotSupportedException();
    }
}
