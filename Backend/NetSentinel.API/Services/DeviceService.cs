using Microsoft.EntityFrameworkCore;
using NetSentinel.API.Data;
using NetSentinel.API.DTOs.Devices;
using NetSentinel.API.Models.Entities;
using NetSentinel.API.Services.Interfaces;
using NetSentinel.Ntopng.Services;

namespace NetSentinel.API.Services;

public class DeviceService : IDeviceService
{
    private readonly NetSentinelDbContext _dbContext;
    private readonly IAuditLogService _auditLogService;
    private readonly INtopngClient _ntopngClient;

    public DeviceService(
        NetSentinelDbContext dbContext,
        IAuditLogService auditLogService,
        INtopngClient ntopngClient)
    {
        _dbContext = dbContext;
        _auditLogService = auditLogService;
        _ntopngClient = ntopngClient;
    }

    public async Task<DeviceResponse> CreateAsync(
        CreateDeviceRequest request,
        int? userId)
    {
        var exists =
            await _dbContext.Devices.AnyAsync(
                x => x.IpAddress == request.IpAddress);

        if (exists)
        {
            throw new InvalidOperationException(
                "A device with this IP address already exists.");
        }

        var device = new Device
        {
            Name = request.Name,
            IpAddress = request.IpAddress,
            MacAddress = request.MacAddress,
            Hostname = request.Hostname,
            OperatingSystem = request.OperatingSystem,
            DeviceType = request.DeviceType,
            Status = Models.Enums.DeviceStatus.Unknown,
            CreatedAt = DateTimeOffset.UtcNow
        };

        _dbContext.Devices.Add(device);

        await _dbContext.SaveChangesAsync();

        await _auditLogService.LogAsync(
            userId,
            "CreateDevice",
            "Device",
            device.Id.ToString(),
            $"Device {device.Name} was created.",
            null);

        return await BuildResponseAsync(device.Id);
    }

    public async Task<List<DeviceResponse>> GetAllAsync()
    {
        return await _dbContext.Devices
            .AsNoTracking()
            .OrderBy(x => x.Name)
            .Select(x => new DeviceResponse
            {
                Id = x.Id,
                Name = x.Name,
                IpAddress = x.IpAddress,
                MacAddress = x.MacAddress,
                Hostname = x.Hostname,
                OperatingSystem = x.OperatingSystem,
                DeviceType = x.DeviceType,
                Status = x.Status,
                LastSeen = x.LastSeen,
                CreatedAt = x.CreatedAt,
                UpdatedAt = x.UpdatedAt
            })
            .ToListAsync();
    }

    public async Task<DeviceResponse?> GetByIdAsync(
        int id)
    {
        return await _dbContext.Devices
            .AsNoTracking()
            .Where(x => x.Id == id)
            .Select(x => new DeviceResponse
            {
                Id = x.Id,
                Name = x.Name,
                IpAddress = x.IpAddress,
                MacAddress = x.MacAddress,
                Hostname = x.Hostname,
                OperatingSystem = x.OperatingSystem,
                DeviceType = x.DeviceType,
                Status = x.Status,
                LastSeen = x.LastSeen,
                CreatedAt = x.CreatedAt,
                UpdatedAt = x.UpdatedAt
            })
            .FirstOrDefaultAsync();
    }

    public async Task<DeviceContextResponse?> GetContextAsync(
        int id,
        CancellationToken cancellationToken = default)
    {
        var device = await GetByIdAsync(id);
        if (device == null)
        {
            return null;
        }

        var recentAlerts = await _dbContext.Alerts
            .AsNoTracking()
            .Where(x =>
                x.SourceIp == device.IpAddress ||
                x.DestinationIp == device.IpAddress)
            .OrderByDescending(x => x.OccurredAt)
            .Take(5)
            .ToListAsync(cancellationToken);

        var alertCount = await _dbContext.Alerts
            .AsNoTracking()
            .CountAsync(
                x =>
                    x.SourceIp == device.IpAddress ||
                    x.DestinationIp == device.IpAddress,
                cancellationToken);

        var incidentCount = await _dbContext.Incidents
            .AsNoTracking()
            .CountAsync(
                x => x.SourceIp == device.IpAddress,
                cancellationToken);

        var lastAlertAt = await _dbContext.Alerts
            .AsNoTracking()
            .Where(x =>
                x.SourceIp == device.IpAddress ||
                x.DestinationIp == device.IpAddress)
            .OrderByDescending(x => x.OccurredAt)
            .Select(x => (DateTimeOffset?)x.OccurredAt)
            .FirstOrDefaultAsync(cancellationToken);

        NtopngHostObservation? activeHost = null;
        var trafficAvailable = false;
        string? trafficMessage = null;
        var matchMethod = "No exact IP match";

        try
        {
            var hosts = await _ntopngClient.GetActiveHostsAsync(
                1,
                200,
                cancellationToken);

            var match = hosts.Items.FirstOrDefault(host =>
                string.Equals(
                    host.IpAddress,
                    device.IpAddress,
                    StringComparison.OrdinalIgnoreCase));

            if (match != null)
            {
                activeHost = new NtopngHostObservation
                {
                    IpAddress = match.IpAddress,
                    MacAddress = match.MacAddress,
                    Hostname = match.Hostname,
                    ReceivedBytes = match.ReceivedBytes,
                    TransmittedBytes = match.TransmittedBytes,
                    TotalBytes = match.TotalBytes,
                    LastSeenUtc = match.LastSeenUtc
                };
                matchMethod = "Exact IP address";
            }

            trafficAvailable = true;
        }
        catch (NtopngException ex)
        {
            trafficMessage = ex.Message;
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException)
        {
            trafficMessage =
                "The ntopng host observation could not be queried.";
        }

        var now = DateTimeOffset.UtcNow;

        return new DeviceContextResponse
        {
            Device = device,
            ActiveHost = activeHost,
            TrafficAvailable = trafficAvailable,
            TrafficMessage = trafficMessage,
            MatchMethod = matchMethod,
            AlertCount = alertCount,
            IncidentCount = incidentCount,
            LastAlertAt = lastAlertAt,
            RecentAlerts = recentAlerts
                .Select(alert => AlertResponseMapper.Map(alert, now))
                .ToList(),
            GeneratedAtUtc = now
        };
    }

    public async Task<DeviceResponse> UpdateAsync(
        int id,
        UpdateDeviceRequest request,
        int? userId)
    {
        var device =
            await _dbContext.Devices
                .FirstOrDefaultAsync(x => x.Id == id);

        if (device == null)
        {
            throw new KeyNotFoundException(
                "Device not found.");
        }

        var duplicate =
            await _dbContext.Devices.AnyAsync(
                x => x.Id != id &&
                     x.IpAddress == request.IpAddress);

        if (duplicate)
        {
            throw new InvalidOperationException(
                "Another device already uses this IP address.");
        }

        device.Name = request.Name;
        device.IpAddress = request.IpAddress;
        device.MacAddress = request.MacAddress;
        device.Hostname = request.Hostname;
        device.OperatingSystem = request.OperatingSystem;
        device.DeviceType = request.DeviceType;
        device.Status = request.Status;
        device.UpdatedAt = DateTimeOffset.UtcNow;

        await _dbContext.SaveChangesAsync();

        await _auditLogService.LogAsync(
            userId,
            "UpdateDevice",
            "Device",
            device.Id.ToString(),
            $"Device {device.Name} was updated.",
            null);

        return await BuildResponseAsync(device.Id);
    }

    public async Task DeleteAsync(
        int id,
        int? userId)
    {
        var device =
            await _dbContext.Devices
                .FirstOrDefaultAsync(x => x.Id == id);

        if (device == null)
        {
            throw new KeyNotFoundException(
                "Device not found.");
        }

        _dbContext.Devices.Remove(device);

        await _dbContext.SaveChangesAsync();

        await _auditLogService.LogAsync(
            userId,
            "DeleteDevice",
            "Device",
            id.ToString(),
            $"Device {device.Name} was deleted.",
            null);
    }

    private async Task<DeviceResponse> BuildResponseAsync(
        int id)
    {
        var result = await GetByIdAsync(id);

        return result!;
    }
}