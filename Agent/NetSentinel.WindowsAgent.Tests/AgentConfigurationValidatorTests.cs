using NetSentinel.WindowsAgent.Configuration;

namespace NetSentinel.WindowsAgent.Tests;

public sealed class AgentConfigurationValidatorTests
{
    [Fact]
    public void Validate_DefaultOptionsAreValid()
    {
        var errors = AgentConfigurationValidator.Validate(TestOptions.Agent());

        Assert.Empty(errors);
    }

    [Theory]
    [InlineData("")]
    [InlineData("sensor with spaces")]
    [InlineData("sensor/with/slashes")]
    [InlineData("sensor:colon")]
    public void Validate_RejectsInvalidSensorId(string sensorId)
    {
        var options = TestOptions.Agent();
        options.SensorId = sensorId;

        var errors = AgentConfigurationValidator.Validate(options);

        Assert.Contains(errors, error => error.Contains("SensorId"));
    }

    [Fact]
    public void Validate_RejectsUnknownMonitoringMode()
    {
        var options = TestOptions.Agent();
        options.MonitoringMode = "Everything";

        var errors = AgentConfigurationValidator.Validate(options);

        Assert.Contains(errors, error => error.Contains("MonitoringMode"));
    }

    [Fact]
    public void Validate_RejectsPlainHttpForNonLoopbackBackend()
    {
        var options = TestOptions.Agent();
        options.Backend.BaseUrl = "http://192.168.1.50:5000";
        options.Backend.AllowHttpOnLoopback = true;

        var errors = AgentConfigurationValidator.Validate(options);

        Assert.Contains(errors, error => error.Contains("HTTPS"));
    }

    [Fact]
    public void Validate_RejectsLoopbackHttpUnlessExplicitlyAllowed()
    {
        var options = TestOptions.Agent();
        options.Backend.BaseUrl = "http://127.0.0.1:5216";

        var errors = AgentConfigurationValidator.Validate(options);

        Assert.Contains(errors, error => error.Contains("HTTPS"));
    }

    [Fact]
    public void Validate_AllowsLoopbackHttpWhenExplicitlyEnabled()
    {
        var options = TestOptions.Agent();
        options.Backend.BaseUrl = "http://127.0.0.1:5216";
        options.Backend.AllowHttpOnLoopback = true;

        var errors = AgentConfigurationValidator.Validate(options);

        Assert.Empty(errors);
    }

    [Fact]
    public void Validate_RejectsQueryStringInBackendUrl()
    {
        var options = TestOptions.Agent();
        options.Backend.BaseUrl = "https://localhost:7150/api?x=1";

        var errors = AgentConfigurationValidator.Validate(options);

        Assert.Contains(errors, error => error.Contains("query string"));
    }

    [Theory]
    [InlineData(0)]
    [InlineData(501)]
    public void Validate_RejectsBatchSizeOutsideBackendLimit(int batchSize)
    {
        var options = TestOptions.Agent();
        options.Backend.BatchSize = batchSize;

        var errors = AgentConfigurationValidator.Validate(options);

        Assert.Contains(errors, error => error.Contains("BatchSize"));
    }

    [Theory]
    [InlineData(99)]
    [InlineData(60_001)]
    public void Validate_RejectsInvalidEvePollInterval(int milliseconds)
    {
        var options = TestOptions.Agent();
        options.EvePollIntervalMilliseconds = milliseconds;

        var errors = AgentConfigurationValidator.Validate(options);

        Assert.Contains(errors, error => error.Contains("EvePollInterval"));
    }

    [Fact]
    public void Validate_RequiresQueuePath()
    {
        var options = TestOptions.Agent();
        options.Queue.Path = " ";

        var errors = AgentConfigurationValidator.Validate(options);

        Assert.Contains(errors, error => error.Contains("Queue:Path"));
    }

    [Fact]
    public void Validate_RequiresSuricataConfigurationPaths()
    {
        var options = TestOptions.Agent();
        options.Suricata.ConfigPath = "";
        options.Suricata.EveJsonPath = "";

        var errors = AgentConfigurationValidator.Validate(options);

        Assert.Contains(errors, error => error.Contains("ConfigPath"));
        Assert.Contains(errors, error => error.Contains("EveJsonPath"));
    }

    [Fact]
    public void Validate_RequiresHeartbeatIntervalWithinBounds()
    {
        var options = TestOptions.Agent();
        options.HeartbeatIntervalSeconds = 4;

        var errors = AgentConfigurationValidator.Validate(options);

        Assert.Contains(errors, error => error.Contains("HeartbeatInterval"));
    }

    [Theory]
    [InlineData("")]
    [InlineData(" ")]
    public void Validate_RequiresDataRoot(string dataRoot)
    {
        var options = TestOptions.Agent();
        options.DataRoot = dataRoot;

        var errors = AgentConfigurationValidator.Validate(options);

        Assert.Contains(errors, error => error.Contains("DataRoot"));
    }

    [Fact]
    public void Validate_RejectsRelativeDataRoot()
    {
        var options = TestOptions.Agent();
        options.DataRoot = "data";

        var errors = AgentConfigurationValidator.Validate(options);

        Assert.Contains(
            errors,
            error => error.Contains("DataRoot") &&
                     error.Contains("absolute", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public void Validate_AllowsEnvironmentVariableDataRoot()
    {
        var options = TestOptions.Agent();
        options.DataRoot = "%ProgramData%\\NetSentinel";

        var errors = AgentConfigurationValidator.Validate(options);

        Assert.Empty(errors);
    }

    [Fact]
    public void Validate_RequiresPersistentStateAndLoggingPaths()
    {
        var options = TestOptions.Agent();
        options.StateDirectory = "";
        options.Logging.FilePath = "";
        options.Backend.ApiKeyProtectedFile = "";
        options.Suricata.PidFilePath = "";
        options.Suricata.RulesDirectory = "";

        var errors = AgentConfigurationValidator.Validate(options);

        Assert.Contains(errors, error => error.Contains("StateDirectory"));
        Assert.Contains(errors, error => error.Contains("Logging:FilePath"));
        Assert.Contains(errors, error => error.Contains("ApiKeyProtectedFile"));
        Assert.Contains(errors, error => error.Contains("PidFilePath"));
        Assert.Contains(errors, error => error.Contains("RulesDirectory"));
    }
}
