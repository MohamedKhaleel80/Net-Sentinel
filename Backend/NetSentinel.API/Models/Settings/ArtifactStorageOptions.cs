namespace NetSentinel.API.Models.Settings;

public sealed class ArtifactStorageOptions
{
    /// <summary>
    /// Root for uploaded captures and offline-analysis artifacts. Relative
    /// paths resolve against the backend content root. Environment variables
    /// are expanded. Capture/job state is stored in SQL Server, not here.
    /// </summary>
    public string RootPath { get; set; } =
        "%ProgramData%\\NetSentinel\\Data\\Artifacts";

    public long MaxUploadBytes { get; set; } = 256L * 1024 * 1024;

    public long MaxUserStorageBytes { get; set; } = 2L * 1024 * 1024 * 1024;

    public int RetentionDays { get; set; } = 30;

    public int MaxCaptureDurationSeconds { get; set; } = 600;

    public long MaxCaptureBytes { get; set; } = 100L * 1024 * 1024;

    public int MaxConcurrentCapturesPerSensor { get; set; } = 1;

    public int AnalysisTimeoutSeconds { get; set; } = 300;

    /// <summary>
    /// Maximum Suricata timeout the Windows Agent can apply (its own setting
    /// is clamped to 30-3600 seconds). The backend stale threshold uses this
    /// value so a long but valid Agent analysis is not failed early.
    /// </summary>
    public int MaxAgentAnalysisTimeoutSeconds { get; set; } = 3600;

    /// <summary>
    /// Extra time allowed after the maximum Agent analysis timeout before a
    /// Processing job with no progress is marked terminal.
    /// </summary>
    public int AnalysisStaleGraceSeconds { get; set; } = 300;

    public int MaxAnalysisResultBytes { get; set; } = 8 * 1024 * 1024;

    public bool RestrictDirectoryPermissions { get; set; } = true;
}
