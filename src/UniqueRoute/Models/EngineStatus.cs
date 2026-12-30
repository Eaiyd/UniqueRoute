namespace UniqueRoute.Models;

public enum EngineConnectionState
{
    Disconnected,
    Connecting,
    Connected,
    Rotating,
    Error
}

public sealed class EngineStatusSnapshot
{
    public EngineConnectionState State { get; init; } = EngineConnectionState.Disconnected;
    public string? ActiveExitIp { get; init; }
    public string ActiveSource { get; init; } = "—";
    public long LatencyMs { get; init; }
    public bool KillSwitchArmed { get; init; }
    public int UsedUniqueIps { get; init; }
    public int WarmReadyCount { get; init; }
    public int SkippedCount { get; init; }
    public int RawPoolCount { get; init; }
    public string? Message { get; init; }
}
