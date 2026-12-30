namespace UniqueRoute.Models;

public enum IpRecordStatus
{
    USED,
    MANUAL_SKIP,
    DEAD,
    DUPLICATE_SKIPPED,
    SELF_IP_BLOCKED
}

public sealed class UsedIpRecord
{
    public string Ip { get; set; } = string.Empty;
    public DateTimeOffset Timestamp { get; set; } = DateTimeOffset.Now;
    public string Source { get; set; } = string.Empty;
    public string Status { get; set; } = nameof(IpRecordStatus.USED);
    public long LatencyMs { get; set; }
    public string? Note { get; set; }
}
