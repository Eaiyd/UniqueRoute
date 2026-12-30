namespace UniqueRoute.Models;

public enum ProxySourceKind
{
    Tor,
    Socks5,
    Http
}

public sealed class ProxyCandidate
{
    public ProxySourceKind Kind { get; init; }
    public string Host { get; init; } = string.Empty;
    public int Port { get; init; }
    public string? Username { get; init; }
    public string? Password { get; init; }

    /// <summary>
    /// Tor relay 40-char hex fingerprint when Kind == ProxySourceKind.Tor.
    /// </summary>
    public string? TorExitFingerprint { get; init; }

    /// <summary>
    /// Verified public exit IP returned by an HTTPS IP-echo endpoint through this proxy.
    /// </summary>
    public string? VerifiedExitIp { get; set; }

    /// <summary>
    /// Measured round-trip latency in milliseconds for the HTTPS verification request.
    /// </summary>
    public long LatencyMs { get; set; }

    public DateTimeOffset CheckedAt { get; set; } = DateTimeOffset.Now;

    public string DisplaySource => Kind switch
    {
        ProxySourceKind.Tor => "Tor",
        ProxySourceKind.Socks5 => "SOCKS5",
        ProxySourceKind.Http => "HTTP",
        _ => Kind.ToString()
    };

    public string Key => Kind == ProxySourceKind.Tor && !string.IsNullOrWhiteSpace(TorExitFingerprint)
        ? $"TOR:{TorExitFingerprint.ToUpperInvariant()}"
        : $"{Kind}:{Host}:{Port}".ToUpperInvariant();

    public override string ToString() =>
        Kind == ProxySourceKind.Tor && !string.IsNullOrWhiteSpace(TorExitFingerprint)
            ? $"Tor ({TorExitFingerprint[..Math.Min(8, TorExitFingerprint.Length)]}...)"
            : $"{DisplaySource} {Host}:{Port}";
}
