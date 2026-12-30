using System.Text.Json;
using System.Text.Json.Serialization;

namespace UniqueRoute.Models;

public sealed class AppConfig
{
    public int LocalSocks5Port { get; set; } = 10808;
    public int TorSocksPort { get; set; } = 19050;
    public int TorControlPort { get; set; } = 19051;

    public bool EnableTor { get; set; } = true;
    public bool EnableSocks5Feeds { get; set; } = true;
    public bool EnableHttpFeeds { get; set; } = true;

    public bool AutoConnectOnLaunch { get; set; } = false;
    public bool IncludeChildrenDefault { get; set; } = true;

    public int CheckTimeoutSeconds { get; set; } = 6;
    public int MaxConcurrentChecks { get; set; } = 20;
    public int WarmPoolTarget { get; set; } = 8;
    public int MaxAutoRetriesPerRefresh { get; set; } = 50;

    public string RefreshHotkey { get; set; } = "Ctrl+Shift+R";
    public string HealthTestUrl { get; set; } = "https://api.ipify.org";

    /// <summary>
    /// DNS policy mode for ProxiFyre ("Direct" or "Proxy").
    /// Defaults to "Direct" because Tor / HTTP CONNECT / free TCP-only upstreams
    /// do not support SOCKS5 UDP ASSOCIATE for port-53 UDP DNS.
    /// </summary>
    public string ProxiFyreDnsMode { get; set; } = "Direct";

    public List<TargetExeEntry> TargetApps { get; set; } = new();

    public List<string> ProxyFeedUrls { get; set; } = new()
    {
        "https://raw.githubusercontent.com/TheSpeedX/PROXY-List/master/socks5.txt",
        "https://raw.githubusercontent.com/TheSpeedX/PROXY-List/master/http.txt",
        "https://raw.githubusercontent.com/monosans/proxy-list/main/proxies/socks5.txt",
        "https://raw.githubusercontent.com/monosans/proxy-list/main/proxies/http.txt",
        "https://raw.githubusercontent.com/hookzof/socks5_list/master/proxy.txt"
    };

    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        WriteIndented = true,
        PropertyNameCaseInsensitive = true,
        Converters = { new JsonStringEnumConverter() }
    };

    public static string ConfigPath => Path.Combine(AppContext.BaseDirectory, "config.json");

    public static AppConfig Load()
    {
        try
        {
            if (File.Exists(ConfigPath))
            {
                var json = File.ReadAllText(ConfigPath);
                var cfg = JsonSerializer.Deserialize<AppConfig>(json, JsonOptions);
                if (cfg != null)
                {
                    cfg.Sanitize();
                    return cfg;
                }
            }
        }
        catch
        {
            // Fall through to default config; caller logs issues if needed.
        }

        return new AppConfig();
    }

    public void Sanitize()
    {
        if (LocalSocks5Port is < 1024 or > 65535) LocalSocks5Port = 10808;
        if (TorSocksPort is < 1024 or > 65535) TorSocks5Port = 19050;
        if (TorControlPort is < 1024 or > 65535) TorControlPort = 19051;
        if (CheckTimeoutSeconds is < 2 or > 60) CheckTimeoutSeconds = 6;
        if (MaxConcurrentChecks is < 1 or > 100) MaxConcurrentChecks = 20;
        if (WarmPoolTarget is < 1 or > 50) WarmPoolTarget = 8;
        if (MaxAutoRetriesPerRefresh is < 5 or > 200) MaxAutoRetriesPerRefresh = 50;
        if (string.IsNullOrWhiteSpace(RefreshHotkey)) RefreshHotkey = "Ctrl+Shift+R";
        if (string.IsNullOrWhiteSpace(ProxiFyreDnsMode) ||
            (!ProxiFyreDnsMode.Equals("Direct", StringComparison.OrdinalIgnoreCase) &&
             !ProxiFyreDnsMode.Equals("Proxy", StringComparison.OrdinalIgnoreCase)))
        {
            ProxiFyreDnsMode = "Direct";
        }
        TargetApps ??= new List<TargetExeEntry>();
        ProxyFeedUrls ??= new List<string>();
    }

    public void SaveAtomic()
    {
        Sanitize();
        var dir = Path.GetDirectoryName(ConfigPath);
        if (!string.IsNullOrEmpty(dir))
            Directory.CreateDirectory(dir);

        var tempPath = ConfigPath + ".tmp";
        var json = JsonSerializer.Serialize(this, JsonOptions);
        using (var fs = new FileStream(tempPath, FileMode.Create, FileAccess.Write, FileShare.None))
        using (var sw = new StreamWriter(fs))
        {
            sw.Write(json);
            sw.Flush();
            fs.Flush(true);
        }

        File.Move(tempPath, ConfigPath, overwrite: true);
    }
}
