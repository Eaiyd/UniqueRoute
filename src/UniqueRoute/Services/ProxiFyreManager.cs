using System.Diagnostics;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using UniqueRoute.Models;

namespace UniqueRoute.Services;

/// <summary>
/// Manages ProxiFyre (wiresock/proxifyre, AGPLv3) in portable console mode inside deps/proxifyre/.
/// Generates app-config.json using the verified official schema (v2.10+/v2.11+):
/// - id, enabled, appNames, includeChildren, socks5ProxyEndpoint, socks5Transport,
///   supportedProtocols, supportedAddressFamilies, bypassLan, excludes, dns.
/// </summary>
public sealed class ProxiFyreManager : IDisposable
{
    private readonly LoggerService _logger;
    private readonly ProcessCleanup _processCleanup;
    private Process? _process;
    private volatile bool _intentionalStop;
    private bool _disposed;

    public string ProxiFyreDir => Path.Combine(AppContext.BaseDirectory, "deps", "proxifyre");
    public string ProxiFyreExePath => Path.Combine(ProxiFyreDir, "ProxiFyre.exe");
    public string AppConfigPath => Path.Combine(ProxiFyreDir, "app-config.json");
    public bool IsRunning
    {
        get
        {
            try { return _process != null && !_process.HasExited; }
            catch { return false; }
        }
    }
    public DateTimeOffset? StartedAtUtc { get; private set; }
    public event Action<int>? ProcessExitedUnexpectedly;

    public ProxiFyreManager(LoggerService logger, ProcessCleanup processCleanup)
    {
        _logger = logger;
        _processCleanup = processCleanup;
    }

    public bool IsBinaryPresent() => File.Exists(ResolveExePath());

    private string ResolveExePath()
    {
        if (File.Exists(ProxiFyreExePath)) return ProxiFyreExePath;
        // Support nested zip extraction folders inside deps/proxifyre/
        if (Directory.Exists(ProxiFyreDir))
        {
            var match = Directory.EnumerateFiles(ProxiFyreDir, "ProxiFyre.exe", SearchOption.AllDirectories)
                .FirstOrDefault();
            if (match != null) return match;
        }
        return ProxiFyreExePath;
    }

    public void WriteAppConfigAtomic(AppConfig config, int localSocks5Port)
    {
        var exePath = ResolveExePath();
        var configDir = Path.GetDirectoryName(exePath) ?? ProxiFyreDir;
        Directory.CreateDirectory(configDir);

        var enabledApps = config.TargetApps
            .Where(a => a.Enabled && !string.IsNullOrWhiteSpace(a.FilePath))
            .ToList();

        var proxies = new List<ProxiFyreProxyRule>();

        var withChildren = enabledApps
            .Where(a => a.IncludeChildren)
            .Select(a => a.FileName)
            .Where(n => !string.IsNullOrWhiteSpace(n))
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToList();

        var withoutChildren = enabledApps
            .Where(a => !a.IncludeChildren)
            .Select(a => a.FileName)
            .Where(n => !string.IsNullOrWhiteSpace(n))
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToList();

        if (withChildren.Count > 0)
        {
            proxies.Add(new ProxiFyreProxyRule
            {
                Id = "uniqueroute-local",
                Enabled = true,
                AppNames = withChildren,
                IncludeChildren = true,
                Socks5ProxyEndpoint = $"127.0.0.1:{localSocks5Port}",
                Socks5Transport = "TCP",
                SupportedProtocols = new List<string> { "TCP", "UDP" },
                SupportedAddressFamilies = new List<string> { "IPv4", "IPv6" }
            });
        }

        if (withoutChildren.Count > 0)
        {
            proxies.Add(new ProxiFyreProxyRule
            {
                Id = withChildren.Count == 0 ? "uniqueroute-local" : "uniqueroute-local-no-children",
                Enabled = true,
                AppNames = withoutChildren,
                IncludeChildren = false,
                Socks5ProxyEndpoint = $"127.0.0.1:{localSocks5Port}",
                Socks5Transport = "TCP",
                SupportedProtocols = new List<string> { "TCP", "UDP" },
                SupportedAddressFamilies = new List<string> { "IPv4", "IPv6" }
            });
        }

        var dnsMode = config.ProxiFyreDnsMode.Equals("Proxy", StringComparison.OrdinalIgnoreCase) && proxies.Count > 0
            ? new ProxiFyreDnsPolicy
            {
                Mode = "Proxy",
                ProxyId = proxies[0].Id,
                ServerOverride = "1.1.1.1"
            }
            : new ProxiFyreDnsPolicy
            {
                Mode = "Direct"
            };

        var pfConfig = new ProxiFyreConfig
        {
            LogLevel = "Info",
            BypassLan = true,
            Proxies = proxies,
            Excludes = new List<string> { "UniqueRoute.exe", "tor.exe", "ProxiFyre.exe" },
            Dns = dnsMode
        };

        var options = new JsonSerializerOptions
        {
            WriteIndented = true,
            DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull
        };

        var targetConfigPath = Path.Combine(configDir, "app-config.json");
        var tempPath = targetConfigPath + ".tmp";
        var json = JsonSerializer.Serialize(pfConfig, options);

        using (var fs = new FileStream(tempPath, FileMode.Create, FileAccess.Write, FileShare.None))
        using (var sw = new StreamWriter(fs, new UTF8Encoding(false)))
        {
            sw.Write(json);
            sw.Flush();
            fs.Flush(true);
        }

        File.Move(tempPath, targetConfigPath, overwrite: true);
        _logger.Info($"Wrote ProxiFyre app-config.json ({enabledApps.Count} active target app(s), DNS mode: {dnsMode.Mode}).");
    }

    public bool Start(AppConfig config, int localSocks5Port)
    {
        Stop();

        var exePath = ResolveExePath();
        if (!File.Exists(exePath))
        {
            _logger.Warn($"ProxiFyre binary not found at: {ProxiFyreExePath}");
            return false;
        }

        var enabledApps = config.TargetApps.Where(a => a.Enabled && !string.IsNullOrWhiteSpace(a.FilePath)).ToList();
        if (enabledApps.Count == 0)
        {
            _logger.Warn("No target .exe applications enabled. Add and enable at least one .exe on the Dashboard tab to route traffic through ProxiFyre.");
            return false;
        }

        WriteAppConfigAtomic(config, localSocks5Port);

        var psi = new ProcessStartInfo
        {
            FileName = exePath,
            WorkingDirectory = Path.GetDirectoryName(exePath)!,
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true
        };

        try
        {
            _process = new Process { StartInfo = psi, EnableRaisingEvents = true };
            _process.OutputDataReceived += (_, e) =>
            {
                if (!string.IsNullOrWhiteSpace(e.Data))
                {
                    if (e.Data.Contains("error", StringComparison.OrdinalIgnoreCase) ||
                        e.Data.Contains("fail", StringComparison.OrdinalIgnoreCase))
                    {
                        _logger.Warn($"ProxiFyre: {e.Data}");
                    }
                }
            };
            _process.ErrorDataReceived += (_, e) =>
            {
                if (!string.IsNullOrWhiteSpace(e.Data))
                    _logger.Warn($"ProxiFyre stderr: {e.Data}");
            };
            _process.Exited += (s, _) =>
            {
                if (_intentionalStop || _disposed) return;
                int code = -1;
                try { if (s is Process proc) code = proc.ExitCode; } catch { }
                _logger.Error($"ProxiFyre.exe exited unexpectedly (code {code}). Per-app routing is STOPPED.");
                ProcessExitedUnexpectedly?.Invoke(code);
            };

            if (!_process.Start())
            {
                _logger.Error("Failed to launch ProxiFyre.exe.");
                return false;
            }

            _processCleanup.AttachProcess(_process);
            _process.BeginOutputReadLine();
            _process.BeginErrorReadLine();

            _intentionalStop = false;
            StartedAtUtc = DateTimeOffset.UtcNow;
            _logger.Success($"ProxiFyre started (PID {_process.Id}) routing {enabledApps.Count} app(s) (TCP+UDP leak block) -> 127.0.0.1:{localSocks5Port}.");
            return true;
        }
        catch (Exception ex)
        {
            _logger.Error("Exception starting ProxiFyre.exe", ex);
            return false;
        }
    }

    public void Stop()
    {
        _intentionalStop = true;
        try
        {
            if (_process != null)
            {
                if (!_process.HasExited)
                {
                    _process.Kill(entireProcessTree: true);
                    _process.WaitForExit(3000);
                }
                _process.Dispose();
                _process = null;
                StartedAtUtc = null;
                _logger.Info("ProxiFyre stopped.");
            }
        }
        catch { }
    }

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        Stop();
    }

    private sealed class ProxiFyreConfig
    {
        [JsonPropertyName("logLevel")]
        public string LogLevel { get; set; } = "Info";

        [JsonPropertyName("bypassLan")]
        public bool BypassLan { get; set; } = true;

        [JsonPropertyName("proxies")]
        public List<ProxiFyreProxyRule> Proxies { get; set; } = new();

        [JsonPropertyName("excludes")]
        public List<string> Excludes { get; set; } = new();

        [JsonPropertyName("dns")]
        public ProxiFyreDnsPolicy? Dns { get; set; }
    }

    private sealed class ProxiFyreProxyRule
    {
        [JsonPropertyName("id")]
        public string? Id { get; set; }

        [JsonPropertyName("enabled")]
        public bool Enabled { get; set; } = true;

        [JsonPropertyName("appNames")]
        public List<string> AppNames { get; set; } = new();

        [JsonPropertyName("includeChildren")]
        public bool IncludeChildren { get; set; } = true;

        [JsonPropertyName("socks5ProxyEndpoint")]
        public string Socks5ProxyEndpoint { get; set; } = "127.0.0.1:10808";

        [JsonPropertyName("socks5Transport")]
        public string Socks5Transport { get; set; } = "TCP";

        [JsonPropertyName("supportedProtocols")]
        public List<string> SupportedProtocols { get; set; } = new() { "TCP", "UDP" };

        [JsonPropertyName("supportedAddressFamilies")]
        public List<string> SupportedAddressFamilies { get; set; } = new() { "IPv4", "IPv6" };
    }

    private sealed class ProxiFyreDnsPolicy
    {
        [JsonPropertyName("mode")]
        public string Mode { get; set; } = "Direct";

        [JsonPropertyName("proxyId")]
        public string? ProxyId { get; set; }

        [JsonPropertyName("serverOverride")]
        public string? ServerOverride { get; set; }
    }
}
