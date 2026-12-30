using System.Formats.Tar;
using System.IO.Compression;
using System.Security.Principal;
using System.Text.Json;
using System.Text.RegularExpressions;
using Microsoft.Win32;

namespace UniqueRoute.Services;

public sealed class EnvironmentStatus
{
    public bool IsAdmin { get; init; }
    public bool IsWinpkFilterInstalled { get; init; }
    public bool IsProxiFyrePresent { get; init; }
    public bool IsTorPresent { get; init; }
}

/// <summary>
/// Checks prerequisites and downloads verified official dependencies into deps/.
/// - ProxiFyre: https://api.github.com/repos/wiresock/proxifyre/releases/latest
/// - Windows Packet Filter: https://www.ntkernel.com/windows-packet-filter/download/
/// - Tor Expert Bundle: https://download.torproject.org/tor/ (archive.torproject.org)
/// </summary>
public sealed partial class DependencyManager
{
    public const string WinpkFilterDownloadPageUrl = "https://www.ntkernel.com/windows-packet-filter/download/";
    public const string ProxiFyreReleasesPageUrl = "https://github.com/wiresock/proxifyre/releases/latest";
    public const string ProxiFyreLatestApiUrl = "https://api.github.com/repos/wiresock/proxifyre/releases/latest";
    public const string TorDownloadPageUrl = "https://download.torproject.org/tor/";

    private readonly LoggerService _logger;
    private readonly HttpClient _httpClient;

    public string ProxiFyreDir => Path.Combine(AppContext.BaseDirectory, "deps", "proxifyre");
    public string TorDir => Path.Combine(AppContext.BaseDirectory, "deps", "tor");

    public DependencyManager(LoggerService logger)
    {
        _logger = logger;
        var handler = new SocketsHttpHandler
        {
            UseProxy = false,
            AutomaticDecompression = System.Net.DecompressionMethods.All,
            ConnectTimeout = TimeSpan.FromSeconds(15)
        };
        _httpClient = new HttpClient(handler)
        {
            Timeout = TimeSpan.FromMinutes(3)
        };
        _httpClient.DefaultRequestHeaders.UserAgent.ParseAdd("UniqueRoute/1.0 (+https://github.com/wiresock/proxifyre)");
    }

    public EnvironmentStatus CheckEnvironment(ProxiFyreManager proxiFyre, TorController tor)
    {
        return new EnvironmentStatus
        {
            IsAdmin = IsAdministrator(),
            IsWinpkFilterInstalled = IsWinpkFilterDriverInstalled(),
            IsProxiFyrePresent = proxiFyre.IsBinaryPresent(),
            IsTorPresent = tor.IsBinaryPresent()
        };
    }

    public static bool IsAdministrator()
    {
        if (!OperatingSystem.IsWindows()) return false;
        try
        {
            using var identity = WindowsIdentity.GetCurrent();
            var principal = new WindowsPrincipal(identity);
            return principal.IsInRole(WindowsBuiltInRole.Administrator);
        }
        catch
        {
            return false;
        }
    }

    public static bool IsWinpkFilterDriverInstalled()
    {
        if (!OperatingSystem.IsWindows()) return false;
        try
        {
            var sysDir = Environment.GetFolderPath(Environment.SpecialFolder.System);
            var driverPath = Path.Combine(sysDir, "drivers", "ndisrd.sys");
            if (File.Exists(driverPath)) return true;

            using var key = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\ndisrd");
            if (key != null) return true;

            var programFiles = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
            if (Directory.Exists(Path.Combine(programFiles, "Windows Packet Filter"))) return true;
        }
        catch
        {
            // Ignore registry/permission probe errors.
        }
        return false;
    }

    public async Task<(bool Ok, string Message)> DownloadProxiFyreAsync(CancellationToken ct)
    {
        try
        {
            _logger.Info("Querying official wiresock/proxifyre latest release metadata...");
            using var req = new HttpRequestMessage(HttpMethod.Get, ProxiFyreLatestApiUrl);
            req.Headers.Accept.ParseAdd("application/vnd.github+json");
            using var resp = await _httpClient.SendAsync(req, ct).ConfigureAwait(false);
            resp.EnsureSuccessStatusCode();

            var json = await resp.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
            using var doc = JsonDocument.Parse(json);

            string? zipUrl = null;
            string? zipName = null;
            string? setupUrl = null;

            if (doc.RootElement.TryGetProperty("assets", out var assets) && assets.ValueKind == JsonValueKind.Array)
            {
                foreach (var asset in assets.EnumerateArray())
                {
                    var name = asset.TryGetProperty("name", out var np) ? np.GetString() : null;
                    var url = asset.TryGetProperty("browser_download_url", out var up) ? up.GetString() : null;
                    if (string.IsNullOrEmpty(name) || string.IsNullOrEmpty(url)) continue;

                    if (name.EndsWith("-x64.zip", StringComparison.OrdinalIgnoreCase) &&
                        !name.Contains("sha256", StringComparison.OrdinalIgnoreCase))
                    {
                        zipUrl = url;
                        zipName = name;
                        break;
                    }
                    if (name.EndsWith("-win-x64-setup.exe", StringComparison.OrdinalIgnoreCase))
                    {
                        setupUrl = url;
                    }
                }
            }

            if (zipUrl == null)
            {
                var fallbackMsg = setupUrl != null
                    ? $"Latest release does not publish a standalone x64 ZIP. Download the setup installer manually from: {ProxiFyreReleasesPageUrl}"
                    : $"Could not locate x64 ZIP asset on latest ProxiFyre release. Visit: {ProxiFyreReleasesPageUrl}";
                _logger.Warn(fallbackMsg);
                return (false, fallbackMsg);
            }

            Directory.CreateDirectory(ProxiFyreDir);
            var tempZip = Path.Combine(Path.GetTempPath(), $"proxifyre-{Guid.NewGuid():N}.zip");
            try
            {
                _logger.Info($"Downloading {zipName}...");
                await DownloadFileAsync(zipUrl, tempZip, ct).ConfigureAwait(false);

                _logger.Info("Extracting ProxiFyre to deps/proxifyre/...");
                ZipFile.ExtractToDirectory(tempZip, ProxiFyreDir, overwriteFiles: true);
                _logger.Success($"ProxiFyre extracted successfully to {ProxiFyreDir}");
                return (true, $"Installed {zipName} into deps/proxifyre/.");
            }
            finally
            {
                try { if (File.Exists(tempZip)) File.Delete(tempZip); } catch { }
            }
        }
        catch (Exception ex)
        {
            _logger.Error("Failed downloading ProxiFyre", ex);
            return (false, $"Download failed: {ex.Message}. You can place ProxiFyre.exe manually in deps/proxifyre/.");
        }
    }

    public async Task<(bool Ok, string Message)> DownloadTorExpertBundleAsync(CancellationToken ct)
    {
        try
        {
            _logger.Info("Resolving latest Tor Expert Bundle version from download.torproject.org...");
            var html = await _httpClient.GetStringAsync(TorDownloadPageUrl, ct).ConfigureAwait(false);

            string? tarUrl = null;
            var match = TorExpertBundleRegex().Match(html);
            if (match.Success)
            {
                tarUrl = match.Value;
                if (tarUrl.StartsWith('/'))
                {
                    tarUrl = "https://download.torproject.org" + tarUrl;
                }
            }
            else
            {
                // Fallback: extract version string like 16.0.4 from the official page
                var verMatch = TorVersionRegex().Match(html);
                if (verMatch.Success)
                {
                    var ver = verMatch.Groups[1].Value;
                    tarUrl = $"https://archive.torproject.org/tor-package-archive/torbrowser/{ver}/tor-expert-bundle-windows-x86_64-{ver}.tar.gz";
                }
            }

            if (tarUrl == null)
            {
                const string msg = "Could not auto-detect Tor Expert Bundle URL. Download manually from https://download.torproject.org/tor/ and extract into deps/tor/.";
                _logger.Warn(msg);
                return (false, msg);
            }

            Directory.CreateDirectory(TorDir);
            var tempTar = Path.Combine(Path.GetTempPath(), $"tor-expert-{Guid.NewGuid():N}.tar.gz");
            try
            {
                _logger.Info($"Downloading Tor Expert Bundle: {tarUrl}");
                await DownloadFileAsync(tarUrl, tempTar, ct).ConfigureAwait(false);

                _logger.Info("Extracting Tor Expert Bundle to deps/tor/...");
                await using (var fs = File.OpenRead(tempTar))
                await using (var gz = new GZipStream(fs, CompressionMode.Decompress))
                {
                    await TarFile.ExtractToDirectoryAsync(gz, TorDir, overwriteFiles: true, ct).ConfigureAwait(false);
                }

                _logger.Success($"Tor Expert Bundle extracted to {TorDir}");
                return (true, "Tor Expert Bundle extracted into deps/tor/.");
            }
            finally
            {
                try { if (File.Exists(tempTar)) File.Delete(tempTar); } catch { }
            }
        }
        catch (Exception ex)
        {
            _logger.Error("Failed downloading Tor Expert Bundle", ex);
            return (false, $"Download failed: {ex.Message}. You can extract tor.exe manually into deps/tor/.");
        }
    }

    private async Task DownloadFileAsync(string url, string destinationPath, CancellationToken ct)
    {
        using var resp = await _httpClient.GetAsync(url, HttpCompletionOption.ResponseHeadersRead, ct).ConfigureAwait(false);
        resp.EnsureSuccessStatusCode();
        await using var input = await resp.Content.ReadAsStreamAsync(ct).ConfigureAwait(false);
        await using var output = new FileStream(destinationPath, FileMode.Create, FileAccess.Write, FileShare.None);
        await input.CopyToAsync(output, ct).ConfigureAwait(false);
    }

    [GeneratedRegex(@"https?://[^\s""'<>]+tor-expert-bundle-windows-x86_64-[\d\.]+\.tar\.gz", RegexOptions.IgnoreCase | RegexOptions.Compiled)]
    private static partial Regex TorExpertBundleRegex();

    [GeneratedRegex(@"\b(\d+\.\d+\.\d+)\b(?=\s*\(tor\s)", RegexOptions.IgnoreCase | RegexOptions.Compiled)]
    private static partial Regex TorVersionRegex();
}
