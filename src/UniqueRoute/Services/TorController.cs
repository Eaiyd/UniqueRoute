using System.Diagnostics;
using System.Net.Sockets;
using System.Text;
using UniqueRoute.Models;

namespace UniqueRoute.Services;

/// <summary>
/// Manages an isolated Tor Expert Bundle background instance on custom ports
/// (never conflicting with an open Tor Browser) and pins specific exit relay
/// fingerprints via Cookie Auth + SETCONF ExitNodes + StrictNodes 1.
/// </summary>
public sealed class TorController : IDisposable
{
    private readonly LoggerService _logger;
    private readonly ProcessCleanup _processCleanup;
    private readonly SemaphoreSlim _controlLock = new(1, 1);

    private Process? _torProcess;
    private DateTimeOffset _lastNewNymUtc = DateTimeOffset.MinValue;
    private List<string> _exitFingerprints = new();
    private int _nextFingerprintIndex;
    private string? _lastPinnedFingerprint;
    private bool _disposed;

    public int SocksPort { get; private set; } = 19050;
    public int ControlPort { get; private set; } = 19051;
    public bool IsRunning => _torProcess != null && !_torProcess.HasExited;
    public int KnownExitRelayCount => _exitFingerprints.Count;

    public string TorExePath => Path.Combine(AppContext.BaseDirectory, "deps", "tor", "tor.exe");
    public string TorDataDir => Path.Combine(AppContext.BaseDirectory, "deps", "tor-data");
    public string CookieFilePath => Path.Combine(TorDataDir, "control_auth_cookie");

    public TorController(LoggerService logger, ProcessCleanup processCleanup)
    {
        _logger = logger;
        _processCleanup = processCleanup;
    }

    public bool IsBinaryPresent()
    {
        if (File.Exists(TorExePath)) return true;
        var alt = Path.Combine(AppContext.BaseDirectory, "deps", "tor", "tor", "tor.exe");
        return File.Exists(alt);
    }

    private string ResolveTorExePath()
    {
        if (File.Exists(TorExePath)) return TorExePath;
        var alt = Path.Combine(AppContext.BaseDirectory, "deps", "tor", "tor", "tor.exe");
        if (File.Exists(alt)) return alt;
        return TorExePath;
    }

    public async Task<bool> StartAsync(int socksPort, int controlPort, CancellationToken ct)
    {
        Stop();

        var exePath = ResolveTorExePath();
        if (!File.Exists(exePath))
        {
            _logger.Warn($"Tor Expert Bundle binary not found at: {TorExePath}");
            return false;
        }

        SocksPort = socksPort;
        ControlPort = controlPort;
        Directory.CreateDirectory(TorDataDir);

        var torrcPath = Path.Combine(TorDataDir, "torrc");
        var geoIpPath = FindGeoFile(Path.GetDirectoryName(exePath)!, "geoip");
        var geoIp6Path = FindGeoFile(Path.GetDirectoryName(exePath)!, "geoip6");

        var sb = new StringBuilder();
        sb.AppendLine($"SocksPort 127.0.0.1:{socksPort}");
        sb.AppendLine($"ControlPort 127.0.0.1:{controlPort}");
        static string TorPath(string p) => p.Replace('\\', '/');
        sb.AppendLine($"DataDirectory \"{TorPath(TorDataDir)}\"");
        sb.AppendLine("CookieAuthentication 1");
        sb.AppendLine($"CookieAuthFile \"{TorPath(CookieFilePath)}\"");
        sb.AppendLine("AvoidDiskWrites 1");
        sb.AppendLine("NewCircuitPeriod 30");
        sb.AppendLine("MaxCircuitDirtiness 600");
        sb.AppendLine("Log notice stdout");
        if (!string.IsNullOrEmpty(geoIpPath)) sb.AppendLine($"GeoIPFile \"{TorPath(geoIpPath)}\"");
        if (!string.IsNullOrEmpty(geoIp6Path)) sb.AppendLine($"GeoIPv6File \"{TorPath(geoIp6Path)}\"");

        File.WriteAllText(torrcPath, sb.ToString(), new UTF8Encoding(false));

        var psi = new ProcessStartInfo
        {
            FileName = exePath,
            Arguments = $"-f \"{torrcPath}\"",
            WorkingDirectory = Path.GetDirectoryName(exePath)!,
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true
        };

        var bootstrapped = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);

        _torProcess = new Process { StartInfo = psi, EnableRaisingEvents = true };
        _torProcess.OutputDataReceived += (_, e) =>
        {
            if (string.IsNullOrWhiteSpace(e.Data)) return;
            if (e.Data.Contains("Bootstrapped 100%", StringComparison.OrdinalIgnoreCase))
            {
                bootstrapped.TrySetResult(true);
            }
            else if (e.Data.Contains("[err]", StringComparison.OrdinalIgnoreCase) || e.Data.Contains("[warn]", StringComparison.OrdinalIgnoreCase))
            {
                _logger.Warn($"Tor: {e.Data}");
            }
        };
        _torProcess.ErrorDataReceived += (_, e) =>
        {
            if (!string.IsNullOrWhiteSpace(e.Data))
                _logger.Warn($"Tor stderr: {e.Data}");
        };
        _torProcess.Exited += (_, _) => bootstrapped.TrySetResult(false);

        if (!_torProcess.Start())
        {
            _logger.Error("Failed to start isolated Tor process.");
            return false;
        }

        _processCleanup.AttachProcess(_torProcess);
        _torProcess.BeginOutputReadLine();
        _torProcess.BeginErrorReadLine();

        _logger.Info($"Starting isolated Tor Expert Bundle on SocksPort 127.0.0.1:{socksPort}, ControlPort 127.0.0.1:{controlPort}...");

        using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        timeoutCts.CancelAfter(TimeSpan.FromSeconds(60));

        try
        {
            using (timeoutCts.Token.Register(() => bootstrapped.TrySetCanceled()))
            {
                bool ok = await bootstrapped.Task.ConfigureAwait(false);
                if (!ok)
                {
                    _logger.Error("Tor exited before completing bootstrap.");
                    return false;
                }
            }
        }
        catch (OperationCanceledException)
        {
            _logger.Warn("Tor bootstrap timed out after 60s. Check network/firewall.");
            return false;
        }

        _logger.Success("Tor bootstrapped 100%. Loading live exit relay fingerprints...");
        await RefreshExitRelayListAsync(ct).ConfigureAwait(false);
        return true;
    }

    public async Task<int> RefreshExitRelayListAsync(CancellationToken ct)
    {
        if (!IsRunning) return 0;

        await _controlLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            var resp = await SendControlCommandAsync("GETINFO ns/all", ct).ConfigureAwait(false);
            var parsed = ParseExitFingerprints(resp);

            // Shuffle so each user session walks relays in a fresh order
            var rng = Random.Shared;
            for (int i = parsed.Count - 1; i > 0; i--)
            {
                int j = rng.Next(i + 1);
                (parsed[i], parsed[j]) = (parsed[j], parsed[i]);
            }

            _exitFingerprints = parsed;
            _nextFingerprintIndex = 0;
            _logger.Info($"Loaded {_exitFingerprints.Count} live Tor Exit relay fingerprints.");
            return _exitFingerprints.Count;
        }
        catch (Exception ex)
        {
            _logger.Warn($"Could not load Tor exit fingerprints: {ex.Message}");
            return 0;
        }
        finally
        {
            _controlLock.Release();
        }
    }

    public List<ProxyCandidate> GetNextTorBatch(int count)
    {
        var list = new List<ProxyCandidate>();
        if (!IsRunning || _exitFingerprints.Count == 0) return list;

        lock (this)
        {
            int added = 0;
            while (added < count && _exitFingerprints.Count > 0)
            {
                if (_nextFingerprintIndex >= _exitFingerprints.Count)
                {
                    _nextFingerprintIndex = 0;
                    break;
                }

                var fp = _exitFingerprints[_nextFingerprintIndex++];
                list.Add(new ProxyCandidate
                {
                    Kind = ProxySourceKind.Tor,
                    Host = "127.0.0.1",
                    Port = SocksPort,
                    TorExitFingerprint = fp
                });
                added++;
            }
        }

        return list;
    }

    /// <summary>
    /// Pins a specific Tor exit relay fingerprint via ControlPort and rotates the circuit,
    /// respecting Tor's 10-second NEWNYM rate limit.
    /// </summary>
    public async Task<bool> PinExitNodeAndNewNymAsync(string fingerprint, CancellationToken ct)
    {
        if (!IsRunning || string.IsNullOrWhiteSpace(fingerprint)) return false;

        await _controlLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            var fp = fingerprint.Trim().ToUpperInvariant();
            if (!string.Equals(_lastPinnedFingerprint, fp, StringComparison.OrdinalIgnoreCase))
            {
                var setResp = await SendControlCommandAsync($"SETCONF ExitNodes={fp} StrictNodes=1", ct).ConfigureAwait(false);
                if (!setResp.StartsWith("250", StringComparison.Ordinal))
                {
                    _logger.Warn($"Tor SETCONF ExitNodes failed: {setResp.Trim()}");
                    return false;
                }
                _lastPinnedFingerprint = fp;
            }

            // Respect Tor's 10-second NEWNYM cooldown
            var elapsed = DateTimeOffset.UtcNow - _lastNewNymUtc;
            if (elapsed < TimeSpan.FromSeconds(10.5))
            {
                var wait = TimeSpan.FromSeconds(10.5) - elapsed;
                await Task.Delay(wait, ct).ConfigureAwait(false);
            }

            var nymResp = await SendControlCommandAsync("SIGNAL NEWNYM", ct).ConfigureAwait(false);
            _lastNewNymUtc = DateTimeOffset.UtcNow;
            if (!nymResp.StartsWith("250", StringComparison.Ordinal))
            {
                _logger.Warn($"Tor SIGNAL NEWNYM failed: {nymResp.Trim()}");
                return false;
            }

            return true;
        }
        catch (Exception ex)
        {
            _logger.Warn($"Tor control error while pinning exit {fingerprint}: {ex.Message}");
            return false;
        }
        finally
        {
            _controlLock.Release();
        }
    }

    public async Task ClearExitPinAsync(CancellationToken ct)
    {
        if (!IsRunning) return;
        await _controlLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            await SendControlCommandAsync("RESETCONF ExitNodes StrictNodes", ct).ConfigureAwait(false);
            _lastPinnedFingerprint = null;
        }
        catch { }
        finally
        {
            _controlLock.Release();
        }
    }

    private async Task<string> SendControlCommandAsync(string command, CancellationToken ct)
    {
        if (!File.Exists(CookieFilePath))
            throw new FileNotFoundException("Tor control_auth_cookie not found.", CookieFilePath);

        var cookieBytes = await File.ReadAllBytesAsync(CookieFilePath, ct).ConfigureAwait(false);
        var cookieHex = Convert.ToHexString(cookieBytes);

        using var client = new TcpClient();
        await client.ConnectAsync("127.0.0.1", ControlPort, ct).ConfigureAwait(false);
        using var stream = client.GetStream();
        using var writer = new StreamWriter(stream, new UTF8Encoding(false), leaveOpen: true) { NewLine = "\r\n", AutoFlush = true };
        using var reader = new StreamReader(stream, Encoding.ASCII, leaveOpen: true);

        await writer.WriteLineAsync($"AUTHENTICATE {cookieHex}").ConfigureAwait(false);
        var authLine = await reader.ReadLineAsync(ct).ConfigureAwait(false);
        if (authLine == null || !authLine.StartsWith("250", StringComparison.Ordinal))
            throw new IOException($"Tor ControlPort auth failed: {authLine}");

        await writer.WriteLineAsync(command).ConfigureAwait(false);
        var sb = new StringBuilder();
        while (true)
        {
            var line = await reader.ReadLineAsync(ct).ConfigureAwait(false);
            if (line == null) break;
            sb.AppendLine(line);
            if (line.Length >= 4 && line[3] == ' ' && char.IsDigit(line[0]) && char.IsDigit(line[1]) && char.IsDigit(line[2]))
                break;
            if (line.Length == 3 && char.IsDigit(line[0]) && char.IsDigit(line[1]) && char.IsDigit(line[2]))
                break;
        }

        return sb.ToString();
    }

    private static List<string> ParseExitFingerprints(string nsAllResponse)
    {
        var result = new List<string>();
        string? currentFingerprint = null;

        using var sr = new StringReader(nsAllResponse);
        string? line;
        while ((line = sr.ReadLine()) != null)
        {
            if (line.StartsWith("r ", StringComparison.Ordinal))
            {
                currentFingerprint = null;
                var parts = line.Split(' ', StringSplitOptions.RemoveEmptyEntries);
                if (parts.Length >= 3)
                {
                    var b64 = parts[2];
                    while (b64.Length % 4 != 0) b64 += "=";
                    try
                    {
                        var bytes = Convert.FromBase64String(b64);
                        if (bytes.Length == 20)
                        {
                            currentFingerprint = Convert.ToHexString(bytes);
                        }
                    }
                    catch { }
                }
            }
            else if (currentFingerprint != null && line.StartsWith("s ", StringComparison.Ordinal))
            {
                var flags = line.Split(' ', StringSplitOptions.RemoveEmptyEntries);
                bool isExit = false, isRunning = false, isValid = false, isBadExit = false;
                for (int i = 1; i < flags.Length; i++)
                {
                    switch (flags[i])
                    {
                        case "Exit": isExit = true; break;
                        case "Running": isRunning = true; break;
                        case "Valid": isValid = true; break;
                        case "BadExit": isBadExit = true; break;
                    }
                }

                if (isExit && isRunning && isValid && !isBadExit)
                {
                    result.Add(currentFingerprint);
                }

                currentFingerprint = null;
            }
        }

        return result;
    }

    private static string? FindGeoFile(string torBinDir, string fileName)
    {
        var candidates = new[]
        {
            Path.Combine(torBinDir, fileName),
            Path.Combine(torBinDir, "..", "data", fileName),
            Path.Combine(AppContext.BaseDirectory, "deps", "tor", "data", fileName)
        };
        return candidates.FirstOrDefault(File.Exists);
    }

    public void Stop()
    {
        try
        {
            if (_torProcess != null)
            {
                if (!_torProcess.HasExited)
                {
                    _torProcess.Kill(entireProcessTree: true);
                    _torProcess.WaitForExit(3000);
                }
                _torProcess.Dispose();
                _torProcess = null;
            }
        }
        catch { }
        finally
        {
            _lastPinnedFingerprint = null;
        }
    }

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        Stop();
        _controlLock.Dispose();
    }
}
