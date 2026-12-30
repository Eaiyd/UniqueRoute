using System.Collections.Concurrent;
using System.Diagnostics;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Text;
using UniqueRoute.Models;

namespace UniqueRoute.Services;

public sealed class HealthCheckPool : IDisposable
{
    private static readonly string[] IpEchoEndpoints =
    {
        "https://api.ipify.org",
        "https://ifconfig.me/ip",
        "https://icanhazip.com"
    };

    private readonly LoggerService _logger;
    private readonly UsedIpStore _usedIpStore;
    private readonly TorController _torController;
    private readonly ProxyScraperService _scraper;

    private readonly ConcurrentQueue<ProxyCandidate> _rawQueue = new();
    private readonly ConcurrentQueue<ProxyCandidate> _warmQueue = new();
    private readonly ConcurrentDictionary<string, byte> _seenKeys = new(StringComparer.OrdinalIgnoreCase);

    private CancellationTokenSource? _workerCts;
    private Task? _workerTask;
    private volatile AppConfig? _activeConfig;
    private int _skippedCount;
    private int _disposed;

    public int WarmReadyCount => _warmQueue.Count;
    public int RawPoolCount => _rawQueue.Count;
    public int SkippedCount => Volatile.Read(ref _skippedCount);

    public event Action? PoolStatsChanged;

    public HealthCheckPool(
        LoggerService logger,
        UsedIpStore usedIpStore,
        TorController torController,
        ProxyScraperService scraper)
    {
        _logger = logger;
        _usedIpStore = usedIpStore;
        _torController = torController;
        _scraper = scraper;
    }

    public async Task<string?> DetectRealPublicIpAsync(CancellationToken ct)
    {
        using var handler = new SocketsHttpHandler
        {
            UseProxy = false,
            ConnectTimeout = TimeSpan.FromSeconds(8)
        };
        using var client = new HttpClient(handler) { Timeout = TimeSpan.FromSeconds(10) };
        client.DefaultRequestHeaders.UserAgent.ParseAdd("UniqueRoute/1.0");

        foreach (var url in IpEchoEndpoints)
        {
            try
            {
                var body = (await client.GetStringAsync(url, ct).ConfigureAwait(false)).Trim();
                if (IPAddress.TryParse(body, out var ip))
                {
                    var normalized = ip.ToString();
                    _usedIpStore.SelfIp = normalized;
                    return normalized;
                }
            }
            catch
            {
                // Try next echo endpoint.
            }
        }

        return null;
    }

    public void EnqueueRawCandidates(IEnumerable<ProxyCandidate> candidates)
    {
        int added = 0;
        foreach (var c in candidates)
        {
            if (_seenKeys.TryAdd(c.Key, 0))
            {
                _rawQueue.Enqueue(c);
                added++;
            }
        }

        if (added > 0)
        {
            PoolStatsChanged?.Invoke();
        }
    }

    public void ClearUnusedPoolCache()
    {
        while (_rawQueue.TryDequeue(out _)) { }
        while (_warmQueue.TryDequeue(out _)) { }
        _seenKeys.Clear();
        Interlocked.Exchange(ref _skippedCount, 0);
        PoolStatsChanged?.Invoke();
    }

    public void StartBackgroundWarmup(AppConfig config)
    {
        _activeConfig = config;
        StopBackgroundWarmup();
        _workerCts = new CancellationTokenSource();
        var ct = _workerCts.Token;
        _workerTask = Task.Run(() => WarmupLoopAsync(config, ct), ct);
    }

    public void StopBackgroundWarmup()
    {
        try { _workerCts?.Cancel(); } catch { }
        try { _workerTask?.Wait(500); } catch { }
        try { _workerCts?.Dispose(); } catch { }
        _workerCts = null;
        _workerTask = null;
    }

    public bool TryDequeueVerifiedWarm(out ProxyCandidate? candidate)
    {
        while (_warmQueue.TryDequeue(out var c))
        {
            if (!string.IsNullOrWhiteSpace(c.VerifiedExitIp) && !_usedIpStore.IsBlockedOrUsed(c.VerifiedExitIp))
            {
                candidate = c;
                PoolStatsChanged?.Invoke();
                return true;
            }
            Interlocked.Increment(ref _skippedCount);
        }

        candidate = null;
        PoolStatsChanged?.Invoke();
        return false;
    }

    /// <summary>
    /// Acquires a verified, never-before-used public exit IP.
    /// Checks Warm Pool first for instant swap, then falls back to Tor exit pinning and
    /// live public proxy feed probing up to config.MaxAutoRetriesPerRefresh attempts.
    /// </summary>
    public async Task<(ProxyCandidate? Candidate, int SkippedDuringAttempt)> AcquireNextUniqueAsync(
        AppConfig config,
        CancellationToken ct)
    {
        _activeConfig = config;
        int skippedLocal = 0;

        // 1. Instant swap from Warm Pool
        if (TryDequeueVerifiedWarm(out var warm) && warm != null)
        {
            return (warm, 0);
        }

        var timeout = TimeSpan.FromSeconds(config.CheckTimeoutSeconds);
        int maxAttempts = Math.Max(5, config.MaxAutoRetriesPerRefresh);

        // 2. Try probing raw public proxy candidates in small fast batches first
        if (config.EnableSocks5Feeds || config.EnableHttpFeeds)
        {
            if (_rawQueue.IsEmpty)
            {
                var fetched = await _scraper.FetchAllFeedsAsync(
                    config.ProxyFeedUrls,
                    config.EnableSocks5Feeds,
                    config.EnableHttpFeeds,
                    ct).ConfigureAwait(false);
                EnqueueRawCandidates(fetched);
            }

            int probed = 0;
            while (probed < maxAttempts && !ct.IsCancellationRequested)
            {
                var batch = new List<ProxyCandidate>();
                for (int i = 0; i < Math.Min(8, maxAttempts - probed); i++)
                {
                    if (_rawQueue.TryDequeue(out var item))
                        batch.Add(item);
                }

                if (batch.Count == 0) break;

                probed += batch.Count;
                var checkTasks = batch.Select(c => VerifyPublicCandidateAsync(c, timeout, ct)).ToList();
                while (checkTasks.Count > 0)
                {
                    var finished = await Task.WhenAny(checkTasks).ConfigureAwait(false);
                    checkTasks.Remove(finished);
                    var verified = await finished.ConfigureAwait(false);
                    if (verified != null)
                    {
                        // Push any remaining winners into warm pool
                        _ = Task.Run(async () =>
                        {
                            foreach (var rem in checkTasks)
                            {
                                try
                                {
                                    var extra = await rem.ConfigureAwait(false);
                                    if (extra != null && _warmQueue.Count < config.WarmPoolTarget)
                                        _warmQueue.Enqueue(extra);
                                }
                                catch { }
                            }
                            PoolStatsChanged?.Invoke();
                        });
                        return (verified, skippedLocal);
                    }
                    skippedLocal++;
                }
            }
        }

        // 3. Try Tor ExitNodes fingerprint pinning if enabled & running
        if (config.EnableTor && _torController.IsRunning)
        {
            int torAttempts = Math.Min(10, Math.Max(3, maxAttempts - skippedLocal));
            for (int i = 0; i < torAttempts && !ct.IsCancellationRequested; i++)
            {
                var torBatch = _torController.GetNextTorBatch(1);
                if (torBatch.Count == 0) break;

                var candidate = torBatch[0];
                bool pinned = await _torController.PinExitNodeAndNewNymAsync(candidate.TorExitFingerprint!, ct)
                    .ConfigureAwait(false);
                if (!pinned)
                {
                    skippedLocal++;
                    Interlocked.Increment(ref _skippedCount);
                    continue;
                }

                var verified = await VerifyPublicCandidateAsync(candidate, TimeSpan.FromSeconds(Math.Max(10, config.CheckTimeoutSeconds)), ct)
                    .ConfigureAwait(false);
                if (verified != null)
                {
                    return (verified, skippedLocal);
                }

                skippedLocal++;
            }
        }

        return (null, skippedLocal);
    }

    public async Task<(bool Ok, int StatusCode, long LatencyMs, string Message)> TestUrlThroughProxyAsync(
        ProxyCandidate candidate,
        string url,
        TimeSpan timeout,
        CancellationToken ct)
    {
        if (!Uri.TryCreate(url, UriKind.Absolute, out var uri) ||
            (uri.Scheme != Uri.UriSchemeHttp && uri.Scheme != Uri.UriSchemeHttps))
        {
            return (false, 0, 0, "Invalid URL (must start with http:// or https://).");
        }

        var sw = Stopwatch.StartNew();
        try
        {
            using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            cts.CancelAfter(timeout);

            var responseHeader = await SendHttpRequestViaProxyAsync(candidate, uri, cts.Token).ConfigureAwait(false);
            sw.Stop();
            var statusCode = ParseHttpStatusCode(responseHeader);
            if (statusCode > 0)
            {
                return (true, statusCode, sw.ElapsedMilliseconds, $"HTTP {statusCode} ({sw.ElapsedMilliseconds} ms)");
            }
            return (false, 0, sw.ElapsedMilliseconds, "Invalid HTTP response from target.");
        }
        catch (OperationCanceledException)
        {
            sw.Stop();
            return (false, 0, sw.ElapsedMilliseconds, "Timeout");
        }
        catch (Exception ex)
        {
            sw.Stop();
            return (false, 0, sw.ElapsedMilliseconds, ex.Message);
        }
    }

    public async Task<(bool Ok, string? ExitIp, long LatencyMs, string Message)> VerifyLocalSocks5EgressAsync(
        int localSocks5Port,
        TimeSpan timeout,
        CancellationToken ct)
    {
        var selfProbe = new ProxyCandidate
        {
            Kind = ProxySourceKind.Socks5,
            Host = "127.0.0.1",
            Port = localSocks5Port
        };

        var sw = Stopwatch.StartNew();
        try
        {
            using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            cts.CancelAfter(timeout);
            var ip = await FetchEgressIpThroughCandidateAsync(selfProbe, cts.Token).ConfigureAwait(false);
            sw.Stop();
            if (ip != null)
            {
                return (true, ip, sw.ElapsedMilliseconds, $"Proxied exit IP: {ip} ({sw.ElapsedMilliseconds} ms)");
            }
            return (false, null, sw.ElapsedMilliseconds, "Could not parse valid exit IP.");
        }
        catch (Exception ex)
        {
            sw.Stop();
            return (false, null, sw.ElapsedMilliseconds, ex.Message);
        }
    }

    private async Task WarmupLoopAsync(AppConfig config, CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            try
            {
                if (_warmQueue.Count >= config.WarmPoolTarget)
                {
                    await Task.Delay(1500, ct).ConfigureAwait(false);
                    continue;
                }

                if (_rawQueue.IsEmpty)
                {
                    if (config.EnableSocks5Feeds || config.EnableHttpFeeds)
                    {
                        var fetched = await _scraper.FetchAllFeedsAsync(
                            config.ProxyFeedUrls,
                            config.EnableSocks5Feeds,
                            config.EnableHttpFeeds,
                            ct).ConfigureAwait(false);
                        EnqueueRawCandidates(fetched);
                    }

                    if (_rawQueue.IsEmpty)
                    {
                        await Task.Delay(5000, ct).ConfigureAwait(false);
                        continue;
                    }
                }

                int concurrency = Math.Clamp(config.MaxConcurrentChecks, 1, 50);
                using var sem = new SemaphoreSlim(concurrency, concurrency);
                var timeout = TimeSpan.FromSeconds(config.CheckTimeoutSeconds);
                var tasks = new List<Task>();

                int pullCount = Math.Min(concurrency * 2, 40);
                for (int i = 0; i < pullCount && _warmQueue.Count < config.WarmPoolTarget; i++)
                {
                    if (!_rawQueue.TryDequeue(out var candidate))
                        break;

                    await sem.WaitAsync(ct).ConfigureAwait(false);
                    tasks.Add(Task.Run(async () =>
                    {
                        try
                        {
                            if (_warmQueue.Count >= config.WarmPoolTarget) return;
                            var verified = await VerifyPublicCandidateAsync(candidate, timeout, ct).ConfigureAwait(false);
                            if (verified != null)
                            {
                                _warmQueue.Enqueue(verified);
                                PoolStatsChanged?.Invoke();
                            }
                        }
                        finally
                        {
                            sem.Release();
                        }
                    }, ct));
                }

                await Task.WhenAll(tasks).ConfigureAwait(false);
                await Task.Delay(500, ct).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                break;
            }
            catch
            {
                await Task.Delay(2000, ct).ConfigureAwait(false);
            }
        }
    }

    private async Task<ProxyCandidate?> VerifyPublicCandidateAsync(
        ProxyCandidate candidate,
        TimeSpan timeout,
        CancellationToken ct)
    {
        var sw = Stopwatch.StartNew();
        try
        {
            using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            cts.CancelAfter(timeout);

            var exitIp = await FetchEgressIpThroughCandidateAsync(candidate, cts.Token).ConfigureAwait(false);
            sw.Stop();

            if (string.IsNullOrWhiteSpace(exitIp) || !IPAddress.TryParse(exitIp, out var parsed))
            {
                Interlocked.Increment(ref _skippedCount);
                return null;
            }

            var normalized = parsed.ToString();

            if (_usedIpStore.IsSelfIp(normalized))
            {
                Interlocked.Increment(ref _skippedCount);
                _usedIpStore.LogEvent(normalized, candidate.DisplaySource, IpRecordStatus.SELF_IP_BLOCKED, sw.ElapsedMilliseconds, candidate.ToString());
                _logger.Warn($"SELF_IP_BLOCKED: {normalized} returned by {candidate} — discarded.");
                return null;
            }

            if (_usedIpStore.Contains(normalized))
            {
                Interlocked.Increment(ref _skippedCount);
                _usedIpStore.LogEvent(normalized, candidate.DisplaySource, IpRecordStatus.DUPLICATE_SKIPPED, sw.ElapsedMilliseconds, candidate.ToString());
                return null;
            }

            // Optional unauthenticated Target API pre-check (never sends any API key)
            var activeCfg = _activeConfig;
            if (activeCfg != null && activeCfg.EnableTargetApiPrecheck &&
                !string.IsNullOrWhiteSpace(activeCfg.TargetApiPrecheckUrl))
            {
                var pre = await TestUrlThroughProxyAsync(candidate, activeCfg.TargetApiPrecheckUrl.Trim(), timeout, ct)
                    .ConfigureAwait(false);
                bool apiPass = pre.Ok && (pre.StatusCode == 200 || pre.StatusCode == 401 || pre.StatusCode == 404);
                if (!apiPass)
                {
                    Interlocked.Increment(ref _skippedCount);
                    _usedIpStore.LogEvent(normalized, candidate.DisplaySource, IpRecordStatus.DEAD, pre.LatencyMs, $"API precheck skipped: {pre.Message}");
                    return null;
                }
            }

            candidate.VerifiedExitIp = normalized;
            candidate.LatencyMs = sw.ElapsedMilliseconds;
            candidate.CheckedAt = DateTimeOffset.Now;
            PoolStatsChanged?.Invoke();
            return candidate;
        }
        catch
        {
            Interlocked.Increment(ref _skippedCount);
            return null;
        }
    }

    private static async Task<string?> FetchEgressIpThroughCandidateAsync(ProxyCandidate candidate, CancellationToken ct)
    {
        foreach (var endpoint in IpEchoEndpoints)
        {
            try
            {
                var uri = new Uri(endpoint);
                var raw = await SendHttpRequestViaProxyAsync(candidate, uri, ct).ConfigureAwait(false);
                var bodyIdx = raw.IndexOf("\r\n\r\n", StringComparison.Ordinal);
                if (bodyIdx < 0) continue;

                var status = ParseHttpStatusCode(raw[..bodyIdx]);
                if (status != 200) continue;

                var body = raw[(bodyIdx + 4)..].Trim();
                // Reject HTML/captive portal responses strictly via IPAddress.TryParse
                var firstLine = body.Split(new[] { '\r', '\n', ' ' }, StringSplitOptions.RemoveEmptyEntries).FirstOrDefault();
                if (firstLine != null && IPAddress.TryParse(firstLine, out var ip))
                {
                    return ip.ToString();
                }
            }
            catch
            {
                // Try next echo endpoint or fail up to caller.
            }
        }

        return null;
    }

    private static async Task<string> SendHttpRequestViaProxyAsync(ProxyCandidate candidate, Uri uri, CancellationToken ct)
    {
        using var tcp = new TcpClient { NoDelay = true };
        await tcp.ConnectAsync(candidate.Host, candidate.Port, ct).ConfigureAwait(false);
        using var networkStream = tcp.GetStream();

        var host = uri.Host;
        var port = uri.Port;

        if (candidate.Kind is ProxySourceKind.Tor or ProxySourceKind.Socks5)
        {
            // SOCKS5 handshake (no auth)
            await networkStream.WriteAsync(new byte[] { 0x05, 0x01, 0x00 }, ct).ConfigureAwait(false);
            var greetResp = new byte[2];
            if (!await ReadExactAsync(networkStream, greetResp, 2, ct).ConfigureAwait(false) || greetResp[0] != 0x05 || greetResp[1] != 0x00)
                throw new IOException("SOCKS5 greeting rejected.");

            var hostBytes = Encoding.ASCII.GetBytes(host);
            var req = new byte[7 + hostBytes.Length];
            req[0] = 0x05;
            req[1] = 0x01; // CONNECT
            req[2] = 0x00;
            req[3] = 0x03; // Domain (remote DNS)
            req[4] = (byte)hostBytes.Length;
            Buffer.BlockCopy(hostBytes, 0, req, 5, hostBytes.Length);
            req[5 + hostBytes.Length] = (byte)(port >> 8);
            req[6 + hostBytes.Length] = (byte)(port & 0xFF);

            await networkStream.WriteAsync(req, ct).ConfigureAwait(false);

            var replyHdr = new byte[4];
            if (!await ReadExactAsync(networkStream, replyHdr, 4, ct).ConfigureAwait(false) || replyHdr[1] != 0x00)
                throw new IOException($"SOCKS5 CONNECT failed (0x{replyHdr[1]:X2}).");

            int drainLen = replyHdr[3] switch
            {
                0x01 => 6,
                0x04 => 18,
                0x03 => -1,
                _ => throw new IOException("Unknown SOCKS5 ATYP.")
            };
            if (drainLen == -1)
            {
                var lb = new byte[1];
                if (!await ReadExactAsync(networkStream, lb, 1, ct).ConfigureAwait(false))
                    throw new IOException("Truncated SOCKS5 domain reply.");
                drainLen = lb[0] + 2;
            }
            var drain = new byte[drainLen];
            if (!await ReadExactAsync(networkStream, drain, drainLen, ct).ConfigureAwait(false))
                throw new IOException("Truncated SOCKS5 reply.");
        }
        else
        {
            // HTTP CONNECT tunnel
            var connectReq = $"CONNECT {host}:{port} HTTP/1.1\r\nHost: {host}:{port}\r\nProxy-Connection: close\r\n\r\n";
            await networkStream.WriteAsync(Encoding.ASCII.GetBytes(connectReq), ct).ConfigureAwait(false);
            var headers = await ReadHeadersAsync(networkStream, ct).ConfigureAwait(false);
            if (ParseHttpStatusCode(headers) != 200)
                throw new IOException("HTTP CONNECT proxy rejected request.");
        }

        Stream transport = networkStream;
        SslStream? sslStream = null;
        try
        {
            if (uri.Scheme == Uri.UriSchemeHttps)
            {
                sslStream = new SslStream(networkStream, leaveInnerStreamOpen: true);
                await sslStream.AuthenticateAsClientAsync(new SslClientAuthenticationOptions
                {
                    TargetHost = host
                }, ct).ConfigureAwait(false);
                transport = sslStream;
            }

            var pathAndQuery = string.IsNullOrEmpty(uri.PathAndQuery) ? "/" : uri.PathAndQuery;
            var httpReq = $"GET {pathAndQuery} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: UniqueRoute/1.0\r\nConnection: close\r\n\r\n";
            await transport.WriteAsync(Encoding.ASCII.GetBytes(httpReq), ct).ConfigureAwait(false);
            await transport.FlushAsync(ct).ConfigureAwait(false);

            using var ms = new MemoryStream();
            var buf = new byte[4096];
            while (ms.Length < 65536)
            {
                int n = await transport.ReadAsync(buf.AsMemory(0, buf.Length), ct).ConfigureAwait(false);
                if (n <= 0) break;
                ms.Write(buf, 0, n);
            }

            return Encoding.UTF8.GetString(ms.ToArray());
        }
        finally
        {
            if (sslStream != null)
                await sslStream.DisposeAsync().ConfigureAwait(false);
        }
    }

    private static async Task<string> ReadHeadersAsync(NetworkStream stream, CancellationToken ct)
    {
        var bytes = new List<byte>(256);
        var b = new byte[1];
        while (bytes.Count < 8192)
        {
            int n = await stream.ReadAsync(b.AsMemory(0, 1), ct).ConfigureAwait(false);
            if (n <= 0) throw new IOException("Connection closed during proxy handshake.");
            bytes.Add(b[0]);
            int c = bytes.Count;
            if (c >= 4 && bytes[c - 4] == '\r' && bytes[c - 3] == '\n' && bytes[c - 2] == '\r' && bytes[c - 1] == '\n')
                return Encoding.ASCII.GetString(bytes.ToArray());
        }
        throw new IOException("Proxy header exceeded limit.");
    }

    private static async Task<bool> ReadExactAsync(NetworkStream stream, byte[] buffer, int count, CancellationToken ct)
    {
        int offset = 0;
        while (offset < count)
        {
            int read = await stream.ReadAsync(buffer.AsMemory(offset, count - offset), ct).ConfigureAwait(false);
            if (read <= 0) return false;
            offset += read;
        }
        return true;
    }

    private static int ParseHttpStatusCode(string header)
    {
        var firstEnd = header.IndexOf("\r\n", StringComparison.Ordinal);
        var line = firstEnd >= 0 ? header[..firstEnd] : header;
        var parts = line.Split(' ', StringSplitOptions.RemoveEmptyEntries);
        if (parts.Length >= 2 && int.TryParse(parts[1], out int code))
            return code;
        return 0;
    }

    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0) return;
        StopBackgroundWarmup();
    }
}
