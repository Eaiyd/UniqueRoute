using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;
using System.Text;
using UniqueRoute.Models;

namespace UniqueRoute.Services;

/// <summary>
/// Local SOCKS5 server bound strictly to 127.0.0.1.
/// Speaks standard SOCKS5 to ProxiFyre and bridges upstream to Tor, SOCKS5, or HTTP CONNECT proxies.
/// Enforces a fail-closed kill-switch: when active and no verified upstream is locked (or rotating),
/// all proxied sockets are rejected/closed immediately — NEVER falling back to direct ISP.
/// </summary>
public sealed class LocalSocks5Server : IDisposable
{
    private readonly LoggerService _logger;
    private readonly ConcurrentDictionary<long, ActiveRelay> _activeRelays = new();
    private long _nextRelayId;
    private long _totalRoutedConnections;
    private long _lastRoutedTicks;

    private TcpListener? _listener;
    private CancellationTokenSource? _cts;
    private Task? _acceptLoop;

    private volatile ProxyCandidate? _activeCandidate;
    private volatile bool _isRotating;
    private volatile bool _killSwitchArmed;
    private bool _disposed;

    public int ListeningPort { get; private set; }
    public bool IsRunning => _listener != null && _cts != null && !_cts.IsCancellationRequested;
    public bool KillSwitchArmed => _killSwitchArmed;
    public ProxyCandidate? ActiveCandidate => _activeCandidate;
    public int ActiveConnectionCount => _activeRelays.Count;
    public long TotalRoutedConnections => Interlocked.Read(ref _totalRoutedConnections);
    public DateTimeOffset? LastRoutedAt
    {
        get
        {
            var ticks = Interlocked.Read(ref _lastRoutedTicks);
            return ticks == 0 ? null : new DateTimeOffset(ticks, TimeSpan.Zero);
        }
    }

    public event Action<string>? UpstreamError;
    public Func<CancellationToken, Task<ProxyCandidate?>>? PerConnectionCandidateProvider { get; set; }
    public bool RotateOnEveryConnection { get; set; }

    public LocalSocks5Server(LoggerService logger)
    {
        _logger = logger;
    }

    public void SetActiveCandidate(ProxyCandidate? candidate)
    {
        _activeCandidate = candidate;
        _isRotating = false;
    }

    public void SetRotating(bool rotating)
    {
        _isRotating = rotating;
        if (rotating)
        {
            ForceCloseAllRelays();
        }
    }

    public void SetKillSwitchArmed(bool armed)
    {
        _killSwitchArmed = armed;
        if (!armed)
        {
            _activeCandidate = null;
            ForceCloseAllRelays();
        }
    }

    public static bool IsPortAvailable(int port)
    {
        TcpListener? probe = null;
        try
        {
            probe = new TcpListener(IPAddress.Loopback, port);
            probe.Start();
            return true;
        }
        catch (SocketException)
        {
            return false;
        }
        finally
        {
            try { probe?.Stop(); } catch { }
        }
    }

    public static int FindFreeLoopbackPort(int startPort)
    {
        for (int p = startPort; p <= Math.Min(65535, startPort + 50); p++)
        {
            if (IsPortAvailable(p)) return p;
        }

        using var tmp = new TcpListener(IPAddress.Loopback, 0);
        tmp.Start();
        var port = ((IPEndPoint)tmp.LocalEndpoint).Port;
        tmp.Stop();
        return port;
    }

    public void Start(int port)
    {
        Stop();

        _cts = new CancellationTokenSource();
        _listener = new TcpListener(IPAddress.Loopback, port);
        _listener.Start(256);
        ListeningPort = port;
        Interlocked.Exchange(ref _totalRoutedConnections, 0);
        Interlocked.Exchange(ref _lastRoutedTicks, 0);
        _killSwitchArmed = true;

        _logger.Success($"Local SOCKS5 server listening on 127.0.0.1:{port} (fail-closed kill-switch ARMED).");
        _acceptLoop = Task.Run(() => AcceptLoopAsync(_listener, _cts.Token));
    }

    public void Stop()
    {
        _killSwitchArmed = false;
        _activeCandidate = null;
        _isRotating = false;

        try { _cts?.Cancel(); } catch { }
        try { _listener?.Stop(); } catch { }
        _listener = null;

        ForceCloseAllRelays();

        try
        {
            _acceptLoop?.Wait(500);
        }
        catch { }

        _acceptLoop = null;
        try { _cts?.Dispose(); } catch { }
        _cts = null;
    }

    public void ForceCloseAllRelays()
    {
        foreach (var kv in _activeRelays)
        {
            if (_activeRelays.TryRemove(kv.Key, out var relay))
            {
                relay.Dispose();
            }
        }
    }

    private async Task AcceptLoopAsync(TcpListener listener, CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            TcpClient client;
            try
            {
                client = await listener.AcceptTcpClientAsync(ct).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                break;
            }
            catch (ObjectDisposedException)
            {
                break;
            }
            catch (SocketException)
            {
                if (ct.IsCancellationRequested) break;
                await Task.Delay(50, ct).ConfigureAwait(false);
                continue;
            }

            _ = Task.Run(() => HandleClientAsync(client, ct), ct);
        }
    }

    private async Task HandleClientAsync(TcpClient client, CancellationToken ct)
    {
        TcpClient? upstream = null;
        long relayId = 0;

        try
        {
            client.NoDelay = true;
            using var stream = client.GetStream();

            // Fail-closed check immediately
            var candidate = _activeCandidate;
            if (!_killSwitchArmed || _isRotating || candidate == null)
            {
                return;
            }

            // 1. SOCKS5 Greeting: VER(1), NMETHODS(1), METHODS(N)
            var header = new byte[2];
            if (!await ReadExactAsync(stream, header, 2, ct).ConfigureAwait(false))
                return;

            if (header[0] != 0x05)
                return;

            int nMethods = header[1];
            if (nMethods > 0)
            {
                var methods = new byte[nMethods];
                if (!await ReadExactAsync(stream, methods, nMethods, ct).ConfigureAwait(false))
                    return;
            }

            // Select NO AUTH (0x00)
            await stream.WriteAsync(new byte[] { 0x05, 0x00 }, ct).ConfigureAwait(false);

            // 2. SOCKS5 Request: VER(1), CMD(1), RSV(1), ATYP(1)
            var req = new byte[4];
            if (!await ReadExactAsync(stream, req, 4, ct).ConfigureAwait(false))
                return;

            if (req[0] != 0x05)
                return;

            byte cmd = req[1];
            byte atyp = req[3];

            if (cmd != 0x01) // Only CONNECT supported
            {
                await SendSocks5ReplyAsync(stream, 0x07, ct).ConfigureAwait(false);
                return;
            }

            string targetHost;
            byte[] rawAddr;
            switch (atyp)
            {
                case 0x01: // IPv4
                    rawAddr = new byte[4];
                    if (!await ReadExactAsync(stream, rawAddr, 4, ct).ConfigureAwait(false)) return;
                    targetHost = new IPAddress(rawAddr).ToString();
                    break;
                case 0x03: // Domain name (preserve for remote DNS resolution)
                    var lenBuf = new byte[1];
                    if (!await ReadExactAsync(stream, lenBuf, 1, ct).ConfigureAwait(false)) return;
                    int domainLen = lenBuf[0];
                    if (domainLen == 0) return;
                    rawAddr = new byte[domainLen];
                    if (!await ReadExactAsync(stream, rawAddr, domainLen, ct).ConfigureAwait(false)) return;
                    targetHost = Encoding.ASCII.GetString(rawAddr);
                    break;
                case 0x04: // IPv6
                    rawAddr = new byte[16];
                    if (!await ReadExactAsync(stream, rawAddr, 16, ct).ConfigureAwait(false)) return;
                    targetHost = new IPAddress(rawAddr).ToString();
                    break;
                default:
                    await SendSocks5ReplyAsync(stream, 0x08, ct).ConfigureAwait(false);
                    return;
            }

            var portBuf = new byte[2];
            if (!await ReadExactAsync(stream, portBuf, 2, ct).ConfigureAwait(false)) return;
            int targetPort = (portBuf[0] << 8) | portBuf[1];

            // Optionally grab a brand-new unique IP for every new outbound connection
            if (RotateOnEveryConnection && PerConnectionCandidateProvider != null && _killSwitchArmed && !_isRotating)
            {
                var fresh = await PerConnectionCandidateProvider(ct).ConfigureAwait(false);
                if (fresh != null)
                {
                    candidate = fresh;
                }
                else
                {
                    // Fail closed if strict unique rotation cannot acquire a fresh unused IP
                    await SendSocks5ReplyAsync(stream, 0x01, ct).ConfigureAwait(false);
                    return;
                }
            }
            else
            {
                // Re-check candidate before opening upstream socket (fail closed)
                candidate = _activeCandidate;
            }

            if (!_killSwitchArmed || _isRotating || candidate == null)
            {
                await SendSocks5ReplyAsync(stream, 0x01, ct).ConfigureAwait(false);
                return;
            }

            using var connectCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            connectCts.CancelAfter(TimeSpan.FromSeconds(10));

            try
            {
                upstream = await ConnectUpstreamAsync(candidate, targetHost, targetPort, atyp, rawAddr, portBuf, connectCts.Token)
                    .ConfigureAwait(false);
            }
            catch (Exception ex)
            {
                await SendSocks5ReplyAsync(stream, 0x05, ct).ConfigureAwait(false);
                UpstreamError?.Invoke($"Upstream {candidate} failed for {targetHost}:{targetPort}: {ex.Message}");
                return;
            }

            // Success reply to ProxiFyre
            await SendSocks5ReplyAsync(stream, 0x00, ct).ConfigureAwait(false);

            Interlocked.Increment(ref _totalRoutedConnections);
            Interlocked.Exchange(ref _lastRoutedTicks, DateTimeOffset.UtcNow.Ticks);
            relayId = Interlocked.Increment(ref _nextRelayId);
            var relay = new ActiveRelay(client, upstream);
            _activeRelays[relayId] = relay;

            using var upstreamStream = upstream.GetStream();
            var c2u = PumpAsync(stream, upstreamStream, relay.Cts.Token);
            var u2c = PumpAsync(upstreamStream, stream, relay.Cts.Token);

            await Task.WhenAny(c2u, u2c).ConfigureAwait(false);
            relay.Dispose();
        }
        catch
        {
            // Swallow per-connection errors cleanly.
        }
        finally
        {
            if (relayId != 0 && _activeRelays.TryRemove(relayId, out var rem))
            {
                rem.Dispose();
            }
            else
            {
                try { upstream?.Dispose(); } catch { }
                try { client.Dispose(); } catch { }
            }
        }
    }

    private static async Task<TcpClient> ConnectUpstreamAsync(
        ProxyCandidate candidate,
        string targetHost,
        int targetPort,
        byte atyp,
        byte[] rawAddr,
        byte[] portBuf,
        CancellationToken ct)
    {
        var upstream = new TcpClient { NoDelay = true };
        try
        {
            await upstream.ConnectAsync(candidate.Host, candidate.Port, ct).ConfigureAwait(false);
            var stream = upstream.GetStream();

            if (candidate.Kind is ProxySourceKind.Tor or ProxySourceKind.Socks5)
            {
                bool hasAuth = !string.IsNullOrEmpty(candidate.Username);
                byte[] greeting = hasAuth
                    ? new byte[] { 0x05, 0x02, 0x00, 0x02 }
                    : new byte[] { 0x05, 0x01, 0x00 };

                await stream.WriteAsync(greeting, ct).ConfigureAwait(false);

                var methodResp = new byte[2];
                if (!await ReadExactAsync(stream, methodResp, 2, ct).ConfigureAwait(false) || methodResp[0] != 0x05)
                    throw new IOException("Invalid SOCKS5 greeting response from upstream.");

                if (methodResp[1] == 0x02)
                {
                    if (!hasAuth) throw new IOException("Upstream SOCKS5 requires authentication.");
                    var userBytes = Encoding.UTF8.GetBytes(candidate.Username!);
                    var passBytes = Encoding.UTF8.GetBytes(candidate.Password ?? string.Empty);
                    var authBuf = new byte[3 + userBytes.Length + passBytes.Length];
                    authBuf[0] = 0x01;
                    authBuf[1] = (byte)userBytes.Length;
                    Buffer.BlockCopy(userBytes, 0, authBuf, 2, userBytes.Length);
                    authBuf[2 + userBytes.Length] = (byte)passBytes.Length;
                    Buffer.BlockCopy(passBytes, 0, authBuf, 3 + userBytes.Length, passBytes.Length);
                    await stream.WriteAsync(authBuf, ct).ConfigureAwait(false);

                    var authResp = new byte[2];
                    if (!await ReadExactAsync(stream, authResp, 2, ct).ConfigureAwait(false) || authResp[1] != 0x00)
                        throw new IOException("Upstream SOCKS5 authentication failed.");
                }
                else if (methodResp[1] != 0x00)
                {
                    throw new IOException($"Upstream SOCKS5 rejected auth methods (0x{methodResp[1]:X2}).");
                }

                // Send CONNECT preserving ATYP=0x03 for remote DNS resolution
                using var ms = new MemoryStream();
                ms.WriteByte(0x05);
                ms.WriteByte(0x01);
                ms.WriteByte(0x00);
                ms.WriteByte(atyp);
                if (atyp == 0x03) ms.WriteByte((byte)rawAddr.Length);
                ms.Write(rawAddr, 0, rawAddr.Length);
                ms.Write(portBuf, 0, 2);

                var reqBytes = ms.ToArray();
                await stream.WriteAsync(reqBytes, ct).ConfigureAwait(false);

                var replyHdr = new byte[4];
                if (!await ReadExactAsync(stream, replyHdr, 4, ct).ConfigureAwait(false) || replyHdr[0] != 0x05)
                    throw new IOException("Invalid SOCKS5 CONNECT reply from upstream.");

                if (replyHdr[1] != 0x00)
                    throw new IOException($"Upstream SOCKS5 CONNECT failed with code 0x{replyHdr[1]:X2}.");

                // Drain bound address + port
                int toRead = replyHdr[3] switch
                {
                    0x01 => 4 + 2,
                    0x04 => 16 + 2,
                    0x03 => -1,
                    _ => throw new IOException($"Unknown upstream SOCKS5 reply ATYP 0x{replyHdr[3]:X2}.")
                };

                if (toRead == -1)
                {
                    var lb = new byte[1];
                    if (!await ReadExactAsync(stream, lb, 1, ct).ConfigureAwait(false))
                        throw new IOException("Truncated SOCKS5 domain reply.");
                    toRead = lb[0] + 2;
                }

                var drain = new byte[toRead];
                if (!await ReadExactAsync(stream, drain, toRead, ct).ConfigureAwait(false))
                    throw new IOException("Truncated SOCKS5 bound address reply.");

                return upstream;
            }
            else
            {
                // HTTP CONNECT tunneling
                var hostFormatted = targetHost.Contains(':') && !targetHost.StartsWith('[')
                    ? $"[{targetHost}]"
                    : targetHost;

                var sb = new StringBuilder();
                sb.Append($"CONNECT {hostFormatted}:{targetPort} HTTP/1.1\r\n");
                sb.Append($"Host: {hostFormatted}:{targetPort}\r\n");
                sb.Append("Proxy-Connection: Keep-Alive\r\n");
                if (!string.IsNullOrEmpty(candidate.Username))
                {
                    var creds = Convert.ToBase64String(Encoding.UTF8.GetBytes($"{candidate.Username}:{candidate.Password ?? string.Empty}"));
                    sb.Append($"Proxy-Authorization: Basic {creds}\r\n");
                }
                sb.Append("\r\n");

                var reqBytes = Encoding.ASCII.GetBytes(sb.ToString());
                await stream.WriteAsync(reqBytes, ct).ConfigureAwait(false);

                var responseHeader = await ReadHttpHeadersAsync(stream, ct).ConfigureAwait(false);
                var firstLineEnd = responseHeader.IndexOf("\r\n", StringComparison.Ordinal);
                var statusLine = firstLineEnd >= 0 ? responseHeader[..firstLineEnd] : responseHeader;
                if (!statusLine.Contains(" 200", StringComparison.Ordinal))
                {
                    throw new IOException($"HTTP CONNECT rejected: {statusLine}");
                }

                return upstream;
            }
        }
        catch
        {
            upstream.Dispose();
            throw;
        }
    }

    private static async Task<string> ReadHttpHeadersAsync(NetworkStream stream, CancellationToken ct)
    {
        var buf = new List<byte>(256);
        var single = new byte[1];
        while (buf.Count < 16384)
        {
            int n = await stream.ReadAsync(single.AsMemory(0, 1), ct).ConfigureAwait(false);
            if (n == 0) throw new IOException("Upstream closed connection during HTTP CONNECT handshake.");
            buf.Add(single[0]);
            int c = buf.Count;
            if (c >= 4 && buf[c - 4] == '\r' && buf[c - 3] == '\n' && buf[c - 2] == '\r' && buf[c - 1] == '\n')
            {
                return Encoding.ASCII.GetString(buf.ToArray());
            }
        }
        throw new IOException("Upstream HTTP CONNECT header too large.");
    }

    private static async Task PumpAsync(NetworkStream source, NetworkStream dest, CancellationToken ct)
    {
        var buffer = new byte[32768];
        try
        {
            while (!ct.IsCancellationRequested)
            {
                int read = await source.ReadAsync(buffer.AsMemory(0, buffer.Length), ct).ConfigureAwait(false);
                if (read <= 0) break;
                await dest.WriteAsync(buffer.AsMemory(0, read), ct).ConfigureAwait(false);
            }
        }
        catch
        {
            // Normal on forced relay close or remote disconnect.
        }
    }

    private static async Task SendSocks5ReplyAsync(NetworkStream stream, byte rep, CancellationToken ct)
    {
        var reply = new byte[] { 0x05, rep, 0x00, 0x01, 0, 0, 0, 0, 0, 0 };
        await stream.WriteAsync(reply, ct).ConfigureAwait(false);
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

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        Stop();
    }

    private sealed class ActiveRelay : IDisposable
    {
        private readonly TcpClient _client;
        private readonly TcpClient _upstream;
        private int _disposed;

        public CancellationTokenSource Cts { get; } = new();

        public ActiveRelay(TcpClient client, TcpClient upstream)
        {
            _client = client;
            _upstream = upstream;
        }

        public void Dispose()
        {
            if (Interlocked.Exchange(ref _disposed, 1) != 0) return;
            try { Cts.Cancel(); } catch { }
            try { _client.Close(); } catch { }
            try { _upstream.Close(); } catch { }
            try { _client.Dispose(); } catch { }
            try { _upstream.Dispose(); } catch { }
            try { Cts.Dispose(); } catch { }
        }
    }
}
