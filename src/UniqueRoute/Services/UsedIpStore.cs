using System.Net;
using System.Text;
using System.Text.Json;
using UniqueRoute.Models;

namespace UniqueRoute.Services;

public sealed class UsedIpStore : IDisposable
{
    private readonly ReaderWriterLockSlim _rwLock = new(LockRecursionPolicy.NoRecursion);
    private readonly HashSet<string> _usedIps = new(StringComparer.OrdinalIgnoreCase);
    private readonly List<UsedIpRecord> _history = new();
    private readonly LoggerService _logger;

    private string? _selfIp;
    private bool _disposed;

    public string DataDirectory { get; }
    public string UsedIpsFilePath { get; }
    public string HistoryJsonlPath { get; }

    public event Action? StoreChanged;

    public UsedIpStore(LoggerService logger)
    {
        _logger = logger;
        DataDirectory = Path.Combine(AppContext.BaseDirectory, "data");
        UsedIpsFilePath = Path.Combine(DataDirectory, "used_ips.txt");
        HistoryJsonlPath = Path.Combine(DataDirectory, "used_ips_log.jsonl");
        Directory.CreateDirectory(DataDirectory);
        LoadFromDisk();
    }

    public string? SelfIp
    {
        get
        {
            _rwLock.EnterReadLock();
            try { return _selfIp; }
            finally { _rwLock.ExitReadLock(); }
        }
        set
        {
            if (string.IsNullOrWhiteSpace(value)) return;
            var trimmed = value.Trim();
            if (!IPAddress.TryParse(trimmed, out var parsed)) return;
            var normalized = parsed.ToString();

            _rwLock.EnterWriteLock();
            try { _selfIp = normalized; }
            finally { _rwLock.ExitWriteLock(); }
        }
    }

    public int UniqueUsedCount
    {
        get
        {
            _rwLock.EnterReadLock();
            try { return _usedIps.Count; }
            finally { _rwLock.ExitReadLock(); }
        }
    }

    public bool IsSelfIp(string? ip)
    {
        if (string.IsNullOrWhiteSpace(ip)) return false;
        if (!IPAddress.TryParse(ip.Trim(), out var parsed)) return false;
        var norm = parsed.ToString();

        _rwLock.EnterReadLock();
        try
        {
            return !string.IsNullOrEmpty(_selfIp) &&
                   string.Equals(_selfIp, norm, StringComparison.OrdinalIgnoreCase);
        }
        finally
        {
            _rwLock.ExitReadLock();
        }
    }

    public bool Contains(string? ip)
    {
        if (string.IsNullOrWhiteSpace(ip)) return false;
        if (!IPAddress.TryParse(ip.Trim(), out var parsed)) return false;
        var norm = parsed.ToString();

        _rwLock.EnterReadLock();
        try
        {
            return _usedIps.Contains(norm);
        }
        finally
        {
            _rwLock.ExitReadLock();
        }
    }

    public bool IsBlockedOrUsed(string? ip)
    {
        if (string.IsNullOrWhiteSpace(ip)) return true;
        if (!IPAddress.TryParse(ip.Trim(), out var parsed)) return true;
        var norm = parsed.ToString();

        _rwLock.EnterReadLock();
        try
        {
            if (!string.IsNullOrEmpty(_selfIp) &&
                string.Equals(_selfIp, norm, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
            return _usedIps.Contains(norm);
        }
        finally
        {
            _rwLock.ExitReadLock();
        }
    }

    /// <summary>
    /// Permanently marks an IP as used/blacklisted in memory and atomically persists to disk.
    /// Returns true if the IP was newly added to the permanent used set.
    /// </summary>
    public bool MarkUsed(string ip, string source, IpRecordStatus status, long latencyMs = 0, string? note = null)
    {
        if (string.IsNullOrWhiteSpace(ip)) return false;
        var raw = ip.Trim();
        var isValidIp = IPAddress.TryParse(raw, out var parsed);
        var normalized = isValidIp ? parsed!.ToString() : raw;

        bool persistToUsedTxt = isValidIp && status is IpRecordStatus.USED or IpRecordStatus.MANUAL_SKIP;
        bool addedToSet = false;

        var record = new UsedIpRecord
        {
            Ip = normalized,
            Timestamp = DateTimeOffset.Now,
            Source = source,
            Status = status.ToString(),
            LatencyMs = latencyMs,
            Note = note
        };

        _rwLock.EnterWriteLock();
        try
        {
            if (persistToUsedTxt)
            {
                addedToSet = _usedIps.Add(normalized);
                if (addedToSet)
                {
                    AppendLineDurable(UsedIpsFilePath, normalized);
                }
            }

            _history.Add(record);
            if (_history.Count > 10000)
                _history.RemoveAt(0);

            var jsonLine = JsonSerializer.Serialize(record);
            AppendLineDurable(HistoryJsonlPath, jsonLine);
        }
        catch (Exception ex)
        {
            _logger.Error("Failed persisting IP record to disk", ex);
        }
        finally
        {
            _rwLock.ExitWriteLock();
        }

        StoreChanged?.Invoke();
        return addedToSet;
    }

    public void LogEvent(string ip, string source, IpRecordStatus status, long latencyMs = 0, string? note = null)
    {
        MarkUsed(ip, source, status, latencyMs, note);
    }

    public List<UsedIpRecord> GetHistorySnapshot(string? filter = null)
    {
        _rwLock.EnterReadLock();
        try
        {
            if (string.IsNullOrWhiteSpace(filter))
            {
                return _history.OrderByDescending(r => r.Timestamp).ToList();
            }

            var f = filter.Trim();
            return _history
                .Where(r =>
                    r.Ip.Contains(f, StringComparison.OrdinalIgnoreCase) ||
                    r.Source.Contains(f, StringComparison.OrdinalIgnoreCase) ||
                    r.Status.Contains(f, StringComparison.OrdinalIgnoreCase) ||
                    (r.Note?.Contains(f, StringComparison.OrdinalIgnoreCase) ?? false))
                .OrderByDescending(r => r.Timestamp)
                .ToList();
        }
        finally
        {
            _rwLock.ExitReadLock();
        }
    }

    public void ExportUsedIpsTxt(string destinationPath)
    {
        List<string> snapshot;
        _rwLock.EnterReadLock();
        try
        {
            snapshot = _usedIps.OrderBy(ip => ip, StringComparer.OrdinalIgnoreCase).ToList();
        }
        finally
        {
            _rwLock.ExitReadLock();
        }

        var tmp = destinationPath + ".tmp";
        File.WriteAllLines(tmp, snapshot, Encoding.UTF8);
        File.Move(tmp, destinationPath, overwrite: true);
    }

    public void ExportHistoryCsv(string destinationPath)
    {
        var rows = GetHistorySnapshot();
        var sb = new StringBuilder();
        sb.AppendLine("IP,Timestamp,Source,Status,LatencyMs,Note");
        foreach (var r in rows)
        {
            sb.AppendLine(
                $"{EscapeCsv(r.Ip)},{EscapeCsv(r.Timestamp.LocalDateTime.ToString("yyyy-MM-dd HH:mm:ss"))},{EscapeCsv(r.Source)},{EscapeCsv(r.Status)},{r.LatencyMs},{EscapeCsv(r.Note ?? string.Empty)}");
        }

        var tmp = destinationPath + ".tmp";
        File.WriteAllText(tmp, sb.ToString(), Encoding.UTF8);
        File.Move(tmp, destinationPath, overwrite: true);
    }

    public void ResetAllHistoryDangerous()
    {
        _rwLock.EnterWriteLock();
        try
        {
            _usedIps.Clear();
            _history.Clear();
            if (File.Exists(UsedIpsFilePath)) File.Delete(UsedIpsFilePath);
            if (File.Exists(HistoryJsonlPath)) File.Delete(HistoryJsonlPath);
        }
        finally
        {
            _rwLock.ExitWriteLock();
        }

        _logger.Warn("User permanently reset used_ips.txt and used_ips_log.jsonl.");
        StoreChanged?.Invoke();
    }

    private void LoadFromDisk()
    {
        _rwLock.EnterWriteLock();
        try
        {
            int ignored = 0;
            if (File.Exists(UsedIpsFilePath))
            {
                foreach (var line in File.ReadLines(UsedIpsFilePath))
                {
                    var trimmed = line.Trim();
                    if (string.IsNullOrEmpty(trimmed) || trimmed.StartsWith('#'))
                        continue;

                    if (IPAddress.TryParse(trimmed, out var parsed))
                    {
                        _usedIps.Add(parsed.ToString());
                    }
                    else
                    {
                        ignored++;
                    }
                }
            }

            if (File.Exists(HistoryJsonlPath))
            {
                foreach (var line in File.ReadLines(HistoryJsonlPath))
                {
                    var trimmed = line.Trim();
                    if (string.IsNullOrEmpty(trimmed)) continue;
                    try
                    {
                        var rec = JsonSerializer.Deserialize<UsedIpRecord>(trimmed);
                        if (rec != null && !string.IsNullOrWhiteSpace(rec.Ip))
                        {
                            _history.Add(rec);
                        }
                    }
                    catch
                    {
                        // Ignore malformed JSONL entry on startup.
                    }
                }

                if (_history.Count > 10000)
                {
                    _history.RemoveRange(0, _history.Count - 10000);
                }
            }

            if (ignored > 0)
            {
                _logger.Warn($"Loaded {_usedIps.Count} unique used IPs ({ignored} malformed line(s) ignored).");
            }
            else
            {
                _logger.Info($"Loaded {_usedIps.Count} unique used IPs from persistent store.");
            }
        }
        catch (Exception ex)
        {
            _logger.Error("Error loading used IP store from disk", ex);
        }
        finally
        {
            _rwLock.ExitWriteLock();
        }
    }

    private static void AppendLineDurable(string path, string line)
    {
        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        using var fs = new FileStream(path, FileMode.Append, FileAccess.Write, FileShare.Read);
        using var sw = new StreamWriter(fs, new UTF8Encoding(false));
        sw.WriteLine(line);
        sw.Flush();
        fs.Flush(true);
    }

    private static string EscapeCsv(string value)
    {
        if (value.Contains(',') || value.Contains('"') || value.Contains('\n') || value.Contains('\r'))
        {
            return $"\"{value.Replace("\"", "\"\"")}\"";
        }
        return value;
    }

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        _rwLock.Dispose();
    }
}
