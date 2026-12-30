using System.Collections.Concurrent;

namespace UniqueRoute.Services;

public enum LogLevel
{
    Info,
    Success,
    Warning,
    Error
}

public sealed class LogEntry
{
    public DateTimeOffset Timestamp { get; init; } = DateTimeOffset.Now;
    public LogLevel Level { get; init; }
    public string Message { get; init; } = string.Empty;

    public string FormatLine() =>
        $"[{Timestamp:HH:mm:ss}] [{Level.ToString().ToUpperInvariant()}] {Message}";
}

public sealed class LoggerService : IDisposable
{
    private readonly object _fileLock = new();
    private readonly ConcurrentQueue<LogEntry> _recentEntries = new();
    private readonly string _logsDir;
    private bool _disposed;

    public event Action<LogEntry>? EntryAdded;

    public string LogsDirectory => _logsDir;

    public LoggerService()
    {
        _logsDir = Path.Combine(AppContext.BaseDirectory, "logs");
        try
        {
            Directory.CreateDirectory(_logsDir);
        }
        catch
        {
            // Handled by writable check at startup.
        }
    }

    public IReadOnlyList<LogEntry> GetRecentEntries() => _recentEntries.ToArray();

    public void Info(string message) => Log(LogLevel.Info, message);
    public void Success(string message) => Log(LogLevel.Success, message);
    public void Warn(string message) => Log(LogLevel.Warning, message);
    public void Error(string message, Exception? ex = null)
    {
        var full = ex == null ? message : $"{message}: {ex.Message}";
        Log(LogLevel.Error, full);
    }

    public void Log(LogLevel level, string message)
    {
        if (_disposed) return;

        var entry = new LogEntry
        {
            Timestamp = DateTimeOffset.Now,
            Level = level,
            Message = message
        };

        _recentEntries.Enqueue(entry);
        while (_recentEntries.Count > 1000 && _recentEntries.TryDequeue(out _)) { }

        try
        {
            var filePath = Path.Combine(_logsDir, $"uniqueroute-{entry.Timestamp:yyyy-MM-dd}.log");
            lock (_fileLock)
            {
                Directory.CreateDirectory(_logsDir);
                using var fs = new FileStream(filePath, FileMode.Append, FileAccess.Write, FileShare.ReadWrite);
                using var sw = new StreamWriter(fs);
                sw.WriteLine(entry.FormatLine());
                sw.Flush();
            }
        }
        catch
        {
            // Never crash application due to logging I/O error.
        }

        try
        {
            EntryAdded?.Invoke(entry);
        }
        catch
        {
            // UI subscribers should handle their own exceptions, guard defensively.
        }
    }

    public void Dispose()
    {
        _disposed = true;
    }
}
