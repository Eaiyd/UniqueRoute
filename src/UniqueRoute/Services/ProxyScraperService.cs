using System.Net;
using System.Text.Json;
using System.Text.RegularExpressions;
using UniqueRoute.Models;

namespace UniqueRoute.Services;

public sealed partial class ProxyScraperService
{
    private readonly LoggerService _logger;
    private readonly HttpClient _httpClient;

    public ProxyScraperService(LoggerService logger)
    {
        _logger = logger;
        var handler = new SocketsHttpHandler
        {
            UseProxy = false, // Always fetch feeds directly (bypassing any local/system proxy)
            PooledConnectionLifetime = TimeSpan.FromMinutes(2),
            ConnectTimeout = TimeSpan.FromSeconds(10)
        };
        _httpClient = new HttpClient(handler)
        {
            Timeout = TimeSpan.FromSeconds(15)
        };
        _httpClient.DefaultRequestHeaders.UserAgent.ParseAdd("UniqueRoute/1.0 (+https://github.com)");
    }

    public async Task<List<ProxyCandidate>> FetchAllFeedsAsync(
        IEnumerable<string> feedUrls,
        bool includeSocks5,
        bool includeHttp,
        CancellationToken ct)
    {
        var dedup = new Dictionary<string, ProxyCandidate>(StringComparer.OrdinalIgnoreCase);
        var urls = feedUrls
            .Select(u => u.Trim())
            .Where(u => Uri.TryCreate(u, UriKind.Absolute, out var uri) &&
                        (uri.Scheme == Uri.UriSchemeHttp || uri.Scheme == Uri.UriSchemeHttps))
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToList();

        if (urls.Count == 0 || (!includeSocks5 && !includeHttp))
            return new List<ProxyCandidate>();

        var tasks = urls.Select(async url =>
        {
            try
            {
                var content = await _httpClient.GetStringAsync(url, ct).ConfigureAwait(false);
                var inferred = InferSourceKindFromUrl(url);
                var parsed = ParseFeedContent(content, inferred, includeSocks5, includeHttp);
                _logger.Info($"Feed fetched: {parsed.Count} proxies from {ShortUrl(url)}");
                return parsed;
            }
            catch (OperationCanceledException)
            {
                return new List<ProxyCandidate>();
            }
            catch (Exception ex)
            {
                _logger.Warn($"Feed failed ({ShortUrl(url)}): {ex.Message}");
                return new List<ProxyCandidate>();
            }
        });

        var results = await Task.WhenAll(tasks).ConfigureAwait(false);
        foreach (var batch in results)
        {
            foreach (var c in batch)
            {
                dedup.TryAdd(c.Key, c);
            }
        }

        // Shuffle for even sampling across feeds
        var list = dedup.Values.ToList();
        var rng = Random.Shared;
        for (int i = list.Count - 1; i > 0; i--)
        {
            int j = rng.Next(i + 1);
            (list[i], list[j]) = (list[j], list[i]);
        }

        return list;
    }

    private static ProxySourceKind InferSourceKindFromUrl(string url)
    {
        if (url.Contains("socks5", StringComparison.OrdinalIgnoreCase))
            return ProxySourceKind.Socks5;
        if (url.Contains("http", StringComparison.OrdinalIgnoreCase))
            return ProxySourceKind.Http;
        return ProxySourceKind.Socks5;
    }

    private static List<ProxyCandidate> ParseFeedContent(
        string content,
        ProxySourceKind defaultKind,
        bool includeSocks5,
        bool includeHttp)
    {
        var results = new List<ProxyCandidate>();
        var trimmed = content.TrimStart();

        // Try JSON feed format first
        if (trimmed.StartsWith('{') || trimmed.StartsWith('['))
        {
            try
            {
                using var doc = JsonDocument.Parse(trimmed);
                ExtractFromJson(doc.RootElement, defaultKind, includeSocks5, includeHttp, results);
                if (results.Count > 0) return results;
            }
            catch
            {
                // Fall back to line/regex parsing.
            }
        }

        // Line-based / text format parsing: supports "ip:port", "socks5://ip:port", "http://ip:port"
        foreach (Match m in ProxyLineRegex().Matches(content))
        {
            var scheme = m.Groups["scheme"].Value.ToLowerInvariant();
            var host = m.Groups["host"].Value;
            if (!int.TryParse(m.Groups["port"].Value, out int port) || port is < 1 or > 65535)
                continue;

            var kind = scheme switch
            {
                "socks5" or "socks5h" => ProxySourceKind.Socks5,
                "http" or "https" => ProxySourceKind.Http,
                _ => defaultKind
            };

            if ((kind == ProxySourceKind.Socks5 && !includeSocks5) ||
                (kind == ProxySourceKind.Http && !includeHttp))
            {
                continue;
            }

            if (IPAddress.TryParse(host, out var ip) && IPAddress.IsLoopback(ip))
                continue;

            results.Add(new ProxyCandidate
            {
                Kind = kind,
                Host = host,
                Port = port
            });
        }

        return results;
    }

    private static void ExtractFromJson(
        JsonElement el,
        ProxySourceKind defaultKind,
        bool includeSocks5,
        bool includeHttp,
        List<ProxyCandidate> output)
    {
        if (el.ValueKind == JsonValueKind.Array)
        {
            foreach (var item in el.EnumerateArray())
                ExtractFromJson(item, defaultKind, includeSocks5, includeHttp, output);
        }
        else if (el.ValueKind == JsonValueKind.Object)
        {
            if (el.TryGetProperty("proxies", out var arr) && arr.ValueKind == JsonValueKind.Array)
            {
                ExtractFromJson(arr, defaultKind, includeSocks5, includeHttp, output);
                return;
            }
            if (el.TryGetProperty("data", out var dataArr) && dataArr.ValueKind == JsonValueKind.Array)
            {
                ExtractFromJson(dataArr, defaultKind, includeSocks5, includeHttp, output);
                return;
            }

            string? host = TryGetString(el, "ip") ?? TryGetString(el, "host") ?? TryGetString(el, "address");
            int port = TryGetInt(el, "port");
            string? proto = TryGetString(el, "protocol") ?? TryGetString(el, "type");
            if (string.IsNullOrWhiteSpace(proto) &&
                el.TryGetProperty("protocols", out var protos) &&
                protos.ValueKind == JsonValueKind.Array &&
                protos.GetArrayLength() > 0 &&
                protos[0].ValueKind == JsonValueKind.String)
            {
                proto = protos[0].GetString();
            }

            if (!string.IsNullOrWhiteSpace(host) && port is >= 1 and <= 65535)
            {
                var kind = proto?.ToLowerInvariant() switch
                {
                    "socks5" or "socks5h" => ProxySourceKind.Socks5,
                    "http" or "https" => ProxySourceKind.Http,
                    _ => defaultKind
                };

                if ((kind == ProxySourceKind.Socks5 && includeSocks5) ||
                    (kind == ProxySourceKind.Http && includeHttp))
                {
                    output.Add(new ProxyCandidate { Kind = kind, Host = host, Port = port });
                }
            }
        }
    }

    private static string? TryGetString(JsonElement obj, string prop)
    {
        if (obj.TryGetProperty(prop, out var val) && val.ValueKind == JsonValueKind.String)
            return val.GetString();
        return null;
    }

    private static int TryGetInt(JsonElement obj, string prop)
    {
        if (!obj.TryGetProperty(prop, out var val)) return 0;
        if (val.ValueKind == JsonValueKind.Number && val.TryGetInt32(out int p)) return p;
        if (val.ValueKind == JsonValueKind.String && int.TryParse(val.GetString(), out int ps)) return ps;
        return 0;
    }

    private static string ShortUrl(string url)
    {
        try
        {
            var uri = new Uri(url);
            return $"{uri.Host}{uri.AbsolutePath}";
        }
        catch
        {
            return url;
        }
    }

    [GeneratedRegex(@"(?:(?<scheme>socks5h?|https?)://)?(?<host>\d{1,3}(?:\.\d{1,3}){3}):(?<port>\d{2,5})", RegexOptions.IgnoreCase | RegexOptions.Compiled)]
    private static partial Regex ProxyLineRegex();
}
