using System.Collections.Concurrent;
using System.Globalization;
using System.Net;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.RegularExpressions;

namespace ThreatIntelAggro;

public static class IocEnrichmentVerdicts
{
    public const string Malicious = "malicious";
    public const string Suspicious = "suspicious";
    public const string Benign = "benign";
    public const string Unknown = "unknown";
    public const string NotFound = "not_found";
    public const string Error = "error";

    public static int SeverityRank(string? verdict) => verdict?.Trim().ToLowerInvariant() switch
    {
        Malicious => 5,
        Suspicious => 4,
        Error => 3,
        Unknown => 2,
        NotFound => 1,
        Benign => 0,
        _ => 1
    };

    public static string DisplayLabel(string? verdict) => verdict?.Trim().ToLowerInvariant() switch
    {
        Malicious => "MALICIOUS",
        Suspicious => "SUSPICIOUS",
        Benign => "BENIGN",
        NotFound => "NOT FOUND",
        Error => "ERROR",
        _ => "UNKNOWN"
    };

    public static string CssClass(string? verdict) => verdict?.Trim().ToLowerInvariant() switch
    {
        Malicious => "enrich-malicious",
        Suspicious => "enrich-suspicious",
        Benign => "enrich-benign",
        Error => "enrich-error",
        NotFound => "enrich-not-found",
        _ => "enrich-unknown"
    };
}

public static class IocEnrichmentProviderIds
{
    public const string VirusTotal = "virustotal";
    public const string AbuseIpDb = "abuseipdb";
    public const string GreyNoise = "greynoise";
    public const string Urlhaus = "urlhaus";
    public const string ThreatFox = "threatfox";

    public static IReadOnlyList<string> All { get; } =
        [VirusTotal, AbuseIpDb, GreyNoise, Urlhaus, ThreatFox];

    public static string DisplayName(string provider) => provider switch
    {
        VirusTotal => "VirusTotal",
        AbuseIpDb => "AbuseIPDB",
        GreyNoise => "GreyNoise",
        Urlhaus => "URLhaus",
        ThreatFox => "ThreatFox",
        _ => provider
    };

    public static string SupportedKindsLabel(string provider) => provider switch
    {
        VirusTotal => "IP, domain, URL, MD5/SHA1/SHA256",
        AbuseIpDb => "IPv4 / IPv6",
        GreyNoise => "IPv4",
        Urlhaus => "URL, domain, IP, MD5/SHA256",
        ThreatFox => "IP, domain, URL, MD5/SHA1/SHA256",
        _ => ""
    };
}

public sealed record CanonicalIndicatorKey(string Kind, string NormalizedValue)
{
    public bool IsSupported => Kind is "ip" or "domain" or "url" or "hash" && !string.IsNullOrWhiteSpace(NormalizedValue);
}

public sealed record IocEnrichmentRecord(
    string IndicatorType,
    string NormalizedValue,
    string Provider,
    string ProviderDisplayName,
    string Verdict,
    string Summary,
    int MaliciousCount,
    int SuspiciousCount,
    int SightingsCount,
    int? ConfidenceScore,
    string[] Tags,
    string Permalink,
    string CheckedUtc,
    string ExpiresUtc,
    [property: JsonIgnore] string? LastError);

public sealed record IocEnrichmentTarget(
    string Type,
    string Value,
    string? NormalizedValue,
    string ArticleTlp);

public sealed record IocEnrichmentOutcome(
    int LookedUp,
    int CacheHits,
    int SkippedTlp,
    int SkippedRateLimit,
    int SkippedUnsupported,
    int Errors,
    string? Message);

public sealed record IocEnrichmentProviderStatus(
    string Id,
    string DisplayName,
    bool Configured,
    bool Enabled,
    string SupportedKindsLabel,
    int RequestsPerMinute,
    int DailyQuota,
    int RequestsToday);

public sealed record ProviderEnrichmentResult(
    string Verdict,
    string Summary,
    int MaliciousCount,
    int SuspiciousCount,
    int SightingsCount,
    int? ConfidenceScore,
    string[] Tags,
    string Permalink,
    string RawSummaryJson,
    string? LastError = null,
    bool IsTransientError = false);

public static partial class IocEnrichmentStore
{
    private const string Columns = "indicator_type,normalized_value,provider,verdict,summary,malicious_count,suspicious_count,sightings_count,confidence_score,tags_json,permalink,checked_utc,expires_utc,last_error";

    [GeneratedRegex("^(?:[a-f0-9]{32}|[a-f0-9]{40}|[a-f0-9]{64}|[a-f0-9]{128})$", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex HashRegex();

    public static bool IsAutoEnrichmentEnabled(AppDatabase database) =>
        string.Equals(IocExclusionSettings.Get(database, "ioc_enrichment_auto_enabled", "false"), "true", StringComparison.OrdinalIgnoreCase);

    public static void SetAutoEnrichmentEnabled(AppDatabase database, bool enabled) =>
        IocExclusionSettings.Set(database, "ioc_enrichment_auto_enabled", enabled ? "true" : "false");

    public static bool IsProviderEnabled(AppDatabase database, string provider) =>
        !string.Equals(IocExclusionSettings.Get(database, $"ioc_enrichment_provider_{provider}_enabled", "true"), "false", StringComparison.OrdinalIgnoreCase);

    public static void SetProviderEnabled(AppDatabase database, string provider, bool enabled) =>
        IocExclusionSettings.Set(database, $"ioc_enrichment_provider_{provider}_enabled", enabled ? "true" : "false");

    public static CanonicalIndicatorKey Canonicalize(string type, string value, string? normalizedValue = null)
    {
        var raw = IndicatorNormalization.Normalize(string.IsNullOrWhiteSpace(normalizedValue) ? value : normalizedValue).Trim();
        var kind = type.Trim().Replace("-", "_", StringComparison.Ordinal).ToLowerInvariant();
        if (raw.Length == 0) return new("other", "");

        if (kind.Contains("url") || kind.Contains("uri"))
        {
            if (Uri.TryCreate(raw, UriKind.Absolute, out var uri) && uri.Scheme is "http" or "https")
                return new("url", uri.AbsoluteUri);
        }

        if (kind.Contains("ip") || kind == "ipv4" || kind == "ipv6")
        {
            if (IPAddress.TryParse(raw.Trim('[', ']'), out var ip))
            {
                if (ip.IsIPv4MappedToIPv6) ip = ip.MapToIPv4();
                return new("ip", ip.ToString());
            }
        }

        if (kind.Contains("hash") || kind is "md5" or "sha1" or "sha256" or "sha512")
        {
            if (HashRegex().IsMatch(raw))
                return new("hash", raw.ToLowerInvariant());
        }

        if (kind.Contains("domain") || kind.Contains("host") || kind == "fqdn")
        {
            var host = raw.TrimEnd('.').ToLowerInvariant();
            if (host.Contains('.') && Uri.CheckHostName(host) == UriHostNameType.Dns)
                return new("domain", host);
        }

        // Fallback inference for generic/unknown types.
        if (Uri.TryCreate(raw, UriKind.Absolute, out var parsedUri) && parsedUri.Scheme is "http" or "https")
            return new("url", parsedUri.AbsoluteUri);
        if (IPAddress.TryParse(raw.Trim('[', ']'), out var parsedIp))
        {
            if (parsedIp.IsIPv4MappedToIPv6) parsedIp = parsedIp.MapToIPv4();
            return new("ip", parsedIp.ToString());
        }
        if (HashRegex().IsMatch(raw))
            return new("hash", raw.ToLowerInvariant());
        var trimmedDomain = raw.TrimEnd('.').ToLowerInvariant();
        if (trimmedDomain.Contains('.') && !trimmedDomain.Contains(' ') && Uri.CheckHostName(trimmedDomain) == UriHostNameType.Dns)
            return new("domain", trimmedDomain);

        return new("other", raw);
    }

    public static Dictionary<(string Kind, string Value), IocEnrichmentRecord[]> ReadForIndicators(
        AppDatabase database,
        IEnumerable<CanonicalIndicatorKey> keys)
    {
        var distinct = keys
            .Where(k => k.IsSupported)
            .Distinct()
            .ToArray();
        var result = new Dictionary<(string Kind, string Value), List<IocEnrichmentRecord>>();
        if (distinct.Length == 0) return [];

        foreach (var chunk in distinct.Chunk(300))
        {
            var values = chunk.Select(k => k.NormalizedValue).Distinct(StringComparer.Ordinal).ToArray();
            var placeholders = string.Join(',', values.Select(_ => "?"));
            var rows = database.Query(
                $"SELECT {Columns} FROM ioc_enrichment_cache WHERE normalized_value IN ({placeholders}) ORDER BY provider",
                values.Cast<object?>().ToArray());
            foreach (var row in rows)
            {
                var record = MapRow(row);
                var key = (record.IndicatorType, record.NormalizedValue);
                if (!result.TryGetValue(key, out var list))
                {
                    list = [];
                    result[key] = list;
                }
                list.Add(record);
            }
        }

        return result.ToDictionary(
            pair => pair.Key,
            pair => pair.Value
                .OrderByDescending(r => IocEnrichmentVerdicts.SeverityRank(r.Verdict))
                .ThenBy(r => r.ProviderDisplayName, StringComparer.OrdinalIgnoreCase)
                .ToArray());
    }

    public static Dictionary<string, IocEnrichmentRecord> ReadCachedByProvider(
        AppDatabase database,
        CanonicalIndicatorKey key)
    {
        if (!key.IsSupported) return new(StringComparer.OrdinalIgnoreCase);
        var rows = database.Query(
            $"SELECT {Columns} FROM ioc_enrichment_cache WHERE indicator_type=? AND normalized_value=?",
            key.Kind, key.NormalizedValue);
        var result = new Dictionary<string, IocEnrichmentRecord>(StringComparer.OrdinalIgnoreCase);
        foreach (var row in rows)
        {
            var record = MapRow(row);
            result[record.Provider] = record;
        }
        return result;
    }

    public static void Upsert(
        AppDatabase database,
        CanonicalIndicatorKey key,
        string provider,
        ProviderEnrichmentResult result,
        DateTimeOffset checkedUtc,
        DateTimeOffset expiresUtc)
    {
        var tagsJson = JsonSerializer.Serialize(result.Tags.Where(t => !string.IsNullOrWhiteSpace(t)).Distinct(StringComparer.OrdinalIgnoreCase).Take(16).ToArray());
        var safePermalink = SanitizeHttpUrl(result.Permalink, "");
        var error = string.IsNullOrWhiteSpace(result.LastError)
            ? null
            : (result.LastError.Length > 300 ? result.LastError[..300] : result.LastError);
        database.Execute("""
            INSERT INTO ioc_enrichment_cache(
                indicator_type,normalized_value,provider,verdict,summary,
                malicious_count,suspicious_count,sightings_count,confidence_score,
                tags_json,permalink,raw_summary_json,checked_utc,expires_utc,last_error)
            VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
            ON CONFLICT(indicator_type,normalized_value,provider) DO UPDATE SET
                verdict=excluded.verdict,
                summary=excluded.summary,
                malicious_count=excluded.malicious_count,
                suspicious_count=excluded.suspicious_count,
                sightings_count=excluded.sightings_count,
                confidence_score=excluded.confidence_score,
                tags_json=excluded.tags_json,
                permalink=excluded.permalink,
                raw_summary_json=excluded.raw_summary_json,
                checked_utc=excluded.checked_utc,
                expires_utc=excluded.expires_utc,
                last_error=excluded.last_error
            """,
            key.Kind,
            key.NormalizedValue,
            provider,
            result.Verdict,
            result.Summary,
            result.MaliciousCount,
            result.SuspiciousCount,
            result.SightingsCount,
            result.ConfidenceScore,
            tagsJson,
            safePermalink,
            result.RawSummaryJson,
            checkedUtc.ToString("O"),
            expiresUtc.ToString("O"),
            error);
    }

    public static string SanitizeHttpUrl(string? candidate, string fallback)
    {
        if (!string.IsNullOrWhiteSpace(candidate) &&
            Uri.TryCreate(candidate.Trim(), UriKind.Absolute, out var uri) &&
            uri.Scheme is "http" or "https")
        {
            return uri.AbsoluteUri;
        }
        return fallback;
    }

    private static IocEnrichmentRecord MapRow(Dictionary<string, string?> row)
    {
        var provider = row.GetValueOrDefault("provider") ?? "";
        var tags = Array.Empty<string>();
        var rawTags = row.GetValueOrDefault("tags_json");
        if (!string.IsNullOrWhiteSpace(rawTags))
        {
            try { tags = JsonSerializer.Deserialize<string[]>(rawTags) ?? []; }
            catch (JsonException) { }
        }

        return new IocEnrichmentRecord(
            row.GetValueOrDefault("indicator_type") ?? "",
            row.GetValueOrDefault("normalized_value") ?? "",
            provider,
            IocEnrichmentProviderIds.DisplayName(provider),
            row.GetValueOrDefault("verdict") ?? IocEnrichmentVerdicts.Unknown,
            row.GetValueOrDefault("summary") ?? "",
            int.TryParse(row.GetValueOrDefault("malicious_count"), NumberStyles.Integer, CultureInfo.InvariantCulture, out var mal) ? mal : 0,
            int.TryParse(row.GetValueOrDefault("suspicious_count"), NumberStyles.Integer, CultureInfo.InvariantCulture, out var susp) ? susp : 0,
            int.TryParse(row.GetValueOrDefault("sightings_count"), NumberStyles.Integer, CultureInfo.InvariantCulture, out var sight) ? sight : 0,
            int.TryParse(row.GetValueOrDefault("confidence_score"), NumberStyles.Integer, CultureInfo.InvariantCulture, out var conf) ? conf : null,
            tags,
            SanitizeHttpUrl(row.GetValueOrDefault("permalink"), ""),
            row.GetValueOrDefault("checked_utc") ?? "",
            row.GetValueOrDefault("expires_utc") ?? "",
            row.GetValueOrDefault("last_error"));
    }
}

public interface IIocEnrichmentProvider
{
    string Id { get; }
    string DisplayName { get; }
    int DefaultRequestsPerMinute { get; }
    int DefaultDailyQuota { get; }
    bool Supports(CanonicalIndicatorKey indicator);
    bool IsConfigured(IConfiguration configuration);
    Task<ProviderEnrichmentResult> LookupAsync(HttpClient client, IConfiguration configuration, CanonicalIndicatorKey indicator, CancellationToken cancellationToken);
}

public sealed class VirusTotalEnrichmentProvider : IIocEnrichmentProvider
{
    public const string DefaultBaseUrl = "https://www.virustotal.com/api/v3";
    public string Id => IocEnrichmentProviderIds.VirusTotal;
    public string DisplayName => IocEnrichmentProviderIds.DisplayName(Id);
    public int DefaultRequestsPerMinute => 4;
    public int DefaultDailyQuota => 500;

    public bool Supports(CanonicalIndicatorKey indicator) =>
        indicator.Kind is "ip" or "domain" or "url" ||
        (indicator.Kind == "hash" && indicator.NormalizedValue.Length is 32 or 40 or 64);

    public bool IsConfigured(IConfiguration configuration) =>
        !string.IsNullOrWhiteSpace(configuration["IocEnrichment:VirusTotal:ApiKey"]);

    public async Task<ProviderEnrichmentResult> LookupAsync(HttpClient client, IConfiguration configuration, CanonicalIndicatorKey indicator, CancellationToken cancellationToken)
    {
        var apiKey = configuration["IocEnrichment:VirusTotal:ApiKey"]?.Trim() ?? "";
        var baseUrl = (configuration["IocEnrichment:VirusTotal:BaseUrl"] ?? DefaultBaseUrl).TrimEnd('/');
        var (endpoint, permalink) = indicator.Kind switch
        {
            "ip" => ($"{baseUrl}/ip_addresses/{Uri.EscapeDataString(indicator.NormalizedValue)}", $"https://www.virustotal.com/gui/ip-address/{Uri.EscapeDataString(indicator.NormalizedValue)}"),
            "domain" => ($"{baseUrl}/domains/{Uri.EscapeDataString(indicator.NormalizedValue)}", $"https://www.virustotal.com/gui/domain/{Uri.EscapeDataString(indicator.NormalizedValue)}"),
            "hash" => ($"{baseUrl}/files/{Uri.EscapeDataString(indicator.NormalizedValue)}", $"https://www.virustotal.com/gui/file/{Uri.EscapeDataString(indicator.NormalizedValue)}"),
            "url" => BuildUrlEndpoint(baseUrl, indicator.NormalizedValue),
            _ => throw new NotSupportedException($"Unsupported indicator kind '{indicator.Kind}'.")
        };

        using var request = new HttpRequestMessage(HttpMethod.Get, endpoint);
        request.Headers.TryAddWithoutValidation("x-apikey", apiKey);
        request.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));

        using var response = await client.SendAsync(request, cancellationToken);
        if (response.StatusCode == HttpStatusCode.NotFound)
        {
            return new ProviderEnrichmentResult(
                IocEnrichmentVerdicts.NotFound,
                "Not found in VirusTotal",
                0, 0, 0, null, [], permalink, """{"status":404}""");
        }
        response.EnsureSuccessStatusCode();
        var json = await response.Content.ReadAsStringAsync(cancellationToken);
        return ParseResponse(json, permalink);
    }

    public static ProviderEnrichmentResult ParseResponse(string json, string permalink)
    {
        using var doc = JsonDocument.Parse(json);
        if (!doc.RootElement.TryGetProperty("data", out var data) ||
            !data.TryGetProperty("attributes", out var attrs) ||
            attrs.ValueKind != JsonValueKind.Object)
        {
            return new ProviderEnrichmentResult(IocEnrichmentVerdicts.Unknown, "Unexpected VirusTotal response", 0, 0, 0, null, [], permalink, "{}");
        }

        var mal = 0;
        var susp = 0;
        var harmless = 0;
        var undetected = 0;
        if (attrs.TryGetProperty("last_analysis_stats", out var stats) && stats.ValueKind == JsonValueKind.Object)
        {
            mal = ReadInt(stats, "malicious");
            susp = ReadInt(stats, "suspicious");
            harmless = ReadInt(stats, "harmless");
            undetected = ReadInt(stats, "undetected");
        }

        var tags = ReadStringArray(attrs, "tags");
        var totalEngines = mal + susp + harmless + undetected;
        var verdict = mal >= 3
            ? IocEnrichmentVerdicts.Malicious
            : mal >= 1 || susp >= 1
                ? IocEnrichmentVerdicts.Suspicious
                : totalEngines > 0
                    ? IocEnrichmentVerdicts.Benign
                    : IocEnrichmentVerdicts.Unknown;

        var summary = totalEngines > 0
            ? $"{mal} malicious, {susp} suspicious / {totalEngines} engines"
            : "No VirusTotal analysis stats";
        var rawSummary = JsonSerializer.Serialize(new { malicious = mal, suspicious = susp, harmless, undetected });
        return new ProviderEnrichmentResult(verdict, summary, mal, susp, mal + susp, null, tags, permalink, rawSummary);
    }

    private static (string Endpoint, string Permalink) BuildUrlEndpoint(string baseUrl, string url)
    {
        var urlId = Convert.ToBase64String(Encoding.UTF8.GetBytes(url)).TrimEnd('=').Replace('+', '-').Replace('/', '_');
        return ($"{baseUrl}/urls/{urlId}", $"https://www.virustotal.com/gui/url/{urlId}");
    }

    private static int ReadInt(JsonElement obj, string prop) =>
        obj.TryGetProperty(prop, out var el) && el.ValueKind == JsonValueKind.Number && el.TryGetInt32(out var val) ? val : 0;

    private static string[] ReadStringArray(JsonElement obj, string prop) =>
        obj.TryGetProperty(prop, out var el) && el.ValueKind == JsonValueKind.Array
            ? el.EnumerateArray().Where(x => x.ValueKind == JsonValueKind.String).Select(x => x.GetString()!.Trim()).Where(x => x.Length > 0).ToArray()
            : [];
}

public sealed class AbuseIpDbEnrichmentProvider : IIocEnrichmentProvider
{
    public const string DefaultBaseUrl = "https://api.abuseipdb.com/api/v2";
    public string Id => IocEnrichmentProviderIds.AbuseIpDb;
    public string DisplayName => IocEnrichmentProviderIds.DisplayName(Id);
    public int DefaultRequestsPerMinute => 30;
    public int DefaultDailyQuota => 1000;

    public bool Supports(CanonicalIndicatorKey indicator) => indicator.Kind == "ip";

    public bool IsConfigured(IConfiguration configuration) =>
        !string.IsNullOrWhiteSpace(configuration["IocEnrichment:AbuseIpDb:ApiKey"]);

    public async Task<ProviderEnrichmentResult> LookupAsync(HttpClient client, IConfiguration configuration, CanonicalIndicatorKey indicator, CancellationToken cancellationToken)
    {
        var apiKey = configuration["IocEnrichment:AbuseIpDb:ApiKey"]?.Trim() ?? "";
        var baseUrl = (configuration["IocEnrichment:AbuseIpDb:BaseUrl"] ?? DefaultBaseUrl).TrimEnd('/');
        var url = $"{baseUrl}/check?ipAddress={Uri.EscapeDataString(indicator.NormalizedValue)}&maxAgeInDays=90";
        var permalink = $"https://www.abuseipdb.com/check/{Uri.EscapeDataString(indicator.NormalizedValue)}";

        using var request = new HttpRequestMessage(HttpMethod.Get, url);
        request.Headers.TryAddWithoutValidation("Key", apiKey);
        request.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));

        using var response = await client.SendAsync(request, cancellationToken);
        response.EnsureSuccessStatusCode();
        var json = await response.Content.ReadAsStringAsync(cancellationToken);
        return ParseResponse(json, permalink);
    }

    public static ProviderEnrichmentResult ParseResponse(string json, string permalink)
    {
        using var doc = JsonDocument.Parse(json);
        if (!doc.RootElement.TryGetProperty("data", out var data) || data.ValueKind != JsonValueKind.Object)
            return new ProviderEnrichmentResult(IocEnrichmentVerdicts.Unknown, "Unexpected AbuseIPDB response", 0, 0, 0, null, [], permalink, "{}");

        var score = data.TryGetProperty("abuseConfidenceScore", out var scoreEl) && scoreEl.TryGetInt32(out var s) ? Math.Clamp(s, 0, 100) : 0;
        var reports = data.TryGetProperty("totalReports", out var repEl) && repEl.TryGetInt32(out var r) ? Math.Max(0, r) : 0;
        var whitelisted = data.TryGetProperty("isWhitelisted", out var wlEl) && wlEl.ValueKind == JsonValueKind.True;
        var isp = data.TryGetProperty("isp", out var ispEl) && ispEl.ValueKind == JsonValueKind.String ? ispEl.GetString()?.Trim() : null;
        var country = data.TryGetProperty("countryCode", out var ccEl) && ccEl.ValueKind == JsonValueKind.String ? ccEl.GetString()?.Trim() : null;

        var verdict = whitelisted
            ? IocEnrichmentVerdicts.Benign
            : score >= 75
                ? IocEnrichmentVerdicts.Malicious
                : score >= 25 || reports > 0
                    ? IocEnrichmentVerdicts.Suspicious
                    : IocEnrichmentVerdicts.Benign;

        var tags = new[] { country, isp }.Where(x => !string.IsNullOrWhiteSpace(x)).Select(x => x!).ToArray();
        var summary = $"{score}% confidence · {reports} report{(reports == 1 ? "" : "s")}" + (whitelisted ? " (whitelisted)" : "");
        var rawSummary = JsonSerializer.Serialize(new { abuseConfidenceScore = score, totalReports = reports, isWhitelisted = whitelisted, countryCode = country, isp });
        return new ProviderEnrichmentResult(
            verdict,
            summary,
            verdict == IocEnrichmentVerdicts.Malicious ? 1 : 0,
            verdict == IocEnrichmentVerdicts.Suspicious ? 1 : 0,
            reports,
            score,
            tags,
            permalink,
            rawSummary);
    }
}

public sealed class GreyNoiseEnrichmentProvider : IIocEnrichmentProvider
{
    public const string DefaultBaseUrl = "https://api.greynoise.io/v3/community";
    public string Id => IocEnrichmentProviderIds.GreyNoise;
    public string DisplayName => IocEnrichmentProviderIds.DisplayName(Id);
    public int DefaultRequestsPerMinute => 10;
    public int DefaultDailyQuota => 50;

    public bool Supports(CanonicalIndicatorKey indicator) =>
        indicator.Kind == "ip" && IPAddress.TryParse(indicator.NormalizedValue, out var ip) && ip.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork;

    public bool IsConfigured(IConfiguration configuration) =>
        !string.IsNullOrWhiteSpace(configuration["IocEnrichment:GreyNoise:ApiKey"]);

    public async Task<ProviderEnrichmentResult> LookupAsync(HttpClient client, IConfiguration configuration, CanonicalIndicatorKey indicator, CancellationToken cancellationToken)
    {
        var apiKey = configuration["IocEnrichment:GreyNoise:ApiKey"]?.Trim() ?? "";
        var baseUrl = (configuration["IocEnrichment:GreyNoise:BaseUrl"] ?? DefaultBaseUrl).TrimEnd('/');
        var url = $"{baseUrl}/{Uri.EscapeDataString(indicator.NormalizedValue)}";
        var permalink = $"https://viz.greynoise.io/ip/{Uri.EscapeDataString(indicator.NormalizedValue)}";

        using var request = new HttpRequestMessage(HttpMethod.Get, url);
        request.Headers.TryAddWithoutValidation("key", apiKey);
        request.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));

        using var response = await client.SendAsync(request, cancellationToken);
        if (response.StatusCode == HttpStatusCode.NotFound)
        {
            return new ProviderEnrichmentResult(
                IocEnrichmentVerdicts.NotFound,
                "Not observed in GreyNoise",
                0, 0, 0, null, [], permalink, """{"status":404}""");
        }
        response.EnsureSuccessStatusCode();
        var json = await response.Content.ReadAsStringAsync(cancellationToken);
        return ParseResponse(json, permalink);
    }

    public static ProviderEnrichmentResult ParseResponse(string json, string fallbackPermalink)
    {
        using var doc = JsonDocument.Parse(json);
        var root = doc.RootElement;
        if (root.ValueKind != JsonValueKind.Object)
            return new ProviderEnrichmentResult(IocEnrichmentVerdicts.Unknown, "Unexpected GreyNoise response", 0, 0, 0, null, [], fallbackPermalink, "{}");

        var noise = root.TryGetProperty("noise", out var noiseEl) && noiseEl.ValueKind == JsonValueKind.True;
        var riot = root.TryGetProperty("riot", out var riotEl) && riotEl.ValueKind == JsonValueKind.True;
        var classification = root.TryGetProperty("classification", out var clsEl) && clsEl.ValueKind == JsonValueKind.String ? clsEl.GetString()?.Trim().ToLowerInvariant() : null;
        var name = root.TryGetProperty("name", out var nameEl) && nameEl.ValueKind == JsonValueKind.String ? nameEl.GetString()?.Trim() : null;
        var message = root.TryGetProperty("message", out var msgEl) && msgEl.ValueKind == JsonValueKind.String ? msgEl.GetString()?.Trim() : null;
        var rawLink = root.TryGetProperty("link", out var linkEl) && linkEl.ValueKind == JsonValueKind.String
            ? linkEl.GetString()
            : null;
        var link = IocEnrichmentStore.SanitizeHttpUrl(rawLink, fallbackPermalink);

        var verdict = riot || classification == "benign"
            ? IocEnrichmentVerdicts.Benign
            : classification == "malicious"
                ? IocEnrichmentVerdicts.Malicious
                : noise
                    ? IocEnrichmentVerdicts.Suspicious
                    : IocEnrichmentVerdicts.NotFound;

        var parts = new List<string>();
        if (riot) parts.Add("RIOT benign service");
        if (!string.IsNullOrWhiteSpace(name) && !string.Equals(name, "unknown", StringComparison.OrdinalIgnoreCase)) parts.Add(name);
        if (!string.IsNullOrWhiteSpace(classification)) parts.Add($"classification: {classification}");
        else if (noise) parts.Add("internet scanner noise");
        else if (!string.IsNullOrWhiteSpace(message)) parts.Add(message);

        var tags = new List<string>();
        if (riot) tags.Add("riot");
        if (noise) tags.Add("noise");
        if (!string.IsNullOrWhiteSpace(name) && !string.Equals(name, "unknown", StringComparison.OrdinalIgnoreCase)) tags.Add(name);

        var summary = parts.Count > 0 ? string.Join(" · ", parts) : "GreyNoise queried";
        var rawSummary = JsonSerializer.Serialize(new { noise, riot, classification, name });
        return new ProviderEnrichmentResult(
            verdict,
            summary,
            verdict == IocEnrichmentVerdicts.Malicious ? 1 : 0,
            verdict == IocEnrichmentVerdicts.Suspicious ? 1 : 0,
            noise || riot ? 1 : 0,
            null,
            tags.ToArray(),
            link,
            rawSummary);
    }
}

public sealed class UrlhausEnrichmentProvider : IIocEnrichmentProvider
{
    public const string DefaultBaseUrl = "https://urlhaus-api.abuse.ch/v1";
    public string Id => IocEnrichmentProviderIds.Urlhaus;
    public string DisplayName => IocEnrichmentProviderIds.DisplayName(Id);
    public int DefaultRequestsPerMinute => 30;
    public int DefaultDailyQuota => 1000;

    public bool Supports(CanonicalIndicatorKey indicator) =>
        indicator.Kind == "url" ||
        indicator.Kind == "domain" ||
        indicator.Kind == "ip" ||
        (indicator.Kind == "hash" && indicator.NormalizedValue.Length is 32 or 64);

    public bool IsConfigured(IConfiguration configuration) =>
        !string.IsNullOrWhiteSpace(GetAuthKey(configuration));

    private static string? GetAuthKey(IConfiguration configuration) =>
        configuration["IocEnrichment:Urlhaus:AuthKey"] ?? configuration["IocEnrichment:Urlhaus:ApiKey"];

    public async Task<ProviderEnrichmentResult> LookupAsync(HttpClient client, IConfiguration configuration, CanonicalIndicatorKey indicator, CancellationToken cancellationToken)
    {
        var authKey = GetAuthKey(configuration)?.Trim() ?? "";
        var baseUrl = (configuration["IocEnrichment:Urlhaus:BaseUrl"] ?? DefaultBaseUrl).TrimEnd('/');
        var (endpoint, formField) = indicator.Kind switch
        {
            "url" => ($"{baseUrl}/url/", "url"),
            "domain" or "ip" => ($"{baseUrl}/host/", "host"),
            "hash" => ($"{baseUrl}/payload/", indicator.NormalizedValue.Length == 32 ? "md5_hash" : "sha256_hash"),
            _ => throw new NotSupportedException($"Unsupported indicator kind '{indicator.Kind}'.")
        };

        var permalink = $"https://urlhaus.abuse.ch/browse.php?search={Uri.EscapeDataString(indicator.NormalizedValue)}";
        using var request = new HttpRequestMessage(HttpMethod.Post, endpoint)
        {
            Content = new FormUrlEncodedContent([new KeyValuePair<string, string>(formField, indicator.NormalizedValue)])
        };
        request.Headers.TryAddWithoutValidation("Auth-Key", authKey);
        request.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));

        using var response = await client.SendAsync(request, cancellationToken);
        response.EnsureSuccessStatusCode();
        var json = await response.Content.ReadAsStringAsync(cancellationToken);
        return ParseResponse(json, permalink);
    }

    public static ProviderEnrichmentResult ParseResponse(string json, string fallbackPermalink)
    {
        using var doc = JsonDocument.Parse(json);
        var root = doc.RootElement;
        if (root.ValueKind != JsonValueKind.Object)
            return new ProviderEnrichmentResult(IocEnrichmentVerdicts.Unknown, "Unexpected URLhaus response", 0, 0, 0, null, [], fallbackPermalink, "{}");

        var queryStatus = root.TryGetProperty("query_status", out var qsEl) && qsEl.ValueKind == JsonValueKind.String ? qsEl.GetString()?.Trim() : "";
        if (string.Equals(queryStatus, "no_results", StringComparison.OrdinalIgnoreCase))
        {
            return new ProviderEnrichmentResult(
                IocEnrichmentVerdicts.NotFound,
                "Not found in URLhaus",
                0, 0, 0, null, [], fallbackPermalink, """{"query_status":"no_results"}""");
        }

        if (!string.Equals(queryStatus, "ok", StringComparison.OrdinalIgnoreCase))
        {
            return new ProviderEnrichmentResult(
                IocEnrichmentVerdicts.Unknown,
                $"URLhaus status: {queryStatus}",
                0, 0, 0, null, [], fallbackPermalink, JsonSerializer.Serialize(new { query_status = queryStatus }));
        }

        var rawReference = root.TryGetProperty("urlhaus_reference", out var refEl) && refEl.ValueKind == JsonValueKind.String
            ? refEl.GetString()
            : null;
        var reference = IocEnrichmentStore.SanitizeHttpUrl(rawReference, fallbackPermalink);
        var urlStatus = root.TryGetProperty("url_status", out var usEl) && usEl.ValueKind == JsonValueKind.String ? usEl.GetString()?.Trim() : null;
        var threat = root.TryGetProperty("threat", out var thEl) && thEl.ValueKind == JsonValueKind.String ? thEl.GetString()?.Trim() : null;
        var signature = root.TryGetProperty("signature", out var sigEl) && sigEl.ValueKind == JsonValueKind.String ? sigEl.GetString()?.Trim() : null;

        var urlCount = 0;
        if (root.TryGetProperty("url_count", out var ucEl))
        {
            if (ucEl.ValueKind == JsonValueKind.Number && ucEl.TryGetInt32(out var uc)) urlCount = uc;
            else if (ucEl.ValueKind == JsonValueKind.String && int.TryParse(ucEl.GetString(), NumberStyles.Integer, CultureInfo.InvariantCulture, out uc)) urlCount = uc;
        }
        else if (root.TryGetProperty("urls", out var urlsEl) && urlsEl.ValueKind == JsonValueKind.Array)
        {
            urlCount = urlsEl.GetArrayLength();
        }

        var tags = new List<string>();
        if (root.TryGetProperty("tags", out var tagsEl) && tagsEl.ValueKind == JsonValueKind.Array)
        {
            foreach (var tag in tagsEl.EnumerateArray())
                if (tag.ValueKind == JsonValueKind.String && !string.IsNullOrWhiteSpace(tag.GetString()))
                    tags.Add(tag.GetString()!.Trim());
        }
        if (!string.IsNullOrWhiteSpace(signature)) tags.Add(signature);
        if (!string.IsNullOrWhiteSpace(threat)) tags.Add(threat);

        var sightings = Math.Max(urlCount, !string.IsNullOrWhiteSpace(urlStatus) || !string.IsNullOrWhiteSpace(signature) ? 1 : 0);
        var verdict = sightings > 0 ? IocEnrichmentVerdicts.Malicious : IocEnrichmentVerdicts.NotFound;

        var summaryParts = new List<string>();
        if (!string.IsNullOrWhiteSpace(threat)) summaryParts.Add(threat);
        if (!string.IsNullOrWhiteSpace(signature)) summaryParts.Add(signature);
        if (!string.IsNullOrWhiteSpace(urlStatus)) summaryParts.Add($"status: {urlStatus}");
        if (urlCount > 0) summaryParts.Add($"{urlCount} URL{(urlCount == 1 ? "" : "s")}");
        var summary = summaryParts.Count > 0 ? string.Join(" · ", summaryParts) : "Listed in URLhaus";

        var rawSummary = JsonSerializer.Serialize(new { query_status = queryStatus, url_status = urlStatus, threat, signature, url_count = urlCount });
        return new ProviderEnrichmentResult(verdict, summary, verdict == IocEnrichmentVerdicts.Malicious ? 1 : 0, 0, sightings, null, tags.ToArray(), reference, rawSummary);
    }
}

public sealed class ThreatFoxEnrichmentProvider : IIocEnrichmentProvider
{
    public const string DefaultBaseUrl = "https://threatfox-api.abuse.ch/api/v1/";
    public string Id => IocEnrichmentProviderIds.ThreatFox;
    public string DisplayName => IocEnrichmentProviderIds.DisplayName(Id);
    public int DefaultRequestsPerMinute => 30;
    public int DefaultDailyQuota => 1000;

    public bool Supports(CanonicalIndicatorKey indicator) =>
        indicator.Kind is "ip" or "domain" or "url" ||
        (indicator.Kind == "hash" && indicator.NormalizedValue.Length is 32 or 40 or 64);

    public bool IsConfigured(IConfiguration configuration) =>
        !string.IsNullOrWhiteSpace(GetAuthKey(configuration));

    private static string? GetAuthKey(IConfiguration configuration) =>
        configuration["IocEnrichment:ThreatFox:AuthKey"] ?? configuration["IocEnrichment:ThreatFox:ApiKey"];

    public async Task<ProviderEnrichmentResult> LookupAsync(HttpClient client, IConfiguration configuration, CanonicalIndicatorKey indicator, CancellationToken cancellationToken)
    {
        var authKey = GetAuthKey(configuration)?.Trim() ?? "";
        var baseUrl = configuration["IocEnrichment:ThreatFox:BaseUrl"] ?? DefaultBaseUrl;
        var permalink = $"https://threatfox.abuse.ch/browse.php?search={Uri.EscapeDataString("ioc:" + indicator.NormalizedValue)}";

        var payload = JsonSerializer.Serialize(new
        {
            query = "search_ioc",
            search_term = indicator.NormalizedValue,
            exact_match = true
        });
        using var request = new HttpRequestMessage(HttpMethod.Post, baseUrl)
        {
            Content = new StringContent(payload, Encoding.UTF8, "application/json")
        };
        request.Headers.TryAddWithoutValidation("Auth-Key", authKey);
        request.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));

        using var response = await client.SendAsync(request, cancellationToken);
        response.EnsureSuccessStatusCode();
        var json = await response.Content.ReadAsStringAsync(cancellationToken);
        return ParseResponse(json, permalink);
    }

    public static ProviderEnrichmentResult ParseResponse(string json, string fallbackPermalink)
    {
        using var doc = JsonDocument.Parse(json);
        var root = doc.RootElement;
        if (root.ValueKind != JsonValueKind.Object)
            return new ProviderEnrichmentResult(IocEnrichmentVerdicts.Unknown, "Unexpected ThreatFox response", 0, 0, 0, null, [], fallbackPermalink, "{}");

        var queryStatus = root.TryGetProperty("query_status", out var qsEl) && qsEl.ValueKind == JsonValueKind.String ? qsEl.GetString()?.Trim() : "";
        if (string.Equals(queryStatus, "no_result", StringComparison.OrdinalIgnoreCase))
        {
            return new ProviderEnrichmentResult(
                IocEnrichmentVerdicts.NotFound,
                "Not found in ThreatFox",
                0, 0, 0, null, [], fallbackPermalink, """{"query_status":"no_result"}""");
        }

        if (!string.Equals(queryStatus, "ok", StringComparison.OrdinalIgnoreCase) ||
            !root.TryGetProperty("data", out var dataEl) ||
            dataEl.ValueKind != JsonValueKind.Array ||
            dataEl.GetArrayLength() == 0)
        {
            return new ProviderEnrichmentResult(
                IocEnrichmentVerdicts.NotFound,
                "Not found in ThreatFox",
                0, 0, 0, null, [], fallbackPermalink, JsonSerializer.Serialize(new { query_status = queryStatus }));
        }

        var entries = dataEl.EnumerateArray().Where(x => x.ValueKind == JsonValueKind.Object).ToArray();
        var maxConfidence = 0;
        var malwareNames = new List<string>();
        var tags = new List<string>();
        string? firstId = null;

        foreach (var entry in entries)
        {
            if (firstId is null && entry.TryGetProperty("id", out var idEl))
                firstId = idEl.ValueKind == JsonValueKind.String ? idEl.GetString() : idEl.GetRawText();

            if (entry.TryGetProperty("confidence_level", out var confEl) && confEl.TryGetInt32(out var conf))
                maxConfidence = Math.Max(maxConfidence, Math.Clamp(conf, 0, 100));

            if (entry.TryGetProperty("malware_printable", out var malEl) && malEl.ValueKind == JsonValueKind.String && !string.IsNullOrWhiteSpace(malEl.GetString()))
                malwareNames.Add(malEl.GetString()!.Trim());

            if (entry.TryGetProperty("threat_type", out var ttEl) && ttEl.ValueKind == JsonValueKind.String && !string.IsNullOrWhiteSpace(ttEl.GetString()))
                tags.Add(ttEl.GetString()!.Trim());

            if (entry.TryGetProperty("tags", out var tagsEl) && tagsEl.ValueKind == JsonValueKind.Array)
            {
                foreach (var tag in tagsEl.EnumerateArray())
                    if (tag.ValueKind == JsonValueKind.String && !string.IsNullOrWhiteSpace(tag.GetString()))
                        tags.Add(tag.GetString()!.Trim());
            }
        }

        var distinctMalware = malwareNames.Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
        tags.AddRange(distinctMalware);
        var verdict = maxConfidence >= 50 || entries.Length > 0
            ? (maxConfidence >= 75 || entries.Length >= 2 ? IocEnrichmentVerdicts.Malicious : IocEnrichmentVerdicts.Suspicious)
            : IocEnrichmentVerdicts.Unknown;

        var permalink = !string.IsNullOrWhiteSpace(firstId)
            ? $"https://threatfox.abuse.ch/ioc/{Uri.EscapeDataString(firstId)}/"
            : fallbackPermalink;
        var summary = distinctMalware.Length > 0
            ? $"{string.Join(", ", distinctMalware.Take(2))} · {entries.Length} sighting{(entries.Length == 1 ? "" : "s")} · {maxConfidence}% conf"
            : $"{entries.Length} sighting{(entries.Length == 1 ? "" : "s")} · {maxConfidence}% conf";
        var rawSummary = JsonSerializer.Serialize(new { sightings = entries.Length, maxConfidence, malware = distinctMalware });
        return new ProviderEnrichmentResult(
            verdict,
            summary,
            verdict == IocEnrichmentVerdicts.Malicious ? entries.Length : 0,
            verdict == IocEnrichmentVerdicts.Suspicious ? entries.Length : 0,
            entries.Length,
            maxConfidence,
            tags.Distinct(StringComparer.OrdinalIgnoreCase).ToArray(),
            permalink,
            rawSummary);
    }
}

public sealed class IocEnrichmentService(
    AppDatabase database,
    IHttpClientFactory httpClients,
    IConfiguration configuration,
    TlpPolicyService tlpPolicyService,
    ILogger<IocEnrichmentService> log)
{
    private readonly IIocEnrichmentProvider[] _providers =
    [
        new VirusTotalEnrichmentProvider(),
        new AbuseIpDbEnrichmentProvider(),
        new GreyNoiseEnrichmentProvider(),
        new UrlhausEnrichmentProvider(),
        new ThreatFoxEnrichmentProvider()
    ];

    private readonly object _rateGate = new();
    private readonly Dictionary<string, Queue<DateTimeOffset>> _minuteWindows = new(StringComparer.OrdinalIgnoreCase);
    private readonly ConcurrentDictionary<(string Kind, string Value, string Provider), SemaphoreSlim> _lookupGates = new();

    public IReadOnlyList<IocEnrichmentProviderStatus> ReadProviderStatuses()
    {
        var today = DateTimeOffset.UtcNow.UtcDateTime.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture);
        return _providers.Select(p =>
        {
            var rpm = GetProviderIntConfig(p.Id, "RequestsPerMinute", p.DefaultRequestsPerMinute);
            var daily = GetProviderIntConfig(p.Id, "DailyQuota", p.DefaultDailyQuota);
            var used = ReadDailyUsage(p.Id, today);
            return new IocEnrichmentProviderStatus(
                p.Id,
                p.DisplayName,
                p.IsConfigured(configuration),
                IocEnrichmentStore.IsProviderEnabled(database, p.Id),
                IocEnrichmentProviderIds.SupportedKindsLabel(p.Id),
                rpm,
                daily,
                used);
        }).ToArray();
    }

    public bool HasAnyActiveProvider() =>
        _providers.Any(p => p.IsConfigured(configuration) && IocEnrichmentStore.IsProviderEnabled(database, p.Id));

    public bool HasSupportingActiveProvider(string type, string value, string? normalizedValue)
    {
        var key = IocEnrichmentStore.Canonicalize(type, value, normalizedValue);
        return key.IsSupported && SupportingActiveProviderIds(key).Length > 0;
    }

    public string[] SupportingActiveProviderIds(CanonicalIndicatorKey key) =>
        !key.IsSupported
            ? []
            : _providers
                .Where(p => p.IsConfigured(configuration) && IocEnrichmentStore.IsProviderEnabled(database, p.Id) && p.Supports(key))
                .Select(p => p.Id)
                .ToArray();

    public Task<IocEnrichmentOutcome> EnrichIndicatorAsync(
        IocEnrichmentTarget target,
        bool forceRefresh,
        CancellationToken cancellationToken) =>
        EnrichBatchAsync([target], forceRefresh, cancellationToken);

    public async Task<IocEnrichmentOutcome> EnrichBatchAsync(
        IReadOnlyList<IocEnrichmentTarget> targets,
        bool forceRefresh,
        CancellationToken cancellationToken)
    {
        if (targets.Count == 0)
            return new IocEnrichmentOutcome(0, 0, 0, 0, 0, 0, "Select at least one indicator to enrich.");

        var activeProviders = _providers
            .Where(p => p.IsConfigured(configuration) && IocEnrichmentStore.IsProviderEnabled(database, p.Id))
            .ToArray();
        if (activeProviders.Length == 0)
            return new IocEnrichmentOutcome(0, 0, 0, 0, 0, 0, "No external IOC enrichment providers are configured and enabled. Add API keys via deployment configuration.");

        var cacheTtlHours = Math.Clamp(configuration.GetValue("IocEnrichment:CacheTtlHours", 24), 1, 720);
        var client = httpClients.CreateClient(nameof(IocEnrichmentService));

        var lookedUp = 0;
        var cacheHits = 0;
        var skippedTlp = 0;
        var skippedRateLimit = 0;
        var skippedUnsupported = 0;
        var errors = 0;

        // Deduplicate canonical indicators within one batch, preferring the strictest TLP check per target.
        var uniqueTargets = new Dictionary<CanonicalIndicatorKey, string>();
        foreach (var target in targets)
        {
            var key = IocEnrichmentStore.Canonicalize(target.Type, target.Value, target.NormalizedValue);
            if (!key.IsSupported)
            {
                skippedUnsupported++;
                continue;
            }
            if (uniqueTargets.TryGetValue(key, out var existingTlp))
                uniqueTargets[key] = TlpLevels.Max(existingTlp, target.ArticleTlp);
            else
                uniqueTargets[key] = TlpLevels.Normalize(target.ArticleTlp);
        }

        foreach (var (key, maxTlp) in uniqueTargets)
        {
            if (tlpPolicyService.ShouldBlockExternalIocEnrichment(maxTlp))
            {
                skippedTlp++;
                continue;
            }

            var supporting = activeProviders.Where(p => p.Supports(key)).ToArray();
            if (supporting.Length == 0)
            {
                skippedUnsupported++;
                continue;
            }

            foreach (var provider in supporting)
            {
                var gate = _lookupGates.GetOrAdd((key.Kind, key.NormalizedValue, provider.Id), _ => new SemaphoreSlim(1, 1));
                await gate.WaitAsync(cancellationToken);
                try
                {
                    var now = DateTimeOffset.UtcNow;
                    if (!forceRefresh)
                    {
                        var cached = IocEnrichmentStore.ReadCachedByProvider(database, key);
                        if (cached.TryGetValue(provider.Id, out var existing) &&
                            DateTimeOffset.TryParse(existing.ExpiresUtc, out var expiresAt) &&
                            expiresAt > now)
                        {
                            cacheHits++;
                            continue;
                        }
                    }

                    if (!TryConsumeQuota(provider, DateTimeOffset.UtcNow))
                    {
                        skippedRateLimit++;
                        continue;
                    }

                    try
                    {
                        var result = await provider.LookupAsync(client, configuration, key, cancellationToken);
                        var completedAt = DateTimeOffset.UtcNow;
                        var expiresUtc = result.IsTransientError ? completedAt.AddMinutes(15) : completedAt.AddHours(cacheTtlHours);
                        IocEnrichmentStore.Upsert(database, key, provider.Id, result, completedAt, expiresUtc);
                        lookedUp++;
                    }
                    catch (Exception ex) when (ex is not OperationCanceledException || !cancellationToken.IsCancellationRequested)
                    {
                        var failedAt = DateTimeOffset.UtcNow;
                        var statusCode = ex is HttpRequestException httpEx ? httpEx.StatusCode : null;
                        var isTransient = statusCode is not (HttpStatusCode.BadRequest or HttpStatusCode.Unauthorized or HttpStatusCode.Forbidden or HttpStatusCode.UnprocessableEntity);
                        var errorMessage = statusCode is { } code
                            ? $"HTTP {(int)code}: {ex.Message}"
                            : ex.Message;
                        var failure = new ProviderEnrichmentResult(
                            IocEnrichmentVerdicts.Error,
                            "Lookup failed",
                            0, 0, 0, null, [], "", "{}", errorMessage, IsTransientError: isTransient);
                        var expiresUtc = isTransient ? failedAt.AddMinutes(15) : failedAt.AddHours(cacheTtlHours);
                        IocEnrichmentStore.Upsert(database, key, provider.Id, failure, failedAt, expiresUtc);
                        errors++;
                        log.LogWarning("IOC enrichment failed via {Provider} for {Kind}:{Value}: {Message}", provider.Id, key.Kind, key.NormalizedValue, errorMessage);
                    }
                }
                finally
                {
                    gate.Release();
                }
            }
        }

        var parts = new List<string>();
        if (lookedUp > 0) parts.Add($"{lookedUp} provider lookup{(lookedUp == 1 ? "" : "s")} completed");
        if (cacheHits > 0) parts.Add($"{cacheHits} cached");
        if (skippedTlp > 0) parts.Add($"{skippedTlp} blocked by TLP policy");
        if (skippedRateLimit > 0) parts.Add($"{skippedRateLimit} deferred by rate/quota limit");
        if (skippedUnsupported > 0) parts.Add($"{skippedUnsupported} unsupported type{(skippedUnsupported == 1 ? "" : "s")}");
        if (errors > 0) parts.Add($"{errors} error{(errors == 1 ? "" : "s")}");

        return new IocEnrichmentOutcome(
            lookedUp,
            cacheHits,
            skippedTlp,
            skippedRateLimit,
            skippedUnsupported,
            errors,
            parts.Count > 0 ? string.Join(" · ", parts) + "." : "No lookups needed.");
    }

    private bool TryConsumeQuota(IIocEnrichmentProvider provider, DateTimeOffset now)
    {
        var rpm = GetProviderIntConfig(provider.Id, "RequestsPerMinute", provider.DefaultRequestsPerMinute);
        var daily = GetProviderIntConfig(provider.Id, "DailyQuota", provider.DefaultDailyQuota);
        var today = now.UtcDateTime.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture);

        lock (_rateGate)
        {
            var dailyUsed = ReadDailyUsage(provider.Id, today);
            if (daily > 0 && dailyUsed >= daily)
                return false;

            if (!_minuteWindows.TryGetValue(provider.Id, out var window))
            {
                window = new Queue<DateTimeOffset>();
                _minuteWindows[provider.Id] = window;
            }

            var cutoff = now.AddMinutes(-1);
            while (window.Count > 0 && window.Peek() <= cutoff)
                window.Dequeue();

            if (rpm > 0 && window.Count >= rpm)
                return false;

            window.Enqueue(now);
            IncrementDailyUsage(provider.Id, today, dailyUsed);
            return true;
        }
    }

    private int GetProviderIntConfig(string providerId, string settingName, int fallback)
    {
        var section = providerId switch
        {
            IocEnrichmentProviderIds.VirusTotal => "VirusTotal",
            IocEnrichmentProviderIds.AbuseIpDb => "AbuseIpDb",
            IocEnrichmentProviderIds.GreyNoise => "GreyNoise",
            IocEnrichmentProviderIds.Urlhaus => "Urlhaus",
            IocEnrichmentProviderIds.ThreatFox => "ThreatFox",
            _ => providerId
        };
        return Math.Max(0, configuration.GetValue($"IocEnrichment:{section}:{settingName}", fallback));
    }

    private int ReadDailyUsage(string providerId, string today)
    {
        var raw = IocExclusionSettings.Get(database, $"ioc_enrichment_daily_{providerId}");
        if (string.IsNullOrWhiteSpace(raw)) return 0;
        var parts = raw.Split(':', 2);
        if (parts.Length == 2 && parts[0] == today && int.TryParse(parts[1], NumberStyles.Integer, CultureInfo.InvariantCulture, out var count))
            return Math.Max(0, count);
        return 0;
    }

    private void IncrementDailyUsage(string providerId, string today, int currentCount) =>
        IocExclusionSettings.Set(database, $"ioc_enrichment_daily_{providerId}", $"{today}:{currentCount + 1}");
}

public sealed class IocEnrichmentWorker(
    AppDatabase database,
    IocEnrichmentService enrichmentService,
    TlpPolicyService tlpPolicyService,
    ILogger<IocEnrichmentWorker> log) : BackgroundService
{
    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        using var timer = new PeriodicTimer(TimeSpan.FromMinutes(15));
        do
        {
            await RunCycleAsync(stoppingToken);
        } while (await timer.WaitForNextTickAsync(stoppingToken));
    }

    public async Task RunCycleAsync(CancellationToken cancellationToken)
    {
        if (!IocEnrichmentStore.IsAutoEnrichmentEnabled(database)) return;
        if (!enrichmentService.HasAnyActiveProvider()) return;

        try
        {
            var policy = tlpPolicyService.Read();
            var candidates = IocIndex.Read(database, days: 30, includeUnapproved: true, includeNonActionable: true)
                .Where(ioc => !IocIndex.MatchesClassification(ioc.Role, "malicious"))
                .Select(ioc => (Record: ioc, Key: IocEnrichmentStore.Canonicalize(ioc.Type, ioc.Value, ioc.NormalizedValue)))
                .Where(item => item.Key.IsSupported)
                .GroupBy(item => item.Key)
                .Select(group =>
                {
                    var maxTlp = group.Select(g => g.Record.ArticleTlp).Aggregate(TlpLevels.Clear, (acc, t) => TlpLevels.Max(acc, t));
                    var sample = group.First().Record;
                    return (Key: group.Key, Sample: sample, MaxTlp: maxTlp);
                })
                .Where(item => !policy.BlocksExternalIocEnrichment(item.MaxTlp))
                .Where(item => enrichmentService.SupportingActiveProviderIds(item.Key).Length > 0)
                .ToArray();

            if (candidates.Length == 0) return;

            var existing = IocEnrichmentStore.ReadForIndicators(database, candidates.Select(c => c.Key));
            var now = DateTimeOffset.UtcNow;

            var uncachedTargets = candidates
                .Where(c =>
                {
                    var supportingIds = enrichmentService.SupportingActiveProviderIds(c.Key);
                    if (!existing.TryGetValue((c.Key.Kind, c.Key.NormalizedValue), out var rows) || rows.Length == 0)
                        return true;
                    var freshProviders = rows
                        .Where(r => DateTimeOffset.TryParse(r.ExpiresUtc, out var exp) && exp > now)
                        .Select(r => r.Provider)
                        .ToHashSet(StringComparer.OrdinalIgnoreCase);
                    return supportingIds.Any(id => !freshProviders.Contains(id));
                })
                .Take(15)
                .Select(c => new IocEnrichmentTarget(c.Sample.Type, c.Sample.Value, c.Sample.NormalizedValue, c.MaxTlp))
                .ToArray();

            if (uncachedTargets.Length == 0) return;

            var outcome = await enrichmentService.EnrichBatchAsync(uncachedTargets, forceRefresh: false, cancellationToken);
            if (outcome.LookedUp > 0 || outcome.Errors > 0)
                log.LogInformation("Background IOC enrichment cycle: {Message}", outcome.Message);
        }
        catch (Exception ex) when (ex is not OperationCanceledException || !cancellationToken.IsCancellationRequested)
        {
            log.LogWarning("Background IOC enrichment cycle failed: {Message}", ex.Message);
        }
    }
}
