using System.Globalization;
using System.Text.Json;

namespace ThreatIntelAggro;

public static class MispWarninglistModes
{
    public const string Off = "off";
    public const string Warn = "warn";
    public const string Exclude = "exclude";

    public static bool IsValid(string? mode) =>
        mode?.Trim().ToLowerInvariant() is Off or Warn or Exclude;

    public static string Normalize(string? mode) => mode?.Trim().ToLowerInvariant() switch
    {
        Warn => Warn,
        Exclude => Exclude,
        _ => Off
    };
}

public sealed record MispWarninglistDefinition(
    string ListId,
    string DefaultName,
    string Category,
    string DefaultDescription,
    string DefaultMatchingType);

public sealed record MispWarninglistState(
    string ListId,
    string Name,
    string Category,
    string Description,
    string MatchingType,
    string Mode,
    bool ExcludeFromExports,
    int EntryCount,
    string Version,
    string? RefreshedUtc,
    string? LastError);

public sealed record MispWarninglistLoaded(
    string ListId,
    string Name,
    string MatchingType,
    string Mode,
    bool ExcludeFromExports,
    IReadOnlyList<string> Entries);

public sealed record ParsedMispWarninglist(
    string Name,
    string Description,
    string MatchingType,
    string Version,
    string[] Entries);

public sealed record IocWarninglistHit(
    string ListId,
    string Name,
    bool ExcludeFromExports);

public static class MispWarninglistCatalog
{
    public static IReadOnlyList<MispWarninglistDefinition> Curated { get; } =
    [
        new("rfc1918", "RFC 1918 Private IPv4", "Private & Special IPs", "Private network IPv4 CIDR blocks (10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16).", "cidr"),
        new("rfc5735", "RFC 5735 Special-Use IPv4", "Private & Special IPs", "Loopback, link-local, documentation, and reserved special-use IPv4 blocks.", "cidr"),
        new("rfc6598", "RFC 6598 CGNAT Space", "Private & Special IPs", "Shared Address Space CIDR block (100.64.0.0/10).", "cidr"),
        new("cloudflare", "Cloudflare IP Ranges", "Cloud & CDN Infrastructure", "Known Cloudflare edge IPv4 and IPv6 ranges.", "cidr"),
        new("amazon-aws", "Amazon AWS IP Ranges", "Cloud & CDN Infrastructure", "Published Amazon Web Services IP ranges.", "cidr"),
        new("microsoft-azure", "Microsoft Azure IP Ranges", "Cloud & CDN Infrastructure", "Published Microsoft Azure Datacenter IP ranges.", "cidr"),
        new("google-gcp", "Google Cloud IP Ranges", "Cloud & CDN Infrastructure", "Published Google Cloud Platform IP ranges.", "cidr"),
        new("github", "GitHub IP Ranges", "Cloud & CDN Infrastructure", "Published GitHub service IP ranges.", "cidr"),
        new("akamai", "Akamai IP Ranges", "Cloud & CDN Infrastructure", "Known Akamai CDN IP ranges.", "cidr"),
        new("fastly", "Fastly IP Ranges", "Cloud & CDN Infrastructure", "Published Fastly CDN IP ranges.", "cidr"),
        new("google", "Known Google Domains", "Benign Domains & Resolvers", "Known Google service and product domains.", "hostname"),
        new("public-dns-v4", "Public IPv4 DNS Resolvers", "Benign Domains & Resolvers", "Known public recursive IPv4 DNS resolver addresses.", "cidr"),
        new("tranco10k", "Tranco Top 10K Domains", "Benign Domains & Resolvers", "Top 10,000 most-used legitimate domains from the Tranco ranking.", "hostname")
    ];

    private static readonly Dictionary<string, MispWarninglistDefinition> ById =
        Curated.ToDictionary(x => x.ListId, StringComparer.OrdinalIgnoreCase);

    public static MispWarninglistDefinition? Find(string? listId) =>
        !string.IsNullOrWhiteSpace(listId) && ById.TryGetValue(listId.Trim(), out var def) ? def : null;
}

public static class MispWarninglistStore
{
    public static ParsedMispWarninglist ParseListJson(string json)
    {
        using var document = JsonDocument.Parse(json);
        var root = document.RootElement;
        if (root.ValueKind != JsonValueKind.Object)
            throw new InvalidOperationException("MISP warninglist response was not a JSON object.");

        if (!root.TryGetProperty("list", out var listElement) || listElement.ValueKind != JsonValueKind.Array)
            throw new InvalidOperationException("MISP warninglist JSON did not contain a 'list' array.");

        var name = ReadString(root, "name") ?? "";
        var description = ReadString(root, "description") ?? "";
        var matchingType = NormalizeMatchingType(ReadString(root, "type"));
        var version = "";
        if (root.TryGetProperty("version", out var versionElement))
        {
            version = versionElement.ValueKind switch
            {
                JsonValueKind.Number => versionElement.GetRawText(),
                JsonValueKind.String => versionElement.GetString()?.Trim() ?? "",
                _ => ""
            };
        }

        var entries = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var item in listElement.EnumerateArray())
        {
            if (item.ValueKind != JsonValueKind.String) continue;
            var raw = item.GetString()?.Trim();
            if (!string.IsNullOrWhiteSpace(raw))
                entries.Add(raw);
        }

        return new ParsedMispWarninglist(
            name,
            description,
            matchingType,
            version,
            entries.OrderBy(x => x, StringComparer.OrdinalIgnoreCase).ToArray());
    }

    public static IReadOnlyList<MispWarninglistState> ReadAllStates(AppDatabase database)
    {
        var saved = database.Query("SELECT list_id,name,description,matching_type,mode,exclude_from_exports,entry_count,version,refreshed_utc,last_error FROM misp_warninglists")
            .ToDictionary(row => row.GetValueOrDefault("list_id") ?? "", StringComparer.OrdinalIgnoreCase);

        return MispWarninglistCatalog.Curated.Select(def =>
        {
            if (!saved.TryGetValue(def.ListId, out var row))
            {
                return new MispWarninglistState(
                    def.ListId,
                    def.DefaultName,
                    def.Category,
                    def.DefaultDescription,
                    def.DefaultMatchingType,
                    MispWarninglistModes.Off,
                    false,
                    0,
                    "",
                    null,
                    null);
            }

            return new MispWarninglistState(
                def.ListId,
                string.IsNullOrWhiteSpace(row.GetValueOrDefault("name")) ? def.DefaultName : row["name"]!,
                def.Category,
                string.IsNullOrWhiteSpace(row.GetValueOrDefault("description")) ? def.DefaultDescription : row["description"]!,
                string.IsNullOrWhiteSpace(row.GetValueOrDefault("matching_type")) ? def.DefaultMatchingType : row["matching_type"]!,
                MispWarninglistModes.Normalize(row.GetValueOrDefault("mode")),
                row.GetValueOrDefault("exclude_from_exports") == "1",
                int.TryParse(row.GetValueOrDefault("entry_count"), NumberStyles.Integer, CultureInfo.InvariantCulture, out var count) ? count : 0,
                row.GetValueOrDefault("version") ?? "",
                row.GetValueOrDefault("refreshed_utc"),
                row.GetValueOrDefault("last_error"));
        }).ToArray();
    }

    public static IReadOnlyList<MispWarninglistLoaded> ReadActiveLists(AppDatabase database)
    {
        var rows = database.Query("SELECT list_id,name,matching_type,mode,exclude_from_exports,entries_json FROM misp_warninglists WHERE mode IN ('warn','exclude') AND entry_count > 0");
        var results = new List<MispWarninglistLoaded>(rows.Count);
        foreach (var row in rows)
        {
            var listId = row.GetValueOrDefault("list_id") ?? "";
            var def = MispWarninglistCatalog.Find(listId);
            if (def is null) continue;
            var rawJson = row.GetValueOrDefault("entries_json");
            if (string.IsNullOrWhiteSpace(rawJson)) continue;
            try
            {
                var entries = JsonSerializer.Deserialize<string[]>(rawJson) ?? [];
                if (entries.Length == 0) continue;
                results.Add(new MispWarninglistLoaded(
                    listId,
                    string.IsNullOrWhiteSpace(row.GetValueOrDefault("name")) ? def.DefaultName : row["name"]!,
                    string.IsNullOrWhiteSpace(row.GetValueOrDefault("matching_type")) ? def.DefaultMatchingType : row["matching_type"]!,
                    MispWarninglistModes.Normalize(row.GetValueOrDefault("mode")),
                    row.GetValueOrDefault("exclude_from_exports") == "1",
                    entries));
            }
            catch (JsonException) { }
        }
        return results;
    }

    public static void SaveSettings(AppDatabase database, IReadOnlyList<(string ListId, string Mode, bool ExcludeFromExports)> selections)
    {
        database.Transaction(() =>
        {
            foreach (var (rawId, rawMode, excludeFromExports) in selections)
            {
                var def = MispWarninglistCatalog.Find(rawId);
                if (def is null) continue;
                var mode = MispWarninglistModes.Normalize(rawMode);
                var exportFlag = mode == MispWarninglistModes.Warn && excludeFromExports ? 1 : 0;
                database.Execute("""
                    INSERT INTO misp_warninglists(list_id,name,description,matching_type,mode,exclude_from_exports)
                    VALUES(?,?,?,?,?,?)
                    ON CONFLICT(list_id) DO UPDATE SET
                        mode=excluded.mode,
                        exclude_from_exports=excluded.exclude_from_exports
                    """,
                    def.ListId, def.DefaultName, def.DefaultDescription, def.DefaultMatchingType, mode, exportFlag);
            }
        });
    }

    public static void UpsertDownloadedList(AppDatabase database, string listId, ParsedMispWarninglist parsed, DateTimeOffset refreshedUtc)
    {
        var def = MispWarninglistCatalog.Find(listId) ?? throw new ArgumentException($"Unknown MISP warninglist '{listId}'.", nameof(listId));
        var name = string.IsNullOrWhiteSpace(parsed.Name) ? def.DefaultName : parsed.Name;
        var description = string.IsNullOrWhiteSpace(parsed.Description) ? def.DefaultDescription : parsed.Description;
        var matchingType = string.IsNullOrWhiteSpace(parsed.MatchingType) ? def.DefaultMatchingType : parsed.MatchingType;
        var entriesJson = JsonSerializer.Serialize(parsed.Entries);
        var stamp = refreshedUtc.ToString("O");

        database.Execute("""
            INSERT INTO misp_warninglists(list_id,name,description,matching_type,mode,exclude_from_exports,entries_json,entry_count,version,refreshed_utc,last_error)
            VALUES(?,?,?,?, 'off', 0, ?,?,?,?,'')
            ON CONFLICT(list_id) DO UPDATE SET
                name=excluded.name,
                description=excluded.description,
                matching_type=excluded.matching_type,
                entries_json=excluded.entries_json,
                entry_count=excluded.entry_count,
                version=excluded.version,
                refreshed_utc=excluded.refreshed_utc,
                last_error=''
            """,
            def.ListId, name, description, matchingType, entriesJson, parsed.Entries.Length, parsed.Version, stamp);
    }

    public static void RecordRefreshError(AppDatabase database, string listId, string error)
    {
        var def = MispWarninglistCatalog.Find(listId);
        if (def is null) return;
        var truncated = error.Length > 300 ? error[..300] : error;
        database.Execute("""
            INSERT INTO misp_warninglists(list_id,name,description,matching_type,mode,exclude_from_exports,last_error)
            VALUES(?,?,?,?,'off',0,?)
            ON CONFLICT(list_id) DO UPDATE SET
                last_error=excluded.last_error
            """,
            def.ListId, def.DefaultName, def.DefaultDescription, def.DefaultMatchingType, truncated);
    }

    private static string NormalizeMatchingType(string? raw) => raw?.Trim().ToLowerInvariant() switch
    {
        "cidr" => "cidr",
        "hostname" => "hostname",
        "string" => "string",
        "substring" => "substring",
        "regex" => "regex",
        _ => "string"
    };

    private static string? ReadString(JsonElement obj, string property) =>
        obj.TryGetProperty(property, out var value) && value.ValueKind == JsonValueKind.String
            ? value.GetString()?.Trim()
            : null;
}

public sealed class MispWarninglistRefreshService(
    AppDatabase database,
    IHttpClientFactory clients,
    IConfiguration configuration,
    ILogger<MispWarninglistRefreshService> log)
{
    public const string DefaultBaseUrl = "https://raw.githubusercontent.com/MISP/misp-warninglists/main/lists";

    public async Task<(int Updated, int Failed)> RefreshDueListsAsync(bool force, CancellationToken cancellationToken)
    {
        var now = DateTimeOffset.UtcNow;
        var today = now.UtcDateTime.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture);
        var states = MispWarninglistStore.ReadAllStates(database);
        var targets = states.Where(s => s.Mode != MispWarninglistModes.Off).ToArray();
        if (targets.Length == 0) return (0, 0);

        var baseUrl = (configuration["MispWarninglists:BaseUrl"] ?? DefaultBaseUrl).TrimEnd('/');
        var client = clients.CreateClient(nameof(MispWarninglistUpdater));
        var updated = 0;
        var failed = 0;

        foreach (var state in targets)
        {
            if (!force &&
                state.EntryCount > 0 &&
                DateTimeOffset.TryParse(state.RefreshedUtc, out var refreshed) &&
                refreshed.UtcDateTime.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture) == today)
            {
                continue;
            }

            try
            {
                var url = $"{baseUrl}/{Uri.EscapeDataString(state.ListId)}/list.json";
                using var response = await client.GetAsync(url, cancellationToken);
                response.EnsureSuccessStatusCode();
                var json = await response.Content.ReadAsStringAsync(cancellationToken);
                var parsed = MispWarninglistStore.ParseListJson(json);
                MispWarninglistStore.UpsertDownloadedList(database, state.ListId, parsed, now);
                updated++;
                log.LogInformation("Refreshed MISP warninglist {ListId}: {Count} entries", state.ListId, parsed.Entries.Length);
            }
            catch (Exception ex) when (ex is not OperationCanceledException || !cancellationToken.IsCancellationRequested)
            {
                MispWarninglistStore.RecordRefreshError(database, state.ListId, ex.Message);
                failed++;
                log.LogWarning("MISP warninglist refresh failed for {ListId}: {Message}", state.ListId, ex.Message);
            }
        }

        return (updated, failed);
    }
}

public sealed class MispWarninglistUpdater(MispWarninglistRefreshService refresher) : BackgroundService
{
    public const string DefaultBaseUrl = MispWarninglistRefreshService.DefaultBaseUrl;

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        using var timer = new PeriodicTimer(TimeSpan.FromHours(1));
        do
        {
            await refresher.RefreshDueListsAsync(force: false, stoppingToken);
        } while (await timer.WaitForNextTickAsync(stoppingToken));
    }

    public Task<(int Updated, int Failed)> RefreshDueListsAsync(bool force, CancellationToken cancellationToken) =>
        refresher.RefreshDueListsAsync(force, cancellationToken);
}
