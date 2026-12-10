using System.Net;
using System.Net.Mail;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace ThreatIntelAggro;

public static class NotificationTransports
{
    public const string Webhook = "webhook";
    public const string Teams = "teams";
    public const string Slack = "slack";
    public const string Discord = "discord";
    public const string Smtp = "smtp";

    public static readonly string[] All = [Webhook, Teams, Slack, Discord, Smtp];

    public static string Normalize(string? raw) => (raw ?? "").Trim().ToLowerInvariant() switch
    {
        "webhook" or "json" or "generic" => Webhook,
        "teams" or "msteams" or "ms_teams" or "microsoft_teams" => Teams,
        "slack" => Slack,
        "discord" => Discord,
        "smtp" or "email" or "mail" => Smtp,
        var other => other
    };

    public static bool IsValid(string? transport) => All.Contains(Normalize(transport), StringComparer.Ordinal);

    public static bool IsHttp(string transport) => transport is Webhook or Teams or Slack or Discord;

    public static string DisplayName(string transport) => Normalize(transport) switch
    {
        Webhook => "Generic JSON Webhook",
        Teams => "Microsoft Teams",
        Slack => "Slack",
        Discord => "Discord",
        Smtp => "SMTP Email",
        var other => other.ToUpperInvariant()
    };
}

public static class NotificationTriggers
{
    public const string TimeCritical = "time_critical";
    public const string FollowedMatch = "followed_match";
    public const string Briefing = "briefing";
    public const string Test = "test";

    public static readonly string[] AutomaticTriggers = [TimeCritical, FollowedMatch, Briefing];

    public static string Normalize(string? raw) => (raw ?? "").Trim().ToLowerInvariant() switch
    {
        "time_critical" or "time-critical" or "time-critical threat" or "time_critical_threat" => TimeCritical,
        "followed_match" or "followed-match" or "followed" or "briefing_follows" or "followed_entity" => FollowedMatch,
        "briefing" or "briefings" or "daily_briefing" or "daily-briefing" => Briefing,
        "test" => Test,
        var other => other
    };

    public static bool IsAutomaticTrigger(string? trigger) => AutomaticTriggers.Contains(Normalize(trigger), StringComparer.Ordinal);

    public static string DisplayName(string trigger) => Normalize(trigger) switch
    {
        TimeCritical => "Time-critical articles",
        FollowedMatch => "Followed vendor / industry / product matches",
        Briefing => "Completed daily briefings",
        Test => "Test probe",
        _ => trigger
    };
}

public sealed record SmtpChannelConfig(
    string Host,
    int Port,
    bool UseTls,
    string Username,
    string Password,
    string From,
    string[] To);

public sealed record NotificationChannelConfig(
    string Id,
    string Name,
    string Transport,
    bool ConfigEnabled,
    bool EffectiveEnabled,
    bool AllowPrivateDestinations,
    string[] ConfigTriggers,
    string[] EffectiveTriggers,
    string? Url,
    IReadOnlyDictionary<string, string> Headers,
    SmtpChannelConfig? Smtp,
    string? ValidationError)
{
    public bool IsValid => string.IsNullOrEmpty(ValidationError);
    public bool IsActive => ConfigEnabled && EffectiveEnabled && IsValid;

    public bool SupportsTrigger(string trigger) =>
        EffectiveTriggers.Contains(NotificationTriggers.Normalize(trigger), StringComparer.Ordinal);

    public NotificationChannelView ToView(NotificationDeliverySummary? lastDelivery = null) => new(
        Id,
        Name,
        Transport,
        NotificationTransports.DisplayName(Transport),
        ConfigEnabled,
        EffectiveEnabled,
        IsValid,
        IsActive,
        AllowPrivateDestinations,
        ConfigTriggers,
        EffectiveTriggers,
        MaskDestination(),
        ValidationError,
        lastDelivery);

    public string MaskDestination()
    {
        if (Transport == NotificationTransports.Smtp)
        {
            if (Smtp is null || string.IsNullOrWhiteSpace(Smtp.Host)) return "SMTP not configured";
            var scheme = Smtp.UseTls ? "smtp+tls" : "smtp";
            var recipients = Smtp.To.Length == 0 ? "no recipients" : string.Join(", ", Smtp.To);
            var auth = string.IsNullOrWhiteSpace(Smtp.Username) ? "no auth" : "auth configured";
            return $"{scheme}://{Smtp.Host}:{Smtp.Port} → {recipients} ({auth})";
        }
        if (string.IsNullOrWhiteSpace(Url) || !Uri.TryCreate(Url, UriKind.Absolute, out var uri) || uri.Scheme is not ("http" or "https"))
            return "Invalid webhook URL";
        var port = uri.IsDefaultPort ? "" : $":{uri.Port}";
        var baseMask = $"{uri.Scheme}://{uri.Host}{port}/••••";
        return Headers.Count > 0 ? $"{baseMask} · headers: {string.Join(", ", Headers.Keys)}" : baseMask;
    }
}

public sealed record NotificationChannelView(
    string Id,
    string Name,
    string Transport,
    string TransportDisplayName,
    bool ConfigEnabled,
    bool EffectiveEnabled,
    bool IsValid,
    bool IsActive,
    bool AllowPrivateDestinations,
    string[] ConfigTriggers,
    string[] EffectiveTriggers,
    string MaskedDestination,
    string? ValidationError,
    NotificationDeliverySummary? LastDelivery);

public sealed record NotificationDeliverySummary(
    long Id,
    string TargetType,
    long TargetId,
    string ChannelId,
    string ChannelName,
    string Transport,
    string[] Triggers,
    string PayloadSummary,
    string Status,
    int AttemptCount,
    string? LastError,
    string CreatedUtc,
    string UpdatedUtc,
    string? SentUtc);

public sealed record NotificationChannelOverride(bool Enabled, string[] Triggers);

public sealed class NotificationSettingsService(AppDatabase database, IConfiguration configuration)
{
    private const string OverridesKey = "notifications_channel_overrides_json";
    private readonly object _gate = new();

    public bool IsGloballyEnabled => configuration.GetValue("Notifications:Enabled", true);

    public string? ResolveAppBaseUrl(string? requestBaseUrl = null)
    {
        var configured = (configuration["Notifications:PublicBaseUrl"] ?? "").Trim();
        if (IsSafePublicHttpBaseUrl(configured, out var normalized))
            return normalized;
        if (!string.IsNullOrWhiteSpace(requestBaseUrl) && IsSafePublicHttpBaseUrl(requestBaseUrl.Trim(), out var fallback))
            return fallback;
        return null;
    }

    public IReadOnlyList<NotificationChannelConfig> ReadChannels()
    {
        var overrides = ReadOverrides();
        var section = configuration.GetSection("Notifications:Channels");
        if (!section.Exists()) return [];

        var globalAllowPrivate = configuration.GetValue("Notifications:AllowPrivateDestinations", false);
        var channels = new List<NotificationChannelConfig>();
        var usedIds = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        foreach (var child in section.GetChildren())
        {
            var rawId = child["Id"] ?? child["Name"] ?? child.Key;
            var baseId = SanitizeId(rawId, child.Key);
            var id = baseId;
            var suffix = 2;
            while (!usedIds.Add(id))
                id = $"{baseId}-{suffix++}";

            var transportRaw = child["Type"] ?? child["Transport"] ?? "";
            var transport = NotificationTransports.Normalize(transportRaw);
            var name = (child["Name"] ?? "").Trim();
            if (name.Length == 0) name = NotificationTransports.IsValid(transport) ? $"{NotificationTransports.DisplayName(transport)} ({id})" : id;

            var configEnabled = child.GetValue("Enabled", true);
            var allowPrivate = child.GetValue<bool?>("AllowPrivateDestinations") ?? globalAllowPrivate;
            var configTriggers = ParseTriggers(child.GetSection("Triggers"));

            var effectiveEnabled = configEnabled;
            var effectiveTriggers = configTriggers;
            if (overrides.TryGetValue(id, out var channelOverride))
            {
                effectiveEnabled = configEnabled && channelOverride.Enabled;
                effectiveTriggers = channelOverride.Triggers
                    .Where(NotificationTriggers.IsAutomaticTrigger)
                    .Select(NotificationTriggers.Normalize)
                    .Distinct(StringComparer.Ordinal)
                    .ToArray();
            }

            string? url = null;
            IReadOnlyDictionary<string, string> headers = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            SmtpChannelConfig? smtp = null;
            string? validationError = null;

            if (!NotificationTransports.IsValid(transport))
            {
                validationError = $"Unsupported transport '{transportRaw}'. Use webhook, teams, slack, discord, or smtp.";
            }
            else if (NotificationTransports.IsHttp(transport))
            {
                url = (child["Url"] ?? child["WebhookUrl"] ?? "").Trim();
                headers = ReadHeaders(child.GetSection("Headers"));
                validationError = ValidateHttpUrl(url, allowPrivate);
            }
            else
            {
                (smtp, validationError) = ReadAndValidateSmtp(child);
            }

            channels.Add(new NotificationChannelConfig(
                id,
                name,
                transport,
                configEnabled,
                effectiveEnabled,
                allowPrivate,
                configTriggers,
                effectiveTriggers,
                url,
                headers,
                smtp,
                validationError));
        }

        return channels;
    }

    public NotificationChannelConfig? GetChannel(string channelId) =>
        ReadChannels().FirstOrDefault(c => string.Equals(c.Id, channelId, StringComparison.OrdinalIgnoreCase));

    public IReadOnlyList<NotificationChannelView> ReadChannelViews(IReadOnlyDictionary<string, NotificationDeliverySummary>? latestByChannel = null) =>
        ReadChannels()
            .Select(c => c.ToView(latestByChannel is not null && latestByChannel.TryGetValue(c.Id, out var last) ? last : null))
            .ToArray();

    public bool SaveChannelOverride(string channelId, bool enabled, IEnumerable<string> triggers)
    {
        var channel = GetChannel(channelId);
        if (channel is null || !channel.ConfigEnabled) return false;

        var normalizedTriggers = triggers
            .Select(NotificationTriggers.Normalize)
            .Where(NotificationTriggers.IsAutomaticTrigger)
            .Distinct(StringComparer.Ordinal)
            .ToArray();

        lock (_gate)
        {
            var overrides = ReadOverrides();
            overrides[channel.Id] = new NotificationChannelOverride(enabled, normalizedTriggers);
            IocExclusionSettings.Set(database, OverridesKey, JsonSerializer.Serialize(overrides));
        }
        return true;
    }

    private Dictionary<string, NotificationChannelOverride> ReadOverrides()
    {
        lock (_gate)
        {
            var raw = IocExclusionSettings.Get(database, OverridesKey);
            if (string.IsNullOrWhiteSpace(raw)) return new(StringComparer.OrdinalIgnoreCase);
            try
            {
                var parsed = JsonSerializer.Deserialize<Dictionary<string, NotificationChannelOverride>>(raw);
                return parsed is null
                    ? new(StringComparer.OrdinalIgnoreCase)
                    : new Dictionary<string, NotificationChannelOverride>(parsed, StringComparer.OrdinalIgnoreCase);
            }
            catch (JsonException)
            {
                return new(StringComparer.OrdinalIgnoreCase);
            }
        }
    }

    private static string[] ParseTriggers(IConfigurationSection section)
    {
        if (!section.Exists())
            return NotificationTriggers.AutomaticTriggers.ToArray();

        var rawItems = new List<string>();
        var children = section.GetChildren().ToArray();
        if (children.Length > 0)
        {
            foreach (var child in children)
                if (!string.IsNullOrWhiteSpace(child.Value))
                    rawItems.Add(child.Value);
        }
        else if (!string.IsNullOrWhiteSpace(section.Value))
        {
            rawItems.AddRange(section.Value.Split([',', ';'], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries));
        }

        return rawItems
            .Select(NotificationTriggers.Normalize)
            .Where(NotificationTriggers.IsAutomaticTrigger)
            .Distinct(StringComparer.Ordinal)
            .ToArray();
    }

    private static IReadOnlyDictionary<string, string> ReadHeaders(IConfigurationSection section)
    {
        if (!section.Exists()) return new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        var headers = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (var child in section.GetChildren())
        {
            var name = (child.Key ?? "").Trim();
            var value = child.Value ?? "";
            if (name.Length > 0 && value.Length > 0)
                headers[name] = value;
        }
        return headers;
    }

    private static string? ValidateHttpUrl(string url, bool allowPrivate)
    {
        if (string.IsNullOrWhiteSpace(url))
            return "Webhook URL is missing in deployment configuration.";
        if (!Uri.TryCreate(url, UriKind.Absolute, out var uri) || uri.Scheme is not ("http" or "https") || !string.IsNullOrEmpty(uri.UserInfo))
            return "Webhook URL must be an absolute HTTP/HTTPS URL without embedded credentials.";
        if (!allowPrivate && IPAddress.TryParse(uri.Host.Trim('[', ']'), out var ip) && !SafePublicFetcher.IsPublic(ip))
            return "Private or reserved destination IP addresses are blocked by SSRF policy unless AllowPrivateDestinations is enabled.";
        return null;
    }

    private static (SmtpChannelConfig? Config, string? Error) ReadAndValidateSmtp(IConfigurationSection channel)
    {
        var smtpSection = channel.GetSection("Smtp");
        string? Get(string key, params string[] aliases)
        {
            foreach (var candidate in new[] { key }.Concat(aliases))
            {
                var nested = smtpSection.Exists() ? smtpSection[candidate] : null;
                if (!string.IsNullOrWhiteSpace(nested)) return nested.Trim();
                var flat = channel[candidate];
                if (!string.IsNullOrWhiteSpace(flat)) return flat.Trim();
            }
            return null;
        }

        var host = Get("Host", "SmtpHost") ?? "";
        var portText = Get("Port", "SmtpPort");
        var port = 587;
        if (portText is not null && (!int.TryParse(portText, out port) || port is < 1 or > 65535))
            return (null, "SMTP Port must be between 1 and 65535.");

        var useTlsText = Get("UseTls", "EnableSsl", "Ssl");
        var useTls = useTlsText is null || !string.Equals(useTlsText, "false", StringComparison.OrdinalIgnoreCase);
        var username = Get("Username", "User") ?? "";
        var password = Get("Password", "Pass") ?? "";
        var from = Get("From", "FromAddress") ?? "";
        var toList = ParseRecipients(smtpSection.Exists() ? smtpSection.GetSection("To") : channel.GetSection("To"));
        if (toList.Length == 0 && Get("To", "Recipients") is { } flatTo)
            toList = flatTo.Split([',', ';'], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);

        if (string.IsNullOrWhiteSpace(host))
            return (null, "SMTP Host is missing in deployment configuration.");
        if (Uri.CheckHostName(host.Trim('[', ']')) == UriHostNameType.Unknown)
            return (null, "SMTP Host is not a valid hostname or IP address.");
        if (!IsValidEmail(from))
            return (null, "SMTP From address is missing or invalid.");
        if (toList.Length == 0 || toList.Any(addr => !IsValidEmail(addr)))
            return (null, "SMTP requires at least one valid recipient email address in To.");

        return (new SmtpChannelConfig(host, port, useTls, username, password, from, toList), null);
    }

    private static string[] ParseRecipients(IConfigurationSection section)
    {
        if (!section.Exists()) return [];
        var children = section.GetChildren().ToArray();
        if (children.Length > 0)
            return children.Select(x => (x.Value ?? "").Trim()).Where(x => x.Length > 0).Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
        if (!string.IsNullOrWhiteSpace(section.Value))
            return section.Value.Split([',', ';'], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
        return [];
    }

    private static bool IsValidEmail(string? value)
    {
        if (string.IsNullOrWhiteSpace(value)) return false;
        try
        {
            var parsed = new MailAddress(value.Trim());
            return string.Equals(parsed.Address, value.Trim(), StringComparison.OrdinalIgnoreCase);
        }
        catch (FormatException)
        {
            return false;
        }
    }

    private static bool IsSafePublicHttpBaseUrl(string? value, out string normalized)
    {
        normalized = "";
        if (string.IsNullOrWhiteSpace(value)) return false;
        if (!Uri.TryCreate(value, UriKind.Absolute, out var uri) || uri.Scheme is not ("http" or "https") || !string.IsNullOrEmpty(uri.UserInfo))
            return false;
        normalized = uri.AbsoluteUri.TrimEnd('/');
        return true;
    }

    private static string SanitizeId(string? raw, string fallbackKey)
    {
        var candidate = Regex.Replace((raw ?? "").Trim().ToLowerInvariant(), "[^a-z0-9_-]+", "-").Trim('-');
        if (candidate.Length > 0) return candidate.Length > 64 ? candidate[..64] : candidate;
        var fallback = Regex.Replace(fallbackKey.Trim().ToLowerInvariant(), "[^a-z0-9_-]+", "-").Trim('-');
        return fallback.Length > 0 ? fallback : "channel";
    }
}
