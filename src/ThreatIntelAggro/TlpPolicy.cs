using System.Text.Json;

namespace ThreatIntelAggro;

public static class TlpLevels
{
    public const string Clear = "TLP:CLEAR";
    public const string Green = "TLP:GREEN";
    public const string Amber = "TLP:AMBER";
    public const string AmberStrict = "TLP:AMBER+STRICT";
    public const string Red = "TLP:RED";
    public const string None = "NONE";

    public static IReadOnlyList<string> All { get; } = [Clear, Green, Amber, AmberStrict, Red];
    public static IReadOnlyList<string> ThresholdOptions { get; } = [Green, Amber, AmberStrict, Red, None];
    public static IReadOnlyList<string> ExportThresholdOptions { get; } = [Green, Amber, AmberStrict, Red, None];

    public static bool IsValid(string? value)
    {
        if (string.IsNullOrWhiteSpace(value)) return false;
        var trimmed = value.Trim().ToUpperInvariant();
        return trimmed is Clear or Green or Amber or AmberStrict or Red;
    }

    public static bool IsValidThreshold(string? value)
    {
        if (string.IsNullOrWhiteSpace(value)) return false;
        var trimmed = value.Trim().ToUpperInvariant();
        return trimmed is Clear or Green or Amber or AmberStrict or Red or None;
    }

    public static string Normalize(string? value)
    {
        if (string.IsNullOrWhiteSpace(value)) return Clear;
        return value.Trim().ToUpperInvariant() switch
        {
            Clear or "CLEAR" or "WHITE" or "TLP:WHITE" => Clear,
            Green or "GREEN" => Green,
            Amber or "AMBER" => Amber,
            AmberStrict or "AMBER+STRICT" or "AMBER_STRICT" => AmberStrict,
            Red or "RED" => Red,
            _ => Clear
        };
    }

    public static string NormalizeThreshold(string? value, string fallback = AmberStrict)
    {
        if (string.IsNullOrWhiteSpace(value)) return fallback;
        var trimmed = value.Trim().ToUpperInvariant();
        if (trimmed is None or "OFF" or "DISABLED") return None;
        return IsValid(trimmed) ? Normalize(trimmed) : fallback;
    }

    public static int Rank(string? value) => Normalize(value) switch
    {
        Clear => 0,
        Green => 1,
        Amber => 2,
        AmberStrict => 3,
        Red => 4,
        _ => 0
    };

    public static string Max(params string?[] values)
    {
        var highest = Clear;
        var highestRank = 0;
        foreach (var value in values)
        {
            var normalized = Normalize(value);
            var rank = Rank(normalized);
            if (rank > highestRank)
            {
                highest = normalized;
                highestRank = rank;
            }
        }
        return highest;
    }

    public static bool MeetsOrExceeds(string? itemLevel, string? threshold)
    {
        var normalizedThreshold = NormalizeThreshold(threshold, None);
        if (normalizedThreshold == None) return false;
        return Rank(itemLevel) >= Rank(normalizedThreshold);
    }

    public static string CssClass(string? value) => Normalize(value) switch
    {
        Green => "tlp-green",
        Amber => "tlp-amber",
        AmberStrict => "tlp-amber-strict",
        Red => "tlp-red",
        _ => "tlp-clear"
    };

    public static string Description(string? value) => Normalize(value) switch
    {
        Green => "TLP:GREEN — Limited disclosure; share within community, not publicly.",
        Amber => "TLP:AMBER — Limited disclosure; share on a need-to-know basis with participants and clients.",
        AmberStrict => "TLP:AMBER+STRICT — Restricted to the participant's organization only.",
        Red => "TLP:RED — Eyes and ears of individual recipients only; no further disclosure.",
        _ => "TLP:CLEAR — Public information; unrestricted sharing."
    };
}

public sealed record TlpPolicySettings(
    string AiBlockThreshold = TlpLevels.AmberStrict,
    string KqlValidatorBlockThreshold = TlpLevels.AmberStrict,
    string ExportBlockThreshold = TlpLevels.AmberStrict,
    bool ExcludeRestrictedFromRss = true,
    bool ExcludeRestrictedFromApi = true,
    bool ExcludeRestrictedFromCsv = false,
    bool BlockRestrictedNotifications = true,
    bool RouteRestrictedToLocalAi = true,
    string LocalAiModel = "",
    string LocalAiEffort = "",
    string IocEnrichmentBlockThreshold = TlpLevels.AmberStrict)
{
    public bool BlocksCloudAi(string? articleTlp) => TlpLevels.MeetsOrExceeds(articleTlp, AiBlockThreshold);
    public bool BlocksExternalKqlValidator(string? articleTlp) => TlpLevels.MeetsOrExceeds(articleTlp, KqlValidatorBlockThreshold);
    public bool BlocksExternalIocEnrichment(string? articleTlp) => TlpLevels.MeetsOrExceeds(articleTlp, IocEnrichmentBlockThreshold);
    public bool BlocksRssExport(string? articleTlp) => ExcludeRestrictedFromRss && TlpLevels.MeetsOrExceeds(articleTlp, ExportBlockThreshold);
    public bool BlocksApiExport(string? articleTlp) => ExcludeRestrictedFromApi && TlpLevels.MeetsOrExceeds(articleTlp, ExportBlockThreshold);
    public bool BlocksCsvExport(string? articleTlp) => ExcludeRestrictedFromCsv && TlpLevels.MeetsOrExceeds(articleTlp, ExportBlockThreshold);
    public bool BlocksOutboundNotification(string? articleTlp) => BlockRestrictedNotifications && TlpLevels.MeetsOrExceeds(articleTlp, ExportBlockThreshold);

    public TlpPolicySettings Normalized() => this with
    {
        AiBlockThreshold = TlpLevels.NormalizeThreshold(AiBlockThreshold, TlpLevels.AmberStrict),
        KqlValidatorBlockThreshold = TlpLevels.NormalizeThreshold(KqlValidatorBlockThreshold, TlpLevels.AmberStrict),
        ExportBlockThreshold = TlpLevels.NormalizeThreshold(ExportBlockThreshold, TlpLevels.AmberStrict),
        IocEnrichmentBlockThreshold = TlpLevels.NormalizeThreshold(IocEnrichmentBlockThreshold, TlpLevels.AmberStrict),
        LocalAiModel = (LocalAiModel ?? "").Trim(),
        LocalAiEffort = AiModelSettings.IsValidEffort(LocalAiEffort) ? LocalAiEffort : ""
    };
}

public sealed record TlpStageDecision(
    bool Allowed,
    string Provider,
    string Model,
    string? Effort,
    bool SearchAllowed,
    bool RoutedToLocal,
    string? BlockReason);

public sealed class TlpPolicyBlockedException(string message) : InvalidOperationException(message);

public sealed class TlpPolicyService(AppDatabase database, IConfiguration? configuration = null)
{
    private const string SettingsKey = "tlp_policy_settings";
    private readonly object _gate = new();

    public TlpPolicySettings Read()
    {
        lock (_gate)
        {
            var raw = IocExclusionSettings.Get(database, SettingsKey);
            if (string.IsNullOrWhiteSpace(raw)) return new TlpPolicySettings();
            try { return (JsonSerializer.Deserialize<TlpPolicySettings>(raw) ?? new TlpPolicySettings()).Normalized(); }
            catch (JsonException) { return new TlpPolicySettings(); }
        }
    }

    public TlpPolicySettings Save(TlpPolicySettings settings)
    {
        var normalized = settings.Normalized();
        if (!string.IsNullOrWhiteSpace(normalized.LocalAiModel) && !AiModelSettings.IsValidModel(normalized.LocalAiModel))
            throw new ArgumentException("Enter a valid model ID for local/self-hosted TLP routing (letters, numbers, dot, underscore, colon, slash, or hyphen).", nameof(settings));
        if (!AiModelSettings.IsValidEffort(normalized.LocalAiEffort))
            throw new ArgumentException("Choose a supported reasoning effort for local/self-hosted TLP routing.", nameof(settings));

        lock (_gate)
        {
            IocExclusionSettings.Set(database, SettingsKey, JsonSerializer.Serialize(normalized));
            return normalized;
        }
    }

    public string? EffectiveLocalModel(TlpPolicySettings policy, AiProviderRegistry providers)
    {
        if (!string.IsNullOrWhiteSpace(policy.LocalAiModel)) return policy.LocalAiModel.Trim();
        return providers.LocalDefaultModel;
    }

    public bool IsExternalKqlValidator() =>
        !(configuration?.GetValue<bool>("KqlValidator:IsLocal") ?? false);

    public bool ShouldBlockKqlValidator(string? articleTlp)
    {
        var policy = Read();
        return IsExternalKqlValidator() && policy.BlocksExternalKqlValidator(articleTlp);
    }

    public bool ShouldBlockExternalIocEnrichment(string? articleTlp) =>
        Read().BlocksExternalIocEnrichment(articleTlp);

    public TlpStageDecision ResolveStage(
        AiModelSettings aiSettings,
        AiProviderRegistry providers,
        string stageKey,
        string? articleTlp)
    {
        var policy = Read();
        var tlp = TlpLevels.Normalize(articleTlp);
        var (provider, model, effort) = aiSettings.ResolveStage(stageKey);
        var restricted = policy.BlocksCloudAi(tlp);

        if (!restricted)
        {
            var searchAllowed = providers.Capabilities(provider).HostedSearch;
            return new(true, provider, model, effort, searchAllowed, providers.Capabilities(provider).IsLocal, null);
        }

        if (providers.Capabilities(provider).IsLocal)
        {
            return new(true, provider, model, effort, SearchAllowed: false, RoutedToLocal: true, null);
        }

        if (policy.RouteRestrictedToLocalAi && providers.IsConfigured(AiProviderIds.Local))
        {
            var localModel = EffectiveLocalModel(policy, providers);
            if (!string.IsNullOrWhiteSpace(localModel) && AiModelSettings.IsValidModel(localModel))
            {
                var localEffort = string.IsNullOrWhiteSpace(policy.LocalAiEffort) ? null : policy.LocalAiEffort;
                return new(true, AiProviderIds.Local, localModel, localEffort, SearchAllowed: false, RoutedToLocal: true, null);
            }
        }

        var reason = $"Held for manual review: {tlp} meets or exceeds the cloud AI restriction threshold ({policy.AiBlockThreshold}), and no local/self-hosted AI model is configured.";
        return new(false, provider, model, effort, SearchAllowed: false, RoutedToLocal: false, reason);
    }
}
