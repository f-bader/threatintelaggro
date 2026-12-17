using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using System.Runtime.CompilerServices;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace ThreatIntelAggro;

public sealed class IocExclusionMatcher
{
    private sealed record CachedMatcher(long Version, IocExclusionMatcher Matcher);
    private static readonly ConditionalWeakTable<AppDatabase, CachedMatcher> Cache = new();

    private readonly RuleSet _excluded;
    private readonly WarninglistMatcher[] _warninglists;

    private IocExclusionMatcher(RuleSet excluded, WarninglistMatcher[] warninglists)
    {
        _excluded = excluded;
        _warninglists = warninglists;
    }

    public static IocExclusionMatcher Load(AppDatabase database)
    {
        var version = database.IocVersion;
        if (Cache.TryGetValue(database, out var cached) && cached.Version == version)
            return cached.Matcher;

        var matcher = Build(database);
        if (version == database.IocVersion)
            Cache.AddOrUpdate(database, new CachedMatcher(version, matcher));
        return matcher;
    }

    private static IocExclusionMatcher Build(AppDatabase database)
    {
        var rules = database.Query("SELECT value FROM ioc_exclusions").Select(x => x["value"] ?? "").ToList();
        var m365Enabled = database.Query("SELECT value FROM app_settings WHERE key='exclude_m365_endpoints'").FirstOrDefault()?["value"] == "true";
        if (m365Enabled)
        {
            var data = database.Query("SELECT value FROM app_settings WHERE key='m365_endpoints_json'").FirstOrDefault()?["value"];
            if (!string.IsNullOrWhiteSpace(data))
            {
                try
                {
                    using var document = JsonDocument.Parse(data);
                    foreach (var key in new[] { "urls", "ips" })
                        if (document.RootElement.TryGetProperty(key, out var list) && list.ValueKind == JsonValueKind.Array)
                            rules.AddRange(list.EnumerateArray().Where(x => x.ValueKind == JsonValueKind.String).Select(x => x.GetString() ?? ""));
                }
                catch (JsonException) { }
            }
        }

        var excludedBuilder = new RuleSetBuilder();
        excludedBuilder.AddRules(rules, "rule");

        var warnLists = new List<WarninglistMatcher>();
        foreach (var list in MispWarninglistStore.ReadActiveLists(database))
        {
            if (list.Mode == MispWarninglistModes.Exclude)
            {
                excludedBuilder.AddRules(list.Entries, list.MatchingType);
            }
            else if (list.Mode == MispWarninglistModes.Warn)
            {
                var warnBuilder = new RuleSetBuilder();
                warnBuilder.AddRules(list.Entries, list.MatchingType);
                warnLists.Add(new WarninglistMatcher(list.ListId, list.Name, list.ExcludeFromExports, warnBuilder.Build()));
            }
        }

        return new IocExclusionMatcher(excludedBuilder.Build(), warnLists.ToArray());
    }

    public static bool IsValidRule(string value)
    {
        var rule = Normalize(value);
        if (rule.Length is < 3 or > 253) return false;
        if (rule.Contains('/') && TryNetwork(rule, out _, out _)) return true;
        if (IPAddress.TryParse(rule, out _)) return true;
        var domain = rule.StartsWith("*.", StringComparison.Ordinal) ? rule[2..] : rule;
        return !domain.Contains('*') && domain.Contains('.') && Uri.CheckHostName(domain) == UriHostNameType.Dns;
    }

    public bool Excludes(string type, string value, string? normalizedValue)
    {
        foreach (var candidate in Candidates(value, normalizedValue))
        {
            if (_excluded.Matches(candidate)) return true;
        }
        return false;
    }

    public IocWarninglistHit[] MatchWarninglists(string type, string value, string? normalizedValue)
    {
        if (_warninglists.Length == 0) return [];
        var candidates = Candidates(value, normalizedValue);
        if (candidates.Count == 0) return [];

        var hits = new List<IocWarninglistHit>();
        foreach (var list in _warninglists)
        {
            if (candidates.Any(list.Rules.Matches))
                hits.Add(new IocWarninglistHit(list.ListId, list.Name, list.ExcludeFromExports));
        }
        return hits.ToArray();
    }

    private static List<NormalizedCandidate> Candidates(string value, string? normalizedValue)
    {
        var list = new List<NormalizedCandidate>(2);
        foreach (var raw in new[] { value, normalizedValue ?? "" })
        {
            if (string.IsNullOrWhiteSpace(raw)) continue;
            var normalized = Normalize(raw);
            if (normalized.Length == 0) continue;
            var hasIp = TryExtractIp(normalized, out var ip);
            var domain = ExtractDomain(normalized);
            list.Add(new NormalizedCandidate(normalized, hasIp ? ip : null, domain));
        }
        return list;
    }

    private static string Normalize(string value) => value.Trim().TrimEnd('.')
        .Replace("[.]", ".", StringComparison.OrdinalIgnoreCase)
        .Replace("(.)", ".", StringComparison.OrdinalIgnoreCase)
        .Replace("[:]", ":", StringComparison.OrdinalIgnoreCase)
        .Replace("hxxps://", "https://", StringComparison.OrdinalIgnoreCase)
        .Replace("hxxp://", "http://", StringComparison.OrdinalIgnoreCase);

    private static string? ExtractDomain(string value)
    {
        var candidate = value;
        if (Uri.TryCreate(candidate, UriKind.Absolute, out var absolute) && absolute.Scheme is "http" or "https") candidate = absolute.Host;
        else if (candidate.Contains('/') || candidate.Contains(':'))
        {
            if (Uri.TryCreate("https://" + candidate, UriKind.Absolute, out var withScheme)) candidate = withScheme.Host;
        }
        candidate = candidate.Trim().TrimEnd('.');
        if (candidate.Length > 253 || candidate.Contains('*') || !candidate.Contains('.') || Uri.CheckHostName(candidate) != UriHostNameType.Dns) return null;
        return candidate;
    }

    private static bool TryExtractIp(string value, out IPAddress ip)
    {
        ip = IPAddress.None;
        var candidate = value;
        if (Uri.TryCreate(candidate, UriKind.Absolute, out var absolute) && absolute.Scheme is "http" or "https")
        {
            candidate = absolute.Host;
        }
        else if ((candidate.Contains(':') || candidate.Contains('/')) &&
                 !(candidate.Contains(':') && IPAddress.TryParse(candidate.Trim('[', ']'), out _)))
        {
            if (Uri.TryCreate("https://" + candidate, UriKind.Absolute, out var withScheme))
                candidate = withScheme.Host;
        }

        candidate = candidate.Trim('[', ']');
        if (!candidate.Contains('.') && !candidate.Contains(':')) return false;
        if (!IPAddress.TryParse(candidate, out ip!)) return false;
        if (ip.AddressFamily == AddressFamily.InterNetwork && candidate.Count(c => c == '.') != 3) return false;
        return true;
    }

    private static bool TryNetwork(string rule, out IPAddress network, out int prefix)
    {
        network = IPAddress.None; prefix = 0;
        var parts = rule.Split('/', 2);
        if (!IPAddress.TryParse(parts[0], out var parsedNetwork) || parsedNetwork is null) return false;
        network = parsedNetwork;
        var bitCount = network.AddressFamily == AddressFamily.InterNetwork ? 32 : 128;
        if (parts.Length == 1) { prefix = bitCount; return true; }
        return int.TryParse(parts[1], out prefix) && prefix >= 0 && prefix <= bitCount;
    }

    private static bool InNetwork(IPAddress address, IPAddress network, int prefix)
    {
        if (address.AddressFamily != network.AddressFamily)
        {
            if (address.IsIPv4MappedToIPv6 && network.AddressFamily == AddressFamily.InterNetwork) address = address.MapToIPv4();
            else if (network.IsIPv4MappedToIPv6 && address.AddressFamily == AddressFamily.InterNetwork) address = address.MapToIPv6();
            else return false;
        }
        var addressBytes = address.GetAddressBytes();
        var networkBytes = network.GetAddressBytes();
        var wholeBytes = prefix / 8;
        var remainingBits = prefix % 8;
        for (var i = 0; i < wholeBytes; i++) if (addressBytes[i] != networkBytes[i]) return false;
        if (remainingBits == 0) return true;
        var mask = (byte)(0xff << (8 - remainingBits));
        return (addressBytes[wholeBytes] & mask) == (networkBytes[wholeBytes] & mask);
    }

    private static uint ToUInt32(IPAddress ipv4)
    {
        Span<byte> bytes = stackalloc byte[4];
        ipv4.TryWriteBytes(bytes, out _);
        return BinaryPrimitives.ReadUInt32BigEndian(bytes);
    }

    private sealed record NormalizedCandidate(string Raw, IPAddress? Ip, string? Domain);
    private sealed record WarninglistMatcher(string ListId, string Name, bool ExcludeFromExports, RuleSet Rules);

    private sealed class RuleSetBuilder
    {
        private readonly HashSet<IPAddress> _exactIps = [];
        private readonly List<(uint Network, uint Mask)> _ipv4Cidrs = [];
        private readonly List<(IPAddress Network, int Prefix)> _ipv6Cidrs = [];
        private readonly HashSet<string> _domainSuffixes = new(StringComparer.OrdinalIgnoreCase);
        private readonly HashSet<string> _exactStrings = new(StringComparer.OrdinalIgnoreCase);
        private readonly List<Regex> _wildcardDomains = [];
        private readonly List<string> _substrings = [];
        private readonly List<Regex> _regexes = [];

        public void AddRules(IEnumerable<string> entries, string matchingType)
        {
            foreach (var raw in entries)
            {
                var rule = Normalize(raw);
                if (rule.Length == 0) continue;

                switch (matchingType)
                {
                    case "substring":
                        _substrings.Add(rule);
                        break;
                    case "regex":
                        try { _regexes.Add(new Regex(raw.Trim(), RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.Compiled, TimeSpan.FromMilliseconds(50))); }
                        catch (ArgumentException) { }
                        break;
                    case "string":
                        if (TryNetwork(rule, out var netStr, out var pfxStr))
                            AddNetwork(netStr, pfxStr);
                        else
                            _exactStrings.Add(rule);
                        break;
                    case "hostname":
                        AddDomainRule(rule);
                        break;
                    default:
                        if (TryNetwork(rule, out var network, out var prefix))
                            AddNetwork(network, prefix);
                        else
                            AddDomainRule(rule);
                        break;
                }
            }
        }

        private void AddNetwork(IPAddress network, int prefix)
        {
            if (network.AddressFamily == AddressFamily.InterNetwork)
            {
                if (prefix == 32)
                {
                    _exactIps.Add(network);
                }
                else
                {
                    var mask = prefix == 0 ? 0u : uint.MaxValue << (32 - prefix);
                    _ipv4Cidrs.Add((ToUInt32(network) & mask, mask));
                }
            }
            else
            {
                if (prefix == 128 && !network.IsIPv4MappedToIPv6)
                    _exactIps.Add(network);
                else
                    _ipv6Cidrs.Add((network, prefix));
            }
        }

        private void AddDomainRule(string rule)
        {
            if (rule.StartsWith("*.", StringComparison.Ordinal))
            {
                var suffix = rule[2..];
                if (!suffix.Contains('*'))
                {
                    _domainSuffixes.Add(suffix);
                    return;
                }
            }
            if (rule.Contains('*'))
            {
                _wildcardDomains.Add(new Regex("^" + Regex.Escape(rule).Replace("\\*", ".*") + "$", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.Compiled, TimeSpan.FromMilliseconds(50)));
                return;
            }
            _domainSuffixes.Add(rule);
        }

        public RuleSet Build() => new(
            _exactIps,
            _ipv4Cidrs.ToArray(),
            _ipv6Cidrs.ToArray(),
            _domainSuffixes,
            _exactStrings,
            _wildcardDomains.ToArray(),
            _substrings.ToArray(),
            _regexes.ToArray());
    }

    private sealed class RuleSet(
        HashSet<IPAddress> exactIps,
        (uint Network, uint Mask)[] ipv4Cidrs,
        (IPAddress Network, int Prefix)[] ipv6Cidrs,
        HashSet<string> domainSuffixes,
        HashSet<string> exactStrings,
        Regex[] wildcardDomains,
        string[] substrings,
        Regex[] regexes)
    {
        public bool Matches(NormalizedCandidate candidate)
        {
            if (candidate.Ip is { } ip)
            {
                var lookupIp = ip.IsIPv4MappedToIPv6 ? ip.MapToIPv4() : ip;
                if (exactIps.Contains(lookupIp) || exactIps.Contains(ip)) return true;
                if (lookupIp.AddressFamily == AddressFamily.InterNetwork && ipv4Cidrs.Length > 0)
                {
                    var ipVal = ToUInt32(lookupIp);
                    foreach (var (net, mask) in ipv4Cidrs)
                    {
                        if ((ipVal & mask) == net) return true;
                    }
                }
                foreach (var (net, prefix) in ipv6Cidrs)
                {
                    if (InNetwork(ip, net, prefix)) return true;
                }
            }

            if (candidate.Domain is { } domain)
            {
                if (domainSuffixes.Count > 0 && MatchesDomainSuffix(domain)) return true;
                foreach (var regex in wildcardDomains)
                {
                    try { if (regex.IsMatch(domain)) return true; }
                    catch (RegexMatchTimeoutException) { }
                }
            }

            if (exactStrings.Count > 0)
            {
                if (exactStrings.Contains(candidate.Raw) || (candidate.Domain is not null && exactStrings.Contains(candidate.Domain)))
                    return true;
            }

            foreach (var sub in substrings)
            {
                if (candidate.Raw.Contains(sub, StringComparison.OrdinalIgnoreCase)) return true;
            }

            foreach (var regex in regexes)
            {
                try { if (regex.IsMatch(candidate.Raw)) return true; }
                catch (RegexMatchTimeoutException) { }
            }

            return false;
        }

        private bool MatchesDomainSuffix(string domain)
        {
            if (domainSuffixes.Contains(domain)) return true;
            var dot = domain.IndexOf('.');
            while (dot >= 0 && dot + 1 < domain.Length)
            {
                var parent = domain[(dot + 1)..];
                if (domainSuffixes.Contains(parent)) return true;
                dot = domain.IndexOf('.', dot + 1);
            }
            return false;
        }
    }
}
