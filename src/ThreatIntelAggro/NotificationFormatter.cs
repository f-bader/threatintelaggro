using System.Globalization;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace ThreatIntelAggro;

public sealed record NotificationIocItem(string Type, string DefangedValue, string Role);

public sealed record NotificationBriefingArticleItem(
    long Id,
    string Title,
    string? SourceUrl,
    string MatchedSummary);

public sealed record NotificationPayload(
    string Kind,
    string EventName,
    DateTimeOffset GeneratedUtc,
    string Headline,
    string? Subheadline,
    string Summary,
    string[] Triggers,
    string? AppUrl,
    string? SourceUrl,
    long? ArticleId = null,
    string? FeedTitle = null,
    string? PublishedUtc = null,
    string? Category = null,
    string[]? MatchedVendors = null,
    string[]? MatchedIndustries = null,
    string[]? MatchedProducts = null,
    string[]? MatchReasons = null,
    int DetectionCount = 0,
    string[]? DetectionTitles = null,
    int TotalArticleCount = 0,
    NotificationBriefingArticleItem[]? BriefingArticles = null,
    string[]? Vulnerabilities = null,
    int TotalIocCount = 0,
    string? IocOverview = null,
    NotificationIocItem[]? DefangedIocs = null,
    long? BriefingId = null,
    string? WindowStartUtc = null,
    string? WindowEndUtc = null,
    string? TestChannelId = null,
    string? TestChannelName = null,
    string? TestTransport = null)
{
    public const int MaxTitleLength = 180;
    public const int MaxSummaryLength = 500;
    public const int MaxBriefingArticles = 8;
    public const int MaxIocs = 10;
    public const int MaxCves = 6;
    public const int MaxDetections = 5;
    public const int MaxMatchReasons = 8;
}

public sealed record SmtpNotificationMessage(
    string Host,
    int Port,
    bool UseTls,
    string Username,
    string Password,
    string From,
    string[] To,
    string Subject,
    string TextBody);

public static class NotificationFormatter
{
    public static NotificationPayload CreateTestPayload(NotificationChannelConfig channel, string? appBaseUrl)
    {
        var now = DateTimeOffset.UtcNow;
        var appUrl = appBaseUrl is null ? null : $"{appBaseUrl}/Settings";
        return new NotificationPayload(
            Kind: "test",
            EventName: "test_notification",
            GeneratedUtc: now,
            Headline: $"Test notification · {channel.Name}",
            Subheadline: $"{NotificationTransports.DisplayName(channel.Transport)} · channel {channel.Id}",
            Summary: "This is a test probe sent from Threat Intel Aggro Settings to verify outbound alerting connectivity and formatting.",
            Triggers: [NotificationTriggers.Test],
            AppUrl: appUrl,
            SourceUrl: null,
            DefangedIocs: [new NotificationIocItem("domain", BriefingIndicators.Defang("domain", "probe.invalid"), "benign_context")],
            TotalIocCount: 1,
            IocOverview: "1 benign_context domain (sample defanged indicator)",
            TestChannelId: channel.Id,
            TestChannelName: channel.Name,
            TestTransport: channel.Transport);
    }

    public static string FormatHttpJson(string transport, NotificationPayload payload) => NotificationTransports.Normalize(transport) switch
    {
        NotificationTransports.Teams => FormatTeams(payload),
        NotificationTransports.Slack => FormatSlack(payload),
        NotificationTransports.Discord => FormatDiscord(payload),
        _ => FormatGenericWebhook(payload)
    };

    public static SmtpNotificationMessage FormatSmtp(SmtpChannelConfig smtp, NotificationPayload payload)
    {
        var prefix = payload.Triggers.Contains(NotificationTriggers.TimeCritical, StringComparer.Ordinal)
            ? "[TIME-CRITICAL] "
            : payload.Kind == "briefing"
                ? "[BRIEFING] "
                : payload.Kind == "test"
                    ? "[TEST] "
                    : "[ALERT] ";
        var subject = SingleLine($"{prefix}{payload.Headline}", 180);
        var body = FormatPlainText(payload);
        return new SmtpNotificationMessage(smtp.Host, smtp.Port, smtp.UseTls, smtp.Username, smtp.Password, smtp.From, smtp.To, subject, body);
    }

    public static string FormatGenericWebhook(NotificationPayload payload)
    {
        var root = new JsonObject
        {
            ["schemaVersion"] = "1.0",
            ["app"] = "Threat Intel Aggro",
            ["event"] = payload.EventName,
            ["kind"] = payload.Kind,
            ["generatedUtc"] = payload.GeneratedUtc.UtcDateTime.ToString("yyyy-MM-dd'T'HH:mm:ss.fff'Z'", CultureInfo.InvariantCulture),
            ["triggers"] = new JsonArray(payload.Triggers.Select(x => (JsonNode)JsonValue.Create(x)!).ToArray()),
            ["headline"] = SingleLine(payload.Headline, NotificationPayload.MaxTitleLength),
            ["subheadline"] = payload.Subheadline,
            ["summary"] = Truncate(payload.Summary, NotificationPayload.MaxSummaryLength),
            ["appUrl"] = payload.AppUrl
        };

        if (payload.Kind == "article")
        {
            root["article"] = new JsonObject
            {
                ["id"] = payload.ArticleId,
                ["title"] = payload.Headline,
                ["url"] = payload.SourceUrl,
                ["appUrl"] = payload.AppUrl,
                ["feedTitle"] = payload.FeedTitle,
                ["publishedUtc"] = payload.PublishedUtc,
                ["category"] = payload.Category,
                ["detectionCount"] = payload.DetectionCount,
                ["matchedFollows"] = new JsonObject
                {
                    ["vendors"] = ToJsonArray(payload.MatchedVendors),
                    ["industries"] = ToJsonArray(payload.MatchedIndustries),
                    ["products"] = ToJsonArray(payload.MatchedProducts),
                    ["reasons"] = ToJsonArray(payload.MatchReasons)
                },
                ["vulnerabilities"] = ToJsonArray(payload.Vulnerabilities),
                ["iocOverview"] = payload.IocOverview,
                ["totalIocCount"] = payload.TotalIocCount,
                ["iocs"] = ToIocJsonArray(payload.DefangedIocs)
            };
        }
        else if (payload.Kind == "briefing")
        {
            var articles = new JsonArray();
            foreach (var item in payload.BriefingArticles ?? [])
            {
                articles.Add(new JsonObject
                {
                    ["id"] = item.Id,
                    ["title"] = item.Title,
                    ["url"] = item.SourceUrl,
                    ["matched"] = item.MatchedSummary
                });
            }
            root["briefing"] = new JsonObject
            {
                ["id"] = payload.BriefingId,
                ["title"] = payload.Headline,
                ["windowStartUtc"] = payload.WindowStartUtc,
                ["windowEndUtc"] = payload.WindowEndUtc,
                ["appUrl"] = payload.AppUrl,
                ["executiveSummary"] = payload.Summary,
                ["totalArticleCount"] = payload.TotalArticleCount,
                ["articles"] = articles,
                ["detectionCount"] = payload.DetectionCount,
                ["detectionTitles"] = ToJsonArray(payload.DetectionTitles),
                ["iocOverview"] = payload.IocOverview,
                ["totalIocCount"] = payload.TotalIocCount,
                ["iocs"] = ToIocJsonArray(payload.DefangedIocs)
            };
        }
        else
        {
            root["test"] = new JsonObject
            {
                ["channelId"] = payload.TestChannelId,
                ["channelName"] = payload.TestChannelName,
                ["transport"] = payload.TestTransport,
                ["iocOverview"] = payload.IocOverview,
                ["iocs"] = ToIocJsonArray(payload.DefangedIocs)
            };
        }

        return root.ToJsonString();
    }

    public static string FormatTeams(NotificationPayload payload)
    {
        var body = new JsonArray
        {
            new JsonObject
            {
                ["type"] = "TextBlock",
                ["size"] = "Medium",
                ["weight"] = "Bolder",
                ["wrap"] = true,
                ["color"] = payload.Triggers.Contains(NotificationTriggers.TimeCritical, StringComparer.Ordinal) ? "Attention" : "Default",
                ["text"] = SingleLine(payload.Headline, NotificationPayload.MaxTitleLength)
            }
        };

        if (!string.IsNullOrWhiteSpace(payload.Subheadline))
        {
            body.Add(new JsonObject
            {
                ["type"] = "TextBlock",
                ["isSubtle"] = true,
                ["spacing"] = "None",
                ["wrap"] = true,
                ["text"] = payload.Subheadline
            });
        }

        var facts = BuildFactPairs(payload);
        if (facts.Count > 0)
        {
            body.Add(new JsonObject
            {
                ["type"] = "FactSet",
                ["facts"] = new JsonArray(facts.Select(pair => (JsonNode)new JsonObject
                {
                    ["title"] = pair.Label,
                    ["value"] = pair.Value
                }).ToArray())
            });
        }

        if (!string.IsNullOrWhiteSpace(payload.Summary))
        {
            body.Add(new JsonObject
            {
                ["type"] = "TextBlock",
                ["wrap"] = true,
                ["text"] = Truncate(payload.Summary, NotificationPayload.MaxSummaryLength)
            });
        }

        if (payload.BriefingArticles is { Length: > 0 } articles)
        {
            var lines = articles.Select(a =>
            {
                var line = a.SourceUrl is not null ? $"- [{EscapeMarkdownLinkText(a.Title)}]({a.SourceUrl})" : $"- {a.Title}";
                return string.IsNullOrWhiteSpace(a.MatchedSummary) ? line : $"{line} ({a.MatchedSummary})";
            }).ToList();
            if (payload.TotalArticleCount > articles.Length)
                lines.Add($"- +{payload.TotalArticleCount - articles.Length} more article(s) in Threat Intel Aggro");
            body.Add(new JsonObject
            {
                ["type"] = "TextBlock",
                ["wrap"] = true,
                ["text"] = "**Articles**\n" + string.Join('\n', lines)
            });
        }

        if (payload.DefangedIocs is { Length: > 0 } iocs)
        {
            var lines = iocs.Select(i => $"- `{i.Type}` `{i.DefangedValue}` ({i.Role})").ToList();
            if (payload.TotalIocCount > iocs.Length)
                lines.Add($"- +{payload.TotalIocCount - iocs.Length} more indicator(s)");
            body.Add(new JsonObject
            {
                ["type"] = "TextBlock",
                ["wrap"] = true,
                ["text"] = "**Defanged IOCs**\n" + string.Join('\n', lines)
            });
        }

        var card = new JsonObject
        {
            ["$schema"] = "http://adaptivecards.io/schemas/adaptive-card.json",
            ["type"] = "AdaptiveCard",
            ["version"] = "1.4",
            ["body"] = body
        };

        var actions = new JsonArray();
        if (IsAbsoluteHttpUrl(payload.AppUrl))
            actions.Add(new JsonObject { ["type"] = "Action.OpenUrl", ["title"] = "Open in Threat Intel Aggro", ["url"] = payload.AppUrl });
        if (IsAbsoluteHttpUrl(payload.SourceUrl))
            actions.Add(new JsonObject { ["type"] = "Action.OpenUrl", ["title"] = "Original source", ["url"] = payload.SourceUrl });
        if (actions.Count > 0) card["actions"] = actions;

        var envelope = new JsonObject
        {
            ["type"] = "message",
            ["attachments"] = new JsonArray
            {
                new JsonObject
                {
                    ["contentType"] = "application/vnd.microsoft.card.adaptive",
                    ["contentUrl"] = null,
                    ["content"] = card
                }
            }
        };
        return envelope.ToJsonString();
    }

    public static string FormatSlack(NotificationPayload payload)
    {
        var fallbackText = SingleLine($"{payload.Headline}" + (string.IsNullOrWhiteSpace(payload.Subheadline) ? "" : $" — {payload.Subheadline}"), 240);
        var blocks = new JsonArray
        {
            new JsonObject
            {
                ["type"] = "header",
                ["text"] = new JsonObject
                {
                    ["type"] = "plain_text",
                    ["text"] = SingleLine(payload.Headline, 145),
                    ["emoji"] = false
                }
            }
        };

        if (!string.IsNullOrWhiteSpace(payload.Subheadline))
        {
            blocks.Add(new JsonObject
            {
                ["type"] = "context",
                ["elements"] = new JsonArray
                {
                    new JsonObject { ["type"] = "mrkdwn", ["text"] = EscapeSlackMrkdwn(payload.Subheadline) }
                }
            });
        }

        if (!string.IsNullOrWhiteSpace(payload.Summary))
        {
            blocks.Add(new JsonObject
            {
                ["type"] = "section",
                ["text"] = new JsonObject { ["type"] = "mrkdwn", ["text"] = EscapeSlackMrkdwn(Truncate(payload.Summary, NotificationPayload.MaxSummaryLength)) }
            });
        }

        var facts = BuildFactPairs(payload);
        if (facts.Count > 0)
        {
            blocks.Add(new JsonObject
            {
                ["type"] = "section",
                ["fields"] = new JsonArray(facts.Take(8).Select(pair => (JsonNode)new JsonObject
                {
                    ["type"] = "mrkdwn",
                    ["text"] = $"*{EscapeSlackMrkdwn(pair.Label)}*\n{EscapeSlackMrkdwn(pair.Value)}"
                }).ToArray())
            });
        }

        if (payload.BriefingArticles is { Length: > 0 } articles)
        {
            var lines = articles.Select(a =>
            {
                var label = EscapeSlackMrkdwn(a.Title);
                var link = a.SourceUrl is not null ? $"<{a.SourceUrl}|{label}>" : label;
                return string.IsNullOrWhiteSpace(a.MatchedSummary) ? $"• {link}" : $"• {link} ({EscapeSlackMrkdwn(a.MatchedSummary)})";
            }).ToList();
            if (payload.TotalArticleCount > articles.Length)
                lines.Add($"• +{payload.TotalArticleCount - articles.Length} more article(s)");
            blocks.Add(new JsonObject
            {
                ["type"] = "section",
                ["text"] = new JsonObject { ["type"] = "mrkdwn", ["text"] = "*Articles*\n" + Truncate(string.Join('\n', lines), 2800) }
            });
        }

        if (payload.DefangedIocs is { Length: > 0 } iocs)
        {
            var lines = iocs.Select(i => $"• `{EscapeSlackMrkdwn(i.Type)}` `{EscapeSlackMrkdwn(i.DefangedValue)}` ({EscapeSlackMrkdwn(i.Role)})").ToList();
            if (payload.TotalIocCount > iocs.Length)
                lines.Add($"• +{payload.TotalIocCount - iocs.Length} more indicator(s)");
            blocks.Add(new JsonObject
            {
                ["type"] = "section",
                ["text"] = new JsonObject { ["type"] = "mrkdwn", ["text"] = "*Defanged IOCs*\n" + Truncate(string.Join('\n', lines), 2800) }
            });
        }

        var linkParts = new List<string>();
        if (IsAbsoluteHttpUrl(payload.AppUrl)) linkParts.Add($"<{payload.AppUrl}|Open in Threat Intel Aggro>");
        if (IsAbsoluteHttpUrl(payload.SourceUrl)) linkParts.Add($"<{payload.SourceUrl}|Original source>");
        if (linkParts.Count > 0)
        {
            blocks.Add(new JsonObject
            {
                ["type"] = "context",
                ["elements"] = new JsonArray
                {
                    new JsonObject { ["type"] = "mrkdwn", ["text"] = string.Join("  |  ", linkParts) }
                }
            });
        }

        return new JsonObject
        {
            ["text"] = fallbackText,
            ["blocks"] = blocks
        }.ToJsonString();
    }

    public static string FormatDiscord(NotificationPayload payload)
    {
        var color = payload.Triggers.Contains(NotificationTriggers.TimeCritical, StringComparer.Ordinal)
            ? 0xD9534F
            : payload.Kind == "briefing"
                ? 0x33A6B8
                : payload.Kind == "test"
                    ? 0x5B7CFA
                    : 0xE6A23C;

        var embed = new JsonObject
        {
            ["title"] = SingleLine(payload.Headline, NotificationPayload.MaxTitleLength),
            ["description"] = Truncate(payload.Summary, NotificationPayload.MaxSummaryLength),
            ["color"] = color,
            ["timestamp"] = payload.GeneratedUtc.UtcDateTime.ToString("yyyy-MM-dd'T'HH:mm:ss.fff'Z'", CultureInfo.InvariantCulture),
            ["footer"] = new JsonObject { ["text"] = "Threat Intel Aggro" }
        };

        var primaryUrl = IsAbsoluteHttpUrl(payload.AppUrl) ? payload.AppUrl : IsAbsoluteHttpUrl(payload.SourceUrl) ? payload.SourceUrl : null;
        if (primaryUrl is not null) embed["url"] = primaryUrl;

        var fields = new JsonArray();
        foreach (var pair in BuildFactPairs(payload).Take(8))
        {
            fields.Add(new JsonObject
            {
                ["name"] = Truncate(pair.Label, 200),
                ["value"] = Truncate(pair.Value, 900),
                ["inline"] = true
            });
        }

        if (payload.BriefingArticles is { Length: > 0 } articles)
        {
            var lines = articles.Select(a =>
            {
                var line = a.SourceUrl is not null ? $"• [{EscapeMarkdownLinkText(a.Title)}]({a.SourceUrl})" : $"• {a.Title}";
                return string.IsNullOrWhiteSpace(a.MatchedSummary) ? line : $"{line} ({a.MatchedSummary})";
            }).ToList();
            if (payload.TotalArticleCount > articles.Length)
                lines.Add($"• +{payload.TotalArticleCount - articles.Length} more article(s)");
            fields.Add(new JsonObject
            {
                ["name"] = "Articles",
                ["value"] = Truncate(string.Join('\n', lines), 950),
                ["inline"] = false
            });
        }

        if (payload.DefangedIocs is { Length: > 0 } iocs)
        {
            var lines = iocs.Select(i => $"• `{i.Type}` `{i.DefangedValue}` ({i.Role})").ToList();
            if (payload.TotalIocCount > iocs.Length)
                lines.Add($"• +{payload.TotalIocCount - iocs.Length} more indicator(s)");
            fields.Add(new JsonObject
            {
                ["name"] = "Defanged IOCs",
                ["value"] = Truncate(string.Join('\n', lines), 950),
                ["inline"] = false
            });
        }

        var linkLines = new List<string>();
        if (IsAbsoluteHttpUrl(payload.AppUrl)) linkLines.Add($"[Open in Threat Intel Aggro]({payload.AppUrl})");
        if (IsAbsoluteHttpUrl(payload.SourceUrl)) linkLines.Add($"[Original source]({payload.SourceUrl})");
        if (linkLines.Count > 0)
        {
            fields.Add(new JsonObject
            {
                ["name"] = "Links",
                ["value"] = string.Join(" · ", linkLines),
                ["inline"] = false
            });
        }

        if (fields.Count > 0) embed["fields"] = fields;

        return new JsonObject
        {
            ["username"] = "Threat Intel Aggro",
            ["allowed_mentions"] = new JsonObject { ["parse"] = new JsonArray() },
            ["embeds"] = new JsonArray { embed }
        }.ToJsonString();
    }

    public static string FormatPlainText(NotificationPayload payload)
    {
        var sb = new StringBuilder();
        sb.AppendLine(payload.Headline);
        if (!string.IsNullOrWhiteSpace(payload.Subheadline)) sb.AppendLine(payload.Subheadline);
        sb.AppendLine(new string('-', 60));
        if (!string.IsNullOrWhiteSpace(payload.Summary))
        {
            sb.AppendLine();
            sb.AppendLine(Truncate(payload.Summary, NotificationPayload.MaxSummaryLength));
        }

        var facts = BuildFactPairs(payload);
        if (facts.Count > 0)
        {
            sb.AppendLine();
            foreach (var (label, value) in facts)
                sb.AppendLine($"{label}: {value}");
        }

        if (payload.BriefingArticles is { Length: > 0 } articles)
        {
            sb.AppendLine();
            sb.AppendLine("Applicable articles:");
            foreach (var article in articles)
            {
                sb.Append(" - ").Append(article.Title);
                if (!string.IsNullOrWhiteSpace(article.MatchedSummary))
                    sb.Append(" (").Append(article.MatchedSummary).Append(')');
                if (!string.IsNullOrWhiteSpace(article.SourceUrl))
                    sb.Append(" — ").Append(article.SourceUrl);
                sb.AppendLine();
            }
            if (payload.TotalArticleCount > articles.Length)
                sb.AppendLine($" - +{payload.TotalArticleCount - articles.Length} more article(s) in Threat Intel Aggro");
        }

        if (payload.DefangedIocs is { Length: > 0 } iocs)
        {
            sb.AppendLine();
            sb.AppendLine("Defanged IOCs:");
            foreach (var ioc in iocs)
                sb.AppendLine($" - [{ioc.Type}] {ioc.DefangedValue} ({ioc.Role})");
            if (payload.TotalIocCount > iocs.Length)
                sb.AppendLine($" - +{payload.TotalIocCount - iocs.Length} more indicator(s)");
        }

        if (IsAbsoluteHttpUrl(payload.AppUrl) || IsAbsoluteHttpUrl(payload.SourceUrl))
        {
            sb.AppendLine();
            if (IsAbsoluteHttpUrl(payload.AppUrl)) sb.AppendLine($"Open in Threat Intel Aggro: {payload.AppUrl}");
            if (IsAbsoluteHttpUrl(payload.SourceUrl)) sb.AppendLine($"Original source: {payload.SourceUrl}");
        }

        return sb.ToString().TrimEnd();
    }

    private static List<(string Label, string Value)> BuildFactPairs(NotificationPayload payload)
    {
        var facts = new List<(string Label, string Value)>
        {
            ("Triggers", string.Join(", ", payload.Triggers.Select(NotificationTriggers.DisplayName)))
        };

        if (payload.Kind == "article")
        {
            if (!string.IsNullOrWhiteSpace(payload.Category)) facts.Add(("Category", payload.Category));
            if (!string.IsNullOrWhiteSpace(payload.FeedTitle)) facts.Add(("Source", payload.FeedTitle));
            if (payload.MatchReasons is { Length: > 0 } reasons)
                facts.Add(("Matched follows", Truncate(string.Join("; ", reasons), 350)));
            if (payload.DetectionCount > 0)
                facts.Add(("Detection drafts", payload.DetectionCount.ToString(CultureInfo.InvariantCulture)));
            if (payload.Vulnerabilities is { Length: > 0 } vulns)
                facts.Add(("CVEs", Truncate(string.Join(", ", vulns), 300)));
            if (!string.IsNullOrWhiteSpace(payload.IocOverview))
                facts.Add(("IOC overview", Truncate(payload.IocOverview, 250)));
        }
        else if (payload.Kind == "briefing")
        {
            if (!string.IsNullOrWhiteSpace(payload.WindowStartUtc) && !string.IsNullOrWhiteSpace(payload.WindowEndUtc))
                facts.Add(("Window", $"{FormatUtcShort(payload.WindowStartUtc)} – {FormatUtcShort(payload.WindowEndUtc)}"));
            facts.Add(("Applicable articles", payload.TotalArticleCount.ToString(CultureInfo.InvariantCulture)));
            facts.Add(("Detection drafts", payload.DetectionCount.ToString(CultureInfo.InvariantCulture)));
            if (payload.DetectionTitles is { Length: > 0 } titles)
                facts.Add(("Detections", Truncate(string.Join("; ", titles), 300)));
            if (!string.IsNullOrWhiteSpace(payload.IocOverview))
                facts.Add(("IOC overview", Truncate(payload.IocOverview, 250)));
        }
        else if (payload.Kind == "test")
        {
            if (!string.IsNullOrWhiteSpace(payload.TestChannelId)) facts.Add(("Channel", payload.TestChannelId));
            if (!string.IsNullOrWhiteSpace(payload.TestTransport)) facts.Add(("Transport", NotificationTransports.DisplayName(payload.TestTransport)));
            if (!string.IsNullOrWhiteSpace(payload.IocOverview)) facts.Add(("IOC overview", payload.IocOverview));
        }

        return facts;
    }

    private static string FormatUtcShort(string value) =>
        DateTimeOffset.TryParse(value, out var dt) ? dt.ToUniversalTime().ToString("yyyy-MM-dd HH:mm 'UTC'", CultureInfo.InvariantCulture) : value;

    private static JsonArray ToJsonArray(string[]? values) =>
        new((values ?? []).Select(x => (JsonNode)JsonValue.Create(x)!).ToArray());

    private static JsonArray ToIocJsonArray(NotificationIocItem[]? iocs) =>
        new((iocs ?? []).Select(i => (JsonNode)new JsonObject
        {
            ["type"] = i.Type,
            ["value"] = i.DefangedValue,
            ["role"] = i.Role
        }).ToArray());

    private static bool IsAbsoluteHttpUrl(string? value) =>
        Uri.TryCreate(value, UriKind.Absolute, out var uri) && uri.Scheme is "http" or "https" && string.IsNullOrEmpty(uri.UserInfo);

    private static string EscapeSlackMrkdwn(string value) =>
        (value ?? "").Replace("&", "&amp;", StringComparison.Ordinal).Replace("<", "&lt;", StringComparison.Ordinal).Replace(">", "&gt;", StringComparison.Ordinal);

    private static string EscapeMarkdownLinkText(string value) =>
        (value ?? "").Replace("[", "(", StringComparison.Ordinal).Replace("]", ")", StringComparison.Ordinal);

    internal static string SingleLine(string? value, int maxLength)
    {
        var cleaned = string.Concat((value ?? "").Select(c => char.IsControl(c) ? ' ' : c));
        cleaned = string.Join(' ', cleaned.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries));
        return Truncate(cleaned, maxLength);
    }

    internal static string Truncate(string? value, int maxLength)
    {
        var text = (value ?? "").Trim();
        if (text.Length <= maxLength) return text;
        return maxLength <= 1 ? text[..maxLength] : text[..(maxLength - 1)].TrimEnd() + "…";
    }
}
