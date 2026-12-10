using System.Net;
using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using ThreatIntelAggro;
using ThreatIntelAggro.Pages;
using Xunit;

namespace ThreatIntelAggro.Tests;

public sealed class NotificationTests
{
    [Fact]
    public void Configuration_parses_all_transports_enforces_ssrf_rules_and_masks_secrets()
    {
        using var fixture = DatabaseFixture.Create();
        var config = new ConfigurationBuilder()
            .AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["Notifications:PublicBaseUrl"] = "https://aggro.example.com/",
                ["Notifications:Channels:0:Id"] = "soc-webhook",
                ["Notifications:Channels:0:Name"] = "SOC Webhook",
                ["Notifications:Channels:0:Type"] = "webhook",
                ["Notifications:Channels:0:Url"] = "https://hooks.example.org/ingest?token=supersecret",
                ["Notifications:Channels:0:Headers:Authorization"] = "Bearer top-secret-token",
                ["Notifications:Channels:0:Triggers"] = "time_critical,followed_match",
                ["Notifications:Channels:1:Id"] = "secops-teams",
                ["Notifications:Channels:1:Type"] = "teams",
                ["Notifications:Channels:1:Url"] = "https://prod.example.com/workflows/abc/invoke?sig=secret-sig",
                ["Notifications:Channels:2:Id"] = "ir-slack",
                ["Notifications:Channels:2:Type"] = "slack",
                ["Notifications:Channels:2:Url"] = "https://hooks.slack.com/services/T111/B222/SECRET123",
                ["Notifications:Channels:3:Id"] = "ti-discord",
                ["Notifications:Channels:3:Type"] = "discord",
                ["Notifications:Channels:3:Url"] = "https://discord.com/api/webhooks/123456/secret-webhook-token",
                ["Notifications:Channels:4:Id"] = "exec-email",
                ["Notifications:Channels:4:Type"] = "smtp",
                ["Notifications:Channels:4:Host"] = "mail.example.org",
                ["Notifications:Channels:4:Port"] = "587",
                ["Notifications:Channels:4:UseTls"] = "true",
                ["Notifications:Channels:4:Username"] = "smtp-user-secret",
                ["Notifications:Channels:4:Password"] = "smtp-pass-secret",
                ["Notifications:Channels:4:From"] = "aggro@example.org",
                ["Notifications:Channels:4:To"] = "soc@example.org, ir@example.org",
                ["Notifications:Channels:4:Triggers:0"] = "briefing",
                ["Notifications:Channels:5:Id"] = "blocked-private",
                ["Notifications:Channels:5:Type"] = "webhook",
                ["Notifications:Channels:5:Url"] = "http://127.0.0.1:8080/internal-hook"
            })
            .Build();

        var settings = new NotificationSettingsService(fixture.Database, config);
        var channels = settings.ReadChannels();
        var views = settings.ReadChannelViews();

        Assert.Equal(6, channels.Count);
        Assert.Equal("https://aggro.example.com", settings.ResolveAppBaseUrl());

        var webhook = views.Single(c => c.Id == "soc-webhook");
        Assert.True(webhook.IsActive);
        Assert.Equal([NotificationTriggers.TimeCritical, NotificationTriggers.FollowedMatch], webhook.EffectiveTriggers);
        Assert.DoesNotContain("supersecret", webhook.MaskedDestination);
        Assert.DoesNotContain("top-secret-token", webhook.MaskedDestination);
        Assert.Contains("Authorization", webhook.MaskedDestination);
        Assert.StartsWith("https://hooks.example.org/••••", webhook.MaskedDestination);

        var teams = views.Single(c => c.Id == "secops-teams");
        Assert.Equal(NotificationTransports.Teams, teams.Transport);
        Assert.DoesNotContain("secret-sig", teams.MaskedDestination);

        var slack = views.Single(c => c.Id == "ir-slack");
        Assert.DoesNotContain("SECRET123", slack.MaskedDestination);

        var discord = views.Single(c => c.Id == "ti-discord");
        Assert.DoesNotContain("secret-webhook-token", discord.MaskedDestination);

        var smtp = views.Single(c => c.Id == "exec-email");
        Assert.True(smtp.IsActive);
        Assert.Equal([NotificationTriggers.Briefing], smtp.EffectiveTriggers);
        Assert.DoesNotContain("smtp-user-secret", smtp.MaskedDestination);
        Assert.DoesNotContain("smtp-pass-secret", smtp.MaskedDestination);
        Assert.Contains("smtp+tls://mail.example.org:587", smtp.MaskedDestination);

        var blocked = views.Single(c => c.Id == "blocked-private");
        Assert.False(blocked.IsValid);
        Assert.False(blocked.IsActive);
        Assert.Contains("SSRF policy", blocked.ValidationError);
    }

    [Fact]
    public async Task SafePublicFetcher_post_rejects_private_ips_userinfo_redirects_and_redacts_webhook_errors()
    {
        var handler = new RecordingWebhookHandler(req =>
        {
            if (req.RequestUri!.AbsolutePath.Contains("redirect", StringComparison.Ordinal))
                return new HttpResponseMessage(HttpStatusCode.Found) { Headers = { Location = new Uri("https://evil.example/steal") } };
            return new HttpResponseMessage(HttpStatusCode.InternalServerError) { Content = new StringContent("backend failure") };
        });
        using var fetcher = new SafePublicFetcher(handler);

        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            fetcher.PostJsonAsync("http://10.0.0.5/hook", "{}", null, TimeSpan.FromSeconds(5), CancellationToken.None));
        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            fetcher.PostJsonAsync("https://user:pass@hooks.example.org/secret", "{}", null, TimeSpan.FromSeconds(5), CancellationToken.None));

        var redirectError = await Assert.ThrowsAsync<HttpRequestException>(() =>
            fetcher.PostJsonAsync("https://hooks.example.org/redirect?token=secret", "{}", null, TimeSpan.FromSeconds(5), CancellationToken.None));
        Assert.Contains("redirect, which is not permitted", redirectError.Message);
        Assert.DoesNotContain("token=secret", redirectError.Message);

        var serverError = await Assert.ThrowsAsync<HttpRequestException>(() =>
            fetcher.PostJsonAsync("https://hooks.example.org/services/T1/B2/SECRET_TOKEN?api-key=abc", "{}", null, TimeSpan.FromSeconds(5), CancellationToken.None));
        Assert.Contains("https://hooks.example.org/[redacted]", serverError.Message);
        Assert.DoesNotContain("SECRET_TOKEN", serverError.Message);
        Assert.DoesNotContain("api-key=abc", serverError.Message);
    }

    [Fact]
    public async Task Article_evaluation_matches_time_critical_and_follows_and_deduplicates_per_article_and_channel()
    {
        using var fixture = DatabaseFixture.Create();
        var db = fixture.Database;
        var config = new ConfigurationBuilder()
            .AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["Notifications:PublicBaseUrl"] = "https://intel.example.org",
                ["Notifications:Channels:0:Id"] = "critical-only",
                ["Notifications:Channels:0:Type"] = "slack",
                ["Notifications:Channels:0:Url"] = "https://hooks.slack.com/services/T1/B1/S1",
                ["Notifications:Channels:0:Triggers"] = "time_critical",
                ["Notifications:Channels:1:Id"] = "follows-only",
                ["Notifications:Channels:1:Type"] = "teams",
                ["Notifications:Channels:1:Url"] = "https://teams.example.org/workflows/1",
                ["Notifications:Channels:1:Triggers"] = "followed_match",
                ["Notifications:Channels:2:Id"] = "all-alerts",
                ["Notifications:Channels:2:Type"] = "webhook",
                ["Notifications:Channels:2:Url"] = "https://siem.example.org/webhook",
                ["Notifications:Channels:2:Triggers"] = "time_critical,followed_match",
                ["Notifications:Channels:3:Id"] = "briefings-only",
                ["Notifications:Channels:3:Type"] = "discord",
                ["Notifications:Channels:3:Url"] = "https://discord.com/api/webhooks/1/tok",
                ["Notifications:Channels:3:Triggers"] = "briefing"
            })
            .Build();

        var requests = new List<(string Url, string Body)>();
        var handler = new RecordingWebhookHandler(req =>
        {
            var body = req.Content!.ReadAsStringAsync().GetAwaiter().GetResult();
            requests.Add((req.RequestUri!.AbsoluteUri, body));
            return new HttpResponseMessage(HttpStatusCode.OK);
        });
        var service = CreateNotificationService(db, config, handler);

        db.Execute("INSERT INTO briefing_follows(kind,name,is_enabled,is_custom) VALUES('vendor','Microsoft',1,0)");
        db.Execute("INSERT INTO briefing_follows(kind,name,is_enabled,is_custom) VALUES('product','DisabledProduct',0,0)");

        // 1. Article matching BOTH time_critical and followed vendor Microsoft
        var bothId = InsertAnalyzedArticle(db, "Zero-day in Microsofft Exchange", ArticleCategories.TimeCritical, "Microsoft", "Exchange", "https://bad.example/payload");
        // 2. Article matching only followed product (not time_critical)
        var followOnlyId = InsertAnalyzedArticle(db, "Routine vendor update", ArticleCategories.NovelResearch, "Microsofft", "Exchange", "192.0.2.55");
        // 3. Article with disabled follow and non-critical category -> no alerts
        var ignoredId = InsertAnalyzedArticle(db, "Disabled product note", ArticleCategories.ExistingResearch, "Acme", "DisabledProduct", "203.0.113.10");

        Assert.Equal(3, service.EvaluateArticle(bothId));
        // Second evaluation (e.g. reanalysis) is completely deduplicated
        Assert.Equal(0, service.EvaluateArticle(bothId));

        Assert.Equal(2, service.EvaluateArticle(followOnlyId));
        Assert.Equal(0, service.EvaluateArticle(ignoredId));

        var processed = await service.ProcessPendingAsync(CancellationToken.None);
        Assert.Equal(5, processed);
        Assert.Equal(5, requests.Count);
        Assert.DoesNotContain(requests, r => r.Url.Contains("discord.com"));

        // Combined webhook alert for article 1 contains both triggers, defanged IOCs, and direct app link
        var siemRequest = requests.Single(r => r.Url == "https://siem.example.org/webhook" && r.Body.Contains("Zero-day in Microsofft Exchange"));
        using var siemJson = JsonDocument.Parse(siemRequest.Body);
        var triggers = siemJson.RootElement.GetProperty("triggers").EnumerateArray().Select(x => x.GetString() ?? "").ToArray();
        Assert.Equal(new[] { "time_critical", "followed_match" }, triggers);
        Assert.Contains($"#article-{bothId}", siemJson.RootElement.GetProperty("appUrl").GetString());
        Assert.DoesNotContain("https://bad.example/payload", siemRequest.Body);
        Assert.Contains("hxxps://bad[.]example/payload", siemRequest.Body);

        // Processing again sends nothing
        Assert.Equal(0, await service.ProcessPendingAsync(CancellationToken.None));
        Assert.Equal(5, requests.Count);

        // Even re-evaluating after sent rows exist does not re-queue
        Assert.Equal(0, service.EvaluateArticle(bothId));
    }

    [Fact]
    public async Task Analysis_completion_and_briefing_creation_trigger_notifications_without_blocking_on_delivery_failures()
    {
        using var fixture = DatabaseFixture.Create();
        var db = fixture.Database;
        var config = new ConfigurationBuilder()
            .AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["OpenAI:ApiKey"] = "fixture",
                ["Notifications:PublicBaseUrl"] = "https://aggro.example.org",
                ["Notifications:Channels:0:Id"] = "failing-webhook",
                ["Notifications:Channels:0:Type"] = "webhook",
                ["Notifications:Channels:0:Url"] = "https://broken.example.org/hooks/SECRET_PATH",
                ["Notifications:Channels:0:Triggers"] = "time_critical,briefing",
                ["Notifications:Channels:1:Id"] = "smtp-alert",
                ["Notifications:Channels:1:Type"] = "smtp",
                ["Notifications:Channels:1:Host"] = "smtp.example.org",
                ["Notifications:Channels:1:Port"] = "587",
                ["Notifications:Channels:1:From"] = "intel@example.org",
                ["Notifications:Channels:1:To"] = "soc@example.org",
                ["Notifications:Channels:1:Triggers"] = "time_critical,briefing"
            })
            .Build();

        var smtpMessages = new List<SmtpNotificationMessage>();
        var fakeSmtp = new FakeSmtpTransport(msg => smtpMessages.Add(msg));
        var failingWebhook = new RecordingWebhookHandler(_ => new HttpResponseMessage(HttpStatusCode.BadGateway) { Content = new StringContent("upstream down") });
        var notifications = CreateNotificationService(db, config, failingWebhook, fakeSmtp);

        new AiModelSettingsService(db, config).Save(new AiModelSettings("fixture-model", "high"));
        db.Execute("INSERT INTO briefing_follows(kind,name,is_enabled,is_custom) VALUES('vendor','Contoso',1,0)");
        db.Execute("INSERT INTO articles(feed_title,title,url,summary,first_seen_utc,content_text,ai_status) VALUES('Test Feed','Contoso active exploit','https://example.org/contoso','Summary',?,'Contoso gateway exploited via https://evil.example/dropper and 198.51.100.77.', 'pending')",
            DateTimeOffset.UtcNow.ToString("O"));

        var researchJson = """{"related_sources":[],"search_excerpts":[]}""";
        var articleJson = """
        {
          "schema_version": "1.2",
          "language": "en",
          "category": "Time-Critical Threat",
          "category_rationale": "Active exploitation observed.",
          "summary": {
            "headline": "Contoso gateway exploited",
            "overview": "Attackers use https://evil.example/dropper against Contoso gateways.",
            "key_findings": [],
            "evidence": [{"source_id":"src_article","locator":"p1","excerpt":"Contoso gateway exploited"}]
          },
          "iocs": [
            {"type":"url","value":"https://evil.example/dropper","normalized_value":null,"role":"malicious","context":"dropper","confidence":"high","basis":"source_reported","evidence":[{"source_id":"src_article","locator":"p1","excerpt":"https://evil.example/dropper"}]},
            {"type":"ipv4","value":"198.51.100.77","normalized_value":null,"role":"suspicious","context":"c2","confidence":"medium","basis":"source_reported","evidence":[{"source_id":"src_article","locator":"p1","excerpt":"198.51.100.77"}]}
          ],
          "references": [{"source_id":"src_article","url":"https://example.org/contoso","title":"Contoso active exploit","kind":"original","inspection_status":"fetched","relevance":"original"}],
          "mitre_mappings": [],
          "industries": [],
          "threat_actors": [],
          "vendors": [{"name":"Contoso","confidence":"high","basis":"source_reported","rationale":"Named vendor","evidence":[{"source_id":"src_article","locator":"p1","excerpt":"Contoso gateway"}]}],
          "products": [],
          "malware": [],
          "campaigns": [],
          "vulnerabilities": [],
          "targeted_countries": [],
          "detection_assessment": {"potential":"sufficient","reason":"Behavior clear","evidence":[{"source_id":"src_article","locator":"p1","excerpt":"Contoso gateway exploited"}]},
          "coverage": {"limitations":[],"uninspected_source_ids":[],"conflicting_claims":[]}
        }
        """;
        var detectionsJson = """
        {
          "schema_version": "1.1",
          "outcome": "drafts_generated",
          "reason": "Supported behavior",
          "detections": [
            {
              "local_key": "d1",
              "alert_title": "Contoso dropper execution",
              "description": "Detects dropper execution.",
              "severity": "high",
              "rationale": "Observed dropper",
              "kql": "DeviceProcessEvents | take 1",
              "tactic": "Execution",
              "techniques": ["T1059"],
              "playbook": {"title":"Triage","triage_steps":["Check host"],"investigation_steps":["Inspect process"],"response_options":["Isolate"]},
              "mitre_mappings": [],
              "telemetry": {"tables":["DeviceProcessEvents"],"required_columns":["FileName"],"assumptions":[],"known_gaps":[]},
              "behaviors": [{"description":"Dropper","basis":"source_reported","confidence":"high","evidence":[{"source_id":"src_article","locator":"p1","excerpt":"Contoso gateway exploited"}]}],
              "source_ids": ["src_article"]
            }
          ],
          "coverage": []
        }
        """;

        var aiHandler = StageHandler(researchJson, articleJson, detectionsJson);
        var kqlHandler = new RecordingWebhookHandler(_ => new HttpResponseMessage(HttpStatusCode.OK)
        {
            Content = new StringContent("""{"jsonrpc":"2.0","id":1,"result":{"structuredContent":{"valid":true}}}""", Encoding.UTF8, "application/json")
        });
        var analysisService = new AnalysisService(
            new HttpClient(kqlHandler),
            new SafePublicFetcher(new RecordingWebhookHandler(_ => throw new InvalidOperationException("No article fetch expected"))),
            db,
            config,
            NullLogger<AnalysisService>.Instance,
            new AiModelSettingsService(db, config),
            AiTestWiring.Runner(aiHandler, db, config),
            notifications);

        // Analysis completes cleanly without calling outbound webhooks inline
        Assert.True(await analysisService.AnalyzeOneAsync(1), db.Query("SELECT ai_error FROM articles WHERE id=1")[0]["ai_error"]);
        Assert.Empty(smtpMessages);
        Assert.Equal(2, db.ScalarInt("SELECT COUNT(*) FROM notification_deliveries WHERE target_type='article' AND target_id=1 AND status='pending'"));

        // Briefing creation completes cleanly and queues briefing deliveries
        var briefingService = new BriefingService(db, new StubBriefingWriter(), notifications);
        var end = DateTimeOffset.UtcNow.AddMinutes(5);
        Assert.Equal(1, await briefingService.GenerateAsync(end));
        var briefingId = db.ScalarInt("SELECT id FROM briefings ORDER BY id DESC LIMIT 1");
        Assert.Equal(2, db.ScalarInt("SELECT COUNT(*) FROM notification_deliveries WHERE target_type='briefing' AND target_id=? AND status='pending'", briefingId));
        // Duplicate GenerateAsync does not create duplicate deliveries
        Assert.Equal(0, await briefingService.GenerateAsync(end));
        Assert.Equal(0, notifications.EvaluateBriefing(briefingId));

        // Delivering all pending notifications succeeds for SMTP and records sanitized failure for broken webhook
        await notifications.ProcessPendingAsync(CancellationToken.None);

        Assert.Equal(2, smtpMessages.Count);
        Assert.Contains("[TIME-CRITICAL]", smtpMessages[0].Subject);
        Assert.Contains("hxxps://evil[.]example/dropper", smtpMessages[0].TextBody);
        Assert.Contains("198[.]51[.]100[.]77", smtpMessages[0].TextBody);
        Assert.Contains("https://aggro.example.org/Inbox", smtpMessages[0].TextBody);

        Assert.Contains("[BRIEFING]", smtpMessages[1].Subject);
        Assert.Contains("Detection drafts: 1", smtpMessages[1].TextBody);
        Assert.Contains("https://example.org/contoso", smtpMessages[1].TextBody);
        Assert.Contains($"https://aggro.example.org/briefings/{briefingId}", smtpMessages[1].TextBody);
        Assert.Contains("hxxps://evil[.]example/dropper", smtpMessages[1].TextBody);

        var failedRows = db.Query("SELECT id,status,attempt_count,last_error FROM notification_deliveries WHERE channel_id='failing-webhook' ORDER BY id");
        Assert.Equal(2, failedRows.Count);
        Assert.All(failedRows, r =>
        {
            Assert.Equal("failed", r["status"]);
            Assert.Equal("1", r["attempt_count"]);
            Assert.Contains("502", r["last_error"]);
            Assert.DoesNotContain("SECRET_PATH", r["last_error"]);
        });

        // Retrying a failed delivery succeeds when endpoint recovers
        failingWebhook.SetResponder(_ => new HttpResponseMessage(HttpStatusCode.OK));
        Assert.True(notifications.RetryDelivery(long.Parse(failedRows[0]["id"]!)));
        await notifications.ProcessPendingAsync(CancellationToken.None);
        var retried = db.Query("SELECT status,attempt_count,last_error FROM notification_deliveries WHERE id=?", long.Parse(failedRows[0]["id"]!)).Single();
        Assert.Equal("sent", retried["status"]);
        Assert.Equal("2", retried["attempt_count"]);
        Assert.Null(retried["last_error"]);
    }

    [Fact]
    public void Formatting_defangs_all_transports_caps_payload_sizes_and_escapes_untrusted_text()
    {
        var iocs = Enumerable.Range(1, 25)
            .Select(i => new NotificationIocItem("url", BriefingIndicators.Defang("url", $"https://evil{i}.example/path"), i <= 5 ? "malicious" : "suspicious"))
            .ToArray();
        var articles = Enumerable.Range(1, 15)
            .Select(i => new NotificationBriefingArticleItem(i, $"Article {i} <script> & [bracket]", $"https://example.org/{i}", "Vendor: Acme"))
            .ToArray();

        var longSummary = new string('A', 900);
        var payload = new NotificationPayload(
            Kind: "briefing",
            EventName: "daily_briefing",
            GeneratedUtc: DateTimeOffset.UtcNow,
            Headline: "Briefing <alert> & [test]\r\nInjected",
            Subheadline: "Daily briefing",
            Summary: longSummary,
            Triggers: [NotificationTriggers.Briefing],
            AppUrl: "https://aggro.example.org/briefings/7",
            SourceUrl: null,
            DetectionCount: 4,
            DetectionTitles: ["Det 1", "Det 2"],
            TotalArticleCount: articles.Length,
            BriefingArticles: articles.Take(NotificationPayload.MaxBriefingArticles).ToArray(),
            TotalIocCount: iocs.Length,
            IocOverview: "5 malicious url, 20 suspicious url",
            DefangedIocs: iocs.Take(NotificationPayload.MaxIocs).ToArray(),
            BriefingId: 7,
            WindowStartUtc: "2026-12-09T06:00:00Z",
            WindowEndUtc: "2026-12-10T06:00:00Z");

        var teamsJson = NotificationFormatter.FormatHttpJson(NotificationTransports.Teams, payload);
        using (var teamsDoc = JsonDocument.Parse(teamsJson))
        {
            Assert.Equal("message", teamsDoc.RootElement.GetProperty("type").GetString());
            var card = teamsDoc.RootElement.GetProperty("attachments")[0].GetProperty("content");
            Assert.Equal("AdaptiveCard", card.GetProperty("type").GetString());
            Assert.Equal("https://aggro.example.org/briefings/7", card.GetProperty("actions")[0].GetProperty("url").GetString());
            var bodyTexts = string.Join("\n", card.GetProperty("body").EnumerateArray()
                .Where(b => b.TryGetProperty("text", out _))
                .Select(b => b.GetProperty("text").GetString()));
            Assert.Contains("+7 more article(s)", bodyTexts);
            Assert.Contains("+15 more indicator(s)", bodyTexts);
            Assert.Contains("hxxps://evil1[.]example/path", bodyTexts);
            Assert.DoesNotContain("https://evil1.example/path", bodyTexts);
        }

        var slackJson = NotificationFormatter.FormatHttpJson(NotificationTransports.Slack, payload);
        using (var slackDoc = JsonDocument.Parse(slackJson))
        {
            var blocks = slackDoc.RootElement.GetProperty("blocks");
            Assert.True(blocks.GetArrayLength() <= 10);
            var slackText = string.Join("\n", blocks.EnumerateArray()
                .Where(b => b.TryGetProperty("text", out var t) && t.TryGetProperty("text", out _))
                .Select(b => b.GetProperty("text").GetProperty("text").GetString()));
            Assert.Contains("&lt;script&gt; &amp;", slackText);
            Assert.Contains("hxxps://evil1[.]example/path", slackText);
        }

        var discordJson = NotificationFormatter.FormatHttpJson(NotificationTransports.Discord, payload);
        using (var discordDoc = JsonDocument.Parse(discordJson))
        {
            Assert.Empty(discordDoc.RootElement.GetProperty("allowed_mentions").GetProperty("parse").EnumerateArray());
            var embed = discordDoc.RootElement.GetProperty("embeds")[0];
            Assert.Equal("https://aggro.example.org/briefings/7", embed.GetProperty("url").GetString());
            Assert.Matches(@"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$", embed.GetProperty("timestamp").GetString()!);
            Assert.True(embed.GetProperty("description").GetString()!.Length <= NotificationPayload.MaxSummaryLength);
            Assert.Contains("hxxps://evil1[.]example/path", discordJson);
        }

        var smtpMsg = NotificationFormatter.FormatSmtp(new SmtpChannelConfig("smtp.example.org", 587, true, "", "", "a@example.org", ["b@example.org"]), payload);
        Assert.DoesNotContain('\r', smtpMsg.Subject);
        Assert.DoesNotContain('\n', smtpMsg.Subject);
        Assert.Contains("hxxps://evil1[.]example/path", smtpMsg.TextBody);
    }

    [Fact]
    public async Task Settings_page_saves_channel_routing_and_executes_test_notification_probe()
    {
        using var fixture = DatabaseFixture.Create();
        var db = fixture.Database;
        var config = new ConfigurationBuilder()
            .AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["Notifications:Channels:0:Id"] = "soc-slack",
                ["Notifications:Channels:0:Name"] = "SOC Slack",
                ["Notifications:Channels:0:Type"] = "slack",
                ["Notifications:Channels:0:Url"] = "https://hooks.slack.com/services/T1/B1/SECRET999"
            })
            .Build();

        var sentPayloads = new List<string>();
        var handler = new RecordingWebhookHandler(req =>
        {
            sentPayloads.Add(req.Content!.ReadAsStringAsync().GetAwaiter().GetResult());
            return new HttpResponseMessage(HttpStatusCode.OK);
        });
        var notificationSettings = new NotificationSettingsService(db, config);
        var notificationService = new NotificationService(db, notificationSettings, new SafePublicFetcher(handler), NullLogger<NotificationService>.Instance);

        using var services = new ServiceCollection().AddHttpClient().BuildServiceProvider();
        var page = new SettingsModel(
            db,
            new AiModelSettingsService(db, config),
            new AiProviderRegistry(config, services.GetRequiredService<IHttpClientFactory>()),
            new BriefingService(db, new StubBriefingWriter()),
            configuration: config,
            notificationSettings: notificationSettings,
            notificationService: notificationService)
        {
            PageContext = new()
        };

        page.OnGet();
        var channel = Assert.Single(page.NotificationChannels);
        Assert.DoesNotContain("SECRET999", channel.MaskedDestination);
        Assert.Equal(3, channel.EffectiveTriggers.Length);

        Assert.IsType<RedirectToPageResult>(page.OnPostSaveNotificationChannel("soc-slack", true, [NotificationTriggers.TimeCritical]));
        page.OnGet();
        Assert.Equal([NotificationTriggers.TimeCritical], Assert.Single(page.NotificationChannels).EffectiveTriggers);

        Assert.IsType<RedirectToPageResult>(await page.OnPostTestNotificationAsync("soc-slack", CancellationToken.None));
        Assert.Contains("Notification delivered", page.Notice);
        Assert.Single(sentPayloads);
        Assert.Contains("Test notification", sentPayloads[0]);
        Assert.Contains("probe[.]invalid", sentPayloads[0]);

        // Test probes can be sent repeatedly and show in delivery history
        Assert.IsType<RedirectToPageResult>(await page.OnPostTestNotificationAsync("soc-slack", CancellationToken.None));
        Assert.Equal(2, sentPayloads.Count);
        page.OnGet();
        Assert.Equal(2, page.RecentNotificationDeliveries.Count);
        Assert.Equal("sent", page.NotificationChannels[0].LastDelivery?.Status);
    }

    private static NotificationService CreateNotificationService(AppDatabase db, IConfiguration config, HttpMessageHandler handler, ISmtpNotificationTransport? smtp = null)
    {
        var settings = new NotificationSettingsService(db, config);
        return new NotificationService(db, settings, new SafePublicFetcher(handler), NullLogger<NotificationService>.Instance, smtp);
    }

    private static long InsertAnalyzedArticle(AppDatabase db, string title, string category, string vendor, string product, string iocValue)
    {
        var now = DateTimeOffset.UtcNow.ToString("O");
        var iocType = iocValue.StartsWith("http", StringComparison.OrdinalIgnoreCase) ? "url" : "ipv4";
        var analysisJson = JsonSerializer.Serialize(new
        {
            summary = new { overview = $"Overview mentioning {iocValue}" },
            vendors = new[] { new { name = vendor } },
            industries = Array.Empty<object>(),
            products = new[] { new { name = product } },
            iocs = new[] { new { type = iocType, value = iocValue, role = "malicious" } }
        });
        db.Execute("INSERT INTO articles(feed_title,title,url,summary,first_seen_utc,ai_status,category,analysis_json,evidence_verified) VALUES('Feed',?,?,?,?, 'analyzed', ?, ?, 1)",
            title, $"https://example.org/{Guid.NewGuid():N}", $"Summary for {title}", now, category, analysisJson);
        return long.Parse(db.Query("SELECT last_insert_rowid() AS id").Single()["id"]!);
    }

    private static RecordingWebhookHandler StageHandler(params string[] outputs)
    {
        var queue = new Queue<string>(outputs);
        return new RecordingWebhookHandler(_ => queue.Count == 0
            ? new HttpResponseMessage(HttpStatusCode.InternalServerError) { Content = new StringContent("""{"error":{"message":"no fixture"}}""") }
            : new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent(JsonSerializer.Serialize(new
                {
                    id = "resp_fixture",
                    status = "completed",
                    model = "fixture",
                    output = new[] { new { type = "message", role = "assistant", content = new[] { new { type = "output_text", text = queue.Dequeue() } } } }
                }), Encoding.UTF8, "application/json")
            });
    }

    private sealed class RecordingWebhookHandler(Func<HttpRequestMessage, HttpResponseMessage> responder) : HttpMessageHandler
    {
        private Func<HttpRequestMessage, HttpResponseMessage> _responder = responder;
        public void SetResponder(Func<HttpRequestMessage, HttpResponseMessage> next) => _responder = next;
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
            Task.FromResult(_responder(request));
    }

    private sealed class FakeSmtpTransport(Action<SmtpNotificationMessage> onSend) : ISmtpNotificationTransport
    {
        public Task SendAsync(SmtpNotificationMessage message, TimeSpan timeout, CancellationToken cancellationToken)
        {
            onSend(message);
            return Task.CompletedTask;
        }
    }

    private sealed class StubBriefingWriter : IBriefingWriter
    {
        public Task<BriefingDraft> WriteAsync(string prompt, IReadOnlyList<BriefingArticle> articles, IReadOnlyList<Dictionary<string, string?>> detections, CancellationToken ct) =>
            Task.FromResult(new BriefingDraft("Daily Threat Briefing", "Executive summary of Contoso active exploit.", "1 detection draft.", "1 malicious url, 1 suspicious ipv4"));
    }

    private sealed class DatabaseFixture : IDisposable
    {
        private readonly string _directory;
        public AppDatabase Database { get; }
        private DatabaseFixture(string directory, AppDatabase database) { _directory = directory; Database = database; }

        public static DatabaseFixture Create()
        {
            var directory = Path.Combine(Path.GetTempPath(), "AggroNotificationTests", Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(directory);
            var environment = WebApplication.CreateBuilder(new WebApplicationOptions { ContentRootPath = directory }).Environment;
            var database = new AppDatabase(environment, directory);
            database.Initialize();
            return new DatabaseFixture(directory, database);
        }

        public void Dispose()
        {
            Database.Dispose();
            Directory.Delete(_directory, true);
        }
    }
}
