using System.Net;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Logging.Abstractions;
using ThreatIntelAggro;
using ThreatIntelAggro.Pages;
using Xunit;

namespace ThreatIntelAggro.Tests;

[Collection("Database checks")]
public sealed class TlpGuardrailTests
{
    private const string ResearchJson = """{"related_sources":[{"title":"External Link","url":"https://evil-or-public.example/report","kind":"related_report"}],"search_excerpts":[]}""";
    private const string ArticleJson = """
        {
          "schema_version":"1.2","language":"en","category":"Novel Research","category_rationale":"Fixture rationale.",
          "summary":{"headline":"Restricted report","overview":"Observed restricted actor activity.","key_findings":[],"evidence":[{"source_id":"src_article","locator":"p1","excerpt":"Fixture restricted body"}]},
          "iocs":[{"type":"domain","value":"restricted-c2.example","normalized_value":"restricted-c2.example","role":"malicious","context":"C2 domain","confidence":"high","basis":"source_reported","evidence":[{"source_id":"src_article","locator":"p1","excerpt":"restricted-c2.example"}]}],
          "references":[{"source_id":"src_article","url":"https://example.org/restricted","title":"Fixture","kind":"original","inspection_status":"fetched","relevance":"original"}],
          "mitre_mappings":[],"industries":[{"name":"Healthcare","sector_id":"healthcare","confidence":"high","basis":"source_reported","rationale":"Targeted","evidence":[{"source_id":"src_article","locator":"p1","excerpt":"Fixture restricted body"}]}],
          "threat_actors":[],"vendors":[{"name":"Acme","confidence":"high","basis":"source_reported","rationale":"Affected","evidence":[{"source_id":"src_article","locator":"p1","excerpt":"Fixture restricted body"}]}],
          "products":[],"malware":[],"campaigns":[],"vulnerabilities":[],"targeted_countries":[],
          "detection_assessment":{"potential":"sufficient","reason":"Observable behavior","evidence":[{"source_id":"src_article","locator":"p1","excerpt":"Fixture restricted body"}]},
          "coverage":{"limitations":[],"uninspected_source_ids":[],"conflicting_claims":[]}
        }
        """;
    private const string DetectionJson = """
        {
          "schema_version":"1.1","outcome":"drafts_generated","reason":"Supported",
          "detections":[
            {
              "local_key":"d1","alert_title":"Restricted behavior detection","description":"Detects restricted activity","severity":"high","rationale":"Grounded",
              "kql":"DeviceNetworkEvents | where RemoteUrl has 'restricted-c2.example'",
              "tactic":"CommandAndControl","techniques":["T1071"],
              "behaviors":[{"description":"C2 connection","basis":"source_reported","confidence":"high","evidence":[{"source_id":"src_article","locator":"p1","excerpt":"restricted-c2.example"}]}],
              "source_ids":["src_article"],
              "playbook":{"title":"Triage","triage_steps":["Check host"],"investigation_steps":["Inspect DNS"],"response_options":["Isolate"]},
              "mitre_mappings":[],"telemetry":{"tables":["DeviceNetworkEvents"],"required_columns":["RemoteUrl"],"assumptions":[],"known_gaps":[]}
            }
          ],
          "coverage":[]
        }
        """;

    [Fact]
    public void Tlp_levels_rank_and_threshold_comparisons_follow_tlp_order()
    {
        Assert.Equal([TlpLevels.Clear, TlpLevels.Green, TlpLevels.Amber, TlpLevels.AmberStrict, TlpLevels.Red], TlpLevels.All);
        Assert.Equal(TlpLevels.AmberStrict, TlpLevels.Normalize("amber+strict"));
        Assert.Equal(TlpLevels.Clear, TlpLevels.Normalize("unknown-value"));

        Assert.False(TlpLevels.MeetsOrExceeds(TlpLevels.Clear, TlpLevels.AmberStrict));
        Assert.False(TlpLevels.MeetsOrExceeds(TlpLevels.Green, TlpLevels.AmberStrict));
        Assert.False(TlpLevels.MeetsOrExceeds(TlpLevels.Amber, TlpLevels.AmberStrict));
        Assert.True(TlpLevels.MeetsOrExceeds(TlpLevels.AmberStrict, TlpLevels.AmberStrict));
        Assert.True(TlpLevels.MeetsOrExceeds(TlpLevels.Red, TlpLevels.AmberStrict));
        Assert.False(TlpLevels.MeetsOrExceeds(TlpLevels.Red, TlpLevels.None));
        Assert.Equal(TlpLevels.Red, TlpLevels.Max(TlpLevels.Clear, TlpLevels.Amber, TlpLevels.Red));
    }

    [Fact]
    public async Task Feeds_and_adhoc_submissions_persist_tlp_and_propagate_to_articles()
    {
        using var fixture = TempDatabase.Create();
        var db = fixture.Database;

        var feedsPage = new FeedsModel(db, null!) { PageContext = new() };
        feedsPage.Title = "Private ISAC";
        feedsPage.FeedUrl = "https://isac.example/rss.xml";
        feedsPage.IntervalHours = 6;
        feedsPage.DefaultTlp = TlpLevels.AmberStrict;
        Assert.IsType<RedirectToPageResult>(await feedsPage.OnPostAddAsync("direct", CancellationToken.None));

        var feedRow = db.Query("SELECT id,tlp FROM feeds WHERE title='Private ISAC'").Single();
        Assert.Equal(TlpLevels.AmberStrict, feedRow["tlp"]);
        var feedId = long.Parse(feedRow["id"]!);

        var rssXml = $"""
            <rss version="2.0"><channel><title>Private ISAC</title>
            <item><title>Restricted advisory</title><link>https://isac.example/adv-1</link><pubDate>{DateTimeOffset.UtcNow:R}</pubDate><description>Details</description></item>
            </channel></rss>
            """;
        var fetcher = new SafePublicFetcher(new StubHandler(_ => new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent(rssXml, Encoding.UTF8, "application/rss+xml") }));
        var reader = new FeedReader(fetcher, db, NullLogger<FeedReader>.Instance);
        Assert.Equal(1, await reader.RefreshAsync(feedId));

        var ingested = db.Query("SELECT tlp FROM articles WHERE feed_id=?", feedId).Single();
        Assert.Equal(TlpLevels.AmberStrict, ingested["tlp"]);

        // Ad-hoc submission with TLP:RED
        var inbox = new InboxModel(db, new AnalysisService(new HttpClient(), fetcher, db, new ConfigurationBuilder().Build(), NullLogger<AnalysisService>.Instance, new AiModelSettingsService(db, new ConfigurationBuilder().Build()), AiTestWiring.Runner(new StubHandler(_ => throw new InvalidOperationException()), db, new ConfigurationBuilder().Build())))
        {
            PageContext = new()
        };
        inbox.AdHocUrl = "https://isac.example/adhoc-red";
        inbox.AdHocTlp = TlpLevels.Red;
        Assert.IsType<RedirectToPageResult>(await inbox.OnPostAdHocAnalyze(CancellationToken.None));

        var adhoc = db.Query("SELECT id,tlp FROM articles WHERE url='https://isac.example/adhoc-red'").Single();
        Assert.Equal(TlpLevels.Red, adhoc["tlp"]);

        // Filter feeds by TLP
        feedsPage = new FeedsModel(db, null!) { Tlp = TlpLevels.AmberStrict };
        feedsPage.OnGet();
        Assert.Single(feedsPage.Feeds);

        // Update article TLP via InboxModel
        inbox.OnPostTlp(long.Parse(adhoc["id"]!), TlpLevels.Amber, null, null, null, null, null, null, false, null, null);
        Assert.Equal(TlpLevels.Amber, db.Query("SELECT tlp FROM articles WHERE id=?", long.Parse(adhoc["id"]!)).Single()["tlp"]);

        // GitHub repository feed TLP propagates to ingested advisories
        feedsPage.GitHubRepositoryUrl = "https://github.com/acme/private-advisories";
        feedsPage.DefaultTlp = TlpLevels.Red;
        Assert.IsType<RedirectToPageResult>(await feedsPage.OnPostAddGitHubRepositoryAsync("direct", CancellationToken.None));
        var ghFeedId = long.Parse(db.Query("SELECT id FROM feeds WHERE title='GitHub · acme/private-advisories'").Single()["id"]!);
        var ghJson = JsonSerializer.Serialize(new[]
        {
            new
            {
                ghsa_id = "GHSA-aaaa-bbbb-cccc",
                summary = "Private advisory",
                description = "Details",
                severity = "high",
                published_at = DateTimeOffset.UtcNow.ToString("O")
            }
        });
        var ghClient = new HttpClient(new StubHandler(_ => new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent(ghJson, Encoding.UTF8, "application/json") }));
        var ghReader = new FeedReader(fetcher, db, NullLogger<FeedReader>.Instance, new GitHubAdvisoryReader(ghClient));
        Assert.Equal(1, await ghReader.RefreshAsync(ghFeedId));
        var ghArticle = db.Query("SELECT tlp FROM articles WHERE feed_id=?", ghFeedId).Single();
        Assert.Equal(TlpLevels.Red, ghArticle["tlp"]);
    }

    [Fact]
    public async Task Restricted_article_is_held_before_any_cloud_ai_fetch_or_validator_http_request()
    {
        using var fixture = TempDatabase.Create();
        var db = fixture.Database;
        var config = new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?>
        {
            ["OpenAI:ApiKey"] = "sk-test"
        }).Build();
        new AiModelSettingsService(db, config).Save(new AiModelSettings("gpt-6-luna", "medium"));

        db.Execute("INSERT INTO articles(feed_title,title,url,summary,first_seen_utc,content_text,ai_status,tlp) VALUES('Private','Secret Report','https://example.org/secret','',?,'Secret content','pending',?)",
            DateTimeOffset.UtcNow.ToString("O"), TlpLevels.AmberStrict);

        var outboundRequests = 0;
        var cloudHandler = new StubHandler(_ => { Interlocked.Increment(ref outboundRequests); throw new InvalidOperationException("Cloud AI must not be called."); });
        var validatorHandler = new StubHandler(_ => { Interlocked.Increment(ref outboundRequests); throw new InvalidOperationException("KQL validator must not be called."); });
        var fetchHandler = new StubHandler(_ => { Interlocked.Increment(ref outboundRequests); throw new InvalidOperationException("External fetch must not be called."); });

        var runner = AiTestWiring.Runner(cloudHandler, db, config);
        var service = new AnalysisService(new HttpClient(validatorHandler), new SafePublicFetcher(fetchHandler), db, config, NullLogger<AnalysisService>.Instance, new AiModelSettingsService(db, config), runner);

        var completed = await service.AnalyzeOneAsync(1);
        Assert.False(completed);
        Assert.Equal(0, outboundRequests);

        var article = db.Query("SELECT ai_status,ai_error FROM articles WHERE id=1").Single();
        Assert.Equal("held", article["ai_status"]);
        Assert.Contains("TLP:AMBER+STRICT", article["ai_error"]);
        Assert.Contains("manual review", article["ai_error"], StringComparison.OrdinalIgnoreCase);

        // Direct defense-in-depth guardrail on AiStageRunner also blocks before HTTP construction
        await Assert.ThrowsAsync<TlpPolicyBlockedException>(() =>
            runner.RunAsync(new AiStageRequest("article-analysis", AiProviderIds.OpenAI, "gpt-6-luna", "low", "sys", "secret") { Tlp = TlpLevels.Red }, CancellationToken.None));
        Assert.Equal(0, outboundRequests);
    }

    [Fact]
    public async Task Restricted_article_routes_exclusively_to_local_model_without_search_or_external_kql_validator()
    {
        using var fixture = TempDatabase.Create();
        var db = fixture.Database;
        var config = new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?>
        {
            ["OpenAI:ApiKey"] = "sk-cloud",
            ["AI:Providers:Local:Endpoint"] = "http://127.0.0.1:11434/v1"
        }).Build();

        new AiModelSettingsService(db, config).Save(new AiModelSettings("gpt-6-luna", "medium"));
        new TlpPolicyService(db, config).Save(new TlpPolicySettings(
            AiBlockThreshold: TlpLevels.AmberStrict,
            KqlValidatorBlockThreshold: TlpLevels.AmberStrict,
            RouteRestrictedToLocalAi: true,
            LocalAiModel: "llama3.1:8b"));

        db.Execute("INSERT INTO articles(feed_title,title,url,summary,first_seen_utc,content_text,ai_status,tlp) VALUES('Private','Secret Report','https://example.org/restricted','',?,'Fixture restricted body with restricted-c2.example','pending',?)",
            DateTimeOffset.UtcNow.ToString("O"), TlpLevels.Red);

        var requests = new List<(Uri Uri, string Body)>();
        var handler = new StubHandler(req =>
        {
            var body = req.Content?.ReadAsStringAsync().GetAwaiter().GetResult() ?? "";
            lock (requests) requests.Add((req.RequestUri!, body));
            if (req.RequestUri!.Host != "127.0.0.1")
                throw new InvalidOperationException($"Unexpected non-local request to {req.RequestUri}");

            // Choose stage response from output queue
            var json = body.Contains("related_sources", StringComparison.Ordinal) || body.Contains("Review the supplied threat intelligence article text only", StringComparison.Ordinal)
                ? ResearchJson
                : body.Contains("Generate zero to three", StringComparison.Ordinal)
                    ? DetectionJson
                    : ArticleJson;
            return ChatCompletionJson("llama3.1:8b", json);
        });

        var kqlCalls = 0;
        var kqlHandler = new StubHandler(_ => { Interlocked.Increment(ref kqlCalls); throw new InvalidOperationException("External KQL validator must not be called."); });
        var fetchCalls = 0;
        var fetchHandler = new StubHandler(_ => { Interlocked.Increment(ref fetchCalls); throw new InvalidOperationException("External related source fetch must not run for TLP-restricted item."); });

        var runner = AiTestWiring.Runner(handler, db, config);
        var service = new AnalysisService(new HttpClient(kqlHandler), new SafePublicFetcher(fetchHandler), db, config, NullLogger<AnalysisService>.Instance, new AiModelSettingsService(db, config), runner);

        var completed = await service.AnalyzeOneAsync(1);
        Assert.True(completed, db.Query("SELECT ai_error FROM articles WHERE id=1").Single()["ai_error"]);
        Assert.Equal(0, kqlCalls);
        Assert.Equal(0, fetchCalls);
        Assert.Equal(3, requests.Count);
        Assert.All(requests, r =>
        {
            Assert.Equal("127.0.0.1", r.Uri.Host);
            Assert.EndsWith("/chat/completions", r.Uri.AbsolutePath);
            Assert.DoesNotContain("web_search", r.Body, StringComparison.OrdinalIgnoreCase);
            Assert.Contains("llama3.1:8b", r.Body, StringComparison.Ordinal);
        });

        var stageProviders = db.Query("SELECT stage_key,provider,requested_model FROM analysis_responses WHERE article_id=1");
        Assert.All(stageProviders, row =>
        {
            Assert.Equal(AiProviderIds.Local, row["provider"]);
            Assert.Equal("llama3.1:8b", row["requested_model"]);
        });

        var detection = db.Query("SELECT validation_state,validation_json FROM detections WHERE article_id=1").Single();
        Assert.Equal("blocked", detection["validation_state"]);
        Assert.Contains("TLP policy", detection["validation_json"]);

        var detectionsPage = new DetectionsModel(db) { ValidationState = "blocked", Tlp = TlpLevels.Red };
        detectionsPage.OnGet();
        var item = Assert.Single(detectionsPage.Items);
        Assert.Equal(TlpLevels.Red, item["article_tlp"]);
    }

    [Fact]
    public async Task Grouping_naming_and_ai_review_block_cloud_calls_for_restricted_articles()
    {
        using var fixture = TempDatabase.Create();
        var db = fixture.Database;
        var config = new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?> { ["OpenAI:ApiKey"] = "sk-cloud" }).Build();
        var settings = new AiModelSettingsService(db, config);
        settings.Save(new AiModelSettings("gpt-6-luna", "low"));
        ArticleGroupingAiSettings.Save(db, enabled: true, budget: 10);

        var now = DateTimeOffset.UtcNow.ToString("O");
        const string analysis = """{"campaigns":[],"vulnerabilities":[],"references":[{"source_id":"src_related_01","url":"https://vendor.example/advisories/2026-01","title":"Vendor Adv","kind":"related_report","inspection_status":"fetched","relevance":"r"}],"vendors":[{"name":"Acme","confidence":"high","basis":"source_reported","rationale":"r","evidence":[{"source_id":"src_article","locator":"p1","excerpt":"Acme incident details"}]}],"industries":[],"threat_actors":[],"products":[],"malware":[],"mitre_mappings":[],"targeted_countries":[]}""";
        db.Execute("INSERT INTO articles(feed_title,title,url,summary,published_utc,first_seen_utc,ai_status,evidence_verified,analysis_json,tlp) VALUES('F','CVE-2026-90001 Acme advisory','https://example.org/1','Summary 1',?,?,'analyzed',1,?,?)", now, now, analysis, TlpLevels.Red);
        db.Execute("INSERT INTO articles(feed_title,title,url,summary,published_utc,first_seen_utc,ai_status,evidence_verified,analysis_json,tlp) VALUES('F','CVE-2026-90001 Acme mitigation','https://example.org/2','Summary 2',?,?,'analyzed',1,?,?)", now, now, analysis, TlpLevels.Clear);
        db.Execute("INSERT INTO source_snapshots(article_id,source_id,content) VALUES(1,'src_article','Acme incident details')");
        db.Execute("INSERT INTO source_snapshots(article_id,source_id,content) VALUES(2,'src_article','Acme incident details')");

        var cloudCalls = 0;
        var handler = new StubHandler(_ => { Interlocked.Increment(ref cloudCalls); throw new InvalidOperationException("Cloud AI must not be called."); });
        var runner = AiTestWiring.Runner(handler, db, config);
        var grouping = new ArticleGroupingService(db);
        var candidates = grouping.Reconcile();

        var named = await new AiArticleGroupNameGenerator(runner, settings, grouping, NullLogger<AiArticleGroupNameGenerator>.Instance).EnsureNamesAsync(candidates, CancellationToken.None);
        Assert.All(named, g => Assert.Null(g.GeneratedLabel));

        var rows = db.Query($"SELECT {ArticleGroupingService.ArticleColumns} FROM articles");
        var reviewer = new ArticleGroupingAiReviewer(db, runner, NullLogger<ArticleGroupingAiReviewer>.Instance, settings);
        var accepted = await reviewer.ReviewCandidatesAsync(rows, candidates.Where(x => x.Type == "topic").ToArray(), CancellationToken.None);
        Assert.Equal(0, accepted);
        Assert.Equal(0, cloudCalls);
    }

    [Fact]
    public async Task Briefings_rss_and_api_iocs_enforce_tlp_exclusions_and_preserve_unrestricted_items()
    {
        using var fixture = TempDatabase.Create();
        var db = fixture.Database;
        var config = new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?> { ["OpenAI:ApiKey"] = "sk-cloud" }).Build();
        new AiModelSettingsService(db, config).Save(new AiModelSettings("gpt-6-luna", "low"));
        db.Execute("INSERT INTO briefing_follows(kind,name,is_enabled,is_custom) VALUES('vendor','Acme',1,0)");

        var now = DateTimeOffset.UtcNow;
        var clearAnalysis = """{"summary":{"overview":"Public Acme report"},"vendors":[{"name":"Acme"}],"industries":[],"products":[],"iocs":[{"type":"domain","value":"public-bad.example","role":"malicious","context":"c","confidence":"high","basis":"source_reported"}]}""";
        var redAnalysis = """{"summary":{"overview":"Confidential Acme report"},"vendors":[{"name":"Acme"}],"industries":[],"products":[],"iocs":[{"type":"domain","value":"secret-bad.example","role":"malicious","context":"c","confidence":"high","basis":"source_reported"}]}""";

        db.Execute("INSERT INTO articles(feed_title,title,url,summary,published_utc,first_seen_utc,ai_status,evidence_verified,analysis_json,tlp) VALUES('Public','Public Acme Advisory','https://example.org/pub','Pub',?,?,'analyzed',1,?,?)",
            now.AddHours(-2).ToString("O"), now.AddHours(-2).ToString("O"), clearAnalysis, TlpLevels.Clear);
        db.Execute("INSERT INTO articles(feed_title,title,url,summary,published_utc,first_seen_utc,ai_status,evidence_verified,analysis_json,tlp) VALUES('Private','Secret Acme Incident','https://example.org/sec','Sec',?,?,'analyzed',1,?,?)",
            now.AddHours(-1).ToString("O"), now.AddHours(-1).ToString("O"), redAnalysis, TlpLevels.Red);
        IocIndex.Approve(db, 1, "domain", "public-bad.example");
        IocIndex.Approve(db, 2, "domain", "secret-bad.example");

        // Cloud briefing generation excludes TLP:RED article from cloud prompt & briefing
        var promptPayloads = new List<string>();
        var cloudHandler = new StubHandler(req =>
        {
            var body = req.Content?.ReadAsStringAsync().GetAwaiter().GetResult() ?? "";
            lock (promptPayloads) promptPayloads.Add(body);
            return OpenAiResponsesJson(JsonSerializer.Serialize(new { title = "Daily Briefing", executive_summary = "Summary", detection_summary = "None", ioc_summary = "1 malicious domain" }));
        });
        var runner = AiTestWiring.Runner(cloudHandler, db, config);
        var aiSettings = new AiModelSettingsService(db, config);
        var writer = new AiBriefingWriter(runner, config, aiSettings, NullLogger<AiBriefingWriter>.Instance);
        var briefingService = new BriefingService(db, writer, null, new TlpPolicyService(db, config), aiSettings, runner.Providers);

        var count = await briefingService.GenerateAsync(now);
        Assert.Equal(1, count);
        var sentPayload = Assert.Single(promptPayloads);
        Assert.Contains("Public Acme Advisory", sentPayload);
        Assert.DoesNotContain("Secret Acme Incident", sentPayload);

        // Even if a briefing snapshot contains a TLP:RED article (e.g., generated via local model or escalated afterwards), RSS excludes it
        var rssBeforeEscalation = briefingService.ReadRss("https://aggro.example");
        Assert.Contains("public-bad[.]example", rssBeforeEscalation);
        Assert.DoesNotContain("secret-bad[.]example", rssBeforeEscalation);

        // Escalate article 1 to TLP:AMBER+STRICT after briefing creation: RSS immediately omits the entire item!
        db.Execute("UPDATE articles SET tlp=? WHERE id=1", TlpLevels.AmberStrict);
        var rssAfterEscalation = briefingService.ReadRss("https://aggro.example");
        Assert.DoesNotContain("Public Acme Advisory", rssAfterEscalation);
        Assert.DoesNotContain("public-bad[.]example", rssAfterEscalation);
        Assert.DoesNotContain("<item>", rssAfterEscalation);

        // /api/iocs filtering via IocIndex.Read respects excludeAtOrAboveTlp while UI (IocsModel) still shows and filters by TLP
        db.Execute("UPDATE articles SET tlp=? WHERE id=1", TlpLevels.Clear);
        var apiItems = IocIndex.Read(db, days: 30, includeUnapproved: true, excludeAtOrAboveTlp: TlpLevels.AmberStrict);
        Assert.Single(apiItems);
        Assert.Equal("public-bad.example", apiItems[0].Value);

        var iocsPage = new IocsModel(db) { Days = 30 };
        iocsPage.OnGet();
        Assert.Equal(2, iocsPage.Records.Count);
        Assert.Contains(iocsPage.Records, r => r.Value == "secret-bad.example" && r.ArticleTlp == TlpLevels.Red);

        // CSV exclusion option
        new TlpPolicyService(db, config).Save(new TlpPolicySettings(ExcludeRestrictedFromCsv: true));
        var csvResult = Assert.IsType<FileContentResult>(iocsPage.OnGetCsv());
        var csvText = Encoding.UTF8.GetString(csvResult.FileContents);
        Assert.Contains("public-bad.example", csvText);
        Assert.DoesNotContain("secret-bad.example", csvText);
    }

    [Fact]
    public void ReadRss_handles_duplicate_or_zero_snapshot_article_ids()
    {
        using var fixture = TempDatabase.Create();
        var db = fixture.Database;
        var now = DateTimeOffset.UtcNow;
        db.Execute("INSERT INTO articles(feed_title,title,url,summary,published_utc,first_seen_utc,ai_status,evidence_verified,analysis_json,tlp) VALUES('Public','Public Item','https://example.org/p','Pub',?,?,'analyzed',1,?,?)",
            now.AddHours(-1).ToString("O"), now.AddHours(-1).ToString("O"), """{"iocs":[]}""", TlpLevels.Clear);

        var snapshotJson = JsonSerializer.Serialize(new[]
        {
            new BriefingArticle(1, "Public Item", "https://example.org/p", now.ToString("O"), "", "", "", "", "", "", [], [], [], "", null, TlpLevels.Clear),
            new BriefingArticle(1, "Duplicate Entry", "https://example.org/p", now.ToString("O"), "", "", "", "", "", "", [], [], [], "", null, TlpLevels.Red),
            new BriefingArticle(0, "Legacy Zero Id Entry", "https://example.org/legacy", now.ToString("O"), "", "", "", "", "", "", [], [], [], "", null, TlpLevels.Clear)
        });
        db.Execute("INSERT INTO briefings(window_start_utc,window_end_utc,created_utc,title,executive_summary,detection_summary,ioc_summary,article_ids_json,article_snapshot_json,markdown) VALUES(?,?,?,?,?,?,?,?,?,?)",
            now.AddDays(-1).ToString("O"), now.ToString("O"), now.ToString("O"), "Briefing Duplicate Guard", "Exec", "Det", "Ioc", """["1"]""", snapshotJson, "# Test");

        var briefingService = new BriefingService(db, new FakeWriter(), null, new TlpPolicyService(db));
        var rss = briefingService.ReadRss("https://aggro.example");
        // Max TLP across duplicate entries for id=1 is TLP:RED -> excluded, legacy id=0 remains visible without ArgumentException
        Assert.Contains("Legacy Zero Id Entry", rss);
        Assert.DoesNotContain("Public Item", rss);
        Assert.DoesNotContain("Duplicate Entry", rss);
    }

    [Fact]
    public async Task Notifications_are_blocked_for_restricted_tlp_articles()
    {
        using var fixture = TempDatabase.Create();
        var db = fixture.Database;
        var config = new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?>
        {
            ["Notifications:Channels:0:Id"] = "soc-hook",
            ["Notifications:Channels:0:Name"] = "SOC Hook",
            ["Notifications:Channels:0:Type"] = "webhook",
            ["Notifications:Channels:0:Url"] = "https://hooks.example.org/notify",
            ["Notifications:Channels:0:Triggers"] = "time_critical"
        }).Build();

        var sentCount = 0;
        var fetcher = new SafePublicFetcher(new StubHandler(_ => { Interlocked.Increment(ref sentCount); return new HttpResponseMessage(HttpStatusCode.OK); }));
        var notifications = new NotificationService(db, new NotificationSettingsService(db, config), fetcher, NullLogger<NotificationService>.Instance);

        db.Execute("INSERT INTO articles(feed_title,title,url,summary,first_seen_utc,ai_status,category,analysis_json,tlp) VALUES('Private','Secret Critical','https://example.org/crit','S',?,'analyzed','Time-Critical Threat','{\"summary\":{\"overview\":\"O\"},\"iocs\":[]}',?)",
            DateTimeOffset.UtcNow.ToString("O"), TlpLevels.Red);

        Assert.Equal(0, notifications.EvaluateArticle(1));
        Assert.Equal(0, await notifications.ProcessPendingAsync(CancellationToken.None));
        Assert.Equal(0, sentCount);
    }

    [Fact]
    public void Settings_tlp_policy_persists_and_blocks_invalid_local_model_id()
    {
        using var fixture = TempDatabase.Create();
        var db = fixture.Database;
        var config = new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?>
        {
            ["OpenAI:ApiKey"] = "sk-test",
            ["AI:Providers:Local:Endpoint"] = "http://127.0.0.1:11434/v1"
        }).Build();
        var registry = AiTestWiring.Registry(new StubHandler(_ => throw new InvalidOperationException()), config);
        var page = new SettingsModel(db, new AiModelSettingsService(db, config), registry, new BriefingService(db, new FakeWriter()), configuration: config) { PageContext = new() };

        page.TlpAiThresholdInput = TlpLevels.Amber;
        page.TlpKqlThresholdInput = TlpLevels.AmberStrict;
        page.TlpExportThresholdInput = TlpLevels.Red;
        page.TlpExcludeRssInput = true;
        page.TlpExcludeApiInput = true;
        page.TlpExcludeCsvInput = true;
        page.TlpBlockNotificationsInput = true;
        page.TlpRouteLocalInput = true;
        page.TlpLocalModelInput = "qwen2.5:14b";
        page.TlpLocalEffortInput = "low";

        Assert.IsType<RedirectToPageResult>(page.OnPostSaveTlpPolicy());
        page.OnGet();
        Assert.True(page.LocalProviderConfigured);
        Assert.Equal(TlpLevels.Amber, page.CurrentTlpPolicy.AiBlockThreshold);
        Assert.Equal("qwen2.5:14b", page.CurrentTlpPolicy.LocalAiModel);
        Assert.True(page.CurrentTlpPolicy.ExcludeRestrictedFromCsv);
    }

    private static HttpResponseMessage OpenAiResponsesJson(string text) =>
        new(HttpStatusCode.OK)
        {
            Content = new StringContent(JsonSerializer.Serialize(new
            {
                id = "resp_fixture",
                status = "completed",
                model = "gpt-6-luna",
                output = new[] { new { type = "message", role = "assistant", content = new[] { new { type = "output_text", text } } } }
            }), Encoding.UTF8, "application/json")
        };

    private static HttpResponseMessage ChatCompletionJson(string model, string text) =>
        new(HttpStatusCode.OK)
        {
            Content = new StringContent(JsonSerializer.Serialize(new
            {
                id = "chatcmpl_local",
                @object = "chat.completion",
                created = 1765000000,
                model,
                choices = new[] { new { index = 0, message = new { role = "assistant", content = text }, finish_reason = "stop" } },
                usage = new { prompt_tokens = 120, completion_tokens = 60, total_tokens = 180 }
            }), Encoding.UTF8, "application/json")
        };

    private sealed class StubHandler(Func<HttpRequestMessage, HttpResponseMessage> handler) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
            Task.FromResult(handler(request));
    }

    private sealed class FakeWriter : IBriefingWriter
    {
        public Task<BriefingDraft> WriteAsync(string prompt, IReadOnlyList<BriefingArticle> articles, IReadOnlyList<Dictionary<string, string?>> detections, CancellationToken ct) =>
            throw new NotSupportedException();
    }

    private sealed class TempDatabase : IDisposable
    {
        private readonly string _directory;
        public AppDatabase Database { get; }

        private TempDatabase(string directory, AppDatabase database)
        {
            _directory = directory;
            Database = database;
        }

        public static TempDatabase Create()
        {
            var directory = Path.Combine(Path.GetTempPath(), "ThreatIntelAggro.TlpTests", Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(directory);
            var env = WebApplication.CreateBuilder(new WebApplicationOptions { ContentRootPath = directory }).Environment;
            var db = new AppDatabase(env, directory);
            db.Initialize();
            return new TempDatabase(directory, db);
        }

        public void Dispose()
        {
            Database.Dispose();
            if (Directory.Exists(_directory)) Directory.Delete(_directory, recursive: true);
        }
    }
}
