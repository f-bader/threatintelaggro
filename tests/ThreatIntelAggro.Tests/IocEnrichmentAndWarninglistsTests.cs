using System.Net;
using System.Text;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Logging.Abstractions;
using ThreatIntelAggro;
using ThreatIntelAggro.Pages;
using Xunit;

namespace ThreatIntelAggro.Tests;

[Collection("Database checks")]
public sealed class IocEnrichmentAndWarninglistsTests
{
    [Fact]
    public void Misp_warninglist_parser_handles_cidr_hostname_and_metadata()
    {
        const string json = """
            {
              "name": "List of RFC 1918 CIDR blocks",
              "description": "Private network CIDR blocks",
              "type": "cidr",
              "version": 20220705,
              "list": ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "10.0.0.0/8", ""]
            }
            """;
        var parsed = MispWarninglistStore.ParseListJson(json);
        Assert.Equal("List of RFC 1918 CIDR blocks", parsed.Name);
        Assert.Equal("cidr", parsed.MatchingType);
        Assert.Equal("20220705", parsed.Version);
        Assert.Equal(3, parsed.Entries.Length);
        Assert.Contains("10.0.0.0/8", parsed.Entries);
    }

    [Fact]
    public void Misp_warninglists_exclude_and_warn_modes_affect_matcher_ui_csv_and_cache_version()
    {
        using var fixture = TempFixture.Create();
        var db = fixture.Database;
        var cache = new IocCountCache(db);
        var now = DateTimeOffset.UtcNow;

        db.Execute("INSERT INTO articles(feed_title,title,url,summary,published_utc,first_seen_utc,ai_status,analysis_json,evidence_verified,tlp) VALUES(?,?,?,?,?,?,?,?,1,?)",
            "Feed", "Infra & Threat", "https://example.test/post-1", "Summary", now.ToString("O"), now.ToString("O"), "analyzed",
            """
            {
              "iocs":[
                {"type":"ipv4","value":"10.20.30.40","normalized_value":"10.20.30.40","role":"suspicious","context":"Internal IP","confidence":"medium","basis":"source_reported"},
                {"type":"ipv4","value":"104.16.132.229","normalized_value":"104.16.132.229","role":"malicious","context":"Cloudflare edge","confidence":"high","basis":"source_reported"},
                {"type":"domain","value":"evil-c2.example","normalized_value":"evil-c2.example","role":"malicious","context":"C2 domain","confidence":"high","basis":"source_reported"}
              ],
              "vendors":[{"name":"Acme"}],
              "industries":[{"name":"Finance"}],
              "mitre_mappings":[]
            }
            """,
            TlpLevels.Clear);

        var articleId = long.Parse(db.Query("SELECT id FROM articles LIMIT 1").Single()["id"]!);
        IocIndex.Approve(db, articleId, "ipv4", "10.20.30.40");
        IocIndex.Approve(db, articleId, "ipv4", "104.16.132.229");
        IocIndex.Approve(db, articleId, "domain", "evil-c2.example");

        Assert.Equal(3, cache.GetCount());
        var initialVersion = db.IocVersion;

        MispWarninglistStore.UpsertDownloadedList(db, "rfc1918",
            new ParsedMispWarninglist("RFC 1918", "Private IPs", "cidr", "1", ["10.0.0.0/8"]), now);
        MispWarninglistStore.UpsertDownloadedList(db, "cloudflare",
            new ParsedMispWarninglist("Cloudflare", "Cloudflare CIDRs", "cidr", "1", ["104.16.0.0/13"]), now);
        MispWarninglistStore.SaveSettings(db, [
            ("rfc1918", MispWarninglistModes.Exclude, false),
            ("cloudflare", MispWarninglistModes.Warn, true)
        ]);

        Assert.True(db.IocVersion > initialVersion);
        // RFC1918 is excluded everywhere (2 remain visible in UI)
        Assert.Equal(2, cache.GetCount());

        var uiItems = IocIndex.Read(db, days: 30, includeUnapproved: true, includeNonActionable: true, includeEnrichment: true);
        Assert.Equal(2, uiItems.Count);
        var cf = Assert.Single(uiItems, x => x.Value == "104.16.132.229");
        var hit = Assert.Single(cf.Warninglists!);
        Assert.Equal("cloudflare", hit.ListId);
        Assert.True(hit.ExcludeFromExports);

        // API query excludes warn-mode lists with ExcludeFromExports=true
        var apiItems = IocIndex.Read(db, days: 30, includeEnrichment: true, excludeWarninglistExportBlocks: true);
        var apiOnly = Assert.Single(apiItems);
        Assert.Equal("evil-c2.example", apiOnly.Value);

        // CSV export excludes Cloudflare hit while UI model still displays it
        var iocsPage = new IocsModel(db) { Days = 30 };
        var csvResult = Assert.IsType<FileContentResult>(iocsPage.OnGetCsv());
        var csvText = Encoding.UTF8.GetString(csvResult.FileContents);
        Assert.Contains("evil-c2.example", csvText);
        Assert.DoesNotContain("104.16.132.229", csvText);
        Assert.DoesNotContain("10.20.30.40", csvText);
        Assert.Contains(iocsPage.Records, x => x.Value == "104.16.132.229");
    }

    [Fact]
    public async Task Misp_warninglist_updater_refreshes_enabled_lists_and_isolates_failures()
    {
        using var fixture = TempFixture.Create();
        var db = fixture.Database;
        MispWarninglistStore.SaveSettings(db, [
            ("rfc1918", MispWarninglistModes.Exclude, false),
            ("cloudflare", MispWarninglistModes.Warn, false),
            ("fastly", MispWarninglistModes.Off, false)
        ]);

        var requests = new List<string>();
        var handler = new StubHttpMessageHandler(req =>
        {
            var url = req.RequestUri!.ToString();
            requests.Add(url);
            if (url.Contains("/rfc1918/"))
            {
                return new HttpResponseMessage(HttpStatusCode.OK)
                {
                    Content = new StringContent("""{"name":"RFC 1918","description":"Private","type":"cidr","version":20260101,"list":["10.0.0.0/8","192.168.0.0/16"]}""", Encoding.UTF8, "application/json")
                };
            }
            return new HttpResponseMessage(HttpStatusCode.InternalServerError);
        });

        var config = new ConfigurationBuilder()
            .AddInMemoryCollection(new Dictionary<string, string?> { ["MispWarninglists:BaseUrl"] = "https://mock.misp.local/lists" })
            .Build();
        var refresher = new MispWarninglistRefreshService(db, new SingleClientFactory(new HttpClient(handler)), config, NullLogger<MispWarninglistRefreshService>.Instance);
        var updater = new MispWarninglistUpdater(refresher);

        var (updated, failed) = await updater.RefreshDueListsAsync(force: false, CancellationToken.None);
        Assert.Equal(1, updated);
        Assert.Equal(1, failed);
        Assert.DoesNotContain(requests, r => r.Contains("/fastly/"));

        var states = MispWarninglistStore.ReadAllStates(db).ToDictionary(x => x.ListId);
        Assert.Equal(2, states["rfc1918"].EntryCount);
        Assert.Equal("", states["rfc1918"].LastError);
        Assert.False(string.IsNullOrWhiteSpace(states["cloudflare"].LastError));

        // Subsequent non-forced call in the same UTC day skips already-refreshed rfc1918
        requests.Clear();
        await updater.RefreshDueListsAsync(force: false, CancellationToken.None);
        Assert.DoesNotContain(requests, r => r.Contains("/rfc1918/"));
        Assert.Contains(requests, r => r.Contains("/cloudflare/"));
    }

    [Fact]
    public void Provider_response_parsers_normalize_verdicts_sightings_and_not_found()
    {
        var vtMal = VirusTotalEnrichmentProvider.ParseResponse(
            """{"data":{"attributes":{"last_analysis_stats":{"malicious":8,"suspicious":2,"harmless":60,"undetected":10},"tags":["c2","botnet"]}}}""",
            "https://vt.example/1");
        Assert.Equal(IocEnrichmentVerdicts.Malicious, vtMal.Verdict);
        Assert.Equal(8, vtMal.MaliciousCount);
        Assert.Equal(2, vtMal.SuspiciousCount);
        Assert.Contains("c2", vtMal.Tags);

        var vtClean = VirusTotalEnrichmentProvider.ParseResponse(
            """{"data":{"attributes":{"last_analysis_stats":{"malicious":0,"suspicious":0,"harmless":70,"undetected":5},"tags":[]}}}""",
            "https://vt.example/2");
        Assert.Equal(IocEnrichmentVerdicts.Benign, vtClean.Verdict);

        var abuse = AbuseIpDbEnrichmentProvider.ParseResponse(
            """{"data":{"abuseConfidenceScore":88,"totalReports":42,"isWhitelisted":false,"countryCode":"NL","isp":"HostCo"}}""",
            "https://abuse.example/1");
        Assert.Equal(IocEnrichmentVerdicts.Malicious, abuse.Verdict);
        Assert.Equal(88, abuse.ConfidenceScore);
        Assert.Equal(42, abuse.SightingsCount);

        var gnRiot = GreyNoiseEnrichmentProvider.ParseResponse(
            """{"ip":"8.8.8.8","noise":false,"riot":true,"classification":"benign","name":"Google Public DNS","link":"https://viz.greynoise.io/ip/8.8.8.8"}""",
            "https://gn.example/8.8.8.8");
        Assert.Equal(IocEnrichmentVerdicts.Benign, gnRiot.Verdict);
        Assert.Contains("riot", gnRiot.Tags);

        var gnNoise = GreyNoiseEnrichmentProvider.ParseResponse(
            """{"ip":"198.51.100.9","noise":true,"riot":false,"classification":"unknown"}""",
            "https://gn.example/198.51.100.9");
        Assert.Equal(IocEnrichmentVerdicts.Suspicious, gnNoise.Verdict);

        var uhHit = UrlhausEnrichmentProvider.ParseResponse(
            """{"query_status":"ok","url_status":"online","threat":"malware_download","tags":["elf","mirai"],"url_count":3,"urlhaus_reference":"https://urlhaus.abuse.ch/url/123/"}""",
            "https://urlhaus.example");
        Assert.Equal(IocEnrichmentVerdicts.Malicious, uhHit.Verdict);
        Assert.Equal(3, uhHit.SightingsCount);

        var uhNone = UrlhausEnrichmentProvider.ParseResponse("""{"query_status":"no_results"}""", "https://urlhaus.example");
        Assert.Equal(IocEnrichmentVerdicts.NotFound, uhNone.Verdict);

        var tfHit = ThreatFoxEnrichmentProvider.ParseResponse(
            """{"query_status":"ok","data":[{"id":"991","confidence_level":90,"malware_printable":"Cobalt Strike","threat_type":"botnet_cc","tags":["c2"]}]}""",
            "https://tf.example");
        Assert.Equal(IocEnrichmentVerdicts.Malicious, tfHit.Verdict);
        Assert.Equal(90, tfHit.ConfidenceScore);
        Assert.Contains("Cobalt Strike", tfHit.Summary);

        var tfNone = ThreatFoxEnrichmentProvider.ParseResponse("""{"query_status":"no_result"}""", "https://tf.example");
        Assert.Equal(IocEnrichmentVerdicts.NotFound, tfNone.Verdict);
    }

    [Fact]
    public async Task Enrichment_service_caches_results_enforces_tlp_and_quotas_and_preserves_provenance()
    {
        using var fixture = TempFixture.Create();
        var db = fixture.Database;
        var now = DateTimeOffset.UtcNow;

        db.Execute("INSERT INTO articles(feed_title,title,url,summary,published_utc,first_seen_utc,ai_status,analysis_json,evidence_verified,tlp) VALUES(?,?,?,?,?,?,?,?,1,?)",
            "Public", "Clear article", "https://example.test/clear", "Summary", now.ToString("O"), now.ToString("O"), "analyzed",
            """{"iocs":[{"type":"ipv4","value":"198[.]51[.]100[.]10","normalized_value":"198.51.100.10","role":"suspicious","context":"Scanner","confidence":"medium","basis":"source_reported"}]}""",
            TlpLevels.Clear);
        db.Execute("INSERT INTO articles(feed_title,title,url,summary,published_utc,first_seen_utc,ai_status,analysis_json,evidence_verified,tlp) VALUES(?,?,?,?,?,?,?,?,1,?)",
            "Private", "Restricted article", "https://example.test/red", "Summary", now.ToString("O"), now.ToString("O"), "analyzed",
            """{"iocs":[{"type":"ipv4","value":"203.0.113.55","normalized_value":"203.0.113.55","role":"suspicious","context":"Private C2","confidence":"high","basis":"source_reported"}]}""",
            TlpLevels.AmberStrict);

        var callCount = 0;
        var handler = new StubHttpMessageHandler(req =>
        {
            callCount++;
            var uri = req.RequestUri!.ToString();
            if (uri.Contains("mock.vt.local"))
            {
                return new HttpResponseMessage(HttpStatusCode.OK)
                {
                    Content = new StringContent("""{"data":{"attributes":{"last_analysis_stats":{"malicious":12,"suspicious":1,"harmless":50,"undetected":4},"tags":["malware"]}}}""", Encoding.UTF8, "application/json")
                };
            }
            if (uri.Contains("mock.abuse.local"))
            {
                return new HttpResponseMessage(HttpStatusCode.TooManyRequests)
                {
                    Content = new StringContent("rate limit", Encoding.UTF8, "text/plain")
                };
            }
            return new HttpResponseMessage(HttpStatusCode.NotFound);
        });

        var config = new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?>
        {
            ["IocEnrichment:VirusTotal:ApiKey"] = "vt-test-key",
            ["IocEnrichment:VirusTotal:BaseUrl"] = "https://mock.vt.local/v3",
            ["IocEnrichment:VirusTotal:RequestsPerMinute"] = "10",
            ["IocEnrichment:VirusTotal:DailyQuota"] = "50",
            ["IocEnrichment:AbuseIpDb:ApiKey"] = "abuse-test-key",
            ["IocEnrichment:AbuseIpDb:BaseUrl"] = "https://mock.abuse.local/v2",
            ["IocEnrichment:GreyNoise:ApiKey"] = "gn-test-key",
            ["IocEnrichment:GreyNoise:BaseUrl"] = "https://mock.gn.local/v3/community"
        }).Build();

        var tlpPolicy = new TlpPolicyService(db, config);
        var service = new IocEnrichmentService(db, new SingleClientFactory(new HttpClient(handler)), config, tlpPolicy, NullLogger<IocEnrichmentService>.Instance);

        // TLP:AMBER+STRICT target is blocked from outbound calls
        var blockedOutcome = await service.EnrichIndicatorAsync(new IocEnrichmentTarget("ipv4", "203.0.113.55", "203.0.113.55", TlpLevels.AmberStrict), false, CancellationToken.None);
        Assert.Equal(1, blockedOutcome.SkippedTlp);
        Assert.Equal(0, callCount);

        // TLP:CLEAR target hits VT (malicious), AbuseIPDB (429 error cached transiently), GreyNoise (404 -> not_found)
        var outcome = await service.EnrichIndicatorAsync(new IocEnrichmentTarget("ipv4", "198[.]51[.]100[.]10", "198.51.100.10", TlpLevels.Clear), false, CancellationToken.None);
        Assert.Equal(2, outcome.LookedUp); // VT + GN
        Assert.Equal(1, outcome.Errors); // AbuseIPDB 429
        Assert.Equal(3, callCount);

        // Second non-forced lookup serves from SQLite cache without outbound HTTP calls
        var secondOutcome = await service.EnrichIndicatorAsync(new IocEnrichmentTarget("ip", "198.51.100.10", null, TlpLevels.Clear), false, CancellationToken.None);
        Assert.Equal(3, secondOutcome.CacheHits);
        Assert.Equal(3, callCount);

        // Verify provenance separation: source-reported role remains 'suspicious' even though VT says 'malicious'
        var records = IocIndex.Read(db, days: 30, includeUnapproved: true, includeNonActionable: true, includeEnrichment: true);
        var clearIoc = Assert.Single(records, x => x.Value == "198[.]51[.]100[.]10");
        Assert.Equal("suspicious", clearIoc.Role);
        Assert.Null(clearIoc.OriginalRole);
        Assert.False(clearIoc.Approved);
        Assert.Equal(3, clearIoc.Enrichment!.Length);
        Assert.Contains(clearIoc.Enrichment, e => e.Provider == IocEnrichmentProviderIds.VirusTotal && e.Verdict == IocEnrichmentVerdicts.Malicious);
        Assert.Contains(clearIoc.Enrichment, e => e.Provider == IocEnrichmentProviderIds.AbuseIpDb && e.Verdict == IocEnrichmentVerdicts.Error);
        Assert.Contains(clearIoc.Enrichment, e => e.Provider == IocEnrichmentProviderIds.GreyNoise && e.Verdict == IocEnrichmentVerdicts.NotFound);

        // Force refresh makes outbound calls again
        var refreshed = await service.EnrichIndicatorAsync(new IocEnrichmentTarget("ipv4", "198.51.100.10", "198.51.100.10", TlpLevels.Clear), true, CancellationToken.None);
        Assert.Equal(2, refreshed.LookedUp);
        Assert.Equal(1, refreshed.Errors);
        Assert.Equal(6, callCount);
    }

    [Fact]
    public async Task Rate_limit_and_background_auto_enrichment_worker_respect_quotas_and_settings()
    {
        using var fixture = TempFixture.Create();
        var db = fixture.Database;
        var now = DateTimeOffset.UtcNow;

        db.Execute("INSERT INTO articles(feed_title,title,url,summary,published_utc,first_seen_utc,ai_status,analysis_json,evidence_verified,tlp) VALUES(?,?,?,?,?,?,?,?,1,?)",
            "Feed", "Mixed IOCs", "https://example.test/mixed", "Summary", now.ToString("O"), now.ToString("O"), "analyzed",
            """
            {
              "iocs":[
                {"type":"domain","value":"suspicious-host.example","normalized_value":"suspicious-host.example","role":"suspicious","context":"Suspicious","confidence":"medium","basis":"source_reported"},
                {"type":"domain","value":"context-host.example","normalized_value":"context-host.example","role":"context","context":"Context","confidence":"low","basis":"source_reported"},
                {"type":"domain","value":"already-malicious.example","normalized_value":"already-malicious.example","role":"malicious","context":"Malicious","confidence":"high","basis":"source_reported"}
              ]
            }
            """,
            TlpLevels.Clear);

        var queriedTerms = new List<string>();
        var handler = new StubHttpMessageHandler(req =>
        {
            var body = req.Content?.ReadAsStringAsync().GetAwaiter().GetResult() ?? "";
            queriedTerms.Add(body);
            return new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent("""{"query_status":"no_result"}""", Encoding.UTF8, "application/json")
            };
        });

        var config = new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?>
        {
            ["IocEnrichment:ThreatFox:AuthKey"] = "tf-key",
            ["IocEnrichment:ThreatFox:BaseUrl"] = "https://mock.tf.local/v1/",
            ["IocEnrichment:ThreatFox:RequestsPerMinute"] = "1",
            ["IocEnrichment:ThreatFox:DailyQuota"] = "5"
        }).Build();

        var tlpPolicy = new TlpPolicyService(db, config);
        var service = new IocEnrichmentService(db, new SingleClientFactory(new HttpClient(handler)), config, tlpPolicy, NullLogger<IocEnrichmentService>.Instance);
        var worker = new IocEnrichmentWorker(db, service, tlpPolicy, NullLogger<IocEnrichmentWorker>.Instance);

        // Off by default
        await worker.RunCycleAsync(CancellationToken.None);
        Assert.Empty(queriedTerms);

        // Enable auto-enrichment: RPM=1 allows 1st candidate, defers 2nd, skips already-malicious
        IocEnrichmentStore.SetAutoEnrichmentEnabled(db, true);
        await worker.RunCycleAsync(CancellationToken.None);
        Assert.Single(queriedTerms);
        Assert.DoesNotContain(queriedTerms, q => q.Contains("already-malicious.example"));
    }

    [Fact]
    public async Task Settings_and_iocs_pages_persist_warninglists_enrichment_and_bulk_enrich()
    {
        using var fixture = TempFixture.Create();
        var db = fixture.Database;
        var now = DateTimeOffset.UtcNow;

        db.Execute("INSERT INTO articles(feed_title,title,url,summary,published_utc,first_seen_utc,ai_status,analysis_json,evidence_verified,tlp) VALUES(?,?,?,?,?,?,?,?,1,?)",
            "Feed", "Test post", "https://example.test/ui", "Summary", now.ToString("O"), now.ToString("O"), "analyzed",
            """{"iocs":[{"type":"domain","value":"probe.example","normalized_value":"probe.example","role":"suspicious","context":"Probe","confidence":"medium","basis":"source_reported"}]}""",
            TlpLevels.Clear);

        var handler = new StubHttpMessageHandler(_ => new HttpResponseMessage(HttpStatusCode.OK)
        {
            Content = new StringContent("""{"query_status":"ok","data":[{"id":"42","confidence_level":85,"malware_printable":"AsyncRAT","threat_type":"c2"}]}""", Encoding.UTF8, "application/json")
        });
        var config = new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?>
        {
            ["IocEnrichment:ThreatFox:AuthKey"] = "tf-key",
            ["IocEnrichment:ThreatFox:BaseUrl"] = "https://mock.tf.local/v1/"
        }).Build();

        var tlpPolicy = new TlpPolicyService(db, config);
        var enrichmentService = new IocEnrichmentService(db, new SingleClientFactory(new HttpClient(handler)), config, tlpPolicy, NullLogger<IocEnrichmentService>.Instance);

        var settings = new SettingsModel(
            db,
            new AiModelSettingsService(db, config),
            new AiProviderRegistry(config, new SingleClientFactory(new HttpClient(handler))),
            new BriefingService(db, new StubBriefingWriter()),
            configuration: config,
            tlpPolicyService: tlpPolicy,
            iocEnrichmentService: enrichmentService)
        {
            PageContext = new()
        };

        settings.OnGet();
        Assert.Equal(MispWarninglistCatalog.Curated.Count, settings.MispWarninglists.Count);
        Assert.Equal(5, settings.IocEnrichmentProviders.Count);

        settings.OnPostSaveMispWarninglists(["rfc1918", "cloudflare"], ["exclude", "warn"], ["cloudflare"]);
        var savedStates = MispWarninglistStore.ReadAllStates(db).ToDictionary(x => x.ListId);
        Assert.Equal(MispWarninglistModes.Exclude, savedStates["rfc1918"].Mode);
        Assert.Equal(MispWarninglistModes.Warn, savedStates["cloudflare"].Mode);
        Assert.True(savedStates["cloudflare"].ExcludeFromExports);

        settings.AutoEnrichIocsEnabledInput = true;
        settings.OnPostSaveIocEnrichment(["threatfox"], ["threatfox"]);
        Assert.True(IocEnrichmentStore.IsAutoEnrichmentEnabled(db));
        Assert.True(IocEnrichmentStore.IsProviderEnabled(db, IocEnrichmentProviderIds.ThreatFox));

        settings.TlpAiThresholdInput = TlpLevels.AmberStrict;
        settings.TlpKqlThresholdInput = TlpLevels.AmberStrict;
        settings.TlpExportThresholdInput = TlpLevels.AmberStrict;
        settings.TlpIocEnrichmentThresholdInput = TlpLevels.Amber;
        Assert.IsType<RedirectToPageResult>(settings.OnPostSaveTlpPolicy());
        Assert.Equal(TlpLevels.Amber, tlpPolicy.Read().IocEnrichmentBlockThreshold);

        // Bulk enrich from IocsModel
        var iocsPage = new IocsModel(db, enrichmentService, tlpPolicy) { Days = 30, PageContext = new() };
        iocsPage.OnGet();
        var token = IocsModel.BulkToken(Assert.Single(iocsPage.Records));
        Assert.IsType<RedirectToPageResult>(await iocsPage.OnPostBulkEnrichAsync([token], CancellationToken.None));

        iocsPage.OnGet();
        var enrichedRecord = Assert.Single(iocsPage.Records);
        var enrichHit = Assert.Single(enrichedRecord.Enrichment!);
        Assert.Equal(IocEnrichmentVerdicts.Malicious, enrichHit.Verdict);
        Assert.Contains("AsyncRAT", enrichHit.Summary);
    }

    private sealed class StubHttpMessageHandler(Func<HttpRequestMessage, HttpResponseMessage> responder) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
            Task.FromResult(responder(request));
    }

    private sealed class SingleClientFactory(HttpClient client) : IHttpClientFactory
    {
        public HttpClient CreateClient(string name) => client;
    }

    private sealed class StubBriefingWriter : IBriefingWriter
    {
        public Task<BriefingDraft> WriteAsync(string prompt, IReadOnlyList<BriefingArticle> articles, IReadOnlyList<Dictionary<string, string?>> detections, CancellationToken ct) =>
            Task.FromResult(new BriefingDraft("", "", "", ""));
    }

    private sealed class TempFixture : IDisposable
    {
        private readonly string _directory;
        public AppDatabase Database { get; }

        private TempFixture(string directory, AppDatabase database)
        {
            _directory = directory;
            Database = database;
        }

        public static TempFixture Create()
        {
            var directory = Path.Combine(Path.GetTempPath(), "ThreatIntelAggro.Tests", Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(directory);
            var env = WebApplication.CreateBuilder(new WebApplicationOptions { ContentRootPath = directory }).Environment;
            var db = new AppDatabase(env, directory);
            db.Initialize();
            return new TempFixture(directory, db);
        }

        public void Dispose()
        {
            Database.Dispose();
            if (Directory.Exists(_directory)) Directory.Delete(_directory, recursive: true);
        }
    }
}
