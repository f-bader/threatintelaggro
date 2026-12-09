using Microsoft.AspNetCore.Builder;
using ThreatIntelAggro;
using ThreatIntelAggro.Pages;
using Xunit;

namespace ThreatIntelAggro.Tests;

public sealed class InsightsTests
{
    [Fact]
    public void Empty_database_produces_empty_category_and_activity_data()
    {
        using var fixture = DatabaseFixture.Create();
        var page = new InsightsModel(fixture.Database);

        page.OnGet(30);

        Assert.Equal(0, page.ArticleCount);
        Assert.All(page.Categories, category => Assert.Empty(category.Entities));
        Assert.All(page.Activity, bucket => Assert.Equal(0, bucket.ArticleCount));
        Assert.Empty(page.RisingEntities);
    }

    [Fact]
    public void Counts_unique_articles_per_entity_and_compares_with_previous_window()
    {
        using var fixture = DatabaseFixture.Create();
        var db = fixture.Database;
        Insert(db, "Current report one", DateTimeOffset.UtcNow.AddDays(-1), """
            {"vendors":[{"name":"Northstar Systems"},{"name":"Northstar Systems"}],"industries":[{"name":"Healthcare"}],"threat_actors":[{"name":"Night Heron"}]}
            """);
        Insert(db, "Current report two", DateTimeOffset.UtcNow.AddDays(-4), """
            {"vendors":[{"name":"Northstar Systems"},{"name":"Acme Security Group"}],"industries":[{"name":"Healthcare, Manufacturing"}],"threat_actors":[]}
            """);
        Insert(db, "Previous report", DateTimeOffset.UtcNow.AddDays(-10), """
            {"vendors":[{"name":"Northstar Systems"}],"industries":[{"name":"Healthcare"}],"threat_actors":[{"name":"Night Heron"}]}
            """);
        Insert(db, "Outside comparison", DateTimeOffset.UtcNow.AddDays(-20), """
            {"vendors":[{"name":"Old Systems"}],"industries":[],"threat_actors":[]}
            """);
        var page = new InsightsModel(db);

        page.OnGet(7);

        Assert.Equal(7, page.Days);
        Assert.Equal(2, page.ArticleCount);
        var vendors = Assert.Single(page.Categories, category => category.Key == "vendors");
        Assert.Equal(2, vendors.EntityCount);
        Assert.Equal(2, Assert.Single(vendors.Entities, entity => entity.Name == "Northstar Systems").ArticleCount);
        Assert.Equal(1, Assert.Single(vendors.Entities, entity => entity.Name == "Acme Security Group").ArticleCount);
        var industries = Assert.Single(page.Categories, category => category.Key == "industries");
        Assert.Equal(2, industries.EntityCount);
        Assert.Equal(2, Assert.Single(industries.Entities, entity => entity.Name == "Healthcare").ArticleCount);
        var northstarRow = Assert.Single(page.CoMentionRows, row => row.Entity.Name == "Northstar Systems");
        Assert.Equal(2, Assert.Single(northstarRow.Cells, cell => cell.Entity.Name == "Healthcare").ArticleCount);
        Assert.Equal(2, page.CoMentionMaximum);
        var risingIndustry = Assert.Single(page.RisingEntities, entity => entity.Name == "Manufacturing");
        Assert.Equal(1, risingIndustry.ArticleCount);
        Assert.Equal(1, risingIndustry.Change);
        Assert.DoesNotContain(vendors.Entities, entity => entity.Name == "Old Systems");
        Assert.Equal(12, page.Activity.Count);
    }

    [Fact]
    public void Uses_valid_time_window_and_ignores_malformed_or_unanalyzed_articles()
    {
        using var fixture = DatabaseFixture.Create();
        var db = fixture.Database;
        Insert(db, "Inside selected window", DateTimeOffset.UtcNow.AddDays(-20), """
            {"vendors":[{"name":"Window Vendor"}],"industries":[{"name":"Public Sector"}],"threat_actors":[]}
            """);
        Insert(db, "Previous-window co-mention", DateTimeOffset.UtcNow.AddDays(-40), """
            {"vendors":[{"name":"Window Vendor"}],"industries":[{"name":"Public Sector"}],"threat_actors":[]}
            """);
        Insert(db, "Outside selected window", DateTimeOffset.UtcNow.AddDays(-100), """
            {"vendors":[{"name":"Old Vendor"}],"industries":[],"threat_actors":[]}
            """);
        Insert(db, "Broken analysis", DateTimeOffset.UtcNow.AddDays(-1), "not-json");
        db.Execute("INSERT INTO articles(feed_title,title,url,first_seen_utc,ai_status,analysis_json) VALUES('Fixture','Pending analysis','https://example.test/pending',?,'pending',?)",
            DateTimeOffset.UtcNow.ToString("O"), """{"vendors":[{"name":"Pending Vendor"}],"industries":[],"threat_actors":[]}""");
        var page = new InsightsModel(db);

        page.OnGet(30);

        Assert.Equal(30, page.Days);
        Assert.Equal(1, page.ArticleCount);
        var vendors = Assert.Single(page.Categories, category => category.Key == "vendors");
        Assert.Equal("Window Vendor", Assert.Single(vendors.Entities).Name);
        Assert.DoesNotContain("Old Vendor", vendors.Entities.Select(entity => entity.Name));
        Assert.DoesNotContain("Pending Vendor", vendors.Entities.Select(entity => entity.Name));
        var currentVendorRow = Assert.Single(page.CoMentionRows, row => row.Entity.Name == "Window Vendor");
        Assert.Equal(1, Assert.Single(currentVendorRow.Cells, cell => cell.Entity.Name == "Public Sector").ArticleCount);
    }

    [Fact]
    public void Invalid_time_window_falls_back_to_thirty_days_and_treemap_area_scales_by_article_count()
    {
        using var fixture = DatabaseFixture.Create();
        var db = fixture.Database;
        Insert(db, "Popular entity", DateTimeOffset.UtcNow.AddDays(-1), """
            {"vendors":[{"name":"Popular"}],"industries":[],"threat_actors":[]}
            """);
        Insert(db, "Popular entity two", DateTimeOffset.UtcNow.AddDays(-2), """
            {"vendors":[{"name":"Popular"}],"industries":[],"threat_actors":[]}
            """);
        Insert(db, "Smaller entity", DateTimeOffset.UtcNow.AddDays(-3), """
            {"vendors":[{"name":"Smaller"}],"industries":[],"threat_actors":[]}
            """);
        var page = new InsightsModel(db);

        page.OnGet(42);

        Assert.Equal(30, page.Days);
        var vendors = Assert.Single(page.Categories, category => category.Key == "vendors");
        var popular = Assert.Single(vendors.Entities, entity => entity.Name == "Popular");
        var smaller = Assert.Single(vendors.Entities, entity => entity.Name == "Smaller");
        var popularTile = Assert.Single(page.TreemapTiles(), tile => tile.Entity.Name == "Popular");
        var smallerTile = Assert.Single(page.TreemapTiles(), tile => tile.Entity.Name == "Smaller");
        Assert.Equal(2, popularTile.Width * popularTile.Height / (smallerTile.Width * smallerTile.Height), precision: 8);
        Assert.Equal(10_000, page.TreemapTiles().Sum(tile => tile.Width * tile.Height), precision: 8);
        Assert.True(page.Activity.First().X < page.Activity.Last().X);
        Assert.True(page.Activity.Min(bucket => bucket.Y) < page.Activity.Max(bucket => bucket.Y));
    }

    [Fact]
    public void Treemap_layout_keeps_all_equal_weight_entities_in_balanced_tiles()
    {
        using var fixture = DatabaseFixture.Create();
        for (var index = 0; index < 9; index++)
            Insert(fixture.Database, $"Report {index}", DateTimeOffset.UtcNow.AddDays(-index - 1),
                $$"""{"vendors":[{"name":"Vendor {{index}}"}],"industries":[],"threat_actors":[]}""");
        var page = new InsightsModel(fixture.Database);

        page.OnGet(30);

        var tiles = page.TreemapTiles();
        Assert.Equal(9, tiles.Count);
        Assert.Equal(10_000, tiles.Sum(tile => tile.Width * tile.Height), precision: 8);
        Assert.All(tiles, tile => Assert.InRange(Math.Max(tile.Width / tile.Height, tile.Height / tile.Width), 1, 3));
    }

    [Fact]
    public void Entity_relationships_include_only_entities_mentioned_in_the_same_current_article()
    {
        using var fixture = DatabaseFixture.Create();
        var db = fixture.Database;
        Insert(db, "Shared report", DateTimeOffset.UtcNow.AddDays(-1), """
            {"vendors":[{"name":"Vendor A"}],"industries":[{"name":"Healthcare"}],"threat_actors":[{"name":"Actor One"}]}
            """);
        Insert(db, "Unrelated report", DateTimeOffset.UtcNow.AddDays(-2), """
            {"vendors":[{"name":"Vendor B"}],"industries":[{"name":"Finance"}],"threat_actors":[]}
            """);
        var page = new InsightsModel(db);

        page.OnGet();

        var vendor = Assert.Single(page.Categories.Single(category => category.Key == "vendors").Entities, entity => entity.Name == "Vendor A");
        Assert.Contains(page.EntityKey(Assert.Single(page.Categories.Single(category => category.Key == "industries").Entities, entity => entity.Name == "Healthcare")), page.RelatedEntityKeys[page.EntityKey(vendor)]);
        Assert.Contains(page.EntityKey(Assert.Single(page.Categories.Single(category => category.Key == "actors").Entities, entity => entity.Name == "Actor One")), page.RelatedEntityKeys[page.EntityKey(vendor)]);
        Assert.DoesNotContain(page.EntityKey(Assert.Single(page.Categories.Single(category => category.Key == "vendors").Entities, entity => entity.Name == "Vendor B")), page.RelatedEntityKeys[page.EntityKey(vendor)]);
    }

    [Fact]
    public void Treemap_caps_at_thirty_entities_plus_long_tail_other_tile()
    {
        using var fixture = DatabaseFixture.Create();
        for (var i = 0; i < 35; i++)
            Insert(fixture.Database, $"VendorReport {i}", DateTimeOffset.UtcNow.AddDays(-1),
                $$"""{"vendors":[{"name":"Vendor {{i:00}}"}],"industries":[],"threat_actors":[]}""");
        var page = new InsightsModel(fixture.Database);

        page.OnGet(30);

        var tiles = page.TreemapTiles();
        Assert.Equal(31, tiles.Count);
        var other = Assert.Single(tiles, t => t.Entity.IsOther);
        Assert.Equal(5, other.Entity.OtherCount);
        Assert.Equal("+5 other entities", other.Entity.Name);
        Assert.Equal(10_000, tiles.Sum(tile => tile.Width * tile.Height), precision: 8);
    }

    [Fact]
    public void Scope_filters_discard_and_critical_and_followed_only_works()
    {
        using var fixture = DatabaseFixture.Create();
        var db = fixture.Database;
        db.Execute("INSERT INTO briefing_follows(kind,name,is_enabled) VALUES('vendor','Microsoft',1)");
        Insert(db, "Critical Microsoft", DateTimeOffset.UtcNow.AddDays(-1),
            """{"vendors":[{"name":"Microsoft"}],"industries":[{"name":"government"}],"threat_actors":[]}""",
            ArticleCategories.TimeCritical);
        Insert(db, "Novel Other", DateTimeOffset.UtcNow.AddDays(-2),
            """{"vendors":[{"name":"OtherVendor"}],"industries":[{"name":"Retail"}],"threat_actors":[]}""",
            ArticleCategories.NovelResearch);
        Insert(db, "Discard Noise", DateTimeOffset.UtcNow.AddDays(-3),
            """{"vendors":[{"name":"DiscardVendor"}],"industries":[],"threat_actors":[]}""",
            ArticleCategories.Discard);

        var page = new InsightsModel(db);

        page.OnGet(30, "nondiscard", false);
        Assert.Equal(2, page.ArticleCount);
        Assert.Equal(1, page.ExcludedDiscardCount);
        Assert.DoesNotContain(page.AllEntities, e => e.Name == "DiscardVendor");
        Assert.Contains(page.AllEntities, e => e.Name == "Government");
        Assert.Equal(1, page.FollowedMatchedCount);
        Assert.Equal(1, page.FollowedReportCount);
        Assert.Equal(1, page.FollowedCriticalCount);

        page.OnGet(30, "critical", false);
        Assert.Equal(1, page.ArticleCount);
        Assert.Equal("Microsoft", Assert.Single(page.Categories.Single(c => c.Key == "vendors").Entities).Name);

        page.OnGet(30, "all", false);
        Assert.Equal(3, page.ArticleCount);
        Assert.Contains(page.AllEntities, e => e.Name == "DiscardVendor");

        page.OnGet(30, "nondiscard", true);
        Assert.Equal(1, page.ArticleCount);
        Assert.DoesNotContain(page.AllEntities, e => e.Name == "OtherVendor");
    }

    [Fact]
    public void Normalizes_mitre_techniques_cves_detection_coverage_and_bipartite_matrices()
    {
        using var fixture = DatabaseFixture.Create();
        var db = fixture.Database;
        Insert(db, "Report A", DateTimeOffset.UtcNow.AddDays(-1),
            """{"vendors":[{"name":"Microsoft"}],"industries":[{"name":"financial services"}],"threat_actors":[{"name":"Storm-0940"}],"mitre_mappings":[{"name":"T1190 – Exploit Public-Facing Application"}],"vulnerabilities":[{"name":"CVE-2026-114938 (Java4Shell)"}]}""",
            ArticleCategories.TimeCritical);
        Insert(db, "Report B", DateTimeOffset.UtcNow.AddDays(-2),
            """{"vendors":[{"name":"Microsoft"}],"industries":[{"name":"Financial Services"}],"threat_actors":[{"name":"Storm-0940"}],"mitre_mappings":[{"name":"T1190: Exploit Public-Facing Application"}],"vulnerabilities":[{"name":"CVE-2026-114938"}]}""",
            ArticleCategories.NovelResearch);
        db.Execute("INSERT INTO detections(article_id,local_key,alert_title,kql,mitre_json,guid,created_utc,updated_utc) VALUES(1,'d1','Test','SecurityEvent','[{\"name\":\"T1190 — Exploit Public-Facing Application\"}]','g1',?,?)",
            DateTimeOffset.UtcNow.ToString("O"), DateTimeOffset.UtcNow.ToString("O"));

        var page = new InsightsModel(db);
        page.OnGet(30);

        Assert.Equal(2, page.RawMitreCount);
        Assert.Equal(1, page.CanonicalMitreCount);
        var tech = Assert.Single(page.TopMitreTechniques);
        Assert.Equal("T1190", tech.Id);
        Assert.Equal(2, tech.ArticleCount);
        Assert.Equal(1, tech.DetectionCount);

        var cve = Assert.Single(page.TopCves);
        Assert.Equal("CVE-2026-114938", cve.Name);
        Assert.Equal("Java4Shell", cve.Subtitle);
        Assert.Equal(2, cve.ArticleCount);
        Assert.Equal(1, cve.CriticalCount);

        Assert.All(page.Activity, b => Assert.Equal(b.ArticleCount, b.CriticalCount + b.NovelCount + b.ExistingCount));
        Assert.False(page.HasPriorWindowData);

        var vi = Assert.Single(page.BipartiteMatrices, m => m.Id == "vi");
        var msRow = Assert.Single(vi.Rows, r => r.RowEntity.Name == "Microsoft");
        var finCell = Assert.Single(msRow.Cells, c => c.ColumnEntity.Name == "Financial Services");
        Assert.Equal(2, finCell.ArticleCount);
    }

    [Fact]
    public void Detections_search_matches_mitre_technique_ids()
    {
        using var fixture = DatabaseFixture.Create();
        var db = fixture.Database;
        Insert(db, "Article One", DateTimeOffset.UtcNow.AddDays(-1), "{}");
        db.Execute("INSERT INTO detections(article_id,local_key,alert_title,kql,mitre_json,xdr_techniques_json,guid,created_utc,updated_utc) VALUES(1,'d1','Web Edge Hunt','DeviceEvents','[{\"name\":\"T1190 – Exploit Public-Facing Application\"}]','[]','g1',?,?)",
            DateTimeOffset.UtcNow.ToString("O"), DateTimeOffset.UtcNow.ToString("O"));
        db.Execute("INSERT INTO detections(article_id,local_key,alert_title,kql,mitre_json,xdr_techniques_json,guid,created_utc,updated_utc) VALUES(1,'d2','PowerShell Hunt','DeviceEvents','[{\"name\":\"T1059.001 – PowerShell\"}]','[]','g2',?,?)",
            DateTimeOffset.UtcNow.ToString("O"), DateTimeOffset.UtcNow.ToString("O"));

        var detections = new DetectionsModel(db) { Search = "T1190" };
        detections.OnGet();

        var item = Assert.Single(detections.Items);
        Assert.Equal("Web Edge Hunt", item["alert_title"]);
    }

    private static void Insert(AppDatabase db, string title, DateTimeOffset observed, string analysis, string category = ArticleCategories.ExistingResearch)
    {
        db.Execute("INSERT INTO articles(feed_title,title,url,summary,first_seen_utc,published_utc,ai_status,analysis_json,category) VALUES('Fixture',?,?, '',?,?, 'analyzed',?,?)",
            title, $"https://example.test/{Uri.EscapeDataString(title)}", observed.ToString("O"), observed.ToString("O"), analysis, category);
    }

    private sealed class DatabaseFixture : IDisposable
    {
        private readonly string directory;
        public AppDatabase Database { get; }
        private DatabaseFixture(string directory, AppDatabase database) { this.directory = directory; Database = database; }
        public static DatabaseFixture Create()
        {
            var path = Path.Combine(Path.GetTempPath(), "AggroInsightsTests", Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(path);
            var environment = WebApplication.CreateBuilder(new WebApplicationOptions { ContentRootPath = path }).Environment;
            var database = new AppDatabase(environment, path);
            database.Initialize();
            return new DatabaseFixture(path, database);
        }
        public void Dispose() { Database.Dispose(); Directory.Delete(directory, true); }
    }
}
