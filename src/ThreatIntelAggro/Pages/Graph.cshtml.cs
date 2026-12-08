using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using System.Text.Encodings.Web;
using System.Text.Json;

namespace ThreatIntelAggro.Pages;

public sealed class GraphModel(AppDatabase database) : PageModel
{
    public static readonly (string Key, string Label)[] AvailableTypes =
    [
        ("source", "Source"), ("article", "Article"), ("vendor", "Vendor"), ("product", "Product"),
        ("industry", "Industry"), ("actor", "Threat actor"), ("malware", "Malware"), ("campaign", "Campaign"),
        ("vulnerability", "Vulnerability"), ("country", "Targeted country"), ("ioc", "IOC"),
        ("technique", "MITRE technique"), ("detection", "Detection"), ("recommendation", "Recommendation")
    ];

    public static readonly string[] LandscapeTypeKeys =
    [
        "article", "vendor", "product", "actor", "malware", "campaign", "vulnerability", "technique", "detection"
    ];

    private static readonly JsonSerializerOptions PayloadJsonOptions = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        Encoder = JavaScriptEncoder.Default
    };

    public string Scope { get; private set; } = "";
    public string? Search { get; private set; }
    public string? Category { get; private set; }
    public string? Source { get; private set; }
    public string? IocStatus { get; private set; }
    public int Days { get; private set; } = 90;
    public int MinDegree { get; private set; } = 1;
    public bool CoMentions { get; private set; }
    public IReadOnlySet<string> SelectedTypes { get; private set; } = AvailableTypes.Select(item => item.Key).ToHashSet(StringComparer.OrdinalIgnoreCase);
    public IReadOnlyList<string> Categories { get; private set; } = [];
    public IReadOnlyList<string> Sources { get; private set; } = [];
    public ThreatGraphData Graph { get; private set; } = ThreatGraphData.Empty();
    public string GraphPayloadJson { get; private set; } = "{}";
    private IReadOnlyDictionary<string, ThreatGraphNode> NodeMap { get; set; } = new Dictionary<string, ThreatGraphNode>(StringComparer.OrdinalIgnoreCase);
    public ThreatGraphNode? NodeFor(string id) => NodeMap.GetValueOrDefault(id);
    public string FirstSelectedId => Graph.Nodes.FirstOrDefault(node => Scope == "search" && !string.IsNullOrWhiteSpace(Search) && node.Label.Contains(Search, StringComparison.OrdinalIgnoreCase))?.Id ?? Graph.Nodes.FirstOrDefault(node => node.Type == "article")?.Id ?? Graph.Nodes.FirstOrDefault()?.Id ?? "";

    [BindProperty(SupportsGet = true)] public string? ScopeInput { get; set; }
    [BindProperty(SupportsGet = true)] public string? ScopeOverride { get; set; }
    [BindProperty(SupportsGet = true)] public string? SearchInput { get; set; }
    [BindProperty(SupportsGet = true)] public string? CategoryInput { get; set; }
    [BindProperty(SupportsGet = true)] public string? SourceInput { get; set; }
    [BindProperty(SupportsGet = true)] public string? IocStatusInput { get; set; }
    [BindProperty(SupportsGet = true)] public int? DaysInput { get; set; }
    [BindProperty(SupportsGet = true)] public int? MinDegreeInput { get; set; }
    [BindProperty(SupportsGet = true)] public bool CoMentionsInput { get; set; }
    [BindProperty(SupportsGet = true)] public string[]? TypesInput { get; set; }
    [BindProperty(SupportsGet = true)] public bool TypesSpecified { get; set; }

    public void OnGet() => Load();

    public IActionResult OnGetExportData()
    {
        Load();
        var payload = new
        {
            scope = Scope,
            filters = new { query = Search, category = Category, source = Source, iocStatus = IocStatus, days = Days, minDegree = MinDegree, coMentions = CoMentions },
            nodes = Graph.Nodes,
            relationships = Graph.Edges
        };
        return File(JsonSerializer.SerializeToUtf8Bytes(payload, new JsonSerializerOptions { WriteIndented = true }), "application/json; charset=utf-8", "threat-intel-graph.json");
    }

    public IActionResult OnGetExpandNode(string? nodeId)
    {
        LoadFilterState();
        if (string.IsNullOrWhiteSpace(nodeId))
            return new JsonResult(BuildPayload(ThreatGraphData.Empty("expand"), ""), PayloadJsonOptions);
        var neighborhood = ThreatGraphBuilder.BuildNeighborhood(
            database,
            new ThreatGraphQuery("all", null, Category, Source, IocStatus, Days, CoMentions, SelectedTypes, TypesSpecified, 1),
            nodeId);
        return new JsonResult(BuildPayload(neighborhood, nodeId.Trim()), PayloadJsonOptions);
    }

    private void LoadFilterState()
    {
        Search = string.IsNullOrWhiteSpace(SearchInput) ? null : SearchInput.Trim();
        Category = string.IsNullOrWhiteSpace(CategoryInput) ? null : CategoryInput.Trim();
        Source = string.IsNullOrWhiteSpace(SourceInput) ? null : SourceInput.Trim();
        IocStatus = string.IsNullOrWhiteSpace(IocStatusInput) || IocStatusInput == "all" ? null : IocStatusInput.Trim();
        Days = ScopeOverride == "all" ? 0 : ScopeOverride == "recent" ? 30 : DaysInput is 7 or 30 or 90 or 365 or 0 ? DaysInput.Value : 90;
        MinDegree = MinDegreeInput is 1 or 2 or 3 ? MinDegreeInput.Value : 1;
        CoMentions = CoMentionsInput;
        Scope = NormalizeScope(ScopeOverride) ?? NormalizeScope(ScopeInput) ?? (Search is not null ? "search" : "");
        if (ScopeOverride == "recent") Category = ArticleCategories.TimeCritical;
        else if (ScopeOverride == "all") { Category = null; Source = null; IocStatus = null; }
        else if (Scope == "recent" && Category is null && ScopeInput == "recent" && CategoryInput is null) Category = ArticleCategories.TimeCritical;

        var validTypeKeys = AvailableTypes.Select(item => item.Key).ToHashSet(StringComparer.OrdinalIgnoreCase);
        SelectedTypes = TypesSpecified
            ? (TypesInput ?? []).Where(validTypeKeys.Contains).ToHashSet(StringComparer.OrdinalIgnoreCase)
            : validTypeKeys;
    }

    private void Load()
    {
        LoadFilterState();

        Categories = database.Query("SELECT DISTINCT category FROM articles WHERE ai_status='analyzed' AND evidence_verified=1 AND analysis_json IS NOT NULL AND TRIM(category)<>'' ORDER BY category COLLATE NOCASE")
            .Select(row => row.GetValueOrDefault("category") ?? "").Where(value => value.Length > 0).ToArray();
        Sources = database.Query("SELECT DISTINCT feed_title FROM articles WHERE ai_status='analyzed' AND evidence_verified=1 AND analysis_json IS NOT NULL AND TRIM(feed_title)<>'' ORDER BY feed_title COLLATE NOCASE")
            .Select(row => row.GetValueOrDefault("feed_title") ?? "").Where(value => value.Length > 0).ToArray();

        Graph = ThreatGraphBuilder.Build(database, new ThreatGraphQuery(Scope, Search, Category, Source, IocStatus, Days, CoMentions, SelectedTypes, TypesSpecified, MinDegree));
        NodeMap = Graph.Nodes.ToDictionary(node => node.Id, StringComparer.OrdinalIgnoreCase);
        GraphPayloadJson = Graph.Nodes.Count == 0
            ? "{}"
            : JsonSerializer.Serialize(BuildPayload(Graph, FirstSelectedId), PayloadJsonOptions);
    }

    private object BuildPayload(ThreatGraphData data, string firstSelectedId)
    {
        return new
        {
            scope = data.Scope,
            search = Search,
            firstSelectedId,
            coMentions = CoMentions,
            coMentionsCapped = data.CoMentionsCapped,
            articleCount = data.ArticleCount,
            types = AvailableTypes.Select(item => new { key = item.Key, label = item.Label }).ToArray(),
            nodes = data.Nodes.Select(node => new
            {
                id = node.Id,
                type = node.Type,
                typeLabel = node.TypeLabel,
                label = node.Label,
                shortLabel = ShortLabel(node.Label, 28),
                details = node.Details,
                category = node.Category,
                source = node.Source,
                iocStatus = node.IocStatus,
                degree = node.Degree,
                publishedUtc = node.PublishedUtc,
                inboxHref = InboxHrefFor(node),
                detectionsHref = DetectionsHrefFor(node),
                iocsHref = IocsHrefFor(node),
                focusHref = FocusHrefFor(node),
                externalHref = ExternalHrefFor(node)
            }).ToArray(),
            edges = data.Edges.Select(edge => new
            {
                id = edge.Id,
                source = edge.Source,
                target = edge.Target,
                label = edge.Label,
                kind = edge.Kind,
                evidenceTitle = edge.EvidenceTitle,
                evidenceCount = edge.EvidenceCount
            }).ToArray()
        };
    }

    public string? InboxHrefFor(ThreatGraphNode node) => node.Type switch
    {
        "vendor" => Url?.Page("/Inbox", new { state = "all", vendor = node.Label, groupView = "articles" }),
        "industry" => Url?.Page("/Inbox", new { state = "all", industry = node.Label, groupView = "articles" }),
        "product" => Url?.Page("/Inbox", new { state = "all", product = node.Label, groupView = "articles" }),
        "actor" => Url?.Page("/Inbox", new { state = "all", threatActor = node.Label, groupView = "articles" }),
        "technique" => Url?.Page("/Inbox", new { state = "all", mitre = node.Label, groupView = "articles" }),
        "article" => (Url?.Page("/Inbox", new { state = "all", search = node.Label, groupView = "articles" }) is string baseHref && node.ArticleId is long aid) ? $"{baseHref}#article-{aid}" : Url?.Page("/Inbox", new { state = "all", search = node.Label, groupView = "articles" }),
        "detection" or "ioc" => null,
        _ => Url?.Page("/Inbox", new { state = "all", search = node.Label, groupView = "articles" })
    };

    public string? DetectionsHrefFor(ThreatGraphNode node) =>
        node.Type is "article" or "detection" && node.ArticleId is long detAid ? Url?.Page("/Detections", new { articleId = detAid }) : null;

    public string? IocsHrefFor(ThreatGraphNode node) => node.Type switch
    {
        "ioc" => Url?.Page("/Iocs", new { days = 365, search = node.Label }),
        "vendor" => Url?.Page("/Iocs", new { days = 365, vendor = node.Label }),
        "industry" => Url?.Page("/Iocs", new { days = 365, industry = node.Label }),
        _ => null
    };

    public string? FocusHrefFor(ThreatGraphNode node) =>
        Url?.Page("/Graph", new { ScopeOverride = "search", SearchInput = node.Label, DaysInput = Days, CoMentionsInput = CoMentions });

    public static string? ExternalHrefFor(ThreatGraphNode node) =>
        node.Type == "article" && Uri.TryCreate(node.Url, UriKind.Absolute, out var extUri) && extUri.Scheme is "http" or "https" ? extUri.AbsoluteUri : null;

    private static string? NormalizeScope(string? scope) => scope?.Trim().ToLowerInvariant() switch
    {
        "search" or "recent" or "all" => scope.Trim().ToLowerInvariant(),
        _ => null
    };

    private static string ShortLabel(string text, int max) => text.Length <= max ? text : text[..(max - 1)] + "…";
}
