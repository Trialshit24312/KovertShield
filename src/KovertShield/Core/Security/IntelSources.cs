using KovertShield.Core.Scanning;

namespace KovertShield.Core.Security;

/// <summary>How far a source's matches can be trusted on their own.</summary>
public enum Reliability
{
    /// <summary>Found automatically (scanning the internet); some entries are shared or reassigned machines.</summary>
    Automated,
    /// <summary>Community submissions, reviewed or cross-checked; good, but needs other signals for a full verdict.</summary>
    Community,
    /// <summary>Maintained and verified by the source; a match is close to proof.</summary>
    Curated,
}

/// <summary>One intel source as shown on the History page's Intel sources view and in reports.</summary>
public sealed record IntelSource(
    string Id, string Name, string Provides, string License, string Url, Reliability Reliability, string Why, string Expiry);

/// <summary>Live numbers for one source: how many indicators, how fresh, how many are about to expire.</summary>
public sealed record IntelSourceStatus(
    IntelSource Source, int Indicators, int Fresh, int ExpiringSoon, int Expired, DateTime? UpdatedUtc)
{
    public string ReliabilityText => Source.Reliability switch
    {
        Reliability.Curated => "Curated — a match is close to proof",
        Reliability.Community => "Community — reviewed, combine with other signals",
        _ => "Automated — some false positives possible",
    };

    public string FreshnessText
    {
        get
        {
            var parts = new List<string> { $"{Indicators:N0} indicators" };
            if (Fresh > 0 || ExpiringSoon > 0) parts.Add($"{Fresh:N0} seen this week");
            if (ExpiringSoon > 0) parts.Add($"{ExpiringSoon:N0} expire within 7 days");
            if (Expired > 0) parts.Add($"{Expired:N0} expired (ignored until the next update)");
            if (UpdatedUtc is { } u) parts.Add("updated " + Ago(DateTime.UtcNow - u));
            return string.Join(" · ", parts);
        }
    }

    internal static string Ago(TimeSpan t) => t.TotalMinutes < 1 ? "just now"
        : t.TotalHours < 1 ? $"{(int)t.TotalMinutes} min ago"
        : t.TotalDays < 1 ? $"{(int)t.TotalHours} h ago"
        : $"{(int)t.TotalDays} days ago";
}

/// <summary>
/// The sources Kovert Shield's intel comes from, how reliable each one is, and how long their indicators stay valid.
/// Reliability sets the confidence of a match (a Feodo Tracker hit is Confirmed, a C2IntelFeeds hit is Medium), and
/// expired indicators are ignored so an address reassigned to someone else stops matching.
/// </summary>
public static class IntelSources
{
    /// <summary>Attack servers and blocked sites stop counting this long after the source last confirmed them.</summary>
    public static readonly TimeSpan IndicatorLifetime = TimeSpan.FromDays(30);

    public static readonly IReadOnlyList<IntelSource> All = new IntelSource[]
    {
        new("feodo", "abuse.ch Feodo Tracker", "Botnet command servers (Emotet, QakBot, Dridex, Pikabot…)", "CC0",
            "https://feodotracker.abuse.ch", Reliability.Curated,
            "Each server is verified by abuse.ch before it's listed and removed when it goes offline.",
            "30 days after last seen"),
        new("threatfox", "abuse.ch ThreatFox", "Malware hashes, attack servers and sites shared by researchers", "CC0",
            "https://threatfox.abuse.ch", Reliability.Community,
            "Submitted by vetted researchers and reviewed; the server must also match on port.",
            "30 days after last seen (servers, sites); newest hashes kept"),
        new("malwarebazaar", "abuse.ch MalwareBazaar", "SHA-256 hashes of known malware samples", "CC0",
            "https://bazaar.abuse.ch", Reliability.Curated,
            "A hash match means the file is byte-for-byte a known malware sample.",
            "Rolling list: the newest hashes are kept"),
        new("c2intel", "C2IntelFeeds (drb-ra)", "Attack-framework servers (Cobalt Strike, Sliver, Metasploit…)", "CC BY-NC-SA 4.0",
            "https://github.com/drb-ra/C2IntelFeeds", Reliability.Automated,
            "Found by scanning the internet; red-team and research servers are included, so a match alone is Medium.",
            "Last 30 days of sightings"),
        new("loldrivers", "LOLDrivers", "Malicious and exploitable Windows drivers", "Apache-2.0",
            "https://www.loldrivers.io", Reliability.Curated, "Each driver is reviewed and hashed.", "Kept until removed by the project"),
        new("lolbas", "LOLBAS", "Windows programs that attackers misuse", "GPL-3.0",
            "https://lolbas-project.github.io", Reliability.Curated, "Describes behaviour, not malware; used to explain command lines.", "Kept until removed by the project"),
        new("lolrmm", "LOLRMM", "Remote-access tools (AnyDesk, ScreenConnect…)", "Apache-2.0",
            "https://lolrmm.io", Reliability.Curated, "Legitimate tools that scammers use; a match means \"is this yours?\", not malware.", "Kept until removed by the project"),
        new("hijacklibs", "HijackLibs", "DLL names that trusted programs load from their own folder", "GPL-3.0",
            "https://hijacklibs.net", Reliability.Curated, "Used with a signature check; the list alone isn't a verdict.", "Kept until removed by the project"),
        new("malext", "MalExt Sentry", "Malicious browser extensions", "CC BY 4.0",
            "https://github.com/toborrm9/malicious_extension_sentry", Reliability.Community, "Extension IDs reported as malicious and removed from stores.", "Kept until removed by the project"),
        new("webblock", "Web Shield block list", "Malware, attack-server and phishing sites (URLhaus and ThreatFox via malware-filter; Discord/Steam phishing from nikolaischunk)", "CC0 / MIT",
            "https://gitlab.com/malware-filter/urlhaus-filter", Reliability.Community, "Reported and cross-checked by the abuse.ch community and phishing trackers.", "30 days after last seen"),
        new("releases", "Official open-source releases", "SHA-256 of official release files of unsigned open-source tools (Vencord, yt-dlp, ExplorerPatcher…)", "GitHub API data",
            "https://docs.github.com/rest/releases/assets", Reliability.Curated,
            "GitHub computes the digest of each uploaded file; an exact match is the project's own build, so it isn't flagged by heuristics.",
            "Last 15 releases of each tool, refreshed every 6 hours"),
        new("rlcerts", "ReversingLabs certificate blocklist", "Code-signing certificates stolen, leaked or bought to sign malware", "MIT",
            "https://github.com/reversinglabs/reversinglabs-yara-rules", Reliability.Curated,
            "Each entry pins a certificate serial number and the signer's name; a signed file is checked against it even when Windows trusts the signature.",
            "Refreshed weekly with the YARA rules"),
        new("kovert", "Kovert research vault", "Detection rules, posture and gaming notes written for Kovert Shield", "Project licence",
            "https://github.com/Trialshit24312/KovertShield", Reliability.Curated, "Hand-written rules with notes explaining each one.", "Reviewed with each release"),
    };

    public static IntelSource? Find(string id) => All.FirstOrDefault(s => s.Id.Equals(id, StringComparison.OrdinalIgnoreCase));

    /// <summary>The confidence a network match deserves, from the source's reliability.</summary>
    public static Confidence ConfidenceFor(string sourceId) => Find(sourceId)?.Reliability switch
    {
        Reliability.Curated => Confidence.Confirmed,
        Reliability.Community => Confidence.High,
        _ => Confidence.Medium,
    };

    /// <summary>Indicator age buckets for sources whose entries carry a last-seen date.</summary>
    public static (int Fresh, int Soon, int Expired) Ages(IEnumerable<DateTime?> seen, DateTime nowUtc)
    {
        int fresh = 0, soon = 0, expired = 0;
        foreach (var s in seen)
        {
            if (s is not { } d) continue;
            var age = nowUtc - d;
            if (age > IndicatorLifetime) expired++;
            else if (age > IndicatorLifetime - TimeSpan.FromDays(7)) soon++;
            if (age <= TimeSpan.FromDays(7)) fresh++;
        }
        return (fresh, soon, expired);
    }

    /// <summary>Live status of every source from the intel on disk. Cheap enough to call when the page opens.</summary>
    public static List<IntelSourceStatus> Status()
    {
        var now = DateTime.UtcNow;
        DateTime? updated = DateTime.TryParse(KovertIntel.Updated, null, System.Globalization.DateTimeStyles.AdjustToUniversal | System.Globalization.DateTimeStyles.AssumeUniversal, out var u) ? u : null;
        var servers = NetworkIntel.All();
        var web = WebDomainAges();
        var list = new List<IntelSourceStatus>();
        foreach (var s in All)
        {
            IntelSourceStatus st = s.Id switch
            {
                "feodo" or "threatfox" or "c2intel" => Net(s, servers.Where(x => x.Source == s.Id).ToList()),
                "malwarebazaar" => new(s, CountLines(KovertIntel.HashFeedFiles()), 0, 0, 0, updated),
                "loldrivers" => new(s, Items("drivers.json"), 0, 0, 0, updated),
                "lolrmm" => new(s, Items("rmm.json"), 0, 0, 0, updated),
                "hijacklibs" => new(s, Items("sideload.json"), 0, 0, 0, updated),
                "malext" => new(s, Items("extensions.json"), 0, 0, 0, updated),
                "releases" => new(s, ReleaseIntel.Count, 0, 0, 0, updated),
                "rlcerts" => new(s, CertIntel.Count, 0, 0, 0, updated),
                "webblock" => Web(s),
                "kovert" => new(s, KovertIntel.Rules.Count, 0, 0, 0, updated),
                "lolbas" => new(s, KovertIntel.Notes.Count(n => n.Tags.Contains("lolbas")), 0, 0, 0, updated),
                _ => new(s, 0, 0, 0, 0, updated),
            };
            list.Add(st);
        }
        return list;

        IntelSourceStatus Net(IntelSource s, List<C2Server> rows)
        {
            var (fresh, soon, expired) = Ages(rows.Select(r => r.Seen), now);
            return new(s, rows.Count, fresh, soon, expired, updated);
        }

        IntelSourceStatus Web(IntelSource s)
        {
            var (fresh, soon, expired) = Ages(web.Select(d => (DateTime?)d), now);
            return new(s, web.Count, fresh, soon, expired, updated);
        }
    }

    private static int Items(string file)
    {
        try
        {
            var path = Path.Combine(KovertIntel.LocalDir, "build", file);
            if (!File.Exists(path)) return 0;
            using var doc = System.Text.Json.JsonDocument.Parse(File.ReadAllBytes(path));
            return doc.RootElement.EnumerateObject().Where(p => p.Value.ValueKind == System.Text.Json.JsonValueKind.Array).Sum(p => p.Value.GetArrayLength());
        }
        catch { return 0; }
    }

    private static int CountLines(IEnumerable<string> files)
    {
        int n = 0;
        foreach (var f in files)
            try { n += File.ReadLines(f).Count(l => l.Length >= 64); } catch { }
        return n;
    }

    /// <summary>Last-seen dates from the Web Shield blocklist ("domain  # 2026-12-01").</summary>
    private static List<DateTime> WebDomainAges()
    {
        var list = new List<DateTime>();
        try
        {
            if (!File.Exists(Guard.WebShield.BlocklistPath)) return list;
            foreach (var line in File.ReadLines(Guard.WebShield.BlocklistPath))
            {
                var hash = line.IndexOf('#');
                if (hash <= 0) continue;
                if (DateTime.TryParse(line[(hash + 1)..].Replace("last-seen", "").Trim(), null, System.Globalization.DateTimeStyles.AssumeUniversal | System.Globalization.DateTimeStyles.AdjustToUniversal, out var d))
                    list.Add(d);
            }
        }
        catch { }
        return list;
    }
}
