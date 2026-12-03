using System.Text.RegularExpressions;
using KovertShield.Core.Util;

namespace KovertShield.Core.Security;

/// <summary>
/// Known vulnerabilities in installed apps: a catalog of ~60 commonly attacked Windows apps with every high/critical or
/// actively exploited CVE and its exact vulnerable version ranges (NVD CPE data + CVE JSON 5 CNA data, CISA KEV, FIRST
/// EPSS — built by tools/vuln_build.py). Installed versions come from the Uninstall registry keys.
/// </summary>
public static class VulnIntel
{
    public sealed class VRange
    {
        public string? Si { get; set; }  // >= start
        public string? Se { get; set; }  // >  start
        public string? Ei { get; set; }  // <= end
        public string? Ee { get; set; }  // <  end
        public string? Eq { get; set; }  // == exact version
    }

    public sealed class Cve
    {
        public string Id { get; set; } = "";
        public double? Cvss { get; set; }
        public bool Kev { get; set; }
        public bool Rw { get; set; }
        public double? Epss { get; set; }
        public string Pub { get; set; } = "";
        public string Sum { get; set; } = "";
        public List<VRange> R { get; set; } = new();
    }

    public sealed class Product
    {
        public string Key { get; set; } = "";
        public string Name { get; set; } = "";
        public string Match { get; set; } = "";
        public string Winget { get; set; } = "";
        public string Url { get; set; } = "";
        public List<Cve> Cves { get; set; } = new();
        internal Regex? Rx;
    }

    private sealed class DataFile { public string Built { get; set; } = ""; public List<Product> Products { get; set; } = new(); }

    public sealed record InstalledApp(string Name, string Version, string? Publisher, string? Location);
    public sealed record Exposure(Product Product, InstalledApp App, List<Cve> Cves, string? FixedIn);

    private static Lazy<DataFile> _data = new(Load, LazyThreadSafetyMode.ExecutionAndPublication);
    public static void Reset() => _data = new(Load, LazyThreadSafetyMode.ExecutionAndPublication);
    public static int ProductCount => _data.Value.Products.Count;
    public static int CveCount => _data.Value.Products.Sum(p => p.Cves.Count);
    public static string Built => _data.Value.Built;

    private static DataFile Load()
    {
        var d = KovertIntel.LoadJson<DataFile>("vulns.json") ?? new DataFile();
        foreach (var p in d.Products)
        {
            try { p.Rx = new Regex(p.Match, RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, TimeSpan.FromMilliseconds(50)); }
            catch { p.Rx = null; }
        }
        return d;
    }

    /// <summary>Programs from the Uninstall keys (machine 64/32-bit and the current user).</summary>
    public static List<InstalledApp> Installed()
    {
        var list = new List<InstalledApp>();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var root in new[]
                 {
                     @"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
                     @"HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall",
                     @"HKCU\Software\Microsoft\Windows\CurrentVersion\Uninstall",
                 })
            foreach (var sub in Reg.SubKeys(root))
            {
                var key = $@"{root}\{sub}";
                var name = Reg.GetString(key, "DisplayName");
                var ver = Reg.GetString(key, "DisplayVersion");
                if (string.IsNullOrWhiteSpace(name) || string.IsNullOrWhiteSpace(ver) || !seen.Add(name + "|" + ver)) continue;
                list.Add(new InstalledApp(name.Trim(), ver.Trim(), Reg.GetString(key, "Publisher"), Reg.GetString(key, "InstallLocation")));
            }
        return list;
    }

    /// <summary>Catalog apps installed in a vulnerable version, with the CVEs that apply and the first safe version.</summary>
    public static List<Exposure> Check(IEnumerable<InstalledApp> installed)
    {
        var result = new List<Exposure>();
        var products = _data.Value.Products;
        if (products.Count == 0) return result;
        foreach (var app in installed)
        {
            var p = products.FirstOrDefault(x => x.Rx?.IsMatch(app.Name) == true);
            if (p is null || ParseVersion(app.Version) is not { Length: > 0 } v) continue;
            var hits = p.Cves.Where(c => c.R.Any(r => Affects(r, v))).ToList();
            if (hits.Count == 0) continue;
            result.Add(new Exposure(p, app, hits, FixedIn(hits, v)));
        }
        return result;
    }

    internal static bool Affects(VRange r, long[] v)
    {
        if (r.Eq is not null) return Compare(v, ParseVersion(r.Eq)) == 0 && ParseVersion(r.Eq).Length > 0;
        if (r.Si is not null && Compare(v, ParseVersion(r.Si)) < 0) return false;
        if (r.Se is not null && Compare(v, ParseVersion(r.Se)) <= 0) return false;
        if (r.Ei is not null && Compare(v, ParseVersion(r.Ei)) > 0) return false;
        if (r.Ee is not null && Compare(v, ParseVersion(r.Ee)) >= 0) return false;
        return r.Si is not null || r.Se is not null || r.Ei is not null || r.Ee is not null;
    }

    /// <summary>The lowest version above the installed one that none of these CVEs' ranges cover (null if unknown).</summary>
    internal static string? FixedIn(List<Cve> cves, long[] installed)
    {
        string? best = null;
        long[]? bestV = null;
        foreach (var r in cves.SelectMany(c => c.R).Where(r => r.Ee is not null && Affects(r, installed)))
        {
            var e = ParseVersion(r.Ee!);
            if (bestV is null || Compare(e, bestV) > 0) { bestV = e; best = r.Ee; }
        }
        return best;
    }

    public static long[] ParseVersion(string s) =>
        Regex.Matches(s, @"\d+").Take(6).Select(m => long.TryParse(m.Value, out var n) ? n : 0).ToArray();

    public static int Compare(long[] a, long[] b)
    {
        for (int i = 0; i < Math.Max(a.Length, b.Length); i++)
        {
            long x = i < a.Length ? a[i] : 0, y = i < b.Length ? b[i] : 0;
            if (x != y) return x < y ? -1 : 1;
        }
        return 0;
    }
}
