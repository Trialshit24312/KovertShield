using System.Reflection;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.RegularExpressions;

namespace KovertShield.Core.Tuning;

public sealed class RuleCondition
{
    public string? GpuVendor { get; set; }
    public string? GpuName { get; set; }
    public string? CpuVendor { get; set; }
    public string? CpuName { get; set; }
    public double? MinRamGb { get; set; }
    public double? MaxRamGb { get; set; }
    public double? MinVramGb { get; set; }
    public double? MaxVramGb { get; set; }
    public bool? Laptop { get; set; }
    public bool? HybridGraphics { get; set; }
    public bool? Win11 { get; set; }
    public int? MinBuild { get; set; }
    public int? MaxBuild { get; set; }
    /// <summary>Home or Pro edition (their feature updates go out of support sooner than Enterprise/Education).</summary>
    public bool? HomeOrPro { get; set; }
    public int? MinRefresh { get; set; }
    public int? MaxRefresh { get; set; }
    public bool? RefreshBelowMax { get; set; }
    public string? SystemDrive { get; set; }
    public bool? FiveM { get; set; }
    public int? MinDriverAgeDays { get; set; }
    public bool? XmpOff { get; set; }
    public int? MaxCores { get; set; }
    public int? RamSticks { get; set; }
    public bool? X3D { get; set; }
    public bool? X3DDualCcd { get; set; }
    public bool? IntelHybrid { get; set; }
    /// <summary>Less free space than this on the Windows drive (GB).</summary>
    public double? MaxSystemFreeGb { get; set; }
    public bool? PagefileOff { get; set; }
    public bool? GamesOnHdd { get; set; }
    /// <summary>At least this much RAM in use with Kovert Shield open (percent).</summary>
    public int? MinRamUsed { get; set; }
}

public sealed class KnowledgeRule
{
    public string Id { get; set; } = "";
    public string Category { get; set; } = "General";
    public int Priority { get; set; } = 2;
    public string Title { get; set; } = "";
    public string Advice { get; set; } = "";
    public string? Link { get; set; }
    public RuleCondition When { get; set; } = new();
    public List<string> Recommend { get; set; } = new();
    public List<string> Avoid { get; set; } = new();
    public List<string> Goals { get; set; } = new();
}

public sealed class KnowledgeBase
{
    public int Version { get; set; }
    public string Updated { get; set; } = "";
    public List<KnowledgeRule> Rules { get; set; } = new();
}

public sealed class Advice
{
    public string Title { get; init; } = "";
    public string Text { get; init; } = "";
    public string Category { get; init; } = "";
    public int Priority { get; init; }
    public string? Link { get; init; }
    public string PriorityText => Priority switch { >= 3 => "Important", 2 => "Recommended", _ => "Tip" };
    public bool HasLink => !string.IsNullOrEmpty(Link);
}

/// <summary>
/// Matches this exact PC (CPU, GPU, VRAM, RAM, monitor, laptop/desktop, drive, Windows build) against
/// a curated rules database. The database ships inside the app and can be refreshed from the GitHub repo.
/// </summary>
public static class Advisor
{
    private static readonly JsonSerializerOptions Opts = new()
    {
        PropertyNameCaseInsensitive = true,
        ReadCommentHandling = JsonCommentHandling.Skip,
        AllowTrailingCommas = true,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
    };

    public static KnowledgeBase Load()
    {
        KnowledgeBase? embedded = null, downloaded = null;
        try
        {
            var asm = Assembly.GetExecutingAssembly();
            var name = asm.GetManifestResourceNames().FirstOrDefault(n => n.EndsWith("knowledge.json", StringComparison.OrdinalIgnoreCase));
            if (name is not null)
            {
                using var s = asm.GetManifestResourceStream(name)!;
                embedded = JsonSerializer.Deserialize<KnowledgeBase>(s, Opts);
            }
        }
        catch (Exception ex) { Log.Warn("Built-in tuning rules unreadable: " + ex.Message); }
        try
        {
            if (File.Exists(AppPaths.KnowledgeFile))
                downloaded = JsonSerializer.Deserialize<KnowledgeBase>(File.ReadAllText(AppPaths.KnowledgeFile), Opts);
        }
        catch { }
        return (downloaded?.Version ?? -1) > (embedded?.Version ?? -1) ? downloaded! : embedded ?? new KnowledgeBase();
    }

    public static async Task<(bool ok, string message)> UpdateAsync(CancellationToken ct = default)
    {
        try
        {
            using var http = new HttpClient { Timeout = TimeSpan.FromSeconds(20) };
            var json = await http.GetStringAsync(AppInfo.RawBase + "knowledge/knowledge.json", ct);
            var kb = JsonSerializer.Deserialize<KnowledgeBase>(json, Opts);
            if (kb is null || kb.Rules.Count == 0) return (false, "Downloaded rules were empty.");
            Directory.CreateDirectory(AppPaths.Intel);
            await File.WriteAllTextAsync(AppPaths.KnowledgeFile, json, ct);
            return (true, $"Tuning rules updated to version {kb.Version} ({kb.Rules.Count} rules).");
        }
        catch (Exception ex) { return (false, "Could not download new rules: " + ex.Message); }
    }

    public static bool Matches(RuleCondition c, HardwareProfile hw)
    {
        var gpu = hw.PrimaryGpu;
        var disp = hw.PrimaryDisplay;
        if (c.GpuVendor is not null && !hw.Gpus.Any(g => g.Vendor.ToString().Equals(c.GpuVendor, StringComparison.OrdinalIgnoreCase))) return false;
        if (c.GpuName is not null && !hw.Gpus.Any(g => Regex.IsMatch(g.Name, c.GpuName, RegexOptions.IgnoreCase))) return false;
        if (c.CpuVendor is not null && !hw.CpuVendor.Equals(c.CpuVendor, StringComparison.OrdinalIgnoreCase)) return false;
        if (c.CpuName is not null && !Regex.IsMatch(hw.CpuName, c.CpuName, RegexOptions.IgnoreCase)) return false;
        if (c.MinRamGb is not null && hw.RamGb < c.MinRamGb) return false;
        if (c.MaxRamGb is not null && hw.RamGb > c.MaxRamGb) return false;
        if (c.MinVramGb is not null && (gpu?.VramGb ?? 0) < c.MinVramGb) return false;
        if (c.MaxVramGb is not null && (gpu?.VramGb ?? 0) > c.MaxVramGb) return false;
        if (c.Laptop is not null && hw.IsLaptop != c.Laptop) return false;
        if (c.HybridGraphics is not null && hw.HybridGraphics != c.HybridGraphics) return false;
        if (c.Win11 is not null && hw.IsWin11 != c.Win11) return false;
        if (c.MinBuild is not null && hw.OsBuild < c.MinBuild) return false;
        if (c.MaxBuild is not null && hw.OsBuild > c.MaxBuild) return false;
        if (c.HomeOrPro is not null && hw.IsHomeOrPro != c.HomeOrPro) return false;
        if (c.MinRefresh is not null && (disp?.MaxHz ?? 60) < c.MinRefresh) return false;
        if (c.MaxRefresh is not null && (disp?.MaxHz ?? 60) > c.MaxRefresh) return false;
        if (c.RefreshBelowMax is not null && (hw.Displays.Any(d => d.CurrentHz < d.MaxHz)) != c.RefreshBelowMax) return false;
        if (c.SystemDrive is not null && !hw.SystemDriveMedia.Equals(c.SystemDrive, StringComparison.OrdinalIgnoreCase)) return false;
        if (c.FiveM is not null && hw.FiveMInstalled != c.FiveM) return false;
        if (c.MinDriverAgeDays is not null && (gpu?.DriverAgeDays ?? 0) < c.MinDriverAgeDays) return false;
        if (c.XmpOff is not null && hw.XmpLikelyOff != c.XmpOff) return false;
        if (c.MaxCores is not null && hw.Cores > c.MaxCores) return false;
        if (c.RamSticks is not null && hw.RamSticks != c.RamSticks) return false;
        if (c.X3D is not null && hw.IsX3D != c.X3D) return false;
        if (c.X3DDualCcd is not null && hw.IsX3DDualCcd != c.X3DDualCcd) return false;
        if (c.IntelHybrid is not null && hw.IsIntelHybrid != c.IntelHybrid) return false;
        if (c.MaxSystemFreeGb is not null && (hw.SystemFreeGb < 0 || hw.SystemFreeGb > c.MaxSystemFreeGb)) return false;
        if (c.PagefileOff is not null && hw.PagefileOff != c.PagefileOff) return false;
        if (c.GamesOnHdd is not null && (hw.GameLibrariesOnHdd.Count > 0) != c.GamesOnHdd) return false;
        if (c.MinRamUsed is not null && hw.RamUsedPercent < c.MinRamUsed) return false;
        return true;
    }

    /// <summary>Builds the advice list and marks tweaks as recommended/avoided for this PC and goal.</summary>
    public static List<Advice> Evaluate(KnowledgeBase kb, HardwareProfile hw, TuningGoal goal, IEnumerable<Tweak> tweaks)
    {
        var tweakList = tweaks.ToList();
        var recommend = new Dictionary<string, string>();
        var avoid = new Dictionary<string, string>();
        var advice = new List<Advice>();

        foreach (var rule in kb.Rules)
        {
            if (rule.Goals.Count > 0 && !rule.Goals.Contains(goal.ToString(), StringComparer.OrdinalIgnoreCase)) continue;
            bool match;
            try { match = Matches(rule.When, hw); } catch { match = false; }
            if (!match) continue;
            var text = Fill(rule.Advice, hw);
            advice.Add(new Advice { Title = Fill(rule.Title, hw), Text = text, Category = rule.Category, Priority = rule.Priority, Link = rule.Link });
            foreach (var id in rule.Recommend) recommend.TryAdd(id, Fill(rule.Title, hw));
            foreach (var id in rule.Avoid) avoid[id] = Fill(rule.Title, hw);
        }

        foreach (var t in tweakList)
        {
            var baseline = t.Goals.Contains(goal);
            if (avoid.TryGetValue(t.Id, out var why))
            {
                t.IsRecommended = false;
                t.AdvisorNote = "Not recommended for your PC: " + why;
            }
            else if (recommend.TryGetValue(t.Id, out var because))
            {
                t.IsRecommended = true;
                t.AdvisorNote = "Recommended for your PC: " + because;
            }
            else
            {
                t.IsRecommended = baseline;
                t.AdvisorNote = null;
            }
        }
        return advice.OrderByDescending(a => a.Priority).ThenBy(a => a.Category).ToList();
    }

    private static string Fill(string s, HardwareProfile hw) => s
        .Replace("{gpu}", hw.PrimaryGpu?.Name ?? "your GPU")
        .Replace("{vram}", $"{hw.PrimaryGpu?.VramGb ?? 0:0}")
        .Replace("{cpu}", hw.CpuName)
        .Replace("{ram}", $"{hw.RamGb:0}")
        .Replace("{ramRated}", hw.RamSpeedRated.ToString())
        .Replace("{ramConfigured}", hw.RamSpeedConfigured.ToString())
        .Replace("{sysfree}", hw.SystemFreeGb.ToString("0"))
        .Replace("{ramused}", hw.RamUsedPercent.ToString())
        .Replace("{hddgames}", string.Join(", ", hw.GameLibrariesOnHdd.Take(3)))
        .Replace("{hz}", (hw.PrimaryDisplay?.CurrentHz ?? 0).ToString())
        .Replace("{maxhz}", (hw.PrimaryDisplay?.MaxHz ?? 0).ToString())
        .Replace("{fpscap}", Math.Max(60, (hw.PrimaryDisplay?.MaxHz ?? 60) - 3).ToString())
        .Replace("{driverAge}", (hw.PrimaryGpu?.DriverAgeDays ?? 0).ToString())
        .Replace("{os}", hw.OsName);
}
