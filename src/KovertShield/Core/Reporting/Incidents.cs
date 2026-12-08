using KovertShield.Core.Scanning;
using KovertShield.Core.Security;

namespace KovertShield.Core.Reporting;

public enum TimelineKind { Detection, Action, Network, Backup, System }

/// <summary>One line in an incident's timeline.</summary>
public sealed record TimelineItem(DateTime Time, TimelineKind Kind, string Title, string? Detail = null, Severity? Severity = null)
{
    public string TimeText => Time.ToLocalTime().ToString("MMM d, h:mm:ss tt");
    public string KindText => Kind switch
    {
        TimelineKind.Detection => "Detected",
        TimelineKind.Action => "Action",
        TimelineKind.Network => "Network",
        TimelineKind.Backup => "Backup",
        _ => "System",
    };
    public string Glyph => Kind switch
    {
        TimelineKind.Detection => "",
        TimelineKind.Action => "",
        TimelineKind.Network => "",
        TimelineKind.Backup => "",
        _ => "",
    };
}

public enum IncidentStatus { NeedsReview, Contained, Informational }

/// <summary>
/// Detections about the same thing (same file, same hash, or the same alert repeated), with everything around them:
/// what Kovert Shield did, what was backed up, and which servers the program talked to.
/// </summary>
public sealed class Incident
{
    public string Id { get; init; } = "";
    public List<Detection> Detections { get; } = new();
    public List<TimelineItem> Timeline { get; } = new();
    public SortedSet<string> Paths { get; } = new(StringComparer.OrdinalIgnoreCase);
    public SortedSet<string> Hashes { get; } = new(StringComparer.OrdinalIgnoreCase);
    public List<string> VaultIds { get; } = new();

    public Detection Lead => Detections.OrderByDescending(d => d.Severity).ThenByDescending(d => d.Score).ThenBy(d => d.Time).First();
    public string Title => Lead.Title;
    public Severity Severity => Detections.Max(d => d.Severity);
    public Confidence Confidence => Detections.Max(d => d.Confidence);
    public DateTime First => Detections.Min(d => d.Time);
    public DateTime Last => Detections.Max(d => d.Time);
    public IncidentStatus Status { get; set; }
    public string SeverityText => Severity.ToString().ToUpperInvariant();
    public string ConfidenceText => Confidence == Confidence.Confirmed ? "Confirmed match" : $"{Confidence} confidence";
    public string PathsText => string.Join("\n", Paths);
    public bool HasVault => VaultIds.Count > 0;
    public string? FirstPath => Paths.FirstOrDefault();

    public string StatusText => Status switch
    {
        IncidentStatus.Contained => "Contained",
        IncidentStatus.NeedsReview => "Needs review",
        _ => "For information",
    };

    public string WhenText => First.ToLocalTime().Date == Last.ToLocalTime().Date
        ? First.ToLocalTime().ToString("MMM d, h:mm tt")
        : $"{First.ToLocalTime():MMM d} – {Last.ToLocalTime():MMM d}";

    public string SummaryText =>
        $"{Severity} · {Confidence} confidence · {Detections.Count} detection{(Detections.Count == 1 ? "" : "s")} · {StatusText}";

    public IEnumerable<string> Reasons => Detections.SelectMany(d => d.Evidence).Distinct().Take(12);
}

/// <summary>Builds incidents and their timelines from the detection log, the audit log, the vault and the network history.</summary>
public static class IncidentBuilder
{
    /// <summary>Repeats of the same detection further apart than this start a new incident.</summary>
    public static readonly TimeSpan Gap = TimeSpan.FromDays(3);

    /// <summary>Scan areas about the PC's settings rather than threats (UAC, Defender options, updates, junk).</summary>
    private static readonly HashSet<string> SettingsAreas = new(StringComparer.OrdinalIgnoreCase) { "Updates", "System", "Settings", "Cleanup" };

    /// <summary>
    /// Threats only: a settings finding (for example "UAC never prompts") belongs on the scan results, not in the threat
    /// history, unless it's high severity or worse (a fake antivirus registration, Defender switched off).
    /// </summary>
    public static bool IsThreat(Detection d) => d.Severity >= Severity.Medium &&
        (d.Source != "scan" || !SettingsAreas.Contains(d.Category) || d.Severity >= Severity.High);

    public static List<Incident> Build(
        IEnumerable<Detection> detections,
        IEnumerable<VaultEntry>? vault = null,
        IEnumerable<NetRecord>? network = null,
        IEnumerable<AuditItem>? audit = null)
    {
        var dets = detections.Where(IsThreat).OrderBy(d => d.Time).ToList();

        // Union detections that share a file path, a hash or the same alert id, when close enough in time.
        var parent = Enumerable.Range(0, dets.Count).ToArray();
        int Find(int i) { while (parent[i] != i) i = parent[i] = parent[parent[i]]; return i; }
        void Union(int a, int b) { a = Find(a); b = Find(b); if (a != b) parent[Math.Max(a, b)] = Math.Min(a, b); }

        var lastByKey = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
        for (int i = 0; i < dets.Count; i++)
            foreach (var key in Keys(dets[i]))
            {
                if (lastByKey.TryGetValue(key, out var j) && dets[i].Time - dets[j].Time <= Gap) Union(i, j);
                lastByKey[key] = i;
            }

        var incidents = new Dictionary<int, Incident>();
        for (int i = 0; i < dets.Count; i++)
        {
            var root = Find(i);
            if (!incidents.TryGetValue(root, out var inc))
                incidents[root] = inc = new Incident { Id = $"inc-{dets[root].Time:yyyyMMddHHmmss}-{root}" };
            var d = dets[i];
            inc.Detections.Add(d);
            if (!string.IsNullOrEmpty(d.Path) && LooksLikePath(d.Path)) inc.Paths.Add(d.Path!);
            if (!string.IsNullOrEmpty(d.Sha256)) inc.Hashes.Add(d.Sha256!);
            inc.Timeline.Add(new TimelineItem(d.Time, TimelineKind.Detection, d.Title,
                $"{d.Source} · {d.Severity} · {d.Confidence} confidence · {d.Action}" + (d.LatencyMs is { } ms ? $" · verdict in {ms:N0} ms" : ""), d.Severity));
        }

        var vaultList = vault?.ToList() ?? new();
        var netList = network?.ToList() ?? new();
        var auditList = audit?.ToList() ?? new();
        foreach (var inc in incidents.Values)
        {
            var from = inc.First - TimeSpan.FromDays(1);
            foreach (var v in vaultList)
            {
                var hits = v.Records.Where(r => inc.Paths.Contains(r.Original)).ToList();
                if (hits.Count == 0 || v.CreatedAt.ToUniversalTime() < from) continue;
                inc.VaultIds.Add(v.Id);
                inc.Timeline.Add(new TimelineItem(v.CreatedAt.ToUniversalTime(), TimelineKind.Backup, $"Backed up to the Recovery Vault: {v.Label}",
                    $"{v.Summary}" + (string.IsNullOrEmpty(v.Reason) ? "" : $" — {v.Reason}")));
            }
            foreach (var n in netList.Where(n => inc.Paths.Contains(n.Program)))
                inc.Timeline.Add(new TimelineItem(n.FirstSeenUtc, TimelineKind.Network,
                    $"Talked to {n.RemoteIp}:{n.RemotePort}" + (n.Flag is null ? "" : $" — now listed as {n.Flag}"),
                    n.FirstSeenUtc == n.LastSeenUtc ? null : $"Seen {n.Seen:N0} times until {n.LastSeenUtc.ToLocalTime():MMM d, h:mm tt}",
                    n.Flag is null ? null : Severity.High));
            foreach (var a in auditList)
            {
                if (a.Time < from || !Mentions(a, inc)) continue;
                if (a.Type is "guard.event") continue; // already a detection
                inc.Timeline.Add(new TimelineItem(a.Time, a.Type.StartsWith("ipc", StringComparison.Ordinal) ? TimelineKind.System : TimelineKind.Action,
                    a.Message, Describe(a)));
            }
            inc.Timeline.Sort((x, y) => x.Time.CompareTo(y.Time));
            inc.Status = StatusOf(inc);
        }

        return incidents.Values.OrderByDescending(i => i.Last).ToList();
    }

    private static IEnumerable<string> Keys(Detection d)
    {
        yield return "id:" + d.Id;
        if (!string.IsNullOrEmpty(d.Sha256)) yield return "sha:" + d.Sha256;
        if (!string.IsNullOrEmpty(d.Path) && LooksLikePath(d.Path)) yield return "path:" + d.Path;
    }

    private static bool LooksLikePath(string? p) => p is { Length: > 3 } && (p[1] == ':' || p.StartsWith(@"\\", StringComparison.Ordinal));

    private static bool Mentions(AuditItem a, Incident inc) =>
        a.Data.Values.Any(v => v is not null && inc.Paths.Contains(v))
        || inc.Paths.Any(p => a.Message.Contains(Path.GetFileName(p), StringComparison.OrdinalIgnoreCase) && Path.GetFileName(p).Length > 4)
        || inc.VaultIds.Any(id => a.Data.Values.Contains(id));

    private static string? Describe(AuditItem a)
    {
        var parts = new List<string>();
        if (a.Data.TryGetValue("by", out var by) && by is not null) parts.Add("by " + by);
        if (a.Data.TryGetValue("result", out var r) && r is not null) parts.Add(r);
        return parts.Count == 0 ? null : string.Join(" · ", parts);
    }

    private static IncidentStatus StatusOf(Incident inc)
    {
        var contained = inc.Detections.Any(d => d.Action.StartsWith("Quarantined", StringComparison.OrdinalIgnoreCase)
                                                || d.Action.StartsWith("Stopped", StringComparison.OrdinalIgnoreCase)
                                                || d.Action.StartsWith("Removed", StringComparison.OrdinalIgnoreCase)
                                                || d.Action.Equals("Fixed", StringComparison.OrdinalIgnoreCase))
                        || inc.Timeline.Any(t => t.Kind == TimelineKind.Backup)
                        || (inc.Paths.Count > 0 && inc.Paths.All(p => !File.Exists(p)));
        if (contained) return IncidentStatus.Contained;
        return inc.Severity >= Severity.High ? IncidentStatus.NeedsReview : IncidentStatus.Informational;
    }
}
