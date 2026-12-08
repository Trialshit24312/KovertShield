using KovertShield.Core;
using KovertShield.Core.Reporting;
using KovertShield.Core.Scanning;
using KovertShield.Core.Security;
using Xunit;

namespace KovertShield.Tests;

/// <summary>Milestone 4: incidents, timelines, reports, intel source reliability and expiry.</summary>
public class IncidentTests
{
    private static readonly DateTime T0 = new(2026, 12, 1, 10, 0, 0, DateTimeKind.Utc);

    private static Detection D(string id, int minutes, string? path = null, string? sha = null, Severity sev = Severity.High,
        Confidence conf = Confidence.High, string action = "Waiting for your decision", string title = "Dangerous file") =>
        new(id, "guard", "File", sev, 80, conf, title, "", path, sha, new[] { "reason " + id }, "e", action, T0.AddMinutes(minutes), null);

    [Fact]
    public void Same_file_or_hash_becomes_one_incident()
    {
        var list = IncidentBuilder.Build(new[]
        {
            D("a", 0, @"C:\Users\x\Downloads\setup.exe", "AA"),
            D("b", 5, @"C:\Users\x\AppData\Roaming\svc.exe", "AA"),       // same hash, copied elsewhere
            D("c", 9, @"C:\Users\x\AppData\Roaming\svc.exe"),             // same path as b
            D("d", 30, @"C:\Users\x\Desktop\other.exe", "BB"),
        });
        Assert.Equal(2, list.Count);
        var big = list.Single(i => i.Detections.Count == 3);
        Assert.Equal(2, big.Paths.Count);
        Assert.Contains("AA", big.Hashes);
        Assert.Equal(3, big.Timeline.Count(t => t.Kind == TimelineKind.Detection));
    }

    [Fact]
    public void Repeats_far_apart_are_separate_incidents_and_low_severity_is_left_out()
    {
        var list = IncidentBuilder.Build(new[]
        {
            D("same", 0, @"C:\a.exe"),
            D("same", (int)TimeSpan.FromDays(10).TotalMinutes, @"C:\a.exe"),
            D("low", 1, @"C:\b.exe", sev: Severity.Low),
        });
        Assert.Equal(2, list.Count);
        Assert.All(list, i => Assert.Single(i.Detections));
    }

    [Fact]
    public void Timeline_brings_in_backups_network_and_actions_in_order()
    {
        const string path = @"C:\Users\x\AppData\Roaming\rat.exe";
        var vault = new VaultEntry { Id = "v1", CreatedAt = T0.AddMinutes(2).ToLocalTime(), Label = "Kovert Guard: rat.exe", Category = "Threat", Reason = "Quarantined" };
        vault.Records.Add(new VaultRecord { Kind = VaultItemKind.File, Original = path });
        var net = new NetRecord(path, "198.51.100.7", 4444, T0.AddMinutes(-30), T0, 12, "AsyncRAT (abuse.ch ThreatFox)");
        var audit = new[]
        {
            new AuditItem(T0.AddMinutes(3), "guard.act", "service", "info", "Restore: rat.exe", new Dictionary<string, string?> { ["path"] = path, ["by"] = "PC\\me", ["result"] = "Restored" }, "SYSTEM"),
            new AuditItem(T0.AddMinutes(4), "vault.delete", "service", "info", "Deleted", new Dictionary<string, string?> { ["entry"] = "v1" }, "SYSTEM"),
            new AuditItem(T0.AddMinutes(5), "guard.act", "service", "info", "Unrelated", new Dictionary<string, string?> { ["path"] = @"C:\other.exe" }, "SYSTEM"),
        };
        var inc = IncidentBuilder.Build(new[] { D("x", 1, path, action: "Quarantined in the Recovery Vault") }, new[] { vault }, new[] { net }, audit).Single();
        Assert.Equal(new[] { TimelineKind.Network, TimelineKind.Detection, TimelineKind.Backup, TimelineKind.Action, TimelineKind.Action },
            inc.Timeline.Select(t => t.Kind));
        Assert.Equal(IncidentStatus.Contained, inc.Status);
        Assert.Contains("v1", inc.VaultIds);
        Assert.Contains("AsyncRAT", inc.Timeline[0].Title);
    }

    [Fact]
    public void Status_follows_what_was_done()
    {
        var open = IncidentBuilder.Build(new[] { D("n", 0, path: null, sev: Severity.High) }).Single();
        Assert.Equal(IncidentStatus.NeedsReview, open.Status);
        var info = IncidentBuilder.Build(new[] { D("m", 0, path: null, sev: Severity.Medium) }).Single();
        Assert.Equal(IncidentStatus.Informational, info.Status);
        var stopped = IncidentBuilder.Build(new[] { D("s", 0, action: "Stopped before it could finish") }).Single();
        Assert.Equal(IncidentStatus.Contained, stopped.Status);
    }

    [Fact]
    public void Incident_takes_the_worst_severity_and_highest_confidence()
    {
        var inc = IncidentBuilder.Build(new[]
        {
            D("a", 0, @"C:\z.exe", sev: Severity.Medium, conf: Confidence.Confirmed),
            D("b", 1, @"C:\z.exe", sev: Severity.Critical, conf: Confidence.Low, title: "Worst"),
        }).Single();
        Assert.Equal(Severity.Critical, inc.Severity);
        Assert.Equal(Confidence.Confirmed, inc.Confidence);
        Assert.Equal("Worst", inc.Title);
    }

    [Fact]
    public void Audit_lines_parse_and_bad_lines_are_skipped()
    {
        var a = AuditItem.Parse("{\"time\":\"2026-12-01T10:00:00.0000000Z\",\"type\":\"scan.fix\",\"component\":\"service\",\"severity\":\"info\",\"message\":\"Quarantine: x\",\"data\":{\"location\":\"C:\\\\x.exe\",\"n\":3},\"user\":\"SYSTEM\"}");
        Assert.NotNull(a);
        Assert.Equal(@"C:\x.exe", a!.Data["location"]);
        Assert.Equal("3", a.Data["n"]);
        Assert.Equal(DateTimeKind.Utc, a.Time.Kind);
        Assert.Null(AuditItem.Parse("not json"));
        Assert.Null(AuditItem.Parse("{\"type\":\"x\"}"));
    }
}

public class ReportTests
{
    private static ReportData Sample(string title, string path)
    {
        var d = new Detection("id", "guard", "File", Severity.Critical, 100, Confidence.Confirmed, title, "", path, "AB", new[] { "<b>reason</b>" },
            "1.0/intel-1", "Quarantined", DateTime.UtcNow, 900);
        var inc = IncidentBuilder.Build(new[] { d });
        return new ReportData(DateTime.UtcNow, DateTime.UtcNow.AddDays(-30), DateTime.UtcNow, "PC<1>", "v1.0", "1.0/intel-1", "2026-12-08",
            inc, new[] { d }, new List<IntelSourceStatus>(), new List<NetRecord>(), null, "Kovert Guard is on");
    }

    [Fact]
    public void Html_report_escapes_everything_from_the_pc()
    {
        var html = ReportWriter.Html(Sample("<script>alert(1)</script>", @"C:\Users\x\Downloads\<img src=x onerror=alert(1)>.exe"));
        Assert.DoesNotContain("<script>alert", html);
        Assert.DoesNotContain("<img src=x", html);
        Assert.DoesNotContain("<b>reason</b>", html);
        Assert.Contains("&lt;script&gt;", html);
        Assert.Contains("PC&lt;1&gt;", html);
        Assert.Contains("default-src 'none'", html); // no scripts can run even if something slipped through
        Assert.DoesNotContain("<script", html, StringComparison.OrdinalIgnoreCase);
    }

    [Theory]
    [InlineData("=HYPERLINK(\"http://x\")", "\"'=HYPERLINK(\"\"http://x\"\")\"")]
    [InlineData("+cmd", "\"'+cmd\"")]
    [InlineData("-2+3", "\"'-2+3\"")]
    [InlineData("@SUM(A1)", "\"'@SUM(A1)\"")]
    [InlineData("plain, text", "\"plain, text\"")]
    [InlineData("", "\"\"")]
    public void Csv_cells_are_quoted_and_formulas_defused(string input, string expected) => Assert.Equal(expected, ReportWriter.CsvCell(input));

    [Fact]
    public void Csv_and_json_have_every_detection()
    {
        var r = Sample("=cmd|' /C calc'!A0", @"C:\a.exe");
        var csv = ReportWriter.Csv(r).Split('\n', StringSplitOptions.RemoveEmptyEntries);
        Assert.Equal(2, csv.Length);
        Assert.Contains("\"'=cmd", csv[1]);
        var json = System.Text.Json.JsonDocument.Parse(ReportWriter.Json(r)).RootElement;
        Assert.Equal(1, json.GetProperty("detections").GetArrayLength());
        Assert.Equal("Critical", json.GetProperty("incidents")[0].GetProperty("severity").GetString());
    }
}

[Collection("network-intel")]
public class IntelSourceTests
{
    [Fact]
    public void Reliability_sets_match_confidence()
    {
        Assert.Equal(Confidence.Confirmed, IntelSources.ConfidenceFor("feodo"));
        Assert.Equal(Confidence.High, IntelSources.ConfidenceFor("threatfox"));
        Assert.Equal(Confidence.Medium, IntelSources.ConfidenceFor("c2intel"));
        Assert.Equal(Confidence.Medium, IntelSources.ConfidenceFor("something-new"));
    }

    [Fact]
    public void Every_network_source_is_described()
    {
        foreach (var id in new[] { "feodo", "threatfox", "c2intel" }) Assert.NotNull(IntelSources.Find(id));
        Assert.All(IntelSources.All, s => Assert.StartsWith("https://", s.Url));
        Assert.Equal(IntelSources.All.Count, IntelSources.All.Select(s => s.Id).Distinct().Count());
    }

    [Fact]
    public void Indicator_ages()
    {
        var now = new DateTime(2026, 12, 8, 0, 0, 0, DateTimeKind.Utc);
        var (fresh, soon, expired) = IntelSources.Ages(new DateTime?[] { now.AddDays(-1), now.AddDays(-6), now.AddDays(-25), now.AddDays(-31), null }, now);
        Assert.Equal(2, fresh);
        Assert.Equal(1, soon);
        Assert.Equal(1, expired);
    }

    [Fact]
    public void Expired_servers_no_longer_match()
    {
        var old = new C2Server("203.0.113.50", 443, "Emotet", "feodo", DateTime.UtcNow.AddDays(-45));
        var recent = old with { Ip = "203.0.113.51", Seen = DateTime.UtcNow.AddDays(-2) };
        Assert.True(old.Expired);
        Assert.False(recent.Expired);
        Assert.False(new C2Server("1.2.3.4", 0, "x", "feodo").Expired);
        NetworkIntel.AddForTest(old);
        NetworkIntel.AddForTest(recent);
        try
        {
            Assert.Null(NetworkIntel.Match("203.0.113.50", 443));
            Assert.NotNull(NetworkIntel.Match("203.0.113.51", 443));
        }
        finally { NetworkIntel.Reset(); }
    }
}

public class ThreatFilterTests
{
    private static Detection D(string source, string category, Severity sev) =>
        new("x", source, category, sev, 50, Confidence.Medium, "t", "", null, null, Array.Empty<string>(), "e", "Open", DateTime.UtcNow, null);

    [Theory]
    [InlineData("scan", "System", Severity.Medium, false)]     // "UAC never prompts administrators"
    [InlineData("scan", "Settings", Severity.Medium, false)]
    [InlineData("scan", "Updates", Severity.Medium, false)]
    [InlineData("scan", "System", Severity.Critical, true)]    // fake antivirus registration with Defender off
    [InlineData("scan", "Heuristics", Severity.Medium, true)]
    [InlineData("scan", "Startup", Severity.Medium, true)]
    [InlineData("guard", "Startup", Severity.Medium, true)]
    [InlineData("guard", "File", Severity.Low, false)]
    public void Settings_findings_stay_out_of_threat_history(string source, string category, Severity sev, bool expected) =>
        Assert.Equal(expected, IncidentBuilder.IsThreat(D(source, category, sev)));
}
