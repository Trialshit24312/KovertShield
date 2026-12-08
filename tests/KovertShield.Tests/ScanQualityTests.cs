using KovertShield.Core;
using KovertShield.Core.Scanning;
using KovertShield.Core.Scanning.Modules;
using KovertShield.Core.Security;
using Xunit;

namespace KovertShield.Tests;

/// <summary>Fixes from a real Quick scan (2026-12-08): readable Code Integrity alerts, driver context, hashes and engine on detections.</summary>
public class ScanQualityTests
{
    private static EventLogHunt.Detection CiEvent(string file, string? process = null) => new(
        new SigmaLite.Rule { Id = "9b72b82d", Title = "CodeIntegrity - Blocked Driver Load With Revoked Certificate", Level = "high", Author = "Nasreddine Bencherchali",
                             FalsePositives = new[] { "Unknown" }, Attack = new[] { "T1543" } },
        2, DateTime.UtcNow.AddDays(-1),
        new Dictionary<string, string?> { ["FileNameBuffer"] = file, ["ProcessNameBuffer"] = process },
        "Microsoft-Windows-CodeIntegrity/Operational");

    [Fact]
    public void Blocked_driver_alert_names_the_driver_and_says_windows_protected_you()
    {
        var f = EventLogHunt.ToFinding(CiEvent(@"\Device\HarddiskVolume3\Windows\gdrv2.sys", @"\Device\HarddiskVolume3\Windows\System32\svchost.exe"));
        Assert.Equal("Windows blocked gdrv2.sys from loading", f.Title);
        Assert.Contains(f.Reasons, r => r == @"Blocked: \Windows\gdrv2.sys (load attempted by svchost.exe)");
        Assert.Contains("the protection worked", f.Detail);
        Assert.DoesNotContain(f.Reasons, r => r.StartsWith("Can also be", StringComparison.Ordinal)); // "Unknown" says nothing
    }

    [Fact]
    public void Blocked_program_keeps_the_rule_wording()
    {
        var f = EventLogHunt.ToFinding(CiEvent(@"\??\C:\Users\a\AppData\Local\Temp\x.dll"));
        Assert.Equal("Windows blocked x.dll from loading", f.Title);
        Assert.DoesNotContain("the protection worked", f.Detail);
        Assert.Contains(f.Reasons, r => r == @"Blocked: C:\Users\a\AppData\Local\Temp\x.dll");
    }

    [Theory]
    [InlineData(@"\Device\HarddiskVolume12\Program Files\X\a.sys", @"\Program Files\X\a.sys")]
    [InlineData(@"\??\C:\Windows\a.sys", @"C:\Windows\a.sys")]
    [InlineData("C:\\a.sys\0", @"C:\a.sys")]
    [InlineData("  ", null)]
    public void Nt_paths_are_made_readable(string raw, string? expected) => Assert.Equal(expected, EventLogHunt.CleanNtPath(raw));

    [Fact]
    public void Scan_detections_carry_the_hash_and_the_scans_engine_stamp()
    {
        var f = new Finding { Key = "file:x", Area = ScanArea.Heuristics, Severity = Severity.Medium, Score = 44, Title = "t", Sha256 = "ABC" };
        var d = Detection.From(f, DateTime.Now, "1.0.115/intel-2026120818");
        Assert.Equal("ABC", d.Sha256);
        Assert.Equal("1.0.115/intel-2026120818", d.Engine);
        Assert.Equal(EngineInfo.Version, Detection.From(f, DateTime.Now).Engine);
    }

    [Fact]
    public void Copies_of_a_file_join_one_incident_through_the_hash()
    {
        var a = Detection.From(new Finding { Key = "file:a", Area = ScanArea.Heuristics, Severity = Severity.Medium, Score = 44, Title = "a", Location = @"C:\Users\u\Downloads\a.exe", Sha256 = "H" }, DateTime.UtcNow);
        var b = Detection.From(new Finding { Key = "file:b", Area = ScanArea.Heuristics, Severity = Severity.Medium, Score = 44, Title = "b", Location = @"C:\Users\u\Desktop\b.exe", Sha256 = "H" }, DateTime.UtcNow);
        Assert.Single(KovertShield.Core.Reporting.IncidentBuilder.Build(new[] { a, b }));
    }
}
