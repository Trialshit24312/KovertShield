using System.IO;
using System.Text;
using KovertShield.Core;
using KovertShield.Core.Native;
using KovertShield.Core.Scanning;
using KovertShield.Core.Scanning.Modules;
using KovertShield.Core.Security;
using KovertShield.Core.Tuning;
using Xunit;

namespace KovertShield.Tests;

public class EntryPointTests
{
    /// <summary>A minimal PE: one section at RVA 0x1000 stored at file offset 0x400, entry point RVA 0x1010 (file offset 0x410).</summary>
    internal static byte[] TinyPe(int markerAt)
    {
        var d = new byte[0x800];
        d[0] = (byte)'M'; d[1] = (byte)'Z';
        BitConverter.GetBytes(0x40).CopyTo(d, 0x3C);
        Encoding.ASCII.GetBytes("PE\0\0").CopyTo(d, 0x40);
        BitConverter.GetBytes((ushort)1).CopyTo(d, 0x40 + 6);
        BitConverter.GetBytes((ushort)0xE0).CopyTo(d, 0x40 + 20);
        int opt = 0x40 + 24;
        BitConverter.GetBytes((ushort)0x10B).CopyTo(d, opt);
        BitConverter.GetBytes(0x1010).CopyTo(d, opt + 16);
        BitConverter.GetBytes(0x200).CopyTo(d, opt + 36);
        int sec = opt + 0xE0;
        BitConverter.GetBytes(0x1000).CopyTo(d, sec + 8);
        BitConverter.GetBytes(0x1000).CopyTo(d, sec + 12);
        BitConverter.GetBytes(0x200).CopyTo(d, sec + 16);
        BitConverter.GetBytes(0x400).CopyTo(d, sec + 20);
        Encoding.ASCII.GetBytes("EPMARKER").CopyTo(d, markerAt);
        return d;
    }

    [Fact]
    public void Entry_point_is_mapped_through_its_section() => Assert.Equal(0x410, YaraLite.PeEntryPoint(TinyPe(0x500)));

    [Fact]
    public void Non_pe_data_has_no_entry_point() => Assert.Equal(long.MinValue, YaraLite.PeEntryPoint(Encoding.ASCII.GetBytes("hello world, not a program at all.................................")));

    [Theory]
    [InlineData(0x410, 1)]
    [InlineData(0x500, 0)]
    public void String_at_entry_point(int markerAt, int hits)
    {
        const string rule = """
            {"rules":[{"name":"EP","desc":"","author":"ReversingLabs","lic":"MIT","score":85,"z":false,
              "strings":[{"t":"s","v":"EPMARKER","w":false,"a":true,"i":false,"f":false}],
              "cond":["at",0,["ep"]]}]}
            """;
        var y = YaraLite.Load(new MemoryStream(Encoding.UTF8.GetBytes(rule)));
        Assert.Equal(hits, y.Scan(TinyPe(markerAt)).Count);
    }
}

public class CertBlocklistTests
{
    [Fact]
    public void Serial_formats_are_the_same_serial()
    {
        Assert.Equal("ab12", CertIntel.NormalizeSerial("00:AB:12"));
        Assert.Equal("ab12", CertIntel.NormalizeSerial("00AB12"));
    }

    [Fact]
    public void Match_needs_serial_and_subject()
    {
        CertIntel.AddForTest(new BlockedCert("0A:BC:DE:F0", "Shady Soft LLC", "Certificate used for digitally signing malware."));
        try
        {
            Assert.NotNull(CertIntel.Lookup("0ABCDEF0", "CN=Shady Soft LLC, O=Shady Soft LLC, C=US"));
            Assert.Null(CertIntel.Lookup("0ABCDEF0", "CN=Someone Else"));
            Assert.Null(CertIntel.Lookup("0ABCDEF1", "CN=Shady Soft LLC"));
        }
        finally { CertIntel.ClearForTest(); }
    }

    [Fact]
    public void Blocklist_entries_name_who_listed_them()
    {
        Assert.Equal("abuse.ch", new BlockedCert("ab12", "X", "Certificate used for digitally signing malware (abuse.ch CSCB)").Source);
        Assert.Equal("ReversingLabs", new BlockedCert("ab12", "X", "Certificate used for digitally signing malware.").Source);
        var stolen = new BlockedCert("ab12", "X", "Stolen certificate that leaked to criminals (abuse.ch CSCB: stolen)");
        Assert.True(stolen.Leaked);
    }

    [Fact]
    public void Blocked_certificate_survives_the_trusted_signature_discount()
    {
        var ev = new FileEvidence(@"C:\Program Files\Tool\tool.exe")
        {
            Signature = new SignatureInfo(TrustState.Signed, "Shady Soft LLC", false, false),
        };
        ev.Add(new Signal(SignalKind.BlockedCertificate, 70, "Signed with a certificate known to be used for signing malware"));
        Assert.True(FileAnalyzer.Score(ev) >= 70);

        var leaked = new FileEvidence(@"C:\Program Files\Tool\old.exe") { Signature = new SignatureInfo(TrustState.Signed, "Adobe Systems", false, false) };
        leaked.Add(new Signal(SignalKind.BlockedCertificate, 45, "Signed with a code-signing certificate that leaked"));
        Assert.Equal(Severity.Medium, FileAnalyzer.SeverityFor(FileAnalyzer.Score(leaked)));
    }
}

public class DriverCapabilityTests
{
    private static HashSet<string> Set(params string[] s) => new(s, StringComparer.OrdinalIgnoreCase);

    [Fact]
    public void Hardware_tool_driver_profile()
    {
        var caps = DriverModule.CapabilitiesOf(Set("IoCreateDevice", "IoCreateSymbolicLink", "MmMapIoSpace", "HalGetBusDataByOffset"), false);
        Assert.Contains(DriverModule.Capability.PhysicalMemory, caps);
        Assert.Contains(DriverModule.Capability.HardwarePorts, caps);
    }

    [Fact]
    public void Device_drivers_mapping_their_own_registers_are_not_flagged()
    {
        Assert.Empty(DriverModule.CapabilitiesOf(Set("IoCreateDevice", "IoCreateSymbolicLink", "MmMapIoSpace"), false));
        Assert.Empty(DriverModule.CapabilitiesOf(Set("MmMapIoSpace", "HalGetBusDataByOffset", "ZwTerminateProcess", "ZwOpenProcess"), false)); // no device for programs
    }

    [Fact]
    public void Process_killer_profile()
    {
        var caps = DriverModule.CapabilitiesOf(Set("IoCreateSymbolicLink", "ZwTerminateProcess", "PsLookupProcessByProcessId"), false);
        Assert.Equal(new[] { DriverModule.Capability.KillProcesses }, caps.ToArray());
        var f = DriverModule.CheckCapabilities(new DriverModule.DriverFile(@"C:\Windows\System32\drivers\killer.sys", "killer", 3, true, "Some Vendor"), caps, "AA");
        Assert.NotNull(f);
        Assert.Equal(Severity.Low, f!.Severity);
        Assert.Null(DriverModule.CheckCapabilities(new DriverModule.DriverFile(@"C:\Windows\System32\drivers\ms.sys", "ms", 3, true, "Microsoft Corporation · Microsoft Windows"), caps, "BB"));
    }

    [Fact]
    public void Imports_are_read_from_a_real_pe()
    {
        if (OperatingSystem.IsWindows())
        {
            // 64-bit .NET assemblies have no import table, so read a native Windows program (PE32+).
            var names = PeImports.Read(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), "where.exe"));
            Assert.True(names.Count > 5, $"only {names.Count} imports");
        }
        else
        {
            var names = PeImports.Read(typeof(DriverCapabilityTests).Assembly.Location);
            Assert.Contains("_CorDllMain", names);
        }
    }
}

public class VaultListPrivacyTests
{
    private static UserProfile P(string sid, string root) => new(sid, root, root.Split('\\').Last(), true, "", "", "", "", "", "");

    [Fact]
    public void Users_see_system_wide_and_their_own_backups_only()
    {
        var alice = P("S-1-5-21-1-1001", @"C:\Users\alice");
        var bob = P("S-1-5-21-1-1002", @"C:\Users\bob");
        var all = new[] { alice, bob };
        VaultEntry E(params string[] originals) => new() { Records = originals.Select(o => new VaultRecord { Original = o }).ToList() };

        Assert.True(KovertShield.Core.Service.ScanHost.VisibleTo(E(@"C:\Users\alice\Downloads\bad.exe"), alice, all));
        Assert.False(KovertShield.Core.Service.ScanHost.VisibleTo(E(@"C:\Users\bob\Downloads\bad.exe"), alice, all));
        Assert.False(KovertShield.Core.Service.ScanHost.VisibleTo(E(@"HKU\S-1-5-21-1-1002\Software\Microsoft\Windows\CurrentVersion\Run"), alice, all));
        Assert.True(KovertShield.Core.Service.ScanHost.VisibleTo(E(@"HKLM\SOFTWARE\Policies\Microsoft\Windows Defender"), alice, all));
        Assert.True(KovertShield.Core.Service.ScanHost.VisibleTo(E(@"C:\Program Files\Bad\bad.exe"), alice, all));
        Assert.False(KovertShield.Core.Service.ScanHost.VisibleTo(E(@"C:\Users\bobby\x.exe", @"C:\Users\bob\y.exe"), alice, all));
        Assert.True(KovertShield.Core.Service.ScanHost.VisibleTo(E(@"C:\Users\bobby\x.exe"), alice, all)); // "bobby" isn't bob
    }
}

public class DataVersionTests
{
    [Theory]
    [InlineData("{\"source\":\"x\",\"version\":\"20261206\",\"rules\":[]}", "20261206")]
    [InlineData("{\"source\":\"x\",\"built\":\"2026-12-03\",\"products\":[]}", "2026-12-03")]
    [InlineData("{\"source\":\"x\",\"commit\":\"76e369\",\"rules\":[]}", null)]
    public void Reads_the_stamp_and_rewinds(string json, string? expected)
    {
        var ms = new MemoryStream(Encoding.UTF8.GetBytes(json));
        Assert.Equal(expected, KovertIntel.DataVersion(ms));
        Assert.Equal(0, ms.Position);
    }
}

public class PerformanceAdditionsTests
{
    [Fact]
    public void Heaviest_apps_first_and_protected_ones_cannot_be_ended()
    {
        var apps = new[]
        {
            new AppUse("chrome", "Google Chrome", 24, 3, 3L << 30, true, null),          // 3 GB, light CPU
            new AppUse("Code", "Visual Studio Code", 6, 40, 900L << 20, true, null),     // busy
            new AppUse("notepad", "Notepad", 1, 0, 20L << 20, true, null),
        };
        var ranked = ResourceUse.Rank(apps, 2);
        Assert.Equal(new[] { "Code", "chrome" }, ranked.Select(a => a.Name).ToArray());
        Assert.False(ResourceUse.CanEnd("explorer"));
        Assert.False(ResourceUse.CanEnd("vgc"));
        Assert.False(ResourceUse.CanEnd("RobloxPlayerBeta"));
        Assert.True(ResourceUse.CanEnd("chrome"));
        Assert.Equal("1 process", apps[2].ProcessesText);
    }

    [Fact]
    public void New_tweaks_are_in_the_catalog_with_sensible_goals()
    {
        var all = KovertShield.Core.Tuning.Tweaks.TweakCatalog.CreateAll().ToDictionary(t => t.Id);
        foreach (var id in new[] { "power-throttling-off", "startup-delay-off", "delivery-optimization-off", "storage-sense", "recall-off", "activity-history-off" })
            Assert.True(all.ContainsKey(id), id);
        Assert.False(all["power-throttling-off"].Goals.Contains(TuningGoal.Work));
        Assert.False(all["power-throttling-off"].AppliesTo(new HardwareProfile { IsLaptop = true }));
        Assert.False(all["recall-off"].AppliesTo(new HardwareProfile { OsBuild = 22631 }));
    }

    [Fact]
    public void Windows_inbox_driver_date_is_not_an_old_driver()
    {
        var g = new GpuInfo { DriverDate = new DateTime(2006, 6, 21) };
        Assert.True(g.InboxDriver);
        Assert.Equal(0, g.DriverAgeDays);
    }

    [Theory]
    [InlineData(1, "threat", "1 threat")]
    [InlineData(0, "threat", "0 threats")]
    [InlineData(1204, "file", "1,204 files")]
    public void Counts_read_naturally(long n, string word, string expected) =>
        Assert.Equal(expected, Fmt.Count(n, word).Replace(' ', ','));
}
