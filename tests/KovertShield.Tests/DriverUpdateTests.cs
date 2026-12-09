using System.IO;
using System.Security.Cryptography;
using KovertShield.Core.Security;
using KovertShield.Core.Tuning;
using Xunit;

namespace KovertShield.Tests;

[Collection("network-intel")]
public class DriverUpdateTests
{
    private static DriverOffer Offer(string title = "Intel - Display - 31.0.101.5592", string cls = "Display", string? device = "Intel(R) UHD Graphics",
        string? version = "31.0.101.5592", DateTime? date = null, string? curVersion = "31.0.101.5333", DateTime? curDate = null) =>
        new("6f1c0b6e-1111-4c8e-9d2a-0123456789ab", title, cls, "PCI\\VEN_8086&DEV_9A49", "Intel", "Intel(R) UHD Graphics",
            date ?? new DateTime(2024, 6, 1), version, 1 << 20, device, curVersion, curDate ?? new DateTime(2024, 3, 1), "oem12.inf", "Intel Corporation");

    [Fact]
    public void Newer_driver_is_ready()
    {
        Assert.Equal(DriverOfferStatus.Ready, Offer().Status);
        Assert.True(Offer().CanInstall);
    }

    [Fact]
    public void Older_driver_from_windows_update_is_never_offered()
    {
        // The GPU maker's app installed a newer driver than Windows Update has.
        Assert.Equal(DriverOfferStatus.NotNewer, Offer(version: "31.0.101.4502", date: new DateTime(2023, 6, 1), curVersion: "31.0.101.5592", curDate: new DateTime(2024, 6, 1)).Status);
        Assert.Equal(DriverOfferStatus.NotNewer, Offer(version: "31.0.101.5592", curVersion: "31.0.101.5592").Status);
        // Higher version number but a much older date: something is off, skip it.
        Assert.Equal(DriverOfferStatus.NotNewer, Offer(version: "32.0.0.1", date: new DateTime(2020, 1, 1)).Status);
    }

    [Fact]
    public void Firmware_and_missing_devices_are_skipped()
    {
        Assert.Equal(DriverOfferStatus.Firmware, Offer(title: "Lenovo Ltd. - Firmware - 1.47.0.0", cls: "Firmware").Status);
        Assert.Equal(DriverOfferStatus.Firmware, Offer(title: "Dell - BIOS update 1.20", cls: "System").Status);
        Assert.Equal(DriverOfferStatus.NoDevice, Offer(device: null).Status);
    }

    [Fact]
    public void Without_versions_dates_decide()
    {
        Assert.True(DriverUpdates.IsNewer(null, new DateTime(2025, 1, 2), null, new DateTime(2025, 1, 1)));
        Assert.False(DriverUpdates.IsNewer(null, new DateTime(2025, 1, 1), null, new DateTime(2025, 1, 1)));
        Assert.True(DriverUpdates.IsNewer("1.0", null, null, null)); // device has no driver yet
    }

    [Fact]
    public void Windows_update_output_is_parsed()
    {
        var one = """{"id":"6f1c0b6e-1111-4c8e-9d2a-0123456789ab","title":"Realtek Semiconductor Corp. - Extension - 6.0.9600.1","cls":"Extension","hwid":"HDAUDIO\\FUNC_01","provider":"Realtek","model":"x","size":1234,"date":"2025-02-03","device":"Realtek Audio","curVersion":"6.0.9500.1","curDate":"2024-01-01","curInf":"oem7.inf","curProvider":"Realtek"}""";
        var offers = DriverUpdates.ParseOffers(one);
        var o = Assert.Single(offers);
        Assert.Equal("6.0.9600.1", o.Version);
        Assert.Equal(new DateTime(2025, 2, 3), o.Date);
        Assert.Equal(1234, o.SizeBytes);
        Assert.Equal(DriverOfferStatus.Ready, o.Status);
        Assert.Empty(DriverUpdates.ParseOffers("[]"));
        Assert.Equal(2, DriverUpdates.ParseOffers("[" + one + "," + one + "]").Count);
    }

    private static DriverPackage Pkg(string inf, string version, bool inUse = false, bool boot = false, string name = "nv_dispi.inf", string provider = "NVIDIA") =>
        new(inf, $@"C:\Windows\System32\DriverStore\FileRepository\{name}_amd64_{inf}\{name}", provider, "Display", version, null, boot, inUse, 900L << 20);

    [Fact]
    public void Only_superseded_unused_non_boot_packages_are_old()
    {
        var all = new[]
        {
            Pkg("oem10.inf", "32.0.15.6094"),
            Pkg("oem11.inf", "32.0.15.6590"),
            Pkg("oem12.inf", "32.0.15.6614", inUse: true),   // newest, in use
            Pkg("oem13.inf", "31.0.15.5222", boot: true),   // boot-critical: kept
            Pkg("oem20.inf", "1.0.0.0", name: "lonely.inf"), // only version: kept even if unused
            Pkg("oem21.inf", "2.0", inUse: true, name: "other.inf", provider: "Other"),
            Pkg("oem22.inf", "1.0", name: "other.inf", provider: "Someone else"), // different provider: not a version of it
        };
        var old = DriverUpdates.OldPackages(all).Select(p => p.Inf).OrderBy(x => x).ToArray();
        Assert.Equal(new[] { "oem10.inf", "oem11.inf" }, old);
    }

    [Fact]
    public void Old_in_use_package_is_kept_even_when_not_newest()
    {
        var all = new[] { Pkg("oem1.inf", "2.0"), Pkg("oem2.inf", "1.0", inUse: true) };
        Assert.Empty(DriverUpdates.OldPackages(all));
    }

    [Fact]
    public void Driver_store_output_keeps_only_third_party_packages()
    {
        var json = """[{"inf":"oem3.inf","path":"C:\\Windows\\System32\\DriverStore\\FileRepository\\a.inf_amd64_1\\a.inf","provider":"A","cls":"Net","version":"1.2.3.4","date":"2024-05-06","boot":false,"inuse":true},{"inf":"netrtwlane.inf","path":"x","provider":"Microsoft","cls":"Net","version":"1","date":null,"boot":false,"inuse":false}]""";
        var p = Assert.Single(DriverUpdates.ParsePackages(json));
        Assert.Equal("oem3.inf", p.Inf);
        Assert.True(p.InUse);
        Assert.Equal("a.inf", p.Name);
    }

    [Fact]
    public void New_driver_files_on_the_vulnerable_list_are_caught()
    {
        var dir = Path.Combine(Path.GetTempPath(), "kovert-drv-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(Path.Combine(dir, "sub"));
        try
        {
            var bad = Path.Combine(dir, "sub", "rtcore64.sys");
            File.WriteAllBytes(bad, new byte[] { 1, 2, 3, 4, 5 });
            File.WriteAllBytes(Path.Combine(dir, "fine.sys"), new byte[] { 9, 9, 9 });
            var sha = Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(bad)));
            DriverIntel.AddForTest(new DriverIntelEntry(sha, false, "RTCore64.sys", "MSI Afterburner", "test"));
            var found = DriverUpdates.BadDriverFiles(new[] { dir });
            Assert.Equal("rtcore64.sys (vulnerable)", Assert.Single(found));
        }
        finally { DriverIntel.ClearForTest(); Directory.Delete(dir, true); }
    }
}
