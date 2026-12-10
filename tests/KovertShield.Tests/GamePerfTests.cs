using System.Collections.Generic;
using KovertShield.Core.Native;
using KovertShield.Core.Tuning;
using Xunit;

namespace KovertShield.Tests;

public class GameSettingsTests
{
    private static HardwareProfile Pc(string gpu, double vram, int hz = 144) => new()
    {
        Gpus = new List<GpuInfo> { new() { Name = gpu, Vendor = gpu.Contains("Radeon") ? GpuVendor.Amd : GpuVendor.Nvidia, VramGb = vram } },
        Displays = new List<User32.DisplayInfo> { new("DISPLAY1", "Monitor", true, 2560, 1440, hz, hz) },
    };

    [Theory]
    [InlineData("NVIDIA GeForce RTX 4090", 24, HardwareTier.Ultra)]
    [InlineData("NVIDIA GeForce RTX 3070", 8, HardwareTier.High)]
    [InlineData("NVIDIA GeForce GTX 1660 SUPER", 6, HardwareTier.Mid)]
    [InlineData("NVIDIA GeForce GTX 1050 Ti", 4, HardwareTier.Low)]
    [InlineData("AMD Radeon RX 7900 XTX", 24, HardwareTier.Ultra)]
    public void Hardware_tiers(string gpu, double vram, HardwareTier tier) => Assert.Equal(tier, GameSettings.TierOf(Pc(gpu, vram)));

    [Fact]
    public void Fps_cap_follows_the_monitor()
    {
        Assert.Equal(288, GameSettings.CompetitiveCap(144));
        Assert.Equal(360, GameSettings.CompetitiveCap(240));
        Assert.Equal(144, GameSettings.RefreshHz(Pc("x", 8, 144)));
    }

    [Fact]
    public void Fortnite_ini_is_updated_in_place_and_missing_keys_added()
    {
        var ini = "[/Script/FortniteGame.FortGameUserSettings]\r\nFrameRateLimit=0.000000\r\nbUseVSync=True\r\n\r\n[ScalabilityGroups]\r\nsg.ResolutionQuality=75.000000\r\nsg.ShadowQuality=3\r\n";
        var g = GameSettings.Fortnite("x.ini", HardwareTier.High, 144);
        var (text, changed) = GameSettings.ApplyToText(g, ini);
        Assert.Contains("FrameRateLimit=288.000000", text);
        Assert.Contains("bUseVSync=False", text);
        Assert.Contains("sg.ShadowQuality=0", text);
        Assert.Contains("sg.ViewDistanceQuality=3", text);
        Assert.DoesNotContain("sg.ShadowQuality=3", text);
        Assert.True(changed >= 8);
        // the sections stay where they were
        Assert.True(text.IndexOf("[ScalabilityGroups]") > text.IndexOf("bUseVSync"));
        Assert.Equal(0, GameSettings.ApplyToText(g, text).Changed); // applying twice changes nothing
    }

    [Fact]
    public void Gta_settings_xml_changes_only_existing_values()
    {
        var xml = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<Settings><graphics><GrassQuality value=\"3\" /><MSAA value=\"4\" /><TextureQuality value=\"0\" /></graphics><video><VSync value=\"1\" /></video></Settings>";
        var g = GameSettings.GtaV("settings.xml", HardwareTier.Mid, 8, fivem: true);
        var (text, changed) = GameSettings.ApplyToText(g, xml);
        Assert.Contains("<GrassQuality value=\"0\" />", text);
        Assert.Contains("<MSAA value=\"0\" />", text);
        Assert.Contains("<TextureQuality value=\"2\" />", text);
        Assert.Contains("<VSync value=\"0\" />", text);
        Assert.Equal(4, changed);
        Assert.StartsWith("<?xml", text);
        Assert.Equal("GTA V / FiveM", g.Name);
    }

    [Fact]
    public void Minecraft_options_keep_unknown_lines()
    {
        var opts = "version:3955\nrenderDistance:32\nmaxFps:120\nenableVsync:true\nkey_key.jump:key.keyboard.space\n";
        var g = GameSettings.Minecraft("options.txt", HardwareTier.Mid, 165);
        var (text, _) = GameSettings.ApplyToText(g, opts);
        Assert.Contains("renderDistance:12", text);
        Assert.Contains("maxFps:165", text);
        Assert.Contains("enableVsync:false", text);
        Assert.Contains("key_key.jump:key.keyboard.space", text);
        Assert.DoesNotContain("graphicsMode", text); // not in this file: not added
    }

    [Fact]
    public void Roblox_and_cs2_formats()
    {
        var rbx = "<roblox><Item class=\"UserGameSettings\"><Properties><token name=\"SavedQualityLevel\">0</token><int name=\"GraphicsQualityLevel\">1</int></Properties></Item></roblox>";
        var (t1, c1) = GameSettings.ApplyToText(GameSettings.Roblox("r.xml", HardwareTier.High), rbx);
        Assert.Contains("<token name=\"SavedQualityLevel\">8</token>", t1);
        Assert.Equal(2, c1);

        var vdf = "\"video.cfg\"\n{\n\t\"setting.mat_vsync\"\t\t\"1\"\n\t\"setting.r_low_latency\"\t\t\"0\"\n}\n";
        var (t2, c2) = GameSettings.ApplyToText(GameSettings.Cs2("c.txt", HardwareTier.Mid), vdf);
        Assert.Contains("\"setting.mat_vsync\"\t\t\"0\"", t2);
        Assert.Contains("\"setting.r_low_latency\"\t\t\"1\"", t2);
        Assert.Equal(2, c2);
    }

    [Fact]
    public void Steam_library_folders_are_read() =>
        Assert.Equal(new[] { @"C:\Program Files (x86)\Steam", @"D:\SteamLibrary" },
            GameLibraries.ParseLibraryFolders("\"libraryfolders\"\n{\n\"0\"\n{\n\"path\"\t\t\"C:\\\\Program Files (x86)\\\\Steam\"\n}\n\"1\"\n{\n\"path\"\t\t\"D:\\\\SteamLibrary\"\n}\n}").ToArray());
}

public class GpuDriverTests
{
    private static readonly GpuDriverRelease Nv = new("621.47", "Tue Dec 01, 2026", "https://us.download.nvidia.com/Windows/621.47/621.47-desktop-win10-win11-64bit-international-dch-whql.exe",
        "https://us.download.nvidia.com/Windows/621.47/621.47-notebook-win10-win11-64bit-international-dch-whql.exe", "1.04 GB", GpuDrivers.NvidiaPage, "GeForce Game Ready Driver");
    private static readonly GpuDriverRelease Amd = new("26.11.2", null, "https://drivers.amd.com/drivers/whql-amd-software-adrenalin-edition-26.11.2-win11-b.exe", null, null, GpuDrivers.AmdPage, "AMD Software");

    [Theory]
    [InlineData("32.0.15.6614", "566.14")]
    [InlineData("32.0.16.2147", "621.47")]
    [InlineData("31.0.15.3623", "536.23")]
    public void Nvidia_versions_from_windows_versions(string windows, string nvidia) => Assert.Equal(nvidia, GpuDrivers.NvidiaVersion(windows));

    [Fact]
    public void Older_nvidia_driver_gets_the_right_package()
    {
        var gpu = new GpuInfo { Name = "NVIDIA GeForce RTX 4070 Laptop GPU", Vendor = GpuVendor.Nvidia, DriverVersion = "32.0.15.6614" };
        var s = Assert.Single(GpuDrivers.Check(new[] { gpu }, laptop: true, Nv, Amd, () => null));
        Assert.True(s.CanInstall);
        Assert.Contains("-notebook-", s.DownloadUrl);
        Assert.Equal("566.14", s.Installed);

        var current = new GpuInfo { Name = "NVIDIA GeForce RTX 4070", Vendor = GpuVendor.Nvidia, DriverVersion = "32.0.16.2147" };
        Assert.False(Assert.Single(GpuDrivers.Check(new[] { current }, false, Nv, Amd, () => null)).CanInstall);
    }

    [Fact]
    public void Amd_uses_the_adrenalin_version_and_old_cards_go_to_the_page()
    {
        var rx = new GpuInfo { Name = "AMD Radeon RX 7800 XT", Vendor = GpuVendor.Amd, DriverVersion = "32.0.21025.10016", VramGb = 16 };
        Assert.True(Assert.Single(GpuDrivers.Check(new[] { rx }, false, Nv, Amd, () => "25.9.1")).CanInstall);
        Assert.False(Assert.Single(GpuDrivers.Check(new[] { rx }, false, Nv, Amd, () => "26.11.2")).CanInstall);
        var polaris = new GpuInfo { Name = "Radeon RX 580 Series", Vendor = GpuVendor.Amd, VramGb = 8 };
        var p = Assert.Single(GpuDrivers.Check(new[] { polaris }, false, Nv, Amd, () => "23.9.1"));
        Assert.False(p.CanInstall);
        Assert.Equal(GpuDrivers.AmdPage, p.Page);
    }

    [Fact]
    public void Downloads_only_from_the_makers_servers()
    {
        Assert.True(GpuDrivers.AllowedUrl(GpuVendor.Nvidia, Nv.Url));
        Assert.True(GpuDrivers.AllowedUrl(GpuVendor.Amd, Amd.Url));
        Assert.False(GpuDrivers.AllowedUrl(GpuVendor.Nvidia, "http://us.download.nvidia.com/Windows/621.47/x.exe")); // not HTTPS
        Assert.False(GpuDrivers.AllowedUrl(GpuVendor.Nvidia, "https://us.download.nvidia.com.evil.example/x.exe"));
        Assert.False(GpuDrivers.AllowedUrl(GpuVendor.Amd, Nv.Url)); // NVIDIA host for an AMD card
    }

    [Fact]
    public void Installer_must_be_signed_by_the_maker()
    {
        Assert.True(GpuDrivers.SignedByVendor(GpuVendor.Nvidia, new KovertShield.Core.Native.SignatureInfo(TrustState.Signed, "NVIDIA Corporation", false, false)));
        Assert.False(GpuDrivers.SignedByVendor(GpuVendor.Nvidia, new KovertShield.Core.Native.SignatureInfo(TrustState.Signed, "Totally Legit Drivers LLC", false, false)));
        Assert.False(GpuDrivers.SignedByVendor(GpuVendor.Amd, new KovertShield.Core.Native.SignatureInfo(TrustState.Unsigned, null, false, false)));
    }
}
