using System.Globalization;
using System.Text.RegularExpressions;
using System.Xml.Linq;
using Microsoft.Win32;
using KovertShield.Core.Native;
using KovertShield.Core.Security;
using KovertShield.Core.Util;

namespace KovertShield.Core.Tuning.Tweaks;

public static class TweakCatalog
{
    private static readonly TuningGoal[] Game = { TuningGoal.Gaming, TuningGoal.Streaming };
    private static readonly TuningGoal[] GameOnly = { TuningGoal.Gaming };
    private static readonly TuningGoal[] AllButWork = { TuningGoal.Gaming, TuningGoal.Streaming, TuningGoal.Balanced };
    private static readonly TuningGoal[] Everyone = { TuningGoal.Gaming, TuningGoal.Streaming, TuningGoal.Balanced, TuningGoal.Work };

    public static List<Tweak> CreateAll()
    {
        var list = new List<Tweak>
        {
            // ---------------------------------------------------------------- Windows
            new PowerPlanTweak(),
            new RegistryTweak("game-mode", "Game Mode on",
                "Windows prioritizes the game you're playing and pauses Windows Update installs/notifications while you play.",
                TweakCategory.Windows, "Medium", AllButWork, new[]
                {
                    new RegSetting(@"HKCU\Software\Microsoft\GameBar", "AutoGameModeEnabled", RegistryValueKind.DWord, 1),
                    new RegSetting(@"HKCU\Software\Microsoft\GameBar", "AllowAutoGameMode", RegistryValueKind.DWord, 1),
                }),
            new RegistryTweak("hags", "Hardware-accelerated GPU scheduling",
                "Lets the GPU manage its own memory scheduling. Lowers latency on modern GPUs and is required for DLSS Frame Generation.",
                TweakCategory.Windows, "Medium", AllButWork, new[]
                {
                    new RegSetting(@"HKLM\SYSTEM\CurrentControlSet\Control\GraphicsDrivers", "HwSchMode", RegistryValueKind.DWord, 2),
                }, restart: true, applies: hw => hw.OsBuild >= 19041 && hw.Gpus.Any(g => g.IsDiscrete)),
            new RegistryTweak("game-dvr-off", "Turn off background game recording",
                "Xbox Game Bar's always-on background capture costs FPS. You can still record with OBS or the NVIDIA/AMD overlay.",
                TweakCategory.Windows, "Medium", AllButWork, new[]
                {
                    new RegSetting(@"HKCU\System\GameConfigStore", "GameDVR_Enabled", RegistryValueKind.DWord, 0),
                    new RegSetting(@"HKCU\Software\Microsoft\Windows\CurrentVersion\GameDVR", "AppCaptureEnabled", RegistryValueKind.DWord, 0),
                }),
            new WindowedOptimizationsTweak(),
            new RegistryTweak("mmcss-games", "Prioritize games in the multimedia scheduler",
                "Reserves less CPU for background multimedia tasks and removes network throttling while games run. Small but safe gain.",
                TweakCategory.Windows, "Low", GameOnly, new[]
                {
                    new RegSetting(@"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Multimedia\SystemProfile", "SystemResponsiveness", RegistryValueKind.DWord, 10),
                    new RegSetting(@"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Multimedia\SystemProfile", "NetworkThrottlingIndex", RegistryValueKind.DWord, unchecked((int)0xFFFFFFFF)),
                    new RegSetting(@"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Multimedia\SystemProfile\Tasks\Games", "GPU Priority", RegistryValueKind.DWord, 8),
                    new RegSetting(@"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Multimedia\SystemProfile\Tasks\Games", "Priority", RegistryValueKind.DWord, 6),
                    new RegSetting(@"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Multimedia\SystemProfile\Tasks\Games", "Scheduling Category", RegistryValueKind.String, "High"),
                }),
            new GpuPreferenceTweak(),
            new NetworkNoDelayTweak(),
            new RegistryTweak("gamebar-overlay-off", "Stop Xbox Game Bar running in the background",
                "Game Bar's overlay keeps a process running and pops up on the controller's Xbox button. This stops it running in the " +
                "background and opening from the controller; you can still open it with Win+G.",
                TweakCategory.Windows, "Low", AllButWork, new[]
                {
                    new RegSetting(@"HKCU\Software\Microsoft\GameBar", "UseNexusForGameBarEnabled", RegistryValueKind.DWord, 0),
                    new RegSetting(@"HKCU\Software\Microsoft\Windows\CurrentVersion\BackgroundAccessApplications\Microsoft.XboxGamingOverlay_8wekyb3d8bbwe", "Disabled", RegistryValueKind.DWord, 1),
                    new RegSetting(@"HKCU\Software\Microsoft\Windows\CurrentVersion\BackgroundAccessApplications\Microsoft.XboxGamingOverlay_8wekyb3d8bbwe", "DisabledByUser", RegistryValueKind.DWord, 1),
                }),
            new RegistryTweak("power-throttling-off", "Stop Windows throttling background game helpers",
                "Power Throttling slows programs Windows thinks are in the background — on a desktop that can include voice chat, " +
                "overlays and the game's own launcher. Desktops only: laptops keep it for battery life.",
                TweakCategory.Windows, "Low", GameOnly, new[]
                {
                    new RegSetting(@"HKLM\SYSTEM\CurrentControlSet\Control\Power\PowerThrottling", "PowerThrottlingOff", RegistryValueKind.DWord, 1),
                }, applies: hw => !hw.IsLaptop),
            new RegistryTweak("startup-delay-off", "Start your apps without the 10-second delay",
                "Windows waits about 10 seconds after sign-in before it starts your startup apps. Removing the wait makes the PC ready sooner on SSDs.",
                TweakCategory.Windows, "Low", Everyone, new[]
                {
                    new RegSetting(@"HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\Serialize", "StartupDelayInMSec", RegistryValueKind.DWord, 0),
                    new RegSetting(@"HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\Serialize", "WaitForIdleState", RegistryValueKind.DWord, 0),
                }),
            new RegistryTweak("delivery-optimization-off", "Stop Windows Update uploading to other PCs",
                "Delivery Optimization shares update files with other PCs over your internet connection, using upload bandwidth you need for " +
                "games and streams. Updates still download normally from Microsoft.",
                TweakCategory.Windows, "Medium", AllButWork, new[]
                {
                    new RegSetting(@"HKLM\SOFTWARE\Policies\Microsoft\Windows\DeliveryOptimization", "DODownloadMode", RegistryValueKind.DWord, 0),
                }),
            new RegistryTweak("storage-sense", "Clean temporary files automatically every month",
                "Turns on Storage Sense for temporary files only. It never empties the Recycle Bin or touches your Downloads folder.",
                TweakCategory.Windows, "Low", Everyone, new[]
                {
                    new RegSetting(@"HKCU\Software\Microsoft\Windows\CurrentVersion\StorageSense\Parameters\StoragePolicy", "01", RegistryValueKind.DWord, 1),
                    new RegSetting(@"HKCU\Software\Microsoft\Windows\CurrentVersion\StorageSense\Parameters\StoragePolicy", "04", RegistryValueKind.DWord, 1),
                    new RegSetting(@"HKCU\Software\Microsoft\Windows\CurrentVersion\StorageSense\Parameters\StoragePolicy", "2048", RegistryValueKind.DWord, 30),
                    new RegSetting(@"HKCU\Software\Microsoft\Windows\CurrentVersion\StorageSense\Parameters\StoragePolicy", "08", RegistryValueKind.DWord, 0),
                    new RegSetting(@"HKCU\Software\Microsoft\Windows\CurrentVersion\StorageSense\Parameters\StoragePolicy", "32", RegistryValueKind.DWord, 0),
                }, applies: hw => hw.OsBuild >= 17763),

            // ---------------------------------------------------------------- Background apps
            new RegistryTweak("edge-background-off", "Stop Edge running when it's closed",
                "Edge's Startup Boost and background mode keep several Edge processes running from sign-in, even if you never " +
                "open it. Turning both off frees that memory and CPU. Edge may take a moment longer to open the first time. Edge's settings " +
                "page will say \"managed by your organization\" for these two settings.",
                TweakCategory.Windows, "Low", Everyone, new[]
                {
                    new RegSetting(@"HKLM\SOFTWARE\Policies\Microsoft\Edge", "StartupBoostEnabled", RegistryValueKind.DWord, 0),
                    new RegSetting(@"HKLM\SOFTWARE\Policies\Microsoft\Edge", "BackgroundModeEnabled", RegistryValueKind.DWord, 0),
                }),
            new RegistryTweak("chrome-background-off", "Stop Chrome running when it's closed",
                "Chrome keeps running in the background after you close its last window, for extensions and notifications. Turning it " +
                "off frees that memory. Chrome's settings page will say \"managed by your organization\" for this setting.",
                TweakCategory.Windows, "Low", Everyone, new[]
                {
                    new RegSetting(@"HKLM\SOFTWARE\Policies\Google\Chrome", "BackgroundModeEnabled", RegistryValueKind.DWord, 0),
                }, applies: _ => ChromeInstalled()),
            new RegistryTweak("widgets-off", "Turn off the Widgets board",
                "Removes the Widgets news feed from the taskbar and stops the web processes it keeps running in the background.",
                TweakCategory.Windows, "Low", Everyone, new[]
                {
                    new RegSetting(@"HKLM\SOFTWARE\Policies\Microsoft\Dsh", "AllowNewsAndInterests", RegistryValueKind.DWord, 0),
                }, applies: hw => hw.OsBuild >= 22000),
            new RegistryTweak("gamebar-tips-off", "Stop Game Bar's pop-up when a game starts",
                "Stops the \"Press Win+G to open Game Bar\" panel that can steal focus for a moment when a game launches.",
                TweakCategory.Windows, "Low", Game, new[]
                {
                    new RegSetting(@"HKCU\Software\Microsoft\GameBar", "ShowStartupPanel", RegistryValueKind.DWord, 0),
                }),
            new RegistryTweak("menu-delay-short", "Open menus faster",
                "Windows waits 400 ms before opening a submenu when you hover over it. Halving the wait makes menus feel quicker.",
                TweakCategory.Windows, "Low", Everyone, new[]
                {
                    new RegSetting(@"HKCU\Control Panel\Desktop", "MenuShowDelay", RegistryValueKind.String, "200"),
                }),
            new RegistryTweak("transparency-off", "Turn off see-through windows",
                "The blurred, see-through taskbar and Start menu take graphics work. On built-in graphics, turning it off gives that " +
                "back to games. Everything keeps its color, just solid.",
                TweakCategory.Display, "Low", Game, new[]
                {
                    new RegSetting(@"HKCU\Software\Microsoft\Windows\CurrentVersion\Themes\Personalize", "EnableTransparency", RegistryValueKind.DWord, 0),
                }, applies: hw => !hw.Gpus.Any(g => g.IsDiscrete)),

            // ---------------------------------------------------------------- Display
            new RefreshRateTweak(),

            // ---------------------------------------------------------------- Mouse
            new MouseAccelTweak(),
            new MouseSpeedTweak(),

            // ---------------------------------------------------------------- Game
            new FiveMPresetTweak(competitive: true),
            new FiveMPresetTweak(competitive: false),

            // ---------------------------------------------------------------- Privacy & ads
            new RegistryTweak("ads-start", "Stop suggested apps & Start menu ads",
                "Stops Windows silently installing promoted apps (Candy Crush, TikTok…) and showing ads/suggestions in Start and Settings.",
                TweakCategory.Privacy, "Low", Everyone, new[]
                {
                    new RegSetting(@"HKCU\Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager", "SilentInstalledAppsEnabled", RegistryValueKind.DWord, 0),
                    new RegSetting(@"HKCU\Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager", "SystemPaneSuggestionsEnabled", RegistryValueKind.DWord, 0),
                    new RegSetting(@"HKCU\Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager", "SubscribedContent-338388Enabled", RegistryValueKind.DWord, 0),
                    new RegSetting(@"HKCU\Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager", "SubscribedContent-338389Enabled", RegistryValueKind.DWord, 0),
                    new RegSetting(@"HKCU\Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager", "SubscribedContent-353694Enabled", RegistryValueKind.DWord, 0),
                    new RegSetting(@"HKCU\Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager", "SubscribedContent-353696Enabled", RegistryValueKind.DWord, 0),
                    new RegSetting(@"HKCU\Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager", "PreInstalledAppsEnabled", RegistryValueKind.DWord, 0),
                    new RegSetting(@"HKCU\Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager", "OemPreInstalledAppsEnabled", RegistryValueKind.DWord, 0),
                    new RegSetting(@"HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced", "Start_IrisRecommendations", RegistryValueKind.DWord, 0),
                }),
            new RegistryTweak("ads-id", "Turn off advertising ID",
                "Stops apps from using a per-user advertising ID to track you across apps.",
                TweakCategory.Privacy, "Low", Everyone, new[]
                {
                    new RegSetting(@"HKCU\Software\Microsoft\Windows\CurrentVersion\AdvertisingInfo", "Enabled", RegistryValueKind.DWord, 0),
                }),
            new RegistryTweak("ads-tips", "Turn off tips, tricks & \"finish setting up\" nags",
                "Removes the Windows welcome experience, tips notifications and setup nag screens.",
                TweakCategory.Privacy, "Low", Everyone, new[]
                {
                    new RegSetting(@"HKCU\Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager", "SoftLandingEnabled", RegistryValueKind.DWord, 0),
                    new RegSetting(@"HKCU\Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager", "SubscribedContent-310093Enabled", RegistryValueKind.DWord, 0),
                    new RegSetting(@"HKCU\Software\Microsoft\Windows\CurrentVersion\UserProfileEngagement", "ScoobeSystemSettingEnabled", RegistryValueKind.DWord, 0),
                }),
            new RegistryTweak("telemetry-min", "Reduce diagnostic data & stop the telemetry service",
                "Sets diagnostic data to the minimum Windows allows and disables the Connected User Experiences (DiagTrack) service. Doesn't affect updates.",
                TweakCategory.Privacy, "Low", Everyone, new[]
                {
                    new RegSetting(@"HKLM\SOFTWARE\Policies\Microsoft\Windows\DataCollection", "AllowTelemetry", RegistryValueKind.DWord, 1),
                    new RegSetting(@"HKLM\SYSTEM\CurrentControlSet\Services\DiagTrack", "Start", RegistryValueKind.DWord, 4),
                }, restart: true),
            new RegistryTweak("recall-off", "Turn off Recall snapshots",
                "Recall saves a screenshot of your screen every few seconds on Copilot+ PCs. Turning it off stops the snapshots and " +
                "the disk and CPU work they take.",
                TweakCategory.Privacy, "Low", Everyone, new[]
                {
                    new RegSetting(@"HKCU\Software\Policies\Microsoft\Windows\WindowsAI", "DisableAIDataAnalysis", RegistryValueKind.DWord, 1),
                }, applies: hw => hw.OsBuild >= 26100),
            new RegistryTweak("activity-history-off", "Turn off activity history",
                "Stops Windows recording which apps, files and sites you open for the Timeline and \"recommended\" lists.",
                TweakCategory.Privacy, "Low", Everyone, new[]
                {
                    new RegSetting(@"HKLM\SOFTWARE\Policies\Microsoft\Windows\System", "PublishUserActivities", RegistryValueKind.DWord, 0),
                    new RegSetting(@"HKLM\SOFTWARE\Policies\Microsoft\Windows\System", "UploadUserActivities", RegistryValueKind.DWord, 0),
                }),
            new RegistryTweak("bing-start", "Remove Bing web results from Start search",
                "Start menu search only searches your PC — faster and no web ads.",
                TweakCategory.Privacy, "Low", Everyone, new[]
                {
                    new RegSetting(@"HKCU\Software\Policies\Microsoft\Windows\Explorer", "DisableSearchBoxSuggestions", RegistryValueKind.DWord, 1),
                }, restart: true),
        };
        list.AddRange(NvidiaTweaks.Create());
        return list;
    }

    private static bool ChromeInstalled() =>
        new[] { Environment.SpecialFolder.ProgramFiles, Environment.SpecialFolder.ProgramFilesX86, Environment.SpecialFolder.LocalApplicationData }
            .Any(f => File.Exists(Path.Combine(Environment.GetFolderPath(f), "Google", "Chrome", "Application", "chrome.exe")));
}

// ============================================================================ custom tweaks

public sealed class PowerPlanTweak : Tweak
{
    private const string Ultimate = "e9a42b02-d5df-448d-aa00-03f14749eb61";
    private const string High = "8c5e7fda-e8bf-4a96-9a85-a6e23a8c635c";
    private static readonly Regex GuidRx = new(@"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", RegexOptions.IgnoreCase);

    public override string Id => "power-plan";
    public override bool SystemWide => true;
    public override string Name => "High-performance power plan";
    public override string Description => "Keeps the CPU at full speed instead of constantly ramping up and down (fewer stutters). Desktops get Ultimate Performance; laptops get High Performance.";
    public override TweakCategory Category => TweakCategory.Windows;
    public override string Impact => "High";
    public override TuningGoal[] Goals => new[] { TuningGoal.Gaming, TuningGoal.Streaming };

    // Ryzen dual-CCD X3D chips depend on the Balanced plan + Game Mode to park the right cores.
    public override bool AppliesTo(HardwareProfile hw) => !hw.IsX3DDualCcd;

    protected override async Task<TweakState> DetectAsync(HardwareProfile hw)
    {
        var r = await Proc.RunAsync(Proc.Sys("powercfg.exe"), "/getactivescheme");
        // "Power Scheme GUID: 8c5e…  (High performance)" -> "High performance"
        var named = Regex.Match(r.Output, @"\(([^)]+)\)\s*$", RegexOptions.Multiline);
        Current = named.Success ? named.Groups[1].Value.Trim() + " plan" : r.Output.Trim();
        var name = r.Output.ToLowerInvariant();
        return name.Contains("ultimate") || name.Contains("high performance") || name.Contains(High) || name.Contains("kovert")
            ? TweakState.Applied : TweakState.NotApplied;
    }

    protected override async Task<FixResult> ApplyCoreAsync(HardwareProfile hw, VaultTransaction tx)
    {
        var cur = await Proc.RunAsync(Proc.Sys("powercfg.exe"), "/getactivescheme");
        var curGuid = GuidRx.Match(cur.Output).Value;
        TweakStore.Remember(Id, "scheme", curGuid);
        tx.AddRestoreScript("Restore power plan", $"powercfg /setactive {curGuid}");

        string target = High;
        if (!hw.IsLaptop)
        {
            var list = await Proc.RunAsync(Proc.Sys("powercfg.exe"), "/list");
            var line = list.Output.Split('\n').FirstOrDefault(l => l.Contains("Ultimate", StringComparison.OrdinalIgnoreCase));
            if (line is not null) target = GuidRx.Match(line).Value;
            else
            {
                var dup = await Proc.RunAsync(Proc.Sys("powercfg.exe"), $"-duplicatescheme {Ultimate}");
                var g = GuidRx.Matches(dup.Output).Select(m => m.Value).FirstOrDefault(v => !v.Equals(Ultimate, StringComparison.OrdinalIgnoreCase));
                if (g is not null) target = g;
            }
        }
        var set = await Proc.RunAsync(Proc.Sys("powercfg.exe"), $"/setactive {target}");
        if (!set.Ok && target != High) set = await Proc.RunAsync(Proc.Sys("powercfg.exe"), $"/setactive {High}");
        return set.Ok ? FixResult.Ok("Power plan switched.") : FixResult.Fail("This PC doesn't offer a High Performance plan (common on Modern Standby laptops).");
    }

    protected override async Task<FixResult> RevertCoreAsync()
    {
        var g = TweakStore.Get(Id).GetValueOrDefault("scheme");
        if (string.IsNullOrEmpty(g)) return FixResult.Fail("Original plan unknown.");
        var r = await Proc.RunAsync(Proc.Sys("powercfg.exe"), $"/setactive {g}");
        return r.Ok ? FixResult.Ok("Previous power plan restored.") : FixResult.Fail(r.Combined);
    }
}

public sealed class WindowedOptimizationsTweak : Tweak
{
    public override bool ServiceCanApply => true;
    private const string Key = @"HKCU\Software\Microsoft\DirectX\UserGpuPreferences";
    private const string Value = "DirectXUserGlobalSettings";

    public override string Id => "windowed-opt";
    public override string Name => "Optimizations for windowed games";
    public override string Description => "Gives borderless/windowed games (like FiveM in borderless) the same low latency and VRR support as fullscreen.";
    public override TweakCategory Category => TweakCategory.Windows;
    public override TuningGoal[] Goals => new[] { TuningGoal.Gaming, TuningGoal.Streaming, TuningGoal.Balanced };
    public override bool AppliesTo(HardwareProfile hw) => hw.IsWin11;

    private static Dictionary<string, string> Parse(string? s) =>
        (s ?? "").Split(';', StringSplitOptions.RemoveEmptyEntries)
            .Select(p => p.Split('=', 2))
            .Where(p => p.Length == 2)
            .GroupBy(p => p[0])
            .ToDictionary(g => g.Key, g => g.Last()[1]);

    protected override Task<TweakState> DetectAsync(HardwareProfile hw)
    {
        var d = Parse(Reg.GetString(Key, Value));
        Current = Reg.GetString(Key, Value) ?? "default";
        return Task.FromResult(d.GetValueOrDefault("SwapEffectUpgradeEnable") == "1" ? TweakState.Applied : TweakState.NotApplied);
    }

    protected override async Task<FixResult> ApplyCoreAsync(HardwareProfile hw, VaultTransaction tx)
    {
        if (Reg.KeyExists(Key)) await tx.AddRegistryKeyAsync(Key);
        var cur = Reg.GetString(Key, Value);
        TweakStore.Remember(Id, "value", cur);
        var d = Parse(cur);
        d["SwapEffectUpgradeEnable"] = "1";
        return Reg.Set(Key, Value, string.Join("", d.Select(kv => $"{kv.Key}={kv.Value};")), RegistryValueKind.String)
            ? FixResult.Ok("Enabled.") : FixResult.Fail("Registry write failed.");
    }

    protected override Task<FixResult> RevertCoreAsync()
    {
        var orig = TweakStore.Get(Id).GetValueOrDefault("value");
        if (orig is null) Reg.DeleteValue(Key, Value);
        else Reg.Set(Key, Value, orig, RegistryValueKind.String);
        return Task.FromResult(FixResult.Ok("Restored."));
    }
}

public sealed class GpuPreferenceTweak : Tweak
{
    public override bool ServiceCanApply => true;
    private const string Key = @"HKCU\Software\Microsoft\DirectX\UserGpuPreferences";

    // The id stays as it was so changes made by earlier versions can still be reverted.
    public override string Id => "gpu-pref-fivem";
    public override string Name => "Run games on the dedicated GPU";
    public override string Description => "On laptops with two GPUs, Windows sometimes runs games on the weak integrated chip. This pins every game it finds (and FiveM) to the high-performance GPU.";
    public override TweakCategory Category => TweakCategory.Graphics;
    public override string Impact => "High";
    public override TuningGoal[] Goals => new[] { TuningGoal.Gaming, TuningGoal.Streaming, TuningGoal.Balanced };
    public override bool AppliesTo(HardwareProfile hw) => hw.HybridGraphics;

    /// <summary>The per-app value with <c>GpuPreference=2;</c> (high performance), keeping everything else in it.</summary>
    internal static string MergeGpuPreference(string? existing)
    {
        var v = existing ?? "";
        return Regex.IsMatch(v, @"GpuPreference=\d+;") ? Regex.Replace(v, @"GpuPreference=\d+;", "GpuPreference=2;") : v + "GpuPreference=2;";
    }

    private static List<string> Targets(HardwareProfile hw)
    {
        var list = new List<string>();
        if (hw.FiveMPath is not null)
        {
            var exe = Path.Combine(hw.FiveMPath, "FiveM.exe");
            if (File.Exists(exe)) list.Add(exe);
            var sub = Path.Combine(hw.FiveMPath, @"FiveM.app\data\cache\subprocess");
            if (Directory.Exists(sub))
                list.AddRange(Directory.EnumerateFiles(sub, "FiveM_*GTAProcess.exe"));
        }
        List<string> roots;
        try { roots = GameLibraries.All(); } catch { roots = new(); }
        list.AddRange(GameExes(roots));
        return list.Distinct(StringComparer.OrdinalIgnoreCase).ToList();
    }

    /// <summary>Known game programs inside the game library folders.</summary>
    internal static List<string> GameExes(IReadOnlyList<string> roots)
    {
        var list = new List<string>();
        var names = new HashSet<string>(GameOptimizer.GameProcesses, StringComparer.OrdinalIgnoreCase);
        foreach (var root in roots)
        {
            IEnumerable<string> exes;
            try { exes = Directory.EnumerateFiles(root, "*.exe", new EnumerationOptions { RecurseSubdirectories = true, MaxRecursionDepth = 6, IgnoreInaccessible = true }).ToList(); }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { continue; }
            list.AddRange(exes.Where(e => names.Contains(Path.GetFileNameWithoutExtension(e)) && GameOptimizer.IsGameExe(e, roots)));
        }
        return list;
    }

    protected override async Task<TweakState> DetectAsync(HardwareProfile hw)
    {
        var t = await Task.Run(() => Targets(hw));
        Current = $"{t.Count} game(s) found";
        return t.Count > 0 && t.All(x => (Reg.GetString(Key, x) ?? "").Contains("GpuPreference=2;")) ? TweakState.Applied : TweakState.NotApplied;
    }

    protected override async Task<FixResult> ApplyCoreAsync(HardwareProfile hw, VaultTransaction tx)
    {
        if (Reg.KeyExists(Key)) await tx.AddRegistryKeyAsync(Key);
        var t = await Task.Run(() => Targets(hw));
        if (t.Count == 0) return FixResult.Fail("No games found — install or launch a game once, then try again.");
        foreach (var exe in t)
        {
            var current = Reg.GetString(Key, exe);
            if (!TweakStore.Get(Id).ContainsKey(exe)) TweakStore.Remember(Id, exe, current);
            Reg.Set(Key, exe, MergeGpuPreference(current), RegistryValueKind.String);
        }
        return FixResult.Ok($"Pinned {t.Count} game(s) to the dedicated GPU.");
    }

    protected override Task<FixResult> RevertCoreAsync()
    {
        foreach (var (exe, orig) in TweakStore.Get(Id))
        {
            if (orig is null) Reg.DeleteValue(Key, exe);
            else Reg.Set(Key, exe, orig, RegistryValueKind.String);
        }
        return Task.FromResult(FixResult.Ok("Restored."));
    }
}

/// <summary>
/// Turns off delayed ACKs and Nagle's algorithm on the active network adapters, so small TCP packets go out at once.
/// Most games use UDP and won't notice; older games and some launchers that use TCP do.
/// </summary>
public sealed class NetworkNoDelayTweak : Tweak
{
    private const string Root = @"HKLM\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces";
    private static readonly string[] Names = { "TcpAckFrequency", "TCPNoDelay" };

    public override bool SystemWide => true;
    public override string Id => "network-nodelay";
    public override string Name => "Lower network delay for online games";
    public override string Description => "Sends small network packets straight away instead of batching them. Only helps games that use TCP (most use UDP), so expect a small difference at most.";
    public override TweakCategory Category => TweakCategory.Windows;
    public override string Impact => "Low";
    public override TuningGoal[] Goals => new[] { TuningGoal.Gaming, TuningGoal.Streaming };

    /// <summary>Adapters with a real address (DHCP or static, not 0.0.0.0).</summary>
    internal static IEnumerable<string> ActiveInterfaces(IEnumerable<(string Id, string? DhcpIp, string[]? Ips)> all) =>
        all.Where(a => Real(a.DhcpIp) || (a.Ips?.Any(Real) ?? false)).Select(a => a.Id);

    private static bool Real(string? ip) => !string.IsNullOrWhiteSpace(ip) && ip != "0.0.0.0";

    private static List<string> Interfaces() =>
        ActiveInterfaces(Reg.SubKeys(Root).Select(id => (id, Reg.GetString($@"{Root}\{id}", "DhcpIPAddress"), Reg.Get($@"{Root}\{id}", "IPAddress") as string[])))
            .Select(id => $@"{Root}\{id}").ToList();

    protected override Task<TweakState> DetectAsync(HardwareProfile hw)
    {
        var keys = Interfaces();
        Current = $"{keys.Count} active network adapter(s)";
        return Task.FromResult(keys.Count > 0 && keys.All(k => Names.All(n => Reg.GetLong(k, n) == 1)) ? TweakState.Applied : TweakState.NotApplied);
    }

    protected override async Task<FixResult> ApplyCoreAsync(HardwareProfile hw, VaultTransaction tx)
    {
        var keys = Interfaces();
        if (keys.Count == 0) return FixResult.Fail("No connected network adapter was found.");
        var remembered = TweakStore.Get(Id);
        foreach (var k in keys)
        {
            await tx.AddRegistryKeyAsync(k);
            foreach (var n in Names)
            {
                var slot = $"{k}|{n}";
                if (!remembered.ContainsKey(slot)) TweakStore.Remember(Id, slot, Reg.GetLong(k, n)?.ToString(CultureInfo.InvariantCulture));
                Reg.Set(k, n, 1, RegistryValueKind.DWord);
            }
        }
        return FixResult.Ok($"Lower network delay on {keys.Count} adapter(s).");
    }

    protected override Task<FixResult> RevertCoreAsync()
    {
        foreach (var (slot, orig) in TweakStore.Get(Id))
        {
            var cut = slot.LastIndexOf('|');
            if (cut < 0) continue;
            var (k, n) = (slot[..cut], slot[(cut + 1)..]);
            if (orig is null) Reg.DeleteValue(k, n);
            else Reg.Set(k, n, int.Parse(orig, CultureInfo.InvariantCulture), RegistryValueKind.DWord);
        }
        return Task.FromResult(FixResult.Ok("Restored."));
    }
}

public sealed class RefreshRateTweak : Tweak
{
    public override bool SessionTweak => true;
    public override string Id => "refresh-max";
    public override string Name => "Run every monitor at its highest refresh rate";
    public override string Description => "A very common problem: 144/165/240 Hz monitors left at 60 Hz. This switches each display to the fastest rate it supports at its current resolution.";
    public override TweakCategory Category => TweakCategory.Display;
    public override string Impact => "High";
    public override TuningGoal[] Goals => new[] { TuningGoal.Gaming, TuningGoal.Streaming, TuningGoal.Balanced, TuningGoal.Work };

    protected override Task<TweakState> DetectAsync(HardwareProfile hw)
    {
        var d = User32.GetDisplays();
        Current = string.Join(", ", d.Select(x => $"{x.CurrentHz}/{x.MaxHz} Hz"));
        return Task.FromResult(d.Count == 0 ? TweakState.Unknown : d.All(x => x.CurrentHz >= x.MaxHz) ? TweakState.Applied : TweakState.NotApplied);
    }

    protected override Task<FixResult> ApplyCoreAsync(HardwareProfile hw, VaultTransaction tx)
    {
        var changed = new List<string>();
        foreach (var d in User32.GetDisplays().Where(x => x.CurrentHz < x.MaxHz))
        {
            TweakStore.Remember(Id, d.Device, d.CurrentHz.ToString());
            tx.AddNote($"{d.Device} was {d.CurrentHz} Hz");
            if (User32.SetRefreshRate(d.Device, d.MaxHz)) changed.Add($"{d.CurrentHz}→{d.MaxHz} Hz");
        }
        return Task.FromResult(changed.Count > 0 ? FixResult.Ok("Refresh rate: " + string.Join(", ", changed)) : FixResult.Ok("Already at maximum."));
    }

    protected override Task<FixResult> RevertCoreAsync()
    {
        foreach (var (dev, hz) in TweakStore.Get(Id))
            if (int.TryParse(hz, out var h)) User32.SetRefreshRate(dev, h);
        return Task.FromResult(FixResult.Ok("Restored."));
    }
}

public sealed class MouseAccelTweak : Tweak
{
    public override bool SessionTweak => true;
    public override string Id => "mouse-accel-off";
    public override string Name => "Turn off \"Enhance pointer precision\"";
    public override string Description => "Removes Windows mouse acceleration so the same hand movement always moves the same distance — essential for consistent aim.";
    public override TweakCategory Category => TweakCategory.Mouse;
    public override string Impact => "High";
    public override TuningGoal[] Goals => new[] { TuningGoal.Gaming, TuningGoal.Streaming };

    protected override Task<TweakState> DetectAsync(HardwareProfile hw)
    {
        var a = User32.GetMouseAccel();
        Current = a[2] == 0 ? "Off" : "On";
        return Task.FromResult(a[2] == 0 ? TweakState.Applied : TweakState.NotApplied);
    }

    protected override Task<FixResult> ApplyCoreAsync(HardwareProfile hw, VaultTransaction tx)
    {
        var a = User32.GetMouseAccel();
        TweakStore.Remember(Id, "accel", string.Join(",", a));
        tx.AddNote("Mouse acceleration was " + string.Join(",", a));
        return Task.FromResult(User32.SetMouseAccel(new[] { 0, 0, 0 }) ? FixResult.Ok("Mouse acceleration off.") : FixResult.Fail("Windows refused the change."));
    }

    protected override Task<FixResult> RevertCoreAsync()
    {
        var s = TweakStore.Get(Id).GetValueOrDefault("accel") ?? "6,10,1";
        var v = s.Split(',').Select(int.Parse).ToArray();
        return Task.FromResult(User32.SetMouseAccel(v) ? FixResult.Ok("Restored.") : FixResult.Fail("Windows refused the change."));
    }
}

public sealed class MouseSpeedTweak : Tweak
{
    public override bool SessionTweak => true;
    public override string Id => "mouse-speed-1to1";
    public override string Name => "Windows pointer speed 6/11 (1:1)";
    public override string Description => "Notch 6 of 11 is the only setting where Windows doesn't skip or duplicate mouse counts. Set your sensitivity in-game and with your mouse DPI instead.";
    public override TweakCategory Category => TweakCategory.Mouse;
    public override TuningGoal[] Goals => new[] { TuningGoal.Gaming };

    protected override Task<TweakState> DetectAsync(HardwareProfile hw)
    {
        var s = User32.GetMouseSpeed();
        Current = $"{(s + 1) / 2}/11 (internal {s})";
        return Task.FromResult(s == 10 ? TweakState.Applied : TweakState.NotApplied);
    }

    protected override Task<FixResult> ApplyCoreAsync(HardwareProfile hw, VaultTransaction tx)
    {
        var s = User32.GetMouseSpeed();
        TweakStore.Remember(Id, "speed", s.ToString());
        tx.AddNote($"Pointer speed was {s}");
        return Task.FromResult(User32.SetMouseSpeed(10) ? FixResult.Ok("Pointer speed set to 6/11.") : FixResult.Fail("Windows refused the change."));
    }

    protected override Task<FixResult> RevertCoreAsync()
    {
        var s = int.TryParse(TweakStore.Get(Id).GetValueOrDefault("speed"), out var v) ? v : 10;
        return Task.FromResult(User32.SetMouseSpeed(s) ? FixResult.Ok("Restored.") : FixResult.Fail("Windows refused the change."));
    }
}

/// <summary>Writes FiveM's own GTA V graphics file (only values that already exist are changed).</summary>
public sealed class FiveMPresetTweak : Tweak
{
    public override bool SessionTweak => true;
    private readonly bool _competitive;
    public FiveMPresetTweak(bool competitive) => _competitive = competitive;

    public static string SettingsFile => Path.Combine(KnownLocations.AppData, @"CitizenFX\gta5_settings.xml");

    public override string Id => _competitive ? "fivem-competitive" : "fivem-balanced";
    public override string Name => _competitive ? "FiveM: competitive FPS preset" : "FiveM: balanced quality preset";
    public override string Description => _competitive
        ? "Max FPS and visibility for PvP/redzone: no MSAA, low shadows/grass/reflections/post-FX, no motion blur or depth of field. Texture quality is matched to your VRAM."
        : "Smooth and good-looking: medium shadows and reflections, FXAA, light post-FX, textures matched to your VRAM.";
    public override TweakCategory Category => TweakCategory.Game;
    public override string Impact => "High";
    public override TuningGoal[] Goals => _competitive ? new[] { TuningGoal.Gaming } : new[] { TuningGoal.Streaming, TuningGoal.Balanced };
    public override bool AppliesTo(HardwareProfile hw) => File.Exists(SettingsFile);

    public Dictionary<string, string> Preset(HardwareProfile hw)
    {
        var vram = hw.PrimaryGpu?.VramGb ?? 4;
        var tex = vram >= 6 ? "2" : vram >= 4 ? "1" : "0";
        var p = new Dictionary<string, string>
        {
            ["TextureQuality"] = tex, ["AnisotropicFiltering"] = "16", ["MSAA"] = "0", ["MSAAFragments"] = "0", ["MSAAQuality"] = "0",
            ["TXAA_Enabled"] = "false", ["DoF"] = "false", ["MotionBlurStrength"] = "0.000000", ["VSync"] = "0",
            ["Tessellation"] = "0", ["ReflectionMSAA"] = "0", ["UltraShadows_Enabled"] = "false", ["Shadow_LongShadows"] = "false",
        };
        if (_competitive)
        {
            p["ShadowQuality"] = "1"; p["ReflectionQuality"] = "0"; p["SSAO"] = "0"; p["ParticleQuality"] = "0"; p["WaterQuality"] = "0";
            p["GrassQuality"] = "0"; p["ShaderQuality"] = "0"; p["PostFX"] = "0"; p["Shadow_SoftShadows"] = "0"; p["FXAA_Enabled"] = "true";
            p["Shadow_ParticleShadows"] = "false"; p["Lighting_FogVolumes"] = "false"; p["CityDensity"] = "0.500000";
            p["PedVarietyMultiplier"] = "0.500000"; p["VehicleVarietyMultiplier"] = "0.500000"; p["LodScale"] = "0.800000";
            p["Reflection_MipBlur"] = "false"; p["Shader_SSA"] = "false"; p["HdStreamingInFlight"] = "false";
        }
        else
        {
            p["ShadowQuality"] = "2"; p["ReflectionQuality"] = "1"; p["SSAO"] = "1"; p["ParticleQuality"] = "1"; p["WaterQuality"] = "1";
            p["GrassQuality"] = hw.RamGb >= 16 ? "1" : "0"; p["ShaderQuality"] = "1"; p["PostFX"] = "1"; p["Shadow_SoftShadows"] = "1";
            p["FXAA_Enabled"] = "true"; p["CityDensity"] = "0.800000"; p["LodScale"] = "1.000000";
        }
        return p;
    }

    protected override Task<TweakState> DetectAsync(HardwareProfile hw)
    {
        var doc = XDocument.Load(SettingsFile);
        var preset = Preset(hw);
        int match = 0, total = 0;
        foreach (var el in doc.Descendants())
        {
            if (!preset.TryGetValue(el.Name.LocalName, out var want)) continue;
            total++;
            if (string.Equals(el.Attribute("value")?.Value, want, StringComparison.OrdinalIgnoreCase)) match++;
        }
        Current = $"{match}/{total} settings match";
        return Task.FromResult(total > 0 && match == total ? TweakState.Applied : TweakState.NotApplied);
    }

    protected override async Task<FixResult> ApplyCoreAsync(HardwareProfile hw, VaultTransaction tx)
    {
        if (System.Diagnostics.Process.GetProcessesByName("FiveM").Length > 0)
            return FixResult.Fail("Close FiveM first — it overwrites this file when it exits.");
        // Its own backup copy (below) is what Revert uses; the vault copy is extra, and skipped when running as the user.
        if (!tx.IsNotesOnly && await tx.AddFileAsync(SettingsFile) is null) return FixResult.Fail("Could not back up gta5_settings.xml.");
        var backup = SettingsFile + ".kovert-original";
        if (!File.Exists(backup)) File.Copy(SettingsFile, backup);
        TweakStore.Remember("fivem", "backup", backup);

        var doc = XDocument.Load(SettingsFile);
        var preset = Preset(hw);
        int changed = 0;
        foreach (var el in doc.Descendants())
        {
            if (preset.TryGetValue(el.Name.LocalName, out var want) && el.Attribute("value") is { } attr && attr.Value != want)
            {
                attr.Value = want;
                changed++;
            }
        }
        File.SetAttributes(SettingsFile, FileAttributes.Normal);
        doc.Save(SettingsFile);
        TweakStore.Remember(Id, "applied", "1");
        return FixResult.Ok($"Updated {changed} FiveM graphics settings. Launch FiveM to see the difference.");
    }

    protected override Task<FixResult> RevertCoreAsync()
    {
        var backup = TweakStore.Get("fivem").GetValueOrDefault("backup");
        if (backup is null || !File.Exists(backup)) return Task.FromResult(FixResult.Fail("Original FiveM settings backup not found (it's also in the Recovery Vault)."));
        File.Copy(backup, SettingsFile, true);
        return Task.FromResult(FixResult.Ok("Your original FiveM graphics settings are back."));
    }
}
