using System.Diagnostics;
using System.Globalization;
using System.Text.Encodings.Web;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using System.Text;
using System.Xml.Linq;
using KovertShield.Core.Security;
using Microsoft.Win32;

namespace KovertShield.Core.Tuning;

public enum HardwareTier { Low, Mid, High, Ultra }

/// <summary>How a config file stores one setting.</summary>
public enum SettingFormat { Ini, KeyColon, XmlValueAttr, XmlNamedValue, Vdf, KeySpaceQuoted, XmlElement, CyberpunkJson, CodText, UnityRegistry }

/// <summary>One setting to write: where it lives in the file, the value, and what it means in plain words.</summary>
public sealed record GameSetting(string Key, string Value, string Label, string? Section = null);

/// <summary>A game Kovert Shield knows how to tune: its config file and the best settings for this PC.</summary>
public sealed record GameProfile(string Id, string Name, string[] Processes, SettingFormat Format, string ConfigPath, List<GameSetting> Settings, string Why)
{
    public string SettingsText => string.Join(" · ", Settings.Select(s => s.Label).Distinct().Take(6));

    /// <summary>Change only settings already in the file (never add keys or sections).</summary>
    public bool OnlyExisting { get; init; }

    /// <summary>Other copies of the settings file the game keeps; each gets the same changes, backup and undo.</summary>
    public IReadOnlyList<string> Mirrors { get; init; } = Array.Empty<string>();

    /// <summary>For <see cref="SettingFormat.UnityRegistry"/>: the registry key holding the settings (HKCU\...).</summary>
    public string? RegistryKey { get; init; }
}

public sealed record GameSettingsState(Dictionary<string, DateTime> Applied, HashSet<string> Dismissed);

/// <summary>
/// Best in-game settings for the games on this PC, worked out from its hardware: frame-rate cap from the monitor's
/// refresh rate, texture quality from video memory, everything else from the GPU's class. Settings are written to the
/// game's own config file only while the game is closed; the original file goes to the Recovery Vault first, so
/// restoring that backup undoes it. Only settings that already exist in the file are changed (plus a few known keys).
/// </summary>
public static class GameSettings
{
    /// <summary>Tests point this at a scratch folder so they never touch the real state or backups.</summary>
    internal static string? StateRootOverride { get; set; }
    private static string StateRoot => StateRootOverride ?? AppPaths.UserState;
    private static string StateFile => Path.Combine(StateRoot, "game-settings.json");

    // ------------------------------------------------------------------ the PC

    public static HardwareTier TierOf(HardwareProfile hw)
    {
        var g = hw.PrimaryGpu;
        if (g is null || !g.IsDiscrete) return HardwareTier.Low;
        var n = g.Name;
        var vram = g.VramGb;
        if (Regex.IsMatch(n, @"RTX\s?(40[89]0|4070\s?Ti|50[6789]0)|RX\s?(7900|9070)", RegexOptions.IgnoreCase) || vram >= 16) return HardwareTier.Ultra;
        if (Regex.IsMatch(n, @"RTX\s?(30[789]0|4060\s?Ti|4070)|RX\s?(6[789]00|7[78]00)|Arc\s?B580", RegexOptions.IgnoreCase) || vram >= 10) return HardwareTier.High;
        if (vram >= 5.5 || Regex.IsMatch(n, @"RTX|GTX\s?16|RX\s?(5[67]00|66[05]0|7600)|Arc", RegexOptions.IgnoreCase)) return HardwareTier.Mid;
        return HardwareTier.Low;
    }

    public static int RefreshHz(HardwareProfile hw) => Math.Max(60, hw.Displays.Select(d => d.MaxHz).DefaultIfEmpty(60).Max());

    /// <summary>Competitive shooters: cap at twice the refresh (lower latency than at refresh, steadier than uncapped), 360 at most.</summary>
    public static int CompetitiveCap(int hz) => Math.Min(hz * 2, 360);

    // ------------------------------------------------------------------ the games

    public static List<GameProfile> Detect(HardwareProfile hw)
    {
        var tier = TierOf(hw);
        var hz = RefreshHz(hw);
        var vram = hw.PrimaryGpu?.VramGb ?? 0;
        var list = new List<GameProfile>();
        var local = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        var roaming = Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData);
        var docs = Environment.GetFolderPath(Environment.SpecialFolder.MyDocuments);

        var fortnite = Path.Combine(local, @"FortniteGame\Saved\Config\WindowsClient\GameUserSettings.ini");
        if (File.Exists(fortnite)) list.Add(Fortnite(fortnite, tier, hz));

        var gta = Path.Combine(docs, @"Rockstar Games\GTA V\settings.xml");
        if (File.Exists(gta)) list.Add(GtaV(gta, tier, vram, hw.FiveMInstalled));

        var mc = Path.Combine(roaming, @".minecraft\options.txt");
        if (File.Exists(mc)) list.Add(Minecraft(mc, tier, hz));

        var roblox = Directory.Exists(Path.Combine(local, "Roblox"))
            ? Directory.EnumerateFiles(Path.Combine(local, "Roblox"), "GlobalBasicSettings_*.xml").Where(f => !f.Contains("Studio", StringComparison.OrdinalIgnoreCase)).OrderByDescending(File.GetLastWriteTimeUtc).FirstOrDefault()
            : null;
        if (roblox is not null) list.Add(Roblox(roblox, tier));

        if (GameLibraries.SteamRoot() is { } steam)
        {
            var userdata = Path.Combine(steam, "userdata");
            if (Directory.Exists(userdata))
                foreach (var cfg in Directory.EnumerateDirectories(userdata).Select(u => Path.Combine(u, @"730\local\cfg\cs2_video.txt")).Where(File.Exists))
                    list.Add(Cs2(cfg, tier));
        }
        // Competitive shooters.
        var valorant = Path.Combine(local, @"VALORANT\Saved\Config");
        if (Directory.Exists(valorant) && Newest(SafeFiles(valorant, "GameUserSettings.ini", true).Where(f => f.Contains(@"\Windows\", StringComparison.OrdinalIgnoreCase))) is { } v)
            list.Add(Valorant(v, tier, hz, vram));
        var siege = Path.Combine(docs, @"My Games\Rainbow Six - Siege");
        if (Directory.Exists(siege) && Newest(SafeFiles(siege, "GameSettings.ini", true)) is { } r6) list.Add(RainbowSix(r6, tier, hz, vram));
        if (Newest(GameLibraries.Steam().Select(c => Path.Combine(c, @"Rust\cfg\client.cfg"))) is { } rust) list.Add(Rust(rust, tier, hz));
        var apex = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), @"Saved Games\Respawn\Apex\local\videoconfig.txt");
        if (File.Exists(apex)) list.Add(Apex(apex, tier));
        var rivals = Path.Combine(local, @"Marvel\Saved\Config\Windows\GameUserSettings.ini");
        if (File.Exists(rivals)) list.Add(MarvelRivals(rivals, tier, hz, vram));
        var ow = Path.Combine(docs, @"Overwatch\Settings\Settings_v0.ini");
        if (File.Exists(ow)) list.Add(Overwatch(ow, tier, hz));

        // Call of Duty keeps two copies of its settings (Black Ops 6: txt0/txt1); the newest is the main one.
        var codDir = Path.Combine(docs, @"Call of Duty\players");
        if (Directory.Exists(codDir))
        {
            var copies = SafeFiles(codDir, "s.1.0.cod24.txt?", false).OrderByDescending(File.GetLastWriteTimeUtc).ToList();
            if (copies.Count > 0) list.Add(CallOfDuty(copies[0], copies.Skip(1).ToList(), tier, hw.PrimaryGpu?.Vendor == GpuVendor.Nvidia));
            else if (Newest(SafeFiles(codDir, "options.*.cod23.cst", false)) is { } mw3) list.Add(CallOfDuty(mw3, Array.Empty<string>(), tier, hw.PrimaryGpu?.Vendor == GpuVendor.Nvidia));
        }

        // Story games.
        var rdr2 = Path.Combine(docs, @"Rockstar Games\Red Dead Redemption 2\Settings\system.xml");
        if (File.Exists(rdr2)) list.Add(Rdr2(rdr2, tier, vram));
        var cp = Path.Combine(local, @"CD Projekt Red\Cyberpunk 2077\UserSettings.json");
        if (File.Exists(cp)) list.Add(Cyberpunk(cp, tier, hz, vram));

        // Rob Run (Unity): screen settings in the registry once the game has run.
        try { using var rr = Registry.CurrentUser.OpenSubKey(RobRunKey[@"HKCU\".Length..]); if (rr is not null) list.Add(RobRun(RobRunKey, hz)); }
        catch (Exception ex) when (ex is System.Security.SecurityException or UnauthorizedAccessException or IOException) { }
        return list;
    }

    private static IEnumerable<string> SafeFiles(string dir, string pattern, bool deep)
    {
        try { return Directory.EnumerateFiles(dir, pattern, new EnumerationOptions { RecurseSubdirectories = deep, IgnoreInaccessible = true, MaxRecursionDepth = 4 }).ToList(); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { return Array.Empty<string>(); }
    }

    internal static GameProfile Fortnite(string path, HardwareTier tier, int hz)
    {
        // Competitive Fortnite: shadows, effects, post-processing and AA off for clarity and FPS; view distance and
        // textures as high as the card allows. 0 = Low … 3 = Epic.
        var view = tier switch { HardwareTier.Low => "1", HardwareTier.Mid => "2", _ => "3" };
        var tex = tier switch { HardwareTier.Low => "0", HardwareTier.Mid => "1", HardwareTier.High => "2", _ => "3" };
        const string sg = "ScalabilityGroups";
        const string fn = "/Script/FortniteGame.FortGameUserSettings";
        var s = new List<GameSetting>
        {
            new("sg.ResolutionQuality", "100.000000", "Full resolution", sg),
            new("sg.ViewDistanceQuality", view, $"View distance {Level(view)}", sg),
            new("sg.TextureQuality", tex, $"Textures {Level(tex)}", sg),
            new("sg.ShadowQuality", "0", "Shadows off", sg),
            new("sg.AntiAliasingQuality", "0", "Anti-aliasing off", sg),
            new("sg.EffectsQuality", "0", "Effects low", sg),
            new("sg.PostProcessQuality", "0", "Post-processing low", sg),
            new("sg.FoliageQuality", "0", "Foliage low", sg),
            new("FrameRateLimit", $"{CompetitiveCap(hz)}.000000", $"FPS cap {CompetitiveCap(hz)}", fn),
            new("bUseVSync", "False", "V-Sync off", fn),
        };
        return new("fortnite", "Fortnite", new[] { "FortniteClient-Win64-Shipping" }, SettingFormat.Ini, path, s,
            $"Competitive settings for a {Describe(tier)} PC and a {hz} Hz screen: clear view, no shadows or effects in the way, FPS capped at twice your refresh rate.");
    }

    internal static GameProfile GtaV(string path, HardwareTier tier, double vram, bool fivem)
    {
        // settings.xml values: 0 = Normal, 1 = High, 2 = Very High (3 = Ultra for some).
        var tex = vram >= 6 ? "2" : vram >= 4 ? "1" : "0";
        var shadows = tier >= HardwareTier.High ? "1" : "0";
        var s = new List<GameSetting>
        {
            new("TextureQuality", tex, $"Textures {Gta(tex)}"),
            new("ShaderQuality", tier >= HardwareTier.Mid ? "1" : "0", "Shaders " + (tier >= HardwareTier.Mid ? "High" : "Normal")),
            new("ShadowQuality", shadows, $"Shadows {Gta(shadows)}"),
            new("GrassQuality", "0", "Grass Normal (big FPS win)"),
            new("ReflectionQuality", "0", "Reflections Normal"),
            new("ReflectionMSAA", "0", "Reflection MSAA off"),
            new("MSAA", "0", "MSAA off"),
            new("SSAO", "0", "Ambient occlusion off"),
            new("WaterQuality", "0", "Water Normal"),
            new("ParticleQuality", "0", "Particles Normal"),
            new("PostFX", "0", "Post FX Normal"),
            new("MotionBlurStrength", "0.000000", "Motion blur off"),
            new("Tessellation", "0", "Tessellation off"),
            new("AnisotropicFiltering", "16", "Anisotropic filtering 16x"),
            new("VSync", "0", "V-Sync off"),
        };
        return new("gtav", fivem ? "GTA V / FiveM" : "GTA V", new[] { "GTA5", "FiveM", "FiveM_GTAProcess", "FiveM_b2944_GTAProcess", "FiveM_b3095_GTAProcess" },
            SettingFormat.XmlValueAttr, path, s,
            $"FPS first for a {Describe(tier)} PC with {vram:0} GB of video memory: the settings that cost the most frames (grass, reflections, MSAA, post FX) down, textures as high as your VRAM allows." +
            (fivem ? " FiveM reads the same file." : ""));
    }

    internal static GameProfile Minecraft(string path, HardwareTier tier, int hz)
    {
        var rd = tier switch { HardwareTier.Low => "8", HardwareTier.Mid => "12", HardwareTier.High => "16", _ => "20" };
        var s = new List<GameSetting>
        {
            new("renderDistance", rd, $"Render distance {rd}"),
            new("simulationDistance", tier >= HardwareTier.High ? "10" : "8", "Simulation distance " + (tier >= HardwareTier.High ? "10" : "8")),
            new("maxFps", Math.Min(hz, 260).ToString(), $"FPS cap {Math.Min(hz, 260)}"),
            new("enableVsync", "false", "V-Sync off"),
            new("graphicsMode", tier >= HardwareTier.High ? "1" : "0", tier >= HardwareTier.High ? "Fancy graphics" : "Fast graphics"),
            new("entityShadows", tier >= HardwareTier.Mid ? "true" : "false", tier >= HardwareTier.Mid ? "Entity shadows on" : "Entity shadows off"),
            new("biomeBlendRadius", tier >= HardwareTier.Mid ? "2" : "0", "Biome blend " + (tier >= HardwareTier.Mid ? "5x5" : "off")),
        };
        return new("minecraft", "Minecraft (Java)", new[] { "javaw" }, SettingFormat.KeyColon, path, s,
            $"Render distance and graphics for a {Describe(tier)} PC; FPS capped at your {hz} Hz refresh so it doesn't burn power above what you can see.");
    }

    internal static GameProfile Roblox(string path, HardwareTier tier)
    {
        var q = tier switch { HardwareTier.Low => "3", HardwareTier.Mid => "6", HardwareTier.High => "8", _ => "10" };
        var s = new List<GameSetting>
        {
            new("SavedQualityLevel", q, $"Graphics quality {q}/10"),
            new("GraphicsQualityLevel", q, $"Graphics quality {q}/10"),
        };
        return new("roblox", "Roblox", new[] { "RobloxPlayerBeta" }, SettingFormat.XmlNamedValue, path, s,
            $"A fixed graphics level of {q}/10 for a {Describe(tier)} PC instead of Automatic, which keeps changing quality mid-game.");
    }

    internal static GameProfile Cs2(string path, HardwareTier tier)
    {
        var s = new List<GameSetting>
        {
            new("setting.mat_vsync", "0", "V-Sync off"),
            new("setting.r_low_latency", "1", "NVIDIA Reflex on"),
            new("setting.shaderquality", tier >= HardwareTier.High ? "1" : "0", "Shader detail " + (tier >= HardwareTier.High ? "High" : "Low")),
            new("setting.r_csgo_fsr_upsample", "0", "FSR off (sharper image)"),
            new("setting.msaa_samples", tier >= HardwareTier.Mid ? "4" : "0", tier >= HardwareTier.Mid ? "4x MSAA" : "MSAA off"),
        };
        return new("cs2:" + path.GetHashCode().ToString("x"), "Counter-Strike 2", new[] { "cs2" }, SettingFormat.Vdf, path, s,
            $"The competitive standard for a {Describe(tier)} PC: V-Sync off, Reflex on, no upscaling blur.");
    }

    // ------------------------------------------------------------------ competitive shooters

    /// <summary>Unreal "sg." texture level from video memory: 2 at 6 GB or more, 1 at 4 GB, else 0.</summary>
    private static string Tex(double vram) => vram >= 6 ? "2" : vram >= 4 ? "1" : "0";

    /// <summary>The newest of these files, or null.</summary>
    internal static string? Newest(IEnumerable<string> files) =>
        files.Where(File.Exists).OrderByDescending(File.GetLastWriteTimeUtc).FirstOrDefault();

    private static List<GameSetting> UnrealShooter(HardwareTier tier, int hz, double vram)
    {
        var tex = Tex(vram);
        var aa = tier >= HardwareTier.High ? "2" : "1";
        return new List<GameSetting>
        {
            new("sg.ResolutionQuality", "100.000000", "Full resolution"),
            new("sg.TextureQuality", tex, $"Textures {Level(tex)}"),
            new("sg.ShadowQuality", "0", "Shadows off"),
            new("sg.EffectsQuality", "0", "Effects low"),
            new("sg.PostProcessQuality", "0", "Post-processing low"),
            new("sg.AntiAliasingQuality", aa, $"Anti-aliasing {Level(aa)}"),
            new("FrameRateLimit", $"{CompetitiveCap(hz)}.000000", $"FPS cap {CompetitiveCap(hz)}"),
            new("bUseVSync", "False", "V-Sync off"),
        };
    }

    internal static GameProfile Valorant(string path, HardwareTier tier, int hz, double vram) =>
        new("valorant", "Valorant", new[] { "VALORANT-Win64-Shipping" }, SettingFormat.Ini, path, UnrealShooter(tier, hz, vram),
            $"Competitive settings for a {Describe(tier)} PC and a {hz} Hz screen: no shadows or effects in the way, FPS capped at twice your refresh rate. " +
            "Valorant syncs settings with Riot's servers, so they can change back after you sign in.") { OnlyExisting = true };

    internal static GameProfile MarvelRivals(string path, HardwareTier tier, int hz, double vram) =>
        new("marvelrivals", "Marvel Rivals", new[] { "MarvelRivals-Win64-Shipping", "Marvel-Win64-Shipping" }, SettingFormat.Ini, path, UnrealShooter(tier, hz, vram),
            $"Competitive settings for a {Describe(tier)} PC and a {hz} Hz screen: shadows, effects and post-processing down for a clear view, FPS capped at twice your refresh rate.") { OnlyExisting = true };

    internal static GameProfile RainbowSix(string path, HardwareTier tier, int hz, double vram)
    {
        var tex = vram >= 8 ? "3" : vram >= 6 ? "2" : vram >= 4 ? "1" : "0";
        var shadow = tier >= HardwareTier.Mid ? "1" : "0";
        var s = new List<GameSetting>
        {
            new("FPSLimit", CompetitiveCap(hz).ToString(), $"FPS cap {CompetitiveCap(hz)}", "DISPLAY"),
            new("VSync", "0", "V-Sync off", "DISPLAY_SETTINGS"),
            new("OverallQualityLevelName", "Custom", "Custom quality", "QUALITY"),
            new("Texture", tex, $"Textures level {tex}", "CUSTOM_QUALITY"),
            new("Shadow", shadow, shadow == "1" ? "Shadows low" : "Shadows off", "CUSTOM_QUALITY"),
            new("LensEffects", "0", "Lens effects off", "CUSTOM_QUALITY"),
            new("AntiAliasing", "0", "Anti-aliasing off", "CUSTOM_QUALITY"),
        };
        return new("r6siege", "Rainbow Six Siege", new[] { "RainbowSix", "RainbowSix_Vulkan" }, SettingFormat.Ini, path, s,
            $"Competitive settings for a {Describe(tier)} PC with {vram:0} GB of video memory and a {hz} Hz screen: lens effects and anti-aliasing off, textures as high as your VRAM allow, FPS capped at twice your refresh rate.") { OnlyExisting = true };
    }

    internal static GameProfile Rust(string path, HardwareTier tier, int hz)
    {
        var q = tier switch { HardwareTier.Low => "1", HardwareTier.Mid => "3", HardwareTier.High => "4", _ => "5" };
        var af = tier >= HardwareTier.Mid ? "8" : "2";
        var s = new List<GameSetting>
        {
            new("fps.limit", CompetitiveCap(hz).ToString(), $"FPS cap {CompetitiveCap(hz)}"),
            new("graphics.quality", q, $"Graphics quality {q}"),
            new("graphics.af", af, $"Anisotropic filtering {af}x"),
            new("graphics.dof", "False", "Depth of field off"),
            new("effects.motionblur", "False", "Motion blur off"),
        };
        return new("rust", "Rust", new[] { "RustClient" }, SettingFormat.KeySpaceQuoted, path, s,
            $"Settings for a {Describe(tier)} PC and a {hz} Hz screen: quality the card can hold, blur and depth of field off so players stand out, FPS capped at twice your refresh rate.") { OnlyExisting = true };
    }

    internal static GameProfile Apex(string path, HardwareTier tier)
    {
        var aa = tier >= HardwareTier.Mid ? "12" : "0";
        var s = new List<GameSetting>
        {
            new("setting.mat_vsync_mode", "0", "V-Sync off"),
            new("setting.dvs_enable", "0", "Adaptive resolution off"),
            new("setting.csm_enabled", "0", "Sun shadows off"),
            new("setting.ssao_enabled", "0", "Ambient occlusion off"),
            new("setting.particle_cpu_level", "0", "Effects low"),
            new("setting.mat_antialias_mode", aa, aa == "12" ? "TSAA anti-aliasing" : "Anti-aliasing off"),
        };
        return new("apex", "Apex Legends", new[] { "r5apex", "r5apex_dx12" }, SettingFormat.Vdf, path, s,
            $"Competitive settings for a {Describe(tier)} PC: V-Sync and adaptive resolution off, sun shadows and ambient occlusion off. Apex's FPS cap is a launch option, not in this file.") { OnlyExisting = true };
    }

    internal static GameProfile Overwatch(string path, HardwareTier tier, int hz)
    {
        var cap = Math.Min(CompetitiveCap(hz), 600);
        var s = new List<GameSetting>
        {
            new("FrameRateCap", $"{cap}.000000", $"FPS cap {cap}"),
            new("VerticalSyncEnabled", "0", "V-Sync off"),
            new("TripleBufferingEnabled", "0", "Triple buffering off"),
        };
        return new("overwatch", "Overwatch", new[] { "Overwatch" }, SettingFormat.Ini, path, s,
            $"Lower input delay for a {Describe(tier)} PC and a {hz} Hz screen: V-Sync and triple buffering off, FPS capped at twice your refresh rate.") { OnlyExisting = true };
    }

    // ------------------------------------------------------------------ Call of Duty, story games, Rob Run

    internal static GameProfile CallOfDuty(string path, IReadOnlyList<string> mirrors, HardwareTier tier, bool nvidia)
    {
        var shadows = tier >= HardwareTier.High ? "Medium" : "Low";
        var s = new List<GameSetting>
        {
            new("VSync", "disabled", "V-Sync off"),
            new("VSyncInMenu", "disabled", "Menu V-Sync off"),
            new("DepthOfField", "false", "Depth of field off"),
            new("WorldMotionBlur", "false", "World motion blur off"),
            new("WeaponMotionBlur", "false", "Weapon motion blur off"),
            new("ShadowQuality", shadows, $"Shadows {shadows}"),
            new("ParticleQuality", "low", "Particles low"),
        };
        if (nvidia) s.Add(new("NvidiaReflex", "Enabled", "NVIDIA Reflex on"));
        return new("cod", "Call of Duty", new[] { "cod", "BlackOps6", "ModernWarfare", "cod24-cod" }, SettingFormat.CodText, path, s,
            $"Competitive settings for a {Describe(tier)} PC: V-Sync, motion blur and depth of field off, shadows and particles down. Only values your version of the game lists are written.")
            { OnlyExisting = true, Mirrors = mirrors };
    }

    private static string Rage(string level) => "kSettingLevel_" + level;

    internal static GameProfile Rdr2(string path, HardwareTier tier, double vram)
    {
        var tex = vram >= 8 ? "Ultra" : vram >= 6 ? "High" : vram >= 4 ? "Medium" : "Low";
        var shadows = tier switch { HardwareTier.Low => "Low", HardwareTier.Mid => "Medium", _ => "High" };
        var high = tier >= HardwareTier.High;
        var s = new List<GameSetting>
        {
            new("textureQuality", Rage(tex), $"Textures {tex}"),
            new("shadowQuality", Rage(shadows), $"Shadows {shadows}"),
            new("reflectionQuality", Rage(high ? "Medium" : "Low"), "Reflections " + (high ? "Medium" : "Low")),
            new("waterQuality", Rage("Medium"), "Water Medium"),
            new("volumetricsQuality", Rage(high ? "Medium" : "Low"), "Volumetrics " + (high ? "Medium" : "Low")),
            new("motionBlur", "false", "Motion blur off"),
            new("msaa", "0", "MSAA off"),
        };
        return new("rdr2", "Red Dead Redemption 2", new[] { "RDR2" }, SettingFormat.XmlElement, path, s,
            $"Smooth play on a {Describe(tier)} PC with {vram:0} GB of video memory: textures as high as your VRAM allow, the most expensive effects (MSAA, volumetrics, reflections) down.")
            { OnlyExisting = true };
    }

    internal static GameProfile Cyberpunk(string path, HardwareTier tier, int hz, double vram = 8)
    {
        var dof = tier >= HardwareTier.High;
        var tex = vram >= 8 ? "High" : vram >= 6 ? "Medium" : "Low";
        var level = tier switch { HardwareTier.Low => "Low", HardwareTier.Mid => "Medium", _ => "High" };
        var s = new List<GameSetting>
        {
            new("/graphics/presets|TextureQuality", tex, $"Textures {tex}"),
            new("/graphics/advanced|ScreenSpaceReflectionsQuality", level, $"Effects {level}"),
            new("/graphics/advanced|VolumetricFogResolution", level, $"Effects {level}"),
            new("/graphics/advanced|CascadedShadowsResolution", level, $"Shadows {level}"),
            new("/graphics/advanced|LocalShadowsQuality", level, $"Shadows {level}"),
            new("/graphics/advanced|AmbientOcclusion", level, $"Effects {level}"),
            new("/video/display|VSync", "UI-Settings-Video-QualitySetting-Off", "V-Sync off"),
            new("/video/display|MaximumFPS_OnOff", "true", $"FPS cap {hz}"),
            new("/video/display|MaximumFPS_Value", hz.ToString(CultureInfo.InvariantCulture), $"FPS cap {hz}"),
            new("/graphics/basic|FilmGrain", "false", "Film grain off"),
            new("/graphics/basic|ChromaticAberration", "false", "Chromatic aberration off"),
            new("/graphics/basic|MotionBlur", "Off", "Motion blur off"),
            new("/graphics/basic|DepthOfField", dof ? "true" : "false", "Depth of field " + (dof ? "on" : "off")),
        };
        return new("cyberpunk", "Cyberpunk 2077", new[] { "Cyberpunk2077" }, SettingFormat.CyberpunkJson, path, s,
            $"For a {Describe(tier)} PC with {vram:0} GB of video memory and a {hz} Hz screen: textures as high as your VRAM allow, effects and shadows at {level}, FPS capped at your refresh rate for even frame pacing, film grain, chromatic aberration and motion blur off.")
            { OnlyExisting = true };
    }

    internal const string RobRunKey = @"HKCU\Software\Kefir\ROB RUN";

    internal static GameProfile RobRun(string registryKey, int hz)
    {
        var s = new List<GameSetting>
        {
            new("Screenmanager Fullscreen mode", "0", "Exclusive fullscreen"),
            new("Screenmanager Resolution Use Native", "1", "Native resolution"),
            new("Screenmanager Native RefreshRate Numerator", hz.ToString(CultureInfo.InvariantCulture), $"{hz} Hz"),
            new("Screenmanager Native RefreshRate Denominator", "1", $"{hz} Hz"),
        };
        return new("robrun", "Rob Run", new[] { "ROB RUN" }, SettingFormat.UnityRegistry, registryKey, s,
            $"Rob Run doesn't save its graphics quality on your PC, so only the screen mode and refresh rate can be set: exclusive fullscreen at your monitor's {hz} Hz.")
            { OnlyExisting = true, RegistryKey = registryKey };
    }

    private static string Level(string v) => v switch { "0" => "Low", "1" => "Medium", "2" => "High", _ => "Epic" };
    private static string Gta(string v) => v switch { "0" => "Normal", "1" => "High", "2" => "Very High", _ => "Ultra" };
    private static string Describe(HardwareTier t) => t switch { HardwareTier.Low => "entry-level", HardwareTier.Mid => "mid-range", HardwareTier.High => "high-end", _ => "top-end" };

    // ------------------------------------------------------------------ writing

    public static bool IsRunning(GameProfile g)
    {
        foreach (var name in g.Processes)
        {
            var ps = Process.GetProcessesByName(name);
            var any = ps.Length > 0;
            foreach (var p in ps) p.Dispose();
            if (any) return true;
        }
        return false;
    }

    /// <summary>The file's text with the profile's settings written in, and how many settings changed.</summary>
    public static (string Text, int Changed) ApplyToText(GameProfile g, string text) => g.Format switch
    {
        SettingFormat.Ini => Ini(text, g.Settings, g.OnlyExisting),
        SettingFormat.KeySpaceQuoted => KeySpaceQuoted(text, g.Settings),
        SettingFormat.XmlElement => XmlElement(text, g.Settings),
        SettingFormat.CyberpunkJson => CyberpunkJson(text, g.Settings),
        SettingFormat.CodText => CodText(text, g.Settings),
        SettingFormat.KeyColon => KeyColon(text, g.Settings),
        SettingFormat.XmlValueAttr => XmlValueAttr(text, g.Settings),
        SettingFormat.XmlNamedValue => XmlNamed(text, g.Settings),
        SettingFormat.Vdf => Vdf(text, g.Settings),
        _ => (text, 0),
    };

    public static async Task<FixResult> ApplyAsync(GameProfile g)
    {
        if (IsRunning(g)) return FixResult.Fail($"Close {g.Name} first — games rewrite their settings file when they exit.");
        if (g.Format == SettingFormat.UnityRegistry) return ApplyUnityProfile(g);
        if (!File.Exists(g.ConfigPath)) return FixResult.Fail($"{g.Name}'s settings file wasn't found.");
        var files = new List<string> { g.ConfigPath };
        files.AddRange(g.Mirrors.Where(m => File.Exists(m) && !string.Equals(m, g.ConfigPath, StringComparison.OrdinalIgnoreCase)));
        var updates = new List<(string Path, string Text, Encoding Encoding)>();
        int changed = 0;
        foreach (var f in files)
        {
            var (text, enc) = ReadText(f);
            var (updated, c) = ApplyToText(g, text);
            if (f == g.ConfigPath) changed = c;
            if (c > 0) updates.Add((f, updated, enc));
        }
        if (updates.Count == 0) return FixResult.Ok($"{g.Name} already has these settings.");
        string stamp;
        try { stamp = Backup(g, files); }
        catch (Exception ex) { return FixResult.Fail($"{g.Name}'s settings couldn't be backed up, so nothing was changed: {ex.Message}"); }
        var written = new List<string>();
        try
        {
            foreach (var (f, text, enc) in updates)
            {
                var attrs = File.GetAttributes(f);
                if ((attrs & FileAttributes.ReadOnly) != 0) File.SetAttributes(f, attrs & ~FileAttributes.ReadOnly);
                // Write beside the file, then swap it in: a crash or a locked file never leaves it half-written.
                var tmp = f + ".kovert-new";
                try
                {
                    await File.WriteAllTextAsync(tmp, text, enc);
                    File.Replace(tmp, f, null);
                }
                finally { try { if (File.Exists(tmp)) File.Delete(tmp); } catch { } }
                written.Add(f);
            }
        }
        catch (Exception ex)
        {
            // Put back the copies already changed, so every copy stays as it was.
            foreach (var f in written) { try { File.Copy(BackupPath(g, stamp, f), f, overwrite: true); } catch { } }
            DeleteStamp(g, stamp);
            return FixResult.Fail($"{g.Name}'s settings couldn't be written, so nothing was changed: {ex.Message}");
        }
        MarkApplied(g.Id);
        changed = Math.Max(changed, 1);
        Log.Success($"Game settings applied: {g.Name} ({changed} changed).");
        return FixResult.Ok($"{g.Name}: {Fmt.Count(changed, "setting")} changed. Undo puts your old settings back.");
    }

    /// <summary>The file's text and its encoding (a byte-order mark, if any, is written back the same way).</summary>
    private static (string Text, Encoding Encoding) ReadText(string path)
    {
        using var r = new StreamReader(path, new UTF8Encoding(false), detectEncodingFromByteOrderMarks: true);
        var text = r.ReadToEnd();
        return (text, r.CurrentEncoding);
    }

    private static string BackupDir(GameProfile g) => Path.Combine(StateRoot, "game-backups", Regex.Replace(g.Id, @"[^\w.-]", "_"));

    /// <summary>
    /// Copies of the settings files before Kovert Shield changes them, named "{stamp}-{file name}" so each goes back to
    /// the same file even when the game swaps which copy is newest. The last five sets are kept.
    /// </summary>
    private static string Backup(GameProfile g, IReadOnlyList<string> files)
    {
        var dir = BackupDir(g);
        Directory.CreateDirectory(dir);
        var stamp = DateTime.Now.ToString("yyyyMMddHHmmss");
        foreach (var f in files) File.Copy(f, BackupPath(g, stamp, f), overwrite: true);
        Prune(dir);
        return stamp;
    }

    private static string BackupPath(GameProfile g, string stamp, string file) => Path.Combine(BackupDir(g), $"{stamp}-{Path.GetFileName(file)}");

    private static void DeleteStamp(GameProfile g, string stamp)
    {
        foreach (var b in Directory.EnumerateFiles(BackupDir(g)).Where(f => StampOf(f) == stamp).ToList()) { try { File.Delete(b); } catch { } }
    }

    private static string StampOf(string backup) => Path.GetFileNameWithoutExtension(backup).Split('-')[0];

    private static void Prune(string dir)
    {
        var keep = Directory.EnumerateFiles(dir).Select(StampOf).Distinct().OrderByDescending(x => x).Take(5).ToHashSet();
        foreach (var old in Directory.EnumerateFiles(dir).Where(f => !keep.Contains(StampOf(f)))) { try { File.Delete(old); } catch { } }
    }

    public static bool CanUndo(GameProfile g) => Directory.Exists(BackupDir(g)) && Directory.EnumerateFiles(BackupDir(g)).Any();

    /// <summary>Puts back the settings (every copy) from before the last change.</summary>
    public static FixResult Undo(GameProfile g)
    {
        if (IsRunning(g)) return FixResult.Fail($"Close {g.Name} first.");
        var dir = BackupDir(g);
        var stamp = Directory.Exists(dir) ? Directory.EnumerateFiles(dir).Select(StampOf).OrderByDescending(x => x).FirstOrDefault() : null;
        if (stamp is null) return FixResult.Fail("There's nothing to undo.");
        var set = Directory.EnumerateFiles(dir).Where(f => StampOf(f) == stamp).ToList();
        try
        {
            foreach (var b in set)
            {
                if (g.Format == SettingFormat.UnityRegistry)
                {
                    var values = JsonSerializer.Deserialize<Dictionary<string, int>>(File.ReadAllText(b)) ?? new();
                    RestoreUnity(g.RegistryKey ?? g.ConfigPath, values);
                }
                else
                {
                    var name = Path.GetFileName(b);
                    var original = name[(name.IndexOf('-') + 1)..];
                    var target = new[] { g.ConfigPath }.Concat(g.Mirrors)
                        .FirstOrDefault(t => string.Equals(Path.GetFileName(t), original, StringComparison.OrdinalIgnoreCase));
                    if (target is not null) File.Copy(b, target, overwrite: true);
                }
            }
            foreach (var b in set) File.Delete(b);
        }
        catch (Exception ex) { return FixResult.Fail("Couldn't restore the settings: " + ex.Message); }
        var st = LoadState(); st.Applied.Remove(g.Id); Save(st);
        return FixResult.Ok($"{g.Name}'s previous settings are back.");
    }

    // ------------------------------------------------------------------ Unity games (settings in the registry)

    private static RegistryKey? OpenUnity(string registryKey, bool writable)
    {
        const string hkcu = @"HKCU\";
        if (!registryKey.StartsWith(hkcu, StringComparison.OrdinalIgnoreCase)) return null;
        return Registry.CurrentUser.OpenSubKey(registryKey[hkcu.Length..], writable);
    }

    /// <summary>The value name a Unity setting is stored under ("Name_h12345"), if the game has written it.</summary>
    private static string? UnityName(RegistryKey k, string key) =>
        k.GetValueNames().FirstOrDefault(n => n.StartsWith(key + "_h", StringComparison.Ordinal) && k.GetValueKind(n) == RegistryValueKind.DWord);

    /// <summary>Sets each setting the game has already written (DWORD values only); returns how many changed.</summary>
    internal static int ApplyUnity(string registryKey, List<GameSetting> settings)
    {
        using var k = OpenUnity(registryKey, writable: true);
        if (k is null) return 0;
        int changed = 0;
        foreach (var s in settings)
        {
            if (UnityName(k, s.Key) is not { } name || !int.TryParse(s.Value, NumberStyles.Integer, CultureInfo.InvariantCulture, out var v)) continue;
            if (k.GetValue(name) is int cur && cur == v) continue;
            k.SetValue(name, v, RegistryValueKind.DWord);
            changed++;
        }
        return changed;
    }

    private static Dictionary<string, int> UnityValues(string registryKey, List<GameSetting> settings)
    {
        var d = new Dictionary<string, int>();
        using var k = OpenUnity(registryKey, writable: false);
        if (k is null) return d;
        foreach (var s in settings)
            if (UnityName(k, s.Key) is { } name && k.GetValue(name) is int v) d[name] = v;
        return d;
    }

    private static void RestoreUnity(string registryKey, Dictionary<string, int> values)
    {
        using var k = OpenUnity(registryKey, writable: true);
        if (k is null) return;
        foreach (var (name, v) in values) k.SetValue(name, v, RegistryValueKind.DWord);
    }

    private static FixResult ApplyUnityProfile(GameProfile g)
    {
        var key = g.RegistryKey ?? g.ConfigPath;
        var before = UnityValues(key, g.Settings);
        if (before.Count == 0) return FixResult.Fail($"{g.Name} hasn't saved its screen settings yet — start it once, then try again.");
        try
        {
            var dir = BackupDir(g);
            Directory.CreateDirectory(dir);
            var backup = Path.Combine(dir, DateTime.Now.ToString("yyyyMMddHHmmss") + ".json");
            File.WriteAllText(backup, JsonSerializer.Serialize(before));
            var changed = ApplyUnity(key, g.Settings);
            if (changed == 0) { File.Delete(backup); return FixResult.Ok($"{g.Name} already has these settings."); }
            Prune(dir);
            MarkApplied(g.Id);
            Log.Success($"Game settings applied: {g.Name} ({changed} changed).");
            return FixResult.Ok($"{g.Name}: {Fmt.Count(changed, "setting")} changed. Undo puts your old settings back.");
        }
        catch (Exception ex) { return FixResult.Fail($"{g.Name}'s settings couldn't be written: {ex.Message}"); }
    }

    internal static (string, int) Ini(string text, List<GameSetting> settings, bool onlyExisting = false)
    {
        if (onlyExisting) return IniExisting(text, settings);
        var lines = text.Replace("\r\n", "\n").Split('\n').ToList();
        int changed = 0;
        foreach (var s in settings)
        {
            var header = $"[{s.Section}]";
            var start = lines.FindIndex(l => l.Trim().Equals(header, StringComparison.OrdinalIgnoreCase));
            if (start < 0) { lines.Add(""); lines.Add(header); start = lines.Count - 1; }
            var end = lines.FindIndex(start + 1, l => l.TrimStart().StartsWith('['));
            if (end < 0) end = lines.Count;
            var idx = lines.FindIndex(start + 1, end - start - 1, l => l.Split('=', 2)[0].Trim().Equals(s.Key, StringComparison.OrdinalIgnoreCase));
            var line = $"{s.Key}={s.Value}";
            if (idx >= 0) { if (lines[idx].Trim() != line) { lines[idx] = line; changed++; } }
            else { lines.Insert(end, line); changed++; }
        }
        return (string.Join("\r\n", lines), changed);
    }

    internal static (string, int) KeyColon(string text, List<GameSetting> settings)
    {
        var lines = text.Replace("\r\n", "\n").Split('\n').ToList();
        int changed = 0;
        foreach (var s in settings)
        {
            var idx = lines.FindIndex(l => l.StartsWith(s.Key + ":", StringComparison.Ordinal));
            if (idx < 0) continue; // only keys this version of the game uses
            var line = $"{s.Key}:{s.Value}";
            if (lines[idx] != line) { lines[idx] = line; changed++; }
        }
        return (string.Join("\n", lines), changed);
    }

    internal static (string, int) XmlValueAttr(string text, List<GameSetting> settings)
    {
        var doc = XDocument.Parse(text, LoadOptions.PreserveWhitespace);
        int changed = 0;
        foreach (var s in settings)
            foreach (var el in doc.Descendants(s.Key))
            {
                var a = el.Attribute("value");
                if (a is null || a.Value == s.Value) continue;
                a.Value = s.Value;
                changed++;
            }
        return (Serialize(doc), changed);
    }

    internal static (string, int) XmlNamed(string text, List<GameSetting> settings)
    {
        var doc = XDocument.Parse(text, LoadOptions.PreserveWhitespace);
        int changed = 0;
        foreach (var s in settings)
            foreach (var el in doc.Descendants().Where(e => (string?)e.Attribute("name") == s.Key && !e.HasElements))
            {
                if (el.Value == s.Value) continue;
                el.Value = s.Value;
                changed++;
            }
        return (Serialize(doc), changed);
    }

    private static string Serialize(XDocument doc)
    {
        var decl = doc.Declaration is { } d ? d + Environment.NewLine : "";
        return decl + doc.ToString(SaveOptions.DisableFormatting);
    }

    internal static (string, int) Vdf(string text, List<GameSetting> settings)
    {
        int changed = 0;
        foreach (var s in settings)
        {
            var rx = new Regex("(\"" + Regex.Escape(s.Key) + "\"\\s+\")([^\"]*)(\")");
            text = rx.Replace(text, m =>
            {
                if (m.Groups[2].Value == s.Value) return m.Value;
                changed++;
                return m.Groups[1].Value + s.Value + m.Groups[3].Value;
            }, 1);
        }
        return (text, changed);
    }

    // ------------------------------------------------------------------ formats that keep the file exactly as it was

    /// <summary>The text without its byte-order mark, the mark itself, and the file's line ending.</summary>
    private static (string Body, string Bom, string Nl) Parts(string text)
    {
        var bom = text.StartsWith('\uFEFF') ? "\uFEFF" : "";
        var body = bom.Length > 0 ? text[1..] : text;
        return (body, bom, body.Contains("\r\n") ? "\r\n" : "\n");
    }

    private static readonly Regex IniLine = new(@"^(?<pre>\s*(?<k>[^=;\[#\s][^=]*?)\s*=\s*)(?<q>""?)(?<v>[^""]*)\k<q>(?<post>\s*)$");

    /// <summary>INI, existing keys only: the value is replaced in place, keeping spacing and quotes. No section given means the first match in the file.</summary>
    private static (string, int) IniExisting(string text, List<GameSetting> settings)
    {
        var (body, bom, nl) = Parts(text);
        var lines = body.Split(nl);
        int changed = 0;
        foreach (var s in settings)
        {
            int start = 0, end = lines.Length;
            if (s.Section is not null)
            {
                var h = Array.FindIndex(lines, l => l.Trim().Equals($"[{s.Section}]", StringComparison.OrdinalIgnoreCase));
                if (h < 0) continue;
                start = h + 1;
                var e = Array.FindIndex(lines, start, l => l.TrimStart().StartsWith('['));
                end = e < 0 ? lines.Length : e;
            }
            for (int i = start; i < end; i++)
            {
                var m = IniLine.Match(lines[i]);
                if (!m.Success || !m.Groups["k"].Value.Equals(s.Key, StringComparison.OrdinalIgnoreCase)) continue;
                var q = m.Groups["q"].Value;
                var line = m.Groups["pre"].Value + q + s.Value + q + m.Groups["post"].Value;
                if (line != lines[i]) { lines[i] = line; changed++; }
                break;
            }
        }
        return (bom + string.Join(nl, lines), changed);
    }

    private static readonly Regex SpaceQuotedLine = new(@"^(?<k>\S+)(?<sp>\s+)""(?<v>[^""]*)""(?<post>.*)$");

    /// <summary>Lines like <c>graphics.quality "3"</c> (Rust's client.cfg). Existing keys only.</summary>
    internal static (string, int) KeySpaceQuoted(string text, List<GameSetting> settings)
    {
        var (body, bom, nl) = Parts(text);
        var lines = body.Split(nl);
        int changed = 0;
        foreach (var s in settings)
            for (int i = 0; i < lines.Length; i++)
            {
                var m = SpaceQuotedLine.Match(lines[i]);
                if (!m.Success || !m.Groups["k"].Value.Equals(s.Key, StringComparison.OrdinalIgnoreCase)) continue;
                var line = $"{m.Groups["k"].Value}{m.Groups["sp"].Value}\"{s.Value}\"{m.Groups["post"].Value}";
                if (line != lines[i]) { lines[i] = line; changed++; }
                break;
            }
        return (bom + string.Join(nl, lines), changed);
    }

    /// <summary>
    /// XML where a setting is an element's <c>value</c> attribute or its text (RDR2's system.xml). The file must parse;
    /// edits are made to the text itself so everything else stays byte for byte.
    /// </summary>
    internal static (string, int) XmlElement(string text, List<GameSetting> settings)
    {
        try { XDocument.Parse(text.TrimStart('\uFEFF')); }
        catch (System.Xml.XmlException) { return (text, 0); }
        int changed = 0;
        foreach (var s in settings)
        {
            var m = new Regex($@"<{Regex.Escape(s.Key)}(?=[\s/>])(?<attrs>[^>]*?)(?<self>/?)>").Match(text);
            if (!m.Success) continue;
            var va = Regex.Match(m.Groups["attrs"].Value, @"\bvalue=""(?<v>[^""]*)""");
            if (va.Success)
            {
                if (va.Groups["v"].Value == s.Value) continue;
                var at = m.Groups["attrs"].Index + va.Groups["v"].Index;
                text = text[..at] + s.Value + text[(at + va.Groups["v"].Length)..];
                changed++;
            }
            else if (m.Groups["self"].Value.Length == 0)
            {
                var innerStart = m.Index + m.Length;
                var close = text.IndexOf($"</{s.Key}>", innerStart, StringComparison.Ordinal);
                if (close < 0) continue;
                var inner = text[innerStart..close];
                if (inner.Contains('<') || inner == s.Value) continue;
                text = text[..innerStart] + s.Value + text[close..];
                changed++;
            }
        }
        return (text, changed);
    }

    /// <summary>
    /// Cyberpunk 2077's UserSettings.json: key "group|option". The value is written as the option's own type
    /// (bool, number or string); an option or type it doesn't know is skipped.
    /// </summary>
    internal static (string, int) CyberpunkJson(string text, List<GameSetting> settings)
    {
        var (body, bom, nl) = Parts(text);
        JsonNode? root;
        try { root = JsonNode.Parse(body); }
        catch (JsonException) { return (text, 0); }
        if (root?["data"] is not JsonArray data) return (text, 0);
        int changed = 0;
        foreach (var s in settings)
        {
            var parts = s.Key.Split('|', 2);
            if (parts.Length < 2) continue;
            var group = data.OfType<JsonObject>().FirstOrDefault(g => g["group_name"]?.GetValueKind() == JsonValueKind.String && (string?)g["group_name"] == parts[0]);
            var opt = (group?["options"] as JsonArray)?.OfType<JsonObject>().FirstOrDefault(o => o["name"]?.GetValueKind() == JsonValueKind.String && (string?)o["name"] == parts[1]);
            if (opt is null) continue;
            var type = opt["type"]?.GetValueKind() == JsonValueKind.String ? (string?)opt["type"] : null;
            int index = -1;
            JsonNode? value = type switch
            {
                "bool" => bool.TryParse(s.Value, out var b) ? JsonValue.Create(b) : null,
                "int" => int.TryParse(s.Value, NumberStyles.Integer, CultureInfo.InvariantCulture, out var i) ? JsonValue.Create((int)Math.Round(Fit(opt, i))) : null,
                "float" => double.TryParse(s.Value, NumberStyles.Float, CultureInfo.InvariantCulture, out var d) ? JsonValue.Create(Fit(opt, d)) : null,
                "int_list" or "string_list" or "name_list" => ListValue(opt, type, s.Value, out index),
                "string" => JsonValue.Create(s.Value),
                _ => null,
            };
            if (value is null || JsonNode.DeepEquals(opt["value"], value)) continue;
            opt["value"] = value;
            if (index >= 0 && opt.ContainsKey("index")) opt["index"] = index;
            changed++;
        }
        if (changed == 0) return (text, 0);
        var json = root.ToJsonString(new JsonSerializerOptions { WriteIndented = true, IndentSize = 4, Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping });
        if (nl == "\r\n") json = json.Replace("\r\n", "\n").Replace("\n", "\r\n");
        return (bom + json, changed);
    }

    /// <summary>A number kept inside the option's own min/max and on its step (rounded down, so a cap never goes over).</summary>
    private static double Fit(JsonObject opt, double v)
    {
        double? Num(string k) => opt[k] is JsonValue j && j.GetValueKind() == JsonValueKind.Number ? j.GetValue<double>() : null;
        var min = Num("min_value"); var max = Num("max_value"); var step = Num("step_value");
        if (max is { } hi && v > hi) v = hi;
        if (min is { } lo && v < lo) v = lo;
        if (step is > 0 && min is { } m) v = m + Math.Floor((v - m) / step.Value + 1e-9) * step.Value;
        return v;
    }

    /// <summary>
    /// A list option's value. When the file lists the allowed values, the setting must be one of them (written in the
    /// file's own spelling, with its position as the new index); otherwise the value is written as given.
    /// </summary>
    private static JsonNode? ListValue(JsonObject opt, string type, string value, out int index)
    {
        index = -1;
        var isInt = type == "int_list";
        int n = 0;
        if (isInt && !int.TryParse(value, NumberStyles.Integer, CultureInfo.InvariantCulture, out n)) return null;
        if (opt["values"] is not JsonArray allowed) return isInt ? JsonValue.Create(n) : JsonValue.Create(value);
        for (int i = 0; i < allowed.Count; i++)
        {
            if (allowed[i] is not JsonValue a) continue;
            var match = isInt
                ? a.GetValueKind() == JsonValueKind.Number && a.GetValue<double>() == n
                : a.GetValueKind() == JsonValueKind.String && string.Equals(a.GetValue<string>(), value, StringComparison.OrdinalIgnoreCase);
            if (match) { index = i; return a.DeepClone(); }
        }
        return null;
    }

    private static readonly Regex CodLine = new(@"^(?<k>[A-Za-z_][A-Za-z0-9_]*)(?<id>[@:][^=]*?)(?<eq>\s*=\s*)(?<q>""?)(?<v>[^""/]*?)\k<q>(?<post>\s*(//\s*(?<c>.*))?)$");

    /// <summary>
    /// Call of Duty's text settings: <c>Name@a;b;c = value // one of …</c> (Black Ops 6) or <c>Name:a.b = "value" // …</c>
    /// (Modern Warfare III). A value outside the file's own "one of" list or "a to b" range is skipped.
    /// </summary>
    internal static (string, int) CodText(string text, List<GameSetting> settings)
    {
        var (body, bom, nl) = Parts(text);
        var lines = body.Split(nl);
        int changed = 0;
        foreach (var s in settings)
            for (int i = 0; i < lines.Length; i++)
            {
                var m = CodLine.Match(lines[i]);
                if (!m.Success || !m.Groups["k"].Value.Equals(s.Key, StringComparison.OrdinalIgnoreCase)) continue;
                var v = s.Value;
                if (m.Groups["c"].Success)
                {
                    if (CodAllowed(m.Groups["c"].Value, s.Value) is not { } ok) break;
                    v = ok;
                }
                var q = m.Groups["q"].Value;
                var line = m.Groups["k"].Value + m.Groups["id"].Value + m.Groups["eq"].Value + q + v + q + m.Groups["post"].Value;
                if (line != lines[i]) { lines[i] = line; changed++; }
                break;
            }
        return (bom + string.Join(nl, lines), changed);
    }

    /// <summary>
    /// The value to write if the file's own comment allows it — from a "one of" list, the list's own spelling — or null
    /// when it doesn't.
    /// </summary>
    private static string? CodAllowed(string comment, string value)
    {
        var c = comment.Trim();
        var list = Regex.Match(c, @"^one of \[?(?<l>[^\]]*)\]?$", RegexOptions.IgnoreCase);
        if (list.Success) return list.Groups["l"].Value.Split(',').Select(x => x.Trim()).FirstOrDefault(x => x.Equals(value, StringComparison.OrdinalIgnoreCase));
        var range = Regex.Match(c, @"^(?<a>-?[\d.]+) to (?<b>-?[\d.]+)$");
        if (range.Success)
            return double.TryParse(value, NumberStyles.Float, CultureInfo.InvariantCulture, out var d)
                && double.TryParse(range.Groups["a"].Value, NumberStyles.Float, CultureInfo.InvariantCulture, out var lo)
                && double.TryParse(range.Groups["b"].Value, NumberStyles.Float, CultureInfo.InvariantCulture, out var hi)
                && d >= lo && d <= hi ? value : null;
        return value;
    }

    // ------------------------------------------------------------------ remembering

    public static GameSettingsState LoadState()
    {
        try
        {
            if (File.Exists(StateFile))
                return JsonSerializer.Deserialize<GameSettingsState>(File.ReadAllText(StateFile)) ?? Empty();
        }
        catch { }
        return Empty();
    }

    private static GameSettingsState Empty() => new(new Dictionary<string, DateTime>(), new HashSet<string>());

    private static void Save(GameSettingsState st)
    {
        try
        {
            Directory.CreateDirectory(Path.GetDirectoryName(StateFile)!);
            File.WriteAllText(StateFile, JsonSerializer.Serialize(st));
        }
        catch { }
    }

    public static void MarkApplied(string id) { var st = LoadState(); st.Applied[id] = DateTime.Now; Save(st); }
    public static void Dismiss(string id) { var st = LoadState(); st.Dismissed.Add(id); Save(st); }
    public static bool NeedsAttention(string id) { var st = LoadState(); return !st.Applied.ContainsKey(id) && !st.Dismissed.Contains(id); }
    public static bool IsApplied(string id) => LoadState().Applied.ContainsKey(id);

    /// <summary>
    /// Watches for supported games closing (every 30 seconds, a cheap process-name check). The first time a game
    /// whose best settings haven't been applied closes, <paramref name="suggest"/> is called once for it — settings can
    /// only be written while the game is closed, so that's the moment to offer them.
    /// </summary>
    public static IDisposable Watch(Func<Task<HardwareProfile>> hardware, Action<GameProfile> suggest)
    {
        var cts = new CancellationTokenSource();
        _ = Task.Run(async () =>
        {
            var seen = new HashSet<string>();
            List<GameProfile>? profiles = null;
            while (!cts.IsCancellationRequested)
            {
                try
                {
                    await Task.Delay(TimeSpan.FromSeconds(30), cts.Token);
                    profiles ??= Detect(await hardware());
                    foreach (var g in profiles)
                    {
                        var running = IsRunning(g);
                        if (running) { seen.Add(g.Id); continue; }
                        if (!seen.Remove(g.Id) || !NeedsAttention(g.Id)) continue;
                        Dismiss(g.Id); // offered once; it stays on the Performance page
                        suggest(g);
                    }
                }
                catch (OperationCanceledException) { return; }
                catch (Exception ex) { Log.Warn("Game settings watcher: " + ex.Message); }
            }
        });
        return new CancelOnDispose(cts);
    }

    private sealed class CancelOnDispose(CancellationTokenSource cts) : IDisposable
    {
        public void Dispose() { try { cts.Cancel(); } catch { } }
    }
}
