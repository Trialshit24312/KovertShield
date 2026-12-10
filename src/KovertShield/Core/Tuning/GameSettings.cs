using System.Diagnostics;
using System.Text.Json;
using System.Text.RegularExpressions;
using System.Xml.Linq;
using KovertShield.Core.Security;

namespace KovertShield.Core.Tuning;

public enum HardwareTier { Low, Mid, High, Ultra }

/// <summary>How a config file stores one setting.</summary>
public enum SettingFormat { Ini, KeyColon, XmlValueAttr, XmlNamedValue, Vdf }

/// <summary>One setting to write: where it lives in the file, the value, and what it means in plain words.</summary>
public sealed record GameSetting(string Key, string Value, string Label, string? Section = null);

/// <summary>A game Kovert Shield knows how to tune: its config file and the best settings for this PC.</summary>
public sealed record GameProfile(string Id, string Name, string[] Processes, SettingFormat Format, string ConfigPath, List<GameSetting> Settings, string Why)
{
    public string SettingsText => string.Join(" · ", Settings.Select(s => s.Label).Distinct().Take(6));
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
    private static string StateFile => Path.Combine(AppPaths.UserState, "game-settings.json");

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
        return list;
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
        SettingFormat.Ini => Ini(text, g.Settings),
        SettingFormat.KeyColon => KeyColon(text, g.Settings),
        SettingFormat.XmlValueAttr => XmlValueAttr(text, g.Settings),
        SettingFormat.XmlNamedValue => XmlNamed(text, g.Settings),
        SettingFormat.Vdf => Vdf(text, g.Settings),
        _ => (text, 0),
    };

    public static async Task<FixResult> ApplyAsync(GameProfile g)
    {
        if (IsRunning(g)) return FixResult.Fail($"Close {g.Name} first — games rewrite their settings file when they exit.");
        if (!File.Exists(g.ConfigPath)) return FixResult.Fail($"{g.Name}'s settings file wasn't found.");
        var text = await File.ReadAllTextAsync(g.ConfigPath);
        var (updated, changed) = ApplyToText(g, text);
        if (changed == 0) return FixResult.Ok($"{g.Name} already has these settings.");
        try
        {
            Backup(g);
            var attrs = File.GetAttributes(g.ConfigPath);
            if ((attrs & FileAttributes.ReadOnly) != 0) File.SetAttributes(g.ConfigPath, attrs & ~FileAttributes.ReadOnly);
            await File.WriteAllTextAsync(g.ConfigPath, updated);
        }
        catch (Exception ex) { return FixResult.Fail($"{g.Name}'s settings couldn't be written: {ex.Message}"); }
        MarkApplied(g.Id);
        Log.Success($"Game settings applied: {g.Name} ({changed} changed).");
        return FixResult.Ok($"{g.Name}: {Fmt.Count(changed, "setting")} changed. Undo puts your old settings back.");
    }

    private static string BackupDir(GameProfile g) => Path.Combine(AppPaths.UserState, "game-backups", Regex.Replace(g.Id, @"[^\w.-]", "_"));

    /// <summary>A copy of the settings file before Kovert Shield changes it (the last five are kept).</summary>
    private static void Backup(GameProfile g)
    {
        var dir = BackupDir(g);
        Directory.CreateDirectory(dir);
        File.Copy(g.ConfigPath, Path.Combine(dir, DateTime.Now.ToString("yyyyMMddHHmmss") + Path.GetExtension(g.ConfigPath)), overwrite: true);
        foreach (var old in Directory.EnumerateFiles(dir).OrderByDescending(f => f).Skip(5)) { try { File.Delete(old); } catch { } }
    }

    public static bool CanUndo(GameProfile g) => Directory.Exists(BackupDir(g)) && Directory.EnumerateFiles(BackupDir(g)).Any();

    /// <summary>Puts back the settings file from before the last change.</summary>
    public static FixResult Undo(GameProfile g)
    {
        if (IsRunning(g)) return FixResult.Fail($"Close {g.Name} first.");
        var latest = Directory.Exists(BackupDir(g)) ? Directory.EnumerateFiles(BackupDir(g)).OrderByDescending(f => f).FirstOrDefault() : null;
        if (latest is null) return FixResult.Fail("There's nothing to undo.");
        try
        {
            File.Copy(latest, g.ConfigPath, overwrite: true);
            File.Delete(latest);
        }
        catch (Exception ex) { return FixResult.Fail("Couldn't restore the settings: " + ex.Message); }
        var st = LoadState(); st.Applied.Remove(g.Id); Save(st);
        return FixResult.Ok($"{g.Name}'s previous settings are back.");
    }

    internal static (string, int) Ini(string text, List<GameSetting> settings)
    {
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
