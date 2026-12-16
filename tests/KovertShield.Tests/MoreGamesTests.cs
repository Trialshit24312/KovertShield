using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Threading.Tasks;
using KovertShield.Core.Tuning;
using KovertShield.Core.Tuning.Tweaks;
using Microsoft.Win32;
using Xunit;

namespace KovertShield.Tests;

public class MoreGamesTests : IDisposable
{
    private readonly string _dir = Directory.CreateDirectory(Path.Combine(Path.GetTempPath(), "kovert-games-" + Guid.NewGuid().ToString("N"))).FullName;
    private readonly string _regSub = @"Software\KovertShieldTests\" + Guid.NewGuid().ToString("N");

    public MoreGamesTests() => GameSettings.StateRootOverride = Path.Combine(_dir, "state");

    public void Dispose()
    {
        GameSettings.StateRootOverride = null;
        try { Directory.Delete(_dir, true); } catch { }
        try { Registry.CurrentUser.DeleteSubKeyTree(_regSub, false); } catch { }
    }

    private static List<GameSetting> S(params (string Key, string Value)[] kv) => kv.Select(x => new GameSetting(x.Key, x.Value, x.Key)).ToList();

    // ------------------------------------------------------------------ Task 1: formats

    [Fact]
    public void Ini_existing_only_keeps_spacing_and_quotes()
    {
        var ini = "[Render.13]\r\nFrameRateCap = \"300.000000\"\r\nVerticalSyncEnabled = \"1\"\r\n";
        var (text, changed) = GameSettings.Ini(ini, S(("FrameRateCap", "400.000000"), ("VerticalSyncEnabled", "0"), ("Missing", "1")), onlyExisting: true);
        Assert.Contains("FrameRateCap = \"400.000000\"", text);
        Assert.Contains("VerticalSyncEnabled = \"0\"", text);
        Assert.DoesNotContain("Missing", text);
        Assert.Equal(2, changed);
    }

    [Fact]
    public void Ini_key_in_two_sections_changes_the_first_only()
    {
        var (text, changed) = GameSettings.Ini("[A]\nbUseVSync=True\n[B]\nbUseVSync=True\n", S(("bUseVSync", "False")), onlyExisting: true);
        Assert.Equal("[A]\nbUseVSync=False\n[B]\nbUseVSync=True\n", text);
        Assert.Equal(1, changed);
    }

    [Fact]
    public void Bom_and_line_endings_are_kept()
    {
        var (text, changed) = GameSettings.KeySpaceQuoted("\uFEFFfps.limit \"60\"\nx \"1\"\n", S(("fps.limit", "120")));
        Assert.StartsWith("\uFEFF", text);
        Assert.DoesNotContain("\r", text);
        Assert.Contains("fps.limit \"120\"", text);
        Assert.Equal(1, changed);
    }

    [Fact]
    public void Rust_style_lines()
    {
        var (text, changed) = GameSettings.KeySpaceQuoted("fps.limit \"165\"\ngraphics.af \"1\"\n", S(("fps.limit", "360"), ("graphics.dof", "False")));
        Assert.Equal("fps.limit \"360\"\ngraphics.af \"1\"\n", text);
        Assert.Equal(1, changed);
    }

    [Fact]
    public void Xml_element_sets_text_or_value_attribute()
    {
        var xml = "<rage><graphics><textureQuality>kSettingLevel_Ultra</textureQuality><msaa value=\"4\" /></graphics></rage>";
        var settings = S(("textureQuality", "kSettingLevel_High"), ("msaa", "0"));
        var (text, changed) = GameSettings.XmlElement(xml, settings);
        Assert.Contains("<textureQuality>kSettingLevel_High</textureQuality>", text);
        Assert.Contains("<msaa value=\"0\"", text);
        Assert.Equal(2, changed);
        Assert.Equal(0, GameSettings.XmlElement(text, settings).Item2);
    }

    [Fact]
    public void Cyberpunk_json_types_are_kept()
    {
        var json = "{\"version\":140,\"data\":[{\"group_name\":\"/video/display\",\"options\":[{\"name\":\"VSync\",\"type\":\"bool\",\"value\":true},{\"name\":\"MaximumFPS_Value\",\"type\":\"int\",\"value\":30}]}]}";
        var (text, changed) = GameSettings.CyberpunkJson(json, S(("/video/display|VSync", "False"), ("/video/display|MaximumFPS_Value", "165"), ("/video/display|Nope", "1")));
        Assert.Equal(2, changed);
        var opts = JsonNode.Parse(text)!["data"]![0]!["options"]!.AsArray();
        Assert.Equal(JsonValueKind.False, opts[0]!["value"]!.GetValueKind());
        Assert.Equal(JsonValueKind.Number, opts[1]!["value"]!.GetValueKind());
        Assert.Equal(165, opts[1]!["value"]!.GetValue<int>());
    }

    [Fact]
    public void Cod_text_both_layouts_and_allowed_values()
    {
        var cod = "VSync@0;55075;7764 = 100% // one of disabled, 100%, 50%, 33%, 25%\n" +
                  "TextureQuality:0.0 = \"2\" // 0 to 3\n" +
                  "ShadowQuality@0;3981;58629 = Very_Low // one of Very_Low, Low, Medium, High, Very_High\n" +
                  "VideoMemoryScale:1.0 = \"0.900000\" // 0.000000 to 2.000000\n";
        var (text, changed) = GameSettings.CodText(cod, S(("VSync", "disabled"), ("TextureQuality", "5"), ("ShadowQuality", "Ultra"), ("VideoMemoryScale", "0.800000")));
        Assert.Contains("VSync@0;55075;7764 = disabled // one of disabled, 100%, 50%, 33%, 25%", text);
        Assert.Contains("TextureQuality:0.0 = \"2\" // 0 to 3", text);
        Assert.Contains("ShadowQuality@0;3981;58629 = Very_Low //", text);
        Assert.Contains("VideoMemoryScale:1.0 = \"0.800000\" //", text);
        Assert.Equal(2, changed);
    }

    [Fact]
    public void Unparseable_file_is_left_alone()
    {
        Assert.Equal(("<rage><unclosed>", 0), GameSettings.XmlElement("<rage><unclosed>", S(("unclosed", "1"))));
        Assert.Equal(("{", 0), GameSettings.CyberpunkJson("{", S(("/a|b", "1"))));
    }

    // ------------------------------------------------------------------ Task 2: shooters (Mid PC, 165 Hz, 8 GB)

    private static void Applies(GameProfile g, string sample, string[] mustContain, string unrelated)
    {
        var (text, changed) = GameSettings.ApplyToText(g, sample);
        Assert.True(changed > 0);
        foreach (var s in mustContain) Assert.Contains(s, text);
        Assert.Contains(unrelated, text);
        Assert.Equal(0, GameSettings.ApplyToText(g, text).Changed);
    }

    [Fact]
    public void Valorant_settings_for_a_mid_pc_at_165hz() => Applies(
        GameSettings.Valorant("v.ini", HardwareTier.Mid, 165, 8),
        "[/Script/ShooterGame.ShooterGameUserSettings]\r\nbUseVSync=True\r\nFrameRateLimit=0.000000\r\nUnrelated=7\r\n[ScalabilityGroups]\r\nsg.ResolutionQuality=75.000000\r\nsg.TextureQuality=3\r\nsg.ShadowQuality=3\r\nsg.EffectsQuality=3\r\nsg.PostProcessQuality=3\r\nsg.AntiAliasingQuality=3\r\n",
        new[] { "FrameRateLimit=330.000000", "bUseVSync=False", "sg.ShadowQuality=0", "sg.TextureQuality=2", "sg.AntiAliasingQuality=1" }, "Unrelated=7");

    [Fact]
    public void MarvelRivals_settings_for_a_mid_pc_at_165hz() => Applies(
        GameSettings.MarvelRivals("m.ini", HardwareTier.Mid, 165, 8),
        "[/Script/Marvel.MarvelGameUserSettings]\r\nbUseVSync=True\r\nFrameRateLimit=0.000000\r\nUnrelated=7\r\n[ScalabilityGroups]\r\nsg.ShadowQuality=3\r\n",
        new[] { "FrameRateLimit=330.000000", "bUseVSync=False", "sg.ShadowQuality=0" }, "Unrelated=7");

    [Fact]
    public void RainbowSix_settings_for_a_mid_pc_at_165hz() => Applies(
        GameSettings.RainbowSix("g.ini", HardwareTier.Mid, 165, 8),
        "[DISPLAY]\r\nFPSLimit=0\r\n[DISPLAY_SETTINGS]\r\nVSync=1\r\n[QUALITY]\r\nOverallQualityLevelName=Medium\r\n[CUSTOM_QUALITY]\r\nAntiAliasing=1\r\nShadow=2\r\nTexture=1\r\nLensEffects=2\r\nUnrelated=5\r\n",
        new[] { "FPSLimit=330", "VSync=0", "Texture=3", "Shadow=1", "LensEffects=0", "OverallQualityLevelName=Custom" }, "Unrelated=5");

    [Fact]
    public void Rust_settings_for_a_mid_pc_at_165hz() => Applies(
        GameSettings.Rust("client.cfg", HardwareTier.Mid, 165),
        "fps.limit \"165\"\ngraphics.quality \"6\"\ngraphics.af \"1\"\ngraphics.dof \"True\"\neffects.motionblur \"True\"\naudio.master \"1\"\n",
        new[] { "fps.limit \"330\"", "graphics.quality \"3\"", "graphics.af \"8\"", "graphics.dof \"False\"", "effects.motionblur \"False\"" }, "audio.master \"1\"");

    [Fact]
    public void Apex_settings_for_a_mid_pc() => Applies(
        GameSettings.Apex("videoconfig.txt", HardwareTier.Mid),
        "\"VideoConfig\"\n{\n\t\"setting.mat_vsync_mode\"\t\t\"1\"\n\t\"setting.dvs_enable\"\t\t\"1\"\n\t\"setting.csm_enabled\"\t\t\"1\"\n\t\"setting.unrelated\"\t\t\"4\"\n}\n",
        new[] { "\"setting.mat_vsync_mode\"\t\t\"0\"", "\"setting.dvs_enable\"\t\t\"0\"", "\"setting.csm_enabled\"\t\t\"0\"" }, "\"setting.unrelated\"\t\t\"4\"");

    [Fact]
    public void Overwatch_settings_for_a_mid_pc_at_165hz() => Applies(
        GameSettings.Overwatch("Settings_v0.ini", HardwareTier.Mid, 165),
        "[Render.13]\r\nFrameRateCap = \"300.000000\"\r\nVerticalSyncEnabled = \"1\"\r\nTripleBufferingEnabled = \"1\"\r\nUnrelated = \"2\"\r\n",
        new[] { "FrameRateCap = \"330.000000\"", "VerticalSyncEnabled = \"0\"", "TripleBufferingEnabled = \"0\"" }, "Unrelated = \"2\"");

    [Fact]
    public void Valorant_warns_about_server_sync() =>
        Assert.Contains("Riot's servers", GameSettings.Valorant("v.ini", HardwareTier.Mid, 165, 8).Why);

    [Fact]
    public void Newest_file_wins()
    {
        var a = Path.Combine(_dir, "a.ini"); File.WriteAllText(a, "a"); File.SetLastWriteTime(a, DateTime.Now.AddDays(-2));
        var b = Path.Combine(_dir, "b.ini"); File.WriteAllText(b, "b"); File.SetLastWriteTime(b, DateTime.Now.AddDays(-1));
        Assert.Equal(b, GameSettings.Newest(new[] { a, b }));
        Assert.Null(GameSettings.Newest(Array.Empty<string>()));
    }

    // ------------------------------------------------------------------ Task 3: Call of Duty

    private const string CodSample =
        "1\n//\n// Video\n" +
        "VSync@0;55075;7764 = 100% // one of disabled, 100%, 50%, 33%, 25%\n" +
        "NvidiaReflex@0;33761;11445 = Disabled // one of Disabled, Enabled, Enabled + boost\n" +
        "ShadowQuality@0;3981;58629 = High // one of Very_Low, Low, Medium, High, Very_High\n" +
        "DepthOfField@0;57752;20945 = true\n" +
        "ParticleQuality@0;60198;58629 = medium // one of very low, low, medium, high\n";

    [Fact]
    public void Cod_settings_respect_the_allowed_values()
    {
        var (text, _) = GameSettings.ApplyToText(GameSettings.CallOfDuty("s.txt0", Array.Empty<string>(), HardwareTier.Mid, nvidia: false), CodSample);
        Assert.Contains("VSync@0;55075;7764 = disabled //", text);
        Assert.Contains("NvidiaReflex@0;33761;11445 = Disabled //", text);
        Assert.Contains("ShadowQuality@0;3981;58629 = Low //", text);
        Assert.Contains("DepthOfField@0;57752;20945 = false", text);
        Assert.Contains("ParticleQuality@0;60198;58629 = low //", text);
    }

    [Fact]
    public async Task Cod_apply_and_undo_cover_both_copies()
    {
        var t0 = Path.Combine(_dir, "s.1.0.cod24.txt0"); File.WriteAllText(t0, CodSample);
        var t1 = Path.Combine(_dir, "s.1.0.cod24.txt1"); File.WriteAllText(t1, CodSample);
        var g = GameSettings.CallOfDuty(t0, new[] { t1 }, HardwareTier.Mid, nvidia: false);

        Assert.True((await GameSettings.ApplyAsync(g)).Success);
        Assert.Contains("VSync@0;55075;7764 = disabled", File.ReadAllText(t0));
        Assert.Contains("VSync@0;55075;7764 = disabled", File.ReadAllText(t1));

        Assert.True(GameSettings.Undo(g).Success);
        Assert.Equal(CodSample, File.ReadAllText(t0));
        Assert.Equal(CodSample, File.ReadAllText(t1));
    }

    // ------------------------------------------------------------------ Task 4: story games

    [Fact]
    public void Rdr2_settings_for_a_low_pc()
    {
        var xml = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<rage>\n  <graphics>\n    <textureQuality>kSettingLevel_Ultra</textureQuality>\n    <shadowQuality>kSettingLevel_Ultra</shadowQuality>\n    <msaa value=\"4\" />\n    <tessellation>kSettingLevel_High</tessellation>\n  </graphics>\n</rage>\n";
        var (text, _) = GameSettings.ApplyToText(GameSettings.Rdr2("system.xml", HardwareTier.Low, 4), xml);
        Assert.Contains("<textureQuality>kSettingLevel_Medium</textureQuality>", text);
        Assert.Contains("<shadowQuality>kSettingLevel_Low</shadowQuality>", text);
        Assert.Contains("<msaa value=\"0\"", text);
        Assert.Contains("<tessellation>kSettingLevel_High</tessellation>", text);
    }

    [Fact]
    public void Cyberpunk_caps_at_the_refresh_rate()
    {
        var json = "{\"version\":140,\"data\":[{\"group_name\":\"/video/display\",\"options\":[{\"name\":\"MaximumFPS_OnOff\",\"type\":\"bool\",\"value\":false},{\"name\":\"MaximumFPS_Value\",\"type\":\"int\",\"value\":30}]}]}";
        var (text, _) = GameSettings.ApplyToText(GameSettings.Cyberpunk("UserSettings.json", HardwareTier.High, 180), json);
        var opts = JsonNode.Parse(text)!["data"]![0]!["options"]!.AsArray();
        Assert.Equal(JsonValueKind.True, opts[0]!["value"]!.GetValueKind());
        Assert.Equal(180, opts[1]!["value"]!.GetValue<int>());
    }

    // ------------------------------------------------------------------ Task 5: Rob Run

    private string UnityKey()
    {
        using var k = Registry.CurrentUser.CreateSubKey(_regSub);
        k.SetValue("Screenmanager Fullscreen mode_h3630240806", 1, RegistryValueKind.DWord);
        k.SetValue("Screenmanager Native RefreshRate Numerator_h4243137005", 60, RegistryValueKind.DWord);
        return @"HKCU\" + _regSub;
    }

    private int Dword(string name) { using var k = Registry.CurrentUser.OpenSubKey(_regSub)!; return (int)k.GetValue(name)!; }

    [Fact]
    public void Rob_run_sets_only_existing_unity_values()
    {
        var key = UnityKey();
        Assert.Equal(2, GameSettings.ApplyUnity(key, GameSettings.RobRun(key, 180).Settings));
        Assert.Equal(0, Dword("Screenmanager Fullscreen mode_h3630240806"));
        Assert.Equal(180, Dword("Screenmanager Native RefreshRate Numerator_h4243137005"));
        using var k = Registry.CurrentUser.OpenSubKey(_regSub)!;
        Assert.Equal(2, k.GetValueNames().Length);
    }

    [Fact]
    public async Task Rob_run_apply_and_undo()
    {
        var key = UnityKey();
        var g = GameSettings.RobRun(key, 180);
        Assert.True((await GameSettings.ApplyAsync(g)).Success);
        Assert.Equal(0, Dword("Screenmanager Fullscreen mode_h3630240806"));
        Assert.True(GameSettings.Undo(g).Success);
        Assert.Equal(1, Dword("Screenmanager Fullscreen mode_h3630240806"));
        Assert.Equal(60, Dword("Screenmanager Native RefreshRate Numerator_h4243137005"));
    }

    // ------------------------------------------------------------------ Task 6: running-game list

    private static readonly string[] Roots = { @"E:\SteamLibrary\steamapps\common" };

    [Fact]
    public void Game_in_a_library_counts() =>
        Assert.True(GameOptimizer.IsGameExe(@"E:\SteamLibrary\steamapps\common\Rob Run\ROB RUN.exe", Roots));

    [Fact]
    public void Helpers_and_outside_files_do_not()
    {
        Assert.False(GameOptimizer.IsGameExe(@"E:\SteamLibrary\steamapps\common\Rob Run\crashpad_handler.exe", Roots));
        Assert.False(GameOptimizer.IsGameExe(@"E:\SteamLibrary\steamapps\common\War Thunder\launcher.exe", Roots));
        Assert.False(GameOptimizer.IsGameExe(@"C:\Windows\notepad.exe", Roots));
        Assert.False(GameOptimizer.IsGameExe(null, Roots));
        // The launchers that live in the same folders as their games aren't games.
        Assert.False(GameOptimizer.IsGameExe(@"C:\Program Files (x86)\Battle.net\Battle.net.exe", new[] { @"C:\Program Files (x86)\Battle.net" }));
        Assert.False(GameOptimizer.IsGameExe(@"C:\Riot Games\Riot Client\RiotClientServices.exe", new[] { @"C:\Riot Games" }));
    }

    [Fact]
    public void Rob_run_is_a_known_game() => Assert.Contains("ROB RUN", GameOptimizer.GameProcesses);

    // ------------------------------------------------------------------ Task 7: tweaks

    [Fact]
    public void Active_interfaces_have_an_address()
    {
        var all = new (string Id, string? DhcpIp, string[]? Ips)[]
        {
            ("{dhcp}", "192.168.1.5", null), ("{zero}", "0.0.0.0", new[] { "0.0.0.0" }), ("{static}", null, new[] { "10.0.0.2" }), ("{none}", null, null),
        };
        Assert.Equal(new[] { "{dhcp}", "{static}" }, NetworkNoDelayTweak.ActiveInterfaces(all).ToArray());
    }

    [Fact]
    public void Gpu_preference_merges()
    {
        Assert.Equal("GpuPreference=2;", GpuPreferenceTweak.MergeGpuPreference(null));
        Assert.Equal("SwapEffectUpgradeEnable=1;GpuPreference=2;", GpuPreferenceTweak.MergeGpuPreference("SwapEffectUpgradeEnable=1;"));
        Assert.Equal("GpuPreference=2;SwapEffectUpgradeEnable=1;", GpuPreferenceTweak.MergeGpuPreference("GpuPreference=1;SwapEffectUpgradeEnable=1;"));
    }

    [Fact]
    public void New_tweaks_are_in_the_catalog()
    {
        var ids = TweakCatalog.CreateAll().Select(t => t.Id).ToList();
        Assert.Contains("network-nodelay", ids);
        Assert.Contains("gamebar-overlay-off", ids);
    }

    // ------------------------------------------------------------------ Final review fixes

    [Fact]
    public void Always_on_tools_in_a_library_are_not_games()
    {
        foreach (var exe in new[] { @"wallpaper_engine\wallpaper64.exe", @"wallpaper_engine\wallpaper32.exe", @"wallpaper_engine\ui32.exe", @"BongoCat\BongoCat.exe", @"Lossless Scaling\LosslessScaling.exe", @"SteamVR\bin\win64\vrserver.exe", @"SteamVR\bin\win64\vrmonitor.exe" })
            Assert.False(GameOptimizer.IsGameExe(@"E:\SteamLibrary\steamapps\common\" + exe, Roots), exe);
        Assert.False(GameOptimizer.IsGameExe(@"C:\Riot Games\League of Legends\LeagueClientUx.exe", new[] { @"C:\Riot Games" }));
        Assert.False(GameOptimizer.IsGameExe(@"C:\Program Files\Rockstar Games\Launcher\RockstarService.exe", new[] { @"C:\Program Files\Rockstar Games" }));
        Assert.True(GameOptimizer.IsGameExe(@"C:\Riot Games\League of Legends\Game\League of Legends.exe", new[] { @"C:\Riot Games" }));
    }

    [Fact]
    public void A_named_game_takes_over_from_a_library_guess()
    {
        Assert.True(GameOptimizer.HandsOver(activeFromLibrary: true, namedGame: "cs2"));
        Assert.False(GameOptimizer.HandsOver(activeFromLibrary: false, namedGame: "cs2"));
        Assert.False(GameOptimizer.HandsOver(activeFromLibrary: true, namedGame: null));
    }

    [Fact]
    public void Cod_values_take_the_files_spelling()
    {
        var cod = "ParticleQuality@0;60198;58629 = Normal // one of Very_Low, Low, Normal, High\nVSync@0;55075;7764 = 100% // one of Disabled, 100%, 50%\n";
        var (text, _) = GameSettings.ApplyToText(GameSettings.CallOfDuty("s.txt0", Array.Empty<string>(), HardwareTier.Mid, nvidia: false), cod);
        Assert.Contains("ParticleQuality@0;60198;58629 = Low //", text);
        Assert.Contains("VSync@0;55075;7764 = Disabled //", text);
    }

    [Fact]
    public void Cyberpunk_values_stay_inside_the_options_limits()
    {
        var json = "{\"version\":140,\"data\":[{\"group_name\":\"/video/display\",\"options\":[" +
            "{\"name\":\"MaximumFPS_OnOff\",\"type\":\"bool\",\"value\":false,\"default_value\":false}," +
            "{\"name\":\"MaximumFPS_Value\",\"type\":\"int\",\"value\":30,\"default_value\":30,\"min_value\":10,\"max_value\":240,\"step_value\":1}]}," +
            "{\"group_name\":\"/graphics/basic\",\"options\":[{\"name\":\"MotionBlur\",\"type\":\"string_list\",\"is_dynamic\":false,\"value\":\"High\",\"index\":2,\"default_index\":1,\"values\":[\"Off\",\"Low\",\"High\"]}]}]}";
        var (text, _) = GameSettings.ApplyToText(GameSettings.Cyberpunk("UserSettings.json", HardwareTier.High, 360), json);
        var data = JsonNode.Parse(text)!["data"]!;
        Assert.Equal(240, data[0]!["options"]![1]!["value"]!.GetValue<int>());
        var blur = data[1]!["options"]![0]!;
        Assert.Equal("Off", blur["value"]!.GetValue<string>());
        Assert.Equal(0, blur["index"]!.GetValue<int>());
    }

    [Fact]
    public void Cyberpunk_snaps_to_the_step_and_skips_unknown_list_values()
    {
        var json = "{\"data\":[{\"group_name\":\"/g\",\"options\":[{\"name\":\"N\",\"type\":\"int\",\"value\":30,\"min_value\":30,\"max_value\":300,\"step_value\":10},{\"name\":\"L\",\"type\":\"string_list\",\"value\":\"High\",\"index\":1,\"values\":[\"Low\",\"High\"]}]}]}";
        var (text, changed) = GameSettings.CyberpunkJson(json, S(("/g|N", "165"), ("/g|L", "Ultra")));
        var opts = JsonNode.Parse(text)!["data"]![0]!["options"]!;
        Assert.Equal(160, opts[0]!["value"]!.GetValue<int>());
        Assert.Equal("High", opts[1]!["value"]!.GetValue<string>());
        Assert.Equal(1, changed);
    }

    [Fact]
    public void Cyberpunk_quality_follows_the_tier()
    {
        var json = "{\"data\":[{\"group_name\":\"/graphics/presets\",\"options\":[" +
            "{\"name\":\"TextureQuality\",\"type\":\"string_list\",\"value\":\"Low\",\"index\":0,\"values\":[\"Low\",\"Medium\",\"High\"]}]}," +
            "{\"group_name\":\"/graphics/advanced\",\"options\":[" +
            "{\"name\":\"ScreenSpaceReflectionsQuality\",\"type\":\"string_list\",\"value\":\"Ultra\",\"index\":4,\"values\":[\"Off\",\"Low\",\"Medium\",\"High\",\"Ultra\",\"Insane\"]}," +
            "{\"name\":\"AmbientOcclusion\",\"type\":\"string_list\",\"value\":\"Off\",\"index\":0,\"values\":[\"Off\",\"Low\",\"Medium\",\"High\"]}]}]}";
        var mid = JsonNode.Parse(GameSettings.ApplyToText(GameSettings.Cyberpunk("UserSettings.json", HardwareTier.Mid, 180, vram: 8), json).Text)!["data"]!;
        Assert.Equal("High", (string?)mid[0]!["options"]![0]!["value"]);
        Assert.Equal("Medium", (string?)mid[1]!["options"]![0]!["value"]);
        Assert.Equal(2, mid[1]!["options"]![0]!["index"]!.GetValue<int>());
        Assert.Equal("Medium", (string?)mid[1]!["options"]![1]!["value"]);
        var low = JsonNode.Parse(GameSettings.ApplyToText(GameSettings.Cyberpunk("UserSettings.json", HardwareTier.Low, 60, vram: 4), json).Text)!["data"]!;
        Assert.Equal("Low", (string?)low[0]!["options"]![0]!["value"]);
        Assert.Equal("Low", (string?)low[1]!["options"]![0]!["value"]);
    }

    [Fact]
    public async Task A_failed_write_leaves_every_copy_as_it_was()
    {
        var t0 = Path.Combine(_dir, "s.1.0.cod24.txt0"); File.WriteAllText(t0, CodSample);
        var t1 = Path.Combine(_dir, "s.1.0.cod24.txt1"); File.WriteAllText(t1, CodSample);
        var g = GameSettings.CallOfDuty(t0, new[] { t1 }, HardwareTier.Mid, nvidia: false);
        KovertShield.Core.Security.FixResult r;
        using (new FileStream(t1, FileMode.Open, FileAccess.Read, FileShare.Read)) r = await GameSettings.ApplyAsync(g);
        Assert.False(r.Success);
        Assert.Equal(CodSample, File.ReadAllText(t0));
        Assert.Equal(CodSample, File.ReadAllText(t1));
        Assert.False(GameSettings.CanUndo(g));
    }

    [Fact]
    public async Task Undo_puts_each_copy_back_after_they_swap_roles()
    {
        var t0 = Path.Combine(_dir, "s.1.0.cod24.txt0"); File.WriteAllText(t0, CodSample);
        var t1 = Path.Combine(_dir, "s.1.0.cod24.txt1");
        var t1Before = CodSample.Replace("ShadowQuality@0;3981;58629 = High", "ShadowQuality@0;3981;58629 = Medium");
        File.WriteAllText(t1, t1Before);
        Assert.True((await GameSettings.ApplyAsync(GameSettings.CallOfDuty(t0, new[] { t1 }, HardwareTier.Mid, nvidia: false))).Success);
        // Writing made txt1 the newest, so the next scan treats it as the main copy.
        Assert.True(GameSettings.Undo(GameSettings.CallOfDuty(t1, new[] { t0 }, HardwareTier.Mid, nvidia: false)).Success);
        Assert.Equal(CodSample, File.ReadAllText(t0));
        Assert.Equal(t1Before, File.ReadAllText(t1));
    }

    [Fact]
    public void Gpu_pin_finds_games_deep_in_a_library()
    {
        var root = Path.Combine(_dir, "Riot Games");
        var val = Directory.CreateDirectory(Path.Combine(root, @"VALORANT\live\ShooterGame\Binaries\Win64")).FullName;
        File.WriteAllText(Path.Combine(val, "VALORANT-Win64-Shipping.exe"), "");
        File.WriteAllText(Path.Combine(val, "CrashReportClient.exe"), "");
        var rivals = Directory.CreateDirectory(Path.Combine(root, @"Marvel Rivals\MarvelGame\Marvel\Binaries\Win64")).FullName;
        File.WriteAllText(Path.Combine(rivals, "Marvel-Win64-Shipping.exe"), "");
        var found = GpuPreferenceTweak.GameExes(new[] { root }).Select(Path.GetFileName).ToList();
        Assert.Contains("VALORANT-Win64-Shipping.exe", found);
        Assert.Contains("Marvel-Win64-Shipping.exe", found);
        Assert.DoesNotContain("CrashReportClient.exe", found);
    }
}
