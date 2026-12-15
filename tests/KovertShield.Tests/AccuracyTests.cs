using System;
using System.IO;
using System.Collections.Generic;
using System.Linq;
using KovertShield.Core;
using KovertShield.Core.Scanning;
using KovertShield.Core.Security;
using Xunit;

namespace KovertShield.Tests;

/// <summary>False-alarm fixes from the December 2026 accuracy pass.</summary>
public class ContextOnlyScoreTests
{
    private static int ScoreOf(string path, params Signal[] signals)
    {
        var ev = new FileEvidence(path);
        foreach (var s in signals) ev.Add(s);
        return FileAnalyzer.Score(ev);
    }

    private static string UserApp => Path.Combine(KnownLocations.LocalAppData, "SomeLauncher", "launcher.exe");

    private static Signal[] Everyday => new[]
    {
        new Signal(SignalKind.Unsigned, W.Unsigned, "Not digitally signed"),
        new Signal(SignalKind.UserWritable, W.UserWritable, "Located in a user-writable folder"),
        new Signal(SignalKind.Persistence, W.Persistence, "Starts with Windows"),
        new Signal(SignalKind.Running, W.Running, "Currently running"),
        new Signal(SignalKind.Network, W.Network, "Has network connections"),
        new Signal(SignalKind.Recent, W.Recent, "Modified recently"),
    };

    [Fact]
    public void Unsigned_autostarting_app_in_a_user_folder_is_not_reported() =>
        Assert.True(ScoreOf(UserApp, Everyday) < 30);

    [Fact]
    public void Same_app_hiding_itself_is_only_low()
    {
        var signals = new System.Collections.Generic.List<Signal>(Everyday) { new(SignalKind.HiddenFile, W.HiddenFile, "Hidden file") };
        var score = ScoreOf(UserApp, signals.ToArray());
        Assert.InRange(score, 30, 39);
    }

    [Fact]
    public void Packed_unsigned_autostart_from_a_user_folder_is_only_low()
    {
        var signals = new System.Collections.Generic.List<Signal>(Everyday) { new(SignalKind.Packed, W.Packed, "High entropy") };
        Assert.InRange(ScoreOf(UserApp, signals.ToArray()), 30, 39);
    }

    [Fact]
    public void Real_evidence_on_top_of_context_still_scores_high()
    {
        var signals = new System.Collections.Generic.List<Signal>(Everyday) { new(SignalKind.Stealer, 30, "Reads browser passwords and Discord tokens") };
        Assert.True(ScoreOf(UserApp, signals.ToArray()) >= 60);
    }

    [Fact]
    public void Masquerading_file_is_evidence() =>
        Assert.True(ScoreOf(UserApp, new Signal(SignalKind.Masquerade, W.Masquerade, "Named like svchost.exe"),
            new Signal(SignalKind.UserWritable, W.UserWritable, "user folder"), new Signal(SignalKind.Unsigned, W.Unsigned, "unsigned")) >= 60);

    [Theory]
    [InlineData(SignalKind.Injection, 20, false)]   // a few memory APIs: debuggers, overlays, anti-cheats
    [InlineData(SignalKind.Injection, 30, true)]
    [InlineData(SignalKind.Keylogger, 12, false)]   // hotkeys: AutoHotkey, OBS, game launchers
    [InlineData(SignalKind.Keylogger, 18, true)]
    [InlineData(SignalKind.Running, 3, false)]
    [InlineData(SignalKind.KnownBad, 100, true)]
    [InlineData(SignalKind.DoubleExtension, 45, true)]
    public void Evidence_versus_context(SignalKind kind, int weight, bool evidence) =>
        Assert.Equal(evidence, FileAnalyzer.IsEvidence(new Signal(kind, weight, "x")));

    [Fact]
    public void Known_malware_hash_is_never_capped() =>
        Assert.True(ScoreOf(UserApp, new Signal(SignalKind.KnownBad, W.KnownBad, "hash"), new Signal(SignalKind.Running, W.Running, "running")) >= 85);
}

public class PackerEntropyTests
{
    [Theory]
    [InlineData(".rsrc", true)]
    [InlineData(".RSRC", true)]
    [InlineData(".reloc", true)]
    [InlineData(".text", false)]
    [InlineData("UPX1", false)]
    public void Resource_sections_are_not_counted_as_packed(string section, bool skipped) =>
        Assert.Equal(skipped, PeAnalyzer.IsResourceLike(section));
}

public class RemoteToolConfirmationTests
{
    private static readonly RmmTool NetSupport = new("NetSupport Manager", "RMM", new[] { "client32.exe" }, Array.Empty<string>());
    private static readonly RmmTool AnyDesk = new("AnyDesk", "RMM", new[] { "anydesk.exe" }, Array.Empty<string>());
    private static readonly RmmTool Monitor = new("Some Employee Monitor", "RMM", new[] { "winpty-agent.exe" }, Array.Empty<string>());
    private static readonly RmmTool Rdp = new("Microsoft Remote Desktop", "RMM", new[] { "mstsc.exe" }, Array.Empty<string>());

    [Fact]
    public void Product_named_file_counts_on_its_name() =>
        Assert.True(RmmIntel.Confirmed(AnyDesk, "AnyDesk.exe", @"C:\Users\a\Downloads\AnyDesk.exe", _ => null));

    [Fact]
    public void Generic_file_name_needs_the_product_in_its_version_info()
    {
        Assert.False(RmmIntel.Confirmed(NetSupport, "client32.exe", @"C:\Games\Thing\client32.exe", _ => "Some Game Studio | Game Client"));
        Assert.True(RmmIntel.Confirmed(NetSupport, "client32.exe", @"C:\Users\a\AppData\Roaming\x\client32.exe", _ => "NetSupport Ltd | NetSupport Remote Control"));
        Assert.False(RmmIntel.Confirmed(NetSupport, "client32.exe", @"C:\x\client32.exe", _ => null));
    }

    [Fact]
    public void Outbound_clients_and_terminal_helpers_are_not_remote_access_into_this_pc()
    {
        Assert.False(RmmIntel.Confirmed(Rdp, "mstsc.exe", @"C:\Windows\System32\mstsc.exe", _ => "Microsoft Corporation | Remote Desktop Connection"));
        Assert.False(RmmIntel.Confirmed(Monitor, "winpty-agent.exe", @"C:\Program Files\Git\usr\bin\winpty-agent.exe", _ => null));
    }

    [Fact]
    public void Generic_words_are_not_product_tokens() =>
        Assert.Equal(new[] { "netsupport" }, RmmIntel.Tokens("NetSupport Manager"));
}

public class ScriptHeuristicTests
{
    private static List<ScriptHeuristics.Finding> Run(string text, string ext) => ScriptHeuristics.Analyze(text, ext);
    private static int Max(List<ScriptHeuristics.Finding> f, SignalKind k) => f.Where(x => x.Kind == k).Select(x => x.Weight).DefaultIfEmpty(0).Max();

    [Fact]
    public void Wsh_dropper_hidden_behind_escapes_is_found()
    {
        // new ActiveXObject("MSXML2.XMLHTTP") ... .Run(  written with \x escapes and "a"+"b" joins
        var js = "var a = new this[\"\\x41ctive\" + \"XObject\"](\"MSXML2.XML\"+\"HTTP\"); var s = new ActiveXObject(\"WScr\"+\"ipt.Shell\"); s[\"Run\"](\"powershell -nop\");";
        var f = Run(js, ".js");
        Assert.True(Max(f, SignalKind.ScriptPayload) >= 30);
    }

    [Fact]
    public void Ordinary_node_module_is_clean()
    {
        var js = "'use strict';\nconst fs = require('fs');\nmodule.exports = function read(p) { return fs.readFileSync(p, 'utf8').split('\\n'); };\n";
        Assert.Empty(Run(js, ".js"));
    }

    [Fact]
    public void Obfuscator_names_are_obfuscation()
    {
        var js = string.Join(";", Enumerable.Range(0, 60).Select(i => $"var _0x{i:x4}a=_0x{i + 1:x4}b"));
        Assert.True(Max(Run(js, ".js"), SignalKind.Obfuscated) >= 30);
    }

    [Fact]
    public void Batch_variable_slicing_is_obfuscation()
    {
        var bat = "@echo off\nset x=abcdefghijklmnopqrstuvwxyz\n" + string.Concat(Enumerable.Repeat("%x:~15,1%%x:~14,1%%x:~22,1%\n", 25));
        Assert.True(Max(Run(bat, ".bat"), SignalKind.Obfuscated) >= 30);
    }

    [Fact]
    public void Plain_batch_file_is_clean() =>
        Assert.Empty(Run("@echo off\r\ncd /d %~dp0\r\nset PATH=%PATH%;C:\\tools\r\nnode server.js %*\r\n", ".bat"));

    [Fact]
    public void Amsi_bypass_and_in_memory_loading_are_payloads()
    {
        Assert.True(Max(Run("[Ref].Assembly.GetType('System.Management.Automation.AmsiUtils').GetField('amsiInitFailed','NonPublic,Static').SetValue($null,$true)", ".ps1"), SignalKind.ScriptPayload) >= 45);
        Assert.True(Max(Run("$b=[Convert]::FromBase64String($d);[System.Reflection.Assembly]::Load($b).EntryPoint.Invoke($null,$null)", ".ps1"), SignalKind.ScriptPayload) >= 35);
    }

    [Fact]
    public void Powershell_escape_codes_are_not_backtick_obfuscation()
    {
        var ps = string.Concat(Enumerable.Repeat("Write-Host \"line`nnext`ttab\"\n", 40));
        Assert.Equal(0, Max(Run(ps, ".ps1"), SignalKind.Obfuscated));
    }

    [Fact]
    public void Vbs_chr_chains_are_obfuscation()
    {
        var vbs = "x = " + string.Join(" & ", Enumerable.Range(0, 50).Select(i => $"Chr({65 + i % 26})")) + "\nExecute x";
        Assert.True(Max(Run(vbs, ".vbs"), SignalKind.Obfuscated) >= 18);
    }

    [Fact]
    public void Webassembly_bundled_as_base64_in_javascript_is_not_obfuscation()
    {
        var wasm = "'use strict'\nconst { Buffer } = require('node:buffer')\nmodule.exports = Buffer.from('"
                   + string.Concat(Enumerable.Repeat("AGFzbQEAAAABMAhgAX8Bf2ADf39/AX9gBH9/f38Bf2ACf38AYAF/AGAAAGADf39/AGAE", 120)) + "', 'base64')\n";
        Assert.Equal(0, Max(Run(wasm, ".js"), SignalKind.Obfuscated));
    }

    [Fact]
    public void Script_encoder_marker_is_obfuscation() =>
        Assert.True(Max(Run("#@~^XQAAAA==@#@&0;mDkWP7nDb0M+~,J3^Wk+.!5", ".vbe"), SignalKind.Obfuscated) >= 30);

    [Fact]
    public void Powershell_remoting_proxy_module_is_recognised()
    {
        var text = "<#\n # Description: Implicit remoting for http://localhost\n#>\nfunction Get-PSImplicitRemotingSession {}\nfunction Add-MpPreference {}";
        Assert.True(FileAnalyzer.IsImplicitRemotingProxy(@"C:\Users\a\AppData\Local\Temp\remoteIpMoProxy_ConfigDefender_1.0_localhost_x\remoteIpMoProxy_ConfigDefender_1.0_localhost_x.psm1", text));
        Assert.False(FileAnalyzer.IsImplicitRemotingProxy(@"C:\Users\a\Downloads\evil.psm1", text));
    }

    [Fact]
    public void Dual_use_admin_tool_rules_are_recognised()
    {
        Assert.True(YaraIntel.IsDualUseToolRule("SEKOIA_Tool_Nssm_Strings"));
        Assert.False(YaraIntel.IsDualUseToolRule("SEKOIA_Crimeware_Njrat_Strings"));
        Assert.False(YaraIntel.IsDualUseToolRule("SIGNATURE_BASE_HKTL_Mimikatz"));
    }

    [Fact]
    public void Windows_component_stores_are_recognised()
    {
        Assert.True(KnownLocations.IsWindowsComponentStore(Path.Combine(KnownLocations.WinDir, @"WinSxS\amd64_microsoft-windows-s..e_31bf3856ad364e35_10.0.1_none_x\r\svchost.exe")));
        Assert.True(KnownLocations.IsWindowsComponentStore(Path.Combine(KnownLocations.WinDir, @"assembly\NativeImages_v4.0.30319_64\System.Manaa57fc8cc#\x\System.Management.Automation.ni.dll")));
        Assert.False(KnownLocations.IsWindowsComponentStore(Path.Combine(KnownLocations.WinDir, @"System32\svchost.exe")));
        Assert.False(KnownLocations.IsWindowsComponentStore(Path.Combine(KnownLocations.WinDir, @"Temp\WinSxS\evil.exe")));
        Assert.False(KnownLocations.IsWindowsComponentStore(@"C:\Users\a\Downloads\WinSxS\evil.exe"));
    }
}

/// <summary>Packed loaders and stealers that no hash list knows yet: their structure is the evidence.</summary>
public class PackerShapeTests
{
    private static string Download => Path.Combine(KnownLocations.UserProfile, "Downloads", "setup.exe");

    private static int ScoreOf(params Signal[] signals)
    {
        var ev = new FileEvidence(Download);
        foreach (var s in signals) ev.Add(s);
        return FileAnalyzer.Score(ev);
    }

    private static readonly Signal[] PackedDownload =
    {
        new(SignalKind.Packed, W.Packed, "Highly compressed/encrypted code (entropy 8.0)"),
        new(SignalKind.Unsigned, W.Unsigned, "Not digitally signed"),
        new(SignalKind.UserWritable, W.UserWritable, "Located in a user-writable folder"),
        new(SignalKind.Recent, W.Recent, "Created recently"),
    };

    [Fact]
    public void Packed_unsigned_download_alone_stays_below_the_line() => Assert.True(ScoreOf(PackedDownload) < 30);

    [Fact]
    public void Packer_tricks_make_it_a_finding()
    {
        var one = PackedDownload.Append(new Signal(SignalKind.PackerShape, 6, "Built like packed malware: starts from its last section")).ToArray();
        Assert.True(ScoreOf(one) >= 40);
        var three = PackedDownload.Append(new Signal(SignalKind.PackerShape, 22, "Built like packed malware: three tricks")).ToArray();
        Assert.True(ScoreOf(three) >= 60);
    }

    [Fact]
    public void Traits_of_an_ordinary_dotnet_program()
    {
        var path = typeof(PackerShapeTests).Assembly.Location;
        var pe = PeAnalyzer.Analyze(path);
        var t = PeTraits.Read(pe.Data!, new FileInfo(path).Length);
        Assert.NotNull(t);
        Assert.True(t!.DotNet); // the test project builds as an .exe or a .dll depending on the xUnit version
        Assert.Contains(t.EntrySection, new[] { ".text", "" }); // .NET libraries may have no native entry point at all
        Assert.Null(t.NetProtector);
        Assert.Null(FileAnalyzer.PackerShape(pe, path));
    }
}

public class WeakYaraRuleTests
{
    private const string BuildScript = @"C:\vcpkg\ports\qtbase\windeployqt.debug.bat";
    private static string Download => Path.Combine(KnownLocations.UserProfile, "Downloads", "run.bat");

    private static Signal Yara(string rule, int weight) => new(SignalKind.IntelRule, weight, $"YARA rule {rule}: test (by someone, MIT)");

    private static int ScoreOf(string path, params Signal[] signals)
    {
        var ev = new FileEvidence(path);
        foreach (var s in signals) ev.Add(s);
        return FileAnalyzer.Score(ev);
    }

    [Fact]
    public void One_hunting_rule_on_a_build_script_is_not_a_finding() =>
        Assert.True(ScoreOf(BuildScript, Yara("ELCEEF_BAT_Begin_Substring_Env", 40)) < 30);

    [Fact]
    public void The_same_rule_in_Downloads_still_is() =>
        Assert.True(ScoreOf(Download, Yara("ELCEEF_BAT_Begin_Substring_Env", 40)) >= 40);

    [Fact]
    public void Malware_rules_and_agreeing_rules_keep_their_weight_anywhere()
    {
        Assert.True(ScoreOf(BuildScript, Yara("SIGNATURE_BASE_Some_Stealer", 55)) >= 40);
        Assert.True(ScoreOf(BuildScript, Yara("ELCEEF_BAT_Begin_Substring_Env", 40), Yara("OTHER_BAT_Obfuscation", 40)) >= 40);
        Assert.True(ScoreOf(BuildScript, new Signal(SignalKind.IntelRule, 40, "Kovert Intel rule \"Token grabber\" (x) — see note [[x]]")) >= 40);
    }
}
