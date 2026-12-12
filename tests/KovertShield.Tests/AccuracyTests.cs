using System;
using System.IO;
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
