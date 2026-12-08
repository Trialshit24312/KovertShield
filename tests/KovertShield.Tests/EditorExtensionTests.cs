using System.IO;
using System.Text;
using KovertShield.Core;
using KovertShield.Core.Native;
using KovertShield.Core.Scanning;
using KovertShield.Core.Scanning.Modules;
using KovertShield.Core.Security;
using Xunit;

namespace KovertShield.Tests;

/// <summary>Editor extensions (GlassWorm-style), LSA protection, and the content cache.</summary>
public class EditorExtensionTests
{
    private static string Invisible(int n, int start = 0xFE00, int span = 16) =>
        string.Concat(Enumerable.Range(0, n).Select(i => char.ConvertFromUtf32(start + i % span)));

    [Fact]
    public void Invisible_runs_are_measured_on_utf8()
    {
        Assert.Equal(0, EditorExtensionModule.LongestInvisibleRun(Encoding.UTF8.GetBytes("const a = 1;")));
        Assert.Equal(1, EditorExtensionModule.LongestInvisibleRun(Encoding.UTF8.GetBytes("ok \u2764\uFE0F ok"))); // emoji + VS-16
        Assert.Equal(40, EditorExtensionModule.LongestInvisibleRun(Encoding.UTF8.GetBytes("x" + Invisible(40) + "y" + Invisible(5))));
        Assert.Equal(64, EditorExtensionModule.LongestInvisibleRun(Encoding.UTF8.GetBytes(Invisible(64, 0xE0100, 240)))); // supplement
        Assert.Equal(33, EditorExtensionModule.LongestInvisibleRun(Encoding.UTF8.GetBytes(Invisible(33, 0xE000, 1000))));  // private use
        Assert.Equal(20, EditorExtensionModule.LongestInvisibleRun(Encoding.UTF8.GetBytes(Invisible(20, 0xE0020, 90))));   // tags
    }

    private static EditorExtensionModule.ExtensionInfo Ext(bool sideloaded = false, bool auto = false) =>
        new("VS Code", @"C:\Users\a\.vscode\extensions\pub.ext-1.0.0", "pub.ext", "Ext", "1.0.0", sideloaded, auto);

    [Fact]
    public void Glassworm_style_code_is_critical()
    {
        var code = "const s = `" + Invisible(500) + "`;\nfetch('https://api.mainnet-beta.solana.com', {method:'getSignaturesForAddress'}).then(r => r.memo);";
        var traits = EditorExtensionModule.AnalyzeCode(Encoding.UTF8.GetBytes(code));
        Assert.Contains(traits, t => t.Kind == "invisible");
        Assert.Contains(traits, t => t.Kind == "solana");
        var f = EditorExtensionModule.ToFinding(Ext(), traits)!;
        Assert.Equal(Severity.Critical, f.Severity);
        Assert.Equal(Confidence.High, f.Confidence);
        Assert.NotNull(f.Fix);
    }

    [Fact]
    public void Personal_data_theft_is_a_finding()
    {
        var code = "fs.readFileSync(path.join(local,'Google/Chrome/User Data/Local State')); copy('Login Data'); scan('nkbihfbeogaeaoehlefnkodbefgpgknn');";
        var f = EditorExtensionModule.ToFinding(Ext(), EditorExtensionModule.AnalyzeCode(Encoding.UTF8.GetBytes(code)));
        Assert.NotNull(f);
        Assert.Equal(Severity.Medium, f!.Severity);
        Assert.Contains(f.Reasons, r => r.Contains("browser passwords") && r.Contains("crypto wallets"));
    }

    [Fact]
    public void Normal_developer_extension_is_not_flagged()
    {
        // A git/npm helper: reads tokens it needs, and its bundler left an eval of base64 source maps.
        var code = "const rc = read('.npmrc'); const t = rc._authToken; const cred = read('.git-credentials'); if (tok.startsWith('ghp_')) ok();" +
                   "eval(Buffer.from(map, 'base64').toString());";
        Assert.Null(EditorExtensionModule.ToFinding(Ext(sideloaded: true, auto: true), EditorExtensionModule.AnalyzeCode(Encoding.UTF8.GetBytes(code))));
        Assert.Null(EditorExtensionModule.ToFinding(Ext(sideloaded: true, auto: true), new List<EditorExtensionModule.Trait>
            { new("sideloaded", 5, "Installed from a .vsix file") }));
    }

    [Fact]
    public void Extensions_are_found_with_their_install_source()
    {
        var profile = Path.Combine(Path.GetTempPath(), "kovert-ext-" + Guid.NewGuid().ToString("N"));
        var dir = Path.Combine(profile, ".vscode", "extensions", "evil.glass-1.0.0");
        Directory.CreateDirectory(dir);
        try
        {
            File.WriteAllText(Path.Combine(dir, "package.json"), "{\"publisher\":\"evil\",\"name\":\"glass\",\"displayName\":\"Glass\",\"version\":\"1.0.0\",\"activationEvents\":[\"*\"]}");
            File.WriteAllText(Path.Combine(profile, ".vscode", "extensions", "extensions.json"),
                "[{\"identifier\":{\"id\":\"evil.glass\"},\"relativeLocation\":\"evil.glass-1.0.0\",\"metadata\":{\"source\":\"vsix\"}}]");
            File.WriteAllText(Path.Combine(dir, "extension.js"), "module.exports = `" + Invisible(100) + "`; // solana.com getSignaturesForAddress memo");
            var list = EditorExtensionModule.Enumerate(profile);
            var e = Assert.Single(list);
            Assert.Equal("evil.glass", e.Id);
            Assert.True(e.Sideloaded);
            Assert.True(e.StartsAutomatically);
            var traits = EditorExtensionModule.ScanExtension(e);
            Assert.Contains(traits, t => t.Kind == "invisible" && t.Reason.EndsWith("(extension.js)"));
            Assert.Contains(traits, t => t.Kind == "sideloaded");
        }
        finally { try { Directory.Delete(profile, true); } catch { } }
    }

    [Fact]
    public void Lsa_protection_off_is_reported()
    {
        var off = PlatformSecurity.Check(new PlatformState(true, true, true, true, true, true, true, 26200, LsaProtection: false), Array.Empty<PostureIntel.AntiCheat>());
        Assert.Contains(off, f => f.Key == "set:platform:lsa-ppl" && f.Fix is not null);
        Assert.Empty(PlatformSecurity.Check(new PlatformState(true, true, true, true, true, true, true, 26200, LsaProtection: true), Array.Empty<PostureIntel.AntiCheat>()));
    }
}

[Collection("static-state")]
public class ContentCacheTests : IDisposable
{
    private readonly Dictionary<string, FileStamp?> _stamps = new(StringComparer.OrdinalIgnoreCase);

    public ContentCacheTests()
    {
        FileCache.PersistOverride = false;
        FileCache.StampOf = p => _stamps.TryGetValue(p, out var s) ? s : null;
        FileCache.Clear();
    }

    public void Dispose()
    {
        FileCache.StampOf = FileStamp.Read;
        FileCache.Clear();
    }

    [Fact]
    public void Unchanged_file_and_rules_reuse_the_verdict()
    {
        _stamps[@"C:\a.js"] = new FileStamp(10, 1, 2, "ID", 7);
        int reads = 0;
        IReadOnlyList<Signal> Read() { reads++; return new[] { new Signal(SignalKind.ScriptIndicators, 20, "Script behaviour: hidden window") }; }
        var first = FileCache.Content(@"C:\a.js", "v1", Read);
        var second = FileCache.Content(@"C:\a.js", "v1", Read);
        Assert.Equal(1, reads);
        Assert.Equal(first, second);
        FileCache.Content(@"C:\a.js", "v2", Read); // rules changed
        Assert.Equal(2, reads);
        _stamps[@"C:\a.js"] = new FileStamp(10, 1, 2, "ID", 8); // file changed
        FileCache.Content(@"C:\a.js", "v2", Read);
        Assert.Equal(3, reads);
    }

    [Fact]
    public void Clean_verdicts_are_cached_too_and_survive_saving()
    {
        _stamps[@"C:\b.js"] = new FileStamp(10, 1, 2, "ID", 7);
        int reads = 0;
        FileCache.Content(@"C:\b.js", "v1", () => { reads++; return Array.Empty<Signal>(); });
        FileCache.Content(@"C:\b.js", "v1", () => { reads++; return Array.Empty<Signal>(); });
        Assert.Equal(1, reads);

        var entries = new Dictionary<string, FileCache.Entry>
        {
            [@"C:\b.js"] = new(new FileStamp(10, 1, 2, "ID", 7), null, null, 0, "v1", new List<Signal>()),
            [@"C:\c.js"] = new(new FileStamp(11, 1, 2, "ID", 9), "AB", null, 0, "v1", new List<Signal> { new(SignalKind.Packed, 12, "Packed") }),
        };
        var ms = new MemoryStream();
        FileCache.Write(ms, entries);
        ms.Position = 0;
        var back = FileCache.Read(ms).ToDictionary(x => x.Key, x => x.Value);
        Assert.Empty(back[@"C:\b.js"].Content!);
        Assert.Equal("Packed", back[@"C:\c.js"].Content![0].Reason);
        Assert.Equal("v1", back[@"C:\c.js"].ContentKey);
    }
}
