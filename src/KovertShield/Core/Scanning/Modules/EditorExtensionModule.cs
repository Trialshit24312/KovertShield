using System.Text;
using System.Text.Json;
using KovertShield.Core.Security;

namespace KovertShield.Core.Scanning.Modules;

/// <summary>
/// Code editor extensions (VS Code, Insiders, VSCodium, Cursor, Windsurf). Extensions run with the developer's full
/// rights and update themselves, which made them a supply-chain target: GlassWorm (Oct 2025, Koi Security) hid its
/// JavaScript in invisible Unicode variation selectors, fetched its next stage from Solana transaction memos with Google
/// Calendar as a fallback, and stole npm/GitHub/Open VSX tokens and crypto wallets. Each extension's JavaScript is
/// checked for those traits; a match on its own is a lead, several together are a finding.
/// </summary>
public sealed class EditorExtensionModule : IScanModule
{
    public string Name => "Code editor extensions";
    public string Description => "VS Code, Cursor and Windsurf extensions: hidden code, credential theft, blockchain command channels";

    /// <summary>Per-user extension folders, relative to the user profile.</summary>
    public static readonly (string Editor, string Folder)[] Roots =
    {
        ("VS Code", @".vscode\extensions"), ("VS Code Insiders", @".vscode-insiders\extensions"), ("VSCodium", @".vscode-oss\extensions"),
        ("Cursor", @".cursor\extensions"), ("Windsurf", @".windsurf\extensions"),
    };

    private static string RootOf(string profile, string rel) => Path.Combine(profile, rel.Replace('\\', Path.DirectorySeparatorChar));


    private static readonly string[] CodeExts = { ".js", ".cjs", ".mjs" };

    public sealed record ExtensionInfo(string Editor, string Folder, string Id, string DisplayName, string Version, bool Sideloaded, bool StartsAutomatically);

    public sealed record Trait(string Kind, int Weight, string Reason);

    public Task RunAsync(ScanContext ctx) => Task.Run(() =>
    {
        var exts = Enumerate(KnownLocations.UserProfile);
        int n = 0;
        foreach (var e in exts)
        {
            ctx.Token.ThrowIfCancellationRequested();
            ctx.Report($"{e.Editor}: {e.DisplayName}", ++n * 100.0 / Math.Max(1, exts.Count));
            var traits = ScanExtension(e, ctx.Token);
            if (ToFinding(e, traits) is { } f) ctx.Add(f);
        }
        Log.Info($"Editor extensions: checked {exts.Count} in {Fmt.Count(exts.Select(x => x.Editor).Distinct().Count(), "editor")}.");
    }, ctx.Token);

    public static List<ExtensionInfo> Enumerate(string profile)
    {
        var list = new List<ExtensionInfo>();
        foreach (var (editor, rel) in Roots)
        {
            var root = RootOf(profile, rel);
            if (!Directory.Exists(root)) continue;
            var sources = ReadSources(Path.Combine(root, "extensions.json"));
            IEnumerable<string> dirs;
            try { dirs = Directory.EnumerateDirectories(root).ToList(); } catch { continue; }
            foreach (var dir in dirs)
            {
                try
                {
                    if ((File.GetAttributes(dir) & FileAttributes.ReparsePoint) != 0) continue;
                    var manifest = Path.Combine(dir, "package.json");
                    if (!File.Exists(manifest)) continue;
                    using var doc = JsonDocument.Parse(File.ReadAllBytes(manifest), new JsonDocumentOptions { AllowTrailingCommas = true, CommentHandling = JsonCommentHandling.Skip });
                    var r = doc.RootElement;
                    string S(string n) => r.TryGetProperty(n, out var v) && v.ValueKind == JsonValueKind.String ? v.GetString() ?? "" : "";
                    var id = $"{S("publisher")}.{S("name")}".Trim('.');
                    if (id.Length == 0) continue;
                    var auto = r.TryGetProperty("activationEvents", out var ae) && ae.ValueKind == JsonValueKind.Array
                               && ae.EnumerateArray().Any(x => x.GetString() is "*" or "onStartupFinished");
                    var name = S("displayName");
                    list.Add(new ExtensionInfo(editor, dir, id, name.Length == 0 || name.StartsWith('%') ? id : name, S("version"),
                        sources.TryGetValue(Path.GetFileName(dir), out var src) && src == "vsix", auto));
                }
                catch { }
            }
        }
        return list;
    }

    /// <summary>extensions.json: folder name → where it was installed from ("gallery", "vsix", …).</summary>
    private static Dictionary<string, string> ReadSources(string file)
    {
        var map = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        try
        {
            if (!File.Exists(file)) return map;
            using var doc = JsonDocument.Parse(File.ReadAllBytes(file));
            if (doc.RootElement.ValueKind != JsonValueKind.Array) return map;
            foreach (var e in doc.RootElement.EnumerateArray())
            {
                var folder = e.TryGetProperty("relativeLocation", out var rl) ? rl.GetString() : null;
                var source = e.TryGetProperty("metadata", out var md) && md.TryGetProperty("source", out var s) ? s.GetString() : null;
                if (folder is not null && source is not null) map[folder] = source;
            }
        }
        catch { }
        return map;
    }

    /// <summary>The traits found across the extension's JavaScript (cached per file while it's unchanged).</summary>
    public static List<Trait> ScanExtension(ExtensionInfo e, CancellationToken ct = default)
    {
        var traits = new Dictionary<string, Trait>();
        IEnumerable<string> files;
        try
        {
            files = Directory.EnumerateFiles(e.Folder, "*", new EnumerationOptions
            {
                RecurseSubdirectories = true, IgnoreInaccessible = true, AttributesToSkip = FileAttributes.ReparsePoint,
            }).Where(f => CodeExts.Contains(Path.GetExtension(f), StringComparer.OrdinalIgnoreCase));
        }
        catch { return new(); }
        foreach (var f in files)
        {
            ct.ThrowIfCancellationRequested();
            var found = FileCache.Content(f, FileAnalyzer.ContentKey(true) + "|editor-ext", () =>
            {
                try { return AnalyzeFile(f).Select(t => new Signal(SignalKind.ScriptIndicators, t.Weight, t.Kind + "\u001f" + t.Reason)).ToList(); }
                catch { return new List<Signal>(); }
            });
            foreach (var s in found)
            {
                var parts = s.Reason.Split('\u001f', 2);
                if (parts.Length == 2 && !traits.ContainsKey(parts[0]))
                    traits[parts[0]] = new Trait(parts[0], s.Weight, $"{parts[1]} ({Path.GetRelativePath(e.Folder, f)})");
            }
        }
        if (e.Sideloaded && e.StartsAutomatically)
            traits["sideloaded"] = new Trait("sideloaded", 5, "Installed from a .vsix file (not from the marketplace) and starts with the editor");
        return traits.Values.ToList();
    }

    private static readonly string[] WalletIds =
    {
        "nkbihfbeogaeaoehlefnkodbefgpgknn", // MetaMask
        "bfnaelmomeimhlpmgjnjophhpkkoljpa", // Phantom
        "hnfanknocfeofbddgcijnmhnfnkdnaad", // Coinbase Wallet
        "egjidjbpglichdcondbcbdnbeeppgdph", // Trust Wallet
        "fhbohimaelbohpjbbldcngcnapndodjp", // BNB Chain Wallet
        "ibnejdfjmmkpcnlpebklmnkoeoihofec", // TronLink
    };

    /// <summary>
    /// A file of any size: read in chunks (bundled extensions reach hundreds of MB). The invisible-character run is
    /// carried across chunk boundaries; the text checks see each chunk with an overlap.
    /// </summary>
    public static List<Trait> AnalyzeFile(string path)
    {
        var length = new FileInfo(path).Length;
        if (length <= Chunked.ChunkBytes) return AnalyzeCode(File.ReadAllBytes(path));
        var all = new Dictionary<string, Trait>();
        int longest = 0, carry = 0;
        foreach (var w in Chunked.Windows(path, 0, length, withHeader: false))
        {
            // The overlap was already counted at the end of the previous window: count only the new part for the run.
            var fresh = w.Offset == 0 ? w.Buffer.AsSpan() : w.Buffer.AsSpan(Math.Min(Chunked.Overlap, w.Buffer.Length));
            var (best, lead, trail, whole) = InvisibleRuns(fresh);
            longest = Math.Max(longest, Math.Max(best, carry + lead));
            carry = whole ? carry + trail : trail; // a window that's entirely invisible continues the run
            foreach (var t in AnalyzeCode(w.Buffer, skipInvisible: true))
                if (!all.TryGetValue(t.Kind, out var have) || have.Weight < t.Weight) all[t.Kind] = t;
        }
        if (longest >= 32) all["invisible"] = InvisibleTrait(longest);
        return all.Values.ToList();
    }

    private static Trait InvisibleTrait(int run) =>
        new("invisible", 70, $"{run:N0} invisible Unicode characters in a row — how GlassWorm hid its code from reviewers");

    /// <summary>The checks for one buffer. Pure, so it can be unit-tested.</summary>
    public static List<Trait> AnalyzeCode(byte[] data) => AnalyzeCode(data, skipInvisible: false);

    private static List<Trait> AnalyzeCode(byte[] data, bool skipInvisible)
    {
        var traits = new List<Trait>();
        var run = skipInvisible ? 0 : LongestInvisibleRun(data);
        if (run >= 32) traits.Add(InvisibleTrait(run));

        var text = Encoding.UTF8.GetString(data);
        bool Has(string s) => text.Contains(s, StringComparison.OrdinalIgnoreCase);

        if (Has("solana.com") && (Has("getSignaturesForAddress") || Has("memo")))
            traits.Add(new Trait("solana", 30, "Reads Solana blockchain transaction memos — a command channel that can't be taken down"));
        if (Has("calendar.app.google") || (Has("googleapis.com/calendar") && Has("eval(")))
            traits.Add(new Trait("calendar", 25, "Uses a Google Calendar event as a hidden command channel"));

        // An editor extension has no business with browser passwords, wallets or Discord; developer tokens are normal
        // for git/npm/publishing extensions, so they only add a little on top of something else.
        var personal = new List<string>();
        if (Has("Login Data") && Has("Local State")) personal.Add("browser passwords");
        if (WalletIds.Any(Has) || Has("exodus.wallet") || Has("Electrum\\wallets") || Has("Electrum/wallets")) personal.Add("crypto wallets");
        if ((Has("discord") && Has("Local Storage") && Has("leveldb")) || Has("dQw4w9WgXcQ:")) personal.Add("Discord tokens");
        var dev = new List<string>();
        if (Has(".npmrc") && Has("_authToken")) dev.Add("npm tokens");
        if ((Has("ghp_") || Has("gho_")) && Has("git-credentials")) dev.Add("GitHub tokens");
        if (Has("open-vsx.org") && Has("token") && Has("publish")) dev.Add("Open VSX publishing tokens");
        if (personal.Count > 0)
            traits.Add(new Trait("theft", 20 * Math.Min(personal.Count, 3), "Reads " + string.Join(", ", personal) + " — nothing an editor extension needs"));
        if (dev.Count > 0)
            traits.Add(new Trait("dev-tokens", 6 * dev.Count, "Reads " + string.Join(", ", dev)));

        var decodes = Has("atob(") || Has("'base64')") || Has("\"base64\")");
        var runs = Has("eval(") || Has("new Function(") || Has("vm.runInThisContext") || Has("vm.runInNewContext");
        if (decodes && runs)
            traits.Add(new Trait("decode-run", 15, "Decodes base64 data and runs it as code"));
        return traits;
    }

    /// <summary>
    /// Longest run of code points that render as nothing: variation selectors (U+FE00–FE0F, U+E0100–E01EF), tag
    /// characters (U+E0000–E007F) and the Private Use Area (U+E000–F8FF), counted on the UTF-8 bytes.
    /// An emoji uses one variation selector; a hidden payload uses thousands.
    /// </summary>
    public static int LongestInvisibleRun(ReadOnlySpan<byte> d) => InvisibleRuns(d).Longest;

    /// <summary>Longest run, the run at the very start and at the very end, and whether it's all invisible (to join runs across chunks).</summary>
    public static (int Longest, int Leading, int Trailing, bool All) InvisibleRuns(ReadOnlySpan<byte> d)
    {
        int best = 0, cur = 0, i = 0, leading = -1;
        while (i < d.Length)
        {
            int len = 0;
            byte b = d[i];
            if (b == 0xEF && i + 2 < d.Length && d[i + 1] == 0xB8 && d[i + 2] >= 0x80 && d[i + 2] <= 0x8F) len = 3;            // U+FE00–FE0F
            else if (b == 0xEE && i + 2 < d.Length && d[i + 1] >= 0x80 && d[i + 1] <= 0xBF) len = 3;                          // U+E000–EFFF
            else if (b == 0xEF && i + 2 < d.Length && d[i + 1] >= 0x80 && d[i + 1] <= 0xA3) len = 3;                          // U+F000–F8FF
            else if (b == 0xF3 && i + 3 < d.Length && d[i + 1] == 0xA0 && d[i + 2] >= 0x80 && d[i + 2] <= 0x87) len = 4;      // U+E0000–E01FF
            if (len > 0)
            {
                cur++;
                if (cur > best) best = cur;
                i += len;
            }
            else
            {
                if (leading < 0) leading = cur;
                cur = 0;
                i++;
            }
        }
        return (best, leading < 0 ? cur : leading, cur, leading < 0 && d.Length > 0);
    }

    public static Finding? ToFinding(ExtensionInfo e, IReadOnlyList<Trait> traits)
    {
        var content = traits.Where(t => t.Kind != "sideloaded").ToList();
        if (content.Count == 0) return null;
        var score = Math.Min(100, traits.Sum(t => t.Weight));
        var invisible = content.Any(t => t.Kind == "invisible");
        var channel = content.Any(t => t.Kind is "solana" or "calendar");
        Severity sev;
        if (invisible || (channel && content.Any(t => t.Kind is "theft" or "dev-tokens" or "decode-run")) || score >= 70) sev = Severity.High;
        else if (score >= 30) sev = Severity.Medium;
        else return null; // one weak trait on its own is normal in big extensions
        if (invisible && (channel || content.Any(t => t.Kind == "theft"))) sev = Severity.Critical;

        return new Finding
        {
            Key = $"editor-ext:{e.Editor}:{e.Id}".ToLowerInvariant(), Area = ScanArea.Heuristics, Severity = sev, Score = score,
            ConfidenceOverride = invisible ? Confidence.High : EngineInfo.FromScore(score),
            Title = $"Suspicious {e.Editor} extension: {e.DisplayName}",
            Detail = $"{e.Id} {e.Version} has code that " +
                     (invisible ? "is hidden with invisible characters, " : "") +
                     "matches how malicious editor extensions steal developer tokens, passwords and wallets. Extensions run with your full rights and update " +
                     "themselves. If you didn't install it on purpose, remove it, then change any tokens or passwords the editor could reach " +
                     "(GitHub, npm, cloud keys in your projects).",
            Location = e.Folder,
            Reasons = traits.Select(t => t.Reason).Append($"Extension {e.Id} {e.Version} in {e.Editor}").ToList(),
            Fix = new FixAction("Remove extension", ct => RemoveAsync(e, ct)),
        };
    }

    /// <summary>Backs up and removes the extension's files (the editor then shows it as missing and drops it).</summary>
    public static async Task<FixResult> RemoveAsync(ExtensionInfo e, CancellationToken ct)
    {
        var profile = KnownLocations.UserProfile;
        if (!Roots.Any(r => KnownLocations.IsUnder(e.Folder, RootOf(profile, r.Folder))))
            return FixResult.Fail("That folder isn't an editor extension folder.");
        return await SafeOps.WithVaultAsync($"{e.Editor} extension {e.Id}", "Threat", "Suspicious editor extension", async tx =>
        {
            var r = await SafeOps.RemoveFolderAsync(tx, e.Folder, ct);
            return r.Success
                ? FixResult.Ok($"Removed {e.DisplayName}. {r.Message} Restart {e.Editor}.")
                : FixResult.Fail($"{r.Message} (close {e.Editor} first)");
        });
    }
}
