using System.Reflection;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using KovertShield.Core.Scanning;

namespace KovertShield.Core.Security;

public sealed class IntelString
{
    public string Text { get; set; } = "";
    public bool NoCase { get; set; }
}

public sealed class IntelRule
{
    public string Id { get; set; } = "";
    public string Title { get; set; } = "";
    public string Note { get; set; } = "";
    public string Kind { get; set; } = "Generic";
    public int Weight { get; set; } = 30;
    public int Min { get; set; } = 1;
    public List<IntelString> Strings { get; set; } = new();
    /// <summary>If any of these is present the rule doesn't fire (e.g. the Chromium runtime inside every Electron app).</summary>
    public List<IntelString> Exclude { get; set; } = new();
    public List<string> FileTypes { get; set; } = new() { "pe", "script" };
    public bool RequireUnsigned { get; set; } = true;
    public bool UserWritableOnly { get; set; }

    // compiled patterns: (ascii, utf16) for case-sensitive; lowercase variants for nocase
    internal List<(List<(byte[] A, byte[] W)> Variants, bool NoCase)> Compiled { get; } = new();
    internal List<(List<(byte[] A, byte[] W)> Variants, bool NoCase)> CompiledExclude { get; } = new();
}

public sealed class IntelNote
{
    public string Id { get; set; } = "";
    public string Title { get; set; } = "";
    public string Type { get; set; } = "note";
    public List<string> Tags { get; set; } = new();
    public List<string> Aliases { get; set; } = new();
    public string? Severity { get; set; }
    public string Status { get; set; } = "reviewed";
    public string Path { get; set; } = "";
    public List<string> Links { get; set; } = new();
    public List<string> Backlinks { get; set; } = new();
    public string Body { get; set; } = "";

    public string TagsText => string.Join("  ", Tags.Select(t => "#" + t));
    public string TypeText => Type switch
    {
        "family" => "Malware family", "technique" => "Technique", "guide" => "Guide", "tool" => "Tool",
        "attack-technique" => "ATT&CK technique", "attack-software" => "Malware & tools (ATT&CK)", "actor" => "Threat actor", "campaign" => "Campaign",
        "mitigation" => "Mitigation (ATT&CK)", "defense" => "Defence (MITRE D3FEND)", "windows-event" => "Windows event",
        _ => Type,
    };
    public string? Source { get; set; }
    public bool IsStub => Status == "stub";
}

/// <summary>
/// Kovert Intel: the research vault compiled into detection rules, hash feeds and notes.
/// Ships inside the app and updates from the GitHub repo (intel/index.json).
/// </summary>
public static class KovertIntel
{
    private static readonly JsonSerializerOptions Opts = new() { PropertyNameCaseInsensitive = true };
    private static List<IntelRule> _rules = new();
    private static Lazy<(List<IntelNote> List, Dictionary<string, IntelNote> ById)> _notes = new(LoadNotes);

    public static IReadOnlyList<IntelRule> Rules => _rules;
    /// <summary>Notes are only parsed the first time something reads them (Research page, "What is …?" box) — faster startup.</summary>
    public static IReadOnlyList<IntelNote> Notes => _notes.Value.List;
    public static IntelNote? FindNote(string id) => _notes.Value.ById.GetValueOrDefault(id.Trim());

    private static (List<IntelNote>, Dictionary<string, IntelNote>) LoadNotes()
    {
        var list = LoadJson<NotesFile>("notes.json")?.Notes ?? new();
        var byId = list.GroupBy(n => n.Id, StringComparer.OrdinalIgnoreCase).ToDictionary(g => g.Key, g => g.First(), StringComparer.OrdinalIgnoreCase);
        return (list, byId);
    }
    public static int Version { get; private set; }
    /// <summary>Changes only when the detection rules change (not with every hash-list update): keys cached file verdicts.</summary>
    private static List<string> SafeIndicators()
    {
        try { return LoadIndicators().Select(x => $"{x.Group}:{x.Text}").ToList(); }
        catch { return new(); }
    }

    public static string RulesFingerprint { get; private set; } = "";
    public static string Updated { get; private set; } = "built-in";

    public static string LocalDir => Path.Combine(AppPaths.Intel, "vault");

    public static void Load()
    {
        _rules = LoadJson<RulesFile>("rules.json")?.Rules ?? new();
        // Rules and indicator strings: both decide what reading a file finds, so both key the content cache.
        RulesFingerprint = Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(System.Text.Json.JsonSerializer.SerializeToUtf8Bytes(
            new { rules = _rules, indicators = SafeIndicators() })))[..16];
        IndicatorCatalog.Reload();
        foreach (var r in _rules) Compile(r);
        _notes = new(LoadNotes);
        DriverIntel.Reset();
        ExtensionIntel.Reset();
        NetworkIntel.Reset();
        RmmIntel.Reset();
        ReleaseIntel.Reset();
        CertIntel.Reset();
        Tuning.GpuDrivers.Reset();
        SideloadIntel.Reset();
        PostureIntel.Reset();
        GamingIntel.Reset();
        KevIntel.Reset();
        BigIntel.Reset();
        YaraIntel.Reset();
        SigmaIntel.Reset();
        VulnIntel.Reset();
        try
        {
            var idx = Path.Combine(LocalDir, "index.json");
            if (File.Exists(idx))
            {
                using var doc = JsonDocument.Parse(File.ReadAllText(idx));
                Version = doc.RootElement.TryGetProperty("version", out var v) ? v.GetInt32() : 0;
                Updated = doc.RootElement.TryGetProperty("updated", out var u) ? u.GetString() ?? "" : "";
            }
        }
        catch { }
    }

    private sealed class RulesFile { public List<IntelRule> Rules { get; set; } = new(); }
    private sealed class NotesFile { public List<IntelNote> Notes { get; set; } = new(); }

    /// <summary>Downloaded copy first, built-in copy as fallback.</summary>
    public sealed record IndicatorItem(string Text, string Group);
    private sealed class IndicatorsFile { public List<IndicatorItem> Indicators { get; set; } = new(); }

    public static List<IndicatorItem> LoadIndicators() => LoadJson<IndicatorsFile>("indicators.json")?.Indicators ?? new();

    /// <summary>Raw stream of an intel data file (downloaded build/name first, built-in name.gz as fallback).</summary>
    internal static Stream? OpenData(string name)
    {
        var asm = Assembly.GetExecutingAssembly();
        var gz = asm.GetManifestResourceNames().FirstOrDefault(n => n.EndsWith("intel." + name + ".gz", StringComparison.OrdinalIgnoreCase));
        try
        {
            var local = Path.Combine(LocalDir, "build", name);
            Stream? downloaded = File.Exists(local) ? File.OpenRead(local) : File.Exists(local + ".gz") ? Inflate(File.OpenRead(local + ".gz")) : null;
            if (downloaded is not null)
            {
                // An app update can carry a newer rule set than the last intel download (until the next refresh):
                // dated sets ("version": "20261206", "built": "2026-12-03") use whichever copy is newer.
                if (gz is not null && downloaded.CanSeek && DataVersion(downloaded) is { } have
                    && DataVersion(Inflate(asm.GetManifestResourceStream(gz)!)) is { } builtIn && builtIn.Length == have.Length
                    && string.CompareOrdinal(builtIn, have) > 0)
                {
                    Log.Info($"Built-in {name} ({builtIn}) is newer than the downloaded copy ({have}); using the built-in one.");
                    downloaded.Dispose();
                    return Inflate(asm.GetManifestResourceStream(gz)!);
                }
                downloaded.Position = 0;
                return downloaded;
            }
        }
        catch { }
        return gz is null ? null : Inflate(asm.GetManifestResourceStream(gz)!);
    }

    /// <summary>The "version" or "built" stamp near the start of a data file, if it has one (the stream is left at 0).</summary>
    internal static string? DataVersion(Stream s)
    {
        try
        {
            var buf = new byte[4096];
            var n = s.Read(buf, 0, buf.Length);
            if (s.CanSeek) s.Position = 0;
            var head = System.Text.Encoding.UTF8.GetString(buf, 0, n);
            var m = System.Text.RegularExpressions.Regex.Match(head, "\"(?:version|built)\"\\s*:\\s*\"([0-9][0-9.-]*)\"");
            return m.Success ? m.Groups[1].Value : null;
        }
        catch { return null; }
    }

    /// <summary>Copied to memory: JsonDocument.Parse needs a stream it can read to the end after the source is closed.</summary>
    private static MemoryStream Inflate(Stream gz)
    {
        var ms = new MemoryStream();
        using (gz)
        using (var z = new System.IO.Compression.GZipStream(gz, System.IO.Compression.CompressionMode.Decompress)) z.CopyTo(ms);
        ms.Position = 0;
        return ms;
    }

    internal static T? LoadJson<T>(string name) where T : class
    {
        try
        {
            var local = Path.Combine(LocalDir, "build", name);
            if (File.Exists(local)) return JsonSerializer.Deserialize<T>(File.ReadAllText(local), Opts);
            if (File.Exists(local + ".gz")) { using var s = OpenData(name)!; return JsonSerializer.Deserialize<T>(s, Opts); }
        }
        catch (Exception ex) { Log.Warn($"Downloaded intel {name} unreadable, using built-in copy: {ex.Message}"); }
        try
        {
            var asm = Assembly.GetExecutingAssembly();
            // Built-in copies are gzip-compressed so the exe doesn't carry thousands of malware strings in plain text.
            var names = asm.GetManifestResourceNames();
            var gz = names.FirstOrDefault(n => n.EndsWith("intel." + name + ".gz", StringComparison.OrdinalIgnoreCase));
            if (gz is not null)
            {
                using var zs = new System.IO.Compression.GZipStream(asm.GetManifestResourceStream(gz)!, System.IO.Compression.CompressionMode.Decompress);
                return JsonSerializer.Deserialize<T>(zs, Opts);
            }
            var res = names.FirstOrDefault(n => n.EndsWith("intel." + name, StringComparison.OrdinalIgnoreCase));
            if (res is null) return null;
            using var s = asm.GetManifestResourceStream(res)!;
            return JsonSerializer.Deserialize<T>(s, Opts);
        }
        catch { return null; }
    }

    private static void Compile(IntelRule r)
    {
        r.Compiled.Clear();
        r.CompiledExclude.Clear();
        foreach (var s in r.Exclude)
        {
            var t = s.NoCase ? s.Text.ToLowerInvariant() : s.Text;
            r.CompiledExclude.Add((new List<(byte[], byte[])> { (Encoding.UTF8.GetBytes(t), Encoding.Unicode.GetBytes(t)) }, s.NoCase));
        }
        foreach (var s in r.Strings)
        {
            var t = s.NoCase ? s.Text.ToLowerInvariant() : s.Text;
            // Paths appear with single backslashes in binaries but escaped ("\\") or with "/" in script source.
            var forms = new HashSet<string> { t };
            if (t.Contains('\\')) { forms.Add(t.Replace("\\", "\\\\")); forms.Add(t.Replace('\\', '/')); }
            r.Compiled.Add((forms.Select(f => (Encoding.UTF8.GetBytes(f), Encoding.Unicode.GetBytes(f))).ToList(), s.NoCase));
        }
    }

    /// <summary>Evaluates all rules against file content. <paramref name="lower"/> is a lowercase copy, created lazily.</summary>
    public static List<(IntelRule Rule, List<string> Hits)> Match(ReadOnlySpan<byte> data, string fileType, bool signed, bool userWritable)
    {
        var results = new List<(IntelRule, List<string>)>();
        // The lower-cased copy is as big as the data (up to 16 MB a chunk): borrow it from the pool instead of making a
        // new one for every file and chunk.
        byte[]? rented = null;
        ReadOnlySpan<byte> lower = default;
        try
        {
            foreach (var r in _rules)
            {
                if (!r.FileTypes.Contains(fileType)) continue;
                if (r.RequireUnsigned && signed) continue;
                if (r.UserWritableOnly && !userWritable) continue;
                var hits = new List<string>();
                for (int i = 0; i < r.Compiled.Count; i++)
                {
                    var (variants, nocase) = r.Compiled[i];
                    if (nocase && rented is null) lower = ToLowerAscii(data, out rented);
                    ReadOnlySpan<byte> hay = nocase ? lower : data;
                    bool hit = false;
                    foreach (var (a, w) in variants)
                    {
                        if (hay.IndexOf(a) >= 0 || hay.IndexOf(w) >= 0) { hit = true; break; }
                    }
                    if (hit) hits.Add(r.Strings[i].Text);
                }
                if (hits.Count < r.Min) continue;
                var excluded = false;
                foreach (var (variants, nocase) in r.CompiledExclude)
                {
                    if (nocase && rented is null) lower = ToLowerAscii(data, out rented);
                    ReadOnlySpan<byte> hay = nocase ? lower : data;
                    foreach (var (a, w) in variants)
                        if (hay.IndexOf(a) >= 0 || hay.IndexOf(w) >= 0) { excluded = true; break; }
                    if (excluded) break;
                }
                if (!excluded) results.Add((r, hits));
            }
        }
        finally { if (rented is not null) System.Buffers.ArrayPool<byte>.Shared.Return(rented); }
        return results;
    }

    private static ReadOnlySpan<byte> ToLowerAscii(ReadOnlySpan<byte> data, out byte[] rented)
    {
        rented = System.Buffers.ArrayPool<byte>.Shared.Rent(Math.Max(1, data.Length));
        var b = rented.AsSpan(0, data.Length);
        // Not Ascii.ToLower: it stops at the first byte above 127, and programs are full of them.
        for (int i = 0; i < data.Length; i++) { var c = data[i]; b[i] = c is >= (byte)'A' and <= (byte)'Z' ? (byte)(c + 32) : c; }
        return b;
    }

    public static void AddSignals(FileEvidence ev, ReadOnlySpan<byte> data, string fileType, bool signed, bool userWritable)
    {
        List<(IntelRule Rule, List<string> Hits)> matched;
        using (Scanning.ScanProfile.Time(Scanning.ScanProfile.Stage.Rules)) matched = Match(data, fileType, signed, userWritable);
        foreach (var (rule, hits) in matched)
            ev.Add(new Signal(SignalKind.IntelRule, rule.Weight,
                $"Kovert Intel rule \"{rule.Title}\" ({string.Join(", ", hits.Take(4))}) — see note [[{rule.Note}]]"));
    }

    // ------------------------------------------------------------------ update from the repo

    public static async Task<(bool ok, string message)> UpdateAsync(CancellationToken ct = default)
    {
        try
        {
            using var http = new HttpClient { Timeout = TimeSpan.FromSeconds(60) };
            http.DefaultRequestHeaders.UserAgent.ParseAdd($"KovertShield/{AppInfo.VersionText}");
            var baseUrl = AppInfo.RawBase + "intel/";
            var indexBytes = await http.GetByteArrayAsync(baseUrl + "index.json", ct);
            string? indexSig = null;
            try { indexSig = await http.GetStringAsync(baseUrl + "index.json.sig", ct); } catch (HttpRequestException) { }
            // index.json lists every file with its SHA-256, so its signature covers the whole download.
            if (!ReleaseSignature.Verify(indexBytes, indexSig))
            {
                Load();
                return (false, "The published threat data isn't signed with Kovert Shield's release key, so the current data was kept.");
            }
            var indexJson = System.Text.Encoding.UTF8.GetString(indexBytes);
            using var doc = JsonDocument.Parse(indexJson);
            var root = doc.RootElement;
            int downloaded = 0;
            foreach (var f in root.GetProperty("files").EnumerateArray())
            {
                var rel = f.GetProperty("path").GetString()!;
                if (rel.Contains("..")) continue;
                var target = Path.Combine(LocalDir, rel.Replace('/', Path.DirectorySeparatorChar));
                var want = f.TryGetProperty("sha256", out var sh) ? sh.GetString() : null;
                if (want is not null && File.Exists(target) && string.Equals(HashFile(target), want, StringComparison.OrdinalIgnoreCase))
                    continue;
                // Big feeds live in the repo's intel-feeds release; the signed index pins their SHA-256 either way.
                var src = f.TryGetProperty("url", out var u) && u.GetString() is { } abs && IsOwnReleaseUrl(abs) ? abs : baseUrl + rel;
                byte[] bytes;
                try { bytes = await http.GetByteArrayAsync(src, ct); }
                catch (HttpRequestException ex) when (rel.StartsWith("big/", StringComparison.Ordinal))
                {
                    // A big feed that isn't published yet must not block the rest of the update; the old copy stays.
                    Log.Warn($"Big intel {rel} not downloaded: {ex.Message}");
                    continue;
                }
                if (want is not null && !string.Equals(Convert.ToHexString(SHA256.HashData(bytes)), want, StringComparison.OrdinalIgnoreCase))
                {
                    if (rel.StartsWith("big/", StringComparison.Ordinal)) { Log.Warn($"Big intel {rel} failed its integrity check; kept the old copy."); continue; }
                    return (false, $"Integrity check failed for {rel}; kept the previous intel.");
                }
                Directory.CreateDirectory(Path.GetDirectoryName(target)!);
                await File.WriteAllBytesAsync(target, bytes, ct);
                downloaded++;
            }
            Directory.CreateDirectory(LocalDir);
            await File.WriteAllTextAsync(Path.Combine(LocalDir, "index.json"), indexJson, ct);
            Load();
            ThreatIntel.Load();
            _ = Guard.WebShield.RefreshIfEnabledAsync();
            BigIntel.Warm();
            return (true, $"Kovert Intel updated: {_rules.Count} rules, {Notes.Count} notes, {ThreatIntel.Count:N0} malware hashes, " +
                          $"{BigIntel.DomainCount:N0} bad domains ({Fmt.Count(downloaded, "file")} downloaded).");
        }
        catch (Exception ex) when (ex is not OperationCanceledException || !ct.IsCancellationRequested)
        {
            Load();
            return (false, "Could not reach the Kovert Intel repo: " + ex.Message);
        }
    }

    private static bool IsOwnReleaseUrl(string url) =>
        Uri.TryCreate(url, UriKind.Absolute, out var u) && u.Scheme == Uri.UriSchemeHttps && u.Host == "github.com"
        && u.AbsolutePath.StartsWith($"/{AppInfo.GitHubOwner}/{AppInfo.GitHubRepo}/releases/download/", StringComparison.OrdinalIgnoreCase);

    private static string HashFile(string path)
    {
        using var fs = File.OpenRead(path);
        return Convert.ToHexString(SHA256.HashData(fs));
    }

    public static IEnumerable<string> HashFeedFiles()
    {
        var feeds = Path.Combine(LocalDir, "feeds");
        return Directory.Exists(feeds) ? Directory.EnumerateFiles(feeds, "*.txt") : Enumerable.Empty<string>();
    }

    // ------------------------------------------------------------------ submissions from the app

    public static string SubmissionsDir => Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.MyDocuments), "Kovert Intel Submissions");

    /// <summary>Writes a privacy-safe research note for a finding (hash + signals, no user names or content).</summary>
    public static string CreateSubmission(Finding f)
    {
        Directory.CreateDirectory(SubmissionsDir);
        var name = Path.GetFileName(f.Location ?? f.Title);
        var sha = f.Location is not null && File.Exists(f.Location) ? PeAnalyzer.Sha256(f.Location) : null;
        var slug = Regex.Replace((name ?? "finding").ToLowerInvariant(), "[^a-z0-9]+", "-").Trim('-');
        var file = Path.Combine(SubmissionsDir, $"{DateTime.Now:yyyyMMdd-HHmm}-{slug}.md");
        var location = f.Location is null ? "n/a" : Anonymize(f.Location);
        var sb = new StringBuilder();
        sb.AppendLine("---");
        sb.AppendLine($"title: \"{f.Title.Replace("\"", "'")}\"");
        sb.AppendLine("type: family");
        sb.AppendLine("status: submission");
        sb.AppendLine($"tags: [submission, {f.Area.ToString().ToLowerInvariant()}, {f.Severity.ToString().ToLowerInvariant()}]");
        sb.AppendLine("---");
        sb.AppendLine($"# {f.Title}");
        sb.AppendLine();
        sb.AppendLine($"- **Seen:** {DateTime.Now:yyyy-MM-dd} by Kovert Shield {AppInfo.VersionText}");
        sb.AppendLine($"- **Severity / score:** {f.Severity} / {f.Score}");
        sb.AppendLine($"- **File name:** `{name}`");
        sb.AppendLine($"- **Location type:** `{location}`");
        if (sha is not null) sb.AppendLine($"- **SHA-256:** `{sha}`");
        sb.AppendLine();
        sb.AppendLine("## Warning signs");
        foreach (var r in f.Reasons) sb.AppendLine($"- {r}");
        sb.AppendLine();
        sb.AppendLine("## Research notes");
        sb.AppendLine("_What is it? Which family? How did it arrive? Add [[links]] to related notes._");
        File.WriteAllText(file, sb.ToString());
        return file;
    }

    /// <summary>Replaces the user's profile path so submissions don't contain account names.</summary>
    private static string Anonymize(string path)
    {
        var profile = KnownLocations.UserProfile;
        return path.StartsWith(profile, StringComparison.OrdinalIgnoreCase) ? "%USERPROFILE%" + path[profile.Length..] : path;
    }
}
