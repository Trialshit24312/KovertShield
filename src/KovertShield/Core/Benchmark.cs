using System.Diagnostics;
using System.Text.Json;
using KovertShield.Core.Scanning;
using KovertShield.Core.Security;

namespace KovertShield.Core;

/// <summary>
/// Detection benchmark (CI only): <c>KovertShield.exe --bench out.json label=C:\folder [label=C:\folder …]</c>.
/// Every program and script under each folder is scored by the file engine exactly as a scan would, without running
/// anything. Each file is scored twice: with the hash lists, and without them, so the result for brand-new malware
/// (heuristics + YARA + Kovert rules only) isn't hidden by hashes that are already on a feed.
/// Labels starting with "malware" count detections; every other label counts false positives.
/// </summary>
public static class Benchmark
{
    public sealed record FileResult(string Label, string Path, int Score, int ScoreNoHashes, int ScoreUncapped, int ScoreNoHashesUncapped,
        string? Signature, string? Sha256, IReadOnlyList<string> Signals, PeTraits? Pe = null);

    public static async Task<int> RunAsync(string output, IReadOnlyList<string> sets)
    {
        AppPaths.Ensure();
        KovertIntel.Load();
        ThreatIntel.Load();
        var sw = Stopwatch.StartNew();
        var results = new List<FileResult>();
        foreach (var set in sets)
        {
            var eq = set.IndexOf('=');
            if (eq <= 0) continue;
            var label = set[..eq];
            var root = set[(eq + 1)..];
            if (!Directory.Exists(root)) { Log.Warn($"Benchmark: {root} doesn't exist"); continue; }
            var files = Directory.EnumerateFiles(root, "*", new EnumerationOptions { RecurseSubdirectories = true, IgnoreInaccessible = true })
                .Where(f => FileAnalyzer.IsCandidate(f, KnownLocations.IsUserWritable(f), allDrivers: true, everyFile: true)).ToList();
            Log.Info($"Benchmark: {label}: {files.Count:N0} files under {root}");
            var bag = new System.Collections.Concurrent.ConcurrentBag<FileResult>();
            await Parallel.ForEachAsync(files, new ParallelOptions { MaxDegreeOfParallelism = Math.Max(2, Environment.ProcessorCount) }, (f, ct) =>
            {
                try { bag.Add(ScoreOne(label, f)); }
                catch (Exception ex) { Log.Warn($"Benchmark: {f}: {ex.Message}"); }
                return ValueTask.CompletedTask;
            });
            results.AddRange(bag.OrderBy(r => r.Path, StringComparer.OrdinalIgnoreCase));
            // Written after every folder, so a run that is cut short still leaves the folders it finished.
            await WriteAsync(output, results, sw);
        }
        return 0;
    }

    private static Task WriteAsync(string output, List<FileResult> results, Stopwatch sw)
    {
        // Keep every malware result, but only clean files that scored something (the rest are counted, not listed).
        var listed = results.Where(r => r.Label.StartsWith("malware", StringComparison.OrdinalIgnoreCase) || r.Score >= 10 || r.ScoreNoHashes >= 10 || r.ScoreUncapped >= 10).ToList();
        var summary = results.GroupBy(r => r.Label).Select(g => new
        {
            label = g.Key,
            files = g.Count(),
            atLeastLow = g.Count(r => r.Score >= 30),
            atLeastMedium = g.Count(r => r.Score >= 40),
            atLeastHigh = g.Count(r => r.Score >= 60),
            noHashesAtLeastLow = g.Count(r => r.ScoreNoHashes >= 30),
            noHashesAtLeastMedium = g.Count(r => r.ScoreNoHashes >= 40),
            noHashesAtLeastHigh = g.Count(r => r.ScoreNoHashes >= 60),
            uncappedAtLeastLow = g.Count(r => r.ScoreUncapped >= 30),
            uncappedAtLeastMedium = g.Count(r => r.ScoreUncapped >= 40),
            uncappedAtLeastHigh = g.Count(r => r.ScoreUncapped >= 60),
            noHashesUncappedAtLeastLow = g.Count(r => r.ScoreNoHashesUncapped >= 30),
            noHashesUncappedAtLeastMedium = g.Count(r => r.ScoreNoHashesUncapped >= 40),
            noHashesUncappedAtLeastHigh = g.Count(r => r.ScoreNoHashesUncapped >= 60),
        }).ToList();
        return File.WriteAllTextAsync(output, JsonSerializer.Serialize(new
        {
            version = AppInfo.VersionText,
            seconds = (int)sw.Elapsed.TotalSeconds,
            summary,
            hashCheck = HashCheck(results),
            results = listed,
        }, new JsonSerializerOptions { WriteIndented = false }));
    }

    /// <summary>
    /// Whether the hash lists are loaded and answer for the malware samples: looked up directly, apart from the file
    /// engine, so a run where no sample scores a hash match shows whether the list or the engine is the reason.
    /// </summary>
    private static object HashCheck(List<FileResult> results)
    {
        var malware = results.Where(r => r.Label.StartsWith("malware", StringComparison.OrdinalIgnoreCase) && r.Sha256 is not null).ToList();
        return new
        {
            bigHashes = BigIntel.HashCount,
            hashLoad = BigIntel.HashLoadNote,
            builtIn = typeof(BigIntel).Assembly.GetManifestResourceNames().Where(n => n.Contains(".big.", StringComparison.OrdinalIgnoreCase)).ToArray(),
            localBig = Directory.Exists(Path.Combine(KovertIntel.LocalDir, "big")) ? Directory.GetFiles(Path.Combine(KovertIntel.LocalDir, "big")).Select(f => $"{Path.GetFileName(f)} {new FileInfo(f).Length}").ToArray() : Array.Empty<string>(),
            allHashes = ThreatIntel.Count,
            eicarKnown = ThreatIntel.IsKnownBad("275A021BBFB6489E54D471899F7DB9D1663FC695EC2FE2A2C4538AABF651FD0F"),
            malwareSamples = malware.Count,
            onBigList = malware.Count(r => BigIntel.KnownBadHash(r.Sha256)),
            knownBadByLookup = malware.Count(r => ThreatIntel.IsKnownBad(r.Sha256)),
            knownBadByEngine = malware.Count(r => r.Signals.Any(s => s.StartsWith("KnownBad|", StringComparison.Ordinal))),
        };
    }

    private static FileResult ScoreOne(string label, string path)
    {
        // Two separate evidence records: the file cache keeps the slow content work from being done twice.
        var ctx = new ScanContext(new ScanOptions { Mode = ScanMode.Custom, UpdateDefinitions = false, VerifyWithDefender = false }, null, CancellationToken.None);
        var withHashes = new FileEvidence(path);
        FileAnalyzer.Analyze(ctx, withHashes);
        var score = FileAnalyzer.Score(withHashes);

        var noHashes = new FileEvidence(path);
        ThreatIntel.WithoutHashLookups(() => FileAnalyzer.Analyze(ctx, noHashes));
        var scoreNoHashes = FileAnalyzer.Score(noHashes);

        return new FileResult(label, path, score, scoreNoHashes, FileAnalyzer.ScoreWithoutContextCap(withHashes),
            FileAnalyzer.ScoreWithoutContextCap(noHashes), withHashes.Signature?.State.ToString(), withHashes.Sha256,
            withHashes.SignalsSnapshot().OrderByDescending(s => s.Weight).Select(s => $"{s.Kind}|{s.Weight}|{s.Reason}").ToList(),
            Traits(path));
    }

    /// <summary>The program's structure (imports, version details, appended data…), to find shapes that tell packed malware from real software.</summary>
    private static PeTraits? Traits(string path)
    {
        if (!PeAnalyzer.HasMzHeader(path)) return null;
        var pe = PeAnalyzer.Analyze(path);
        if (!pe.IsPe || pe.Data is null) return null;
        long length;
        try { length = new FileInfo(path).Length; } catch { return null; }
        return PeTraits.Read(pe.Data, length);
    }

    /// <summary>Every piece of file evidence a full scan collected (score 10 and up), for tuning scores offline.</summary>
    public static void WriteEvidence(string path, ScanContext ctx)
    {
        var rows = ctx.Evidence.All
            .Select(ev => (ev, score: FileAnalyzer.Score(ev), uncapped: FileAnalyzer.ScoreWithoutContextCap(ev)))
            .Where(x => x.score >= 10 || x.uncapped >= 10)
            .OrderByDescending(x => x.score)
            .Select(x => new
            {
                path = x.ev.Path,
                score = x.score,
                uncapped = x.uncapped,
                signature = x.ev.Signature?.State.ToString(),
                signer = x.ev.Signature?.Signer,
                signals = x.ev.SignalsSnapshot().OrderByDescending(s => s.Weight).Select(s => $"{s.Kind}|{s.Weight}|{s.Reason}").ToList(),
            }).ToList();
        File.WriteAllText(path, JsonSerializer.Serialize(rows));
    }
}
