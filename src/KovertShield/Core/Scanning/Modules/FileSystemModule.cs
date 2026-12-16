using System.Collections.Concurrent;
using KovertShield.Core.Security;
using KovertShield.Core.Native;

namespace KovertShield.Core.Scanning.Modules;

/// <summary>Walks the file system (including hidden and system folders) and statically analyzes candidates.</summary>
public sealed class FileSystemModule : IScanModule
{
    public string Name => "File system";
    public string Description => "User folders, temp, hidden folders, exclusions, drives";

    private static readonly string[] SkipDirs =
    {
        @"\Windows\WinSxS", @"\Windows\servicing", @"\Windows\Installer\$PatchCache$", @"\System Volume Information",
        @"\Windows\SoftwareDistribution", @"\Windows\assembly", @"\Windows\Microsoft.NET\assembly", @"\KovertShield\Vault",
    };

    private sealed record Target(string Path, int Depth);

    private static List<Target> BuildTargets(ScanContext ctx)
    {
        var t = new List<Target>();
        void Add(string? p, int depth)
        {
            if (!string.IsNullOrWhiteSpace(p) && Directory.Exists(p)) t.Add(new Target(p, depth));
        }

        switch (ctx.Options.Mode)
        {
            case ScanMode.Custom:
                Add(ctx.Options.CustomPath, int.MaxValue);
                break;
            case ScanMode.Full:
                // Every local disk, USB drives and SD cards included (malware spreads on them too).
                foreach (var d in DriveInfo.GetDrives().Where(d => d.DriveType is DriveType.Fixed or DriveType.Removable && d.IsReady))
                    Add(d.RootDirectory.FullName, int.MaxValue);
                break;
            default:
                Add(KnownLocations.Desktop, 3);
                Add(KnownLocations.Downloads, 3);
                Add(KnownLocations.Documents, 2);
                Add(KnownLocations.Temp, 4);
                Add(KnownLocations.AppData, 4);
                Add(KnownLocations.LocalAppData, 3);
                Add(KnownLocations.ProgramData, 2);
                Add(KnownLocations.PublicDir, 4);
                Add(Path.Combine(KnownLocations.WinDir, "Temp"), 3);
                Add(KnownLocations.UserStartup, 1);
                Add(KnownLocations.CommonStartup, 1);
                Add(KnownLocations.UserProfile, 1);
                Add(@"C:\PerfLogs", 3);
                Add(Path.Combine(KnownLocations.WinDir, "Tasks"), 2);
                foreach (var d in DriveInfo.GetDrives().Where(d => d.DriveType is DriveType.Fixed or DriveType.Removable && d.IsReady))
                    Add(d.RootDirectory.FullName, 1);
                foreach (var ex in ctx.DefenderPrefs.ExclusionPath)
                {
                    // Anything hiding in an exclusion gets a look — shallowly if the exclusion is a whole drive/system folder.
                    var p = Environment.ExpandEnvironmentVariables(ex);
                    var broad = ExclusionModule.RatePath(ex).Severity >= Severity.High;
                    Add(p, broad ? 1 : 4);
                }
                break;
        }
        return t.GroupBy(x => x.Path.TrimEnd('\\'), StringComparer.OrdinalIgnoreCase).Select(g => g.OrderByDescending(x => x.Depth).First()).ToList();
    }

    public async Task RunAsync(ScanContext ctx)
    {
        var targets = BuildTargets(ctx);
        var candidates = new ConcurrentQueue<string>();
        var seen = new ConcurrentDictionary<string, byte>(StringComparer.OrdinalIgnoreCase);

        var full = ctx.Options.Mode == ScanMode.Full;
        ctx.Report("Enumerating files (including hidden folders)");
        var enumerating = System.Diagnostics.Stopwatch.StartNew();
        foreach (var target in targets)
        {
            ctx.Token.ThrowIfCancellationRequested();
            var opts = new EnumerationOptions
            {
                RecurseSubdirectories = target.Depth > 0,
                MaxRecursionDepth = target.Depth == int.MaxValue ? int.MaxValue : target.Depth,
                IgnoreInaccessible = true,
                // DO include Hidden + System. Skip cloud placeholders (recall on access): reading them makes a sync provider fetch the
                // file, and a malicious provider can stall that forever (RedSun, CVE-2026-41091).
                AttributesToSkip = FileAttributes.ReparsePoint | FileAttributes.Offline | (FileAttributes)0x400000 | (FileAttributes)0x40000,
                ReturnSpecialDirectories = false,
            };
            IEnumerable<string> files;
            try { files = Directory.EnumerateFiles(target.Path, "*", opts); }
            catch { continue; }

            try
            {
                foreach (var f in files)
                {
                    ctx.Token.ThrowIfCancellationRequested();
                    // A Full scan looks everywhere except the vault (encrypted backups); Quick skips Windows' component stores.
                    if (full ? f.Contains(@"\KovertShield\Vault", StringComparison.OrdinalIgnoreCase) : SkipDirs.Any(s => f.Contains(s, StringComparison.OrdinalIgnoreCase))) continue;
                    var uw = KnownLocations.IsUserWritable(f);
                    if (!FileAnalyzer.IsCandidate(f, uw, allDrivers: full, everyFile: full)) continue;
                    if (seen.TryAdd(f, 0)) candidates.Enqueue(f);
                    if (candidates.Count % 500 == 0) ctx.Report($"Found {candidates.Count:N0} files to inspect… {target.Path}");
                }
            }
            catch (Exception ex) when (ex is UnauthorizedAccessException or IOException) { }
        }

        ScanProfile.Wall("Finding files", enumerating.Elapsed);
        int total = candidates.Count, done = 0;
        var analyzing = System.Diagnostics.Stopwatch.StartNew();
        Log.Info($"File system: {total:N0} candidate files across {targets.Count} locations.");
        await Parallel.ForEachAsync(candidates, new ParallelOptions { MaxDegreeOfParallelism = Math.Clamp(Environment.ProcessorCount, 2, 12), CancellationToken = ctx.Token },
            (file, _) =>
            {
                using var _throttle = Footprint.Throttle();
                var n = Interlocked.Increment(ref done);
                ctx.CountFile();
                if (n % 25 == 0 || n == total) ctx.Report(file, n * 100.0 / Math.Max(1, total));
                // Full scans read 500,000+ files for an hour or more: leave a trail, so a scan that never finishes
                // (closed, crashed, stuck on one file) shows in the log how far it got (Dec 2026: two did, silently).
                if (n % 50_000 == 0) Log.Info($"File system: {n:N0} of {total:N0} files read (now {file}).");
                try
                {
                    // Analyze into a scratch evidence; only keep files that earned signals beyond "it's an exe".
                    var exists = ctx.Evidence.TryGet(file, out var existing);
                    var ev = existing ?? new FileEvidence(file);
                    FileAnalyzer.Analyze(ctx, ev);
                    if (!exists && FileAnalyzer.Score(ev) >= 15)
                    {
                        var stored = ctx.Evidence.For(file);
                        foreach (var s in ev.Signals) stored.Add(s);
                        stored.Signature = ev.Signature;
                        stored.Sha256 = ev.Sha256;
                        stored.Analyzed = true;
                    }
                }
                catch { }
                return ValueTask.CompletedTask;
            });
        ScanProfile.Wall("Reading files", analyzing.Elapsed);
    }
}

/// <summary>Combines evidence from every module, verifies suspects with Defender, and produces findings.</summary>
public sealed class HeuristicsModule : IScanModule
{
    public string Name => "Heuristic analysis";
    public string Description => "Scores combined evidence and verifies suspects with Defender";

    public async Task RunAsync(ScanContext ctx)
    {
        var all = ctx.Evidence.All.ToList();
        int i = 0;
        foreach (var ev in all)
        {
            ctx.Token.ThrowIfCancellationRequested();
            ctx.Report(Path.GetFileName(ev.Path), ++i * 50.0 / Math.Max(1, all.Count));
            FileAnalyzer.Analyze(ctx, ev);
        }

        var suspects = all.Select(ev => (ev, score: FileAnalyzer.Score(ev)))
            .Where(x => x.score >= 30)
            .OrderByDescending(x => x.score)
            .ToList();

        if (ctx.Options.VerifyWithDefender && ctx.MpCmdRun is not null && ctx.Defender.Available)
        {
            // Ask Defender's engine about every suspect (three at a time; the time limit grows with the file's size).
            // A Full scan also asks about unsigned programs in user folders that score just under the suspect line:
            // brand-new malware often shows no heuristic sign, and Defender's verdict adds no false alarms of our own.
            var toVerify = suspects.Select(x => x.ev).Concat(SecondOpinion(ctx, all)).ToList();
            var verifying = System.Diagnostics.Stopwatch.StartNew();
            int n = 0;
            await Parallel.ForEachAsync(toVerify, new ParallelOptions { MaxDegreeOfParallelism = 3, CancellationToken = ctx.Token }, async (ev, ct) =>
            {
                ctx.Report("Asking Microsoft Defender about " + Path.GetFileName(ev.Path), 50 + Interlocked.Increment(ref n) * 50.0 / toVerify.Count);
                using var one = CancellationTokenSource.CreateLinkedTokenSource(ct);
                long size = 0;
                try { size = new FileInfo(ev.Path).Length; } catch { }
                var timeout = DefenderTimeout(ev.Path, size);
                if (timeout is null)
                {
                    Log.Info($"Defender check skipped for {Path.GetFileName(ev.Path)}: a {size / (1024 * 1024):N0} MB archive takes longer to unpack than a scan can wait (Defender's own real-time scan already checked it when it was written)");
                    return;
                }
                one.CancelAfter(timeout.Value);
                try
                {
                    bool? detected; string? threat;
                    using (ScanProfile.Time(ScanProfile.Stage.Defender)) { (detected, threat) = await Defender.ScanFileAsync(ctx.MpCmdRun, ev.Path, one.Token); }
                    if (detected == true)
                    {
                        ev.DefenderThreat = threat;
                        ev.Add(new Signal(SignalKind.DefenderDetection, W.DefenderDetection, $"Microsoft Defender detects it as {threat}"));
                    }
                }
                catch (OperationCanceledException) when (!ct.IsCancellationRequested) { Log.Warn($"Defender check timed out after {timeout.Value.TotalSeconds:N0}s for {ev.Path}"); }
            });
            ScanProfile.Wall("Asking Defender", verifying.Elapsed);
            suspects = toVerify.Select(ev => (ev, score: FileAnalyzer.Score(ev))).Where(x => x.score >= 30).OrderByDescending(x => x.score).ToList();
        }

        foreach (var (ev, score) in suspects)
        {
            var sev = FileAnalyzer.SeverityFor(score);
            if (sev is null) continue;
            var signals = ev.Signals.OrderByDescending(s => s.Weight).ToList();
            var name = Path.GetFileName(ev.Path);
            var title = ev.DefenderThreat is not null ? $"{ev.DefenderThreat}: {name}"
                : signals.Any(s => s.Kind == SignalKind.KnownBad) ? $"Known malware: {name}"
                : signals.Any(s => s.Kind == SignalKind.Keylogger) ? $"Possible keylogger: {name}"
                : signals.Any(s => s.Kind is SignalKind.Stealer or SignalKind.Exfil) ? $"Possible password/token stealer: {name}"
                : signals.Any(s => s.Kind == SignalKind.Ransom) ? $"Ransomware behaviour: {name}"
                : signals.Any(s => s.Kind == SignalKind.Masquerade) ? $"Program impersonating Windows: {name}"
                : signals.FirstOrDefault(s => s.Kind == SignalKind.IntelRule) is { } ir && sev >= Severity.Medium
                    ? $"{ir.Reason.Split('"')[1]}: {name}"
                : sev >= Severity.High ? $"Likely malicious: {name}"
                : $"Suspicious file: {name}";

            var evidence = ev;
            var cleanups = ev.Cleanups.ToList();
            // Part of a signed app's install (FiveM's libcef.dll, Dec 2026) and flagged by heuristics alone: show it,
            // but only remove it when the user picks this item and confirms.
            var home = AppBundles.SignedAppHome(ev.Path, signals);
            var reasons = signals.Where(s => s.Weight > 0 || s.Kind == SignalKind.Persistence).Select(s => s.Reason).ToList();
            if (home is not null)
                reasons.Insert(0, $"Installed as part of {home}. Removing it can break that app, so Kovert Shield won't remove it automatically: " +
                                  "check it first (Microsoft Defender, an online multi-engine scan) and remove it yourself if you're sure.");
            ctx.Add(new Finding
            {
                Key = "file:" + ev.Path.ToLowerInvariant(), Area = ScanArea.Heuristics, Severity = sev.Value, Score = score,
                ConfidenceOverride = ev.ConfidenceFor(score),
                Sha256 = ev.Sha256 ?? PeAnalyzer.Sha256(ev.Path), // findings are few; the cache makes this cheap
                Title = title,
                Detail = $"Threat score {score}/100. {ev.Signature?.Describe() ?? ""}".Trim(),
                Location = ev.Path,
                Reasons = reasons,
                ManualOnly = home is not null,
                Fix = new FixAction((cleanups.Count > 0 ? "Quarantine + remove startup" : "Quarantine") + (home is not null ? " (check first)" : ""),
                    ct => SafeOps.WithVaultAsync($"Threat: {name}", "Threat", title, async tx =>
                    {
                        var results = new List<FixResult>();
                        foreach (var (_, cleanup) in cleanups) results.Add(await cleanup(tx, ct));
                        results.Add(await SafeOps.RemoveFileAsync(tx, evidence.Path, ct));
                        return SafeOps.Merge(results);
                    })),
            });
        }
    }

    /// <summary>Most second-opinion checks one Full scan makes (about half a second each, three at a time).</summary>
    internal const int SecondOpinionLimit = 250;

    /// <summary>Full scans: unsigned programs in user folders scoring 15-29, highest first.</summary>
    internal static IEnumerable<FileEvidence> SecondOpinion(ScanContext ctx, IEnumerable<FileEvidence> all)
    {
        if (ctx.Options.Mode != ScanMode.Full) return Array.Empty<FileEvidence>();
        return all.Select(ev => (ev, score: FileAnalyzer.Score(ev)))
            .Where(x => x.score is >= 15 and < 30 && x.ev.Signature?.State == TrustState.Unsigned
                        && x.ev.Signals.Any(s => s.Kind == SignalKind.UserWritable))
            .OrderByDescending(x => x.score)
            .Take(SecondOpinionLimit)
            .Select(x => x.ev)
            .ToList();
    }

    private static readonly HashSet<string> ArchiveExts = new(StringComparer.OrdinalIgnoreCase) { ".zip", ".jar", ".7z", ".rar", ".cab", ".msi" };

    /// <summary>
    /// How long to wait for MpCmdRun on one file. Programs: a minute plus 30 s per 100 MB, as before. Archives over
    /// 50 MB are unpacked member by member and took longer every time (an 86 MB IntelliJ plug-in timed out on every
    /// scan in Dec 2026): 3 minutes plus a minute per 100 MB. Archives over 1 GB are skipped (null): no scan can wait
    /// for them, and Defender's real-time protection already scanned them when they were written.
    /// </summary>
    internal static TimeSpan? DefenderTimeout(string path, long size)
    {
        const long MB = 1024 * 1024;
        if (!ArchiveExts.Contains(Path.GetExtension(path)) || size <= 50 * MB)
            return TimeSpan.FromSeconds(60 + 30 * (size / (100 * MB)));
        if (size > 1024 * MB) return null;
        return TimeSpan.FromSeconds(180 + 60 * (size / (100 * MB)));
    }
}
