using System.Text.Json;
using KovertShield.Core.Scanning.Modules;

namespace KovertShield.Core.Scanning;

public enum PhaseStatus { Pending, Running, Done, Failed, Skipped }

public sealed class ScanSummary
{
    public DateTime FinishedAt { get; set; }
    public ScanMode Mode { get; set; }
    public TimeSpan Duration { get; set; }
    public int FilesScanned { get; set; }
    public int Critical { get; set; }
    public int High { get; set; }
    public int Medium { get; set; }
    public int Low { get; set; }
    public int Info { get; set; }
    public bool Cancelled { get; set; }
    public int Outdated { get; set; }
    public int OutdatedRisky { get; set; }
    /// <summary>Detection engine and intel version that produced this result.</summary>
    public string Engine { get; set; } = EngineInfo.Version;
    public long CacheHits { get; set; }
    public long CacheMisses { get; set; }
    public int Threats => Critical + High;

    public static ScanSummary? LoadLast()
    {
        try
        {
            return File.Exists(AppPaths.LastScanFile)
                ? JsonSerializer.Deserialize<ScanSummary>(File.ReadAllText(AppPaths.LastScanFile))
                : null;
        }
        catch { return null; }
    }

    public void Save()
    {
        try
        {
            Directory.CreateDirectory(AppPaths.State);
            File.WriteAllText(AppPaths.LastScanFile, JsonSerializer.Serialize(this));
        }
        catch { }
    }
}

public sealed class ScanEngine
{
    public static IReadOnlyList<IScanModule> CreateModules() => new IScanModule[]
    {
        new PreScanModule(),
        new UpdateModule(),
        new ExclusionModule(),
        new SettingsModule(),
        new VulnerabilityModule(),
        new DriverModule(),
        new MemoryModule(),
        new StartupModule(),
        new RegistryModule(),
        new AppTamperModule(),
        new ThreatHuntModule(),
        new FileSystemModule(),
        new HeuristicsModule(),
    };

    public event Action<int, PhaseStatus, string?>? PhaseChanged;

    /// <summary>Full description (type, message, stack) of each failed phase, for the service and the self-test.</summary>
    public System.Collections.Concurrent.ConcurrentDictionary<int, string> Errors { get; } = new();

    public async Task<ScanSummary> RunAsync(ScanContext ctx, IReadOnlyList<IScanModule> modules)
    {
        var started = DateTime.Now;
        var summary = new ScanSummary { Mode = ctx.Options.Mode };
        long hits0 = FileCache.Hits, misses0 = FileCache.Misses;
        Log.Info($"{ctx.Options.Mode} scan started.");
        try
        {
            for (int i = 0; i < modules.Count; i++)
            {
                ctx.Token.ThrowIfCancellationRequested();
                var m = modules[i];
                ctx.SetPhase(m.Name);
                PhaseChanged?.Invoke(i, PhaseStatus.Running, null);
                var before = ctx.Findings.Count;
                try
                {
                    await Task.Run(() => m.RunAsync(ctx), ctx.Token);
                    var added = ctx.Findings.Count - before;
                    PhaseChanged?.Invoke(i, PhaseStatus.Done, added == 0 ? "No issues" : $"{added} found");
                }
                catch (OperationCanceledException) { throw; }
                catch (Exception ex)
                {
                    Log.Error($"{m.Name} failed", ex);
                    Errors[i] = Log.Describe(ex);
                    PhaseChanged?.Invoke(i, PhaseStatus.Failed, string.IsNullOrWhiteSpace(ex.Message) ? ex.GetType().Name : ex.Message);
                }
            }
        }
        catch (OperationCanceledException)
        {
            summary.Cancelled = true;
            Log.Warn("Scan cancelled.");
        }

        var f = ctx.Findings;
        summary.FinishedAt = DateTime.Now;
        summary.Duration = DateTime.Now - started;
        summary.FilesScanned = ctx.FilesScanned;
        summary.Critical = f.Count(x => x.Severity == Severity.Critical);
        summary.High = f.Count(x => x.Severity == Severity.High);
        summary.Medium = f.Count(x => x.Severity == Severity.Medium);
        summary.Low = f.Count(x => x.Severity == Severity.Low);
        summary.Info = f.Count(x => x.Severity == Severity.Info);
        summary.Outdated = f.Count(x => x.Key.StartsWith("vuln:app:") && x.Severity < Severity.Medium);
        summary.OutdatedRisky = f.Count(x => x.Key.StartsWith("vuln:app:") && x.Severity >= Severity.Medium);
        if (!summary.Cancelled) summary.Save();
        summary.CacheHits = FileCache.Hits - hits0;
        summary.CacheMisses = FileCache.Misses - misses0;
        FileCache.Save();
        foreach (var d in f.Where(x => x.Severity >= Severity.Medium).ToList()) DetectionLog.Append(Detection.From(d, summary.FinishedAt));
        Log.Info($"Scan finished in {summary.Duration:mm\\:ss}: {summary.Critical} critical, {summary.High} high, {summary.Medium} medium, {summary.Low} low " +
                 $"(engine {summary.Engine}; file cache {summary.CacheHits} reused, {summary.CacheMisses} checked).");
        return summary;
    }
}
