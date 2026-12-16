using System.Collections.Concurrent;
using System.Text.Json;
using KovertShield.Core.Mvvm;
using KovertShield.Core.Native;
using KovertShield.Core.Security;

namespace KovertShield.Core.Scanning;

public enum Severity { Info = 0, Low = 1, Medium = 2, High = 3, Critical = 4 }

public enum ScanArea { Updates, System, Memory, Startup, Registry, FileSystem, Heuristics, Exclusions, Settings, Cleanup }

public enum FindingStatus { Open, Fixing, Fixed, Failed, Ignored }

public sealed class FixAction
{
    public FixAction(string label, Func<CancellationToken, Task<FixResult>> run)
    {
        Label = label;
        Run = run;
    }

    public string Label { get; }
    public Func<CancellationToken, Task<FixResult>> Run { get; }
}

public sealed class Finding : ObservableBase
{
    private bool _isSelected;
    private FindingStatus _status;
    private string? _resultMessage;

    public string Key { get; init; } = "";
    public ScanArea Area { get; init; }
    public Severity Severity { get; init; }
    public string Title { get; init; } = "";
    public string Detail { get; init; } = "";
    public string? Location { get; init; }
    public int Score { get; init; }
    public IReadOnlyList<string> Reasons { get; init; } = Array.Empty<string>();
    public FixAction? Fix { get; init; }
    /// <summary>Set when the result rests on a match (known sample, known server, Defender's verdict); otherwise from the score.</summary>
    public Confidence? ConfidenceOverride { get; init; }
    /// <summary>SHA-256 of the file the finding is about, when there is one (joins copies of a file into one incident).</summary>
    public string? Sha256 { get; init; }
    public Confidence Confidence => ConfidenceOverride ?? (Score > 0 ? EngineInfo.FromScore(Score) : Severity >= Severity.High ? Confidence.Medium : Confidence.Low);

    public bool IsSelected { get => _isSelected; set => Set(ref _isSelected, value); }

    public FindingStatus Status
    {
        get => _status;
        set
        {
            if (Set(ref _status, value))
            {
                OnPropertyChanged(nameof(StatusText));
                OnPropertyChanged(nameof(CanFix));
            }
        }
    }

    public string? ResultMessage { get => _resultMessage; set => Set(ref _resultMessage, value); }

    public bool CanFix => Fix is not null && Status is FindingStatus.Open or FindingStatus.Failed;
    /// <summary>
    /// Fixable only by the user's own click on this item: never pre-ticked, never part of "Select all" or "Fix all".
    /// Set for a file that ships inside a signed app's folder and was flagged by heuristics alone.
    /// </summary>
    public bool ManualOnly { get; init; }
    /// <summary>Ticked for fixing when the scan ends, and included in "Fix all".</summary>
    public bool AutoSelect => CanFix && Severity >= Severity.Medium && !ManualOnly;
    public string FixLabel => Fix?.Label ?? "Review only";
    public string SeverityText => Severity.ToString().ToUpperInvariant();
    public string AreaText => Area switch
    {
        ScanArea.FileSystem => "File system",
        ScanArea.Exclusions => "Defender exclusions",
        _ => Area.ToString(),
    };
    public bool HasReasons => Reasons.Count > 0;

    // ---- MITRE ATT&CK + malware family context (from Kovert Intel)
    private List<AttackRef>? _techniques;
    private IntelNote? _family;
    private bool _familyChecked;
    public IReadOnlyList<AttackRef> Techniques => _techniques ??= Attack.Techniques(new[] { Title, Detail }, Reasons);
    public bool HasTechniques => Techniques.Count > 0;
    public IntelNote? FamilyNote
    {
        get
        {
            if (!_familyChecked) { _familyChecked = true; _family = Attack.Family(new[] { Title, Detail }, Reasons); }
            return _family;
        }
    }
    public bool HasFamily => FamilyNote is not null;
    public string FamilySummary => FamilyNote is null ? "" : Attack.Summary(FamilyNote);
    public string ReasonsText => string.Join(Environment.NewLine, Reasons.Select(r => "•  " + r));
    public string StatusText => Status switch
    {
        FindingStatus.Fixing => "Fixing…",
        FindingStatus.Fixed => "Fixed",
        FindingStatus.Failed => "Failed",
        FindingStatus.Ignored => "Ignored",
        _ => "",
    };
}

public enum SignalKind
{
    Running, Persistence, UserWritable, Unsigned, BadSignature, Masquerade, HiddenFile, HiddenTask, DoubleExtension,
    RtlOverride, DisguisedExecutable, Packed, Keylogger, Injection, Stealer, Exfil, DefenderTamper, Ransom, AntiAnalysis,
    Downloader, KnownBad, DefenderDetection, ExcludedFromDefender, SuspiciousCommandLine, Recent, SideloadedDll,
    Network, ScriptIndicators, NoFileOnDisk, IntelRule, WebDownload, PackagedScript, ArchiveTemp, LureName, InterpreterPersistence, EncryptedArchive, ArchiveContent, VulnerableDriver,
    // Append only: the file cache stores these as numbers.
    Inflated, OfficialRelease, BlockedCertificate, DriverCapability, Obfuscated, ScriptPayload, PackerShape,
}

public sealed record Signal(SignalKind Kind, int Weight, string Reason);

/// <summary>Everything the scan learned about one file, from any module.</summary>
public sealed class FileEvidence
{
    private readonly object _lock = new();
    public FileEvidence(string path) => Path = path;

    public string Path { get; }
    public List<Signal> Signals { get; } = new();
    public List<(string Label, Func<VaultTransaction, CancellationToken, Task<FixResult>> Cleanup)> Cleanups { get; } = new();
    public HashSet<int> Pids { get; } = new();
    public bool Analyzed { get; set; }
    public SignatureInfo? Signature { get; set; }
    public string? Sha256 { get; set; }
    public string? DefenderThreat { get; set; }

    /// <summary>Confirmed when the hash is a known sample or Defender named it; otherwise from the score.</summary>
    public Confidence ConfidenceFor(int score)
    {
        lock (_lock)
            return DefenderThreat is not null || Signals.Any(s => s.Kind == SignalKind.KnownBad) ? Confidence.Confirmed : EngineInfo.FromScore(score);
    }

    /// <summary>A copy of the signals so far (thread-safe).</summary>
    public List<Signal> SignalsSnapshot()
    {
        lock (_lock) return Signals.ToList();
    }

    public void Add(Signal s)
    {
        lock (_lock)
        {
            if (!Signals.Any(x => x.Kind == s.Kind && x.Reason == s.Reason)) Signals.Add(s);
        }
    }

    public void AddCleanup(string label, Func<VaultTransaction, CancellationToken, Task<FixResult>> cleanup)
    {
        lock (_lock) Cleanups.Add((label, cleanup));
    }

    public void AddPid(int pid)
    {
        lock (_lock) Pids.Add(pid);
    }

    public bool Has(SignalKind kind)
    {
        lock (_lock) return Signals.Any(s => s.Kind == kind);
    }
}

public sealed class EvidenceStore
{
    private readonly ConcurrentDictionary<string, FileEvidence> _map = new(StringComparer.OrdinalIgnoreCase);

    public FileEvidence For(string path) => _map.GetOrAdd(path, p => new FileEvidence(p));
    public bool TryGet(string path, out FileEvidence? ev) => _map.TryGetValue(path, out ev);
    public void Add(string path, SignalKind kind, int weight, string reason) => For(path).Add(new Signal(kind, weight, reason));
    public IReadOnlyCollection<FileEvidence> All => _map.Values.ToList();
    public int Count => _map.Count;
}

public enum ScanMode { Quick, Full, Custom }

public sealed class ScanOptions
{
    public ScanMode Mode { get; set; } = ScanMode.Quick;
    public string? CustomPath { get; set; }
    public bool UpdateDefinitions { get; set; } = true;
    public bool VerifyWithDefender { get; set; } = true;
    public bool IncludeRegistryCleanup { get; set; } = true;
}

public sealed record ScanProgress(string Phase, string Item, double Percent);

public sealed class ScanContext
{
    private readonly List<Finding> _findings = new();
    private readonly HashSet<string> _ignored;
    private readonly IProgress<ScanProgress>? _progress;
    private int _filesScanned;
    private string _phase = "";

    public ScanContext(ScanOptions options, IProgress<ScanProgress>? progress, CancellationToken token)
    {
        Options = options;
        Token = token;
        _progress = progress;
        _ignored = IgnoreList.Load();
    }

    public ScanOptions Options { get; }
    public CancellationToken Token { get; }
    public EvidenceStore Evidence { get; } = new();
    public DefenderStatus Defender { get; set; } = new();
    public DefenderPrefs DefenderPrefs { get; set; } = new();
    public List<AvProduct> AvProducts { get; set; } = new();
    public string? MpCmdRun { get; set; }
    public int FilesScanned => _filesScanned;

    public event Action<Finding>? FindingAdded;

    public IReadOnlyList<Finding> Findings
    {
        get { lock (_findings) return _findings.ToList(); }
    }

    public void Add(Finding f)
    {
        if (_ignored.Contains(f.Key)) return;
        lock (_findings)
        {
            if (_findings.Any(x => x.Key == f.Key)) return;
            _findings.Add(f);
        }
        FindingAdded?.Invoke(f);
    }

    public void SetPhase(string phase) => _phase = phase;
    public void Report(string item, double percent = -1) => _progress?.Report(new ScanProgress(_phase, item, percent));
    public int CountFile() => Interlocked.Increment(ref _filesScanned);

    /// <summary>
    /// True when a narrow Defender exclusion covers this file. Whole drives and big shared folders (C:\, Program Files,
    /// the user profile, AppData…) are reported once as a risky exclusion instead — counting them against every file
    /// they contain would make thousands of clean files look suspicious.
    /// </summary>
    public bool IsExcludedFromDefender(string path)
    {
        foreach (var p in DefenderPrefs.ExclusionPath)
        {
            var dir = Environment.ExpandEnvironmentVariables(p).TrimEnd('\\');
            if (IsBroadFolder(dir)) continue;
            if (string.Equals(path, dir, StringComparison.OrdinalIgnoreCase) || KnownLocations.IsUnder(path, dir)) return true;
        }
        var name = System.IO.Path.GetFileName(path);
        if (DefenderPrefs.ExclusionProcess.Any(p => string.Equals(System.IO.Path.GetFileName(p), name, StringComparison.OrdinalIgnoreCase))) return true;
        var ext = System.IO.Path.GetExtension(path).TrimStart('.');
        return DefenderPrefs.ExclusionExtension.Any(e => string.Equals(e.TrimStart('.'), ext, StringComparison.OrdinalIgnoreCase));
    }

    private static string[] BroadFolders => new[]
    {
        KnownLocations.WinDir, KnownLocations.System32, KnownLocations.ProgramFiles, KnownLocations.ProgramFilesX86,
        KnownLocations.ProgramData, KnownLocations.UserProfile, KnownLocations.AppData, KnownLocations.LocalAppData,
        KnownLocations.Temp, KnownLocations.Downloads, KnownLocations.Desktop, KnownLocations.Documents,
        Path.GetDirectoryName(KnownLocations.UserProfile) ?? @"C:\Users",
    };

    public static bool IsBroadFolder(string dir)
    {
        dir = dir.TrimEnd('\\');
        if (dir.Length <= 3) return true; // a drive root
        return BroadFolders.Any(b => !string.IsNullOrEmpty(b) && string.Equals(dir, b.TrimEnd('\\'), StringComparison.OrdinalIgnoreCase));
    }

}

public interface IScanModule
{
    string Name { get; }
    string Description { get; }
    Task RunAsync(ScanContext ctx);
}

public static class IgnoreList
{
    public static HashSet<string> Load()
    {
        try
        {
            if (File.Exists(AppPaths.IgnoreFile))
                return new HashSet<string>(JsonSerializer.Deserialize<List<string>>(File.ReadAllText(AppPaths.IgnoreFile)) ?? new());
        }
        catch { }
        return new();
    }

    public static void Add(string key)
    {
        var set = Load();
        if (!set.Add(key)) return;
        Directory.CreateDirectory(AppPaths.State);
        File.WriteAllText(AppPaths.IgnoreFile, JsonSerializer.Serialize(set.ToList()));
    }

    public static void Clear()
    {
        try { File.Delete(AppPaths.IgnoreFile); } catch { }
    }
}
