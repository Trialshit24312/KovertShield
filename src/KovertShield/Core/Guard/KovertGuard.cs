using System.Collections.Concurrent;
using System.Diagnostics;
using System.Management;
using System.Text.Json;
using KovertShield.Core.Mvvm;
using KovertShield.Core.Native;
using KovertShield.Core.Scanning;
using KovertShield.Core.Scanning.Modules;
using KovertShield.Core.Security;
using KovertShield.Core.Util;

namespace KovertShield.Core.Guard;

public enum GuardKind { File, Process, Startup, Web, Defender, Paste }

/// <summary>Something Kovert Guard saw and what it did about it.</summary>
public sealed class GuardEvent : ObservableBase
{
    private string _action = "";
    private string? _vaultId;
    private bool _resolved;

    public DateTime Time { get; init; } = DateTime.Now;
    public GuardKind Kind { get; init; }
    public Severity Severity { get; init; }
    public int Score { get; init; }
    public string Title { get; init; } = "";
    public string Detail { get; init; } = "";
    public string? Path { get; init; }
    public string? Sha256 { get; init; }
    public IReadOnlyList<string> Reasons { get; init; } = Array.Empty<string>();

    private Confidence? _confidence;
    /// <summary>Confirmed for matches (known sample, known server, Defender's verdict); otherwise from the score.</summary>
    public Confidence Confidence { get => _confidence ?? EngineInfo.FromScore(Score); init => _confidence = value; }
    /// <summary>From the first sign of the file or program to this verdict, when known.</summary>
    public int? LatencyMs { get; set; }
    public string Engine { get; init; } = EngineInfo.Version;

    /// <summary>For startup entries: the registry value or shortcut that was added.</summary>
    public string? StartupKey { get; init; }
    public string? StartupValue { get; init; }
    /// <summary>Undo for a live startup entry (not kept across restarts).</summary>
    public Func<VaultTransaction, CancellationToken, Task<FixResult>>? StartupRemove { get; init; }

    public string Action { get => _action; set => Set(ref _action, value); }
    public string? VaultId { get => _vaultId; set { if (Set(ref _vaultId, value)) OnPropertyChanged(nameof(CanRestore)); } }
    public bool Resolved { get => _resolved; set { if (Set(ref _resolved, value)) { OnPropertyChanged(nameof(NeedsDecision)); OnPropertyChanged(nameof(CanRestore)); OnPropertyChanged(nameof(CanAct)); } } }

    public bool NeedsDecision => !Resolved;

    /// <summary>For events that are settings changes (Defender switched off, exclusion added, pasted command): how to undo it.</summary>
    public Func<Task<FixResult>>? UndoAction { get; init; }
    public string? UndoLabel { get; init; }
    public string ActionLabel => UndoLabel ?? (Kind == GuardKind.Startup ? "Remove" : "Quarantine");
    public bool CanAct => !Resolved && (UndoAction is not null || StartupRemove is not null || (Kind == GuardKind.File && Path is not null));
    public bool CanRestore => VaultId is not null;
    public string TimeText => Time.Date == DateTime.Today ? Time.ToString("h:mm tt") : Time.ToString("MMM d, h:mm tt");
    public string SeverityText => Severity.ToString().ToUpperInvariant();
    public string ConfidenceText => Confidence switch
    {
        Confidence.Confirmed => "· confirmed match",
        Confidence.High => "· high confidence",
        Confidence.Medium => "· medium confidence",
        _ => "· low confidence",
    };
    public string EngineText => LatencyMs is { } ms ? $"Engine {Engine} · verdict in {ms:N0} ms" : $"Engine {Engine}";
    public int Level => Severity >= Severity.High ? 3 : Severity == Severity.Medium ? 2 : 1;
    public string KindText => Kind switch
    {
        GuardKind.File => "File",
        GuardKind.Process => "Process",
        GuardKind.Startup => "Startup",
        GuardKind.Defender => "Defender",
        GuardKind.Paste => "Pasted command",
        _ => "Web",
    };
    public string Glyph => Kind switch
    {
        GuardKind.File => "",
        GuardKind.Process => "",
        GuardKind.Startup => "",
        GuardKind.Defender => "",
        GuardKind.Paste => "",
        _ => "",
    };
    public string ReasonsText => string.Join(Environment.NewLine, Reasons.Select(r => "•  " + r));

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
}

public sealed class GuardOptions
{
    public bool Files { get; set; } = true;
    public bool Processes { get; set; } = true;
    public bool Startup { get; set; } = true;
    public bool AutoBlock { get; set; } = true;
    public bool VerifyWithDefender { get; set; } = true;
    /// <summary>Alert when Defender is switched off or an exclusion appears (fake cheats ask for both).</summary>
    public bool WatchDefender { get; set; } = true;
    /// <summary>Which half of Kovert Guard this instance runs (see ADR 0001).</summary>
    public GuardScope Scope { get; set; } = GuardScope.All;
}

/// <summary>
/// All: everything in one process for the current user (no Kovert Service). SystemOnly: the Kovert Service, as SYSTEM —
/// every user profile's folders, Run keys and Startup folders, browser extensions, plus process starts, services,
/// scheduled tasks, drivers, Defender, DNS and C2 connections. UserOnly: the app next to the service — only what needs
/// the user's own session (what they paste into the Run box/terminal).
/// </summary>
public enum GuardScope { All, UserOnly, SystemOnly }

/// <summary>
/// Kovert Guard: real-time protection that runs on top of Microsoft Defender.
/// Watches the folders malware lands in, new processes and new startup entries,
/// scores them with the same engine as the scanner and stops the dangerous ones.
/// Everything it removes goes into the Recovery Vault first.
/// </summary>
public sealed class KovertGuard : ObservableBase, IDisposable
{
    public static KovertGuard Instance { get; } = new();

    private readonly List<FileSystemWatcher> _watchers = new();
    private readonly ConcurrentDictionary<string, PendingFile> _pending = new(StringComparer.OrdinalIgnoreCase);
    private readonly ConcurrentDictionary<string, FileStamp> _seen = new(StringComparer.OrdinalIgnoreCase);
    /// <summary>The same alert within 10 minutes is merged into the first one.</summary>
    private readonly RecentKeys _raised = new(TimeSpan.FromMinutes(10), 2000);
    private DateTime _lastStateSave = DateTime.UtcNow;

    /// <summary>Time to verdict, queue depth and what was dropped or merged (see milestone 3 in the roadmap).</summary>
    public GuardMetrics Metrics { get; } = new();
    public int QueueDepth => _pending.Count;
    private readonly ConcurrentDictionary<int, byte> _ownTree = new();
    private readonly SemaphoreSlim _analyzeGate = new(1, 1);
    private ManagementEventWatcher? _procWatcher;
    private CancellationTokenSource? _cts;
    private HashSet<string> _allowed = new(StringComparer.OrdinalIgnoreCase);
    private string? _mpcmdrun;
    private DefenderPrefs _prefs = new();
    private bool _running;
    private long _files, _procs, _blocked;
    private string _processMode = "";

    private sealed record PendingFile(DateTime LastEvent, DateTime FirstSeen, int? Pid);

    public GuardOptions Options { get; private set; } = new();
    public List<string> ExtraWatchDirs { get; } = new();

    private List<UserProfile> _profiles = new();
    private List<string> _dropZones = new();
    private readonly HashSet<string> _watchedDirs = new(StringComparer.OrdinalIgnoreCase);
    private readonly object _baselineLock = new();
    private string _profileFingerprint = "";

    /// <summary>User profiles the service is watching (empty when running inside the app for one user).</summary>
    public IReadOnlyList<UserProfile> Profiles => _profiles;

    public bool Running { get => _running; private set { if (Set(ref _running, value)) OnPropertyChanged(nameof(StatusText)); } }
    public long FilesChecked => Interlocked.Read(ref _files);
    public long ProcessesChecked => Interlocked.Read(ref _procs);
    public long ThreatsBlocked => Interlocked.Read(ref _blocked);
    public string ProcessMode { get => _processMode; private set => Set(ref _processMode, value); }
    /// <summary>Never says "watching" while a part that's switched on has failed.</summary>
    public string StatusText => !Running ? "Kovert Guard is off" : _problems.Count == 0 ? "Kovert Guard is watching" : "Kovert Guard is only partly working";
    public bool Healthy => Running && _problems.Count == 0;
    public string HealthText => string.Join("\n", _problems);
    public bool HasProblems => Running && _problems.Count > 0;

    // ------------------------------------------------------------------ health

    private readonly ConcurrentDictionary<string, DateTime> _beats = new();
    private readonly ConcurrentDictionary<string, string> _failedDirs = new(StringComparer.OrdinalIgnoreCase);
    private List<string> _problems = new();
    private System.Threading.Timer? _healthTimer;
    private DateTime _lastSelfRestart = DateTime.MinValue;
    private int _procRestarts;

    private void Beat(string loop) => _beats[loop] = DateTime.UtcNow;

    /// <summary>Every 30 s: is each switched-on part actually working? Restarts what it can, reports what it can't.</summary>
    /// <summary>For the self-test: pretend a watched folder failed and run the health check now.</summary>
    internal void SimulateWatcherFailureForTest(string dir)
    {
        _failedDirs[dir] = "simulated failure";
        CheckHealth();
    }

    internal void CheckHealthNow() => CheckHealth();

    private void CheckHealth()
    {
        if (!Running) return;
        var now = DateTime.UtcNow;
        var problems = new List<string>();
        if (Options.Files && Options.Scope != GuardScope.UserOnly)
        {
            foreach (var (dir, why) in _failedDirs) problems.Add($"Not watching {dir} ({why})");
            if (_watchers.Count == 0) problems.Add("File watching couldn't start");
        }
        if (Options.Files && !_catchUp.IsEmpty && _catchUp.Values.Min(c => c.Since) < now - TimeSpan.FromMinutes(15))
            problems.Add($"Still catching up on {_catchUp.Count:N0} busy folder(s) after a burst of new files");
        if (now - _lastStateSave > TimeSpan.FromMinutes(10))
        {
            _lastStateSave = now;
            FileCache.Save();
            NetworkHistory.Save();
        }
        if (Options.Processes && ProcessMode == "(unavailable)") problems.Add("New programs aren't being checked (Windows Management Instrumentation unavailable)");
        var limits = new List<(string Loop, TimeSpan Max, bool On, string Name)>
        {
            ("files", TimeSpan.FromSeconds(30), true, "Download checks"),
            ("startup", TimeSpan.FromMinutes(3), Options.Startup && Options.Scope != GuardScope.UserOnly, "Startup-change checks"),
            ("watch", TimeSpan.FromMinutes(3), Options.Processes || Options.WatchDefender, "Defender, network and paste checks"),
        };
        var stalled = false;
        foreach (var (loop, max, on, name) in limits)
            if (on && _beats.TryGetValue(loop, out var last) && now - last > max)
            {
                problems.Add($"{name} stopped responding");
                stalled = true;
            }
        var changed = !problems.SequenceEqual(_problems);
        _problems = problems;
        if (changed)
        {
            if (problems.Count > 0) Log.Warn("Kovert Guard health: " + string.Join("; ", problems));
            else Log.Info("Kovert Guard health: all parts working.");
            Ui.Post(() => { OnPropertyChanged(nameof(StatusText)); OnPropertyChanged(nameof(Healthy)); OnPropertyChanged(nameof(HealthText)); OnPropertyChanged(nameof(HasProblems)); });
        }
        // A stalled loop means something hung: restart Guard, at most every 10 minutes.
        if (stalled && now - _lastSelfRestart > TimeSpan.FromMinutes(10))
        {
            _lastSelfRestart = now;
            Log.Warn("Kovert Guard: restarting after a stalled check.");
            Ui.Post(() => Start(Options));
        }
    }

    public event Action<GuardEvent>? Detected;

    private static string AllowFile => System.IO.Path.Combine(AppPaths.State, "guard-allowed.json");

    // ------------------------------------------------------------------ lifecycle

    public void Start(GuardOptions options)
    {
        Stop();
        Options = options;
        _cts = new CancellationTokenSource();
        _allowed = LoadAllowed();
        _ownTree.Clear();
        _ownTree[Environment.ProcessId] = 0;
        _mpcmdrun = Defender.FindMpCmdRun();
        _ = Task.Run(async () => { try { _prefs = await Defender.GetPrefsAsync(); } catch { } });

        _beats.Clear();
        _failedDirs.Clear();
        _problems = new();
        foreach (var loop in new[] { "files", "startup", "watch" }) _beats[loop] = DateTime.UtcNow;
        _profiles = options.Scope == GuardScope.SystemOnly ? UserProfiles.All() : new();
        _profileFingerprint = UserProfiles.Fingerprint(_profiles);
        _dropZones = DropZones().ToList();
        if (options.Files && options.Scope != GuardScope.UserOnly) StartFileWatchers();
        if (options.Processes && options.Scope != GuardScope.UserOnly) StartProcessWatcher();

        var token = _cts.Token;
        _ = Task.Run(() => FileLoopAsync(token));
        if (options.Scope == GuardScope.SystemOnly) _ = Task.Run(() => ProfilesLoopAsync(token));
        if (options.Startup && options.Scope != GuardScope.UserOnly)
            _ = Task.Run(() =>
            {
                // Baselines (registry, Startup folders, scheduled tasks, services) are taken off the UI thread:
                // the deep one can take a few seconds on a busy PC and used to delay the window opening.
                lock (_baselineLock) _quickBaseline = Snapshot(false);
                _deepBaseline = Snapshot(true);
                return StartupLoopAsync(token);
            });
        if (options.Processes || options.WatchDefender) _ = Task.Run(() => WatchLoopAsync(token));
        Running = true;
        _healthTimer = new System.Threading.Timer(_ => { try { CheckHealth(); } catch (Exception ex) { Log.Warn("Guard health check failed: " + ex.Message); } },
            null, TimeSpan.FromSeconds(30), TimeSpan.FromSeconds(30));
        Log.Success($"Kovert Guard started (files: {options.Files}, processes: {options.Processes} {ProcessMode}, startup: {options.Startup}, auto-block: {options.AutoBlock}).");
    }

    public void Stop()
    {
        if (_cts is null) return;
        _healthTimer?.Dispose();
        _healthTimer = null;
        _cts.Cancel();
        _cts.Dispose();
        _cts = null;
        lock (_watchers)
        {
            foreach (var w in _watchers)
            {
                try { w.EnableRaisingEvents = false; w.Dispose(); } catch { }
            }
            _watchers.Clear();
            _watchedDirs.Clear();
        }
        try { _procWatcher?.Stop(); _procWatcher?.Dispose(); } catch { }
        _procWatcher = null;
        _pending.Clear();
        _catchUp.Clear();
        _raised.Clear();
        FileCache.Save();
        NetworkHistory.Save();
        if (Running) Log.Info("Kovert Guard stopped.");
        Running = false;
    }

    public void Dispose() => Stop();

    private void Bump(ref long counter, string prop)
    {
        Interlocked.Increment(ref counter);
        Ui.Post(() => OnPropertyChanged(prop));
    }

    private void Raise(GuardEvent e)
    {
        if (!_raised.TryAdd($"{e.Kind}|{e.Path}|{e.Sha256}|{e.Title}|{e.Detail}"))
        {
            Metrics.Suppress();
            Log.Info($"Kovert Guard: repeat of \"{e.Title}\" within 10 minutes — merged into the earlier alert.");
            return;
        }
        if (e.LatencyMs is { } ms) Metrics.Detections.Add(TimeSpan.FromMilliseconds(ms));
        DetectionLog.Append(Detection.From(e));
        if (e.Severity >= Severity.High && e.VaultId is not null) Bump(ref _blocked, nameof(ThreatsBlocked));
        Log.Warn($"Kovert Guard: {e.Title} — {e.Action} ({e.Path})");
        try { Detected?.Invoke(e); } catch (Exception ex) { Log.Error("Guard event handler failed", ex); }
    }

    // ------------------------------------------------------------------ files

    private IEnumerable<(string Dir, bool Recursive)> WatchDirs()
    {
        if (Options.Scope == GuardScope.SystemOnly)
        {
            foreach (var p in _profiles)
            {
                yield return (p.Downloads, true);
                yield return (p.Desktop, false);
                yield return (p.Documents, false);
                yield return (p.AppData, true);
                yield return (p.LocalAppData, true); // includes the user's %TEMP%
                yield return (p.Startup, false);
            }
            yield return (KnownLocations.PublicDir, true);
            yield return (KnownLocations.CommonStartup, false);
            foreach (var d in ExtraWatchDirs) yield return (d, true);
            yield break;
        }
        yield return (KnownLocations.Downloads, true);
        yield return (KnownLocations.Desktop, false);
        yield return (KnownLocations.Documents, false);
        yield return (KnownLocations.AppData, true);
        yield return (KnownLocations.LocalAppData, true); // includes %TEMP%
        yield return (KnownLocations.PublicDir, true);
        yield return (KnownLocations.UserStartup, false);
        yield return (KnownLocations.CommonStartup, false);
        if (!KnownLocations.IsUnder(KnownLocations.Temp, KnownLocations.LocalAppData)) yield return (KnownLocations.Temp, true);
        foreach (var d in ExtraWatchDirs) yield return (d, true);
    }

    private void StartFileWatchers()
    {
        foreach (var (dir, recursive) in WatchDirs().DistinctBy(d => d.Dir, StringComparer.OrdinalIgnoreCase))
            AddWatcher(dir, recursive);
    }

    private void AddWatcher(string dir, bool recursive)
    {
        if (string.IsNullOrEmpty(dir) || !Directory.Exists(dir)) return;
        lock (_watchers) if (!_watchedDirs.Add(dir)) return;
        {
            try
            {
                var w = new FileSystemWatcher(dir)
                {
                    IncludeSubdirectories = recursive,
                    NotifyFilter = NotifyFilters.FileName | NotifyFilters.LastWrite | NotifyFilters.Size,
                    InternalBufferSize = 64 * 1024,
                };
                w.Created += (_, e) => Queue(e.FullPath);
                w.Changed += (_, e) => Queue(e.FullPath);
                w.Renamed += (_, e) => Queue(e.FullPath);
                var d = dir;
                var rec = recursive;
                w.Error += (_, e) => OnWatcherError(w, d, rec, e.GetException());
                w.EnableRaisingEvents = true;
                lock (_watchers) _watchers.Add(w);
            }
            catch (Exception ex)
            {
                lock (_watchers) _watchedDirs.Remove(dir);
                Log.Warn($"Kovert Guard can't watch {dir}: {ex.Message}");
            }
        }
    }

    /// <summary>
    /// Service only: every 2 minutes, pick up users who signed in (their registry hive loads) or new accounts — watch
    /// their folders and take their existing startup entries as the baseline, so nothing old is reported as new.
    /// </summary>
    private async Task ProfilesLoopAsync(CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            try { await Task.Delay(TimeSpan.FromMinutes(2), ct); } catch { return; }
            try
            {
                var now = UserProfiles.All();
                var fp = UserProfiles.Fingerprint(now);
                if (fp == _profileFingerprint) continue;
                _profiles = now;
                _profileFingerprint = fp;
                _dropZones = DropZones().ToList();
                if (Options.Files) StartFileWatchers();
                if (Options.Startup) lock (_baselineLock) _quickBaseline = Snapshot(false);
                Log.Info($"Kovert Guard: now watching {now.Count} user profile(s): {string.Join(", ", now.Select(p => p.UserName + (p.HiveLoaded ? " (signed in)" : "")))}.");
            }
            catch (Exception ex) { Log.Warn("Kovert Guard profile refresh failed: " + ex.Message); }
        }
    }

    private IEnumerable<string> DropZones()
    {
        if (Options.Scope == GuardScope.SystemOnly)
            foreach (var p in _profiles) { yield return p.Downloads; yield return p.Desktop; yield return p.Documents; yield return p.Startup; }
        else
        {
            yield return KnownLocations.Downloads; yield return KnownLocations.Desktop;
            yield return KnownLocations.Documents; yield return KnownLocations.UserStartup;
        }
        yield return KnownLocations.CommonStartup;
        yield return KnownLocations.PublicDir;
    }

    /// <summary>
    /// A buffer overflow only means some events were missed (the watcher keeps working). Any other error stops the
    /// watcher, so it is replaced after a short pause and reported in Guard's health until it's back.
    /// </summary>
    private void OnWatcherError(FileSystemWatcher w, string dir, bool recursive, Exception ex)
    {
        if (ex is InternalBufferOverflowException)
        {
            // Windows dropped events: look at what changed in that folder since a little before, once there's room.
            NeedCatchUp(dir, recursive, DateTime.UtcNow - TimeSpan.FromMinutes(2));
            Log.Warn($"Kovert Guard missed some file events in {dir} (very heavy disk activity) — it will check what changed there.");
            return;
        }
        Log.Warn($"Kovert Guard file watcher failed in {dir}: {ex.Message} — restarting it.");
        _failedDirs[dir] = ex.Message;
        var failedAt = DateTime.UtcNow - TimeSpan.FromMinutes(1);
        var token = _cts?.Token ?? CancellationToken.None;
        _ = Task.Run(async () =>
        {
            for (var attempt = 1; attempt <= 5 && !token.IsCancellationRequested; attempt++)
            {
                try { await Task.Delay(TimeSpan.FromSeconds(5 * attempt), token); } catch { return; }
                try
                {
                    lock (_watchers)
                    {
                        _watchers.Remove(w);
                        try { w.Dispose(); } catch { }
                    }
                    if (!Directory.Exists(dir)) continue;
                    var nw = new FileSystemWatcher(dir) { IncludeSubdirectories = recursive, NotifyFilter = NotifyFilters.FileName | NotifyFilters.LastWrite | NotifyFilters.Size, InternalBufferSize = 64 * 1024 };
                    nw.Created += (_, e) => Queue(e.FullPath);
                    nw.Changed += (_, e) => Queue(e.FullPath);
                    nw.Renamed += (_, e) => Queue(e.FullPath);
                    nw.Error += (_, e) => OnWatcherError(nw, dir, recursive, e.GetException());
                    nw.EnableRaisingEvents = true;
                    lock (_watchers) _watchers.Add(nw);
                    _failedDirs.TryRemove(dir, out _);
                    NeedCatchUp(dir, recursive, failedAt); // whatever arrived while it was down
                    Log.Info($"Kovert Guard is watching {dir} again.");
                    return;
                }
                catch (Exception rex) { _failedDirs[dir] = rex.Message; }
            }
        });
    }

    private static readonly string[] NoisyDirs =
    {
        @"\Microsoft\Windows\INetCache", @"\Microsoft\Windows\WebCache", @"\Microsoft\Edge\User Data\", @"\Google\Chrome\User Data\",
        @"\BraveSoftware\Brave-Browser\User Data\", @"\Mozilla\Firefox\Profiles\", @"\Packages\", @"\Microsoft\Windows\Explorer\",
        @"\D3DSCache\", @"\NVIDIA\DXCache\", @"\NVIDIA\GLCache\", @"\AMD\DxCache\", @"\CrashDumps\", @"\Microsoft\Windows\Notifications\",
    };

    /// <summary>Where a disguised program (fake .pdf/.jpg) is worth checking, not just real executables.</summary>
    private bool IsDropZone(string path) => _dropZones.Any(d => KnownLocations.IsUnder(path, d));

    private void Queue(string path, int? pid = null)
    {
        try
        {
            if (KnownLocations.IsUnder(path, AppPaths.Root) || KnownLocations.IsSelf(path) || KnownLocations.IsUnder(path, Scanning.ArchiveInspector.ScanFolder)) return;
            if (NoisyDirs.Any(n => path.Contains(n, StringComparison.OrdinalIgnoreCase))) return;
            var ext = System.IO.Path.GetExtension(path);
            var exe = FileAnalyzer.PeExts.Contains(ext) || FileAnalyzer.ScriptExts.Contains(ext)
                      || System.IO.Path.GetFileName(path).Equals("app.asar", StringComparison.OrdinalIgnoreCase);
            if (!exe && !(IsDropZone(path) && FileAnalyzer.IsCandidate(path, true))) return;
            var now = DateTime.UtcNow;
            if (_pending.Count >= GuardMetrics.QueueLimit && !_pending.ContainsKey(path))
            {
                // Full (a burst of thousands of files): note the folder and check it once there's room, instead of losing it.
                Metrics.Drop();
                if (System.IO.Path.GetDirectoryName(path) is { } dir) NeedCatchUp(dir, false, now - TimeSpan.FromMinutes(1));
                return;
            }
            _pending.AddOrUpdate(path, _ => new PendingFile(now, now, pid), (_, old) => old with { LastEvent = now, Pid = pid ?? old.Pid });
            Metrics.QueueSize(_pending.Count);
        }
        catch { }
    }

    /// <summary>Folders to look through again (events dropped by Windows, a full queue, a watcher restart), and since when.</summary>
    private readonly ConcurrentDictionary<string, (DateTime Since, bool Recursive)> _catchUp = new(StringComparer.OrdinalIgnoreCase);

    public int CatchUpPending => _catchUp.Count;

    /// <summary>For the self-test: as if Windows had dropped the events for this folder.</summary>
    internal void CatchUpForTest(string dir, DateTime sinceUtc) => NeedCatchUp(dir, true, sinceUtc);

    private void NeedCatchUp(string dir, bool recursive, DateTime sinceUtc) =>
        _catchUp.AddOrUpdate(dir, (sinceUtc, recursive), (_, o) => (o.Since < sinceUtc ? o.Since : sinceUtc, o.Recursive || recursive));

    /// <summary>One folder from the catch-up list: queue every file written or created since the miss.</summary>
    private void CatchUpOne()
    {
        var item = _catchUp.OrderBy(x => x.Value.Since).FirstOrDefault();
        if (item.Key is null || !_catchUp.TryRemove(item.Key, out var c)) return;
        var since = c.Since;
        int queued = 0;
        try
        {
            if (!Directory.Exists(item.Key)) return;
            var opts = new System.IO.EnumerationOptions
            {
                RecurseSubdirectories = c.Recursive, IgnoreInaccessible = true,
                AttributesToSkip = FileAttributes.ReparsePoint | FileAttributes.Offline | (FileAttributes)0x400000 | (FileAttributes)0x40000,
            };
            foreach (var f in new DirectoryInfo(item.Key).EnumerateFiles("*", opts))
            {
                if (f.LastWriteTimeUtc < since && f.CreationTimeUtc < since) continue;
                if (_pending.Count >= GuardMetrics.QueueLimit)
                {
                    NeedCatchUp(item.Key, c.Recursive, since); // still busy: come back to this folder
                    break;
                }
                Queue(f.FullName);
                queued++;
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
        if (queued > 0)
        {
            Metrics.CaughtUp(queued);
            Log.Info($"Kovert Guard caught up on {Fmt.Count(queued, "file")} in {item.Key} changed since {since.ToLocalTime():t}.");
        }
    }

    private async Task FileLoopAsync(CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            try { await Task.Delay(700, ct); } catch { return; }
            Beat("files");
            if (!_catchUp.IsEmpty && _pending.Count < GuardMetrics.QueueLimit / 2) CatchUpOne();
            var now = DateTime.UtcNow;
            foreach (var (path, p) in _pending.ToArray())
            {
                if (ct.IsCancellationRequested) return;
                // wait until the file stops changing (downloads arrive in chunks), give up after 2 minutes
                if ((now - p.LastEvent).TotalMilliseconds < 1500 && (now - p.FirstSeen).TotalSeconds < 120) continue;
                if (!File.Exists(path)) { _pending.TryRemove(path, out _); continue; }
                if (!CanRead(path) && (now - p.FirstSeen).TotalSeconds < 120) continue;
                _pending.TryRemove(path, out _);
                try { await CheckFileAsync(path, p.Pid, ct, p.FirstSeen); }
                catch (Exception ex) when (ex is not OperationCanceledException) { Log.Warn($"Kovert Guard couldn't check {path}: {ex.Message}"); }
            }
        }
    }

    private static bool CanRead(string path)
    {
        try
        {
            using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            return true;
        }
        catch { return false; }
    }

    /// <summary>Scores one file and blocks it if it's dangerous. Returns the event raised, if any.</summary>
    public async Task<GuardEvent?> CheckFileAsync(string path, int? pid = null, CancellationToken ct = default, DateTime? firstSeenUtc = null)
    {
        var started = firstSeenUtc ?? DateTime.UtcNow;
        FileInfo fi;
        try { fi = new FileInfo(path); if (!fi.Exists) return null; } // any size: large files are read in chunks
        catch { return null; }
        // Skip a file checked before only if it's provably the same file (a changed file always gets a new stamp).
        var stamp = FileStamp.Read(path);
        if (stamp is { } st && _seen.TryGetValue(path, out var seen) && seen == st) return null;
        if (stamp is { } st2) _seen[path] = st2;
        if (_seen.Count > 20000) _seen.Clear();

        await _analyzeGate.WaitAsync(ct);
        try
        {
            Bump(ref _files, nameof(FilesChecked));
            var ctx = new ScanContext(new ScanOptions { Mode = ScanMode.Custom, UpdateDefinitions = false }, null, ct) { DefenderPrefs = _prefs };
            var ev = new FileEvidence(path);
            FileAnalyzer.Analyze(ctx, ev);
            if (ev.Sha256 is not null && _allowed.Contains(ev.Sha256)) return null;
            if (_allowed.Contains(path)) return null;
            var score = FileAnalyzer.Score(ev);

            string? threat = null;
            if (score >= 60 && Options.VerifyWithDefender && _mpcmdrun is not null)
            {
                var (detected, name) = await Defender.ScanFileAsync(_mpcmdrun, path, ct);
                if (detected == true) { threat = name; score = 100; }
            }
            var sev = FileAnalyzer.SeverityFor(score);
            if (sev is null || sev < Severity.High) return null;

            var reasons = ev.Signals.OrderByDescending(s => s.Weight).Select(s => s.Reason).Distinct().ToList();
            if (threat is not null) reasons.Insert(0, $"Microsoft Defender identifies it as {threat}");
            var name0 = System.IO.Path.GetFileName(path);
            var e = new GuardEvent
            {
                Kind = GuardKind.File, Severity = sev.Value, Score = score, Path = path, Sha256 = ev.Sha256, Reasons = reasons,
                Confidence = threat is not null ? Confidence.Confirmed : ev.ConfidenceFor(score),
                Title = threat is not null ? $"{threat} found in {name0}" : $"Dangerous file: {name0}",
                Detail = $"Appeared in {System.IO.Path.GetDirectoryName(path)}",
            };
            // A file inside a signed app's install, flagged by heuristics alone, waits for the user (see AppBundles.SignedAppHome).
            var home = sev == Severity.Critical && Options.AutoBlock ? AppBundles.SignedAppHome(path, ev.SignalsSnapshot()) : null;
            if (sev == Severity.Critical && Options.AutoBlock && home is null)
                await QuarantineAsync(e);
            else
                e.Action = home is null ? "Waiting for your decision" : $"Waiting for your decision (part of {home})";
            e.LatencyMs = (int)(DateTime.UtcNow - started).TotalMilliseconds;
            Raise(e);
            return e;
        }
        finally
        {
            _analyzeGate.Release();
            Metrics.Files.Add(DateTime.UtcNow - started);
        }
    }

    // ------------------------------------------------------------------ processes

    private void StartProcessWatcher()
    {
        // Event-driven trace (needs admin) first, polling fallback otherwise.
        try
        {
            var w = new ManagementEventWatcher(new WqlEventQuery("SELECT * FROM Win32_ProcessStartTrace"));
            w.EventArrived += (_, e) => OnProcessStarted(
                Convert.ToInt32(e.NewEvent["ProcessID"]), Convert.ToInt32(e.NewEvent["ParentProcessID"]), null, null, EventTime(e.NewEvent));
            w.Stopped += (_, _) => OnProcessWatcherStopped(w);
            w.Start();
            _procWatcher = w;
            ProcessMode = "(live trace)";
            return;
        }
        catch (Exception ex) { Log.Info("Process trace unavailable, using polling: " + ex.Message); }
        try
        {
            var w = new ManagementEventWatcher(new WqlEventQuery("__InstanceCreationEvent", TimeSpan.FromSeconds(1), "TargetInstance ISA 'Win32_Process'"));
            w.EventArrived += (_, e) =>
            {
                var ti = (ManagementBaseObject)e.NewEvent["TargetInstance"];
                OnProcessStarted(Convert.ToInt32(ti["ProcessId"]), Convert.ToInt32(ti["ParentProcessId"]), ti["ExecutablePath"] as string, ti["CommandLine"] as string, EventTime(e.NewEvent));
            };
            w.Stopped += (_, _) => OnProcessWatcherStopped(w);
            w.Start();
            _procWatcher = w;
            ProcessMode = "(polling)";
        }
        catch (Exception ex)
        {
            ProcessMode = "(unavailable)";
            Log.Warn("Kovert Guard can't watch processes: " + ex.Message);
        }
    }

    /// <summary>WMI can drop a subscription (service restart, provider crash). Start a new one unless we stopped it.</summary>
    private void OnProcessWatcherStopped(ManagementEventWatcher w)
    {
        if (!Running || !ReferenceEquals(w, _procWatcher) || _cts is null || _procRestarts > 20) return;
        _procRestarts++;
        Log.Warn("Kovert Guard: Windows stopped the process watcher — reconnecting.");
        ProcessMode = "(reconnecting)";
        var token = _cts.Token;
        _ = Task.Run(async () =>
        {
            try { await Task.Delay(TimeSpan.FromSeconds(5), token); } catch { return; }
            try { w.Dispose(); } catch { }
            if (!token.IsCancellationRequested) StartProcessWatcher();
        });
    }

    /// <summary>When Windows saw the process start (the event's TIME_CREATED), for the time-to-verdict metric.</summary>
    private static DateTime EventTime(ManagementBaseObject ev)
    {
        try
        {
            if (ev["TIME_CREATED"] is ulong ft && ft > 0) return DateTime.FromFileTimeUtc((long)ft);
        }
        catch { }
        return DateTime.UtcNow;
    }

    private void OnProcessStarted(int pid, int parent, string? image, string? cmd, DateTime startedUtc)
    {
        Bump(ref _procs, nameof(ProcessesChecked));
        if (_ownTree.ContainsKey(parent)) { _ownTree[pid] = 0; return; } // our own PowerShell/schtasks helpers
        _ = Task.Run(() =>
        {
            try
            {
                image ??= ProcessUtil.ImagePath(pid);
                cmd ??= QueryCommandLine(pid);
                EvaluateProcess(pid, image, cmd, parent, startedUtc);
                var took = DateTime.UtcNow - startedUtc;
                if (took >= TimeSpan.Zero && took < TimeSpan.FromMinutes(5)) Metrics.Processes.Add(took);
            }
            catch (Exception ex) { Log.Warn($"Kovert Guard process check failed for {pid}: {ex.Message}"); }
        });
    }

    private static string? QueryCommandLine(int pid)
    {
        try
        {
            using var s = new ManagementObjectSearcher($"SELECT CommandLine FROM Win32_Process WHERE ProcessId = {pid}");
            foreach (ManagementObject o in s.Get()) using (o) return o["CommandLine"] as string;
        }
        catch { }
        return null;
    }

    /// <summary>How alarming each command-line behaviour is on its own; combined they add up.</summary>
    private static readonly Dictionary<string, int> CmdWeights = new()
    {
        ["Runs Base64-encoded (hidden) PowerShell"] = 30,
        ["Runs PowerShell in a hidden window"] = 20,
        ["Executes code built or downloaded at runtime (IEX)"] = 15,
        ["Downloads content from the internet"] = 10,
        ["mshta running a remote or inline script"] = 50,
        ["regsvr32 loading a remote scriptlet"] = 70,
        ["rundll32 executing inline JavaScript"] = 70,
        ["certutil abused as a downloader"] = 45,
        ["bitsadmin abused as a downloader"] = 25,
        ["Decodes a Base64 payload"] = 10,
        ["Changes Microsoft Defender settings"] = 35,
        ["Deletes shadow copies (ransomware behaviour)"] = 100,
        ["Disables Windows recovery (ransomware behaviour)"] = 90,
        ["Deletes Windows backups (ransomware behaviour)"] = 90,
        ["Script captures keystrokes"] = 30,
        ["Uses finger.exe to pull commands from a server (CrashFix/ClickFix)"] = 70,
        ["Runs a hidden console (conhost --headless)"] = 25,
        ["Downloads a script and runs it straight away"] = 40,
        ["Installs an MSI straight from the internet"] = 40,
        ["Hides the command behind a fake \"verification\" comment (ClickFix)"] = 25,
        ["Runs a file from a remote WebDAV share"] = 40,
    };

    public static (int Score, List<string> Reasons) ScoreCommandLine(string? cmd)
    {
        var reasons = CommandLine.Suspicious(cmd);
        var score = Math.Min(100, reasons.Sum(r => CmdWeights.GetValueOrDefault(r, 10)));
        return (score, reasons);
    }

    /// <summary>Decides what to do about a process that just started. Public so the self-test can drive it.</summary>
    public GuardEvent? EvaluateProcess(int pid, string? image, string? cmd, int parentPid = 0, DateTime? startedUtc = null)
    {
        int? Latency() => startedUtc is { } t ? (int)Math.Max(0, (DateTime.UtcNow - t).TotalMilliseconds) : null;
        if (image is not null && KnownLocations.IsSelf(image)) return null;

        // Process hollowing: a .NET Framework tool started bare by a program from a user folder.
        if (CommandLine.IsDotNetFrameworkTool(image) && CommandLine.HasNoArguments(cmd, image))
        {
            var parentPath = parentPid > 0 ? ProcessUtil.ImagePath(parentPid) : null;
            var loaderInUserFolder = parentPath is not null && KnownLocations.IsUserWritable(parentPath) && !KnownLocations.IsSelf(parentPath);
            var name = System.IO.Path.GetFileName(image)!;
            var hollowReasons = new List<string>
            {
                $"{name} (a .NET Framework tool) was started with no arguments — the classic setup for process hollowing",
                parentPath is null ? "Started by a program that exited immediately" : $"Started by {parentPath}",
            };
            var critical = loaderInUserFolder || parentPath is null;
            var he = new GuardEvent
            {
                Kind = GuardKind.Process, Severity = critical ? Severity.Critical : Severity.High, Score = critical ? 92 : 70,
                Path = parentPath ?? image, Reasons = hollowReasons,
                Title = $"Blocked process hollowing ({name})",
                Detail = Trim(cmd, 300),
            };
            if (critical && Options.AutoBlock)
            {
                var killed = Kill(pid);
                he.Action = killed ? $"Stopped {name} before the hidden code could run" : "Tried to stop it (it had already exited)";
                if (killed) Bump(ref _blocked, nameof(ThreatsBlocked));
                if (loaderInUserFolder)
                {
                    try { using var parentProc = Process.GetProcessById(parentPid); parentProc.Kill(true); } catch { }
                    Queue(parentPath!); // the loader file gets the full check (and quarantine if it scores critical)
                }
                he.Resolved = true;
            }
            else he.Action = "Allowed — review it";
            he.LatencyMs = Latency();
            Raise(he);
            return he;
        }

        var (score, reasons) = ScoreCommandLine(cmd);
        // SigmaHQ high/critical process-creation rules: an alert on their own, a kill only when the command line
        // heuristics agree (the two are independent, so together they're strong evidence).
        List<SigmaLite.Rule> sigma;
        try { sigma = SigmaIntel.MatchProcess(image, cmd, parentPid > 0 ? ProcessUtil.ImagePath(parentPid) : null); }
        catch (Exception ex) { Log.Warn("Sigma check failed: " + ex.Message); sigma = new(); }
        if (sigma.Count > 0)
        {
            var sigmaScore = SigmaIntel.LiveScore(sigma);
            score = Math.Min(100, Math.Max(score, sigmaScore) + (score > 0 ? 15 : 0));
            reasons.AddRange(sigma.OrderByDescending(r => r.LevelRank).Take(3).Select(SigmaIntel.Describe));
        }
        if (score >= 60)
        {
            var sev = FileAnalyzer.SeverityFor(score)!.Value;
            var name = image is null ? $"process {pid}" : System.IO.Path.GetFileName(image);
            var e = new GuardEvent
            {
                Kind = GuardKind.Process, Severity = sev, Score = score, Path = image, Reasons = reasons,
                Title = sev == Severity.Critical ? $"Blocked a dangerous command ({name})" : $"Suspicious command ({name})",
                Detail = Trim(cmd, 300),
            };
            if (sev == Severity.Critical && Options.AutoBlock)
            {
                var killed = Kill(pid);
                e.Action = killed ? "Stopped before it could finish" : "Tried to stop it (it had already exited)";
                e.Resolved = true;
                if (killed) Bump(ref _blocked, nameof(ThreatsBlocked));
            }
            else e.Action = "Allowed — review it";
            e.LatencyMs = Latency();
            Raise(e);
            return e;
        }

        // programs started from user-writable folders get the full file check (and are stopped if critical)
        if (image is not null && KnownLocations.IsUserWritable(image)) Queue(image, pid);
        return null;
    }

    private static bool Kill(int pid)
    {
        try
        {
            using var p = Process.GetProcessById(pid);
            p.Kill(entireProcessTree: true);
            return true;
        }
        catch { return false; }
    }

    private static string Trim(string? s, int max) => s is null ? "" : s.Length <= max ? s : s[..max] + "…";

    // ------------------------------------------------------------------ startup entries (Run keys, Startup folders, scheduled tasks, services)

    private Dictionary<string, StartupEntry> _quickBaseline = new(StringComparer.OrdinalIgnoreCase);
    private Dictionary<string, StartupEntry> _deepBaseline = new(StringComparer.OrdinalIgnoreCase);

    private static string IdOf(StartupEntry e) => $"{e.Source}|{e.Location}";

    private Dictionary<string, StartupEntry> Snapshot(bool deep)
    {
        var profiles = Options.Scope == GuardScope.SystemOnly ? _profiles : null;
        var list = deep
            ? StartupModule.CollectTasks().Concat(StartupModule.CollectServices())
            : StartupModule.CollectRunKeys(profiles).Concat(StartupModule.CollectStartupFolders(profiles));
        var map = new Dictionary<string, StartupEntry>(StringComparer.OrdinalIgnoreCase);
        foreach (var e in list) map[IdOf(e)] = e;
        return map;
    }

    private async Task StartupLoopAsync(CancellationToken ct)
    {
        int tick = 0;
        while (!ct.IsCancellationRequested)
        {
            try { await Task.Delay(TimeSpan.FromSeconds(8), ct); } catch { return; }
            Beat("startup");
            try
            {
                var quick = Snapshot(deep: false);
                List<StartupEntry> fresh;
                lock (_baselineLock)
                {
                    fresh = quick.Where(x => !_quickBaseline.TryGetValue(x.Key, out var old) || old.Command != x.Value.Command).Select(x => x.Value).ToList();
                    _quickBaseline = quick;
                }
                foreach (var e in fresh) await OnStartupEntryAsync(e, ct);

                if (++tick % 4 == 0) // tasks and services: every ~30 s
                {
                    var deep = Snapshot(deep: true);
                    foreach (var (id, e) in deep)
                        if (!_deepBaseline.TryGetValue(id, out var old) || old.Command != e.Command) await OnStartupEntryAsync(e, ct);
                    _deepBaseline = deep;
                }
            }
            catch (Exception ex) when (ex is not OperationCanceledException) { Log.Warn("Kovert Guard startup check failed: " + ex.Message); }
        }
    }

    /// <summary>Judges a new or changed auto-start entry. Public so the self-test can feed it one.</summary>
    public async Task<GuardEvent?> OnStartupEntryAsync(StartupEntry se, CancellationToken ct = default)
    {
        var id = IdOf(se);
        var target = se.Payload ?? se.Exe;
        if (target is not null && KnownLocations.IsSelf(target)) return null;
        if (_allowed.Contains(id)) return null;

        int score = 0;
        string? sha = null;
        bool trusted = false;
        var reasons = new List<string> { $"New {se.Source.ToLowerInvariant()}: {se.Name}" };
        if (target is not null && File.Exists(target))
        {
            var ctx = new ScanContext(new ScanOptions { Mode = ScanMode.Custom, UpdateDefinitions = false }, null, ct) { DefenderPrefs = _prefs };
            var ev = new FileEvidence(target);
            FileAnalyzer.Analyze(ctx, ev);
            ev.Add(new Signal(SignalKind.Persistence, W.Persistence, $"Set to start automatically ({se.Source})"));
            if (se.HiddenTask && KnownLocations.IsUserWritable(target))
                ev.Add(new Signal(SignalKind.HiddenTask, W.HiddenTask, "Launched by a hidden scheduled task"));
            StartupModule.AddInterpreterSignals(ev, se.Exe, se.Payload);
            score = FileAnalyzer.Score(ev);
            sha = ev.Sha256;
            trusted = ev.Signature?.IsTrusted == true && !KnownLocations.IsUserWritable(target);
            lock (ev.Signals) reasons.AddRange(ev.Signals.OrderByDescending(s => s.Weight).Select(s => s.Reason).Distinct());
            if (ev.Signature?.IsTrusted == true) reasons.Insert(1, $"Signed by {ev.Signature.Signer}");
        }
        var (cmdScore, cmdReasons) = ScoreCommandLine(se.Command);
        score = Math.Max(score, cmdScore);
        reasons.AddRange(cmdReasons);
        var sev = FileAnalyzer.SeverityFor(score) ?? Severity.Low;

        // Windows Update and installers add signed services/tasks all the time — log those, don't alert.
        if (sev == Severity.Low && (trusted || se.Source is "Service" or "Driver") && cmdScore == 0)
        {
            Log.Info($"Kovert Guard: new {se.Source.ToLowerInvariant()} {se.Name} looks fine ({target}).");
            return null;
        }

        var e = new GuardEvent
        {
            Kind = GuardKind.Startup, Severity = sev, Score = score, Path = target, Sha256 = sha, Reasons = reasons,
            StartupKey = id, StartupValue = se.Location,
            StartupRemove = se.Remove,
            Title = $"New {se.Source.ToLowerInvariant()}: {se.Name.TrimStart('\\')}",
            Detail = Trim(se.Command, 300),
        };
        if (sev == Severity.Critical && Options.AutoBlock)
        {
            await RemoveStartupAsync(e);
            if (target is not null && File.Exists(target) && e.VaultId is not null)
                await SafeOps.WithVaultAsync($"Kovert Guard: {System.IO.Path.GetFileName(target)}", "Kovert Guard", "Program behind a dangerous startup entry",
                    tx => SafeOps.RemoveFileAsync(tx, target, ct));
        }
        else
            e.Action = sev >= Severity.Medium ? "Allowed — review it" : "Looks fine (signed or low risk)";
        if (sev < Severity.Medium) e.Resolved = true;
        Raise(e);
        return e;
    }

    // ------------------------------------------------------------------ Defender + paste-and-run watch

    private static Dictionary<string, string> SnapshotPaste()
    {
        var map = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (var key in new[] { Scanning.Modules.ThreatHuntModule.RunMruKey, Scanning.Modules.ThreatHuntModule.TypedPathsKey })
            foreach (var (name, value) in Reg.Values(key))
                if (!name.Equals("MRUList", StringComparison.OrdinalIgnoreCase))
                    map[$"{key}|{name}"] = value?.ToString() ?? "";
        return map;
    }

    private async Task WatchLoopAsync(CancellationToken ct)
    {
        var paste = SnapshotPaste();
        HashSet<string>? exclusions = null;
        bool? realtime = null;
        var lastDefender = DateTime.MinValue;
        var lastDns = DateTime.MinValue;
        // Re-alert after a day if it's still happening; bounded so a busy PC can't grow these forever.
        var dnsSeen = new RecentKeys(TimeSpan.FromHours(24), 10_000);
        var lastNet = DateTime.MinValue;
        var lastHunt = DateTime.UtcNow;
        var c2Seen = new RecentKeys(TimeSpan.FromHours(24), 10_000);
        var lastExt = DateTime.MinValue;
        HashSet<string>? extSeen = null;
        var lastDrivers = DateTime.MinValue;
        HashSet<string>? driversSeen = null;
        HashSet<string>? providersSeen = null;
        while (!ct.IsCancellationRequested)
        {
            try { await Task.Delay(TimeSpan.FromSeconds(6), ct); } catch { return; }
            Beat("watch");
            try
            {
                var user = Options.Scope != GuardScope.SystemOnly;
                var system = Options.Scope != GuardScope.UserOnly;
                if (Options.Processes && user)
                {
                    var now = SnapshotPaste();
                    foreach (var (id, value) in now)
                        if (!paste.TryGetValue(id, out var old) || old != value) OnPasted(id, value);
                    paste = now;
                }

                if (Options.Processes && system && (DateTime.UtcNow - lastDns).TotalSeconds >= 120)
                {
                    lastDns = DateTime.UtcNow;
                    var bad = await DnsHistory.FindAsync(ct);
                    foreach (var b in bad.Where(b => dnsSeen.TryAdd(b.Name)))
                        OnBadLookup(b);
                }

                if (Options.Processes && system && (DateTime.UtcNow - lastNet).TotalSeconds >= 30)
                {
                    lastNet = DateTime.UtcNow;
                    var conns = TcpTable.Get();
                    NetworkHistory.Record(conns, ProcessUtil.ImagePath);
                    foreach (var conn in conns)
                        if (conn.IsActive && conn.Pid != Environment.ProcessId && NetworkIntel.Match(conn.RemoteIp, conn.RemotePort) is { } server
                            && c2Seen.TryAdd($"{conn.Pid}|{server.Ip}"))
                            await OnC2ConnectionAsync(conn, server);
                }

                // Servers added to the lists since: did anything here already talk to one? (Every 30 minutes and after intel updates.)
                if (Options.Processes && system && (DateTime.UtcNow - lastHunt).TotalMinutes >= 30)
                {
                    lastHunt = DateTime.UtcNow;
                    RetroHunt();
                }

                if (system && (DateTime.UtcNow - lastExt).TotalMinutes >= 10)
                {
                    lastExt = DateTime.UtcNow;
                    var bad = Options.Scope == GuardScope.SystemOnly
                        ? _profiles.SelectMany(p => Scanning.Modules.AppTamperModule.CheckKnownBadExtensions(p.LocalAppData)).ToList()
                        : Scanning.Modules.AppTamperModule.CheckKnownBadExtensions();
                    if (extSeen is not null)
                        foreach (var f in bad.Where(f => !extSeen.Contains(f.Key))) OnFindingAsEvent(f, GuardKind.Web);
                    extSeen = bad.Select(f => f.Key).ToHashSet();
                }

                if (Options.Startup && system && (DateTime.UtcNow - lastDrivers).TotalSeconds >= 60)
                {
                    lastDrivers = DateTime.UtcNow;
                    var drivers = Scanning.Modules.DriverModule.Enumerate();
                    var now = drivers.Select(d => d.Path).ToHashSet(StringComparer.OrdinalIgnoreCase);
                    if (driversSeen is not null)
                        foreach (var d in drivers.Where(d => !driversSeen.Contains(d.Path)))
                            if (Scanning.Modules.DriverModule.Check(d, PeAnalyzer.Sha256(d.Path)) is { } f)
                                OnFindingAsEvent(f, GuardKind.Startup);
                    driversSeen = now;
                }

                if (Options.WatchDefender && system && (DateTime.UtcNow - lastDefender).TotalSeconds >= 60)
                {
                    lastDefender = DateTime.UtcNow;
                    var status = await Defender.GetStatusAsync(ct);
                    if (status.Available)
                    {
                        if (realtime == true && !status.RealTime) OnDefenderOff();
                        realtime = status.RealTime;
                    }

                    // A new antivirus or AMSI registration: run the same checks as a scan right away (defendnot registers a fake
                    // antivirus so Windows switches Defender off; rogue AMSI providers load into every PowerShell).
                    var providers = SecurityProviders.Snapshot();
                    if (providersSeen is not null && providers.Except(providersSeen).Any())
                    {
                        var added = string.Join(", ", providers.Except(providersSeen));
                        Log.Warn("Kovert Guard: new security provider registration: " + added);
                        var (avFindings, _) = SecurityProviders.CheckAntivirus(await Defender.GetAvProductsAsync(ct), status);
                        foreach (var f in avFindings.Where(f => f.Severity >= Severity.Medium)) OnFindingAsEvent(f, GuardKind.Defender);
                        foreach (var f in SecurityProviders.CheckAmsi(SecurityProviders.DefenderActive(status)).Where(f => f.Severity >= Severity.Medium))
                            OnFindingAsEvent(f, GuardKind.Defender);
                    }
                    providersSeen = providers;
                    var prefs = await Defender.GetPrefsAsync(ct);
                    _prefs = prefs;
                    if (prefs.ExclusionsReadable)
                    {
                        var ratings = Scanning.Modules.ExclusionModule.RateAll(prefs).ToList();
                        var current = ratings.Select(r => $"{r.Kind}|{r.Value}").ToHashSet(StringComparer.OrdinalIgnoreCase);
                        if (exclusions is not null)
                            foreach (var r in ratings.Where(r => !exclusions.Contains($"{r.Kind}|{r.Value}")))
                                await OnExclusionAddedAsync(r);
                        exclusions = current;
                    }
                }
            }
            catch (Exception ex) when (ex is not OperationCanceledException) { Log.Warn("Kovert Guard watch failed: " + Log.Describe(ex)); }
        }
    }

    /// <summary>Public so the self-test can feed it a planted Run-box entry.</summary>
    public GuardEvent? OnPasted(string id, string value)
    {
        var cmd = value.EndsWith(@"\1") ? value[..^2] : value;
        if (Scanning.Modules.ThreatHuntModule.Rate(cmd) is not { } r) return null;
        var key = id[..id.IndexOf('|')];
        var name = id[(id.IndexOf('|') + 1)..];
        var where = key.EndsWith("RunMRU") ? "the Run box (Win+R)" : "File Explorer's address bar";
        var sev = r.Score >= 85 ? Severity.Critical : r.Score >= 60 ? Severity.High : Severity.Medium;
        var e = new GuardEvent
        {
            Kind = GuardKind.Paste, Severity = sev, Score = r.Score, Reasons = r.Reasons,
            Title = $"A command was just pasted into {where}",
            Detail = Trim(cmd, 300),
            UndoLabel = "Clear entry",
            UndoAction = () => SafeOps.WithVaultAsync($"Pasted command in {where}", "Threat", Trim(cmd, 200), tx => SafeOps.DeleteRegistryValueAsync(tx, key, name)),
        };
        e.Action = sev >= Severity.High
            ? "If a website told you to paste this (\"verify you're human\", \"fix the error\"), it was an attack — run a Full scan now"
            : "Review it — did you type this yourself?";
        Raise(e);
        return e;
    }

    private void OnBadLookup(BadLookup bad)
    {
        var webOn = WebShield.IsEnabled;
        var e = new GuardEvent
        {
            Kind = GuardKind.Web, Severity = Severity.High, Score = 70, Path = null,
            Title = $"Something on this PC contacted a known malware/phishing domain: {bad.Name}",
            Detail = $"Resolved to {bad.Address}. A browser tab or a program talked to it in the last few minutes.",
            Reasons = new[] { $"{bad.ListedAs} is on the malware/phishing block list", "If you just opened a link, close that page and don't type anything into it" },
            UndoLabel = webOn ? null : "Turn on Web Shield",
            UndoAction = webOn ? null : () => WebShield.EnableAsync(),
        };
        e.Action = webOn ? "Run a Full scan to find the program behind it" : "Turn on Web Shield to block these domains, then run a Full scan";
        Raise(e);
    }

    /// <summary>
    /// Checks the network history against the current attack-server lists and alerts once for each program that
    /// talked to a server listed since. Public so the self-test and the intel refresh can run it.
    /// </summary>
    public List<GuardEvent> RetroHunt()
    {
        var events = new List<GuardEvent>();
        foreach (var (r, server) in NetworkHistory.RetroHunt())
        {
            var name = r.Program.Contains('\\') ? System.IO.Path.GetFileName(r.Program) : r.Program;
            var e = new GuardEvent
            {
                Kind = GuardKind.Process, Severity = server.Source == "c2intel" ? Severity.Medium : Severity.High,
                Score = server.Source == "c2intel" ? 55 : 75, Confidence = IntelSources.ConfidenceFor(server.Source),
                Path = r.Program.Contains('\\') ? r.Program : null,
                Title = $"{name} talked to a server now listed as {server.Family} command-and-control",
                Detail = $"{r.RemoteIp}:{r.RemotePort}, first seen {r.FirstSeenUtc.ToLocalTime():MMM d, h:mm tt}, last seen {r.LastSeenUtc.ToLocalTime():MMM d, h:mm tt}. " +
                         $"{NetworkIntel.SourceName(server.Source)} listed this server after that.",
                Reasons = new[]
                {
                    $"Remote address {r.RemoteIp}:{r.RemotePort} is now on {NetworkIntel.SourceName(server.Source)}'s list ({server.Family})",
                    $"Seen {Fmt.Count(r.Seen, "time")} in the network history",
                },
                Action = "Run a Full scan; if it found something, change your passwords from another device",
            };
            Raise(e);
            events.Add(e);
        }
        return events;
    }

    /// <summary>A program on this PC has a live connection to a botnet command server.</summary>
    public async Task<GuardEvent> OnC2ConnectionAsync(TcpTable.Connection conn, C2Server server)
    {
        var f = Scanning.Modules.ThreatHuntModule.C2Finding(conn, server);
        var e = OnFindingAsEvent(f, GuardKind.Process, raise: false);
        // Only auto-stop unsigned programs in user folders: a signed app or system process gets a decision instead.
        if (Options.AutoBlock && f.Severity == Severity.Critical && f.Fix is not null && f.Location is { } exe && KnownLocations.IsUserWritable(exe) && !FileTrust.Check(exe).IsTrusted)
            await QuarantineAsync(e);
        Raise(e);
        return e;
    }

    /// <summary>Turns a scan finding (with its fix) into a Kovert Guard alert.</summary>
    private GuardEvent OnFindingAsEvent(Scanning.Finding f, GuardKind kind, bool raise = true)
    {
        var e = new GuardEvent
        {
            Kind = kind, Severity = f.Severity, Score = f.Score, Title = f.Title, Detail = f.Detail, Reasons = f.Reasons,
            Confidence = f.Confidence,
            UndoLabel = f.Fix?.Label,
            UndoAction = f.Fix is null ? null : () => f.Fix.Run(CancellationToken.None),
        };
        e.Action = f.Fix is null ? "Review it — see the details" : "Waiting for your decision";
        if (raise) Raise(e);
        return e;
    }

    private void OnDefenderOff()
    {
        var e = new GuardEvent
        {
            Kind = GuardKind.Defender, Severity = Severity.High, Score = 70,
            Title = "Microsoft Defender's real-time protection was turned off",
            Detail = "Fake cheats, cracks and \"executors\" tell you to switch Defender off first so their stealer isn't caught.",
            Reasons = new[] { "Real-time protection went from on to off", "If you didn't do this on purpose, something on this PC did" },
            UndoLabel = "Turn back on",
            UndoAction = () => Defender.RunAsync("Set-MpPreference -DisableRealtimeMonitoring $false", "Real-time protection is back on."),
        };
        e.Action = "Turn it back on unless you switched it off on purpose";
        Raise(e);
    }

    private async Task OnExclusionAddedAsync(Scanning.Modules.ExclusionModule.ExclusionRating r)
    {
        var sev = r.Severity switch { Severity.Critical => Severity.Critical, Severity.High => Severity.High, Severity.Info => Severity.Low, _ => Severity.Medium };
        var e = new GuardEvent
        {
            Kind = GuardKind.Defender, Severity = sev, Score = sev == Severity.Critical ? 90 : sev == Severity.High ? 70 : 40,
            Title = $"New Microsoft Defender exclusion: {r.Value}",
            Detail = $"{r.Kind} exclusion — Defender will no longer scan it.",
            Reasons = new[] { r.Reason, "Malware and fake-cheat instructions add exclusions so Defender ignores the stealer" },
            UndoLabel = "Remove exclusion",
            UndoAction = () => Scanning.Modules.ExclusionModule.RemoveAsync(r),
        };
        if (sev == Severity.Critical && Options.AutoBlock)
        {
            var res = await Scanning.Modules.ExclusionModule.RemoveAsync(r);
            e.Action = res.Success ? "Removed automatically (backup in the Recovery Vault)" : "Couldn't remove it: " + res.Message;
            e.Resolved = res.Success;
        }
        else e.Action = "Remove it unless you added it on purpose (e.g. for a game or FiveM folder)";
        Raise(e);
    }

    // ------------------------------------------------------------------ actions (also used from the UI)

    public async Task<FixResult> QuarantineAsync(GuardEvent e)
    {
        if (e.UndoAction is not null)
        {
            var u = await e.UndoAction();
            if (u.Success) { e.Action = u.Message; e.Resolved = true; }
            else e.Action = "Couldn't undo: " + u.Message;
            return u;
        }
        if (e.Kind == GuardKind.Startup) return await RemoveStartupAsync(e);
        if (e.Path is null || !File.Exists(e.Path)) { e.Resolved = true; e.Action = "Already gone"; return FixResult.Ok("Already gone."); }
        string? id = null;
        var r = await SafeOps.WithVaultAsync($"Kovert Guard: {System.IO.Path.GetFileName(e.Path)}", "Kovert Guard",
            string.Join("; ", e.Reasons.Take(4)), async tx =>
            {
                var res = await SafeOps.RemoveFileAsync(tx, e.Path);
                id = tx.Id;
                return res;
            });
        if (r.Success) { e.VaultId = id; e.Action = "Quarantined in the Recovery Vault"; e.Resolved = true; }
        else e.Action = "Couldn't quarantine: " + r.Message;
        return r;
    }

    private async Task<FixResult> RemoveStartupAsync(GuardEvent e)
    {
        string? id = null;
        var r = await SafeOps.WithVaultAsync($"Kovert Guard: {e.Title}", "Kovert Guard", string.Join("; ", e.Reasons.Take(4)), async tx =>
        {
            FixResult res;
            if (e.StartupRemove is not null) res = await e.StartupRemove(tx, CancellationToken.None);
            else res = FixResult.Fail("This alert is from an earlier session — remove the entry from the scan results instead.");
            id = tx.Id;
            return res;
        });
        if (r.Success) { e.VaultId = id; e.Action = "Startup entry removed (saved in the vault)"; e.Resolved = true; }
        else e.Action = "Couldn't remove: " + r.Message;
        return r;
    }

    public async Task<FixResult> RestoreAsync(GuardEvent e)
    {
        if (e.VaultId is null) return FixResult.Fail("Nothing to restore.");
        var r = await RecoveryVault.RestoreAsync(e.VaultId);
        if (r.Success)
        {
            Allow(e);
            e.VaultId = null;
            e.Action = "Restored and allowed";
        }
        return r;
    }

    /// <summary>Trust this file/entry from now on.</summary>
    public void Allow(GuardEvent e)
    {
        if (e.Sha256 is not null && e.Kind != GuardKind.Startup) _allowed.Add(e.Sha256);
        else if (e.Kind == GuardKind.Startup && e.StartupKey is not null)
            _allowed.Add(e.StartupKey);
        else if (e.Path is not null) _allowed.Add(e.Path);
        e.Resolved = true;
        if (e.VaultId is null) e.Action = "Allowed by you";
        try
        {
            Directory.CreateDirectory(AppPaths.State);
            File.WriteAllText(AllowFile, JsonSerializer.Serialize(_allowed.ToList()));
        }
        catch { }
    }

    private static HashSet<string> LoadAllowed()
    {
        try
        {
            if (File.Exists(AllowFile))
                return new HashSet<string>(JsonSerializer.Deserialize<List<string>>(File.ReadAllText(AllowFile)) ?? new(), StringComparer.OrdinalIgnoreCase);
        }
        catch { }
        return new(StringComparer.OrdinalIgnoreCase);
    }
}
