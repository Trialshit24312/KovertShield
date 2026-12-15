using System.Collections.ObjectModel;
using System.Diagnostics;
using System.Net;
using System.Text;
using System.Windows.Input;
using KovertShield.Core;
using KovertShield.Core.Mvvm;
using KovertShield.Core.Scanning;
using KovertShield.Core.Security;
using KovertShield.Core.Tuning;
using KovertShield.Core.Ipc;
using KovertShield.Core.Service;

namespace KovertShield.ViewModels;

public sealed class PhaseItem : ObservableBase
{
    private PhaseStatus _status;
    private string _detail = "";

    public PhaseItem(string name, string description)
    {
        Name = name;
        Description = description;
    }

    public string Name { get; }
    public string Description { get; }
    public PhaseStatus Status
    {
        get => _status;
        set { if (Set(ref _status, value)) { OnPropertyChanged(nameof(Glyph)); OnPropertyChanged(nameof(IsRunning)); } }
    }
    public string Detail { get => _detail; set => Set(ref _detail, value); }
    public bool IsRunning => Status == PhaseStatus.Running;
    public string Glyph => Status switch
    {
        PhaseStatus.Done => "",
        PhaseStatus.Failed => "",
        PhaseStatus.Running => "",
        PhaseStatus.Skipped => "",
        _ => "",
    };
}

public sealed class ScanViewModel : ObservableBase, IPage
{
    private readonly SharedState _state;
    private CancellationTokenSource? _cts;
    private bool _isScanning;
    private bool _hasResults;
    private double _progress;
    private string _phase = "";
    private string _item = "";
    private int _files;
    private string _elapsed = "";
    private string _filter = "All";
    private string _summary = "";
    private ScanMode _mode = ScanMode.Quick;
    private string? _customPath;
    private bool _isFixing;
    private readonly List<Finding> _all = new();

    public ScanViewModel(SharedState state)
    {
        _state = state;
        foreach (var m in ScanEngine.CreateModules()) Phases.Add(new PhaseItem(m.Name, m.Description));
        StartCommand = new RelayCommand(p =>
        {
            var mode = p is string s && Enum.TryParse<ScanMode>(s, out var m) ? m : Mode;
            Start(mode);
        }, _ => !IsScanning && !IsFixing);
        CancelCommand = new RelayCommand(() => _cts?.Cancel(), () => IsScanning);
        FixSelectedCommand = new AsyncRelayCommand(FixSelectedAsync, () => !IsScanning && !IsFixing);
        FixOneCommand = new AsyncRelayCommand(p => p is Finding f ? FixAsync(new[] { f }) : Task.CompletedTask);
        IgnoreCommand = new RelayCommand(p =>
        {
            if (p is not Finding f) return;
            IgnoreList.Add(f.Key);
            f.Status = FindingStatus.Ignored;
            f.IsSelected = false;
            Log.Info($"Ignored: {f.Title}");
        });
        SelectAllCommand = new RelayCommand(() =>
        {
            var target = !Visible.Where(f => f.CanFix && !f.ManualOnly).All(f => f.IsSelected);
            foreach (var f in Visible.Where(f => f.CanFix && !f.ManualOnly)) f.IsSelected = target;
        });
        BrowseCommand = new RelayCommand(() =>
        {
            var p = Dialogs.PickFolder();
            if (p is not null) { CustomPath = p; Mode = ScanMode.Custom; }
        });
        FilterCommand = new RelayCommand(p => Filter = p as string ?? "All");
        ExportCommand = new RelayCommand(Export, () => HasResults);
        SendToIntelCommand = new RelayCommand(p =>
        {
            if (p is not Finding f) return;
            var file = KovertIntel.CreateSubmission(f);
            Log.Info("Intel submission written: " + file);
            Dialogs.Open(KovertIntel.SubmissionsDir);
        });
        OpenLocationCommand = new RelayCommand(p =>
        {
            if (p is Finding { Location: { } loc } && (File.Exists(loc) || Directory.Exists(loc)))
                Process.Start("explorer.exe", File.Exists(loc) ? $"/select,\"{loc}\"" : $"\"{loc}\"");
        });
    }

    public ObservableCollection<PhaseItem> Phases { get; } = new();
    public ObservableCollection<Finding> Visible { get; } = new();

    private List<RecoveryStep> _recovery = new();
    /// <summary>"What to do now" after credential-stealing threats — removing the file doesn't un-steal the passwords.</summary>
    public List<RecoveryStep> Recovery { get => _recovery; private set { if (Set(ref _recovery, value)) OnPropertyChanged(nameof(HasRecovery)); } }
    public bool HasRecovery => Recovery.Count > 0;
    public ICommand OpenUrlCommand { get; } = new RelayCommand(p => { if (p is string u && u.StartsWith("https://")) Dialogs.Open(u); });

    public ICommand StartCommand { get; }
    public ICommand CancelCommand { get; }
    public ICommand FixSelectedCommand { get; }
    public ICommand FixOneCommand { get; }
    public ICommand IgnoreCommand { get; }
    public ICommand SelectAllCommand { get; }
    public ICommand BrowseCommand { get; }
    public ICommand FilterCommand { get; }
    public ICommand ExportCommand { get; }
    public ICommand OpenLocationCommand { get; }
    public ICommand SendToIntelCommand { get; }

    public bool UpdateDefinitions { get; set; } = true;
    public bool VerifyWithDefender { get; set; } = true;
    public bool IncludeCleanup { get; set; } = true;

    public ScanMode Mode
    {
        get => _mode;
        set { if (Set(ref _mode, value)) { OnPropertyChanged(nameof(IsQuick)); OnPropertyChanged(nameof(IsFull)); OnPropertyChanged(nameof(IsCustom)); } }
    }
    public bool IsQuick { get => Mode == ScanMode.Quick; set { if (value) Mode = ScanMode.Quick; } }
    public bool IsFull { get => Mode == ScanMode.Full; set { if (value) Mode = ScanMode.Full; } }
    public bool IsCustom { get => Mode == ScanMode.Custom; set { if (value) Mode = ScanMode.Custom; } }
    public string? CustomPath { get => _customPath; set => Set(ref _customPath, value); }

    public bool IsScanning
    {
        get => _isScanning;
        private set { if (Set(ref _isScanning, value)) { OnPropertyChanged(nameof(IsIdle)); Requery(); } }
    }
    public bool IsIdle => !IsScanning;
    public bool IsFixing { get => _isFixing; private set { if (Set(ref _isFixing, value)) Requery(); } }
    public bool HasResults { get => _hasResults; private set { if (Set(ref _hasResults, value)) Requery(); } }
    public double Progress { get => _progress; private set => Set(ref _progress, value); }
    public string CurrentPhase { get => _phase; private set => Set(ref _phase, value); }
    public string CurrentItem { get => _item; private set => Set(ref _item, value); }
    public int FilesScanned { get => _files; private set => Set(ref _files, value); }
    public string Elapsed { get => _elapsed; private set => Set(ref _elapsed, value); }
    public string Summary { get => _summary; private set => Set(ref _summary, value); }

    public int CriticalCount => _all.Count(f => f.Severity == Severity.Critical && f.Status != FindingStatus.Ignored);
    public int HighCount => _all.Count(f => f.Severity == Severity.High && f.Status != FindingStatus.Ignored);
    public int MediumCount => _all.Count(f => f.Severity == Severity.Medium && f.Status != FindingStatus.Ignored);
    public int LowCount => _all.Count(f => f.Severity <= Severity.Low && f.Status != FindingStatus.Ignored);
    public int FixedCount => _all.Count(f => f.Status == FindingStatus.Fixed);

    public string Filter
    {
        get => _filter;
        set { if (Set(ref _filter, value)) RebuildVisible(); }
    }

    public Task OnShownAsync() => Task.CompletedTask;

    private void Requery()
    {
        foreach (var c in new[] { StartCommand, CancelCommand, ExportCommand })
            (c as RelayCommand)?.RaiseCanExecuteChanged();
        (FixSelectedCommand as AsyncRelayCommand)?.RaiseCanExecuteChanged();
    }

    private bool PassesFilter(Finding f) => Filter switch
    {
        "Threats" => f.Area is ScanArea.Heuristics or ScanArea.Memory or ScanArea.Startup || f.Severity >= Severity.High,
        "Security" => f.Area is ScanArea.Settings or ScanArea.Exclusions or ScanArea.Registry or ScanArea.Updates or ScanArea.System,
        "Cleanup" => f.Area == ScanArea.Cleanup,
        _ => true,
    };

    private void RebuildVisible()
    {
        Visible.Clear();
        foreach (var f in _all.Where(PassesFilter).OrderByDescending(f => f.Severity).ThenByDescending(f => f.Score))
            Visible.Add(f);
    }

    private void CountsChanged()
    {
        foreach (var n in new[] { nameof(CriticalCount), nameof(HighCount), nameof(MediumCount), nameof(LowCount), nameof(FixedCount) })
            OnPropertyChanged(n);
    }

    public IReadOnlyList<Finding> AllFindings => _all;

    public void Start(ScanMode mode) => _ = RunScanAsync(mode);

    public async Task<ScanSummary?> RunScanAsync(ScanMode mode)
    {
        if (IsScanning) return null;
        if (mode == ScanMode.Custom && string.IsNullOrWhiteSpace(CustomPath))
        {
            CustomPath = Dialogs.PickFolder();
            if (CustomPath is null) return null;
        }
        Mode = mode;
        _cts = new CancellationTokenSource();
        IsScanning = true;
        HasResults = false;
        _all.Clear();
        Visible.Clear();
        CountsChanged();
        foreach (var p in Phases) { p.Status = PhaseStatus.Pending; p.Detail = ""; }
        Progress = 0;
        Summary = "";

        var options = new ScanOptions
        {
            Mode = mode, CustomPath = CustomPath, UpdateDefinitions = UpdateDefinitions,
            VerifyWithDefender = VerifyWithDefender, IncludeRegistryCleanup = IncludeCleanup,
        };
        // With the Kovert Service running, the scan runs there (as SYSTEM, for this user) and this window only shows it.
        if (_state.Guard.ServiceMode) return await RunInServiceAsync(options);

        var modules = ScanEngine.CreateModules();
        int phaseIndex = 0;
        var progress = new Progress<ScanProgress>(p =>
        {
            CurrentPhase = p.Phase;
            CurrentItem = p.Item;
            var inPhase = p.Percent >= 0 ? p.Percent / 100.0 : 0.5;
            Progress = Math.Min(100, (phaseIndex + inPhase) * 100.0 / modules.Count);
        });
        var ctx = new ScanContext(options, progress, _cts.Token);
        ctx.FindingAdded += f => Ui.Post(() =>
        {
            _all.Add(f);
            if (PassesFilter(f)) Visible.Add(f);
            f.IsSelected = f.AutoSelect;
            CountsChanged();
        });
        var engine = new ScanEngine();
        engine.PhaseChanged += (i, status, detail) => Ui.Post(() =>
        {
            phaseIndex = i;
            Phases[i].Status = status;
            Phases[i].Detail = detail ?? "";
            if (status == PhaseStatus.Done) Progress = (i + 1) * 100.0 / modules.Count;
        });

        var sw = Stopwatch.StartNew();
        using var timer = new Timer(_ => Ui.Post(() =>
        {
            Elapsed = sw.Elapsed.ToString(@"mm\:ss");
            FilesScanned = ctx.FilesScanned;
        }), null, 0, 500);

        ScanSummary summary;
        try { summary = await engine.RunAsync(ctx, modules); }
        finally
        {
            sw.Stop();
            IsScanning = false;
        }

        FilesScanned = ctx.FilesScanned;
        return Finish(summary, sw.Elapsed);
    }

    private ScanSummary Finish(ScanSummary summary, TimeSpan elapsed)
    {
        Elapsed = elapsed.ToString(@"mm\:ss");
        Progress = summary.Cancelled ? Progress : 100;
        foreach (var p in Phases.Where(p => p.Status is PhaseStatus.Pending or PhaseStatus.Running))
            p.Status = PhaseStatus.Skipped;
        RebuildVisible();
        HasResults = true;
        Recovery = RecoveryPlan.Build(_all);
        Summary = summary.Cancelled
            ? "Scan cancelled — showing what was found so far."
            : _all.Count == 0
                ? "No problems found. Your PC looks clean."
                : $"Found {Fmt.Count(summary.Threats, "threat")}, {Fmt.Count(summary.Medium, "warning")} and {summary.Low + summary.Info} minor item(s). Everything Kovert Shield fixes is backed up to the Recovery Vault first.";
        return summary;
    }

    /// <summary>Runs the scan in the Kovert Service and mirrors its progress and findings here.</summary>
    private async Task<ScanSummary?> RunInServiceAsync(ScanOptions options)
    {
        var sw = Stopwatch.StartNew();
        string id;
        try
        {
            var started = await ServiceClient.CallAsync("scan.start", new ScanStartDto(options.Mode.ToString(), options.CustomPath,
                options.UpdateDefinitions, options.VerifyWithDefender, options.IncludeRegistryCleanup), 15000);
            id = started?.GetProperty("id").GetString() ?? throw new IpcException("No scan id.");
        }
        catch (Exception ex)
        {
            IsScanning = false;
            Summary = "Couldn't start the scan in the Kovert Service: " + ex.Message;
            return null;
        }

        ScanSummary? summary = null;
        var next = 0;
        var cancelSent = false;
        var failures = 0;
        try
        {
            while (true)
            {
                if (_cts?.IsCancellationRequested == true && !cancelSent)
                {
                    cancelSent = true;
                    try { await ServiceClient.CallAsync("scan.cancel", new { id }); } catch { }
                }
                ScanPollDto? poll;
                try { poll = await ServiceClient.CallAsync<ScanPollDto>("scan.poll", new { id, from = next }, 15000); failures = 0; }
                catch (Exception ex) when (++failures < 5) { Log.Info("Scan progress: " + ex.Message); await Task.Delay(1000); continue; }
                if (poll is null) break;
                CurrentPhase = poll.Phase;
                CurrentItem = poll.Item;
                Progress = poll.Percent;
                FilesScanned = poll.FilesScanned;
                Elapsed = sw.Elapsed.ToString(@"mm\:ss");
                foreach (var p in poll.Phases)
                    if (p.Index < Phases.Count && Enum.TryParse<PhaseStatus>(p.Status, out var st)) { Phases[p.Index].Status = st; Phases[p.Index].Detail = p.Detail ?? ""; }
                foreach (var d in poll.Findings)
                {
                    var f = FromService(id, d);
                    _all.Add(f);
                    if (PassesFilter(f)) Visible.Add(f);
                    f.IsSelected = f.AutoSelect;
                    next = d.Id + 1;
                }
                if (poll.Findings.Count > 0) CountsChanged();
                if (poll.Done)
                {
                    summary = poll.Summary;
                    if (poll.Error is not null) Log.Warn("Service scan error: " + poll.Error);
                    break;
                }
                if (poll.Findings.Count == 0) await Task.Delay(400);
            }
        }
        catch (Exception ex) { Log.Warn("Lost the Kovert Service scan: " + ex.Message); }
        finally
        {
            sw.Stop();
            IsScanning = false;
        }
        return Finish(summary ?? new ScanSummary { FinishedAt = DateTime.Now, Mode = options.Mode, Cancelled = true }, sw.Elapsed);
    }

    /// <summary>A finding the service found. Fixing it sends only (scan id, finding number); the service runs its own fix.</summary>
    private static Finding FromService(string scanId, FindingDto d)
    {
        var n = d.Id;
        return new Finding
        {
            Key = d.Key,
            Area = Enum.TryParse<ScanArea>(d.Area, out var a) ? a : ScanArea.Heuristics,
            Severity = Enum.TryParse<Severity>(d.Severity, out var sev) ? sev : Severity.Medium,
            Score = d.Score,
            Title = d.Title,
            Detail = d.Detail,
            Location = d.Location,
            Reasons = d.Reasons,
            ManualOnly = d.ManualOnly,
            Fix = d.FixLabel is null ? null : new FixAction(d.FixLabel, async _ =>
            {
                try
                {
                    var r = await ServiceClient.CallAsync<List<FixOutcomeDto>>("scan.fix", new { id = scanId, findings = new[] { n } }, 300_000);
                    RecoveryVault.NotifyChanged();
                    return r?.FirstOrDefault() is { } o ? (o.Ok ? FixResult.Ok(o.Message) : FixResult.Fail(o.Message)) : FixResult.Fail("No answer from the Kovert Service.");
                }
                catch (Exception ex) { return FixResult.Fail("Kovert Service: " + ex.Message); }
            }),
        };
    }

    private Task FixSelectedAsync()
    {
        var targets = _all.Where(f => f.IsSelected && f.CanFix).ToList();
        if (targets.Count == 0)
        {
            Dialogs.Info("Nothing selected", "Tick the items you want to fix first.");
            return Task.CompletedTask;
        }
        if (!Dialogs.Confirm("Fix selected items?",
                $"Kovert Shield will fix {Fmt.Count(targets.Count, "item")}. Every file, registry key and setting it changes is saved to the Recovery Vault first, so you can restore anything later."))
            return Task.CompletedTask;
        return FixAsync(targets);
    }

    public async Task FixAsync(IReadOnlyList<Finding> targets)
    {
        IsFixing = true;
        try
        {
            // In service mode the service makes the restore point (once per scan) before its first fix.
            if (_state.Settings.CreateRestorePoint && !_state.Guard.ServiceMode) await RestorePoint.EnsureAsync("Kovert Shield scan fixes");
            foreach (var f in targets.OrderByDescending(t => t.Area == ScanArea.Heuristics))
            {
                if (f.Fix is null) continue;
                f.Status = FindingStatus.Fixing;
                FixResult r;
                try { r = await Task.Run(() => f.Fix.Run(CancellationToken.None)); }
                catch (Exception ex) { r = FixResult.Fail(ex.Message); }
                f.Status = r.Success ? FindingStatus.Fixed : FindingStatus.Failed;
                f.ResultMessage = r.Message;
                f.IsSelected = false;
                (r.Success ? (Action<string>)Log.Success : Log.Warn)($"{f.Title}: {r.Message}");
            }
        }
        finally
        {
            IsFixing = false;
            CountsChanged();
        }
    }

    private void Export()
    {
        var sb = new StringBuilder();
        sb.Append("<!DOCTYPE html><html><head><meta charset='utf-8'><title>Kovert Shield scan report</title><style>")
          .Append("body{font-family:Segoe UI,sans-serif;background:#0b0f17;color:#e6e9f0;padding:32px}h1{color:#a78bfa}")
          .Append(".f{background:#141b2b;border-radius:10px;padding:14px 18px;margin:10px 0;border-left:4px solid #8b95a7}")
          .Append(".Critical{border-color:#ff4d6d}.High{border-color:#ff8a3d}.Medium{border-color:#ffc53d}.Low{border-color:#4da3ff}")
          .Append("small{color:#8b95a7}ul{margin:6px 0}</style></head><body>")
          .Append($"<h1>Kovert Shield scan report</h1><p>{DateTime.Now:F} · {Mode} scan · {FilesScanned:N0} files · {Elapsed}</p>");
        foreach (var f in _all.OrderByDescending(f => f.Severity))
        {
            sb.Append($"<div class='f {f.Severity}'><b>[{f.SeverityText}] {WebUtility.HtmlEncode(f.Title)}</b> <small>{f.AreaText} {f.StatusText}</small>")
              .Append($"<div>{WebUtility.HtmlEncode(f.Detail)}</div>");
            if (f.Location is not null) sb.Append($"<small>{WebUtility.HtmlEncode(f.Location)}</small>");
            if (f.HasReasons) sb.Append("<ul>").Append(string.Concat(f.Reasons.Select(r => $"<li>{WebUtility.HtmlEncode(r)}</li>"))).Append("</ul>");
            sb.Append("</div>");
        }
        sb.Append($"<p><small>{AppInfo.Name} {AppInfo.VersionText} · made by {AppInfo.Author}</small></p></body></html>");
        var path = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory), $"KovertShield-Report-{DateTime.Now:yyyyMMdd-HHmm}.html");
        File.WriteAllText(path, sb.ToString());
        Log.Info("Report saved to " + path);
        Dialogs.Open(path);
    }
}
