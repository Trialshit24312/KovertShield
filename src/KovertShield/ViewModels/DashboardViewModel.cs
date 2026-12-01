using System.Collections.ObjectModel;
using System.Windows.Input;
using KovertShield.Core.Mvvm;
using KovertShield.Core.Scanning;
using KovertShield.Core.Security;

namespace KovertShield.ViewModels;

public sealed class DashboardViewModel : ObservableBase, IPage
{
    private readonly MainViewModel _main;
    private string _statusTitle = "Checking your PC…";
    private string _statusDetail = "";
    private int _statusLevel;
    private string _lastScan = "Never";
    private string _hardware = "Detecting hardware…";
    private string _vault = "";
    private string _tuning = "";
    private double _securityScore;
    private double _performanceScore;
    private string _scheduledText = "";

    public DashboardViewModel(MainViewModel main)
    {
        _main = main;
        QuickScanCommand = new RelayCommand(() => _main.StartScan(ScanMode.Quick));
        FullScanCommand = new RelayCommand(() => _main.StartScan(ScanMode.Full));
        OptimizeCommand = new RelayCommand(() => _main.Navigate(_main.Tuning));
        CleanCommand = new RelayCommand(() => _main.Navigate(_main.Optimizer));
        ProtectionCommand = new RelayCommand(() => _main.Navigate(_main.Protection));
        ToolsCommand = new RelayCommand(() => _main.Navigate(_main.Tools));
        VaultCommand = new RelayCommand(() => _main.Navigate(_main.Vault));
        _main.State.GameOptimizer.PropertyChanged += (_, e) => { if (e.PropertyName == nameof(Core.Tuning.GameOptimizer.Status)) OnPropertyChanged(nameof(GameStatus)); };
        RefreshCommand = new AsyncRelayCommand(RefreshAsync);
        SmartScan = new SmartScanViewModel(main);
        _main.State.PropertyChanged += (_, e) =>
        {
            if (e.PropertyName == nameof(SharedState.Hardware)) Hardware = _main.State.Hardware?.Summary ?? "";
        };
        _ = RefreshAsync();
    }

    public ICommand QuickScanCommand { get; }
    public ICommand FullScanCommand { get; }
    public ICommand OptimizeCommand { get; }
    public ICommand CleanCommand { get; }
    public ICommand ProtectionCommand { get; }
    public ICommand ToolsCommand { get; }
    public ICommand VaultCommand { get; }
    public string GameStatus => _main.State.GameOptimizer.Enabled ? _main.State.GameOptimizer.Status : "Off — boost FiveM & games";
    public ICommand RefreshCommand { get; }

    public ObservableCollection<InfoRow> Shields { get; } = new();
    public SmartScanViewModel SmartScan { get; }

    /// <summary>0-100, from the last scan plus live protection status.</summary>
    public double SecurityScore { get => _securityScore; set => Set(ref _securityScore, value); }
    /// <summary>0-100, share of the recommended optimizations for this PC that are applied.</summary>
    public double PerformanceScore { get => _performanceScore; set => Set(ref _performanceScore, value); }
    public string ScheduledText { get => _scheduledText; set => Set(ref _scheduledText, value); }

    public string StatusTitle { get => _statusTitle; set => Set(ref _statusTitle, value); }
    public string StatusDetail { get => _statusDetail; set => Set(ref _statusDetail, value); }
    /// <summary>1 = protected, 2 = attention, 3 = at risk</summary>
    public int StatusLevel { get => _statusLevel; set => Set(ref _statusLevel, value); }
    public string LastScan { get => _lastScan; set => Set(ref _lastScan, value); }
    public string Hardware { get => _hardware; set => Set(ref _hardware, value); }
    public string VaultText { get => _vault; set => Set(ref _vault, value); }
    public string TuningText { get => _tuning; set => Set(ref _tuning, value); }

    public Task OnShownAsync() => RefreshAsync();

    public async Task RefreshAsync()
    {
        var last = ScanSummary.LoadLast();
        LastScan = last is null ? "Never scanned" : $"{last.Mode} scan · {last.FinishedAt:MMM d, h:mm tt} · {last.FilesScanned:N0} files";

        var status = await Task.Run(() => Defender.GetStatusAsync());
        var prefs = await Task.Run(() => Defender.GetPrefsAsync());
        var rows = new List<InfoRow>
        {
            new("Real-time protection", status.Available ? (status.RealTime ? "On" : "OFF") : "Third-party / unavailable", status.RealTime ? 1 : 3),
            new("Malicious website blocking", prefs.NetworkProtection == 1 ? "On" : "Off", prefs.NetworkProtection == 1 ? 1 : 2),
            new("Unwanted app (PUA) blocking", prefs.PuaProtection == 1 ? "On" : "Off", prefs.PuaProtection == 1 ? 1 : 2),
            new("Tamper protection", status.TamperProtected ? "On" : "Off", status.TamperProtected ? 1 : 2),
            new("Virus definitions", status.Available ? $"{status.SignatureAgeDays} day(s) old" : "-", status.SignatureAgeDays <= 2 ? 1 : 2),
        };
        Ui.Post(() =>
        {
            Shields.Clear();
            foreach (var r in rows) Shields.Add(r);
        });

        var bad = rows.Count(r => r.Level == 3) + (last?.Threats ?? 0);
        var warn = rows.Count(r => r.Level == 2) + (last?.Medium ?? 0);
        if (last is null)
        {
            StatusLevel = 2; StatusTitle = "Run your first scan";
            StatusDetail = "Kovert Shield hasn't checked this PC yet. A quick scan takes a few minutes.";
        }
        else if (bad > 0)
        {
            StatusLevel = 3; StatusTitle = "Your PC needs attention";
            StatusDetail = $"{last.Threats} threat(s) found in the last scan" + (rows.Any(r => r.Level == 3) ? " and protection is turned off." : ".");
        }
        else if (warn > 0)
        {
            StatusLevel = 2; StatusTitle = "Protected, with recommendations";
            StatusDetail = "No threats found. Some protection settings could be stronger.";
        }
        else
        {
            StatusLevel = 1; StatusTitle = "You're protected";
            StatusDetail = "No threats found and all protections are on.";
        }

        var score = 100.0;
        if (last is null) score -= 15;
        else score -= Math.Min(60, last.Critical * 30 + last.High * 12) + Math.Min(20, last.Medium * 3);
        if (status.Available && !status.RealTime) score -= 30;
        if (prefs.NetworkProtection != 1) score -= 8;
        if (prefs.PuaProtection != 1) score -= 6;
        if (!status.TamperProtected) score -= 6;
        if (status.SignatureAgeDays > 3) score -= 5;
        SecurityScore = Math.Clamp(score, 0, 100);
        PerformanceScore = _main.Tuning.Analyzed ? _main.Tuning.Score : -1;

        var sched = ScheduledScan.LoadResult();
        ScheduledText = sched is null ? "" : sched.Critical + sched.High > 0
            ? $"Scheduled scan on {sched.FinishedAt:MMM d} found {sched.Critical + sched.High} threat(s). Run Smart Scan to review and fix them."
            : "";

        var entries = RecoveryVault.List();
        VaultText = $"{entries.Count} backup(s) · {Fmt.Bytes(RecoveryVault.TotalBytes())}";
        var tweaks = _main.State.Tweaks.Where(t => t.IsRecommended && t.IsApplicable).ToList();
        TuningText = tweaks.Count == 0 ? "Open Performance to analyze your PC" : $"{tweaks.Count(t => t.IsApplied)} of {tweaks.Count} recommended optimizations applied";
        if (_main.State.Hardware is { } hw) Hardware = hw.Summary;
    }
}

public sealed class ActivityViewModel : ObservableBase
{
    public ActivityViewModel()
    {
        OpenLogsCommand = new RelayCommand(() => Dialogs.Open(Core.AppPaths.Logs));
        ClearCommand = new RelayCommand(() => Core.Log.Entries.Clear());
    }

    public ObservableCollection<Core.LogEntry> Entries => Core.Log.Entries;
    public ICommand OpenLogsCommand { get; }
    public ICommand ClearCommand { get; }
}
