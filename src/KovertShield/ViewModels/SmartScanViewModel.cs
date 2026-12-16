using System.Collections.ObjectModel;
using System.Windows.Input;
using KovertShield.Core;
using KovertShield.Core.Mvvm;
using KovertShield.Core.Scanning;
using KovertShield.Core.Security;

namespace KovertShield.ViewModels;

public sealed class SmartStep : ObservableBase
{
    private PhaseStatus _status;
    private string _result = "";
    private int _level;

    public SmartStep(string name, string glyph, string description)
    {
        Name = name;
        Glyph = glyph;
        Description = description;
    }

    public string Name { get; }
    public string Glyph { get; }
    public string Description { get; }
    public PhaseStatus Status { get => _status; set { if (Set(ref _status, value)) OnPropertyChanged(nameof(IsRunning)); } }
    public string Result { get => _result; set => Set(ref _result, value); }
    /// <summary>1 good, 2 needs attention, 3 bad</summary>
    public int Level { get => _level; set => Set(ref _level, value); }
    public bool IsRunning => Status == PhaseStatus.Running;
}

/// <summary>TotalAV-style one-button check: security + junk + bloatware + performance, then one "Fix everything".</summary>
public sealed class SmartScanViewModel : ObservableBase
{
    private readonly MainViewModel _main;
    private string _state = "Idle";
    private string _headline = "";
    private int _fixable;

    public SmartScanViewModel(MainViewModel main)
    {
        _main = main;
        Steps.Add(new SmartStep("Viruses & threats", "", "Memory, startup, files, registry, exclusions, settings, outdated apps"));
        Steps.Add(new SmartStep("Junk files", "", "Temp files, caches, update leftovers"));
        Steps.Add(new SmartStep("Bloatware", "", "Preinstalled apps and trialware"));
        Steps.Add(new SmartStep("Performance", "", "Settings matched to your hardware"));
        RunCommand = new AsyncRelayCommand(RunAsync, () => State != "Running");
        FixAllCommand = new AsyncRelayCommand(FixAllAsync, () => State == "Done" && Fixable > 0);
        DetailsCommand = new RelayCommand(() => _main.Navigate(_main.Scan));
        ResetCommand = new RelayCommand(() => State = "Idle");
    }

    public ObservableCollection<SmartStep> Steps { get; } = new();
    public ICommand RunCommand { get; }
    public ICommand FixAllCommand { get; }
    public ICommand DetailsCommand { get; }
    public ICommand ResetCommand { get; }

    public string State
    {
        get => _state;
        private set
        {
            if (!Set(ref _state, value)) return;
            OnPropertyChanged(nameof(IsIdle)); OnPropertyChanged(nameof(IsRunning)); OnPropertyChanged(nameof(IsDone));
            (RunCommand as AsyncRelayCommand)?.RaiseCanExecuteChanged();
            (FixAllCommand as AsyncRelayCommand)?.RaiseCanExecuteChanged();
        }
    }
    public bool IsIdle => State == "Idle";
    public bool IsRunning => State is "Running" or "Fixing";
    public bool IsDone => State == "Done";
    public string Headline { get => _headline; private set => Set(ref _headline, value); }
    public int Fixable { get => _fixable; private set { if (Set(ref _fixable, value)) (FixAllCommand as AsyncRelayCommand)?.RaiseCanExecuteChanged(); } }

    private List<Finding> _toFix = new();

    public async Task RunAsync()
    {
        State = "Running";
        foreach (var s in Steps) { s.Status = PhaseStatus.Pending; s.Result = ""; s.Level = 0; }

        // 1. Security
        var sec = Steps[0];
        sec.Status = PhaseStatus.Running;
        Headline = "Checking for viruses and threats…";
        var summary = await _main.Scan.RunScanAsync(ScanMode.Quick);
        _toFix = _main.Scan.AllFindings.Where(f => f.AutoSelect).ToList();
        if (summary is null) { sec.Status = PhaseStatus.Skipped; }
        else
        {
            sec.Status = PhaseStatus.Done;
            sec.Level = summary.Threats > 0 ? 3 : summary.Medium > 0 ? 2 : 1;
            sec.Result = summary.Threats > 0 ? $"{Fmt.Count(summary.Threats, "threat")} found" : summary.Medium > 0 ? $"{Fmt.Count(summary.Medium, "thing")} to improve" : "No threats";
        }

        // 2. Junk
        var junk = Steps[1];
        junk.Status = PhaseStatus.Running;
        Headline = "Measuring junk files…";
        await _main.Optimizer.AnalyzeJunkAsync();
        var bytes = _main.Optimizer.JunkBytes;
        junk.Status = PhaseStatus.Done;
        junk.Level = bytes > 500L * 1024 * 1024 ? 2 : 1;
        junk.Result = bytes > 0 ? $"{Fmt.Bytes(bytes)} can be freed" : "Clean";

        // 3. Bloat
        var bloat = Steps[2];
        bloat.Status = PhaseStatus.Running;
        Headline = "Looking for bloatware…";
        await _main.Optimizer.ScanBloatAsync();
        var bloatCount = _main.Optimizer.Bloat.Count(b => b.Recommended);
        bloat.Status = PhaseStatus.Done;
        bloat.Level = bloatCount > 0 ? 2 : 1;
        bloat.Result = bloatCount > 0 ? $"{Fmt.Count(bloatCount, "app")} safe to remove" : "None found";

        // 4. Performance
        var perf = Steps[3];
        perf.Status = PhaseStatus.Running;
        Headline = "Matching settings to your hardware…";
        await _main.Tuning.AnalyzeAsync(false);
        var pending = _main.Tuning.PendingCount;
        perf.Status = PhaseStatus.Done;
        perf.Level = pending > 0 ? 2 : 1;
        perf.Result = pending > 0 ? $"{Fmt.Count(pending, "optimization")} available" : "Fully optimized";

        Fixable = _toFix.Count + (bytes > 0 ? 1 : 0) + bloatCount + pending;
        Headline = Fixable == 0 ? "Everything looks great." : $"Found {Fmt.Count(Fixable, "thing")} to fix.";
        State = "Done";
        await _main.Dashboard.RefreshAsync();
    }

    private async Task FixAllAsync()
    {
        if (!Dialogs.Confirm("Fix everything?",
                "Kovert Shield will quarantine threats, fix weak settings, clean junk, remove the bloatware marked \"safe to remove\" and apply the performance settings recommended for your PC.\n\n" +
                "Fixes, removed apps and changed settings are backed up to the Recovery Vault first, and a Windows restore point is created. Temporary files and caches are simply deleted; anything still in use is left alone."))
            return;
        State = "Fixing";
        try
        {
            Headline = "Fixing threats and settings…";
            if (_toFix.Count > 0) await _main.Scan.FixAsync(_toFix);
            Headline = "Cleaning junk…";
            foreach (var j in _main.Optimizer.Junk) j.IsSelected = j.DefaultSelected;
            await _main.Optimizer.CleanJunkAsync(false);
            Headline = "Removing bloatware…";
            foreach (var b in _main.Optimizer.Bloat) b.IsSelected = b.Recommended;
            if (_main.Optimizer.Bloat.Any(b => b.IsSelected)) await _main.Optimizer.RemoveBloatAsync(false);
            Headline = "Applying performance settings…";
            await _main.Tuning.ApplyRecommendedAsync(false);
            Headline = "Done! Fixes and removed apps are in the Recovery Vault if you need them back.";
            Fixable = 0;
            foreach (var s in Steps) { s.Level = 1; s.Result = "Fixed"; }
        }
        finally
        {
            State = "Done";
            await _main.Dashboard.RefreshAsync();
        }
    }
}
