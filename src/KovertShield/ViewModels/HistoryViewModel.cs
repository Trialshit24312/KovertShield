using System.Collections.ObjectModel;
using System.Windows.Input;
using KovertShield.Core;
using KovertShield.Core.Ipc;
using KovertShield.Core.Mvvm;
using KovertShield.Core.Reporting;
using KovertShield.Core.Security;

namespace KovertShield.ViewModels;

/// <summary>
/// Threat history: incidents built from scan and Kovert Guard detections, each with a timeline of what happened,
/// what Kovert Shield did and which servers were involved; the intel sources behind the verdicts; report export.
/// </summary>
public sealed class HistoryViewModel : ObservableBase, IPage
{
    public static readonly string[] Ranges = { "24 hours", "7 days", "30 days", "All" };
    public static readonly string[] Tabs = { "Incidents", "Intel sources" };

    private readonly GuardViewModel _guard;
    private List<Incident> _all = new();
    private HistorySnapshot? _snapshot;
    private string _range = "30 days", _tab = "Incidents", _search = "", _stats = "Loading…", _message = "";
    private Incident? _selected;
    private bool _busy;

    public HistoryViewModel(GuardViewModel guard)
    {
        _guard = guard;
        SetRangeCommand = new AsyncRelayCommand(async p => { if (p is string r && r != _range) { _range = r; OnPropertyChanged(nameof(Range)); await LoadAsync(); } });
        SetTabCommand = new RelayCommand(p => { if (p is string t) Tab = t; });
        _refresh = new AsyncRelayCommand(LoadAsync, () => !_busy);
        _export = new AsyncRelayCommand(ExportAsync, () => !_busy);
        OpenVaultCommand = new RelayCommand(() => OpenVault?.Invoke());
        ShowFileCommand = new RelayCommand(p =>
        {
            if (p is string path && Directory.Exists(Path.GetDirectoryName(path)))
                Dialogs.Open(Path.GetDirectoryName(path)!);
        });
        OpenSourceCommand = new RelayCommand(p => { if (p is IntelSourceStatus s && s.Source.Url.StartsWith("https://", StringComparison.Ordinal)) Dialogs.Open(s.Source.Url); });
    }

    /// <summary>Set by the main window to switch to the Recovery Vault page.</summary>
    public static Action? OpenVault { get; set; }

    public ObservableCollection<Incident> Incidents { get; } = new();
    public ObservableCollection<IntelSourceStatus> Sources { get; } = new();

    public string Range => _range;
    public string Tab { get => _tab; set { if (Set(ref _tab, value)) { OnPropertyChanged(nameof(ShowIncidents)); OnPropertyChanged(nameof(ShowSources)); } } }
    public bool ShowIncidents => _tab == "Incidents";
    public bool ShowSources => _tab == "Intel sources";
    public string Search { get => _search; set { if (Set(ref _search, value)) Filter(); } }
    public string StatsText { get => _stats; private set => Set(ref _stats, value); }
    public string Message { get => _message; private set => Set(ref _message, value); }
    public bool IsEmpty => Incidents.Count == 0 && !_busy;

    public Incident? Selected
    {
        get => _selected;
        set { if (Set(ref _selected, value)) OnPropertyChanged(nameof(HasSelection)); }
    }

    public bool HasSelection => _selected is not null;

    public ICommand SetRangeCommand { get; }
    public ICommand SetTabCommand { get; }
    private readonly AsyncRelayCommand _refresh, _export;
    public ICommand RefreshCommand => _refresh;
    public ICommand ExportCommand => _export;

    /// <summary>The buttons check <c>_busy</c>; tell them when it changes (loading also starts when the page opens).</summary>
    private void SetBusy(bool busy)
    {
        _busy = busy;
        _refresh.RaiseCanExecuteChanged();
        _export.RaiseCanExecuteChanged();
    }
    public ICommand OpenVaultCommand { get; }
    public ICommand ShowFileCommand { get; }
    public ICommand OpenSourceCommand { get; }

    public Task OnShownAsync() => LoadAsync();

    private DateTime FromUtc => _range switch
    {
        "24 hours" => DateTime.UtcNow.AddDays(-1),
        "7 days" => DateTime.UtcNow.AddDays(-7),
        "30 days" => DateTime.UtcNow.AddDays(-30),
        _ => DateTime.UtcNow.AddYears(-10),
    };

    public async Task LoadAsync()
    {
        if (_busy) return;
        SetBusy(true);
        try
        {
            StatsText = "Loading…";
            var from = FromUtc;
            _snapshot = await HistorySource.LoadAsync(from);
            var snap = _snapshot;
            _all = await Task.Run(() => IncidentBuilder.Build(snap.Detections, snap.Vault, snap.Network, snap.Audit));
            var sources = await Task.Run(IntelSources.Status);
            Sources.Clear();
            foreach (var s in sources) Sources.Add(s);
            var review = _all.Count(i => i.Status == IncidentStatus.NeedsReview);
            StatsText = _all.Count == 0
                ? $"No threats in the last {_range.ToLowerInvariant()}. Scan results and Kovert Guard alerts of medium severity and up appear here; settings findings stay on the Scan page."
                : $"{_all.Count} incident{(_all.Count == 1 ? "" : "s")} from {snap.Detections.Count} detection{(snap.Detections.Count == 1 ? "" : "s")}" +
                  (_range == "All" ? "" : $" in the last {_range}") + (review > 0 ? $" · {review} need{(review == 1 ? "s" : "")} review" : " · all contained or informational");
            Message = snap.Problems.Count == 0 ? "" : "Some history couldn't be read: " + string.Join("; ", snap.Problems);
            Filter();
        }
        catch (Exception ex)
        {
            StatsText = "History couldn't be loaded.";
            Message = ex.Message;
            Log.Warn("History: " + ex.Message);
        }
        finally
        {
            SetBusy(false);
            OnPropertyChanged(nameof(IsEmpty));
        }
    }

    private void Filter()
    {
        var q = _search.Trim();
        var keep = _selected?.Id;
        Incidents.Clear();
        foreach (var i in _all.Where(i => q.Length == 0
                                          || i.Title.Contains(q, StringComparison.OrdinalIgnoreCase)
                                          || i.Paths.Any(p => p.Contains(q, StringComparison.OrdinalIgnoreCase))
                                          || i.Hashes.Any(h => h.StartsWith(q, StringComparison.OrdinalIgnoreCase))
                                          || i.Reasons.Any(r => r.Contains(q, StringComparison.OrdinalIgnoreCase))))
            Incidents.Add(i);
        Selected = Incidents.FirstOrDefault(i => i.Id == keep) ?? Incidents.FirstOrDefault();
        OnPropertyChanged(nameof(IsEmpty));
    }

    /// <summary>Writes the report as HTML (opened afterwards), JSON or CSV, wherever the user picks.</summary>
    private async Task ExportAsync()
    {
        if (_snapshot is null) await LoadAsync();
        if (_snapshot is null) return;
        var stamp = DateTime.Now.ToString("yyyy-MM-dd-HHmm");
        var path = Dialogs.SaveFile("Export security report", $"Kovert Shield report {stamp}.html",
            "Web page (*.html)|*.html|Data for other tools (*.json)|*.json|Spreadsheet (*.csv)|*.csv");
        if (path is null) return;
        try
        {
            var data = HistorySource.Report(_snapshot, FromUtc, _guard.Summary);
            var text = Path.GetExtension(path).ToLowerInvariant() switch
            {
                ".json" => ReportWriter.Json(data),
                ".csv" => ReportWriter.Csv(data),
                _ => ReportWriter.Html(data),
            };
            await File.WriteAllTextAsync(path, text, new System.Text.UTF8Encoding(true));
            Message = $"Report saved to {path}";
            Log.Info($"History: report exported to {path} ({data.Incidents.Count} incidents, {data.Detections.Count} detections).");
            if (path.EndsWith(".html", StringComparison.OrdinalIgnoreCase)) Dialogs.Open(path);
        }
        catch (Exception ex)
        {
            Message = "Couldn't save the report: " + ex.Message;
        }
    }
}
