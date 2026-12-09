using System.Collections.ObjectModel;
using System.Windows.Input;
using KovertShield.Core;
using KovertShield.Core.Ipc;
using KovertShield.Core.Mvvm;
using KovertShield.Core.Security;
using KovertShield.Core.Tuning;

namespace KovertShield.ViewModels;

public sealed class ToolsViewModel : ObservableBase, IPage
{
    private readonly SharedState _state;
    private bool _loaded;
    private string _message = "";
    private string _passwordResult = "";
    private int _passwordLevel;
    private string _strength = "";
    private string _search = "";
    private bool _scheduled;
    private bool _busyDupes;
    private bool _blockCamera;
    private bool _blockMic;
    private List<BloatItem> _allApps = new();

    public AppUpdater Updater => AppUpdater.Instance;
    public string Version => AppInfo.VersionText;
    public bool AutoUpdate { get => _state.Settings.AutoInstallUpdates; set { _state.Settings.AutoInstallUpdates = value; _state.Settings.Save(); OnPropertyChanged(); } }
    public ICommand CheckUpdatesCommand { get; } = new AsyncRelayCommand(async () =>
    {
        var u = await Task.Run(() => AppUpdater.Instance.CheckAsync());
        if (u is null) return;
        if (Dialogs.Confirm($"Kovert Shield {u.VersionText} is available", (string.IsNullOrWhiteSpace(u.Notes) ? "" : u.Notes + "\n\n") + "Install it now? Kovert Shield restarts in a few seconds."))
        {
            var r = ServiceActions.InUse ? await ServiceActions.UpdateAsync() : await Task.Run(() => AppUpdater.Instance.InstallAsync());
            if (!r.Success) Dialogs.Info("Update", r.Message);
        }
    });

    public ToolsViewModel(SharedState state)
    {
        _state = state;
        RefreshPrivacyCommand = new RelayCommand(LoadPrivacy);
        CheckPasswordCommand = new AsyncRelayCommand(p => CheckPasswordAsync(p as string ?? ""));
        RefreshAppsCommand = new AsyncRelayCommand(LoadAppsAsync);
        UninstallCommand = new AsyncRelayCommand(p => p is BloatItem b ? UninstallAsync(b) : Task.CompletedTask);
        FindDuplicatesCommand = new AsyncRelayCommand(FindDuplicatesAsync, () => !BusyDupes);
        RemoveDuplicatesCommand = new AsyncRelayCommand(RemoveDuplicatesAsync, () => !BusyDupes);
        ToggleScheduleCommand = new AsyncRelayCommand(ToggleScheduleAsync);
        ToggleCameraCommand = new AsyncRelayCommand(() => ToggleDeviceAsync("webcam"));
        ToggleMicCommand = new AsyncRelayCommand(() => ToggleDeviceAsync("microphone"));
    }

    public GameOptimizer Game => _state.GameOptimizer;
    public ObservableCollection<DeviceAccess> DeviceAccess { get; } = new();
    public ObservableCollection<BloatItem> Apps { get; } = new();
    public ObservableCollection<DuplicateGroup> Duplicates { get; } = new();

    public ICommand RefreshPrivacyCommand { get; }
    public ICommand CheckPasswordCommand { get; }
    public ICommand RefreshAppsCommand { get; }
    public ICommand UninstallCommand { get; }
    public ICommand FindDuplicatesCommand { get; }
    public ICommand RemoveDuplicatesCommand { get; }
    public ICommand ToggleScheduleCommand { get; }
    public ICommand ToggleCameraCommand { get; }
    public ICommand ToggleMicCommand { get; }

    public string Message { get => _message; set => Set(ref _message, value); }
    public string PasswordResult { get => _passwordResult; set => Set(ref _passwordResult, value); }
    public int PasswordLevel { get => _passwordLevel; set => Set(ref _passwordLevel, value); }
    public string Strength { get => _strength; set => Set(ref _strength, value); }
    public bool Scheduled { get => _scheduled; set => Set(ref _scheduled, value); }
    public bool BlockCamera { get => _blockCamera; set => Set(ref _blockCamera, value); }
    public bool BlockMic { get => _blockMic; set => Set(ref _blockMic, value); }
    public bool BusyDupes
    {
        get => _busyDupes;
        set
        {
            if (!Set(ref _busyDupes, value)) return;
            (FindDuplicatesCommand as AsyncRelayCommand)?.RaiseCanExecuteChanged();
            (RemoveDuplicatesCommand as AsyncRelayCommand)?.RaiseCanExecuteChanged();
        }
    }
    public string DuplicatesText => Duplicates.Count == 0 ? "No scan yet" :
        $"{Fmt.Count(Duplicates.Count, "set")} of duplicates · {Fmt.Bytes(Duplicates.Sum(g => g.Wasted))} wasted";
    public string AppsText => $"{Apps.Count} of {_allApps.Count} apps";

    public string Search
    {
        get => _search;
        set { if (Set(ref _search, value)) FilterApps(); }
    }

    public async Task OnShownAsync()
    {
        if (_loaded) return;
        _loaded = true;
        LoadPrivacy();
        Scheduled = await ScheduledScan.IsEnabledAsync();
        await LoadAppsAsync();
    }

    private void LoadPrivacy()
    {
        var list = PrivacyMonitor.Read();
        DeviceAccess.Clear();
        foreach (var d in list) DeviceAccess.Add(d);
        BlockCamera = PrivacyMonitor.IsDesktopAccessBlocked("webcam");
        BlockMic = PrivacyMonitor.IsDesktopAccessBlocked("microphone");
    }

    private async Task ToggleDeviceAsync(string cap)
    {
        var blocked = PrivacyMonitor.IsDesktopAccessBlocked(cap);
        var r = await PrivacyMonitor.SetDesktopAccessAsync(cap, allow: blocked);
        Message = r.Success ? $"Desktop apps are now {(blocked ? "allowed" : "blocked from using")} the {(cap == "webcam" ? "camera" : "microphone")}." : r.Message;
        LoadPrivacy();
    }

    private async Task CheckPasswordAsync(string password)
    {
        if (string.IsNullOrEmpty(password)) { PasswordResult = "Type a password first."; PasswordLevel = 0; return; }
        var (_, label) = PasswordCheck.Strength(password);
        Strength = $"Strength: {label}";
        PasswordResult = "Checking…";
        try
        {
            var n = await PasswordCheck.CountBreachesAsync(password);
            PasswordLevel = n > 0 ? 3 : label == "Weak" ? 2 : 1;
            PasswordResult = n > 0
                ? $"Found in {n:N0} data breach(es). Stop using this password everywhere."
                : "Not found in any known data breach.";
        }
        catch (Exception ex)
        {
            PasswordLevel = 0;
            PasswordResult = "Couldn't reach the breach database: " + ex.Message;
        }
    }

    private async Task LoadAppsAsync()
    {
        _allApps = await Task.Run(() => InstalledApps.ListAsync());
        FilterApps();
    }

    private void FilterApps()
    {
        Apps.Clear();
        foreach (var a in _allApps.Where(a => Search.Length == 0 || a.Name.Contains(Search, StringComparison.OrdinalIgnoreCase) || a.Category.Contains(Search, StringComparison.OrdinalIgnoreCase)))
            Apps.Add(a);
        OnPropertyChanged(nameof(AppsText));
    }

    private async Task UninstallAsync(BloatItem app)
    {
        if (!ServiceActions.InUse && !Admin.Require($"Uninstalling {app.Name}")) return;
        if (!Dialogs.Confirm("Uninstall?", $"Uninstall {app.Name}?\n\nA restore record (and a scrambled copy of a desktop program's files) is kept in the Recovery Vault."))
            return;
        app.Status = "Uninstalling…";
        var r = ServiceActions.InUse ? await BloatCatalog.RemoveAsUserAsync(app) : await Task.Run(() => BloatCatalog.RemoveAsync(app));
        app.Status = r.Success ? "Removed" : "Failed";
        Message = r.Message;
        await LoadAppsAsync();
    }

    private async Task FindDuplicatesAsync()
    {
        BusyDupes = true;
        try
        {
            Message = "Looking for duplicate files in Downloads, Desktop, Documents, Pictures, Videos and Music…";
            var groups = await DuplicateFinder.FindAsync(DuplicateFinder.DefaultFolders);
            Duplicates.Clear();
            foreach (var g in groups) Duplicates.Add(g);
            OnPropertyChanged(nameof(DuplicatesText));
            Message = DuplicatesText;
        }
        finally { BusyDupes = false; }
    }

    private async Task RemoveDuplicatesAsync()
    {
        var files = Duplicates.SelectMany(g => g.Files).Where(f => f.IsSelected).ToList();
        if (files.Count == 0) { Message = "Nothing selected."; return; }
        if (Duplicates.Any(g => g.Files.All(f => f.IsSelected)))
        {
            Message = "At least one set has every copy selected — keep one copy of each file.";
            return;
        }
        // Running as the user they go to the Recycle Bin (the user's own files); as administrator, into the Recovery Vault.
        var asUser = !AppInfo.IsAdmin;
        if (!Dialogs.Confirm("Remove duplicates?", $"Remove {files.Count} duplicate file(s) ({Fmt.Bytes(files.Sum(f => f.Size))})? " +
                (asUser ? "They go to the Recycle Bin, so you can restore them from there." : "They're copied to the Recovery Vault first.")))
            return;
        BusyDupes = true;
        try
        {
            var r = asUser ? await DuplicateFinder.RecycleAsync(files) : await Task.Run(() => DuplicateFinder.RemoveAsync(files));
            Message = r.Message;
        }
        finally { BusyDupes = false; }
        await FindDuplicatesAsync();
    }

    private async Task ToggleScheduleAsync()
    {
        if (!Admin.Require("Changing the weekly scan")) { Scheduled = await ScheduledScan.IsEnabledAsync(); return; }
        var r = Scheduled ? await ScheduledScan.DisableAsync() : await ScheduledScan.EnableAsync(DayOfWeek.Sunday, 12);
        Message = r.Message;
        Scheduled = await ScheduledScan.IsEnabledAsync();
    }
}

public sealed class ResearchViewModel : ObservableBase, IPage
{
    private string _search = "";
    private IntelNote? _selected;
    private string _message = "";

    /// <summary>Set by the main window: open a note from anywhere (finding details, Guard alerts).</summary>
    public static Action<string>? Opener { get; set; }
    public static ICommand OpenGlobalCommand { get; } = new RelayCommand(p => { if (p is string id) Opener?.Invoke(id); });

    public static readonly string[] Kinds = { "All", "Kovert", "Malware", "Techniques", "Actors", "Campaigns" };
    private string _kind = "All";

    public ResearchViewModel()
    {
        OpenNoteCommand = new RelayCommand(p => { if (p is string id) Select(id); });
        SetKindCommand = new RelayCommand(p => { if (p is string k) Kind = k; });
        UpdateCommand = new AsyncRelayCommand(async () =>
        {
            Message = "Downloading the latest Kovert Intel…";
            var (_, msg) = await KovertIntel.UpdateAsync();
            Message = msg;
            Reload();
        });
        OpenSubmissionsCommand = new RelayCommand(() =>
        {
            Directory.CreateDirectory(KovertIntel.SubmissionsDir);
            Dialogs.Open(KovertIntel.SubmissionsDir);
        });
        OpenRepoCommand = new RelayCommand(() => Dialogs.Open($"https://github.com/{AppInfo.GitHubOwner}/{AppInfo.GitHubRepo}/tree/main/intel"));
        Reload();
    }

    private List<IntelNote> _notesView = new();
    public List<IntelNote> Notes { get => _notesView; private set => Set(ref _notesView, value); }
    public ICommand SetKindCommand { get; }
    public string Kind { get => _kind; set { if (Set(ref _kind, value)) Filter(); } }
    public string CountText => $"{Fmt.Count(Notes.Count, "note")}";
    public ObservableCollection<IntelNote> Linked { get; } = new();
    public ObservableCollection<IntelNote> Backlinked { get; } = new();
    public ICommand OpenNoteCommand { get; }
    public ICommand UpdateCommand { get; }
    public ICommand OpenSubmissionsCommand { get; }
    public ICommand OpenRepoCommand { get; }

    public string Message { get => _message; set => Set(ref _message, value); }
    public string StatsText => $"{KovertIntel.Notes.Count} notes · {KovertIntel.Rules.Count} detection rules · {ThreatIntel.Count:N0} malware hashes · " +
                               $"{DriverIntel.Count:N0} driver hashes · {ExtensionIntel.Count:N0} bad extensions · {NetworkIntel.Count:N0} C2 servers · " +
                               $"{BigIntel.DomainCount:N0} bad domains · {BigIntel.IpCount:N0} bad IPs · {YaraIntel.Count:N0} YARA rules · {SigmaIntel.Count:N0} Sigma rules · " +
                               $"updated {KovertIntel.Updated}";

    public string Search
    {
        get => _search;
        set { if (Set(ref _search, value)) Filter(); }
    }

    public IntelNote? Selected
    {
        get => _selected;
        set
        {
            if (!Set(ref _selected, value)) return;
            OnPropertyChanged(nameof(DisplayBody));
            OnPropertyChanged(nameof(HasSelection));
            Linked.Clear();
            Backlinked.Clear();
            if (value is null) return;
            foreach (var id in value.Links) if (Find(id) is { } n) Linked.Add(n);
            foreach (var id in value.Backlinks) if (Find(id) is { } n) Backlinked.Add(n);
        }
    }

    public bool HasSelection => Selected is not null;

    /// <summary>Light Markdown clean-up for reading inside the app.</summary>
    public string DisplayBody
    {
        get
        {
            if (Selected is null) return "";
            var lines = Selected.Body.Replace("**", "").Replace("`", "").Split('\n').ToList();
            if (lines.Count > 0 && lines[0].StartsWith("# ")) lines.RemoveAt(0); // title is shown above
            // Re-flow hard-wrapped paragraphs; keep headings, bullets and blank lines.
            var output = new List<string>();
            foreach (var raw in lines)
            {
                var l = raw.TrimEnd();
                string? line = l.StartsWith("## ") ? "\n" + l[3..].ToUpperInvariant()
                    : l.StartsWith("# ") ? "\n" + l[2..].ToUpperInvariant()
                    : l.StartsWith("- ") ? "•  " + l[2..]
                    : l.StartsWith("> ") ? l[2..] : null;
                var continuation = line is null && l.Length > 0 && output.Count > 0 && output[^1].Length > 0
                                   && !output[^1].StartsWith("\n") && !l.StartsWith("|") && !l.StartsWith("```");
                if (continuation) output[^1] += " " + l.TrimStart();
                else output.Add(line ?? l);
            }
            var text = string.Join("\n", output).Trim();
            return System.Text.RegularExpressions.Regex.Replace(text, @"\[\[([^\]|#]+)(?:[#|]([^\]]*))?\]\]",
                m => m.Groups[2].Success ? m.Groups[2].Value : TitleOf(m.Groups[1].Value));
        }
    }

    public Task OnShownAsync()
    {
        OnPropertyChanged(nameof(StatsText));
        return Task.CompletedTask;
    }

    private string TitleOf(string id) => Find(id)?.Title ?? id;
    private static IntelNote? Find(string id) => KovertIntel.Notes.FirstOrDefault(n => n.Id.Equals(id.Trim(), StringComparison.OrdinalIgnoreCase));

    public void Open(string id) => Select(id);

    private void Select(string id)
    {
        var n = Find(id);
        if (n is null) { Message = $"No note for \"{id}\" yet — that's a research gap worth filling."; return; }
        _search = "";
        OnPropertyChanged(nameof(Search));
        if (!Matches(n)) _kind = "All";
        OnPropertyChanged(nameof(Kind));
        Filter();
        Selected = n;
    }

    private void Reload()
    {
        Filter();
        Selected ??= Find("kovert-intel") ?? Notes.FirstOrDefault();
        OnPropertyChanged(nameof(StatsText));
    }

    private bool Matches(IntelNote n) => Kind switch
    {
        "Kovert" => n.Type is not ("attack-technique" or "attack-software" or "actor" or "campaign" or "mitigation" or "defense"),
        "Malware" => n.Type is "family" or "attack-software",
        "Techniques" => n.Type is "technique" or "attack-technique",
        "Actors" => n.Type == "actor",
        "Campaigns" => n.Type == "campaign",
        _ => true,
    };

    private static int Rank(IntelNote n) => n.Type switch
    {
        "guide" => 0, "family" => 1, "technique" => 2, "windows-event" => 3, "attack-software" => 4, "attack-technique" => 5, "actor" => 6, "campaign" => 7,
        "mitigation" => 8, "defense" => 8, _ => 3,
    };

    private void Filter()
    {
        var q = Search.Trim();
        // titles/aliases first, then body matches, so "plugx" or "T1547" lands on the right note
        Notes = KovertIntel.Notes
            .Where(Matches)
            .Select(n => (n, score: q.Length == 0 ? 0
                : n.Id.Equals(q, StringComparison.OrdinalIgnoreCase) ? 0
                : n.Title.Contains(q, StringComparison.OrdinalIgnoreCase) || n.Aliases.Any(a => a.Contains(q, StringComparison.OrdinalIgnoreCase)) ? 1
                : n.Tags.Any(t => t.Contains(q, StringComparison.OrdinalIgnoreCase)) ? 2
                : n.Body.Contains(q, StringComparison.OrdinalIgnoreCase) ? 3 : -1))
            .Where(x => x.score >= 0)
            .OrderBy(x => x.score).ThenBy(x => Rank(x.n)).ThenBy(x => x.n.Title)
            .Select(x => x.n)
            .ToList();
        OnPropertyChanged(nameof(CountText));
    }
}
