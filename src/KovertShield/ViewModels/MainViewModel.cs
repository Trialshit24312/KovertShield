using System.Windows.Input;
using System.Collections.ObjectModel;
using KovertShield.Core;
using KovertShield.Core.Ipc;
using KovertShield.Core.Mvvm;
using KovertShield.Core.Security;
using KovertShield.Core.Scanning;

namespace KovertShield.ViewModels;

public sealed class MainViewModel : ObservableBase
{
    private NavItem _selected = null!;

    public MainViewModel()
    {
        AppPaths.Ensure();
        Log.Info("Data folder: " + AppPaths.HardenReport);
        State = new SharedState();
        Scan = new ScanViewModel(State);
        Install = new InstallViewModel(State.Guard);
        Protection = new ProtectionViewModel(State.Guard) { Install = Install };
        Tuning = new TuningViewModel(State);
        Optimizer = new OptimizerViewModel(State);
        Vault = new VaultViewModel(State);
        Activity = new ActivityViewModel();
        Tools = new ToolsViewModel(State);
        Research = new ResearchViewModel();
        History = new HistoryViewModel(State.Guard);
        Dashboard = new DashboardViewModel(this);
        Settings = new SettingsViewModel(this);

        _allNav = new List<(NavItem Item, bool AdvancedOnly)>
        {
            (new("Home", "\uE80F", Dashboard, "Home"), false),
            (new("Scan", "\uE721", Scan, "Protect"), true),
            (new("Protection", "\uEA18", Protection, "Protect"), false),
            (new("Recovery Vault", "\uE72E", Vault, "Protect"), false),
            (new("Performance", "\uEC4A", Tuning, "Optimize"), false),
            (new("Optimizer", "\uE74D", Optimizer, "Optimize"), false),
            (new("Tools", "\uE90F", Tools, "Optimize"), false),
            (new("Research", "\uE82D", Research, "Insight"), true),
            (new("History", "\uE823", History, "Insight"), false), // Segoe MDL2 "Recent"
            (new("Activity", "\uE81C", Activity, "Insight"), true),
            // Settings belongs to no hub: the gear in the top bar opens it (Navigate's hidden-page path), in either mode.
            (new("Settings", "\uE713", Settings, "Settings"), false),
        };
        // The top bar shows four hubs; the open hub's pages show as tabs underneath.
        Hubs = new List<NavHub>
        {
            new("Home", "\uE80F"),
            new("Protect", "\uEA18"),
            new("Optimize", "\uEC4A"),
            new("Insight", "\uE82D"),
        };
        _selectedHub = Hubs[0];
        NavItems = new ObservableCollection<NavItem>();
        HubPages = new System.Windows.Data.ListCollectionView(NavItems)
        {
            Filter = o => o is NavItem n && n.Group == _selectedHub.Name,
        };
        SidebarPages = new System.Windows.Data.ListCollectionView(NavItems);
        SidebarPages.GroupDescriptions.Add(new System.Windows.Data.PropertyGroupDescription(nameof(NavItem.Group)));
        RebuildNav();
        _selected = NavItems[0];
        ToggleModeCommand = new RelayCommand(() => { Advanced = !Advanced; });
        FinishOnboardingCommand = new RelayCommand(p =>
        {
            Advanced = p as string == "Advanced";
            State.Settings.OnboardingDone = true;
            State.Settings.Save();
            OnPropertyChanged(nameof(ShowOnboarding));
            Selected = NavItems[0];
            _ = FinishFirstRunAsync();
        });

        Log.Info($"{AppInfo.Name} {AppInfo.VersionText} started{(AppInfo.IsAdmin ? " as administrator" : " WITHOUT administrator rights")}.");
        var purged = RecoveryVault.PurgeOlderThan(State.Settings.VaultRetentionDays);
        if (purged > 0) Log.Info($"Recovery Vault: removed {Fmt.Count(purged, "backup")} older than {State.Settings.VaultRetentionDays} days.");
        _ = State.GetHardwareAsync();
        // Parse the big intel datasets in the background instead of on first use.
        _ = Task.Run(() =>
        {
            _ = Core.Security.KovertIntel.Notes.Count;
            _ = Core.Security.DriverIntel.Count;
            _ = Core.Security.ExtensionIntel.Count;
            _ = Core.Security.NetworkIntel.Count;
            _ = Core.Security.BigIntel.DomainCount + Core.Security.BigIntel.IpCount + Core.Security.BigIntel.HashCount;
            _intelWarm = true;
            Ui.Post(() => OnPropertyChanged(nameof(IntelText)));
        });
        // Start Kovert Guard just after the window has painted, so opening the app feels instant.
        _ = Task.Delay(350).ContinueWith(_ => State.Guard.StartAsync(), TaskScheduler.Default);
        ResearchViewModel.Opener = id => { Research.Open(id); Navigate(Research); };
        HistoryViewModel.OpenVault = () => Navigate(Vault);
    }

    public SharedState State { get; }
    public InstallViewModel Install { get; }

    /// <summary>Install to the place picked on the first-run screen (if asked), then start the first Smart Scan.</summary>
    private async Task FinishFirstRunAsync()
    {
        if (Install.OfferOnFirstRun && Install.InstallOnFinish)
        {
            var r = Install.CanInstall ? await Install.InstallAsync() : FixResult.Fail(Install.CheckText);
            Dialogs.Info(r.Success ? "Kovert Shield is installed" : "Kovert Shield wasn't installed",
                r.Success ? r.Message : r.Message + " You can choose another place any time on the Protection page.");
        }
        await Dashboard.SmartScan.RunAsync();
    }

    public DashboardViewModel Dashboard { get; }
    public ScanViewModel Scan { get; }
    public ProtectionViewModel Protection { get; }
    public TuningViewModel Tuning { get; }
    public OptimizerViewModel Optimizer { get; }
    public VaultViewModel Vault { get; }
    public ActivityViewModel Activity { get; }
    public ToolsViewModel Tools { get; }
    public ResearchViewModel Research { get; }
    public HistoryViewModel History { get; }
    public SettingsViewModel Settings { get; }
    public System.Windows.Input.ICommand ToggleModeCommand { get; }
    public System.Windows.Input.ICommand FinishOnboardingCommand { get; }
    private readonly List<(NavItem Item, bool AdvancedOnly)> _allNav;

    public bool ShowOnboarding => !State.Settings.OnboardingDone;

    /// <summary>Used by --screenshots to capture pages without saving any settings.</summary>
    public void HideOnboardingForCapture()
    {
        State.Settings.OnboardingDone = true;
        State.Settings.AdvancedMode = true;
        OnPropertyChanged(nameof(ShowOnboarding));
        OnPropertyChanged(nameof(Advanced));
        OnPropertyChanged(nameof(ModeText));
        RebuildNav();
    }

    public bool Advanced
    {
        get => State.Advanced;
        set
        {
            State.Advanced = value;
            OnPropertyChanged();
            OnPropertyChanged(nameof(ModeText));
            RebuildNav();
            Log.Info($"{(value ? "Advanced" : "Simple")} mode.");
        }
    }

    public string ModeText => Advanced ? "Advanced mode" : "Simple mode";

    private void RebuildNav()
    {
        var current = _selected;
        NavItems.Clear();
        foreach (var (item, adv) in _allNav)
            if ((!adv || State.Advanced) && Hubs.Any(h => h.Name == item.Group)) NavItems.Add(item);
        if (current is not null && !Hubs.Any(h => h.Name == current.Group)) { } // on Settings: switching mode there keeps you there
        else if (current is not null && NavItems.Contains(current)) Selected = current;
        else if (NavItems.Count > 0 && current is not null) Selected = NavItems[0];
        HubPages?.Refresh();
        OnPropertyChanged(nameof(ShowSubNav));
        // The list was rebuilt, so the sidebar lost its selection even when the open page stayed the same. The grouped
        // list rebuilds its rows after this returns, so tell it again once it has.
        OnPropertyChanged(nameof(Selected));
        System.Windows.Application.Current?.Dispatcher.BeginInvoke(System.Windows.Threading.DispatcherPriority.ContextIdle,
            new Action(() => OnPropertyChanged(nameof(Selected))));
    }
    public ObservableCollection<NavItem> NavItems { get; }

    /// <summary>The four hubs in the top bar.</summary>
    public List<NavHub> Hubs { get; }
    private NavHub _selectedHub;
    private readonly Dictionary<string, NavItem> _lastInHub = new();

    /// <summary>The open hub. Picking one opens the page you last used in it (or its first page).</summary>
    public NavHub SelectedHub
    {
        get => _selectedHub;
        set
        {
            if (value is null || value == _selectedHub) return;
            var page = _lastInHub.TryGetValue(value.Name, out var last) && NavItems.Contains(last)
                ? last
                : NavItems.FirstOrDefault(n => n.Group == value.Name);
            if (page is not null) Selected = page;
        }
    }

    /// <summary>Every page, grouped by hub, for the left sidebar.</summary>
    public System.Windows.Data.ListCollectionView SidebarPages { get; }

    /// <summary>The open hub's pages, shown as tabs under the top bar.</summary>
    public System.Windows.Data.ListCollectionView HubPages { get; }
    /// <summary>Tabs only appear when the hub has more than one page.</summary>
    public bool ShowSubNav => HubPages.Count > 1;

    private void SyncHub(NavItem page)
    {
        _lastInHub[page.Group] = page;
        var hub = Hubs.FirstOrDefault(h => h.Name == page.Group);
        if (hub is not null && hub != _selectedHub)
        {
            _selectedHub = hub;
            OnPropertyChanged(nameof(SelectedHub));
        }
        HubPages.Refresh();
        OnPropertyChanged(nameof(ShowSubNav));
    }

    public string Title => $"{AppInfo.Name}";
    public string Version => AppInfo.VersionText;
    public AppUpdater Updater => AppUpdater.Instance;
    public bool IsBusy => Scan.IsScanning || Dashboard.SmartScan.IsRunning;

    public ICommand InstallUpdateCommand { get; } = new AsyncRelayCommand(async () =>
    {
        var r = ServiceActions.InUse ? await ServiceActions.UpdateAsync() : await Task.Run(() => AppUpdater.Instance.InstallAsync());
        if (!r.Success) Dialogs.Info("Update", r.Message);
    });

    public ICommand ReleaseNotesCommand { get; } = new RelayCommand(() =>
    {
        var u = AppUpdater.Instance.Available;
        if (u is not null && !string.IsNullOrWhiteSpace(u.Notes)) Dialogs.Info($"What's new in {u.VersionText}", u.Notes);
        else Dialogs.Open(AppInfo.ReleasesPage);
    });
    public string Credit => $"made by {AppInfo.Author}";
    public bool IsAdmin => AppInfo.IsAdmin;
    public string AdminText => IsAdmin ? "Administrator" : "Limited mode (not admin)";
    public int AdminLevel => IsAdmin ? 1 : 2;
    public string IntelText => _intelWarm
        ? $"{Core.Security.KovertIntel.Rules.Count + Core.Security.YaraIntel.Count + Core.Security.SigmaIntel.Count:N0} detection rules · {Core.Security.KovertIntel.Notes.Count:N0} research notes · " +
          $"{Core.Security.DriverIntel.Count + Core.Security.ExtensionIntel.Count + Core.Security.NetworkIntel.Count + Core.Security.BigIntel.DomainCount + Core.Security.BigIntel.IpCount + Core.Security.BigIntel.HashCount:N0} threat signatures"
        : $"{Core.Security.KovertIntel.Rules.Count} detection rules · loading research…";
    private volatile bool _intelWarm;
    public System.Windows.Input.ICommand OpenResearchCommand => new RelayCommand(() => Navigate(Research));
    public System.Windows.Input.ICommand OpenSettingsCommand => new RelayCommand(() => Navigate(Settings));
    public System.Windows.Input.ICommand OpenProtectionCommand => new RelayCommand(() => Navigate(Protection));
    public System.Windows.Input.ICommand SuggestCommand => new RelayCommand(() => Dialogs.Open($"https://github.com/{AppInfo.GitHubOwner}/{AppInfo.GitHubRepo}/issues/new"));
    public System.Windows.Input.ICommand HelpCommand => new RelayCommand(() => Dialogs.Open($"https://github.com/{AppInfo.GitHubOwner}/{AppInfo.GitHubRepo}#readme"));

    public NavItem Selected
    {
        get => _selected;
        set
        {
            if (value is null || !Set(ref _selected, value)) return;
            SyncHub(value);
            OnPropertyChanged(nameof(CurrentPage));
            if (value.ViewModel is IPage page) _ = page.OnShownAsync();
        }
    }

    public object CurrentPage => _selected.ViewModel;

    public void Navigate(object vm)
    {
        var item = NavItems.FirstOrDefault(n => n.ViewModel == vm);
        if (item is not null) { Selected = item; return; }
        // Pages hidden in Simple mode can still be opened from buttons.
        var hidden = _allNav.Select(n => n.Item).FirstOrDefault(n => n.ViewModel == vm);
        if (hidden is null) return;
        _selected = hidden;
        SyncHub(hidden);
        OnPropertyChanged(nameof(Selected));
        OnPropertyChanged(nameof(CurrentPage));
        if (vm is IPage page) _ = page.OnShownAsync();
    }

    public void StartScan(ScanMode mode)
    {
        Navigate(Scan);
        Scan.Start(mode);
    }
}

public interface IPage
{
    Task OnShownAsync();
}
