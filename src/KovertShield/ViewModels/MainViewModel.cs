using System.Collections.ObjectModel;
using KovertShield.Core;
using KovertShield.Core.Mvvm;
using KovertShield.Core.Security;
using KovertShield.Core.Scanning;

namespace KovertShield.ViewModels;

public sealed class MainViewModel : ObservableBase
{
    private NavItem _selected;

    public MainViewModel()
    {
        AppPaths.Ensure();
        State = new SharedState();
        Scan = new ScanViewModel(State);
        Protection = new ProtectionViewModel();
        Tuning = new TuningViewModel(State);
        Optimizer = new OptimizerViewModel(State);
        Vault = new VaultViewModel(State);
        Activity = new ActivityViewModel();
        Dashboard = new DashboardViewModel(this);

        NavItems = new ObservableCollection<NavItem>
        {
            new("Dashboard", "", Dashboard),
            new("Scan", "", Scan),
            new("Protection", "", Protection),
            new("Performance", "", Tuning),
            new("Optimizer", "", Optimizer),
            new("Recovery Vault", "", Vault),
            new("Activity", "", Activity),
        };
        _selected = NavItems[0];

        Log.Info($"{AppInfo.Name} {AppInfo.VersionText} started{(AppInfo.IsAdmin ? " as administrator" : " WITHOUT administrator rights")}.");
        var purged = RecoveryVault.PurgeOlderThan(State.Settings.VaultRetentionDays);
        if (purged > 0) Log.Info($"Recovery Vault: removed {purged} backup(s) older than {State.Settings.VaultRetentionDays} days.");
        _ = State.GetHardwareAsync();
    }

    public SharedState State { get; }
    public DashboardViewModel Dashboard { get; }
    public ScanViewModel Scan { get; }
    public ProtectionViewModel Protection { get; }
    public TuningViewModel Tuning { get; }
    public OptimizerViewModel Optimizer { get; }
    public VaultViewModel Vault { get; }
    public ActivityViewModel Activity { get; }
    public ObservableCollection<NavItem> NavItems { get; }

    public string Title => $"{AppInfo.Name}";
    public string Version => AppInfo.VersionText;
    public string Credit => $"made by {AppInfo.Author}";
    public bool IsAdmin => AppInfo.IsAdmin;

    public NavItem Selected
    {
        get => _selected;
        set
        {
            if (value is null || !Set(ref _selected, value)) return;
            OnPropertyChanged(nameof(CurrentPage));
            if (value.ViewModel is IPage page) _ = page.OnShownAsync();
        }
    }

    public object CurrentPage => _selected.ViewModel;

    public void Navigate(object vm)
    {
        var item = NavItems.FirstOrDefault(n => n.ViewModel == vm);
        if (item is not null) Selected = item;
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
