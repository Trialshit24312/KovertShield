using KovertShield.Core.Mvvm;

namespace KovertShield.ViewModels;

/// <summary>
/// The Settings page (the gear in the top bar): Simple/Advanced mode, the Kovert Service, where the app is installed,
/// permissions and About. It holds no state of its own; each section binds to the view model that already owns it.
/// </summary>
public sealed class SettingsViewModel : ObservableBase, IPage
{
    public SettingsViewModel(MainViewModel main) => Main = main;

    public MainViewModel Main { get; }
    public ProtectionViewModel Protection => Main.Protection;
    public InstallViewModel Install => Main.Install;

    public Task OnShownAsync() => Task.CompletedTask;
}
