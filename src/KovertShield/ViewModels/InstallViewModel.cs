using System.Collections.ObjectModel;
using System.Windows.Input;
using KovertShield.Core;
using KovertShield.Core.Mvvm;
using KovertShield.Core.Security;

namespace KovertShield.ViewModels;

/// <summary>One drive tile in the install-location picker.</summary>
public sealed class DriveOption : ObservableBase
{
    private bool _selected;
    public DriveOption(InstallChoice choice) => Choice = choice;
    public InstallChoice Choice { get; }
    public string Label => Choice.Label;
    public string Dir => Choice.Dir;
    public string Detail => Choice.Detail;
    public bool IsSelected { get => _selected; set => Set(ref _selected, value); }
}

/// <summary>
/// "Where should Kovert Shield live?" — used by the first-run screen and the Protection page. Lists every local NTFS
/// drive, lets the user browse for another admin-only folder, checks the choice is safe and installs or moves there.
/// </summary>
public sealed class InstallViewModel : ObservableBase
{
    private readonly GuardViewModel _guard;
    private string _target = "";
    private string _checkText = "";
    private bool _targetOk;
    private bool _busy;
    private string _message = "";
    private bool _desktopShortcut = true;
    private bool _installOnFinish = true;
    private int _checkVersion;

    public InstallViewModel(GuardViewModel guard)
    {
        _guard = guard;
        PickDriveCommand = new RelayCommand(p => { if (p is DriveOption d) Pick(d); });
        BrowseCommand = new RelayCommand(Browse);
        InstallCommand = new AsyncRelayCommand(async () => { await InstallAsync(); });
        OpenFolderCommand = new RelayCommand(() => { if (Installer.IsInstalled) Dialogs.Open(Installer.InstallDir); });
        Refresh();
    }

    public ObservableCollection<DriveOption> Drives { get; } = new();
    public ICommand PickDriveCommand { get; }
    public ICommand BrowseCommand { get; }
    public ICommand InstallCommand { get; }
    public ICommand OpenFolderCommand { get; }

    public string Target { get => _target; private set => Set(ref _target, value); }
    public string CheckText { get => _checkText; private set => Set(ref _checkText, value); }
    public bool TargetOk { get => _targetOk; private set { if (Set(ref _targetOk, value)) OnPropertyChanged(nameof(CanInstall)); } }
    public bool Busy { get => _busy; private set { if (Set(ref _busy, value)) OnPropertyChanged(nameof(CanInstall)); } }
    public bool CanInstall => TargetOk && !Busy;
    public string Message { get => _message; private set => Set(ref _message, value); }
    public bool DesktopShortcut { get => _desktopShortcut; set => Set(ref _desktopShortcut, value); }
    /// <summary>First-run screen: install to the picked place when the user chooses Simple/Advanced.</summary>
    public bool InstallOnFinish { get => _installOnFinish; set => Set(ref _installOnFinish, value); }

    /// <summary>Show the picker on the first-run screen only when this isn't already the installed copy.</summary>
    public bool OfferOnFirstRun => !Installer.IsInstalledCopy;

    public string CurrentText => Installer.IsInstalled
        ? Installer.IsInstalledCopy
            ? $"Installed in {Installer.InstallDir}."
            : $"Installed in {Installer.InstallDir}. You're running a different copy ({Environment.ProcessPath})."
        : $"Not installed yet. You're running it from {Path.GetDirectoryName(Environment.ProcessPath ?? "") ?? "a download"}.";

    public string InstallButton => !Installer.IsInstalled ? "Install here"
        : string.Equals(Target, Installer.InstallDir, StringComparison.OrdinalIgnoreCase) ? "Repair" : "Move here";

    public void Refresh()
    {
        Drives.Clear();
        foreach (var c in Installer.Choices()) Drives.Add(new DriveOption(c));
        var current = Drives.FirstOrDefault(d => string.Equals(d.Dir, Installer.InstallDir, StringComparison.OrdinalIgnoreCase))
                      ?? Drives.FirstOrDefault(d => d.Choice.IsSystemDrive)
                      ?? Drives.FirstOrDefault();
        if (current is not null) Pick(current);
        else Evaluate(Installer.InstallDir);
        OnPropertyChanged(nameof(CurrentText));
        OnPropertyChanged(nameof(OfferOnFirstRun));
    }

    private void Pick(DriveOption d)
    {
        foreach (var x in Drives) x.IsSelected = ReferenceEquals(x, d);
        Evaluate(d.Dir);
    }

    private void Browse()
    {
        var folder = Dialogs.PickFolderTitled("Choose where to install Kovert Shield (a \"Kovert Shield\" folder is made inside it)");
        if (folder is null) return;
        foreach (var x in Drives) x.IsSelected = false;
        Evaluate(folder);
    }

    private void Evaluate(string path)
    {
        var version = ++_checkVersion;
        Target = path;
        CheckText = "Checking…";
        TargetOk = false;
        _ = Task.Run(() => Installer.Check(path)).ContinueWith(t => Ui.Post(() =>
        {
            if (version != _checkVersion) return; // a newer choice replaced this one
            var (ok, dir, msg) = t.IsCompletedSuccessfully ? t.Result : (false, path, "Couldn't check that folder.");
            Target = dir;
            CheckText = msg;
            TargetOk = ok;
            OnPropertyChanged(nameof(InstallButton));
        }));
    }

    /// <summary>Installs or moves to <see cref="Target"/>, then re-points the sign-in task. Returns the outcome message.</summary>
    public async Task<FixResult> InstallAsync()
    {
        if (!CanInstall) return FixResult.Fail(CheckText);
        if (!Admin.Require("Installing or moving Kovert Shield")) return FixResult.Fail("Needs administrator rights.");
        Busy = true;
        Message = "Installing…";
        try
        {
            var r = await Installer.InstallToAsync(Target, DesktopShortcut);
            if (r.Success) await _guard.RepointStartWithWindowsAsync();
            Message = r.Message;
            return r;
        }
        finally
        {
            Busy = false;
            Refresh();
            OnPropertyChanged(nameof(InstallButton));
        }
    }
}
