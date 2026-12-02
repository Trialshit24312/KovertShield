using System.Collections.ObjectModel;
using System.Text.Json;
using System.Windows.Input;
using KovertShield.Core;
using KovertShield.Core.Guard;
using KovertShield.Core.Mvvm;
using KovertShield.Core.Scanning;
using KovertShield.Core.Security;
using KovertShield.Core.Tuning;
using KovertShield.Core.Util;

namespace KovertShield.ViewModels;

/// <summary>Kovert Guard settings, live counters and the list of things it caught.</summary>
public sealed class GuardViewModel : ObservableBase
{
    public const string LogonTaskName = @"KovertShield\Kovert Guard";
    private static string EventsFile => Path.Combine(AppPaths.State, "guard-events.json");

    private readonly AppSettings _s;
    private bool _webBusy;
    private bool _webOn;
    private int _webBlocked;
    private string _message = "";
    private bool _startWithWindows;

    public GuardViewModel(AppSettings settings)
    {
        _s = settings;
        Engine.Detected += e => Ui.Post(() => Add(e, persist: true));
        Engine.PropertyChanged += (_, e) =>
        {
            if (e.PropertyName is nameof(KovertGuard.FilesChecked) or nameof(KovertGuard.ThreatsBlocked) or nameof(KovertGuard.ProcessesChecked) or nameof(KovertGuard.Running))
                OnPropertyChanged(nameof(Summary));
        };

        QuarantineCommand = new AsyncRelayCommand(async p =>
        {
            if (p is not GuardEvent e) return;
            var r = await Task.Run(() => Engine.QuarantineAsync(e));
            Message = r.Message;
            Changed();
        });
        RestoreCommand = new AsyncRelayCommand(async p =>
        {
            if (p is not GuardEvent e) return;
            if (!Dialogs.Confirm("Restore this item?", $"{e.Title}\n\nKovert Guard flagged it because:\n{e.ReasonsText}\n\nOnly restore it if you're sure it's safe. It will be trusted from now on."))
                return;
            var r = await Task.Run(() => Engine.RestoreAsync(e));
            Message = r.Message;
            Changed();
        });
        AllowCommand = new RelayCommand(p =>
        {
            if (p is not GuardEvent e) return;
            if (!Dialogs.Confirm("Trust this item?", $"{e.Title}\n\nKovert Guard won't warn about it again.")) return;
            Engine.Allow(e);
            Changed();
        });
        ClearCommand = new RelayCommand(() =>
        {
            foreach (var e in Events.Where(e => e.Resolved).ToList()) Events.Remove(e);
            Save();
            Changed();
        });
        ToggleWebCommand = new AsyncRelayCommand(ToggleWebAsync);

        Load();
        _ = Task.Run(RefreshWebState);
        _ = Task.Run(async () =>
        {
            var q = await Proc.RunAsync(Proc.Sys("schtasks.exe"), $"/Query /TN \"{LogonTaskName}\" /XML ONE", TimeSpan.FromSeconds(20));
            var on = q.Ok;
            Ui.Post(() => { _startWithWindows = on; OnPropertyChanged(nameof(StartWithWindows)); });
            // Older versions pointed the task at wherever the exe was saved. Move existing users to the Program Files copy.
            if (on && !q.Output.Contains(Installer.InstalledExe, StringComparison.OrdinalIgnoreCase))
            {
                Log.Info("Sign-in task points outside Program Files; moving it to the protected copy.");
                await SetStartWithWindowsAsync(true);
            }
        });
    }

    public KovertGuard Engine => KovertGuard.Instance;
    public ObservableCollection<GuardEvent> Events { get; } = new();
    public ICommand QuarantineCommand { get; }
    public ICommand RestoreCommand { get; }
    public ICommand AllowCommand { get; }
    public ICommand ClearCommand { get; }
    public ICommand ToggleWebCommand { get; }

    public string Message { get => _message; set => Set(ref _message, value); }

    // ------------------------------------------------------------------ settings

    public bool On
    {
        get => _s.GuardOn;
        set
        {
            if (!value && _s.GuardOn && !Dialogs.Confirm("Turn off Kovert Guard?", "Kovert Guard watches downloads, new programs and startup changes in real time. Turning it off makes it easier for malware to slip in. Continue?"))
            {
                OnPropertyChanged();
                return;
            }
            _s.GuardOn = value;
            Apply();
        }
    }

    public bool Files { get => _s.GuardFiles; set { _s.GuardFiles = value; Apply(); } }
    public bool Processes { get => _s.GuardProcesses; set { _s.GuardProcesses = value; Apply(); } }
    public bool Startup { get => _s.GuardStartup; set { _s.GuardStartup = value; Apply(); } }
    public bool AutoBlock { get => _s.GuardAutoBlock; set { _s.GuardAutoBlock = value; Apply(); } }
    public bool KeepInTray { get => _s.KeepRunningInTray; set { _s.KeepRunningInTray = value; _s.Save(); OnPropertyChanged(); } }

    public bool StartWithWindows
    {
        get => _startWithWindows;
        set
        {
            _ = SetStartWithWindowsAsync(value);
        }
    }

    private async Task SetStartWithWindowsAsync(bool on)
    {
        var exe = Environment.ProcessPath;
        if (exe is null) return;
        var installNote = "";
        if (on)
        {
            // The task runs as administrator, so it must run a copy only administrators can change.
            var (ok, installed, msg) = await Task.Run(Installer.EnsureInstalled);
            if (!ok)
            {
                Ui.Post(() => { Message = msg + " Start with Windows wasn't turned on."; OnPropertyChanged(nameof(StartWithWindows)); });
                return;
            }
            exe = installed;
            if (!Installer.IsInstalledCopy) installNote = $" (It runs the copy in {Installer.InstallDir}, which only administrators can change.)";
        }
        var r = on
            ? await Proc.RunAsync(Proc.Sys("schtasks.exe"),
                $"/Create /TN \"{LogonTaskName}\" /TR \"\\\"{exe}\\\" --background\" /SC ONLOGON /RU \"{Environment.UserDomainName}\\{Environment.UserName}\" /IT /RL HIGHEST /DELAY 0000:20 /F",
                TimeSpan.FromSeconds(30))
            : await Proc.RunAsync(Proc.Sys("schtasks.exe"), $"/Delete /TN \"{LogonTaskName}\" /F", TimeSpan.FromSeconds(30));
        Ui.Post(() =>
        {
            if (r.Ok) _startWithWindows = on;
            Message = r.Ok
                ? on ? "Kovert Guard will start quietly in the tray when you sign in." + installNote : "Kovert Guard won't start with Windows any more."
                : "Couldn't change the sign-in task: " + r.Combined.Trim();
            OnPropertyChanged(nameof(StartWithWindows));
        });
    }

    public GuardOptions Options => new()
    {
        Files = _s.GuardFiles, Processes = _s.GuardProcesses, Startup = _s.GuardStartup, AutoBlock = _s.GuardAutoBlock,
    };

    /// <summary>Starts or restarts the engine to match the settings.</summary>
    public void Apply()
    {
        _s.Save();
        if (_s.GuardOn) Engine.Start(Options);
        else Engine.Stop();
        OnPropertyChanged(nameof(On));
        OnPropertyChanged(nameof(Files));
        OnPropertyChanged(nameof(Processes));
        OnPropertyChanged(nameof(Startup));
        OnPropertyChanged(nameof(AutoBlock));
        Changed();
    }

    // ------------------------------------------------------------------ web shield

    public bool WebOn { get => _webOn; set => Set(ref _webOn, value); }
    public bool WebBusy { get => _webBusy; set => Set(ref _webBusy, value); }
    public string WebText => WebOn ? $"{_webBlocked:N0} malicious domains blocked" : "Off — turn on to block malware and phishing domains for every app";

    public void RefreshWebState()
    {
        var on = WebShield.IsEnabled;
        var n = on ? WebShield.BlockedCount : 0;
        Ui.Post(() =>
        {
            _webBlocked = n;
            WebOn = on;
            OnPropertyChanged(nameof(WebText));
        });
    }

    private async Task ToggleWebAsync()
    {
        var turningOff = WebShield.IsEnabled;
        WebBusy = true;
        try
        {
            var r = await Task.Run(() => turningOff ? WebShield.DisableAsync() : WebShield.EnableAsync());
            Message = r.Message;
            (r.Success ? (Action<string>)Log.Success : Log.Warn)(r.Message);
        }
        finally
        {
            WebBusy = false;
            await Task.Run(RefreshWebState);
            OnPropertyChanged(nameof(WebOn));
        }
    }

    // ------------------------------------------------------------------ events

    public int OpenAlerts => Events.Count(e => !e.Resolved && e.Severity >= Severity.High);
    public bool HasEvents => Events.Count > 0;

    public string Summary => Engine.Running
        ? $"{Engine.FilesChecked:N0} files and {Engine.ProcessesChecked:N0} programs checked this session · {Engine.ThreatsBlocked:N0} threat(s) stopped"
        : "Real-time protection from Kovert Shield is off.";

    public event Action<GuardEvent>? Notify;

    private void Add(GuardEvent e, bool persist)
    {
        Events.Insert(0, e);
        while (Events.Count > 200) Events.RemoveAt(Events.Count - 1);
        e.PropertyChanged += (_, _) => Ui.Post(() => Changed(save: false));
        if (persist && e.Severity >= Severity.Medium) Notify?.Invoke(e);
        Changed(save: persist);
    }

    private void Changed(bool save = true)
    {
        OnPropertyChanged(nameof(OpenAlerts));
        OnPropertyChanged(nameof(HasEvents));
        OnPropertyChanged(nameof(Summary));
        if (save) Save();
    }

    private sealed record Stored(DateTime Time, GuardKind Kind, Severity Severity, int Score, string Title, string Detail, string? Path,
        string? Sha256, List<string> Reasons, string? StartupKey, string? StartupValue, string Action, string? VaultId, bool Resolved);

    private void Save()
    {
        try
        {
            Directory.CreateDirectory(AppPaths.State);
            var list = Events.Take(100).Select(e => new Stored(e.Time, e.Kind, e.Severity, e.Score, e.Title, e.Detail, e.Path, e.Sha256,
                e.Reasons.ToList(), e.StartupKey, e.StartupValue, e.Action, e.VaultId, e.Resolved)).ToList();
            File.WriteAllText(EventsFile, JsonSerializer.Serialize(list));
        }
        catch { }
    }

    private void Load()
    {
        try
        {
            if (!File.Exists(EventsFile)) return;
            var list = JsonSerializer.Deserialize<List<Stored>>(File.ReadAllText(EventsFile)) ?? new();
            foreach (var s in list.OrderBy(s => s.Time))
            {
                var e = new GuardEvent
                {
                    Time = s.Time, Kind = s.Kind, Severity = s.Severity, Score = s.Score, Title = s.Title, Detail = s.Detail, Path = s.Path,
                    Sha256 = s.Sha256, Reasons = s.Reasons, StartupKey = s.StartupKey, StartupValue = s.StartupValue,
                };
                e.Action = s.Action;
                e.VaultId = s.VaultId;
                e.Resolved = s.Resolved;
                Add(e, persist: false);
            }
        }
        catch { }
    }
}
