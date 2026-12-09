using System.Collections.ObjectModel;
using System.Text.Json;
using System.Windows.Input;
using KovertShield.Core;
using KovertShield.Core.Guard;
using KovertShield.Core.Ipc;
using KovertShield.Core.Service;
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
    private static string EventsFile => Path.Combine(AppPaths.UserState, "guard-events.json");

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
            {
                OnPropertyChanged(nameof(Summary));
                if (!ServiceMode && DateTime.UtcNow - _metricsAt > TimeSpan.FromSeconds(5))
                {
                    _metricsAt = DateTime.UtcNow;
                    MetricsText = GuardMetrics.Describe(Engine.Metrics.Snapshot(Engine.QueueDepth));
                }
            }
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
        ServiceCommand = new AsyncRelayCommand(ServiceActionAsync);

        Load();
        _ = Task.Run(RefreshWebState);
        _ = Task.Run(async () =>
        {
            var q = await Proc.RunAsync(Proc.Sys("schtasks.exe"), $"/Query /TN \"{LogonTaskName}\" /XML ONE", TimeSpan.FromSeconds(20));
            var on = q.Ok;
            Ui.Post(() => { _startWithWindows = on; OnPropertyChanged(nameof(StartWithWindows)); });
            // Older versions pointed the task at wherever the exe was saved: move it to the installed copy. Its run level
            // must match whether the Kovert Service is installed (elevated only without the service).
            var wrongPath = on && !q.Output.Contains(Installer.InstalledExe, StringComparison.OrdinalIgnoreCase);
            var wrongLevel = on && AppInfo.IsAdmin && q.Output.Contains("HighestAvailable", StringComparison.OrdinalIgnoreCase) == ServiceSetup.IsInstalled;
            if (wrongPath || wrongLevel)
            {
                Log.Info("Updating the sign-in task (install folder or run level changed).");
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

    /// <summary>Settings were put back (the Kovert Service refused a change): show what's really in force.</summary>
    public void SettingsReloaded() => OnPropertyChanged(string.Empty);

    /// <summary>After Kovert Shield moves to another folder, point the sign-in task at the new copy.</summary>
    public Task RepointStartWithWindowsAsync() => _startWithWindows ? SetStartWithWindowsAsync(true) : Task.CompletedTask;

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
        // With the Kovert Service installed the app runs as the user, so the task needs no administrator rights;
        // without it the app must start elevated, which only a highest-privilege task can do without a prompt.
        var runLevel = ServiceSetup.IsInstalled ? "LIMITED" : "HIGHEST";
        if (runLevel == "HIGHEST" && !Admin.Require("Starting Kovert Guard with Windows"))
        {
            Ui.Post(() => OnPropertyChanged(nameof(StartWithWindows)));
            return;
        }
        var r = on
            ? await Proc.RunAsync(Proc.Sys("schtasks.exe"),
                $"/Create /TN \"{LogonTaskName}\" /TR \"\\\"{exe}\\\" --background\" /SC ONLOGON /RU \"{Environment.UserDomainName}\\{Environment.UserName}\" /IT /RL {runLevel} /DELAY 0000:20 /F",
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
        // With the Kovert Service running, it does all the watching; this app only checks what the user pastes (Run box, terminal).
        Scope = ServiceMode ? GuardScope.UserOnly : GuardScope.All,
    };

    // ------------------------------------------------------------------ Kovert Service (ADR 0001)

    private bool _serviceMode;
    private string _serviceText = "Checking the Kovert Service…";
    private bool _serviceBusy;
    private CancellationTokenSource? _relayCts;

    /// <summary>True while the genuine Kovert Service answers: Guard's system checks run there, as SYSTEM.</summary>
    public bool ServiceMode
    {
        get => _serviceMode;
        private set { ServiceActions.InUse = value; if (Set(ref _serviceMode, value)) { OnPropertyChanged(nameof(ServiceButton)); } }
    }
    public string ServiceText { get => _serviceText; private set => Set(ref _serviceText, value); }
    public bool ServiceBusy { get => _serviceBusy; private set => Set(ref _serviceBusy, value); }
    public string ServiceButton => ServiceSetup.IsInstalled ? (ServiceMode ? "Remove service" : "Repair service") : "Install service";
    public ICommand ServiceCommand { get; private set; } = null!;

    /// <summary>Called once after the window shows: decide where Guard's system checks run, then start Guard.</summary>
    public async Task StartAsync()
    {
        // Only the installed copy may ask the service to act; any other copy keeps Guard inside the app.
        var available = ServiceSetup.IsInstalled && Installer.IsInstalledCopy && await ServiceClient.IsAvailableAsync();
        Ui.Post(() =>
        {
            ServiceMode = available;
            UpdateServiceText(available);
            Apply();
        });
    }

    private void UpdateServiceText(bool available)
    {
        ServiceText = available
            ? "Kovert Service is running as SYSTEM and watches every user's downloads, desktop, startup entries and browser extensions, plus new programs, drivers, Defender and network connections — even when this window is closed."
            : ServiceSetup.IsInstalled
                ? Installer.IsInstalledCopy
                    ? "Kovert Service is installed but this copy of the app can't use it (different version or stopped). Guard runs inside the app."
                    : $"Kovert Service is installed, but only the installed copy ({Installer.InstalledExe}) may use it. Open Kovert Shield from the Start menu. Guard runs inside this copy for now."
                : "Not installed. Kovert Guard runs inside the app, so closing or killing the app stops it.";
        OnPropertyChanged(nameof(ServiceButton));
    }

    private async Task ServiceActionAsync()
    {
        if (ServiceBusy) return;
        if (!Admin.Require(ServiceSetup.IsInstalled ? "Repairing or removing the Kovert Service" : "Installing the Kovert Service")) return;
        var remove = ServiceSetup.IsInstalled && ServiceMode;
        if (remove && !Dialogs.Confirm("Remove the Kovert Service?",
                "Kovert Guard will run inside the app again, so it stops whenever the app is closed. Continue?"))
            return;
        ServiceBusy = true;
        try
        {
            var r = await Task.Run(() => remove ? ServiceSetup.UninstallAsync() : ServiceSetup.InstallAsync());
            Message = r.Message;
            if (r.Success && _startWithWindows) await SetStartWithWindowsAsync(true); // run level follows the service
            var available = !remove && r.Success && Installer.IsInstalledCopy && await ServiceClient.IsAvailableAsync(5000);
            ServiceMode = available;
            UpdateServiceText(available);
            Apply();
        }
        finally { ServiceBusy = false; }
    }

    private sealed record ActResult(bool Ok, string Message, ServiceEventDto? Ev);
    private sealed record RelayState(DateTime ServiceStarted, long LastId);
    private static string RelayFile => Path.Combine(AppPaths.UserState, "service-relay.json");

    /// <summary>Brings the service's Kovert Guard alerts into this window. Acting on one sends only its id back.</summary>
    private void StartRelay()
    {
        _relayCts?.Cancel();
        if (!ServiceMode) return;
        var cts = _relayCts = new CancellationTokenSource();
        _ = Task.Run(async () =>
        {
            RelayState state;
            try { state = JsonSerializer.Deserialize<RelayState>(File.ReadAllText(RelayFile)) ?? new(DateTime.MinValue, 0); }
            catch { state = new(DateTime.MinValue, 0); }
            while (!cts.IsCancellationRequested)
            {
                try
                {
                    var ping = await ServiceClient.CallAsync("ping", null, 3000, cts.Token);
                    var started = ping?.GetProperty("started").GetDateTime() ?? DateTime.MinValue;
                    if (started != state.ServiceStarted) state = new(started, 0); // service restarted: its ids start over
                    var list = await ServiceClient.CallAsync<List<ServiceEventDto>>("events.list", new { since = state.LastId }, 5000, cts.Token) ?? new();
                    foreach (var dto in list)
                    {
                        var ev = FromService(dto);
                        Ui.Post(() => Add(ev, persist: true));
                        state = state with { LastId = Math.Max(state.LastId, dto.Id) };
                    }
                    if (list.Count > 0) File.WriteAllText(RelayFile, JsonSerializer.Serialize(state));
                    if (DateTime.UtcNow - _metricsAt > TimeSpan.FromSeconds(30))
                    {
                        _metricsAt = DateTime.UtcNow;
                        var m = await ServiceClient.CallAsync<GuardMetricsDto>("guard.metrics", null, 5000, cts.Token);
                        Ui.Post(() => MetricsText = GuardMetrics.Describe(m));
                    }
                }
                catch (Exception ex) when (ex is not OperationCanceledException) { Log.Info("Kovert Service relay: " + ex.Message); }
                try { await Task.Delay(TimeSpan.FromSeconds(5), cts.Token); } catch { return; }
            }
        });
    }

    private static GuardEvent FromService(ServiceEventDto d)
    {
        var id = d.Id;
        var e = new GuardEvent
        {
            Time = d.Time,
            Kind = Enum.TryParse<GuardKind>(d.Kind, out var k) ? k : GuardKind.Process,
            Severity = Enum.TryParse<Severity>(d.Severity, out var sev) ? sev : Severity.Medium,
            Score = d.Score,
            Title = d.Title,
            Detail = d.Detail,
            Path = d.Path,
            Reasons = d.Reasons,
            Confidence = Enum.TryParse<Confidence>(d.Confidence, out var conf) ? conf : Confidence.Low,
            Engine = d.Engine,
            UndoLabel = d.CanAct ? d.ActionLabel : null,
            UndoAction = d.CanAct ? async () =>
            {
                try
                {
                    var r = await ServiceClient.CallAsync<ActResult>("events.act", new { id }, 120_000);
                    return r is null ? FixResult.Fail("No answer from the Kovert Service.") : r.Ok ? FixResult.Ok(r.Message) : FixResult.Fail(r.Message);
                }
                catch (Exception ex) { return FixResult.Fail("Kovert Service: " + ex.Message); }
            } : null,
        };
        e.Action = d.Action;
        e.LatencyMs = d.LatencyMs;
        e.VaultId = d.VaultId;
        e.Resolved = d.Resolved;
        return e;
    }

    /// <summary>Starts or restarts the engine to match the settings.</summary>
    public void Apply()
    {
        _s.Save();
        if (_s.GuardOn) Engine.Start(Options);
        else Engine.Stop();
        if (ServiceMode)
            _ = Task.Run(async () =>
            {
                try { await ServiceClient.CallAsync("guard.reload"); }
                catch (Exception ex) { Log.Warn("Couldn't update the Kovert Service's Guard settings: " + ex.Message); }
            });
        StartRelay();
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
            var r = ServiceMode
                ? await ServiceActions.ActAsync(turningOff ? "webshield.off" : "webshield.on", null, 300_000)
                : await Task.Run(() => turningOff ? WebShield.DisableAsync() : WebShield.EnableAsync());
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

    private string _metricsText = "";
    private DateTime _metricsAt = DateTime.MinValue;
    /// <summary>How fast new files and programs get a verdict (from the service when it runs Kovert Guard).</summary>
    public string MetricsText { get => _metricsText; private set => Set(ref _metricsText, value); }

    public string Summary => Engine.Running
        ? $"{Engine.FilesChecked:N0} files and {Engine.ProcessesChecked:N0} programs checked this session · {Fmt.Count(Engine.ThreatsBlocked, "threat")} stopped"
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
            Directory.CreateDirectory(AppPaths.UserState);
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
