using System.Collections.ObjectModel;
using System.Windows.Input;
using KovertShield.Core;
using KovertShield.Core.Ipc;
using KovertShield.Core.Mvvm;
using KovertShield.Core.Security;
using KovertShield.Core.Tuning;

namespace KovertShield.ViewModels;

public sealed class TweakGroup
{
    public TweakGroup(string title, string glyph, IEnumerable<Tweak> tweaks)
    {
        Title = title;
        Glyph = glyph;
        Tweaks = new ObservableCollection<Tweak>(tweaks);
    }

    public string Title { get; }
    public string Glyph { get; }
    public ObservableCollection<Tweak> Tweaks { get; }
}

public sealed class TuningViewModel : ObservableBase, IPage
{
    private readonly SharedState _state;
    private bool _busy;
    private bool _analyzed;
    private string _message = "";
    private int _dpi = 800;
    private double _sens = 1.0;
    private string _pollingText = "Move your mouse quickly inside the box";

    public TuningViewModel(SharedState state)
    {
        _state = state;
        AnalyzeCommand = new AsyncRelayCommand(() => AnalyzeAsync(true), () => !Busy);
        ApplyRecommendedCommand = new AsyncRelayCommand(() => ApplyRecommendedAsync(true), () => !Busy && _analyzed);
        ApplyCommand = new AsyncRelayCommand(p => p is Tweak t ? ApplyAsync(t) : Task.CompletedTask);
        RevertCommand = new AsyncRelayCommand(p => p is Tweak t ? RevertAsync(t) : Task.CompletedTask);
        RevertAllCommand = new AsyncRelayCommand(RevertAllAsync, () => !Busy);
        UpdateRulesCommand = new AsyncRelayCommand(UpdateRulesAsync, () => !Busy);
        OpenLinkCommand = new RelayCommand(p => { if (p is Advice { Link: { } l }) Dialogs.Open(l); });
        RefreshUseCommand = new AsyncRelayCommand(RefreshUseAsync, () => !_sampling);
        GetGpuDriverCommand = new AsyncRelayCommand(async p => { if (p is GpuDriverStatus s) await GetGpuDriverAsync(s); });
        ApplyGameCommand = new AsyncRelayCommand(async p => { if (p is GameRow r) await GameAsync(r, apply: true); });
        UndoGameCommand = new AsyncRelayCommand(async p => { if (p is GameRow r) await GameAsync(r, apply: false); });
        CheckDriversCommand = new AsyncRelayCommand(CheckDriversAsync, () => !DriversBusy);
        InstallDriverCommand = new AsyncRelayCommand(async p => { if (p is DriverOffer o) await InstallDriversAsync(new[] { o }); }, p => !DriversBusy && p is DriverOffer { CanInstall: true });
        InstallAllDriversCommand = new AsyncRelayCommand(() => InstallDriversAsync(DriverOffers.Where(o => o.CanInstall).ToList()), () => !DriversBusy && DriverOffers.Any(o => o.CanInstall));
        CleanDriversCommand = new AsyncRelayCommand(CleanDriversAsync, () => !DriversBusy && OldDrivers.Count > 0);
        EndAppCommand = new AsyncRelayCommand(async p => { if (p is AppUse a) await EndAppAsync(a); });
        SetGoalCommand = new AsyncRelayCommand(async p =>
        {
            if (p is string s && Enum.TryParse<TuningGoal>(s, out var g)) { Goal = g; await EvaluateAsync(); }
        });
    }

    public ICommand AnalyzeCommand { get; }
    public ICommand ApplyRecommendedCommand { get; }
    public ICommand ApplyCommand { get; }
    public ICommand RevertCommand { get; }
    public ICommand RevertAllCommand { get; }
    public ICommand UpdateRulesCommand { get; }
    public ICommand OpenLinkCommand { get; }
    public ICommand SetGoalCommand { get; }
    public ICommand RefreshUseCommand { get; }
    public ICommand GetGpuDriverCommand { get; }
    public ICommand ApplyGameCommand { get; }
    public ICommand UndoGameCommand { get; }

    // ------------------------------------------------------------------ GPU maker drivers
    private string _gpuDriverText = "";
    private bool _gpuBusy;
    public ObservableCollection<GpuDriverStatus> GpuDriverList { get; } = new();
    public string GpuDriverText { get => _gpuDriverText; private set => Set(ref _gpuDriverText, value); }

    private async Task GetGpuDriverAsync(GpuDriverStatus s)
    {
        if (!s.CanInstall) { if (s.Page is { } page) Dialogs.Open(page); return; }
        if (_gpuBusy) return;
        if (!Dialogs.Confirm($"Update {s.Gpu}?",
                $"Kovert Shield will download {s.Latest!.Name ?? "the driver"} {s.Latest.Version}{(s.Latest.Size is { Length: > 0 } z ? $" ({z})" : "")} from {(s.Vendor == GpuVendor.Nvidia ? "NVIDIA" : "AMD")}'s own server, " +
                "check that it's signed by the maker and clean, and then open its installer. Your games keep running until the installer restarts the display driver.")) return;
        _gpuBusy = true;
        try
        {
            var progress = new Progress<(long Done, long Total)>(p => GpuDriverText = p.Total > 0
                ? $"Downloading {s.Latest!.Version}… {p.Done * 100 / p.Total}% ({Fmt.Bytes(p.Done)} of {Fmt.Bytes(p.Total)})" : $"Downloading… {Fmt.Bytes(p.Done)}");
            var r = await GpuDrivers.DownloadAndRunAsync(s, progress);
            GpuDriverText = r.Message;
        }
        finally { _gpuBusy = false; }
    }

    // ------------------------------------------------------------------ game settings
    public sealed record GameRow(GameProfile Profile, bool CanUndo, bool Applied)
    {
        public string Name => Profile.Name;
        public string Why => Profile.Why;
        public string SettingsText => Profile.SettingsText;
        public string StatusText => Applied ? "Best settings applied" : "Not applied yet";
    }

    private string _gamesText = "";
    public ObservableCollection<GameRow> GameProfiles { get; } = new();
    public string GamesText { get => _gamesText; private set => Set(ref _gamesText, value); }

    private async Task GameAsync(GameRow row, bool apply)
    {
        var g = row.Profile;
        if (apply && !Dialogs.Confirm($"Apply the best settings for {g.Name}?",
                g.Why + "\n\n" + string.Join("\n", g.Settings.Select(s => "• " + s.Label).Distinct()) + "\n\nA copy of your current settings is kept, so Undo puts them back.")) return;
        var r = apply ? await GameSettings.ApplyAsync(g) : GameSettings.Undo(g);
        GamesText = r.Message;
        var idx = GameProfiles.IndexOf(row);
        if (idx >= 0) GameProfiles[idx] = new GameRow(g, GameSettings.CanUndo(g), GameSettings.IsApplied(g.Id));
    }
    public ICommand CheckDriversCommand { get; }
    public ICommand InstallDriverCommand { get; }
    public ICommand InstallAllDriversCommand { get; }
    public ICommand CleanDriversCommand { get; }

    // ------------------------------------------------------------------ drivers
    private bool _driversBusy;
    private string _driverText = "Check Windows Update for newer, Microsoft-signed drivers for your devices.";
    private string _oldDriverText = "";
    public ObservableCollection<DriverOffer> DriverOffers { get; } = new();
    public ObservableCollection<DriverPackage> OldDrivers { get; } = new();
    public string DriverText { get => _driverText; private set => Set(ref _driverText, value); }
    public string OldDriverText { get => _oldDriverText; private set => Set(ref _oldDriverText, value); }
    public bool DriversBusy
    {
        get => _driversBusy;
        private set
        {
            if (!Set(ref _driversBusy, value)) return;
            foreach (var c in new[] { CheckDriversCommand, InstallDriverCommand, InstallAllDriversCommand, CleanDriversCommand })
                (c as AsyncRelayCommand)?.RaiseCanExecuteChanged();
        }
    }

    private static bool CanManageDrivers => ServiceActions.InUse || AppInfo.IsAdmin;

    private async Task CheckDriversAsync()
    {
        if (!CanManageDrivers) { DriverText = "Driver updates need administrator rights: run Kovert Shield as administrator or install the Kovert Service (Protection page)."; return; }
        DriversBusy = true;
        try
        {
            DriverText = "Asking Windows Update for drivers… (this can take a minute or two)";
            List<DriverOffer> offers;
            List<DriverPackage> packages;
            if (ServiceActions.InUse)
            {
                var dto = await ServiceClient.CallAsync<DriverScanDto>("drivers.scan", null, 8 * 60_000) ?? throw new InvalidOperationException("The Kovert Service didn't answer.");
                (offers, packages) = (dto.Offers, dto.Packages);
            }
            else (offers, packages) = (await DriverUpdates.SearchAsync(), await DriverUpdates.PackagesAsync());

            DriverOffers.Clear();
            foreach (var o in offers.OrderBy(o => o.Status).ThenBy(o => o.DeviceText)) DriverOffers.Add(o);
            var ready = offers.Count(o => o.CanInstall);
            DriverText = offers.Count == 0 ? "Your drivers are up to date with Windows Update."
                : ready == 0 ? $"Windows Update offers {Fmt.Count(offers.Count, "driver")}, but none is newer than what you have (shown greyed out)."
                : $"{Fmt.Count(ready, "newer driver")} ready. Each is Microsoft-signed, checked against the vulnerable-driver list after install, and your current driver is backed up first.";

            OldDrivers.Clear();
            var old = DriverUpdates.OldPackages(packages);
            foreach (var p in old.OrderByDescending(p => p.Bytes)) OldDrivers.Add(p);
            OldDriverText = old.Count == 0 ? "No old driver versions to remove."
                : $"{Fmt.Count(old.Count, "old driver version")} no device uses ({Fmt.Bytes(old.Sum(p => p.Bytes))}). Newer versions of each are installed.";
        }
        catch (Exception ex) { DriverText = "Couldn't check drivers: " + ex.Message; }
        finally { DriversBusy = false; (InstallAllDriversCommand as AsyncRelayCommand)?.RaiseCanExecuteChanged(); (CleanDriversCommand as AsyncRelayCommand)?.RaiseCanExecuteChanged(); }
    }

    private async Task InstallDriversAsync(IReadOnlyList<DriverOffer> offers)
    {
        offers = offers.Where(o => o.CanInstall).ToList();
        if (offers.Count == 0) return;
        if (!Dialogs.Confirm("Install driver updates?",
                $"Kovert Shield will install {Fmt.Count(offers.Count, "driver")} from Windows Update:\n\n• " + string.Join("\n• ", offers.Select(o => $"{o.DeviceText}: {o.ChangeText}")) +
                "\n\nA restore point is made and each current driver is backed up to the Recovery Vault first. If a new driver contains a file on the vulnerable-driver list it is rolled back straight away.")) return;
        DriversBusy = true;
        var messages = new List<string>();
        try
        {
            foreach (var o in offers)
            {
                DriverText = $"Installing {o.DeviceText}…";
                var r = ServiceActions.InUse
                    ? await ServiceActions.ActAsync("drivers.install", new { id = o.UpdateId }, 25 * 60_000)
                    : await DriverUpdates.InstallAsync(o.UpdateId);
                messages.Add(r.Message);
            }
        }
        finally { DriversBusy = false; }
        Message = string.Join(" ", messages);
        await CheckDriversAsync();
        DriverText = Message;
    }

    private async Task CleanDriversAsync()
    {
        var targets = OldDrivers.ToList();
        if (targets.Count == 0) return;
        if (!Dialogs.Confirm("Remove old driver versions?",
                $"Remove {Fmt.Count(targets.Count, "old driver version")} ({Fmt.Bytes(targets.Sum(p => p.Bytes))}) that no device uses? A newer version of each stays installed. " +
                "Each one is exported to the Recovery Vault first, and Windows refuses to remove any that are in use.")) return;
        DriversBusy = true;
        FixResult r;
        try
        {
            var infs = targets.Select(p => p.Inf).ToList();
            r = ServiceActions.InUse ? await ServiceActions.ActAsync("drivers.clean", new { names = infs }, 15 * 60_000) : await DriverUpdates.RemoveOldAsync(infs);
        }
        finally { DriversBusy = false; }
        await CheckDriversAsync();
        OldDriverText = r.Message;
    }
    public ICommand EndAppCommand { get; }

    // ------------------------------------------------------------------ what's using the PC right now
    private bool _sampling;
    private string _useText = "Measuring…";
    public ObservableCollection<AppUse> Usage { get; } = new();
    public string UseText { get => _useText; private set => Set(ref _useText, value); }

    private async Task RefreshUseAsync()
    {
        if (_sampling) return;
        _sampling = true;
        (RefreshUseCommand as AsyncRelayCommand)?.RaiseCanExecuteChanged();
        try
        {
            UseText = "Measuring for a second…";
            var apps = await ResourceUse.SampleAsync();
            Usage.Clear();
            foreach (var a in apps) Usage.Add(a);
            UseText = apps.Count == 0 ? "Nothing measurable right now." : $"Heaviest apps in your session · measured {DateTime.Now:t}";
        }
        catch (Exception ex) { UseText = "Couldn't measure: " + ex.Message; }
        finally
        {
            _sampling = false;
            (RefreshUseCommand as AsyncRelayCommand)?.RaiseCanExecuteChanged();
        }
    }

    private async Task EndAppAsync(AppUse a)
    {
        if (!a.CanEnd) return;
        if (!Dialogs.Confirm($"Close {a.Title}?",
                $"Kovert Shield will ask {a.Title} to close ({a.ProcessesText}), then end it if it doesn't. Unsaved work in it will be lost.")) return;
        var n = await ResourceUse.EndAsync(a.Name);
        Message = n > 0 ? $"Closed {a.Title}." : $"{a.Title} couldn't be closed (it may need administrator rights).";
        await RefreshUseAsync();
    }

    public ObservableCollection<InfoRow> HardwareRows { get; } = new();
    public ObservableCollection<Advice> Advice { get; } = new();
    public ObservableCollection<TweakGroup> Groups { get; } = new();

    public bool Busy
    {
        get => _busy;
        private set
        {
            if (!Set(ref _busy, value)) return;
            foreach (var c in new[] { AnalyzeCommand, ApplyRecommendedCommand, RevertAllCommand, UpdateRulesCommand })
                (c as AsyncRelayCommand)?.RaiseCanExecuteChanged();
        }
    }

    public string Message { get => _message; set => Set(ref _message, value); }
    public string RulesText => $"Tuning rules v{_state.Knowledge.Version} · {_state.Knowledge.Rules.Count} rules · updated {_state.Knowledge.Updated}";

    public TuningGoal Goal
    {
        get => _state.Goal;
        set
        {
            _state.Goal = value;
            OnPropertyChanged();
            OnPropertyChanged(nameof(IsGaming)); OnPropertyChanged(nameof(IsStreaming));
            OnPropertyChanged(nameof(IsBalanced)); OnPropertyChanged(nameof(IsWork));
        }
    }
    public bool IsGaming => Goal == TuningGoal.Gaming;
    public bool IsStreaming => Goal == TuningGoal.Streaming;
    public bool IsBalanced => Goal == TuningGoal.Balanced;
    public bool IsWork => Goal == TuningGoal.Work;

    public int RecommendedCount => _state.Tweaks.Count(t => t.IsRecommended && t.IsApplicable);
    public int AppliedCount => _state.Tweaks.Count(t => t.IsRecommended && t.IsApplicable && t.IsApplied);
    public double Score => RecommendedCount == 0 ? 0 : AppliedCount * 100.0 / RecommendedCount;

    // --- mouse helpers
    public int Dpi { get => _dpi; set { if (Set(ref _dpi, value)) OnPropertyChanged(nameof(EDpiText)); } }
    public double Sensitivity { get => _sens; set { if (Set(ref _sens, value)) OnPropertyChanged(nameof(EDpiText)); } }
    public string EDpiText => $"eDPI {Dpi * Sensitivity:0}";
    public string PollingText { get => _pollingText; set => Set(ref _pollingText, value); }

    public Task OnShownAsync()
    {
        _ = RefreshUseAsync();
        return _analyzed ? Task.CompletedTask : AnalyzeAsync(false);
    }

    public async Task AnalyzeAsync(bool refreshHardware)
    {
        Busy = true;
        try
        {
            Message = "Fingerprinting your hardware…";
            var hw = await _state.GetHardwareAsync(refreshHardware);
            var rows = new List<InfoRow>
            {
                new("Processor", $"{hw.CpuName} ({hw.Cores} cores / {hw.Threads} threads)"),
                new("Memory", $"{hw.RamGb:0} GB · {Fmt.Count(hw.RamSticks, "stick")}" + (hw.RamSpeedConfigured > 0 ? $" · {hw.RamSpeedConfigured} MT/s" : "") + (hw.XmpLikelyOff ? $" (rated {hw.RamSpeedRated})" : ""), hw.XmpLikelyOff ? 2 : 0),
            };
            foreach (var g in hw.Gpus)
                rows.Add(new InfoRow("Graphics", $"{g.Name}{(g.VramGb > 0 ? $" · {g.VramGb:0.#} GB" : "")} · driver {g.DriverVersion}{(g.InboxDriver ? " (Windows built-in driver)" : g.DriverDate is { } d ? $" ({d:MMM yyyy})" : "")}", g.InboxDriver || g.DriverAgeDays > 120 ? 2 : 0));
            foreach (var d in hw.Displays)
                rows.Add(new InfoRow("Display", $"{d.Width}×{d.Height} @ {d.CurrentHz} Hz (max {d.MaxHz} Hz)", d.CurrentHz < d.MaxHz ? 2 : 0));
            rows.Add(new InfoRow("Storage", $"Windows drive: {hw.SystemDriveMedia}" + (hw.SystemFreeGb >= 0 ? $" · {hw.SystemFreeGb:0} GB free of {hw.SystemSizeGb:0} GB" : ""),
                hw.SystemDriveMedia == "HDD" || hw.SystemFreeGb is >= 0 and < 20 ? 2 : 0));
            rows.Add(new InfoRow("System", $"{hw.OsName} (build {hw.OsBuild}) · {(hw.IsLaptop ? "Laptop" : "Desktop")} {hw.Manufacturer} {hw.Model}".Trim()));
            if (hw.FiveMInstalled) rows.Add(new InfoRow("Games", "FiveM detected", 1));
            Ui.Post(() => { HardwareRows.Clear(); foreach (var r in rows) HardwareRows.Add(r); });

            var gpuStatus = GpuDrivers.Check(hw);
            var games = GameSettings.Detect(hw);
            Ui.Post(() =>
            {
                GpuDriverList.Clear(); foreach (var g in gpuStatus) GpuDriverList.Add(g);
                GpuDriverText = gpuStatus.Any(g => g.CanInstall) ? "A newer graphics driver is available from your GPU maker." : gpuStatus.Count == 0 ? "No NVIDIA or AMD graphics card found." : "Your graphics driver is current.";
                GameProfiles.Clear(); foreach (var g in games) GameProfiles.Add(new GameRow(g, GameSettings.CanUndo(g), GameSettings.IsApplied(g.Id)));
                GamesText = games.Count == 0 ? "No supported games found yet (Fortnite, GTA V / FiveM, CS2, Minecraft, Roblox). Play one once and it shows up here."
                    : $"Kovert Shield worked out the best settings for {Fmt.Count(games.Count, "game")} on this PC ({GameSettings.TierOf(hw)} graphics, {GameSettings.RefreshHz(hw)} Hz screen).";
            });

            Message = "Checking current settings…";
            foreach (var t in _state.Tweaks) await t.RefreshAsync(hw);
            await EvaluateAsync();

            var order = new[] { TweakCategory.Display, TweakCategory.Windows, TweakCategory.Graphics, TweakCategory.Mouse, TweakCategory.Game, TweakCategory.Privacy };
            var glyphs = new Dictionary<TweakCategory, string>
            {
                [TweakCategory.Display] = "", [TweakCategory.Windows] = "", [TweakCategory.Graphics] = "",
                [TweakCategory.Mouse] = "", [TweakCategory.Game] = "", [TweakCategory.Privacy] = "",
            };
            var groups = order.Select(c => new TweakGroup(
                    c == TweakCategory.Privacy ? "Privacy & ads" : c == TweakCategory.Game ? "FiveM / GTA V" : c.ToString(),
                    glyphs[c],
                    _state.Tweaks.Where(t => t.Category == c).OrderByDescending(t => t.IsRecommended).ThenBy(t => t.State == TweakState.NotApplicable)))
                .Where(g => g.Tweaks.Count > 0).ToList();
            Ui.Post(() => { Groups.Clear(); foreach (var g in groups) Groups.Add(g); });
            _analyzed = true;
            Message = $"Analyzed {hw.Summary}";
        }
        catch (Exception ex)
        {
            Message = "Analysis failed: " + ex.Message;
            Log.Error("Performance analysis failed", ex);
        }
        finally
        {
            Busy = false;
            ScoreChanged();
        }
    }

    private async Task EvaluateAsync()
    {
        var hw = await _state.GetHardwareAsync();
        var advice = Advisor.Evaluate(_state.Knowledge, hw, Goal, _state.Tweaks);
        Ui.Post(() => { Advice.Clear(); foreach (var a in advice) Advice.Add(a); });
        ScoreChanged();
    }

    private void ScoreChanged()
    {
        OnPropertyChanged(nameof(RecommendedCount));
        OnPropertyChanged(nameof(AppliedCount));
        OnPropertyChanged(nameof(Score));
        OnPropertyChanged(nameof(RulesText));
    }

    public bool Analyzed => _analyzed;

    public int PendingCount => _state.Tweaks.Count(t => t.IsRecommended && t.IsApplicable && !t.IsApplied);

    public async Task ApplyRecommendedAsync(bool confirm)
    {
        var hw = await _state.GetHardwareAsync();
        var todo = _state.Tweaks.Where(t => t.IsRecommended && t.IsApplicable && !t.IsApplied).ToList();
        if (todo.Count == 0) { Message = "Everything recommended for your PC is already applied."; return; }
        if (confirm && !Dialogs.Confirm("Apply recommended settings?",
                $"Kovert Shield will apply {Fmt.Count(todo.Count, "optimization")} for {Goal}:\n\n• " + string.Join("\n• ", todo.Select(t => t.Name)) +
                "\n\nEach one can be reverted individually, and the originals are saved in the Recovery Vault."))
            return;
        Busy = true;
        try
        {
            if (_state.Settings.CreateRestorePoint)
            {
                if (ServiceActions.InUse) await ServiceActions.ActAsync("restorepoint.create", new { description = "Kovert Shield performance tuning" }, 300_000);
                else await RestorePoint.EnsureAsync("Kovert Shield performance tuning");
            }
            int ok = 0, fail = 0;
            bool restart = false;
            foreach (var t in todo)
            {
                Message = $"Applying: {t.Name}";
                var r = await ChangeAsync(t, hw, apply: true);
                if (r.Success) { ok++; restart |= t.RequiresRestart; } else fail++;
            }
            Message = $"Applied {Fmt.Count(ok, "optimization")}{(fail > 0 ? $", {fail} couldn't be applied (see Activity)" : "")}.{(restart ? " Restart your PC to finish." : "")}";
        }
        finally
        {
            Busy = false;
            ScoreChanged();
        }
    }

    /// <summary>
    /// Machine-wide tweaks go through the Kovert Service when it's in use; per-user ones (mouse, display, NVIDIA, HKCU)
    /// are the user's own settings and stay here.
    /// </summary>
    private static async Task<FixResult> ChangeAsync(Tweak t, HardwareProfile hw, bool apply)
    {
        if (!ServiceActions.InUse || !t.ServiceCanApply)
        {
            // Session tweaks are the user's own settings: applied here as the user, no administrator needed.
            if (!t.SessionTweak && !Admin.Require(t.Name)) return FixResult.Fail("Needs administrator rights.");
            return apply ? await t.ApplyAsync(hw) : await t.RevertAsync(hw);
        }
        t.Busy = true;
        try
        {
            var r = await ServiceActions.ActAsync(apply ? "tweak.apply" : "tweak.revert", new { id = t.Id }, 300_000);
            await t.RefreshAsync(hw); // read back what the service set
            return r;
        }
        finally { t.Busy = false; }
    }

    private async Task ApplyAsync(Tweak t)
    {
        var hw = await _state.GetHardwareAsync();
        var r = await ChangeAsync(t, hw, apply: true);
        Message = $"{t.Name}: {r.Message}";
        ScoreChanged();
    }

    private async Task RevertAsync(Tweak t)
    {
        var hw = await _state.GetHardwareAsync();
        var r = await ChangeAsync(t, hw, apply: false);
        Message = $"{t.Name}: {r.Message}";
        ScoreChanged();
    }

    private async Task RevertAllAsync()
    {
        var changed = _state.Tweaks.Where(t => t.CanRevert).ToList();
        if (changed.Count == 0) { Message = "Nothing to revert."; return; }
        if (!Dialogs.Confirm("Revert all?", $"Put {Fmt.Count(changed.Count, "setting")} back exactly as they were before Kovert Shield changed them?")) return;
        Busy = true;
        try
        {
            var hw = await _state.GetHardwareAsync();
            foreach (var t in changed) await ChangeAsync(t, hw, apply: false);
            Message = $"Reverted {Fmt.Count(changed.Count, "setting")}.";
        }
        finally
        {
            Busy = false;
            ScoreChanged();
        }
    }

    private async Task UpdateRulesAsync()
    {
        Busy = true;
        try
        {
            var (ok, msg) = await Advisor.UpdateAsync();
            Message = msg;
            if (ok)
            {
                _state.Knowledge = Advisor.Load();
                await EvaluateAsync();
            }
        }
        finally { Busy = false; }
    }
}
