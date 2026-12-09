using System.Collections.ObjectModel;
using System.Windows.Input;
using KovertShield.Core;
using KovertShield.Core.Ipc;
using KovertShield.Core.Mvvm;
using KovertShield.Core.Security;
using KovertShield.Core.Tuning;

namespace KovertShield.ViewModels;

public sealed class OptimizerViewModel : ObservableBase, IPage
{
    private readonly SharedState _state;
    private bool _busy;
    private string _message = "";
    private bool _loaded;

    public OptimizerViewModel(SharedState state)
    {
        _state = state;
        foreach (var c in JunkCleaner.Categories()) Junk.Add(c);
        ScanBloatCommand = new AsyncRelayCommand(ScanBloatAsync, () => !Busy);
        RemoveBloatCommand = new AsyncRelayCommand(() => RemoveBloatAsync(true), () => !Busy);
        AnalyzeJunkCommand = new AsyncRelayCommand(AnalyzeJunkAsync, () => !Busy);
        CleanJunkCommand = new AsyncRelayCommand(() => CleanJunkAsync(true), () => !Busy);
        RefreshStartupCommand = new AsyncRelayCommand(LoadStartupAsync);
        OneClickCommand = new AsyncRelayCommand(OneClickAsync, () => !Busy);
    }

    public ObservableCollection<BloatItem> Bloat { get; } = new();
    public ObservableCollection<JunkCategory> Junk { get; } = new();
    public ObservableCollection<StartupApp> Startup { get; } = new();

    public ICommand ScanBloatCommand { get; }
    public ICommand RemoveBloatCommand { get; }
    public ICommand AnalyzeJunkCommand { get; }
    public ICommand CleanJunkCommand { get; }
    public ICommand RefreshStartupCommand { get; }
    public ICommand OneClickCommand { get; }

    public bool Busy
    {
        get => _busy;
        private set
        {
            if (!Set(ref _busy, value)) return;
            foreach (var c in new[] { ScanBloatCommand, RemoveBloatCommand, AnalyzeJunkCommand, CleanJunkCommand, OneClickCommand })
                (c as AsyncRelayCommand)?.RaiseCanExecuteChanged();
        }
    }

    public string Message { get => _message; set => Set(ref _message, value); }
    public long JunkBytes => Junk.Where(j => j.IsSelected).Sum(j => j.Bytes);
    public string JunkTotal => $"{Fmt.Bytes(Junk.Where(j => j.IsSelected).Sum(j => j.Bytes))} can be freed";
    public string BloatTotal => $"{Bloat.Count} found · {Bloat.Count(b => b.IsSelected)} selected";
    public string StartupTotal => $"{Startup.Count(s => s.Enabled)} of {Startup.Count} apps start with Windows";

    public async Task OnShownAsync()
    {
        if (_loaded) return;
        _loaded = true;
        await Task.WhenAll(ScanBloatAsync(), LoadStartupAsync());
        await AnalyzeJunkAsync();
    }

    public async Task ScanBloatAsync()
    {
        Message = "Looking for bloatware…";
        var items = await Task.Run(() => BloatCatalog.ScanAsync());
        Ui.Post(() =>
        {
            Bloat.Clear();
            foreach (var i in items)
            {
                i.PropertyChanged += (_, e) => { if (e.PropertyName == nameof(BloatItem.IsSelected)) OnPropertyChanged(nameof(BloatTotal)); };
                Bloat.Add(i);
            }
            OnPropertyChanged(nameof(BloatTotal));
        });
        Message = items.Count == 0 ? "No known bloatware found." : $"Found {items.Count} removable app(s).";
    }

    public async Task RemoveBloatAsync(bool confirm)
    {
        var targets = Bloat.Where(b => b.IsSelected).ToList();
        if (targets.Count == 0) { Message = "Tick the apps you want removed."; return; }
        if (!ServiceActions.InUse && !Admin.Require("Removing apps")) return;
        if (confirm && !Dialogs.Confirm("Remove selected apps?",
                $"Remove {Fmt.Count(targets.Count, "app")}?\n\n• " + string.Join("\n• ", targets.Select(t => t.Name)) +
                "\n\nA restore record (and a scrambled copy of desktop programs' files) is kept in the Recovery Vault. Desktop programs open their own uninstaller."))
            return;
        Busy = true;
        try
        {
            if (_state.Settings.CreateRestorePoint) await RestorePoint.EnsureAsync("Kovert Shield bloatware removal");
            foreach (var b in targets)
            {
                b.Status = "Removing…";
                Message = $"Removing {b.Name}…";
                var r = ServiceActions.InUse ? await BloatCatalog.RemoveAsUserAsync(b) : await Task.Run(() => BloatCatalog.RemoveAsync(b));
                b.Status = r.Success ? "Removed" : "Failed";
                (r.Success ? (Action<string>)Log.Success : Log.Warn)(r.Message);
            }
            Message = "Done. Restore anything from the Recovery Vault.";
        }
        finally { Busy = false; }
        await ScanBloatAsync();
    }

    public async Task AnalyzeJunkAsync()
    {
        Busy = true;
        try
        {
            Message = "Measuring junk files…";
            if (ServiceActions.InUse) await AnalyzeInServiceAsync();
            else await JunkCleaner.AnalyzeAsync(Junk);
            foreach (var j in Junk)
            {
                j.PropertyChanged -= JunkChanged;
                j.PropertyChanged += JunkChanged;
            }
            OnPropertyChanged(nameof(JunkTotal));
            Message = JunkTotal;
        }
        finally { Busy = false; }
    }

    private void JunkChanged(object? s, System.ComponentModel.PropertyChangedEventArgs e) => OnPropertyChanged(nameof(JunkTotal));

    /// <summary>The service measures (it can read the Windows folders); the app shows the numbers.</summary>
    private async Task AnalyzeInServiceAsync()
    {
        try
        {
            var sizes = await ServiceClient.CallAsync<List<Core.Service.JunkDto>>("junk.analyze", null, 300_000) ?? new();
            foreach (var j in Junk)
                if (sizes.FirstOrDefault(s => s.Name == j.Name) is { } s) { j.Bytes = s.Bytes; j.Files = s.Files; }
        }
        catch (Exception ex) when (ex is not OperationCanceledException) { Message = "The Kovert Service couldn't measure junk files: " + ex.Message; }
    }

    private static async Task<FixResult> CleanInServiceAsync(string name)
    {
        try
        {
            var r = await ServiceClient.CallAsync("junk.clean", new { names = new[] { name } }, 30 * 60_000);
            var first = r is { ValueKind: System.Text.Json.JsonValueKind.Array } a && a.GetArrayLength() > 0 ? a[0] : (System.Text.Json.JsonElement?)null;
            return first is { } f ? new FixResult(f.GetProperty("ok").GetBoolean(), f.GetProperty("message").GetString() ?? "") : FixResult.Fail("The Kovert Service didn't answer.");
        }
        catch (IpcException ex) { return FixResult.Fail(ex.Message); }
        catch (Exception ex) when (ex is not OperationCanceledException) { return FixResult.Fail("The Kovert Service didn't answer: " + ex.Message); }
    }

    public async Task CleanJunkAsync(bool confirm)
    {
        var targets = Junk.Where(j => j.IsSelected && j.Files > 0).ToList();
        if (targets.Count == 0) { Message = "Nothing selected to clean."; return; }
        if (confirm && !Dialogs.Confirm("Clean junk files?",
                $"Clean {Fmt.Bytes(targets.Sum(t => t.Bytes))}?\n\nEvery deleted file is first zipped into the Recovery Vault (scrambled so nothing can run). " +
                $"Old backups are cleared automatically after {_state.Settings.VaultRetentionDays} days, or you can purge them yourself to reclaim the space."))
            return;
        Busy = true;
        try
        {
            foreach (var c in targets)
            {
                c.Status = "Cleaning…";
                Message = $"Cleaning {c.Name}…";
                var r = ServiceActions.InUse ? await CleanInServiceAsync(c.Name) : await Task.Run(() => JunkCleaner.CleanAsync(c));
                c.Status = r.Success ? "Cleaned" : r.Message;
                (r.Success ? (Action<string>)Log.Success : Log.Warn)(r.Message);
            }
            OnPropertyChanged(nameof(JunkTotal));
            Message = "Cleanup finished.";
        }
        finally { Busy = false; }
    }

    private async Task LoadStartupAsync()
    {
        var apps = await Task.Run(StartupApps.List);
        Ui.Post(() =>
        {
            Startup.Clear();
            foreach (var a in apps)
            {
                a.PropertyChanged += (_, e) => { if (e.PropertyName == nameof(StartupApp.Enabled)) OnPropertyChanged(nameof(StartupTotal)); };
                Startup.Add(a);
            }
            OnPropertyChanged(nameof(StartupTotal));
        });
    }

    /// <summary>Cleans selected junk and removes "safe to remove" bloat in one go.</summary>
    private async Task OneClickAsync()
    {
        foreach (var b in Bloat) b.IsSelected = b.Recommended;
        await CleanJunkAsync(true);
        await RemoveBloatAsync(true);
    }
}

public sealed class VaultViewModel : ObservableBase, IPage
{
    private readonly SharedState _state;
    private string _message = "";
    private bool _busy;

    public VaultViewModel(SharedState state)
    {
        _state = state;
        RestoreCommand = new AsyncRelayCommand(p => p is VaultEntry e ? RestoreAsync(e) : Task.CompletedTask, _ => !_busy);
        DeleteCommand = new RelayCommand(p =>
        {
            if (p is not VaultEntry e) return;
            if (!Dialogs.Confirm("Delete backup?", $"Permanently delete the backup \"{e.Label}\"? You won't be able to restore it.")) return;
            if (_state.Guard.ServiceMode) _ = ServiceVaultAsync("vault.delete", new { id = e.Id });
            else Message = RecoveryVault.Delete(e.Id).Message;
        });
        OpenFolderCommand = new RelayCommand(() => Dialogs.Open(AppPaths.Vault));
        PurgeCommand = new RelayCommand(() =>
        {
            if (!Dialogs.Confirm("Purge old backups?", $"Delete backups older than {RetentionDays} days?")) return;
            if (_state.Guard.ServiceMode) _ = ServiceVaultAsync("vault.purge", new { days = RetentionDays });
            else Message = $"Removed {RecoveryVault.PurgeOlderThan(RetentionDays)} old backup(s).";
        });
        RecoveryVault.Changed += () => Ui.Post(Reload);
        Reload();
    }

    public ObservableCollection<VaultEntry> Entries { get; } = new();
    public ICommand RestoreCommand { get; }
    public ICommand DeleteCommand { get; }
    public ICommand OpenFolderCommand { get; }
    public ICommand PurgeCommand { get; }

    public string Message { get => _message; set => Set(ref _message, value); }
    public string TotalText => $"{Fmt.Count(Entries.Count, "backup")} · {Fmt.Bytes(RecoveryVault.TotalBytes())} on disk · stored in {AppPaths.Vault}";
    public bool IsEmpty => Entries.Count == 0;

    public int RetentionDays
    {
        get => _state.Settings.VaultRetentionDays;
        set
        {
            _state.Settings.VaultRetentionDays = Math.Clamp(value, 1, 3650);
            _state.Settings.Save();
            OnPropertyChanged();
        }
    }

    public bool CreateRestorePoint
    {
        get => _state.Settings.CreateRestorePoint;
        set { _state.Settings.CreateRestorePoint = value; _state.Settings.Save(); OnPropertyChanged(); }
    }

    public Task OnShownAsync()
    {
        Reload();
        return Task.CompletedTask;
    }

    private void Reload()
    {
        Entries.Clear();
        foreach (var e in RecoveryVault.List()) Entries.Add(e); // the vault index is readable; changes go through the service
        OnPropertyChanged(nameof(TotalText));
        OnPropertyChanged(nameof(IsEmpty));
    }

    private async Task RestoreAsync(VaultEntry e)
    {
        if (!Dialogs.Confirm("Restore from vault?",
                $"Restore \"{e.Label}\" ({e.Summary})?\n\nFiles go back to their original locations and registry keys, tasks and settings are re-applied." +
                (e.Category == "Threat" ? "\n\n⚠ This item was removed as a THREAT. Only restore it if you're sure it's safe." : "")))
            return;
        _busy = true;
        try
        {
            Message = $"Restoring {e.Label}…";
            var r = _state.Guard.ServiceMode
                ? await ServiceVaultAsync("vault.restore", new { id = e.Id })
                : await Task.Run(() => RecoveryVault.RestoreAsync(e.Id));
            Message = r.Message;
            (r.Success ? (Action<string>)Log.Success : Log.Warn)(r.Message);
        }
        finally { _busy = false; }
    }

    /// <summary>Restore, delete and purge run in the Kovert Service when it's there; only the backup id goes over.</summary>
    private async Task<FixResult> ServiceVaultAsync(string cmd, object args)
    {
        FixResult r;
        try
        {
            var res = await Core.Ipc.ServiceClient.CallAsync(cmd, args, 300_000);
            r = cmd == "vault.purge"
                ? FixResult.Ok($"Removed {res?.GetProperty("removed").GetInt32() ?? 0} old backup(s).")
                : res?.GetProperty("ok").GetBoolean() == true ? FixResult.Ok(res?.GetProperty("message").GetString() ?? "Done.") : FixResult.Fail(res?.GetProperty("message").GetString() ?? "Failed.");
        }
        catch (Exception ex) { r = FixResult.Fail("Kovert Service: " + ex.Message); }
        Message = r.Message;
        Reload();
        return r;
    }
}
