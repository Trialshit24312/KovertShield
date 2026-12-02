using System.Collections.ObjectModel;
using System.Windows.Input;
using KovertShield.Core;
using KovertShield.Core.Mvvm;
using KovertShield.Core.Scanning;
using KovertShield.Core.Scanning.Modules;
using KovertShield.Core.Security;
using KovertShield.Core.Util;

namespace KovertShield.ViewModels;

public sealed class ProtectionToggle : ObservableBase
{
    private bool _isOn;
    private bool _busy;

    public string Name { get; init; } = "";
    public string Description { get; init; } = "";
    public string Glyph { get; init; } = "";
    public bool Recommended { get; init; } = true;
    public string OnScript { get; init; } = "";
    public string OffScript { get; init; } = "";

    public bool IsOn { get => _isOn; set { if (Set(ref _isOn, value)) OnPropertyChanged(nameof(StateText)); } }
    public bool Busy { get => _busy; set => Set(ref _busy, value); }
    public string StateText => IsOn ? "On" : "Off";
    public ICommand? ToggleCommand { get; set; }

    /// <summary>Re-pushes IsOn to the UI (undoes the switch's local flip if the change was cancelled or failed).</summary>
    public void Sync() => OnPropertyChanged(nameof(IsOn));
}

public sealed class ExclusionItem
{
    public ExclusionItem(ExclusionModule.ExclusionRating rating, ICommand remove)
    {
        Rating = rating;
        RemoveCommand = remove;
    }

    public ExclusionModule.ExclusionRating Rating { get; }
    public string Kind => Rating.Kind;
    public string Value => Rating.Value;
    public Severity Severity => Rating.Severity;
    public string SeverityText => Rating.Severity == Severity.Info ? "OK" : Rating.Severity.ToString().ToUpperInvariant();
    public string Reason => Rating.Reason;
    public ICommand RemoveCommand { get; }
}

public sealed class ProtectionViewModel : ObservableBase, IPage
{
    private bool _loading;
    private string _defenderText = "";
    private string _message = "";

    public ProtectionViewModel(GuardViewModel guard)
    {
        Guard = guard;
        RefreshCommand = new AsyncRelayCommand(RefreshAsync);
        UpdateCommand = new AsyncRelayCommand(async () =>
        {
            if (!Admin.Require("Updating Microsoft Defender")) return;
            Message = "Updating Microsoft Defender definitions…";
            var r = await Task.Run(() => Defender.UpdateSignaturesAsync());
            Message = r.Message;
            await RefreshAsync();
        });
        OpenSecurityCommand = new RelayCommand(() => Dialogs.Open("windowsdefender:"));
    }

    public GuardViewModel Guard { get; }
    public InstallViewModel? Install { get; init; }
    public NetworkViewModel Network { get; } = new();
    public ObservableCollection<ProtectionToggle> Toggles { get; } = new();
    public ObservableCollection<ExclusionItem> Exclusions { get; } = new();
    public ObservableCollection<InfoRow> Status { get; } = new();
    public ICommand RefreshCommand { get; }
    public ICommand UpdateCommand { get; }
    public ICommand OpenSecurityCommand { get; }

    public bool Loading { get => _loading; set => Set(ref _loading, value); }
    public string DefenderText { get => _defenderText; set => Set(ref _defenderText, value); }
    public string Message { get => _message; set => Set(ref _message, value); }
    public bool HasExclusions => Exclusions.Count > 0;

    private bool _loaded;
    public Task OnShownAsync() => _loaded ? Task.CompletedTask : RefreshAsync();

    public async Task RefreshAsync()
    {
        Loading = true;
        _loaded = true;
        _ = Network.RefreshAsync();
        try
        {
            var status = await Task.Run(() => Defender.GetStatusAsync());
            var prefs = await Task.Run(() => Defender.GetPrefsAsync());
            var av = await Task.Run(() => Defender.GetAvProductsAsync());
            var fw = await Task.Run(() => PowerShell.JsonAsync("Get-NetFirewallProfile | ForEach-Object { [pscustomobject]@{ Name = [string]$_.Name; Enabled = [string]$_.Enabled } }"));
            var fwOn = fw.Items().Any() && fw.Items().All(p => p.Str("Enabled") is "True" or "1");

            DefenderText = status.Available
                ? $"Microsoft Defender · definitions {status.SignatureVersion} ({status.SignatureAgeDays} day(s) old)"
                : "Microsoft Defender isn't responding" + (av.Count > 0 ? $" — active antivirus: {string.Join(", ", av.Where(a => a.Enabled).Select(a => a.Name))}" : "");

            var toggles = new List<ProtectionToggle>
            {
                new() { Name = "Real-time protection", Glyph = "", IsOn = status.RealTime,
                    Description = "Scans every file as it's downloaded, opened or run.",
                    OnScript = "Set-MpPreference -DisableRealtimeMonitoring $false", OffScript = "Set-MpPreference -DisableRealtimeMonitoring $true" },
                new() { Name = "Block malicious websites", Glyph = "", IsOn = prefs.NetworkProtection == 1,
                    Description = "Network Protection stops every browser and app from reaching known malware, phishing and scam sites.",
                    OnScript = "Set-MpPreference -EnableNetworkProtection Enabled", OffScript = "Set-MpPreference -EnableNetworkProtection Disabled" },
                new() { Name = "Block harmful downloads & apps", Glyph = "", IsOn = prefs.PuaProtection == 1,
                    Description = "Stops adware, bundleware, crypto-miners and junk installers before they run.",
                    OnScript = "Set-MpPreference -PUAProtection Enabled", OffScript = "Set-MpPreference -PUAProtection Disabled" },
                new() { Name = "Cloud-delivered protection", Glyph = "", IsOn = prefs.MapsReporting > 0,
                    Description = "Checks brand-new files with Microsoft's cloud in seconds.",
                    OnScript = "Set-MpPreference -MAPSReporting Advanced", OffScript = "Set-MpPreference -MAPSReporting Disabled" },
                new() { Name = "Scan downloads (IOAV)", Glyph = "", IsOn = status.Ioav,
                    Description = "Scans files and attachments downloaded from the internet.",
                    OnScript = "Set-MpPreference -DisableIOAVProtection $false", OffScript = "Set-MpPreference -DisableIOAVProtection $true" },
                new() { Name = "Behavior monitoring", Glyph = "", IsOn = status.Behavior,
                    Description = "Watches running programs for malicious actions (stops malicious operations even from unknown files).",
                    OnScript = "Set-MpPreference -DisableBehaviorMonitoring $false", OffScript = "Set-MpPreference -DisableBehaviorMonitoring $true" },
                new() { Name = "Ransomware protection", Glyph = "", IsOn = prefs.ControlledFolderAccess == 1, Recommended = false,
                    Description = "Controlled Folder Access stops unknown apps changing Documents, Pictures and Desktop. Some games may need to be allowed in Windows Security.",
                    OnScript = "Set-MpPreference -EnableControlledFolderAccess Enabled", OffScript = "Set-MpPreference -EnableControlledFolderAccess Disabled" },
                new() { Name = "Windows Firewall", Glyph = "", IsOn = fwOn,
                    Description = "Blocks unsolicited incoming connections on every network type.",
                    OnScript = "Set-NetFirewallProfile -All -Enabled True", OffScript = "Set-NetFirewallProfile -All -Enabled False" },
            };
            foreach (var t in toggles)
            {
                var toggle = t;
                t.ToggleCommand = new AsyncRelayCommand(() => ToggleAsync(toggle));
            }

            var items = ExclusionModule.RateAll(prefs)
                .OrderByDescending(r => r.Severity)
                .Select(r => new ExclusionItem(r, new AsyncRelayCommand(() => RemoveExclusionAsync(r))))
                .ToList();

            Ui.Post(() =>
            {
                Toggles.Clear();
                foreach (var t in toggles) Toggles.Add(t);
                Exclusions.Clear();
                foreach (var e in items) Exclusions.Add(e);
                OnPropertyChanged(nameof(HasExclusions));
                Status.Clear();
                Status.Add(new InfoRow("Tamper protection", status.TamperProtected ? "On" : "Off — turn on in Windows Security", status.TamperProtected ? 1 : 2));
                Status.Add(new InfoRow("Engine mode", status.RunningMode ?? "Unknown", status.IsPassive ? 2 : 1));
                foreach (var a in av) Status.Add(new InfoRow("Registered antivirus", $"{a.Name} ({(a.Enabled ? "active" : "inactive")})", a.Enabled ? 1 : 0));
                if (!prefs.ExclusionsReadable) Status.Add(new InfoRow("Exclusions", "Hidden — run as administrator", 2));
            });
        }
        finally { Loading = false; }
    }

    private async Task ToggleAsync(ProtectionToggle t)
    {
        var turningOff = t.IsOn;
        if (!Admin.Require($"Changing {t.Name}")) { t.Sync(); return; }
        if (turningOff && !Dialogs.Confirm($"Turn off {t.Name}?", $"{t.Description}\n\nTurning this off makes your PC easier to attack. Continue?"))
        {
            t.Sync();
            return;
        }
        t.Busy = true;
        try
        {
            var script = turningOff ? t.OffScript : t.OnScript;
            var undo = turningOff ? t.OnScript : t.OffScript;
            var r = await SafeOps.WithVaultAsync($"{t.Name} {(turningOff ? "off" : "on")}", "Security", t.Description, async tx =>
            {
                tx.AddRestoreScript($"Undo {t.Name}", undo);
                return await Defender.RunAsync(script, $"{t.Name} turned {(turningOff ? "off" : "on")}.");
            });
            Message = r.Message;
            if (r.Success) t.IsOn = !turningOff;
            (r.Success ? (Action<string>)Log.Success : Log.Warn)(r.Message);
        }
        finally
        {
            t.Busy = false;
            t.Sync();
        }
    }

    private async Task RemoveExclusionAsync(ExclusionModule.ExclusionRating r)
    {
        if (!Admin.Require("Removing a Defender exclusion")) return;
        if (!Dialogs.Confirm("Remove exclusion?", $"{r.Kind}: {r.Value}\n\n{r.Reason}\n\nIt will be saved in the Recovery Vault so you can add it back."))
            return;
        var res = await ExclusionModule.RemoveAsync(r);
        Message = res.Message;
        (res.Success ? (Action<string>)Log.Success : Log.Warn)(res.Message);
        await RefreshAsync();
    }
}
