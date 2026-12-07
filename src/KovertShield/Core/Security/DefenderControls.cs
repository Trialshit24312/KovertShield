using KovertShield.Core.Scanning.Modules;

namespace KovertShield.Core.Security;

/// <summary>One protection switch on the Protection page: its fixed on/off commands, named by ID.</summary>
public sealed record DefenderSwitch(string Id, string Name, string Description, string OnScript, string OffScript, bool Recommended = true);

/// <summary>
/// The Protection page's switches and exclusion removal, shared by the app (when elevated) and the Kovert Service (when the
/// app runs as the user). Only IDs cross the service pipe — never a script.
/// </summary>
public static class DefenderControls
{
    public static readonly DefenderSwitch[] Switches =
    {
        new("realtime", "Real-time protection", "Scans every file as it's downloaded, opened or run.",
            "Set-MpPreference -DisableRealtimeMonitoring $false", "Set-MpPreference -DisableRealtimeMonitoring $true"),
        new("network", "Block malicious websites", "Network Protection stops every browser and app from reaching known malware, phishing and scam sites.",
            "Set-MpPreference -EnableNetworkProtection Enabled", "Set-MpPreference -EnableNetworkProtection Disabled"),
        new("pua", "Block harmful downloads & apps", "Stops adware, bundleware, crypto-miners and junk installers before they run.",
            "Set-MpPreference -PUAProtection Enabled", "Set-MpPreference -PUAProtection Disabled"),
        new("cloud", "Cloud-delivered protection", "Checks brand-new files with Microsoft's cloud in seconds.",
            "Set-MpPreference -MAPSReporting Advanced", "Set-MpPreference -MAPSReporting Disabled"),
        new("ioav", "Scan downloads (IOAV)", "Scans files and attachments downloaded from the internet.",
            "Set-MpPreference -DisableIOAVProtection $false", "Set-MpPreference -DisableIOAVProtection $true"),
        new("behavior", "Behavior monitoring", "Watches running programs for malicious actions (stops malicious operations even from unknown files).",
            "Set-MpPreference -DisableBehaviorMonitoring $false", "Set-MpPreference -DisableBehaviorMonitoring $true"),
        new("cfa", "Ransomware protection", "Controlled Folder Access stops unknown apps changing Documents, Pictures and Desktop. Some games may need to be allowed in Windows Security.",
            "Set-MpPreference -EnableControlledFolderAccess Enabled", "Set-MpPreference -EnableControlledFolderAccess Disabled", Recommended: false),
        new("firewall", "Windows Firewall", "Blocks unsolicited incoming connections on every network type.",
            "Set-NetFirewallProfile -All -Enabled True", "Set-NetFirewallProfile -All -Enabled False"),
    };

    public static DefenderSwitch? Get(string? id) => Switches.FirstOrDefault(s => s.Id == id);

    /// <summary>Turns a switch on or off, with an undo script in the Recovery Vault.</summary>
    public static Task<FixResult> SetAsync(DefenderSwitch s, bool on, CancellationToken ct = default) =>
        SafeOps.WithVaultAsync($"{s.Name} {(on ? "on" : "off")}", "Security", s.Description, async tx =>
        {
            tx.AddRestoreScript($"Undo {s.Name}", on ? s.OffScript : s.OnScript);
            return await Defender.RunAsync(on ? s.OnScript : s.OffScript, $"{s.Name} turned {(on ? "on" : "off")}.", ct);
        });

    /// <summary>Removes a Defender exclusion that exists right now (looked up again here, never trusted as sent).</summary>
    public static async Task<FixResult> RemoveExclusionAsync(string kind, string value, CancellationToken ct = default)
    {
        var prefs = await Defender.GetPrefsAsync(ct);
        var rating = ExclusionModule.RateAll(prefs).FirstOrDefault(r => r.Kind == kind && string.Equals(r.Value, value, StringComparison.OrdinalIgnoreCase));
        return rating is null ? FixResult.Fail("That exclusion isn't set.") : await ExclusionModule.RemoveAsync(rating, ct);
    }
}
