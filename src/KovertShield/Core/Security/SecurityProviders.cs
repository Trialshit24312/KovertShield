using KovertShield.Core.Native;
using KovertShield.Core.Scanning;
using KovertShield.Core.Util;

namespace KovertShield.Core.Security;

/// <summary>
/// Checks the two places malware registers itself to switch protection off quietly:
/// <list type="bullet">
/// <item>Windows Security Center antivirus registrations. A fake one (defendnot, no-defender) makes Windows turn
/// Microsoft Defender off while the Security app still says "protected".</item>
/// <item>AMSI providers: DLLs loaded into every PowerShell, script host and Office macro. A rogue one is persistence; a
/// missing Defender one means scripts aren't scanned.</item>
/// </list>
/// Research: vault notes "Fake Antivirus Registration - defendnot" and "AMSI Provider Audit and Integration".
/// </summary>
public static class SecurityProviders
{
    public const string WscAvKey = @"HKLM\SOFTWARE\Microsoft\Security Center\Provider\Av";
    public const string AmsiRoot = @"HKLM\SOFTWARE\Microsoft\AMSI";
    public const string AmsiProvidersKey = AmsiRoot + @"\Providers";

    /// <summary>Signature check; replaceable by tests.</summary>
    internal static Func<string, SignatureInfo> Trust = FileTrust.Check;

    public enum AvVerdict { Trusted, Unrecognized, Leftover, Fake }

    /// <summary>
    /// Judges one non-Defender antivirus registration. Only a validly signed program from a known security vendor,
    /// installed somewhere normal programs can't change, counts as a real antivirus.
    /// </summary>
    public static (AvVerdict Verdict, List<string> Reasons) Judge(AvProduct av, bool defenderActive)
    {
        var reasons = new List<string>();
        var exe = ExpandPath(av.ProductExe);
        if (exe is null || !File.Exists(exe))
        {
            reasons.Add(exe is null ? "It doesn't name the program that is supposed to protect you" : $"Its program ({exe}) doesn't exist");
            return (defenderActive ? AvVerdict.Leftover : AvVerdict.Fake, reasons);
        }
        var sig = Trust(exe);
        var writable = KnownLocations.IsUserWritable(exe);
        if (writable) reasons.Add($"Its program is in a folder any program can change ({exe})");
        if (!sig.IsTrusted) reasons.Add($"Its program isn't validly signed ({sig.Describe()})");
        if (!sig.IsTrusted || writable) return (AvVerdict.Fake, reasons);
        if (PostureIntel.IsKnownSecurityVendor(sig.Signer)) return (AvVerdict.Trusted, reasons);
        reasons.Add($"Signed by \"{sig.Signer}\", which isn't a security vendor Kovert Shield knows");
        return (AvVerdict.Unrecognized, reasons);
    }

    /// <summary>Defender is the antivirus actually doing the work (not passive, not off).</summary>
    public static bool DefenderActive(DefenderStatus d) =>
        d.Available && d.Antivirus && d.RealTime
        && (string.IsNullOrEmpty(d.RunningMode) || d.RunningMode.Contains("Normal", StringComparison.OrdinalIgnoreCase));

    /// <summary>
    /// Findings for every suspicious antivirus registration, and whether a trusted third-party antivirus is active
    /// (only then may Defender's own checks be skipped).
    /// </summary>
    public static (List<Finding> Findings, List<AvProduct> TrustedOthers) CheckAntivirus(IReadOnlyList<AvProduct> products, DefenderStatus defender)
    {
        var findings = new List<Finding>();
        var trusted = new List<AvProduct>();
        var defenderActive = DefenderActive(defender);
        foreach (var av in products.Where(p => !p.IsDefender))
        {
            var (verdict, reasons) = Judge(av, defenderActive);
            switch (verdict)
            {
                case AvVerdict.Trusted:
                    if (av.Enabled) trusted.Add(av);
                    break;
                case AvVerdict.Leftover:
                    findings.Add(AvFinding(av, Severity.Low, 25, $"Leftover antivirus registration: {av.Name}",
                        "An antivirus that is no longer installed is still registered with Windows Security. Microsoft Defender is protecting you, " +
                        "so this is just clutter, unless you never had this antivirus.", reasons));
                    break;
                case AvVerdict.Unrecognized:
                    findings.Add(AvFinding(av, defenderActive ? Severity.Medium : Severity.High, defenderActive ? 45 : 65,
                        $"Unrecognized antivirus registered: {av.Name}",
                        "A program registered itself with Windows Security as your antivirus, and Kovert Shield doesn't know its publisher. " +
                        "If you installed it on purpose, you can ignore this. If you didn't, it may be faking protection so Windows switches Microsoft Defender off.",
                        reasons));
                    break;
                case AvVerdict.Fake:
                    findings.Add(AvFinding(av, defenderActive ? Severity.High : Severity.Critical, defenderActive ? 75 : 95,
                        defenderActive ? $"Suspicious antivirus registration: {av.Name}" : $"Fake antivirus switched Microsoft Defender off: {av.Name}",
                        "Something registered itself with Windows Security as an antivirus without being a real one. Tools like defendnot do this so " +
                        "Windows quietly turns Microsoft Defender off while the Security app still looks fine. Remove the registration, restart, " +
                        "then run a Full scan.", reasons, removable: true));
                    break;
            }
        }
        return (findings, trusted);
    }

    private static Finding AvFinding(AvProduct av, Severity sev, int score, string title, string detail, List<string> reasons, bool removable = false)
    {
        var guid = av.InstanceGuid;
        return new Finding
        {
            Key = $"set:wsc:{guid ?? av.Name}".ToLowerInvariant(), Area = ScanArea.Settings, Severity = sev, Score = score,
            Title = title, Detail = detail, Location = ExpandPath(av.ProductExe) ?? av.ProductExe, Reasons = reasons,
            Fix = removable && IsGuid(guid) ? new FixAction("Remove registration", ct => RemoveAvRegistrationAsync(av.Name, guid!, ct)) : null,
        };
    }

    /// <summary>Removes a fake antivirus registration (registry key backed up in the vault, then the WMI record).</summary>
    public static Task<FixResult> RemoveAvRegistrationAsync(string name, string guid, CancellationToken ct) =>
        SafeOps.WithVaultAsync($"Antivirus registration {name}", "Threat", "Fake antivirus registration", async tx =>
        {
            var key = $@"{WscAvKey}\{guid}";
            var results = new List<FixResult>();
            if (Reg.KeyExists(key)) results.Add(await SafeOps.DeleteRegistryKeyAsync(tx, key, ct));
            var r = await PowerShell.RunAsync(
                $"Get-CimInstance -Namespace root/SecurityCenter2 -ClassName AntiVirusProduct | Where-Object {{ $_.instanceGuid -eq {PowerShell.Q(guid)} }} | Remove-CimInstance -ErrorAction Stop",
                TimeSpan.FromSeconds(45), ct);
            results.Add(r.Ok ? FixResult.Ok("Removed it from Windows Security.") : FixResult.Fail("Windows Security kept the registration: " + r.Combined.Trim()));
            var merged = SafeOps.Merge(results);
            return merged.Success
                ? FixResult.Ok($"Removed the fake antivirus \"{name}\". Restart your PC so Microsoft Defender switches back on, then run a Full scan.")
                : merged;
        });

    // ------------------------------------------------------------------ AMSI

    public sealed record AmsiProvider(string Clsid, string? Dll, string? Name);

    public static List<AmsiProvider> AmsiProviders()
    {
        var list = new List<AmsiProvider>();
        foreach (var clsid in Reg.SubKeys(AmsiProvidersKey))
        {
            var com = $@"HKLM\SOFTWARE\Classes\CLSID\{clsid}";
            list.Add(new AmsiProvider(clsid, ExpandPath(Reg.GetString(com + @"\InprocServer32", null)), Reg.GetString(com, null)));
        }
        return list;
    }

    /// <summary>Audits every registered AMSI provider and Defender's own one.</summary>
    public static List<Finding> CheckAmsi(bool defenderActive, IReadOnlyList<AmsiProvider>? providers = null)
    {
        providers ??= AmsiProviders();
        var findings = new List<Finding>();
        var defenderClsid = PostureIntel.Data.AmsiDefenderClsid;
        foreach (var p in providers)
        {
            var isDefender = string.Equals(p.Clsid, defenderClsid, StringComparison.OrdinalIgnoreCase);
            var label = p.Name ?? p.Clsid;
            if (p.Dll is null || !File.Exists(p.Dll))
            {
                if (!isDefender)
                    findings.Add(AmsiFinding(p, Severity.Low, 20, $"Leftover script-scanning provider: {label}",
                        "A script-scanning (AMSI) provider is registered but its DLL is gone, usually left behind by an uninstalled antivirus.",
                        new() { p.Dll is null ? "No DLL is registered for it" : $"{p.Dll} doesn't exist" }, removable: true));
                continue;
            }
            var sig = Trust(p.Dll);
            var reasons = new List<string>();
            if (KnownLocations.IsUserWritable(p.Dll)) reasons.Add($"Its DLL is in a folder any program can change ({p.Dll})");
            if (!sig.IsTrusted) reasons.Add($"Its DLL isn't validly signed ({sig.Describe()})");
            if (reasons.Count > 0)
            {
                findings.Add(AmsiFinding(p, Severity.High, 80, $"Untrusted DLL loads into every PowerShell window: {label}",
                    "This DLL is registered as a script-scanning (AMSI) provider, so Windows loads it into PowerShell, script hosts and Office macros. " +
                    "Malware registers itself here to run inside those programs or to hide scripts from your antivirus.", reasons, removable: true));
                continue;
            }
            if (!PostureIntel.IsKnownSecurityVendor(sig.Signer))
                findings.Add(AmsiFinding(p, Severity.Medium, 45, $"Unrecognized script-scanning provider: {label}",
                    "A signed DLL from a publisher Kovert Shield doesn't know is registered to load into every PowerShell window. " +
                    "That's normal for some security and developer tools; if you don't recognise it, remove it.",
                    new() { $"Signed by \"{sig.Signer}\"", p.Dll }, removable: true));
        }

        if (defenderActive && !providers.Any(p => string.Equals(p.Clsid, defenderClsid, StringComparison.OrdinalIgnoreCase)))
            findings.Add(new Finding
            {
                Key = "set:amsi:defender-missing", Area = ScanArea.Settings, Severity = Severity.High, Score = 80,
                Title = "Microsoft Defender can't see inside scripts (AMSI provider missing)",
                Detail = "Defender's script-scanning provider has been unregistered, so PowerShell and script attacks aren't checked before they run. " +
                         "Malware does this to blind antivirus. Run a Full scan, then repair Defender (Windows Security → Virus & threat protection → " +
                         "Check for updates), which re-registers it.",
                Location = AmsiProvidersKey, Reasons = new[] { $"{defenderClsid} is missing from {AmsiProvidersKey}" },
                Fix = new FixAction("Update Defender", ct => Defender.UpdateSignaturesAsync(ct)),
            });

        // FeatureBits 0x2 turns on signature checks for providers; anything else set here is unusual.
        if (Reg.GetLong(AmsiRoot, "FeatureBits") is { } bits && bits != 2)
            findings.Add(new Finding
            {
                Key = "set:amsi:featurebits", Area = ScanArea.Settings, Severity = Severity.Low, Score = 20,
                Title = "Script scanning (AMSI) has a non-standard setting",
                Detail = $"HKLM\\SOFTWARE\\Microsoft\\AMSI\\FeatureBits is set to {bits}. Windows doesn't set this by default; it changes whether " +
                         "unsigned script-scanning providers may load. If you didn't set it, delete the value.",
                Location = AmsiRoot,
                Fix = new FixAction("Remove the setting", ct => SafeOps.WithVaultAsync("AMSI FeatureBits", "Setting", "Non-standard AMSI setting",
                    tx => SafeOps.DeleteRegistryValueAsync(tx, AmsiRoot, "FeatureBits", ct))),
            });
        return findings;
    }

    private static Finding AmsiFinding(AmsiProvider p, Severity sev, int score, string title, string detail, List<string> reasons, bool removable)
    {
        var isDefender = string.Equals(p.Clsid, PostureIntel.Data.AmsiDefenderClsid, StringComparison.OrdinalIgnoreCase);
        return new Finding
        {
            Key = $"set:amsi:{p.Clsid}".ToLowerInvariant(), Area = ScanArea.Settings, Severity = sev, Score = score,
            Title = title, Detail = detail, Location = p.Dll ?? $@"{AmsiProvidersKey}\{p.Clsid}", Reasons = reasons,
            Fix = removable && !isDefender && IsGuid(p.Clsid)
                ? new FixAction("Unregister", ct => SafeOps.WithVaultAsync($"AMSI provider {p.Name ?? p.Clsid}", "Threat", "Untrusted AMSI provider",
                    tx => SafeOps.DeleteRegistryKeyAsync(tx, $@"{AmsiProvidersKey}\{p.Clsid}", ct)))
                : null,
        };
    }

    /// <summary>Snapshot of both registration lists, for Kovert Guard to spot additions.</summary>
    public static HashSet<string> Snapshot()
    {
        var set = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var k in Reg.SubKeys(WscAvKey)) set.Add("wsc:" + k);
        foreach (var k in Reg.SubKeys(AmsiProvidersKey)) set.Add("amsi:" + k);
        return set;
    }

    internal static string? ExpandPath(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw)) return null;
        var p = Environment.ExpandEnvironmentVariables(raw.Trim().Trim('"'));
        if (p.StartsWith("windowsdefender:", StringComparison.OrdinalIgnoreCase)) return null;
        return Path.IsPathFullyQualified(p) ? p : null;
    }

    private static bool IsGuid(string? s) => s is not null && Guid.TryParse(s, out _);
}
