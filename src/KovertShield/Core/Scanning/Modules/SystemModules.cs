using System.Diagnostics;
using System.Text.Json;
using Microsoft.Win32;
using KovertShield.Core.Security;
using KovertShield.Core.Util;

namespace KovertShield.Core.Scanning.Modules;

public sealed class PreScanModule : IScanModule
{
    public string Name => "Pre-scan checks";
    public string Description => "Permissions, antivirus status and threat intel";

    public async Task RunAsync(ScanContext ctx)
    {
        AppPaths.Ensure();
        ctx.Report("Checking administrator rights");
        if (!AppInfo.IsAdmin)
            ctx.Add(new Finding
            {
                Key = "pre:not-admin", Area = ScanArea.System, Severity = Severity.Medium,
                Title = "Kovert Shield is not running as administrator",
                Detail = "Some areas (other users' processes, system registry, Defender exclusions) can't be fully checked. Restart the app with \"Run as administrator\".",
            });

        ctx.Report("Reading Microsoft Defender status");
        ctx.Defender = await Defender.GetStatusAsync(ctx.Token);
        ctx.DefenderPrefs = await Defender.GetPrefsAsync(ctx.Token);
        ctx.AvProducts = await Defender.GetAvProductsAsync(ctx.Token);
        ctx.MpCmdRun = Defender.FindMpCmdRun();

        ctx.Report("Loading Kovert Intel");
        KovertIntel.Load();
        ThreatIntel.Load();
        Log.Info($"Pre-scan: Defender {(ctx.Defender.Available ? "available" : "unavailable")}, " +
                 $"{ctx.DefenderPrefs.ExclusionPath.Count} path exclusions, {ThreatIntel.Count:N0} known-bad hashes, {KovertIntel.Rules.Count} Kovert Intel rules.");
    }
}

public sealed class UpdateModule : IScanModule
{
    public string Name => "Check for updates";
    public string Description => "App, Defender definitions and malware hash feed";

    public async Task RunAsync(ScanContext ctx)
    {
        ctx.Report("Checking for a newer Kovert Shield");
        var upd = await AppUpdater.Instance.CheckAsync(ctx.Token);
        if (upd is not null)
            ctx.Add(new Finding
            {
                Key = "upd:app:" + upd.VersionText, Area = ScanArea.Updates, Severity = Severity.Low,
                Title = $"Kovert Shield {upd.VersionText} is available",
                Detail = $"You're on {AppInfo.VersionText}. Updates add new detections, fewer false alarms and tuning rules.",
                Fix = new FixAction("Update now", ct => AppUpdater.Instance.InstallAsync(false, ct)),
            });

        if (ctx.Options.UpdateDefinitions && ctx.Defender.Available && !ctx.Defender.IsPassive)
        {
            ctx.Report("Updating Microsoft Defender definitions (can take a minute)");
            var r = await Defender.UpdateSignaturesAsync(ctx.Token);
            if (r.Success) Log.Success(r.Message);
            else
            {
                Log.Warn(r.Message);
                if (ctx.Defender.SignatureAgeDays > 3)
                    ctx.Add(new Finding
                    {
                        Key = "upd:defender-sigs", Area = ScanArea.Updates, Severity = Severity.Medium,
                        Title = $"Defender definitions are {ctx.Defender.SignatureAgeDays} days old",
                        Detail = "Out-of-date definitions miss new malware. The automatic update failed — check your internet connection.",
                        Fix = new FixAction("Update definitions", ct => Defender.UpdateSignaturesAsync(ct)),
                    });
            }
        }

        ctx.Report("Updating Kovert Intel (rules, research notes, malware hashes)");
        await ThreatIntel.UpdateAsync(ctx.Token);
    }
}

public sealed class ExclusionModule : IScanModule
{
    public string Name => "Defender exclusions";
    public string Description => "Finds exclusions that hide malware from Defender";

    private static readonly HashSet<string> DangerousProcesses = new(StringComparer.OrdinalIgnoreCase)
    {
        "powershell.exe", "pwsh.exe", "cmd.exe", "wscript.exe", "cscript.exe", "mshta.exe", "rundll32.exe", "regsvr32.exe",
        "explorer.exe", "svchost.exe", "msiexec.exe", "conhost.exe", "dllhost.exe", "python.exe", "pythonw.exe", "java.exe", "javaw.exe",
    };

    private static readonly HashSet<string> DangerousExtensions = new(StringComparer.OrdinalIgnoreCase)
    {
        "exe", "dll", "ps1", "bat", "cmd", "vbs", "vbe", "js", "jse", "scr", "com", "hta", "msi", "jar", "lnk", "wsf", "pif", "sys",
    };

    public sealed record ExclusionRating(string Kind, string Value, Severity Severity, string Reason);

    public static ExclusionRating RatePath(string value)
    {
        var p = Environment.ExpandEnvironmentVariables(value).TrimEnd('\\');
        bool exists = Directory.Exists(p) || File.Exists(p);
        var broad = new[]
        {
            KnownLocations.UserProfile, KnownLocations.AppData, KnownLocations.LocalAppData, KnownLocations.Temp,
            KnownLocations.Downloads, KnownLocations.Desktop, KnownLocations.Documents, KnownLocations.ProgramData,
            KnownLocations.WinDir, KnownLocations.System32, KnownLocations.ProgramFiles, KnownLocations.ProgramFilesX86,
            KnownLocations.PublicDir, @"C:\Users", Path.Combine(KnownLocations.WinDir, "Temp"),
        };
        if (p.Length <= 3 && p.Contains(':'))
            return new("Path", value, Severity.Critical, "Excludes an entire drive — Defender can't see anything on it");
        if (p.Contains('*') && p.Count(c => c == '\\') <= 2)
            return new("Path", value, Severity.High, "Very broad wildcard exclusion");
        if (broad.Any(b => string.Equals(p, b.TrimEnd('\\'), StringComparison.OrdinalIgnoreCase)))
            return new("Path", value, Severity.High, "Excludes a major system or user folder where malware commonly hides");
        if (!exists)
            return new("Path", value, Severity.Medium, "Points to something that no longer exists (stale or left behind by removed software/malware)");
        if (KnownLocations.IsUserWritable(p) && (p.Contains(@"\AppData\Roaming\Microsoft", StringComparison.OrdinalIgnoreCase) || p.Contains(@"\Temp", StringComparison.OrdinalIgnoreCase)))
            return new("Path", value, Severity.High, "Disguised exclusion in a folder malware commonly uses");
        if (KnownLocations.IsUserWritable(p))
            return new("Path", value, Severity.Low, "Excludes a user-writable folder — keep only if you added it on purpose (e.g. a game or FiveM folder)");
        return new("Path", value, Severity.Info, "Looks deliberate — keep it if you recognize it");
    }

    public static ExclusionRating RateProcess(string value)
    {
        var name = Path.GetFileName(value);
        if (DangerousProcesses.Contains(name))
            return new("Process", value, Severity.Critical, $"Excludes {name} — anything run through it bypasses Defender (a classic malware trick)");
        var p = Environment.ExpandEnvironmentVariables(value);
        if (Path.IsPathRooted(p) && !File.Exists(p))
            return new("Process", value, Severity.Medium, "Program no longer exists");
        if (KnownLocations.IsUserWritable(p))
            return new("Process", value, Severity.High, "Excluded program lives in a user-writable folder");
        return new("Process", value, Severity.Info, "Review — keep only if you added it on purpose");
    }

    public static ExclusionRating RateExtension(string value) =>
        DangerousExtensions.Contains(value.TrimStart('.', '*'))
            ? new("Extension", value, Severity.Critical, $"Every \".{value.TrimStart('.', '*')}\" file is invisible to Defender")
            : new("Extension", value, Severity.Low, "Review — extension exclusions are rarely needed");

    public static IEnumerable<ExclusionRating> RateAll(DefenderPrefs prefs) =>
        prefs.ExclusionPath.Select(RatePath)
            .Concat(prefs.ExclusionProcess.Select(RateProcess))
            .Concat(prefs.ExclusionExtension.Select(RateExtension))
            .Concat(prefs.ExclusionIpAddress.Select(ip => new ExclusionRating("IpAddress", ip, Severity.Medium, "Network traffic to/from this address isn't inspected")));

    public static Task<FixResult> RemoveAsync(ExclusionRating r, CancellationToken ct = default)
    {
        var param = r.Kind switch
        {
            "Path" => "ExclusionPath",
            "Process" => "ExclusionProcess",
            "Extension" => "ExclusionExtension",
            _ => "ExclusionIpAddress",
        };
        return SafeOps.WithVaultAsync($"Defender exclusion: {r.Value}", "Security", r.Reason, async tx =>
        {
            tx.AddRestoreScript($"Re-add {param} {r.Value}", $"Add-MpPreference -{param} {PowerShell.Q(r.Value)}");
            return await Defender.RunAsync($"Remove-MpPreference -{param} {PowerShell.Q(r.Value)}", $"Removed exclusion {r.Value}.", ct);
        });
    }

    public Task RunAsync(ScanContext ctx)
    {
        if (!ctx.DefenderPrefs.ExclusionsReadable)
        {
            Log.Warn("Defender exclusions are hidden (needs administrator rights).");
            return Task.CompletedTask;
        }
        foreach (var r in RateAll(ctx.DefenderPrefs))
        {
            ctx.Report(r.Value);
            if (r.Severity == Severity.Info) continue;
            var rating = r;
            ctx.Add(new Finding
            {
                Key = $"excl:{r.Kind}:{r.Value}".ToLowerInvariant(),
                Area = ScanArea.Exclusions, Severity = r.Severity,
                Title = $"Risky Defender {r.Kind.ToLowerInvariant()} exclusion",
                Detail = r.Reason, Location = r.Value,
                Fix = new FixAction("Remove exclusion", ct => RemoveAsync(rating, ct)),
            });
        }
        return Task.CompletedTask;
    }
}

public sealed class SettingsModule : IScanModule
{
    public string Name => "Windows security settings";
    public string Description => "Defender, fake antivirus registrations, AMSI, Secure Boot/TPM, firewall, UAC, SmartScreen, updates, hosts file";

    public async Task RunAsync(ScanContext ctx)
    {
        var d = ctx.Defender;
        var p = ctx.DefenderPrefs;
        ctx.Report("Antivirus protection");
        // Only a verified antivirus may stand in for Defender: a fake registration (defendnot) would otherwise silence these checks too.
        var (avFindings, otherAv) = SecurityProviders.CheckAntivirus(ctx.AvProducts, d);
        foreach (var avf in avFindings) ctx.Add(avf);
        if (otherAv.Count > 0)
            Log.Info($"Third-party antivirus active: {string.Join(", ", otherAv.Select(a => a.Name))}. Defender runs in passive mode.");
        else if (d.Available)
        {
            if (!d.RealTime)
                Add(ctx, "set:def-rt", Severity.Critical, "Real-time protection is OFF",
                    "Nothing is scanning files as they're downloaded or run. Malware often turns this off.",
                    "Turn on", ct => Defender.RunAsync("Set-MpPreference -DisableRealtimeMonitoring $false", "Real-time protection is on.", ct),
                    "Set-MpPreference -DisableRealtimeMonitoring $true");
            if (!d.Behavior)
                Add(ctx, "set:def-bm", Severity.High, "Behavior monitoring is OFF", "Defender can't watch programs for malicious behaviour.",
                    "Turn on", ct => Defender.RunAsync("Set-MpPreference -DisableBehaviorMonitoring $false", "Behavior monitoring is on.", ct),
                    "Set-MpPreference -DisableBehaviorMonitoring $true");
            if (!d.Ioav)
                Add(ctx, "set:def-ioav", Severity.High, "Download scanning is OFF", "Files downloaded from the internet aren't scanned.",
                    "Turn on", ct => Defender.RunAsync("Set-MpPreference -DisableIOAVProtection $false", "Download scanning is on.", ct),
                    "Set-MpPreference -DisableIOAVProtection $true");
            if (!d.TamperProtected)
                ctx.Add(new Finding
                {
                    Key = "set:def-tamper", Area = ScanArea.Settings, Severity = Severity.Medium,
                    Title = "Tamper Protection is off",
                    Detail = "Without it, malware can silently disable Defender. Windows only lets you turn this on yourself.",
                    Fix = new FixAction("Open Windows Security", _ => OpenUri("windowsdefender://threatsettings")),
                });
            if (p.NetworkProtection != 1)
                Add(ctx, "set:def-np", Severity.Medium, "Network Protection is off",
                    "Network Protection blocks connections to malicious and phishing websites in every browser and app.",
                    "Turn on", ct => Defender.RunAsync("Set-MpPreference -EnableNetworkProtection Enabled", "Network Protection is on.", ct),
                    $"Set-MpPreference -EnableNetworkProtection {Math.Max(0, p.NetworkProtection)}");
            if (p.PuaProtection != 1)
                Add(ctx, "set:def-pua", Severity.Medium, "Potentially unwanted app (PUA) blocking is off",
                    "Blocks adware, bundleware, crypto miners and junk installers before they install.",
                    "Turn on", ct => Defender.RunAsync("Set-MpPreference -PUAProtection Enabled", "PUA blocking is on.", ct),
                    $"Set-MpPreference -PUAProtection {Math.Max(0, p.PuaProtection)}");
            if (p.MapsReporting == 0)
                Add(ctx, "set:def-cloud", Severity.Medium, "Cloud-delivered protection is off",
                    "Cloud protection identifies brand-new threats within seconds.",
                    "Turn on", ct => Defender.RunAsync("Set-MpPreference -MAPSReporting Advanced", "Cloud protection is on.", ct),
                    "Set-MpPreference -MAPSReporting Disabled");
        }
        else
        {
            ctx.Add(new Finding
            {
                Key = "set:no-av", Area = ScanArea.Settings, Severity = Severity.Critical,
                Title = "No working antivirus detected",
                Detail = "Microsoft Defender didn't respond and no other antivirus is registered with Windows Security Center.",
                Fix = new FixAction("Open Windows Security", _ => OpenUri("windowsdefender:")),
            });
        }

        ctx.Report("Script scanning (AMSI) providers");
        try { foreach (var af in SecurityProviders.CheckAmsi(SecurityProviders.DefenderActive(d))) ctx.Add(af); }
        catch (Exception ex) { Log.Info("AMSI provider check skipped: " + ex.Message); }

        ctx.Report("Secure Boot, TPM, Memory Integrity");
        try { foreach (var pf in PlatformSecurity.Check(PlatformSecurity.Read(), PlatformSecurity.InstalledAntiCheats())) ctx.Add(pf); }
        catch (Exception ex) { Log.Info("Platform security check skipped: " + ex.Message); }

        ctx.Report("Firewall, SMBv1, update history");
        var facts = await PowerShell.JsonAsync(@"
$r = [ordered]@{}
try { $r.Firewall = @(Get-NetFirewallProfile | ForEach-Object { [pscustomobject]@{ Name = [string]$_.Name; Enabled = [string]$_.Enabled } }) } catch {}
try { $r.Smb1 = (Get-SmbServerConfiguration).EnableSMB1Protocol } catch {}
try { $h = Get-HotFix | Where-Object InstalledOn | Sort-Object InstalledOn -Descending | Select-Object -First 1; if ($h) { $r.LastHotfix = $h.InstalledOn.ToString('yyyy-MM-dd') } } catch {}
[pscustomobject]$r", TimeSpan.FromMinutes(2), ctx.Token);

        if (facts is { } f)
        {
            foreach (var fw in f.Items("Firewall"))
            {
                var name = fw.Str("Name") ?? "?";
                if (!string.Equals(fw.Str("Enabled"), "True", StringComparison.OrdinalIgnoreCase) && fw.Str("Enabled") != "1")
                    Add(ctx, "set:fw:" + name, Severity.High, $"Windows Firewall is off ({name} networks)",
                        "Your PC accepts unsolicited inbound connections on these networks.",
                        "Turn on", ct => Defender.RunAsync($"Set-NetFirewallProfile -Profile {name} -Enabled True", $"{name} firewall is on.", ct),
                        $"Set-NetFirewallProfile -Profile {name} -Enabled False");
            }
            if (f.Bool("Smb1") == true)
                Add(ctx, "set:smb1", Severity.Medium, "SMBv1 file sharing is enabled",
                    "SMBv1 is the obsolete protocol abused by WannaCry. Nothing modern needs it.",
                    "Disable SMBv1", ct => Defender.RunAsync("Set-SmbServerConfiguration -EnableSMB1Protocol $false -Force", "SMBv1 disabled.", ct),
                    "Set-SmbServerConfiguration -EnableSMB1Protocol $true -Force");
            if (DateTime.TryParse(f.Str("LastHotfix"), out var last) && (DateTime.Now - last).TotalDays > 45)
                ctx.Add(new Finding
                {
                    Key = "set:wu-age", Area = ScanArea.Updates, Severity = Severity.Medium,
                    Title = $"No Windows updates installed for {(int)(DateTime.Now - last).TotalDays} days",
                    Detail = "Security patches fix holes that malware and exploits use.",
                    Fix = new FixAction("Open Windows Update", _ => OpenUri("ms-settings:windowsupdate-action")),
                });
        }

        ctx.Report("UAC, SmartScreen, Windows Update service");
        const string sysPol = @"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System";
        if (Reg.GetLong(sysPol, "EnableLUA") == 0)
            RegFix(ctx, "set:uac", Severity.High, "User Account Control (UAC) is disabled",
                "Every program runs with full admin power without asking. Requires a restart after fixing.", sysPol, "EnableLUA", 1);
        if (Reg.GetLong(sysPol, "ConsentPromptBehaviorAdmin") == 0)
            RegFix(ctx, "set:uac-prompt", Severity.Medium, "UAC never prompts administrators",
                "Programs can elevate silently.", sysPol, "ConsentPromptBehaviorAdmin", 5);

        const string ssPol = @"HKLM\SOFTWARE\Policies\Microsoft\Windows\System";
        if (Reg.GetLong(ssPol, "EnableSmartScreen") == 0)
            ctx.Add(new Finding
            {
                Key = "set:smartscreen-pol", Area = ScanArea.Settings, Severity = Severity.High,
                Title = "SmartScreen is disabled by policy",
                Detail = "SmartScreen warns before running unknown downloads. A policy (often set by malware or 'debloat' scripts) turned it off.",
                Location = ssPol,
                Fix = new FixAction("Remove policy", ct => SafeOps.WithVaultAsync("SmartScreen policy", "Security", "SmartScreen disabled by policy",
                    tx => SafeOps.DeleteRegistryValueAsync(tx, ssPol, "EnableSmartScreen", ct))),
            });
        const string edgePol = @"HKLM\SOFTWARE\Policies\Microsoft\Edge";
        if (Reg.GetLong(edgePol, "SmartScreenEnabled") == 0)
            ctx.Add(new Finding
            {
                Key = "set:smartscreen-edge", Area = ScanArea.Settings, Severity = Severity.Medium,
                Title = "Edge SmartScreen is disabled by policy", Detail = "Edge won't block known malicious sites or downloads.", Location = edgePol,
                Fix = new FixAction("Remove policy", ct => SafeOps.WithVaultAsync("Edge SmartScreen policy", "Security", "Edge SmartScreen disabled",
                    tx => SafeOps.DeleteRegistryValueAsync(tx, edgePol, "SmartScreenEnabled", ct))),
            });

        const string wu = @"HKLM\SYSTEM\CurrentControlSet\Services\wuauserv";
        if (Reg.GetLong(wu, "Start") == 4)
            ctx.Add(new Finding
            {
                Key = "set:wu-disabled", Area = ScanArea.Settings, Severity = Severity.High,
                Title = "The Windows Update service is disabled", Detail = "Your PC can't receive security patches.", Location = wu,
                Fix = new FixAction("Re-enable", ct => SafeOps.WithVaultAsync("Windows Update service", "Security", "Service disabled", async tx =>
                {
                    var r = await SafeOps.SetRegistryValueAsync(tx, wu, "Start", 3, RegistryValueKind.DWord, ct);
                    if (r.Success) await Proc.RunAsync(Proc.Sys("sc.exe"), "start wuauserv", TimeSpan.FromSeconds(30), ct);
                    return r.Success ? FixResult.Ok("Windows Update service re-enabled.") : r;
                })),
            });

        if (Reg.GetLong(@"HKLM\SYSTEM\CurrentControlSet\Control\Terminal Server", "fDenyTSConnections") == 0)
            ctx.Add(new Finding
            {
                Key = "set:rdp", Area = ScanArea.Settings, Severity = Severity.Low,
                Title = "Remote Desktop is turned on",
                Detail = "If you don't remote into this PC, turning it off removes a common attack path.",
                Fix = new FixAction("Turn off Remote Desktop", ct => SafeOps.WithVaultAsync("Remote Desktop", "Security", "RDP enabled",
                    tx => SafeOps.SetRegistryValueAsync(tx, @"HKLM\SYSTEM\CurrentControlSet\Control\Terminal Server", "fDenyTSConnections", 1, RegistryValueKind.DWord, ct))),
            });

        ctx.Report("Hosts file");
        CheckHosts(ctx);
    }

    private static readonly string[] ProtectedDomains =
    {
        "microsoft.com", "windowsupdate.com", "update.microsoft", "defender", "wdcp.microsoft", "smartscreen", "malwarebytes",
        "virustotal", "kaspersky", "avast", "avg.com", "eset", "bitdefender", "norton", "mcafee", "sophos", "github.com",
        "discord.com", "steampowered.com", "cfx.re", "fivem.net", "google.com", "paypal.com",
    };

    private static void CheckHosts(ScanContext ctx)
    {
        var hosts = Path.Combine(KnownLocations.System32, @"drivers\etc\hosts");
        try
        {
            if (!File.Exists(hosts)) return;
            var bad = new List<string>();
            var other = 0;
            var managed = Guard.WebShield.ManagedLines();
            foreach (var raw in File.ReadLines(hosts))
            {
                if (managed.Contains(raw.Trim())) continue; // Kovert Shield's own Web Shield block list
                var line = raw.Split('#')[0].Trim();
                if (line.Length == 0) continue;
                var parts = line.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
                if (parts.Length < 2) continue;
                if (parts[1].Equals("localhost", StringComparison.OrdinalIgnoreCase)) continue;
                if (parts.Skip(1).Any(h => ProtectedDomains.Any(dom => h.Contains(dom, StringComparison.OrdinalIgnoreCase))))
                    bad.Add(line);
                else other++;
            }
            if (bad.Count > 0)
                ctx.Add(new Finding
                {
                    Key = "set:hosts", Area = ScanArea.Settings, Severity = Severity.High,
                    Title = "Hosts file redirects security or major websites",
                    Detail = "Malware edits the hosts file to block antivirus updates or send you to fake login pages.",
                    Location = hosts, Reasons = bad.Take(10).ToList(),
                    Fix = new FixAction("Remove those lines", ct => SafeOps.WithVaultAsync("Hosts file", "Security", "Hijacked hosts entries", async tx =>
                    {
                        if (await tx.AddFileAsync(hosts, ct) is null) return FixResult.Fail("Could not back up hosts file.");
                        var keep = File.ReadAllLines(hosts).Where(l => !bad.Contains(l.Split('#')[0].Trim())).ToArray();
                        File.SetAttributes(hosts, FileAttributes.Normal);
                        await File.WriteAllLinesAsync(hosts, keep, ct);
                        await Proc.RunAsync(Proc.Sys("ipconfig.exe"), "/flushdns", TimeSpan.FromSeconds(20), ct);
                        return FixResult.Ok($"Removed {bad.Count} malicious hosts entries.");
                    })),
                });
            else if (other > 0)
                Log.Info($"Hosts file has {other} custom entries (none target security or major sites).");
        }
        catch (Exception ex) { Log.Warn("Hosts check failed: " + ex.Message); }
    }

    private static void Add(ScanContext ctx, string key, Severity sev, string title, string detail, string fixLabel,
        Func<CancellationToken, Task<FixResult>> fix, string undoScript)
    {
        ctx.Add(new Finding
        {
            Key = key, Area = ScanArea.Settings, Severity = sev, Title = title, Detail = detail,
            Fix = new FixAction(fixLabel, ct => SafeOps.WithVaultAsync(title, "Security", detail, async tx =>
            {
                tx.AddRestoreScript("Undo: " + title, undoScript);
                return await fix(ct);
            })),
        });
    }

    private static void RegFix(ScanContext ctx, string key, Severity sev, string title, string detail, string regKey, string name, int value)
    {
        ctx.Add(new Finding
        {
            Key = key, Area = ScanArea.Settings, Severity = sev, Title = title, Detail = detail, Location = $"{regKey}\\{name}",
            Fix = new FixAction("Fix", ct => SafeOps.WithVaultAsync(title, "Security", detail,
                tx => SafeOps.SetRegistryValueAsync(tx, regKey, name, value, RegistryValueKind.DWord, ct))),
        });
    }

    public static Task<FixResult> OpenUri(string uri)
    {
        try
        {
            Process.Start(new ProcessStartInfo(uri) { UseShellExecute = true });
            return Task.FromResult(FixResult.Ok("Opened Windows settings."));
        }
        catch (Exception ex) { return Task.FromResult(FixResult.Fail(ex.Message)); }
    }
}
