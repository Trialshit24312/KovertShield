using Microsoft.Win32;
using KovertShield.Core.Security;
using KovertShield.Core.Util;

namespace KovertShield.Core.Scanning.Modules;

/// <summary>Registry tampering checks plus a conservative, fully-backed-up cleanup of orphaned entries.</summary>
public sealed class RegistryModule : IScanModule
{
    public string Name => "Registry";
    public string Description => "Tampering, hijacks, and orphaned entries";

    public Task RunAsync(ScanContext ctx)
    {
        ctx.Report("Defender policy tampering");
        const string defPol = @"HKLM\SOFTWARE\Policies\Microsoft\Windows Defender";
        PolicyValue(ctx, defPol, "DisableAntiSpyware", 1, Severity.Critical, "Microsoft Defender is disabled by a registry policy");
        PolicyValue(ctx, defPol, "DisableAntiVirus", 1, Severity.Critical, "Defender antivirus is disabled by a registry policy");
        foreach (var v in new[] { "DisableRealtimeMonitoring", "DisableBehaviorMonitoring", "DisableOnAccessProtection", "DisableScanOnRealtimeEnable", "DisableIOAVProtection" })
            PolicyValue(ctx, defPol + @"\Real-Time Protection", v, 1, Severity.High, $"Defender policy \"{v}\" is set");
        PolicyValue(ctx, defPol + @"\Spynet", "SpynetReporting", 0, Severity.Medium, "Defender cloud protection is disabled by policy");

        ctx.Report("Tool restrictions");
        foreach (var hive in new[] { "HKCU", "HKLM" })
        {
            var sys = $@"{hive}\Software\Microsoft\Windows\CurrentVersion\Policies\System";
            PolicyValue(ctx, sys, "DisableTaskMgr", 1, Severity.High, "Task Manager has been disabled");
            PolicyValue(ctx, sys, "DisableRegistryTools", 1, Severity.High, "Registry Editor has been disabled");
            PolicyValue(ctx, $@"{hive}\Software\Policies\Microsoft\Windows\System", "DisableCMD", 1, Severity.Medium, "Command Prompt has been disabled");
            PolicyValue(ctx, $@"{hive}\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer", "NoFolderOptions", 1, Severity.Medium, "Folder Options (show hidden files) has been disabled");
        }

        ctx.Report("UAC-bypass and file-association hijacks");
        foreach (var cls in new[] { "ms-settings", "mscfile", "exefile", "Folder", "AppX82a6gwre4fdg3bt635tn5ctqjf8msdd2" })
        {
            var key = $@"HKCU\Software\Classes\{cls}\shell\open\command";
            var cmd = Reg.GetString(key, null) ?? Reg.GetString(key, "DelegateExecute");
            if (!Reg.KeyExists(key)) continue;
            var root = $@"HKCU\Software\Classes\{cls}";
            ctx.Add(new Finding
            {
                Key = "reg:uacbypass:" + cls.ToLowerInvariant(), Area = ScanArea.Registry, Severity = Severity.Critical,
                Title = $"UAC-bypass hijack via \"{cls}\"",
                Detail = $"A per-user override makes a trusted Windows tool silently run \"{cmd}\" with admin rights. This is a known malware technique.",
                Location = key,
                Fix = new FixAction("Remove hijack", ct => SafeOps.WithVaultAsync($"Hijack {cls}", "Threat", "UAC bypass", tx => SafeOps.DeleteRegistryKeyAsync(tx, root, ct))),
            });
        }
        var exeOpen = Reg.GetString(@"HKLM\SOFTWARE\Classes\exefile\shell\open\command", null);
        if (exeOpen is not null && exeOpen.Trim() != "\"%1\" %*")
            ctx.Add(new Finding
            {
                Key = "reg:exefile", Area = ScanArea.Registry, Severity = Severity.Critical,
                Title = "Every .exe launch is being routed through another program",
                Detail = $"The .exe file association was changed to: {exeOpen}", Location = @"HKLM\SOFTWARE\Classes\exefile\shell\open\command",
                Fix = new FixAction("Restore default", ct => SafeOps.WithVaultAsync("exefile association", "Threat", "Association hijack",
                    tx => SafeOps.SetRegistryValueAsync(tx, @"HKLM\SOFTWARE\Classes\exefile\shell\open\command", "", "\"%1\" %*", RegistryValueKind.String, ct))),
            });

        const string showAll = @"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\Advanced\Folder\Hidden\SHOWALL";
        var checkedValue = Reg.GetLong(showAll, "CheckedValue");
        if (checkedValue is not null && checkedValue != 1)
            ctx.Add(new Finding
            {
                Key = "reg:showall", Area = ScanArea.Registry, Severity = Severity.Medium,
                Title = "\"Show hidden files\" has been broken",
                Detail = "Malware changes this so hidden files stay invisible even when you turn the option on.", Location = showAll,
                Fix = new FixAction("Repair", ct => SafeOps.WithVaultAsync("SHOWALL", "Threat", "Hidden files broken",
                    tx => SafeOps.SetRegistryValueAsync(tx, showAll, "CheckedValue", 1, RegistryValueKind.DWord, ct))),
            });

        const string inet = @"HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings";
        var pac = Reg.GetString(inet, "AutoConfigURL");
        var proxyOn = Reg.GetLong(inet, "ProxyEnable") == 1;
        if (!string.IsNullOrWhiteSpace(pac) || proxyOn)
            ctx.Add(new Finding
            {
                Key = "reg:proxy", Area = ScanArea.Registry, Severity = Severity.Low,
                Title = "Web traffic goes through a proxy",
                Detail = $"Proxy: {Reg.GetString(inet, "ProxyServer") ?? "-"}  ·  Auto-config script: {pac ?? "-"}. Fine if you set this up (VPN, work, school) — otherwise malware may be intercepting your browsing.",
                Location = inet,
                Fix = new FixAction("Turn off proxy", ct => SafeOps.WithVaultAsync("Proxy settings", "Security", "Proxy configured", async tx =>
                {
                    if (!await tx.AddRegistryKeyAsync(inet, ct)) return FixResult.Fail("Backup failed.");
                    Reg.Set(inet, "ProxyEnable", 0, RegistryValueKind.DWord);
                    Reg.DeleteValue(inet, "AutoConfigURL");
                    return FixResult.Ok("Proxy disabled.");
                })),
            });

        if (ctx.Options.IncludeRegistryCleanup)
        {
            ctx.Report("Orphaned uninstall entries");
            OrphanedUninstall(ctx);
            ctx.Report("Orphaned App Paths");
            OrphanedAppPaths(ctx);
        }
        return Task.CompletedTask;
    }

    private static void PolicyValue(ScanContext ctx, string key, string name, long badValue, Severity sev, string title)
    {
        if (Reg.GetLong(key, name) != badValue) return;
        ctx.Add(new Finding
        {
            Key = $"reg:pol:{key}\\{name}".ToLowerInvariant(), Area = ScanArea.Registry, Severity = sev, Title = title,
            Detail = "Malware and some \"debloat\" scripts set this to weaken your PC. Removing it restores the Windows default.",
            Location = $"{key}\\{name}",
            Fix = new FixAction("Remove policy", ct => SafeOps.WithVaultAsync(title, "Security", "Policy tampering",
                tx => SafeOps.DeleteRegistryValueAsync(tx, key, name, ct))),
        });
    }

    private static void OrphanedUninstall(ScanContext ctx)
    {
        foreach (var root in new[]
                 {
                     @"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
                     @"HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall",
                     @"HKCU\Software\Microsoft\Windows\CurrentVersion\Uninstall",
                 })
            foreach (var sub in Reg.SubKeys(root))
            {
                var key = $@"{root}\{sub}";
                var name = Reg.GetString(key, "DisplayName");
                var uninstall = Reg.GetString(key, "UninstallString");
                if (string.IsNullOrWhiteSpace(name) || string.IsNullOrWhiteSpace(uninstall)) continue;
                if (uninstall.Contains("msiexec", StringComparison.OrdinalIgnoreCase)) continue; // MSI tracks its own state
                var (exe, _) = CommandLine.Parse(uninstall);
                var loc = Reg.GetString(key, "InstallLocation");
                if (exe is null || !Path.IsPathRooted(exe) || File.Exists(exe)) continue;
                if (!string.IsNullOrWhiteSpace(loc) && Directory.Exists(loc)) continue;
                var k = key;
                ctx.Add(new Finding
                {
                    Key = "reg:orphan:" + key.ToLowerInvariant(), Area = ScanArea.Cleanup, Severity = Severity.Info,
                    Title = $"Leftover entry for removed program: {name}",
                    Detail = "Shows in Apps & features but the program's files are gone. Safe to remove (backed up first).",
                    Location = key,
                    Fix = new FixAction("Remove", ct => SafeOps.WithVaultAsync($"Orphan: {name}", "Registry", "Program files missing",
                        tx => SafeOps.DeleteRegistryKeyAsync(tx, k, ct))),
                });
            }
    }

    private static void OrphanedAppPaths(ScanContext ctx)
    {
        const string root = @"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths";
        foreach (var sub in Reg.SubKeys(root))
        {
            var key = $@"{root}\{sub}";
            var target = CommandLine.ResolvePath(Reg.GetString(key, null));
            if (target is null || !Path.IsPathRooted(target) || File.Exists(target)) continue;
            var k = key;
            ctx.Add(new Finding
            {
                Key = "reg:apppath:" + sub.ToLowerInvariant(), Area = ScanArea.Cleanup, Severity = Severity.Info,
                Title = $"Leftover App Path: {sub}", Detail = $"Points to missing file {target}.", Location = key,
                Fix = new FixAction("Remove", ct => SafeOps.WithVaultAsync($"App Path {sub}", "Registry", "Target missing",
                    tx => SafeOps.DeleteRegistryKeyAsync(tx, k, ct))),
            });
        }
    }
}
