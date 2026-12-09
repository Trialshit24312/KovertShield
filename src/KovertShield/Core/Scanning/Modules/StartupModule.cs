using System.Xml.Linq;
using Microsoft.Win32;
using KovertShield.Core.Security;
using KovertShield.Core.Util;

namespace KovertShield.Core.Scanning.Modules;

public sealed record StartupEntry(
    string Source, string Name, string Command, string? Exe, string? Payload, string Location,
    Func<VaultTransaction, CancellationToken, Task<FixResult>> Remove, bool HiddenTask = false);

/// <summary>Everything that starts automatically: Run keys, Startup folders, scheduled tasks, services, Winlogon, IFEO, WMI.</summary>
public sealed class StartupModule : IScanModule
{
    public string Name => "Startup & persistence";
    public string Description => "Run keys, startup folders, tasks, services, WMI";

    public static readonly string[] RunKeys =
    {
        @"HKCU\Software\Microsoft\Windows\CurrentVersion\Run",
        @"HKCU\Software\Microsoft\Windows\CurrentVersion\RunOnce",
        @"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
        @"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce",
        @"HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run",
        @"HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce",
        @"HKCU\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run",
        @"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run",
    };

    /// <summary>
    /// Run keys of the machine and the current user — or, when <paramref name="profiles"/> is given (Kovert Service,
    /// running as SYSTEM), of the machine and every signed-in user's own registry hive (HKU\&lt;SID&gt;).
    /// </summary>
    public static List<StartupEntry> CollectRunKeys(IReadOnlyList<UserProfile>? profiles = null)
    {
        var keys = profiles is null
            ? RunKeys.Select(k => (Key: k, User: (string?)null)).ToList()
            : RunKeys.Where(k => k.StartsWith("HKLM")).Select(k => (Key: k, User: (string?)null))
                .Concat(profiles.Where(p => p.HiveLoaded).SelectMany(p => RunKeys.Where(k => k.StartsWith("HKCU"))
                    .Select(k => (Key: $@"HKU\{p.Sid}" + k[4..], User: (string?)p.UserName))))
                .ToList();
        var list = new List<StartupEntry>();
        foreach (var (key, user) in keys)
            foreach (var (name, value) in Reg.Values(key))
            {
                var cmd = value?.ToString() ?? "";
                if (string.IsNullOrWhiteSpace(cmd)) continue;
                var (exe, payload) = CommandLine.Parse(cmd);
                var k = key; var n = name;
                list.Add(new StartupEntry(user is not null ? $"Run key (user {user})" : key.StartsWith("HKCU") ? "Run key (user)" : "Run key (machine)", name, cmd, exe, payload,
                    $"{key}\\{name}", (tx, ct) => SafeOps.DeleteRegistryValueAsync(tx, k, n, ct)));
            }
        return list;
    }

    public static List<StartupEntry> CollectStartupFolders(IReadOnlyList<UserProfile>? profiles = null)
    {
        var list = new List<StartupEntry>();
        var dirs = profiles is null
            ? new[] { KnownLocations.UserStartup, KnownLocations.CommonStartup }
            : profiles.Select(p => p.Startup).Append(KnownLocations.CommonStartup).Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
        foreach (var dir in dirs)
        {
            if (!Directory.Exists(dir)) continue;
            foreach (var f in Directory.EnumerateFiles(dir, "*", new EnumerationOptions { AttributesToSkip = 0, IgnoreInaccessible = true }))
            {
                if (Path.GetFileName(f).Equals("desktop.ini", StringComparison.OrdinalIgnoreCase)) continue;
                string cmd = f;
                if (f.EndsWith(".lnk", StringComparison.OrdinalIgnoreCase))
                {
                    var (target, args) = Shortcut.Resolve(f);
                    cmd = string.IsNullOrEmpty(target) ? f : $"\"{target}\" {args}".Trim();
                }
                var (exe, payload) = CommandLine.Parse(cmd);
                var file = f;
                list.Add(new StartupEntry("Startup folder", Path.GetFileName(f), cmd, exe, payload, f,
                    (tx, ct) => SafeOps.RemoveFileAsync(tx, file, ct)));
            }
        }
        return list;
    }

    public static List<StartupEntry> CollectTasks()
    {
        var list = new List<StartupEntry>();
        var root = Path.Combine(KnownLocations.System32, "Tasks");
        if (!Directory.Exists(root)) return list;
        foreach (var f in Directory.EnumerateFiles(root, "*", new EnumerationOptions { RecurseSubdirectories = true, IgnoreInaccessible = true, AttributesToSkip = 0 }))
        {
            try
            {
                var doc = XDocument.Load(f);
                var hidden = doc.Descendants().Any(e => e.Name.LocalName == "Hidden" && e.Value.Trim() == "true");
                var taskName = f[root.Length..];
                foreach (var exec in doc.Descendants().Where(e => e.Name.LocalName == "Exec"))
                {
                    var command = exec.Elements().FirstOrDefault(e => e.Name.LocalName == "Command")?.Value.Trim() ?? "";
                    var args = exec.Elements().FirstOrDefault(e => e.Name.LocalName == "Arguments")?.Value.Trim() ?? "";
                    if (command.Length == 0) continue;
                    var cmd = (command.Contains(' ') && !command.StartsWith('"') ? $"\"{command}\"" : command) + " " + args;
                    var (exe, payload) = CommandLine.Parse(cmd);
                    var tn = taskName;
                    list.Add(new StartupEntry("Scheduled task", taskName, cmd.Trim(), exe, payload, taskName,
                        (tx, ct) => SafeOps.DeleteScheduledTaskAsync(tx, tn, ct), hidden));
                }
            }
            catch { }
        }
        return list;
    }

    public static List<StartupEntry> CollectServices()
    {
        var list = new List<StartupEntry>();
        const string root = @"HKLM\SYSTEM\CurrentControlSet\Services";
        foreach (var svc in Reg.SubKeys(root))
        {
            var key = $@"{root}\{svc}";
            var start = Reg.GetLong(key, "Start");
            var type = Reg.GetLong(key, "Type") ?? 0;
            var image = Reg.GetString(key, "ImagePath");
            if (string.IsNullOrWhiteSpace(image) || start is null || start > 2) continue;
            var isDriver = (type & 0x3) != 0;
            var (exe, payload) = CommandLine.Parse(image);
            if (exe is not null && !Path.IsPathRooted(exe) && isDriver)
                exe = Path.Combine(KnownLocations.WinDir, exe);
            var k = key;
            list.Add(new StartupEntry(isDriver ? "Driver" : "Service", svc, image, exe, payload, key,
                (tx, ct) => SafeOps.SetRegistryValueAsync(tx, k, "Start", 4, RegistryValueKind.DWord, ct)));
        }
        return list;
    }

    public async Task RunAsync(ScanContext ctx)
    {
        var entries = new List<StartupEntry>();
        ctx.Report("Run keys"); entries.AddRange(CollectRunKeys());
        ctx.Report("Startup folders"); entries.AddRange(CollectStartupFolders());
        ctx.Report("Scheduled tasks"); entries.AddRange(CollectTasks());
        ctx.Report("Services & drivers"); entries.AddRange(CollectServices());

        foreach (var e in entries)
        {
            ctx.Token.ThrowIfCancellationRequested();
            ctx.Report($"{e.Source}: {e.Name}");
            var target = e.Payload ?? e.Exe;
            var suspicious = CommandLine.Suspicious(e.Command);
            var entry = e;
            var removeLabel = e.Source is "Service" or "Driver" ? "Disable service" : "Remove startup entry";

            if (target is not null && File.Exists(target))
            {
                var ev = ctx.Evidence.For(target);
                ev.Add(new Signal(SignalKind.Persistence, W.Persistence, $"Starts automatically ({e.Source}: {e.Name})"));
                if (e.HiddenTask && KnownLocations.IsUserWritable(target))
                    ev.Add(new Signal(SignalKind.HiddenTask, W.HiddenTask, "Launched by a hidden scheduled task"));
                if (suspicious.Count > 0)
                    ev.Add(new Signal(SignalKind.SuspiciousCommandLine, W.SuspiciousCmd, "Startup command: " + string.Join("; ", suspicious)));
                ev.AddCleanup($"{removeLabel} ({e.Source}: {e.Name})", entry.Remove);
                if (e.Exe is not null && e.Payload is not null && File.Exists(e.Exe) && e.Exe != target)
                    ctx.Evidence.For(target).Add(new Signal(SignalKind.Persistence, 0, $"Launched through {Path.GetFileName(e.Exe)}"));
                AddInterpreterSignals(ev, e.Exe, e.Payload);
            }
            else if (suspicious.Count > 0)
            {
                ctx.Add(new Finding
                {
                    Key = $"start:cmd:{e.Location}".ToLowerInvariant(), Area = ScanArea.Startup,
                    Severity = suspicious.Count >= 2 ? Severity.High : Severity.Medium,
                    Title = $"Suspicious startup command ({e.Source})", Detail = e.Command, Location = e.Location, Reasons = suspicious,
                    Fix = new FixAction(removeLabel, ct => SafeOps.WithVaultAsync($"Startup: {entry.Name}", "Threat", "Suspicious startup command",
                        tx => entry.Remove(tx, ct))),
                });
            }
            else if (ctx.Options.IncludeRegistryCleanup && target is not null && Path.IsPathRooted(target)
                     && e.Source is "Run key (user)" or "Run key (machine)" or "Startup folder")
            {
                ctx.Add(new Finding
                {
                    Key = $"start:broken:{e.Location}".ToLowerInvariant(), Area = ScanArea.Cleanup, Severity = Severity.Info,
                    Title = $"Broken startup entry: {e.Name}",
                    Detail = $"Points to a program that no longer exists ({target}). Safe to remove; it's backed up first.",
                    Location = e.Location,
                    Fix = new FixAction("Remove", ct => SafeOps.WithVaultAsync($"Broken startup: {entry.Name}", "Registry", "Target missing",
                        tx => entry.Remove(tx, ct))),
                });
            }
        }

        ctx.Report("Winlogon, IFEO, AppInit");
        CheckWinlogon(ctx);
        CheckIfeo(ctx);
        CheckAppInit(ctx);
        ctx.Report("WMI event subscriptions");
        await CheckWmiAsync(ctx);
        ctx.Report("PowerShell profiles");
        foreach (var f in CheckPowerShellProfiles(ctx)) ctx.Add(f);
    }

    /// <summary>Every place a PowerShell profile can live: they run at every PowerShell start, scripts and tools included.</summary>
    public static IEnumerable<(string Path, bool AllUsers)> PowerShellProfilePaths(string documents)
    {
        foreach (var dir in new[] { Path.Combine(documents, "WindowsPowerShell"), Path.Combine(documents, "PowerShell") })
            foreach (var name in new[] { "profile.ps1", "Microsoft.PowerShell_profile.ps1", "Microsoft.PowerShellISE_profile.ps1", "Microsoft.VSCode_profile.ps1" })
                yield return (Path.Combine(dir, name), false);
        var windows = Path.GetDirectoryName(KnownLocations.System32) ?? @"C:\Windows";
        foreach (var dir in new[]
                 {
                     Path.Combine(KnownLocations.System32, @"WindowsPowerShell\v1.0"), Path.Combine(windows, @"SysWOW64\WindowsPowerShell\v1.0"),
                     Path.Combine(KnownLocations.ProgramFiles, @"PowerShell\7"), Path.Combine(KnownLocations.ProgramFiles, @"PowerShell\7-preview"),
                 })
            foreach (var name in new[] { "profile.ps1", "Microsoft.PowerShell_profile.ps1", "Microsoft.PowerShellISE_profile.ps1", "Microsoft.VSCode_profile.ps1" })
                yield return (Path.Combine(dir, name), true);
    }

    private static readonly System.Text.RegularExpressions.Regex DownloadRx = new(
        @"(Invoke-WebRequest|\biwr\b|Invoke-RestMethod|\birm\b|Net\.WebClient|DownloadString|DownloadData|DownloadFile|Start-BitsTransfer|\bcurl(\.exe)?\s|\bwget\s|HttpClient)",
        System.Text.RegularExpressions.RegexOptions.IgnoreCase | System.Text.RegularExpressions.RegexOptions.Compiled);
    private static readonly System.Text.RegularExpressions.Regex RunRx = new(
        @"(Invoke-Expression|\biex\b|\[scriptblock\]::Create|\.Invoke\(|Start-Process|Add-Type|\[Reflection\.Assembly\]::Load)",
        System.Text.RegularExpressions.RegexOptions.IgnoreCase | System.Text.RegularExpressions.RegexOptions.Compiled);

    /// <summary>
    /// A profile that downloads and runs code, hides or encodes what it runs, or matches threat rules, is persistence
    /// that survives most clean-ups: it runs whenever anything starts PowerShell. Prompt tools (oh-my-posh, starship,
    /// conda, Chocolatey) put "init | Invoke-Expression" lines in profiles; on their own those aren't flagged.
    /// </summary>
    public static List<Finding> CheckPowerShellProfiles(ScanContext ctx, string? documents = null)
    {
        var list = new List<Finding>();
        foreach (var (path, allUsers) in PowerShellProfilePaths(documents ?? KnownLocations.Documents))
        {
            string text;
            try
            {
                if (!File.Exists(path)) continue;
                text = File.ReadAllText(path);
            }
            catch { continue; }
            if (ProfileFinding(ctx, path, allUsers, text) is { } f) list.Add(f);
        }
        return list;
    }

    public static Finding? ProfileFinding(ScanContext? ctx, string path, bool allUsers, string text)
    {
        var reasons = new List<string>();
        int score = 0;
        var downloads = DownloadRx.Match(text);
        var runs = RunRx.Match(text);
        if (downloads.Success && runs.Success)
        {
            score += 45;
            reasons.Add($"Downloads something ({downloads.Value}) and runs code ({runs.Value}) every time PowerShell starts");
        }
        var behaviour = CommandLine.Suspicious(text);
        var stealthy = behaviour.Where(r => r.Contains("hidden", StringComparison.OrdinalIgnoreCase) || r.Contains("Base64", StringComparison.OrdinalIgnoreCase)
                                            || r.Contains("Defender") || r.Contains("keystrokes") || r.Contains("shadow")).ToList();
        if (stealthy.Count > 0) { score += 35; reasons.AddRange(stealthy); }
        if (ctx is not null)
        {
            var ev = new FileEvidence(path);
            FileAnalyzer.Analyze(ctx, ev);
            foreach (var s in ev.SignalsSnapshot().Where(s => s.Kind is SignalKind.IntelRule or SignalKind.KnownBad or SignalKind.Stealer or SignalKind.Exfil or SignalKind.Keylogger))
            {
                score += s.Weight;
                reasons.Add(s.Reason);
            }
        }
        if (score < 30 && !(allUsers && text.Trim().Length > 0 && score > 0)) return null;
        var sev = score >= 60 ? Severity.High : score >= 30 ? Severity.Medium : Severity.Low;
        var name = Path.GetFileName(path);
        return new Finding
        {
            Key = "start:psprofile:" + path.ToLowerInvariant(), Area = ScanArea.Startup, Severity = sev, Score = Math.Min(100, score),
            Title = $"PowerShell {(allUsers ? "all-users " : "")}profile runs suspicious code: {name}",
            Detail = "PowerShell runs this file every time it starts — when you open a terminal, and whenever another program or script uses PowerShell. " +
                     "Malware hides here because it survives most clean-ups. If you didn't write these lines, remove the profile (it's kept in the Recovery Vault) " +
                     "and re-add only what you recognise.",
            Location = path,
            Reasons = reasons.Distinct().Append(allUsers ? "Applies to every user on this PC" : "Applies to your account").ToList(),
            Fix = new FixAction("Remove profile", ct => SafeOps.WithVaultAsync($"PowerShell profile {name}", "Threat", "Suspicious PowerShell profile",
                tx => SafeOps.RemoveFileAsync(tx, path, ct))),
        };
    }

    /// <summary>
    /// Loaders increasingly ship their own interpreter (portable Python, Node, LuaJIT, Java, AutoIt) and start a script
    /// from AppData at every sign-in — no .exe of their own for scanners to look at.
    /// </summary>
    public static void AddInterpreterSignals(FileEvidence ev, string? exe, string? payload)
    {
        if (exe is null || payload is null || !CommandLine.Interpreters.Contains(Path.GetFileName(exe))) return;
        if (!KnownLocations.IsUserWritable(payload)) return;
        var lang = Path.GetFileName(exe).ToLowerInvariant() switch
        {
            var n when n.StartsWith("python") => "Python",
            var n when n.StartsWith("node") || n is "bun.exe" or "deno.exe" => "JavaScript",
            var n when n.StartsWith("lua") => "Lua",
            var n when n.StartsWith("java") => "Java",
            var n when n.StartsWith("autoit") => "AutoIt",
            var n when n.StartsWith("autohotkey") => "AutoHotkey",
            _ => "script",
        };
        ev.Add(new Signal(SignalKind.InterpreterPersistence, 30, $"Starts a {lang} script from a user folder at every sign-in (how modern loaders avoid having an .exe)"));
        if (KnownLocations.IsUserWritable(exe))
            ev.Add(new Signal(SignalKind.InterpreterPersistence, 10, $"Brings its own copy of {Path.GetFileName(exe)} in a user folder"));
        var ext = Path.GetExtension(payload);
        if (!FileAnalyzer.ScriptExts.Contains(ext))
        {
            try
            {
                var fi = new FileInfo(payload);
                if (fi.Exists)
                {
                    // Any size, in chunks: payloads padded to get past size limits are read all the way through.
                    var reasons = new HashSet<string>();
                    var scratch = new FileEvidence(payload);
                    foreach (var w in Chunked.Windows(payload, 0, fi.Length, withHeader: false))
                    {
                        KovertIntel.AddSignals(scratch, w.Buffer, "script", false, true);
                        foreach (var r in CommandLine.Suspicious(System.Text.Encoding.UTF8.GetString(w.Buffer))) reasons.Add(r);
                    }
                    foreach (var s in Chunked.OnePerRule(scratch.SignalsSnapshot())) ev.Add(s);
                    if (reasons.Count > 0) ev.Add(new Signal(SignalKind.ScriptIndicators, Math.Min(10 + reasons.Count * 6, 30), "Script behaviour: " + string.Join("; ", reasons)));
                }
            }
            catch { }
        }
    }

    private static void CheckWinlogon(ScanContext ctx)
    {
        const string key = @"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon";
        var shell = Reg.GetString(key, "Shell")?.Trim();
        if (shell is not null && !shell.Equals("explorer.exe", StringComparison.OrdinalIgnoreCase) &&
            !shell.Equals(Path.Combine(KnownLocations.WinDir, "explorer.exe"), StringComparison.OrdinalIgnoreCase))
            ctx.Add(new Finding
            {
                Key = "start:winlogon-shell", Area = ScanArea.Startup, Severity = Severity.Critical,
                Title = "Windows shell has been hijacked",
                Detail = $"Winlogon starts \"{shell}\" instead of (or alongside) explorer.exe at every login.", Location = key,
                Fix = new FixAction("Restore explorer.exe", ct => SafeOps.WithVaultAsync("Winlogon Shell", "Threat", "Shell hijack",
                    tx => SafeOps.SetRegistryValueAsync(tx, key, "Shell", "explorer.exe", RegistryValueKind.String, ct))),
            });

        var userinit = Reg.GetString(key, "Userinit")?.Trim().TrimEnd(',');
        var expected = Path.Combine(KnownLocations.System32, "userinit.exe");
        if (userinit is not null && !userinit.Equals(expected, StringComparison.OrdinalIgnoreCase) &&
            !userinit.Equals("userinit.exe", StringComparison.OrdinalIgnoreCase))
            ctx.Add(new Finding
            {
                Key = "start:winlogon-userinit", Area = ScanArea.Startup, Severity = Severity.Critical,
                Title = "Userinit has extra programs attached",
                Detail = $"Login runs: {userinit}", Location = key,
                Fix = new FixAction("Restore default", ct => SafeOps.WithVaultAsync("Winlogon Userinit", "Threat", "Userinit hijack",
                    tx => SafeOps.SetRegistryValueAsync(tx, key, "Userinit", expected + ",", RegistryValueKind.String, ct))),
            });
    }

    private static void CheckIfeo(ScanContext ctx)
    {
        foreach (var root in new[] { @"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options",
                                     @"HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\Image File Execution Options" })
            foreach (var sub in Reg.SubKeys(root))
            {
                var key = $@"{root}\{sub}";
                var dbg = Reg.GetString(key, "Debugger");
                if (string.IsNullOrWhiteSpace(dbg)) continue;
                if (dbg.Contains("vsjitdebugger", StringComparison.OrdinalIgnoreCase)) continue;
                var k = key;
                ctx.Add(new Finding
                {
                    Key = $"start:ifeo:{sub}".ToLowerInvariant(), Area = ScanArea.Startup, Severity = Severity.High,
                    Title = $"{sub} is hijacked (Image File Execution Options)",
                    Detail = $"Whenever {sub} starts, Windows runs \"{dbg}\" instead. Used by malware to block tools or launch itself.",
                    Location = key,
                    Fix = new FixAction("Remove hijack", ct => SafeOps.WithVaultAsync($"IFEO {sub}", "Threat", "Debugger hijack",
                        tx => SafeOps.DeleteRegistryValueAsync(tx, k, "Debugger", ct))),
                });
            }
    }

    private static void CheckAppInit(ScanContext ctx)
    {
        foreach (var key in new[] { @"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows", @"HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\Windows" })
        {
            var dlls = Reg.GetString(key, "AppInit_DLLs");
            if (string.IsNullOrWhiteSpace(dlls) || Reg.GetLong(key, "LoadAppInit_DLLs") != 1) continue;
            var k = key;
            ctx.Add(new Finding
            {
                Key = "start:appinit:" + key.ToLowerInvariant(), Area = ScanArea.Startup, Severity = Severity.High,
                Title = "AppInit_DLLs injects a DLL into every program", Detail = dlls, Location = key,
                Fix = new FixAction("Disable AppInit", ct => SafeOps.WithVaultAsync("AppInit_DLLs", "Threat", "DLL injection", async tx =>
                {
                    var r = await SafeOps.SetRegistryValueAsync(tx, k, "LoadAppInit_DLLs", 0, RegistryValueKind.DWord, ct);
                    if (r.Success) Reg.Set(k, "AppInit_DLLs", "", RegistryValueKind.String);
                    return r;
                })),
            });
        }
    }

    private static async Task CheckWmiAsync(ScanContext ctx)
    {
        var json = await PowerShell.JsonAsync(
            "Get-CimInstance -Namespace root/subscription -ClassName __EventConsumer | Where-Object { $_.CimClass.CimClassName -in 'CommandLineEventConsumer','ActiveScriptEventConsumer' } | " +
            "Select-Object Name,@{n='Class';e={$_.CimClass.CimClassName}},CommandLineTemplate,ExecutablePath,ScriptText",
            TimeSpan.FromSeconds(60), ctx.Token);
        foreach (var c in json.Items())
        {
            var name = c.Str("Name") ?? "?";
            if (name is "BVTConsumer" or "SCM Event Log Consumer") continue;
            var body = c.Str("CommandLineTemplate") ?? c.Str("ScriptText") ?? c.Str("ExecutablePath") ?? "";
            var n = name;
            ctx.Add(new Finding
            {
                Key = "start:wmi:" + name.ToLowerInvariant(), Area = ScanArea.Startup, Severity = Severity.High,
                Title = $"WMI persistence: {name}",
                Detail = $"A hidden WMI event subscription runs code automatically ({c.Str("Class")}): {(body.Length > 250 ? body[..250] + "…" : body)}",
                Location = @"root\subscription",
                Fix = new FixAction("Remove subscription", ct => SafeOps.WithVaultAsync($"WMI consumer {n}", "Threat", "WMI persistence", async tx =>
                {
                    tx.AddNote($"WMI consumer \"{n}\" ({c.Str("Class")}): {body}");
                    var q = PowerShell.Q(n);
                    var r = await PowerShell.RunAsync(
                        $"Get-CimInstance -Namespace root/subscription -ClassName __FilterToConsumerBinding | Where-Object {{ $_.Consumer.Name -eq {q} }} | Remove-CimInstance; " +
                        $"Get-CimInstance -Namespace root/subscription -ClassName __EventConsumer | Where-Object Name -eq {q} | Remove-CimInstance",
                        TimeSpan.FromSeconds(60), ct);
                    return r.Ok ? FixResult.Ok($"Removed WMI subscription {n}.") : FixResult.Fail(PowerShell.FirstLine(r.Error));
                })),
            });
        }
    }
}

/// <summary>Resolves .lnk shortcuts via the WScript.Shell COM object.</summary>
public static class Shortcut
{
    public static (string? Target, string Args) Resolve(string lnk)
    {
        try
        {
            var t = Type.GetTypeFromProgID("WScript.Shell");
            if (t is null) return (null, "");
            dynamic shell = Activator.CreateInstance(t)!;
            dynamic sc = shell.CreateShortcut(lnk);
            string target = sc.TargetPath;
            string args = sc.Arguments;
            return (target, args ?? "");
        }
        catch { return (null, ""); }
    }

    public static bool SetArguments(string lnk, string args)
    {
        try
        {
            var t = Type.GetTypeFromProgID("WScript.Shell");
            if (t is null) return false;
            dynamic shell = Activator.CreateInstance(t)!;
            dynamic sc = shell.CreateShortcut(lnk);
            sc.Arguments = args;
            sc.Save();
            return true;
        }
        catch { return false; }
    }
}
