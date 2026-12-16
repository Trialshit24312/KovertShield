using KovertShield.Core.Guard;
using KovertShield.Core.Security;
using KovertShield.Core.Util;

namespace KovertShield.Core.Scanning.Modules;

/// <summary>
/// Hunts for the traces "paste-and-run" attacks leave behind. ClickFix pages make you paste a command into
/// Win+R (saved in RunMRU), FileFix into File Explorer's address bar (TypedPaths), TerminalFix into a
/// PowerShell window (PSReadLine history). The command has already run by the time a scan sees it, so a hit
/// means "assume you were infected" — even when nothing was left on disk.
/// </summary>
public sealed class ThreatHuntModule : IScanModule
{
    public string Name => "Paste-and-run attacks";
    public string Description => "ClickFix-style pasted commands, event logs (Sigma rules), bad domains and servers, remote-access tools, DLL sideloading, fake game downloads";

    public const string RunMruKey = @"HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\RunMRU";
    public const string TypedPathsKey = @"HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\TypedPaths";
    public static string PsHistoryPath => Path.Combine(KnownLocations.AppData, @"Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt");

    public async Task RunAsync(ScanContext ctx)
    {
        ctx.Report("Recent connections to known malware/phishing domains");
        try
        {
            foreach (var bad in await DnsHistory.FindAsync(ctx.Token))
                ctx.Add(BadLookupFinding(bad));
        }
        catch (Exception ex) when (ex is not OperationCanceledException) { Log.Info("DNS history check skipped: " + ex.Message); }

        ctx.Report("Connections to known botnet servers");
        try
        {
            foreach (var (conn, server) in TcpTable.FindC2())
                ctx.Add(C2Finding(conn, server));
        }
        catch (Exception ex) { Log.Info("Connection check skipped: " + ex.Message); }
        try
        {
            foreach (var (conn, rep) in TcpTable.FindListed())
                ctx.Add(ListedConnectionFinding(conn, rep));
        }
        catch (Exception ex) { Log.Info("Reputation check skipped: " + ex.Message); }

        if (ctx.Options.Mode != ScanMode.Custom)
        {
            ctx.Report("Windows event logs (Sigma rules)");
            try
            {
                EventLogHunt.Days = ctx.Options.Mode == ScanMode.Full ? 0 : 3; // Full: as far back as Windows keeps them
                foreach (var d in await EventLogHunt.RunAsync(s => ctx.Report(s), ctx.Token))
                    ctx.Add(EventLogHunt.ToFinding(d));
            }
            catch (Exception ex) when (ex is not OperationCanceledException) { Log.Info("Event log hunt skipped: " + ex.Message); }
        }

        // Each check on its own: one that fails (an unreadable key, a locked history file) must not skip the rest.
        void Step(string what, Func<IEnumerable<Finding>> check)
        {
            ctx.Report(what);
            try { foreach (var f in check()) ctx.Add(f); }
            catch (Exception ex) when (ex is not OperationCanceledException) { Log.Info($"{what} check skipped: {ex.Message}"); }
        }
        Step("Run box history", () => CheckRegistryList(RunMruKey, "the Run box (Win+R)", "ClickFix"));
        Step("File Explorer address bar", () => CheckRegistryList(TypedPathsKey, "File Explorer's address bar", "FileFix"));
        Step("PowerShell history", () => CheckPowerShellHistory());

        ctx.Report("Remote-access tools");
        try { foreach (var f in HandsOnChecks.CheckRemoteAccessTools()) ctx.Add(f); }
        catch (Exception ex) { Log.Info("Remote-access check skipped: " + ex.Message); }

        ctx.Report("DLL sideloading and fake game downloads");
        try { foreach (var f in HandsOnChecks.CheckSideloadingAndLures(ct: ctx.Token)) ctx.Add(f); }
        catch (Exception ex) when (ex is not OperationCanceledException) { Log.Info("Sideloading check skipped: " + ex.Message); }
    }

    public static Finding C2Finding(TcpTable.Connection conn, C2Server server)
    {
        var exe = Native.ProcessUtil.ImagePath(conn.Pid);
        var name = exe is null ? $"Process {conn.Pid}" : Path.GetFileName(exe);
        var canRemove = exe is not null && !SafeOps.IsProtectedSystemFile(exe);
        // C2IntelFeeds finds servers by internet scanning (mostly Cobalt Strike), so a match is strong but not certain.
        var scanned = server.Source is "c2intel" or "bigintel"; // scanner finds and older IOC lists: strong, not certain
        return new Finding
        {
            Key = $"hunt:c2:{server.Ip}:{exe}".ToLowerInvariant(), Area = ScanArea.Memory,
            Severity = scanned ? Severity.High : Severity.Critical, Score = scanned ? 75 : 95,
            ConfidenceOverride = IntelSources.ConfidenceFor(server.Source), // how reliable the list is

            Title = $"{name} is connected to a known {server.Family} command server",
            Detail = $"It has an open connection to {server.Ip}:{conn.RemotePort}, which {NetworkIntel.SourceName(server.Source)} lists as a {server.Family} command-and-control server. " +
                     "Programs only talk to these when they're infected or are the malware. Stop it, then run a Full scan and change your passwords from another device.",
            Location = exe, Reasons = new[]
            {
                $"Remote address {server.Ip}:{conn.RemotePort} ({NetworkIntel.SourceName(server.Source)})",
                $"Source reliability: {IntelSources.Find(server.Source)?.Reliability.ToString() ?? "unknown"}" + (server.Seen is { } seen ? $"; last confirmed {seen:yyyy-MM-dd}" : ""),
                $"Process ID {conn.Pid}" + (exe is null ? "" : $" — {exe}"),
            },
            Fix = canRemove
                ? new FixAction("Stop and quarantine", ct => SafeOps.WithVaultAsync($"Botnet connection: {name}", "Threat", $"Connected to {server.Family} C2 {server.Ip}", tx =>
                {
                    Native.ProcessUtil.KillByImage(exe!);
                    return SafeOps.RemoveFileAsync(tx, exe!, ct);
                }))
                : null,
        };
    }

    public static Finding ListedConnectionFinding(TcpTable.Connection conn, Reputation rep)
    {
        var exe = Native.ProcessUtil.ImagePath(conn.Pid);
        var name = exe is null ? $"Process {conn.Pid}" : Path.GetFileName(exe);
        return new Finding
        {
            Key = $"hunt:iprep:{rep.Value}:{exe}".ToLowerInvariant(), Area = ScanArea.Memory, Severity = Severity.Medium, Score = 45,
            Title = $"{name} is connected to an address on threat block lists ({rep.Value})",
            Detail = $"{rep.Value} is {rep.Describe()}. Addresses like this belong to scanners, botnets and attack infrastructure, " +
                     "but shared hosting can also land there, so check that the program is one you trust. If you don't recognise it, run a Full scan.",
            Location = exe,
            Reasons = new[] { $"Remote address {rep.Value}:{conn.RemotePort} — {rep.Describe()}", $"Process ID {conn.Pid}" + (exe is null ? "" : $" — {exe}") },
        };
    }

    public static Finding BadLookupFinding(BadLookup bad) => bad.Big is { } rep ? BigLookupFinding(bad, rep) : new()
    {
        Key = $"hunt:dns:{bad.Name}".ToLowerInvariant(), Area = ScanArea.Memory, Severity = Severity.High, Score = 70,
        Title = $"This PC recently contacted a known malware/phishing domain: {bad.Name}",
        Detail = "Windows looked this name up a short while ago, so a browser tab or a program on this PC talked to it. " +
                 "If it was a page you opened, close it and don't enter anything there. Otherwise run a Full scan. " +
                 (WebShield.IsEnabled ? "" : "Turning on Web Shield (Protection page) blocks these domains for every app."),
        Location = bad.Name,
        Reasons = new List<string>
        {
            bad.ListedAs.Equals(bad.Name, StringComparison.OrdinalIgnoreCase) ? "On the Kovert Intel malware/phishing block list" : $"Part of {bad.ListedAs}, which is on the malware/phishing block list",
            $"Resolved to {bad.Address}",
        },
    };

    /// <summary>A DNS lookup that matched the big reputation list (1–2 million domains) rather than the curated block list.</summary>
    private static Finding BigLookupFinding(BadLookup bad, Reputation rep) => new()
    {
        Key = $"hunt:dns:{bad.Name}".ToLowerInvariant(), Area = ScanArea.Memory,
        Severity = rep.Confirmed ? Severity.High : Severity.Medium, Score = rep.Confirmed ? 65 : 45,
        Title = $"This PC recently contacted a {(rep.Category == 't' ? "blocklisted" : rep.CategoryText)} domain: {bad.Name}",
        Detail = "Windows looked this name up a short while ago, so a browser tab or a program on this PC talked to it. " +
                 $"{rep.Value} is {rep.Describe()}. If it was a page you opened, close it and don't enter anything there; otherwise run a Full scan.",
        Location = bad.Name,
        Reasons = new List<string>
        {
            bad.Name.Equals(rep.Value, StringComparison.OrdinalIgnoreCase) ? $"On Kovert Intel's big block list: {rep.Describe()}" : $"Part of {rep.Value}: {rep.Describe()}",
            $"Resolved to {bad.Address}",
        },
    };

    /// <summary>Scores one pasted command. Returns null when it looks like normal use.</summary>
    public static (int Score, List<string> Reasons)? Rate(string command)
    {
        var (score, reasons) = KovertGuard.ScoreCommandLine(command);
        // Anything that reaches out to the internet from a one-liner is worth a look, even on its own.
        if (score < 30 && System.Text.RegularExpressions.Regex.IsMatch(command, @"https?://", System.Text.RegularExpressions.RegexOptions.IgnoreCase)
            && System.Text.RegularExpressions.Regex.IsMatch(command, @"\b(powershell|pwsh|mshta|msiexec|wscript|cscript|rundll32|regsvr32|bitsadmin|certutil)\b", System.Text.RegularExpressions.RegexOptions.IgnoreCase))
        {
            score = Math.Max(score, 35);
            reasons.Add("A one-line command that pulls something from the internet");
        }
        // Long commands padded with spaces hide the real command off-screen in the Run/address box
        if (command.Contains("                    ") && score > 0)
        {
            score += 15;
            reasons.Add("Padded with spaces so the real command is pushed out of view");
        }
        return score >= 30 ? (Math.Min(score, 100), reasons) : null;
    }

    private static Severity SeverityOf(int score) => score >= 85 ? Severity.Critical : score >= 60 ? Severity.High : Severity.Medium;

    public static List<Finding> CheckRegistryList(string key, string where, string technique)
    {
        var list = new List<Finding>();
        foreach (var (name, value) in Reg.Values(key))
        {
            if (name.Equals("MRUList", StringComparison.OrdinalIgnoreCase)) continue;
            var cmd = value?.ToString() ?? "";
            if (cmd.EndsWith(@"\1")) cmd = cmd[..^2]; // RunMRU terminator
            if (Rate(cmd) is not { } r) continue;
            var k = key;
            var n = name;
            list.Add(new Finding
            {
                Key = $"hunt:{technique}:{name}:{cmd.GetHashCode()}".ToLowerInvariant(), Area = ScanArea.Heuristics, Severity = SeverityOf(r.Score), Score = r.Score,
                Title = $"A command was pasted into {where} ({technique} attack)",
                Detail = "Fake \"verify you're human\", \"fix this error\" or \"update your browser\" pages copy a command for you to paste. " +
                         $"This one was run from {where}:\n{Trim(cmd, 400)}\n\nIt already ran — run a Full scan, then change passwords for accounts used on this PC (from another device) and log out of Discord/Steam/browser sessions everywhere.",
                Location = $@"{key}\{name}",
                Reasons = r.Reasons,
                Fix = new FixAction("Clear the entry", ct => SafeOps.WithVaultAsync($"{technique} command in {where}", "Threat", Trim(cmd, 200),
                    tx => SafeOps.DeleteRegistryValueAsync(tx, k, n, ct))),
            });
        }
        return list;
    }

    public static List<Finding> CheckPowerShellHistory(string? path = null)
    {
        path ??= PsHistoryPath;
        var list = new List<Finding>();
        if (!File.Exists(path)) return list;
        string[] lines;
        try { lines = File.ReadAllLines(path); }
        catch { return list; }
        var seen = new HashSet<string>();
        foreach (var line in lines.TakeLast(2000))
        {
            if (line.Length < 15 || !seen.Add(line)) continue;
            if (Rate(line) is not { } r || r.Score < 45) continue; // admins type odd things; only flag the strong ones
            list.Add(new Finding
            {
                Key = $"hunt:pshistory:{line.GetHashCode()}", Area = ScanArea.Heuristics, Severity = SeverityOf(r.Score), Score = r.Score,
                Title = "A dangerous command was run in PowerShell",
                Detail = $"From your PowerShell history:\n{Trim(line, 400)}\n\nIf you didn't type this yourself (for example a website told you to paste it), treat this PC as infected: run a Full scan and change your passwords from another device.",
                Location = path,
                Reasons = r.Reasons,
            });
            if (list.Count >= 10) break;
        }
        return list;
    }

    private static string Trim(string s, int max) => s.Length <= max ? s : s[..max] + "…";
}
