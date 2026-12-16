using System.Diagnostics;
using System.IO.Compression;
using System.Xml;
using KovertShield.Core.Scanning;
using KovertShield.Core.Util;

namespace KovertShield.Core.Security;

/// <summary>
/// YARA Forge rules (≈2,650 converted to the built-in engine) run on every untrusted program and script the scan or
/// Kovert Guard inspects. Rule licences: DRL 1.1, BSD-2-Clause, Apache-2.0, MIT, GPL-3.0 (see THIRD_PARTY_NOTICES.md).
/// </summary>
public static class YaraIntel
{
    private static Lazy<YaraLite?> _engine = new(Load, LazyThreadSafetyMode.ExecutionAndPublication);

    public static void Reset() => _engine = new(Load, LazyThreadSafetyMode.ExecutionAndPublication);
    public static int Count => _engine.Value?.Count ?? 0;
    internal static int ScanForTest(byte[] data) => _engine.Value?.Scan(data).Count ?? 0;
    internal static Dictionary<(int, int), List<int>>? MatchMapForTest(byte[] data) => _engine.Value?.MatchMap(data);
    internal static (long AcMs, List<(string Rule, int Str, byte Form, int Hits)> Top)? ProfileForTest(byte[] data) => _engine.Value?.Profile(data);
    public static string Version => _engine.Value?.Version ?? "";

    private static YaraLite? Load()
    {
        try
        {
            using var s = KovertIntel.OpenData("yara.json");
            return s is null ? null : YaraLite.Load(s);
        }
        catch (Exception ex)
        {
            Log.Warn("YARA rules unavailable: " + ex.Message);
            return null;
        }
    }

    /// <summary>One buffer at a time (callers split large files with <see cref="Scanning.Chunked"/>); <paramref name="fileSize"/> is the whole file's.</summary>
    public static List<YaraLite.Hit> Scan(byte[] data, long? fileSize = null) =>
        data.Length == 0 || _engine.Value is not { } y ? new() : y.Scan(data, fileSize);

    /// <summary>YARA Forge scores run 0–100 (most malware rules 70–80, "suspicious" hunting rules lower).</summary>
    public static int WeightFor(int score) => score switch { >= 85 => 75, >= 75 => 55, >= 65 => 40, >= 50 => 25, _ => 12 };

    /// <summary>
    /// Rules that recognise a legitimate admin or file-transfer tool (NSSM, rclone, PuTTY…) rather than malware.
    /// Threat hunters use them to spot those tools on servers; on a home PC the tool is usually just installed.
    /// </summary>
    private static readonly string[] DualUseTools =
    {
        "nssm", "rclone", "putty", "plink", "winscp", "advancedipscanner", "advanced_ip_scanner", "angryip", "netscan",
        "anydesk", "teamviewer", "screenconnect", "ngrok", "7zip", "winrar", "filezilla", "psexec", "processhacker", "systeminformer",
    };

    internal static bool IsDualUseToolRule(string rule)
    {
        var r = rule.Replace("-", "_");
        if (!r.Contains("_Tool_", StringComparison.OrdinalIgnoreCase) && !r.Contains("_PUA_", StringComparison.OrdinalIgnoreCase)) return false;
        return DualUseTools.Any(t => r.Contains(t, StringComparison.OrdinalIgnoreCase));
    }

    public static void AddSignals(FileEvidence ev, byte[] data, long? fileSize = null)
    {
        List<YaraLite.Hit> hits;
        try { using (Scanning.ScanProfile.Time(Scanning.ScanProfile.Stage.Yara)) hits = Scan(data, fileSize); }
        catch (Exception ex) { Log.Warn($"YARA scan of {ev.Path} failed: {ex.Message}"); return; }
        foreach (var h in hits.OrderByDescending(h => h.Score).Take(5))
        {
            var what = string.IsNullOrWhiteSpace(h.Description) ? h.Rule : h.Description.TrimEnd('.');
            var weight = IsDualUseToolRule(h.Rule) ? Math.Min(WeightFor(h.Score), 12) : WeightFor(h.Score);
            ev.Add(new Signal(SignalKind.IntelRule, weight,
                $"YARA rule {h.Rule}: {what} (by {h.Author}, {h.Licence})" + (h.Strings.Count > 0 ? $" — matched {string.Join(", ", h.Strings.Take(2))}" : "")));
        }
    }
}

/// <summary>
/// SigmaHQ's Windows rules (≈2,350, Detection Rule License 1.1): high and critical ones are checked live on every
/// process start, and all of them over recent event logs in the Threat Hunt scan.
/// </summary>
public static class SigmaIntel
{
    private static Lazy<SigmaLite?> _engine = new(Load, LazyThreadSafetyMode.ExecutionAndPublication);
    private static Lazy<List<SigmaLite.Rule>> _live = new(() => Prepare(), LazyThreadSafetyMode.ExecutionAndPublication);

    /// <summary>What Kovert Guard knows about a new process without extra auditing (no user, integrity level or hashes).</summary>
    public static readonly HashSet<string> LiveFields = new(StringComparer.OrdinalIgnoreCase)
    {
        "Image", "CommandLine", "ParentImage", "OriginalFileName", "Description", "Product", "Company", "FileVersion",
    };

    public static void Reset()
    {
        _engine = new(Load, LazyThreadSafetyMode.ExecutionAndPublication);
        _live = new(() => Prepare(), LazyThreadSafetyMode.ExecutionAndPublication);
    }

    public static SigmaLite? Engine => _engine.Value;
    public static int Count => _engine.Value?.Count ?? 0;
    public static int LiveCount => _live.Value.Count;

    private static List<SigmaLite.Rule> Prepare() =>
        _engine.Value is { } s ? SigmaLite.Prepare(s.ForCategory("process_creation"), LiveFields, minLevel: 2) : new();

    private static SigmaLite? Load()
    {
        try
        {
            using var s = KovertIntel.OpenData("sigma.json");
            return s is null ? null : SigmaLite.Load(s);
        }
        catch (Exception ex)
        {
            Log.Warn("Sigma rules unavailable: " + ex.Message);
            return null;
        }
    }

    /// <summary>High/critical Sigma rules that match a process that just started.</summary>
    public static List<SigmaLite.Rule> MatchProcess(string? image, string? cmd, string? parentImage)
    {
        var rules = _live.Value;
        if (rules.Count == 0 || (image is null && cmd is null)) return new();
        var ev = new Dictionary<string, string?>(StringComparer.OrdinalIgnoreCase)
        {
            ["Image"] = image ?? "", ["CommandLine"] = cmd ?? "", ["ParentImage"] = parentImage ?? "",
        };
        if (image is not null)
        {
            try
            {
                var vi = FileVersionInfo.GetVersionInfo(image);
                ev["OriginalFileName"] = vi.OriginalFilename ?? "";
                ev["Description"] = vi.FileDescription ?? "";
                ev["Product"] = vi.ProductName ?? "";
                ev["Company"] = vi.CompanyName ?? "";
                ev["FileVersion"] = vi.FileVersion ?? "";
            }
            catch { foreach (var f in new[] { "OriginalFileName", "Description", "Product", "Company", "FileVersion" }) ev[f] = ""; }
        }
        return SigmaLite.MatchPrepared(ev, rules);
    }

    /// <summary>Score a live process gets from Sigma alone: an alert, never an automatic kill on its own.</summary>
    public static int LiveScore(IReadOnlyCollection<SigmaLite.Rule> hits) =>
        hits.Count == 0 ? 0 : hits.Max(h => h.LevelRank) >= 3 ? 75 : 62;

    public static string Describe(SigmaLite.Rule r) => $"Sigma rule \"{r.Title}\" ({r.Level}, by {r.Author}, SigmaHQ DRL 1.1)" + (r.Attack.Count > 0 ? $" — ATT&CK {string.Join(", ", r.Attack.Take(3))}" : "");
}

/// <summary>
/// Threat Hunt over the Windows event logs with SigmaHQ rules: Sysmon (when installed), Security 4688 process
/// creation, PowerShell script blocks, service installs, Defender and other service logs from the last few days.
/// Uses wevtutil (always present), reads newest events first and caps each log so a scan stays quick.
/// </summary>
public static class EventLogHunt
{
    public const int MaxEventsPerQuery = 4000;
    /// <summary>How far back to read; 0 = everything Windows still keeps (Full scan).</summary>
    public static int Days { get; set; } = 7;

    private static readonly Dictionary<string, string> ServiceChannels = new(StringComparer.OrdinalIgnoreCase)
    {
        ["security"] = "Security", ["system"] = "System", ["application"] = "Application",
        ["windefend"] = "Microsoft-Windows-Windows Defender/Operational",
        ["taskscheduler"] = "Microsoft-Windows-TaskScheduler/Operational",
        ["bits-client"] = "Microsoft-Windows-Bits-Client/Operational",
        ["codeintegrity-operational"] = "Microsoft-Windows-CodeIntegrity/Operational",
        ["dns-client"] = "Microsoft-Windows-DNS Client Events/Operational",
        ["firewall-as"] = "Microsoft-Windows-Windows Firewall With Advanced Security/Firewall",
        ["appxdeployment-server"] = "Microsoft-Windows-AppXDeploymentServer/Operational",
        ["wmi"] = "Microsoft-Windows-WMI-Activity/Operational",
        ["powershell"] = "Microsoft-Windows-PowerShell/Operational",
        ["powershell-classic"] = "Windows PowerShell",
        ["ntlm"] = "Microsoft-Windows-NTLM/Operational",
        ["smbclient-security"] = "Microsoft-Windows-SmbClient/Security",
        ["terminalservices-localsessionmanager"] = "Microsoft-Windows-TerminalServices-LocalSessionManager/Operational",
        ["lsa-server"] = "Microsoft-Windows-LSA/Operational",
        ["shell-core"] = "Microsoft-Windows-Shell-Core/Operational",
        ["openssh"] = "OpenSSH/Operational",
        ["diagnosis-scripted"] = "Microsoft-Windows-Diagnosis-Scripted/Operational",
        ["capi2"] = "Microsoft-Windows-CAPI2/Operational",
        ["msexchange-management"] = "MSExchange Management",
        ["driver-framework"] = "Microsoft-Windows-DriverFrameworks-UserMode/Operational",
    };

    private const string Sysmon = "Microsoft-Windows-Sysmon/Operational";
    private static readonly Dictionary<int, string> SysmonCategories = new()
    {
        [1] = "process_creation", [3] = "network_connection", [5] = "process_termination", [6] = "driver_load", [7] = "image_load",
        [8] = "create_remote_thread", [9] = "raw_access_thread", [10] = "process_access", [11] = "file_event", [12] = "registry_event",
        [13] = "registry_set", [14] = "registry_rename", [15] = "create_stream_hash", [17] = "pipe_created", [18] = "pipe_created",
        [19] = "wmi_event", [20] = "wmi_event", [21] = "wmi_event", [22] = "dns_query", [23] = "file_delete", [25] = "process_tampering",
        [26] = "file_delete", [29] = "file_executable_detected",
    };

    public sealed record Detection(SigmaLite.Rule Rule, int Count, DateTime Last, IReadOnlyDictionary<string, string?> Sample, string Source);

    public static async Task<List<Detection>> RunAsync(Action<string>? report = null, CancellationToken ct = default)
    {
        var results = new Dictionary<string, Detection>();
        if (SigmaIntel.Engine is not { } sigma) return new();
        var days = Days;

        void Hit(SigmaLite.Rule r, Dictionary<string, string?> ev, DateTime when, string source)
        {
            results[r.Id] = results.TryGetValue(r.Id, out var d)
                ? d with { Count = d.Count + 1, Last = when > d.Last ? when : d.Last }
                : new Detection(r, 1, when, ev, source);
        }

        // Sysmon: one query, rules picked by the event's category
        report?.Invoke("Sysmon log (Sigma rules)");
        var sysmonRules = SysmonCategories.Values.Distinct().ToDictionary(c => c, c => SigmaLite.Prepare(sigma.ForCategory(c), minLevel: 1));
        foreach (var (ev, when) in await ReadAsync(Sysmon, Query(null, days), ct))
            if (int.TryParse(ev.GetValueOrDefault("EventID"), out var id) && SysmonCategories.TryGetValue(id, out var cat))
                foreach (var r in SigmaLite.MatchPrepared(ev, sysmonRules[cat])) Hit(r, ev, when, "Sysmon");

        // Security 4688 process creation (needs "Audit Process Creation"; command lines need the matching policy)
        report?.Invoke("Process creation events (Sigma rules)");
        var procRules = SigmaLite.Prepare(sigma.ForCategory("process_creation"),
            new HashSet<string>(StringComparer.OrdinalIgnoreCase) { "Image", "CommandLine", "ParentImage", "User", "ProcessId", "ParentProcessId", "LogonId" }, minLevel: 1);
        foreach (var (ev, when) in await ReadAsync("Security", Query("EventID=4688", days), ct))
        {
            ev["Image"] = ev.GetValueOrDefault("NewProcessName");
            ev["ParentImage"] = ev.GetValueOrDefault("ParentProcessName");
            ev["User"] = ev.GetValueOrDefault("SubjectUserName");
            foreach (var r in SigmaLite.MatchPrepared(ev, procRules)) Hit(r, ev, when, "Security 4688");
        }

        // PowerShell script blocks and module logging
        report?.Invoke("PowerShell logs (Sigma rules)");
        var psScript = SigmaLite.Prepare(sigma.ForCategory("ps_script"), minLevel: 1);
        var psModule = SigmaLite.Prepare(sigma.ForCategory("ps_module"), minLevel: 1);
        foreach (var (ev, when) in await ReadAsync("Microsoft-Windows-PowerShell/Operational", Query("EventID=4103 or EventID=4104", days), ct))
        {
            if (IsWindowsModuleScript(ev)) continue;
            foreach (var r in SigmaLite.MatchPrepared(ev, ev.GetValueOrDefault("EventID") == "4104" ? psScript : psModule)) Hit(r, ev, when, "PowerShell");
        }
        var psClassic = SigmaLite.Prepare(sigma.ForCategory("ps_classic_start").Concat(sigma.ForCategory("ps_classic_provider_start")), minLevel: 1);
        foreach (var (ev, when) in await ReadAsync("Windows PowerShell", Query("EventID=400 or EventID=600", days), ct))
            foreach (var r in SigmaLite.MatchPrepared(ev, psClassic)) Hit(r, ev, when, "Windows PowerShell");

        // Service logs (System 7045 service installs, Defender, Task Scheduler, …)
        foreach (var svc in sigma.Services)
        {
            if (!ServiceChannels.TryGetValue(svc, out var channel) || svc is "sysmon" or "powershell") continue;
            var rules = SigmaLite.Prepare(sigma.ForService(svc), minLevel: 1);
            if (rules.Count == 0) continue;
            report?.Invoke($"{channel} log (Sigma rules)");
            foreach (var (ev, when) in await ReadAsync(channel, Query(null, days), ct))
                foreach (var r in SigmaLite.MatchPrepared(ev, rules)) Hit(r, ev, when, channel);
        }
        return results.Values.OrderByDescending(d => d.Rule.LevelRank).ThenByDescending(d => d.Last).ToList();
    }

    /// <summary>
    /// The XPath filter for wevtutil: optional event IDs, and events of the last <paramref name="days"/> days
    /// (0 or less = everything Windows still keeps, which the Full scan asks for). Until Dec 2026 the Full scan cut
    /// the time clause out of "*" by position and failed with "startIndex cannot be larger than length of string",
    /// so it read no event logs at all.
    /// </summary>
    public static string Query(string? eventIds, int days)
    {
        var parts = new List<string>(2);
        if (!string.IsNullOrWhiteSpace(eventIds)) parts.Add($"({eventIds})");
        if (days > 0) parts.Add($"TimeCreated[timediff(@SystemTime) <= {(long)TimeSpan.FromDays(days).TotalMilliseconds}]");
        return parts.Count == 0 ? "*" : $"*[System[{string.Join(" and ", parts)}]]";
    }

    /// <summary>Newest-first events of one log as field maps (System fields + EventData/UserData), via wevtutil.</summary>
    internal static async Task<List<(Dictionary<string, string?> Event, DateTime When)>> ReadAsync(string channel, string query, CancellationToken ct)
    {
        var list = new List<(Dictionary<string, string?>, DateTime)>();
        try
        {
            var res = await Proc.RunAsync(Proc.Sys("wevtutil.exe"),
                $"qe \"{channel}\" /q:\"{query}\" /c:{MaxEventsPerQuery} /rd:true /f:xml", TimeSpan.FromSeconds(90), ct);
            if (res.ExitCode != 0 || string.IsNullOrWhiteSpace(res.Output)) return list;
            list.AddRange(ParseEvents(res.Output, channel));
        }
        catch (Exception ex) when (ex is not OperationCanceledException) { Log.Info($"Event log {channel} not read: {ex.Message}"); }
        return list;
    }

    /// <summary>Parses wevtutil's concatenated &lt;Event&gt; XML. Public for the unit tests.</summary>
    public static IEnumerable<(Dictionary<string, string?> Event, DateTime When)> ParseEvents(string xml, string channel)
    {
        var settings = new XmlReaderSettings { ConformanceLevel = ConformanceLevel.Fragment, DtdProcessing = DtdProcessing.Prohibit, XmlResolver = null };
        using var reader = XmlReader.Create(new StringReader(xml), settings);
        while (reader.ReadToFollowing("Event"))
        {
            Dictionary<string, string?> ev;
            DateTime when = default;
            try
            {
                var doc = new XmlDocument { XmlResolver = null };
                doc.Load(reader.ReadSubtree());
                ev = new Dictionary<string, string?>(StringComparer.OrdinalIgnoreCase) { ["Channel"] = channel };
                var root = doc.DocumentElement!;
                foreach (XmlNode n in root.ChildNodes)
                {
                    if (n.LocalName == "System")
                    {
                        foreach (XmlNode s in n.ChildNodes)
                        {
                            switch (s.LocalName)
                            {
                                case "EventID": ev["EventID"] = s.InnerText; break;
                                case "Provider": ev["Provider_Name"] = s.Attributes?["Name"]?.Value; break;
                                case "Computer": ev["Computer"] = s.InnerText; break;
                                case "Channel": ev["Channel"] = s.InnerText; break;
                                case "TimeCreated":
                                    DateTime.TryParse(s.Attributes?["SystemTime"]?.Value, null, System.Globalization.DateTimeStyles.AdjustToUniversal, out when);
                                    break;
                            }
                        }
                    }
                    else if (n.LocalName == "EventData")
                    {
                        var unnamed = new List<string>();
                        foreach (XmlNode d in n.ChildNodes)
                        {
                            var name = d.Attributes?["Name"]?.Value;
                            if (name is null) unnamed.Add(d.InnerText);
                            else ev.TryAdd(name, d.InnerText); // never overwrite System fields (EventID, Channel, …)
                        }
                        if (unnamed.Count > 0) ev["Data"] = string.Join("\n", unnamed);
                    }
                    else if (n.LocalName == "UserData")
                    {
                        // Leaf elements by name (never replacing System fields — e.g. Eventlog 104 has its own <Channel>),
                        // plus the parent-prefixed and "UserData"-prefixed names Hayabusa rules use (LogFileClearedChannel, UserDataPossibleCause).
                        foreach (XmlNode leaf in n.SelectNodes(".//*[not(*)]")!)
                        {
                            ev.TryAdd(leaf.LocalName, leaf.InnerText);
                            if (leaf.ParentNode is { } parent && parent != n) ev.TryAdd(parent.LocalName + leaf.LocalName, leaf.InnerText);
                            ev.TryAdd("UserData" + leaf.LocalName, leaf.InnerText);
                        }
                    }
                }
            }
            catch (XmlException) { continue; }
            yield return (ev, when);
        }
    }

    /// <summary>
    /// PowerShell logs the text of Windows' own modules as they load (manifests listing every cmdlet, generated CDXML
    /// wrappers). Their text names Invoke-WebRequest, Remove-SmbMapping and friends without running them, which
    /// set off script-block rules on every PC.
    /// </summary>
    internal static bool IsWindowsModuleScript(IReadOnlyDictionary<string, string?> ev)
    {
        var path = ev.GetValueOrDefault("Path") ?? "";
        if (path.Length > 0)
        {
            var win = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
            var pf = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
            if (path.StartsWith(Path.Combine(win, @"System32\WindowsPowerShell\v1.0\Modules"), StringComparison.OrdinalIgnoreCase)
                || path.StartsWith(Path.Combine(win, @"SysWOW64\WindowsPowerShell\v1.0\Modules"), StringComparison.OrdinalIgnoreCase)
                || path.StartsWith(Path.Combine(pf, @"PowerShell\7\Modules"), StringComparison.OrdinalIgnoreCase)
                || path.StartsWith(Path.Combine(pf, @"WindowsPowerShell\Modules\PackageManagement"), StringComparison.OrdinalIgnoreCase))
                return true;
        }
        var text = ev.GetValueOrDefault("ScriptBlockText") ?? "";
        if (text.Contains("__cmdletization_objectModelWrapper", StringComparison.Ordinal)) return true;
        var head = text.TrimStart();
        return head.StartsWith("@{", StringComparison.Ordinal) && text.Contains("ModuleVersion", StringComparison.OrdinalIgnoreCase)
               && (text.Contains("CmdletsToExport", StringComparison.OrdinalIgnoreCase) || text.Contains("FunctionsToExport", StringComparison.OrdinalIgnoreCase));
    }

    /// <summary>"\Device\HarddiskVolume3\Windows\gdrv2.sys" or "\??\C:\x.sys" → something readable.</summary>
    internal static string? CleanNtPath(string? p)
    {
        if (string.IsNullOrWhiteSpace(p)) return null;
        p = p.Trim().TrimEnd('\0');
        if (p.StartsWith(@"\??\", StringComparison.Ordinal)) p = p[4..];
        var m = System.Text.RegularExpressions.Regex.Match(p, @"^\\Device\\HarddiskVolume\d+(\\.*)$", System.Text.RegularExpressions.RegexOptions.IgnoreCase);
        return m.Success ? m.Groups[1].Value : p;
    }

    /// <summary>
    /// Sigma's "medium" rules describe things that are also routine on a home PC (admin tools, provisioning, Windows'
    /// own scripts): on their own they're information, not an issue, unless they point at a user-writable location
    /// (Downloads, AppData, Temp), where malware runs from.
    /// </summary>
    internal static (Severity, int) SeverityOf(int levelRank, string? sample) => levelRank switch
    {
        >= 3 => (Severity.High, 72),
        2 => (Severity.Medium, 50),
        _ when sample is not null && (sample.Contains(@"\AppData\", StringComparison.OrdinalIgnoreCase) || sample.Contains(@"\Temp\", StringComparison.OrdinalIgnoreCase)
                                      || sample.Contains(@"\Downloads\", StringComparison.OrdinalIgnoreCase) || sample.Contains(@"\Users\Public\", StringComparison.OrdinalIgnoreCase)) => (Severity.Low, 30),
        _ => (Severity.Info, 12),
    };

    public static Finding ToFinding(Detection d)
    {
        var r = d.Rule;
        var sample = new[] { "CommandLine", "ScriptBlockText", "ImagePath", "Image", "TargetFilename", "TargetObject", "QueryName", "DestinationIp", "ServiceName", "TaskName", "Payload", "FileNameBuffer", "FileName" }
            .Select(f => d.Sample.GetValueOrDefault(f)).FirstOrDefault(v => !string.IsNullOrWhiteSpace(v));
        var (sev, score) = SeverityOf(r.LevelRank, sample);
        // Code Integrity events name the file Windows refused to load and the program that tried to load it.
        var blocked = d.Source.Contains("CodeIntegrity", StringComparison.OrdinalIgnoreCase) ? CleanNtPath(d.Sample.GetValueOrDefault("FileNameBuffer") ?? d.Sample.GetValueOrDefault("FileName")) : null;
        var loader = blocked is null ? null : CleanNtPath(d.Sample.GetValueOrDefault("ProcessNameBuffer") ?? d.Sample.GetValueOrDefault("ProcessName"));
        var reasons = new List<string>
        {
            $"{Fmt.Count(d.Count, "event")} in the {d.Source} log, last at {d.Last.ToLocalTime():g}",
            $"Sigma rule by {r.Author} (SigmaHQ, DRL 1.1), id {r.Id}",
        };
        if (blocked is not null)
        {
            reasons.Add($"Blocked: {blocked}" + (loader is null ? "" : $" (load attempted by {Path.GetFileName(loader)})"));
        }
        else if (sample is not null) reasons.Add("Example: " + (sample.Length > 300 ? sample[..300] + "…" : sample));
        if (r.Attack.Count > 0) reasons.Add("MITRE ATT&CK: " + string.Join(", ", r.Attack));
        var fp = r.FalsePositives.Where(x => !x.Equals("Unknown", StringComparison.OrdinalIgnoreCase)).Take(2).ToList();
        if (fp.Count > 0) reasons.Add("Can also be: " + string.Join("; ", fp));
        var blockedDriver = blocked is not null && blocked.EndsWith(".sys", StringComparison.OrdinalIgnoreCase);
        return new Finding
        {
            Key = $"hunt:sigma:{r.Id}", Area = ScanArea.Memory, Severity = sev, Score = score,
            Title = blocked is null ? $"Event log: {r.Title}" : $"Windows blocked {Path.GetFileName(blocked)} from loading",
            Detail = blockedDriver
                ? $"Windows refused to load the driver {Path.GetFileName(blocked)} because it's on Microsoft's list of exploitable or revoked drivers — the protection worked. " +
                  "Find the app it belongs to (see Drivers in this scan) and update or uninstall it, so nothing keeps trying to load it."
                : (string.IsNullOrWhiteSpace(r.Description) ? r.Title : r.Description) +
                  " Windows recorded this on this PC recently. If you (or a program you trust) did this on purpose, you can ignore it; otherwise run a Full scan.",
            Reasons = reasons,
        };
    }
}
