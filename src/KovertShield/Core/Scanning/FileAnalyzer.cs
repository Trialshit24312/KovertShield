using System.Text.RegularExpressions;
using KovertShield.Core.Native;
using KovertShield.Core.Security;

namespace KovertShield.Core.Scanning;

/// <summary>Signal weights (0-100 scale). Kept in one place so detection can be tuned.</summary>
public static class W
{
    public const int Running = 3, Persistence = 12, UserWritable = 8, Unsigned = 12, BadSignature = 40;
    public const int Masquerade = 55, HiddenFile = 15, HiddenTask = 10, DoubleExtension = 45, RtlOverride = 60;
    public const int Disguised = 40, Packed = 15, KnownBad = 100, DefenderDetection = 100, Excluded = 10;
    public const int SuspiciousCmd = 35, Recent = 4, SideloadedDll = 12, Network = 6;
}

public static class FileAnalyzer
{
    public static readonly HashSet<string> PeExts = new(StringComparer.OrdinalIgnoreCase)
        { ".exe", ".dll", ".scr", ".com", ".pif", ".sys", ".cpl", ".ocx", ".msi" };

    public static readonly HashSet<string> ScriptExts = new(StringComparer.OrdinalIgnoreCase)
        { ".bat", ".cmd", ".ps1", ".psm1", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".wsh", ".hta", ".jar" };

    private static readonly HashSet<string> DocLikeExts = new(StringComparer.OrdinalIgnoreCase)
        { ".jpg", ".jpeg", ".png", ".gif", ".pdf", ".txt", ".doc", ".docx", ".xls", ".xlsx", ".mp3", ".mp4", ".dat", ".tmp", ".log", ".bin", "" };

    private static readonly Regex DoubleExtRx = new(
        @"\.(pdf|docx?|xlsx?|pptx?|jpe?g|png|gif|txt|mp[34]|zip|rar)\s*\.(exe|scr|com|pif|bat|cmd|js|vbs|hta|lnk)$",
        RegexOptions.IgnoreCase | RegexOptions.Compiled);

    private static readonly HashSet<string> SystemRootFiles = new(StringComparer.OrdinalIgnoreCase)
        { "pagefile.sys", "hiberfil.sys", "swapfile.sys", "DumpStack.log", "DumpStack.log.tmp" };

    public static bool IsCandidate(string path, bool userWritable)
    {
        if (SystemRootFiles.Contains(Path.GetFileName(path)) || KnownLocations.IsSelf(path)) return false;
        var ext = Path.GetExtension(path);
        if (ext.Equals(".sys", StringComparison.OrdinalIgnoreCase) && !userWritable) return false; // drivers are checked via services
        if (PeExts.Contains(ext) || ScriptExts.Contains(ext)) return true;
        return userWritable && DocLikeExts.Contains(ext);
    }

    /// <summary>Adds static signals for a file. Cheap checks always; deep checks only for untrusted files.</summary>
    public static void Analyze(ScanContext ctx, FileEvidence ev)
    {
        if (ev.Analyzed) return;
        ev.Analyzed = true;
        var path = ev.Path;
        if (KnownLocations.IsSelf(path)) return;
        FileInfo fi;
        try
        {
            fi = new FileInfo(path);
            if (!fi.Exists) return;
        }
        catch { return; }

        var ext = fi.Extension;
        var name = fi.Name;
        var isPeExt = PeExts.Contains(ext);
        var isScript = ScriptExts.Contains(ext);
        var userWritable = KnownLocations.IsUserWritable(path);

        bool isPe = isPeExt;
        if (!isPeExt && !isScript)
        {
            if (fi.Length < 1024 || fi.Length > 150L * 1024 * 1024 || !PeAnalyzer.HasMzHeader(path)) return;
            isPe = true;
            ev.Add(ext.Length == 0
                ? new Signal(SignalKind.DisguisedExecutable, 15, "A program with no file extension")
                : new Signal(SignalKind.DisguisedExecutable, W.Disguised, $"A program disguised with a \"{ext}\" extension"));
        }

        if (name.Contains('‮'))
            ev.Add(new Signal(SignalKind.RtlOverride, W.RtlOverride, "File name uses a hidden right-to-left character to fake its extension"));
        if (DoubleExtRx.IsMatch(name))
            ev.Add(new Signal(SignalKind.DoubleExtension, W.DoubleExtension, $"Double extension \"{name}\" hides that it's a program"));
        if (userWritable)
            ev.Add(new Signal(SignalKind.UserWritable, W.UserWritable, "Located in a user-writable folder (common malware location)"));
        if (userWritable && (fi.Attributes & FileAttributes.Hidden) != 0)
            ev.Add(new Signal(SignalKind.HiddenFile, W.HiddenFile, "File is hidden" + ((fi.Attributes & FileAttributes.System) != 0 ? " and marked as a system file" : "")));
        else if (userWritable && InHiddenFolder(fi))
            ev.Add(new Signal(SignalKind.HiddenFile, W.HiddenFile, "Stored inside a hidden folder"));
        if (fi.CreationTime > DateTime.Now.AddDays(-7))
            ev.Add(new Signal(SignalKind.Recent, W.Recent, $"Created recently ({fi.CreationTime:MMM d})"));

        var masq = KnownLocations.MasqueradeOf(path);
        if (masq is not null)
            ev.Add(new Signal(SignalKind.Masquerade, masq.StartsWith("Name") ? 35 : W.Masquerade, masq));

        if (ctx.IsExcludedFromDefender(path))
            ev.Add(new Signal(SignalKind.ExcludedFromDefender, W.Excluded, "Hidden from Microsoft Defender by an exclusion"));

        if (isPe)
        {
            var sig = FileTrust.Check(path);
            ev.Signature = sig;
            if (sig.State == TrustState.Unsigned)
                ev.Add(new Signal(SignalKind.Unsigned, W.Unsigned, "Not digitally signed"));
            else if (sig.State == TrustState.Invalid)
                ev.Add(new Signal(SignalKind.BadSignature, W.BadSignature, "Digital signature is invalid or tampered"));

            if (!sig.IsTrusted && fi.Length <= 200L * 1024 * 1024)
            {
                var pe = PeAnalyzer.Analyze(path);
                AddIndicatorSignals(ev, pe.Indicators);
                if (pe.Data is not null) KovertIntel.AddSignals(ev, pe.Data, "pe", false, userWritable);
                if (pe.PackerHints.Count > 0 || pe.MaxEntropy > 7.4)
                    ev.Add(new Signal(SignalKind.Packed, W.Packed,
                        pe.PackerHints.Count > 0 ? $"Packed/obfuscated ({string.Join(", ", pe.PackerHints)})" : $"Highly compressed/encrypted code (entropy {pe.MaxEntropy:0.0})"));
                ev.Sha256 ??= PeAnalyzer.Sha256(path);
            }
        }
        else if (isScript && fi.Length < 2 * 1024 * 1024)
        {
            try
            {
                var text = File.ReadAllText(path);
                var reasons = CommandLine.Suspicious(text);
                if (reasons.Count > 0)
                {
                    // Admin/dev scripts download files all the time; hidden/encoded execution is what's rare.
                    var stealthy = reasons.Any(r => r.Contains("hidden", StringComparison.OrdinalIgnoreCase) || r.Contains("Base64-encoded", StringComparison.OrdinalIgnoreCase)
                                                    || r.Contains("keystrokes") || r.Contains("Defender") || r.Contains("shadow"));
                    ev.Add(new Signal(SignalKind.ScriptIndicators, stealthy ? Math.Min(20 + reasons.Count * 8, 45) : Math.Min(6 + reasons.Count * 4, 18),
                        "Script behaviour: " + string.Join("; ", reasons)));
                }
                AddIndicatorSignals(ev, IndicatorCatalog.MatchText(text));
                KovertIntel.AddSignals(ev, File.ReadAllBytes(path), "script", false, userWritable);
            }
            catch { }
            ev.Sha256 ??= PeAnalyzer.Sha256(path);
        }

        if (ThreatIntel.IsKnownBad(ev.Sha256))
            ev.Add(new Signal(SignalKind.KnownBad, W.KnownBad, "SHA-256 matches a known malware sample (threat-intel feed)"));
    }

    private static bool InHiddenFolder(FileInfo fi)
    {
        try
        {
            var d = fi.Directory;
            for (int i = 0; i < 4 && d is not null; i++, d = d.Parent)
            {
                if (d.Parent is null) break;
                if ((d.Attributes & FileAttributes.Hidden) != 0 && !d.Name.Equals("AppData", StringComparison.OrdinalIgnoreCase))
                    return true;
            }
        }
        catch { }
        return false;
    }

    public static void AddIndicatorSignals(FileEvidence ev, Dictionary<IndicatorGroup, List<string>> hits)
    {
        int Count(IndicatorGroup g) => hits.TryGetValue(g, out var l) ? l.Count : 0;
        string Detail(IndicatorGroup g) => $"{IndicatorCatalog.Describe[g]} ({string.Join(", ", hits[g].Take(4))})";

        bool exfil = Count(IndicatorGroup.Exfil) > 0;
        bool download = Count(IndicatorGroup.Download) > 0;
        // Terminals, games and overlays read the keyboard too; a keylogger also has to get the data out.
        if (Count(IndicatorGroup.Keyboard) >= 1 && exfil)
            ev.Add(new Signal(SignalKind.Keylogger, 45, Detail(IndicatorGroup.Keyboard) + " and can send data out"));
        else if (Count(IndicatorGroup.Keyboard) >= 2)
            ev.Add(new Signal(SignalKind.Keylogger, download ? 18 : 10, Detail(IndicatorGroup.Keyboard)));
        if (Count(IndicatorGroup.Injection) >= 3)
            ev.Add(new Signal(SignalKind.Injection, 30, Detail(IndicatorGroup.Injection)));
        else if (Count(IndicatorGroup.Injection) == 2)
            ev.Add(new Signal(SignalKind.Injection, 12, Detail(IndicatorGroup.Injection)));
        if (Count(IndicatorGroup.Stealer) >= 3)
            ev.Add(new Signal(SignalKind.Stealer, exfil ? 50 : 30, Detail(IndicatorGroup.Stealer)));
        else if (Count(IndicatorGroup.Stealer) == 2)
            ev.Add(new Signal(SignalKind.Stealer, exfil ? 30 : 12, Detail(IndicatorGroup.Stealer)));
        if (Count(IndicatorGroup.Exfil) > 0)
            ev.Add(new Signal(SignalKind.Exfil, 30, Detail(IndicatorGroup.Exfil)));
        if (Count(IndicatorGroup.DefenderTamper) > 0)
            ev.Add(new Signal(SignalKind.DefenderTamper, 35, Detail(IndicatorGroup.DefenderTamper)));
        if (Count(IndicatorGroup.Ransom) > 0)
            ev.Add(new Signal(SignalKind.Ransom, Count(IndicatorGroup.Ransom) >= 2 ? 50 : 30, Detail(IndicatorGroup.Ransom)));
        if (Count(IndicatorGroup.AntiAnalysis) >= 2)
            ev.Add(new Signal(SignalKind.AntiAnalysis, 15, Detail(IndicatorGroup.AntiAnalysis)));
        if (Count(IndicatorGroup.Download) > 0)
            ev.Add(new Signal(SignalKind.Downloader, 5, Detail(IndicatorGroup.Download)));
    }

    /// <summary>Combines signals into a 0-100 suspicion score.</summary>
    public static int Score(FileEvidence ev)
    {
        List<Signal> signals;
        lock (ev.Signals) signals = ev.Signals.ToList();
        if (signals.Any(s => s.Kind is SignalKind.KnownBad or SignalKind.DefenderDetection)) return 100;

        var score = signals.GroupBy(s => s.Kind).Sum(g => g.Max(s => s.Weight));
        if (ev.Signature?.IsTrusted == true)
        {
            // Trusted publishers: only strong behavioural evidence keeps a score.
            score = (int)(score * (ev.Signature.IsMicrosoft ? 0.15 : 0.3));
        }
        else if (KnownLocations.IsProtectedInstallDir(ev.Path) && !signals.Any(s => s.Kind is SignalKind.Persistence or SignalKind.Running or SignalKind.SuspiciousCommandLine))
        {
            // Program Files / Windows need admin rights to write: plenty of legit unsigned tools live there.
            score = (int)(score * 0.35);
        }
        return Math.Clamp(score, 0, 100);
    }

    public static Severity? SeverityFor(int score) => score switch
    {
        >= 85 => Severity.Critical,
        >= 60 => Severity.High,
        >= 40 => Severity.Medium,
        >= 30 => Severity.Low,
        _ => null,
    };
}
