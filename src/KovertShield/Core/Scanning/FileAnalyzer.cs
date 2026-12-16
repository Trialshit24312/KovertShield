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

    /// <param name="allDrivers">Full scan: every .sys file, not only those in user folders (loaded drivers are checked via services anyway).</param>
    /// <param name="everyFile">Full scan: every file in user folders, whatever its extension (a program hidden under a
    /// made-up extension is found by its header; anything else costs a two-byte read).</param>
    public static bool IsCandidate(string path, bool userWritable, bool allDrivers = false, bool everyFile = false)
    {
        if (SystemRootFiles.Contains(Path.GetFileName(path)) || KnownLocations.IsSelf(path)) return false;
        // Store apps: admin-only folder, signed at the package level (files inside carry no signature of their own)
        if (path.Contains(@"\Program Files\WindowsApps\", StringComparison.OrdinalIgnoreCase)) return false;
        var ext = Path.GetExtension(path);
        if (ext.Equals(".sys", StringComparison.OrdinalIgnoreCase) && !userWritable && !allDrivers) return false; // drivers are checked via services
        if (PeExts.Contains(ext) || ScriptExts.Contains(ext)) return true;
        // Electron apps keep their JavaScript in resources\app.asar — where Electron-based stealers hide (Leet, RMC, Sniffer…)
        if (userWritable && ext.Equals(".asar", StringComparison.OrdinalIgnoreCase) && Path.GetFileName(path).Equals("app.asar", StringComparison.OrdinalIgnoreCase)) return true;
        // Downloaded archives: look inside before anything is extracted
        if (userWritable && ext.Equals(".zip", StringComparison.OrdinalIgnoreCase)) return true;
        // Shortcuts: a "document" on the desktop that really runs a hidden PowerShell command
        if (userWritable && ext.Equals(".lnk", StringComparison.OrdinalIgnoreCase)) return true;
        return userWritable && (everyFile || DocLikeExts.Contains(ext));
    }

    /// <summary>Program formats that are DLLs under another name: plug-ins for Python, Node, games and audio software.</summary>
    internal static readonly HashSet<string> PluginExts = new(StringComparer.OrdinalIgnoreCase)
    {
        ".node", ".pyd", ".xll", ".ax", ".mui", ".winmd", ".efi", ".bpl", ".drv", ".acm", ".tsp", ".ime", ".mun", ".api",
        ".8bf", ".vst", ".vst3", ".aex", ".arx", ".wcx", ".wlx", ".wfx", ".wdx", ".flt", ".plugin", ".asi", ".dlu", ".fpi",
        ".mex", ".mexw64", ".xpl", ".fll", ".ppi", ".rll", ".tlb", ".olb", ".exe_", ".dll_", ".manifest",
    };

    /// <summary>Downloads still in progress: the file is cut short, so its signature can't check out yet.</summary>
    internal static readonly HashSet<string> PartialExts = new(StringComparer.OrdinalIgnoreCase)
        { ".crdownload", ".part", ".partial", ".download", ".opdownload", ".!ut", ".!qb", ".aria2" };

    /// <summary>Copies updaters and people keep of a program they replaced.</summary>
    internal static readonly HashSet<string> BackupExts = new(StringComparer.OrdinalIgnoreCase)
        { ".old", ".bak", ".orig", ".prev", ".backup", ".previous", ".delete", ".deleteme", ".del", ".tmpold" };

    private static readonly Regex NumberedExeRx = new(@"\.(exe|scr|com|pif)\d+$", RegexOptions.IgnoreCase | RegexOptions.Compiled);

    /// <summary>
    /// How suspicious it is that a program has this extension. Deep = read and score it like any program; otherwise only
    /// its hash is checked against the malware lists (formats that hold programs by design, and half-finished downloads).
    /// </summary>
    internal static (int Weight, string? Reason, bool Deep) HiddenProgram(string ext, string path)
    {
        if (ext.Length == 0) return (8, "A program with no file extension", true);
        if (PluginExts.Contains(ext) || PartialExts.Contains(ext)) return (0, null, false);
        if (BackupExts.Contains(ext)) return (0, null, true);
        if (DocLikeExts.Contains(ext)) return (W.Disguised, $"A program disguised with a \"{ext}\" extension", true);
        if (NumberedExeRx.IsMatch(path)) return (W.Disguised, $"A program renamed to \"{Path.GetFileName(path)}\" so it doesn't look like one", true);
        // Downloads, the desktop and documents hold files people open: a program there named like something else is a lure.
        if (InLooseFolder(path)) return (W.Disguised, $"A program disguised with a \"{ext}\" extension", true);
        return (20, $"A program stored under an unusual \"{ext}\" extension", true);
    }

    internal static bool InLooseFolder(string path) =>
        KnownLocations.IsUnder(path, KnownLocations.Downloads) || KnownLocations.IsUnder(path, KnownLocations.Desktop)
        || KnownLocations.IsUnder(path, KnownLocations.Documents) || KnownLocations.IsUnder(path, KnownLocations.PublicDir)
        || path.Contains(@"\$Recycle.Bin\", StringComparison.OrdinalIgnoreCase);

    /// <summary>Adds static signals for a file. Cheap checks always; deep checks only for untrusted files.</summary>
    public static void Analyze(ScanContext ctx, FileEvidence ev)
    {
        if (ev.Analyzed) return;
        ev.Analyzed = true;
        var path = ev.Path;
        using var _oneFile = FileCache.OneFile(path); // read the file's stamp once for its hash, signature and contents
        if (KnownLocations.IsSelf(path) || IsKovertBuild(path)) return;
        FileInfo fi;
        try
        {
            fi = new FileInfo(path);
            if (!fi.Exists) return;
        }
        catch { return; }

        var ext = fi.Extension;
        var name = fi.Name;
        if (KnownLocations.IsWindowsComponentStore(path))
        {
            // Windows' own copies and generated caches: only a known-malware hash says anything here.
            if (PeExts.Contains(ext))
            {
                ev.Sha256 ??= PeAnalyzer.Sha256(path);
                if (ThreatIntel.IsKnownBad(ev.Sha256))
                {
                    ev.Signature = FileTrust.Check(path);
                    AddHashMatch(ev);
                }
            }
            return;
        }
        var isPeExt = PeExts.Contains(ext);
        var isScript = ScriptExts.Contains(ext);
        // A file an installer (admin) put in a ProgramData folder isn't a "malware location" just because ordinary
        // users may create *new* files in that folder.
        var userWritable = KnownLocations.IsUserWritable(path) && !KnownLocations.InstalledByAdmin(path);

        if (ext.Equals(".asar", StringComparison.OrdinalIgnoreCase))
        {
            AnalyzeAsar(ev, fi, userWritable);
            return;
        }
        if (ext.Equals(".zip", StringComparison.OrdinalIgnoreCase))
        {
            using (ScanProfile.Time(ScanProfile.Stage.Archive)) ArchiveInspector.Analyze(ctx, ev, fi);
            bool hasContent;
            lock (ev.Signals) hasContent = ev.Signals.Any(x => x.Kind is SignalKind.ArchiveContent or SignalKind.EncryptedArchive);
            if (!hasContent) return; // no programs inside: nothing to say about it
            if (userWritable) ev.Add(new Signal(SignalKind.UserWritable, W.UserWritable, "Located in a user-writable folder (common malware location)"));
            if (fi.CreationTime > DateTime.Now.AddDays(-7)) ev.Add(new Signal(SignalKind.Recent, W.Recent, $"Downloaded recently ({fi.CreationTime:MMM d})"));
            if (userWritable) { AddWebOrigin(ev, path, false); AddLaunchContext(ev, path, name); }
            ev.Sha256 ??= PeAnalyzer.Sha256(path);
            if (ReleaseIntel.Lookup(ev.Sha256) is { } zipRel)
                ev.Add(new Signal(SignalKind.OfficialRelease, 0, $"Exact official release: {zipRel.App} {zipRel.Tag} ({zipRel.File}) from {zipRel.Source}"));
            else if (AppBundles.ElectronCacheRelease(path, ev.Sha256) is { } electron)
                ev.Add(new Signal(SignalKind.OfficialRelease, 0,
                    $"Electron {electron} runtime downloaded by Electron's own installer (npm install electron): its SHA-256 matches the official checksum list saved with it"));
            return;
        }

        if (ext.Equals(".lnk", StringComparison.OrdinalIgnoreCase))
        {
            AnalyzeShortcut(ev, fi, userWritable);
            return;
        }

        bool isPe = isPeExt;
        if (!isPeExt && !isScript)
        {
            if (fi.Length < 1024 || !PeAnalyzer.HasMzHeader(path)) return; // any size: checking the header reads two bytes
            var (weight, reason, deep) = HiddenProgram(ext, path);
            if (!deep)
            {
                ev.Sha256 ??= PeAnalyzer.Sha256(path);
                if (ThreatIntel.IsKnownBad(ev.Sha256))
                {
                    ev.Signature = FileTrust.Check(path);
                    AddHashMatch(ev);
                }
                return;
            }
            isPe = true;
            if (reason is not null) ev.Add(new Signal(SignalKind.DisguisedExecutable, weight, reason));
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

        if (userWritable && (isPeExt || isScript || ext.Equals(".lnk", StringComparison.OrdinalIgnoreCase)))
            AddWebOrigin(ev, path, isScript);
        if (userWritable && (isPe || isScript))
            AddLaunchContext(ev, path, name);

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
                ev.Add(new Signal(SignalKind.BadSignature, W.BadSignature, "Digital signature is invalid — the file was changed after it was signed"));
            else if (sig.State == TrustState.Revoked)
                ev.Add(new Signal(SignalKind.BadSignature, 50, $"Signed with a revoked certificate ({sig.Signer}) — often a stolen code-signing certificate"));
            else if (sig.State == TrustState.Untrusted)
                ev.Add(new Signal(SignalKind.BadSignature, 6, $"Signed by {sig.Signer ?? "an unknown publisher"}, but the certificate can't be verified (expired or unknown issuer)"));

            AddBlockedCertificate(ev, path, sig);

            if (!sig.IsTrusted)
            {
                // Reading and pattern-matching the program is the slow part: reuse it while the file and rules are unchanged.
                foreach (var s in FileCache.Content(path, ContentKey(userWritable), () => PeContent(path, userWritable))) ev.Add(s);
                ev.Sha256 ??= PeAnalyzer.Sha256(path);
            }
        }
        else if (isScript)
        {
            foreach (var s in FileCache.Content(path, ContentKey(userWritable), () => ScriptContent(path, userWritable))) ev.Add(s);
            ev.Sha256 ??= PeAnalyzer.Sha256(path);
            // A script that looks dangerous in an admin-only folder: software vendors sign the scripts they install
            // (PyCharm's defender-exclusions.ps1 scored 100 on the Dec 15 2026 clean-PC scan). Checked only then,
            // because a signature check costs about 18 ms a file. Scripts in user folders are never let off this way.
            if (!userWritable && Score(ev) >= 30)
            {
                var sig = FileTrust.Check(path);
                if (sig.State is TrustState.Signed)
                {
                    ev.Signature = sig;
                    AddBlockedCertificate(ev, path, sig);
                }
            }
        }

        if (isPe && ev.Signature?.IsTrusted != true)
        {
            ev.Sha256 ??= PeAnalyzer.Sha256(path);
            if (ReleaseIntel.Lookup(ev.Sha256) is { } rel)
                ev.Add(new Signal(SignalKind.OfficialRelease, 0, $"Exact official release: {rel.App} {rel.Tag} ({rel.File}) from {rel.Source}"));
        }

        if (ThreatIntel.IsKnownBad(ev.Sha256)) AddHashMatch(ev);

        // Drivers are checked against LOLDrivers even when validly signed — vulnerable drivers are signed by design.
        if (ext.Equals(".sys", StringComparison.OrdinalIgnoreCase))
        {
            ev.Sha256 ??= PeAnalyzer.Sha256(path);
            if (DriverIntel.Lookup(ev.Sha256) is { } drv)
                ev.Add(drv.Malicious
                    ? new Signal(SignalKind.KnownBad, W.KnownBad, $"SHA-256 matches a known malicious driver ({drv.Name}, LOLDrivers)")
                    : new Signal(SignalKind.VulnerableDriver, 45, $"A known exploitable driver ({drv.Name}) — game cheats and ransomware load drivers like this to get kernel access and switch off antivirus (LOLDrivers)"));
        }
    }

    /// <summary>Documents and pictures a shortcut dresses up as, by its icon.</summary>
    private static readonly Regex DocumentIconRx = new(@"\.(pdf|docx?|xlsx?|pptx?|txt|rtf|jpe?g|png|zip|rar)(,|\s|$)|msedge\.exe|acro(rd32|bat)\.exe|winword\.exe|excel\.exe",
        RegexOptions.IgnoreCase | RegexOptions.Compiled);

    /// <summary>
    /// A shortcut is judged by what it runs: a hidden or downloading command, a command pushed out of sight with blank
    /// space, or a payload stored inside the shortcut file itself. Ordinary shortcuts say nothing and are dropped.
    /// </summary>
    private static void AnalyzeShortcut(FileEvidence ev, FileInfo fi, bool userWritable)
    {
        if (!userWritable) return;
        var info = ShortcutFile.Read(fi.FullName);
        if (info is null) return;
        var found = new List<Signal>();
        var reasons = CommandLine.Suspicious(info.CommandLine);
        if (reasons.Count > 0)
            found.Add(new Signal(SignalKind.SuspiciousCommandLine, W.SuspiciousCmd, "Shortcut runs: " + string.Join("; ", reasons)));
        var interpreter = info.Program is { } prog && ShortcutFile.Interpreters.Contains(prog);
        if (interpreter && ShortcutFile.LongestBlankRun(info.Arguments) >= 50)
            found.Add(new Signal(SignalKind.SuspiciousCommandLine, 30,
                $"Shortcut to {info.Program} hides the rest of its command behind {ShortcutFile.LongestBlankRun(info.Arguments)} blank spaces, past what its Properties box shows"));
        if (info.HiddenBytes > 64 * 1024)
            found.Add(new Signal(SignalKind.Packed, 25, $"Shortcut carries {info.HiddenBytes / 1024:N0} KB of extra data after the shortcut itself, where droppers keep their payload"));
        if (interpreter && found.Count > 0 && info.IconLocation is { } icon && DocumentIconRx.IsMatch(icon))
            found.Add(new Signal(SignalKind.LureName, 10, $"Shortcut to {info.Program} wears a document's icon"));
        if (found.Count == 0) return;
        foreach (var s in found) ev.Add(s);
        ev.Add(new Signal(SignalKind.UserWritable, W.UserWritable, "Located in a user-writable folder (common malware location)"));
        if (fi.CreationTime > DateTime.Now.AddDays(-7))
            ev.Add(new Signal(SignalKind.Recent, W.Recent, $"Created recently ({fi.CreationTime:MMM d})"));
        AddWebOrigin(ev, fi.FullName, true);
        ev.Sha256 ??= PeAnalyzer.Sha256(fi.FullName);
        if (ThreatIntel.IsKnownBad(ev.Sha256)) AddHashMatch(ev);
    }

    private static void AddBlockedCertificate(FileEvidence ev, string path, SignatureInfo sig)
    {
        // The certificate was read with the signature check (and is cached with it): no second read of the file.
        if (sig.State is not (TrustState.Unsigned or TrustState.Unknown) && !sig.ViaCatalog
            && sig.CertSerial is { } serial && CertIntel.Lookup(serial, sig.CertSubject ?? "") is { } blocked)
            ev.Add(new Signal(SignalKind.BlockedCertificate, blocked.Leaked ? 45 : 70,
                blocked.Leaked
                    ? $"Signed with a code-signing certificate that leaked to criminals ({sig.Signer ?? blocked.Subject}, serial {CertIntel.NormalizeSerial(serial)}) — anyone could sign files with it"
                    : $"Signed with a certificate known to be used for signing malware ({sig.Signer ?? blocked.Subject}, serial {CertIntel.NormalizeSerial(serial)}, {blocked.Source})"));
    }

    /// <summary>
    /// Everything a content verdict depends on besides the file itself: this build's analyzers, the Kovert rules and the
    /// YARA set. Hash lists aren't part of it (they change several times a day and are checked with the cached hash).
    /// </summary>
    public static string ContentKey(bool userWritable) =>
        $"{AppInfo.Version}|{KovertIntel.RulesFingerprint}|{YaraIntel.Version}|{(userWritable ? 1 : 0)}";

    private static IReadOnlyList<Signal> PeContent(string path, bool userWritable)
    {
        var scratch = new FileEvidence(path);
        PeReport pe;
        using (ScanProfile.Time(ScanProfile.Stage.ProgramRead)) pe = PeAnalyzer.Analyze(path);
        // Most programs are read whole here: hash those bytes now instead of reading the file again for its SHA-256.
        if (pe.Data is { } whole && pe.DataIsWholeFile)
            FileCache.KnownHash(path, Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(whole)));
        // A Chromium engine (libcef.dll, electron.exe) carries a password manager, raw keyboard input and sandbox
        // process plumbing: those lists say nothing about it. Hash lists, YARA and Kovert Intel rules still run.
        var browserRuntime = AppBundles.IsBrowserRuntime(path);
        var apiHits = ApiIndicatorsFromImports(pe);
        if (browserRuntime) apiHits = AppBundles.WithoutBrowserEngineGroups(apiHits);
        else if (AppBundles.IsStockAutoHotkey(path, pe)) apiHits = AppBundles.Without(apiHits, AppBundles.InterpreterGroups);
        AddIndicatorSignals(scratch, apiHits);
        if (pe.Data is not null)
        {
            KovertIntel.AddSignals(scratch, pe.Data, "pe", false, userWritable);
            YaraIntel.AddSignals(scratch, pe.Data);
        }
        if (pe.Packager is not null && userWritable)
            scratch.Add(new Signal(SignalKind.PackagedScript, pe.Packager.StartsWith("AutoIt") || pe.Packager.StartsWith("Bat") ? 14 : 4,
                $"A script bundled into an .exe with {pe.Packager} — the usual format of token stealers and fake cheats"));
        if (pe.PackerHints.Count > 0 || pe.MaxEntropy > 7.4)
            scratch.Add(new Signal(SignalKind.Packed, W.Packed,
                pe.PackerHints.Count > 0 ? $"Packed/obfuscated ({string.Join(", ", pe.PackerHints)})" : $"Highly compressed/encrypted code (entropy {pe.MaxEntropy:0.0})"));
        if (userWritable && pe.IsPe && pe.Data is not null && PackerShape(pe, path) is { } shape) scratch.Add(shape);

        // The first 8 MB and last 4 MB are read above; for bigger programs read the rest too, in chunks.
        long length;
        try { length = new FileInfo(path).Length; } catch { return scratch.SignalsSnapshot(); }
        if (length > PeAnalyzer.HeadBytes + PeAnalyzer.TailBytes)
        {
            var indicators = new Dictionary<IndicatorGroup, List<string>>();
            long filler = 0;
            try
            {
                foreach (var w in Chunked.Windows(path, PeAnalyzer.HeadBytes - Chunked.Overlap, length - PeAnalyzer.TailBytes + Chunked.Overlap, withHeader: true))
                {
                    var body = w.Buffer.AsSpan(w.HeaderLength);
                    filler += Chunked.FillerBytes(body[Math.Min(Chunked.Overlap, body.Length)..]); // the overlap was counted already
                    foreach (var (g, hits) in IndicatorCatalog.Match(body))
                        (indicators.TryGetValue(g, out var l) ? l : indicators[g] = new()).AddRange(hits);
                    KovertIntel.AddSignals(scratch, w.Buffer, "pe", false, userWritable);
                    YaraIntel.AddSignals(scratch, w.Buffer, length);
                }
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
            foreach (var g in indicators.Keys.ToList()) indicators[g] = indicators[g].Distinct().ToList();
            AddIndicatorSignals(scratch, browserRuntime ? AppBundles.WithoutBrowserEngineGroups(indicators) : indicators);
            if (length >= Chunked.InflatedThreshold && filler * 10 >= length * 6)
                scratch.Add(Chunked.Inflated(length, filler));
        }
        return Chunked.OnePerRule(scratch.SignalsSnapshot());
    }

    /// <summary>
    /// Structural tricks of crypters and protectors that real software in a user folder doesn't show (measured on the
    /// benchmark: none of ~500 unsigned programs in user folders had any of them, a third of the malware did).
    /// Only for unsigned or untrusted programs in user folders (the caller checks); a DLL needs two of them.
    /// </summary>
    internal static Signal? PackerShape(PeReport pe, string path)
    {
        long length;
        try { length = new FileInfo(path).Length; } catch { return null; }
        if (PeTraits.Read(pe.Data!, length) is not { } t) return null;
        bool upx = pe.PackerHints.Any(h => h.Contains("UPX", StringComparison.OrdinalIgnoreCase)); // a plain compressor: already counted as Packed
        bool packed = pe.PackerHints.Count > 0 || pe.MaxEntropy > 7.4;
        var found = new List<string>();
        if (t.WritableCode && !upx) found.Add("code that can rewrite itself");
        if (t.EntryInLastSection) found.Add("starts from its last section, where unpacking stubs go");
        if (!StandardEntrySections.Contains(t.EntrySection) && !t.EntrySection.StartsWith("UPX", StringComparison.OrdinalIgnoreCase))
            found.Add($"starts in an unusual section (\"{t.EntrySection}\")");
        if (t.EntryEntropy > 7.2) found.Add($"its starting code is encrypted (entropy {t.EntryEntropy:0.0})");
        if (!t.DotNet && packed && !upx && t.ImportDlls <= 2) found.Add($"imports almost nothing ({t.ImportDlls} {(t.ImportDlls == 1 ? "library" : "libraries")}), so its real code is unpacked when it runs");
        if (t.DotNet && packed) found.Add(".NET program with encrypted contents");
        if (t.NetProtector is "ConfuserEx" or "SmartAssembly" or ".NET Reactor" or "Babel" or "Agile.NET") found.Add($".NET code scrambled with {t.NetProtector}");
        if (found.Count == 0 || (t.Dll && found.Count < 2)) return null;
        var weight = found.Count switch { 1 => 6, 2 => 14, _ => 22 };
        return new Signal(SignalKind.PackerShape, weight, "Built like packed malware: " + string.Join("; ", found));
    }

    private static readonly HashSet<string> StandardEntrySections = new(StringComparer.OrdinalIgnoreCase) { ".text", "CODE", ".itext", ".code", "text", "" };

    /// <summary>Scripts up to this size are read in one go; bigger ones (obfuscated or padded) in chunks.</summary>
    private const long WholeScriptBytes = 8L * 1024 * 1024;

    private static IReadOnlyList<Signal> ScriptContent(string path, bool userWritable)
    {
        long length;
        try { length = new FileInfo(path).Length; } catch { return Array.Empty<Signal>(); }
        if (Path.GetExtension(path).Equals(".jar", StringComparison.OrdinalIgnoreCase)) return JarContent(path, length, userWritable);
        if (length > WholeScriptBytes) return LargeScriptContent(path, length, userWritable);
        var scratch = new FileEvidence(path);
        try
        {
            var bytes = File.ReadAllBytes(path);
            string text; // same decoding as File.ReadAllText: UTF-16 PowerShell scripts keep their byte-order mark
            using (var reader = new StreamReader(new MemoryStream(bytes), System.Text.Encoding.UTF8, detectEncodingFromByteOrderMarks: true))
                text = reader.ReadToEnd();
            if (IsImplicitRemotingProxy(path, text))
            {
                YaraIntel.AddSignals(scratch, bytes); // its cmdlet list only; real malware rules still run
                return scratch.SignalsSnapshot();
            }
            AddScriptTextSignals(scratch, text, path);
            KovertIntel.AddSignals(scratch, bytes, "script", false, userWritable);
            YaraIntel.AddSignals(scratch, bytes);
        }
        catch { }
        return scratch.SignalsSnapshot();
    }

    /// <summary>
    /// A hash-list match. Malware databases also hold the genuine Windows programs that malware ships alongside
    /// (DLL sideloading hosts), so a match on a file validly signed by Microsoft is shown as a lead, not a verdict,
    /// unless a named indicator list (signature-base) lists it. Other signed files keep the verdict: stolen and
    /// bought code-signing certificates are common.
    /// </summary>
    private static void AddHashMatch(FileEvidence ev)
    {
        if (BigIntel.HashName(ev.Sha256) is { } named)
            ev.Add(new Signal(SignalKind.KnownBad, W.KnownBad, $"SHA-256 matches a known malware sample: {named} (signature-base)"));
        else if (ev.Signature is { IsTrusted: true, IsMicrosoft: true })
            ev.Add(new Signal(SignalKind.IntelRule, 30, "A malware database holds a copy of this file, but it's validly signed by Microsoft: malware often ships genuine Windows programs alongside itself"));
        else
            ev.Add(new Signal(SignalKind.KnownBad, W.KnownBad, "SHA-256 matches a known malware sample (threat-intel feed)"));
    }

    /// <summary>
    /// PowerShell 7 writes a proxy module for each Windows PowerShell module it loads through implicit remoting
    /// (remoteIpMoProxy_ConfigDefender_….psm1 in Temp): it lists the module's cmdlets, Add-MpPreference included.
    /// </summary>
    internal static bool IsImplicitRemotingProxy(string path, string text) =>
        Path.GetFileName(path).StartsWith("remoteIpMoProxy_", StringComparison.OrdinalIgnoreCase)
        && Path.GetExtension(path).Equals(".psm1", StringComparison.OrdinalIgnoreCase)
        && text.Contains("Get-PSImplicitRemotingSession", StringComparison.OrdinalIgnoreCase)
        && text.Contains("Implicit remoting", StringComparison.OrdinalIgnoreCase);

    /// <summary>Command-line patterns, indicator lists and script heuristics over a script's text.</summary>
    private static void AddScriptTextSignals(FileEvidence scratch, string text, string path)
    {
        AddIndicatorSignals(scratch, IndicatorCatalog.MatchText(text));
        // A file with a script extension that is really binary (a renamed program, a compressed blob) decodes to
        // random characters, in which short patterns such as "iex" or "-w h" turn up by chance. The indicator lists
        // above (whole strings like "Login Data") still count.
        if (LooksBinary(text)) return;
        var reasons = CommandLine.Suspicious(text);
        if (reasons.Count > 0) scratch.Add(ScriptBehaviour(reasons));
        foreach (var f in ScriptHeuristics.Analyze(text, Path.GetExtension(path), path)) scratch.Add(new Signal(f.Kind, f.Weight, f.Reason));
    }

    private static Signal ScriptBehaviour(ICollection<string> reasons)
    {
        // Admin/dev scripts download files all the time; hidden/encoded execution is what's rare.
        var stealthy = reasons.Any(r => r.Contains("hidden", StringComparison.OrdinalIgnoreCase) || r.Contains("Base64-encoded", StringComparison.OrdinalIgnoreCase)
                                        || r.Contains("keystrokes") || r.Contains("Defender") || r.Contains("shadow"));
        return new Signal(SignalKind.ScriptIndicators, stealthy ? Math.Min(20 + reasons.Count * 8, 45) : Math.Min(6 + reasons.Count * 4, 18),
            "Script behaviour: " + string.Join("; ", reasons));
    }

    /// <summary>
    /// More than 5% control characters in the first 64K characters, or more than 1% with undecodable bytes making up the
    /// rest of 5%: not text. Tabs, line breaks
    /// and form feeds are text; UTF-16 scripts are decoded by their byte-order mark before this is asked. Zero bytes
    /// are left out of the count: a script padded with megabytes of zeros to slip past size limits is still a script,
    /// and a real program still shows plenty of other control bytes once its zeros are set aside.
    /// </summary>
    internal static bool LooksBinary(string text)
    {
        int seen = 0, control = 0, undecodable = 0;
        for (int i = 0; i < text.Length && seen < 64 * 1024; i++)
        {
            var c = text[i];
            if (c == '\0') continue;
            seen++;
            if (c == '\uFFFD') undecodable++;
            else if (c < 0x20 && c is not ('\t' or '\n' or '\r' or '\f')) control++;
        }
        if (seen == 0) return false;
        // Undecodable bytes alone don't make a file binary: a script saved in an old Windows code page (accented
        // text, the junk characters VBScript droppers pad themselves with) is full of them, yet has almost no control
        // characters. Random bytes have about 11% (Dec 16 2026: 7 VBScript droppers lost every script check this way).
        return control * 20 > seen || (control * 100 > seen && (control + undecodable) * 20 > seen);
    }


    /// <summary>Members of a Java archive that are scripts: the only ones whose text the script checks are meant for.</summary>
    private static readonly HashSet<string> JarScriptMembers = new(StringComparer.OrdinalIgnoreCase)
        { ".bat", ".cmd", ".ps1", ".psm1", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".wsh", ".hta", ".sh" };

    /// <summary>
    /// A .jar is a zip. Reading the compressed bytes as text found "IEX" and "hidden window" by chance in IntelliJ's
    /// own plug-ins (Dec 2026). Script checks run on the scripts inside; compiled classes are searched only for the
    /// stealer and exfiltration lists (string constants are stored readable in a .class file). Not for Windows API
    /// names: JNA, which every JetBrains IDE ships, declares GetAsyncKeyState and WriteProcessMemory in its classes.
    /// YARA still sees the whole archive; Kovert Intel rules see the scripts inside, and the archive only for rules
    /// written for Java ("java").
    /// </summary>
    internal static IReadOnlyList<Signal> JarContent(string path, long length, bool userWritable)
    {
        var scratch = new FileEvidence(path);
        try
        {
            var indicators = new Dictionary<IndicatorGroup, List<string>>();
            var reasons = new List<string>();
            long budget = 64L * 1024 * 1024; // decompressed bytes read per archive
            using (var zip = System.IO.Compression.ZipFile.OpenRead(path))
            {
                foreach (var e in zip.Entries)
                {
                    if (e.FullName.EndsWith('/') || e.Length == 0 || e.Length > WholeScriptBytes || e.Length > budget) continue;
                    var ext = Path.GetExtension(e.Name);
                    var isClass = ext.Equals(".class", StringComparison.OrdinalIgnoreCase);
                    if (!isClass && !JarScriptMembers.Contains(ext)) continue;
                    budget -= e.Length;
                    string text;
                    using (var r = new StreamReader(e.Open(), isClass ? System.Text.Encoding.Latin1 : System.Text.Encoding.UTF8, detectEncodingFromByteOrderMarks: !isClass))
                        text = r.ReadToEnd();
                    foreach (var (g, hits) in IndicatorCatalog.MatchText(text))
                        if (!isClass || g is IndicatorGroup.Stealer or IndicatorGroup.Exfil)
                            (indicators.TryGetValue(g, out var l) ? l : indicators[g] = new()).AddRange(hits);
                    if (isClass || LooksBinary(text)) continue;
                    KovertIntel.AddSignals(scratch, System.Text.Encoding.UTF8.GetBytes(text), "script", false, userWritable);
                    foreach (var reason in CommandLine.Suspicious(text)) if (!reasons.Contains(reason)) reasons.Add(reason);
                    foreach (var f in ScriptHeuristics.Analyze(text, ext, e.FullName))
                        scratch.Add(new Signal(f.Kind, f.Weight, $"{f.Reason} (in {e.Name})"));
                }
            }
            if (reasons.Count > 0) scratch.Add(ScriptBehaviour(reasons));
            foreach (var g in indicators.Keys.ToList()) indicators[g] = indicators[g].Distinct().ToList();
            AddIndicatorSignals(scratch, indicators);
        }
        catch (Exception ex) when (ex is InvalidDataException or IOException or UnauthorizedAccessException or NotSupportedException) { }
        try
        {
            foreach (var w in Chunked.Windows(path, 0, length, withHeader: false))
            {
                // Kovert rules say which kinds of file they are written for; "java" (none yet) for a Java archive. Rules for
                // programs and scripts misread it: PyCharm's own app.jar lists Python package names such as dhooks and
                // robloxpy, and matched the "Python stealer modules bundled in an .exe" rule (Dec 15 2026 clean-PC scan).
                // The scripts inside are checked as scripts above.
                KovertIntel.AddSignals(scratch, w.Buffer, "java", false, userWritable);
                YaraIntel.AddSignals(scratch, w.Buffer, length);
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
        return Chunked.OnePerRule(scratch.SignalsSnapshot());
    }

    private static IReadOnlyList<Signal> LargeScriptContent(string path, long length, bool userWritable)
    {
        var scratch = new FileEvidence(path);
        var reasons = new HashSet<string>();
        var indicators = new Dictionary<IndicatorGroup, List<string>>();
        System.Text.Encoding? encoding = null;
        long filler = 0;
        try
        {
            foreach (var w in Chunked.Windows(path, 0, length, withHeader: false))
            {
                if (encoding is null)
                {
                    // Same detection as File.ReadAllText: a byte-order mark decides; UTF-8 otherwise.
                    using var r = new StreamReader(new MemoryStream(w.Buffer, 0, Math.Min(4, w.Buffer.Length)), System.Text.Encoding.UTF8, true);
                    r.Peek();
                    encoding = r.CurrentEncoding;
                }
                var text = encoding.GetString(w.Buffer);
                foreach (var (g, hits) in IndicatorCatalog.MatchText(text))
                    (indicators.TryGetValue(g, out var l) ? l : indicators[g] = new()).AddRange(hits);
                if (!LooksBinary(text))
                {
                    foreach (var reason in CommandLine.Suspicious(text)) reasons.Add(reason);
                    foreach (var f in ScriptHeuristics.Analyze(text, Path.GetExtension(path), path))
                        if (!scratch.SignalsSnapshot().Any(x => x.Kind == f.Kind && x.Weight >= f.Weight)) scratch.Add(new Signal(f.Kind, f.Weight, f.Reason));
                }
                filler += Chunked.FillerBytes(w.Offset == 0 ? w.Buffer : w.Buffer.AsSpan(Math.Min(Chunked.Overlap, w.Buffer.Length)));
                KovertIntel.AddSignals(scratch, w.Buffer, "script", false, userWritable);
                YaraIntel.AddSignals(scratch, w.Buffer, length);
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
        if (reasons.Count > 0) scratch.Add(ScriptBehaviour(reasons));
        foreach (var g in indicators.Keys.ToList()) indicators[g] = indicators[g].Distinct().ToList();
        AddIndicatorSignals(scratch, indicators);
        if (length >= Chunked.InflatedThreshold && filler * 10 >= length * 6)
            scratch.Add(Chunked.Inflated(length, filler));
        return Chunked.OnePerRule(scratch.SignalsSnapshot());
    }

    private static readonly string[] ArchiveTempMarkers = { @"\Rar$EX", @"\Rar$DI", @"\7zO", @"\Temp1_", @"\wz", @"\BNZ." };

    private static readonly Regex LureNameRx = new(
        @"(cheat|hack(s|ed)?\b|executor|injector|spoofer|crack(ed)?\b|keygen|\bloader\b|bootstrapper|mod[ _-]?menu|aimbot|wallhack|triggerbot|" +
        @"unlocker|activator|kmspico|free[ _-]?(robux|v-?bucks|nitro)|license[ _-]?(version[ _-]?)?loader|\b(xeno|solara|synapse|krnl|fluxus|jjsploit|arceus|matcha|seliware)\b)",
        RegexOptions.IgnoreCase | RegexOptions.Compiled);

    /// <summary>
    /// Where and how a program was launched: most stealer infections start with a "cheat"/"crack"/"loader" run straight
    /// out of a downloaded archive in %TEMP% (Kaspersky, 2026).
    /// </summary>
    private static void AddLaunchContext(FileEvidence ev, string path, string name)
    {
        if (KnownLocations.IsUnder(path, KnownLocations.Temp) && ArchiveTempMarkers.Any(m => path.Contains(m, StringComparison.OrdinalIgnoreCase)))
            ev.Add(new Signal(SignalKind.ArchiveTemp, 8, "Run straight out of a downloaded archive (how fake cheats and cracks are usually launched)"));
        var m = LureNameRx.Match(Path.GetFileNameWithoutExtension(name));
        if (m.Success)
            ev.Add(new Signal(SignalKind.LureName, 6, $"Named like a cheat/crack/loader (\"{m.Value}\") — the most common lure for stealers"));
    }

    /// <summary>Electron app bundle: the app's JavaScript in one uncompressed archive. Only Kovert Intel rules apply here.</summary>
    private static void AnalyzeAsar(FileEvidence ev, FileInfo fi, bool userWritable)
    {
        try
        {
            // Discord, VS Code and friends ship bundles of tens of MB: read them in chunks, and again only when they change.
            var found = FileCache.Content(fi.FullName, ContentKey(userWritable) + "|asar", () =>
            {
                var scratch = new FileEvidence(fi.FullName);
                foreach (var w in Chunked.Windows(fi.FullName, 0, fi.Length, withHeader: false))
                    KovertIntel.AddSignals(scratch, w.Buffer, "script", false, userWritable);
                return Chunked.OnePerRule(scratch.SignalsSnapshot());
            });
            foreach (var s in found) ev.Add(s);
            if (found.Count > 0)
            {
                ev.Add(new Signal(SignalKind.UserWritable, W.UserWritable, "Electron app installed in a user folder"));
                ev.Sha256 ??= PeAnalyzer.Sha256(fi.FullName);
            }
        }
        catch { }
    }

    /// <summary>Other copies/builds of Kovert Shield carry every indicator string it looks for — don't flag ourselves.</summary>
    private static bool IsKovertBuild(string path)
    {
        if (!Path.GetFileName(path).StartsWith("KovertShield", StringComparison.OrdinalIgnoreCase)) return false;
        try
        {
            var vi = System.Diagnostics.FileVersionInfo.GetVersionInfo(path);
            return vi.ProductName == "Kovert Shield" && (vi.LegalCopyright ?? "").Contains("kovert7554");
        }
        catch { return false; }
    }

    /// <summary>File-sharing and chat CDNs where fake cheats, cracks and "game mods" with stealers are usually hosted.</summary>
    private static readonly string[] RiskyHosts =
    {
        "cdn.discordapp.com", "media.discordapp.net", "discord.gg", "mediafire.com", "mega.nz", "mega.co.nz", "gofile.io", "anonfiles",
        "transfer.sh", "files.catbox.moe", "litter.catbox.moe", "pixeldrain.com", "dropboxusercontent.com", "workupload.com", "sendspace.com",
        "file.io", "uploadhaven.com", "krakenfiles.com", "1fichier.com", "upload.ee", "t.me", "telegram.org", "bit.ly", "tinyurl.com",
        "pastebin.com", "anydesk", "4shared.com", "sourceforge.net/projects/", "temp.sh", "bashupload.com", "qu.ax",
    };

    /// <summary>Mark-of-the-Web: Windows records where a downloaded file came from in its Zone.Identifier stream.</summary>
    public static (int Zone, string? Host, string? Url) ReadWebOrigin(string path)
    {
        try
        {
            var ads = path + ":Zone.Identifier";
            if (!File.Exists(ads)) return (0, null, null);
            int zone = 0;
            string? url = null, referrer = null;
            foreach (var line in File.ReadLines(ads))
            {
                var kv = line.Split('=', 2);
                if (kv.Length != 2) continue;
                if (kv[0].Equals("ZoneId", StringComparison.OrdinalIgnoreCase)) int.TryParse(kv[1], out zone);
                else if (kv[0].Equals("HostUrl", StringComparison.OrdinalIgnoreCase)) url = kv[1].Trim();
                else if (kv[0].Equals("ReferrerUrl", StringComparison.OrdinalIgnoreCase)) referrer = kv[1].Trim();
            }
            url ??= referrer;
            string? host = null;
            if (url is not null && Uri.TryCreate(url, UriKind.Absolute, out var u)) host = u.Host;
            return (zone, host, url);
        }
        catch { return (0, null, null); }
    }

    private static void AddWebOrigin(FileEvidence ev, string path, bool isScript)
    {
        var (zone, host, url) = ReadWebOrigin(path);
        if (zone < 3) return; // 3 = Internet, 4 = Restricted
        var risky = url is not null && RiskyHosts.Any(h => url.Contains(h, StringComparison.OrdinalIgnoreCase));
        var where = host is null ? "the internet" : host;
        if (risky)
            ev.Add(new Signal(SignalKind.WebDownload, isScript ? 22 : 12, $"Downloaded from {where} (a file-sharing/chat site where fake cheats and cracks are spread)"));
        else if (isScript)
            ev.Add(new Signal(SignalKind.WebDownload, 12, $"Script downloaded from {where} — normal apps don't ship as loose scripts"));
        else
            ev.Add(new Signal(SignalKind.WebDownload, 1, $"Downloaded from {where}"));
    }

    private static bool InHiddenFolder(FileInfo fi)
    {
        try
        {
            var d = fi.Directory;
            for (int i = 0; i < 4 && d is not null; i++, d = d.Parent)
            {
                if (d.Parent is null) break;
                // AppData and ProgramData are hidden by Windows itself — that says nothing about what's inside them
                if ((d.Attributes & FileAttributes.Hidden) != 0 && !d.Name.Equals("AppData", StringComparison.OrdinalIgnoreCase)
                    && !d.FullName.TrimEnd('\\').Equals(KnownLocations.ProgramData.TrimEnd('\\'), StringComparison.OrdinalIgnoreCase))
                    return true;
            }
        }
        catch { }
        return false;
    }

    private static readonly IndicatorGroup[] ApiGroups = { IndicatorGroup.Keyboard, IndicatorGroup.Injection };

    /// <summary>
    /// Keylogger and injection indicators are Windows API names. In a native program that isn't packed, the import
    /// table says which ones it really calls; the same names also sit as plain strings in Go's syscall tables, in
    /// debuggers' and runtimes' lookup lists and in error messages, which is where most false alarms came from.
    /// A name counts when it is imported, or when the program resolves functions by name itself (GetProcAddress) and
    /// isn't a Go program. Packed programs and programs without a readable import table keep every string hit.
    /// </summary>
    internal static Dictionary<IndicatorGroup, List<string>> ApiIndicatorsFromImports(PeReport pe)
    {
        var hits = pe.Indicators;
        if (!pe.IsPe || pe.IsDotNet || pe.Data is null || pe.PackerHints.Count > 0 || pe.MaxEntropy > 7.4) return hits;
        if (!ApiGroups.Any(hits.ContainsKey)) return hits;
        var imports = PeImports.Read(new MemoryStream(pe.Data, false));
        return FilterApiIndicators(hits, imports, IsGoProgram(pe.Data));
    }

    internal static Dictionary<IndicatorGroup, List<string>> FilterApiIndicators(Dictionary<IndicatorGroup, List<string>> hits, IReadOnlySet<string> imports, bool goProgram)
    {
        if (imports.Count == 0) return hits; // no readable import table: can't tell, keep everything
        var dynamic = !goProgram && (imports.Contains("GetProcAddress") || imports.Contains("LdrGetProcedureAddress"));
        var result = new Dictionary<IndicatorGroup, List<string>>(hits.Count);
        foreach (var (group, list) in hits)
        {
            if (!ApiGroups.Contains(group) || dynamic) { result[group] = list; continue; }
            // "keylog" is a word, not an API: it stays.
            var kept = list.Where(t => imports.Contains(t) || !t.Any(char.IsUpper)).ToList();
            if (kept.Count > 0) result[group] = kept;
        }
        return result;
    }

    /// <summary>Go programs carry the whole Windows syscall table as strings (golang.org/x/sys/windows).</summary>
    internal static bool IsGoProgram(byte[] data) =>
        data.AsSpan().IndexOf("Go build ID: \""u8) >= 0 || data.AsSpan().IndexOf("runtime.goexit"u8) >= 0;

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
        // Debuggers, runtimes and game tools import these too; on their own they only add a little.
        var capabilities = Count(IndicatorGroup.Stealer) >= 2 || exfil || Count(IndicatorGroup.Ransom) > 0 || Count(IndicatorGroup.Keyboard) >= 2;
        if (Count(IndicatorGroup.Injection) >= 3)
            ev.Add(new Signal(SignalKind.Injection, capabilities ? 30 : 15, Detail(IndicatorGroup.Injection)));
        else if (Count(IndicatorGroup.Injection) == 2)
            ev.Add(new Signal(SignalKind.Injection, capabilities ? 12 : 5, Detail(IndicatorGroup.Injection)));
        if (Count(IndicatorGroup.Stealer) >= 3)
            ev.Add(new Signal(SignalKind.Stealer, exfil ? 50 : 30, Detail(IndicatorGroup.Stealer)));
        else if (Count(IndicatorGroup.Stealer) == 2)
            ev.Add(new Signal(SignalKind.Stealer, exfil ? 30 : 12, Detail(IndicatorGroup.Stealer)));
        if (Count(IndicatorGroup.Exfil) > 0)
            ev.Add(new Signal(SignalKind.Exfil, 30, Detail(IndicatorGroup.Exfil)));
        // The policy NAMES (DisableRealtimeMonitoring…) appear in Windows Security and admin tools; the cmdlets that
        // change them are what tampering scripts and droppers actually carry.
        var cmdlet = hits.TryGetValue(IndicatorGroup.DefenderTamper, out var dt) && dt.Any(t => t.EndsWith("-MpPreference", StringComparison.OrdinalIgnoreCase));
        if (cmdlet)
            ev.Add(new Signal(SignalKind.DefenderTamper, 35, Detail(IndicatorGroup.DefenderTamper)));
        else if (Count(IndicatorGroup.DefenderTamper) >= 2)
            ev.Add(new Signal(SignalKind.DefenderTamper, 8, Detail(IndicatorGroup.DefenderTamper)));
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
        // Independent Kovert Intel rules agreeing (e.g. token grabber AND password stealer) is stronger evidence than one.
        var rules = signals.Where(s => s.Kind == SignalKind.IntelRule).Select(s => s.Weight).OrderByDescending(w => w).ToList();
        if (rules.Count > 1) score += rules[1] / 2;
        if (ev.Signature?.IsTrusted == true)
        {
            // Trusted publishers: only strong behavioural evidence keeps a score. A script its publisher signed, inside
            // Program Files where only an installer can put it, is trusted like Microsoft's own: such scripts change
            // system settings by design (an IDE adding Defender exclusions for its project folders).
            var signedScriptInstalled = ScriptExts.Contains(Path.GetExtension(ev.Path)) && KnownLocations.IsProtectedInstallDir(ev.Path);
            score = (int)(score * (ev.Signature.IsMicrosoft || signedScriptInstalled ? 0.15 : 0.3));
        }
        else if (signals.Any(s => s.Kind == SignalKind.OfficialRelease))
        {
            // Byte-for-byte the open-source project's own release: as trustworthy as a signed file from its publisher.
            score = (int)(score * 0.15);
        }
        else if (!signals.Any(s => s.Kind is SignalKind.Persistence or SignalKind.Running or SignalKind.SuspiciousCommandLine
                                         or SignalKind.Masquerade or SignalKind.DoubleExtension or SignalKind.RtlOverride)
                 && !StrongRuleMatch(signals))
        {
            // Program Files / Windows need admin rights to write: plenty of legit unsigned tools live there.
            if (KnownLocations.IsProtectedInstallDir(ev.Path)) score = (int)(score * 0.35);
            // Other admin-only folders (C:\msys64, C:\Strawberry, tool caches…): same idea, a bit less trust.
            else if (!signals.Any(s => s.Kind == SignalKind.UserWritable) && !KnownLocations.IsUserWritable(ev.Path)) score = (int)(score * 0.5);
        }
        // Where a file is, whether it's signed, starts with Windows, runs or talks to the internet describes half the
        // programs on a gaming or developer PC. Those signals can raise a file that also shows something malicious,
        // but on their own they never add up to a threat (this was the biggest source of false alarms).
        if (!_noContextCap && !signals.Any(IsEvidence))
            score = Math.Min(score, StealthyContext(signals) ? ContextOnlyStealthyCap : ContextOnlyCap);
        // A blocklisted signing certificate is evidence against the publisher itself: the trust discount above doesn't apply.
        var blockedCert = signals.Where(s => s.Kind == SignalKind.BlockedCertificate).Select(s => s.Weight).DefaultIfEmpty(0).Max();
        score = Math.Max(score, blockedCert);
        return Math.Clamp(score, 0, 100);
    }

    /// <summary>
    /// A rule match that should keep its full weight even in an admin-only folder: any Kovert Intel rule, a YARA rule
    /// for malware (Forge score 75 and up), or two YARA rules agreeing. One YARA "hunting" rule on its own is not:
    /// those flag syntax that obfuscated scripts use but plenty of build scripts do too (Qt's windeployqt.debug.bat in
    /// C:\vcpkg matched a batch substring rule on the Dec 15 2026 clean-PC scan).
    /// </summary>
    internal static bool StrongRuleMatch(IReadOnlyCollection<Signal> signals)
    {
        var rules = signals.Where(s => s.Kind == SignalKind.IntelRule).ToList();
        if (rules.Count == 0) return false;
        var yara = rules.Where(s => s.Reason.StartsWith("YARA rule ", StringComparison.Ordinal)).ToList();
        return yara.Count < rules.Count || yara.Count >= 2 || yara.Any(s => s.Weight > WeakYaraWeight);
    }

    /// <summary>Weight of a YARA Forge rule scored below 75 (hunting rules, not malware rules): see <see cref="YaraIntel.WeightFor"/>.</summary>
    internal const int WeakYaraWeight = 40;

    [ThreadStatic] private static bool _noContextCap;

    /// <summary>The score without the context-only cap: the benchmark reports both, to measure what the cap changes.</summary>
    internal static int ScoreWithoutContextCap(FileEvidence ev)
    {
        _noContextCap = true;
        try { return Score(ev); }
        finally { _noContextCap = false; }
    }

    /// <summary>Highest score for a file with only context signals: below the reporting line.</summary>
    public const int ContextOnlyCap = 29;
    /// <summary>Context that is itself a hiding trick: reported, but only as Low ("worth a look").</summary>
    public const int ContextOnlyStealthyCap = 39;

    /// <summary>
    /// A signal that says something about what the file IS or DOES (a rule or hash match, a disguise, a broken or
    /// blocklisted signature, stealer/keylogger/ransomware capabilities, a malicious command line), as opposed to
    /// context: location, missing signature, autostart, running, network, age, compression, a download.
    /// Weak capability hits (a couple of input or memory APIs, which games, overlays and debuggers use) are context.
    /// </summary>
    public static bool IsEvidence(Signal s) => s.Kind switch
    {
        SignalKind.Running or SignalKind.Persistence or SignalKind.UserWritable or SignalKind.Unsigned or SignalKind.Recent
            or SignalKind.Network or SignalKind.Packed or SignalKind.HiddenFile or SignalKind.HiddenTask or SignalKind.ExcludedFromDefender
            or SignalKind.WebDownload or SignalKind.PackagedScript or SignalKind.ArchiveTemp or SignalKind.LureName
            or SignalKind.Downloader or SignalKind.OfficialRelease => false,
        SignalKind.DisguisedExecutable => s.Weight >= W.Disguised,   // "no extension" alone is context
        SignalKind.BadSignature => s.Weight >= W.BadSignature,         // an expired/unknown-issuer certificate is context
        SignalKind.Injection => s.Weight >= 30,                        // 3+ injection APIs AND stealer/keylogger/ransom capabilities
        SignalKind.Keylogger => s.Weight >= 18,                        // keyboard APIs plus a way to send or fetch data
        SignalKind.DefenderTamper => s.Weight >= 35,                   // the cmdlets, not just the policy names
        SignalKind.AntiAnalysis => false,
        _ => s.Weight > 0,
    };

    /// <summary>Context that hides the file or points at a fake-cheat/crack delivery.</summary>
    private static bool StealthyContext(List<Signal> signals)
    {
        bool Has(SignalKind k) => signals.Any(s => s.Kind == k);
        if (Has(SignalKind.HiddenFile) || Has(SignalKind.ExcludedFromDefender) || Has(SignalKind.HiddenTask)) return true;
        if (Has(SignalKind.LureName) && (Has(SignalKind.ArchiveTemp) || signals.Any(s => s.Kind == SignalKind.WebDownload && s.Weight >= 12))) return true;
        // A known packer (UPX, MPRESS…) on an unsigned program in a user folder: rare in real software, everyday in malware.
        if (Has(SignalKind.Unsigned) && Has(SignalKind.UserWritable)
            && signals.Any(s => s.Kind == SignalKind.Packed && s.Reason.StartsWith("Packed/obfuscated", StringComparison.Ordinal))) return true;
        // A packed, unsigned program that put itself into autostart from a user folder: the classic shape of a RAT.
        return Has(SignalKind.Packed) && Has(SignalKind.Persistence) && Has(SignalKind.UserWritable) && Has(SignalKind.Unsigned);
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
