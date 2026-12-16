using System.Diagnostics;
using System.Text.RegularExpressions;
using KovertShield.Core.Native;
using KovertShield.Core.Security;

namespace KovertShield.Core.Scanning;

/// <summary>
/// Recognises the big, legitimate bundles that the capability and script heuristics misread: Chromium runtimes (CEF,
/// Electron), Electron's own download cache, webpack bundles and BetterDiscord plugins. It also recognises a file that
/// ships inside a signed app's folder, so it is never removed with one click on heuristics alone. None of this
/// switches off hash lists, YARA or Kovert Intel rules: it only stops generic "capability" and "obfuscation" guesses
/// from treating a browser engine or a bundler's output as malware.
/// </summary>
public static class AppBundles
{
    // ------------------------------------------------------------------ Chromium runtimes (CEF / Electron)

    /// <summary>Real libcef.dll and electron.exe builds are 100-300 MB; a small file claiming to be one is not trusted.</summary>
    public const long BrowserRuntimeMinBytes = 40L * 1024 * 1024;

    /// <summary>Files Chromium needs next to its engine: any two of them in the same folder.</summary>
    private static readonly string[] RuntimeSiblings =
        { "icudtl.dat", "v8_context_snapshot.bin", "snapshot_blob.bin", "chrome_elf.dll", "resources.pak", "chrome_100_percent.pak" };

    /// <summary>
    /// While ArchiveInspector scores one program from a .zip, the names of the files beside it in the archive (the temp
    /// copy has no siblings on disk). Set per thread: archive entries are scored one at a time, synchronously.
    /// </summary>
    [ThreadStatic] private static HashSet<string>? _archiveSiblings;

    public static IDisposable ArchiveSiblings(IEnumerable<string> names)
    {
        var previous = _archiveSiblings;
        _archiveSiblings = new HashSet<string>(names, StringComparer.OrdinalIgnoreCase);
        return new Restore(() => _archiveSiblings = previous);
    }

    private sealed class Restore(Action undo) : IDisposable
    {
        public void Dispose() => undo();
    }

    /// <summary>
    /// A Chromium engine binary: libcef.dll (Chromium Embedded Framework) or an Electron runtime. Chromium itself
    /// contains a password manager (Login Data, Local State, CryptUnprotectData), raw keyboard input and the
    /// process plumbing of its sandbox (WriteProcessMemory, CreateRemoteThread), so the stealer, keylogger and
    /// injection lists all match it. Needs the size of a real build, the version information or Electron's
    /// resources folder, and Chromium's data files next to it, so a small program can't borrow the exemption by
    /// copying a product name.
    /// </summary>
    public static bool IsBrowserRuntime(string path)
    {
        try
        {
            var fi = new FileInfo(path);
            if (!fi.Exists || fi.Length < BrowserRuntimeMinBytes) return false;
            var dir = fi.DirectoryName ?? "";
            bool Has(string name) => _archiveSiblings?.Contains(name) == true || File.Exists(Path.Combine(dir, name));
            if (RuntimeSiblings.Count(Has) < 2) return false;

            var vi = FileVersionInfo.GetVersionInfo(path);
            bool Says(string? s, string what) => s?.Contains(what, StringComparison.OrdinalIgnoreCase) == true;
            if (Says(vi.ProductName, "Chromium Embedded Framework") || Says(vi.FileDescription, "Chromium Embedded Framework")) return true;
            if (string.Equals(vi.OriginalFilename, "electron.exe", StringComparison.OrdinalIgnoreCase) || string.Equals(vi.ProductName, "Electron", StringComparison.OrdinalIgnoreCase))
                return true;
            // A renamed Electron app (Slack.exe, MyTool.exe): Electron keeps its JavaScript in resources\*.asar.
            if (fi.Extension.Equals(".exe", StringComparison.OrdinalIgnoreCase))
            {
                var res = Path.Combine(dir, "resources");
                if (_archiveSiblings?.Any(n => n.EndsWith(".asar", StringComparison.OrdinalIgnoreCase)) == true) return true;
                if (Directory.Exists(res) && Directory.EnumerateFiles(res, "*.asar").Any()) return true;
            }
            return false;
        }
        catch { return false; }
    }

    /// <summary>Indicator groups that describe what any browser engine can do, not what malware does.</summary>
    public static readonly IndicatorGroup[] BrowserEngineGroups = { IndicatorGroup.Stealer, IndicatorGroup.Keyboard, IndicatorGroup.Injection };

    public static Dictionary<IndicatorGroup, List<string>> WithoutBrowserEngineGroups(Dictionary<IndicatorGroup, List<string>> hits) =>
        hits.Where(kv => !BrowserEngineGroups.Contains(kv.Key)).ToDictionary(kv => kv.Key, kv => kv.Value);

    // ------------------------------------------------------------------ AutoHotkey's own interpreter

    private static readonly Regex AutoHotkeyExeRx = new(@"^AutoHotkey(U32|U64|A32|32|64)?(_UIA)?\.exe$",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.Compiled);

    /// <summary>What the stock AutoHotkey interpreter can do for any script it runs: hotkeys need a keyboard hook, and its
    /// own commands read and write other programs' memory.</summary>
    public static readonly IndicatorGroup[] InterpreterGroups = { IndicatorGroup.Keyboard, IndicatorGroup.Injection };

    /// <summary>
    /// AutoHotkey's interpreter as its authors ship it (AutoHotkey64.exe and the like, unsigned): hotkeys are its whole
    /// job, so keyboard-hook and process-memory imports say nothing about it (Chocolatey's copy and the release zip
    /// scored 54 and 59 on a clean PC, Dec 2026). Not a script compiled into an .exe, which is the form AutoHotkey
    /// malware takes: that carries its script as a raw-data resource, so any raw-data resource, a packer, a bundled
    /// script marker or high entropy keeps the usual checks. Hash lists, YARA and Kovert Intel rules still run, and a
    /// .ahk script it runs is scanned on its own.
    /// </summary>
    public static bool IsStockAutoHotkey(string path, PeReport pe)
    {
        if (!AutoHotkeyExeRx.IsMatch(Path.GetFileName(path))) return false;
        if (!pe.IsPe || pe.Data is null || !pe.DataIsWholeFile) return false;
        if (pe.Packager is not null || pe.PackerHints.Count > 0 || pe.MaxEntropy > 7.4) return false;
        if (PeAnalyzer.HasRawDataResources(pe.Data) != false) return false;
        try
        {
            var vi = FileVersionInfo.GetVersionInfo(path);
            return string.Equals(vi.ProductName?.Trim(), "AutoHotkey", StringComparison.OrdinalIgnoreCase);
        }
        catch { return false; }
    }

    public static Dictionary<IndicatorGroup, List<string>> Without(Dictionary<IndicatorGroup, List<string>> hits, IndicatorGroup[] groups) =>
        hits.Where(kv => !groups.Contains(kv.Key)).ToDictionary(kv => kv.Key, kv => kv.Value);

    // ------------------------------------------------------------------ Electron's download cache (@electron/get)

    private static readonly Regex ElectronZipRx = new(@"^electron-v\d+\.\d+\.\d+(-[a-z0-9.]+)?-win32-(x64|ia32|arm64)\.zip$",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.Compiled);
    private static readonly Regex ShasumLineRx = new(@"^([0-9a-f]{64})\s+\*?(\S+)\s*$", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.Compiled);

    /// <summary>
    /// An Electron runtime zip in @electron/get's cache (%LOCALAPPDATA%\electron\Cache\&lt;hash&gt;\) whose SHA-256 is
    /// listed for the same file name in the SHASUMS256.txt that Electron's downloader saved with it. That is what
    /// npm install electron leaves behind. Returns the version, or null.
    /// The checksum file sits in a user folder too, so this only says "an official Electron build, downloaded by
    /// its own tool": hash lists, Defender and YARA still run, and the ×0.15 official-release discount needs the
    /// file name, the folder layout and the checksum to agree.
    /// </summary>
    public static string? ElectronCacheRelease(string zipPath, string? sha256, string? localAppData = null)
    {
        try
        {
            if (sha256 is null) return null;
            var name = Path.GetFileName(zipPath);
            if (!ElectronZipRx.IsMatch(name)) return null;
            var cache = Path.Combine(localAppData ?? KnownLocations.LocalAppData, "electron", "Cache");
            if (!KnownLocations.IsUnder(zipPath, cache)) return null;
            var dir = Path.GetDirectoryName(zipPath)!;
            // Older @electron/get versions kept the checksum list in a sibling cache folder.
            var lists = new List<string> { Path.Combine(dir, "SHASUMS256.txt") };
            lists.AddRange(Directory.EnumerateFiles(cache, "SHASUMS256.txt", new EnumerationOptions { RecurseSubdirectories = true, IgnoreInaccessible = true, MaxRecursionDepth = 1 }).Take(50));
            foreach (var list in lists.Distinct(StringComparer.OrdinalIgnoreCase))
            {
                if (!File.Exists(list) || new FileInfo(list).Length > 256 * 1024) continue;
                foreach (var line in File.ReadLines(list))
                {
                    var m = ShasumLineRx.Match(line);
                    if (m.Success && m.Groups[2].Value.Equals(name, StringComparison.OrdinalIgnoreCase)
                        && m.Groups[1].Value.Equals(sha256, StringComparison.OrdinalIgnoreCase))
                        return name["electron-".Length..name.IndexOf("-win32", StringComparison.OrdinalIgnoreCase)];
                }
            }
        }
        catch { }
        return null;
    }

    // ------------------------------------------------------------------ webpack bundles

    private static readonly Regex BundleNameRx = new(@"^(vendors?~[^\\/]+|[^\\/]+\.chunk(\.[0-9a-f]{6,})?|(vendors?|chunk-vendors)(\.[0-9a-f]{6,})?)\.js$",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.Compiled);
    private static readonly string[] WebpackMarkers = { "webpackJsonp", "webpackChunk", "__webpack_require__", "__webpack_modules__" };
    private const int BundleMinChars = 1_000_000;

    /// <summary>Folders where people save downloads: a "vendor bundle" there gets no benefit of the doubt.</summary>
    private static bool InDownloadPlace(string path) =>
        KnownLocations.IsUnder(path, KnownLocations.Downloads) || KnownLocations.IsUnder(path, KnownLocations.Desktop)
        || KnownLocations.IsUnder(path, KnownLocations.Temp)
        || path.Contains(@"\Rar$", StringComparison.OrdinalIgnoreCase) || path.Contains(@"\7zO", StringComparison.OrdinalIgnoreCase);

    /// <summary>
    /// A webpack vendor or chunk bundle (vendors~renderer.36fe40.js, 812.chunk.js) of an installed app: megabytes of
    /// minified libraries, where String.fromCharCode loops (text encoders) and big base64 strings (fonts, WebAssembly)
    /// are normal. The name, the size and webpack's own runtime all have to be there.
    /// </summary>
    public static bool IsWebpackBundle(string? path, string text)
    {
        if (path is null || text.Length < BundleMinChars) return false;
        if (!BundleNameRx.IsMatch(Path.GetFileName(path)) || InDownloadPlace(path)) return false;
        // Anywhere in the text: bundles over 8 MB are read in chunks, and only the first holds webpack's bootstrap
        // (a later chunk without any marker is still checked strictly).
        return WebpackMarkers.Any(m => text.Contains(m, StringComparison.Ordinal));
    }

    // ------------------------------------------------------------------ BetterDiscord plugins

    private static readonly Regex BdHeaderRx = new(@"/\*@cc_on\s+@if\s*\(@_jscript\)(?<wsh>.*?)@else@\*/",
        RegexOptions.Singleline | RegexOptions.CultureInvariant | RegexOptions.Compiled);

    /// <summary>
    /// A BetterDiscord plugin in BetterDiscord's plugins folder. Nearly every plugin starts with the same
    /// conditional-compilation block: if someone double-clicks the .js file, Windows Script Host runs that block,
    /// which offers to copy the plugin into the plugins folder and then quits. Returns the text without that block
    /// (so the rest of the plugin is still checked), or null when this is not such a plugin.
    /// </summary>
    public static string? BetterDiscordPluginBody(string? path, string text)
    {
        if (path is null || !path.EndsWith(".plugin.js", StringComparison.OrdinalIgnoreCase)) return null;
        if (!path.Contains(@"\BetterDiscord\plugins\", StringComparison.OrdinalIgnoreCase)) return null;
        var head = text.Length > 16 * 1024 ? text[..(16 * 1024)] : text;
        if (!head.Contains("@name", StringComparison.Ordinal)) return null;
        var m = BdHeaderRx.Match(head);
        if (!m.Success) return text.Contains("BdApi", StringComparison.Ordinal) ? text : null;
        // The installer block is a few dozen lines that only copy the file and open Explorer: anything that downloads,
        // decodes or writes to startup is not the stock block, and the plugin is checked as it is.
        var block = m.Groups["wsh"].Value;
        if (block.Length > 4000 || Regex.IsMatch(block, @"XMLHTTP|ADODB|WinHttp|RegWrite|powershell|cmd(\.exe)?\s+/c|mshta|FromBase64|\.Run\s*\(", RegexOptions.IgnoreCase))
            return null;
        return text.Remove(m.Index, m.Length);
    }

    // ------------------------------------------------------------------ files that ship with a signed app

    /// <summary>
    /// Apps whose home folder holds both signed and unsigned files, with the publishers their main program is
    /// signed by. FiveM's launcher is signed by "Rockstar Games, Inc." (checked 2026-12) while its CEF runtime and
    /// many plug-ins are unsigned.
    /// </summary>
    private static readonly (string App, string RelativeHome, string MainExe, string[] Signers)[] KnownHomes =
    {
        ("FiveM", "FiveM", "FiveM.exe", new[] { "Rockstar Games, Inc." }),
        ("RedM", "RedM", "RedM.exe", new[] { "Rockstar Games, Inc." }),
    };

    /// <summary>Folders that hold many unrelated apps or downloads: a signed program there says nothing about its neighbours.</summary>
    private static IEnumerable<string> SharedRoots()
    {
        yield return KnownLocations.UserProfile;
        yield return KnownLocations.AppData;
        yield return KnownLocations.LocalAppData;
        yield return Path.Combine(KnownLocations.LocalAppData, "Programs");
        yield return KnownLocations.Downloads;
        yield return KnownLocations.Desktop;
        yield return KnownLocations.Documents;
        yield return KnownLocations.Temp;
        yield return KnownLocations.ProgramData;
        yield return KnownLocations.ProgramFiles;
        yield return KnownLocations.ProgramFilesX86;
        yield return KnownLocations.PublicDir;
        yield return KnownLocations.WinDir;
    }

    /// <summary>Signals that hide a file or point at a sideloading/lure setup: then a signed neighbour proves nothing.</summary>
    private static readonly HashSet<SignalKind> SideloadShape = new()
    {
        SignalKind.SideloadedDll, SignalKind.Masquerade, SignalKind.LureName, SignalKind.HiddenFile, SignalKind.ArchiveTemp,
        SignalKind.DoubleExtension, SignalKind.RtlOverride, SignalKind.DisguisedExecutable, SignalKind.ExcludedFromDefender,
    };

    /// <summary>A match on known malware or a rule written for it: enough to remove a file wherever it sits.</summary>
    public static bool HasHardEvidence(IEnumerable<Signal> signals) => signals.Any(s =>
        s.Kind is SignalKind.KnownBad or SignalKind.DefenderDetection or SignalKind.BlockedCertificate or SignalKind.VulnerableDriver
        || s.Kind == SignalKind.IntelRule && s.Weight >= 30);

    /// <summary>
    /// When a file sits in the install folder of an app whose program is validly signed (the folder itself or up to
    /// two levels above, with at least 8 programs in it), returns "FiveM (signed by Rockstar Games, Inc.)". Removing
    /// such a file breaks the app (in Dec 2026, FiveM's 260 MB libcef.dll), so heuristics alone may flag it but never
    /// offer one-click removal. Never for Downloads, Temp, Desktop or other shared folders, and never when the
    /// file shows the shape of DLL sideloading or a lure.
    /// </summary>
    public static string? SignedAppHome(string path, IEnumerable<Signal> signals)
    {
        try
        {
            var list = signals.ToList();
            if (list.Any(s => SideloadShape.Contains(s.Kind)) || HasHardEvidence(list)) return null;
            var full = Path.GetFullPath(path);
            var shared = SharedRoots().Where(r => !string.IsNullOrEmpty(r)).Select(r => r.TrimEnd('\\')).ToList();
            if (KnownLocations.IsUnder(full, KnownLocations.Downloads) || KnownLocations.IsUnder(full, KnownLocations.Temp)
                || KnownLocations.IsUnder(full, KnownLocations.Desktop)) return null;

            foreach (var (app, rel, mainExe, signers) in KnownHomes)
            {
                var home = Path.Combine(KnownLocations.LocalAppData, rel);
                if (!KnownLocations.IsUnder(full, home)) continue;
                var sig = FileTrust.Check(Path.Combine(home, mainExe));
                if (sig.IsTrusted && sig.Signer is { } who && signers.Any(s => s.Equals(who, StringComparison.OrdinalIgnoreCase)))
                    return $"{app} (its launcher is signed by {who})";
                return null; // a FiveM folder whose launcher isn't Rockstar-signed gets no benefit of the doubt
            }

            var dir = Path.GetDirectoryName(full);
            for (int level = 0; level < 3 && dir is not null; level++, dir = Path.GetDirectoryName(dir))
            {
                if (shared.Any(r => r.Equals(dir.TrimEnd('\\'), StringComparison.OrdinalIgnoreCase)) || Path.GetPathRoot(dir) == dir) break;
                var programs = Directory.EnumerateFiles(dir, "*.*", new EnumerationOptions { RecurseSubdirectories = true, IgnoreInaccessible = true, MaxRecursionDepth = 4 })
                    .Where(f => f.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) || f.EndsWith(".dll", StringComparison.OrdinalIgnoreCase))
                    .Take(400).ToList();
                if (programs.Count < 8) continue;
                foreach (var exe in Directory.EnumerateFiles(dir, "*.exe").Take(25))
                {
                    if (exe.Equals(full, StringComparison.OrdinalIgnoreCase)) continue;
                    var sig = FileTrust.Check(exe);
                    if (sig.IsTrusted && !sig.ViaCatalog)
                        return $"{Path.GetFileNameWithoutExtension(exe)} (signed by {sig.Signer ?? "its publisher"})";
                }
            }
        }
        catch { }
        return null;
    }
}
