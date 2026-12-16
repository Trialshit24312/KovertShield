using System.Reflection.PortableExecutable;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;

namespace KovertShield.Core.Security;

public enum IndicatorGroup { Keyboard, Injection, Stealer, Exfil, DefenderTamper, Ransom, AntiAnalysis, Download, Persistence }

/// <summary>Byte/string indicators used for static heuristics on unsigned executables and scripts.</summary>
public static class IndicatorCatalog
{
    /// <summary>The indicator strings live in Kovert Intel (intel/indicators.yaml), not in this binary.</summary>
    public static (string Text, IndicatorGroup Group)[] All => _all ??= Load();
    private static (string Text, IndicatorGroup Group)[]? _all;
    private static (byte[] Ascii, byte[] Utf16, IndicatorGroup Group, string Text)[]? _patterns;

    public static void Reload()
    {
        _all = null;
        _patterns = null;
    }

    private static (string, IndicatorGroup)[] Load() =>
        KovertIntel.LoadIndicators()
            .Select(x => (x.Text, Enum.TryParse<IndicatorGroup>(x.Group, out var g) ? g : (IndicatorGroup?)null))
            .Where(x => x.Item2 is not null)
            .Select(x => (x.Text, x.Item2!.Value))
            .ToArray();

    public static readonly Dictionary<IndicatorGroup, string> Describe = new()
    {
        [IndicatorGroup.Keyboard] = "Can capture keystrokes (keylogger APIs)",
        [IndicatorGroup.Injection] = "Can inject code into other processes",
        [IndicatorGroup.Stealer] = "References browser passwords, Discord tokens, or crypto wallets",
        [IndicatorGroup.Exfil] = "Contains data-exfiltration endpoints (Discord webhook / Telegram bot / paste sites)",
        [IndicatorGroup.DefenderTamper] = "Tries to change Microsoft Defender settings",
        [IndicatorGroup.Ransom] = "Contains ransomware-style commands (deleting backups/shadow copies)",
        [IndicatorGroup.AntiAnalysis] = "Checks for virtual machines / sandboxes (evasion)",
        [IndicatorGroup.Download] = "Downloads files from the internet",
        [IndicatorGroup.Persistence] = "Sets itself to start automatically",
    };

    private static (byte[] Ascii, byte[] Utf16, IndicatorGroup Group, string Text)[] Patterns =>
        _patterns ??= All.Select(a => (Encoding.ASCII.GetBytes(a.Text), Encoding.Unicode.GetBytes(a.Text), a.Group, a.Text)).ToArray();

    public static Dictionary<IndicatorGroup, List<string>> Match(ReadOnlySpan<byte> data)
    {
        using var _ = Scanning.ScanProfile.Time(Scanning.ScanProfile.Stage.Indicators);
        var hits = new Dictionary<IndicatorGroup, List<string>>();
        foreach (var p in Patterns)
        {
            if (data.IndexOf(p.Ascii) >= 0 || data.IndexOf(p.Utf16) >= 0)
            {
                if (!hits.TryGetValue(p.Group, out var l)) hits[p.Group] = l = new();
                l.Add(p.Text);
            }
        }
        return hits;
    }

    public static Dictionary<IndicatorGroup, List<string>> MatchText(string text)
    {
        using var _ = Scanning.ScanProfile.Time(Scanning.ScanProfile.Stage.Indicators);
        var hits = new Dictionary<IndicatorGroup, List<string>>();
        foreach (var (t, g) in All)
        {
            if (text.Contains(t, StringComparison.OrdinalIgnoreCase))
            {
                if (!hits.TryGetValue(g, out var l)) hits[g] = l = new();
                l.Add(t);
            }
        }
        return hits;
    }
}

public sealed class PeReport
{
    public bool IsPe { get; set; }
    public bool IsDll { get; set; }
    public bool IsDotNet { get; set; }
    public double MaxEntropy { get; set; }
    public List<string> PackerHints { get; } = new();
    /// <summary>Script-to-exe packager (PyInstaller, AutoIt, pkg…) if the program is really a bundled script.</summary>
    public string? Packager { get; set; }
    public Dictionary<IndicatorGroup, List<string>> Indicators { get; set; } = new();
    /// <summary>The bytes that were read (first few MB) so rule engines can reuse them.</summary>
    public byte[]? Data { get; set; }
    /// <summary><see cref="Data"/> holds the whole file (it was no bigger than the read limit).</summary>
    public bool DataIsWholeFile { get; set; }
}

public static class PeAnalyzer
{
    private static readonly string[] PackerSections = { "UPX0", "UPX1", ".aspack", ".adata", ".vmp0", ".vmp1", ".themida", ".enigma1", ".MPRESS1", ".petite", "PEC2", ".nsp0", ".packed" };

    public static bool HasMzHeader(string path)
    {
        try
        {
            using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            return fs.ReadByte() == 'M' && fs.ReadByte() == 'Z';
        }
        catch { return false; }
    }

    /// <summary>How much of a program <see cref="Analyze"/> reads from the start and the end; the middle is read in chunks.</summary>
    public const int HeadBytes = 8 * 1024 * 1024, TailBytes = 4 * 1024 * 1024;

    public static PeReport Analyze(string path, int maxBytes = HeadBytes)
    {
        var report = new PeReport();
        byte[] data;
        bool whole;
        try
        {
            using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            var len = (int)Math.Min(fs.Length, maxBytes);
            const int tail = TailBytes;
            // Bundled scripts (PyInstaller, pkg) keep their table of contents at the END of the file — read that too.
            var extra = fs.Length > maxBytes ? (int)Math.Min(tail, fs.Length - maxBytes) : 0;
            data = new byte[len + extra];
            whole = len == fs.Length;
            fs.ReadExactly(data, 0, len);
            if (extra > 0)
            {
                fs.Seek(-extra, SeekOrigin.End);
                fs.ReadExactly(data, len, extra);
            }
        }
        catch { return report; }

        try
        {
            using var pe = new PEReader(new MemoryStream(data, false));
            var h = pe.PEHeaders;
            report.IsPe = true;
            report.IsDll = h.IsDll;
            report.IsDotNet = h.CorHeader is not null;
            foreach (var s in h.SectionHeaders)
            {
                if (PackerSections.Any(p => s.Name.StartsWith(p, StringComparison.OrdinalIgnoreCase)))
                    report.PackerHints.Add($"section {s.Name}");
                long off = s.PointerToRawData, size = s.SizeOfRawData;
                // Icons, images and compressed assets in the resource section are high-entropy in every installer and
                // game, and relocations say nothing about code: only code and data sections can show a packer.
                if (IsResourceLike(s.Name)) continue;
                if (size > 4096 && off >= 0 && off + size <= data.Length)
                    report.MaxEntropy = Math.Max(report.MaxEntropy, Entropy(data.AsSpan((int)off, (int)size)));
            }
        }
        catch (BadImageFormatException) { }
        catch (InvalidOperationException) { }

        report.Packager = DetectPackager(data);
        report.Indicators = IndicatorCatalog.Match(data);
        report.Data = data;
        report.DataIsWholeFile = whole;
        return report;
    }

    /// <summary>
    /// Whether a whole program has raw-data (RT_RCDATA) resources, where script-to-exe compilers keep the script:
    /// true or false, or null when the resource table can't be read.
    /// </summary>
    public static bool? HasRawDataResources(byte[] data)
    {
        try
        {
            using var pe = new PEReader(new MemoryStream(data, false));
            var dir = pe.PEHeaders.PEHeader?.ResourceTableDirectory;
            if (dir is not { } d) return null;
            if (d.Size == 0 || d.RelativeVirtualAddress == 0) return false;
            if (!pe.PEHeaders.TryGetDirectoryOffset(d, out var offset) || offset < 0 || offset + 16 > data.Length) return null;
            int named = System.Buffers.Binary.BinaryPrimitives.ReadUInt16LittleEndian(data.AsSpan(offset + 12));
            int ids = System.Buffers.Binary.BinaryPrimitives.ReadUInt16LittleEndian(data.AsSpan(offset + 14));
            for (int i = 0; i < named + ids; i++)
            {
                var at = offset + 16 + i * 8;
                if (at + 8 > data.Length) return null;
                var name = System.Buffers.Binary.BinaryPrimitives.ReadUInt32LittleEndian(data.AsSpan(at));
                if ((name & 0x80000000) == 0 && name == 10) return true; // RT_RCDATA
            }
            return false;
        }
        catch (Exception ex) when (ex is BadImageFormatException or InvalidOperationException or ArgumentOutOfRangeException) { return null; }
    }

    internal static bool IsResourceLike(string sectionName) =>
        sectionName.Equals(".rsrc", StringComparison.OrdinalIgnoreCase) || sectionName.Equals(".reloc", StringComparison.OrdinalIgnoreCase);

    private static readonly (string Name, byte[] Marker)[] Packagers =
    {
        ("PyInstaller (Python)", new byte[] { (byte)'M', (byte)'E', (byte)'I', 0x0C, 0x0B, 0x0A, 0x0B, 0x0E }),
        ("PyInstaller (Python)", "_MEIPASS"u8.ToArray()),
        ("Nuitka (Python)", "NUITKA_ONEFILE_PARENT"u8.ToArray()),
        ("cx_Freeze (Python)", "cx_Freeze"u8.ToArray()),
        ("AutoIt script", "AU3!EA06"u8.ToArray()),
        ("AutoHotkey script", ">AUTOHOTKEY SCRIPT<"u8.ToArray()),
        ("pkg (Node.js)", "pkg/prelude/bootstrap.js"u8.ToArray()),
        ("Node.js single executable", "NODE_SEA_BLOB"u8.ToArray()),
        ("Bat-to-Exe converter", "Bat To Exe Converter"u8.ToArray()),
    };

    public static string? DetectPackager(byte[] data)
    {
        foreach (var (name, marker) in Packagers)
            if (data.AsSpan().IndexOf(marker) >= 0) return name;
        return null;
    }

    public static double Entropy(ReadOnlySpan<byte> data)
    {
        Span<int> counts = stackalloc int[256];
        foreach (var b in data) counts[b]++;
        double e = 0, len = data.Length;
        foreach (var c in counts)
        {
            if (c == 0) continue;
            var p = c / len;
            e -= p * Math.Log2(p);
        }
        return e;
    }

    /// <summary>SHA-256 of a file, reusing the last result while the file is unchanged (see <see cref="Scanning.FileCache"/>).</summary>
    public static string? Sha256(string path) => Scanning.FileCache.Sha256(path, Sha256Uncached);

    public static string? Sha256Uncached(string path)
    {
        try
        {
            using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete, 1 << 16);
            return Convert.ToHexString(SHA256.HashData(fs));
        }
        catch { return null; }
    }
}

/// <summary>Parses startup/service/task command lines into executable + payload paths.</summary>
public static class CommandLine
{
    private static readonly string[] ExeExts = { ".exe", ".com", ".scr", ".bat", ".cmd", ".pif" };

    public static readonly HashSet<string> ScriptHosts = new(StringComparer.OrdinalIgnoreCase)
    {
        "rundll32.exe", "regsvr32.exe", "wscript.exe", "cscript.exe", "mshta.exe", "powershell.exe", "pwsh.exe",
        "cmd.exe", "javaw.exe", "java.exe", "msiexec.exe", "python.exe", "pythonw.exe", "node.exe", "conhost.exe",
        "luajit.exe", "lua.exe", "lua54.exe", "AutoIt3.exe", "AutoIt3_x64.exe", "AutoHotkey.exe", "AutoHotkey64.exe", "bun.exe", "deno.exe", "php.exe", "perl.exe",
    };

    /// <summary>
    /// Signed .NET Framework tools that loaders start suspended and hollow out (AgentTesla, Snake, XWorm, Lumma…).
    /// Legit use always passes arguments; a hollowed copy is usually started bare.
    /// </summary>
    public static readonly HashSet<string> HollowingHosts = new(StringComparer.OrdinalIgnoreCase)
    {
        "RegAsm.exe", "RegSvcs.exe", "MSBuild.exe", "InstallUtil.exe", "AppLaunch.exe", "aspnet_compiler.exe", "aspnet_regbrowsers.exe",
        "aspnet_wp.exe", "vbc.exe", "jsc.exe", "CasPol.exe", "AddInProcess.exe", "AddInProcess32.exe", "ilasm.exe", "aspnet_state.exe",
        "ComSvcConfig.exe", "DataSvcUtil.exe", "EdmGen.exe", "Microsoft.Workflow.Compiler.exe", "MSBuildTaskHost.exe",
    };

    public static bool IsDotNetFrameworkTool(string? path) =>
        path is not null && HollowingHosts.Contains(Path.GetFileName(path))
        && path.Contains(@"\Microsoft.NET\Framework", StringComparison.OrdinalIgnoreCase);

    /// <summary>True when a command line is just the program itself, with no arguments.</summary>
    public static bool HasNoArguments(string? cmd, string? image)
    {
        if (string.IsNullOrWhiteSpace(cmd)) return true;
        var c = cmd.Trim();
        if (c.StartsWith('"')) { var end = c.IndexOf('"', 1); c = end < 0 ? "" : c[(end + 1)..]; }
        else
        {
            var name = image is null ? "" : Path.GetFileName(image);
            var idx = name.Length > 0 ? c.IndexOf(name, StringComparison.OrdinalIgnoreCase) : -1;
            c = idx >= 0 ? c[(idx + name.Length)..] : (c.Contains(' ') ? c[c.IndexOf(' ')..] : "");
        }
        return c.Trim().Length == 0;
    }

    /// <summary>Script interpreters modern loaders bring along (portable Python, Node, LuaJIT, Java, AutoIt…).</summary>
    public static readonly HashSet<string> Interpreters = new(StringComparer.OrdinalIgnoreCase)
    {
        "python.exe", "pythonw.exe", "node.exe", "luajit.exe", "lua.exe", "lua54.exe", "java.exe", "javaw.exe", "AutoIt3.exe", "AutoIt3_x64.exe",
        "AutoHotkey.exe", "AutoHotkey64.exe", "bun.exe", "deno.exe", "php.exe", "perl.exe",
    };

    private static readonly Regex PayloadRx = new(
        @"""(?<p>[^""]+?\.(dll|ocx|cpl|vbs|vbe|js|mjs|cjs|jse|wsf|hta|ps1|bat|cmd|exe|jar|py|pyw|lua|au3|a3x|ahk|txt|scr))""|(?<p>[A-Za-z]:\\[^\s,""]+?\.(dll|ocx|cpl|vbs|vbe|js|mjs|cjs|jse|wsf|hta|ps1|bat|cmd|exe|jar|py|pyw|lua|au3|a3x|ahk|txt|scr))\b",
        RegexOptions.IgnoreCase | RegexOptions.Compiled);

    public static (string? Exe, string? Payload) Parse(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw)) return (null, null);
        var cmd = Environment.ExpandEnvironmentVariables(raw.Trim());
        string exe, rest;
        if (cmd.StartsWith('"'))
        {
            var end = cmd.IndexOf('"', 1);
            exe = end < 0 ? cmd.Trim('"') : cmd[1..end];
            rest = end < 0 ? "" : cmd[(end + 1)..];
        }
        else
        {
            int best = -1, bestLen = 0;
            foreach (var ext in ExeExts)
            {
                var idx = cmd.IndexOf(ext, StringComparison.OrdinalIgnoreCase);
                while (idx >= 0)
                {
                    var after = idx + ext.Length;
                    if (after == cmd.Length || cmd[after] == ' ' || cmd[after] == ',')
                    {
                        if (best < 0 || idx < best) { best = idx; bestLen = ext.Length; }
                        break;
                    }
                    idx = cmd.IndexOf(ext, after, StringComparison.OrdinalIgnoreCase);
                }
            }
            if (best >= 0)
            {
                exe = cmd[..(best + bestLen)];
                rest = cmd[(best + bestLen)..];
            }
            else
            {
                var sp = cmd.IndexOf(' ');
                exe = sp < 0 ? cmd : cmd[..sp];
                rest = sp < 0 ? "" : cmd[sp..];
            }
        }

        var resolved = ResolvePath(exe);
        string? payload = null;
        if (resolved is not null && ScriptHosts.Contains(Path.GetFileName(resolved)))
        {
            foreach (Match m in PayloadRx.Matches(rest))
            {
                var p = ResolvePath(m.Groups["p"].Value);
                if (p is null) continue;
                payload = p;
                if (File.Exists(p)) break;
            }
        }
        return (resolved, payload);
    }

    public static string? ResolvePath(string? p)
    {
        if (string.IsNullOrWhiteSpace(p)) return null;
        p = Environment.ExpandEnvironmentVariables(p.Trim().Trim('"'));
        var win = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        if (p.StartsWith(@"\??\")) p = p[4..];
        if (p.StartsWith(@"\SystemRoot\", StringComparison.OrdinalIgnoreCase)) p = Path.Combine(win, p[12..]);
        else if (p.StartsWith(@"SystemRoot\", StringComparison.OrdinalIgnoreCase)) p = Path.Combine(win, p[11..]);
        else if (p.StartsWith(@"system32\", StringComparison.OrdinalIgnoreCase)) p = Path.Combine(win, p);
        try
        {
            if (!Path.IsPathRooted(p))
            {
                foreach (var dir in new[] { Environment.SystemDirectory, win, Path.Combine(win, "SysWOW64") })
                {
                    var c = Path.Combine(dir, p);
                    if (File.Exists(c)) return c;
                    if (File.Exists(c + ".exe")) return c + ".exe";
                }
                return p;
            }
            return Path.GetFullPath(p);
        }
        catch { return p; }
    }

    public static readonly (Regex Rx, string Reason)[] SuspiciousPatterns =
    {
        (new(@"\s-e(nc|ncodedcommand|c)?\s+[A-Za-z0-9+/=]{24,}", RegexOptions.IgnoreCase), "Runs Base64-encoded (hidden) PowerShell"),
        (new(@"-w(in(dowstyle)?)?\s+h(idden)?\b", RegexOptions.IgnoreCase), "Runs PowerShell in a hidden window"),
        (new(@"\b(iex|invoke-expression)\b", RegexOptions.IgnoreCase), "Executes code built or downloaded at runtime (IEX)"),
        (new(@"downloadstring|downloadfile|invoke-webrequest|\biwr\b|start-bitstransfer|net\.webclient|invoke-restmethod", RegexOptions.IgnoreCase), "Downloads content from the internet"),
        (new(@"mshta(\.exe)?\s+[""']?(https?:|javascript:|vbscript:)", RegexOptions.IgnoreCase), "mshta running a remote or inline script"),
        (new(@"regsvr32(\.exe)?[^\n]*/i:\s*https?:", RegexOptions.IgnoreCase), "regsvr32 loading a remote scriptlet"),
        (new(@"rundll32(\.exe)?[^\n]*javascript:", RegexOptions.IgnoreCase), "rundll32 executing inline JavaScript"),
        (new(@"certutil(\.exe)?[^\n]*-urlcache", RegexOptions.IgnoreCase), "certutil abused as a downloader"),
        (new(@"bitsadmin(\.exe)?[^\n]*/transfer", RegexOptions.IgnoreCase), "bitsadmin abused as a downloader"),
        (new(@"frombase64string", RegexOptions.IgnoreCase), "Decodes a Base64 payload"),
        (new(@"add-mppreference|set-mppreference[^\n]*disable", RegexOptions.IgnoreCase), "Changes Microsoft Defender settings"),
        (new(@"vssadmin(\.exe)?\s+delete\s+shadows|shadowcopy\s+delete", RegexOptions.IgnoreCase), "Deletes shadow copies (ransomware behaviour)"),
        (new(@"GetAsyncKeyState|SetWindowsHookEx", RegexOptions.IgnoreCase), "Script captures keystrokes"),
        (new(@"bcdedit(\.exe)?[^\n]*(recoveryenabled\s+no|bootstatuspolicy\s+ignoreallfailures)", RegexOptions.IgnoreCase), "Disables Windows recovery (ransomware behaviour)"),
        (new(@"wbadmin(\.exe)?\s+delete\s+(catalog|systemstatebackup|backup)", RegexOptions.IgnoreCase), "Deletes Windows backups (ransomware behaviour)"),
        // ClickFix / FileFix / CrashFix family (commands the victim is tricked into pasting)
        (new(@"\bfinger(\.exe)?\s+\S+@\S+", RegexOptions.IgnoreCase), "Uses finger.exe to pull commands from a server (CrashFix/ClickFix)"),
        (new(@"conhost(\.exe)?\s+--headless", RegexOptions.IgnoreCase), "Runs a hidden console (conhost --headless)"),
        (new(@"\b(curl|wget|iwr|irm|invoke-webrequest|invoke-restmethod)\b[^\n|]{0,300}\|\s*(iex|invoke-expression|powershell|pwsh|cmd|bash|sh)\b", RegexOptions.IgnoreCase), "Downloads a script and runs it straight away"),
        (new(@"msiexec(\.exe)?[^\n]*/(i|package)\s+[""']?https?:", RegexOptions.IgnoreCase), "Installs an MSI straight from the internet"),
        (new(@"\S\s+#\s*[^\n]{0,16}(i\s*a?'?m\s+not\s+a\s+robot|captcha|verif(y|ication)|human|cloudflare|ray\s*id)", RegexOptions.IgnoreCase), "Hides the command behind a fake \"verification\" comment (ClickFix)"),
        (new(@"@ssl\\|davwwwroot", RegexOptions.IgnoreCase), "Runs a file from a remote WebDAV share"),
    };

    public static List<string> Suspicious(string? text)
    {
        var list = new List<string>();
        if (string.IsNullOrWhiteSpace(text)) return list;
        foreach (var (rx, reason) in SuspiciousPatterns)
            if (rx.IsMatch(text)) list.Add(reason);
        return list;
    }
}

public static class KnownLocations
{
    public static readonly string WinDir = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
    public static readonly string System32 = Environment.SystemDirectory;
    public static readonly string SysWow64 = Path.Combine(WinDir, "SysWOW64");
    // The user's own folders follow UserContext (the Kovert Service working for a signed-in user); otherwise the real
    // current user's. Machine-wide folders below are fixed.
    private static readonly string OwnUserProfile = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
    private static readonly string OwnAppData = Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData);
    private static readonly string OwnLocalAppData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
    private static readonly string OwnDesktop = Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory);
    private static readonly string OwnDocuments = Environment.GetFolderPath(Environment.SpecialFolder.MyDocuments);
    private static readonly string OwnTemp = Path.GetTempPath().TrimEnd('\\');
    private static readonly string OwnStartup = Environment.GetFolderPath(Environment.SpecialFolder.Startup);

    public static string UserProfile => UserContext.Current?.Root ?? OwnUserProfile;
    public static string AppData => UserContext.Current?.AppData ?? OwnAppData;
    public static string LocalAppData => UserContext.Current?.LocalAppData ?? OwnLocalAppData;
    public static readonly string ProgramData = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
    public static string Desktop => UserContext.Current?.Desktop ?? OwnDesktop;
    public static string Documents => UserContext.Current?.Documents ?? OwnDocuments;
    public static string Downloads => UserContext.Current?.Downloads ?? Path.Combine(OwnUserProfile, "Downloads");
    public static string Temp => UserContext.Current is { } u ? Path.Combine(u.LocalAppData, "Temp") : OwnTemp;
    public static readonly string PublicDir = Environment.GetEnvironmentVariable("PUBLIC") ?? @"C:\Users\Public";
    public static readonly string ProgramFiles = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
    public static readonly string ProgramFilesX86 = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86);
    public static string UserStartup => UserContext.Current?.Startup ?? OwnStartup;
    public static readonly string CommonStartup = Environment.GetFolderPath(Environment.SpecialFolder.CommonStartup);

    /// <summary>System binaries and the only folders they legitimately run from.</summary>
    private static readonly Dictionary<string, string[]> SystemBinaries = new(StringComparer.OrdinalIgnoreCase)
    {
        ["svchost.exe"] = new[] { System32, SysWow64 }, ["lsass.exe"] = new[] { System32 },
        ["csrss.exe"] = new[] { System32 }, ["winlogon.exe"] = new[] { System32 },
        ["services.exe"] = new[] { System32 }, ["smss.exe"] = new[] { System32 },
        ["wininit.exe"] = new[] { System32 }, ["spoolsv.exe"] = new[] { System32 },
        ["taskhostw.exe"] = new[] { System32 }, ["dllhost.exe"] = new[] { System32, SysWow64 },
        ["conhost.exe"] = new[] { System32 }, ["rundll32.exe"] = new[] { System32, SysWow64 },
        ["RuntimeBroker.exe"] = new[] { System32 }, ["sihost.exe"] = new[] { System32 },
        ["ctfmon.exe"] = new[] { System32, SysWow64 }, ["dwm.exe"] = new[] { System32 },
        ["lsaiso.exe"] = new[] { System32 }, ["fontdrvhost.exe"] = new[] { System32 },
        ["audiodg.exe"] = new[] { System32 }, ["WmiPrvSE.exe"] = new[] { Path.Combine(System32, "wbem"), Path.Combine(SysWow64, "wbem") },
        ["explorer.exe"] = new[] { WinDir, SysWow64 }, ["regsvr32.exe"] = new[] { System32, SysWow64 },
        ["cmd.exe"] = new[] { System32, SysWow64 }, ["mshta.exe"] = new[] { System32, SysWow64 },
        ["wscript.exe"] = new[] { System32, SysWow64 }, ["cscript.exe"] = new[] { System32, SysWow64 },
        ["SearchIndexer.exe"] = new[] { System32 }, ["taskmgr.exe"] = new[] { System32, SysWow64 },
    };

    public static bool IsUnder(string path, string dir) =>
        !string.IsNullOrEmpty(dir) &&
        path.StartsWith(dir.TrimEnd('\\') + "\\", StringComparison.OrdinalIgnoreCase);

    public static bool IsUserWritable(string path)
    {
        if (string.IsNullOrEmpty(path)) return false;
        if (path.Contains(@"\AppData\", StringComparison.OrdinalIgnoreCase)) return true;
        if (path.Contains(@"\Temp\", StringComparison.OrdinalIgnoreCase)) return true;
        if (path.Contains(@"\$Recycle.Bin\", StringComparison.OrdinalIgnoreCase)) return true;
        if (IsUnder(path, PublicDir) || IsUnder(path, Downloads) || IsUnder(path, Desktop) || IsUnder(path, Documents)) return true;
        if (IsUnder(path, @"C:\PerfLogs")) return true;
        if (IsUnder(path, ProgramData) && !IsUnder(path, Path.Combine(ProgramData, "Microsoft"))
            && !IsUnder(path, Path.Combine(ProgramData, "Package Cache")))
            return DirGrantsUsersWrite(Path.GetDirectoryName(path) ?? ProgramData);
        return false;
    }

    private static readonly string[] AdminOwners = { "S-1-5-32-544", "S-1-5-18", "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464" }; // Administrators, SYSTEM, TrustedInstaller

    /// <summary>
    /// True for a file under ProgramData (outside the user profile) owned by Administrators, SYSTEM or TrustedInstaller:
    /// an elevated installer made it, so it wasn't dropped by something running as an ordinary user.
    /// </summary>
    public static bool InstalledByAdmin(string path)
    {
        if (!IsUnder(path, ProgramData)) return false;
        try
        {
            var owner = new FileInfo(path).GetAccessControl().GetOwner(typeof(System.Security.Principal.SecurityIdentifier))?.Value;
            return owner is not null && AdminOwners.Contains(owner);
        }
        catch { return false; }
    }

    private static readonly System.Collections.Concurrent.ConcurrentDictionary<string, bool> AclCache = new(StringComparer.OrdinalIgnoreCase);
    private static readonly string[] EveryoneSids = { "S-1-5-32-545", "S-1-5-11", "S-1-1-0", "S-1-5-4" }; // Users, Authenticated Users, Everyone, Interactive

    /// <summary>ProgramData folders created by installers are admin-only; only folders ordinary users can write to count.</summary>
    private static bool DirGrantsUsersWrite(string dir) => AclCache.GetOrAdd(dir, d =>
    {
        try
        {
            var acl = new DirectoryInfo(d).GetAccessControl();
            const System.Security.AccessControl.FileSystemRights write =
                System.Security.AccessControl.FileSystemRights.WriteData | System.Security.AccessControl.FileSystemRights.CreateFiles;
            foreach (System.Security.AccessControl.FileSystemAccessRule rule in acl.GetAccessRules(true, true, typeof(System.Security.Principal.SecurityIdentifier)))
            {
                if (rule.AccessControlType != System.Security.AccessControl.AccessControlType.Allow) continue;
                if (!EveryoneSids.Contains(rule.IdentityReference.Value)) continue;
                if ((rule.FileSystemRights & write) != 0 && (rule.PropagationFlags & System.Security.AccessControl.PropagationFlags.InheritOnly) == 0)
                    return true;
            }
            return false;
        }
        catch { return true; }
    });

    public static bool IsWindowsDir(string path) => IsUnder(path, WinDir);

    /// <summary>Admin-only install locations. Malware rarely lives here without admin rights, so scores are damped.</summary>
    public static bool IsProtectedInstallDir(string path) =>
        !IsUserWritable(path) &&
        (IsUnder(path, ProgramFiles) || IsUnder(path, ProgramFilesX86) || IsWindowsDir(path));

    /// <summary>Kovert Shield's own files (its exe contains every indicator string it searches for).</summary>
    public static bool IsSelf(string path)
    {
        var self = Environment.ProcessPath;
        return (self is not null && string.Equals(path, self, StringComparison.OrdinalIgnoreCase)) ||
               (IsUnder(path, AppPaths.Root) && !IsUnder(path, Scanning.ArchiveInspector.ScanFolder)); // archive contents are judged normally
    }

    /// <summary>A system binary name running/stored outside its real folder.</summary>
    private static readonly string[] ComponentStores =
    {
        @"WinSxS\", @"servicing\", @"assembly\NativeImages_", @"assembly\GAC", @"Microsoft.NET\assembly\",
    };

    /// <summary>
    /// Windows' own component stores: side-by-side copies and update deltas of system files (WinSxS, including the
    /// \r\ and \f\ delta files that aren't runnable programs), and the .NET native-image and assembly caches that
    /// Windows generates (unsigned by design, and full of PowerShell's own AMSI and keyboard API names).
    /// Only TrustedInstaller and Windows' optimisation service write there.
    /// </summary>
    public static bool IsWindowsComponentStore(string path)
    {
        if (!IsUnder(path, WinDir)) return false;
        var rest = path[(WinDir.TrimEnd('\\').Length + 1)..];
        return ComponentStores.Any(s => rest.StartsWith(s, StringComparison.OrdinalIgnoreCase));
    }

    public static string? MasqueradeOf(string path)
    {
        var name = Path.GetFileName(path);
        var dir = Path.GetDirectoryName(path) ?? "";
        if (SystemBinaries.TryGetValue(name, out var allowed))
        {
            return allowed.Any(a => string.Equals(dir.TrimEnd('\\'), a.TrimEnd('\\'), StringComparison.OrdinalIgnoreCase))
                ? null
                : $"Named like the Windows file {name} but located in {dir}";
        }
        // Look-alike names (svch0st.exe, scvhost.exe, lsas.exe...) only matter where malware can drop files.
        if (!name.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) || !IsUserWritable(path)) return null;
        foreach (var sys in SystemBinaries.Keys)
        {
            if (sys.Length < 8 || string.Equals(sys, name, StringComparison.OrdinalIgnoreCase)) continue;
            if (Levenshtein(name.ToLowerInvariant(), sys.ToLowerInvariant()) == 1)
                return $"Name \"{name}\" imitates the Windows file {sys}";
        }
        return null;
    }

    private static int Levenshtein(string a, string b)
    {
        var d = new int[a.Length + 1, b.Length + 1];
        for (int i = 0; i <= a.Length; i++) d[i, 0] = i;
        for (int j = 0; j <= b.Length; j++) d[0, j] = j;
        for (int i = 1; i <= a.Length; i++)
            for (int j = 1; j <= b.Length; j++)
                d[i, j] = Math.Min(Math.Min(d[i - 1, j] + 1, d[i, j - 1] + 1), d[i - 1, j - 1] + (a[i - 1] == b[j - 1] ? 0 : 1));
        return d[a.Length, b.Length];
    }
}

/// <summary>Known-bad SHA-256 hashes: built-in test hashes + MalwareBazaar feed + user lists.</summary>
public static class ThreatIntel
{
    // EICAR antivirus test file — lets users safely verify detection works.
    private const string Eicar = "275A021BBFB6489E54D471899F7DB9D1663FC695EC2FE2A2C4538AABF651FD0F";
    private static HashSet<string> _bad = new(StringComparer.OrdinalIgnoreCase) { Eicar };
    private static readonly Regex HashRx = new("^[A-Fa-f0-9]{64}$", RegexOptions.Compiled);

    public static int Count => _bad.Count + BigIntel.HashCount;
    public static DateTime? LastUpdated { get; private set; }

    public static void Load()
    {
        var set = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { Eicar };
        try
        {
            var files = (Directory.Exists(AppPaths.Intel) ? Directory.EnumerateFiles(AppPaths.Intel, "*.txt") : Enumerable.Empty<string>())
                .Concat(KovertIntel.HashFeedFiles());
                foreach (var f in files)
                {
                    foreach (var line in File.ReadLines(f))
                    {
                        var t = line.Trim();
                        if (HashRx.IsMatch(t)) set.Add(t);
                    }
                    var w = File.GetLastWriteTime(f);
                    if (LastUpdated is null || w > LastUpdated) LastUpdated = w;
                }
        }
        catch (Exception ex) { Log.Warn("Threat intel load failed: " + ex.Message); }
        _bad = set;
    }

    public static bool IsKnownBad(string? sha256) => !_noHashLookups && sha256 is not null && (_bad.Contains(sha256) || BigIntel.KnownBadHash(sha256));

    [ThreadStatic] private static bool _noHashLookups;

    /// <summary>Runs <paramref name="work"/> on this thread as if the hash lists were empty (detection benchmark: how new malware fares).</summary>
    internal static void WithoutHashLookups(Action work)
    {
        var was = _noHashLookups;
        _noHashLookups = true;
        try { work(); }
        finally { _noHashLookups = was; }
    }

    /// <summary>Hash feeds now come from the Kovert Intel vault (built daily from abuse.ch by the repo's workflow).</summary>
    public static async Task<int> UpdateAsync(CancellationToken ct)
    {
        var (ok, msg) = await KovertIntel.UpdateAsync(ct);
        (ok ? (Action<string>)Log.Info : Log.Warn)(msg);
        return Count;
    }
}
