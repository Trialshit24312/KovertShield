using System.Net;
using System.Runtime.InteropServices;

namespace KovertShield.Core.Security;

// Large public threat datasets, refreshed daily by the Kovert Intel workflow (tools/intel_build.py) and shipped
// gzip-compressed inside the app. Each set is parsed the first time something asks for it.

public sealed record DriverIntelEntry(string Sha256, bool Malicious, string Name, string Product, string Id);

/// <summary>LOLDrivers: malicious drivers, and legitimate drivers with holes attackers use to get kernel access (BYOVD).</summary>
public static class DriverIntel
{
    private sealed class DataFile { public List<Row> Drivers { get; set; } = new(); }
    private sealed class Row { public string H { get; set; } = ""; public bool M { get; set; } public string N { get; set; } = ""; public string P { get; set; } = ""; public string Id { get; set; } = ""; }

    private static Lazy<Dictionary<string, DriverIntelEntry>> _map = new(Load);
    private static readonly List<DriverIntelEntry> Extra = new();
    public static void Reset() => _map = new(Load);
    internal static void AddForTest(DriverIntelEntry e) { lock (Extra) Extra.Add(e); Reset(); }
    internal static void ClearForTest() { lock (Extra) Extra.Clear(); Reset(); }
    public static int Count => _map.Value.Count;
    public static int MaliciousCount => _map.Value.Values.Count(v => v.Malicious);
    public static DriverIntelEntry? Lookup(string? sha256) => sha256 is null ? null : _map.Value.GetValueOrDefault(sha256);

    private static Dictionary<string, DriverIntelEntry> Load()
    {
        var map = new Dictionary<string, DriverIntelEntry>(StringComparer.OrdinalIgnoreCase);
        foreach (var r in KovertIntel.LoadJson<DataFile>("drivers.json")?.Drivers ?? new())
            if (r.H.Length == 64) map[r.H] = new DriverIntelEntry(r.H, r.M, r.N, r.P, r.Id);
        lock (Extra) foreach (var e in Extra) map[e.Sha256] = e;
        return map;
    }
}

public sealed record BadExtension(string Id, string Name, string Threat, bool Confirmed);

/// <summary>chrome-mal-ids: browser extensions confirmed or reported as malicious (adware, data theft, hijackers).</summary>
public static class ExtensionIntel
{
    private sealed class DataFile { public List<Row> Extensions { get; set; } = new(); }
    private sealed class Row { public string Id { get; set; } = ""; public string N { get; set; } = ""; public string T { get; set; } = ""; public bool C { get; set; } }

    private static Lazy<Dictionary<string, BadExtension>> _map = new(Load);
    public static void Reset() => _map = new(Load);
    public static int Count => _map.Value.Count;
    public static BadExtension? Lookup(string id) => _map.Value.GetValueOrDefault(id);

    private static Dictionary<string, BadExtension> Load()
    {
        var map = new Dictionary<string, BadExtension>(StringComparer.OrdinalIgnoreCase);
        foreach (var r in KovertIntel.LoadJson<DataFile>("extensions.json")?.Extensions ?? new())
            if (r.Id.Length == 32) map[r.Id] = new BadExtension(r.Id, r.N, r.T, r.C);
        return map;
    }

    /// <summary>"adware,data-theft" → "adware, data theft".</summary>
    public static string Describe(string threat) =>
        string.IsNullOrWhiteSpace(threat) || threat == "unknown" ? "malicious" : threat.Replace(",", ", ").Replace('-', ' ');
}

/// <param name="Seen">When the source last confirmed it (UTC date); null for entries without one.</param>
public sealed record C2Server(string Ip, int Port, string Family, string Source, DateTime? Seen = null)
{
    /// <summary>Not confirmed for longer than <see cref="IntelSources.IndicatorLifetime"/>: the address may belong to someone else now.</summary>
    public bool Expired => Seen is { } s && DateTime.UtcNow - s > IntelSources.IndicatorLifetime;
}

/// <summary>Botnet command-and-control servers (abuse.ch Feodo Tracker, ThreatFox), kept for 30 days after last sighting.</summary>
public static class NetworkIntel
{
    private sealed class DataFile { public List<Row> Servers { get; set; } = new(); }
    private sealed class Row { public string Ip { get; set; } = ""; public int Port { get; set; } public string F { get; set; } = ""; public string Src { get; set; } = ""; public string? Seen { get; set; } }

    private static Lazy<Dictionary<string, List<C2Server>>> _map = new(Load);
    public static void Reset() => _map = new(Load);
    public static int Count => _map.Value.Values.Sum(v => v.Count);

    /// <summary>
    /// Feodo and C2IntelFeeds list dedicated C2 machines, so any port counts; ThreatFox entries must match the port too.
    /// Expired entries (local intel older than the source's lifetime) never match: the address may have moved on.
    /// </summary>
    public static C2Server? Match(string ip, int port)
    {
        if (!_map.Value.TryGetValue(ip, out var all)) return null;
        var list = all.Where(s => !s.Expired).ToList();
        return list.FirstOrDefault(s => s.Port == port) ?? list.FirstOrDefault(s => s.Source != "threatfox");
    }

    /// <summary>Every server in the local list, expired ones included (for the Intel sources view).</summary>
    public static List<C2Server> All() => _map.Value.Values.SelectMany(v => v).ToList();

    public static string SourceName(string source) => source switch
    {
        "feodo" => "abuse.ch Feodo Tracker", "threatfox" => "abuse.ch ThreatFox", "c2intel" => "C2IntelFeeds",
        "bigintel" => "Kovert Intel's big C2 list (signature-base, abuse.ch)", _ => source,
    };

    /// <summary>Lets the self-test plant a server without touching the real list.</summary>
    internal static void AddForTest(C2Server s)
    {
        if (!_map.Value.TryGetValue(s.Ip, out var list)) _map.Value[s.Ip] = list = new();
        list.Add(s);
    }

    private static Dictionary<string, List<C2Server>> Load()
    {
        var map = new Dictionary<string, List<C2Server>>();
        foreach (var r in KovertIntel.LoadJson<DataFile>("network.json")?.Servers ?? new())
        {
            if (!IPAddress.TryParse(r.Ip, out _)) continue;
            if (!map.TryGetValue(r.Ip, out var list)) map[r.Ip] = list = new();
            DateTime? seen = DateTime.TryParse(r.Seen, null, System.Globalization.DateTimeStyles.AssumeUniversal | System.Globalization.DateTimeStyles.AdjustToUniversal, out var d) ? d : null;
            list.Add(new C2Server(r.Ip, r.Port, r.F, r.Src, seen));
        }
        return map;
    }
}

/// <summary>The PC's TCP connections with the process that owns each one (like "netstat -ano").</summary>
public static class TcpTable
{
    public sealed record Connection(string LocalIp, int LocalPort, string RemoteIp, int RemotePort, int Pid, int State)
    {
        public bool IsListening => State == 2;
        public bool IsActive => State is 3 or 4 or 5; // SYN_SENT, SYN_RCVD, ESTABLISHED
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct Row { public uint State, LocalAddr, LocalPort, RemoteAddr, RemotePort, Pid; }

    // MIB_TCP6ROW_OWNER_PID
    [StructLayout(LayoutKind.Sequential)]
    private unsafe struct Row6
    {
        public fixed byte LocalAddr[16];
        public uint LocalScope, LocalPort;
        public fixed byte RemoteAddr[16];
        public uint RemoteScope, RemotePort, State, Pid;
    }

    [DllImport("iphlpapi.dll", SetLastError = true)]
    private static extern uint GetExtendedTcpTable(IntPtr table, ref int size, bool sort, int af, int tableClass, uint reserved);

    private const int AfInet = 2, AfInet6 = 23, OwnerPidAll = 5;

    private static int Port(uint raw) => (int)(((raw & 0xFF) << 8) | ((raw >> 8) & 0xFF));

    /// <summary>IPv4 and IPv6 connections.</summary>
    public static List<Connection> Get()
    {
        var list = Read(AfInet);
        list.AddRange(Read(AfInet6));
        return list;
    }

    private static unsafe List<Connection> Read(int af)
    {
        var list = new List<Connection>();
        int size = 0;
        GetExtendedTcpTable(IntPtr.Zero, ref size, false, af, OwnerPidAll, 0);
        for (int attempt = 0; attempt < 3 && size > 0; attempt++)
        {
            size += 4096;
            var buf = Marshal.AllocHGlobal(size);
            try
            {
                var rc = GetExtendedTcpTable(buf, ref size, false, af, OwnerPidAll, 0);
                if (rc == 122) continue; // ERROR_INSUFFICIENT_BUFFER: the table grew, try again
                if (rc != 0) return list;
                var count = Marshal.ReadInt32(buf);
                if (af == AfInet)
                {
                    var rowSize = Marshal.SizeOf<Row>();
                    for (int i = 0; i < count; i++)
                    {
                        var r = Marshal.PtrToStructure<Row>(buf + 4 + i * rowSize);
                        list.Add(new Connection(new IPAddress(r.LocalAddr).ToString(), Port(r.LocalPort),
                            new IPAddress(r.RemoteAddr).ToString(), Port(r.RemotePort), (int)r.Pid, (int)r.State));
                    }
                }
                else
                {
                    var rowSize = sizeof(Row6);
                    for (int i = 0; i < count; i++)
                    {
                        var r = (Row6*)(buf + 4 + i * rowSize);
                        var local = new IPAddress(new ReadOnlySpan<byte>(r->LocalAddr, 16), r->LocalScope);
                        var remote = new IPAddress(new ReadOnlySpan<byte>(r->RemoteAddr, 16), r->RemoteScope);
                        // IPv4 addresses mapped into IPv6 (::ffff:1.2.3.4) are reported as plain IPv4 so the C2 list matches.
                        list.Add(new Connection(Text(local), Port(r->LocalPort), Text(remote), Port(r->RemotePort), (int)r->Pid, (int)r->State));
                    }
                }
                return list;
            }
            finally { Marshal.FreeHGlobal(buf); }
        }
        return list;
    }

    /// <summary>An internet address: not loopback, unspecified, private (RFC 1918, IPv6 unique-local), link-local, CGNAT or multicast.</summary>
    public static bool IsPublic(string ip)
    {
        if (!IPAddress.TryParse(ip, out var a)) return false;
        if (a.IsIPv4MappedToIPv6) a = a.MapToIPv4();
        if (IPAddress.IsLoopback(a) || a.Equals(IPAddress.Any) || a.Equals(IPAddress.IPv6Any) || a.Equals(IPAddress.IPv6None)) return false;
        if (a.AddressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6)
        {
            var b6 = a.GetAddressBytes();
            return !(a.IsIPv6LinkLocal || a.IsIPv6SiteLocal || a.IsIPv6Multicast || (b6[0] & 0xFE) == 0xFC);
        }
        var b = a.GetAddressBytes();
        return !(b[0] == 10 || b[0] == 0 || (b[0] == 172 && b[1] is >= 16 and <= 31) || (b[0] == 192 && b[1] == 168) || (b[0] == 169 && b[1] == 254)
                 || (b[0] == 100 && b[1] is >= 64 and <= 127) || b[0] >= 224);
    }

    /// <summary>Loopback or unspecified (the PC talking to itself).</summary>
    public static bool IsSelf(string ip) =>
        !IPAddress.TryParse(ip, out var a) || IPAddress.IsLoopback(a.IsIPv4MappedToIPv6 ? a.MapToIPv4() : a) || a.Equals(IPAddress.Any) || a.Equals(IPAddress.IPv6Any);

    private static string Text(IPAddress a) => a.IsIPv4MappedToIPv6 ? a.MapToIPv4().ToString() : new IPAddress(a.GetAddressBytes()).ToString();

    /// <summary>Active connections to known command-and-control servers.</summary>
    public static List<(Connection Conn, C2Server Server)> FindC2()
    {
        var hits = new List<(Connection, C2Server)>();
        foreach (var c in Get())
        {
            if (!c.IsActive) continue;
            if (NetworkIntel.Match(c.RemoteIp, c.RemotePort) is { } s) hits.Add((c, s));
            else if (BigIntel.Ip(c.RemoteIp) is { Category: 'c' } rep)
                hits.Add((c, new C2Server(c.RemoteIp, c.RemotePort, rep.Detail.Length > 0 ? rep.Detail : "malware", "bigintel")));
        }
        return hits;
    }

    /// <summary>Active connections to addresses on several threat-intelligence block lists (not confirmed C2).</summary>
    public static List<(Connection Conn, Reputation Rep)> FindListed()
    {
        var hits = new List<(Connection, Reputation)>();
        foreach (var c in Get())
            if (c.IsActive && NetworkIntel.Match(c.RemoteIp, c.RemotePort) is null && BigIntel.Ip(c.RemoteIp) is { } rep && rep.Category != 'c')
                hits.Add((c, rep));
        return hits;
    }
}

public sealed record RmmTool(string Name, string Category, IReadOnlyList<string> Files, IReadOnlyList<string> Domains);

/// <summary>Remote monitoring & management tools (LOLRMM, Apache-2.0): AnyDesk, ScreenConnect, Quick Assist and ~350 more.</summary>
/// <summary>An exact official release file of an open-source tool.</summary>
public sealed record OfficialRelease(string App, string Repo, string Tag, string File)
{
    /// <summary>Where the file is published: a GitHub repository ("owner/name") or the tool's own website.</summary>
    public string Source => Repo.Contains('/') ? "github.com/" + Repo : Repo;
}

/// <summary>
/// Official release files of popular unsigned open-source tools (Vencord Installer, yt-dlp, ExplorerPatcher…), by
/// SHA-256 from GitHub's release digests. An exact match isn't flagged by heuristics; a repacked or modified copy has a
/// different hash and is scanned like any other file.
/// </summary>
public static class ReleaseIntel
{
    private sealed class DataFile { public List<Row> Items { get; set; } = new(); }
    private sealed class Row { public string Sha256 { get; set; } = ""; public string App { get; set; } = ""; public string Repo { get; set; } = ""; public string Tag { get; set; } = ""; public string File { get; set; } = ""; }

    private static Lazy<Dictionary<string, OfficialRelease>> _map = new(Load);
    private static readonly Dictionary<string, OfficialRelease> Extra = new(StringComparer.OrdinalIgnoreCase);
    public static void Reset() => _map = new(Load);
    public static int Count => _map.Value.Count;
    public static OfficialRelease? Lookup(string? sha256) => sha256 is null ? null : _map.Value.GetValueOrDefault(sha256);
    internal static void AddForTest(string sha, OfficialRelease r) { lock (Extra) Extra[sha] = r; Reset(); }
    internal static void ClearForTest() { lock (Extra) Extra.Clear(); Reset(); }

    private static Dictionary<string, OfficialRelease> Load()
    {
        var map = new Dictionary<string, OfficialRelease>(StringComparer.OrdinalIgnoreCase);
        foreach (var r in KovertIntel.LoadJson<DataFile>("releases.json")?.Items ?? new())
            if (r.Sha256.Length == 64) map[r.Sha256] = new OfficialRelease(r.App, r.Repo, r.Tag, r.File);
        lock (Extra) foreach (var (k, v) in Extra) map[k] = v;
        return map;
    }
}

public sealed record BlockedCert(string Serial, string Subject, string Description)
{
    /// <summary>Leaked certificates also signed real software, so a match is weaker than "bought to sign malware".</summary>
    public bool Leaked => Description.Contains("leaked", StringComparison.OrdinalIgnoreCase);
    /// <summary>Who listed it: abuse.ch's Code Signing Certificate Blocklist or ReversingLabs' YARA blocklist.</summary>
    public string Source => Description.Contains("abuse.ch", StringComparison.OrdinalIgnoreCase) ? "abuse.ch" : "ReversingLabs";
}

/// <summary>
/// Code-signing certificates that were stolen, leaked or bought to sign malware (ReversingLabs YARA certificate
/// blocklist, MIT, and abuse.ch's Code Signing Certificate Blocklist, CC0). A valid signature only proves who signed a file, not that they're trustworthy.
/// </summary>
public static class CertIntel
{
    private sealed class DataFile { public List<Row> Certs { get; set; } = new(); }
    private sealed class Row { public string S { get; set; } = ""; public string N { get; set; } = ""; public string D { get; set; } = ""; }

    private static Lazy<Dictionary<string, List<BlockedCert>>> _map = new(Load);
    private static readonly List<BlockedCert> Extra = new();
    public static void Reset() => _map = new(Load);
    public static int Count => _map.Value.Values.Sum(l => l.Count);
    internal static void AddForTest(BlockedCert c) { lock (Extra) Extra.Add(c); Reset(); }
    internal static void ClearForTest() { lock (Extra) Extra.Clear(); Reset(); }

    /// <summary>Serial numbers as lower-case hex without leading zeros ("00:0A:B1" and "0ab1" are the same serial).</summary>
    public static string NormalizeSerial(string serial)
    {
        var s = new string(serial.Where(Uri.IsHexDigit).ToArray()).ToLowerInvariant().TrimStart('0');
        return s.Length == 0 ? "0" : s;
    }

    /// <summary>The blocklist entry for a signer certificate: same serial, and the subject contains the listed name.</summary>
    public static BlockedCert? Lookup(string? serial, string? subject)
    {
        if (string.IsNullOrEmpty(serial)) return null;
        if (!_map.Value.TryGetValue(NormalizeSerial(serial), out var list)) return null;
        return list.FirstOrDefault(c => c.Subject.Length == 0 || (subject ?? "").Contains(c.Subject, StringComparison.OrdinalIgnoreCase));
    }

    private static Dictionary<string, List<BlockedCert>> Load()
    {
        var map = new Dictionary<string, List<BlockedCert>>();
        IEnumerable<BlockedCert> all = (KovertIntel.LoadJson<DataFile>("certs.json")?.Certs ?? new())
            .Where(r => r.S.Length > 0).Select(r => new BlockedCert(NormalizeSerial(r.S), r.N, r.D));
        lock (Extra) all = all.Concat(Extra.Select(c => c with { Serial = NormalizeSerial(c.Serial) })).ToList();
        foreach (var c in all)
        {
            if (!map.TryGetValue(c.Serial, out var l)) map[c.Serial] = l = new();
            l.Add(c);
        }
        return map;
    }
}

public static class RmmIntel
{
    private sealed class DataFile { public List<Row> Tools { get; set; } = new(); }
    private sealed class Row { public string N { get; set; } = ""; public string C { get; set; } = ""; public List<string> F { get; set; } = new(); public List<string> D { get; set; } = new(); }

    private static Lazy<Dictionary<string, RmmTool>> _byFile = new(Load);
    public static void Reset() => _byFile = new(Load);
    public static int Count => _byFile.Value.Values.Distinct().Count();
    /// <summary>Tool whose program file is <paramref name="fileName"/> ("anydesk.exe"), if any.</summary>
    public static RmmTool? ByFile(string fileName) => _byFile.Value.GetValueOrDefault(fileName.ToLowerInvariant());
    private static readonly List<RmmTool> Extra = new();
    internal static void AddForTest(RmmTool t) { lock (Extra) Extra.Add(t); Reset(); }
    internal static void ClearForTest() { lock (Extra) Extra.Clear(); Reset(); }

    /// <summary>
    /// Core Windows programs that are never a remote-access tool's own file. LOLRMM's data sometimes lists one
    /// (Teramind lists dwm.exe, the desktop compositor that runs on every PC), which would flag every PC.
    /// </summary>
    internal static readonly HashSet<string> WindowsCore = new(StringComparer.OrdinalIgnoreCase)
    {
        "dwm.exe", "csrss.exe", "lsass.exe", "lsaiso.exe", "winlogon.exe", "wininit.exe", "services.exe", "smss.exe", "userinit.exe",
        "taskhostw.exe", "sihost.exe", "ctfmon.exe", "fontdrvhost.exe", "spoolsv.exe", "runtimebroker.exe", "searchhost.exe",
        "searchindexer.exe", "audiodg.exe", "wmiprvse.exe", "taskmgr.exe", "dashost.exe", "wudfhost.exe", "backgroundtaskhost.exe",
        "shellexperiencehost.exe", "startmenuexperiencehost.exe", "textinputhost.exe", "smartscreen.exe", "securityhealthservice.exe",
        "msmpeng.exe", "nissrv.exe", "lsm.exe", "logonui.exe", "consent.exe", "werfault.exe", "sppsvc.exe", "trustedinstaller.exe",
    };

    /// <summary>
    /// Programs that connect OUT to another computer (SSH, RDP and file-transfer clients). LOLRMM lists them because
    /// attackers use them to move between servers, but having one running doesn't let anyone into this PC.
    /// </summary>
    internal static readonly HashSet<string> OutboundClients = new(StringComparer.OrdinalIgnoreCase)
    {
        "mstsc.exe", "msrdc.exe", "putty.exe", "plink.exe", "pscp.exe", "psftp.exe", "kitty.exe", "puttytray.exe", "mremoteng.exe",
        "remotedesktopmanager.exe", "bvsshclient-inst.exe", "nxplayer.exe", "extraputty-0.30-2016-01-28-installer.exe", "zoc.exe",
        "winpty-agent.exe", "winpty-agent64.exe", // VS Code's and Git Bash's terminal helper, listed under an employee monitor
    };

    /// <summary>Words in tool names that say nothing about which product a file belongs to.</summary>
    private static readonly HashSet<string> GenericWords = new(StringComparer.OrdinalIgnoreCase)
    {
        "remote", "desktop", "control", "access", "support", "agent", "client", "manager", "management", "server", "service", "services",
        "cloud", "connect", "viewer", "tool", "tools", "also", "known", "formerly", "edition", "software", "online", "help", "assist",
        "monitor", "monitoring", "sharing", "screen", "share", "admin", "administrator", "console", "suite", "light", "plus", "free",
        "personal", "enterprise", "business", "network", "secure", "quick", "instant", "endpoint", "employees", "anywhere", "tunnel",
    };

    /// <summary>Distinctive words of a tool's name (AnyDesk → "anydesk", "NetSupport Manager" → "netsupport").</summary>
    internal static IReadOnlyList<string> Tokens(string toolName) =>
        System.Text.RegularExpressions.Regex.Split(toolName.ToLowerInvariant(), "[^a-z0-9]+")
            .Where(w => w.Length >= 4 && !GenericWords.Contains(w)).Distinct().ToList();

    /// <summary>
    /// True when the running program really is <paramref name="tool"/>. A file named after the product (anydesk.exe)
    /// counts on its name. A generic name (client32.exe, connect.exe, autoupdate.exe, rdp.exe…) counts only when the
    /// file's own version information names the product's maker or product, because many unrelated programs share it.
    /// </summary>
    public static bool Confirmed(RmmTool tool, string fileName, string? path, Func<string, string?>? versionText = null)
    {
        if (OutboundClients.Contains(fileName)) return false;
        var tokens = Tokens(tool.Name);
        var stem = Path.GetFileNameWithoutExtension(fileName).ToLowerInvariant();
        if (tokens.Any(t => stem.Contains(t))) return true;
        if (path is null || tokens.Count == 0) return false;
        var text = (versionText ?? VersionText)(path)?.ToLowerInvariant();
        return text is not null && tokens.Any(t => text.Contains(t));
    }

    private static string? VersionText(string path)
    {
        try
        {
            var v = System.Diagnostics.FileVersionInfo.GetVersionInfo(path);
            return string.Join(" | ", v.CompanyName, v.ProductName, v.FileDescription, v.OriginalFilename, v.LegalCopyright, v.InternalName);
        }
        catch { return null; }
    }

    private static Dictionary<string, RmmTool> Load()
    {
        var map = new Dictionary<string, RmmTool>(StringComparer.OrdinalIgnoreCase);
        var rows = KovertIntel.LoadJson<DataFile>("rmm.json")?.Tools ?? new();
        IEnumerable<RmmTool> tools = rows.Select(r => new RmmTool(r.N, r.C, r.F, r.D));
        lock (Extra) tools = tools.Concat(Extra.ToList()).ToList();
        foreach (var t in tools)
            foreach (var f in t.Files)
                if (!WindowsCore.Contains(f)) map.TryAdd(f.ToLowerInvariant(), t);
        return map;
    }
}

public sealed record SideloadDll(string Dll, IReadOnlyList<string> Hosts, string Vendor);

/// <summary>DLLs that legitimate (often signed) programs load from their own folder — HijackLibs, GPL-3.0.</summary>
public static class SideloadIntel
{
    private sealed class DataFile { public List<Row> Sideloads { get; set; } = new(); }
    private sealed class Row { public string D { get; set; } = ""; public List<string> X { get; set; } = new(); public string V { get; set; } = ""; }

    private static Lazy<Dictionary<string, SideloadDll>> _map = new(Load);
    public static void Reset() => _map = new(Load);
    public static int Count => _map.Value.Count;
    public static SideloadDll? Lookup(string dllName) => _map.Value.GetValueOrDefault(dllName.ToLowerInvariant());

    private static Dictionary<string, SideloadDll> Load()
    {
        var map = new Dictionary<string, SideloadDll>(StringComparer.OrdinalIgnoreCase);
        foreach (var r in KovertIntel.LoadJson<DataFile>("sideload.json")?.Sideloads ?? new())
            if (r.D.EndsWith(".dll", StringComparison.OrdinalIgnoreCase) && r.X.Count > 0)
                map[r.D] = new SideloadDll(r.D.ToLowerInvariant(), r.X.Select(x => x.ToLowerInvariant()).ToList(), r.V);
        // The vault's Q4 2026 fake GTA 6 installer pair is known even before the first intel download.
        foreach (var p in GamingIntel.Data.SideloadPairs)
            if (!map.ContainsKey(p.Dll)) map[p.Dll] = new SideloadDll(p.Dll.ToLowerInvariant(), new[] { p.Exe.ToLowerInvariant() }, "Microsoft");
        return map;
    }
}

/// <summary>Anti-cheat platform requirements and known security-provider registrations (Kovert Shield research vault).</summary>
public static class PostureIntel
{
    public sealed class AntiCheat
    {
        public string Id { get; set; } = "";
        public string Name { get; set; } = "";
        public List<string> Games { get; set; } = new();
        public string? Tpm2 { get; set; }
        [System.Text.Json.Serialization.JsonPropertyName("secure_boot")] public string? SecureBoot { get; set; }
        public string? Vbs { get; set; }
        public string? Hvci { get; set; }
        public string? Iommu { get; set; }
        [System.Text.Json.Serialization.JsonPropertyName("min_build")] public int? MinBuild { get; set; }
        public string Notes { get; set; } = "";
    }

    public sealed class DataFile
    {
        public List<AntiCheat> Anticheats { get; set; } = new();
        public List<string> OptimizerNeverOffer { get; set; } = new();
        public string WscDefenderGuid { get; set; } = "{D68DDC3A-831F-4fae-9E44-DA132C1ACF46}";
        public string AmsiDefenderClsid { get; set; } = "{2781761E-28E0-4109-99FE-B9D127C57AFE}";
        public List<string> AvVendorSigners { get; set; } = new();
    }

    private static Lazy<DataFile> _data = new(() => KovertIntel.LoadJson<DataFile>("posture.json") ?? new DataFile());
    public static void Reset() => _data = new(() => KovertIntel.LoadJson<DataFile>("posture.json") ?? new DataFile());
    public static DataFile Data => _data.Value;

    /// <summary>True when <paramref name="signer"/> is Microsoft or a known antivirus vendor.</summary>
    public static bool IsKnownSecurityVendor(string? signer) =>
        !string.IsNullOrWhiteSpace(signer) && (signer.StartsWith("Microsoft", StringComparison.OrdinalIgnoreCase)
            || Data.AvVendorSigners.Any(v => string.Equals(v.Trim(), signer.Trim(), StringComparison.OrdinalIgnoreCase)));
}

/// <summary>Gamer-targeted lures from the research vault (fake GTA 6 installers, RevStealer mod-menu archives).</summary>
public static class GamingIntel
{
    public sealed record Pair(string Exe, string Dll, string Home);
    public sealed class DataFile
    {
        public List<string> LureFiles { get; set; } = new();
        public List<string> LureArchives { get; set; } = new();
        public List<string> LureDomains { get; set; } = new();
        public List<string> ModMenuKeywords { get; set; } = new();
        public List<Pair> SideloadPairs { get; set; } = new();
    }

    private static Lazy<DataFile> _data = new(() => KovertIntel.LoadJson<DataFile>("gaming.json") ?? new DataFile());
    public static void Reset() => _data = new(() => KovertIntel.LoadJson<DataFile>("gaming.json") ?? new DataFile());
    public static DataFile Data => _data.Value;

    public static bool IsLureFile(string fileName) =>
        Data.LureFiles.Contains(fileName, StringComparer.OrdinalIgnoreCase) || Data.LureArchives.Contains(fileName, StringComparer.OrdinalIgnoreCase);
}

public sealed record KevEntry(string Cve, string Vendor, string Product, string Name, string DateAdded, string DueDate, bool Ransomware);

/// <summary>CISA Known Exploited Vulnerabilities (CC0): CVEs confirmed exploited in real attacks. Built by tools/intel_build.py (kev.json).</summary>
public static class KevIntel
{
    private sealed class DataFile { public string? Version { get; set; } public List<Row> Vulns { get; set; } = new(); }
    private sealed class Row
    {
        public string C { get; set; } = ""; public string V { get; set; } = ""; public string P { get; set; } = ""; public string N { get; set; } = "";
        public string A { get; set; } = ""; public string D { get; set; } = ""; public bool R { get; set; }
    }

    private static Lazy<(Dictionary<string, KevEntry> Map, string? Version)> _data = new(Load);
    public static void Reset() => _data = new(Load);
    public static int Count => _data.Value.Map.Count;
    public static string? CatalogVersion => _data.Value.Version;
    public static KevEntry? Lookup(string? cve) => string.IsNullOrWhiteSpace(cve) ? null : _data.Value.Map.GetValueOrDefault(cve.Trim());

    /// <summary>Every KEV entry for the CVE ids found in a free-text list such as "CVE-2025-11001, CVE-2025-0411".</summary>
    public static List<KevEntry> FindIn(string? text)
    {
        var list = new List<KevEntry>();
        if (string.IsNullOrEmpty(text)) return list;
        foreach (System.Text.RegularExpressions.Match m in System.Text.RegularExpressions.Regex.Matches(text, @"CVE-\d{4}-\d{4,7}", System.Text.RegularExpressions.RegexOptions.IgnoreCase))
            if (Lookup(m.Value.ToUpperInvariant()) is { } e && !list.Contains(e)) list.Add(e);
        return list;
    }

    private static (Dictionary<string, KevEntry>, string?) Load()
    {
        var map = new Dictionary<string, KevEntry>(StringComparer.OrdinalIgnoreCase);
        var file = KovertIntel.LoadJson<DataFile>("kev.json");
        foreach (var r in file?.Vulns ?? new())
            if (r.C.StartsWith("CVE-", StringComparison.OrdinalIgnoreCase)) map[r.C] = new KevEntry(r.C, r.V, r.P, r.N, r.A, r.D, r.R);
        return (map, file?.Version);
    }
}
