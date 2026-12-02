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
    public static void Reset() => _map = new(Load);
    public static int Count => _map.Value.Count;
    public static int MaliciousCount => _map.Value.Values.Count(v => v.Malicious);
    public static DriverIntelEntry? Lookup(string? sha256) => sha256 is null ? null : _map.Value.GetValueOrDefault(sha256);

    private static Dictionary<string, DriverIntelEntry> Load()
    {
        var map = new Dictionary<string, DriverIntelEntry>(StringComparer.OrdinalIgnoreCase);
        foreach (var r in KovertIntel.LoadJson<DataFile>("drivers.json")?.Drivers ?? new())
            if (r.H.Length == 64) map[r.H] = new DriverIntelEntry(r.H, r.M, r.N, r.P, r.Id);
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

public sealed record C2Server(string Ip, int Port, string Family, string Source);

/// <summary>Botnet command-and-control servers (abuse.ch Feodo Tracker, ThreatFox), kept for 30 days after last sighting.</summary>
public static class NetworkIntel
{
    private sealed class DataFile { public List<Row> Servers { get; set; } = new(); }
    private sealed class Row { public string Ip { get; set; } = ""; public int Port { get; set; } public string F { get; set; } = ""; public string Src { get; set; } = ""; }

    private static Lazy<Dictionary<string, List<C2Server>>> _map = new(Load);
    public static void Reset() => _map = new(Load);
    public static int Count => _map.Value.Values.Sum(v => v.Count);

    /// <summary>Feodo and C2IntelFeeds list dedicated C2 machines, so any port counts; ThreatFox entries must match the port too.</summary>
    public static C2Server? Match(string ip, int port) =>
        _map.Value.TryGetValue(ip, out var list) ? list.FirstOrDefault(s => s.Port == port) ?? list.FirstOrDefault(s => s.Source != "threatfox") : null;

    public static string SourceName(string source) => source switch
    {
        "feodo" => "abuse.ch Feodo Tracker", "threatfox" => "abuse.ch ThreatFox", "c2intel" => "C2IntelFeeds", _ => source,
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
            list.Add(new C2Server(r.Ip, r.Port, r.F, r.Src));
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

    private static string Text(IPAddress a) => a.IsIPv4MappedToIPv6 ? a.MapToIPv4().ToString() : new IPAddress(a.GetAddressBytes()).ToString();

    /// <summary>Active connections to known command-and-control servers.</summary>
    public static List<(Connection Conn, C2Server Server)> FindC2()
    {
        var hits = new List<(Connection, C2Server)>();
        foreach (var c in Get())
            if (c.IsActive && NetworkIntel.Match(c.RemoteIp, c.RemotePort) is { } s)
                hits.Add((c, s));
        return hits;
    }
}
