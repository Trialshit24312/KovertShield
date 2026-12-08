using System.Net;
using System.Text.Json;

namespace KovertShield.Core.Security;

/// <summary>One program talking to one internet address, and when.</summary>
public sealed record NetRecord(string Program, string RemoteIp, int RemotePort, DateTime FirstSeenUtc, DateTime LastSeenUtc, int Seen, string? Flag)
{
    public string Key => $"{Program}|{RemoteIp}|{RemotePort}";
}

/// <summary>
/// Which programs talked to which internet addresses over the last 30 days, sampled by Kovert Guard every 30 seconds
/// (IPv4 and IPv6). When a server is added to the attack-server lists later, <see cref="RetroHunt"/> finds programs
/// that already talked to it. Saved only where non-administrators can't change it; otherwise kept in memory.
/// </summary>
public static class NetworkHistory
{
    public const int MaxRecords = 5000;
    public static readonly TimeSpan Retention = TimeSpan.FromDays(30);

    private static readonly object Gate = new();
    private static Dictionary<string, NetRecord>? _map;
    private static bool _dirty;
    private static readonly JsonSerializerOptions Opts = new() { WriteIndented = false };

    /// <summary>Set by unit tests to keep everything in memory.</summary>
    internal static bool InMemoryOnly { get; set; }
    private static string FilePath => Path.Combine(AppPaths.State, "network-history.json");
    private static bool CanPersist => !InMemoryOnly && AppInfo.IsAdmin;

    private static Dictionary<string, NetRecord> Map()
    {
        if (_map is not null) return _map;
        _map = new(StringComparer.OrdinalIgnoreCase);
        if (!CanPersist || !File.Exists(FilePath)) return _map;
        try
        {
            foreach (var r in JsonSerializer.Deserialize<List<NetRecord>>(File.ReadAllBytes(FilePath), Opts) ?? new())
                _map[r.Key] = r;
        }
        catch (Exception ex) { Log.Warn("Network history unreadable, starting a new one: " + ex.Message); }
        return _map;
    }

    /// <summary>Adds the active internet connections in <paramref name="conns"/>. <paramref name="imageOf"/> names each process.</summary>
    public static int Record(IEnumerable<TcpTable.Connection> conns, Func<int, string?> imageOf, DateTime? nowUtc = null)
    {
        var now = nowUtc ?? DateTime.UtcNow;
        var names = new Dictionary<int, string>();
        int added = 0;
        lock (Gate)
        {
            var map = Map();
            foreach (var c in conns)
            {
                if (!c.IsActive || !TcpTable.IsPublic(c.RemoteIp)) continue;
                if (!names.TryGetValue(c.Pid, out var program))
                    names[c.Pid] = program = c.Pid <= 4 ? "System" : imageOf(c.Pid) ?? $"PID {c.Pid}";
                var key = $"{program}|{c.RemoteIp}|{c.RemotePort}";
                if (map.TryGetValue(key, out var r)) map[key] = r with { LastSeenUtc = now, Seen = r.Seen + 1 };
                else { map[key] = new NetRecord(program, c.RemoteIp, c.RemotePort, now, now, 1, null); added++; }
                _dirty = true;
            }
            Trim(map, now);
        }
        return added;
    }

    private static void Trim(Dictionary<string, NetRecord> map, DateTime now)
    {
        foreach (var (k, r) in map.Where(x => now - x.Value.LastSeenUtc > Retention).ToList()) map.Remove(k);
        if (map.Count <= MaxRecords) return;
        // Over the cap: keep anything flagged, then the most recent.
        foreach (var k in map.Values.OrderBy(r => r.Flag is null ? 0 : 1).ThenBy(r => r.LastSeenUtc).Take(map.Count - MaxRecords).Select(r => r.Key).ToList())
            map.Remove(k);
    }

    public static List<NetRecord> Recent(int max = 200)
    {
        lock (Gate) return Map().Values.OrderByDescending(r => r.Flag is not null).ThenByDescending(r => r.LastSeenUtc).Take(max).ToList();
    }

    public static int Count { get { lock (Gate) return Map().Count; } }

    /// <summary>
    /// Records whose server is now on an attack-server list and weren't reported yet. Each is marked so it's
    /// reported once. <paramref name="match"/> defaults to the current network intel.
    /// </summary>
    public static List<(NetRecord Record, C2Server Server)> RetroHunt(Func<string, int, C2Server?>? match = null)
    {
        match ??= NetworkIntel.Match;
        var hits = new List<(NetRecord, C2Server)>();
        lock (Gate)
        {
            var map = Map();
            foreach (var (k, r) in map.ToList())
            {
                if (r.Flag is not null || match(r.RemoteIp, r.RemotePort) is not { } s) continue;
                var flagged = r with { Flag = $"{s.Family} ({NetworkIntel.SourceName(s.Source)})" };
                map[k] = flagged;
                hits.Add((flagged, s));
                _dirty = true;
            }
        }
        return hits;
    }

    public static void Save()
    {
        if (!CanPersist) return;
        lock (Gate)
        {
            if (!_dirty || _map is null) return;
            try
            {
                Directory.CreateDirectory(AppPaths.State);
                var tmp = FilePath + ".tmp";
                File.WriteAllBytes(tmp, JsonSerializer.SerializeToUtf8Bytes(_map.Values.ToList(), Opts));
                File.Move(tmp, FilePath, true);
                _dirty = false;
            }
            catch (Exception ex) { Log.Warn("Couldn't save network history: " + ex.Message); }
        }
    }

    internal static void RemoveForTest(Func<NetRecord, bool> match)
    {
        lock (Gate)
        {
            foreach (var r in Map().Values.Where(match).ToList()) Map().Remove(r.Key);
            _dirty = true;
        }
    }

    internal static void ResetForTest()
    {
        lock (Gate) { _map = null; _dirty = false; }
    }
}
