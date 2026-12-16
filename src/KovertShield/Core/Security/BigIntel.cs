using System.IO.Compression;
using System.Net;
using System.Reflection;

namespace KovertShield.Core.Security;

/// <summary>What a big reputation list says about a domain or address.</summary>
public sealed record Reputation(string Value, char Category, string Detail)
{
    public string CategoryText => Category switch
    {
        'c' => "command-and-control server",
        'r' => "ransomware",
        'm' => "malware",
        'p' => "phishing",
        's' => "scam / fraud",
        _ => "threat-intelligence block lists",
    };

    /// <summary>C2, ransomware, malware and phishing entries are confirmed by the source; 't' entries are aggregated reputation.</summary>
    public bool Confirmed => Category is 'c' or 'r' or 'm' or 'p';

    public string Describe() => Category == 't'
        ? (Detail.Length > 0 ? $"listed on {Detail} of threat-intelligence block lists" : "listed on threat-intelligence block lists (HaGeZi TIF)")
        : Detail.Length > 0 ? $"a known {CategoryText} ({Detail})" : $"a known {CategoryText}";
}

/// <summary>
/// Kovert Intel big feeds: ~1–2 million malicious domains, tens of thousands of bad IPs and every malware hash
/// collected from abuse.ch — far too many for the hosts file. They are kept as sorted 64-bit hashes (about 12 bytes an
/// entry) and looked up by binary search, so a DNS name, connection or file hash is checked in microseconds.
/// Files come from the signed <c>intel-feeds</c> release (downloaded copy first, built-in copy as fallback).
/// </summary>
public static class BigIntel
{
    private sealed class Table
    {
        public ulong[] Keys = Array.Empty<ulong>();
        public int[] Values = Array.Empty<int>();   // category char | detail index << 8
        public string[] Details = Array.Empty<string>();
        public int Count => Keys.Length;

        public Reputation? Find(ulong key, string value)
        {
            var i = Array.BinarySearch(Keys, key);
            if (i < 0) return null;
            var v = Values[i];
            return new Reputation(value, (char)(v & 0xFF), Details[v >> 8]);
        }
    }

    private static Lazy<Table> _domains = new(() => LoadTable("domains.txt.gz", DomainKey), LazyThreadSafetyMode.ExecutionAndPublication);
    private static Lazy<Table> _ips = new(() => LoadTable("ips.txt.gz", IpKey), LazyThreadSafetyMode.ExecutionAndPublication);
    private static Lazy<ulong[]> _hashes = new(LoadHashes, LazyThreadSafetyMode.ExecutionAndPublication);
    private static Lazy<Dictionary<string, string>> _named = new(LoadNamed, LazyThreadSafetyMode.ExecutionAndPublication);

    public static void Reset()
    {
        _domains = new(() => LoadTable("domains.txt.gz", DomainKey), LazyThreadSafetyMode.ExecutionAndPublication);
        _ips = new(() => LoadTable("ips.txt.gz", IpKey), LazyThreadSafetyMode.ExecutionAndPublication);
        _hashes = new(LoadHashes, LazyThreadSafetyMode.ExecutionAndPublication);
        _named = new(LoadNamed, LazyThreadSafetyMode.ExecutionAndPublication);
    }

    /// <summary>Loads everything on a background thread so the first lookup doesn't wait.</summary>
    public static void Warm() => _ = Task.Run(() => { _ = DomainCount; _ = IpCount; _ = HashCount; });

    public static int DomainCount => _domains.Value.Count;
    public static int IpCount => _ips.Value.Count;
    public static int HashCount => _hashes.Value.Length + _named.Value.Count;
    public static bool Loaded => _domains.IsValueCreated;

    /// <summary>The listed domain this name falls under (itself or a parent, up to 5 levels), or null.</summary>
    public static Reputation? Domain(string? name)
    {
        if (string.IsNullOrWhiteSpace(name)) return null;
        var table = _domains.Value;
        if (table.Count == 0) return null;
        var n = name.Trim().TrimEnd('.').ToLowerInvariant();
        for (int i = 0; i < 5 && n.IndexOf('.') > 0; i++)
        {
            if (table.Find(DomainKey(n), n) is { } hit) return hit;
            n = n[(n.IndexOf('.') + 1)..];
        }
        return null;
    }

    public static Reputation? Ip(string? ip)
    {
        if (ip is null || !IPAddress.TryParse(ip, out var a)) return null;
        if (a.IsIPv4MappedToIPv6) a = a.MapToIPv4();
        if (a.AddressFamily != System.Net.Sockets.AddressFamily.InterNetwork) return null;
        return _ips.Value.Find(IpKey(a.ToString()), a.ToString());
    }

    /// <summary>True when the SHA-256 is in the big malware hash list (MalwareBazaar, ThreatFox, signature-base).</summary>
    public static bool KnownBadHash(string? sha256)
    {
        if (sha256 is null || sha256.Length != 64) return false;
        if (_named.Value.ContainsKey(sha256.ToUpperInvariant())) return true;
        return ulong.TryParse(sha256.AsSpan(0, 16), System.Globalization.NumberStyles.HexNumber, null, out var p)
               && Array.BinarySearch(_hashes.Value, p) >= 0;
    }

    /// <summary>Name for a hash from signature-base's hash IOCs (e.g. "APT28 X-Agent"), when there is one.</summary>
    public static string? HashName(string? sha256) =>
        sha256 is not null && _named.Value.TryGetValue(sha256.ToUpperInvariant(), out var n) ? n : null;

    // ------------------------------------------------------------------ keys

    /// <summary>FNV-1a 64-bit of the lowercase name (collisions across 2 million names: ~1 in 10^7).</summary>
    public static ulong DomainKey(string d)
    {
        ulong h = 14695981039346656037UL;
        foreach (var ch in d)
        {
            h ^= (byte)char.ToLowerInvariant(ch);
            h *= 1099511628211UL;
        }
        return h;
    }

    public static ulong IpKey(string ip)
    {
        if (!IPAddress.TryParse(ip, out var a) || a.AddressFamily != System.Net.Sockets.AddressFamily.InterNetwork) return 0;
        var b = a.GetAddressBytes();
        return ((ulong)b[0] << 24) | ((ulong)b[1] << 16) | ((ulong)b[2] << 8) | b[3];
    }

    // ------------------------------------------------------------------ loading

    /// <summary>Downloaded copy (intel/vault/big/name) first, built-in copy as fallback.</summary>
    internal static Stream? Open(string name) => Open(name, out _);

    internal static Stream? Open(string name, out string from)
    {
        try
        {
            var local = Path.Combine(KovertIntel.LocalDir, "big", name);
            if (File.Exists(local)) { from = local; return File.OpenRead(local); }
        }
        catch { }
        var asm = Assembly.GetExecutingAssembly();
        var res = asm.GetManifestResourceNames().FirstOrDefault(n => n.EndsWith("intel.big." + name, StringComparison.OrdinalIgnoreCase));
        from = res is null ? "nowhere" : "built-in " + res;
        return res is null ? null : asm.GetManifestResourceStream(res);
    }

    private static Table LoadTable(string name, Func<string, ulong> key)
    {
        try
        {
            using var s = Open(name);
            if (s is null) return new Table();
            using var gz = new GZipStream(s, CompressionMode.Decompress);
            return Parse(new StreamReader(gz), key);
        }
        catch (Exception ex)
        {
            Log.Warn($"Big intel {name} unreadable: {ex.Message}");
            return new Table();
        }
    }

    /// <summary>Lines of "value&lt;TAB&gt;category[&lt;TAB&gt;detail]"; '#' lines are comments. Public for the unit tests.</summary>
    internal static int ParseCount(TextReader r, bool ip) => Parse(r, ip ? IpKey : DomainKey).Count;

    private static Table Parse(TextReader r, Func<string, ulong> key)
    {
        var keys = new List<ulong>(1 << 20);
        var values = new List<int>(1 << 20);
        var details = new List<string> { "" };
        var detailIndex = new Dictionary<string, int>(StringComparer.Ordinal) { [""] = 0 };
        string? line;
        while ((line = r.ReadLine()) is not null)
        {
            if (line.Length == 0 || line[0] == '#') continue;
            var t1 = line.IndexOf('\t');
            if (t1 <= 0 || t1 + 1 >= line.Length) continue;
            var t2 = line.IndexOf('\t', t1 + 1);
            var value = line[..t1];
            var cat = line[t1 + 1];
            var detail = t2 > 0 ? line[(t2 + 1)..] : "";
            var k = key(value);
            if (k == 0) continue;
            if (!detailIndex.TryGetValue(detail, out var di))
            {
                if (details.Count >= (1 << 23)) di = 0;
                else { di = details.Count; details.Add(detail); detailIndex[detail] = di; }
            }
            keys.Add(k);
            values.Add(cat | (di << 8));
        }
        var ka = keys.ToArray();
        var va = values.ToArray();
        Array.Sort(ka, va);
        return new Table { Keys = ka, Values = va, Details = details.ToArray() };
    }

    /// <summary>Where the hash list came from and how loading it went (self-test and benchmark report it).</summary>
    public static string HashLoadNote { get; private set; } = "not loaded yet";

    private static ulong[] LoadHashes()
    {
        try
        {
            using var s = Open("hashes.bin.gz", out var from);
            if (s is null) { HashLoadNote = "no hashes.bin.gz (none downloaded, none built in)"; return Array.Empty<ulong>(); }
            using var gz = new GZipStream(s, CompressionMode.Decompress);
            using var ms = new MemoryStream();
            gz.CopyTo(ms);
            var bytes = ms.GetBuffer().AsSpan(0, (int)ms.Length);
            var arr = new ulong[bytes.Length / 8];
            for (int i = 0; i < arr.Length; i++)
                arr[i] = System.Buffers.Binary.BinaryPrimitives.ReadUInt64BigEndian(bytes.Slice(i * 8, 8));
            if (!IsSorted(arr)) Array.Sort(arr);
            HashLoadNote = $"{arr.Length:N0} hashes from {from} ({bytes.Length:N0} bytes)";
            return arr;
        }
        catch (Exception ex)
        {
            HashLoadNote = $"unreadable: {ex.GetType().Name}: {ex.Message}";
            Log.Warn("Big intel hashes unreadable: " + ex.Message);
            return Array.Empty<ulong>();
        }
    }

    private static bool IsSorted(ulong[] a)
    {
        for (int i = 1; i < a.Length; i++) if (a[i] < a[i - 1]) return false;
        return true;
    }

    private static Dictionary<string, string> LoadNamed()
    {
        var map = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        try
        {
            using var s = Open("hashes-named.txt.gz");
            if (s is null) return map;
            using var r = new StreamReader(new GZipStream(s, CompressionMode.Decompress));
            string? line;
            while ((line = r.ReadLine()) is not null)
            {
                if (line.Length < 65 || line[0] == '#') continue;
                map[line[..64].ToUpperInvariant()] = line.Length > 65 ? line[65..] : "signature-base";
            }
        }
        catch (Exception ex) { Log.Warn("Big intel named hashes unreadable: " + ex.Message); }
        return map;
    }
}
