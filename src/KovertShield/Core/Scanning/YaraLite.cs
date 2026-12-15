using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace KovertShield.Core.Scanning;

/// <summary>
/// A pure C# engine for the subset of YARA that YARA Forge's core rules use (converted by tools/yara_convert.py):
/// text strings (ascii / wide / nocase / fullword), hex strings (wildcards, nibbles, bounded jumps, alternatives),
/// regex strings, and conditions with and/or/not, arithmetic, comparisons, filesize, uintN/intN, $a, #a, @a[i],
/// "$a at", "$a in", "N of (set)" and "N of (set) in". Rules needing anything else are never converted, so every rule
/// here is evaluated exactly as YARA would. Strings are found in one pass with two Aho-Corasick automata
/// (case-sensitive and case-insensitive); hex and regex strings are confirmed with a regex only where their literal
/// "atom" was seen.
/// </summary>
public sealed class YaraLite
{
    internal static int DenseDepthForTest { get => AhoCorasick.DenseDepth; set => AhoCorasick.DenseDepth = value; }

    public sealed record Hit(string Rule, string Description, string Author, string Licence, int Score, IReadOnlyList<string> Strings);

    private enum Kind : byte { Text, Hex, Regex }

    private sealed class Str
    {
        public string Name = "";
        public Kind Kind;
        public byte[] Ascii = Array.Empty<byte>(), Wide = Array.Empty<byte>();
        public bool UseAscii, UseWide, NoCase, Fullword;
        public Regex? Rx;
        public int PMin, PMax;
    }

    private sealed class Rule
    {
        public string Name = "", Desc = "", Author = "", Lic = "";
        public int Score;
        public bool Always; // the condition can be true without any string match, so it is evaluated for every file
        public Str[] Strings = Array.Empty<Str>();
        public Node Cond = null!;
    }

    private readonly List<Rule> _rules = new();
    private int[] _always = Array.Empty<int>();
    private readonly AhoCorasick _exact = new(), _folded = new();
    // AC pattern id -> (rule, string, form) with form 0 = ascii text, 1 = wide text, 2 = hex atom, 3 = regex atom
    private readonly List<(int Rule, int Str, byte Form, int Len)> _targets = new();

    public int Count => _rules.Count;
    public string Version { get; private set; } = "";

    private static readonly TimeSpan RxTimeout = TimeSpan.FromMilliseconds(150);
    private const int MaxMatchesPerString = 512;

    // ------------------------------------------------------------------ loading

    public static YaraLite Load(Stream json)
    {
        using var doc = JsonDocument.Parse(json);
        var y = new YaraLite();
        if (doc.RootElement.TryGetProperty("version", out var v)) y.Version = v.ToString();
        foreach (var r in doc.RootElement.GetProperty("rules").EnumerateArray())
        {
            try { y.Add(r); }
            catch (Exception ex) { Log.Warn($"YARA rule {r.GetProperty("name").GetString()} skipped: {ex.Message}"); }
        }
        y._exact.Build();
        y._folded.Build();
        y._always = Enumerable.Range(0, y._rules.Count).Where(i => y._rules[i].Always).ToArray();
        return y;
    }

    private void Add(JsonElement r)
    {
        var rule = new Rule
        {
            Name = r.GetProperty("name").GetString() ?? "",
            Desc = r.TryGetProperty("desc", out var d) ? d.GetString() ?? "" : "",
            Author = r.TryGetProperty("author", out var a) ? a.GetString() ?? "" : "",
            Lic = r.TryGetProperty("lic", out var l) ? l.GetString() ?? "" : "",
            Score = r.TryGetProperty("score", out var s) && s.TryGetInt32(out var sc) ? sc : 70,
            Always = !r.TryGetProperty("z", out var z) || z.GetBoolean(),
        };
        var strs = new List<Str>();
        foreach (var e in r.GetProperty("strings").EnumerateArray())
        {
            var t = e.GetProperty("t").GetString();
            var str = new Str { Name = "$" + strs.Count };
            switch (t)
            {
                case "s":
                {
                    var text = e.GetProperty("v").GetString() ?? "";
                    str.Kind = Kind.Text;
                    str.NoCase = e.GetProperty("i").GetBoolean();
                    str.Fullword = e.GetProperty("f").GetBoolean();
                    str.UseAscii = e.GetProperty("a").GetBoolean();
                    str.UseWide = e.GetProperty("w").GetBoolean();
                    var bytes = Encoding.Latin1.GetBytes(str.NoCase ? text.ToLowerInvariant() : text);
                    str.Ascii = bytes;
                    str.Wide = new byte[bytes.Length * 2];
                    for (int i = 0; i < bytes.Length; i++) str.Wide[i * 2] = bytes[i];
                    break;
                }
                case "h":
                    str.Kind = Kind.Hex;
                    str.Rx = new Regex(@"\G" + e.GetProperty("rx").GetString(), RegexOptions.CultureInvariant | RegexOptions.Singleline, RxTimeout);
                    str.Ascii = Convert.FromHexString(e.GetProperty("atom").GetString()!);
                    str.PMin = e.GetProperty("pmin").GetInt32();
                    str.PMax = e.GetProperty("pmax").GetInt32();
                    break;
                case "r":
                {
                    str.Kind = Kind.Regex;
                    str.NoCase = e.GetProperty("i").GetBoolean();
                    str.Fullword = e.TryGetProperty("f", out var f) && f.GetBoolean();
                    var opts = RegexOptions.CultureInvariant | (str.NoCase ? RegexOptions.IgnoreCase : 0) |
                               (e.TryGetProperty("dot", out var dot) && dot.GetBoolean() ? RegexOptions.Singleline : 0);
                    str.Rx = new Regex(e.GetProperty("rx").GetString()!, opts, RxTimeout);
                    var atom = e.GetProperty("atom").GetString() ?? "";
                    str.Ascii = Encoding.Latin1.GetBytes(str.NoCase ? atom.ToLowerInvariant() : atom);
                    break;
                }
                default: throw new InvalidDataException("string type " + t);
            }
            strs.Add(str);
        }
        rule.Strings = strs.ToArray();
        rule.Cond = Node.Parse(r.GetProperty("cond"));
        var ri = _rules.Count;
        _rules.Add(rule);
        for (int si = 0; si < rule.Strings.Length; si++)
        {
            var st = rule.Strings[si];
            var ac = st.NoCase ? _folded : _exact;
            switch (st.Kind)
            {
                case Kind.Text:
                    if (st.UseAscii) Target(ac, st.Ascii, ri, si, 0);
                    if (st.UseWide) Target(ac, st.Wide, ri, si, 1);
                    break;
                case Kind.Hex: Target(_exact, st.Ascii, ri, si, 2); break;
                case Kind.Regex: Target(ac, st.Ascii, ri, si, 3); break;
            }
        }
    }

    private void Target(AhoCorasick ac, byte[] pattern, int rule, int str, byte form)
    {
        ac.Add(pattern, _targets.Count);
        _targets.Add((rule, str, form, pattern.Length));
    }

    // ------------------------------------------------------------------ scanning

    private sealed class ScanState : IDisposable
    {
        public readonly Dictionary<(int, int), List<int>> Matches = new();
        public readonly HashSet<(int, int)> RegexAtoms = new();
        // The data as text for regular expressions, one char per byte (Latin-1). Borrowed from the pool: a new string
        // was twice the size of the data (up to 32 MB for one 16 MB chunk) for every file a regex atom fired on.
        private char[]? _chars;
        private int _length;

        public ReadOnlySpan<char> Latin1(byte[] data)
        {
            if (_chars is null)
            {
                _chars = System.Buffers.ArrayPool<char>.Shared.Rent(Math.Max(1, data.Length));
                _length = Encoding.Latin1.GetChars(data.AsSpan(), _chars.AsSpan());
            }
            return _chars.AsSpan(0, _length);
        }

        public void Dispose()
        {
            if (_chars is { } c) System.Buffers.ArrayPool<char>.Shared.Return(c);
            _chars = null;
        }
    }

    public List<Hit> Scan(ReadOnlySpan<byte> data) => Scan(data.ToArray());

    public List<Hit> Scan(byte[] arr) => Scan(arr, null);

    /// <summary>
    /// <paramref name="fileSize"/>: the whole file's size when <paramref name="arr"/> is one chunk of a large file, so
    /// "filesize" conditions see the real size, not the chunk's.
    /// </summary>
    public List<Hit> Scan(byte[] arr, long? fileSize)
    {
        var hits = new List<Hit>();
        if (_rules.Count == 0) return hits;
        using var st = new ScanState();
        _exact.Search(arr, false, (id, end) => OnAtom(st, arr, id, end));
        _folded.Search(arr, true, (id, end) => OnAtom(st, arr, id, end));
        foreach (var (ri, si) in st.RegexAtoms) RunRegex(st, arr, ri, si);
        foreach (var list in st.Matches.Values)
        {
            list.Sort();
            for (int i = list.Count - 1; i > 0; i--) if (list[i] == list[i - 1]) list.RemoveAt(i);
        }

        var ctx = new EvalContext(arr) { FileSize = fileSize ?? arr.Length };
        var candidates = new SortedSet<int>(_always);
        foreach (var (ri, _) in st.Matches.Keys) candidates.Add(ri);
        foreach (var ri in candidates)
        {
            var rule = _rules[ri];
            ctx.Matches = si => st.Matches.TryGetValue((ri, si), out var m) ? m : EmptyList;
            bool fired;
            try { fired = rule.Cond.Eval(ctx) is var v && v != Node.Undefined && v != 0; }
            catch (RegexMatchTimeoutException) { fired = false; }
            if (!fired) continue;
            var matched = new List<string>();
            for (int si = 0; si < rule.Strings.Length && matched.Count < 4; si++)
                if (st.Matches.TryGetValue((ri, si), out var m) && m.Count > 0)
                    matched.Add(Preview(rule.Strings[si], arr, m[0]));
            hits.Add(new Hit(rule.Name, rule.Desc, rule.Author, rule.Lic, rule.Score, matched));
        }
        return hits;
    }

    private static readonly List<int> EmptyList = new();

    /// <summary>Diagnostics for tuning: how often each atom fires on a sample, and time spent in the automata alone.</summary>
    internal (long AcMs, List<(string Rule, int Str, byte Form, int Hits)> Top) Profile(byte[] data)
    {
        var counts = new int[_targets.Count];
        var sw = System.Diagnostics.Stopwatch.StartNew();
        _exact.Search(data, false, (id, _) => counts[id]++);
        _folded.Search(data, true, (id, _) => counts[id]++);
        var top = Enumerable.Range(0, counts.Length).OrderByDescending(i => counts[i]).Take(12)
            .Select(i => (_rules[_targets[i].Rule].Name, _targets[i].Str, _targets[i].Form, counts[i])).ToList();
        return (sw.ElapsedMilliseconds, top);
    }

    private void OnAtom(ScanState st, byte[] data, int id, int end)
    {
        var (ri, si, form, len) = _targets[id];
        var s = _rules[ri].Strings[si];
        var start = end - len + 1;
        switch (form)
        {
            case 0:
                if (s.Fullword && !Fullword(data, start, len, 1)) return;
                Record(st, ri, si, start);
                break;
            case 1:
                if (s.Fullword && !Fullword(data, start, len, 2)) return;
                Record(st, ri, si, start);
                break;
            case 2:
                var text = st.Latin1(data);
                for (int p = start - s.PMax; p <= start - s.PMin; p++)
                {
                    if (p < 0 || p >= data.Length) continue;
                    // Anchored with \G, so the first match from p is a match at p (as Match(string, p) was).
                    try { foreach (var _ in s.Rx!.EnumerateMatches(text, p)) { Record(st, ri, si, p); break; } }
                    catch (RegexMatchTimeoutException) { return; }
                }
                break;
            case 3:
                st.RegexAtoms.Add((ri, si));
                break;
        }
    }

    private void RunRegex(ScanState st, byte[] data, int ri, int si)
    {
        var s = _rules[ri].Strings[si];
        var text = st.Latin1(data);
        try
        {
            foreach (var m in s.Rx!.EnumerateMatches(text))
            {
                if (s.Fullword && !Fullword(data, m.Index, m.Length, 1)) continue;
                Record(st, ri, si, m.Index);
                if (st.Matches[(ri, si)].Count >= MaxMatchesPerString) break;
            }
        }
        catch (RegexMatchTimeoutException) { }
    }

    /// <summary>For tests: every string's match offsets (rule, string) after the automata and verification.</summary>
    internal Dictionary<(int, int), List<int>> MatchMap(byte[] arr)
    {
        using var st = new ScanState();
        _exact.Search(arr, false, (id, end) => OnAtom(st, arr, id, end));
        _folded.Search(arr, true, (id, end) => OnAtom(st, arr, id, end));
        foreach (var (ri, si) in st.RegexAtoms) RunRegex(st, arr, ri, si);
        foreach (var list in st.Matches.Values) { list.Sort(); for (int i = list.Count - 1; i > 0; i--) if (list[i] == list[i - 1]) list.RemoveAt(i); }
        return st.Matches;
    }

    private static void Record(ScanState st, int ri, int si, int offset)
    {
        if (!st.Matches.TryGetValue((ri, si), out var list)) st.Matches[(ri, si)] = list = new List<int>();
        if (list.Count < MaxMatchesPerString && (list.Count == 0 || list[^1] != offset)) list.Add(offset);
    }

    private static bool IsAlnum(byte b) => b is >= (byte)'0' and <= (byte)'9' or >= (byte)'A' and <= (byte)'Z' or >= (byte)'a' and <= (byte)'z';

    private static bool Fullword(byte[] d, int start, int len, int width)
    {
        if (start - width >= 0 && IsAlnum(d[start - width]) && (width == 1 || d[start - 1] == 0)) return false;
        var after = start + len;
        if (after < d.Length && IsAlnum(d[after]) && (width == 1 || after + 1 >= d.Length || d[after + 1] == 0)) return false;
        return true;
    }

    private static string Preview(Str s, byte[] data, int offset)
    {
        var take = Math.Min(40, data.Length - offset);
        var sb = new StringBuilder();
        for (int i = 0; i < take && sb.Length < 40; i++)
        {
            var b = data[offset + i];
            if (b == 0 && s.Kind == Kind.Text && s.UseWide) continue;
            sb.Append(b is >= 0x20 and < 0x7F ? (char)b : '.');
        }
        return $"{sb} @0x{offset:X}";
    }

    // ------------------------------------------------------------------ conditions

    /// <summary>
    /// Entry point RVA mapped to a file offset the way YARA's pe module does it: through the section that holds it, with
    /// the section's raw pointer rounded down to the file alignment (at most 0x200), or the RVA itself inside the headers.
    /// </summary>
    internal static long PeEntryPoint(byte[] d)
    {
        const long Undefined = long.MinValue;
        try
        {
            if (d.Length < 0x40 || d[0] != 'M' || d[1] != 'Z') return Undefined;
            int pe = BitConverter.ToInt32(d, 0x3C);
            if (pe <= 0 || pe + 24 > d.Length || d[pe] != 'P' || d[pe + 1] != 'E' || d[pe + 2] != 0 || d[pe + 3] != 0) return Undefined;
            int sections = BitConverter.ToUInt16(d, pe + 6);
            int optSize = BitConverter.ToUInt16(d, pe + 20);
            int opt = pe + 24;
            if (opt + 40 > d.Length) return Undefined;
            uint ep = BitConverter.ToUInt32(d, opt + 16);
            uint fileAlign = BitConverter.ToUInt32(d, opt + 36);
            uint align = fileAlign is > 0 and < 0x200 ? fileAlign : 0x200;
            int table = opt + optSize;
            long lowest = long.MaxValue;
            for (int i = 0; i < Math.Min(sections, 96); i++)
            {
                int s = table + i * 40;
                if (s + 40 > d.Length) break;
                uint vsize = BitConverter.ToUInt32(d, s + 8), va = BitConverter.ToUInt32(d, s + 12);
                uint rawSize = BitConverter.ToUInt32(d, s + 16), raw = BitConverter.ToUInt32(d, s + 20);
                lowest = Math.Min(lowest, va);
                long size = Math.Max(vsize, rawSize);
                if (ep >= va && ep < va + size)
                    return ep - va + raw / align * align;
            }
            return ep < lowest ? ep : Undefined;
        }
        catch { return Undefined; }
    }

    private sealed class EvalContext
    {
        public readonly byte[] Data;
        public Func<int, List<int>> Matches = _ => EmptyList;
        public long FileSize;
        private long? _entryPoint;
        /// <summary>YARA's pe.entry_point: file offset of the program's entry point, undefined for non-PE data.</summary>
        public long EntryPoint => _entryPoint ??= PeEntryPoint(Data);
        public EvalContext(byte[] data) => Data = data;
    }

    private abstract class Node
    {
        public const long Undefined = long.MinValue;
        public abstract long Eval(EvalContext c);

        public static Node Parse(JsonElement e)
        {
            var op = e[0].GetString();
            switch (op)
            {
                case "and": return new Bin(Parse(e[1]), Parse(e[2]), (a, b) => a != Undefined && a != 0 && b != Undefined && b != 0 ? 1 : 0, shortAnd: true);
                case "or": return new Bin(Parse(e[1]), Parse(e[2]), (a, b) => (a != Undefined && a != 0) || (b != Undefined && b != 0) ? 1 : 0, shortOr: true);
                case "not": { var x = Parse(e[1]); return new Fn(c => x.Eval(c) is var v && v != Undefined && v != 0 ? 0 : 1); }
                case "n": { var n = e[1].ValueKind == JsonValueKind.Number && e[1].TryGetInt64(out var i) ? i : (long)e[1].GetDouble(); return new Fn(_ => n); }
                case "fs": return new Fn(c => c.FileSize);
                case "ep": return new Fn(c => c.EntryPoint);
                case "s": { var i = e[1].GetInt32(); return new Fn(c => c.Matches(i).Count > 0 ? 1 : 0); }
                case "cnt": { var i = e[1].GetInt32(); return new Fn(c => c.Matches(i).Count); }
                case "off":
                {
                    var i = e[1].GetInt32(); var nth = Parse(e[2]);
                    return new Fn(c => { var m = c.Matches(i); var k = nth.Eval(c); return k >= 1 && k <= m.Count ? m[(int)k - 1] : Undefined; });
                }
                case "at":
                {
                    var i = e[1].GetInt32(); var at = Parse(e[2]);
                    return new Fn(c => { var p = at.Eval(c); return p != Undefined && c.Matches(i).Contains((int)p) ? 1 : 0; });
                }
                case "in":
                case "cntin":
                {
                    var i = e[1].GetInt32(); var lo = Parse(e[2]); var hi = Parse(e[3]); var count = op == "cntin";
                    return new Fn(c =>
                    {
                        long a = lo.Eval(c), b = hi.Eval(c);
                        if (a == Undefined || b == Undefined) return count ? 0 : 0;
                        var n = c.Matches(i).Count(x => x >= a && x <= b);
                        return count ? n : n > 0 ? 1 : 0;
                    });
                }
                case "of":
                case "ofin":
                {
                    var k = e[1].GetInt32();
                    var set = e[2].EnumerateArray().Select(x => x.GetInt32()).ToArray();
                    Node? lo = op == "ofin" ? Parse(e[3]) : null, hi = op == "ofin" ? Parse(e[4]) : null;
                    return new Fn(c =>
                    {
                        long a = lo?.Eval(c) ?? 0, b = hi?.Eval(c) ?? long.MaxValue;
                        if (a == Undefined || b == Undefined) return 0;
                        int found = 0;
                        foreach (var i in set)
                            if (c.Matches(i).Any(x => x >= a && x <= b) && ++found >= k) return 1;
                        return found >= k ? 1 : 0;
                    });
                }
                case "u":
                {
                    int bits = e[1].GetInt32(); bool signed = e[2].GetBoolean(), be = e[3].GetBoolean(); var off = Parse(e[4]);
                    return new Fn(c => ReadInt(c.Data, off.Eval(c), bits / 8, signed, be));
                }
                case "cmp":
                {
                    var rel = e[1].GetString(); var a = Parse(e[2]); var b = Parse(e[3]);
                    return new Fn(c =>
                    {
                        long x = a.Eval(c), y = b.Eval(c);
                        if (x == Undefined || y == Undefined) return 0;
                        return rel switch { "==" => x == y, "!=" => x != y, "<" => x < y, "<=" => x <= y, ">" => x > y, ">=" => x >= y, _ => false } ? 1 : 0;
                    });
                }
                case "ar":
                {
                    var o = e[1].GetString(); var a = Parse(e[2]); var b = Parse(e[3]);
                    return new Fn(c =>
                    {
                        long x = a.Eval(c), y = b.Eval(c);
                        if (x == Undefined || y == Undefined) return Undefined;
                        return o switch
                        {
                            "+" => x + y, "-" => x - y, "*" => x * y, "\\" => y == 0 ? Undefined : x / y, "%" => y == 0 ? Undefined : x % y,
                            "&" => x & y, "|" => x | y, "^" => x ^ y, "<<" => y is >= 0 and < 64 ? x << (int)y : 0, ">>" => y is >= 0 and < 64 ? x >> (int)y : 0,
                            "~" => ~y, _ => Undefined,
                        };
                    });
                }
                default: throw new InvalidDataException("condition " + op);
            }
        }

        private static long ReadInt(byte[] d, long off, int size, bool signed, bool be)
        {
            if (off == Undefined || off < 0 || off + size > d.Length) return Undefined;
            ulong v = 0;
            for (int i = 0; i < size; i++)
                v |= (ulong)d[off + i] << (8 * (be ? size - 1 - i : i));
            if (!signed) return (long)v;
            return size switch { 1 => (sbyte)v, 2 => (short)v, _ => (int)v };
        }

        private sealed class Fn : Node
        {
            private readonly Func<EvalContext, long> _f;
            public Fn(Func<EvalContext, long> f) => _f = f;
            public override long Eval(EvalContext c) => _f(c);
        }

        private sealed class Bin : Node
        {
            private readonly Node _a, _b;
            private readonly Func<long, long, long> _f;
            private readonly bool _and, _or;
            public Bin(Node a, Node b, Func<long, long, long> f, bool shortAnd = false, bool shortOr = false) { _a = a; _b = b; _f = f; _and = shortAnd; _or = shortOr; }
            public override long Eval(EvalContext c)
            {
                var x = _a.Eval(c);
                var truthy = x != Undefined && x != 0;
                if (_and && !truthy) return 0;
                if (_or && truthy) return 1;
                return _f(x, _b.Eval(c));
            }
        }
    }

    // ------------------------------------------------------------------ Aho-Corasick over bytes

    /// <summary>Byte-level Aho-Corasick with compact sorted child arrays (tens of thousands of patterns, one pass).</summary>
    private sealed class AhoCorasick
    {
        private readonly List<Dictionary<byte, int>> _build = new() { new() };
        private readonly List<List<int>> _out = new() { new() };
        private int[] _fail = Array.Empty<int>(), _dictLink = Array.Empty<int>();
        private int[] _childStart = Array.Empty<int>();
        private byte[] _childKey = Array.Empty<byte>();
        private int[] _childNode = Array.Empty<int>();
        private int[][] _outputs = Array.Empty<int[]>();
        private readonly int[] _root = new int[256];
        private bool _empty = true;

        private static readonly byte[] Lower = Enumerable.Range(0, 256).Select(b => (byte)(b is >= 'A' and <= 'Z' ? b + 32 : b)).ToArray();

        public void Add(byte[] pattern, int id)
        {
            if (pattern.Length == 0) return;
            var node = 0;
            foreach (var b in pattern)
            {
                if (!_build[node].TryGetValue(b, out var next))
                {
                    next = _build.Count;
                    _build.Add(new Dictionary<byte, int>());
                    _out.Add(new List<int>());
                    _build[node][b] = next;
                }
                node = next;
            }
            _out[node].Add(id);
            _empty = false;
        }

        public void Build()
        {
            var n = _build.Count;
            _fail = new int[n];
            _dictLink = new int[n];
            _childStart = new int[n + 1];
            var keys = new List<byte>();
            var nodes = new List<int>();
            for (int i = 0; i < n; i++)
            {
                _childStart[i] = keys.Count;
                foreach (var kv in _build[i].OrderBy(k => k.Key)) { keys.Add(kv.Key); nodes.Add(kv.Value); }
            }
            _childStart[n] = keys.Count;
            _childKey = keys.ToArray();
            _childNode = nodes.ToArray();
            _outputs = _out.Select(o => o.ToArray()).ToArray();

            var depth = new int[n];
            var queue = new Queue<int>();
            for (int b = 0; b < 256; b++)
            {
                var child = Child(0, (byte)b);
                _root[b] = child;
                if (child > 0) { _fail[child] = 0; depth[child] = 1; queue.Enqueue(child); }
            }
            while (queue.Count > 0)
            {
                var r = queue.Dequeue();
                for (int k = _childStart[r]; k < _childStart[r + 1]; k++)
                {
                    var b = _childKey[k];
                    var u = _childNode[k];
                    depth[u] = depth[r] + 1;
                    queue.Enqueue(u);
                    var f = _fail[r];
                    while (f > 0 && Child(f, b) < 0) f = _fail[f];
                    var fc = f == 0 ? _root[b] : Child(f, b);
                    _fail[u] = fc > 0 && fc != u ? fc : 0;
                    _dictLink[u] = _outputs[_fail[u]].Length > 0 ? _fail[u] : _dictLink[_fail[u]];
                }
            }
            _build.Clear();
            _out.Clear();
            BuildDense(depth);
        }

        private int Child(int node, byte b)
        {
            if (node == 0 && _root[b] != 0) return _root[b];
            int lo = _childStart[node], hi = _childStart[node + 1] - 1;
            while (lo <= hi)
            {
                var mid = (lo + hi) >> 1;
                var k = _childKey[mid];
                if (k == b) return _childNode[mid];
                if (k < b) lo = mid + 1; else hi = mid - 1;
            }
            return -1;
        }

        public void Search(byte[] data, bool fold, Action<int, int> onMatch)
        {
            if (_empty) return;
            var dense = _dense;
            var denseId = _denseId;
            var hasOut = _hasOut;
            var lower = fold ? Lower : Identity;
            var state = 0;
            for (int i = 0; i < data.Length; i++)
            {
                var b = lower[data[i]];
                int d = denseId[state];
                if (d >= 0) state = dense[(d << 8) | b];
                else state = Deep(state, b);
                if (hasOut[state]) Emit(state, i, onMatch);
            }
        }

        private static readonly byte[] Identity = Enumerable.Range(0, 256).Select(b => (byte)b).ToArray();

        private int Deep(int state, byte b)
        {
            while (true)
            {
                var next = Child(state, b);
                if (next > 0) return next;
                state = _fail[state];
                var d = _denseId[state];
                if (d >= 0) return _dense[(d << 8) | b];
            }
        }

        private void Emit(int state, int i, Action<int, int> onMatch)
        {
            for (var o = state; o > 0; o = _dictLink[o])
                foreach (var id in _outputs[o]) onMatch(id, i);
        }

        // Fully resolved transitions (failure links folded in) for the root and the shallow states where scanning
        // spends nearly all its time; deeper states use their sorted child arrays plus failure links.
        private int[] _dense = Array.Empty<int>();
        private int[] _denseId = Array.Empty<int>();
        private bool[] _hasOut = Array.Empty<bool>();
        // Measured on 120 MB of real programs with the 2,931-rule set: depth 4 = 111 MB of tables, depth 3 = 61 MB at the
        // same scan speed (depth 2 = 52 MB but ~9% slower). Matches are identical at every depth.
        internal static int DenseDepth = 3;

        private void BuildDense(int[] depth)
        {
            var n = depth.Length;
            _denseId = new int[n];
            var order = new List<int>();
            for (int i = 0; i < n; i++) _denseId[i] = -1;
            // breadth-first order guarantees a state's failure target (shallower) is resolved first
            var queue = new Queue<int>();
            queue.Enqueue(0);
            var seen = new bool[n];
            seen[0] = true;
            while (queue.Count > 0)
            {
                var u = queue.Dequeue();
                if (depth[u] <= DenseDepth) { _denseId[u] = order.Count; order.Add(u); }
                for (int k = _childStart[u]; k < _childStart[u + 1]; k++)
                    if (!seen[_childNode[k]]) { seen[_childNode[k]] = true; queue.Enqueue(_childNode[k]); }
            }
            _dense = new int[order.Count << 8];
            foreach (var u in order)
            {
                var row = _denseId[u] << 8;
                for (int b = 0; b < 256; b++)
                {
                    var c = Child(u, (byte)b);
                    _dense[row | b] = c > 0 ? c : u == 0 ? 0 : _dense[(_denseId[_fail[u]] << 8) | b];
                }
            }
            _hasOut = new bool[n];
            for (int i = 1; i < n; i++) _hasOut[i] = _outputs[i].Length > 0 || _dictLink[i] > 0;
        }
    }
}
