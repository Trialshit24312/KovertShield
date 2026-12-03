using System.Net;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace KovertShield.Core.Security;

/// <summary>
/// A small Sigma rule engine for SigmaHQ's Windows rules (converted by tools/sigma_convert.py). Events are plain
/// field → value maps; matching is case-insensitive unless a rule says "cased", wildcards and the contains / startswith /
/// endswith / all / re / cidr / exists / gt-lt modifiers work as in the Sigma spec, and conditions use and / or / not /
/// "1 of x*" / "all of x*". Rules: SigmaHQ, Detection Rule License 1.1.
/// </summary>
public sealed class SigmaLite
{
    public sealed class Rule
    {
        public string Id { get; init; } = "";
        public string Title { get; init; } = "";
        public string Description { get; init; } = "";
        public string Author { get; init; } = "";
        public string Level { get; init; } = "medium";
        public string Status { get; init; } = "";
        public string? Category { get; init; }
        public string? Service { get; init; }
        public IReadOnlyList<string> Attack { get; init; } = Array.Empty<string>();
        public IReadOnlyList<string> FalsePositives { get; init; } = Array.Empty<string>();
        public IReadOnlyList<string> Fields { get; init; } = Array.Empty<string>();
        internal Dictionary<string, Search> Det = new();
        internal Cond Condition = null!;

        public int LevelRank => Level switch { "critical" => 3, "high" => 2, "medium" => 1, _ => 0 };
    }

    private readonly List<Rule> _rules = new();
    private readonly Dictionary<string, List<Rule>> _byCategory = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, List<Rule>> _byService = new(StringComparer.OrdinalIgnoreCase);
    public IReadOnlyList<Rule> Rules => _rules;
    public string Commit { get; private set; } = "";
    public int Count => _rules.Count;

    public IReadOnlyList<Rule> ForCategory(string category) => _byCategory.TryGetValue(category, out var l) ? l : Array.Empty<Rule>();
    public IReadOnlyList<Rule> ForService(string service) => _byService.TryGetValue(service, out var l) ? l : Array.Empty<Rule>();
    public IEnumerable<string> Services => _byService.Keys;

    public static SigmaLite Load(Stream json)
    {
        using var doc = JsonDocument.Parse(json);
        var s = new SigmaLite();
        if (doc.RootElement.TryGetProperty("commit", out var c)) s.Commit = c.GetString() ?? "";
        foreach (var r in doc.RootElement.GetProperty("rules").EnumerateArray())
        {
            try { s.Add(r); }
            catch (Exception ex) { Log.Warn($"Sigma rule {r.GetProperty("title").GetString()} skipped: {ex.Message}"); }
        }
        return s;
    }

    private void Add(JsonElement r)
    {
        static string[] Strs(JsonElement e, string name) =>
            e.TryGetProperty(name, out var a) && a.ValueKind == JsonValueKind.Array ? a.EnumerateArray().Select(x => x.GetString() ?? "").ToArray() : Array.Empty<string>();
        var ls = r.GetProperty("ls");
        var rule = new Rule
        {
            Id = r.GetProperty("id").GetString() ?? "",
            Title = r.GetProperty("title").GetString() ?? "",
            Description = r.TryGetProperty("desc", out var d) ? d.GetString() ?? "" : "",
            Author = r.TryGetProperty("author", out var a) ? a.GetString() ?? "" : "",
            Level = r.GetProperty("level").GetString() ?? "medium",
            Status = r.TryGetProperty("status", out var st) ? st.GetString() ?? "" : "",
            Category = ls.TryGetProperty("category", out var cat) ? cat.GetString() : null,
            Service = ls.TryGetProperty("service", out var svc) ? svc.GetString() : null,
            Attack = Strs(r, "attack"),
            FalsePositives = Strs(r, "fp"),
            Fields = Strs(r, "fields"),
        };
        foreach (var p in r.GetProperty("det").EnumerateObject()) rule.Det[p.Name] = Search.Parse(p.Value);
        rule.Condition = Cond.Parse(r.GetProperty("cond"), rule.Det);
        _rules.Add(rule);
        if (rule.Category is { } c) Bucket(_byCategory, c).Add(rule);
        else if (rule.Service is { } sv) Bucket(_byService, sv).Add(rule);
    }

    private static List<Rule> Bucket(Dictionary<string, List<Rule>> map, string key)
    {
        if (!map.TryGetValue(key, out var l)) map[key] = l = new List<Rule>();
        return l;
    }

    /// <summary>Rules (from <paramref name="candidates"/>) that match the event. Rules referring to a field the source can't
    /// provide are skipped — a missing field must never make a "not filter" pass by accident.</summary>
    public static List<Rule> Match(IReadOnlyDictionary<string, string?> ev, IEnumerable<Rule> candidates, ISet<string>? available = null, int minLevel = 0) =>
        MatchPrepared(ev, Prepare(candidates, available, minLevel));

    /// <summary>Applies the field/level filter once, for sources that evaluate many events against the same rules.</summary>
    public static List<Rule> Prepare(IEnumerable<Rule> candidates, ISet<string>? available = null, int minLevel = 0) =>
        candidates.Where(r => r.LevelRank >= minLevel && (available is null || r.Fields.All(available.Contains))).ToList();

    public static List<Rule> MatchPrepared(IReadOnlyDictionary<string, string?> ev, List<Rule> rules)
    {
        var hits = new List<Rule>();
        var e = new Event(ev);
        foreach (var r in rules)
        {
            try { if (r.Condition.Eval(e)) hits.Add(r); }
            catch (RegexMatchTimeoutException) { }
        }
        return hits;
    }

    // ------------------------------------------------------------------ events

    internal sealed class Event
    {
        private readonly IReadOnlyDictionary<string, string?> _raw;
        private readonly Dictionary<string, string?> _lower = new(StringComparer.OrdinalIgnoreCase);
        private string? _all;
        public Event(IReadOnlyDictionary<string, string?> raw) => _raw = raw;

        public bool TryGet(string field, out string? value)
        {
            if (_raw.TryGetValue(field, out value)) return true;
            value = null;
            return false;
        }

        public string? Lower(string field)
        {
            if (_lower.TryGetValue(field, out var v)) return v;
            v = _raw.TryGetValue(field, out var raw) ? raw?.ToLowerInvariant() : null;
            _lower[field] = v;
            return v;
        }

        public string AllLower => _all ??= string.Join("\n", _raw.Values.Where(v => v is not null)).ToLowerInvariant();
        public string All => string.Join("\n", _raw.Values.Where(v => v is not null));
    }

    // ------------------------------------------------------------------ detection items

    internal sealed class ValueSpec
    {
        public string Op = "eq";
        public string V = "";
        public double Num;
        public bool Cased;
        public Regex? Rx;
        public (IPAddress Net, int Bits)? Cidr;

        public static ValueSpec Parse(JsonElement e)
        {
            var s = new ValueSpec { Op = e.GetProperty("o").GetString()! };
            if (e.TryGetProperty("c", out var c)) s.Cased = c.GetBoolean();
            if (e.TryGetProperty("v", out var v))
            {
                if (v.ValueKind == JsonValueKind.Number) { s.Num = v.GetDouble(); s.V = v.ToString(); }
                else s.V = v.GetString() ?? "";
            }
            switch (s.Op)
            {
                case "re":
                {
                    var flags = e.TryGetProperty("f", out var f) ? f.GetString() ?? "" : "";
                    var opts = RegexOptions.CultureInvariant | (flags.Contains('i') ? RegexOptions.IgnoreCase : 0) |
                               (flags.Contains('m') ? RegexOptions.Multiline : 0) | (flags.Contains('s') ? RegexOptions.Singleline : 0);
                    s.Rx = new Regex(s.V, opts, TimeSpan.FromMilliseconds(100));
                    break;
                }
                case "glob" when SimpleGlob(s):
                    break;
                case "glob":
                    s.Rx = new Regex("^" + GlobToRegex(s.V) + "$", RegexOptions.CultureInvariant | RegexOptions.Singleline | (s.Cased ? 0 : RegexOptions.IgnoreCase),
                        TimeSpan.FromMilliseconds(100));
                    break;
                case "cidr":
                {
                    var parts = s.V.Split('/');
                    s.Cidr = (IPAddress.Parse(parts[0]), int.Parse(parts[1]));
                    break;
                }
                case "lt" or "lte" or "gt" or "gte":
                    if (s.Num == 0) double.TryParse(s.V, System.Globalization.CultureInfo.InvariantCulture, out s.Num);
                    break;
            }
            return s;
        }

        /// <summary>"*abc*", "abc*" and "*abc" (no other wildcards or escapes) become contains / startswith / endswith.</summary>
        private static bool SimpleGlob(ValueSpec s)
        {
            var g = s.V;
            if (g.Contains('?') || g.Contains('\\') && Regex.IsMatch(g, @"\\[*?\\]")) return false;
            var inner = g.Trim('*');
            if (inner.Length == 0 || inner.Contains('*')) return false;
            bool lead = g.StartsWith('*'), trail = g.EndsWith('*');
            s.Op = lead && trail ? "con" : lead ? "ew" : trail ? "sw" : "eq";
            s.V = s.Cased ? inner : inner.ToLowerInvariant();
            return true;
        }

        /// <summary>Sigma wildcards: * any, ? one character, \ escapes * ? and \ (other backslashes are literal).</summary>
        internal static string GlobToRegex(string g)
        {
            var sb = new System.Text.StringBuilder();
            for (int i = 0; i < g.Length; i++)
            {
                var ch = g[i];
                if (ch == '\\' && i + 1 < g.Length && g[i + 1] is '*' or '?' or '\\') { sb.Append(Regex.Escape(g[i + 1].ToString())); i++; }
                else if (ch == '*') sb.Append(".*");
                else if (ch == '?') sb.Append('.');
                else sb.Append(Regex.Escape(ch.ToString()));
            }
            return sb.ToString();
        }

        public bool Matches(string? raw, string? lower)
        {
            if (Op == "null") return string.IsNullOrEmpty(raw);
            if (raw is null) return false;
            var val = Cased ? raw : lower ?? raw.ToLowerInvariant();
            switch (Op)
            {
                case "eq": return val == V;
                case "con": return val.Contains(V, StringComparison.Ordinal);
                case "sw": return val.StartsWith(V, StringComparison.Ordinal);
                case "ew": return val.EndsWith(V, StringComparison.Ordinal);
                case "glob": return Rx!.IsMatch(raw);
                case "re": return Rx!.IsMatch(raw);
                case "cidr":
                    return IPAddress.TryParse(raw, out var ip) && InNet(ip, Cidr!.Value.Net, Cidr!.Value.Bits);
                case "lt" or "lte" or "gt" or "gte":
                    if (!double.TryParse(raw, System.Globalization.NumberStyles.Any, System.Globalization.CultureInfo.InvariantCulture, out var n)) return false;
                    return Op switch { "lt" => n < Num, "lte" => n <= Num, "gt" => n > Num, _ => n >= Num };
                default: return false;
            }
        }

        private static bool InNet(IPAddress ip, IPAddress net, int bits)
        {
            if (ip.IsIPv4MappedToIPv6) ip = ip.MapToIPv4();
            var a = ip.GetAddressBytes();
            var b = net.GetAddressBytes();
            if (a.Length != b.Length) return false;
            for (int i = 0; i < a.Length && bits > 0; i++, bits -= 8)
            {
                var mask = bits >= 8 ? 0xFF : (0xFF << (8 - bits)) & 0xFF;
                if ((a[i] & mask) != (b[i] & mask)) return false;
            }
            return true;
        }
    }

    internal sealed class FieldCond
    {
        public string Field = "";
        public bool All;
        public bool? Exists;
        public ValueSpec[] Values = Array.Empty<ValueSpec>();

        public bool Eval(Event e)
        {
            var present = e.TryGet(Field, out var raw);
            if (Exists is { } x) return (present && !string.IsNullOrEmpty(raw)) == x;
            var lower = e.Lower(Field);
            if (!present) return Values.Any(v => v.Op == "null");
            return All ? Values.All(v => v.Matches(raw, lower)) : Values.Any(v => v.Matches(raw, lower));
        }
    }

    internal sealed class Search
    {
        public List<FieldCond[]> Maps = new();
        public ValueSpec[]? Keywords;

        public bool Eval(Event e)
        {
            if (Keywords is not null)
            {
                var all = e.All;
                var lower = e.AllLower;
                return Keywords.Any(k => k.Matches(all, lower));
            }
            foreach (var map in Maps)
            {
                var ok = true;
                foreach (var fc in map) if (!fc.Eval(e)) { ok = false; break; }
                if (ok) return true;
            }
            return false;
        }

        public static Search Parse(JsonElement e)
        {
            var s = new Search();
            if (e.TryGetProperty("kw", out var kw)) { s.Keywords = kw.EnumerateArray().Select(ValueSpec.Parse).ToArray(); return s; }
            foreach (var map in e.GetProperty("maps").EnumerateArray())
                s.Maps.Add(map.EnumerateArray().Select(f => new FieldCond
                {
                    Field = f.GetProperty("f").GetString()!,
                    All = f.TryGetProperty("all", out var all) && all.GetBoolean(),
                    Exists = f.TryGetProperty("x", out var x) ? x.GetBoolean() : null,
                    Values = f.TryGetProperty("v", out var v) ? v.EnumerateArray().Select(ValueSpec.Parse).ToArray() : Array.Empty<ValueSpec>(),
                }).ToArray());
            return s;
        }
    }

    internal abstract class Cond
    {
        public abstract bool Eval(Event e);

        public static Cond Parse(JsonElement n, Dictionary<string, Search> det)
        {
            var op = n[0].GetString();
            return op switch
            {
                "and" => new Fn(Parse(n[1], det), Parse(n[2], det), (a, b, e) => a.Eval(e) && b.Eval(e)),
                "or" => new Fn(Parse(n[1], det), Parse(n[2], det), (a, b, e) => a.Eval(e) || b.Eval(e)),
                "not" => new Fn(Parse(n[1], det), null, (a, _, e) => !a.Eval(e)),
                "id" => new Ref(new[] { det[n[1].GetString()!] }, any: true),
                "any" => new Ref(n[1].EnumerateArray().Select(x => det[x.GetString()!]).ToArray(), any: true),
                "all" => new Ref(n[1].EnumerateArray().Select(x => det[x.GetString()!]).ToArray(), any: false),
                _ => throw new InvalidDataException("condition " + op),
            };
        }

        private sealed class Fn : Cond
        {
            private readonly Cond _a; private readonly Cond? _b; private readonly Func<Cond, Cond, Event, bool> _f;
            public Fn(Cond a, Cond? b, Func<Cond, Cond, Event, bool> f) { _a = a; _b = b; _f = f; }
            public override bool Eval(Event e) => _f(_a, _b!, e);
        }

        private sealed class Ref : Cond
        {
            private readonly Search[] _s; private readonly bool _any;
            public Ref(Search[] s, bool any) { _s = s; _any = any; }
            public override bool Eval(Event e) => _any ? _s.Any(x => x.Eval(e)) : _s.All(x => x.Eval(e));
        }
    }
}
