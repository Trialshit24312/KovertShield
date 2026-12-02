using System.Text.Json;
using KovertShield.Core.Guard;
using KovertShield.Core.Util;

namespace KovertShield.Core.Security;

public sealed record BadLookup(string Name, string ListedAs, string Address);

/// <summary>
/// Windows keeps recently looked-up domain names in its DNS cache. If any of them is on the malware/phishing block list,
/// something on this PC (a browser tab or a program) actually reached out to it — a strong sign of infection or of a
/// phishing page being opened, even when no file is left to find. Entries that resolve to 0.0.0.0 are Web Shield's own
/// blocks (from the hosts file) and are ignored.
/// </summary>
public static class DnsHistory
{
    private static HashSet<string>? _list;
    private static DateTime _listLoaded;

    private static HashSet<string> List()
    {
        if (_list is null || (DateTime.UtcNow - _listLoaded).TotalMinutes > 30)
        {
            _list = new HashSet<string>(WebShield.LoadList(), StringComparer.OrdinalIgnoreCase);
            _listLoaded = DateTime.UtcNow;
        }
        return _list;
    }

    /// <summary>The listed domain this name falls under (itself or a parent domain), or null.</summary>
    public static string? Listed(string name, HashSet<string>? list = null)
    {
        list ??= List();
        var n = name.Trim().TrimEnd('.').ToLowerInvariant();
        for (int i = 0; i < 4 && n.Contains('.'); i++)
        {
            if (list.Contains(n)) return n;
            n = n[(n.IndexOf('.') + 1)..];
        }
        return null;
    }

    public static async Task<List<BadLookup>> FindAsync(CancellationToken ct = default)
    {
        var result = new List<BadLookup>();
        var list = List();
        if (list.Count == 0) return result;
        var j = await PowerShell.JsonAsync(
            "Get-DnsClientCache -ErrorAction SilentlyContinue | Where-Object { $_.Type -in 1,5,28 -and $_.Status -eq 0 } | " +
            "Select-Object @{n='Name';e={$_.Entry}}, @{n='Data';e={$_.Data}} | ConvertTo-Json -Compress",
            TimeSpan.FromSeconds(30), ct);
        if (j is not { } root) return result;
        IEnumerable<JsonElement> items = root.ValueKind == JsonValueKind.Array ? root.EnumerateArray() : new[] { root };
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var it in items)
        {
            var name = it.TryGetProperty("Name", out var n) ? n.GetString() ?? "" : "";
            var data = it.TryGetProperty("Data", out var d) ? d.ToString() : "";
            if (name.Length == 0 || data is "0.0.0.0" or "::" or "127.0.0.1") continue; // Web Shield / sinkholed
            if (Listed(name, list) is not { } hit || !seen.Add(name)) continue;
            result.Add(new BadLookup(name, hit, data));
        }
        return result;
    }
}
