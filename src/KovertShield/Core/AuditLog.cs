using System.Text.Json;

namespace KovertShield.Core;

/// <summary>
/// Security audit trail: one JSON object per line in C:\ProgramData\KovertShield\Logs\audit-YYYYMMDD.jsonl
/// (admin-only folder). Records who asked the service for what, and every privileged action and its result.
/// </summary>
public static class AuditLog
{
    private static readonly object Lock = new();
    public static string FilePath => Path.Combine(AppPaths.SharedLogs, $"audit-{DateTime.UtcNow:yyyyMMdd}.jsonl");

    public static void Write(string type, string component, string severity, string message, IReadOnlyDictionary<string, string?>? data = null)
    {
        try
        {
            var line = JsonSerializer.Serialize(new
            {
                time = DateTime.UtcNow.ToString("o"),
                type,
                component,
                severity,
                message,
                data,
                pid = Environment.ProcessId,
                user = Environment.UserName,
            });
            lock (Lock)
            {
                Directory.CreateDirectory(AppPaths.SharedLogs);
                File.AppendAllText(FilePath, line + "\n");
            }
        }
        catch (Exception ex) { Log.Warn("Audit log write failed: " + ex.Message); }
    }

    /// <summary>The audit log's entries from the last <paramref name="days"/> days, newest first (unreadable lines skipped).</summary>
    public static List<AuditItem> Read(int days = 30, int max = 2000)
    {
        var list = new List<AuditItem>();
        try
        {
            if (!Directory.Exists(AppPaths.SharedLogs)) return list;
            var cutoff = DateTime.UtcNow.AddDays(-days);
            foreach (var file in Directory.GetFiles(AppPaths.SharedLogs, "audit-*.jsonl").OrderByDescending(f => f))
            {
                if (list.Count >= max) break;
                if (File.GetLastWriteTimeUtc(file) < cutoff) continue;
                string[] lines;
                lock (Lock)
                    using (var fs = new FileStream(file, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
                    using (var sr = new StreamReader(fs))
                        lines = sr.ReadToEnd().Split('\n', StringSplitOptions.RemoveEmptyEntries);
                foreach (var line in lines.Reverse())
                {
                    if (list.Count >= max) break;
                    if (AuditItem.Parse(line) is { } a && a.Time >= cutoff) list.Add(a);
                }
            }
        }
        catch (Exception ex) { Log.Warn("Audit log unreadable: " + ex.Message); }
        return list.OrderByDescending(a => a.Time).ToList();
    }
}

/// <summary>One audit log entry.</summary>
public sealed record AuditItem(DateTime Time, string Type, string Component, string Severity, string Message, IReadOnlyDictionary<string, string?> Data, string? User)
{
    public static AuditItem? Parse(string line)
    {
        try
        {
            using var doc = JsonDocument.Parse(line);
            var r = doc.RootElement;
            var data = new Dictionary<string, string?>();
            if (r.TryGetProperty("data", out var d) && d.ValueKind == JsonValueKind.Object)
                foreach (var p in d.EnumerateObject()) data[p.Name] = p.Value.ValueKind == JsonValueKind.String ? p.Value.GetString() : p.Value.ToString();
            string S(string n) => r.TryGetProperty(n, out var v) && v.ValueKind == JsonValueKind.String ? v.GetString() ?? "" : "";
            if (!DateTime.TryParse(S("time"), null, System.Globalization.DateTimeStyles.RoundtripKind, out var t)) return null;
            return new AuditItem(t.ToUniversalTime(), S("type"), S("component"), S("severity"), S("message"), data, S("user"));
        }
        catch (JsonException) { return null; }
    }
}
