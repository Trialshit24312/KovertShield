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
}
