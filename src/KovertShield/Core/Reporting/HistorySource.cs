using KovertShield.Core.Guard;
using KovertShield.Core.Ipc;
using KovertShield.Core.Scanning;
using KovertShield.Core.Security;

namespace KovertShield.Core.Reporting;

/// <summary>Everything the History page and reports are built from, for one period.</summary>
public sealed record HistorySnapshot(
    List<Detection> Detections, List<AuditItem> Audit, List<VaultEntry> Vault, List<NetRecord> Network, GuardMetricsDto? Metrics, List<string> Problems);

/// <summary>
/// Collects history from wherever it lives: the Kovert Service (system-wide detections, audit log, network history)
/// when the app runs as the user, the state folder when it runs as administrator, and the user's own detection log
/// (alerts from the user's own Guard) either way.
/// </summary>
public static class HistorySource
{
    public const int MaxDetections = 2000;

    public static async Task<HistorySnapshot> LoadAsync(DateTime fromUtc, CancellationToken ct = default)
    {
        var problems = new List<string>();
        var detections = new List<Detection>();
        var audit = new List<AuditItem>();
        var network = new List<NetRecord>();
        GuardMetricsDto? metrics = null;
        var days = (int)Math.Ceiling(Math.Max(1, (DateTime.UtcNow - fromUtc).TotalDays));

        // Without administrator rights the state and log folders aren't readable: the service is the only source.
        if (ServiceActions.InUse || !AppInfo.IsAdmin)
        {
            try { detections.AddRange(await ServiceClient.CallAsync<List<Detection>>("detections.list", new { max = MaxDetections }, 15000, ct) ?? new()); }
            catch (Exception ex) { problems.Add("Detections from the Kovert Service: " + ex.Message); }
            try { audit.AddRange(await ServiceClient.CallAsync<List<AuditItem>>("audit.list", new { days }, 15000, ct) ?? new()); }
            catch (Exception ex) { problems.Add("Audit log from the Kovert Service: " + ex.Message); }
            try
            {
                network.AddRange((await ServiceClient.CallAsync<List<Service.NetRecordDto>>("network.history", null, 15000, ct) ?? new())
                    .Select(r => new NetRecord(r.Program, r.RemoteIp, r.RemotePort, r.FirstSeenUtc, r.LastSeenUtc, r.Seen, r.Flag)));
            }
            catch (Exception ex) { problems.Add("Network history from the Kovert Service: " + ex.Message); }
            try { metrics = await ServiceClient.CallAsync<GuardMetricsDto>("guard.metrics", null, 5000, ct); } catch { }
            if (!AppInfo.IsAdmin) detections.AddRange(DetectionLog.ReadFrom(AppPaths.UserState, MaxDetections)); // the user's own Guard
        }
        else
        {
            detections.AddRange(DetectionLog.Read(MaxDetections));
            if (AppInfo.IsAdmin) audit.AddRange(AuditLog.Read(days));
            network.AddRange(NetworkHistory.Recent(NetworkHistory.MaxRecords));
            var g = KovertGuard.Instance;
            metrics = g.Running ? g.Metrics.Snapshot(g.QueueDepth) : null;
        }

        List<VaultEntry> vault;
        try { vault = await Task.Run(RecoveryVault.List, ct); }
        catch (Exception ex) { vault = new(); problems.Add("Recovery Vault: " + ex.Message); }

        var dets = detections
            .Where(d => d.Time.ToUniversalTime() >= fromUtc)
            .GroupBy(d => (d.Id, d.Time))
            .Select(g => g.First())
            .OrderByDescending(d => d.Time)
            .ToList();
        return new HistorySnapshot(dets, audit.Where(a => a.Time >= fromUtc).ToList(), vault, network, metrics, problems);
    }

    public static ReportData Report(HistorySnapshot s, DateTime fromUtc, string protection)
    {
        var incidents = IncidentBuilder.Build(s.Detections, s.Vault, s.Network, s.Audit);
        return new ReportData(DateTime.UtcNow, fromUtc, DateTime.UtcNow, Environment.MachineName, AppInfo.VersionText, EngineInfo.Version,
            KovertIntel.Updated, incidents, s.Detections, IntelSources.Status(),
            s.Network.Where(n => n.Flag is not null).ToList(), s.Metrics, protection);
    }
}
