using System.Text.Json;
using KovertShield.Core.Guard;
using KovertShield.Core.Ipc;
using KovertShield.Core.Security;
using KovertShield.Core.Tuning;

namespace KovertShield.Core.Service;

/// <summary>What the UI sees of one service-side Kovert Guard event. Acting on it is by <see cref="Id"/> only.</summary>
public sealed record ServiceEventDto(long Id, DateTime Time, string Kind, string Severity, int Score, string Title, string Detail,
    string? Path, IReadOnlyList<string> Reasons, string ActionLabel, bool CanAct, bool Resolved, string Action, string? VaultId,
    string Confidence = "Low", string Engine = "", int? LatencyMs = null);

/// <summary>One row of the network history, for the Network activity card.</summary>
public sealed record NetRecordDto(string Program, string RemoteIp, int RemotePort, DateTime FirstSeenUtc, DateTime LastSeenUtc, int Seen, string? Flag);

/// <summary>
/// The Kovert Service itself (runs as LocalSystem, see ADR 0001). Hosts the system half of Kovert Guard and a small,
/// allow-listed command set over the authenticated pipe. Independent of the Windows service plumbing so it can be tested.
/// </summary>
public sealed class ServiceCore : IDisposable
{
    private readonly List<(long Id, GuardEvent Event)> _events = new();
    private long _nextId;
    private IpcServer? _ipc;
    private DateTime _started;

    /// <summary>Set by the Windows service wrapper: stop with an error code so the service manager restarts the service.</summary>
    public static Action? RestartRequested { get; set; }

    public void Start()
    {
        AppPaths.Ensure();
        AppUpdater.InService = true;
        try { Elevation.Helper(Installer.InstallDir); } catch { } // keep the UAC helper in step with this version
        _started = DateTime.Now;
        Log.Info($"Kovert Service {AppInfo.VersionText} starting (data folder: {AppPaths.HardenReport}).");
        AuditLog.Write("service.start", "service", "info", $"Kovert Service {AppInfo.VersionText} started");
        KovertIntel.Load();
        ThreatIntel.Load();
        _ = Task.Run(() =>
        {
            var n = RecoveryVault.RecoverInterrupted();
            if (n > 0) Log.Warn($"Recovery Vault: {n} interrupted backup(s) finished at start.");
        });

        KovertGuard.Instance.Detected += OnDetected;
        ApplySettings();

        _ipc = new IpcServer(Environment.ProcessPath ?? Installer.InstalledExe);
        _ipc.Handle("ping", (_, _) => Task.FromResult<object?>(new { version = AppInfo.VersionText, pid = Environment.ProcessId, started = _started }), CommandTier.Read);
        _ipc.Handle("status", (_, _) => Task.FromResult<object?>(Status()), CommandTier.Read);
        _ipc.Handle("events.list", (args, _) => Task.FromResult<object?>(List(args)), CommandTier.Read);
        _ipc.Handle("events.act", ActAsync);
        // History page and reports (milestone 4). Read-only; routine pipe traffic (ipc.command) is left out of the audit list.
        _ipc.Handle("detections.list", (a, _) =>
        {
            var max = a is { ValueKind: JsonValueKind.Object } x && x.TryGetProperty("max", out var m) && m.TryGetInt32(out var n) ? Math.Clamp(n, 1, 5000) : 500;
            return Task.FromResult<object?>(Scanning.DetectionLog.Read(max));
        }, CommandTier.Read);
        _ipc.Handle("audit.list", (a, _) =>
        {
            var days = a is { ValueKind: JsonValueKind.Object } x && x.TryGetProperty("days", out var d) && d.TryGetInt32(out var n) ? Math.Clamp(n, 1, 365) : 30;
            return Task.FromResult<object?>(AuditLog.Read(days).Where(e => e.Type != "ipc.command").Take(2000).ToList());
        }, CommandTier.Read);
        _ipc.Handle("guard.metrics", (_, _) => Task.FromResult<object?>(KovertGuard.Instance.Metrics.Snapshot(KovertGuard.Instance.QueueDepth)), CommandTier.Read);
        _ipc.Handle("network.history", (_, _) => Task.FromResult<object?>(NetworkHistory.Recent(200)
            .Select(r => new NetRecordDto(r.Program, r.RemoteIp, r.RemotePort, r.FirstSeenUtc, r.LastSeenUtc, r.Seen, r.Flag)).ToList()), CommandTier.Read);
        _ipc.Handle("guard.reload", (_, _) => { ApplySettings(); return Task.FromResult<object?>(Status()); });
        _ipc.Handle("settings.set", SetSettings);
        new ScanHost().Register(_ipc);
        new ActionHost().Register(_ipc);
        _ipc.Start();
        _ = Task.Run(IntelLoopAsync);
    }

    private readonly CancellationTokenSource _stop = new();

    /// <summary>Fresh threat data every 6 hours (the app can't write the data folder when it runs as the user).</summary>
    private async Task IntelLoopAsync()
    {
        try { await Task.Delay(TimeSpan.FromMinutes(2), _stop.Token); } catch { return; }
        while (!_stop.IsCancellationRequested)
        {
            try
            {
                var (ok, msg) = await KovertIntel.UpdateAsync();
                (ok ? (Action<string>)Log.Info : Log.Warn)("Service intel refresh: " + msg);
                if (ok && KovertGuard.Instance.Running) KovertGuard.Instance.RetroHunt(); // servers listed since: did anything here talk to one?
            }
            catch (Exception ex) { Log.Warn("Service intel refresh failed: " + ex.Message); }
            try { await Task.Delay(TimeSpan.FromHours(6), _stop.Token); } catch { return; }
        }
    }

    public void Dispose()
    {
        _stop.Cancel();
        _ipc?.Dispose();
        KovertGuard.Instance.Detected -= OnDetected;
        KovertGuard.Instance.Stop();
        AuditLog.Write("service.stop", "service", "info", "Kovert Service stopped");
    }

    /// <summary>
    /// Saves settings for the app when it runs without administrator rights. Switching any Kovert Guard protection off
    /// needs an elevated caller (the app shows a UAC prompt), like turning off real-time protection in Defender.
    /// </summary>
    private Task<object?> SetSettings(JsonElement? args, IpcCaller caller)
    {
        var next = args is { ValueKind: JsonValueKind.Object } a && a.TryGetProperty("settings", out var s) && s.ValueKind == JsonValueKind.Object
            ? s.Deserialize<AppSettings>(IpcProtocol.Json) ?? throw new ArgumentException("Bad settings.") // same (camelCase) options the app sent with
            : throw new ArgumentException("settings.set needs the settings.");
        next.VaultRetentionDays = Math.Clamp(next.VaultRetentionDays, 1, 3650);
        var current = AppSettings.Load();
        if (AppSettings.LowersProtection(current, next) && !caller.Elevated) throw new IpcException(IpcServer.NeedsAdmin);
        next.WriteFile();
        AuditLog.Write("settings.set", "service", AppSettings.LowersProtection(current, next) ? "medium" : "info",
            AppSettings.LowersProtection(current, next) ? "Kovert Guard protection switched off" : "Settings changed",
            new Dictionary<string, string?> { ["by"] = caller.UserName, ["guard"] = $"{next.GuardOn}/{next.GuardFiles}/{next.GuardProcesses}/{next.GuardStartup}/{next.GuardAutoBlock}" });
        ApplySettings();
        return Task.FromResult<object?>(new { ok = true });
    }

    /// <summary>Settings live in the admin-only data folder; the UI asks for a reload after changing them.</summary>
    private void ApplySettings()
    {
        var s = AppSettings.Load();
        if (!s.GuardOn) { KovertGuard.Instance.Stop(); return; }
        KovertGuard.Instance.Start(new GuardOptions
        {
            Scope = GuardScope.SystemOnly,
            Files = s.GuardFiles,
            Processes = s.GuardProcesses,
            Startup = s.GuardStartup,
            AutoBlock = s.GuardAutoBlock,
        });
    }

    private void OnDetected(GuardEvent e)
    {
        lock (_events)
        {
            _events.Add((++_nextId, e));
            if (_events.Count > 300) _events.RemoveRange(0, _events.Count - 300);
        }
        AuditLog.Write("guard.event", "service", e.Severity.ToString().ToLowerInvariant(), e.Title,
            new Dictionary<string, string?> { ["path"] = e.Path, ["action"] = e.Action });
    }

    private static ServiceEventDto Dto(long id, GuardEvent e) => new(id, e.Time, e.Kind.ToString(), e.Severity.ToString(), e.Score, e.Title,
        e.Detail, e.Path, e.Reasons, e.ActionLabel, e.CanAct, e.Resolved, e.Action, e.VaultId, e.Confidence.ToString(), e.Engine, e.LatencyMs);

    private object Status()
    {
        var g = KovertGuard.Instance;
        return new
        {
            version = AppInfo.VersionText,
            uptimeMinutes = (int)(DateTime.Now - _started).TotalMinutes,
            guardRunning = g.Running,
            guardHealthy = g.Healthy,
            guardStatus = g.StatusText,
            guardProblems = g.HealthText,
            processMode = g.ProcessMode,
            scope = g.Options.Scope.ToString(),
            profiles = g.Profiles.Select(p => new { p.UserName, p.HiveLoaded }).ToList(),
            filesChecked = g.FilesChecked,
            engine = Scanning.EngineInfo.Version,
            metrics = g.Metrics.Snapshot(g.QueueDepth),
            networkHistory = NetworkHistory.Count,
            events = _events.Count,
            logFile = AppPaths.LogFile,
            logWriteError = Log.LastWriteError,
            recentErrors = Log.RecentErrors.Reverse().Take(10).ToList(),
        };
    }

    private object List(JsonElement? args)
    {
        long since = args is { } a && a.ValueKind == JsonValueKind.Object && a.TryGetProperty("since", out var s) && s.TryGetInt64(out var v) ? v : 0;
        lock (_events) return _events.Where(x => x.Id > since).Take(100).Select(x => Dto(x.Id, x.Event)).ToList();
    }

    /// <summary>Runs the fix the service itself attached to event <c>id</c>. The UI never supplies a path or action.</summary>
    private async Task<object?> ActAsync(JsonElement? args, IpcCaller caller)
    {
        if (args is not { } a || a.ValueKind != JsonValueKind.Object || !a.TryGetProperty("id", out var idEl) || !idEl.TryGetInt64(out var id))
            throw new ArgumentException("events.act needs a numeric id.");
        GuardEvent? e;
        lock (_events) e = _events.FirstOrDefault(x => x.Id == id).Event;
        if (e is null) throw new KeyNotFoundException("No such event.");
        if (!e.CanAct) return new { ok = false, message = "Nothing to do for this event.", ev = Dto(id, e) };
        var r = await KovertGuard.Instance.QuarantineAsync(e);
        AuditLog.Write("guard.act", "service", "info", $"{e.ActionLabel}: {e.Title}",
            new Dictionary<string, string?> { ["by"] = caller.UserName, ["ok"] = r.Success.ToString(), ["result"] = r.Message, ["path"] = e.Path });
        return new { ok = r.Success, message = r.Message, ev = Dto(id, e) };
    }
}
