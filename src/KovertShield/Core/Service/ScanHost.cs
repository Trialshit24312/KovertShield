using System.Text.Json;
using KovertShield.Core.Ipc;
using KovertShield.Core.Scanning;
using KovertShield.Core.Security;
using KovertShield.Core.Tuning;

namespace KovertShield.Core.Service;

public sealed record ScanStartDto(string Mode, string? CustomPath, bool UpdateDefinitions, bool VerifyWithDefender, bool IncludeCleanup);
public sealed record FindingDto(int Id, string Key, string Area, string Severity, int Score, string Title, string Detail,
    string? Location, IReadOnlyList<string> Reasons, string? FixLabel, bool ManualOnly = false);
public sealed record PhaseDto(int Index, string Status, string? Detail, string? Error = null);
public sealed record ScanPollDto(string Id, string Phase, string Item, double Percent, int FilesScanned,
    List<PhaseDto> Phases, List<FindingDto> Findings, bool Done, ScanSummary? Summary, string? Error);
public sealed record FixOutcomeDto(int Id, bool Ok, string Message);

/// <summary>
/// Scans and fixes run here, inside the Kovert Service, for the user who asked (their folders and HKCU via
/// <see cref="UserContext"/>). The app only ever sends "start a scan", "what's new" and "fix finding #n of scan X":
/// the fix itself is the one the scan attached to that finding, never something the app describes.
/// </summary>
public sealed class ScanHost
{
    private sealed class Session
    {
        public string Id = Guid.NewGuid().ToString("N");
        public required UserProfile Profile;
        public required string OwnerSid;
        public readonly CancellationTokenSource Cts = new();
        public readonly List<Finding> Findings = new();
        public readonly Dictionary<int, PhaseDto> Phases = new();
        public string Phase = "", Item = "";
        public double Percent;
        public ScanContext? Ctx;
        public ScanSummary? Summary;
        public string? Error;
        public bool Done;
        public DateTime Finished = DateTime.MaxValue;
        public bool RestorePointDone;
    }

    private readonly Dictionary<string, Session> _sessions = new();

    public void Register(IpcServer ipc)
    {
        ipc.Handle("scan.start", StartAsync);
        ipc.Handle("scan.poll", (a, c) => Task.FromResult<object?>(Poll(a, c)), CommandTier.Read);
        ipc.Handle("scan.cancel", (a, c) => { Get(a, c).Cts.Cancel(); return Task.FromResult<object?>(true); });
        ipc.Handle("scan.fix", FixAsync);
        ipc.Handle("vault.list", (_, c) => Task.FromResult<object?>(VisibleVault(c)), CommandTier.Read);
        ipc.Handle("vault.restore", (a, c) => VaultAsync(a, c, restore: true), CommandTier.Reduce);
        ipc.Handle("vault.delete", (a, c) => VaultAsync(a, c, restore: false), CommandTier.Reduce);
        ipc.Handle("vault.purge", (a, c) =>
        {
            var days = a is { ValueKind: JsonValueKind.Object } x && x.TryGetProperty("days", out var d) && d.TryGetInt32(out var n) ? Math.Clamp(n, 1, 3650) : 30;
            var removed = RecoveryVault.PurgeOlderThan(days);
            AuditLog.Write("vault.purge", "service", "info", $"Removed {Fmt.Count(removed, "backup")} older than {days} days", new Dictionary<string, string?> { ["by"] = c.UserName });
            return Task.FromResult<object?>(new { removed });
        }, CommandTier.Reduce);
    }

    /// <summary>
    /// Backups the caller may see: administrators see all of them; anyone else sees system-wide ones and their own,
    /// never items taken from another user's profile folder or registry hive (their paths alone are private).
    /// </summary>
    private static List<VaultEntry> VisibleVault(IpcCaller caller)
    {
        var all = RecoveryVault.List();
        if (caller.Elevated) return all;
        var profiles = UserProfiles.All();
        var mine = profiles.FirstOrDefault(p => p.Sid == caller.UserSid);
        return all.Where(e => VisibleTo(e, mine, profiles)).ToList();
    }

    internal static bool VisibleTo(VaultEntry e, UserProfile? mine, IReadOnlyList<UserProfile> profiles)
    {
        foreach (var r in e.Records)
        {
            var o = r.Original ?? "";
            foreach (var p in profiles)
            {
                if (mine is not null && p.Sid == mine.Sid) continue;
                var root = p.Root.TrimEnd('\\') + "\\";
                if (o.StartsWith(root, StringComparison.OrdinalIgnoreCase)) return false;
                if (o.Contains(p.Sid, StringComparison.OrdinalIgnoreCase)) return false; // HKU\<sid>\... registry items
            }
        }
        return true;
    }

    /// <summary>The caller's own profile; the service acts for them and only them.</summary>
    public static UserProfile ProfileOf(IpcCaller caller)
    {
        var p = UserProfiles.All().FirstOrDefault(x => x.Sid == caller.UserSid);
        if (p is null || !p.HiveLoaded) throw new IpcException("Couldn't find your signed-in user profile.");
        return p;
    }

    private Task<object?> StartAsync(JsonElement? args, IpcCaller caller)
    {
        var req = args?.Deserialize<ScanStartDto>(IpcProtocol.Json) ?? throw new ArgumentException("scan.start needs options.");
        if (!Enum.TryParse<ScanMode>(req.Mode, out var mode)) throw new ArgumentException("Unknown scan mode.");
        if (mode == ScanMode.Custom && (req.CustomPath is null || !Path.IsPathRooted(req.CustomPath) || !Directory.Exists(req.CustomPath)))
            throw new ArgumentException("Custom scans need an existing folder.");
        var profile = ProfileOf(caller);
        lock (_sessions)
        {
            foreach (var old in _sessions.Values.Where(s => s.Done && DateTime.Now - s.Finished > TimeSpan.FromHours(2)).ToList())
                _sessions.Remove(old.Id);
            if (_sessions.Values.Any(s => !s.Done && s.OwnerSid == profile.Sid)) throw new IpcException("A scan is already running.");
        }
        var session = new Session { Profile = profile, OwnerSid = profile.Sid };
        lock (_sessions) _sessions[session.Id] = session;
        AuditLog.Write("scan.start", "service", "info", $"{mode} scan for {profile.UserName}", new Dictionary<string, string?> { ["by"] = caller.UserName });

        _ = Task.Run(async () =>
        {
            Ipc.IpcProtocol.RevertToSelf(); // the scan must run as the service itself, never with a client token
            using var _ = UserContext.Use(profile);
            try
            {
                var options = new ScanOptions
                {
                    Mode = mode, CustomPath = req.CustomPath, UpdateDefinitions = req.UpdateDefinitions,
                    VerifyWithDefender = req.VerifyWithDefender, IncludeRegistryCleanup = req.IncludeCleanup,
                };
                var modules = ScanEngine.CreateModules();
                var phaseIndex = 0;
                var progress = new SyncProgress<ScanProgress>(p =>
                {
                    session.Phase = p.Phase;
                    session.Item = p.Item;
                    var inPhase = p.Percent >= 0 ? p.Percent / 100.0 : 0.5;
                    session.Percent = Math.Min(100, (phaseIndex + inPhase) * 100.0 / modules.Count);
                });
                var ctx = new ScanContext(options, progress, session.Cts.Token);
                session.Ctx = ctx;
                ctx.FindingAdded += f => { lock (session.Findings) session.Findings.Add(f); };
                var engine = new ScanEngine();
                engine.PhaseChanged += (i, status, detail) =>
                {
                    phaseIndex = i;
                    lock (session.Phases) session.Phases[i] = new PhaseDto(i, status.ToString(), detail, engine.Errors.TryGetValue(i, out var err) ? err : null);
                    if (status == PhaseStatus.Done) session.Percent = (i + 1) * 100.0 / modules.Count;
                };
                session.Summary = await engine.RunAsync(ctx, modules);
                session.Percent = 100;
            }
            catch (Exception ex)
            {
                session.Error = ex.Message;
                Log.Error("Service scan failed", ex);
            }
            finally
            {
                session.Done = true;
                session.Finished = DateTime.Now;
                AuditLog.Write("scan.done", "service", "info", $"Scan for {profile.UserName} finished: {Fmt.Count(session.Findings.Count, "finding")}" + (session.Error is null ? "" : " — error: " + session.Error));
            }
        });
        return Task.FromResult<object?>(new { id = session.Id });
    }

    private Session Get(JsonElement? args, IpcCaller caller)
    {
        var id = args is { ValueKind: JsonValueKind.Object } a && a.TryGetProperty("id", out var v) ? v.GetString() : null;
        Session? s;
        lock (_sessions) s = id is null ? null : _sessions.GetValueOrDefault(id);
        if (s is null) throw new KeyNotFoundException("No such scan.");
        if (s.OwnerSid != caller.UserSid) throw new IpcException("That scan belongs to another user.");
        return s;
    }

    private static FindingDto Dto(int id, Finding f) =>
        new(id, f.Key, f.Area.ToString(), f.Severity.ToString(), f.Score, f.Title, f.Detail, f.Location, f.Reasons, f.Fix?.Label, f.ManualOnly);

    private ScanPollDto Poll(JsonElement? args, IpcCaller caller)
    {
        var s = Get(args, caller);
        var from = args is { } a && a.TryGetProperty("from", out var f) && f.TryGetInt32(out var n) ? Math.Max(0, n) : 0;
        List<FindingDto> findings;
        lock (s.Findings) findings = s.Findings.Skip(from).Take(60).Select((x, i) => Dto(from + i, x)).ToList();
        List<PhaseDto> phases;
        lock (s.Phases) phases = s.Phases.Values.OrderBy(p => p.Index).ToList();
        return new ScanPollDto(s.Id, s.Phase, s.Item, s.Percent, s.Ctx?.FilesScanned ?? 0, phases, findings,
            s.Done && from + findings.Count >= s.Findings.Count, s.Done ? s.Summary : null, s.Error);
    }

    private async Task<object?> FixAsync(JsonElement? args, IpcCaller caller)
    {
        var s = Get(args, caller);
        var ids = args is { } a && a.TryGetProperty("findings", out var arr) && arr.ValueKind == JsonValueKind.Array
            ? arr.EnumerateArray().Where(x => x.TryGetInt32(out _)).Select(x => x.GetInt32()).Distinct().ToList()
            : throw new ArgumentException("scan.fix needs a list of finding numbers.");
        var results = new List<FixOutcomeDto>();
        using var ctx = UserContext.Use(s.Profile);
        if (!s.RestorePointDone && AppSettings.Load().CreateRestorePoint)
        {
            s.RestorePointDone = true;
            await RestorePoint.EnsureAsync("Kovert Shield scan fixes");
        }
        foreach (var id in ids)
        {
            Finding? f;
            lock (s.Findings) f = id >= 0 && id < s.Findings.Count ? s.Findings[id] : null;
            if (f?.Fix is null) { results.Add(new FixOutcomeDto(id, false, "Nothing to fix.")); continue; }
            FixResult r;
            try { r = await f.Fix.Run(CancellationToken.None); }
            catch (Exception ex) { r = FixResult.Fail(ex.Message); }
            results.Add(new FixOutcomeDto(id, r.Success, r.Message));
            AuditLog.Write("scan.fix", "service", r.Success ? "info" : "warn", $"{f.Fix.Label}: {f.Title}",
                new Dictionary<string, string?> { ["by"] = caller.UserName, ["location"] = f.Location, ["result"] = r.Message });
        }
        return results;
    }

    private static async Task<object?> VaultAsync(JsonElement? args, IpcCaller caller, bool restore)
    {
        var id = args is { ValueKind: JsonValueKind.Object } a && a.TryGetProperty("id", out var v) ? v.GetString() : null;
        if (string.IsNullOrEmpty(id) || RecoveryVault.List().All(e => e.Id != id)) throw new KeyNotFoundException("No such vault entry.");
        FixResult r;
        if (restore)
        {
            using var ctx = UserContext.Use(ProfileOf(caller));
            // Write with the caller's own permissions (AVGater lesson): a folder swapped for a link into System32 then
            // just fails with "access denied" instead of letting SYSTEM drop a file there.
            using var token = IpcProtocol.ImpersonationTokenOf(caller.Pid)
                              ?? throw new IpcException("Couldn't take on your account's permissions, so nothing was restored.");
            r = await System.Security.Principal.WindowsIdentity.RunImpersonatedAsync(token, () => RecoveryVault.RestoreAsync(id));
        }
        else r = RecoveryVault.Delete(id);
        AuditLog.Write(restore ? "vault.restore" : "vault.delete", "service", "info", r.Message,
            new Dictionary<string, string?> { ["by"] = caller.UserName, ["entry"] = id });
        return new { ok = r.Success, message = r.Message };
    }

    /// <summary>IProgress that runs inline (no synchronization context in the service).</summary>
    private sealed class SyncProgress<T>(Action<T> report) : IProgress<T>
    {
        public void Report(T value) => report(value);
    }
}
