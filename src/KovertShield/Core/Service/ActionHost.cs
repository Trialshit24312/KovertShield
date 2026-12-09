using System.Text.Json;
using KovertShield.Core.Guard;
using KovertShield.Core.Ipc;
using KovertShield.Core.Security;
using KovertShield.Core.Tuning;
using KovertShield.Core.Tuning.Tweaks;

namespace KovertShield.Core.Service;

public sealed record JunkDto(string Name, long Bytes, int Files);
public sealed record ActionResultDto(bool Ok, string Message);

/// <summary>
/// Stage 2.4: the privileged actions behind Web Shield, per-program firewall blocks, junk cleanup, machine-wide tweaks and
/// updates, as Kovert Service commands. Everything is named by ID (a tweak ID, a cleanup category name) or, for the firewall,
/// by a program path that's re-checked here; nothing runs an arbitrary command, path or registry value.
/// Per-user work that needs the user's session (mouse/display/NVIDIA tweaks, Store app and desktop program removal)
/// stays in the app.
/// </summary>
public sealed class ActionHost
{
    private readonly SemaphoreSlim _hwLock = new(1, 1);
    private HardwareProfile? _hw;
    private List<Tweak>? _tweaks;

    public void Register(IpcServer ipc)
    {
        ipc.Handle("webshield.status", (_, _) => Task.FromResult<object?>(new { enabled = WebShield.IsEnabled, blocked = WebShield.BlockedCount }), CommandTier.Read);
        ipc.Handle("webshield.on", (_, c) => Run("webshield.on", c, () => WebShield.EnableAsync()));
        ipc.Handle("webshield.off", (_, c) => Run("webshield.off", c, WebShield.DisableAsync), CommandTier.Reduce);

        ipc.Handle("firewall.list", (_, _) => Task.FromResult<object?>(AppFirewall.BlockedApps().ToList()), CommandTier.Read);
        ipc.Handle("firewall.block", (a, c) =>
        {
            var exe = ProgramPath(a);
            if (!AppFirewall.CanBlock(exe)) throw new ArgumentException("That program can't be blocked.");
            return Run("firewall.block", c, () => AppFirewall.BlockAsync(exe), exe);
        });
        ipc.Handle("firewall.unblock", (a, c) =>
        {
            var exe = ProgramPath(a, mustExist: false);
            // Only remove blocks Kovert Shield made itself.
            if (!AppFirewall.BlockedApps().Contains(exe, StringComparer.OrdinalIgnoreCase)) throw new KeyNotFoundException("Kovert Shield isn't blocking that program.");
            return Run("firewall.unblock", c, () => AppFirewall.UnblockAsync(exe), exe);
        }, CommandTier.Reduce);

        ipc.Handle("junk.analyze", JunkAnalyzeAsync, CommandTier.Read);
        ipc.Handle("junk.clean", JunkCleanAsync);

        ipc.Handle("tweak.apply", (a, c) => TweakAsync(a, c, apply: true));
        ipc.Handle("tweak.revert", (a, c) => TweakAsync(a, c, apply: false));

        ipc.Handle("update.install", UpdateAsync);

        // Drivers: Windows Update only, re-checked here; the request names an update or packages, never a file.
        ipc.Handle("drivers.scan", async (_, _) => (object?)new DriverScanDto(await DriverUpdates.SearchAsync(), await DriverUpdates.PackagesAsync()), CommandTier.Read);
        ipc.Handle("drivers.install", (a, c) => Run("drivers.install", c, () => DriverUpdates.InstallAsync(Str(a, "id") ?? ""), Str(a, "id")));
        ipc.Handle("drivers.clean", (a, c) => Run("drivers.clean", c, () => DriverUpdates.RemoveOldAsync(Names(a).ToList())));

        // App removal, running as the user: the service only backs the app up (found in its own list for this user, by ID).
        ipc.Handle("apps.backup", async (a, c) =>
        {
            var kind = Str(a, "kind");
            var identity = Str(a, "identity");
            if (string.IsNullOrWhiteSpace(identity) || identity.Length > 300) throw new ArgumentException("An app is needed.");
            using var _ = UserContext.Use(ScanHost.ProfileOf(c));
            BloatItem? Find(IEnumerable<BloatItem> list) => list.FirstOrDefault(i => i.Identity == identity && i.Kind.ToString() == kind);
            var item = Find(await BloatCatalog.ScanAsync(userSid: c.UserSid)) ?? Find(await InstalledApps.ListAsync(userSid: c.UserSid))
                       ?? throw new KeyNotFoundException("That app isn't installed for you.");
            if (item.Name.Contains("Kovert Shield", StringComparison.OrdinalIgnoreCase)) throw new ArgumentException("Uninstall Kovert Shield from Windows Settings.");
            return await Run("apps.backup", c, () => SafeOps.WithVaultAsync($"Bloatware: {item.Name}", "Bloatware", item.Note, async tx =>
            {
                await BloatCatalog.BackupAsync(item, tx);
                return FixResult.Ok($"Backed up {item.Name}.");
            }), item.Name);
        });

        // Protection page: Defender switches by ID (turning one off lowers protection) and exclusion removal.
        ipc.Handle("defender.on", (a, c) => Run("defender.on", c, () => DefenderControls.SetAsync(Switch(a), true), Switch(a).Id));
        ipc.Handle("defender.off", (a, c) => Run("defender.off", c, () => DefenderControls.SetAsync(Switch(a), false), Switch(a).Id), CommandTier.Reduce);
        ipc.Handle("defender.update", (_, c) => Run("defender.update", c, () => Defender.UpdateSignaturesAsync()));
        ipc.Handle("defender.exclusion.remove", (a, c) =>
        {
            var kind = Str(a, "kind");
            var value = Str(a, "value");
            if (kind is not ("Path" or "Process" or "Extension" or "IpAddress") || string.IsNullOrWhiteSpace(value) || value.Length > 1024)
                throw new ArgumentException("An exclusion kind and value are needed.");
            return Run("defender.exclusion.remove", c, () => DefenderControls.RemoveExclusionAsync(kind, value), $"{kind}: {value}");
        });
        ipc.Handle("restorepoint.create", async (a, c) =>
        {
            var what = a is { ValueKind: JsonValueKind.Object } x && x.TryGetProperty("description", out var d) && d.GetString() is { Length: > 0 and <= 80 } s
                ? s : "Kovert Shield changes";
            return await Run("restorepoint.create", c, () => RestorePoint.EnsureAsync(what));
        });
    }

    private static async Task<object?> Run(string what, IpcCaller caller, Func<Task<FixResult>> action, string? target = null)
    {
        var r = await action();
        AuditLog.Write(what, "service", r.Success ? "info" : "warn", r.Message,
            new Dictionary<string, string?> { ["by"] = caller.UserName, ["target"] = target });
        return new ActionResultDto(r.Success, r.Message);
    }

    /// <summary>A fully qualified, existing .exe path from the request — re-checked here, never trusted as sent.</summary>
    private static string ProgramPath(JsonElement? args, bool mustExist = true)
    {
        var p = args is { ValueKind: JsonValueKind.Object } a && a.TryGetProperty("path", out var v) && v.ValueKind == JsonValueKind.String ? v.GetString() : null;
        if (string.IsNullOrWhiteSpace(p) || !Path.IsPathFullyQualified(p) || p.StartsWith(@"\\", StringComparison.Ordinal)
            || !p.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) || p.IndexOfAny(Path.GetInvalidPathChars()) >= 0)
            throw new ArgumentException("A program path is needed.");
        p = Path.GetFullPath(p);
        if (mustExist && !File.Exists(p)) throw new KeyNotFoundException("That program doesn't exist.");
        if (string.Equals(p, Installer.InstalledExe, StringComparison.OrdinalIgnoreCase)) throw new ArgumentException("Kovert Shield can't block itself.");
        return p;
    }

    private static string? Str(JsonElement? args, string name) =>
        args is { ValueKind: JsonValueKind.Object } a && a.TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.String ? v.GetString() : null;

    private static DefenderSwitch Switch(JsonElement? args) =>
        DefenderControls.Get(Str(args, "id")) ?? throw new KeyNotFoundException("No such protection switch.");

    private static IEnumerable<string> Names(JsonElement? args)
    {
        if (args is { ValueKind: JsonValueKind.Object } a && a.TryGetProperty("names", out var arr) && arr.ValueKind == JsonValueKind.Array)
            foreach (var n in arr.EnumerateArray())
                if (n.ValueKind == JsonValueKind.String && n.GetString() is { Length: > 0 and < 200 } s) yield return s;
    }

    private static async Task<object?> JunkAnalyzeAsync(JsonElement? args, IpcCaller caller)
    {
        using var _ = UserContext.Use(ScanHost.ProfileOf(caller)); // "your temp files" = the caller's
        var cats = JunkCleaner.Categories();
        await JunkCleaner.AnalyzeAsync(cats);
        return cats.Select(c => new JunkDto(c.Name, c.Bytes, c.Files)).ToList();
    }

    private static async Task<object?> JunkCleanAsync(JsonElement? args, IpcCaller caller)
    {
        using var _ = UserContext.Use(ScanHost.ProfileOf(caller));
        var wanted = Names(args).ToHashSet(StringComparer.Ordinal);
        var cats = JunkCleaner.Categories().Where(c => wanted.Contains(c.Name)).ToList();
        if (cats.Count == 0) throw new KeyNotFoundException("No such cleanup category.");
        var results = new List<object>();
        foreach (var c in cats)
        {
            var r = await JunkCleaner.CleanAsync(c);
            AuditLog.Write("junk.clean", "service", r.Success ? "info" : "warn", $"{c.Name}: {r.Message}", new Dictionary<string, string?> { ["by"] = caller.UserName });
            results.Add(new { name = c.Name, ok = r.Success, message = r.Message });
        }
        return results;
    }

    private async Task<(HardwareProfile Hw, List<Tweak> Tweaks)> CatalogAsync()
    {
        await _hwLock.WaitAsync();
        try
        {
            _hw ??= await HardwareProfile.DetectAsync();
            _tweaks ??= TweakCatalog.CreateAll().Where(t => t.ServiceCanApply).ToList();
            return (_hw, _tweaks);
        }
        finally { _hwLock.Release(); }
    }

    private async Task<object?> TweakAsync(JsonElement? args, IpcCaller caller, bool apply)
    {
        var id = args is { ValueKind: JsonValueKind.Object } a && a.TryGetProperty("id", out var v) ? v.GetString() : null;
        var (hw, tweaks) = await CatalogAsync();
        var t = tweaks.FirstOrDefault(x => x.Id == id) ?? throw new KeyNotFoundException("No such tweak here (tweaks that act on your session are applied by the app).");
        if (apply && !t.AppliesTo(hw)) throw new IpcException($"{t.Name} doesn't apply to this PC.");
        using var _ = t.SystemWide ? null : UserContext.Use(ScanHost.ProfileOf(caller)); // HKCU = the caller's own hive
        return await Run(apply ? "tweak.apply" : "tweak.revert", caller, () => apply ? t.ApplyAsync(hw) : t.RevertAsync(hw), t.Id);
    }

    private static async Task<object?> UpdateAsync(JsonElement? args, IpcCaller caller)
    {
        var info = await AppUpdater.Instance.CheckAsync();
        if (info is null) return new ActionResultDto(true, "Kovert Shield is already up to date.");
        var r = await AppUpdater.Instance.InstallAsync();
        AuditLog.Write("update.install", "service", r.Success ? "info" : "warn", r.Message, new Dictionary<string, string?> { ["by"] = caller.UserName, ["version"] = info.VersionText });
        if (r.Success)
            _ = Task.Run(async () =>
            {
                await Task.Delay(2000); // let the answer reach the app first
                Log.Info("Restarting the Kovert Service on the new version.");
                ServiceCore.RestartRequested?.Invoke();
            });
        return new { ok = r.Success, message = r.Message, version = info.VersionText, restarting = r.Success };
    }
}
