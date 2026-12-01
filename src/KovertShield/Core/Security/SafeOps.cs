using KovertShield.Core.Native;
using KovertShield.Core.Util;

namespace KovertShield.Core.Security;

/// <summary>
/// Every destructive operation goes through here, and every one writes to the Recovery Vault first.
/// If the vault copy fails, the operation is refused.
/// </summary>
public static class SafeOps
{
    public static bool IsProtectedSystemFile(string path)
    {
        if (!KnownLocations.IsWindowsDir(path)) return false;
        if (path.Contains(@"\Temp\", StringComparison.OrdinalIgnoreCase)) return false;
        var sig = FileTrust.Check(path);
        return sig.IsTrusted && sig.IsMicrosoft;
    }

    /// <summary>Stops processes, copies the file into the vault, then deletes it (or schedules deletion at reboot).</summary>
    public static async Task<FixResult> RemoveFileAsync(VaultTransaction tx, string path, CancellationToken ct = default)
    {
        if (!File.Exists(path)) return FixResult.Ok("Already gone.");
        if (IsProtectedSystemFile(path)) return FixResult.Fail("Refused: this is a Microsoft-signed Windows file.");

        ProcessUtil.KillByImage(path);
        var rec = await tx.AddFileAsync(path, ct);
        if (rec is null) return FixResult.Fail("Could not copy the file into the Recovery Vault, so it was left untouched.");

        try
        {
            File.SetAttributes(path, FileAttributes.Normal);
            File.Delete(path);
            return FixResult.Ok($"Removed {Path.GetFileName(path)} (backed up in the vault).");
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            rec.StillPresent = true;
            return ProcessUtil.DeleteOnReboot(path)
                ? FixResult.Ok($"{Path.GetFileName(path)} is locked; it will be removed on the next restart (already backed up).")
                : FixResult.Fail($"Could not delete {Path.GetFileName(path)}: {ex.Message}");
        }
    }

    public static async Task<FixResult> DeleteRegistryValueAsync(VaultTransaction tx, string key, string valueName, CancellationToken ct = default)
    {
        if (!await tx.AddRegistryKeyAsync(key, ct)) return FixResult.Fail($"Could not back up {key}; nothing was changed.");
        return Reg.DeleteValue(key, valueName)
            ? FixResult.Ok($"Removed value \"{valueName}\" from {key}.")
            : FixResult.Fail($"Could not delete {key}\\{valueName}.");
    }

    public static async Task<FixResult> DeleteRegistryKeyAsync(VaultTransaction tx, string key, CancellationToken ct = default)
    {
        if (!await tx.AddRegistryKeyAsync(key, ct)) return FixResult.Fail($"Could not back up {key}; nothing was changed.");
        return Reg.DeleteKey(key) ? FixResult.Ok($"Removed key {key}.") : FixResult.Fail($"Could not delete {key}.");
    }

    public static async Task<FixResult> SetRegistryValueAsync(VaultTransaction tx, string key, string name, object value,
        Microsoft.Win32.RegistryValueKind kind, CancellationToken ct = default)
    {
        if (Reg.KeyExists(key))
        {
            if (!await tx.AddRegistryKeyAsync(key, ct)) return FixResult.Fail($"Could not back up {key}; nothing was changed.");
        }
        else
        {
            tx.AddRestoreScript($"Remove new key {key}", $"reg.exe delete {PowerShell.Q(key)} /f | Out-Null");
        }
        return Reg.Set(key, name, value, kind) ? FixResult.Ok($"Set {name} in {key}.") : FixResult.Fail($"Could not write {key}\\{name}.");
    }

    public static async Task<FixResult> DeleteScheduledTaskAsync(VaultTransaction tx, string taskName, CancellationToken ct = default)
    {
        var xml = Path.Combine(AppPaths.Temp, Guid.NewGuid().ToString("N") + ".xml");
        try
        {
            var q = await Proc.RunAsync(Proc.Sys("schtasks.exe"), $"/Query /TN \"{taskName}\" /XML ONE", TimeSpan.FromSeconds(30), ct);
            if (!q.Ok) return FixResult.Fail("Task not found: " + taskName);
            await File.WriteAllTextAsync(xml, q.Output, System.Text.Encoding.Unicode, ct);
            if (!await tx.AddScheduledTaskAsync(taskName, xml, ct)) return FixResult.Fail("Could not back up the task; nothing was changed.");
            var d = await Proc.RunAsync(Proc.Sys("schtasks.exe"), $"/Delete /TN \"{taskName}\" /F", TimeSpan.FromSeconds(30), ct);
            return d.Ok ? FixResult.Ok($"Removed scheduled task {taskName}.") : FixResult.Fail(d.Combined);
        }
        finally { try { File.Delete(xml); } catch { } }
    }

    /// <summary>Runs a vault-protected action as its own vault entry.</summary>
    public static async Task<FixResult> WithVaultAsync(string label, string category, string reason,
        Func<VaultTransaction, Task<FixResult>> action)
    {
        await using var tx = RecoveryVault.Begin(label, category, reason);
        FixResult result;
        try { result = await action(tx); }
        catch (Exception ex) { result = FixResult.Fail(ex.Message); }
        if (tx.Count > 0) await tx.CommitAsync();
        return result;
    }

    public static FixResult Merge(IEnumerable<FixResult> results)
    {
        var list = results.ToList();
        if (list.Count == 0) return FixResult.Ok("Nothing to do.");
        var failed = list.Where(r => !r.Success).ToList();
        return failed.Count == 0
            ? FixResult.Ok(string.Join(" ", list.Select(r => r.Message)))
            : FixResult.Fail(string.Join(" ", failed.Select(r => r.Message)));
    }
}
