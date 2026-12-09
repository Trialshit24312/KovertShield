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

    /// <summary>
    /// Stops processes, copies the file into the vault, then deletes it — all through one verified handle, so a folder
    /// link swapped in mid-way can't redirect the delete to a system file. Running programs that can't be deleted are
    /// moved into Kovert Shield's locked folder and deleted on the next restart.
    /// </summary>
    public static Task<FixResult> RemoveFileAsync(VaultTransaction tx, string path, CancellationToken ct = default) =>
        RemoveFileAsync(tx, path, ct, stopRunning: true);

    private static readonly HashSet<string> RunnableImages = new(StringComparer.OrdinalIgnoreCase) { ".exe", ".scr", ".com", ".pif", ".cpl" };

    private static async Task<FixResult> RemoveFileAsync(VaultTransaction tx, string path, CancellationToken ct, bool stopRunning)
    {
        if (!File.Exists(path)) return FixResult.Ok("Already gone.");
        if (IsProtectedSystemFile(path)) return FixResult.Fail("Refused: this is a Microsoft-signed Windows file.");
        var name = Path.GetFileName(path);

        // Only a program can be a running process's image; checking every process for other files only costs time.
        if (stopRunning && RunnableImages.Contains(Path.GetExtension(path))) ProcessUtil.KillByImage(path);
        using var v = SecureFile.OpenForRemoval(path, out var why);
        if (v is null)
        {
            Log.Warn($"Refused to remove {path}: {why}");
            return FixResult.Fail($"Left {name} untouched: {why}.");
        }
        if (IsProtectedSystemFile(v.FinalPath)) return FixResult.Fail("Refused: this is a Microsoft-signed Windows file.");

        var rec = await tx.AddFileAsync(path, v, ct);
        if (rec is null) return FixResult.Fail("Could not copy the file into the Recovery Vault, so it was left untouched.");
        return FinishRemoval(v, rec, name);
    }

    /// <summary>Deletes a file already backed up through its verified handle; in use → moved aside or removed at restart.</summary>
    private static FixResult FinishRemoval(SecureFile.Verified v, VaultRecord rec, string name)
    {
        if (SecureFile.DeleteByHandle(v))
            return FixResult.Ok($"Removed {name} (backed up in the vault).");

        // Still running or locked: move it out of the user's reach (same drive), then delete it at restart.
        var pending = Path.Combine(AppPaths.Temp, "pending-delete");
        Directory.CreateDirectory(pending);
        var moved = Path.Combine(pending, Guid.NewGuid().ToString("N") + ".quarantined");
        if (SecureFile.MoveByHandle(v, moved))
        {
            ProcessUtil.DeleteOnReboot(moved);
            return FixResult.Ok($"{name} was in use, so it was moved into Kovert Shield's locked folder and will be deleted on the next restart (already backed up).");
        }

        rec.StillPresent = true;
        return ProcessUtil.DeleteOnReboot(v.FinalPath)
            ? FixResult.Ok($"{name} is locked; it will be removed on the next restart (already backed up).")
            : FixResult.Fail($"Could not delete {name} (error {System.Runtime.InteropServices.Marshal.GetLastWin32Error()}).");
    }

    /// <summary>
    /// Backs up and removes every file in a folder (any number of files), then removes the folders that are left empty.
    /// Folder links inside are left alone (their targets aren't part of the folder). Nothing is deleted without its
    /// backup: a folder is only removed once it's empty, so a file that couldn't be backed up keeps its folder too.
    /// </summary>
    public static async Task<FixResult> RemoveFolderAsync(VaultTransaction tx, string dir, CancellationToken ct = default, IProgress<int>? progress = null)
    {
        if (!Directory.Exists(dir)) return FixResult.Ok("Already gone.");
        if (!SecureFile.IsDirectFolder(dir, out var final))
            return FixResult.Fail($"Left the folder untouched: it's redirected through a folder link ({final ?? "unknown target"}).");
        var opts = new EnumerationOptions { RecurseSubdirectories = true, IgnoreInaccessible = false, AttributesToSkip = FileAttributes.ReparsePoint };
        List<string> files;
        try { files = Directory.EnumerateFiles(dir, "*", opts).ToList(); }
        catch (Exception ex) { return FixResult.Fail("Couldn't list the folder: " + ex.Message); }
        int removed = 0, failed = 0;
        string? firstError = null;
        ProcessUtil.KillUnder(dir); // once for the whole folder
        void Fail(string f, string why) { failed++; firstError ??= $"{Path.GetFileName(f)}: {why}"; }

        // In batches: back up each file through its verified handle, put the whole batch on disk with one flush, then
        // delete the originals through the same handles. Nothing is deleted before its backup is durable.
        foreach (var batch in files.Chunk(256))
        {
            ct.ThrowIfCancellationRequested();
            var ready = new List<(string Path, SecureFile.Verified V, VaultRecord Rec)>();
            tx.DeferDurability = true;
            try
            {
                foreach (var f in batch)
                {
                    if (!File.Exists(f)) { removed++; continue; }
                    if (IsProtectedSystemFile(f)) { Fail(f, "a Microsoft-signed Windows file"); continue; }
                    var v = SecureFile.OpenForRemoval(f, out var why);
                    if (v is null || IsProtectedSystemFile(v.FinalPath)) { v?.Dispose(); Fail(f, why ?? "a Microsoft-signed Windows file"); continue; }
                    var rec = await tx.AddFileAsync(f, v, ct);
                    if (rec is null) { v.Dispose(); Fail(f, "couldn't be copied into the vault"); continue; }
                    ready.Add((f, v, rec));
                }
                tx.MakeDurable();
            }
            catch
            {
                foreach (var x in ready) x.V.Dispose(); // nothing in this batch is deleted
                throw;
            }
            finally { tx.DeferDurability = false; }
            foreach (var (f, v, rec) in ready)
            {
                using (v)
                {
                    var r = FinishRemoval(v, rec, Path.GetFileName(f));
                    if (r.Success) removed++; else Fail(f, r.Message);
                }
            }
            progress?.Report(removed + failed);
        }
        // Deepest first; only folders that are now empty (Directory.Delete without recursion refuses otherwise).
        foreach (var d in Directory.EnumerateDirectories(dir, "*", opts).OrderByDescending(d => d.Length).Append(dir))
            try { if ((File.GetAttributes(d) & FileAttributes.ReparsePoint) == 0) Directory.Delete(d, false); } catch { }
        return failed == 0
            ? FixResult.Ok($"Removed {Fmt.Count(removed, "file")}, all backed up in the vault.")
            : FixResult.Fail($"Removed {removed:N0} of {files.Count:N0} files; {failed:N0} couldn't be removed (first: {firstError}). Close the program using them and try again.");
    }

    /// <summary>Backs up and deletes a junk file through a verified handle. Returns false (and leaves it) if locked or redirected.</summary>
    public static async Task<bool> RemoveJunkFileAsync(VaultTransaction tx, string path, CancellationToken ct = default)
    {
        using var v = SecureFile.OpenForRemoval(path, out _);
        if (v is null) return false;
        var rec = await tx.AddFileAsync(path, v, ct);
        if (rec is null) return false;
        if (SecureFile.DeleteByHandle(v)) return true;
        rec.StillPresent = true;
        return false;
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
            tx.AddRestoreScript($"Remove new key {key}", $"reg.exe delete {PowerShell.Q(Reg.Physical(key))} /f | Out-Null");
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

    /// <summary>Like <see cref="WithVaultAsync"/> for the user's own session while the app runs as the user (notes only).</summary>
    public static async Task<FixResult> WithNotesOnlyAsync(string label, string category, string reason, Func<VaultTransaction, Task<FixResult>> action)
    {
        await using var tx = RecoveryVault.BeginNotesOnly(label, category, reason);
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
