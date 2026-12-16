using KovertShield.Core.Native;

namespace KovertShield.Core.Tuning;

/// <summary>What one delete pass freed: bytes, files removed, and files left (locked, gone, changed or refused).</summary>
internal readonly record struct DeleteTally(long Bytes, int Removed, int Skipped)
{
    public static DeleteTally operator +(DeleteTally a, DeleteTally b) => new(a.Bytes + b.Bytes, a.Removed + b.Removed, a.Skipped + b.Skipped);
}

/// <summary>
/// Deletes junk without a Recovery Vault copy, several files at a time. Every file is opened once through a handle that
/// refuses to follow a link and deleted through that same handle, so a temp folder swapped for a junction mid-clean
/// can't turn this into a delete somewhere else.
/// </summary>
internal static class JunkDelete
{
    /// <param name="changedBefore">When set, a file whose last change (read from the opened file) is at or after this
    /// time is left: it was touched after it was judged idle.</param>
    public static async Task<DeleteTally> DeleteFilesAsync(IEnumerable<string> files, CancellationToken ct, DateTime? changedBefore = null)
    {
        long bytes = 0;
        int removed = 0, skipped = 0;
        var options = new ParallelOptions { MaxDegreeOfParallelism = Math.Clamp(Environment.ProcessorCount / 2, 2, 8), CancellationToken = ct };
        try
        {
            await Parallel.ForEachAsync(files, options, (f, token) =>
            {
                // Still in use right now (by anyone, whatever sharing they allowed)? Leave it.
                if (!SecureFile.CanOpenForDelete(f, folder: false)) { Interlocked.Increment(ref skipped); return ValueTask.CompletedTask; }
                using var v = SecureFile.OpenForRemoval(f, out _);
                if (v is null) { Interlocked.Increment(ref skipped); return ValueTask.CompletedTask; }
                if (changedBefore is { } limit)
                {
                    DateTime t;
                    try { t = File.GetLastWriteTime(v.Handle); } catch { t = DateTime.MaxValue; }
                    if (t >= limit) { Interlocked.Increment(ref skipped); return ValueTask.CompletedTask; }
                }
                long len;
                try { len = RandomAccess.GetLength(v.Handle); } catch { len = 0; }
                if (SecureFile.DeleteByHandle(v)) { Interlocked.Add(ref bytes, len); Interlocked.Increment(ref removed); }
                else Interlocked.Increment(ref skipped);
                return ValueTask.CompletedTask;
            });
        }
        catch (OperationCanceledException) { }
        return new DeleteTally(Interlocked.Read(ref bytes), removed, skipped);
    }

    /// <summary>
    /// Removes folders left empty, deepest first, each through a handle that must be exactly that folder (never a link,
    /// never a folder reached through one).
    /// </summary>
    public static int RemoveEmptyFolders(string root, bool includeRoot)
    {
        if (!Directory.Exists(root)) return 0;
        var dirs = new List<string>();
        try
        {
            dirs.AddRange(Directory.EnumerateDirectories(root, "*", new EnumerationOptions
                { RecurseSubdirectories = true, IgnoreInaccessible = true, AttributesToSkip = FileAttributes.ReparsePoint }));
        }
        catch (IOException) { }
        catch (UnauthorizedAccessException) { }
        if (includeRoot) dirs.Add(root);

        int count = 0;
        foreach (var d in dirs.OrderByDescending(d => d.Count(c => c == '\\')).ThenByDescending(d => d.Length))
        {
            try { if (new DirectoryInfo(d).Attributes.HasFlag(FileAttributes.ReparsePoint)) continue; }
            catch (IOException) { continue; }
            catch (UnauthorizedAccessException) { continue; }
            if (SecureFile.DeleteEmptyFolderByHandle(d)) count++;
        }
        return count;
    }
}
