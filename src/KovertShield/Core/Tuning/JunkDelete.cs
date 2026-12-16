using KovertShield.Core.Native;

namespace KovertShield.Core.Tuning;

/// <summary>What one delete pass freed: bytes, files removed, and files left (locked, gone, or refused).</summary>
internal readonly record struct DeleteTally(long Bytes, int Removed, int Skipped);

/// <summary>
/// Deletes junk without a Recovery Vault copy, several files at a time. Every file is opened once through a handle that
/// refuses to follow a link and deleted through that same handle, so a temp folder swapped for a junction mid-clean
/// can't turn this into a delete somewhere else.
/// </summary>
internal static class JunkDelete
{
    public static async Task<DeleteTally> DeleteFilesAsync(IEnumerable<string> files, CancellationToken ct)
    {
        long bytes = 0;
        int removed = 0, skipped = 0;
        var options = new ParallelOptions { MaxDegreeOfParallelism = Math.Clamp(Environment.ProcessorCount / 2, 2, 8), CancellationToken = ct };
        try
        {
            await Parallel.ForEachAsync(files, options, (f, token) =>
            {
                using var v = SecureFile.OpenForRemoval(f, out _);
                if (v is null) { Interlocked.Increment(ref skipped); return ValueTask.CompletedTask; }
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

    /// <summary>Removes folders left empty, deepest first; never a link, never a folder that isn't where its path says.</summary>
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
            try
            {
                if (new DirectoryInfo(d).Attributes.HasFlag(FileAttributes.ReparsePoint)) continue;
                if (!SecureFile.IsDirectFolder(d, out _)) continue;
                Directory.Delete(d, recursive: false);
                count++;
            }
            catch (IOException) { }
            catch (UnauthorizedAccessException) { }
        }
        return count;
    }
}
