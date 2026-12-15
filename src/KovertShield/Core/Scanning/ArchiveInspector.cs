using System.IO.Compression;
using KovertShield.Core.Security;

namespace KovertShield.Core.Scanning;

/// <summary>
/// Looks inside downloaded .zip files before anything is extracted. Fake cheats and cracks arrive as archives —
/// often password-protected ("password: 1234") precisely so antivirus can't look inside. Programs and scripts inside
/// are copied to Kovert Shield's own temp folder, scored by the normal engine, and deleted again; the archive gets
/// the worst score. Nothing inside is ever run.
/// </summary>
public static class ArchiveInspector
{
    /// <summary>Keep this much disk free when extracting a program to look at it.</summary>
    private const long KeepFreeBytes = 2L * 1024 * 1024 * 1024;

    private static readonly HashSet<string> RunnableExts = new(StringComparer.OrdinalIgnoreCase)
        { ".exe", ".scr", ".com", ".pif", ".msi", ".dll", ".bat", ".cmd", ".ps1", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".hta", ".lnk", ".jar", ".cpl" };

    /// <summary>Kinds that describe WHERE a file sits — meaningless for a temporary copy.</summary>
    private static readonly HashSet<SignalKind> LocationKinds = new()
    {
        SignalKind.UserWritable, SignalKind.Recent, SignalKind.HiddenFile, SignalKind.WebDownload, SignalKind.ExcludedFromDefender,
        SignalKind.Masquerade, SignalKind.ArchiveTemp,
    };

    // Kovert Shield's own locked temp folder: the user's %TEMP% is writable by anything running as the user, which
    // could swap it for a link and make the elevated extraction write somewhere else.
    public static string ScanFolder => Path.Combine(AppPaths.Temp, "archive-scan");

    public static void Analyze(ScanContext ctx, FileEvidence zipEv, FileInfo fi)
    {
        if (fi.Length < 22) return;
        var executables = new List<(string Name, long Size, bool Encrypted)>();
        try
        {
            using var zip = ZipFile.OpenRead(fi.FullName);
            foreach (var e in zip.Entries)
            {
                if (e.FullName.EndsWith('/')) continue;
                var ext = Path.GetExtension(e.Name);
                if (!RunnableExts.Contains(ext)) continue;
                executables.Add((e.FullName, e.Length, IsEncrypted(e)));
            }
            if (executables.Count == 0) return;

            int worst = 0;
            string? worstName = null;
            List<string> worstReasons = new();
            var skippedForSpace = new List<string>();
            foreach (var (name, size, encrypted) in executables)
            {
                ctx.Token.ThrowIfCancellationRequested();
                if (encrypted) continue;
                if (!RoomFor(size)) { skippedForSpace.Add(Path.GetFileName(name)); continue; }
                var entry = zip.GetEntry(name);
                if (entry is null) continue;
                // The temp copy is alone on disk: tell the runtime check what sits next to it in the archive.
                using var _ = AppBundles.ArchiveSiblings(NeighbourNames(zip, name));
                var (score, reasons) = ScoreEntry(ctx, entry);
                if (score > worst) { worst = score; worstName = name; worstReasons = reasons; }
            }

            var shown = string.Join(", ", executables.Take(3).Select(x => Path.GetFileName(x.Name))) + (executables.Count > 3 ? $" +{executables.Count - 3} more" : "");
            if (executables.Any(x => x.Encrypted))
                zipEv.Add(new Signal(SignalKind.EncryptedArchive, 26,
                    $"Password-protected archive with a program inside ({shown}) — passwords stop antivirus from looking inside, a fake-cheat favourite"));
            if (worst >= 30 && worstName is not null)
                zipEv.Add(new Signal(SignalKind.ArchiveContent, worst,
                    $"Contains {Path.GetFileName(worstName)} (scores {worst}): {string.Join("; ", worstReasons.Take(3))}"));
            else
                zipEv.Add(new Signal(SignalKind.ArchiveContent, 2, $"Contains a program ({shown})"));
            if (skippedForSpace.Count > 0)
                zipEv.Add(new Signal(SignalKind.ArchiveContent, 10,
                    $"Not enough free disk space to look inside {string.Join(", ", skippedForSpace.Take(3))}{(skippedForSpace.Count > 3 ? $" +{skippedForSpace.Count - 3} more" : "")} — free up space and scan again"));
        }
        catch (InvalidDataException) { }
        catch (IOException) { }
        catch (UnauthorizedAccessException) { }
    }

    /// <summary>Names of the files in the same archive folder as <paramref name="fullName"/>, and in its resources\ folder.</summary>
    internal static IEnumerable<string> NeighbourNames(ZipArchive zip, string fullName)
    {
        var slash = fullName.Replace('\\', '/').LastIndexOf('/');
        var dir = slash < 0 ? "" : fullName[..(slash + 1)].Replace('\\', '/');
        foreach (var e in zip.Entries)
        {
            var n = e.FullName.Replace('\\', '/');
            if (!n.StartsWith(dir, StringComparison.OrdinalIgnoreCase) || n.EndsWith('/')) continue;
            var rest = n[dir.Length..];
            if (!rest.Contains('/') || rest.StartsWith("resources/", StringComparison.OrdinalIgnoreCase) && rest.IndexOf('/', 10) < 0)
                yield return e.Name;
        }
    }

    private static bool RoomFor(long size)
    {
        try
        {
            Directory.CreateDirectory(ScanFolder);
            var root = Path.GetPathRoot(Path.GetFullPath(ScanFolder));
            return root is null || new DriveInfo(root).AvailableFreeSpace - size > KeepFreeBytes;
        }
        catch { return true; }
    }

    /// <summary>Bit 0 of the ZIP general-purpose flag = encrypted. .NET doesn't expose it, so read the local header.</summary>
    private static bool IsEncrypted(ZipArchiveEntry e)
    {
        try
        {
            var prop = typeof(ZipArchiveEntry).GetProperty("IsEncrypted");
            if (prop?.GetValue(e) is bool b) return b; // .NET 9+
            using var s = e.Open();
            s.ReadByte();
            return false;
        }
        catch (InvalidDataException) { return true; }
        catch (NotSupportedException) { return true; }
        catch { return false; }
    }

    private static (int Score, List<string> Reasons) ScoreEntry(ScanContext ctx, ZipArchiveEntry entry)
    {
        var dir = Path.Combine(ScanFolder, Guid.NewGuid().ToString("N"));
        var path = Path.Combine(dir, Path.GetFileName(entry.Name));
        try
        {
            Directory.CreateDirectory(dir);
            entry.ExtractToFile(path, overwrite: true);
            var ev = new FileEvidence(path);
            FileAnalyzer.Analyze(ctx, ev);
            List<Signal> keep;
            lock (ev.Signals) keep = ev.Signals.Where(s => !LocationKinds.Contains(s.Kind)).ToList();
            var clean = new FileEvidence(path) { Signature = ev.Signature };
            foreach (var s in keep) clean.Add(s);
            // neutral placeholder so the "admin-only folder" damping (meant for installed tools) doesn't apply to a temp copy
            clean.Add(new Signal(SignalKind.UserWritable, 0, "Inside a downloaded archive"));
            var score = FileAnalyzer.Score(clean);
            return (score, keep.OrderByDescending(s => s.Weight).Select(s => s.Reason).Distinct().ToList());
        }
        catch { return (0, new()); }
        finally
        {
            try { Directory.Delete(dir, true); } catch { }
        }
    }
}
